use super::*;
use crate::bgp::route::{BgpRib, BgpRibType, SyncCtx, VpnNexthop, route_update_ipv4};
use bgp_packet::{BgpNexthop, Label, RouteDistinguisher, Vpnv4Nexthop};
use std::net::Ipv6Addr;

fn advertised(peer: &mut Peer) -> Option<CapExtendedNextHop> {
    let bytes = build_open_packet(peer);
    let (_, open) = OpenPacket::parse_packet(&bytes).expect("parse serialized OPEN");
    open.bgp_cap.extended_nexthop
}

#[tokio::test]
async fn vpnv4_on_an_ipv6_peer_advertises_only_the_vpn_tuple() {
    let mut peer = test_peer(false);
    peer.address = "2001:db8::1".parse().unwrap();
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::Unicast), true);
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip6, Safi::MplsVpn), true);
    assert_eq!(advertised(&mut peer), None);

    let vpnv4 = AfiSafi::new(Afi::Ip, Safi::MplsVpn);
    peer.config.mp.set(vpnv4, true);
    let bytes = build_open_packet(&mut peer);
    assert!(bytes.windows(8).any(|w| w == [5, 6, 0, 1, 0, 128, 0, 2]));
    assert_eq!(
        advertised(&mut peer).unwrap().values,
        [ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6)]
    );
    peer.config.mp.remove(&vpnv4);
    assert_eq!(advertised(&mut peer), None);
}

/// An SRv6 L3VPN can run over an IPv4 session too: the VPNv4 tuple is
/// advertised whatever the transport, since zebra-rs sends a route with
/// an IPv6 next-hop only to a peer that advertised it.
#[tokio::test]
async fn vpnv4_on_an_ipv4_peer_advertises_the_vpn_tuple() {
    let mut peer = test_peer(false);
    assert!(peer.address.is_ipv4());
    assert_eq!(advertised(&mut peer), None);
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::MplsVpn), true);
    assert_eq!(
        advertised(&mut peer).unwrap().values,
        [ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6)]
    );
}

/// An unnumbered peer is offered the VPNv4 tuple next to the IPv4 one.
#[tokio::test]
async fn an_unnumbered_peer_advertises_the_tuples_of_the_families_it_has() {
    let unicast = ExtendedNextHopValue::new(Afi::Ip, Safi::Unicast, Afi::Ip6);
    let vpn = ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6);
    let mut peer = test_peer(false);
    peer.address = "fe80::1".parse().unwrap();
    peer.origin = PeerOrigin::Interface { ifindex: 1 };
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::Unicast), true);
    assert_eq!(advertised(&mut peer).unwrap().values, [unicast]);
    peer.config
        .mp
        .set(AfiSafi::new(Afi::Ip, Safi::MplsVpn), true);
    assert_eq!(advertised(&mut peer).unwrap().values, [unicast, vpn]);
    peer.config.mp.remove(&AfiSafi::new(Afi::Ip, Safi::Unicast));
    assert_eq!(advertised(&mut peer).unwrap().values, [vpn]);
}

#[tokio::test]
async fn vpnv4_enhe_is_negotiated_only_when_both_ends_advertise_it() {
    let mut peer = test_peer(false);
    let vpn = CapExtendedNextHop::new(vec![ExtendedNextHopValue::new(
        Afi::Ip,
        Safi::MplsVpn,
        Afi::Ip6,
    )]);
    peer.cap_send.extended_nexthop = Some(vpn.clone());
    assert!(!peer.sync_ctx(Ipv4Addr::UNSPECIFIED, false).vpnv4_enhe);
    peer.cap_recv.extended_nexthop = Some(vpn);
    assert!(peer.sync_ctx(Ipv4Addr::UNSPECIFIED, false).vpnv4_enhe);
    // The IPv4-unicast tuple is another family's.
    peer.cap_recv.extended_nexthop =
        Some(CapExtendedNextHop::new(vec![ExtendedNextHopValue::new(
            Afi::Ip,
            Safi::Unicast,
            Afi::Ip6,
        )]));
    assert!(!peer.sync_ctx(Ipv4Addr::UNSPECIFIED, false).vpnv4_enhe);
}

fn rd() -> RouteDistinguisher {
    "65000:1".parse().unwrap()
}

/// A VPNv4 row whose stored next-hop is `nhop`.
fn vpnv4_row(typ: BgpRibType, attr: &BgpAttr, nhop: IpAddr) -> BgpRib {
    let mut attr = attr.clone();
    attr.nexthop = Some(BgpNexthop::Vpnv4(Vpnv4Nexthop { rd: rd(), nhop }));
    BgpRib::new(
        2,
        Ipv4Addr::new(2, 2, 2, 2),
        typ,
        0,
        0,
        &attr,
        Some(Label::new(16, 0, true)),
        Some(VpnNexthop::V4(Vpnv4Nexthop { rd: rd(), nhop })),
        false,
    )
}

fn ctx(vpnv4_enhe: bool) -> SyncCtx {
    let mut ctx = SyncCtx::for_test();
    ctx.local_addr_v4 = Some(Ipv4Addr::new(9, 9, 9, 1));
    ctx.vpnv4_enhe = vpnv4_enhe;
    ctx
}

/// The ctx of an iBGP route-reflector client.
fn rr_client_ctx(vpnv4_enhe: bool) -> SyncCtx {
    let mut ctx = ctx(vpnv4_enhe);
    ctx.peer_type = PeerType::IBGP;
    ctx.reflector_client = true;
    ctx.egress_as.is_ebgp = false;
    ctx.egress_as.remote_as = ctx.egress_as.local_as;
    ctx
}

fn sent_nexthop(ctx: &SyncCtx, rib: &BgpRib) -> Option<IpAddr> {
    let prefix = "10.2.0.0/24".parse().unwrap();
    let (_, attrs) = route_update_ipv4(ctx, &prefix, rib, false)?;
    match attrs.nexthop {
        Some(BgpNexthop::Vpnv4(nh)) => Some(nh.nhop),
        other => panic!("expected a VPNv4 next-hop, got {other:?}"),
    }
}

/// zebra-rs's own SRv6 VPNv4 route keeps its IPv6 locator as next-hop,
/// so it goes only to a peer that negotiated the VPNv4 tuple.
#[test]
fn srv6_vpnv4_route_goes_only_to_a_peer_that_negotiated_enhe() {
    let locator: IpAddr = "2001:db8:1::".parse().unwrap();
    let attr = BgpAttr {
        prefix_sid: Some(crate::bgp::inst::srv6_l3_service_prefix_sid(
            "2001:db8:1:40::".parse().unwrap(),
            None,
            19, // End.DT4
        )),
        ..Default::default()
    };
    let rib = vpnv4_row(BgpRibType::Originated, &attr, locator);
    assert_eq!(sent_nexthop(&ctx(true), &rib), Some(locator));
    assert_eq!(sent_nexthop(&ctx(false), &rib), None);
}

/// A route received with an IPv6 next-hop and reflected unchanged to a
/// client goes only to a client that negotiated the VPNv4 tuple.
#[test]
fn reflected_ipv6_next_hop_goes_only_to_a_peer_that_negotiated_enhe() {
    let pe: IpAddr = "2001:db8::3".parse().unwrap();
    let rib = vpnv4_row(BgpRibType::IBGP, &BgpAttr::default(), pe);
    assert_eq!(sent_nexthop(&rr_client_ctx(true), &rib), Some(pe));
    assert_eq!(sent_nexthop(&rr_client_ctx(false), &rib), None);

    // `vpnv4 next-hop-unchanged` toward an eBGP peer keeps it too.
    let mut unchanged = ctx(false);
    unchanged.vpnv4_next_hop_unchanged = true;
    assert_eq!(sent_nexthop(&unchanged, &rib), None);
    unchanged.vpnv4_enhe = true;
    assert_eq!(sent_nexthop(&unchanged, &rib), Some(pe));
}

/// A route whose IPv6 next-hop is rewritten to our IPv4 address needs no
/// extended next-hop: it is sent to every peer.
#[test]
fn rewritten_next_hop_is_sent_without_enhe() {
    let pe: IpAddr = "2001:db8::3".parse().unwrap();
    let rib = vpnv4_row(BgpRibType::IBGP, &BgpAttr::default(), pe);
    let local = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 1));
    assert_eq!(sent_nexthop(&ctx(false), &rib), Some(local));
}

fn v6(addr: &str) -> Ipv6Addr {
    addr.parse().unwrap()
}

/// An SRv6 route with the service SID of a remote PE.
fn srv6_attr() -> BgpAttr {
    BgpAttr {
        prefix_sid: Some(crate::bgp::inst::srv6_l3_service_prefix_sid(
            v6("2001:db8:1:40::"),
            None,
            19, // End.DT4
        )),
        ..Default::default()
    }
}

/// Over a session between link-locals an eBGP neighbor is sent our
/// link-local, not the locator: FRR looks up no next-hop of a single-hop
/// eBGP session that is not on the link.
#[test]
fn srv6_vpnv4_over_link_locals_is_sent_with_our_link_local() {
    let locator = IpAddr::V6(v6("2001:db8:1::"));
    let ours = v6("fe80::9");
    let own = vpnv4_row(BgpRibType::Originated, &srv6_attr(), locator);
    let relayed = vpnv4_row(BgpRibType::EBGP, &srv6_attr(), locator);

    let mut ebgp = ctx(true);
    ebgp.local_addr_v4 = None;
    ebgp.local_addr_v6 = Some(ours);
    assert_eq!(sent_nexthop(&ebgp, &own), Some(ours.into()));
    assert_eq!(sent_nexthop(&ebgp, &relayed), Some(ours.into()));

    // The knob keeps the next-hop of a route that is passed on.
    ebgp.vpnv4_next_hop_unchanged = true;
    assert_eq!(sent_nexthop(&ebgp, &own), Some(ours.into()));
    assert_eq!(sent_nexthop(&ebgp, &relayed), Some(locator));

    // An iBGP neighbor looks the locator up in the IGP.
    let mut ibgp = rr_client_ctx(true);
    ibgp.local_addr_v4 = None;
    ibgp.local_addr_v6 = Some(ours);
    assert_eq!(sent_nexthop(&ibgp, &own), Some(locator));

    // So does a neighbor on a session between global addresses.
    let mut numbered = ctx(true);
    numbered.local_addr_v4 = None;
    numbered.local_addr_v6 = Some(v6("2001:db8::9"));
    assert_eq!(sent_nexthop(&numbered, &own), Some(locator));
}

/// The link-local of another router is not passed on, whatever the
/// neighbor and the knobs: it gets our end of its session.
#[test]
fn a_received_link_local_next_hop_is_never_passed_on() {
    let rib = vpnv4_row(BgpRibType::EBGP, &srv6_attr(), v6("fe80::1").into());
    let local_v4 = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 1));
    for ours in ["fe80::9", "2001:db8::9"].map(v6) {
        for mut to in [ctx(true), rr_client_ctx(true)] {
            // Over IPv4 the session has no other address, and an IPv4
            // next-hop needs no extended next-hop.
            to.vpnv4_enhe = false;
            assert_eq!(sent_nexthop(&to, &rib), Some(local_v4));
            to.vpnv4_enhe = true;
            to.local_addr_v4 = None;
            to.local_addr_v6 = Some(ours);
            for unchanged in [false, true] {
                to.vpnv4_next_hop_unchanged = unchanged;
                assert_eq!(sent_nexthop(&to, &rib), Some(ours.into()));
            }
        }
    }
}

/// Without a SID the label has to be ours too, so a router that has given
/// the route none does not send it.
#[test]
fn an_mpls_route_with_a_link_local_next_hop_needs_our_label() {
    let mut rib = vpnv4_row(BgpRibType::EBGP, &BgpAttr::default(), v6("fe80::1").into());
    assert_eq!(sent_nexthop(&rr_client_ctx(true), &rib), None);
    assert_eq!(sent_nexthop(&ctx(true), &rib), None);
    rib.local_label = Some(1000);
    let local = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 1));
    assert_eq!(sent_nexthop(&rr_client_ctx(true), &rib), Some(local));
    assert_eq!(sent_nexthop(&ctx(true), &rib), Some(local));

    let mut client = test_peer(false);
    client.peer_type = PeerType::IBGP;
    assert_eq!(label_sent(&client, &rib), 1000);
}

fn label_sent(peer: &Peer, rib: &BgpRib) -> u32 {
    crate::bgp::route::Vpnv4LabelRule::of(peer).label(rib).label
}

/// The label of an SRv6 route is a part of the SID. A router that passes
/// the route on, with its own address as the next-hop or not, keeps it.
#[tokio::test]
async fn an_srv6_route_keeps_its_label_through_a_transit_router() {
    let mut ebgp = test_peer(false);
    ebgp.peer_type = PeerType::EBGP;
    let pe = IpAddr::V6(v6("2001:db8::3"));
    let mut mpls = vpnv4_row(BgpRibType::EBGP, &BgpAttr::default(), pe);
    mpls.local_label = Some(1000);
    assert_eq!(label_sent(&ebgp, &mpls), 1000);

    for nhop in [pe, v6("fe80::1").into()] {
        let mut srv6 = vpnv4_row(BgpRibType::EBGP, &srv6_attr(), nhop);
        srv6.local_label = Some(1000);
        assert_eq!(label_sent(&ebgp, &srv6), 16);
    }
}
