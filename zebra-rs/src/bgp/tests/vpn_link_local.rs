//! VPNv4 and VPNv6 routes with a link-local next-hop, which is what FRR
//! sends over an unnumbered session. One with an SRv6 service SID is
//! forwarded, and tracked, by the SID. One without is pinned to the
//! interface of the session: every interface has fe80::/64, so a look-up
//! finds the neighbor on any of them.

use super::v6_link_local_pin_tests::{RibRx, add_unnumbered_on, bgp, ingest, with_top};
use super::vrf_rt_change_review_tests::{Rts, add_vrf};
use super::*;
use crate::bgp::peer::PeerType;
use crate::bgp::route::{
    BgpRib, BgpRibType, VpnNexthop, pinned_vpn_transport, route_soft_in_peer, route_update_ipv6,
    vpnv6_service_label,
};
use crate::bgp::vrf::msg::BgpVrfMsg;
use crate::policy::{PolicyAction, PolicyList};
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, Ipv4Nlri, Ipv6Nlri, Label, MpReachAttr, Origin,
    RouteDistinguisher, Safi, UpdatePacket, Vpnv4Nexthop, Vpnv4Nlri, Vpnv4Reach, Vpnv6Nexthop,
    Vpnv6Nlri, Vpnv6Reach,
};
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

/// Two neighbors with the same link-local, each on its own link.
const LL: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
const IFINDEX: u32 = 7;
const SID: Ipv6Addr = Ipv6Addr::new(0xfc00, 0, 1, 0x40, 0, 0, 0, 0);
const LOCATOR: Ipv6Addr = Ipv6Addr::new(0xfc00, 0, 1, 0, 0, 0, 0, 0);
/// The label the routes come with.
const LABEL: u32 = 24;

fn rd() -> RouteDistinguisher {
    "65000:1".parse().unwrap()
}

fn attr(sid: Option<Ipv6Addr>) -> BgpAttr {
    BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str("65002").unwrap()),
        prefix_sid: sid.map(|sid| {
            crate::bgp::inst::srv6_l3_service_prefix_sid(
                sid,
                None,
                bgp_packet::SRV6_BEHAVIOR_END_DT46,
            )
        }),
        ..Default::default()
    }
}

/// The neighbor announces 10.1.0.0/24 and 2001:db8:1::/64 via [`LL`].
fn announce(bgp: &mut Bgp, id: usize, sid: Option<Ipv6Addr>) {
    announce_via(bgp, id, LL, attr(sid));
}

fn announce_via(bgp: &mut Bgp, id: usize, nhop: Ipv6Addr, attr: BgpAttr) {
    let v4 = MpReachAttr::Vpnv4(Vpnv4Reach {
        snpa: 0,
        nhop: Vpnv4Nexthop {
            rd: RouteDistinguisher::default(),
            nhop: nhop.into(),
        },
        updates: vec![Vpnv4Nlri {
            label: Label::new(LABEL, 0, true),
            rd: rd(),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: "10.1.0.0/24".parse().unwrap(),
            },
        }],
    });
    let v6 = MpReachAttr::Vpnv6(Vpnv6Reach {
        snpa: 0,
        nhop: Vpnv6Nexthop {
            rd: RouteDistinguisher::default(),
            nhop,
        },
        updates: vec![Vpnv6Nlri {
            label: Label::new(LABEL, 0, true),
            rd: rd(),
            nlri: Ipv6Nlri {
                id: 0,
                prefix: "2001:db8:1::/64".parse().unwrap(),
            },
        }],
    });
    for reach in [v4, v6] {
        let mut attr = attr.clone();
        if let MpReachAttr::Vpnv4(reach) = &reach {
            // As the parser does.
            attr.nexthop = Some(BgpNexthop::Vpnv4(reach.nhop.clone()));
        }
        let mut packet = UpdatePacket::new();
        packet.bgp_attr = Some(attr);
        packet.mp_update = Some(reach);
        ingest(bgp, id, packet);
    }
}

/// The VPNv4 and the VPNv6 row the neighbor's routes became.
fn rows(bgp: &Bgp) -> [BgpRib; 2] {
    [
        bgp.shard.v4vpn[&rd()].candidates("10.1.0.0/24".parse().unwrap())[0].clone(),
        bgp.shard.v6vpn[&rd()].candidates("2001:db8:1::/64".parse().unwrap())[0].clone(),
    ]
}

/// The addresses registered for tracking, and the swap entries: the label
/// they swap to, the neighbor and its interface.
fn rib_msgs(rx: &mut RibRx) -> (Vec<IpAddr>, Vec<(Vec<u32>, IpAddr, Option<u32>)>) {
    let (mut registered, mut swaps) = (Vec::new(), Vec::new());
    while let Ok(inbound) = rx.try_recv() {
        match inbound.msg {
            crate::rib::Message::NexthopRegister { nh, .. } => registered.push(nh),
            crate::rib::Message::IlmAdd { ilm, .. } => {
                let crate::rib::Nexthop::Uni(uni) = ilm.nexthop else {
                    panic!("one next-hop expected");
                };
                swaps.push((uni.mpls_label, uni.addr, uni.ifindex_origin));
            }
            _ => {}
        }
    }
    (registered, swaps)
}

#[tokio::test]
async fn a_route_without_a_sid_is_pinned_to_the_link_it_came_in_on() {
    let (mut bgp, mut rx) = bgp();
    let id = add_unnumbered_on(&mut bgp, LL, IFINDEX);
    announce(&mut bgp, id, None);
    assert_eq!(rib_msgs(&mut rx).0, [] as [IpAddr; 0], "not tracked");
    for row in rows(&bgp) {
        assert_eq!(row.enhe_egress, Some((LL, IFINDEX)));
        assert!(row.nexthop_reachable);
        // What a VRF that imports it forwards through.
        let (label, transport) = bgp.import_label_transport(&row);
        assert_eq!(label, LABEL);
        assert_eq!(transport.len(), 1);
        assert_eq!(transport[0].addr, IpAddr::V6(LL));
        assert_eq!(transport[0].ifindex, IFINDEX);
        assert!(transport[0].labels.is_empty() && transport[0].segs.is_empty());
    }
}

#[tokio::test]
async fn a_route_with_a_sid_is_tracked_by_the_sid() {
    let (mut bgp, mut rx) = bgp();
    let id = add_unnumbered_on(&mut bgp, LL, IFINDEX);
    announce(&mut bgp, id, Some(SID));
    assert_eq!(rib_msgs(&mut rx).0, [IpAddr::V6(SID)]);
    for row in rows(&bgp) {
        assert_eq!(row.enhe_egress, None);
        assert_eq!(pinned_vpn_transport(&row), None);
        assert!(!row.nexthop_reachable, "waits for the locator");
    }
}

/// The stored routes of a neighbor are run through a changed inbound
/// policy: one that was denied comes in with its pin, one that is given
/// another next-hop is tracked by that, and pinned again without it.
#[tokio::test]
async fn soft_in_pins_a_route_as_its_receipt_does() {
    let (mut bgp, mut rx) = bgp();
    let id = add_unnumbered_on(&mut bgp, LL, IFINDEX);
    let policy = |bgp: &mut Bgp, action, next_hop: Option<&str>| {
        let mut list = PolicyList::default();
        list.entry(10).action = action;
        list.entry(10).set_next_hop =
            next_hop.map(|nh| crate::policy::SetNextHop::Address(nh.parse().unwrap()));
        let peer = bgp.peers.get_mut_by_idx(id).unwrap();
        for safi in [Safi::Unicast, Safi::MplsVpn] {
            let slot = peer.policy_list_slot(AfiSafi::new(Afi::Ip, safi), InOut::Input);
            slot.name = Some("IN".to_string());
            slot.policy_list = Some(list.clone());
        }
    };
    let soft_in = |bgp: &mut Bgp| {
        with_top(bgp, |top, peers, shards| {
            route_soft_in_peer(id, top, peers, shards)
        });
        bgp.shard.v4vpn[&rd()].candidates("10.1.0.0/24".parse().unwrap())[0].clone()
    };

    policy(&mut bgp, PolicyAction::Deny, None);
    announce(&mut bgp, id, None);
    assert!(bgp.shard.v4vpn.get(&rd()).is_none_or(|t| t.0.is_empty()));
    rib_msgs(&mut rx);

    policy(&mut bgp, PolicyAction::Permit, None);
    let row = soft_in(&mut bgp);
    assert_eq!(row.enhe_egress, Some((LL, IFINDEX)));
    assert!(row.nexthop_reachable);
    assert_eq!(rib_msgs(&mut rx).0, [] as [IpAddr; 0], "not tracked");

    policy(&mut bgp, PolicyAction::Permit, Some("10.9.9.9"));
    let row = soft_in(&mut bgp);
    assert_eq!(row.enhe_egress, None);
    assert!(!row.nexthop_reachable, "waits for the RIB");
    assert_eq!(rib_msgs(&mut rx).0, ["10.9.9.9".parse::<IpAddr>().unwrap()]);

    policy(&mut bgp, PolicyAction::Permit, None);
    let row = soft_in(&mut bgp);
    assert_eq!(row.enhe_egress, Some((LL, IFINDEX)));
    assert!(row.nexthop_reachable);
}

/// A route pinned to its link does not depend on the next-hop of another
/// candidate: when that one comes, moves or goes, a VRF that has the pinned
/// one keeps it, and is not handed the other one's transport.
#[tokio::test]
async fn a_pinned_winner_outlives_the_next_hop_of_another_candidate() {
    let (mut bgp, _rx) = bgp();
    let mut vrf = add_vrf(
        &mut bgp,
        "red",
        "65000:9",
        Rts {
            import_v4: &["65000:1"],
            import_v6: &["65000:1"],
            ..Default::default()
        },
    );
    let with_rt = |path: &str| BgpAttr {
        aspath: Some(As4Path::from_str(path).unwrap()),
        ..tag_attr_with_export_rts(attr(None), &[rd()].into())
    };
    let remote = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 3);
    let near = add_unnumbered_on(&mut bgp, LL, IFINDEX);
    let far = add_unnumbered_on(&mut bgp, Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 3), 8);
    announce_via(&mut bgp, near, LL, with_rt("65002"));
    announce_via(&mut bgp, far, remote, with_rt("65003 65004"));

    let resolved = |via: &[&str]| crate::rib::nht::NexthopResolution {
        reachable: !via.is_empty(),
        nexthops: via
            .iter()
            .map(|via| crate::rib::nht::ResolvedNexthop {
                addr: via.parse().unwrap(),
                ifindex: 8,
                labels: vec![],
                segs: vec![],
                seg_encap: None,
            })
            .collect(),
        ..Default::default()
    };
    // The VRF is told again when a path becomes usable or stops being it.
    // The other next-hop just moving is nothing to it.
    for (via, told) in [(&["fe80::a"][..], 2), (&["fe80::b"], 0), (&[], 2)] {
        bgp.process_rib_msg(crate::rib::api::RibRx::NexthopUpdate {
            vrf_id: 0,
            nh: remote.into(),
            resolution: resolved(via),
        });
        let mut imports = 0;
        while let Ok(msg) = vrf.try_recv() {
            let transport = match msg {
                BgpVrfMsg::ImportV4 { transport, .. } => transport,
                BgpVrfMsg::ImportV6 { transport, .. } => transport,
                BgpVrfMsg::WithdrawImport { .. } | BgpVrfMsg::WithdrawImportV6 { .. } => {
                    panic!("withdrawn when the other next-hop is via {via:?}")
                }
                _ => continue,
            };
            imports += 1;
            assert_eq!(transport.len(), 1);
            assert_eq!(transport[0].addr, IpAddr::V6(LL), "via {via:?}");
            assert_eq!(transport[0].ifindex, IFINDEX);
        }
        assert_eq!(imports, told, "via {via:?}");
    }
}

/// A transit router swaps its label toward the neighbor on that link, and
/// has no entry for an SRv6 route, which it sends with the label it came
/// with.
#[tokio::test]
async fn the_swap_entry_of_a_transit_router_is_on_the_link() {
    for (sid, expected) in [
        (None, vec![(vec![LABEL], IpAddr::V6(LL), Some(IFINDEX)); 2]),
        (Some(SID), vec![]),
    ] {
        let (mut bgp, mut rx) = bgp();
        bgp.shard.labels = crate::bgp::shard::ShardLabelPool::with_test_space(1000);
        bgp.shard.vpn_v4_transit = true;
        bgp.shard.vpn_v6_transit = true;
        let id = add_unnumbered_on(&mut bgp, LL, IFINDEX);
        announce(&mut bgp, id, sid);
        assert_eq!(rib_msgs(&mut rx).1, expected, "SID {sid:?}");
    }
}

/// The VPNv6 row of a route of another PE, or our own.
fn vpnv6_row(typ: BgpRibType, sid: Option<Ipv6Addr>, nhop: Ipv6Addr) -> BgpRib {
    let nhop = Vpnv6Nexthop { rd: rd(), nhop };
    let mut attr = attr(sid);
    attr.nexthop = Some(BgpNexthop::Vpnv6(nhop.clone()));
    BgpRib::new(
        99,
        "2.2.2.2".parse().unwrap(),
        typ,
        0,
        0,
        &attr,
        Some(Label::new(LABEL, 0, true)),
        Some(VpnNexthop::V6(nhop)),
        false,
    )
}

/// The next-hop and the label the neighbor `id` is sent `row` with.
fn sent(bgp: &mut Bgp, id: usize, row: &BgpRib) -> Option<(Ipv6Addr, u32)> {
    let prefix = "2001:db8:1::/64".parse().unwrap();
    with_top(bgp, |top, peers, _| {
        let peer = peers.get_mut_by_idx(id).unwrap();
        let (_, attrs) = route_update_ipv6(peer, &prefix, row, top, false)?;
        let label = vpnv6_service_label(row, &attrs).label;
        match attrs.nexthop {
            Some(BgpNexthop::Vpnv6(nh)) => Some((nh.nhop, label)),
            other => panic!("expected a VPNv6 next-hop, got {other:?}"),
        }
    })
}

/// VPNv6 follows the rules of VPNv4 (`vpnv4_enhe.rs`): our link-local for
/// the locator between two link-locals, and for another router's
/// link-local always. The label of an SRv6 route stays.
#[tokio::test]
async fn an_srv6_vpnv6_route_is_sent_with_our_end_of_the_session() {
    let (mut bgp, _rx) = bgp();
    let id = add_unnumbered_on(&mut bgp, LL, IFINDEX);
    let ours = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 9);
    let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let mut own = vpnv6_row(BgpRibType::Originated, Some(SID), LOCATOR);
    let mut relayed = vpnv6_row(BgpRibType::EBGP, Some(SID), LL);
    own.local_label = Some(1000);
    relayed.local_label = Some(1000);

    let local = |bgp: &mut Bgp, addr: Ipv6Addr, peer_type: PeerType| {
        let peer = bgp.peers.get_mut_by_idx(id).unwrap();
        peer.param.local_addr = Some((addr, 179).into());
        peer.peer_type = peer_type;
        peer.reflector_client = true;
    };
    local(&mut bgp, ours, PeerType::EBGP);
    assert_eq!(sent(&mut bgp, id, &own), Some((ours, LABEL)));
    assert_eq!(sent(&mut bgp, id, &relayed), Some((ours, LABEL)));

    local(&mut bgp, global, PeerType::EBGP);
    assert_eq!(sent(&mut bgp, id, &own), Some((LOCATOR, LABEL)));
    assert_eq!(sent(&mut bgp, id, &relayed), Some((global, LABEL)));

    local(&mut bgp, global, PeerType::IBGP);
    assert_eq!(sent(&mut bgp, id, &own), Some((LOCATOR, LABEL)));
    assert_eq!(sent(&mut bgp, id, &relayed), Some((global, LABEL)));
}

/// Without a SID our address needs our label, on an iBGP session too.
#[tokio::test]
async fn a_vpnv6_route_with_a_link_local_next_hop_needs_our_label() {
    let (mut bgp, _rx) = bgp();
    let id = add_unnumbered_on(&mut bgp, LL, IFINDEX);
    let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 9);
    let peer = bgp.peers.get_mut_by_idx(id).unwrap();
    peer.param.local_addr = Some((global, 179).into());
    peer.peer_type = PeerType::IBGP;
    let mut row = vpnv6_row(BgpRibType::EBGP, None, LL);
    assert_eq!(sent(&mut bgp, id, &row), None);
    row.local_label = Some(1000);
    assert_eq!(sent(&mut bgp, id, &row), Some((global, 1000)));
}
