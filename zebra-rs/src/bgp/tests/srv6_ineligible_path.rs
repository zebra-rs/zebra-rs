//! RFC 9252 §7: a path whose Prefix-SID attribute has SRv6 SIDs and not one
//! valid among them is not eligible for best path. Its UPDATE replaces the
//! neighbor's earlier path all the same, so that one goes too.
use super::evpn_vtep_tests::{bgp_with_rib, peer};
use super::*;
use bgp_packet::{
    CapMultiProtocol, Label, PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT2U,
    SRV6_BEHAVIOR_END_DT46, Srv6ServiceTlv, Srv6SidInfo, Srv6SidStructure, Vpnv4Nlri, Vpnv4Reach,
};

const PE: &str = "10.0.0.11";
const RD: &str = "65001:1";
const PREFIX: &str = "10.1.0.0/24";
const OPAQUE: u16 = 0xffff;
/// End.DT46 with NEXT-CSID.
const UDT46: u16 = 64;

/// A 32+16+16 structure with an argument length and a transposition.
fn st(argument_len: u8, transposition_len: u8, transposition_offset: u8) -> Srv6SidStructure {
    Srv6SidStructure {
        locator_block_len: 32,
        locator_node_len: 16,
        function_len: 16,
        argument_len,
        transposition_len,
        transposition_offset,
    }
}

fn info(sid: &str, behavior: u16, structure: Option<Srv6SidStructure>) -> Srv6SidInfo {
    Srv6SidInfo::new(sid.parse().unwrap(), 0, behavior, structure)
}

fn l3(sids: Vec<Srv6SidInfo>) -> PrefixSid {
    PrefixSid {
        tlvs: vec![PrefixSidTlv::Srv6L3Service(Srv6ServiceTlv {
            sids,
            ..Default::default()
        })],
    }
}

fn l2(sids: Vec<Srv6SidInfo>) -> PrefixSid {
    PrefixSid {
        tlvs: vec![PrefixSidTlv::Srv6L2Service(Srv6ServiceTlv {
            sids,
            ..Default::default()
        })],
    }
}

fn dt46(structure: Option<Srv6SidStructure>) -> PrefixSid {
    l3(vec![info(
        "fccc:ccc1:a1:e000::",
        SRV6_BEHAVIOR_END_DT46,
        structure,
    )])
}

/// A SID Structure over 128 bits.
fn oversized() -> Option<Srv6SidStructure> {
    Some(st(65, 0, 0))
}

fn negotiate(bgp: &mut Bgp, id: usize) {
    let peer = bgp.peers.get_mut_by_idx(id).unwrap();
    for (afi, safi) in [
        (Afi::Ip, Safi::Unicast),
        (Afi::Ip6, Safi::Unicast),
        (Afi::Ip, Safi::MplsVpn),
        (Afi::L2vpn, Safi::Evpn),
        (Afi::Ip, Safi::Mup),
    ] {
        let entry = peer
            .cap_map
            .entries
            .entry(CapMultiProtocol::new(&afi, &safi))
            .or_default();
        entry.send = true;
        entry.recv = true;
    }
}

fn receive(bgp: &mut Bgp, id: usize, mp: MpReachAttr, ps: PrefixSid) {
    receive_update(bgp, id, Vec::new(), Some(mp), with_sids(ps));
}

fn with_sids(ps: PrefixSid) -> BgpAttr {
    BgpAttr {
        prefix_sid: Some(ps),
        ..Default::default()
    }
}

fn v4_nlri() -> Ipv4Nlri {
    Ipv4Nlri {
        id: 0,
        prefix: PREFIX.parse().unwrap(),
    }
}

/// Receive an UPDATE with `classic` NLRI and `mp`, both with `attr`.
fn receive_update(
    bgp: &mut Bgp,
    id: usize,
    classic: Vec<Ipv4Nlri>,
    mp: Option<MpReachAttr>,
    attr: BgpAttr,
) {
    let mut packet = UpdatePacket::new();
    // The next hop the decoder leaves in the attributes.
    let nexthop = match &mp {
        Some(MpReachAttr::Vpnv4(r)) => Some(BgpNexthop::Vpnv4(r.nhop.clone())),
        Some(MpReachAttr::Evpn { nhop, .. }) => Some(BgpNexthop::Evpn(*nhop)),
        _ => Some(BgpNexthop::Ipv4(PE.parse().unwrap())),
    };
    packet.bgp_attr = Some(BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::new()),
        nexthop,
        ..attr
    });
    packet.ipv4_update = classic;
    packet.mp_update = mp;
    let mut top = BgpTop {
        router_id: &bgp.router_id,
        srv6_ipv6_export: None,
        local_rib: &mut bgp.local_rib,
        shard: &mut bgp.shard,
        tx: &bgp.tx,
        rib_client: &bgp.ctx.rib,
        attr_store: &mut bgp.attr_store,
        update_groups: &mut bgp.update_groups,
        interface_addrs: &bgp.interface_addrs,
        vrf_export: None,
        color_policy: None,
        flex_algo_routes: None,
        flex_algo_srv6_routes: None,
        vrf_import: None,
        nexthop_cache: None,
        vrf_transport_v4: None,
        vrf_transport_v6: None,
        as_sets_withdraw: false,
    };
    route_from_peer(id, packet, &mut top, &mut bgp.peers, None);
}

fn vpnv4() -> MpReachAttr {
    MpReachAttr::Vpnv4(Vpnv4Reach {
        snpa: 0,
        nhop: bgp_packet::Vpnv4Nexthop {
            rd: Default::default(),
            nhop: PE.parse().unwrap(),
        },
        updates: vec![Vpnv4Nlri {
            label: Label {
                label: 0xe0000 >> 4,
                exp: 0,
                bos: true,
            },
            rd: RD.parse().unwrap(),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: PREFIX.parse().unwrap(),
            },
        }],
    })
}

fn evpn(updates: Vec<EvpnRoute>) -> MpReachAttr {
    MpReachAttr::Evpn {
        snpa: 0,
        nhop: PE.parse().unwrap(),
        updates,
    }
}

fn mac(label: u32) -> EvpnRoute {
    mac_labels(label, None)
}

fn mac_labels(label: u32, label2: Option<u32>) -> EvpnRoute {
    EvpnRoute::Mac(bgp_packet::EvpnMac {
        label2,
        ip: None,
        id: 0,
        rd: RD.parse().unwrap(),
        esi: ZERO_ESI,
        ether_tag: 0,
        mac: [2, 0, 0, 0, 1, 1],
        vni: label,
    })
}

fn evpn_mac() -> MpReachAttr {
    evpn(vec![mac(EVPN_SRV6_IMPLICIT_NULL)])
}

fn imet() -> EvpnRoute {
    EvpnRoute::Multicast(bgp_packet::EvpnMulticast {
        id: 0,
        rd: RD.parse().unwrap(),
        ether_tag: 0,
        addr: PE.parse().unwrap(),
    })
}

fn ethernet_ad(ether_tag: u32, label: u32) -> EvpnRoute {
    EvpnRoute::EthernetAd(bgp_packet::EvpnEthernetAd {
        id: 0,
        rd: RD.parse().unwrap(),
        esi: [1; 10],
        ether_tag,
        label,
    })
}

fn ipv6() -> MpReachAttr {
    MpReachAttr::Ipv6 {
        snpa: 0,
        nhop: "2001:db8::11".parse().unwrap(),
        updates: vec![Ipv6Nlri {
            id: 0,
            prefix: "2001:db8:1::/48".parse().unwrap(),
        }],
    }
}

fn mup() -> MpReachAttr {
    MpReachAttr::Mup {
        afi: Afi::Ip,
        snpa: 0,
        nhop: "2001:db8::11".parse().unwrap(),
        updates: vec![MupRoute::Isd {
            id: 0,
            arch: MupArchitectureType::Gpp5g,
            rd: RD.parse().unwrap(),
            prefix: "20.0.3.0/24".parse().unwrap(),
        }],
    }
}

/// Every path in the Loc-RIB, of the families here.
fn rows(bgp: &Bgp) -> usize {
    let vpn: usize = bgp
        .shard
        .v4vpn
        .values()
        .map(|t| t.candidates(PREFIX.parse().unwrap()).len())
        .sum();
    let v6 = bgp
        .shard
        .v6
        .candidates("2001:db8:1::/48".parse().unwrap())
        .len();
    let evpn: usize = bgp
        .local_rib
        .evpn
        .values()
        .flat_map(|t| t.cands.values())
        .map(Vec::len)
        .sum();
    let mup: usize = bgp
        .local_rib
        .mup
        .values()
        .flat_map(|t| t.cands.values())
        .map(Vec::len)
        .sum();
    let v4 = bgp.shard.v4.candidates(PREFIX.parse().unwrap()).len();
    vpn + v4 + v6 + evpn + mup
}

/// Paths left after a valid SID, then the same route with `ps`.
fn left_after(mp: fn() -> MpReachAttr, valid: PrefixSid, ps: PrefixSid) -> usize {
    let (mut bgp, _rib) = bgp_with_rib();
    let (id, _rx) = peer(&mut bgp, PE, false);
    negotiate(&mut bgp, id);
    receive(&mut bgp, id, mp(), valid);
    assert_eq!(rows(&bgp), 1, "the valid path is in");
    receive(&mut bgp, id, mp(), ps);
    rows(&bgp)
}

/// An L3VPN path: over 128 bits, a transposition past the SID's own parts or
/// wider than the label, an argument on an unrecognized behavior or on one
/// that takes none.
#[tokio::test]
async fn an_l3vpn_path_with_no_valid_sid_is_withdrawn() {
    let bad = [
        dt46(oversized()),
        dt46(Some(st(0, 16, 56))),
        dt46(Some(st(0, 24, 40))),
        dt46(Some(st(48, 0, 0))),
        dt46(Some(st(48, 16, 48))),
        l3(vec![info(
            "fccc:ccc1:a1:e000::",
            OPAQUE,
            Some(st(16, 0, 0)),
        )]),
    ];
    for ps in bad {
        assert_eq!(left_after(vpnv4, dt46(None), ps.clone()), 0, "{ps:?}");
    }
}

/// What a valid sender sends stays: a transposed Function that ends where
/// the SID's parts end, as in the RFC's own example, no structure, an
/// unrecognized behavior without an argument, a micro-SID with one.
#[tokio::test]
async fn an_l3vpn_path_with_a_valid_sid_stays() {
    let good = [
        dt46(Some(st(0, 16, 48))),
        dt46(Some(st(0, 0, 0))),
        l3(vec![info("fccc:ccc1:a1:e000::", OPAQUE, Some(st(0, 0, 0)))]),
        l3(vec![info("fccc:ccc1:a1:e000::", OPAQUE, None)]),
        l3(vec![info("fccc:ccc1:a1:e000::", UDT46, Some(st(64, 0, 0)))]),
        l3(vec![info("fccc:ccc1:a1:e000::", UDT46, Some(st(0, 0, 0)))]),
        // One valid SID is enough.
        l3(vec![
            info("fccc:ccc1:a1:e001::", OPAQUE, Some(st(16, 0, 0))),
            info("fccc:ccc1:a1:e000::", SRV6_BEHAVIOR_END_DT46, None),
        ]),
    ];
    for ps in good {
        assert_eq!(left_after(vpnv4, dt46(None), ps.clone()), 1, "{ps:?}");
    }
}

/// An EVPN label field has 24 bits, all of which may be transposed.
#[tokio::test]
async fn an_evpn_path_with_no_valid_sid_is_withdrawn() {
    let dt2u = |st| {
        l2(vec![info(
            "fccc:ccc1:a1:e000::",
            SRV6_BEHAVIOR_END_DT2U,
            st,
        )])
    };
    let wide = |len| Srv6SidStructure {
        function_len: 32,
        ..st(0, len, 48)
    };
    assert_eq!(left_after(evpn_mac, dt2u(None), dt2u(oversized())), 0);
    assert_eq!(left_after(evpn_mac, dt2u(None), dt2u(Some(wide(25)))), 0);
    assert_eq!(left_after(evpn_mac, dt2u(None), dt2u(Some(wide(24)))), 1);
}

/// An IPv6 unicast route has no label to transpose into.
#[tokio::test]
async fn an_ipv6_path_with_a_transposed_sid_is_withdrawn() {
    assert_eq!(left_after(ipv6, dt46(None), dt46(Some(st(0, 16, 48)))), 0);
    assert_eq!(left_after(ipv6, dt46(None), dt46(Some(st(0, 0, 0)))), 1);
}

/// RFC 9252 does not define MUP (SAFI 85), whose GTP SIDs have arguments.
#[tokio::test]
async fn a_mup_path_is_not_judged() {
    const END_M_GTP4_E: u16 = 72;
    let ps = l3(vec![info(
        "fccc:ccc1:a1:e000::",
        END_M_GTP4_E,
        Some(st(40, 0, 0)),
    )]);
    assert_eq!(left_after(mup, dt46(None), ps), 1);
}

const BAD: &str = "fccc:ccc1:b1::";
const OWN: &str = "fccc:ccc1:a1:e000::";

fn own() -> std::net::Ipv6Addr {
    OWN.parse().unwrap()
}

/// The one path a neighbor's UPDATE leaves in the Loc-RIB.
fn received(mp: MpReachAttr, attr: BgpAttr) -> BgpRib {
    let (mut bgp, _rib) = bgp_with_rib();
    let (id, _rx) = peer(&mut bgp, PE, false);
    negotiate(&mut bgp, id);
    receive_update(&mut bgp, id, Vec::new(), Some(mp), attr);
    assert_eq!(rows(&bgp), 1);
    only_row(&bgp)
}

fn only_row(bgp: &Bgp) -> BgpRib {
    let v4: Ipv4Net = PREFIX.parse().unwrap();
    let vpn = bgp.shard.v4vpn.values().flat_map(|t| t.candidates(v4));
    let v6 = "2001:db8:1::/48".parse().unwrap();
    let evpn = bgp.local_rib.evpn.values().flat_map(|t| t.cands.values());
    let mup = bgp.local_rib.mup.values().flat_map(|t| t.cands.values());
    vpn.chain(bgp.shard.v4.candidates(v4))
        .chain(bgp.shard.v6.candidates(v6))
        .chain(evpn.flatten())
        .chain(mup.flatten())
        .next()
        .expect("a path")
        .clone()
}

fn target(rib: &BgpRib) -> Option<IpAddr> {
    crate::bgp::nht::nht_target(&rib.attr)
}

/// The invalid SID is passed on, and taken out of the copy a VRF imports.
#[tokio::test]
async fn a_vrf_import_drops_the_invalid_sid_beside_a_valid_one() {
    let ps = l3(vec![
        info(BAD, SRV6_BEHAVIOR_END_DT46, oversized()),
        info(OWN, SRV6_BEHAVIOR_END_DT46, None),
    ]);
    let rib = received(vpnv4(), with_sids(ps));
    let count = |attr: &BgpAttr| match &attr.prefix_sid.as_ref().unwrap().tlvs[0] {
        PrefixSidTlv::Srv6L3Service(svc) => svc.sids.len(),
        _ => 0,
    };
    let mut attr = (*rib.attr).clone();
    assert_eq!(count(&attr), 2);
    crate::bgp::vrf::inst::untranspose_import_sid(&mut attr, crate::bgp::vrf::ImportSource::Vpn, 0);
    assert_eq!(count(&attr), 1);
    assert_eq!(
        attr.srv6_l3_sids().collect::<Vec<_>>(),
        [(own(), SRV6_BEHAVIOR_END_DT46)]
    );
}

/// An EVPN SID is judged as it arrived. Put back together from the label
/// first, its structure no longer says that the transposed part was out of
/// place, and the wrong SID passes for a whole one.
#[tokio::test]
async fn an_evpn_route_uses_its_valid_sid() {
    use bgp_packet::SRV6_BEHAVIOR_END_DX2;
    for behavior in [SRV6_BEHAVIOR_END_DT2U, SRV6_BEHAVIOR_END_DX2, OPAQUE] {
        for bad in [oversized(), Some(st(0, 16, 56)), Some(st(0, 25, 39))] {
            let ps = l2(vec![info(BAD, behavior, bad), info(OWN, behavior, None)]);
            let rib = received(evpn(vec![ethernet_ad(0, 0xe00000)]), with_sids(ps));
            let got = if behavior == SRV6_BEHAVIOR_END_DX2 {
                evpn_vpws_sid(&rib)
            } else {
                evpn_srv6_sid(&rib, SRV6_BEHAVIOR_END_DT2U)
            };
            assert_eq!(got, Some(own()), "{behavior} {bad:?}");
        }
    }
}

/// An IPv6 unicast path is encapsulated toward its valid SID, and follows
/// the reachability of that one. A transposed SID is not valid there.
#[tokio::test]
async fn an_ipv6_path_uses_and_tracks_its_valid_sid() {
    for bad in [oversized(), Some(st(0, 16, 48))] {
        let ps = l3(vec![
            info(BAD, SRV6_BEHAVIOR_END_DT46, bad),
            info(OWN, SRV6_BEHAVIOR_END_DT46, None),
        ]);
        let rib = received(ipv6(), with_sids(ps));
        let entry = select_fib_entry_v6(&rib, None, None).expect("an entry");
        let rib::Nexthop::Uni(uni) = entry.nexthop else {
            panic!("one next hop");
        };
        assert_eq!(uni.segs, [own()], "{bad:?}");
        assert_eq!(target(&rib), Some(own().into()), "{bad:?}");
    }
}

/// A link-local path stays plain, pinned to its interface, when the only SID
/// that could serve IPv6 is not valid.
#[tokio::test]
async fn a_link_local_ipv6_path_is_pinned_when_its_ipv6_sid_is_not_valid() {
    let ps = l3(vec![
        info(BAD, SRV6_BEHAVIOR_END_DT46, oversized()),
        info(OWN, bgp_packet::SRV6_BEHAVIOR_END_DT4, None),
    ]);
    let mut attr = (*received(ipv6(), with_sids(ps)).attr).clone();
    let nh: Ipv6Addr = "fe80::11".parse().unwrap();
    attr.nexthop = Some(BgpNexthop::Ipv6(nh));
    assert_eq!(v6_link_local_egress(&attr, Some(7)), Some((nh, 7)));
}

/// A VPN path tracks the SID its VRF copy uses. The label has 20 bits, and
/// that holds after an inbound `set next-hop`, which leaves the path with
/// the next hop of a plain route.
#[tokio::test]
async fn a_vpn_path_tracks_its_valid_sid() {
    let after = |first| {
        let ps = l3(vec![
            info(BAD, SRV6_BEHAVIOR_END_DT46, first),
            info(OWN, SRV6_BEHAVIOR_END_DT46, None),
        ]);
        let mut rib = received(vpnv4(), with_sids(ps));
        let first = target(&rib);
        let mut attr = (*rib.attr).clone();
        attr.nexthop = Some(BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, 1)));
        rib.attr = Arc::new(attr);
        assert_eq!(target(&rib), first);
        first.unwrap()
    };
    for len in 21..=24 {
        assert_eq!(after(Some(st(0, len, 40))), IpAddr::V6(own()), "{len}");
    }
    assert_eq!(after(oversized()), IpAddr::V6(own()));
    // A Function in the label is a valid SID on a VPN route.
    assert_eq!(after(Some(st(0, 16, 48))), BAD.parse::<IpAddr>().unwrap());
}

/// An IPv4 unicast path has no label either, however its NLRI came.
#[tokio::test]
async fn an_ipv4_path_tracks_its_valid_sid() {
    let ps = l3(vec![
        info(BAD, SRV6_BEHAVIOR_END_DT46, Some(st(0, 16, 48))),
        info(OWN, SRV6_BEHAVIOR_END_DT46, None),
    ]);
    let mp = MpReachAttr::Ipv4 {
        snpa: 0,
        nhop: PE.parse().unwrap(),
        updates: vec![v4_nlri()],
    };
    assert_eq!(
        target(&received(mp, with_sids(ps.clone()))),
        Some(own().into())
    );
    let (mut bgp, _rib) = bgp_with_rib();
    let (id, _rx) = peer(&mut bgp, PE, false);
    negotiate(&mut bgp, id);
    receive_update(&mut bgp, id, vec![v4_nlri()], None, with_sids(ps));
    assert_eq!(target(&only_row(&bgp)), Some(own().into()));
}

/// The SIDs of a MUP path are not judged: it tracks its first one.
#[tokio::test]
async fn a_mup_path_tracks_its_first_sid() {
    let ps = l3(vec![
        info(BAD, 72, Some(st(40, 0, 0))),
        info(OWN, SRV6_BEHAVIOR_END_DT46, None),
    ]);
    let rib = received(mup(), with_sids(ps));
    assert_eq!(target(&rib), Some(BAD.parse().unwrap()));
}

/// A label field is not read as a Function for a SID that is not valid.
/// Label1 of a sender that puts the VNI there names the bridge domain, not
/// the route target.
#[tokio::test]
async fn an_invalid_sid_does_not_hide_the_vni_in_the_label() {
    const VNI: u32 = 500;
    let attr = |first| BgpAttr {
        ecom: Some(ExtCommunity::from([
            evpn_route_target(65000, 100),
            evpn_encap_vxlan(),
        ])),
        ..with_sids(l2(vec![
            info(BAD, SRV6_BEHAVIOR_END_DT2U, first),
            info(OWN, SRV6_BEHAVIOR_END_DT2U, None),
        ]))
    };
    let bad = received(evpn(vec![mac(VNI)]), attr(Some(st(0, 16, 56))));
    assert!(evpn_label_names_service(&bad.attr, VNI));
    assert_eq!(evpn_vni_of(&mac(VNI), &bad.attr), Some(VNI));
    assert_eq!(macip_kernel_vni(&bad), Some(VNI));
    let good = received(evpn(vec![mac(VNI)]), attr(Some(st(0, 16, 48))));
    assert_eq!(macip_kernel_vni(&good), Some(100));
}

/// A route that only its L3 SID keeps eligible is still an SRv6 one: its
/// label field, a Function, is no MPLS label and no VNI.
#[tokio::test]
async fn a_route_without_a_valid_l2_sid_does_not_become_an_mpls_one() {
    let mut ps = l2(vec![info(BAD, SRV6_BEHAVIOR_END_DT2U, Some(st(0, 16, 56)))]);
    ps.tlvs
        .extend(l3(vec![info(OWN, SRV6_BEHAVIOR_END_DT46, None)]).tlvs);
    let rib = received(evpn(vec![mac(0xe00000)]), with_sids(ps));
    assert_eq!(evpn_srv6_sid(&rib, SRV6_BEHAVIOR_END_DT2U), None);
    assert_eq!(evpn_mpls_label(&rib), None);
    assert!(!evpn_label_names_service(&rib.attr, 0xe00000));
}

/// Label1 of a Type-2 is of its L2 SID and Label2 of its L3 SID (RFC 9252
/// §6.2). Without Label2 a transposed L3 SID is not valid, whatever Label1
/// has. With it, each SID is put together from its own label.
#[tokio::test]
async fn an_l3_sid_of_a_type2_is_transposed_into_label2() {
    const L3: &str = "fccc:ccc1:c1::";
    let function = Some(st(0, 16, 48));
    let mixed = |l2_st| {
        let mut ps = l2(vec![info(BAD, SRV6_BEHAVIOR_END_DT2U, l2_st)]);
        ps.tlvs
            .extend(l3(vec![info(L3, SRV6_BEHAVIOR_END_DT46, function)]).tlvs);
        ps
    };
    let usable = |rib: &BgpRib| {
        let ps = evpn_srv6_prefix_sid(rib).unwrap().into_owned();
        let l3 = with_sids(ps).srv6_l3_sids().next();
        (
            evpn_srv6_sid(rib, SRV6_BEHAVIOR_END_DT2U).map(|s| s.to_string()),
            l3.map(|(s, _)| s.to_string()),
        )
    };
    let whole = |s: &str| Some(s.to_string());
    let (e000, e001) = (0xe00000, 0xe00100);
    let one = |label2, ps| received(evpn(vec![mac_labels(e000, label2)]), with_sids(ps));

    // Neither SID is valid: no path. The L3 one is, with Label2.
    let (mut bgp, _rib) = bgp_with_rib();
    let (id, _rx) = peer(&mut bgp, PE, false);
    negotiate(&mut bgp, id);
    receive(&mut bgp, id, evpn_mac(), l2(vec![info(BAD, OPAQUE, None)]));
    let mp = || evpn(vec![mac(e000)]);
    receive(&mut bgp, id, mp(), mixed(oversized()));
    assert_eq!(rows(&bgp), 0);
    let rib = one(Some(e001), mixed(oversized()));
    assert_eq!(usable(&rib), (None, whole("fccc:ccc1:c1:e001::")));

    // A valid L2 SID keeps the path, and not the L3 SID.
    let rib = one(None, mixed(function));
    assert_eq!(usable(&rib), (whole("fccc:ccc1:b1:e000::"), None));
    assert_eq!(target(&rib), Some(PE.parse().unwrap()));
    let rib = one(Some(e001), mixed(function));
    assert_eq!(
        usable(&rib),
        (whole("fccc:ccc1:b1:e000::"), whole("fccc:ccc1:c1:e001::"))
    );
}

/// The label of a VPN route or of a Type-5 is of its L3 SID, that of a
/// Type-1 of its L2 SID. A SID of the other service has no field.
#[tokio::test]
async fn a_label_field_is_of_one_service() {
    let prefix = || {
        evpn(vec![EvpnRoute::Prefix(bgp_packet::EvpnIpPrefix {
            id: 0,
            rd: RD.parse().unwrap(),
            esi: ZERO_ESI,
            ether_tag: 0,
            prefix: PREFIX.parse().unwrap(),
            gw: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            label: 0xe00000,
        })])
    };
    let transposed = |behavior| vec![info(BAD, behavior, Some(st(0, 16, 48)))];
    let l2_sid = || l2(transposed(SRV6_BEHAVIOR_END_DT2U));
    let l3_sid = || l3(transposed(SRV6_BEHAVIOR_END_DT46));
    let ad = || evpn(vec![ethernet_ad(0, 0xe00000)]);
    for (mp, valid, other) in [
        (vpnv4 as fn() -> MpReachAttr, l3_sid(), l2_sid()),
        (prefix, l3_sid(), l2_sid()),
        (ad, l2_sid(), l3_sid()),
    ] {
        assert_eq!(left_after(mp, valid.clone(), valid.clone()), 1);
        assert_eq!(left_after(mp, valid, other), 0);
    }
}

fn dt2m(structure: Option<Srv6SidStructure>) -> PrefixSid {
    l2(vec![info(
        "fccc:ccc1:a1::",
        bgp_packet::SRV6_BEHAVIOR_END_DT2M,
        structure,
    )])
}

fn pmsi(tunnel_type: u8) -> PmsiTunnel {
    PmsiTunnel {
        flags: 0,
        tunnel_type,
        vni: 0xe00000,
        endpoint: PE.parse().unwrap(),
        tree_id: None,
    }
}

/// The label of an IMET is that of an ingress-replication tunnel. Without
/// one there is no field for a transposed Function, and the locator alone
/// is not the SID. Another route of the same UPDATE has its own label.
#[tokio::test]
async fn an_imet_without_a_label_field_cannot_have_a_transposed_sid() {
    let transposed = || dt2m(Some(st(0, 16, 48)));
    for (tunnel, imets) in [
        (Some(PmsiTunnel::TUNNEL_INGRESS_REPLICATION), 1),
        (Some(PmsiTunnel::TUNNEL_ASSISTED_REPLICATION), 0),
        (Some(PmsiTunnel::TUNNEL_SRV6_P2MP), 0),
        (None, 0),
    ] {
        let (mut bgp, _rib) = bgp_with_rib();
        let (id, _rx) = peer(&mut bgp, PE, false);
        negotiate(&mut bgp, id);
        let attr = |ps| BgpAttr {
            pmsi_tunnel: tunnel.map(pmsi),
            ..with_sids(ps)
        };
        let send = |bgp: &mut Bgp, routes, ps| {
            receive_update(bgp, id, Vec::new(), Some(evpn(routes)), attr(ps));
        };
        send(&mut bgp, vec![imet()], dt2m(None));
        assert_eq!(rows(&bgp), 1, "a whole SID, {tunnel:?}");
        send(&mut bgp, vec![imet(), mac(0xe00000)], transposed());
        assert_eq!(rows(&bgp), imets + 1, "{tunnel:?}");
        let faults = &bgp.peers.get_by_idx(id).unwrap().update_faults;
        assert_eq!(faults.treat_as_withdraw_prefixes, 1 - imets as u32);
        if imets == 1 {
            send(&mut bgp, vec![imet()], transposed());
            let imet = EvpnPrefix::from_route(&imet()).1;
            let table = bgp.local_rib.evpn.values().next().unwrap();
            assert_eq!(
                evpn_srv6_sid(&table.cands[&imet][0], bgp_packet::SRV6_BEHAVIOR_END_DT2M),
                Some(own())
            );
        }
    }
}

/// A per-ES A-D transposes its argument into the label of an extended
/// community, not into its own, so it needs one. A per-EVI A-D does not.
#[tokio::test]
async fn a_per_es_ad_transposes_into_its_esi_label() {
    let count = |tag, ecom: Option<ExtCommunityValue>| {
        let (mut bgp, _rib) = bgp_with_rib();
        let (id, _rx) = peer(&mut bgp, PE, false);
        negotiate(&mut bgp, id);
        let attr = BgpAttr {
            ecom: ecom.map(|v| ExtCommunity::from([v])),
            ..with_sids(dt2m(Some(st(16, 16, 64))))
        };
        let mp = evpn(vec![ethernet_ad(tag, 0)]);
        receive_update(&mut bgp, id, Vec::new(), Some(mp), attr);
        rows(&bgp)
    };
    let esi_label = ExtCommunityValue::esi_label(false, 0x100);
    assert_eq!(count(MAX_ET, Some(esi_label)), 1);
    assert_eq!(count(MAX_ET, None), 0);
    assert_eq!(count(0, None), 1);
}

/// The SID of a per-ES A-D is put together from all 24 bits of that
/// community, not from the label of the route, and an ESI Label comes before
/// an E-Tree one. That of a per-EVI A-D is put together from its label.
#[tokio::test]
async fn the_sid_of_a_per_es_ad_has_the_argument_of_its_community() {
    let esi_label = |field: u32| {
        let mut ec = ExtCommunityValue::esi_label(false, 0);
        ec.val[3..6].copy_from_slice(&field.to_be_bytes()[1..]);
        ec
    };
    let etree = |field| ExtCommunityValue::from(bgp_packet::EtreeEc { flags: 0, field });
    let shown = |tag, ecom: Vec<ExtCommunityValue>| {
        let attr = BgpAttr {
            ecom: Some(ExtCommunity::from_iter(ecom)),
            ..with_sids(dt2m(Some(st(24, 24, 64))))
        };
        let rib = received(evpn(vec![ethernet_ad(tag, 0x123456)]), attr);
        let prefix = EvpnPrefix::EthernetAd {
            esi: [1; 10],
            eth_tag: tag,
        };
        let shown = crate::bgp::show::evpn_attr_shown(&prefix, &rib);
        shown.srv6_l2_sid().unwrap().0.to_string()
    };
    let (own, community) = ("fccc:ccc1:a1:0:1234:5600::", "fccc:ccc1:a1:0:abcd:ef00::");
    assert_eq!(shown(MAX_ET, vec![esi_label(0xabcdef)]), community);
    assert_eq!(shown(MAX_ET, vec![etree(0xabcdef)]), community);
    let both = vec![etree(0x111111), esi_label(0xabcdef)];
    assert_eq!(shown(MAX_ET, both), community);
    assert_eq!(shown(0, vec![esi_label(0xabcdef)]), own);
}

/// NLRI of the UPDATE itself, not of an MP_REACH_NLRI, are replaced and
/// withdrawn the same way.
#[tokio::test]
async fn a_classic_ipv4_path_with_no_valid_sid_is_withdrawn() {
    let (mut bgp, _rib) = bgp_with_rib();
    let (id, _rx) = peer(&mut bgp, PE, false);
    negotiate(&mut bgp, id);
    receive_update(&mut bgp, id, vec![v4_nlri()], None, with_sids(dt46(None)));
    assert_eq!(rows(&bgp), 1);
    let bad = with_sids(dt46(oversized()));
    receive_update(&mut bgp, id, vec![v4_nlri()], None, bad);
    assert_eq!(rows(&bgp), 0);
    let faults = &bgp.peers.get_by_idx(id).unwrap().update_faults;
    assert_eq!(faults.treat_as_withdraw_prefixes, 1);
}

/// One attribute for a plain IPv4 route and a VPNv4 one: a transposed SID is
/// valid on the VPN route alone, which stays.
#[tokio::test]
async fn a_shared_sid_is_judged_for_each_family() {
    let (mut bgp, _rib) = bgp_with_rib();
    let (id, _rx) = peer(&mut bgp, PE, false);
    negotiate(&mut bgp, id);
    let both = |bgp: &mut Bgp, ps| {
        receive_update(bgp, id, vec![v4_nlri()], Some(vpnv4()), with_sids(ps));
    };
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    both(&mut bgp, dt46(None));
    assert_eq!(rows(&bgp), 2);
    both(&mut bgp, dt46(Some(st(0, 16, 48))));
    assert_eq!(rows(&bgp), 1);
    assert!(bgp.shard.v4.candidates(prefix).is_empty());
    let faults = &bgp.peers.get_by_idx(id).unwrap().update_faults;
    assert_eq!(faults.treat_as_withdraw_updates, 1);
    assert_eq!(faults.treat_as_withdraw_prefixes, 1);
}

/// `srv6_behavior_recognized` lists the codepoints the IS-IS codec names
/// and the NEXT-CSID service ones.
#[test]
fn recognized_behaviors_are_the_ones_with_a_name() {
    for b in 0..=u16::MAX {
        let named = !matches!(
            isis_packet::srv6::Behavior::from(bgp_packet::srv6_behavior_base(b)),
            isis_packet::srv6::Behavior::Resv(_)
        );
        assert_eq!(bgp_packet::srv6_behavior_recognized(b), named, "{b}");
    }
}

/// An argument is for End.DT2M and the compressed-SID flavors, by the names
/// of the IS-IS codec.
#[test]
fn behaviors_that_take_an_argument() {
    for b in 0..=u16::MAX {
        let base = bgp_packet::srv6_behavior_base(b);
        let name = format!("{:?}", isis_packet::srv6::Behavior::from(base));
        let takes = b == bgp_packet::SRV6_BEHAVIOR_END_DT2M
            || b != base
            || name.contains("CSID")
            || name.starts_with("EndRep")
            || name.starts_with("EndXRep");
        assert_eq!(
            bgp_packet::srv6_behavior_takes_argument(b),
            takes,
            "{b} {name}"
        );
    }
}
