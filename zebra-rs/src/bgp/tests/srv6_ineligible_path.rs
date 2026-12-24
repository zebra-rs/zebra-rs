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
    let mut packet = UpdatePacket::new();
    packet.bgp_attr = Some(BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::new()),
        prefix_sid: Some(ps),
        ..Default::default()
    });
    packet.mp_update = Some(mp);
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

fn evpn_mac() -> MpReachAttr {
    MpReachAttr::Evpn {
        snpa: 0,
        nhop: PE.parse().unwrap(),
        updates: vec![EvpnRoute::Mac(bgp_packet::EvpnMac {
            label2: None,
            ip: None,
            id: 0,
            rd: RD.parse().unwrap(),
            esi: ZERO_ESI,
            ether_tag: 0,
            mac: [2, 0, 0, 0, 1, 1],
            vni: EVPN_SRV6_IMPLICIT_NULL,
        })],
    }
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
    vpn + v6 + evpn + mup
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
/// wider than the label, an argument on an unrecognized behavior.
#[tokio::test]
async fn an_l3vpn_path_with_no_valid_sid_is_withdrawn() {
    let bad = [
        dt46(oversized()),
        dt46(Some(st(0, 16, 56))),
        dt46(Some(st(0, 24, 40))),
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
/// unrecognized behavior without an argument.
#[tokio::test]
async fn an_l3vpn_path_with_a_valid_sid_stays() {
    let good = [
        dt46(Some(st(0, 16, 48))),
        dt46(Some(st(0, 0, 0))),
        l3(vec![info("fccc:ccc1:a1:e000::", OPAQUE, Some(st(0, 0, 0)))]),
        l3(vec![info("fccc:ccc1:a1:e000::", OPAQUE, None)]),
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

/// Of a valid SID and an invalid one the services use the valid one: on the
/// VRF's copy of a VPN route, and for a MAC.
#[test]
fn an_invalid_sid_beside_a_valid_one_is_not_used() {
    const BAD: &str = "fccc:ccc1:a1:e00f::";
    const OWN: &str = "fccc:ccc1:a1:e000::";
    let mut attr = BgpAttr {
        prefix_sid: Some(l3(vec![
            info(BAD, SRV6_BEHAVIOR_END_DT46, oversized()),
            info(OWN, SRV6_BEHAVIOR_END_DT46, None),
        ])),
        ..Default::default()
    };
    crate::bgp::vrf::inst::untranspose_import_sid(&mut attr, crate::bgp::vrf::ImportSource::Vpn, 0);
    assert_eq!(
        attr.srv6_l3_sids().collect::<Vec<_>>(),
        [(OWN.parse().unwrap(), SRV6_BEHAVIOR_END_DT46)]
    );
    let ps = l2(vec![
        info(BAD, SRV6_BEHAVIOR_END_DT2U, oversized()),
        info(OWN, SRV6_BEHAVIOR_END_DT2U, None),
    ]);
    assert_eq!(
        l2_sid_info(&ps, SRV6_BEHAVIOR_END_DT2U).map(|(sid, _)| sid),
        Some(OWN.parse().unwrap())
    );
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
