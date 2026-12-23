//! EVPN routes whose SRv6 L2 Service SID has a behavior zebra-rs does not
//! know. RFC 9252 §3.1: it is not invalid, the originator chose it, and the
//! ingress encapsulates toward the SID all the same. §3.2.1: except with an
//! argument (a non-zero AL), which makes the SID one to ignore.
use super::evpn_vtep_tests::{bgp_with_rib, feed_evpn, mpls_imet_route, peer};
use super::*;
use bgp_packet::{
    PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT2M, SRV6_BEHAVIOR_END_DT2U,
    SRV6_BEHAVIOR_END_DT46, SRV6_BEHAVIOR_END_DX2V, Srv6ServiceTlv, Srv6SidInfo, Srv6SidStructure,
};
use std::net::Ipv6Addr;

const PE: &str = "10.0.0.11";
const VNI: u32 = 100;
/// The opaque behavior (RFC 8986 §10.2), which hides the real one.
const OPAQUE: u16 = 0xffff;
/// End.DT2U with REPLACE-CSID (RFC 9800).
const DT2U_REPLACE: u16 = 123;

fn sid(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// One L2 Service TLV with a whole SID per `(SID, behavior, AL)`; no SID
/// Structure for an AL of `None`.
fn l2_sids(sids: &[(&str, u16, Option<u8>)]) -> PrefixSid {
    PrefixSid {
        tlvs: vec![PrefixSidTlv::Srv6L2Service(Srv6ServiceTlv {
            sids: sids
                .iter()
                .map(|(s, behavior, arg)| {
                    let st = arg.map(|argument_len| Srv6SidStructure {
                        locator_block_len: 32,
                        locator_node_len: 16,
                        function_len: 16,
                        argument_len,
                        transposition_len: 0,
                        transposition_offset: 0,
                    });
                    Srv6SidInfo::new(sid(s), 0, *behavior, st)
                })
                .collect(),
            ..Default::default()
        })],
    }
}

fn received(ps: PrefixSid) -> BgpRib {
    let attr = BgpAttr {
        prefix_sid: Some(ps),
        nexthop: Some(BgpNexthop::Evpn(PE.parse().unwrap())),
        ..Default::default()
    };
    BgpRib::new(
        1,
        Ipv4Addr::new(10, 0, 0, 1),
        BgpRibType::IBGP,
        0,
        0,
        &attr,
        Some(bgp_packet::Label {
            label: EVPN_SRV6_IMPLICIT_NULL,
            exp: 0,
            bos: true,
        }),
        None,
        false,
    )
}

/// The SRv6 SID of each MAC install a Type-2 with `ps` makes.
fn mac_sids(ps: PrefixSid) -> Vec<Option<Ipv6Addr>> {
    let (mut bgp, mut rib) = bgp_with_rib();
    let (from, _rx) = peer(&mut bgp, PE, false);
    let (_, mut attr) = mpls_imet_route(PE, 0);
    attr.pmsi_tunnel = None;
    attr.prefix_sid = Some(ps);
    let route = EvpnRoute::Mac(bgp_packet::EvpnMac {
        label2: None,
        ip: None,
        id: 0,
        rd: rd_from_router_id_vni(PE.parse().unwrap(), VNI).unwrap(),
        esi: ZERO_ESI,
        ether_tag: 0,
        mac: [2, 0, 0, 0, 1, 1],
        vni: EVPN_SRV6_IMPLICIT_NULL,
    });
    feed_evpn(&mut bgp, from, route, Some(attr));
    let mut out = Vec::new();
    while let Ok(inbound) = rib.try_recv() {
        if let rib::Message::EvpnMacAdd(mac) = inbound.msg {
            out.push(mac.srv6_sid);
        }
    }
    out
}

/// A MAC goes to the SID of an unrecognized behavior with no argument, with
/// a SID Structure or without one.
#[tokio::test]
async fn an_unrecognized_behavior_installs_the_mac_over_srv6() {
    const S: &str = "fccc:ccc1:a1:e000::";
    for (behavior, arg) in [(OPAQUE, None), (OPAQUE, Some(0)), (DT2U_REPLACE, Some(0))] {
        assert_eq!(
            mac_sids(l2_sids(&[(S, behavior, arg)])),
            [Some(sid(S))],
            "behavior {behavior}, AL {arg:?}"
        );
    }
}

/// An argument on an unrecognized behavior cannot be validated: the SID is
/// ignored. So is one whose behavior is known and is not this route's.
#[tokio::test]
async fn an_argument_or_another_service_is_no_mac_sid() {
    const S: &str = "fccc:ccc1:a1:e000::";
    for (behavior, arg) in [
        (OPAQUE, Some(16)),
        (DT2U_REPLACE, Some(16)),
        (SRV6_BEHAVIOR_END_DT2M, Some(0)),
        (SRV6_BEHAVIOR_END_DT46, None),
    ] {
        assert!(
            !mac_sids(l2_sids(&[(S, behavior, arg)])).contains(&Some(sid(S))),
            "behavior {behavior}, AL {arg:?}"
        );
    }
}

/// The SID with the route's own behavior wins over an unrecognized one, in
/// either order. For VPWS that holds for End.DX2V as for End.DX2.
#[test]
fn a_known_behavior_wins_over_an_unrecognized_one() {
    const OTHER: &str = "fccc:ccc1:a1:e00f::";
    const OWN: &str = "fccc:ccc1:a1:e002::";
    for behavior in [SRV6_BEHAVIOR_END_DT2U, SRV6_BEHAVIOR_END_DX2V] {
        let (other, own) = ((OTHER, OPAQUE, None), (OWN, behavior, None));
        for sids in [[other, own], [own, other]] {
            let rib = received(l2_sids(&sids));
            let got = if behavior == SRV6_BEHAVIOR_END_DT2U {
                evpn_srv6_sid(&rib, behavior)
            } else {
                evpn_vpws_sid(&rib)
            };
            assert_eq!(got, Some(sid(OWN)), "behavior {behavior}");
        }
    }
}

/// An Ethernet A-D route with the opaque behavior names an SRv6 endpoint,
/// for VPWS and for aliasing.
#[test]
fn an_opaque_ethernet_ad_names_an_srv6_endpoint() {
    const S: &str = "fccc:ccc1:a1:e002::";
    let rib = received(l2_sids(&[(S, OPAQUE, None)]));
    assert!(matches!(vpws_remote_endpoint(&rib), Some(VpwsEndpoint::Srv6(s)) if s == sid(S)));
    assert!(matches!(
        elan_es_member(&rib, PE.parse().unwrap()),
        crate::rib::EsNhgMember::Srv6(s) if s == sid(S)
    ));
}

/// An IMET with the opaque behavior makes a replication slot and no VXLAN
/// flood target, and its withdrawal removes the slot. It is not read for an
/// E-Tree leaf argument, which only End.DT2M has.
#[tokio::test]
async fn an_opaque_imet_makes_an_srv6_replication_slot() {
    const S: &str = "fccc:ccc1:a1:e001::";
    let (mut bgp, mut rib) = bgp_with_rib();
    let (from, _rx) = peer(&mut bgp, PE, false);
    let (route, mut attr) = mpls_imet_route(PE, 0);
    attr.prefix_sid = Some(l2_sids(&[(S, OPAQUE, Some(0))]));
    assert!(etree_route_leaf_arg(&attr).is_none());
    let mut slots = Vec::new();
    for attr in [Some(attr), None] {
        feed_evpn(&mut bgp, from, route.clone(), attr);
        assert_eq!(
            bgp.local_rib.evpn_flood.remote_vteps(VNI),
            Vec::<IpAddr>::new()
        );
        while let Ok(inbound) = rib.try_recv() {
            match inbound.msg {
                rib::Message::CradleReplAdd { vni, sid } => slots.push((true, vni, sid)),
                rib::Message::CradleReplDel { vni, sid } => slots.push((false, vni, sid)),
                _ => {}
            }
        }
    }
    assert_eq!(slots, [(true, VNI, sid(S)), (false, VNI, sid(S))]);
}
