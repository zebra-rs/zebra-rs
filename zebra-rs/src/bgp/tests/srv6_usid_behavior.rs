//! EVPN routes of a PE with a micro-SID locator, which names its L2 Service
//! SIDs with the NEXT-CSID behaviors (IANA 65-68: uDX2, uDX2V, uDT2U, uDT2M)
//! as IOS XR does. They are the same services as End.DX2 to End.DT2M
//! (21-24), and must reach the RIB as SRv6 bindings, not as VXLAN ones.
use super::evpn_vtep_tests::{bgp_with_rib, feed_evpn, mpls_imet_route, peer};
use super::*;
use std::net::Ipv6Addr;

const PE: &str = "10.0.0.11";
const VNI: u32 = 100;
const UDX2: u16 = 65;
const UDX2V: u16 = 66;
const UDT2U: u16 = 67;
const UDT2M: u16 = 68;

/// The Prefix-SID of an F3216 uSID PE, its 16-bit Function transposed.
fn transposed(behavior: u16) -> bgp_packet::PrefixSid {
    let st = bgp_packet::Srv6SidStructure {
        locator_block_len: 32,
        locator_node_len: 16,
        function_len: 16,
        argument_len: 0,
        transposition_len: 16,
        transposition_offset: 48,
    };
    bgp_packet::PrefixSid {
        tlvs: vec![bgp_packet::PrefixSidTlv::Srv6L2Service(
            bgp_packet::Srv6ServiceTlv {
                sids: vec![bgp_packet::Srv6SidInfo::new(
                    "fccc:ccc1:a1::".parse().unwrap(),
                    0,
                    behavior,
                    Some(st),
                )],
                ..Default::default()
            },
        )],
    }
}

fn sid(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

/// A uDT2U Type-2 installs the MAC toward the whole SID, in the route
/// target's VNI.
#[tokio::test]
async fn a_udt2u_mac_installs_over_srv6() {
    let (mut bgp, mut rib) = bgp_with_rib();
    let (from, _rx) = peer(&mut bgp, PE, false);
    let (_, mut attr) = mpls_imet_route(PE, 0);
    attr.pmsi_tunnel = None;
    attr.prefix_sid = Some(transposed(UDT2U));
    let route = EvpnRoute::Mac(bgp_packet::EvpnMac {
        label2: None,
        ip: None,
        id: 0,
        rd: rd_from_router_id_vni(PE.parse().unwrap(), VNI).unwrap(),
        esi: ZERO_ESI,
        ether_tag: 0,
        mac: [2, 0, 0, 0, 1, 1],
        vni: 0xe00000,
    });
    feed_evpn(&mut bgp, from, route, Some(attr));
    let mut macs = Vec::new();
    while let Ok(inbound) = rib.try_recv() {
        if let rib::Message::EvpnMacAdd(mac) = inbound.msg {
            macs.push((mac.key.vni, mac.srv6_sid, mac.mpls_label));
        }
    }
    assert_eq!(macs, vec![(VNI, Some(sid("fccc:ccc1:a1:e000::")), None)]);
}

/// A uDT2M Type-3 makes an SRv6 replication slot and no VXLAN flood entry,
/// and its withdrawal removes the slot.
#[tokio::test]
async fn a_udt2m_imet_makes_an_srv6_replication_slot() {
    let (mut bgp, mut rib) = bgp_with_rib();
    let (from, _rx) = peer(&mut bgp, PE, false);
    let (route, mut attr) = mpls_imet_route(PE, 0xe00100);
    attr.prefix_sid = Some(transposed(UDT2M));
    let slot = sid("fccc:ccc1:a1:e001::");
    let slots = |rib: &mut tokio::sync::mpsc::UnboundedReceiver<_>| {
        let mut out = Vec::new();
        while let Ok(inbound) = rib.try_recv() {
            let inbound: crate::rib::client::RibInbound = inbound;
            match inbound.msg {
                rib::Message::CradleReplAdd { vni, sid } => out.push((true, vni, sid)),
                rib::Message::CradleReplDel { vni, sid } => out.push((false, vni, sid)),
                _ => {}
            }
        }
        out
    };
    feed_evpn(&mut bgp, from, route.clone(), Some(attr));
    assert_eq!(
        bgp.local_rib.evpn_flood.remote_vteps(VNI),
        Vec::<IpAddr>::new(),
        "no VXLAN flood target"
    );
    assert_eq!(slots(&mut rib), vec![(true, VNI, slot)]);
    feed_evpn(&mut bgp, from, route, None);
    assert_eq!(slots(&mut rib), vec![(false, VNI, slot)]);
}

/// A VPWS peer's uDX2 or uDX2V, and an aliasing peer's uDT2U, name SRv6
/// endpoints.
#[test]
fn usid_ethernet_ad_names_an_srv6_endpoint() {
    let pe: IpAddr = PE.parse().unwrap();
    let whole = sid("fccc:ccc1:a1:e002::");
    let rib = |behavior| {
        let attr = BgpAttr {
            prefix_sid: Some(transposed(behavior)),
            nexthop: Some(BgpNexthop::Evpn(pe)),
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
                label: 0xe00200,
                exp: 0,
                bos: true,
            }),
            None,
            false,
        )
    };
    for behavior in [UDX2, UDX2V] {
        assert!(
            matches!(vpws_remote_endpoint(&rib(behavior)), Some(VpwsEndpoint::Srv6(s)) if s == whole),
            "behavior {behavior}"
        );
    }
    assert!(matches!(
        elan_es_member(&rib(UDT2U), pe),
        crate::rib::EsNhgMember::Srv6(s) if s == whole
    ));
    // A bridging SID is no VPWS endpoint.
    assert_eq!(evpn_vpws_sid(&rib(UDT2U)), None);
}
