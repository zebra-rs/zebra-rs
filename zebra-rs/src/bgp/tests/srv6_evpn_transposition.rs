//! RFC 9252 §6 Transposition Scheme for EVPN over SRv6.
//!
//! Sending: a Type-1, Type-2 or Type-3 carries its SRv6 L2 Service SID
//! with the Function moved into its 24-bit label field (Label1, or the
//! PMSI Tunnel label of an ingress-replication IMET), high-order, where
//! FRR and the vendor stacks read it. Receiving: every reader of the SID
//! puts it back together from that field, and a label field that carries
//! a Function or Implicit NULL is not taken for the VNI or an MPLS label.
use super::*;
use bgp_packet::{
    ExtCommunity, PmsiTunnel, PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT2M,
    SRV6_BEHAVIOR_END_DT2U, SRV6_BEHAVIOR_END_DX2, Srv6SidInfo, Srv6SidStructure,
};
use std::net::Ipv6Addr;

const ASN: u32 = 65000;
const VNI: u32 = 100;

fn structure() -> crate::rib::SidStructure {
    crate::rib::SidStructure {
        lb_bits: 32,
        ln_bits: 16,
        fun_bits: 16,
        arg_bits: 0,
    }
}

fn whole_sid() -> Ipv6Addr {
    "fcbb:bbbb:1:41::".parse().unwrap()
}

/// The (SID, structure) of the only SRv6 L2 Service SID in `ps`.
fn only_l2(ps: &PrefixSid) -> (Ipv6Addr, Srv6SidStructure) {
    let [PrefixSidTlv::Srv6L2Service(svc)] = ps.tlvs.as_slice() else {
        panic!("one SRv6 L2 Service TLV, got {:?}", ps.tlvs);
    };
    let [info] = svc.sids.as_slice() else {
        panic!("one SID, got {:?}", svc.sids);
    };
    (info.sid, info.structure.expect("SID structure"))
}

/// A received EVPN route: `ps` as its Prefix-SID, the VNI's route
/// target, the VXLAN Encapsulation EC zebra-rs puts on its SRv6 routes
/// when `vxlan_ec`, and `label` as its label field.
fn received(ps: Option<PrefixSid>, vxlan_ec: bool, label: Option<u32>) -> BgpRib {
    let mut ecom = ExtCommunity::from([evpn_route_target(ASN, VNI)]);
    if vxlan_ec {
        ecom.0.insert(evpn_encap_vxlan());
    }
    let attr = BgpAttr {
        prefix_sid: ps,
        ecom: Some(ecom),
        ..BgpAttr::default()
    };
    BgpRib::new(
        1,
        Ipv4Addr::new(10, 0, 0, 1),
        BgpRibType::IBGP,
        0,
        0,
        &attr,
        label.map(|label| bgp_packet::Label {
            label,
            exp: 0,
            bos: true,
        }),
        None,
        false,
    )
}

#[test]
fn an_l2_sid_goes_transposed_into_the_top_of_the_label_field() {
    let (ps, label) = super::super::inst::srv6_l2_evpn_service(
        whole_sid(),
        Some(structure()),
        SRV6_BEHAVIOR_END_DT2U,
        true,
    );
    let (sid, st) = only_l2(&ps);
    assert_eq!(sid, "fcbb:bbbb:1::".parse::<Ipv6Addr>().unwrap());
    assert_eq!((st.transposition_len, st.transposition_offset), (16, 48));
    // Function 0x41 → Label Value 0x410 → 24-bit field 0x4100.
    assert_eq!(label, Some(0x4100));
}

#[test]
fn an_l2_sid_that_does_not_transpose_goes_whole_with_no_label() {
    for (structure, transpose) in [(Some(structure()), false), (None, true)] {
        let (ps, label) = super::super::inst::srv6_l2_evpn_service(
            whole_sid(),
            structure,
            SRV6_BEHAVIOR_END_DT2U,
            transpose,
        );
        assert_eq!(ps.tlvs.len(), 1);
        let PrefixSidTlv::Srv6L2Service(svc) = &ps.tlvs[0] else {
            panic!("an L2 Service TLV");
        };
        assert_eq!(svc.sids[0].sid, whole_sid());
        // The route keeps the field it had before transposition: the VNI.
        assert_eq!(label, None);
    }
}

/// What a peer sends: `behavior`'s SID transposed, as zebra-rs does.
fn transposed(behavior: u16) -> (PrefixSid, u32) {
    let (ps, label) =
        super::super::inst::srv6_l2_evpn_service(whole_sid(), Some(structure()), behavior, true);
    (ps, label.unwrap())
}

#[test]
fn a_transposed_type2_installs_toward_the_whole_sid_in_the_rt_vni() {
    let (ps, label) = transposed(SRV6_BEHAVIOR_END_DT2U);
    let rib = received(Some(ps), true, Some(label));
    assert_eq!(
        evpn_srv6_sid(&rib, SRV6_BEHAVIOR_END_DT2U),
        Some(whole_sid())
    );
    // Label1 holds the Function, not the VNI: the VNI is the RT's.
    assert_eq!(macip_kernel_vni(&rib), Some(VNI));
    let route = EvpnRoute::Mac(bgp_packet::EvpnMac {
        id: 0,
        rd: RouteDistinguisher::default(),
        esi: [0; 10],
        ether_tag: 0,
        mac: [0, 1, 2, 3, 4, 5],
        ip: None,
        vni: label,
        label2: None,
    });
    assert_eq!(evpn_vni_of(&route, &rib.attr), Some(VNI));
    // The global row keeps the attribute as it arrived.
    assert_eq!(
        only_l2(rib.attr.prefix_sid.as_ref().unwrap()).0,
        "fcbb:bbbb:1::".parse::<Ipv6Addr>().unwrap()
    );
}

#[test]
fn an_frr_or_vendor_shaped_label_field_reads_the_same() {
    // FRR writes the field as a Label Value with the bottom-of-stack bit.
    let (ps, label) = transposed(SRV6_BEHAVIOR_END_DT2U);
    let rib = received(Some(ps), false, Some(label | 1));
    assert_eq!(
        evpn_srv6_sid(&rib, SRV6_BEHAVIOR_END_DT2U),
        Some(whole_sid())
    );
    // No Encapsulation EC reads as MPLS, but an SRv6 route is no MPLS one.
    assert_eq!(evpn_mpls_label(&rib), None);
}

#[test]
fn an_older_zebra_rs_type2_still_names_its_vni_in_label1() {
    // Whole SID, the VNI in Label1: `transposition false`, or older zebra-rs.
    let ps = super::super::inst::srv6_l2_service_prefix_sid(
        whole_sid(),
        Some(structure()),
        SRV6_BEHAVIOR_END_DT2U,
    );
    let rib = received(Some(ps.clone()), true, Some(VNI));
    assert_eq!(
        evpn_srv6_sid(&rib, SRV6_BEHAVIOR_END_DT2U),
        Some(whole_sid())
    );
    assert_eq!(macip_kernel_vni(&rib), Some(VNI));
    assert!(evpn_label_names_service(&rib.attr, VNI));
    // A whole SID with Implicit NULL (RFC 9252 §6.2) names no service.
    assert!(!evpn_label_names_service(&rib.attr, 0x30));
    let rib = received(Some(ps), true, Some(0x30));
    assert_eq!(macip_kernel_vni(&rib), Some(VNI), "the RT's VNI");
}

#[test]
fn a_transposed_imet_floods_toward_the_whole_dt2m_sid() {
    let (ps, label) = transposed(SRV6_BEHAVIOR_END_DT2M);
    let mut rib = received(Some(ps), true, None);
    let pmsi = |tunnel_type| PmsiTunnel {
        flags: 0,
        tunnel_type,
        vni: label,
        endpoint: "10.0.0.1".parse().unwrap(),
        tree_id: None,
    };
    let mut attr = (*rib.attr).clone();
    attr.pmsi_tunnel = Some(pmsi(PmsiTunnel::TUNNEL_INGRESS_REPLICATION));
    rib.attr = std::sync::Arc::new(attr);
    assert_eq!(
        evpn_srv6_sid(&rib, SRV6_BEHAVIOR_END_DT2M),
        Some(whole_sid())
    );
    assert_eq!(evpn_mpls_bum(&rib), None, "the label is a Function");
}

#[test]
fn a_transposed_vpws_type1_binds_the_whole_dx2_sid() {
    let (ps, label) = transposed(SRV6_BEHAVIOR_END_DX2);
    let rib = received(Some(ps), false, Some(label));
    assert_eq!(evpn_vpws_sid(&rib), Some(whole_sid()));
    assert!(matches!(
        vpws_remote_endpoint(&rib),
        Some(VpwsEndpoint::Srv6(sid)) if sid == whole_sid()
    ));
    let route = EvpnRoute::EthernetAd(bgp_packet::EvpnEthernetAd {
        id: 0,
        rd: RouteDistinguisher::default(),
        esi: [0; 10],
        ether_tag: 1,
        label,
    });
    assert_eq!(evpn_vni_of(&route, &rib.attr), Some(VNI));
}

#[test]
fn a_transposed_route_shows_its_whole_sid() {
    let (ps, label) = transposed(SRV6_BEHAVIOR_END_DT2U);
    let rib = received(Some(ps), true, Some(label));
    let shown = evpn_srv6_prefix_sid(&rib).unwrap();
    assert_eq!(only_l2(&shown).0, whole_sid());
    assert!(!shown.has_transposed_sid());
    // A whole SID is borrowed as it is.
    let whole = super::super::inst::srv6_l2_service_prefix_sid(
        whole_sid(),
        Some(structure()),
        SRV6_BEHAVIOR_END_DT2U,
    );
    let rib = received(Some(whole), true, Some(VNI));
    assert!(matches!(
        evpn_srv6_prefix_sid(&rib),
        Some(std::borrow::Cow::Borrowed(_))
    ));
}

#[test]
fn an_unknown_srv6_info_is_left_alone() {
    // No SID structure: nothing tells where a Function would go.
    let ps = PrefixSid {
        tlvs: vec![PrefixSidTlv::Srv6L2Service(bgp_packet::Srv6ServiceTlv {
            sids: vec![Srv6SidInfo::new(
                whole_sid(),
                0,
                SRV6_BEHAVIOR_END_DT2U,
                None,
            )],
            ..Default::default()
        })],
    };
    let rib = received(Some(ps), true, Some(0x4100));
    assert_eq!(
        evpn_srv6_sid(&rib, SRV6_BEHAVIOR_END_DT2U),
        Some(whole_sid())
    );
}
