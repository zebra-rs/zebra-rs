//! RFC 9252 §4 Transposition Scheme for SRv6 L3VPN.
//!
//! Sending: an `encapsulation srv6` VRF's VPN route carries its End.DT46
//! SID with the Function moved into the NLRI label (on by default), or
//! the whole SID with an Implicit NULL label.
//! Receiving: the VRF's copy of an imported route gets the whole SID
//! back from the label, so its FIB entry encapsulates toward the real
//! service SID and not toward the bare locator.
use super::*;
use bgp_packet::{
    AttrEmitter, BgpAttr, Label, ParseBe, PrefixSid, PrefixSidTlv, SRV6_BEHAVIOR_END_DT46,
    Srv6SidInfo, Srv6SidStructure,
};
use bytes::BytesMut;
use std::net::Ipv6Addr;

/// A 48-bit locator (32-bit block, 16-bit node) and a 16-bit Function:
/// the shape of a zebra-rs and of a default FRR locator.
fn structure() -> crate::rib::SidStructure {
    crate::rib::SidStructure {
        lb_bits: 32,
        ln_bits: 16,
        fun_bits: 16,
        arg_bits: 0,
    }
}

fn whole_sid() -> Ipv6Addr {
    "fc00:0:1:e004::".parse().unwrap()
}

/// The single SID Information sub-TLV of an SRv6 L3 Service TLV.
fn only_sid(ps: &PrefixSid) -> &Srv6SidInfo {
    let [PrefixSidTlv::Srv6L3Service(svc)] = ps.tlvs.as_slice() else {
        panic!("one SRv6 L3 Service TLV, got {:?}", ps.tlvs);
    };
    let [info] = svc.sids.as_slice() else {
        panic!("one SID, got {:?}", svc.sids);
    };
    info
}

/// What a peer reads: the attribute through the codec.
fn on_the_wire(ps: &PrefixSid) -> PrefixSid {
    let mut buf = BytesMut::new();
    ps.emit(&mut buf);
    let (_, parsed) = PrefixSid::parse_be(&buf).expect("parse");
    parsed
}

#[test]
fn export_moves_the_function_into_the_label() {
    let (ps, label) =
        srv6_l3_vpn_service(whole_sid(), Some(structure()), SRV6_BEHAVIOR_END_DT46, true);
    let info = only_sid(&ps);
    // The SID value holds the locator; the label holds 0xe004 << 4.
    assert_eq!(info.sid, "fc00:0:1::".parse::<Ipv6Addr>().unwrap());
    assert_eq!(label, 0xe0040);
    let st = info.structure.expect("SID structure");
    assert_eq!((st.transposition_len, st.transposition_offset), (16, 48));
    assert_eq!(
        (
            st.locator_block_len,
            st.locator_node_len,
            st.function_len,
            st.argument_len
        ),
        (32, 16, 16, 0)
    );
}

#[test]
fn export_without_transposition_sends_the_whole_sid_and_implicit_null() {
    let (ps, label) = srv6_l3_vpn_service(
        whole_sid(),
        Some(structure()),
        SRV6_BEHAVIOR_END_DT46,
        false,
    );
    let info = only_sid(&ps);
    assert_eq!(info.sid, whole_sid());
    // RFC 9252 §5.1 / §5.2: Implicit NULL, not 0.
    assert_eq!(label, 3);
    assert!(!info.structure.expect("SID structure").is_transposed());
}

#[test]
fn export_sends_the_whole_sid_when_it_cannot_transpose() {
    // No structure: a receiver could not tell where the Function goes.
    let (ps, label) = srv6_l3_vpn_service(whole_sid(), None, SRV6_BEHAVIOR_END_DT46, true);
    assert_eq!((only_sid(&ps).sid, label), (whole_sid(), 3));
    // A Function wider than the 20-bit Label Value.
    let wide = crate::rib::SidStructure {
        fun_bits: 24,
        ..structure()
    };
    let (ps, label) = srv6_l3_vpn_service(whole_sid(), Some(wide), SRV6_BEHAVIOR_END_DT46, true);
    assert_eq!((only_sid(&ps).sid, label), (whole_sid(), 3));
    // A Function that would leave the label a reserved value (0 << 4).
    let locator: Ipv6Addr = "fc00:0:1::".parse().unwrap();
    let (ps, label) = srv6_l3_vpn_service(locator, Some(structure()), SRV6_BEHAVIOR_END_DT46, true);
    assert_eq!((only_sid(&ps).sid, label), (locator, 3));
}

/// A VPNv4 / VPNv6 route the VRF imports: what a VRF holds once the
/// import has put the SID back together.
fn imported(ps: PrefixSid, source: crate::bgp::vrf::ImportSource, label: u32) -> BgpAttr {
    let mut attr = BgpAttr {
        prefix_sid: Some(ps),
        ..BgpAttr::default()
    };
    crate::bgp::vrf::inst::untranspose_import_sid(&mut attr, source, label);
    attr
}

#[test]
fn a_transposed_vpn_route_imports_with_the_whole_sid() {
    // zebra-rs to zebra-rs: what one PE sends, the other installs.
    let (ps, label) =
        srv6_l3_vpn_service(whole_sid(), Some(structure()), SRV6_BEHAVIOR_END_DT46, true);
    let attr = imported(on_the_wire(&ps), crate::bgp::vrf::ImportSource::Vpn, label);
    assert_eq!(
        attr.srv6_l3_sid(),
        Some((whole_sid(), SRV6_BEHAVIOR_END_DT46))
    );
    assert!(
        !attr.prefix_sid.as_ref().unwrap().has_transposed_sid(),
        "the VRF's copy says nothing is transposed"
    );
    // The FIB entry encapsulates toward the whole SID.
    let transport = vec![crate::rib::nht::ResolvedNexthop {
        addr: "fe80::1".parse().unwrap(),
        ifindex: 7,
        labels: vec![],
        segs: vec![],
        seg_encap: None,
    }];
    let (sid, _) = attr.srv6_l3_sid().unwrap();
    let entry = crate::bgp::route::build_srv6_vpn_fib_entry(sid, &transport).expect("srv6 entry");
    let crate::rib::Nexthop::Uni(uni) = entry.nexthop else {
        panic!("expected a single next-hop");
    };
    assert_eq!(uni.segs, vec![whole_sid()]);
}

#[test]
fn an_frr_shaped_evpn_type5_imports_with_the_whole_sid() {
    // FRR writes its label with `encode_label`: the Function high-order
    // in the 20-bit Label Value and the bottom-of-stack bit set, so the
    // raw 24-bit EVPN label field a Type-5 import carries is
    // 0xe004 << 8 | 1.
    let st = Srv6SidStructure {
        locator_block_len: 32,
        locator_node_len: 16,
        function_len: 16,
        argument_len: 0,
        transposition_len: 16,
        transposition_offset: 48,
    };
    let ps = PrefixSid {
        tlvs: vec![PrefixSidTlv::Srv6L3Service(bgp_packet::Srv6ServiceTlv {
            sids: vec![Srv6SidInfo::new(
                "fc00:0:1::".parse().unwrap(),
                0,
                SRV6_BEHAVIOR_END_DT46,
                Some(st),
            )],
            ..Default::default()
        })],
    };
    let attr = imported(
        on_the_wire(&ps),
        crate::bgp::vrf::ImportSource::Evpn,
        0xe004 << 8 | 1,
    );
    assert_eq!(
        attr.srv6_l3_sid(),
        Some((whole_sid(), SRV6_BEHAVIOR_END_DT46))
    );
}

#[test]
fn a_whole_sid_imports_unchanged_whatever_the_label() {
    let (ps, _) = srv6_l3_vpn_service(
        whole_sid(),
        Some(structure()),
        SRV6_BEHAVIOR_END_DT46,
        false,
    );
    for label in [0, 3, 0xe0040] {
        let attr = imported(ps.clone(), crate::bgp::vrf::ImportSource::Vpn, label);
        assert_eq!(attr.prefix_sid.as_ref(), Some(&ps), "label {label}");
    }
}

#[test]
fn a_local_leak_carries_the_label_only_for_a_transposed_sid() {
    let label = Some(Label::new(0xe0040, 0, true));
    let (transposed, _) =
        srv6_l3_vpn_service(whole_sid(), Some(structure()), SRV6_BEHAVIOR_END_DT46, true);
    let (whole, _) = srv6_l3_vpn_service(
        whole_sid(),
        Some(structure()),
        SRV6_BEHAVIOR_END_DT46,
        false,
    );
    let attr = |ps: Option<PrefixSid>| BgpAttr {
        prefix_sid: ps,
        ..BgpAttr::default()
    };
    assert_eq!(local_leak_label(&attr(Some(transposed)), label), 0xe0040);
    assert_eq!(local_leak_label(&attr(Some(whole)), label), 0);
    // An MPLS-mode row leaks without its service label, as before.
    assert_eq!(
        local_leak_label(&attr(None), Some(Label::new(80, 0, true))),
        0
    );
}

#[test]
fn show_puts_a_transposed_sid_back_together() {
    let (ps, label) =
        srv6_l3_vpn_service(whole_sid(), Some(structure()), SRV6_BEHAVIOR_END_DT46, true);
    let attr = BgpAttr {
        prefix_sid: Some(ps),
        ..BgpAttr::default()
    };
    let row = |label: u32| {
        crate::bgp::route::BgpRib::new(
            0,
            std::net::Ipv4Addr::new(10, 0, 0, 1),
            crate::bgp::route::BgpRibType::IBGP,
            0,
            0,
            &attr,
            Some(Label::new(label, 0, true)),
            None,
            false,
        )
    };
    assert_eq!(
        crate::bgp::show::srv6_l3_sids_whole(&row(label)),
        vec![(whole_sid(), SRV6_BEHAVIOR_END_DT46, true)]
    );
    let (whole, _) = srv6_l3_vpn_service(
        whole_sid(),
        Some(structure()),
        SRV6_BEHAVIOR_END_DT46,
        false,
    );
    let attr = BgpAttr {
        prefix_sid: Some(whole),
        ..BgpAttr::default()
    };
    let row = crate::bgp::route::BgpRib::new(
        0,
        std::net::Ipv4Addr::new(10, 0, 0, 1),
        crate::bgp::route::BgpRibType::IBGP,
        0,
        0,
        &attr,
        Some(Label::new(3, 0, true)),
        None,
        false,
    );
    assert_eq!(
        crate::bgp::show::srv6_l3_sids_whole(&row),
        vec![(whole_sid(), SRV6_BEHAVIOR_END_DT46, false)]
    );
}
