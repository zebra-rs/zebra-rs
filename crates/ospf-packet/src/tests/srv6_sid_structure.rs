//! RFC 9513 §10: "If the sum of all four sizes advertised in the SRv6
//! SID Structure sub-TLV is larger than 128 bits, the parent TLV or
//! sub-TLV MUST be ignored by the receiver." An ignored SID is kept as
//! `Unknown`: nothing computes with it, it re-emits as received, and the
//! rest of the LSA is still read.
use super::*;

fn structure(lb_len: u8, ln_len: u8, fun_len: u8, arg_len: u8) -> Ospfv3Srv6SidStructure {
    Ospfv3Srv6SidStructure {
        lb_len,
        ln_len,
        fun_len,
        arg_len,
    }
}

fn end_sid(sid: &str, st: Ospfv3Srv6SidStructure) -> Ospfv3Srv6LocatorSubTlv {
    Ospfv3Srv6LocatorSubTlv::EndSid(Ospfv3Srv6EndSidSubTlv {
        flags: 0,
        behavior: 48,
        sid: sid.parse().unwrap(),
        subs: vec![Ospfv3Srv6LocatorSubTlv::SidStructure(st)],
    })
}

fn endx_sid(st: Ospfv3Srv6SidStructure) -> Ospfv3SubTlv {
    Ospfv3SubTlv::Srv6EndXSid(Ospfv3Srv6EndXSidSubTlv {
        behavior: 57,
        flags: 0,
        algo: 0,
        weight: 0,
        sid: "fcbb:bbbb:5:e003::".parse().unwrap(),
        subs: vec![Ospfv3SubTlv::Srv6SidStructure(st)],
    })
}

fn lan_endx_sid(st: Ospfv3Srv6SidStructure) -> Ospfv3SubTlv {
    Ospfv3SubTlv::Srv6LanEndXSid(Ospfv3Srv6LanEndXSidSubTlv {
        behavior: 57,
        flags: 0,
        algo: 0,
        weight: 0,
        neighbor_router_id: Ipv4Addr::new(10, 0, 0, 2),
        sid: "fcbb:bbbb:5:e003::".parse().unwrap(),
        subs: vec![Ospfv3SubTlv::Srv6SidStructure(st)],
    })
}

/// Encode a Locator LSA carrying `subs`, parse it back, check that it
/// re-encodes to the same bytes, and return the parsed sub-TLVs.
fn locator_subs(subs: Vec<Ospfv3Srv6LocatorSubTlv>) -> Vec<Ospfv3Srv6LocatorSubTlv> {
    let body = Ospfv3Srv6LocatorLsa {
        tlvs: vec![Ospfv3Srv6LocatorLsaTlv::Locator(Ospfv3Srv6LocatorTlv {
            route_type: 1,
            algorithm: 0,
            locator_length: 48,
            prefix_options: 0,
            metric: 10,
            locator: "fcbb:bbbb:5::".parse().unwrap(),
            subs,
        })],
    };
    let mut buf = BytesMut::new();
    body.emit(&mut buf);
    let (rest, parsed) = Ospfv3Srv6LocatorLsa::parse_be(&buf).expect("the LSA is still read");
    assert!(rest.is_empty());
    let mut again = BytesMut::new();
    parsed.emit(&mut again);
    assert_eq!(again, buf);
    let [Ospfv3Srv6LocatorLsaTlv::Locator(locator)] = &parsed.tlvs[..] else {
        panic!("expected one Locator TLV, got {parsed:?}");
    };
    locator.subs.clone()
}

/// The same for one Extended-LSA sub-TLV.
fn sub_tlv(sub: &Ospfv3SubTlv) -> Ospfv3SubTlv {
    let mut buf = BytesMut::new();
    sub.emit(&mut buf);
    let (rest, parsed) = Ospfv3SubTlv::parse_be(&buf).expect("the sub-TLV is still read");
    assert!(rest.is_empty());
    let mut again = BytesMut::new();
    parsed.emit(&mut again);
    assert_eq!(again, buf);
    parsed
}

/// 129 bits, and sizes whose sum wraps to 0 in an octet.
fn oversized() -> [Ospfv3Srv6SidStructure; 2] {
    [structure(32, 16, 16, 65), structure(64, 64, 64, 64)]
}

#[test]
fn rfc9513_10_end_sid_with_oversized_structure_is_ignored() {
    for st in oversized() {
        let good = end_sid("fcbb:bbbb:5:1::", structure(32, 16, 16, 0));
        let subs = locator_subs(vec![end_sid("fcbb:bbbb:5::", st), good.clone()]);
        assert!(
            matches!(
                subs[0],
                Ospfv3Srv6LocatorSubTlv::Unknown {
                    typ: OSPFV3_SRV6_LOCATOR_SUB_TLV_END_SID,
                    ..
                }
            ),
            "{:?}",
            subs[0]
        );
        // The End SID next to it is not affected.
        assert_eq!(subs[1..], [good]);
    }
}

#[test]
fn rfc9513_10_endx_sid_with_oversized_structure_is_ignored() {
    for st in oversized() {
        let parsed = sub_tlv(&endx_sid(st));
        assert!(
            matches!(
                parsed,
                Ospfv3SubTlv::Unknown {
                    typ: OSPFV3_SUB_TLV_SRV6_ENDX_SID,
                    ..
                }
            ),
            "{parsed:?}"
        );
    }
}

#[test]
fn rfc9513_10_lan_endx_sid_with_oversized_structure_is_ignored() {
    for st in oversized() {
        let parsed = sub_tlv(&lan_endx_sid(st));
        assert!(
            matches!(
                parsed,
                Ospfv3SubTlv::Unknown {
                    typ: OSPFV3_SUB_TLV_SRV6_LAN_ENDX_SID,
                    ..
                }
            ),
            "{parsed:?}"
        );
    }
}

/// "MUST be less than or equal to 128 bits": exactly 128 is valid.
#[test]
fn rfc9513_10_structure_of_128_bits_is_accepted() {
    for st in [structure(32, 16, 16, 64), structure(0, 128, 0, 0)] {
        let end = end_sid("fcbb:bbbb:5::", st);
        assert_eq!(locator_subs(vec![end.clone()]), [end]);
        assert_eq!(sub_tlv(&endx_sid(st)), endx_sid(st));
        assert_eq!(sub_tlv(&lan_endx_sid(st)), lan_endx_sid(st));
    }
}

/// A sub-TLV of the Locator registry that is too short to read is kept
/// as unknown, as in the Extended-LSA registry: it must not take the
/// LSA, and with it the whole LS Update, down.
#[test]
fn truncated_locator_sub_tlvs_are_kept_as_unknown() {
    let short: Vec<Ospfv3Srv6LocatorSubTlv> = [
        OSPFV3_SRV6_LOCATOR_SUB_TLV_END_SID,
        OSPFV3_SRV6_LOCATOR_SUB_TLV_SID_STRUCTURE,
    ]
    .map(|typ| Ospfv3Srv6LocatorSubTlv::Unknown {
        typ,
        value: vec![32, 16],
    })
    .to_vec();
    assert_eq!(locator_subs(short.clone()), short);
}
