use bgp_packet::*;
use bytes::BytesMut;

fn open(caps: BgpCap) -> BytesMut {
    OpenPacket::new(
        BgpHeader::new(BgpType::Open, 29),
        65001,
        90,
        &"192.0.2.1".parse().unwrap(),
        caps,
    )
    .into()
}

fn with_params(params: &[u8]) -> BytesMut {
    let mut wire = open(BgpCap::default());
    wire.truncate(28);
    wire.extend_from_slice(params);
    let len = wire.len() as u16;
    wire[16..18].copy_from_slice(&len.to_be_bytes());
    wire
}

#[test]
fn type_selects_encoding_and_each_extended_parameter_has_a_wide_length() {
    for first_len in [1, 255] {
        // Separate Route Refresh and AS4 parameters, as sent by FRR.
        let wire = with_params(&[
            first_len, 255, 0, 14, 2, 0, 2, 2, 0, 2, 0, 6, 65, 4, 0, 0, 0xfd, 0xe9,
        ]);
        let (_, packet) = OpenPacket::parse_packet(&wire).unwrap();
        assert!(packet.bgp_cap.refresh.is_some());
        assert_eq!(packet.bgp_cap.as4.unwrap().asn, 65001);
    }
    for bad in [
        &[255, 255, 0, 4, 2, 2, 2, 0][..],
        &[255, 255, 0, 5, 2, 0, 3, 2, 0],
        &[0, 255, 0, 0],
    ] {
        assert!(OpenPacket::parse_packet(&with_params(bad)).is_err());
    }
}

#[test]
fn classic_limit_and_extended_group_round_trip() {
    let mut caps = BgpCap {
        fqdn: Some(CapFqdn::new(&"x".repeat(249), "")),
        ..Default::default()
    };
    let classic = open(caps.clone());
    assert_eq!(&classic[28..31], &[255, 2, 253]);
    assert_eq!(OpenPacket::parse_packet(&classic).unwrap().1.bgp_cap, caps);

    caps.as4 = Some(CapAs4::new(65001));
    let extended = open(caps.clone());
    // 253 + 6 capability bytes and a three-octet parameter header.
    assert_eq!(&extended[28..37], &[255, 255, 1, 6, 2, 1, 3, 65, 4]);
    assert_eq!(OpenPacket::parse_packet(&extended).unwrap().1.bgp_cap, caps);
}

#[test]
fn unknown_parameter_is_an_error_but_unknown_capability_is_ignored() {
    for opts in [&[4, 99, 2, 2, 0][..], &[255, 255, 0, 5, 99, 0, 2, 2, 0]] {
        assert!(matches!(
            BgpPacket::parse_packet(&with_params(opts), false, None),
            Err(BgpParseError::UnsupportedOpenParameter(99))
        ));
    }
    let wire = with_params(&[6, 2, 4, 250, 0, 2, 0]);
    assert!(
        OpenPacket::parse_packet(&wire)
            .unwrap()
            .1
            .bgp_cap
            .refresh
            .is_some()
    );
}

#[test]
fn grouping_keeps_boundary_opens_readable_by_legacy_decoders() {
    for len in [241, 242] {
        let caps = BgpCap {
            fqdn: Some(CapFqdn::new(&"x".repeat(len), "")),
            as4: Some(CapAs4::new(65001)),
            ..Default::default()
        };
        let mut separate = BytesMut::new();
        caps.emit(&mut separate);
        assert_eq!(separate.len(), len + 14);
        // Both 255 and 256 shrink below the ambiguous 255 marker.
        let wire = open(caps.clone());
        assert_eq!(usize::from(wire[28]), separate.len() - 2);
        assert_eq!(wire[29], 2);
        assert_eq!(OpenPacket::parse_packet(&wire).unwrap().1.bgp_cap, caps);
    }
}
