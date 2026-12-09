//! Wire round-trip and structural-validation tests for the RTR codec.
//!
//! The byte strings are written out from the PDU diagrams of RFC 6810 §5
//! (version 0), RFC 8210 §5 (version 1) and draft-ietf-sidrops-8210bis-31
//! §5 (version 2), not produced by the emitter.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::BytesMut;
use hex_literal::hex;
use rtr_packet::{
    Aspa, AspaError, EndOfData, ErrorCode, ErrorReport, HEADER_LEN, Header, Ipv4Prefix, Ipv6Prefix,
    MAX_ASPA_PROVIDERS, MAX_ERROR_TEXT_LEN, MAX_PDU_LEN, Packet, ParseError, Pdu, PduType,
    RTR_PORT, RTR_TLS_PORT, RouterKey, Timers, Version,
};

fn emit(packet: &Packet) -> Vec<u8> {
    let mut buf = BytesMut::new();
    packet.emit(&mut buf);
    assert_eq!(buf.len(), packet.wire_len(), "wire_len of {packet}");
    buf.to_vec()
}

/// `wire` parses to `packet`, and `packet` emits `wire`.
fn roundtrip(wire: &[u8], packet: Packet) {
    assert_eq!(Packet::parse(wire).as_ref(), Ok(&packet), "parse {packet}");
    assert_eq!(emit(&packet), wire, "emit {packet}");
    let mut buf = BytesMut::from(wire);
    assert_eq!(Packet::decode(&mut buf), Ok(Some(packet)));
    assert!(buf.is_empty());
}

fn v4(announce: bool, addr: [u8; 4], prefix_len: u8, max_len: u8, asn: u32) -> Ipv4Prefix {
    Ipv4Prefix {
        announce,
        addr: Ipv4Addr::from(addr),
        prefix_len,
        max_len,
        asn,
    }
}

fn header_of(wire: &[u8]) -> Header {
    Header::parse(wire).expect("eight octets")
}

fn aspa(announce: bool, customer: u32, providers: &[u32]) -> Pdu {
    Pdu::Aspa(Aspa {
        announce,
        customer,
        providers: providers.to_vec(),
    })
}

// ---------------------------------------------------------------- constants

#[test]
fn ports_are_the_iana_assignments() {
    assert_eq!(RTR_PORT, 323);
    assert_eq!(RTR_TLS_PORT, 324);
}

#[test]
fn pdu_type_values_match_the_registry() {
    // RFC 8210 §14, 8210bis §5.12. Type 5 is unassigned; 9 is not in
    // version 0; 11 is in version 2 only. The last column is the first
    // version that has the type.
    let registry = [
        (0, PduType::SerialNotify, 0),
        (1, PduType::SerialQuery, 0),
        (2, PduType::ResetQuery, 0),
        (3, PduType::CacheResponse, 0),
        (4, PduType::Ipv4Prefix, 0),
        (6, PduType::Ipv6Prefix, 0),
        (7, PduType::EndOfData, 0),
        (8, PduType::CacheReset, 0),
        (9, PduType::RouterKey, 1),
        (10, PduType::ErrorReport, 0),
        (11, PduType::Aspa, 2),
    ];
    for (value, typ, since) in registry {
        assert_eq!(PduType::from_u8(value), Some(typ));
        assert_eq!(typ.as_u8(), value);
        assert_eq!(typ.in_version(Version::V0), since == 0, "{typ}");
        assert_eq!(typ.in_version(Version::V1), since <= 1, "{typ}");
        assert!(typ.in_version(Version::V2), "{typ}");
    }
    assert_eq!(PduType::Aspa.name(), "ASPA");
    for value in [5u8, 12, 13, 254, 255] {
        assert_eq!(PduType::from_u8(value), None, "type {value}");
    }
}

#[test]
fn error_code_values_match_the_registry() {
    // RFC 8210 §12: every code is fatal except No Data Available.
    // 8210bis §12 (version 2): Unsupported Protocol Version is not fatal
    // any more, and of the new codes Cache Restart is not.
    // (value, code, the first version that has it, fatal in version 1,
    // fatal in version 2, name)
    let registry = [
        (0, ErrorCode::CorruptData, 0, true, true, "Corrupt Data"),
        (1, ErrorCode::InternalError, 0, true, true, "Internal Error"),
        (
            2,
            ErrorCode::NoDataAvailable,
            0,
            false,
            false,
            "No Data Available",
        ),
        (
            3,
            ErrorCode::InvalidRequest,
            0,
            true,
            true,
            "Invalid Request",
        ),
        (
            4,
            ErrorCode::UnsupportedVersion,
            0,
            true,
            false,
            "Unsupported Protocol Version",
        ),
        (
            5,
            ErrorCode::UnsupportedPduType,
            0,
            true,
            true,
            "Unsupported PDU Type",
        ),
        (
            6,
            ErrorCode::WithdrawalOfUnknownRecord,
            0,
            true,
            true,
            "Withdrawal of Unknown Record",
        ),
        (
            7,
            ErrorCode::DuplicateAnnouncement,
            0,
            true,
            true,
            "Duplicate Announcement Received",
        ),
        (
            8,
            ErrorCode::UnexpectedVersion,
            1,
            true,
            true,
            "Unexpected Protocol Version",
        ),
        (
            9,
            ErrorCode::AspaProviderList,
            2,
            true,
            true,
            "ASPA Provider List Error",
        ),
        (
            10,
            ErrorCode::TransportFailure,
            2,
            true,
            true,
            "Transport Failure",
        ),
        (
            11,
            ErrorCode::OrderingError,
            2,
            true,
            true,
            "Ordering Error",
        ),
        (12, ErrorCode::CacheRestart, 2, true, false, "Cache Restart"),
        (
            13,
            ErrorCode::CacheShutdown,
            2,
            true,
            true,
            "Cache Shutdown",
        ),
    ];
    for (value, code, since, fatal_v1, fatal_v2, name) in registry {
        assert_eq!(ErrorCode::from_u16(value), Some(code));
        assert_eq!(code.as_u16(), value);
        assert_eq!(code.to_string(), name);
        assert_eq!(code.in_version(Version::V0), since == 0, "{code}");
        assert_eq!(code.in_version(Version::V1), since <= 1, "{code}");
        assert!(code.in_version(Version::V2), "{code}");
        assert_eq!(code.is_fatal(Version::V0), fatal_v1, "{code} in version 0");
        assert_eq!(code.is_fatal(Version::V1), fatal_v1, "{code} in version 1");
        assert_eq!(code.is_fatal(Version::V2), fatal_v2, "{code} in version 2");
    }
    // 8210bis §15: 14 to 254 are unassigned, 255 is reserved.
    for value in [14u16, 254, 255, 256, u16::MAX] {
        assert_eq!(ErrorCode::from_u16(value), None, "code {value}");
    }
}

#[test]
fn versions() {
    assert_eq!(Version::LATEST, Version::V2);
    assert_eq!(Version::from_u8(0), Some(Version::V0));
    assert_eq!(Version::from_u8(1), Some(Version::V1));
    assert_eq!(Version::from_u8(2), Some(Version::V2));
    assert_eq!(Version::from_u8(3), None);
    assert_eq!(Version::V2.lower(), Some(Version::V1));
    assert_eq!(Version::V1.lower(), Some(Version::V0));
    assert_eq!(Version::V0.lower(), None);
    assert!(Version::V0 < Version::V1 && Version::V1 < Version::V2);
    assert_eq!(
        [Version::V0, Version::V1, Version::V2].map(Version::as_u8),
        [0, 1, 2]
    );
    assert_eq!(Version::V2.to_string(), "2");
}

#[test]
fn timer_ranges_and_defaults() {
    // RFC 8210 §6.
    assert_eq!(
        Timers::DEFAULT,
        Timers {
            refresh: 3600,
            retry: 600,
            expire: 7200
        }
    );
    assert_eq!(Timers::default(), Timers::DEFAULT);
    assert!(Timers::DEFAULT.is_valid());
    assert_eq!((Timers::REFRESH_MIN, Timers::REFRESH_MAX), (1, 86_400));
    assert_eq!((Timers::RETRY_MIN, Timers::RETRY_MAX), (1, 7_200));
    assert_eq!((Timers::EXPIRE_MIN, Timers::EXPIRE_MAX), (600, 172_800));

    let t = |refresh, retry, expire| Timers {
        refresh,
        retry,
        expire,
    };
    assert!(t(1, 1, 600).is_valid());
    assert!(t(86_400, 7_200, 172_800).is_valid());
    assert!(!t(0, 600, 7200).is_valid(), "refresh below range");
    assert!(!t(86_401, 600, 172_800).is_valid(), "refresh above range");
    assert!(!t(3600, 0, 7200).is_valid(), "retry below range");
    assert!(!t(3600, 7_201, 7_300).is_valid(), "retry above range");
    assert!(!t(300, 300, 599).is_valid(), "expire below range");
    assert!(!t(3600, 600, 172_801).is_valid(), "expire above range");
    assert!(!t(7200, 600, 7200).is_valid(), "expire not above refresh");
    assert!(!t(600, 7200, 7200).is_valid(), "expire not above retry");

    assert_eq!(t(0, 0, 0).clamped(), t(1, 1, 600));
    assert_eq!(
        t(u32::MAX, u32::MAX, u32::MAX).clamped(),
        t(86_400, 7_200, 172_800)
    );
    assert_eq!(t(300, 60, 3600).clamped(), t(300, 60, 3600));
}

// --------------------------------------------------------------- round trip

#[test]
fn serial_notify_roundtrip() {
    roundtrip(
        &hex!("01 00 1234 0000000c 01020304"),
        Packet::new(
            Version::V1,
            Pdu::SerialNotify {
                session_id: 0x1234,
                serial: 0x0102_0304,
            },
        ),
    );
    roundtrip(
        &hex!("00 00 ffff 0000000c ffffffff"),
        Packet::new(
            Version::V0,
            Pdu::SerialNotify {
                session_id: 0xffff,
                serial: u32::MAX,
            },
        ),
    );
}

#[test]
fn serial_query_roundtrip() {
    roundtrip(
        &hex!("01 01 1234 0000000c 01020304"),
        Packet::new(
            Version::V1,
            Pdu::SerialQuery {
                session_id: 0x1234,
                serial: 0x0102_0304,
            },
        ),
    );
    roundtrip(
        &hex!("00 01 0001 0000000c 00000000"),
        Packet::new(
            Version::V0,
            Pdu::SerialQuery {
                session_id: 1,
                serial: 0,
            },
        ),
    );
}

#[test]
fn reset_query_roundtrip() {
    roundtrip(
        &hex!("01 02 0000 00000008"),
        Packet::new(Version::V1, Pdu::ResetQuery),
    );
    roundtrip(
        &hex!("00 02 0000 00000008"),
        Packet::new(Version::V0, Pdu::ResetQuery),
    );
}

#[test]
fn cache_response_roundtrip() {
    roundtrip(
        &hex!("01 03 1234 00000008"),
        Packet::new(Version::V1, Pdu::CacheResponse { session_id: 0x1234 }),
    );
    roundtrip(
        &hex!("00 03 abcd 00000008"),
        Packet::new(Version::V0, Pdu::CacheResponse { session_id: 0xabcd }),
    );
}

#[test]
fn ipv4_prefix_roundtrip() {
    // 192.0.2.0/24, max length 24, AS 65001, announced.
    roundtrip(
        &hex!("01 04 0000 00000014  01 18 18 00  c0000200  0000fde9"),
        Packet::new(
            Version::V1,
            Pdu::Ipv4Prefix(v4(true, [192, 0, 2, 0], 24, 24, 65001)),
        ),
    );
    // 10.0.0.0/8, max length 32, AS 4200000000, withdrawn, version 0.
    roundtrip(
        &hex!("00 04 0000 00000014  00 08 20 00  0a000000  fa56ea00"),
        Packet::new(
            Version::V0,
            Pdu::Ipv4Prefix(v4(false, [10, 0, 0, 0], 8, 32, 4_200_000_000)),
        ),
    );
    // 0.0.0.0/0 with AS 0: "nobody may originate" for everything.
    roundtrip(
        &hex!("01 04 0000 00000014  01 00 00 00  00000000  00000000"),
        Packet::new(
            Version::V1,
            Pdu::Ipv4Prefix(v4(true, [0, 0, 0, 0], 0, 0, 0)),
        ),
    );
}

#[test]
fn ipv6_prefix_roundtrip() {
    // 2001:db8::/32, max length 48, AS 65002, announced.
    roundtrip(
        &hex!(
            "01 06 0000 00000020  01 20 30 00
             20010db8 00000000 00000000 00000000  0000fdea"
        ),
        Packet::new(
            Version::V1,
            Pdu::Ipv6Prefix(Ipv6Prefix {
                announce: true,
                addr: "2001:db8::".parse().unwrap(),
                prefix_len: 32,
                max_len: 48,
                asn: 65002,
            }),
        ),
    );
    // A host route, withdrawn, version 0.
    roundtrip(
        &hex!(
            "00 06 0000 00000020  00 80 80 00
             20010db8 00010002 00030004 00050006  00000001"
        ),
        Packet::new(
            Version::V0,
            Pdu::Ipv6Prefix(Ipv6Prefix {
                announce: false,
                addr: "2001:db8:1:2:3:4:5:6".parse().unwrap(),
                prefix_len: 128,
                max_len: 128,
                asn: 1,
            }),
        ),
    );
}

#[test]
fn end_of_data_v1_carries_the_three_intervals() {
    roundtrip(
        &hex!("01 07 1234 00000018  00000007  00000e10 00000258 00001c20"),
        Packet::new(
            Version::V1,
            Pdu::EndOfData(EndOfData {
                session_id: 0x1234,
                serial: 7,
                timers: Some(Timers::DEFAULT),
            }),
        ),
    );
    // Out-of-range intervals are the session's business, not the codec's.
    roundtrip(
        &hex!("01 07 0001 00000018  00000000  00000000 ffffffff 00000001"),
        Packet::new(
            Version::V1,
            Pdu::EndOfData(EndOfData {
                session_id: 1,
                serial: 0,
                timers: Some(Timers {
                    refresh: 0,
                    retry: u32::MAX,
                    expire: 1,
                }),
            }),
        ),
    );
}

#[test]
fn end_of_data_v0_has_no_intervals() {
    roundtrip(
        &hex!("00 07 1234 0000000c  00000007"),
        Packet::new(
            Version::V0,
            Pdu::EndOfData(EndOfData {
                session_id: 0x1234,
                serial: 7,
                timers: None,
            }),
        ),
    );
}

#[test]
fn end_of_data_emit_follows_the_version_not_the_field() {
    // Version 1 without intervals writes the defaults.
    let v1 = Packet::new(
        Version::V1,
        Pdu::EndOfData(EndOfData {
            session_id: 2,
            serial: 9,
            timers: None,
        }),
    );
    assert_eq!(
        emit(&v1),
        hex!("01 07 0002 00000018  00000009  00000e10 00000258 00001c20")
    );
    // Version 0 with intervals drops them.
    let v0 = Packet::new(
        Version::V0,
        Pdu::EndOfData(EndOfData {
            session_id: 2,
            serial: 9,
            timers: Some(Timers::DEFAULT),
        }),
    );
    assert_eq!(emit(&v0), hex!("00 07 0002 0000000c  00000009"));
}

#[test]
fn end_of_data_length_is_tied_to_the_version() {
    // A 24-octet End of Data in version 0 ...
    let wire = hex!("00 07 1234 00000018  00000007  00000e10 00000258 00001c20");
    assert_eq!(
        Packet::parse(&wire),
        Err(ParseError::BadLength {
            header: header_of(&wire),
            min: 12,
            max: 12
        })
    );
    // ... and a 12-octet one in version 1, or in version 2: "The Version
    // 2 End of Data PDU is the same as that of Version 1" (8210bis §5.7).
    for version in [1u8, 2] {
        let mut wire = hex!("01 07 1234 0000000c  00000007");
        wire[0] = version;
        assert_eq!(
            Packet::parse(&wire),
            Err(ParseError::BadLength {
                header: header_of(&wire),
                min: 24,
                max: 24
            })
        );
    }
}

#[test]
fn cache_reset_roundtrip() {
    roundtrip(
        &hex!("01 08 0000 00000008"),
        Packet::new(Version::V1, Pdu::CacheReset),
    );
    roundtrip(
        &hex!("00 08 0000 00000008"),
        Packet::new(Version::V0, Pdu::CacheReset),
    );
}

#[test]
fn router_key_roundtrip() {
    // Flags is the third header octet; the fourth is zero.
    roundtrip(
        &hex!(
            "01 09 01 00 00000025
             000102030405060708090a0b0c0d0e0f10111213
             0000fde9
             3003020100"
        ),
        Packet::new(
            Version::V1,
            Pdu::RouterKey(RouterKey {
                announce: true,
                ski: hex!("000102030405060708090a0b0c0d0e0f10111213"),
                asn: 65001,
                spki: hex!("3003020100").to_vec(),
            }),
        ),
    );
    // Withdrawal, with the smallest PDU the type allows (an empty key).
    roundtrip(
        &hex!(
            "01 09 00 00 00000020
             ffffffffffffffffffffffffffffffffffffffff
             00000000"
        ),
        Packet::new(
            Version::V1,
            Pdu::RouterKey(RouterKey {
                announce: false,
                ski: [0xff; 20],
                asn: 0,
                spki: vec![],
            }),
        ),
    );
}

#[test]
fn error_report_roundtrip() {
    // Code 5 about an eight-octet PDU of unknown type 5, with text.
    roundtrip(
        &hex!(
            "01 0a 0005 0000001b
             00000008  0105000000000008
             00000003  626164"
        ),
        Packet::new(
            Version::V1,
            Pdu::ErrorReport(ErrorReport {
                code: 5,
                pdu: hex!("0105000000000008").to_vec(),
                text: "bad".to_string(),
            }),
        ),
    );
    // No encapsulated PDU and no text: the 16-octet minimum.
    roundtrip(
        &hex!("00 0a 0002 00000010  00000000  00000000"),
        Packet::new(
            Version::V0,
            Pdu::ErrorReport(ErrorReport {
                code: 2,
                pdu: vec![],
                text: String::new(),
            }),
        ),
    );
    // A PDU but no text, and text in more than one UTF-8 octet per char.
    roundtrip(
        &hex!("01 0a 0000 00000018  00000008 0102000000000008  00000000"),
        Packet::new(
            Version::V1,
            Pdu::ErrorReport(ErrorReport {
                code: 0,
                pdu: hex!("0102000000000008").to_vec(),
                text: String::new(),
            }),
        ),
    );
    roundtrip(
        &hex!("01 0a 0001 00000016  00000000  00000006 e9a39be8a18c"),
        Packet::new(
            Version::V1,
            Pdu::ErrorReport(ErrorReport {
                code: 1,
                pdu: vec![],
                text: "飛行".to_string(),
            }),
        ),
    );
}

#[test]
fn error_report_keeps_a_code_it_does_not_know() {
    let wire = hex!("01 0a 00ff 00000010  00000000  00000000");
    let packet = Packet::parse(&wire).unwrap();
    let Pdu::ErrorReport(report) = &packet.pdu else {
        panic!("not an Error Report: {packet}");
    };
    assert_eq!(report.code, 255);
    assert_eq!(report.error_code(), None);
    assert_eq!(emit(&packet), wire);
}

// ------------------------------------------------------- version 2: ASPA

#[test]
fn aspa_roundtrip() {
    // 8210bis §5.12, Figure 11: Flags in the header's third octet, a
    // zero octet, the Customer AS, then the Provider ASes.
    roundtrip(
        &hex!("02 0b 01 00 00000014  0000fbf0  0000fbf1 0000fbf2"),
        Packet::new(Version::V2, aspa(true, 64496, &[64497, 64498])),
    );
    roundtrip(
        &hex!("02 0b 01 00 00000010  0000fbf0  0000fbf1"),
        Packet::new(Version::V2, aspa(true, 64496, &[64497])),
    );
    // AS 0 by itself: the customer has no provider at all.
    roundtrip(
        &hex!("02 0b 01 00 00000010  0000fbf0  00000000"),
        Packet::new(Version::V2, aspa(true, 64496, &[0])),
    );
    // A withdrawal: the Customer AS and nothing else. "The PDU Length
    // MUST be 12."
    roundtrip(
        &hex!("02 0b 00 00 0000000c  0000fbf0"),
        Packet::new(Version::V2, aspa(false, 64496, &[])),
    );
    // A cache that sends the withdrawn record's providers all the same
    // (RTRTR 0.3.3 does) is read: the record goes whole either way. The
    // list comes back as it was sent, and is held to no rule.
    roundtrip(
        &hex!("02 0b 00 00 00000014  0000fbf0  0000fbf1 0000fbf2"),
        Packet::new(Version::V2, aspa(false, 64496, &[64497, 64498])),
    );
    roundtrip(
        &hex!("02 0b 00 00 00000018  0000fbf0  0000fbf2 00000000 0000fbf2"),
        Packet::new(Version::V2, aspa(false, 64496, &[64498, 0, 64498])),
    );
    // AS numbers are 32 bits wide, at both ends of the range.
    roundtrip(
        &hex!("02 0b 01 00 00000018  ffffffff  00000001 80000000 fffffffe"),
        Packet::new(
            Version::V2,
            aspa(true, u32::MAX, &[1, 0x8000_0000, 0xffff_fffe]),
        ),
    );
    assert_eq!(
        Packet::new(Version::V2, aspa(true, 1, &[2])).pdu.pdu_type(),
        PduType::Aspa
    );
}

#[test]
fn aspa_is_not_a_pdu_of_versions_0_and_1() {
    for version in [0u8, 1] {
        let mut wire = hex!("02 0b 01 00 00000010  0000fbf0  0000fbf1");
        wire[0] = version;
        let err = Packet::parse(&wire).unwrap_err();
        assert_eq!(
            err,
            ParseError::UnsupportedPduType {
                header: header_of(&wire)
            }
        );
        assert_eq!(err.error_code(), ErrorCode::UnsupportedPduType);
    }
}

#[test]
fn aspa_holds_as_many_providers_as_the_largest_pdu() {
    // draft-ietf-sidrops-aspa-profile-32 §5.5 gives the figure.
    assert_eq!(MAX_ASPA_PROVIDERS, 16_380);
    let providers: Vec<u32> = (1..=16_380).collect();
    let packet = Packet::new(Version::V2, aspa(true, 64496, &providers));
    let wire = emit(&packet);
    assert_eq!(wire.len(), 65_532);
    assert_eq!(Packet::parse(&wire), Ok(packet));

    // One more is past "this length MUST NOT exceed 65,535 octets".
    let providers: Vec<u32> = (1..=16_381).collect();
    let wire = emit(&Packet::new(Version::V2, aspa(true, 64496, &providers)));
    assert_eq!(wire.len(), 65_536);
    let err = Packet::parse(&wire).unwrap_err();
    assert_eq!(
        err,
        ParseError::BadLength {
            header: header_of(&wire),
            min: 12,
            max: MAX_PDU_LEN
        }
    );
    // And it is refused from its header, before the rest has come.
    let mut buf = BytesMut::from(&wire[..HEADER_LEN]);
    assert_eq!(Packet::decode(&mut buf), Err(err));
}

#[test]
fn aspa_provider_list_rules() {
    // 8210bis §5.12: an announcement MUST "contain at least one Provider
    // ASN; list the Provider ASNs in increasing numerical order; not
    // include AS0 alongside other Provider ASNs; and not include
    // duplicate Provider ASNs", or Error Code 9 is returned.
    let cases: [(&[u8], AspaError, &str); 7] = [
        (
            &hex!("02 0b 01 00 0000000c  0000fbf0"),
            AspaError::NoProvider,
            "an announcement with no provider AS",
        ),
        (
            &hex!("02 0b 01 00 00000014  0000fbf0  0000fbf2 0000fbf1"),
            AspaError::Unordered { asn: 64497 },
            "provider AS 64497 is out of increasing order",
        ),
        (
            &hex!("02 0b 01 00 00000018  0000fbf0  0000fbf1 0000fbf3 0000fbf2"),
            AspaError::Unordered { asn: 64498 },
            "provider AS 64498 is out of increasing order",
        ),
        (
            &hex!("02 0b 01 00 00000014  0000fbf0  0000fbf1 0000fbf1"),
            AspaError::Duplicate { asn: 64497 },
            "provider AS 64497 is listed twice",
        ),
        (
            &hex!("02 0b 01 00 00000018  0000fbf0  0000fbf1 0000fbf2 0000fbf2"),
            AspaError::Duplicate { asn: 64498 },
            "provider AS 64498 is listed twice",
        ),
        (
            &hex!("02 0b 01 00 00000014  0000fbf0  00000000 0000fbf1"),
            AspaError::AsZeroAmongOthers,
            "AS 0 is listed beside other provider ASes",
        ),
        // AS 0 after another AS is out of order before it is anything
        // else.
        (
            &hex!("02 0b 01 00 00000014  0000fbf0  0000fbf1 00000000"),
            AspaError::Unordered { asn: 0 },
            "provider AS 0 is out of increasing order",
        ),
    ];
    for (wire, error, text) in cases {
        let err = Packet::parse(wire).unwrap_err();
        assert_eq!(
            err,
            ParseError::BadAspa {
                header: header_of(wire),
                error
            },
            "{text}"
        );
        assert_eq!(error.to_string(), text);
        assert_eq!(error.error_code(), ErrorCode::AspaProviderList, "{text}");
        assert_eq!(err.error_code(), ErrorCode::AspaProviderList, "{text}");
        assert_eq!(err.error_code().as_u16(), 9);
        assert_eq!(err.header(), Some(header_of(wire)));
        assert!(err.reportable());
        // The stream form reports it too, and leaves the PDU where it
        // is for the Error Report to copy.
        let mut buf = BytesMut::from(wire);
        assert_eq!(Packet::decode(&mut buf), Err(err));
        assert_eq!(&buf[..], wire);
    }
}

#[test]
fn aspa_whose_list_is_not_whole_as_numbers_is_corrupt() {
    // One, two and three octets past the Customer AS, and past one
    // Provider AS; announced and withdrawn.
    for flags in [0u8, 1] {
        for length in [13u32, 14, 15, 17, 18, 19] {
            let mut wire = vec![2, 11, flags, 0];
            wire.extend_from_slice(&length.to_be_bytes());
            wire.resize(length as usize, 0x11);
            let err = Packet::parse(&wire).unwrap_err();
            assert_eq!(
                err,
                ParseError::BadAspa {
                    header: header_of(&wire),
                    error: AspaError::RaggedLength
                },
                "flags {flags} length {length}"
            );
            assert_eq!(err.error_code(), ErrorCode::CorruptData);
            assert_eq!(
                AspaError::RaggedLength.to_string(),
                "the provider list is not a whole number of AS numbers"
            );
        }
    }
}

#[test]
fn aspa_list_error_names_the_first_rule_broken() {
    // The list of a withdrawal is held to no rule.
    let ok: [(bool, &[u32]); 9] = [
        (true, &[1]),
        (true, &[0]),
        (true, &[1, 2]),
        (true, &[1, 2, 3, u32::MAX]),
        (true, &[u32::MAX]),
        (false, &[]),
        (false, &[1]),
        (false, &[2, 1, 1]),
        (false, &[0, 1]),
    ];
    for (announce, providers) in ok {
        assert_eq!(Aspa::list_error(announce, providers), None, "{providers:?}");
    }
    let bad: [(bool, &[u32], AspaError); 8] = [
        (true, &[], AspaError::NoProvider),
        (true, &[2, 1], AspaError::Unordered { asn: 1 }),
        (true, &[1, 3, 2], AspaError::Unordered { asn: 2 }),
        (true, &[1, 1], AspaError::Duplicate { asn: 1 }),
        (true, &[0, 0], AspaError::Duplicate { asn: 0 }),
        (true, &[1, 2, 2, 1], AspaError::Duplicate { asn: 2 }),
        (true, &[0, 1], AspaError::AsZeroAmongOthers),
        (true, &[0, 1, 2], AspaError::AsZeroAmongOthers),
    ];
    for (announce, providers, error) in bad {
        assert_eq!(
            Aspa::list_error(announce, providers),
            Some(error),
            "{providers:?}"
        );
    }
}

#[test]
fn a_customer_among_its_own_providers_is_passed_on() {
    // The ASPA profile forbids it in the signed object (§3.3); 8210bis
    // has no such rule for the PDU, and the validator is the one to
    // apply it.
    roundtrip(
        &hex!("02 0b 01 00 00000014  0000fbf0  0000fbf0 0000fbf1"),
        Packet::new(Version::V2, aspa(true, 64496, &[64496, 64497])),
    );
}

#[test]
fn version_2_keeps_the_forms_of_version_1() {
    // "The Version 2 End of Data PDU is the same as that of Version 1",
    // and so is every other PDU of version 1: only the first octet
    // differs.
    let mut packets = reset_response();
    packets.extend(
        [
            Pdu::SerialNotify {
                session_id: 7,
                serial: 99,
            },
            Pdu::SerialQuery {
                session_id: 7,
                serial: 99,
            },
            Pdu::ResetQuery,
            Pdu::CacheReset,
            Pdu::Ipv4Prefix(v4(false, [10, 0, 0, 0], 8, 8, 64512)),
            Pdu::ErrorReport(ErrorReport::new(
                ErrorCode::CorruptData,
                &hex!("0204000000000014"),
                "broken",
            )),
        ]
        .map(|pdu| Packet::new(Version::V1, pdu)),
    );
    for v1 in packets {
        let mut wire = emit(&v1);
        assert_eq!(wire[0], 1);
        wire[0] = 2;
        let v2 = Packet::new(Version::V2, v1.pdu.clone());
        assert_eq!(Packet::parse(&wire).as_ref(), Ok(&v2), "{v1}");
        assert_eq!(emit(&v2), wire, "{v1}");
    }
}

// ------------------------------------------------- fields ignored on receipt

#[test]
fn zero_fields_and_reserved_flag_bits_are_ignored() {
    // RFC 8210 §5: "zero" fields MUST be ignored on receipt; so must the
    // flag bits above bit 0.
    let wire = hex!("01 04 beef 00000014  ff 18 18 77  c0000200  0000fde9");
    assert_eq!(
        Packet::parse(&wire),
        Ok(Packet::new(
            Version::V1,
            Pdu::Ipv4Prefix(v4(true, [192, 0, 2, 0], 24, 24, 65001))
        ))
    );
    let wire = hex!("01 04 0000 00000014  fe 18 18 00  c0000200  0000fde9");
    assert_eq!(
        Packet::parse(&wire),
        Ok(Packet::new(
            Version::V1,
            Pdu::Ipv4Prefix(v4(false, [192, 0, 2, 0], 24, 24, 65001))
        ))
    );
    for (wire, pdu) in [
        (hex!("01 02 beef 00000008"), Pdu::ResetQuery),
        (hex!("01 08 beef 00000008"), Pdu::CacheReset),
    ] {
        assert_eq!(Packet::parse(&wire), Ok(Packet::new(Version::V1, pdu)));
    }
    // Router Key: flag bits above bit 0, and the zero octet beside Flags.
    let wire = hex!(
        "01 09 fe 99 00000020
         0000000000000000000000000000000000000000
         00000001"
    );
    let Ok(Packet {
        pdu: Pdu::RouterKey(key),
        ..
    }) = Packet::parse(&wire)
    else {
        panic!("Router Key did not parse");
    };
    assert!(!key.announce);
    // ASPA: the same two octets of the header.
    for (wire, pdu) in [
        (
            &hex!("02 0b ff 99 00000010  0000fbf0  0000fbf1")[..],
            aspa(true, 64496, &[64497]),
        ),
        (
            &hex!("02 0b fe 99 0000000c  0000fbf0")[..],
            aspa(false, 64496, &[]),
        ),
    ] {
        let packet = Packet::new(Version::V2, pdu);
        assert_eq!(Packet::parse(wire).as_ref(), Ok(&packet));
        // And they are written as zero.
        assert_eq!(emit(&packet)[2] & 0xfe, 0);
        assert_eq!(emit(&packet)[3], 0);
    }
}

#[test]
fn prefix_address_is_kept_as_sent_and_net_clears_host_bits() {
    // 192.0.2.77/24: host bits set. Not an error at this layer.
    let wire = hex!("01 04 0000 00000014  01 18 18 00  c000024d  0000fde9");
    let Ok(Packet {
        pdu: Pdu::Ipv4Prefix(p),
        ..
    }) = Packet::parse(&wire)
    else {
        panic!("IPv4 Prefix did not parse");
    };
    assert_eq!(p.addr, Ipv4Addr::new(192, 0, 2, 77));
    assert_eq!(p.net(), "192.0.2.0/24".parse().unwrap());
    assert_eq!(emit(&Packet::new(Version::V1, Pdu::Ipv4Prefix(p))), wire);

    let p6 = Ipv6Prefix {
        announce: true,
        addr: "2001:db8:ffff::1".parse().unwrap(),
        prefix_len: 32,
        max_len: 32,
        asn: 1,
    };
    assert_eq!(p6.net(), "2001:db8::/32".parse().unwrap());

    // net() on hand-built values with an impossible length must not panic.
    assert_eq!(
        v4(true, [10, 1, 2, 3], 200, 200, 1).net(),
        "10.1.2.3/32".parse().unwrap()
    );
    let wild = Ipv6Prefix {
        prefix_len: 255,
        ..p6
    };
    assert_eq!(wild.net(), "2001:db8:ffff::1/128".parse().unwrap());
    assert_eq!(
        v4(true, [10, 1, 2, 3], 0, 0, 1).net(),
        "0.0.0.0/0".parse().unwrap()
    );
}

// ------------------------------------------------------------------ rejects

#[test]
fn bad_prefix_and_max_length_combinations() {
    let v4_wire = |prefix_len: u8, max_len: u8| {
        let mut w = hex!("01 04 0000 00000014  01 00 00 00  c0000200  0000fde9");
        w[9] = prefix_len;
        w[10] = max_len;
        w
    };
    for (prefix_len, max_len) in [(24, 23), (32, 0), (0, 33), (33, 33), (25, 24), (8, 255)] {
        let wire = v4_wire(prefix_len, max_len);
        assert_eq!(
            Packet::parse(&wire),
            Err(ParseError::BadPrefixLength {
                header: header_of(&wire),
                prefix_len,
                max_len,
                bits: 32
            }),
            "IPv4 {prefix_len}/{max_len}"
        );
    }
    for (prefix_len, max_len) in [(0, 0), (0, 32), (24, 24), (24, 32), (32, 32)] {
        assert!(Packet::parse(&v4_wire(prefix_len, max_len)).is_ok());
    }

    let v6_wire = |prefix_len: u8, max_len: u8| {
        let mut w = hex!(
            "01 06 0000 00000020  01 00 00 00
             20010db8 00000000 00000000 00000000  0000fdea"
        );
        w[9] = prefix_len;
        w[10] = max_len;
        w
    };
    for (prefix_len, max_len) in [(48, 47), (128, 0), (0, 129), (129, 129), (64, 255)] {
        let wire = v6_wire(prefix_len, max_len);
        assert_eq!(
            Packet::parse(&wire),
            Err(ParseError::BadPrefixLength {
                header: header_of(&wire),
                prefix_len,
                max_len,
                bits: 128
            }),
            "IPv6 {prefix_len}/{max_len}"
        );
    }
    for (prefix_len, max_len) in [(0, 0), (0, 128), (32, 48), (33, 128), (128, 128)] {
        assert!(Packet::parse(&v6_wire(prefix_len, max_len)).is_ok());
    }
}

#[test]
fn unsupported_version_is_reported_with_its_header() {
    // Beyond version 2 (draft 8210bis).
    for version in [3u8, 4, 127, 255] {
        let mut wire = hex!("00 02 0000 00000008");
        wire[0] = version;
        let err = Packet::parse(&wire).unwrap_err();
        assert_eq!(
            err,
            ParseError::UnsupportedVersion {
                header: header_of(&wire)
            }
        );
        assert_eq!(err.error_code(), ErrorCode::UnsupportedVersion);
        assert_eq!(err.header().unwrap().version, version);
        assert!(err.reportable());
    }
    // The version is judged before the type and the length.
    let wire = hex!("03 63 0000 00000001");
    assert!(matches!(
        Packet::parse(&wire),
        Err(ParseError::UnsupportedVersion { .. })
    ));
}

#[test]
fn unsupported_pdu_type_is_reported_with_its_header() {
    for typ in [5u8, 11, 12, 100, 255] {
        let mut wire = hex!("01 00 0000 00000008");
        wire[1] = typ;
        let err = Packet::parse(&wire).unwrap_err();
        assert_eq!(
            err,
            ParseError::UnsupportedPduType {
                header: header_of(&wire)
            }
        );
        assert_eq!(err.error_code(), ErrorCode::UnsupportedPduType);
        assert_eq!(err.header().unwrap().pdu_type, typ);
    }
    // Version 2 has type 11 and no other new one.
    for typ in [5u8, 12, 13, 100, 255] {
        let mut wire = hex!("02 00 0000 00000008");
        wire[1] = typ;
        assert_eq!(
            Packet::parse(&wire),
            Err(ParseError::UnsupportedPduType {
                header: header_of(&wire)
            })
        );
    }
}

#[test]
fn router_key_does_not_exist_in_version_0() {
    let wire = hex!(
        "00 09 01 00 00000025
         000102030405060708090a0b0c0d0e0f10111213
         0000fde9
         3003020100"
    );
    assert_eq!(
        Packet::parse(&wire),
        Err(ParseError::UnsupportedPduType {
            header: header_of(&wire)
        })
    );
}

#[test]
fn fixed_length_types_reject_every_other_length() {
    // (version, type, the one legal length)
    let fixed: [(u8, u8, u32); 22] = [
        (2, 0, 12),
        (2, 1, 12),
        (2, 2, 8),
        (2, 3, 8),
        (2, 4, 20),
        (2, 6, 32),
        (2, 7, 24),
        (2, 8, 8),
        (1, 0, 12),
        (1, 1, 12),
        (1, 2, 8),
        (1, 3, 8),
        (1, 4, 20),
        (1, 6, 32),
        (1, 7, 24),
        (1, 8, 8),
        (0, 0, 12),
        (0, 1, 12),
        (0, 2, 8),
        (0, 4, 20),
        (0, 6, 32),
        (0, 7, 12),
    ];
    for (version, typ, legal) in fixed {
        for length in [
            0u32,
            7,
            8,
            11,
            12,
            13,
            19,
            20,
            21,
            24,
            31,
            32,
            33,
            65_535,
            65_536,
            u32::MAX,
        ] {
            let mut wire = vec![version, typ, 0, 0];
            wire.extend_from_slice(&length.to_be_bytes());
            // Supply as many octets as the header claims, within reason,
            // so only the Length rule can be what fails.
            wire.resize((length as usize).clamp(HEADER_LEN, 64), 0);
            let result = Packet::parse(&wire);
            if length == legal {
                assert!(result.is_ok(), "v{version} type {typ} length {length}");
            } else {
                assert_eq!(
                    result,
                    Err(ParseError::BadLength {
                        header: header_of(&wire),
                        min: legal as usize,
                        max: legal as usize
                    }),
                    "v{version} type {typ} length {length}"
                );
            }
        }
    }
}

#[test]
fn variable_length_types_have_a_floor_and_the_cap() {
    // Router Key: 32 ..= MAX_PDU_LEN.  Error Report: 16 ..= MAX_PDU_LEN.
    // ASPA (version 2): 12 ..= MAX_PDU_LEN.
    for (version, typ, min) in [
        (1u8, 9u8, 32usize),
        (1, 10, 16),
        (2, 9, 32),
        (2, 10, 16),
        (2, 11, 12),
    ] {
        for length in [0, 8, min - 1, MAX_PDU_LEN + 1, u32::MAX as usize] {
            let mut wire = vec![version, typ, 0, 0];
            wire.extend_from_slice(&(length as u32).to_be_bytes());
            let err = Packet::parse(&wire).unwrap_err();
            assert_eq!(
                err,
                ParseError::BadLength {
                    header: header_of(&wire),
                    min,
                    max: MAX_PDU_LEN
                },
                "type {typ} length {length}"
            );
            assert_eq!(err.error_code(), ErrorCode::CorruptData);
        }
    }
    // The cap itself is accepted: a Router Key that fills it.
    let key = Packet::new(
        Version::V1,
        Pdu::RouterKey(RouterKey {
            announce: true,
            ski: [7; 20],
            asn: 1,
            spki: vec![0xaa; MAX_PDU_LEN - 32],
        }),
    );
    let wire = emit(&key);
    assert_eq!(wire.len(), MAX_PDU_LEN);
    assert_eq!(Packet::parse(&wire), Ok(key));
}

#[test]
fn parse_wants_exactly_one_pdu() {
    let wire = hex!("01 04 0000 00000014  01 18 18 00  c0000200  0000fde9");
    assert_eq!(
        Packet::parse(&[]),
        Err(ParseError::Truncated { need: 8, got: 0 })
    );
    assert_eq!(
        Packet::parse(&wire[..7]),
        Err(ParseError::Truncated { need: 8, got: 7 })
    );
    for got in 8..wire.len() {
        assert_eq!(
            Packet::parse(&wire[..got]),
            Err(ParseError::Truncated { need: 20, got })
        );
    }
    let mut long = wire.to_vec();
    long.extend_from_slice(&hex!("01 02 0000"));
    let err = Packet::parse(&long).unwrap_err();
    assert_eq!(
        err,
        ParseError::TrailingBytes {
            header: header_of(&wire),
            extra: 4
        }
    );
    assert_eq!(err.error_code(), ErrorCode::CorruptData);
    assert_eq!(
        ParseError::Truncated { need: 8, got: 0 }.header(),
        None,
        "no header to report when fewer than eight octets arrived"
    );
}

#[test]
fn error_report_inner_lengths_must_add_up() {
    let bad = |wire: &[u8]| {
        let err = Packet::parse(wire).unwrap_err();
        assert_eq!(
            err,
            ParseError::BadErrorReport {
                header: header_of(wire)
            },
            "{wire:02x?}"
        );
        assert_eq!(err.error_code(), ErrorCode::CorruptData);
        // RFC 8210 §5.11: never answer an Error Report with one.
        assert!(!err.reportable());
    };
    // Encapsulated length runs past the PDU.
    bad(&hex!("01 0a 0000 00000010  00000001  00000000"));
    bad(&hex!("01 0a 0000 00000010  ffffffff  00000000"));
    // Encapsulated PDU leaves no room for the text length field.
    bad(&hex!("01 0a 0000 00000014  00000005  0102030405 000000"));
    // Text length too large, too small, absurd.
    bad(&hex!("01 0a 0000 00000013  00000000  00000004  626164"));
    bad(&hex!("01 0a 0000 00000013  00000000  00000002  626164"));
    bad(&hex!("01 0a 0000 00000013  00000000  ffffffff  626164"));
    // Octets left over after the text.
    bad(&hex!(
        "01 0a 0000 0000001c  00000008 0105000000000008  00000003 626164 00"
    ));
}

#[test]
fn error_report_text_that_is_not_utf8_is_replaced_not_rejected() {
    let wire = hex!("01 0a 0000 00000013  00000000  00000003  62ff64");
    let Ok(Packet {
        pdu: Pdu::ErrorReport(report),
        ..
    }) = Packet::parse(&wire)
    else {
        panic!("Error Report did not parse");
    };
    assert_eq!(report.text, "b\u{fffd}d");
}

#[test]
fn error_report_new_truncates_to_fit() {
    let small = ErrorReport::new(
        ErrorCode::UnsupportedPduType,
        &[1, 5, 0, 0, 0, 0, 0, 8],
        "x",
    );
    assert_eq!(small.code, 5);
    assert_eq!(small.error_code(), Some(ErrorCode::UnsupportedPduType));
    assert_eq!(small.pdu, [1, 5, 0, 0, 0, 0, 0, 8]);
    assert_eq!(small.text, "x");

    // An oversized erroneous PDU and an oversized text: the report still
    // parses, i.e. it fits MAX_PDU_LEN.
    let huge_pdu = vec![0x55u8; 200_000];
    let huge_text = "é".repeat(4_000); // two octets per char
    let report = ErrorReport::new(ErrorCode::CorruptData, &huge_pdu, &huge_text);
    assert_eq!(report.text.len(), MAX_ERROR_TEXT_LEN);
    assert_eq!(report.text.chars().count(), MAX_ERROR_TEXT_LEN / 2);
    let packet = Packet::new(Version::V1, Pdu::ErrorReport(report));
    let wire = emit(&packet);
    assert_eq!(wire.len(), MAX_PDU_LEN);
    assert_eq!(Packet::parse(&wire), Ok(packet));

    // The cut lands on a character boundary: 1023 octets of ASCII and
    // then a two-octet char straddling the limit.
    let straddle = format!("{}é", "a".repeat(MAX_ERROR_TEXT_LEN - 1));
    let report = ErrorReport::new(ErrorCode::InternalError, &[], &straddle);
    assert_eq!(report.text.len(), MAX_ERROR_TEXT_LEN - 1);
    assert!(report.pdu.is_empty());
}

// ------------------------------------------------------------------- stream

/// What a cache sends in answer to a Reset Query, version 1.
fn reset_response() -> Vec<Packet> {
    vec![
        Packet::new(Version::V1, Pdu::CacheResponse { session_id: 42 }),
        Packet::new(
            Version::V1,
            Pdu::Ipv4Prefix(v4(true, [192, 0, 2, 0], 24, 24, 65001)),
        ),
        Packet::new(
            Version::V1,
            Pdu::Ipv6Prefix(Ipv6Prefix {
                announce: true,
                addr: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
                prefix_len: 32,
                max_len: 48,
                asn: 65002,
            }),
        ),
        Packet::new(
            Version::V1,
            Pdu::RouterKey(RouterKey {
                announce: true,
                ski: [3; 20],
                asn: 65001,
                spki: vec![0x30, 0x03, 0x02, 0x01, 0x00],
            }),
        ),
        Packet::new(
            Version::V1,
            Pdu::Ipv4Prefix(v4(true, [198, 51, 100, 0], 24, 32, 0)),
        ),
        Packet::new(
            Version::V1,
            Pdu::EndOfData(EndOfData {
                session_id: 42,
                serial: 1000,
                timers: Some(Timers {
                    refresh: 600,
                    retry: 600,
                    expire: 7200,
                }),
            }),
        ),
    ]
}

#[test]
fn decode_takes_pdus_off_a_stream_in_any_chunking() {
    let packets = reset_response();
    let mut wire = Vec::new();
    for p in &packets {
        wire.extend_from_slice(&emit(p));
    }
    // Feed the stream in chunks of every size from one octet up.
    for chunk in 1..=wire.len() {
        let mut buf = BytesMut::new();
        let mut got = Vec::new();
        for piece in wire.chunks(chunk) {
            buf.extend_from_slice(piece);
            while let Some(packet) = Packet::decode(&mut buf).unwrap() {
                got.push(packet);
            }
        }
        assert!(buf.is_empty(), "chunk size {chunk}");
        assert_eq!(got, packets, "chunk size {chunk}");
    }
}

#[test]
fn decode_waits_for_a_whole_pdu() {
    let wire = hex!("01 07 1234 00000018  00000007  00000e10 00000258 00001c20");
    for got in 0..wire.len() {
        let mut buf = BytesMut::from(&wire[..got]);
        assert_eq!(Packet::decode(&mut buf), Ok(None), "{got} octets");
        assert_eq!(buf.len(), got, "nothing consumed while waiting");
    }
    let mut buf = BytesMut::from(&wire[..]);
    assert!(Packet::decode(&mut buf).unwrap().is_some());
    assert!(buf.is_empty());
}

#[test]
fn decode_rejects_a_bad_header_without_waiting_for_the_body() {
    // Only the eight header octets have arrived.
    let cases: [(&[u8], ErrorCode); 8] = [
        // A fixed-length type claiming four gigabytes.
        (&hex!("01 04 0000 ffffffff"), ErrorCode::CorruptData),
        // An Error Report longer than the cap.
        (&hex!("01 0a 0000 00010000"), ErrorCode::CorruptData),
        // A Length smaller than the header itself.
        (&hex!("01 02 0000 00000000"), ErrorCode::CorruptData),
        // Unknown version; unknown type.
        (&hex!("03 02 0000 00000008"), ErrorCode::UnsupportedVersion),
        (&hex!("01 05 0000 00000008"), ErrorCode::UnsupportedPduType),
        // An ASPA PDU longer than the cap, and one too short for its
        // Customer AS.
        (&hex!("02 0b 0100 00010000"), ErrorCode::CorruptData),
        (&hex!("02 0b 0100 0000000b"), ErrorCode::CorruptData),
        // An ASPA PDU in a version that has none.
        (&hex!("01 0b 0100 00000010"), ErrorCode::UnsupportedPduType),
    ];
    for (wire, code) in cases {
        let mut buf = BytesMut::from(wire);
        let err = Packet::decode(&mut buf).unwrap_err();
        assert_eq!(err.error_code(), code, "{wire:02x?}");
        assert_eq!(err.header(), Some(header_of(wire)));
        assert_eq!(&buf[..], wire, "buffer left for the Error Report");
    }
}

#[test]
fn decode_leaves_the_buffer_alone_when_the_body_is_bad() {
    // A good PDU, then a prefix PDU whose max length is below its prefix
    // length, then another good one.
    let good = hex!("01 03 002a 00000008");
    let bad = hex!("01 04 0000 00000014  01 18 10 00  c0000200  0000fde9");
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&good);
    buf.extend_from_slice(&bad);
    buf.extend_from_slice(&good);

    assert_eq!(
        Packet::decode(&mut buf),
        Ok(Some(Packet::new(
            Version::V1,
            Pdu::CacheResponse { session_id: 42 }
        )))
    );
    let err = Packet::decode(&mut buf).unwrap_err();
    assert!(matches!(err, ParseError::BadPrefixLength { .. }));
    assert_eq!(
        &buf[..bad.len()],
        bad,
        "the offending PDU is still in front"
    );
    assert_eq!(buf.len(), bad.len() + good.len());

    // The session would answer with this and drop the connection.
    let length = err.header().unwrap().length as usize;
    let report = ErrorReport::new(err.error_code(), &buf[..length], &err.to_string());
    assert_eq!(report.pdu, bad);
    assert!(report.text.contains("prefix length 24 and max length 16"));
}

#[test]
fn mixed_versions_on_one_stream_are_decoded_as_sent() {
    // Version negotiation (RFC 8210 §7): a version 1 router may get a
    // version 0 answer. The codec reports each PDU's own version and
    // leaves the decision to the session.
    let mut buf = BytesMut::new();
    buf.extend_from_slice(&hex!("00 03 0001 00000008"));
    buf.extend_from_slice(&hex!("00 07 0001 0000000c 00000005"));
    buf.extend_from_slice(&hex!("01 00 0001 0000000c 00000006"));
    buf.extend_from_slice(&hex!("02 00 0001 0000000c 00000006"));
    let versions: Vec<Version> = std::iter::from_fn(|| Packet::decode(&mut buf).unwrap())
        .map(|p| p.version)
        .collect();
    assert_eq!(
        versions,
        [Version::V0, Version::V0, Version::V1, Version::V2]
    );
}

// ------------------------------------------------------------------ display

#[test]
fn display_is_one_line_per_pdu() {
    let lines: Vec<String> = reset_response().iter().map(|p| p.to_string()).collect();
    assert_eq!(
        lines,
        [
            "v1 Cache Response session 42",
            "v1 IPv4 Prefix announce 192.0.2.0/24 max 24 AS65001",
            "v1 IPv6 Prefix announce 2001:db8::/32 max 48 AS65002",
            "v1 Router Key announce AS65001 key of 5 octets",
            "v1 IPv4 Prefix announce 198.51.100.0/24 max 32 AS0",
            "v1 End of Data session 42 serial 1000 refresh 600 retry 600 expire 7200",
        ]
    );
    let more = [
        (
            Packet::new(
                Version::V0,
                Pdu::SerialQuery {
                    session_id: 7,
                    serial: 99,
                },
            ),
            "v0 Serial Query session 7 serial 99",
        ),
        (Packet::new(Version::V1, Pdu::ResetQuery), "v1 Reset Query"),
        (
            Packet::new(
                Version::V0,
                Pdu::EndOfData(EndOfData {
                    session_id: 7,
                    serial: 99,
                    timers: None,
                }),
            ),
            "v0 End of Data session 7 serial 99",
        ),
        (
            Packet::new(
                Version::V1,
                Pdu::Ipv4Prefix(v4(false, [10, 0, 0, 0], 8, 8, 64512)),
            ),
            "v1 IPv4 Prefix withdraw 10.0.0.0/8 max 8 AS64512",
        ),
        (
            Packet::new(
                Version::V1,
                Pdu::ErrorReport(ErrorReport::new(ErrorCode::NoDataAvailable, &[], "")),
            ),
            "v1 Error Report 2 (No Data Available)",
        ),
        (
            Packet::new(
                Version::V1,
                Pdu::ErrorReport(ErrorReport {
                    code: 77,
                    pdu: vec![],
                    text: "who knows".to_string(),
                }),
            ),
            "v1 Error Report 77: who knows",
        ),
        (
            Packet::new(Version::V2, aspa(true, 64496, &[64497, 64498])),
            "v2 ASPA announce AS64496 providers 64497 64498",
        ),
        (
            Packet::new(Version::V2, aspa(true, 64496, &[0])),
            "v2 ASPA announce AS64496 providers 0",
        ),
        (
            Packet::new(Version::V2, aspa(false, 64496, &[])),
            "v2 ASPA withdraw AS64496",
        ),
        (
            Packet::new(Version::V2, aspa(false, 64496, &[64497])),
            "v2 ASPA withdraw AS64496 providers 64497",
        ),
        // A list of any length is one line: the first eight, and how
        // many there are.
        (
            Packet::new(Version::V2, aspa(true, 64496, &[1, 2, 3, 4, 5, 6, 7, 8])),
            "v2 ASPA announce AS64496 providers 1 2 3 4 5 6 7 8",
        ),
        (
            Packet::new(Version::V2, aspa(true, 64496, &[1, 2, 3, 4, 5, 6, 7, 8, 9])),
            "v2 ASPA announce AS64496 providers 1 2 3 4 5 6 7 8 … (9 in all)",
        ),
        (
            Packet::new(
                Version::V2,
                Pdu::ErrorReport(ErrorReport::new(ErrorCode::CacheRestart, &[], "back soon")),
            ),
            "v2 Error Report 12 (Cache Restart): back soon",
        ),
    ];
    for (packet, line) in more {
        assert_eq!(packet.to_string(), line);
    }
    let wire = hex!("01 04 0000 00000015");
    assert_eq!(
        Packet::parse(&wire).unwrap_err().to_string(),
        "length is not 20 (version 1 type 4 length 21)"
    );
    let wire = hex!("02 0b 01 00 00000014  0000fbf0  0000fbf1 0000fbf1");
    assert_eq!(
        Packet::parse(&wire).unwrap_err().to_string(),
        "provider AS 64497 is listed twice (version 2 type 11 length 20)"
    );
}

// ---------------------------------------------------------------- no panics

/// A small deterministic generator, so the test needs no dependency and
/// fails the same way every time.
struct Lcg(u64);

impl Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as u32
    }
}

/// Run both entry points over `wire`; the result does not matter, only
/// that neither panics and that `decode` consumes exactly the Length of
/// the PDU it returns, or nothing.
fn exercise(wire: &[u8]) {
    let _ = Packet::parse(wire);
    let mut buf = BytesMut::from(wire);
    loop {
        let before = buf.len();
        // Not `wire_len()`: an Error Report whose text is not UTF-8 is
        // re-emitted longer than it arrived (replacement characters).
        let claimed = Header::parse(&buf).map(|h| h.length as usize);
        match Packet::decode(&mut buf) {
            Ok(Some(_)) => {
                assert_eq!(Some(before - buf.len()), claimed, "{wire:02x?}");
            }
            Ok(None) => {
                assert_eq!(buf.len(), before);
                break;
            }
            Err(_) => {
                assert_eq!(buf.len(), before);
                break;
            }
        }
    }
}

#[test]
fn no_input_panics_the_parser() {
    let mut valid: Vec<Vec<u8>> = reset_response().iter().map(emit).collect();
    valid.push(emit(&Packet::new(
        Version::V1,
        Pdu::ErrorReport(ErrorReport::new(
            ErrorCode::CorruptData,
            &hex!("0104000000000014"),
            "broken",
        )),
    )));
    valid.push(hex!("00 07 1234 0000000c 00000007").to_vec());
    valid.push(hex!("02 0b 01 00 00000018  0000fbf0  0000fbf1 0000fbf2 0000fbf3").to_vec());
    valid.push(hex!("02 0b 01 00 00000010  0000fbf0  00000000").to_vec());
    valid.push(hex!("02 0b 00 00 0000000c  0000fbf0").to_vec());
    valid.push(hex!("02 0b 00 00 00000010  0000fbf0  00000000").to_vec());
    valid.push(hex!("02 07 1234 00000018  00000007  00000e10 00000258 00001c20").to_vec());

    // Every truncation, and every single-octet change, of every valid PDU.
    for wire in &valid {
        for end in 0..=wire.len() {
            exercise(&wire[..end]);
        }
        for at in 0..wire.len() {
            for value in [0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff] {
                let mut mutated = wire.clone();
                mutated[at] = value;
                exercise(&mutated);
            }
        }
    }

    // Random octets behind every (version, type) pair worth trying, with
    // a Length that is sometimes honest and sometimes not.
    let mut rng = Lcg(0x5eed);
    for _ in 0..20_000 {
        let body_len = (rng.next_u32() % 80) as usize;
        let mut wire = vec![(rng.next_u32() % 3) as u8, (rng.next_u32() % 13) as u8];
        wire.extend_from_slice(&(rng.next_u32() as u16).to_be_bytes());
        let length = match rng.next_u32() % 4 {
            0 => rng.next_u32(),
            1 => rng.next_u32() % 64,
            _ => (HEADER_LEN + body_len) as u32,
        };
        wire.extend_from_slice(&length.to_be_bytes());
        wire.extend((0..body_len).map(|_| rng.next_u32() as u8));
        exercise(&wire);
    }
}
