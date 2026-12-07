//! What real caches send: octets recorded on 2026-12-07 from StayRTR
//! 0.6.4, RTRTR 0.3.3 and Routinator 0.16.2, each serving three VRPs and
//! answering queries written by hand.
//!
//! The streams are decoded as the daemon decodes them, one PDU at a time
//! from a buffer, and every PDU is emitted again to the octets it came
//! from.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::BytesMut;
use hex_literal::hex;
use rtr_packet::{
    EndOfData, ErrorCode, ErrorReport, Ipv4Prefix, Ipv6Prefix, Packet, ParseError, Pdu, Timers,
    Version,
};

/// Every PDU of `wire`, which must hold whole PDUs and nothing else.
fn decode(wire: &[u8]) -> Vec<Packet> {
    let mut buf = BytesMut::from(wire);
    let mut packets = Vec::new();
    while let Some(packet) = Packet::decode(&mut buf).expect("a PDU") {
        packets.push(packet);
    }
    assert!(buf.is_empty(), "{} octets left", buf.len());
    let mut again = BytesMut::new();
    for packet in &packets {
        packet.emit(&mut again);
    }
    assert_eq!(&again[..], wire, "emitted as received");
    packets
}

fn v4(addr: [u8; 4], asn: u32) -> Pdu {
    v4_max(addr, 24, asn)
}

fn v4_max(addr: [u8; 4], max_len: u8, asn: u32) -> Pdu {
    Pdu::Ipv4Prefix(Ipv4Prefix {
        announce: true,
        addr: Ipv4Addr::from(addr),
        prefix_len: 24,
        max_len,
        asn,
    })
}

/// The PDUs of `wire`, all of `version`.
fn pdus(wire: &[u8], version: Version) -> Vec<Pdu> {
    decode(wire)
        .into_iter()
        .map(|packet| {
            assert_eq!(packet.version, version);
            packet.pdu
        })
        .collect()
}

fn v6() -> Pdu {
    Pdu::Ipv6Prefix(Ipv6Prefix {
        announce: true,
        addr: "2001:db8:1::".parse::<Ipv6Addr>().unwrap(),
        prefix_len: 48,
        max_len: 48,
        asn: 65001,
    })
}

// ------------------------------------------------------------------ StayRTR
//
// Run with `-rtr.refresh 120 -rtr.retry 10 -rtr.expire 600`.

const TIMERS: Timers = Timers {
    refresh: 120,
    retry: 10,
    expire: 600,
};

/// The answer to a version 1 Reset Query.
#[test]
fn stayrtr_reset_query_version_1() {
    let wire = hex!(
        "01037dcb00000008"
        "01060000000000200130300020010db80001000000000000000000000000fde9"
        "0104000000000014011818000a0100000000fde9"
        "0104000000000014011818000a0300000000fde9"
        "01077dcb0000001800000000000000780000000a00000258"
    );
    let pdus: Vec<Pdu> = decode(&wire)
        .into_iter()
        .map(|packet| {
            assert_eq!(packet.version, Version::V1);
            packet.pdu
        })
        .collect();
    assert_eq!(
        pdus,
        [
            Pdu::CacheResponse { session_id: 32203 },
            v6(),
            v4([10, 1, 0, 0], 65001),
            v4([10, 3, 0, 0], 65001),
            Pdu::EndOfData(EndOfData {
                session_id: 32203,
                serial: 0,
                timers: Some(TIMERS),
            }),
        ]
    );
    // The intervals are inside the ranges of RFC 8210 §6 as sent.
    assert_eq!(TIMERS.clamped(), TIMERS);
}

/// The answer to a Serial Query from the serial the cache is at: nothing
/// between Cache Response and End of Data.
#[test]
fn stayrtr_serial_query_with_nothing_new() {
    let wire = hex!(
        "01037dcb00000008"
        "01077dcb0000001800000000000000780000000a00000258"
    );
    let pdus: Vec<Pdu> = decode(&wire).into_iter().map(|packet| packet.pdu).collect();
    assert_eq!(
        pdus,
        [
            Pdu::CacheResponse { session_id: 32203 },
            Pdu::EndOfData(EndOfData {
                session_id: 32203,
                serial: 0,
                timers: Some(TIMERS),
            }),
        ]
    );
}

/// The answer to a Serial Query from a serial the cache does not know.
#[test]
fn stayrtr_serial_query_from_an_unknown_serial() {
    let packets = decode(&hex!("0108000000000008"));
    assert_eq!(packets, [Packet::new(Version::V1, Pdu::CacheReset)]);
}

/// The answer to a version 0 Reset Query: the same VRPs in version 0,
/// under a Session ID of its own, and an End of Data with no intervals.
#[test]
fn stayrtr_reset_query_version_0() {
    let wire = hex!(
        "00037d6700000008"
        "00060000000000200130300020010db80001000000000000000000000000fde9"
        "0004000000000014011818000a0100000000fde9"
        "0004000000000014011818000a0300000000fde9"
        "00077d670000000c00000000"
    );
    let pdus: Vec<Pdu> = decode(&wire)
        .into_iter()
        .map(|packet| {
            assert_eq!(packet.version, Version::V0);
            packet.pdu
        })
        .collect();
    assert_eq!(
        pdus,
        [
            Pdu::CacheResponse { session_id: 32103 },
            v6(),
            v4([10, 1, 0, 0], 65001),
            v4([10, 3, 0, 0], 65001),
            Pdu::EndOfData(EndOfData {
                session_id: 32103,
                serial: 0,
                timers: None,
            }),
        ]
    );
}

/// The answer to a Serial Query under a Session ID that is not the
/// cache's (RFC 8210 §5.1), after which it closes. The text ends in a
/// NUL, which is kept as sent and left out of what is printed.
#[test]
fn stayrtr_serial_query_under_another_session_id() {
    let wire = hex!(
        "010a00000000003e000000000000002e"
        "53657373696f6e204944206d69736d617463683a20636c69656e742069732064"
        "6573796e6368726f6e697a656400"
    );
    let packets = decode(&wire);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].version, Version::V1);
    let Pdu::ErrorReport(report) = &packets[0].pdu else {
        panic!("{}", packets[0]);
    };
    assert_eq!(report.error_code(), Some(ErrorCode::CorruptData));
    assert!(report.pdu.is_empty());
    assert_eq!(
        report.text,
        "Session ID mismatch: client is desynchronized\0"
    );
    assert_eq!(
        report.printable_text(),
        "Session ID mismatch: client is desynchronized"
    );
    assert_eq!(
        packets[0].to_string(),
        "v1 Error Report 0 (Corrupt Data): Session ID mismatch: client is desynchronized"
    );
}

/// The answer to a query in a version the cache does not speak (2 was
/// sent): an Error Report in the version it does speak, and the close.
#[test]
fn stayrtr_query_in_a_version_it_does_not_speak() {
    let wire = hex!(
        "010a0004000000250000000000000015"
        "4261642070726f746f636f6c2076657273696f6e00"
    );
    let packets = decode(&wire);
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0].version, Version::V1);
    let Pdu::ErrorReport(report) = &packets[0].pdu else {
        panic!("{}", packets[0]);
    };
    assert_eq!(report.error_code(), Some(ErrorCode::UnsupportedVersion));
    assert_eq!(report.printable_text(), "Bad protocol version");
}

// -------------------------------------------------- RTRTR and Routinator
//
// Both are built on the same RTR library and answer alike.

/// RTRTR's answer to a version 1 Reset Query: IPv4 before IPv6, and the
/// default intervals of RFC 8210 §6.
#[test]
fn rtrtr_reset_query_version_1() {
    let wire = hex!(
        "0103ba7900000008"
        "0104000000000014011818000a0100000000fde9"
        "0104000000000014011818000a0300000000fde9"
        "01060000000000200130300020010db80001000000000000000000000000fde9"
        "0107ba79000000180000000000000e100000025800001c20"
    );
    assert_eq!(
        pdus(&wire, Version::V1),
        [
            Pdu::CacheResponse { session_id: 47737 },
            v4([10, 1, 0, 0], 65001),
            v4([10, 3, 0, 0], 65001),
            v6(),
            Pdu::EndOfData(EndOfData {
                session_id: 47737,
                serial: 0,
                timers: Some(Timers::default()),
            }),
        ]
    );
}

/// Routinator's answer to a version 1 Reset Query. Its Refresh interval
/// is the time to its next validation run: five seconds here, with
/// `--refresh 10`.
#[test]
fn routinator_reset_query_version_1() {
    let wire = hex!(
        "0103baad00000008"
        "0104000000000014011818000a0100000000fde9"
        "010400000000001401181a000a0200000000fdf1"
        "01060000000000200130300020010db80001000000000000000000000000fde9"
        "0107baad0000001800000000000000050000025800001c20"
    );
    let timers = Timers {
        refresh: 5,
        retry: 600,
        expire: 7200,
    };
    assert_eq!(
        pdus(&wire, Version::V1),
        [
            Pdu::CacheResponse { session_id: 47789 },
            v4([10, 1, 0, 0], 65001),
            v4_max([10, 2, 0, 0], 26, 65009),
            v6(),
            Pdu::EndOfData(EndOfData {
                session_id: 47789,
                serial: 0,
                timers: Some(timers),
            }),
        ]
    );
    assert!(timers.is_valid());
}

/// Routinator's answer to a version 0 Reset Query: under the same
/// Session ID as in version 1.
#[test]
fn routinator_reset_query_version_0() {
    let wire = hex!(
        "0003baad00000008"
        "0004000000000014011818000a0100000000fde9"
        "000400000000001401181a000a0200000000fdf1"
        "00060000000000200130300020010db80001000000000000000000000000fde9"
        "0007baad0000000c00000000"
    );
    assert_eq!(
        pdus(&wire, Version::V0),
        [
            Pdu::CacheResponse { session_id: 47789 },
            v4([10, 1, 0, 0], 65001),
            v4_max([10, 2, 0, 0], 26, 65009),
            v6(),
            Pdu::EndOfData(EndOfData {
                session_id: 47789,
                serial: 0,
                timers: None,
            }),
        ]
    );
}

/// The answer of both to a Serial Query under a Session ID that is not
/// theirs: a Cache Reset, and the connection stays.
#[test]
fn rtrtr_and_routinator_serial_query_under_another_session_id() {
    let packets = decode(&hex!("0108000000000008"));
    assert_eq!(packets, [Packet::new(Version::V1, Pdu::CacheReset)]);
}

/// Both speak version 2 (draft-ietf-sidrops-8210bis) and answer a
/// version 2 query in it. This codec does not read version 2: a router
/// that asks in version 1 is answered in version 1.
#[test]
fn rtrtr_and_routinator_version_2_is_not_read() {
    let wire = hex!("0203ba7900000008");
    let error = Packet::parse(&wire).unwrap_err();
    assert!(matches!(error, ParseError::UnsupportedVersion { .. }));
    assert_eq!(error.error_code(), ErrorCode::UnsupportedVersion);
    assert!(error.reportable());
    let mut buf = BytesMut::from(&wire[..]);
    assert_eq!(Packet::decode(&mut buf), Err(error));
}

// ---------------------------------------------------- the text of a report

/// The text of an Error Report is the peer's: what is printed of it has
/// no control character in it and an end.
#[test]
fn the_text_of_a_report_is_printed_without_its_control_characters() {
    let report = |text: &str| ErrorReport {
        code: 2,
        pdu: Vec::new(),
        text: text.to_string(),
    };
    assert_eq!(report("").printable_text(), "");
    assert_eq!(report("\0\0").printable_text(), "");
    assert_eq!(report("no data yet").printable_text(), "no data yet");
    // A line of the peer's making, an escape sequence, a NUL in the
    // middle, DEL and a C1 control.
    assert_eq!(
        report("x\r\n2026 WARN fake\x1b[2Jy\0z\x7f\u{9b}").printable_text(),
        "x\u{fffd}\u{fffd}2026 WARN fake\u{fffd}[2Jy\u{fffd}z\u{fffd}\u{fffd}"
    );
    // What is not a control character is the text's own.
    assert_eq!(report("データなし – ž").printable_text(), "データなし – ž");
    let long = "é".repeat(5000);
    assert_eq!(report(&long).printable_text().chars().count(), 1024);
    // And so it is in the line a PDU is traced as.
    let packet = Packet::new(Version::V1, Pdu::ErrorReport(report("a\nb\0")));
    assert_eq!(
        packet.to_string(),
        "v1 Error Report 2 (No Data Available): a\u{fffd}b"
    );
}
