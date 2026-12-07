//! Wire round-trip, fixed-vector and structural-validation tests for the
//! BMP codec.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, UNIX_EPOCH};

use bmp_packet::{
    BgpPdu, BmpMessage, COMMON_HEADER_LEN, Initiation, InitiationTlv, PER_PEER_HEADER_LEN,
    ParseError, PeerDown, PeerDownReason, PeerDownTlv, PeerFlags, PeerType, PeerUp, PeerUpTlv,
    PerPeerHeader, RouteMonitoring, Stat, StatisticsReport, Termination, TerminationReason,
    TerminationTlv,
};
use bytes::BytesMut;
use hex_literal::hex;

// --- BGP messages to carry -------------------------------------------------

/// OPEN: version 4, AS 65000, hold time 180, BGP ID 10.0.0.1, no options.
const OPEN_A: [u8; 29] = hex!("ffffffffffffffffffffffffffffffff 001d 01 04 fde8 00b4 0a000001 00");
/// OPEN: version 4, AS 65001, hold time 90, BGP ID 10.0.0.2, no options.
const OPEN_B: [u8; 29] = hex!("ffffffffffffffffffffffffffffffff 001d 01 04 fde9 005a 0a000002 00");
/// UPDATE with nothing in it: the IPv4-unicast End-of-RIB marker.
const UPDATE_EOR: [u8; 23] = hex!("ffffffffffffffffffffffffffffffff 0017 02 0000 0000");
/// NOTIFICATION: Cease, Administrative Shutdown.
const NOTIFICATION: [u8; 21] = hex!("ffffffffffffffffffffffffffffffff 0015 03 06 02");

fn pdu(bytes: &[u8]) -> BgpPdu {
    BgpPdu::new(bytes.to_vec()).expect("a well-framed BGP message")
}

// --- helpers ---------------------------------------------------------------

fn emit(message: &BmpMessage) -> BytesMut {
    let mut buf = BytesMut::new();
    message.emit(&mut buf);
    buf
}

/// Emit, parse back, and require the same message and the whole buffer.
fn roundtrip(message: &BmpMessage) -> BytesMut {
    let bytes = emit(message);
    let (parsed, used) = BmpMessage::parse(&bytes).expect("what was emitted must parse");
    assert_eq!(used, bytes.len(), "the message is the whole buffer");
    assert_eq!(&parsed, message);
    bytes
}

fn v4_peer() -> PerPeerHeader {
    PerPeerHeader::new(
        PeerType::GlobalInstance,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
        65001,
        Ipv4Addr::new(10, 0, 0, 2),
    )
}

fn v6_peer() -> PerPeerHeader {
    PerPeerHeader::new(
        PeerType::GlobalInstance,
        IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap()),
        65001,
        Ipv4Addr::new(10, 0, 0, 2),
    )
}

/// One of every message, for the sweeps.
fn samples() -> Vec<BmpMessage> {
    let mut vrf_peer = v4_peer();
    vrf_peer.peer_type = PeerType::RdInstance;
    vrf_peer.distinguisher = hex!("0000fde800000064"); // RD 65000:100
    vec![
        BmpMessage::Initiation(Initiation {
            tlvs: vec![
                InitiationTlv::SysName("r1".into()),
                InitiationTlv::SysDescr("zebra-rs".into()),
                InitiationTlv::String("free text".into()),
            ],
        }),
        BmpMessage::Termination(Termination {
            tlvs: vec![
                TerminationTlv::String("bye".into()),
                TerminationTlv::Reason(TerminationReason::PermanentlyAdminClosed),
            ],
        }),
        BmpMessage::PeerUp(PeerUp {
            peer: v4_peer(),
            local_address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
            local_port: 179,
            remote_port: 40000,
            sent_open: pdu(&OPEN_A),
            received_open: pdu(&OPEN_B),
            tlvs: vec![PeerUpTlv::AdminLabel("transit".into())],
        }),
        BmpMessage::PeerUp(PeerUp {
            peer: v6_peer(),
            local_address: IpAddr::V6("2001:db8::2".parse::<Ipv6Addr>().unwrap()),
            local_port: 40001,
            remote_port: 179,
            sent_open: pdu(&OPEN_A),
            received_open: pdu(&OPEN_B),
            tlvs: vec![],
        }),
        BmpMessage::RouteMonitoring(RouteMonitoring {
            peer: vrf_peer.clone(),
            update: pdu(&UPDATE_EOR),
        }),
        BmpMessage::StatisticsReport(StatisticsReport {
            peer: v4_peer(),
            stats: vec![
                Stat::RejectedPrefixes(7),
                Stat::AdjRibIn(1_000_000),
                Stat::AdjRibInFamily {
                    afi: 2,
                    safi: 1,
                    routes: 200_000,
                },
            ],
        }),
        BmpMessage::PeerDown(PeerDown {
            peer: v4_peer(),
            reason: PeerDownReason::LocalNotification(pdu(&NOTIFICATION)),
        }),
        BmpMessage::PeerDown(PeerDown {
            peer: v6_peer(),
            reason: PeerDownReason::LocalNoNotification { fsm_event: 10 },
        }),
        BmpMessage::PeerDown(PeerDown {
            peer: vrf_peer,
            reason: PeerDownReason::RemoteNoNotification,
        }),
        BmpMessage::PeerDown(PeerDown {
            peer: PerPeerHeader::loc_rib(65000, Ipv4Addr::new(10, 0, 0, 1)),
            reason: PeerDownReason::LocalSystemClosed(vec![PeerDownTlv::VrfTableName(
                "global".into(),
            )]),
        }),
        BmpMessage::Unknown {
            typ: bmp_packet::TYPE_ROUTE_MIRRORING,
            body: hex!("0102030405").to_vec(),
        },
    ]
}

// --- fixed vectors ---------------------------------------------------------

#[test]
fn initiation_wire_format() {
    let message = BmpMessage::Initiation(Initiation {
        tlvs: vec![
            InitiationTlv::SysName("r1".into()),
            InitiationTlv::SysDescr("zebra-rs".into()),
        ],
    });
    let bytes = roundtrip(&message);
    assert_eq!(
        &bytes[..],
        hex!(
            "03 00000018 04"              // version 3, length 24, Initiation
            "0002 0002 7231"              // sysName "r1"
            "0001 0008 7a656272612d7273"  // sysDescr "zebra-rs"
        )
    );
}

#[test]
fn termination_wire_format() {
    let message = BmpMessage::Termination(Termination {
        tlvs: vec![TerminationTlv::Reason(TerminationReason::AdminClosed)],
    });
    let bytes = roundtrip(&message);
    assert_eq!(&bytes[..], hex!("03 0000000c 05 0001 0002 0000"));
}

#[test]
fn route_monitoring_wire_format() {
    let mut peer = v4_peer();
    peer.flags = PeerFlags::default().with(PeerFlags::L, true);
    peer.set_time(UNIX_EPOCH + Duration::new(1_700_000_000, 250_000_000));
    let message = BmpMessage::RouteMonitoring(RouteMonitoring {
        peer,
        update: pdu(&UPDATE_EOR),
    });
    let bytes = roundtrip(&message);
    assert_eq!(
        &bytes[..],
        hex!(
            "03 00000047 00"                    // version 3, length 71, Route Monitoring
            "00"                                // Global Instance Peer
            "40"                                // L: post-policy
            "0000000000000000"                  // distinguisher
            "000000000000000000000000 c0000201" // 192.0.2.1
            "0000fde9"                          // AS 65001
            "0a000002"                          // BGP ID 10.0.0.2
            "6553f100 0003d090"                 // 1700000000.250000
            "ffffffffffffffffffffffffffffffff 0017 02 0000 0000"
        )
    );
    assert_eq!(bytes.len(), COMMON_HEADER_LEN + PER_PEER_HEADER_LEN + 23);
}

#[test]
fn peer_up_wire_format() {
    let message = BmpMessage::PeerUp(PeerUp {
        peer: v4_peer(),
        local_address: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)),
        local_port: 179,
        remote_port: 40000,
        sent_open: pdu(&OPEN_A),
        received_open: pdu(&OPEN_B),
        tlvs: vec![PeerUpTlv::VrfTableName("red".into())],
    });
    let bytes = roundtrip(&message);
    let body = &bytes[COMMON_HEADER_LEN + PER_PEER_HEADER_LEN..];
    assert_eq!(bytes[5], 3, "Peer Up");
    assert_eq!(
        body,
        [
            &hex!("000000000000000000000000 c0000202")[..], // local address
            &hex!("00b3 9c40")[..],                         // ports 179, 40000
            &OPEN_A[..],
            &OPEN_B[..],
            &hex!("0003 0003 726564")[..], // VRF/Table Name "red"
        ]
        .concat()
    );
}

#[test]
fn statistics_wire_format() {
    let message = BmpMessage::StatisticsReport(StatisticsReport {
        peer: v4_peer(),
        stats: vec![
            Stat::RejectedPrefixes(7),
            Stat::LocRib(0x0102_0304_0506_0708),
            Stat::AdjRibOutPostFamily {
                afi: 1,
                safi: 128,
                routes: 9,
            },
        ],
    });
    let bytes = roundtrip(&message);
    assert_eq!(
        &bytes[COMMON_HEADER_LEN + PER_PEER_HEADER_LEN..],
        hex!(
            "00000003"                             // three statistics
            "0000 0004 00000007"                   // type 0, 32-bit counter
            "0008 0008 0102030405060708"           // type 8, 64-bit gauge
            "0011 000b 0001 80 0000000000000009"   // type 17, AFI 1, SAFI 128
        )
    );
}

#[test]
fn peer_down_wire_format() {
    let body = |reason| {
        let bytes = roundtrip(&BmpMessage::PeerDown(PeerDown {
            peer: v4_peer(),
            reason,
        }));
        assert_eq!(bytes[5], 2, "Peer Down");
        bytes[COMMON_HEADER_LEN + PER_PEER_HEADER_LEN..].to_vec()
    };
    assert_eq!(
        body(PeerDownReason::LocalNotification(pdu(&NOTIFICATION))),
        [&[1u8][..], &NOTIFICATION[..]].concat()
    );
    assert_eq!(
        body(PeerDownReason::LocalNoNotification { fsm_event: 10 }),
        hex!("02 000a")
    );
    assert_eq!(
        body(PeerDownReason::RemoteNotification(pdu(&NOTIFICATION))),
        [&[3u8][..], &NOTIFICATION[..]].concat()
    );
    assert_eq!(body(PeerDownReason::RemoteNoNotification), hex!("04"));
    assert_eq!(body(PeerDownReason::PeerDeconfigured), hex!("05"));
    assert_eq!(
        body(PeerDownReason::LocalSystemClosed(vec![
            PeerDownTlv::VrfTableName("global".into())
        ])),
        hex!("06 0003 0006 676c6f62616c")
    );
    assert_eq!(
        body(PeerDownReason::Unknown {
            reason: 200,
            data: vec![0xaa, 0xbb],
        }),
        hex!("c8 aabb")
    );
}

// --- per-peer header -------------------------------------------------------

#[test]
fn ipv6_peer_sets_the_v_flag_on_the_wire_only() {
    let message = BmpMessage::RouteMonitoring(RouteMonitoring {
        peer: v6_peer(),
        update: pdu(&UPDATE_EOR),
    });
    let bytes = roundtrip(&message);
    assert_eq!(bytes[COMMON_HEADER_LEN + 1], 0x80, "V on the wire");
    assert_eq!(
        &bytes[COMMON_HEADER_LEN + 10..COMMON_HEADER_LEN + 26],
        hex!("20010db8000000000000000000000001")
    );
    // ... and the address, not the flags, carries it once parsed.
    let (BmpMessage::RouteMonitoring(parsed), _) = BmpMessage::parse(&bytes).unwrap() else {
        panic!("Route Monitoring");
    };
    assert_eq!(parsed.peer.flags, PeerFlags::default());
    assert!(parsed.peer.address.is_ipv6());
}

#[test]
fn a_stray_v_flag_does_not_survive_an_ipv4_address() {
    let mut peer = v4_peer();
    peer.flags = PeerFlags(PeerFlags::V | PeerFlags::L | PeerFlags::O);
    let bytes = emit(&BmpMessage::RouteMonitoring(RouteMonitoring {
        peer,
        update: pdu(&UPDATE_EOR),
    }));
    assert_eq!(bytes[COMMON_HEADER_LEN + 1], PeerFlags::L | PeerFlags::O);
}

#[test]
fn flag_accessors() {
    let flags = PeerFlags(PeerFlags::L | PeerFlags::O);
    assert!(flags.post_policy());
    assert!(flags.adj_rib_out());
    assert!(!flags.legacy_as_path());
    assert_eq!(flags.with(PeerFlags::L, false), PeerFlags(PeerFlags::O));
    assert_eq!(
        flags.with(PeerFlags::A, true),
        PeerFlags(PeerFlags::L | PeerFlags::A | PeerFlags::O)
    );
}

/// RFC 9069: peer type 3, zero address, the router's own AS and router-id,
/// and bit 0 of the flags is F, not V.
#[test]
fn loc_rib_peer_up() {
    let mut peer = PerPeerHeader::loc_rib(65000, Ipv4Addr::new(10, 0, 0, 1));
    peer.flags = PeerFlags(PeerFlags::F);
    let message = BmpMessage::PeerUp(PeerUp {
        peer,
        local_address: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        local_port: 0,
        remote_port: 0,
        sent_open: pdu(&OPEN_A),
        received_open: pdu(&OPEN_A),
        tlvs: vec![PeerUpTlv::VrfTableName("global".into())],
    });
    let bytes = roundtrip(&message);
    let header = &bytes[COMMON_HEADER_LEN..COMMON_HEADER_LEN + PER_PEER_HEADER_LEN];
    assert_eq!(
        header,
        hex!(
            "03"                               // Loc-RIB Instance Peer
            "80"                               // F: filtered
            "0000000000000000"                 // distinguisher
            "00000000000000000000000000000000" // no peer address
            "0000fde8"                         // the router's AS
            "0a000001"                         // the router's ID
            "00000000 00000000"                // no timestamp
        )
    );
    let (BmpMessage::PeerUp(parsed), _) = BmpMessage::parse(&bytes).unwrap() else {
        panic!("Peer Up");
    };
    assert!(
        parsed.peer.flags.has(PeerFlags::F),
        "F is kept, it is not V"
    );
    assert_eq!(parsed.peer.address, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
}

#[test]
fn unknown_peer_type_roundtrips() {
    let mut peer = v6_peer();
    peer.peer_type = PeerType::Unknown(77);
    roundtrip(&BmpMessage::RouteMonitoring(RouteMonitoring {
        peer,
        update: pdu(&UPDATE_EOR),
    }));
}

#[test]
fn timestamp() {
    let mut peer = v4_peer();
    assert_eq!(peer.time(), None, "zero is 'not known'");
    let at = UNIX_EPOCH + Duration::new(1_700_000_000, 123_456_000);
    peer.set_time(at);
    assert_eq!((peer.ts_sec, peer.ts_usec), (1_700_000_000, 123_456));
    assert_eq!(peer.time(), Some(at));
    // Past what 32 bits of seconds hold: the last second, not a wrap.
    peer.set_time(UNIX_EPOCH + Duration::from_secs(u64::from(u32::MAX) + 10));
    assert_eq!(peer.ts_sec, u32::MAX);
    // Garbage microseconds off the wire must not overflow.
    peer.ts_usec = u32::MAX;
    assert!(peer.time().is_some());
}

// --- every message ---------------------------------------------------------

#[test]
fn every_message_roundtrips() {
    for message in samples() {
        roundtrip(&message);
    }
}

#[test]
fn every_statistic_roundtrips() {
    let family = |make: fn(u16, u8, u64) -> Stat| make(2, 1, u64::MAX);
    let stats = vec![
        Stat::RejectedPrefixes(1),
        Stat::DuplicateAdvertisements(2),
        Stat::DuplicateWithdraws(3),
        Stat::ClusterListLoops(4),
        Stat::AsPathLoops(5),
        Stat::OriginatorIdLoops(6),
        Stat::AsConfedLoops(7),
        Stat::AdjRibIn(8),
        Stat::LocRib(9),
        family(|afi, safi, routes| Stat::AdjRibInFamily { afi, safi, routes }),
        family(|afi, safi, routes| Stat::LocRibFamily { afi, safi, routes }),
        Stat::TreatAsWithdrawUpdates(11),
        Stat::TreatAsWithdrawPrefixes(12),
        Stat::DuplicateUpdates(u32::MAX),
        Stat::AdjRibOutPre(14),
        Stat::AdjRibOutPost(15),
        family(|afi, safi, routes| Stat::AdjRibOutPreFamily { afi, safi, routes }),
        family(|afi, safi, routes| Stat::AdjRibOutPostFamily { afi, safi, routes }),
        Stat::Unknown {
            typ: 4242,
            value: vec![1, 2, 3],
        },
    ];
    // The type numbers are 0..=17 in declaration order.
    for (n, stat) in stats.iter().take(18).enumerate() {
        assert_eq!(stat.typ(), n as u16);
    }
    roundtrip(&BmpMessage::StatisticsReport(StatisticsReport {
        peer: v4_peer(),
        stats,
    }));
}

/// RFC 7854 §4.8: unexpected data in a known statistic is ignored, not an
/// error. It is kept as received instead.
#[test]
fn statistic_of_an_unexpected_size_is_kept_raw() {
    let mut bytes = BytesMut::new();
    BmpMessage::StatisticsReport(StatisticsReport {
        peer: v4_peer(),
        stats: vec![],
    })
    .emit(&mut bytes);
    // Replace the empty list with one type-7 gauge that is 4 octets, not 8.
    bytes.truncate(COMMON_HEADER_LEN + PER_PEER_HEADER_LEN);
    bytes.extend_from_slice(&hex!("00000001 0007 0004 deadbeef"));
    let len = bytes.len() as u32;
    bytes[1..5].copy_from_slice(&len.to_be_bytes());

    let (BmpMessage::StatisticsReport(report), _) = BmpMessage::parse(&bytes).unwrap() else {
        panic!("Statistics Report");
    };
    assert_eq!(
        report.stats,
        vec![Stat::Unknown {
            typ: 7,
            value: hex!("deadbeef").to_vec(),
        }]
    );
    // And it goes back out as it came in.
    assert_eq!(emit(&BmpMessage::StatisticsReport(report)), bytes);
}

#[test]
fn unknown_tlvs_roundtrip() {
    let unknown = |typ| (typ, vec![0xde, 0xad]);
    let (typ, value) = unknown(999);
    roundtrip(&BmpMessage::Initiation(Initiation {
        tlvs: vec![InitiationTlv::Unknown {
            typ,
            value: value.clone(),
        }],
    }));
    roundtrip(&BmpMessage::Termination(Termination {
        tlvs: vec![
            TerminationTlv::Reason(TerminationReason::Unknown(9)),
            TerminationTlv::Unknown {
                typ,
                value: value.clone(),
            },
        ],
    }));
    // Types 1 and 2 are sysDescr and sysName in an Initiation; in a Peer Up
    // they are reserved (RFC 9736) and must not be read as such.
    let mut bytes = emit(&BmpMessage::PeerUp(PeerUp {
        peer: v4_peer(),
        local_address: IpAddr::V4(Ipv4Addr::LOCALHOST),
        local_port: 1,
        remote_port: 2,
        sent_open: pdu(&OPEN_A),
        received_open: pdu(&OPEN_B),
        tlvs: vec![PeerUpTlv::Unknown { typ: 2, value }],
    }));
    let (BmpMessage::PeerUp(up), _) = BmpMessage::parse(&bytes).unwrap() else {
        panic!("Peer Up");
    };
    assert!(matches!(up.tlvs[..], [PeerUpTlv::Unknown { typ: 2, .. }]));
    // Text that is not UTF-8 is read with replacement characters.
    bytes.clear();
    bytes.extend_from_slice(&hex!("03 0000000c 04 0002 0002 72ff"));
    let (BmpMessage::Initiation(init), _) = BmpMessage::parse(&bytes).unwrap() else {
        panic!("Initiation");
    };
    assert_eq!(init.tlvs, vec![InitiationTlv::SysName("r\u{fffd}".into())]);
}

#[test]
fn text_longer_than_a_tlv_can_hold_is_cut_between_characters() {
    // 65534 ASCII octets then a 3-octet character: it does not fit whole.
    let long = format!("{}\u{20ac}", "x".repeat(65534));
    let bytes = emit(&BmpMessage::Initiation(Initiation {
        tlvs: vec![InitiationTlv::String(long)],
    }));
    let (BmpMessage::Initiation(init), used) = BmpMessage::parse(&bytes).unwrap() else {
        panic!("Initiation");
    };
    assert_eq!(used, bytes.len());
    assert_eq!(init.tlvs, vec![InitiationTlv::String("x".repeat(65534))]);
}

// --- framing ---------------------------------------------------------------

#[test]
fn a_stream_is_read_message_by_message() {
    let messages = samples();
    let mut stream = BytesMut::new();
    for message in &messages {
        message.emit(&mut stream);
    }
    let mut input = &stream[..];
    for message in &messages {
        assert_eq!(
            BmpMessage::frame_len(input).unwrap(),
            Some(emit(message).len())
        );
        let (parsed, used) = BmpMessage::parse(input).unwrap();
        assert_eq!(&parsed, message);
        input = &input[used..];
    }
    assert!(input.is_empty());
}

#[test]
fn frame_len_waits_for_the_header_then_judges_it() {
    assert_eq!(BmpMessage::frame_len(&[]), Ok(None));
    assert_eq!(BmpMessage::frame_len(&hex!("03 00000006")), Ok(None));
    assert_eq!(BmpMessage::frame_len(&hex!("03 00000006 04")), Ok(Some(6)));
    assert_eq!(
        BmpMessage::frame_len(&hex!("02 00000006 04")),
        Err(ParseError::BadVersion { version: 2 })
    );
    assert_eq!(
        BmpMessage::frame_len(&hex!("03 00000005 04")),
        Err(ParseError::BadMessageLength { declared: 5 })
    );
    // An empty Initiation is a whole message.
    assert_eq!(
        BmpMessage::parse(&hex!("03 00000006 04")),
        Ok((BmpMessage::Initiation(Initiation::default()), 6))
    );
}

/// A buffer that ends anywhere inside a message is `Incomplete`, with the
/// number of octets to wait for.
#[test]
fn every_prefix_of_a_message_is_incomplete() {
    for message in samples() {
        let bytes = emit(&message);
        for cut in 0..bytes.len() {
            let need = if cut < COMMON_HEADER_LEN {
                COMMON_HEADER_LEN
            } else {
                bytes.len()
            };
            assert_eq!(
                BmpMessage::parse(&bytes[..cut]),
                Err(ParseError::Incomplete { need, got: cut }),
                "{message:?} cut at {cut}"
            );
        }
    }
}

/// A message whose header declares it shorter than it is ends inside one of
/// its fields. That is an error or — where the cut falls between two TLVs —
/// a shorter message; it is never a panic and never reads past the declared
/// length.
#[test]
fn a_message_cut_short_by_its_own_length_never_panics() {
    for message in samples() {
        let bytes = emit(&message);
        for cut in COMMON_HEADER_LEN..bytes.len() {
            let mut short = bytes[..cut].to_vec();
            short[1..5].copy_from_slice(&(cut as u32).to_be_bytes());
            // Octets of the original past the cut stay in the buffer, as the
            // next message of a stream would: they must not be read.
            let mut stream = short.clone();
            stream.extend_from_slice(&[0xee; 64]);
            match BmpMessage::parse(&stream) {
                Ok((parsed, used)) => {
                    assert_eq!(used, cut);
                    assert_eq!(emit(&parsed), short, "{message:?} cut at {cut}");
                }
                Err(ParseError::Incomplete { .. }) => {
                    panic!("{message:?} cut at {cut}: the frame is whole")
                }
                Err(_) => {}
            }
        }
    }
}

/// Bytes that are nobody's message: a sound header over noise. Whatever
/// parses must emit and parse to the same thing again.
#[test]
fn noise_never_panics() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        // xorshift64
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let samples: Vec<BytesMut> = samples().iter().map(emit).collect();
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..20_000 {
        let mut bytes = if round % 2 == 0 {
            // Pure noise behind a sound header.
            let len = (next() % 200) as usize + COMMON_HEADER_LEN;
            let mut bytes: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            bytes[0] = 3;
            bytes[5] = (next() % 8) as u8;
            bytes
        } else {
            // A real message with a few octets of its body flipped.
            let mut bytes = samples[(next() % samples.len() as u64) as usize].to_vec();
            for _ in 0..=(next() % 3) {
                if bytes.len() > COMMON_HEADER_LEN {
                    let at =
                        COMMON_HEADER_LEN + (next() as usize) % (bytes.len() - COMMON_HEADER_LEN);
                    bytes[at] = next() as u8;
                }
            }
            bytes
        };
        let len = bytes.len() as u32;
        bytes[1..5].copy_from_slice(&len.to_be_bytes());
        match BmpMessage::parse(&bytes) {
            Ok((parsed, used)) => {
                accepted += 1;
                assert_eq!(used, bytes.len());
                let again = emit(&parsed);
                let (reparsed, _) = BmpMessage::parse(&again).expect("emitted output parses");
                assert_eq!(reparsed, parsed);
            }
            Err(e) => {
                refused += 1;
                assert!(
                    !matches!(e, ParseError::Incomplete { .. }),
                    "the frame is whole"
                );
            }
        }
    }
    // The sweep is only worth its name if it reaches both outcomes often.
    assert!(accepted > 2_000, "{accepted} accepted");
    assert!(refused > 2_000, "{refused} refused");
}

// --- structural errors -----------------------------------------------------

/// Build a message of `typ` around `body`.
fn frame(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![3, 0, 0, 0, 0, typ];
    bytes.extend_from_slice(body);
    let len = bytes.len() as u32;
    bytes[1..5].copy_from_slice(&len.to_be_bytes());
    bytes
}

fn header_bytes() -> Vec<u8> {
    let mut buf = BytesMut::new();
    v4_peer().emit(&mut buf);
    buf.to_vec()
}

fn parse_err(typ: u8, body: &[u8]) -> ParseError {
    BmpMessage::parse(&frame(typ, body)).expect_err("a malformed message")
}

#[test]
fn per_peer_header_must_be_whole() {
    assert_eq!(
        parse_err(0, &header_bytes()[..41]),
        ParseError::Truncated {
            what: "per-peer header",
            need: 42,
            got: 41,
        }
    );
}

#[test]
fn route_monitoring_carries_exactly_one_bgp_message() {
    let with = |update: &[u8]| parse_err(0, &[&header_bytes()[..], update].concat());
    assert_eq!(
        with(&[]),
        ParseError::Truncated {
            what: "BGP message header",
            need: 19,
            got: 0,
        }
    );
    let mut bad_marker = UPDATE_EOR;
    bad_marker[3] = 0;
    assert_eq!(with(&bad_marker), ParseError::BadBgpMarker);
    // Length under the header size, and length past the end.
    let mut short = UPDATE_EOR;
    short[16..18].copy_from_slice(&18u16.to_be_bytes());
    assert_eq!(
        with(&short),
        ParseError::BadBgpLength {
            declared: 18,
            got: 23,
        }
    );
    let mut long = UPDATE_EOR;
    long[16..18].copy_from_slice(&24u16.to_be_bytes());
    assert_eq!(
        with(&long),
        ParseError::BadBgpLength {
            declared: 24,
            got: 23,
        }
    );
    assert_eq!(
        with(&[&UPDATE_EOR[..], &[0u8][..]].concat()),
        ParseError::TrailingBytes {
            what: "BGP message",
            extra: 1,
        }
    );
}

#[test]
fn bgp_pdu_is_checked_when_built() {
    assert!(BgpPdu::new(OPEN_A.to_vec()).is_ok());
    assert_eq!(pdu(&OPEN_A).typ(), BgpPdu::OPEN);
    assert_eq!(pdu(&UPDATE_EOR).typ(), BgpPdu::UPDATE);
    assert_eq!(pdu(&NOTIFICATION).typ(), BgpPdu::NOTIFICATION);
    assert_eq!(pdu(&NOTIFICATION).body(), hex!("0602"));
    assert_eq!(pdu(&OPEN_A).as_bytes(), OPEN_A);
    assert!(matches!(
        BgpPdu::new(OPEN_A[..18].to_vec()),
        Err(ParseError::Truncated { .. })
    ));
    assert_eq!(
        BgpPdu::new([&OPEN_A[..], &OPEN_B[..]].concat()),
        Err(ParseError::TrailingBytes {
            what: "BGP message",
            extra: 29,
        })
    );
    assert_eq!(BgpPdu::new(vec![0u8; 19]), Err(ParseError::BadBgpMarker));
}

#[test]
fn peer_up_needs_both_opens() {
    let fixed = hex!("000000000000000000000000 c0000202 00b3 9c40");
    let with = |rest: &[u8]| parse_err(3, &[&header_bytes()[..], rest].concat());
    assert_eq!(
        with(&fixed[..19]),
        ParseError::Truncated {
            what: "Peer Up local address and ports",
            need: 20,
            got: 19,
        }
    );
    // One OPEN only: the second is missing altogether.
    assert_eq!(
        with(&[&fixed[..], &OPEN_A[..]].concat()),
        ParseError::Truncated {
            what: "BGP message header",
            need: 19,
            got: 0,
        }
    );
    // The first OPEN claims more than both together hold.
    let mut greedy = OPEN_A;
    greedy[16..18].copy_from_slice(&100u16.to_be_bytes());
    assert_eq!(
        with(&[&fixed[..], &greedy[..], &OPEN_B[..]].concat()),
        ParseError::BadBgpLength {
            declared: 100,
            got: 58,
        }
    );
    // A TLV after the OPENs that runs past the end.
    assert_eq!(
        with(
            &[
                &fixed[..],
                &OPEN_A[..],
                &OPEN_B[..],
                &hex!("0000 0005 6162")[..]
            ]
            .concat()
        ),
        ParseError::TlvTruncated {
            what: "Peer Up TLV",
            typ: 0,
            declared: 5,
            got: 2,
        }
    );
}

#[test]
fn peer_down_reasons_are_sized() {
    let with = |rest: &[u8]| parse_err(2, &[&header_bytes()[..], rest].concat());
    assert_eq!(
        with(&[]),
        ParseError::Truncated {
            what: "Peer Down reason",
            need: 1,
            got: 0,
        }
    );
    assert_eq!(
        with(&hex!("02 00")),
        ParseError::Truncated {
            what: "Peer Down FSM event",
            need: 2,
            got: 1,
        }
    );
    assert_eq!(
        with(&hex!("02 000a 00")),
        ParseError::TrailingBytes {
            what: "the Peer Down FSM event",
            extra: 1,
        }
    );
    for reason in [4u8, 5] {
        assert_eq!(
            with(&[reason, 0, 0]),
            ParseError::TrailingBytes {
                what: "the Peer Down reason",
                extra: 2,
            }
        );
    }
    // Reasons 1 and 3 carry a NOTIFICATION and nothing else.
    for reason in [1u8, 3] {
        assert_eq!(
            with(&[reason]),
            ParseError::Truncated {
                what: "BGP message header",
                need: 19,
                got: 0,
            }
        );
    }
    assert_eq!(
        with(&hex!("06 0003 00")),
        ParseError::TlvHeaderTruncated {
            what: "Peer Down TLV",
            got: 3,
        }
    );
}

#[test]
fn tlv_lists_must_end_on_a_tlv() {
    assert_eq!(
        parse_err(4, &hex!("0002 0002 7231 00")),
        ParseError::TlvHeaderTruncated {
            what: "Initiation TLV",
            got: 1,
        }
    );
    assert_eq!(
        parse_err(4, &hex!("0002 0003 7231")),
        ParseError::TlvTruncated {
            what: "Initiation TLV",
            typ: 2,
            declared: 3,
            got: 2,
        }
    );
    // The Termination reason is two octets, no more and no fewer.
    for value in [&hex!("00")[..], &hex!("000000")[..]] {
        let body = [
            &hex!("0001")[..],
            &(value.len() as u16).to_be_bytes(),
            value,
        ]
        .concat();
        assert_eq!(
            parse_err(5, &body),
            ParseError::BadTlvLength {
                what: "Termination TLV",
                typ: 1,
                len: value.len(),
            }
        );
    }
}

#[test]
fn statistics_count_must_match_what_follows() {
    let with = |rest: &[u8]| parse_err(1, &[&header_bytes()[..], rest].concat());
    assert_eq!(
        with(&hex!("000000")),
        ParseError::Truncated {
            what: "Stats Count",
            need: 4,
            got: 3,
        }
    );
    // Two announced, one present.
    assert_eq!(
        with(&hex!("00000002 0000 0004 00000007")),
        ParseError::TlvHeaderTruncated {
            what: "statistic",
            got: 0,
        }
    );
    // One announced, two present.
    assert_eq!(
        with(&hex!("00000001 0000 0004 00000007 0000 0004 00000008")),
        ParseError::TrailingBytes {
            what: "the last statistic",
            extra: 8,
        }
    );
    // A count of four billion over an empty body: an error, not an
    // allocation.
    assert_eq!(
        with(&hex!("ffffffff")),
        ParseError::TlvHeaderTruncated {
            what: "statistic",
            got: 0,
        }
    );
}

#[test]
fn errors_say_what_is_wrong() {
    let text = |e: ParseError| e.to_string();
    assert_eq!(
        text(ParseError::Incomplete { need: 71, got: 6 }),
        "6 octets where the message needs 71"
    );
    assert_eq!(
        text(ParseError::BadVersion { version: 2 }),
        "BMP version 2 is not 3"
    );
    assert_eq!(
        text(ParseError::TlvTruncated {
            what: "Peer Up TLV",
            typ: 3,
            declared: 9,
            got: 2,
        }),
        "Peer Up TLV type 3 declares 9 value octets but only 2 remain"
    );
}
