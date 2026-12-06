//! The old-style reachability TLVs: IS Reachability (2), IP Internal
//! Reachability (128) and IP External Reachability (130).

use bytes::BytesMut;
use hex_literal::hex;
use ipnet::Ipv4Net;
use isis_packet::*;
use std::net::Ipv4Addr;

fn neighbor(last: u8, pseudo: u8) -> IsisNeighborId {
    IsisNeighborId {
        id: [0, 0, 0, 0, 0, last, pseudo],
    }
}

fn emit(tlv: &IsisTlv) -> Vec<u8> {
    let mut buf = BytesMut::new();
    tlv.emit(&mut buf);
    buf.to_vec()
}

fn parse_one(bytes: &[u8]) -> IsisTlv {
    let (rest, tlv) = IsisTlv::parse_tlv(bytes).expect("a framed TLV parses");
    assert!(rest.is_empty(), "the TLV takes its whole length");
    tlv
}

/// An LSP as a router with narrow metrics sends it: its neighbours in
/// TLV 2 and its prefixes in TLVs 128 and 130, where one with wide
/// metrics has TLVs 22 and 135. Built from ISO 10589 and RFC 1195, not
/// taken from a capture; tcpdump reads the same neighbours, prefixes,
/// metrics and I/E and up/down bits out of it.
const NARROW_LSP: &[u8] = &hex!(
    "
    83 1b 01 00 14 01 00 00
    00 6f 04 b0 00 00 00 00 00 01 00 00 00 00 00 05 00 00 03
    01 04 03 49 00 01
    81 01 cc
    89 02 52 31
    84 04 01 01 01 01
    02 17 00
       0a 80 80 80 00 00 00 00 00 02 00
       0a 80 80 80 00 00 00 00 00 03 01
    80 18
       0a 80 80 80 0a 00 0c 00 ff ff ff 00
       00 80 80 80 01 01 01 01 ff ff ff ff
    82 0c
       d4 80 80 80 c0 00 02 00 ff ff ff 00
    "
);

/// Where the TLVs of [`NARROW_LSP`] start: 8 octets of common header and
/// 19 of LSP header.
const LSP_TLVS: usize = 27;

#[test]
fn narrow_lsp_is_decoded() {
    let (rest, packet) = parse(NARROW_LSP).expect("the LSP parses");
    assert!(rest.is_empty());
    let IsisPdu::L2Lsp(lsp) = &packet.pdu else {
        panic!("expected an L2 LSP, got {:?}", packet.pdu);
    };
    assert_eq!(lsp.tlvs.len(), 7);

    let IsisTlv::IsReach(is_reach) = &lsp.tlvs[4] else {
        panic!("TLV 2 must decode, got {:?}", lsp.tlvs[4]);
    };
    assert_eq!(is_reach.virtual_flag, 0);
    assert_eq!(
        is_reach.entries,
        vec![
            IsisTlvIsReachEntry::new(neighbor(2, 0), 10),
            IsisTlvIsReachEntry::new(neighbor(3, 1), 10),
        ]
    );

    let IsisTlv::IpIntReach(internal) = &lsp.tlvs[5] else {
        panic!("TLV 128 must decode, got {:?}", lsp.tlvs[5]);
    };
    let net = |s: &str| s.parse::<Ipv4Net>().unwrap();
    assert_eq!(
        internal.entries,
        vec![
            IsisTlvIpReachEntry::new(net("10.0.12.0/24"), 10),
            IsisTlvIpReachEntry::new(net("1.1.1.1/32"), 0),
        ]
    );

    let IsisTlv::IpExtReach(external) = &lsp.tlvs[6] else {
        panic!("TLV 130 must decode, got {:?}", lsp.tlvs[6]);
    };
    assert_eq!(external.entries.len(), 1);
    let entry = &external.entries[0];
    assert_eq!(entry.metric, 20);
    assert!(entry.external, "I/E is bit 7 of the default metric");
    assert!(entry.down, "up/down is bit 8 of the default metric");
    assert_eq!(entry.prefix(), Some(net("192.0.2.0/24")));
}

#[test]
fn narrow_lsp_is_displayed() {
    let (_, packet) = parse(NARROW_LSP).expect("the LSP parses");
    let IsisPdu::L2Lsp(lsp) = &packet.pdu else {
        panic!("expected an L2 LSP");
    };
    let shown = lsp.to_string();
    for line in [
        "  IS Reachability:",
        "   Neighbor ID: 0000.0000.0002.00, Metric: 10",
        "   Neighbor ID: 0000.0000.0003.01, Metric: 10",
        "  IP Internal Reachability: 10.0.12.0/24 (Metric: 10)",
        "  IP Internal Reachability: 1.1.1.1/32 (Metric: 0)",
        "  IP External Reachability: 192.0.2.0/24 (Metric: 20, External Metric, Down)",
    ] {
        assert!(
            shown.lines().any(|l| l == line),
            "missing {line:?} in:\n{shown}"
        );
    }
    assert!(
        !shown.contains("Unknown"),
        "no TLV of this LSP is unknown:\n{shown}"
    );
}

#[test]
fn narrow_lsp_is_emitted_as_it_came() {
    let (_, packet) = parse(NARROW_LSP).expect("the LSP parses");
    let mut buf = BytesMut::new();
    packet.emit(&mut buf);
    assert_eq!(&buf[8..10], &[0x00, 0x6f], "the PDU length is unchanged");
    assert_eq!(&buf[LSP_TLVS..], &NARROW_LSP[LSP_TLVS..]);
}

/// A TLV 2, 128 or 130 of any length and any octets comes back out as
/// the octets that went in, decoded or not. A received LSP's TLVs are
/// emitted again when a purge is forwarded with a Purge Originator
/// Identification added, so a TLV that grew would overflow its length
/// octet or the PDU. Only a whole number of entries decodes.
#[test]
fn every_value_is_emitted_as_it_came() {
    for typ in [2u8, 128, 130] {
        for len in 0..=255usize {
            let mut bytes = vec![typ, len as u8];
            bytes.extend((0..len).map(|i| (i * 7 + 3 + typ as usize) as u8));
            let tlv = parse_one(&bytes);
            assert_eq!(emit(&tlv), bytes, "TLV {typ} of {len} octets");

            let fits = match typ {
                2 => len >= 1 && (len - 1) % 11 == 0,
                _ => len % 12 == 0,
            };
            let decoded = !matches!(tlv, IsisTlv::Unknown(_));
            assert_eq!(decoded, fits, "TLV {typ} of {len} octets");
            assert_eq!(tlv.wire_len(), bytes.len(), "TLV {typ} of {len} octets");
        }
    }
}

/// A value that is not a whole number of entries is kept as an unknown
/// TLV, and the TLVs after it still parse.
#[test]
fn a_misfit_length_degrades_to_unknown() {
    // TLV 2 with a Virtual Flag and 12 octets: one more than an entry.
    const IS_REACH: &[u8] = &hex!(
        "02 0d 00 0a 80 80 80 00 00 00 00 00 02 00 ff
         81 01 cc"
    );
    // TLV 128 of 11 octets: one short of an entry.
    const IP_REACH: &[u8] = &hex!(
        "80 0b 0a 80 80 80 0a 00 0c 00 ff ff ff
         81 01 cc"
    );
    // TLV 2 with no octet at all: not even the Virtual Flag.
    const EMPTY: &[u8] = &hex!("02 00  81 01 cc");

    for stream in [IS_REACH, IP_REACH, EMPTY] {
        let (rest, tlvs) = IsisTlv::parse_tlvs(stream).expect("the stream parses");
        assert!(rest.is_empty());
        assert_eq!(tlvs.len(), 2);
        let IsisTlv::Unknown(unknown) = &tlvs[0] else {
            panic!("a misfit must become Unknown, got {:?}", tlvs[0]);
        };
        assert_eq!(unknown.values, stream[2..stream.len() - 3]);
        assert!(matches!(tlvs[1], IsisTlv::ProtoSupported(_)));
    }
}

/// A TLV with no entry is still one: TLV 2 with its Virtual Flag alone,
/// TLVs 128 and 130 with no octet.
#[test]
fn a_tlv_with_no_entry_decodes() {
    assert!(matches!(
        parse_one(&hex!("02 01 00")),
        IsisTlv::IsReach(t) if t.entries.is_empty()
    ));
    assert!(matches!(
        parse_one(&hex!("80 00")),
        IsisTlv::IpIntReach(t) if t.entries.is_empty()
    ));
    assert!(matches!(
        parse_one(&hex!("82 00")),
        IsisTlv::IpExtReach(t) if t.entries.is_empty()
    ));
}

/// What a router builds has the default metric alone: the delay,
/// expense and error octets say "not supported" (S, 0x80).
#[test]
fn a_built_entry_has_only_the_default_metric() {
    let is_reach: IsisTlv = IsisTlvIsReach {
        virtual_flag: 0,
        entries: vec![IsisTlvIsReachEntry::new(neighbor(2, 0), 10)],
    }
    .into();
    assert_eq!(
        emit(&is_reach),
        hex!("02 0c 00 0a 80 80 80 00 00 00 00 00 02 00")
    );

    let net: Ipv4Net = "10.0.12.0/24".parse().unwrap();
    let internal: IsisTlv = IsisTlvIpIntReach {
        entries: vec![IsisTlvIpReachEntry::new(net, 10)],
    }
    .into();
    assert_eq!(
        emit(&internal),
        hex!("80 0c 0a 80 80 80 0a 00 0c 00 ff ff ff 00")
    );

    let mut entry = IsisTlvIpReachEntry::new(net, 20);
    entry.external = true;
    let external: IsisTlv = IsisTlvIpExtReach {
        entries: vec![entry],
    }
    .into();
    assert_eq!(
        emit(&external),
        hex!("82 0c 54 80 80 80 0a 00 0c 00 ff ff ff 00")
    );
}

/// Six bits hold 63 at most. A larger metric is sent as 63, never as its
/// low six bits, which would be a smaller metric than the one meant.
#[test]
fn a_metric_above_63_is_sent_as_63() {
    assert_eq!(NARROW_METRIC_MAX, 63);
    assert_eq!(IsisTlvIsReachEntry::new(neighbor(2, 0), 100).metric, 63);
    let net: Ipv4Net = "10.0.12.0/24".parse().unwrap();
    assert_eq!(IsisTlvIpReachEntry::new(net, 255).metric, 63);

    // A metric put in the field directly is bounded on the way out, and
    // does not reach the I/E and up/down bits above it.
    let mut entry = IsisTlvIsReachEntry::new(neighbor(2, 0), 0);
    entry.metric = 200;
    let tlv: IsisTlv = IsisTlvIsReach {
        virtual_flag: 0,
        entries: vec![entry],
    }
    .into();
    assert_eq!(emit(&tlv)[3], 0x3f);

    let mut entry = IsisTlvIpReachEntry::new(net, 0);
    entry.metric = 200;
    let tlv: IsisTlv = IsisTlvIpIntReach {
        entries: vec![entry],
    }
    .into();
    assert_eq!(emit(&tlv)[2], 0x3f);
}

/// One TLV holds 23 neighbours or 21 prefixes. Given more, the length
/// octet and the entries written stop at the same one, so the TLV stays
/// framed; `wire_len` still counts every entry, for the packer that
/// splits the TLV before it is sent.
#[test]
fn an_over_full_tlv_stays_framed() {
    assert_eq!(IsisTlvIsReach::MAX_ENTRIES, 23);
    assert_eq!(IsisTlvIpIntReach::MAX_ENTRIES, 21);
    assert_eq!(IsisTlvIpExtReach::MAX_ENTRIES, 21);

    let tlv: IsisTlv = IsisTlvIsReach {
        virtual_flag: 0,
        entries: (0..30)
            .map(|i| IsisTlvIsReachEntry::new(neighbor(i, 0), 10))
            .collect(),
    }
    .into();
    let bytes = emit(&tlv);
    assert_eq!(bytes[1] as usize, 1 + 23 * 11);
    assert_eq!(bytes.len(), 2 + bytes[1] as usize);
    assert_eq!(tlv.wire_len(), 2 + 1 + 30 * 11);
    assert!(matches!(parse_one(&bytes), IsisTlv::IsReach(t) if t.entries.len() == 23));

    let tlv: IsisTlv = IsisTlvIpExtReach {
        entries: (0..30)
            .map(|i| {
                IsisTlvIpReachEntry::new(Ipv4Net::new(Ipv4Addr::new(10, 0, i, 0), 24).unwrap(), 10)
            })
            .collect(),
    }
    .into();
    let bytes = emit(&tlv);
    assert_eq!(bytes[1] as usize, 21 * 12);
    assert_eq!(bytes.len(), 2 + bytes[1] as usize);
    assert_eq!(tlv.wire_len(), 2 + 30 * 12);
    assert!(matches!(parse_one(&bytes), IsisTlv::IpExtReach(t) if t.entries.len() == 21));
}

/// An entry's address and mask read as a prefix with the host bits
/// cleared. A mask whose one bits are not all at its head is no prefix:
/// the entry is kept and shown, and names nothing to route by.
#[test]
fn a_prefix_is_read_from_address_and_mask() {
    let entry = |addr: [u8; 4], mask: [u8; 4]| {
        let mut bytes = vec![128, 12, 0x0a, 0x80, 0x80, 0x80];
        bytes.extend(addr);
        bytes.extend(mask);
        let IsisTlv::IpIntReach(tlv) = parse_one(&bytes) else {
            panic!("TLV 128 must decode");
        };
        tlv.entries[0].clone()
    };
    let net = |s: &str| s.parse::<Ipv4Net>().unwrap();

    let host_bits = entry([10, 0, 12, 1], [255, 255, 255, 0]);
    assert_eq!(
        host_bits.addr,
        Ipv4Addr::new(10, 0, 12, 1),
        "kept as received"
    );
    assert_eq!(host_bits.prefix(), Some(net("10.0.12.0/24")));
    assert_eq!(host_bits.to_string(), "10.0.12.0/24 (Metric: 10)");

    let default_route = entry([0, 0, 0, 0], [0, 0, 0, 0]);
    assert_eq!(default_route.prefix(), Some(net("0.0.0.0/0")));

    let holed = entry([10, 0, 12, 0], [255, 0, 255, 0]);
    assert_eq!(holed.prefix(), None);
    assert_eq!(holed.to_string(), "10.0.12.0 mask 255.0.255.0 (Metric: 10)");
}

/// The delay, expense and error metrics are shown when a router says it
/// supports one (S clear), and the Virtual Flag when it is set.
#[test]
fn optional_metrics_and_the_virtual_flag_are_shown() {
    let tlv = parse_one(&hex!("02 0c 01 4a 05 80 3f 00 00 00 00 00 02 00"));
    assert_eq!(
        tlv.to_string(),
        "  IS Reachability (Virtual):\n   \
         Neighbor ID: 0000.0000.0002.00, Metric: 10, External Metric, Delay: 5, Error: 63"
    );
    let IsisTlv::IsReach(is_reach) = &tlv else {
        panic!("TLV 2 must decode");
    };
    let entry = &is_reach.entries[0];
    assert_eq!(entry.delay.value(), Some(5));
    assert_eq!(entry.expense, NarrowOptMetric::UNSUPPORTED);
    assert_eq!(entry.expense.value(), None);
    assert_eq!(entry.error.value(), Some(63));
}

/// JSON, as `show isis database detail json` gives it: the metric is a
/// plain number, as a wide entry's is, and the three octets that say
/// "not supported" are left out.
#[test]
fn json_form() {
    let (_, packet) = parse(NARROW_LSP).expect("the LSP parses");
    let IsisPdu::L2Lsp(lsp) = &packet.pdu else {
        panic!("expected an L2 LSP");
    };
    assert_eq!(
        serde_json::to_string(&lsp.tlvs[4]).unwrap(),
        r#"{"is-reach":{"entries":[{"neighbor_id":"0000.0000.0002.00","metric":10},{"neighbor_id":"0000.0000.0003.01","metric":10}]}}"#
    );
    assert_eq!(
        serde_json::to_string(&lsp.tlvs[5]).unwrap(),
        r#"{"ip-int-reach":{"entries":[{"metric":10,"addr":"10.0.12.0","mask":"255.255.255.0"},{"metric":0,"addr":"1.1.1.1","mask":"255.255.255.255"}]}}"#
    );
    assert_eq!(
        serde_json::to_string(&lsp.tlvs[6]).unwrap(),
        r#"{"ip-ext-reach":{"entries":[{"metric":20,"external":true,"down":true,"addr":"192.0.2.0","mask":"255.255.255.0"}]}}"#
    );

    // The prefix TLVs read back as they were written. (A neighbour ID is
    // written as text and read as octets, in TLV 22 as in TLV 2.)
    for tlv in &lsp.tlvs[5..7] {
        let json = serde_json::to_string(tlv).unwrap();
        let back: IsisTlv = serde_json::from_str(&json).unwrap();
        assert_eq!(&back, tlv);
    }

    // An optional metric a router does support is not left out.
    let tlv = parse_one(&hex!("80 0c 0a 05 80 80 0a 00 0c 00 ff ff ff 00"));
    let json = serde_json::to_string(&tlv).unwrap();
    assert_eq!(
        json,
        r#"{"ip-int-reach":{"entries":[{"metric":10,"delay":5,"addr":"10.0.12.0","mask":"255.255.255.0"}]}}"#
    );
    let back: IsisTlv = serde_json::from_str(&json).unwrap();
    assert_eq!(back, tlv);
}

#[test]
fn tlv_type_codes() {
    for (code, typ) in [
        (2u8, IsisTlvType::IsReach),
        (128, IsisTlvType::IpIntReach),
        (130, IsisTlvType::IpExtReach),
    ] {
        assert_eq!(IsisTlvType::from(code), typ);
        assert_eq!(u8::from(typ), code);
        assert!(typ.is_known());
    }
}
