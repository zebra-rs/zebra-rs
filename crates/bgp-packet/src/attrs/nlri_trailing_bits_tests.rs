//! The bits of a prefix after its length.
//!
//! A prefix goes on the wire as its length in bits and then as many
//! whole octets as hold that many bits. When the length is not a
//! multiple of eight, the last octet has bits left over, and "the value
//! of trailing bits is irrelevant" (RFC 4271 section 4.3, for the
//! Withdrawn Routes and for the NLRI; RFC 4760 section 5 for the
//! multiprotocol NLRI, which RFC 8277 and the VPN families build on).
//! A Flow Specification prefix is "encoded as in BGP UPDATE messages"
//! for IPv4 (RFC 8955 sections 4.2.2.1 and 4.2.2.2), and for IPv6 its
//! padding "MUST be ignored on decoding" (RFC 8956 section 3.1).
//!
//! So a prefix is the same prefix whatever those bits are. The parser
//! clears them: every table downstream is keyed by the prefix, and a
//! withdraw must find the route it names however either was padded.

use std::collections::HashSet;

use bytes::BytesMut;
use ipnet::{Ipv4Net, Ipv6Net};

use crate::{
    Afi, FlowspecComponent, FlowspecNlri, FlowspecPrefix, Ipv4Nlri, Ipv6Nlri, Labelv4Nlri,
    Labelv6Nlri, ParseBe, ParseNlri, UpdatePacket, Vpnv4Nlri, Vpnv6Nlri,
};

/// 10.99.0.128/25: three octets, then the 25th bit and seven left over.
const V4_CLEAN: [u8; 5] = [25, 10, 99, 0, 0x80];
/// The same prefix with every left-over bit set.
const V4_ONES: [u8; 5] = [25, 10, 99, 0, 0xff];
/// And with some of them set.
const V4_MIXED: [u8; 5] = [25, 10, 99, 0, 0xd5];

/// 2001:db8:8000::/33: four octets, then the 33rd bit and seven left over.
const V6_CLEAN: [u8; 6] = [33, 0x20, 0x01, 0x0d, 0xb8, 0x80];
const V6_ONES: [u8; 6] = [33, 0x20, 0x01, 0x0d, 0xb8, 0xff];

/// Label 80 with the bottom-of-stack bit.
const LABEL: [u8; 3] = [0x00, 0x05, 0x01];
/// Route distinguisher 65000:1.
const RD: [u8; 8] = [0, 0, 0xfd, 0xe8, 0, 0, 0, 1];

fn v4(s: &str) -> Ipv4Net {
    s.parse().unwrap()
}

fn v6(s: &str) -> Ipv6Net {
    s.parse().unwrap()
}

/// A prefix as the parser must hand it on: with no bit set after its
/// length. `ipnet` compares, orders and prints the address as stored.
fn assert_canonical_v4(prefix: Ipv4Net, want: &str) {
    assert_eq!(prefix, v4(want));
    assert_eq!(prefix.addr(), prefix.network(), "bits set after the length");
    assert_eq!(prefix.to_string(), want);
}

fn assert_canonical_v6(prefix: Ipv6Net, want: &str) {
    assert_eq!(prefix, v6(want));
    assert_eq!(prefix.addr(), prefix.network(), "bits set after the length");
    assert_eq!(prefix.to_string(), want);
}

#[test]
fn ipv4_trailing_bits_are_cleared() {
    for wire in [V4_CLEAN, V4_ONES, V4_MIXED] {
        let (rest, nlri) = Ipv4Nlri::parse_nlri(&wire, false).unwrap();
        assert!(rest.is_empty());
        assert_canonical_v4(nlri.prefix, "10.99.0.128/25");
    }
}

/// Every length from 0 to 32 with every bit of the field set: the
/// prefix has its first `len` bits set and no other.
#[test]
fn ipv4_every_length_keeps_only_its_bits() {
    for len in 0u8..=32 {
        let mut wire = vec![len];
        wire.extend(std::iter::repeat_n(0xff, usize::from(len).div_ceil(8)));
        let (rest, nlri) = Ipv4Nlri::parse_nlri(&wire, false).unwrap();
        assert!(rest.is_empty(), "/{len}");
        let mask = u32::MAX.checked_shl(32 - u32::from(len)).unwrap_or(0);
        assert_eq!(u32::from(nlri.prefix.addr()), mask, "/{len}");
        assert_eq!(nlri.prefix.prefix_len(), len);
    }
}

#[test]
fn ipv4_with_a_path_id_is_cleared_too() {
    let mut wire = vec![0, 0, 0, 7];
    wire.extend(V4_ONES);
    let (rest, nlri) = Ipv4Nlri::parse_nlri(&wire, true).unwrap();
    assert!(rest.is_empty());
    assert_eq!(nlri.id, 7);
    assert_canonical_v4(nlri.prefix, "10.99.0.128/25");
}

/// The point of it: two paddings of one prefix are one NLRI, as a key
/// and when it is sent on.
#[test]
fn two_paddings_of_one_prefix_are_one_nlri() {
    let (_, clean) = Ipv4Nlri::parse_nlri(&V4_CLEAN, false).unwrap();
    let (_, ones) = Ipv4Nlri::parse_nlri(&V4_ONES, false).unwrap();
    assert_eq!(clean, ones);
    let mut set = HashSet::new();
    set.insert(ones.clone());
    assert!(set.remove(&clean), "a withdraw finds the route");

    let mut out = BytesMut::new();
    ones.nlri_emit(&mut out);
    assert_eq!(&out[..], &V4_CLEAN[..], "sent on with the bits clear");

    let (_, clean) = Ipv6Nlri::parse_nlri(&V6_CLEAN, false).unwrap();
    let (_, ones) = Ipv6Nlri::parse_nlri(&V6_ONES, false).unwrap();
    assert_eq!(clean, ones);
    let mut out = BytesMut::new();
    ones.nlri_emit(&mut out);
    assert_eq!(&out[..], &V6_CLEAN[..]);
}

#[test]
fn ipv6_trailing_bits_are_cleared() {
    for wire in [V6_CLEAN, V6_ONES] {
        let (rest, nlri) = Ipv6Nlri::parse_nlri(&wire, false).unwrap();
        assert!(rest.is_empty());
        assert_canonical_v6(nlri.prefix, "2001:db8:8000::/33");

        let (rest, prefix) = Ipv6Net::parse_be(&wire).unwrap();
        assert!(rest.is_empty());
        assert_canonical_v6(prefix, "2001:db8:8000::/33");
    }
    // A /127 with its last bit set, which is past the length.
    let mut wire = vec![127];
    wire.extend([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x03,
    ]);
    let (_, nlri) = Ipv6Nlri::parse_nlri(&wire, false).unwrap();
    assert_canonical_v6(nlri.prefix, "2001:db8::2/127");
}

#[test]
fn ipv6_every_length_keeps_only_its_bits() {
    for len in 0u8..=128 {
        let mut wire = vec![len];
        wire.extend(std::iter::repeat_n(0xff, usize::from(len).div_ceil(8)));
        let (rest, nlri) = Ipv6Nlri::parse_nlri(&wire, false).unwrap();
        assert!(rest.is_empty(), "/{len}");
        let mask = u128::MAX.checked_shl(128 - u32::from(len)).unwrap_or(0);
        assert_eq!(u128::from(nlri.prefix.addr()), mask, "/{len}");
    }
}

/// The traditional fields of an UPDATE, which is where an IPv4 unicast
/// route is announced and withdrawn: both are cleared.
#[test]
fn an_update_withdraws_and_announces_the_prefix_whatever_its_padding() {
    let withdrawn = V4_MIXED;
    let mut attrs = Vec::new();
    attrs.extend([0x40, 1, 1, 0]); // ORIGIN IGP
    attrs.extend([0x40, 2, 6, 2, 1, 0, 0, 0xfd, 0xe9]); // AS_PATH 65001
    attrs.extend([0x40, 3, 4, 192, 0, 2, 1]); // NEXT_HOP
    let nlri = V4_ONES;

    let mut body = Vec::new();
    body.extend((withdrawn.len() as u16).to_be_bytes());
    body.extend(withdrawn);
    body.extend((attrs.len() as u16).to_be_bytes());
    body.extend(&attrs);
    body.extend(nlri);
    let mut msg = vec![0xff; 16];
    msg.extend(((19 + body.len()) as u16).to_be_bytes());
    msg.push(2);
    msg.extend(&body);

    let (_, update) = UpdatePacket::parse_packet(&msg, true, None).unwrap();
    assert_eq!(update.ipv4_withdraw.len(), 1);
    assert_canonical_v4(update.ipv4_withdraw[0].prefix, "10.99.0.128/25");
    assert_eq!(update.ipv4_update.len(), 1);
    assert_canonical_v4(update.ipv4_update[0].prefix, "10.99.0.128/25");
}

#[test]
fn vpnv4_trailing_bits_are_cleared() {
    let mut wire = vec![88 + 25];
    wire.extend(LABEL);
    wire.extend(RD);
    wire.extend(&V4_ONES[1..]);
    let (rest, nlri) = Vpnv4Nlri::parse_nlri(&wire, false).unwrap();
    assert!(rest.is_empty());
    assert_canonical_v4(nlri.nlri.prefix, "10.99.0.128/25");
}

#[test]
fn vpnv6_trailing_bits_are_cleared() {
    let mut wire = vec![88 + 33];
    wire.extend(LABEL);
    wire.extend(RD);
    wire.extend(&V6_ONES[1..]);
    let (rest, nlri) = Vpnv6Nlri::parse_nlri(&wire, false).unwrap();
    assert!(rest.is_empty());
    assert_canonical_v6(nlri.nlri.prefix, "2001:db8:8000::/33");
}

#[test]
fn labeled_unicast_trailing_bits_are_cleared() {
    let mut wire = vec![24 + 25];
    wire.extend(LABEL);
    wire.extend(&V4_ONES[1..]);
    let (rest, nlri) = Labelv4Nlri::parse_nlri(&wire, false).unwrap();
    assert!(rest.is_empty());
    assert_canonical_v4(nlri.nlri.prefix, "10.99.0.128/25");

    let mut wire = vec![24 + 33];
    wire.extend(LABEL);
    wire.extend(&V6_ONES[1..]);
    let (rest, nlri) = Labelv6Nlri::parse_nlri(&wire, false).unwrap();
    assert!(rest.is_empty());
    assert_canonical_v6(nlri.nlri.prefix, "2001:db8:8000::/33");
}

/// One Flow Specification NLRI holding a destination prefix: the NLRI
/// length, component type 1, then the prefix as `body` has it.
fn flowspec_dest(body: &[u8], afi: Afi) -> FlowspecNlri {
    let mut wire = vec![body.len() as u8 + 1, 1];
    wire.extend(body);
    let (rest, nlri) = FlowspecNlri::parse(&wire, false, afi).unwrap();
    assert!(rest.is_empty());
    nlri
}

fn emitted(nlri: &FlowspecNlri) -> Vec<u8> {
    let mut out = BytesMut::new();
    nlri.nlri_emit(&mut out);
    out.to_vec()
}

#[test]
fn flowspec_ipv4_trailing_bits_are_cleared() {
    let clean = flowspec_dest(&V4_CLEAN, Afi::Ip);
    for wire in [V4_ONES, V4_MIXED] {
        let padded = flowspec_dest(&wire, Afi::Ip);
        assert_eq!(padded, clean, "one rule, not two");
        assert_eq!(emitted(&padded), emitted(&clean));
    }
    assert_eq!(
        clean.components,
        vec![FlowspecComponent::DestinationPrefix(FlowspecPrefix::V4(
            v4("10.99.0.128/25")
        ))]
    );
}

/// An IPv6 Flow Specification prefix is length, offset, then the bits
/// from offset to length padded to an octet.
#[test]
fn flowspec_ipv6_padding_is_cleared() {
    // 2001:db8:8000::/33, offset 0: 33 bits, seven of padding.
    let clean = flowspec_dest(&[33, 0, 0x20, 0x01, 0x0d, 0xb8, 0x80], Afi::Ip6);
    let padded = flowspec_dest(&[33, 0, 0x20, 0x01, 0x0d, 0xb8, 0xff], Afi::Ip6);
    assert_eq!(padded, clean, "one rule, not two");
    assert_eq!(emitted(&padded), emitted(&clean));
    assert_eq!(
        clean.components,
        vec![FlowspecComponent::DestinationPrefix(FlowspecPrefix::V6 {
            length: 33,
            offset: 0,
            pattern: vec![0x20, 0x01, 0x0d, 0xb8, 0x80],
        })]
    );

    // Length 40, offset 33: seven bits of pattern and one of padding.
    let padded = flowspec_dest(&[40, 33, 0xff], Afi::Ip6);
    assert_eq!(
        padded.components,
        vec![FlowspecComponent::DestinationPrefix(FlowspecPrefix::V6 {
            length: 40,
            offset: 33,
            pattern: vec![0xfe],
        })]
    );
}

/// Where the pattern ends on an octet boundary there is no padding, and
/// every bit is the pattern's.
#[test]
fn flowspec_ipv6_pattern_without_padding_is_kept() {
    for (length, offset, pattern) in [
        (32u8, 0u8, vec![0x20, 0x01, 0x0d, 0xff]),
        (40, 32, vec![0xff]),
        (16, 8, vec![0x01]),
        (0, 0, vec![]),
        (8, 8, vec![]),
    ] {
        let mut body = vec![length, offset];
        body.extend(&pattern);
        let nlri = flowspec_dest(&body, Afi::Ip6);
        assert_eq!(
            nlri.components,
            vec![FlowspecComponent::DestinationPrefix(FlowspecPrefix::V6 {
                length,
                offset,
                pattern,
            })]
        );
    }
}

/// A source prefix is parsed by the same code as a destination prefix.
#[test]
fn flowspec_source_prefix_is_cleared_too() {
    let mut wire = vec![V4_ONES.len() as u8 + 1, 2];
    wire.extend(V4_ONES);
    let (_, nlri) = FlowspecNlri::parse(&wire, false, Afi::Ip).unwrap();
    assert_eq!(
        nlri.components,
        vec![FlowspecComponent::SourcePrefix(FlowspecPrefix::V4(v4(
            "10.99.0.128/25"
        )))]
    );
}
