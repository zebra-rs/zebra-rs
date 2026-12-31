//! D-PATH (RFC 10039 §4, type 36): the wire format, and what an UPDATE that
//! carries it wrongly comes to.
use bgp_packet::{AttrEmitter, BgpAttr, DPath, DPathDomain, ParseBe, UpdatePacket};
use bytes::BytesMut;

/// `{length=2, <6500:2:IPVPN>, <6500:1:EVPN>}`, the example of RFC 10039 §4.
const TWO: [u8; 15] = [2, 0, 0, 0x19, 0x64, 0, 2, 128, 0, 0, 0x19, 0x64, 0, 1, 70];
const IPV4: (u16, u8) = (1, 1);
const VPNV4: (u16, u8) = (1, 128);
const VPNV6: (u16, u8) = (2, 128);
const EVPN: (u16, u8) = (25, 70);

fn d_path(value: &[u8]) -> DPath {
    let (rest, parsed) = DPath::parse_be(value).unwrap();
    assert!(rest.is_empty());
    parsed
}

fn tlv(flags: u8, code: u8, value: &[u8]) -> Vec<u8> {
    let mut out = vec![flags, code, value.len() as u8];
    out.extend_from_slice(value);
    out
}

fn d_path_tlv(value: &[u8]) -> Vec<u8> {
    tlv(0xc0, 36, value)
}

/// MP_REACH_NLRI with one route of the family.
fn mp_reach((afi, safi): (u16, u8)) -> Vec<u8> {
    let rd = [0, 0, 0xfd, 0xe9, 0, 0, 0, 1];
    let v4 = [192, 0, 2, 1];
    let v6 = [0x20, 1, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (nexthop, nlri) = match (afi, safi) {
        VPNV4 => (
            [&[0; 8][..], &v4].concat(),
            [&[24 + 64 + 24, 0, 6, 0x41][..], &rd, &[10, 1, 0]].concat(),
        ),
        VPNV6 => (
            [&[0; 8][..], &v6].concat(),
            [&[24 + 64 + 16, 0, 6, 0x41][..], &rd, &[0x20, 1]].concat(),
        ),
        EVPN => (
            v4.to_vec(),
            [
                &[5, 34][..],
                &rd,
                &[0; 14],
                &[24, 10, 1, 0, 0],
                &[0; 4],
                &[0, 6, 0x41],
            ]
            .concat(),
        ),
        _ => (v4.to_vec(), vec![24, 10, 1, 0]),
    };
    let mut value = afi.to_be_bytes().to_vec();
    value.extend([safi, nexthop.len() as u8]);
    value.extend(nexthop);
    value.push(0);
    value.extend(nlri);
    tlv(0x80, 14, &value)
}

fn parse(extra: &[u8], nlri: &[u8]) -> UpdatePacket {
    let mut attrs = tlv(0x40, 1, &[0]);
    attrs.extend(tlv(0x40, 2, &[2, 1, 0, 0, 0xfd, 0xe9]));
    attrs.extend(tlv(0x40, 3, &[192, 0, 2, 1]));
    attrs.extend_from_slice(extra);
    let mut buf = vec![0xff; 16];
    buf.extend(((19 + 4 + attrs.len() + nlri.len()) as u16).to_be_bytes());
    buf.push(2);
    buf.extend([0, 0]);
    buf.extend((attrs.len() as u16).to_be_bytes());
    buf.extend(attrs);
    buf.extend_from_slice(nlri);
    UpdatePacket::parse_packet(&buf, true, None).unwrap().1
}

fn received(update: &UpdatePacket) -> Option<&DPath> {
    update.bgp_attr.as_ref().unwrap().d_path.as_ref()
}

#[test]
fn the_example_of_the_rfc_is_read_and_written_back() {
    let parsed = d_path(&TWO);
    assert_eq!(parsed.to_string(), "6500:2:IPVPN 6500:1:EVPN");
    let mut buf = BytesMut::new();
    BgpAttr {
        d_path: Some(parsed),
        ..Default::default()
    }
    .attr_emit(&mut buf);
    assert_eq!(buf[..], d_path_tlv(&TWO));
}

#[test]
fn an_unknown_safi_type_is_not_an_error() {
    let value = [
        2, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 9, 0, 0, 0, 1, 0, 2, 0,
    ];
    assert_eq!(d_path(&value).to_string(), "4294967295:65535:9 1:2:LOCAL");
}

/// Several segments, one of them full, stay as they are, in an attribute
/// with the 2-octet length.
#[test]
fn segments_are_kept() {
    let mut value = vec![1, 0, 0, 0, 1, 0, 1, 70, 255];
    value.extend([0, 0, 0, 2, 0, 2, 128].repeat(255));
    let parsed = d_path(&value);
    assert_eq!(parsed.domains().count(), 256);
    let mut buf = BytesMut::new();
    parsed.attr_emit(&mut buf);
    assert_eq!(buf[..4], [0xd0, 36, 7, 0x02]);
    assert_eq!(buf[4..], value);
}

#[test]
fn a_malformed_attribute_is_treat_as_withdraw() {
    let mut trailing = TWO.to_vec();
    trailing.extend([1, 0, 0]);
    let mut empty_segment = TWO.to_vec();
    empty_segment.push(0);
    for value in [
        &[][..],
        &[0],
        &[0, 0, 0, 0, 0, 0, 0, 0],
        &[1, 0, 0, 0, 1, 0, 1],
        &TWO[..14],
        &trailing,
        &empty_segment,
    ] {
        assert!(DPath::parse_be(value).is_err(), "{value:02x?}");
        let update = parse(&[d_path_tlv(value), mp_reach(VPNV4)].concat(), &[]);
        assert!(update.treat_as_withdraw, "{value:02x?}");
        assert!(update.mp_update.is_some(), "the routes to withdraw");
    }
}

/// The first instance counts and the others are discarded, whatever is in
/// them.
#[test]
fn a_second_instance_is_discarded() {
    let one = [1, 0, 0, 0, 1, 0, 1, 70];
    for second in [&TWO[..], &[0]] {
        let extra = [d_path_tlv(&one), d_path_tlv(second), mp_reach(EVPN)].concat();
        let update = parse(&extra, &[]);
        assert!(!update.treat_as_withdraw);
        assert_eq!(received(&update).unwrap().to_string(), "1:1:EVPN");
    }
    // Discarding the first as malformed does not make the second the first.
    let extra = [d_path_tlv(&[0]), d_path_tlv(&one), mp_reach(EVPN)].concat();
    let update = parse(&extra, &[]);
    assert!(update.treat_as_withdraw);
    assert_eq!(received(&update), None);
}

/// Only VPN and EVPN routes may have it, wherever the attribute is in the
/// UPDATE.
#[test]
fn a_route_of_another_family_is_treat_as_withdraw() {
    for (family, withdraw) in [(VPNV4, false), (VPNV6, false), (EVPN, false), (IPV4, true)] {
        for attrs in [
            [d_path_tlv(&TWO), mp_reach(family)],
            [mp_reach(family), d_path_tlv(&TWO)],
        ] {
            let update = parse(&attrs.concat(), &[]);
            assert!(update.mp_update.is_some(), "{family:?}");
            assert_eq!(update.treat_as_withdraw, withdraw, "{family:?}");
            assert_eq!(received(&update), Some(&d_path(&TWO)), "{family:?}");
        }
        assert!(!parse(&mp_reach(family), &[]).treat_as_withdraw);
    }
    let classic = [24, 10, 1, 0];
    assert!(parse(&d_path_tlv(&TWO), &classic).treat_as_withdraw);
    let both = [d_path_tlv(&TWO), mp_reach(VPNV4)].concat();
    assert!(parse(&both, &classic).treat_as_withdraw);
}

/// §4, point 1: a domain goes in front, and in a new segment when the first
/// one has 255.
#[test]
fn a_domain_is_put_in_front() {
    let domain = |local, safi_type| DPathDomain {
        global: 6500,
        local,
        safi_type,
    };
    let value = |d_path: &DPath| {
        let mut buf = BytesMut::new();
        d_path.emit(&mut buf);
        assert_eq!(d_path.len(), Some(buf.len()));
        buf.to_vec()
    };
    let mut path = DPath::new(domain(1, 70));
    path.prepend(domain(2, 128));
    assert_eq!(value(&path), TWO);

    let mut path = DPath::new(domain(1, 70));
    for _ in 1..255 {
        path.prepend(domain(1, 70));
    }
    assert_eq!(value(&path).len(), 1 + 255 * 7);
    path.prepend(domain(2, 128));
    path.prepend(domain(3, 0));
    let bytes = value(&path);
    assert_eq!(bytes[..8], [2, 0, 0, 0x19, 0x64, 0, 3, 0]);
    assert_eq!(bytes[15], 255);
    assert_eq!(bytes.len(), 1 + 2 * 7 + 1 + 255 * 7);
    assert_eq!(d_path(&bytes), path);
}
