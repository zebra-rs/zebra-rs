//! The NOTIFICATION an UPDATE that does not parse is answered with: the
//! UPDATE Message Error subcode and Data `BgpParseError::update_error`
//! gives for it (RFC 4271 §6.3).
use bgp_packet::*;

/// An UPDATE carrying `attrs` as its path attributes and 10.0.0.1/32 as
/// its NLRI.
fn update(attrs: &[u8]) -> Vec<u8> {
    let nlri = [32, 10, 0, 0, 1];
    let len = 19 + 2 + 2 + attrs.len() + nlri.len();
    let mut pkt = vec![0xff; 16];
    pkt.extend_from_slice(&(len as u16).to_be_bytes());
    pkt.push(2);
    pkt.extend_from_slice(&[0, 0]);
    pkt.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    pkt.extend_from_slice(attrs);
    pkt.extend_from_slice(&nlri);
    pkt
}

const ORIGIN: [u8; 4] = [0x40, 0x01, 0x01, 0x00];
const AS_PATH: [u8; 3] = [0x40, 0x02, 0x00];
const NEXT_HOP: [u8; 7] = [0x40, 0x03, 0x04, 192, 0, 2, 1];

/// The well-formed attributes, then `bad`.
fn with(bad: &[u8]) -> Vec<u8> {
    let mut attrs = Vec::new();
    attrs.extend_from_slice(&ORIGIN);
    attrs.extend_from_slice(&AS_PATH);
    attrs.extend_from_slice(&NEXT_HOP);
    attrs.extend_from_slice(bad);
    attrs
}

/// The subcode and Data the UPDATE built from `attrs` is answered with.
fn answer(attrs: &[u8]) -> (u8, Vec<u8>) {
    let buf = update(attrs);
    let err = match BgpPacket::parse_packet(&buf, true, None) {
        Ok(_) => panic!("the UPDATE must not parse"),
        Err(e) => e,
    };
    let (sub_code, data) = err.update_error();
    (sub_code.into(), data)
}

#[test]
fn well_formed_update_parses() {
    let buf = update(&with(&[]));
    assert!(BgpPacket::parse_packet(&buf, true, None).is_ok());
}

/// The case of the Junos interop report: a VPNv4 MP_REACH_NLRI whose
/// next-hop length no VPNv4 next-hop has. MP_REACH_NLRI is optional, so
/// Optional Attribute Error, with the attribute as Data.
#[test]
fn malformed_optional_attribute_is_an_optional_attribute_error() {
    let mp_reach = [0x80, 0x0e, 0x09, 0x00, 0x01, 0x80, 0x04, 192, 0, 2, 1, 0x00];
    assert_eq!(answer(&with(&mp_reach)), (9, mp_reach.to_vec()));
}

/// The Data is the whole attribute, an Extended Length one too.
#[test]
fn extended_length_attribute_is_data_whole() {
    let mp_reach = [
        0x90, 0x0e, 0x00, 0x09, 0x00, 0x01, 0x80, 0x04, 192, 0, 2, 1, 0x00,
    ];
    assert_eq!(answer(&with(&mp_reach)), (9, mp_reach.to_vec()));
}

/// A fixed-length well-known attribute of another length: NEXT_HOP of 3
/// octets.
#[test]
fn well_known_attribute_of_a_wrong_length_is_an_attribute_length_error() {
    let next_hop = [0x40, 0x03, 0x03, 192, 0, 2];
    let mut attrs = Vec::new();
    attrs.extend_from_slice(&ORIGIN);
    attrs.extend_from_slice(&AS_PATH);
    attrs.extend_from_slice(&next_hop);
    assert_eq!(answer(&attrs), (5, next_hop.to_vec()));
}

#[test]
fn unrecognized_well_known_attribute_keeps_its_subcode() {
    let unknown = [0x40, 0xfa, 0x01, 0x00];
    assert_eq!(answer(&with(&unknown)), (2, unknown.to_vec()));
}

/// An attribute that runs past the end of the attribute list: nothing
/// to name, Malformed Attribute List with no Data.
#[test]
fn broken_attribute_list_is_a_malformed_attribute_list() {
    let truncated = [0x80, 0x0e, 0x20, 0x00];
    assert_eq!(answer(&with(&truncated)), (1, Vec::new()));
}
