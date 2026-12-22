use super::*;

fn sid(s: &str) -> Ipv6Addr {
    s.parse().unwrap()
}

#[test]
fn sid_bits_extracts_the_identifier() {
    let s = sid("fcbb:bbbb:5:e003::");
    assert_eq!(sid_bits(s, 32, 16), 0x5);
    assert_eq!(sid_bits(s, 48, 16), 0xe003);
    assert_eq!(sid_bits(sid("::1"), 127, 1), 1);
}

/// A peer's SID Structure may put all 128 bits in one field (LB 0,
/// LN 128): the field is the whole SID, and the mask must not overflow.
#[test]
fn sid_bits_full_width_is_the_whole_sid() {
    let s = sid("fcbb:bbbb:5:e003::1");
    assert_eq!(sid_bits(s, 0, 128), u128::from(s));
    assert_eq!(sid_bits(s, 0, 127), u128::from(s) >> 1);
}

#[test]
fn sid_bits_empty_or_out_of_range_is_zero() {
    let s = sid("fcbb:bbbb:5:e003::1");
    assert_eq!(sid_bits(s, 0, 0), 0);
    assert_eq!(sid_bits(s, 128, 0), 0);
    assert_eq!(sid_bits(s, 1, 128), 0);
}

/// An identifier that fills the carrier shares it with nothing: each
/// such segment is emitted as its full SID.
#[test]
fn full_width_identifiers_are_emitted_as_full_sids() {
    let sids = [sid("fcbb:bbbb:5::1"), sid("fcbb:bbbb:6::1")];
    let parts: Vec<RepairSeg> = sids
        .iter()
        .enumerate()
        .map(|(i, &s)| RepairSeg {
            sid: s,
            landing: i + 1,
            csid: Some(CsidBits {
                block: sid_block(s, 0),
                lb: 0,
                id: sid_bits(s, 0, 128),
                width: 128,
                lib_owner: None,
            }),
        })
        .collect();
    assert_eq!(pack_carriers(&parts), sids);
}
