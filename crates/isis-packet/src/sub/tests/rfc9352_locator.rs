use super::*;

fn locator_entry(loc_size: u8, locator: &[u8]) -> Vec<u8> {
    let mut entry = vec![0, 0, 0, 10, 0, 0, loc_size];
    entry.extend_from_slice(locator);
    entry.push(0);
    entry
}

fn tlv27(entries: &[Vec<u8>]) -> IsisTlv {
    let mut value = vec![0, 0];
    for entry in entries {
        value.extend_from_slice(entry);
    }
    let mut raw = vec![IsisTlvType::Srv6.into(), value.len() as u8];
    raw.extend_from_slice(&value);
    raw.extend_from_slice(&[137, 1, b'r']);
    let (rest, tlvs) = IsisTlv::parse_tlvs(&raw).expect("TLVs parse");
    assert!(rest.is_empty());
    assert_eq!(tlvs.len(), 2, "the TLV after TLV 27 still parses: {tlvs:?}");
    tlvs.into_iter().next().unwrap()
}

fn loc_48() -> Vec<u8> {
    locator_entry(48, &[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01])
}

fn assert_ignored(tlv: &IsisTlv) {
    assert!(
        matches!(tlv, IsisTlv::Unknown(_)),
        "RFC 9352 §7.1: the entire TLV must be ignored, got {tlv:?}"
    );
}

/// RFC 9352 §7.1: "Loc-Size: ... MUST be from the range (1-128). The
/// entire TLV MUST be ignored if the Loc-Size is outside this range."
/// A TLV 27 with a Loc-Size 0 entry is ignored as a whole, the valid
/// entry before it included.
#[test]
fn rfc9352_7_1_loc_size_zero_ignores_tlv() {
    assert_ignored(&tlv27(&[loc_48(), locator_entry(0, &[])]));
}

/// RFC 9352 §7.1 (same text). A TLV 27 with a Loc-Size 129 entry is
/// ignored as a whole, including the valid entry before it.
#[test]
fn rfc9352_7_1_loc_size_129_ignores_tlv() {
    assert_ignored(&tlv27(&[loc_48(), locator_entry(129, &[0xff; 17])]));
}

/// RFC 9352 §7.1 (same text). An out-of-range entry ahead of a valid one
/// makes the valid one ignored too.
#[test]
fn rfc9352_7_1_loc_size_zero_first_ignores_tlv() {
    assert_ignored(&tlv27(&[locator_entry(0, &[]), loc_48()]));
}

/// RFC 9352 §7.1: Loc-Sizes of 1 and 128, the ends of the range, are
/// kept with every other entry of the TLV.
#[test]
fn rfc9352_7_1_loc_size_range_ends_are_kept() {
    let tlv = tlv27(&[
        locator_entry(1, &[0x80]),
        loc_48(),
        locator_entry(
            128,
            &[0x20, 0x01, 0x0d, 0xb8, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        ),
    ]);
    let IsisTlv::Srv6(srv6) = tlv else {
        panic!("expected an SRv6 Locator TLV, got {tlv:?}");
    };
    let got: Vec<String> = srv6
        .locators
        .iter()
        .map(|l| l.locator.to_string())
        .collect();
    assert_eq!(got, ["8000::/1", "2001:db8:1::/48", "2001:db8:2::1/128"]);
}
