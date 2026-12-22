//! RFC 9352 §9: "If the sum of all four sizes advertised in the IS-IS
//! SRv6 SID Structure sub-sub-TLV is larger than 128 bits, the parent
//! sub-TLV MUST be ignored by the receiver." An ignored SID is kept as
//! `Unknown`: nothing computes with it, it re-emits as received, and the
//! sub-TLVs next to it are still read.
use super::*;
use crate::sub::neigh;

const SID: [u8; 16] = [0xfc, 0xbb, 0xbb, 0xbb, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

/// 129 bits, and sizes whose sum wraps to 0 in an octet.
const OVERSIZED: [[u8; 4]; 2] = [[32, 16, 16, 65], [64, 64, 64, 64]];

/// "MUST be less than or equal to 128 bits": exactly 128 is valid.
const FULL: [[u8; 4]; 2] = [[32, 16, 16, 64], [0, 128, 0, 0]];

/// A SID sub-TLV on the wire: `fixed` (the fields before the SID), the
/// SID, and one SID Structure sub-sub-TLV.
fn sid_sub(code: u8, fixed: &[u8], sizes: [u8; 4]) -> Vec<u8> {
    let mut value = fixed.to_vec();
    value.extend_from_slice(&SID);
    value.extend_from_slice(&[6, 1, 4]);
    value.extend_from_slice(&sizes);
    let mut raw = vec![code, value.len() as u8];
    raw.extend_from_slice(&value);
    raw
}

/// Flags, behavior 48 (End with NEXT-CSID).
fn end(sizes: [u8; 4]) -> Vec<u8> {
    sid_sub(IsisPrefixCode::Srv6EndSid.into(), &[0, 0, 48], sizes)
}

/// Flags, algorithm, weight, behavior 57 (End.X with NEXT-CSID).
fn endx(sizes: [u8; 4]) -> Vec<u8> {
    let code = crate::IsisNeighCode::Srv6EndXSid.into();
    sid_sub(code, &[0, 0, 0, 0, 57], sizes)
}

/// The neighbor's system ID, then the fields of an End.X SID.
fn lan_endx(sizes: [u8; 4]) -> Vec<u8> {
    let code = crate::IsisNeighCode::Srv6LanEndXSid.into();
    sid_sub(code, &[0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 57], sizes)
}

/// Parse `raw` followed by a valid sub-TLV of the same kind, `next`, and
/// check that `next` is read and that `raw` re-emits as it came.
fn prefix_sub(raw: &[u8], next: &[u8]) -> IsisSubTlv {
    let both = [raw, next].concat();
    let (rest, sub) = IsisSubTlv::parse_subs(&both).expect("parse");
    assert_eq!(rest, next);
    let (rest, sibling) = IsisSubTlv::parse_subs(rest).expect("parse");
    assert!(rest.is_empty());
    assert!(matches!(sibling, IsisSubTlv::Srv6EndSid(_)), "{sibling:?}");
    let mut buf = BytesMut::new();
    sub.emit(&mut buf);
    assert_eq!(&buf[..], raw);
    sub
}

fn neigh_sub(raw: &[u8], next: &[u8]) -> neigh::IsisSubTlv {
    let both = [raw, next].concat();
    let (rest, sub) = neigh::IsisSubTlv::parse_subs(&both).expect("parse");
    assert_eq!(rest, next);
    let (rest, sibling) = neigh::IsisSubTlv::parse_subs(rest).expect("parse");
    assert!(rest.is_empty());
    assert!(
        !matches!(sibling, neigh::IsisSubTlv::Unknown(_)),
        "{sibling:?}"
    );
    let mut buf = BytesMut::new();
    sub.emit(&mut buf);
    assert_eq!(&buf[..], raw);
    sub
}

const VALID: [u8; 4] = [32, 16, 16, 0];

#[test]
fn rfc9352_9_end_sid_with_oversized_structure_is_ignored() {
    for sizes in OVERSIZED {
        let sub = prefix_sub(&end(sizes), &end(VALID));
        assert!(matches!(sub, IsisSubTlv::Unknown(_)), "{sub:?}");
    }
}

#[test]
fn rfc9352_9_endx_sid_with_oversized_structure_is_ignored() {
    for sizes in OVERSIZED {
        let sub = neigh_sub(&endx(sizes), &endx(VALID));
        assert!(matches!(sub, neigh::IsisSubTlv::Unknown(_)), "{sub:?}");
    }
}

#[test]
fn rfc9352_9_lan_endx_sid_with_oversized_structure_is_ignored() {
    for sizes in OVERSIZED {
        let sub = neigh_sub(&lan_endx(sizes), &lan_endx(VALID));
        assert!(matches!(sub, neigh::IsisSubTlv::Unknown(_)), "{sub:?}");
    }
}

#[test]
fn rfc9352_9_structure_of_128_bits_is_accepted() {
    let sizes_of = |sub2s: &[IsisSub2Tlv]| {
        let [IsisSub2Tlv::SidStructure(s)] = sub2s else {
            panic!("expected one SID Structure, got {sub2s:?}");
        };
        [s.lb_len, s.ln_len, s.fun_len, s.arg_len]
    };
    for sizes in FULL {
        let IsisSubTlv::Srv6EndSid(s) = prefix_sub(&end(sizes), &end(VALID)) else {
            panic!("expected an End SID");
        };
        assert_eq!(sizes_of(&s.sub2s), sizes);
        let neigh::IsisSubTlv::Srv6EndXSid(s) = neigh_sub(&endx(sizes), &endx(VALID)) else {
            panic!("expected an End.X SID");
        };
        assert_eq!(sizes_of(&s.sub2s), sizes);
        let neigh::IsisSubTlv::Srv6LanEndXSid(s) = neigh_sub(&lan_endx(sizes), &lan_endx(VALID))
        else {
            panic!("expected a LAN End.X SID");
        };
        assert_eq!(sizes_of(&s.sub2s), sizes);
    }
}

/// `raw`, a SID sub-TLV that ends in its one SID Structure, with another
/// sub-sub-TLV added after it.
fn with_sub2(mut raw: Vec<u8>, sub2: &[u8]) -> Vec<u8> {
    let sub2_len = raw.len() - 7;
    assert_eq!(raw[sub2_len..][..3], [6, 1, 4]);
    raw[sub2_len] += sub2.len() as u8;
    raw[1] += sub2.len() as u8;
    raw.extend_from_slice(sub2);
    raw
}

/// RFC 9352 §9: "If it appears more than once in its parent sub-TLV, the
/// parent sub-TLV MUST be ignored by the receiver." The second one is the
/// same, a different one, or one too short to read.
#[test]
fn rfc9352_9_sid_with_two_structures_is_ignored() {
    let seconds: [&[u8]; 3] = [&[1, 4, 32, 16, 16, 0], &[1, 4, 40, 8, 16, 0], &[1, 1, 32]];
    for second in seconds {
        let sub = prefix_sub(&with_sub2(end(VALID), second), &end(VALID));
        assert!(matches!(sub, IsisSubTlv::Unknown(_)), "{sub:?}");
        let sub = neigh_sub(&with_sub2(endx(VALID), second), &endx(VALID));
        assert!(matches!(sub, neigh::IsisSubTlv::Unknown(_)), "{sub:?}");
        let sub = neigh_sub(&with_sub2(lan_endx(VALID), second), &lan_endx(VALID));
        assert!(matches!(sub, neigh::IsisSubTlv::Unknown(_)), "{sub:?}");
    }
}

/// A sub-sub-TLV of another type next to the one structure is no
/// duplicate.
#[test]
fn rfc9352_9_structure_next_to_another_sub2_is_accepted() {
    let other = [200, 1, 0];
    let sub = prefix_sub(&with_sub2(end(VALID), &other), &end(VALID));
    assert!(matches!(sub, IsisSubTlv::Srv6EndSid(_)), "{sub:?}");
    let sub = neigh_sub(&with_sub2(endx(VALID), &other), &endx(VALID));
    assert!(matches!(sub, neigh::IsisSubTlv::Srv6EndXSid(_)), "{sub:?}");
    let sub = neigh_sub(&with_sub2(lan_endx(VALID), &other), &lan_endx(VALID));
    assert!(
        matches!(sub, neigh::IsisSubTlv::Srv6LanEndXSid(_)),
        "{sub:?}"
    );
}
