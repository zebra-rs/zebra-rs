//! RFC 9352 §9: the sizes of an advertised SID Structure "MUST be less
//! than or equal to 128 bits" in sum; a receiver ignores the SID when
//! they are not.
use super::*;

fn end(prefix: &str, behavior: Option<LocatorBehavior>) -> (Behavior, Vec<IsisSub2Tlv>) {
    srv6_end_structure(&Locator {
        prefix: Some(prefix.parse().unwrap()),
        behavior,
        ..Default::default()
    })
}

#[test]
fn rfc9352_9_locator_of_112_bits_advertises_its_structure() {
    let (behavior, subs) = end("2001:db8::/112", None);
    assert_eq!(behavior, Behavior::End);
    assert_eq!(
        subs,
        [IsisSub2Tlv::SidStructure(IsisSub2SidStructure {
            lb_len: 40,
            ln_len: 72,
            fun_len: 16,
            arg_len: 0,
        })]
    );
}

/// The End SID keeps its behavior and goes out without the structure.
#[test]
fn rfc9352_9_longer_locator_advertises_no_structure() {
    for prefix in ["2001:db8::/113", "2001:db8::1/128"] {
        assert_eq!(end(prefix, None), (Behavior::End, vec![]));
        assert_eq!(
            end(prefix, Some(LocatorBehavior::Usid)),
            (Behavior::EndCSID, vec![])
        );
    }
}
