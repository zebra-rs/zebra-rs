//! RFC 9513 §10: the sizes of an advertised SID Structure "MUST be less
//! than or equal to 128 bits" in sum; a receiver ignores the SID when
//! they are not.
use super::*;

/// The End SID's sub-TLVs in the Locator LSA built for `prefix`.
fn end_subs(prefix: &str) -> Vec<Ospfv3Srv6LocatorSubTlv> {
    let locator = Locator {
        prefix: Some(prefix.parse().unwrap()),
        ..Default::default()
    };
    let lsa = srv6_locator_lsa_build("10.0.0.1".parse().unwrap(), &locator).unwrap();
    let Ospfv3LsBody::Srv6Locator(body) = &lsa.body else {
        panic!("expected SRv6 Locator body");
    };
    let Ospfv3Srv6LocatorLsaTlv::Locator(loc) = &body.tlvs[0] else {
        panic!("expected Locator TLV");
    };
    let [Ospfv3Srv6LocatorSubTlv::EndSid(end)] = &loc.subs[..] else {
        panic!("expected one End SID");
    };
    end.subs.clone()
}

#[test]
fn rfc9513_10_locator_of_112_bits_advertises_its_structure() {
    assert_eq!(
        end_subs("2001:db8::/112"),
        [Ospfv3Srv6LocatorSubTlv::SidStructure(
            Ospfv3Srv6SidStructure {
                lb_len: 40,
                ln_len: 72,
                fun_len: 16,
                arg_len: 0,
            }
        )]
    );
}

#[test]
fn rfc9513_10_longer_locator_advertises_no_structure() {
    assert_eq!(end_subs("2001:db8::/113"), []);
    assert_eq!(end_subs("2001:db8::1/128"), []);
}
