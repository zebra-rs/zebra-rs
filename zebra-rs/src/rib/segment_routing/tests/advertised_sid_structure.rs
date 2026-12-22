use super::*;

fn locator(plen: u8, behavior: Option<LocatorBehavior>) -> Locator {
    Locator {
        prefix: Some(Ipv6Net::new("2001:db8::".parse().unwrap(), plen).unwrap()),
        behavior,
        ..Default::default()
    }
}

/// A locator of up to /112 advertises the structure the FIB installs
/// from; a longer one advertises none, as 16 Function bits do not fit.
#[test]
fn only_a_structure_that_fits_a_sid_is_advertised() {
    for behavior in [
        None,
        Some(LocatorBehavior::Usid),
        Some(LocatorBehavior::Replace),
    ] {
        for plen in 1..=128 {
            let loc = locator(plen, behavior.clone());
            let expected = if plen <= 112 {
                loc.sid_structure()
            } else {
                None
            };
            assert_eq!(
                loc.advertised_sid_structure(),
                expected,
                "{behavior:?} /{plen}"
            );
        }
    }
}
