use super::*;
use crate::rpki::RpkiState;

/// A redistributed route has no origin validation state: an entry
/// with `match rpki` is not its entry, whatever state it names —
/// as with every other clause only a BGP route can meet. The policy
/// written to drop invalid BGP routes then drops nothing here, and
/// one that takes only valid routes takes nothing.
#[test]
fn an_entry_that_matches_on_rpki_is_passed_over() {
    let prefix: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
    for state in [RpkiState::Valid, RpkiState::Invalid, RpkiState::NotFound] {
        let mut drop_it = PolicyList::default();
        drop_it.entry(10).match_rpki = Some(state);
        drop_it.entry(10).action = PolicyAction::Deny;
        drop_it.entry(20).action = PolicyAction::Permit;
        assert_eq!(
            redist_policy_eval(&drop_it, prefix, 20),
            Some(20),
            "{state}"
        );

        let mut take_it = PolicyList::default();
        take_it.entry(10).match_rpki = Some(state);
        take_it.entry(10).action = PolicyAction::Permit;
        assert_eq!(redist_policy_eval(&take_it, prefix, 20), None, "{state}");
    }
}

/// Nor has it an AS_PATH that was verified against the ASPA
/// records: an entry with `match aspa` is passed over the same way.
#[test]
fn an_entry_that_matches_on_aspa_is_passed_over() {
    use crate::rpki::AspaState;
    let prefix: ipnet::IpNet = "10.0.0.0/24".parse().unwrap();
    for state in [AspaState::Valid, AspaState::Unknown, AspaState::Invalid] {
        let mut drop_it = PolicyList::default();
        drop_it.entry(10).match_aspa = Some(state);
        drop_it.entry(10).action = PolicyAction::Deny;
        drop_it.entry(20).action = PolicyAction::Permit;
        assert_eq!(
            redist_policy_eval(&drop_it, prefix, 20),
            Some(20),
            "{state}"
        );

        let mut take_it = PolicyList::default();
        take_it.entry(10).match_aspa = Some(state);
        take_it.entry(10).action = PolicyAction::Permit;
        assert_eq!(redist_policy_eval(&take_it, prefix, 20), None, "{state}");
    }
}

/// Nor a tag: an entry with `match tag` is passed over, unless it asks for
/// tag 0, which is what a route without one has. The clause was not looked
/// at, and the entry took every prefix.
#[test]
fn an_entry_that_matches_on_a_tag_is_passed_over() {
    let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
    for (tag, denied) in [(7, false), (0, true)] {
        let mut list = PolicyList::default();
        list.entry(10).match_tag = Some(tag);
        list.entry(10).action = PolicyAction::Deny;
        list.entry(20).action = PolicyAction::Permit;
        let want = (!denied).then_some(20);
        assert_eq!(redist_policy_eval(&list, prefix, 20), want, "tag {tag}");
    }
}

/// A tag an entry sets is there for the entries after it, those of a
/// policy it calls and those of the policy that called it.
#[test]
fn a_tag_set_on_the_way_is_matched_later() {
    let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
    let mut tagger = PolicyList::default();
    tagger.entry(10).set_tag = Some(7);
    tagger.entry(10).action = PolicyAction::Permit;

    let mut own = PolicyList::default();
    own.entry(10).set_tag = Some(7);
    own.entry(10).action = PolicyAction::Next;
    let mut called = PolicyList::default();
    called.entry(10).call_name = Some("TAGGER".to_string());
    called.entry(10).call_policy = Some(std::sync::Arc::new(tagger));
    called.entry(10).action = PolicyAction::Next;

    for (mut list, how) in [(own, "set here"), (called, "set by a callee")] {
        list.entry(20).match_tag = Some(7);
        list.entry(20).action = PolicyAction::Deny;
        list.entry(30).action = PolicyAction::Permit;
        assert_eq!(redist_policy_eval(&list, prefix, 20), None, "{how}");
    }
}

/// `call` was not looked at: a route the called policy denies went out.
#[test]
fn a_called_policy_has_its_say() {
    use crate::policy::NumericSet;
    let prefix: IpNet = "10.0.0.0/24".parse().unwrap();
    let caller = |callee: Option<PolicyList>| {
        let mut list = PolicyList::default();
        list.entry(10).call_name = Some("CALLEE".to_string());
        list.entry(10).call_policy = callee.map(std::sync::Arc::new);
        list.entry(10).action = PolicyAction::Permit;
        list
    };
    let mut deny = PolicyList::default();
    deny.entry(10).action = PolicyAction::Deny;
    assert_eq!(redist_policy_eval(&caller(Some(deny)), prefix, 20), None);

    let mut permit = PolicyList::default();
    permit.entry(10).med = Some(NumericSet::Set(70));
    permit.entry(10).action = PolicyAction::Permit;
    let list = caller(Some(permit));
    assert_eq!(redist_policy_eval(&list, prefix, 20), Some(70));

    // One that is not defined, or calls in a circle.
    assert_eq!(redist_policy_eval(&caller(None), prefix, 20), None);
}
