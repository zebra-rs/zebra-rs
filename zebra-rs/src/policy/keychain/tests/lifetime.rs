//! Which keys of a chain are used at a time.

use super::*;

fn at(secs: i64) -> DateTime<Utc> {
    DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
}

/// A complete key used from `start` to `end`.
fn key(start: Option<i64>, end: Option<i64>) -> Key {
    let mut key = Key {
        algo: Some(CryptoAlgorithm::HmacSha256),
        key_material: b"secret".to_vec(),
        ..Default::default()
    };
    key.set_lifetime(|leaves| {
        leaves.start = start.map(at);
        leaves.end = end.map(at);
    });
    key
}

fn chain(keys: impl IntoIterator<Item = Key>) -> KeyChain {
    KeyChain {
        keys: (1..).zip(keys).collect(),
        ..Default::default()
    }
}

fn used(chain: &KeyChain, secs: i64) -> (Vec<u64>, bool) {
    let used = chain.used(at(secs));
    assert_eq!(used.send, used.accept);
    (used.send, used.ran_out)
}

/// The start is in the lifetime and the end is not.
#[test]
fn a_lifetime_is_from_its_start_to_before_its_end() {
    for key in [key(Some(10), Some(20)), {
        let mut key = key(Some(10), None);
        key.set_lifetime(|leaves| leaves.duration = Some(10));
        key
    }] {
        let lifetime = &key.send_lifetime;
        let active = [9, 10, 19, 20].map(|secs| lifetime.is_active(at(secs)));
        assert_eq!(active, [false, true, true, false]);
        assert_eq!(lifetime.end(), Some(at(20)));
        assert_eq!(lifetime.next_change(at(0)), Some(at(10)));
        assert_eq!(lifetime.next_change(at(10)), Some(at(20)));
        assert_eq!(lifetime.next_change(at(20)), None);
        assert_eq!(key.accept_lifetime, key.send_lifetime);
    }
    let open = key(Some(10), None).send_lifetime;
    assert!(!open.is_active(at(9)) && open.is_active(at(1_000_000)));
    assert_eq!(key(None, None).send_lifetime, Lifetime::Always);
    // Without a start there is none: the commit check has refused it.
    assert_eq!(key(None, Some(10)).send_lifetime, Lifetime::Always);
}

/// A rollover: both keys are accepted while the lifetimes overlap, and
/// what is sent is under the lower key-id until that one ends.
#[test]
fn a_rollover_goes_from_one_key_to_the_next() {
    let chain = chain([key(Some(0), Some(20)), key(Some(10), None)]);
    assert_eq!(used(&chain, 5), (vec![1], false));
    assert_eq!(used(&chain, 10), (vec![1, 2], false));
    assert_eq!(used(&chain, 20), (vec![2], false));
    assert_eq!(chain.next_change(at(5)), Some(at(10)));
    assert_eq!(chain.next_change(at(10)), Some(at(20)));
    assert_eq!(chain.next_change(at(20)), None);
    assert!(chain.accept_key(1, at(19)).is_some());
    assert!(chain.accept_key(1, at(20)).is_none());
    assert!(chain.accept_key(3, at(5)).is_none());
}

/// The key that ran out last is used until there is another (RFC 5709
/// §3.2); one that has not begun is not used before its time for that.
#[test]
fn the_last_key_is_used_after_its_end() {
    let gap = chain([
        key(Some(0), Some(10)),
        key(Some(0), Some(20)),
        key(Some(40), None),
    ]);
    assert_eq!(used(&gap, 15), (vec![2], false));
    assert_eq!(used(&gap, 30), (vec![2], true));
    assert_eq!(used(&gap, 40), (vec![3], false));
    // Nothing is used before the first key begins.
    assert_eq!(used(&gap, -1), (vec![], false));
    // Of two that ran out together it is the lower one.
    let both = chain([key(Some(0), Some(10)), key(Some(0), Some(10))]);
    assert_eq!(used(&both, 30), (vec![1], true));
}

/// A key that is not complete is not used, and does not stand for
/// another: neither while it is active nor after it ran out.
#[test]
fn a_key_that_is_not_complete_is_not_used() {
    let no_material = |mut key: Key| {
        key.key_material.clear();
        key
    };
    let chain = chain([
        no_material(key(None, None)),
        no_material(key(Some(0), Some(50))),
        key(Some(0), Some(10)),
    ]);
    assert_eq!(used(&chain, 5), (vec![3], false));
    assert_eq!(used(&chain, 60), (vec![3], true));
}
