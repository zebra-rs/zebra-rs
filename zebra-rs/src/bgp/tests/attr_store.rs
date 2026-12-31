//! The attribute store gives back the entries no route holds any more.

use bgp_packet::Med;

use super::*;

fn attr(med: u32) -> BgpAttr {
    BgpAttr {
        med: Some(Med { med }),
        ..Default::default()
    }
}

/// Attributes that come and go do not pile up: a route whose MED keeps
/// changing leaves one dead entry behind for each value.
#[test]
fn dead_entries_do_not_accumulate() {
    let mut store = BgpAttrStore::new();
    let mut most = 0;
    for med in 0..(SWEEP_MIN as u32 * 20) {
        drop(store.intern(attr(med)));
        most = most.max(store.len());
    }
    assert_eq!(store.refcnt_all(), 0);
    assert!(most <= SWEEP_MIN, "{most} entries for no live attribute");
}

/// A sweep takes the dead entries only. A held attribute keeps its entry,
/// so interning it again gives the same `Arc`.
#[test]
fn a_sweep_keeps_what_a_route_holds() {
    let mut store = BgpAttrStore::new();
    let live = SWEEP_MIN as u32 * 2;
    let held: Vec<_> = (0..live).map(|med| store.intern(attr(med))).collect();

    let mut most = 0;
    for med in live..live * 10 {
        drop(store.intern(attr(med)));
        most = most.max(store.len());
    }

    assert_eq!(store.refcnt_all(), held.len());
    assert!(
        most <= held.len() * 2,
        "{most} entries for {} live attributes",
        held.len()
    );
    for (med, rc) in held.iter().enumerate() {
        assert!(Arc::ptr_eq(rc, &store.intern(attr(med as u32))));
    }
}

/// An attribute that died and is announced again is interned afresh, with
/// or without a sweep in between.
#[test]
fn a_dead_attribute_can_come_back() {
    let mut store = BgpAttrStore::new();
    drop(store.intern(attr(7)));
    assert_eq!((store.len(), store.refcnt_all()), (1, 0));

    let back = store.intern(attr(7));
    assert_eq!((store.len(), store.refcnt_all()), (1, 1));
    assert!(Arc::ptr_eq(&back, &store.intern(attr(7))));

    drop(back);
    store.sweep();
    assert_eq!(store.len(), 0);
    assert_eq!(*store.intern(attr(7)), attr(7));
}
