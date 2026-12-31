use std::collections::HashMap;
use std::sync::{Arc, Weak};

use bgp_packet::BgpAttr;

/// The interning store hashes the whole `BgpAttr` (AS_PATH, communities,
/// …) on every received update — a profile of an 8×500k convergence put
/// the default SipHash at ~24% of daemon CPU. `BgpAttr` keys are
/// internal dedup keys, not attacker-chosen hash-table indices, so a
/// fast non-cryptographic hasher (ahash) is the right trade here.
type AttrHasher = ahash::RandomState;

/// The store is not swept while it holds fewer entries than this.
const SWEEP_MIN: usize = 1024;

/// Hands out one shared `Arc<BgpAttr>` per distinct attribute set.
///
/// The store does not keep an attribute alive: it holds a `Weak`, and the
/// routes hold the `Arc`s. An entry nobody holds any more is dead, but its
/// key and the `Weak`'s allocation still take memory, so [`Self::intern`]
/// sweeps the dead entries out as the store grows.
#[derive(Debug)]
pub struct BgpAttrStore {
    store: HashMap<BgpAttr, Weak<BgpAttr>, AttrHasher>,
    /// Sweep before an insert that finds this many entries.
    sweep_at: usize,
}

impl Default for BgpAttrStore {
    fn default() -> Self {
        Self::new()
    }
}

impl BgpAttrStore {
    pub fn new() -> Self {
        Self {
            store: HashMap::with_hasher(AttrHasher::default()),
            sweep_at: SWEEP_MIN,
        }
    }

    pub fn intern(&mut self, attr: BgpAttr) -> Arc<BgpAttr> {
        if let Some(weak) = self.store.get(&attr)
            && let Some(rc) = weak.upgrade()
        {
            return rc;
        }
        if self.store.len() >= self.sweep_at {
            self.sweep();
        }
        let rc = Arc::new(attr.clone());
        self.store.insert(attr, Arc::downgrade(&rc));
        rc
    }

    /// Drop the entries whose attribute no route holds any more.
    ///
    /// The next sweep waits until the store is twice what is left, so the
    /// walk is paid for by at least as many inserts as it leaves entries,
    /// and the store never holds more than twice the most attributes that
    /// were live at a sweep (or [`SWEEP_MIN`]).
    fn sweep(&mut self) {
        self.store.retain(|_, weak| weak.strong_count() > 0);
        self.sweep_at = (self.store.len() * 2).max(SWEEP_MIN);
        self.store.shrink_to(self.sweep_at);
    }

    pub fn len(&self) -> usize {
        self.store.len()
    }

    pub fn refcnt_all(&self) -> usize {
        self.store.values().filter(|w| w.strong_count() > 0).count()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&BgpAttr, &Weak<BgpAttr>)> {
        self.store.iter()
    }
}

#[cfg(test)]
#[path = "tests/attr_store.rs"]
mod attr_store_tests;
