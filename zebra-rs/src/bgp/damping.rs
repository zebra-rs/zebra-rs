//! A wait for paths that keep losing their next hop.
//!
//! A path can come and go for ever: installed, it changes what its own next
//! hop resolves by, or that of a path it goes through, so that one of them
//! is withdrawn, which changes it back. The RIB's answer for one next hop
//! does not say that. That the same path loses its next hop again and again
//! does: it then waits before it is a candidate again, longer each time.
//!
//! Who uses this decides which paths can have a part in such a loop, and
//! reports only the losses of those ([`super::nht::NexthopCache`]).

use std::collections::{BTreeMap, BTreeSet};

use tokio::time::{Duration, Instant};

/// How often a path may lose its next hop before it has to wait.
const FREE_LOSSES: u32 = 3;
/// The first wait; it doubles with each loss, up to the last.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LAST_WAIT: Duration = Duration::from_secs(60);
/// The losses are forgotten when there was none for this long.
const FORGET: Duration = Duration::from_secs(180);
/// Between two turns of [`Damping::end_waits`], for the RIB to say what the
/// paths of the first one did: let in together, they could go on as before.
const APART: Duration = Duration::from_millis(100);
/// A turn takes one of this many paths whose time has come, rounded up: a
/// few go one by one, and many do not wait for each other for minutes.
const SHARE: usize = 8;

#[derive(Debug)]
struct Losses {
    count: u32,
    last: Instant,
    /// The path is no candidate until then.
    until: Option<Instant>,
}

/// The paths, by a key `K`, that lost their next hop lately.
#[derive(Debug)]
pub struct Damping<K> {
    paths: BTreeMap<K, Losses>,
    /// Those that wait, by when they have waited long enough.
    waiting: BTreeSet<(Instant, K)>,
    /// No turn before that ([`APART`]).
    not_before: Option<Instant>,
    /// When losses long ago were last dropped.
    pruned: Option<Instant>,
}

impl<K> Default for Damping<K> {
    fn default() -> Self {
        Self {
            paths: BTreeMap::new(),
            waiting: BTreeSet::new(),
            not_before: None,
            pruned: None,
        }
    }
}

impl<K: Ord + Copy> Damping<K> {
    /// Whether the path has to wait.
    pub fn waits(&self, key: &K) -> bool {
        self.paths.get(key).is_some_and(|l| l.until.is_some())
    }

    /// The path, a candidate until now, lost its next hop.
    pub fn lost(&mut self, key: K) {
        let now = Instant::now();
        self.prune(now);
        let losses = self.paths.entry(key).or_insert(Losses {
            count: 0,
            last: now,
            until: None,
        });
        if losses.until.is_some() {
            return;
        }
        if now.duration_since(losses.last) >= FORGET {
            losses.count = 0;
        }
        losses.count = losses.count.saturating_add(1);
        losses.last = now;
        if let Some(doublings) = losses.count.checked_sub(FREE_LOSSES + 1) {
            let until = now + (FIRST_WAIT * 2u32.pow(doublings.min(6))).min(LAST_WAIT);
            losses.until = Some(until);
            self.waiting.insert((until, key));
        }
    }

    /// The path is gone.
    pub fn forget(&mut self, key: &K) {
        if let Some(until) = self.paths.remove(key).and_then(|l| l.until) {
            self.waiting.remove(&(until, *key));
        }
    }

    /// When to call [`Self::end_waits`], if a path waits.
    pub fn next_turn(&self) -> Option<Instant> {
        let (first, _) = self.waiting.first()?;
        Some(self.not_before.map_or(*first, |at| at.max(*first)))
    }

    /// End the wait of paths whose time has come, those that wait longest
    /// first, and return them. Not all at once ([`APART`]).
    pub fn end_waits(&mut self) -> Vec<K> {
        let now = Instant::now();
        if self.next_turn().is_none_or(|at| at > now) {
            return Vec::new();
        }
        let due = self.waiting.iter().take_while(|(until, _)| *until <= now);
        let turn = due.count().div_ceil(SHARE);
        let ended: Vec<K> = (0..turn)
            .filter_map(|_| self.waiting.pop_first())
            .map(|(_, key)| key)
            .collect();
        for key in &ended {
            if let Some(losses) = self.paths.get_mut(key) {
                losses.until = None;
            }
        }
        self.not_before = Some(now + APART);
        ended
    }

    /// Forget every loss and return the paths that waited.
    pub fn clear(&mut self) -> Vec<K> {
        let waited = std::mem::take(&mut self.waiting);
        self.paths.clear();
        waited.into_iter().map(|(_, key)| key).collect()
    }

    fn prune(&mut self, now: Instant) {
        if self
            .pruned
            .is_none_or(|at| now.duration_since(at) >= FORGET)
        {
            self.paths
                .retain(|_, l| l.until.is_some() || now.duration_since(l.last) < FORGET);
            self.pruned = Some(now);
        }
    }
}

#[cfg(test)]
#[path = "tests/damping.rs"]
mod damping_tests;
