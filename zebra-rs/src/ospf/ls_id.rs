//! The Link State IDs of this router's own OSPFv2 LSAs that describe a
//! prefix: Summary (Type-3), AS-External (Type-5) and NSSA (Type-7).
//!
//! The ID is the network's address, but the mask is in the body only, so
//! 10.0.0.0/8 and 10.0.0.0/16 would share one LSA. RFC 2328 Appendix E has
//! host bits set in the ID of one of them; which ones is a local matter.
//! OSPFv3 does not need this: its IDs say nothing about the prefix.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use ospf_packet::{OspfLsa, OspfLsp};

/// The prefixes that have an LSA of one type in one database, and the ID
/// of each. No two have the same.
///
/// - A host route has its own address, the only ID there is for it.
/// - Of the others with one network address, the least specific has that
///   address, unless a host route does.
/// - The rest have their broadcast address, as in Appendix E, or when that
///   is taken, the highest address below that is free.
///
/// A prefix that comes takes an ID over from another by these rules. When
/// one goes, the others keep theirs, even with the network address free: a
/// receiver may look at the prefix of the new LSA only, and keep the route
/// for the one that had the ID before. FRR does.
///
/// A prefix can be left without: 10.0.0.0/31 beside both its host routes.
/// All its addresses are then in other prefixes of the set.
#[derive(Debug, Default)]
pub struct LsIds {
    ids: BTreeMap<Ipv4Net, Option<Ipv4Addr>>,
    /// The same the other way round: the prefix that has each ID.
    holders: BTreeMap<Ipv4Addr, Ipv4Net>,
}

/// The prefix of length `len` that `addr` is in.
fn around(addr: Ipv4Addr, len: u8) -> Ipv4Net {
    Ipv4Net::new_assert(addr, len).trunc()
}

impl LsIds {
    /// The IDs for `prefixes`, where `current` are LSAs there are: a prefix
    /// keeps the ID it has, as far as the rules let it.
    pub fn assign(
        current: impl IntoIterator<Item = (Ipv4Addr, Ipv4Net)>,
        prefixes: impl IntoIterator<Item = Ipv4Net>,
    ) -> Self {
        let prefixes: BTreeSet<Ipv4Net> = prefixes.into_iter().collect();
        let mut set = Self::default();
        for (id, prefix) in current {
            if prefixes.contains(&prefix) {
                set.adopt(prefix, id);
            }
        }
        for prefix in prefixes {
            set.insert(prefix);
        }
        set
    }

    /// The ID of `prefix`; `None` when it is not in the set or left out.
    pub fn get(&self, prefix: Ipv4Net) -> Option<Ipv4Addr> {
        self.ids.get(&prefix).copied().flatten()
    }

    /// The prefix that has the ID `id`.
    pub fn holder(&self, id: Ipv4Addr) -> Option<Ipv4Net> {
        self.holders.get(&id).copied()
    }

    /// `prefix` has the ID `id` now, nobody else's.
    fn set(&mut self, prefix: Ipv4Net, id: Option<Ipv4Addr>) {
        self.ids.insert(prefix, id);
        if let Some(id) = id {
            self.holders.insert(id, prefix);
        }
    }

    /// Each prefix that has an ID, with it.
    pub fn iter(&self) -> impl Iterator<Item = (Ipv4Net, Ipv4Addr)> {
        self.ids.iter().filter_map(|(p, id)| Some((*p, (*id)?)))
    }

    /// Add `prefix` with the ID `id`, that of an LSA there is. Not when one
    /// of the two is in the set.
    pub fn adopt(&mut self, prefix: Ipv4Net, id: Ipv4Addr) {
        if prefix.contains(&id) && !self.ids.contains_key(&prefix) && self.holder(id).is_none() {
            self.set(prefix, Some(id));
        }
    }

    /// Add `prefix`. Returns the prefix it takes the ID over from, if any,
    /// with the ID that one has now.
    pub fn insert(&mut self, prefix: Ipv4Net) -> Option<(Ipv4Net, Option<Ipv4Addr>)> {
        if self.ids.contains_key(&prefix) {
            return None;
        }
        let network = prefix.network();
        let holder = self.holder(network);
        // A host route yields to none, any other to a host route and to a
        // less specific prefix.
        let yields = |held: Ipv4Net| {
            held.prefix_len() < 32
                && (prefix.prefix_len() == 32 || held.prefix_len() > prefix.prefix_len())
        };
        if holder.is_some_and(|held| !yields(held)) {
            let id = self.free(prefix, prefix.broadcast());
            self.set(prefix, id);
            return None;
        }
        self.set(prefix, Some(network));
        let holder = holder?;
        // Host routes that come from the top down take its ID each time:
        // the next one is just below, not to be looked for from the top.
        let id = self.free(holder, network);
        self.set(holder, id);
        Some((holder, id))
    }

    /// Take `prefix` out. Returns the ID it had, and a prefix that was left
    /// out until now and has that ID, if any.
    pub fn remove(&mut self, prefix: Ipv4Net) -> (Option<Ipv4Addr>, Option<Ipv4Net>) {
        let Some(id) = self.ids.remove(&prefix).flatten() else {
            return (None, None);
        };
        self.holders.remove(&id);
        let left_out = (0..=32)
            .map(|len| around(id, len))
            .find(|p| self.ids.get(p) == Some(&None));
        if let Some(prefix) = left_out {
            self.set(prefix, Some(id));
        }
        (Some(id), left_out)
    }

    /// An ID for `prefix` that no other has: its network address, the
    /// highest one from `start` down, or the highest of all.
    fn free(&self, prefix: Ipv4Net, start: Ipv4Addr) -> Option<Ipv4Addr> {
        let (network, broadcast) = (prefix.network(), prefix.broadcast());
        if !self.holders.contains_key(&network) {
            return Some(network);
        }
        self.free_below(network, start)
            .or_else(|| self.free_below(network, broadcast))
    }

    /// The highest ID from `high` down to `low` that no prefix has. The
    /// ones in use are walked, down to the first gap.
    fn free_below(&self, low: Ipv4Addr, high: Ipv4Addr) -> Option<Ipv4Addr> {
        let mut used = self.holders.range(low..=high).rev().map(|(id, _)| *id);
        (u32::from(low)..=u32::from(high))
            .rev()
            .map(Ipv4Addr::from)
            .find(|id| used.next() != Some(*id))
    }
}

/// The prefix a Summary, AS-External or NSSA LSA describes: its Link State
/// ID may have host bits set.
pub fn described_prefix(lsa: &OspfLsa) -> Option<Ipv4Net> {
    let mask = match &lsa.lsp {
        OspfLsp::Summary(body) => body.netmask,
        OspfLsp::AsExternal(body) => body.netmask,
        OspfLsp::NssaAsExternal(body) => body.netmask,
        _ => return None,
    };
    Some(around(lsa.h.ls_id, u32::from(mask).leading_ones() as u8))
}

#[cfg(test)]
#[path = "tests/ls_id.rs"]
mod tests;
