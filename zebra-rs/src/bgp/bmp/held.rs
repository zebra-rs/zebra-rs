//! The tables the BGP task holds itself, beside the shard.
//!
//! The shard holds the tables of the families of prefixes, and notes
//! what changes in them. Those of EVPN, of MUP, of Flow Specification
//! and of BGP Link-State are the BGP task's own: the Loc-RIB's in
//! `LocalRib`, a neighbor's Adj-RIB-In on the peer. They are keyed by
//! what the family tells a route by — which is no prefix — and none
//! notes what changes in it. EVPN and MUP have one table per route
//! distinguisher; a Flow Specification and a Link-State object have no
//! distinguisher, and each of those families is one table. What the
//! families share of how they are reported is here:
//!
//! * the name of a route under a distinguisher, [`RdKey`];
//! * [`Journal`], which `LocalRib` keeps and writes where it writes the
//!   tables, for there is nowhere else the change is noted;
//! * [`Held`], the tables as a dump and a Statistics Report are handed
//!   them;
//! * [`walk`], the dump's way through the tables of a family that has
//!   one per distinguisher, and [`walk_one`], through the one table of
//!   a family that has none.
//!
//! What a route of each family says, and how its NLRI is put together,
//! is in [`evpn`](super::evpn), [`mup`](super::mup),
//! [`flowspec`](super::flowspec) and [`link_state`](super::link_state).

use std::collections::BTreeMap;
use std::ops::Bound;

use bgp_packet::RouteDistinguisher;

use crate::bgp::adj_rib::MainAdjIn;
use crate::bgp::peer_map::PeerMap;
use crate::bgp::route::{
    BestJournal, BgpRib, LocalRib, PathJournal, same_candidate, same_selected,
};

/// What tells a route of such a family from the others: its route
/// distinguisher, and the key the family has for it. Also a place in a
/// walk of the tables, which goes by distinguisher and then by key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RdKey<P> {
    pub rd: RouteDistinguisher,
    pub prefix: P,
}

impl<P> RdKey<P> {
    pub fn new(rd: RouteDistinguisher, prefix: P) -> Self {
        RdKey { rd, prefix }
    }
}

/// What the tables of a family changed in the Loc-RIB since it was last
/// taken: the routes whose selected path is another, for what follows
/// the Loc-RIB, and the candidate paths that came, went or changed, for
/// what follows the Adj-RIBs-In after policy.
///
/// `LocalRib` keeps it and writes it; each half is off unless a target
/// is shown the view. As the journals of the shard's tables, both name
/// what changed, not how: the reader looks each up and reports it as it
/// is now.
pub struct Journal<K> {
    pub selected: BestJournal<K>,
    pub candidates: PathJournal<K>,
}

impl<K> Default for Journal<K> {
    fn default() -> Self {
        Journal {
            selected: BestJournal::default(),
            candidates: PathJournal::default(),
        }
    }
}

impl<K> std::fmt::Debug for Journal<K> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal")
            .field("selected", &self.selected.is_enabled())
            .field("candidates", &self.candidates.is_recording())
            .finish()
    }
}

impl<K> Journal<K> {
    /// Note the selected paths that change when `selected`, and the
    /// candidate paths that do when `candidates`.
    pub fn watch(&mut self, selected: bool, candidates: bool) {
        self.selected.set_enabled(selected);
        self.candidates.set_enabled(candidates);
    }

    /// Whether there is nothing to tell.
    pub fn is_empty(&self) -> bool {
        self.selected.is_empty() && self.candidates.is_empty()
    }
}

/// How a table whose rows say nothing of a route beside their
/// attributes — a Flow Specification's, a Link-State object's — is
/// noted where it is written. An EVPN row and a MUP row say more, and
/// `LocalRib` compares those itself.
impl<K: Ord + Clone> Journal<K> {
    /// Before a write that may change the selected path of `key`: that
    /// path as `selected` has it, if the selected paths are followed —
    /// `None` when they are not.
    pub fn selected_before(
        &self,
        selected: &BTreeMap<K, BgpRib>,
        key: &K,
    ) -> Option<Option<BgpRib>> {
        self.selected
            .is_enabled()
            .then(|| selected.get(key).cloned())
    }

    /// The write is done: note `key` unless its selected path says what
    /// `was` said ([`Self::selected_before`]).
    pub fn selected_now(
        &mut self,
        selected: &BTreeMap<K, BgpRib>,
        key: &K,
        was: Option<Option<BgpRib>>,
    ) {
        let Some(was) = was else {
            return;
        };
        let same = match (&was, selected.get(key)) {
            (None, None) => true,
            (Some(was), Some(now)) => same_selected(was, now),
            _ => false,
        };
        if !same {
            self.selected.record(key.clone());
        }
    }

    /// The candidate path `new` was put in for `key`, in place of
    /// `replaced`. Noted unless it says what the one it replaced said.
    pub fn candidate_put(&mut self, key: &K, replaced: &[BgpRib], new: &BgpRib) {
        if !matches!(replaced, [old] if same_candidate(old, new)) {
            self.candidates
                .record(key.clone(), new.ident, new.remote_id);
        }
    }

    /// The candidate path of `key` that the neighbor `ident` sent as
    /// `id` was taken out, if `removed` is not empty: a path that was
    /// not there is not noted as gone.
    pub fn candidate_gone(&mut self, key: &K, removed: &[BgpRib], ident: usize, id: u32) {
        if !removed.is_empty() {
            self.candidates.record(key.clone(), ident, id);
        }
    }
}

/// The tables of an instance that its BGP task holds, for the dump of a
/// session and for a Statistics Report: the Loc-RIB's, and the
/// neighbors with their Adj-RIBs-In.
#[derive(Clone, Copy)]
pub struct Held<'a> {
    pub local_rib: &'a LocalRib,
    pub peers: &'a PeerMap,
    /// The update groups, whose egress tasks may hold IPv4 unicast
    /// Adj-RIBs-Out ([`super::egress`]). `None` where they are not
    /// looked at.
    pub update_groups: Option<&'a crate::bgp::update_group::UpdateGroupMap>,
}

impl<'a> Held<'a> {
    /// The Adj-RIB-In of the neighbor `ident`, of every such family.
    pub fn adj_in(self, ident: usize) -> Option<&'a MainAdjIn> {
        self.peers.get_by_idx(ident).map(|peer| &peer.adj_in)
    }
}

/// Up to `max` routes of `tables` that follow `after`, each under its
/// name with what `rows_of` keeps for it, and whether the tables end
/// with them. `rows_of` gives the rows of one table: the paths a
/// neighbor sent, the candidate paths, or the selected ones. `keep`
/// says which routes are of the family walked, where two families share
/// the tables; the others are passed by, and the tables end where no
/// route that is kept follows.
///
/// As in a family of prefixes ([`tables::walk`](super::tables::walk)),
/// the position is a key, not an iterator: the tables change between two
/// calls. A route put in behind the position was reported as a change;
/// one that is gone, `after` itself included, is simply not there, and
/// neither is a table.
pub fn walk<'a, P: Ord + Clone + 'a, T, R>(
    tables: &'a BTreeMap<RouteDistinguisher, T>,
    after: Option<&RdKey<P>>,
    max: usize,
    rows_of: impl Fn(&'a T) -> &'a BTreeMap<P, R>,
    keep: impl Fn(&P) -> bool,
) -> (Vec<(RdKey<P>, &'a R)>, bool) {
    let from = match after {
        Some(key) => Bound::Included(key.rd),
        None => Bound::Unbounded,
    };
    let mut rows = Vec::new();
    for (rd, table) in tables.range((from, Bound::Unbounded)) {
        // The place in the table `after` is in; another starts at its
        // first route.
        let start = match after {
            Some(key) if key.rd == *rd => Bound::Excluded(&key.prefix),
            _ => Bound::Unbounded,
        };
        let mut left = rows_of(table)
            .range::<P, _>((start, Bound::Unbounded))
            .filter(|(prefix, _)| keep(prefix));
        while rows.len() < max {
            let Some((prefix, row)) = left.next() else {
                break;
            };
            rows.push((RdKey::new(*rd, prefix.clone()), row));
        }
        if left.next().is_some() {
            return (rows, false);
        }
    }
    (rows, true)
}

/// [`walk`] for a family that has one table and no distinguisher: up to
/// `max` routes of `table` that follow `after`, each under its key with
/// what the table keeps for it, and whether the table ends with them.
pub fn walk_one<'a, K: Ord + Clone, R>(
    table: &'a BTreeMap<K, R>,
    after: Option<&K>,
    max: usize,
) -> (Vec<(K, &'a R)>, bool) {
    let start = match after {
        Some(key) => Bound::Excluded(key),
        None => Bound::Unbounded,
    };
    let mut left = table.range::<K, _>((start, Bound::Unbounded));
    let rows: Vec<(K, &R)> = left
        .by_ref()
        .take(max)
        .map(|(key, row)| (key.clone(), row))
        .collect();
    let done = left.next().is_none();
    (rows, done)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rd(text: &str) -> RouteDistinguisher {
        text.parse().unwrap()
    }

    /// Tables that hold, under each distinguisher, the routes `routes`
    /// — a route is a number here — each with its number as its row.
    fn tables(all: &[(&str, &[u8])]) -> BTreeMap<RouteDistinguisher, BTreeMap<u8, u8>> {
        let mut tables = BTreeMap::new();
        for (in_rd, routes) in all {
            let table: BTreeMap<u8, u8> = routes.iter().map(|n| (*n, *n)).collect();
            tables.insert(rd(in_rd), table);
        }
        tables
    }

    /// What a walk of the routes `keep` keeps gave: each route as
    /// `<last octet of the distinguisher>.<number>`, and whether the
    /// tables end there.
    fn walked_where(
        tables: &BTreeMap<RouteDistinguisher, BTreeMap<u8, u8>>,
        after: Option<(&str, u8)>,
        max: usize,
        keep: impl Fn(&u8) -> bool,
    ) -> (Vec<String>, bool) {
        let after = after.map(|(in_rd, n)| RdKey::new(rd(in_rd), n));
        let (rows, done) = walk(tables, after.as_ref(), max, |table| table, keep);
        let rows = rows
            .into_iter()
            .map(|(key, row)| {
                assert_eq!(key.prefix, *row);
                format!("{}.{row}", key.rd.val[5])
            })
            .collect();
        (rows, done)
    }

    fn walked(
        tables: &BTreeMap<RouteDistinguisher, BTreeMap<u8, u8>>,
        after: Option<(&str, u8)>,
        max: usize,
    ) -> (Vec<String>, bool) {
        walked_where(tables, after, max, |_| true)
    }

    fn said(rows: &[&str], done: bool) -> (Vec<String>, bool) {
        (rows.iter().map(|s| s.to_string()).collect(), done)
    }

    /// A walk goes by distinguisher and then by key, takes as many
    /// routes as it is given room for, and says whether that was all.
    #[test]
    fn a_walk_goes_through_the_tables_in_order_and_says_when_it_is_over() {
        let tables = tables(&[
            ("65000:1", &[1, 2, 3]),
            ("65000:2", &[1]),
            ("65000:3", &[5, 4]),
        ]);
        assert_eq!(
            walked(&tables, None, 10),
            said(&["1.1", "1.2", "1.3", "2.1", "3.4", "3.5"], true)
        );

        // A chunk ends inside a table: the walk goes on behind it.
        assert_eq!(walked(&tables, None, 2), said(&["1.1", "1.2"], false));
        assert_eq!(
            walked(&tables, Some(("65000:1", 2)), 2),
            said(&["1.3", "2.1"], false)
        );
        // At the end of one: there is more in the next.
        assert_eq!(
            walked(&tables, None, 3),
            said(&["1.1", "1.2", "1.3"], false)
        );
        assert_eq!(
            walked(&tables, Some(("65000:1", 3)), 1),
            said(&["2.1"], false)
        );
        // At the end of the last: that was all, and there is nothing
        // behind it.
        assert_eq!(
            walked(&tables, Some(("65000:2", 1)), 2),
            said(&["3.4", "3.5"], true)
        );
        assert_eq!(walked(&tables, Some(("65000:3", 5)), 2), said(&[], true));
        // No room: nothing, and the walk is not over while a route is
        // left.
        assert_eq!(walked(&tables, None, 0), said(&[], false));
        assert_eq!(walked(&tables, Some(("65000:3", 5)), 0), said(&[], true));
    }

    /// The tables change between two chunks. The route the walk stopped
    /// at may be gone, and so may its table: the walk goes on with what
    /// follows where it was. An empty table, which a withdrawal leaves
    /// behind, is none.
    #[test]
    fn a_walk_goes_on_from_a_route_that_is_no_longer_there() {
        let all = tables(&[("65000:1", &[1, 3]), ("65000:3", &[1])]);
        // The route is gone from its table.
        assert_eq!(
            walked(&all, Some(("65000:1", 2)), 10),
            said(&["1.3", "3.1"], true)
        );
        // Its table is gone.
        assert_eq!(walked(&all, Some(("65000:2", 9)), 10), said(&["3.1"], true));
        // It was the last of all.
        assert_eq!(walked(&all, Some(("65000:9", 1)), 10), said(&[], true));

        // The tables end with one that is empty: the walk is over at the
        // last route.
        let mut all = all;
        all.insert(rd("65000:4"), BTreeMap::new());
        assert_eq!(walked(&all, Some(("65000:1", 3)), 1), said(&["3.1"], true));
        all.insert(rd("65000:2"), BTreeMap::new());
        assert_eq!(
            walked(&all, Some(("65000:1", 1)), 2),
            said(&["1.3", "3.1"], true)
        );
    }

    /// Two families share the tables, and a walk is of one: the routes
    /// of the other are passed by, wherever they are, and the walk is
    /// over when none of its own is left — whatever of the other is.
    #[test]
    fn a_walk_of_one_family_passes_the_routes_of_the_other_by() {
        let all = tables(&[
            ("65000:1", &[1, 2, 3, 4]),
            ("65000:2", &[1, 3]),
            ("65000:3", &[2, 6, 7]),
        ]);
        let even = |n: &u8| n.is_multiple_of(2);
        let odd = |n: &u8| n % 2 == 1;
        assert_eq!(
            walked_where(&all, None, 10, even),
            said(&["1.2", "1.4", "3.2", "3.6"], true)
        );
        assert_eq!(
            walked_where(&all, None, 10, odd),
            said(&["1.1", "1.3", "2.1", "2.3", "3.7"], true)
        );

        // A full chunk is the end only when no route of the family
        // follows: one of the other family does not make it go on.
        assert_eq!(
            walked_where(&all, None, 2, even),
            said(&["1.2", "1.4"], false)
        );
        assert_eq!(
            walked_where(&all, Some(("65000:1", 4)), 2, even),
            said(&["3.2", "3.6"], true)
        );
        assert_eq!(
            walked_where(&all, Some(("65000:1", 3)), 3, odd),
            said(&["2.1", "2.3", "3.7"], true)
        );
        assert_eq!(
            walked_where(&all, Some(("65000:1", 3)), 2, odd),
            said(&["2.1", "2.3"], false)
        );
        // The place a walk goes on from may be a route of the other
        // family, when that is where the tables were left.
        assert_eq!(
            walked_where(&all, Some(("65000:3", 6)), 2, even),
            said(&[], true)
        );
        assert_eq!(
            walked_where(&all, Some(("65000:3", 6)), 2, odd),
            said(&["3.7"], true)
        );
        // A family with no route at all ends at once.
        assert_eq!(walked_where(&all, None, 2, |_| false), said(&[], true));
        assert_eq!(walked_where(&all, None, 0, |_| false), said(&[], true));
    }

    /// A route is named by its distinguisher first: that is the order
    /// of a walk, and of what a turn changed.
    #[test]
    fn keys_are_in_the_order_of_the_tables() {
        let mut keys = [
            RdKey::new(rd("65000:2"), 1),
            RdKey::new(rd("65000:1"), 3),
            RdKey::new(rd("65000:1"), 2),
        ];
        keys.sort();
        let named: Vec<String> = keys
            .iter()
            .map(|key| format!("{}.{}", key.rd.val[5], key.prefix))
            .collect();
        assert_eq!(named, ["1.2", "1.3", "2.1"]);
    }

    /// A journal notes nothing until it is told to, each half by
    /// itself.
    #[test]
    fn a_journal_notes_each_half_only_while_it_is_watched() {
        let mut journal: Journal<u8> = Journal::default();
        journal.selected.record(1);
        journal.candidates.record(1, 2, 3);
        assert!(journal.is_empty());

        journal.watch(true, false);
        journal.selected.record(1);
        journal.candidates.record(1, 2, 3);
        assert!(!journal.is_empty());
        assert_eq!(journal.selected.take(), [1]);
        assert!(journal.candidates.take().is_empty());
        assert!(journal.is_empty());

        journal.watch(false, true);
        journal.selected.record(1);
        journal.candidates.record(1, 2, 3);
        assert!(!journal.is_empty());
        assert!(journal.selected.take().is_empty());
        assert_eq!(journal.candidates.take(), [(1, 2, 3)]);
    }
}
