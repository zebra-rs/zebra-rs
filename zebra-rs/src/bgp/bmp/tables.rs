//! Where the routes of each family a target can be shown are kept.
//!
//! A family of prefixes is kept in tables of IPv4 prefixes or in tables
//! of IPv6 prefixes ([`ByAfi`]): one table for unicast and one for
//! labeled unicast, and for VPN one per route distinguisher
//! ([`TableSet`]). What reads such a family asks for its tables here and
//! goes on in code written once for both kinds of prefix ([`TableKey`])
//! and for one table or many ([`walk`]). A route is told from the others
//! of its family by its [`RouteKey`].
//!
//! EVPN, MUP, Flow Specification and BGP Link-State are no families of
//! prefixes, and the shard does not hold them: their tables and what
//! reads them are in [`held`](super::held), [`evpn`](super::evpn),
//! [`mup`](super::mup), [`flowspec`](super::flowspec) and
//! [`link_state`](super::link_state). What the two kinds of family
//! share is here: what names a route says its NLRI ([`RouteName`]), and
//! a walk is at one ([`Position`]).
//!
//! The tables note what changes in them themselves
//! ([`BestJournal`](crate::bgp::route::BestJournal),
//! [`PathJournal`](crate::bgp::route::PathJournal)); what they noted is
//! taken here ([`selected_changes`], [`candidate_changes`]). There may be
//! thousands of VPN tables, so which of them were written is kept beside
//! them ([`VpnWatch`]) and only those are looked at.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use bgp_packet::{BgpLsNlri, FlowspecNlri, RouteDistinguisher};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use prefix_trie::Prefix;

use crate::bgp::adj_rib::{AdjRibTable, In, ShardAdjIn};
use crate::bgp::route::{BgpRib, LocalRibTable, PathKey};
use crate::bgp::shard::BgpShard;

use super::config::BmpFamily;
use super::event::BmpNlri;
use super::evpn::EvpnKey;
use super::mup::MupKey;

/// What tells a route from the others of its family, whatever the
/// family is: a [`RouteKey`], an [`EvpnKey`], a [`MupKey`], or — a Flow
/// Specification, a Link-State object — the NLRI itself.
pub trait RouteName: Clone + Into<Position> {
    /// The NLRI the route of `family` is reported with: as `row` has
    /// it, or — `None` — as a route that is withdrawn.
    fn nlri(&self, family: BmpFamily, row: Option<&BgpRib>) -> BmpNlri;
}

/// Where the walk of a family's tables is: the last route it read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Position {
    /// In a family of prefixes.
    Prefix(RouteKey),
    /// In EVPN.
    Evpn(EvpnKey),
    /// In MUP, of either family.
    Mup(MupKey),
    /// In Flow Specification, of either family.
    Flowspec(FlowspecNlri),
    /// In BGP Link-State.
    LinkState(BgpLsNlri),
}

impl Position {
    /// The place in a family of prefixes.
    pub fn prefix(&self) -> Option<RouteKey> {
        match self {
            Position::Prefix(key) => Some(*key),
            _ => None,
        }
    }

    /// The place in EVPN.
    pub fn evpn(&self) -> Option<&EvpnKey> {
        match self {
            Position::Evpn(key) => Some(key),
            _ => None,
        }
    }

    /// The place in MUP.
    pub fn mup(&self) -> Option<&MupKey> {
        match self {
            Position::Mup(key) => Some(key),
            _ => None,
        }
    }

    /// The place in Flow Specification.
    pub fn flowspec(&self) -> Option<&FlowspecNlri> {
        match self {
            Position::Flowspec(key) => Some(key),
            _ => None,
        }
    }

    /// The place in BGP Link-State.
    pub fn link_state(&self) -> Option<&BgpLsNlri> {
        match self {
            Position::LinkState(key) => Some(key),
            _ => None,
        }
    }
}

impl From<RouteKey> for Position {
    fn from(key: RouteKey) -> Self {
        Position::Prefix(key)
    }
}

impl From<EvpnKey> for Position {
    fn from(key: EvpnKey) -> Self {
        Position::Evpn(key)
    }
}

impl From<MupKey> for Position {
    fn from(key: MupKey) -> Self {
        Position::Mup(key)
    }
}

impl From<FlowspecNlri> for Position {
    fn from(key: FlowspecNlri) -> Self {
        Position::Flowspec(key)
    }
}

impl From<BgpLsNlri> for Position {
    fn from(key: BgpLsNlri) -> Self {
        Position::LinkState(key)
    }
}

/// The tables of a family: of IPv4 prefixes, or of IPv6 prefixes.
pub enum ByAfi<A, B> {
    V4(A),
    V6(B),
}

/// What tells a route from the others of its family: its prefix, and in
/// a VPN family the route distinguisher in front of it. Also a place in
/// a walk of the family's tables, which goes by distinguisher and then
/// by prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RouteKey {
    /// `None` in a family that has none.
    pub rd: Option<RouteDistinguisher>,
    pub prefix: IpNet,
}

impl RouteKey {
    pub fn new(rd: Option<RouteDistinguisher>, prefix: impl Into<IpNet>) -> Self {
        RouteKey {
            rd,
            prefix: prefix.into(),
        }
    }
}

impl RouteName for RouteKey {
    fn nlri(&self, family: BmpFamily, row: Option<&BgpRib>) -> BmpNlri {
        BmpNlri::Prefix {
            rd: self.rd,
            prefix: self.prefix,
            label: row.filter(|_| family.is_labeled()).and_then(|r| r.label),
        }
    }
}

impl From<IpNet> for RouteKey {
    fn from(prefix: IpNet) -> Self {
        RouteKey::new(None, prefix)
    }
}

impl From<Ipv4Net> for RouteKey {
    fn from(prefix: Ipv4Net) -> Self {
        RouteKey::new(None, prefix)
    }
}

impl From<Ipv6Net> for RouteKey {
    fn from(prefix: Ipv6Net) -> Self {
        RouteKey::new(None, prefix)
    }
}

/// The tables a family is kept in.
pub enum TableSet<'a, T> {
    /// One: unicast, and labeled unicast.
    One(&'a T),
    /// One per route distinguisher: VPN.
    PerRd(&'a BTreeMap<RouteDistinguisher, T>),
}

impl<T> Clone for TableSet<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for TableSet<'_, T> {}

impl<'a, T> TableSet<'a, T> {
    /// The tables a walk that is at `after` has yet to see the end of,
    /// each with the distinguisher it is of: the one `after` is in
    /// first, when it is still there.
    fn from(
        self,
        after: Option<RouteKey>,
    ) -> Box<dyn Iterator<Item = (Option<RouteDistinguisher>, &'a T)> + 'a> {
        match self {
            TableSet::One(table) => Box::new(std::iter::once((None, table))),
            TableSet::PerRd(tables) => {
                let from = match after.and_then(|key| key.rd) {
                    Some(rd) => Bound::Included(rd),
                    None => Bound::Unbounded,
                };
                Box::new(
                    tables
                        .range((from, Bound::Unbounded))
                        .map(|(rd, table)| (Some(*rd), table)),
                )
            }
        }
    }

    /// Every table, each with the distinguisher it is of.
    pub fn iter(self) -> impl Iterator<Item = (Option<RouteDistinguisher>, &'a T)> {
        self.from(None)
    }
}

/// The Loc-RIB's tables of a family: in each the candidate paths, the
/// ones selected, and the journals of both.
pub type Ribs<'a> =
    ByAfi<TableSet<'a, LocalRibTable<Ipv4Net>>, TableSet<'a, LocalRibTable<Ipv6Net>>>;

/// A neighbor's Adj-RIB-In of a family.
pub type AdjIns<'a> =
    ByAfi<TableSet<'a, AdjRibTable<In, Ipv4Net>>, TableSet<'a, AdjRibTable<In, Ipv6Net>>>;

/// The prefix a table is keyed by.
pub trait TableKey: Prefix + Ord + Copy + Into<IpNet> {
    /// Where a walk of a table of these goes on: `after`, when it is a
    /// prefix of this kind. A walk that has not begun has none.
    fn position(after: Option<IpNet>) -> Option<Self>;
}

impl TableKey for Ipv4Net {
    fn position(after: Option<IpNet>) -> Option<Self> {
        match after? {
            IpNet::V4(prefix) => Some(prefix),
            IpNet::V6(_) => None,
        }
    }
}

impl TableKey for Ipv6Net {
    fn position(after: Option<IpNet>) -> Option<Self> {
        match after? {
            IpNet::V6(prefix) => Some(prefix),
            IpNet::V4(_) => None,
        }
    }
}

/// The Loc-RIB's tables of `family` in `shard`. `None` for a family the
/// shard does not hold.
pub fn ribs(shard: &BgpShard, family: BmpFamily) -> Option<Ribs<'_>> {
    Some(match family {
        BmpFamily::Ipv4 => ByAfi::V4(TableSet::One(&shard.v4)),
        BmpFamily::Ipv6 => ByAfi::V6(TableSet::One(&shard.v6)),
        BmpFamily::LabelV4 => ByAfi::V4(TableSet::One(&shard.v4lu)),
        BmpFamily::LabelV6 => ByAfi::V6(TableSet::One(&shard.v6lu)),
        BmpFamily::VpnV4 => ByAfi::V4(TableSet::PerRd(&shard.v4vpn)),
        BmpFamily::VpnV6 => ByAfi::V6(TableSet::PerRd(&shard.v6vpn)),
        BmpFamily::Evpn
        | BmpFamily::MupV4
        | BmpFamily::MupV6
        | BmpFamily::FlowspecV4
        | BmpFamily::FlowspecV6
        | BmpFamily::LinkState => return None,
    })
}

/// The tables of `family` in `held`, what the shard keeps of a
/// neighbor's Adj-RIB-In. `None` for a family that is kept on the peer.
pub fn adj_in(held: &ShardAdjIn, family: BmpFamily) -> Option<AdjIns<'_>> {
    Some(match family {
        BmpFamily::Ipv4 => ByAfi::V4(TableSet::One(&held.v4)),
        BmpFamily::Ipv6 => ByAfi::V6(TableSet::One(&held.v6)),
        BmpFamily::LabelV4 => ByAfi::V4(TableSet::One(&held.v4lu)),
        BmpFamily::LabelV6 => ByAfi::V6(TableSet::One(&held.v6lu)),
        BmpFamily::VpnV4 => ByAfi::V4(TableSet::PerRd(&held.v4vpn)),
        BmpFamily::VpnV6 => ByAfi::V6(TableSet::PerRd(&held.v6vpn)),
        BmpFamily::Evpn
        | BmpFamily::MupV4
        | BmpFamily::MupV6
        | BmpFamily::FlowspecV4
        | BmpFamily::FlowspecV6
        | BmpFamily::LinkState => return None,
    })
}

/// Up to `max` rows of `tables` that follow `after`, each under its
/// key, and whether the tables end with them. `rows_of` gives the rows
/// of one table that follow a prefix, as
/// [`rows_after`](super::loc_rib::rows_after) does.
///
/// The position is a key, not an iterator: the tables change between
/// two calls. A table that is gone, the one `after` is in included, is
/// simply not there, and the walk goes on with the next.
pub fn walk<'a, P, T, R>(
    tables: TableSet<'a, T>,
    after: Option<RouteKey>,
    max: usize,
    rows_of: impl Fn(&'a T, Option<P>, usize) -> (Vec<(P, R)>, bool),
) -> (Vec<(RouteKey, R)>, bool)
where
    P: TableKey,
{
    let mut rows = Vec::new();
    for (rd, table) in tables.from(after) {
        // The place in the table `after` is in; another starts at its
        // first prefix.
        let from = after
            .filter(|key| key.rd == rd)
            .and_then(|key| P::position(Some(key.prefix)));
        let (found, done) = rows_of(table, from, max.saturating_sub(rows.len()));
        rows.extend(
            found
                .into_iter()
                .map(|(prefix, row)| (RouteKey::new(rd, prefix), row)),
        );
        if !done {
            return (rows, false);
        }
    }
    (rows, true)
}

/// How many prefixes of `family` have a selected path in `shard`.
pub fn selected(shard: &BgpShard, family: BmpFamily) -> usize {
    fn count<P: Prefix>(tables: TableSet<'_, LocalRibTable<P>>) -> usize {
        tables.iter().map(|(_, table)| table.1.len()).sum()
    }
    match ribs(shard, family) {
        Some(ByAfi::V4(tables)) => count(tables),
        Some(ByAfi::V6(tables)) => count(tables),
        None => 0,
    }
}

/// Whether no table has a selected path to tell of
/// ([`selected_changes`]).
pub fn no_selected_changed(shard: &BgpShard) -> bool {
    shard.v4.4.is_empty()
        && shard.v6.4.is_empty()
        && shard.v4lu.4.is_empty()
        && shard.v6lu.4.is_empty()
        && shard.bmp_vpn4.touched_selected.is_empty()
        && shard.bmp_vpn6.touched_selected.is_empty()
}

/// Whether no table has a candidate path to tell of
/// ([`candidate_changes`]).
pub fn no_candidate_changed(shard: &BgpShard) -> bool {
    shard.v4.5.is_empty()
        && shard.v6.5.is_empty()
        && shard.v4lu.5.is_empty()
        && shard.v6lu.5.is_empty()
        && shard.bmp_vpn4.touched_candidates.is_empty()
        && shard.bmp_vpn6.touched_candidates.is_empty()
}

/// Take what the tables of `family` noted of their selected paths. When
/// it is `wanted`, `tell` is given each prefix whose selected path
/// changed, once, with the path it has now: `None` when it has none
/// left.
pub fn selected_changes(
    shard: &mut BgpShard,
    family: BmpFamily,
    wanted: bool,
    mut tell: impl FnMut(RouteKey, Option<&BgpRib>),
) {
    fn of<P: TableKey>(
        rd: Option<RouteDistinguisher>,
        table: &mut LocalRibTable<P>,
        wanted: bool,
        tell: &mut impl FnMut(RouteKey, Option<&BgpRib>),
    ) {
        let mut changed = table.4.take();
        if !wanted {
            return;
        }
        changed.sort_unstable();
        changed.dedup();
        for prefix in changed {
            tell(RouteKey::new(rd, prefix), table.1.get(&prefix));
        }
    }
    match family {
        BmpFamily::Ipv4 => of(None, &mut shard.v4, wanted, &mut tell),
        BmpFamily::Ipv6 => of(None, &mut shard.v6, wanted, &mut tell),
        BmpFamily::LabelV4 => of(None, &mut shard.v4lu, wanted, &mut tell),
        BmpFamily::LabelV6 => of(None, &mut shard.v6lu, wanted, &mut tell),
        BmpFamily::VpnV4 => {
            drain_touched(
                &mut shard.bmp_vpn4.touched_selected,
                &mut shard.v4vpn,
                |rd, table| of(Some(rd), table, wanted, &mut tell),
            );
        }
        BmpFamily::VpnV6 => {
            drain_touched(
                &mut shard.bmp_vpn6.touched_selected,
                &mut shard.v6vpn,
                |rd, table| of(Some(rd), table, wanted, &mut tell),
            );
        }
        // Not the shard's ([`held`](super::held)).
        BmpFamily::Evpn
        | BmpFamily::MupV4
        | BmpFamily::MupV6
        | BmpFamily::FlowspecV4
        | BmpFamily::FlowspecV6
        | BmpFamily::LinkState => {}
    }
}

/// Take what the tables of `family` noted of their candidate paths.
/// When it is `wanted`, `tell` is given each path that came, went or
/// changed, once: the neighbor it is from (`BgpRib::ident`), the
/// identifier the neighbor gave it, and the path as it is now — `None`
/// when it is gone.
pub fn candidate_changes(
    shard: &mut BgpShard,
    family: BmpFamily,
    wanted: bool,
    mut tell: impl FnMut(RouteKey, usize, u32, Option<&BgpRib>),
) {
    fn of<P: TableKey>(
        rd: Option<RouteDistinguisher>,
        table: &mut LocalRibTable<P>,
        wanted: bool,
        tell: &mut impl FnMut(RouteKey, usize, u32, Option<&BgpRib>),
    ) {
        let mut changed: Vec<PathKey<P>> = table.5.take();
        if !wanted {
            return;
        }
        changed.sort_unstable();
        changed.dedup();
        for (prefix, ident, id) in changed {
            let row = table
                .0
                .get(&prefix)
                .and_then(|rows| rows.iter().find(|r| r.ident == ident && r.remote_id == id));
            tell(RouteKey::new(rd, prefix), ident, id, row);
        }
    }
    match family {
        BmpFamily::Ipv4 => of(None, &mut shard.v4, wanted, &mut tell),
        BmpFamily::Ipv6 => of(None, &mut shard.v6, wanted, &mut tell),
        BmpFamily::LabelV4 => of(None, &mut shard.v4lu, wanted, &mut tell),
        BmpFamily::LabelV6 => of(None, &mut shard.v6lu, wanted, &mut tell),
        BmpFamily::VpnV4 => {
            drain_touched(
                &mut shard.bmp_vpn4.touched_candidates,
                &mut shard.v4vpn,
                |rd, table| of(Some(rd), table, wanted, &mut tell),
            );
        }
        BmpFamily::VpnV6 => {
            drain_touched(
                &mut shard.bmp_vpn6.touched_candidates,
                &mut shard.v6vpn,
                |rd, table| of(Some(rd), table, wanted, &mut tell),
            );
        }
        BmpFamily::Evpn
        | BmpFamily::MupV4
        | BmpFamily::MupV6
        | BmpFamily::FlowspecV4
        | BmpFamily::FlowspecV6
        | BmpFamily::LinkState => {}
    }
}

/// Have the tables of `family` note the selected paths that change when
/// `selected`, and the candidate paths that do when `candidates`.
pub fn watch(shard: &mut BgpShard, family: BmpFamily, selected: bool, candidates: bool) {
    fn set<P>(table: &mut LocalRibTable<P>, selected: bool, candidates: bool) {
        table.4.set_enabled(selected);
        table.5.set_enabled(candidates);
    }
    match family {
        BmpFamily::Ipv4 => set(&mut shard.v4, selected, candidates),
        BmpFamily::Ipv6 => set(&mut shard.v6, selected, candidates),
        BmpFamily::LabelV4 => set(&mut shard.v4lu, selected, candidates),
        BmpFamily::LabelV6 => set(&mut shard.v6lu, selected, candidates),
        BmpFamily::VpnV4 => shard.bmp_vpn4.set(&mut shard.v4vpn, selected, candidates),
        BmpFamily::VpnV6 => shard.bmp_vpn6.set(&mut shard.v6vpn, selected, candidates),
        BmpFamily::Evpn
        | BmpFamily::MupV4
        | BmpFamily::MupV6
        | BmpFamily::FlowspecV4
        | BmpFamily::FlowspecV6
        | BmpFamily::LinkState => {}
    }
}

/// What is followed of the VPN tables of one address family. There is a
/// table per route distinguisher, made when the first route under it
/// comes: this says what such a table is to note, and which tables were
/// written since what they noted was last taken — so that a turn of the
/// BGP task's loop looks at those, not at every table there is.
///
/// It is kept by the shard, beside the tables, and every write of one
/// goes through [`Self::table`].
#[derive(Debug, Default)]
pub struct VpnWatch {
    /// The tables note the selected paths that change.
    selected: bool,
    /// The tables note the candidate paths that change.
    candidates: bool,
    /// The noting of candidate paths is suspended ([`Self::pause`]).
    paused: bool,
    /// The tables written since [`selected_changes`] last took what they
    /// noted. Empty unless `selected`.
    pub touched_selected: BTreeSet<RouteDistinguisher>,
    /// The same for [`candidate_changes`], and `candidates`: empty
    /// too while the noting is suspended, when a table that is written
    /// notes nothing.
    pub touched_candidates: BTreeSet<RouteDistinguisher>,
}

// A final withdrawal can still be pending in either BMP journal.
fn disposable<P: Prefix>(table: &LocalRibTable<P>) -> bool {
    table.0.is_empty() && table.1.is_empty() && table.4.is_empty() && table.5.is_empty()
}

/// Read one journal, keeping the table until both have been drained.
fn drain_touched<P: Prefix>(
    touched: &mut BTreeSet<RouteDistinguisher>,
    tables: &mut BTreeMap<RouteDistinguisher, LocalRibTable<P>>,
    mut read: impl FnMut(RouteDistinguisher, &mut LocalRibTable<P>),
) {
    for rd in std::mem::take(touched) {
        if let Some(table) = tables.get_mut(&rd) {
            read(rd, table);
            if disposable(table) {
                tables.remove(&rd);
            }
        }
    }
}

impl VpnWatch {
    /// The table of `rd` among `tables`, to write it: made when it is
    /// not there, and then noting what the others note.
    pub fn table<'a, P>(
        &mut self,
        tables: &'a mut BTreeMap<RouteDistinguisher, LocalRibTable<P>>,
        rd: RouteDistinguisher,
    ) -> &'a mut LocalRibTable<P> {
        self.touch(rd);
        tables.entry(rd).or_insert_with(|| {
            let mut table = LocalRibTable::default();
            table.4.set_enabled(self.selected);
            table.5.set_enabled(self.candidates);
            table.5.pause(self.paused);
            table
        })
    }

    fn touch(&mut self, rd: RouteDistinguisher) {
        if self.selected {
            self.touched_selected.insert(rd);
        }
        if self.candidates && !self.paused {
            self.touched_candidates.insert(rd);
        }
    }

    /// A withdrawal or a recheck can only change an existing table.
    pub fn existing<'a, P>(
        &mut self,
        tables: &'a mut BTreeMap<RouteDistinguisher, LocalRibTable<P>>,
        rd: &RouteDistinguisher,
    ) -> Option<&'a mut LocalRibTable<P>> {
        let table = tables.get_mut(rd)?;
        self.touch(*rd);
        Some(table)
    }

    pub fn select<P: Prefix + Copy>(
        &mut self,
        tables: &mut BTreeMap<RouteDistinguisher, LocalRibTable<P>>,
        rd: &RouteDistinguisher,
        prefix: P,
    ) -> Vec<BgpRib> {
        let Some(table) = self.existing(tables, rd) else {
            return Vec::new();
        };
        let selected = table.select_best_path(prefix);
        if disposable(table) {
            tables.remove(rd);
        }
        selected
    }

    /// What the tables note: the selected paths, the candidate paths.
    #[cfg(test)]
    pub fn watching(&self) -> (bool, bool) {
        (self.selected, self.candidates)
    }

    /// Have `tables` note what [`watch`] says. Nothing when that is what
    /// they note already: the tables are many, and this is asked at
    /// every commit.
    fn set<P: Prefix>(
        &mut self,
        tables: &mut BTreeMap<RouteDistinguisher, LocalRibTable<P>>,
        selected: bool,
        candidates: bool,
    ) {
        if (selected, candidates) == (self.selected, self.candidates) {
            return;
        }
        self.selected = selected;
        self.candidates = candidates;
        tables.retain(|_, table| {
            table.4.set_enabled(selected);
            table.5.set_enabled(candidates);
            table.5.pause(self.paused);
            !disposable(table)
        });
        if !selected {
            self.touched_selected.clear();
        }
        if !candidates {
            self.touched_candidates.clear();
        }
    }

    /// Suspend or resume the noting of candidate paths in `tables`
    /// ([`BgpShard::bmp_adj_in_pause`]). Nothing to do while they note
    /// none.
    pub fn pause<P>(
        &mut self,
        tables: &mut BTreeMap<RouteDistinguisher, LocalRibTable<P>>,
        paused: bool,
    ) {
        self.paused = paused;
        if self.candidates {
            for table in tables.values_mut() {
                table.5.pause(paused);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use bgp_packet::BgpAttr;

    use crate::bgp::route::BgpRibType;

    use super::super::loc_rib::rows_after;
    use super::*;

    fn rd(text: &str) -> RouteDistinguisher {
        text.parse().unwrap()
    }

    fn net(text: &str) -> Ipv4Net {
        text.parse().unwrap()
    }

    /// A path from the neighbor 1, with `weight` to tell it from another.
    fn path(weight: u32) -> BgpRib {
        BgpRib::new(
            1,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::EBGP,
            0,
            weight,
            &BgpAttr::default(),
            None,
            None,
            false,
        )
    }

    fn key(in_rd: &str, prefix: &str) -> RouteKey {
        RouteKey::new(Some(rd(in_rd)), net(prefix))
    }

    type Tables = BTreeMap<RouteDistinguisher, LocalRibTable<Ipv4Net>>;

    /// Three tables: two routes, none — a table stays when its last
    /// route went — and three.
    fn tables() -> Tables {
        let mut tables = Tables::new();
        for (in_rd, prefixes) in [
            ("65000:1", vec!["10.0.0.0/24", "10.0.1.0/24"]),
            ("65000:2", vec![]),
            ("65000:3", vec!["10.0.0.0/24", "10.0.2.0/24", "10.0.3.0/24"]),
        ] {
            let table = tables.entry(rd(in_rd)).or_default();
            for prefix in prefixes {
                table.update(net(prefix), path(0));
            }
        }
        tables
    }

    /// The selected rows of `tables` that follow `after`, `max` at most.
    fn chunk(tables: &Tables, after: Option<RouteKey>, max: usize) -> (Vec<RouteKey>, bool) {
        let (rows, done) = walk(TableSet::PerRd(tables), after, max, rows_after);
        (rows.into_iter().map(|(key, _)| key).collect(), done)
    }

    fn all() -> Vec<RouteKey> {
        vec![
            key("65000:1", "10.0.0.0/24"),
            key("65000:1", "10.0.1.0/24"),
            key("65000:3", "10.0.0.0/24"),
            key("65000:3", "10.0.2.0/24"),
            key("65000:3", "10.0.3.0/24"),
        ]
    }

    /// The routes of a VPN family are those of every distinguisher, one
    /// distinguisher after the other and in each by prefix, and a walk
    /// of them a chunk at a time — whatever the size of the chunk, and
    /// wherever in a table or between two it ends — gives each once.
    #[test]
    fn a_walk_goes_through_the_tables_of_every_distinguisher() {
        let tables = tables();
        assert_eq!(chunk(&tables, None, 10), (all(), true));
        // Exactly what there is: the walk knows it is at the end.
        assert_eq!(chunk(&tables, None, 5), (all(), true));

        for max in 1..=6 {
            let mut seen = Vec::new();
            let mut after = None;
            let mut chunks = 0;
            loop {
                let (rows, done) = chunk(&tables, after, max);
                assert!(rows.len() <= max);
                after = rows.last().copied().or(after);
                seen.extend(rows);
                chunks += 1;
                assert!(chunks <= 10, "the walk does not end");
                if done {
                    break;
                }
            }
            assert_eq!(seen, all(), "{max} at a time");
        }

        // A chunk that ends with the last route of a table: the walk is
        // not at its end while a later table has a route, and it is when
        // none has.
        let (rows, done) = chunk(&tables, None, 2);
        assert_eq!((rows.as_slice(), done), (&all()[..2], false));
        let (rows, done) = chunk(&tables, Some(all()[1]), 3);
        assert_eq!((rows.as_slice(), done), (&all()[2..], true));
        assert_eq!(chunk(&tables, Some(all()[4]), 3), (vec![], true));
        // Room for nothing: nothing, and not the end.
        assert_eq!(chunk(&tables, Some(all()[1]), 0), (vec![], false));
        assert_eq!(chunk(&Tables::new(), None, 3), (vec![], true));
    }

    /// The position is a key: the tables change between two chunks. A
    /// table that went, the one the walk was in included, is not there,
    /// and the walk goes on with the next from its first route — the
    /// prefix of the position is a place in the table it was in, and in
    /// no other. A table that comes ahead of the position is walked, one
    /// that comes behind it is not: its routes were told as they came.
    #[test]
    fn a_walk_goes_on_from_where_it_was_in_tables_that_changed() {
        let mut tables = tables();
        // The walk was at the last route of the second table, which went
        // with its table: the third is walked from its first route,
        // though that sorts before the prefix of the position.
        let after = key("65000:2", "10.0.2.0/24");
        tables.remove(&rd("65000:2"));
        assert_eq!(chunk(&tables, Some(after), 10), (all()[2..].to_vec(), true));

        // The route of the position went, its table stayed: what follows
        // it in the table is next.
        let after = key("65000:3", "10.0.1.0/24");
        assert_eq!(chunk(&tables, Some(after), 10), (all()[3..].to_vec(), true));

        // The table of the position went.
        let after = all()[0];
        tables.remove(&rd("65000:1"));
        assert_eq!(chunk(&tables, Some(after), 10), (all()[2..].to_vec(), true));

        // Tables that come: one behind the position, one ahead of it.
        tables
            .entry(rd("64999:9"))
            .or_default()
            .update(net("10.9.0.0/24"), path(0));
        tables
            .entry(rd("65000:4"))
            .or_default()
            .update(net("10.4.0.0/24"), path(0));
        let (rows, done) = chunk(&tables, Some(all()[3]), 10);
        assert_eq!(
            (rows, done),
            (vec![all()[4], key("65000:4", "10.4.0.0/24")], true)
        );
        // From the start, the new first table is first.
        assert_eq!(
            chunk(&tables, None, 1),
            (vec![key("64999:9", "10.9.0.0/24")], false)
        );
    }

    /// A family that is kept in one table is walked the same way: its
    /// routes have no distinguisher, and the position is the prefix.
    #[test]
    fn a_walk_of_one_table_goes_by_prefix() {
        let tables = tables();
        let table = &tables[&rd("65000:3")];
        let chunk = |after: Option<&str>, max| {
            let after = after.map(|prefix| RouteKey::from(net(prefix)));
            let (rows, done) = walk(TableSet::One(table), after, max, rows_after);
            let keys: Vec<RouteKey> = rows.into_iter().map(|(key, _)| key).collect();
            (keys, done)
        };
        let plain = |prefix: &str| RouteKey::from(net(prefix));
        assert_eq!(
            chunk(None, 2),
            (vec![plain("10.0.0.0/24"), plain("10.0.2.0/24")], false)
        );
        assert_eq!(
            chunk(Some("10.0.2.0/24"), 2),
            (vec![plain("10.0.3.0/24")], true)
        );
        assert_eq!(plain("10.0.0.0/24").rd, None);
        assert_eq!(TableSet::One(table).iter().count(), 1);
        assert_eq!(TableSet::PerRd(&tables).iter().count(), 3);
    }

    /// What the VPN tables note is what the family is watched for: the
    /// tables that are there when that is said, and each that is made
    /// afterwards. A table is marked as written only for what it notes,
    /// and saying the same again changes nothing — it is said at every
    /// commit.
    #[test]
    fn a_vpn_table_notes_what_the_family_is_watched_for() {
        let mut watch = VpnWatch::default();
        let mut tables = Tables::new();
        let (red, blue) = (rd("65000:1"), rd("65000:2"));

        // Nobody watches: a table notes nothing, and none is marked.
        watch
            .table(&mut tables, red)
            .update(net("10.0.0.0/24"), path(0));
        assert!(!tables[&red].4.is_enabled() && !tables[&red].5.is_recording());
        assert!(watch.touched_selected.is_empty() && watch.touched_candidates.is_empty());

        // The selected paths are watched: in the table that is there,
        // and in one that is made now.
        watch.set(&mut tables, true, false);
        assert!(tables[&red].4.is_enabled() && !tables[&red].5.is_recording());
        assert!(watch.touched_selected.is_empty(), "nothing was written");
        watch
            .table(&mut tables, blue)
            .update(net("10.0.0.0/24"), path(0));
        assert!(tables[&blue].4.is_enabled() && !tables[&blue].5.is_recording());
        assert_eq!(watch.touched_selected, BTreeSet::from([blue]));
        assert!(watch.touched_candidates.is_empty());
        let noted = tables.get_mut(&blue).unwrap().4.take();
        assert_eq!(noted, [net("10.0.0.0/24")]);

        // The same again: what a table noted is still there.
        watch
            .table(&mut tables, red)
            .update(net("10.0.1.0/24"), path(0));
        watch.set(&mut tables, true, false);
        assert_eq!(watch.touched_selected, BTreeSet::from([red, blue]));
        assert!(!tables[&red].4.is_empty());

        // The candidate paths too.
        watch.set(&mut tables, true, true);
        assert!(tables[&red].5.is_recording() && tables[&blue].5.is_recording());
        assert!(!tables[&red].4.is_empty(), "the other journal is as it was");
        watch
            .table(&mut tables, red)
            .update(net("10.0.2.0/24"), path(0));
        assert_eq!(watch.touched_candidates, BTreeSet::from([red]));

        // Nobody watches any more: the tables stop, and none is marked.
        watch.set(&mut tables, false, false);
        for table in tables.values() {
            assert!(!table.4.is_enabled() && !table.5.is_recording());
            assert!(table.4.is_empty() && table.5.is_empty());
        }
        assert!(watch.touched_selected.is_empty() && watch.touched_candidates.is_empty());
        watch
            .table(&mut tables, red)
            .update(net("10.0.3.0/24"), path(0));
        assert!(watch.touched_selected.is_empty() && watch.touched_candidates.is_empty());
    }

    /// While a session that ended is swept the candidate paths are not
    /// noted — its end is told in one word — in any table: those that
    /// are there, one that is made meanwhile, and those that begin to
    /// note meanwhile. The selected paths are noted all along.
    #[test]
    fn the_vpn_tables_note_no_candidate_while_that_is_suspended() {
        let mut watch = VpnWatch::default();
        let mut tables = Tables::new();
        let (red, blue, green) = (rd("65000:1"), rd("65000:2"), rd("65000:3"));
        watch.set(&mut tables, true, true);
        watch
            .table(&mut tables, red)
            .update(net("10.0.0.0/24"), path(0));
        assert!(tables[&red].5.is_recording());
        tables.get_mut(&red).unwrap().5.take();
        tables.get_mut(&red).unwrap().4.take();
        watch.touched_candidates.clear();
        watch.touched_selected.clear();

        watch.pause(&mut tables, true);
        assert!(!tables[&red].5.is_recording());
        watch
            .table(&mut tables, red)
            .remove(net("10.0.0.0/24"), 0, 1);
        watch
            .table(&mut tables, red)
            .select_best_path(net("10.0.0.0/24"));
        watch
            .table(&mut tables, blue)
            .update(net("10.0.0.0/24"), path(0));
        assert!(!tables[&blue].5.is_recording(), "made while suspended");
        assert!(tables[&red].5.is_empty() && tables[&blue].5.is_empty());
        assert!(watch.touched_candidates.is_empty());
        // The Loc-RIB is told route by route.
        assert_eq!(watch.touched_selected, BTreeSet::from([red, blue]));
        assert!(!tables[&red].4.is_empty() && !tables[&blue].4.is_empty());

        watch.pause(&mut tables, false);
        assert!(tables[&red].5.is_recording() && tables[&blue].5.is_recording());
        watch
            .table(&mut tables, blue)
            .update(net("10.0.1.0/24"), path(0));
        assert_eq!(watch.touched_candidates, BTreeSet::from([blue]));
        assert!(!tables[&blue].5.is_empty());

        // The candidates begin to be watched while that is suspended.
        watch.set(&mut tables, false, false);
        watch.pause(&mut tables, true);
        watch.set(&mut tables, false, true);
        assert!(!tables.contains_key(&red));
        assert!(!tables[&blue].5.is_recording());
        watch
            .table(&mut tables, green)
            .update(net("10.0.0.0/24"), path(0));
        assert!(tables[&green].5.is_empty() && watch.touched_candidates.is_empty());
        watch.pause(&mut tables, false);
        for table in tables.values() {
            assert!(table.5.is_recording());
        }
    }

    /// What the tables of a VPN family noted is taken from those that
    /// were written, each route under its distinguisher and once, with
    /// what it has now — or dropped unseen, when nobody is to be told.
    #[test]
    fn what_the_vpn_tables_noted_is_taken_table_by_table() {
        let mut shard = BgpShard::default();
        watch(&mut shard, BmpFamily::VpnV4, true, true);
        let (red, blue) = (rd("65000:1"), rd("65000:2"));
        assert!(no_selected_changed(&shard) && no_candidate_changed(&shard));

        shard.update(Some(blue), net("10.0.0.0/24"), path(0));
        shard.update(Some(red), net("10.0.1.0/24"), path(0));
        // Twice, the second time another path: told once, as it is now.
        shard.update(Some(red), net("10.0.0.0/24"), path(0));
        shard.update(Some(red), net("10.0.0.0/24"), path(7));
        // Comes and goes in one turn: told as gone.
        shard.update(Some(blue), net("10.0.9.0/24"), path(0));
        shard.remove(Some(blue), net("10.0.9.0/24"), 0, 1);
        shard.select_best_path_vpn(&blue, net("10.0.9.0/24"));
        assert!(!no_selected_changed(&shard) && !no_candidate_changed(&shard));
        assert_eq!(selected(&shard, BmpFamily::VpnV4), 3);
        assert_eq!(selected(&shard, BmpFamily::VpnV6), 0);

        // Another family's tables have noted nothing.
        selected_changes(&mut shard, BmpFamily::VpnV6, true, |key, _| {
            panic!("{key:?} is no VPN-IPv6 route");
        });
        let mut told = Vec::new();
        selected_changes(&mut shard, BmpFamily::VpnV4, true, |key, row| {
            told.push((key, row.map(|row| row.weight)));
        });
        assert_eq!(
            told,
            [
                (key("65000:1", "10.0.0.0/24"), Some(7)),
                (key("65000:1", "10.0.1.0/24"), Some(0)),
                (key("65000:2", "10.0.0.0/24"), Some(0)),
                (key("65000:2", "10.0.9.0/24"), None),
            ]
        );
        assert!(no_selected_changed(&shard));
        assert!(shard.v4vpn.values().all(|table| table.4.is_empty()));

        let mut told = Vec::new();
        candidate_changes(&mut shard, BmpFamily::VpnV4, true, |key, ident, id, row| {
            told.push((key, ident, id, row.map(|row| row.weight)));
        });
        assert_eq!(
            told,
            [
                (key("65000:1", "10.0.0.0/24"), 1, 0, Some(7)),
                (key("65000:1", "10.0.1.0/24"), 1, 0, Some(0)),
                (key("65000:2", "10.0.0.0/24"), 1, 0, Some(0)),
                (key("65000:2", "10.0.9.0/24"), 1, 0, None),
            ]
        );
        assert!(no_candidate_changed(&shard));
        assert!(shard.v4vpn.values().all(|table| table.5.is_empty()));

        // Nobody is to be told: what was noted is gone all the same.
        shard.update(Some(red), net("10.0.2.0/24"), path(0));
        selected_changes(&mut shard, BmpFamily::VpnV4, false, |key, _| {
            panic!("{key:?} is told to nobody");
        });
        candidate_changes(&mut shard, BmpFamily::VpnV4, false, |key, _, _, _| {
            panic!("{key:?} is told to nobody");
        });
        assert!(no_selected_changed(&shard) && no_candidate_changed(&shard));
        assert!(shard.v4vpn[&red].4.is_empty() && shard.v4vpn[&red].5.is_empty());
    }

    /// Each way the shard has into a VPN table says by itself that the
    /// table was written: a path taken out and a selection run again
    /// are not always behind a path put in.
    #[test]
    fn every_way_into_a_vpn_table_says_it_was_written() {
        let mut shard = BgpShard::default();
        watch(&mut shard, BmpFamily::VpnV4, true, true);
        watch(&mut shard, BmpFamily::VpnV6, true, true);
        let (red, blue, green) = (rd("65000:1"), rd("65000:2"), rd("65000:3"));
        let prefix = net("10.0.0.0/24");
        let prefix6: Ipv6Net = "2001:db8::/48".parse().unwrap();
        // What was noted is taken, and told to nobody.
        let forget = |shard: &mut BgpShard| {
            for family in [BmpFamily::VpnV4, BmpFamily::VpnV6] {
                selected_changes(shard, family, false, |_, _| {});
                candidate_changes(shard, family, false, |_, _, _, _| {});
            }
            assert!(no_selected_changed(shard) && no_candidate_changed(shard));
        };

        shard.update(Some(red), prefix, path(0));
        shard.update_v6vpn(red, prefix6, path(0));
        forget(&mut shard);

        // A path is taken out, and nothing else is done.
        shard.remove(Some(red), prefix, 0, 1);
        assert_eq!(shard.bmp_vpn4.touched_candidates, BTreeSet::from([red]));
        assert!(shard.bmp_vpn6.touched_candidates.is_empty());
        shard.remove_v6vpn(red, prefix6, 0, 1);
        assert_eq!(shard.bmp_vpn6.touched_candidates, BTreeSet::from([red]));
        forget(&mut shard);

        // The selection is run again, and nothing else is done.
        shard.select_best_path_vpn(&red, prefix);
        assert_eq!(shard.bmp_vpn4.touched_selected, BTreeSet::from([red]));
        assert!(shard.bmp_vpn6.touched_selected.is_empty());
        shard.select_best_path_vpn_v6(&red, prefix6);
        assert_eq!(shard.bmp_vpn6.touched_selected, BTreeSet::from([red]));
        forget(&mut shard);

        assert!(shard.v4vpn.is_empty() && shard.v6vpn.is_empty());

        // Neither operation should create or journal a missing table.
        shard.remove(Some(blue), prefix, 0, 1);
        shard.select_best_path_vpn(&green, prefix);
        shard.remove_v6vpn(blue, prefix6, 0, 1);
        shard.select_best_path_vpn_v6(&green, prefix6);
        assert!(shard.v4vpn.is_empty() && shard.v6vpn.is_empty());
        assert!(no_selected_changed(&shard) && no_candidate_changed(&shard));
    }
}
