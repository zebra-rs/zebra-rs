use std::borrow::Borrow;
use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use bgp_packet::*;
use ipnet::{Ipv4Net, Ipv6Net};

use super::BgpRib;

// Direction marker types for compile-time type safety
#[derive(Debug, Clone, Copy)]
pub struct In;

#[derive(Debug, Clone, Copy)]
pub struct Out;

// Trait to specify which ID field to use based on direction
pub trait RibDirection {
    fn get_id(rib: &BgpRib) -> u32;

    /// Whether a `remove(prefix, 0)` that finds no exact-id match falls
    /// back to clearing every candidate for the prefix.
    ///
    /// `Out` needs it: a non-AddPath advertisement stores its
    /// Adj-RIB-Out row under the Loc-RIB `local_id` (always ≥ 1) but is
    /// withdrawn with the on-wire id 0, so the fallback is the only way
    /// to reach it.
    ///
    /// `In` must NOT have it (review finding #11): the wire path-id is
    /// parsed unvalidated, and a non-AddPath peer's row already carries
    /// `remote_id == 0` (matched exactly), so the fallback is dead
    /// weight in the honest case and a wildcard wipe in the hostile
    /// one — an AddPath peer that announced ids 1 and 2 then sends a
    /// withdraw with the never-announced id 0 would clear BOTH
    /// candidates, desyncing the Adj-RIB-In from the Loc-RIB (which
    /// matches `remote_id == id` exactly). Exact-match here keeps the
    /// two in lockstep.
    const ZERO_ID_WILDCARD: bool;
}

impl RibDirection for In {
    fn get_id(rib: &BgpRib) -> u32 {
        rib.remote_id
    }
    const ZERO_ID_WILDCARD: bool = false;
}

impl RibDirection for Out {
    fn get_id(rib: &BgpRib) -> u32 {
        rib.local_id
    }
    const ZERO_ID_WILDCARD: bool = true;
}

/// What changed in an Adj-RIB-Out since it was last read: the paths
/// that were put in, replaced by one that says something else, or taken
/// out, each by its key and the identifier its row has. Kept only
/// while somebody reads it (BMP, RFC 8671): see
/// [`AdjRibTable::watch`].
#[derive(Debug)]
pub struct SentJournal<P> {
    changed: BTreeSet<(P, u32)>,
    /// Raised with every note: the reader looks at the tables of the
    /// neighbors only when one of them has something.
    noted: Arc<AtomicBool>,
}

impl<P: Ord> SentJournal<P> {
    fn note(&mut self, prefix: P, id: u32) {
        self.changed.insert((prefix, id));
        self.noted.store(true, Ordering::Relaxed);
    }
}

/// Whether a neighbor that was sent `old` is told nothing new by `new`:
/// the same attributes — the ones policy left, with the next hop — and
/// the same of what the row keeps beside them for the NLRI: the label
/// of a labeled or VPN route, and the fields of an EVPN or MUP route
/// that are no part of its key. Which candidate of the Loc-RIB the path
/// is does not show on the wire.
pub(super) fn same_sent(old: &BgpRib, new: &BgpRib) -> bool {
    old.nexthop == new.nexthop
        && old.label == new.label
        && old.local_label == new.local_label
        && old.esi == new.esi
        && old.evpn_label2 == new.evpn_label2
        && old.evpn_gw_ip == new.evpn_gw_ip
        && old.smet_flags == new.smet_flags
        && old.igmp_max_resp_time == new.igmp_max_resp_time
        && old.mup_st1 == new.mup_st1
        && (Arc::ptr_eq(&old.attr, &new.attr) || old.attr == new.attr)
}

/// An Adj-RIB table of one family, generic over what its routes are
/// keyed by: a prefix (`Ipv4Net`, the default, or `Ipv6Net`), or the
/// key of an EVPN route, a MUP route, a flow specification or a
/// Link-State object. The direction marker `D` selects which path-id
/// field disambiguates AddPath candidates; it is independent of `P`.
///
/// The third field is the journal of an Adj-RIB-Out that is followed
/// ([`Self::watch`]); `None` for a table nobody follows, and for every
/// Adj-RIB-In.
#[derive(Debug)]
pub struct AdjRibTable<D: RibDirection, P = Ipv4Net>(
    pub BTreeMap<P, Vec<BgpRib>>,
    PhantomData<D>,
    Option<SentJournal<P>>,
);

/// Per-RD Adj-RIB table for EVPN routes, keyed on `EvpnPrefix`.
pub type AdjRibEvpnTable<D> = AdjRibTable<D, EvpnPrefix>;

/// Per-RD Adj-RIB table for MUP (SAFI 85) routes, keyed on the RD-free
/// `MupPrefix`.
pub type AdjRibMupTable<D> = AdjRibTable<D, MupPrefix>;

/// Adj-RIB table for Flow Specification routes (RFC 8955/8956), keyed on
/// the whole `FlowspecNlri` (exact match — Flowspec is not a prefix
/// trie).
pub type AdjRibFlowspecTable<D> = AdjRibTable<D, FlowspecNlri>;

/// Adj-RIB table for BGP Link-State routes (RFC 9552, AFI 16388 / SAFI
/// 71), keyed on `BgpLsNlri` (exact match — every Node/Link/Prefix
/// object is a distinct key). BGP-LS has no AddPath, so the path-id is
/// always 0 and there is one candidate per NLRI per peer.
pub type AdjRibBgpLsTable<D> = AdjRibTable<D, BgpLsNlri>;

impl<D: RibDirection, P: Ord + Clone> AdjRibTable<D, P> {
    pub fn new() -> Self {
        Self(BTreeMap::new(), PhantomData, None)
    }

    // Add a route using the direction-specific ID field
    pub fn add(&mut self, prefix: P, route: BgpRib) -> Option<BgpRib> {
        // A table that is followed names the route in its journal; the
        // entry below takes the key.
        let noted = self.2.is_some().then(|| prefix.clone());
        let candidates = self.0.entry(prefix).or_default();

        let route_id = D::get_id(&route);
        // Find existing route with same ID (for AddPath support)
        let (old_route, changed) =
            if let Some(pos) = candidates.iter().position(|r| D::get_id(r) == route_id) {
                // Replace existing route with same ID and return the old one
                let old_route = std::mem::replace(&mut candidates[pos], route);
                let changed = noted.is_some() && !same_sent(&old_route, &candidates[pos]);
                (Some(old_route), changed)
            } else {
                // No existing route with this ID, insert new route
                candidates.push(route);
                (None, true)
            };
        if changed
            && let Some(journal) = &mut self.2
            && let Some(prefix) = noted
        {
            journal.note(prefix, route_id);
        }
        old_route
    }

    // Remove a route using the direction-specific ID field. The key is
    // taken by value or by reference, whichever the caller has.
    pub fn remove(&mut self, prefix: impl Borrow<P>, id: u32) -> Option<BgpRib> {
        let prefix = prefix.borrow();
        let candidates = self.0.get_mut(prefix)?;

        // Find and remove route with matching ID
        if let Some(pos) = candidates.iter().position(|r| D::get_id(r) == id) {
            let removed_route = candidates.remove(pos);

            // Clean up empty vector
            if candidates.is_empty() {
                self.0.remove(prefix);
            }
            if let Some(journal) = &mut self.2 {
                journal.note(prefix.clone(), id);
            }

            Some(removed_route)
        } else if id == 0 && D::ZERO_ID_WILDCARD {
            let gone = self.0.remove(prefix);
            if let Some(journal) = &mut self.2 {
                for row in gone.iter().flatten() {
                    journal.note(prefix.clone(), D::get_id(row));
                }
            }
            None
        } else {
            None
        }
    }
}

impl<P: Ord + Clone> AdjRibTable<Out, P> {
    /// Record an outbound best path, returning the prior best (for the
    /// caller's re-send dedup). In non-AddPath mode a prefix carries exactly
    /// one advertised path, so replace the whole entry: `add` keys Out rows by
    /// the Loc-RIB local-id, so a best-path change to a route with a different
    /// local-id would otherwise append a second row and leave the superseded
    /// path as a phantom Adj-RIB-Out entry. Under Add-Path every path-id is a
    /// distinct row that coexists, so defer to `add`.
    pub fn record_out(&mut self, prefix: P, route: BgpRib, add_path: bool) -> Option<BgpRib> {
        if add_path {
            self.add(prefix, route)
        } else {
            let Some(journal) = &mut self.2 else {
                let was = self.0.insert(prefix, vec![route]).unwrap_or_default();
                return was.into_iter().next();
            };
            // The one path the neighbor holds for the prefix: noted
            // when it says something else than the one before, under
            // the identifier of each row that is involved.
            let was = self.0.get(&prefix).map(Vec::as_slice).unwrap_or_default();
            if !(was.len() == 1 && same_sent(&was[0], &route)) {
                journal.note(prefix.clone(), route.local_id);
                for row in was {
                    journal.note(prefix.clone(), row.local_id);
                }
            }
            let was = self.0.insert(prefix, vec![route]).unwrap_or_default();
            was.into_iter().next()
        }
    }

    /// Note what changes in the table from here on, for a reader that
    /// follows it: `noted` is raised with each change. `None` ends that,
    /// and drops what was noted and not read. A table that is followed
    /// already keeps what it has noted.
    pub fn watch(&mut self, noted: Option<&Arc<AtomicBool>>) {
        match (noted, &mut self.2) {
            (None, journal) => *journal = None,
            (Some(noted), Some(journal)) => journal.noted = noted.clone(),
            (Some(noted), journal @ None) => {
                *journal = Some(SentJournal {
                    changed: BTreeSet::new(),
                    noted: noted.clone(),
                })
            }
        }
    }

    /// Whether the table is followed ([`Self::watch`]).
    #[cfg(test)]
    pub fn is_watched(&self) -> bool {
        self.2.is_some()
    }

    /// Note every path the table holds, if it is followed: its reader is
    /// to be told all of it again — a neighbor it has just been told of,
    /// or one whose routes are all sent again with another next hop.
    pub fn note_all(&mut self) {
        let Some(journal) = &mut self.2 else {
            return;
        };
        for (prefix, rows) in &self.0 {
            for row in rows {
                journal.note(prefix.clone(), row.local_id);
            }
        }
    }

    /// Empty the table, and its journal with it: the session ended, and
    /// its end says of every route that it is gone.
    pub fn clear(&mut self) {
        self.0.clear();
        if let Some(journal) = &mut self.2 {
            journal.changed.clear();
        }
    }

    /// What was noted since the last call: each path once, by key and
    /// by the identifier of its row, in the order of the keys.
    pub fn take_noted(&mut self) -> BTreeSet<(P, u32)> {
        match &mut self.2 {
            Some(journal) => std::mem::take(&mut journal.changed),
            None => BTreeSet::new(),
        }
    }
}

/// The Adj-RIB-Out tables of a family that has one for each route
/// distinguisher — VPN, EVPN, MUP — read as the map they are kept in.
///
/// A table is made the first time a route is recorded under its
/// distinguisher, long after the family was first followed
/// ([`Self::watch`]), so the map hands the tables out for writing
/// itself: a new one is followed from its first row, and which tables
/// were written is kept ([`Self::take_noted`] looks at those alone —
/// there may be thousands).
#[derive(Debug)]
pub struct SentByRd<P> {
    tables: BTreeMap<RouteDistinguisher, AdjRibTable<Out, P>>,
    /// The flag the tables raise, while the family is followed.
    noted: Option<Arc<AtomicBool>>,
    /// The tables handed out for writing since they were last read.
    written: BTreeSet<RouteDistinguisher>,
}

impl<P> Default for SentByRd<P> {
    fn default() -> Self {
        SentByRd {
            tables: BTreeMap::new(),
            noted: None,
            written: BTreeSet::new(),
        }
    }
}

impl<P> std::ops::Deref for SentByRd<P> {
    type Target = BTreeMap<RouteDistinguisher, AdjRibTable<Out, P>>;

    fn deref(&self) -> &Self::Target {
        &self.tables
    }
}

impl<P: Ord + Clone> SentByRd<P> {
    /// The table of `rd`, to write to; made if there is none.
    pub fn table(&mut self, rd: RouteDistinguisher) -> &mut AdjRibTable<Out, P> {
        let noted = self.noted.as_ref();
        if noted.is_some() {
            self.written.insert(rd);
        }
        self.tables.entry(rd).or_insert_with(|| {
            let mut table = AdjRibTable::new();
            table.watch(noted);
            table
        })
    }

    /// The table of `rd`, to write to, if there is one.
    pub fn get_mut(&mut self, rd: &RouteDistinguisher) -> Option<&mut AdjRibTable<Out, P>> {
        let table = self.tables.get_mut(rd)?;
        if self.noted.is_some() {
            self.written.insert(*rd);
        }
        Some(table)
    }

    /// [`AdjRibTable::watch`] for every table there is, and for every
    /// one that is made from here on.
    pub fn watch(&mut self, noted: Option<&Arc<AtomicBool>>) {
        self.noted = noted.cloned();
        if noted.is_none() {
            self.written.clear();
        }
        for table in self.tables.values_mut() {
            table.watch(noted);
        }
    }

    /// Whether the tables are followed ([`Self::watch`]).
    #[cfg(test)]
    pub fn is_watched(&self) -> bool {
        self.noted.is_some()
    }

    /// [`AdjRibTable::note_all`] for every table.
    pub fn note_all(&mut self) {
        if self.noted.is_none() {
            return;
        }
        for (rd, table) in &mut self.tables {
            table.note_all();
            self.written.insert(*rd);
        }
    }

    /// Drop every table: the session ended, and its end says of every
    /// route that it is gone. The family stays followed.
    pub fn clear(&mut self) {
        self.tables.clear();
        self.written.clear();
    }

    /// What the tables noted since the last call
    /// ([`AdjRibTable::take_noted`]), under the distinguisher of each.
    pub fn take_noted(&mut self) -> Vec<(RouteDistinguisher, BTreeSet<(P, u32)>)> {
        std::mem::take(&mut self.written)
            .into_iter()
            .filter_map(|rd| {
                let noted = self.tables.get_mut(&rd)?.take_noted();
                (!noted.is_empty()).then_some((rd, noted))
            })
            .collect()
    }
}

// BGP Adj-RIB - stores routes with direction-specific ID handling
#[derive(Debug)]
pub struct AdjRib<D: RibDirection> {
    // IPv4 unicast
    pub v4: AdjRibTable<D>,
    // IPv6 unicast
    pub v6: AdjRibTable<D, Ipv6Net>,
    // IPv4 Labeled-Unicast (SAFI 4)
    pub v4lu: AdjRibTable<D>,
    // IPv6 Labeled-Unicast (SAFI 4)
    pub v6lu: AdjRibTable<D, Ipv6Net>,
    // IPv4 VPN, per Route Distinguisher
    pub v4vpn: SentByRd<Ipv4Net>,
    // IPv6 VPN, per Route Distinguisher
    pub v6vpn: SentByRd<Ipv6Net>,
    // EVPN, per Route Distinguisher
    pub evpn: SentByRd<EvpnPrefix>,
    // MUP (SAFI 85), per Route Distinguisher
    pub mup: SentByRd<MupPrefix>,
    // IPv4 Flow Specification (AFI 1, SAFI 133)
    pub flowspec_v4: AdjRibFlowspecTable<D>,
    // IPv6 Flow Specification (AFI 2, SAFI 133)
    pub flowspec_v6: AdjRibFlowspecTable<D>,
    // BGP Link-State (AFI 16388, SAFI 71)
    pub bgp_ls: AdjRibBgpLsTable<D>,
}

impl<D: RibDirection> AdjRib<D> {
    pub fn new() -> Self {
        Self {
            v4: AdjRibTable::new(),
            v6: AdjRibTable::new(),
            v4lu: AdjRibTable::new(),
            v6lu: AdjRibTable::new(),
            v4vpn: SentByRd::default(),
            v6vpn: SentByRd::default(),
            evpn: SentByRd::default(),
            mup: SentByRd::default(),
            flowspec_v4: AdjRibFlowspecTable::new(),
            flowspec_v6: AdjRibFlowspecTable::new(),
            bgp_ls: AdjRibBgpLsTable::new(),
        }
    }
}

// Default implementation for AdjRibTable<D, P> - needed for or_default()
impl<D: RibDirection, P: Ord + Clone> Default for AdjRibTable<D, P> {
    fn default() -> Self {
        Self::new()
    }
}

/// Per-peer Adj-RIB-In slice for the shard-scope families (RIB
/// sharding plan B.1 / D3): v4/v6 unicast, v4/v6 labeled-unicast,
/// VPNv4/v6. Lives in [`super::shard::BgpShard::adj_in`] keyed by
/// peer `ident` — `Peer` stays main-owned, so its received routes
/// for the sharded tables are stored beside the Loc-RIB tables a
/// future shard task will own. The main-only families stay on the
/// peer in [`MainAdjIn`].
#[derive(Debug, Default)]
pub struct ShardAdjIn {
    // IPv4 unicast
    pub v4: AdjRibTable<In>,
    // IPv6 unicast
    pub v6: AdjRibTable<In, Ipv6Net>,
    // IPv4 Labeled-Unicast (SAFI 4)
    pub v4lu: AdjRibTable<In>,
    // IPv6 Labeled-Unicast (SAFI 4)
    pub v6lu: AdjRibTable<In, Ipv6Net>,
    // IPv4 VPN
    pub v4vpn: BTreeMap<RouteDistinguisher, AdjRibTable<In>>,
    // IPv6 VPN
    pub v6vpn: BTreeMap<RouteDistinguisher, AdjRibTable<In, Ipv6Net>>,
}

/// Withdraw without creating a table for an unknown RD. Drop the table
/// only when the last path of its last prefix is gone.
fn withdraw_in<P: Ord + Clone>(
    tables: &mut BTreeMap<RouteDistinguisher, AdjRibTable<In, P>>,
    rd: RouteDistinguisher,
    prefix: impl Borrow<P>,
    id: u32,
) -> Option<BgpRib> {
    let table = tables.get_mut(&rd)?;
    let removed = table.remove(prefix, id);
    if table.0.is_empty() {
        tables.remove(&rd);
    }
    removed
}

impl ShardAdjIn {
    // Add a route to Adj-RIB-In
    pub fn add(
        &mut self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        route: BgpRib,
    ) -> Option<BgpRib> {
        match rd {
            Some(rd) => self.v4vpn.entry(rd).or_default().add(prefix, route),
            None => self.v4.add(prefix, route),
        }
    }

    pub fn remove(
        &mut self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        id: u32,
    ) -> Option<BgpRib> {
        match rd {
            Some(rd) => withdraw_in(&mut self.v4vpn, rd, prefix, id),
            None => self.v4.remove(prefix, id),
        }
    }

    // IPv6 unicast add/remove (no VPN table yet — VPNv6 lands with 2c)

    pub fn add_v6(&mut self, prefix: Ipv6Net, route: BgpRib) -> Option<BgpRib> {
        self.v6.add(prefix, route)
    }

    pub fn remove_v6(&mut self, prefix: Ipv6Net, id: u32) -> Option<BgpRib> {
        self.v6.remove(prefix, id)
    }

    // IPv4 / IPv6 Labeled-Unicast (SAFI 4) add/remove.

    pub fn add_v4lu(&mut self, prefix: Ipv4Net, route: BgpRib) -> Option<BgpRib> {
        self.v4lu.add(prefix, route)
    }

    pub fn remove_v4lu(&mut self, prefix: Ipv4Net, id: u32) -> Option<BgpRib> {
        self.v4lu.remove(prefix, id)
    }

    pub fn add_v6lu(&mut self, prefix: Ipv6Net, route: BgpRib) -> Option<BgpRib> {
        self.v6lu.add(prefix, route)
    }

    pub fn remove_v6lu(&mut self, prefix: Ipv6Net, id: u32) -> Option<BgpRib> {
        self.v6lu.remove(prefix, id)
    }

    pub fn add_v6vpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: Ipv6Net,
        route: BgpRib,
    ) -> Option<BgpRib> {
        self.v6vpn.entry(rd).or_default().add(prefix, route)
    }

    pub fn remove_v6vpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: Ipv6Net,
        id: u32,
    ) -> Option<BgpRib> {
        withdraw_in(&mut self.v6vpn, rd, prefix, id)
    }

    /// Received-prefix count for a sharded AFI/SAFI; 0 for families
    /// owned by [`MainAdjIn`] (the two counts are disjoint, so show
    /// paths may sum them for any AFI/SAFI).
    pub fn count(&self, afi: Afi, safi: Safi) -> usize {
        match (afi, safi) {
            (Afi::Ip, Safi::Unicast) => self.v4.0.len(),
            (Afi::Ip6, Safi::Unicast) => self.v6.0.len(),
            (Afi::Ip, Safi::MplsLabel) => self.v4lu.0.len(),
            (Afi::Ip6, Safi::MplsLabel) => self.v6lu.0.len(),
            (Afi::Ip, Safi::MplsVpn) => self.v4vpn.values().map(|table| table.0.len()).sum(),
            (Afi::Ip6, Safi::MplsVpn) => self.v6vpn.values().map(|table| table.0.len()).sum(),
            (_, _) => 0,
        }
    }
}

/// Per-peer Adj-RIB-In for the main-owned families (RIB sharding
/// plan D3): EVPN, flowspec, BGP-LS. Stays on [`super::peer::Peer`];
/// the sharded families live in [`ShardAdjIn`] under
/// `BgpShard::adj_in`.
#[derive(Debug, Default)]
pub struct MainAdjIn {
    // EVPN, per Route Distinguisher
    pub evpn: BTreeMap<RouteDistinguisher, AdjRibEvpnTable<In>>,
    // MUP (SAFI 85), per Route Distinguisher
    pub mup: BTreeMap<RouteDistinguisher, AdjRibMupTable<In>>,
    // IPv4 Flow Specification (AFI 1, SAFI 133)
    pub flowspec_v4: AdjRibFlowspecTable<In>,
    // IPv6 Flow Specification (AFI 2, SAFI 133)
    pub flowspec_v6: AdjRibFlowspecTable<In>,
    // BGP Link-State (AFI 16388, SAFI 71)
    pub bgp_ls: AdjRibBgpLsTable<In>,
}

impl MainAdjIn {
    pub fn new() -> Self {
        Self::default()
    }

    // EVPN add/remove ---------------------------------------------------------

    pub fn add_evpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: EvpnPrefix,
        route: BgpRib,
    ) -> Option<BgpRib> {
        self.evpn.entry(rd).or_default().add(prefix, route)
    }

    pub fn remove_evpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: &EvpnPrefix,
        id: u32,
    ) -> Option<BgpRib> {
        withdraw_in(&mut self.evpn, rd, prefix, id)
    }

    // MUP add/remove ---------------------------------------------------------

    pub fn add_mup(
        &mut self,
        rd: RouteDistinguisher,
        prefix: MupPrefix,
        route: BgpRib,
    ) -> Option<BgpRib> {
        self.mup.entry(rd).or_default().add(prefix, route)
    }

    pub fn remove_mup(
        &mut self,
        rd: RouteDistinguisher,
        prefix: &MupPrefix,
        id: u32,
    ) -> Option<BgpRib> {
        withdraw_in(&mut self.mup, rd, prefix, id)
    }

    // Flow Specification add/remove ------------------------------------------

    pub fn add_flowspec(&mut self, afi: Afi, nlri: FlowspecNlri, route: BgpRib) -> Option<BgpRib> {
        match afi {
            Afi::Ip6 => self.flowspec_v6.add(nlri, route),
            _ => self.flowspec_v4.add(nlri, route),
        }
    }

    pub fn remove_flowspec(&mut self, afi: Afi, nlri: &FlowspecNlri, id: u32) -> Option<BgpRib> {
        match afi {
            Afi::Ip6 => self.flowspec_v6.remove(nlri, id),
            _ => self.flowspec_v4.remove(nlri, id),
        }
    }

    // BGP Link-State add/remove ----------------------------------------------

    pub fn add_bgpls(&mut self, nlri: BgpLsNlri, route: BgpRib) -> Option<BgpRib> {
        self.bgp_ls.add(nlri, route)
    }

    pub fn remove_bgpls(&mut self, nlri: &BgpLsNlri, id: u32) -> Option<BgpRib> {
        self.bgp_ls.remove(nlri, id)
    }

    /// Received-prefix count for a main-owned AFI/SAFI; 0 for the
    /// sharded families (see [`ShardAdjIn::count`]).
    pub fn count(&self, afi: Afi, safi: Safi) -> usize {
        match (afi, safi) {
            (Afi::L2vpn, Safi::Evpn) => self.evpn.values().map(|table| table.0.len()).sum(),
            // Per-RD MUP tables; counted under IPv4-MUP to avoid double-count
            // in a combined v4+v6 summary.
            (Afi::Ip, Safi::Mup) => self.mup.values().map(|table| table.0.len()).sum(),
            (Afi::Ip, Safi::Flowspec) => self.flowspec_v4.0.len(),
            (Afi::Ip6, Safi::Flowspec) => self.flowspec_v6.0.len(),
            (Afi::LinkState, Safi::LinkState) => self.bgp_ls.0.len(),
            (_, _) => 0,
        }
    }
}

impl AdjRib<Out> {
    /// Record the path the neighbor is sent for an IPv4 unicast prefix, or
    /// for a VPN-IPv4 one under `rd`, returning the one it replaces.
    /// `add_path`: the neighbor is sent the family with path identifiers,
    /// and holds every path under its own. Without them it holds one path
    /// for a prefix, whichever candidate that is ([`AdjRibTable::record_out`]).
    pub fn record_out(
        &mut self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        route: BgpRib,
        add_path: bool,
    ) -> Option<BgpRib> {
        match rd {
            Some(rd) => self.v4vpn.table(rd).record_out(prefix, route, add_path),
            None => self.v4.record_out(prefix, route, add_path),
        }
    }

    // Add a route to Adj-RIB-Out
    pub fn remove(
        &mut self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        id: u32,
    ) -> Option<BgpRib> {
        match rd {
            Some(rd) => self.v4vpn.get_mut(&rd)?.remove(prefix, id),
            None => self.v4.remove(prefix, id),
        }
    }

    pub fn count(&self, afi: Afi, safi: Safi) -> usize {
        match (afi, safi) {
            (Afi::Ip, Safi::Unicast) => self.v4.0.len(),
            (Afi::Ip6, Safi::Unicast) => self.v6.0.len(),
            (Afi::Ip, Safi::MplsLabel) => self.v4lu.0.len(),
            (Afi::Ip6, Safi::MplsLabel) => self.v6lu.0.len(),
            (Afi::Ip, Safi::MplsVpn) => self.v4vpn.values().map(|table| table.0.len()).sum(),
            (Afi::Ip6, Safi::MplsVpn) => self.v6vpn.values().map(|table| table.0.len()).sum(),
            (Afi::L2vpn, Safi::Evpn) => self.evpn.values().map(|table| table.0.len()).sum(),
            // Per-RD MUP tables; counted under IPv4-MUP to avoid double-count.
            (Afi::Ip, Safi::Mup) => self.mup.values().map(|table| table.0.len()).sum(),
            (Afi::Ip, Safi::Flowspec) => self.flowspec_v4.0.len(),
            (Afi::Ip6, Safi::Flowspec) => self.flowspec_v6.0.len(),
            (Afi::LinkState, Safi::LinkState) => self.bgp_ls.0.len(),
            (_, _) => 0,
        }
    }

    // Check table has prefix.
    pub fn contains_key(&self, rd: Option<RouteDistinguisher>, prefix: &Ipv4Net) -> bool {
        match rd {
            Some(rd) => self
                .v4vpn
                .get(&rd)
                .is_some_and(|table| table.0.contains_key(prefix)),
            None => self.v4.0.contains_key(prefix),
        }
    }

    /// Record the path the neighbor is sent for an EVPN route: see
    /// [`Self::record_out`].
    pub fn record_out_evpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: EvpnPrefix,
        route: BgpRib,
        add_path: bool,
    ) -> Option<BgpRib> {
        self.evpn.table(rd).record_out(prefix, route, add_path)
    }

    pub fn remove_evpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: &EvpnPrefix,
        id: u32,
    ) -> Option<BgpRib> {
        self.evpn.get_mut(&rd)?.remove(prefix, id)
    }

    pub fn add_mup(
        &mut self,
        rd: RouteDistinguisher,
        prefix: MupPrefix,
        route: BgpRib,
    ) -> Option<BgpRib> {
        self.mup.table(rd).add(prefix, route)
    }

    pub fn remove_mup(
        &mut self,
        rd: RouteDistinguisher,
        prefix: &MupPrefix,
        id: u32,
    ) -> Option<BgpRib> {
        self.mup.get_mut(&rd)?.remove(prefix, id)
    }

    pub fn add_flowspec(&mut self, afi: Afi, nlri: FlowspecNlri, route: BgpRib) -> Option<BgpRib> {
        match afi {
            Afi::Ip6 => self.flowspec_v6.add(nlri, route),
            _ => self.flowspec_v4.add(nlri, route),
        }
    }

    pub fn remove_flowspec(&mut self, afi: Afi, nlri: &FlowspecNlri, id: u32) -> Option<BgpRib> {
        match afi {
            Afi::Ip6 => self.flowspec_v6.remove(nlri, id),
            _ => self.flowspec_v4.remove(nlri, id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bgp::route::{BgpRib, BgpRibType};
    use std::net::Ipv4Addr;

    /// AddPath-In candidate carrying `remote_id`.
    fn in_rib(remote_id: u32) -> BgpRib {
        BgpRib::new(
            0,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::EBGP,
            remote_id,
            0,
            &bgp_packet::BgpAttr::default(),
            None,
            None,
            false,
        )
    }

    /// Adj-RIB-Out row carrying `local_id` (set on the row after
    /// construction, as the advertise path does).
    fn out_rib(local_id: u32) -> BgpRib {
        let mut r = in_rib(0);
        r.local_id = local_id;
        r
    }

    fn prefix() -> Ipv4Net {
        "10.9.0.0/24".parse().unwrap()
    }

    /// Review finding #11: an AddPath-In peer announced path-ids 1 and 2;
    /// a withdraw with the never-announced id 0 (wire-legal, parsed
    /// unvalidated) must remove NOTHING — not wildcard-wipe both
    /// candidates, which would desync the Adj-RIB-In from the Loc-RIB.
    #[test]
    fn adj_in_pathid0_withdraw_does_not_wildcard_wipe() {
        let mut t: AdjRibTable<In> = AdjRibTable::new();
        t.add(prefix(), in_rib(1));
        t.add(prefix(), in_rib(2));

        assert!(t.remove(prefix(), 0).is_none(), "id 0 matches no candidate");
        let remaining: Vec<u32> =
            t.0.get(&prefix())
                .unwrap()
                .iter()
                .map(|r| r.remote_id)
                .collect();
        assert_eq!(remaining, vec![1, 2], "both announced paths survive");
    }

    /// A non-AddPath-In peer's row carries `remote_id == 0`, so an id-0
    /// withdraw still removes it by exact match — the honest case is
    /// unaffected by dropping the wildcard.
    #[test]
    fn adj_in_non_addpath_withdraw_removes_exact() {
        let mut t: AdjRibTable<In> = AdjRibTable::new();
        t.add(prefix(), in_rib(0));
        assert!(t.remove(prefix(), 0).is_some(), "the id-0 row is removed");
        assert!(!t.0.contains_key(&prefix()), "prefix is now empty");
    }

    /// An exact AddPath-In withdraw still removes just its own path.
    #[test]
    fn adj_in_addpath_exact_withdraw_removes_one() {
        let mut t: AdjRibTable<In> = AdjRibTable::new();
        t.add(prefix(), in_rib(1));
        t.add(prefix(), in_rib(2));
        assert!(t.remove(prefix(), 1).is_some());
        let remaining: Vec<u32> =
            t.0.get(&prefix())
                .unwrap()
                .iter()
                .map(|r| r.remote_id)
                .collect();
        assert_eq!(remaining, vec![2], "only path-id 1 left");
    }

    /// The Out direction keeps the id-0 wildcard: a non-AddPath
    /// advertisement stores its row under the Loc-RIB `local_id` (≥ 1)
    /// but is withdrawn with the on-wire id 0, so the fallback is the
    /// only way to reach it. Regression guard so the finding-#11 change
    /// didn't break the withdraw path it shares code with.
    #[test]
    fn adj_out_pathid0_withdraw_clears_the_row() {
        let mut t: AdjRibTable<Out> = AdjRibTable::new();
        t.add(prefix(), out_rib(5));
        assert!(t.remove(prefix(), 0).is_none(), "no exact id-0 match…");
        assert!(!t.0.contains_key(&prefix()), "…but the wildcard cleared it");
    }

    fn rd(text: &str) -> RouteDistinguisher {
        text.parse().unwrap()
    }

    /// A table keyed by something that is no prefix — here a flow
    /// specification — is the same table: the key is taken by value or
    /// by reference, and a table that is followed notes it.
    #[test]
    fn a_table_of_another_key_adds_removes_and_notes() {
        let flow = |id| FlowspecNlri {
            id,
            afi: Afi::Ip,
            components: Vec::new(),
        };
        let noted = Arc::new(AtomicBool::new(false));
        let mut t: AdjRibFlowspecTable<Out> = AdjRibTable::new();
        t.add(flow(0), out_rib(5));
        assert!(t.take_noted().is_empty(), "nobody follows it yet");

        t.watch(Some(&noted));
        assert!(t.add(flow(0), out_rib(5)).is_some());
        assert!(t.take_noted().is_empty(), "the same row says nothing");
        t.add(flow(7), out_rib(7));
        assert!(noted.swap(false, Ordering::Relaxed));
        assert_eq!(Vec::from_iter(t.take_noted()), [(flow(7), 7)]);

        // By reference, and with the wildcard of the Out direction.
        let seven = flow(7);
        assert!(t.remove(&seven, 7).is_some());
        assert!(t.remove(flow(0), 0).is_none());
        assert!(t.0.is_empty());
        assert_eq!(Vec::from_iter(t.take_noted()), [(flow(0), 5), (flow(7), 7)]);
    }

    /// The tables of a family that has one for each distinguisher: one
    /// that is made after the family began to be followed is followed
    /// from its first row, and only the tables that were written are
    /// read.
    #[test]
    fn a_table_made_under_a_new_distinguisher_is_followed_from_its_first_row() {
        let noted = Arc::new(AtomicBool::new(false));
        let mut tables: SentByRd<Ipv4Net> = SentByRd::default();
        tables
            .table(rd("65000:1"))
            .record_out(prefix(), out_rib(1), false);
        assert!(tables.take_noted().is_empty(), "nobody follows them yet");

        tables.watch(Some(&noted));
        assert!(tables.is_watched());
        assert!(
            tables.take_noted().is_empty(),
            "what was there is not noted"
        );
        tables
            .table(rd("65000:2"))
            .record_out(prefix(), out_rib(2), false);
        assert!(noted.swap(false, Ordering::Relaxed));
        let said = tables.take_noted();
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].0, rd("65000:2"));
        assert_eq!(Vec::from_iter(said[0].1.clone()), [(prefix(), 2)]);
        assert!(tables.take_noted().is_empty(), "read once");

        // A table that is there is written through `get_mut`; one that
        // is not is not made by asking for it.
        assert!(tables.get_mut(&rd("65000:9")).is_none());
        assert_eq!(tables.len(), 2);
        tables.get_mut(&rd("65000:1")).unwrap().remove(prefix(), 0);
        let said = tables.take_noted();
        assert_eq!(said.len(), 1);
        assert_eq!(said[0].0, rd("65000:1"));

        // Everything again, for a reader that is to be told all.
        tables.note_all();
        assert_eq!(tables.take_noted().len(), 1, "one table has a row left");

        // The end of the session: nothing is left, nothing is said, and
        // the next table is followed still.
        tables
            .table(rd("65000:3"))
            .record_out(prefix(), out_rib(3), false);
        tables.clear();
        assert!(tables.is_empty());
        assert!(tables.take_noted().is_empty());
        tables
            .table(rd("65000:3"))
            .record_out(prefix(), out_rib(3), false);
        assert_eq!(tables.take_noted().len(), 1);

        // Nobody follows any more: the tables stop noting.
        tables.watch(None);
        tables
            .table(rd("65000:4"))
            .record_out(prefix(), out_rib(4), false);
        tables.table(rd("65000:3")).remove(prefix(), 0);
        assert!(tables.take_noted().is_empty());
    }
}

#[cfg(test)]
#[path = "tests/rd_withdraw.rs"]
mod rd_withdraw;
