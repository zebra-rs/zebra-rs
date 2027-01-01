//! Shard-owned BGP state (RIB sharding plan B.1, first slice).
//!
//! [`BgpShard`] holds exactly the state a future shard task will own
//! end-to-end: the Loc-RIB tables that partition by prefix hash. Per
//! the plan's D3 ruling (`docs/design/bgp-rib-sharding-plan.md` §8),
//! that scope is v4/v6 unicast, v4/v6 labeled-unicast, and VPNv4/v6 —
//! EVPN, flowspec, SR-Policy, BGP-LS, RTC, and table-map stay
//! main-owned in [`super::route::LocalRib`] (small tables; EVPN MAC
//! routes don't even hash by IP prefix).
//!
//! Today `BgpShard` is a plain field on `Bgp` / `BgpVrf`, mutated
//! inline by the single event loop — no behavior change. Phase B.3
//! gives the shard its own task.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;

use bgp_packet::RouteDistinguisher;
use ipnet::{Ipv4Net, Ipv6Net};

use bgp_packet::{Afi, BgpAttr, Safi};

use super::adj_rib::ShardAdjIn;
use super::bmp::BmpFamily;
use super::bmp::adj_rib_in::ReceivedLog;
use super::bmp::tables::{RouteKey, VpnWatch};
use super::label_chunks::LabelChunks;
use super::route::{BgpRib, LocalRibTable};
use super::store::BgpAttrStore;
use crate::spf::label_block::LabelBlock;

pub mod msg;
pub use msg::{ShardMsg, ShardOut};

pub mod dispatch;
pub mod pool;

/// A shard's local MPLS label allocator for the families that mint a
/// per-route *local* label in the hot path: Labeled-Unicast (v4/v6,
/// next-hop-self) and the Inter-AS Option B VPNv4/v6 transit case.
/// Labels come from chunks of the RIB's label space
/// ([`LabelChunks`], docs/design/mpls-label-allocation.md §5.2), taken
/// synchronously, so a shard mints without asking the main task. An
/// allocator with no label space (pool workers, per-VRF shards) mints
/// nothing.
#[derive(Debug, Default)]
pub struct ShardLabelPool {
    /// Chunks of the label space, and the labels handed out in them.
    pool: LabelChunks,
    /// Per-prefix IPv4 / IPv6 Labeled-Unicast local labels
    /// (allocate-on-first-use, freed on withdraw).
    lu_v4: BTreeMap<Ipv4Net, u32>,
    lu_v6: BTreeMap<Ipv6Net, u32>,
    /// Per-`(RD, prefix)` VPNv4 transit local labels (Inter-AS
    /// Option B): the swap ILM forwards `our label → received label`.
    vpn_v4: BTreeMap<(RouteDistinguisher, Ipv4Net), u32>,
    /// [`Self::vpn_v4`] for VPNv6 (review finding #8: the VPNv6 transit
    /// advertised the received label behind its own next-hop).
    vpn_v6: BTreeMap<(RouteDistinguisher, Ipv6Net), u32>,
}

impl ShardLabelPool {
    /// A pool minting from `pool`'s chunks.
    pub fn new(pool: LabelChunks) -> Self {
        Self {
            pool,
            ..Self::default()
        }
    }

    /// The chunks whose labels are all free, for the caller to return to
    /// the RIB behind its ILM deletions for them
    /// ([`LabelChunks::take_drained`]).
    pub fn take_drained(&mut self) -> Vec<LabelBlock> {
        self.pool.take_drained()
    }

    /// Whether a label could not be had since the last call, the dynamic
    /// range being full ([`LabelChunks::take_starved`]).
    pub fn take_starved(&mut self) -> bool {
        self.pool.take_starved()
    }

    /// Whether a label was freed since one could not be had
    /// ([`LabelChunks::take_room`]).
    pub fn take_room(&mut self) -> bool {
        self.pool.take_room()
    }

    /// The chunks held, for tests.
    #[cfg(test)]
    pub fn chunks(&self) -> Vec<LabelBlock> {
        self.pool.chunks()
    }

    /// A pool over a label space of its own whose dynamic range starts at
    /// `first`, for tests.
    #[cfg(test)]
    pub fn with_test_space(first: u32) -> Self {
        let space = crate::rib::label_space::SharedLabelSpace::default();
        space.lock().set_dynamic(first, first + 99_999);
        Self::new(LabelChunks::new(
            space,
            "bgp",
            crate::rib::client::ProtoId::from_raw(0),
        ))
    }

    /// Local label for an IPv4 LU prefix, allocating on first use.
    /// `None` if no label can be had (the caller advertises the received
    /// label as a fallback).
    pub fn label_lu_v4(&mut self, prefix: Ipv4Net) -> Option<u32> {
        if let Some(l) = self.lu_v4.get(&prefix) {
            return Some(*l);
        }
        let label = self.pool.alloc()?;
        self.lu_v4.insert(prefix, label);
        Some(label)
    }

    /// Local label for an IPv6 LU prefix; mirrors [`label_lu_v4`](Self::label_lu_v4).
    pub fn label_lu_v6(&mut self, prefix: Ipv6Net) -> Option<u32> {
        if let Some(l) = self.lu_v6.get(&prefix) {
            return Some(*l);
        }
        let label = self.pool.alloc()?;
        self.lu_v6.insert(prefix, label);
        Some(label)
    }

    /// Local label for a received VPNv4 `(RD, prefix)`, allocating on
    /// first use (Inter-AS Option B transit).
    pub fn label_vpn_v4(&mut self, rd: RouteDistinguisher, prefix: Ipv4Net) -> Option<u32> {
        if let Some(l) = self.vpn_v4.get(&(rd, prefix)) {
            return Some(*l);
        }
        let label = self.pool.alloc()?;
        self.vpn_v4.insert((rd, prefix), label);
        Some(label)
    }

    /// Release the label for a withdrawn IPv4 LU prefix; returns it so
    /// the caller can tear down the swap ILM.
    pub fn free_lu_v4(&mut self, prefix: Ipv4Net) -> Option<u32> {
        let label = self.lu_v4.remove(&prefix)?;
        self.pool.free(label);
        Some(label)
    }

    /// Release the label for a withdrawn IPv6 LU prefix.
    pub fn free_lu_v6(&mut self, prefix: Ipv6Net) -> Option<u32> {
        let label = self.lu_v6.remove(&prefix)?;
        self.pool.free(label);
        Some(label)
    }

    /// Release the label for a withdrawn VPNv4 `(RD, prefix)`.
    pub fn free_vpn_v4(&mut self, rd: RouteDistinguisher, prefix: Ipv4Net) -> Option<u32> {
        let label = self.vpn_v4.remove(&(rd, prefix))?;
        self.pool.free(label);
        Some(label)
    }

    pub fn label_vpn_v6(&mut self, rd: RouteDistinguisher, prefix: Ipv6Net) -> Option<u32> {
        if let Some(l) = self.vpn_v6.get(&(rd, prefix)) {
            return Some(*l);
        }
        let label = self.pool.alloc()?;
        self.vpn_v6.insert((rd, prefix), label);
        Some(label)
    }

    pub fn free_vpn_v6(&mut self, rd: RouteDistinguisher, prefix: Ipv6Net) -> Option<u32> {
        let label = self.vpn_v6.remove(&(rd, prefix))?;
        self.pool.free(label);
        Some(label)
    }
}

/// A peer's inbound policy snapshot, replicated from the main task into
/// the shard(s) via [`ShardMsg::PolicyReplace`] so the shard applies the
/// operator's real route-map / prefix-list in `compute_policy` rather
/// than default-permit. Built on the main task from the peer's resolved
/// inbound policy whenever the policy actor pushes a fresh `PolicyRx`.
#[derive(Debug, Default, Clone)]
pub struct InPolicy {
    pub prefix_set: super::policy::PrefixSetValue,
    pub policy_list: super::policy::PolicyListValue,
}

/// Next-hop tracking as a shard sees it. Main registers every received
/// IPv4-unicast next hop with the RIB, before inbound policy (which runs
/// in the shard), and stamps the row with its state.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum ShardNht {
    /// The instance tracks no next hops: a VRF instance.
    #[default]
    Off,
    /// The global instance's inline shard (no pool), which main drives
    /// one message at a time. A row whose next hop inbound policy
    /// changed goes in pending, and main is told to track that next hop
    /// ([`ShardOut::TrackNexthopV4`](super::ShardOut::TrackNexthopV4));
    /// a received next hop no path of the prefix uses any more is handed
    /// back for main to release
    /// ([`ShardOut::ReleaseNexthopV4`](super::ShardOut::ReleaseNexthopV4)).
    Inline,
    /// A pool worker of the global instance: as [`Self::Inline`], but no
    /// release. Main registers a next hop when it dispatches an UPDATE,
    /// so another neighbor's UPDATE for the prefix, with the same next
    /// hop, may be on its way to this worker: releasing would take the
    /// tracking from its path.
    Pool,
}

#[derive(Debug, Default)]
pub struct BgpShard {
    pub v4: LocalRibTable<Ipv4Net>,

    pub v6: LocalRibTable<Ipv6Net>,

    /// IPv4 / IPv6 Labeled-Unicast (SAFI 4) Loc-RIB. Same prefix key as
    /// unicast; each `BgpRib` carries the per-prefix label.
    pub v4lu: LocalRibTable<Ipv4Net>,

    pub v6lu: LocalRibTable<Ipv6Net>,

    pub v4vpn: BTreeMap<RouteDistinguisher, LocalRibTable<Ipv4Net>>,

    pub v6vpn: BTreeMap<RouteDistinguisher, LocalRibTable<Ipv6Net>>,

    /// Per-peer Adj-RIB-In slices for the sharded families, keyed by
    /// peer `ident` ([`super::peer::Peer`] stays main-owned). The
    /// main-only families' adj-in stays on the peer as
    /// [`super::adj_rib::MainAdjIn`].
    pub adj_in: BTreeMap<usize, ShardAdjIn>,

    /// Attribute-interning store for the sharded families' RIBs. The
    /// `Arc<BgpAttr>` held by every entry in the tables and adj-in
    /// slices above is interned here, so when the shard becomes a
    /// task (B.3) it interns its own RIB attributes without touching
    /// the main [`super::store::BgpAttrStore`]. The egress / advertise
    /// path and the main-only families (EVPN, flowspec, BGP-LS, VRF
    /// re-tag) keep using the main store; an `Arc` is valid regardless
    /// of which store interned it, so the split is purely about which
    /// store owns the dedup entry.
    pub attr_store: BgpAttrStore,

    /// Per-route local-label allocator + caches for the sharded
    /// families that mint labels in the hot path (LU v4/v6, VPNv4
    /// transit). Draws from chunks of the RIB's label space on the
    /// global instance's inline shard only; per-VRF shards and pool
    /// workers have no label space — the LU/VPN label path is
    /// global-instance-only today.
    pub labels: ShardLabelPool,
    /// Whether this instance re-advertises received VPNv4 routes with the
    /// next-hop rewritten to itself on at least one peer — eBGP without
    /// `next-hop-unchanged`, or iBGP with `next-hop-self` — i.e. it is an
    /// Inter-AS Option B transit ASBR. Only then does a received VPNv4
    /// route mint a per-`(RD, prefix)` local label and program a swap ILM
    /// (`handle_update_v4`); a route reflector that passes next-hop and
    /// label through untouched (the default iBGP case) must not touch the
    /// MPLS data plane at all. Derived by main from the peer config at
    /// `CommitEnd` (`Bgp::reconcile_transit_labels`), which also brings
    /// the rows already in the table in step when the value flips. Only
    /// the inline (N=1) shard is ever set: pool workers have no label
    /// space (`pool.rs`) and cannot mint regardless.
    pub vpn_v4_transit: bool,
    /// Whether the instance tracks next hops, and how this shard runs
    /// beside main: see [`ShardNht`].
    pub nht: ShardNht,
    /// [`Self::vpn_v4_transit`] for VPNv6: gates the per-`(RD, prefix)`
    /// mint in `handle_update_v6` and the VPNv6 arm of
    /// `Bgp::reconcile_transit_labels` (review finding #8).
    pub vpn_v6_transit: bool,
    /// [`Self::vpn_v4_transit`] for IPv4 Labeled-Unicast (SAFI 4): true
    /// when a `label-v4` peer is sent routes with next-hop-self (eBGP
    /// always rewrites for LU; iBGP only with `next-hop-self` — the
    /// Inter-AS Option C ASBR → PE leg). Gates the per-prefix mint in
    /// `handle_update_lu` and the inline `route_labelv4_update`.
    pub lu_v4_transit: bool,
    /// [`Self::lu_v4_transit`] for IPv6 Labeled-Unicast / 6PE.
    pub lu_v6_transit: bool,

    /// Per-peer inbound policy snapshots, replicated from the main task
    /// via [`ShardMsg::PolicyReplace`]. Looked up by source `ident` in
    /// `compute_policy`; absent ⇒ default-permit. Closes the Phase C
    /// default-permit placeholder so the shard applies real inbound
    /// route-maps / prefix-lists at N>1.
    pub in_policy: BTreeMap<usize, Arc<InPolicy>>,

    /// The validation database a received unicast route is given its
    /// origin validation state from (`bgp/rpki.rs`). Without one — a
    /// per-VRF shard, a pool worker before
    /// [`ShardMsg::RpkiAttach`] — every route is not-found.
    pub rpki: super::rpki::RpkiView,

    /// What changed in the neighbors' Adj-RIBs-In since it was last
    /// read, for BMP's pre-policy view ([`ReceivedLog`]). Written where
    /// the tables are ([`Self::adj_in_add_v4`] and its siblings). The
    /// task that holds the shard reads it once per turn; a pool worker
    /// hands its over with each answer ([`Self::bmp_flush`]).
    pub bmp_received: ReceivedLog,

    /// What BMP follows of the VPNv4 tables ([`Self::v4vpn`]), and which
    /// of them were written since it last looked ([`VpnWatch`]). Every
    /// write of one goes through [`Self::vpn4`].
    pub bmp_vpn4: VpnWatch,

    /// [`Self::bmp_vpn4`] for VPNv6, and [`Self::vpn6`].
    pub bmp_vpn6: VpnWatch,

    /// On a pool worker: the epoch of the Peer Up that is out for each
    /// neighbor ([`ShardMsg::BmpPeer`]), until its session ends
    /// ([`ShardMsg::PeerDown`]). What the worker says of a neighbor's
    /// Adj-RIB-In for BMP is marked with it.
    pub bmp_epochs: BTreeMap<usize, u32>,

    /// On a pool worker: the run its noting of the Adj-RIBs-In for BMP
    /// is in ([`ShardMsg::BmpReceivedV4`]).
    pub bmp_run: u32,
}

/// The family of an IPv4 route as BMP has it: VPNv4 under a route
/// distinguisher, unicast without one.
fn v4_family(rd: Option<RouteDistinguisher>) -> BmpFamily {
    match rd {
        Some(_) => BmpFamily::VpnV4,
        None => BmpFamily::Ipv4,
    }
}

impl BgpShard {
    /// Suspend or resume what BMP follows of the Adj-RIBs-In — the log of
    /// what the neighbors sent and the candidate paths of the families
    /// it reports — and say whether it was suspended. `route_clean` holds it
    /// suspended while it sweeps a session that ended: a station is told
    /// of that with one Peer Down, which takes every route of the
    /// neighbor with it.
    pub fn bmp_adj_in_pause(&mut self, paused: bool) -> bool {
        self.v4.5.pause(paused);
        self.v6.5.pause(paused);
        self.v4lu.5.pause(paused);
        self.v6lu.5.pause(paused);
        self.bmp_vpn4.pause(&mut self.v4vpn, paused);
        self.bmp_vpn6.pause(&mut self.v6vpn, paused);
        self.bmp_received.pause(paused)
    }

    /// The VPNv4 table of `rd`, to write it: made when the first route
    /// under `rd` comes. BMP is told the table was written
    /// ([`VpnWatch::table`]), so nothing writes one, or makes one,
    /// another way.
    pub fn vpn4(&mut self, rd: RouteDistinguisher) -> &mut LocalRibTable<Ipv4Net> {
        self.bmp_vpn4.table(&mut self.v4vpn, rd)
    }

    /// [`Self::vpn4`] for VPNv6.
    pub fn vpn6(&mut self, rd: RouteDistinguisher) -> &mut LocalRibTable<Ipv6Net> {
        self.bmp_vpn6.table(&mut self.v6vpn, rd)
    }

    /// A pool worker has handled a message: what that changed in its
    /// IPv4 Adj-RIBs-In goes at the end of its answer, each change with
    /// the epoch of the neighbor's Peer Up. The two messages that change
    /// which Peer Up a neighbor is known by — the Peer Up itself and the
    /// end of the session — note nothing, so every change of one message
    /// is of the session the worker knows the neighbor by now.
    pub fn bmp_flush(&mut self, out: &mut Vec<ShardOut>) {
        if self.bmp_received.is_empty() {
            return;
        }
        let epochs = &self.bmp_epochs;
        let changes = self
            .bmp_received
            .take_stamped(|ident| epochs.get(&ident).copied());
        if !changes.is_empty() {
            out.push(ShardOut::BmpReceivedV4 {
                run: self.bmp_run,
                changes,
            });
        }
    }

    /// Install or clear a peer's replicated inbound policy snapshot
    /// ([`ShardMsg::PolicyReplace`]). `None` removes it (policy unset or
    /// peer gone) so the shard falls back to default-permit.
    pub fn set_in_policy(&mut self, ident: usize, policy: Option<Arc<InPolicy>>) {
        match policy {
            Some(p) => {
                self.in_policy.insert(ident, p);
            }
            None => {
                self.in_policy.remove(&ident);
            }
        }
    }
    /// Intern a sharded-family RIB attribute. Delegates to the
    /// shard's own [`BgpAttrStore`] — see the field doc for why
    /// sharded RIB storage interns here rather than in the main store.
    pub fn intern(&mut self, attr: BgpAttr) -> Arc<BgpAttr> {
        self.attr_store.intern(attr)
    }

    /// The peer's Adj-RIB-In slice, if it has ever stored a route.
    pub fn adj_in(&self, ident: usize) -> Option<&ShardAdjIn> {
        self.adj_in.get(&ident)
    }

    /// The peer's Adj-RIB-In slice, created on first use.
    pub fn adj_in_mut(&mut self, ident: usize) -> &mut ShardAdjIn {
        self.adj_in.entry(ident).or_default()
    }

    /// Put `rib` into the neighbor's IPv4 Adj-RIB-In — unicast, or VPNv4
    /// under `rd` — in place of the path it replaces. What changes in
    /// the table is noted for BMP ([`ReceivedLog`]).
    pub fn adj_in_add_v4(
        &mut self,
        ident: usize,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        rib: &BgpRib,
    ) {
        let old = self.adj_in_mut(ident).add(rd, prefix, rib.clone());
        self.bmp_received.added(
            ident,
            v4_family(rd),
            RouteKey::new(rd, prefix),
            old.as_ref(),
            rib,
        );
    }

    /// Take the path `id` of `prefix` out of the neighbor's IPv4
    /// Adj-RIB-In, and say what it was. Noted for BMP like
    /// [`Self::adj_in_add_v4`], when there was one to take.
    pub fn adj_in_remove_v4(
        &mut self,
        ident: usize,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        id: u32,
    ) -> Option<BgpRib> {
        let old = self.adj_in_mut(ident).remove(rd, prefix, id);
        if old.is_some() {
            self.bmp_received
                .removed(ident, v4_family(rd), RouteKey::new(rd, prefix), id);
        }
        old
    }

    /// [`Self::adj_in_add_v4`] for VPNv6.
    pub fn adj_in_add_v6vpn(
        &mut self,
        ident: usize,
        rd: RouteDistinguisher,
        prefix: Ipv6Net,
        rib: &BgpRib,
    ) {
        let old = self.adj_in_mut(ident).add_v6vpn(rd, prefix, rib.clone());
        self.bmp_received.added(
            ident,
            BmpFamily::VpnV6,
            RouteKey::new(Some(rd), prefix),
            old.as_ref(),
            rib,
        );
    }

    /// [`Self::adj_in_remove_v4`] for VPNv6.
    pub fn adj_in_remove_v6vpn(
        &mut self,
        ident: usize,
        rd: RouteDistinguisher,
        prefix: Ipv6Net,
        id: u32,
    ) -> Option<BgpRib> {
        let old = self.adj_in_mut(ident).remove_v6vpn(rd, prefix, id);
        if old.is_some() {
            self.bmp_received
                .removed(ident, BmpFamily::VpnV6, RouteKey::new(Some(rd), prefix), id);
        }
        old
    }

    /// [`Self::adj_in_add_v4`] for IPv6 unicast.
    pub fn adj_in_add_v6(&mut self, ident: usize, prefix: Ipv6Net, rib: &BgpRib) {
        let old = self.adj_in_mut(ident).add_v6(prefix, rib.clone());
        self.bmp_received
            .added(ident, BmpFamily::Ipv6, prefix, old.as_ref(), rib);
    }

    /// [`Self::adj_in_remove_v4`] for IPv6 unicast.
    pub fn adj_in_remove_v6(&mut self, ident: usize, prefix: Ipv6Net, id: u32) -> Option<BgpRib> {
        let old = self.adj_in_mut(ident).remove_v6(prefix, id);
        if old.is_some() {
            self.bmp_received
                .removed(ident, BmpFamily::Ipv6, prefix, id);
        }
        old
    }

    /// [`Self::adj_in_add_v4`] for IPv4 labeled unicast.
    pub fn adj_in_add_v4lu(&mut self, ident: usize, prefix: Ipv4Net, rib: &BgpRib) {
        let old = self.adj_in_mut(ident).add_v4lu(prefix, rib.clone());
        self.bmp_received
            .added(ident, BmpFamily::LabelV4, prefix, old.as_ref(), rib);
    }

    /// [`Self::adj_in_remove_v4`] for IPv4 labeled unicast.
    pub fn adj_in_remove_v4lu(&mut self, ident: usize, prefix: Ipv4Net, id: u32) -> Option<BgpRib> {
        let old = self.adj_in_mut(ident).remove_v4lu(prefix, id);
        if old.is_some() {
            self.bmp_received
                .removed(ident, BmpFamily::LabelV4, prefix, id);
        }
        old
    }

    /// [`Self::adj_in_add_v4`] for IPv6 labeled unicast.
    pub fn adj_in_add_v6lu(&mut self, ident: usize, prefix: Ipv6Net, rib: &BgpRib) {
        let old = self.adj_in_mut(ident).add_v6lu(prefix, rib.clone());
        self.bmp_received
            .added(ident, BmpFamily::LabelV6, prefix, old.as_ref(), rib);
    }

    /// [`Self::adj_in_remove_v4`] for IPv6 labeled unicast.
    pub fn adj_in_remove_v6lu(&mut self, ident: usize, prefix: Ipv6Net, id: u32) -> Option<BgpRib> {
        let old = self.adj_in_mut(ident).remove_v6lu(prefix, id);
        if old.is_some() {
            self.bmp_received
                .removed(ident, BmpFamily::LabelV6, prefix, id);
        }
        old
    }

    /// Drop the peer's entire Adj-RIB-In slice (peer-down sweep).
    pub fn adj_in_drop(&mut self, ident: usize) {
        self.adj_in.remove(&ident);
    }

    /// Received-prefix count for a sharded AFI/SAFI (0 for main-owned
    /// families and for peers with no slice — disjoint with
    /// [`super::adj_rib::MainAdjIn::count`], so show paths sum both).
    pub fn adj_in_count(&self, ident: usize, afi: Afi, safi: Safi) -> usize {
        self.adj_in
            .get(&ident)
            .map(|a| a.count(afi, safi))
            .unwrap_or(0)
    }

    /// Loc-RIB rows from peer `ident` for a family `maximum-prefix` covers:
    /// routes that passed inbound policy, counted per path. At N>1 the v4
    /// count on main's shard reads the [`Self::mirror_v4`] replica.
    pub fn accepted_paths(&self, ident: usize, afi: Afi, safi: Safi) -> usize {
        match (afi, safi) {
            (Afi::Ip, Safi::Unicast) => self.v4.3.get(ident),
            (Afi::Ip6, Safi::Unicast) => self.v6.3.get(ident),
            _ => 0,
        }
    }

    // Update LocalRIB route.
    pub fn update(
        &mut self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        rib: BgpRib,
    ) -> (Vec<BgpRib>, Vec<BgpRib>, u32) {
        match rd {
            Some(rd) => self.vpn4(rd).update(prefix, rib),
            None => self.v4.update(prefix, rib),
        }
    }

    pub fn remove(
        &mut self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
        id: u32,
        ident: usize,
    ) -> Vec<BgpRib> {
        match rd {
            Some(rd) => self
                .bmp_vpn4
                .existing(&mut self.v4vpn, &rd)
                .map(|table| table.remove(prefix, id, ident))
                .unwrap_or_default(),
            None => self.v4.remove(prefix, id, ident),
        }
    }

    // Return selected best path, not the change history.
    pub fn select_best_path(&mut self, prefix: Ipv4Net) -> Vec<BgpRib> {
        self.v4.select_best_path(prefix)
    }

    // Return selected best path, not the change history.
    pub fn select_best_path_vpn(
        &mut self,
        rd: &RouteDistinguisher,
        prefix: Ipv4Net,
    ) -> Vec<BgpRib> {
        self.bmp_vpn4.select(&mut self.v4vpn, rd, prefix)
    }

    // IPv6 unicast accessors. VPNv6 (`v6vpn`) lands with layer 2c, so
    // these take no RD — the global/default v6 unicast Loc-RIB only.
    pub fn update_v6(&mut self, prefix: Ipv6Net, rib: BgpRib) -> (Vec<BgpRib>, Vec<BgpRib>, u32) {
        self.v6.update(prefix, rib)
    }

    pub fn remove_v6(&mut self, prefix: Ipv6Net, id: u32, ident: usize) -> Vec<BgpRib> {
        self.v6.remove(prefix, id, ident)
    }

    pub fn select_best_path_v6(&mut self, prefix: Ipv6Net) -> Vec<BgpRib> {
        self.v6.select_best_path(prefix)
    }

    // IPv4 / IPv6 Labeled-Unicast (SAFI 4) accessors. Same Loc-RIB
    // engine as unicast; the per-prefix label travels on each `BgpRib`.
    pub fn update_v4lu(&mut self, prefix: Ipv4Net, rib: BgpRib) -> (Vec<BgpRib>, Vec<BgpRib>, u32) {
        self.v4lu.update(prefix, rib)
    }

    pub fn remove_v4lu(&mut self, prefix: Ipv4Net, id: u32, ident: usize) -> Vec<BgpRib> {
        self.v4lu.remove(prefix, id, ident)
    }

    pub fn select_best_path_v4lu(&mut self, prefix: Ipv4Net) -> Vec<BgpRib> {
        self.v4lu.select_best_path(prefix)
    }

    pub fn update_v6lu(&mut self, prefix: Ipv6Net, rib: BgpRib) -> (Vec<BgpRib>, Vec<BgpRib>, u32) {
        self.v6lu.update(prefix, rib)
    }

    pub fn remove_v6lu(&mut self, prefix: Ipv6Net, id: u32, ident: usize) -> Vec<BgpRib> {
        self.v6lu.remove(prefix, id, ident)
    }

    pub fn select_best_path_v6lu(&mut self, prefix: Ipv6Net) -> Vec<BgpRib> {
        self.v6lu.select_best_path(prefix)
    }

    // VPNv6 accessors — per-RD `v6vpn` tables, mirroring the v4vpn
    // ones. (Best-path-for-advertise of VPNv6 winners lands in 2c-ii.)
    pub fn update_v6vpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: Ipv6Net,
        rib: BgpRib,
    ) -> (Vec<BgpRib>, Vec<BgpRib>, u32) {
        self.vpn6(rd).update(prefix, rib)
    }

    pub fn remove_v6vpn(
        &mut self,
        rd: RouteDistinguisher,
        prefix: Ipv6Net,
        id: u32,
        ident: usize,
    ) -> Vec<BgpRib> {
        self.bmp_vpn6
            .existing(&mut self.v6vpn, &rd)
            .map(|table| table.remove(prefix, id, ident))
            .unwrap_or_default()
    }

    pub fn select_best_path_vpn_v6(
        &mut self,
        rd: &RouteDistinguisher,
        prefix: Ipv6Net,
    ) -> Vec<BgpRib> {
        self.bmp_vpn6.select(&mut self.v6vpn, rd, prefix)
    }

    /// Distinct BGP next-hops still in use by surviving candidates for a
    /// v4 (`rd == None`) / VPNv4 (`rd == Some`) prefix — for NHT untrack
    /// to avoid releasing a next-hop another path still needs.
    pub fn candidate_nexthops_v4(
        &self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Net,
    ) -> BTreeSet<IpAddr> {
        let cands = match rd {
            Some(rd) => self.v4vpn.get(&rd).map(|t| t.candidates(prefix)),
            None => Some(self.v4.candidates(prefix)),
        };
        cands
            .into_iter()
            .flatten()
            .filter_map(super::nht::nht_tracked_target)
            .collect()
    }

    /// IPv6 counterpart of [`Self::candidate_nexthops_v4`].
    pub fn candidate_nexthops_v6(
        &self,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv6Net,
    ) -> BTreeSet<IpAddr> {
        let cands = match rd {
            Some(rd) => self.v6vpn.get(&rd).map(|t| t.candidates(prefix)),
            None => Some(self.v6.candidates(prefix)),
        };
        cands
            .into_iter()
            .flatten()
            .filter_map(super::nht::nht_tracked_target)
            .collect()
    }

    /// Labeled-Unicast (SAFI 4) counterparts: the distinct BGP next-hops
    /// among the `v4lu` / `v6lu` candidates for `prefix` (for NHT untrack
    /// after a displaced path).
    pub fn candidate_nexthops_v4lu(&self, prefix: Ipv4Net) -> BTreeSet<IpAddr> {
        self.v4lu
            .candidates(prefix)
            .iter()
            .filter_map(|r| super::nht::nht_target(&r.attr))
            .collect()
    }

    pub fn candidate_nexthops_v6lu(&self, prefix: Ipv6Net) -> BTreeSet<IpAddr> {
        self.v6lu
            .candidates(prefix)
            .iter()
            .filter_map(|r| super::nht::nht_target(&r.attr))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::label_space::SharedLabelSpace;

    #[test]
    fn intern_dedups_within_shard_store() {
        let mut shard = BgpShard::default();
        let a = shard.intern(BgpAttr::default());
        let b = shard.intern(BgpAttr::default());
        assert!(Arc::ptr_eq(&a, &b), "same content interns to one Arc");
        assert_eq!(shard.attr_store.len(), 1);
    }

    fn v4(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    /// The Adj-RIBs-In of labeled unicast are followed as those of
    /// unicast are, under a family of their own and with the label each
    /// path came with: a label that changes is a change. While a session
    /// that ended is swept nothing is noted, of what the neighbor sent
    /// nor of its candidate paths.
    #[test]
    fn adj_in_notes_what_changes_of_labeled_unicast() {
        use super::super::route::BgpRibType;
        use bgp_packet::Label;
        use ipnet::IpNet;
        use std::net::Ipv4Addr;

        let labeled = |label: u32| {
            BgpRib::new(
                1,
                Ipv4Addr::new(10, 0, 0, 1),
                BgpRibType::EBGP,
                0,
                0,
                &BgpAttr::default(),
                Some(Label::new(label, 0, true)),
                None,
                false,
            )
        };
        let mut shard = BgpShard::default();
        shard.bmp_received.set_enabled(BmpFamily::LabelV4, true);
        shard.bmp_received.set_enabled(BmpFamily::LabelV6, true);
        shard.v4lu.5.set_enabled(true);
        shard.v6lu.5.set_enabled(true);
        let v6: Ipv6Net = "2001:db8::/32".parse().unwrap();

        // A unicast route is of a family that is not followed here.
        shard.adj_in_add_v4(1, None, v4("10.1.0.0/16"), &labeled(100));
        assert!(shard.bmp_received.is_empty(), "a unicast route");

        shard.adj_in_add_v4lu(1, v4("10.1.0.0/16"), &labeled(100));
        shard.adj_in_add_v4lu(1, v4("10.1.0.0/16"), &labeled(100));
        shard.adj_in_add_v4lu(1, v4("10.1.0.0/16"), &labeled(101));
        shard.adj_in_add_v6lu(1, v6, &labeled(200));
        shard.adj_in_add_v6lu(1, v6, &labeled(200));
        assert!(shard.adj_in_remove_v4lu(1, v4("10.1.0.0/16"), 0).is_some());
        assert!(shard.adj_in_remove_v4lu(1, v4("10.1.0.0/16"), 0).is_none());
        assert!(shard.adj_in_remove_v6lu(1, v6, 0).is_some());
        assert!(shard.adj_in_remove_v6lu(1, v6, 0).is_none());
        let noted: Vec<_> = shard
            .bmp_received
            .take()
            .into_iter()
            .map(|change| {
                let label = change.nlri.label().map(|label| label.label);
                (
                    change.family,
                    change.nlri.prefix(),
                    change.attr.is_some(),
                    label,
                )
            })
            .collect();
        let v4_prefix = IpNet::V4(v4("10.1.0.0/16"));
        assert_eq!(
            noted,
            [
                (BmpFamily::LabelV4, v4_prefix, true, Some(100)),
                (BmpFamily::LabelV4, v4_prefix, true, Some(101)),
                (BmpFamily::LabelV6, IpNet::V6(v6), true, Some(200)),
                (BmpFamily::LabelV4, v4_prefix, false, None),
                (BmpFamily::LabelV6, IpNet::V6(v6), false, None),
            ]
        );

        // The sweep of a session that ended: nothing of it is noted.
        shard.adj_in_add_v4lu(1, v4("10.1.0.0/16"), &labeled(100));
        shard.update_v4lu(v4("10.1.0.0/16"), labeled(100));
        shard.adj_in_add_v6lu(1, v6, &labeled(200));
        shard.update_v6lu(v6, labeled(200));
        shard.bmp_received.take();
        shard.v4lu.5.take();
        shard.v6lu.5.take();
        assert!(!shard.bmp_adj_in_pause(true));
        shard.adj_in_remove_v4lu(1, v4("10.1.0.0/16"), 0);
        shard.remove_v4lu(v4("10.1.0.0/16"), 0, 1);
        shard.adj_in_remove_v6lu(1, v6, 0);
        shard.remove_v6lu(v6, 0, 1);
        assert!(shard.bmp_adj_in_pause(false));
        assert!(shard.bmp_received.is_empty());
        assert!(shard.v4lu.5.is_empty() && shard.v6lu.5.is_empty());
        // And afterwards it is again.
        shard.update_v4lu(v4("10.1.0.0/16"), labeled(100));
        shard.update_v6lu(v6, labeled(200));
        assert!(!shard.v4lu.5.is_empty() && !shard.v6lu.5.is_empty());
    }

    /// What BMP is told of the Adj-RIBs-In is what changes in the
    /// unicast tables, where they are written: a path that comes, one
    /// that goes if it was there. A VPN route, which is kept by the same
    /// calls under its route distinguisher, is of another family, which
    /// nobody follows here.
    #[test]
    fn adj_in_notes_what_changes_of_unicast() {
        use super::super::route::BgpRibType;
        use std::net::Ipv4Addr;

        let mut shard = BgpShard::default();
        shard
            .bmp_received
            .set_enabled(crate::bgp::bmp::BmpFamily::Ipv4, true);
        shard
            .bmp_received
            .set_enabled(crate::bgp::bmp::BmpFamily::Ipv6, true);
        let rib = BgpRib::new(
            1,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::EBGP,
            0,
            0,
            &BgpAttr::default(),
            None,
            None,
            false,
        );
        let rd: RouteDistinguisher = "65000:1".parse().unwrap();
        let v6: Ipv6Net = "2001:db8::/32".parse().unwrap();

        // A VPNv4 route comes, comes again and goes: it is kept, and
        // nothing is noted.
        shard.adj_in_add_v4(1, Some(rd), v4("10.1.0.0/16"), &rib);
        shard.adj_in_add_v4(1, Some(rd), v4("10.1.0.0/16"), &rib);
        assert!(
            shard
                .adj_in_remove_v4(1, Some(rd), v4("10.1.0.0/16"), 0)
                .is_some()
        );
        assert!(shard.bmp_received.is_empty(), "a VPN route");

        // Unicast: noted when it comes, not when it comes again as it
        // is, and when it goes — once, the second time it is not there.
        shard.adj_in_add_v4(1, None, v4("10.1.0.0/16"), &rib);
        shard.adj_in_add_v4(1, None, v4("10.1.0.0/16"), &rib);
        shard.adj_in_add_v6(1, v6, &rib);
        shard.adj_in_add_v6(1, v6, &rib);
        assert!(
            shard
                .adj_in_remove_v4(1, None, v4("10.1.0.0/16"), 0)
                .is_some()
        );
        assert!(
            shard
                .adj_in_remove_v4(1, None, v4("10.1.0.0/16"), 0)
                .is_none()
        );
        assert!(shard.adj_in_remove_v6(1, v6, 0).is_some());
        assert!(shard.adj_in_remove_v6(1, v6, 0).is_none());
        let said: Vec<(String, bool)> = shard
            .bmp_received
            .take()
            .iter()
            .map(|r| (r.nlri.prefix().to_string(), r.attr.is_some()))
            .collect();
        assert_eq!(
            said,
            [
                ("10.1.0.0/16".to_string(), true),
                ("2001:db8::/32".to_string(), true),
                ("10.1.0.0/16".to_string(), false),
                ("2001:db8::/32".to_string(), false),
            ]
        );
    }

    /// The Adj-RIBs-In of the VPN families are followed as those of
    /// unicast are, each route under its route distinguisher: the same
    /// prefix under two is two routes, and it is another as a unicast
    /// route. A label that changes is a change, and so is a next hop,
    /// which a VPN route keeps beside its attributes. While a session
    /// that ended is swept nothing is noted, of what the neighbor sent
    /// nor of its candidate paths, and no table is marked for them.
    #[test]
    fn adj_in_notes_what_changes_of_vpn() {
        use super::super::route::{BgpRibType, VpnNexthop};
        use bgp_packet::{Label, Vpnv4Nexthop, Vpnv6Nexthop};
        use ipnet::IpNet;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let via = |last: u8| {
            VpnNexthop::V4(Vpnv4Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)),
            })
        };
        let via6 = VpnNexthop::V6(Vpnv6Nexthop {
            rd: RouteDistinguisher::default(),
            nhop: Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        });
        let row = |label: u32, nexthop: VpnNexthop| {
            BgpRib::new(
                1,
                Ipv4Addr::new(10, 0, 0, 1),
                BgpRibType::EBGP,
                0,
                0,
                &BgpAttr::default(),
                Some(Label::new(label, 0, true)),
                Some(nexthop),
                false,
            )
        };
        let mut shard = BgpShard::default();
        shard.bmp_received.set_enabled(BmpFamily::VpnV4, true);
        shard.bmp_received.set_enabled(BmpFamily::VpnV6, true);
        crate::bgp::bmp::tables::watch(&mut shard, BmpFamily::VpnV4, false, true);
        crate::bgp::bmp::tables::watch(&mut shard, BmpFamily::VpnV6, false, true);
        let red: RouteDistinguisher = "65000:1".parse().unwrap();
        let blue: RouteDistinguisher = "65000:2".parse().unwrap();
        let prefix = v4("10.1.0.0/16");
        let v6: Ipv6Net = "2001:db8::/32".parse().unwrap();

        // A unicast route is of a family that is not followed here.
        shard.adj_in_add_v4(1, None, prefix, &row(100, via(1)));
        assert!(shard.bmp_received.is_empty(), "a unicast route");

        shard.adj_in_add_v4(1, Some(red), prefix, &row(100, via(1)));
        shard.adj_in_add_v4(1, Some(red), prefix, &row(100, via(1)));
        shard.adj_in_add_v4(1, Some(blue), prefix, &row(200, via(1)));
        shard.adj_in_add_v4(1, Some(red), prefix, &row(101, via(1)));
        shard.adj_in_add_v4(1, Some(red), prefix, &row(101, via(2)));
        shard.adj_in_add_v6vpn(1, red, v6, &row(300, via6.clone()));
        shard.adj_in_add_v6vpn(1, red, v6, &row(300, via6.clone()));
        assert!(shard.adj_in_remove_v4(1, Some(red), prefix, 0).is_some());
        assert!(shard.adj_in_remove_v4(1, Some(red), prefix, 0).is_none());
        assert!(shard.adj_in_remove_v6vpn(1, red, v6, 0).is_some());
        assert!(shard.adj_in_remove_v6vpn(1, red, v6, 0).is_none());
        // The route under the other distinguisher is where it was.
        assert_eq!(shard.adj_in(1).unwrap().v4vpn[&blue].0.len(), 1);
        let noted: Vec<_> = shard
            .bmp_received
            .take()
            .into_iter()
            .map(|change| {
                let label = change.nlri.label().map(|label| label.label);
                let key = (change.nlri.rd(), change.nlri.prefix());
                (change.family, key, label, change.nexthop)
            })
            .collect();
        let nexthop = |last: u8| Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, last)));
        let nexthop6 = Some("2001:db8::1".parse::<IpAddr>().unwrap());
        let (vpn4, vpn6) = (BmpFamily::VpnV4, BmpFamily::VpnV6);
        let in_red = (Some(red), IpNet::V4(prefix));
        let in_blue = (Some(blue), IpNet::V4(prefix));
        let in_red6 = (Some(red), IpNet::V6(v6));
        assert_eq!(
            noted,
            [
                (vpn4, in_red, Some(100), nexthop(1)),
                (vpn4, in_blue, Some(200), nexthop(1)),
                (vpn4, in_red, Some(101), nexthop(1)),
                (vpn4, in_red, Some(101), nexthop(2)),
                (vpn6, in_red6, Some(300), nexthop6),
                (vpn4, in_red, None, None),
                (vpn6, in_red6, None, None),
            ]
        );

        // The sweep of a session that ended: nothing of it is noted.
        shard.adj_in_add_v4(1, Some(red), prefix, &row(100, via(1)));
        shard.update(Some(red), prefix, row(100, via(1)));
        shard.adj_in_add_v6vpn(1, red, v6, &row(300, via6.clone()));
        shard.update_v6vpn(red, v6, row(300, via6.clone()));
        shard.bmp_received.take();
        assert_eq!(shard.bmp_vpn4.touched_candidates.len(), 1);
        assert_eq!(shard.bmp_vpn6.touched_candidates.len(), 1);
        shard.bmp_vpn4.touched_candidates.clear();
        shard.bmp_vpn6.touched_candidates.clear();
        shard.v4vpn.get_mut(&red).unwrap().5.take();
        shard.v6vpn.get_mut(&red).unwrap().5.take();
        assert!(!shard.bmp_adj_in_pause(true));
        shard.adj_in_remove_v4(1, Some(red), prefix, 0);
        shard.remove(Some(red), prefix, 0, 1);
        shard.adj_in_remove_v6vpn(1, red, v6, 0);
        shard.remove_v6vpn(red, v6, 0, 1);
        assert!(shard.bmp_adj_in_pause(false));
        assert!(shard.bmp_received.is_empty());
        assert!(shard.v4vpn[&red].5.is_empty() && shard.v6vpn[&red].5.is_empty());
        assert!(shard.bmp_vpn4.touched_candidates.is_empty());
        assert!(shard.bmp_vpn6.touched_candidates.is_empty());
        // And afterwards it is again.
        shard.update(Some(red), prefix, row(100, via(1)));
        shard.update_v6vpn(red, v6, row(300, via6));
        assert!(!shard.v4vpn[&red].5.is_empty() && !shard.v6vpn[&red].5.is_empty());
        assert_eq!(shard.bmp_vpn4.touched_candidates.len(), 1);
        assert_eq!(shard.bmp_vpn6.touched_candidates.len(), 1);
    }

    /// A pool over a label space, as `Bgp::new` builds the global one.
    fn pool_with_space() -> (SharedLabelSpace, ShardLabelPool) {
        let space = SharedLabelSpace::default();
        let pool = ShardLabelPool::new(LabelChunks::new(
            space.clone(),
            "bgp",
            crate::rib::client::ProtoId::from_raw(0),
        ));
        (space, pool)
    }

    #[test]
    fn label_pool_mints_from_a_chunk_then_dedups() {
        let (space, mut pool) = pool_with_space();
        // The first label takes a 128-label chunk from the label space.
        assert_eq!(pool.label_lu_v4(v4("10.0.0.0/24")), Some(24000));
        assert_eq!(
            space.lock().held_blocks(),
            vec![(LabelBlock::new(24000, 128), "bgp".to_string())]
        );
        // Same prefix → cache hit, same label.
        assert_eq!(pool.label_lu_v4(v4("10.0.0.0/24")), Some(24000));
        // New prefix → next label from the chunk already held.
        assert_eq!(pool.label_lu_v4(v4("10.0.1.0/24")), Some(24001));
        assert_eq!(pool.chunks(), vec![LabelBlock::new(24000, 128)]);
    }

    #[test]
    fn label_pool_and_other_holders_never_collide() {
        let (space, mut pool) = pool_with_space();
        // Another holder (the main task's block, an IGP's chunk) takes
        // labels first; the shard's chunk comes after them.
        let other = space.lock().alloc("isis", 1024).unwrap();
        assert_eq!(other.start, 24000);
        assert_eq!(pool.label_lu_v4(v4("10.0.0.0/24")), Some(25024));
    }

    #[test]
    fn label_pool_free_returns_label_for_reuse() {
        let (_space, mut pool) = pool_with_space();
        let l = pool.label_lu_v4(v4("10.0.0.0/24")).unwrap();
        pool.label_lu_v4(v4("10.0.1.0/24")).unwrap();
        assert_eq!(pool.free_lu_v4(v4("10.0.0.0/24")), Some(l));
        assert_eq!(
            pool.label_lu_v4(v4("10.9.9.0/24")),
            Some(l),
            "freed label reused from the chunk"
        );
    }

    #[test]
    fn label_pool_hands_back_a_drained_chunk() {
        let (_space, mut pool) = pool_with_space();
        let l = pool.label_vpn_v4(RouteDistinguisher::default(), v4("10.0.0.0/24"));
        assert_eq!(l, Some(24000));
        assert!(pool.take_drained().is_empty(), "label in use");
        pool.free_vpn_v4(RouteDistinguisher::default(), v4("10.0.0.0/24"));
        assert_eq!(pool.take_drained(), vec![LabelBlock::new(24000, 128)]);
        assert!(pool.chunks().is_empty());
    }

    #[test]
    fn label_pool_without_space_is_none() {
        let mut pool = ShardLabelPool::default();
        // No label space (pool worker, per-VRF shard) → no label (the
        // caller falls back to advertising the received label).
        assert_eq!(pool.label_lu_v4(v4("10.0.0.0/24")), None);
    }

    #[test]
    fn shard_stores_are_independent() {
        // Two shards intern the same attr into distinct Arcs — the
        // split is per-store dedup, which is exactly why an Arc's
        // validity never depends on which store interned it (so
        // classifying a site to the "wrong" store can't break
        // correctness, only dedup locality / accounting).
        let mut a = BgpShard::default();
        let mut b = BgpShard::default();
        let ra = a.intern(BgpAttr::default());
        let rb = b.intern(BgpAttr::default());
        assert!(!Arc::ptr_eq(&ra, &rb));
        assert_eq!(a.attr_store.len(), 1);
        assert_eq!(b.attr_store.len(), 1);
    }
}
