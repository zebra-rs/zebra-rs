//! Message protocol between the main `Bgp` task and the shard task
//! (RIB sharding plan B.2/B.3), modeled on [`super::super::vrf::msg`].
//!
//! # The split (N=1)
//!
//! Main keeps the peer-dependent work it already does: UPDATE parse,
//! the inbound loop / enforce-first-as / route-reflection checks,
//! inbound policy (`route_apply_policy_in`), NHT registration against
//! the RIB-facing `nexthop_cache`, the advertise fan-out, and FIB
//! install. The shard task owns the data-structure operations it now
//! holds state for — Adj-RIB-In, attribute interning, the sharded
//! Loc-RIB tables, best-path selection, and the per-route label
//! chunks.
//!
//! So a received route flows: main parses + checks + runs policy-in →
//! sends the shard a [`ShardMsg::UpdateV4`] (pre-policy attr for
//! Adj-RIB-In, the post-policy [`decision`] for the Loc-RIB) → the
//! shard stores it and selects best path → replies with a
//! [`ShardOut::BestPathV4`] → main runs NHT / FIB / advertise on the
//! delta. Moving inbound policy itself into the shard (so it
//! parallelises across shards) is deferred to C.1; at N=1 it stays in
//! main, which keeps this step a pure relocation of the table ops.
//!
//! [`decision`]: ShardUpdateV4::decision
//!
//! # Ordering contract (plan §7)
//!
//! One shard, one inbound channel, one outbound channel — so messages
//! from main are processed in send order and `ShardOut` replies are
//! produced in processing order. Main must therefore apply a route's
//! `ShardOut` delta (advertise / FIB / NHT) before it acts on a later
//! message that depends on it, and the shard must not reorder work
//! across the channel. A withdraw for a prefix sent after an announce
//! for the same prefix is processed after it; the per-prefix Loc-RIB
//! state stays consistent because the shard is the single writer.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use bgp_packet::{Ipv4Nlri, Ipv6Nlri, Label, RouteDistinguisher};

use super::super::route::{BgpRib, BgpRibType, EnheNextHop, PolicyDecision, SyncCtx, VpnNexthop};

/// Main → shard. Each variant is one unit of work the shard applies to
/// its owned state; route-bearing variants reply with a [`ShardOut`].
///
/// Only the IPv4 (unicast + VPNv4) reference path is modeled so far;
/// the v6 / labeled-unicast / VPNv6 variants land as their receive
/// paths are rerouted onto the channel (same shape, different NLRI /
/// table).
#[derive(Debug)]
pub enum ShardMsg {
    /// A received IPv4-unicast (`rd = None`) or VPNv4 (`rd = Some`)
    /// route, after main's inbound checks + policy-in. The shard
    /// stores Adj-RIB-In (pre-policy) and the Loc-RIB candidate
    /// (post-policy), runs best-path, and replies with
    /// [`ShardOut::BestPathV4`].
    UpdateV4(ShardUpdateV4),

    /// A batch of IPv4-unicast prefixes from one UPDATE that hash to this
    /// shard, carrying the shared attribute once (RIB sharding RouteBatch
    /// — the per-shard ingest fan-out). The shard processes each NLRI like
    /// an [`Self::UpdateV4`] with `compute_policy`, replying with one
    /// [`ShardOut::BestPathV4`] per NLRI. Sending one batch per shard per
    /// UPDATE instead of one message per prefix collapses 4M futex
    /// wake-ups to ~N and moves the per-prefix attr clone off main onto
    /// the parallel shards.
    RouteBatchV4(ShardRouteBatchV4),

    /// Explicit withdraw of an IPv4 / VPNv4 prefix the peer no longer
    /// advertises (or that failed a re-check). The shard drops the
    /// Adj-RIB-In row (when `rib_in`) and the Loc-RIB row, then replies
    /// with the best-path delta. Dispatched to the owning pool shard for
    /// v4-unicast at N>1; VPNv4 stays on the synchronous shard.
    WithdrawV4 {
        ident: usize,
        rd: Option<RouteDistinguisher>,
        nlri: Ipv4Nlri,
        /// Mirrors `route_ipv4_withdraw`'s `rib_in`: when set the
        /// withdraw came from the peer, so the shard must also drop the
        /// Adj-RIB-In row (else a soft-reconfig replay re-injects the
        /// route). `false` for internal re-evaluations.
        rib_in: bool,
    },

    /// Originate (or, with `withdraw`, retract) a locally-originated
    /// IPv4-unicast prefix at N>1: a `network` statement, or a route
    /// redistributed from `remote_id`'s source. The shard builds the
    /// canonical originated row (typ `Originated`, weight 32768, attr empty
    /// but for `med`) and runs best-path WITHOUT touching Adj-RIB-In — an
    /// originated route is not "received" — replying with
    /// [`ShardOut::BestPathV4`] so the reduce installs the FIB, advertises
    /// it, and mirrors it into main's shard, exactly like a peer route.
    /// (`route_add` and `route_redist_inject` wrote straight to main's shard,
    /// which the pool's session-up `DumpV4` and best-path never see — the
    /// origination bug.) The N=1 path stays synchronous.
    OriginateV4 {
        prefix: ipnet::Ipv4Net,
        /// `0` for `network`, else `Bgp::redist_remote_id` of the source,
        /// so the origins of one prefix coexist.
        remote_id: u32,
        /// The attribute the route is originated with: `None` for
        /// `network`'s empty one; a redistributed route's, after its
        /// `redistribute … policy`, with the metric as MED.
        attr: Option<bgp_packet::BgpAttr>,
        /// Its weight: 32768, unless a `redistribute … policy` set one.
        weight: u32,
        withdraw: bool,
    },

    /// A received IPv6-unicast (`rd = None`) or VPNv6 (`rd = Some`)
    /// route. Unlike v4 there is no inbound-policy stage (the v6
    /// ingest path has none today), so the carried `attr` is final:
    /// the shard stores it in Adj-RIB-In + Loc-RIB and replies with
    /// [`ShardOut::BestPathV6`].
    UpdateV6(ShardUpdateV6),

    /// Withdraw of an IPv6 / VPNv6 prefix.
    #[allow(dead_code)] // reserved: v6 / VPN aren't pooled (synchronous shard at every N)
    WithdrawV6 {
        ident: usize,
        rd: Option<RouteDistinguisher>,
        nlri: Ipv6Nlri,
    },

    /// A received IPv4 / IPv6 Labeled-Unicast (SAFI 4) route. Like v6
    /// there is no inbound policy; additionally the shard mints a
    /// per-prefix *local* label (from its own label chunks) so a
    /// next-hop-self re-advertisement forwards via a swap ILM. Main
    /// has already stamped the MP_REACH next-hop onto `attr`.
    #[allow(dead_code)] // reserved: LU isn't pooled (synchronous shard at every N)
    UpdateLu(ShardUpdateLu),

    /// Withdraw of a Labeled-Unicast prefix (v4 or v6, per `nlri`).
    #[allow(dead_code)] // reserved: LU isn't pooled (synchronous shard at every N)
    WithdrawLu { ident: usize, nlri: LuNlri },

    /// A peer left Established: the shard drops the peer's Adj-RIB-In
    /// slice across every sharded family and replies with a
    /// [`ShardOut::BestPathV4`] per contributed prefix — re-electing
    /// any surviving path (another peer may now win) or signalling a
    /// withdraw (empty winners). Centralizing the sweep here closes the
    /// "new SAFI forgot a route_clean block" bug-class. At N>1
    /// `route_clean` dispatches this to every pool shard so each sweeps
    /// the peer's v4-unicast slice.
    PeerDown { ident: usize },

    /// Re-apply the peer's current inbound policy (the replicated
    /// `in_policy` snapshot) to its stored v4-unicast Adj-RIB-In and
    /// report the best-path deltas — the shard half of
    /// `route_soft_in_peer_table`. At N>1 `apply_soft_in_peer` dispatches
    /// this to every pool shard right after a `PolicyReplace`, so a policy
    /// change (or `clear … soft in`) re-converges the pool-owned Loc-RIB
    /// without the peer re-sending. v4-unicast only; VPNv4 soft-in stays
    /// on the synchronous shard.
    /// `from_client`: the peer's current reflector-client role, re-stamped
    /// on every replayed row (see `BgpRib::from_client`).
    SoftInV4 { ident: usize, from_client: bool },

    /// Render a sharded Loc-RIB table for a `show` command — the
    /// scatter-gather half of the show split. The reply travels on the
    /// request's own oneshot channel, not [`ShardOut`].
    #[allow(dead_code)] // reserved: the sharded show scatter-gather is not yet wired
    Show(crate::config::DisplayRequest),

    /// Replace (or clear, `policy = None`) a peer's inbound policy
    /// snapshot so the shard applies the operator's real route-map /
    /// prefix-list in `compute_policy` instead of default-permit. Pushed
    /// by main whenever the policy actor resolves a peer's inbound policy
    /// ([`crate::bgp::inst::Bgp::shard_replace_in_policy`]); broadcast to
    /// every shard since a peer's prefixes hash across all of them.
    PolicyReplace {
        ident: usize,
        policy: Option<std::sync::Arc<super::InPolicy>>,
    },

    /// Adopt the IPv4-unicast multipath policy (`maximum-paths`,
    /// `maximum-paths-ibgp`, `multipath-relax`) and re-run best-path over
    /// every prefix the shard owns, replying with one
    /// [`ShardOut::MultipathV4`] per prefix whose set changed. Broadcast by
    /// [`crate::bgp::inst::Bgp::multipath_resync`] at N>1: the pool owns
    /// selection there, so the policy main holds never reaches it otherwise.
    MultipathResyncV4 {
        cfg: super::super::route::MultipathCfg,
    },

    /// Re-run best-path for the IPv4-unicast prefixes no tracked next-hop
    /// names (those learned only over RFC 8950 paths), after a MED knob
    /// change, replying with one [`ShardOut::BestPathV4`] per prefix whose
    /// winner moves. Broadcast by
    /// [`crate::bgp::inst::Bgp::bestpath_recompute_all`] at N>1: main finds
    /// the tracked prefixes by their NHT deps and batches them
    /// ([`Self::NexthopReachableBatchV4`]), but these have no dep, and the
    /// pool's tables are the ones selection runs on.
    ReselectUntrackedV4,

    /// Re-evaluate a batch of IPv4-unicast prefixes that share a next-hop,
    /// after what that next-hop resolves to changed — its reachability or
    /// the IGP cost to it (`RibRx::NexthopUpdate`).
    /// All of the next-hop's dependent prefixes hashing to this shard ride
    /// one message (RouteBatch-style) rather than one dispatch per prefix —
    /// collapsing the futex storm when a first-seen next-hop resolves and
    /// releases a whole table's worth of held routes at once. The shard
    /// refreshes each row's gate flag and re-runs best-path WITHOUT
    /// removing it, replying with one [`ShardOut::BestPathV4`] per prefix
    /// so the reduce reconciles the FIB + re-advertises. v4-unicast only —
    /// v6 / LU / VPN re-evals stay on the synchronous shard.
    NexthopReachableBatchV4 {
        nlris: Vec<Ipv4Nlri>,
        nh: IpAddr,
        state: crate::bgp::nht::NexthopState,
    },

    /// A2 step ① — fan a session-up IPv4-unicast dump across the pool.
    /// Broadcast to every shard for one peer; `req_id` correlates the
    /// per-shard acks. Each shard builds + filters + encodes + sends its
    /// own v4-unicast slice directly to the peer from the shared
    /// `Arc<SyncCtx>` (the `&Peer`-free egress snapshot — step ②), parking
    /// on the Tier-1b gauge, then replies with [`ShardOut::DumpDoneV4`].
    /// Main counts the N acks (a per-`req_id` barrier) and emits EoR on the
    /// last (step ③/④). The shard handler is a stub ack at step ①.
    /// v4-unicast only; N=1 uses the resumable cursor, not this.
    DumpV4 {
        req_id: u64,
        ctx: std::sync::Arc<SyncCtx>,
        params: DumpParamsV4,
    },

    /// A2 ⑤ — scatter-gather one peer's IPv4-unicast Adj-RIB-In for a
    /// `show … received-routes` at N>1, where the authoritative adj_in
    /// lives in the pool shards (not main's Loc-RIB mirror). Each shard
    /// replies on the request's own oneshot with its slice of peer
    /// `ident`'s received v4 routes (one `(prefix, paths)` per prefix it
    /// owns); main merges the N replies and renders. Read-only, so it
    /// returns no [`ShardOut`].
    DumpAdjInV4 {
        ident: usize,
        reply: tokio::sync::oneshot::Sender<Vec<(ipnet::Ipv4Net, Vec<BgpRib>)>>,
    },

    /// Count-only scatter for `show bgp [ipv4] summary` at N>1: each shard
    /// replies with `{peer ident → its IPv4-unicast Adj-RIB-In prefix count}`
    /// over the prefixes it owns; main sums across shards for each peer's
    /// PfxRcd column. Counts only — no prefixes or attributes cross the
    /// channel (unlike [`Self::DumpAdjInV4`]), since the summary prints just
    /// the number. Read-only, returns no [`ShardOut`].
    CountAdjInV4All {
        reply: tokio::sync::oneshot::Sender<std::collections::BTreeMap<usize, usize>>,
    },

    /// `maximum-prefix` barrier: answered with this shard's counts once
    /// everything main sent it earlier has been processed. Main checks the
    /// limit against the sums, a consistent cut: no shard's count can include
    /// a withdraw or an add from past the barrier.
    MaxPrefixBarrierV4 { ident: usize, seq: u64 },

    /// The validation database the shard gives received IPv4 unicast
    /// routes their origin validation state from (`bgp/rpki.rs`). A pool
    /// worker starts without one and finds every route not-found; main
    /// broadcasts this when the instance is attached to the RPKI task.
    RpkiAttach(super::super::rpki::RpkiView),

    /// VRPs changed: look again at the shard's IPv4 unicast Adj-RIB-In
    /// rows to a prefix inside one of `within`, or at all of them for
    /// `None`. A row whose state changed is answered with
    /// [`ShardOut::RpkiReplayV4`] when a policy can tell — its
    /// neighbor's inbound policy has a `match rpki`, or `replay_all`
    /// says an outbound policy of the family has — and with
    /// [`ShardOut::RpkiStateV4`] otherwise. Broadcast at N>1.
    RpkiRevalidateV4 {
        within: Option<std::sync::Arc<[ipnet::Ipv4Net]>>,
        replay_all: bool,
    },

    /// ASPA records changed: verify again the AS_PATH of the shard's
    /// IPv4 unicast Adj-RIB-In rows of `neighbors` — the neighbors whose
    /// routes are verified, each with what the procedure needs of it,
    /// which the shard does not hold — when the path has one of
    /// `customers`, or of all their rows for `None`. Answered as a
    /// [`Self::RpkiRevalidateV4`] is, with `match aspa` in the place of
    /// `match rpki`. Broadcast at N>1.
    AspaReverifyV4 {
        neighbors: std::sync::Arc<[(usize, crate::rpki::AspaNeighbor)]>,
        customers: Option<std::sync::Arc<[u32]>>,
        replay_all: bool,
    },

    /// Receive `update` again — the route of an Adj-RIB-In row main was
    /// handed by [`ShardOut::RpkiReplayV4`], with its next hop tracked
    /// and resolved — provided the row is still the one handed over:
    /// its attribute is `expect`. If the neighbor has sent the prefix
    /// again or withdrawn it since, nothing is done. Answered like an
    /// [`Self::UpdateV4`].
    RpkiReplayV4 {
        expect: std::sync::Arc<bgp_packet::BgpAttr>,
        update: ShardUpdateV4,
    },

    /// BMP: note what changes in the IPv4 unicast Adj-RIBs-In from here
    /// on, as run `run`, or — `None` — stop and forget what was noted. A
    /// pool worker hands what it noted over with each answer, as
    /// [`ShardOut::BmpReceivedV4`], under the run it was told. Broadcast
    /// at N>1 when a BMP target is first shown what was received of
    /// IPv4, and when none is any more.
    BmpReceivedV4 { run: Option<u32> },

    /// BMP: a Peer Up is out for neighbor `ident`, under `epoch`.
    /// Broadcast at N>1 before anything the session sends is dispatched,
    /// so a worker's inbox has it between the routes of the neighbor's
    /// last session and those of this one; [`Self::PeerDown`] forgets it.
    /// What a worker notes of the neighbor's Adj-RIB-In for BMP carries
    /// the epoch it holds, and the main task drops what is of a session
    /// that is over.
    BmpPeer { ident: usize, epoch: u32 },

    /// BMP: the next chunk of neighbor `ident`'s IPv4 unicast Adj-RIB-In
    /// on this shard — up to `max` prefixes after `after` — for the
    /// initial dump of the session `session` of target `target`.
    /// Answered with [`ShardOut::BmpAdjInV4`] among the shard's results,
    /// not on a channel of its own: a chunk and a change of the same
    /// prefix then reach the main task in the order the shard had them.
    BmpAdjInV4 {
        target: u64,
        session: u64,
        ident: usize,
        after: Option<ipnet::Ipv4Net>,
        max: usize,
    },

    /// BMP: a round of Statistics Reports asks how many routes this
    /// shard holds of each neighbor's IPv4 unicast Adj-RIB-In. `add_path`
    /// are the neighbors that send path identifiers, whose paths are
    /// counted and not their prefixes. Answered with
    /// [`ShardOut::BmpStatsV4`] among the shard's results, once by every
    /// shard: the round waits for all of them.
    BmpStatsV4 { round: u64, add_path: Vec<usize> },

    /// Tear the shard task down; its event loop exits on the next
    /// iteration. Used at daemon shutdown.
    Shutdown,
}

/// Per-dump egress params a [`ShardMsg::DumpV4`] carries — the peer-derived
/// inputs a shard can't reconstruct without the `Peer`, resolved on main in
/// `broadcast_dump_v4`: AddPath-send, the LLGR capability (for the
/// stale-route gate, RFC 9494 §4.3), the RFC 8950 extended next-hop
/// (`Missing` holds the sends back: the rows are still reported, recorded on
/// main and sent once the link-local is reported — review finding #29), and
/// the Tier-1b egress high-water
/// mark the shard parks against. All `Copy`, so the broadcast closure
/// stamps each shard's message cheaply.
#[derive(Debug, Clone, Copy)]
pub struct DumpParamsV4 {
    pub add_path: bool,
    pub llgr_v4: bool,
    pub enhe: EnheNextHop,
    pub egress_high_water: usize,
}

/// Payload of [`ShardMsg::UpdateV4`]. Mirrors the arguments of
/// `route_ipv4_update` minus the parts main computed before sending
/// (the peer checks) — `attr` is the pre-policy attribute for
/// Adj-RIB-In; `decision` is the post-policy result (`None` = inbound
/// policy denied the route, so the shard withdraws any prior Loc-RIB
/// entry). Attributes travel by value; the shard interns them into its
/// own [`super::BgpShard::attr_store`].
#[derive(Debug)]
pub struct ShardUpdateV4 {
    pub ident: usize,
    pub rd: Option<RouteDistinguisher>,
    pub nlri: Ipv4Nlri,
    pub peer_router_id: Ipv4Addr,
    pub typ: BgpRibType,
    /// Learned from a route-reflector client (see `BgpRib::from_client`).
    pub from_client: bool,
    /// The address of the peer the route came from (see
    /// `BgpRib::peer_addr`).
    pub peer_addr: Option<std::net::IpAddr>,
    pub attr: bgp_packet::BgpAttr,
    pub label: Option<Label>,
    pub nexthop: Option<VpnNexthop>,
    pub enhe_egress: Option<(std::net::Ipv6Addr, u32)>,
    pub stale: bool,
    /// Next-hop reachability main resolved via NHT before sending (it
    /// owns `nexthop_cache`); the shard gates the Loc-RIB row with it
    /// before best-path. `true` when main has no NHT view (matches
    /// `BgpRib::new`'s default).
    pub nexthop_reachable: bool,
    /// The IGP cost to the next-hop main resolved with it (see
    /// `BgpRib::igp_metric`); 0 when main has no NHT view.
    pub igp_metric: u32,
    /// Inter-AS Option AB: main computed (against its VRF-import view)
    /// that an `inter-as-hybrid` VRF imports this VPNv4 route, so the
    /// shard marks the Loc-RIB row transit-only. Always `false` for
    /// unicast (`rd = None`).
    pub vrf_transit_only: bool,
    pub decision: Option<PolicyDecision>,
    /// RIB sharding Phase C: when `true`, the shard applies inbound policy
    /// itself (on `attr`) instead of using `decision` — moving the policy
    /// walk off the main task into the parallel shard. Set by the N>1
    /// ingest; `false` on the synchronous (N=1) path, where main already
    /// computed `decision`.
    pub compute_policy: bool,
    /// What the verification of the AS_PATH against the ASPA records
    /// came to. Main's to give, since the shard does not know who the
    /// neighbor is; the shard stores it on the row beside the origin
    /// validation state it finds itself. Unverified for VPNv4.
    pub aspa: crate::rpki::AspaState,
    /// What the neighbor's RFC 8097 community said, when it has `rpki
    /// accept-state-community` (`bgp::rpki::signalled`). Main's to give
    /// for the same reason.
    pub signalled: Option<crate::rpki::RpkiState>,
}

/// Payload of [`ShardMsg::RouteBatchV4`]: the IPv4-unicast NLRIs from one
/// UPDATE that hash to a single shard, plus the attribute they share
/// (cloned once per shard, not per prefix). The shard expands each NLRI
/// into the same work an [`ShardUpdateV4`] with `compute_policy` does.
#[derive(Debug)]
pub struct ShardRouteBatchV4 {
    pub ident: usize,
    pub peer_router_id: Ipv4Addr,
    pub typ: BgpRibType,
    /// Learned from a route-reflector client (see `BgpRib::from_client`).
    pub from_client: bool,
    /// The address of the peer the route came from (see
    /// `BgpRib::peer_addr`).
    pub peer_addr: Option<std::net::IpAddr>,
    pub attr: bgp_packet::BgpAttr,
    pub nlris: Vec<Ipv4Nlri>,
    pub enhe_egress: Option<(std::net::Ipv6Addr, u32)>,
    pub stale: bool,
    pub nexthop_reachable: bool,
    /// See [`ShardUpdateV4::igp_metric`].
    pub igp_metric: u32,
    pub compute_policy: bool,
    /// See [`ShardUpdateV4::aspa`]: one outcome for the UPDATE.
    pub aspa: crate::rpki::AspaState,
    /// See [`ShardUpdateV4::signalled`].
    pub signalled: Option<crate::rpki::RpkiState>,
}

/// Payload of [`ShardMsg::UpdateV6`]. Mirrors [`ShardUpdateV4`]: `attr`
/// is the pre-policy attribute for Adj-RIB-In; `decision` is the
/// post-policy result (`None` = inbound policy denied the route, so the
/// shard withdraws any prior Loc-RIB entry).
#[derive(Debug)]
pub struct ShardUpdateV6 {
    pub ident: usize,
    pub rd: Option<RouteDistinguisher>,
    pub nlri: Ipv6Nlri,
    pub peer_router_id: Ipv4Addr,
    pub typ: BgpRibType,
    /// Learned from a route-reflector client (see `BgpRib::from_client`).
    pub from_client: bool,
    /// The address of the peer the route came from (see
    /// `BgpRib::peer_addr`).
    pub peer_addr: Option<std::net::IpAddr>,
    pub attr: bgp_packet::BgpAttr,
    /// VPNv6 service label (`None` for plain v6 unicast).
    pub label: Option<Label>,
    pub nexthop: Option<VpnNexthop>,
    /// Link-local next-hop plus the receiving ifindex for plain v6
    /// unicast (see `BgpRib::enhe_egress`). `None` otherwise.
    pub enhe_egress: Option<(std::net::Ipv6Addr, u32)>,
    pub stale: bool,
    /// See [`ShardUpdateV4::nexthop_reachable`].
    pub nexthop_reachable: bool,
    /// See [`ShardUpdateV4::igp_metric`].
    pub igp_metric: u32,
    /// Inter-AS Option AB for VPNv6 (see [`ShardUpdateV4::vrf_transit_only`]).
    pub vrf_transit_only: bool,
    pub decision: Option<PolicyDecision>,
    /// The origin validation state and the outcome of the AS_PATH
    /// verification main gave the route before it ran the inbound
    /// policy that made `decision`; the shard stores them on the row.
    /// Not-found and unverified for VPNv6, which is not looked at.
    pub rpki: crate::rpki::Validity,
}

/// IPv4-or-IPv6 Labeled-Unicast NLRI — lets one `UpdateLu` /
/// `WithdrawLu` / `BestPathLu` cover both LU families.
#[derive(Debug, Clone)]
pub enum LuNlri {
    V4(Ipv4Nlri),
    V6(Ipv6Nlri),
}

impl LuNlri {
    /// The NLRI's AddPath / remote path id (the `BgpRib::remote_id`).
    pub fn id(&self) -> u32 {
        match self {
            LuNlri::V4(n) => n.id,
            LuNlri::V6(n) => n.id,
        }
    }
}

/// Payload of [`ShardMsg::UpdateLu`]. `attr` is final (LU has no
/// inbound policy) with the MP_REACH next-hop already stamped by main;
/// `received_label` is the label the peer advertised (stored on the
/// row), distinct from the local label the shard mints.
#[derive(Debug)]
pub struct ShardUpdateLu {
    pub ident: usize,
    pub nlri: LuNlri,
    pub peer_router_id: Ipv4Addr,
    pub typ: BgpRibType,
    /// Learned from a route-reflector client (see `BgpRib::from_client`).
    pub from_client: bool,
    /// The address of the peer the route came from (see
    /// `BgpRib::peer_addr`).
    pub peer_addr: Option<std::net::IpAddr>,
    pub attr: bgp_packet::BgpAttr,
    pub received_label: Label,
    pub stale: bool,
    /// See [`ShardUpdateV4::nexthop_reachable`].
    pub nexthop_reachable: bool,
    /// See [`ShardUpdateV4::igp_metric`].
    pub igp_metric: u32,
}

/// Shard → main. The result of applying a [`ShardMsg`]: the best-path
/// delta main needs to drive NHT, FIB install, and the advertise
/// fan-out. Attributes ride as `Arc<BgpAttr>` inside [`BgpRib`] — an
/// `Arc` is `Send`, so it crosses the channel without a re-intern.
#[derive(Debug)]
pub enum ShardOut {
    /// An IPv4-unicast row went into the Loc-RIB with a next hop other
    /// than the received one (inbound policy set it), which main does
    /// not track: main stamped the row with the received next hop's
    /// state, so the shard put it in pending instead. Main tracks `nh`
    /// for `prefix`, and re-evaluates the prefix with its state when the
    /// RIB has already resolved it (a first registration waits for the
    /// RIB's answer, as a received next hop does). Comes after the
    /// prefix's [`ShardOut::BestPathV4`].
    TrackNexthopV4 { prefix: ipnet::Ipv4Net, nh: IpAddr },

    /// Main tracked `nh`, the received next hop of an IPv4-unicast route
    /// to `prefix`, and inbound policy denied the route or set another
    /// next hop: no path of the prefix uses `nh` now. Main drops the
    /// prefix from the routes that depend on `nh` (the RIB registration
    /// stays).
    /// Only the inline shard sends it ([`ShardNht`]). Comes after the
    /// prefix's [`ShardOut::BestPathV4`], if there is one.
    ///
    /// [`ShardNht`]: super::ShardNht
    ReleaseNexthopV4 { prefix: ipnet::Ipv4Net, nh: IpAddr },

    /// Answer to a [`ShardMsg::MaxPrefixBarrierV4`]: the peer's accepted paths
    /// and Adj-RIB-In prefixes on this shard.
    MaxPrefixBarrierV4 {
        ident: usize,
        seq: u64,
        accepted: usize,
        received: usize,
    },

    /// Best-path outcome for an IPv4 / VPNv4 prefix after an
    /// [`ShardMsg::UpdateV4`], [`ShardMsg::WithdrawV4`], or a
    /// [`ShardMsg::PeerDown`] sweep. `selected` are the new winners
    /// (empty ⇒ the prefix is gone — main withdraws); `replaced` are
    /// the rows displaced, for NHT untrack.
    BestPathV4 {
        ident: usize,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv4Nlri,
        selected: Vec<BgpRib>,
        replaced: Vec<BgpRib>,
        /// The row just added to the Loc-RIB, with its assigned
        /// `local_id` — `Some` on an accepted update, `None` on a
        /// withdraw / policy-deny. AddPath advertises this specific
        /// path (best or not); a `None` with non-empty `replaced` is a
        /// path removal that AddPath peers must be withdrawn from.
        added: Option<BgpRib>,
        /// Distinct BGP next-hops still in use by surviving candidates
        /// after the update — read by main's NHT untrack so it doesn't
        /// release a next-hop another path still needs. Computed by the
        /// shard (it owns the Loc-RIB) since main can't see the table.
        survivor_nexthops: BTreeSet<IpAddr>,
        /// The candidates whose next-hop reachability a
        /// [`ShardMsg::NexthopReachableBatchV4`] just flipped, as they now
        /// are (empty otherwise). AddPath peers hold every candidate, so
        /// main re-runs the AddPath advertise for each (review finding
        /// #23) and refreshes its read replica.
        nexthop_flipped: Vec<BgpRib>,
        /// The candidates whose next-hop state (reachability or IGP cost)
        /// a [`ShardMsg::NexthopReachableBatchV4`] just set, as they now
        /// are: a superset of `nexthop_flipped`. Main's read replica (N>1)
        /// copies them; a change of cost alone re-advertises nothing.
        refreshed: Vec<BgpRib>,
    },

    /// IPv6 / VPNv6 counterpart of [`Self::BestPathV4`].
    BestPathV6 {
        // Symmetric with `BestPathV4.ident`; the v6 reduce derives
        // split-horizon from the surviving path, so it isn't read here.
        #[allow(dead_code)]
        ident: usize,
        rd: Option<RouteDistinguisher>,
        prefix: Ipv6Nlri,
        selected: Vec<BgpRib>,
        replaced: Vec<BgpRib>,
        /// VPNv6 AddPath: the just-updated candidate path with its
        /// allocated `local_id`, advertised as one of several paths
        /// (independent of whether it won best-path). `None` for
        /// v6-unicast and for withdraw / peer-down deltas.
        added: Option<BgpRib>,
        survivor_nexthops: BTreeSet<IpAddr>,
    },

    /// The selection for an IPv4-unicast prefix re-run after a
    /// [`ShardMsg::MultipathResyncV4`]. The multipath policy changes the
    /// installed set, never the winner, so main installs `selected` and
    /// advertises nothing — as `multipath_resync` does at N=1.
    MultipathV4 {
        prefix: ipnet::Ipv4Net,
        selected: Vec<BgpRib>,
    },

    /// Labeled-Unicast (v4 or v6, per `prefix`) best-path delta.
    /// Constructed by `handle_update_lu` but not yet consumed — LU runs the
    /// synchronous-shard path, so the reduce reads BestPathV4/V6, not this.
    /// Reserved for when LU dispatches through the pool.
    #[allow(dead_code)]
    BestPathLu {
        ident: usize,
        prefix: LuNlri,
        selected: Vec<BgpRib>,
        replaced: Vec<BgpRib>,
        survivor_nexthops: BTreeSet<IpAddr>,
    },

    /// One shard's acknowledgement that it finished its slice of a
    /// [`ShardMsg::DumpV4`] for peer `ident`. `sent` is the number of
    /// UPDATEs this shard enqueued; `advertised` are the `(nlri, rib)`
    /// rows it sent — main records them into the peer's Adj-RIB-Out (step
    /// ③) so a later withdraw reaches a peer that learned the prefix via
    /// this dump. Main also decrements the `req_id`'s outstanding-ack
    /// count and, on the last ack, emits EoR (step ③/④). The rows carry
    /// the post-policy attr interned in the *shard's* store; main records
    /// them as-is (adj_out's withdraw gate is presence-keyed, so the Arc
    /// identity only costs an occasional duplicate UPDATE if the
    /// event-driven path races the dump — never correctness).
    DumpDoneV4 {
        req_id: u64,
        ident: usize,
        sent: usize,
        advertised: Vec<(Ipv4Nlri, BgpRib)>,
    },

    /// From a [`ShardMsg::RpkiRevalidateV4`]: the validation state of
    /// this Adj-RIB-In row changed and a policy can tell. `row` is the
    /// stored row as it now is, state included. Main tracks and resolves
    /// its next hop and sends the route back as a
    /// [`ShardMsg::RpkiReplayV4`], to be received again.
    RpkiReplayV4 {
        ident: usize,
        nlri: Ipv4Nlri,
        row: BgpRib,
    },

    /// From a [`ShardMsg::RpkiRevalidateV4`] or a
    /// [`ShardMsg::AspaReverifyV4`]: the states of the Loc-RIB row of
    /// `prefix` from neighbor `ident`, path-id `id`, are now `state`,
    /// and no policy looks at the one that changed. The shard has
    /// updated its row; at N>1 main does the same on its read replica.
    RpkiStateV4 {
        prefix: ipnet::Ipv4Net,
        ident: usize,
        id: u32,
        state: crate::rpki::Validity,
    },

    /// BMP: what the message just handled changed in the shard's IPv4
    /// unicast Adj-RIBs-In, in order, each change with the epoch the
    /// shard knows its neighbor by ([`ShardMsg::BmpPeer`]). Put at the
    /// end of a pool worker's answer while it is told to note them
    /// ([`ShardMsg::BmpReceivedV4`]), under the run it was told: what is
    /// of a run that ended is not the main task's to report — the tables
    /// changed unnoted since.
    BmpReceivedV4 {
        run: u32,
        changes: Vec<crate::bgp::bmp::adj_rib_in::Received>,
    },

    /// Answer to a [`ShardMsg::BmpAdjInV4`]: `rows` are the prefixes
    /// asked for with the paths the neighbor sent for each, and `done`
    /// says the shard has none after them.
    BmpAdjInV4 {
        target: u64,
        session: u64,
        ident: usize,
        rows: Vec<(ipnet::Ipv4Net, Vec<BgpRib>)>,
        done: bool,
    },

    /// Answer to a [`ShardMsg::BmpStatsV4`]: for every neighbor the
    /// shard was told a Peer Up of ([`ShardMsg::BmpPeer`]), that Peer
    /// Up and the routes of the neighbor's IPv4 unicast Adj-RIB-In the
    /// shard holds — zero of a neighbor that has sent it none.
    BmpStatsV4 {
        round: u64,
        counts: Vec<crate::bgp::bmp::stats::WorkerCount>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> Ipv4Nlri {
        Ipv4Nlri {
            id: 0,
            prefix: s.parse().unwrap(),
        }
    }

    #[test]
    fn update_v4_carries_pre_and_post_policy() {
        // A permitted route: pre-policy attr for Adj-RIB-In + a
        // post-policy decision for the Loc-RIB.
        let msg = ShardMsg::UpdateV4(ShardUpdateV4 {
            ident: 3,
            rd: None,
            nlri: v4("10.0.0.0/24"),
            peer_router_id: Ipv4Addr::new(10, 0, 0, 1),
            typ: BgpRibType::EBGP,
            from_client: false,
            peer_addr: None,
            attr: bgp_packet::BgpAttr::default(),
            label: None,
            nexthop: None,
            enhe_egress: None,
            stale: false,
            nexthop_reachable: true,
            igp_metric: 0,
            vrf_transit_only: false,
            decision: Some(PolicyDecision {
                attr: bgp_packet::BgpAttr::default(),
                weight: 100,
                tag: 0,
            }),
            compute_policy: false,
            aspa: crate::rpki::AspaState::Unverified,
            signalled: None,
        });
        match msg {
            ShardMsg::UpdateV4(u) => {
                assert_eq!(u.ident, 3);
                assert!(u.decision.is_some(), "permitted route keeps a decision");
            }
            _ => panic!("wrong variant"),
        }
    }

    #[test]
    fn peer_down_and_shutdown_are_control() {
        // Control variants carry no route payload.
        assert!(matches!(
            ShardMsg::PeerDown { ident: 1 },
            ShardMsg::PeerDown { .. }
        ));
        assert!(matches!(ShardMsg::Shutdown, ShardMsg::Shutdown));
    }

    #[test]
    fn best_path_v4_delta_separates_winners_from_displaced() {
        let out = ShardOut::BestPathV4 {
            ident: 2,
            rd: None,
            prefix: v4("10.0.0.0/24"),
            selected: vec![],
            replaced: vec![],
            added: None,
            survivor_nexthops: BTreeSet::new(),
            nexthop_flipped: Vec::new(),
            refreshed: Vec::new(),
        };
        let ShardOut::BestPathV4 { selected, .. } = out else {
            panic!("expected BestPathV4");
        };
        assert!(selected.is_empty(), "empty winners ⇒ withdraw");
    }
}
