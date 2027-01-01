use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Display;
use std::net::Ipv4Addr;

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use isis_packet::*;
use prefix_trie::PrefixMap;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::isis_bfd_trace;
use crate::isis_event_trace;
use crate::rib::{
    Block, Locator, LocatorBehavior, RibSrRx, Sid, SidAllocationType, SidBehavior, SidContext,
    SidOwner,
};

use crate::config::{DisplayRequest, ShowChannel};
use crate::context::{Task, Timer, TimerType};
use crate::isis::tracing::IsisTracing;
use crate::isis::{ifsm, lsdb};
use crate::rib::api::RibRx;
use crate::rib::{self, MacAddr};
use crate::spf;
use crate::spf::ilm_hold::IlmHold;
use crate::{
    config::{
        Args, CommandPath, ConfigChannel, ConfigOp, ConfigRequest, RibSubscriber,
        path_from_command, vrf_config_split,
    },
    context::ProtoContext,
};

use super::config::{IsisConfig, MtId};
use super::flood;
use super::graph::{LspMap, ReachMapV4, ReachMapV6};
use super::ifsm::{csnp_timer, has_level};
use super::link::{Afis, CircuitIdMap, IsisLinks, LinkTop};
use super::lsdb::insert_self_originate;
use super::lsp::{
    TlvKey, dis_generate, lsp_emit, lsp_generate, resolve_dis_ifindex, target_block_name,
    target_locator_name,
};
use super::nfsm::{bfd_held_timer, nbr_hold_timer_expire};
use super::rib::{
    RetainEntry, SpfIlm, SpfRoute, V4, V6, apply_spf_result, build_spf_input, compute_spf,
    egress_retention_expire, update_self_sid_ilm,
};
use super::srlg::{SrlgGroup, SrlgGroupBuilder};
use super::srmpls::IsisLabelMap;
use super::{
    Hostname, IfsmEvent, Lsdb, LsdbEvent, NfsmEvent, NfsmState, csnp_send, srm_set_for_all_lsp,
};
use super::{Level, Levels, process_packet};
use crate::rib::label_space::LocalLabelPool;
use crate::throttle::Throttle;

pub type Callback = fn(&mut Isis, Args, ConfigOp) -> Option<()>;
pub type ShowCallback = fn(&Isis, Args, bool) -> std::result::Result<String, std::fmt::Error>;

pub type MsgSender = UnboundedSender<Message>;

/// RFC 5306 §3.1 T1 cadence — retransmit IIH+RR every 3s while
/// restarting. Default per RFC; not currently operator-tunable
/// (a YANG knob can be added if interop bench shows operators
/// want a longer/shorter cycle).
const T1_RETRANSMIT_SECS: u64 = 3;

/// Build the T1 retransmit timer. Pulled out so both the
/// operator-staged (`gr_restart_begin`) and checkpoint-load
/// (`gr_restart_load_checkpoint`) paths arm it identically.
fn arm_t1_timer(tx: &UnboundedSender<Message>) -> crate::context::Timer {
    let tx = tx.clone();
    crate::context::Timer::repeat(T1_RETRANSMIT_SECS, move || {
        let tx = tx.clone();
        async move {
            let _ = tx.send(Message::GrT1Tick);
        }
    })
}

/// In-progress RFC 5306 restart state. `Some` between
/// `clear isis graceful-restart begin` and either `abort`, the
/// `restarter-enabled` knob flipping off, or the successful
/// exit-restart completion.
#[derive(Debug)]
pub struct RestartingState {
    /// Wall-clock at restart start. Used by the checkpoint
    /// freshness check and T3 to bound how long the restart can
    /// take.
    pub started_at: std::time::SystemTime,
    /// Grace period requested at restart begin (seconds). Carried
    /// in the Restart TLV's `Remaining Time` field so helpers can
    /// seed their T3 from a meaningful value.
    pub grace_period_secs: u32,
    /// One-shot timer that ends the restart phase. Parked here so
    /// its Drop doesn't cancel the wakeup before it fires. Two
    /// concrete uses:
    ///
    /// - **commit-exit**: `gr_restart_commit` arms a
    ///   `Timer::once_ms(DRAIN_MS)` that fires `GrRestartExit` to
    ///   run `std::process::exit(0)` once the IIH+RR drain
    ///   completes.
    /// - **load-checkpoint auto-abort**:
    ///   `gr_restart_load_checkpoint` arms a
    ///   `Timer::once(remaining_secs)` that fires `GrRestartAbort`
    ///   when the grace window expires without the exit-success
    ///   path firing first.
    ///
    /// `None` outside both windows.
    pub abort_timer: Option<crate::context::Timer>,
    /// Exit-success driver. At load time
    /// (`gr_restart_load_checkpoint`) this is populated with the
    /// sys-ids of every adjacency the checkpoint recorded. Each
    /// post-restart NFSM Up transition (`Message::GrNeighborUp`)
    /// removes the matching entry; the set going from non-empty
    /// to empty as a result of that removal triggers
    /// `gr_restart_exit_success`.
    ///
    /// Empty when no checkpoint was loaded (operator-staged
    /// `begin` / `commit` flows) — the GrNeighborUp removal
    /// returns `false` for an entry that wasn't there, so the
    /// success path never fires. Operator restarts always end via
    /// `abort` or `commit`+exit, not the success path.
    pub pending_neighbors: std::collections::BTreeSet<IsisSysId>,
    /// LSDB timers that fired during the restart. Each fires once, so
    /// dropping the event would leave an LSP without a refresh or an
    /// end of life for good: `gr_restart_end` sends them again.
    pub deferred_lsdb: Vec<(LsdbEvent, Level, IsisLspId)>,
    /// RFC 5306 §3.1 T1 retransmit timer — repeats every 3s while
    /// restarting, fires `Message::GrT1Tick` which kicks
    /// `HelloOriginate` on every link. Speeds up the
    /// helper-acknowledgement loop versus the normal
    /// hello_interval (default 10s). Auto-cancelled when
    /// `RestartingState` drops (Timer Drop). `allow(dead_code)`
    /// because the field is never accessed post-construction — it
    /// exists solely to bind the Timer's lifetime to the restart
    /// window; the wakeup arrives via the channel into `process_msg`,
    /// not via this field.
    #[allow(dead_code)]
    pub t1_timer: Option<crate::context::Timer>,
}

/// One Flexible Algorithm computed in MT 2.
#[derive(Debug, Default)]
pub struct Mt2FlexAlgo {
    pub graph: Option<spf::Graph>,
    pub spf: Option<BTreeMap<usize, spf::Path>>,
}

pub struct Isis {
    pub tx: UnboundedSender<Message>,
    pub rx: UnboundedReceiver<Message>,
    pub cm: ConfigChannel,
    pub callbacks: HashMap<String, Callback>,
    pub ctx: ProtoContext,
    pub rib_rx: UnboundedReceiver<RibRx>,
    pub links: IsisLinks,

    /// Interface-name -> circuit-id reservations (`1..=255`). Allocated
    /// when IS-IS is enabled on an interface, released when it is
    /// disabled, read by `dis_becoming` to name the pseudonode LSP.
    pub circuit_ids: CircuitIdMap,

    /// Durable per-interface configuration, keyed by interface name:
    /// every `interface <name> …` Set/Delete line in commit order
    /// (mirrors OSPF's `interface_config_log`).
    ///
    /// `IsisLink` is operational state keyed by ifindex — dropped on
    /// `LinkDel`, rebuilt on `LinkAdd` — and the interface callbacks
    /// resolve their link by name and drop the line when it is
    /// missing. Intent must outlive the link: a per-VRF child
    /// subscribes to the RIB while the kernel may still be moving the
    /// interface into the VRF (so its initial link dump lacks the
    /// interface its replayed config names), an interface can be
    /// created after its config, re-created under a new ifindex, or
    /// cross a VRF boundary as a `LinkDel` + `LinkAdd` pair. The log
    /// is replayed into every fresh link from `link_add`.
    pub interface_config_log: BTreeMap<String, Vec<(Vec<CommandPath>, ConfigOp)>>,
    /// Set while `replay_interface_config` feeds logged lines back
    /// through `process_cm_msg`, so they are applied without being
    /// recorded a second time.
    interface_config_replaying: bool,
    pub show: ShowChannel,
    pub show_cb: HashMap<String, ShowCallback>,
    pub config: IsisConfig,

    /// In-progress RFC 5306 restart, if any. `None` outside a
    /// staged restart. Read by the IIH send path to attach RR=1 to
    /// outbound Hellos, and by the LSP refresh dispatcher to
    /// suppress seq bumps mid-restart (RFC 5306 §3.1 forbids
    /// re-originating at higher seq during restart — would trip
    /// helpers' MaxSeqAdvance recovery).
    pub restarting: Option<RestartingState>,

    /// RFC 5306 §3.1 exit-failure overload: set when `gr_restart_
    /// expire` fired before exit-success completed. While true,
    /// `lsp_generate` builds self-LSPs with `IsisLspTypes.ol_bits =
    /// true`, telling the rest of the IS-IS network that we should
    /// be used only as a transit-of-last-resort. Cleared 30s later
    /// by `Message::ClearOverload` which re-originates without OL.
    pub overloaded: bool,

    /// Parks the `Timer::once(30, …)` armed by `gr_restart_expire`
    /// so its Drop doesn't cancel the wakeup before it fires.
    /// `None` outside the post-expire overload window.
    pub overload_clear_timer: Option<crate::context::Timer>,

    /// Flex-Algorithm (RFC 9350) configuration tree, keyed by the
    /// numeric algorithm identifier (128..=255). Owns its own
    /// pending-cache → commit pipeline mirroring the static-route
    /// config builder in rib/static/config.rs.
    /// RFC 9666 Area Proxy runtime state: Area Leader election result,
    /// readiness census, and the Proxy System ID in force. Recomputed
    /// by `area_proxy::refresh` after SPF completion, LSDB expiry, and
    /// area-proxy config changes.
    pub area_proxy: super::area_proxy::AreaProxy,

    pub flex_algo: super::flex_algo::FlexAlgoConfig,
    /// Affinity (admin-group) name table local to this IS-IS instance,
    /// from /affinity-map. Resolves the per-link `affinity`
    /// leaf-list names into 256-bit Extended Admin Group bit positions
    /// (RFC 7308) at LSP-build time.
    pub affinity_map: super::affinity_map::AffinityMap,
    pub tracing: IsisTracing,
    pub lsdb: Levels<Lsdb>,
    pub lsp_map: Levels<LspMap>,
    pub reach_map: Levels<Afis<ReachMapV4>>,
    pub reach_map_v6: Levels<ReachMapV6>,

    /// MT 2 (IPv6 unicast) IPv6 reach indexed per peer. Populated from
    /// TLV 237 entries with mt=2. Kept separate from reach_map_v6 so
    /// the strict per-topology RIB build can pull MT 2's view
    /// without mixing it with legacy TLV 236 from non-MT peers.
    pub mt2_reach_map_v6: Levels<ReachMapV6>,

    /// Per-peer set of MT IDs the peer advertised in TLV 229. Empty
    /// (or absent key) means the peer is single-topology / legacy.
    /// Used by the per-MT graph builder to filter peers and by
    /// show callbacks to render the MT-aware view.
    pub mt_membership: Levels<BTreeMap<IsisSysId, BTreeSet<MtId>>>,
    pub label_map: Levels<IsisLabelMap>,

    /// Peer SRv6 End SIDs per system id. Populated from the IsisTlvSrv6
    /// sub-TLV `IsisSubSrv6EndSid` carried inside each peer's LSP
    /// (parallel to label_map for SR-MPLS). Used by TI-LFA to
    /// assemble the SRH segment list for a 1-segment repair.
    pub srv6_end_map: Levels<BTreeMap<IsisSysId, super::srv6::Srv6EndSids>>,

    /// Per-peer Flex-Algorithm Definition store. Outer key is peer
    /// sys-id; inner key is the algo identifier (128..=255). Populated
    /// from peer LSP fragment 0 Router Capability TLV by
    /// `lsdb::rebuild_sys_state`. Consumers (future SPF gating,
    /// `show isis flex-algo`) read from here instead of re-walking
    /// the LSDB. Cleared on peer purge.
    pub peer_fad: Levels<BTreeMap<IsisSysId, BTreeMap<u8, isis_packet::IsisSubFlexAlgoDef>>>,

    /// Per-peer per-algorithm Prefix-SIDs. Outer key is peer sys-id;
    /// inner key is `(algo, prefix)` so SPF can pick the SID for a
    /// resolved (algo, destination prefix) pair in one lookup.
    /// Populated from Ext IP-Reach (TLV 135) sub-TLVs whose Algorithm
    /// field is in 128..=255 (RFC 9350 §7). Cleared on peer purge.
    pub peer_algo_sid:
        Levels<BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), isis_packet::SidLabelValue>>>,

    /// Per-peer set of SR algorithms the peer participates in. Outer
    /// key is peer sys-id; inner set contains the algo identifiers
    /// the peer listed in its SR-Algorithms sub-TLV (RFC 8667 §3.2,
    /// sub-TLV 19) — algo 0 (SPF), algo 1 (Strict SPF), and any
    /// Flex-Algo identifiers in 128..=255. Populated from peer LSP
    /// fragment 0 Router Capability TLV by `lsdb::rebuild_sys_state`.
    /// Per-algo SPF must drop peers whose `peer_algos[sys_id]` does
    /// not contain the algo being computed (RFC 9350 §5.2
    /// participation requirement). Cleared on peer purge.
    pub peer_algos: Levels<BTreeMap<IsisSysId, BTreeSet<u8>>>,

    /// Per-peer per-Flexible-Algorithm SRv6 locators. Outer key is peer
    /// sys-id; inner key is the algorithm (128..=255). Populated from
    /// SRv6 Locator TLV 27 sub-locators whose Algorithm field is a
    /// Flex-Algo id (RFC 9352 §7.1). Each value is the per-algo locator
    /// prefix plus its node End SID; the per-algo IPv6 RIB build routes
    /// the prefix over the algo-N constrained topology. Cleared on peer
    /// purge.
    pub peer_algo_srv6: Levels<BTreeMap<IsisSysId, BTreeMap<u8, super::srv6::Srv6AlgoLocs>>>,
    pub rib: Levels<PrefixMap<Ipv4Net, SpfRoute<V4>>>,
    pub rib_v6: Levels<PrefixMap<Ipv6Net, SpfRoute<V6>>>,
    /// Runtime state for RFC 8333-style local convergence delay over
    /// activated TI-LFA repairs. IS-IS-owned; OSPF remains untouched.
    pub microloop: super::microloop::MicroloopState,
    /// Mirror SID node-protection stale-route retention: protected egress
    /// locators currently kept alive in the FIB (mapped to the Mirror SID
    /// they redirect to) after the protected egress's LSP aged out, so a
    /// node-down failover survives SPF reconvergence. Keyed per level;
    /// reconciled each SPF and withdrawn when the egress returns.
    pub retained_locators: Levels<BTreeMap<Ipv6Net, RetainEntry>>,
    /// Last set of received Mirror SID egress-protection registrations
    /// pushed to the RIB, keyed by protected locator → `(mirror_sid,
    /// protector)`. Carries the protector so `register_egress_protections`
    /// can tell a genuine withdrawal (protector's LSP present but no longer
    /// advertising) from a convergence-transient empty scan (protector's
    /// LSP absent — keep, PIC-like).
    pub egress_protect_registered: BTreeMap<Ipv6Net, (std::net::Ipv6Addr, IsisSysId)>,
    pub ilm: Levels<BTreeMap<u32, SpfIlm>>,
    /// Currently-installed local (self-originated) Prefix-SID ILM
    /// entries, keyed by MPLS label. Level-independent (the label is
    /// derived from interface config + the global SR block, not per-
    /// level SPF), so this is a single map rather than `Levels<_>`.
    /// `rib::update_self_sid_ilm` diffs the desired set against this
    /// after each SPF publish and reconciles the kernel LFIB.
    pub self_sid_ilm: BTreeMap<u32, SpfIlm>,
    /// The old labels of moved Prefix-SIDs, still forwarding
    /// (`spf::ilm_hold`): per level for `ilm`, and for `self_sid_ilm`.
    pub ilm_hold: Levels<IlmHold>,
    pub self_sid_hold: IlmHold,
    /// Fires [`Message::IlmHoldExpire`] when the first held label is due,
    /// with that instant; kept by [`Isis::rearm_ilm_hold`].
    pub ilm_hold_timer: Option<(tokio::time::Instant, Timer)>,
    pub hostname: Levels<Hostname>,
    pub spf_timer: Levels<Option<Timer>>,
    pub spf_throttle: Levels<Throttle>,
    /// True while a `tokio::task::spawn_blocking` SPF run is in flight
    /// for the level. Subsequent `Message::SpfCalc(level)` arrivals
    /// during this window are coalesced via `spf_pending` rather than
    /// dispatched concurrently. Cleared in the `SpfDone` handler.
    pub spf_inflight: Levels<bool>,
    /// Latch set when a `Message::SpfCalc(level)` arrives while
    /// `spf_inflight[level]` is true. The completion path (`SpfDone`)
    /// drains it with `mem::take`; if it was set, it re-fires exactly
    /// one follow-up `Message::SpfCalc(level)` so coalesced LSDB
    /// changes during the run still get observed.
    pub spf_pending: Levels<bool>,
    /// Wall-clock time the most recent `compute_spf` for `level` spent
    /// running Dijkstra + TI-LFA, written by `apply_spf_result` from
    /// `SpfOutput::duration`. None until the first SPF completes for
    /// the level. Surfaced by `show isis spf`.
    pub spf_duration: Levels<Option<std::time::Duration>>,
    /// `Instant` at which the most recent `compute_spf` for `level`
    /// finished, written by `apply_spf_result` from `SpfOutput::last`.
    /// None until the first SPF completes for the level. Surfaced by
    /// `show isis spf` as "Last SPF: N s ago".
    pub spf_last: Levels<Option<std::time::Instant>>,
    /// TI-LFA compute telemetry for the most recent SPF run (legacy +
    /// MT2 merged), written by `apply_spf_result` from
    /// `SpfOutput::tilfa_stats`. None until TI-LFA runs (and cleared
    /// when it is disabled). Surfaced by `show isis spf`.
    pub tilfa_stats: Levels<Option<spf::TilfaStats>>,
    /// LSP-gen coalescing slot. None means no run is currently pending;
    /// Some(Timer) means a LspGenFire is armed and additional
    /// LspOriginate events will fold into the same run.
    pub lsp_gen_timer: Levels<Option<Timer>>,
    pub lsp_gen_throttle: Levels<Throttle>,
    /// Accumulated seq-number floor across coalesced LspOriginate
    /// events. Reset to None after the throttled run consumes it.
    pub lsp_gen_pending_floor: Levels<Option<u32>>,
    /// True between `CommitStart` and `CommitEnd`. LSP-generation
    /// requests (and an already-armed `LspGenFire` landing mid-commit)
    /// are parked in `pending_lsp_gen` and released at `CommitEnd`, so
    /// a run never snapshots half-applied config: without the gate, the
    /// first trigger's initial-wait timer races the rest of the commit
    /// stream (the event loop select is unbiased between config lines
    /// and protocol messages), and a mid-commit fire floods a
    /// provisional LSP at a bumped sequence, with the corrected LSP
    /// held behind the in-burst secondary wait. Seeded `true` at
    /// construction: an instance only ever spawns inside a commit (the
    /// manager's spawn loop or the per-VRF replay) whose `CommitStart`
    /// predates its subscription, and both paths guarantee a closing
    /// `CommitEnd` — the replay sends a synthetic one.
    pub in_commit: bool,
    /// Levels whose LSP generation was parked by `in_commit`; flushed
    /// through `schedule_lsp_originate` at `CommitEnd`. Seq-number
    /// floors keep folding into `lsp_gen_pending_floor` while parked.
    pub pending_lsp_gen: Levels<bool>,
    /// Pseudonode (DIS) LSP-gen coalescing, keyed per pseudonode id —
    /// separate LANs' pseudonode LSPs regenerate independently. Same
    /// scheme as the self-LSP slots above: a present Timer means a
    /// `DisGenFire` is armed and further `DisOriginate` events for
    /// that pseudonode fold into the run. A fire for a pseudonode we
    /// no longer own resolves to no DIS link inside
    /// `process_dis_originate` and no-ops, so stale slots are safe.
    pub dis_gen_timer: Levels<BTreeMap<IsisNeighborId, Timer>>,
    /// Per-pseudonode backoff state. Entries persist across runs (the
    /// backoff needs the last-run stamp); bounded by the pseudonode
    /// ids this instance has ever owned — a handful.
    pub dis_gen_throttle: Levels<BTreeMap<IsisNeighborId, Throttle>>,
    /// Accumulated ISO 10589 §7.3.16.4 seq base across coalesced
    /// `DisOriginate` events for a pseudonode (max of all `base`
    /// values seen). Removed when the fire consumes it.
    pub dis_gen_pending_base: Levels<BTreeMap<IsisNeighborId, Option<u32>>>,
    /// Pseudonode generations parked by `in_commit`; flushed through
    /// `schedule_dis_originate` at `CommitEnd`.
    pub pending_dis_gen: Levels<BTreeSet<IsisNeighborId>>,
    /// Adjacency-SID and Mirror Context labels, over the SRLB, drawn
    /// from the node's label space (`RibSubscriber::label_space`) so an
    /// OSPF instance with an overlapping SRLB never holds the same one.
    pub local_pool: Option<LocalLabelPool>,
    pub graph: Levels<Option<spf::Graph>>,
    pub spf_result: Levels<Option<BTreeMap<usize, spf::Path>>>,
    pub tilfa_result: Levels<Option<BTreeMap<usize, Vec<spf::RepairPath>>>>,

    /// MT 2 (IPv6 unicast) graph and SPF result. Computed alongside
    /// the legacy graph when `mt_enabled` and MT 2 is in
    /// `mt_topologies`. Drives the v6 RIB build in that case.
    pub mt2_graph: Levels<Option<spf::Graph>>,
    pub mt2_spf_result: Levels<Option<BTreeMap<usize, spf::Path>>>,

    /// Per-algorithm SPF graphs (RFC 9350). Outer key is the algo id
    /// from `flex_algo.config` (128..=255); inner Option mirrors the
    /// legacy `graph` shape — None means SPF could not run this cycle
    /// (e.g. we have no source LSP yet). Recomputed every SPF cycle
    /// by `build_spf_input` / `apply_spf_result`; stale algos no longer in
    /// `flex_algo.config` are purged before each refill so the
    /// snapshot stays consistent with current config.
    pub graph_flex_algo: Levels<BTreeMap<u8, Option<spf::Graph>>>,
    pub spf_flex_algo: Levels<BTreeMap<u8, Option<BTreeMap<usize, spf::Path>>>>,

    /// The graph and the SPF result of each algorithm in MT 2 (IPv6
    /// unicast), for the algorithms with the SRv6 dataplane when MT 2 is
    /// enabled: the locators advertised with MTID 2 are routed by them.
    pub mt2_flex_algo: Levels<BTreeMap<u8, Mt2FlexAlgo>>,

    /// Per-algorithm IPv4 RIB. Outer key is algo id; inner map is the
    /// prefix → SpfRoute table built from `spf_flex_algo` plus the
    /// per-algo Prefix-SIDs in `peer_algo_sid`. Held in-memory for
    /// show commands and for the MPLS LFIB build pass — per-algo
    /// IPv4 routes do **not** flow to the kernel today because the
    /// global IPv4 table has no algorithm dimension. The MPLS LFIB
    /// entries derived from these routes do install (labels are
    /// globally unique, so they merge into the same `Isis::ilm` map
    /// alongside the algo-0 entries).
    pub rib_flex_algo: Levels<BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>>>,

    /// Per-algorithm IPv6 RIB (SRv6 dataplane). Outer key is the
    /// algorithm (128..=255); each value routes that algo's per-node
    /// SRv6 locator prefixes over the algo-N constrained topology. Held
    /// in-memory for `show isis ipv6 route algorithm N`; the routes are
    /// also installed into the kernel FIB as plain IPv6 routes.
    pub rib6_flex_algo: Levels<BTreeMap<u8, PrefixMap<Ipv6Net, SpfRoute<V6>>>>,

    /// Per-algorithm SRv6 colour-steering export, the prior snapshot
    /// against which each SPF cycle diffs `Message::FlexAlgoSrv6Route
    /// Add/Del` to RIB (→ BGP colour-aware resolver). Outer key is the
    /// algorithm; inner map is (destination prefix reachable in algo-N →
    /// the advertising node's algo-N End SID). Held only to compute the
    /// diff; the live state lives in BGP's `flex_algo_srv6_routes`.
    pub flex_algo_srv6_export: Levels<BTreeMap<u8, BTreeMap<ipnet::IpNet, std::net::Ipv6Addr>>>,

    /// SR-update return channel from the RIB. Carries the current value of
    /// the watched block / locator and any subsequent updates.
    pub sr_rx: UnboundedReceiver<RibSrRx>,

    /// Currently-watched block name on the RIB side. Used by the
    /// reconcile helper to compute Watch / Unwatch transitions when
    /// `sr_mpls_enabled` toggles.
    pub watched_block: Option<String>,
    pub watched_locator: Option<String>,

    /// Latest applied snapshot received from the RIB for the watched
    /// names. None means the watched name doesn't exist (or no watch).
    pub sr_block: Option<Block>,
    pub sr_locator: Option<Locator>,

    /// End (Node) SID currently registered with the RIB SID registry.
    /// Tracked separately from the locator so we can issue a SidDel for
    /// the previous address before allocating a new one when the
    /// locator's prefix changes underneath us.
    pub sr_end_sid: Option<std::net::Ipv6Addr>,

    /// The interface the RIB installs the End / uN SID on, as it told
    /// (`RibRx::SidDevice`): `segment-routing sid-interface`, or the sr0
    /// dummy. `None` until the RIB says otherwise, which is sr0. Only
    /// `show isis route` reads it, for its local SID table.
    pub sid_device: Option<String>,

    /// End.M (Mirror SID) addresses currently registered with the RIB
    /// SID registry for egress protection. Tracked so `update_mirror_sids`
    /// can SidDel the previous set before re-adding the entries that still
    /// qualify (the protected-locator config or the local locator may have
    /// changed underneath us).
    pub installed_mirror_sids: std::collections::BTreeSet<std::net::Ipv6Addr>,

    /// Protected-locator prefixes for which a mirror-context route is
    /// currently installed (the static `via-vrf` path). Tracked so
    /// `update_mirror_context_routes` can withdraw the previous set before
    /// re-adding the entries that still qualify.
    pub installed_mirror_routes: std::collections::BTreeSet<ipnet::Ipv6Net>,

    /// SR-MPLS Mirror Context labels currently allocated for egress
    /// protection, keyed by protected-locator. Each `dataplane: mpls`
    /// entry gets one **context label** (RFC 8679), allocated from the
    /// SRLB `local_pool` and advertised in a SID/Label Binding TLV (149)
    /// with the M-flag. Held so the label is stable across LSP
    /// regenerations and released back to the pool when the entry is
    /// removed.
    pub mirror_labels: std::collections::BTreeMap<ipnet::IpNet, u32>,

    /// Context labels for which a Mirror Context ILM decap is currently
    /// installed in the kernel LFIB (the `via-vrf` MPLS path). Tracked so
    /// `update_mirror_context_labels` can withdraw the previous set before
    /// re-adding the entries that still qualify — the MPLS analog of
    /// `installed_mirror_routes`.
    pub installed_mirror_ilm: std::collections::BTreeSet<u32>,

    /// ELIB function pool used for End.X (adjacency) SID allocation.
    /// Reset whenever the watched locator changes so stale function
    /// reservations don't leak across prefix swaps.
    pub elib: super::srv6::ElibPool,

    /// Per-Flexible-Algorithm SRv6 locator subscriptions. Mirrors the
    /// single-locator `watched_locator` / `sr_locator` / `sr_end_sid`
    /// trio but keyed by algorithm (128..=255). Populated from
    /// `IsisConfig::sr_srv6_flex_algo_locators` via
    /// `reconcile_locator_watch`; the resolved snapshot and node (End)
    /// SID arrive on the same `sr_rx` channel as the base locator and
    /// land here in `process_sr_rx`. Each algorithm advertises its own
    /// locator (RFC 9352 §7.1, Algorithm field = N) so reaching a node
    /// "in algo N" is plain longest-prefix IPv6 to its algo-N locator.
    pub watched_flex_algo_locators: BTreeMap<u8, String>,
    pub sr_flex_algo_locators: BTreeMap<u8, Locator>,
    pub sr_flex_algo_end_sid: BTreeMap<u8, std::net::Ipv6Addr>,

    /// The Flexible Algorithms this router participates in at either
    /// level (RFC 9350 §5.3). The per-algorithm SRv6 SIDs — End and
    /// End.X — are node-wide, one registration serving both levels, so
    /// they stay installed while this router participates anywhere and
    /// go when it participates nowhere: "it MUST remove any forwarding
    /// state associated with it". Refreshed at every commit's end and on
    /// every LSP origination by [`Self::reconcile_flex_algo_participation`].
    pub flex_algo_participating: BTreeSet<u8>,
    /// `sr_flex_algo_locators` restricted to `flex_algo_participating`:
    /// the locators End.X SIDs may be installed under. Handed to every
    /// Hello's End.X reconcile.
    pub sr_flex_algo_locators_active: BTreeMap<u8, Locator>,

    /// Per-fragment seq-number-wrap wait. Keyed by fragment id
    /// (LSPID byte 7). Armed when a fragment's next emission would
    /// hit seq == 0xFFFFFFFF: we push a purge (RemainingLifetime = 0)
    /// for that specific fragment and freeze its re-emission until
    /// the timer fires, then re-originate with seq = 1.
    ///
    /// Wait length = `config.hold_time() + 60s` — long enough that
    /// any peer's surviving copy of our old fragment has fully aged
    /// out so they accept the seq = 1 origination as newer.
    ///
    /// Fragment 0's freeze blocks the entire LSP set from emitting,
    /// since receivers treat a router without fragment 0 as missing
    /// its node-wide attributes (hostname, capability, OL bit) and
    /// drop it from SPF. Higher fragments' freezes only suppress
    /// that specific fragment's re-emission; the rest of the set
    /// continues to refresh normally.
    ///
    /// See ISO 10589 §7.3.16.4.
    pub lsp_seq_wrap_wait: Levels<BTreeMap<u8, Timer>>,

    /// Memoised TLV-to-fragment placement for the router's self-LSP
    /// set, keyed by stable per-TLV identity (e.g. TLV 22 keyed by
    /// neighbor id). The packer consults this before greedy bin-
    /// packing so a previously-placed TLV ends up in the same
    /// fragment it lived in last origination, as long as it still
    /// fits. Without this, adding or removing one TLV can cascade-
    /// shift every TLV after it across fragment boundaries, causing
    /// every fragment's seq + checksum to churn and the whole set
    /// to re-flood.
    ///
    /// The memory is rebuilt from scratch after every successful
    /// origination — only TLVs in the emitted fragments get
    /// recorded, so stale entries (TLVs that disappeared from the
    /// origination) naturally fall out.
    ///
    /// Only the router LSP path stabilises today. Pseudonode LSPs
    /// (`dis_generate`) use the greedy packer directly; their
    /// neighbor list is comparatively static so reshuffle pressure
    /// is low.
    pub lsp_placement_memory: Levels<BTreeMap<TlvKey, u8>>,

    /// Redistribute snapshot — routes the RIB delivered via
    /// `RouteAdd`/`RouteDel` for our `RedistAdd` subscriptions.
    /// Keyed by `(RibType, prefix)` so different source protocols
    /// advertising the same prefix stay distinct (each row carries
    /// its own policy / metric override at LSP-emit time).
    /// Populated by `process_rib_msg`; consumed by the LSP emitter
    /// in a follow-up.
    pub redist_v4: BTreeMap<(crate::rib::RibType, Ipv4Net), crate::rib::RouteEntryV4>,
    pub redist_v6: BTreeMap<(crate::rib::RibType, Ipv6Net), crate::rib::RouteEntryV6>,

    /// In-flight `/srlg/group/*` config staged by libyang
    /// callbacks and folded into `srlg_groups` on `ConfigOp::CommitEnd`.
    pub srlg_config: SrlgGroupBuilder,

    /// Applied SRLG group table. Keyed by group name (matches the
    /// per-link `srlg_groups` entries in `LinkConfig`); the value
    /// carries the 32-bit on-wire SRLG identifier that `lsp_generate`
    /// emits into sub-TLV 138 (RFC 5307).
    pub srlg_groups: BTreeMap<String, SrlgGroup>,

    /// Handle into the BFD instance's client-request channel — used
    /// by [`Self::process_bfd_subscribe`] / [`Self::process_bfd_unsubscribe`]
    /// when an adjacency on a `bfd { enabled true }` interface
    /// reaches Up (or backslides). `None` means BFD has not (yet)
    /// been configured. Captured at spawn time from
    /// `ConfigManager::bfd_client_tx`; not refreshed if BFD respawns
    /// later (late-binding refresh is a follow-up).
    pub bfd_client_tx: Option<UnboundedSender<crate::bfd::inst::ClientReq>>,
    /// BGP task inbox, for pushing BGP Link-State (RFC 9552) producer
    /// routes. `None` when no BGP task exists (BGP not configured, or
    /// configured in a later commit than `router isis`).
    pub bgp_tx: Option<mpsc::Sender<crate::bgp::inst::Message>>,
    /// BGP-LS objects last advertised to BGP, so the producer emits only
    /// deltas (add/withdraw) on each SPF trigger rather than the full set
    /// (RFC 9552 §5.2 — withdraw-old-on-change).
    pub bgp_ls_advertised: std::collections::BTreeMap<bgp_packet::BgpLsNlri, bgp_packet::BgpLsAttr>,
    /// Sender half of the per-instance `BfdEvent` channel, cloned and
    /// handed to BFD as the `notifier` on every `Subscribe`.
    pub bfd_event_tx: UnboundedSender<crate::bfd::inst::BfdEvent>,
    /// Receive half drained by the IS-IS event loop in
    /// [`Self::event_loop`]. Events are logged and drive adjacency
    /// teardown on `BfdEvent::Down`.
    pub bfd_event_rx: UnboundedReceiver<crate::bfd::inst::BfdEvent>,
    /// Handle into the STAMP instance's client-request channel — used
    /// by [`Self::stamp_reconcile_link`] to (un)subscribe measurement
    /// sessions for `te-metric measurement` interfaces. Same capture
    /// contract as `bfd_client_tx`; `None` for per-VRF children
    /// (sessions are default-VRF only).
    pub stamp_client_tx: Option<UnboundedSender<crate::stamp::client::ClientReq>>,
    /// Sender half of the per-instance `StampEvent` channel, handed to
    /// STAMP as the `notifier` on every `Subscribe`.
    pub stamp_event_tx: UnboundedSender<crate::stamp::client::StampEvent>,
    /// Receive half drained by the event loop; `MetricUpdate`s land in
    /// [`Self::process_stamp_event`], which stores the measured
    /// te-metric on the link and re-originates.
    pub stamp_event_rx: UnboundedReceiver<crate::stamp::client::StampEvent>,
    /// Snapshot of `/key-chains/key-chain <name>` entries the policy
    /// actor has pushed to this IS-IS instance via
    /// `PolicyRx::KeyChain`. The canonical map lives in
    /// `policy::Policy`; the area-password / domain-password /
    /// per-link `hello-authentication` scopes resolve their
    /// `key-chain <name>` leaf against this snapshot at sign /
    /// verify time. Inline cleartext `password` continues to win
    /// when set — chains are the alternative for HMAC keys we
    /// don't want sitting in the running-config.
    pub key_chains: BTreeMap<String, crate::policy::KeyChain>,
    /// Send half of the policy channel. Stashed so per-scope
    /// `key-chain` config callbacks can fire Register / Unregister
    /// without threading it through every layer.
    pub policy_tx: UnboundedSender<crate::policy::Message>,
    /// Receive half of the policy channel. Drained by the IS-IS
    /// event loop and forwarded to `process_policy_msg`, which
    /// updates `key_chains` and re-originates LSPs at the affected
    /// level for area/domain-password scope changes.
    pub policy_rx: UnboundedReceiver<crate::policy::PolicyRx>,

    /// Protocol identity used for name-keyed RIB / policy / SR
    /// registrations. `"isis"` for the default instance,
    /// `"isis:vrf:<name>"` for a per-VRF instance — so the two never
    /// clobber each other's rows in the (name-keyed) policy / SR /
    /// redistribute registries. Route-install attribution is by the
    /// numeric `ProtoId` carried in `ctx.rib`, so it is unaffected.
    pub proto_label: String,
    /// Send-capable RIB-subscription factory. The default instance
    /// uses it to mint a per-VRF `RibClient` bound to the VRF's kernel
    /// `table_id` when spawning a child; cloned into each child too.
    pub rib_subscriber: RibSubscriber,
    /// Sender into the config manager, for (de)registering a child's
    /// `show isis vrf <name>` channel via `SubscribeShowVrf` /
    /// `UnsubscribeShowVrf`. Bounded — send with `try_send`.
    pub config_tx: mpsc::Sender<crate::config::Message>,
    /// Per-VRF buffered config (parent only). Each `router isis vrf
    /// <name> ...` line, rewritten to strip the `vrf <name>` prefix,
    /// is appended in commit order; replayed into a child at spawn
    /// time and kept so a `VrfDel`→`VrfAdd` flap respawns from intent.
    /// Empty for child instances.
    pub vrf_log: BTreeMap<String, Vec<(Vec<CommandPath>, ConfigOp)>>,
    /// Running per-VRF child tasks (parent only), keyed by VRF name.
    pub vrf_registry: BTreeMap<String, super::vrf::IsisVrfHandle>,
    /// Kernel VRF master info from `RibRx::VrfAdd` (parent only):
    /// VRF name → (table_id, ifindex). A child spawns once both
    /// config intent (`vrf_log`) and kernel info exist.
    pub rib_known_vrfs: BTreeMap<String, (u32, u32)>,
}

pub struct IsisTop<'a> {
    pub tx: &'a UnboundedSender<Message>,
    pub links: &'a mut IsisLinks,
    pub config: &'a IsisConfig,
    /// RFC 9666 Area Proxy state snapshot (see `Isis::area_proxy`).
    /// Read by `lsp_generate` to decide whether the L2 Area Proxy TLV
    /// carries the Proxy System Identifier sub-TLV.
    pub area_proxy: &'a super::area_proxy::AreaProxy,
    /// Snapshot of `Isis.overloaded`. Consumed by `lsp.rs::lsp_generate`
    /// (and the pseudonode origination path) to set
    /// `IsisLspTypes.ol_bits` on the freshly-built self-LSPs.
    pub overloaded: bool,
    pub tracing: &'a IsisTracing,
    pub lsdb: &'a mut Levels<Lsdb>,
    pub lsp_map: &'a mut Levels<LspMap>,
    pub reach_map: &'a mut Levels<Afis<ReachMapV4>>,
    pub reach_map_v6: &'a mut Levels<ReachMapV6>,
    pub mt2_reach_map_v6: &'a mut Levels<ReachMapV6>,
    pub mt_membership: &'a mut Levels<BTreeMap<IsisSysId, BTreeSet<MtId>>>,
    pub label_map: &'a mut Levels<IsisLabelMap>,
    pub srv6_end_map: &'a mut Levels<BTreeMap<IsisSysId, super::srv6::Srv6EndSids>>,
    /// Per-peer FAD store (see `Isis::peer_fad`). Threaded through
    /// IsisTop so the LSDB rebuild path can populate it from peer
    /// Router Capability TLVs.
    pub peer_fad:
        &'a mut Levels<BTreeMap<IsisSysId, BTreeMap<u8, isis_packet::IsisSubFlexAlgoDef>>>,

    /// Per-peer per-algorithm Prefix-SIDs (see `Isis::peer_algo_sid`).
    /// Threaded through IsisTop so the LSDB rebuild path can populate
    /// it from peer Ext IP-Reach TLVs.
    pub peer_algo_sid:
        &'a mut Levels<BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), isis_packet::SidLabelValue>>>,

    /// Per-peer SR algorithm participation sets (see
    /// `Isis::peer_algos`). Threaded through IsisTop so the LSDB
    /// rebuild path can populate it from peer Router Capability
    /// SR-Algorithms sub-TLVs.
    pub peer_algos: &'a mut Levels<BTreeMap<IsisSysId, BTreeSet<u8>>>,

    /// Per-peer per-algo SRv6 locators (see `Isis::peer_algo_srv6`).
    /// Threaded through IsisTop so the LSDB rebuild path can populate it
    /// from peer SRv6 Locator TLVs and the per-algo IPv6 RIB build can
    /// read it.
    pub peer_algo_srv6:
        &'a mut Levels<BTreeMap<IsisSysId, BTreeMap<u8, super::srv6::Srv6AlgoLocs>>>,
    pub rib: &'a mut Levels<PrefixMap<Ipv4Net, SpfRoute<V4>>>,
    pub rib_v6: &'a mut Levels<PrefixMap<Ipv6Net, SpfRoute<V6>>>,
    pub microloop: &'a mut super::microloop::MicroloopState,
    pub retained_locators: &'a mut Levels<BTreeMap<Ipv6Net, RetainEntry>>,
    pub egress_protect_registered: &'a mut BTreeMap<Ipv6Net, (std::net::Ipv6Addr, IsisSysId)>,
    pub ilm: &'a mut Levels<BTreeMap<u32, SpfIlm>>,
    pub ilm_hold: &'a mut Levels<IlmHold>,
    pub rib_client: &'a crate::rib::client::RibClient,
    pub hostname: &'a mut Levels<Hostname>,
    pub spf_timer: &'a mut Levels<Option<Timer>>,
    pub spf_throttle: &'a mut Levels<Throttle>,
    /// Inflight gate for the SPF offload — see `Isis::spf_inflight`.
    pub spf_inflight: &'a mut Levels<bool>,
    /// Pending latch for the SPF offload — see `Isis::spf_pending`.
    pub spf_pending: &'a mut Levels<bool>,
    /// Last SPF duration per level — see `Isis::spf_duration`.
    pub spf_duration: &'a mut Levels<Option<std::time::Duration>>,
    /// Last SPF completion instant per level — see `Isis::spf_last`.
    pub spf_last: &'a mut Levels<Option<std::time::Instant>>,
    /// Last TI-LFA compute telemetry per level — see `Isis::tilfa_stats`.
    pub tilfa_stats: &'a mut Levels<Option<spf::TilfaStats>>,
    pub graph: &'a mut Levels<Option<spf::Graph>>,
    pub spf_result: &'a mut Levels<Option<BTreeMap<usize, spf::Path>>>,
    pub tilfa_result: &'a mut Levels<Option<BTreeMap<usize, Vec<spf::RepairPath>>>>,
    pub mt2_graph: &'a mut Levels<Option<spf::Graph>>,
    pub mt2_spf_result: &'a mut Levels<Option<BTreeMap<usize, spf::Path>>>,

    /// Per-algorithm SPF state (see `Isis::graph_flex_algo` /
    /// `spf_flex_algo`). Threaded through IsisTop so the SPF pipeline
    /// (`build_spf_input` / `apply_spf_result`) can refresh per-algo
    /// runs alongside the legacy + MT 2 SPF.
    pub graph_flex_algo: &'a mut Levels<BTreeMap<u8, Option<spf::Graph>>>,
    pub spf_flex_algo: &'a mut Levels<BTreeMap<u8, Option<BTreeMap<usize, spf::Path>>>>,
    pub mt2_flex_algo: &'a mut Levels<BTreeMap<u8, Mt2FlexAlgo>>,

    /// Per-algorithm IPv4 RIB (see `Isis::rib_flex_algo`). Threaded
    /// so `apply_spf_result` can install the per-algo RIB snapshot
    /// after each SPF cycle.
    pub rib_flex_algo: &'a mut Levels<BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>>>,

    /// Per-algorithm IPv6 RIB (see `Isis::rib6_flex_algo`). Threaded so
    /// `apply_spf_result` can install + snapshot the per-algo SRv6
    /// locator routes after each SPF cycle.
    pub rib6_flex_algo: &'a mut Levels<BTreeMap<u8, PrefixMap<Ipv6Net, SpfRoute<V6>>>>,

    /// Per-algorithm SRv6 colour-steering export diff state (see
    /// `Isis::flex_algo_srv6_export`).
    pub flex_algo_srv6_export:
        &'a mut Levels<BTreeMap<u8, BTreeMap<ipnet::IpNet, std::net::Ipv6Addr>>>,

    /// Read-only access to the SR snapshot the IS-IS instance is caching
    /// from RIB::SrSubscribe. lsp_generate uses these to populate the SR
    /// Capability / SRv6 sub-TLVs.
    pub sr_block: &'a Option<Block>,
    pub sr_locator: &'a Option<Locator>,
    pub sr_end_sid: &'a Option<std::net::Ipv6Addr>,

    /// Per-Flex-Algorithm SRv6 locator snapshots + node (End) SIDs
    /// (see `Isis::sr_flex_algo_locators` / `sr_flex_algo_end_sid`).
    /// `lsp_generate` emits one SRv6 Locator TLV sub-locator per
    /// resolved entry with Algorithm=N; the per-algo IPv6 RIB build
    /// exports the local End SID for colour steering.
    pub sr_flex_algo_locators: &'a BTreeMap<u8, Locator>,
    pub sr_flex_algo_end_sid: &'a BTreeMap<u8, std::net::Ipv6Addr>,

    /// Read-only access to the cached SRLG table (see
    /// `Isis::srlg_groups`). lsp_generate resolves per-link SRLG group
    /// names through this map when emitting TLVs 138 / 139.
    pub srlg_groups: &'a BTreeMap<String, SrlgGroup>,

    /// Read-only access to the Flex-Algorithm definition store. The
    /// LSP emitter walks the entries with `advertise_definition=true`
    /// and emits one FAD sub-TLV (RFC 9350 §5.1) per entry inside
    /// Router Capability TLV 242.
    pub flex_algo: &'a super::flex_algo::FlexAlgoConfig,

    /// Read-only access to the affinity-map. Used to resolve admin-
    /// group names referenced by FAD constraint sub-TLVs into the
    /// 256-bit Extended Admin Group bitmap (RFC 7308).
    pub affinity_map: &'a super::affinity_map::AffinityMap,

    /// Read-only snapshot of the policy-driven key-chain registry
    /// (see `Isis::key_chains`). Sign / verify paths consult this
    /// when an auth-scope's `key-chain` leaf is set.
    pub key_chains: &'a std::collections::BTreeMap<String, crate::policy::KeyChain>,

    /// Seq-wrap wait timers (see `Isis::lsp_seq_wrap_wait`). Threaded
    /// through so `lsp_generate` can short-circuit per fragment and
    /// arm the timer without round-tripping through the event loop.
    pub lsp_seq_wrap_wait: &'a mut Levels<BTreeMap<u8, Timer>>,

    /// Stable-placement memory for the self-LSP packer; see
    /// `Isis::lsp_placement_memory`.
    pub lsp_placement_memory: &'a mut Levels<BTreeMap<TlvKey, u8>>,

    /// Redistribute snapshots (see `Isis::redist_v{4,6}`). Read by
    /// `lsp_generate` to emit TLV 135 / 236 / MT 237 entries for
    /// every (rtype, prefix) covered by an active redistribute
    /// config row.
    pub redist_v4: &'a BTreeMap<(crate::rib::RibType, Ipv4Net), crate::rib::RouteEntryV4>,
    pub redist_v6: &'a BTreeMap<(crate::rib::RibType, Ipv6Net), crate::rib::RouteEntryV6>,
    /// SR-MPLS Mirror Context labels per protected-locator (see
    /// `Isis::mirror_labels`); read by `lsp_generate` to emit the
    /// SID/Label Binding TLV (149) for `dataplane: mpls` entries.
    pub mirror_labels: &'a BTreeMap<IpNet, u32>,
}

impl Isis {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        ctx: ProtoContext,
        rib_rx: UnboundedReceiver<RibRx>,
        bfd_client_tx: Option<UnboundedSender<crate::bfd::inst::ClientReq>>,
        stamp_client_tx: Option<UnboundedSender<crate::stamp::client::ClientReq>>,
        bgp_tx: Option<mpsc::Sender<crate::bgp::inst::Message>>,
        policy_tx: UnboundedSender<crate::policy::Message>,
        proto_label: String,
        rib_subscriber: RibSubscriber,
        config_tx: mpsc::Sender<crate::config::Message>,
    ) -> Self {
        let policy_chan = crate::policy::PolicyRxChannel::new();
        let _ = policy_tx.send(crate::policy::Message::Subscribe {
            proto: proto_label.clone(),
            tx: policy_chan.tx.clone(),
        });
        // SR config subscription channel. One-time registration with the
        // RIB; subsequent SrBlockWatch / SrLocatorWatch messages drive
        // which named entries we receive updates for. Goes through the
        // typed handle just like every other protocol-to-RIB send.
        let (sr_tx, sr_rx) = mpsc::unbounded_channel::<RibSrRx>();
        let _ = ctx.rib.send(rib::Message::SrSubscribe {
            proto: proto_label.clone(),
            tx: sr_tx,
        });

        let (tx, rx) = mpsc::unbounded_channel();
        let (bfd_event_tx, bfd_event_rx) = mpsc::unbounded_channel();
        let (stamp_event_tx, stamp_event_rx) = mpsc::unbounded_channel();
        let mut isis =
            Self {
                tx,
                rx,
                cm: ConfigChannel::new(),
                callbacks: HashMap::new(),
                rib_rx,
                ctx,
                links: IsisLinks::default(),
                circuit_ids: CircuitIdMap::default(),
                interface_config_log: BTreeMap::new(),
                interface_config_replaying: false,
                show: ShowChannel::new(),
                show_cb: HashMap::new(),
                config: IsisConfig::default(),
                restarting: None,
                overloaded: false,
                overload_clear_timer: None,
                area_proxy: Default::default(),
                flex_algo: super::flex_algo::FlexAlgoConfig::new("/router/isis/flex-algo"),
                affinity_map: super::affinity_map::AffinityMap::new(),
                tracing: IsisTracing::default(),
                lsdb: Levels::<Lsdb>::default(),
                lsp_map: Levels::<LspMap>::default(),
                reach_map: Levels::<Afis<ReachMapV4>>::default(),
                reach_map_v6: Levels::<ReachMapV6>::default(),
                mt2_reach_map_v6: Levels::<ReachMapV6>::default(),
                mt_membership: Levels::<BTreeMap<IsisSysId, BTreeSet<MtId>>>::default(),
                label_map: Levels::<IsisLabelMap>::default(),
                srv6_end_map: Levels::<BTreeMap<IsisSysId, super::srv6::Srv6EndSids>>::default(),
                peer_fad: Levels::<
                    BTreeMap<IsisSysId, BTreeMap<u8, isis_packet::IsisSubFlexAlgoDef>>,
                >::default(),
                peer_algo_sid: Levels::<
                    BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), isis_packet::SidLabelValue>>,
                >::default(),
                peer_algos: Levels::<BTreeMap<IsisSysId, BTreeSet<u8>>>::default(),
                peer_algo_srv6: Levels::<
                    BTreeMap<IsisSysId, BTreeMap<u8, super::srv6::Srv6AlgoLocs>>,
                >::default(),
                rib: Levels::<PrefixMap<Ipv4Net, SpfRoute<V4>>>::default(),
                rib_v6: Levels::<PrefixMap<Ipv6Net, SpfRoute<V6>>>::default(),
                microloop: super::microloop::MicroloopState::default(),
                retained_locators: Levels::<BTreeMap<Ipv6Net, RetainEntry>>::default(),
                egress_protect_registered: BTreeMap::new(),
                ilm: Levels::<BTreeMap<u32, SpfIlm>>::default(),
                self_sid_ilm: BTreeMap::new(),
                ilm_hold: Levels::<IlmHold>::default(),
                self_sid_hold: IlmHold::default(),
                ilm_hold_timer: None,
                hostname: Levels::<Hostname>::default(),
                spf_timer: Levels::<Option<Timer>>::default(),
                spf_throttle: Levels::<Throttle>::default(),
                spf_inflight: Levels::<bool>::default(),
                spf_pending: Levels::<bool>::default(),
                spf_duration: Levels::<Option<std::time::Duration>>::default(),
                spf_last: Levels::<Option<std::time::Instant>>::default(),
                tilfa_stats: Levels::<Option<spf::TilfaStats>>::default(),
                lsp_gen_timer: Levels::<Option<Timer>>::default(),
                lsp_gen_throttle: Levels::<Throttle>::default(),
                lsp_gen_pending_floor: Levels::<Option<u32>>::default(),
                in_commit: true,
                pending_lsp_gen: Levels::<bool>::default(),
                dis_gen_timer: Levels::<BTreeMap<IsisNeighborId, Timer>>::default(),
                dis_gen_throttle: Levels::<BTreeMap<IsisNeighborId, Throttle>>::default(),
                dis_gen_pending_base: Levels::<BTreeMap<IsisNeighborId, Option<u32>>>::default(),
                pending_dis_gen: Levels::<BTreeSet<IsisNeighborId>>::default(),
                // Adjacency-SID label pool is owned by the SR-MPLS feature.
                // Stays None until `segment-routing mpls` is configured —
                // otherwise we'd allocate labels for every hello and emit
                // LanAdjSid sub-TLVs that turn into MPLS ILM installs the
                // kernel rejects (EOPNOTSUPP) on hosts without an MPLS path.
                local_pool: None,
                graph: Levels::<Option<spf::Graph>>::default(),
                spf_result: Levels::<Option<BTreeMap<usize, spf::Path>>>::default(),
                tilfa_result: Levels::<Option<BTreeMap<usize, Vec<spf::RepairPath>>>>::default(),
                mt2_graph: Levels::<Option<spf::Graph>>::default(),
                mt2_spf_result: Levels::<Option<BTreeMap<usize, spf::Path>>>::default(),
                graph_flex_algo: Levels::<BTreeMap<u8, Option<spf::Graph>>>::default(),
                spf_flex_algo: Levels::<BTreeMap<u8, Option<BTreeMap<usize, spf::Path>>>>::default(
                ),
                mt2_flex_algo: Levels::<BTreeMap<u8, Mt2FlexAlgo>>::default(),
                rib_flex_algo: Levels::<BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>>>::default(),
                rib6_flex_algo: Levels::<BTreeMap<u8, PrefixMap<Ipv6Net, SpfRoute<V6>>>>::default(),
                flex_algo_srv6_export: Levels::<
                    BTreeMap<u8, BTreeMap<ipnet::IpNet, std::net::Ipv6Addr>>,
                >::default(),
                sr_rx,
                watched_block: None,
                watched_locator: None,
                watched_flex_algo_locators: BTreeMap::new(),
                sr_flex_algo_locators: BTreeMap::new(),
                sr_flex_algo_end_sid: BTreeMap::new(),
                flex_algo_participating: BTreeSet::new(),
                sr_flex_algo_locators_active: BTreeMap::new(),
                sr_block: None,
                sr_locator: None,
                sr_end_sid: None,
                sid_device: None,
                installed_mirror_sids: std::collections::BTreeSet::new(),
                installed_mirror_routes: std::collections::BTreeSet::new(),
                mirror_labels: std::collections::BTreeMap::new(),
                installed_mirror_ilm: std::collections::BTreeSet::new(),
                elib: super::srv6::ElibPool::new(),
                lsp_seq_wrap_wait: Levels::<BTreeMap<u8, Timer>>::default(),
                lsp_placement_memory: Levels::<BTreeMap<TlvKey, u8>>::default(),
                redist_v4: BTreeMap::new(),
                redist_v6: BTreeMap::new(),
                srlg_config: SrlgGroupBuilder::new(),
                srlg_groups: BTreeMap::new(),
                bfd_client_tx,
                stamp_client_tx,
                bgp_tx,
                bgp_ls_advertised: std::collections::BTreeMap::new(),
                bfd_event_tx,
                bfd_event_rx,
                stamp_event_tx,
                stamp_event_rx,
                key_chains: BTreeMap::new(),
                policy_tx,
                policy_rx: policy_chan.rx,
                proto_label,
                rib_subscriber,
                config_tx,
                vrf_log: BTreeMap::new(),
                vrf_registry: BTreeMap::new(),
                rib_known_vrfs: BTreeMap::new(),
            };
        isis.callback_build();
        isis.show_build();
        // Restart-aware boot. No-op when no checkpoint on disk
        // (cold-start). When present + fresh, restores self-LSPs +
        // sets restarting state so the first IIH on every link
        // goes out with RR=1. Only the default instance loads the
        // checkpoint — the on-disk path is fixed (`isis.cbor`), so a
        // per-VRF child must not restore the default instance's LSPs.
        if isis.proto_label == "isis" {
            isis.gr_restart_load_checkpoint();
        }
        isis
    }

    pub fn callback_add(&mut self, path: &str, cb: Callback) {
        self.callbacks.insert(path.to_string(), cb);
    }

    pub fn process_cm_msg(&mut self, msg: ConfigRequest) {
        // CommitEnd is the only signal IS-IS reacts to outside the
        // YANG callback table — fold the staged SRLG cache into the
        // applied snapshot and re-originate if it moved. The default
        // instance also fans CommitEnd out to its per-VRF children and
        // prunes any whose `router isis vrf <name>` block was deleted.
        if msg.op == ConfigOp::CommitEnd {
            self.in_commit = false;
            self.vrf_commit_end();
            self.commit_srlg();
            // Reconcile STAMP measurement sessions against the
            // just-committed config — one robust hook covers every
            // config path that can flip a session (measurement
            // enable/interval, network-type, afi enable, ...).
            self.stamp_reconcile_all();
            // Reconcile the local Prefix-SID ILM against the just-committed
            // config. This is what withdraws the pop entry when
            // `prefix-sid` / `segment-routing mpls` is removed or
            // `no-local-prefix-sid` is set — those handlers only mutate
            // config state and don't schedule SPF, so the `SpfDone`
            // reconcile alone would never see the change. Idempotent: a
            // no-op when nothing self-SID-relevant changed.
            update_self_sid_ilm(self);
            // Reconcile Flex-Algorithm participation, and with it the
            // per-algorithm SRv6 SIDs, against the just-committed config.
            // LSP origination reconciles too, but a commit need not
            // originate at every level that matters: demoting level-1-2
            // to level-2-only purges L1 and originates nothing at L2, so an
            // algorithm only L1 supplied a definition for would keep its
            // SIDs installed until some unrelated origination.
            self.reconcile_flex_algo_participation();
            // Release the LSP generations parked by the commit gate,
            // through the normal throttle so commit-driven floods keep
            // their pacing. Floors folded while parked are already
            // sitting in `lsp_gen_pending_floor`. `commit_srlg`'s own
            // LspOriginate sends above are messages — they arrive with
            // the gate open and fold into the timer armed here.
            for level in [Level::L1, Level::L2] {
                if std::mem::take(self.pending_lsp_gen.get_mut(&level)) {
                    self.schedule_lsp_originate(level, None);
                }
                for neighbor_id in std::mem::take(self.pending_dis_gen.get_mut(&level)) {
                    self.schedule_dis_originate(level, neighbor_id, None);
                }
            }
            return;
        }
        if msg.op == ConfigOp::CommitStart {
            self.in_commit = true;
            // Forward to per-VRF children (mirroring `vrf_commit_end`):
            // they receive rewritten config lines live and CommitEnd via
            // the fan-out, but the manager only broadcasts CommitStart
            // to its direct subscribers — without this their gates never
            // engage for live commits.
            for handle in self.vrf_registry.values() {
                let _ = handle
                    .cm_tx
                    .send(ConfigRequest::new(Vec::new(), ConfigOp::CommitStart));
            }
            return;
        }

        // Dynamic tab-completion (`ext:dynamic "isis:<handler>"`): the
        // manager sends the handler name as the sole path segment and
        // waits on `msg.resp` for the candidate list. Answer directly —
        // these are instance-level, not VRF-scoped.
        if msg.op == ConfigOp::Completion {
            let (path, _) = path_from_command(&msg.paths);
            let comps = match path.as_str() {
                "/neighbor" => self.neighbor_comps(),
                _ => Vec::new(),
            };
            if let Some(resp) = msg.resp {
                let _ = resp.send(comps);
            }
            return;
        }

        // `/router/isis/vrf/<name>/...` belongs to a per-VRF instance,
        // not the default one. Strip the `vrf <name>` selector and
        // buffer the rewritten line (replayed into the child at spawn;
        // kept for VrfDel→VrfAdd respawn); forward it live if the child
        // is already running. The default instance never runs these
        // through its own callback table. Only the default instance
        // owns children — a child's paths never carry a `vrf` segment,
        // so this is a no-op there. Anchored to `router isis` (see
        // `vrf_config_split`): the manager broadcasts every committed
        // line to every protocol, so a generic match would otherwise
        // spawn a phantom child for the top-level `/vrf/<name>` list or
        // for another protocol's `router <other> vrf <name>` block.
        if let Some((name, rewritten)) = vrf_config_split("isis", &msg.paths) {
            self.vrf_config_record(name, rewritten, msg.op);
            return;
        }

        let (path, mut args) = path_from_command(&msg.paths);

        // Clear ops don't go through the YANG callback table — they
        // map directly to runtime side-effects (kick SPF, drop a
        // peer, ...) the way `clear ip bgp` works in BGP. Match on
        // the path explicitly so the rest of the pipeline keeps
        // treating Set / Delete uniformly.
        if msg.op == ConfigOp::Clear {
            match path.as_str() {
                "/clear/isis/spf" => {
                    // Bare `clear isis spf` (no arg) recalculates both
                    // levels; `clear isis spf level-1|level-2` carries
                    // the level as a matched enum key in `args`.
                    self.clear_spf(args.string().as_deref());
                }
                "/clear/isis/neighbor" => {
                    // `clear isis neighbor [<system-id|name>]`. The bare
                    // form (no arg) tears down every adjacency; a trailing
                    // argument tears down only that neighbor. Accept either
                    // the canonical `xxxx.xxxx.xxxx` system-id or the
                    // hostname mapped in L1/L2. Ignore unresolvable input
                    // rather than falling through to "clear all" — a typo
                    // shouldn't reset the whole instance.
                    match args.string() {
                        None => self.clear_neighbor(None),
                        Some(s) => {
                            let sys_id = s.parse::<IsisSysId>().ok().or_else(|| {
                                self.hostname
                                    .l1
                                    .lookup_by_name(&s)
                                    .or_else(|| self.hostname.l2.lookup_by_name(&s))
                            });
                            if let Some(id) = sys_id {
                                self.clear_neighbor(Some(id));
                            }
                        }
                    }
                }
                "/clear/isis/checkpoint/write" => {
                    self.checkpoint_write_debug();
                }
                "/clear/isis/checkpoint/clear" => {
                    self.checkpoint_clear_debug();
                }
                "/clear/isis/graceful-restart/begin" => {
                    // Default grace period 120s — matches OSPF's
                    // operator-default.
                    self.gr_restart_begin(120);
                }
                "/clear/isis/graceful-restart/commit" => {
                    self.gr_restart_commit();
                }
                "/clear/isis/graceful-restart/abort" => {
                    self.gr_restart_abort();
                }
                _ => {
                    //
                }
            }
            return;
        }

        // `/srlg/group/...` is the global SRLG table (shared with
        // OSPF), dispatched through the SRLG builder's own path →
        // handler table (the same shape the RIB uses for
        // `/segment-routing/block`); the applied snapshot lands in
        // `srlg_groups` at CommitEnd.
        if path.starts_with("/srlg/group") {
            let _ = self.srlg_config.exec(path, args, msg.op);
            return;
        }

        // Every `/router/isis/interface` callback resolves its link by
        // name and silently drops the line when the link is unknown.
        // Record interface lines durably (`interface_config_log`) and
        // let a fresh link pick them up (`replay_interface_config`), so
        // config that outruns the kernel — a per-VRF child spawned
        // before the interface's VRF enslavement reached the RIB, an
        // interface created after its config, or one re-created — still
        // takes effect.
        if path.starts_with("/router/isis/interface")
            && let Some(name) = args.0.front().cloned()
            && !self.interface_config_replaying
            && !self.record_interface_config(name, &path, msg.paths.clone(), msg.op)
        {
            return;
        }

        if let Some(f) = self.callbacks.get(&path) {
            f(self, args, msg.op);
        } else if path.starts_with("/router/isis/tracing") {
            // `/router/isis/tracing/...` is not in the callback table —
            // its category names are YANG presence containers, so a
            // single subtree dispatcher parses the path tail (mirrors
            // OSPF's `config_tracing_dispatch`).
            super::tracing::config_tracing_dispatch(self, &path, args, msg.op);
        }
    }

    /// Record an `interface <name> …` line in `interface_config_log`.
    /// Returns whether the line should also be applied now — false when
    /// no link of that name exists yet (the replay applies it later).
    /// Deleting the whole interface entry discards its log: nothing is
    /// left to replay, and a live link takes the delete normally.
    fn record_interface_config(
        &mut self,
        name: String,
        path: &str,
        paths: Vec<CommandPath>,
        op: ConfigOp,
    ) -> bool {
        let known = self.links.contains_name(&name);
        if op == ConfigOp::Delete && path == "/router/isis/interface" {
            self.interface_config_log.remove(&name);
            return known;
        }
        if !known && !self.interface_config_log.contains_key(&name) {
            tracing::info!(
                "isis: interface {name} is not known yet; deferring its config until the link appears"
            );
        }
        self.interface_config_log
            .entry(name)
            .or_default()
            .push((paths, op));
        known
    }

    /// Replay `name`'s logged config into its (fresh) link. Outside a
    /// commit the replay is wrapped in a synthetic CommitStart/CommitEnd
    /// so the commit-time reconciles (SRLG fold, self-SID ILM, STAMP
    /// sessions, gated LSP generation) run once for it; inside a live
    /// commit the real CommitEnd covers it.
    pub fn replay_interface_config(&mut self, name: &str) {
        let Some(lines) = self.interface_config_log.get(name).cloned() else {
            return;
        };
        tracing::info!(
            "isis: link {name} appeared; replaying {} deferred config line(s)",
            lines.len()
        );
        let wrap = !self.in_commit;
        self.interface_config_replaying = true;
        if wrap {
            self.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitStart));
        }
        for (paths, op) in lines {
            self.process_cm_msg(ConfigRequest::new(paths, op));
        }
        if wrap {
            self.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd));
        }
        self.interface_config_replaying = false;
    }

    /// Record a rewritten per-VRF config line (parent only). Appends to
    /// the VRF's replay log and, if its child is already running,
    /// forwards the line live to the child's config inbox.
    fn vrf_config_record(&mut self, name: String, rewritten: Vec<CommandPath>, op: ConfigOp) {
        if let Some(handle) = self.vrf_registry.get(&name) {
            let _ = handle.cm_tx.send(ConfigRequest::new(rewritten.clone(), op));
        }
        self.vrf_log
            .entry(name.clone())
            .or_default()
            .push((rewritten, op));
        // The kernel VrfAdd may already have been processed BEFORE this
        // intent line: in a same-commit `vrf X` + `router isis vrf X ...`
        // apply, the netlink-acked VrfAdd and the config lines race on
        // separate channels, and `vrf_add` alone only spawns when intent
        // landed first. Spawn here too (no-op while either half is still
        // missing) instead of waiting for a VrfDel/VrfAdd flap.
        self.vrf_spawn_if_ready(&name);
    }

    /// Spawn the per-VRF child once BOTH halves exist — kernel info
    /// (`rib_known_vrfs`, from `VrfAdd`) and active config intent
    /// (`vrf_log`). Called from `vrf_add` (kernel half arriving) and
    /// `vrf_config_record` (intent half arriving); whichever lands
    /// second performs the spawn.
    fn vrf_spawn_if_ready(&mut self, name: &str) {
        if self.vrf_registry.contains_key(name) {
            return;
        }
        let Some(&(table_id, _)) = self.rib_known_vrfs.get(name) else {
            return;
        };
        let has_intent = self
            .vrf_log
            .get(name)
            .is_some_and(|log| super::vrf::vrf_log_active(log));
        if !has_intent {
            return;
        }
        // Clone the replay log so the spawn borrow doesn't overlap the
        // `vrf_registry` insert below.
        let log = self.vrf_log.get(name).cloned().unwrap_or_default();
        let handle = super::vrf::spawn_isis_vrf(
            name,
            table_id,
            &self.rib_subscriber,
            &self.config_tx,
            &self.policy_tx,
            &log,
        );
        self.vrf_registry.insert(name.to_string(), handle);
    }

    /// CommitEnd fan-out for the default instance: tear down per-VRF
    /// children whose `router isis vrf <name>` block was fully deleted
    /// this commit, then forward `CommitEnd` to every surviving live
    /// child so it runs its own commit-time reconcile.
    fn vrf_commit_end(&mut self) {
        let emptied: Vec<String> = self
            .vrf_log
            .iter()
            .filter(|(_, log)| !super::vrf::vrf_log_active(log))
            .map(|(name, _)| name.clone())
            .collect();
        for name in emptied {
            self.vrf_log.remove(&name);
            // Kernel info (`rib_known_vrfs`) is owned by VrfAdd/VrfDel,
            // not by config — leave it so a re-added block respawns if
            // the kernel VRF still exists.
            if self.vrf_registry.remove(&name).is_some() {
                super::vrf::despawn_isis_vrf(
                    &name,
                    &self.config_tx,
                    &self.rib_subscriber,
                    &self.policy_tx,
                );
            }
        }
        for handle in self.vrf_registry.values() {
            let _ = handle
                .cm_tx
                .send(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd));
        }
    }

    /// Force-recalculate the IS-IS SPF. Mirrors FRR's `clear isis
    /// spf` — useful when an operator wants to re-derive the route
    /// table without waiting for the next LSDB update or the debounce
    /// timer to fire. `level` selects a single level (`level-1` /
    /// `level-2`); `None` (the bare command) recalculates both.
    /// Levels with no SPF state yet are no-ops on the receiver side.
    fn clear_spf(&mut self, level: Option<&str>) {
        let levels: &[Level] = match level {
            Some("level-1") => &[Level::L1],
            Some("level-2") => &[Level::L2],
            _ => &[Level::L1, Level::L2],
        };
        for level in levels {
            let _ = self.tx.send(Message::SpfCalc(*level));
        }
    }

    /// `clear isis neighbor [<system-id>]` — tear down adjacencies the
    /// same way a hold-timer expiry would. With `id == None` every
    /// adjacency on the instance is reset; with a system-id only the
    /// neighbor(s) whose System ID matches (a neighbor can appear on
    /// more than one link / level). We reuse the existing
    /// `Message::Nfsm(HoldTimerExpire, …)` path — the same one the
    /// inactivity timer fires — so the teardown (drop the adjacency,
    /// re-originate Hello+LSP, re-elect the DIS on LAN, release
    /// labels/SIDs, unsubscribe BFD, reschedule SPF) runs through one
    /// code path. A live peer keeps Helloing, so the adjacency re-forms
    /// from scratch (Down -> Up). Snapshot the targets first so the
    /// borrow on `self.links` is released before we send (mirrors the
    /// OSPF `clear_neighbor`).
    fn clear_neighbor(&self, id: Option<IsisSysId>) {
        let mut targets: Vec<(Level, u32, IsisSysId)> = Vec::new();
        for (ifindex, link) in self.links.iter() {
            for level in [Level::L1, Level::L2] {
                for sys_id in link.state.nbrs.get(&level).keys() {
                    if id.is_none_or(|want| want == *sys_id) {
                        targets.push((level, *ifindex, *sys_id));
                    }
                }
            }
        }
        for (level, ifindex, sys_id) in targets {
            let _ = self.tx.send(Message::Nfsm(
                NfsmEvent::HoldTimerExpire,
                level,
                ifindex,
                sys_id,
            ));
        }
    }

    /// Candidate completions for `ext:dynamic "isis:neighbor"` — the
    /// System IDs of the current adjacencies (the "System Id" column in
    /// `show isis neighbor`), formatted `xxxx.xxxx.xxxx`. Deduped +
    /// sorted via `BTreeSet` (a neighbor can appear on more than one
    /// link / level).
    fn neighbor_comps(&self) -> Vec<String> {
        let mut ids: BTreeSet<IsisSysId> = BTreeSet::new();
        for link in self.links.values() {
            for level in [Level::L1, Level::L2] {
                for sys_id in link.state.nbrs.get(&level).keys() {
                    ids.insert(*sys_id);
                }
            }
        }
        ids.iter()
            .map(|id| {
                self.hostname
                    .l1
                    .get(id)
                    .or_else(|| self.hostname.l2.get(id))
                    .map(|(name, _)| name.clone())
                    .unwrap_or_else(|| id.to_string())
            })
            .collect()
    }

    /// Debug entry — capture the current IS-IS state and atomically
    /// write a checkpoint to disk. The grace period (60s) is a
    /// placeholder; the actual commit path derives it from the
    /// YANG knob.
    fn checkpoint_write_debug(&mut self) {
        use super::checkpoint::{IsisCheckpoint, default_path};

        let cp = IsisCheckpoint::from_instance(self, 60);
        let path = default_path();
        match cp.write_to_path(&path) {
            Ok(()) => {
                tracing::info!(
                    "[GR Checkpoint] wrote {} L1 LSPs, {} L2 LSPs, {} adjacencies to {}",
                    cp.levels
                        .iter()
                        .find(|l| l.level == 1)
                        .map(|l| l.self_lsps.len())
                        .unwrap_or(0),
                    cp.levels
                        .iter()
                        .find(|l| l.level == 2)
                        .map(|l| l.self_lsps.len())
                        .unwrap_or(0),
                    cp.adjacencies.len(),
                    path.display(),
                );
            }
            Err(e) => {
                tracing::error!("[GR Checkpoint] write to {} failed: {}", path.display(), e);
            }
        }
    }

    /// Restart-aware boot. Called from `Isis::new()` after the
    /// default-constructed instance. If a recent checkpoint is on
    /// disk:
    ///   - per-level self-LSPs are restored into the LSDB verbatim
    ///     (so re-flood on first link-up post-restart is
    ///     byte-identical to what helpers snapshotted),
    ///   - `self.restarting = Some(...)` so the IIH send path
    ///     attaches RR=1 from the first Hello,
    ///   - the checkpoint file is deleted (replay of stale state
    ///     on a second boot would propagate the wrong LSDB),
    ///   - an auto-abort `Timer::once` fires `GrRestartAbort` when
    ///     the remaining grace window expires, so the restart
    ///     state doesn't pin indefinitely until the exit-success
    ///     drive fires.
    ///
    /// Cold-starts (returns silently) when:
    ///   - the file is absent,
    ///   - it's unreadable / undecodable,
    ///   - `now - written_at > 1.5 × grace_period_secs` (locked
    ///     freshness rule per the design doc).
    fn gr_restart_load_checkpoint(&mut self) {
        use super::checkpoint::{IsisCheckpoint, default_path};
        use super::lsdb::Lsa;
        use crate::context::Timer;
        // `IsisLsp::parse_be` comes from nom_derive's `Parse` trait,
        // re-exported via `isis_packet::sub::*` (sub/mod.rs has
        // `pub use nom_derive::*`).
        use isis_packet::{IsisLspId, Parse};
        use std::time::{Duration, SystemTime};

        let path = default_path();
        let cp = match IsisCheckpoint::read_from_path(&path) {
            Ok(cp) => cp,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                tracing::warn!(
                    "[GR Restart] checkpoint at {} unreadable, cold-starting: {}",
                    path.display(),
                    e
                );
                return;
            }
        };

        // Freshness: wall-clock age must be within 1.5× the grace
        // period the restarter requested. Beyond that, helpers
        // have already given up on us and our LSDB is stale.
        let max_age = Duration::from_secs((cp.grace_period_secs as u64).saturating_mul(3) / 2);
        let age = SystemTime::now()
            .duration_since(cp.written_at)
            .unwrap_or(Duration::ZERO);
        if age > max_age {
            tracing::warn!(
                "[GR Restart] checkpoint at {} stale (age {:?} > {:?}), cold-starting",
                path.display(),
                age,
                max_age
            );
            let _ = IsisCheckpoint::delete(&path);
            return;
        }

        // Replay self-LSPs verbatim. Hold/refresh timers stay None
        // until exit-success completes — `process_lsdb` gates both
        // expiry arms on `restarting.is_some()` so the entries don't
        // age out during the restart window.
        let mut total = 0usize;
        for lvl_cp in &cp.levels {
            let level = match lvl_cp.level {
                1 => Level::L1,
                2 => Level::L2,
                _ => continue,
            };
            for snap in &lvl_cp.self_lsps {
                let lsp = match isis_packet::IsisLsp::parse_be(&snap.body) {
                    Ok((_, lsp)) => lsp,
                    Err(e) => {
                        tracing::warn!(
                            "[GR Restart] failed to parse checkpointed LSP id={:?}, skipping: {:?}",
                            snap.lsp_id,
                            e
                        );
                        continue;
                    }
                };
                let key = IsisLspId { id: snap.lsp_id };
                let mut lsa = Lsa::new(lsp);
                lsa.originated = true;
                lsa.bytes = snap.body.clone();
                self.lsdb.get_mut(&level).map.insert(key, lsa);
                total += 1;
            }
        }

        // Arm the auto-abort timer for whatever's left of the grace
        // window. The exit-success path takes over once adjacencies
        // recover.
        let remaining = max_age.saturating_sub(age);
        let remaining_secs = remaining.as_secs().max(1);
        let tx = self.tx.clone();
        let abort_timer = Timer::once(remaining_secs, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::GrRestartAbort);
            }
        });

        // Pending-set: drives the exit-success path. Each NFSM Up
        // transition that matches a sys-id here removes it from the
        // set; the last removal fires `gr_restart_exit_success`.
        let pending_neighbors: std::collections::BTreeSet<isis_packet::IsisSysId> = cp
            .adjacencies
            .iter()
            .map(|a| isis_packet::IsisSysId { id: a.sys_id })
            .collect();

        let t1_timer = arm_t1_timer(&self.tx);
        self.restarting = Some(RestartingState {
            // Preserve original checkpoint write time so the show
            // command and helpers' grace-period view stay aligned
            // with when we actually went down.
            started_at: cp.written_at,
            grace_period_secs: cp.grace_period_secs,
            abort_timer: Some(abort_timer),
            pending_neighbors,
            deferred_lsdb: Vec::new(),
            t1_timer: Some(t1_timer),
        });

        let _ = IsisCheckpoint::delete(&path);

        tracing::info!(
            "[GR Restart] restored from checkpoint at {}: {} self-LSPs, grace remaining ~{}s",
            path.display(),
            total,
            remaining_secs,
        );
    }

    /// `clear isis graceful-restart begin` — stage a restart per
    /// RFC 5306 §3.1. Arms `self.restarting`, freezes self-LSP
    /// refresh, and kicks an IIH on every link so the next
    /// outbound Hello carries RR=1. Helpers around us see this and
    /// enter helper mode, replying with RA.
    ///
    /// No actual exit happens here — `commit` extends the staging
    /// with checkpoint write + drain + despawn; `abort` walks the
    /// staging back without exiting.
    fn gr_restart_begin(&mut self, grace_period_secs: u32) {
        if !self.config.gr_restarter_enabled {
            tracing::warn!(
                "[GR Restart] begin ignored: graceful-restart restarter-enabled is false"
            );
            return;
        }
        if self.restarting.is_some() {
            tracing::warn!("[GR Restart] begin ignored: already restarting");
            return;
        }
        // Graceful restart owns the FIB hold-back policy. Flush any active
        // micro-loop delay before entering GR so two independent retention
        // controllers never overlap.
        self.microloop_abort_all();
        let t1_timer = arm_t1_timer(&self.tx);
        self.restarting = Some(RestartingState {
            started_at: std::time::SystemTime::now(),
            grace_period_secs,
            abort_timer: None,
            // Operator-staged restart — no checkpointed neighbor
            // set. Exit-success never fires here; operator ends
            // the restart via `abort` or `commit`+exit.
            pending_neighbors: std::collections::BTreeSet::new(),
            deferred_lsdb: Vec::new(),
            t1_timer: Some(t1_timer),
        });
        tracing::info!(
            "[GR Restart] staged, grace period {}s; flooding IIH+RR on all links",
            grace_period_secs,
        );
        self.kick_hello_all_links();
    }

    /// `clear isis graceful-restart commit` — stage (if not
    /// already staged) and execute the planned restart:
    ///   1. Originate IIH+RR on every link.
    ///   2. Build a checkpoint and atomically write it to
    ///      `default_path()`.
    ///   3. Arm a `Timer::once_ms(DRAIN_MS)` parked on
    ///      `RestartingState.abort_timer` so the IIH+RR packets
    ///      reach the wire before the socket closes.
    ///   4. When the timer fires, `Message::GrRestartExit` runs
    ///      `std::process::exit(0)`. Supervisor (systemd /
    ///      operator script) restarts the process; kernel routes
    ///      tagged `RibType::Isis` survive because no
    ///      `ProtoCleanup` is dispatched.
    ///
    /// Aborts and logs (no exit) when:
    ///   - `restarter-enabled` is off,
    ///   - checkpoint write fails (we'd lose seq continuity on
    ///     restart — helpers would trip MaxSeqAdvance recovery).
    fn gr_restart_commit(&mut self) {
        use super::checkpoint::{IsisCheckpoint, default_path};
        use crate::context::Timer;

        // Drain default — matches OSPF's locked design. YANG knob
        // can land in a follow-up if operators report tunnel/WAN
        // paths needing more.
        const DRAIN_MS: u64 = 200;

        if !self.config.gr_restarter_enabled {
            tracing::warn!(
                "[GR Restart] commit ignored: graceful-restart restarter-enabled is false"
            );
            return;
        }

        // Stage if not staged. `gr_restart_begin` arms `restarting`
        // and kicks IIH+RR; calling commit on an already-staged
        // restart skips the begin step and just adds the
        // checkpoint + exit on top.
        if self.restarting.is_none() {
            self.gr_restart_begin(120);
        } else {
            // Already staged — re-kick Hellos so the next outbound
            // IIH is fresh before the drain elapses.
            self.kick_hello_all_links();
        }

        let grace_period_secs = self
            .restarting
            .as_ref()
            .map(|r| r.grace_period_secs)
            .unwrap_or(120);

        let cp = IsisCheckpoint::from_instance(self, grace_period_secs);
        let path = default_path();
        if let Err(e) = cp.write_to_path(&path) {
            tracing::error!(
                "[GR Restart] commit aborted: checkpoint write to {} failed: {}",
                path.display(),
                e
            );
            return;
        }
        tracing::info!(
            "[GR Restart] committed: checkpoint at {} ({} L1 self-LSPs, {} L2 self-LSPs, {} adjacencies), drain={}ms",
            path.display(),
            cp.levels
                .iter()
                .find(|l| l.level == 1)
                .map(|l| l.self_lsps.len())
                .unwrap_or(0),
            cp.levels
                .iter()
                .find(|l| l.level == 2)
                .map(|l| l.self_lsps.len())
                .unwrap_or(0),
            cp.adjacencies.len(),
            DRAIN_MS,
        );

        // Arm the drain timer. Parked on RestartingState so its
        // Drop doesn't cancel the wakeup before it fires. Replaces
        // any 5e-i auto-abort timer that was sitting there — once a
        // commit fires, the auto-abort path is moot.
        let tx = self.tx.clone();
        let drain_timer = Timer::once_ms(DRAIN_MS, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::GrRestartExit);
            }
        });
        if let Some(state) = self.restarting.as_mut() {
            state.abort_timer = Some(drain_timer);
        }
    }

    /// NFSM Up transition observed for `sys_id`.
    /// Trim `pending_neighbors`; the last removal that empties the
    /// set fires `gr_restart_exit_success`. Returns early when no
    /// restart is in progress or when the sys_id wasn't part of
    /// the loaded checkpoint (operator-staged restarts always have
    /// an empty pending set, so the success path never fires from
    /// them).
    fn gr_check_exit_success(&mut self, sys_id: IsisSysId) {
        let Some(state) = self.restarting.as_mut() else {
            return;
        };
        if !state.pending_neighbors.remove(&sys_id) {
            return;
        }
        if state.pending_neighbors.is_empty() {
            self.gr_restart_exit_success();
        }
    }

    /// Leave the restart, whichever way it ends, and take up the work
    /// that was held back in it. An SPF request skipped meanwhile is not
    /// repeated by anything else when the LSDB is quiet. `None` when no
    /// restart was in progress.
    pub(super) fn gr_restart_end(&mut self) -> Option<RestartingState> {
        let mut state = self.restarting.take()?;
        for (ev, level, key) in std::mem::take(&mut state.deferred_lsdb) {
            let _ = self.tx.send(Message::Lsdb(ev, level, key));
        }
        for level in [Level::L1, Level::L2] {
            let _ = self.tx.send(Message::SpfCalc(level));
        }
        Some(state)
    }

    /// Every checkpointed neighbor is back to Up.
    /// Clear the restart state (drops `abort_timer` via Drop so
    /// the auto-abort safety net is cancelled), re-originate self
    /// LSPs at `seq+1` so helpers see fresh content with the new
    /// process's view, log success.
    fn gr_restart_exit_success(&mut self) {
        let elapsed = self
            .gr_restart_end()
            .and_then(|s| s.started_at.elapsed().ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        tracing::info!(
            "[GR Restart] exit-success: all checkpointed neighbors re-converged in ~{}s; re-originating self-LSPs at seq+1",
            elapsed,
        );
        // `LspOriginate` with floor=None bumps `existing+1` per
        // `lsp.rs:447-451`. Existing comes from the LSDB which
        // the load-checkpoint path restored at the original seq,
        // so the bump is +1 relative to what helpers snapshotted —
        // no MaxSeqAdvance trip, fresh content takes effect.
        let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
        let _ = self.tx.send(Message::LspOriginate(Level::L2, None));
    }

    /// RFC 5306 §3.1 exit-failure path. Auto-abort timer fired
    /// before `gr_restart_exit_success` — i.e. the checkpointed
    /// neighbors didn't all come back inside the grace window.
    /// Per the RFC: set the OL bit on our self-LSPs, resume normal
    /// operation, then clear OL after a short grace.
    ///
    /// Distinct from `gr_restart_abort` (operator-driven `clear …
    /// abort`), which exits cleanly without overload.
    fn gr_restart_expire(&mut self) {
        use crate::context::Timer;
        // OL-CLEAR-DELAY: how long we keep the overload bit set
        // after exit-failure. RFC 5306 §3.1 ties it to T2's
        // completion — without proper T2 modeling here, 30s is a
        // pragmatic default that gives the network time to route
        // around us before we re-advertise as a normal transit.
        const OL_CLEAR_DELAY_SECS: u64 = 30;

        // Clear restart state first so the SPF gate lifts and the
        // re-originate below produces fresh content (instead of
        // being suppressed).
        self.gr_restart_end();
        self.overloaded = true;

        tracing::warn!(
            "[GR Restart] exit-failure: setting OL bit, will clear after {}s",
            OL_CLEAR_DELAY_SECS
        );

        // Re-originate at seq+1 with OL=true. lsp_generate reads
        // top.overloaded which we just flipped.
        let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
        let _ = self.tx.send(Message::LspOriginate(Level::L2, None));

        // Kick Hellos so peers see RR=0 (we're no longer
        // restarting) and stop their helper mode.
        self.kick_hello_all_links();

        // Arm the OL-clear timer. Replaces any existing
        // overload_clear_timer (multiple expires would re-set OL
        // and re-arm — last one wins, that's fine).
        let tx = self.tx.clone();
        let clear_timer = Timer::once(OL_CLEAR_DELAY_SECS, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::ClearOverload);
            }
        });
        self.overload_clear_timer = Some(clear_timer);
    }

    /// Clear the post-restart OL bit. Called from
    /// `Message::ClearOverload` when the `overload_clear_timer`
    /// armed by `gr_restart_expire` fires.
    fn clear_overload(&mut self) {
        if !self.overloaded {
            return;
        }
        self.overloaded = false;
        self.overload_clear_timer = None;
        tracing::info!("[GR Restart] clearing OL bit; re-originating self-LSPs");
        let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
        let _ = self.tx.send(Message::LspOriginate(Level::L2, None));
    }

    /// `clear isis graceful-restart abort` — walk back a staged
    /// restart. Ends it, which re-allows LSP refresh and SPF,
    /// and kicks an IIH on every link so peers see RR=0 and exit
    /// helper mode. No-op when no restart is staged.
    fn gr_restart_abort(&mut self) {
        if self.gr_restart_end().is_none() {
            tracing::warn!("[GR Restart] abort: no restart staged");
            return;
        }
        tracing::info!("[GR Restart] aborted; flooding IIH with RR=0");
        self.kick_hello_all_links();
    }

    /// Fire `HelloOriginate` for every (link, level) pair so the
    /// next IIH on every interface reflects the freshly-changed
    /// `self.restarting` state. `hello_send`'s own `has_level`
    /// filter drops the level the link doesn't run, so sending
    /// both unconditionally is safe.
    fn kick_hello_all_links(&self) {
        for (ifindex, _) in self.links.iter() {
            for level in [Level::L1, Level::L2] {
                let _ = self.tx.send(Message::Ifsm(
                    IfsmEvent::HelloOriginate,
                    *ifindex,
                    Some(level),
                ));
            }
        }
    }

    /// Debug entry — delete the on-disk checkpoint. The post-restart
    /// success path will call this from production; today it's
    /// behind a `clear` so the storage layer can be exercised
    /// independently.
    fn checkpoint_clear_debug(&mut self) {
        use super::checkpoint::{IsisCheckpoint, default_path};

        let path = default_path();
        match IsisCheckpoint::delete(&path) {
            Ok(()) => {
                tracing::info!("[GR Checkpoint] deleted {}", path.display());
            }
            Err(e) => {
                tracing::error!("[GR Checkpoint] delete of {} failed: {}", path.display(), e);
            }
        }
    }

    pub fn process_rib_msg(&mut self, msg: RibRx) {
        // println!("RIB Message {:?}", msg);
        match msg {
            // Labels were freed after the pool found none: give the
            // adjacencies and Mirror Context entries without one a label.
            RibRx::LocalLabelsFreed => self.refresh_local_labels(),
            // A configured SID (OSPF's) claimed a label this instance holds
            // for an Adjacency-SID or a Mirror Context: draw another for it,
            // and let this one go.
            RibRx::LabelRevoked { label } => {
                tracing::info!(label, "isis: local label given up to a configured SID");
                if let Some(pool) = self.local_pool.as_mut() {
                    pool.release(label);
                }
                self.forget_local_labels(Some(&[label]));
                self.refresh_local_labels();
            }
            // IS-IS claims no label for a configured SID.
            RibRx::LabelGranted { .. } => {}
            RibRx::LinkAdd(link) => {
                self.link_add(link);
            }
            RibRx::LinkUp(ifindex) => {
                self.link_state_up(ifindex);
            }
            RibRx::LinkDown(ifindex) => {
                self.link_state_down(ifindex);
            }
            RibRx::LinkDel(ifindex) => {
                self.link_del(ifindex);
            }
            RibRx::LinkMtu { ifindex, mtu } => {
                self.link_mtu(ifindex, mtu);
            }
            RibRx::LinkMac { ifindex, mac } => {
                self.link_mac(ifindex, mac);
            }
            RibRx::AddrAdd(addr) => {
                // isis_info!("Isis::AddrAdd {}", addr.addr);
                self.addr_add(addr);
            }
            RibRx::AddrDel(addr) => {
                // isis_info!("Isis::AddrDel {}", addr.addr);
                self.addr_del(addr);
            }
            RibRx::RouterIdUpdate(router_id) => {
                self.rib_router_id_update(router_id);
            }
            RibRx::HostnameUpdate(hostname) => {
                self.rib_hostname_update(hostname);
            }
            RibRx::SidDevice(name) => {
                self.sid_device = Some(name);
            }
            // Redistribute deliveries from RIB — initial walk (chunks
            // ending in `bulk: Eor`) plus steady-state deltas
            // (single-entry `bulk: More`). Stored in `redist_v{4,6}`
            // keyed by `(rtype, prefix)`; consumed at LSP-emit time.
            RibRx::RouteAdd { rtype, routes, .. } => {
                self.route_redist_add(rtype, routes);
            }
            RibRx::RouteDel { rtype, routes, .. } => {
                self.route_redist_del(rtype, routes);
            }
            // VRF master lifecycle (default instance only — a per-VRF
            // child's subscription is bound to its own table and never
            // owns sub-VRFs). The kernel `table_id` lets us bind a
            // child's RibClient so its SPF routes install into the VRF
            // table; the spawn waits until config intent exists too.
            RibRx::VrfAdd {
                name,
                table_id,
                ifindex,
            } => {
                self.vrf_add(name, table_id, ifindex);
            }
            RibRx::VrfDel { name } => {
                self.vrf_del(name);
            }
            _ => {
                //
            }
        }
    }

    /// Kernel VRF master appeared (or was replayed at subscribe time).
    /// Record its `table_id`/`ifindex`, and spawn the per-VRF IS-IS
    /// child if config intent for this VRF exists and it isn't already
    /// running. Default instance only.
    fn vrf_add(&mut self, name: String, table_id: u32, ifindex: u32) {
        self.rib_known_vrfs
            .insert(name.clone(), (table_id, ifindex));
        self.vrf_spawn_if_ready(&name);
        // A mirror-context route whose `via-vrf` is this VRF was dropped
        // by the RIB if the VRF's kernel table wasn't registered yet
        // (config apply races the netlink VRF creation). Now that the
        // table exists, re-run the reconcile so the protected locator's
        // End.DT46-into-VRF route installs. Idempotent (del-then-add).
        self.update_mirror_context_routes();
        // Same race for the SR-MPLS Mirror Context ILM: it needs the VRF's
        // `(table_id, vrf_ifindex)` to install, now available.
        self.update_mirror_context_labels();
    }

    /// Kernel VRF master removed. Despawn the child but KEEP its config
    /// log so a later `VrfAdd` (master re-created) respawns from intent.
    /// RIB reclaims the VRF's FIB table on its side. Default instance
    /// only.
    fn vrf_del(&mut self, name: String) {
        self.rib_known_vrfs.remove(&name);
        if self.vrf_registry.remove(&name).is_some() {
            super::vrf::despawn_isis_vrf(
                &name,
                &self.config_tx,
                &self.rib_subscriber,
                &self.policy_tx,
            );
        }
    }

    pub(super) fn route_redist_add(
        &mut self,
        rtype: crate::rib::RibType,
        batch: crate::rib::RouteBatch,
    ) {
        let changed = match batch {
            crate::rib::RouteBatch::V4(entries) => {
                let changed = !entries.is_empty();
                for e in entries {
                    self.redist_v4.insert((rtype, e.prefix), e);
                }
                changed
            }
            crate::rib::RouteBatch::V6(entries) => {
                let changed = !entries.is_empty();
                for e in entries {
                    self.redist_v6.insert((rtype, e.prefix), e);
                }
                changed
            }
        };
        if changed {
            self.reoriginate_self_lsps("redistribute route add");
        }
    }

    pub(super) fn route_redist_del(
        &mut self,
        rtype: crate::rib::RibType,
        batch: crate::rib::RouteBatch,
    ) {
        let mut changed = false;
        match batch {
            crate::rib::RouteBatch::V4(entries) => {
                for e in entries {
                    if self.redist_v4.remove(&(rtype, e.prefix)).is_some() {
                        changed = true;
                    }
                }
            }
            crate::rib::RouteBatch::V6(entries) => {
                for e in entries {
                    if self.redist_v6.remove(&(rtype, e.prefix)).is_some() {
                        changed = true;
                    }
                }
            }
        }
        if changed {
            self.reoriginate_self_lsps("redistribute route delete");
        }
    }

    /// Re-originate the fragment-0 self-LSP at both levels after a state
    /// change (e.g. a redistributed route added/withdrawn by RIB). Only
    /// fires for a level that already holds a self-LSP — matching
    /// `rib_router_id_update`; when no self-LSP exists yet the eventual
    /// initial origination reads the current `redist_v{4,6}` maps. The
    /// per-level `LspOriginate` events coalesce through the throttle, so
    /// a bulk RIB walk collapses into a single origination run rather
    /// than one per chunk.
    fn reoriginate_self_lsps(&self, reason: &str) {
        let key = IsisLspId::new(self.config.net.sys_id(), 0, 0);
        for level in [Level::L1, Level::L2] {
            if self.lsdb.get(&level).get(&key).is_some() {
                isis_event_trace!(
                    self.tracing,
                    LspOriginate,
                    &level,
                    "LSP Originate {} due to {}",
                    level,
                    reason
                );
                let _ = self.tx.send(Message::LspOriginate(level, None));
            }
        }
    }

    /// `RibRx::HostnameUpdate` handler: `system hostname` is the name
    /// TLV 137 carries when `router isis hostname` is not set. The RIB
    /// also sends it, unchanged, when the system itself was renamed
    /// (`--feature insomnia`), which matters to a router that has neither
    /// and advertises the OS name: so the stored value is not compared,
    /// the LSP's name is (`hostname_refresh`).
    fn rib_hostname_update(&mut self, hostname: Option<String>) {
        self.config.system_hostname = hostname;
        super::config::hostname_refresh(self);
    }

    fn rib_router_id_update(&mut self, router_id: Ipv4Addr) {
        let new = (!router_id.is_unspecified()).then_some(router_id);
        if self.config.rib_router_id == new {
            return;
        }
        self.config.rib_router_id = new;

        // Configured te_router_id wins; nothing to re-originate when the
        // RIB-derived id changes underneath an explicit override.
        if self.config.te_router_id.is_some() {
            return;
        }

        let key = IsisLspId::new(self.config.net.sys_id(), 0, 0);
        if self.lsdb.get(&Level::L1).get(&key).is_some() {
            isis_event_trace!(
                self.tracing,
                LspOriginate,
                &Level::L1,
                "LSP Originate L1 due to RIB router-id change"
            );
            self.tx
                .send(Message::LspOriginate(Level::L1, None))
                .unwrap();
        }
        if self.lsdb.get(&Level::L2).get(&key).is_some() {
            isis_event_trace!(
                self.tracing,
                LspOriginate,
                &Level::L2,
                "LSP Originate L2 due to RIB router-id change"
            );
            self.tx
                .send(Message::LspOriginate(Level::L2, None))
                .unwrap();
        }
    }

    async fn process_show_msg(&self, msg: DisplayRequest) {
        let (path, args) = path_from_command(&msg.paths);
        if let Some(f) = self.show_cb.get(&path) {
            let output = match f(self, args, msg.json) {
                Ok(result) => result,
                Err(e) => format!("Error formatting output: {}", e),
            };
            let _ = msg.resp.send(output).await;
        }
    }

    pub fn process_msg(&mut self, msg: Message) {
        match msg {
            Message::Srm(level, ifindex) => {
                let Some(mut link) = self.link_top(ifindex) else {
                    return;
                };
                flood::srm_advertise(&mut link, level, ifindex);
            }
            Message::Ssn(level, ifindex) => {
                let _sys_id = self.config.net.sys_id();
                let Some(mut link) = self.link_top(ifindex) else {
                    return;
                };
                flood::ssn_advertise(&mut link, level);
            }
            Message::Nfsm(ev, level, ifindex, sys_id) => {
                if ev != NfsmEvent::HoldTimerExpire {
                    return;
                }
                // Snapshot failure identity before teardown removes the
                // neighbor. The RIB acknowledgement is the activation
                // commit point for micro-loop avoidance.
                if let Some(link) = self.links.get(&ifindex)
                    && let Some(nbr) = link.state.nbrs.get(&level).get(&sys_id)
                {
                    let mut nexthops = BTreeSet::new();
                    nexthops.extend(nbr.addr4.keys().copied().map(std::net::IpAddr::V4));
                    nexthops.extend(nbr.addr6l.iter().copied().map(std::net::IpAddr::V6));
                    self.microloop_failure_begin(
                        level,
                        super::microloop::FailureCause::AdjacencyExpired,
                        ifindex,
                        BTreeSet::from([sys_id]),
                        nexthops,
                        false,
                    );
                }
                let Some(mut link) = self.link_top(ifindex) else {
                    return;
                };
                // Genuine hold-timer expiry: the peer is gone, so release the
                // BFD session too (release_bfd = true).
                nbr_hold_timer_expire(&mut link, level, sys_id, true);

                link.state.nbrs.get_mut(&level).remove(&sys_id);
            }
            Message::SpfCalc(level) => {
                // FIB hold-back: while restarting, skip SPF
                // entirely. Kernel routes from before the restart
                // are still installed (despawn_isis_graceful sent
                // ProtoQuiesce, not ProtoCleanup); recomputing and
                // installing new routes mid-restart would partially
                // overwrite that set with output from a
                // possibly-stale LSDB. `gr_restart_end` asks for the
                // authoritative SPF once the restart is over.
                if self.restarting.is_some() {
                    // The timer that sent this has fired. Left in its
                    // slot, it would keep every later SPF from being
                    // scheduled, after the restart too.
                    *self.spf_timer.get_mut(&level) = None;
                    super::area_proxy::learn_proxy_id(self);
                    return;
                }
                // Offloaded SPF: build the graph snapshot on the main
                // task, then dispatch Dijkstra + TI-LFA to
                // `tokio::task::spawn_blocking`. The worker sends the
                // result back as `Message::SpfDone`, which runs the
                // RIB build + diff on the main task. Mirrors the OSPF
                // pipeline in `ospf/inst.rs::process_message`.
                let tx = self.tx.clone();
                let mut top = self.top();
                if *top.spf_inflight.get(&level) {
                    // Another SPF is already running for this level —
                    // latch a follow-up so the completion path re-fires
                    // exactly one `SpfCalc` once it returns.
                    *top.spf_pending.get_mut(&level) = true;
                    return;
                }
                // Clear the slot first so a new schedule can arm a
                // timer if more LSDB changes arrive while the worker
                // is running; stamp the throttle so the next schedule
                // sees this run as the most recent.
                *top.spf_timer.get_mut(&level) = None;
                top.spf_throttle.get_mut(&level).mark_run();
                let Some(input) = build_spf_input(&mut top, level) else {
                    // No LSP of our own at this level: the level reaches
                    // nothing, and what its last run left is given up.
                    super::rib::apply_spf_without_root(&mut top, level);
                    return;
                };
                *top.spf_inflight.get_mut(&level) = true;
                tokio::task::spawn_blocking(move || {
                    let output = compute_spf(input);
                    let _ = tx.send(Message::SpfDone(Box::new(output)));
                });
            }
            Message::SpfDone(output) => {
                let level = output.level;
                let stale = self
                    .microloop
                    .output_is_stale(level, output.microloop_revision);
                let mut top = self.top();
                if !stale {
                    apply_spf_result(&mut top, *output);
                }
                *top.spf_inflight.get_mut(&level) = false;
                if std::mem::take(top.spf_pending.get_mut(&level)) {
                    let _ = self.tx.send(Message::SpfCalc(level));
                }
                // Reconcile the local (self-originated) Prefix-SID ILM.
                // Level-independent (config + global SR block, not SPF),
                // so done once here after `top`'s borrow ends rather than
                // in the per-level apply path; idempotent across L1/L2.
                if !stale {
                    update_self_sid_ilm(self);
                }
                // The LSDB is settled after SPF — push the BGP-LS producer's
                // delta to BGP (RFC 9552). `top` is no longer used, so its
                // mutable borrow of `self` has ended (NLL) and the disjoint
                // field borrows inside `bgp_ls_produce` are free.
                if !stale {
                    self.bgp_ls_produce();
                }
                // Recompute Area Proxy leader election + readiness from
                // the settled LSDB. Every LSDB insert path schedules SPF,
                // so this (with the expiry hook in `process_lsdb`) sees
                // every mutation. Runs even on a stale microloop
                // revision — the LSDB itself is current.
                super::area_proxy::refresh(self);
            }
            Message::MicroloopActivation {
                level,
                failure_id,
                activated,
                rewired,
                evicted,
            } => self.microloop_activation_result(level, failure_id, activated, rewired, evicted),
            Message::MicroloopExpire { level, token } => {
                self.microloop_expire(level, token);
            }
            Message::MicroloopCandidateExpire { level, failure_id } => {
                self.microloop_candidate_expire(level, failure_id);
            }
            Message::Recv(packet, ifindex, mac) => {
                let Some(mut top) = self.link_top(ifindex) else {
                    return;
                };
                let _ = process_packet(&mut top, packet, ifindex, mac);
            }
            Message::LspOriginate(level, floor) => {
                self.schedule_lsp_originate(level, floor);
            }
            Message::LspGenFire(level) => {
                // Commit gate: a timer armed before `CommitStart` can
                // fire mid-commit, and running now would snapshot
                // half-applied config. Park the run — the accumulated
                // floor stays in `lsp_gen_pending_floor` (no take, no
                // mark_run) — and let the `CommitEnd` flush re-arm
                // through the throttle.
                if self.in_commit {
                    *self.pending_lsp_gen.get_mut(&level) = true;
                    *self.lsp_gen_timer.get_mut(&level) = None;
                    return;
                }
                // Pull the accumulated floor for the burst, run the
                // origination, then stamp throttle completion and clear
                // the timer slot so the next event can re-arm.
                let floor = self.lsp_gen_pending_floor.get_mut(&level).take();
                self.process_lsp_originate(level, floor);
                self.lsp_gen_throttle.get_mut(&level).mark_run();
                *self.lsp_gen_timer.get_mut(&level) = None;
            }
            Message::LspPurge(level, lsp_id) => {
                self.process_lsp_purge(level, lsp_id);
            }
            Message::DisOriginate(level, neighbor_id, base) => {
                self.schedule_dis_originate(level, neighbor_id, base);
            }
            Message::ProxyOriginate(base) => {
                // No dedicated throttle: fired from `area_proxy::refresh`,
                // which is itself paced by the SPF backoff, and the
                // handler's content compare makes repeats free.
                super::area_proxy::process_originate(self, base);
            }
            Message::DisGenFire(level, neighbor_id) => {
                // Commit gate: same contract as LspGenFire — park the
                // run (base stays accumulated, no mark_run) and let the
                // CommitEnd flush re-arm through the throttle.
                if self.in_commit {
                    self.pending_dis_gen.get_mut(&level).insert(neighbor_id);
                    self.dis_gen_timer.get_mut(&level).remove(&neighbor_id);
                    return;
                }
                let base = self
                    .dis_gen_pending_base
                    .get_mut(&level)
                    .remove(&neighbor_id)
                    .flatten();
                self.process_dis_originate(level, neighbor_id, base);
                if let Some(throttle) = self.dis_gen_throttle.get_mut(&level).get_mut(&neighbor_id)
                {
                    throttle.mark_run();
                }
                self.dis_gen_timer.get_mut(&level).remove(&neighbor_id);
            }
            Message::Ifsm(ev, ifindex, level) => {
                self.process_ifsm(ev, ifindex, level);
            }
            Message::Lsdb(ev, level, key) => {
                self.process_lsdb(ev, level, key);
            }
            Message::AdjacencyUp(level, ifindex) => {
                // A neighbor returning before the fixed deadline invalidates
                // the local-failure predicate even when no BFD session owns
                // the recovery event.
                self.microloop_abort_ifindex(ifindex);
                self.schedule_lsp_originate(level, None);

                let Some(mut link) = self.link_top(ifindex) else {
                    return;
                };

                if link.is_p2p() {
                    // 7.3.17 Making the update reliable.
                    //
                    // When a point-to-point circuit (including non-DA DED circuits and virtual
                    // links) starts (or restarts), the IS shall
                    //
                    // a) set SRMflag for that circuit on all LSPs, and
                    srm_set_for_all_lsp(&mut link, level);

                    // b) send a Complete set of Complete Sequence Numbers PDUs on that circuit.
                    *link.timer.csnp.get_mut(&level) = Some(csnp_timer(&link, level));
                }
            }
            Message::LspSeqWrapClear(level, frag_id) => {
                self.process_lsp_seq_wrap_clear(level, frag_id);
            }
            Message::BfdSubscribe(key) => {
                self.process_bfd_subscribe(key);
            }
            Message::BfdUnsubscribe(key) => {
                self.process_bfd_unsubscribe(key);
            }
            Message::BfdHeldExpire(key) => {
                self.process_bfd_held_expire(&key);
            }
            Message::StampReconcile(ifindex) => {
                self.stamp_reconcile_link(ifindex);
            }
            Message::IlmHoldExpire => {
                self.ilm_hold_timer = None;
                super::rib::ilm_hold_expire(self);
            }
            Message::GrRestartExit => {
                // Drain window elapsed. The supervisor (systemd /
                // operator) is trusted to restart us. Kernel routes
                // tagged RibType::Isis survive because no
                // ProtoCleanup is dispatched.
                tracing::info!("[GR Restart] drain complete; exiting process");
                std::process::exit(0);
            }
            Message::GrRestartAbort => {
                // Auto-abort fired (grace window expired without
                // exit-success). Per RFC 5306 §3.1, exit-failure
                // means we set the OL bit on our self-LSPs and
                // resume operation as a last-resort transit; the
                // OL clears 30s later (Message::ClearOverload).
                tracing::warn!(
                    "[GR Restart] grace window expired without exit-success; setting OL bit"
                );
                self.gr_restart_expire();
            }
            Message::GrNeighborUp(sys_id) => {
                self.gr_check_exit_success(sys_id);
            }
            Message::ClearOverload => {
                self.clear_overload();
            }
            Message::GrT1Tick => {
                if self.restarting.is_some() {
                    self.kick_hello_all_links();
                }
            }
            Message::EgressRetentionExpire { level, locator } => {
                let mut top = self.top();
                egress_retention_expire(&mut top, level, locator);
            }
        }
    }

    /// Forward a `Subscribe` to the BFD instance with `"isis"` as the
    /// ClientId. No-op when BFD is not configured.
    /// Drive the BGP-LS producer (RFC 9552): re-walk the LSDB, diff against
    /// the last-advertised set, and push add/withdraw deltas to BGP. The
    /// three field borrows are disjoint, so this `&mut self` method composes
    /// cleanly. No-op when BGP isn't wired (`bgp_tx` is `None`).
    fn bgp_ls_produce(&mut self) {
        super::bgp_ls::produce(
            &self.lsdb,
            &mut self.bgp_ls_advertised,
            self.bgp_tx.as_ref(),
        );
    }

    fn process_bfd_subscribe(&self, key: crate::bfd::session::SessionKey) {
        let Some(tx) = self.bfd_client_tx.as_ref() else {
            isis_bfd_trace!(
                self.tracing.bfd_trace(),
                info,
                ?key,
                "isis: bfd not configured; skipping subscribe"
            );
            return;
        };
        // Resolve the interface's effective offload config (per-interface
        // `bfd {}` merged over the instance-level `router isis { bfd {} }`
        // default) and pass it in the session params. The BFD instance gates
        // Echo further to single-hop with a live reflector; both families
        // work (a v6 adjacency runs Echo over the link-local pair).
        let eff = self
            .links
            .get(&key.ifindex)
            .map(|l| l.config.bfd.resolve(&self.config.bfd))
            .unwrap_or_else(|| super::link::LinkBfdConfig::default().resolve(&self.config.bfd));
        let (echo_mode, echo_rx_us, echo_tx_us) = match eff.echo_mode {
            Some(mode) => (
                mode,
                eff.echo_receive_ms.saturating_mul(1000),
                eff.echo_transmit_ms.saturating_mul(1000),
            ),
            None => (crate::bfd::session::EchoMode::Off, 0, 0),
        };
        let _ = tx.send(crate::bfd::inst::ClientReq::Subscribe {
            client: "isis".to_string(),
            key,
            // Only the offload params (Echo + detect-offload) are wired here;
            // everything else uses the BFD session defaults.
            params: crate::bfd::session::SessionParams {
                echo_mode,
                required_min_echo_rx_us: echo_rx_us,
                echo_transmit_us: echo_tx_us,
                detect_offload: eff.detect_offload,
                ..crate::bfd::session::SessionParams::default()
            },
            notifier: self.bfd_event_tx.clone(),
        });
    }

    /// Re-evaluate BFD for every Up adjacency on every interface — used by the
    /// `bfd {}` config callbacks (per-interface and instance-level), whose
    /// changes (notably a blanket `enabled`) affect adjacencies that are already
    /// Up. Subscribe / Unsubscribe is idempotent at the BFD instance (keyed by
    /// client+key), so we can re-drive without tracking per-adjacency state;
    /// a re-Subscribe also applies Echo-param changes to the live session
    /// (`Bfd::update_echo_params`), so flipping `echo-mode` at runtime takes
    /// effect on commit.
    ///
    /// Where BFD is now off, the session kept for a neighbour held down
    /// since it failed is given back too, with the pin and the timer that
    /// stands in for the neighbour's hold timer. The neighbour is not Up,
    /// so its session was not among those above, and it stayed: BFD went on
    /// probing a path the configuration had taken it off, for as long as
    /// the neighbour's Hellos came, and a later failure of that session
    /// took down an adjacency BFD was no longer configured for. The pin
    /// stayed with it, to hold the neighbour down again the moment BFD was
    /// configured back. With BFD off the adjacency is the Hellos' alone:
    /// nothing holds it down, and it is up on the next one.
    pub(crate) fn bfd_reconcile_all(&mut self) {
        if self.bfd_client_tx.is_none() {
            return;
        }
        let mut actions: Vec<(crate::bfd::session::SessionKey, bool)> = Vec::new();
        for (ifindex, link) in self.links.map.iter_mut() {
            let enable = link.config.bfd.resolve(&self.config.bfd).enable;
            for key in Self::link_bfd_keys(*ifindex, link) {
                actions.push((key, enable));
            }
            if enable {
                continue;
            }
            for (key, _) in link.state.bfd_holddown_nbr.drain() {
                actions.push((key, false));
            }
            for level in [Level::L1, Level::L2] {
                link.state.bfd_holddown.get_mut(&level).clear();
            }
            link.timer.bfd_held.clear();
        }
        for (key, enable) in actions {
            if enable {
                self.process_bfd_subscribe(key);
            } else {
                self.process_bfd_unsubscribe(key);
            }
        }
    }

    /// Forward an `Unsubscribe` to the BFD instance. No-op when BFD
    /// is not configured.
    fn process_bfd_unsubscribe(&self, key: crate::bfd::session::SessionKey) {
        let Some(tx) = self.bfd_client_tx.as_ref() else {
            return;
        };
        let _ = tx.send(crate::bfd::inst::ClientReq::Unsubscribe {
            client: "isis".to_string(),
            key,
        });
    }

    /// Re-evaluate the STAMP measurement session for every interface —
    /// the `ConfigOp::CommitEnd` hook, so any committed change that can
    /// flip a session (measurement enable/interval, network-type, afi
    /// enable, ...) is reconciled without per-callback wiring.
    pub(crate) fn stamp_reconcile_all(&mut self) {
        if self.stamp_client_tx.is_none() {
            return;
        }
        let ifindexes: Vec<u32> = self.links.iter().map(|(ifindex, _)| *ifindex).collect();
        for ifindex in ifindexes {
            self.stamp_reconcile_link(ifindex);
        }
    }

    /// Diff the measurement session this link *should* hold (config
    /// enabled ∧ P2P circuit ∧ an Up adjacency ∧ a usable address pair)
    /// against the tracked subscription, and (un)subscribe on the
    /// edges only. Tearing a session down also clears the link's
    /// measured values — they must not survive into the next adjacency
    /// (or stay advertised after a disable) — and re-originates.
    pub(crate) fn stamp_reconcile_link(&mut self, ifindex: u32) {
        if self.stamp_client_tx.is_none() {
            return;
        }
        let Some(link) = self.links.get(&ifindex) else {
            return;
        };

        // Desired session for the current config + adjacency state.
        // Same address selection as `bfd_reconcile_all`: v4-preferred /
        // v6-link-local fallback, the interface's own address × the
        // first Up neighbor's (P2P has at most one neighbor per level).
        // A v6-only adjacency thus yields a link-local v6 session whose
        // scope is the link's ifindex.
        let desired = if link.config.te_metric_measurement.enabled() && link.is_p2p() {
            let local_v4 = super::link::v4_primary(&link.state.v4addr).map(|e| e.prefix.addr());
            let local_v6ll = super::link::v6ll_pick(&link.state.v6laddr);
            let nbr = [Level::L1, Level::L2].iter().find_map(|level| {
                link.state
                    .nbrs
                    .get(level)
                    .values()
                    .find(|nbr| nbr.state == NfsmState::Up)
            });
            let remote_v4 =
                nbr.and_then(|n| super::link::nbr_v4_pick(&link.state.v4addr, &n.addr4));
            let remote_v6ll = nbr.and_then(|n| super::link::nbr_v6ll_pick(&n.addr6l));
            super::packet::bfd_session_addrs(local_v4, remote_v4, local_v6ll, remote_v6ll).map(
                |(local, remote)| {
                    (
                        crate::stamp::session::SessionKey {
                            local,
                            remote,
                            ifindex,
                        },
                        link.config.te_metric_measurement.resolve(),
                    )
                },
            )
        } else {
            None
        };

        if desired == link.state.stamp_session {
            return;
        }
        let stale = link.state.stamp_session;
        // Unsubscribe only when the subscription really ends or moves
        // to a different key. A params-only edit (interval, damping
        // period, anomaly bounds) re-subscribes in place: the STAMP
        // side then retunes and adopts the new bounds while keeping
        // this client's anomaly hysteresis, so changing an unrelated
        // timer cannot clear a standing A bit that the delay has not
        // yet dropped below the reuse bound to earn.
        let torn_down = stale.is_some_and(|(key, _)| desired.map(|(k, _)| k) != Some(key));
        if torn_down && let Some((key, _)) = stale {
            self.stamp_unsubscribe(key);
        }
        if let Some((key, params)) = desired {
            self.stamp_subscribe(key, params);
        }
        let Some(link) = self.links.get_mut(&ifindex) else {
            return;
        };
        link.state.stamp_session = desired;
        // A torn-down session's measured values are stale the moment
        // the subscription ends — clear and re-advertise (static
        // config, if any, takes back over via `te_metric_effective`).
        // A params-only edit keeps measuring, so its values stand.
        if torn_down && link.state.measured_te_metric != super::link::LinkTeMetric::default() {
            link.state.measured_te_metric = super::link::LinkTeMetric::default();
            let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
            let _ = self.tx.send(Message::LspOriginate(Level::L2, None));
        }
    }

    fn stamp_subscribe(
        &self,
        key: crate::stamp::session::SessionKey,
        params: crate::stamp::session::SessionParams,
    ) {
        let Some(tx) = self.stamp_client_tx.as_ref() else {
            return;
        };
        let _ = tx.send(crate::stamp::client::ClientReq::Subscribe {
            client: self.proto_label.clone(),
            key,
            params,
            notifier: self.stamp_event_tx.clone(),
        });
    }

    fn stamp_unsubscribe(&self, key: crate::stamp::session::SessionKey) {
        let Some(tx) = self.stamp_client_tx.as_ref() else {
            return;
        };
        let _ = tx.send(crate::stamp::client::ClientReq::Unsubscribe {
            client: self.proto_label.clone(),
            key,
        });
    }

    /// A STAMP update arrived — the complete measured state this IGP
    /// should advertise for the link: store it and re-originate so the
    /// RFC 8570 sub-TLVs (and flex-algo metric-type-1 SPF inputs)
    /// reflect it. Delay and loss are independent: a `None` for either
    /// withdraws only its own sub-TLVs, unless static config backs them
    /// ([`super::link::IsisLink::te_metric_effective`]).
    pub(crate) fn process_stamp_event(&mut self, event: crate::stamp::client::StampEvent) {
        let crate::stamp::client::StampEvent::MetricUpdate { key, delay, loss } = event;
        let Some(link) = self.links.get_mut(&key.ifindex) else {
            return;
        };
        // Only the tracked session may write — a late event from a
        // just-unsubscribed key must not resurrect stale values.
        if link.state.stamp_session.map(|(k, _)| k) != Some(key) {
            return;
        }
        // Delay and loss arrive together but independently (measured-loss
        // design D9): each `None` withdraws only its own sub-TLVs.
        link.state.measured_te_metric = super::link::LinkTeMetric {
            unidirectional_delay: delay.map(|d| d.avg),
            min_delay: delay.map(|d| d.min),
            max_delay: delay.map(|d| d.max),
            delay_variation: delay.map(|d| d.variation),
            loss: loss.map(|l| l.value),
            // Per-value flags: the average drives its own
            // sub-TLV, the two bounds jointly drive the Min/Max
            // sub-TLV's single bit. `merged_over` drops whichever
            // of them the operator pinned.
            delay_anomalous: delay.is_some_and(|d| d.anomaly.avg),
            min_anomalous: delay.is_some_and(|d| d.anomaly.min),
            max_anomalous: delay.is_some_and(|d| d.anomaly.max),
            loss_anomalous: loss.is_some_and(|l| l.anomalous),
        };
        tracing::info!(
            ifindex = key.ifindex,
            ?delay,
            ?loss,
            "isis: stamp metric update applied"
        );
        let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
        let _ = self.tx.send(Message::LspOriginate(Level::L2, None));
    }

    fn process_lsp_originate(&mut self, level: Level, seq_floor: Option<u32>) {
        if !has_level(self.config.is_type(), level) {
            return;
        }
        // Participation may have changed since the last origination; bring
        // the per-algorithm SRv6 SIDs in line before the LSP advertising
        // them is built.
        self.reconcile_flex_algo_participation();
        let mut top = self.top();
        // lsp_generate returns an empty Vec when origination is
        // suppressed (seq-wrap freeze active). It otherwise returns
        // one IsisLsp per fragment of the self-originated set
        // (fragment 0 always present plus N higher-numbered fragments
        // when distributable TLVs exceed lsp_mtu_size).
        let fragments = lsp_generate(&mut top, level, seq_floor);
        if fragments.is_empty() {
            return;
        }

        // Highest fragment id produced this round; trailing fragments
        // beyond this need to be purged from the LSDB so peers flush
        // stale state (a fragment that becomes empty after a topology
        // shrink stays in the LSDB until we emit a RemainingLifetime=0
        // version of it).
        let max_frag = fragments
            .iter()
            .map(|l| l.lsp_id.fragment_id())
            .max()
            .unwrap_or(0);

        // Multi-fragment originations get a single trace line at the
        // top of the burst — easier to follow than scanning N separate
        // `[LspOriginate]` lines for a fragmented set. Logged only
        // when there's actual fragmentation since the per-fragment
        // detail is already covered by `lsp_generate`.
        if fragments.len() > 1 {
            let total_bytes: usize = fragments.iter().map(|l| l.pdu_len as usize).sum();
            isis_event_trace!(
                top.tracing,
                LspOriginate,
                &level,
                "[LspFragPack] {} fragments emitted, {} bytes total",
                fragments.len(),
                total_bytes
            );
        }

        let auth_cfg = super::lsp::level_auth_cfg(top.config, level).clone();
        let resolved = super::auth::resolve_send(&auth_cfg, top.key_chains, chrono::Utc::now());
        for mut frag in fragments {
            let buf = lsp_emit(&mut frag, level, resolved.as_ref());
            let lsp_id = frag.lsp_id;
            insert_self_originate(&mut top, level, frag, Some(buf.to_vec()));
            top.lsdb.get_mut(&level).srm_set_all(top.tx, level, &lsp_id);
        }

        // Tail-purge: any self-originated fragment with a fragment_id
        // above what we just produced is orphaned — its TLVs migrated
        // into a lower fragment on this build (or the originator's
        // total TLV footprint shrank). Send a Purge for each so the
        // network flushes them; the standard purge path emits a
        // RemainingLifetime=0 LSP at a bumped seq.
        let self_sys = top.config.net.sys_id();
        let orphans: Vec<IsisLspId> = top
            .lsdb
            .get(&level)
            .iter()
            .filter(|(id, lsa)| {
                lsa.originated
                    && id.sys_id() == self_sys
                    && !id.is_pseudo()
                    && id.fragment_id() > max_frag
            })
            .map(|(id, _)| *id)
            .collect();
        // Purge trailing fragments synchronously as part of this generation.
        // Otherwise an SPF could snapshot the new fragment 0 together with
        // an old higher fragment, yet carry the newly committed generation.
        // `insert_self_originate` still floods and schedules SPF normally.
        for lsp_id in orphans {
            Self::process_lsp_purge_top(&mut top, level, lsp_id, self_sys);
        }

        let generation = top.microloop.self_lsp_committed(level);
        tracing::debug!(
            level = %level,
            self_lsp_generation = generation,
            fragments = max_frag as usize + 1,
            "isis: complete self router-LSP generation committed"
        );
    }

    /// Throttle-aware front door for self-LSP origination. Multiple
    /// triggers (config edits, AdjacencyUp, peer-flooded-our-LSP-back)
    /// arriving within the lsp-gen-interval window coalesce into a
    /// single `process_lsp_originate` run. The seq-number floor is
    /// folded across the burst as `max(existing, new)` so the
    /// resulting LSP bumps past the highest seq any peer demanded.
    fn schedule_lsp_originate(&mut self, level: Level, seq_floor: Option<u32>) {
        // Fold this event's seq_floor into the burst-wide accumulator.
        let pending = self.lsp_gen_pending_floor.get_mut(&level);
        *pending = match (*pending, seq_floor) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };

        // Commit gate: park instead of arming — a run scheduled now
        // could fire before the commit finishes streaming and snapshot
        // half-applied config. `CommitEnd` re-enters here with the gate
        // open, one consolidated request per level per commit.
        if self.in_commit {
            *self.pending_lsp_gen.get_mut(&level) = true;
            return;
        }

        // Already armed — the in-flight run will consume the accumulator.
        if self.lsp_gen_timer.get(&level).is_some() {
            return;
        }

        let wait_ms = self.lsp_gen_throttle.get_mut(&level).schedule(
            self.config.lsp_gen_initial_wait(),
            self.config.lsp_gen_secondary_wait(),
            self.config.lsp_gen_maximum_wait(),
        );

        let tx = self.tx.clone();
        *self.lsp_gen_timer.get_mut(&level) = Some(Timer::once_ms(wait_ms as u64, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::LspGenFire(level));
            }
        }));
    }

    /// Throttle-aware front door for pseudonode (DIS) LSP origination —
    /// the per-pseudonode sibling of `schedule_lsp_originate`. A LAN
    /// adjacency burst (several members joining within the window)
    /// collapses into one regenerate+flood per pseudonode instead of
    /// one per transition, sustained membership churn backs off through
    /// the same lsp-gen-interval knobs, and the commit gate keeps a
    /// mid-commit DIS change from originating half-applied config (the
    /// pseudonode LSP carries the per-level auth TLV). The §7.3.16.4
    /// seq base folds across the burst as `max(existing, new)`, exactly
    /// like the self-LSP floor.
    fn schedule_dis_originate(
        &mut self,
        level: Level,
        neighbor_id: IsisNeighborId,
        base: Option<u32>,
    ) {
        let pending = self
            .dis_gen_pending_base
            .get_mut(&level)
            .entry(neighbor_id)
            .or_insert(None);
        *pending = match (*pending, base) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (Some(a), None) => Some(a),
            (None, b) => b,
        };

        // Commit gate: park instead of arming (see
        // `schedule_lsp_originate`).
        if self.in_commit {
            self.pending_dis_gen.get_mut(&level).insert(neighbor_id);
            return;
        }

        // Already armed — the in-flight run will consume the base.
        if self.dis_gen_timer.get(&level).contains_key(&neighbor_id) {
            return;
        }

        let wait_ms = self
            .dis_gen_throttle
            .get_mut(&level)
            .entry(neighbor_id)
            .or_default()
            .schedule(
                self.config.lsp_gen_initial_wait(),
                self.config.lsp_gen_secondary_wait(),
                self.config.lsp_gen_maximum_wait(),
            );

        let tx = self.tx.clone();
        self.dis_gen_timer.get_mut(&level).insert(
            neighbor_id,
            Timer::once_ms(wait_ms as u64, move || {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(Message::DisGenFire(level, neighbor_id));
                }
            }),
        );
    }

    fn process_lsp_purge_top(
        top: &mut IsisTop,
        level: Level,
        lsp_id: IsisLspId,
        own_sys_id: IsisSysId,
    ) {
        // Get current LSP if it exists. `saturating_add` so the
        // seq-number-wrap purge path (existing = u32::MAX - 1) emits
        // a final LSP at u32::MAX without panicking; the freeze
        // installed by lsp_generate then prevents a follow-on bump.
        let seq_number = if let Some(existing) = top.lsdb.get(&level).get(&lsp_id) {
            existing.lsp.seq_number.saturating_add(1)
        } else {
            isis_event_trace!(
                top.tracing,
                LspPurge,
                &level,
                "Cannot purge LSP {} - not found in LSDB",
                lsp_id
            );
            return;
        };

        // Create purged LSP with incremented sequence number. Body
        // construction lives in `build_self_originated_purge` so
        // the RFC 6232 POI stamp is unit-testable without standing
        // up the full instance.
        let mut purged_lsp = build_self_originated_purge(lsp_id, seq_number, level, own_sys_id);

        // Emit and flood the purged LSP. Purge auth follows
        // RFC 6232: the zero-lifetime LSP still carries the
        // per-level Auth TLV so receivers can verify it.
        let auth_cfg = super::lsp::level_auth_cfg(top.config, level).clone();
        let resolved = super::auth::resolve_send(&auth_cfg, top.key_chains, chrono::Utc::now());
        // The encoded purge MUST be handed to `insert_self_originate`
        // — `srm_advertise` reads `lsa.bytes` to flood, and an empty
        // bytes vector silently drops the send. Previously the buf
        // was discarded, so the POI stamp landed in the LSDB but
        // never reached peers.
        let buf = lsp_emit(&mut purged_lsp, level, resolved.as_ref());
        insert_self_originate(top, level, purged_lsp, Some(buf.to_vec()));

        top.lsdb.get_mut(&level).srm_set_all(top.tx, level, &lsp_id);
    }

    fn process_lsp_purge(&mut self, level: Level, lsp_id: IsisLspId) {
        // Capture sys-id before `self.top()` takes the mutable borrow
        // of `self.config`; needed for the RFC 6232 POI stamp below.
        let own_sys_id = self.config.net.sys_id();
        let mut top = self.top();
        Self::process_lsp_purge_top(&mut top, level, lsp_id, own_sys_id);
    }

    /// ISO 10589 §7.3.16.4 wait expired for one specific fragment:
    /// drop the per-fragment freeze entry, drop that fragment's
    /// purged self-LSP record from the local LSDB so the next
    /// `lsp_generate` sees no existing entry and computes seq = 1
    /// for it, then kick LSP origination.
    fn process_lsp_seq_wrap_clear(&mut self, level: Level, frag_id: u8) {
        isis_event_trace!(
            self.tracing,
            LspOriginate,
            &level,
            "[LspSeqWrap] fragment {} MaxAge wait expired — clearing freeze and re-originating from seq 1",
            frag_id
        );
        self.lsp_seq_wrap_wait.get_mut(&level).remove(&frag_id);

        let lsp_id = IsisLspId::new(self.config.net.sys_id(), 0, frag_id);
        self.lsdb.get_mut(&level).remove(&lsp_id);

        let _ = self.tx.send(Message::LspOriginate(level, None));
    }

    fn process_dis_originate(
        &mut self,
        level: Level,
        neighbor_id: IsisNeighborId,
        base: Option<u32>,
    ) {
        if !has_level(self.config.is_type(), level) {
            return;
        }
        let mut top = self.top();

        let Some(ifindex) = resolve_dis_ifindex(top.links, level, neighbor_id) else {
            isis_event_trace!(
                top.tracing,
                LspOriginate,
                &level,
                "[DisOriginate] no DIS link found for {} at {} - skip",
                neighbor_id,
                level
            );
            return;
        };

        // dis_generate returns the per-fragment Vec for this
        // pseudonode (fragment 0 always present; higher fragments
        // when the LAN's neighbor list spills past lsp_mtu_size).
        // Empty Vec = the link no longer holds the DIS adjacency or
        // (future) a freeze is in effect.
        let fragments = dis_generate(&mut top, level, ifindex, base);
        if fragments.is_empty() {
            return;
        }

        // Idempotency (ISO 10589 §7.3.16 / minimumLSPGenerationInterval
        // intent): only re-originate when the pseudonode's IS-reach
        // member set actually changed. `dis_selection` fires DisOriginate
        // on every LAN adjacency transition, and the §7.3.16.4 reflection
        // path re-fires it when a peer echoes a higher seq — without this
        // guard each trigger would bump the sequence and re-flood, and the
        // reflected bump would loop the sequence unbounded. A pseudonode
        // LSP carries only its members, in TLV 22, in the old-style TLV 2
        // or in both as the metric style has it, so comparing the members
        // each TLV lists is exact and ignores auth/other TLVs — and a
        // change of metric style, which moves the same members to another
        // TLV, is a change. `base = Some` means we must reclaim ownership
        // above a reflected seq, so originate regardless.
        if base.is_none() {
            let members = super::lsp::pseudonode_members;
            let new_members: std::collections::BTreeSet<_> =
                fragments.iter().flat_map(members).collect();
            let self_sys = top.config.net.sys_id();
            let pseudo_id = neighbor_id.pseudo_id();
            let cur_members: std::collections::BTreeSet<_> = top
                .lsdb
                .get(&level)
                .iter()
                .filter(|(id, lsa)| {
                    lsa.originated
                        && id.sys_id() == self_sys
                        && id.pseudo_id() == pseudo_id
                        && id.is_pseudo()
                })
                .flat_map(|(_, lsa)| members(&lsa.lsp))
                .collect();
            if !cur_members.is_empty() && new_members == cur_members {
                return;
            }
        }

        let max_frag = fragments
            .iter()
            .map(|l| l.lsp_id.fragment_id())
            .max()
            .unwrap_or(0);

        let auth_cfg = super::lsp::level_auth_cfg(top.config, level).clone();
        let resolved = super::auth::resolve_send(&auth_cfg, top.key_chains, chrono::Utc::now());
        for mut frag in fragments {
            let buf = lsp_emit(&mut frag, level, resolved.as_ref());
            let lsp_id = frag.lsp_id;
            insert_self_originate(&mut top, level, frag, Some(buf.to_vec()));
            top.lsdb.get_mut(&level).srm_set_all(top.tx, level, &lsp_id);
        }

        // Tail-purge: prior pseudonode fragments above `max_frag`
        // for this specific (sys_id, pseudo_id) are orphaned and
        // must be retired so peers flush them. Same shape as the
        // router-LSP tail-purge in `process_lsp_originate`, but
        // keyed on the pseudonode's neighbor id rather than our
        // own sys-id.
        let self_sys = self.config.net.sys_id();
        let pseudo_id = neighbor_id.pseudo_id();
        let orphans: Vec<IsisLspId> = self
            .lsdb
            .get(&level)
            .iter()
            .filter(|(id, lsa)| {
                lsa.originated
                    && id.sys_id() == self_sys
                    && id.pseudo_id() == pseudo_id
                    && id.is_pseudo()
                    && id.fragment_id() > max_frag
            })
            .map(|(id, _)| *id)
            .collect();
        for lsp_id in orphans {
            let _ = self.tx.send(Message::LspPurge(level, lsp_id));
        }
    }

    fn process_ifsm(&mut self, ev: IfsmEvent, ifindex: u32, level: Option<Level>) {
        let Some(mut top) = self.link_top(ifindex) else {
            return;
        };
        match ev {
            IfsmEvent::Start => {
                ifsm::start(&mut top);
            }
            IfsmEvent::Stop => {
                ifsm::stop(&mut top);
            }
            IfsmEvent::HelloTimerExpire => {
                if let Some(level) = level {
                    let _ = ifsm::hello_send(&mut top, level);
                }
            }
            IfsmEvent::CsnpTimerExpire => {
                if let Some(level) = level {
                    csnp_send(&mut top, level);
                }
            }
            IfsmEvent::HelloOriginate => match level {
                Some(level) => ifsm::hello_originate(&mut top, level),
                None => {
                    // In case of level is None, originate both L1/L2 Hello.
                    ifsm::hello_originate(&mut top, Level::L1);
                    ifsm::hello_originate(&mut top, Level::L2);
                }
            },
            IfsmEvent::DisSelection => match level {
                Some(level) => {
                    // Consume the debounce slot so the next trigger re-arms
                    // it (a trigger that lands while we are running here
                    // then schedules a fresh follow-up election).
                    *top.timer.dis.get_mut(&level) = None;
                    ifsm::dis_selection(&mut top, level);
                }
                None => {
                    // Level-agnostic re-election (e.g. a `priority` config
                    // change on the interface, which fires DisSelection
                    // with no level): run both levels. `dis_selection` is a
                    // no-op for a level with no Up neighbours, so this is
                    // safe on a link that only runs one level. Without this
                    // the priority change was silently dropped and the DIS
                    // never re-elected — a higher-priority router could not
                    // take over an already-elected LAN (ISO 10589 §8.4.5).
                    for lvl in [Level::L1, Level::L2] {
                        *top.timer.dis.get_mut(&lvl) = None;
                        ifsm::dis_selection(&mut top, lvl);
                    }
                }
            },
        }
    }

    fn process_lsdb(&mut self, ev: LsdbEvent, level: Level, key: IsisLspId) {
        use LsdbEvent::*;
        // RFC 5306 §3.1: during restart, we MUST NOT re-originate
        // our self-LSPs at a higher sequence number — helpers
        // would treat the bump as a topology change and trip their
        // MaxSeqAdvance recovery, tearing the restart down. Skip
        // both expiry arms: refresh would bump seq, and removal
        // would age out the restored LSPs that 5e-i parked here.
        // The timers fire once, so keep the event for the end of the
        // restart.
        if let Some(state) = self.restarting.as_mut() {
            state.deferred_lsdb.push((ev, level, key));
            return;
        }
        let mut top = self.top();
        match ev {
            RefreshTimerExpire => {
                lsdb::refresh_lsp(&mut top, level, key);
            }
            HoldTimerExpire => {
                lsdb::expire_lsp(&mut top, level, key);
            }
        }
        // Recompute the Area Proxy election here so a dead leader's
        // aged-out LSP triggers re-election at once, ahead of the SPF
        // run the expiry schedules.
        super::area_proxy::refresh(self);
    }

    pub async fn event_loop(&mut self) {
        loop {
            match self.rib_rx.recv().await {
                Some(RibRx::EoR) => break,
                Some(msg) => self.process_rib_msg(msg),
                None => break,
            }
        }
        loop {
            tokio::select! {
                Some(msg) = self.rib_rx.recv() => {
                    self.process_rib_msg(msg);
                }
                Some(msg) = self.cm.rx.recv() => {
                    self.process_cm_msg(msg);
                }
                Some(msg) = self.show.rx.recv() => {
                    self.process_show_msg(msg).await;
                }
                Some(msg) = self.rx.recv() => {
                    self.process_msg(msg);
                }
                Some(msg) = self.sr_rx.recv() => {
                    self.process_sr_rx(msg);
                }
                Some(event) = self.bfd_event_rx.recv() => {
                    self.process_bfd_event(event);
                }
                Some(event) = self.stamp_event_rx.recv() => {
                    self.process_stamp_event(event);
                }
                Some(msg) = self.policy_rx.recv() => {
                    self.process_policy_msg(msg);
                }
            }
            self.rearm_ilm_hold();
        }
    }

    /// Keep one timer on the first held Prefix-SID label to run out
    /// (`spf::ilm_hold`). Run after every event: SPF, a commit or a
    /// block update can each start a hold, and an expiry ends one.
    fn rearm_ilm_hold(&mut self) {
        let due = [
            self.ilm_hold.l1.due(),
            self.ilm_hold.l2.due(),
            self.self_sid_hold.due(),
        ]
        .into_iter()
        .flatten()
        .min();
        if self.ilm_hold_timer.as_ref().map(|(at, _)| *at) == due {
            return;
        }
        self.ilm_hold_timer = due.map(|at| {
            let wait = at
                .saturating_duration_since(tokio::time::Instant::now())
                .max(std::time::Duration::from_millis(1));
            let tx = self.tx.clone();
            let timer = Timer::new_dur(wait, TimerType::Once, move || {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(Message::IlmHoldExpire);
                }
            });
            (at, timer)
        });
    }

    /// Handle a `PolicyRx` push from the policy actor. Today we only
    /// subscribe to key-chain updates (area/domain-password and
    /// per-link `hello-authentication`). LSP sign / verify resolve
    /// lazily per packet, so all this needs to do is keep the
    /// snapshot fresh and re-fire `LspOriginate` at the affected
    /// level when an area / domain-password chain edit lands so
    /// peers see a new signature on the next refresh without
    /// waiting for the periodic timer.
    pub(super) fn process_policy_msg(&mut self, msg: crate::policy::PolicyRx) {
        match msg {
            crate::policy::PolicyRx::KeyChain {
                name,
                policy_type,
                key_chain,
                ..
            } => {
                if let Some(kc) = key_chain {
                    self.key_chains.insert(name, kc);
                } else {
                    self.key_chains.remove(&name);
                }
                if let crate::policy::PolicyType::KeyChain(scope) = policy_type {
                    use crate::policy::KeyChainScope;
                    match scope {
                        // All of this router's LSPs are signed with the
                        // key in use, which may have changed.
                        KeyChainScope::IsisAreaPw => {
                            super::config::originate_own_lsps(self, Level::L1);
                        }
                        KeyChainScope::IsisDomainPw => {
                            super::config::originate_own_lsps(self, Level::L2);
                        }
                        // IIH / non-IS-IS scopes: next hello-timer fire
                        // (or remote subsystem) picks up the new key
                        // lazily; no proactive event needed.
                        _ => {}
                    }
                }
            }
            crate::policy::PolicyRx::PolicyList {
                name,
                ident,
                policy_type: crate::policy::PolicyType::Redistribute,
                policy_list,
            } => self.redist_policy_update(&name, ident, policy_list),
            crate::policy::PolicyRx::PrefixSet { .. }
            | crate::policy::PolicyRx::PolicyList { .. } => {}
        }
    }

    /// The definition of the policy a `redistribute` row is bound to:
    /// `ident` names the row. The routes of the row are run through it
    /// when the LSPs are built, which is now if it is another one.
    fn redist_policy_update(
        &mut self,
        name: &str,
        ident: usize,
        list: Option<crate::policy::PolicyList>,
    ) {
        let row = self
            .config
            .redistribute
            .iter_mut()
            .find(|((afi, src), _)| super::config::redist_policy_ident(*afi, *src) == ident);
        // An answer for a name the row is no longer bound to (the `None`
        // an unbinding brings) is not this row's.
        if let Some((_, row)) = row
            && row.policy.as_deref() == Some(name)
            && row.policy_list != list
        {
            row.policy_list = list;
            self.reoriginate_self_lsps("redistribute policy change");
        }
    }

    /// Resolve the `(level, sys_id)` of every adjacency a BFD session is for:
    /// the neighbour entries on the session's interface that have
    /// `key.remote` among their addresses — `addr4` for an IPv4 session, the
    /// link-local `addr6l` (or global `addr6`) for an IPv6 session.
    ///
    /// A neighbour that is adjacent at level 1 and at level 2 on the circuit
    /// has an entry at each, with the same addresses, and one session for
    /// the two: what the session says about the path is true of both. The
    /// first entry found was taken for the session's only one, level 1
    /// before level 2, and a failure left the level-2 adjacency up.
    ///
    /// No restriction to Up adjacencies: the P2P 3-way rule may step an
    /// adjacency from Up to Init (the peer stops reporting our sys-id) before
    /// the session's Down event is processed, and a neighbour held down sits
    /// at Init when its session comes back.
    fn bfd_resolve_neighbors(
        &self,
        key: &crate::bfd::session::SessionKey,
    ) -> Vec<(Level, IsisSysId)> {
        let Some(link) = self.links.get(&key.ifindex) else {
            return Vec::new();
        };
        let mut found = Vec::new();
        for level in [Level::L1, Level::L2] {
            for (sys_id, nbr) in link.state.nbrs.get(&level).iter() {
                let named = match key.remote {
                    std::net::IpAddr::V4(r) => nbr.addr4.contains_key(&r),
                    std::net::IpAddr::V6(r) => nbr.addr6l.contains(&r) || nbr.addr6.contains(&r),
                };
                if named {
                    found.push((level, *sys_id));
                }
            }
        }
        found
    }

    /// Handle a [`crate::bfd::inst::BfdEvent`] forwarded by the BFD instance.
    /// RFC 5882: a session going **Down** is a path-failure for the IS-IS
    /// adjacency — tear it down and pin it in hold-down ([`Self::process_bfd_down`]);
    /// a session coming **Up** lifts that pin ([`Self::process_bfd_up`]).
    ///
    /// Synthetic Down→Down events (emitted by `Bfd::subscribe` so a new
    /// subscriber can act on the current state immediately) carry no real
    /// transition and are ignored.
    pub fn process_bfd_event(&mut self, event: crate::bfd::inst::BfdEvent) {
        let crate::bfd::inst::BfdEvent::StateChange { key, change } = event;
        isis_bfd_trace!(
            self.tracing.bfd_trace(),
            info,
            ?key,
            from = %change.from,
            to = %change.to,
            diag = %change.diag,
            "isis: bfd session state change",
        );

        if change.from == change.to {
            return;
        }
        match change.to {
            bfd_packet::State::Down => self.process_bfd_down(&key, &change),
            bfd_packet::State::Up => self.process_bfd_up(&key),
            // Init / AdminDown are not actionable for the adjacency.
            _ => {}
        }
    }

    /// BFD session went Down: tear the adjacency (RFC 5882 §5) and pin it in
    /// hold-down so subsequent IIHs cannot re-promote it. The BFD session is
    /// kept subscribed (`release_bfd = false`) so it keeps probing and can
    /// detect the peer returning, at which point [`Self::process_bfd_up`]
    /// lifts the pin.
    ///
    /// Every adjacency the session is for goes: a neighbour adjacent at
    /// level 1 and at level 2 on the circuit has one session for the two
    /// ([`Self::bfd_resolve_neighbors`]).
    ///
    /// Where BFD is not on for the interface the event is not acted on. No
    /// session is asked for there, and one that was has been given back
    /// ([`Self::bfd_reconcile_all`]): what arrives is an event that was
    /// already on its way, about a path BFD no longer speaks for.
    fn process_bfd_down(
        &mut self,
        key: &crate::bfd::session::SessionKey,
        change: &crate::bfd::session::StateChange,
    ) {
        let ifindex = key.ifindex;
        let trace_bfd = self.tracing.bfd_trace();
        if let Some(link) = self.links.get(&ifindex)
            && !link.config.bfd.resolve(&self.config.bfd).enable
        {
            isis_bfd_trace!(
                trace_bfd,
                info,
                ?key,
                "isis: bfd-down where bfd is not enabled; ignoring"
            );
            return;
        }
        let failed = self.bfd_resolve_neighbors(key);
        if failed.is_empty() {
            isis_bfd_trace!(
                trace_bfd,
                info,
                ?key,
                "isis: bfd-down for unknown neighbor; ignoring"
            );
            return;
        }
        // What the neighbour asked to be held for, read before the teardown
        // drops its entries: `bfd_held_timer`. The longer, where its two
        // adjacencies were asked to be held for different times.
        let mut hold_time = 0;
        for (level, sys_id) in &failed {
            let mut failed_nhops = BTreeSet::from([key.remote]);
            if let Some(link) = self.links.get(&ifindex)
                && let Some(nbr) = link.state.nbrs.get(level).get(sys_id)
            {
                failed_nhops.extend(nbr.addr4.keys().copied().map(std::net::IpAddr::V4));
                failed_nhops.extend(nbr.addr6l.iter().copied().map(std::net::IpAddr::V6));
                hold_time = hold_time.max(nbr.hold_time);
            }
            self.microloop_failure_begin(
                *level,
                super::microloop::FailureCause::BfdDown,
                ifindex,
                BTreeSet::from([*sys_id]),
                failed_nhops,
                false,
            );
        }
        let Some(mut link) = self.link_top(ifindex) else {
            return;
        };
        for (level, sys_id) in failed {
            isis_bfd_trace!(
                trace_bfd,
                warn,
                peer = %key.remote,
                ifindex,
                ?level,
                diag = %change.diag,
                "isis: tearing down adjacency on bfd-down (RFC 5882 §5)",
            );
            // Tear the adjacency but keep the BFD session probing. This clears
            // any prior hold-down pin, here and in the reverse map, so set
            // the pin afterwards.
            nbr_hold_timer_expire(&mut link, level, sys_id, false);
            link.state.bfd_holddown.get_mut(&level).insert(sys_id);
            // Record the reverse mapping so process_bfd_up can clear the pin
            // even if the neighbour entry is absent from `nbrs` at that point
            // (race: BFD Up fires before the next IIH re-creates the entry).
            link.state
                .bfd_holddown_nbr
                .entry(*key)
                .or_default()
                .push((level, sys_id));
        }
        // The entries are gone and their hold timers with them. A Hello makes
        // a new one of each; until one comes this stands in.
        link.timer
            .bfd_held
            .insert(*key, bfd_held_timer(link.tx, *key, hold_time));
    }

    /// The hold time of a neighbour held down after a BFD failure has
    /// passed since its adjacency was taken down
    /// ([`Self::process_bfd_down`]).
    ///
    /// The session is kept through the failure to see the neighbour come
    /// back, and the pin keeps the adjacency from coming up on Hellos
    /// alone meanwhile. Both are for a neighbour that is still there. One
    /// that has sent a Hello since has an entry again, and a hold timer
    /// that says when its Hellos stop (`nbr_hold_timer_expire`): nothing
    /// to do here. One that has not is gone by the rule IS-IS has for
    /// that, a hold time without a Hello, and the session and the pin go
    /// with it. Before this a neighbour that went away under BFD, which
    /// is what BFD is there to notice, left its session probing and
    /// itself pinned for as long as the daemon ran.
    ///
    /// If it does come back later it is a new neighbour: its adjacency
    /// forms from its Hellos and asks for a session then.
    ///
    /// A neighbour held down at both levels is asked about at each. The
    /// pin goes where it has not been heard from, and the session when
    /// neither is left: heard from at one level, it is still there, and
    /// the session with it.
    fn process_bfd_held_expire(&mut self, key: &crate::bfd::session::SessionKey) {
        let trace_bfd = self.tracing.bfd_trace();
        let Some(link) = self.links.get_mut(&key.ifindex) else {
            return;
        };
        link.timer.bfd_held.remove(key);
        let Some(pins) = link.state.bfd_holddown_nbr.get_mut(key) else {
            return;
        };
        let mut silent = Vec::new();
        pins.retain(|(level, sys_id)| {
            let heard = link.state.nbrs.get(level).contains_key(sys_id);
            if !heard {
                silent.push((*level, *sys_id));
            }
            heard
        });
        let heard = !pins.is_empty();
        for (level, sys_id) in silent {
            link.state.bfd_holddown.get_mut(&level).remove(&sys_id);
        }
        if heard {
            return;
        }
        link.state.bfd_holddown_nbr.remove(key);
        // An adjacency that came up since, at a level the neighbour was not
        // held down at, has the session now.
        if link.state.bfd_session_in_use(key.ifindex, key) {
            return;
        }
        isis_bfd_trace!(
            trace_bfd,
            info,
            peer = %key.remote,
            ifindex = key.ifindex,
            "isis: the neighbour held down on bfd-down is gone; releasing its session",
        );
        let _ = self.tx.send(Message::BfdUnsubscribe(*key));
    }

    /// BFD session came Up: lift any hold-down pin for the neighbour so the
    /// next received IIH promotes its adjacency back to Up. A no-op when the
    /// neighbour was not held (e.g. the normal first-Up after adjacency form).
    fn process_bfd_up(&mut self, key: &crate::bfd::session::SessionKey) {
        self.microloop_abort_ifindex(key.ifindex);
        // The session is back, so its neighbour is: `process_bfd_held_expire`
        // has nothing left to ask.
        if let Some(link) = self.links.get_mut(&key.ifindex) {
            link.timer.bfd_held.remove(key);
        }
        // Undo the switchover's ECMP leg eviction FIRST, before any of the
        // early returns below. Each of those is a legitimate "no adjacency
        // bookkeeping to do" case — the neighbour re-formed from an IIH
        // before this event landed, a flap already consumed the hold-down
        // entry, the link went away — but the kernel groups still have this
        // leg missing regardless, and the RIB has no other way to hear that
        // it is back. Keying on `key.remote` is exactly what the eviction
        // used, and the RIB no-ops when nothing was evicted.
        let _ = self.ctx.rib.protect_restore(key.remote);

        // Every adjacency the session is for: the live neighbour entries in
        // `nbrs` it names, at either level, and the adjacencies held down on
        // it, from the reverse map that process_bfd_down recorded. The map
        // has those whose entry was removed from `nbrs` by
        // nbr_hold_timer_expire (BFD Down → teardown) when BFD came back Up
        // before the next IIH re-created it.
        let mut recovering = self.bfd_resolve_neighbors(key);
        let trace_bfd = self.tracing.bfd_trace();
        let Some(link) = self.links.get_mut(&key.ifindex) else {
            return;
        };
        for pin in link.state.bfd_holddown_nbr.remove(key).unwrap_or_default() {
            if !recovering.contains(&pin) {
                recovering.push(pin);
            }
        }

        // `key.remote` was already restored at entry; cover the rest of the
        // keys the eviction used. process_bfd_down snapshots the whole
        // address set (v4 interface addrs from TLV 132, v6 link-locals from
        // TLV 232) because those are what SPF keyed the groups on, and a
        // BFD session names only one of them. Collect before dropping the
        // link borrow.
        let mut recovered: Vec<std::net::IpAddr> = Vec::new();
        for (level, sys_id) in recovering {
            // Lift the hold-down pin; the next received IIH re-promotes the
            // held (Init) neighbour.
            let lifted = link.state.bfd_holddown.get_mut(&level).remove(&sys_id);
            if lifted {
                isis_bfd_trace!(
                    trace_bfd,
                    info,
                    peer = %key.remote,
                    ifindex = key.ifindex,
                    ?level,
                    "isis: bfd recovered; lifting adjacency hold-down",
                );
            }
            if let Some(nbr) = link.state.nbrs.get(&level).get(&sys_id) {
                recovered.extend(nbr.addr4.keys().copied().map(std::net::IpAddr::V4));
                recovered.extend(nbr.addr6l.iter().copied().map(std::net::IpAddr::V6));
            }
        }
        recovered.retain(|a| *a != key.remote);
        recovered.sort();
        recovered.dedup();
        for addr in recovered {
            let _ = self.ctx.rib.protect_restore(addr);
        }
    }
    pub fn top(&mut self) -> IsisTop<'_> {
        IsisTop {
            tx: &self.tx,
            links: &mut self.links,
            config: &self.config,
            area_proxy: &self.area_proxy,
            overloaded: self.overloaded,
            tracing: &self.tracing,
            lsdb: &mut self.lsdb,
            lsp_map: &mut self.lsp_map,
            reach_map: &mut self.reach_map,
            reach_map_v6: &mut self.reach_map_v6,
            mt2_reach_map_v6: &mut self.mt2_reach_map_v6,
            mt_membership: &mut self.mt_membership,
            label_map: &mut self.label_map,
            srv6_end_map: &mut self.srv6_end_map,
            peer_fad: &mut self.peer_fad,
            peer_algo_sid: &mut self.peer_algo_sid,
            peer_algos: &mut self.peer_algos,
            peer_algo_srv6: &mut self.peer_algo_srv6,
            rib: &mut self.rib,
            rib_v6: &mut self.rib_v6,
            microloop: &mut self.microloop,
            retained_locators: &mut self.retained_locators,
            egress_protect_registered: &mut self.egress_protect_registered,
            ilm: &mut self.ilm,
            ilm_hold: &mut self.ilm_hold,
            rib_client: &self.ctx.rib,
            hostname: &mut self.hostname,
            spf_timer: &mut self.spf_timer,
            spf_throttle: &mut self.spf_throttle,
            spf_inflight: &mut self.spf_inflight,
            spf_pending: &mut self.spf_pending,
            spf_duration: &mut self.spf_duration,
            spf_last: &mut self.spf_last,
            tilfa_stats: &mut self.tilfa_stats,
            graph: &mut self.graph,
            spf_result: &mut self.spf_result,
            tilfa_result: &mut self.tilfa_result,
            mt2_graph: &mut self.mt2_graph,
            mt2_spf_result: &mut self.mt2_spf_result,
            graph_flex_algo: &mut self.graph_flex_algo,
            spf_flex_algo: &mut self.spf_flex_algo,
            mt2_flex_algo: &mut self.mt2_flex_algo,
            rib_flex_algo: &mut self.rib_flex_algo,
            rib6_flex_algo: &mut self.rib6_flex_algo,
            flex_algo_srv6_export: &mut self.flex_algo_srv6_export,
            sr_block: &self.sr_block,
            sr_locator: &self.sr_locator,
            sr_end_sid: &self.sr_end_sid,
            sr_flex_algo_locators: &self.sr_flex_algo_locators,
            sr_flex_algo_end_sid: &self.sr_flex_algo_end_sid,
            srlg_groups: &self.srlg_groups,
            flex_algo: &self.flex_algo,
            affinity_map: &self.affinity_map,
            key_chains: &self.key_chains,
            lsp_seq_wrap_wait: &mut self.lsp_seq_wrap_wait,
            lsp_placement_memory: &mut self.lsp_placement_memory,
            redist_v4: &self.redist_v4,
            redist_v6: &self.redist_v6,
            mirror_labels: &self.mirror_labels,
        }
    }

    pub fn link_top<'a>(&'a mut self, ifindex: u32) -> Option<LinkTop<'a>> {
        self.links.get_mut(&ifindex).map(|link| LinkTop {
            ifindex: link.ifindex,
            tx: &self.tx,
            ptx: &link.ptx,
            up_config: &self.config,
            area_proxy_owned: if self.area_proxy.advertise_proxy_id {
                self.config.area_proxy_sys_id
            } else {
                None
            },
            area_proxy_learned: self.area_proxy.proxy_sys_id,
            restarting: self.restarting.as_ref(),
            tracing: &self.tracing,
            lsdb: &mut self.lsdb,
            flags: &link.flags,
            config: &mut link.config,
            circuit_id: link.circuit_id,
            state: &mut link.state,
            timer: &mut link.timer,
            local_pool: &mut self.local_pool,
            hostname: &mut self.hostname,
            reach_map: &mut self.reach_map,
            reach_map_v6: &mut self.reach_map_v6,
            mt2_reach_map_v6: &mut self.mt2_reach_map_v6,
            mt_membership: &mut self.mt_membership,
            label_map: &mut self.label_map,
            srv6_end_map: &mut self.srv6_end_map,
            peer_fad: &mut self.peer_fad,
            peer_algo_sid: &mut self.peer_algo_sid,
            peer_algos: &mut self.peer_algos,
            peer_algo_srv6: &mut self.peer_algo_srv6,
            spf_timer: &mut self.spf_timer,
            spf_throttle: &mut self.spf_throttle,
            rib_client: &self.ctx.rib,
            sr_locator: &self.sr_locator,
            watched_locator: &self.watched_locator,
            sr_flex_algo_locators: &self.sr_flex_algo_locators_active,
            watched_flex_algo_locators: &self.watched_flex_algo_locators,
            elib: &mut self.elib,
            key_chains: &self.key_chains,
        })
    }

    pub fn ifname(&self, ifindex: u32) -> String {
        self.links
            .get(&ifindex)
            .map_or_else(|| "unknown".to_string(), |link| link.state.name.clone())
    }

    /// Compare desired block subscription against the currently-watched
    /// name and emit Watch / Unwatch messages so they match. Called after
    /// any config change that could affect `target_block_name`.
    ///
    /// On the unwatch transition we also drop the cached snapshot so a
    /// subsequent re-subscription doesn't show a stale value during the
    /// gap between Watch and the RIB's reply.
    pub fn reconcile_block_watch(&mut self) {
        let desired = target_block_name(&self.config);
        if desired == self.watched_block {
            return;
        }
        if let Some(prev) = self.watched_block.take() {
            let _ = self.ctx.rib.send(rib::Message::SrBlockUnwatch {
                proto: "isis".into(),
                name: prev,
            });
            self.sr_block = None;
        }
        if let Some(next) = desired {
            let _ = self.ctx.rib.send(rib::Message::SrBlockWatch {
                proto: "isis".into(),
                name: next.clone(),
            });
            self.watched_block = Some(next);
        }
    }

    /// Reconcile `local_pool`, and the labels drawn from it, against the
    /// SR-MPLS gate and the watched block's SRLB, as OSPF does
    /// (`reconcile_adj_sid_labels`):
    ///
    /// - SR-MPLS off, no block, or a block without a (non-empty) SRLB: no
    ///   pool, and no labels held from one.
    /// - A new SRLB: a pool over it. A changed one: the pool moves with it
    ///   (`retarget`). The labels still inside the new SRLB stay; those
    ///   outside go back, so their cached copies go too, and those
    ///   Adjacency-SIDs and Mirror Context labels are drawn again from the
    ///   new SRLB.
    /// - Then every neighbour address without a label gets one.
    ///   `nbr_hello_interpret` only labels an address the first time it
    ///   sees it, so an adjacency that came up before there was a pool (SR
    ///   enabled later, or before the block arrived) would otherwise never
    ///   get an Adjacency-SID.
    ///
    /// Mirror Context labels are re-drawn by `update_mirror_labels`, which
    /// the callers run next.
    pub fn reconcile_local_pool(&mut self) {
        let srlb = self
            .sr_block
            .as_ref()
            .and_then(|b| b.local.as_ref())
            .and_then(|lb| Some((lb.start, lb.last()?)))
            .filter(|_| self.config.sr_mpls_enabled);
        let current = self.local_pool.as_ref().map(|p| p.range());
        match (current, srlb) {
            (Some(_), None) => {
                self.local_pool = None;
                self.forget_local_labels(None);
            }
            (None, Some((first, last))) => {
                self.local_pool = Some(self.rib_subscriber.label_space().pool_for(
                    first,
                    last,
                    &self.ctx.rib,
                ));
            }
            // The SRLB changed: keep the labels still inside it; those
            // that went are drawn again below (Mirror Context labels by
            // `update_mirror_labels`).
            (Some(range), Some((first, last))) if range != (first, last) => {
                let gone = self
                    .local_pool
                    .as_mut()
                    .map(|pool| pool.retarget(first, last))
                    .unwrap_or_default();
                self.forget_local_labels(Some(&gone));
            }
            _ => {}
        }
        let Some(pool) = self.local_pool.as_mut() else {
            return;
        };
        for link in self.links.values_mut() {
            for level in [Level::L1, Level::L2] {
                for nbr in link.state.nbrs.get_mut(&level).values_mut() {
                    for addr in nbr.addr4.values_mut() {
                        if addr.label.is_none() {
                            addr.label = pool.allocate();
                        }
                    }
                }
            }
        }
    }

    /// Forget labels held from the local pool, the neighbours'
    /// Adjacency-SID labels and the Mirror Context labels: those in `only`,
    /// which the pool gave back, or every one when the pool goes.
    fn forget_local_labels(&mut self, only: Option<&[u32]>) {
        let gone = |label: u32| only.is_none_or(|labels| labels.contains(&label));
        for link in self.links.values_mut() {
            for level in [Level::L1, Level::L2] {
                for nbr in link.state.nbrs.get_mut(&level).values_mut() {
                    for addr in nbr.addr4.values_mut() {
                        if addr.label.is_some_and(gone) {
                            addr.label = None;
                        }
                    }
                }
            }
        }
        self.mirror_labels.retain(|_, label| !gone(*label));
    }

    /// Reconcile the local labels and re-flood: the pool, the
    /// Adjacency-SID and Mirror Context labels, their ILM decaps, and
    /// the LSPs that carry them. Run on a block update and when labels
    /// were freed after the pool found none.
    fn refresh_local_labels(&mut self) {
        self.reconcile_local_pool();
        self.update_mirror_labels();
        self.update_mirror_context_labels();
        let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
        let _ = self.tx.send(Message::LspOriginate(Level::L2, None));
    }

    /// Mirror of `reconcile_block_watch` for the SRv6 locator name(s).
    ///
    /// Reconciles BOTH the base (algorithm 0) locator and every
    /// per-Flex-Algorithm locator binding
    /// (`IsisConfig::sr_srv6_flex_algo_locators`, gated on SRv6 being
    /// enabled). Watch / Unwatch is computed against the *union* of all
    /// subscribed names so a name shared by the base and a flex-algo (or
    /// by two flex-algos) is never double-unwatched while another algo
    /// still needs it.
    pub fn reconcile_locator_watch(&mut self) {
        let desired_base = target_locator_name(&self.config);
        let desired_flex: BTreeMap<u8, String> = if self.config.sr_srv6_enabled {
            self.config.sr_srv6_flex_algo_locators.clone()
        } else {
            BTreeMap::new()
        };

        // Union of names we currently watch vs. the union we want.
        let mut current_names: BTreeSet<String> = BTreeSet::new();
        current_names.extend(self.watched_locator.clone());
        current_names.extend(self.watched_flex_algo_locators.values().cloned());
        let mut desired_names: BTreeSet<String> = BTreeSet::new();
        desired_names.extend(desired_base.clone());
        desired_names.extend(desired_flex.values().cloned());

        for name in current_names.difference(&desired_names) {
            let _ = self.ctx.rib.send(rib::Message::SrLocatorUnwatch {
                proto: "isis".into(),
                name: name.clone(),
            });
        }
        for name in desired_names.difference(&current_names) {
            let _ = self.ctx.rib.send(rib::Message::SrLocatorWatch {
                proto: "isis".into(),
                name: name.clone(),
            });
        }

        // Base (algo-0) snapshot / Node SID / End.X reconcile, unchanged
        // in spirit from the single-locator version.
        if desired_base != self.watched_locator {
            if self.watched_locator.is_some() {
                self.sr_locator = None;
                self.update_end_sid();
                self.update_mirror_sids();
                self.update_mirror_context_routes();
                self.update_mirror_labels();
                self.update_mirror_context_labels();
                self.clear_all_endx_sids();
            }
            self.watched_locator = desired_base;
        }

        // Per-algo: drop snapshots + Node SIDs for algos that were
        // removed or repointed at a different locator name. The fresh
        // snapshot for any (re)added name arrives on `sr_rx` and is
        // applied in `process_sr_rx`.
        let stale: Vec<u8> = self
            .watched_flex_algo_locators
            .iter()
            .filter(|(algo, name)| desired_flex.get(algo) != Some(name))
            .map(|(algo, _)| *algo)
            .collect();
        for algo in stale {
            self.sr_flex_algo_locators.remove(&algo);
            self.update_flex_algo_end_sid(algo);
            self.watched_flex_algo_locators.remove(&algo);
        }
        self.refresh_active_flex_algo_locators();
        for (algo, name) in desired_flex {
            self.watched_flex_algo_locators.insert(algo, name);
        }
    }

    /// Per-algo twin of `update_end_sid`: reconcile the algorithm-N
    /// node (End / uN) SID registration against the current per-algo
    /// locator snapshot. Distinct per-algo locator prefixes mean each
    /// SID has a distinct address, so the RIB registry (keyed by addr)
    /// never collides across algorithms.
    ///
    /// Installed only while this router participates in the algorithm
    /// (RFC 9350 §5.3): a router that stops participating keeps no
    /// forwarding state for it.
    fn update_flex_algo_end_sid(&mut self, algo: u8) {
        if let Some(prev) = self.sr_flex_algo_end_sid.remove(&algo) {
            let _ = self.ctx.rib.send(rib::Message::SidDel { addr: prev });
        }
        if self.flex_algo_participating.contains(&algo)
            && let Some(locator) = self.sr_flex_algo_locators.get(&algo)
            && let Some(addr) = locator.node_sid_addr()
            && let Some(loc_name) = self.watched_flex_algo_locators.get(&algo).cloned()
        {
            let (behavior, structure) = match (&locator.behavior, locator.table_id) {
                (Some(LocatorBehavior::Usid), 0) => (SidBehavior::UN, locator.sid_structure()),
                // A VRF-bound locator's node SID is uT / End.T — the End
                // walk's egress lookup scoped to the VRF's table.
                (Some(LocatorBehavior::Usid), _) => (SidBehavior::UT, locator.sid_structure()),
                (Some(LocatorBehavior::Replace), _) => {
                    (SidBehavior::EndRep, locator.sid_structure())
                }
                (None, 0) => (SidBehavior::End, None),
                (None, _) => (SidBehavior::EndT, None),
            };
            let sid = Sid {
                addr,
                behavior,
                context: SidContext::None,
                owner: SidOwner::new("isis", 0),
                locator: loc_name,
                allocation_type: SidAllocationType::Dynamic,
                ifindex: 0,
                nh6: None,
                structure,
                table_id: locator.table_id,
                segs: Vec::new(),
                flavors: locator.flavors,
            };
            let _ = self.ctx.rib.send(rib::Message::SidAdd { sid });
            self.sr_flex_algo_end_sid.insert(algo, addr);
        }
    }

    /// The Flexible Algorithms this router participates in at any level it
    /// runs, from the current LSDB and configuration (RFC 9350 §5.3).
    fn flex_algo_participation_now(&self) -> BTreeSet<u8> {
        if self.flex_algo.config.is_empty() {
            return BTreeSet::new();
        }
        let self_sys_id = self.config.net.sys_id();
        [Level::L1, Level::L2]
            .into_iter()
            .filter(|level| has_level(self.config.is_type(), *level))
            .flat_map(|level| {
                super::flex_algo::participating(&super::flex_algo::fad_selection(
                    &self.flex_algo,
                    &self.affinity_map,
                    &self.srlg_groups,
                    self.peer_fad.get(&level),
                    &self_sys_id,
                ))
            })
            .collect()
    }

    /// Recompute `sr_flex_algo_locators_active` from the resolved locators
    /// and the current participation.
    fn refresh_active_flex_algo_locators(&mut self) {
        self.sr_flex_algo_locators_active = self
            .sr_flex_algo_locators
            .iter()
            .filter(|(algo, _)| self.flex_algo_participating.contains(algo))
            .map(|(algo, loc)| (*algo, loc.clone()))
            .collect();
    }

    /// Bring the node-wide per-algorithm SRv6 SIDs in line with
    /// participation (RFC 9350 §5.3). Run at every commit's end, for a
    /// Flex-Algo, locator or is-type edit, and on every LSP origination,
    /// which follows a peer's definition changing. On a change, each
    /// affected algorithm's End SID is
    /// reconciled, and every neighbour's End.X SIDs are reconciled against
    /// the participating locators — withdrawn for an algorithm this router
    /// left, installed for one it joined — before the LSP that advertises
    /// them is built.
    pub(crate) fn reconcile_flex_algo_participation(&mut self) {
        let now = self.flex_algo_participation_now();
        if now == self.flex_algo_participating {
            return;
        }
        let changed: Vec<u8> = now
            .symmetric_difference(&self.flex_algo_participating)
            .copied()
            .collect();
        self.flex_algo_participating = now;
        self.refresh_active_flex_algo_locators();
        for algo in changed {
            self.update_flex_algo_end_sid(algo);
        }
        for link in self.links.values_mut() {
            let ifname = link.state.name.clone();
            for level in [Level::L1, Level::L2] {
                for nbr in link.state.nbrs.get_mut(&level).values_mut() {
                    nbr.reconcile_endx_sid(
                        &ifname,
                        &self.sr_locator,
                        &self.watched_locator,
                        &self.sr_flex_algo_locators_active,
                        &self.watched_flex_algo_locators,
                        &mut self.elib,
                        &self.ctx.rib,
                    );
                }
            }
        }
    }

    /// Withdraw every End.X (adjacency) SID and reset the ELIB pool.
    /// Used whenever the underlying locator changes (prefix swap,
    /// locator name change, locator removed): every previously-issued
    /// End.X address is invalidated, so we drop the registry rows and
    /// let the next Hello re-allocate from a fresh pool.
    fn clear_all_endx_sids(&mut self) {
        for link in self.links.values_mut() {
            for level in [Level::L1, Level::L2] {
                for nbr in link.state.nbrs.get_mut(&level).values_mut() {
                    nbr.release_endx_sid(&mut self.elib, &self.ctx.rib);
                }
            }
        }
        self.elib.reset();
    }

    /// Reconcile the End (Node) SID registration with the current
    /// locator snapshot. The End SID is the locator's first address
    /// (RFC 8986 §4.1 — End behavior, or RFC 9800 uN when the locator
    /// is uSID). On any transition (locator resolved/disappeared,
    /// prefix changed, behavior flipped, locator name swapped) we
    /// withdraw the previous SID before adding the new one so the
    /// registry is never double-booked at the same address — and so a
    /// classic↔uSID flip lands the right behavior + structure in the
    /// FIB even when the address itself didn't change.
    fn update_end_sid(&mut self) {
        // Always del-then-add on any reconcile call. The address might
        // be unchanged (classic↔uSID flip preserves it) but the
        // behavior or structure will differ, and the FIB needs the
        // updated install. The cost of an unnecessary del+add when
        // truly nothing changed is one channel round-trip; the cost of
        // skipping a real change is FIB drift.
        if let Some(prev) = self.sr_end_sid.take() {
            let _ = self.ctx.rib.send(rib::Message::SidDel { addr: prev });
        }
        if let Some(locator) = self.sr_locator.as_ref()
            && let Some(addr) = locator.node_sid_addr()
            && let Some(loc_name) = self.watched_locator.clone()
        {
            let (behavior, structure) = match (&locator.behavior, locator.table_id) {
                (Some(LocatorBehavior::Usid), 0) => (SidBehavior::UN, locator.sid_structure()),
                // A VRF-bound locator's node SID is uT / End.T — the End
                // walk's egress lookup scoped to the VRF's table.
                (Some(LocatorBehavior::Usid), _) => (SidBehavior::UT, locator.sid_structure()),
                (Some(LocatorBehavior::Replace), _) => {
                    (SidBehavior::EndRep, locator.sid_structure())
                }
                (None, 0) => (SidBehavior::End, None),
                (None, _) => (SidBehavior::EndT, None),
            };
            let sid = Sid {
                addr,
                behavior,
                context: SidContext::None,
                owner: SidOwner::new("isis", 0),
                locator: loc_name,
                allocation_type: SidAllocationType::Dynamic,
                // End / uN is local-processing; ifindex=0 lets the RIB
                // resolve to its loopback link before pushing to the
                // FIB. nh6 has no meaning for End / uN.
                ifindex: 0,
                nh6: None,
                structure,
                // End.T / uT scope the walk's egress lookup to the bound
                // VRF's table; plain End / uN carry 0.
                table_id: locator.table_id,
                segs: Vec::new(),
                flavors: locator.flavors,
            };
            let _ = self.ctx.rib.send(rib::Message::SidAdd { sid });
            self.sr_end_sid = Some(addr);
        }
    }

    /// Mirror-context routing table id used by every End.M localsid this
    /// node installs (draft-ietf-rtgwg-srv6-egress-protection). A single
    /// shared table is correct because the protected egresses' service
    /// SIDs are globally-unique IPv6 addresses — they never collide — and
    /// it sidesteps per-node table allocation. Chosen high (0x4D = 'M') to
    /// stay clear of kernel VRF table ids and the well-known
    /// main/local/default tables.
    pub const MIRROR_CONTEXT_TABLE: u32 = 0x4D00_0000;

    /// Reconcile the End.M (Mirror SID) registrations with the current
    /// egress-protection config and the resolved SRv6 locator. Del-then-add
    /// the whole set on every call (cheap, and keeps the FIB in lock-step
    /// with config / locator churn). An entry installs only when it is on
    /// the SRv6 dataplane, has an explicit `mirror-sid`, and that SID falls
    /// inside this node's own locator — exactly the gate the LSP emit
    /// (`lsp::mirror_sid_subs`) uses, so advertisement and dataplane stay
    /// consistent. The mirror-context table is empty until the context-FIB
    /// population phase; the localsid still installs so the decap path
    /// exists.
    pub(crate) fn update_mirror_sids(&mut self) {
        for addr in std::mem::take(&mut self.installed_mirror_sids) {
            let _ = self.ctx.rib.send(rib::Message::SidDel { addr });
        }
        let (Some(loc_name), Some(local)) = (
            self.watched_locator.clone(),
            self.sr_locator.as_ref().and_then(|l| l.prefix),
        ) else {
            return;
        };
        let desired: Vec<std::net::Ipv6Addr> = self
            .config
            .egress_protections
            .values()
            .filter(|e| e.dataplane == super::egress_protection::MirrorDataplane::Srv6)
            .filter_map(|e| e.mirror_sid)
            .filter(|sid| local.contains(sid))
            .collect();
        for addr in desired {
            let sid = Sid {
                addr,
                behavior: SidBehavior::EndM,
                context: SidContext::None,
                owner: SidOwner::new("isis", 0),
                locator: loc_name.clone(),
                allocation_type: SidAllocationType::Dynamic,
                // End.M is local decap processing; ifindex=0 lets the RIB
                // resolve the loopback oif. nh6 has no meaning.
                ifindex: 0,
                nh6: None,
                structure: None,
                // Decapsulated inner packet is looked up in the shared
                // mirror-context table.
                table_id: Self::MIRROR_CONTEXT_TABLE,
                segs: Vec::new(),
                // Flavors don't apply to the End.M mirror decap.
                flavors: 0,
            };
            let _ = self.ctx.rib.send(rib::Message::SidAdd { sid });
            self.installed_mirror_sids.insert(addr);
        }
    }

    /// Reconcile the static `via-vrf` mirror-context routes with the
    /// current config and resolved locator. Gated identically to
    /// [`Self::update_mirror_sids`] (so a route installs exactly when its
    /// End.M decap is active) plus a configured `via-vrf`: install, in
    /// `MIRROR_CONTEXT_TABLE`, the protected locator → the local VRF, so
    /// the End.M decap resolves the protected egress's service SIDs into
    /// the CE-facing VRF. The RIB resolves the VRF name to a kernel table
    /// (skipping a not-yet-known VRF; the next reconcile re-sends it).
    pub(crate) fn update_mirror_context_routes(&mut self) {
        let context_table = Self::MIRROR_CONTEXT_TABLE;
        for prefix in std::mem::take(&mut self.installed_mirror_routes) {
            let _ = self.ctx.rib.send(rib::Message::MirrorRouteDel {
                prefix,
                context_table,
            });
        }
        let Some(local) = self.sr_locator.as_ref().and_then(|l| l.prefix) else {
            return;
        };
        let desired = super::egress_protection::desired_context_routes(
            &self.config.egress_protections,
            local,
        );
        for (prefix, vrf_name) in desired {
            let _ = self.ctx.rib.send(rib::Message::MirrorRouteAdd {
                prefix,
                context_table,
                vrf_name,
            });
            self.installed_mirror_routes.insert(prefix);
        }
    }

    /// Reconcile the SR-MPLS Mirror Context labels against the config.
    /// Each `dataplane: mpls` egress-protection entry gets one **context
    /// label** (RFC 8679), allocated from the SRLB `local_pool` and held
    /// stable in `mirror_labels` so the advertised label doesn't churn
    /// across LSP regenerations. Entries removed from the config release
    /// their label back to the pool. A label can only be allocated once
    /// SR-MPLS is enabled (the SRLB pool exists); a not-yet-allocatable
    /// entry is retried on the next reconcile (e.g. when the SRLB lands).
    ///
    /// Note: this reuses the SRLB local pool rather than a separate
    /// context-label band — it is the node's local-SID block, the natural
    /// home for a local binding label, and the ILM install (a later
    /// phase) distinguishes context labels by their entry type.
    pub(crate) fn update_mirror_labels(&mut self) {
        use super::egress_protection::MirrorDataplane;
        let desired: std::collections::BTreeSet<ipnet::IpNet> = self
            .config
            .egress_protections
            .values()
            .filter(|e| e.dataplane == MirrorDataplane::Mpls)
            .map(|e| e.protected_locator)
            .collect();
        // Release labels for entries no longer desired.
        let stale: Vec<ipnet::IpNet> = self
            .mirror_labels
            .keys()
            .filter(|k| !desired.contains(*k))
            .copied()
            .collect();
        for key in stale {
            if let Some(label) = self.mirror_labels.remove(&key)
                && let Some(pool) = self.local_pool.as_mut()
            {
                pool.release(label);
            }
        }
        // Allocate for newly-desired entries (keeps existing allocations).
        for key in desired {
            if self.mirror_labels.contains_key(&key) {
                continue;
            }
            if let Some(pool) = self.local_pool.as_mut()
                && let Some(label) = pool.allocate()
            {
                self.mirror_labels.insert(key, label);
            }
        }
    }

    /// Install the SR-MPLS Mirror Context ILM decap for this node's
    /// `dataplane: mpls` egress-protection entries: at each allocated
    /// context label, an `IlmType::ContextLabel` LFIB entry that pops the
    /// label and routes the inner packet into the configured `via-vrf`
    /// (RFC 8679). So when a failed egress's PLR redirects traffic to this
    /// protector with the context label on top, it decaps into the
    /// dual-homed VRF. Resolves `via-vrf` -> `(table_id, vrf_ifindex)` from
    /// `rib_known_vrfs` (populated by `VrfAdd`); an entry whose VRF isn't
    /// known yet is skipped and retried (the `VrfAdd` reconcile re-runs
    /// this). Del-then-add against `installed_mirror_ilm`.
    pub(crate) fn update_mirror_context_labels(&mut self) {
        // Withdraw the previous set. The netlink delete keys off the label
        // + owner, so a minimal entry suffices.
        for label in std::mem::take(&mut self.installed_mirror_ilm) {
            let ilm = rib::inst::IlmEntry {
                ilm_type: rib::inst::IlmType::ContextLabel {
                    table_id: 0,
                    vrf_ifindex: 0,
                },
                nexthop: rib::Nexthop::default(),
                ..rib::inst::IlmEntry::new(rib::RibType::Isis)
            };
            let _ = self.ctx.rib.send(rib::Message::IlmDel { label, ilm });
        }
        let desired = super::egress_protection::desired_context_labels(
            &self.config.egress_protections,
            &self.mirror_labels,
            &self.rib_known_vrfs,
        );
        for (label, table_id, vrf_ifindex) in desired {
            let ilm = rib::inst::IlmEntry {
                ilm_type: rib::inst::IlmType::ContextLabel {
                    table_id,
                    vrf_ifindex,
                },
                nexthop: rib::Nexthop::default(),
                ..rib::inst::IlmEntry::new(rib::RibType::Isis)
            };
            let _ = self.ctx.rib.send(rib::Message::IlmAdd { label, ilm });
            self.installed_mirror_ilm.insert(label);
        }
    }

    /// Fold the staged `/srlg/group/*` cache into the
    /// applied snapshot at `ConfigOp::CommitEnd`. When the snapshot
    /// actually moved, re-originate both LSP levels so the new
    /// name→value mapping reaches peers without waiting for the
    /// refresh timer; the LSP-content hash short-circuits if nothing
    /// changed for our self-LSP.
    fn commit_srlg(&mut self) {
        let Some(groups) = self.srlg_config.commit() else {
            return;
        };
        if self.srlg_groups == groups {
            return;
        }
        self.srlg_groups = groups;
        let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
        let _ = self.tx.send(Message::LspOriginate(Level::L2, None));
    }

    /// Apply a single update from the RIB SR subscription channel. We only
    /// store updates for the names we currently watch; messages for stale
    /// names (e.g. arriving after a switch) are dropped.
    fn process_sr_rx(&mut self, msg: RibSrRx) {
        match msg {
            RibSrRx::Block { name, block } => {
                if self.watched_block.as_deref() != Some(name.as_str()) {
                    return;
                }
                self.sr_block = block;
                // Pool depends on `sr_block.local`; a fresh snapshot can
                // unlock pool creation (first-time arrival) or drop it
                // (block went away on the RIB side).
                // The SRLB pool may have appeared, moved or gone:
                // reconcile the labels and re-flood so the Binding TLVs
                // match.
                self.refresh_local_labels();
            }
            RibSrRx::Locator { name, locator } => {
                // A single locator name may back the base (algo-0)
                // subscription and/or one or more flex-algo bindings.
                // Apply the snapshot to every subscriber of this name.
                let mut touched = false;
                if self.watched_locator.as_deref() == Some(name.as_str()) {
                    self.sr_locator = locator.clone();
                    // Locator snapshot churned — every End.X address
                    // computed against the previous prefix is now stale.
                    // Drop them all and let the next Hellos re-allocate
                    // from a fresh ELIB pool.
                    self.clear_all_endx_sids();
                    // Allocate / withdraw the Node SID against the new
                    // snapshot before flooding so the LSP carries the
                    // correct value on the very first emission.
                    self.update_end_sid();
                    // The local locator just resolved, so any configured
                    // Mirror SID can now be range-checked and installed.
                    self.update_mirror_sids();
                    self.update_mirror_context_routes();
                    self.update_mirror_labels();
                    self.update_mirror_context_labels();
                    touched = true;
                }
                let algos: Vec<u8> = self
                    .watched_flex_algo_locators
                    .iter()
                    .filter(|(_, n)| n.as_str() == name.as_str())
                    .map(|(algo, _)| *algo)
                    .collect();
                for algo in algos {
                    match &locator {
                        Some(l) => {
                            self.sr_flex_algo_locators.insert(algo, l.clone());
                        }
                        None => {
                            self.sr_flex_algo_locators.remove(&algo);
                        }
                    }
                    self.update_flex_algo_end_sid(algo);
                    touched = true;
                }
                self.refresh_active_flex_algo_locators();
                if !touched {
                    return;
                }
            }
        }
        // Re-originate both levels so the new SR snapshot is reflected in
        // the next LSP without waiting for the refresh timer.
        let _ = self.tx.send(Message::LspOriginate(Level::L1, None));
        let _ = self.tx.send(Message::LspOriginate(Level::L2, None));
    }
}

/// Build the body of a self-originated purge (LSP with Remaining
/// Lifetime == 0). RFC 6232 §4 requires `Number == 1` POI carrying
/// just the originator's own system-id; that's stamped here so
/// receivers can attribute the phantom LSP back to its source
/// instead of looking at an anonymous zero-lifetime LSP.
fn build_self_originated_purge(
    lsp_id: IsisLspId,
    seq_number: u32,
    level: Level,
    own_sys_id: IsisSysId,
) -> IsisLsp {
    IsisLsp {
        lsp_id,
        seq_number,
        hold_time: 0,
        types: IsisLspTypes::from(level.digit()),
        tlvs: vec![IsisTlv::PurgeOrigId(IsisTlvPurgeOrigId {
            originator: own_sys_id,
            received_from: None,
        })],
        ..Default::default()
    }
}

pub fn serve(mut isis: Isis) -> Task<()> {
    Task::spawn(async move {
        isis.event_loop().await;
    })
}

pub enum Message {
    Srm(Level, u32),
    Ssn(Level, u32),
    Nfsm(NfsmEvent, Level, u32, IsisSysId),
    Ifsm(IfsmEvent, u32, Option<Level>),
    Recv(IsisPacket, u32, Option<MacAddr>),
    Lsdb(LsdbEvent, Level, IsisLspId),
    /// The first held Prefix-SID label ran out (`spf::ilm_hold`); the
    /// handler withdraws what is due.
    IlmHoldExpire,
    /// `gr_restart_commit` armed a `Timer::once_ms` for the drain
    /// window. When it fires, this message tells the dispatcher to
    /// run `std::process::exit(0)`. The supervisor (systemd /
    /// operator script) restarts the process; kernel routes tagged
    /// `RibType::Isis` survive because no `ProtoCleanup` is sent.
    GrRestartExit,
    /// `gr_restart_load_checkpoint` armed an auto-abort timer for
    /// the remaining grace window. When it fires, we run the
    /// `gr_restart_abort` path: clear `restarting`, kick Hellos
    /// with RR=0, resume normal operation. The exit-success path
    /// lands first when neighbors reconverge before the window
    /// expires; this auto-abort is the safety net.
    GrRestartAbort,
    /// Sent by the IIH receive path on every NFSM Down/Init→Up
    /// transition. The handler trims `pending_neighbors`; the
    /// last removal fires `gr_restart_exit_success`. Outside a
    /// loaded-checkpoint restart, `pending_neighbors` is empty
    /// and the message is a no-op.
    GrNeighborUp(IsisSysId),
    /// `gr_restart_expire` armed an `overload_clear_timer` 30s
    /// after the exit-failure path set OL on our self-LSPs. When
    /// it fires, this message clears `overloaded` and re-originates
    /// without OL so the network resumes treating us as a normal
    /// transit (RFC 5306 §3.1).
    ClearOverload,
    /// `RestartingState.t1_timer` fires every 3s while restarting
    /// to drive the per-RFC §3.1 IIH+RR retransmit cadence (faster
    /// than the normal hello_interval). Handler kicks
    /// `HelloOriginate` on every link. Auto-cancelled when
    /// `restarting` drops (the Timer is parked inside it).
    GrT1Tick,
    /// A node-protection retention hold-down fired for `locator` at
    /// `level`: if the protected egress is still down, withdraw its
    /// retained Mirror SID backup (`rib::egress_retention_expire`).
    EgressRetentionExpire {
        level: Level,
        locator: Ipv6Net,
    },
    /// Re-originate the self LSP at `level`. The optional seq-number
    /// floor carries §7.3.16.4 semantics: when a peer floods our own
    /// LSP back at us with a seq higher than what we hold, we must
    /// bump our next emission to `floor + 1` so the network converges
    /// on our authoritative copy. `None` means "use the natural
    /// existing+1" — config edits, RIB router-id changes, link-state
    /// reactions all pass None.
    LspOriginate(Level, Option<u32>),
    /// LSP generation throttle timer fired for `level`. Carries the
    /// accumulated seq-number floor across all coalesced LspOriginate
    /// events during the burst (max of all `floor` values seen).
    /// Handler runs `process_lsp_originate(level, floor)`, stamps the
    /// throttle, and clears the timer slot.
    LspGenFire(Level),
    LspPurge(Level, IsisLspId),
    /// (Re)originate the RFC 9666 Proxy LSP as the advertising Area
    /// Leader. The payload is the §7.3.16.4 reclaim floor when a peer
    /// reflected our Proxy LSP at a higher sequence number.
    ProxyOriginate(Option<u32>),
    /// Re-originate the pseudonode LSP whose owner is the given
    /// `IsisNeighborId` (sys_id + pseudo_id). The handler resolves
    /// this back to the local ifindex by walking `top.links`; if no
    /// link currently holds that DIS adjacency at `level`, the
    /// re-origination is skipped (the pseudonode no longer belongs to
    /// us).
    DisOriginate(Level, IsisNeighborId, Option<u32>),
    /// Coalesced pseudonode generation timer fired for
    /// `(level, pseudonode)`. Handler consumes the accumulated
    /// §7.3.16.4 seq base, runs `process_dis_originate`, stamps the
    /// per-pseudonode throttle, and clears the timer slot.
    DisGenFire(Level, IsisNeighborId),
    SpfCalc(Level),
    /// SPF run completed off the main task. Carries the owned
    /// `SpfOutput` produced by `compute_spf`; the handler applies it
    /// to `IsisTop` and clears `spf_inflight[level]`. If a
    /// `Message::SpfCalc(level)` arrived while the worker was running
    /// (latched on `spf_pending[level]`), the handler re-fires exactly
    /// one follow-up `SpfCalc` so coalesced LSDB changes still
    /// converge.
    SpfDone(Box<super::rib::SpfOutput>),
    /// Completion of one RIB protection activation request. Multiple
    /// address-scoped results aggregate into the candidate failure.
    MicroloopActivation {
        level: Level,
        failure_id: u64,
        activated: bool,
        rewired: usize,
        evicted: usize,
    },
    /// Fixed local-convergence delay expired. `token` makes callbacks
    /// from cancelled/replaced holds harmless.
    MicroloopExpire {
        level: Level,
        token: u64,
    },
    /// Safety watchdog for a failure candidate that never observes both a
    /// completed protection activation and a post-failure self-LSP SPF.
    MicroloopCandidateExpire {
        level: Level,
        failure_id: u64,
    },
    AdjacencyUp(Level, u32),
    /// MaxAge wait expired after a seq-number-wrap purge (ISO 10589
    /// §7.3.16.4). Clears the per-fragment freeze entry for
    /// `(level, fragment_id)` and re-originates the self LSP set,
    /// which will compute seq = 1 for the freshly-unfrozen fragment
    /// (no existing entry in LSDB once the purge has been removed).
    LspSeqWrapClear(Level, u8),
    /// An adjacency on a `bfd { enabled true }` interface reached
    /// Up. The IS-IS event loop forwards this as a
    /// `ClientReq::Subscribe` against the BFD instance — see
    /// [`Isis::process_bfd_subscribe`].
    BfdSubscribe(crate::bfd::session::SessionKey),
    /// An adjacency on a previously-subscribed interface backslid
    /// from Up (Hello timer expiry, peer signaling Down, etc.) or
    /// the interface had `bfd { enabled }` removed; release the BFD
    /// session by sending `ClientReq::Unsubscribe`.
    BfdUnsubscribe(crate::bfd::session::SessionKey),
    /// A neighbour held down after its BFD session failed has had the
    /// hold time it asked for since its adjacency was taken down: see
    /// [`Isis::process_bfd_held_expire`].
    BfdHeldExpire(crate::bfd::session::SessionKey),
    /// Something that can flip this interface's STAMP measurement
    /// session changed at runtime (an IIH from an Up adjacency, which
    /// may carry the peer's address for the first time; an NFSM
    /// transition out of Up; adjacency teardown; an interface address
    /// change). The handler re-runs
    /// [`Isis::stamp_reconcile_link`]; config-driven changes go
    /// through the `CommitEnd` `stamp_reconcile_all` instead.
    StampReconcile(u32),
}

impl Display for Message {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Message::Srm(level, ifindex) => {
                write!(f, "[Message::Srm({}:{})]", level, ifindex)
            }
            Message::Ssn(level, ifindex) => {
                write!(f, "[Message::Ssn({}:{})]", level, ifindex)
            }
            Message::Recv(isis_packet, _, _mac_addr) => {
                write!(f, "[Message::Recv({})]", isis_packet.pdu_type)
            }
            Message::IlmHoldExpire => write!(f, "[Message::IlmHoldExpire]"),
            Message::Ifsm(ifsm_event, _, _level) => write!(f, "[Message::Ifsm({:?})]", ifsm_event),
            Message::Nfsm(nfsm_event, _, _isis_sys_id, _level) => {
                write!(f, "[Message::Nfsm({:?})]", nfsm_event)
            }
            Message::Lsdb(lsdb_event, _level, _isis_lsp_id) => {
                write!(f, "[Message::Lsdb({:?})]", lsdb_event)
            }
            Message::LspOriginate(level, floor) => {
                write!(f, "[Message::LspOriginate({}, floor={:?})]", level, floor)
            }
            Message::LspGenFire(level) => write!(f, "[Message::LspGenFire({})]", level),
            Message::LspPurge(level, lsp_id) => {
                write!(f, "[Message::LspPurge({}, {})]", level, lsp_id)
            }
            Message::DisOriginate(level, neighbor_id, _) => {
                write!(f, "[Message::DisOriginate({}, {})]", level, neighbor_id)
            }
            Message::ProxyOriginate(floor) => {
                write!(f, "[Message::ProxyOriginate(floor={:?})]", floor)
            }
            Message::DisGenFire(level, neighbor_id) => {
                write!(f, "[Message::DisGenFire({}, {})]", level, neighbor_id)
            }
            Message::SpfCalc(level) => write!(f, "[Message::SpfCalc({})]", level),
            Message::SpfDone(output) => write!(f, "[Message::SpfDone({})]", output.level),
            Message::MicroloopActivation {
                level,
                failure_id,
                activated,
                ..
            } => write!(
                f,
                "[Message::MicroloopActivation({level}, id={failure_id}, active={activated})]"
            ),
            Message::MicroloopExpire { level, token } => {
                write!(f, "[Message::MicroloopExpire({level}, token={token})]")
            }
            Message::MicroloopCandidateExpire { level, failure_id } => write!(
                f,
                "[Message::MicroloopCandidateExpire({level}, id={failure_id})]"
            ),
            Message::AdjacencyUp(level, ifindex) => {
                write!(f, "[Message::AdjacencyUp({}:{})]", level, ifindex)
            }
            Message::BfdSubscribe(key) => {
                write!(f, "[Message::BfdSubscribe({:?})]", key.remote)
            }
            Message::BfdUnsubscribe(key) => {
                write!(f, "[Message::BfdUnsubscribe({:?})]", key.remote)
            }
            Message::BfdHeldExpire(key) => {
                write!(f, "[Message::BfdHeldExpire({:?})]", key.remote)
            }
            Message::StampReconcile(ifindex) => {
                write!(f, "[Message::StampReconcile({})]", ifindex)
            }
            Message::LspSeqWrapClear(level, frag_id) => {
                write!(f, "[Message::LspSeqWrapClear({}, frag={})]", level, frag_id)
            }
            Message::GrRestartExit => write!(f, "[Message::GrRestartExit]"),
            Message::GrRestartAbort => write!(f, "[Message::GrRestartAbort]"),
            Message::GrNeighborUp(sys_id) => write!(f, "[Message::GrNeighborUp({})]", sys_id),
            Message::ClearOverload => write!(f, "[Message::ClearOverload]"),
            Message::GrT1Tick => write!(f, "[Message::GrT1Tick]"),
            Message::EgressRetentionExpire { level, locator } => {
                write!(f, "[Message::EgressRetentionExpire {locator} {level}]")
            }
        }
    }
}

#[cfg(test)]
mod sid_move_hold_tests {
    use isis_packet::SidLabelValue;
    use netlink_packet_route::link::LinkFlags;
    use tokio::sync::mpsc;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer, LinkV4Addr};
    use crate::spf::ilm_hold::SID_MOVE_HOLD;
    use crate::spf::label_block::LabelBlock;

    /// An instance with SR-MPLS on, a loopback 10.0.0.1/32 on ifindex 1
    /// with Prefix-SID index 1, and the RIB messages it sends.
    fn with_loopback() -> (Isis, mpsc::UnboundedReceiver<rib::client::RibInbound>) {
        let mut isis = fresh_isis();
        let (tx, rx) = mpsc::unbounded_channel();
        isis.ctx.rib = rib::client::RibClient::new(tx, rib::client::ProtoId::from_raw(9));
        isis.config.sr_mpls_enabled = true;
        let (ptx, prx) = mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex: 1,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: LinkFlags::Loopback,
            circuit_id: 0,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        link.config.enable.v4 = true;
        link.config.prefix_sid = Some(SidLabelValue::Index(1));
        link.state.v4addr.push(LinkV4Addr {
            prefix: "10.0.0.1/32".parse().unwrap(),
            secondary: false,
        });
        isis.links.insert(1, link);
        (isis, rx)
    }

    fn srgb(isis: &mut Isis, start: u32) {
        isis.sr_block = Some(Block {
            global: Some(LabelBlock::new(start, 8000)),
            ..Block::default_block()
        });
    }

    /// The ILM updates sent so far: (installed, label).
    fn sent(rx: &mut mpsc::UnboundedReceiver<rib::client::RibInbound>) -> Vec<(bool, u32)> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|envelope| match envelope.msg {
                rib::Message::IlmAdd { label, .. } => Some((true, label)),
                rib::Message::IlmDel { label, .. } => Some((false, label)),
                _ => None,
            })
            .collect()
    }

    /// An SRGB change moves our Prefix-SID: the new label is installed at
    /// once, and the old one keeps delivering until the hold runs out,
    /// when the timer the instance armed withdraws it.
    #[tokio::test(start_paused = true)]
    async fn an_srgb_change_keeps_the_old_label_for_the_hold() {
        let (mut isis, mut rx) = with_loopback();
        srgb(&mut isis, 16000);
        update_self_sid_ilm(&mut isis);
        assert_eq!(sent(&mut rx), vec![(true, 16001)]);

        srgb(&mut isis, 17000);
        update_self_sid_ilm(&mut isis);
        assert_eq!(sent(&mut rx), vec![(true, 17001)], "16001 still delivers");
        isis.rearm_ilm_hold();
        // Let the timer task start: its countdown begins when it first runs.
        tokio::task::yield_now().await;

        tokio::time::advance(SID_MOVE_HOLD - std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(isis.rx.try_recv().is_err(), "not due yet");
        tokio::time::advance(std::time::Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        let msg = isis.rx.try_recv().expect("the hold timer fired");
        assert!(matches!(msg, Message::IlmHoldExpire));
        isis.process_msg(msg);
        assert_eq!(sent(&mut rx), vec![(false, 16001)]);
        assert!(isis.self_sid_ilm.contains_key(&17001));
        isis.rearm_ilm_hold();
        assert!(isis.ilm_hold_timer.is_none(), "nothing left to hold");
    }

    /// With SR-MPLS turned off the SID is gone, not moved: both labels go
    /// at once.
    #[tokio::test(start_paused = true)]
    async fn sr_mpls_off_withdraws_a_held_label_at_once() {
        let (mut isis, mut rx) = with_loopback();
        srgb(&mut isis, 16000);
        update_self_sid_ilm(&mut isis);
        srgb(&mut isis, 17000);
        update_self_sid_ilm(&mut isis);
        let _ = sent(&mut rx);
        isis.config.sr_mpls_enabled = false;
        update_self_sid_ilm(&mut isis);
        let mut withdrawn = sent(&mut rx);
        withdrawn.sort();
        assert_eq!(withdrawn, vec![(false, 16001), (false, 17001)]);
    }

    /// A host prefix on an interface which is no loopback of Linux has its
    /// label too: the loopback of an external engine is a tap. A prefix
    /// which is not a host prefix is a link, and has none.
    #[tokio::test(start_paused = true)]
    async fn a_host_prefix_on_another_interface_has_its_label() {
        let (mut isis, mut rx) = with_loopback();
        srgb(&mut isis, 16000);
        isis.links.get_mut(&1).unwrap().flags = LinkFlags::empty();
        update_self_sid_ilm(&mut isis);
        assert_eq!(sent(&mut rx), vec![(true, 16001)]);

        isis.links.get_mut(&1).unwrap().state.v4addr[0].prefix = "10.0.0.1/24".parse().unwrap();
        update_self_sid_ilm(&mut isis);
        isis.rearm_ilm_hold();
        assert!(!isis.self_sid_ilm.contains_key(&16001));
    }
}

#[cfg(test)]
mod bfd_wiring_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use tokio::sync::mpsc;

    use super::*;
    use crate::bfd::inst::ClientReq;
    use crate::bfd::session::SessionKey;
    use crate::context::ProtoContext;

    fn loopback_key() -> SessionKey {
        SessionKey {
            local: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
            ifindex: 0,
            multihop: false,
        }
    }

    /// Build a parked `ProtoContext` plus its `rib_rx` half for
    /// tests. Mirrors `bgp::config::tests::test_ctx`. `pub(super)` so
    /// the sibling `commit_gate_tests` module shares the harness.
    pub(super) fn test_ctx() -> (
        ProtoContext,
        mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
    ) {
        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
        let client = crate::rib::client::RibClient::new(
            inbound_tx,
            crate::rib::client::ProtoId::from_raw(0),
        );
        Box::leak(Box::new(inbound_rx));
        (ProtoContext::default_table(client), rib_rx)
    }

    /// Parked `RibSubscriber` for `Isis::new` tests. Its receivers are
    /// leaked so sends never trip a `SendError`.
    pub(super) fn test_rib_subscriber() -> crate::config::RibSubscriber {
        let (rib_tx, rib_rx) = mpsc::unbounded_channel();
        let (rib_inbound_tx, rib_inbound_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(rib_rx));
        Box::leak(Box::new(rib_inbound_rx));
        crate::config::RibSubscriber::for_test(
            rib_tx,
            rib_inbound_tx,
            std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1)),
        )
    }

    /// Parked config-manager sender for `Isis::new` tests.
    pub(super) fn test_config_tx() -> mpsc::Sender<crate::config::Message> {
        let (tx, rx) = mpsc::channel(16);
        Box::leak(Box::new(rx));
        tx
    }

    fn fresh_isis_with_bfd() -> (Isis, mpsc::UnboundedReceiver<ClientReq>) {
        let (ctx, rib_rx) = test_ctx();
        let (bfd_client_tx, bfd_client_rx) = mpsc::unbounded_channel();
        let (policy_tx, policy_rx) = mpsc::unbounded_channel();
        // Park the policy_rx so the Subscribe send in `new` doesn't
        // drop and panic on its own send.
        Box::leak(Box::new(policy_rx));
        let isis = Isis::new(
            ctx,
            rib_rx,
            Some(bfd_client_tx),
            /* stamp_client_tx */ None,
            None,
            policy_tx,
            "isis".to_string(),
            test_rib_subscriber(),
            test_config_tx(),
        );
        (isis, bfd_client_rx)
    }

    /// `process_bfd_subscribe` forwards a Subscribe with the right
    /// ClientId, key, and bfd_event_tx clone as the notifier.
    #[tokio::test]
    async fn subscribe_forwards_to_bfd() {
        let (isis, mut bfd_rx) = fresh_isis_with_bfd();
        let key = loopback_key();
        isis.process_bfd_subscribe(key);

        let req = bfd_rx.try_recv().expect("Subscribe must reach BFD");
        match req {
            ClientReq::Subscribe { client, key: k, .. } => {
                assert_eq!(client, "isis");
                assert_eq!(k, key);
            }
            other => panic!("expected Subscribe, got {other:?}"),
        }
    }

    /// `process_bfd_unsubscribe` forwards the matching Unsubscribe.
    #[tokio::test]
    async fn unsubscribe_forwards_to_bfd() {
        let (isis, mut bfd_rx) = fresh_isis_with_bfd();
        let key = loopback_key();
        isis.process_bfd_unsubscribe(key);

        let req = bfd_rx.try_recv().expect("Unsubscribe must reach BFD");
        match req {
            ClientReq::Unsubscribe { client, key: k } => {
                assert_eq!(client, "isis");
                assert_eq!(k, key);
            }
            other => panic!("expected Unsubscribe, got {other:?}"),
        }
    }

    /// When IS-IS was spawned before BFD, `bfd_client_tx` is None;
    /// both handlers must no-op cleanly without panicking.
    #[tokio::test]
    async fn no_bfd_handle_is_noop() {
        let (ctx, rib_rx) = test_ctx();
        let (policy_tx, policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(policy_rx));
        let isis = Isis::new(
            ctx,
            rib_rx,
            None,
            /* stamp_client_tx */ None,
            None,
            policy_tx,
            "isis".to_string(),
            test_rib_subscriber(),
            test_config_tx(),
        );
        let key = loopback_key();
        isis.process_bfd_subscribe(key);
        isis.process_bfd_unsubscribe(key);
        // Reaching this line without panic is the assertion.
    }

    // ----------------------------------------------------------------
    // process_bfd_event teardown behaviour
    // ----------------------------------------------------------------

    use crate::bfd::inst::BfdEvent;
    use crate::bfd::session::StateChange;
    use bfd_packet::{Diag, State};

    fn make_event(remote: Ipv4Addr, from: State, to: State) -> BfdEvent {
        BfdEvent::StateChange {
            key: SessionKey {
                local: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote: IpAddr::V4(remote),
                ifindex: 0,
                multihop: false,
            },
            change: StateChange {
                from,
                to,
                diag: Diag::None,
            },
        }
    }

    /// Synthetic Down→Down events emitted by `Bfd::subscribe` (so a
    /// new subscriber can act on the current state immediately) must
    /// NOT trigger teardown.
    #[tokio::test]
    async fn synthetic_down_to_down_is_ignored() {
        let (mut isis, _bfd_rx) = fresh_isis_with_bfd();
        // No links / nbrs configured; the assertion is that this
        // call completes without panic or side effects.
        isis.process_bfd_event(make_event(
            Ipv4Addr::new(10, 0, 0, 99),
            State::Down,
            State::Down,
        ));
    }

    /// BFD coming Up is informational — IS-IS doesn't tear down on
    /// it.
    #[tokio::test]
    async fn bfd_up_is_ignored() {
        let (mut isis, _bfd_rx) = fresh_isis_with_bfd();
        isis.process_bfd_event(make_event(
            Ipv4Addr::new(10, 0, 0, 99),
            State::Init,
            State::Up,
        ));
    }

    /// A Down event for a peer with no matching link / nbr (raced
    /// against neighbor cleanup) is logged but otherwise ignored —
    /// no panic, no crash.
    #[tokio::test]
    async fn bfd_down_for_unknown_peer_is_noop() {
        let (mut isis, _bfd_rx) = fresh_isis_with_bfd();
        isis.process_bfd_event(make_event(
            Ipv4Addr::new(10, 99, 99, 99),
            State::Up,
            State::Down,
        ));
    }

    fn make_event_v6(remote: std::net::Ipv6Addr, from: State, to: State) -> BfdEvent {
        BfdEvent::StateChange {
            key: SessionKey {
                local: IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                remote: IpAddr::V6(remote),
                ifindex: 0,
                multihop: false,
            },
            change: StateChange {
                from,
                to,
                diag: Diag::None,
            },
        }
    }

    /// An IPv6 BFD Down for an unknown peer exercises the v6 match arm of
    /// `bfd_resolve_neighbor` (addr6l / addr6) and is a clean no-op when no
    /// link / nbr matches — the IPv6 analogue of the IPv4 case above.
    #[tokio::test]
    async fn bfd_down_for_unknown_v6_peer_is_noop() {
        let (mut isis, _bfd_rx) = fresh_isis_with_bfd();
        isis.process_bfd_event(make_event_v6(
            "fe80::1".parse().unwrap(),
            State::Up,
            State::Down,
        ));
    }

    /// An IPv6 BFD Up with no held neighbour lifts nothing and must not panic.
    #[tokio::test]
    async fn bfd_up_for_unknown_v6_peer_is_noop() {
        let (mut isis, _bfd_rx) = fresh_isis_with_bfd();
        isis.process_bfd_event(make_event_v6(
            "fe80::2".parse().unwrap(),
            State::Init,
            State::Up,
        ));
    }
}

#[cfg(test)]
mod purge_poi_tests {
    use super::*;

    /// RFC 6232 §4: self-originated purges MUST carry POI with the
    /// originator's own system-id (Number == 1). Verifies the
    /// purge-body helper that `process_lsp_purge` delegates to.
    #[test]
    fn self_originated_purge_carries_poi() {
        let own = IsisSysId {
            id: [0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
        };
        let lsp_id = IsisLspId::new(own, 0, 0);

        let purged = build_self_originated_purge(lsp_id, 42, Level::L2, own);

        assert_eq!(purged.hold_time, 0, "must be a purge");
        assert_eq!(purged.seq_number, 42);
        assert_eq!(purged.lsp_id, lsp_id);

        let poi = purged
            .tlvs
            .iter()
            .find_map(|t| match t {
                IsisTlv::PurgeOrigId(p) => Some(p),
                _ => None,
            })
            .expect("POI must be present on self-originated purge");
        assert_eq!(poi.originator, own);
        assert_eq!(
            poi.received_from, None,
            "self-originated purges use Number == 1 (no received_from)"
        );
    }

    /// The purge body must round-trip through the wire codec — a
    /// purge with POI emitted by the daemon must come back from
    /// the parser carrying the same POI variant, not as Unknown(13).
    #[test]
    fn self_originated_purge_wire_round_trip() {
        use bytes::BytesMut;
        let own = IsisSysId {
            id: [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01],
        };
        let lsp_id = IsisLspId::new(own, 0, 0);
        let purged = build_self_originated_purge(lsp_id, 7, Level::L1, own);

        let mut buf = BytesMut::new();
        purged.emit(&mut buf);
        let (rest, parsed) = IsisLsp::parse_be(&buf).expect("purge body must parse with own codec");
        assert!(rest.is_empty());
        let poi = parsed
            .tlvs
            .iter()
            .find_map(|t| match t {
                IsisTlv::PurgeOrigId(p) => Some(p),
                _ => None,
            })
            .expect("POI must survive emit→parse");
        assert_eq!(poi.originator, own);
        assert_eq!(poi.received_from, None);
    }
}

#[cfg(test)]
pub(super) mod commit_and_microloop_gate_tests {
    use tokio::sync::mpsc;

    use super::bfd_wiring_tests::{test_config_tx, test_ctx, test_rib_subscriber};
    use super::*;

    pub(in crate::isis) fn fresh_isis() -> Isis {
        let (ctx, rib_rx) = test_ctx();
        let (policy_tx, policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(policy_rx));
        Isis::new(
            ctx,
            rib_rx,
            /* bfd_client_tx */ None,
            /* stamp_client_tx */ None,
            /* bgp_tx */ None,
            policy_tx,
            "isis".to_string(),
            test_rib_subscriber(),
            test_config_tx(),
        )
    }

    fn microloop_candidate(id: u64, ifindex: u32) -> super::super::microloop::Failure {
        super::super::microloop::Failure {
            id,
            revision: id,
            required_self_lsp_generation: id,
            cause: super::super::microloop::FailureCause::BfdDown,
            ifindex,
            peers: BTreeSet::new(),
            nexthops: BTreeSet::new(),
            activation_pending: 0,
            activated: true,
            rewired: 1,
            evicted: 0,
        }
    }

    #[tokio::test]
    async fn stale_microloop_watchdog_cannot_clear_new_candidate() {
        let mut isis = fresh_isis();
        isis.microloop.levels.l2.candidate = Some(microloop_candidate(2, 7));

        isis.microloop_candidate_expire(Level::L2, 1);
        assert_eq!(
            isis.microloop.levels.l2.candidate.as_ref().map(|c| c.id),
            Some(2)
        );
        assert_eq!(isis.microloop.levels.l2.topology_timeouts, 0);

        isis.microloop_candidate_expire(Level::L2, 2);
        assert!(isis.microloop.levels.l2.candidate.is_none());
        assert_eq!(isis.microloop.levels.l2.topology_timeouts, 1);
        assert_eq!(isis.microloop.levels.l2.aborts, 1);
        assert!(isis.spf_timer.l2.is_some());
    }

    #[tokio::test]
    async fn recovery_cancels_only_the_matching_microloop_candidate() {
        let mut isis = fresh_isis();
        isis.microloop.levels.l1.candidate = Some(microloop_candidate(1, 7));
        isis.microloop.levels.l2.candidate = Some(microloop_candidate(2, 8));

        isis.microloop_abort_ifindex(7);
        assert!(isis.microloop.levels.l1.candidate.is_none());
        assert!(isis.microloop.levels.l2.candidate.is_some());
        assert_eq!(isis.microloop.levels.l1.aborts, 1);
        assert_eq!(isis.microloop.levels.l2.aborts, 0);
    }

    fn commit_start() -> ConfigRequest {
        ConfigRequest::new(Vec::new(), ConfigOp::CommitStart)
    }

    fn commit_end() -> ConfigRequest {
        ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd)
    }

    fn cp(name: &str, ymatch: i32) -> CommandPath {
        CommandPath {
            name: name.to_string(),
            ymatch,
            ..Default::default()
        }
    }

    /// `/router/isis/interface[<name>]/<tail…>` as the manager would
    /// deliver it (ymatch: 0 Dir, 2 Key, 3 KeyMatched, 4 Leaf, 5 LeafMatched).
    fn if_line(name: &str, tail: &[(&str, i32)]) -> Vec<CommandPath> {
        let mut paths = vec![
            cp("router", 0),
            cp("isis", 0),
            cp("interface", 2),
            cp(name, 3),
        ];
        paths.extend(tail.iter().map(|(n, m)| cp(n, *m)));
        paths
    }

    #[tokio::test]
    async fn interface_config_before_its_link_is_logged_not_dropped() {
        let mut isis = fresh_isis();
        assert!(!isis.links.contains_name("ce1"));

        let enable = if_line("ce1", &[("ipv4", 0), ("enabled", 4), ("true", 5)]);
        isis.process_cm_msg(ConfigRequest::new(enable, ConfigOp::Set));
        let metric = if_line("ce1", &[("metric", 4), ("10", 5)]);
        isis.process_cm_msg(ConfigRequest::new(metric, ConfigOp::Set));

        // Logged in arrival order, and nothing was applied on the side:
        // the enable never reserved a circuit id.
        assert_eq!(isis.interface_config_log["ce1"].len(), 2);
        assert!(isis.circuit_ids.get("ce1").is_none());

        // A replay with the link still absent re-parks nothing and
        // applies nothing — the log is left exactly as it was.
        isis.replay_interface_config("ce1");
        assert_eq!(isis.interface_config_log["ce1"].len(), 2);
        assert!(isis.circuit_ids.get("ce1").is_none());

        // Deleting the whole entry before the link ever appeared
        // discards the log — there is nothing left to replay.
        isis.process_cm_msg(ConfigRequest::new(if_line("ce1", &[]), ConfigOp::Delete));
        assert!(!isis.interface_config_log.contains_key("ce1"));
    }

    /// The gate is seeded closed: the spawning commit's `CommitStart`
    /// was broadcast before this instance subscribed, so requests
    /// during the initial config (or the per-VRF replay) must park —
    /// pending flag set, floors folding, no timer armed, no throttle
    /// consumption.
    #[tokio::test]
    async fn spawn_parks_generation_until_first_commit_end() {
        let mut isis = fresh_isis();
        assert!(isis.in_commit);

        isis.schedule_lsp_originate(Level::L1, Some(7));
        isis.schedule_lsp_originate(Level::L1, Some(3));
        isis.schedule_lsp_originate(Level::L2, None);

        assert!(isis.pending_lsp_gen.l1);
        assert!(isis.pending_lsp_gen.l2);
        assert!(isis.lsp_gen_timer.l1.is_none());
        assert!(isis.lsp_gen_timer.l2.is_none());
        assert_eq!(*isis.lsp_gen_pending_floor.get(&Level::L1), Some(7));
        assert!(isis.lsp_gen_throttle.l1.last_run_at.is_none());
    }

    /// `CommitEnd` opens the gate and releases exactly one throttled
    /// run per parked level; the folded floor stays accumulated for
    /// the fire to consume.
    #[tokio::test]
    async fn commit_end_releases_one_consolidated_run_per_level() {
        let mut isis = fresh_isis();
        isis.schedule_lsp_originate(Level::L1, Some(7));
        isis.schedule_lsp_originate(Level::L2, None);

        isis.process_cm_msg(commit_end());

        assert!(!isis.in_commit);
        assert!(!isis.pending_lsp_gen.l1);
        assert!(!isis.pending_lsp_gen.l2);
        assert!(isis.lsp_gen_timer.l1.is_some());
        assert!(isis.lsp_gen_timer.l2.is_some());
        assert_eq!(*isis.lsp_gen_pending_floor.get(&Level::L1), Some(7));
    }

    /// A timer armed before `CommitStart` whose fire lands mid-commit
    /// must park — timer slot cleared, floor untouched, no throttle
    /// run stamped — and the `CommitEnd` flush re-arms it.
    #[tokio::test]
    async fn mid_commit_fire_parks_instead_of_running() {
        let mut isis = fresh_isis();
        // Close out the spawning commit; nothing was parked, so the
        // flush must not arm anything.
        isis.process_cm_msg(commit_end());
        assert!(isis.lsp_gen_timer.l1.is_none());

        isis.schedule_lsp_originate(Level::L1, Some(9));
        assert!(isis.lsp_gen_timer.l1.is_some());

        isis.process_cm_msg(commit_start());
        assert!(isis.in_commit);
        isis.process_msg(Message::LspGenFire(Level::L1));

        assert!(isis.pending_lsp_gen.l1);
        assert!(isis.lsp_gen_timer.l1.is_none());
        assert_eq!(*isis.lsp_gen_pending_floor.get(&Level::L1), Some(9));
        assert!(isis.lsp_gen_throttle.l1.last_run_at.is_none());

        isis.process_cm_msg(commit_end());
        assert!(isis.lsp_gen_timer.l1.is_some());
    }

    fn nid(last: u8) -> IsisNeighborId {
        IsisNeighborId {
            id: [0, 0, 0, 0, 0, 1, last],
        }
    }

    /// Pseudonode generation parks per-pseudonode during a commit —
    /// bases fold, no timers arm — and `CommitEnd` releases one
    /// throttled run per parked pseudonode.
    #[tokio::test]
    async fn dis_generation_parks_and_flushes_per_pseudonode() {
        let mut isis = fresh_isis();
        assert!(isis.in_commit);

        isis.schedule_dis_originate(Level::L1, nid(1), Some(9));
        isis.schedule_dis_originate(Level::L1, nid(1), Some(4));
        isis.schedule_dis_originate(Level::L1, nid(2), None);

        assert!(isis.pending_dis_gen.l1.contains(&nid(1)));
        assert!(isis.pending_dis_gen.l1.contains(&nid(2)));
        assert!(isis.dis_gen_timer.l1.is_empty());
        assert_eq!(isis.dis_gen_pending_base.l1.get(&nid(1)), Some(&Some(9)));

        isis.process_cm_msg(commit_end());

        assert!(isis.pending_dis_gen.l1.is_empty());
        assert!(isis.dis_gen_timer.l1.contains_key(&nid(1)));
        assert!(isis.dis_gen_timer.l1.contains_key(&nid(2)));
        assert_eq!(isis.dis_gen_pending_base.l1.get(&nid(1)), Some(&Some(9)));
    }

    /// A `DisGenFire` landing mid-commit parks without running: base
    /// intact, no throttle run stamped, timer slot cleared, and the
    /// `CommitEnd` flush re-arms it.
    #[tokio::test]
    async fn mid_commit_dis_fire_parks_without_running() {
        let mut isis = fresh_isis();
        isis.process_cm_msg(commit_end());

        isis.schedule_dis_originate(Level::L2, nid(7), Some(11));
        assert!(isis.dis_gen_timer.l2.contains_key(&nid(7)));

        isis.process_cm_msg(commit_start());
        isis.process_msg(Message::DisGenFire(Level::L2, nid(7)));

        assert!(isis.pending_dis_gen.l2.contains(&nid(7)));
        assert!(!isis.dis_gen_timer.l2.contains_key(&nid(7)));
        assert_eq!(isis.dis_gen_pending_base.l2.get(&nid(7)), Some(&Some(11)));
        assert!(
            isis.dis_gen_throttle
                .l2
                .get(&nid(7))
                .is_none_or(|t| t.last_run_at.is_none())
        );

        isis.process_cm_msg(commit_end());
        assert!(isis.dis_gen_timer.l2.contains_key(&nid(7)));
    }

    /// Outside a commit, repeated triggers for the same pseudonode
    /// coalesce into the one armed timer while distinct pseudonodes
    /// arm independently.
    #[tokio::test]
    async fn dis_schedule_coalesces_per_pseudonode() {
        let mut isis = fresh_isis();
        isis.process_cm_msg(commit_end());

        isis.schedule_dis_originate(Level::L1, nid(3), None);
        isis.schedule_dis_originate(Level::L1, nid(3), Some(5));
        isis.schedule_dis_originate(Level::L1, nid(4), None);

        assert_eq!(isis.dis_gen_timer.l1.len(), 2);
        assert_eq!(isis.dis_gen_pending_base.l1.get(&nid(3)), Some(&Some(5)));
        assert_eq!(isis.dis_gen_pending_base.l1.get(&nid(4)), Some(&None));
    }
}

#[cfg(test)]
mod parallel_link_graph_tests {
    use std::collections::BTreeSet;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::isis::graph::{graph, graph_mt2};
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};
    use crate::isis::lsdb::Lsa;
    use crate::spf::SpfOpt;

    fn peer() -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        }
    }

    fn reach(neighbor: IsisNeighborId, metrics: impl Iterator<Item = u32>) -> Vec<IsisTlv> {
        let entries: Vec<IsisTlvExtIsReachEntry> = metrics
            .map(|metric| IsisTlvExtIsReachEntry {
                neighbor_id: neighbor,
                metric,
                subs: Vec::new(),
            })
            .collect();
        vec![
            IsisTlv::ExtIsReach(IsisTlvExtIsReach {
                entries: entries.clone(),
            }),
            IsisTlv::MtIsReach(IsisTlvMtIsReach {
                mt: MultiTopologyId::from(MtId::Ipv6Unicast.wire_id()),
                entries,
            }),
        ]
    }

    /// Our router with parallel IPv6-enabled point-to-point links to one
    /// peer, one per `(ifindex, metric)`, advertised in TLV 22 and in
    /// MT 2's TLV 222 alike, in `entry_order`.
    fn topology(links: &[(u32, u32)], entry_order: &[u32]) -> Isis {
        let mut isis = fresh_isis();
        let own = isis.config.net.sys_id();
        let to_peer = IsisNeighborId::from_sys_id(&peer(), 0);
        for &(ifindex, metric) in links {
            let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
            Box::leak(Box::new(prx));
            let mut link = IsisLink {
                ifindex,
                ptx,
                _read_task: crate::context::Task::spawn(async {}),
                flags: netlink_packet_route::link::LinkFlags::empty(),
                circuit_id: 0,
                config: LinkConfig::default(),
                state: LinkState::default(),
                timer: LinkTimer::default(),
            };
            *link.state.adj.get_mut(&Level::L2) = Some((to_peer, None));
            link.config.metric = Some(metric);
            link.config.mt_metrics.insert(MtId::Ipv6Unicast, metric);
            link.config.enable.v6 = true;
            isis.links.insert(ifindex, link);
        }
        let metric = |ifindex: &u32| links.iter().find(|(i, _)| i == ifindex).unwrap().1;
        let lsps = [
            (own, true, reach(to_peer, entry_order.iter().map(metric))),
            (
                peer(),
                false,
                reach(
                    IsisNeighborId::from_sys_id(&own, 0),
                    links.iter().map(|(_, m)| *m),
                ),
            ),
        ];
        for (sys, originated, tlvs) in lsps {
            let lsp = IsisLsp {
                lsp_id: IsisLspId::new(sys, 0, 0),
                hold_time: 1200,
                tlvs,
                ..Default::default()
            };
            let mut lsa = Lsa::new(lsp);
            lsa.originated = originated;
            isis.lsdb
                .get_mut(&Level::L2)
                .map
                .insert(lsa.lsp.lsp_id, lsa);
        }
        isis.mt_membership
            .get_mut(&Level::L2)
            .insert(peer(), BTreeSet::from([MtId::Ipv6Unicast]));
        isis
    }

    /// Our outgoing edges as (cost, interface), and the interfaces SPF
    /// reaches the peer through.
    fn edges_and_first_hops(
        (graph, source, _): (crate::spf::Graph, Option<usize>, BTreeMap<u32, IsisSysId>),
    ) -> (BTreeSet<(u32, u32)>, BTreeSet<u32>) {
        let source = source.expect("our router");
        let olinks = &graph[&source].olinks;
        let edges = olinks.iter().map(|l| (l.cost, l.link_id)).collect();
        let tree = crate::spf::spf(&graph, source, &SpfOpt::full_path());
        let first_hops = tree[&olinks[0].to]
            .first_hop_links
            .iter()
            .map(|(_, link_id)| *link_id)
            .collect();
        (edges, first_hops)
    }

    /// Parallel links to one neighbour share its neighbour ID, and our
    /// edges used to take their interface from a lookup by it — the last
    /// one — so SPF's choice of the cheaper link installed the expensive
    /// one. Each edge now keeps its own interface, in the base topology
    /// and in MT 2, whichever order our LSP lists them in; with equal
    /// metrics both are first hops.
    #[tokio::test]
    async fn parallel_links_keep_their_own_interfaces() {
        for order in [[7, 8], [8, 7]] {
            let mut isis = topology(&[(7, 10), (8, 100)], &order);
            let base = graph(&mut isis.top(), Level::L2);
            let mt2 = graph_mt2(&mut isis.top(), Level::L2);
            for (name, g) in [("base", base), ("mt2", mt2)] {
                let (edges, first_hops) = edges_and_first_hops(g);
                assert_eq!(
                    edges,
                    BTreeSet::from([(10, 7), (100, 8)]),
                    "{name} {order:?}"
                );
                assert_eq!(first_hops, BTreeSet::from([7]), "{name} {order:?}");
            }
        }
        let mut isis = topology(&[(7, 10), (8, 10)], &[7, 8]);
        let base = graph(&mut isis.top(), Level::L2);
        let mt2 = graph_mt2(&mut isis.top(), Level::L2);
        for (name, g) in [("base", base), ("mt2", mt2)] {
            let (_, first_hops) = edges_and_first_hops(g);
            assert_eq!(first_hops, BTreeSet::from([7, 8]), "{name}: ECMP");
        }
    }

    /// A link whose SIDs do not fit in one entry has more than one, and
    /// the second is no other link: the dear link beside it keeps its own
    /// interface and metric, wherever its entry is among them.
    #[tokio::test]
    async fn a_second_entry_of_a_link_does_not_take_a_parallel_links_interface() {
        for order in [[7, 7, 8], [7, 8, 7], [8, 7, 7]] {
            let mut isis = topology(&[(7, 10), (8, 100)], &order);
            let base = graph(&mut isis.top(), Level::L2);
            let mt2 = graph_mt2(&mut isis.top(), Level::L2);
            for (name, g) in [("base", base), ("mt2", mt2)] {
                let (edges, first_hops) = edges_and_first_hops(g);
                assert_eq!(
                    edges,
                    BTreeSet::from([(10, 7), (100, 8)]),
                    "{name} {order:?}"
                );
                assert_eq!(first_hops, BTreeSet::from([7]), "{name} {order:?}");
            }
        }
    }
}

#[cfg(test)]
mod metric_style_tests {
    use std::collections::BTreeSet;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::isis::config::{
        IsisRedistAfi, IsisRedistMetricType, IsisRedistSource, IsisRedistribute, MetricStyle,
    };
    use crate::isis::graph::graph;
    use crate::isis::link::{
        DisStatus, IsisLink, LinkConfig, LinkState, LinkTimer, LinkV4Addr, NetworkType,
    };
    use crate::isis::lsdb::Lsa;
    use crate::isis::lsp::{dis_generate, lsp_generate, pseudonode_members};
    use crate::isis::neigh::Neighbor;
    use crate::isis::nfsm::NfsmState;
    use crate::spf::SpfOpt;

    const STYLES: [MetricStyle; 5] = [
        MetricStyle::Wide,
        MetricStyle::Narrow,
        MetricStyle::Transition,
        MetricStyle::NarrowTransition,
        MetricStyle::WideTransition,
    ];

    fn sys(n: u8) -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, n],
        }
    }

    fn link(ifindex: u32) -> IsisLink {
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 0,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        link.state.set_level(IsLevel::L1L2);
        link
    }

    /// Our router with two point-to-point links to one peer — interface 7
    /// at metric 10 and interface 8 at metric 100, which an old-style TLV
    /// has no room for — a `network` statement, and a static route it
    /// redistributes at metric 200 with an external metric type.
    fn router(style: MetricStyle) -> Isis {
        let mut isis = fresh_isis();
        isis.config.metric_style = Some(style);
        let to_peer = IsisNeighborId::from_sys_id(&sys(9), 0);
        for (ifindex, metric, addr) in [(7, 10, "10.0.7.1/24"), (8, 100, "10.0.8.1/24")] {
            let mut link = link(ifindex);
            *link.state.adj.get_mut(&Level::L2) = Some((to_peer, None));
            link.config.metric = Some(metric);
            link.config.enable.v4 = true;
            link.state.v4addr.push(LinkV4Addr {
                prefix: addr.parse().unwrap(),
                secondary: false,
            });
            link.config.enable.v6 = true;
            link.state
                .v6addr
                .push(format!("2001:db8:{ifindex}::1/64").parse().unwrap());
            isis.links.insert(ifindex, link);
        }
        isis.config
            .networks_v4
            .insert("192.0.2.0/24".parse().unwrap());
        isis.config.redistribute.insert(
            (IsisRedistAfi::Ipv4, IsisRedistSource::Static),
            IsisRedistribute {
                metric: Some(200),
                metric_type: Some(IsisRedistMetricType::External),
                ..Default::default()
            },
        );
        let prefix: ipnet::Ipv4Net = "198.51.100.0/24".parse().unwrap();
        isis.redist_v4.insert(
            (crate::rib::RibType::Static, prefix),
            crate::rib::RouteEntryV4 {
                prefix,
                nexthop: "10.0.7.2".parse().unwrap(),
                subtype: crate::rib::RibSubType::Default,
                metric: 0,
                tag: 0,
                ifindex: 7,
            },
        );
        isis
    }

    /// What a router's LSPs list, TLV by TLV: its neighbours' metrics in
    /// TLV 22 and in the old-style TLV 2, its IPv4 prefixes in TLV 135
    /// and in the old-style TLVs 128 and 130 (those with the I/E bit),
    /// and the metrics of its IPv6 prefixes in TLV 236.
    #[derive(Debug, Default, PartialEq)]
    struct Listed {
        tlv_22: Vec<u32>,
        tlv_2: Vec<u8>,
        tlv_135: Vec<(String, u32)>,
        tlv_128: Vec<(String, u8, bool)>,
        tlv_130: Vec<(String, u8, bool)>,
        tlv_236: Vec<u32>,
    }

    fn listed(lsps: &[IsisLsp]) -> Listed {
        let old = |entries: &[IsisTlvIpReachEntry]| -> Vec<(String, u8, bool)> {
            entries
                .iter()
                .map(|e| (e.prefix().unwrap().to_string(), e.metric, e.external))
                .collect()
        };
        let mut out = Listed::default();
        for tlv in lsps.iter().flat_map(|lsp| lsp.tlvs.iter()) {
            match tlv {
                IsisTlv::ExtIsReach(t) => out.tlv_22.extend(t.entries.iter().map(|e| e.metric)),
                IsisTlv::IsReach(t) => out.tlv_2.extend(t.entries.iter().map(|e| e.metric)),
                IsisTlv::ExtIpReach(t) => out
                    .tlv_135
                    .extend(t.entries.iter().map(|e| (e.prefix.to_string(), e.metric))),
                IsisTlv::IpIntReach(t) => out.tlv_128.extend(old(&t.entries)),
                IsisTlv::IpExtReach(t) => out.tlv_130.extend(old(&t.entries)),
                IsisTlv::Ipv6Reach(t) => out.tlv_236.extend(t.entries.iter().map(|e| e.metric)),
                _ => {}
            }
        }
        out
    }

    /// `wide` — the default — says a router's neighbours and prefixes in
    /// TLVs 22 and 135 and in nothing else. `narrow` says them in the
    /// old-style TLVs alone: its own prefixes in 128, those it
    /// redistributes in 130, the one with room for the metric type. A
    /// metric above 63 is said as 63. `transition` says both, at one
    /// metric: a link that costs 100 to a router reading wide metrics and
    /// 63 to one reading narrow is two topologies. A link's IPv6 prefix
    /// (TLV 236, which has no old-style form and is sent under every
    /// style) costs what the link does.
    #[tokio::test]
    async fn a_router_lsp_is_in_the_tlvs_of_its_metric_style() {
        let wide = |a, b, c| {
            vec![
                ("10.0.7.0/24".to_string(), 10),
                ("10.0.8.0/24".to_string(), a),
                ("192.0.2.0/24".to_string(), b),
                ("198.51.100.0/24".to_string(), c),
            ]
        };
        let own = vec![
            ("10.0.7.0/24".to_string(), 10, false),
            ("10.0.8.0/24".to_string(), 63, false),
            ("192.0.2.0/24".to_string(), 10, false),
        ];
        let redistributed = vec![("198.51.100.0/24".to_string(), 63, true)];

        let all_wide = || Listed {
            tlv_22: vec![10, 100],
            tlv_135: wide(100, 10, 200),
            tlv_236: vec![10, 100],
            ..Default::default()
        };
        let all_narrow = || Listed {
            tlv_2: vec![10, 63],
            tlv_128: own.clone(),
            tlv_130: redistributed.clone(),
            tlv_236: vec![10, 63],
            ..Default::default()
        };

        let mut isis = router(MetricStyle::Wide);
        assert_eq!(isis.config.metric_style, Some(MetricStyle::Wide));
        isis.config.metric_style = None;
        assert_eq!(
            listed(&lsp_generate(&mut isis.top(), Level::L2, None)),
            all_wide(),
            "wide, the default"
        );

        let mut isis = router(MetricStyle::Narrow);
        assert_eq!(
            listed(&lsp_generate(&mut isis.top(), Level::L2, None)),
            all_narrow(),
            "narrow"
        );

        // The one-way styles send what the style they are named for
        // sends, to the octet: accepting the other style too changes
        // nothing a neighbour sees.
        let mut isis = router(MetricStyle::NarrowTransition);
        assert_eq!(
            listed(&lsp_generate(&mut isis.top(), Level::L2, None)),
            all_narrow(),
            "narrow-transition"
        );
        let mut isis = router(MetricStyle::WideTransition);
        assert_eq!(
            listed(&lsp_generate(&mut isis.top(), Level::L2, None)),
            all_wide(),
            "wide-transition"
        );

        let mut isis = router(MetricStyle::Transition);
        assert_eq!(
            listed(&lsp_generate(&mut isis.top(), Level::L2, None)),
            Listed {
                tlv_22: vec![10, 63],
                tlv_2: vec![10, 63],
                tlv_135: wide(63, 10, 63),
                tlv_128: own,
                tlv_130: redistributed,
                tlv_236: vec![10, 63],
            },
            "transition"
        );
    }

    /// An old-style TLV holds 23 neighbours or 21 prefixes, and the
    /// codec emits no more of one than that: a router with more says
    /// them in as many TLVs as it takes, and loses none.
    #[tokio::test]
    async fn old_style_tlvs_are_split_at_what_one_holds() {
        let mut isis = fresh_isis();
        isis.config.metric_style = Some(MetricStyle::Narrow);
        for n in 0..50u8 {
            isis.config
                .networks_v4
                .insert(format!("192.0.{n}.0/24").parse().unwrap());
            let mut link = link(100 + u32::from(n));
            *link.state.adj.get_mut(&Level::L2) =
                Some((IsisNeighborId::from_sys_id(&sys(n + 1), 0), None));
            isis.links.insert(link.ifindex, link);
        }
        let lsps = lsp_generate(&mut isis.top(), Level::L2, None);
        let (mut neighbours, mut prefixes) = (0, 0);
        for tlv in lsps.iter().flat_map(|lsp| lsp.tlvs.iter()) {
            match tlv {
                IsisTlv::IsReach(t) => {
                    assert!(t.entries.len() <= IsisTlvIsReach::MAX_ENTRIES);
                    neighbours += t.entries.len();
                }
                IsisTlv::IpIntReach(t) => {
                    assert!(t.entries.len() <= IsisTlvIpIntReach::MAX_ENTRIES);
                    prefixes += t.entries.len();
                }
                _ => {}
            }
        }
        assert_eq!((neighbours, prefixes), (50, 50));
        // And what was built is what is sent.
        for lsp in &lsps {
            let buf = crate::isis::lsp::lsp_emit(&mut lsp.clone(), Level::L2, None);
            let (_, parsed) = isis_packet::parse(&buf).expect("our own LSP parses");
            let IsisPdu::L2Lsp(parsed) = parsed.pdu else {
                panic!("an L2 LSP");
            };
            assert_eq!(listed(&[parsed]), listed(std::slice::from_ref(lsp)));
        }
    }

    /// The LAN whose DIS we are, with one neighbour up on it.
    pub(super) fn lan(style: MetricStyle) -> (Isis, IsisNeighborId) {
        let mut isis = fresh_isis();
        isis.config.metric_style = Some(style);
        let pseudonode = IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), 1);
        let mut link = link(7);
        *link.state.adj.get_mut(&Level::L2) = Some((pseudonode, None));
        *link.state.dis_status.get_mut(&Level::L2) = DisStatus::Myself;
        let mut nbr = Neighbor::new(isis.tx.clone(), 7, NetworkType::Lan, sys(9), None);
        nbr.state = NfsmState::Up;
        link.state.nbrs.get_mut(&Level::L2).insert(sys(9), nbr);
        isis.links.insert(7, link);
        (isis, pseudonode)
    }

    /// A pseudonode LSP is the list of the LAN's members and nothing
    /// else. A router that computes from narrow metrics finds them in TLV
    /// 2 alone, so the DIS says them where its metric style says a
    /// router's neighbours — and an LSP that lists the same members in
    /// another TLV is another LSP: the origination that follows a change
    /// of style must not be taken for one that changes nothing.
    #[tokio::test]
    async fn a_pseudonode_lsp_lists_its_members_in_the_tlvs_of_its_metric_style() {
        let mut said = Vec::new();
        for style in STYLES {
            let (mut isis, _) = lan(style);
            let own = isis.config.net.sys_id();
            let lsps = dis_generate(&mut isis.top(), Level::L2, 7, None);
            let members: Vec<(u8, IsisSysId)> = lsps
                .iter()
                .flat_map(pseudonode_members)
                .map(|(code, neighbor_id)| (code, neighbor_id.sys_id()))
                .collect();
            let expected: Vec<(u8, IsisSysId)> = match style {
                MetricStyle::Wide | MetricStyle::WideTransition => {
                    vec![(22, own), (22, sys(9))]
                }
                MetricStyle::Narrow | MetricStyle::NarrowTransition => {
                    vec![(2, own), (2, sys(9))]
                }
                MetricStyle::Transition => vec![(22, own), (22, sys(9)), (2, own), (2, sys(9))],
            };
            assert_eq!(members, expected, "{style}");
            said.push(members);
        }
        // Wide, narrow and transition are three LSPs. A one-way style
        // says what the style it is named for says, so going from
        // `narrow` to `narrow-transition` originates nothing.
        assert!(said[0] != said[1] && said[1] != said[2] && said[0] != said[2]);
        assert_eq!(said[3], said[1], "narrow-transition");
        assert_eq!(said[4], said[0], "wide-transition");
    }

    /// Our own LSP as the LSDB has it under `style`, listing the peer
    /// once for each of `order`'s interfaces, and the peer's, listing us.
    fn parallel(style: MetricStyle, order: [u32; 2]) -> Isis {
        let mut isis = router(style);
        let own = isis.config.net.sys_id();
        let metric = |ifindex: &u32| -> u32 {
            style.advertised(isis.links.get(ifindex).unwrap().config.metric())
        };
        let reach = |to: IsisSysId, metrics: Vec<u32>| -> Vec<IsisTlv> {
            let to = IsisNeighborId::from_sys_id(&to, 0);
            let mut tlvs = Vec::new();
            if style.sends_wide() {
                tlvs.push(IsisTlv::ExtIsReach(IsisTlvExtIsReach {
                    entries: metrics
                        .iter()
                        .map(|metric| IsisTlvExtIsReachEntry {
                            neighbor_id: to,
                            metric: *metric,
                            subs: Vec::new(),
                        })
                        .collect(),
                }));
            }
            if style.sends_narrow() {
                tlvs.push(IsisTlv::IsReach(IsisTlvIsReach {
                    virtual_flag: 0,
                    entries: metrics
                        .iter()
                        .map(|metric| IsisTlvIsReachEntry::new(to, *metric as u8))
                        .collect(),
                }));
            }
            tlvs
        };
        let lsps = [
            (own, true, reach(sys(9), order.iter().map(metric).collect())),
            (sys(9), false, reach(own, vec![metric(&7), metric(&8)])),
        ];
        for (sys_id, originated, tlvs) in lsps {
            let lsp = IsisLsp {
                lsp_id: IsisLspId::new(sys_id, 0, 0),
                hold_time: 1200,
                tlvs,
                ..Default::default()
            };
            let mut lsa = Lsa::new(lsp);
            lsa.originated = originated;
            isis.lsdb
                .get_mut(&Level::L2)
                .map
                .insert(lsa.lsp.lsp_id, lsa);
        }
        isis
    }

    /// A LAN's members are listed once, by its pseudonode, in the base
    /// topology, and the IPv6 multi-topology graph takes them from
    /// there: from TLV 2 when that is where the metric style reads a
    /// router's neighbours. Read from TLV 22 whatever the style, a LAN
    /// whose DIS sends narrow metrics has no member in MT 2, and no IPv6
    /// route crosses it.
    #[tokio::test]
    async fn mt2_reads_a_lans_members_where_the_metric_style_does() {
        use crate::isis::graph::graph_mt2;
        for style in STYLES {
            let mut isis = fresh_isis();
            isis.config.metric_style = Some(style);
            let own = isis.config.net.sys_id();
            let lan = IsisNeighborId::from_sys_id(&sys(9), 1);
            let mt2 = |to: IsisNeighborId| {
                IsisTlv::MtIsReach(IsisTlvMtIsReach {
                    mt: MultiTopologyId::from(MtId::Ipv6Unicast.wire_id()),
                    entries: vec![IsisTlvExtIsReachEntry {
                        neighbor_id: to,
                        metric: 10,
                        subs: Vec::new(),
                    }],
                })
            };
            let members = IsisTlv::IsReach(IsisTlvIsReach {
                virtual_flag: 0,
                entries: vec![
                    IsisTlvIsReachEntry::new(IsisNeighborId::from_sys_id(&sys(9), 0), 0),
                    IsisTlvIsReachEntry::new(IsisNeighborId::from_sys_id(&own, 0), 0),
                ],
            });
            let lsps = [
                (IsisLspId::new(own, 0, 0), true, vec![mt2(lan)]),
                (IsisLspId::new(sys(9), 0, 0), false, vec![mt2(lan)]),
                (IsisLspId::from_neighbor_id(lan, 0), false, vec![members]),
            ];
            for (lsp_id, originated, tlvs) in lsps {
                let lsp = IsisLsp {
                    lsp_id,
                    hold_time: 1200,
                    tlvs,
                    ..Default::default()
                };
                let mut lsa = Lsa::new(lsp);
                lsa.originated = originated;
                isis.lsdb.get_mut(&Level::L2).map.insert(lsp_id, lsa);
            }
            for sys_id in [own, sys(9)] {
                isis.mt_membership
                    .get_mut(&Level::L2)
                    .insert(sys_id, BTreeSet::from([MtId::Ipv6Unicast]));
            }
            crate::isis::graph::two_way_tests::adjacencies(&mut isis);
            let (graph, _, _) = graph_mt2(&mut isis.top(), Level::L2);
            let pseudonode = isis.lsp_map.get_mut(&Level::L2).get(&lan);
            let members = graph[&pseudonode].olinks.len();
            assert_eq!(members, if style.uses_narrow() { 2 } else { 0 }, "{style}");
        }
    }

    /// One of our own entries is paired with the interface that has its
    /// metric. Under a style that sends the old-style TLVs the metric an
    /// entry has is the one the style advertises — 63 for the interface
    /// configured at 100 — so the pairing compares with that: against
    /// the configured one no interface matches, the entry takes
    /// whichever is free, and the cheaper link is installed through the
    /// dearer interface.
    #[tokio::test]
    async fn our_own_links_are_paired_by_the_metric_the_style_advertises() {
        for style in STYLES {
            let dear = style.advertised(100);
            for order in [[7, 8], [8, 7]] {
                let mut isis = parallel(style, order);
                let (graph, source, _) = graph(&mut isis.top(), Level::L2);
                let source = source.expect("our router");
                let olinks = &graph[&source].olinks;
                let edges: BTreeSet<(u32, u32)> =
                    olinks.iter().map(|l| (l.cost, l.link_id)).collect();
                assert_eq!(
                    edges,
                    BTreeSet::from([(10, 7), (dear, 8)]),
                    "{style} {order:?}"
                );
                let tree = crate::spf::spf(&graph, source, &SpfOpt::full_path());
                let first_hops: BTreeSet<u32> = tree[&olinks[0].to]
                    .first_hop_links
                    .iter()
                    .map(|(_, link_id)| *link_id)
                    .collect();
                assert_eq!(first_hops, BTreeSet::from([7]), "{style} {order:?}");
            }
        }
    }
}

#[cfg(test)]
mod flex_algo_graph_tests {
    use std::collections::BTreeSet;

    use isis_packet::neigh::IsisSubTlv;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::isis::flex_algo::FadConstraints;
    use crate::isis::graph::{ReachTopology, graph_flex_algo};
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};
    use crate::isis::lsdb::Lsa;

    /// Our router with parallel point-to-point links to one peer, one per
    /// `(ifindex, loss)`, and our LSP listing their reach entries in
    /// `entry_order`. The algorithm-128 graph under a 5 % maximum loss:
    /// our outgoing edges' interfaces.
    fn surviving_interfaces(links: &[(u32, u32)], entry_order: &[u32]) -> Vec<u32> {
        let mut isis = fresh_isis();
        let own = isis.config.net.sys_id();
        let peer = IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        };
        let neighbor = IsisNeighborId::from_sys_id(&peer, 0);
        for &(ifindex, loss) in links {
            let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
            Box::leak(Box::new(prx));
            let mut link = IsisLink {
                ifindex,
                ptx,
                _read_task: crate::context::Task::spawn(async {}),
                flags: netlink_packet_route::link::LinkFlags::empty(),
                circuit_id: 0,
                config: LinkConfig::default(),
                state: LinkState::default(),
                timer: LinkTimer::default(),
            };
            *link.state.adj.get_mut(&Level::L2) = Some((neighbor, None));
            link.config.te_metric.loss = Some(loss);
            isis.links.insert(ifindex, link);
        }
        let entries = entry_order
            .iter()
            .map(|ifindex| {
                let loss = links.iter().find(|(i, _)| i == ifindex).unwrap().1;
                IsisTlvExtIsReachEntry {
                    neighbor_id: neighbor,
                    metric: isis.links.get(ifindex).unwrap().config.metric(),
                    subs: vec![IsisSubTlv::Asla(IsisSubAsla {
                        l_flag: false,
                        sabm: vec![0x10],
                        udabm: vec![],
                        subs: vec![IsisSubTlv::LinkLoss(IsisSubLinkLoss {
                            anomalous: false,
                            loss,
                        })],
                    })],
                }
            })
            .collect();
        // The peer lists us back: a link is one when both ends report it.
        let back = IsisTlvExtIsReachEntry {
            neighbor_id: IsisNeighborId::from_sys_id(&own, 0),
            metric: 10,
            subs: Vec::new(),
        };
        for (sys, originated, edges) in [(own, true, entries), (peer, false, vec![back])] {
            let lsp = IsisLsp {
                lsp_id: IsisLspId::new(sys, 0, 0),
                hold_time: 1200,
                tlvs: vec![IsisTlv::ExtIsReach(IsisTlvExtIsReach { entries: edges })],
                ..Default::default()
            };
            let mut lsa = Lsa::new(lsp);
            lsa.originated = originated;
            isis.lsdb
                .get_mut(&Level::L2)
                .map
                .insert(lsa.lsp.lsp_id, lsa);
        }
        isis.peer_algos
            .get_mut(&Level::L2)
            .insert(peer, BTreeSet::from([128]));
        let constraints = FadConstraints {
            max_link_loss: Some(1_666_667),
            ..Default::default()
        };
        let (graph, source, _) = graph_flex_algo(
            &mut isis.top(),
            Level::L2,
            ReachTopology::Base,
            128,
            &constraints,
        );
        graph[&source.expect("local source")]
            .olinks
            .iter()
            .map(|l| l.link_id)
            .collect()
    }

    /// Parallel links share the peer's neighbour ID, so pruning by the
    /// entry is not enough: the surviving edge must leave by *its own*
    /// interface. Stamped with its pruned twin's, the algorithm's traffic
    /// would leave over the lossy link. Whichever order the entries are
    /// listed in, the clean one pairs with the clean interface; identical
    /// links both survive, one interface each.
    #[tokio::test]
    async fn a_surviving_parallel_edge_keeps_its_own_interface() {
        let clean_and_lossy = [(7, 0), (8, 3_333_333)];
        assert_eq!(surviving_interfaces(&clean_and_lossy, &[7, 8]), vec![7]);
        assert_eq!(surviving_interfaces(&clean_and_lossy, &[8, 7]), vec![7]);
        let lossy_and_clean = [(7, 3_333_333), (8, 0)];
        assert_eq!(surviving_interfaces(&lossy_and_clean, &[7, 8]), vec![8]);
        let mut both = surviving_interfaces(&[(7, 0), (8, 0)], &[7, 8]);
        both.sort();
        assert_eq!(both, vec![7, 8]);
    }

    /// Our router with one point-to-point link (ifindex 7) to a peer, its
    /// delay configured as `configured` (Min, Max) and advertised in our
    /// LSP as `advertised` (a Min/Max pair, or none). Our edges in the
    /// algorithm-128 graph under a metric-type-1 definition, as
    /// `(interface, cost)`.
    fn own_delay_edges(
        configured: (Option<u32>, Option<u32>),
        advertised: Option<u32>,
    ) -> Vec<(u32, u32)> {
        let mut isis = fresh_isis();
        let own = isis.config.net.sys_id();
        let peer = IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        };
        let neighbor = IsisNeighborId::from_sys_id(&peer, 0);
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex: 7,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 0,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        *link.state.adj.get_mut(&Level::L2) = Some((neighbor, None));
        (
            link.config.te_metric.min_delay,
            link.config.te_metric.max_delay,
        ) = configured;
        let metric = link.config.metric();
        isis.links.insert(7, link);
        let delay = advertised.map(|min| {
            IsisSubTlv::MinMaxLinkDelay(IsisSubMinMaxLinkDelay {
                anomalous: false,
                min_delay: min,
                max_delay: min + 100,
            })
        });
        let entry = IsisTlvExtIsReachEntry {
            neighbor_id: neighbor,
            metric,
            subs: vec![IsisSubTlv::Asla(IsisSubAsla {
                l_flag: false,
                sabm: vec![0x10],
                udabm: vec![],
                subs: delay.into_iter().collect(),
            })],
        };
        // The peer lists us back: a link is one when both ends report it.
        let back = IsisTlvExtIsReachEntry {
            neighbor_id: IsisNeighborId::from_sys_id(&own, 0),
            metric: 10,
            subs: Vec::new(),
        };
        for (sys, originated, edges) in [(own, true, vec![entry]), (peer, false, vec![back])] {
            let lsp = IsisLsp {
                lsp_id: IsisLspId::new(sys, 0, 0),
                hold_time: 1200,
                tlvs: vec![IsisTlv::ExtIsReach(IsisTlvExtIsReach { entries: edges })],
                ..Default::default()
            };
            let mut lsa = Lsa::new(lsp);
            lsa.originated = originated;
            isis.lsdb
                .get_mut(&Level::L2)
                .map
                .insert(lsa.lsp.lsp_id, lsa);
        }
        isis.peer_algos
            .get_mut(&Level::L2)
            .insert(peer, BTreeSet::from([128]));
        let constraints = FadConstraints {
            metric_type: crate::flex_algo::FadMetricType::MinUnidirLinkDelay,
            ..Default::default()
        };
        let (graph, source, _) = graph_flex_algo(
            &mut isis.top(),
            Level::L2,
            ReachTopology::Base,
            128,
            &constraints,
        );
        graph[&source.expect("local source")]
            .olinks
            .iter()
            .map(|l| (l.link_id, l.cost))
            .collect()
    }

    /// A metric-type-1 topology costs this router's links as every other
    /// router does: from the delay each advertises. A Min delay configured
    /// without a Max is not advertised (the Min/Max sub-TLV needs both), so
    /// every router prunes the link (RFC 9350 §15) — this one used to keep
    /// it at the configured Min. A delay changed since our LSP was flooded
    /// costs what was advertised until the new one is. Either way this
    /// router computed a topology no other router had, and routers
    /// computing one algorithm differently loop.
    #[tokio::test]
    async fn our_edges_cost_the_delay_we_advertise() {
        assert_eq!(
            own_delay_edges((Some(500), None), None),
            vec![],
            "min only: pruned"
        );
        assert_eq!(
            own_delay_edges((Some(900), Some(1200)), Some(700)),
            vec![(7, 700)],
            "not yet re-flooded: the advertised delay"
        );
        assert_eq!(
            own_delay_edges((Some(700), Some(900)), Some(700)),
            vec![(7, 700)]
        );
    }
}

#[cfg(test)]
mod link_mac_tests {
    use netlink_packet_route::link::LinkFlags;
    use tokio::sync::mpsc;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};
    use crate::rib::MacAddr;

    fn mac(last: u8) -> MacAddr {
        MacAddr::from([0x02, 0, 0, 0, 0, last])
    }

    /// A socket-less link record. The RIB-driven attribute refreshers
    /// (`link_mtu`, `link_mac`) only touch `state`, so no packet task
    /// is needed; the parked `prx` keeps `ptx` sendable.
    fn parked_link(ifindex: u32, mac: Option<MacAddr>) -> IsisLink {
        let (ptx, prx) = mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: LinkFlags::empty(),
            circuit_id: 0,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        link.state.mac = mac;
        link
    }

    fn drain(isis: &mut Isis) {
        while isis.rx.try_recv().is_ok() {}
    }

    /// The bridge/bond case: the SNPA moves, and the instance nudges
    /// itself — a Hello on every level so neighbours learn the new
    /// source address at once, then a level-agnostic DIS re-election
    /// because the address is the priority tie-breaker.
    #[tokio::test]
    async fn changed_address_refreshes_snpa_and_nudges_hello_then_dis() {
        let mut isis = fresh_isis();
        isis.links.insert(7, parked_link(7, Some(mac(1))));
        drain(&mut isis);

        isis.link_mac(7, mac(2));

        assert_eq!(isis.links.get(&7).unwrap().state.mac, Some(mac(2)));
        assert!(matches!(
            isis.rx.try_recv(),
            Ok(Message::Ifsm(IfsmEvent::HelloOriginate, 7, None))
        ));
        assert!(matches!(
            isis.rx.try_recv(),
            Ok(Message::Ifsm(IfsmEvent::DisSelection, 7, None))
        ));
        assert!(isis.rx.try_recv().is_err());
    }

    /// The RIB only fans out genuine changes, but a duplicate must
    /// still be harmless: no Hello burst, no election churn.
    #[tokio::test]
    async fn same_address_is_silent() {
        let mut isis = fresh_isis();
        isis.links.insert(7, parked_link(7, Some(mac(1))));
        drain(&mut isis);

        isis.link_mac(7, mac(1));

        assert_eq!(isis.links.get(&7).unwrap().state.mac, Some(mac(1)));
        assert!(isis.rx.try_recv().is_err());
    }

    /// A link IS-IS never saw (not in this VRF, or deleted meanwhile)
    /// is ignored rather than created.
    #[tokio::test]
    async fn unknown_link_is_ignored() {
        let mut isis = fresh_isis();
        drain(&mut isis);

        isis.link_mac(9, mac(1));

        assert!(isis.links.get(&9).is_none());
        assert!(isis.rx.try_recv().is_err());
    }
}

#[cfg(test)]
mod interface_leave_tests {
    use std::collections::VecDeque;
    use std::net::{IpAddr, Ipv4Addr};

    use netlink_packet_route::link::LinkFlags;
    use tokio::sync::mpsc;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::bfd::session::SessionKey;
    use crate::config::{Args, ConfigOp};
    use crate::isis::NeighborAddr4;
    use crate::isis::link::{
        self, DisStatus, IsisLink, LinkConfig, LinkState, LinkTimer, LinkV4Addr, NetworkType,
    };
    use crate::isis::lsp::PacketMessage;
    use crate::isis::neigh::Neighbor;
    use crate::rib::MacAddr;

    const IFINDEX: u32 = 7;
    const NAME: &str = "eth7";
    const OWN: Ipv4Addr = Ipv4Addr::new(192, 168, 94, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(192, 168, 94, 2);
    const HELD: Ipv4Addr = Ipv4Addr::new(192, 168, 94, 3);
    const EARLY: Ipv4Addr = Ipv4Addr::new(192, 168, 94, 4);

    fn sys(n: u8) -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, n],
        }
    }

    fn key(remote: Ipv4Addr) -> SessionKey {
        SessionKey {
            local: IpAddr::V4(OWN),
            remote: IpAddr::V4(remote),
            ifindex: IFINDEX,
            multihop: false,
        }
    }

    /// This router, with a NET, and one point-to-point interface IS-IS is
    /// enabled on for IPv4 — and what the interface is given to send.
    fn router() -> (Isis, mpsc::UnboundedReceiver<PacketMessage>) {
        let mut isis = fresh_isis();
        isis.config.net = "49.0094.0000.0000.0001.00".parse().unwrap();
        let (ptx, prx) = mpsc::unbounded_channel();
        let mut link = IsisLink {
            ifindex: IFINDEX,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: LinkFlags::Up | LinkFlags::LowerUp,
            circuit_id: 1,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        link.state.name = NAME.to_string();
        link.state.set_level(IsLevel::L2);
        link.state.v4addr.push(LinkV4Addr {
            prefix: format!("{OWN}/29").parse().unwrap(),
            secondary: false,
        });
        link.config.network_type = Some(NetworkType::P2p);
        link.config.enable.v4 = true;
        isis.config.enable.v4 = 1;
        isis.links.insert(IFINDEX, link);
        let _ = queued(&mut isis);
        (isis, prx)
    }

    /// An Up neighbour on the interface, at `PEER`.
    fn neighbour_up(isis: &mut Isis) {
        let mut nbr = Neighbor::new(isis.tx.clone(), IFINDEX, NetworkType::P2p, sys(9), None);
        nbr.state = NfsmState::Up;
        nbr.addr4.insert(PEER, NeighborAddr4::new(PEER, None));
        let link = isis.links.get_mut(&IFINDEX).unwrap();
        link.state.nbrs.get_mut(&Level::L2).insert(sys(9), nbr);
        *link.state.adj.get_mut(&Level::L2) = Some((IsisNeighborId::from_sys_id(&sys(9), 0), None));
    }

    /// A neighbour the handshake has not finished with, at `EARLY`: no
    /// session was asked for it, so there is none of its to give up.
    fn neighbour_not_up(isis: &mut Isis) {
        let mut nbr = Neighbor::new(isis.tx.clone(), IFINDEX, NetworkType::P2p, sys(7), None);
        nbr.state = NfsmState::Init;
        nbr.addr4.insert(EARLY, NeighborAddr4::new(EARLY, None));
        let link = isis.links.get_mut(&IFINDEX).unwrap();
        link.state.nbrs.get_mut(&Level::L2).insert(sys(7), nbr);
    }

    /// BFD on the interface: a session is asked for each Up neighbour.
    fn bfd_on(isis: &mut Isis) {
        isis.links.get_mut(&IFINDEX).unwrap().config.bfd.enable = Some(true);
    }

    /// A second neighbour, held down since its BFD session failed: its
    /// entry is gone and the session is kept, to see it come back, with
    /// the timer that says when it has been silent for a hold time.
    fn neighbour_held_down(isis: &mut Isis) {
        let timer = bfd_held_timer(&isis.tx, key(HELD), 30);
        let link = isis.links.get_mut(&IFINDEX).unwrap();
        link.state.bfd_holddown.get_mut(&Level::L2).insert(sys(8));
        link.state
            .bfd_holddown_nbr
            .insert(key(HELD), vec![(Level::L2, sys(8))]);
        link.timer.bfd_held.insert(key(HELD), timer);
    }

    /// The session to `remote` goes from one state to another.
    fn bfd_session(
        isis: &mut Isis,
        remote: Ipv4Addr,
        from: bfd_packet::State,
        to: bfd_packet::State,
    ) {
        isis.process_bfd_event(crate::bfd::inst::BfdEvent::StateChange {
            key: key(remote),
            change: crate::bfd::session::StateChange {
                from,
                to,
                diag: bfd_packet::Diag::None,
            },
        });
    }

    /// The session of the Up neighbour at `PEER` fails. What the
    /// teardown queues besides is not looked at.
    fn bfd_fails(isis: &mut Isis) {
        bfd_session(isis, PEER, bfd_packet::State::Up, bfd_packet::State::Down);
    }

    /// A Hello from the neighbour whose session failed: it has an entry
    /// again, held at Init for as long as the session is down.
    fn held_neighbour_is_heard(isis: &mut Isis) {
        let mut nbr = Neighbor::new(isis.tx.clone(), IFINDEX, NetworkType::P2p, sys(9), None);
        nbr.state = NfsmState::Init;
        nbr.addr4.insert(PEER, NeighborAddr4::new(PEER, None));
        let link = isis.links.get_mut(&IFINDEX).unwrap();
        link.state.nbrs.get_mut(&Level::L2).insert(sys(9), nbr);
    }

    fn held(isis: &Isis) -> (usize, usize, usize) {
        let link = isis.links.get(&IFINDEX).unwrap();
        (
            link.state.bfd_holddown.l2.len(),
            link.state.bfd_holddown_nbr.len(),
            link.timer.bfd_held.len(),
        )
    }

    fn queued(isis: &mut Isis) -> Vec<Message> {
        let mut queued = Vec::new();
        while let Ok(msg) = isis.rx.try_recv() {
            queued.push(msg);
        }
        queued
    }

    /// Run the interface events among `queued`, as the instance's loop
    /// would, and whatever they queue in turn.
    fn run_ifsm(isis: &mut Isis, mut pending: Vec<Message>) {
        while !pending.is_empty() {
            for msg in pending {
                if let Message::Ifsm(event, ifindex, level) = msg {
                    isis.process_ifsm(event, ifindex, level);
                }
            }
            pending = queued(isis);
        }
    }

    fn sent(prx: &mut mpsc::UnboundedReceiver<PacketMessage>) -> usize {
        let mut sent = 0;
        while prx.try_recv().is_ok() {
            sent += 1;
        }
        sent
    }

    fn released(queued: &[Message]) -> Vec<SessionKey> {
        let mut released: Vec<SessionKey> = queued
            .iter()
            .filter_map(|msg| match msg {
                Message::BfdUnsubscribe(key) => Some(*key),
                _ => None,
            })
            .collect();
        released.sort();
        released
    }

    fn take_isis_off(isis: &mut Isis) {
        let args = Args(VecDeque::from([NAME.to_string(), "true".to_string()]));
        link::config_ipv4_enable(isis, args, ConfigOp::Delete).unwrap();
    }

    /// The control for the tests that follow: where IS-IS is enabled, a
    /// Hello that is asked for is sent and the periodic one is armed.
    #[tokio::test]
    async fn a_hello_is_sent_on_an_interface_isis_is_enabled_on() {
        let (mut isis, mut prx) = router();

        isis.process_ifsm(IfsmEvent::HelloOriginate, IFINDEX, None);

        assert_eq!(sent(&mut prx), 1);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.timer.hello.l2.is_some());
        assert!(link.state.hello.l2.is_some());
    }

    /// Every way a Hello is asked for, where IS-IS is not enabled:
    /// nothing is sent and no timer is armed to ask again.
    #[tokio::test]
    async fn no_hello_is_sent_on_an_interface_isis_is_not_enabled_on() {
        let (mut isis, mut prx) = router();
        isis.links.get_mut(&IFINDEX).unwrap().config.enable.v4 = false;

        for event in [
            IfsmEvent::Start,
            IfsmEvent::HelloOriginate,
            IfsmEvent::HelloTimerExpire,
        ] {
            for level in [None, Some(Level::L2)] {
                isis.process_ifsm(event, IFINDEX, level);
            }
        }

        assert_eq!(sent(&mut prx), 0);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.timer.hello.l1.is_none() && link.timer.hello.l2.is_none());
        assert!(link.state.hello.l2.is_none());
    }

    /// An interface that is in no IS-IS configuration has a link record
    /// like any other, and its hardware address changes when the kernel
    /// says so: a bridge that takes a port, a bond its first member.
    /// The refresh of the SNPA asks for a Hello, and one was sent, and
    /// then one every Hello interval, on an interface IS-IS was never
    /// on.
    #[tokio::test]
    async fn a_change_of_address_starts_no_hello_where_isis_is_not_enabled() {
        let (mut isis, mut prx) = router();
        isis.links.get_mut(&IFINDEX).unwrap().config = LinkConfig::default();

        isis.link_mac(IFINDEX, MacAddr::from([2, 0, 0, 0, 0, 1]));
        let pending = queued(&mut isis);
        assert!(!pending.is_empty(), "the change of address is acted on");
        run_ifsm(&mut isis, pending);

        assert_eq!(sent(&mut prx), 0);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.timer.hello.l1.is_none() && link.timer.hello.l2.is_none());
    }

    /// IS-IS is taken off an interface. Its neighbours are gone when the
    /// change has been applied, not when their hold timers run out: the
    /// LSP that follows does not list them and the routes that follow
    /// do not cross the interface. Nothing that is queued sends a Hello.
    #[tokio::test]
    async fn taking_isis_off_an_interface_ends_its_adjacencies_at_once() {
        let (mut isis, mut prx) = router();
        neighbour_up(&mut isis);

        take_isis_off(&mut isis);

        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(!link.config.enabled());
        assert!(link.state.nbrs.l2.is_empty());
        assert!(link.state.adj.l2.is_none());
        assert!(
            link.flags.contains(LinkFlags::Up | LinkFlags::LowerUp),
            "the link itself is as up as it was"
        );
        let pending = queued(&mut isis);
        let has = |want: fn(&Message) -> bool| pending.iter().any(want);
        assert!(has(|msg| matches!(
            msg,
            Message::Ifsm(IfsmEvent::Stop, IFINDEX, None)
        )));
        assert!(has(|msg| matches!(
            msg,
            Message::LspOriginate(Level::L2, None)
        )));
        assert!(has(|msg| matches!(msg, Message::SpfCalc(Level::L2))));
        assert_eq!(released(&pending), vec![], "no BFD on this interface");
        run_ifsm(&mut isis, pending);
        assert_eq!(sent(&mut prx), 0);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.timer.hello.l2.is_none() && link.state.hello.l2.is_none());
    }

    /// What was asked of BFD and of STAMP for the adjacencies is released
    /// with them: the session of the Up neighbour and the one kept for a
    /// neighbour held down. No hold timer is left to run out and release
    /// them later, as it did, thirty seconds on.
    #[tokio::test]
    async fn taking_isis_off_an_interface_releases_what_bfd_holds_for_it() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        neighbour_not_up(&mut isis);
        neighbour_held_down(&mut isis);

        take_isis_off(&mut isis);

        let pending = queued(&mut isis);
        assert_eq!(released(&pending), vec![key(PEER), key(HELD)]);
        assert!(
            pending
                .iter()
                .any(|msg| matches!(msg, Message::StampReconcile(IFINDEX)))
        );
        assert_eq!(held(&isis), (0, 0, 0));
    }

    /// The key a session is given up under is the key it was asked for
    /// under, and both are made in one place. The reconcile that a
    /// change of `bfd {}` runs asks for the session of each Up
    /// neighbour where BFD is on and gives it up where it is off, and
    /// has nothing to say about a neighbour that is not Up.
    #[tokio::test]
    async fn a_bfd_change_reconciles_the_session_of_each_up_neighbour() {
        use crate::bfd::inst::ClientReq;

        let (mut isis, _prx) = router();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.bfd_client_tx = Some(tx);
        neighbour_up(&mut isis);
        neighbour_not_up(&mut isis);

        bfd_on(&mut isis);
        isis.bfd_reconcile_all();
        let mut asked = Vec::new();
        while let Ok(req) = rx.try_recv() {
            asked.push(req);
        }
        assert!(
            matches!(asked.as_slice(), [ClientReq::Subscribe { key: k, .. }] if *k == key(PEER))
        );

        isis.links.get_mut(&IFINDEX).unwrap().config.bfd.enable = Some(false);
        isis.bfd_reconcile_all();
        let mut asked = Vec::new();
        while let Ok(req) = rx.try_recv() {
            asked.push(req);
        }
        assert!(
            matches!(asked.as_slice(), [ClientReq::Unsubscribe { key: k, .. }] if *k == key(PEER))
        );
    }

    /// On a LAN whose Designated IS this router is, the pseudonode LSP
    /// it originated is purged as IS-IS leaves, under the circuit id it
    /// was originated with: the id has been given back by then, and the
    /// next interface to be enabled may take it.
    #[tokio::test]
    async fn taking_isis_off_a_lan_purges_the_pseudonode_lsp_of_its_dis() {
        use crate::isis::link::DisStatus;

        let (mut isis, _prx) = router();
        let pseudonode = IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), 1);
        let mut nbr = Neighbor::new(isis.tx.clone(), IFINDEX, NetworkType::Lan, sys(9), None);
        nbr.state = NfsmState::Up;
        {
            let link = isis.links.get_mut(&IFINDEX).unwrap();
            link.config.network_type = Some(NetworkType::Lan);
            link.state.nbrs.get_mut(&Level::L2).insert(sys(9), nbr);
            *link.state.adj.get_mut(&Level::L2) = Some((pseudonode, None));
            *link.state.dis_status.get_mut(&Level::L2) = DisStatus::Myself;
        }

        take_isis_off(&mut isis);

        let pending = queued(&mut isis);
        let purged = IsisLspId::from_neighbor_id(pseudonode, 0);
        assert!(
            pending
                .iter()
                .any(|msg| matches!(msg, Message::LspPurge(Level::L2, id) if *id == purged))
        );
        let link = isis.links.get(&IFINDEX).unwrap();
        assert_eq!(link.circuit_id, 0);
        assert!(link.state.nbrs.l2.is_empty() && link.state.adj.l2.is_none());
        assert!(matches!(link.state.dis_status.l2, DisStatus::NotSelected));
    }

    /// A point-to-point link has no Designated IS. An election asked for
    /// there, by a change of the interface's hardware address or by
    /// whatever else asks, leaves the adjacency as it is: listed under
    /// the neighbour's own id, with no pseudonode.
    #[tokio::test]
    async fn a_point_to_point_link_elects_no_designated_is() {
        use crate::isis::link::DisStatus;

        let (mut isis, _prx) = router();
        neighbour_up(&mut isis);
        let adjacency = Some((IsisNeighborId::from_sys_id(&sys(9), 0), None));

        isis.process_ifsm(IfsmEvent::DisSelection, IFINDEX, None);
        isis.process_ifsm(IfsmEvent::DisSelection, IFINDEX, Some(Level::L2));
        isis.link_mac(IFINDEX, MacAddr::from([2, 0, 0, 0, 0, 1]));
        let pending = queued(&mut isis);
        run_ifsm(&mut isis, pending);

        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(matches!(link.state.dis_status.l2, DisStatus::NotSelected));
        assert_eq!(link.state.adj.l2, adjacency);
        assert!(link.timer.csnp.l2.is_none());
    }

    /// The control for the test above: the same neighbour and the same
    /// event on a LAN, and this router is its Designated IS.
    #[tokio::test]
    async fn a_lan_elects_its_designated_is() {
        use crate::isis::link::DisStatus;

        let (mut isis, _prx) = router();
        let mut nbr = Neighbor::new(isis.tx.clone(), IFINDEX, NetworkType::Lan, sys(9), None);
        nbr.state = NfsmState::Up;
        {
            let link = isis.links.get_mut(&IFINDEX).unwrap();
            link.config.network_type = Some(NetworkType::Lan);
            link.state.nbrs.get_mut(&Level::L2).insert(sys(9), nbr);
        }

        isis.process_ifsm(IfsmEvent::DisSelection, IFINDEX, Some(Level::L2));

        let own = IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), 1);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(matches!(link.state.dis_status.l2, DisStatus::Myself));
        assert_eq!(link.state.adj.l2, Some((own, None)));
    }

    /// An interface made passive runs no Hello protocol from then on, so
    /// its adjacency does not come back and its session is released too.
    #[tokio::test]
    async fn making_an_interface_passive_releases_what_bfd_holds_for_it() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);

        let args = Args(VecDeque::from([NAME.to_string(), "true".to_string()]));
        link::config_passive(&mut isis, args, ConfigOp::Set).unwrap();

        assert!(isis.links.get(&IFINDEX).unwrap().state.nbrs.l2.is_empty());
        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
    }

    /// Making the interface active again is a bounce like any other, and
    /// there is nothing on a passive interface to release.
    #[tokio::test]
    async fn making_an_interface_active_again_starts_it() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        isis.links.get_mut(&IFINDEX).unwrap().config.passive = true;

        let args = Args(VecDeque::from([NAME.to_string(), "true".to_string()]));
        link::config_passive(&mut isis, args, ConfigOp::Delete).unwrap();

        let pending = queued(&mut isis);
        assert_eq!(released(&pending), vec![]);
        assert!(
            pending
                .iter()
                .any(|msg| matches!(msg, Message::Ifsm(IfsmEvent::Start, IFINDEX, None)))
        );
    }

    /// A change of network type is a bounce: IS-IS stays on the
    /// interface, and the adjacency it drops is expected back under the
    /// new type, to take its session up again. Nothing is released, and
    /// a neighbour held down stays held.
    #[tokio::test]
    async fn a_change_of_network_type_keeps_what_bfd_holds_for_it() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        neighbour_held_down(&mut isis);

        let args = Args(VecDeque::from([NAME.to_string(), "lan".to_string()]));
        link::config_network_type(&mut isis, args, ConfigOp::Set).unwrap();

        let pending = queued(&mut isis);
        assert_eq!(released(&pending), vec![]);
        assert!(
            !pending
                .iter()
                .any(|msg| matches!(msg, Message::StampReconcile(_)))
        );
        assert!(
            pending
                .iter()
                .any(|msg| matches!(msg, Message::Ifsm(IfsmEvent::Start, IFINDEX, None)))
        );
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(
            link.state.nbrs.l2.is_empty(),
            "the bounce drops the neighbour"
        );
        assert!(link.state.bfd_holddown.l2.contains(&sys(8)));
        assert_eq!(held(&isis), (1, 1, 1));
    }

    /// A bounce drops the entry a neighbour held down has had since its
    /// Hellos went on, and the entry's hold timer. The neighbour stays
    /// held and its session kept, and the timer that stands in for a
    /// hold timer is set again, for the hold time the neighbour asked
    /// for: if it is not heard from after the bounce, that gives the
    /// session back.
    #[tokio::test(start_paused = true)]
    async fn a_bounce_leaves_a_neighbour_held_down_a_timer() {
        use std::time::Duration;

        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard(&mut isis);
        // The first stand-in found the neighbour heard from, and is done.
        isis.process_msg(Message::BfdHeldExpire(key(PEER)));
        assert_eq!(held(&isis), (1, 1, 0));
        isis.links
            .get_mut(&IFINDEX)
            .unwrap()
            .state
            .nbrs
            .l2
            .get_mut(&sys(9))
            .unwrap()
            .hold_time = 12;
        let _ = queued(&mut isis);

        let args = Args(VecDeque::from([NAME.to_string(), "lan".to_string()]));
        link::config_network_type(&mut isis, args, ConfigOp::Set).unwrap();

        assert!(isis.links.get(&IFINDEX).unwrap().state.nbrs.l2.is_empty());
        assert_eq!(held(&isis), (1, 1, 1));
        assert_eq!(released(&queued(&mut isis)), vec![]);
        // Let the timer task start: its countdown begins when it first runs.
        tokio::task::yield_now().await;
        let expired = |pending: &[Message]| {
            pending
                .iter()
                .any(|msg| matches!(msg, Message::BfdHeldExpire(k) if *k == key(PEER)))
        };
        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::task::yield_now().await;
        assert!(!expired(&queued(&mut isis)), "not due yet");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(expired(&queued(&mut isis)));
    }

    /// A link the kernel reports down takes its adjacencies with it and
    /// what was asked for them: no hold timer is left to release it
    /// later, and the neighbour may not be there when the link is back.
    /// The sessions stayed, for as long as the daemon ran.
    #[tokio::test]
    async fn a_link_that_goes_down_releases_what_bfd_holds_for_it() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        neighbour_not_up(&mut isis);
        neighbour_held_down(&mut isis);

        isis.link_state_down(IFINDEX);

        let pending = queued(&mut isis);
        assert_eq!(released(&pending), vec![key(PEER), key(HELD)]);
        assert!(
            pending
                .iter()
                .any(|msg| matches!(msg, Message::StampReconcile(IFINDEX)))
        );
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.state.nbrs.l2.is_empty());
        assert!(!link.flags.contains(LinkFlags::Up));
        assert_eq!(held(&isis), (0, 0, 0));
    }

    /// An interface the kernel deletes is one that went down and is then
    /// forgotten: what its adjacencies held is released on the way.
    #[tokio::test]
    async fn an_interface_that_is_deleted_releases_what_bfd_holds_for_it() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        neighbour_held_down(&mut isis);

        isis.link_del(IFINDEX);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER), key(HELD)]);
        assert!(isis.links.get(&IFINDEX).is_none());
    }

    /// A session is given back under the key it was asked for under,
    /// which the neighbour's entry keeps. The addresses that key was made
    /// from need not be there any more: here the interface has lost its
    /// own, as one taken down loses its IPv6 link-local address, and no
    /// key can be made from what is left.
    #[tokio::test]
    async fn a_session_is_given_back_under_the_key_it_was_asked_for_under() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        {
            let link = isis.links.get_mut(&IFINDEX).unwrap();
            link.state.nbrs.l2.get_mut(&sys(9)).unwrap().bfd_key = Some(key(PEER));
            link.state.v4addr.clear();
        }

        isis.link_state_down(IFINDEX);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
    }

    /// The control for the tests that follow, and what RFC 5882 asks
    /// for: a BFD failure takes the adjacency down and keeps the session,
    /// which is how the neighbour is seen to come back. The neighbour is
    /// held down, and a timer stands in for the hold timer its entry took
    /// with it.
    #[tokio::test]
    async fn a_bfd_failure_keeps_the_session_and_holds_the_neighbour_down() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);

        bfd_fails(&mut isis);

        assert_eq!(released(&queued(&mut isis)), vec![]);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.state.nbrs.l2.is_empty());
        assert!(link.state.bfd_holddown.l2.contains(&sys(9)));
        assert_eq!(
            link.state.bfd_holddown_nbr.get(&key(PEER)),
            Some(&vec![(Level::L2, sys(9))])
        );
        assert!(link.timer.bfd_held.contains_key(&key(PEER)));
    }

    /// A neighbour that sends no Hello for a hold time after the failure
    /// is gone, and its session and its pin with it. Nothing ended them:
    /// a router that went away under BFD was probed, and held down, for
    /// as long as the daemon ran.
    #[tokio::test]
    async fn a_neighbour_held_down_that_stays_silent_gives_its_session_back() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        bfd_fails(&mut isis);
        let _ = queued(&mut isis);

        isis.process_msg(Message::BfdHeldExpire(key(PEER)));

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        assert_eq!(held(&isis), (0, 0, 0));
    }

    /// One that has sent a Hello since is still there: it stays held
    /// down and its session stays, which is the hold-down. Its entry has
    /// a hold timer again, and the stand-in is done.
    #[tokio::test]
    async fn a_neighbour_held_down_that_is_heard_from_keeps_its_session() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard(&mut isis);
        let _ = queued(&mut isis);

        isis.process_msg(Message::BfdHeldExpire(key(PEER)));

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(held(&isis), (1, 1, 0));
    }

    /// When that neighbour's Hellos stop, its hold timer runs out as any
    /// neighbour's does, and the session kept for it is given back with
    /// the pin. The pin went and the session stayed.
    #[tokio::test]
    async fn a_neighbour_held_down_whose_hellos_stop_gives_its_session_back() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard(&mut isis);
        let _ = queued(&mut isis);

        isis.process_msg(Message::Nfsm(
            NfsmEvent::HoldTimerExpire,
            Level::L2,
            IFINDEX,
            sys(9),
        ));

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        assert!(isis.links.get(&IFINDEX).unwrap().state.nbrs.l2.is_empty());
        assert_eq!(held(&isis), (0, 0, 0));
    }

    /// A session can fail again before it is up: the neighbour answers
    /// and is lost once more. The neighbour is still held down and the
    /// session still kept; the failure does not give it back.
    #[tokio::test]
    async fn a_second_failure_of_a_neighbour_held_down_keeps_its_session() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard(&mut isis);
        let _ = queued(&mut isis);

        bfd_session(
            &mut isis,
            PEER,
            bfd_packet::State::Init,
            bfd_packet::State::Down,
        );

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert!(isis.links.get(&IFINDEX).unwrap().state.nbrs.l2.is_empty());
        assert_eq!(held(&isis), (1, 1, 1));
    }

    /// A session that comes back lifts the pin and is kept: it is the
    /// adjacency's again. The timer goes with the pin, and one that had
    /// already fired finds nothing to release.
    #[tokio::test]
    async fn a_session_that_recovers_is_kept() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        bfd_fails(&mut isis);
        let _ = queued(&mut isis);

        bfd_session(
            &mut isis,
            PEER,
            bfd_packet::State::Down,
            bfd_packet::State::Up,
        );
        assert_eq!(held(&isis), (0, 0, 0));
        isis.process_msg(Message::BfdHeldExpire(key(PEER)));

        assert_eq!(released(&queued(&mut isis)), vec![]);
    }

    /// The stand-in runs for the hold time the neighbour asked for in
    /// its last Hello, which is when its hold timer would have run out.
    #[tokio::test(start_paused = true)]
    async fn a_neighbour_held_down_is_given_the_hold_time_it_asked_for() {
        use std::time::Duration;

        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        isis.links
            .get_mut(&IFINDEX)
            .unwrap()
            .state
            .nbrs
            .l2
            .get_mut(&sys(9))
            .unwrap()
            .hold_time = 12;
        bfd_fails(&mut isis);
        let _ = queued(&mut isis);
        // Let the timer task start: its countdown begins when it first runs.
        tokio::task::yield_now().await;
        let expired = |pending: &[Message]| {
            pending
                .iter()
                .any(|msg| matches!(msg, Message::BfdHeldExpire(k) if *k == key(PEER)))
        };

        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::task::yield_now().await;
        assert!(!expired(&queued(&mut isis)), "not due yet");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(expired(&queued(&mut isis)));
    }

    /// The neighbour at `PEER` at one level of a circuit that runs both:
    /// an entry in `state`, with the session it asked for if it is Up.
    fn neighbour_at(isis: &mut Isis, level: Level, state: NfsmState) {
        let mut nbr = Neighbor::new(isis.tx.clone(), IFINDEX, NetworkType::P2p, sys(9), None);
        nbr.state = state;
        nbr.addr4.insert(PEER, NeighborAddr4::new(PEER, None));
        if state == NfsmState::Up {
            nbr.bfd_key = Some(key(PEER));
        }
        let link = isis.links.get_mut(&IFINDEX).unwrap();
        link.state.set_level(IsLevel::L1L2);
        link.state.nbrs.get_mut(&level).insert(sys(9), nbr);
        if state == NfsmState::Up {
            *link.state.adj.get_mut(&level) = Some((IsisNeighborId::from_sys_id(&sys(9), 0), None));
        }
    }

    /// The neighbour at `PEER`, adjacent at level 1 and at level 2: two
    /// adjacencies over one path, and one session for the two.
    fn neighbour_up_at_both_levels(isis: &mut Isis) {
        neighbour_at(isis, Level::L1, NfsmState::Up);
        neighbour_at(isis, Level::L2, NfsmState::Up);
    }

    /// A Hello from the neighbour whose session failed, at `level`.
    fn held_neighbour_is_heard_at(isis: &mut Isis, level: Level) {
        neighbour_at(isis, level, NfsmState::Init);
    }

    fn hold_timer_runs_out(isis: &mut Isis, level: Level) {
        isis.process_msg(Message::Nfsm(
            NfsmEvent::HoldTimerExpire,
            level,
            IFINDEX,
            sys(9),
        ));
    }

    /// The entries of the neighbour at `PEER`, and where it is held down:
    /// each as (level 1, level 2).
    fn at_levels(isis: &Isis) -> ((bool, bool), (bool, bool)) {
        let link = isis.links.get(&IFINDEX).unwrap();
        (
            (
                link.state.nbrs.l1.contains_key(&sys(9)),
                link.state.nbrs.l2.contains_key(&sys(9)),
            ),
            (
                link.state.bfd_holddown.l1.contains(&sys(9)),
                link.state.bfd_holddown.l2.contains(&sys(9)),
            ),
        )
    }

    /// The adjacencies held down on the session to `PEER`.
    fn held_on_session(isis: &Isis) -> Vec<(Level, IsisSysId)> {
        let link = isis.links.get(&IFINDEX).unwrap();
        link.state
            .bfd_holddown_nbr
            .get(&key(PEER))
            .cloned()
            .unwrap_or_default()
    }

    fn standin_runs(isis: &Isis) -> bool {
        let link = isis.links.get(&IFINDEX).unwrap();
        link.timer.bfd_held.contains_key(&key(PEER))
    }

    /// A neighbour adjacent at level 1 and at level 2 has one session,
    /// and its failure is the failure of the path both adjacencies are
    /// over: both go, and both are held down on it. The first one found
    /// went, level 1, and the level-2 adjacency stayed up over a path
    /// BFD had reported gone.
    #[tokio::test]
    async fn a_bfd_failure_takes_down_both_adjacencies_of_a_neighbour() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up_at_both_levels(&mut isis);

        bfd_fails(&mut isis);

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(at_levels(&isis), ((false, false), (true, true)));
        assert_eq!(
            held_on_session(&isis),
            vec![(Level::L1, sys(9)), (Level::L2, sys(9))]
        );
        assert!(standin_runs(&isis));
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.state.adj.l1.is_none() && link.state.adj.l2.is_none());
    }

    /// The session comes back and both adjacencies may: the hold-down is
    /// lifted at both levels, whether the neighbour has been heard from
    /// since the failure or not.
    #[tokio::test]
    async fn a_session_that_recovers_lifts_the_hold_down_at_both_levels() {
        for heard in [false, true] {
            let (mut isis, _prx) = router();
            bfd_on(&mut isis);
            neighbour_up_at_both_levels(&mut isis);
            bfd_fails(&mut isis);
            if heard {
                held_neighbour_is_heard_at(&mut isis, Level::L1);
                held_neighbour_is_heard_at(&mut isis, Level::L2);
            }
            let _ = queued(&mut isis);

            bfd_session(
                &mut isis,
                PEER,
                bfd_packet::State::Down,
                bfd_packet::State::Up,
            );

            assert_eq!(at_levels(&isis).1, (false, false), "heard: {heard}");
            assert_eq!(held_on_session(&isis), vec![], "heard: {heard}");
            assert!(!standin_runs(&isis));
            assert_eq!(released(&queued(&mut isis)), vec![]);
        }
    }

    /// A second failure before the session is up finds the neighbour
    /// held down at both levels already, with an entry at one: it is
    /// held down at both still, once each.
    #[tokio::test]
    async fn a_second_failure_holds_a_neighbour_down_once_at_each_level() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up_at_both_levels(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard_at(&mut isis, Level::L2);
        let _ = queued(&mut isis);

        bfd_session(
            &mut isis,
            PEER,
            bfd_packet::State::Init,
            bfd_packet::State::Down,
        );

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(at_levels(&isis), ((false, false), (true, true)));
        let mut held = held_on_session(&isis);
        held.sort_by_key(|(level, _)| level.digit());
        assert_eq!(held, vec![(Level::L1, sys(9)), (Level::L2, sys(9))]);
        assert!(standin_runs(&isis));
    }

    /// Silent at both levels for the hold time: the neighbour is gone,
    /// and the session goes with the two pins.
    #[tokio::test]
    async fn a_neighbour_held_down_at_both_levels_that_stays_silent_gives_its_session_back() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up_at_both_levels(&mut isis);
        bfd_fails(&mut isis);
        let _ = queued(&mut isis);

        isis.process_msg(Message::BfdHeldExpire(key(PEER)));

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        assert_eq!(at_levels(&isis).1, (false, false));
        assert_eq!(held_on_session(&isis), vec![]);
    }

    /// Heard from at one level only, the neighbour is still there, and
    /// held down there with its session. Where it was not heard from the
    /// pin goes: no entry and no timer is left that would lift it. When
    /// the Hellos stop at the level that is left, the session goes.
    #[tokio::test]
    async fn a_neighbour_heard_from_at_one_level_keeps_its_session() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up_at_both_levels(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard_at(&mut isis, Level::L2);
        let _ = queued(&mut isis);

        isis.process_msg(Message::BfdHeldExpire(key(PEER)));

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(at_levels(&isis).1, (false, true));
        assert_eq!(held_on_session(&isis), vec![(Level::L2, sys(9))]);
        assert!(!standin_runs(&isis));

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        assert_eq!(at_levels(&isis), ((false, false), (false, false)));
        assert_eq!(held_on_session(&isis), vec![]);
    }

    /// Heard from at both levels, and then no more at one: that hold
    /// timer lifts its own pin and leaves the session, which the
    /// neighbour is still held down on at the other level. The session
    /// went with the first pin, and the other level stayed held down on
    /// a session that was no longer there to come up.
    #[tokio::test]
    async fn a_hold_timer_leaves_the_session_the_other_level_is_held_down_on() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up_at_both_levels(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard_at(&mut isis, Level::L1);
        held_neighbour_is_heard_at(&mut isis, Level::L2);
        isis.process_msg(Message::BfdHeldExpire(key(PEER)));
        let _ = queued(&mut isis);

        hold_timer_runs_out(&mut isis, Level::L1);

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(at_levels(&isis), ((false, true), (false, true)));
        assert_eq!(held_on_session(&isis), vec![(Level::L2, sys(9))]);

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        assert_eq!(held_on_session(&isis), vec![]);
    }

    /// The stand-in runs for the longer of the hold times the two
    /// adjacencies were asked to be held for: the neighbour is given up
    /// when the last of its hold timers would have run out.
    #[tokio::test(start_paused = true)]
    async fn a_neighbour_held_down_at_both_levels_is_given_the_longer_hold_time() {
        use std::time::Duration;

        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up_at_both_levels(&mut isis);
        {
            let link = isis.links.get_mut(&IFINDEX).unwrap();
            link.state.nbrs.l1.get_mut(&sys(9)).unwrap().hold_time = 12;
            link.state.nbrs.l2.get_mut(&sys(9)).unwrap().hold_time = 9;
        }
        bfd_fails(&mut isis);
        let _ = queued(&mut isis);
        // Let the timer task start: its countdown begins when it first runs.
        tokio::task::yield_now().await;
        let expired = |pending: &[Message]| {
            pending
                .iter()
                .any(|msg| matches!(msg, Message::BfdHeldExpire(k) if *k == key(PEER)))
        };

        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::task::yield_now().await;
        assert!(!expired(&queued(&mut isis)), "not due yet");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(expired(&queued(&mut isis)));
    }

    /// The same after a bounce, which drops the entries a neighbour held
    /// down at both levels has had since its Hellos went on.
    #[tokio::test(start_paused = true)]
    async fn a_bounce_leaves_a_neighbour_held_down_at_both_levels_the_longer_hold_time() {
        use std::time::Duration;

        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up_at_both_levels(&mut isis);
        bfd_fails(&mut isis);
        held_neighbour_is_heard_at(&mut isis, Level::L1);
        held_neighbour_is_heard_at(&mut isis, Level::L2);
        isis.process_msg(Message::BfdHeldExpire(key(PEER)));
        assert!(!standin_runs(&isis));
        {
            let link = isis.links.get_mut(&IFINDEX).unwrap();
            link.state.nbrs.l1.get_mut(&sys(9)).unwrap().hold_time = 12;
            link.state.nbrs.l2.get_mut(&sys(9)).unwrap().hold_time = 5;
        }
        let _ = queued(&mut isis);

        let args = Args(VecDeque::from([NAME.to_string(), "lan".to_string()]));
        link::config_network_type(&mut isis, args, ConfigOp::Set).unwrap();

        assert_eq!(at_levels(&isis), ((false, false), (true, true)));
        assert!(standin_runs(&isis));
        assert_eq!(released(&queued(&mut isis)), vec![]);
        tokio::task::yield_now().await;
        let expired = |pending: &[Message]| {
            pending
                .iter()
                .any(|msg| matches!(msg, Message::BfdHeldExpire(k) if *k == key(PEER)))
        };
        tokio::time::advance(Duration::from_secs(11)).await;
        tokio::task::yield_now().await;
        assert!(!expired(&queued(&mut isis)), "not due yet");
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(expired(&queued(&mut isis)));
    }

    /// The control for the tests that follow: a neighbour whose hold
    /// timer runs out is gone, and the session of its adjacency with it.
    #[tokio::test]
    async fn a_neighbour_whose_hold_timer_runs_out_gives_its_session_back() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        assert!(isis.links.get(&IFINDEX).unwrap().state.nbrs.l2.is_empty());
    }

    /// A neighbour that was never Up was never asked a session for: its
    /// hold timer has none to give back.
    #[tokio::test]
    async fn a_neighbour_that_was_never_up_has_no_session_to_give_back() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_not_up(&mut isis);

        isis.process_msg(Message::Nfsm(
            NfsmEvent::HoldTimerExpire,
            Level::L2,
            IFINDEX,
            sys(7),
        ));

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert!(isis.links.get(&IFINDEX).unwrap().state.nbrs.l2.is_empty());
    }

    /// A hold timer that ran out as the session failed is acted on after
    /// the failure has dropped the entry. The neighbour is gone all the
    /// same: its pin goes, and the session with it.
    #[tokio::test]
    async fn a_hold_timer_that_ran_out_as_the_session_failed_gives_it_back() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        bfd_fails(&mut isis);
        let _ = queued(&mut isis);

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        assert_eq!(held(&isis), (0, 0, 0));
    }

    /// And where BFD is not on for the interface there is none to give.
    #[tokio::test]
    async fn a_hold_timer_gives_no_session_back_where_bfd_is_off() {
        let (mut isis, _prx) = router();
        neighbour_up(&mut isis);

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![]);
    }

    /// The neighbour leaves one level and stays adjacent at the other:
    /// the hold timer of the adjacency that ends leaves the session,
    /// which is the other's too. It was given back, BFD having one
    /// session however often it is asked for it, and the adjacency that
    /// was left stayed up without one. The last adjacency to end gives
    /// it back. Whether an entry has the key it asked under or was asked
    /// for from its addresses, it is the same session.
    #[tokio::test]
    async fn an_adjacency_that_ends_leaves_the_session_to_the_other_level() {
        for (first, last) in [(Level::L1, Level::L2), (Level::L2, Level::L1)] {
            for stored in [true, false] {
                let (mut isis, _prx) = router();
                bfd_on(&mut isis);
                neighbour_up_at_both_levels(&mut isis);
                if !stored {
                    let link = isis.links.get_mut(&IFINDEX).unwrap();
                    link.state.nbrs.l1.get_mut(&sys(9)).unwrap().bfd_key = None;
                    link.state.nbrs.l2.get_mut(&sys(9)).unwrap().bfd_key = None;
                }

                hold_timer_runs_out(&mut isis, first);

                let at = format!("{first:?} first, stored: {stored}");
                assert_eq!(released(&queued(&mut isis)), vec![], "{at}");
                let link = isis.links.get(&IFINDEX).unwrap();
                assert!(link.state.nbrs.get(&first).is_empty(), "{at}");
                assert!(link.state.nbrs.get(&last).contains_key(&sys(9)), "{at}");

                hold_timer_runs_out(&mut isis, last);

                assert_eq!(released(&queued(&mut isis)), vec![key(PEER)], "{at}");
            }
        }
    }

    /// An adjacency that is not Up has no session to keep: one at Init
    /// at the other level does not stand in the way.
    #[tokio::test]
    async fn an_adjacency_that_is_not_up_keeps_no_session() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_at(&mut isis, Level::L1, NfsmState::Init);
        neighbour_at(&mut isis, Level::L2, NfsmState::Up);

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
    }

    /// Nor does another neighbour's adjacency, which has a session of
    /// its own.
    #[tokio::test]
    async fn another_neighbours_adjacency_keeps_no_session_but_its_own() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        let mut other = Neighbor::new(isis.tx.clone(), IFINDEX, NetworkType::P2p, sys(8), None);
        other.state = NfsmState::Up;
        other.addr4.insert(HELD, NeighborAddr4::new(HELD, None));
        other.bfd_key = Some(key(HELD));
        let link = isis.links.get_mut(&IFINDEX).unwrap();
        link.state.nbrs.get_mut(&Level::L2).insert(sys(8), other);

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
    }

    /// An adjacency that came up while the neighbour was held down at
    /// the other level, on the same session: each keeps it for the
    /// other. The Up one ends and the session stays, the neighbour being
    /// held down on it; the held one is given up and the session stays,
    /// an adjacency being up on it.
    #[tokio::test]
    async fn a_session_stays_for_whichever_adjacency_is_left_to_use_it() {
        // Held down at level 1, Up at level 2: the Up adjacency ends.
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_at(&mut isis, Level::L1, NfsmState::Up);
        bfd_fails(&mut isis);
        neighbour_at(&mut isis, Level::L2, NfsmState::Up);
        let _ = queued(&mut isis);

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(held_on_session(&isis), vec![(Level::L1, sys(9))]);
        assert!(
            standin_runs(&isis),
            "the neighbour held down keeps its timer"
        );

        // The same, and the neighbour held down is given up: silent for
        // its hold time.
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_at(&mut isis, Level::L1, NfsmState::Up);
        bfd_fails(&mut isis);
        neighbour_at(&mut isis, Level::L2, NfsmState::Up);
        let _ = queued(&mut isis);

        isis.process_msg(Message::BfdHeldExpire(key(PEER)));

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(held_on_session(&isis), vec![]);
        assert_eq!(at_levels(&isis).1, (false, false));

        // And its Hellos went on and then stop: its hold timer.
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_at(&mut isis, Level::L1, NfsmState::Up);
        bfd_fails(&mut isis);
        held_neighbour_is_heard_at(&mut isis, Level::L1);
        neighbour_at(&mut isis, Level::L2, NfsmState::Up);
        let _ = queued(&mut isis);

        hold_timer_runs_out(&mut isis, Level::L1);

        assert_eq!(released(&queued(&mut isis)), vec![]);
        assert_eq!(held_on_session(&isis), vec![]);
        assert!(!standin_runs(&isis), "no one is left to stand in for");
    }

    /// A session is given back under the key it was asked for under by a
    /// hold timer too. The interface has lost the address that key was
    /// made from, and no key can be made from what is left.
    #[tokio::test]
    async fn a_hold_timer_gives_a_session_back_under_the_key_it_was_asked_for_under() {
        let (mut isis, _prx) = router();
        bfd_on(&mut isis);
        neighbour_at(&mut isis, Level::L2, NfsmState::Up);
        isis.links.get_mut(&IFINDEX).unwrap().state.v4addr.clear();

        hold_timer_runs_out(&mut isis, Level::L2);

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
    }

    /// What BFD is asked on the instance's behalf, by key: sessions asked
    /// for, and sessions given back.
    fn asked_of_bfd(
        rx: &mut mpsc::UnboundedReceiver<crate::bfd::inst::ClientReq>,
    ) -> (Vec<SessionKey>, Vec<SessionKey>) {
        use crate::bfd::inst::ClientReq;

        let (mut asked, mut given_back) = (Vec::new(), Vec::new());
        while let Ok(req) = rx.try_recv() {
            match req {
                ClientReq::Subscribe { key, .. } => asked.push(key),
                ClientReq::Unsubscribe { key, .. } => given_back.push(key),
                _ => {}
            }
        }
        asked.sort();
        given_back.sort();
        (asked, given_back)
    }

    /// BFD is taken off an interface, by its own leaf or by the
    /// instance's. The session of the Up neighbour is given back, and so
    /// is the one kept for a neighbour held down since its session
    /// failed, with the pin and the timer. That one stayed: the
    /// neighbour is not Up, and the reconcile looked at Up neighbours.
    #[tokio::test]
    async fn taking_bfd_off_gives_back_the_session_of_a_neighbour_held_down() {
        for instance in [false, true] {
            let (mut isis, _prx) = router();
            let (tx, mut rx) = mpsc::unbounded_channel();
            isis.bfd_client_tx = Some(tx);
            if instance {
                isis.config.bfd.enable = Some(true);
            } else {
                bfd_on(&mut isis);
            }
            neighbour_up(&mut isis);
            neighbour_held_down(&mut isis);

            if instance {
                let args = Args(VecDeque::from(["true".to_string()]));
                link::config_isis_bfd_enable(&mut isis, args, ConfigOp::Delete).unwrap();
            } else {
                let args = Args(VecDeque::from([NAME.to_string(), "true".to_string()]));
                link::config_bfd_enable(&mut isis, args, ConfigOp::Delete).unwrap();
            }

            assert_eq!(
                asked_of_bfd(&mut rx),
                (vec![], vec![key(PEER), key(HELD)]),
                "instance: {instance}"
            );
            assert_eq!(held(&isis), (0, 0, 0), "instance: {instance}");
        }
    }

    /// The control: a change of `bfd {}` that leaves BFD on leaves a
    /// neighbour held down as it is, and its session.
    #[tokio::test]
    async fn a_bfd_change_that_leaves_bfd_on_leaves_a_neighbour_held_down() {
        let (mut isis, _prx) = router();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.bfd_client_tx = Some(tx);
        bfd_on(&mut isis);
        neighbour_up(&mut isis);
        neighbour_held_down(&mut isis);

        let args = Args(VecDeque::from([NAME.to_string(), "true".to_string()]));
        link::config_bfd_detect_offload(&mut isis, args, ConfigOp::Set).unwrap();

        assert_eq!(asked_of_bfd(&mut rx), (vec![key(PEER)], vec![]));
        assert_eq!(held(&isis), (1, 1, 1));
    }

    /// BFD off on one interface says nothing about another: a neighbour
    /// held down there stays held, with its session.
    #[tokio::test]
    async fn taking_bfd_off_one_interface_leaves_another_alone() {
        const OTHER: u32 = 8;

        let (mut isis, _prx) = router();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.bfd_client_tx = Some(tx);
        bfd_on(&mut isis);
        neighbour_held_down(&mut isis);
        let (ptx, _other_prx) = mpsc::unbounded_channel();
        let mut other = IsisLink {
            ifindex: OTHER,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: LinkFlags::Up | LinkFlags::LowerUp,
            circuit_id: 2,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        other.state.name = "eth8".to_string();
        other.config.bfd.enable = Some(true);
        isis.links.insert(OTHER, other);
        let _ = queued(&mut isis);

        let args = Args(VecDeque::from(["eth8".to_string(), "true".to_string()]));
        link::config_bfd_enable(&mut isis, args, ConfigOp::Delete).unwrap();

        assert_eq!(asked_of_bfd(&mut rx), (vec![], vec![]));
        assert_eq!(held(&isis), (1, 1, 1));
    }

    /// A session failure that arrives where BFD is not on is not acted
    /// on: no session is asked for there, and the event is one that was
    /// on its way when the last was given back. It took the adjacency
    /// down and held it down, on an interface without BFD.
    #[tokio::test]
    async fn a_bfd_failure_is_not_acted_on_where_bfd_is_off() {
        let (mut isis, _prx) = router();
        neighbour_up(&mut isis);

        bfd_fails(&mut isis);

        let link = isis.links.get(&IFINDEX).unwrap();
        assert_eq!(
            link.state.nbrs.l2.get(&sys(9)).map(|nbr| nbr.state),
            Some(NfsmState::Up)
        );
        assert_eq!(held(&isis), (0, 0, 0));
    }

    /// `circuit-type` of the interface is set to `value`.
    fn circuit_type(isis: &mut Isis, value: &str) {
        let args = Args(VecDeque::from([NAME.to_string(), value.to_string()]));
        link::config_circuit_type(isis, args, ConfigOp::Set).unwrap();
    }

    /// The circuit runs `level`, and its Hellos have started. What that
    /// sent and queued is not looked at.
    fn started_at(
        isis: &mut Isis,
        prx: &mut mpsc::UnboundedReceiver<PacketMessage>,
        level: IsLevel,
    ) {
        let link = isis.links.get_mut(&IFINDEX).unwrap();
        link.config.circuit_type = Some(level);
        link.state.set_level(level);
        isis.process_ifsm(IfsmEvent::Start, IFINDEX, None);
        let _ = sent(prx);
        let _ = queued(isis);
    }

    /// The circuit type of each point-to-point Hello given to the
    /// interface to send.
    fn hellos(prx: &mut mpsc::UnboundedReceiver<PacketMessage>) -> Vec<IsLevel> {
        let mut types = Vec::new();
        while let Ok(PacketMessage::Send(packet, ..)) = prx.try_recv() {
            if let crate::isis::lsp::Packet::Packet(packet) = packet
                && let IsisPdu::P2pHello(hello) = packet.pdu
            {
                types.push(hello.circuit_type);
            }
        }
        types
    }

    /// The levels a new LSP was asked for at, as (level 1, level 2).
    fn lsp_asked(queued: &[Message]) -> (bool, bool) {
        let at = |level: Level| {
            queued
                .iter()
                .any(|msg| matches!(msg, Message::LspOriginate(l, None) if *l == level))
        };
        (at(Level::L1), at(Level::L2))
    }

    /// The Hello timer of each level, as (level 1, level 2).
    fn hello_timers(isis: &Isis) -> (bool, bool) {
        let link = isis.links.get(&IFINDEX).unwrap();
        (link.timer.hello.l1.is_some(), link.timer.hello.l2.is_some())
    }

    /// A level taken off a circuit ends its adjacency there: the entry,
    /// what the LSP is built from, and where the level's LSPs are
    /// flooded. The adjacency of the level that stays is not touched.
    /// The level alone was set: the adjacency stayed until its hold time
    /// had run out, in the LSP and with routes over it.
    #[tokio::test]
    async fn a_level_taken_off_a_circuit_ends_its_adjacency_there() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);
        for level in [Level::L1, Level::L2] {
            isis.lsdb.get_mut(&level).adj_set(IFINDEX);
        }

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(at_levels(&isis).0, (false, true));
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.state.adj.l1.is_none());
        assert!(link.state.adj.l2.is_some());
        assert!(!isis.lsdb.get(&Level::L1).adj.contains_key(&IFINDEX));
        assert!(isis.lsdb.get(&Level::L2).adj.contains_key(&IFINDEX));
        assert_eq!(lsp_asked(&queued(&mut isis)), (true, false));
    }

    /// The Hello of the level stops, and on a point-to-point link one
    /// goes out at once for the level that stays: it says which levels
    /// the circuit runs, and that is how the neighbour hears of it.
    #[tokio::test]
    async fn a_level_taken_off_stops_its_hello_and_the_other_says_so_at_once() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        assert_eq!(hello_timers(&isis), (true, true));
        assert!(isis.links.get(&IFINDEX).unwrap().state.hello.l1.is_some());

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(hello_timers(&isis), (false, true));
        // The Hello last sent is what says a level is active.
        assert!(isis.links.get(&IFINDEX).unwrap().state.hello.l1.is_none());
        assert_eq!(hellos(&mut prx), vec![IsLevel::L2]);
        // With no neighbour either: the circuit's prefixes leave the LSP.
        assert_eq!(lsp_asked(&queued(&mut isis)), (true, false));
    }

    /// On a LAN the Hello of a level says nothing of the other: none is
    /// sent for the level that stays.
    #[tokio::test]
    async fn a_level_taken_off_a_lan_circuit_sends_no_hello() {
        let (mut isis, mut prx) = router();
        isis.links.get_mut(&IFINDEX).unwrap().config.network_type = Some(NetworkType::Lan);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(hello_timers(&isis), (false, true));
        assert_eq!(sent(&mut prx), 0);
    }

    /// A level put on a circuit starts its Hello, once, and asks for the
    /// LSP of that level. Its timer is armed where the circuit runs the
    /// level, so nothing else sent the first one: two routers that both
    /// took the level up each waited to hear the other.
    #[tokio::test]
    async fn a_level_put_on_a_circuit_starts_its_hello() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L2);
        assert_eq!(hello_timers(&isis), (false, true));

        circuit_type(&mut isis, "level-1-2");

        assert_eq!(hello_timers(&isis), (true, true));
        assert_eq!(hellos(&mut prx), vec![IsLevel::L1L2]);
        assert_eq!(lsp_asked(&queued(&mut isis)), (true, false));
    }

    /// One level for the other: the Hello of the new one is the one that
    /// says so, and both LSPs are asked for.
    #[tokio::test]
    async fn one_level_changed_for_the_other_ends_one_and_starts_the_other() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);
        circuit_type(&mut isis, "level-1");
        assert_eq!(at_levels(&isis).0, (true, false));
        let _ = hellos(&mut prx);
        let _ = queued(&mut isis);

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(at_levels(&isis).0, (false, false));
        assert_eq!(hello_timers(&isis), (false, true));
        assert_eq!(hellos(&mut prx), vec![IsLevel::L2]);
        assert_eq!(lsp_asked(&queued(&mut isis)), (true, true));
    }

    /// A `circuit-type` that leaves the levels as they are changes
    /// nothing: no adjacency ends, nothing is sent or asked for.
    #[tokio::test]
    async fn a_circuit_type_that_changes_no_level_changes_nothing() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);

        circuit_type(&mut isis, "level-1-2");

        assert_eq!(at_levels(&isis).0, (true, true));
        assert_eq!(hello_timers(&isis), (true, true));
        assert_eq!(sent(&mut prx), 0);
        assert!(queued(&mut isis).is_empty());
    }

    /// The session is the one of both adjacencies: it stays for the one
    /// at the level the circuit keeps.
    #[tokio::test]
    async fn a_level_taken_off_leaves_the_session_to_the_other_adjacency() {
        let (mut isis, mut prx) = router();
        bfd_on(&mut isis);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(released(&queued(&mut isis)), vec![]);
    }

    /// With no adjacency at the other level the session has no use left
    /// and is given back.
    #[tokio::test]
    async fn a_level_taken_off_gives_back_a_session_nothing_else_uses() {
        let (mut isis, mut prx) = router();
        bfd_on(&mut isis);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_at(&mut isis, Level::L1, NfsmState::Up);

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
    }

    /// A neighbour held down at both levels after a BFD failure is held
    /// at the level the circuit keeps, on the session kept for it. At
    /// the level taken off there is no adjacency for it to come back to.
    #[tokio::test]
    async fn a_level_taken_off_holds_a_neighbour_down_at_the_other_only() {
        for heard in [false, true] {
            let (mut isis, mut prx) = router();
            bfd_on(&mut isis);
            started_at(&mut isis, &mut prx, IsLevel::L1L2);
            neighbour_up_at_both_levels(&mut isis);
            bfd_fails(&mut isis);
            if heard {
                held_neighbour_is_heard_at(&mut isis, Level::L1);
            }
            let _ = queued(&mut isis);

            circuit_type(&mut isis, "level-2-only");

            assert_eq!(at_levels(&isis), ((false, false), (false, true)), "{heard}");
            assert_eq!(held_on_session(&isis), vec![(Level::L2, sys(9))]);
            assert!(standin_runs(&isis));
            assert_eq!(released(&queued(&mut isis)), vec![]);
        }
    }

    /// Held down at the level taken off and at no other: the session
    /// kept to see the neighbour come back is given back, with the timer
    /// that stood in for the neighbour's hold timer.
    #[tokio::test]
    async fn a_level_taken_off_gives_back_the_session_of_a_neighbour_held_down() {
        for heard in [false, true] {
            let (mut isis, mut prx) = router();
            bfd_on(&mut isis);
            started_at(&mut isis, &mut prx, IsLevel::L1L2);
            neighbour_at(&mut isis, Level::L1, NfsmState::Up);
            bfd_fails(&mut isis);
            if heard {
                held_neighbour_is_heard_at(&mut isis, Level::L1);
            }
            let _ = queued(&mut isis);

            circuit_type(&mut isis, "level-2-only");

            assert_eq!(
                at_levels(&isis),
                ((false, false), (false, false)),
                "{heard}"
            );
            assert_eq!(held_on_session(&isis), vec![]);
            assert!(!standin_runs(&isis));
            assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
        }
    }

    /// The circuit on a LAN, as the Designated IS of level 1 or as a
    /// member that points at another's pseudonode.
    fn lan_member(isis: &mut Isis, status: DisStatus, lan_id: IsisNeighborId) {
        isis.lsdb.get_mut(&Level::L1).adj_set(IFINDEX);
        let mut top = isis.link_top(IFINDEX).unwrap();
        *top.state.dis_status.get_mut(&Level::L1) = status;
        *top.state.adj.get_mut(&Level::L1) = Some((lan_id, None));
        // An election is due, and the Designated IS sends CSNPs.
        ifsm::dis_schedule(&mut top, Level::L1);
        if status == DisStatus::Myself {
            *top.timer.csnp.get_mut(&Level::L1) = Some(csnp_timer(&top, Level::L1));
        }
    }

    /// What is left of the circuit's membership of the level-1 LAN:
    /// whether it points at a pseudonode, floods there, sends CSNPs, and
    /// has an election due.
    fn lan_left(isis: &Isis) -> (bool, bool, bool, bool) {
        let link = isis.links.get(&IFINDEX).unwrap();
        (
            link.state.adj.l1.is_some(),
            isis.lsdb.get(&Level::L1).adj.contains_key(&IFINDEX),
            link.timer.csnp.l1.is_some(),
            link.timer.dis.l1.is_some(),
        )
    }

    fn purged(queued: &[Message]) -> Vec<IsisLspId> {
        queued
            .iter()
            .filter_map(|msg| match msg {
                Message::LspPurge(Level::L1, id) => Some(*id),
                _ => None,
            })
            .collect()
    }

    /// The Designated IS of a level's LAN that leaves the level purges
    /// its pseudonode LSP and is the Designated IS no longer.
    #[tokio::test]
    async fn the_designated_is_of_a_level_taken_off_purges_its_pseudonode() {
        let (mut isis, mut prx) = router();
        isis.links.get_mut(&IFINDEX).unwrap().config.network_type = Some(NetworkType::Lan);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        let own = IsisLspId::new(isis.config.net.sys_id(), 1, 0);
        lan_member(&mut isis, DisStatus::Myself, own.neighbor_id());
        assert_eq!(lan_left(&isis), (true, true, true, true));

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(purged(&queued(&mut isis)), vec![own]);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert_eq!(link.state.dis_status.l1, DisStatus::NotSelected);
        assert_eq!(lan_left(&isis), (false, false, false, false));
    }

    /// A member of the LAN points at another router's pseudonode: that
    /// LSP is not this router's to purge.
    #[tokio::test]
    async fn a_member_of_a_level_taken_off_purges_no_pseudonode() {
        let (mut isis, mut prx) = router();
        isis.links.get_mut(&IFINDEX).unwrap().config.network_type = Some(NetworkType::Lan);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        let other = IsisLspId::new(sys(9), 4, 0);
        lan_member(&mut isis, DisStatus::Other, other.neighbor_id());

        circuit_type(&mut isis, "level-2-only");

        assert_eq!(purged(&queued(&mut isis)), vec![]);
        let link = isis.links.get(&IFINDEX).unwrap();
        assert_eq!(link.state.dis_status.l1, DisStatus::NotSelected);
        assert_eq!(lan_left(&isis), (false, false, false, false));
    }

    /// A point-to-point Hello of the neighbour at `PEER` that lists this
    /// router, for a circuit that runs `circuit_type`.
    fn hello_from_peer(isis: &mut Isis, circuit_type: IsLevel) {
        let pdu = IsisP2pHello {
            circuit_type,
            source_id: sys(9),
            hold_time: 30,
            pdu_len: 0,
            circuit_id: 1,
            tlvs: vec![
                IsisTlvAreaAddr {
                    area_addrs: vec![isis.config.net.area_id()],
                }
                .into(),
                IsisTlvP2p3Way {
                    state: NfsmState::Up.into(),
                    circuit_id: Some(1),
                    neighbor_id: Some(isis.config.net.sys_id()),
                    neighbor_circuit_id: Some(1),
                }
                .into(),
            ],
        };
        let mut top = isis.link_top(IFINDEX).unwrap();
        crate::isis::packet::hello_p2p_recv(&mut top, pdu, None);
    }

    /// The neighbour's Hello says its circuit runs level 2 only: the
    /// level-1 adjacency with it ends on that Hello, and the level-2 one
    /// is refreshed by it. The level was skipped, and the adjacency went
    /// when its hold time had run out.
    #[tokio::test]
    async fn a_hello_without_a_level_ends_the_adjacency_of_that_level() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);

        hello_from_peer(&mut isis, IsLevel::L2);

        assert_eq!(at_levels(&isis).0, (false, true));
        let link = isis.links.get(&IFINDEX).unwrap();
        assert!(link.state.adj.l1.is_none());
        assert_eq!(
            link.state.nbrs.l2.get(&sys(9)).map(|nbr| nbr.state),
            Some(NfsmState::Up)
        );
        assert_eq!(lsp_asked(&queued(&mut isis)), (true, false));
    }

    /// The control: a Hello for both levels ends neither.
    #[tokio::test]
    async fn a_hello_with_both_levels_ends_no_adjacency() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);

        hello_from_peer(&mut isis, IsLevel::L1L2);

        assert_eq!(at_levels(&isis).0, (true, true));
    }

    /// The session of the adjacency a Hello ends stays with the one at
    /// the other level, and is given back where there is none.
    #[tokio::test]
    async fn a_hello_without_a_level_gives_back_a_session_nothing_else_uses() {
        let (mut isis, mut prx) = router();
        bfd_on(&mut isis);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);
        hello_from_peer(&mut isis, IsLevel::L2);
        assert_eq!(released(&queued(&mut isis)), vec![]);

        let (mut isis, mut prx) = router();
        bfd_on(&mut isis);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_at(&mut isis, Level::L1, NfsmState::Up);
        hello_from_peer(&mut isis, IsLevel::L2);
        assert_eq!(released(&queued(&mut isis)), vec![key(PEER)]);
    }

    /// What ends an adjacency is the neighbour leaving the level. Where
    /// this router has left it and the neighbour has not, the entry is
    /// not the Hello's to end: after an `is-type` it is kept on purpose,
    /// for the purge of this router's LSPs of that level to be flooded
    /// over, and it goes with its hold time.
    #[tokio::test]
    async fn a_hello_with_a_level_this_circuit_left_ends_nothing() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L2);
        neighbour_at(&mut isis, Level::L1, NfsmState::Up);
        isis.links
            .get_mut(&IFINDEX)
            .unwrap()
            .state
            .set_level(IsLevel::L2);

        hello_from_peer(&mut isis, IsLevel::L1L2);

        // Level 2 is run by both: the Hello makes an entry there.
        assert_eq!(at_levels(&isis).0, (true, true));
    }

    /// A point-to-point Hello on a LAN circuit is not read, and ends no
    /// adjacency of the LAN.
    #[tokio::test]
    async fn a_point_to_point_hello_on_a_lan_circuit_ends_nothing() {
        let (mut isis, mut prx) = router();
        isis.links.get_mut(&IFINDEX).unwrap().config.network_type = Some(NetworkType::Lan);
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        neighbour_up_at_both_levels(&mut isis);

        hello_from_peer(&mut isis, IsLevel::L2);

        assert_eq!(at_levels(&isis).0, (true, true));
    }

    /// `circuit-type` deleted is both levels again.
    #[tokio::test]
    async fn a_circuit_type_deleted_puts_both_levels_back() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L2);

        let args = Args(VecDeque::from([
            NAME.to_string(),
            "level-2-only".to_string(),
        ]));
        link::config_circuit_type(&mut isis, args, ConfigOp::Delete).unwrap();

        assert_eq!(hello_timers(&isis), (true, true));
        assert_eq!(hellos(&mut prx), vec![IsLevel::L1L2]);
    }

    /// The instance has a record of every interface of the system. On
    /// one IS-IS is not enabled on, a `circuit-type` is kept for when it
    /// is: nothing is sent, and no LSP is asked for.
    #[tokio::test]
    async fn a_circuit_type_where_isis_is_not_enabled_sends_and_asks_for_nothing() {
        let (mut isis, mut prx) = router();
        started_at(&mut isis, &mut prx, IsLevel::L1L2);
        take_isis_off(&mut isis);
        let pending = queued(&mut isis);
        run_ifsm(&mut isis, pending);
        let _ = sent(&mut prx);
        assert_eq!(hello_timers(&isis), (false, false));

        circuit_type(&mut isis, "level-2-only");
        assert_eq!(isis.links.get(&IFINDEX).unwrap().state.level(), IsLevel::L2);
        assert_eq!(lsp_asked(&queued(&mut isis)), (false, false));

        circuit_type(&mut isis, "level-1-2");
        assert_eq!(
            isis.links.get(&IFINDEX).unwrap().state.level(),
            IsLevel::L1L2
        );
        assert_eq!(lsp_asked(&queued(&mut isis)), (false, false));
        assert_eq!(hello_timers(&isis), (false, false));
        assert_eq!(sent(&mut prx), 0);
    }
}

#[cfg(test)]
mod flex_algo_participation_tests {
    use std::collections::VecDeque;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::config::{Args, ConfigOp};
    use crate::rib::Locator;

    fn set(isis: &mut Isis, leaf: &str, algo: &str, value: &str) {
        let args = Args(VecDeque::from([algo.to_string(), value.to_string()]));
        isis.flex_algo
            .exec(
                format!("/router/isis/flex-algo/{leaf}"),
                args,
                ConfigOp::Set,
            )
            .unwrap();
        isis.flex_algo.commit();
    }

    /// RFC 9350 §5.3: a router that stops participating in an algorithm
    /// "MUST remove any forwarding state associated with it". The
    /// per-algorithm End SID is installed only while this router
    /// participates, withdrawn when its definition turns unsupported (the
    /// M flag), and reinstalled when it is supported again.
    #[tokio::test]
    async fn flex_algo_end_sid_follows_participation() {
        let mut isis = fresh_isis();
        let sid: std::net::Ipv6Addr = "2001:db8:b128::".parse().unwrap();
        set(&mut isis, "advertise-definition", "128", "true");
        isis.watched_flex_algo_locators
            .insert(128, "A128".to_string());
        isis.sr_flex_algo_locators.insert(
            128,
            Locator {
                prefix: Some("2001:db8:b128::/48".parse().unwrap()),
                behavior: None,
                flavors: 0,
                vrf: None,
                table_id: 0,
            },
        );

        // The locator resolves before participation is known: nothing yet.
        isis.update_flex_algo_end_sid(128);
        assert!(isis.sr_flex_algo_end_sid.is_empty());

        isis.reconcile_flex_algo_participation();
        assert_eq!(isis.flex_algo_participating, BTreeSet::from([128]));
        assert_eq!(isis.sr_flex_algo_end_sid.get(&128), Some(&sid));
        assert!(isis.sr_flex_algo_locators_active.contains_key(&128));

        // The M flag is unsupported: stop participating, drop the SID and
        // the locator End.X SIDs are allocated under.
        set(&mut isis, "prefix-metric", "128", "true");
        isis.reconcile_flex_algo_participation();
        assert!(isis.flex_algo_participating.is_empty());
        assert!(isis.sr_flex_algo_end_sid.is_empty());
        assert!(isis.sr_flex_algo_locators_active.is_empty());

        // A locator refresh while not participating installs nothing.
        isis.update_flex_algo_end_sid(128);
        assert!(isis.sr_flex_algo_end_sid.is_empty());

        set(&mut isis, "prefix-metric", "128", "false");
        isis.reconcile_flex_algo_participation();
        assert_eq!(isis.flex_algo_participating, BTreeSet::from([128]));
        assert_eq!(isis.sr_flex_algo_end_sid.get(&128), Some(&sid));
        assert!(isis.sr_flex_algo_locators_active.contains_key(&128));
    }

    /// Demoting level-1-2 to level-2-only purges L1 but originates nothing
    /// at L2, so the commit's end has to reconcile: an algorithm whose only
    /// definition came from an L1 peer stops participating, and its End
    /// SID goes with it.
    #[tokio::test]
    async fn leaving_the_level_of_the_only_definition_removes_the_sid() {
        let mut isis = fresh_isis();
        // Configured here, but the definition is not advertised: the only
        // one comes from an L1 peer.
        set(&mut isis, "priority", "128", "100");
        let peer = IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        };
        isis.peer_fad.get_mut(&Level::L1).insert(
            peer,
            BTreeMap::from([(
                128,
                isis_packet::IsisSubFlexAlgoDef {
                    flex_algorithm: 128,
                    metric_type: 0,
                    calc_type: 0,
                    priority: 200,
                    subs: vec![],
                    trailing: Vec::new(),
                },
            )]),
        );
        isis.watched_flex_algo_locators
            .insert(128, "A128".to_string());
        isis.sr_flex_algo_locators.insert(
            128,
            Locator {
                prefix: Some("2001:db8:b128::/48".parse().unwrap()),
                behavior: None,
                flavors: 0,
                vrf: None,
                table_id: 0,
            },
        );
        isis.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd));
        assert_eq!(isis.flex_algo_participating, BTreeSet::from([128]));
        assert!(isis.sr_flex_algo_end_sid.contains_key(&128));

        isis.config.is_type = Some(IsLevel::L2);
        isis.process_cm_msg(ConfigRequest::new(Vec::new(), ConfigOp::CommitEnd));
        assert!(isis.flex_algo_participating.is_empty());
        assert!(isis.sr_flex_algo_end_sid.is_empty());
        assert!(isis.sr_flex_algo_locators_active.is_empty());
    }
}

#[cfg(test)]
mod label_revoke_tests {
    use tokio::sync::mpsc;

    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer, NetworkType};

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const PEER: IsisSysId = IsisSysId {
        id: [0, 0, 0, 0, 0, 9],
    };

    fn adj_label(isis: &Isis) -> Option<u32> {
        isis.links
            .get(&7)?
            .state
            .nbrs
            .get(&Level::L2)
            .get(&PEER)?
            .addr4
            .get(&A)?
            .label
    }

    /// A configured SID (OSPF's) claimed the label an adjacency holds: the
    /// adjacency gets another, and the label goes back through the RIB.
    #[tokio::test]
    async fn a_revoked_label_moves_the_adjacency() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = rib::client::RibClient::new(tx, rib::client::ProtoId::from_raw(5));
        let (ptx, prx) = mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex: 7,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 0,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        let mut nbr =
            crate::isis::neigh::Neighbor::new(isis.tx.clone(), 7, NetworkType::Lan, PEER, None);
        nbr.addr4
            .insert(A, crate::isis::packet::NeighborAddr4::new(A, None));
        link.state.nbrs.get_mut(&Level::L2).insert(PEER, nbr);
        isis.links.insert(7, link);
        isis.sr_block = Some(Block::default_block());
        isis.config.sr_mpls_enabled = true;
        isis.reconcile_local_pool();
        assert_eq!(adj_label(&isis), Some(15000));

        isis.process_rib_msg(RibRx::LabelRevoked { label: 15000 });
        assert_eq!(adj_label(&isis), Some(15001));
        let released: Vec<u32> = std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|env| match env.msg {
                rib::Message::LocalLabelRelease { label } => Some(label),
                _ => None,
            })
            .collect();
        assert_eq!(released, vec![15000]);
    }
}

#[cfg(test)]
mod local_label_tests {
    use super::commit_and_microloop_gate_tests::fresh_isis;
    use super::*;

    /// IS-IS draws its Adjacency-SID and Mirror Context labels from the
    /// node's shared set, as OSPF does. Its own pool over the block's
    /// SRLB handed out 15000 while an OSPF instance, whose SRLB starts at
    /// 15000 too, held it. What IS-IS holds goes back when it stops.
    #[tokio::test]
    async fn isis_skips_a_label_another_instance_holds() {
        let mut isis = fresh_isis();
        let mut ospf = isis.rib_subscriber.label_space().pool(15000, 15999);
        assert_eq!(ospf.allocate(), Some(15000));

        isis.sr_block = Some(Block::default_block());
        isis.config.sr_mpls_enabled = true;
        isis.reconcile_local_pool();
        let label = isis.local_pool.as_mut().and_then(|pool| pool.allocate());
        assert_eq!(label, Some(15001));

        // What IS-IS held goes back once the RIB has seen its ILM entries
        // go (its cleanup), not before.
        let owner = isis.ctx.rib.proto_id();
        let space = isis.rib_subscriber.label_space().clone();
        drop(isis);
        assert_eq!(ospf.allocate(), Some(15002));
        space.lock().free_releasing_of(&[owner]);
        assert_eq!(ospf.allocate(), Some(15001));
    }

    const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const PEER: IsisSysId = IsisSysId {
        id: [0, 0, 0, 0, 0, 9],
    };

    /// A socket-free link on ifindex 7 with one Level-2 neighbour whose
    /// address `A` has no label yet.
    fn with_neighbour(isis: &mut Isis) {
        use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer, NetworkType};
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex: 7,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 0,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        let mut nbr =
            crate::isis::neigh::Neighbor::new(isis.tx.clone(), 7, NetworkType::Lan, PEER, None);
        nbr.addr4
            .insert(A, crate::isis::packet::NeighborAddr4::new(A, None));
        link.state.nbrs.get_mut(&Level::L2).insert(PEER, nbr);
        isis.links.insert(7, link);
    }

    fn adj_label(isis: &Isis) -> Option<u32> {
        isis.links
            .get(&7)?
            .state
            .nbrs
            .get(&Level::L2)
            .get(&PEER)?
            .addr4
            .get(&A)?
            .label
    }

    fn sr_on(isis: &mut Isis, srlb: (u32, u32)) {
        isis.sr_block = Some(Block {
            local: Some(crate::spf::label_block::LabelBlock::new(srlb.0, srlb.1)),
            ..Block::default_block()
        });
        isis.config.sr_mpls_enabled = true;
        isis.reconcile_local_pool();
    }

    /// An adjacency already up when the pool appears (SR-MPLS enabled
    /// later, or the block late) gets its Adjacency-SID label then.
    /// `nbr_hello_interpret` labels an address only the first time it
    /// sees it, so without the sweep it never would.
    #[tokio::test]
    async fn an_adjacency_up_before_the_pool_gets_a_label() {
        let mut isis = fresh_isis();
        with_neighbour(&mut isis);
        assert_eq!(adj_label(&isis), None);
        sr_on(&mut isis, (15000, 1000));
        assert_eq!(adj_label(&isis), Some(15000));
    }

    /// The SRLB moves: the pool is rebuilt over the new one, every label
    /// is drawn again from it, and the old SRLB's labels go back.
    #[tokio::test]
    async fn an_srlb_move_draws_every_label_again() {
        let mut isis = fresh_isis();
        with_neighbour(&mut isis);
        sr_on(&mut isis, (15000, 1000));
        let mirror = isis.local_pool.as_mut().and_then(|p| p.allocate()).unwrap();
        isis.mirror_labels
            .insert("fc00:0:9::/48".parse().unwrap(), mirror);
        assert_eq!((adj_label(&isis), mirror), (Some(15000), 15001));

        sr_on(&mut isis, (30000, 100));
        assert_eq!(
            isis.local_pool.as_ref().map(|p| p.range()),
            Some((30000, 30099))
        );
        assert_eq!(adj_label(&isis), Some(30000));
        assert!(
            isis.mirror_labels.is_empty(),
            "update_mirror_labels draws them again"
        );
        // The old SRLB's labels go back once the RIB has seen IS-IS's ILM
        // entries at them go, not before.
        let mut other = isis.rib_subscriber.label_space().pool(15000, 15001);
        assert_eq!(other.allocate(), None);
        let owner = isis.ctx.rib.proto_id();
        isis.rib_subscriber
            .label_space()
            .lock()
            .free_releasing_of(&[owner]);
        assert_eq!(
            (other.allocate(), other.allocate()),
            (Some(15000), Some(15001))
        );
    }

    /// An overlapping SRLB change keeps the labels still inside the new
    /// SRLB: shrinking 15000..15001 to 15000 keeps the adjacency's 15000.
    /// Drawing it again would race its own release and fail.
    #[tokio::test]
    async fn an_overlapping_srlb_change_keeps_the_label() {
        let mut isis = fresh_isis();
        with_neighbour(&mut isis);
        sr_on(&mut isis, (15000, 2));
        assert_eq!(adj_label(&isis), Some(15000));
        sr_on(&mut isis, (15000, 1));
        assert_eq!(adj_label(&isis), Some(15000));
    }

    /// Labels freed after the pool found none: the adjacency without one
    /// gets it.
    #[tokio::test]
    async fn freed_labels_reach_an_adjacency_without_one() {
        let mut isis = fresh_isis();
        with_neighbour(&mut isis);
        let mut other = isis.rib_subscriber.label_space().pool(15000, 15000);
        assert_eq!(other.allocate(), Some(15000));
        sr_on(&mut isis, (15000, 1));
        assert_eq!(adj_label(&isis), None, "the only label is taken");
        other.release(15000);
        isis.process_rib_msg(RibRx::LocalLabelsFreed);
        assert_eq!(adj_label(&isis), Some(15000));
    }

    /// SR-MPLS off: no pool, and no labels held from one.
    #[tokio::test]
    async fn sr_mpls_off_forgets_the_labels() {
        let mut isis = fresh_isis();
        with_neighbour(&mut isis);
        sr_on(&mut isis, (15000, 1000));
        assert_eq!(adj_label(&isis), Some(15000));
        isis.config.sr_mpls_enabled = false;
        isis.reconcile_local_pool();
        assert!(isis.local_pool.is_none());
        assert_eq!(adj_label(&isis), None);
    }
}

#[cfg(test)]
mod stamp_wiring_tests {
    use std::net::{IpAddr, Ipv4Addr};

    use isis_packet::{IsLevel, IsisP2pHello, IsisTlvIpv4IfAddr, IsisTlvP2p3Way};
    use tokio::sync::mpsc;

    use super::bfd_wiring_tests::{test_config_tx, test_ctx, test_rib_subscriber};
    use super::*;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer, LinkV4Addr, NetworkType};
    use crate::rib::link::LinkAddr;
    use crate::stamp::client::ClientReq;

    const LOCAL: Ipv4Addr = Ipv4Addr::new(192, 168, 70, 1);
    const REMOTE: Ipv4Addr = Ipv4Addr::new(192, 168, 70, 2);
    const PEER: IsisSysId = IsisSysId {
        id: [0, 0, 0, 0, 0, 9],
    };

    fn fresh_isis_with_stamp() -> (Isis, mpsc::UnboundedReceiver<ClientReq>) {
        let (ctx, rib_rx) = test_ctx();
        let (stamp_client_tx, stamp_client_rx) = mpsc::unbounded_channel();
        let (policy_tx, policy_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(policy_rx));
        let isis = Isis::new(
            ctx,
            rib_rx,
            None,
            Some(stamp_client_tx),
            None,
            policy_tx,
            "isis".to_string(),
            test_rib_subscriber(),
            test_config_tx(),
        );
        (isis, stamp_client_rx)
    }

    /// A socket-free Level-2 point-to-point link on ifindex 7 with
    /// measurement enabled, holding `local` if it has learned it yet.
    fn measured_link(isis: &mut Isis, local: Option<Ipv4Addr>) {
        let (ptx, prx) = mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex: 7,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 1,
            config: LinkConfig::default(),
            state: LinkState::default(),
            timer: LinkTimer::default(),
        };
        link.config.enable.v4 = true;
        link.config.network_type = Some(NetworkType::P2p);
        link.config.te_metric_measurement.enable = Some(true);
        link.state.set_level(IsLevel::L2);
        if let Some(addr) = local {
            link.state.v4addr.push(LinkV4Addr {
                prefix: Ipv4Net::new(addr, 30).unwrap(),
                secondary: false,
            });
        }
        isis.links.insert(7, link);
    }

    /// A P2P IIH from `PEER` that lists us — the adjacency is Up once it
    /// is in — carrying `remote` as its Interface Address, if any.
    fn hello(isis: &Isis, remote: Option<Ipv4Addr>) -> IsisP2pHello {
        let mut tlvs = vec![
            IsisTlvP2p3Way {
                state: NfsmState::Init.into(),
                circuit_id: Some(1),
                neighbor_id: Some(isis.config.net.sys_id()),
                neighbor_circuit_id: Some(1),
            }
            .into(),
        ];
        if let Some(addr) = remote {
            tlvs.push(IsisTlvIpv4IfAddr { addrs: vec![addr] }.into());
        }
        IsisP2pHello {
            circuit_type: IsLevel::L2,
            source_id: PEER,
            hold_time: 30,
            pdu_len: 0,
            circuit_id: 1,
            tlvs,
        }
    }

    /// Run the STAMP reconciles queued so far; the rest is not under
    /// test.
    fn run_reconciles(isis: &mut Isis) {
        while let Ok(msg) = isis.rx.try_recv() {
            if let Message::StampReconcile(ifindex) = msg {
                isis.stamp_reconcile_link(ifindex);
            }
        }
    }

    /// Deliver `hello(remote)` on link 7 and run the reconciles it
    /// queued.
    fn receive(isis: &mut Isis, remote: Option<Ipv4Addr>) {
        let pdu = hello(isis, remote);
        let mut top = isis.link_top(7).expect("link 7");
        crate::isis::packet::hello_p2p_recv(&mut top, pdu, None);
        run_reconciles(isis);
    }

    fn peer_up(isis: &Isis) -> bool {
        isis.links.get(&7).is_some_and(|link| {
            link.state
                .nbrs
                .get(&Level::L2)
                .get(&PEER)
                .is_some_and(|nbr| nbr.state == NfsmState::Up)
        })
    }

    /// The (local, remote) pair STAMP was asked to measure, if it was.
    fn subscribed(rx: &mut mpsc::UnboundedReceiver<ClientReq>) -> Option<(IpAddr, IpAddr)> {
        match rx.try_recv() {
            Ok(ClientReq::Subscribe { key, .. }) => Some((key.local, key.remote)),
            Ok(other) => panic!("expected a Subscribe, got {other:?}"),
            Err(_) => None,
        }
    }

    /// The peer's IIHs carry its address only from after the adjacency
    /// came up (it had not learned the address when it sent the one that
    /// completed the handshake). The first IIH that carries it starts
    /// the measurement session.
    #[tokio::test]
    async fn the_peer_address_arriving_after_up_starts_the_session() {
        let (mut isis, mut stamp) = fresh_isis_with_stamp();
        measured_link(&mut isis, Some(LOCAL));
        receive(&mut isis, None);
        assert!(peer_up(&isis));
        assert_eq!(subscribed(&mut stamp), None, "no remote address yet");
        receive(&mut isis, Some(REMOTE));
        assert_eq!(subscribed(&mut stamp), Some((LOCAL.into(), REMOTE.into())));
        receive(&mut isis, Some(REMOTE));
        assert_eq!(
            subscribed(&mut stamp),
            None,
            "one subscription, not one per IIH"
        );
    }

    /// Our own address arrives after the adjacency came up.
    #[tokio::test]
    async fn the_local_address_arriving_after_up_starts_the_session() {
        let (mut isis, mut stamp) = fresh_isis_with_stamp();
        measured_link(&mut isis, None);
        receive(&mut isis, Some(REMOTE));
        assert!(peer_up(&isis));
        assert_eq!(subscribed(&mut stamp), None, "no local address yet");
        isis.addr_add(LinkAddr {
            addr: IpNet::V4(Ipv4Net::new(LOCAL, 30).unwrap()),
            ifindex: 7,
            ..Default::default()
        });
        run_reconciles(&mut isis);
        assert_eq!(subscribed(&mut stamp), Some((LOCAL.into(), REMOTE.into())));
    }
}

#[cfg(test)]
#[path = "tests/pseudonode_overload.rs"]
mod pseudonode_overload;

#[cfg(test)]
#[path = "tests/graceful_restart.rs"]
mod graceful_restart_tests;
