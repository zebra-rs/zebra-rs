use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use isis_packet::*;
use prefix_trie::PrefixMap;
use tokio::sync::mpsc::UnboundedSender;

use super::config::IsisConfig;
use super::level::Levels;
use crate::context::Timer;
use crate::rib::inst::{IlmEntry, IlmType};
use crate::rib::link_ext::LinkFlagsExt;
use crate::rib::{self, Nexthop, NexthopMulti, NexthopUni, RibSubType, RibType};
use crate::spf;
use crate::spf::ilm_hold::{SidFec, SidIlm};
use crate::throttle::Throttle;
// EncapType: TI-LFA repairs route through `tilfa::build_repair_path_srv6`,
// but the Mirror SID egress-protection backup builds an H.Encaps repair
// here directly (`inject_mirror_sid_backups`).
use isis_packet::srv6::EncapType;

use super::flex_algo::{FadConstraints, FlexAlgoEntry};
use super::graph::{LspMap, ReachTopology, ReachV4, graph, graph_flex_algo, graph_mt2};
use super::inst::{Isis, IsisTop, Message, Mt2FlexAlgo};
use super::level::Level;
use super::link::{Afi, IsisLink, LinkTop, nbr_v4_pick, v4_primary_where};
use super::lsdb::Lsdb;
use super::neigh::Neighbor;
use super::srmpls::LabelConfig;
use super::tilfa::{
    RepairPathMpls, RepairPathSrv6, build_repair_path_mpls, build_repair_path_srv6,
    first_router_hop_id, tilfa_repair_path,
};

/// Address-family marker — ties together the address type, prefix type, and
/// TI-LFA backup-path type for a single IS-IS RIB family (IPv4 or IPv6).
/// Mirrors the `StaticFamily` pattern in `rib/static/config.rs`.
pub trait IsisRibFamily: Sized + 'static {
    type Addr: Ord + Copy + std::fmt::Debug + PartialEq;
    type Prefix: Ord + Copy + prefix_trie::Prefix;
    type Backup: std::fmt::Debug + Clone + PartialEq;
    /// Concrete reach-entry type (IPv4: `ReachV4`, a TLV 135 entry and
    /// its metric type; IPv6: `IsisTlvIpv6ReachEntry`).
    type Entry;

    fn addr_to_ip(addr: Self::Addr) -> IpAddr;
    fn backup_to_nexthop_uni(backup: &Self::Backup, metric: u32) -> rib::NexthopUni;
    fn rib_add(prefix: Self::Prefix, entry: crate::rib::entry::RibEntry) -> crate::rib::Message;
    fn rib_del(prefix: Self::Prefix, entry: crate::rib::entry::RibEntry) -> crate::rib::Message;
    /// Number of SR steering segments in `backup` — MPLS label stack
    /// depth for V4, SRv6 segment-list length for V6.  Used to bucket
    /// TI-LFA protection into trivial / 1-segment / N-segment tallies.
    fn backup_sr_len(backup: &Self::Backup) -> usize;

    /// Nexthop addresses for this family from one neighbor record on
    /// `link`. One address per neighbor: the peer advertises every
    /// interface address in its Hello (TLV 132 / 232), and treating
    /// them all as ECMP nexthops both skewed load-balancing weights
    /// and installed peer addresses from subnets this link is not on.
    fn nhop_addrs(link: &IsisLink, nbr: &Neighbor) -> Vec<Self::Addr>;

    /// Look up the family's reach entries for `sys_id`.
    /// `mt2_mode` selects `mt2_reach_map_v6` vs `reach_map_v6` for V6;
    /// ignored by V4 which always reads `reach_map`.
    fn reach_entries<'a>(
        top: &'a IsisTop,
        level: &Level,
        sys_id: &IsisSysId,
        mt2_mode: bool,
    ) -> Option<&'a Vec<Self::Entry>>;

    /// Extract the network prefix from a reach entry.
    fn entry_prefix(e: &Self::Entry) -> Self::Prefix;

    /// Extract the metric from a reach entry.
    fn entry_metric(e: &Self::Entry) -> u32;

    /// Whether a reach entry's metric is of the external type, which
    /// only an old-style IPv4 entry can say.
    fn entry_external(_e: &Self::Entry) -> bool {
        false
    }

    /// Whether a reach entry read from an LSP of `level` says the prefix
    /// came down from level 2 into level 1 (the up/down bit). A route to
    /// such a prefix is no loop-free way back up, and it loses to every
    /// route that did not come down.
    fn entry_down(level: Level, e: &Self::Entry) -> bool;

    /// Whether the family's prefixes are old-style ones under
    /// `metric-style narrow`. Such a prefix's own metric counts toward
    /// MaxPathMetric as a link's does. IPv6 has no old-style TLV: its
    /// prefixes keep their 32-bit metric, and the limit is on the path
    /// to the router that advertises them.
    const NARROW_REACH: bool = false;

    /// Resolve the Prefix-SID (if present) for a reach entry.
    /// Returns `(sid_label, prefix_sid_tuple, no_php)`.
    /// V6 always returns `(None, None, false)` until SRv6 Prefix-SID lands.
    fn resolve_sid(
        top: &IsisTop,
        level: &Level,
        sys_id: &IsisSysId,
        e: &Self::Entry,
    ) -> (Option<u32>, Option<(SidLabelValue, LabelConfig)>, bool);

    /// Build the TI-LFA repair path for this family. `source` is the
    /// SPF root, this router's vertex. `mt2_mode` says the repair was
    /// computed on the MT 2 graph; ignored by V4.
    fn build_repair(
        top: &mut IsisTop,
        level: Level,
        source: usize,
        mt2_mode: bool,
        repair: &spf::RepairPath,
    ) -> Option<Self::Backup>;

    /// Append the destination's own prefix-SID label below the repair
    /// segments, for transports where that closes the repair into a
    /// full SR path to the destination node (SR-MPLS). Default no-op
    /// for families whose repair encapsulation already names its
    /// endpoint (SRv6). See the backup-stamping pass in
    /// `build_rib_from_spf`.
    fn backup_append_prefix_sid(_backup: &mut Self::Backup, _sid: u32) {}

    /// Return the canonical (host-bits-masked) form of `p`.
    fn trunc_prefix(p: Self::Prefix) -> Self::Prefix;
}

pub struct V4;
impl IsisRibFamily for V4 {
    type Addr = Ipv4Addr;
    type Prefix = Ipv4Net;
    type Backup = RepairPathMpls;
    type Entry = ReachV4;
    const NARROW_REACH: bool = true;

    fn addr_to_ip(addr: Ipv4Addr) -> IpAddr {
        IpAddr::V4(addr)
    }

    fn backup_to_nexthop_uni(backup: &RepairPathMpls, metric: u32) -> rib::NexthopUni {
        let mut nhop = rib::NexthopUni::new(IpAddr::V4(backup.addr), metric, backup.labels.clone());
        nhop.ifindex_origin = (backup.ifindex != 0).then_some(backup.ifindex);
        nhop
    }

    fn rib_add(prefix: Ipv4Net, entry: crate::rib::entry::RibEntry) -> crate::rib::Message {
        crate::rib::Message::Ipv4Add { prefix, rib: entry }
    }

    fn rib_del(prefix: Ipv4Net, entry: crate::rib::entry::RibEntry) -> crate::rib::Message {
        crate::rib::Message::Ipv4Del { prefix, rib: entry }
    }

    fn backup_sr_len(backup: &RepairPathMpls) -> usize {
        backup.labels.len()
    }

    fn backup_append_prefix_sid(backup: &mut RepairPathMpls, sid: u32) {
        backup.labels.push(rib::Label::Explicit(sid));
    }

    fn nhop_addrs(link: &IsisLink, nbr: &Neighbor) -> Vec<Ipv4Addr> {
        nbr_v4_pick(&link.state.v4addr, &nbr.addr4)
            .into_iter()
            .collect()
    }

    fn reach_entries<'a>(
        top: &'a IsisTop,
        level: &Level,
        sys_id: &IsisSysId,
        _mt2_mode: bool,
    ) -> Option<&'a Vec<ReachV4>> {
        top.reach_map.get(level).get(&Afi::Ip).get(sys_id)
    }

    fn entry_prefix(e: &ReachV4) -> Ipv4Net {
        e.prefix
    }

    fn entry_metric(e: &ReachV4) -> u32 {
        e.metric
    }

    fn entry_external(e: &ReachV4) -> bool {
        e.external
    }

    /// RFC 5302: the bit is set on a prefix a level-1-2 router took from
    /// level 2 into its level-1 LSP (section 2), is never set in a level-2
    /// LSP (section 3.1), and is ignored there on receipt (section 3.3).
    fn entry_down(level: Level, e: &ReachV4) -> bool {
        level == Level::L1 && e.flags.distribution()
    }

    fn resolve_sid(
        top: &IsisTop,
        level: &Level,
        sys_id: &IsisSysId,
        e: &ReachV4,
    ) -> (Option<u32>, Option<(SidLabelValue, LabelConfig)>, bool) {
        let sid = if let Some(prefix_sid) = e.prefix_sid() {
            match prefix_sid.sid {
                SidLabelValue::Index(index) => top
                    .label_map
                    .get(level)
                    .get(sys_id)
                    .map(|block| block.global.start + index),
                SidLabelValue::Label(label) => Some(label),
            }
        } else {
            None
        };
        let prefix_sid = if let Some(ps) = e.prefix_sid()
            && let Some(block) = top.label_map.get(level).get(sys_id)
        {
            Some((ps.sid.clone(), block.clone()))
        } else {
            None
        };
        let no_php = e.prefix_sid().map(|ps| ps.flags.p_flag()).unwrap_or(false);
        (sid, prefix_sid, no_php)
    }

    fn build_repair(
        top: &mut IsisTop,
        level: Level,
        source: usize,
        _mt2_mode: bool,
        repair: &spf::RepairPath,
    ) -> Option<RepairPathMpls> {
        // Algo-0 (legacy) repair: node segments resolve to base
        // Prefix-SIDs. Per-algo repairs go through
        // `build_rib_from_flex_algo`, which passes `Some(algo)`.
        build_repair_path_mpls(top, level, source, None, repair)
    }

    fn trunc_prefix(p: Ipv4Net) -> Ipv4Net {
        p.trunc()
    }
}

pub struct V6;
impl IsisRibFamily for V6 {
    type Addr = Ipv6Addr;
    type Prefix = Ipv6Net;
    type Backup = RepairPathSrv6;
    type Entry = IsisTlvIpv6ReachEntry;

    fn addr_to_ip(addr: Ipv6Addr) -> IpAddr {
        IpAddr::V6(addr)
    }

    fn backup_to_nexthop_uni(backup: &RepairPathSrv6, metric: u32) -> rib::NexthopUni {
        let mut nhop = rib::NexthopUni::new(IpAddr::V6(backup.addr), metric, vec![]);
        nhop.ifindex_origin = (backup.ifindex != 0).then_some(backup.ifindex);
        nhop.segs = backup.segs.clone();
        nhop.encap_type = Some(backup.encap);
        nhop
    }

    fn rib_add(prefix: Ipv6Net, entry: crate::rib::entry::RibEntry) -> crate::rib::Message {
        crate::rib::Message::Ipv6Add { prefix, rib: entry }
    }

    fn rib_del(prefix: Ipv6Net, entry: crate::rib::entry::RibEntry) -> crate::rib::Message {
        crate::rib::Message::Ipv6Del { prefix, rib: entry }
    }

    fn backup_sr_len(backup: &RepairPathSrv6) -> usize {
        backup.segs.len()
    }

    fn nhop_addrs(_link: &IsisLink, nbr: &Neighbor) -> Vec<Ipv6Addr> {
        // Link-locals are on-link by definition; the stable pick is
        // the same one the BFD/STAMP session keys use.
        super::link::nbr_v6ll_pick(&nbr.addr6l)
            .into_iter()
            .collect()
    }

    fn reach_entries<'a>(
        top: &'a IsisTop,
        level: &Level,
        sys_id: &IsisSysId,
        mt2_mode: bool,
    ) -> Option<&'a Vec<IsisTlvIpv6ReachEntry>> {
        if mt2_mode {
            top.mt2_reach_map_v6.get(level).get(sys_id)
        } else {
            top.reach_map_v6.get(level).get(sys_id)
        }
    }

    fn entry_prefix(e: &IsisTlvIpv6ReachEntry) -> Ipv6Net {
        e.prefix
    }

    fn entry_metric(e: &IsisTlvIpv6ReachEntry) -> u32 {
        e.metric
    }

    /// RFC 5308 section 5 has a place for a prefix that came down at
    /// either level, so the bit is read at both.
    fn entry_down(_level: Level, e: &IsisTlvIpv6ReachEntry) -> bool {
        e.flags.dist_up()
    }

    fn resolve_sid(
        _top: &IsisTop,
        _level: &Level,
        _sys_id: &IsisSysId,
        _e: &IsisTlvIpv6ReachEntry,
    ) -> (Option<u32>, Option<(SidLabelValue, LabelConfig)>, bool) {
        // Prefix-SID plumbing for IPv6 is deferred until SRv6 IS-IS lands.
        (None, None, false)
    }

    fn build_repair(
        top: &mut IsisTop,
        level: Level,
        source: usize,
        mt2_mode: bool,
        repair: &spf::RepairPath,
    ) -> Option<RepairPathSrv6> {
        let topology = if mt2_mode {
            ReachTopology::Mt2
        } else {
            ReachTopology::Base
        };
        // Algo-0 (legacy) repair: node segments resolve to base End SIDs.
        build_repair_path_srv6(top, level, source, topology, None, repair)
    }

    fn trunc_prefix(p: Ipv6Net) -> Ipv6Net {
        p.trunc()
    }
}

fn spf_timer_ms(tx: &UnboundedSender<Message>, level: Level, ms: u64) -> Timer {
    let tx = tx.clone();
    Timer::once_ms(ms, move || {
        let tx = tx.clone();
        async move {
            let msg = Message::SpfCalc(level);
            tx.send(msg).unwrap();
        }
    })
}

fn spf_schedule_inner(
    spf_timer: &mut Levels<Option<Timer>>,
    spf_throttle: &mut Levels<Throttle>,
    tx: &UnboundedSender<Message>,
    config: &IsisConfig,
    level: Level,
) {
    if spf_timer.get(&level).is_some() {
        return;
    }

    let wait_ms = spf_throttle.get_mut(&level).schedule(
        config.spf_initial_wait(),
        config.spf_secondary_wait(),
        config.spf_maximum_wait(),
    );
    *spf_timer.get_mut(&level) = Some(spf_timer_ms(tx, level, wait_ms as u64));
}

pub fn spf_schedule(top: &mut LinkTop, level: Level) {
    spf_schedule_inner(
        top.spf_timer,
        top.spf_throttle,
        top.tx,
        top.up_config,
        level,
    );
}

pub fn spf_schedule_top(top: &mut IsisTop, level: Level) {
    spf_schedule_inner(top.spf_timer, top.spf_throttle, top.tx, top.config, level);
}

/// Split the metric used by the RIB from its excess for path selection.
fn bounded_metric(cost: u64, advertised: u32, limit: u32) -> (u32, u64) {
    let total = cost.saturating_add(u64::from(advertised));
    let metric = total.min(u64::from(limit)) as u32;
    (metric, total - u64::from(metric))
}

/// RFC 5305 §4 and RFC 5308 §2 exclude an oversized advertisement,
/// but cap the sum of a valid prefix and the path to its originator.
pub(super) fn prefix_metric(cost: u64, advertised: u32) -> Option<(u32, u64)> {
    let limit = super::graph::MAX_PATH_METRIC;
    (advertised <= limit).then(|| bounded_metric(cost, advertised, limit))
}

/// Per-destination IS-IS route produced by SPF. Generic over the address
/// family via `F: IsisRibFamily`. `SpfRoute<V4>` uses `Ipv4Addr` nexthop
/// keys and MPLS TI-LFA backups; `SpfRoute<V6>` uses `Ipv6Addr` keys and
/// SRv6 TI-LFA backups. All other fields are address-family-independent.
pub struct SpfRoute<F: IsisRibFamily> {
    /// Cost above the installed metric ceiling, for breaking ties.
    pub metric_excess: u64,
    pub metric: u32,
    /// The metric is of the external type: the prefix was taken from an
    /// old-style TLV 130 entry with the I/E bit set. Such a route loses
    /// to one of the internal type whatever the two cost (RFC 5302
    /// section 3.2), so this is the first thing two routes to a prefix
    /// are compared on.
    pub external: bool,
    /// The prefix came down from level 2 into level 1: the up/down bit of
    /// the entry it was taken from, as [`IsisRibFamily::entry_down`] reads
    /// it. Such a route is the last one taken among routes of its metric
    /// type, see [`SpfRoute::preference`].
    pub down: bool,
    pub nhops: BTreeMap<F::Addr, SpfNexthop<F>>,
    pub sid: Option<u32>,
    pub prefix_sid: Option<(SidLabelValue, LabelConfig)>,
    /// RFC 8667 §2.1.1 P (no-PHP) flag copied from the destination's
    /// received Prefix-SID sub-TLV. When set, the penultimate hop (the
    /// nexthop whose `adjacency` is true) must keep the node-SID label
    /// instead of popping it, so `make_ilm_entry` installs a swap rather
    /// than a pop. Part of `PartialEq` so a P-flag flip re-installs the
    /// ILM through `table_diff`. Always `false` for IPv6 (SR-MPLS is
    /// IPv4-only today).
    pub no_php: bool,
    /// SPF vertex id this route was built from. Set by
    /// `build_rib_from_spf`; used by TI-LFA to join routes with
    /// per-destination repair candidates.
    pub dest_vertex: Option<usize>,
    /// Value of `fast-reroute backup-as-primary` at the time this
    /// route was built. Carried here — rather than read globally at
    /// install time — so it participates in the `PartialEq` that
    /// `spf::table_diff` uses to gate RIB updates. The flag flips the
    /// primary/backup metric in `make_rib_entry`, so two routes with
    /// identical SPF output but different flag values install
    /// *differently*; without this field a toggle-then-recompute
    /// would diff clean and never reach the RIB.
    pub backup_as_primary: bool,
}

impl<F: IsisRibFamily> Clone for SpfRoute<F> {
    fn clone(&self) -> Self {
        Self {
            metric: self.metric,
            metric_excess: self.metric_excess,
            external: self.external,
            down: self.down,
            nhops: self.nhops.clone(),
            sid: self.sid,
            prefix_sid: self.prefix_sid.clone(),
            no_php: self.no_php,
            dest_vertex: self.dest_vertex,
            backup_as_primary: self.backup_as_primary,
        }
    }
}

impl<F: IsisRibFamily> std::fmt::Debug for SpfRoute<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpfRoute")
            .field("metric", &self.metric)
            .field("metric_excess", &self.metric_excess)
            .field("external", &self.external)
            .field("down", &self.down)
            .field("nhops", &self.nhops)
            .field("sid", &self.sid)
            .field("prefix_sid", &self.prefix_sid)
            .field("no_php", &self.no_php)
            .field("dest_vertex", &self.dest_vertex)
            .field("backup_as_primary", &self.backup_as_primary)
            .finish()
    }
}

impl<F: IsisRibFamily> PartialEq for SpfRoute<F> {
    fn eq(&self, other: &Self) -> bool {
        self.metric == other.metric
            && self.metric_excess == other.metric_excess
            && self.external == other.external
            && self.down == other.down
            && self.nhops == other.nhops
            && self.sid == other.sid
            && self.prefix_sid == other.prefix_sid
            && self.no_php == other.no_php
            && self.dest_vertex == other.dest_vertex
            && self.backup_as_primary == other.backup_as_primary
    }
}

impl<F: IsisRibFamily> SpfRoute<F> {
    fn total_metric(&self) -> u64 {
        u64::from(self.metric) + self.metric_excess
    }

    /// Where this route of `level` stands among the routes to its prefix.
    /// The lower value is the route to use; two routes of one value are
    /// used together.
    ///
    /// Cost is compared last. A route of the internal metric type comes
    /// before one of the external type, and then it is where the prefix
    /// was learned that counts: at level 1, at level 2, at level 2 after
    /// it came down there, at level 1 after it came down from level 2.
    /// That is the list of RFC 5302 section 3.2 for IPv4, where a level-2
    /// route never counts as one that came down, and the list of RFC 5308
    /// section 5 for IPv6, where no route is of the external type.
    pub(super) fn preference(&self, level: Level) -> (bool, u8, u64) {
        (
            self.external,
            learned_class(level, self.down),
            self.total_metric(),
        )
    }
}

/// Where a prefix was learned, as [`SpfRoute::preference`] orders it:
/// at level 1, at level 2, at level 2 after it came down there, at
/// level 1 after it came down from level 2.
fn learned_class(level: Level, down: bool) -> u8 {
    match (level, down) {
        (Level::L1, false) => 0,
        (Level::L2, false) => 1,
        (Level::L2, true) => 2,
        (Level::L1, true) => 3,
    }
}

/// Per-nexthop IS-IS state produced by SPF. `F::Backup` is
/// `RepairPathMpls` for IPv4 and `RepairPathSrv6` for IPv6.
pub struct SpfNexthop<F: IsisRibFamily> {
    pub ifindex: u32,
    pub adjacency: bool,
    pub sys_id: Option<IsisSysId>,
    /// TI-LFA post-convergence repair for this primary nexthop. `None`
    /// until the TI-LFA post-loop pass fills it in for single-primary
    /// routes. Sorted-after-primary install is handled by
    /// `build_rib_nexthop` via the metric-offset convention.
    pub backup: Option<F::Backup>,
}

impl<F: IsisRibFamily> std::fmt::Debug for SpfNexthop<F> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SpfNexthop")
            .field("ifindex", &self.ifindex)
            .field("adjacency", &self.adjacency)
            .field("sys_id", &self.sys_id)
            .field("backup", &self.backup)
            .finish()
    }
}

impl<F: IsisRibFamily> Clone for SpfNexthop<F> {
    fn clone(&self) -> Self {
        Self {
            ifindex: self.ifindex,
            adjacency: self.adjacency,
            sys_id: self.sys_id,
            backup: self.backup.clone(),
        }
    }
}

impl<F: IsisRibFamily> PartialEq for SpfNexthop<F> {
    fn eq(&self, other: &Self) -> bool {
        self.ifindex == other.ifindex
            && self.adjacency == other.adjacency
            && self.sys_id == other.sys_id
            && self.backup == other.backup
    }
}

/// Sort offset between the primary nhop's metric and its TI-LFA
/// backup's metric inside a `NexthopProtect`. The value is RIB-internal
/// and never reaches the wire — it only governs the metric grouping
/// that makes the lower-metric group the `primary` member. See the
/// design rationale: blanket `+1` keeps show
/// output legible and avoids `u32::MAX` sentinels.
pub const BACKUP_METRIC_OFFSET: u32 = 1;

pub type DiffIlmResult<'a> = spf::TableDiffResult<'a, u32, SpfIlm>;

fn nhop_to_nexthop_uni<F: IsisRibFamily>(
    key: &F::Addr,
    route: &SpfRoute<F>,
    value: &SpfNexthop<F>,
    metric: u32,
) -> rib::NexthopUni {
    let mut mpls = vec![];
    if let Some(sid) = route.sid {
        mpls.push(if value.adjacency {
            rib::Label::Implicit(sid)
        } else {
            rib::Label::Explicit(sid)
        });
    }
    let mut nhop = rib::NexthopUni::new(F::addr_to_ip(*key), metric, mpls);
    // IS-IS knows the egress link from the adjacency state machine —
    // record it as the origin so the RIB resolver doesn't re-derive
    // (and potentially mis-derive) the link via a recursive table
    // walk. 0 means "no usable adjacency ifindex"; treat as None.
    nhop.ifindex_origin = (value.ifindex != 0).then_some(value.ifindex);
    nhop
}

/// Map the IS-IS level a route was computed at onto the RIB subtype the
/// `show ip route` / `show ipv6 route` renderers display as `L1` / `L2`.
fn level_subtype(level: Level) -> RibSubType {
    match level {
        Level::L1 => RibSubType::IsisLevel1,
        Level::L2 => RibSubType::IsisLevel2,
    }
}

pub(crate) fn make_rib_entry<F: IsisRibFamily>(
    route: &SpfRoute<F>,
    level: Level,
) -> rib::entry::RibEntry {
    let mut rib = rib::entry::RibEntry::new(RibType::Isis);
    rib.rsubtype = level_subtype(level);
    rib.distance = 115;
    rib.metric = route.metric;
    // Flatten primaries and (when present) their TI-LFA repair backups
    // into a single Vec at distinct metrics; build_rib_nexthop groups
    // them by metric and routes Multi-vs-Protect dispatch from there.
    //
    // `backup_as_primary` flips the metric-sort offset: when set, the
    // repair installs at route.metric (sorted first) and the SPF
    // primary installs at route.metric + BACKUP_METRIC_OFFSET. The
    // flag is read from the route (stamped at build time) so the
    // value used to render is the same one `table_diff` compared.
    let offset_metric = route.metric.saturating_add(BACKUP_METRIC_OFFSET);
    let (primary_metric, backup_metric) = if route.backup_as_primary {
        (offset_metric, route.metric)
    } else {
        (route.metric, offset_metric)
    };
    let nhops: Vec<rib::NexthopUni> = route
        .nhops
        .iter()
        .flat_map(|(key, value)| {
            let primary = nhop_to_nexthop_uni::<F>(key, route, value, primary_metric);
            let backup = value
                .backup
                .as_ref()
                .map(|b| F::backup_to_nexthop_uni(b, backup_metric));
            std::iter::once(primary).chain(backup)
        })
        .collect();
    rib.nexthop = build_rib_nexthop(nhops, route.backup_as_primary);
    rib
}

// Dispatch a flat list of NexthopUni into the right rib::Nexthop
// variant. Group nhops by metric (BTreeMap iter is ascending), then:
//
//   - 0 groups          -> Nexthop::default()
//   - 1 group, 1 nhop   -> Nexthop::Uni
//   - 1 group, N nhops  -> Nexthop::Multi (ECMP)
//   - 2 groups          -> Nexthop::Protect, the lower-metric group as
//                          the primary and the offset group as the
//                          TI-LFA backup:
//                            * single-nhop group -> NexthopMember::Uni
//                            * multi-nhop group  -> NexthopMember::Multi
//
// Without TI-LFA every nhop sits at route.metric, so only the first
// three arms fire. A stamped backup adds the second metric group
// (primary.metric + BACKUP_METRIC_OFFSET, or swapped under
// backup-as-primary); ECMP-primary + ECMP-backup naturally collapses
// to a Protect of two Multi members. The caller only ever feeds two
// distinct metrics, so >2 groups can't happen — the List fallback is
// defensive.
//
// `promoted` is the route's `backup_as_primary`: the metrics alone do not
// say which of the two groups is the repair.
fn build_rib_nexthop(nhops: Vec<rib::NexthopUni>, promoted: bool) -> rib::Nexthop {
    if nhops.is_empty() {
        return rib::Nexthop::default();
    }
    let mut groups: BTreeMap<u32, Vec<rib::NexthopUni>> = BTreeMap::new();
    for n in nhops {
        groups.entry(n.metric).or_default().push(n);
    }
    if groups.len() == 1 {
        let (metric, mut grp) = groups.into_iter().next().unwrap();
        if grp.len() == 1 {
            rib::Nexthop::Uni(grp.pop().unwrap())
        } else {
            rib::Nexthop::Multi(rib::NexthopMulti {
                metric,
                nexthops: grp,
                ..Default::default()
            })
        }
    } else {
        let mut members: Vec<_> = groups
            .into_iter()
            .map(|(metric, mut grp)| {
                if grp.len() == 1 {
                    rib::NexthopMember::Uni(grp.pop().unwrap())
                } else {
                    rib::NexthopMember::Multi(rib::NexthopMulti {
                        metric,
                        nexthops: grp,
                        ..Default::default()
                    })
                }
            })
            .collect();
        if members.len() == 2 {
            let backup = members.pop().unwrap();
            let primary = members.pop().unwrap();
            rib::Nexthop::Protect(rib::NexthopProtect {
                primary,
                backup,
                gid: 0,
                promoted,
            })
        } else {
            rib::Nexthop::List(rib::NexthopList { nexthops: members })
        }
    }
}

/// Convert one entry of IS-IS's internal `SpfRoute` shape into the
/// public `rib::api::FlexAlgoRoute` snapshot. Returns `None` when
/// the route lacks a resolved per-algo SID or has no usable
/// nexthops — both signal "no forwarding plane for this prefix in
/// algo-N" and downstream callers should treat it as a delete.
fn make_flex_algo_route(
    algo: u8,
    prefix: Ipv4Net,
    route: &SpfRoute<V4>,
) -> Option<crate::rib::api::FlexAlgoRoute> {
    let outer_label = route.sid?;
    let nexthops: Vec<crate::rib::api::FlexAlgoNexthop> = route
        .nhops
        .iter()
        .map(|(addr, nhop)| crate::rib::api::FlexAlgoNexthop {
            addr: *addr,
            ifindex: nhop.ifindex,
            label: outer_label,
        })
        .collect();
    if nexthops.is_empty() {
        return None;
    }
    Some(crate::rib::api::FlexAlgoRoute {
        algo,
        prefix,
        metric: route.metric,
        nexthops,
    })
}

/// The Flex-Algo SR-MPLS route in use for a prefix of `algo`, of the
/// routes the two levels have to it, as the RIB is given it. A route with
/// no Prefix-SID of the algorithm, or with no nexthop, is no route: it has
/// no forwarding plane in the algorithm. Between two that have one the
/// order is [`route_in_use`]'s.
fn flex_algo_route_in_use(
    algo: u8,
    prefix: Ipv4Net,
    l1: Option<&SpfRoute<V4>>,
    l2: Option<&SpfRoute<V4>>,
) -> Option<crate::rib::api::FlexAlgoRoute> {
    let l1 = l1.filter(|route| route.sid.is_some());
    let l2 = l2.filter(|route| route.sid.is_some());
    let (_, route) = route_in_use(l1, l2)?;
    make_flex_algo_route(algo, prefix, route)
}

/// Tell the RIB what the new Flex-Algo SR-MPLS tables of `level` change
/// in the routes in use, with `Message::FlexAlgoRouteAdd` / `Del`.
///
/// The RIB's shadow, which the colour-aware nexthop resolver reads, holds
/// one route for a prefix of an algorithm, and both levels can have one.
/// Each level sent its own changes before: the route was the one of the
/// level that had changed last, and a level that lost the prefix took the
/// route away although the other level still had one. The one sent is
/// the one [`flex_algo_route_in_use`] names.
///
/// `tables` is what the two levels had before and `next` what `level`
/// has now. An algorithm that left the configuration is absent from
/// `next`, and its routes of `level` are given up.
fn publish_flex_algo(
    rib_client: &crate::rib::client::RibClient,
    tables: &Levels<BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>>>,
    level: Level,
    next: &BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>>,
) {
    let none = PrefixMap::<Ipv4Net, SpfRoute<V4>>::new();
    let algos: BTreeSet<u8> = (tables.get(&level).keys())
        .chain(next.keys())
        .copied()
        .collect();
    for algo in algos {
        let l1 = tables.l1.get(&algo).unwrap_or(&none);
        let l2 = tables.l2.get(&algo).unwrap_or(&none);
        let next = next.get(&algo).unwrap_or(&none);
        let curr = match level {
            Level::L1 => l1,
            Level::L2 => l2,
        };
        let diff = spf::table_diff(curr.iter(), next.iter());
        let changed = (diff.only_curr.iter().map(|(prefix, _)| *prefix))
            .chain(diff.different.iter().map(|(prefix, _, _)| *prefix))
            .chain(diff.only_next.iter().map(|(prefix, _)| *prefix));
        for prefix in changed {
            let (l1, l2) = (l1.get(&prefix), l2.get(&prefix));
            let was = flex_algo_route_in_use(algo, prefix, l1, l2);
            let now = match level {
                Level::L1 => flex_algo_route_in_use(algo, prefix, next.get(&prefix), l2),
                Level::L2 => flex_algo_route_in_use(algo, prefix, l1, next.get(&prefix)),
            };
            if was == now {
                continue;
            }
            let msg = match now {
                Some(route) => rib::Message::FlexAlgoRouteAdd { route },
                None => rib::Message::FlexAlgoRouteDel { algo, prefix },
            };
            rib_client.send(msg).unwrap();
        }
    }
}

/// Tell the RIB what the new Flex-Algo SRv6 tables of `level` change in
/// the routes in use: the routes to the other routers' locators of each
/// algorithm, installed as plain IPv6 routes.
///
/// A locator of an algorithm is a prefix as any other to the RIB, which
/// holds one IS-IS route for it, and both levels can reach it. The route
/// is the one [`route_in_use`] names, sent as [`publish_routes`] sends
/// the routes of the base topology. The locators of an algorithm are its
/// own, so the tables of two algorithms have no prefix in common.
fn publish_flex_algo6(
    rib_client: &crate::rib::client::RibClient,
    tables: &Levels<BTreeMap<u8, PrefixMap<Ipv6Net, SpfRoute<V6>>>>,
    level: Level,
    next: &BTreeMap<u8, PrefixMap<Ipv6Net, SpfRoute<V6>>>,
) {
    let none = PrefixMap::<Ipv6Net, SpfRoute<V6>>::new();
    let algos: BTreeSet<u8> = (tables.get(&level).keys())
        .chain(next.keys())
        .copied()
        .collect();
    for algo in algos {
        publish_routes_between::<V6>(
            rib_client,
            tables.l1.get(&algo).unwrap_or(&none),
            tables.l2.get(&algo).unwrap_or(&none),
            level,
            next.get(&algo).unwrap_or(&none),
        );
    }
}

/// The route in use for a prefix, of the routes the two levels have to
/// it: the one [`SpfRoute::preference`] puts first. A route with no
/// nexthop is no route. The two levels never tie, since the class of a
/// route names its level, so the route in use is one level's route as it
/// is and never one made of both.
fn route_in_use<'a, F: IsisRibFamily>(
    l1: Option<&'a SpfRoute<F>>,
    l2: Option<&'a SpfRoute<F>>,
) -> Option<(Level, &'a SpfRoute<F>)> {
    let l1 = l1.filter(|route| !route.nhops.is_empty());
    let l2 = l2.filter(|route| !route.nhops.is_empty());
    match (l1, l2) {
        (Some(l1), Some(l2)) if l2.preference(Level::L2) < l1.preference(Level::L1) => {
            Some((Level::L2, l2))
        }
        (Some(l1), _) => Some((Level::L1, l1)),
        (None, l2) => l2.map(|l2| (Level::L2, l2)),
    }
}

/// Tell the RIB what a new table of `level` changes in the routes in use.
///
/// The RIB holds one IS-IS route for a prefix, and both levels can have a
/// route to it. The one the RIB is given is the one [`route_in_use`]
/// names, so a change in a level's table is sent only where it changes
/// that route. A level-2 route that changes under a level-1 route sends
/// nothing. A level that loses a prefix the other level still reaches
/// sends the other level's route, where it used to send a withdrawal
/// that took the only route away.
///
/// `tables` is what the two levels had before and `next` what `level`
/// has now: the other level's table is the same before and after.
fn publish_routes<F: IsisRibFamily>(
    rib_client: &crate::rib::client::RibClient,
    tables: &Levels<PrefixMap<F::Prefix, SpfRoute<F>>>,
    level: Level,
    next: &PrefixMap<F::Prefix, SpfRoute<F>>,
) {
    publish_routes_between::<F>(rib_client, &tables.l1, &tables.l2, level, next);
}

/// [`publish_routes`] for the two levels' tables given one by one: `l1`
/// and `l2` are what the levels had before, `next` what `level` has now.
fn publish_routes_between<F: IsisRibFamily>(
    rib_client: &crate::rib::client::RibClient,
    l1: &PrefixMap<F::Prefix, SpfRoute<F>>,
    l2: &PrefixMap<F::Prefix, SpfRoute<F>>,
    level: Level,
    next: &PrefixMap<F::Prefix, SpfRoute<F>>,
) {
    let curr = match level {
        Level::L1 => l1,
        Level::L2 => l2,
    };
    let diff = spf::table_diff(curr.iter(), next.iter());
    let changed = (diff.only_curr.iter().map(|(prefix, _)| *prefix))
        .chain(diff.different.iter().map(|(prefix, _, _)| *prefix))
        .chain(diff.only_next.iter().map(|(prefix, _)| *prefix));
    for prefix in changed {
        let (l1, l2) = (l1.get(&prefix), l2.get(&prefix));
        let was = route_in_use(l1, l2);
        let now = match level {
            Level::L1 => route_in_use(next.get(&prefix), l2),
            Level::L2 => route_in_use(l1, next.get(&prefix)),
        };
        if was == now {
            continue;
        }
        let msg = match (was, now) {
            (_, Some((of, route))) => F::rib_add(prefix, make_rib_entry::<F>(route, of)),
            (Some((of, route)), None) => F::rib_del(prefix, make_rib_entry::<F>(route, of)),
            (None, None) => continue,
        };
        rib_client.send(msg).unwrap();
    }
}

fn make_ilm_entry(label: u32, ilm: &SpfIlm) -> IlmEntry {
    if ilm.nhops.len() == 1
        && let Some((&addr, nhop)) = ilm.nhops.iter().next()
    {
        let mut uni = NexthopUni {
            addr: IpAddr::V4(addr),
            ifindex_origin: (nhop.ifindex != 0).then_some(nhop.ifindex),
            ..Default::default()
        };
        // Penultimate hop (`adjacency`) pops by default (PHP); a no-PHP
        // Prefix-SID keeps the label (swap label->label) so the SID owner
        // receives it intact.
        if !nhop.adjacency || ilm.no_php {
            uni.mpls_label.push(label);
        }
        return IlmEntry {
            ilm_type: ilm.ilm_type.clone(),
            nexthop: Nexthop::Uni(uni),
            ..IlmEntry::new(RibType::Isis)
        };
    }
    let mut multi = NexthopMulti::default();
    for (&addr, nhop) in ilm.nhops.iter() {
        let mut uni = NexthopUni {
            addr: IpAddr::V4(addr),
            ifindex_origin: (nhop.ifindex != 0).then_some(nhop.ifindex),
            ..Default::default()
        };
        // See the single-nexthop arm: no-PHP keeps the label even on a
        // penultimate-hop adjacency.
        if !nhop.adjacency || ilm.no_php {
            uni.mpls_label.push(label);
        }
        multi.nexthops.push(uni);
    }
    IlmEntry {
        ilm_type: ilm.ilm_type.clone(),
        nexthop: Nexthop::Multi(multi),
        ..IlmEntry::new(RibType::Isis)
    }
}

/// The entry in use for a label, of the entries the two levels have for
/// it. A Prefix-SID's label is the same at both levels, and each level
/// forwards it along its own route to the prefix: the entry in use is the
/// one of the level whose route is in use ([`route_in_use`]), so that a
/// labelled packet and a plain one to the prefix leave the same way. An
/// entry with no nexthop is no entry.
fn ilm_in_use<'a>(l1: Option<&'a SpfIlm>, l2: Option<&'a SpfIlm>) -> Option<&'a SpfIlm> {
    let l1 = l1.filter(|ilm| !ilm.nhops.is_empty());
    let l2 = l2.filter(|ilm| !ilm.nhops.is_empty());
    match (l1, l2) {
        (Some(l1), Some(l2)) if l2.preference(Level::L2) < l1.preference(Level::L1) => Some(l2),
        (Some(l1), _) => Some(l1),
        (None, l2) => l2,
    }
}

/// Send the RIB what `next`, the label table `level` has computed, changes
/// in the entries in use. `tables` are the two levels' tables as they
/// stand, the one of `level` not yet replaced.
///
/// The RIB keeps one IS-IS entry for a label and does not know of levels.
/// Each level sent its own changes before: the entry was the one of the
/// level that had changed last, and a level that lost the label withdrew
/// the entry although the other level still had one.
fn publish_ilm(
    rib_client: &crate::rib::client::RibClient,
    tables: &Levels<BTreeMap<u32, SpfIlm>>,
    level: Level,
    next: &BTreeMap<u32, SpfIlm>,
) {
    // What the RIB is sent of an entry: a change in anything else changes
    // nothing there.
    fn sent(ilm: &SpfIlm) -> (&BTreeMap<Ipv4Addr, SpfNexthop<V4>>, &IlmType, bool) {
        (&ilm.nhops, &ilm.ilm_type, ilm.no_php)
    }
    let diff = spf::table_diff(
        tables.get(&level).iter().map(|(&k, v)| (k, v)),
        next.iter().map(|(&k, v)| (k, v)),
    );
    let changed = (diff.only_curr.iter().map(|(label, _)| *label))
        .chain(diff.different.iter().map(|(label, _, _)| *label))
        .chain(diff.only_next.iter().map(|(label, _)| *label));
    for label in changed {
        let (l1, l2) = (tables.l1.get(&label), tables.l2.get(&label));
        let was = ilm_in_use(l1, l2);
        let now = match level {
            Level::L1 => ilm_in_use(next.get(&label), l2),
            Level::L2 => ilm_in_use(l1, next.get(&label)),
        };
        if was.map(sent) == now.map(sent) {
            continue;
        }
        let msg = match (was, now) {
            (_, Some(ilm)) => rib::Message::IlmAdd {
                label,
                ilm: make_ilm_entry(label, ilm),
            },
            (Some(ilm), None) => rib::Message::IlmDel {
                label,
                ilm: make_ilm_entry(label, ilm),
            },
            (None, None) => continue,
        };
        rib_client.send(msg).unwrap();
    }
}

pub fn diff_ilm_apply(rib_client: &crate::rib::client::RibClient, diff: &DiffIlmResult) {
    // Always withdraw a label that left the table: the RIB removes this
    // instance's entry by label, rtype and owner, so the IlmDel is a no-op
    // when nothing is installed. Guarding it on `!nhops.is_empty()` leaked
    // the entry whenever the label's last nexthop had gone first (a link
    // failure leaves the Adjacency-SID in our LSP with no neighbour for a
    // while): the change to empty nexthops sent nothing, and the removal
    // of the empty entry sent nothing either. OSPF's `diff_ilm_apply` and
    // the route `diff_apply` above withdraw the same way.
    for (label, ilm) in diff.only_curr.iter() {
        let msg = rib::Message::IlmDel {
            label: *label,
            ilm: make_ilm_entry(*label, ilm),
        };
        rib_client.send(msg).unwrap();
    }
    // Changed: replace, or withdraw once no nexthop is left.
    for (label, _, ilm) in diff.different.iter() {
        let ilm_entry = make_ilm_entry(*label, ilm);
        let msg = if ilm.nhops.is_empty() {
            rib::Message::IlmDel {
                label: *label,
                ilm: ilm_entry,
            }
        } else {
            rib::Message::IlmAdd {
                label: *label,
                ilm: ilm_entry,
            }
        };
        rib_client.send(msg).unwrap();
    }
    // Add (new).
    for (label, ilm) in diff.only_next.iter() {
        if !ilm.nhops.is_empty() {
            let ilm_entry = make_ilm_entry(*label, ilm);
            let msg = rib::Message::IlmAdd {
                label: *label,
                ilm: ilm_entry,
            };
            rib_client.send(msg).unwrap();
        }
    }
}
#[derive(Debug, Clone, PartialEq)]
pub struct SpfIlm {
    pub nhops: BTreeMap<Ipv4Addr, SpfNexthop<V4>>,
    pub ilm_type: IlmType,
    /// RFC 8667 §2.1.1 P (no-PHP) flag. When true, `make_ilm_entry`
    /// keeps the label (swap) even for a penultimate-hop (`adjacency`)
    /// nexthop instead of installing a pop, so the SID owner receives
    /// the label intact. Only set for remote Prefix-SID ILMs whose
    /// origin advertised P; adjacency-SID and self-SID ILMs leave it
    /// false (PHP / local-pop semantics are unchanged).
    pub no_php: bool,
    /// The Prefix-SID this entry forwards for, so a move to another
    /// label is recognised and the old one held (`spf::ilm_hold`).
    /// `None` for an Adjacency-SID.
    pub fec: Option<SidFec>,
    /// The metric type of the route this entry follows, and whether the
    /// route's prefix came down: what decides between the entries the
    /// two levels have for one label ([`ilm_in_use`]), as it decides
    /// between their routes. Both false for an Adjacency-SID, whose label
    /// one level allocates.
    pub external: bool,
    pub down: bool,
}

impl SpfIlm {
    /// The order between the two levels' entries for a label: that of
    /// [`SpfRoute::preference`] without the cost, which the two levels'
    /// routes never come to (the class of a route names its level).
    fn preference(&self, level: Level) -> (bool, u8) {
        (self.external, learned_class(level, self.down))
    }
}

impl SidIlm for SpfIlm {
    fn fec(&self) -> Option<SidFec> {
        self.fec
    }
}

/// Build ILM table with adjacency labels from SIDs
fn build_adjacency_ilm(
    top: &mut IsisTop,
    level: Level,
    sids: &BTreeMap<u32, IsisSysId>,
) -> BTreeMap<u32, SpfIlm> {
    let mut ilm = BTreeMap::new();

    // Adjacency-SID labels are carved from the SRLB of the watched
    // SR-MPLS block (the same pool `local_pool` allocates from in
    // `nbr_hello_interpret`). The index used as `IlmType::Adjacency`
    // is the label's offset within that SRLB. Without a snapshot the
    // pool can't have handed out labels in the first place, so any
    // labels here are stale — fall back to 0 instead of subtracting a
    // bogus base.
    let local_base = top
        .sr_block
        .as_ref()
        .and_then(|b| b.local.as_ref())
        .map(|lb| lb.start)
        .unwrap_or(0);

    for (&label, nhop_id) in sids.iter() {
        let mut nhops = BTreeMap::new();

        // An Adjacency-SID is one adjacency's: its label was drawn for a
        // neighbour address heard on one link, and it is advertised under
        // that link's IS reachability entry. With parallel links to one
        // router the system ID names each of them, so the label goes only
        // to the link whose neighbour holds it. Resolved by system ID
        // alone, it was installed on every parallel link, and traffic
        // steered onto one was shared across them all.
        for (ifindex, link) in top.links.iter() {
            if let Some(nbr) = link.state.nbrs.get(&level).get(nhop_id)
                && nbr.addr4.values().any(|a| a.label == Some(label))
                && let Some(addr) = nbr_v4_pick(&link.state.v4addr, &nbr.addr4)
            {
                let nhop = SpfNexthop::<V4> {
                    ifindex: *ifindex,
                    adjacency: true,
                    sys_id: Some(*nhop_id),
                    backup: None,
                };
                nhops.insert(addr, nhop);
            }
        }

        let adj_index = label.saturating_sub(local_base);
        let spf_ilm = SpfIlm {
            nhops,
            ilm_type: IlmType::Adjacency(adj_index),
            // Adjacency-SID semantics are unaffected by the prefix no-PHP flag.
            no_php: false,
            fec: None,
            external: false,
            down: false,
        };
        ilm.insert(label, spf_ilm);
    }

    ilm
}

/// Build RIB from SPF calculation results
/// Generic SPF → RIB builder.  Handles both address families through the
/// `IsisRibFamily` trait.
///
/// `capability_set` gates path/node eligibility in the V6 legacy mode
/// (RFC 1195 §5 strict NLPID check).  Pass an empty set for V4 and for
/// V6 in MT 2 mode — an empty set disables all gating.
///
/// `mt2_mode` selects which reach map V6 reads (`mt2_reach_map_v6` vs
/// `reach_map_v6`).  Ignored by V4.
fn build_rib_from_spf<F: IsisRibFamily>(
    top: &mut IsisTop,
    level: Level,
    source: usize,
    spf_result: &BTreeMap<usize, spf::Path>,
    tilfa_result: &BTreeMap<usize, Vec<spf::RepairPath>>,
    capability_set: &BTreeSet<IsisSysId>,
    mt2_mode: bool,
) -> PrefixMap<F::Prefix, SpfRoute<F>> {
    let mut rib: PrefixMap<F::Prefix, SpfRoute<F>> = PrefixMap::new();

    // MaxPathMetric of ISO 10589, for a router that computes from narrow
    // metrics alone: a router further than it is unreachable, and so is
    // a prefix whose own old-style metric takes the path past it. MT 2
    // is a topology of wide metrics under every style.
    let max_path_metric = top
        .config
        .metric_style()
        .max_path_metric()
        .filter(|_| !mt2_mode);
    // RFC 9666 §3.2: the L2 graph packs (inter-area, intra-area)
    // metric fields into the SPF cost while Area Proxy is in force
    // (see `area_proxy::encode_inter_metric`); collapse installed
    // route metrics back to the traditional total. MT 2 graphs are
    // not packed.
    let packed_cost = !mt2_mode
        && level == Level::L2
        && top.config.area_proxy
        && top.area_proxy.proxy_sys_id.is_some();

    for (node, nhops) in spf_result {
        if *node == source {
            continue;
        }

        // Skip pseudonode entries — they are transit-only and do not
        // own a destination prefix to install.
        if top.lsp_map.get(&level).is_pseudo(*node) {
            continue;
        }

        let Some(sys_id) = top.lsp_map.get(&level).resolve(*node) else {
            continue;
        };

        // NLPID gating (V6 legacy mode only; set is empty for V4 and V6 MT2).
        if !capability_set.is_empty() && !capability_set.contains(sys_id) {
            continue;
        }

        // Capture SysId so later borrows of top.lsp_map don't conflict.
        let dest_sys_id = *sys_id;

        // Build nexthop map keyed by the family's first-hop address type.
        //
        // SPF runs in full-path mode, so each `p` is the full path
        // [first_hop, ..., destination].  With pseudonodes in the graph,
        // p[0] may be a PN — skip leading PN hops to land on the actual
        // nexthop router.  SPF stamps the chosen first-hop link's ifindex
        // into `Path::first_hop_links` during relaxation; we look up all
        // (first_hop_vertex, link_id) entries matching p[0].
        //
        // In V6 legacy mode every transit node must advertise the IPv6
        // NLPID (RFC 1195 §5).  An empty `capability_set` disables the
        // check (V4 and V6 MT2 always pass an empty set).
        let mut spf_nhops = BTreeMap::new();
        'next_path: for p in &nhops.paths {
            // Per-path NLPID gating (V6 legacy mode only).
            if !capability_set.is_empty() {
                for &hop in p {
                    if top.lsp_map.get(&level).is_pseudo(hop) {
                        continue;
                    }
                    let Some(hop_sys_id) = top.lsp_map.get(&level).resolve(hop) else {
                        continue 'next_path;
                    };
                    if !capability_set.contains(hop_sys_id) {
                        continue 'next_path;
                    }
                }
            }

            let Some(nhop_id) = first_router_hop_id(top.lsp_map.get(&level), p) else {
                continue;
            };
            let Some(nhop_sys_id) = top.lsp_map.get(&level).resolve(nhop_id) else {
                continue;
            };
            let nhop_sys_id = *nhop_sys_id;
            let is_adjacency = nhop_id == *node;

            for (_, link_id) in nhops.first_hop_links.iter().filter(|(v, _)| *v == p[0]) {
                if *link_id == 0 {
                    continue;
                }
                let Some(link) = top.links.get(link_id) else {
                    continue;
                };
                let Some(nbr) = link.state.nbrs.get(&level).get(&nhop_sys_id) else {
                    continue;
                };
                for addr in F::nhop_addrs(link, nbr) {
                    spf_nhops.insert(
                        addr,
                        SpfNexthop::<F> {
                            ifindex: *link_id,
                            adjacency: is_adjacency,
                            sys_id: Some(nhop_sys_id),
                            backup: None,
                        },
                    );
                }
            }
        }

        // No surviving paths after gating — skip this destination.
        if spf_nhops.is_empty() {
            continue;
        }

        let vertex_metric = if packed_cost {
            super::area_proxy::decode_metric(nhops.cost)
        } else {
            nhops.cost
        };
        if max_path_metric.is_some_and(|max| vertex_metric > max) {
            continue;
        }

        // TI-LFA backup stamping is deferred to the second pass below
        // so it sees the stabilised equal-metric merge.
        if let Some(entries) = F::reach_entries(top, &level, &dest_sys_id, mt2_mode) {
            for entry in entries.iter() {
                let cost = if packed_cost {
                    u64::from(vertex_metric)
                } else {
                    nhops.total_cost()
                };
                let Some((metric, metric_excess)) = prefix_metric(cost, F::entry_metric(entry))
                else {
                    continue;
                };
                let prefix = F::entry_prefix(entry);
                let (sid, prefix_sid, no_php) = F::resolve_sid(top, &level, &dest_sys_id, entry);
                let route = SpfRoute::<F> {
                    metric,
                    metric_excess,
                    external: F::entry_external(entry),
                    down: F::entry_down(level, entry),
                    nhops: spf_nhops.clone(),
                    sid,
                    prefix_sid,
                    no_php,
                    dest_vertex: Some(*node),
                    backup_as_primary: top.config.fast_reroute_backup_as_primary,
                };
                if F::NARROW_REACH && max_path_metric.is_some_and(|max| route.metric > max) {
                    continue;
                }

                let tprefix = F::trunc_prefix(prefix);
                if let Some(curr) = rib.get_mut(&tprefix) {
                    // Two routers of this level advertise the prefix: the
                    // route to use is the one `preference` puts first,
                    // and cost decides only between two of a kind.
                    let (curr_rank, rank) = (curr.preference(level), route.preference(level));
                    if curr_rank > rank {
                        *curr = route;
                    } else if curr_rank == rank {
                        // Equal metric: anycast / shared loopback / sibling
                        // routes.  Merge primaries for ECMP at the RIB level.
                        // The post-loop backup pass skips multi-primary routes
                        // so a stamped backup can't leak across the merge.
                        //
                        // sid / prefix_sid: first-wins (see original V4
                        // comment for the anycast SR caveats).
                        for (addr, nhop) in route.nhops {
                            curr.nhops.insert(addr, nhop);
                        }
                        if curr.sid.is_none() && route.sid.is_some() {
                            curr.sid = route.sid;
                        }
                        if curr.prefix_sid.is_none() && route.prefix_sid.is_some() {
                            curr.prefix_sid = route.prefix_sid;
                            curr.no_php = route.no_php;
                        }
                    }
                } else {
                    rib.insert(tprefix, route);
                }
            }
        }
    }

    // Second pass: TI-LFA backup stamping.
    //
    // Deferred until the equal-metric merge has stabilised.  Skip ECMP
    // routes (the surviving legs already provide protection).
    for (_, route) in rib.iter_mut() {
        if route.nhops.len() != 1 {
            continue;
        }
        let Some(dest) = route.dest_vertex else {
            continue;
        };
        let Some(repair_paths) = tilfa_result.get(&dest) else {
            continue;
        };
        let Some(repair) = repair_paths.first() else {
            continue;
        };
        let Some(mut backup) = F::build_repair(top, level, source, mt2_mode, repair) else {
            continue;
        };
        // A repair list only steers the packet to its release point
        // (the last segment's target); from there the inner packet is
        // IP-routed. That suffices for traffic addressed inside the
        // protected prefix itself, but not for traffic tunneled
        // through this route — a recursive static/BGP nexthop that
        // resolved onto it carries an inner destination the release
        // point may not know. When the destination advertises a
        // prefix SID, append its node-SID label below the repair
        // segments so the repair label-switches all the way to the
        // destination node.
        if let Some(sid) = route.sid {
            F::backup_append_prefix_sid(&mut backup, sid);
        }
        if let Some(nhop) = route.nhops.values_mut().next() {
            nhop.backup = Some(backup);
        }
    }

    rib
}

// Walk the LSDB and collect SysIds whose Protocols-Supported TLV (TLV 129)
// includes the IPv6 NLPID (0x8E). Used by strict NLPID gating in
// build_rib_from_spf_v6 and by show.rs to mirror that gate in the
// SPF-tree renderers.
pub(super) fn ipv6_capable_set(lsdb: &Lsdb) -> BTreeSet<IsisSysId> {
    let ipv6_proto: u8 = IsisProto::Ipv6.into();
    let mut set = BTreeSet::new();
    for (lsp_id, lsa) in lsdb.live() {
        for tlv in &lsa.lsp.tlvs {
            if let IsisTlv::ProtoSupported(ps) = tlv
                && ps.nlpids.contains(&ipv6_proto)
            {
                set.insert(lsp_id.sys_id());
            }
        }
    }
    set
}

/// Apply routing updates to RIB subsystem
fn apply_routing_updates(
    top: &mut IsisTop,
    level: Level,
    spf_self_lsp_generation: u64,
    rib: PrefixMap<Ipv4Net, SpfRoute<V4>>,
    rib_v6: PrefixMap<Ipv6Net, SpfRoute<V6>>,
    mut ilm: BTreeMap<u32, SpfIlm>,
) {
    // A Prefix-SID that moved keeps its old label for a while.
    top.ilm_hold
        .get_mut(&level)
        .apply(top.ilm.get(&level), &mut ilm, tokio::time::Instant::now());
    // Update MPLS ILM. `top.ilm` stays each level's own table, and the
    // RIB is given the one entry the two tables come to for a label.
    if top.config.distribute.rib {
        publish_ilm(top.rib_client, top.ilm, level, &ilm);
    }
    *top.ilm.get_mut(&level) = ilm;

    let (rib, rib_v6) =
        super::microloop::select_published_routes(top, level, spf_self_lsp_generation, rib, rib_v6);

    publish_native_routes(top, level, rib, rib_v6);
}

/// Publish a complete native route snapshot. Kept separate from the SPF
/// builder so the micro-loop hold timer can release its pending desired
/// maps through exactly the same diff/cache/retention path.
fn publish_native_routes(
    top: &mut IsisTop,
    level: Level,
    rib: PrefixMap<Ipv4Net, SpfRoute<V4>>,
    rib_v6: PrefixMap<Ipv6Net, SpfRoute<V6>>,
) {
    // The `fast-reroute backup-as-primary` flag is stamped onto each
    // `SpfRoute` at build time and read back in `make_rib_entry`, so
    // the metric ordering is decided by the route, not a separate
    // arg here. A toggle changes every route's stamped flag, which
    // `table_diff` sees as a value change → re-render; the cache
    // stays the delete baseline so withdrawn prefixes still get
    // `only_curr` deletes.

    // Update IPv4 RIB. `top.rib` stays each level's own table, and the
    // RIB is given the one route the two tables come to for a prefix.
    if top.config.distribute.rib {
        publish_routes::<V4>(top.rib_client, top.rib, level, &rib);
    }
    *top.rib.get_mut(&level) = rib;

    // Update IPv6 RIB
    if top.config.distribute.rib {
        publish_routes::<V6>(top.rib_client, top.rib_v6, level, &rib_v6);
        // Mirror SID node protection: pre-install a high-distance seg6
        // H.Encaps floating backup to the Mirror SID for each protected
        // locator, so best-path promotes it when the failed egress's
        // native route is withdrawn — surviving SPF reconvergence.
        reconcile_retained_locators(top, level, &rib_v6);
    }
    *top.rib_v6.get_mut(&level) = rib_v6;
}

/// Send the RIB all of what the two levels' tables of one kind come to
/// (`on`), or take all of it away, through `publish`, the sender of that
/// kind. The tables are left as they are: they are what IS-IS computed.
///
/// `publish` is given what the two levels had before and what one of
/// them has now, as an SPF run gives it. Turned on, the RIB has nothing:
/// level 1's tables are sent against none, then level 2's against level
/// 1's. Turned off, level 2 gives up its own first, then level 1: a
/// route of level 2 is rarely the one in use where level 1 has one, so
/// little is sent that the next step takes away again.
fn publish_all<T: Default>(
    tables: &mut Levels<T>,
    on: bool,
    mut publish: impl FnMut(&Levels<T>, Level, &T),
) {
    if on {
        let l1 = std::mem::take(&mut tables.l1);
        let l2 = std::mem::take(&mut tables.l2);
        publish(tables, Level::L1, &l1);
        tables.l1 = l1;
        publish(tables, Level::L2, &l2);
        tables.l2 = l2;
    } else {
        let none = T::default();
        publish(tables, Level::L2, &none);
        let l2 = std::mem::take(&mut tables.l2);
        publish(tables, Level::L1, &none);
        tables.l2 = l2;
    }
}

/// Take every retained Mirror SID backup out of the RIB and forget the
/// two levels' retention state, hold-downs included: the next reconcile
/// starts from none.
fn withdraw_retained(
    rib_client: &crate::rib::client::RibClient,
    retained: &mut Levels<BTreeMap<Ipv6Net, RetainEntry>>,
) {
    let locators: BTreeSet<Ipv6Net> = (retained.l1.keys())
        .chain(retained.l2.keys())
        .copied()
        .collect();
    for loc in locators {
        let was = retain_backup_in_use(retained, &loc);
        retained.l1.remove(&loc);
        retained.l2.remove(&loc);
        publish_retain_backup(rib_client, loc, was, None);
    }
}

/// `distribute rib` changed: the RIB is brought to what the setting says
/// now. Turned off, everything IS-IS computed is taken out of the RIB;
/// turned on, everything it has computed is sent.
///
/// The setting was read only where an SPF run sent its changes. Turned
/// off, what the RIB had stayed, at the value it had when the setting
/// changed; turned on, a route computed in the meantime was not sent
/// until it changed again, as the tables it is compared against already
/// had it.
///
/// A node's own Prefix-SID labels (`update_self_sid_ilm`) are not part
/// of this: they do not come from a computation and are not gated by the
/// setting.
pub(super) fn distribute_rib_changed(top: &mut IsisTop, on: bool) {
    let rib_client = top.rib_client;
    publish_all(top.rib, on, |tables, level, next| {
        publish_routes::<V4>(rib_client, tables, level, next)
    });
    publish_all(top.rib_v6, on, |tables, level, next| {
        publish_routes::<V6>(rib_client, tables, level, next)
    });
    publish_all(top.ilm, on, |tables, level, next| {
        publish_ilm(rib_client, tables, level, next)
    });
    publish_all(top.rib_flex_algo, on, |tables, level, next| {
        publish_flex_algo(rib_client, tables, level, next)
    });
    publish_all(top.rib6_flex_algo, on, |tables, level, next| {
        publish_flex_algo6(rib_client, tables, level, next)
    });
    publish_all(top.flex_algo_srv6_export, on, |tables, level, next| {
        publish_flex_algo_srv6(rib_client, tables, level, next)
    });
    if on {
        for level in [Level::L1, Level::L2] {
            // The reconcile reads the level's table beside `top`.
            let rib_v6 = std::mem::take(top.rib_v6.get_mut(&level));
            reconcile_retained_locators(top, level, &rib_v6);
            *top.rib_v6.get_mut(&level) = rib_v6;
        }
    } else {
        withdraw_retained(rib_client, top.retained_locators);
    }
}

pub(super) fn publish_microloop_routes(
    isis: &mut Isis,
    level: Level,
    rib: PrefixMap<Ipv4Net, SpfRoute<V4>>,
    rib_v6: PrefixMap<Ipv6Net, SpfRoute<V6>>,
) {
    let mut top = isis.top();
    publish_native_routes(&mut top, level, rib, rib_v6);
}

/// Owned, `Send`-able inputs to a single IS-IS SPF run for one level.
///
/// Built on the main task by [`build_spf_input`], which reads
/// `IsisTop` to construct the legacy + optional MT 2 + per-algo SPF
/// graphs. The resulting value carries no borrow on `IsisTop`, so
/// [`compute_spf`] can later be dispatched onto
/// `tokio::task::spawn_blocking` without touching shared state.
pub(super) struct SpfInput {
    level: Level,
    microloop_revision: u64,
    self_lsp_generation: u64,
    graph: spf::Graph,
    source: usize,
    adjacency_sids: BTreeMap<u32, IsisSysId>,
    /// Snapshot of `top.lsp_map[level]` taken after every graph build
    /// has completed for this cycle. TI-LFA looks up pseudonode-ness
    /// and sys-id resolution against this; cloning it lets the worker
    /// run without borrowing `IsisTop`.
    lsp_map: LspMap,
    ti_lfa_enabled: bool,
    /// How the TI-LFA computation is scheduled
    /// (`fast-reroute ti-lfa compute-mode [sharding shards <N>]`),
    /// snapshotted from config at build time so a mid-run change
    /// cleanly applies to the next run.
    tilfa_mode: spf::TilfaComputeMode,
    mt2: Option<Mt2Input>,
    flex_algos: Vec<FlexAlgoInput>,
}

struct Mt2Input {
    graph: spf::Graph,
    source: Option<usize>,
}

struct FlexAlgoInput {
    algo: u8,
    graph: spf::Graph,
    source: Option<usize>,
    /// Run per-algo TI-LFA in this algo's constrained graph. Set for
    /// any algo that inherits the instance-level TI-LFA toggle and has
    /// not opted out with `fast-reroute disable`. Both dataplanes are
    /// algorithm-aware: node segments resolve to this algorithm's
    /// Prefix-SID (SR-MPLS) or End SID (SRv6).
    ti_lfa: bool,
    /// The algorithm in MT 2, when that is enabled and the algorithm has
    /// the SRv6 dataplane: locators are IPv6 prefixes, and nothing else
    /// of an algorithm is.
    mt2: Option<Mt2Input>,
}

/// Result of a single IS-IS SPF run, ready to be applied back to
/// `IsisTop` by [`apply_spf_result`] on the main task. Public so it
/// can ride on `Message::SpfDone` through the channel.
pub struct SpfOutput {
    pub(super) level: Level,
    pub(super) microloop_revision: u64,
    pub(super) self_lsp_generation: u64,
    source: usize,
    adjacency_sids: BTreeMap<u32, IsisSysId>,
    spf_result: BTreeMap<usize, spf::Path>,
    tilfa_result: BTreeMap<usize, Vec<spf::RepairPath>>,
    /// TI-LFA compute telemetry (legacy + MT2 merged), None when
    /// TI-LFA is disabled. Stashed on `IsisTop::tilfa_stats[level]`
    /// for `show isis spf`.
    tilfa_stats: Option<spf::TilfaStats>,
    mt2: Option<Mt2Output>,
    flex_algos: Vec<FlexAlgoOutput>,
    /// Wall-clock time `compute_spf` spent running Dijkstra + TI-LFA.
    /// Sampled with `Instant::now()` before / after the work; carries
    /// across the channel to `apply_spf_result`, which stashes it on
    /// `IsisTop::spf_duration[level]` for `show isis spf`.
    duration: Duration,
    /// `Instant` at which the SPF run finished (end of `compute_spf`).
    /// Used by `show isis spf` to render "Last SPF: N s ago".
    last: Instant,
}

struct Mt2Output {
    source: Option<usize>,
    spf: Option<BTreeMap<usize, spf::Path>>,
    tilfa: BTreeMap<usize, Vec<spf::RepairPath>>,
}

struct FlexAlgoOutput {
    algo: u8,
    graph: spf::Graph,
    source: Option<usize>,
    spf: Option<BTreeMap<usize, spf::Path>>,
    /// Per-algo TI-LFA repair paths keyed by destination vertex (empty
    /// when this algo's `ti_lfa` was false). Consumed by the per-algo
    /// IPv6 (SRv6) RIB build to stamp backups; resolved to algo-N End
    /// SIDs so the repair stays in the algo-N topology.
    tilfa: BTreeMap<usize, Vec<spf::RepairPath>>,
    mt2: Option<FlexAlgoMt2Output>,
}

struct FlexAlgoMt2Output {
    graph: spf::Graph,
    source: Option<usize>,
    spf: Option<BTreeMap<usize, spf::Path>>,
    tilfa: BTreeMap<usize, Vec<spf::RepairPath>>,
}

/// Build the SPF graphs for `level` and snapshot the data the worker
/// needs to run Dijkstra + TI-LFA off the main task.
///
/// Always builds the legacy single-topology graph (drives IPv4 RIB
/// and IPv6 RIB in non-MT mode). When MT 2 (IPv6 unicast) is locally
/// enabled, additionally builds an MT 2 graph from TLV 222 entries
/// (filtered to MT-2-capable peers via `mt_membership`) per RFC 5120
/// §3.4 strict-MT semantics. Also builds one graph per configured
/// Flex-Algo (RFC 9350).
///
/// Returns `None` if the legacy graph has no source node — the
/// `Message::SpfCalc` handler treats this as a no-op cycle (no
/// worker is dispatched and `spf_inflight` is not set).
///
/// Side effects on `top` (preserved verbatim from the pre-refactor
/// code so behavior is unchanged):
///   - `top.graph[level]` is replaced with the new legacy graph.
///   - `top.mt2_graph[level]` is replaced with the new MT 2 graph if
///     MT 2 is enabled, otherwise cleared (and `top.mt2_spf_result`
///     also cleared).
pub(super) fn build_spf_input(top: &mut IsisTop, level: Level) -> Option<SpfInput> {
    // Legacy graph + SPF — drives IPv4 RIB and IPv6 in non-MT mode.
    let (legacy_graph, source_node, adjacency_sids) = graph(top, level);
    *top.graph.get_mut(&level) = Some(legacy_graph.clone());

    // Source node check and early return.
    let source = source_node?;

    let mt2_enabled = top.config.mt2_enabled();
    let mt2 = if mt2_enabled {
        // Separate MT 2 graph, fed into the v6 RIB build via
        // mt2_reach_map_v6 (TLV 237 entries) once SPF returns.
        let (mt2_graph, mt2_source, _) = graph_mt2(top, level);
        *top.mt2_graph.get_mut(&level) = Some(mt2_graph.clone());
        Some(Mt2Input {
            graph: mt2_graph,
            source: mt2_source,
        })
    } else {
        // No MT 2: clear any stale MT 2 caches so the v6 RIB build
        // falls back to the legacy graph + reach_map_v6.
        *top.mt2_graph.get_mut(&level) = None;
        *top.mt2_spf_result.get_mut(&level) = None;
        None
    };

    // Per-algorithm graphs (RFC 9350), one for each configured algorithm
    // this router participates in at this level — computed with the
    // winning definition's constraints (§5.3). An algorithm it does not
    // participate in gets no graph, so the RIB diff withdraws its routes:
    // "it MUST remove any forwarding state associated with it". Entries
    // are cloned out of `top.flex_algo.config` because `graph_flex_algo`
    // takes `&mut top`.
    let selection = super::flex_algo::fad_selection(
        top.flex_algo,
        top.affinity_map,
        top.srlg_groups,
        top.peer_fad.get(&level),
        &top.config.net.sys_id(),
    );
    let configured_algos: Vec<(u8, FlexAlgoEntry, FadConstraints)> = top
        .flex_algo
        .config
        .iter()
        .filter_map(|(algo, entry)| {
            let constraints = selection.get(algo)?.participation.constraints()?;
            Some((*algo, entry.clone(), constraints.clone()))
        })
        .collect();
    let mut flex_algos = Vec::with_capacity(configured_algos.len());
    for (algo, entry, constraints) in &configured_algos {
        let (algo_graph, algo_source, _) =
            graph_flex_algo(top, level, ReachTopology::Base, *algo, constraints);
        let algo_mt2 = (mt2_enabled && entry.dataplane_srv6 == Some(true)).then(|| {
            let (graph, source, _) =
                graph_flex_algo(top, level, ReachTopology::Mt2, *algo, constraints);
            Mt2Input { graph, source }
        });
        flex_algos.push(FlexAlgoInput {
            algo: *algo,
            graph: algo_graph,
            source: algo_source,
            // Per-algorithm TI-LFA inherits the instance-level toggle
            // (IOS-XR / Juniper / FRR all protect every algorithm once
            // TI-LFA is on); `fast-reroute disable` opts one algorithm
            // out. Both dataplanes are algorithm-aware now: node
            // segments resolve to this algorithm's Prefix-SID (SR-MPLS)
            // or End SID (SRv6), so a repair cannot silently fall back
            // to algorithm-0 segments and cross a link the FAD excluded.
            //
            // An algorithm with no dataplane flag at all keeps the
            // historical SR-MPLS default, matching the RIB build below.
            ti_lfa: top.config.ti_lfa_enabled && !entry.fast_reroute_disable,
            mt2: algo_mt2,
        });
    }

    // Snapshot lsp_map after every graph build so the worker can run
    // TI-LFA without borrowing `top`. LspMap is monotonically growing
    // and the legacy `graph()` already iterates every LSDB entry, so
    // this snapshot matches what TI-LFA reads in the pre-refactor code.
    let lsp_map = top.lsp_map.get(&level).clone();

    Some(SpfInput {
        level,
        microloop_revision: top.microloop.revision(level),
        self_lsp_generation: top.microloop.self_lsp_generation(level),
        graph: legacy_graph,
        source,
        adjacency_sids,
        lsp_map,
        ti_lfa_enabled: top.config.ti_lfa_enabled,
        tilfa_mode: top.config.tilfa_compute_mode(),
        mt2,
        flex_algos,
    })
}

/// Pure compute: runs Dijkstra (legacy + optional MT 2 + per
/// Flex-Algo) and TI-LFA. Holds no reference to `IsisTop` so it can
/// move to a blocking worker without touching shared state.
pub(super) fn compute_spf(input: SpfInput) -> SpfOutput {
    let SpfInput {
        level,
        microloop_revision,
        self_lsp_generation,
        graph: legacy_graph,
        source,
        adjacency_sids,
        lsp_map,
        ti_lfa_enabled,
        tilfa_mode,
        mt2,
        flex_algos,
    } = input;
    // Wall-clock window spans every Dijkstra + every TI-LFA call, so
    // the figure reflects the cost the offload worker actually paid —
    // not just the legacy SPF. `apply_spf_result` runs on the main
    // task and is *not* counted; that's RIB-publish work, not compute.
    let start = Instant::now();

    // Legacy SPF. Full-path mode so the legacy v6 builder can apply
    // RFC 1195 §5 strict NLPID gating across every transit node.
    let spf_result = spf::spf(&legacy_graph, source, &spf::SpfOpt::full_path());

    // TI-LFA repair path. Gated on `fast-reroute ti-lfa` — when the
    // knob is off we still install the primary RIB built from
    // `spf_result`, just without the per-destination repair list.
    let mut tilfa_stats: Option<spf::TilfaStats> = None;
    let tilfa_result = if ti_lfa_enabled {
        let (result, stats) =
            tilfa_repair_path(&legacy_graph, &lsp_map, source, &spf_result, tilfa_mode);
        tilfa_stats = Some(stats);
        result
    } else {
        BTreeMap::new()
    };

    // MT 2 SPF + TI-LFA.
    let mt2 = mt2.map(|Mt2Input { graph, source }| {
        let (spf, tilfa) = match source {
            Some(src) => {
                let mt2_spf = spf::spf(&graph, src, &spf::SpfOpt::full_path());
                let mt2_tilfa = if ti_lfa_enabled {
                    let (result, stats) =
                        tilfa_repair_path(&graph, &lsp_map, src, &mt2_spf, tilfa_mode);
                    tilfa_stats = Some(tilfa_stats.map_or(stats, |prev| prev.merge(stats)));
                    result
                } else {
                    BTreeMap::new()
                };
                (Some(mt2_spf), mt2_tilfa)
            }
            None => (None, BTreeMap::new()),
        };
        Mt2Output { source, spf, tilfa }
    });

    // Per-algo SPF + (SRv6) TI-LFA. The repair is computed in this
    // algo's *constrained* graph so it never leaves the algo-N
    // topology. Per-algo TI-LFA stats are intentionally not merged into
    // `tilfa_stats` (which `show isis spf` reports) so the legacy + MT2
    // figures stay comparable across releases.
    let flex_algos = flex_algos
        .into_iter()
        .map(
            |FlexAlgoInput {
                 algo,
                 graph,
                 source,
                 ti_lfa,
                 mt2,
             }| {
                let run = |graph: &spf::Graph, source: Option<usize>| {
                    let spf = source.map(|src| spf::spf(graph, src, &spf::SpfOpt::full_path()));
                    let tilfa = match (ti_lfa, source, spf.as_ref()) {
                        (true, Some(src), Some(spf_res)) => {
                            tilfa_repair_path(graph, &lsp_map, src, spf_res, tilfa_mode).0
                        }
                        _ => BTreeMap::new(),
                    };
                    (spf, tilfa)
                };
                let (spf, tilfa) = run(&graph, source);
                let mt2 = mt2.map(|Mt2Input { graph, source }| {
                    let (spf, tilfa) = run(&graph, source);
                    FlexAlgoMt2Output {
                        graph,
                        source,
                        spf,
                        tilfa,
                    }
                });
                FlexAlgoOutput {
                    algo,
                    graph,
                    source,
                    spf,
                    tilfa,
                    mt2,
                }
            },
        )
        .collect();

    let last = Instant::now();
    let duration = last.duration_since(start);

    SpfOutput {
        level,
        microloop_revision,
        self_lsp_generation,
        source,
        adjacency_sids,
        spf_result,
        tilfa_result,
        tilfa_stats,
        mt2,
        flex_algos,
        duration,
        last,
    }
}

/// Apply a completed SPF run: build the IPv4/IPv6/per-algo RIBs and
/// the ILM table, diff against the previous cycle, and publish to
/// the RIB subsystem. Must run on the main task — every helper
/// called from here borrows `IsisTop` and emits on `top.rib_client`.
/// Longest-prefix-match `mirror_sid` in the v6 RIB to find the route to
/// the *protector's* locator, returning its first primary nexthop
/// (address + egress ifindex) — the H.Encaps next-hop the PLR uses to
/// reach the protector. `None` when the protector isn't reachable (no
/// covering route) or that route has no nexthop.
fn nexthop_toward_protector(
    rib_v6: &PrefixMap<Ipv6Net, SpfRoute<V6>>,
    mirror_sid: Ipv6Addr,
) -> Option<(Ipv6Addr, u32)> {
    let host = Ipv6Net::new(mirror_sid, 128).ok()?;
    let (_, route) = rib_v6.get_lpm(&host)?;
    let (addr, nhop) = route.nhops.iter().next()?;
    Some((*addr, nhop.ifindex))
}

/// Attach a Mirror SID egress-protection backup to every route whose
/// destination is a protected egress locator that a peer advertised a
/// Mirror SID for. The backup H.Encaps the packet to the protector's
/// Mirror SID (End.M), so a BFD-driven `protect_switch` on the failed
/// egress adjacency reroutes the traffic to the protector. Skips a route
/// nexthop that already carries a TI-LFA backup (transit protection wins)
/// and a protector that isn't reachable from here.
fn inject_mirror_sid_backups(
    top: &IsisTop,
    level: Level,
    rib_v6: &mut PrefixMap<Ipv6Net, SpfRoute<V6>>,
) {
    let received = super::egress_protection::collect_received_mirror_sids(top.lsdb.get(&level));
    apply_mirror_sid_backups(rib_v6, &received);
}

/// Pure core of [`inject_mirror_sid_backups`] (the LSDB scan factored
/// out so this is testable without an `IsisTop`).
fn apply_mirror_sid_backups(
    rib_v6: &mut PrefixMap<Ipv6Net, SpfRoute<V6>>,
    received: &[super::egress_protection::ReceivedMirrorSid],
) {
    for entry in received {
        let Some((addr, ifindex)) = nexthop_toward_protector(rib_v6, entry.mirror_sid) else {
            continue;
        };
        let Some(route) = rib_v6.get_mut(&entry.protected_locator) else {
            continue;
        };
        let backup = RepairPathSrv6 {
            ifindex,
            addr,
            segs: vec![entry.mirror_sid],
            encap: EncapType::HEncap,
        };
        for nhop in route.nhops.values_mut() {
            if nhop.backup.is_none() {
                nhop.backup = Some(backup.clone());
            }
        }
    }
}

/// Above IS-IS (115) so the native locator route wins while the egress is
/// up; the retained backup is promoted by best-path only once it is gone.
const RETAIN_DISTANCE: u8 = 250;

/// A level's backup for a protected locator: an H.Encaps to the Mirror
/// SID, by the nexthop the level has toward the protector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetainBackup {
    pub mirror_sid: Ipv6Addr,
    pub addr: Ipv6Addr,
    pub ifindex: u32,
}

/// Per-locator node-protection retention state of one level (see
/// [`reconcile_retained_locators`]).
pub struct RetainEntry {
    /// The backup this level has for the locator.
    pub backup: RetainBackup,
    /// Whether this level wants its backup in the RIB. Cleared once the
    /// hold-down gives it up; re-set when the egress returns. The RIB
    /// has one backup for a locator, the one [`retain_backup_in_use`]
    /// names of the two levels'.
    pub installed: bool,
    /// Armed hold-down timer — `Some` while the egress is down and the
    /// hold-down is counting; dropped (cancelled) on recovery. `None` when
    /// the egress is up, the hold-down is disabled, or it already expired.
    pub holddown: Option<crate::context::Timer>,
}

/// Install the seg6 H.Encaps retained backup for `loc` toward the Mirror
/// SID. A distinct `RibType` (Static, not Isis) is required so it coexists
/// with the native locator route under the RIB's per-rtype replacement
/// (same-rtype would orphan one in the kernel); the high distance keeps it
/// unselected until the native route is withdrawn.
fn install_retain_backup(
    rib_client: &crate::rib::client::RibClient,
    loc: Ipv6Net,
    backup: RetainBackup,
) {
    let mut nhop = rib::NexthopUni::new(IpAddr::V6(backup.addr), 0, vec![]);
    nhop.ifindex_origin = (backup.ifindex != 0).then_some(backup.ifindex);
    nhop.segs = vec![backup.mirror_sid];
    nhop.encap_type = Some(EncapType::HEncap);
    nhop.valid = true;
    let mut entry = rib::entry::RibEntry::new(RibType::Static);
    entry.distance = RETAIN_DISTANCE;
    entry.nexthop = rib::Nexthop::Uni(nhop);
    let _ = rib_client.send(crate::rib::Message::Ipv6Add {
        prefix: loc,
        rib: entry,
    });
}

fn withdraw_retain_backup(rib_client: &crate::rib::client::RibClient, loc: Ipv6Net) {
    let entry = rib::entry::RibEntry::new(RibType::Static);
    let _ = rib_client.send(crate::rib::Message::Ipv6Del {
        prefix: loc,
        rib: entry,
    });
}

/// The backup in use for `loc`, of those the two levels want in the RIB.
/// Both levels can have one: a protector at both levels advertises its
/// Mirror SID in both. Level 1's first, as a level-1 route is used before
/// a level-2 route.
fn retain_backup_in_use(
    retained: &Levels<BTreeMap<Ipv6Net, RetainEntry>>,
    loc: &Ipv6Net,
) -> Option<RetainBackup> {
    [&retained.l1, &retained.l2].into_iter().find_map(|level| {
        level
            .get(loc)
            .filter(|entry| entry.installed)
            .map(|entry| entry.backup)
    })
}

/// Send the RIB what a change in one level's state changes in the backup
/// in use for `loc`: `was` before the change, `now` after it.
///
/// The RIB has one backup for a locator. Each level installed and
/// withdrew its own before: a level that no longer wanted a backup took
/// away the one the other level still counted as installed.
fn publish_retain_backup(
    rib_client: &crate::rib::client::RibClient,
    loc: Ipv6Net,
    was: Option<RetainBackup>,
    now: Option<RetainBackup>,
) {
    if was == now {
        return;
    }
    match now {
        Some(backup) => install_retain_backup(rib_client, loc, backup),
        None => withdraw_retain_backup(rib_client, loc),
    }
}

/// Arm a one-shot hold-down timer that fires `EgressRetentionExpire` for
/// `loc` after `secs`. Held in `RetainEntry::holddown`; dropping it cancels.
fn arm_holddown_timer(
    tx: &super::inst::MsgSender,
    level: Level,
    loc: Ipv6Net,
    secs: u64,
) -> crate::context::Timer {
    let tx = tx.clone();
    crate::context::Timer::once(secs, move || {
        let tx = tx.clone();
        async move {
            let _ = tx.send(super::Message::EgressRetentionExpire {
                level,
                locator: loc,
            });
        }
    })
}

/// Mirror SID node-protection stale-route retention. The `inject_mirror_
/// sid_backups` repair above protects a route to a protected egress
/// locator *while that route still exists* — but once the protected
/// egress's node fails and its LSP ages out, the locator drops out of the
/// SPF result and the diff withdraws it, taking the repair with it.
///
/// This pre-installs a **floating backup**: for every protected locator
/// whose protector is reachable, a seg6 H.Encaps route to the Mirror SID
/// at a high administrative distance (250). The native locator route
/// (distance 115) wins while the egress is up, so the backup sits in the
/// RIB unselected; when the egress's node fails and the native route is
/// withdrawn, best-path promotes the backup — carrying locator-bound
/// traffic to the protector (PEB's End.M) and surviving SPF
/// reconvergence — and demotes it when the egress returns.
///
/// **Hold-down** (`egress-protection hold-down`): when configured non-zero,
/// the backup forwards only for that many seconds after the egress fails,
/// then `EgressRetentionExpire` withdraws it so a genuinely-decommissioned
/// egress is not masked toward the protector forever. The backup is
/// re-installed if the egress later returns. Hold-down `0`/unset keeps the
/// historical float-forever behavior.
///
/// Reconciled every SPF against `top.retained_locators`.
fn reconcile_retained_locators(
    top: &mut IsisTop,
    level: Level,
    rib_v6: &PrefixMap<Ipv6Net, SpfRoute<V6>>,
) {
    // Our own SRv6 locator — never back ourselves up (we *are* the egress
    // for it; a remote protector's offer for our own locator is not ours
    // to retain). `Ipv6Net` is `Copy`, so this releases the `top` borrow.
    let my_locator: Option<Ipv6Net> = top.sr_locator.as_ref().and_then(|l| l.prefix);
    let hold_secs = top.config.egress_protection_holddown.unwrap_or(0) as u64;

    // Desired backups: protected locators whose protector is reachable.
    let mut desired: BTreeMap<Ipv6Net, RetainBackup> = BTreeMap::new();
    for entry in super::egress_protection::collect_received_mirror_sids(top.lsdb.get(&level)) {
        if my_locator.is_some_and(|my| my.contains(&entry.protected_locator)) {
            continue; // our own locator.
        }
        let Some((addr, ifindex)) = nexthop_toward_protector(rib_v6, entry.mirror_sid) else {
            continue; // protector unreachable — can't back it up.
        };
        desired.insert(
            entry.protected_locator,
            RetainBackup {
                mirror_sid: entry.mirror_sid,
                addr,
                ifindex,
            },
        );
    }

    reconcile_retained(
        top.rib_client,
        top.tx,
        top.retained_locators,
        level,
        &desired,
        hold_secs,
        |loc| rib_v6.get(loc).is_some(),
    );
}

/// Bring `level`'s retention state to `desired`, the backups the level
/// wants now, and send the RIB what that changes in the backup in use for
/// each locator. `egress_up` says whether the level's SPF result has the
/// locator.
fn reconcile_retained(
    rib_client: &crate::rib::client::RibClient,
    tx: &super::inst::MsgSender,
    retained: &mut Levels<BTreeMap<Ipv6Net, RetainEntry>>,
    level: Level,
    desired: &BTreeMap<Ipv6Net, RetainBackup>,
    hold_secs: u64,
    egress_up: impl Fn(&Ipv6Net) -> bool,
) {
    let locators: BTreeSet<Ipv6Net> = (retained.get(&level).keys())
        .chain(desired.keys())
        .copied()
        .collect();
    for loc in locators {
        let was = retain_backup_in_use(retained, &loc);
        let of_level = retained.get_mut(&level);
        match desired.get(&loc) {
            // No longer desired at this level: the protector is gone
            // from it, or the locator is unprotected.
            None => {
                of_level.remove(&loc);
            }
            // Drive the backup's state machine off the egress's presence
            // in the SPF result and the hold-down.
            Some(&backup) => {
                let up = egress_up(&loc);
                if let Some(e) = of_level.get_mut(&loc) {
                    // The nexthop toward the protector can have changed.
                    e.backup = backup;
                    if up {
                        // Up (or recovered): cancel any hold-down; wanted
                        // again if a prior hold-down had given it up.
                        e.holddown = None;
                        e.installed = true;
                    } else if e.installed && e.holddown.is_none() && hold_secs > 0 {
                        // Egress just went down and the backup is live:
                        // start the hold-down. (Already-armed / expired /
                        // hold-down-disabled entries are left as-is.)
                        e.holddown = Some(arm_holddown_timer(tx, level, loc, hold_secs));
                    }
                } else {
                    // First-seen while already down arms the hold-down at
                    // once.
                    let holddown = (!up && hold_secs > 0)
                        .then(|| arm_holddown_timer(tx, level, loc, hold_secs));
                    of_level.insert(
                        loc,
                        RetainEntry {
                            backup,
                            installed: true,
                            holddown,
                        },
                    );
                }
            }
        }
        publish_retain_backup(rib_client, loc, was, retain_backup_in_use(retained, &loc));
    }
}

/// Handle a fired node-protection hold-down (`EgressRetentionExpire`): if
/// the egress is still down and the backup is still armed, withdraw it so
/// the failed egress is no longer masked toward the protector. A recovered
/// egress (the reconcile already cancelled the timer) is a no-op.
pub(super) fn egress_retention_expire(top: &mut IsisTop, level: Level, locator: Ipv6Net) {
    let egress_up = top.rib_v6.get(&level).get(&locator).is_some();
    let was = retain_backup_in_use(top.retained_locators, &locator);
    if let Some(e) = top.retained_locators.get_mut(&level).get_mut(&locator) {
        if e.installed && e.holddown.is_some() && !egress_up {
            e.installed = false;
            tracing::info!(
                "[egress-protect] hold-down expired for {} ({}) — withdrew retained Mirror SID backup",
                locator,
                level
            );
        }
        e.holddown = None;
    }
    // The other level's backup stays, or takes over, while that level
    // still wants one.
    let now = retain_backup_in_use(top.retained_locators, &locator);
    publish_retain_backup(top.rib_client, locator, was, now);
}

/// Recompute and push the node's Mirror SID egress-protection
/// registrations to the RIB: every received `(protected_locator,
/// mirror_sid)` from both levels. The RIB filters to the locators that
/// cover one of *its own* End.DT46 service SIDs, so sending the full set
/// untouched is correct — a transit node that holds no service SID inside
/// any advertised locator redirects nothing. Idempotent reset.
fn register_egress_protections(top: &mut IsisTop) {
    use std::collections::{BTreeMap, BTreeSet};
    // Current LSDB scan: every advertised `(protected_locator ->
    // (mirror_sid, protector))`, plus the set of nodes whose LSPs are
    // present (so we can tell a withdrawn protector apart from an absent
    // one).
    let mut current: BTreeMap<Ipv6Net, (std::net::Ipv6Addr, IsisSysId)> = BTreeMap::new();
    let mut live_nodes: BTreeSet<IsisSysId> = BTreeSet::new();
    for level in [Level::L1, Level::L2] {
        let lsdb = top.lsdb.get(&level);
        for (id, _) in lsdb.iter() {
            if !id.is_pseudo() {
                live_nodes.insert(id.sys_id());
            }
        }
        for e in super::egress_protection::collect_received_mirror_sids(lsdb) {
            current.insert(e.protected_locator, (e.mirror_sid, e.protector));
        }
    }

    // Degenerate-LSDB guard: a link event can momentarily collapse the
    // SPF's LSDB view to just the local node. With no neighbors there are
    // no Mirror SID advertisements to read, so the scan reads empty — but
    // that is a convergence transient, not a withdrawal. Skip the update
    // so the last-known registration survives (the genuine-withdrawal
    // logic below only ever runs against a healthy multi-node LSDB, which
    // is the only state in which a protector can be "present but silent").
    if live_nodes.len() <= 1 {
        return;
    }
    let authoritative =
        authoritative_protections(current, top.egress_protect_registered, &live_nodes);
    *top.egress_protect_registered = authoritative.clone();

    let protections: Vec<(Ipv6Net, std::net::Ipv6Addr)> = authoritative
        .into_iter()
        .map(|(l, (s, _))| (l, s))
        .collect();
    let _ = top
        .rib_client
        .send(crate::rib::Message::EgressProtectSet { protections });
}

/// Proper withdrawal vs. PIC-sticky, factored out for testing. Start from
/// what is advertised now (`current`), then carry forward a
/// previously-registered protection (`prior`) ONLY when its protector's
/// LSP is *absent* from `live_nodes` (a convergence transient — the SPF
/// can momentarily read a partial LSDB, and disarming protection right as
/// a link fails is exactly wrong). A protector whose LSP is present but no
/// longer carries the Mirror SID has genuinely withdrawn it, so it is
/// dropped.
fn authoritative_protections(
    current: std::collections::BTreeMap<Ipv6Net, (Ipv6Addr, IsisSysId)>,
    prior: &std::collections::BTreeMap<Ipv6Net, (Ipv6Addr, IsisSysId)>,
    live_nodes: &std::collections::BTreeSet<IsisSysId>,
) -> std::collections::BTreeMap<Ipv6Net, (Ipv6Addr, IsisSysId)> {
    let mut authoritative = current;
    for (loc, (sid, protector)) in prior.iter() {
        if !authoritative.contains_key(loc) && !live_nodes.contains(protector) {
            authoritative.insert(*loc, (*sid, *protector));
        }
    }
    authoritative
}

/// SR-MPLS counterpart of [`register_egress_protections`]: tell the RIB
/// which context label to redirect *this* node's VPN traffic to if its
/// PE-CE link fails. We are protected when a received Mirror Context
/// binding's FEC covers our own loopback (`te-router-id`); the protector
/// (carried only as a sys-id) is resolved to its loopback via its
/// TE Router-ID so the RIB can build the transport LSP. The RIB does the
/// VPN-label-ILM override on link state. Idempotent reset.
fn register_mpls_protections(top: &IsisTop) {
    use std::net::{IpAddr, Ipv4Addr};
    let Some(my_loopback) = top.config.te_router_id else {
        let _ = top
            .rib_client
            .send(crate::rib::Message::EgressMplsProtectSet {
                protections: Vec::new(),
            });
        return;
    };
    let my_sys_id = top.config.net.sys_id();
    // context_label -> protector loopback.
    let mut set: std::collections::BTreeMap<u32, Ipv4Addr> = std::collections::BTreeMap::new();
    for level in [Level::L1, Level::L2] {
        let lsdb = top.lsdb.get(&level);
        for b in super::egress_protection::collect_received_mpls_bindings(lsdb) {
            // Protected when the binding's FEC covers our own loopback,
            // and the binding came from someone else.
            if b.protector == my_sys_id || !b.protected_fec.contains(&IpAddr::V4(my_loopback)) {
                continue;
            }
            if let Some(protector_lo) =
                super::egress_protection::node_te_router_id(lsdb, b.protector)
            {
                set.insert(b.context_label, protector_lo);
            }
        }
    }
    let protections: Vec<(u32, Ipv4Addr)> = set.into_iter().collect();
    let _ = top
        .rib_client
        .send(crate::rib::Message::EgressMplsProtectSet { protections });
}

/// What an SPF run of `level` comes to when the level has no root: this
/// router has no LSP of its own there, as after `is-type` took the level
/// away. Nothing is reachable at that level, so all that its last run
/// left (routes, labels, the routes of each algorithm) is given up, the
/// way a run that reaches nothing gives it up.
///
/// The results stayed before. With one route chosen from the two levels
/// that is no longer a matter of a stale table in `show isis route`: a
/// level-1 route left behind would be the route in use for good, in
/// place of the level-2 route the router has now.
///
/// A level with no result has nothing to give up, and nothing is done:
/// that is every run of a level the router was never in. No SPF was
/// computed either way, so what `show isis spf` says of the level's last
/// run stays.
pub(super) fn apply_spf_without_root(top: &mut IsisTop, level: Level) {
    if top.spf_result.get(&level).is_none() {
        return;
    }
    let ran = (*top.spf_duration.get(&level), *top.spf_last.get(&level));
    let output = SpfOutput {
        level,
        microloop_revision: top.microloop.revision(level),
        self_lsp_generation: top.microloop.self_lsp_generation(level),
        source: 0,
        adjacency_sids: BTreeMap::new(),
        spf_result: BTreeMap::new(),
        tilfa_result: BTreeMap::new(),
        tilfa_stats: None,
        mt2: None,
        flex_algos: Vec::new(),
        duration: Duration::ZERO,
        last: Instant::now(),
    };
    apply_spf_result(top, output);
    (
        *top.spf_duration.get_mut(&level),
        *top.spf_last.get_mut(&level),
    ) = ran;
    *top.spf_result.get_mut(&level) = None;
    *top.tilfa_result.get_mut(&level) = None;
    *top.mt2_graph.get_mut(&level) = None;
    *top.mt2_spf_result.get_mut(&level) = None;
}

pub(super) fn apply_spf_result(top: &mut IsisTop, output: SpfOutput) {
    let SpfOutput {
        level,
        microloop_revision: _,
        self_lsp_generation,
        source,
        adjacency_sids,
        spf_result,
        tilfa_result,
        tilfa_stats,
        mt2,
        flex_algos,
        duration,
        last,
    } = output;

    // Stash the compute window on `IsisTop` so `show isis spf` can
    // render "Last SPF: N s ago, took M μs" per level. Done early so
    // the stamps reflect "SPF finished" not "RIB-publish finished" —
    // the RIB-publish work below isn't counted in `duration`.
    *top.spf_duration.get_mut(&level) = Some(duration);
    *top.spf_last.get_mut(&level) = Some(last);
    // TI-LFA compute telemetry rides the same path; None (TI-LFA
    // disabled) clears any stale stats from a previous enable.
    *top.tilfa_stats.get_mut(&level) = tilfa_stats;

    // Build Adjacency ILM seed from the SIDs collected during graph build.
    let mut ilm = build_adjacency_ilm(top, level, &adjacency_sids);

    // Our own SRGB — used to derive `IlmType::Node(index)` for prefix-
    // SID labels we install. None when SR-MPLS is off, the watched
    // block is unset, or the RIB hasn't delivered the snapshot yet.
    let srgb = top.sr_block.as_ref().and_then(|b| b.global.as_ref());

    // IPv4 RIB.
    let rib = build_rib_from_spf::<V4>(
        top,
        level,
        source,
        &spf_result,
        &tilfa_result,
        &BTreeSet::new(),
        false,
    );

    // IPv6 RIB — either MT 2 (when enabled) or the legacy single-topology path.
    let mut rib_v6 = match mt2 {
        Some(Mt2Output {
            source: Some(mt2_src),
            spf: Some(mt2_spf),
            tilfa: mt2_tilfa,
        }) => {
            let rib_v6 = build_rib_from_spf::<V6>(
                top,
                level,
                mt2_src,
                &mt2_spf,
                &mt2_tilfa,
                &BTreeSet::new(),
                true,
            );
            *top.mt2_spf_result.get_mut(&level) = Some(mt2_spf);
            rib_v6
        }
        Some(_) => {
            // MT 2 enabled but no source — clear and install nothing.
            *top.mt2_spf_result.get_mut(&level) = None;
            PrefixMap::<Ipv6Net, SpfRoute<V6>>::new()
        }
        None => {
            // No MT 2: fall back to legacy graph + reach_map_v6 (and
            // the legacy TI-LFA result) for IPv6.
            let cap_set = ipv6_capable_set(top.lsdb.get(&level));
            build_rib_from_spf::<V6>(
                top,
                level,
                source,
                &spf_result,
                &tilfa_result,
                &cap_set,
                false,
            )
        }
    };

    // Mirror SID egress protection (draft-ietf-rtgwg-srv6-egress-
    // protection): for any route to a protected egress locator that a
    // peer advertised a Mirror SID for, install an H.Encaps-to-the-
    // Mirror-SID backup so a BFD-driven `protect_switch` reroutes to the
    // protector when the protected egress fails.
    inject_mirror_sid_backups(top, level, &mut rib_v6);

    // Egress *link* protection (same draft): push every received
    // `(protected_locator, mirror_sid)` to the RIB. The RIB redirects a
    // *local* End.DT46 service SID inside a protected locator to the
    // Mirror SID when its PE-CE link goes down (the protected egress acts
    // as its own PLR). Recomputed per-SPF so it tracks LSDB changes.
    register_egress_protections(top);
    register_mpls_protections(top);

    // Per-algorithm RIB build (RFC 9350). For every algo:
    //   1. Walk the per-algo SPF result against `peer_algo_sid` to
    //      produce a per-algo IPv4 RIB snapshot (in-memory only — see
    //      `Isis::rib_flex_algo`).
    //   2. Fold the per-algo Prefix-SID labels into the combined
    //      `ilm` map. Labels are globally unique, so per-algo entries
    //      coexist with algo-0 entries in the kernel MPLS LFIB
    //      without an algorithm dimension at the RIB API layer.
    //
    // Algos no longer in config are purged from every level snapshot
    // so stale graphs / SPFs / RIBs don't survive a delete.
    let mut new_flex_algo_graphs: BTreeMap<u8, Option<spf::Graph>> = BTreeMap::new();
    let mut new_flex_algo_spfs: BTreeMap<u8, Option<BTreeMap<usize, spf::Path>>> = BTreeMap::new();
    let mut new_mt2_flex_algo: BTreeMap<u8, Mt2FlexAlgo> = BTreeMap::new();
    let mut new_flex_algo_rib: BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>> = BTreeMap::new();
    let mut new_flex_algo_rib6: BTreeMap<u8, PrefixMap<Ipv6Net, SpfRoute<V6>>> = BTreeMap::new();
    let mut new_flex_algo_srv6_export: BTreeMap<u8, BTreeMap<IpNet, Ipv6Addr>> = BTreeMap::new();
    for FlexAlgoOutput {
        algo,
        graph: algo_graph,
        source: algo_source,
        spf: algo_spf,
        tilfa: algo_tilfa,
        mt2: algo_mt2,
    } in flex_algos
    {
        // Per-algo dataplane participation (RFC 9350 §6). Build the
        // SR-MPLS IPv4 RIB when the algo enables sr-mpls, and the SRv6
        // IPv6 RIB when it enables srv6. The flag block is scoped so the
        // immutable `top.flex_algo` borrow ends before the `&mut top`
        // RIB builders run. Default (no dataplane flag, or only `ip`)
        // keeps the historical SR-MPLS behavior; an algo that enables
        // *only* srv6 skips the SR-MPLS build.
        let (mpls_on, srv6_on) = {
            let entry = top.flex_algo.config.get(&algo);
            let srv6_on = entry
                .map(|e| e.dataplane_srv6 == Some(true))
                .unwrap_or(false);
            let mpls_on = entry
                .map(|e| e.dataplane_sr_mpls == Some(true) || e.dataplane_srv6 != Some(true))
                .unwrap_or(true);
            (mpls_on, srv6_on)
        };

        // The base topology's per-algo SPF is address-family-independent,
        // so both dataplanes use it. Empty PrefixMaps when the algo lacks
        // a source/SPF or doesn't enable that dataplane, so the show
        // command and the route diff still see a well-formed (if empty)
        // snapshot.
        let algo_rib = match (mpls_on, algo_source, algo_spf.as_ref()) {
            (true, Some(src), Some(spf_res)) => {
                let r = build_rib_from_flex_algo(top, level, algo, src, spf_res, &algo_tilfa);
                mpls_route(&r, algo, &mut ilm, srgb);
                r
            }
            _ => PrefixMap::<Ipv4Net, SpfRoute<V4>>::new(),
        };
        // The locators of each topology by the algorithm's SPF in it (RFC
        // 9350 §14.2), MT 2 first: a prefix or a colour-steering entry
        // (prefix → node End SID, for the BGP resolver) it has is not
        // taken from the base topology.
        let mt2_enabled = algo_mt2.is_some();
        let mut algo_rib6 = PrefixMap::<Ipv6Net, SpfRoute<V6>>::new();
        let mut export: BTreeMap<IpNet, Ipv6Addr> = BTreeMap::new();
        let in_mt2 = algo_mt2
            .as_ref()
            .map(|mt2| (ReachTopology::Mt2, mt2.source, mt2.spf.as_ref(), &mt2.tilfa));
        let in_base = (
            ReachTopology::Base,
            algo_source,
            algo_spf.as_ref(),
            &algo_tilfa,
        );
        for (topology, source, spf_res, tilfa) in in_mt2.into_iter().chain([in_base]) {
            let (true, Some(src), Some(spf_res)) = (srv6_on, source, spf_res) else {
                continue;
            };
            let run = FlexAlgoRun {
                algo,
                topology,
                mt2_enabled,
                source: src,
                spf_result: spf_res,
            };
            for (prefix, end_sid) in build_flex_algo_srv6_export(top, level, &run) {
                export.entry(prefix).or_insert(end_sid);
            }
            for (prefix, route) in build_rib6_from_flex_algo(top, level, &run, tilfa) {
                if algo_rib6.get(&prefix).is_none() {
                    algo_rib6.insert(prefix, route);
                }
            }
        }
        if !export.is_empty() {
            new_flex_algo_srv6_export.insert(algo, export);
        }

        if let Some(mt2) = algo_mt2 {
            new_mt2_flex_algo.insert(
                algo,
                Mt2FlexAlgo {
                    graph: Some(mt2.graph),
                    spf: mt2.spf,
                },
            );
        }
        new_flex_algo_graphs.insert(algo, Some(algo_graph));
        new_flex_algo_spfs.insert(algo, algo_spf);
        new_flex_algo_rib.insert(algo, algo_rib);
        new_flex_algo_rib6.insert(algo, algo_rib6);
    }
    // Per-algo route diff → RIB publish. SR-MPLS feeds the colour-aware
    // nexthop resolver (shadow on `Rib::flex_algo_routes`, outer MPLS
    // label per (algo, prefix)); SRv6 installs per-algo locator routes
    // straight into the kernel FIB as plain IPv6 routes.
    if top.config.distribute.rib {
        //
        // Both levels can reach a prefix of an algorithm, and the RIB
        // holds one route for it: each of the three is given what the
        // two levels' tables come to.
        publish_flex_algo(top.rib_client, top.rib_flex_algo, level, &new_flex_algo_rib);
        publish_flex_algo6(
            top.rib_client,
            top.rib6_flex_algo,
            level,
            &new_flex_algo_rib6,
        );
        // SRv6 colour-steering export → RIB → BGP colour-aware resolver.
        publish_flex_algo_srv6(
            top.rib_client,
            top.flex_algo_srv6_export,
            level,
            &new_flex_algo_srv6_export,
        );
    }

    // Swap the new state in. The retain that used to live above is
    // implicit: any algo present in the old map but absent from the
    // new one yielded route Del messages above; the swap drops the old
    // entry entirely.
    *top.graph_flex_algo.get_mut(&level) = new_flex_algo_graphs;
    *top.spf_flex_algo.get_mut(&level) = new_flex_algo_spfs;
    *top.mt2_flex_algo.get_mut(&level) = new_mt2_flex_algo;
    *top.rib_flex_algo.get_mut(&level) = new_flex_algo_rib;
    *top.rib6_flex_algo.get_mut(&level) = new_flex_algo_rib6;
    *top.flex_algo_srv6_export.get_mut(&level) = new_flex_algo_srv6_export;

    *top.spf_result.get_mut(&level) = Some(spf_result);
    *top.tilfa_result.get_mut(&level) = Some(tilfa_result);
    mpls_route(&rib, 0, &mut ilm, srgb);
    // SR-MPLS forwarding gates the whole MPLS LFIB. Prefix-SID labels
    // resolve from peers' advertisements (`label_map` / reach-map),
    // independent of our own SR state, so without this an SPF pass after
    // `no segment-routing mpls` would happily re-install remote
    // prefix-SID and adjacency-SID entries. Dropping the desired set
    // here makes `apply_routing_updates` withdraw every ILM entry.
    if !top.config.sr_mpls_enabled {
        ilm.clear();
    }
    apply_routing_updates(top, level, self_lsp_generation, rib, rib_v6, ilm);
}

/// One algorithm's SPF result in one topology, as the SRv6 locator routes
/// and the colour-steering export are built from it.
struct FlexAlgoRun<'a> {
    algo: u8,
    topology: ReachTopology,
    /// Whether the algorithm is computed in MT 2 as well as in the base
    /// topology.
    mt2_enabled: bool,
    source: usize,
    spf_result: &'a BTreeMap<usize, spf::Path>,
}

/// Build the per-algorithm IPv4 RIB from a Flex-Algo SPF result.
/// Mirrors `build_rib_from_spf` but with two differences:
///
///   - **Prefix-SIDs come from `peer_algo_sid[origin][(algo, prefix)]`**
///     instead of the algo-0 Prefix-SID on the reach entry. Resolution
///     against the origin's SRGB (`label_map[origin]`) is identical to
///     the legacy path — Flex-Algo uses the same label space as algo
///     0, just at different indices (RFC 9350 §7).
///   - **No TI-LFA backup stamping.** Per-algo fast-reroute is
///     deferred; the FAD topology may not admit the algo-0 TI-LFA
///     repair anyway.
///
/// Prefixes that the origin advertised without a per-algo Prefix-SID
/// are silently skipped — algo-N SR-MPLS forwarding requires a label
/// at every step. The algo-0 (legacy) RIB still installs the prefix
/// via `build_rib_from_spf`, so reachability is not lost.
/// Build the per-algorithm IPv6 RIB (SRv6 dataplane) from a Flex-Algo
/// SPF result. Unlike the SR-MPLS path, SRv6 Flex-Algo does not push a
/// per-prefix SID: each node advertises a *distinct* per-algo SRv6
/// locator (RFC 9352 §7.1, Algorithm = N), so reaching that node "in
/// algo N" is plain longest-prefix IPv6 to its locator over the algo-N
/// constrained topology. This routes each participating origin's
/// per-algo locator prefix (`peer_algo_srv6[origin][algo]`) with the
/// algo-N SPF nexthop(s) — no SID push for transit.
///
/// When `tilfa` is non-empty (the algo's per-algo `fast-reroute ti-lfa`
/// toggle was set), each single-nexthop locator route also gets a TI-LFA
/// backup computed in the algo-N constrained graph and resolved to
/// algo-N node End SIDs (so the repair stays in the algo-N topology).
///
/// Nodes that did not advertise a per-algo locator are skipped: they do
/// not participate in algo-N SRv6 forwarding. The algo-0 IPv6 RIB still
/// covers ordinary reachability, so nothing is lost.
///
/// Only the locators routed in the run's topology are (see
/// `Srv6AlgoLocs::routed`).
fn build_rib6_from_flex_algo(
    top: &mut IsisTop,
    level: Level,
    run: &FlexAlgoRun,
    tilfa: &BTreeMap<usize, Vec<spf::RepairPath>>,
) -> PrefixMap<Ipv6Net, SpfRoute<V6>> {
    let FlexAlgoRun {
        algo,
        topology,
        mt2_enabled,
        source,
        spf_result,
    } = *run;
    let mut rib = PrefixMap::<Ipv6Net, SpfRoute<V6>>::new();

    for (node, nhops) in spf_result {
        if *node == source {
            continue;
        }
        if top.lsp_map.get(&level).is_pseudo(*node) {
            continue;
        }
        let Some(sys_id) = top.lsp_map.get(&level).resolve(*node).copied() else {
            continue;
        };
        let Some(locators) = top
            .peer_algo_srv6
            .get(&level)
            .get(&sys_id)
            .and_then(|m| m.get(&algo))
            .map(|l| l.routed(topology, mt2_enabled).locators)
        else {
            continue;
        };

        // First-router-hop walk, identical to the IPv4 builder, but the
        // nexthop addresses are the neighbor's link-local IPv6 (SRv6
        // transit is plain IPv6 forwarding over the egress link).
        let mut spf_nhops = BTreeMap::new();
        for p in &nhops.paths {
            let Some(nhop_id) = first_router_hop_id(top.lsp_map.get(&level), p) else {
                continue;
            };
            let Some(nhop_sys_id) = top.lsp_map.get(&level).resolve(nhop_id).copied() else {
                continue;
            };
            for (_, link_id) in nhops.first_hop_links.iter().filter(|(v, _)| *v == p[0]) {
                if *link_id == 0 {
                    continue;
                }
                let Some(link) = top.links.get(link_id) else {
                    continue;
                };
                let Some(nbr) = link.state.nbrs.get(&level).get(&nhop_sys_id) else {
                    continue;
                };
                if let Some(addr) = super::link::nbr_v6ll_pick(&nbr.addr6l) {
                    spf_nhops.insert(
                        addr,
                        SpfNexthop::<V6> {
                            ifindex: *link_id,
                            adjacency: *node == nhop_id,
                            sys_id: Some(nhop_sys_id),
                            backup: None,
                        },
                    );
                }
            }
        }
        if spf_nhops.is_empty() {
            continue;
        }

        let mut route = SpfRoute::<V6> {
            metric_excess: 0,
            metric: nhops.cost,
            nhops: spf_nhops,
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: Some(*node),
            external: false,
            down: false,
            backup_as_primary: top.config.fast_reroute_backup_as_primary,
        };

        // Per-algo TI-LFA backup. Single-nexthop only (an ECMP route is
        // already self-protecting), mirroring `build_rib_from_spf`. Node
        // segments resolve to algo-N End SIDs so the repair stays in the
        // algo-N topology; adjacency segments prefer the peer's algo-N
        // End.X (falling back to algo-0). A repair whose segments can't
        // all resolve (e.g. the origin hasn't advertised an algo-N End
        // SID for a node hop) is dropped rather than installed partial.
        if route.nhops.len() == 1
            && let Some(repair) = tilfa.get(node).and_then(|paths| paths.first())
            && let Some(backup) =
                build_repair_path_srv6(top, level, source, topology, Some(algo), repair)
            && let Some(nhop) = route.nhops.values_mut().next()
        {
            nhop.backup = Some(backup);
        }

        for locator in &locators {
            rib.insert(locator.trunc(), route.clone());
        }
    }

    rib
}

/// Build the per-algorithm SRv6 colour-steering export for one algo: for
/// every node reachable in algo-N that advertises an algo-N End SID, map
/// each of that node's advertised IPv4 / IPv6 prefixes to that node's End
/// SID. The BGP colour-aware resolver LPMs a coloured service route's
/// next-hop against this and H.Encaps toward the End SID. Mirrors the
/// reach-entry walk in `build_rib_from_flex_algo`, but the value is the
/// node End SID (one per node, since SRv6 has no per-prefix SID) rather
/// than a per-prefix label. The End SID is one of the run's topology, and
/// so are the IPv6 prefixes.
fn build_flex_algo_srv6_export(
    top: &IsisTop,
    level: Level,
    run: &FlexAlgoRun,
) -> BTreeMap<IpNet, Ipv6Addr> {
    let FlexAlgoRun {
        algo,
        topology,
        mt2_enabled,
        source,
        spf_result,
    } = *run;
    let reach_v6 = match topology {
        ReachTopology::Base => top.reach_map_v6.get(&level),
        ReachTopology::Mt2 => top.mt2_reach_map_v6.get(&level),
    };
    let mut out = BTreeMap::new();
    for node in spf_result.keys() {
        if *node == source {
            continue;
        }
        if top.lsp_map.get(&level).is_pseudo(*node) {
            continue;
        }
        let Some(sys_id) = top.lsp_map.get(&level).resolve(*node).copied() else {
            continue;
        };
        let Some(end_sid) = top
            .peer_algo_srv6
            .get(&level)
            .get(&sys_id)
            .and_then(|m| m.get(&algo))
            .and_then(|l| l.routed(topology, mt2_enabled).end)
            .map(|e| e.sid)
        else {
            continue;
        };
        if let Some(entries) = top.reach_map.get(&level).get(&Afi::Ip).get(&sys_id) {
            for e in entries.iter() {
                out.insert(IpNet::V4(e.prefix.trunc()), end_sid);
            }
        }
        if let Some(entries) = reach_v6.get(&sys_id) {
            for e in entries.iter() {
                out.insert(IpNet::V6(e.prefix.trunc()), end_sid);
            }
        }
    }
    out
}

/// Tell the RIB, and through it the BGP colour resolver, what a new SRv6
/// colour-steering export of `level` changes, with
/// `Message::FlexAlgoSrv6RouteAdd` / `Del`. An export maps a prefix
/// reachable in an algorithm to the End SID of the router that advertises
/// it.
///
/// The resolver holds one End SID for a prefix of an algorithm, and both
/// levels can reach the prefix. Each level sent its own changes before:
/// the End SID was the one of the level that had changed last, and a
/// level that lost the prefix took it away although the other level
/// still had one. Level 1's is the one sent where both have one, as a
/// level-1 route is used before a level-2 route; an export does not hold
/// what else decides between two routes.
fn publish_flex_algo_srv6(
    rib_client: &crate::rib::client::RibClient,
    tables: &Levels<BTreeMap<u8, BTreeMap<IpNet, Ipv6Addr>>>,
    level: Level,
    next: &BTreeMap<u8, BTreeMap<IpNet, Ipv6Addr>>,
) {
    let none: BTreeMap<IpNet, Ipv6Addr> = BTreeMap::new();
    let algos: BTreeSet<u8> = (tables.get(&level).keys())
        .chain(next.keys())
        .copied()
        .collect();
    for algo in algos {
        let l1 = tables.l1.get(&algo).unwrap_or(&none);
        let l2 = tables.l2.get(&algo).unwrap_or(&none);
        let next = next.get(&algo).unwrap_or(&none);
        let curr = match level {
            Level::L1 => l1,
            Level::L2 => l2,
        };
        let changed: BTreeSet<IpNet> = (curr.iter())
            .filter(|&(prefix, end_sid)| next.get(prefix) != Some(end_sid))
            .chain(
                next.iter()
                    .filter(|&(prefix, end_sid)| curr.get(prefix) != Some(end_sid)),
            )
            .map(|(prefix, _)| *prefix)
            .collect();
        for prefix in changed {
            let was = l1.get(&prefix).or_else(|| l2.get(&prefix));
            let now = match level {
                Level::L1 => next.get(&prefix).or_else(|| l2.get(&prefix)),
                Level::L2 => l1.get(&prefix).or_else(|| next.get(&prefix)),
            };
            if was == now {
                continue;
            }
            let msg = match now {
                Some(&end_sid) => rib::Message::FlexAlgoSrv6RouteAdd {
                    route: crate::rib::api::FlexAlgoSrv6Route {
                        algo,
                        prefix,
                        end_sid,
                    },
                },
                None => rib::Message::FlexAlgoSrv6RouteDel { algo, prefix },
            };
            rib_client.send(msg).unwrap();
        }
    }
}

fn build_rib_from_flex_algo(
    top: &mut IsisTop,
    level: Level,
    algo: u8,
    source: usize,
    spf_result: &BTreeMap<usize, spf::Path>,
    tilfa: &BTreeMap<usize, Vec<spf::RepairPath>>,
) -> PrefixMap<Ipv4Net, SpfRoute<V4>> {
    let mut rib = PrefixMap::<Ipv4Net, SpfRoute<V4>>::new();

    for (node, nhops) in spf_result {
        if *node == source {
            continue;
        }
        if top.lsp_map.get(&level).is_pseudo(*node) {
            continue;
        }
        let Some(sys_id) = top.lsp_map.get(&level).resolve(*node).copied() else {
            continue;
        };

        // Build spf_nhops — same first-router-hop walk as the legacy
        // builder. Pseudonodes appear as p[0] for LAN edges; the
        // helper drops leading PN hops to land on a real router.
        let mut spf_nhops = BTreeMap::new();
        for p in &nhops.paths {
            let Some(nhop_id) = first_router_hop_id(top.lsp_map.get(&level), p) else {
                continue;
            };
            let Some(nhop_sys_id) = top.lsp_map.get(&level).resolve(nhop_id).copied() else {
                continue;
            };
            for (_, link_id) in nhops.first_hop_links.iter().filter(|(v, _)| *v == p[0]) {
                if *link_id == 0 {
                    continue;
                }
                let Some(link) = top.links.get(link_id) else {
                    continue;
                };
                let Some(nbr) = link.state.nbrs.get(&level).get(&nhop_sys_id) else {
                    continue;
                };
                if let Some(addr) = nbr_v4_pick(&link.state.v4addr, &nbr.addr4) {
                    let nhop = SpfNexthop::<V4> {
                        ifindex: *link_id,
                        adjacency: *node == nhop_id,
                        sys_id: Some(nhop_sys_id),
                        backup: None,
                    };
                    spf_nhops.insert(addr, nhop);
                }
            }
        }

        let Some(reach_entries) = top.reach_map.get(&level).get(&Afi::Ip).get(&sys_id) else {
            continue;
        };
        for entry in reach_entries.iter() {
            // Look up the per-algo Prefix-SID advertised by this
            // origin for this prefix. `peer_algo_sid` is keyed on
            // the raw (non-trunc) prefix as parsed off the wire,
            // matching how `lsdb::rebuild_sys_state` inserts.
            let Some(algo_sid) = top
                .peer_algo_sid
                .get(&level)
                .get(&sys_id)
                .and_then(|m| m.get(&(algo, entry.prefix)))
                .cloned()
            else {
                continue;
            };

            let label_block = top.label_map.get(&level).get(&sys_id).cloned();
            let sid = match &algo_sid {
                SidLabelValue::Index(idx) => label_block.as_ref().map(|b| b.global.start + idx),
                SidLabelValue::Label(label) => Some(*label),
            };
            let prefix_sid = label_block.as_ref().map(|b| (algo_sid.clone(), b.clone()));

            let mut nhops_for_route = spf_nhops.clone();

            // Per-algo TI-LFA backup, mirroring the SRv6 sibling. Single
            // nexthop only — an ECMP route's surviving legs already
            // protect it. `Some(algo)` makes every node segment resolve
            // to an algorithm-`algo` Prefix-SID, so the repair stays
            // inside this algorithm's topology; a repair whose segments
            // cannot all resolve is dropped rather than approximated
            // with algorithm-0 labels.
            if nhops_for_route.len() == 1
                && let Some(repair) = tilfa.get(node).and_then(|paths| paths.first())
                && let Some(mut backup) =
                    build_repair_path_mpls(top, level, source, Some(algo), repair)
            {
                // Close the repair into a full SR path to the
                // destination: the segment list only steers as far as
                // its release point, and traffic tunneled through this
                // route carries an inner destination that point may not
                // know. Uses this algorithm's SID, not algo-0's.
                if let Some(sid) = sid {
                    V4::backup_append_prefix_sid(&mut backup, sid);
                }
                if let Some(nhop) = nhops_for_route.values_mut().next() {
                    nhop.backup = Some(backup);
                }
            }

            // RFC 9350 uses the full unsigned 32-bit range.
            let (metric, metric_excess) =
                bounded_metric(nhops.total_cost(), entry.metric, u32::MAX);
            let route = SpfRoute {
                metric,
                metric_excess,
                nhops: nhops_for_route,
                sid,
                prefix_sid,
                // `peer_algo_sid` stores only the SID value, not the
                // Prefix-SID flags, so per-algo no-PHP isn't carried yet.
                no_php: false,
                dest_vertex: Some(*node),
                external: false,
                down: false,
                backup_as_primary: top.config.fast_reroute_backup_as_primary,
            };

            if let Some(curr) = rib.get_mut(&entry.prefix.trunc()) {
                if curr.total_metric() > route.total_metric() {
                    *curr = route;
                } else if curr.total_metric() == route.total_metric() {
                    // Same anycast / sibling merge as the legacy
                    // builder. Metadata first-wins; new primaries
                    // merge in.
                    for (addr, nhop) in route.nhops {
                        curr.nhops.insert(addr, nhop);
                    }
                    if curr.sid.is_none() && route.sid.is_some() {
                        curr.sid = route.sid;
                    }
                    if curr.prefix_sid.is_none() && route.prefix_sid.is_some() {
                        curr.prefix_sid = route.prefix_sid;
                    }
                }
            } else {
                rib.insert(entry.prefix.trunc(), route);
            }
        }
    }

    rib
}

/// Resolve a configured Prefix-SID value to `(label, index)` against
/// our own SRGB. Index SIDs need the SRGB snapshot (return `None`
/// without it); absolute-label SIDs resolve directly and derive the
/// index for `IlmType::Node` / show output.
fn resolve_self_sid(
    sid: &SidLabelValue,
    srgb: Option<&crate::spf::label_block::LabelBlock>,
) -> Option<(u32, u32)> {
    match sid {
        SidLabelValue::Index(index) => srgb.map(|b| (b.start + index, *index)),
        SidLabelValue::Label(label) => {
            let index = srgb.map(|b| label.saturating_sub(b.start)).unwrap_or(0);
            Some((*label, index))
        }
    }
}

/// Reconcile the local (self-originated) Prefix-SID ILM entries against
/// the kernel LFIB. This is **independent of per-level SPF**: the label
/// is derived from interface config + the global SR block, so it lives
/// in a single map (`Isis::self_sid_ilm`), not `Levels<_>`.
///
/// For every loopback interface (`flags.is_loopback()`), and every other
/// interface whose address is a host prefix, that has IPv4
/// enabled, a configured Prefix-SID, and a routable (non-127.0.0.0/8)
/// address, install a **pop** entry (`adjacency: true`) so traffic that
/// arrives carrying this node's own node-SID label is delivered locally
/// — matching IOS-XR / SR-OS. Gated on `segment-routing mpls` and the
/// absence of the `no-local-prefix-sid` knob; when SR-MPLS is off or
/// `no-local-prefix-sid` is set the desired set is empty and any
/// previously-installed self entries are withdrawn.
///
/// Idempotent: safe to call on every SPF publish. `table_diff` only
/// emits `IlmAdd`/`IlmDel` when the set actually changes.
pub(super) fn update_self_sid_ilm(isis: &mut Isis) {
    let mut desired: BTreeMap<u32, SpfIlm> = BTreeMap::new();

    if isis.config.sr_mpls_enabled && !isis.config.sr_no_local_prefix_sid {
        let srgb = isis.sr_block.as_ref().and_then(|b| b.global.as_ref());
        for (&ifindex, link) in isis.links.iter() {
            if !link.config.enable.v4 {
                continue;
            }
            let Some(sid) = link.config.prefix_sid.as_ref() else {
                continue;
            };
            let Some((label, index)) = resolve_self_sid(sid, srgb) else {
                continue;
            };
            // The local delivery nexthop is the loopback's own routable
            // IPv4 address — primary preferred; skip the 127.0.0.0/8
            // literal range.
            let Some(local) =
                v4_primary_where(&link.state.v4addr, |e| !e.prefix.addr().is_loopback())
            else {
                continue;
            };
            // A loopback of Linux, or a host prefix on any other
            // interface: the Prefix-SID of a /32 is advertised as a
            // Node-SID whatever it is on (`lsp.rs` sets the N flag by
            // the length alone), and a labelled packet for it has to be
            // taken here. An external engine has loopbacks Linux knows
            // as taps: VPP's `loop0` behind linux-cp is one.
            if !link.flags.is_loopback() && local.prefix.prefix_len() != 32 {
                continue;
            }
            let mut nhops = BTreeMap::new();
            nhops.insert(
                local.prefix.addr(),
                SpfNexthop::<V4> {
                    ifindex,
                    adjacency: true,
                    sys_id: None,
                    backup: None,
                },
            );
            desired.insert(
                label,
                SpfIlm {
                    nhops,
                    ilm_type: IlmType::Node(index),
                    // Self-SID ILM is always a local pop; no-PHP is about
                    // the penultimate hop, not the owner.
                    no_php: false,
                    fec: Some(SidFec {
                        algo: 0,
                        prefix: IpNet::V4(local.prefix.trunc()),
                    }),
                    external: false,
                    down: false,
                },
            );
        }
    }

    // RFC 9666 §7: an Inside Edge Router accepts packets carrying the
    // area's anycast Area SID and consumes them — a local pop,
    // installed exactly like a self node-SID. Only edge routers (at
    // least one Outside Circuit) take the ILM; interior inside routers
    // never receive the label from outside.
    if isis.config.sr_mpls_enabled
        && isis.config.area_proxy
        && super::area_proxy::has_outside_circuit(isis)
        && let Some((prefix, index)) = isis.area_proxy.area_sid
        && let Some(global) = isis.sr_block.as_ref().and_then(|b| b.global.as_ref())
        && index < global.end - global.start
    {
        let label = global.start + index;
        // Local delivery via any routable loopback address, same rule
        // as the self Prefix-SID above.
        let local = isis.links.iter().find_map(|(&ifindex, link)| {
            if !link.flags.is_loopback() {
                return None;
            }
            v4_primary_where(&link.state.v4addr, |e| !e.prefix.addr().is_loopback())
                .map(|e| (ifindex, e.prefix.addr()))
        });
        if let Some((ifindex, addr)) = local {
            let mut nhops = BTreeMap::new();
            nhops.insert(
                addr,
                SpfNexthop::<V4> {
                    ifindex,
                    adjacency: true,
                    sys_id: None,
                    backup: None,
                },
            );
            desired.insert(
                label,
                SpfIlm {
                    nhops,
                    ilm_type: IlmType::Node(index),
                    no_php: false,
                    fec: Some(SidFec {
                        algo: 0,
                        prefix: IpNet::V4(prefix),
                    }),
                    external: false,
                    down: false,
                },
            );
        }
    }

    // An SRGB change moves these labels: the old ones keep delivering
    // until neighbours use the new.
    isis.self_sid_hold.apply(
        &isis.self_sid_ilm,
        &mut desired,
        tokio::time::Instant::now(),
    );
    let diff = spf::table_diff(
        isis.self_sid_ilm.iter().map(|(&k, v)| (k, v)),
        desired.iter().map(|(&k, v)| (k, v)),
    );
    diff_ilm_apply(&isis.ctx.rib, &diff);
    isis.self_sid_ilm = desired;
}

/// A held Prefix-SID label ran out (`spf::ilm_hold`): withdraw the old
/// labels that are due, keep the rest. Fired by `Isis::rearm_ilm_hold`'s
/// timer; SPF and the self-SID reconcile fold the hold in on their own.
pub(super) fn ilm_hold_expire(isis: &mut Isis) {
    let now = tokio::time::Instant::now();
    for level in [Level::L1, Level::L2] {
        let next = isis
            .ilm_hold
            .get_mut(&level)
            .refresh(isis.ilm.get(&level), now);
        if isis.config.distribute.rib {
            publish_ilm(&isis.ctx.rib, &isis.ilm, level, &next);
        }
        *isis.ilm.get_mut(&level) = next;
    }
    let next = isis.self_sid_hold.refresh(&isis.self_sid_ilm, now);
    let diff = spf::table_diff(
        isis.self_sid_ilm.iter().map(|(&k, v)| (k, v)),
        next.iter().map(|(&k, v)| (k, v)),
    );
    diff_ilm_apply(&isis.ctx.rib, &diff);
    isis.self_sid_ilm = next;
}

pub fn mpls_route(
    rib: &PrefixMap<Ipv4Net, SpfRoute<V4>>,
    algo: u8,
    ilm: &mut BTreeMap<u32, SpfIlm>,
    srgb: Option<&crate::spf::label_block::LabelBlock>,
) {
    for (prefix, route) in rib.iter() {
        if let Some(sid) = route.sid {
            // Prefix-SID labels live inside our own SRGB; the Node
            // index is the label's offset from `global.start`. Labels
            // outside the SRGB (or with no SRGB snapshot at all) get
            // index 0 — the previous hardcoded `16000..24000` window
            // silently misindexed any operator-configured SRGB the
            // same way.
            let pfx_index = srgb
                .filter(|gb| (gb.start..gb.end).contains(&sid))
                .map(|gb| sid - gb.start)
                .unwrap_or(0);
            let spf_ilm = SpfIlm {
                nhops: route.nhops.clone(),
                ilm_type: IlmType::Node(pfx_index),
                // Carry the destination's no-PHP request so the
                // penultimate-hop ILM swaps instead of popping.
                no_php: route.no_php,
                fec: Some(SidFec {
                    algo,
                    prefix: IpNet::V4(prefix),
                }),
                external: route.external,
                down: route.down,
            };
            ilm.insert(sid, spf_ilm);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Which routers do IPv6 is read out of the LSPs that have lifetime
    /// left: one that arrives with none and the TLV still in it says
    /// nothing of its router.
    #[test]
    fn the_ipv6_routers_are_those_whose_lsp_has_lifetime_left() {
        use crate::isis::lsdb::Lsa;

        let sys = |n: u8| IsisSysId {
            id: [0, 0, 0, 0, 0, n],
        };
        let mut lsdb = Lsdb::default();
        for (n, lifetime) in [(4, 1200), (5, 0)] {
            let lsp = IsisLsp {
                lsp_id: IsisLspId::new(sys(n), 0, 0),
                hold_time: lifetime,
                tlvs: vec![IsisTlv::ProtoSupported(IsisTlvProtoSupported {
                    nlpids: vec![IsisProto::Ipv6.into()],
                })],
                ..Default::default()
            };
            lsdb.map.insert(lsp.lsp_id, Lsa::new(lsp));
        }

        assert_eq!(ipv6_capable_set(&lsdb), BTreeSet::from([sys(4)]));
    }

    #[test]
    fn authoritative_protections_withdraws_only_when_protector_present() {
        use std::collections::{BTreeMap, BTreeSet};
        let loc = |s: &str| s.parse::<Ipv6Net>().unwrap();
        let sid = |s: &str| s.parse::<Ipv6Addr>().unwrap();
        let peb = IsisSysId {
            id: [0, 0, 0, 0, 0, 4],
        };
        let pec = IsisSysId {
            id: [0, 0, 0, 0, 0, 5],
        };

        let l_keep = loc("2001:db8:a::/48"); // still advertised
        let l_withdrawn_live = loc("2001:db8:b::/48"); // protector live, stopped advertising
        let l_withdrawn_absent = loc("2001:db8:c::/48"); // protector LSP absent (transient)

        let prior: BTreeMap<Ipv6Net, (Ipv6Addr, IsisSysId)> = [
            (l_keep, (sid("2001:db8:4::1"), peb)),
            (l_withdrawn_live, (sid("2001:db8:4::2"), peb)),
            (l_withdrawn_absent, (sid("2001:db8:4::3"), pec)),
        ]
        .into_iter()
        .collect();

        // Only `l_keep` is still advertised; peb's LSP is present, pec's is not.
        let current: BTreeMap<Ipv6Net, (Ipv6Addr, IsisSysId)> =
            [(l_keep, (sid("2001:db8:4::1"), peb))]
                .into_iter()
                .collect();
        let live_nodes: BTreeSet<IsisSysId> = [peb].into_iter().collect();

        let out = authoritative_protections(current, &prior, &live_nodes);

        // Still advertised → kept.
        assert!(out.contains_key(&l_keep));
        // Protector live but no longer advertising → genuine withdrawal, dropped.
        assert!(!out.contains_key(&l_withdrawn_live));
        // Protector's LSP absent → convergence transient, kept (PIC-like).
        assert!(out.contains_key(&l_withdrawn_absent));
    }

    #[test]
    fn resolve_self_sid_index_and_label() {
        use crate::spf::label_block::LabelBlock;
        let srgb = LabelBlock {
            start: 16000,
            end: 24000,
        };
        // Index form: label = SRGB.start + index.
        assert_eq!(
            resolve_self_sid(&SidLabelValue::Index(100), Some(&srgb)),
            Some((16100, 100))
        );
        // Index without an SRGB snapshot can't resolve to a label.
        assert_eq!(resolve_self_sid(&SidLabelValue::Index(100), None), None);
        // Absolute label resolves directly; index derived from SRGB.
        assert_eq!(
            resolve_self_sid(&SidLabelValue::Label(16100), Some(&srgb)),
            Some((16100, 100))
        );
        // Absolute label with no SRGB → index 0 (label still installs).
        assert_eq!(
            resolve_self_sid(&SidLabelValue::Label(16100), None),
            Some((16100, 0))
        );
    }

    fn mk_uni(addr: &str, metric: u32) -> rib::NexthopUni {
        rib::NexthopUni::new(addr.parse().unwrap(), metric, vec![])
    }

    fn spf_route(metric: u32, sid: Option<u32>, nhops: &[(&str, u32)]) -> SpfRoute<V4> {
        let mut nh = BTreeMap::new();
        for (addr, ifindex) in nhops {
            nh.insert(
                addr.parse::<Ipv4Addr>().unwrap(),
                super::SpfNexthop::<V4> {
                    ifindex: *ifindex,
                    adjacency: false,
                    sys_id: None,
                    backup: None,
                },
            );
        }
        SpfRoute::<V4> {
            metric_excess: 0,
            metric,
            nhops: nh,
            sid,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            external: false,
            down: false,
            backup_as_primary: false,
        }
    }

    fn pfx(s: &str) -> Ipv4Net {
        s.parse().unwrap()
    }

    fn rib_client_for_test() -> (
        crate::rib::client::RibClient,
        tokio::sync::mpsc::UnboundedReceiver<crate::rib::client::RibInbound>,
    ) {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        (
            crate::rib::client::RibClient::new(tx, crate::rib::client::ProtoId::from_raw(u32::MAX)),
            rx,
        )
    }

    fn drain(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<crate::rib::client::RibInbound>,
    ) -> Vec<crate::rib::inst::Message> {
        let mut out = Vec::new();
        while let Ok(m) = rx.try_recv() {
            out.push(m.msg);
        }
        out
    }

    #[test]
    fn make_flex_algo_route_skips_route_with_no_sid() {
        let r = spf_route(10, None, &[("10.0.0.1", 7)]);
        assert!(make_flex_algo_route(128, pfx("192.0.2.0/24"), &r).is_none());
    }

    #[test]
    fn make_flex_algo_route_skips_route_with_no_nhops() {
        let r = spf_route(10, Some(17128), &[]);
        assert!(make_flex_algo_route(128, pfx("192.0.2.0/24"), &r).is_none());
    }

    #[test]
    fn make_flex_algo_route_flattens_multiple_nhops() {
        let r = spf_route(10, Some(17128), &[("10.0.0.1", 7), ("10.0.0.2", 8)]);
        let fr = make_flex_algo_route(128, pfx("192.0.2.0/24"), &r).expect("Some");
        assert_eq!(fr.algo, 128);
        assert_eq!(fr.metric, 10);
        assert_eq!(fr.nexthops.len(), 2);
        for n in &fr.nexthops {
            assert_eq!(n.label, 17128);
        }
    }

    /// What level 2 sends when its Flex-Algo tables go from `prev` to
    /// `next` and level 1 has none.
    fn publish_flex_algo_of_level_2(
        client: &crate::rib::client::RibClient,
        prev: &BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>>,
        next: &BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>>,
    ) {
        let tables = Levels {
            l1: BTreeMap::new(),
            l2: prev.clone(),
        };
        publish_flex_algo(client, &tables, Level::L2, next);
    }

    #[test]
    fn publish_flex_algo_emits_add_for_new_route() {
        let (client, mut rx) = rib_client_for_test();
        let mut next: BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>> = BTreeMap::new();
        let mut t = PrefixMap::new();
        t.insert(
            pfx("10.0.0.1/32"),
            spf_route(20, Some(17128), &[("10.0.0.5", 9)]),
        );
        next.insert(128, t);

        publish_flex_algo_of_level_2(&client, &BTreeMap::new(), &next);
        let msgs = drain(&mut rx);
        assert_eq!(msgs.len(), 1);
        assert!(matches!(
            msgs[0],
            crate::rib::inst::Message::FlexAlgoRouteAdd { ref route }
                if route.algo == 128 && route.prefix == pfx("10.0.0.1/32")
        ));
    }

    #[test]
    fn publish_flex_algo_emits_del_for_removed_algo() {
        let (client, mut rx) = rib_client_for_test();
        let mut prev: BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>> = BTreeMap::new();
        let mut t = PrefixMap::new();
        t.insert(
            pfx("10.0.0.1/32"),
            spf_route(20, Some(17128), &[("10.0.0.5", 9)]),
        );
        t.insert(
            pfx("10.0.0.2/32"),
            spf_route(20, Some(17129), &[("10.0.0.5", 9)]),
        );
        prev.insert(128, t);

        publish_flex_algo_of_level_2(&client, &prev, &BTreeMap::new());
        let msgs = drain(&mut rx);
        assert_eq!(msgs.len(), 2);
        for m in &msgs {
            assert!(matches!(
                m,
                crate::rib::inst::Message::FlexAlgoRouteDel { algo: 128, .. }
            ));
        }
    }

    #[test]
    fn publish_flex_algo_changed_route_emits_single_add() {
        let (client, mut rx) = rib_client_for_test();
        let mut prev: BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>> = BTreeMap::new();
        let mut p = PrefixMap::new();
        p.insert(
            pfx("10.0.0.1/32"),
            spf_route(20, Some(17128), &[("10.0.0.5", 9)]),
        );
        prev.insert(128, p);

        let mut next: BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>> = BTreeMap::new();
        let mut n = PrefixMap::new();
        // Same prefix, different metric → counts as `different`.
        n.insert(
            pfx("10.0.0.1/32"),
            spf_route(30, Some(17128), &[("10.0.0.5", 9)]),
        );
        next.insert(128, n);

        publish_flex_algo_of_level_2(&client, &prev, &next);
        let msgs = drain(&mut rx);
        assert_eq!(msgs.len(), 1);
        assert!(matches!(
            msgs[0],
            crate::rib::inst::Message::FlexAlgoRouteAdd { ref route }
                if route.metric == 30
        ));
    }

    #[test]
    fn publish_flex_algo_changed_route_losing_sid_collapses_to_del() {
        let (client, mut rx) = rib_client_for_test();
        let mut prev: BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>> = BTreeMap::new();
        let mut p = PrefixMap::new();
        p.insert(
            pfx("10.0.0.1/32"),
            spf_route(20, Some(17128), &[("10.0.0.5", 9)]),
        );
        prev.insert(128, p);

        let mut next: BTreeMap<u8, PrefixMap<Ipv4Net, SpfRoute<V4>>> = BTreeMap::new();
        let mut n = PrefixMap::new();
        // Lost SID — no per-algo forwarding plane, must be a Del.
        n.insert(pfx("10.0.0.1/32"), spf_route(30, None, &[("10.0.0.5", 9)]));
        next.insert(128, n);

        publish_flex_algo_of_level_2(&client, &prev, &next);
        let msgs = drain(&mut rx);
        assert_eq!(msgs.len(), 1);
        assert!(matches!(
            msgs[0],
            crate::rib::inst::Message::FlexAlgoRouteDel { algo: 128, .. }
        ));
    }

    #[test]
    fn build_rib_nexthop_empty_yields_default() {
        let nh = build_rib_nexthop(vec![], false);
        assert_eq!(nh, rib::Nexthop::default());
    }

    #[test]
    fn build_rib_nexthop_single_yields_uni() {
        let only = mk_uni("10.0.0.1", 20);
        let nh = build_rib_nexthop(vec![only.clone()], false);
        assert!(matches!(nh, rib::Nexthop::Uni(ref u) if u == &only));
    }

    #[test]
    fn build_rib_nexthop_same_metric_yields_multi() {
        // ECMP: every primary at the IGP metric — Multi is the
        // existing pre-TI-LFA shape.
        let a = mk_uni("10.0.0.1", 20);
        let b = mk_uni("10.0.0.2", 20);
        let nh = build_rib_nexthop(vec![a, b], false);
        let rib::Nexthop::Multi(m) = nh else {
            panic!("expected Multi, got {nh:?}");
        };
        assert_eq!(m.metric, 20);
        assert_eq!(m.nexthops.len(), 2);
    }

    #[test]
    fn build_rib_nexthop_mixed_metric_yields_protect() {
        // Mixed metrics signal primary + backup — Nexthop::Protect
        // with the lower-metric group as the primary member.
        // Singleton-per-metric groups become Uni members.
        let primary = mk_uni("10.0.0.1", 20);
        let backup = mk_uni("10.0.0.5", 21);
        // Insert backup first to exercise the metric grouping.
        let nh = build_rib_nexthop(vec![backup.clone(), primary.clone()], false);
        let rib::Nexthop::Protect(pro) = nh else {
            panic!("expected Protect, got {nh:?}");
        };
        assert_eq!(pro.primary, rib::NexthopMember::Uni(primary));
        assert_eq!(pro.backup, rib::NexthopMember::Uni(backup));
    }

    #[test]
    fn build_rib_nexthop_ecmp_primary_plus_ecmp_backup_yields_protect_of_multi() {
        // Two ECMP primaries at metric 20 + two backups at metric 21
        // collapse into a Protect of two Multi members: one per metric
        // group, ECMP-aware. This is the shape TI-LFA emits when
        // both the primary and the post-convergence path are
        // multi-pathed.
        let p1 = mk_uni("10.0.0.1", 20);
        let p2 = mk_uni("10.0.0.2", 20);
        let b1 = mk_uni("10.0.0.5", 21);
        let b2 = mk_uni("10.0.0.6", 21);
        // Insert mixed order to exercise BTreeMap grouping + sort.
        let nh = build_rib_nexthop(vec![b1.clone(), p1.clone(), b2.clone(), p2.clone()], false);
        let rib::Nexthop::Protect(pro) = nh else {
            panic!("expected Protect, got {nh:?}");
        };

        let rib::NexthopMember::Multi(primary_grp) = &pro.primary else {
            panic!("expected Multi primary, got {:?}", pro.primary);
        };
        assert_eq!(primary_grp.metric, 20);
        assert_eq!(primary_grp.nexthops.len(), 2);

        let rib::NexthopMember::Multi(backup_grp) = &pro.backup else {
            panic!("expected Multi backup, got {:?}", pro.backup);
        };
        assert_eq!(backup_grp.metric, 21);
        assert_eq!(backup_grp.nexthops.len(), 2);
    }

    #[test]
    fn make_rib_entry_without_backup_yields_uni() {
        // Identity check: today every SpfNexthop has backup=None, so
        // make_rib_entry still emits a Nexthop::Uni for a 1-nhop route.
        let mut nhops = BTreeMap::new();
        nhops.insert(
            "10.0.0.1".parse().unwrap(),
            SpfNexthop::<V4> {
                ifindex: 10,
                adjacency: true,
                sys_id: None,
                backup: None,
            },
        );
        let route = SpfRoute::<V4> {
            metric_excess: 0,
            metric: 20,
            nhops,
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            external: false,
            down: false,
            backup_as_primary: false,
        };
        let entry = make_rib_entry(&route, Level::L2);
        assert!(matches!(entry.nexthop, rib::Nexthop::Uni(_)));
    }

    /// The ILM entries `diff_ilm_apply` sends for `curr` → `next`, as
    /// (is_add, label).
    fn run_diff_ilm_apply(
        curr: &BTreeMap<u32, SpfIlm>,
        next: &BTreeMap<u32, SpfIlm>,
    ) -> Vec<(bool, u32)> {
        use crate::rib::client::{ProtoId, RibClient};

        let diff = spf::table_diff(
            curr.iter().map(|(&k, v)| (k, v)),
            next.iter().map(|(&k, v)| (k, v)),
        );
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let client = RibClient::new(tx, ProtoId::from_raw(1));
        diff_ilm_apply(&client, &diff);
        drop(client);
        let mut out = vec![];
        while let Ok(env) = rx.try_recv() {
            match env.msg {
                crate::rib::Message::IlmAdd { label, .. } => out.push((true, label)),
                crate::rib::Message::IlmDel { label, .. } => out.push((false, label)),
                _ => panic!("unexpected message variant"),
            }
        }
        out
    }

    fn adj_ilm(nhop: Option<Ipv4Addr>) -> SpfIlm {
        let mut nhops = BTreeMap::new();
        if let Some(addr) = nhop {
            nhops.insert(
                addr,
                SpfNexthop::<V4> {
                    ifindex: 7,
                    adjacency: true,
                    sys_id: None,
                    backup: None,
                },
            );
        }
        SpfIlm {
            nhops,
            ilm_type: IlmType::Adjacency(0),
            no_php: false,
            fec: None,
            external: false,
            down: false,
        }
    }

    /// An Adjacency-SID whose neighbour went first (its nexthops emptied)
    /// and then left the table must be withdrawn. Guarding the deletes on
    /// `!nhops.is_empty()` sent nothing at either step and left the entry
    /// installed for good; it hid while the same label was reused.
    #[test]
    fn diff_ilm_apply_withdraws_an_entry_whose_nexthops_went_first() {
        let up: BTreeMap<u32, SpfIlm> =
            BTreeMap::from([(15000, adj_ilm(Some("192.168.0.2".parse().unwrap())))]);
        let empty: BTreeMap<u32, SpfIlm> = BTreeMap::from([(15000, adj_ilm(None))]);
        let gone: BTreeMap<u32, SpfIlm> = BTreeMap::new();
        assert_eq!(run_diff_ilm_apply(&up, &empty), vec![(false, 15000)]);
        assert_eq!(run_diff_ilm_apply(&empty, &gone), vec![(false, 15000)]);
        assert_eq!(run_diff_ilm_apply(&gone, &empty), vec![]);
        assert_eq!(run_diff_ilm_apply(&empty, &up), vec![(true, 15000)]);
    }

    #[test]
    fn make_rib_entry_with_mpls_backup_yields_protect_at_metric_plus_one() {
        // SpfNexthop with backup -> Protect(primary at 20, backup at
        // 21). Verifies BACKUP_METRIC_OFFSET + the flat_map plumbing
        // in make_rib_entry feed build_rib_nexthop a mixed-metric Vec
        // that collapses to a Protect.
        let primary_addr: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let backup_addr: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let mut nhops = BTreeMap::new();
        nhops.insert(
            primary_addr,
            SpfNexthop::<V4> {
                ifindex: 10,
                adjacency: true,
                sys_id: None,
                backup: Some(RepairPathMpls {
                    ifindex: 20,
                    addr: backup_addr,
                    labels: vec![rib::Label::Implicit(16002), rib::Label::Explicit(24007)],
                }),
            },
        );
        let route = SpfRoute::<V4> {
            metric_excess: 0,
            metric: 20,
            nhops,
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            external: false,
            down: false,
            backup_as_primary: false,
        };
        let entry = make_rib_entry(&route, Level::L2);

        let rib::Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("expected Protect, got {:?}", entry.nexthop);
        };

        let rib::NexthopMember::Uni(p) = &pro.primary else {
            panic!("expected Uni primary, got {:?}", pro.primary);
        };
        assert_eq!(pro.shortest_path(), &pro.primary);
        assert_eq!(p.metric, 20);
        assert_eq!(p.addr, std::net::IpAddr::V4(primary_addr));

        let rib::NexthopMember::Uni(b) = &pro.backup else {
            panic!("expected Uni backup, got {:?}", pro.backup);
        };
        assert_eq!(b.metric, 21);
        assert_eq!(b.addr, std::net::IpAddr::V4(backup_addr));
        assert_eq!(b.mpls.len(), 2);
        assert_eq!(b.ifindex_origin, Some(20));
    }

    #[test]
    fn make_rib_entry_with_backup_as_primary_inverts_metric_order() {
        // backup-as-primary=true swaps the metric offset: the repair
        // installs at route.metric (sorted first) and the SPF primary
        // installs at route.metric + BACKUP_METRIC_OFFSET.
        let primary_addr: Ipv4Addr = "10.0.0.1".parse().unwrap();
        let backup_addr: Ipv4Addr = "10.0.0.5".parse().unwrap();
        let mut nhops = BTreeMap::new();
        nhops.insert(
            primary_addr,
            SpfNexthop::<V4> {
                ifindex: 10,
                adjacency: true,
                sys_id: None,
                backup: Some(RepairPathMpls {
                    ifindex: 20,
                    addr: backup_addr,
                    labels: vec![rib::Label::Implicit(16002)],
                }),
            },
        );
        let route = SpfRoute::<V4> {
            metric_excess: 0,
            metric: 20,
            nhops,
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            external: false,
            down: false,
            backup_as_primary: true,
        };
        let entry = make_rib_entry(&route, Level::L2);

        let rib::Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("expected Protect, got {:?}", entry.nexthop);
        };

        // The repair takes the primary slot (now at the lower metric).
        let rib::NexthopMember::Uni(b) = &pro.primary else {
            panic!("expected Uni repair, got {:?}", pro.primary);
        };
        assert_eq!(b.metric, 20);
        assert_eq!(b.addr, std::net::IpAddr::V4(backup_addr));

        // The SPF primary takes the backup slot (at metric+offset).
        let rib::NexthopMember::Uni(p) = &pro.backup else {
            panic!("expected Uni SPF-primary, got {:?}", pro.backup);
        };
        assert_eq!(pro.shortest_path(), &pro.backup);
        assert_eq!(p.metric, 21);
        assert_eq!(p.addr, std::net::IpAddr::V4(primary_addr));
    }

    /// Regression for the `fast-reroute backup-as-primary` toggle:
    /// two routes whose SPF output is otherwise byte-identical but
    /// whose stamped `backup_as_primary` differs must compare
    /// unequal, so `spf::table_diff` lands the prefix in the
    /// `different` bucket and the new metric ordering reaches the
    /// RIB. Before the flag was carried on `SpfRoute`, the diff saw
    /// them as identical and pushed no update.
    #[test]
    fn backup_as_primary_toggle_is_detected_by_table_diff() {
        use std::collections::BTreeMap;

        let prefix: Ipv4Net = "10.0.0.0/24".parse().unwrap();

        let mut prev: BTreeMap<Ipv4Net, SpfRoute<V4>> = BTreeMap::new();
        let mut next: BTreeMap<Ipv4Net, SpfRoute<V4>> = BTreeMap::new();

        let off = spf_route(20, None, &[("10.0.0.1", 10)]);
        let mut on = spf_route(20, None, &[("10.0.0.1", 10)]);
        on.backup_as_primary = true;

        // Sanity: the only difference is the flag.
        assert_eq!(off.metric, on.metric);
        assert_ne!(off, on, "flag flip must make SpfRoutes compare unequal");

        prev.insert(prefix, off);
        next.insert(prefix, on);

        let diff = crate::spf::table_diff(
            prev.iter().map(|(&k, v)| (k, v)),
            next.iter().map(|(&k, v)| (k, v)),
        );
        assert_eq!(diff.different.len(), 1, "toggle must be a `different`");
        assert!(diff.identical.is_empty(), "toggle must not be `identical`");
        assert!(diff.only_curr.is_empty());
        assert!(diff.only_next.is_empty());
    }

    #[test]
    fn make_rib_entry_v6_with_srv6_backup_carries_segs_and_encap() {
        // The IPv6 mirror: SpfNexthopV6 with an SRv6 repair populates
        // the backup NexthopUni's segs + encap_type. The label stack
        // stays empty — SRv6 doesn't use MPLS.
        let primary_addr: Ipv6Addr = "fe80::a:2".parse().unwrap();
        let backup_addr: Ipv6Addr = "fe80::a:5".parse().unwrap();
        let end_sid: Ipv6Addr = "2001:db8:a:2::".parse().unwrap();
        let endx_sid: Ipv6Addr = "2001:db8:a:2:c000::".parse().unwrap();
        let mut nhops = BTreeMap::new();
        nhops.insert(
            primary_addr,
            SpfNexthop::<V6> {
                ifindex: 10,
                adjacency: true,
                sys_id: None,
                backup: Some(RepairPathSrv6 {
                    ifindex: 20,
                    addr: backup_addr,
                    segs: vec![end_sid, endx_sid],
                    encap: EncapType::HInsert,
                }),
            },
        );
        let route = SpfRoute::<V6> {
            metric_excess: 0,
            metric: 20,
            nhops,
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            external: false,
            down: false,
            backup_as_primary: false,
        };
        let entry = make_rib_entry::<V6>(&route, Level::L1);

        let rib::Nexthop::Protect(pro) = &entry.nexthop else {
            panic!("expected Protect, got {:?}", entry.nexthop);
        };
        let rib::NexthopMember::Uni(b) = &pro.backup else {
            panic!("expected Uni backup, got {:?}", pro.backup);
        };
        assert_eq!(b.metric, 21);
        assert_eq!(b.segs, vec![end_sid, endx_sid]);
        assert_eq!(b.encap_type, Some(EncapType::HInsert));
        assert!(b.mpls.is_empty());
    }

    #[test]
    fn apply_mirror_sid_backups_hencaps_to_protector() {
        use crate::isis::egress_protection::ReceivedMirrorSid;
        use isis_packet::IsisSysId;

        fn v6route(nh_addr: Ipv6Addr, ifindex: u32) -> SpfRoute<V6> {
            let mut nhops = BTreeMap::new();
            nhops.insert(
                nh_addr,
                SpfNexthop::<V6> {
                    ifindex,
                    adjacency: true,
                    sys_id: None,
                    backup: None,
                },
            );
            SpfRoute::<V6> {
                metric_excess: 0,
                metric: 10,
                nhops,
                sid: None,
                prefix_sid: None,
                no_php: false,
                dest_vertex: None,
                external: false,
                down: false,
                backup_as_primary: false,
            }
        }

        let protected: Ipv6Net = "2001:db8:a3:1::/64".parse().unwrap();
        let protector_loc: Ipv6Net = "2001:db8:a4:1::/64".parse().unwrap();
        let mirror_sid: Ipv6Addr = "2001:db8:a4:1::3".parse().unwrap();
        let toward_pea: Ipv6Addr = "fe80::3".parse().unwrap();
        let toward_peb: Ipv6Addr = "fe80::4".parse().unwrap();

        let mut rib: PrefixMap<Ipv6Net, SpfRoute<V6>> = PrefixMap::new();
        rib.insert(protected, v6route(toward_pea, 3));
        rib.insert(protector_loc, v6route(toward_peb, 4));

        let received = vec![ReceivedMirrorSid {
            protector: IsisSysId {
                id: [0, 0, 0, 0, 0, 4],
            },
            mirror_sid,
            protected_locator: protected,
        }];
        apply_mirror_sid_backups(&mut rib, &received);

        // The protected egress's route gains an H.Encaps-to-Mirror-SID
        // backup whose first hop points toward the protector (PEB).
        let b = rib.get(&protected).unwrap().nhops[&toward_pea]
            .backup
            .clone()
            .unwrap();
        assert_eq!(b.segs, vec![mirror_sid]);
        assert_eq!(b.encap, EncapType::HEncap);
        assert_eq!(b.addr, toward_peb);
        assert_eq!(b.ifindex, 4);

        // The protector's own locator route stays unprotected.
        assert!(
            rib.get(&protector_loc).unwrap().nhops[&toward_peb]
                .backup
                .is_none()
        );
    }

    #[test]
    fn make_rib_entry_stamps_isis_level_subtype() {
        // The level a route was computed at is mirrored into the RIB
        // subtype so `show ip route` can tag the entry L1 / L2.
        assert_eq!(level_subtype(Level::L1), RibSubType::IsisLevel1);
        assert_eq!(level_subtype(Level::L2), RibSubType::IsisLevel2);

        let route = spf_route(20, None, &[("10.0.0.1", 10)]);
        assert_eq!(
            make_rib_entry(&route, Level::L1).rsubtype,
            RibSubType::IsisLevel1
        );
        assert_eq!(
            make_rib_entry(&route, Level::L2).rsubtype,
            RibSubType::IsisLevel2
        );
    }

    #[test]
    fn make_rib_entry_v6_stamps_isis_level_subtype() {
        let mut nhops = BTreeMap::new();
        nhops.insert(
            "fe80::a:2".parse().unwrap(),
            SpfNexthop::<V6> {
                ifindex: 10,
                adjacency: true,
                sys_id: None,
                backup: None,
            },
        );
        let route = SpfRoute::<V6> {
            metric_excess: 0,
            metric: 20,
            nhops,
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            external: false,
            down: false,
            backup_as_primary: false,
        };
        assert_eq!(
            make_rib_entry::<V6>(&route, Level::L1).rsubtype,
            RibSubType::IsisLevel1
        );
        assert_eq!(
            make_rib_entry::<V6>(&route, Level::L2).rsubtype,
            RibSubType::IsisLevel2
        );
    }

    fn ilm_uni_labels(label: u32, adjacency: bool, no_php: bool) -> Vec<u32> {
        let mut nhops = BTreeMap::new();
        nhops.insert(
            "10.0.0.1".parse::<Ipv4Addr>().unwrap(),
            SpfNexthop::<V4> {
                ifindex: 10,
                adjacency,
                sys_id: None,
                backup: None,
            },
        );
        let ilm = SpfIlm {
            nhops,
            ilm_type: IlmType::Node(7),
            no_php,
            fec: None,
            external: false,
            down: false,
        };
        let entry = make_ilm_entry(label, &ilm);
        let rib::Nexthop::Uni(uni) = &entry.nexthop else {
            panic!("expected Uni, got {:?}", entry.nexthop);
        };
        uni.mpls_label.clone()
    }

    #[test]
    fn make_ilm_entry_no_php_keeps_label_on_adjacency() {
        // Penultimate hop (adjacency=true) pops by default: no out-label.
        assert!(ilm_uni_labels(16800, true, false).is_empty());
        // ...but a no-PHP Prefix-SID keeps the label (swap label->label).
        assert_eq!(ilm_uni_labels(16800, true, true), vec![16800]);
        // Transit hop (adjacency=false) always swaps, no-PHP or not.
        assert_eq!(ilm_uni_labels(16800, false, false), vec![16800]);
        assert_eq!(ilm_uni_labels(16800, false, true), vec![16800]);
    }
}

#[cfg(test)]
#[path = "tests/path_metric.rs"]
mod path_metric_tests;

#[cfg(test)]
pub(super) mod metric_style_tests {
    //! Routes from the old-style reachability TLVs, from the LSDB to the
    //! route table: what the metric style reads, how an external metric
    //! ranks, and MaxPathMetric.
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::isis::config::MetricStyle;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::link::{LinkConfig, LinkState, LinkTimer, LinkV4Addr, NetworkType};
    use crate::isis::lsdb::{Lsa, rebuild_reach_v4};
    use crate::isis::neigh::Neighbor;
    use crate::isis::packet::NeighborAddr4;
    use crate::spf::SpfOpt;

    pub(in crate::isis) fn sys(n: u8) -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, n],
        }
    }

    pub(super) fn neighbours(entries: &[(u8, u8)]) -> IsisTlv {
        IsisTlv::IsReach(IsisTlvIsReach {
            virtual_flag: 0,
            entries: entries
                .iter()
                .map(|(to, metric)| {
                    IsisTlvIsReachEntry::new(IsisNeighborId::from_sys_id(&sys(*to), 0), *metric)
                })
                .collect(),
        })
    }

    pub(super) fn internal(entries: &[(&str, u8)]) -> IsisTlv {
        IsisTlv::IpIntReach(IsisTlvIpIntReach {
            entries: entries
                .iter()
                .map(|(prefix, metric)| IsisTlvIpReachEntry::new(prefix.parse().unwrap(), *metric))
                .collect(),
        })
    }

    pub(in crate::isis) fn wide_neighbours(entries: &[(u8, u32)]) -> IsisTlv {
        IsisTlv::ExtIsReach(IsisTlvExtIsReach {
            entries: entries
                .iter()
                .map(|(to, metric)| IsisTlvExtIsReachEntry {
                    neighbor_id: IsisNeighborId::from_sys_id(&sys(*to), 0),
                    metric: *metric,
                    subs: Vec::new(),
                })
                .collect(),
        })
    }

    pub(in crate::isis) fn wide_prefixes(entries: &[(&str, u32)]) -> IsisTlv {
        IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: entries
                .iter()
                .map(|(prefix, metric)| IsisTlvExtIpReachEntry {
                    metric: *metric,
                    flags: isis_packet::prefix::Ipv4ControlInfo::new(),
                    prefix: prefix.parse().unwrap(),
                    subs: Vec::new(),
                })
                .collect(),
        })
    }

    fn external(entries: &[(&str, u8)]) -> IsisTlv {
        IsisTlv::IpExtReach(IsisTlvIpExtReach {
            entries: entries
                .iter()
                .map(|(prefix, metric)| {
                    let mut entry = IsisTlvIpReachEntry::new(prefix.parse().unwrap(), *metric);
                    entry.external = true;
                    entry
                })
                .collect(),
        })
    }

    /// Our router (system 0), with a point-to-point link to each of
    /// `links`' routers — (interface, neighbour, metric) — and an LSDB of
    /// `lsps`. Our own LSP lists the links in the TLVs `style` sends.
    pub(in crate::isis) fn domain(
        style: MetricStyle,
        links: &[(u32, u8, u8)],
        lsps: Vec<(u8, Vec<IsisTlv>)>,
    ) -> Isis {
        let mut isis = fresh_isis();
        isis.config.metric_style = Some(style);
        assert_eq!(isis.config.net.sys_id(), sys(0));
        for &(ifindex, to, metric) in links {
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
            *link.state.adj.get_mut(&Level::L2) =
                Some((IsisNeighborId::from_sys_id(&sys(to), 0), None));
            link.config.metric = Some(u32::from(metric));
            link.state.v4addr.push(LinkV4Addr {
                prefix: format!("10.0.{ifindex}.1/24").parse().unwrap(),
                secondary: false,
            });
            let addr = format!("10.0.{ifindex}.2").parse().unwrap();
            let mut nbr = Neighbor::new(isis.tx.clone(), ifindex, NetworkType::P2p, sys(to), None);
            nbr.addr4.insert(addr, NeighborAddr4::new(addr, None));
            link.state.nbrs.get_mut(&Level::L2).insert(sys(to), nbr);
            isis.links.insert(ifindex, link);
        }
        let own: Vec<(u8, u8)> = links.iter().map(|(_, to, metric)| (*to, *metric)).collect();
        let own_wide: Vec<(u8, u32)> = own.iter().map(|(to, m)| (*to, u32::from(*m))).collect();
        let mut own_tlvs = Vec::new();
        if style.sends_wide() {
            own_tlvs.push(wide_neighbours(&own_wide));
        }
        if style.sends_narrow() {
            own_tlvs.push(neighbours(&own));
        }
        let mut all = vec![(0, own_tlvs)];
        all.extend(lsps);
        for (from, tlvs) in all {
            let lsp = IsisLsp {
                lsp_id: IsisLspId::new(sys(from), 0, 0),
                hold_time: 1200,
                tlvs,
                ..Default::default()
            };
            let mut lsa = Lsa::new(lsp);
            lsa.originated = from == 0;
            isis.lsdb
                .get_mut(&Level::L2)
                .map
                .insert(lsa.lsp.lsp_id, lsa);
        }
        rebuild_reach_v4(&mut isis.top(), Level::L2);
        isis
    }

    /// The IPv6 routes the LSDB gives over the same tree: prefix to
    /// metric. `prefixes` is what each router advertises in TLV 236, or
    /// with `mt2` in the MT 2 topology's TLV 237, the tree then being
    /// read as that topology's.
    pub(super) fn routes_v6(
        isis: &mut Isis,
        prefixes: &[(u8, &str, u32)],
        mt2: bool,
    ) -> BTreeMap<String, u32> {
        for (from, prefix, metric) in prefixes {
            let entry = IsisTlvIpv6ReachEntry {
                metric: *metric,
                flags: isis_packet::prefix::Ipv6ControlInfo::new(),
                prefix: prefix.parse().unwrap(),
                subs: Vec::new(),
            };
            let map = if mt2 {
                &mut isis.mt2_reach_map_v6
            } else {
                &mut isis.reach_map_v6
            };
            map.get_mut(&Level::L2).insert(sys(*from), vec![entry]);
        }
        for link in isis.links.map.values_mut() {
            for nbr in link.state.nbrs.get_mut(&Level::L2).values_mut() {
                nbr.addr6l.push("fe80::2".parse().unwrap());
            }
        }
        let mut top = isis.top();
        let (graph, source, _) = graph(&mut top, Level::L2);
        let source = source.expect("our router");
        let tree = crate::spf::spf(&graph, source, &SpfOpt::full_path());
        let rib = build_rib_from_spf::<V6>(
            &mut top,
            Level::L2,
            source,
            &tree,
            &BTreeMap::new(),
            &BTreeSet::new(),
            mt2,
        );
        rib.iter()
            .map(|(prefix, route)| (prefix.to_string(), route.metric))
            .collect()
    }

    /// The routes the LSDB gives: prefix to (metric, external metric
    /// type, the interfaces it leaves through).
    pub(super) fn routes(isis: &mut Isis) -> BTreeMap<String, (u32, bool, Vec<u32>)> {
        let mut top = isis.top();
        let (graph, source, _) = graph(&mut top, Level::L2);
        let source = source.expect("our router");
        let tree = crate::spf::spf(&graph, source, &SpfOpt::full_path());
        let rib = build_rib_from_spf::<V4>(
            &mut top,
            Level::L2,
            source,
            &tree,
            &BTreeMap::new(),
            &BTreeSet::new(),
            false,
        );
        rib.iter()
            .map(|(prefix, route)| {
                let ifindexes = route.nhops.values().map(|nhop| nhop.ifindex).collect();
                (
                    prefix.to_string(),
                    (route.metric, route.external, ifindexes),
                )
            })
            .collect()
    }

    /// A router that sends old-style TLVs alone has no neighbour and no
    /// prefix to one that reads wide metrics — the default, and what
    /// every release before this one did. Every other style reads them.
    #[tokio::test]
    async fn old_style_tlvs_are_routes_under_every_style_but_wide() {
        let lsps = || {
            vec![(
                9,
                vec![neighbours(&[(0, 10)]), internal(&[("192.0.2.0/24", 20)])],
            )]
        };
        let mut isis = domain(MetricStyle::Wide, &[(7, 9, 10)], lsps());
        assert_eq!(routes(&mut isis), BTreeMap::new());
        for style in [
            MetricStyle::Narrow,
            MetricStyle::Transition,
            MetricStyle::NarrowTransition,
            MetricStyle::WideTransition,
        ] {
            let mut isis = domain(style, &[(7, 9, 10)], lsps());
            assert_eq!(
                routes(&mut isis),
                BTreeMap::from([("192.0.2.0/24".to_string(), (30, false, vec![7]))]),
                "{style}"
            );
        }
    }

    /// What a router computes from is not what it sends. Next to one
    /// neighbour on narrow metrics and one on wide, `narrow` has a route
    /// through the first and `wide` through the second; `transition`
    /// and the two one-way styles have both, the one-way styles while
    /// sending one style only.
    #[tokio::test]
    async fn the_one_way_styles_compute_from_both_styles() {
        let lsps = || {
            vec![
                (
                    9,
                    vec![neighbours(&[(0, 10)]), internal(&[("192.0.2.0/24", 20)])],
                ),
                (
                    10,
                    vec![
                        wide_neighbours(&[(0, 10)]),
                        wide_prefixes(&[("198.51.100.0/24", 20)]),
                    ],
                ),
            ]
        };
        let links = [(7, 9, 10), (8, 10, 10)];
        let narrow = ("192.0.2.0/24".to_string(), (30, false, vec![7]));
        let wide = ("198.51.100.0/24".to_string(), (30, false, vec![8]));
        for (style, expected) in [
            (MetricStyle::Narrow, vec![narrow.clone()]),
            (MetricStyle::Wide, vec![wide.clone()]),
            (MetricStyle::Transition, vec![narrow.clone(), wide.clone()]),
            (
                MetricStyle::NarrowTransition,
                vec![narrow.clone(), wide.clone()],
            ),
            (
                MetricStyle::WideTransition,
                vec![narrow.clone(), wide.clone()],
            ),
        ] {
            let mut isis = domain(style, &links, lsps());
            assert_eq!(
                routes(&mut isis),
                expected.into_iter().collect::<BTreeMap<_, _>>(),
                "{style}"
            );
        }
    }

    /// RFC 5302 section 3.2: a route with an external metric loses to
    /// one with an internal metric whatever the two cost. Here the
    /// external one is the cheaper — 10 to its router and a metric of 1,
    /// which RFC 3787 section 5 reads as 65 — and the internal one, at
    /// 90, is the route. Alone, the external one is.
    #[tokio::test]
    async fn an_external_metric_loses_to_an_internal_one_whatever_they_cost() {
        let links = [(7, 9, 10), (8, 10, 60)];
        let by_external = (
            9,
            vec![neighbours(&[(0, 10)]), external(&[("203.0.113.0/24", 1)])],
        );
        let by_internal = (
            10,
            vec![neighbours(&[(0, 60)]), internal(&[("203.0.113.0/24", 30)])],
        );
        let nothing = (10, vec![neighbours(&[(0, 60)])]);

        let mut isis = domain(
            MetricStyle::Narrow,
            &links,
            vec![by_external.clone(), by_internal],
        );
        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([("203.0.113.0/24".to_string(), (90, false, vec![8]))])
        );
        let mut isis = domain(MetricStyle::Narrow, &links, vec![by_external, nothing]);
        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([("203.0.113.0/24".to_string(), (75, true, vec![7]))])
        );
    }

    /// ISO 10589 MaxPathMetric: to a router that computes from narrow
    /// metrics alone, what is further than 1023 is unreachable. A chain
    /// of routers 63 apart puts the sixteenth at 1008: a prefix of
    /// metric 15 there is the last one reachable. The three transition
    /// styles compute from wide metrics too and have no such limit.
    ///
    /// An IPv6 prefix has no old-style TLV and keeps its 32-bit metric:
    /// the sixteenth router's is reachable whatever it costs, and the
    /// seventeenth's is not, that router being past the limit. The MT 2
    /// topology is one of wide metrics under every style, where a link
    /// of metric 1000 is an ordinary one: it has no limit.
    #[tokio::test]
    async fn a_destination_further_than_max_path_metric_is_unreachable_under_narrow() {
        let chain = || -> Vec<(u8, Vec<IsisTlv>)> {
            (1..=17u8)
                .map(|n| {
                    let mut tlvs = vec![neighbours(&[(n - 1, 63), (n + 1, 63)])];
                    match n {
                        16 => tlvs.push(internal(&[("10.16.0.0/24", 15), ("10.16.1.0/24", 16)])),
                        17 => tlvs.push(internal(&[("10.17.0.0/24", 0)])),
                        _ => {}
                    }
                    (n, tlvs)
                })
                .collect()
        };
        let v6 = [(16, "2001:db8:16::/64", 2000), (17, "2001:db8:17::/64", 0)];
        let mut isis = domain(MetricStyle::Narrow, &[(7, 1, 63)], chain());
        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([("10.16.0.0/24".to_string(), (1023, false, vec![7]))])
        );
        let every_v6 = BTreeMap::from([
            ("2001:db8:16::/64".to_string(), 3008),
            ("2001:db8:17::/64".to_string(), 1071),
        ]);
        assert_eq!(
            routes_v6(&mut isis, &v6, false),
            BTreeMap::from([("2001:db8:16::/64".to_string(), 3008)])
        );
        assert_eq!(routes_v6(&mut isis, &v6, true), every_v6, "MT 2");
        // Only a router that computes from narrow metrics alone has
        // the limit: one that reads wide metrics too, whatever it
        // sends, may be reading a path of them.
        for style in [
            MetricStyle::Transition,
            MetricStyle::NarrowTransition,
            MetricStyle::WideTransition,
        ] {
            let mut isis = domain(style, &[(7, 1, 63)], chain());
            assert_eq!(routes_v6(&mut isis, &v6, false), every_v6, "{style}");
            assert_eq!(
                routes(&mut isis),
                BTreeMap::from([
                    ("10.16.0.0/24".to_string(), (1023, false, vec![7])),
                    ("10.16.1.0/24".to_string(), (1024, false, vec![7])),
                    ("10.17.0.0/24".to_string(), (1071, false, vec![7])),
                ]),
                "{style}"
            );
        }
    }
}

#[cfg(test)]
mod retained_backup_levels_tests {
    //! The retained Mirror SID backup of a protected locator: one in the
    //! RIB, of the two a router at both levels can want.
    use std::collections::BTreeMap;

    use tokio::sync::mpsc;

    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::rib::client::{ProtoId, RibClient, RibInbound};

    /// The protected egress's locator.
    fn loc() -> Ipv6Net {
        "fcbb:bbbb:3::/48".parse().unwrap()
    }

    /// A backup to the protector's Mirror SID out of interface `ifindex`.
    fn backup(ifindex: u32) -> RetainBackup {
        RetainBackup {
            mirror_sid: "fcbb:bbbb:4:1::".parse().unwrap(),
            addr: format!("fe80::{ifindex}").parse().unwrap(),
            ifindex,
        }
    }

    /// The backup as the RIB is sent it: installed out of an interface,
    /// or withdrawn.
    #[derive(Debug, PartialEq, Eq)]
    enum Sent {
        Installed(u32),
        Withdrawn,
    }
    use Sent::*;

    fn sent(rx: &mut mpsc::UnboundedReceiver<RibInbound>) -> Vec<Sent> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|envelope| match envelope.msg {
                rib::Message::Ipv6Add { prefix, rib } if rib.rtype == RibType::Static => {
                    assert_eq!(prefix, loc());
                    assert_eq!(rib.distance, RETAIN_DISTANCE);
                    match rib.nexthop {
                        rib::Nexthop::Uni(uni) => Some(Installed(uni.ifindex_origin.unwrap())),
                        other => panic!("a backup has one nexthop, got {other:?}"),
                    }
                }
                rib::Message::Ipv6Del { prefix, rib } if rib.rtype == RibType::Static => {
                    assert_eq!(prefix, loc());
                    Some(Withdrawn)
                }
                _ => None,
            })
            .collect()
    }

    /// The two levels' retention state, and what each step sends the RIB.
    struct Plr {
        client: RibClient,
        rx: mpsc::UnboundedReceiver<RibInbound>,
        tx: crate::isis::inst::MsgSender,
        _expiries: mpsc::UnboundedReceiver<crate::isis::Message>,
        retained: Levels<BTreeMap<Ipv6Net, RetainEntry>>,
    }

    impl Plr {
        fn new() -> Self {
            let (rib_tx, rx) = mpsc::unbounded_channel();
            let (tx, _expiries) = mpsc::unbounded_channel();
            Self {
                client: RibClient::new(rib_tx, ProtoId::from_raw(1)),
                rx,
                tx,
                _expiries,
                retained: Levels::default(),
            }
        }

        /// An SPF run of `level`: it wants `wanted` for the locator, its
        /// result has the locator or not, and the hold-down is `hold`
        /// seconds.
        fn spf(
            &mut self,
            level: Level,
            wanted: Option<RetainBackup>,
            egress_up: bool,
            hold: u64,
        ) -> Vec<Sent> {
            let desired: BTreeMap<Ipv6Net, RetainBackup> =
                wanted.into_iter().map(|backup| (loc(), backup)).collect();
            reconcile_retained(
                &self.client,
                &self.tx,
                &mut self.retained,
                level,
                &desired,
                hold,
                |_| egress_up,
            );
            sent(&mut self.rx)
        }

        fn entry(&self, level: Level) -> Option<&RetainEntry> {
            self.retained.get(&level).get(&loc())
        }
    }

    /// One level, as a level-2-only router has it: installed when the
    /// protector is reachable, withdrawn when it no longer is.
    #[tokio::test]
    async fn one_level_installs_its_backup_and_withdraws_it() {
        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), true, 0),
            vec![Installed(2)]
        );
        assert_eq!(plr.spf(Level::L2, Some(backup(2)), true, 0), vec![]);
        // The egress leaves the result, and no hold-down is configured:
        // none is armed.
        assert_eq!(plr.spf(Level::L2, Some(backup(2)), false, 0), vec![]);
        assert!(plr.entry(Level::L2).unwrap().holddown.is_none());
        assert_eq!(plr.spf(Level::L2, None, false, 0), vec![Withdrawn]);
        assert!(plr.entry(Level::L2).is_none());
        assert_eq!(plr.spf(Level::L2, None, false, 0), vec![]);
    }

    /// The defect: the protector leaves level 1, level 1 no longer wants a
    /// backup, and its withdrawal took away the one level 2 still counted
    /// as installed. Level 2's is installed in its place.
    #[tokio::test]
    async fn a_level_that_no_longer_wants_a_backup_leaves_the_other_levels() {
        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L1, Some(backup(1)), true, 0),
            vec![Installed(1)]
        );
        // Level 1's is the one in use: level 2's changes nothing.
        assert_eq!(plr.spf(Level::L2, Some(backup(2)), true, 0), vec![]);
        assert_eq!(plr.spf(Level::L1, None, true, 0), vec![Installed(2)]);
        assert!(plr.entry(Level::L1).is_none());
        assert!(plr.entry(Level::L2).is_some_and(|entry| entry.installed));
        // And level 1 takes over again when it has one again.
        assert_eq!(
            plr.spf(Level::L1, Some(backup(1)), true, 0),
            vec![Installed(1)]
        );
        // Level 2 goes under it: nothing changes.
        assert_eq!(plr.spf(Level::L2, None, true, 0), vec![]);
        assert_eq!(plr.spf(Level::L1, None, true, 0), vec![Withdrawn]);
    }

    /// Both levels reach the protector by the same link: what the RIB has
    /// does not change with the level it is from.
    #[tokio::test]
    async fn the_same_backup_at_both_levels_is_sent_once() {
        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), true, 0),
            vec![Installed(2)]
        );
        assert_eq!(plr.spf(Level::L1, Some(backup(2)), true, 0), vec![]);
        assert_eq!(plr.spf(Level::L1, None, true, 0), vec![]);
        assert_eq!(plr.spf(Level::L2, None, true, 0), vec![Withdrawn]);
    }

    /// The nexthop toward the protector changes: the backup in the RIB
    /// kept the old one for as long as the entry lived.
    #[tokio::test]
    async fn a_backup_whose_nexthop_changes_is_installed_again() {
        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), true, 0),
            vec![Installed(2)]
        );
        assert_eq!(
            plr.spf(Level::L2, Some(backup(3)), true, 0),
            vec![Installed(3)]
        );
        // Not the one of a level whose backup is not in use.
        assert_eq!(
            plr.spf(Level::L1, Some(backup(1)), true, 0),
            vec![Installed(1)]
        );
        assert_eq!(plr.spf(Level::L2, Some(backup(4)), true, 0), vec![]);
        assert_eq!(plr.entry(Level::L2).map(|e| e.backup), Some(backup(4)));
    }

    /// The hold-down is armed when the egress leaves the level's result,
    /// at once for a backup first seen with the egress down, and not at
    /// all when it is not configured. The egress back cancels it.
    #[tokio::test]
    async fn the_hold_down_of_a_level_is_armed_and_cancelled_as_before() {
        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), true, 10),
            vec![Installed(2)]
        );
        assert!(plr.entry(Level::L2).unwrap().holddown.is_none());
        assert_eq!(plr.spf(Level::L2, Some(backup(2)), false, 10), vec![]);
        assert!(plr.entry(Level::L2).unwrap().holddown.is_some());
        assert_eq!(plr.spf(Level::L2, Some(backup(2)), true, 10), vec![]);
        assert!(plr.entry(Level::L2).unwrap().holddown.is_none());

        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), false, 10),
            vec![Installed(2)]
        );
        assert!(plr.entry(Level::L2).unwrap().holddown.is_some());

        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), false, 0),
            vec![Installed(2)]
        );
        assert!(plr.entry(Level::L2).unwrap().holddown.is_none());
    }

    /// A level whose hold-down gave its backup up wants it again when the
    /// egress is back in its result.
    #[tokio::test]
    async fn an_egress_that_returns_makes_the_level_want_its_backup_again() {
        let mut plr = Plr::new();
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), true, 10),
            vec![Installed(2)]
        );
        plr.retained.l2.get_mut(&loc()).unwrap().installed = false;
        // Still down: it stays given up, and no second hold-down runs.
        assert_eq!(plr.spf(Level::L2, Some(backup(2)), false, 10), vec![]);
        assert!(!plr.entry(Level::L2).unwrap().installed);
        assert!(plr.entry(Level::L2).unwrap().holddown.is_none());
        assert_eq!(
            plr.spf(Level::L2, Some(backup(2)), true, 10),
            vec![Installed(2)]
        );
    }

    /// The hold-down of one level runs out: that level gives its backup
    /// up, and the RIB keeps the one the other level still wants. The
    /// withdrawal took that one away.
    #[tokio::test]
    async fn a_hold_down_that_runs_out_leaves_the_other_levels_backup() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        for (level, ifindex) in [(Level::L1, 1), (Level::L2, 2)] {
            let holddown = Some(arm_holddown_timer(&isis.tx, level, loc(), 100));
            isis.retained_locators.get_mut(&level).insert(
                loc(),
                RetainEntry {
                    backup: backup(ifindex),
                    installed: true,
                    holddown,
                },
            );
        }

        egress_retention_expire(&mut isis.top(), Level::L1, loc());
        assert_eq!(sent(&mut rx), vec![Installed(2)]);
        let l1 = isis.retained_locators.l1.get(&loc()).unwrap();
        assert!(!l1.installed && l1.holddown.is_none());
        assert!(isis.retained_locators.l2.get(&loc()).unwrap().installed);

        // A hold-down that fires twice gives nothing up twice.
        egress_retention_expire(&mut isis.top(), Level::L1, loc());
        assert_eq!(sent(&mut rx), vec![]);

        egress_retention_expire(&mut isis.top(), Level::L2, loc());
        assert_eq!(sent(&mut rx), vec![Withdrawn]);
    }

    /// The egress came back before the hold-down fired: the reconcile
    /// cancelled the timer, and an expiry that was already on its way
    /// gives nothing up.
    #[tokio::test]
    async fn a_hold_down_cancelled_by_the_egress_gives_nothing_up() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        isis.retained_locators.l2.insert(
            loc(),
            RetainEntry {
                backup: backup(2),
                installed: true,
                holddown: None,
            },
        );
        egress_retention_expire(&mut isis.top(), Level::L2, loc());
        assert_eq!(sent(&mut rx), vec![]);
        assert!(isis.retained_locators.l2.get(&loc()).unwrap().installed);
    }

    /// The hold-down fires with the egress back in the level's result,
    /// before an SPF run cancelled it: the level keeps its backup.
    #[tokio::test]
    async fn a_hold_down_that_fires_with_the_egress_back_gives_nothing_up() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        let nhop = SpfNexthop::<V6> {
            ifindex: 1,
            adjacency: true,
            sys_id: None,
            backup: None,
        };
        isis.rib_v6.l2.insert(
            loc(),
            SpfRoute::<V6> {
                metric_excess: 0,
                metric: 10,
                external: false,
                down: false,
                nhops: BTreeMap::from([("fe80::1".parse().unwrap(), nhop)]),
                sid: None,
                prefix_sid: None,
                no_php: false,
                dest_vertex: None,
                backup_as_primary: false,
            },
        );
        let holddown = Some(arm_holddown_timer(&isis.tx, Level::L2, loc(), 100));
        isis.retained_locators.l2.insert(
            loc(),
            RetainEntry {
                backup: backup(2),
                installed: true,
                holddown,
            },
        );

        egress_retention_expire(&mut isis.top(), Level::L2, loc());

        assert_eq!(sent(&mut rx), vec![]);
        let l2 = isis.retained_locators.l2.get(&loc()).unwrap();
        assert!(l2.installed && l2.holddown.is_none());
    }

    /// `is-type level-2-only` on the router that protects: the level-1
    /// SPF has no root, level 1 wants no backup any more, and the one
    /// level 2 wants is in the RIB from then on.
    #[tokio::test]
    async fn a_level_that_goes_leaves_the_other_levels_backup() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        for (level, ifindex) in [(Level::L1, 1), (Level::L2, 2)] {
            isis.retained_locators.get_mut(&level).insert(
                loc(),
                RetainEntry {
                    backup: backup(ifindex),
                    installed: true,
                    holddown: None,
                },
            );
        }
        isis.spf_result.l1 = Some(BTreeMap::from([(1, spf::Path::new(1))]));

        isis.process_msg(crate::isis::Message::SpfCalc(Level::L1));

        assert_eq!(sent(&mut rx), vec![Installed(2)]);
        assert!(isis.retained_locators.l1.is_empty());
        assert!(isis.retained_locators.l2.get(&loc()).unwrap().installed);
    }
}

#[cfg(test)]
mod distribute_rib_tests {
    //! `distribute rib` turned off and on: the RIB is given, or gives
    //! up, all of what the two levels' tables come to, at once.
    use std::collections::{BTreeMap, VecDeque};

    use tokio::sync::mpsc;

    use super::*;
    use crate::config::{Args, ConfigOp};
    use crate::isis::Isis;
    use crate::isis::config::config_distribute_rib;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::rib::client::{ProtoId, RibClient, RibInbound};

    /// Both levels reach it: level 1 at 40 by interface 2, level 2 at 20
    /// by interface 1. Level 1's is the one in use.
    const P: &str = "10.255.0.2/32";
    const P6: &str = "2001:db8::2/128";
    /// Level 2 alone reaches it, at 30 by interface 1.
    const Q: &str = "10.255.0.3/32";
    const Q6: &str = "2001:db8::3/128";
    /// The locator of algorithm 128, at both levels as `P6` is.
    const LOC: &str = "2001:db8:b128::/48";
    /// The egress a Mirror SID protects, and its protector's locator.
    const EGRESS: &str = "fcbb:bbbb:3::/48";
    const PROTECTOR: &str = "fcbb:bbbb:4::/48";
    const MIRROR_SID: &str = "fcbb:bbbb:4:1::";

    fn nexthop<F: IsisRibFamily>(ifindex: u32) -> SpfNexthop<F> {
        SpfNexthop::<F> {
            ifindex,
            adjacency: true,
            sys_id: None,
            backup: None,
        }
    }

    fn route(metric: u32, ifindex: u32, sid: Option<u32>) -> SpfRoute<V4> {
        SpfRoute::<V4> {
            metric_excess: 0,
            metric,
            external: false,
            down: false,
            nhops: BTreeMap::from([(
                format!("10.0.{ifindex}.2").parse().unwrap(),
                nexthop::<V4>(ifindex),
            )]),
            sid,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            backup_as_primary: false,
        }
    }

    fn route6(metric: u32, ifindex: u32) -> SpfRoute<V6> {
        SpfRoute::<V6> {
            metric_excess: 0,
            metric,
            external: false,
            down: false,
            nhops: BTreeMap::from([(
                format!("fe80::{ifindex}").parse().unwrap(),
                nexthop::<V6>(ifindex),
            )]),
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            backup_as_primary: false,
        }
    }

    /// The entry of a Prefix-SID label whose route leaves by `ifindex`.
    fn label(ifindex: u32) -> SpfIlm {
        SpfIlm {
            nhops: BTreeMap::from([(
                format!("10.0.{ifindex}.2").parse().unwrap(),
                nexthop::<V4>(ifindex),
            )]),
            ilm_type: IlmType::Node(2),
            no_php: false,
            fec: Some(SidFec {
                algo: 0,
                prefix: P.parse().unwrap(),
            }),
            external: false,
            down: false,
        }
    }

    fn table<P: std::str::FromStr + prefix_trie::Prefix, R: Clone>(
        routes: &[(&str, R)],
    ) -> PrefixMap<P, R>
    where
        P::Err: std::fmt::Debug,
    {
        let mut out = PrefixMap::new();
        for (prefix, route) in routes {
            out.insert(prefix.parse().unwrap(), route.clone());
        }
        out
    }

    /// A router with something of every kind computed, at both levels:
    /// routes, labels, an algorithm's routes and exports. `distribute`
    /// is what the setting is, and nothing has been said of the RIB.
    fn router(distribute: bool) -> (Isis, mpsc::UnboundedReceiver<RibInbound>) {
        let mut isis = fresh_isis();
        let (tx, rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        isis.config.distribute.rib = distribute;

        isis.rib.l1 = table(&[(P, route(40, 2, None))]);
        isis.rib.l2 = table(&[(P, route(20, 1, None)), (Q, route(30, 1, None))]);
        isis.rib_v6.l1 = table(&[(P6, route6(40, 2))]);
        isis.rib_v6.l2 = table(&[(P6, route6(20, 1)), (Q6, route6(30, 1))]);
        isis.ilm.l1 = BTreeMap::from([(16002, label(2))]);
        isis.ilm.l2 = BTreeMap::from([(16002, label(1)), (16003, label(1))]);
        isis.rib_flex_algo.l1 = BTreeMap::from([(128, table(&[(P, route(40, 2, Some(17002)))]))]);
        isis.rib_flex_algo.l2 = BTreeMap::from([(128, table(&[(P, route(20, 1, Some(17002)))]))]);
        isis.rib6_flex_algo.l1 = BTreeMap::from([(128, table(&[(LOC, route6(40, 2))]))]);
        isis.rib6_flex_algo.l2 = BTreeMap::from([(128, table(&[(LOC, route6(20, 1))]))]);
        let export = |end_sid: &str| {
            BTreeMap::from([(
                128,
                BTreeMap::from([(P6.parse().unwrap(), end_sid.parse().unwrap())]),
            )])
        };
        isis.flex_algo_srv6_export.l1 = export("2001:db8:b128:1::");
        isis.flex_algo_srv6_export.l2 = export("2001:db8:b128:2::");
        (isis, rx)
    }

    /// What the RIB is sent, one line an update, in the order sent: `+`
    /// with what tells the two levels' apart (the metric, the interface
    /// of a label, the End SID of an export), `-` for a withdrawal.
    fn sent(rx: &mut mpsc::UnboundedReceiver<RibInbound>) -> Vec<String> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|envelope| match envelope.msg {
                rib::Message::Ipv4Add { prefix, rib } => Some(format!("+ {prefix} {}", rib.metric)),
                rib::Message::Ipv4Del { prefix, .. } => Some(format!("- {prefix}")),
                rib::Message::Ipv6Add { prefix, rib } if rib.rtype == RibType::Static => {
                    Some(format!("+ {prefix} backup"))
                }
                rib::Message::Ipv6Del { prefix, rib } if rib.rtype == RibType::Static => {
                    Some(format!("- {prefix} backup"))
                }
                rib::Message::Ipv6Add { prefix, rib } => Some(format!("+ {prefix} {}", rib.metric)),
                rib::Message::Ipv6Del { prefix, .. } => Some(format!("- {prefix}")),
                rib::Message::IlmAdd { label, ilm } => {
                    let ifindex = match &ilm.nexthop {
                        rib::Nexthop::Uni(uni) => uni.ifindex_origin,
                        _ => None,
                    };
                    Some(format!("+ label {label} if{}", ifindex.unwrap_or(0)))
                }
                rib::Message::IlmDel { label, .. } => Some(format!("- label {label}")),
                rib::Message::FlexAlgoRouteAdd { route } => Some(format!(
                    "+ algo {} {} {}",
                    route.algo, route.prefix, route.metric
                )),
                rib::Message::FlexAlgoRouteDel { algo, prefix } => {
                    Some(format!("- algo {algo} {prefix}"))
                }
                rib::Message::FlexAlgoSrv6RouteAdd { route } => Some(format!(
                    "+ srv6 {} {} {}",
                    route.algo, route.prefix, route.end_sid
                )),
                rib::Message::FlexAlgoSrv6RouteDel { algo, prefix } => {
                    Some(format!("- srv6 {algo} {prefix}"))
                }
                _ => None,
            })
            .collect()
    }

    /// The same, in no order: for where the order says nothing.
    fn sent_sorted(rx: &mut mpsc::UnboundedReceiver<RibInbound>) -> Vec<String> {
        sorted(sent(rx))
    }

    fn sorted(mut lines: Vec<String>) -> Vec<String> {
        lines.sort();
        lines
    }

    fn set(isis: &mut Isis, value: &str, op: ConfigOp) {
        let args = Args(VecDeque::from([value.to_string()]));
        config_distribute_rib(isis, args, op).unwrap();
    }

    /// The sizes of the tables, to see that a change of the setting
    /// leaves what IS-IS computed as it is.
    fn computed(isis: &Isis) -> Vec<usize> {
        vec![
            isis.rib.l1.iter().count(),
            isis.rib.l2.iter().count(),
            isis.rib_v6.l1.iter().count(),
            isis.rib_v6.l2.iter().count(),
            isis.ilm.l1.len(),
            isis.ilm.l2.len(),
            isis.rib_flex_algo.l1[&128].iter().count(),
            isis.rib_flex_algo.l2[&128].iter().count(),
            isis.rib6_flex_algo.l1[&128].iter().count(),
            isis.rib6_flex_algo.l2[&128].iter().count(),
            isis.flex_algo_srv6_export.l1[&128].len(),
            isis.flex_algo_srv6_export.l2[&128].len(),
        ]
    }

    const COMPUTED: [usize; 12] = [1, 2, 1, 2, 1, 2, 1, 1, 1, 1, 1, 1];

    /// What one sender is called with: the two levels' tables as it sees
    /// them, the level, and what that level has now.
    type Call = (Vec<u8>, Vec<u8>, Level, Vec<u8>);

    fn calls(on: bool) -> (Vec<Call>, Levels<Vec<u8>>) {
        let mut tables = Levels {
            l1: vec![1],
            l2: vec![2],
        };
        let mut seen = Vec::new();
        publish_all(&mut tables, on, |tables, level, next| {
            seen.push((tables.l1.clone(), tables.l2.clone(), level, next.clone()));
        });
        (seen, tables)
    }

    /// Turned on, the RIB has nothing: level 1's table against none,
    /// then level 2's against level 1's. The tables are as they were.
    #[test]
    fn turned_on_each_level_is_sent_against_what_is_in_the_rib() {
        let (seen, tables) = calls(true);
        assert_eq!(
            seen,
            vec![
                (vec![], vec![], Level::L1, vec![1]),
                (vec![1], vec![], Level::L2, vec![2]),
            ]
        );
        assert_eq!((tables.l1, tables.l2), (vec![1], vec![2]));
    }

    /// Turned off, level 2 gives up its own beside level 1's, then level
    /// 1 its own beside none. The tables are as they were.
    #[test]
    fn turned_off_each_level_gives_up_what_is_in_the_rib() {
        let (seen, tables) = calls(false);
        assert_eq!(
            seen,
            vec![
                (vec![1], vec![2], Level::L2, vec![]),
                (vec![1], vec![], Level::L1, vec![]),
            ]
        );
        assert_eq!((tables.l1, tables.l2), (vec![1], vec![2]));
    }

    /// The defect: turned off, the RIB kept every route it had. All of
    /// them are withdrawn, each once, and what was computed stays.
    #[tokio::test]
    async fn turned_off_everything_is_withdrawn() {
        let (mut isis, mut rx) = router(true);
        isis.retained_locators.l2.insert(
            EGRESS.parse().unwrap(),
            RetainEntry {
                backup: RetainBackup {
                    mirror_sid: MIRROR_SID.parse().unwrap(),
                    addr: "fe80::3".parse().unwrap(),
                    ifindex: 3,
                },
                installed: true,
                holddown: None,
            },
        );

        set(&mut isis, "false", ConfigOp::Set);

        assert!(!isis.config.distribute.rib);
        assert_eq!(
            sent_sorted(&mut rx),
            sorted(vec![
                format!("- {P}"),
                format!("- {Q}"),
                format!("- {P6}"),
                format!("- {Q6}"),
                format!("- {LOC}"),
                format!("- {EGRESS} backup"),
                format!("- algo 128 {P}"),
                "- label 16002".to_string(),
                "- label 16003".to_string(),
                format!("- srv6 128 {P6}"),
            ])
        );
        assert_eq!(computed(&isis), COMPUTED);
        // The retention state starts from none when it is turned on.
        assert!(isis.retained_locators.l1.is_empty());
        assert!(isis.retained_locators.l2.is_empty());
    }

    /// The defect: turned on, nothing was sent until a route changed.
    /// Everything computed is sent, each once: level 1's where both
    /// levels have one.
    #[tokio::test]
    async fn turned_on_everything_computed_is_sent() {
        let (mut isis, mut rx) = router(false);

        set(&mut isis, "true", ConfigOp::Set);

        assert!(isis.config.distribute.rib);
        assert_eq!(
            sent_sorted(&mut rx),
            sorted(vec![
                format!("+ {P} 40"),
                format!("+ {Q} 30"),
                format!("+ {P6} 40"),
                format!("+ {Q6} 30"),
                format!("+ {LOC} 40"),
                format!("+ algo 128 {P} 40"),
                "+ label 16002 if2".to_string(),
                "+ label 16003 if1".to_string(),
                format!("+ srv6 128 {P6} 2001:db8:b128:1::"),
            ])
        );
        assert_eq!(computed(&isis), COMPUTED);
    }

    /// The setting set to what it is changes nothing in the RIB.
    #[tokio::test]
    async fn the_setting_it_already_has_sends_nothing() {
        let (mut isis, mut rx) = router(true);
        set(&mut isis, "true", ConfigOp::Set);
        assert_eq!(sent(&mut rx), Vec::<String>::new());

        let (mut isis, mut rx) = router(false);
        set(&mut isis, "false", ConfigOp::Set);
        assert_eq!(sent(&mut rx), Vec::<String>::new());
        assert!(!isis.config.distribute.rib);
    }

    /// The setting deleted is the default, distributed: as turned on.
    #[tokio::test]
    async fn the_setting_deleted_turns_distribution_on() {
        let (mut isis, mut rx) = router(false);
        set(&mut isis, "false", ConfigOp::Delete);
        assert!(isis.config.distribute.rib);
        assert_eq!(sent_sorted(&mut rx).len(), 9);

        // Deleted where it is on: nothing.
        set(&mut isis, "true", ConfigOp::Delete);
        assert!(isis.config.distribute.rib);
        assert_eq!(sent(&mut rx), Vec::<String>::new());
    }

    /// Where level 2's route is the one in use beside a level-1 route
    /// (an external one), the RIB ends with level 2's when turned on and
    /// with none when turned off. Level 1's is sent on the way.
    #[tokio::test]
    async fn a_level_2_route_in_use_is_the_one_left_or_withdrawn() {
        let both = |isis: &mut Isis| {
            let mut external = route(10, 2, None);
            external.external = true;
            isis.rib.l1 = table(&[(P, external)]);
            isis.rib.l2 = table(&[(P, route(20, 1, None))]);
        };
        let only_v4 = |lines: Vec<String>| -> Vec<String> {
            (lines.into_iter())
                .filter(|line| line.contains(P) && !line.contains("algo"))
                .collect()
        };

        let (mut isis, mut rx) = router(false);
        both(&mut isis);
        set(&mut isis, "true", ConfigOp::Set);
        assert_eq!(
            only_v4(sent(&mut rx)),
            vec![format!("+ {P} 10"), format!("+ {P} 20")]
        );

        let (mut isis, mut rx) = router(true);
        both(&mut isis);
        set(&mut isis, "false", ConfigOp::Set);
        assert_eq!(
            only_v4(sent(&mut rx)),
            vec![format!("+ {P} 10"), format!("- {P}")]
        );
    }

    /// Turned on, the Mirror SID backup of a protected locator is
    /// installed again, from the LSPs the level has.
    #[tokio::test]
    async fn turned_on_the_retained_backup_is_installed_again() {
        use isis_packet::prefix::IsisSubTlv;
        use isis_packet::{
            Algo, Behavior, IsisLsp, IsisLspId, IsisMirrorSub2Tlv, IsisSub2ProtectedLocators,
            IsisSubSrv6MirrorSid, IsisTlvSrv6, Srv6Locator,
        };

        let (mut isis, mut rx) = router(false);
        // The protector's LSP at level 2, with its Mirror SID.
        let mirror = IsisSubSrv6MirrorSid {
            flags: 0,
            behavior: Behavior::EndM,
            sid: MIRROR_SID.parse().unwrap(),
            sub2s: vec![IsisMirrorSub2Tlv::ProtectedLocators(
                IsisSub2ProtectedLocators {
                    locator: EGRESS.parse().unwrap(),
                },
            )],
        };
        let lsp_id = IsisLspId::new(
            IsisSysId {
                id: [0, 0, 0, 0, 0, 4],
            },
            0,
            0,
        );
        let lsp = IsisLsp {
            lsp_id,
            hold_time: 1200,
            tlvs: vec![IsisTlv::Srv6(IsisTlvSrv6 {
                flags: 0u16.into(),
                locators: vec![Srv6Locator {
                    metric: 0,
                    flags: 0,
                    algo: Algo::Spf,
                    locator: PROTECTOR.parse().unwrap(),
                    subs: vec![IsisSubTlv::Srv6MirrorSid(mirror)],
                }],
            })],
            ..Default::default()
        };
        (isis.lsdb.l2.map).insert(lsp_id, crate::isis::lsdb::Lsa::new(lsp));
        isis.rib_v6.l2 = table(&[(EGRESS, route6(10, 2)), (PROTECTOR, route6(10, 3))]);

        set(&mut isis, "true", ConfigOp::Set);

        let lines = sent(&mut rx);
        assert!(
            lines.contains(&format!("+ {EGRESS} backup")),
            "no backup in {lines:?}"
        );
        let entry = isis.retained_locators.l2.get(&EGRESS.parse().unwrap());
        assert!(entry.is_some_and(|entry| entry.installed && entry.backup.ifindex == 3));
        assert!(isis.retained_locators.l1.is_empty());
        // The level's table is where it was.
        assert_eq!(isis.rib_v6.l2.iter().count(), 2);
    }
}

#[cfg(test)]
mod two_way_tests {
    //! The two-way connectivity check, from the LSDB to the route table:
    //! a link one end alone reports carries no route.
    use std::collections::BTreeMap;

    use super::metric_style_tests::{
        domain, internal, neighbours, routes, routes_v6, wide_neighbours, wide_prefixes,
    };
    use crate::isis::config::MetricStyle;
    use crate::isis::level::Level;

    fn route(prefix: &str, metric: u32, ifindex: u32) -> (String, (u32, bool, Vec<u32>)) {
        (prefix.to_string(), (metric, false, vec![ifindex]))
    }

    /// We list router 9, our end of the adjacency being up. Its LSP is
    /// of before the adjacency, or its end is down: it lists nobody.
    /// There is no route to what it advertises until it lists us — a
    /// route there was, as soon as we had its LSP.
    #[tokio::test]
    async fn a_neighbour_that_does_not_list_us_is_not_routed_to() {
        let links = [(7, 9, 10)];
        let prefix = || wide_prefixes(&[("192.0.2.0/24", 20)]);

        let mut isis = domain(MetricStyle::Wide, &links, vec![(9, vec![prefix()])]);
        assert_eq!(routes(&mut isis), BTreeMap::new());

        let mut isis = domain(
            MetricStyle::Wide,
            &links,
            vec![(9, vec![wide_neighbours(&[(0, 10)]), prefix()])],
        );
        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([route("192.0.2.0/24", 30, 7)])
        );
    }

    /// Router 9 still lists router 10, which has dropped the adjacency
    /// and lists router 8 alone. The path through 9 is the shorter, 40
    /// against 80, and leads to a router that has no adjacency with 9:
    /// the route is the one through 8. With no other way to it, router
    /// 10 is not reached at all.
    #[tokio::test]
    async fn a_link_one_end_has_left_is_not_a_path() {
        let nine = (9, vec![wide_neighbours(&[(0, 10), (10, 10)])]);
        let eight = (8, vec![wide_neighbours(&[(0, 50), (10, 10)])]);
        let prefix = wide_prefixes(&[("192.0.2.0/24", 20)]);

        let ten = (10, vec![wide_neighbours(&[(8, 10)]), prefix.clone()]);
        let mut isis = domain(
            MetricStyle::Wide,
            &[(7, 9, 10), (8, 8, 50)],
            vec![nine.clone(), eight, ten],
        );
        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([route("192.0.2.0/24", 80, 8)])
        );

        let ten = (10, vec![wide_neighbours(&[]), prefix.clone()]);
        let mut isis = domain(MetricStyle::Wide, &[(7, 9, 10)], vec![nine.clone(), ten]);
        assert_eq!(routes(&mut isis), BTreeMap::new());

        // Listed back, the link is the path.
        let ten = (10, vec![wide_neighbours(&[(9, 10)]), prefix]);
        let mut isis = domain(MetricStyle::Wide, &[(7, 9, 10)], vec![nine, ten]);
        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([route("192.0.2.0/24", 40, 7)])
        );
    }

    /// Router 10 is behind routers 9 and 8, and advertises
    /// 192.0.2.0/24: through 9 at 40, through 8 at 80. The adjacency to 9
    /// is lost, and SPF runs before our LSP is rebuilt: the LSP still
    /// lists 9, and 9 still lists us. The route goes through 8 at once.
    /// The path through 9 was the shorter, it had no interface to leave
    /// by, and there was no route until our LSP no longer listed 9.
    #[tokio::test]
    async fn an_adjacency_lost_before_our_lsp_is_rebuilt_is_no_path() {
        let lsps = vec![
            (9, vec![wide_neighbours(&[(0, 10), (10, 10)])]),
            (8, vec![wide_neighbours(&[(0, 50), (10, 10)])]),
            (
                10,
                vec![
                    wide_neighbours(&[(9, 10), (8, 10)]),
                    wide_prefixes(&[("192.0.2.0/24", 20)]),
                ],
            ),
        ];
        let v6 = [(10, "2001:db8::/64", 20)];
        let mut isis = domain(MetricStyle::Wide, &[(7, 9, 10), (8, 8, 50)], lsps);
        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([route("192.0.2.0/24", 40, 7)])
        );
        assert_eq!(
            routes_v6(&mut isis, &v6, false),
            BTreeMap::from([("2001:db8::/64".to_string(), 40)])
        );

        // What `nfsm::nbr_hold_timer_expire` does to a point-to-point
        // link: the adjacency and the neighbour go, the LSP is asked for.
        let link = isis.links.map.get_mut(&7).unwrap();
        *link.state.adj.get_mut(&Level::L2) = None;
        link.state.nbrs.get_mut(&Level::L2).clear();

        assert_eq!(
            routes(&mut isis),
            BTreeMap::from([route("192.0.2.0/24", 80, 8)])
        );
        assert_eq!(
            routes_v6(&mut isis, &v6, false),
            BTreeMap::from([("2001:db8::/64".to_string(), 80)])
        );
    }

    /// A router on wide metrics and one on narrow metrics do not read
    /// each other's neighbours, so neither has a link to the other. Its
    /// IPv6 prefixes each read all the same, TLV 236 having one form:
    /// they were routes, over a link that was no link, with the IPv4
    /// prefixes beside them unreachable. Now neither family is routed,
    /// until one of the two reads both styles.
    #[tokio::test]
    async fn a_neighbour_on_the_other_metric_style_is_not_routed_to_in_ipv6_either() {
        let links = [(7, 9, 10)];
        let v6 = [(9, "2001:db8:9::/64", 20)];
        let narrow = || {
            vec![(
                9,
                vec![neighbours(&[(0, 10)]), internal(&[("192.0.2.0/24", 20)])],
            )]
        };
        let wide = || {
            vec![(
                9,
                vec![
                    wide_neighbours(&[(0, 10)]),
                    wide_prefixes(&[("192.0.2.0/24", 20)]),
                ],
            )]
        };
        let reached = BTreeMap::from([("2001:db8:9::/64".to_string(), 30)]);

        for (ours, theirs, expected) in [
            (MetricStyle::Wide, narrow(), BTreeMap::new()),
            (MetricStyle::Narrow, wide(), BTreeMap::new()),
            (MetricStyle::Wide, wide(), reached.clone()),
            (MetricStyle::Narrow, narrow(), reached.clone()),
            (MetricStyle::Transition, narrow(), reached.clone()),
            (MetricStyle::Transition, wide(), reached.clone()),
        ] {
            let mut isis = domain(ours, &links, theirs);
            assert_eq!(routes_v6(&mut isis, &v6, false), expected, "{ours}");
        }
    }
}

#[cfg(test)]
mod level_flex_algo_tests {
    //! One route for a prefix of a Flexible Algorithm that both levels
    //! reach: the SR-MPLS route the RIB's shadow has, the route to an
    //! SRv6 locator, and the End SID the colour resolver has.
    use std::collections::BTreeMap;

    use tokio::sync::mpsc;

    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::rib::client::{ProtoId, RibClient, RibInbound};

    const P: &str = "10.255.0.2/32";
    const Q: &str = "10.255.0.3/32";
    /// The other router's locator of algorithm 128.
    const LOC: &str = "2001:db8:b128::/48";

    /// A route of an algorithm at `metric` out of interface `ifindex`,
    /// to a prefix with a Prefix-SID of the algorithm.
    fn route(metric: u32, ifindex: u32) -> SpfRoute<V4> {
        let nhop = SpfNexthop::<V4> {
            ifindex,
            adjacency: true,
            sys_id: None,
            backup: None,
        };
        SpfRoute::<V4> {
            metric_excess: 0,
            metric,
            external: false,
            down: false,
            nhops: BTreeMap::from([(format!("10.0.{ifindex}.2").parse().unwrap(), nhop)]),
            sid: Some(17002),
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            backup_as_primary: false,
        }
    }

    fn route6(metric: u32, ifindex: u32) -> SpfRoute<V6> {
        let nhop = SpfNexthop::<V6> {
            ifindex,
            adjacency: true,
            sys_id: None,
            backup: None,
        };
        SpfRoute::<V6> {
            metric_excess: 0,
            metric,
            external: false,
            down: false,
            nhops: BTreeMap::from([(format!("fe80::{ifindex}").parse().unwrap(), nhop)]),
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            backup_as_primary: false,
        }
    }

    type Algos<F> = BTreeMap<u8, PrefixMap<<F as IsisRibFamily>::Prefix, SpfRoute<F>>>;

    /// The tables of a level: the routes of each algorithm.
    fn algos<F: IsisRibFamily>(tables: &[(u8, &[(&str, SpfRoute<F>)])]) -> Algos<F>
    where
        F::Prefix: std::str::FromStr,
        <F::Prefix as std::str::FromStr>::Err: std::fmt::Debug,
    {
        let mut out = Algos::<F>::new();
        for (algo, routes) in tables {
            let table = out.entry(*algo).or_default();
            for (prefix, route) in routes.iter() {
                table.insert(prefix.parse().unwrap(), route.clone());
            }
        }
        out
    }

    fn client() -> (RibClient, mpsc::UnboundedReceiver<RibInbound>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (RibClient::new(tx, ProtoId::from_raw(1)), rx)
    }

    /// One update as the RIB is sent it: installed or withdrawn, the
    /// algorithm, the prefix, and of an installed route what tells the
    /// two levels' routes apart (the metric; the End SID of an export).
    type Sent = (bool, u8, String, String);

    fn add(algo: u8, prefix: &str, what: impl ToString) -> Sent {
        (true, algo, prefix.to_string(), what.to_string())
    }

    fn del(algo: u8, prefix: &str) -> Sent {
        (false, algo, prefix.to_string(), String::new())
    }

    fn sent(rx: &mut mpsc::UnboundedReceiver<RibInbound>) -> Vec<Sent> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|envelope| match envelope.msg {
                rib::Message::FlexAlgoRouteAdd { route } => {
                    Some(add(route.algo, &route.prefix.to_string(), route.metric))
                }
                rib::Message::FlexAlgoRouteDel { algo, prefix } => {
                    Some(del(algo, &prefix.to_string()))
                }
                rib::Message::FlexAlgoSrv6RouteAdd { route } => {
                    Some(add(route.algo, &route.prefix.to_string(), route.end_sid))
                }
                rib::Message::FlexAlgoSrv6RouteDel { algo, prefix } => {
                    Some(del(algo, &prefix.to_string()))
                }
                // A locator route has no algorithm to the RIB: 0 here.
                rib::Message::Ipv6Add { prefix, rib } => Some(add(
                    0,
                    &prefix.to_string(),
                    format!("{:?} {}", rib.rsubtype, rib.metric),
                )),
                rib::Message::Ipv6Del { prefix, .. } => Some(del(0, &prefix.to_string())),
                _ => None,
            })
            .collect()
    }

    /// What the RIB is sent when `level`, with the two levels' SR-MPLS
    /// tables at `l1` and `l2`, computes `next`.
    fn published(
        l1: &[(u8, &[(&str, SpfRoute<V4>)])],
        l2: &[(u8, &[(&str, SpfRoute<V4>)])],
        level: Level,
        next: &[(u8, &[(&str, SpfRoute<V4>)])],
    ) -> Vec<Sent> {
        let (client, mut rx) = client();
        let tables = Levels {
            l1: algos::<V4>(l1),
            l2: algos::<V4>(l2),
        };
        publish_flex_algo(&client, &tables, level, &algos::<V4>(next));
        sent(&mut rx)
    }

    /// The same for the routes to SRv6 locators.
    fn published6(
        l1: &[(u8, &[(&str, SpfRoute<V6>)])],
        l2: &[(u8, &[(&str, SpfRoute<V6>)])],
        level: Level,
        next: &[(u8, &[(&str, SpfRoute<V6>)])],
    ) -> Vec<Sent> {
        let (client, mut rx) = client();
        let tables = Levels {
            l1: algos::<V6>(l1),
            l2: algos::<V6>(l2),
        };
        publish_flex_algo6(&client, &tables, level, &algos::<V6>(next));
        sent(&mut rx)
    }

    type Export = BTreeMap<u8, BTreeMap<IpNet, Ipv6Addr>>;

    /// An export: (algorithm, prefix, the last group of the End SID).
    fn export(entries: &[(u8, &str, u16)]) -> Export {
        let mut out = Export::new();
        for (algo, prefix, node) in entries {
            out.entry(*algo)
                .or_default()
                .insert(prefix.parse().unwrap(), end_sid(*node));
        }
        out
    }

    fn end_sid(node: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0xb128, 0, 0, 0, 0, node)
    }

    /// The same for the colour-steering export.
    fn exported(
        l1: &[(u8, &str, u16)],
        l2: &[(u8, &str, u16)],
        level: Level,
        next: &[(u8, &str, u16)],
    ) -> Vec<Sent> {
        let (client, mut rx) = client();
        let tables = Levels {
            l1: export(l1),
            l2: export(l2),
        };
        publish_flex_algo_srv6(&client, &tables, level, &export(next));
        sent(&mut rx)
    }

    fn in_use(l1: Option<&SpfRoute<V4>>, l2: Option<&SpfRoute<V4>>) -> Option<u32> {
        flex_algo_route_in_use(128, P.parse().unwrap(), l1, l2).map(|route| route.metric)
    }

    /// Level 1's route of the algorithm is the one in use, at any cost,
    /// as level 1's route of the base topology is.
    #[test]
    fn the_level_1_route_of_an_algorithm_is_the_one_in_use() {
        let (l1, l2) = (route(40, 2), route(20, 1));
        assert_eq!(in_use(Some(&l1), Some(&l2)), Some(40));
        assert_eq!(in_use(Some(&l1), None), Some(40));
        assert_eq!(in_use(None, Some(&l2)), Some(20));
        assert_eq!(in_use(None, None), None);

        // The order is the base topology's: a level-1 route to a prefix
        // that came down from level 2 is behind the level-2 route.
        let mut came_down = route(40, 2);
        came_down.down = true;
        assert_eq!(in_use(Some(&came_down), Some(&l2)), Some(20));
        assert_eq!(in_use(Some(&came_down), None), Some(40));
    }

    /// A route with no Prefix-SID of the algorithm has no forwarding
    /// plane in it, and neither has one with no nexthop: the other
    /// level's route is the one in use, whatever the order says.
    #[test]
    fn a_route_that_cannot_forward_in_the_algorithm_is_no_route() {
        let l2 = route(20, 1);
        let mut unlabelled = route(40, 2);
        unlabelled.sid = None;
        assert_eq!(in_use(Some(&unlabelled), Some(&l2)), Some(20));
        assert_eq!(in_use(Some(&unlabelled), None), None);
        let mut came_down = route(40, 2);
        came_down.down = true;
        let mut l2_unlabelled = route(20, 1);
        l2_unlabelled.sid = None;
        assert_eq!(in_use(Some(&came_down), Some(&l2_unlabelled)), Some(40));
        assert_eq!(in_use(None, Some(&l2_unlabelled)), None);

        let mut unreachable = route(40, 2);
        unreachable.nhops.clear();
        assert_eq!(in_use(Some(&unreachable), Some(&l2)), Some(20));
        assert_eq!(in_use(Some(&unreachable), None), None);
    }

    /// The defect: each level sent its own changes, and the RIB's shadow
    /// holds one route for a prefix of an algorithm. A level-2 route that
    /// changed replaced the level-1 route, and one that went took it
    /// away.
    #[test]
    fn level_2_changes_nothing_under_a_level_1_route_of_an_algorithm() {
        let l1: &[(u8, &[_])] = &[(128, &[(P, route(40, 2))])];
        let l2: &[(u8, &[_])] = &[(128, &[(P, route(20, 1))])];
        assert_eq!(
            published(l1, l2, Level::L2, &[(128, &[(P, route(25, 1))])]),
            vec![]
        );
        assert_eq!(published(l1, l2, Level::L2, &[]), vec![]);
        assert_eq!(published(l1, l2, Level::L2, &[(128, &[])]), vec![]);
        assert_eq!(published(l1, &[], Level::L2, l2), vec![]);
    }

    /// The other half: level 1 loses the prefix, and its withdrawal took
    /// away the route level 2 still had.
    #[test]
    fn a_level_that_loses_a_prefix_of_an_algorithm_hands_the_route_over() {
        let l1: &[(u8, &[_])] = &[(128, &[(P, route(40, 2))])];
        let l2: &[(u8, &[_])] = &[(128, &[(P, route(20, 1))])];
        assert_eq!(
            published(l1, l2, Level::L1, &[(128, &[])]),
            vec![add(128, P, 20)]
        );
        // The same when the prefix stays and its Prefix-SID goes, or its
        // last nexthop.
        let mut unlabelled = route(40, 2);
        unlabelled.sid = None;
        assert_eq!(
            published(l1, l2, Level::L1, &[(128, &[(P, unlabelled)])]),
            vec![add(128, P, 20)]
        );
        let mut unreachable = route(40, 2);
        unreachable.nhops.clear();
        assert_eq!(
            published(l1, l2, Level::L1, &[(128, &[(P, unreachable)])]),
            vec![add(128, P, 20)]
        );
    }

    #[test]
    fn a_level_1_route_of_an_algorithm_takes_over_from_the_level_2_route() {
        let l1: &[(u8, &[_])] = &[(128, &[(P, route(40, 2))])];
        let l2: &[(u8, &[_])] = &[(128, &[(P, route(20, 1))])];
        assert_eq!(published(&[], l2, Level::L1, l1), vec![add(128, P, 40)]);
        // And changes as the route in use.
        assert_eq!(
            published(l1, l2, Level::L1, &[(128, &[(P, route(45, 2))])]),
            vec![add(128, P, 45)]
        );
        assert_eq!(
            published(&[], l2, Level::L2, &[(128, &[(P, route(25, 1))])]),
            vec![add(128, P, 25)]
        );
    }

    #[test]
    fn a_route_of_an_algorithm_is_withdrawn_when_neither_level_has_one() {
        let l1: &[(u8, &[_])] = &[(128, &[(P, route(40, 2))])];
        assert_eq!(
            published(l1, &[], Level::L1, &[(128, &[])]),
            vec![del(128, P)]
        );
        assert_eq!(
            published(&[], l1, Level::L2, &[(128, &[])]),
            vec![del(128, P)]
        );
        let mut unlabelled = route(40, 2);
        unlabelled.sid = None;
        assert_eq!(
            published(l1, &[], Level::L1, &[(128, &[(P, unlabelled.clone())])]),
            vec![del(128, P)]
        );
        // The RIB never had a route that could not forward: nothing to
        // withdraw, and nothing to install.
        let never: &[(u8, &[_])] = &[(128, &[(P, unlabelled)])];
        assert_eq!(published(never, &[], Level::L1, &[(128, &[])]), vec![]);
        assert_eq!(published(&[], &[], Level::L1, never), vec![]);
    }

    /// Two levels that have the same route: a hand-over changes nothing
    /// in what the RIB has, and nothing is sent.
    #[test]
    fn the_same_route_of_an_algorithm_at_both_levels_is_sent_once() {
        let both: &[(u8, &[_])] = &[(128, &[(P, route(40, 2))])];
        assert_eq!(published(both, both, Level::L1, &[(128, &[])]), vec![]);
        assert_eq!(published(&[], both, Level::L1, both), vec![]);
    }

    /// An algorithm that left the configuration is in the level's new
    /// tables no longer: the level gives up its routes of that algorithm,
    /// and the other level's are sent where it has them.
    #[test]
    fn an_algorithm_a_level_no_longer_has_gives_up_that_levels_routes() {
        let l1: &[(u8, &[_])] = &[(128, &[(P, route(40, 2))]), (129, &[(Q, route(40, 2))])];
        let l2: &[(u8, &[_])] = &[(128, &[(P, route(20, 1))])];
        let mut gone = published(l1, l2, Level::L1, &[]);
        gone.sort();
        assert_eq!(gone, vec![del(129, Q), add(128, P, 20)]);
        // Level 2's go under level 1's: nothing changes.
        assert_eq!(published(l1, l2, Level::L2, &[]), vec![]);
    }

    /// The algorithms are apart: a prefix of one is not handed to the
    /// route another has to it.
    #[test]
    fn a_route_of_one_algorithm_is_not_the_route_of_another() {
        let l1: &[(u8, &[_])] = &[(128, &[(P, route(40, 2))])];
        let l2: &[(u8, &[_])] = &[(129, &[(P, route(20, 1))])];
        assert_eq!(
            published(l1, l2, Level::L1, &[(128, &[])]),
            vec![del(128, P)]
        );
        assert_eq!(
            published(l1, l2, Level::L2, &[(129, &[])]),
            vec![del(129, P)]
        );
    }

    /// The locator of an algorithm is a plain IPv6 route to the RIB, and
    /// goes the way the routes of the base topology go.
    #[test]
    fn level_2_changes_nothing_under_a_level_1_route_to_a_locator() {
        let l1: &[(u8, &[_])] = &[(128, &[(LOC, route6(30, 2))])];
        let l2: &[(u8, &[_])] = &[(128, &[(LOC, route6(10, 1))])];
        assert_eq!(
            published6(l1, l2, Level::L2, &[(128, &[(LOC, route6(15, 1))])]),
            vec![]
        );
        assert_eq!(published6(l1, l2, Level::L2, &[]), vec![]);
        assert_eq!(published6(l1, &[], Level::L2, l2), vec![]);
    }

    #[test]
    fn a_level_that_loses_a_locator_hands_the_route_to_the_other() {
        let l1: &[(u8, &[_])] = &[(128, &[(LOC, route6(30, 2))])];
        let l2: &[(u8, &[_])] = &[(128, &[(LOC, route6(10, 1))])];
        let level_2s = add(0, LOC, format!("{:?} 10", level_subtype(Level::L2)));
        let level_1s = add(0, LOC, format!("{:?} 30", level_subtype(Level::L1)));
        assert_eq!(
            published6(l1, l2, Level::L1, &[(128, &[])]),
            vec![level_2s.clone()]
        );
        // The algorithm is in the level's new tables no longer.
        assert_eq!(published6(l1, l2, Level::L1, &[]), vec![level_2s]);
        // And level 1 takes the route over again.
        assert_eq!(published6(&[], l2, Level::L1, l1), vec![level_1s]);
    }

    #[test]
    fn a_route_to_a_locator_is_withdrawn_when_neither_level_has_one() {
        let l1: &[(u8, &[_])] = &[(128, &[(LOC, route6(30, 2))])];
        assert_eq!(published6(l1, &[], Level::L1, &[]), vec![del(0, LOC)]);
        assert_eq!(published6(&[], l1, Level::L2, &[]), vec![del(0, LOC)]);
        // A route whose last nexthop went is withdrawn, not left behind.
        let mut unreachable = route6(30, 2);
        unreachable.nhops.clear();
        assert_eq!(
            published6(l1, &[], Level::L1, &[(128, &[(LOC, unreachable)])]),
            vec![del(0, LOC)]
        );
    }

    /// The colour resolver holds one End SID for a prefix of an
    /// algorithm. Level 1's is the one it is given.
    #[test]
    fn level_2_changes_nothing_under_a_level_1_end_sid() {
        let l1 = [(128, P, 1)];
        let l2 = [(128, P, 2)];
        assert_eq!(exported(&l1, &l2, Level::L2, &[(128, P, 3)]), vec![]);
        assert_eq!(exported(&l1, &l2, Level::L2, &[]), vec![]);
        assert_eq!(exported(&l1, &[], Level::L2, &l2), vec![]);
    }

    #[test]
    fn a_level_that_loses_a_prefix_hands_its_end_sid_over() {
        let l1 = [(128, P, 1)];
        let l2 = [(128, P, 2)];
        assert_eq!(
            exported(&l1, &l2, Level::L1, &[]),
            vec![add(128, P, end_sid(2))]
        );
        // Level 1 has it again, and changes it.
        assert_eq!(
            exported(&[], &l2, Level::L1, &l1),
            vec![add(128, P, end_sid(1))]
        );
        assert_eq!(
            exported(&l1, &l2, Level::L1, &[(128, P, 3)]),
            vec![add(128, P, end_sid(3))]
        );
        assert_eq!(
            exported(&[], &l2, Level::L2, &[(128, P, 3)]),
            vec![add(128, P, end_sid(3))]
        );
        // The same router at both levels: the End SID does not change.
        assert_eq!(exported(&l1, &l1, Level::L1, &[]), vec![]);
        assert_eq!(exported(&[], &l1, Level::L1, &l1), vec![]);
    }

    #[test]
    fn an_end_sid_is_withdrawn_when_neither_level_has_one() {
        let l1 = [(128, P, 1), (129, Q, 1)];
        assert_eq!(
            exported(&l1, &[], Level::L1, &[(129, Q, 1)]),
            vec![del(128, P)]
        );
        assert_eq!(
            exported(&[], &l1, Level::L2, &[(128, P, 1)]),
            vec![del(129, Q)]
        );
        // The algorithms are apart here too.
        assert_eq!(
            exported(&[(128, P, 1)], &[(129, P, 2)], Level::L1, &[]),
            vec![del(128, P)]
        );
    }

    /// `is-type level-2-only` on a router with Flexible Algorithms: the
    /// level-1 SPF has no root and gives up all level 1 has, and what
    /// level 2 has of it is in the RIB from then on.
    #[tokio::test]
    async fn a_level_that_goes_leaves_the_other_levels_algorithm_routes() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        isis.rib_flex_algo = Levels {
            l1: algos::<V4>(&[(128, &[(P, route(40, 2)), (Q, route(40, 2))])]),
            l2: algos::<V4>(&[(128, &[(P, route(20, 1))])]),
        };
        isis.rib6_flex_algo = Levels {
            l1: algos::<V6>(&[(128, &[(LOC, route6(30, 2))])]),
            l2: algos::<V6>(&[(128, &[(LOC, route6(10, 1))])]),
        };
        isis.flex_algo_srv6_export = Levels {
            l1: export(&[(128, P, 1)]),
            l2: export(&[(128, P, 2)]),
        };
        isis.spf_result.l1 = Some(BTreeMap::from([(1, spf::Path::new(1))]));

        isis.process_msg(crate::isis::Message::SpfCalc(Level::L1));

        assert!(isis.rib_flex_algo.l1.is_empty());
        assert!(isis.rib6_flex_algo.l1.is_empty());
        assert!(isis.flex_algo_srv6_export.l1.is_empty());
        assert_eq!(
            isis.rib_flex_algo.l2,
            algos::<V4>(&[(128, &[(P, route(20, 1))])])
        );
        let mut gone = sent(&mut rx);
        gone.sort();
        assert_eq!(
            gone,
            vec![
                del(128, Q),
                add(0, LOC, format!("{:?} 10", level_subtype(Level::L2))),
                add(128, P, 20),
                add(128, P, end_sid(2)),
            ]
        );
    }
}

#[cfg(test)]
mod level_preference_tests {
    //! One route for a prefix both levels reach: the order of RFC 5302
    //! section 3.2 and RFC 5308 section 5, what the RIB is sent when one
    //! level's table changes, and a level that has no root.
    use std::collections::{BTreeMap, BTreeSet};

    use isis_packet::prefix::{Ipv4ControlInfo, Ipv6ControlInfo};
    use tokio::sync::mpsc;

    use super::metric_style_tests::{domain, neighbours, wide_neighbours};
    use super::*;
    use crate::isis::config::MetricStyle;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::lsdb::rebuild_reach_v4;
    use crate::rib::client::{ProtoId, RibClient, RibInbound};
    use crate::spf::SpfOpt;

    const P: &str = "10.255.0.2/32";
    const P6: &str = "2001:db8::2/128";

    fn sys(n: u8) -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, n],
        }
    }

    /// A route at `metric` out of interface `ifindex`.
    fn route(metric: u32, ifindex: u32) -> SpfRoute<V4> {
        let nhop = SpfNexthop::<V4> {
            ifindex,
            adjacency: true,
            sys_id: None,
            backup: None,
        };
        SpfRoute::<V4> {
            metric_excess: 0,
            metric,
            external: false,
            down: false,
            nhops: BTreeMap::from([(format!("10.0.{ifindex}.2").parse().unwrap(), nhop)]),
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            backup_as_primary: false,
        }
    }

    fn route6(metric: u32, ifindex: u32) -> SpfRoute<V6> {
        let nhop = SpfNexthop::<V6> {
            ifindex,
            adjacency: true,
            sys_id: None,
            backup: None,
        };
        SpfRoute::<V6> {
            metric_excess: 0,
            metric,
            external: false,
            down: false,
            nhops: BTreeMap::from([(format!("fe80::{ifindex}").parse().unwrap(), nhop)]),
            sid: None,
            prefix_sid: None,
            no_php: false,
            dest_vertex: None,
            backup_as_primary: false,
        }
    }

    fn table(routes: &[(&str, SpfRoute<V4>)]) -> PrefixMap<Ipv4Net, SpfRoute<V4>> {
        let mut table = PrefixMap::new();
        for (prefix, route) in routes {
            table.insert(prefix.parse().unwrap(), route.clone());
        }
        table
    }

    /// One route update as the RIB is sent it: installed or withdrawn,
    /// the prefix, the level the route is of, its metric.
    type Sent = (bool, String, RibSubType, u32);

    fn add(prefix: &str, level: Level, metric: u32) -> Sent {
        (true, prefix.to_string(), level_subtype(level), metric)
    }

    fn del(prefix: &str, level: Level, metric: u32) -> Sent {
        (false, prefix.to_string(), level_subtype(level), metric)
    }

    fn sent(rx: &mut mpsc::UnboundedReceiver<RibInbound>) -> Vec<Sent> {
        std::iter::from_fn(|| rx.try_recv().ok())
            .filter_map(|envelope| match envelope.msg {
                rib::Message::Ipv4Add { prefix, rib } => {
                    Some((true, prefix.to_string(), rib.rsubtype, rib.metric))
                }
                rib::Message::Ipv4Del { prefix, rib } => {
                    Some((false, prefix.to_string(), rib.rsubtype, rib.metric))
                }
                rib::Message::Ipv6Add { prefix, rib } => {
                    Some((true, prefix.to_string(), rib.rsubtype, rib.metric))
                }
                rib::Message::Ipv6Del { prefix, rib } => {
                    Some((false, prefix.to_string(), rib.rsubtype, rib.metric))
                }
                _ => None,
            })
            .collect()
    }

    /// What the RIB is sent when `level`'s table becomes `next`, the two
    /// levels having had `l1` and `l2`.
    fn published(
        l1: &[(&str, SpfRoute<V4>)],
        l2: &[(&str, SpfRoute<V4>)],
        level: Level,
        next: &[(&str, SpfRoute<V4>)],
    ) -> Vec<Sent> {
        let tables = Levels {
            l1: table(l1),
            l2: table(l2),
        };
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = RibClient::new(tx, ProtoId::from_raw(1));
        publish_routes::<V4>(&client, &tables, level, &table(next));
        sent(&mut rx)
    }

    /// The classes of RFC 5302 section 3.2, best first, each at a lower
    /// cost than the one before it: the cost changes nothing. The two
    /// level-2 classes that came down are RFC 5308's.
    #[test]
    fn where_a_prefix_was_learned_counts_before_what_it_costs() {
        let class = |level, external, down, metric| {
            let mut route = route(metric, 1);
            route.external = external;
            route.down = down;
            route.preference(level)
        };
        let best_first = [
            class(Level::L1, false, false, 800),
            class(Level::L2, false, false, 700),
            class(Level::L2, false, true, 600),
            class(Level::L1, false, true, 500),
            class(Level::L1, true, false, 400),
            class(Level::L2, true, false, 300),
            class(Level::L2, true, true, 200),
            class(Level::L1, true, true, 100),
        ];
        for pair in best_first.windows(2) {
            assert!(pair[0] < pair[1], "{:?} before {:?}", pair[0], pair[1]);
        }
        // Between two of a class, the cheaper.
        assert!(class(Level::L2, false, false, 10) < class(Level::L2, false, false, 11));
        assert_eq!(
            class(Level::L1, true, true, 10),
            class(Level::L1, true, true, 10)
        );
    }

    #[test]
    fn the_level_1_route_is_the_one_in_use_at_any_cost() {
        let (l1, l2) = (route(40, 2), route(20, 1));
        assert_eq!(route_in_use(Some(&l1), Some(&l2)), Some((Level::L1, &l1)));
        assert_eq!(route_in_use(Some(&l1), None), Some((Level::L1, &l1)));
        assert_eq!(route_in_use(None, Some(&l2)), Some((Level::L2, &l2)));
        assert_eq!(route_in_use::<V4>(None, None), None);
    }

    /// A prefix another router took from level 2 into level 1 is no way
    /// back up: the level-2 route is used while there is one.
    #[test]
    fn a_level_1_route_that_came_down_loses_to_the_level_2_route() {
        let mut l1 = route(10, 2);
        l1.down = true;
        let l2 = route(200, 1);
        assert_eq!(route_in_use(Some(&l1), Some(&l2)), Some((Level::L2, &l2)));
        assert_eq!(route_in_use(Some(&l1), None), Some((Level::L1, &l1)));
    }

    #[test]
    fn an_external_metric_loses_to_the_other_levels_internal_one() {
        let mut l1 = route(70, 2);
        l1.external = true;
        let l2 = route(200, 1);
        assert_eq!(route_in_use(Some(&l1), Some(&l2)), Some((Level::L2, &l2)));
        // Both external: level 1 again.
        let mut l2 = l2;
        l2.external = true;
        assert_eq!(route_in_use(Some(&l1), Some(&l2)), Some((Level::L1, &l1)));
    }

    #[test]
    fn a_route_with_no_nexthop_is_no_route() {
        let mut l1 = route(40, 2);
        l1.nhops.clear();
        let l2 = route(20, 1);
        assert_eq!(route_in_use(Some(&l1), Some(&l2)), Some((Level::L2, &l2)));
        assert_eq!(route_in_use(Some(&l1), None), None);
        let mut l2 = l2;
        l2.nhops.clear();
        assert_eq!(route_in_use(Some(&l1), Some(&l2)), None);
    }

    /// The defect: each level sent its own changes, and the RIB keeps one
    /// IS-IS route for a prefix. A level-2 route that changed replaced the
    /// level-1 route, and a level-2 route that went took it away.
    #[test]
    fn level_2_changes_nothing_under_a_level_1_route() {
        let l1 = [(P, route(40, 2))];
        let l2 = [(P, route(20, 1))];
        // Its route changes.
        assert_eq!(published(&l1, &l2, Level::L2, &[(P, route(25, 1))]), vec![]);
        // Its route goes.
        assert_eq!(published(&l1, &l2, Level::L2, &[]), vec![]);
        // Its route comes.
        assert_eq!(published(&l1, &[], Level::L2, &l2), vec![]);
    }

    /// The other half: level 1 loses the prefix, and its withdrawal took
    /// away the route level 2 still had. The level-2 route is sent in its
    /// place.
    #[test]
    fn a_level_that_loses_a_prefix_hands_the_route_to_the_other() {
        let l1 = [(P, route(40, 2))];
        let l2 = [(P, route(20, 1))];
        assert_eq!(
            published(&l1, &l2, Level::L1, &[]),
            vec![add(P, Level::L2, 20)]
        );
        // The same for a route left with no nexthop.
        let mut unusable = route(40, 2);
        unusable.nhops.clear();
        assert_eq!(
            published(&l1, &l2, Level::L1, &[(P, unusable)]),
            vec![add(P, Level::L2, 20)]
        );
    }

    /// The bit is all that changes in the level-1 route: it is the route
    /// in use no longer.
    #[test]
    fn a_level_1_route_found_to_have_come_down_hands_over() {
        let l1 = [(P, route(40, 2))];
        let l2 = [(P, route(20, 1))];
        let mut came_down = route(40, 2);
        came_down.down = true;
        assert_eq!(
            published(&l1, &l2, Level::L1, &[(P, came_down.clone())]),
            vec![add(P, Level::L2, 20)]
        );
        // And back.
        assert_eq!(
            published(&[(P, came_down)], &l2, Level::L1, &l1),
            vec![add(P, Level::L1, 40)]
        );
    }

    #[test]
    fn the_route_is_withdrawn_when_neither_level_has_one() {
        let l1 = [(P, route(40, 2))];
        assert_eq!(
            published(&l1, &[], Level::L1, &[]),
            vec![del(P, Level::L1, 40)]
        );
        let l2 = [(P, route(20, 1))];
        assert_eq!(
            published(&[], &l2, Level::L2, &[]),
            vec![del(P, Level::L2, 20)]
        );
        // A route that never had a nexthop was never sent.
        let mut unusable = route(40, 2);
        unusable.nhops.clear();
        assert_eq!(published(&[(P, unusable)], &[], Level::L1, &[]), vec![]);
    }

    #[test]
    fn a_level_1_route_takes_over_from_the_level_2_route() {
        let l1 = [(P, route(40, 2))];
        let l2 = [(P, route(20, 1))];
        assert_eq!(
            published(&[], &l2, Level::L1, &l1),
            vec![add(P, Level::L1, 40)]
        );
    }

    #[test]
    fn the_route_in_use_is_sent_again_when_it_changes() {
        let l1 = [(P, route(40, 2))];
        let l2 = [(P, route(20, 1))];
        assert_eq!(
            published(&l1, &l2, Level::L1, &[(P, route(50, 2))]),
            vec![add(P, Level::L1, 50)]
        );
        assert_eq!(
            published(&[], &l2, Level::L2, &[(P, route(25, 1))]),
            vec![add(P, Level::L2, 25)]
        );
        // And not when it is the same.
        assert_eq!(published(&l1, &l2, Level::L1, &l1), vec![]);
    }

    #[test]
    fn a_prefix_one_level_reaches_is_sent_as_before() {
        let other = "10.255.0.3/32";
        assert_eq!(
            published(&[], &[], Level::L2, &[(P, route(20, 1))]),
            vec![add(P, Level::L2, 20)]
        );
        assert_eq!(
            published(
                &[(P, route(40, 2)), (other, route(30, 2))],
                &[],
                Level::L1,
                &[(other, route(35, 2))]
            ),
            vec![del(P, Level::L1, 40), add(other, Level::L1, 35)]
        );
    }

    #[test]
    fn ipv6_routes_are_chosen_the_same_way() {
        let prefix: Ipv6Net = P6.parse().unwrap();
        let mut tables = Levels {
            l1: PrefixMap::new(),
            l2: PrefixMap::new(),
        };
        tables.l1.insert(prefix, route6(40, 2));
        tables.l2.insert(prefix, route6(20, 1));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = RibClient::new(tx, ProtoId::from_raw(1));

        let mut changed = PrefixMap::new();
        changed.insert(prefix, route6(25, 1));
        publish_routes::<V6>(&client, &tables, Level::L2, &changed);
        assert_eq!(sent(&mut rx), vec![]);

        publish_routes::<V6>(&client, &tables, Level::L1, &PrefixMap::new());
        assert_eq!(sent(&mut rx), vec![add(P6, Level::L2, 20)]);
    }

    /// The up/down bit as each family reads it: IPv4 at level 1 alone
    /// (RFC 5302 section 3.3 has it ignored in a level-2 LSP), IPv6 at
    /// both levels (RFC 5308 section 5 ranks a level-2 prefix that came
    /// down).
    #[test]
    fn the_bit_is_read_where_the_family_has_a_place_for_it() {
        let v4 = |down| {
            ReachV4::from(IsisTlvExtIpReachEntry {
                metric: 10,
                flags: Ipv4ControlInfo::new().with_distribution(down),
                prefix: "192.0.2.0/24".parse().unwrap(),
                subs: Vec::new(),
            })
        };
        assert!(V4::entry_down(Level::L1, &v4(true)));
        assert!(!V4::entry_down(Level::L1, &v4(false)));
        assert!(!V4::entry_down(Level::L2, &v4(true)));

        let v6 = |down| IsisTlvIpv6ReachEntry {
            metric: 10,
            flags: Ipv6ControlInfo::new().with_dist_up(down),
            prefix: "2001:db8::/64".parse().unwrap(),
            subs: Vec::new(),
        };
        assert!(V6::entry_down(Level::L1, &v6(true)));
        assert!(V6::entry_down(Level::L2, &v6(true)));
        assert!(!V6::entry_down(Level::L1, &v6(false)));
        assert!(!V6::entry_down(Level::L2, &v6(false)));
    }

    /// A TLV 135 entry, with the up/down bit as `down`.
    fn wide_prefix(prefix: &str, metric: u32, down: bool) -> IsisTlv {
        IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: vec![IsisTlvExtIpReachEntry {
                metric,
                flags: Ipv4ControlInfo::new().with_distribution(down),
                prefix: prefix.parse().unwrap(),
                subs: Vec::new(),
            }],
        })
    }

    /// The domain `domain` builds is one of level 2. This is the same one
    /// at level 1.
    fn at_level_1(mut isis: Isis) -> Isis {
        let lsdb = &mut isis.lsdb;
        std::mem::swap(&mut lsdb.l1, &mut lsdb.l2);
        for link in isis.links.map.values_mut() {
            let adj = &mut link.state.adj;
            std::mem::swap(&mut adj.l1, &mut adj.l2);
            let nbrs = &mut link.state.nbrs;
            std::mem::swap(&mut nbrs.l1, &mut nbrs.l2);
        }
        rebuild_reach_v4(&mut isis.top(), Level::L1);
        rebuild_reach_v4(&mut isis.top(), Level::L2);
        isis
    }

    /// The IPv4 routes of `level`: prefix to (metric, came down, the
    /// interfaces it leaves through).
    fn routes(isis: &mut Isis, level: Level) -> BTreeMap<String, (u32, bool, Vec<u32>)> {
        let mut top = isis.top();
        let (graph, source, _) = graph(&mut top, level);
        let source = source.expect("our router");
        let tree = crate::spf::spf(&graph, source, &SpfOpt::full_path());
        let rib = build_rib_from_spf::<V4>(
            &mut top,
            level,
            source,
            &tree,
            &BTreeMap::new(),
            &BTreeSet::new(),
            false,
        );
        rib.iter()
            .map(|(prefix, route)| {
                let ifindexes = route.nhops.values().map(|nhop| nhop.ifindex).collect();
                (prefix.to_string(), (route.metric, route.down, ifindexes))
            })
            .collect()
    }

    /// Router 8 (interface 7) has the prefix at 100, router 9 (interface
    /// 6) at 1 with the up/down bit: it took the prefix from level 2.
    fn two_origins(came_down_alone: bool) -> Vec<(u8, Vec<IsisTlv>)> {
        let mut eight = vec![wide_neighbours(&[(0, 10)])];
        if !came_down_alone {
            eight.push(wide_prefix("192.0.2.0/24", 100, false));
        }
        let nine = vec![
            wide_neighbours(&[(0, 10)]),
            wide_prefix("192.0.2.0/24", 1, true),
        ];
        vec![(8, eight), (9, nine)]
    }

    const LINKS: [(u32, u8, u8); 2] = [(7, 8, 10), (6, 9, 10)];

    /// Inside level 1 as between the levels: the route to a prefix that
    /// came down is used only when there is no other.
    #[tokio::test]
    async fn at_level_1_a_prefix_that_came_down_loses_at_any_cost() {
        let mut isis = at_level_1(domain(MetricStyle::Wide, &LINKS, two_origins(false)));
        assert_eq!(
            routes(&mut isis, Level::L1),
            BTreeMap::from([("192.0.2.0/24".to_string(), (110, false, vec![7]))])
        );

        let mut isis = at_level_1(domain(MetricStyle::Wide, &LINKS, two_origins(true)));
        assert_eq!(
            routes(&mut isis, Level::L1),
            BTreeMap::from([("192.0.2.0/24".to_string(), (11, true, vec![6]))])
        );
    }

    /// The old-style TLVs carry the bit too.
    #[tokio::test]
    async fn at_level_1_an_old_style_prefix_that_came_down_loses_as_well() {
        let old_style = |prefix: &str, metric: u8, down: bool| {
            let mut entry = IsisTlvIpReachEntry::new(prefix.parse().unwrap(), metric);
            entry.down = down;
            IsisTlv::IpIntReach(IsisTlvIpIntReach {
                entries: vec![entry],
            })
        };
        let lsps = vec![
            (
                8,
                vec![neighbours(&[(0, 10)]), old_style("192.0.2.0/24", 50, false)],
            ),
            (
                9,
                vec![neighbours(&[(0, 10)]), old_style("192.0.2.0/24", 1, true)],
            ),
        ];
        let mut isis = at_level_1(domain(MetricStyle::Narrow, &LINKS, lsps));
        assert_eq!(
            routes(&mut isis, Level::L1),
            BTreeMap::from([("192.0.2.0/24".to_string(), (60, false, vec![7]))])
        );
    }

    /// RFC 5302 section 3.3: the bit says nothing in a level-2 LSP. The
    /// cheaper route is used, and it is no route that came down.
    #[tokio::test]
    async fn at_level_2_the_bit_of_an_ipv4_prefix_is_ignored() {
        let mut isis = domain(MetricStyle::Wide, &LINKS, two_origins(false));
        assert_eq!(
            routes(&mut isis, Level::L2),
            BTreeMap::from([("192.0.2.0/24".to_string(), (11, false, vec![6]))])
        );
    }

    /// RFC 5308 section 5: a level-2 prefix that came down is behind one
    /// that did not.
    #[tokio::test]
    async fn at_level_2_an_ipv6_prefix_that_came_down_loses_at_any_cost() {
        let mut isis = domain(
            MetricStyle::Wide,
            &LINKS,
            vec![
                (8, vec![wide_neighbours(&[(0, 10)])]),
                (9, vec![wide_neighbours(&[(0, 10)])]),
            ],
        );
        let entry = |metric, down| IsisTlvIpv6ReachEntry {
            metric,
            flags: Ipv6ControlInfo::new().with_dist_up(down),
            prefix: "2001:db8::/64".parse().unwrap(),
            subs: Vec::new(),
        };
        let reach = isis.reach_map_v6.get_mut(&Level::L2);
        reach.insert(sys(8), vec![entry(100, false)]);
        reach.insert(sys(9), vec![entry(1, true)]);
        for (ifindex, link) in isis.links.map.iter_mut() {
            for nbr in link.state.nbrs.get_mut(&Level::L2).values_mut() {
                nbr.addr6l.push(format!("fe80::{ifindex}").parse().unwrap());
            }
        }
        let mut top = isis.top();
        let (graph, source, _) = graph(&mut top, Level::L2);
        let source = source.expect("our router");
        let tree = crate::spf::spf(&graph, source, &SpfOpt::full_path());
        let rib = build_rib_from_spf::<V6>(
            &mut top,
            Level::L2,
            source,
            &tree,
            &BTreeMap::new(),
            &BTreeSet::new(),
            false,
        );
        let routes: Vec<_> = rib
            .iter()
            .map(|(prefix, route)| {
                let ifindexes: Vec<u32> = route.nhops.values().map(|nhop| nhop.ifindex).collect();
                (prefix.to_string(), route.metric, route.down, ifindexes)
            })
            .collect();
        assert_eq!(
            routes,
            vec![("2001:db8::/64".to_string(), 110, false, vec![7])]
        );
    }

    /// The tree of a run that reached one router.
    fn a_tree() -> BTreeMap<usize, spf::Path> {
        BTreeMap::from([(1, spf::Path::new(1))])
    }

    /// An instance with no LSP of its own, the RIB messages it sends, and
    /// what an earlier run left: `P` at both levels, `10.255.0.3/32` at
    /// level 1 alone, and `P6` at both.
    fn left_by_an_earlier_run() -> (Isis, mpsc::UnboundedReceiver<RibInbound>) {
        let mut isis = fresh_isis();
        let (tx, rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        isis.rib.l1 = table(&[(P, route(40, 2)), ("10.255.0.3/32", route(30, 2))]);
        isis.rib.l2 = table(&[(P, route(20, 1))]);
        isis.rib_v6.l1.insert(P6.parse().unwrap(), route6(40, 2));
        isis.rib_v6.l2.insert(P6.parse().unwrap(), route6(20, 1));
        isis.spf_result.l1 = Some(a_tree());
        isis.spf_result.l2 = Some(a_tree());
        (isis, rx)
    }

    /// `is-type level-2-only` purges the router's level-1 LSP, and the
    /// level-1 SPF that follows has no root. It returned at that point:
    /// the level-1 table stayed, and with level 1 first its routes would
    /// be the ones in use for good.
    #[tokio::test]
    async fn an_spf_with_no_root_gives_up_what_the_level_had() {
        let (mut isis, mut rx) = left_by_an_earlier_run();
        // The trees it left as well, and when it ran: `show isis route`
        // lists a level that has a tree, `show isis spf` its last run.
        isis.tilfa_result.l1 = Some(BTreeMap::new());
        isis.mt2_spf_result.l1 = Some(a_tree());
        isis.mt2_graph.l1 = Some(spf::Graph::new());
        let ran = Instant::now();
        isis.spf_last.l1 = Some(ran);
        isis.spf_duration.l1 = Some(Duration::from_micros(250));
        isis.process_msg(Message::SpfCalc(Level::L1));

        assert!(isis.rib.l1.iter().next().is_none());
        assert!(isis.rib_v6.l1.iter().next().is_none());
        assert_eq!(isis.rib.l2.iter().count(), 1);
        assert_eq!(isis.rib_v6.l2.iter().count(), 1);
        assert!(isis.spf_result.l1.is_none());
        assert!(isis.tilfa_result.l1.is_none());
        assert!(isis.mt2_spf_result.l1.is_none());
        assert!(isis.mt2_graph.l1.is_none());
        assert_eq!(isis.spf_last.l1, Some(ran));
        assert_eq!(isis.spf_duration.l1, Some(Duration::from_micros(250)));
        assert_eq!(
            sent(&mut rx),
            vec![
                add(P, Level::L2, 20),
                del("10.255.0.3/32", Level::L1, 30),
                add(P6, Level::L2, 20),
            ]
        );

        // Level 2 goes as well: nothing is left.
        isis.process_msg(Message::SpfCalc(Level::L2));
        assert!(isis.rib.l2.iter().next().is_none());
        assert_eq!(
            sent(&mut rx),
            vec![del(P, Level::L2, 20), del(P6, Level::L2, 20)]
        );
    }

    /// A level-2 router is asked for a level-1 SPF by more than one
    /// configuration change. It has no root there and never had a result:
    /// nothing is sent, and `show isis spf` goes on saying the level never
    /// ran.
    #[tokio::test]
    async fn a_level_that_never_ran_has_nothing_to_give_up() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        isis.process_msg(Message::SpfCalc(Level::L1));
        assert!(rx.try_recv().is_err());
        assert!(isis.spf_last.l1.is_none());
        assert!(isis.spf_duration.l1.is_none());

        // And a level that gave its results up is not asked twice.
        isis.spf_result.l1 = Some(a_tree());
        isis.process_msg(Message::SpfCalc(Level::L1));
        assert!(rx.try_recv().is_ok());
        let _ = sent(&mut rx);
        isis.process_msg(Message::SpfCalc(Level::L1));
        assert!(rx.try_recv().is_err());
    }

    /// The labels and the routes of an algorithm go with the level's
    /// routes.
    #[tokio::test]
    async fn an_spf_with_no_root_gives_up_labels_and_algorithm_routes() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        isis.config.sr_mpls_enabled = true;
        let via = route(40, 2);
        isis.ilm.l1.insert(
            15000,
            SpfIlm {
                nhops: via.nhops.clone(),
                ilm_type: IlmType::Adjacency(0),
                no_php: false,
                fec: None,
                external: false,
                down: false,
            },
        );
        let mut labelled = via.clone();
        labelled.sid = Some(16128);
        isis.rib_flex_algo.l1.insert(128, table(&[(P, labelled)]));
        isis.spf_result.l1 = Some(a_tree());

        isis.process_msg(Message::SpfCalc(Level::L1));

        assert!(isis.ilm.l1.is_empty());
        assert!(isis.rib_flex_algo.l1.is_empty());
        let mut gone = Vec::new();
        while let Ok(envelope) = rx.try_recv() {
            match envelope.msg {
                rib::Message::IlmDel { label, .. } => gone.push(format!("label {label}")),
                rib::Message::FlexAlgoRouteDel { algo, prefix } => {
                    gone.push(format!("algorithm {algo} {prefix}"))
                }
                rib::Message::IlmAdd { .. } | rib::Message::FlexAlgoRouteAdd { .. } => {
                    panic!("nothing is installed")
                }
                _ => {}
            }
        }
        gone.sort();
        assert_eq!(
            gone,
            vec![format!("algorithm 128 {P}"), "label 15000".to_string()]
        );
    }

    /// What the RIB is sent comes from both tables, each level's own table
    /// stays what that level computed: `show isis route` lists both.
    #[tokio::test]
    async fn each_level_keeps_its_own_table() {
        let (mut isis, mut rx) = left_by_an_earlier_run();
        let p6: Ipv6Net = P6.parse().unwrap();
        let mut next6 = PrefixMap::new();
        next6.insert(p6, route6(25, 1));
        publish_native_routes(
            &mut isis.top(),
            Level::L2,
            table(&[(P, route(25, 1))]),
            next6,
        );
        assert_eq!(sent(&mut rx), vec![]);
        assert_eq!(isis.rib.l2.get(&P.parse().unwrap()).unwrap().metric, 25);
        assert_eq!(isis.rib.l1.get(&P.parse().unwrap()).unwrap().metric, 40);
        assert_eq!(isis.rib_v6.l2.get(&p6).unwrap().metric, 25);
        assert_eq!(isis.rib_v6.l1.get(&p6).unwrap().metric, 40);
    }
}

#[cfg(test)]
mod level_label_tests {
    //! One entry for a label both levels have: which of the two it is,
    //! and what the RIB is sent when one level's label table changes.
    use std::collections::BTreeMap;

    use tokio::sync::mpsc;

    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::rib::client::{ProtoId, RibClient, RibInbound};

    /// The label of the Prefix-SID of `10.255.0.2/32`.
    const SID: u32 = 16002;

    fn nexthops(ifindex: u32) -> BTreeMap<Ipv4Addr, SpfNexthop<V4>> {
        BTreeMap::from([(
            Ipv4Addr::new(10, 0, ifindex as u8, 2),
            SpfNexthop::<V4> {
                ifindex,
                adjacency: true,
                sys_id: None,
                backup: None,
            },
        )])
    }

    /// The entry of a Prefix-SID whose route leaves by `ifindex`.
    fn entry(ifindex: u32) -> SpfIlm {
        SpfIlm {
            nhops: nexthops(ifindex),
            ilm_type: IlmType::Node(2),
            no_php: false,
            fec: Some(SidFec {
                algo: 0,
                prefix: "10.255.0.2/32".parse().unwrap(),
            }),
            external: false,
            down: false,
        }
    }

    fn table(entries: &[(u32, SpfIlm)]) -> BTreeMap<u32, SpfIlm> {
        entries.iter().cloned().collect()
    }

    /// (installed or withdrawn, label, the interface it leaves by).
    type Sent = (bool, u32, Option<u32>);

    fn add(label: u32, ifindex: u32) -> Sent {
        (true, label, Some(ifindex))
    }

    fn del(label: u32, ifindex: u32) -> Sent {
        (false, label, Some(ifindex))
    }

    fn sent(rx: &mut mpsc::UnboundedReceiver<RibInbound>) -> Vec<Sent> {
        let mut out = Vec::new();
        while let Ok(envelope) = rx.try_recv() {
            let (installed, label, ilm) = match envelope.msg {
                rib::Message::IlmAdd { label, ilm } => (true, label, ilm),
                rib::Message::IlmDel { label, ilm } => (false, label, ilm),
                _ => continue,
            };
            let ifindex = match &ilm.nexthop {
                rib::Nexthop::Uni(uni) => uni.ifindex_origin,
                _ => None,
            };
            out.push((installed, label, ifindex));
        }
        out
    }

    /// What the RIB is sent when `level`, with the two tables at `l1` and
    /// `l2`, computes `next`.
    fn published(
        l1: &[(u32, SpfIlm)],
        l2: &[(u32, SpfIlm)],
        level: Level,
        next: &[(u32, SpfIlm)],
    ) -> Vec<Sent> {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let client = RibClient::new(tx, ProtoId::from_raw(1));
        let tables = Levels {
            l1: table(l1),
            l2: table(l2),
        };
        publish_ilm(&client, &tables, level, &table(next));
        sent(&mut rx)
    }

    fn in_use(l1: Option<&SpfIlm>, l2: Option<&SpfIlm>) -> Option<u32> {
        ilm_in_use(l1, l2).and_then(|ilm| ilm.nhops.values().next().map(|nhop| nhop.ifindex))
    }

    /// Level 1's entry is the one in use, as level 1's route is.
    #[test]
    fn the_level_1_entry_is_the_one_in_use() {
        let (l1, l2) = (entry(2), entry(1));
        assert_eq!(in_use(Some(&l1), Some(&l2)), Some(2));
        assert_eq!(in_use(Some(&l1), None), Some(2));
        assert_eq!(in_use(None, Some(&l2)), Some(1));
        assert_eq!(in_use(None, None), None);
    }

    /// The label follows the route. A level-1 route to a prefix that came
    /// down from level 2 loses to the level-2 route, and so does its
    /// label; a route of the external metric type loses to one of the
    /// internal type at the other level, and so does its label.
    #[test]
    fn the_entry_in_use_is_the_one_of_the_route_in_use() {
        let l2 = entry(1);
        let mut came_down = entry(2);
        came_down.down = true;
        assert_eq!(in_use(Some(&came_down), Some(&l2)), Some(1));

        let mut external = entry(2);
        external.external = true;
        assert_eq!(in_use(Some(&external), Some(&l2)), Some(1));
        let mut l2_external = entry(1);
        l2_external.external = true;
        assert_eq!(in_use(Some(&external), Some(&l2_external)), Some(2));
        assert_eq!(in_use(Some(&entry(2)), Some(&l2_external)), Some(2));

        // At level 2 a prefix that came down is behind level 1's alone.
        let mut l2_down = entry(1);
        l2_down.down = true;
        assert_eq!(in_use(Some(&entry(2)), Some(&l2_down)), Some(2));
        assert_eq!(in_use(Some(&came_down), Some(&l2_down)), Some(1));
    }

    #[test]
    fn an_entry_with_no_nexthop_is_no_entry() {
        let mut empty = entry(2);
        empty.nhops.clear();
        assert_eq!(in_use(Some(&empty), Some(&entry(1))), Some(1));
        assert_eq!(in_use(Some(&entry(2)), Some(&empty)), Some(2));
        assert!(ilm_in_use(Some(&empty), None).is_none());
        assert!(ilm_in_use(None, Some(&empty)).is_none());
        assert!(ilm_in_use(Some(&empty), Some(&empty)).is_none());
        // Not even to an entry that would lose to it with a nexthop.
        let mut came_down = entry(2);
        came_down.down = true;
        assert_eq!(in_use(Some(&came_down), Some(&empty)), Some(2));
        // And the RIB is sent none.
        let emptied = [(SID, empty)];
        assert_eq!(published(&[], &[], Level::L1, &emptied), vec![]);
        assert_eq!(published(&[], &[], Level::L2, &emptied), vec![]);
    }

    /// A label's entry is built from the route it follows, and takes what
    /// decides between the levels from it.
    #[test]
    fn an_entry_has_what_decides_of_its_route() {
        let mut ilm = BTreeMap::new();
        let mut rib = PrefixMap::<Ipv4Net, SpfRoute<V4>>::new();
        for (prefix, sid, external, down) in [
            ("10.255.0.2/32", 16002, false, false),
            ("10.255.0.3/32", 16003, true, false),
            ("10.255.0.4/32", 16004, false, true),
        ] {
            rib.insert(
                prefix.parse().unwrap(),
                SpfRoute::<V4> {
                    metric_excess: 0,
                    metric: 40,
                    nhops: nexthops(2),
                    sid: Some(sid),
                    prefix_sid: None,
                    no_php: false,
                    dest_vertex: None,
                    backup_as_primary: false,
                    external,
                    down,
                },
            );
        }
        mpls_route(&rib, 0, &mut ilm, None);
        let decides = |label: u32| {
            ilm.get(&label)
                .map(|entry: &SpfIlm| (entry.external, entry.down))
        };
        assert_eq!(decides(16002), Some((false, false)));
        assert_eq!(decides(16003), Some((true, false)));
        assert_eq!(decides(16004), Some((false, true)));
    }

    /// The defect: each level sent its own changes. Level 2's entry
    /// replaced level 1's when level 2 changed last.
    #[test]
    fn level_2_changes_nothing_under_a_level_1_entry() {
        let l1 = [(SID, entry(2))];
        assert_eq!(published(&l1, &[], Level::L2, &[(SID, entry(1))]), vec![]);
        assert_eq!(
            published(&l1, &[(SID, entry(1))], Level::L2, &[(SID, entry(3))]),
            vec![]
        );
        assert_eq!(published(&l1, &[(SID, entry(1))], Level::L2, &[]), vec![]);
    }

    /// The other half: a level that lost the label withdrew the entry,
    /// and the other level, whose table had not changed, did not send
    /// its own.
    #[test]
    fn a_level_that_loses_a_label_hands_the_entry_to_the_other() {
        let (l1, l2) = ([(SID, entry(2))], [(SID, entry(1))]);
        assert_eq!(published(&l1, &l2, Level::L1, &[]), vec![add(SID, 1)]);

        let mut empty = entry(2);
        empty.nhops.clear();
        assert_eq!(
            published(&l1, &l2, Level::L1, &[(SID, empty)]),
            vec![add(SID, 1)]
        );
    }

    /// Both levels leave by the same link: the entry does not change
    /// with the level it is from, and nothing is sent.
    #[test]
    fn the_same_entry_at_both_levels_is_sent_once() {
        let both = [(SID, entry(2))];
        assert_eq!(published(&both, &both, Level::L1, &[]), vec![]);
        assert_eq!(published(&[], &both, Level::L1, &both), vec![]);
        // And what decides between the levels is not what the RIB has.
        let mut came_down = entry(2);
        came_down.down = true;
        assert_eq!(
            published(&both, &both, Level::L1, &[(SID, came_down.clone())]),
            vec![]
        );
        assert_eq!(
            published(&both, &[], Level::L1, &[(SID, came_down)]),
            vec![]
        );
    }

    #[test]
    fn the_entry_is_withdrawn_when_neither_level_has_one() {
        let l1 = [(SID, entry(2))];
        assert_eq!(published(&l1, &[], Level::L1, &[]), vec![del(SID, 2)]);
        assert_eq!(published(&[], &l1, Level::L2, &[]), vec![del(SID, 2)]);

        // A label whose last nexthop went first, then the entry.
        let mut empty = entry(2);
        empty.nhops.clear();
        let emptied = [(SID, empty)];
        assert_eq!(published(&l1, &[], Level::L1, &emptied), vec![del(SID, 2)]);
        assert_eq!(published(&emptied, &[], Level::L1, &[]), vec![]);
    }

    #[test]
    fn a_level_1_entry_takes_over_from_the_level_2_entry() {
        let l2 = [(SID, entry(1))];
        assert_eq!(
            published(&[], &l2, Level::L1, &[(SID, entry(2))]),
            vec![add(SID, 2)]
        );
    }

    #[test]
    fn the_entry_in_use_is_sent_again_when_it_changes() {
        let l2 = [(SID, entry(1))];
        assert_eq!(
            published(&[(SID, entry(2))], &l2, Level::L1, &[(SID, entry(3))]),
            vec![add(SID, 3)]
        );
        assert_eq!(
            published(&[], &l2, Level::L2, &[(SID, entry(3))]),
            vec![add(SID, 3)]
        );
        // The route it follows is found to have come down: level 2's.
        let mut came_down = entry(2);
        came_down.down = true;
        assert_eq!(
            published(&[(SID, entry(2))], &l2, Level::L1, &[(SID, came_down)]),
            vec![add(SID, 1)]
        );
    }

    /// Each level's table stays what that level computed, and the label
    /// of an adjacency, which one level has, goes when that level does.
    /// `is-type level-2-only` on a router with Segment Routing: the
    /// level-1 SPF has no root and gives up level 1's labels, and the
    /// Prefix-SID label level 2 has as well stays in the RIB, with level
    /// 2's nexthop.
    #[tokio::test]
    async fn a_level_that_goes_leaves_the_other_levels_labels() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        isis.config.sr_mpls_enabled = true;
        let adjacency = SpfIlm {
            ilm_type: IlmType::Adjacency(1),
            fec: None,
            ..entry(2)
        };
        isis.ilm.l1 = table(&[(SID, entry(2)), (15001, adjacency)]);
        isis.ilm.l2 = table(&[(SID, entry(1))]);
        isis.spf_result.l1 = Some(BTreeMap::from([(1, spf::Path::new(1))]));

        isis.process_msg(crate::isis::Message::SpfCalc(Level::L1));

        assert!(isis.ilm.l1.is_empty());
        assert_eq!(isis.ilm.l2, table(&[(SID, entry(1))]));
        let mut gone = sent(&mut rx);
        gone.sort();
        assert_eq!(gone, vec![del(15001, 2), add(SID, 1)]);
    }

    /// A Prefix-SID that moved keeps its old label for a minute, in the
    /// table of the level that saw it move. When that minute is up the
    /// level gives the old label up, and the RIB keeps the entry the other
    /// level still has for it.
    #[tokio::test(start_paused = true)]
    async fn a_held_label_that_runs_out_leaves_the_other_levels_entry() {
        let mut isis = fresh_isis();
        let (tx, mut rx) = mpsc::unbounded_channel();
        isis.ctx.rib = RibClient::new(tx, ProtoId::from_raw(1));
        let moved = 18002;
        // Level 1 saw the Prefix-SID move to another label and holds the
        // old one; level 2 has the old one still.
        let mut next = table(&[(moved, entry(2))]);
        isis.ilm_hold.l1.apply(
            &table(&[(SID, entry(2))]),
            &mut next,
            tokio::time::Instant::now(),
        );
        assert!(next.contains_key(&SID));
        isis.ilm.l1 = next;
        isis.ilm.l2 = table(&[(SID, entry(1))]);

        tokio::time::advance(crate::spf::ilm_hold::SID_MOVE_HOLD + Duration::from_secs(1)).await;
        ilm_hold_expire(&mut isis);

        assert_eq!(isis.ilm.l1, table(&[(moved, entry(2))]));
        assert_eq!(sent(&mut rx), vec![add(SID, 1)]);
    }
}

#[cfg(test)]
#[path = "tests/overload_routes.rs"]
mod overload_routes;

#[cfg(test)]
mod adjacency_ilm_tests {
    //! The Adjacency-SID labels, from the router's own LSP to the label
    //! table: each label leaves by its own adjacency.
    use super::metric_style_tests::{domain, sys};
    use super::*;
    use crate::isis::config::MetricStyle;
    use crate::isis::lsdb::Lsa;
    use isis_packet::neigh::IsisSubAdjSid;

    /// Our router has two point-to-point links to router 9, by interfaces
    /// 1 and 2, and an Adjacency-SID for each: 15001 and 15002. Its own
    /// LSP lists router 9 twice, each entry with its link's label, as
    /// `lsp.rs` builds it. Each label is installed by its own link and
    /// only by it: resolved by system ID, both labels went out of both
    /// interfaces.
    #[tokio::test]
    async fn an_adjacency_sid_leaves_by_its_own_link_only() {
        let mut isis = domain(MetricStyle::Wide, &[(1, 9, 10), (2, 9, 10)], vec![]);
        let labels = [(1u32, 15001u32), (2, 15002)];
        let mut entries = Vec::new();
        for (ifindex, label) in labels {
            let link = isis.links.map.get_mut(&ifindex).unwrap();
            let nbr = link
                .state
                .nbrs
                .get_mut(&Level::L2)
                .get_mut(&sys(9))
                .unwrap();
            for addr in nbr.addr4.values_mut() {
                addr.label = Some(label);
            }
            entries.push(IsisTlvExtIsReachEntry {
                neighbor_id: IsisNeighborId::from_sys_id(&sys(9), 0),
                metric: 10,
                subs: vec![neigh::IsisSubTlv::AdjSid(IsisSubAdjSid {
                    flags: AdjSidFlags::lan_adj_flag_ipv4(),
                    weight: 0,
                    sid: SidLabelValue::Label(label),
                })],
            });
        }
        let own = IsisLsp {
            lsp_id: IsisLspId::new(sys(0), 0, 0),
            hold_time: 1200,
            tlvs: vec![IsisTlv::ExtIsReach(IsisTlvExtIsReach { entries })],
            ..Default::default()
        };
        let mut lsa = Lsa::new(own);
        lsa.originated = true;
        isis.lsdb
            .get_mut(&Level::L2)
            .map
            .insert(lsa.lsp.lsp_id, lsa);

        let mut top = isis.top();
        let (_, _, sids) = graph(&mut top, Level::L2);
        assert_eq!(sids.len(), 2, "both labels are read from our LSP");
        let ilm = build_adjacency_ilm(&mut top, Level::L2, &sids);

        for (ifindex, label) in labels {
            let entry = ilm.get(&label).expect("the label is installed");
            let out: Vec<(Ipv4Addr, u32)> =
                entry.nhops.iter().map(|(a, n)| (*a, n.ifindex)).collect();
            assert_eq!(
                out,
                vec![(Ipv4Addr::new(10, 0, ifindex as u8, 2), ifindex)],
                "label {label} leaves by interface {ifindex} only"
            );
        }
    }
}

#[cfg(test)]
#[path = "tests/rfc9350_flex_algo_topologies.rs"]
mod rfc9350_flex_algo_topologies_tests;

#[cfg(test)]
#[path = "tests/config_change_keeps_routes.rs"]
mod config_change_keeps_routes_tests;
