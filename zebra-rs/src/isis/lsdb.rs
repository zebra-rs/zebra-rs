use std::collections::btree_map::{Iter, Values};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use ipnet::Ipv4Net;
use isis_packet::*;

use crate::{isis_database_trace, isis_event_trace};

use crate::context::Timer;
use crate::isis::{
    Message,
    srmpls::{IsisLabelMap, LabelBlock, LabelConfig},
};

use super::config::{MetricStyle, MtId};
use super::graph::{ReachMapV4, ReachMapV6, ReachTopology};
use super::hostname::Hostname;
use super::inst::MsgSender;
use super::link::LinkTop;
use super::{
    Level, LspFlood,
    ifsm::has_level,
    inst::IsisTop,
    link::Afi,
    lsp::{lsp_emit, lsp_flood},
    rib::{spf_schedule, spf_schedule_top},
};

#[derive(Default)]
pub struct Lsdb {
    pub map: BTreeMap<IsisLspId, Lsa>,
    pub adj: BTreeMap<u32, LspFlood>,
}

/// ISO 10589 §7.3.16.4 ZeroAgeLifetime. A purged LSP (Remaining
/// Lifetime == 0) must stay in the LSDB for this long before being
/// evicted, so the SRM/SSN machinery has time to flood it to peers
/// and acknowledge it. Arming `hold_timer` for `hold_time == 0`
/// directly would otherwise evict the entry before `srm_advertise`
/// could read its bytes.
const ZERO_AGE_LIFETIME: u16 = 60;

/// Number of seconds the LSDB should hold an entry whose
/// Remaining Lifetime came across the wire as 0. Returns the
/// ZeroAgeLifetime safety window so the LSP survives long enough
/// to reach peers; otherwise returns the value untouched.
fn hold_timer_secs(hold_time: u16) -> u16 {
    if hold_time == 0 {
        ZERO_AGE_LIFETIME
    } else {
        hold_time
    }
}

/// How recent a version of an LSP is: what tells which of two versions
/// of one LSP is the newer.
///
/// That is the sequence number, and of two versions with the same
/// sequence number the one that has no Remaining Lifetime left, a purge
/// (ISO 10589 7.3.16.3, 7.3.16.4). A router that purges an LSP it is not
/// the source of, because the lifetime of its copy has run out, cannot
/// give it a new sequence number, and there are routers that purge their
/// own LSPs the same way: the purge has the sequence number of the LSP
/// it purges, and is the newer of the two.
///
/// The sequence number alone used to be compared. A purge with the
/// sequence number of the LSP held was read as that LSP arriving again:
/// it was acknowledged, not stored and not sent on, and the LSP stayed
/// until its own lifetime ran out, up to twenty minutes later. A purge
/// of one of this router's own LSPs was read the same way, and the LSP
/// was not originated again before its next refresh.
///
/// The fields are in the order they are compared in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Recency {
    pub seq_number: u32,
    purge: bool,
}

impl Recency {
    /// Of an LSP, as it is received or as the database holds it. An LSP
    /// leaves the database when its lifetime runs out, so one that is
    /// held with a lifetime has some of it left.
    pub fn of(lsp: &IsisLsp) -> Self {
        Self {
            seq_number: lsp.seq_number,
            purge: lsp.hold_time == 0,
        }
    }

    /// Of an LSP as a sequence numbers PDU lists it.
    pub fn of_entry(entry: &IsisLspEntry) -> Self {
        Self {
            seq_number: entry.seq_number,
            purge: entry.hold_time == 0,
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum LsdbEvent {
    RefreshTimerExpire,
    HoldTimerExpire,
}

pub struct Lsa {
    pub lsp: IsisLsp,
    pub originated: bool,
    pub hold_timer: Option<Timer>,
    pub refresh_timer: Option<Timer>,
    pub ifindex: u32,
    pub bytes: Vec<u8>,
    // When this entry was inserted via the receive path. None for
    // self-originated LSPs and as the pre-fill on fresh entries.
    // Used by `insert_lsp` to enforce min-lsp-arrival-time, when one
    // is configured.
    pub last_received: Option<Instant>,
}

impl Lsa {
    pub fn new(lsp: IsisLsp) -> Self {
        Self {
            lsp,
            originated: false,
            hold_timer: None,
            refresh_timer: None,
            ifindex: 0,
            bytes: vec![],
            last_received: None,
        }
    }

    /// The Remaining Lifetime this LSP has now: what it is sent with.
    ///
    /// A purge has none. Its timer runs all the same, for the minute a
    /// purge is kept so that it reaches every neighbour
    /// (`ZERO_AGE_LIFETIME`): that is how long the purge is held here,
    /// not how long the LSP has to live.
    ///
    /// The seconds left on that timer used to go out as the lifetime of
    /// the purge: 59, 58, 50. The router it was sent to was given an LSP
    /// with a minute to live, not a purge. Where the purge had a
    /// sequence number of its own, that LSP still took the place of the
    /// one purged. Where it had the sequence number of the LSP it
    /// purges, the next router held that sequence number already and
    /// kept its LSP: the purge went one router far. And it was sent
    /// again at every CSNP, for as long as it was kept, the two routers
    /// never agreeing on what they held.
    ///
    /// Any other LSP has what is left on its timer, which was started
    /// with the lifetime the LSP arrived or was originated with.
    pub fn remaining_lifetime(&self) -> u16 {
        if self.lsp.hold_time == 0 {
            return 0;
        }
        self.hold_timer.as_ref().map_or(0, |timer| timer.rem_sec()) as u16
    }
}

impl Lsdb {
    pub fn get(&self, key: &IsisLspId) -> Option<&Lsa> {
        self.map.get(key)
    }

    pub fn remove(&mut self, key: &IsisLspId) -> Option<Lsa> {
        self.map.remove(key)
    }

    pub fn values(&self) -> Values<'_, IsisLspId, Lsa> {
        self.map.values()
    }

    pub fn iter(&self) -> Iter<'_, IsisLspId, Lsa> {
        self.map.iter()
    }

    /// The LSPs that have lifetime left: what the routes are computed
    /// from, and everything else that is read out of what an LSP says
    /// (ISO 10589 7.2.5).
    ///
    /// An LSP with no Remaining Lifetime is a purge. It is kept for a
    /// minute so that it reaches every neighbour, and it says one thing:
    /// that the LSP is gone. The purge this router makes is a header and
    /// nothing else (`expire_lsp`). One that a neighbour sends may still
    /// have every TLV of the LSP it purges: FRR sends an LSP whose
    /// lifetime runs out there as it held it.
    ///
    /// Those TLVs were read for as long as the purge was kept. The
    /// neighbours, the prefixes and the name of a router that was gone
    /// stayed for a minute after the purge said so, and the routes
    /// through it with them.
    ///
    /// `iter` and `get` are for what handles the LSPs themselves:
    /// flooding, the sequence numbers PDUs, the timers, and the commands
    /// that list the database.
    pub fn live(&self) -> impl Iterator<Item = (&IsisLspId, &Lsa)> {
        self.map.iter().filter(|(_, lsa)| lsa.lsp.hold_time != 0)
    }

    /// The LSP `key`, when it has lifetime left.
    pub fn live_get(&self, key: &IsisLspId) -> Option<&Lsa> {
        self.map.get(key).filter(|lsa| lsa.lsp.hold_time != 0)
    }
}

fn lsdb_timer(tx: &MsgSender, level: Level, key: IsisLspId, tick: u16, ev: LsdbEvent) -> Timer {
    let tx = tx.clone();
    Timer::once(tick.into(), move || {
        let tx = tx.clone();
        let msg = Message::Lsdb(ev, level, key);
        async move {
            let _ = tx.send(msg);
        }
    })
}

fn refresh_timer(tx: &MsgSender, level: Level, key: IsisLspId, refresh_time: u16) -> Timer {
    let ev = LsdbEvent::RefreshTimerExpire;
    lsdb_timer(tx, level, key, refresh_time, ev)
}

fn hold_timer(tx: &MsgSender, level: Level, key: IsisLspId, hold_time: u16) -> Timer {
    let ev = LsdbEvent::HoldTimerExpire;
    lsdb_timer(tx, level, key, hold_time, ev)
}

pub fn lsp_cap_view<'a>(tlv: &'a IsisTlvRouterCap) -> LspCapView<'a> {
    let mut view = LspCapView::default();
    for sub in &tlv.subs {
        match &sub {
            cap::IsisSubTlv::SegmentRoutingCap(cap) => {
                view.cap = Some(cap);
            }
            cap::IsisSubTlv::SegmentRoutingAlgo(algo) => {
                view.algo = Some(algo);
            }
            cap::IsisSubTlv::SegmentRoutingLB(lb) => {
                view.lb = Some(lb);
            }
            cap::IsisSubTlv::NodeMaxSidDepth(sid_depth) => {
                view.sid_depth = Some(sid_depth);
            }
            cap::IsisSubTlv::Srv6(srv6) => {
                view.srv6 = Some(srv6);
            }
            cap::IsisSubTlv::FlexAlgoDef(fad) => {
                view.fads.push(fad);
            }
            cap::IsisSubTlv::AreaLeader(_) => {
                // Not surfaced in the view yet; the Area Proxy leader
                // election reads it directly from the LSDB.
            }
            cap::IsisSubTlv::Unknown(_) => {
                // Simpply ignore unknown sub tlv.
            }
        }
    }
    view
}

#[derive(Default)]
pub struct LspCapView<'a> {
    pub cap: Option<&'a IsisSubSegmentRoutingCap>,
    pub algo: Option<&'a IsisSubSegmentRoutingAlgo>,
    pub lb: Option<&'a IsisSubSegmentRoutingLB>,
    pub sid_depth: Option<&'a IsisSubNodeMaxSidDepth>,
    pub srv6: Option<&'a IsisSubSrv6>,
    /// Flex-Algorithm Definitions (RFC 9350 §5.1) advertised by this
    /// peer. One entry per FAD sub-TLV; multiple FADs for distinct
    /// algorithms are allowed in a single Router Capability TLV.
    pub fads: Vec<&'a IsisSubFlexAlgoDef>,
}

/// D-flag of an SRv6 Locator TLV entry: the up/down bit of RFC 5305
/// §4.1 (RFC 9352 §7.1).
const SRV6_LOCATOR_D_FLAG: u8 = 0x80;

/// RFC 9352 §5: exact IPv6 prefix reachability takes precedence
/// over the locator TLV. An excluded copy cannot mask a usable copy
/// from another fragment. None means to use the locator's own metric.
pub(super) fn locator_prefix_metric(
    entries: &[IsisTlvIpv6ReachEntry],
    locator: &Srv6Locator,
) -> Option<u32> {
    let prefix = locator.locator.trunc();
    entries
        .iter()
        .filter(|e| e.prefix.trunc() == prefix)
        .map(|e| e.metric)
        .min()
}

/// Adds the algorithm-0 locators of a peer's SRv6 Locator TLVs, each
/// paired with its TLV's MTID, to the peer's IPv6 prefixes of that
/// topology: `v6` (TLV 236, MTID 0) or `mt2_v6` (TLV 237, MTID 2), with
/// the locator's metric and up/down bit (RFC 9352 §5, §7.1). A prefix a
/// Prefix Reachability entry already carries keeps that entry, and a
/// locator of any other MTID is left out.
fn add_locator_reach(
    locators: Vec<(u16, &Srv6Locator)>,
    end_sids: &mut super::srv6::Srv6EndSids,
    v6: &mut Vec<IsisTlvIpv6ReachEntry>,
    mt2_v6: &mut Vec<IsisTlvIpv6ReachEntry>,
) {
    // Choose the best TLV 27 copy across all fragments before learning
    // any SIDs. A different copy may carry the End SID for that prefix.
    let mut best = BTreeMap::new();
    for &(mtid, locator) in &locators {
        if matches!(mtid, 0 | 2) {
            let winner = best
                .entry((mtid, locator.locator.trunc()))
                .or_insert(locator);
            if locator.metric < winner.metric {
                *winner = locator;
            }
        }
    }
    let mut usable = BTreeSet::new();
    for ((mtid, prefix), locator) in best {
        let entries = if mtid == 0 { &mut *v6 } else { &mut *mt2_v6 };
        // Explicit TLV 236/237 reachability always takes precedence,
        // including when every explicit copy is excluded.
        let explicit = locator_prefix_metric(entries, locator);
        if explicit.unwrap_or(locator.metric) > super::graph::MAX_PATH_METRIC {
            continue;
        }
        usable.insert((mtid, prefix));
        if explicit.is_some() {
            continue;
        }
        entries.push(IsisTlvIpv6ReachEntry {
            metric: locator.metric,
            flags: prefix::Ipv6ControlInfo::new()
                .with_dist_up(locator.flags & SRV6_LOCATOR_D_FLAG != 0),
            prefix,
            subs: Vec::new(),
        });
    }
    for (mtid, locator) in locators {
        if usable.contains(&(mtid, locator.locator.trunc())) {
            end_sids.learn(mtid, locator_end_sid(locator));
        } else if mtid == 0 {
            end_sids.excluded_base.extend(locator_end_sid(locator));
        }
    }
}

/// The node End SID of one SRv6 Locator TLV entry: the first End SID
/// sub-TLV whose SID lies inside `locator.locator`, with its behavior and
/// SID Structure (the TI-LFA / NEXT-C-SID encoder needs both). An End SID
/// outside the locator is skipped, as RFC 9352 §7.2 requires: "SRv6 End
/// SIDs that are not allocated from the associated locator MUST be
/// ignored."
fn locator_end_sid(locator: &Srv6Locator) -> Option<super::srv6::Srv6EndSidInfo> {
    locator.subs.iter().find_map(|sub| {
        let prefix::IsisSubTlv::Srv6EndSid(es) = sub else {
            return None;
        };
        if !locator.locator.contains(&es.sid) {
            return None;
        }
        let structure = es.sub2s.iter().find_map(|s2| {
            if let isis_packet::IsisSub2Tlv::SidStructure(st) = s2 {
                Some(st.clone())
            } else {
                None
            }
        });
        Some(super::srv6::Srv6EndSidInfo {
            sid: es.sid,
            behavior: es.behavior,
            structure,
        })
    })
}

/// References to every per-sys-id map that depends on TLV content
/// inside a peer's LSP. Bundled here so `rebuild_sys_state` can be
/// called from both the receive path (`LinkTop`) and the hold-expire
/// path (`IsisTop`) without a 7-positional-arg signature.
pub(super) struct SysStateRefs<'a> {
    pub hostname: &'a mut Hostname,
    pub label_map: &'a mut IsisLabelMap,
    pub reach_v4: &'a mut ReachMapV4,
    /// The metric style `reach_v4` is read under: which of TLV 135 and
    /// the old-style TLVs 128 and 130 a router's IPv4 prefixes are taken
    /// from. A change of style rebuilds every router's.
    pub metric_style: MetricStyle,
    pub reach_v6: &'a mut ReachMapV6,
    pub mt_membership: &'a mut BTreeMap<IsisSysId, BTreeSet<MtId>>,
    pub mt2_reach_v6: &'a mut ReachMapV6,
    pub srv6_end_map: &'a mut BTreeMap<IsisSysId, super::srv6::Srv6EndSids>,
    /// Per-peer Flex-Algorithm Definition store. Outer key is peer
    /// sys-id, inner key is the FAD's `flex_algorithm` field
    /// (128..=255). RFC 9350 §5.1 places FADs inside Router
    /// Capability TLV 242, which is a fragment-0-only TLV, so the
    /// rebuild only inspects fragment 0 for FAD content.
    pub peer_fad: &'a mut BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>>,

    /// Per-peer per-algorithm Prefix-SIDs keyed by (algo, prefix).
    /// Populated from Ext IP-Reach (TLV 135) sub-TLVs with
    /// Algorithm in 128..=255 (RFC 9350 §7). Union across
    /// fragments.
    pub peer_algo_sid: &'a mut BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>>,

    /// Per-peer SR algorithm participation sets. Populated from the
    /// SR-Algorithms sub-TLV (RFC 8667 §3.2, sub-TLV 19) inside Router
    /// Capability TLV 242 — fragment-0-only, like the FAD store.
    /// Consumers (per-algo SPF gating, `show isis flex-algo`) read
    /// this instead of re-walking the LSDB; missing entry means the
    /// peer is not a candidate for any non-default algo.
    pub peer_algos: &'a mut BTreeMap<IsisSysId, BTreeSet<u8>>,

    /// Per-peer per-Flexible-Algorithm SRv6 locators keyed by algo
    /// (128..=255). Populated from SRv6 Locator TLV 27 sub-locators
    /// whose Algorithm field is a Flex-Algo id (RFC 9352 §7.1). Union
    /// across fragments.
    pub peer_algo_srv6: &'a mut BTreeMap<IsisSysId, BTreeMap<u8, super::srv6::Srv6AlgoLocs>>,
}

/// Recompute the per-sys-id consumer maps from the union of every
/// fragment currently in the LSDB for `sys_id` at this level.
///
/// IS-IS lets a router originate up to 256 LSP fragments per node
/// identity (LSP Number = 0..=255 in the LSPID). Fragment 0 is the
/// anchor for scalar/per-node TLVs (hostname, Router Capability,
/// MT capability); fragments 1..=255 may carry additional
/// distributable TLVs (TLV 135 / 236 / MT-IPv6 reach, SRv6 locators).
/// A single-LSP "overwrite the map on each receive" strategy
/// corrupts state the moment a peer fragments — the second fragment
/// lacking hostname or MT capability would clobber what fragment 0
/// installed, and reach maps would lose entries from prior fragments.
/// This rebuild scans every fragment from `sys_id` and applies the
/// per-TLV rule:
///
///   - hostname, SR capability, MT capability → fragment 0 only.
///     Missing fragment 0 (or fragment 0 lacking the TLV) clears
///     the corresponding scalar map entry.
///   - TLV 135 (ExtIpReach), TLV 236 (Ipv6Reach), TLV 237
///     (MtIpv6Reach mt=2) → union across all fragments. The IPv4
///     prefixes are the ones the metric style reads: TLV 135, the
///     old-style TLVs 128 and 130, or both (`graph::reach_v4`).
///   - SRv6 End SID → first encountered across all fragments.
///
/// Skipped when `sys_id` is the local origin: self-originated maps
/// are managed by `lsp_generate` with the `originate=true` flag on
/// the hostname entry, and we don't want a peer-state rebuild to
/// trample it.
pub(super) fn rebuild_sys_state(
    lsdb_level: &Lsdb,
    self_sys_id: &IsisSysId,
    sys_id: &IsisSysId,
    s: SysStateRefs<'_>,
) {
    if sys_id == self_sys_id {
        return;
    }

    // Pull non-pseudonode fragments for this sys_id, sorted by
    // fragment number so the "first SRv6 End SID wins" rule has
    // deterministic ordering.
    let mut frags: Vec<&IsisLsp> = lsdb_level
        .live()
        .filter(|(id, _)| id.sys_id() == *sys_id && !id.is_pseudo())
        .map(|(_, lsa)| &lsa.lsp)
        .collect();
    frags.sort_by_key(|l| l.lsp_id.fragment_id());

    if frags.is_empty() {
        s.hostname.remove(sys_id);
        s.label_map.remove(sys_id);
        s.reach_v4.remove(sys_id);
        s.reach_v6.remove(sys_id);
        s.mt_membership.remove(sys_id);
        s.mt2_reach_v6.remove(sys_id);
        s.srv6_end_map.remove(sys_id);
        s.peer_fad.remove(sys_id);
        s.peer_algo_sid.remove(sys_id);
        s.peer_algos.remove(sys_id);
        s.peer_algo_srv6.remove(sys_id);
        return;
    }

    let frag0 = frags.iter().find(|f| f.lsp_id.fragment_id() == 0).copied();

    // --- Scalar (fragment 0 only) -----------------------------------
    // Hostname.
    let frag0_hostname = frag0.and_then(|f| {
        f.tlvs.iter().find_map(|t| match t {
            IsisTlv::Hostname(h) => Some(h),
            _ => None,
        })
    });
    if let Some(h) = frag0_hostname {
        s.hostname.insert(*sys_id, h.hostname.clone());
    } else {
        s.hostname.remove(sys_id);
    }

    // SR capability → label_map.
    let frag0_cap = frag0.and_then(|f| {
        f.tlvs.iter().find_map(|t| match t {
            IsisTlv::RouterCap(c) => Some(c),
            _ => None,
        })
    });
    let mut label_inserted = false;
    if let Some(cap_tlv) = frag0_cap {
        let cap_view = lsp_cap_view(cap_tlv);
        if let Some(cap) = cap_view.cap
            && let SidLabelTlv::Label(start) = cap.sid_label
        {
            let mut label_config = LabelConfig {
                global: LabelBlock::new(start, cap.range),
                local: None,
            };
            if let Some(lb) = cap_view.lb
                && let SidLabelTlv::Label(local_start) = lb.sid_label
            {
                label_config.local = Some(LabelBlock::new(local_start, lb.range));
            }
            s.label_map.insert(*sys_id, label_config);
            label_inserted = true;
        }
    }
    if !label_inserted {
        s.label_map.remove(sys_id);
    }

    // MT capability.
    let mut mt_set: BTreeSet<MtId> = BTreeSet::new();
    if let Some(f0) = frag0 {
        for tlv in &f0.tlvs {
            if let IsisTlv::MultiTopology(mt_tlv) = tlv {
                for entry in &mt_tlv.entries {
                    if let Some(id) = mt_id_from_wire(entry.id()) {
                        mt_set.insert(id);
                    }
                }
            }
        }
    }
    if mt_set.is_empty() {
        s.mt_membership.remove(sys_id);
    } else {
        s.mt_membership.insert(*sys_id, mt_set);
    }

    // Flex-Algorithm Definitions (RFC 9350 §5.1). "The IS-IS FAD sub-TLV
    // MAY be advertised in an LSP of any number", and a router may split
    // one algorithm's definition over several FAD sub-TLVs, so every
    // Router Capability TLV in every fragment counts. `merge_fads` applies
    // §6: invalid sub-TLVs ignored, the first occurrence of each
    // constraint in the lowest-numbered LSP used.
    //
    // A purged fragment (lifetime 0) withdraws its definitions, whatever
    // it still carries: it is not among `frags`.
    let fads = frags.iter().flat_map(|f| {
        f.tlvs.iter().flat_map(|t| match t {
            IsisTlv::RouterCap(cap) => lsp_cap_view(cap).fads,
            _ => Vec::new(),
        })
    });
    let fad_map = super::flex_algo::merge_fads(fads);
    if fad_map.is_empty() {
        s.peer_fad.remove(sys_id);
    } else {
        s.peer_fad.insert(*sys_id, fad_map);
    }

    // SR algorithm participation (RFC 8667 §3.2, sub-TLV 19). Like
    // FADs, this lives inside Router Capability TLV 242 — fragment-0-
    // only. The wire enum maps to a byte via `Algo::to_byte()`; we
    // store the byte form so consumers can compare against per-algo
    // computation requests without round-tripping through the enum.
    let mut algo_set: BTreeSet<u8> = BTreeSet::new();
    if let Some(cap_tlv) = frag0_cap
        && let Some(algo_tlv) = lsp_cap_view(cap_tlv).algo
    {
        for a in &algo_tlv.algo {
            algo_set.insert(a.to_byte());
        }
    }
    if algo_set.is_empty() {
        s.peer_algos.remove(sys_id);
    } else {
        s.peer_algos.insert(*sys_id, algo_set);
    }

    // Per-algorithm Prefix-SIDs from peer Ext IP-Reach (TLV 135)
    // entries (RFC 8667 §2.1 + RFC 9350 §7). One entry per
    // (peer, algo, prefix); for the same key across fragments,
    // last-wins via BTreeMap::insert.
    let mut algo_sids: BTreeMap<(u8, ipnet::Ipv4Net), SidLabelValue> = BTreeMap::new();
    for f in &frags {
        for tlv in &f.tlvs {
            if let IsisTlv::ExtIpReach(t) = tlv {
                for entry in &t.entries {
                    for (algo, sid) in super::flex_algo::parse_per_algo_prefix_sids(entry) {
                        algo_sids.insert((algo, entry.prefix), sid);
                    }
                }
            }
        }
    }
    if algo_sids.is_empty() {
        s.peer_algo_sid.remove(sys_id);
    } else {
        s.peer_algo_sid.insert(*sys_id, algo_sids);
    }

    // --- Distributable (union across fragments) ---------------------
    let v4_entries = super::graph::reach_v4(s.metric_style, frags.iter().copied());
    let mut v6_entries: Vec<IsisTlvIpv6ReachEntry> = Vec::new();
    let mut mt2_v6_entries: Vec<IsisTlvIpv6ReachEntry> = Vec::new();
    let mut end_sids = super::srv6::Srv6EndSids::default();
    let mut algo_srv6: BTreeMap<u8, super::srv6::Srv6AlgoLocs> = BTreeMap::new();
    let mut algo0_locators: Vec<(u16, &Srv6Locator)> = Vec::new();

    for f in &frags {
        for tlv in &f.tlvs {
            match tlv {
                IsisTlv::Ipv6Reach(t) => v6_entries.extend(t.entries.iter().cloned()),
                IsisTlv::MtIpv6Reach(t) if t.mt.id() == 2 => {
                    mt2_v6_entries.extend(t.entries.iter().cloned());
                }
                IsisTlv::Srv6(t) => {
                    for locator in &t.locators {
                        let mtid = t.flags.mtid();
                        match locator.algo {
                            Algo::Spf => {
                                algo0_locators.push((mtid, locator));
                            }
                            Algo::FlexAlgo(n) => {
                                if let Some(topology) = ReachTopology::from_mtid(mtid) {
                                    algo_srv6
                                        .entry(n)
                                        .or_default()
                                        .get_mut(topology)
                                        .learn(locator.locator, locator_end_sid(locator));
                                }
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
    }

    add_locator_reach(
        algo0_locators,
        &mut end_sids,
        &mut v6_entries,
        &mut mt2_v6_entries,
    );

    if v4_entries.is_empty() {
        s.reach_v4.remove(sys_id);
    } else {
        s.reach_v4.insert(*sys_id, v4_entries);
    }
    if v6_entries.is_empty() {
        s.reach_v6.remove(sys_id);
    } else {
        s.reach_v6.insert(*sys_id, v6_entries);
    }
    if mt2_v6_entries.is_empty() {
        s.mt2_reach_v6.remove(sys_id);
    } else {
        s.mt2_reach_v6.insert(*sys_id, mt2_v6_entries);
    }
    if end_sids.is_empty() {
        s.srv6_end_map.remove(sys_id);
    } else {
        s.srv6_end_map.insert(*sys_id, end_sids);
    }
    if algo_srv6.is_empty() {
        s.peer_algo_srv6.remove(sys_id);
    } else {
        s.peer_algo_srv6.insert(*sys_id, algo_srv6);
    }
}

/// Map a 12-bit wire MT ID to the local enum. Multicast variants and
/// unknown values fall through to None — they parse but we don't act
/// on them.
fn mt_id_from_wire(wire: u16) -> Option<crate::isis::config::MtId> {
    use crate::isis::config::MtId;
    match wire {
        0 => Some(MtId::Standard),
        2 => Some(MtId::Ipv6Unicast),
        _ => None,
    }
}

/// Whether `min-lsp-arrival-time` has this router ignore a newer
/// version of an LSP that arrives now: a limit is configured, and the
/// version this router holds was taken less than the limit ago.
///
/// There is no limit unless one is configured, and none for an LSP
/// this router does not hold. The time is that of the version that was
/// taken, so the versions ignored since do not extend it.
pub fn arrives_too_soon(top: &LinkTop, level: Level, lsp_id: &IsisLspId) -> bool {
    let Some(window_ms) = top.up_config.min_lsp_arrival_time() else {
        return false;
    };
    top.lsdb
        .get(&level)
        .get(lsp_id)
        .and_then(|lsa| lsa.last_received)
        .is_some_and(|last| last.elapsed() < Duration::from_millis(window_ms as u64))
}

pub fn insert_lsp(top: &mut LinkTop, level: Level, lsp: IsisLsp, bytes: Vec<u8>) -> Option<Lsa> {
    let key = lsp.lsp_id;

    if top.up_config.net.sys_id() == key.sys_id() {
        isis_database_trace!(top.tracing, Lsdb, &level, "Self originated LSP?");
        return None;
    }

    // Recency and min-lsp-arrival-time gating against the existing
    // entry: only a version newer than the one held is stored, which a
    // purge with the same sequence number is (see `Recency`). The second
    // gate is off unless `min-lsp-arrival-time`
    // is configured: it then ignores a new version that arrives within
    // that window after the last accepted version of the same LSP, the
    // way OSPF's MinLSArrival does (RFC 2328 13, step 5a). ISO 10589
    // has no such rule.
    let tlvs_changed = if let Some(lsa) = top.lsdb.get(&level).get(&lsp.lsp_id) {
        if Recency::of(&lsp) <= Recency::of(&lsa.lsp) {
            isis_database_trace!(
                top.tracing,
                Lsdb,
                &level,
                "Not newer than the LSP held, no need of updating LSDB"
            );
            return None;
        }
        if arrives_too_soon(top, level, &lsp.lsp_id) {
            isis_database_trace!(
                top.tracing,
                Lsdb,
                &level,
                "Within min-lsp-arrival-time window, dropping"
            );
            return None;
        }
        sys_state_changed(&lsa.lsp, &lsp)
    } else {
        true
    };

    let hold_time = lsp.hold_time;
    let mut lsa = Lsa::new(lsp);
    lsa.ifindex = top.ifindex;
    lsa.bytes = bytes;
    // Purges (hold_time == 0) must linger for ZeroAgeLifetime so the
    // SRM flood can read their bytes before the entry is evicted —
    // see `hold_timer_secs`.
    lsa.hold_timer = Some(hold_timer(top.tx, level, key, hold_timer_secs(hold_time)));
    lsa.last_received = Some(Instant::now());

    let prev = top.lsdb.get_mut(&level).map.insert(key, lsa);

    // Pseudonode LSPs are consumed only by the SPF graph builder
    // (see `graph::graph` / `graph::graph_mt2`); they don't carry
    // hostname / cap / reach TLVs that feed the per-sys-id maps,
    // so skip the rebuild on those keys.
    if !key.is_pseudo() && tlvs_changed {
        let self_sys_id = top.up_config.net.sys_id();
        let sys_id = key.sys_id();
        let fads_before = top.peer_fad.get(&level).get(&sys_id).cloned();
        rebuild_sys_state(
            top.lsdb.get(&level),
            &self_sys_id,
            &sys_id,
            SysStateRefs {
                hostname: top.hostname.get_mut(&level),
                label_map: top.label_map.get_mut(&level),
                reach_v4: top.reach_map.get_mut(&level).get_mut(&Afi::Ip),
                metric_style: top.up_config.metric_style(),
                reach_v6: top.reach_map_v6.get_mut(&level),
                mt_membership: top.mt_membership.get_mut(&level),
                mt2_reach_v6: top.mt2_reach_map_v6.get_mut(&level),
                srv6_end_map: top.srv6_end_map.get_mut(&level),
                peer_fad: top.peer_fad.get_mut(&level),
                peer_algo_sid: top.peer_algo_sid.get_mut(&level),
                peer_algos: top.peer_algos.get_mut(&level),
                peer_algo_srv6: top.peer_algo_srv6.get_mut(&level),
            },
        );
        fad_change(
            top.tx,
            level,
            fads_before,
            top.peer_fad.get(&level).get(&sys_id),
        );
    }

    spf_schedule(top, level);

    prev
}

/// Whether a newer copy of an LSP changes what the per-system maps are
/// built from: its TLVs, or whether it is a purge. A purge (lifetime 0)
/// may still carry the TLVs it withdraws, and the maps must drop them —
/// Flex-Algorithm Definitions above all, which would otherwise keep
/// winning for the purge's ZeroAgeLifetime.
fn sys_state_changed(old: &IsisLsp, new: &IsisLsp) -> bool {
    old.tlvs != new.tlvs || (old.hold_time == 0) != (new.hold_time == 0)
}

/// A peer's Flexible Algorithm Definitions changed, so the winning
/// definition — and with it which algorithms this router participates in —
/// may have changed (RFC 9350 §5.3). Re-originate our own LSP: its
/// SR-Algorithm list, per-algorithm locators and SIDs announce exactly
/// that participation, and a router that stops participating "MUST NOT
/// announce participation". `lsp_generate` recomputes it; origination is
/// throttled, and definitions change only when an operator edits one.
/// Returns whether they changed.
fn fad_change(
    tx: &tokio::sync::mpsc::UnboundedSender<Message>,
    level: Level,
    before: Option<BTreeMap<u8, IsisSubFlexAlgoDef>>,
    after: Option<&BTreeMap<u8, IsisSubFlexAlgoDef>>,
) -> bool {
    let changed = before.as_ref() != after;
    if changed {
        let _ = tx.send(Message::LspOriginate(level, None));
    }
    changed
}

pub fn insert_self_originate(
    top: &mut IsisTop,
    level: Level,
    lsp: IsisLsp,
    bytes: Option<Vec<u8>>,
) -> Option<Lsa> {
    let key = lsp.lsp_id;
    let mut lsa = Lsa::new(lsp);
    lsa.originated = true;

    // Same ZeroAgeLifetime treatment as `insert_lsp` for self-
    // originated purges — `process_lsp_purge` calls in here with
    // hold_time == 0, and the entry must survive long enough for
    // `srm_advertise` to flood its bytes to peers.
    lsa.hold_timer = Some(hold_timer(
        top.tx,
        level,
        key,
        hold_timer_secs(lsa.lsp.hold_time),
    ));

    let mut refresh_time = top.config.refresh_time();

    const MIN_LSP_TRANS_INTERVAL: u16 = 5;
    const DEFAULT_REFRESH_TIME: u16 = 15 * 60;

    // Remaining lifetime.
    let rl = lsa.lsp.hold_time;
    let safety_margin = ZERO_AGE_LIFETIME + MIN_LSP_TRANS_INTERVAL;
    if rl < DEFAULT_REFRESH_TIME {
        if rl > safety_margin {
            refresh_time = rl - safety_margin;
        } else {
            refresh_time = 1;
        }
    }

    lsa.refresh_timer = Some(refresh_timer(top.tx, level, key, refresh_time));
    if let Some(bytes) = bytes {
        lsa.bytes = bytes;
    }
    let prev = top.lsdb.get_mut(&level).map.insert(key, lsa);
    // Schedule SPF on self-origination too. The regular receive
    // path (`insert_lsp`) does this via `spf_schedule(LinkTop)`;
    // without it here, an LSP we just regenerated (router LSP
    // after adjacency UP, pseudonode LSP after we (re-)become DIS)
    // would not refresh the graph until some peer LSP arrives.
    // After a link bounce the graph could stay stale — z1's TLV
    // pointing at z1.NN-00 sees the PN LSP missing from the LSDB
    // at SPF time and drops the edge.
    spf_schedule_top(top, level);
    prev
}

/// Read every router's IPv4 prefixes again from the LSPs already here.
/// The metric style says which TLVs they are taken from, so a change of
/// style changes them with no LSP arriving. Our own are not in the map
/// (see `rebuild_sys_state`).
pub(super) fn rebuild_reach_v4(top: &mut IsisTop, level: Level) {
    let style = top.config.metric_style();
    let self_sys_id = top.config.net.sys_id();
    let mut routers: BTreeMap<IsisSysId, Vec<&IsisLsp>> = BTreeMap::new();
    for (id, lsa) in top.lsdb.get(&level).live() {
        if !id.is_pseudo() && id.sys_id() != self_sys_id {
            routers.entry(id.sys_id()).or_default().push(&lsa.lsp);
        }
    }
    let reach = top.reach_map.get_mut(&level).get_mut(&Afi::Ip);
    for (sys_id, mut frags) in routers {
        frags.sort_by_key(|lsp| lsp.lsp_id.fragment_id());
        let entries = super::graph::reach_v4(style, frags.into_iter());
        if entries.is_empty() {
            reach.remove(&sys_id);
        } else {
            reach.insert(sys_id, entries);
        }
    }
}

/// The purge of an LSP whose lifetime ran out here: its header, with no
/// lifetime left and the sequence number it had, and this router named
/// as the one that purges it (RFC 6232).
fn purge_of_expired(lsp: &IsisLsp, own_sys_id: IsisSysId) -> IsisLsp {
    IsisLsp {
        lsp_id: lsp.lsp_id,
        seq_number: lsp.seq_number,
        hold_time: 0,
        types: lsp.types,
        tlvs: vec![IsisTlv::PurgeOrigId(IsisTlvPurgeOrigId {
            originator: own_sys_id,
            received_from: None,
        })],
        ..Default::default()
    }
}

/// The timer of an entry ran out (ISO 10589 7.3.16.4).
///
/// For a purge, that is the end of the minute it is kept, and the entry
/// goes.
///
/// For any other LSP it is the end of its lifetime: its source sent no
/// newer version in time, and what the LSP says holds no longer. The LSP
/// becomes its purge, the header with no lifetime left. The purge is
/// sent on every circuit and kept for `ZERO_AGE_LIFETIME`, at the end
/// of which the entry comes here again and goes. Nothing is routed by
/// the LSP from now on: the route computation is scheduled.
///
/// The LSP used to be dropped here with nothing else done. No neighbour
/// heard of it, and no route was computed again: the routes the LSP had
/// given stayed, to a router no database held an LSP of, until
/// something else caused a computation.
pub fn expire_lsp(top: &mut IsisTop, level: Level, key: IsisLspId) {
    let Some(lsa) = top.lsdb.get(&level).get(&key) else {
        return;
    };
    // The timer of a version replaced while its message was on its way.
    // The version held now has a timer of its own, with time left on it.
    if lsa
        .hold_timer
        .as_ref()
        .is_some_and(|timer| !timer.remaining().is_zero())
    {
        return;
    }
    if lsa.lsp.hold_time == 0 {
        remove_lsp(top, level, key);
        return;
    }
    isis_event_trace!(
        top.tracing,
        LspPurge,
        &level,
        "The lifetime of LSP {} ran out, purging it",
        key
    );

    let mut purge = purge_of_expired(&lsa.lsp, top.config.net.sys_id());
    let auth_cfg = crate::isis::lsp::level_auth_cfg(top.config, level).clone();
    let resolved = crate::isis::auth::resolve_send(&auth_cfg, top.key_chains, chrono::Utc::now());
    let bytes = lsp_emit(&mut purge, level, resolved.as_ref()).to_vec();
    let timer = hold_timer(top.tx, level, key, ZERO_AGE_LIFETIME);
    if let Some(lsa) = top.lsdb.get_mut(&level).map.get_mut(&key) {
        lsa.lsp = purge;
        lsa.bytes = bytes;
        lsa.hold_timer = Some(timer);
    }
    lsp_flood(top, level, &key);

    // A pseudonode LSP is read by the route computation alone.
    if !key.is_pseudo() {
        reread_sys_state(top, level, &key.sys_id());
    }
    spf_schedule_top(top, level);
}

/// An entry goes: a purge, at the end of the minute it is kept.
///
/// A purge is not among the LSPs that are read (`Lsdb::live`), whatever
/// TLVs it has, and what is read is the same without it. Its router is
/// read again and the routes are computed again all the same: that is
/// one computation for a purge, and it does not rest on every reader of
/// the database leaving a purge alone.
pub fn remove_lsp(top: &mut IsisTop, level: Level, key: IsisLspId) {
    if top.lsdb.get_mut(&level).remove(&key).is_none() {
        return;
    }
    // A pseudonode LSP is read by the route computation alone.
    if !key.is_pseudo() {
        reread_sys_state(top, level, &key.sys_id());
    }
    spf_schedule_top(top, level);
}

/// Read what a router's LSPs say about it again, one of them having
/// gone or become a purge. When the Flexible Algorithm Definitions it
/// advertises change with that, our own LSP is originated again (see
/// `fad_change`).
///
/// When the LSP was fragment 0 this clears scalar attributes (hostname,
/// SR cap, MT capability); when it was a higher fragment the union'd
/// reach maps shrink accordingly.
pub(super) fn reread_sys_state(top: &mut IsisTop, level: Level, sys_id: &IsisSysId) {
    let self_sys_id = top.config.net.sys_id();
    let fads_before = top.peer_fad.get(&level).get(sys_id).cloned();
    rebuild_sys_state(
        top.lsdb.get(&level),
        &self_sys_id,
        sys_id,
        SysStateRefs {
            hostname: top.hostname.get_mut(&level),
            label_map: top.label_map.get_mut(&level),
            reach_v4: top.reach_map.get_mut(&level).get_mut(&Afi::Ip),
            metric_style: top.config.metric_style(),
            reach_v6: top.reach_map_v6.get_mut(&level),
            mt_membership: top.mt_membership.get_mut(&level),
            mt2_reach_v6: top.mt2_reach_map_v6.get_mut(&level),
            srv6_end_map: top.srv6_end_map.get_mut(&level),
            peer_fad: top.peer_fad.get_mut(&level),
            peer_algo_sid: top.peer_algo_sid.get_mut(&level),
            peer_algos: top.peer_algos.get_mut(&level),
            peer_algo_srv6: top.peer_algo_srv6.get_mut(&level),
        },
    );
    fad_change(
        top.tx,
        level,
        fads_before,
        top.peer_fad.get(&level).get(sys_id),
    );
}

fn lsp_clone_with_seqno_inc(lsp: &IsisLsp) -> IsisLsp {
    let mut lsp = lsp.clone();
    lsp.seq_number += 1;
    lsp.checksum = 0;
    lsp
}

pub fn refresh_lsp(top: &mut IsisTop, level: Level, key: IsisLspId) {
    // A router that no longer participates in this level must not
    // re-originate self-LSPs here. This matters right after an is-type
    // demotion: `process_lsp_purge` floods a purge for the abandoned
    // level and stores it with a short (~1s) refresh timer, and
    // `insert_self_originate` re-arms that timer on every emission. Left
    // unguarded, the first refresh would clone the purge into a fresh
    // live LSP at a bumped sequence — un-purging it and looping every
    // second (the seq number climbs without bound) — so peers keep our
    // stale LSP instead of dropping it. The purge's hold timer
    // (ZeroAgeLifetime) still evicts the local entry on schedule.
    if !has_level(top.config.is_type(), level) {
        return;
    }
    if let Some(lsa) = top.lsdb.get(&level).get(&key) {
        // Never refresh a purge (Remaining Lifetime == 0). A purge is
        // meant to die — its ZeroAgeLifetime `hold_timer` evicts it —
        // but `insert_self_originate` arms a ~1s refresh timer for any
        // entry whose remaining lifetime is below the refresh threshold,
        // a purge included. Without this guard the refresh clones the
        // purge into a live LSP at seq+1 every second, un-purging it and
        // climbing the sequence unbounded. The `has_level` guard above
        // only catches an is-type demotion; a DIS that *resigns* purges
        // its pseudonode LSP while staying in the level, so it slips past
        // that guard and needs this one. Covers any self-purge.
        if lsa.lsp.hold_time == 0 {
            return;
        }
        // The timer of a version replaced while its message was on its
        // way, or held back in a graceful restart. The version held now
        // has a timer of its own with time left on it, or is another
        // router's: the Proxy LSP of an area passes from one Area Leader
        // to the next under the same ID (RFC 9666).
        let due = lsa
            .refresh_timer
            .as_ref()
            .is_some_and(|timer| timer.remaining().is_zero());
        if !lsa.originated || !due {
            return;
        }
        let mut lsp = lsp_clone_with_seqno_inc(&lsa.lsp);
        let auth_cfg = crate::isis::lsp::level_auth_cfg(top.config, level).clone();
        let resolved =
            crate::isis::auth::resolve_send(&auth_cfg, top.key_chains, chrono::Utc::now());
        let buf = lsp_emit(&mut lsp, level, resolved.as_ref());
        let lsp_id = lsp.lsp_id;
        insert_self_originate(top, level, lsp, Some(buf.to_vec()));
        lsp_flood(top, level, &lsp_id);
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ipnet::Ipv4Net;
    use isis_packet::prefix::Ipv4ControlInfo;

    use super::*;

    /// ISO 10589 §7.3.16.4: a purge (Remaining Lifetime == 0) must
    /// linger in the LSDB for ZeroAgeLifetime so the SRM flood can
    /// read its bytes before eviction. Without this, `hold_timer`
    /// armed at 0 fires before `srm_advertise` and the purge is
    /// silently dropped.
    #[test]
    fn purge_hold_timer_uses_zero_age_lifetime() {
        assert_eq!(
            hold_timer_secs(0),
            ZERO_AGE_LIFETIME,
            "hold_time == 0 must be remapped to ZeroAgeLifetime"
        );
        assert_eq!(
            hold_timer_secs(900),
            900,
            "non-zero hold_time must pass through untouched"
        );
        assert_eq!(
            hold_timer_secs(1),
            1,
            "tiny non-zero hold_time must pass through untouched"
        );
    }

    fn sys(b: u8) -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, b],
        }
    }

    /// A live fragment: a real remaining lifetime, since lifetime 0 is a
    /// purge.
    fn frag(sys_id: IsisSysId, frag_id: u8) -> IsisLsp {
        IsisLsp {
            lsp_id: IsisLspId::new(sys_id, 0, frag_id),
            hold_time: 1200,
            ..Default::default()
        }
    }

    fn v4_entry(octet: u8) -> IsisTlvExtIpReachEntry {
        let prefix = Ipv4Net::new(Ipv4Addr::new(10, 0, 0, octet), 32).unwrap();
        let flags = Ipv4ControlInfo::new()
            .with_prefixlen(32)
            .with_sub_tlv(false)
            .with_distribution(false);
        IsisTlvExtIpReachEntry {
            metric: 10,
            flags,
            prefix,
            subs: vec![],
        }
    }

    /// Two fragments from one peer: fragment 0 carries the scalar
    /// Hostname plus one IPv4 reach; fragment 1 carries a second
    /// IPv4 reach. The rebuild must keep both reach entries (union)
    /// and install the hostname. Then dropping fragment 0 must
    /// clear the hostname and leave only fragment 1's entry.
    #[test]
    fn rebuild_unions_distributable_and_anchors_scalars() {
        let mut lsdb = Lsdb::default();
        let peer = sys(1);

        let mut f0 = frag(peer, 0);
        f0.tlvs.push(
            IsisTlvHostname {
                hostname: "peer".to_string(),
            }
            .into(),
        );
        f0.tlvs.push(
            IsisTlvExtIpReach {
                entries: vec![v4_entry(1)],
            }
            .into(),
        );

        let mut f1 = frag(peer, 1);
        f1.tlvs.push(
            IsisTlvExtIpReach {
                entries: vec![v4_entry(2)],
            }
            .into(),
        );

        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));
        lsdb.map.insert(f1.lsp_id, Lsa::new(f1));

        let mut hostname = Hostname::default();
        let mut label_map = IsisLabelMap::default();
        let mut reach_v4 = ReachMapV4::default();
        let mut reach_v6 = ReachMapV6::default();
        let mut mt_membership: BTreeMap<IsisSysId, BTreeSet<MtId>> = BTreeMap::new();
        let mut mt2_reach_v6 = ReachMapV6::default();
        let mut srv6_end_map: BTreeMap<IsisSysId, crate::isis::srv6::Srv6EndSids> = BTreeMap::new();
        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        let mut peer_algo_sid: BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>> =
            BTreeMap::new();
        let mut peer_algos: BTreeMap<IsisSysId, BTreeSet<u8>> = BTreeMap::new();
        let mut peer_algo_srv6: BTreeMap<IsisSysId, BTreeMap<u8, crate::isis::srv6::Srv6AlgoLocs>> =
            BTreeMap::new();

        rebuild_sys_state(
            &lsdb,
            &sys(0xFF), // self sys-id distinct from the peer
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );

        assert_eq!(
            hostname.get(&peer).map(|(h, _)| h.as_str()),
            Some("peer"),
            "fragment 0's hostname must be installed"
        );
        let v4 = reach_v4.get(&peer).expect("v4 reach must exist");
        assert_eq!(v4.len(), 2, "reach is union of both fragments");
        let octets: Vec<u8> = v4.iter().map(|e| e.prefix.addr().octets()[3]).collect();
        assert!(octets.contains(&1) && octets.contains(&2));

        // Drop fragment 0 and rebuild again.
        lsdb.map.remove(&IsisLspId::new(peer, 0, 0));
        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );
        assert!(
            hostname.get(&peer).is_none(),
            "hostname must clear when fragment 0 leaves the LSDB"
        );
        let v4 = reach_v4.get(&peer).expect("v4 reach still has fragment 1");
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].prefix.addr().octets()[3], 2);

        // Drop fragment 1 too; the peer should disappear entirely.
        lsdb.map.remove(&IsisLspId::new(peer, 0, 1));
        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );
        assert!(reach_v4.get(&peer).is_none());
        assert!(hostname.get(&peer).is_none());
    }

    /// The self sys-id is exempt from the rebuild because the
    /// origination path manages those maps directly (with the
    /// `originate=true` flag on the hostname entry). A receive-time
    /// rebuild that walked self fragments would clobber that flag.
    #[test]
    fn rebuild_skips_self_sys_id() {
        let mut lsdb = Lsdb::default();
        let me = sys(7);
        let mut f0 = frag(me, 0);
        f0.tlvs.push(
            IsisTlvHostname {
                hostname: "spoof".to_string(),
            }
            .into(),
        );
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));

        let mut hostname = Hostname::default();
        hostname.insert_originate(me, "real".to_string());

        let mut label_map = IsisLabelMap::default();
        let mut reach_v4 = ReachMapV4::default();
        let mut reach_v6 = ReachMapV6::default();
        let mut mt_membership: BTreeMap<IsisSysId, BTreeSet<MtId>> = BTreeMap::new();
        let mut mt2_reach_v6 = ReachMapV6::default();
        let mut srv6_end_map: BTreeMap<IsisSysId, crate::isis::srv6::Srv6EndSids> = BTreeMap::new();
        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        let mut peer_algo_sid: BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>> =
            BTreeMap::new();
        let mut peer_algos: BTreeMap<IsisSysId, BTreeSet<u8>> = BTreeMap::new();
        let mut peer_algo_srv6: BTreeMap<IsisSysId, BTreeMap<u8, crate::isis::srv6::Srv6AlgoLocs>> =
            BTreeMap::new();

        rebuild_sys_state(
            &lsdb,
            &me,
            &me,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );

        let (host, originate) = hostname.get(&me).expect("self entry must survive");
        assert_eq!(host, "real");
        assert!(originate, "originate flag must not be cleared by rebuild");
    }

    /// A peer LSP fragment 0 carrying a Router Capability TLV with
    /// two FADs must populate `peer_fad[sys_id]` with one entry per
    /// FAD, keyed by the algorithm id. Dropping the fragment must
    /// clear the entry. Mirrors the hostname / SR capability rebuild
    /// pattern.
    #[test]
    fn rebuild_populates_and_clears_peer_fad() {
        let mut lsdb = Lsdb::default();
        let peer = sys(42);

        let fad_128 = IsisSubFlexAlgoDef {
            flex_algorithm: 128,
            metric_type: 1, // min-unidir-link-delay
            calc_type: 0,
            priority: 200,
            subs: vec![],
            trailing: Vec::new(),
        };
        let fad_129 = IsisSubFlexAlgoDef {
            flex_algorithm: 129,
            metric_type: 0,
            calc_type: 0,
            priority: 128,
            subs: vec![],
            trailing: Vec::new(),
        };
        let cap = IsisTlvRouterCap {
            router_id: Ipv4Addr::new(2, 2, 2, 2),
            flags: 0u8.into(),
            subs: vec![
                cap::IsisSubTlv::FlexAlgoDef(fad_128.clone()),
                cap::IsisSubTlv::FlexAlgoDef(fad_129.clone()),
            ],
        };
        let mut f0 = frag(peer, 0);
        f0.tlvs.push(IsisTlv::RouterCap(cap));
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));

        let mut hostname = Hostname::default();
        let mut label_map = IsisLabelMap::default();
        let mut reach_v4 = ReachMapV4::default();
        let mut reach_v6 = ReachMapV6::default();
        let mut mt_membership: BTreeMap<IsisSysId, BTreeSet<MtId>> = BTreeMap::new();
        let mut mt2_reach_v6 = ReachMapV6::default();
        let mut srv6_end_map: BTreeMap<IsisSysId, crate::isis::srv6::Srv6EndSids> = BTreeMap::new();
        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        let mut peer_algo_sid: BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>> =
            BTreeMap::new();
        let mut peer_algos: BTreeMap<IsisSysId, BTreeSet<u8>> = BTreeMap::new();
        let mut peer_algo_srv6: BTreeMap<IsisSysId, BTreeMap<u8, crate::isis::srv6::Srv6AlgoLocs>> =
            BTreeMap::new();

        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );

        let entries = peer_fad
            .get(&peer)
            .expect("FADs must populate after fragment 0 ingest");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries.get(&128), Some(&fad_128));
        assert_eq!(entries.get(&129), Some(&fad_129));

        // Drop fragment 0 — peer_fad must clear the peer entry.
        lsdb.map.remove(&IsisLspId::new(peer, 0, 0));
        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );
        assert!(
            !peer_fad.contains_key(&peer),
            "FADs must clear when the fragment 0 / Router Capability TLV disappears"
        );
    }

    /// A peer Ext IP-Reach entry with mixed algo-0 + flex-algo
    /// Prefix-SID sub-TLVs must populate
    /// `peer_algo_sid[sys_id][(algo, prefix)]` with only the
    /// flex-algo entries. Dropping the fragment clears the peer.
    #[test]
    fn rebuild_populates_and_clears_peer_algo_sid() {
        use isis_packet::PrefixSidFlags;
        use isis_packet::prefix::{Ipv4ControlInfo, IsisSubTlv as PrefixSubTlv};

        let mut lsdb = Lsdb::default();
        let peer = sys(11);
        let prefix: Ipv4Net = "10.0.0.1/32".parse().unwrap();
        let entry = IsisTlvExtIpReachEntry {
            metric: 10,
            flags: Ipv4ControlInfo::new(),
            prefix,
            subs: vec![
                PrefixSubTlv::PrefixSid(isis_packet::IsisSubPrefixSid {
                    flags: PrefixSidFlags::from(0u8),
                    algo: Algo::Spf,
                    sid: SidLabelValue::Index(1),
                }),
                PrefixSubTlv::PrefixSid(isis_packet::IsisSubPrefixSid {
                    flags: PrefixSidFlags::from(0u8),
                    algo: Algo::FlexAlgo(128),
                    sid: SidLabelValue::Index(1128),
                }),
            ],
        };
        let mut f0 = frag(peer, 0);
        f0.tlvs.push(IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: vec![entry],
        }));
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));

        let mut hostname = Hostname::default();
        let mut label_map = IsisLabelMap::default();
        let mut reach_v4 = ReachMapV4::default();
        let mut reach_v6 = ReachMapV6::default();
        let mut mt_membership: BTreeMap<IsisSysId, BTreeSet<MtId>> = BTreeMap::new();
        let mut mt2_reach_v6 = ReachMapV6::default();
        let mut srv6_end_map: BTreeMap<IsisSysId, crate::isis::srv6::Srv6EndSids> = BTreeMap::new();
        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        let mut peer_algo_sid: BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>> =
            BTreeMap::new();
        let mut peer_algos: BTreeMap<IsisSysId, BTreeSet<u8>> = BTreeMap::new();
        let mut peer_algo_srv6: BTreeMap<IsisSysId, BTreeMap<u8, crate::isis::srv6::Srv6AlgoLocs>> =
            BTreeMap::new();

        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );

        let entries = peer_algo_sid
            .get(&peer)
            .expect("peer_algo_sid must populate");
        // Algo-0 entry must be skipped; only flex-algo 128 cached.
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries.get(&(128, prefix)),
            Some(&SidLabelValue::Index(1128))
        );

        lsdb.map.remove(&IsisLspId::new(peer, 0, 0));
        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );
        assert!(!peer_algo_sid.contains_key(&peer));
    }

    /// A peer LSP carrying an SRv6 Locator TLV (RFC 9352 §7.1) with one
    /// algo-0 sub-locator and one Flex-Algo (128) sub-locator must route
    /// the algo-0 End SID into `srv6_end_map` and the per-algo locator +
    /// End SID into `peer_algo_srv6[peer][128]`. Dropping the fragment
    /// must clear both.
    /// RFC 9350 §5.1: a FAD "MAY be advertised in an LSP of any number".
    /// One carried in fragment 1 is the peer's definition like any other,
    /// and merges with one in fragment 0 — the lower fragment's constraint
    /// first.
    #[test]
    fn rebuild_reads_fads_from_every_fragment() {
        use isis_packet::cap::IsisSubTlv as CapSubTlv;
        use isis_packet::{FadSubTlv, IsisSubFadExcludeAg, IsisTlvRouterCap};
        let mut lsdb = Lsdb::default();
        let peer = sys(12);
        let exclude = |bit| {
            let mut group = ExtAdminGroup::default();
            group.set(bit);
            FadSubTlv::ExcludeAg(IsisSubFadExcludeAg { group })
        };
        let cap = |subs: Vec<FadSubTlv>| {
            IsisTlv::RouterCap(IsisTlvRouterCap {
                router_id: std::net::Ipv4Addr::UNSPECIFIED,
                flags: 0.into(),
                subs: vec![CapSubTlv::FlexAlgoDef(IsisSubFlexAlgoDef {
                    flex_algorithm: 128,
                    metric_type: 0,
                    calc_type: 0,
                    priority: 200,
                    subs,
                    trailing: Vec::new(),
                })],
            })
        };
        let f0 = frag(peer, 0);
        let mut f1 = frag(peer, 1);
        f1.tlvs.push(cap(vec![exclude(3)]));
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));
        lsdb.map.insert(f1.lsp_id, Lsa::new(f1));

        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        rebuild_peer_fad(&lsdb, &peer, &mut peer_fad);
        assert_eq!(
            peer_fad[&peer][&128].subs,
            vec![exclude(3)],
            "from fragment 1"
        );

        let mut f0 = frag(peer, 0);
        f0.tlvs.push(cap(vec![exclude(1)]));
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));
        rebuild_peer_fad(&lsdb, &peer, &mut peer_fad);
        assert_eq!(
            peer_fad[&peer][&128].subs,
            vec![exclude(1)],
            "fragment 0's exclude is the first occurrence"
        );
    }

    /// A purge withdraws the definitions it still carries, and flipping to
    /// a purge with the TLVs unchanged still counts as a change to rebuild
    /// on.
    #[test]
    fn a_purged_fragment_supplies_no_fad() {
        use isis_packet::IsisTlvRouterCap;
        use isis_packet::cap::IsisSubTlv as CapSubTlv;
        let mut lsdb = Lsdb::default();
        let peer = sys(12);
        let mut f0 = frag(peer, 0);
        f0.tlvs.push(IsisTlv::RouterCap(IsisTlvRouterCap {
            router_id: std::net::Ipv4Addr::UNSPECIFIED,
            flags: 0.into(),
            subs: vec![CapSubTlv::FlexAlgoDef(IsisSubFlexAlgoDef {
                flex_algorithm: 128,
                metric_type: 0,
                calc_type: 0,
                priority: 200,
                subs: vec![],
                trailing: Vec::new(),
            })],
        }));
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0.clone()));
        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        rebuild_peer_fad(&lsdb, &peer, &mut peer_fad);
        assert!(peer_fad.contains_key(&peer));

        let mut purge = f0.clone();
        purge.hold_time = 0;
        purge.seq_number += 1;
        assert!(sys_state_changed(&f0, &purge), "same TLVs, now a purge");
        assert!(!sys_state_changed(&f0, &f0));
        lsdb.map.insert(purge.lsp_id, Lsa::new(purge));
        rebuild_peer_fad(&lsdb, &peer, &mut peer_fad);
        assert!(!peer_fad.contains_key(&peer), "the purge withdraws it");
    }

    /// `rebuild_sys_state` for one peer, keeping only its FADs.
    fn rebuild_peer_fad(
        lsdb: &Lsdb,
        peer: &IsisSysId,
        peer_fad: &mut BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>>,
    ) {
        rebuild_sys_state(
            lsdb,
            &sys(0xFF),
            peer,
            SysStateRefs {
                hostname: &mut Hostname::default(),
                label_map: &mut IsisLabelMap::default(),
                reach_v4: &mut ReachMapV4::default(),
                metric_style: MetricStyle::Wide,
                reach_v6: &mut ReachMapV6::default(),
                mt_membership: &mut BTreeMap::new(),
                mt2_reach_v6: &mut ReachMapV6::default(),
                srv6_end_map: &mut BTreeMap::new(),
                peer_fad,
                peer_algo_sid: &mut BTreeMap::new(),
                peer_algos: &mut BTreeMap::new(),
                peer_algo_srv6: &mut BTreeMap::new(),
            },
        );
    }

    #[test]
    fn rebuild_populates_and_clears_peer_algo_srv6() {
        use isis_packet::prefix::IsisSubTlv as PrefixSubTlv;
        use isis_packet::{Behavior, IsisSubSrv6EndSid, IsisTlvSrv6, Srv6Locator};
        use std::net::Ipv6Addr;

        let mut lsdb = Lsdb::default();
        let peer = sys(12);

        let base_loc: ipnet::Ipv6Net = "2001:db8:0::/48".parse().unwrap();
        let algo_loc: ipnet::Ipv6Net = "2001:db8:128::/48".parse().unwrap();
        let base_sid: Ipv6Addr = "2001:db8:0::".parse().unwrap();
        let algo_end: Ipv6Addr = "2001:db8:128::".parse().unwrap();

        let end_sub = |sid| {
            PrefixSubTlv::Srv6EndSid(IsisSubSrv6EndSid {
                flags: 0,
                behavior: Behavior::End,
                sid,
                sub2s: vec![],
            })
        };
        let srv6 = IsisTlvSrv6 {
            flags: Default::default(),
            locators: vec![
                Srv6Locator {
                    metric: 0,
                    flags: 0,
                    algo: Algo::Spf,
                    locator: base_loc,
                    subs: vec![end_sub(base_sid)],
                },
                Srv6Locator {
                    metric: 0,
                    flags: 0,
                    algo: Algo::FlexAlgo(128),
                    locator: algo_loc,
                    subs: vec![end_sub(algo_end)],
                },
            ],
        };
        let mut f0 = frag(peer, 0);
        f0.tlvs.push(IsisTlv::Srv6(srv6));
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));

        let mut hostname = Hostname::default();
        let mut label_map = IsisLabelMap::default();
        let mut reach_v4 = ReachMapV4::default();
        let mut reach_v6 = ReachMapV6::default();
        let mut mt_membership: BTreeMap<IsisSysId, BTreeSet<MtId>> = BTreeMap::new();
        let mut mt2_reach_v6 = ReachMapV6::default();
        let mut srv6_end_map: BTreeMap<IsisSysId, crate::isis::srv6::Srv6EndSids> = BTreeMap::new();
        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        let mut peer_algo_sid: BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>> =
            BTreeMap::new();
        let mut peer_algos: BTreeMap<IsisSysId, BTreeSet<u8>> = BTreeMap::new();
        let mut peer_algo_srv6: BTreeMap<IsisSysId, BTreeMap<u8, crate::isis::srv6::Srv6AlgoLocs>> =
            BTreeMap::new();

        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );

        let base_end = srv6_end_map.get(&peer).and_then(|e| e.base.as_ref());
        assert_eq!(base_end.map(|e| e.sid), Some(base_sid));
        let locs = peer_algo_srv6
            .get(&peer)
            .expect("peer_algo_srv6 must populate");
        assert_eq!(locs.len(), 1, "only the flex-algo locator is cached");
        let l = locs.get(&128).expect("algo 128 locator");
        assert_eq!(l.base.locators, vec![algo_loc]);
        assert_eq!(l.base.end.as_ref().map(|e| e.sid), Some(algo_end));

        lsdb.map.remove(&IsisLspId::new(peer, 0, 0));
        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );
        assert!(!peer_algo_srv6.contains_key(&peer));
        assert!(!srv6_end_map.contains_key(&peer));
    }

    /// A peer LSP fragment 0 carrying a Router Capability TLV with an
    /// SR-Algorithms sub-TLV (RFC 8667 §3.2, sub-TLV 19) must populate
    /// `peer_algos[sys_id]` with the byte form of every advertised
    /// algorithm — algo 0 (SPF), 1 (Strict SPF), and any Flex-Algo
    /// identifiers in 128..=255. Dropping the fragment must clear the
    /// entry, since SR-Algorithms is fragment-0-only.
    #[test]
    fn rebuild_populates_and_clears_peer_algos() {
        let mut lsdb = Lsdb::default();
        let peer = sys(43);

        let algo_sub = isis_packet::IsisSubSegmentRoutingAlgo {
            algo: vec![Algo::Spf, Algo::FlexAlgo(128), Algo::FlexAlgo(129)],
        };
        let cap = IsisTlvRouterCap {
            router_id: Ipv4Addr::new(3, 3, 3, 3),
            flags: 0u8.into(),
            subs: vec![cap::IsisSubTlv::SegmentRoutingAlgo(algo_sub)],
        };
        let mut f0 = frag(peer, 0);
        f0.tlvs.push(IsisTlv::RouterCap(cap));
        lsdb.map.insert(f0.lsp_id, Lsa::new(f0));

        let mut hostname = Hostname::default();
        let mut label_map = IsisLabelMap::default();
        let mut reach_v4 = ReachMapV4::default();
        let mut reach_v6 = ReachMapV6::default();
        let mut mt_membership: BTreeMap<IsisSysId, BTreeSet<MtId>> = BTreeMap::new();
        let mut mt2_reach_v6 = ReachMapV6::default();
        let mut srv6_end_map: BTreeMap<IsisSysId, crate::isis::srv6::Srv6EndSids> = BTreeMap::new();
        let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
        let mut peer_algo_sid: BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>> =
            BTreeMap::new();
        let mut peer_algos: BTreeMap<IsisSysId, BTreeSet<u8>> = BTreeMap::new();
        let mut peer_algo_srv6: BTreeMap<IsisSysId, BTreeMap<u8, crate::isis::srv6::Srv6AlgoLocs>> =
            BTreeMap::new();

        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );

        let advertised = peer_algos
            .get(&peer)
            .expect("peer_algos must populate after fragment 0 ingest");
        assert_eq!(
            advertised,
            &BTreeSet::from([0u8, 128, 129]),
            "SR-Algorithms byte-form must round-trip Spf + FlexAlgo IDs"
        );

        // Drop fragment 0 — peer_algos must clear since the cap TLV
        // is fragment-0-only.
        lsdb.map.remove(&IsisLspId::new(peer, 0, 0));
        rebuild_sys_state(
            &lsdb,
            &sys(0xFF),
            &peer,
            SysStateRefs {
                hostname: &mut hostname,
                label_map: &mut label_map,
                reach_v4: &mut reach_v4,
                metric_style: MetricStyle::Wide,
                reach_v6: &mut reach_v6,
                mt_membership: &mut mt_membership,
                mt2_reach_v6: &mut mt2_reach_v6,
                srv6_end_map: &mut srv6_end_map,
                peer_fad: &mut peer_fad,
                peer_algo_sid: &mut peer_algo_sid,
                peer_algos: &mut peer_algos,
                peer_algo_srv6: &mut peer_algo_srv6,
            },
        );
        assert!(!peer_algos.contains_key(&peer));
    }
}

#[cfg(test)]
mod metric_style_tests {
    use super::*;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};

    /// A router's IPv4 prefixes are read as its LSPs arrive and leave,
    /// from the TLVs the metric style reads: an LSP that lists them in
    /// the old-style TLV 128 gives a router that reads wide metrics
    /// none, and one that reads narrow metrics all of them — those of
    /// the fragments still here, when one is removed.
    #[tokio::test]
    async fn an_arriving_lsp_is_read_under_the_metric_style() {
        let peer = IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        };
        let fragment = |n: u8| IsisLsp {
            lsp_id: IsisLspId::new(peer, 0, n),
            hold_time: 1200,
            seq_number: 1,
            tlvs: vec![IsisTlv::IpIntReach(IsisTlvIpIntReach {
                entries: vec![IsisTlvIpReachEntry::new(
                    format!("192.0.{n}.0/24").parse().unwrap(),
                    20,
                )],
            })],
            ..Default::default()
        };
        for (style, read) in [
            (MetricStyle::Wide, [vec![], vec![]]),
            (
                MetricStyle::Narrow,
                [vec!["192.0.0.0/24", "192.0.1.0/24"], vec!["192.0.1.0/24"]],
            ),
        ] {
            let mut isis = fresh_isis();
            isis.config.metric_style = Some(style);
            let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
            Box::leak(Box::new(prx));
            isis.links.insert(
                7,
                IsisLink {
                    ifindex: 7,
                    ptx,
                    _read_task: crate::context::Task::spawn(async {}),
                    flags: netlink_packet_route::link::LinkFlags::empty(),
                    circuit_id: 0,
                    config: LinkConfig::default(),
                    state: LinkState::default(),
                    timer: LinkTimer::default(),
                },
            );
            let prefixes = |isis: &crate::isis::Isis| -> Vec<String> {
                isis.reach_map
                    .get(&Level::L2)
                    .get(&Afi::Ip)
                    .get(&peer)
                    .map(|entries| entries.iter().map(|e| e.prefix.to_string()).collect())
                    .unwrap_or_default()
            };
            for n in [0, 1] {
                let mut top = isis.link_top(7).unwrap();
                insert_lsp(&mut top, Level::L2, fragment(n), Vec::new());
            }
            assert_eq!(prefixes(&isis), read[0], "{style}: both fragments");
            remove_lsp(&mut isis.top(), Level::L2, IsisLspId::new(peer, 0, 0));
            assert_eq!(prefixes(&isis), read[1], "{style}: one removed");
        }
    }
}

#[cfg(test)]
mod min_lsp_arrival_time_tests {
    use super::*;
    use crate::isis::Isis;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};

    const IFINDEX: u32 = 7;

    /// The LSP of a neighbour, fragment `fragment`.
    fn lsp_id(fragment: u8) -> IsisLspId {
        let peer = IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        };
        IsisLspId::new(peer, 0, fragment)
    }

    /// An instance with one circuit and `min-lsp-arrival-time` as given.
    fn isis_with_limit(limit_ms: Option<u32>) -> Isis {
        let mut isis = fresh_isis();
        isis.config.min_lsp_arrival_time = limit_ms;
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        isis.links.insert(
            IFINDEX,
            IsisLink {
                ifindex: IFINDEX,
                ptx,
                _read_task: crate::context::Task::spawn(async {}),
                flags: netlink_packet_route::link::LinkFlags::empty(),
                circuit_id: 0,
                config: LinkConfig::default(),
                state: LinkState::default(),
                timer: LinkTimer::default(),
            },
        );
        isis
    }

    /// Version `seq` of fragment `fragment` arrives on the circuit.
    fn receive(isis: &mut Isis, fragment: u8, seq: u32) {
        let lsp = IsisLsp {
            lsp_id: lsp_id(fragment),
            hold_time: 1200,
            seq_number: seq,
            ..Default::default()
        };
        let mut top = isis.link_top(IFINDEX).unwrap();
        insert_lsp(&mut top, Level::L2, lsp, Vec::new());
    }

    /// The version of fragment `fragment` the database holds.
    fn held(isis: &Isis, fragment: u8) -> Option<u32> {
        isis.lsdb
            .get(&Level::L2)
            .get(&lsp_id(fragment))
            .map(|lsa| lsa.lsp.seq_number)
    }

    /// With no `min-lsp-arrival-time` there is no limit: the version
    /// that comes right behind another is taken. A router sends a new
    /// neighbour the LSP it has and, 50 ms later, the one that lists
    /// that neighbour; a limit of 100 ms by default dropped the second.
    #[tokio::test]
    async fn without_a_limit_a_new_version_is_taken_at_once() {
        let mut isis = isis_with_limit(None);
        receive(&mut isis, 0, 1);
        receive(&mut isis, 0, 2);
        assert_eq!(held(&isis, 0), Some(2));
    }

    /// A configured limit drops the version that arrives inside it,
    /// and keeps the one it has. The wait tells milliseconds from a
    /// smaller unit.
    #[tokio::test]
    async fn a_limit_drops_a_new_version_inside_the_window() {
        let mut isis = isis_with_limit(Some(60_000));
        receive(&mut isis, 0, 1);
        assert_eq!(held(&isis, 0), Some(1), "the first version is taken");
        std::thread::sleep(Duration::from_millis(100));
        receive(&mut isis, 0, 2);
        assert_eq!(held(&isis, 0), Some(1));
    }

    /// Past the window the new version is taken.
    #[tokio::test]
    async fn a_limit_takes_a_new_version_after_the_window() {
        let mut isis = isis_with_limit(Some(10));
        receive(&mut isis, 0, 1);
        std::thread::sleep(Duration::from_millis(50));
        receive(&mut isis, 0, 2);
        assert_eq!(held(&isis, 0), Some(2));
    }

    /// The window is kept for each LSP: another fragment that arrives
    /// inside it is taken.
    #[tokio::test]
    async fn a_limit_is_kept_for_each_lsp() {
        let mut isis = isis_with_limit(Some(60_000));
        receive(&mut isis, 0, 1);
        receive(&mut isis, 1, 1);
        assert_eq!(held(&isis, 0), Some(1));
        assert_eq!(held(&isis, 1), Some(1));
    }

    /// An older version is not taken, limit or none.
    #[tokio::test]
    async fn an_older_version_is_never_taken() {
        for limit in [None, Some(60_000)] {
            let mut isis = isis_with_limit(limit);
            receive(&mut isis, 0, 2);
            receive(&mut isis, 0, 1);
            assert_eq!(held(&isis, 0), Some(2), "limit {limit:?}");
        }
    }

    /// The purge of fragment `fragment` at version `seq` arrives on the
    /// circuit.
    fn receive_purge(isis: &mut Isis, fragment: u8, seq: u32) {
        let lsp = IsisLsp {
            lsp_id: lsp_id(fragment),
            hold_time: 0,
            seq_number: seq,
            ..Default::default()
        };
        let mut top = isis.link_top(IFINDEX).unwrap();
        insert_lsp(&mut top, Level::L2, lsp, Vec::new());
    }

    /// Whether what the database holds of fragment `fragment` is a purge.
    fn purged(isis: &Isis, fragment: u8) -> Option<bool> {
        isis.lsdb
            .get(&Level::L2)
            .get(&lsp_id(fragment))
            .map(|lsa| lsa.lsp.hold_time == 0)
    }

    /// A purge has the sequence number of the LSP it purges, and it is
    /// stored over that LSP.
    #[tokio::test]
    async fn a_purge_with_the_sequence_number_held_is_stored() {
        let mut isis = isis_with_limit(None);
        receive(&mut isis, 0, 5);
        assert_eq!(purged(&isis, 0), Some(false));
        receive_purge(&mut isis, 0, 5);
        assert_eq!(held(&isis, 0), Some(5));
        assert_eq!(purged(&isis, 0), Some(true));
    }

    /// The LSP a purge has purged does not come back over it.
    #[tokio::test]
    async fn the_lsp_a_purge_held_has_purged_is_not_stored() {
        let mut isis = isis_with_limit(None);
        receive_purge(&mut isis, 0, 5);
        receive(&mut isis, 0, 5);
        assert_eq!(purged(&isis, 0), Some(true));
    }

    /// A purge of an older version than the one held is older, and a
    /// newer version than the purge held is newer: the sequence number
    /// comes first.
    #[tokio::test]
    async fn a_sequence_number_comes_before_a_purge() {
        let mut isis = isis_with_limit(None);
        receive(&mut isis, 0, 5);
        receive_purge(&mut isis, 0, 4);
        assert_eq!((held(&isis, 0), purged(&isis, 0)), (Some(5), Some(false)));

        receive_purge(&mut isis, 1, 5);
        receive(&mut isis, 1, 6);
        assert_eq!((held(&isis, 1), purged(&isis, 1)), (Some(6), Some(false)));
    }
}

#[cfg(test)]
mod recency_tests {
    use super::*;
    use std::cmp::Ordering;

    fn lsp(seq_number: u32, hold_time: u16) -> IsisLsp {
        IsisLsp {
            seq_number,
            hold_time,
            ..Default::default()
        }
    }

    fn entry(seq_number: u32, hold_time: u16) -> IsisLspEntry {
        IsisLspEntry {
            seq_number,
            hold_time,
            ..Default::default()
        }
    }

    /// (sequence number, lifetime) of one version and of another, and
    /// what the first is to the second.
    const CASES: [((u32, u16), (u32, u16), Ordering); 9] = [
        // The larger sequence number is the newer.
        ((6, 1200), (5, 1200), Ordering::Greater),
        ((5, 1200), (6, 1200), Ordering::Less),
        // With the same sequence number, the purge is.
        ((5, 0), (5, 1200), Ordering::Greater),
        ((5, 1200), (5, 0), Ordering::Less),
        // Two with a lifetime, or two purges, are the same; how much
        // lifetime is left does not count.
        ((5, 1200), (5, 1), Ordering::Equal),
        ((5, 0), (5, 0), Ordering::Equal),
        // The sequence number comes first.
        ((6, 1200), (5, 0), Ordering::Greater),
        ((4, 0), (5, 1200), Ordering::Less),
        ((6, 0), (5, 0), Ordering::Greater),
    ];

    #[test]
    fn the_larger_sequence_number_is_the_newer_and_then_the_purge() {
        for (a, b, expected) in CASES {
            let of_lsps = Recency::of(&lsp(a.0, a.1)).cmp(&Recency::of(&lsp(b.0, b.1)));
            assert_eq!(of_lsps, expected, "LSP {a:?} to LSP {b:?}");
            let of_entry = Recency::of_entry(&entry(a.0, a.1)).cmp(&Recency::of(&lsp(b.0, b.1)));
            assert_eq!(of_entry, expected, "entry {a:?} to LSP {b:?}");
        }
    }
}

#[cfg(test)]
mod lsp_expiry_tests {
    use tokio::sync::mpsc::UnboundedReceiver;

    use super::*;
    use crate::isis::config::{IsisAuthConfig, IsisAuthType};
    use crate::isis::flood::srm_advertise;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::link::{IsisLink, LinkConfig, LinkState, LinkTimer};
    use crate::isis::{Isis, Packet, PacketMessage};

    const IFINDEX: u32 = 7;
    const OTHER_IFINDEX: u32 = 8;

    /// This router.
    fn own() -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, 1],
        }
    }

    /// The router whose LSPs run out.
    fn far() -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, 9],
        }
    }

    /// An instance, system 0000.0000.0001, with circuits 7 and 8 at
    /// Level 2, and what it hands to the wire.
    fn isis_with_two_circuits() -> (Isis, UnboundedReceiver<PacketMessage>) {
        let mut isis = fresh_isis();
        isis.config.net = "49.0097.0000.0000.0001.00".parse().unwrap();
        // The prefixes below are in the old-style TLV 128.
        isis.config.metric_style = Some(MetricStyle::Narrow);
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        for ifindex in [IFINDEX, OTHER_IFINDEX] {
            isis.links.insert(
                ifindex,
                IsisLink {
                    ifindex,
                    ptx: ptx.clone(),
                    _read_task: crate::context::Task::spawn(async {}),
                    flags: netlink_packet_route::link::LinkFlags::empty(),
                    circuit_id: 0,
                    config: LinkConfig::default(),
                    state: LinkState::default(),
                    timer: LinkTimer::default(),
                },
            );
            // An LSP is not sent on a circuit it does not fit.
            isis.links.get_mut(&ifindex).unwrap().state.mtu = 1500;
            isis.lsdb.get_mut(&Level::L2).adj_set(ifindex);
        }
        (isis, prx)
    }

    /// The flags of the far router's LSPs: a Level 2 router that is
    /// overloaded.
    const FLAGS: u8 = 0x07;

    /// Version 7 of fragment `fragment` of the far router's LSP, with
    /// this lifetime: a prefix of its own, and in fragment 0 the name
    /// of the router.
    fn fragment(fragment: u8, lifetime: u16) -> IsisLsp {
        let mut tlvs = vec![IsisTlv::IpIntReach(IsisTlvIpIntReach {
            entries: vec![IsisTlvIpReachEntry::new(
                format!("192.0.{fragment}.0/24").parse().unwrap(),
                20,
            )],
        })];
        if fragment == 0 {
            tlvs.push(IsisTlv::Hostname(IsisTlvHostname {
                hostname: "far".to_string(),
            }));
        }
        IsisLsp {
            lsp_id: IsisLspId::new(far(), 0, fragment),
            seq_number: 7,
            hold_time: lifetime,
            types: IsisLspTypes::from_bits(FLAGS),
            tlvs,
            ..Default::default()
        }
    }

    fn id(fragment: u8) -> IsisLspId {
        IsisLspId::new(far(), 0, fragment)
    }

    /// The purge of version 7 of fragment `fragment`, as a neighbour
    /// sends it: the header alone.
    fn purge(fragment: u8) -> IsisLsp {
        IsisLsp {
            lsp_id: id(fragment),
            seq_number: 7,
            types: IsisLspTypes::from_bits(FLAGS),
            ..Default::default()
        }
    }

    /// The LSP arrives on circuit 7, in the bytes it has on the wire.
    fn receive(isis: &mut Isis, mut lsp: IsisLsp) {
        let bytes = lsp_emit(&mut lsp, Level::L2, None).to_vec();
        let mut top = isis.link_top(IFINDEX).unwrap();
        insert_lsp(&mut top, Level::L2, lsp, bytes);
    }

    /// The timer of the entry runs out: it has nothing left on it.
    fn run_out(isis: &mut Isis, key: IsisLspId) {
        let lsa = isis.lsdb.get_mut(&Level::L2).map.get_mut(&key);
        lsa.expect("held").hold_timer = Some(Timer::once_ms(1, || async {}));
        std::thread::sleep(Duration::from_millis(2));
    }

    /// What the timer of an entry sends when it runs out is taken.
    fn timer_message(isis: &mut Isis, key: IsisLspId) {
        isis.process_msg(Message::Lsdb(LsdbEvent::HoldTimerExpire, Level::L2, key));
    }

    /// The lifetime of the LSP runs out.
    fn expire(isis: &mut Isis, key: IsisLspId) {
        run_out(isis, key);
        timer_message(isis, key);
    }

    fn held(isis: &Isis, key: IsisLspId) -> Option<&Lsa> {
        isis.lsdb.get(&Level::L2).get(&key)
    }

    /// The seconds left on the timer of the entry.
    fn timer_of(isis: &Isis, key: IsisLspId) -> u64 {
        let lsa = held(isis, key).expect("held");
        lsa.hold_timer.as_ref().expect("a timer").rem_sec()
    }

    fn is_marked(isis: &Isis, ifindex: u32, key: IsisLspId) -> bool {
        let flood = isis.lsdb.get(&Level::L2).adj.get(&ifindex).unwrap();
        flood.srm.0.contains_key(&key)
    }

    /// The purge this router makes of version 7 of an LSP.
    fn purge_originator() -> Vec<IsisTlv> {
        vec![IsisTlv::PurgeOrigId(IsisTlvPurgeOrigId {
            originator: own(),
            received_from: None,
        })]
    }

    /// What a pass over the circuit sends: each LSP, read off the wire.
    fn pass(
        isis: &mut Isis,
        prx: &mut UnboundedReceiver<PacketMessage>,
        ifindex: u32,
    ) -> Vec<IsisLsp> {
        let mut top = isis.link_top(ifindex).unwrap();
        srm_advertise(&mut top, Level::L2, ifindex);
        let mut out = Vec::new();
        while let Ok(PacketMessage::Send(packet, on, _, _)) = prx.try_recv() {
            assert_eq!(on, ifindex, "sent on the circuit of the pass");
            let Packet::Bytes(bytes) = packet else {
                panic!("an LSP is sent as the bytes kept of it");
            };
            assert!(is_valid_checksum(&bytes), "what is sent checks");
            let (_, packet) = parse(&bytes).expect("what is sent is read");
            let IsisPdu::L2Lsp(lsp) = packet.pdu else {
                panic!("a Level 2 LSP is sent");
            };
            out.push(lsp);
        }
        out
    }

    /// The far router's IPv4 prefixes, as the route computation has them.
    fn prefixes(isis: &Isis) -> Vec<String> {
        isis.reach_map
            .get(&Level::L2)
            .get(&Afi::Ip)
            .get(&far())
            .map(|entries| entries.iter().map(|e| e.prefix.to_string()).collect())
            .unwrap_or_default()
    }

    fn name(isis: &Isis) -> Option<String> {
        let name = isis.hostname.get(&Level::L2).get(&far());
        name.map(|(name, _)| name.clone())
    }

    /// An LSP with a second to live is its purge a second later: its
    /// header, with the sequence number and the flags it had and no
    /// lifetime, and this router named as the one that purges it. The
    /// purge is kept for a minute. This is the timer the LSP was stored
    /// with that runs out, and its message that is taken.
    #[tokio::test]
    async fn an_lsp_whose_lifetime_runs_out_becomes_its_purge() {
        let (mut isis, _prx) = isis_with_two_circuits();
        receive(&mut isis, fragment(0, 1));

        let mut expired = false;
        for _ in 0..64 {
            let wait = Duration::from_secs(3);
            let Ok(Some(msg)) = tokio::time::timeout(wait, isis.rx.recv()).await else {
                break;
            };
            expired = matches!(msg, Message::Lsdb(LsdbEvent::HoldTimerExpire, Level::L2, key) if key == id(0));
            isis.process_msg(msg);
            if expired {
                break;
            }
        }
        assert!(expired, "the timer of the LSP runs out");

        let lsa = held(&isis, id(0)).expect("the header is kept");
        assert_eq!(lsa.lsp.lsp_id, id(0));
        assert_eq!(lsa.lsp.seq_number, 7);
        assert_eq!(lsa.lsp.hold_time, 0);
        assert_eq!(lsa.lsp.types.into_bits(), FLAGS);
        assert_eq!(lsa.lsp.tlvs, purge_originator());
        assert!((58..=60).contains(&timer_of(&isis, id(0))));
    }

    /// The purge is sent on every circuit, the one the LSP came in on
    /// as well: its lifetime ran out here, no neighbour sent the purge.
    #[tokio::test]
    async fn the_purge_goes_out_on_every_circuit() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        receive(&mut isis, fragment(0, 1200));
        assert!(!is_marked(&isis, IFINDEX, id(0)));
        assert!(!is_marked(&isis, OTHER_IFINDEX, id(0)));

        expire(&mut isis, id(0));

        for ifindex in [IFINDEX, OTHER_IFINDEX] {
            assert!(is_marked(&isis, ifindex, id(0)), "circuit {ifindex}");
            let sent = pass(&mut isis, &mut prx, ifindex);
            let [purge] = &sent[..] else {
                panic!("the purge goes out on circuit {ifindex}: {sent:?}");
            };
            assert_eq!(purge.lsp_id, id(0));
            assert_eq!(purge.seq_number, 7);
            assert_eq!(purge.hold_time, 0);
            assert_eq!(purge.types.into_bits(), FLAGS);
            assert_eq!(purge.tlvs, purge_originator());
        }
    }

    /// Nothing is routed by an LSP that ran out: what it said of its
    /// router is forgotten, and the routes are computed again.
    #[tokio::test]
    async fn nothing_is_routed_by_an_lsp_that_ran_out() {
        let (mut isis, _prx) = isis_with_two_circuits();
        receive(&mut isis, fragment(0, 1200));
        assert_eq!(prefixes(&isis), ["192.0.0.0/24"]);
        assert_eq!(name(&isis).as_deref(), Some("far"));
        // The computation the arrival of the LSP asked for has run.
        *isis.spf_timer.get_mut(&Level::L2) = None;

        expire(&mut isis, id(0));

        assert!(prefixes(&isis).is_empty());
        assert_eq!(name(&isis), None);
        assert!(isis.spf_timer.get(&Level::L2).is_some());
    }

    /// The fragments of a router have each their lifetime. One that runs
    /// out is purged alone: the other is held and routed by as before.
    #[tokio::test]
    async fn only_the_fragment_that_ran_out_is_purged() {
        let (mut isis, _prx) = isis_with_two_circuits();
        receive(&mut isis, fragment(0, 1200));
        receive(&mut isis, fragment(1, 1200));
        assert_eq!(prefixes(&isis), ["192.0.0.0/24", "192.0.1.0/24"]);
        *isis.spf_timer.get_mut(&Level::L2) = None;

        expire(&mut isis, id(1));

        assert_eq!(held(&isis, id(1)).expect("kept").lsp.hold_time, 0);
        assert_eq!(held(&isis, id(0)).expect("held").lsp.hold_time, 1200);
        assert!(!is_marked(&isis, IFINDEX, id(0)));
        assert!(!is_marked(&isis, OTHER_IFINDEX, id(0)));
        assert_eq!(prefixes(&isis), ["192.0.0.0/24"]);
        assert_eq!(name(&isis).as_deref(), Some("far"));
        assert!(isis.spf_timer.get(&Level::L2).is_some());
    }

    /// The LSP of a LAN runs out as any other does.
    #[tokio::test]
    async fn the_lsp_of_a_lan_that_runs_out_is_purged_too() {
        let (mut isis, _prx) = isis_with_two_circuits();
        let lan = IsisLspId::new(far(), 2, 0);
        let lsp = IsisLsp {
            lsp_id: lan,
            ..fragment(0, 1200)
        };
        receive(&mut isis, lsp);
        *isis.spf_timer.get_mut(&Level::L2) = None;

        expire(&mut isis, lan);

        let lsa = held(&isis, lan).expect("the header is kept");
        assert_eq!((lsa.lsp.seq_number, lsa.lsp.hold_time), (7, 0));
        assert_eq!(lsa.lsp.tlvs, purge_originator());
        assert!(is_marked(&isis, IFINDEX, lan));
        assert!(is_marked(&isis, OTHER_IFINDEX, lan));
        assert!(isis.spf_timer.get(&Level::L2).is_some());
    }

    /// A purge is kept for a minute and goes at the end of it, the one
    /// made here and the one a neighbour sent alike. It is not purged
    /// once more, and nothing more is sent of it.
    #[tokio::test]
    async fn a_purge_goes_at_the_end_of_the_minute_it_is_kept() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        // Fragment 0 runs out here. The purge of fragment 1 arrives.
        receive(&mut isis, fragment(0, 1200));
        expire(&mut isis, id(0));
        receive(&mut isis, purge(1));
        for ifindex in [IFINDEX, OTHER_IFINDEX] {
            pass(&mut isis, &mut prx, ifindex);
        }

        for n in [0, 1] {
            assert!((58..=60).contains(&timer_of(&isis, id(n))), "{n}");
            expire(&mut isis, id(n));
            assert!(held(&isis, id(n)).is_none(), "fragment {n} is forgotten");
        }
        for ifindex in [IFINDEX, OTHER_IFINDEX] {
            assert!(pass(&mut isis, &mut prx, ifindex).is_empty());
        }
    }

    /// When a purge goes the routes are computed again, with whatever
    /// TLVs it had: a router that does not strip an LSP whose lifetime
    /// runs out sends the purge so. They were not computed. The same for
    /// the LSP of a LAN, which the route computation alone reads.
    #[tokio::test]
    async fn the_routes_are_computed_again_when_a_purge_goes() {
        let (mut isis, _prx) = isis_with_two_circuits();
        let lan = IsisLspId::new(far(), 2, 0);
        receive(&mut isis, fragment(0, 1200));
        receive(&mut isis, fragment(1, 0));
        let lsp = IsisLsp {
            lsp_id: lan,
            ..fragment(0, 0)
        };
        receive(&mut isis, lsp);

        for key in [id(1), lan] {
            *isis.spf_timer.get_mut(&Level::L2) = None;
            expire(&mut isis, key);
            assert!(held(&isis, key).is_none(), "{key} is forgotten");
            assert!(isis.spf_timer.get(&Level::L2).is_some(), "{key}");
        }
        assert_eq!(prefixes(&isis), ["192.0.0.0/24"]);
        assert_eq!(name(&isis).as_deref(), Some("far"));
    }

    /// A neighbour where an LSP runs out may send the whole LSP with no
    /// lifetime, and not its header alone (FRR does). It is a purge all
    /// the same. It is kept for its minute as it arrived, and nothing
    /// of it is read: the prefixes of the fragment go, the routes are
    /// computed again, and with LSP number zero the name of the router
    /// goes too.
    ///
    /// The TLVs were read for that minute, and the routes to a router
    /// that was gone stayed as long.
    #[tokio::test]
    async fn nothing_is_read_from_an_lsp_that_arrives_with_no_lifetime() {
        let (mut isis, _prx) = isis_with_two_circuits();
        receive(&mut isis, fragment(0, 1200));
        receive(&mut isis, fragment(1, 1200));
        assert_eq!(prefixes(&isis), ["192.0.0.0/24", "192.0.1.0/24"]);
        *isis.spf_timer.get_mut(&Level::L2) = None;

        receive(&mut isis, fragment(1, 0));

        let lsa = held(&isis, id(1)).expect("the purge is kept");
        assert_eq!(lsa.lsp.hold_time, 0);
        assert_eq!(lsa.lsp.tlvs, fragment(1, 0).tlvs, "as it arrived");
        assert!((58..=60).contains(&timer_of(&isis, id(1))));
        assert_eq!(prefixes(&isis), ["192.0.0.0/24"]);
        assert_eq!(name(&isis).as_deref(), Some("far"));
        assert!(isis.spf_timer.get(&Level::L2).is_some());

        receive(&mut isis, fragment(0, 0));

        assert!(prefixes(&isis).is_empty());
        assert_eq!(name(&isis), None);
    }

    /// A change of metric style reads the prefixes of every router
    /// again, out of the LSPs that have lifetime left.
    #[tokio::test]
    async fn a_change_of_metric_style_reads_no_lsp_without_lifetime() {
        let (mut isis, _prx) = isis_with_two_circuits();
        receive(&mut isis, fragment(0, 1200));
        receive(&mut isis, fragment(1, 0));

        rebuild_reach_v4(&mut isis.top(), Level::L2);

        assert_eq!(prefixes(&isis), ["192.0.0.0/24"]);
    }

    /// The message of a timer waits its turn. When a newer version of
    /// the LSP is taken in the meantime, the message finds that version,
    /// whose timer has only started: nothing has run out, and nothing
    /// is done. The same for a purge with some of its minute left.
    #[tokio::test]
    async fn the_timer_of_a_version_since_replaced_does_nothing() {
        let (mut isis, mut prx) = isis_with_two_circuits();
        receive(&mut isis, fragment(0, 1200));
        receive(&mut isis, purge(1));
        *isis.spf_timer.get_mut(&Level::L2) = None;

        for n in [0, 1] {
            timer_message(&mut isis, id(n));
        }

        let lsa = held(&isis, id(0)).expect("held");
        assert_eq!(lsa.lsp.hold_time, 1200);
        assert_eq!(lsa.lsp.tlvs, fragment(0, 1200).tlvs);
        assert!(held(&isis, id(1)).is_some(), "the purge is kept");
        for ifindex in [IFINDEX, OTHER_IFINDEX] {
            assert!(pass(&mut isis, &mut prx, ifindex).is_empty());
        }
        assert_eq!(prefixes(&isis), ["192.0.0.0/24"]);
        assert!(isis.spf_timer.get(&Level::L2).is_none());
    }

    /// The purge is authenticated as the LSPs this router originates
    /// are: a neighbour that checks its LSPs takes no purge without.
    #[tokio::test]
    async fn the_purge_is_authenticated_as_the_routers_own_lsps_are() {
        let (mut isis, _prx) = isis_with_two_circuits();
        isis.config.domain_password = IsisAuthConfig {
            password: Some("secret".to_string()),
            auth_type: IsisAuthType::Text,
            ..Default::default()
        };
        receive(&mut isis, fragment(0, 1200));

        expire(&mut isis, id(0));

        let lsa = held(&isis, id(0)).expect("the header is kept");
        let [IsisTlv::PurgeOrigId(_), IsisTlv::Auth(_)] = &lsa.lsp.tlvs[..] else {
            panic!("who purges it, and the password: {:?}", lsa.lsp.tlvs);
        };
        let (_, packet) = parse(&lsa.bytes).expect("the bytes kept are read");
        let IsisPdu::L2Lsp(kept) = packet.pdu else {
            panic!("a Level 2 LSP is kept");
        };
        assert_eq!(kept.tlvs, lsa.lsp.tlvs);
    }
}

#[cfg(test)]
#[path = "tests/rfc9352_locator_install.rs"]
mod rfc9352_locator_install_tests;
