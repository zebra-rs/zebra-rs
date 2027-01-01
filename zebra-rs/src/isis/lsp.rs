use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use bytes::BytesMut;
use ipnet::{Ipv4Net, Ipv6Net};
use isis_packet::neigh::{self, IsisSubAdjSid};
use isis_packet::prefix::{self, Ipv4ControlInfo, Ipv6ControlInfo, Srv6TlvFlags};
use isis_packet::*;

use crate::context::Timer;
use crate::isis::config::{
    IsisRedistAfi, IsisRedistLevel, IsisRedistMetricType, IsisRedistSource, IsisRedistribute,
};
use crate::isis_event_trace;
use crate::rib::util::IpNetExt;
use crate::rib::{DEFAULT_BLOCK_NAME, Locator, LocatorBehavior, MacAddr};

/// Per ISO 10589 §7.3.16.4, the additional grace beyond MaxAge a
/// purged LSP needs before any surviving copy is fully evicted from
/// every LSDB. Cisco treats this as a non-configurable constant.
const ZERO_AGE_LIFETIME: u16 = 60;

/// LSP PDU fixed-header overhead on the wire: the outer
/// `IsisPacket` header (8 bytes) plus the `IsisLsp` body's fixed
/// fields (pdu_len + hold_time + lsp_id + seq_number + checksum +
/// types = 19 bytes). Matches ISO 10589 length_indicator(L1Lsp) =
/// 27. The bin-packer subtracts this from the configured
/// originatingLSPBufferSize to get the per-fragment TLV byte budget.
const LSP_PDU_OVERHEAD: usize = 27;

/// Maximum TLV on-wire size (2-byte TL header + 255-byte value).
/// The 8-bit Length field silently wraps for larger TLVs, so the
/// per-instance splitter shards distributable TLVs whose entry
/// list overflows this boundary into multiple TLV instances of
/// the same type before the packer ever sees them.
const TLV_WIRE_MAX: usize = 257;

/// Stable identity for a single-entry distributable TLV instance.
/// Lets the packer place this TLV in the same fragment it lived in
/// last time we originated — so adding or removing a neighbor only
/// shifts that one TLV instead of reshuffling the whole set.
///
/// Multi-entry TLVs (TLV 135 / 236 / 237 / 222 with more than one
/// entry per instance) are not keyed in this first cut; the
/// splitter shards them and each shard's identity depends on entry
/// ordering, so per-entry stability needs a different model. Those
/// TLVs go through the greedy fall-back path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlvKey {
    /// TLV 22 instance with exactly one neighbor entry. Our LSP
    /// builder emits one such instance per local adjacency, so the
    /// key uniquely identifies a per-adjacency TLV.
    ExtIsReach(IsisNeighborId),
}

/// Return the stable key for a TLV instance, if one is defined.
/// Used both for "where did this TLV go last time?" lookups and
/// for "record where this TLV ended up this time" writes.
pub(super) fn key_for_tlv(tlv: &IsisTlv) -> Option<TlvKey> {
    match tlv {
        IsisTlv::ExtIsReach(t) if t.entries.len() == 1 => {
            Some(TlvKey::ExtIsReach(t.entries[0].neighbor_id))
        }
        _ => None,
    }
}

use super::auth;
use super::config::{IsisAuthConfig, IsisAuthType, IsisConfig, MtId};
use super::graph::ReachTopology;
use super::ifsm::has_level;
use super::inst::{IsisTop, Message};
use super::level::Level;
use super::link::{IsisLinks, LinkTop};
use super::nfsm::NfsmState;

/// Decide which block this IS-IS instance should subscribe to.
///
/// `segment-routing mpls` enabled subscribes to the canonical "default"
/// block seeded by the RIB. When SR-MPLS is disabled there is no
/// subscription.
pub(super) fn target_block_name(cfg: &IsisConfig) -> Option<String> {
    if !cfg.sr_mpls_enabled {
        return None;
    }
    Some(DEFAULT_BLOCK_NAME.to_string())
}

/// Decide which locator this IS-IS instance should subscribe to.
///
/// SRv6 has no default locator: an enabled `segment-routing srv6` without
/// a `locator` selection means "no SRv6 SID TLV will be originated", so
/// no watch is registered.
pub(super) fn target_locator_name(cfg: &IsisConfig) -> Option<String> {
    if !cfg.sr_srv6_enabled {
        return None;
    }
    cfg.sr_srv6_locator.clone()
}

/// Resolve a pseudonode `neighbor_id` (sys_id + pseudo_id) back to the
/// local `ifindex` of the link where we currently hold the matching
/// DIS adjacency at `level`. Returns `None` when no link owns that
/// pseudonode — in that case the caller must skip origination, since
/// emitting an LSP without a real DIS link produces a corrupt
/// self-LSP (historical bug: invalid lsp_id, see issue tracking
/// `0000.0000.0000.00-00` injection).
pub fn resolve_dis_ifindex(
    links: &IsisLinks,
    level: Level,
    neighbor_id: IsisNeighborId,
) -> Option<u32> {
    links
        .iter()
        .find_map(|(idx, link)| match link.state.adj.get(&level) {
            Some((adj, _)) if *adj == neighbor_id => Some(*idx),
            _ => None,
        })
}

/// Entry-bearing TLV the splitter below can shard into multiple
/// instances of the same TLV type. `fresh` clones the per-instance
/// header (the 2-byte MT ID on TLV 222/237) with an empty entry
/// list.
trait SplittableTlv: Clone + Into<IsisTlv> {
    type Entry;
    fn fresh(&self) -> Self;
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry>;
    fn into_entries(self) -> Vec<Self::Entry>;
    /// True (unsaturated) value length of the growing instance —
    /// delegates to the codec so sizing has one source of truth.
    fn value_wire_len(&self) -> usize;
}

impl SplittableTlv for IsisTlvExtIpReach {
    type Entry = IsisTlvExtIpReachEntry;
    fn fresh(&self) -> Self {
        Self::default()
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.entries
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.entries
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvExtIpReach::value_wire_len(self)
    }
}

impl SplittableTlv for IsisTlvIpv6Reach {
    type Entry = IsisTlvIpv6ReachEntry;
    fn fresh(&self) -> Self {
        Self::default()
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.entries
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.entries
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvIpv6Reach::value_wire_len(self)
    }
}

impl SplittableTlv for IsisTlvMtIsReach {
    type Entry = IsisTlvExtIsReachEntry;
    fn fresh(&self) -> Self {
        Self {
            mt: self.mt,
            entries: Vec::new(),
        }
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.entries
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.entries
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvMtIsReach::value_wire_len(self)
    }
}

impl SplittableTlv for IsisTlvIsReach {
    type Entry = IsisTlvIsReachEntry;
    fn fresh(&self) -> Self {
        Self {
            virtual_flag: self.virtual_flag,
            entries: Vec::new(),
        }
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.entries
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.entries
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvIsReach::value_wire_len(self)
    }
}

impl<const CODE: u8> SplittableTlv for IsisTlvIpReach<CODE>
where
    Self: Into<IsisTlv>,
{
    type Entry = IsisTlvIpReachEntry;
    fn fresh(&self) -> Self {
        Self::default()
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.entries
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.entries
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvIpReach::<CODE>::value_wire_len(self)
    }
}

impl SplittableTlv for IsisTlvMtIpv6Reach {
    type Entry = IsisTlvIpv6ReachEntry;
    fn fresh(&self) -> Self {
        Self {
            mt: self.mt,
            entries: Vec::new(),
        }
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.entries
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.entries
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvMtIpv6Reach::value_wire_len(self)
    }
}

impl SplittableTlv for IsisTlvSrv6 {
    type Entry = Srv6Locator;
    fn fresh(&self) -> Self {
        Self {
            flags: self.flags,
            locators: Vec::new(),
        }
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.locators
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.locators
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvSrv6::value_wire_len(self)
    }
}

impl SplittableTlv for IsisTlvExtIsReach {
    type Entry = IsisTlvExtIsReachEntry;
    fn fresh(&self) -> Self {
        Self::default()
    }
    fn entries_mut(&mut self) -> &mut Vec<Self::Entry> {
        &mut self.entries
    }
    fn into_entries(self) -> Vec<Self::Entry> {
        self.entries
    }
    fn value_wire_len(&self) -> usize {
        IsisTlvExtIsReach::value_wire_len(self)
    }
}

/// `entry` with `subs` after its own sub-TLVs, as more entries like it when
/// one does not `fits` in a TLV: each has the sub-TLVs of `entry` and, in
/// order, a share of `subs`.
fn split_entry<E: Clone, S>(
    entry: E,
    subs: Vec<S>,
    subs_of: fn(&mut E) -> &mut Vec<S>,
    fits: impl Fn(&E) -> bool,
) -> Vec<E> {
    let mut out = Vec::new();
    let mut current = entry.clone();
    let mut shared = 0;
    for sub in subs {
        subs_of(&mut current).push(sub);
        shared += 1;
        if shared > 1 && !fits(&current) {
            let latest = subs_of(&mut current).pop();
            out.push(std::mem::replace(&mut current, entry.clone()));
            subs_of(&mut current).extend(latest);
            shared = 1;
        }
    }
    out.push(current);
    out
}

/// Split an IS Reach entry whose SIDs do not fit in one TLV: on a LAN it
/// has a SID, and one more for each Flexible Algorithm, for every router
/// there. RFC 9352 §8.2: "multiple TLVs for the same DIS neighbor may be
/// required in order to advertise all the SRv6 SIDs associated with that
/// neighbor." Each entry is the link to a router that reads it, so each has
/// the link's attributes: one without them would be a link that a Flexible
/// Algorithm excluding the affinity still takes.
fn split_is_reach_entry(mut entry: IsisTlvExtIsReachEntry) -> Vec<IsisTlvExtIsReachEntry> {
    use neigh::IsisSubTlv::*;
    let (sids, link) = std::mem::take(&mut entry.subs)
        .into_iter()
        .partition(|sub| {
            matches!(
                sub,
                AdjSid(_) | LanAdjSid(_) | Srv6EndXSid(_) | Srv6LanEndXSid(_)
            )
        });
    entry.subs = link;
    split_entry(
        entry,
        sids,
        |entry| &mut entry.subs,
        |entry| {
            let alone = IsisTlvMtIsReach {
                mt: MultiTopologyId::from(0),
                entries: vec![entry.clone()],
            };
            2 + alone.value_wire_len() <= TLV_WIRE_MAX
        },
    )
}

/// Split a locator entry whose SIDs do not fit in one TLV. RFC 9352 §7.2:
/// "In cases where the number of SRv6 End SID sub-TLVs exceeds the capacity
/// of a single TLV, multiple Locator TLVs for the same locator MAY be
/// advertised."
fn split_srv6_locator(mut locator: Srv6Locator) -> Vec<Srv6Locator> {
    let sids = std::mem::take(&mut locator.subs);
    split_entry(
        locator,
        sids,
        |locator| &mut locator.subs,
        |locator| {
            let alone = IsisTlvSrv6 {
                locators: vec![locator.clone()],
                ..Default::default()
            };
            2 + alone.value_wire_len() <= TLV_WIRE_MAX
        },
    )
}

/// Split a TLV whose serialized value would overflow the 8-bit
/// Length field into multiple TLV instances of the same type, each
/// ≤ 255 value-bytes. Entries are distributed left-to-right;
/// placement is stable per entry order. Covers TLV 22 (Extended IS
/// Reachability), 27 (SRv6 Locator), 135 (Extended IP Reachability), 236
/// (IPv6 Reachability), 222 (MT IS Reachability) and 237 (MT IPv6
/// Reachability); the MT variants and TLV 27 keep their MT ID prefix on
/// every output instance. Covers the old-style TLVs 2, 128 and 130 too,
/// whose fixed-size entries make that 23 neighbours or 21 prefixes an
/// instance; TLV 2 keeps its Virtual Flag on each.
fn split_tlv_entries<T: SplittableTlv>(t: T) -> Vec<IsisTlv> {
    let template = t.fresh();
    let mut out: Vec<IsisTlv> = Vec::new();
    let mut current = template.clone();
    for entry in t.into_entries() {
        current.entries_mut().push(entry);
        // Arithmetic probe (2-byte TL header + unsaturated value
        // length). The old probe cloned the growing TLV and fully
        // serialized it after every entry pushed — O(n²)
        // alloc+serialize per LSP regeneration.
        if 2 + current.value_wire_len() > TLV_WIRE_MAX {
            let latest = current.entries_mut().pop().expect("just pushed");
            if !current.entries_mut().is_empty() {
                out.push(current.into());
            }
            current = template.clone();
            current.entries_mut().push(latest);
        }
    }
    if !current.entries_mut().is_empty() {
        out.push(current.into());
    }
    out
}

/// Shard any distributable TLV whose on-wire size exceeds the
/// 257-byte TLV-instance ceiling into multiple instances of the
/// same TLV type. TLVs already within budget pass through
/// unchanged, and so do variants without an entry list.
fn split_distributable_at_255(tlv: IsisTlv) -> Vec<IsisTlv> {
    if tlv.wire_len() <= TLV_WIRE_MAX {
        return vec![tlv];
    }
    match tlv {
        IsisTlv::ExtIpReach(t) => split_tlv_entries(t),
        IsisTlv::Ipv6Reach(t) => split_tlv_entries(t),
        IsisTlv::ExtIsReach(mut t) => {
            t.entries = t
                .entries
                .into_iter()
                .flat_map(split_is_reach_entry)
                .collect();
            split_tlv_entries(t)
        }
        IsisTlv::MtIsReach(mut t) => {
            t.entries = t
                .entries
                .into_iter()
                .flat_map(split_is_reach_entry)
                .collect();
            split_tlv_entries(t)
        }
        IsisTlv::MtIpv6Reach(t) => split_tlv_entries(t),
        IsisTlv::IsReach(t) => split_tlv_entries(t),
        IsisTlv::IpIntReach(t) => split_tlv_entries(t),
        IsisTlv::IpExtReach(t) => split_tlv_entries(t),
        IsisTlv::Srv6(mut t) => {
            t.locators = t
                .locators
                .into_iter()
                .flat_map(split_srv6_locator)
                .collect();
            split_tlv_entries(t)
        }
        other => vec![other],
    }
}

/// Greedy first-fit bin-packing of a self-originated TLV set into
/// LSP fragments. Fragment 0 always exists and carries the anchor
/// TLVs (area address, hostname, capability, etc. — TLVs that the
/// IS-IS spec permits in fragment 0 only). Distributable TLVs
/// (reach entries, SRv6 locators, ...) flow into the lowest-numbered
/// fragment that has room; a new fragment opens when no existing
/// one can hold the next TLV.
///
/// Each fragment's `seq_number` is left at 0 on return; the caller
/// resolves seq per fragment ID against the LSDB (with the per-frag
/// wrap-detection rules) before emit. Likewise the caller stamps
/// OL/ATT bits on `types`; today those bits ride identically on
/// every fragment because we don't expose them yet.
///
/// LSPDBOverflow (RFC 5311 territory — > 256 fragments) is logged
/// and the trailing TLVs are dropped. A future extension via RFC
/// 5311 virtual sys-IDs will widen the namespace.
fn pack_into_fragments(
    anchors: Vec<IsisTlv>,
    distributable: Vec<IsisTlv>,
    base: IsisNeighborId,
    types: IsisLspTypes,
    hold_time: u16,
    lsp_mtu_size: u16,
    memory: Option<&BTreeMap<TlvKey, u8>>,
) -> Vec<IsisLsp> {
    let mtu = lsp_mtu_size as usize;
    let budget = mtu.saturating_sub(LSP_PDU_OVERHEAD);

    let mut frags: Vec<IsisLsp> = Vec::new();
    let mut frag_bytes: Vec<usize> = Vec::new();

    // Fragment 0 starts with the anchor TLVs. If they alone exceed
    // the budget the originator is misconfigured (lsp-mtu-size too
    // small to even carry the per-node attributes); proceed anyway
    // and let the wire emit silently truncate — operators will see
    // it immediately in `show isis database`.
    let anchor_bytes: usize = anchors.iter().map(|t| t.wire_len()).sum();
    frags.push(IsisLsp {
        hold_time,
        lsp_id: IsisLspId::from_neighbor_id(base, 0),
        types,
        tlvs: anchors,
        ..Default::default()
    });
    frag_bytes.push(anchor_bytes);

    // Pre-open any non-zero fragments that the memory expects to
    // exist, so a hint pointing at frag 5 finds a slot even if
    // earlier-in-iteration TLVs haven't filled up frags 1..4 yet.
    // Empty fragments at the tail are valid wire output — receivers
    // accept them — and the tail-purge logic in
    // `process_lsp_originate` retires any that go unused.
    if let Some(m) = memory
        && let Some(&max_hint) = m.values().max()
        && max_hint > 0
    {
        for i in 1..=max_hint as usize {
            if i >= frags.len() {
                let frag_id = i as u8;
                frags.push(IsisLsp {
                    hold_time,
                    lsp_id: IsisLspId::from_neighbor_id(base, frag_id),
                    types,
                    tlvs: Vec::new(),
                    ..Default::default()
                });
                frag_bytes.push(0);
            }
        }
    }

    for tlv in distributable {
        let n = tlv.wire_len();

        // Honor the placement memory first: if this TLV has a stable
        // key and the remembered fragment still has room, slot it
        // there. Falls through to greedy when the hint is stale (no
        // remembered fragment, fragment gone, or doesn't fit).
        let hint = memory
            .and_then(|m| key_for_tlv(&tlv).and_then(|k| m.get(&k)))
            .copied();
        let target = hint
            .filter(|&h| (h as usize) < frags.len() && frag_bytes[h as usize] + n <= budget)
            .map(|h| h as usize)
            .or_else(|| (0..frags.len()).find(|&i| frag_bytes[i] + n <= budget));

        match target {
            Some(i) => {
                frags[i].tlvs.push(tlv);
                frag_bytes[i] += n;
            }
            None => {
                if frags.len() >= 256 {
                    tracing::warn!(
                        "[LspPack] LSPDBOverflow: cannot fit TLV (wire_len={}) in any of 256 fragments; dropping",
                        n
                    );
                    break;
                }
                let frag_id = frags.len() as u8;
                frags.push(IsisLsp {
                    hold_time,
                    lsp_id: IsisLspId::from_neighbor_id(base, frag_id),
                    types,
                    tlvs: vec![tlv],
                    ..Default::default()
                });
                frag_bytes.push(n);
            }
        }
    }

    // Drop trailing empty fragments — these are pre-opened slots
    // for hints that turned out to be stale (or never reached).
    // Keeping them would emit empty LSPs and trigger tail-purge
    // unnecessarily on the very next origination.
    while frags.len() > 1 && frag_bytes.last() == Some(&0) {
        frags.pop();
        frag_bytes.pop();
    }

    frags
}

/// The members a pseudonode LSP lists, each with the code of the TLV
/// that lists it: 22, or the old-style 2. What a pseudonode LSP says is
/// this set and nothing else, so two that agree on it say the same.
pub(super) fn pseudonode_members(lsp: &IsisLsp) -> Vec<(u8, IsisNeighborId)> {
    let mut members = Vec::new();
    for tlv in &lsp.tlvs {
        match tlv {
            IsisTlv::ExtIsReach(reach) => {
                let code = IsisTlvType::ExtIsReach.into();
                members.extend(reach.entries.iter().map(|e| (code, e.neighbor_id)));
            }
            IsisTlv::IsReach(reach) => {
                let code = IsisTlvType::IsReach.into();
                members.extend(reach.entries.iter().map(|e| (code, e.neighbor_id)));
            }
            _ => {}
        }
    }
    members
}

pub fn dis_generate(
    top: &mut IsisTop,
    level: Level,
    ifindex: u32,
    base: Option<u32>,
) -> Vec<IsisLsp> {
    let neighbor_id = if let Some(link) = top.links.get(&ifindex)
        && let Some((adj, _)) = link.state.adj.get(&level)
    {
        *adj
    } else {
        return Vec::new();
    };

    let frag0_id = IsisLspId::from_neighbor_id(neighbor_id, 0);
    // Pseudonode LSPs ride the same overload posture as the DIS's
    // own router LSP — when we're flagged overloaded post-restart
    // (RFC 5306 §3.1 exit-failure), the LAN's pseudonode is too.
    let types = IsisLspTypes::from(level.digit()).with_ol_bits(top.overloaded);

    // List the DIS itself plus every Up neighbor on this LAN, each at
    // metric 0, then defer to the same splitter/packer used by router
    // LSPs. Pseudonode LSPs carry no anchor TLVs (no hostname / cap /
    // OL bit lives here — those belong to the DIS's own router LSP).
    // The list goes in TLV 22, in the old-style TLV 2, or in both, as
    // the metric style has it: a router that computes from narrow
    // metrics finds the LAN's members in TLV 2 alone.
    let mut members = vec![IsisNeighborId::from_sys_id(&top.config.net.sys_id(), 0)];
    if let Some(link) = top.links.get(&ifindex) {
        for (sys_id, nbr) in link.state.nbrs.get(&level).iter() {
            if nbr.state == NfsmState::Up {
                members.push(IsisNeighborId::from_sys_id(sys_id, 0));
            }
        }
    }

    let style = top.config.metric_style();
    let mut distributable: Vec<IsisTlv> = Vec::new();
    if style.sends_wide() {
        let is_reach = IsisTlvExtIsReach {
            entries: members
                .iter()
                .map(|neighbor_id| IsisTlvExtIsReachEntry {
                    neighbor_id: *neighbor_id,
                    metric: 0,
                    subs: vec![],
                })
                .collect(),
        };
        distributable.extend(split_distributable_at_255(IsisTlv::ExtIsReach(is_reach)));
    }
    if style.sends_narrow() {
        let is_reach = IsisTlvIsReach {
            virtual_flag: 0,
            entries: members
                .iter()
                .map(|neighbor_id| IsisTlvIsReachEntry::new(*neighbor_id, 0))
                .collect(),
        };
        distributable.extend(split_distributable_at_255(is_reach.into()));
    }

    // RFC 9666 §4.2: pseudonodes within the Inside Area MUST also
    // advertise the Area Proxy TLV in their L2 LSP — an Inside Edge
    // Router recognizes inside L2 LSPs (router and pseudonode alike)
    // by this TLV when filtering toward Outside Routers.
    let anchors: Vec<IsisTlv> = if level == Level::L2 && top.config.area_proxy {
        vec![IsisTlvAreaProxy::default().into()]
    } else {
        Vec::new()
    };

    // Pseudonode LSPs don't use placement memory today — see
    // `Isis::lsp_placement_memory`. The LAN's neighbor list rarely
    // churns once DIS election settles, so the cost-benefit of a
    // per-pseudonode memory map isn't there yet.
    let mut fragments = pack_into_fragments(
        anchors,
        distributable,
        neighbor_id,
        types,
        top.config.hold_time(),
        top.config.lsp_mtu_size(),
        None,
    );

    // Resolve seq numbers per fragment. Fragment 0 honors `base`
    // (the seq we saw a peer reflect at us, ISO 10589 §7.3.16.4) in
    // addition to the existing LSDB seq. Higher fragments derive
    // from their own LSDB entries with saturating_add. Per-fragment
    // seq-wrap detection mirrors the router-LSP behaviour: only
    // fragment 0's wrap freezes origination of the whole pseudonode
    // LSP set (a receiver with frag 0 missing can't enumerate the
    // LAN's members at all), so for higher fragments we fall back
    // to the simple existing+1 rule without arming a freeze. A
    // dedicated per-fragment pseudonode freeze would mirror the
    // router-LSP path; deferred until the wrap actually fires here.
    for frag in fragments.iter_mut() {
        if frag.lsp_id.fragment_id() == 0 {
            let existing = top
                .lsdb
                .get(&level)
                .get(&frag0_id)
                .map(|x| x.lsp.seq_number);
            frag.seq_number = match (existing, base) {
                (Some(e), Some(b)) => e.max(b).saturating_add(1),
                (Some(e), None) => e.saturating_add(1),
                (None, Some(b)) => b.saturating_add(1),
                (None, None) => 0x0001,
            };
        } else {
            let existing = top
                .lsdb
                .get(&level)
                .get(&frag.lsp_id)
                .map(|x| x.lsp.seq_number);
            frag.seq_number = existing.map(|e| e.saturating_add(1)).unwrap_or(0x0001);
        }
    }

    fragments
}

/// Build the RFC 9666 Proxy LSP set: the single L2 LSP (fragmented as
/// needed) the Area Leader originates under the Proxy System ID to
/// represent the entire Inside Area as one node.
///
/// Phase-3 contents (§5.3): Area Addresses, Protocols Supported, and
/// the proxy hostname from the Inside Area config; Extended IS
/// Reachability copied from the Inside Edge Routers' L2 LSPs, keeping
/// only entries whose neighbor is *Outside* (its sys-id has no live L1
/// router LSP) and deduplicating to the lowest metric per neighbor;
/// Extended IP / IPv6 Reachability merged from the inside routers' L1
/// LSPs at the lowest metric per prefix. LSPs of L1-unreachable nodes
/// MUST NOT contribute (§5.3.9). Deliberately absent: the Area Proxy
/// TLV (the boundary filter drops any LSP carrying it — the Proxy LSP
/// must cross), and the SR/TE merges (SRGB intersection, prefix-SID /
/// Adj-SID copy, Area SID node-SID), which land with the Area SID
/// phase.
pub fn proxy_generate(
    top: &mut IsisTop,
    proxy_id: IsisSysId,
    hostname: Option<String>,
    base: Option<u32>,
) -> Vec<IsisLsp> {
    let level = Level::L2;
    let neighbor_id = IsisNeighborId::from_sys_id(&proxy_id, 0);
    let frag0_id = IsisLspId::from_neighbor_id(neighbor_id, 0);
    // The Proxy LSP represents the area, not this router: no OL bit
    // (per-topology O/A merging is MT scope, out of the phase-3 core).
    let types = IsisLspTypes::from(level.digit());

    let mut anchors: Vec<IsisTlv> = Vec::new();
    let mut distributable: Vec<IsisTlv> = Vec::new();

    anchors.push(
        IsisTlvAreaAddr {
            area_addrs: vec![top.config.net.area_id()],
        }
        .into(),
    );
    let mut nlpids = vec![];
    if top.config.enable.v4 > 0 {
        nlpids.push(IsisProto::Ipv4.into());
    }
    if top.config.enable.v6 > 0 {
        nlpids.push(IsisProto::Ipv6.into());
    }
    if !nlpids.is_empty() {
        anchors.push(IsisTlvProtoSupported { nlpids }.into());
    }
    if let Some(hostname) = hostname {
        // Mirror the proxy identity into the local hostname map so
        // show views resolve it; other routers learn it from the
        // flooded TLV via the regular LSDB rebuild.
        top.hostname
            .get_mut(&level)
            .insert(proxy_id, hostname.clone());
        anchors.push(IsisTlvHostname { hostname }.into());
    }

    // Election follows flooding, but a proxy must only advertise what
    // its area can forward to. Intersect the live connected component
    // with the last completed L1 tree. Before SPF only self is known.
    // A reachable LAN pseudonode does not imply its DIS is reachable.
    let local = top.config.net.sys_id();
    let connected = super::area_proxy::l1_reachable(&top.lsdb.l1, local);
    let mut forwarding = BTreeSet::from([local]);
    if let Some(tree) = &top.spf_result.l1 {
        forwarding.extend(tree.keys().filter_map(|&id| {
            let neighbor = top.lsp_map.l1.resolve_neighbor(id)?;
            (neighbor.pseudo_id() == 0).then(|| neighbor.sys_id())
        }));
    }
    let usable = |sys: &IsisSysId| connected.contains(sys) && forwarding.contains(sys);

    // SR-MPLS capability merge (§5.3.2): the Proxy LSP advertises an
    // SRGB only when every usable inside router advertises one with an
    // identical starting value; the merged range is the minimum.
    // Mismatched starting values are a logged error and nothing is
    // advertised; routers without SR simply keep the SRGB out (an
    // SR-free area advertises no capability).
    let mut srgbs: Vec<(u32, u32)> = Vec::new();
    let mut usable_count = 0usize;
    let mut overloaded = BTreeSet::new();
    for (_, lsa) in top.lsdb.get(&Level::L2).iter() {
        let id = lsa.lsp.lsp_id;
        if id.pseudo_id() != 0
            || id.fragment_id() != 0
            || lsa.lsp.hold_time == 0
            || !usable(&id.sys_id())
        {
            continue;
        }
        usable_count += 1;
        if lsa.lsp.types.ol_bits() {
            overloaded.insert(id.sys_id());
        }
        let mut found: Option<(u32, u32)> = None;
        for tlv in &lsa.lsp.tlvs {
            let IsisTlv::RouterCap(cap) = tlv else {
                continue;
            };
            for sub in &cap.subs {
                if let IsisSubTlv::SegmentRoutingCap(sr) = sub
                    && let SidLabelTlv::Label(start) = sr.sid_label
                {
                    found.get_or_insert((start, sr.range));
                }
            }
        }
        if let Some(srgb) = found {
            srgbs.push(srgb);
        }
    }
    match super::area_proxy::merge_srgb(&srgbs, usable_count) {
        Some((start, range)) => {
            let mut flags = SegmentRoutingCapFlags::default();
            flags.set_i_flag(true);
            flags.set_v_flag(true);
            let mut cap = IsisTlvRouterCap {
                router_id: top
                    .config
                    .te_router_id
                    .or(top.config.rib_router_id)
                    .unwrap_or(Ipv4Addr::UNSPECIFIED),
                flags: 0.into(),
                subs: Vec::new(),
            };
            cap.subs.push(
                IsisSubSegmentRoutingCap {
                    flags,
                    range,
                    sid_label: SidLabelTlv::Label(start),
                }
                .into(),
            );
            cap.subs.push(
                IsisSubSegmentRoutingAlgo {
                    algo: vec![Algo::Spf],
                }
                .into(),
            );
            anchors.push(cap.into());
        }
        None if !srgbs.is_empty() && srgbs.len() == usable_count => {
            // Everyone advertises one but the starting values differ —
            // the RFC 9666 §5.3.2 misconfiguration case.
            tracing::warn!(
                "isis: area-proxy: inside routers advertise mismatched SRGB starting values — omitting SRGB from the Proxy LSP"
            );
        }
        None => {}
    }

    // Outside adjacencies (§5.3.4): every Extended IS Reachability
    // entry an inside router advertises at L2 toward a neighbor that
    // is not itself inside. Lowest metric wins when several edge
    // routers reach the same outside neighbor. Adjacency-SID sub-TLVs
    // ride along only when their L-Flag is unset (§5.3.5) — a
    // locally-significant SID is meaningless once the adjacency is
    // re-attributed to the proxy node. TE sub-TLVs are not copied.
    let inside = super::area_proxy::inside_routers(top.lsdb.get(&Level::L1));
    let mut outside: BTreeMap<IsisNeighborId, (u32, Vec<neigh::IsisSubTlv>)> = BTreeMap::new();
    for (_, lsa) in top.lsdb.get(&Level::L2).iter() {
        if lsa.lsp.hold_time == 0 || !usable(&lsa.lsp.lsp_id.sys_id()) {
            continue;
        }
        for entry in ReachTopology::Base.entries(&lsa.lsp) {
            let nsys = entry.neighbor_id.sys_id();
            if inside.contains(&nsys) || nsys == proxy_id {
                continue;
            }
            // Keep the adjacency for the reverse check, but never
            // offer an overloaded edge as a transit exit. A healthy
            // parallel exit wins even when its normal metric is higher.
            let metric = if overloaded.contains(&lsa.lsp.lsp_id.sys_id()) {
                0x00ff_ffff
            } else {
                entry.metric
            };
            if outside
                .get(&entry.neighbor_id)
                .is_none_or(|(m, _)| metric < *m)
            {
                let subs: Vec<neigh::IsisSubTlv> = entry
                    .subs
                    .iter()
                    .filter(|s| matches!(s, neigh::IsisSubTlv::AdjSid(a) if !a.flags.l_flag()))
                    .cloned()
                    .collect();
                outside.insert(entry.neighbor_id, (metric, subs));
            }
        }
    }
    if !outside.is_empty() {
        let mut is_reach = IsisTlvExtIsReach::default();
        for (neighbor_id, (metric, subs)) in outside {
            is_reach.entries.push(IsisTlvExtIsReachEntry {
                neighbor_id,
                metric,
                subs,
            });
        }
        distributable.extend(split_distributable_at_255(IsisTlv::ExtIsReach(is_reach)));
    }

    // Prefix reachability (§5.3.6): merge the inside routers' L1
    // advertisements, lowest metric per prefix. The winning entry's
    // Prefix-SID rides along, rewritten per §5.3.6: P-Flag set (the
    // boundary consumes no label), E-Flag reset, R-Flag carried
    // through.
    let mut v4: BTreeMap<Ipv4Net, (u32, Option<IsisSubPrefixSid>)> = BTreeMap::new();
    let mut v6: BTreeMap<Ipv6Net, u32> = BTreeMap::new();
    for (_, lsa) in top.lsdb.get(&Level::L1).iter() {
        if lsa.lsp.hold_time == 0 || !usable(&lsa.lsp.lsp_id.sys_id()) {
            continue;
        }
        for tlv in &lsa.lsp.tlvs {
            match tlv {
                IsisTlv::ExtIpReach(reach) => {
                    for entry in &reach.entries {
                        if v4.get(&entry.prefix).is_none_or(|(m, _)| entry.metric < *m) {
                            let sid = entry.subs.iter().find_map(|s| match s {
                                prefix::IsisSubTlv::PrefixSid(p) => Some(p.clone()),
                                _ => None,
                            });
                            v4.insert(entry.prefix, (entry.metric, sid));
                        }
                    }
                }
                IsisTlv::Ipv6Reach(reach) => {
                    for entry in &reach.entries {
                        let metric = v6.entry(entry.prefix).or_insert(entry.metric);
                        *metric = (*metric).min(entry.metric);
                    }
                }
                _ => {}
            }
        }
    }

    // Area SID (§4.4 / §7): the area's anycast identity, advertised as
    // a Node SID in the Proxy LSP so the backbone can steer to "any
    // edge of the area"; every Inside Edge Router installs the pop.
    if let (Some(prefix), Some(index)) = (
        top.config.area_proxy_area_sid_prefix,
        top.config.area_proxy_area_sid_index,
    ) {
        let sid = IsisSubPrefixSid {
            flags: PrefixSidFlags::new().with_n_flag(true).with_p_flag(true),
            algo: Algo::Spf,
            sid: SidLabelValue::Index(index),
        };
        v4.insert(prefix, (0, Some(sid)));
    }

    if !v4.is_empty() {
        let mut reach = IsisTlvExtIpReach::default();
        for (prefix, (metric, sid)) in v4 {
            let mut entry = ext_ip_reach_entry(prefix, metric);
            if let Some(sid) = sid {
                entry
                    .subs
                    .push(prefix::IsisSubTlv::PrefixSid(proxy_prefix_sid(&sid)));
            }
            reach.entries.push(entry);
        }
        distributable.extend(split_distributable_at_255(IsisTlv::ExtIpReach(reach)));
    }
    if !v6.is_empty() {
        let mut reach = IsisTlvIpv6Reach::default();
        for (prefix, metric) in v6 {
            reach.entries.push(ipv6_reach_entry(prefix, metric, false));
        }
        distributable.extend(split_distributable_at_255(IsisTlv::Ipv6Reach(reach)));
    }

    let mut fragments = pack_into_fragments(
        anchors,
        distributable,
        neighbor_id,
        types,
        top.config.hold_time(),
        top.config.lsp_mtu_size(),
        None,
    );

    // Per-fragment sequence resolution, mirroring `dis_generate`:
    // fragment 0 honors `base` (a peer reflected our Proxy LSP at a
    // higher seq, ISO 10589 §7.3.16.4) in addition to the LSDB seq.
    for frag in fragments.iter_mut() {
        if frag.lsp_id.fragment_id() == 0 {
            let existing = top
                .lsdb
                .get(&level)
                .get(&frag0_id)
                .map(|x| x.lsp.seq_number);
            frag.seq_number = match (existing, base) {
                (Some(e), Some(b)) => e.max(b).saturating_add(1),
                (Some(e), None) => e.saturating_add(1),
                (None, Some(b)) => b.saturating_add(1),
                (None, None) => 0x0001,
            };
        } else {
            let existing = top
                .lsdb
                .get(&level)
                .get(&frag.lsp_id)
                .map(|x| x.lsp.seq_number);
            frag.seq_number = existing.map(|e| e.saturating_add(1)).unwrap_or(0x0001);
        }
    }

    fragments
}

/// SID Structure sub-sub-TLV (RFC 9352 §9) for one locator: the
/// locator's behavior plus `[structure]` when it has a prefix, `None`
/// when it doesn't. The list is empty for a locator too long for a valid
/// structure (`Locator::advertised_sid_structure()`). Geometry comes from
/// `Locator::sid_structure()` — the same source the FIB installs from —
/// so the wire and the data plane can't drift. Note REPLACE-C-SID
/// advertises a non-zero argument length (AL = 128-LBL-LNFL): that is
/// how RFC 9800 §6.4 receivers infer the compression scheme.
fn srv6_sid_structure(locator: &Locator) -> Option<(Option<LocatorBehavior>, Vec<IsisSub2Tlv>)> {
    locator.prefix?;
    let structure = locator.advertised_sid_structure().map(|st| {
        IsisSub2Tlv::SidStructure(IsisSub2SidStructure {
            lb_len: st.lb_bits,
            ln_len: st.ln_bits,
            fun_len: st.fun_bits,
            arg_len: st.arg_bits,
        })
    });
    Some((locator.behavior.clone(), structure.into_iter().collect()))
}

/// Fold a locator's configured RFC 8986 §4.16 flavor mask into a base
/// endpoint behavior — the advertised codepoint must carry the flavors
/// the data plane executes.
fn flavored(base: Behavior, mask: u8) -> Behavior {
    base.with_flavors(
        mask & crate::rib::FLAVOR_PSP != 0,
        mask & crate::rib::FLAVOR_USP != 0,
        mask & crate::rib::FLAVOR_USD != 0,
    )
}

/// SRv6 End-SID endpoint behavior + SID Structure for one locator
/// (RFC 9352 §9). Classic → `End`; uSID → `EndCSID` (uN); REPLACE →
/// `EndRep`; each folded with the locator's flavors. Per-locator so
/// each per-Flex-Algorithm locator gets its own structure.
fn srv6_end_structure(locator: &Locator) -> (Behavior, Vec<IsisSub2Tlv>) {
    // A VRF-bound locator advertises its node SID as End.T / uT
    // (RFC 8986 §4.3): the End walk's egress lookup is table-scoped.
    let table_bound = locator.table_id != 0;
    let (base, subs) = match srv6_sid_structure(locator) {
        Some((Some(LocatorBehavior::Usid), subs)) if table_bound => (Behavior::EndTCSID, subs),
        Some((Some(LocatorBehavior::Usid), subs)) => (Behavior::EndCSID, subs),
        Some((Some(LocatorBehavior::Replace), subs)) => (Behavior::EndRep, subs),
        Some((None, subs)) if table_bound => (Behavior::EndT, subs),
        Some((None, subs)) => (Behavior::End, subs),
        None => (Behavior::End, Vec::new()),
    };
    (flavored(base, locator.flavors), subs)
}

/// SRv6 End.X SID endpoint behavior + SID Structure for one locator
/// (RFC 9352 §8/§9). Classic → `EndX`; uSID → `EndXCSID` (uA); REPLACE
/// → `EndXRep`. The End.X sibling of `srv6_end_structure`. Adjacency
/// SIDs fold only the PSP flavor — their USP/USD variants are not
/// implemented in the data plane, so they must not be advertised
/// either.
fn srv6_endx_structure(locator: &Locator) -> (Behavior, Vec<IsisSub2Tlv>) {
    let (base, subs) = match srv6_sid_structure(locator) {
        Some((Some(LocatorBehavior::Usid), subs)) => (Behavior::EndXCSID, subs),
        Some((Some(LocatorBehavior::Replace), subs)) => (Behavior::EndXRep, subs),
        Some((None, subs)) => (Behavior::EndX, subs),
        None => (Behavior::EndX, Vec::new()),
    };
    (
        flavored(base, locator.flavors & crate::rib::FLAVOR_PSP),
        subs,
    )
}

/// SRv6 Mirror SID sub-TLVs to advertise inside the base SRv6 Locator
/// TLV (draft-ietf-rtgwg-srv6-egress-protection). For each configured
/// egress-protection entry on the SRv6 dataplane whose Mirror SID is
/// explicitly set and falls within `local_prefix` (this node's own
/// locator — the End.M SID is hosted here and inherits the locator's
/// topology/algorithm), emit one End.M sub-TLV carrying the protected
/// egress's locator in a Protected Locators sub-sub-TLV.
///
/// Entries without an explicit `mirror-sid`, or whose SID falls outside
/// the local locator, are skipped: auto-allocation is a follow-up, and a
/// SID outside the locator can't be instantiated here.
fn mirror_sid_subs(
    entries: &super::egress_protection::MirrorProtectMap,
    local_prefix: Ipv6Net,
) -> Vec<prefix::IsisSubTlv> {
    use super::egress_protection::MirrorDataplane;
    let mut subs = Vec::new();
    for entry in entries.values() {
        if entry.dataplane != MirrorDataplane::Srv6 {
            continue;
        }
        let Some(sid) = entry.mirror_sid else {
            continue;
        };
        if !local_prefix.contains(&sid) {
            continue;
        }
        // SRv6 protected locators are always IPv6.
        let ipnet::IpNet::V6(protected_locator) = entry.protected_locator else {
            continue;
        };
        subs.push(prefix::IsisSubTlv::Srv6MirrorSid(IsisSubSrv6MirrorSid {
            flags: 0,
            behavior: Behavior::EndM,
            sid,
            sub2s: vec![IsisMirrorSub2Tlv::ProtectedLocators(
                IsisSub2ProtectedLocators {
                    locator: protected_locator,
                },
            )],
        }));
    }
    subs
}

/// Build the SR-MPLS Mirror Context Binding TLVs (149) for this node's
/// `dataplane: mpls` egress-protection entries. One TLV per entry whose
/// context label is allocated (`mirror_labels`), with the M-flag set
/// (Mirror Context, RFC 8679), the protected egress's loopback as the
/// FEC (IPv4 for the SR-MPLS transport, or IPv6), and the context label
/// in a SID/Label sub-TLV. Entries without an allocated label (SR-MPLS
/// not yet up) are skipped — they re-emit once `update_mirror_labels`
/// allocates from the SRLB.
fn mirror_binding_tlvs(
    entries: &super::egress_protection::MirrorProtectMap,
    labels: &std::collections::BTreeMap<ipnet::IpNet, u32>,
) -> Vec<IsisTlv> {
    use super::egress_protection::MirrorDataplane;
    use isis_packet::{
        BindingFlags, BindingPrefix, IsisBindingSubTlv, IsisTlvSidLabelBinding, SidLabelValue,
    };
    let mut tlvs = Vec::new();
    for entry in entries.values() {
        if entry.dataplane != MirrorDataplane::Mpls {
            continue;
        }
        let Some(&label) = labels.get(&entry.protected_locator) else {
            continue;
        };
        // F-flag selects the FEC address family (0 = IPv4, 1 = IPv6).
        let (prefix, f_flag) = match entry.protected_locator {
            ipnet::IpNet::V4(p) => (BindingPrefix::V4(p), false),
            ipnet::IpNet::V6(p) => (BindingPrefix::V6(p), true),
        };
        tlvs.push(IsisTlv::SidLabelBinding(IsisTlvSidLabelBinding {
            flags: BindingFlags::new().with_m_flag(true).with_f_flag(f_flag),
            weight: 0,
            range: 1,
            prefix,
            subs: vec![IsisBindingSubTlv::SidLabel(SidLabelValue::Label(label))],
        }));
    }
    tlvs
}

/// Per-Flexible-Algorithm SRv6 End.X (adjacency) sub-TLVs for one
/// neighbor (RFC 9352 §8, Algorithm = N). One per entry in
/// `nbr.algo_endx_sids` whose per-algo locator is still resolved; the
/// behavior / structure come from that algo's locator. P2P emits
/// `Srv6EndXSid`, LAN emits `Srv6LanEndXSid`.
fn srv6_algo_endx_subs(
    nbr: &super::neigh::Neighbor,
    flex_algo_locators: &std::collections::BTreeMap<u8, Locator>,
) -> Vec<neigh::IsisSubTlv> {
    let mut subs = Vec::new();
    for (algo, endx) in nbr.algo_endx_sids.iter() {
        let Some(locator) = flex_algo_locators.get(algo) else {
            continue;
        };
        let (behavior, sub2s) = srv6_endx_structure(locator);
        if nbr.network_type.is_p2p() {
            subs.push(neigh::IsisSubTlv::Srv6EndXSid(IsisSubSrv6EndXSid {
                flags: 0,
                algo: Algo::FlexAlgo(*algo),
                weight: 0,
                behavior,
                sid: endx.addr,
                sub2s,
            }));
        } else {
            subs.push(neigh::IsisSubTlv::Srv6LanEndXSid(IsisSubSrv6LanEndXSid {
                system_id: nbr.sys_id,
                flags: 0,
                algo: Algo::FlexAlgo(*algo),
                weight: 0,
                behavior,
                sid: endx.addr,
                sub2s,
            }));
        }
    }
    subs
}

pub fn lsp_generate(top: &mut IsisTop, level: Level, seq_floor: Option<u32>) -> Vec<IsisLsp> {
    // Fragment 0 is the anchor for the originator's per-node attributes
    // (hostname, area, capability, OL/ATT) and the only LSP whose seq is
    // gated by `seq_floor` and the seq-wrap-up freeze. Higher fragments
    // exist only when distributable TLVs spill past `lsp_mtu_size` and
    // get their own seq from the LSDB at emit time.
    let frag0_id = IsisLspId::new(top.config.net.sys_id(), 0, 0);

    // The Flexible Algorithms this router participates in at this level,
    // after winning-FAD selection (RFC 9350 §5.3). Only these are
    // announced — SR-Algorithm, per-algorithm SRv6 locators, End.X SIDs
    // and Prefix-SIDs: a router that cannot support the winning definition
    // "MUST NOT announce participation".
    let participating = super::flex_algo::participating(&super::flex_algo::fad_selection(
        top.flex_algo,
        top.affinity_map,
        top.srlg_groups,
        top.peer_fad.get(&level),
        &top.config.net.sys_id(),
    ));
    let algo_locators: std::collections::BTreeMap<u8, Locator> = top
        .sr_flex_algo_locators
        .iter()
        .filter(|(algo, _)| participating.contains(algo))
        .map(|(algo, loc)| (*algo, loc.clone()))
        .collect();

    // ISO 10589 §7.3.16.4: when fragment 0's previous origination's
    // seq hit 0xFFFFFFFF we sent a purge and armed a freeze. While
    // that freeze is active we must not emit any of the LSP set —
    // receivers treat a router whose fragment 0 is absent as missing
    // its node-wide attributes (hostname, capability, OL bit) and
    // drop it from SPF, so refreshing higher fragments while frag 0
    // is in zero-age limbo would just churn the network. Higher
    // fragments' freezes are scoped to that one fragment and handled
    // post-pack below.
    if top.lsp_seq_wrap_wait.get(&level).contains_key(&0) {
        isis_event_trace!(
            top.tracing,
            LspOriginate,
            &level,
            "[LspOriginate] suppressed — fragment 0 seq-wrap freeze in effect"
        );
        return Vec::new();
    }

    // ISO 10589 §7.3.16.4: when a peer floods our own LSP back at us
    // with `recv_seq > existing_seq`, we have to bump the next
    // emission past `recv_seq` so the network converges on our
    // authoritative copy. `seq_floor` carries that signal. Applied
    // only to fragment 0 here — the only LSP whose ID the trigger
    // path currently observes. Per-fragment floor handling is a
    // follow-up alongside per-fragment seq-wrap.
    //
    // `saturating_add` guards every arm — the wrap-detection branch
    // below sees u32::MAX whether we got there from existing == MAX
    // (post-purge LSDB entry) or from existing == MAX - 1 (first
    // bump that trips the boundary).
    let frag0_existing = top
        .lsdb
        .get(&level)
        .get(&frag0_id)
        .map(|x| x.lsp.seq_number);
    let frag0_seq = match (frag0_existing, seq_floor) {
        (Some(e), Some(f)) => e.max(f).saturating_add(1),
        (Some(e), None) => e.saturating_add(1),
        (None, Some(f)) => f.saturating_add(1),
        (None, None) => 0x0001,
    };

    isis_event_trace!(
        top.tracing,
        LspOriginate,
        &level,
        "[LspOriginate] Seq:0x{:08x} Self Originate",
        frag0_seq
    );

    // ISO 10589 §7.3.16.4: sequence-number wrap-up for fragment 0.
    //
    // Emit one final LSP at seq = 0xFFFFFFFF with RemainingLifetime
    // = 0 (the purge), then freeze origination for
    // `lsp_hold_time + ZeroAgeLifetime` so any surviving copy in any
    // peer's LSDB has fully aged out. When the freeze clears, the
    // LSDB entry is dropped and the next origination computes
    // seq = 1 from scratch. Fragment 0's freeze is special — its
    // absence makes the whole node unusable for SPF — so it short-
    // circuits the entire origination. Higher fragments wrap
    // independently and only suppress their own re-emission.
    if frag0_seq == u32::MAX {
        isis_event_trace!(
            top.tracing,
            LspOriginate,
            &level,
            "[LspSeqWrap] fragment 0 hit u32::MAX — purging and freezing origination"
        );
        arm_seq_wrap_freeze(top, level, frag0_id);
        return Vec::new();
    }

    // From here on, TLVs are collected into two buckets:
    //   - `anchors` — frag-0-only attributes (area, hostname, proto
    //     supported, lsp-buffer-size, capability, MT capability,
    //     TE router-id);
    //   - `distributable` — TLVs that may be spread across frags 0..N
    //     (SRv6 locators, IS-Reach, MT IS-Reach, IP-Reach, IPv6-Reach,
    //     MT IPv6-Reach).
    // The packer then bin-packs them into fragments under `lsp_mtu_size`.
    // OL bit reflects `top.overloaded` — set by `gr_restart_expire` when
    // the GR exit-failure path fires; cleared 30s later by
    // `Message::ClearOverload` (RFC 5306 §3.1).
    let types = IsisLspTypes::from(level.digit()).with_ol_bits(top.overloaded);
    let mut anchors: Vec<IsisTlv> = Vec::new();
    let mut distributable: Vec<IsisTlv> = Vec::new();

    // Area address. Use `area_id()` (AFI-prefixed) rather than the raw
    // `area_id` field: the field holds only the area bytes, so emitting it
    // directly drops the AFI and advertises e.g. `00.00` instead of
    // `49.0000` for NET `49.0000...`. The Hello (`ifsm::hello_generate`)
    // already uses the AFI-prefixed form, so this keeps the LSP's Area
    // Address TLV consistent with the Hello's.
    let area_addr = top.config.net.area_id();
    anchors.push(
        IsisTlvAreaAddr {
            area_addrs: vec![area_addr],
        }
        .into(),
    );

    // Supported protocol.
    let mut nlpids = vec![];
    if top.config.enable.v4 > 0 {
        nlpids.push(IsisProto::Ipv4.into());
    }
    if top.config.enable.v6 > 0 {
        nlpids.push(IsisProto::Ipv6.into());
    }
    if !nlpids.is_empty() {
        anchors.push(IsisTlvProtoSupported { nlpids }.into());
    }

    // Originating LSP Buffer Size (TLV 14, RFC 1195). Advertises the
    // PDU size we accept on this link; peers cap their own fragments
    // against this value when sending to us. Frag-0 only — receivers
    // ignore TLV 14 outside fragment 0.
    anchors.push(
        IsisTlvLspBufferSize {
            size: top.config.lsp_mtu_size(),
        }
        .into(),
    );

    // Hostname (RFC 5301). Configured value wins, then the OS hostname.
    // If neither is available, skip the TLV entirely and clear any
    // stale entry from the local hostname map so show output falls
    // back to the system ID instead of advertising "default".
    if let Some(hostname) = top.config.hostname() {
        top.hostname
            .get_mut(&level)
            .insert_originate(top.config.net.sys_id(), hostname.clone());
        anchors.push(IsisTlvHostname { hostname }.into());
    } else {
        top.hostname
            .get_mut(&level)
            .remove(&top.config.net.sys_id());
    }

    // Router Capability (TLV 242). Built unconditionally — SR fills in
    // its capability sub-TLVs below, and Area Proxy candidacy adds the
    // RFC 9667 Area Leader sub-TLV even on a non-SR router — then
    // pushed when SR is enabled (preserving the historic empty-cap
    // advertisement while the SR block is unresolved) or when any
    // sub-TLV landed.
    //
    // Effective router-id: configured te_router_id wins, else fall back
    // to the RIB-derived id, else 0.0.0.0.
    let router_id: Ipv4Addr = top
        .config
        .te_router_id
        .or(top.config.rib_router_id)
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    let mut cap = IsisTlvRouterCap {
        router_id,
        flags: 0.into(),
        subs: Vec::new(),
    };

    // SR Capability.
    if top.config.sr_enabled() {
        // SR-MPLS Capability sub-TLVs. Pulled from the RIB-side block
        // snapshot (kept fresh via SrSubscribe / SrBlockWatch). When the
        // configured block name doesn't resolve in the RIB the snapshot
        // is None and we skip emitting the sub-TLVs entirely — better to
        // advertise nothing than stale or fabricated values.
        if top.config.sr_mpls_enabled
            && let Some(block) = top.sr_block.as_ref()
        {
            if let Some(global) = block.global.as_ref() {
                let mut flags = SegmentRoutingCapFlags::default();
                flags.set_i_flag(true);
                flags.set_v_flag(true);
                let sid_label = SidLabelTlv::Label(global.start);
                let sr_cap = IsisSubSegmentRoutingCap {
                    flags,
                    range: global.end - global.start,
                    sid_label,
                };
                cap.subs.push(sr_cap.into());
            }

            // Sub: SR Algorithms — Algo::Spf plus every flex-algo
            // we participate in (RFC 9350 §5.2 requires participants
            // to advertise here, not just FAD originators).
            let algo = IsisSubSegmentRoutingAlgo {
                algo: super::flex_algo::sr_algorithms_participating(&participating),
            };
            cap.subs.push(algo.into());

            // Sub: SR Local Block
            if let Some(local) = block.local.as_ref() {
                let sid_label = SidLabelTlv::Label(local.start);
                let lb = IsisSubSegmentRoutingLB {
                    flags: 0,
                    range: local.end - local.start,
                    sid_label,
                };
                cap.subs.push(lb.into());
            }
        }

        // SRv6 Capability sub-TLV. Only advertise when at least one
        // locator (the algo-0 base or any per-Flex-Algorithm locator)
        // actually resolved in the RIB; an `srv6` container with no
        // usable locator means we have nothing to derive a SID from, so
        // we don't claim SRv6 capability. Including the per-algo
        // locators here lets an SRv6-only Flex-Algo config advertise its
        // SR-Algorithm participation even without a base locator.
        if top.config.sr_srv6_enabled && (top.sr_locator.is_some() || !algo_locators.is_empty()) {
            let srv6 = IsisSubSrv6::default();
            cap.subs.push(srv6.into());

            // SR-MPLS already pushed Algorithms; for an SRv6-only config
            // we still need to advertise the algorithm list once.
            if !top.config.sr_mpls_enabled {
                let algo = IsisSubSegmentRoutingAlgo {
                    algo: super::flex_algo::sr_algorithms_participating(&participating),
                };
                cap.subs.push(algo.into());
            }
        }

        // Flex-Algorithm Definitions (RFC 9350 §5.1). One sub-TLV per
        // entry the operator marked `advertise-definition true`;
        // entries without the flag stay purely local (the router
        // computes for them using a FAD learned from another node).
        // Per-algo SR Algorithm sub-TLV participation extension and
        // per-link ASLA admin-group emit land in follow-up PRs.
        for fad in
            super::flex_algo::build_fad_subs(top.flex_algo, top.affinity_map, top.srlg_groups)
        {
            cap.subs.push(fad.into());
        }
    }

    // Area Leader candidacy (RFC 9667 §5.1.1, reused by RFC 9666 Area
    // Proxy). Advertised in the L1 LSP only — the L1 LSDB is the
    // Inside Area, so the election never leaks past the boundary.
    // Algorithm 0: the leader computes centrally (it alone builds the
    // Proxy LSP).
    if level == Level::L1 && top.config.area_proxy_candidate() {
        cap.subs.push(
            IsisSubAreaLeader {
                priority: top.config.area_proxy_priority(),
                algorithm: 0,
            }
            .into(),
        );
    }

    if top.config.sr_enabled() || !cap.subs.is_empty() {
        anchors.push(cap.into());
    }

    // Area Proxy TLV (RFC 9666 §4.3). L2 fragment 0 only — never in L1
    // LSPs. An empty TLV is this router's readiness signal; when we are
    // the Area Leader and the whole area is ready, it carries the Proxy
    // System Identifier sub-TLV distributing the proxy identity
    // (`area_proxy::refresh` computes `advertise_proxy_id`).
    if level == Level::L2 && top.config.area_proxy {
        let mut subs: Vec<IsisAreaProxySub> = Vec::new();
        if top.area_proxy.advertise_proxy_id
            && let Some(sys_id) = top.config.area_proxy_sys_id
        {
            subs.push(IsisSubProxySystemId { sys_id }.into());
            // Area SID (§4.3.2): distributed by the leader alongside
            // the proxy identity; Inside Edge Routers learn it here
            // and install the anycast pop.
            if let (Some(prefix), Some(index)) = (
                top.config.area_proxy_area_sid_prefix,
                top.config.area_proxy_area_sid_index,
            ) {
                subs.push(
                    IsisSubAreaSid {
                        flags: AreaSidFlags::new(),
                        sid: SidLabelValue::Index(index),
                        prefix: AreaSidPrefix::V4(prefix),
                    }
                    .into(),
                );
            }
        }
        anchors.push(IsisTlvAreaProxy { subs }.into());
    }

    // SRv6 endpoint behavior + SID Structure SubSub TLV (RFC 9352 §9,
    // type 1), keyed off the locator's behavior. Computed once per LSP
    // and reused by every End / End.X SID we emit, since they all share
    // the locator and the same fixed 16-bit function space.
    //
    //   classic (no behavior leaf): End / End.X codepoints, LB caps
    //     at 40 (IPv6 DOC / SR block size most deployments use). For a
    //     /64 → LB=40, LN=24; /48 → LB=40, LN=8.
    //   uSID (RFC 9800 NEXT-C-SID): uN / uA codepoints, LB caps at 32
    //     (the typical uSID block size). /32 → LB=32, LN=0; /48 →
    //     LB=32, LN=16.
    //
    // Function is 16 bits — the width function_addr() places into the
    // SID. Argument is 0; we don't allocate argument-bearing SIDs.
    let (end_behavior, endx_behavior, sid_structure_subs) = match top.sr_locator.as_ref() {
        Some(loc) if loc.prefix.is_some() => {
            let (end_behavior, subs) = srv6_end_structure(loc);
            let (endx_behavior, _) = srv6_endx_structure(loc);
            (end_behavior, endx_behavior, subs)
        }
        _ => (Behavior::End, Behavior::EndX, Vec::new()),
    };

    // SRv6 Locators TLV (RFC 9352 §7.1, type 27). One sub-locator for
    // the base (algo-0) locator plus one per Flexible-Algorithm locator
    // binding, each carrying its node End SID (RFC 9352 §7.2). Per-algo
    // locators are advertised ONLY here (Algorithm field = N) — never as
    // plain IPv6 Reachability TLVs — so receivers route each one in its
    // own algorithm's constrained topology rather than over the
    // unconstrained algo-0 SPF.
    let mut srv6_locators: Vec<Srv6Locator> = Vec::new();
    if let Some(locator) = top.sr_locator.as_ref()
        && let Some(end_sid) = *top.sr_end_sid
        && let Some(prefix) = locator.prefix
    {
        let mut subs = vec![prefix::IsisSubTlv::Srv6EndSid(IsisSubSrv6EndSid {
            flags: 0,
            behavior: end_behavior,
            sid: end_sid,
            sub2s: sid_structure_subs.clone(),
        })];
        // Mirror SID sub-TLVs (draft-ietf-rtgwg-srv6-egress-protection):
        // one End.M per configured SRv6 egress-protection entry whose
        // Mirror SID falls within this (the protector's) locator. The SID
        // inherits the locator's topology/algorithm; the protected
        // egress's locator rides in a Protected Locators sub-sub-TLV.
        subs.extend(mirror_sid_subs(&top.config.egress_protections, prefix));
        srv6_locators.push(Srv6Locator {
            metric: 0,
            flags: 0,
            algo: Algo::Spf,
            locator: prefix,
            subs,
        });
    }
    for (&algo, locator) in algo_locators.iter() {
        let Some(end_sid) = top.sr_flex_algo_end_sid.get(&algo).copied() else {
            continue;
        };
        let Some(prefix) = locator.prefix else {
            continue;
        };
        let (behavior, sub2s) = srv6_end_structure(locator);
        srv6_locators.push(Srv6Locator {
            metric: 0,
            flags: 0,
            algo: Algo::FlexAlgo(algo),
            locator: prefix,
            subs: vec![prefix::IsisSubTlv::Srv6EndSid(IsisSubSrv6EndSid {
                flags: 0,
                behavior,
                sid: end_sid,
                sub2s,
            })],
        });
    }
    if !srv6_locators.is_empty() {
        // With MT 2 configured, the End.X SIDs are advertised in TLV 222
        // too, and RFC 9352 §8 has a receiver ignore one that no locator
        // of its own topology covers: the locators go out once per
        // topology.
        let mut topologies = vec![ReachTopology::Base];
        if top.config.mt_enabled && top.config.mt_topologies.contains(&MtId::Ipv6Unicast) {
            topologies.push(ReachTopology::Mt2);
        }
        for topology in topologies {
            distributable.push(IsisTlv::Srv6(IsisTlvSrv6 {
                flags: Srv6TlvFlags::new().with_mtid(topology.mtid()),
                locators: srv6_locators.clone(),
            }));
        }
    }

    // SR-MPLS Mirror Context bindings (RFC 8667 §2.4 + RFC 8679): one
    // SID/Label Binding TLV (149) with the M-flag per `dataplane: mpls`
    // egress-protection entry whose context label is allocated.
    distributable.extend(mirror_binding_tlvs(
        &top.config.egress_protections,
        top.mirror_labels,
    ));

    // Multi-Topology TLV (229) — RFC 5120 §7.1. Lists the MT IDs
    // this router participates in. Receivers use it to decide which
    // MT-keyed TLVs to expect (TLV 222 / 235 / 237) and which graphs
    // we belong to. Only emitted when MT is enabled and at least one
    // topology is configured.
    if top.config.mt_enabled && !top.config.mt_topologies.is_empty() {
        let entries: Vec<MultiTopologyId> = top
            .config
            .mt_topologies
            .iter()
            .map(|id| MultiTopologyId::from(id.wire_id()))
            .collect();
        let mt_tlv = IsisTlvMultiTopology { entries };
        anchors.push(mt_tlv.into());
    }

    // TE Router ID. Prefer configured value, fall back to RIB-derived.
    if top.config.sr_enabled()
        && let Some(router_id) = top.config.te_router_id.or(top.config.rib_router_id)
    {
        let te_router_id = IsisTlvTeRouterId { router_id };
        anchors.push(te_router_id.into());
    }

    // IS Reachability. The metric style says where a neighbour goes:
    // TLV 22, one instance an adjacency, with the sub-TLVs; the
    // old-style TLV 2, which has room for the neighbour and a six-bit
    // metric and nothing else; or both, at one metric.
    let style = top.config.metric_style();
    let mut narrow_is_reach = IsisTlvIsReach::default();
    for (_, link) in top.links.iter() {
        let Some((adj, _)) = &link.state.adj.get(&level) else {
            continue;
        };
        let metric = style.advertised(link.config.metric());
        if style.sends_narrow() {
            narrow_is_reach
                .entries
                .push(IsisTlvIsReachEntry::new(*adj, narrow_metric(metric)));
        }

        // Ext IS Reach.
        let mut ext_is_reach = IsisTlvExtIsReach::default();
        let mut is_reach = IsisTlvExtIsReachEntry {
            neighbor_id: *adj,
            metric,
            subs: Vec::new(),
        };
        // Per-link ASLA sub-TLV (RFC 9479) carrying the Extended Admin
        // Group bitmap and the RFC 8570 TE metrics, scoped to flex-algo
        // path computation. Receivers intersect the bitmap with any
        // FAD's include-any/include-all/exclude-any constraint and read
        // the delay metrics for metric-type-1 SPF (RFC 9350 §6.3). Only
        // emitted when affinity or a TE metric is present. The metrics
        // are the static-over-measured merge: STAMP measurement fills
        // any field the operator left unconfigured.
        let te_metric = link.te_metric_effective();
        if let Some(asla) = super::flex_algo::build_link_asla(
            &link.config.affinity,
            top.affinity_map,
            te_metric.sub_tlvs(),
        ) {
            is_reach.subs.push(neigh::IsisSubTlv::Asla(asla));
        }
        // Per-link RFC 8570 TE metrics (unidirectional / min-max delay,
        // delay variation, link loss), also advertised inline for
        // general TE visibility (non-flex-algo consumers).
        is_reach.subs.extend(te_metric.sub_tlvs());
        // Neighbor
        for nbr in link.state.nbrs.get(&level).values() {
            for value in nbr.addr4.values() {
                if let Some(label) = value.label {
                    // RFC 8667 §2.2.1 B-flag: "Adj-SID is eligible for
                    // protection." We flip it on whenever TI-LFA is
                    // enabled on this instance — i.e. we're asserting
                    // a TI-LFA repair has been (or will be) computed
                    // for this adjacency. Per-adjacency truthfulness
                    // (B=0 on islands where no repair exists) is a
                    // follow-up once the repair-path SPF lands.
                    let flags =
                        AdjSidFlags::lan_adj_flag_ipv4().with_b_flag(top.config.ti_lfa_enabled);
                    if nbr.network_type.is_p2p() {
                        let sub = IsisSubAdjSid {
                            flags,
                            weight: 0,
                            sid: SidLabelValue::Label(label),
                        };
                        is_reach.subs.push(neigh::IsisSubTlv::AdjSid(sub));
                    } else {
                        let sub = IsisSubLanAdjSid {
                            flags,
                            weight: 0,
                            system_id: nbr.sys_id,
                            sid: SidLabelValue::Label(label),
                        };
                        is_reach.subs.push(neigh::IsisSubTlv::LanAdjSid(sub));
                    }
                }
            }

            // SRv6 End.X (adjacency) sub-TLV — RFC 9352 §8.1 (P2P) /
            // §8.2 (LAN). One per up adjacency, only when an End.X
            // SID has been allocated against the resolved locator.
            if let Some((_, sid_addr)) = nbr.endx_sid {
                if nbr.network_type.is_p2p() {
                    let sub = IsisSubSrv6EndXSid {
                        flags: 0,
                        algo: Algo::Spf,
                        weight: 0,
                        behavior: endx_behavior,
                        sid: sid_addr,
                        sub2s: sid_structure_subs.clone(),
                    };
                    is_reach.subs.push(neigh::IsisSubTlv::Srv6EndXSid(sub));
                } else {
                    let sub = IsisSubSrv6LanEndXSid {
                        system_id: nbr.sys_id,
                        flags: 0,
                        algo: Algo::Spf,
                        weight: 0,
                        behavior: endx_behavior,
                        sid: sid_addr,
                        sub2s: sid_structure_subs.clone(),
                    };
                    is_reach.subs.push(neigh::IsisSubTlv::Srv6LanEndXSid(sub));
                }
            }

            // Per-Flex-Algorithm End.X (adjacency) SIDs (RFC 9352 §8,
            // Algorithm = N) — derived from the algo-0 function under
            // each per-algo locator; lets a peer's per-algo TI-LFA use
            // algo-N adjacency segments.
            is_reach
                .subs
                .extend(srv6_algo_endx_subs(nbr, &algo_locators));
        }

        ext_is_reach.entries.push(is_reach);

        if style.sends_wide() {
            distributable.push(ext_is_reach.into());
        }

        // Shared Risk Link Group TLVs (138 / 139) — per-adjacency,
        // RFC 5307 (v4) / RFC 6119 (v6). Resolve the link's SRLG
        // names against the cached global table; names that don't
        // (yet) resolve to a value are skipped silently — that's the
        // staging-before-commit case the docs in /srlg/group call
        // out. Empty value list = no TLV. SRLG TLVs are distributable
        // so the packer may pack them across fragments.
        if !link.config.srlg_groups.is_empty() {
            let values: Vec<u32> = link
                .config
                .srlg_groups
                .iter()
                .filter_map(|name| top.srlg_groups.get(name).map(|g| g.value))
                .collect();
            if !values.is_empty() {
                // Local v4 address: the link's primary interface
                // address. Remote v4 address: first known neighbor v4
                // sharing one of our subnets (best-effort — for LAN
                // there's no single "remote" endpoint, so any peer
                // address suffices as the disambiguator together with
                // the neighbor sys-id + psn carried in the TLV).
                let local_v4 = super::link::v4_primary(&link.state.v4addr)
                    .map(|e| e.prefix.addr())
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                let remote_v4 = link
                    .state
                    .nbrs
                    .get(&level)
                    .values()
                    .find_map(|nbr| super::link::nbr_v4_pick(&link.state.v4addr, &nbr.addr4))
                    .unwrap_or(Ipv4Addr::UNSPECIFIED);
                // T-bit (numbered link) when we have a real local
                // address. Unnumbered case (T=0, Link Local/Remote
                // IDs in the addr fields) is not modelled here — we
                // don't track per-link 32-bit IDs separately.
                let flags = if local_v4.is_unspecified() {
                    0
                } else {
                    SRLG_FLAG_T
                };
                for chunk in values.chunks(IsisTlvSrlg::MAX_VALUES_PER_TLV) {
                    let tlv = IsisTlvSrlg {
                        neighbor: *adj,
                        flags,
                        local_addr: local_v4,
                        remote_addr: remote_v4,
                        values: chunk.to_vec(),
                    };
                    distributable.push(IsisTlv::Srlg(tlv));
                }

                // IPv6 SRLG TLV 139 — only when the link has both a
                // global IPv6 address and an IPv6-capable adjacency
                // (peer v6 address known). Skipped on v4-only links
                // even if the v4 TLV above was emitted; the two TLVs
                // are independent per RFC 6119.
                let local_v6 = super::link::v6_global_pick(&link.state.v6addr);
                let remote_v6 = link
                    .state
                    .nbrs
                    .get(&level)
                    .values()
                    .find_map(|nbr| nbr.addr6.iter().copied().min());
                if let (Some(local_v6), Some(remote_v6)) = (local_v6, remote_v6) {
                    for chunk in values.chunks(IsisTlvIpv6Srlg::MAX_VALUES_PER_TLV) {
                        let tlv = IsisTlvIpv6Srlg {
                            neighbor: *adj,
                            flags: 0,
                            local_addr: local_v6,
                            remote_addr: remote_v6,
                            values: chunk.to_vec(),
                        };
                        distributable.push(IsisTlv::Ipv6Srlg(tlv));
                    }
                }
            }
        }
    }

    if !narrow_is_reach.entries.is_empty() {
        distributable.push(narrow_is_reach.into());
    }

    // MT IS Reach (TLV 222) for MT 2 — RFC 5120 §7.2. Mirrors the
    // adjacencies in TLV 22 above, but only for IPv6-enabled links
    // and only when MT 2 is configured. SRv6 End.X / LAN-End.X SIDs
    // ride here per RFC 8667 §2 (SR sub-TLVs nest inside the
    // MT-specific IS Reach for the MT they belong to). The IPv4
    // SR-MPLS AdjSid stays on TLV 22 only — that's MT 0.
    if top.config.mt_enabled && top.config.mt_topologies.contains(&MtId::Ipv6Unicast) {
        let mt2_id = MultiTopologyId::from(MtId::Ipv6Unicast.wire_id());
        let mut mt2_entries: Vec<IsisTlvExtIsReachEntry> = Vec::new();
        for (_, link) in top.links.iter() {
            if !link.config.enable.v6 {
                continue;
            }
            let Some((adj, _)) = &link.state.adj.get(&level) else {
                continue;
            };
            // Per-MT metric override, falling back to the link's plain
            // metric leaf (see LinkConfig::mt_metric).
            let metric = link.config.mt_metric(MtId::Ipv6Unicast);
            let mut entry = IsisTlvExtIsReachEntry {
                neighbor_id: *adj,
                metric,
                subs: Vec::new(),
            };
            // Per-link ASLA carries the same affinity bitmap and TE
            // metrics on the MT IS-reach entry as on the legacy TLV 22
            // entry — both are MT-agnostic in the YANG model. Same
            // static-over-measured merge as TLV 22.
            let te_metric = link.te_metric_effective();
            if let Some(asla) = super::flex_algo::build_link_asla(
                &link.config.affinity,
                top.affinity_map,
                te_metric.sub_tlvs(),
            ) {
                entry.subs.push(neigh::IsisSubTlv::Asla(asla));
            }
            // Same RFC 8570 TE metrics as the legacy TLV 22 entry above,
            // also advertised inline for general TE visibility — link
            // delay/loss are MT-agnostic physical properties.
            entry.subs.extend(te_metric.sub_tlvs());
            for nbr in link.state.nbrs.get(&level).values() {
                if let Some((_, sid_addr)) = nbr.endx_sid {
                    if nbr.network_type.is_p2p() {
                        let sub = IsisSubSrv6EndXSid {
                            flags: 0,
                            algo: Algo::Spf,
                            weight: 0,
                            behavior: endx_behavior,
                            sid: sid_addr,
                            sub2s: sid_structure_subs.clone(),
                        };
                        entry.subs.push(neigh::IsisSubTlv::Srv6EndXSid(sub));
                    } else {
                        let sub = IsisSubSrv6LanEndXSid {
                            system_id: nbr.sys_id,
                            flags: 0,
                            algo: Algo::Spf,
                            weight: 0,
                            behavior: endx_behavior,
                            sid: sid_addr,
                            sub2s: sid_structure_subs.clone(),
                        };
                        entry.subs.push(neigh::IsisSubTlv::Srv6LanEndXSid(sub));
                    }
                }

                // Per-Flex-Algorithm End.X (adjacency) SIDs (Algorithm = N).
                entry.subs.extend(srv6_algo_endx_subs(nbr, &algo_locators));
            }
            mt2_entries.push(entry);
        }
        if !mt2_entries.is_empty() {
            let mt_is_reach = IsisTlvMtIsReach {
                mt: mt2_id,
                entries: mt2_entries,
            };
            distributable.push(mt_is_reach.into());
        }
    }

    // IPv4 Reachability. Two same-subnet addresses (a primary plus a
    // kernel secondary) mask to the same prefix — advertise it once.
    // First entry wins, which also keeps the primary's Prefix-SID
    // sub-TLVs when a duplicate would have carried none.
    //
    // A router that sends old-style TLVs puts the same prefixes at the
    // same metrics in them: its own in IP Internal Reachability (128),
    // those it redistributes in IP External Reachability (130), which
    // is the one with room for an external metric type.
    let mut ext_ip_reach = IsisTlvExtIpReach::default();
    let mut ip_int_reach = IsisTlvIpIntReach::default();
    let mut ip_ext_reach = IsisTlvIpExtReach::default();
    let mut seen_v4: BTreeSet<Ipv4Net> = BTreeSet::new();
    for (_, link) in top.links.iter() {
        if link.config.enable.v4 && has_level(link.state.level(), level) {
            for ifaddr in link.state.v4addr.iter() {
                let prefix = ifaddr.prefix.apply_mask();
                if !prefix.addr().is_loopback() && seen_v4.insert(prefix) {
                    let sub_tlv = if let Some(sid) = &link.config.prefix_sid {
                        let prefix_sid = IsisSubPrefixSid {
                            // RFC 8667 §2.1.1: N (Node-SID) flag for a host
                            // prefix (loopback /32) — it identifies the
                            // originating router; P (no-PHP) flag when the
                            // operator asks the penultimate hop to keep the
                            // node-SID label rather than pop it.
                            flags: PrefixSidFlags::new()
                                .with_n_flag(prefix.prefix_len() == 32)
                                .with_p_flag(link.config.prefix_sid_no_php),
                            algo: Algo::Spf,
                            sid: sid.clone(),
                        };
                        Some(prefix::IsisSubTlv::PrefixSid(prefix_sid))
                    } else {
                        None
                    };
                    // Per-algo Prefix-SID sub-TLVs (RFC 8667 §2.1 +
                    // RFC 9350 §7). One additional Prefix-SID per
                    // configured algo with Algorithm=N, attached to
                    // the same IP-reach entry as the algo-0 SID so a
                    // receiver can resolve any of {0, N1, N2, ...}
                    // for this prefix from a single TLV.
                    let participating_sids = link
                        .config
                        .ipv4_flex_algo_prefix_sids
                        .iter()
                        .filter(|(algo, _)| participating.contains(algo))
                        .map(|(algo, sid)| (*algo, sid.clone()))
                        .collect();
                    let per_algo_sids = super::flex_algo::build_per_algo_prefix_sids(
                        &participating_sids,
                        prefix.prefix_len() == 32,
                    );
                    let has_subs = sub_tlv.is_some() || !per_algo_sids.is_empty();
                    let flags = Ipv4ControlInfo::new()
                        .with_prefixlen(prefix.prefix_len() as usize)
                        .with_sub_tlv(has_subs)
                        .with_distribution(false);
                    let metric = style.advertised(link.config.metric());
                    let mut entry = IsisTlvExtIpReachEntry {
                        metric,
                        flags,
                        prefix,
                        subs: vec![],
                    };
                    if let Some(sub_tlv) = sub_tlv {
                        entry.subs.push(sub_tlv);
                    }
                    for sid in per_algo_sids {
                        entry.subs.push(prefix::IsisSubTlv::PrefixSid(sid));
                    }
                    ext_ip_reach.entries.push(entry);
                    if style.sends_narrow() {
                        ip_int_reach
                            .entries
                            .push(IsisTlvIpReachEntry::new(prefix, narrow_metric(metric)));
                    }
                }
            }
        }
    }
    // Operator-configured `network` prefixes — BGP-style. Fixed
    // metric 10 (the default interface metric): a `network` entry has
    // no interface to inherit a metric from, so it looks like a
    // default-cost interface route in receivers' RIBs rather than a
    // zero-cost shortcut.
    for prefix in top.config.networks_v4.iter() {
        ext_ip_reach.entries.push(ext_ip_reach_entry(*prefix, 10));
        if style.sends_narrow() {
            ip_int_reach
                .entries
                .push(IsisTlvIpReachEntry::new(*prefix, 10));
        }
    }
    // Redistributed IPv4 prefixes (`router isis / afi-safi ipv4 /
    // redistribute / <source>`). For each route delivered by RIB into
    // `top.redist_v4`, look up the per-(afi, source) override in
    // `top.config.redistribute`; respect `level` (target-side
    // filter), `metric` (static override), and `metric-type`
    // (rib-metric-as-* uses the RIB cost; internal/external is the
    // IPv6 X bit and the I/E bit of the old-style TLV 130 — TLV 135
    // has no such bit, so there the type only says where the metric
    // comes from).
    for (prefix, metric, external) in collect_redist_entries(
        top.redist_v4,
        &top.config.redistribute,
        IsisRedistAfi::Ipv4,
        level,
        |route| route.metric,
        |prefix, metric, metric_type| {
            (
                prefix,
                style.advertised(metric),
                redist_external_bit(metric_type),
            )
        },
    ) {
        ext_ip_reach
            .entries
            .push(ext_ip_reach_entry(prefix, metric));
        if style.sends_narrow() {
            let mut entry = IsisTlvIpReachEntry::new(prefix, narrow_metric(metric));
            entry.external = external;
            ip_ext_reach.entries.push(entry);
        }
    }
    if style.sends_wide() && !ext_ip_reach.entries.is_empty() {
        distributable.push(ext_ip_reach.into());
    }
    if !ip_int_reach.entries.is_empty() {
        distributable.push(ip_int_reach.into());
    }
    if !ip_ext_reach.entries.is_empty() {
        distributable.push(ip_ext_reach.into());
    }

    // IPv6 Reachability.
    //
    // When MT is enabled with MT 2 (IPv6 unicast) configured, IPv6
    // rides the MT-keyed TLV 237 (see the emit decision below) and each
    // connected prefix must resolve its metric through the per-MT
    // fallback — the same chain the MT IS-reach (TLV 222) uses above, so
    // a per-topology metric applies consistently to both the adjacency
    // and the prefix cost. In legacy (non-MT) mode there is a single
    // topology, so the plain interface metric leaf is the metric, as the
    // metric style advertises it: TLV 236 has no old-style form, and a
    // link's IPv6 prefix costs what the link does.
    let mt_v6 = top.config.mt_enabled && top.config.mt_topologies.contains(&MtId::Ipv6Unicast);
    let mut ipv6_reach = IsisTlvIpv6Reach::default();
    // Mask + dedup, the TLV 135 discipline above: RFC 5308 prefixes
    // carry no host bits (a /64 address advertised unmasked leaks
    // them into receivers' RIBs), and two same-subnet addresses mask
    // to one prefix — advertise it once.
    let mut seen_v6: BTreeSet<Ipv6Net> = BTreeSet::new();
    for (_, link) in top.links.iter() {
        if link.config.enable.v6 && has_level(link.state.level(), level) {
            let metric = if mt_v6 {
                link.config.mt_metric(MtId::Ipv6Unicast)
            } else {
                style.advertised(link.config.metric())
            };
            for v6addr in link.state.v6addr.iter() {
                let prefix = v6addr.apply_mask();
                if !prefix.addr().is_loopback() && seen_v6.insert(prefix) {
                    ipv6_reach
                        .entries
                        .push(ipv6_reach_entry(prefix, metric, false));
                }
            }
        }
    }
    // Advertise the configured SRv6 locator as an IPv6 Reachability TLV
    // (RFC 5308) with metric 0 so receivers learn the locator prefix
    // purely from their IS-reach metric to us — the originator adds
    // nothing extra. Gated on the locator having actually resolved in
    // the RIB; a configured-but-unresolved locator means no prefix yet.
    if top.config.sr_srv6_enabled
        && let Some(locator) = top.sr_locator.as_ref()
        && let Some(prefix) = locator.prefix
    {
        ipv6_reach.entries.push(ipv6_reach_entry(prefix, 0, false));
    }
    // Operator-configured IPv6 `network` prefixes — sibling of the
    // IPv4 path above. Same fixed metric 10 for the same reason.
    ipv6_reach.entries.extend(
        top.config
            .networks_v6
            .iter()
            .map(|prefix| ipv6_reach_entry(*prefix, 10, false)),
    );
    // Redistributed IPv6 prefixes — sibling of the IPv4 path above.
    // `metric-type external | rib-metric-as-external` sets the X bit
    // (RFC 5308 §2) so receivers can tell the prefix originated from
    // a different routing protocol.
    ipv6_reach.entries.extend(collect_redist_entries(
        top.redist_v6,
        &top.config.redistribute,
        IsisRedistAfi::Ipv6,
        level,
        |route| route.metric,
        |prefix, metric, metric_type| {
            ipv6_reach_entry(prefix, metric, redist_external_bit(metric_type))
        },
    ));
    if !ipv6_reach.entries.is_empty() {
        if mt_v6 {
            // MT 2 mode: same entries, MT-keyed TLV 237 instead of
            // TLV 236. RFC 5120 §7.3.
            let mt_ipv6_reach = IsisTlvMtIpv6Reach {
                mt: MultiTopologyId::from(MtId::Ipv6Unicast.wire_id()),
                entries: ipv6_reach.entries,
            };
            distributable.push(mt_ipv6_reach.into());
        } else {
            distributable.push(ipv6_reach.into());
        }
    }

    // Shard any distributable TLV whose serialized value would
    // overflow the 8-bit TLV length field (255 value-bytes ceiling)
    // into multiple instances of the same TLV type. This is the only
    // place where a single logical "TLV instance" from the collection
    // phase becomes multiple wire TLV instances; the packer below
    // treats each post-split instance as atomic.
    let distributable: Vec<IsisTlv> = distributable
        .into_iter()
        .flat_map(split_distributable_at_255)
        .collect();

    // Bin-pack into fragments under the configured originatingLSPBufferSize.
    // Pass the stable-placement memory so per-adjacency TLV 22
    // instances land in the same fragment they previously occupied
    // (when they still fit), avoiding cascade reshuffles when one
    // adjacency joins or leaves.
    let mut fragments = pack_into_fragments(
        anchors,
        distributable,
        IsisNeighborId::from_sys_id(&top.config.net.sys_id(), 0),
        types,
        top.config.hold_time(),
        top.config.lsp_mtu_size(),
        Some(top.lsp_placement_memory.get(&level)),
    );

    // Resolve seq numbers per fragment. Fragment 0 uses the seq we
    // computed above (with seq_floor + wrap detection already
    // applied). Higher fragments derive their seq from the LSDB
    // (existing+1 or 1) and run wrap detection independently — if a
    // fragment's seq would hit u32::MAX we purge that fragment,
    // arm its own freeze timer, and drop it from the emit set. The
    // rest of the LSP set continues to refresh normally.
    let mut emit_set: Vec<IsisLsp> = Vec::with_capacity(fragments.len());
    for mut frag in fragments.drain(..) {
        let frag_id = frag.lsp_id.fragment_id();
        if frag_id == 0 {
            frag.seq_number = frag0_seq;
            emit_set.push(frag);
            continue;
        }

        // Per-fragment freeze suppresses this fragment's re-emission
        // until its `MaxAge + safety` timer fires; other fragments
        // continue refreshing.
        if top.lsp_seq_wrap_wait.get(&level).contains_key(&frag_id) {
            isis_event_trace!(
                top.tracing,
                LspOriginate,
                &level,
                "[LspOriginate] fragment {} suppressed — seq-wrap freeze in effect",
                frag_id
            );
            continue;
        }

        let existing = top
            .lsdb
            .get(&level)
            .get(&frag.lsp_id)
            .map(|x| x.lsp.seq_number);
        let seq = existing.map(|e| e.saturating_add(1)).unwrap_or(0x0001);
        if seq == u32::MAX {
            isis_event_trace!(
                top.tracing,
                LspOriginate,
                &level,
                "[LspSeqWrap] fragment {} hit u32::MAX — purging and freezing this fragment",
                frag_id
            );
            arm_seq_wrap_freeze(top, level, frag.lsp_id);
            continue;
        }
        frag.seq_number = seq;
        emit_set.push(frag);
    }

    // Refresh the stable-placement memory from this emission's
    // actual placements. Built from scratch — only TLVs that
    // survived (frag 0 always; higher fragments unless frozen)
    // are recorded, so memory entries for dropped TLVs naturally
    // age out. Frozen-fragment placements are intentionally
    // forgotten — next emit will re-place those TLVs greedy.
    let new_memory = {
        let mut m: BTreeMap<TlvKey, u8> = BTreeMap::new();
        for frag in &emit_set {
            let frag_id = frag.lsp_id.fragment_id();
            for tlv in &frag.tlvs {
                if let Some(key) = key_for_tlv(tlv) {
                    m.insert(key, frag_id);
                }
            }
        }
        m
    };
    *top.lsp_placement_memory.get_mut(&level) = new_memory;

    emit_set
}

/// Schedule the seq-wrap purge + freeze timer for one specific
/// fragment. Sends `Message::LspPurge` so the standard purge path
/// emits a `RemainingLifetime = 0` LSP at the wrapping seq, then
/// installs a `MaxAge + ZeroAgeLifetime` timer that fires
/// `Message::LspSeqWrapClear(level, frag_id)`; the clear handler
/// drops the LSDB entry and re-triggers origination, allowing the
/// next emit to compute seq = 1 from scratch.
fn arm_seq_wrap_freeze(top: &mut IsisTop, level: Level, lsp_id: IsisLspId) {
    let _ = top.tx.send(Message::LspPurge(level, lsp_id));

    let wait_secs = top.config.hold_time().saturating_add(ZERO_AGE_LIFETIME);
    let frag_id = lsp_id.fragment_id();
    let tx = top.tx.clone();
    let timer = Timer::once(wait_secs as u64, move || {
        let tx = tx.clone();
        async move {
            let _ = tx.send(Message::LspSeqWrapClear(level, frag_id));
        }
    });
    top.lsp_seq_wrap_wait.get_mut(&level).insert(frag_id, timer);
}

pub fn lsp_emit(
    lsp: &mut IsisLsp,
    level: Level,
    resolved: Option<&auth::ResolvedAuth>,
) -> BytesMut {
    // Auth TLV sits at the end of the LSP's TLV section.
    // For HMAC-MD5 it's a zero-filled placeholder that the post-emit
    // sign step patches in place; for cleartext it carries the
    // password bytes directly. Append before `IsisPacket::from` so
    // the serialized fragment size — and the Fletcher checksum
    // `IsisPacket::emit` stamps — already accounts for the TLV.
    auth::append_auth_tlv(&mut lsp.tlvs, resolved);

    let packet = match level {
        Level::L1 => IsisPacket::from(IsisType::L1Lsp, IsisPdu::L1Lsp(lsp.clone())),
        Level::L2 => IsisPacket::from(IsisType::L2Lsp, IsisPdu::L2Lsp(lsp.clone())),
    };

    let mut buf = BytesMut::new();
    packet.emit(&mut buf);

    // HMAC sign (md5 or RFC 5310 SHA family): hash the buffer with
    // Remaining Lifetime + Checksum + Auth Value all set to the
    // placeholder fill (zero for md5, Apad for RFC 5310), patch the
    // digest into place, then re-stamp Fletcher (which
    // `IsisPacket::emit` already wrote covering the placeholder —
    // we redo it with the real digest in place).
    if let Some(r) = resolved
        && (matches!(r.auth_type, IsisAuthType::Md5) || r.auth_type.is_generic_crypto())
    {
        auth::sign_lsp_inplace(&mut buf, r.auth_type, &r.key);
    }

    // Offset for pdu_len and checksum.
    const PDU_LEN_OFFSET: usize = 8;
    const CKSUM_OFFSET: usize = 24;

    // Set pdu_len and checksum.
    lsp.pdu_len = u16::from_be_bytes(buf[PDU_LEN_OFFSET..PDU_LEN_OFFSET + 2].try_into().unwrap());
    lsp.checksum = u16::from_be_bytes(buf[CKSUM_OFFSET..CKSUM_OFFSET + 2].try_into().unwrap());

    buf
}

pub fn csnp_generate(link: &LinkTop, level: Level) -> Vec<IsisCsnp> {
    // RFC 9666 §5.2: an Outside Circuit runs no L1, its CSNPs
    // summarize only the LSPs allowed to cross the boundary, they are
    // sourced from the Proxy System ID, and none are sent before that
    // id is learned (the IIH gate means no adjacency exists then
    // anyway). Everything filtered ⇒ no CSNP at all — the entry-empty
    // guards below already ensure that.
    if link.is_outside_circuit() && level == Level::L1 {
        return vec![];
    }
    let boundary = level == Level::L2 && link.is_outside_circuit();
    let Some(source_id) = link.hello_source_id() else {
        return vec![];
    };

    // Interface MTU.
    let mtu = link.state.mtu as usize;

    // SNPs are signed with the per-level area/domain password
    // (RFC 5304 §3). The Auth TLV is appended after the LspEntries
    // TLV in each CSNP, so its on-wire size shrinks the per-fragment
    // entry budget below.
    let auth_cfg = level_auth_cfg(link.up_config, level);
    let resolved = auth::resolve_send(auth_cfg, link.key_chains, chrono::Utc::now());
    let auth_size = auth::auth_tlv_wire_size(resolved.as_ref());

    // For the record, we will try to encode the packet length.
    let available_len = {
        let mut buf = BytesMut::new();

        let csnp = IsisCsnp {
            source_id: IsisSysId::default(),
            source_id_circuit: 0,
            start: IsisLspId::start(),
            end: IsisLspId::end(),
            ..Default::default()
        };

        let packet = IsisPacket::from(IsisType::L1Csnp, IsisPdu::L1Csnp(csnp.clone()));
        packet.emit(&mut buf);
        if parse(&buf).is_err() {
            return vec![];
        }

        let packet_len = buf.len();
        let base_len = 3;
        let tlv_header_len = 2;

        let total_base_len = packet_len + base_len + tlv_header_len + auth_size;
        if mtu <= total_base_len {
            return vec![];
        }
        mtu - total_base_len
    };
    // tracing::info!("[CSNP:Gen] available_len {}", available_len);

    // A single LspEntries TLV (type 9) holds at most MAX_ENTRIES (15)
    // entries — the one-octet Length field caps it at 255 bytes and each
    // entry is 16 bytes. Cap the MTU-derived budget at that limit so we
    // never build a TLV whose length byte wraps; larger LSDBs simply span
    // more CSNPs.
    let entry_size_max = (available_len / 16).min(IsisTlvLspEntries::MAX_ENTRIES);

    // tracing::info!("[CSNP:Gen] entry_len {}", entry_size_max);

    let mut csnps: Vec<IsisCsnp> = vec![];
    let mut tlvs = IsisTlvLspEntries::default();

    // The range of each CSNP: the first starts at the first LSP ID
    // there is, each one after it where the one before ended, and the
    // last ends at the last LSP ID there is. A receiver sends every LSP
    // it holds in a CSNP's range that the CSNP does not list (ISO 10589
    // 7.3.15.2 c), so an LSP ID no CSNP of the set has in its range is
    // an LSP this router is never sent.
    let mut start = IsisLspId::start();

    let mut entry_size = 0;
    for (_lsp_id, lsa) in link.lsdb.get(&level).iter() {
        if boundary
            && super::area_proxy::boundary_filtered(
                link.lsdb.get(&Level::L1),
                link.lsdb.get(&Level::L2),
                &lsa.lsp.lsp_id,
            )
        {
            continue;
        }
        let entry = IsisLspEntry::from_lsp(&lsa.lsp);
        tlvs.entries.push(entry);

        entry_size += 1;
        if entry_size == entry_size_max {
            let mut csnp_tlvs: Vec<IsisTlv> = vec![tlvs.clone().into()];
            auth::append_auth_tlv(&mut csnp_tlvs, resolved.as_ref());
            let end = lsa.lsp.lsp_id;
            let csnp = IsisCsnp {
                pdu_len: 0,
                source_id,
                source_id_circuit: 0,
                start,
                end,
                tlvs: csnp_tlvs,
            };
            csnps.push(csnp);

            tlvs.entries.clear();
            entry_size = 0;
            start = lsp_id_after(&end).unwrap_or(end);
        }
    }
    if !tlvs.entries.is_empty() {
        let mut csnp_tlvs: Vec<IsisTlv> = vec![tlvs.into()];
        auth::append_auth_tlv(&mut csnp_tlvs, resolved.as_ref());
        let csnp = IsisCsnp {
            pdu_len: 0,
            source_id,
            source_id_circuit: 0,
            start,
            end: IsisLspId::end(),
            tlvs: csnp_tlvs,
        };
        csnps.push(csnp);
    } else if let Some(last) = csnps.last_mut() {
        // The database filled the last CSNP to its last entry.
        last.end = IsisLspId::end();
    }

    csnps
}

/// The LSP ID that follows this one in the order a database and the
/// range of a CSNP run in. There is none after the last.
fn lsp_id_after(lsp_id: &IsisLspId) -> Option<IsisLspId> {
    u64::from_be_bytes(lsp_id.id)
        .checked_add(1)
        .map(|next| IsisLspId {
            id: next.to_be_bytes(),
        })
}

/// Per-level auth config for SNPs and LSPs. RFC 5304 §3 pins L1
/// SNPs to the area-wide string and L2 SNPs to the domain-wide
/// string — same keys the LSPs at that level use. Takes
/// `&IsisConfig` (not `&LinkTop`) so callers that hold a disjoint
/// mutable borrow of `link.lsdb` / `link.state` can still pull the
/// config out via `link.up_config`.
pub fn level_auth_cfg(up_config: &IsisConfig, level: Level) -> &IsisAuthConfig {
    match level {
        Level::L1 => &up_config.area_password,
        Level::L2 => &up_config.domain_password,
    }
}

pub enum PacketMessage {
    Send(Packet, u32, Level, Option<MacAddr>),
}

pub enum Packet {
    Packet(IsisPacket),
    Bytes(BytesMut),
}

pub fn lsp_flood(top: &mut IsisTop, level: Level, lsp_id: &IsisLspId) {
    top.lsdb.get_mut(&level).srm_set_all(top.tx, level, lsp_id);
}

// ---- redistribute emission helpers ---------------------------------
//
// Used by `lsp_generate` to convert a route delivered into
// `top.redist_v{4,6}` by RIB into a TLV 135 / 236 / MT 237 entry,
// applying the per-(afi, source) override knobs from
// `top.config.redistribute`.

fn redist_source_from_rtype(rtype: crate::rib::RibType) -> Option<IsisRedistSource> {
    match rtype {
        crate::rib::RibType::Connected => Some(IsisRedistSource::Connected),
        crate::rib::RibType::Static => Some(IsisRedistSource::Static),
        crate::rib::RibType::Bgp => Some(IsisRedistSource::Bgp),
        crate::rib::RibType::Ospf => Some(IsisRedistSource::Ospf),
        crate::rib::RibType::Dhcp => Some(IsisRedistSource::Dhcp),
        _ => None,
    }
}

/// Whether the redistribute row's `level` filter (defaults to
/// `level-2` per IOS-XR) includes the level being generated.
fn redist_level_matches(cfg_level: Option<IsisRedistLevel>, gen_level: Level) -> bool {
    let lvl = cfg_level.unwrap_or(IsisRedistLevel::L2);
    matches!(
        (lvl, gen_level),
        (IsisRedistLevel::L1, Level::L1)
            | (IsisRedistLevel::L2, Level::L2)
            | (IsisRedistLevel::L1L2, _)
    )
}

/// Metric placed on the originated reachability entry:
///   - `rib-metric-as-internal | rib-metric-as-external` always uses
///     the RIB cost (override ignored when present).
///   - `internal | external` uses the static override if set, falling
///     back to the RIB metric. No implicit default — IOS-XR also
///     says "no implicit metric without rib-metric-as-* or override",
///     but falling back to the RIB cost is the most useful behavior
///     in practice.
fn redist_metric(
    cfg_metric: Option<u32>,
    metric_type: Option<IsisRedistMetricType>,
    rib_metric: u32,
) -> u32 {
    match metric_type {
        Some(IsisRedistMetricType::RibAsInternal) | Some(IsisRedistMetricType::RibAsExternal) => {
            rib_metric
        }
        _ => cfg_metric.unwrap_or(rib_metric),
    }
}

/// X-bit value for IPv6 TLV 236 / MT 237 (RFC 5308 §2). Set when the
/// prefix is being advertised as external — either `external` or
/// `rib-metric-as-external`. IPv4 TLV 135 has no equivalent bit;
/// callers ignore the result for v4.
fn redist_external_bit(metric_type: Option<IsisRedistMetricType>) -> bool {
    matches!(
        metric_type,
        Some(IsisRedistMetricType::External) | Some(IsisRedistMetricType::RibAsExternal)
    )
}

/// RFC 9666 §5.3.6 rewrite for a Prefix-SID copied into the Proxy
/// LSP: set the P-Flag (the boundary consumes no label on behalf of
/// the abstracted area), reset the E-Flag, carry the R-Flag through
/// with the rest of the flags.
fn proxy_prefix_sid(src: &IsisSubPrefixSid) -> IsisSubPrefixSid {
    IsisSubPrefixSid {
        flags: src.flags.with_p_flag(true).with_e_flag(false),
        algo: src.algo,
        sid: src.sid.clone(),
    }
}

/// A metric the style has brought within six bits already, as the
/// octet an old-style entry holds.
fn narrow_metric(metric: u32) -> u8 {
    u8::try_from(metric)
        .unwrap_or(NARROW_METRIC_MAX)
        .min(NARROW_METRIC_MAX)
}

/// TLV 135 entry of the plain shape shared by `network` statements
/// and redistributed prefixes: metric + prefix, no sub-TLVs. TLV 135
/// has no I/E bit, so external-ness never shows on the wire for
/// IPv4.
fn ext_ip_reach_entry(prefix: Ipv4Net, metric: u32) -> IsisTlvExtIpReachEntry {
    let flags = Ipv4ControlInfo::new()
        .with_prefixlen(prefix.prefix_len() as usize)
        .with_sub_tlv(false)
        .with_distribution(false);
    IsisTlvExtIpReachEntry {
        metric,
        flags,
        prefix,
        subs: vec![],
    }
}

/// TLV 236 entry sibling of `ext_ip_reach_entry`. `external` sets
/// the RFC 5308 §2 X bit so receivers can tell the prefix originated
/// in another routing protocol; connected / `network` / locator
/// entries pass false.
fn ipv6_reach_entry(prefix: Ipv6Net, metric: u32, external: bool) -> IsisTlvIpv6ReachEntry {
    let flags = Ipv6ControlInfo::new()
        .with_sub_tlv(false)
        .with_dist_internal(external);
    IsisTlvIpv6ReachEntry {
        metric,
        flags,
        prefix,
        subs: Vec::new(),
    }
}

/// Walk a per-family redistributed-route map and build one reach
/// entry per route whose (afi, source) has redistribution configured
/// at this generation level and whose policy, if any, permits the
/// prefix. The metric is that of the per-source override / metric-type,
/// unless the policy sets another. `make` builds the family's
/// entry from (prefix, resolved metric, configured metric-type).
fn collect_redist_entries<P, R, E>(
    redist: &BTreeMap<(crate::rib::RibType, P), R>,
    redistribute: &BTreeMap<(IsisRedistAfi, IsisRedistSource), IsisRedistribute>,
    afi: IsisRedistAfi,
    level: Level,
    rib_metric: impl Fn(&R) -> u32,
    make: impl Fn(P, u32, Option<IsisRedistMetricType>) -> E,
) -> Vec<E>
where
    P: Copy + Into<ipnet::IpNet>,
{
    let mut out = Vec::new();
    for ((rtype, prefix), route) in redist.iter() {
        let Some(source) = redist_source_from_rtype(*rtype) else {
            continue;
        };
        let Some(cfg) = redistribute.get(&(afi, source)) else {
            continue;
        };
        if !redist_level_matches(cfg.level, level) {
            continue;
        }
        let metric = redist_metric(cfg.metric, cfg.metric_type, rib_metric(route));
        let Some(metric) = cfg.policy_metric((*prefix).into(), metric) else {
            continue;
        };
        out.push(make(*prefix, metric, cfg.metric_type));
    }
    out
}

#[cfg(test)]
#[path = "tests/tlv_length.rs"]
mod tlv_length_tests;

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 9666 §5.3.6: a Prefix-SID copied into the Proxy LSP sets
    /// P, resets E, and carries R (and the SID value) through.
    #[test]
    fn proxy_prefix_sid_rewrites_flags_per_rfc9666() {
        let src = IsisSubPrefixSid {
            flags: PrefixSidFlags::new()
                .with_r_flag(true)
                .with_e_flag(true)
                .with_p_flag(false),
            algo: Algo::Spf,
            sid: SidLabelValue::Index(7),
        };
        let out = proxy_prefix_sid(&src);
        assert!(out.flags.p_flag());
        assert!(!out.flags.e_flag());
        assert!(out.flags.r_flag());
        assert_eq!(out.sid, SidLabelValue::Index(7));

        // R unset stays unset.
        let src2 = IsisSubPrefixSid {
            flags: PrefixSidFlags::new(),
            algo: Algo::Spf,
            sid: SidLabelValue::Index(9),
        };
        assert!(!proxy_prefix_sid(&src2).flags.r_flag());
    }

    #[test]
    fn target_block_is_default_when_enabled() {
        // SR-MPLS enabled subscribes to the canonical "default" block.
        let cfg = IsisConfig {
            sr_mpls_enabled: true,
            ..Default::default()
        };
        assert_eq!(target_block_name(&cfg), Some("default".to_string()));
    }

    #[test]
    fn target_block_returns_none_when_mpls_disabled() {
        let cfg = IsisConfig::default();
        assert_eq!(target_block_name(&cfg), None);
    }

    #[test]
    fn target_locator_returns_none_when_unset() {
        // SRv6 enabled with no locator: no default exists, so we must
        // not subscribe — IS-IS will not originate the SRv6 SID TLV.
        let cfg = IsisConfig {
            sr_srv6_enabled: true,
            ..Default::default()
        };
        assert_eq!(target_locator_name(&cfg), None);
    }

    #[test]
    fn target_locator_uses_explicit_name_when_set() {
        let cfg = IsisConfig {
            sr_srv6_enabled: true,
            sr_srv6_locator: Some("loc1".into()),
            ..Default::default()
        };
        assert_eq!(target_locator_name(&cfg), Some("loc1".to_string()));
    }

    #[test]
    fn target_locator_returns_none_when_srv6_disabled() {
        let cfg = IsisConfig {
            sr_srv6_locator: Some("loc1".into()),
            ..Default::default()
        };
        assert_eq!(target_locator_name(&cfg), None);
    }

    #[test]
    fn mirror_sid_subs_emits_only_in_locator_srv6_entries() {
        use crate::isis::egress_protection::{MirrorDataplane, MirrorProtect, MirrorProtectMap};

        let local: Ipv6Net = "2001:db8:a4:1::/64".parse().unwrap();
        let mut map = MirrorProtectMap::new();

        // In-locator SRv6 entry with an explicit Mirror SID → emitted.
        let mut ok = MirrorProtect::new("2001:db8:a3:1::/64".parse().unwrap());
        ok.mirror_sid = Some("2001:db8:a4:1::3".parse().unwrap());
        map.insert(ok.protected_locator, ok);

        // No explicit Mirror SID → skipped (auto-alloc is a follow-up).
        map.insert(
            "2001:db8:b3:1::/64".parse().unwrap(),
            MirrorProtect::new("2001:db8:b3:1::/64".parse().unwrap()),
        );

        // Mirror SID outside the local locator → skipped.
        let mut outside = MirrorProtect::new("2001:db8:c3:1::/64".parse().unwrap());
        outside.mirror_sid = Some("2001:db8:ffff::9".parse().unwrap());
        map.insert(outside.protected_locator, outside);

        // MPLS dataplane → skipped (SRv6 emit only).
        let mut mpls = MirrorProtect::new("2001:db8:d3:1::/64".parse().unwrap());
        mpls.mirror_sid = Some("2001:db8:a4:1::4".parse().unwrap());
        mpls.dataplane = MirrorDataplane::Mpls;
        map.insert(mpls.protected_locator, mpls);

        let subs = mirror_sid_subs(&map, local);
        assert_eq!(subs.len(), 1, "only the in-locator SRv6 entry emits");

        let prefix::IsisSubTlv::Srv6MirrorSid(m) = &subs[0] else {
            panic!("expected Srv6MirrorSid, got {:?}", subs[0]);
        };
        assert_eq!(m.behavior, Behavior::EndM);
        assert_eq!(
            m.sid,
            "2001:db8:a4:1::3".parse::<std::net::Ipv6Addr>().unwrap()
        );
        assert_eq!(m.sub2s.len(), 1);
        let IsisMirrorSub2Tlv::ProtectedLocators(pl) = &m.sub2s[0] else {
            panic!("expected ProtectedLocators sub-sub-TLV");
        };
        assert_eq!(pl.locator, "2001:db8:a3:1::/64".parse::<Ipv6Net>().unwrap());
    }

    #[test]
    fn mirror_binding_tlvs_emits_only_mpls_with_label() {
        use crate::isis::egress_protection::{MirrorDataplane, MirrorProtect, MirrorProtectMap};
        use isis_packet::{BindingPrefix, IsisBindingSubTlv, SidLabelValue};

        use ipnet::IpNet;
        let mut map = MirrorProtectMap::new();

        // MPLS entry with an allocated context label, IPv4 loopback FEC
        // (the SR-MPLS transport) → emitted with the F-flag clear.
        let mut mpls = MirrorProtect::new("1.1.1.3/32".parse().unwrap());
        mpls.dataplane = MirrorDataplane::Mpls;
        map.insert(mpls.protected_locator, mpls);

        // MPLS entry without an allocated label (SR-MPLS not up) → skipped.
        let mut mpls_no_label = MirrorProtect::new("1.1.1.4/32".parse().unwrap());
        mpls_no_label.dataplane = MirrorDataplane::Mpls;
        map.insert(mpls_no_label.protected_locator, mpls_no_label);

        // SRv6 entry → skipped (Binding TLV emit is MPLS-only).
        let mut srv6 = MirrorProtect::new("2001:db8:a3:1::/64".parse().unwrap());
        srv6.mirror_sid = Some("2001:db8:a4:1::3".parse().unwrap());
        map.insert(srv6.protected_locator, srv6);

        let mut labels = std::collections::BTreeMap::new();
        labels.insert("1.1.1.3/32".parse::<IpNet>().unwrap(), 16001u32);

        let tlvs = mirror_binding_tlvs(&map, &labels);
        assert_eq!(tlvs.len(), 1, "only the MPLS entry with a label emits");

        let IsisTlv::SidLabelBinding(b) = &tlvs[0] else {
            panic!("expected SidLabelBinding, got {:?}", tlvs[0]);
        };
        assert!(b.flags.m_flag(), "Mirror Context M-flag set");
        assert!(!b.flags.f_flag(), "IPv4 FEC ⇒ F-flag clear");
        assert_eq!(b.prefix, BindingPrefix::V4("1.1.1.3/32".parse().unwrap()));
        assert!(matches!(
            b.subs[0],
            IsisBindingSubTlv::SidLabel(SidLabelValue::Label(16001))
        ));
    }

    #[test]
    fn resolve_dis_ifindex_returns_none_on_empty_links() {
        // Regression for the `0000.0000.0000.00-00` self-LSP injection
        // bug: when a peer reflects our pseudonode LSP back at higher
        // seq and we no longer own that DIS adjacency, the §7.3.16.4
        // self-bump path must skip rather than fabricate an LSP at a
        // bogus lsp_id.
        let links = IsisLinks::default();
        let neighbor_id = IsisNeighborId::default();
        assert!(resolve_dis_ifindex(&links, Level::L1, neighbor_id).is_none());
        assert!(resolve_dis_ifindex(&links, Level::L2, neighbor_id).is_none());
    }

    fn v4_entry(octet: u8) -> IsisTlvExtIpReachEntry {
        use std::net::Ipv4Addr;
        let prefix = ipnet::Ipv4Net::new(Ipv4Addr::new(10, 0, 0, octet), 32).unwrap();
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

    /// The 8-bit TLV length silently wraps for any TLV whose value
    /// exceeds 255 bytes, so the packer pre-shards entry-bearing
    /// TLVs. Verify each shard fits within the 257-byte (TL header +
    /// value) wire ceiling and the entry total is preserved.
    #[test]
    fn split_ext_ip_reach_shards_at_255_byte_value() {
        let tlv = IsisTlvExtIpReach {
            entries: (0..40).map(v4_entry).collect(),
        };
        let expected = tlv.entries.len();
        let shards = split_tlv_entries(tlv);
        assert!(
            shards.len() >= 2,
            "40 entries × ~9B exceed the 255-byte TLV value ceiling — expected ≥ 2 shards"
        );
        for shard in &shards {
            assert!(
                shard.wire_len() <= TLV_WIRE_MAX,
                "shard wire_len {} exceeds {}",
                shard.wire_len(),
                TLV_WIRE_MAX
            );
        }
        let total: usize = shards
            .iter()
            .map(|t| match t {
                IsisTlv::ExtIpReach(r) => r.entries.len(),
                _ => 0,
            })
            .sum();
        assert_eq!(total, expected, "no entries lost across the split");
    }

    /// Packer must keep anchor TLVs in fragment 0 even when an
    /// already-placed distributable would have fit. Validates the
    /// "fragment 0 is the scalar attribute anchor" rule that
    /// receivers depend on (hostname / cap / OL only come from
    /// frag 0).
    #[test]
    fn pack_keeps_anchors_in_fragment_zero() {
        let area = IsisTlv::AreaAddr(IsisTlvAreaAddr {
            area_addrs: vec![vec![0x49, 0x00, 0x01]],
        });
        let hostname = IsisTlv::Hostname(IsisTlvHostname {
            hostname: "r1".to_string(),
        });
        let reach = IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: (0..5).map(v4_entry).collect(),
        });

        let base = IsisNeighborId::from_sys_id(&IsisSysId::default(), 0);
        let frags = pack_into_fragments(
            vec![area.clone(), hostname.clone()],
            vec![reach.clone()],
            base,
            IsisLspTypes::from(2),
            1200,
            1492,
            None,
        );
        assert_eq!(frags.len(), 1, "everything fits in one fragment under 1492");
        let f0 = &frags[0];
        assert_eq!(f0.lsp_id.fragment_id(), 0);
        assert!(f0.tlvs.iter().any(|t| matches!(t, IsisTlv::AreaAddr(_))));
        assert!(f0.tlvs.iter().any(|t| matches!(t, IsisTlv::Hostname(_))));
    }

    /// With a tight buffer size, a single per-link TLV 22 plus a
    /// chunky ExtIpReach forces a new fragment. Verify the packer
    /// opens fragment 1, anchors stay in 0, and the seq is left at
    /// 0 (caller fills it from the LSDB).
    #[test]
    fn pack_spills_into_fragment_one_when_budget_tight() {
        let area = IsisTlv::AreaAddr(IsisTlvAreaAddr {
            area_addrs: vec![vec![0x49, 0x00, 0x01]],
        });
        // ~30 entries × ~9 bytes ≈ 270B value — already exceeds
        // 255, so the splitter will produce two TLV 135 instances.
        let big_reach = IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: (0..30).map(v4_entry).collect(),
        });
        let distributable: Vec<IsisTlv> = split_distributable_at_255(big_reach);
        assert!(
            distributable.len() >= 2,
            "expected splitter to produce ≥ 2 TLV instances"
        );

        let base = IsisNeighborId::from_sys_id(&IsisSysId::default(), 0);
        // mtu = LSP_PDU_OVERHEAD + anchors + just enough for one
        // distributable instance — second must spill.
        let mtu = (LSP_PDU_OVERHEAD + 5 + 200) as u16; // anchors small, room for ~1 reach
        let frags = pack_into_fragments(
            vec![area],
            distributable,
            base,
            IsisLspTypes::from(2),
            1200,
            mtu,
            None,
        );
        assert!(frags.len() >= 2, "expected packer to open fragment 1");
        assert_eq!(frags[0].lsp_id.fragment_id(), 0);
        assert_eq!(frags[1].lsp_id.fragment_id(), 1);
        for f in &frags {
            assert_eq!(f.seq_number, 0, "packer leaves seq=0 for caller to fill");
        }
        // Anchor lives only in fragment 0.
        let anchor_in_one = frags[1]
            .tlvs
            .iter()
            .any(|t| matches!(t, IsisTlv::AreaAddr(_)));
        assert!(!anchor_in_one, "anchors must not leak into fragment 1");
    }

    fn ext_is_reach_for(b: u8) -> IsisTlv {
        IsisTlv::ExtIsReach(IsisTlvExtIsReach {
            entries: vec![IsisTlvExtIsReachEntry {
                neighbor_id: IsisNeighborId::from_sys_id(
                    &IsisSysId {
                        id: [0, 0, 0, 0, 0, b],
                    },
                    0,
                ),
                metric: 10,
                subs: vec![],
            }],
        })
    }

    fn frag_id_for(frags: &[IsisLsp], key: TlvKey) -> Option<u8> {
        for f in frags {
            for tlv in &f.tlvs {
                if key_for_tlv(tlv) == Some(key) {
                    return Some(f.lsp_id.fragment_id());
                }
            }
        }
        None
    }

    /// Greedy first-fit reshuffles when a TLV is removed mid-set:
    /// downstream TLVs slide forward into the gap. With placement
    /// memory the survivors stay in their previous fragment. Build
    /// 5 ExtIsReach TLVs under a tight mtu so they span 2 fragments,
    /// remember the placement, then re-pack with one removed and
    /// verify nobody else moved.
    #[test]
    fn placement_memory_preserves_survivors_after_removal() {
        let area = IsisTlv::AreaAddr(IsisTlvAreaAddr {
            area_addrs: vec![vec![0x49, 0x00, 0x01]],
        });
        let tlvs: Vec<IsisTlv> = (1..=5).map(ext_is_reach_for).collect();
        let base = IsisNeighborId::from_sys_id(&IsisSysId::default(), 0);

        // Tight mtu — anchors (3-byte area + 2-byte header) + 3 of
        // these single-entry TLV 22 instances fit; the 4th spills.
        // Each TLV 22 instance is ~16 bytes wire (2 header + 11
        // entry + 1 sublen + 0 subs = 14, near the lower bound).
        let mtu = (LSP_PDU_OVERHEAD + 5 + 3 * 18) as u16;

        let frags = pack_into_fragments(
            vec![area.clone()],
            tlvs.clone(),
            base,
            IsisLspTypes::from(2),
            1200,
            mtu,
            None,
        );
        assert!(
            frags.len() >= 2,
            "tight mtu should force at least 2 fragments"
        );

        // Snapshot every TLV's fragment id.
        let mut memory: BTreeMap<TlvKey, u8> = BTreeMap::new();
        let mut original: BTreeMap<TlvKey, u8> = BTreeMap::new();
        for f in &frags {
            for tlv in &f.tlvs {
                if let Some(key) = key_for_tlv(tlv) {
                    memory.insert(key, f.lsp_id.fragment_id());
                    original.insert(key, f.lsp_id.fragment_id());
                }
            }
        }

        // Drop the third TLV (the one most likely to be at the
        // boundary between fragments under tight budget) and re-pack
        // with the memory in hand.
        let mut tlvs_after = tlvs.clone();
        let dropped_key = key_for_tlv(&tlvs[2]).expect("third TLV has a stable key");
        tlvs_after.remove(2);
        let frags_after = pack_into_fragments(
            vec![area],
            tlvs_after,
            base,
            IsisLspTypes::from(2),
            1200,
            mtu,
            Some(&memory),
        );

        // Every survivor must be in the fragment it occupied before.
        for (key, &was) in &original {
            if *key == dropped_key {
                continue;
            }
            let now = frag_id_for(&frags_after, *key);
            assert_eq!(
                now,
                Some(was),
                "TLV {:?} moved: was frag {} now frag {:?}",
                key,
                was,
                now
            );
        }
    }
}

#[cfg(test)]
#[path = "tests/rfc9352_sid_structure_advertise.rs"]
mod rfc9352_sid_structure_advertise_tests;

#[cfg(test)]
#[path = "tests/rfc9352_locator_topologies.rs"]
mod rfc9352_locator_topologies_tests;
