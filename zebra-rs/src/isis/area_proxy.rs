//! RFC 9666 Area Proxy — instance state, Area Leader election, and the
//! readiness computation that gates distributing the Proxy System ID.
//!
//! Participation is per-router: every Inside Router with `area-proxy`
//! configured advertises an (empty) Area Proxy TLV in fragment 0 of its
//! L2 LSP as the readiness signal. Routers additionally configured with
//! a `proxy-system-id` are Area Leader candidates and advertise the
//! RFC 9667 Area Leader sub-TLV in their **L1** LSP — the L1 LSDB *is*
//! the Inside Area, so the election stays invisible to Outside Routers.
//! The elected leader, once it observes every inside router ready,
//! adds the Proxy System Identifier sub-TLV to its own Area Proxy TLV,
//! distributing the proxy identity to the area (RFC 9666 §4.2).
//!
//! The election is recomputed from the LSDB after every SPF completion
//! and LSDB expiry — both already funnel every LSDB mutation — so no
//! dedicated debounce timer is needed. Candidates are gated on a live
//! (non-purged) L1 LSP *and* on RFC 9667 reachability: a candidate the
//! last L1 SPF could not reach is ineligible, so a silently dead
//! leader is displaced as soon as SPF sees the partition rather than
//! when its LSP ages out. RFC 9667 accepts transient disagreement:
//! "subsequent flooding will cause the entire area to converge".
//!
//! The advertising leader also originates the Proxy LSP
//! (`lsp::proxy_generate`) under the Proxy System ID, refreshed
//! through the same funnels with a content-compare so unchanged
//! settles are free; leadership loss abdicates (the successor's
//! higher-seq regeneration supersedes), local disablement withdraws.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use ipnet::Ipv4Net;
use isis_packet::{
    AreaSidPrefix, IsisAreaProxySub, IsisLspId, IsisSubTlv, IsisSysId, IsisTlv, SidLabelValue,
};
use serde::Serialize;

use crate::config::Args;
use crate::isis::{Isis, Level, Message};

use super::lsdb::{Lsdb, insert_self_originate};
use super::lsp::{lsp_emit, proxy_generate};
use isis_packet::IsisNeighborId;

#[derive(Default)]
pub struct AreaProxy {
    /// Elected Area Leader (highest priority, then highest system ID,
    /// among live L1 LSPs carrying the Area Leader sub-TLV).
    pub leader: Option<IsisSysId>,
    /// The winning candidate's advertised priority.
    pub leader_priority: Option<u8>,
    /// Proxy System ID in force for the area: our configured one when
    /// we are the advertising leader, otherwise the one learned from
    /// the leader's L2 Area Proxy TLV.
    pub proxy_sys_id: Option<IsisSysId>,
    /// Every inside router (live L1 LSDB router LSP) advertises the
    /// Area Proxy TLV in its L2 LSP fragment 0.
    pub ready: bool,
    /// Inside-router census behind `ready`, for show output.
    pub inside_count: usize,
    pub ready_count: usize,
    /// True while our own L2 LSP fragment 0 carries the Proxy System
    /// Identifier sub-TLV — we are the leader, the area is ready, and
    /// a proxy-system-id is configured. Read by `lsp_generate`. The
    /// same condition makes us the Proxy LSP originator.
    pub advertise_proxy_id: bool,
    /// The Proxy System ID our live Proxy LSP fragments were
    /// originated under, kept so abdication / teardown can find them
    /// after the config or election that named it has moved on.
    pub owned_proxy_id: Option<IsisSysId>,
    /// RFC 9666 §4.3.2 Area SID in force: our configured
    /// (prefix, index) when we are the advertising leader, otherwise
    /// the pair learned from the leader's Area SID sub-TLV. Inside
    /// Edge Routers install a pop for SRGB-start + index
    /// (`rib::update_self_sid_ilm`).
    pub area_sid: Option<(Ipv4Net, u32)>,
    /// Distinct Proxy System IDs seen in the L2 LSDB, kept to log each
    /// conflicting occurrence once (RFC 9666 §4.4.1: multiple unique
    /// Proxy System IDs are a misconfiguration) instead of on every
    /// recompute.
    seen_proxy_ids: BTreeSet<IsisSysId>,
    /// Highest reflected sequence awaiting the first L1 tree.
    pending_reclaim: Option<(IsisSysId, u32)>,
}

/// RFC 9667 §4.1 winner selection over (priority, system-id) pairs:
/// numerically highest priority, ties broken by the numerically highest
/// system ID — exactly the tuple ordering.
fn elect(candidates: impl IntoIterator<Item = (u8, IsisSysId)>) -> Option<(u8, IsisSysId)> {
    candidates.into_iter().max()
}

/// A live (non-purged) router LSP fragment 0 — the per-node anchor
/// fragment both the candidacy and readiness walks key on.
fn live_frag0(id: &IsisLspId, hold_time: u16) -> bool {
    id.pseudo_id() == 0 && id.fragment_id() == 0 && hold_time > 0
}

fn area_leader_priority(tlvs: &[IsisTlv]) -> Option<u8> {
    tlvs.iter().find_map(|tlv| {
        let IsisTlv::RouterCap(cap) = tlv else {
            return None;
        };
        cap.subs.iter().find_map(|sub| match sub {
            IsisSubTlv::AreaLeader(al) => Some(al.priority),
            _ => None,
        })
    })
}

fn has_area_proxy_tlv(tlvs: &[IsisTlv]) -> bool {
    tlvs.iter().any(|tlv| matches!(tlv, IsisTlv::AreaProxy(_)))
}

fn proxy_id_sub(tlvs: &[IsisTlv]) -> Option<IsisSysId> {
    tlvs.iter().find_map(|tlv| {
        let IsisTlv::AreaProxy(ap) = tlv else {
            return None;
        };
        ap.subs.iter().find_map(|sub| match sub {
            IsisAreaProxySub::ProxySystemId(p) => Some(p.sys_id),
            _ => None,
        })
    })
}

/// The (prefix, index) pair of an Area SID sub-TLV (RFC 9666 §4.3.2).
/// Only the IPv4 + index form is consumed; a label-form or IPv6 Area
/// SID from a foreign implementation is ignored rather than
/// misinstalled.
fn area_sid_sub(tlvs: &[IsisTlv]) -> Option<(Ipv4Net, u32)> {
    tlvs.iter().find_map(|tlv| {
        let IsisTlv::AreaProxy(ap) = tlv else {
            return None;
        };
        ap.subs.iter().find_map(|sub| match sub {
            IsisAreaProxySub::AreaSid(s) => match (&s.prefix, &s.sid) {
                (AreaSidPrefix::V4(p), SidLabelValue::Index(i)) => Some((*p, *i)),
                _ => None,
            },
            _ => None,
        })
    })
}

/// RFC 9666 §5.3.2 SRGB merge for the Proxy LSP: every inside router
/// must advertise an SRGB and every starting value must be identical;
/// the merged range is the minimum. `expected` is the usable
/// inside-router count — any router without an SRGB vetoes the merge
/// (None), as does a starting-value mismatch (the caller logs that
/// case).
pub(super) fn merge_srgb(srgbs: &[(u32, u32)], expected: usize) -> Option<(u32, u32)> {
    if expected == 0 || srgbs.len() != expected {
        return None;
    }
    let (start, mut range) = srgbs[0];
    for &(s, r) in &srgbs[1..] {
        if s != start {
            return None;
        }
        range = range.min(r);
    }
    Some((start, range))
}

/// Per-circuit Area Proxy role override
/// (`/router/isis/interface/<name>/area-proxy`). Absent ⇒ derive:
/// an L2-only circuit on an area-proxy-enabled instance is an
/// Outside Circuit (RFC 9666 §5.1: Outside Circuits "may be
/// identified by explicit configuration or by the fact that they
/// are not also Level 1 circuits").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AreaProxyCircuit {
    Inside,
    Outside,
}

// ─────────────────────────────────────────────────────────────────────
// RFC 9666 §3.2 metric encoding for the Inside Router's L2 SPF.
//
// "Intra-area metrics MUST be treated as less than any inter-area
// metric" — i.e. paths compare lexicographically by (inter-area
// total, intra-area total). The shared Dijkstra runs on a single u32
// cost, so the two keys are packed into it at graph-build time:
// inter-area edge metrics occupy the high 16 bits, intra-area the low
// 16. Ordering is exact while each field's path total stays under
// 65536 (each edge is capped at 0xFFFF before packing); beyond that
// the relaxation's saturating add degrades to plain
// largest-cost-loses without wrapping. Comfortably above realistic
// inside-area diameters and boundary metrics; revisit with a wider
// cost type if a deployment ever exceeds it.
// ─────────────────────────────────────────────────────────────────────

pub(super) const METRIC_SHIFT: u32 = 16;

pub(super) fn encode_intra_metric(metric: u32) -> u32 {
    metric.min(0xFFFF)
}

pub(super) fn encode_inter_metric(metric: u32) -> u32 {
    metric.min(0xFFFF) << METRIC_SHIFT
}

/// Collapse an encoded path cost back to the traditional total metric
/// (inter + intra) for RIB installation and show output.
pub(super) fn decode_metric(cost: u32) -> u32 {
    (cost >> METRIC_SHIFT) + (cost & 0xFFFF)
}

/// Display form of a possibly-packed SPF cost: identity unless the
/// §3.2 metric packing is in force at this level.
pub(super) fn display_metric(isis: &Isis, level: &Level, cost: u32) -> u32 {
    if *level == Level::L2 && isis.config.area_proxy && isis.area_proxy.proxy_sys_id.is_some() {
        decode_metric(cost)
    } else {
        cost
    }
}

/// RFC 9666 §5.2 boundary filter: true when this L2 LSP must NOT be
/// flooded toward Outside Routers — its source system is an Inside
/// Router (live router LSP in the L1 LSDB, pseudonode LSPs of inside
/// DISes included via the sys-id portion), or it carries the Area
/// Proxy TLV. The Proxy LSP matches neither and crosses the boundary.
pub(super) fn boundary_filtered(l1: &Lsdb, l2: &Lsdb, lsp_id: &IsisLspId) -> bool {
    let l1_router = IsisLspId::new(lsp_id.sys_id(), 0, 0);
    if l1.get(&l1_router).is_some_and(|lsa| lsa.lsp.hold_time > 0) {
        return true;
    }
    l2.get(lsp_id)
        .is_some_and(|lsa| has_area_proxy_tlv(&lsa.lsp.tlvs))
}

/// The inside-router set: every system with a live router LSP in the
/// L1 LSDB (RFC 9666 terminology — the L1 LSDB *is* the Inside Area).
pub(super) fn inside_routers(lsdb: &Lsdb) -> BTreeSet<IsisSysId> {
    lsdb.iter()
        .filter_map(|(_, lsa)| {
            let id = lsa.lsp.lsp_id;
            live_frag0(&id, lsa.lsp.hold_time).then(|| id.sys_id())
        })
        .collect()
}

/// RFC 9667 §§6.1–6.3: election follows the connected flooding
/// graph, independent of SPF metrics, overload and metric style.
/// Pseudonodes connect LAN members but never stand in for their DIS.
pub(super) fn l1_reachable(db: &Lsdb, local: IsisSysId) -> BTreeSet<IsisSysId> {
    let mut reports: BTreeMap<IsisNeighborId, BTreeSet<IsisNeighborId>> = BTreeMap::new();
    for (id, lsa) in db.live() {
        let from = id.neighbor_id();
        if id.is_fragment() && db.live_get(&IsisLspId::from_neighbor_id(from, 0)).is_none() {
            continue;
        }
        let neighbors = reports.entry(from).or_default();
        for tlv in &lsa.lsp.tlvs {
            match tlv {
                IsisTlv::IsReach(t) => neighbors.extend(t.entries.iter().map(|e| e.neighbor_id)),
                IsisTlv::ExtIsReach(t) => neighbors.extend(t.entries.iter().map(|e| e.neighbor_id)),
                _ => {}
            }
        }
    }
    let root = IsisNeighborId::from_sys_id(&local, 0);
    let mut seen = BTreeSet::from([root]);
    let mut pending = vec![root];
    while let Some(from) = pending.pop() {
        for &to in reports.get(&from).into_iter().flatten() {
            if reports.get(&to).is_some_and(|rev| rev.contains(&from)) && seen.insert(to) {
                pending.push(to);
            }
        }
    }
    seen.into_iter()
        .filter(|n| n.pseudo_id() == 0)
        .map(|n| n.sys_id())
        .collect()
}

fn overloaded_at(top: &super::inst::IsisTop, level: Level, sys: IsisSysId) -> bool {
    (sys == top.config.net.sys_id() && top.overloaded)
        || top
            .lsdb
            .get(&level)
            .live_get(&IsisLspId::new(sys, 0, 0))
            .is_some_and(|lsa| lsa.lsp.types.ol_bits())
}

pub(super) fn edge_overloaded(top: &super::inst::IsisTop, sys: IsisSysId) -> bool {
    overloaded_at(top, Level::L1, sys) || overloaded_at(top, Level::L2, sys)
}

pub(super) struct Contributors {
    pub routers: BTreeSet<IsisSysId>,
    pub exits: BTreeSet<IsisSysId>,
}

/// Election follows flooding. Outside traffic enters through an edge
/// which the leader's own forwarding tree may be unable to reach.
pub(super) fn contributors(
    top: &mut super::inst::IsisTop,
    proxy: IsisSysId,
    inside: &BTreeSet<IsisSysId>,
) -> Option<Contributors> {
    use super::graph::ReachTopology;

    // Keep the startup gate, but never pair current edge advertisements
    // with a graph cached before the last L1 change.
    top.spf_result.l1.as_ref()?;
    let local = top.config.net.sys_id();
    let connected = l1_reachable(&top.lsdb.l1, local);
    // Collect all fragments in one pass. A drained edge may still
    // accept inbound traffic, but has no usable exit for ranking.
    let mut edges = BTreeSet::new();
    let mut active = BTreeSet::new();
    for (id, lsa) in top.lsdb.l2.live() {
        let sys = id.sys_id();
        let zero = IsisLspId::new(sys, 0, 0);
        if id.is_pseudo()
            || !connected.contains(&sys)
            || !inside.contains(&sys)
            || top.lsdb.l2.live_get(&zero).is_none()
        {
            continue;
        }
        for entry in ReachTopology::Base.entries(&lsa.lsp) {
            let neighbor = entry.neighbor_id.sys_id();
            if neighbor == proxy || inside.contains(&neighbor) {
                continue;
            }
            edges.insert(sys);
            if entry.metric < super::graph::MAX_LINK_METRIC {
                active.insert(sys);
            }
        }
    }
    let Contributors { routers, mut exits } =
        select_group(top, Level::L1, &connected, &edges, &active)?;
    // Prefixes follow L1. When transit is possible the ingress edges
    // also need an inside L2 path to the advertised exits.
    if exits.len() > 1
        && exits
            .iter()
            .any(|&sys| !edge_overloaded(top, sys) && active.contains(&sys))
    {
        exits = select_group(top, Level::L2, inside, &exits, &active)?.exits;
    }
    Some(Contributors { routers, exits })
}

fn select_group(
    top: &mut super::inst::IsisTop,
    level: Level,
    allowed: &BTreeSet<IsisSysId>,
    edges: &BTreeSet<IsisSysId>,
    active: &BTreeSet<IsisSysId>,
) -> Option<Contributors> {
    let local = top.config.net.sys_id();
    let (graph, _, _) = super::graph::base_graph(top, level);
    let map = top.lsp_map.get(&level);
    let router = |id: usize| {
        let n = map.resolve_neighbor(id)?;
        (n.pseudo_id() == 0 && allowed.contains(&n.sys_id())).then(|| n.sys_id())
    };
    let vertices: BTreeMap<_, _> = graph
        .keys()
        .filter_map(|&id| Some((router(id)?, id)))
        .collect();
    // Overload is level-specific for transit. A walk may start or end
    // on an overloaded router, but cannot continue through one.
    let leaves: BTreeSet<_> = vertices
        .iter()
        .filter_map(|(&sys, &id)| overloaded_at(top, level, sys).then_some(id))
        .collect();
    let walk = |root: usize, reverse: bool| -> BTreeSet<IsisSysId> {
        let mut seen = BTreeSet::from([root]);
        let mut pending = vec![root];
        while let Some(id) = pending.pop() {
            if id != root && leaves.contains(&id) {
                continue;
            }
            let Some(vertex) = graph.get(&id) else {
                continue;
            };
            let links = if reverse {
                &vertex.ilinks
            } else {
                &vertex.olinks
            };
            for edge in links {
                let next = if reverse { edge.from } else { edge.to };
                // A path through an outside router cannot carry transit
                // across the inside area. Keep inside LAN pseudonodes.
                if level == Level::L2 && !map.resolve(next).is_some_and(|sys| allowed.contains(sys))
                {
                    continue;
                }
                if seen.insert(next) {
                    pending.push(next);
                }
            }
        }
        seen.into_iter().filter_map(router).collect()
    };
    if edges.is_empty() {
        return Some(Contributors {
            routers: walk(*vertices.get(&local)?, false),
            exits: BTreeSet::new(),
        });
    }

    let overloaded: BTreeSet<_> = edges
        .iter()
        .copied()
        .filter(|&sys| edge_overloaded(top, sys))
        .collect();
    let healthy: BTreeSet<_> = edges.difference(&overloaded).copied().collect();
    // Healthy roots in the same component have identical reachability.
    // An overloaded endpoint can belong to several overlapping groups,
    // so only deduplicate healthy roots.
    let mut remaining_healthy = healthy.clone();
    let mut routers = BTreeSet::new();
    let mut exits = BTreeSet::new();
    let mut best = (0, (0, 0), 0, 0, 0);
    // Visit active leaves first so a fully drained leaf cannot split
    // a mutually reachable set of working leaves.
    let leaves_by_priority = overloaded
        .intersection(active)
        .chain(overloaded.difference(active));
    for ingress in healthy.iter().chain(leaves_by_priority) {
        let leaf_root = overloaded.contains(ingress);
        if !leaf_root && !remaining_healthy.contains(ingress) {
            continue;
        }
        // No leaf group can improve on an active healthy exit or a
        // group that already contains every overloaded edge.
        if leaf_root && (best.0 > 0 || exits.is_superset(&overloaded)) {
            break;
        }
        let root = *vertices.get(ingress)?;
        let reached = walk(root, false);
        let back = walk(root, true);
        let group: BTreeSet<_> = reached.intersection(&back).copied().collect();
        let mut members: BTreeSet<_> = group.intersection(edges).copied().collect();
        if leaf_root {
            // Mutual reachability through an overloaded root is not
            // transitive. Admit only leaves that can reach every peer.
            members.retain(|sys| overloaded.contains(sys));
            let peers = members.clone();
            for peer in peers.intersection(active).chain(peers.difference(active)) {
                if peer == ingress || !members.contains(peer) {
                    continue;
                }
                let id = *vertices.get(peer)?;
                let forward = walk(id, false);
                let reverse = walk(id, true);
                members.retain(|sys| forward.contains(sys) && reverse.contains(sys));
            }
        } else {
            for sys in &members {
                remaining_healthy.remove(sys);
            }
        }
        let working = members
            .intersection(&healthy)
            .filter(|sys| active.contains(*sys))
            .count();
        let fallback = members
            .intersection(&overloaded)
            .filter(|sys| active.contains(*sys))
            .count();
        // With no working healthy exit, first require a usable ingress
        // if one exists. Then prefer the most advertised routers. A
        // leaf-only group advertises only its members, even when its
        // root can reach additional routers.
        let fallback_rank = if working == 0 {
            let advertised = if leaf_root {
                members.len()
            } else {
                reached.len()
            };
            (fallback.min(1), advertised)
        } else {
            (fallback, 0)
        };
        let score = (
            working,
            fallback_rank,
            members.intersection(&healthy).count(),
            group.len(),
            reached.len(),
        );
        if score > best {
            best = score;
            // A group with only overloaded edges represents its own
            // leaf prefixes. Its adjacencies retain the reserved metric.
            routers = if leaf_root { members.clone() } else { reached };
            exits = members;
        }
    }
    Some(Contributors { routers, exits })
}

/// L2-LSDB scan for advertised Proxy System IDs: the leader's copy (if
/// any) and the set of distinct values for misconfiguration detection.
fn learned_proxy_ids(
    lsdb: &Lsdb,
    leader: Option<IsisSysId>,
) -> (Option<IsisSysId>, BTreeSet<IsisSysId>) {
    let mut from_leader = None;
    let mut any = None;
    let mut distinct = BTreeSet::new();
    for (_, lsa) in lsdb.iter() {
        let id = lsa.lsp.lsp_id;
        if !live_frag0(&id, lsa.lsp.hold_time) {
            continue;
        }
        let Some(proxy_id) = proxy_id_sub(&lsa.lsp.tlvs) else {
            continue;
        };
        distinct.insert(proxy_id);
        if Some(id.sys_id()) == leader {
            from_leader = Some(proxy_id);
        }
        any.get_or_insert(proxy_id);
    }
    // RFC 9666 §4.4.1: prefer the Proxy System ID advertised by the
    // Area Leader; fall back to any advertiser (e.g. the previous
    // leader's LSP during a leadership change).
    (from_leader.or(any), distinct)
}

/// Area Leader election over the L1 LSDB (our own LSP included — it sits
/// in the LSDB like any other): the winner's priority and system ID.
fn elected_leader(isis: &Isis) -> Option<(u8, IsisSysId)> {
    let lsdb = isis.lsdb.get(&Level::L1);
    let reachable = l1_reachable(lsdb, isis.config.net.sys_id());
    elect(lsdb.iter().filter_map(|(_, lsa)| {
        let id = lsa.lsp.lsp_id;
        if !live_frag0(&id, lsa.lsp.hold_time) {
            return None;
        }
        if !reachable.contains(&id.sys_id()) {
            return None;
        }
        area_leader_priority(&lsa.lsp.tlvs).map(|priority| (priority, id.sys_id()))
    }))
}

/// Keep the learned Proxy System ID up to date during a graceful restart,
/// which runs no SPF and so no `refresh`. Without the ID an edge sends no
/// Hellos on its Outside Circuits (RFC 9666 §5.1), and the neighbours there
/// time out. It is learned as `refresh` does, and is gone when nothing
/// advertises it. The rest of `refresh` can originate LSPs, and waits for
/// the end of the restart.
pub fn learn_proxy_id(isis: &mut Isis) {
    // The advertising leader goes by its configured ID.
    if !isis.config.area_proxy || isis.area_proxy.advertise_proxy_id {
        return;
    }
    let leader = elected_leader(isis).map(|(_, id)| id);
    let (learned, _) = learned_proxy_ids(isis.lsdb.get(&Level::L2), leader);
    isis.area_proxy.proxy_sys_id = learned;
}

/// Recompute election, readiness, and the learned Proxy System ID from
/// the LSDBs. Re-originates our L2 LSP when the outcome changes what we
/// advertise (the Proxy System Identifier sub-TLV appears or goes).
pub fn refresh(isis: &mut Isis) {
    if !isis.config.area_proxy {
        // Participation switched off while we were the Proxy LSP
        // originator: purge our fragments — with area-proxy gone from
        // this router nobody is guaranteed to supersede them, and a
        // successor leader's regeneration reclaims past the purge
        // anyway.
        purge_owned(isis);
        isis.area_proxy = AreaProxy::default();
        return;
    }
    let self_sys_id = isis.config.net.sys_id();

    let leader = elected_leader(isis);

    // Readiness (RFC 9666 §4.2): the inside-router set is the L1 LSDB;
    // each member must advertise the Area Proxy TLV in its live L2
    // fragment 0.
    let mut inside_count = 0usize;
    let mut ready_count = 0usize;
    for (_, lsa) in isis.lsdb.get(&Level::L1).iter() {
        let id = lsa.lsp.lsp_id;
        if !live_frag0(&id, lsa.lsp.hold_time) {
            continue;
        }
        inside_count += 1;
        let l2_id = IsisLspId::new(id.sys_id(), 0, 0);
        let ready = isis
            .lsdb
            .get(&Level::L2)
            .get(&l2_id)
            .is_some_and(|l2| l2.lsp.hold_time > 0 && has_area_proxy_tlv(&l2.lsp.tlvs));
        if ready {
            ready_count += 1;
        }
    }
    let ready = inside_count > 0 && ready_count == inside_count;

    let is_leader = leader.map(|(_, id)| id) == Some(self_sys_id);
    let advertise_proxy_id = is_leader && ready && isis.config.area_proxy_sys_id.is_some();

    let (learned, distinct) =
        learned_proxy_ids(isis.lsdb.get(&Level::L2), leader.map(|(_, id)| id));
    // Our freshly-won advertisement isn't in the LSDB until the L2
    // re-origination lands; use the configured value directly.
    let proxy_sys_id = if advertise_proxy_id {
        isis.config.area_proxy_sys_id
    } else {
        learned
    };

    // Area SID in force (§4.3.2): our configured pair when we are the
    // advertising leader, else the pair from the leader's L2 Area
    // Proxy TLV.
    let area_sid = if advertise_proxy_id {
        match (
            isis.config.area_proxy_area_sid_prefix,
            isis.config.area_proxy_area_sid_index,
        ) {
            (Some(prefix), Some(index)) => Some((prefix, index)),
            _ => None,
        }
    } else {
        leader.and_then(|(_, l)| {
            let l2_id = IsisLspId::new(l, 0, 0);
            isis.lsdb
                .get(&Level::L2)
                .get(&l2_id)
                .filter(|lsa| lsa.lsp.hold_time > 0)
                .and_then(|lsa| area_sid_sub(&lsa.lsp.tlvs))
        })
    };

    if distinct.len() > 1 {
        for id in distinct.difference(&isis.area_proxy.seen_proxy_ids) {
            tracing::warn!(
                "isis: area-proxy: multiple Proxy System IDs advertised (saw {}) — misconfiguration, all Area Leader candidates must share one proxy-system-id",
                id
            );
        }
    }

    let state = &mut isis.area_proxy;
    if state.leader != leader.map(|(_, id)| id) {
        tracing::info!(
            "isis: area-proxy: Area Leader is now {}",
            leader.map_or_else(|| "none".to_string(), |(_, id)| id.to_string())
        );
    }
    let prev_advertise = state.advertise_proxy_id;
    let prev_area_sid = state.area_sid;
    state.leader = leader.map(|(_, id)| id);
    state.leader_priority = leader.map(|(p, _)| p);
    state.proxy_sys_id = proxy_sys_id;
    state.ready = ready;
    state.inside_count = inside_count;
    state.ready_count = ready_count;
    state.advertise_proxy_id = advertise_proxy_id;
    state.seen_proxy_ids = distinct;
    state.area_sid = area_sid;

    if prev_advertise != advertise_proxy_id {
        let _ = isis.tx.send(Message::LspOriginate(Level::L2, None));
    }

    // A changed Area SID re-reconciles the edge-router pop entry right
    // away — the SpfDone handler runs the ILM reconcile before this
    // refresh, so waiting for the next cycle would install one settle
    // late. The reconcile is a diff-apply, so this is free when
    // nothing changed.
    if prev_area_sid != area_sid {
        super::rib::update_self_sid_ilm(isis);
    }

    // Proxy LSP lifecycle. While we are the advertising leader, drive
    // (re)origination — the handler is idempotent (content compare), so
    // firing on every settle is churn-free. Origination is deferred
    // out of commits: the commit's own LSP work schedules SPF, and the
    // following SpfDone re-enters here.
    if advertise_proxy_id {
        if !isis.in_commit {
            let _ = isis.tx.send(Message::ProxyOriginate(None));
        }
    } else if prev_advertise {
        if leader.is_some() && !is_leader {
            // Leadership moved: stop refreshing our fragments and let
            // the successor's regeneration (RFC 9666 §5.1: the new
            // leader MUST regenerate) supersede them at a higher seq.
            abdicate(isis);
        } else {
            // No successor in sight (leadership retained but readiness
            // or the configured identity is gone): tear the Proxy LSP
            // down rather than leave it orphaned.
            purge_owned(isis);
        }
    }
}

/// Stop being the Proxy LSP originator without withdrawing it: clear
/// the `originated` mark (and the refresh timer it re-arms) on our
/// fragments so the successor's higher-seq copies replace them via
/// normal flooding.
fn abdicate(isis: &mut Isis) {
    let Some(proxy_id) = isis.area_proxy.owned_proxy_id.take() else {
        return;
    };
    tracing::info!(
        "isis: area-proxy: abdicating Proxy LSP origination for {}",
        proxy_id
    );
    let lsdb = isis.lsdb.get_mut(&Level::L2);
    for lsa in lsdb.map.values_mut() {
        if lsa.lsp.lsp_id.sys_id() == proxy_id && lsa.originated {
            lsa.originated = false;
            lsa.refresh_timer = None;
        }
    }
}

/// Withdraw the Proxy LSP: purge every fragment we originated.
fn purge_owned(isis: &mut Isis) {
    let Some(proxy_id) = isis.area_proxy.owned_proxy_id.take() else {
        return;
    };
    tracing::info!("isis: area-proxy: withdrawing Proxy LSP for {}", proxy_id);
    let keys: Vec<IsisLspId> = owned_fragments(isis.lsdb.get(&Level::L2), proxy_id);
    for key in keys {
        let _ = isis.tx.send(Message::LspPurge(Level::L2, key));
    }
}

/// The Proxy LSP fragments this instance originated, ordered by
/// fragment number.
fn owned_fragments(lsdb: &Lsdb, proxy_id: IsisSysId) -> Vec<IsisLspId> {
    lsdb.iter()
        .filter(|(id, lsa)| id.sys_id() == proxy_id && lsa.originated)
        .map(|(id, _)| *id)
        .collect()
}

/// `Message::ProxyOriginate` handler: build the Proxy LSP set and
/// flood any fragment whose content actually changed. `base` carries
/// the ISO 10589 §7.3.16.4 reclaim floor when a peer reflected our
/// Proxy LSP at a higher sequence number.
pub fn process_originate(isis: &mut Isis, base: Option<u32>) {
    // A commit is mid-flight: half-applied config must not reach the
    // wire. The commit's own origination path schedules SPF, and the
    // SpfDone that follows re-fires this through `refresh`.
    if isis.in_commit {
        return;
    }
    if !isis.area_proxy.advertise_proxy_id {
        return;
    }
    let Some(proxy_id) = isis.config.area_proxy_sys_id else {
        return;
    };
    // A reflected sequence is not installed in the LSDB. Keep its
    // floor across deferred origination, scoped to this proxy identity.
    let base = base.max(
        isis.area_proxy
            .pending_reclaim
            .take()
            .filter(|(id, _)| *id == proxy_id)
            .map(|(_, seq)| seq),
    );
    let hostname = isis.config.area_proxy_hostname.clone();

    let mut top = isis.top();
    let fragments = proxy_generate(&mut top, proxy_id, hostname, base);
    if fragments.is_empty() {
        isis.area_proxy.pending_reclaim = base.map(|seq| (proxy_id, seq));
        return;
    }

    // Idempotency: `refresh` fires on every LSDB settle, so only bump
    // sequences when the content differs from what we already
    // originated. The stored copies carry the Auth TLV appended by
    // `lsp_emit`; strip it from the comparison. A reclaim (`base`)
    // must originate regardless.
    if base.is_none() {
        let sans_auth = |tlvs: &[IsisTlv]| -> Vec<IsisTlv> {
            tlvs.iter()
                .filter(|t| !matches!(t, IsisTlv::Auth(_)))
                .cloned()
                .collect()
        };
        let current: BTreeMap<u8, Vec<IsisTlv>> = top
            .lsdb
            .get(&Level::L2)
            .iter()
            .filter(|(id, lsa)| id.sys_id() == proxy_id && lsa.originated && lsa.lsp.hold_time > 0)
            .map(|(id, lsa)| (id.fragment_id(), sans_auth(&lsa.lsp.tlvs)))
            .collect();
        let new: BTreeMap<u8, Vec<IsisTlv>> = fragments
            .iter()
            .map(|f| (f.lsp_id.fragment_id(), f.tlvs.clone()))
            .collect();
        if !current.is_empty() && new == current {
            return;
        }
    }

    let max_frag = fragments
        .iter()
        .map(|l| l.lsp_id.fragment_id())
        .max()
        .unwrap_or(0);

    let auth_cfg = super::lsp::level_auth_cfg(top.config, Level::L2).clone();
    let resolved = super::auth::resolve_send(&auth_cfg, top.key_chains, chrono::Utc::now());
    for mut frag in fragments {
        let buf = lsp_emit(&mut frag, Level::L2, resolved.as_ref());
        let lsp_id = frag.lsp_id;
        insert_self_originate(&mut top, Level::L2, frag, Some(buf.to_vec()));
        top.lsdb
            .get_mut(&Level::L2)
            .srm_set_all(top.tx, Level::L2, &lsp_id);
    }

    // Tail-purge fragments that fell out of this generation.
    let orphans: Vec<IsisLspId> = top
        .lsdb
        .get(&Level::L2)
        .iter()
        .filter(|(id, lsa)| {
            id.sys_id() == proxy_id && lsa.originated && id.fragment_id() > max_frag
        })
        .map(|(id, _)| *id)
        .collect();
    for key in orphans {
        let _ = top.tx.send(Message::LspPurge(Level::L2, key));
    }

    isis.area_proxy.owned_proxy_id = Some(proxy_id);
}

#[derive(Serialize)]
struct AreaProxyBrief {
    enabled: bool,
    candidate: bool,
    proxy_system_id: Option<String>,
    priority: u8,
    leader: Option<String>,
    leader_priority: Option<u8>,
    self_is_leader: bool,
    ready: bool,
    inside_routers: usize,
    ready_routers: usize,
    advertising_proxy_system_id: bool,
    originating_proxy_lsp: bool,
    proxy_lsp_fragments: usize,
    proxy_lsp_seq_number: Option<u32>,
    outside_circuits: Vec<String>,
    area_sid_prefix: Option<String>,
    area_sid_index: Option<u32>,
}

/// Names of this instance's Outside Circuits — same classification as
/// `LinkTop::is_outside_circuit`, computed from the link table for
/// show output.
fn outside_circuit_names(isis: &Isis) -> Vec<String> {
    if !isis.config.area_proxy {
        return Vec::new();
    }
    isis.links
        .iter()
        .filter(|(_, link)| match link.config.area_proxy_circuit {
            Some(AreaProxyCircuit::Inside) => false,
            Some(AreaProxyCircuit::Outside) => true,
            None => link.state.level() == isis_packet::IsLevel::L2,
        })
        .map(|(_, link)| link.state.name.clone())
        .collect()
}

/// True when this router is an Inside Edge Router (≥ 1 Outside
/// Circuit) — the routers that install the Area SID pop (§7).
pub(super) fn has_outside_circuit(isis: &Isis) -> bool {
    !outside_circuit_names(isis).is_empty()
}

pub fn show(isis: &Isis, _args: Args, json: bool) -> std::result::Result<String, std::fmt::Error> {
    let cfg = &isis.config;
    let state = &isis.area_proxy;
    let self_sys_id = cfg.net.sys_id();

    // Our live Proxy LSP fragments, when we are the originator.
    let owned: Vec<(IsisLspId, u32)> = state
        .owned_proxy_id
        .map(|pid| {
            isis.lsdb
                .get(&Level::L2)
                .iter()
                .filter(|(id, lsa)| id.sys_id() == pid && lsa.originated && lsa.lsp.hold_time > 0)
                .map(|(id, lsa)| (*id, lsa.lsp.seq_number))
                .collect()
        })
        .unwrap_or_default();
    let frag0_seq = owned
        .iter()
        .find(|(id, _)| id.fragment_id() == 0)
        .map(|(_, seq)| *seq);

    let brief = AreaProxyBrief {
        enabled: cfg.area_proxy,
        candidate: cfg.area_proxy_candidate(),
        proxy_system_id: state.proxy_sys_id.map(|id| id.to_string()),
        priority: cfg.area_proxy_priority(),
        leader: state.leader.map(|id| id.to_string()),
        leader_priority: state.leader_priority,
        self_is_leader: state.leader == Some(self_sys_id),
        ready: state.ready,
        inside_routers: state.inside_count,
        ready_routers: state.ready_count,
        advertising_proxy_system_id: state.advertise_proxy_id,
        originating_proxy_lsp: !owned.is_empty(),
        proxy_lsp_fragments: owned.len(),
        proxy_lsp_seq_number: frag0_seq,
        outside_circuits: outside_circuit_names(isis),
        area_sid_prefix: state.area_sid.map(|(p, _)| p.to_string()),
        area_sid_index: state.area_sid.map(|(_, i)| i),
    };

    if json {
        return Ok(serde_json::to_string(&brief).unwrap());
    }

    let mut buf = String::new();
    writeln!(buf, "IS-IS Area Proxy (RFC 9666)")?;
    if !cfg.area_proxy {
        writeln!(buf, "Participation:   disabled")?;
        return Ok(buf);
    }
    writeln!(buf, "Participation:   enabled")?;
    if cfg.area_proxy_candidate() {
        writeln!(
            buf,
            "Candidacy:       priority {} (proxy-system-id {})",
            cfg.area_proxy_priority(),
            cfg.area_proxy_sys_id
                .map_or_else(|| "-".to_string(), |id| id.to_string()),
        )?;
    } else {
        writeln!(
            buf,
            "Candidacy:       not a candidate (no proxy-system-id configured)"
        )?;
    }
    match state.leader {
        Some(leader) => {
            let name = isis
                .hostname
                .get(&Level::L1)
                .get(&leader)
                .map(|(h, _)| h.clone())
                .unwrap_or_else(|| leader.to_string());
            writeln!(
                buf,
                "Area Leader:     {} (priority {}){}",
                name,
                state.leader_priority.unwrap_or(0),
                if state.leader == Some(self_sys_id) {
                    " — this system"
                } else {
                    ""
                },
            )?;
        }
        None => writeln!(buf, "Area Leader:     none elected")?,
    }
    writeln!(
        buf,
        "Readiness:       {}/{} inside routers advertise the Area Proxy TLV{}",
        state.ready_count,
        state.inside_count,
        if state.ready { " — READY" } else { "" },
    )?;
    writeln!(
        buf,
        "Proxy System ID: {}",
        state
            .proxy_sys_id
            .map_or_else(|| "not learned".to_string(), |id| id.to_string()),
    )?;
    if state.advertise_proxy_id {
        writeln!(buf, "Advertising the Proxy System Identifier sub-TLV")?;
    }
    if !owned.is_empty() {
        writeln!(
            buf,
            "Proxy LSP:       originating, {} fragment{}, seq 0x{:08x}",
            owned.len(),
            if owned.len() == 1 { "" } else { "s" },
            frag0_seq.unwrap_or(0),
        )?;
    }
    if !brief.outside_circuits.is_empty() {
        writeln!(
            buf,
            "Outside Circuits: {}",
            brief.outside_circuits.join(", ")
        )?;
    }
    if let Some((prefix, index)) = state.area_sid {
        writeln!(buf, "Area SID:        {} index {}", prefix, index)?;
    }
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sys(last: u8) -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, last],
        }
    }

    /// RFC 9667 §4.1: numerically highest priority wins; equal
    /// priorities fall back to the numerically highest system ID.
    #[test]
    fn election_prefers_priority_then_system_id() {
        assert_eq!(elect([]), None);
        assert_eq!(elect([(64, sys(1))]), Some((64, sys(1))));
        // Higher priority beats higher sys-id.
        assert_eq!(elect([(200, sys(1)), (64, sys(9))]), Some((200, sys(1))));
        // Tie on priority: highest system id.
        assert_eq!(
            elect([(64, sys(3)), (64, sys(9)), (64, sys(5))]),
            Some((64, sys(9)))
        );
    }

    /// The TLV walks pick the Area Leader priority out of Router
    /// Capability TLV 242, and the readiness / Proxy System ID bits
    /// out of the Area Proxy TLV.
    #[test]
    fn tlv_walks_find_area_proxy_bits() {
        use std::net::Ipv4Addr;

        use isis_packet::{
            IsisSubAreaLeader, IsisSubProxySystemId, IsisTlvAreaProxy, IsisTlvRouterCap,
        };

        let tlvs: Vec<IsisTlv> = vec![
            IsisTlvRouterCap {
                router_id: Ipv4Addr::new(1, 1, 1, 1),
                flags: 0u8.into(),
                subs: vec![
                    IsisSubAreaLeader {
                        priority: 100,
                        algorithm: 0,
                    }
                    .into(),
                ],
            }
            .into(),
            IsisTlvAreaProxy {
                subs: vec![IsisSubProxySystemId { sys_id: sys(0xAA) }.into()],
            }
            .into(),
        ];
        assert_eq!(area_leader_priority(&tlvs), Some(100));
        assert!(has_area_proxy_tlv(&tlvs));
        assert_eq!(proxy_id_sub(&tlvs), Some(sys(0xAA)));

        // An empty Area Proxy TLV signals readiness but carries no
        // proxy identity; no cap TLV means no candidacy.
        let bare: Vec<IsisTlv> = vec![IsisTlvAreaProxy::default().into()];
        assert_eq!(area_leader_priority(&bare), None);
        assert!(has_area_proxy_tlv(&bare));
        assert_eq!(proxy_id_sub(&bare), None);
    }

    fn lsa(sys_b: u8, pseudo: u8, frag: u8, hold: u16) -> (IsisLspId, super::super::lsdb::Lsa) {
        let lsp_id = IsisLspId::new(sys(sys_b), pseudo, frag);
        let lsp = isis_packet::IsisLsp {
            lsp_id,
            hold_time: hold,
            ..Default::default()
        };
        (lsp_id, super::super::lsdb::Lsa::new(lsp))
    }

    /// The inside-router census counts live router fragment-0 LSPs
    /// only — purges, pseudonodes, and higher fragments don't define
    /// area membership.
    #[test]
    fn inside_routers_counts_live_router_frag0_only() {
        let mut lsdb = Lsdb::default();
        for entry in [
            lsa(1, 0, 0, 1200), // live router frag 0 — inside
            lsa(2, 0, 0, 0),    // purged
            lsa(3, 2, 0, 1200), // pseudonode
            lsa(4, 0, 1, 1200), // higher fragment only
        ] {
            lsdb.map.insert(entry.0, entry.1);
        }
        assert_eq!(inside_routers(&lsdb), BTreeSet::from([sys(1)]));
    }

    /// RFC 9666 §3.2 metric packing: any inter-area cost outweighs
    /// every intra-area total, path comparison is lexicographic
    /// (inter, intra), and decode restores the traditional sum.
    #[test]
    fn metric_packing_orders_inter_before_intra() {
        // A single unit of inter-area metric beats the largest intra
        // total the field can hold.
        assert!(encode_inter_metric(1) > encode_intra_metric(u32::MAX));

        // §3.2 example: inter 10 + intra 100 must beat inter 50 +
        // intra 5, even though the raw totals point the other way.
        let a = encode_inter_metric(10) + encode_intra_metric(100);
        let b = encode_inter_metric(50) + encode_intra_metric(5);
        assert!(a < b);

        // Decode restores the traditional total; caps saturate.
        assert_eq!(decode_metric(a), 110);
        assert_eq!(decode_metric(b), 55);
        assert_eq!(decode_metric(encode_intra_metric(7)), 7);
        assert_eq!(decode_metric(encode_inter_metric(u32::MAX)), 0xFFFF);
    }

    /// RFC 9666 §5.3.2 SRGB merge: every usable inside router must
    /// advertise an SRGB, all starting values must match, and the
    /// merged range is the minimum.
    #[test]
    fn srgb_merge_requires_universal_identical_starts() {
        assert_eq!(merge_srgb(&[], 0), None);
        assert_eq!(merge_srgb(&[(16000, 8000)], 1), Some((16000, 8000)));
        assert_eq!(
            merge_srgb(&[(16000, 8000), (16000, 4000), (16000, 6000)], 3),
            Some((16000, 4000))
        );
        // Starting-value mismatch vetoes the merge.
        assert_eq!(merge_srgb(&[(16000, 8000), (20000, 8000)], 2), None);
        // A router without an SRGB vetoes it too.
        assert_eq!(merge_srgb(&[(16000, 8000)], 2), None);
    }

    /// RFC 9666 §5.2 boundary filter: inside-sourced L2 LSPs and any
    /// LSP carrying the Area Proxy TLV are suppressed toward Outside
    /// Routers; the Proxy LSP (neither) crosses.
    #[test]
    fn boundary_filter_suppresses_inside_and_tlv20_lsps() {
        let mut l1 = Lsdb::default();
        let inside = lsa(1, 0, 0, 1200);
        l1.map.insert(inside.0, inside.1);
        let aged = lsa(2, 0, 0, 0); // purged L1 LSP — not inside
        l1.map.insert(aged.0, aged.1);

        let mut l2 = Lsdb::default();
        // Outside router LSP carrying TLV 20 (bogus but the filter
        // must still key on it).
        let (id20, mut lsa20) = lsa(7, 0, 0, 1200);
        lsa20.lsp.tlvs = vec![isis_packet::IsisTlvAreaProxy::default().into()];
        l2.map.insert(id20, lsa20);
        // Plain outside LSP.
        let plain = lsa(8, 0, 0, 1200);
        l2.map.insert(plain.0, plain.1);

        // Inside-sourced: filtered, its pseudonode LSP too.
        assert!(boundary_filtered(&l1, &l2, &IsisLspId::new(sys(1), 0, 0)));
        assert!(boundary_filtered(&l1, &l2, &IsisLspId::new(sys(1), 3, 0)));
        // Purged L1 entry does not define inside membership.
        assert!(!boundary_filtered(&l1, &l2, &IsisLspId::new(sys(2), 0, 0)));
        // TLV 20 carrier: filtered even though not inside.
        assert!(boundary_filtered(&l1, &l2, &id20));
        // Plain outside LSP (and the Proxy LSP shape): crosses.
        assert!(!boundary_filtered(&l1, &l2, &plain.0));
    }

    /// Purged LSPs (hold_time 0), pseudonode LSPs, and higher
    /// fragments are all outside the candidacy/readiness walks.
    #[test]
    fn live_frag0_filters() {
        let router = IsisLspId::new(sys(1), 0, 0);
        assert!(live_frag0(&router, 1200));
        assert!(!live_frag0(&router, 0));
        let pseudo = IsisLspId::new(sys(1), 2, 0);
        assert!(!live_frag0(&pseudo, 1200));
        let frag1 = IsisLspId::new(sys(1), 0, 1);
        assert!(!live_frag0(&frag1, 1200));
    }
}

#[cfg(test)]
#[path = "tests/area_proxy_connectivity.rs"]
mod connectivity_tests;
