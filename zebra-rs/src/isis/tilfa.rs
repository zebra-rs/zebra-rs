use std::collections::BTreeMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use ipnet::Ipv6Net;
use isis_packet::neigh;
use isis_packet::srv6::EncapType;
use isis_packet::{Algo, IsisNeighborId, IsisSysId, IsisTlv, SidLabelValue};

use crate::rib;
use crate::spf;
use crate::spf::srv6::{CsidBits, RepairSeg, pack_carriers, sid_bits, sid_block};

use super::graph::{LspMap, ReachTopology};
use super::inst::IsisTop;
use super::level::Level;
use super::link::Afi;

/// TI-LFA SR-MPLS repair path. Today's repair-path computation is not
/// wired in yet — once `ti_lfa_compute` lands, `SpfNexthop.backup`
/// will be populated with the egress info and the SR-MPLS label stack
/// (typically `[prefix-SID(P), adj-SID(P→Q)]` for the 2-label case).
#[derive(Debug, Clone, PartialEq)]
pub struct RepairPathMpls {
    pub ifindex: u32,
    pub addr: Ipv4Addr,
    pub labels: Vec<rib::Label>,
}

/// TI-LFA SRv6 repair path. The segment list expresses the post-
/// convergence path as IPv6 endpoint SIDs — typically
/// `[End(P), End.X(P→Q)]` for the 2-segment case — in forwarding
/// order. The encap is `HInsert` (SRH insertion): the repair segments
/// are transit End / End.X SIDs with no decapsulating terminator, so
/// the original destination must ride along as the SRH's final
/// segment; H.Encap would blackhole at the last SID (Linux drops
/// End / End.X at SL=0 without USD-flavor support).
#[derive(Debug, Clone, PartialEq)]
pub struct RepairPathSrv6 {
    pub ifindex: u32,
    pub addr: Ipv6Addr,
    pub segs: Vec<Ipv6Addr>,
    pub encap: EncapType,
}

/// Vertex id of the first non-pseudonode hop on `path`, skipping any
/// leading pseudonode hops. Returns `None` when the path is empty or
/// consists entirely of pseudonodes — both cases mean there's no
/// real router to install as the first-hop. RIB-builders use this to
/// land on the actual nexthop router (whose adjacency carries the
/// peer addresses) rather than on the LAN's transit-only PN vertex.
pub(super) fn first_router_hop_id(lsp_map: &LspMap, path: &[usize]) -> Option<usize> {
    let mut idx = 0;
    while idx < path.len() && lsp_map.is_pseudo(path[idx]) {
        idx += 1;
    }
    (idx < path.len()).then_some(path[idx])
}

/// Translate a graph-level `spf::RepairPath` into the FIB-ready
/// `RepairPathMpls`: resolve the SR segment list to an absolute MPLS
/// label stack and pin the post-conv first-hop's local egress
/// (ifindex from `first_hop_link_id`; addr from the link's neighbor
/// table). Returns `None` when any segment fails to resolve or when
/// the first-hop has no usable IPv4 address — partial stacks are
/// refused because a divergent label path would silently misroute.
///
/// A list that starts with `source`'s own adjacency is sent over that
/// adjacency without its Adj-SID, which is local to `source` (see
/// `RepairPath::split_local_adjacency`).
///
/// On a LAN the repair goes to the member the post-convergence path
/// crosses it to, `first_hop`, whatever the labels are: any other may be
/// the protected router, or forward by a path through it.
pub(super) fn build_repair_path_mpls(
    top: &IsisTop,
    level: Level,
    source: usize,
    algo: Option<u8>,
    rp: &spf::RepairPath,
) -> Option<RepairPathMpls> {
    let (_, segs) = rp.split_local_adjacency(source);
    let labels = repair_segments_to_mpls_labels(top, level, algo, segs)?;

    let ifindex = (rp.first_hop_link_id != 0).then_some(rp.first_hop_link_id)?;
    let link = top.links.get(&ifindex)?;
    let sys_id = top.lsp_map.get(&level).resolve(rp.first_hop)?;
    let addr = link
        .state
        .nbrs
        .get(&level)
        .get(sys_id)?
        .addr4
        .keys()
        .next()
        .copied()?;

    Some(RepairPathMpls {
        ifindex,
        addr,
        labels,
    })
}

/// SRv6 sibling of `build_repair_path_mpls`. Resolves the SR segment
/// list to IPv6 SIDs — NodeSids to the originator's End SID (from
/// `top.srv6_end_map`), AdjSids to the advertiser's End.X SID (from
/// its IS-reach sub-TLVs, RFC 9352 §8) — and pins the post-conv
/// first-hop's IPv6 link-local egress. Returns `None` when any
/// segment fails to resolve: a partial SID list would diverge from
/// the post-convergence path the algorithm computed. The encap is
/// `HInsert` — see `RepairPathSrv6` for why insertion rather than
/// H.Encap.
///
/// A list that is only `source`'s own adjacency becomes a plain next
/// hop to that neighbor, with no SID (see `RepairPath::srv6_segments`).
/// On a LAN the repair goes to `first_hop`, as in the MPLS sibling.
///
/// `topology` is the one whose graph `rp` was computed on.
pub(super) fn build_repair_path_srv6(
    top: &IsisTop,
    level: Level,
    source: usize,
    topology: ReachTopology,
    algo: Option<u8>,
    rp: &spf::RepairPath,
) -> Option<RepairPathSrv6> {
    let lsp_map = top.lsp_map.get(&level);
    let repair_segs = rp.srv6_segments(source);
    let mut parts: Vec<RepairSeg> = Vec::with_capacity(repair_segs.len());
    for (idx, seg) in repair_segs.iter().enumerate() {
        let resolved = match seg {
            spf::SrSegment::NodeSid(v) => {
                // REPLACE-C-SID SIDs are only valid inside packed C-SID
                // containers (RFC 9800 §6.4) — as a plain 128-bit repair
                // segment the endpoint would misread the neighbouring
                // list entries as containers. No compression-aware
                // repair encoder exists, so such a hop is unprotectable.
                node_sid_info(top, level, *v, topology, algo)
                    .filter(|info| !info.behavior.is_end_replace_csid())
                    .map(|info| RepairSeg {
                        sid: info.sid,
                        landing: *v,
                        csid: csid_bits_end(&info),
                    })
            }
            spf::SrSegment::AdjSid(from, to, via) => {
                srv6_endx_sid_for_link(top, level, *from, *to, *via, topology, algo)
                    .filter(|endx| !endx.behavior.is_endx_replace_csid())
                    .map(|endx| RepairSeg {
                        sid: endx.sid,
                        landing: *to,
                        csid: csid_bits_endx(&endx, *from),
                    })
            }
        };
        let Some(part) = resolved else {
            tracing::debug!(
                "[tilfa] {level:?} repair segment[{idx}] {seg:?} failed to resolve to an SRv6 \
                 SID; dropping repair list (partial: {parts:?})"
            );
            return None;
        };
        parts.push(part);
    }
    let segs = pack_carriers(&parts);

    let ifindex = (rp.first_hop_link_id != 0).then_some(rp.first_hop_link_id)?;
    let link = top.links.get(&ifindex)?;

    let sys_id = lsp_map.resolve(rp.first_hop)?;
    let nbr = link.state.nbrs.get(&level).get(sys_id)?;
    let addr = super::link::nbr_v6ll_pick(&nbr.addr6l)?;

    Some(RepairPathSrv6 {
        ifindex,
        addr,
        segs,
        encap: EncapType::HInsert,
    })
}

/// Resolve `vertex`'s SRv6 node (End) SID for `algo`: the base
/// (algo-0) End SID from `srv6_end_map` when `algo` is `None`, or the
/// per-Flex-Algorithm End SID from `peer_algo_srv6` when `Some(n)`.
///
/// Per-algo node segments are what keep a Flex-Algo TI-LFA repair list
/// inside the algo-N topology: each node-SID hop routes to that node's
/// algo-N locator (installed by the per-algo IPv6 RIB build), so the
/// repair traffic follows the algo-N constrained paths rather than the
/// unconstrained algo-0 ones. Adjacency (End.X) segments prefer the
/// peer's algo-N End.X (see `srv6_endx_sid_for_link`) and fall back to
/// the algo-0 End.X — the final single hop into the repair link.
///
/// `topology` is the one the repair is for. An MT 2 repair takes the End
/// SID of the peer's MT 2 locator, and that of its base topology locator
/// when MT 2 has none, if MT 2 has a route to it (see
/// [`reachable_in_mt2`]). A Flex-Algo End SID has no such fallback: it
/// is used only in the topology its locator is routed in (see
/// `Srv6AlgoLocs::routed`).
fn node_sid_info(
    top: &IsisTop,
    level: Level,
    vertex: usize,
    topology: ReachTopology,
    algo: Option<u8>,
) -> Option<super::srv6::Srv6EndSidInfo> {
    let sys_id = top.lsp_map.get(&level).resolve(vertex)?;
    match algo {
        None => {
            let ends = top.srv6_end_map.get(&level).get(sys_id)?;
            ends.get(topology)
                .or_else(|| {
                    if topology != ReachTopology::Mt2 {
                        return None;
                    }
                    ends.base
                        .iter()
                        .chain(&ends.excluded_base)
                        .find(|end| reachable_in_mt2(top, level, sys_id, end.sid))
                })
                .cloned()
        }
        Some(n) => top
            .peer_algo_srv6
            .get(&level)
            .get(sys_id)
            .and_then(|m| m.get(&n))
            .and_then(|locs| locs.routed(topology, top.config.mt2_enabled()).end),
    }
}

/// Whether `sys` advertises a prefix in MT 2 that covers `sid`, one of its
/// SIDs of the base topology. RFC 9352 §5: "Reachability to SRv6 SIDs
/// depends upon the existence of a covering locator". zebra-rs up to
/// v26.12.4 advertises its locator in the SRv6 Locator TLV with MTID 0
/// only, and as an MT 2 prefix in TLV 237: its SIDs can be used in MT 2.
/// Those of a router with another locator in each topology cannot.
fn reachable_in_mt2(top: &IsisTop, level: Level, sys: &IsisSysId, sid: Ipv6Addr) -> bool {
    top.mt2_reach_map_v6
        .get(&level)
        .get(sys)
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|e| e.metric <= super::graph::MAX_PATH_METRIC && e.prefix.contains(&sid))
        })
}

/// SRv6 End.X SID as advertised in an IS-reach sub-TLV: the SID plus
/// the endpoint behavior and SID structure the carrier packer needs.
#[derive(Debug, Clone)]
struct Srv6EndXInfo {
    sid: Ipv6Addr,
    behavior: isis_packet::Behavior,
    structure: Option<isis_packet::IsisSub2SidStructure>,
}

fn endx_structure(sub2s: &[isis_packet::IsisSub2Tlv]) -> Option<isis_packet::IsisSub2SidStructure> {
    sub2s.iter().find_map(|s2| {
        if let isis_packet::IsisSub2Tlv::SidStructure(st) = s2 {
            Some(st.clone())
        } else {
            None
        }
    })
}

/// Look up the SRv6 End.X SID `from` advertises for the link to `to`
/// — the SRv6 sibling of `adj_sid_label_for_link`. For LAN
/// adjacencies (`via_pseudonode = Some(pn)`) the IS Reach entry's
/// neighbor_id matches the pseudonode and the LAN End.X sub-TLV's
/// `system_id` field identifies the LAN member; for P2P adjacencies
/// the neighbor_id is `(to_sys, 0)` and any End.X sub-TLV under it
/// qualifies (RFC 9352 §8.1 / §8.2).
///
/// `want` selects the algorithm: `None` (or no per-algo match found)
/// returns the algo-0 (`Spf`) End.X; `Some(n)` prefers the
/// Algorithm-`n` End.X and falls back to algo-0 when the advertiser
/// hasn't originated a per-algo End.X (older peer). The advertiser now
/// emits one End.X per algo, so this must filter by algo rather than
/// taking the first.
///
/// `topology` is the one the repair is for. An MT 2 repair takes the
/// End.X SID the advertiser lists in MT 2 (TLV 222), and one it lists in
/// the base topology (TLV 22) when MT 2 has none that can be used, if MT 2
/// has a route to it (see [`reachable_in_mt2`]).
fn srv6_endx_sid_for_link(
    top: &IsisTop,
    level: Level,
    from_vertex: usize,
    to_vertex: usize,
    via_pseudonode: Option<usize>,
    topology: ReachTopology,
    want: Option<u8>,
) -> Option<Srv6EndXInfo> {
    let find = |advertised| {
        srv6_endx_sid_in_topology(
            top,
            level,
            from_vertex,
            to_vertex,
            via_pseudonode,
            (advertised, topology),
            want,
        )
    };
    match topology {
        ReachTopology::Base => find(ReachTopology::Base),
        ReachTopology::Mt2 => find(ReachTopology::Mt2).or_else(|| find(ReachTopology::Base)),
    }
}

/// [`srv6_endx_sid_for_link`] in the neighbour entries of one topology.
///
/// An End.X SID is a candidate only when it lies inside a locator that
/// `from_sys` advertises for the End.X SID's algorithm in an SRv6 Locator
/// TLV of `topology`. RFC 9352 §8: "All SIDs advertised in SRv6 End.X SID
/// and SRv6 LAN End.X SID sub-TLVs MUST be a subnet of a Locator with
/// matching topology and algorithm that are advertised by the same node
/// in an SRv6 Locator TLV. SIDs that do not meet this requirement MUST be
/// ignored."
fn srv6_endx_sid_in_topology(
    top: &IsisTop,
    level: Level,
    from_vertex: usize,
    to_vertex: usize,
    via_pseudonode: Option<usize>,
    (topology, repair): (ReachTopology, ReachTopology),
    want: Option<u8>,
) -> Option<Srv6EndXInfo> {
    let from_sys = *top.lsp_map.get(&level).resolve(from_vertex)?;
    let target_neighbor_id = if let Some(via_v) = via_pseudonode {
        *top.lsp_map.get(&level).resolve_neighbor(via_v)?
    } else {
        let to_sys = *top.lsp_map.get(&level).resolve(to_vertex)?;
        IsisNeighborId::from_sys_id(&to_sys, 0)
    };
    let to_sys = top.lsp_map.get(&level).resolve(to_vertex).copied();
    let locators = srv6_locators(top, level, &from_sys, topology, repair);

    // Preferred (algo-N) and fallback (algo-0) matches, collected over
    // the whole walk so the order of End.X sub-TLVs doesn't matter.
    let mut algo_n: Option<Srv6EndXInfo> = None;
    let mut algo_0: Option<Srv6EndXInfo> = None;
    let want = want.map(Algo::FlexAlgo);

    // Walk every non-pseudonode fragment originated by `from_sys` at
    // this level — with send-side LSP fragmentation the IS-reach
    // entry carrying the End.X can live in any fragment (same rule
    // as adj_sid_label_for_link).
    for (lsp_id, lsa) in top.lsdb.get(&level).live() {
        if lsp_id.sys_id() != from_sys || lsp_id.is_pseudo() {
            continue;
        }
        for entry in topology.entries(&lsa.lsp) {
            if entry.neighbor_id != target_neighbor_id {
                continue;
            }
            for sub in &entry.subs {
                let (algo, info) = match sub {
                    neigh::IsisSubTlv::Srv6EndXSid(endx) => (
                        endx.algo,
                        Srv6EndXInfo {
                            sid: endx.sid,
                            behavior: endx.behavior,
                            structure: endx_structure(&endx.sub2s),
                        },
                    ),
                    neigh::IsisSubTlv::Srv6LanEndXSid(lan_endx) => {
                        // LAN End.X identifies its member by system_id.
                        if to_sys.as_ref() != Some(&lan_endx.system_id) {
                            continue;
                        }
                        (
                            lan_endx.algo,
                            Srv6EndXInfo {
                                sid: lan_endx.sid,
                                behavior: lan_endx.behavior,
                                structure: endx_structure(&lan_endx.sub2s),
                            },
                        )
                    }
                    _ => continue,
                };
                if !locators
                    .iter()
                    .any(|(a, l)| *a == algo && l.contains(&info.sid))
                {
                    continue;
                }
                // Check each fallback before selecting one. An unreachable
                // SID must not hide another candidate on the same link.
                if topology != repair && !reachable_in_mt2(top, level, &from_sys, info.sid) {
                    continue;
                }
                if Some(algo) == want && algo_n.is_none() {
                    algo_n = Some(info);
                } else if algo == Algo::Spf && algo_0.is_none() {
                    algo_0 = Some(info);
                }
            }
        }
    }
    algo_n.or(algo_0)
}

/// Every locator `sys` advertises at `level` in its SRv6 Locator TLVs of
/// `topology`, with the algorithm of each, from every non-pseudonode
/// fragment that has lifetime left.
fn srv6_locators(
    top: &IsisTop,
    level: Level,
    sys: &IsisSysId,
    topology: ReachTopology,
    repair: ReachTopology,
) -> Vec<(Algo, Ipv6Net)> {
    let reach = match topology {
        ReachTopology::Base => top.reach_map_v6.get(&level),
        ReachTopology::Mt2 => top.mt2_reach_map_v6.get(&level),
    };
    let entries = reach.get(sys).map(Vec::as_slice).unwrap_or_default();
    let mut locators = Vec::new();
    for (lsp_id, lsa) in top.lsdb.get(&level).live() {
        if lsp_id.sys_id() != *sys || lsp_id.is_pseudo() {
            continue;
        }
        for tlv in &lsa.lsp.tlvs {
            let IsisTlv::Srv6(t) = tlv else {
                continue;
            };
            if t.flags.mtid() != topology.mtid() {
                continue;
            }
            locators.extend(
                t.locators
                    .iter()
                    .filter(|l| {
                        // For a base End.X used in MT 2 the caller checks
                        // MT 2 coverage of the SID instead of base cost.
                        topology != repair
                            || l.algo != Algo::Spf
                            || super::lsdb::locator_prefix_metric(entries, l).unwrap_or(l.metric)
                                <= super::graph::MAX_PATH_METRIC
                    })
                    .map(|l| (l.algo, l.locator)),
            );
        }
    }
    locators
}

/// Resolve a peer-advertised SID to an absolute MPLS label, using
/// the originator's SR block when the SID is Index-encoded.
/// `block_kind` picks the global SRGB (prefix-SIDs) or the local
/// SRLB (adjacency-SIDs).
enum SrBlockKind {
    Global,
    Local,
}

fn resolve_sid_to_label(
    top: &IsisTop,
    level: Level,
    originator: &IsisSysId,
    sid: &SidLabelValue,
    block_kind: SrBlockKind,
) -> Option<u32> {
    match sid {
        SidLabelValue::Label(l) => Some(*l),
        SidLabelValue::Index(idx) => {
            let block = top.label_map.get(&level).get(originator)?;
            match block_kind {
                SrBlockKind::Global => Some(block.global.start + idx),
                SrBlockKind::Local => Some(block.local.as_ref()?.start + idx),
            }
        }
    }
}

/// Look up `vertex`'s prefix-SID (NodeSID) as an absolute MPLS label.
/// Walks the vertex's IPv4 reach entries (typically the loopback) and
/// resolves the SID Index against the originator's SRGB.
///
/// `algo` selects which Prefix-SID: `None` takes the algo-0 sub-TLV off
/// the reach entry; `Some(n)` takes the Algorithm-`n` SID from
/// `peer_algo_sid`, keyed on the same (untruncated) prefix so the entry
/// chosen is identical either way — only the SID differs.
///
/// There is deliberately **no fallback to the algo-0 SID** when a peer
/// advertises no Algorithm-`n` Prefix-SID. Algorithm-0 segments steer
/// along algorithm-0 paths, which may cross a link the FAD excluded —
/// exactly the constraint the algorithm exists to enforce. Returning
/// `None` drops the whole repair stack (see
/// `repair_segments_to_mpls_labels`), leaving the destination
/// unprotected under algorithm `n`, which is the safe failure.
fn node_sid_label_for_vertex(
    top: &IsisTop,
    level: Level,
    vertex: usize,
    algo: Option<u8>,
) -> Option<u32> {
    let Some(sys_id) = top.lsp_map.get(&level).resolve(vertex).copied() else {
        tracing::debug!(
            "[tilfa] node_sid {level:?} vertex={vertex}: no sys_id in lsp_map (vertex not in LSDB?)"
        );
        return None;
    };
    let Some(entries) = top.reach_map.get(&level).get(&Afi::Ip).get(&sys_id) else {
        tracing::debug!(
            "[tilfa] node_sid {level:?} vertex={vertex} sys_id={sys_id}: \
             reach_map has no IPv4 entries (peer didn't advertise TLV 135?)"
        );
        return None;
    };
    let mut saw_prefix_sid = false;
    for entry in entries.iter() {
        let sid = match algo {
            None if entry.metric > super::graph::MAX_PATH_METRIC => continue,
            None => entry.prefix_sid().map(|ps| ps.sid.clone()),
            Some(n) => top
                .peer_algo_sid
                .get(&level)
                .get(&sys_id)
                .and_then(|m| m.get(&(n, entry.prefix)))
                .cloned(),
        };
        let Some(sid) = sid else {
            continue;
        };
        saw_prefix_sid = true;
        if let Some(label) = resolve_sid_to_label(top, level, &sys_id, &sid, SrBlockKind::Global) {
            return Some(label);
        }
        tracing::debug!(
            "[tilfa] node_sid {level:?} vertex={vertex} sys_id={sys_id} algo={algo:?}: \
             prefix={:?} prefix_sid={:?} could not resolve against SRGB \
             (peer's label_map block missing or index out of range)",
            entry.prefix,
            sid,
        );
    }
    if !saw_prefix_sid {
        tracing::debug!(
            "[tilfa] node_sid {level:?} vertex={vertex} sys_id={sys_id} algo={algo:?}: \
             {} IPv4 reach entries scanned, none carry a Prefix-SID for this algorithm \
             (peer not participating, or advertising no per-algo SID for its loopback?)",
            entries.len(),
        );
    }
    None
}

/// Look up the adjacency-SID `from` advertises for the link to `to`.
/// For LAN adjacencies (`via_pseudonode = Some(pn)`) the IS Reach
/// entry's neighbor_id matches the pseudonode and the LanAdjSid
/// sub-TLV's `system_id` field identifies the LAN member. For P2P
/// adjacencies the neighbor_id is `(to_sys, 0)` and any AdjSid
/// sub-TLV under it qualifies. Index-encoded SIDs resolve against
/// the originator's SRLB.
fn adj_sid_label_for_link(
    top: &IsisTop,
    level: Level,
    from_vertex: usize,
    to_vertex: usize,
    via_pseudonode: Option<usize>,
) -> Option<u32> {
    let from_sys = *top.lsp_map.get(&level).resolve(from_vertex)?;
    let target_neighbor_id = if let Some(via_v) = via_pseudonode {
        *top.lsp_map.get(&level).resolve_neighbor(via_v)?
    } else {
        let to_sys = *top.lsp_map.get(&level).resolve(to_vertex)?;
        IsisNeighborId::from_sys_id(&to_sys, 0)
    };

    // Walk every non-pseudonode fragment originated by `from_sys` at
    // this level. With send-side LSP fragmentation a router spreads
    // its TLV 22 (ExtIsReach) entries across fragments 0..N, so the
    // adjacency carrying the adj-SID can live in any of them. Frag-0-
    // only would miss SIDs for any adjacency whose IS-reach entry the
    // packer placed in a higher fragment.
    for (lsp_id, lsa) in top.lsdb.get(&level).live() {
        if lsp_id.sys_id() != from_sys || lsp_id.is_pseudo() {
            continue;
        }
        for entry in ReachTopology::Base.entries(&lsa.lsp) {
            if entry.neighbor_id != target_neighbor_id {
                continue;
            }
            for sub in &entry.subs {
                match sub {
                    neigh::IsisSubTlv::AdjSid(adj) => {
                        if let Some(l) = resolve_sid_to_label(
                            top,
                            level,
                            &from_sys,
                            &adj.sid,
                            SrBlockKind::Local,
                        ) {
                            return Some(l);
                        }
                    }
                    neigh::IsisSubTlv::LanAdjSid(lan_adj) => {
                        let Some(to_sys) = top.lsp_map.get(&level).resolve(to_vertex) else {
                            continue;
                        };
                        if &lan_adj.system_id == to_sys
                            && let Some(l) = resolve_sid_to_label(
                                top,
                                level,
                                &from_sys,
                                &lan_adj.sid,
                                SrBlockKind::Local,
                            )
                        {
                            return Some(l);
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    None
}

/// Translate a TI-LFA repair list from `spf::tilfa()` into an
/// MPLS label stack. Returns None when any segment fails to resolve
/// — we refuse to install a partial stack since the resulting label
/// path would diverge from the post-convergence path the algorithm
/// computed.
/// `algo` is threaded to the NodeSid resolver so an algorithm-N repair
/// is expressed with algorithm-N node segments. Adjacency segments are
/// algorithm-agnostic by definition (RFC 9350 §6.2: an Adj-SID means
/// "pop and forward over this link" regardless of algorithm), and the
/// link is already known to be in algorithm N's topology because the
/// repair was computed on that algorithm's pruned graph — so they need
/// no per-algo lookup.
fn repair_segments_to_mpls_labels(
    top: &IsisTop,
    level: Level,
    algo: Option<u8>,
    segments: &[spf::SrSegment],
) -> Option<Vec<rib::Label>> {
    let mut labels = Vec::with_capacity(segments.len());
    for (idx, seg) in segments.iter().enumerate() {
        let resolved = match seg {
            spf::SrSegment::NodeSid(v) => node_sid_label_for_vertex(top, level, *v, algo),
            spf::SrSegment::AdjSid(from, to, via) => {
                adj_sid_label_for_link(top, level, *from, *to, *via)
            }
        };
        let Some(label) = resolved else {
            tracing::debug!(
                "[tilfa] {level:?} repair segment[{idx}] {seg:?} failed to resolve to MPLS label; \
                 dropping repair stack (partial: {labels:?})"
            );
            return None;
        };
        labels.push(rib::Label::Explicit(label));
    }
    tracing::debug!("[tilfa] {level:?} repair segments resolved: {segments:?} -> {labels:?}");
    Some(labels)
}

/// Plan the TI-LFA targets from the primary SPF result: every
/// destination that isn't `source` or a pseudonode and that this router
/// sends to over one link and to one router, paired with that router, the
/// protected vertex X. A destination with more (ECMP) is left out: when
/// one of them fails the others are there. Paths that part only beyond
/// that router are no ECMP of ours: they all fail with it. Pure
/// planning — the SPF work happens in `spf::tilfa_compute`.
pub(super) fn tilfa_targets(
    lsp_map: &LspMap,
    source: usize,
    spf_result: &BTreeMap<usize, spf::Path>,
) -> Vec<spf::TilfaTarget> {
    let mut targets = Vec::new();

    for (d, path) in spf_result.iter() {
        // Source is skipped.
        if *d == source {
            continue;
        }
        // Pseudonode is skipped — no destination prefix to install.
        if lsp_map.is_pseudo(*d) {
            continue;
        }
        // Several links of ours are ECMP, to one neighbor too.
        if path.first_hop_links.len() > 1 {
            continue;
        }

        // X — the protected element. For a P2P first-hop this is the
        // physical neighbor router. For a LAN first-hop a path is
        // `[PN, N, ...]`; the pseudonode is just a modeling artifact for
        // the LAN segment, and excluding it alone gives
        // (LAN-)link-protection (N keeps every physical edge to R1/R2/
        // etc., so P-space and Q-space collapse and the repair list
        // ends up shorter than P2P's). Take N, so that LAN matches P2P's
        // node-protection model, and so that a destination equal to the
        // physical neighbor is skipped via the empty-modified-SPF path
        // (same as P2P, where `d == x` yields no PC path and an empty
        // repair list).
        let mut routers = path
            .paths
            .iter()
            .filter_map(|p| first_router_hop_id(lsp_map, p));
        let Some(x) = routers.next() else {
            continue;
        };
        // Two members of one LAN are ECMP over the one link.
        if routers.any(|router| router != x) {
            continue;
        }

        targets.push(spf::TilfaTarget { d: *d, x });
    }
    targets
}

/// Per-destination TI-LFA repair computation: plan the targets, then
/// hand them to `spf::tilfa_compute`, which schedules the P/Q/PC SPF
/// jobs per the configured compute mode (serial by default). The
/// returned map is keyed by destination vertex id; destinations with
/// no computable repair are absent.
pub(super) fn tilfa_repair_path(
    graph: &spf::Graph,
    lsp_map: &LspMap,
    source: usize,
    spf_result: &BTreeMap<usize, spf::Path>,
    mode: spf::TilfaComputeMode,
) -> (BTreeMap<usize, Vec<spf::RepairPath>>, spf::TilfaStats) {
    let targets = tilfa_targets(lsp_map, source, spf_result);
    spf::tilfa_compute(graph, source, spf_result, &targets, mode)
}

/// Carrier metadata for a uN: the identifier is the locator-node
/// portion (bits `[lb, lb+ln)`).
fn csid_bits_end(info: &super::srv6::Srv6EndSidInfo) -> Option<CsidBits> {
    if !info.behavior.is_end_next_csid() {
        return None;
    }
    let st = info.structure.as_ref()?;
    let (lb, ln) = (st.lb_len as u32, st.ln_len as u32);
    if ln == 0 || lb + ln > 128 {
        return None;
    }
    Some(CsidBits {
        block: sid_block(info.sid, st.lb_len),
        lb: st.lb_len,
        id: sid_bits(info.sid, lb, ln),
        width: st.ln_len,
        lib_owner: None,
    })
}

/// Carrier metadata for a uA: the identifier is the function portion
/// (bits `[lb+ln, lb+ln+fun)`); the node bits are implicit because a
/// packed uA only becomes active once the packet sits on its owner.
fn csid_bits_endx(endx: &Srv6EndXInfo, owner: usize) -> Option<CsidBits> {
    if !endx.behavior.is_endx_next_csid() {
        return None;
    }
    let st = endx.structure.as_ref()?;
    let (lb, ln, fun) = (st.lb_len as u32, st.ln_len as u32, st.fun_len as u32);
    if fun == 0 || lb + ln + fun > 128 {
        return None;
    }
    Some(CsidBits {
        block: sid_block(endx.sid, st.lb_len),
        lb: st.lb_len,
        id: sid_bits(endx.sid, lb + ln, fun),
        width: st.fun_len,
        lib_owner: Some(owner),
    })
}

#[cfg(test)]
mod carrier_tests {
    use super::*;

    fn st(lb: u8, ln: u8, fun: u8) -> isis_packet::IsisSub2SidStructure {
        isis_packet::IsisSub2SidStructure {
            lb_len: lb,
            ln_len: ln,
            fun_len: fun,
            arg_len: 0,
        }
    }

    fn un(sid: &str, landing: usize) -> RepairSeg {
        let info = crate::isis::srv6::Srv6EndSidInfo {
            sid: sid.parse().unwrap(),
            behavior: isis_packet::Behavior::EndCSID,
            structure: Some(st(32, 16, 16)),
        };
        RepairSeg {
            sid: info.sid,
            landing,
            csid: csid_bits_end(&info),
        }
    }

    fn ua(sid: &str, owner: usize, landing: usize) -> RepairSeg {
        let endx = Srv6EndXInfo {
            sid: sid.parse().unwrap(),
            behavior: isis_packet::Behavior::EndXCSID,
            structure: Some(st(32, 16, 16)),
        };
        RepairSeg {
            sid: endx.sid,
            landing,
            csid: csid_bits_endx(&endx, owner),
        }
    }

    fn classic(sid: &str, landing: usize) -> RepairSeg {
        RepairSeg {
            sid: sid.parse().unwrap(),
            landing,
            csid: None,
        }
    }

    // The observed @tilfa_srv6 repair: uN(r1) + uA(r1->r2) + uA(r2->r3)
    // collapses into one carrier — block, node id, two functions.
    #[test]
    fn packs_un_ua_ua_into_one_carrier() {
        let parts = [
            un("fcbb:bbbb:5::", 1),
            ua("fcbb:bbbb:5:e003::", 1, 2),
            ua("fcbb:bbbb:6:e002::", 2, 3),
        ];
        let segs = pack_carriers(&parts);
        assert_eq!(
            segs,
            vec!["fcbb:bbbb:5:e003:e002::".parse::<Ipv6Addr>().unwrap()]
        );
    }

    // A classic segment splits the list: carrier, full SID, and the
    // trailing uA can't pack (its owner isn't where the previous
    // segment lands the packet for LIB purposes — it is, actually, so
    // it opens a fresh single-id carrier and re-emits its full SID).
    #[test]
    fn classic_segment_breaks_the_carrier() {
        let parts = [
            un("fcbb:bbbb:5::", 1),
            ua("fcbb:bbbb:5:e003::", 1, 2),
            classic("2001:db8:9::1", 3),
            ua("fcbb:bbbb:7:e001::", 3, 4),
        ];
        let segs = pack_carriers(&parts);
        assert_eq!(
            segs,
            vec![
                "fcbb:bbbb:5:e003::".parse::<Ipv6Addr>().unwrap(),
                "2001:db8:9::1".parse().unwrap(),
                "fcbb:bbbb:7:e001::".parse().unwrap(),
            ]
        );
    }

    // A lone uN stays in its advertised full form (identical bytes for
    // a single-id carrier, but the rule also covers the lone-uA case).
    #[test]
    fn single_segment_is_emitted_as_full_sid() {
        let parts = [un("fcbb:bbbb:5::", 1)];
        assert_eq!(
            pack_carriers(&parts),
            vec!["fcbb:bbbb:5::".parse::<Ipv6Addr>().unwrap()]
        );
    }

    // A uA whose owner is NOT where the previous segment lands cannot
    // be packed (its LIB identifier would be looked up on the wrong
    // node) — it falls back to the full, globally-routable SID.
    #[test]
    fn ua_without_continuity_falls_back_to_full_sid() {
        let parts = [un("fcbb:bbbb:5::", 1), ua("fcbb:bbbb:7:e001::", 3, 4)];
        let segs = pack_carriers(&parts);
        assert_eq!(
            segs,
            vec![
                "fcbb:bbbb:5::".parse::<Ipv6Addr>().unwrap(),
                "fcbb:bbbb:7:e001::".parse().unwrap(),
            ]
        );
    }

    // A leading uA (no predecessor) must stay full-SID: the initial DA
    // is routed by the IGP and a LIB identifier is not routable.
    #[test]
    fn leading_ua_stays_full_sid() {
        let parts = [ua("fcbb:bbbb:5:e003::", 1, 2), un("fcbb:bbbb:6::", 2)];
        let segs = pack_carriers(&parts);
        assert_eq!(
            segs,
            vec![
                "fcbb:bbbb:5:e003::".parse::<Ipv6Addr>().unwrap(),
                "fcbb:bbbb:6::".parse().unwrap(),
            ]
        );
    }

    // A different locator block starts a new carrier.
    #[test]
    fn block_change_splits_carriers() {
        let parts = [
            un("fcbb:bbbb:5::", 1),
            un("fcbb:bbbb:6::", 2),
            un("fcbb:cccc:7::", 3),
            un("fcbb:cccc:8::", 4),
        ];
        let segs = pack_carriers(&parts);
        assert_eq!(
            segs,
            vec![
                "fcbb:bbbb:5:6::".parse::<Ipv6Addr>().unwrap(),
                "fcbb:cccc:7:8::".parse().unwrap(),
            ]
        );
    }

    // Capacity: a 32-bit block fits six 16-bit identifiers; the
    // seventh spills into a second carrier.
    #[test]
    fn full_carrier_spills_into_a_second() {
        let parts: Vec<RepairSeg> = (1..=7)
            .map(|i| un(&format!("fcbb:bbbb:{i}::"), i))
            .collect();
        let segs = pack_carriers(&parts);
        assert_eq!(
            segs,
            vec![
                "fcbb:bbbb:1:2:3:4:5:6".parse::<Ipv6Addr>().unwrap(),
                "fcbb:bbbb:7::".parse().unwrap(),
            ]
        );
    }

    // Zero identifiers would read as end-of-carrier on the wire; they
    // are never packed.
    #[test]
    fn zero_identifier_is_never_packed() {
        let parts = [un("fcbb:bbbb:5::", 1), un("fcbb:bbbb::", 2)];
        let segs = pack_carriers(&parts);
        assert_eq!(
            segs,
            vec![
                "fcbb:bbbb:5::".parse::<Ipv6Addr>().unwrap(),
                "fcbb:bbbb::".parse().unwrap(),
            ]
        );
    }

    // Classic behaviors (no NEXT-C-SID) never produce carrier bits, so
    // the classic-SID feature keeps its one-SID-per-segment encoding.
    #[test]
    fn classic_behavior_yields_no_csid_bits() {
        let info = crate::isis::srv6::Srv6EndSidInfo {
            sid: "fcbb:bbbb:5::".parse().unwrap(),
            behavior: isis_packet::Behavior::End,
            structure: Some(st(40, 8, 16)),
        };
        assert_eq!(csid_bits_end(&info), None);
        let endx = Srv6EndXInfo {
            sid: "fcbb:bbbb:5:e003::".parse().unwrap(),
            behavior: isis_packet::Behavior::EndX,
            structure: Some(st(40, 8, 16)),
        };
        assert_eq!(csid_bits_endx(&endx, 1), None);
    }
}

#[cfg(test)]
mod link_sid_tests {
    use isis_packet::neigh::{AdjSidFlags, IsisSubAdjSid, IsisSubSrv6EndXSid};
    use isis_packet::{
        Behavior, IsisLsp, IsisLspId, IsisTlvExtIsReach, IsisTlvExtIsReachEntry, IsisTlvSrv6,
        Srv6Locator,
    };

    use super::*;
    use crate::isis::inst::Isis;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
    use crate::isis::lsdb::Lsa;

    /// The adjacency SID and the End.X SID of a link are read out of the
    /// LSPs of the router that has the link, of any fragment that has
    /// lifetime left. A fragment may arrive with none and its links
    /// still in it, from a neighbour where it ran out: the SIDs in it
    /// are of a link that is gone, and no repair path is built of them.
    #[tokio::test]
    async fn the_sids_of_a_link_are_read_from_a_fragment_with_lifetime_left() {
        let sys = |n: u8| IsisSysId {
            id: [0, 0, 0, 0, 0, n],
        };
        let end_x: Ipv6Addr = "2001:db8:9::8".parse().unwrap();
        let link = IsisTlvExtIsReachEntry {
            neighbor_id: IsisNeighborId::from_sys_id(&sys(8), 0),
            metric: 10,
            subs: vec![
                neigh::IsisSubTlv::AdjSid(IsisSubAdjSid {
                    flags: AdjSidFlags::new().with_v_flag(true).with_l_flag(true),
                    weight: 0,
                    sid: SidLabelValue::Label(24008),
                }),
                neigh::IsisSubTlv::Srv6EndXSid(IsisSubSrv6EndXSid {
                    flags: 0,
                    algo: Algo::Spf,
                    weight: 0,
                    behavior: Behavior::EndX,
                    sid: end_x,
                    sub2s: vec![],
                }),
            ],
        };
        let key = IsisLspId::new(sys(9), 0, 1);
        let lsp = IsisLsp {
            lsp_id: key,
            hold_time: 1200,
            tlvs: vec![
                IsisTlv::ExtIsReach(IsisTlvExtIsReach {
                    entries: vec![link],
                }),
                IsisTlv::Srv6(IsisTlvSrv6 {
                    flags: Default::default(),
                    locators: vec![Srv6Locator {
                        metric: 0,
                        flags: 0,
                        algo: Algo::Spf,
                        locator: "2001:db8:9::/48".parse().unwrap(),
                        subs: vec![],
                    }],
                }),
            ],
            ..Default::default()
        };
        let mut isis = fresh_isis();
        isis.lsdb.get_mut(&Level::L2).map.insert(key, Lsa::new(lsp));
        let from = isis.lsp_map.get_mut(&Level::L2).get_sys(&sys(9));
        let to = isis.lsp_map.get_mut(&Level::L2).get_sys(&sys(8));

        // The adjacency SID and the End.X SID of the link from 9 to 8.
        let sids = |isis: &mut Isis| {
            let top = isis.top();
            let adj = adj_sid_label_for_link(&top, Level::L2, from, to, None);
            let end_x =
                srv6_endx_sid_for_link(&top, Level::L2, from, to, None, ReachTopology::Base, None);
            (adj, end_x.map(|info| info.sid))
        };
        assert_eq!(sids(&mut isis), (Some(24008), Some(end_x)));

        let lsa = isis.lsdb.get_mut(&Level::L2).map.get_mut(&key);
        lsa.expect("held").lsp.hold_time = 0;

        assert_eq!(sids(&mut isis), (None, None));
    }
}

#[cfg(test)]
#[path = "tests/rfc9352_endx_in_locator.rs"]
mod rfc9352_endx_in_locator_tests;

#[cfg(test)]
#[path = "tests/tilfa_lan_first_hop.rs"]
mod tilfa_lan_first_hop_tests;

#[cfg(test)]
#[path = "tests/tilfa_repeated_links.rs"]
mod tilfa_repeated_links_tests;

#[cfg(test)]
#[path = "tests/tilfa_targets.rs"]
mod tilfa_targets_tests;

#[cfg(test)]
#[path = "tests/repair_metric.rs"]
mod repair_metric;
