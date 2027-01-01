use std::collections::{BTreeMap, BTreeSet};

use isis_packet::neigh;
use isis_packet::prefix::Ipv4ControlInfo;
use isis_packet::{
    IsisLsp, IsisLspId, IsisNeighborId, IsisSysId, IsisTlv, IsisTlvExtIpReachEntry,
    IsisTlvExtIsReachEntry, IsisTlvIpReachEntry, IsisTlvIpv6ReachEntry, SidLabelValue,
};

use crate::spf;

use crate::flex_algo::local_link_affinity;

use super::affinity_map::AffinityMap;
use super::config::{MetricStyle, MtId};
use super::flex_algo::{
    FadConstraints, FadMetricType, LinkAttrs, Pruned, advertised_link_attrs, link_prune_reason,
};
use super::inst::IsisTop;
use super::level::Level;
use super::link::{IsisLink, IsisLinks};
use super::lsdb::{Lsa, Lsdb};

/// RFC 5305 §3 and RFC 5308 §5, for normal IPv4 and IPv6 SPF.
pub(super) const MAX_PATH_METRIC: u32 = 0xfe00_0000;

pub struct ReachMap<E> {
    map: BTreeMap<IsisSysId, Vec<E>>,
}

impl<E> Default for ReachMap<E> {
    fn default() -> Self {
        Self {
            map: BTreeMap::new(),
        }
    }
}

impl<E> ReachMap<E> {
    pub fn get(&self, key: &IsisSysId) -> Option<&Vec<E>> {
        self.map.get(key)
    }

    pub fn insert(&mut self, key: IsisSysId, value: Vec<E>) -> Option<Vec<E>> {
        self.map.insert(key, value)
    }

    pub fn remove(&mut self, key: &IsisSysId) -> Option<Vec<E>> {
        self.map.remove(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&IsisSysId, &Vec<E>)> {
        self.map.iter()
    }
}

pub type ReachMapV4 = ReachMap<ReachV4>;
pub type ReachMapV6 = ReachMap<IsisTlvIpv6ReachEntry>;

/// An IPv4 prefix a router advertises, as the route computation takes it:
/// a TLV 135 entry, or an old-style TLV 128 / 130 entry in that form, with
/// the one thing the old style says that TLV 135 has no room for.
#[derive(Debug, Clone, PartialEq)]
pub struct ReachV4 {
    pub entry: IsisTlvExtIpReachEntry,
    /// The metric is of the external type (the I/E bit of TLV 130). A
    /// route to the prefix through it loses to one of the internal type
    /// whatever the two cost (RFC 5302 section 3.2).
    pub external: bool,
}

impl std::ops::Deref for ReachV4 {
    type Target = IsisTlvExtIpReachEntry;

    fn deref(&self) -> &IsisTlvExtIpReachEntry {
        &self.entry
    }
}

impl From<IsisTlvExtIpReachEntry> for ReachV4 {
    fn from(entry: IsisTlvExtIpReachEntry) -> Self {
        Self {
            entry,
            external: false,
        }
    }
}

/// What RFC 3787 section 5 reads an external metric as: the six bits
/// are the low ones of a seven-bit quantity whose high bit the I/E bit
/// is, so an external metric is one in 64..=127.
const EXTERNAL_METRIC_BASE: u32 = 64;

/// An old-style entry in the form of a TLV 135 one. `None` for a mask
/// that is no prefix length, which names no route.
fn narrow_reach_v4(entry: &IsisTlvIpReachEntry) -> Option<ReachV4> {
    let prefix = entry.prefix()?;
    let metric = u32::from(entry.metric)
        + if entry.external {
            EXTERNAL_METRIC_BASE
        } else {
            0
        };
    let flags = Ipv4ControlInfo::new()
        .with_prefixlen(prefix.prefix_len() as usize)
        .with_sub_tlv(false)
        .with_distribution(entry.down);
    Some(ReachV4 {
        entry: IsisTlvExtIpReachEntry {
            metric,
            flags,
            prefix,
            subs: vec![],
        },
        external: entry.external,
    })
}

/// The IPv4 prefixes a router's LSP fragments advertise, as the metric
/// style reads them: TLV 135 under `wide`, the old-style TLVs 128 and 130
/// under `narrow`, both under `transition` and the two one-way styles.
///
/// A router in `transition` lists each prefix twice. The TLV 135 entry is
/// the one kept — the Prefix-SID is there — at the lower of the two
/// metrics (RFC 3787 section 5.2); an external metric is never the lower
/// one. A prefix only the old-style TLVs list is taken from them.
///
/// An entry of TLV 128 with the I/E bit set is ignored (RFC 5302
/// section 3.3).
pub(super) fn reach_v4<'a>(
    style: MetricStyle,
    fragments: impl Iterator<Item = &'a IsisLsp>,
) -> Vec<ReachV4> {
    let mut wide: Vec<ReachV4> = Vec::new();
    let mut narrow: Vec<ReachV4> = Vec::new();
    for lsp in fragments {
        for tlv in &lsp.tlvs {
            match tlv {
                IsisTlv::ExtIpReach(t) if style.uses_wide() => {
                    wide.extend(t.entries.iter().cloned().map(ReachV4::from));
                }
                IsisTlv::IpIntReach(t) if style.uses_narrow() => {
                    narrow.extend(
                        t.entries
                            .iter()
                            .filter(|entry| !entry.external)
                            .filter_map(narrow_reach_v4),
                    );
                }
                IsisTlv::IpExtReach(t) if style.uses_narrow() => {
                    narrow.extend(t.entries.iter().filter_map(narrow_reach_v4));
                }
                _ => {}
            }
        }
    }
    if !wide.is_empty() && !narrow.is_empty() {
        let mut lowest: BTreeMap<ipnet::Ipv4Net, u32> = BTreeMap::new();
        for reach in narrow.iter().filter(|reach| !reach.external) {
            lowest
                .entry(reach.prefix.trunc())
                .and_modify(|metric| *metric = (*metric).min(reach.metric))
                .or_insert(reach.metric);
        }
        let mut listed = BTreeSet::new();
        for reach in wide.iter_mut() {
            let prefix = reach.prefix.trunc();
            if let Some(metric) = lowest.get(&prefix) {
                reach.entry.metric = reach.entry.metric.min(*metric);
            }
            listed.insert(prefix);
        }
        narrow.retain(|reach| !listed.contains(&reach.prefix.trunc()));
    }
    wide.extend(narrow);
    wide
}

/// Stable mapping between IS-IS LSP identities and the integer
/// vertex ids used by the SPF graph. Keyed by `IsisNeighborId`
/// (sys_id + pseudo_id) so router LSPs and pseudonode LSPs from
/// the same DIS get distinct ids; LSP fragments collapse to the
/// same vertex because the fragment byte is not part of the key.
///
/// A parallel `val_sys` Vec keeps the existing `resolve(id) ->
/// &IsisSysId` accessor working — every entry in `val` has its
/// sys-id portion mirrored at the same index. Pseudonode-aware
/// consumers should use `resolve_neighbor` to see the full
/// `IsisNeighborId` (sys_id + pseudo_id).
#[derive(Default, Clone)]
pub struct LspMap {
    map: BTreeMap<IsisNeighborId, usize>,
    val: Vec<IsisNeighborId>,
    val_sys: Vec<IsisSysId>,
}

impl LspMap {
    /// Allocate or fetch the vertex id for a (sys_id, pseudo_id)
    /// tuple. Use `get_sys` for the common real-router case.
    pub fn get(&mut self, neighbor_id: &IsisNeighborId) -> usize {
        if let Some(index) = self.map.get(neighbor_id) {
            *index
        } else {
            let index = self.val.len();
            self.map.insert(*neighbor_id, index);
            self.val.push(*neighbor_id);
            self.val_sys.push(neighbor_id.sys_id());
            index
        }
    }

    /// Allocate or fetch the vertex id for a real router (the
    /// pseudo_id = 0 case). Pseudonode LSPs must use `get` with
    /// the full neighbor id.
    pub fn get_sys(&mut self, sys_id: &IsisSysId) -> usize {
        self.get(&IsisNeighborId::from_sys_id(sys_id, 0))
    }

    /// Resolve the vertex id back to its sys-id portion. For
    /// pseudonode entries this returns the DIS's sys-id (the
    /// pseudo_id byte is discarded); use `resolve_neighbor` if
    /// you need to distinguish.
    pub fn resolve(&self, id: usize) -> Option<&IsisSysId> {
        self.val_sys.get(id)
    }

    /// Pseudonode-aware resolve. Returns the full neighbor id
    /// (sys_id + pseudo_id). Real router entries have pseudo_id
    /// == 0.
    pub fn resolve_neighbor(&self, id: usize) -> Option<&IsisNeighborId> {
        self.val.get(id)
    }

    /// True if `id` corresponds to an IS-IS pseudonode entry.
    /// Used by RIB walks to skip transit-only vertices.
    pub fn is_pseudo(&self, id: usize) -> bool {
        self.val.get(id).is_some_and(|n| n.pseudo_id() != 0)
    }
}

/// Build SPF graph from IS-IS LSDB
/// The links the systems of a graph report: (from, to), by vertex.
type ReportedLinks = BTreeSet<(usize, usize)>;

/// RFC 5305 §3 reserves this wide link metric for links outside normal SPF.
pub(crate) const MAX_LINK_METRIC: u32 = 0x00ff_ffff;

/// Preserve the reserved value until the two-way check. Packing
/// truncates costs to 16 bits and would turn it into a usable link.
fn proxy_metric(metric: u32, intra: bool) -> u32 {
    if metric >= MAX_LINK_METRIC {
        MAX_LINK_METRIC
    } else if intra {
        super::area_proxy::encode_intra_metric(metric)
    } else {
        super::area_proxy::encode_inter_metric(metric)
    }
}

/// Every link of `graph`, as reported: what the two-way connectivity
/// check asks of a graph whose links are all that its systems list.
fn reported_links(graph: &spf::Graph) -> ReportedLinks {
    graph
        .values()
        .flat_map(|vertex| vertex.olinks.iter())
        .map(|link| (link.from, link.to))
        .collect()
}

/// The two-way connectivity check: a link from one system to another is
/// part of the topology only when the second reports a link back to the
/// first. `reported` is who lists whom; a link whose reverse is not in
/// it is taken out of `graph`.
///
/// A router lists a neighbour from the moment its own end of the
/// adjacency is up, and goes on listing it until its own end is down.
/// The other end may not be up yet, or be down already — the router
/// there restarted, its interface left IS-IS, its hold timer is the
/// shorter — and a path over such a link leads to a router that does
/// not forward along it. The far end's own LSP says which it is.
///
/// The check is between systems, not links: of two parallel links one
/// end lists once, both stay.
///
/// It was not made at all. A route was installed over a link as soon as
/// one end listed it, and through a router for as long as a stale
/// neighbour of it did.
fn retain_two_way(graph: &mut spf::Graph, reported: &ReportedLinks, metric_type: FadMetricType) {
    // A maximum-metric advertisement still reports the adjacency in
    // the reverse connectivity check. Exclude only this direction and
    // only when using the advertised IGP cost (not a delay value).
    let two_way = |link: &spf::Link| {
        reported.contains(&(link.to, link.from))
            && (metric_type == FadMetricType::MinUnidirLinkDelay || link.cost != MAX_LINK_METRIC)
    };
    for vertex in graph.values_mut() {
        vertex.olinks.retain(two_way);
        vertex.ilinks.retain(two_way);
    }
}

/// RFC 3787 §4: keep the paths *to* an overloaded router and its
/// prefixes. Only remove transit edges after checking the original
/// two-way reports, including those in later fragments.
fn restrict_overloaded_routers(
    graph: &mut spf::Graph,
    top: &IsisTop,
    level: Level,
    topology: ReachTopology,
    source: Option<usize>,
) {
    let map = top.lsp_map.get(&level);
    let db = top.lsdb.get(&level);
    let mut leaves = BTreeSet::new();
    for (&id, vertex) in graph.iter_mut() {
        if Some(id) == source || vertex.vtype == spf::VertexType::PseudoNode {
            continue;
        }
        let Some(neighbor) = map.resolve_neighbor(id) else {
            continue;
        };
        let key = IsisLspId::from_neighbor_id(*neighbor, 0);
        let Some(lsa) = db.live_get(&key) else {
            continue;
        };
        // RFC 5120 §§4,7.1: only the default topology uses the header.
        // TLV 229's high bit is the per-MT overload bit in fragment zero.
        let overloaded = match topology {
            ReachTopology::Base => lsa.lsp.types.ol_bits(),
            ReachTopology::Mt2 => lsa.lsp.tlvs.iter().any(|tlv| {
                matches!(tlv, IsisTlv::MultiTopology(mt) if mt.entries.iter()
                    .any(|entry| entry.id() == topology.mtid() && entry.resvd() & 0x8 != 0))
            }),
        };
        if overloaded {
            vertex.olinks.clear();
            leaves.insert(id);
        }
    }
    if !leaves.is_empty() {
        for vertex in graph.values_mut() {
            vertex.ilinks.retain(|link| !leaves.contains(&link.from));
        }
    }
}

/// Give every vertex of `graph`, whose links are outgoing ones alone, the
/// same links as incoming ones. The reverse SPF walks those, and TI-LFA's
/// Q space is made of it: with none every Q space is empty, and a repair
/// names each hop up to the destination.
fn add_incoming_links(graph: &mut spf::Graph) {
    let links: Vec<spf::Link> = graph
        .values()
        .flat_map(|vertex| vertex.olinks.iter().cloned())
        .collect();
    for link in links {
        if let Some(to) = graph.get_mut(&link.to) {
            to.ilinks.push(link);
        }
    }
}

pub fn graph(
    top: &mut IsisTop,
    level: Level,
) -> (spf::Graph, Option<usize>, BTreeMap<u32, IsisSysId>) {
    let (mut graph, source_node, adjacency_sids) = base_graph(top, level);
    restrict_overloaded_routers(&mut graph, top, level, ReachTopology::Base, source_node);
    (graph, source_node, adjacency_sids)
}

/// The two-way, metric-filtered graph before applying the SPF root's
/// overload exemption. Area Proxy runs walks from several different roots.
pub(super) fn base_graph(
    top: &mut IsisTop,
    level: Level,
) -> (spf::Graph, Option<usize>, BTreeMap<u32, IsisSysId>) {
    let mut graph = spf::Graph::new();
    let mut source_node = None;
    let mut adjacency_sids = BTreeMap::new();

    // Collect every LSP (router and pseudonode) — pseudonode LSPs
    // become VertexType::PseudoNode entries in the SPF graph so
    // TI-LFA can surface LAN identity. Fragments collapse into one
    // entry because LspMap keys by IsisNeighborId (no fragment byte).
    let mut nodes_to_process = Vec::new();
    for (_, lsa) in top.lsdb.get(&level).live() {
        // RFC 9666 §6.1: Inside Routers MUST ignore the Proxy LSP in
        // their own SPF — they see the area's real topology, and
        // consuming the abstraction alongside it could loop. (The
        // Proxy LSP only exists at L2; the check is inert at L1.)
        if top.config.area_proxy && top.area_proxy.proxy_sys_id == Some(lsa.lsp.lsp_id.sys_id()) {
            continue;
        }
        let neighbor_id = lsa.lsp.lsp_id.neighbor_id();
        let is_originated = lsa.originated;
        let lsp = lsa.lsp.clone();
        nodes_to_process.push((neighbor_id, is_originated, lsp));
    }

    // Now process the nodes without holding an immutable borrow on LSDB
    for (neighbor_id, is_originated, lsp) in nodes_to_process.iter() {
        let node_id = top.lsp_map.get_mut(&level).get(neighbor_id);

        // Figure out source id.
        if *is_originated && !lsp.lsp_id.is_pseudo() {
            source_node = Some(node_id);
            collect_adjacency_sids(lsp, &mut adjacency_sids);
        }

        // Create graph vertex
        let mut vertex = create_graph_vertex(top, level, node_id, neighbor_id, lsp);
        // RFC 9666 packs two cost fields into one word. Only ordinary
        // scalar path costs use the RFC 5305 ceiling.
        if !(level == Level::L2 && top.config.area_proxy && top.area_proxy.proxy_sys_id.is_some()) {
            vertex.max_path_metric = Some(MAX_PATH_METRIC);
        }
        graph.insert(node_id, vertex);
    }

    // Our own reach entries, each paired with the interface that
    // produced it. The graph builder stamps link_id = ifindex onto the
    // edges emitted from our own router LSP, so the rib-builder resolves
    // each first hop to a specific local interface. Paired per entry, not
    // per neighbour: parallel links to one neighbour — two P2P links, or
    // two NICs on one LAN — share its neighbour ID, and keying by it gave
    // every such edge the last interface's ifindex, so SPF's choice of
    // the cheaper link installed the expensive one.
    //
    // The entries are the ones the metric style reads — the edges below
    // are built from the same, so an entry's place means one thing.
    let style = top.config.metric_style();
    let base = BaseTopology::read(style, nodes_to_process.iter().map(|(_, _, lsp)| lsp));
    let own_ifindex = own_entry_interfaces(
        nodes_to_process
            .iter()
            .filter(|(_, originated, lsp)| *originated && !lsp.lsp_id.is_pseudo())
            .flat_map(|(_, _, lsp)| base.own_entries(&lsp.lsp_id)),
        top.links,
        top.affinity_map,
        level,
        |link| ReachTopology::Base.link_metric(link, style),
    );

    // RFC 9666 §3.2 context for an Inside Router's L2 SPF: the inside
    // set (live L1 router LSPs) classifies every edge as intra- or
    // inter-area for the packed-metric precedence, and the Proxy
    // System ID marks outside routers' proxy-pointing adjacencies for
    // resolution. None when Area Proxy isn't shaping this SPF (the
    // Proxy LSP vertex itself is already excluded above).
    let proxy_ctx: Option<(std::collections::BTreeSet<IsisSysId>, IsisSysId)> = if level
        == Level::L2
        && top.config.area_proxy
        && let Some(proxy_id) = top.area_proxy.proxy_sys_id
    {
        Some((
            super::area_proxy::inside_routers(top.lsdb.get(&Level::L1)),
            proxy_id,
        ))
    } else {
        None
    };

    // Outside routers advertise their boundary adjacency toward the
    // Proxy System ID, not toward the Inside Edge Router that actually
    // holds it — which would fail the two-way check in our (inside)
    // SPF. Pre-collect, per outside neighbor id, the inside vertices
    // advertising an adjacency to it, so those proxy-pointing edges
    // can be resolved back to the real edge routers below.
    let mut boundary_rev: BTreeMap<IsisNeighborId, Vec<usize>> = BTreeMap::new();
    if let Some((inside, proxy_id)) = proxy_ctx.as_ref() {
        for (neighbor_id, _, lsp) in nodes_to_process.iter() {
            if !inside.contains(&neighbor_id.sys_id()) {
                continue;
            }
            let from_id = top.lsp_map.get_mut(&level).get(neighbor_id);
            for entry in base.entries(&lsp.lsp_id) {
                let to_sys = entry.neighbor_id.sys_id();
                if !inside.contains(&to_sys) && to_sys != *proxy_id {
                    boundary_rev
                        .entry(entry.neighbor_id)
                        .or_default()
                        .push(from_id);
                }
            }
        }
    }

    // Process links.
    for (neighbor_id, is_originated, lsp) in nodes_to_process.iter() {
        let node_id = top.lsp_map.get_mut(&level).get(neighbor_id);

        // link_id is meaningful only for edges that came out of our
        // own router LSP — that's the SPF's "first-hop" slot. Edges
        // from other routers' LSPs (and from our own pseudonode LSP)
        // carry link_id = 0; SPF propagates it untouched but the
        // rib-builder only consumes first_hop_links anyway.
        let own_router_lsp = *is_originated && !lsp.lsp_id.is_pseudo();

        for (position, entry) in base.entries(&lsp.lsp_id).iter().enumerate() {
            let entry_key = (lsp.lsp_id, position);
            let neighbor_lsp_id: IsisLspId = entry.neighbor_id.into();

            // RFC 9666 §3.2: classify the edge and resolve
            // proxy-pointing adjacencies.
            let mut metric = entry.metric.min(MAX_LINK_METRIC);
            if let Some((inside, proxy_id)) = proxy_ctx.as_ref() {
                if entry.neighbor_id.sys_id() == *proxy_id {
                    // An outside router's adjacency toward the
                    // proxy: materialize an inter-area edge to
                    // every Inside Edge Router advertising this
                    // outside router, restoring two-way
                    // connectivity for the inside SPF.
                    let cost = proxy_metric(entry.metric, false);
                    for &edge_id in boundary_rev.get(neighbor_id).into_iter().flatten() {
                        let link = spf::Link::with_id(node_id, edge_id, cost, 0);
                        if let Some(from) = graph.get_mut(&node_id) {
                            from.olinks.push(link.clone());
                        }
                        if let Some(to) = graph.get_mut(&edge_id) {
                            to.ilinks.push(link);
                        }
                    }
                    continue;
                }
                let from_inside = inside.contains(&neighbor_id.sys_id());
                let to_inside = inside.contains(&entry.neighbor_id.sys_id());
                metric = proxy_metric(metric, from_inside && to_inside);
            }

            if top.lsdb.get(&level).live_get(&neighbor_lsp_id).is_none() {
                continue;
            }
            let link_id = if own_router_lsp {
                // An entry of ours with no adjacency left is no path:
                // see `own_entry_interfaces`.
                let Some(&ifindex) = own_ifindex.get(&entry_key) else {
                    continue;
                };
                ifindex
            } else {
                0
            };
            let to_id = top
                .lsp_map
                .get_mut(&level)
                .get(&neighbor_lsp_id.neighbor_id());

            let link = spf::Link::with_id(node_id, to_id, metric, link_id);
            if let Some(from_id) = graph.get_mut(&node_id) {
                from_id.olinks.push(link.clone());
            }
            if let Some(to_id) = graph.get_mut(&to_id) {
                to_id.ilinks.push(link);
            }
        }
    }

    // Every link above is one a system lists in what the metric style
    // reads. An outside router's link to an Area Proxy is in as the
    // links to the Inside Edge Routers that list it, so the boundary is
    // checked like any other link.
    let reported = reported_links(&graph);
    retain_two_way(&mut graph, &reported, FadMetricType::Igp);

    (graph, source_node, adjacency_sids)
}

/// Create a graph vertex from an LSP
fn create_graph_vertex(
    top: &mut IsisTop,
    level: Level,
    node_id: usize,
    neighbor_id: &IsisNeighborId,
    lsp: &IsisLsp,
) -> spf::Vertex {
    let sys_id = neighbor_id.sys_id();
    let is_pseudo = lsp.lsp_id.is_pseudo();

    let hostname = top
        .hostname
        .get(&level)
        .get(&sys_id)
        .map(|(hostname, _)| hostname.clone())
        .unwrap_or_else(|| sys_id.to_string());

    let hostname = if is_pseudo {
        format!("{}.{}", hostname, neighbor_id.pseudo_id())
    } else {
        hostname
    };

    spf::Vertex {
        id: node_id,
        name: hostname,
        sys_id: sys_id.to_string(),
        vtype: if is_pseudo {
            spf::VertexType::PseudoNode
        } else {
            spf::VertexType::Node
        },
        ..Default::default()
    }
}

/// Collect adjacency SIDs from our originated LSP
fn collect_adjacency_sids(lsp: &IsisLsp, sids: &mut BTreeMap<u32, IsisSysId>) {
    for entry in ReachTopology::Base.entries(lsp) {
        for sub in &entry.subs {
            if let neigh::IsisSubTlv::LanAdjSid(adj_sid) = sub
                && let SidLabelValue::Label(label) = adj_sid.sid
            {
                sids.insert(label, adj_sid.system_id);
            }
            if let neigh::IsisSubTlv::AdjSid(adj_sid) = sub
                && let SidLabelValue::Label(label) = adj_sid.sid
            {
                sids.insert(label, entry.neighbor_id.sys_id());
            }
        }
    }
}

/// Whether a router is in the MT 2 (IPv6 unicast) topology. Another
/// router is when its TLV 229 says so. This one, `own`, is whenever the
/// topology's graph is built at all: its being in MT 2 is its
/// configuration, and its own LSP is not read into the membership map.
///
/// Read from the map alone, this router was in its own topology as the
/// root and to nobody else: no neighbour's link to it and no LAN's was
/// in the graph, which the two-way check would have read as nobody
/// reporting it.
fn in_mt2(top: &IsisTop, level: Level, own: Option<IsisSysId>, sys_id: &IsisSysId) -> bool {
    own.as_ref() == Some(sys_id)
        || top
            .mt_membership
            .get(&level)
            .get(sys_id)
            .is_some_and(|set| set.contains(&MtId::Ipv6Unicast))
}

/// Build the MT 2 (IPv6 unicast) SPF graph. Mirrors `graph()` but
/// walks `IsisTlv::MtIsReach` entries with mt=2 and includes only
/// peers whose TLV 229 named MT 2. Our own originated LSP is always
/// included — local config gates whether this function is even
/// called.
pub fn graph_mt2(
    top: &mut IsisTop,
    level: Level,
) -> (spf::Graph, Option<usize>, BTreeMap<u32, IsisSysId>) {
    let mut graph = spf::Graph::new();
    let mut source_node = None;
    let adjacency_sids = BTreeMap::new(); // SR-MPLS adj SIDs are MT 0 only

    let mut nodes_to_process = Vec::new();
    for (_, lsa) in top.lsdb.get(&level).live() {
        // Same RFC 9666 §6.1 Proxy-LSP exclusion as `graph()`.
        if top.config.area_proxy && top.area_proxy.proxy_sys_id == Some(lsa.lsp.lsp_id.sys_id()) {
            continue;
        }
        let neighbor_id = lsa.lsp.lsp_id.neighbor_id();
        let is_originated = lsa.originated;
        let is_pseudo = lsa.lsp.lsp_id.is_pseudo();

        // MT 2 capability is a per-router attribute (TLV 229);
        // pseudonodes don't carry it. Include all pseudonode LSPs
        // unconditionally — their attached-router participation is
        // already gated when the link emission picks neighbours.
        // Real router peers still gate by mt2 capability.
        if !is_originated && !is_pseudo && !in_mt2(top, level, None, &neighbor_id.sys_id()) {
            continue;
        }
        let lsp = lsa.lsp.clone();
        nodes_to_process.push((neighbor_id, is_originated, lsp));
    }

    // This router, by the LSP it originated.
    let own = nodes_to_process
        .iter()
        .find(|(_, originated, lsp)| *originated && !lsp.lsp_id.is_pseudo())
        .map(|(neighbor_id, _, _)| neighbor_id.sys_id());

    // Same own-entry pairing as graph(), over our MT 2 reach entries:
    // stamps link_id = ifindex onto the first-hop edges emitted from our
    // own router LSP so build_rib_from_spf_v6 can resolve each MT 2
    // nexthop back to a local interface. Without it every MT 2 edge would
    // carry link_id = 0, which the v6 rib-builder skips — leaving the
    // MT 2 IPv6 RIB empty.
    let style = top.config.metric_style();
    let own_ifindex = own_entry_interfaces(
        nodes_to_process
            .iter()
            .filter(|(_, originated, lsp)| *originated && !lsp.lsp_id.is_pseudo())
            .flat_map(|(_, _, lsp)| ReachTopology::Mt2.own_entries(lsp)),
        top.links,
        top.affinity_map,
        level,
        |link| ReachTopology::Mt2.link_metric(link, style),
    );

    // A LAN's members are listed once, by its pseudonode, in the base
    // topology: where the metric style reads them, MT 2 does too.
    let lans = BaseTopology::read(
        style,
        nodes_to_process
            .iter()
            .map(|(_, _, lsp)| lsp)
            .filter(|lsp| lsp.lsp_id.is_pseudo()),
    );

    for (neighbor_id, is_originated, lsp) in nodes_to_process.iter() {
        let node_id = top.lsp_map.get_mut(&level).get(neighbor_id);
        // Same source rule as graph(): only set when our own router
        // LSP is processed, never a pseudonode we may have originated.
        let own_router_lsp = *is_originated && !lsp.lsp_id.is_pseudo();
        if own_router_lsp {
            source_node = Some(node_id);
        }
        let vertex = create_graph_vertex_mt2(
            top,
            level,
            own,
            node_id,
            neighbor_id,
            lsp,
            &lans,
            own_router_lsp,
            &own_ifindex,
        );
        // One vertex for a system, with the links of all its fragments:
        // a later fragment adds its links to those of the earlier ones.
        match graph.entry(node_id) {
            std::collections::btree_map::Entry::Occupied(mut held) => {
                held.get_mut().olinks.extend(vertex.olinks);
            }
            std::collections::btree_map::Entry::Vacant(free) => {
                free.insert(vertex);
            }
        }
    }

    // RFC 5120 section 6: the reverse-connectivity check is made within
    // the topology. The links above are this topology's: a router's are
    // the ones it lists in MT 2, a LAN's are to the members that are in
    // MT 2, so a member is on the LAN here when it lists the LAN in MT 2.
    let reported = reported_links(&graph);
    retain_two_way(&mut graph, &reported, FadMetricType::Igp);
    add_incoming_links(&mut graph);

    restrict_overloaded_routers(&mut graph, top, level, ReachTopology::Mt2, source_node);
    (graph, source_node, adjacency_sids)
}

fn create_graph_vertex_mt2(
    top: &mut IsisTop,
    level: Level,
    own: Option<IsisSysId>,
    node_id: usize,
    neighbor_id: &IsisNeighborId,
    lsp: &IsisLsp,
    lans: &BaseTopology,
    own_router_lsp: bool,
    own_ifindex: &BTreeMap<(IsisLspId, usize), u32>,
) -> spf::Vertex {
    let sys_id = neighbor_id.sys_id();
    let is_pseudo = lsp.lsp_id.is_pseudo();

    let vertex_name = if is_pseudo {
        let dis = top
            .hostname
            .get(&level)
            .get(&sys_id)
            .map(|(hostname, _)| hostname.clone())
            .unwrap_or_else(|| sys_id.to_string());
        format!("PN_{}_{}", dis, neighbor_id.pseudo_id())
    } else {
        top.hostname
            .get(&level)
            .get(&sys_id)
            .map(|(hostname, _)| hostname.clone())
            .unwrap_or_else(|| sys_id.to_string())
    };

    let mut vertex = spf::Vertex {
        id: node_id,
        name: vertex_name,
        max_path_metric: Some(MAX_PATH_METRIC),
        sys_id: sys_id.to_string(),
        vtype: if is_pseudo {
            spf::VertexType::PseudoNode
        } else {
            spf::VertexType::Node
        },
        ..Default::default()
    };

    process_outgoing_links_mt2(
        top,
        level,
        own,
        node_id,
        lsp,
        lans,
        own_router_lsp,
        own_ifindex,
        &mut vertex.olinks,
    );

    vertex
}

fn process_outgoing_links_mt2(
    top: &mut IsisTop,
    level: Level,
    own: Option<IsisSysId>,
    from_id: usize,
    lsp: &IsisLsp,
    lans: &BaseTopology,
    own_router_lsp: bool,
    own_ifindex: &BTreeMap<(IsisLspId, usize), u32>,
    links: &mut Vec<spf::Link>,
) {
    if lsp.lsp_id.is_pseudo() {
        // Pseudonode LSPs do not advertise MtIsReach. Their base
        // topology entries list every attached router; in MT 2 we want
        // one edge per attached router that participates in MT 2.
        for entry in lans.entries(&lsp.lsp_id) {
            let neighbor_id = entry.neighbor_id;
            if !in_mt2(top, level, own, &neighbor_id.sys_id()) {
                continue;
            }
            let to_id = top.lsp_map.get_mut(&level).get(&neighbor_id);
            links.push(spf::Link {
                from: from_id,
                to: to_id,
                cost: entry.metric.min(MAX_LINK_METRIC),
                link_id: 0,
            });
        }
        return;
    }

    // Real router source: walk the MT 2 reach TLVs and emit one
    // edge per entry, no flattening. link_id is meaningful only for
    // edges out of our own router LSP — the SPF's first-hop slot the v6
    // rib-builder resolves to a local interface; edges from other
    // routers' LSPs carry link_id = 0, as in graph().
    for (position, entry) in ReachTopology::Mt2.entries(lsp).enumerate() {
        let link_id = if own_router_lsp {
            // An entry of ours with no adjacency left is no path: see
            // `own_entry_interfaces`.
            let Some(&ifindex) = own_ifindex.get(&(lsp.lsp_id, position)) else {
                continue;
            };
            ifindex
        } else {
            0
        };
        process_neighbor_link_mt2(top, level, own, from_id, entry, link_id, links);
    }
}

fn process_neighbor_link_mt2(
    top: &mut IsisTop,
    level: Level,
    own: Option<IsisSysId>,
    from_id: usize,
    entry: &IsisTlvExtIsReachEntry,
    link_id: u32,
    links: &mut Vec<spf::Link>,
) {
    let neighbor_lsp_id: IsisLspId = entry.neighbor_id.into();

    if top.lsdb.get(&level).live_get(&neighbor_lsp_id).is_none() {
        return;
    }

    // Edge gating differs by neighbour kind:
    //   - Pseudonode targets are unconditional. Pseudonodes do not
    //     advertise MT 2 capability themselves; their attached-router
    //     gating happens above when the PN's olinks are built.
    //   - Real router targets must advertise MT 2; non-MT-2 routers
    //     are not in the MT 2 graph, so emitting an edge to them
    //     would be a dangling reference.
    if !neighbor_lsp_id.is_pseudo() && !in_mt2(top, level, own, &neighbor_lsp_id.sys_id()) {
        return;
    }

    let to_id = top
        .lsp_map
        .get_mut(&level)
        .get(&neighbor_lsp_id.neighbor_id());
    links.push(spf::Link {
        from: from_id,
        to: to_id,
        cost: entry.metric.min(MAX_LINK_METRIC),
        link_id,
    });
}

/// Build a per-algorithm SPF graph for Flex-Algo `algo`, computed with
/// `constraints`: the *winning* Flexible Algorithm Definition's (RFC 9350
/// §5.3), which every participant selects from the same LSDB — never this
/// router's own configuration, which another router may not share. The
/// result has the same shape as `graph()` so existing `spf::spf`
/// consumers work unchanged.
///
/// Filtering vs the legacy graph:
///   - **Peer participation gate (§5.2):** vertices from non-self
///     LSPs are dropped when the source sys-id is missing from
///     `peer_algos` or has not listed `algo`. The local router is
///     always included — `flex_algo.config[algo]` is the participation
///     signal on our side, and SPF is only called for algos in that
///     map.
///   - **Per-link pruning (§13 and the link-loss rule):** every
///     ExtIsReach edge is filtered through `link_prune_reason` against
///     its affinity and loss as RFC 9479 §4.2 selects them from that
///     edge's own reach entry — ours included, so parallel links are
///     judged each by its own advertisement, as every other router
///     judges them.
///   - **Metric type (§5.1):** `MinUnidirLinkDelay` (metric-type 1)
///     routes on per-link Min delay, from the Min/Max Link Delay sub-TLV
///     each link's reach entry advertises in its flex-algo ASLA — ours
///     included, like affinity and loss, so this router costs its own
///     links as every other router costs them. A link that advertises
///     no delay is pruned (RFC 9350 §15). IGP uses the reach entry's IGP
///     metric.
///   - **Topology:** the graph is of `topology`. "The Flex-Algorithm
///     Definition is topology independent. It applies to all topologies
///     that a router participates in" (§5.3), and so does participation
///     (§11.1). In MT 2 the routers are those that are in MT 2 as well as
///     in the algorithm, and the links, their metric and their attributes
///     are those of TLV 222.
///   - Anything the winning definition asks for that this router cannot
///     compute — SRLG exclusion, TE-default, the M flag — never reaches
///     here: selection stops participation instead.
pub fn graph_flex_algo(
    top: &mut IsisTop,
    level: Level,
    topology: ReachTopology,
    algo: u8,
    constraints: &FadConstraints,
) -> (spf::Graph, Option<usize>, BTreeMap<u32, IsisSysId>) {
    let mut graph = spf::Graph::new();
    let mut source_node = None;
    let mut adjacency_sids = BTreeMap::new();

    // First pass: clone every LSP we plan to walk. Mirrors `graph()`
    // so the borrow of `top.lsdb` releases before we start mutating
    // `top.lsp_map` in the second pass. Same fragment-collapse
    // behaviour applies (LspMap keys on IsisNeighborId).
    //
    // Peer-participation filter happens here: drop non-self real
    // routers that haven't listed `algo` in SR-Algorithms. Pseudonode
    // LSPs are always kept — they belong to a real router whose
    // participation is already gated by this filter.
    let peer_algos_at_level = top.peer_algos.get(&level);
    let membership = top.mt_membership.get(&level);
    let mut nodes_to_process = Vec::new();
    for (_, lsa) in top.lsdb.get(&level).live() {
        if !flex_algo_node_included(lsa, topology, membership, peer_algos_at_level, algo) {
            continue;
        }
        let neighbor_id = lsa.lsp.lsp_id.neighbor_id();
        let lsp = lsa.lsp.clone();
        nodes_to_process.push((neighbor_id, lsa.originated, lsp));
    }

    // Vertex construction — identical to graph().
    for (neighbor_id, is_originated, lsp) in nodes_to_process.iter() {
        let node_id = top.lsp_map.get_mut(&level).get(neighbor_id);
        if *is_originated && !lsp.lsp_id.is_pseudo() {
            source_node = Some(node_id);
            collect_adjacency_sids(lsp, &mut adjacency_sids);
        }
        let vertex = create_graph_vertex(top, level, node_id, neighbor_id, lsp);
        graph.insert(node_id, vertex);
    }

    // Our own reach entries, each paired with the interface it advertises:
    // the edge's link_id (its outgoing interface) and its delay.
    let style = top.config.metric_style();
    let own_ifindex = own_entry_interfaces(
        nodes_to_process
            .iter()
            .filter(|(_, originated, lsp)| *originated && !lsp.lsp_id.is_pseudo())
            .flat_map(|(_, _, lsp)| topology.own_entries(lsp)),
        top.links,
        top.affinity_map,
        level,
        |link| topology.link_metric(link, style),
    );

    // RFC 9350 section 13: "No specific two-way connectivity check is
    // performed during the Flex-Algorithm path computation. The result
    // of the existing Flex-Algorithm-agnostic, two-way connectivity
    // check is used". So a link is reported here by its entry, before
    // the algorithm prunes it: pruned one way, a link is still a link
    // the other way. A router that is not in the algorithm has no vertex
    // and reports nothing, which takes the links to it out as well.
    let mut reported = ReportedLinks::new();

    // Edge construction with per-link affinity filtering.
    for (neighbor_id, is_originated, lsp) in nodes_to_process.iter() {
        let node_id = top.lsp_map.get_mut(&level).get(neighbor_id);
        let own_router_lsp = *is_originated && !lsp.lsp_id.is_pseudo();

        for (position, entry_reach) in topology.flex_algo_entries(lsp).enumerate() {
            let own_ifx = if own_router_lsp {
                // An entry of ours with no adjacency left is no path, and
                // no link reported either: see `own_entry_interfaces`.
                let Some(&ifindex) = own_ifindex.get(&(lsp.lsp_id, position)) else {
                    continue;
                };
                Some(ifindex)
            } else {
                None
            };
            let neighbor_lsp_id: IsisLspId = entry_reach.neighbor_id.into();

            if top.lsdb.get(&level).live_get(&neighbor_lsp_id).is_none() {
                continue;
            }

            let to_id = top
                .lsp_map
                .get_mut(&level)
                .get(&neighbor_lsp_id.neighbor_id());
            reported.insert((node_id, to_id));

            if link_prune_reason(&advertised_link_attrs(entry_reach), constraints).is_some() {
                continue;
            }

            // Edge cost per the FAD metric-type (RFC 9350 §5.1).
            // metric-type 1 routes on the link's Min delay, as RFC 9479
            // §4.2 selects it from what the link advertises — never a
            // legacy inline value the applicable ASLA did not point to.
            // Our own links too: costed from the interface's current
            // delay, a link whose delay we do not advertise — a Min
            // configured without a Max, one changed since our LSP was
            // flooded — stayed in our topology at a cost no other
            // router saw, or at all where every other router pruned
            // it, and routers computing one algorithm differently loop.
            // A link that advertises no delay is pruned (RFC 9350 §15).
            // Everything else uses the IGP metric.
            let cost = if constraints.metric_type == FadMetricType::MinUnidirLinkDelay {
                match super::flex_algo::peer_min_delay(entry_reach) {
                    Some(d) => d,
                    None => continue,
                }
            } else {
                entry_reach.metric.min(MAX_LINK_METRIC)
            };

            let link_id = own_ifx.unwrap_or(0);

            let link = spf::Link::with_id(node_id, to_id, cost, link_id);
            if let Some(from) = graph.get_mut(&node_id) {
                from.olinks.push(link.clone());
            }
            if let Some(to) = graph.get_mut(&to_id) {
                to.ilinks.push(link);
            }
        }
    }

    retain_two_way(&mut graph, &reported, constraints.metric_type);

    restrict_overloaded_routers(&mut graph, top, level, topology, source_node);
    (graph, source_node, adjacency_sids)
}

/// A topology an LSP lists neighbours in with wide metrics: the base
/// topology (TLV 22) or MT 2 (TLV 222), which the IPv6 multi-topology
/// graph is built from. The Flexible Algorithm graphs of a topology are
/// built from its entries and nothing else. The algorithm-0 graph is
/// built from what the metric style reads, which [`BaseTopology`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReachTopology {
    Base,
    Mt2,
}

impl ReachTopology {
    /// The topology's MTID (RFC 5120), as an SRv6 Locator TLV carries it.
    pub(super) fn mtid(self) -> u16 {
        match self {
            ReachTopology::Base => 0,
            ReachTopology::Mt2 => MtId::Ipv6Unicast.wire_id(),
        }
    }

    /// The topology with this MTID, if it is one we compute.
    pub(super) fn from_mtid(mtid: u16) -> Option<Self> {
        [ReachTopology::Base, ReachTopology::Mt2]
            .into_iter()
            .find(|topology| topology.mtid() == mtid)
    }

    /// The reach entries a Flexible Algorithm's graph of the topology
    /// reads in one LSP. A LAN's members are listed once, by its
    /// pseudonode, in the base topology: MT 2 reads them there too.
    fn flex_algo_entries(self, lsp: &IsisLsp) -> impl Iterator<Item = &IsisTlvExtIsReachEntry> {
        let topology = if lsp.lsp_id.is_pseudo() {
            ReachTopology::Base
        } else {
            self
        };
        topology.entries(lsp)
    }

    /// The topology's reach entries in one LSP, in order. What reads an
    /// LSP's wide neighbour entries reads them here — these graphs, and
    /// what looks a link's SIDs or TE metrics up afterwards — so they all
    /// see the same entries in the same order. An entry's place in that
    /// order is what pairs one of our own with its interface. BGP-LS
    /// export is the one reader that does not: it translates an LSP TLV
    /// by TLV.
    pub(super) fn entries(self, lsp: &IsisLsp) -> impl Iterator<Item = &IsisTlvExtIsReachEntry> {
        lsp.tlvs
            .iter()
            .filter_map(move |tlv| match (self, tlv) {
                (ReachTopology::Base, IsisTlv::ExtIsReach(reach)) => Some(&reach.entries),
                (ReachTopology::Mt2, IsisTlv::MtIsReach(reach)) if reach.mt.id() == 2 => {
                    Some(&reach.entries)
                }
                _ => None,
            })
            .flatten()
    }

    /// One LSP's entries in the topology, as the pairing with an
    /// interface reads them.
    fn own_entries(self, lsp: &IsisLsp) -> impl Iterator<Item = OwnEntry> {
        self.entries(lsp)
            .enumerate()
            .map(|(position, entry)| OwnEntry {
                key: (lsp.lsp_id, position),
                neighbor_id: entry.neighbor_id,
                metric: entry.metric,
                attrs: Some(advertised_link_attrs(entry)),
            })
    }

    /// The metric this router advertises for `link` in the topology, or
    /// `None` when the link is not in it (MT 2 carries IPv6 links only).
    /// What `lsp_generate` puts in the entry: in the base topology, the
    /// configured metric as the metric style advertises it.
    fn link_metric(self, link: &IsisLink, style: MetricStyle) -> Option<u32> {
        match self {
            ReachTopology::Base => Some(style.advertised(link.config.metric())),
            ReachTopology::Mt2 => link
                .config
                .enable
                .v6
                .then(|| link.config.mt_metric(MtId::Ipv6Unicast)),
        }
    }
}

/// A neighbour an LSP lists in the base topology, as the algorithm-0
/// SPF takes it.
#[derive(Debug, Clone, Copy)]
pub(super) struct BaseReach {
    pub neighbor_id: IsisNeighborId,
    pub metric: u32,
}

/// The base topology as the algorithm-0 SPF reads it under a metric
/// style: the neighbours each LSP lists, in an order that is each
/// one's place.
///
/// `wide` reads TLV 22 and `narrow` the old-style TLV 2, entry for
/// entry. `transition` and the two one-way styles read both, and a
/// router in `transition` lists each of its links twice, so the two are
/// one link and not two: the TLV 22 entries are the ones kept, each at
/// the lower of the two metrics (RFC 3787 section 5.2). Nothing says
/// which TLV 2 entry is which of several
/// parallel links to one neighbour, so the cheapest in one style is
/// taken for the cheapest in the other, and so on up. A neighbour only
/// TLV 2 lists follows the TLV 22 entries of the LSP that lists it.
///
/// The two entries for a link can be in different LSPs of the router, so
/// this reads every LSP of a router together.
pub(super) struct BaseTopology {
    reach: BTreeMap<IsisLspId, Vec<BaseReach>>,
}

impl BaseTopology {
    pub(super) fn read<'a>(style: MetricStyle, lsps: impl Iterator<Item = &'a IsisLsp>) -> Self {
        let mut routers: BTreeMap<IsisNeighborId, Vec<&IsisLsp>> = BTreeMap::new();
        for lsp in lsps {
            routers
                .entry(lsp.lsp_id.neighbor_id())
                .or_default()
                .push(lsp);
        }
        let mut reach = BTreeMap::new();
        for lsps in routers.values() {
            let mut lists: Vec<Vec<BaseReach>> = lsps
                .iter()
                .map(|lsp| {
                    if !style.uses_wide() {
                        return Vec::new();
                    }
                    ReachTopology::Base
                        .entries(lsp)
                        .map(|entry| BaseReach {
                            neighbor_id: entry.neighbor_id,
                            metric: entry.metric,
                        })
                        .collect()
                })
                .collect();
            if style.uses_narrow() {
                Self::read_narrow(lsps, &mut lists);
            }
            for (lsp, list) in lsps.iter().zip(lists) {
                reach.insert(lsp.lsp_id, list);
            }
        }
        Self { reach }
    }

    /// Take one router's TLV 2 entries into `lists`, which holds what
    /// each of its LSPs lists in TLV 22.
    fn read_narrow(lsps: &[&IsisLsp], lists: &mut [Vec<BaseReach>]) {
        // Where each neighbour's TLV 22 entries are, cheapest first.
        let mut wide: BTreeMap<IsisNeighborId, Vec<(usize, usize)>> = BTreeMap::new();
        for (nth, list) in lists.iter().enumerate() {
            for (position, entry) in list.iter().enumerate() {
                wide.entry(entry.neighbor_id)
                    .or_default()
                    .push((nth, position));
            }
        }
        for places in wide.values_mut() {
            places.sort_by_key(|(nth, position)| lists[*nth][*position].metric);
        }

        // Each neighbour's TLV 2 entries: the metric, and the LSP it is in.
        let mut narrow: BTreeMap<IsisNeighborId, Vec<(u32, usize)>> = BTreeMap::new();
        for (nth, lsp) in lsps.iter().enumerate() {
            for tlv in &lsp.tlvs {
                let IsisTlv::IsReach(tlv) = tlv else {
                    continue;
                };
                for entry in &tlv.entries {
                    narrow
                        .entry(entry.neighbor_id)
                        .or_default()
                        .push((u32::from(entry.metric), nth));
                }
            }
        }

        for (neighbor_id, mut entries) in narrow {
            match wide.get(&neighbor_id) {
                Some(places) => {
                    entries.sort_by_key(|(metric, _)| *metric);
                    for ((nth, position), (metric, _)) in places.iter().zip(entries) {
                        let entry = &mut lists[*nth][*position];
                        // A reserved TLV 22 cost withdraws this direction
                        // from SPF even when TLV 2 still names it.
                        if entry.metric < MAX_LINK_METRIC {
                            entry.metric = entry.metric.min(metric);
                        }
                    }
                }
                None => {
                    for (metric, nth) in entries {
                        lists[nth].push(BaseReach {
                            neighbor_id,
                            metric,
                        });
                    }
                }
            }
        }
    }

    /// The neighbours one LSP lists, in order.
    pub(super) fn entries(&self, lsp_id: &IsisLspId) -> &[BaseReach] {
        self.reach.get(lsp_id).map_or(&[], Vec::as_slice)
    }

    /// One LSP's entries, as the pairing with an interface reads them.
    /// To the algorithm-0 SPF a link is its neighbour and its metric, so
    /// these carry no attributes: two parallel links of one metric are
    /// the same edge whichever interface each takes.
    fn own_entries(&self, lsp_id: &IsisLspId) -> impl Iterator<Item = OwnEntry> {
        self.entries(lsp_id)
            .iter()
            .enumerate()
            .map(|(position, entry)| OwnEntry {
                key: (*lsp_id, position),
                neighbor_id: entry.neighbor_id,
                metric: entry.metric,
                attrs: None,
            })
    }
}

/// One of this router's own reach entries, as the pairing with an
/// interface reads it.
struct OwnEntry {
    /// The LSP that lists it and its place among that LSP's entries.
    key: (IsisLspId, usize),
    neighbor_id: IsisNeighborId,
    metric: u32,
    /// The link attributes it advertises, where they are what tells two
    /// links apart: a Flexible Algorithm prunes by them. `None` for the
    /// algorithm-0 topology, which reads a metric and nothing else.
    attrs: Option<LinkAttrs>,
}

/// This router's own reach entries in a topology, each paired with the
/// interface that produced it, keyed by fragment and position among the
/// fragment's entries. The interface is the edge's forwarding identity —
/// the link_id the rib-builder turns into the outgoing interface — and
/// parallel links to one neighbour share its neighbour ID, so the
/// neighbour alone cannot say which interface an entry is: keyed by it,
/// SPF's cheaper parallel link installed the expensive one, and a
/// Flex-Algorithm's surviving link its pruned twin. Each entry takes an
/// unused interface adjacent to its neighbour, preferring the one whose
/// metric and current attributes are what the entry advertises; parallel
/// links that differ therefore pair exactly, and identical ones still get
/// one interface each. The exact pairs are made first: a link whose SIDs
/// take more than one entry has more entries than interfaces, and what is
/// left of them must not take the interface of another link. `link_metric`
/// is the metric this router advertises for a link in the topology, `None`
/// for a link that is not in it.
///
/// An entry no interface takes is one whose adjacency is gone since the
/// LSP was built, and the graphs leave it out: the first hops of SPF are
/// this router's adjacencies as they are (ISO 10589 Annex C.2.4, Step 0
/// pre-loads TENT from the adjacency database), not as the LSP last
/// listed them. SPF runs as soon as an adjacency is lost, and the LSP is
/// rebuilt after `lsp-gen-interval`. In between, a path through the lost
/// neighbour was the shortest, it had no interface to leave by, and the
/// routes behind it were gone until the LSP was rebuilt, though another
/// way to them was up.
fn own_entry_interfaces(
    own: impl Iterator<Item = OwnEntry>,
    links: &IsisLinks,
    am: &AffinityMap,
    level: Level,
    link_metric: impl Fn(&IsisLink) -> Option<u32>,
) -> BTreeMap<(IsisLspId, usize), u32> {
    let mut used = BTreeSet::new();
    let mut out = BTreeMap::new();
    let own: Vec<OwnEntry> = own.collect();
    for (exact, entry) in own
        .iter()
        .map(|entry| (true, entry))
        .chain(own.iter().map(|entry| (false, entry)))
    {
        if out.contains_key(&entry.key) {
            continue;
        }
        let candidates: Vec<(u32, &IsisLink)> = links
            .iter()
            .filter(|(ifindex, link)| {
                !used.contains(*ifindex)
                    && link_metric(link).is_some()
                    && link
                        .state
                        .adj
                        .get(&level)
                        .as_ref()
                        .is_some_and(|(adj, _)| *adj == entry.neighbor_id)
            })
            .map(|(ifindex, link)| (*ifindex, link))
            .collect();
        let chosen = candidates
            .iter()
            .find(|(_, link)| {
                link_metric(link) == Some(entry.metric)
                    && entry
                        .attrs
                        .as_ref()
                        .is_none_or(|advertised| own_link_attrs(link, am) == *advertised)
            })
            .or(candidates.first().filter(|_| !exact))
            .map(|(ifindex, _)| *ifindex);
        if let Some(ifindex) = chosen {
            used.insert(ifindex);
            out.insert(entry.key, ifindex);
        }
    }
    out
}

/// The attributes this router advertises for one of its links — the ASLA
/// `build_link_asla` builds — in the form the reader returns them.
fn own_link_attrs(link: &IsisLink, am: &AffinityMap) -> LinkAttrs {
    let affinity = local_link_affinity(&link.config.affinity, am);
    LinkAttrs {
        affinity: (!affinity.words.is_empty()).then_some(affinity),
        loss: link.te_metric_effective().loss,
    }
}

/// Whether an LSP's router is in a Flexible Algorithm's graph (RFC 9350
/// §5.2): ours always — SPF is only computed for algorithms we
/// participate in — and a pseudonode always, its real router being gated
/// on its own; any other only when it lists the algorithm in its
/// SR-Algorithm sub-TLV and, for the graph of MT 2, is in MT 2.
fn flex_algo_node_included(
    lsa: &Lsa,
    topology: ReachTopology,
    membership: &BTreeMap<IsisSysId, BTreeSet<MtId>>,
    peer_algos: &BTreeMap<IsisSysId, BTreeSet<u8>>,
    algo: u8,
) -> bool {
    let sys_id = lsa.lsp.lsp_id.sys_id();
    lsa.originated
        || lsa.lsp.lsp_id.is_pseudo()
        || (peer_algos.get(&sys_id).is_some_and(|s| s.contains(&algo))
            && (topology == ReachTopology::Base
                || membership
                    .get(&sys_id)
                    .is_some_and(|set| set.contains(&MtId::Ipv6Unicast))))
}

/// One edge a Flexible Algorithm's graph leaves out, and why.
#[derive(Debug, Clone, PartialEq)]
pub struct PrunedEdge {
    pub from: IsisNeighborId,
    pub to: IsisNeighborId,
    pub why: Pruned,
}

/// Every edge [`graph_flex_algo`] prunes for `constraints` — the same
/// walk over the same routers, the same attributes, the same rules — so
/// `show` can say which links an algorithm left out and why.
pub(super) fn flex_algo_pruned_edges(
    lsdb: &Lsdb,
    topology: ReachTopology,
    membership: &BTreeMap<IsisSysId, BTreeSet<MtId>>,
    peer_algos: &BTreeMap<IsisSysId, BTreeSet<u8>>,
    algo: u8,
    constraints: &FadConstraints,
) -> Vec<PrunedEdge> {
    let mut out = Vec::new();
    for (_, lsa) in lsdb.live() {
        if !flex_algo_node_included(lsa, topology, membership, peer_algos, algo) {
            continue;
        }
        let from = lsa.lsp.lsp_id.neighbor_id();
        for entry in topology.flex_algo_entries(&lsa.lsp) {
            if lsdb.live_get(&entry.neighbor_id.into()).is_none() {
                continue;
            }
            if let Some(why) = link_prune_reason(&advertised_link_attrs(entry), constraints) {
                out.push(PrunedEdge {
                    from,
                    to: entry.neighbor_id,
                    why,
                });
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use isis_packet::neigh::IsisSubTlv as NeighSubTlv;
    use isis_packet::{
        IsisLsp, IsisSubAsla, IsisSubLinkLoss, IsisTlvExtIsReach, IsisTlvIsReach,
        IsisTlvIsReachEntry, IsisTlvMtIsReach, MultiTopologyId,
    };

    use super::*;
    use crate::isis::flex_algo::LinkAttrs;

    fn sys(n: u8) -> IsisSysId {
        IsisSysId {
            id: [0, 0, 0, 0, 0, n],
        }
    }

    fn lossy_edge(to: u8, loss: u32) -> IsisTlvExtIsReachEntry {
        IsisTlvExtIsReachEntry {
            neighbor_id: IsisNeighborId::from_sys_id(&sys(to), 0),
            metric: 10,
            subs: vec![NeighSubTlv::Asla(IsisSubAsla {
                l_flag: false,
                sabm: vec![0x10],
                udabm: vec![],
                subs: vec![NeighSubTlv::LinkLoss(IsisSubLinkLoss {
                    anomalous: false,
                    loss,
                })],
            })],
        }
    }

    fn lsa(from: u8, originated: bool, entries: Vec<IsisTlvExtIsReachEntry>) -> (IsisLspId, Lsa) {
        let lsp = IsisLsp {
            lsp_id: IsisLspId::new(sys(from), 0, 0),
            hold_time: 1200,
            tlvs: vec![IsisTlv::ExtIsReach(IsisTlvExtIsReach { entries })],
            ..Default::default()
        };
        let mut lsa = Lsa::new(lsp);
        lsa.originated = originated;
        (lsa.lsp.lsp_id, lsa)
    }

    /// Two parallel point-to-point links to one neighbour share its
    /// neighbour ID. Each must be judged by its own advertisement — here
    /// 0 % and 10 % against a 5 % maximum — for our own LSP as for a
    /// peer's: pruning the clean one too would give this router a topology
    /// every other router lacks.
    #[test]
    fn parallel_links_are_pruned_each_by_its_own_loss() {
        let max = 1_666_667; // 5 %
        let clean = lossy_edge(2, 0);
        let lossy = lossy_edge(2, 3_333_333); // 10 %
        assert_eq!(
            advertised_link_attrs(&lossy),
            LinkAttrs {
                affinity: None,
                loss: Some(3_333_333),
            }
        );
        let constraints = FadConstraints {
            max_link_loss: Some(max),
            ..Default::default()
        };
        for own in [true, false] {
            let mut lsdb = Lsdb::default();
            let (id, a) = lsa(1, own, vec![clean.clone(), lossy.clone()]);
            lsdb.map.insert(id, a);
            let (id, b) = lsa(2, false, vec![lossy_edge(1, 0)]);
            lsdb.map.insert(id, b);
            let peer_algos = BTreeMap::from([
                (sys(1), BTreeSet::from([128])),
                (sys(2), BTreeSet::from([128])),
            ]);
            let pruned = flex_algo_pruned_edges(
                &lsdb,
                ReachTopology::Base,
                &BTreeMap::new(),
                &peer_algos,
                128,
                &constraints,
            );
            assert_eq!(
                pruned,
                vec![PrunedEdge {
                    from: IsisNeighborId::from_sys_id(&sys(1), 0),
                    to: IsisNeighborId::from_sys_id(&sys(2), 0),
                    why: Pruned::LinkLoss {
                        loss: 3_333_333,
                        max
                    },
                }],
                "own: {own}"
            );
        }
    }

    /// What an algorithm leaves out is told of the LSPs that have lifetime
    /// left, as its graph is built of them: an LSP without is not read,
    /// and a link to a router whose LSP is without is no link.
    #[test]
    fn an_lsp_with_no_lifetime_left_has_no_pruned_link() {
        let max = 1_666_667; // 5 %
        let constraints = FadConstraints {
            max_link_loss: Some(max),
            ..Default::default()
        };
        let peer_algos = BTreeMap::from([
            (sys(1), BTreeSet::from([128])),
            (sys(2), BTreeSet::from([128])),
        ]);
        let database = |run_out: u8| {
            let mut lsdb = Lsdb::default();
            let (id, a) = lsa(1, false, vec![lossy_edge(2, 3_333_333)]); // 10 %
            lsdb.map.insert(id, a);
            let (id, b) = lsa(2, false, vec![lossy_edge(1, 0)]);
            lsdb.map.insert(id, b);
            if let Some(lsa) = lsdb.map.get_mut(&IsisLspId::new(sys(run_out), 0, 0)) {
                lsa.lsp.hold_time = 0;
            }
            lsdb
        };
        let pruned = |lsdb: &Lsdb| {
            flex_algo_pruned_edges(
                lsdb,
                ReachTopology::Base,
                &BTreeMap::new(),
                &peer_algos,
                128,
                &constraints,
            )
        };

        assert_eq!(pruned(&database(0)).len(), 1, "both have lifetime left");
        assert_eq!(pruned(&database(1)), vec![], "the LSP that lists the link");
        assert_eq!(pruned(&database(2)), vec![], "the LSP of its far end");
    }

    /// The one reader of an LSP's wide neighbour entries. The base
    /// topology's are every TLV 22's, in the order the LSP has them;
    /// MT 2's are the TLV 222s of that topology alone. The old-style
    /// TLV 2 is in neither: what the metric style reads is
    /// `BaseTopology`.
    #[test]
    fn a_topology_reads_its_own_reach_tlvs_in_order() {
        fn edge(to: u8, metric: u32) -> IsisTlvExtIsReachEntry {
            IsisTlvExtIsReachEntry {
                neighbor_id: IsisNeighborId::from_sys_id(&sys(to), 0),
                metric,
                subs: Vec::new(),
            }
        }
        fn mt(id: u16, entries: Vec<IsisTlvExtIsReachEntry>) -> IsisTlv {
            IsisTlv::MtIsReach(IsisTlvMtIsReach {
                mt: MultiTopologyId::from(id),
                entries,
            })
        }
        fn read(topology: ReachTopology, lsp: &IsisLsp) -> Vec<(u8, u32)> {
            topology
                .entries(lsp)
                .map(|e| (e.neighbor_id.sys_id().id[5], e.metric))
                .collect()
        }

        let lsp = IsisLsp {
            lsp_id: IsisLspId::new(sys(1), 0, 0),
            hold_time: 1200,
            tlvs: vec![
                IsisTlv::ExtIsReach(IsisTlvExtIsReach {
                    entries: vec![edge(2, 10), edge(3, 20)],
                }),
                mt(2, vec![edge(4, 30)]),
                IsisTlv::IsReach(IsisTlvIsReach {
                    virtual_flag: 0,
                    entries: vec![IsisTlvIsReachEntry::new(
                        IsisNeighborId::from_sys_id(&sys(5), 0),
                        40,
                    )],
                }),
                mt(3, vec![edge(6, 50)]),
                // A second TLV 22, with a second link to the first neighbour.
                IsisTlv::ExtIsReach(IsisTlvExtIsReach {
                    entries: vec![edge(2, 60)],
                }),
                mt(2, vec![edge(7, 70)]),
            ],
            ..Default::default()
        };

        assert_eq!(
            read(ReachTopology::Base, &lsp),
            vec![(2, 10), (3, 20), (2, 60)]
        );
        assert_eq!(read(ReachTopology::Mt2, &lsp), vec![(4, 30), (7, 70)]);

        let empty = IsisLsp::default();
        assert_eq!(read(ReachTopology::Base, &empty), vec![]);
        assert_eq!(read(ReachTopology::Mt2, &empty), vec![]);
    }

    fn wide(entries: &[(u8, u32)]) -> IsisTlv {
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

    fn narrow(entries: &[(u8, u8)]) -> IsisTlv {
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

    fn fragment(from: u8, fragment: u8, tlvs: Vec<IsisTlv>) -> IsisLsp {
        IsisLsp {
            lsp_id: IsisLspId::new(sys(from), 0, fragment),
            hold_time: 1200,
            tlvs,
            ..Default::default()
        }
    }

    /// What `style` reads each of `lsps` as listing: (neighbour, metric).
    fn base(style: MetricStyle, lsps: &[IsisLsp]) -> Vec<Vec<(u8, u32)>> {
        let topology = BaseTopology::read(style, lsps.iter());
        lsps.iter()
            .map(|lsp| {
                topology
                    .entries(&lsp.lsp_id)
                    .iter()
                    .map(|e| (e.neighbor_id.sys_id().id[5], e.metric))
                    .collect()
            })
            .collect()
    }

    /// `wide` reads an LSP's neighbours from TLV 22 and `narrow` from the
    /// old-style TLV 2. `transition` reads both, and a neighbour listed
    /// in both is one link, not two: two would be two equal-cost paths
    /// where there is one, and a link TI-LFA could not protect, its twin
    /// being left in the graph. The one-way styles read as `transition`
    /// does, whichever style they send.
    #[test]
    fn the_metric_style_says_which_tlvs_neighbours_are_read_from() {
        let lsps = [fragment(
            1,
            0,
            vec![wide(&[(2, 10), (3, 20)]), narrow(&[(2, 10), (4, 30)])],
        )];
        assert_eq!(base(MetricStyle::Wide, &lsps), vec![vec![(2, 10), (3, 20)]]);
        assert_eq!(
            base(MetricStyle::Narrow, &lsps),
            vec![vec![(2, 10), (4, 30)]]
        );
        for style in [
            MetricStyle::Transition,
            MetricStyle::NarrowTransition,
            MetricStyle::WideTransition,
        ] {
            assert_eq!(
                base(style, &lsps),
                vec![vec![(2, 10), (3, 20), (4, 30)]],
                "{style}"
            );
        }
    }

    /// RFC 3787 section 5.2: where the two styles disagree on a link, it
    /// costs the lower of the two. The two entries need not be in one LSP
    /// of the router, and another router's say nothing of this one's.
    #[test]
    fn in_transition_a_link_costs_the_lower_of_its_two_metrics() {
        let style = MetricStyle::Transition;
        // A wide metric the old-style TLV has no room for.
        let lsps = [fragment(1, 0, vec![wide(&[(2, 100)]), narrow(&[(2, 63)])])];
        assert_eq!(base(style, &lsps), vec![vec![(2, 63)]]);
        // The wide one is the lower.
        let lsps = [fragment(1, 0, vec![wide(&[(2, 10)]), narrow(&[(2, 20)])])];
        assert_eq!(base(style, &lsps), vec![vec![(2, 10)]]);
        // One entry in each of two LSPs of the router.
        let lsps = [
            fragment(1, 0, vec![wide(&[(2, 100)])]),
            fragment(1, 1, vec![narrow(&[(2, 63)])]),
        ];
        assert_eq!(base(style, &lsps), vec![vec![(2, 63)], vec![]]);
        // Another router's link to the same neighbour.
        let lsps = [
            fragment(1, 0, vec![wide(&[(3, 100)])]),
            fragment(5, 0, vec![narrow(&[(3, 5)])]),
        ];
        assert_eq!(base(style, &lsps), vec![vec![(3, 100)], vec![(3, 5)]]);
    }

    /// Nothing says which TLV 2 entry is which of several parallel links
    /// to a neighbour: the cheapest in one style is the cheapest in the
    /// other. Each TLV 22 entry keeps its place, which is what pairs one
    /// of our own with its interface.
    #[test]
    fn in_transition_parallel_links_pair_cheapest_with_cheapest() {
        let style = MetricStyle::Transition;
        let lsps = [fragment(
            1,
            0,
            vec![wide(&[(2, 100), (2, 10)]), narrow(&[(2, 10), (2, 63)])],
        )];
        assert_eq!(base(style, &lsps), vec![vec![(2, 63), (2, 10)]]);
        // Fewer old-style entries than links: the dearest keep their own.
        let lsps = [fragment(
            1,
            0,
            vec![wide(&[(2, 10), (2, 20)]), narrow(&[(2, 5)])],
        )];
        assert_eq!(base(style, &lsps), vec![vec![(2, 5), (2, 20)]]);
        // More: a link TLV 22 does not list is not made up.
        let lsps = [fragment(
            1,
            0,
            vec![wide(&[(2, 10)]), narrow(&[(2, 10), (2, 20)])],
        )];
        assert_eq!(base(style, &lsps), vec![vec![(2, 10)]]);
    }

    fn v4(prefix: &str, metric: u32, sid: Option<u32>) -> IsisTlvExtIpReachEntry {
        use isis_packet::prefix::IsisSubTlv;
        use isis_packet::{Algo, IsisSubPrefixSid, PrefixSidFlags};
        let prefix: ipnet::Ipv4Net = prefix.parse().unwrap();
        let subs: Vec<IsisSubTlv> = sid
            .map(|index| {
                IsisSubTlv::PrefixSid(IsisSubPrefixSid {
                    flags: PrefixSidFlags::new(),
                    algo: Algo::Spf,
                    sid: SidLabelValue::Index(index),
                })
            })
            .into_iter()
            .collect();
        IsisTlvExtIpReachEntry {
            metric,
            flags: Ipv4ControlInfo::new()
                .with_prefixlen(prefix.prefix_len() as usize)
                .with_sub_tlv(!subs.is_empty()),
            prefix,
            subs,
        }
    }

    fn old(prefix: &str, metric: u8, external: bool) -> IsisTlvIpReachEntry {
        let mut entry = IsisTlvIpReachEntry::new(prefix.parse().unwrap(), metric);
        entry.external = external;
        entry
    }

    fn v4_lsp(
        wide: Vec<IsisTlvExtIpReachEntry>,
        internal: Vec<IsisTlvIpReachEntry>,
        external: Vec<IsisTlvIpReachEntry>,
    ) -> IsisLsp {
        use isis_packet::{IsisTlvExtIpReach, IsisTlvIpExtReach, IsisTlvIpIntReach};
        fragment(
            1,
            0,
            vec![
                IsisTlv::ExtIpReach(IsisTlvExtIpReach { entries: wide }),
                IsisTlv::IpIntReach(IsisTlvIpIntReach { entries: internal }),
                IsisTlv::IpExtReach(IsisTlvIpExtReach { entries: external }),
            ],
        )
    }

    /// What `style` reads `lsp` as advertising: (prefix, metric, external
    /// metric type, has a Prefix-SID).
    fn prefixes(style: MetricStyle, lsp: &IsisLsp) -> Vec<(String, u32, bool, bool)> {
        reach_v4(style, std::iter::once(lsp))
            .iter()
            .map(|reach| {
                (
                    reach.prefix.to_string(),
                    reach.metric,
                    reach.external,
                    reach.prefix_sid().is_some(),
                )
            })
            .collect()
    }

    /// `wide` reads a router's IPv4 prefixes from TLV 135 and `narrow`
    /// from the old-style TLVs 128 and 130; `transition` and the one-way
    /// styles read both, a prefix listed in both once. An external
    /// metric is one in 64..=127 (RFC 3787 section 5).
    #[test]
    fn the_metric_style_says_which_tlvs_ipv4_prefixes_are_read_from() {
        let lsp = v4_lsp(
            vec![v4("10.0.0.1/32", 10, Some(1))],
            vec![old("10.0.0.1/32", 10, false), old("10.0.1.0/24", 20, false)],
            vec![old("10.0.2.0/24", 5, true), old("10.0.3.0/24", 7, false)],
        );
        let row = |prefix: &str, metric, external, sid| (prefix.to_string(), metric, external, sid);
        assert_eq!(
            prefixes(MetricStyle::Wide, &lsp),
            vec![row("10.0.0.1/32", 10, false, true)]
        );
        assert_eq!(
            prefixes(MetricStyle::Narrow, &lsp),
            vec![
                row("10.0.0.1/32", 10, false, false),
                row("10.0.1.0/24", 20, false, false),
                row("10.0.2.0/24", 69, true, false),
                row("10.0.3.0/24", 7, false, false),
            ]
        );
        for style in [
            MetricStyle::Transition,
            MetricStyle::NarrowTransition,
            MetricStyle::WideTransition,
        ] {
            assert_eq!(
                prefixes(style, &lsp),
                vec![
                    row("10.0.0.1/32", 10, false, true),
                    row("10.0.1.0/24", 20, false, false),
                    row("10.0.2.0/24", 69, true, false),
                    row("10.0.3.0/24", 7, false, false),
                ],
                "{style}"
            );
        }
    }

    /// Where the two styles disagree on a prefix it costs the lower of
    /// the two, and the TLV 135 entry is the one kept: taking the
    /// old-style one for the route would cost the prefix its Prefix-SID.
    /// An external metric is never the lower one, whatever it says.
    #[test]
    fn in_transition_a_prefix_costs_the_lower_metric_and_keeps_its_sid() {
        let style = MetricStyle::Transition;
        let row = |metric, external, sid| vec![("10.0.0.1/32".to_string(), metric, external, sid)];
        let lsp = v4_lsp(
            vec![v4("10.0.0.1/32", 100, Some(1))],
            vec![old("10.0.0.1/32", 63, false)],
            vec![],
        );
        assert_eq!(prefixes(style, &lsp), row(63, false, true));
        let lsp = v4_lsp(
            vec![v4("10.0.0.1/32", 10, Some(1))],
            vec![old("10.0.0.1/32", 20, false)],
            vec![],
        );
        assert_eq!(prefixes(style, &lsp), row(10, false, true));
        let lsp = v4_lsp(
            vec![v4("10.0.0.1/32", 100, Some(1))],
            vec![],
            vec![old("10.0.0.1/32", 1, true)],
        );
        assert_eq!(prefixes(style, &lsp), row(100, false, true));
    }

    /// RFC 5302 section 3.3: an external metric in TLV 128 is a
    /// combination a router must ignore. A mask that is no prefix length
    /// names no route either.
    #[test]
    fn an_old_style_entry_that_names_no_route_is_not_read() {
        let mut holes = old("10.0.4.0/24", 10, false);
        holes.mask = "255.0.255.0".parse().unwrap();
        let lsp = v4_lsp(
            vec![],
            vec![
                old("10.0.1.0/24", 20, true),
                holes,
                old("10.0.2.0/24", 30, false),
            ],
            vec![],
        );
        assert_eq!(
            prefixes(MetricStyle::Narrow, &lsp),
            vec![("10.0.2.0/24".to_string(), 30, false, false)]
        );
    }
}

#[cfg(test)]
pub(in crate::isis) mod two_way_tests {
    //! The two-way connectivity check, in each of the three graphs: a
    //! link from one system to another is in the graph only when the
    //! second reports a link back to the first.
    use isis_packet::neigh::IsisSubTlv as NeighSubTlv;
    use isis_packet::{
        IsisSubAsla, IsisSubLinkLoss, IsisTlvExtIsReach, IsisTlvIsReach, IsisTlvIsReachEntry,
        IsisTlvMtIsReach, MultiTopologyId,
    };

    use super::*;
    use crate::isis::inst::Isis;
    use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;

    pub(super) const STYLES: [MetricStyle; 5] = [
        MetricStyle::Wide,
        MetricStyle::Narrow,
        MetricStyle::Transition,
        MetricStyle::NarrowTransition,
        MetricStyle::WideTransition,
    ];

    /// A system in these tests: the last octet of its system ID and its
    /// pseudonode ID. `(0, 0)` is this router, `(9, 1)` a LAN of router 9.
    pub(in crate::isis) type Node = (u8, u8);

    pub(in crate::isis) fn id(node: Node) -> IsisNeighborId {
        let sys = IsisSysId {
            id: [0, 0, 0, 0, 0, node.0],
        };
        IsisNeighborId::from_sys_id(&sys, node.1)
    }

    pub(in crate::isis) fn wide(to: &[Node]) -> IsisTlv {
        IsisTlv::ExtIsReach(IsisTlvExtIsReach {
            entries: to.iter().map(|to| wide_entry(*to, Vec::new())).collect(),
        })
    }

    fn wide_entry(to: Node, subs: Vec<NeighSubTlv>) -> IsisTlvExtIsReachEntry {
        IsisTlvExtIsReachEntry {
            neighbor_id: id(to),
            metric: 10,
            subs,
        }
    }

    fn narrow(to: &[Node]) -> IsisTlv {
        IsisTlv::IsReach(IsisTlvIsReach {
            virtual_flag: 0,
            entries: to
                .iter()
                .map(|to| IsisTlvIsReachEntry::new(id(*to), 10))
                .collect(),
        })
    }

    /// The neighbours `to` as a router on `style` lists them.
    pub(super) fn listed(style: MetricStyle, to: &[Node]) -> Vec<IsisTlv> {
        let mut tlvs = Vec::new();
        if style.sends_wide() {
            tlvs.push(wide(to));
        }
        if style.sends_narrow() {
            tlvs.push(narrow(to));
        }
        tlvs
    }

    pub(super) fn mt2(to: &[Node]) -> IsisTlv {
        IsisTlv::MtIsReach(IsisTlvMtIsReach {
            mt: MultiTopologyId::from(MtId::Ipv6Unicast.wire_id()),
            entries: to.iter().map(|to| wide_entry(*to, Vec::new())).collect(),
        })
    }

    /// An entry whose link loses `loss`, as a Flexible Algorithm reads it.
    fn lossy(to: Node, loss: u32) -> IsisTlv {
        let asla = NeighSubTlv::Asla(IsisSubAsla {
            l_flag: false,
            sabm: vec![0x10],
            udabm: vec![],
            subs: vec![NeighSubTlv::LinkLoss(IsisSubLinkLoss {
                anomalous: false,
                loss,
            })],
        });
        IsisTlv::ExtIsReach(IsisTlvExtIsReach {
            entries: vec![wide_entry(to, vec![asla])],
        })
    }

    /// This router on `style`, with a database of `lsps`: the system,
    /// the fragment, what it lists. Every other router of them is in the
    /// IPv6 topology and in algorithm 128, but for those of `outside`.
    /// This router is in neither map, as in the daemon: what it is in is
    /// its configuration, and its own LSP is not read back into them.
    pub(in crate::isis) fn isis(
        style: MetricStyle,
        lsps: Vec<(Node, u8, Vec<IsisTlv>)>,
        outside: &[u8],
    ) -> Isis {
        let mut isis = fresh_isis();
        isis.config.metric_style = Some(style);
        assert_eq!(
            IsisNeighborId::from_sys_id(&isis.config.net.sys_id(), 0),
            id((0, 0))
        );
        for (node, fragment, tlvs) in lsps {
            let lsp = IsisLsp {
                lsp_id: IsisLspId::from_neighbor_id(id(node), fragment),
                hold_time: 1200,
                tlvs,
                ..Default::default()
            };
            let mut lsa = Lsa::new(lsp);
            lsa.originated = node == (0, 0);
            isis.lsdb
                .get_mut(&Level::L2)
                .map
                .insert(lsa.lsp.lsp_id, lsa);
            if node.1 == 0 && node != US && !outside.contains(&node.0) {
                let sys_id = id(node).sys_id();
                isis.mt_membership
                    .get_mut(&Level::L2)
                    .insert(sys_id, BTreeSet::from([MtId::Ipv6Unicast]));
                isis.peer_algos
                    .get_mut(&Level::L2)
                    .insert(sys_id, BTreeSet::from([128]));
            }
        }
        adjacencies(&mut isis);
        isis
    }

    /// A link of this router, in the base topology and in the IPv6 one,
    /// with its level-2 adjacency up to `to`: a router, or the
    /// pseudonode of a LAN.
    fn adjacent_link(ifindex: u32, to: IsisNeighborId) -> IsisLink {
        let (ptx, prx) = tokio::sync::mpsc::unbounded_channel();
        Box::leak(Box::new(prx));
        let mut link = IsisLink {
            ifindex,
            ptx,
            _read_task: crate::context::Task::spawn(async {}),
            flags: netlink_packet_route::link::LinkFlags::empty(),
            circuit_id: 0,
            config: crate::isis::link::LinkConfig::default(),
            state: crate::isis::link::LinkState::default(),
            timer: crate::isis::link::LinkTimer::default(),
        };
        link.config.enable.v6 = true;
        *link.state.adj.get_mut(&Level::L2) = Some((to, None));
        link
    }

    /// The adjacencies this router's own LSPs list: a link for each of
    /// its entries, in the topology that lists a neighbour the most
    /// times. An entry of ours is a path only while the adjacency it
    /// was built from is up.
    pub(in crate::isis) fn adjacencies(isis: &mut Isis) {
        let mut wanted: BTreeMap<IsisNeighborId, usize> = BTreeMap::new();
        let count = |kind: u8, to: IsisNeighborId, per: &mut BTreeMap<_, usize>| {
            *per.entry((kind, to)).or_default() += 1;
        };
        let mut per: BTreeMap<(u8, IsisNeighborId), usize> = BTreeMap::new();
        for lsa in isis.lsdb.get(&Level::L2).map.values() {
            if !lsa.originated || lsa.lsp.lsp_id.is_pseudo() {
                continue;
            }
            for tlv in &lsa.lsp.tlvs {
                match tlv {
                    IsisTlv::ExtIsReach(reach) => reach
                        .entries
                        .iter()
                        .for_each(|e| count(0, e.neighbor_id, &mut per)),
                    IsisTlv::IsReach(reach) => reach
                        .entries
                        .iter()
                        .for_each(|e| count(1, e.neighbor_id, &mut per)),
                    IsisTlv::MtIsReach(reach) => reach
                        .entries
                        .iter()
                        .for_each(|e| count(2, e.neighbor_id, &mut per)),
                    _ => {}
                }
            }
        }
        for ((_, to), n) in per {
            let most = wanted.entry(to).or_default();
            *most = (*most).max(n);
        }
        let mut ifindex = 100;
        for (to, n) in wanted {
            for _ in 0..n {
                isis.links.insert(ifindex, adjacent_link(ifindex, to));
                ifindex += 1;
            }
        }
    }

    /// The graph's links, each from the system that reports it.
    pub(super) fn links(isis: &Isis, graph: &spf::Graph) -> BTreeSet<(Node, Node)> {
        let map = isis.lsp_map.get(&Level::L2);
        let node = |vertex: usize| {
            let id = map.resolve_neighbor(vertex).expect("a vertex of the map");
            (id.sys_id().id[5], id.pseudo_id())
        };
        graph
            .values()
            .flat_map(|vertex| vertex.olinks.iter())
            .map(|link| (node(link.from), node(link.to)))
            .collect()
    }

    /// A link's other end holds the same link as an incoming one: the
    /// reverse SPF, which TI-LFA's Q space is, walks those.
    fn incoming_mirror_outgoing(graph: &spf::Graph) {
        let pairs = |incoming: bool| -> Vec<(usize, usize, u32)> {
            let mut all: Vec<_> = graph
                .values()
                .flat_map(|v| if incoming { &v.ilinks } else { &v.olinks })
                .map(|link| (link.from, link.to, link.cost))
                .collect();
            all.sort();
            all
        };
        assert_eq!(pairs(true), pairs(false));
    }

    pub(in crate::isis) const US: Node = (0, 0);

    /// Router 9 and this router report each other: the link is in the
    /// graph, both ways. Router 8 this router reports, and it reports
    /// nobody — its end of the adjacency is not up, or its LSP is of
    /// before the adjacency: that link is no path to it or through it.
    /// Router 7 reports this router, which does not report it.
    ///
    /// None of the three was looked at: every link a router reported was
    /// a link, and a route went out over an adjacency the far end did
    /// not have.
    #[tokio::test]
    async fn a_link_is_in_the_graph_when_both_ends_report_it() {
        for style in STYLES {
            let mut isis = isis(
                style,
                vec![
                    (US, 0, listed(style, &[(9, 0), (8, 0)])),
                    ((9, 0), 0, listed(style, &[US])),
                    ((8, 0), 0, listed(style, &[])),
                    ((7, 0), 0, listed(style, &[US])),
                ],
                &[],
            );
            let (graph, _, _) = graph(&mut isis.top(), Level::L2);
            assert_eq!(
                links(&isis, &graph),
                BTreeSet::from([(US, (9, 0)), ((9, 0), US)]),
                "{style}"
            );
            incoming_mirror_outgoing(&graph);
        }
    }

    /// A LAN is a system of its own, and the check is the same between
    /// a router and the LAN's pseudonode: the router lists the LAN, the
    /// LAN lists the router. Router 8 lists the LAN and is not a member
    /// the DIS lists; router 7 is listed and has left.
    #[tokio::test]
    async fn a_router_and_its_lan_report_each_other() {
        let lan: Node = (9, 1);
        for style in STYLES {
            let mut isis = isis(
                style,
                vec![
                    (US, 0, listed(style, &[lan])),
                    ((9, 0), 0, listed(style, &[lan])),
                    ((8, 0), 0, listed(style, &[lan])),
                    ((7, 0), 0, listed(style, &[])),
                    (lan, 0, listed(style, &[US, (9, 0), (7, 0)])),
                ],
                &[],
            );
            let (graph, _, _) = graph(&mut isis.top(), Level::L2);
            assert_eq!(
                links(&isis, &graph),
                BTreeSet::from([(US, lan), (lan, US), ((9, 0), lan), (lan, (9, 0))]),
                "{style}"
            );
            incoming_mirror_outgoing(&graph);
        }
    }

    /// What a router does not read, it has not been told. To a router on
    /// wide metrics a neighbour on narrow ones lists nobody, and the
    /// other way about: there is no link between the two, though each
    /// lists the other. One of them in transition reads the other.
    #[tokio::test]
    async fn a_link_reported_in_a_style_that_is_not_read_is_not_reported() {
        for (ours, theirs, link) in [
            (MetricStyle::Wide, MetricStyle::Narrow, false),
            (MetricStyle::Narrow, MetricStyle::Wide, false),
            (MetricStyle::Wide, MetricStyle::NarrowTransition, false),
            (MetricStyle::Narrow, MetricStyle::WideTransition, false),
            (MetricStyle::Transition, MetricStyle::Narrow, true),
            (MetricStyle::Transition, MetricStyle::Wide, true),
            (MetricStyle::Wide, MetricStyle::WideTransition, true),
            (MetricStyle::Narrow, MetricStyle::NarrowTransition, true),
        ] {
            let mut isis = isis(
                ours,
                vec![
                    (US, 0, listed(ours, &[(9, 0)])),
                    ((9, 0), 0, listed(theirs, &[US])),
                ],
                &[],
            );
            let (graph, _, _) = graph(&mut isis.top(), Level::L2);
            let expected = if link {
                BTreeSet::from([(US, (9, 0)), ((9, 0), US)])
            } else {
                BTreeSet::new()
            };
            assert_eq!(links(&isis, &graph), expected, "{ours} next to {theirs}");
        }
    }

    /// RFC 5120 section 6: "A reverse-connectivity check within SPF MUST
    /// follow the according MT to assure the bi-directional reachability
    /// within the same MT." Router 9 is in the IPv6 topology and lists
    /// this router in the base topology alone — the link between them
    /// carries no IPv6 at its end: the link is not in the IPv6 topology,
    /// though this router lists it there. Router 8 lists it there too.
    #[tokio::test]
    async fn the_ipv6_topology_checks_the_links_of_the_ipv6_topology() {
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, vec![wide(&[(9, 0), (8, 0)]), mt2(&[(9, 0), (8, 0)])]),
                ((9, 0), 0, vec![wide(&[US])]),
                ((8, 0), 0, vec![wide(&[US]), mt2(&[US])]),
            ],
            &[],
        );
        let (graph, _, _) = graph_mt2(&mut isis.top(), Level::L2);
        assert_eq!(
            links(&isis, &graph),
            BTreeSet::from([(US, (8, 0)), ((8, 0), US)])
        );
        incoming_mirror_outgoing(&graph);
    }

    /// A LAN's pseudonode lists its members once, for every topology
    /// (RFC 5120 section 3). A member is on the LAN in the IPv6 topology
    /// when it lists the LAN there: router 8 is in the topology, by
    /// another link, and not on this LAN in it.
    #[tokio::test]
    async fn a_lan_is_in_the_ipv6_topology_to_the_members_that_list_it_there() {
        let lan: Node = (9, 1);
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, vec![wide(&[lan]), mt2(&[lan])]),
                ((9, 0), 0, vec![wide(&[lan]), mt2(&[lan])]),
                ((8, 0), 0, vec![wide(&[lan])]),
                (lan, 0, vec![wide(&[US, (9, 0), (8, 0)])]),
            ],
            &[],
        );
        let (graph, _, _) = graph_mt2(&mut isis.top(), Level::L2);
        assert_eq!(
            links(&isis, &graph),
            BTreeSet::from([(US, lan), (lan, US), ((9, 0), lan), (lan, (9, 0))])
        );
        incoming_mirror_outgoing(&graph);
    }

    /// A router's links are those of all its LSP fragments. The IPv6
    /// topology kept those of the last fragment read: a router with a
    /// second fragment, of prefixes, had no link out in that topology,
    /// and with the check no link in.
    #[tokio::test]
    async fn the_ipv6_topology_reads_every_fragment_of_a_router() {
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, vec![mt2(&[(9, 0)])]),
                (US, 1, vec![]),
                ((9, 0), 0, vec![mt2(&[US])]),
                ((9, 0), 1, vec![mt2(&[(8, 0)])]),
                ((9, 0), 2, vec![]),
                ((8, 0), 0, vec![mt2(&[(9, 0)])]),
            ],
            &[],
        );
        let (graph, source, _) = graph_mt2(&mut isis.top(), Level::L2);
        assert_eq!(
            links(&isis, &graph),
            BTreeSet::from([
                (US, (9, 0)),
                ((9, 0), US),
                ((9, 0), (8, 0)),
                ((8, 0), (9, 0)),
            ])
        );
        assert!(source.is_some());
        incoming_mirror_outgoing(&graph);
    }

    fn loss(max: u32) -> FadConstraints {
        FadConstraints {
            max_link_loss: Some(max),
            ..Default::default()
        }
    }

    /// RFC 9350 section 13: "No specific two-way connectivity check is
    /// performed during the Flex-Algorithm path computation. The result
    /// of the existing Flex-Algorithm-agnostic, two-way connectivity
    /// check is used". A link the algorithm prunes one way — here by
    /// what this router's end of it loses — is still a link the other
    /// way, as it is to every other router of the algorithm: the far end
    /// reports it, pruned or not.
    #[tokio::test]
    async fn a_flexible_algorithm_uses_the_check_of_the_base_topology() {
        let five_percent = 1_666_667;
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, vec![lossy((9, 0), 3_333_334)]),
                ((9, 0), 0, vec![lossy(US, 0)]),
            ],
            &[],
        );
        let (graph, _, _) = graph_flex_algo(
            &mut isis.top(),
            Level::L2,
            ReachTopology::Base,
            128,
            &loss(five_percent),
        );
        assert_eq!(links(&isis, &graph), BTreeSet::from([((9, 0), US)]));
        incoming_mirror_outgoing(&graph);
    }

    /// And a link the far end does not report is in no algorithm's
    /// graph: router 8 lists nobody. Nor is a link to a router that is
    /// not in the algorithm, router 7, whatever it lists: it is pruned
    /// from the computation, and reports nothing to it.
    #[tokio::test]
    async fn a_flexible_algorithm_has_no_link_the_far_end_does_not_report() {
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, vec![wide(&[(9, 0), (8, 0), (7, 0)])]),
                ((9, 0), 0, vec![wide(&[US])]),
                ((8, 0), 0, vec![wide(&[])]),
                ((7, 0), 0, vec![wide(&[US])]),
            ],
            &[7],
        );
        let (graph, _, _) = graph_flex_algo(
            &mut isis.top(),
            Level::L2,
            ReachTopology::Base,
            128,
            &FadConstraints::default(),
        );
        assert_eq!(
            links(&isis, &graph),
            BTreeSet::from([(US, (9, 0)), ((9, 0), US)])
        );
        incoming_mirror_outgoing(&graph);
    }
}

#[cfg(test)]
#[path = "tests/reserved_link_metric.rs"]
mod reserved_link_metric;

#[cfg(test)]
mod lifetime_tests {
    //! The three graphs are built of the LSPs that have lifetime left
    //! (ISO 10589 7.2.5). An LSP with none is a purge, whatever TLVs it
    //! still has: a neighbour whose copy of an LSP runs out may send the
    //! whole LSP with no lifetime, and it is kept so for a minute.
    use super::two_way_tests::{Node, STYLES, US, id, isis, links, listed, mt2, wide};
    use super::*;
    use crate::isis::inst::Isis;

    /// The fragment arrives from a neighbour where its lifetime has run
    /// out: no lifetime, and everything it listed.
    fn run_out(isis: &mut Isis, node: Node, fragment: u8) {
        let key = IsisLspId::from_neighbor_id(id(node), fragment);
        let lsa = isis.lsdb.get_mut(&Level::L2).map.get_mut(&key);
        lsa.expect("an LSP of the database").lsp.hold_time = 0;
    }

    /// The links of the base topology, of the IPv6 topology and of
    /// algorithm 128, in that order.
    pub(super) fn links_of_each_graph(isis: &mut Isis) -> [BTreeSet<(Node, Node)>; 3] {
        let (base, _, _) = graph(&mut isis.top(), Level::L2);
        let base = links(isis, &base);
        let (ipv6, _, _) = graph_mt2(&mut isis.top(), Level::L2);
        let ipv6 = links(isis, &ipv6);
        let constraints = FadConstraints::default();
        let (algo, _, _) = graph_flex_algo(
            &mut isis.top(),
            Level::L2,
            ReachTopology::Base,
            128,
            &constraints,
        );
        let algo = links(isis, &algo);
        [base, ipv6, algo]
    }

    /// The neighbours `to`, in the base topology and in the IPv6 one.
    pub(super) fn both(to: &[Node]) -> Vec<IsisTlv> {
        vec![wide(to), mt2(to)]
    }

    pub(super) fn two_way(pairs: &[(Node, Node)]) -> BTreeSet<(Node, Node)> {
        pairs
            .iter()
            .flat_map(|(a, b)| [(*a, *b), (*b, *a)])
            .collect()
    }

    /// The same links in each of the three graphs.
    pub(super) fn in_each(links: BTreeSet<(Node, Node)>) -> [BTreeSet<(Node, Node)>; 3] {
        [links.clone(), links.clone(), links]
    }

    /// Router 8 is behind router 9, and router 9 lists it in its second
    /// fragment. That fragment arrives with no lifetime and router 8
    /// still in it: router 9 has no link to router 8, and nothing is
    /// routed through one.
    ///
    /// The fragment was read like any other, for the minute it is kept.
    #[tokio::test]
    async fn a_fragment_with_no_lifetime_left_lists_no_neighbour() {
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, both(&[(9, 0)])),
                ((9, 0), 0, both(&[US])),
                ((9, 0), 1, both(&[(8, 0)])),
                ((8, 0), 0, both(&[(9, 0)])),
            ],
            &[],
        );
        let whole = two_way(&[(US, (9, 0)), ((9, 0), (8, 0))]);
        assert_eq!(links_of_each_graph(&mut isis), in_each(whole));

        run_out(&mut isis, (9, 0), 1);

        let left = two_way(&[(US, (9, 0))]);
        assert_eq!(links_of_each_graph(&mut isis), in_each(left));
    }

    /// "If the LSP with LSP Number zero and remaining lifetime > 0, is
    /// not present for a particular system then the Decision Process
    /// shall not process any LSPs with non-zero LSP Number which may be
    /// stored for that system" (ISO 10589 7.2.5). Router 9's LSP number
    /// zero has no lifetime left, and its second fragment has, and lists
    /// this router and router 8: there is no link to router 9, and so
    /// none from it.
    ///
    /// A link to a router was a link when any LSP number zero of it was
    /// held, a purge too.
    #[tokio::test]
    async fn a_router_whose_lsp_number_zero_has_no_lifetime_left_has_no_link() {
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, both(&[(9, 0)])),
                ((9, 0), 0, both(&[US])),
                ((9, 0), 1, both(&[US, (8, 0)])),
                ((8, 0), 0, both(&[(9, 0)])),
            ],
            &[],
        );
        let whole = two_way(&[(US, (9, 0)), ((9, 0), (8, 0))]);
        assert_eq!(links_of_each_graph(&mut isis), in_each(whole));

        run_out(&mut isis, (9, 0), 0);

        assert_eq!(links_of_each_graph(&mut isis), in_each(BTreeSet::new()));
    }

    /// What FRR sends when an LSP runs out there: the only LSP of router
    /// 8, and that of the LAN of router 9, each with no lifetime and all
    /// it listed. In every metric style, nothing is left of either.
    #[tokio::test]
    async fn a_router_and_a_lan_whose_lsps_have_no_lifetime_left_are_in_no_graph() {
        let lan: Node = (9, 1);
        for style in STYLES {
            let mut isis = isis(
                style,
                vec![
                    (US, 0, listed(style, &[lan, (8, 0)])),
                    ((9, 0), 0, listed(style, &[lan])),
                    (lan, 0, listed(style, &[US, (9, 0)])),
                    ((8, 0), 0, listed(style, &[US])),
                ],
                &[],
            );
            let (whole, _, _) = graph(&mut isis.top(), Level::L2);
            assert_eq!(
                links(&isis, &whole),
                two_way(&[(US, lan), ((9, 0), lan), (US, (8, 0))]),
                "{style}"
            );

            run_out(&mut isis, lan, 0);
            run_out(&mut isis, (8, 0), 0);

            let (left, _, _) = graph(&mut isis.top(), Level::L2);
            assert_eq!(links(&isis, &left), BTreeSet::new(), "{style}");
        }
    }
}

#[cfg(test)]
mod own_adjacency_tests {
    //! The first hops of SPF are this router's adjacencies as they are,
    //! in each of the three graphs: an entry of our own LSP whose
    //! adjacency is gone since the LSP was built is no link.
    use super::lifetime_tests::{both, in_each, links_of_each_graph, two_way};
    use super::two_way_tests::{Node, US, id, isis};
    use super::*;
    use crate::isis::inst::Isis;

    /// The adjacency of the link our LSP pairs with `to` goes, as
    /// `nfsm::nbr_hold_timer_expire` takes it off a point-to-point link.
    fn lose_one(isis: &mut Isis, to: Node) {
        let link = isis
            .links
            .map
            .values_mut()
            .find(|link| link.state.adj.l2.is_some_and(|(adj, _)| adj == id(to)))
            .expect("a link with the adjacency");
        link.state.adj.l2 = None;
    }

    /// We list routers 9 and 8, which list us and each other. The
    /// adjacency to 9 is lost, and our LSP is not rebuilt yet: it still
    /// lists 9, and 9 still lists us. There is no link between us and 9
    /// in any graph, either way, and router 9 is reached through 8.
    #[tokio::test]
    async fn a_neighbour_whose_adjacency_is_gone_is_no_first_hop() {
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, both(&[(9, 0), (8, 0)])),
                ((9, 0), 0, both(&[US, (8, 0)])),
                ((8, 0), 0, both(&[US, (9, 0)])),
            ],
            &[],
        );
        let whole = two_way(&[(US, (9, 0)), (US, (8, 0)), ((9, 0), (8, 0))]);
        assert_eq!(links_of_each_graph(&mut isis), in_each(whole));

        lose_one(&mut isis, (9, 0));

        let left = two_way(&[(US, (8, 0)), ((9, 0), (8, 0))]);
        assert_eq!(links_of_each_graph(&mut isis), in_each(left));
    }

    /// Two parallel links to router 9, which our LSP lists twice. One
    /// adjacency is lost: the other is still a link to 9. The entry left
    /// out is the lost link's, by its metric, as the pairing goes.
    #[tokio::test]
    async fn a_parallel_link_left_keeps_the_neighbour() {
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, both(&[(9, 0), (9, 0)])),
                ((9, 0), 0, both(&[US, US])),
            ],
            &[],
        );
        let up = two_way(&[(US, (9, 0))]);
        assert_eq!(links_of_each_graph(&mut isis), in_each(up.clone()));

        lose_one(&mut isis, (9, 0));
        assert_eq!(links_of_each_graph(&mut isis), in_each(up));

        lose_one(&mut isis, (9, 0));
        assert_eq!(links_of_each_graph(&mut isis), in_each(BTreeSet::new()));
    }

    /// A LAN is the same: our LSP lists the pseudonode of the LAN, and
    /// the link's adjacency there is gone.
    #[tokio::test]
    async fn a_lan_whose_adjacency_is_gone_is_no_first_hop() {
        let lan: Node = (9, 1);
        let mut isis = isis(
            MetricStyle::Wide,
            vec![
                (US, 0, both(&[lan])),
                ((9, 0), 0, both(&[lan])),
                (lan, 0, vec![super::two_way_tests::wide(&[US, (9, 0)])]),
            ],
            &[],
        );
        let (base, _, _) = graph(&mut isis.top(), Level::L2);
        let before = super::two_way_tests::links(&isis, &base);
        assert!(before.contains(&(US, lan)), "{before:?}");

        lose_one(&mut isis, lan);

        let (base, _, _) = graph(&mut isis.top(), Level::L2);
        let after = super::two_way_tests::links(&isis, &base);
        assert!(!after.contains(&(US, lan)), "{after:?}");
        assert!(!after.contains(&(lan, US)), "{after:?}");
        assert!(after.contains(&((9, 0), lan)), "{after:?}");
    }
}

#[cfg(test)]
#[path = "tests/mt2_repair.rs"]
mod mt2_repair_tests;

#[cfg(test)]
#[path = "tests/overload.rs"]
mod overload_tests;
