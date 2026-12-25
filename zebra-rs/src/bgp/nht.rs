//! BGP-side Next-Hop Tracking cache.
//!
//! Deduplicates per-nexthop registrations against the RIB NHT service
//! ([`crate::rib::nht`]): one registration per distinct BGP next-hop,
//! with the set of dependent routes recorded so a `RibRx::NexthopUpdate`
//! can re-evaluate exactly the affected prefixes. The cached
//! `reachable` flag feeds the best-path gate via `BgpRib.nexthop_reachable`,
//! and the cached IGP `metric` the lowest-IGP-cost step via
//! `BgpRib.igp_metric`.
//!
//! Unicast paths can resolve through each other. Installed, one takes the
//! next hop of another away, or its own by way of the other; withdrawn, it
//! gives it back. Where the RIB's answer shows it, the path is left out
//! ([`resolves_through_itself`], for the next hop and for the gateways on
//! the way to it). It does not always show, so a path that keeps losing its
//! next hop also waits before it is a candidate again ([`super::damping`]).
//! Only a prefix that holds an address another path resolves by can have a
//! part in that ([`NexthopCache::supports`]); all others follow their next
//! hops at once.
//!
//! Scope: the global `Bgp` instance (it owns the `rib_rx` stream);
//! per-VRF tasks pass `None` and follow next-hops, and gate their paths,
//! by a state of their own ([`super::vrf::nht`]). Cache cleanup on route
//! withdrawal (untrack) is a follow-up — registrations persist for the life
//! of the process, bounded by the number of distinct next-hops seen.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use bgp_packet::{BgpAttr, BgpNexthop, EvpnPrefix, RouteDistinguisher};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use tokio::time::Instant;

use super::damping::Damping;
use crate::rib::nht::{NexthopResolution, NhtCovering, ResolvedNexthop};

/// A route that depends on a tracked next-hop — enough to locate its
/// candidates and re-run best-path on a resolution change.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum NhtDep {
    V4(Ipv4Net),
    V6(Ipv6Net),
    /// IPv4 / IPv6 Labeled-Unicast (SAFI 4) route in `shard.v4lu` /
    /// `v6lu`. The BGP next-hop is tracked so the FIB label-push entry
    /// re-installs (and best-path re-gates) when the next-hop's
    /// reachability or transport changes — like the VPN deps, but the
    /// route stays in the global table rather than a VRF.
    V4lu(Ipv4Net),
    V6lu(Ipv6Net),
    V4vpn(RouteDistinguisher, Ipv4Net),
    V6vpn(RouteDistinguisher, Ipv6Net),
    /// EVPN Type-5 (IP Prefix) route in `local_rib.evpn`. Like the
    /// VPN deps, the PE next-hop is tracked so the VRF import re-runs
    /// when the underlay resolves or reroutes. The `EvpnPrefix` is the
    /// RD-stripped key (its `IpPrefix` variant carries the v4/v6 net).
    Evpn(RouteDistinguisher, EvpnPrefix),
    /// SR Policy (SAFI 73) in `local_rib.sr_policy`. The policy endpoint
    /// is tracked so the SR-MPLS Binding-SID ILM (re)installs toward the
    /// resolved next-hop, or is torn down, when the endpoint's
    /// reachability or transport changes. Keyed by `<color, endpoint>`.
    SrPolicy {
        color: u32,
        endpoint: IpAddr,
    },
    /// MUP (SAFI 85) Direct Segment Discovery (DSD) route in
    /// `local_rib.mup`. A *received* DSD's next-hop is tracked so the
    /// per-VRF ST2→DSD encap install re-runs when the underlay resolves
    /// or reroutes: on a change the DSD is re-dispatched to importing
    /// VRFs with the freshly-resolved transport, so each ST2 whose
    /// Direct-segment id matches re-programs its endpoint encap. Keyed by
    /// the DSD's `(rd, MupPrefix)` like the VPN deps.
    Mup(RouteDistinguisher, bgp_packet::MupPrefix),
    /// MUP (SAFI 85) Type-1 ST route's GTP **endpoint** (gNB) in
    /// `local_rib.mup`. Unlike [`Self::Mup`] (which tracks the BGP next-hop),
    /// this tracks the ST1's `st1.endpoint` address so the `dataplane gtp`
    /// downlink `GTP4.E` encap re-resolves its outer v4 underlay when the gNB's
    /// reachability or route changes: on a change the ST1 is re-dispatched to
    /// importing VRFs with the freshly-resolved endpoint transport. Keyed by
    /// the ST1's `(rd, MupPrefix)`.
    MupEndpoint(RouteDistinguisher, bgp_packet::MupPrefix),
    /// The FIB entry of a unicast prefix whose next hop the family's
    /// `table-map` set ([`NexthopCache::track_mapped`]). Only the install
    /// uses that next hop, so a change of it re-runs the install; the
    /// Loc-RIB path keeps its own next hop, tracked by [`Self::V4`] /
    /// [`Self::V6`], and selection does not read this one.
    TableMap(IpNet),
}

/// What best-path reads off a tracked next-hop: whether it resolves, and
/// the IGP cost to it (the metric of the RIB route that resolves it, 0
/// while it does not resolve). Main hands it to the row
/// (`BgpRib::nexthop_reachable`, `BgpRib::igp_metric`) at ingest and on
/// every change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct NexthopState {
    pub reachable: bool,
    pub metric: u32,
}

impl NexthopState {
    /// The state of a path NHT does not track: reachable, at no cost
    /// (`BgpRib::new`'s defaults).
    pub const UNTRACKED: NexthopState = NexthopState {
        reachable: true,
        metric: 0,
    };
}

/// How a tracked next-hop's resolution changed, returned by
/// [`NexthopCache::update`]. Lets the caller react proportionally —
/// a full re-evaluation when what best-path reads changed, but only a
/// dataplane re-install on a transport-only reroute (no peer
/// re-advertisement).
#[derive(Debug, PartialEq, Eq)]
pub enum CacheChange {
    Unchanged,
    /// The reachability flipped, or the next-hop stays reachable at
    /// another IGP cost: best-path, advertisement and the dataplane all
    /// need re-evaluating.
    Selection(Vec<NhtDep>),
    Transport(Vec<NhtDep>),
    /// Reachability and IGP cost unchanged, but a move of the covering
    /// route flipped [`resolves_through_itself`] for `moved`: only those
    /// need a full re-evaluation. `rest` is the other deps whose transport
    /// moved too (a dataplane re-install, as for `Transport`).
    Gate {
        moved: Vec<NhtDep>,
        rest: Vec<NhtDep>,
    },
}

#[derive(Debug, Default)]
pub struct NhtCacheEntry {
    pub reachable: bool,
    /// The IGP cost to the next-hop from the last `RibRx::NexthopUpdate`
    /// (`NexthopResolution::metric`); 0 while pending or unreachable.
    pub metric: u32,
    /// Resolved transport egress(es) for this next-hop, from the last
    /// `RibRx::NexthopUpdate`. Consumed by the VPN dataplane install to
    /// build the `{service-label, transport-labels}` stack. Empty while
    /// a registration is pending or the next-hop is unreachable.
    pub nexthops: Vec<ResolvedNexthop>,
    /// The egress the RIB attaches a plain route to while a TI-LFA repair
    /// is promoted ([`NexthopResolution::shortest`]), from the last update.
    pub shortest: Option<ResolvedNexthop>,
    /// The route the next-hop resolved through, from the last update.
    pub covering: Option<NhtCovering>,
    /// The gateways on the way ([`NexthopResolution::via`]), from the last
    /// update by which it resolved: while it does not, they still tell
    /// which prefixes may have a part in that.
    pub via: Via,
    pub deps: BTreeSet<NhtDep>,
}

/// Whether a unicast path for `dep`'s prefix P with next hop `nh` would
/// take `nh`'s resolution away once installed (RFC 4271 §9.1.2): P holds
/// `nh`, P would be `nh`'s longest match, and no route of another
/// protocol resolves `nh` there (a labeled BGP route at P is replaced by
/// the install). The RIB does not let a BGP route cover its own next hop
/// (`rib::nht`), so it would report `nh` unreachable, the path would
/// leave, `nh` would resolve again, and the path would come back. A
/// route more specific than P keeps resolving `nh`, and so does an IGP,
/// static, connected or kernel route at P itself.
pub fn resolves_through_itself(dep: &NhtDep, nh: IpAddr, covering: Option<&NhtCovering>) -> bool {
    let prefix_len = match (dep, nh) {
        (NhtDep::V4(p), IpAddr::V4(a)) if p.contains(&a) => p.prefix_len(),
        (NhtDep::V6(p), IpAddr::V6(a)) if p.contains(&a) => p.prefix_len(),
        _ => return false,
    };
    covering.is_some_and(|c| match prefix_len.cmp(&c.prefix.prefix_len()) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Equal => !c.underlay,
        std::cmp::Ordering::Less => false,
    })
}

/// The gateways on the way to a next hop, with the route that covers each.
type Via = BTreeMap<IpAddr, NhtCovering>;

/// The unicast deps of `deps` whose prefix holds `nh`: the only ones
/// [`resolves_through_itself`] can be true for, or that [`own_igp`] has an
/// egress for. Two lookups per prefix length, whatever the size of `deps`.
fn deps_holding(deps: &BTreeSet<NhtDep>, nh: IpAddr) -> impl Iterator<Item = NhtDep> + '_ {
    let bits = match nh {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    (0..=bits)
        .filter_map(move |len| match nh {
            IpAddr::V4(a) => Ipv4Net::new(a, len).ok().map(|p| {
                let p = p.trunc();
                [NhtDep::V4(p), NhtDep::TableMap(p.into())]
            }),
            IpAddr::V6(a) => Ipv6Net::new(a, len).ok().map(|p| {
                let p = p.trunc();
                [NhtDep::V6(p), NhtDep::TableMap(p.into())]
            }),
        })
        .flatten()
        .filter(move |dep| deps.contains(dep))
}

/// The deps of `deps` [`gated`] can be true for: those that hold `nh` or a
/// gateway of one of `vias`.
fn deps_gateable<const N: usize>(
    deps: &BTreeSet<NhtDep>,
    nh: IpAddr,
    vias: [&Via; N],
) -> BTreeSet<NhtDep> {
    let gateways = vias.into_iter().flat_map(|via| via.keys().copied());
    let held: BTreeSet<IpAddr> = gateways.chain([nh]).collect();
    held.into_iter()
        .flat_map(|addr| deps_holding(deps, addr))
        .collect()
}

/// The egress the RIB attaches a path of `dep` to in place of the
/// resolution ([`NhtCovering::igp_for`]).
fn own_igp(dep: &NhtDep, covering: Option<&NhtCovering>) -> Option<(IpAddr, u32)> {
    let prefix = match dep {
        NhtDep::V4(p) => IpNet::V4(*p),
        NhtDep::V6(p) => IpNet::V6(*p),
        NhtDep::TableMap(p) => *p,
        _ => return None,
    };
    covering?.igp_for(prefix)
}

/// Whether the self-resolution gate holds `dep` off `nh` under
/// `covering`: neither `nh` nor a gateway on the way (`via`) may go by the
/// path of `dep`. `gate` is false while BGP installs nothing.
fn gated(gate: bool, nh: IpAddr, dep: &NhtDep, covering: Option<&NhtCovering>, via: &Via) -> bool {
    gate && (resolves_through_itself(dep, nh, covering)
        || via
            .iter()
            .any(|(gw, c)| resolves_through_itself(dep, *gw, Some(c))))
}

/// The prefix a plain route of `dep` is installed at in the global table,
/// where it can resolve next hops.
fn unicast(dep: &NhtDep) -> Option<IpNet> {
    match dep {
        NhtDep::V4(p) => Some(IpNet::V4(*p)),
        NhtDep::V6(p) => Some(IpNet::V6(*p)),
        _ => None,
    }
}

impl NhtCacheEntry {
    /// What best-path reads off the next hop for `dep`: reachable, and
    /// not through `dep` itself, at the cached IGP cost.
    fn state_for(&self, gate: bool, nh: IpAddr, dep: &NhtDep) -> NexthopState {
        NexthopState {
            reachable: self.reachable && !gated(gate, nh, dep, self.covering.as_ref(), &self.via),
            metric: self.metric,
        }
    }
}

/// Per-instance BGP next-hop cache. Entries are keyed `(vrf_id, address)`
/// — the table the RIB registration named (0 = global) — because the same
/// address may be tracked in several tables with independent resolutions
/// (a gNB inside an interwork VRF, overlapping slice address spaces).
/// Every pre-existing user tracks in the global table and passes `0`; only
/// the MUP ST1 endpoint path resolves a table (`mup_endpoint_table`).
#[derive(Debug, Default)]
pub struct NexthopCache {
    pub entries: BTreeMap<(u32, IpAddr), NhtCacheEntry>,
    /// Interwork-segment prefixes → kernel table, mirrored from the MUP
    /// segment catalog by `Bgp::push_mup_segment_catalog`. Consulted by
    /// [`Self::mup_endpoint_table`] to pick the registration table for
    /// `NhtDep::MupEndpoint` deps — kept on the cache itself so the
    /// track/untrack helpers resolve it without threading the catalog
    /// through every `BgpTop`.
    mup_interwork: Vec<(ipnet::IpNet, u32)>,
    /// Deps whose rows went into the Loc-RIB pending on a next hop the
    /// cache had already resolved ([`Self::track_restated`]): the next
    /// hop brings no RIB answer to re-evaluate them, so the event loop
    /// does it ([`Self::take_restated`]).
    restated: Vec<(IpAddr, NhtDep)>,
    /// The next hop a `table-map` set for the FIB entry of a prefix, where
    /// it is not the one the path came with ([`Self::track_mapped`]).
    mapped: BTreeMap<IpNet, IpAddr>,
    /// `no-fib-install`: `RibClient::send` drops BGP's forwarding
    /// installs, so no path can take its next hop's resolution away; the
    /// self-resolution gate is off, the reachability check still applies.
    install_suppressed: bool,
    /// The gateways in [`NhtCacheEntry::via`] of the global table, with how
    /// many next hops that a path uses go by each.
    gateways: BTreeMap<IpAddr, usize>,
    /// The paths, by prefix and next hop, that lost their next hop lately
    /// and whose prefix [`Self::supports`] others.
    damping: Damping<(IpNet, IpAddr)>,
}

impl NexthopCache {
    /// Record that `dep` uses `nh` in table `vrf_id`. Returns
    /// `(needs_register, reachable_now)`: `needs_register` is true on the
    /// first sighting of `(vrf_id, nh)` (the caller registers it with the
    /// RIB), and `reachable_now` is the current cached reachability for
    /// `dep` ([`Self::state_for`]; `false` while a fresh registration is
    /// pending — register-then-gate).
    pub fn track(&mut self, vrf_id: u32, nh: IpAddr, dep: NhtDep) -> (bool, bool) {
        use std::collections::btree_map::Entry;
        let waits = self.waits(vrf_id, nh, &dep);
        match self.entries.entry((vrf_id, nh)) {
            Entry::Occupied(mut e) => {
                let reachable = e
                    .get()
                    .state_for(!self.install_suppressed, nh, &dep)
                    .reachable;
                // Kept by `release_dep` until now.
                let unused = e.get().deps.is_empty();
                e.get_mut().deps.insert(dep);
                if unused && vrf_id == 0 {
                    let via = e.get().via.clone();
                    self.hold_gateways(&via);
                }
                (false, reachable && !waits)
            }
            Entry::Vacant(v) => {
                let mut deps = BTreeSet::new();
                deps.insert(dep);
                v.insert(NhtCacheEntry {
                    reachable: false,
                    metric: 0,
                    nexthops: Vec::new(),
                    shortest: None,
                    covering: None,
                    via: Via::new(),
                    deps,
                });
                (true, false)
            }
        }
    }

    /// Apply a resolution update, refreshing the stored reachability +
    /// resolved transport. Classifies the change so the caller can react
    /// proportionally:
    /// - [`CacheChange::Selection`] — the gate flipped, or the IGP cost
    ///   to a reachable next-hop moved; best-path, peer advertisement and
    ///   the dataplane all need re-evaluation.
    /// - [`CacheChange::Transport`] — still reachable, but the resolved
    ///   egress/labels changed (an IGP reroute of the PE). Best-path is
    ///   unchanged, so only the fully-resolved VPN FIB entry needs
    ///   re-installing — no peer re-advertisement (which for VPNv4 isn't
    ///   deduped and would flood PEs). When only the IGP route under a BGP
    ///   one moved ([`NhtCovering::igp`]), just the path of that prefix.
    /// - [`CacheChange::Unchanged`] — nothing moved; a no-op.
    pub fn update(
        &mut self,
        vrf_id: u32,
        nh: IpAddr,
        resolution: &NexthopResolution,
    ) -> CacheChange {
        let Some(e) = self.entries.get(&(vrf_id, nh)) else {
            return CacheChange::Unchanged;
        };
        let (reachable, covering) = (e.reachable, e.covering);
        // Kept while `nh` does not resolve.
        let moved = resolution.reachable && e.via != resolution.via;
        let via = if moved {
            resolution.via.clone()
        } else {
            e.via.clone()
        };
        let old_via = self.replace_via(vrf_id, nh, via);
        let change = self.apply(vrf_id, nh, resolution, &old_via);
        if reachable {
            self.note_losses(vrf_id, nh, covering, &old_via);
        }
        change
    }

    /// [`Self::update`], but for the gateways, which were `old_via`.
    fn apply(
        &mut self,
        vrf_id: u32,
        nh: IpAddr,
        resolution: &NexthopResolution,
        old_via: &Via,
    ) -> CacheChange {
        match self.entries.get_mut(&(vrf_id, nh)) {
            Some(e) => {
                let gate = !self.install_suppressed;
                let metric = Self::metric_of(resolution);
                let reachability_flipped = e.reachable != resolution.reachable;
                let metric_changed = e.metric != metric;
                let transport_changed =
                    e.nexthops != resolution.nexthops || e.shortest != resolution.shortest;
                let covering = std::mem::replace(&mut e.covering, resolution.covering);
                e.reachable = resolution.reachable;
                e.metric = metric;
                e.nexthops = resolution.nexthops.clone();
                e.shortest = resolution.shortest.clone();
                if reachability_flipped || metric_changed {
                    return CacheChange::Selection(e.deps.iter().cloned().collect());
                }
                // What a covering route says is for the deps that hold `nh`,
                // or a gateway on the way: the gate, and the IGP egress the
                // path of the covering prefix is installed on, which moves
                // under an unchanged resolution.
                let (mut moved, mut rest) = (Vec::new(), Vec::new());
                if covering != e.covering || *old_via != e.via {
                    for dep in deps_gateable(&e.deps, nh, [old_via, &e.via]) {
                        let (old, new) = (covering.as_ref(), e.covering.as_ref());
                        if gated(gate, nh, &dep, old, old_via) != gated(gate, nh, &dep, new, &e.via)
                        {
                            moved.push(dep);
                        } else if own_igp(&dep, old) != own_igp(&dep, new) {
                            rest.push(dep);
                        }
                    }
                }
                if transport_changed {
                    rest = e
                        .deps
                        .iter()
                        .filter(|d| !moved.contains(d))
                        .cloned()
                        .collect();
                }
                if !moved.is_empty() {
                    CacheChange::Gate { moved, rest }
                } else if !rest.is_empty() {
                    CacheChange::Transport(rest)
                } else {
                    CacheChange::Unchanged
                }
            }
            None => CacheChange::Unchanged,
        }
    }

    /// Set the gateways on the way to `nh`, and return the old ones.
    fn replace_via(&mut self, vrf_id: u32, nh: IpAddr, via: Via) -> Via {
        let Some(e) = self.entries.get_mut(&(vrf_id, nh)) else {
            return via;
        };
        let old = std::mem::replace(&mut e.via, via);
        if vrf_id == 0 && !e.deps.is_empty() && old != e.via {
            let new = e.via.clone();
            self.hold_gateways(&new);
            self.release_gateways(&old);
        }
        old
    }

    fn hold_gateways(&mut self, via: &Via) {
        for &gw in via.keys() {
            *self.gateways.entry(gw).or_default() += 1;
        }
    }

    fn release_gateways(&mut self, via: &Via) {
        for gw in via.keys() {
            if let Some(count) = self.gateways.get_mut(gw) {
                *count -= 1;
                if *count == 0 {
                    self.gateways.remove(gw);
                }
            }
        }
    }

    /// Whether `prefix` holds an address that a path resolves by, a next
    /// hop or a gateway on the way to one: only then does it matter to a
    /// next hop whether `prefix` is installed. A next hop no path uses any
    /// more ([`Self::release_dep`]) does not count.
    fn supports(&self, prefix: IpNet) -> bool {
        let (first, last) = (prefix.network(), prefix.broadcast());
        // A default route resolves no next hop.
        prefix.prefix_len() != 0
            && (self
                .entries
                .range((0, first)..=(0, last))
                .any(|(_, e)| !e.deps.is_empty())
                || self.gateways.range(first..=last).next().is_some())
    }

    /// `nh` resolved, by `covering` and `via`, and was updated: count it for
    /// the paths that were candidates and are none any more.
    fn note_losses(&mut self, vrf_id: u32, nh: IpAddr, covering: Option<NhtCovering>, via: &Via) {
        // Only what BGP installs in the global table can be in a loop.
        if vrf_id != 0 || self.install_suppressed {
            return;
        }
        let Some(e) = self.entries.get(&(vrf_id, nh)) else {
            return;
        };
        let was_in = |dep: &NhtDep| !gated(true, nh, dep, covering.as_ref(), via);
        let out: Vec<NhtDep> = if e.reachable {
            let gateable = deps_gateable(&e.deps, nh, [&e.via]).into_iter();
            gateable
                .filter(|dep| gated(true, nh, dep, e.covering.as_ref(), &e.via) && was_in(dep))
                .collect()
        } else {
            e.deps.iter().filter(|dep| was_in(dep)).cloned().collect()
        };
        for prefix in out.iter().filter_map(unicast) {
            // An IPv4 path with an IPv6 next hop here tracks an SRv6 SID,
            // which is not gated ([`Self::state_for_attr`]).
            let same_family = prefix.addr().is_ipv4() == nh.is_ipv4();
            if same_family && self.supports(prefix) {
                self.damping.lost((prefix, nh));
            }
        }
    }

    /// Whether the path of `dep` through `nh` has to wait before it is a
    /// candidate again.
    fn waits(&self, vrf_id: u32, nh: IpAddr, dep: &NhtDep) -> bool {
        vrf_id == 0 && unicast(dep).is_some_and(|prefix| self.damping.waits(&(prefix, nh)))
    }

    /// When to call [`Self::end_waits`], if a path waits.
    pub fn next_wait(&self) -> Option<Instant> {
        self.damping.next_turn()
    }

    /// End the wait of paths whose time has come. They are queued for a
    /// re-evaluation ([`Self::take_restated`]).
    pub fn end_waits(&mut self) {
        let ended = self.damping.end_waits();
        self.restate(ended);
    }

    fn restate(&mut self, paths: Vec<(IpNet, IpAddr)>) {
        self.restated.extend(paths.into_iter().map(|(prefix, nh)| {
            let dep = match prefix {
                IpNet::V4(p) => NhtDep::V4(p),
                IpNet::V6(p) => NhtDep::V6(p),
            };
            (nh, dep)
        }));
    }

    /// `dep` has no path through `nh` any more.
    fn forget_losses(&mut self, vrf_id: u32, nh: IpAddr, dep: &NhtDep) {
        if vrf_id == 0
            && let Some(prefix) = unicast(dep)
        {
            self.damping.forget(&(prefix, nh));
        }
    }

    /// The IGP cost a resolution gives: its metric while it resolves, 0
    /// when it does not (an unreachable path loses at the gate, ahead of
    /// the cost, so the value only has to be stable).
    fn metric_of(resolution: &NexthopResolution) -> u32 {
        if resolution.reachable {
            resolution.metric
        } else {
            0
        }
    }

    /// What best-path reads off `nh` in table `vrf_id` now. An untracked
    /// `nh` reads as pending: unreachable, at no cost.
    pub fn state(&self, vrf_id: u32, nh: IpAddr) -> NexthopState {
        self.entries
            .get(&(vrf_id, nh))
            .map(|e| NexthopState {
                reachable: e.reachable,
                metric: e.metric,
            })
            .unwrap_or_default()
    }

    /// What best-path reads off `nh` in table `vrf_id` for the path of
    /// `dep`: [`Self::state`], unreachable when the path would resolve
    /// `nh` through its own prefix ([`resolves_through_itself`]), and while
    /// it has to wait.
    pub fn state_for(&self, vrf_id: u32, nh: IpAddr, dep: &NhtDep) -> NexthopState {
        let mut state = self
            .entries
            .get(&(vrf_id, nh))
            .map(|e| e.state_for(!self.install_suppressed, nh, dep))
            .unwrap_or_default();
        state.reachable = state.reachable && !self.waits(vrf_id, nh, dep);
        state
    }

    /// [`Self::state_for`] for a path with `attr`. A path that tracks an
    /// SRv6 SID in place of its next hop ([`nht_target`]) keeps
    /// [`Self::state`]: the gate is for plain unicast next hops.
    pub fn state_for_attr(
        &self,
        vrf_id: u32,
        nh: IpAddr,
        dep: &NhtDep,
        attr: &BgpAttr,
    ) -> NexthopState {
        if attr.srv6_l3_sid().is_some() {
            self.state(vrf_id, nh)
        } else {
            self.state_for(vrf_id, nh, dep)
        }
    }

    /// Follow `no-fib-install`. Returns, per next hop, the deps whose
    /// state the change moves: they need a re-evaluation. Those that waited
    /// are queued for one: with nothing installed there is no loop.
    pub fn set_install_suppressed(&mut self, on: bool) -> Vec<(u32, IpAddr, Vec<NhtDep>)> {
        if self.install_suppressed == on {
            return Vec::new();
        }
        self.install_suppressed = on;
        let waited = self.damping.clear();
        self.restate(waited);
        self.entries
            .iter()
            .filter(|(_, e)| e.reachable)
            .filter_map(|(&(vrf_id, nh), e)| {
                let deps: Vec<NhtDep> = deps_gateable(&e.deps, nh, [&e.via])
                    .into_iter()
                    .filter(|d| gated(true, nh, d, e.covering.as_ref(), &e.via))
                    .collect();
                (!deps.is_empty()).then_some((vrf_id, nh, deps))
            })
            .collect()
    }

    /// [`Self::track`] in the global table, for a row that went into the
    /// Loc-RIB pending rather than with `nh`'s state: the next hop its
    /// inbound policy set. When the cache already has a state for `nh`
    /// other than pending, `dep` is queued for a re-evaluation with it;
    /// a first sighting waits for the RIB's answer, as at ingest.
    /// Returns `needs_register`.
    pub fn track_restated(&mut self, nh: IpAddr, dep: NhtDep) -> bool {
        let (needs_register, _) = self.track(0, nh, dep.clone());
        if !needs_register && self.state(0, nh) != NexthopState::default() {
            self.restated.push((nh, dep));
        }
        needs_register
    }

    /// [`Self::track`] in the global table, for a path the Loc-RIB took
    /// with the state `stamped`, when `dep` is not tracked under `nh` any
    /// more. With a shard pool main tracks a next hop when it dispatches
    /// an UPDATE, and releases one when a worker reports a path gone with
    /// no other path of the prefix using it: another UPDATE for the
    /// prefix, with the same next hop, can be on its way to the worker
    /// then, and the release takes the tracking its path needs. Its delta
    /// comes after the release; this tracks the next hop again, and
    /// queues `dep` for a re-evaluation when the state moved meanwhile
    /// (a RIB answer that found no dep to re-evaluate). A first
    /// registration (the release unregistered it) waits for the RIB's
    /// answer. Returns `needs_register`; nothing when `dep` is tracked.
    pub fn retrack(&mut self, nh: IpAddr, dep: NhtDep, stamped: NexthopState) -> bool {
        if self
            .entries
            .get(&(0, nh))
            .is_some_and(|e| e.deps.contains(&dep))
        {
            return false;
        }
        let (needs_register, _) = self.track(0, nh, dep.clone());
        if !needs_register && self.state_for(0, nh, &dep) != stamped {
            self.restated.push((nh, dep));
        }
        needs_register
    }

    /// The deps [`Self::track_restated`] queued, by next hop.
    pub fn take_restated(&mut self) -> BTreeMap<IpAddr, Vec<NhtDep>> {
        let mut by_nh: BTreeMap<IpAddr, Vec<NhtDep>> = BTreeMap::new();
        for (nh, dep) in self.restated.drain(..) {
            let deps = by_nh.entry(nh).or_default();
            if !deps.contains(&dep) {
                deps.push(dep);
            }
        }
        by_nh
    }

    /// Drop `dep`'s interest in `nh` and keep the entry, and with it the
    /// RIB registration and the state, even with no dep left: for a next
    /// hop a route was received with and inbound policy kept out of
    /// use. A policy that denies a neighbor's whole table would
    /// otherwise register and unregister the next hop once per prefix.
    /// The entry goes with the next [`Self::untrack`] that leaves it
    /// without deps.
    pub fn release_dep(&mut self, vrf_id: u32, nh: IpAddr, dep: &NhtDep) {
        self.forget_losses(vrf_id, nh, dep);
        if let Some(e) = self.entries.get_mut(&(vrf_id, nh))
            && e.deps.remove(dep)
            && e.deps.is_empty()
            && vrf_id == 0
        {
            let via = e.via.clone();
            self.release_gateways(&via);
        }
    }

    /// Drop `dep`'s interest in `nh` (a withdrawal). Returns `true` when
    /// that was the last dep for `nh` — the entry is removed and the
    /// caller should send `Message::NexthopUnregister` so the RIB drops
    /// its watcher. Callers must only untrack a next-hop no surviving
    /// route still uses (a `NhtDep` can be tracked under several
    /// next-hops via multiple paths). A no-op for an untracked `nh`.
    pub fn untrack(&mut self, vrf_id: u32, nh: IpAddr, dep: &NhtDep) -> bool {
        self.release_dep(vrf_id, nh, dep);
        let unused = self
            .entries
            .get(&(vrf_id, nh))
            .is_some_and(|e| e.deps.is_empty());
        if unused {
            self.entries.remove(&(vrf_id, nh));
        }
        unused
    }

    /// Follow the next hop a `table-map` sets for the FIB entry of
    /// `prefix`: `nh` from now on, or none (the map leaves the path its own
    /// next hop, denies it, or is gone, or there is no path). Runs with
    /// every install, so what is tracked is what the FIB was last given.
    /// Returns the next hop to register with the RIB and the one to
    /// unregister.
    pub fn track_mapped(
        &mut self,
        prefix: IpNet,
        nh: Option<IpAddr>,
    ) -> (Option<IpAddr>, Option<IpAddr>) {
        let old = self.mapped.get(&prefix).copied();
        if old == nh {
            return (None, None);
        }
        match nh {
            Some(nh) => self.mapped.insert(prefix, nh),
            None => self.mapped.remove(&prefix),
        };
        let dep = NhtDep::TableMap(prefix);
        let unregister = old.filter(|old| self.untrack(0, *old, &dep));
        let register = nh.filter(|nh| self.track(0, *nh, dep.clone()).0);
        (register, unregister)
    }

    /// The resolved transport egress(es) for `nh` in table `vrf_id` — what
    /// the VPN dataplane install pushes the service label over. Empty slice
    /// when the entry isn't tracked or hasn't resolved yet.
    pub fn transport_for(&self, vrf_id: u32, nh: IpAddr) -> &[ResolvedNexthop] {
        self.entries
            .get(&(vrf_id, nh))
            .map(|e| e.nexthops.as_slice())
            .unwrap_or(&[])
    }

    /// Replace the interwork-prefix view ([`Self::mup_endpoint_table`]'s
    /// input). Called by `Bgp::push_mup_segment_catalog` whenever the MUP
    /// segment catalog changes.
    pub fn set_mup_interwork(&mut self, interwork: Vec<(ipnet::IpNet, u32)>) {
        self.mup_interwork = interwork;
    }

    /// The table a MUP ST1 GTP endpoint (gNB) resolves in: the most-specific
    /// interwork-segment prefix containing it, else the global table — the
    /// design's downlink rule (endpoint ∈ ISD prefix → that segment's VRF).
    pub fn mup_endpoint_table(&self, endpoint: &IpAddr) -> u32 {
        self.mup_interwork
            .iter()
            .filter(|(p, _)| p.contains(endpoint))
            .max_by_key(|(p, _)| p.prefix_len())
            .map(|(_, table)| *table)
            .unwrap_or(0)
    }

    /// `MupEndpoint` registrations whose table no longer matches the
    /// interwork view — computed after [`Self::set_mup_interwork`] so the
    /// caller can migrate them (untrack the old key, retrack + register
    /// under the new one). Each move is `(old_vrf, new_vrf, endpoint,
    /// the MupEndpoint deps to carry over)`; non-endpoint deps sharing the
    /// entry stay where they are.
    pub fn mup_endpoint_moves(&self) -> Vec<(u32, u32, IpAddr, Vec<NhtDep>)> {
        let mut moves = Vec::new();
        for ((vrf_id, nh), entry) in &self.entries {
            let deps: Vec<NhtDep> = entry
                .deps
                .iter()
                .filter(|d| matches!(d, NhtDep::MupEndpoint(..)))
                .cloned()
                .collect();
            if deps.is_empty() {
                continue;
            }
            let want = self.mup_endpoint_table(nh);
            if want != *vrf_id {
                moves.push((*vrf_id, want, *nh, deps));
            }
        }
        moves
    }
}

/// The IPv4/IPv6 address of a BGP attribute's next-hop, for tracking.
/// `None` when the attribute carries no next-hop.
pub fn bgp_nexthop_ip(attr: &BgpAttr) -> Option<IpAddr> {
    match attr.nexthop.as_ref()? {
        BgpNexthop::Ipv4(a) => Some(IpAddr::V4(*a)),
        BgpNexthop::Ipv6(a) => Some(IpAddr::V6(*a)),
        BgpNexthop::Vpnv4(v) => Some(v.nhop),
        BgpNexthop::Vpnv6(v) => Some(IpAddr::V6(v.nhop)),
        BgpNexthop::Evpn(ip) => Some(*ip),
    }
}

/// The address a route's reachability and transport should track. For an
/// SRv6 L3VPN route this is the **End.DT46 service SID** (resolved via its
/// locator), not the egress PE's next-hop loopback: the SID is the actual
/// forwarding dependency, so the route follows the locator's reachability
/// — including a Mirror SID egress-protection redirect, and surviving a
/// node failure that withdraws the loopback but whose locator the PLR
/// retains. Everything else (SR-MPLS VPN, plain unicast) keeps tracking
/// the BGP next-hop. All of a route's NHT sites — register, transport
/// lookup, re-eval, untrack — must agree, so they all call this.
///
/// A SID ignored on receipt (RFC 9252 §7) is not tracked: the FIB does not
/// use it either.
///
/// Known limitation: for a split End.DT4 + End.DT6 pair this tracks the
/// FIRST SID regardless of the destination family the FIB steers into
/// (`srv6_l3_sid_for_dest` there). Both SIDs of one route come from the
/// same PE's locator in practice, so reachability is equivalent; making
/// this family-aware would require threading the family through every
/// register/untrack site in lockstep (a mismatch desyncs the NHT
/// refcounts), which is not worth it for a same-locator distinction.
pub fn nht_target(attr: &BgpAttr) -> Option<IpAddr> {
    if let Some((sid, _behavior)) = attr.srv6_l3_sid() {
        return Some(IpAddr::V6(sid));
    }
    bgp_nexthop_ip(attr)
}

/// [`nht_target`] of a stored row, or `None` for a row that is never
/// tracked: one carrying `enhe_egress` (an RFC 8950 path, or a v6
/// link-local pinned to its interface) installs on that interface and
/// registers nothing. Sites that match stored rows against a tracked
/// address use this, so such a row neither flips on a `NexthopUpdate`
/// nor holds or releases another path's registration.
pub fn nht_tracked_target(rib: &super::route::BgpRib) -> Option<IpAddr> {
    if rib.enhe_egress.is_some() {
        return None;
    }
    nht_target(&rib.attr)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn track_dedups_and_reports_register_on_first_sight() {
        let mut c = NexthopCache::default();
        let nh: IpAddr = "10.0.0.8".parse().unwrap();
        let p1: Ipv4Net = "1.0.0.0/24".parse().unwrap();
        let p2: Ipv4Net = "2.0.0.0/24".parse().unwrap();

        // First sighting → register, pending-unreachable.
        assert_eq!(c.track(0, nh, NhtDep::V4(p1)), (true, false));
        // Second route, same nexthop → no re-register, still pending.
        assert_eq!(c.track(0, nh, NhtDep::V4(p2)), (false, false));
    }

    #[test]
    fn same_address_in_two_tables_is_two_entries() {
        // The faithful-MUP identity: a gNB address inside an interwork VRF
        // and the same literal address in the global table are independent
        // registrations with independent resolutions.
        let mut c = NexthopCache::default();
        let nh: IpAddr = "10.0.1.2".parse().unwrap();
        let p1: Ipv4Net = "1.0.0.0/24".parse().unwrap();

        assert_eq!(c.track(0, nh, NhtDep::V4(p1)), (true, false), "global");
        assert_eq!(c.track(7, nh, NhtDep::V4(p1)), (true, false), "vrf 7");

        // Resolving the VRF-7 entry leaves the global one untouched.
        assert_eq!(
            c.update(7, nh, &reachable(vec![])),
            CacheChange::Selection(vec![NhtDep::V4(p1)])
        );
        assert!(c.transport_for(0, nh).is_empty());
        assert!(!c.transport_for(7, nh).is_empty());

        // Untracking one table's last dep unregisters only that table.
        assert!(c.untrack(0, nh, &NhtDep::V4(p1)));
        assert!(c.entries.contains_key(&(7, nh)));
    }

    #[test]
    fn mup_endpoint_table_picks_most_specific_interwork_prefix() {
        let mut c = NexthopCache::default();
        let ep: IpAddr = "10.0.1.2".parse().unwrap();
        assert_eq!(c.mup_endpoint_table(&ep), 0, "no interwork view → global");
        c.set_mup_interwork(vec![
            ("10.0.0.0/8".parse().unwrap(), 5),
            ("10.0.1.0/24".parse().unwrap(), 7),
        ]);
        assert_eq!(c.mup_endpoint_table(&ep), 7, "most-specific wins");
        let outside: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(c.mup_endpoint_table(&outside), 0, "uncovered → global");
    }

    #[test]
    fn mup_endpoint_moves_reports_only_stale_endpoint_registrations() {
        let mut c = NexthopCache::default();
        let ep: IpAddr = "10.0.1.2".parse().unwrap();
        let rd: RouteDistinguisher = "65000:6".parse().unwrap();
        let ue: Ipv4Net = "10.60.1.0/24".parse().unwrap();
        let dep = NhtDep::MupEndpoint(
            rd,
            bgp_packet::MupPrefix::T1st {
                prefix: ipnet::IpNet::V4(ue),
            },
        );
        // Registered under the global table before any interwork existed;
        // a plain unicast dep shares the address and must NOT move.
        c.track(0, ep, dep.clone());
        c.track(0, ep, NhtDep::V4(ue));
        assert!(c.mup_endpoint_moves().is_empty());

        // The endpoint becomes covered by an interwork segment → exactly
        // the MupEndpoint dep is reported as a (0 → 7) move.
        c.set_mup_interwork(vec![("10.0.1.0/24".parse().unwrap(), 7)]);
        let moves = c.mup_endpoint_moves();
        assert_eq!(moves.len(), 1);
        let (old_vrf, new_vrf, nh, deps) = &moves[0];
        assert_eq!((*old_vrf, *new_vrf, *nh), (0, 7, ep));
        assert_eq!(deps.as_slice(), &[dep]);
    }

    fn reachable(labels: Vec<u32>) -> NexthopResolution {
        NexthopResolution {
            reachable: true,
            metric: 10,
            nexthops: vec![ResolvedNexthop {
                addr: "172.16.0.2".parse().unwrap(),
                ifindex: 3,
                labels,
                segs: vec![],
                seg_encap: None,
            }],
            covering: None,
            shortest: None,
            vxlan: false,
            via: Default::default(),
        }
    }

    /// The IGP cost to a reachable next-hop moving is a best-path input
    /// change (`Selection`), whatever the transport does; the cost of an
    /// unreachable next-hop reads 0.
    /// `retrack`: nothing while the dep is tracked; a dep released while
    /// the registration stayed is tracked again, and queued for a
    /// re-evaluation when the state moved since the path was stamped; a
    /// next hop unregistered meanwhile is registered again, the RIB's
    /// answer to come.
    #[test]
    fn retrack_restores_a_released_dep() {
        let mut c = NexthopCache::default();
        let nh: IpAddr = "10.0.0.8".parse().unwrap();
        let p1: Ipv4Net = "1.0.0.0/24".parse().unwrap();
        let p2: Ipv4Net = "2.0.0.0/24".parse().unwrap();
        c.track(0, nh, NhtDep::V4(p1));
        c.track(0, nh, NhtDep::V4(p2));
        c.update(0, nh, &reachable(vec![16800]));
        let stamped = c.state(0, nh);

        assert!(!c.retrack(nh, NhtDep::V4(p1), stamped));
        assert!(c.take_restated().is_empty(), "tracked: nothing to do");

        // p1's dep goes (p2 keeps the registration); the cost moves.
        assert!(!c.untrack(0, nh, &NhtDep::V4(p1)));
        let mut farther = reachable(vec![16800]);
        farther.metric = 20;
        c.update(0, nh, &farther);
        assert!(!c.retrack(nh, NhtDep::V4(p1), stamped));
        assert!(c.entries[&(0, nh)].deps.contains(&NhtDep::V4(p1)));
        assert_eq!(
            c.take_restated().into_iter().collect::<Vec<_>>(),
            vec![(nh, vec![NhtDep::V4(p1)])],
            "the path was stamped at cost 10"
        );

        // The state did not move: tracked again, nothing queued.
        assert!(!c.untrack(0, nh, &NhtDep::V4(p1)));
        assert!(!c.retrack(nh, NhtDep::V4(p1), c.state(0, nh)));
        assert!(c.take_restated().is_empty());

        // Every dep gone, unregistered: registered again.
        assert!(!c.untrack(0, nh, &NhtDep::V4(p1)));
        assert!(c.untrack(0, nh, &NhtDep::V4(p2)));
        assert!(c.retrack(nh, NhtDep::V4(p1), stamped));
        assert!(
            c.take_restated().is_empty(),
            "the RIB's answer re-evaluates"
        );
    }

    #[test]
    fn update_reports_an_igp_cost_change_as_selection() {
        let mut c = NexthopCache::default();
        let nh: IpAddr = "10.0.0.8".parse().unwrap();
        let p1: Ipv4Net = "1.0.0.0/24".parse().unwrap();
        c.track(0, nh, NhtDep::V4(p1));
        assert_eq!(
            c.update(0, nh, &reachable(vec![16800])),
            CacheChange::Selection(vec![NhtDep::V4(p1)])
        );
        assert_eq!(
            c.state(0, nh),
            NexthopState {
                reachable: true,
                metric: 10
            }
        );

        let mut farther = reachable(vec![16800]);
        farther.metric = 20;
        assert_eq!(
            c.update(0, nh, &farther),
            CacheChange::Selection(vec![NhtDep::V4(p1)]),
            "same transport, new cost"
        );
        assert_eq!(c.state(0, nh).metric, 20);
        assert_eq!(c.update(0, nh, &farther), CacheChange::Unchanged);

        // Unreachable: the RIB's metric is not kept.
        let gone = NexthopResolution {
            reachable: false,
            metric: 7,
            nexthops: vec![],
            covering: None,
            shortest: None,
            vxlan: false,
            via: Default::default(),
        };
        assert_eq!(
            c.update(0, nh, &gone),
            CacheChange::Selection(vec![NhtDep::V4(p1)])
        );
        assert_eq!(c.state(0, nh), NexthopState::default());
    }

    #[test]
    fn update_classifies_reachability_vs_transport_vs_unchanged() {
        let mut c = NexthopCache::default();
        let nh: IpAddr = "10.0.0.8".parse().unwrap();
        let p1: Ipv4Net = "1.0.0.0/24".parse().unwrap();
        c.track(0, nh, NhtDep::V4(p1));

        // pending(false) -> reachable(true): reachability flip → full
        // re-eval, and the resolved transport is now retrievable.
        assert_eq!(
            c.update(0, nh, &reachable(vec![16800])),
            CacheChange::Selection(vec![NhtDep::V4(p1)])
        );
        assert_eq!(c.transport_for(0, nh)[0].labels, vec![16800]);
        assert_eq!(c.transport_for(0, nh)[0].ifindex, 3);

        // still reachable, transport label changed (IGP reroute of the
        // PE): transport-only → re-install, no advertise. Cache refreshed.
        assert_eq!(
            c.update(0, nh, &reachable(vec![16801])),
            CacheChange::Transport(vec![NhtDep::V4(p1)])
        );
        assert_eq!(c.transport_for(0, nh)[0].labels, vec![16801]);

        // identical resolution again: nothing moved.
        assert_eq!(
            c.update(0, nh, &reachable(vec![16801])),
            CacheChange::Unchanged
        );

        // unknown nexthop: unchanged, empty transport.
        let unknown: IpAddr = "9.9.9.9".parse().unwrap();
        assert_eq!(
            c.update(0, unknown, &NexthopResolution::default()),
            CacheChange::Unchanged
        );
        assert!(c.transport_for(0, unknown).is_empty());
    }

    #[test]
    fn untrack_unregisters_only_on_last_dep() {
        let mut c = NexthopCache::default();
        let nh: IpAddr = "10.0.0.8".parse().unwrap();
        let p1: Ipv4Net = "1.0.0.0/24".parse().unwrap();
        let p2: Ipv4Net = "2.0.0.0/24".parse().unwrap();
        c.track(0, nh, NhtDep::V4(p1));
        c.track(0, nh, NhtDep::V4(p2));

        // First withdrawal: a dep remains, so the next-hop stays tracked.
        assert!(!c.untrack(0, nh, &NhtDep::V4(p1)));
        assert!(c.entries.contains_key(&(0, nh)));

        // Last dep gone: entry dropped, caller should unregister.
        assert!(c.untrack(0, nh, &NhtDep::V4(p2)));
        assert!(!c.entries.contains_key(&(0, nh)));

        // Untracking an already-gone next-hop is a no-op (not "last").
        assert!(!c.untrack(0, nh, &NhtDep::V4(p1)));
    }
}
