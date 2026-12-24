//! Next-Hop Tracking (NHT) — recursive nexthop resolution as a RIB
//! service for protocol clients (BGP, static).
//!
//! A client registers interest in a nexthop address (e.g. a BGP route's
//! next-hop `10.0.0.8`); the RIB resolves it against the global table
//! and returns a [`NexthopResolution`] — reachability, IGP metric, and
//! the resolved on-link egress(es) with any accumulated MPLS transport
//! label stack (SR-MPLS prefix-SID labels). The registration persists;
//! the RIB re-resolves and notifies the client whenever the covering
//! route changes (see the `Message::NexthopRegister` handler in
//! `inst.rs`).
//!
//! The resolver is **recursive** (reusing the depth cap that already
//! guards `rib_resolve`), so chained nexthops resolve transparently:
//!
//! ```text
//! 1.1.1.1/32  -> 10.0.0.8       (recurse)
//! 10.0.0.0/24 -> 172.16.0.2     (recurse)
//! 172.16.0.0/24 connected eth0  (on-link -> terminate)
//! => 1.1.1.1/32 via 172.16.0.2 dev eth0
//! ```
//!
//! and **ECMP-aware** at each level (a covering `NexthopMulti` yields
//! every resolvable egress). The result shape — a `Vec` of egresses,
//! each carrying its own label stack — is intentionally future-proof
//! for full recursive-ECMP/weighted composition; today the recursion
//! follows resolvable nexthops and accumulates labels per branch.
//!
//! The common case is **label-less**: a plain iBGP next-hop resolving
//! to an IGP route with no MPLS yields `labels: []` and installs as a
//! bare `via <addr> dev <ifindex>`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use isis_packet::srv6::EncapType;
use prefix_trie::PrefixMap;

use super::Nexthop;
use super::RibEntries;
use super::nexthop::{Label, NexthopUni};
use super::resolve::{
    ResolveOpt, entry_resolvable, rib_resolve, rib_resolve_entries, rib_resolve_entries_v6,
    rib_resolve_v6,
};
use super::types::RibType;

/// Cap on recursive resolution depth — also the loop backstop until a
/// per-branch visited-set lands. Matches `resolve.rs`'s default.
const RESOLVE_DEPTH: u8 = 4;

/// One resolved egress for a tracked nexthop. `labels` is the MPLS
/// transport label stack to push and `segs` the SRv6 H.Encap segment
/// list to encapsulate with (both empty for plain IP forwarding; never
/// both non-empty — a mixed-transport chain does not resolve).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedNexthop {
    pub addr: IpAddr,
    pub ifindex: u32,
    pub labels: Vec<u32>,
    /// SRv6 segment list inherited from the covering route(s), in SRH
    /// visit order (`segs[0]` is the outer destination).
    pub segs: Vec<Ipv6Addr>,
    /// Encap flavor for `segs` (H.Encap / H.Encap.Red). None when
    /// `segs` is empty.
    pub seg_encap: Option<EncapType>,
}

/// Transport state gathered from the covering routes above the current
/// recursion level: the MPLS label stack and/or SRv6 segment list a
/// packet must carry once the on-link egress is found.
#[derive(Clone, Default)]
struct Transport {
    labels: Vec<u32>,
    segs: Vec<Ipv6Addr>,
    seg_encap: Option<EncapType>,
}

impl Transport {
    /// Fold one covering route's nexthop into the accumulated
    /// transport before descending (or emitting).
    ///
    /// MPLS labels append (the historical order; in practice only one
    /// recursion level carries labels). SRv6 segments *prepend*: this
    /// level's segments are the transport used to reach everything
    /// accumulated so far, and SRH visit order is `segs[0]` outward —
    /// so the deeper level's segments must come first. The encap
    /// flavor keeps the shallowest (service-route) choice when levels
    /// disagree.
    fn fold(&self, uni: &NexthopUni) -> Transport {
        let mut next = self.clone();
        next.labels.extend_from_slice(&uni_transport_labels(uni));
        if !uni.segs.is_empty() {
            let mut segs = uni.segs.clone();
            segs.extend_from_slice(&next.segs);
            next.segs = segs;
            next.seg_encap = self.seg_encap.or(uni.encap_type);
        }
        next
    }

    /// A kernel nexthop carries at most one lwtunnel encap, so a chain
    /// that accumulates both MPLS labels and SRv6 segments cannot be
    /// installed — refuse the egress instead of programming garbage.
    fn mixed(&self) -> bool {
        !self.labels.is_empty() && !self.segs.is_empty()
    }

    fn egress(&self, addr: IpAddr, ifindex: u32) -> Option<ResolvedNexthop> {
        if self.mixed() {
            return None;
        }
        Some(ResolvedNexthop {
            addr,
            ifindex,
            labels: self.labels.clone(),
            segs: self.segs.clone(),
            seg_encap: if self.segs.is_empty() {
                None
            } else {
                self.seg_encap
            },
        })
    }
}

/// The result of resolving a tracked nexthop against the RIB.
/// `reachable == false` (empty `nexthops`) means best-path / install
/// should treat the route as unusable.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NexthopResolution {
    pub reachable: bool,
    pub metric: u32,
    pub nexthops: Vec<ResolvedNexthop>,
    /// The route the nexthop resolved through (`None` when unreachable).
    pub covering: Option<NhtCovering>,
    /// The first egress by the shortest paths, while a promoted TI-LFA
    /// repair is among the routes `nexthops` comes from; else `None`. It
    /// is for who takes the address of an egress and not its labels
    /// ([`attached`]): the first hop of a repair may send a packet without
    /// them straight back.
    pub shortest: Option<ResolvedNexthop>,
    /// A route on the way is a VXLAN tunnel (EVPN symmetric IRB), which an
    /// egress does not say, as it does for labels and segments.
    pub vxlan: bool,
    /// The gateways the routes on the way go through, with the route each
    /// is covered by. A BGP route that would cover one of them takes the
    /// resolution away as one that covers the nexthop itself does
    /// ([`NhtCovering`]).
    pub via: BTreeMap<IpAddr, NhtCovering>,
}

/// One walk of the recursive resolution: what it found so far, and which
/// path of a promoted repair it takes.
#[derive(Default)]
struct Walk {
    out: Vec<ResolvedNexthop>,
    /// Take the shortest path of a route, not its promoted repair.
    shortest: bool,
    /// A route on the way has its repair promoted.
    promoted: bool,
    /// A route on the way is a VXLAN tunnel.
    vxlan: bool,
}

impl Walk {
    /// The paths of `nexthop` this walk follows.
    fn unis<'a>(&mut self, nexthop: &'a Nexthop) -> Vec<&'a NexthopUni> {
        if let Nexthop::Protect(p) = nexthop
            && p.promoted
        {
            self.promoted = true;
            if self.shortest {
                return p.shortest_path().iter_unis().collect();
            }
        }
        let unis = entry_unis(nexthop);
        self.vxlan |= unis.iter().any(|uni| uni.vxlan.is_some());
        unis
    }
}

/// The longest-match prefix a tracked nexthop resolved through, and
/// whether a non-BGP route at that prefix resolves the nexthop
/// (`underlay`): the one NHT would pick there leads to an egress, or one
/// resolves the gateway as `rib_resolve` does, which keeps an installed
/// BGP route's attached nexthop a resolver ([`nht_best_entry`]). A plain BGP
/// route does not cover its own next hop ([`nht_best_entry`]), and
/// installing one replaces every BGP entry at its prefix, labeled ones
/// included; so a BGP path whose prefix would be the next hop's longest
/// match with no such route under it takes its own resolution away once
/// installed. BGP needs this to leave that path out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NhtCovering {
    pub prefix: IpNet,
    pub underlay: bool,
    /// The egress of the IGP route at `prefix` ([`igp_egress`]). While a
    /// BGP route there is what the nexthop resolves through, a BGP route
    /// for `prefix` itself is attached to this one
    /// ([`NhtRegistry::attached`]): the resolution would hand it the
    /// egress it has, and an IGP that moved would go unnoticed.
    pub igp: Option<(IpAddr, u32)>,
}

impl NhtCovering {
    /// [`Self::igp`] for a BGP route at `prefix`: only the covering prefix
    /// has it.
    pub fn igp_for(&self, prefix: IpNet) -> Option<(IpAddr, u32)> {
        self.igp.filter(|_| self.prefix == prefix)
    }
}

/// Resolve an IPv4 nexthop against the global IPv4 table.
pub fn resolve_v4(table: &PrefixMap<Ipv4Net, RibEntries>, target: Ipv4Addr) -> NexthopResolution {
    let resolve = |walk: &mut Walk| {
        resolve_v4_inner(table, target, RESOLVE_DEPTH, &Transport::default(), walk)
    };
    let mut walk = Walk::default();
    let metric = resolve(&mut walk);
    let shortest = walk.promoted.then(|| {
        let mut walk = Walk {
            shortest: true,
            ..Default::default()
        };
        resolve(&mut walk);
        walk.out.into_iter().next()
    });
    let nexthops = walk.out;
    let reachable = !nexthops.is_empty();
    NexthopResolution {
        reachable,
        metric: metric.unwrap_or(0),
        nexthops,
        covering: if reachable {
            covering_v4(table, target)
        } else {
            None
        },
        shortest: shortest.flatten(),
        vxlan: walk.vxlan,
        via: if reachable {
            via_v4(table, target)
        } else {
            BTreeMap::new()
        },
    }
}

/// Resolve an IPv6 nexthop against the global IPv6 table.
pub fn resolve_v6(table: &PrefixMap<Ipv6Net, RibEntries>, target: Ipv6Addr) -> NexthopResolution {
    let resolve = |walk: &mut Walk| {
        resolve_v6_inner(table, target, RESOLVE_DEPTH, &Transport::default(), walk)
    };
    let mut walk = Walk::default();
    let metric = resolve(&mut walk);
    let shortest = walk.promoted.then(|| {
        let mut walk = Walk {
            shortest: true,
            ..Default::default()
        };
        resolve(&mut walk);
        walk.out.into_iter().next()
    });
    let nexthops = walk.out;
    let reachable = !nexthops.is_empty();
    NexthopResolution {
        reachable,
        metric: metric.unwrap_or(0),
        nexthops,
        covering: if reachable {
            covering_v6(table, target)
        } else {
            None
        },
        shortest: shortest.flatten(),
        vxlan: walk.vxlan,
        via: if reachable {
            via_v6(table, target)
        } else {
            BTreeMap::new()
        },
    }
}

/// The attached next hop `gateway` is reached through, and its
/// interface, by the `resolution` of `gateway`: what a route whose
/// gateway is not on a link has to be installed with. A kernel that
/// gets the far gateway with the resolved interface asks for it on that
/// link, and only a neighbour that answers for an address it has
/// elsewhere (Linux does, by default) makes that forward — and none
/// does past the first hop.
///
/// `None` leaves the gateway as it is: it is on a link itself, or it
/// does not resolve, or only through an SRv6 or VXLAN tunnel, which a
/// plain next hop cannot carry. Of equal-cost egresses this is the first: one path,
/// as the interface-only resolution of a nexthop group picks one. While a
/// TI-LFA repair is promoted it is that of the shortest path: the labels
/// of the repair are not inherited ([`NexthopResolution::shortest`]).
pub fn attached(gateway: IpAddr, resolution: &NexthopResolution) -> Option<(IpAddr, u32)> {
    let egress = resolution
        .shortest
        .as_ref()
        .or(resolution.nexthops.first())?;
    if egress.ifindex == 0 || !egress.segs.is_empty() || resolution.vxlan {
        return None;
    }
    off_link(gateway, (egress.addr, egress.ifindex))
}

/// `egress`, unless `gateway` is on that link itself. An unspecified
/// address is an interface route (an OSPF stub network that lost to
/// nothing connected): the gateway is on that link, as under a connected
/// route.
fn off_link(gateway: IpAddr, egress: (IpAddr, u32)) -> Option<(IpAddr, u32)> {
    (egress.0 != gateway && !egress.0.is_unspecified()).then_some(egress)
}

/// The covering route of a reachable `target`: its longest match, which
/// the resolution went through.
fn covering_v4(table: &PrefixMap<Ipv4Net, RibEntries>, target: Ipv4Addr) -> Option<NhtCovering> {
    let key = Ipv4Net::new(target, Ipv4Addr::BITS as u8).ok()?;
    let (prefix, entries) = table.get_lpm(&key)?;
    let reaches = |gateway: IpAddr| match gateway {
        IpAddr::V4(g) => {
            let mut walk = Walk::default();
            resolve_v4_inner(
                table,
                g,
                RESOLVE_DEPTH - 1,
                &Transport::default(),
                &mut walk,
            );
            !walk.out.is_empty()
        }
        IpAddr::V6(_) => false,
    };
    // A BGP install replaces every BGP entry here; its attached nexthop
    // keeps it a resolver while the gateway resolves without them, as
    // `nht_best_entry` asks `rib_resolve`. This foresees direct
    // self-recursion, not every change of RIB preference: a discard route
    // that outranks the installed BGP route is missed.
    let attached = rib_resolve_entries(
        table,
        entries.iter().filter(|e| e.rtype != RibType::Bgp),
        &ResolveOpt::default(),
        0,
    )
    .is_valid()
        != 0;
    Some(NhtCovering {
        prefix: IpNet::V4(prefix),
        underlay: underlay_entry(entries).is_some_and(|e| resolves_under_bgp(e, reaches))
            || attached,
        igp: igp_egress(entries),
    })
}

/// IPv6 sibling of [`covering_v4`].
fn covering_v6(table: &PrefixMap<Ipv6Net, RibEntries>, target: Ipv6Addr) -> Option<NhtCovering> {
    let key = Ipv6Net::new(target, Ipv6Addr::BITS as u8).ok()?;
    let (prefix, entries) = table.get_lpm(&key)?;
    let reaches = |gateway: IpAddr| match gateway {
        IpAddr::V6(g) => {
            let mut walk = Walk::default();
            resolve_v6_inner(
                table,
                g,
                RESOLVE_DEPTH - 1,
                &Transport::default(),
                &mut walk,
            );
            !walk.out.is_empty()
        }
        IpAddr::V4(_) => false,
    };
    let attached = rib_resolve_entries_v6(
        table,
        entries.iter().filter(|e| e.rtype != RibType::Bgp),
        &ResolveOpt::default(),
        0,
    )
    .is_valid()
        != 0;
    Some(NhtCovering {
        prefix: IpNet::V6(prefix),
        underlay: underlay_entry(entries).is_some_and(|e| resolves_under_bgp(e, reaches))
            || attached,
        igp: igp_egress(entries),
    })
}

/// The gateways of `entry` that a route of the table has to resolve: the
/// address it came with where the RIB attached it to another one, and the
/// next hop itself where it has no interface.
fn gateways(entry: &crate::rib::entry::RibEntry) -> impl Iterator<Item = IpAddr> + '_ {
    entry_unis(&entry.nexthop).into_iter().filter_map(|uni| {
        uni.addr_origin
            .or_else(|| uni.ifindex().is_none().then_some(uni.addr))
    })
}

/// [`NexthopResolution::via`] of `target`: the gateways of its covering
/// route, of the route that covers each, and so on.
fn via_v4(
    table: &PrefixMap<Ipv4Net, RibEntries>,
    target: Ipv4Addr,
) -> BTreeMap<IpAddr, NhtCovering> {
    let mut via = BTreeMap::new();
    let mut targets = vec![target];
    for _ in 1..RESOLVE_DEPTH {
        for target in std::mem::take(&mut targets) {
            let entry = Ipv4Net::new(target, Ipv4Addr::BITS as u8)
                .ok()
                .and_then(|key| table.get_lpm(&key))
                .and_then(|(_, entries)| {
                    nht_best_entry(entries, |gateway| match gateway {
                        IpAddr::V4(g) => {
                            rib_resolve(table, g, &ResolveOpt::default()).is_valid() != 0
                        }
                        IpAddr::V6(_) => false,
                    })
                });
            for gateway in entry.into_iter().flat_map(gateways) {
                if let IpAddr::V4(g) = gateway
                    && !via.contains_key(&gateway)
                    && let Some(covering) = covering_v4(table, g)
                {
                    via.insert(gateway, covering);
                    targets.push(g);
                }
            }
        }
    }
    via
}

/// IPv6 sibling of [`via_v4`].
fn via_v6(
    table: &PrefixMap<Ipv6Net, RibEntries>,
    target: Ipv6Addr,
) -> BTreeMap<IpAddr, NhtCovering> {
    let mut via = BTreeMap::new();
    let mut targets = vec![target];
    for _ in 1..RESOLVE_DEPTH {
        for target in std::mem::take(&mut targets) {
            let entry = Ipv6Net::new(target, Ipv6Addr::BITS as u8)
                .ok()
                .and_then(|key| table.get_lpm(&key))
                .and_then(|(_, entries)| {
                    nht_best_entry(entries, |gateway| match gateway {
                        IpAddr::V6(g) => {
                            rib_resolve_v6(table, g, &ResolveOpt::default()).is_valid() != 0
                        }
                        IpAddr::V4(_) => false,
                    })
                });
            for gateway in entry.into_iter().flat_map(gateways) {
                if let IpAddr::V6(g) = gateway
                    && !via.contains_key(&gateway)
                    && let Some(covering) = covering_v6(table, g)
                {
                    via.insert(gateway, covering);
                    targets.push(g);
                }
            }
        }
    }
    via
}

/// Append the resolved egress(es) for `target` to `walk`. Returns the
/// metric of the covering route at this level (the IGP cost to reach
/// the nexthop), or `None` if nothing resolved.
fn resolve_v4_inner(
    table: &PrefixMap<Ipv4Net, RibEntries>,
    target: Ipv4Addr,
    depth: u8,
    accum: &Transport,
    walk: &mut Walk,
) -> Option<u32> {
    if depth == 0 {
        return None;
    }
    let key = Ipv4Net::new(target, Ipv4Addr::BITS as u8).ok()?;
    let (prefix, entries) = table.get_lpm(&key)?;
    // A default route never resolves a recursive nexthop.
    if prefix.prefix_len() == 0 {
        return None;
    }

    let entry = nht_best_entry(entries, |gateway| match gateway {
        IpAddr::V4(g) => rib_resolve(table, g, &ResolveOpt::default()).is_valid() != 0,
        IpAddr::V6(_) => false,
    })?;
    // `target` is directly on-link via this entry.
    if let Some(ifindex) = entry.on_link() {
        walk.out.extend(accum.egress(IpAddr::V4(target), ifindex));
        return Some(entry.metric);
    }
    // Protocol route: resolve each (ECMP) nexthop, accumulating
    // transport (MPLS labels / SRv6 segments) and recursing on
    // not-yet-on-link addresses.
    for uni in walk.unis(&entry.nexthop) {
        let transport = accum.fold(uni);
        match uni.ifindex() {
            Some(ifindex) => walk.out.extend(transport.egress(uni.addr, ifindex)),
            None => {
                if let IpAddr::V4(next) = uni.addr {
                    resolve_v4_inner(table, next, depth - 1, &transport, walk);
                }
            }
        }
    }
    Some(entry.metric)
}

fn resolve_v6_inner(
    table: &PrefixMap<Ipv6Net, RibEntries>,
    target: Ipv6Addr,
    depth: u8,
    accum: &Transport,
    walk: &mut Walk,
) -> Option<u32> {
    if depth == 0 {
        return None;
    }
    let key = Ipv6Net::new(target, Ipv6Addr::BITS as u8).ok()?;
    let (prefix, entries) = table.get_lpm(&key)?;
    if prefix.prefix_len() == 0 {
        return None;
    }

    let entry = nht_best_entry(entries, |gateway| match gateway {
        IpAddr::V6(g) => rib_resolve_v6(table, g, &ResolveOpt::default()).is_valid() != 0,
        IpAddr::V4(_) => false,
    })?;
    if let Some(ifindex) = entry.on_link() {
        walk.out.extend(accum.egress(IpAddr::V6(target), ifindex));
        return Some(entry.metric);
    }
    for uni in walk.unis(&entry.nexthop) {
        let transport = accum.fold(uni);
        match uni.ifindex() {
            Some(ifindex) => walk.out.extend(transport.egress(uni.addr, ifindex)),
            None => {
                if let IpAddr::V6(next) = uni.addr {
                    resolve_v6_inner(table, next, depth - 1, &transport, walk);
                }
            }
        }
    }
    Some(entry.metric)
}

/// Pick the covering route NHT should recurse through. Kernel/DHCP
/// shadows of zebra-installed routes must not hide protocol transport
/// metadata. Prefer a protocol route, but accept a kernel-only underlay
/// route (for example an operator-installed VTEP route).
///
/// `underlay` says whether a gateway still resolves without a plain BGP
/// route, which is what a nexthop group asks of the gateway it was given
/// ([`rib_resolve`]).
fn nht_best_entry(
    entries: &RibEntries,
    underlay: impl Fn(IpAddr) -> bool,
) -> Option<&crate::rib::entry::RibEntry> {
    entries
        .iter()
        .filter(|e| {
            resolves_without_plain_bgp(e)
                // A plain (eBGP) IP underlay route is usable once its next
                // hops are resolved onto interfaces. Never recurse through an
                // unresolved BGP route, which could itself depend on this NHT.
                //
                // A next hop the RIB attached (`NexthopUni::attach`) keeps
                // the interface it was given then, whatever became of the
                // route it resolved through, so for it the question is
                // asked of the gateway BGP named. Without that, a BGP
                // route that covers its own next hop would hold itself
                // up once the IGP route to that next hop is gone.
                || (e.is_valid() && e.rtype == RibType::Bgp && {
                    let paths = entry_unis(&e.nexthop);
                    !paths.is_empty()
                        && paths.iter().all(|u| {
                            u.ifindex().is_some_and(|i| i != 0)
                                && u.addr_origin.is_none_or(&underlay)
                        })
                })
        })
        .min_by(|a, b| nht_order(a, b))
}

/// The order NHT picks among the resolvers at a prefix: kernel and DHCP
/// routes last, then by distance, metric and protocol. One with no gateway
/// is no shadow of a protocol's route, and goes where a connected one does.
fn nht_order(
    a: &crate::rib::entry::RibEntry,
    b: &crate::rib::entry::RibEntry,
) -> std::cmp::Ordering {
    let shadow = |e: &crate::rib::entry::RibEntry| {
        matches!(e.rtype, RibType::Kernel | RibType::Dhcp) && e.on_link().is_none()
    };
    shadow(a).cmp(&shadow(b)).then(a.preference(b))
}

/// The non-BGP route NHT would resolve a nexthop through at a prefix: the
/// first non-BGP resolver in [`nht_order`]. A BGP install replaces every
/// BGP entry at the prefix.
fn underlay_entry(entries: &RibEntries) -> Option<&crate::rib::entry::RibEntry> {
    entries
        .iter()
        .filter(|e| e.rtype != RibType::Bgp && resolves_without_plain_bgp(e))
        .min_by(|a, b| nht_order(a, b))
}

/// The egress of the [`underlay_entry`] at a prefix when an IGP owns it:
/// the first path that is up, as [`attached`] takes the first of a
/// resolution. An IGP route has its egress from the IGP alone. A static
/// route has one it was resolved to, maybe through BGP, and a kernel or
/// DHCP route may be a shadow of what BGP installed.
///
/// Only the address and interface are taken, so of a route with a TI-LFA
/// repair it is the shortest path, also while the repair is promoted: the
/// first hop of a repair may send a packet without the repair's labels
/// straight back.
fn igp_egress(entries: &RibEntries) -> Option<(IpAddr, u32)> {
    let e = underlay_entry(entries).filter(|e| matches!(e.rtype, RibType::Ospf | RibType::Isis))?;
    let unis = match &e.nexthop {
        Nexthop::Protect(p) => p.shortest_path().iter_unis().collect(),
        nexthop => entry_unis(nexthop),
    };
    unis.into_iter()
        .filter(|u| u.valid && u.segs.is_empty())
        .find_map(|u| Some((u.addr, u.ifindex().filter(|i| *i != 0)?)))
}

/// Whether `e` resolves a nexthop for NHT without being a plain BGP
/// route: what the install path follows ([`entry_resolvable`]), or a
/// kernel / DHCP route.
fn resolves_without_plain_bgp(e: &crate::rib::entry::RibEntry) -> bool {
    entry_resolvable(e)
        || (e.is_valid()
            && matches!(e.rtype, RibType::Kernel | RibType::Dhcp)
            && !entry_unis(&e.nexthop).is_empty())
}

/// Whether NHT resolves a nexthop through `e` (an [`underlay_entry`]) to
/// an egress: a non-BGP route of [`resolves_without_plain_bgp`] (a
/// labeled BGP route is replaced by a BGP install at its prefix) whose
/// nexthops lead to an interface, as
/// [`resolve_v4_inner`] follows them. A discard route (blackhole,
/// unreachable) or an interface-only route yields no egress
/// ([`entry_unis`] is empty for it), so it does not count. `reaches`
/// resolves a gateway that is not on a link.
fn resolves_under_bgp(e: &crate::rib::entry::RibEntry, reaches: impl Fn(IpAddr) -> bool) -> bool {
    if e.rtype == RibType::Bgp || !resolves_without_plain_bgp(e) {
        return false;
    }
    if e.on_link().is_some() {
        return true;
    }
    entry_unis(&e.nexthop).iter().any(|u| match u.ifindex() {
        Some(_) => true,
        None => reaches(u.addr),
    })
}

/// MPLS labels to push for recursive resolution. Prefer the explicit
/// install stack (`mpls_label`); fall back to `mpls` when only the
/// protocol label vector was populated (implicit-null entries are
/// omitted — PHP does not push).
fn uni_transport_labels(uni: &NexthopUni) -> Vec<u32> {
    if !uni.mpls_label.is_empty() {
        return uni.mpls_label.clone();
    }
    uni.mpls
        .iter()
        .filter_map(|label| match label {
            Label::Explicit(label) => Some(*label),
            Label::Implicit(_) => None,
        })
        .collect()
}

/// Flatten a `Nexthop` into its unicast members (ECMP-aware). A
/// `Protect` yields only its primary member — that slot always holds
/// the active path (a `backup-as-primary` promotion swaps the repair
/// into it), and resolving through the standby too would hand
/// dependents a bogus ECMP over primary + repair.
fn entry_unis(nexthop: &Nexthop) -> Vec<&NexthopUni> {
    match nexthop {
        Nexthop::Uni(u) => vec![u],
        Nexthop::Multi(m) => m.nexthops.iter().collect(),
        Nexthop::List(l) => l.iter_unis().collect(),
        Nexthop::Protect(p) => p.primary.iter_unis().collect(),
        _ => Vec::new(),
    }
}

/// Per-nexthop registration state: the cached resolution plus the set
/// of client protocol names watching it. The registry lives on `Rib`;
/// the message handlers in `inst.rs` drive resolve + notify.
#[derive(Debug, Default)]
pub struct NhtEntry {
    pub resolution: NexthopResolution,
    pub watchers: BTreeSet<String>,
}

/// Registry of tracked nexthops, keyed by (vrf table id, address) —
/// `vrf_id == 0` is the global table. One entry per distinct key
/// regardless of how many clients/routes depend on it; an entry is
/// dropped when its last watcher unregisters.
#[derive(Debug, Default)]
pub struct NhtRegistry {
    pub entries: HashMap<(u32, IpAddr), NhtEntry>,
}

impl NhtRegistry {
    /// Add `client` as a watcher of `nh` in `vrf_id`. Returns `true`
    /// when this is the first registration (the caller should resolve
    /// it).
    pub fn register(&mut self, client: String, vrf_id: u32, nh: IpAddr) -> bool {
        let entry = self.entries.entry((vrf_id, nh)).or_default();
        let fresh = entry.watchers.is_empty();
        entry.watchers.insert(client);
        fresh
    }

    /// Remove `client` from the watchers. Returns `true` when the
    /// entry has no watchers left and was dropped.
    pub fn unregister(&mut self, client: &str, vrf_id: u32, nh: IpAddr) -> bool {
        if let Some(entry) = self.entries.get_mut(&(vrf_id, nh)) {
            entry.watchers.remove(client);
            if entry.watchers.is_empty() {
                self.entries.remove(&(vrf_id, nh));
                return true;
            }
        }
        false
    }

    /// Remove `client` from the watchers of every nexthop: it is gone.
    pub fn unregister_client(&mut self, client: &str) {
        self.entries.retain(|_, entry| {
            entry.watchers.remove(client);
            !entry.watchers.is_empty()
        });
    }

    /// Tracked (vrf, nexthop) pairs (for re-resolution on a RIB change).
    pub fn tracked(&self) -> Vec<(u32, IpAddr)> {
        self.entries.keys().copied().collect()
    }

    /// [`attached`] for a gateway that is tracked in `vrf_id`, by the
    /// resolution its watchers were last told. `None` for a gateway
    /// nobody tracks, whatever it resolves to: a route installed
    /// through the attached next hop stays there until its owner sends
    /// it again, and only a watcher hears that the resolution moved or
    /// is gone. Using what the watchers were told, and not a fresh
    /// lookup, is what makes every later change of it one they hear of.
    ///
    /// A route at the prefix `gateway` resolves through takes the egress
    /// of the IGP route there ([`NhtCovering::igp`]), if there is one: it
    /// replaces the BGP route the resolution may have come from.
    ///
    /// In a VRF labels are a tunnel too: those of an imported VPN route,
    /// whose egress is in the core. Without them the packets of the VRF
    /// would go out there bare.
    pub fn attached(&self, vrf_id: u32, prefix: IpNet, gateway: IpAddr) -> Option<(IpAddr, u32)> {
        let resolution = &self.entries.get(&(vrf_id, gateway))?.resolution;
        match resolution.covering.and_then(|c| c.igp_for(prefix)) {
            Some(igp) => off_link(gateway, igp),
            None if vrf_id != 0 && resolution.nexthops.iter().any(|e| !e.labels.is_empty()) => None,
            None => attached(gateway, resolution),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rib::entry::RibEntry;
    use crate::rib::nexthop::{Label, NexthopUni};
    use crate::rib::{Nexthop, RibType};

    fn connected(ifindex: u32) -> RibEntry {
        let mut e = RibEntry::new(RibType::Connected);
        e.ifindex = ifindex;
        e.valid = true;
        e
    }

    fn static_via(addr: Ipv4Addr, labels: Vec<u32>) -> RibEntry {
        let mut e = RibEntry::new(RibType::Static);
        e.valid = true;
        e.metric = 5;
        let mpls: Vec<Label> = labels.into_iter().map(Label::Explicit).collect();
        e.nexthop = Nexthop::Uni(NexthopUni::new(IpAddr::V4(addr), 0, mpls));
        e
    }

    fn isis_mpls_via(addr: Ipv4Addr, label: u32, ifindex: u32) -> RibEntry {
        let mut e = RibEntry::new(RibType::Isis);
        e.valid = true;
        e.distance = 115;
        e.metric = 13;
        let mut uni = NexthopUni::new(IpAddr::V4(addr), 13, vec![Label::Explicit(label)]);
        uni.ifindex_origin = Some(ifindex);
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    fn kernel_shadow(addr: Ipv4Addr, ifindex: u32) -> RibEntry {
        let mut e = RibEntry::new(RibType::Kernel);
        e.valid = true;
        e.distance = 0;
        e.metric = 13;
        let mut uni = NexthopUni::new(IpAddr::V4(addr), 13, vec![]);
        uni.ifindex_origin = Some(ifindex);
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    fn table_rows(rows: Vec<(&str, RibEntry)>) -> PrefixMap<Ipv4Net, RibEntries> {
        let mut t: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        for (p, e) in rows {
            t.insert(p.parse().unwrap(), vec![e]);
        }
        t
    }

    fn table_multi(rows: Vec<(&str, Vec<RibEntry>)>) -> PrefixMap<Ipv4Net, RibEntries> {
        let mut t: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        for (p, es) in rows {
            t.insert(p.parse().unwrap(), es);
        }
        t
    }

    fn table(rows: Vec<(&str, RibEntry)>) -> PrefixMap<Ipv4Net, RibEntries> {
        let mut t: PrefixMap<Ipv4Net, RibEntries> = PrefixMap::new();
        for (p, e) in rows {
            t.insert(p.parse().unwrap(), vec![e]);
        }
        t
    }

    /// A BGP-built IP underlay (an eBGP fabric carrying the VTEP loopbacks)
    /// resolves a VTEP once its next hops sit on interfaces, for both
    /// families; an unresolved BGP route does not.
    #[test]
    fn resolved_plain_bgp_underlay_supports_both_families() {
        let mut entry = RibEntry::new(RibType::Bgp);
        entry.valid = true;
        entry.distance = 20;
        let mut uni = NexthopUni::new("fe80::1".parse().unwrap(), 0, vec![]);
        uni.ifindex_origin = Some(7);
        uni.valid = true;
        entry.nexthop = Nexthop::Uni(uni);
        let v4 = table_rows(vec![("198.51.100.1/32", entry.clone())]);
        let mut v6 = PrefixMap::new();
        v6.insert(
            "2001:db8::1/128".parse::<Ipv6Net>().unwrap(),
            vec![entry.clone()],
        );
        for resolution in [
            resolve_v4(&v4, "198.51.100.1".parse().unwrap()),
            resolve_v6(&v6, "2001:db8::1".parse().unwrap()),
        ] {
            assert!(resolution.reachable);
            assert_eq!(
                resolution.nexthops[0].addr,
                "fe80::1".parse::<IpAddr>().unwrap()
            );
            assert_eq!(resolution.nexthops[0].ifindex, 7);
        }
        if let Nexthop::Uni(uni) = &mut entry.nexthop {
            uni.ifindex_origin = None;
        }
        let unresolved = table_rows(vec![("198.51.100.1/32", entry)]);
        assert!(!resolve_v4(&unresolved, "198.51.100.1".parse().unwrap()).reachable);
    }

    /// A plain BGP route whose next hop is resolved onto `ifindex`.
    fn bgp_plain(addr: &str, ifindex: u32) -> RibEntry {
        let mut e = RibEntry::new(RibType::Bgp);
        e.valid = true;
        e.distance = 20;
        let mut uni = NexthopUni::new(addr.parse().unwrap(), 0, vec![]);
        uni.ifindex_resolved = Some(ifindex);
        uni.valid = true;
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    /// The resolution names the longest-match prefix, and whether a
    /// non-BGP route resolves the nexthop there; nothing when unresolved.
    #[test]
    fn resolution_reports_the_covering_route() {
        let bgp = bgp_plain("10.1.1.1", 7);
        let mut ospf = RibEntry::new(RibType::Ospf);
        ospf.valid = true;
        ospf.distance = 110;
        let mut uni = NexthopUni::new("10.1.1.1".parse().unwrap(), 0, vec![]);
        uni.ifindex_origin = Some(7);
        uni.valid = true;
        ospf.nexthop = Nexthop::Uni(uni);
        let t = table_multi(vec![
            ("10.1.1.0/30", vec![connected(7)]),
            ("10.0.0.101/32", vec![bgp.clone()]),
            ("10.0.0.102/32", vec![bgp.clone(), ospf]),
        ]);
        let cover = |nh: &str| resolve_v4(&t, nh.parse().unwrap()).covering;
        let at = |prefix: &str, underlay, igp| {
            Some(NhtCovering {
                prefix: prefix.parse().unwrap(),
                underlay,
                igp,
            })
        };
        let ospf = Some(("10.1.1.1".parse().unwrap(), 7));
        assert_eq!(cover("10.0.0.101"), at("10.0.0.101/32", false, None));
        assert_eq!(cover("10.0.0.102"), at("10.0.0.102/32", true, ospf));
        assert_eq!(cover("10.1.1.1"), at("10.1.1.0/30", true, None));
        assert_eq!(cover("192.0.2.1"), None);

        let mut v6 = PrefixMap::new();
        v6.insert("2001:db8::101/128".parse::<Ipv6Net>().unwrap(), vec![bgp]);
        if let Some(entries) = v6.get_mut(&"2001:db8::101/128".parse::<Ipv6Net>().unwrap())
            && let Nexthop::Uni(uni) = &mut entries[0].nexthop
        {
            uni.addr = "fe80::1".parse().unwrap();
        }
        assert_eq!(
            resolve_v6(&v6, "2001:db8::101".parse().unwrap()).covering,
            Some(NhtCovering {
                prefix: "2001:db8::101/128".parse().unwrap(),
                underlay: false,
                igp: None,
            })
        );
    }

    /// `underlay` is true for a resolver NHT accepts other than a BGP
    /// route: kernel and DHCP routes, IGP routes and a recursive static
    /// chain. A labeled or SRv6 BGP route resolves the next hop but is
    /// replaced by a BGP install at its prefix, so it is no underlay.
    #[test]
    fn covering_underlay_is_a_resolver_of_another_protocol() {
        let mut dhcp = kernel_shadow("172.31.11.1".parse().unwrap(), 11);
        dhcp.rtype = RibType::Dhcp;
        let mut bgp_lu = RibEntry::new(RibType::Bgp);
        bgp_lu.valid = true;
        bgp_lu.distance = 200;
        let mut uni = NexthopUni::new("10.0.0.8".parse().unwrap(), 0, vec![Label::Explicit(24001)]);
        uni.ifindex_origin = Some(4);
        uni.valid = true;
        bgp_lu.nexthop = Nexthop::Uni(uni);
        let sid = "fcbb:bbbb:3:40::";
        let mut bgp_srv6 = RibEntry::new(RibType::Bgp);
        bgp_srv6.valid = true;
        bgp_srv6.distance = 200;
        bgp_srv6.nexthop = Nexthop::Uni(NexthopUni {
            addr: sid.parse::<IpAddr>().unwrap(),
            segs: vec![sid.parse().unwrap()],
            encap_type: Some(EncapType::HEncap),
            ifindex_origin: Some(2),
            valid: true,
            ..Default::default()
        });
        let t = table_rows(vec![
            (
                "192.0.2.0/24",
                kernel_shadow("172.31.11.1".parse().unwrap(), 11),
            ),
            ("198.51.100.0/24", dhcp),
            ("10.1.0.0/24", bgp_lu),
            ("10.2.0.0/24", bgp_srv6),
            (
                "10.3.0.0/24",
                isis_mpls_via("172.16.0.2".parse().unwrap(), 16003, 7),
            ),
            (
                "10.4.0.0/24",
                static_via("172.16.0.2".parse().unwrap(), vec![]),
            ),
            ("10.5.0.0/24", bgp_plain("172.16.0.2", 7)),
            ("172.16.0.0/24", connected(7)),
        ]);
        for (nh, underlay) in [
            ("192.0.2.2", true),
            ("198.51.100.2", true),
            // Labeled BGP resolves, but a BGP install replaces it.
            ("10.1.0.1", false),
            ("10.2.0.1", false),
            ("10.3.0.1", true),
            ("10.4.0.1", true),
            ("10.5.0.1", false),
            ("172.16.0.2", true),
        ] {
            let r = resolve_v4(&t, nh.parse().unwrap());
            assert!(r.reachable, "{nh} resolves for NHT");
            assert_eq!(r.covering.map(|c| c.underlay), Some(underlay), "{nh}");
        }
        // The same for IPv6: an SRv6 BGP route resolves, but is no underlay.
        let mut v6 = PrefixMap::new();
        v6.insert(
            "2001:db8:200::/64".parse::<Ipv6Net>().unwrap(),
            vec![bgp_srv6_via(sid, Some(2))],
        );
        let r = resolve_v6(&v6, "2001:db8:200::1".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.covering.map(|c| c.underlay), Some(false));
    }

    /// A static discard route (blackhole, unreachable) or an
    /// interface-only static route at the covering prefix is no underlay:
    /// NHT resolves nothing through it, and `rib_resolve` skips it, so a
    /// BGP route installed there would lose its next hop all the same.
    /// With an IGP route there, whether the discard route sits below it
    /// (floating, distance 250) or above it (distance 100), the installed
    /// route resolves through the IGP route. Kernel routes come last in NHT's order, so a floating discard
    /// route goes first, and `rib_resolve` skips a kernel route.
    #[test]
    fn covering_underlay_leaves_out_a_route_without_an_egress() {
        let fixed = |nexthop: Nexthop, distance: u8| {
            let mut e = RibEntry::new(RibType::Static);
            e.valid = true;
            e.distance = distance;
            e.nexthop = nexthop;
            e
        };
        for (name, nexthop) in [
            ("blackhole", Nexthop::blackhole(0)),
            ("unreachable", Nexthop::unreachable(0)),
            ("interface", Nexthop::Link(7)),
        ] {
            for (distance, others, underlay) in [
                (250, vec![], false),
                (250, vec![ospf_via("10.1.1.1", 7)], true),
                (100, vec![ospf_via("10.1.1.1", 7)], true),
                (
                    250,
                    vec![kernel_shadow("10.1.1.1".parse().unwrap(), 7)],
                    false,
                ),
            ] {
                let mut entries = vec![bgp_plain("10.1.1.1", 7), fixed(nexthop.clone(), distance)];
                entries.extend(others);
                let t = table_multi(vec![
                    ("10.1.1.0/30", vec![connected(7)]),
                    ("10.0.0.101/32", entries),
                ]);
                let r = resolve_v4(&t, "10.0.0.101".parse().unwrap());
                assert!(r.reachable, "{name}");
                assert_eq!(
                    r.covering.map(|c| c.underlay),
                    Some(underlay),
                    "{name} at {distance}, underlay {underlay}"
                );
            }
        }
        // IPv6 takes the same pick.
        for (name, nexthop) in [
            ("blackhole", Nexthop::blackhole(0)),
            ("unreachable", Nexthop::unreachable(0)),
        ] {
            for (distance, ospf, underlay) in
                [(250, false, false), (250, true, true), (100, true, true)]
            {
                let mut entries = vec![
                    bgp_plain("2001:db8:1::1", 7),
                    fixed(nexthop.clone(), distance),
                ];
                if ospf {
                    entries.push(ospf_via("2001:db8:1::1", 7));
                }
                let mut t: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
                t.insert("2001:db8:1::/64".parse().unwrap(), vec![connected(7)]);
                t.insert("2001:db8::101/128".parse().unwrap(), entries);
                let r = resolve_v6(&t, "2001:db8::101".parse().unwrap());
                assert!(r.reachable, "v6 {name}");
                assert_eq!(
                    r.covering.map(|c| c.underlay),
                    Some(underlay),
                    "v6 {name} at {distance}, ospf {ospf}"
                );
            }
        }
        // A kernel route: NHT picks it, unless a floating discard route
        // goes first, and `rib_resolve` skips it.
        for (floating, underlay) in [(false, true), (true, false)] {
            let mut kernel = RibEntry::new(RibType::Kernel);
            kernel.valid = true;
            let mut uni = NexthopUni::new("2001:db8:1::1".parse().unwrap(), 0, vec![]);
            uni.ifindex_origin = Some(7);
            kernel.nexthop = Nexthop::Uni(uni);
            let mut entries = vec![bgp_plain("2001:db8:1::1", 7), kernel];
            if floating {
                entries.push(fixed(Nexthop::blackhole(0), 250));
            }
            let mut t: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
            t.insert("2001:db8:1::/64".parse().unwrap(), vec![connected(7)]);
            t.insert("2001:db8::101/128".parse().unwrap(), entries);
            let r = resolve_v6(&t, "2001:db8::101".parse().unwrap());
            assert_eq!(
                r.covering.map(|c| c.underlay),
                Some(underlay),
                "v6 kernel, floating {floating}"
            );
        }
    }

    /// `underlay` foretells what NHT answers once the BGP route at the
    /// covering prefix takes the nexthop itself as a next hop, attached:
    /// still reachable with a route under it, gone with none.
    #[test]
    fn covering_underlay_foretells_a_route_through_its_own_next_hop() {
        let lo = "10.0.0.101";
        for (others, underlay) in [
            (vec![], false),
            (vec![ospf_via("10.1.1.1", 7)], true),
            (vec![kernel_shadow("10.1.1.1".parse().unwrap(), 7)], true),
        ] {
            let at = |bgp: RibEntry| {
                let mut entries = vec![bgp];
                entries.extend(others.clone());
                table_multi(vec![
                    ("10.1.1.0/30", vec![connected(7)]),
                    ("10.0.0.101/32", entries),
                ])
            };
            let before = resolve_v4(&at(bgp_plain("10.1.1.1", 7)), lo.parse().unwrap());
            assert_eq!(before.covering.map(|c| c.underlay), Some(underlay));
            let after = resolve_v4(&at(bgp_attached(lo, "10.1.1.1", 7)), lo.parse().unwrap());
            assert_eq!(after.reachable, underlay);
        }
    }

    /// A BGP route more specific than the IGP route its next hop resolves
    /// through becomes the next hop's longest match once installed, and
    /// does not cover its own next hop: NHT reports it unreachable, which
    /// BGP foresees from a covering prefix shorter than the path's. A
    /// route more specific still resolves it again.
    #[test]
    fn a_bgp_route_more_specific_than_the_cover_takes_its_next_hop_away() {
        let nh = "10.5.5.5";
        let rows = |extra: Vec<(&'static str, RibEntry)>| {
            let mut rows = vec![
                ("10.1.1.0/30", vec![connected(7)]),
                ("10.5.0.0/16", vec![ospf_via("10.1.1.1", 7)]),
            ];
            rows.extend(extra.into_iter().map(|(p, e)| (p, vec![e])));
            table_multi(rows)
        };
        let before = resolve_v4(&rows(vec![]), nh.parse().unwrap());
        assert!(before.reachable);
        assert_eq!(
            before.covering.map(|c| c.prefix),
            Some("10.5.0.0/16".parse().unwrap())
        );
        let installed = ("10.5.5.0/24", bgp_attached(nh, "10.1.1.1", 7));
        let after = resolve_v4(&rows(vec![installed.clone()]), nh.parse().unwrap());
        assert!(!after.reachable);
        let specific = ("10.5.5.0/28", ospf_via("10.1.1.1", 7));
        let under = resolve_v4(&rows(vec![installed, specific]), nh.parse().unwrap());
        assert!(under.reachable);
    }

    #[test]
    fn connected_nexthop_resolves_onlink_no_label() {
        // 172.16.0.2 is directly on-link in 172.16.0.0/24 dev 7.
        let t = table(vec![("172.16.0.0/24", connected(7))]);
        let r = resolve_v4(&t, "172.16.0.2".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(r.nexthops[0].addr, "172.16.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(r.nexthops[0].ifindex, 7);
        assert!(r.nexthops[0].labels.is_empty());
    }

    #[test]
    fn recursive_static_chain_resolves_to_bottom_onlink() {
        // 1.1.1.1/32 -> 10.0.0.8 -> 172.16.0.2 (connected eth7).
        let t = table(vec![
            (
                "1.1.1.1/32",
                static_via("10.0.0.8".parse().unwrap(), vec![]),
            ),
            (
                "10.0.0.0/24",
                static_via("172.16.0.2".parse().unwrap(), vec![]),
            ),
            ("172.16.0.0/24", connected(7)),
        ]);
        let r = resolve_v4(&t, "1.1.1.1".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(r.nexthops[0].addr, "172.16.0.2".parse::<IpAddr>().unwrap());
        assert_eq!(r.nexthops[0].ifindex, 7);
    }

    #[test]
    fn label_accumulates_along_recursion() {
        // SR-MPLS-ish: the static toward 10.0.0.8 pushes label 16800.
        let t = table(vec![
            (
                "1.1.1.1/32",
                static_via("10.0.0.8".parse().unwrap(), vec![16800]),
            ),
            (
                "10.0.0.0/24",
                static_via("172.16.0.2".parse().unwrap(), vec![]),
            ),
            ("172.16.0.0/24", connected(7)),
        ]);
        let r = resolve_v4(&t, "1.1.1.1".parse().unwrap());
        assert_eq!(r.nexthops[0].labels, vec![16800]);
    }

    #[test]
    fn unresolvable_nexthop_is_unreachable() {
        let t = table(vec![("172.16.0.0/24", connected(7))]);
        let r = resolve_v4(&t, "9.9.9.9".parse().unwrap());
        assert!(!r.reachable);
        assert!(r.nexthops.is_empty());
    }

    #[test]
    fn evpn_kernel_only_underlay_resolves() {
        let mut table = PrefixMap::new();
        table.insert(
            "192.0.2.0/24".parse().unwrap(),
            vec![kernel_shadow("172.31.11.1".parse().unwrap(), 11)],
        );
        let resolution = resolve_v4(&table, "192.0.2.2".parse().unwrap());
        assert!(resolution.reachable);
        assert_eq!(
            resolution.nexthops[0].addr,
            "172.31.11.1".parse::<IpAddr>().unwrap()
        );
        assert_eq!(resolution.nexthops[0].ifindex, 11);
    }

    #[test]
    fn kernel_shadow_does_not_hide_isis_mpls_transport() {
        let t = table_multi(vec![(
            "10.0.0.3/32",
            vec![
                kernel_shadow("192.168.2.1".parse().unwrap(), 11),
                isis_mpls_via("192.168.2.1".parse().unwrap(), 16600, 11),
            ],
        )]);
        let r = resolve_v4(&t, "10.0.0.3".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(r.nexthops[0].labels, vec![16600]);
    }

    #[test]
    fn transport_labels_fall_back_to_mpls_vector() {
        let mut e = RibEntry::new(RibType::Isis);
        e.valid = true;
        e.distance = 115;
        let uni = NexthopUni {
            addr: "192.168.2.1".parse::<IpAddr>().unwrap(),
            mpls: vec![Label::Explicit(16500)],
            ifindex_origin: Some(11),
            valid: true,
            ..Default::default()
        };
        e.nexthop = Nexthop::Uni(uni);
        let t = table_rows(vec![("10.0.0.2/32", e)]);
        let r = resolve_v4(&t, "10.0.0.2".parse().unwrap());
        assert_eq!(r.nexthops[0].labels, vec![16500]);
    }

    #[test]
    fn protect_resolution_follows_promoted_primary() {
        use crate::rib::nexthop::{NexthopMember, NexthopProtect};

        fn uni(addr: &str, metric: u32, labels: Vec<u32>, ifindex: u32) -> NexthopUni {
            let mut u = NexthopUni::new(
                addr.parse::<IpAddr>().unwrap(),
                metric,
                labels.into_iter().map(Label::Explicit).collect(),
            );
            u.ifindex_origin = Some(ifindex);
            u
        }
        fn protect(primary: NexthopUni, backup: NexthopUni) -> RibEntry {
            let mut e = RibEntry::new(RibType::Isis);
            e.valid = true;
            e.distance = 115;
            e.metric = 12;
            e.nexthop = Nexthop::Protect(NexthopProtect {
                primary: NexthopMember::Uni(primary),
                backup: NexthopMember::Uni(backup),
                gid: 0,
                promoted: false,
            });
            e
        }
        let spf = || uni("192.168.10.2", 12, vec![16800], 2);
        let repair = || uni("192.168.3.2", 13, vec![16500, 15003, 15002], 3);

        // Normal orientation: only the SPF primary resolves — the
        // standby repair must not surface as a second ECMP egress.
        let t = table_rows(vec![("10.0.0.8/32", protect(spf(), repair()))]);
        let before = resolve_v4(&t, "10.0.0.8".parse().unwrap());
        assert!(before.reachable);
        assert_eq!(before.nexthops.len(), 1);
        assert_eq!(
            before.nexthops[0].addr,
            "192.168.10.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(before.nexthops[0].labels, vec![16800]);

        // A backup-as-primary promotion swaps the members: the
        // resolution must follow the promoted repair — and differ
        // from the pre-promotion result so registered watchers are
        // notified of the transport change.
        let t = table_rows(vec![("10.0.0.8/32", protect(repair(), spf()))]);
        let after = resolve_v4(&t, "10.0.0.8".parse().unwrap());
        assert!(after.reachable);
        assert_eq!(after.nexthops.len(), 1);
        assert_eq!(
            after.nexthops[0].addr,
            "192.168.3.2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(after.nexthops[0].labels, vec![16500, 15003, 15002]);
        assert_ne!(before, after);
    }

    fn table6(rows: Vec<(&str, RibEntry)>) -> PrefixMap<Ipv6Net, RibEntries> {
        let mut t: PrefixMap<Ipv6Net, RibEntries> = PrefixMap::new();
        for (p, e) in rows {
            t.insert(p.parse().unwrap(), vec![e]);
        }
        t
    }

    // A BGP-over-SRv6 service route: the nexthop is the remote SID with
    // an H.Encap segment list (the shape `encapsulation-type srv6`
    // installs). `ifindex` None models a not-yet-flattened nexthop that
    // needs another recursion level.
    fn bgp_srv6_via(sid: &str, ifindex: Option<u32>) -> RibEntry {
        let mut e = RibEntry::new(RibType::Bgp);
        e.valid = true;
        e.distance = 200;
        let uni = NexthopUni {
            addr: sid.parse::<IpAddr>().unwrap(),
            segs: vec![sid.parse().unwrap()],
            encap_type: Some(EncapType::HEncap),
            ifindex_origin: ifindex,
            valid: true,
            ..Default::default()
        };
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    fn static6_via(addr: &str, ifindex: Option<u32>) -> RibEntry {
        let mut e = RibEntry::new(RibType::Static);
        e.valid = true;
        e.metric = 5;
        let mut uni = NexthopUni::new(addr.parse::<IpAddr>().unwrap(), 0, vec![]);
        uni.ifindex_origin = ifindex;
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    #[test]
    fn srv6_segs_inherited_from_covering_route() {
        // Gateway 2001:db8:200::1 is covered by a BGP-over-SRv6 route
        // whose nexthop carries an H.Encap segment list — the resolved
        // egress must inherit it.
        let sid = "fcbb:bbbb:3:40::";
        let t = table6(vec![("2001:db8:200::/64", bgp_srv6_via(sid, Some(2)))]);
        let r = resolve_v6(&t, "2001:db8:200::1".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(r.nexthops[0].addr, sid.parse::<IpAddr>().unwrap());
        assert_eq!(r.nexthops[0].ifindex, 2);
        assert_eq!(r.nexthops[0].segs, vec![sid.parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(r.nexthops[0].seg_encap, Some(EncapType::HEncap));
        assert!(r.nexthops[0].labels.is_empty());
    }

    #[test]
    fn srv6_segs_survive_deeper_recursion() {
        // The SRv6 route's SID nexthop is itself not flattened: the SID
        // resolves through a plain route to the locator prefix. The
        // final egress is the locator route's gateway, still carrying
        // the inherited segment list.
        let sid = "fcbb:bbbb:3:40::";
        let t = table6(vec![
            ("2001:db8:200::/64", bgp_srv6_via(sid, None)),
            ("fcbb:bbbb:3::/48", static6_via("2001:db8:12::2", Some(5))),
        ]);
        let r = resolve_v6(&t, "2001:db8:200::1".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.nexthops.len(), 1);
        assert_eq!(
            r.nexthops[0].addr,
            "2001:db8:12::2".parse::<IpAddr>().unwrap()
        );
        assert_eq!(r.nexthops[0].ifindex, 5);
        assert_eq!(r.nexthops[0].segs, vec![sid.parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(r.nexthops[0].seg_encap, Some(EncapType::HEncap));
    }

    #[test]
    fn srv6_multi_level_segments_prepend_deeper_transport() {
        // Two SRv6 levels compose into one SRH: the deeper level's
        // segments are the transport used to reach the shallower
        // level's first segment, so they are visited first.
        let outer_sid = "fcbb:bbbb:2:40::";
        let inner_sid = "fcbb:bbbb:3:40::";
        let t = table6(vec![
            ("2001:db8:200::/64", bgp_srv6_via(inner_sid, None)),
            ("fcbb:bbbb:3::/48", bgp_srv6_via(outer_sid, Some(5))),
        ]);
        let r = resolve_v6(&t, "2001:db8:200::1".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(
            r.nexthops[0].segs,
            vec![
                outer_sid.parse::<Ipv6Addr>().unwrap(),
                inner_sid.parse::<Ipv6Addr>().unwrap(),
            ]
        );
    }

    #[test]
    fn mixed_label_and_seg_transport_is_refused() {
        // An SRv6 service route whose SID resolves through an SR-MPLS
        // labeled path would need both a seg6 encap and a label push on
        // one kernel nexthop — impossible; the chain must not resolve.
        let sid = "fcbb:bbbb:3:40::";
        let mut labeled = RibEntry::new(RibType::Isis);
        labeled.valid = true;
        labeled.distance = 115;
        let mut uni = NexthopUni::new(
            "2001:db8:12::2".parse::<IpAddr>().unwrap(),
            13,
            vec![Label::Explicit(16600)],
        );
        uni.ifindex_origin = Some(11);
        labeled.nexthop = Nexthop::Uni(uni);

        let t = table6(vec![
            ("2001:db8:200::/64", bgp_srv6_via(sid, None)),
            ("fcbb:bbbb:3::/48", labeled),
        ]);
        let r = resolve_v6(&t, "2001:db8:200::1".parse().unwrap());
        assert!(!r.reachable);
        assert!(r.nexthops.is_empty());
    }

    #[test]
    fn srv6_segs_inherited_v4_service_route() {
        // IPv4-over-SRv6 (RFC 8950-style): a v4 service route whose
        // nexthop is a v6 SID with segments. The v4 resolver inherits
        // the segment list the same way.
        let sid = "fcbb:bbbb:3:40::";
        let mut e = RibEntry::new(RibType::Bgp);
        e.valid = true;
        e.distance = 200;
        let uni = NexthopUni {
            addr: sid.parse::<IpAddr>().unwrap(),
            segs: vec![sid.parse().unwrap()],
            encap_type: Some(EncapType::HEncap),
            ifindex_origin: Some(2),
            valid: true,
            ..Default::default()
        };
        e.nexthop = Nexthop::Uni(uni);
        let t = table(vec![("10.2.0.0/24", e)]);
        let r = resolve_v4(&t, "10.2.0.1".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.nexthops[0].segs, vec![sid.parse::<Ipv6Addr>().unwrap()]);
        assert_eq!(r.nexthops[0].seg_encap, Some(EncapType::HEncap));
    }

    fn isis_via(addr: &str, ifindex: u32) -> RibEntry {
        let mut e = RibEntry::new(RibType::Isis);
        e.valid = true;
        e.distance = 115;
        let mut uni = NexthopUni::new(addr.parse().unwrap(), 10, vec![]);
        uni.ifindex_origin = Some(ifindex);
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    fn ospf_via(addr: &str, ifindex: u32) -> RibEntry {
        let mut e = RibEntry::new(RibType::Ospf);
        e.valid = true;
        e.distance = 110;
        let mut uni = NexthopUni::new(addr.parse().unwrap(), 0, vec![]);
        uni.ifindex_origin = Some(ifindex);
        uni.valid = true;
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    /// A BGP route as the RIB keeps it once its next hop `gateway` was
    /// attached to `addr` on `ifindex`.
    fn bgp_attached(gateway: &str, addr: &str, ifindex: u32) -> RibEntry {
        let mut e = RibEntry::new(RibType::Bgp);
        e.valid = true;
        e.distance = 200;
        let mut uni = NexthopUni::new(gateway.parse().unwrap(), 0, vec![]);
        uni.attach(addr.parse().unwrap(), ifindex);
        e.nexthop = Nexthop::Uni(uni);
        e
    }

    /// [`attached`] by a fresh resolution of `gateway` in `t`.
    fn attached_in(t: &PrefixMap<Ipv4Net, RibEntries>, gateway: &str) -> Option<(IpAddr, u32)> {
        let gateway: Ipv4Addr = gateway.parse().unwrap();
        attached(IpAddr::V4(gateway), &resolve_v4(t, gateway))
    }

    #[test]
    fn attached_is_the_next_hop_of_the_covering_route() {
        // The loopback of a router two hops away, as an IGP has it.
        let t = table_rows(vec![
            ("192.168.3.3/32", isis_via("10.0.12.2", 7)),
            ("10.0.12.0/30", connected(7)),
        ]);
        assert_eq!(
            attached_in(&t, "192.168.3.3"),
            Some(("10.0.12.2".parse().unwrap(), 7))
        );
    }

    #[test]
    fn attached_follows_a_chain_to_the_link() {
        // 1.1.1.1/32 -> 10.0.0.8 -> 172.16.0.2 (connected eth7).
        let t = table_rows(vec![
            (
                "1.1.1.1/32",
                static_via("10.0.0.8".parse().unwrap(), vec![]),
            ),
            (
                "10.0.0.0/24",
                static_via("172.16.0.2".parse().unwrap(), vec![]),
            ),
            ("172.16.0.0/24", connected(7)),
        ]);
        assert_eq!(
            attached_in(&t, "1.1.1.1"),
            Some(("172.16.0.2".parse().unwrap(), 7))
        );
    }

    #[test]
    fn attached_leaves_a_gateway_on_a_link_alone() {
        let t = table_rows(vec![("10.0.12.0/30", connected(7))]);
        assert_eq!(attached_in(&t, "10.0.12.2"), None);
        // An interface route of a protocol says the same of its prefix.
        let t = table_rows(vec![("10.0.12.0/30", isis_via("0.0.0.0", 7))]);
        assert_eq!(attached_in(&t, "10.0.12.2"), None);
    }

    #[test]
    fn attached_leaves_what_does_not_resolve_alone() {
        let t = table_rows(vec![("10.0.12.0/30", connected(7))]);
        assert_eq!(attached_in(&t, "192.168.3.3"), None);
    }

    #[test]
    fn attached_ignores_the_labels_of_the_covering_route() {
        // The gateway moves to the attached next hop; the label that
        // reaches it over MPLS is not this next hop's to push.
        let t = table_rows(vec![(
            "192.168.3.3/32",
            isis_mpls_via("10.0.12.2".parse().unwrap(), 16003, 7),
        )]);
        assert_eq!(
            attached_in(&t, "192.168.3.3"),
            Some(("10.0.12.2".parse().unwrap(), 7))
        );
    }

    #[test]
    fn attached_refuses_srv6_transport() {
        // Covered by a BGP-over-SRv6 route: reached through the
        // encapsulation, which a plain next hop does not carry.
        let sid = "fcbb:bbbb:3:40::";
        let t = table6(vec![("2001:db8:200::/64", bgp_srv6_via(sid, Some(2)))]);
        let gateway: Ipv6Addr = "2001:db8:200::1".parse().unwrap();
        let resolution = resolve_v6(&t, gateway);
        assert!(resolution.reachable);
        assert_eq!(attached(IpAddr::V6(gateway), &resolution), None);
    }

    #[test]
    fn attached_v6_is_the_link_local_of_the_covering_route() {
        let mut e = RibEntry::new(RibType::Isis);
        e.valid = true;
        let mut uni = NexthopUni::new("fe80::2".parse().unwrap(), 10, vec![]);
        uni.ifindex_origin = Some(7);
        e.nexthop = Nexthop::Uni(uni);
        let t = table6(vec![("2001:db8::3/128", e)]);
        let gateway: Ipv6Addr = "2001:db8::3".parse().unwrap();
        assert_eq!(
            attached(IpAddr::V6(gateway), &resolve_v6(&t, gateway)),
            Some(("fe80::2".parse().unwrap(), 7))
        );
    }

    #[test]
    fn an_attached_bgp_route_resolves_while_its_gateway_does() {
        // 172.20.0.0/16 is a BGP route through 192.168.3.3, which IS-IS
        // reaches: another next hop under it resolves through it, to
        // the attached next hop it forwards to.
        let t = table_rows(vec![
            ("172.20.0.0/16", bgp_attached("192.168.3.3", "10.0.12.2", 7)),
            ("192.168.3.3/32", isis_via("10.0.12.2", 7)),
        ]);
        let r = resolve_v4(&t, "172.20.0.1".parse().unwrap());
        assert!(r.reachable);
        assert_eq!(r.nexthops[0].addr, "10.0.12.2".parse::<IpAddr>().unwrap());
        assert_eq!(r.nexthops[0].ifindex, 7);
    }

    #[test]
    fn an_attached_bgp_route_does_not_hold_itself_up() {
        // The BGP route covers its own next hop. With the IS-IS host
        // route there, the next hop resolves through that.
        let mut t = table_rows(vec![
            (
                "192.168.3.0/24",
                bgp_attached("192.168.3.3", "10.0.12.2", 7),
            ),
            ("192.168.3.3/32", isis_via("10.0.12.2", 7)),
        ]);
        assert!(resolve_v4(&t, "192.168.3.3".parse().unwrap()).reachable);
        // Without it the longest match is the BGP route itself, which
        // still has the interface it was attached to. That is no
        // resolution: BGP has to hear that the next hop is gone.
        t.remove(&"192.168.3.3/32".parse().unwrap());
        assert!(!resolve_v4(&t, "192.168.3.3".parse().unwrap()).reachable);
        assert_eq!(attached_in(&t, "192.168.3.3"), None);
    }

    #[test]
    fn the_registry_attaches_only_what_is_tracked_by_what_was_told() {
        let t = table_rows(vec![("192.168.3.3/32", isis_via("10.0.12.2", 7))]);
        let gateway: IpAddr = "192.168.3.3".parse().unwrap();
        let other: IpNet = "10.99.0.0/24".parse().unwrap();
        let mut reg = NhtRegistry::default();
        // Nobody tracks it: left alone, though it resolves.
        assert_eq!(reg.attached(0, other, gateway), None);

        // Tracked, and its watcher not told anything yet.
        reg.register("bgp".into(), 0, gateway);
        assert_eq!(reg.attached(0, other, gateway), None);

        // Told: that resolution is the one used, in its table only.
        reg.entries.get_mut(&(0, gateway)).unwrap().resolution =
            resolve_v4(&t, "192.168.3.3".parse().unwrap());
        assert_eq!(
            reg.attached(0, other, gateway),
            Some(("10.0.12.2".parse().unwrap(), 7))
        );
        assert_eq!(reg.attached(7, other, gateway), None);
    }

    #[test]
    fn registry_dedup_and_refcount() {
        let mut reg = NhtRegistry::default();
        let nh: IpAddr = "10.0.0.8".parse().unwrap();
        assert!(reg.register("bgp".into(), 0, nh)); // first → fresh
        assert!(!reg.register("static".into(), 0, nh)); // second watcher → not fresh
        // Same address in a VRF is a distinct entry.
        assert!(reg.register("pim:vrf:red".into(), 7, nh));
        assert!(!reg.unregister("bgp", 0, nh)); // still has "static"
        assert!(reg.unregister("static", 0, nh)); // last global watcher → dropped
        assert!(reg.unregister("pim:vrf:red", 7, nh));
        assert!(reg.entries.is_empty());
    }
}
