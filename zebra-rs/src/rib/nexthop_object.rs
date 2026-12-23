//! Next-hop objects of other programs (`ip nexthop`), and the routes that
//! go through them (`ip route add ... nhid`).
//!
//! When an object goes, so do the routes through it, and the kernel reports
//! the object only. (IPv6 routes are reported too, unless
//! `net.ipv4.nexthop_compat_mode` is off.) A group that loses a member goes
//! on without it, and nothing is said of its routes. When an interface is
//! set down, loses its carrier or is deleted, the objects on it go, and not
//! even those are reported. They do not come back with the interface.
//!
//! So the RIB keeps the objects it can know a learned route to go through
//! ([`Rib::kernel_nexthops`]), and works out what became of the routes. An
//! object that is replaced needs nothing: the kernel reports its routes
//! again. Ours are not kept, they are looked after by [`Rib::nmap`].
use std::collections::{BTreeMap, BTreeSet};

use ipnet::{IpNet, Ipv6Net};

use super::entry::RibEntry;
use super::inst::RT_TABLE_MAIN;
use super::link_loss::KernelLinks;
use super::redist::{first_v4_nexthop, first_v6_nexthop};
use super::{Nexthop, Rib, RibEntries};
use crate::fib::FibNexthop;

/// What the loss of some objects came to.
#[derive(Debug, Default, PartialEq)]
struct Gone {
    /// The objects that are no more, the groups left without a member too.
    objects: BTreeSet<u32>,
    /// The members the other groups lost.
    members: BTreeMap<u32, Vec<FibNexthop>>,
}

/// Take `ids` out of `objects`, as the kernel does.
fn take_out(objects: &mut BTreeMap<u32, FibNexthop>, ids: &[u32]) -> Gone {
    let taken: BTreeMap<u32, FibNexthop> = ids
        .iter()
        .filter_map(|id| objects.remove(id).map(|object| (*id, object)))
        .collect();
    let mut gone = Gone {
        objects: taken.keys().copied().collect(),
        ..Default::default()
    };
    for (id, object) in objects.iter_mut() {
        let lost: Vec<FibNexthop> = object
            .group
            .iter()
            .filter_map(|member| taken.get(member).cloned())
            .collect();
        if lost.is_empty() {
            continue;
        }
        object.group.retain(|member| !taken.contains_key(member));
        if object.group.is_empty() {
            gone.objects.insert(*id);
        } else {
            gone.members.insert(*id, lost);
        }
    }
    objects.retain(|id, _| !gone.objects.contains(id));
    gone
}

/// Take the leg of `member` out of a multipath `entry`, and say whether it
/// had one. What is left of two legs is no multipath route.
fn drop_leg(entry: &mut RibEntry, member: &FibNexthop) -> bool {
    let Nexthop::Multi(multi) = &mut entry.nexthop else {
        return false;
    };
    let leg = multi.nexthops.iter().position(|uni| {
        Some(uni.addr) == member.gateway
            && (uni.ifindex_origin.is_none() || uni.ifindex_origin == member.ifindex)
    });
    if let Some(leg) = leg {
        multi.nexthops.remove(leg);
    } else if let Some(leg) = multi
        .bare_links
        .iter()
        .position(|link| Some(*link) == member.ifindex)
    {
        multi.bare_links.remove(leg);
    } else {
        return false;
    }
    match (&multi.nexthops[..], &multi.bare_links[..]) {
        ([uni], []) => {
            entry.ifindex = uni.ifindex_origin.unwrap_or(0);
            entry.nexthop = Nexthop::Uni(uni.clone());
        }
        ([], [link]) => {
            entry.ifindex = *link;
            entry.nexthop = Nexthop::default();
        }
        _ => {}
    }
    true
}

/// Whether redistribution describes both the same way.
fn same_first_leg(a: &RibEntry, b: &RibEntry) -> bool {
    let first = |e: &RibEntry| {
        (
            e.ifindex,
            first_v4_nexthop(&e.nexthop),
            first_v6_nexthop(&e.nexthop),
        )
    };
    first(a) == first(b)
}

/// Take the legs of lost members out of the entries at one prefix. The
/// selected one before and after, if it is among them.
fn drop_legs(
    entries: &mut RibEntries,
    members: &BTreeMap<u32, Vec<FibNexthop>>,
) -> Option<(RibEntry, RibEntry)> {
    let mut changed = None;
    for entry in entries.iter_mut() {
        let Some(lost) = members.get(&entry.kernel_object) else {
            continue;
        };
        let before = entry.selected.then(|| entry.clone());
        let mut any = false;
        for member in lost {
            any |= drop_leg(entry, member);
        }
        if let (true, Some(before)) = (any, before) {
            changed = Some((before, entry.clone()));
        }
    }
    changed
}

impl Rib {
    /// The kernel has `object`, made just now or changed, or found at
    /// startup. One of ours is kept only if it is an earlier run's.
    pub(super) async fn nexthop_object_added(&mut self, object: FibNexthop, startup: bool) {
        let id = object.id;
        if object.ours && !startup && !self.kernel_nexthops.contains_key(&id) {
            return;
        }
        let group = object.group.clone();
        let Some(before) = self.kernel_nexthops.insert(id, object) else {
            return;
        };
        let lost: Vec<FibNexthop> = before
            .group
            .iter()
            .filter(|member| !group.contains(member))
            .filter_map(|member| self.kernel_nexthops.get(member).cloned())
            .collect();
        if !lost.is_empty() && !group.is_empty() {
            self.nexthop_members_lost(&BTreeMap::from([(id, lost)]));
        }
    }

    /// A route goes through object `entry.kernel_object`. One that was
    /// never reported is kept as well as the route describes it.
    pub(super) fn nexthop_object_named(&mut self, entry: &RibEntry) {
        let id = entry.kernel_object;
        if id == 0 {
            return;
        }
        self.kernel_nexthops
            .entry(id)
            .or_insert_with(|| FibNexthop {
                id,
                ours: false,
                gateway: match &entry.nexthop {
                    Nexthop::Uni(uni) => Some(uni.addr),
                    _ => None,
                },
                ifindex: (entry.ifindex != 0).then_some(entry.ifindex),
                group: Vec::new(),
            });
    }

    /// The objects on `ifindex` are gone, with its carrier at the latest.
    pub(super) async fn nexthop_objects_lose_link(&mut self, ifindex: u32) {
        let ids: Vec<u32> = self
            .kernel_nexthops
            .values()
            .filter(|object| object.ifindex == Some(ifindex))
            .map(|object| object.id)
            .collect();
        self.nexthop_objects_gone(&ids).await;
    }

    /// The kernel removed the objects `ids`: take out the routes it dropped
    /// with them, and what the others lost.
    pub(super) async fn nexthop_objects_gone(&mut self, ids: &[u32]) {
        let gone = take_out(&mut self.kernel_nexthops, ids);
        // Most of the objects that come and go are ours: do not look
        // through the tables for those.
        if gone.objects.is_empty() {
            return;
        }
        let through = |object: u32| gone.objects.contains(&object);
        let lost = self.ipv4_routes_where(|_, links: &KernelLinks| through(links.object));
        self.ipv4_routes_drop(lost).await;

        let mut lost: Vec<(u32, Ipv6Net, RibEntry)> = Vec::new();
        for (table_id, table) in std::iter::once((RT_TABLE_MAIN, &self.table_v6))
            .chain(self.vrf_tables.iter().map(|(id, t)| (*id, &t.table_v6)))
        {
            for (prefix, entries) in table.iter() {
                lost.extend(
                    entries
                        .iter()
                        .filter(|entry| through(entry.kernel_object))
                        .map(|entry| (table_id, prefix, entry.clone())),
                );
            }
        }
        for (table_id, prefix, entry) in lost {
            if table_id == RT_TABLE_MAIN {
                self.ipv6_route_del(&prefix, entry, table_id).await;
            } else {
                self.ipv6_route_del_vrf(table_id, &prefix, entry).await;
            }
        }
        if !gone.members.is_empty() {
            self.nexthop_members_lost(&gone.members);
        }
    }

    /// The routes through these groups have a leg less, or several.
    fn nexthop_members_lost(&mut self, members: &BTreeMap<u32, Vec<FibNexthop>>) {
        let mut changed: Vec<(u32, IpNet, RibEntry, RibEntry)> = Vec::new();
        let mut look = |vrf_id: u32, prefix: IpNet, entries: &mut RibEntries| {
            if let Some((before, after)) = drop_legs(entries, members) {
                changed.push((vrf_id, prefix, before, after));
            }
        };
        for (prefix, entries) in self.table.iter_mut() {
            look(0, prefix.into(), entries);
        }
        for (prefix, entries) in self.table_v6.iter_mut() {
            look(0, prefix.into(), entries);
        }
        for (vrf_id, tables) in self.vrf_tables.iter_mut() {
            for (prefix, entries) in tables.table.iter_mut() {
                look(*vrf_id, prefix.into(), entries);
            }
            for (prefix, entries) in tables.table_v6.iter_mut() {
                look(*vrf_id, prefix.into(), entries);
            }
        }
        if changed.is_empty() {
            return;
        }
        for (vrf_id, prefix, before, after) in &changed {
            // Subscribers are told of the first leg only. The route itself
            // is still there, so they get its new form and no `RouteDel`:
            // BGP would withdraw the prefix, only to announce it again.
            if same_first_leg(before, after) {
                continue;
            }
            let (filters, watch, registry) = (
                &self.redist_filters,
                &self.redist_default_watch,
                &self.client_registry,
            );
            let after = Some(after);
            match prefix {
                IpNet::V4(p) => super::redist::notify_v4_delta(
                    filters, watch, registry, p, None, after, *vrf_id,
                ),
                IpNet::V6(p) => super::redist::notify_v6_delta(
                    filters, watch, registry, p, None, after, *vrf_id,
                ),
            }
        }
        self.nht_recompute_and_notify();
        self.schedule_rib_sync();
    }
}

#[cfg(test)]
#[path = "tests/nexthop_object.rs"]
mod tests;
