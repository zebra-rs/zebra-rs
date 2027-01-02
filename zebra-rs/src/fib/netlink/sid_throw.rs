//! The way out of a VRF's IPv6 table for the packets its SRv6 routes
//! encapsulate.
//!
//! A packet of a VRF that a route encapsulates (`encap seg6`, for an
//! IPv4 or an IPv6 packet inside) is looked up a second time, by its
//! outer destination: the first SID of the route. It came in on the
//! VRF's device, so that lookup starts in the VRF's table as well, while
//! the way to the SID is in the main table. The `unreachable default`
//! the VRF's IPv6 table ends in would stop it there. A route
//!
//! ```text
//! throw <first SID>/128 metric 1
//! ```
//!
//! in the VRF's table ends the lookup in that table without an answer,
//! and the kernel goes on to the main table. It names no next hop, so it
//! has nothing to follow when the way to the SID changes.
//!
//! The route found there can encapsulate in its turn: a TI-LFA repair,
//! or the locator of a dead node behind a Mirror SID. Then there is one
//! more lookup, by that route's first SID, and it starts in the VRF's
//! table again. So a table that has SRv6 routes needs the throw routes of
//! the first SIDs of the main table's SRv6 routes as well.
//!
//! [`SidThrows`] counts the routes of each table that need a SID, so
//! that its throw route is there before the first of them and goes after
//! the last.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use ipnet::IpNet;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};

use super::handle::set_route_table;
use crate::rib::inst::RT_TABLE_MAIN;
use crate::rib::{Nexthop, NexthopUni};

/// The metric of a throw route: the lowest the kernel takes for IPv6,
/// where 0 stands for 1024. A route of the VRF to the SID's own address,
/// one a CE advertises say, is then not taken before it, and does not
/// draw the encapsulated packets into the VRF. Nor is it ever at this
/// metric, where it would replace the throw route: see
/// [`kernel_priorities`](crate::rib::route::kernel_priorities).
pub const SID_THROW_METRIC: u32 = 1;

/// The throw route of `sid` in `table_id`. It is installed under
/// `RTPROT_ZEBRA`, by which the startup dump knows one an earlier run
/// left ([`is_sid_throw`]).
pub fn sid_throw(table_id: u32, sid: Ipv6Addr) -> RouteMessage {
    let mut msg = RouteMessage::default();
    msg.header.address_family = AddressFamily::Inet6;
    msg.header.destination_prefix_length = 128;
    set_route_table(&mut msg, table_id);
    msg.header.protocol = RouteProtocol::Zebra;
    msg.header.scope = RouteScope::Universe;
    msg.header.kind = RouteType::Throw;
    msg.attributes
        .push(RouteAttribute::Destination(RouteAddress::Inet6(sid)));
    msg.attributes
        .push(RouteAttribute::Priority(SID_THROW_METRIC));
    msg
}

/// Whether a kernel route is a throw route zebra-rs installed.
pub fn is_sid_throw(msg: &RouteMessage) -> bool {
    msg.header.kind == RouteType::Throw
        && msg.header.protocol == RouteProtocol::Zebra
        && msg.header.address_family == AddressFamily::Inet6
        && msg.header.destination_prefix_length == 128
}

/// The SIDs the packets `nexthop` encapsulates are sent to: the first of
/// each segment list. All the paths count, a backup and one that does
/// not resolve now as well: the kernel moves between the paths of a
/// next-hop group without the route being installed again.
pub fn first_sids(nexthop: &Nexthop) -> BTreeSet<Ipv6Addr> {
    fn first(uni: &NexthopUni) -> Option<Ipv6Addr> {
        uni.segs.first().copied()
    }
    match nexthop {
        Nexthop::Uni(uni) => first(uni).into_iter().collect(),
        Nexthop::Multi(multi) => multi.nexthops.iter().filter_map(first).collect(),
        Nexthop::List(list) => list.iter_unis().filter_map(first).collect(),
        Nexthop::Protect(protect) => protect.iter_unis().filter_map(first).collect(),
        Nexthop::Link(_) | Nexthop::Blackhole(_) => BTreeSet::new(),
    }
}

/// A throw route: its table and its SID.
pub type Throw = (u32, Ipv6Addr);

/// The throw routes of the tables that end in an IPv6 unreachable
/// default, and the routes that need them. A table that is not
/// [opened](Self::open) has neither: the main table, whose routes are
/// counted for the others, and the table of a VRF device that is another
/// program's.
#[derive(Debug, Default)]
pub struct SidThrows {
    /// The routes of the main table.
    main: Users,
    tables: BTreeMap<u32, Table>,
}

#[derive(Debug, Default)]
struct Table {
    users: Users,
    /// The SIDs whose throw route the kernel has.
    installed: BTreeSet<Ipv6Addr>,
}

/// The routes of a table that send to a SID.
#[derive(Debug, Default)]
struct Users {
    /// The SIDs each route needs.
    routes: BTreeMap<IpNet, BTreeSet<Ipv6Addr>>,
    /// How many routes need each SID.
    sids: BTreeMap<Ipv6Addr, usize>,
}

impl Users {
    /// The route to `prefix` needs `sids` too.
    fn add(&mut self, prefix: IpNet, sids: &BTreeSet<Ipv6Addr>) {
        if sids.is_empty() {
            return;
        }
        let held = self.routes.entry(prefix).or_default();
        for sid in sids {
            if held.insert(*sid) {
                *self.sids.entry(*sid).or_default() += 1;
            }
        }
    }

    /// The route to `prefix` needs no SID but `sids`. Returns those no
    /// route needs any more.
    fn keep(&mut self, prefix: IpNet, sids: &BTreeSet<Ipv6Addr>) -> Vec<Ipv6Addr> {
        let Some(held) = self.routes.get_mut(&prefix) else {
            return Vec::new();
        };
        let mut unused = Vec::new();
        for sid in held.extract_if(.., |sid| !sids.contains(sid)) {
            if let Some(users) = self.sids.get_mut(&sid) {
                *users -= 1;
                if *users == 0 {
                    self.sids.remove(&sid);
                    unused.push(sid);
                }
            }
        }
        if held.is_empty() {
            self.routes.remove(&prefix);
        }
        unused
    }
}

impl SidThrows {
    /// `table_id` ends in an unreachable default from now on.
    pub fn open(&mut self, table_id: u32) {
        self.tables.entry(table_id).or_default();
    }

    /// `table_id` goes, or its unreachable default does. Returns the SIDs
    /// whose throw routes are to be removed.
    pub fn close(&mut self, table_id: u32) -> BTreeSet<Ipv6Addr> {
        self.tables
            .remove(&table_id)
            .map(|table| table.installed)
            .unwrap_or_default()
    }

    /// The route to `prefix` is about to be installed and needs `sids`,
    /// beside those of the route it may replace, which is still there.
    /// Returns the throw routes that are missing.
    pub fn hold(&mut self, table_id: u32, prefix: IpNet, sids: &BTreeSet<Ipv6Addr>) -> Vec<Throw> {
        if sids.is_empty() {
            return Vec::new();
        }
        if table_id == RT_TABLE_MAIN {
            // An encapsulated packet is an IPv6 one: an IPv4 route of the
            // main table is not on its way.
            if matches!(prefix, IpNet::V4(_)) {
                return Vec::new();
            }
            self.main.add(prefix, sids);
            return self
                .tables
                .iter()
                .filter(|(_, table)| !table.users.sids.is_empty())
                .flat_map(|(id, table)| {
                    sids.difference(&table.installed)
                        .map(move |sid| (*id, *sid))
                })
                .collect();
        }
        let Some(table) = self.tables.get_mut(&table_id) else {
            return Vec::new();
        };
        let mut want = sids.clone();
        if table.users.sids.is_empty() {
            // The first SRv6 route of the table.
            want.extend(self.main.sids.keys());
        }
        table.users.add(prefix, sids);
        want.difference(&table.installed)
            .map(|sid| (table_id, *sid))
            .collect()
    }

    /// The kernel took the throw route.
    pub fn installed(&mut self, (table_id, sid): Throw) {
        if let Some(table) = self.tables.get_mut(&table_id) {
            table.installed.insert(sid);
        }
    }

    /// The route to `prefix` is what it will be, and needs `sids` and no
    /// other; none when there is no route. Returns the throw routes
    /// nothing needs any more.
    pub fn settle(
        &mut self,
        table_id: u32,
        prefix: IpNet,
        sids: &BTreeSet<Ipv6Addr>,
    ) -> Vec<Throw> {
        if table_id == RT_TABLE_MAIN {
            let unused = self.main.keep(prefix, sids);
            let mut gone = Vec::new();
            for sid in unused {
                for (id, table) in &mut self.tables {
                    if !table.users.sids.contains_key(&sid) && table.installed.remove(&sid) {
                        gone.push((*id, sid));
                    }
                }
            }
            return gone;
        }
        let Some(table) = self.tables.get_mut(&table_id) else {
            return Vec::new();
        };
        let unused = table.users.keep(prefix, sids);
        if unused.is_empty() {
            return Vec::new();
        }
        if table.users.sids.is_empty() {
            // The last SRv6 route of the table.
            return std::mem::take(&mut table.installed)
                .into_iter()
                .map(|sid| (table_id, sid))
                .collect();
        }
        unused
            .into_iter()
            .filter(|sid| !self.main.sids.contains_key(sid) && table.installed.remove(sid))
            .map(|sid| (table_id, sid))
            .collect()
    }
}

#[cfg(test)]
#[path = "tests/sid_throw.rs"]
mod sid_throw_tests;
