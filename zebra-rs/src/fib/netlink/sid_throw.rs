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
//! What is found there can send the packet to another SID, and each time
//! the lookup starts in the VRF's table again:
//!
//! - A route that encapsulates in its turn: a TI-LFA repair, or the
//!   locator of a dead node behind a Mirror SID. So a table that has SRv6
//!   routes needs the throw routes of the SIDs of the main table's SRv6
//!   routes as well.
//! - A SID of this node that does: a Binding SID (End.B6.Encaps), or a
//!   SID redirected to a Mirror SID. Its segments count like a route's.
//! - A SID of this node in the middle of a segment list (End), which goes
//!   on to the next segment. So all segments of a list have a throw
//!   route, and not the first alone.
//!
//! A SID the VRF has a route of its own to has none ([`sids_in_main`]):
//! the throw route would take its packets out of the VRF.
//!
//! [`SidThrows`] counts the users of each table that need a SID, so that
//! its throw route is there before the first of them and goes after the
//! last.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv6Addr;

use ipnet::{IpNet, Ipv6Net};
use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteLwTunnelEncap, RouteMessage, RouteProtocol, RouteScope,
    RouteSeg6IpTunnel, RouteSeg6LocalIpTunnel, RouteType,
};

use super::handle::{route_key, set_route_table};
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

/// The SIDs the packets `nexthop` encapsulates pass whose way is in the
/// main table, for a route of `table_id`. All the paths count, a backup
/// and one that does not resolve now as well: the kernel moves between
/// the paths of a next-hop group without the route being installed again.
///
/// A path of a VRF that came without an interface is resolved in the
/// VRF's table: its SID is behind a neighbor of the VRF, and so it is
/// when the interface it came with is in the VRF (`in_vrf`). What BGP
/// imports, and what goes through such a route, names an interface of the
/// core.
pub fn sids_in_main(
    nexthop: &Nexthop,
    table_id: u32,
    in_vrf: impl Fn(u32) -> bool,
) -> BTreeSet<Ipv6Addr> {
    let segs = |uni: &NexthopUni| {
        let by_main =
            table_id == RT_TABLE_MAIN || uni.ifindex_origin.is_some_and(|ifindex| !in_vrf(ifindex));
        if by_main {
            uni.segs.clone()
        } else {
            Vec::new()
        }
    };
    match nexthop {
        Nexthop::Uni(uni) => segs(uni).into_iter().collect(),
        Nexthop::Multi(multi) => multi.nexthops.iter().flat_map(segs).collect(),
        Nexthop::List(list) => list.iter_unis().flat_map(segs).collect(),
        Nexthop::Protect(protect) => protect.iter_unis().flat_map(segs).collect(),
        Nexthop::Link(_) | Nexthop::Blackhole(_) => BTreeSet::new(),
    }
}

/// An SRv6 route an earlier run left: it forwards until this run replaces
/// or sweeps it, and needs its throw routes as long.
#[derive(Debug, PartialEq, Eq)]
pub struct Leftover {
    pub table_id: u32,
    pub prefix: IpNet,
    pub priority: u32,
    /// Each SID, with the interface of its path when the kernel named one.
    pub sids: BTreeSet<(Ipv6Addr, Option<u32>)>,
}

/// `msg` of the startup dump as a [`Leftover`]; `None` when it is not one
/// of zebra-rs's or encapsulates nothing.
pub fn leftover(msg: &RouteMessage) -> Option<Leftover> {
    let ((table_id, prefix, priority), _, _) = route_key(msg)?;
    let mut sids = encap_sids(&msg.attributes, None);
    for attr in &msg.attributes {
        if let RouteAttribute::MultiPath(paths) = attr {
            for path in paths {
                sids.extend(encap_sids(&path.attributes, Some(path.interface_index)));
            }
        }
    }
    (!sids.is_empty()).then_some(Leftover {
        table_id,
        prefix,
        priority,
        sids,
    })
}

fn encap_sids(
    attributes: &[RouteAttribute],
    ifindex: Option<u32>,
) -> BTreeSet<(Ipv6Addr, Option<u32>)> {
    let ifindex = ifindex.or_else(|| {
        attributes.iter().find_map(|attr| match attr {
            RouteAttribute::Oif(ifindex) => Some(*ifindex),
            _ => None,
        })
    });
    let encaps = attributes.iter().filter_map(|attr| match attr {
        RouteAttribute::Encap(encaps) => Some(encaps),
        _ => None,
    });
    let mut sids = BTreeSet::new();
    for encap in encaps.flatten() {
        match encap {
            RouteLwTunnelEncap::Seg6(RouteSeg6IpTunnel::Seg6IpTunnel(seg6)) => {
                sids.extend(seg6.ipv6_sr_hdr.0.iter().flat_map(|srh| &srh.segments));
            }
            RouteLwTunnelEncap::Seg6Local(RouteSeg6LocalIpTunnel::Srh(srh)) => {
                sids.extend(&srh.segments);
            }
            _ => {}
        }
    }
    sids.into_iter()
        // The place of the packet's own destination in an inserted header.
        .filter(|sid: &Ipv6Addr| !sid.is_unspecified())
        .map(|sid| (sid, ifindex))
        .collect()
}

/// A throw route: its table and its SID.
pub type Throw = (u32, Ipv6Addr);

/// What sends to a SID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum User {
    /// The route to a prefix.
    Route(IpNet),
    /// A SID of this node, by the prefix it is installed at: the RIB has
    /// routes to the same ones, the locator of a dead node say.
    Sid(Ipv6Net),
    /// An earlier run's route, by its prefix and priority.
    Leftover(IpNet, u32),
}

/// The throw routes of the tables that end in an IPv6 unreachable
/// default, and the routes that need them. A table that is not
/// [opened](Self::open) has neither: the main table, whose routes are
/// counted for the others, and the table of a VRF device that is another
/// program's.
#[derive(Debug, Default)]
pub struct SidThrows {
    /// Those of the main table.
    main: Users,
    tables: BTreeMap<u32, Table>,
    /// What an earlier run left in the tables that are not open yet.
    leftovers: Vec<Leftover>,
    /// The throw routes the kernel refused.
    refused: BTreeSet<Throw>,
}

#[derive(Debug, Default)]
struct Table {
    users: Users,
    /// The SIDs whose throw route the kernel has.
    installed: BTreeSet<Ipv6Addr>,
}

/// The users of a table that send to a SID.
#[derive(Debug, Default)]
struct Users {
    /// The SIDs each needs.
    users: BTreeMap<User, BTreeSet<Ipv6Addr>>,
    /// How many need each SID.
    sids: BTreeMap<Ipv6Addr, usize>,
}

impl Users {
    /// `user` needs `sids` too.
    fn add(&mut self, user: User, sids: &BTreeSet<Ipv6Addr>) {
        if sids.is_empty() {
            return;
        }
        let held = self.users.entry(user).or_default();
        for sid in sids {
            if held.insert(*sid) {
                *self.sids.entry(*sid).or_default() += 1;
            }
        }
    }

    /// `user` needs no SID but `sids`. Returns those nothing needs any
    /// more.
    fn keep(&mut self, user: User, sids: &BTreeSet<Ipv6Addr>) -> Vec<Ipv6Addr> {
        let Some(held) = self.users.get_mut(&user) else {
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
            self.users.remove(&user);
        }
        unused
    }
}

impl SidThrows {
    /// An earlier run left this route.
    pub fn leftover(&mut self, route: Leftover) {
        if route.table_id != RT_TABLE_MAIN {
            self.leftovers.push(route);
        } else if matches!(route.prefix, IpNet::V6(_)) {
            let sids = route.sids.iter().map(|(sid, _)| *sid).collect();
            self.main
                .add(User::Leftover(route.prefix, route.priority), &sids);
        }
    }

    /// The earlier run's routes are out of the kernel, or replaced.
    /// Returns the throw routes nothing needs any more.
    pub fn leftovers_swept(&mut self) -> Vec<Throw> {
        self.leftovers.clear();
        let main = self.main.users.keys().map(|user| (RT_TABLE_MAIN, *user));
        let vrfs = self
            .tables
            .iter()
            .flat_map(|(id, table)| table.users.users.keys().map(|user| (*id, *user)));
        let left: Vec<_> = main
            .chain(vrfs)
            .filter(|(_, user)| matches!(user, User::Leftover(..)))
            .collect();
        left.into_iter()
            .flat_map(|(table_id, user)| self.settle(table_id, user, &BTreeSet::new()))
            .collect()
    }

    /// `table_id` ends in an unreachable default from now on. Returns the
    /// throw routes the routes already in it need first; `in_vrf` tells
    /// the interfaces of its VRF.
    pub fn open(&mut self, table_id: u32, in_vrf: impl Fn(u32) -> bool) -> Vec<Throw> {
        let table = self.tables.entry(table_id).or_default();
        for route in self.leftovers.extract_if(.., |r| r.table_id == table_id) {
            let sids = route
                .sids
                .iter()
                .filter(|(_, ifindex)| !ifindex.is_some_and(&in_vrf))
                .map(|(sid, _)| *sid)
                .collect();
            table
                .users
                .add(User::Leftover(route.prefix, route.priority), &sids);
        }
        self.missing(Some(table_id))
    }

    /// `table_id` goes, or its unreachable default does. Returns the SIDs
    /// whose throw routes are to be removed.
    pub fn close(&mut self, table_id: u32) -> BTreeSet<Ipv6Addr> {
        self.leftovers.retain(|route| route.table_id != table_id);
        self.refused.retain(|(id, _)| *id != table_id);
        self.tables
            .remove(&table_id)
            .map(|table| table.installed)
            .unwrap_or_default()
    }

    /// The tables that end in an unreachable default.
    pub fn open_tables(&self) -> Vec<u32> {
        self.tables.keys().copied().collect()
    }

    /// The kernel dropped every throw route.
    pub fn lost(&mut self) {
        for table in self.tables.values_mut() {
            table.installed.clear();
        }
    }

    /// The throw routes that are needed and not installed, of one table or
    /// of all.
    pub fn missing(&self, only: Option<u32>) -> Vec<Throw> {
        self.tables
            .iter()
            .filter(|(id, table)| {
                only.is_none_or(|only| only == **id) && !table.users.sids.is_empty()
            })
            .flat_map(|(id, table)| {
                let sids: BTreeSet<_> = table
                    .users
                    .sids
                    .keys()
                    .chain(self.main.sids.keys())
                    .collect();
                sids.into_iter()
                    .filter(|sid| !table.installed.contains(*sid))
                    .map(|sid| (*id, *sid))
            })
            .collect()
    }

    /// The kernel refused the throw route. Returns whether it is the first
    /// time.
    pub fn refused(&mut self, throw: Throw) -> bool {
        self.refused.insert(throw)
    }

    /// Whether the kernel refused a throw route that may still be needed.
    pub fn has_refused(&self) -> bool {
        !self.refused.is_empty()
    }

    /// The throw routes the kernel refused and something still needs, to
    /// be tried again.
    pub fn retry(&mut self) -> Vec<Throw> {
        if self.refused.is_empty() {
            return Vec::new();
        }
        let missing = self.missing(None);
        self.refused.retain(|throw| missing.contains(throw));
        self.refused.iter().copied().collect()
    }

    /// `user` is about to be installed and needs `sids`, beside those of
    /// what it may replace, which is still there. Returns the throw routes
    /// that are missing.
    pub fn hold(&mut self, table_id: u32, user: User, sids: &BTreeSet<Ipv6Addr>) -> Vec<Throw> {
        if sids.is_empty() {
            return Vec::new();
        }
        if table_id == RT_TABLE_MAIN {
            // An encapsulated packet is an IPv6 one: an IPv4 route of the
            // main table is not on its way.
            if matches!(user, User::Route(IpNet::V4(_))) {
                return Vec::new();
            }
            self.main.add(user, sids);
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
        table.users.add(user, sids);
        want.difference(&table.installed)
            .map(|sid| (table_id, *sid))
            .collect()
    }

    /// The kernel took the throw route.
    pub fn installed(&mut self, (table_id, sid): Throw) {
        if let Some(table) = self.tables.get_mut(&table_id) {
            table.installed.insert(sid);
        }
        self.refused.remove(&(table_id, sid));
    }

    /// `user` is what it will be, and needs `sids` and no other; none when
    /// it is gone. Returns the throw routes nothing needs any more.
    pub fn settle(&mut self, table_id: u32, user: User, sids: &BTreeSet<Ipv6Addr>) -> Vec<Throw> {
        if table_id == RT_TABLE_MAIN {
            let unused = self.main.keep(user, sids);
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
        let unused = table.users.keep(user, sids);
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
