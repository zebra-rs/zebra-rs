//! IPv4 routes the kernel drops with an interface, without a word.
//!
//! The RIB mirrors the routes other programs put in the kernel from the
//! kernel's notifications. When an interface goes, the kernel reports the
//! IPv6 routes it takes along, but not the IPv4 ones: a program that lists
//! the routes finds them gone, and one that listens is told of the link or
//! the address only. The RIB draws the conclusion itself here, by the
//! kernel's rules (`fib_sync_down_dev`):
//!
//! | what happened | its IPv4 routes |
//! |---|---|
//! | set down | gone, but for those with a leg alive elsewhere |
//! | last IPv4 address gone | the same |
//! | deleted | gone, legs elsewhere or not |
//! | carrier lost | stay |
//!
//! A route through a next-hop object goes with the object, by rules of its
//! own (`rib::nexthop_object`).
//!
//! Moving an interface into a VRF or out of one sets it down and up again,
//! and the kernel says so.
//!
//! These run where the notification is handled, not from
//! [`Message::LinkDown`]: a route added again after the interface came back
//! is behind it in the same queue, and must not be taken for the one lost.
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use netlink_packet_route::link::LinkFlags;

use super::entry::{RibEntries, RibEntry};
use super::inst::RT_TABLE_MAIN;
use super::link::LinkAddr;
use super::{Link, LinkFlagsExt, Nexthop, Rib, RibType, RouteEntryV4};

/// The interfaces an IPv4 kernel route leaves by.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct KernelLinks {
    /// One for each leg; 0 for one the kernel did not name the interface
    /// of, which counts as alive. Empty for a discard route.
    links: Vec<u32>,
    /// The next-hop object the route goes through, 0 for none.
    pub object: u32,
}

/// An IPv4 route in a kernel table that is neither main nor a VRF's, for
/// `redistribute table`: as it is announced, and where it leaves by.
#[derive(Debug, Clone)]
pub struct TableRouteV4 {
    pub route: RouteEntryV4,
    pub links: KernelLinks,
}

/// Routes the kernel dropped: in the tables of the RIB, and among those
/// kept for `redistribute table`.
pub(super) struct LostRoutes {
    gone: Vec<(u32, Ipv4Net, RibEntry)>,
    stored: Vec<(u32, Ipv4Net)>,
}

/// What became of an interface.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Loss {
    Down,
    /// Its last IPv4 address is gone.
    Unaddressed,
    Deleted,
}

impl KernelLinks {
    /// None for a route that is not in the kernel by another program's
    /// doing, or an earlier run's: what zebra-rs installs is looked after
    /// by the next-hop groups.
    pub fn of(entry: &RibEntry) -> Option<Self> {
        let learned = entry.stale
            || matches!(
                entry.rtype,
                RibType::Kernel | RibType::Dhcp | RibType::Connected
            );
        learned.then(|| Self {
            links: match &entry.nexthop {
                Nexthop::Blackhole(_) => Vec::new(),
                Nexthop::Multi(multi) => multi
                    .nexthops
                    .iter()
                    .map(|uni| uni.ifindex_origin.unwrap_or(0))
                    .chain(multi.bare_links.iter().copied())
                    .collect(),
                _ => vec![entry.ifindex],
            },
            object: entry.kernel_object,
        })
    }

    /// Whether the kernel dropped the route when `loss` came over
    /// `ifindex`. `dead` tells of the other interfaces: whether a next hop
    /// there is of no use to the kernel.
    fn lost(&self, ifindex: u32, loss: Loss, dead: impl Fn(u32) -> bool) -> bool {
        self.object == 0
            && self.links.contains(&ifindex)
            && (loss == Loss::Deleted || self.links.iter().all(|&l| l == ifindex || dead(l)))
    }
}

/// What the kernel asks of an interface to keep the next-hop objects on it.
fn has_carrier(flags: LinkFlags) -> bool {
    flags.intersects(LinkFlags::Running | LinkFlags::LowerUp)
}

/// Whether the kernel has no IPv4 address on `link` left once `addr` is
/// deleted. A primary address takes the secondary ones of its subnet along,
/// unless the kernel is told to `promote` one of them.
///
/// The configuration may put any of them back: the routes are lost all the
/// same.
fn takes_last_ipv4(link: &Link, addr: &IpNet, promote: impl Fn() -> bool) -> bool {
    let IpNet::V4(subnet) = addr.trunc() else {
        return false;
    };
    let Some(held) = link.addr4.iter().find(|a| a.fib && a.addr == *addr) else {
        return false;
    };
    let mut others = link
        .addr4
        .iter()
        .filter(|a| a.fib && a.addr != *addr)
        .peekable();
    others.peek().is_none()
        || (!held.secondary && others.all(|a| a.addr.trunc() == IpNet::V4(subnet)) && !promote())
}

impl Rib {
    /// The flags of `ifindex` were `before`, and are what [`Self::links`]
    /// has now. Set down and without carrier are two things here, as they
    /// are to the kernel, and one to [`LinkFlagsExt::is_up`].
    pub(super) async fn ipv4_link_flags_changed(&mut self, ifindex: u32, before: LinkFlags) {
        let Some(now) = self.links.get(&ifindex).map(|link| link.flags) else {
            return;
        };
        match (before.is_admin_up(), now.is_admin_up()) {
            (true, false) => self.ipv4_routes_lost(ifindex, Loss::Down).await,
            (false, true) => {
                self.ipv4_unaddressed.remove(&ifindex);
            }
            _ => {}
        }
        let keeps_objects = |flags: LinkFlags| flags.is_admin_up() && has_carrier(flags);
        if keeps_objects(before) && !keeps_objects(now) {
            self.nexthop_objects_lose_link(ifindex).await;
        }
    }

    /// `ifindex` is no more, and is out of [`Self::links`].
    ///
    /// What is still connected through it goes as well, of both families.
    /// [`Self::link_down`] does that by the addresses of the link, which
    /// may be gone, as the link itself may, before it gets to run.
    pub(super) async fn ipv4_link_deleted(&mut self, ifindex: u32) {
        self.ipv4_unaddressed.remove(&ifindex);
        self.ipv4_routes_lost(ifindex, Loss::Deleted).await;
        self.nexthop_objects_lose_link(ifindex).await;
        let connected = |entries: &RibEntries| {
            entries
                .iter()
                .any(|e| e.is_connected() && e.ifindex == ifindex)
        };
        let mut left: Vec<(u32, Ipv6Net)> = Vec::new();
        for (table_id, table) in std::iter::once((RT_TABLE_MAIN, &self.table_v6))
            .chain(self.vrf_tables.iter().map(|(id, t)| (*id, &t.table_v6)))
        {
            left.extend(
                table
                    .iter()
                    .filter(|(_, entries)| connected(entries))
                    .map(|(prefix, _)| (table_id, prefix)),
            );
        }
        for (table_id, prefix) in left {
            let mut entry = RibEntry::new(RibType::Connected);
            entry.ifindex = ifindex;
            if table_id == RT_TABLE_MAIN {
                self.ipv6_route_del(&prefix, entry, table_id).await;
            } else {
                self.ipv6_route_del_vrf(table_id, &prefix, entry).await;
            }
        }
    }

    /// The kernel is about to lose `addr` of `ifindex`, or just has. To be
    /// called before the address is taken out of the link.
    pub(super) async fn ipv4_addr_lost(&mut self, ifindex: u32, addr: &IpNet) {
        let Some(link) = self.links.get(&ifindex) else {
            return;
        };
        let promote = || crate::fib::sysctl::sysctl_promote_secondaries(&link.name);
        if takes_last_ipv4(link, addr, promote) {
            self.ipv4_unaddressed.insert(ifindex);
            self.ipv4_routes_lost(ifindex, Loss::Unaddressed).await;
        }
    }

    /// Take out the routes the kernel dropped with `ifindex`, as if it had
    /// reported each of them.
    async fn ipv4_routes_lost(&mut self, ifindex: u32, loss: Loss) {
        let dead = |l: u32| {
            l != 0
                && (self.ipv4_unaddressed.contains(&l)
                    || self
                        .links
                        .get(&l)
                        .is_none_or(|link| !link.flags.is_admin_up()))
        };
        // The prefix route of an address goes and comes with the address,
        // which the configuration may be putting back at this moment.
        let of_address = |prefix: &Ipv4Net| {
            self.links.get(&ifindex).is_some_and(|link| {
                link.addr4
                    .iter()
                    .filter(|a| LinkAddr::has_connected_route(a))
                    .any(|a| a.addr.trunc() == IpNet::V4(*prefix))
            })
        };

        let lost = self.ipv4_routes_where(|entry, links| {
            links.lost(ifindex, loss, dead)
                && !entry.is_some_and(|(prefix, entry)| entry.is_connected() && of_address(prefix))
        });
        self.ipv4_routes_drop(lost).await;
    }

    /// The learned IPv4 routes `lost` says so of, in every table. A route
    /// kept for `redistribute table` has no entry to show it.
    pub(super) fn ipv4_routes_where(
        &self,
        lost: impl Fn(Option<(&Ipv4Net, &RibEntry)>, &KernelLinks) -> bool,
    ) -> LostRoutes {
        let mut gone: Vec<(u32, Ipv4Net, RibEntry)> = Vec::new();
        for (table_id, table) in std::iter::once((RT_TABLE_MAIN, &self.table))
            .chain(self.vrf_tables.iter().map(|(id, t)| (*id, &t.table)))
        {
            for (prefix, entries) in table.iter() {
                for entry in entries {
                    if KernelLinks::of(entry)
                        .is_some_and(|links| lost(Some((&prefix, entry)), &links))
                    {
                        gone.push((table_id, prefix, entry.clone()));
                    }
                }
            }
        }
        let stored: Vec<(u32, Ipv4Net)> = self
            .table_routes_v4
            .iter()
            .flat_map(|(table_id, routes)| {
                routes
                    .iter()
                    .filter(|(_, route)| lost(None, &route.links))
                    .map(|(prefix, _)| (*table_id, *prefix))
            })
            .collect();
        LostRoutes { gone, stored }
    }

    /// Take `lost` out as if the kernel had reported each deleted.
    pub(super) async fn ipv4_routes_drop(&mut self, lost: LostRoutes) {
        let LostRoutes { gone, stored } = lost;
        if !gone.is_empty() || !stored.is_empty() {
            crate::rib_trace!(
                RibRoute,
                "the kernel dropped {} IPv4 route(s) with an interface or next-hop object",
                gone.len() + stored.len()
            );
        }
        for (table_id, prefix, entry) in gone {
            if table_id == RT_TABLE_MAIN {
                self.ipv4_route_del(&prefix, entry, table_id).await;
            } else {
                self.ipv4_route_del_vrf(table_id, &prefix, entry).await;
            }
        }
        for (table_id, prefix) in stored {
            self.table_route_remove(table_id, prefix);
        }
    }
}

#[cfg(test)]
#[path = "tests/link_loss.rs"]
mod tests;
