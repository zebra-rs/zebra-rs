//! The next hops the routes a per-VRF BGP task installed go through.
//!
//! The RIB attaches a BGP route to the egress its next hop resolves to
//! only while BGP tracks that next hop (`rib::nht`), and the attached
//! route stays where it is until BGP sends it again. So the task registers
//! the next hops of what it installs, for its own table, and installs the
//! routes again when one resolves in another way.
//!
//! This is about forwarding only. Unlike the global instance
//! ([`super::super::nht::NexthopCache`]), best path in a VRF does not ask
//! whether a next hop resolves, nor at what cost.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;

use crate::rib::client::RibClient;
use crate::rib::entry::RibEntry;
use crate::rib::nht::NexthopResolution;
use crate::rib::{Message, Nexthop, NexthopUni};

#[derive(Debug, Default)]
struct Tracked {
    /// What the RIB last said, `None` until it answers the registration.
    told: Option<NexthopResolution>,
    prefixes: BTreeSet<IpNet>,
}

#[derive(Debug)]
pub struct VrfNexthops {
    /// The name the task is registered with at the RIB.
    proto: String,
    table_id: u32,
    nexthops: BTreeMap<IpAddr, Tracked>,
    routes: BTreeMap<IpNet, BTreeSet<IpAddr>>,
}

impl VrfNexthops {
    pub fn new(proto: String, table_id: u32) -> Self {
        Self {
            proto,
            table_id,
            nexthops: BTreeMap::new(),
            routes: BTreeMap::new(),
        }
    }

    /// `prefix` is about to be installed as `entry`, or withdrawn (`None`):
    /// register the next hops it is the first to use, and let go of those
    /// it was the last to use. To be called before the route is sent: on
    /// the same channel, the RIB has resolved the next hop when it comes
    /// to attach the route.
    pub fn installing(&mut self, rib: &RibClient, prefix: IpNet, entry: Option<&RibEntry>) {
        let new = entry.map(gateways).unwrap_or_default();
        let old = if new.is_empty() {
            self.routes.remove(&prefix)
        } else {
            self.routes.insert(prefix, new.clone())
        }
        .unwrap_or_default();
        for &nh in new.difference(&old) {
            let tracked = self.nexthops.entry(nh).or_insert_with(|| {
                let _ = rib.send(Message::NexthopRegister {
                    proto: self.proto.clone(),
                    nh,
                    vrf_id: self.table_id,
                });
                Tracked::default()
            });
            tracked.prefixes.insert(prefix);
        }
        for nh in old.difference(&new) {
            let Some(tracked) = self.nexthops.get_mut(nh) else {
                continue;
            };
            tracked.prefixes.remove(&prefix);
            if tracked.prefixes.is_empty() {
                self.nexthops.remove(nh);
                let _ = rib.send(Message::NexthopUnregister {
                    proto: self.proto.clone(),
                    nh: *nh,
                    vrf_id: self.table_id,
                });
            }
        }
    }

    /// The RIB says how `nh` resolves. Returns the prefixes to install
    /// again: none for the answer to a registration, by which the RIB
    /// attached the routes sent after it, and none when only the cost
    /// moved, which no installed route has.
    pub fn update(
        &mut self,
        table_id: u32,
        nh: IpAddr,
        mut resolution: NexthopResolution,
    ) -> Vec<IpNet> {
        if table_id != self.table_id {
            return Vec::new();
        }
        let Some(tracked) = self.nexthops.get_mut(&nh) else {
            return Vec::new();
        };
        resolution.metric = 0;
        match tracked.told.replace(resolution) {
            Some(old) if Some(&old) != tracked.told.as_ref() => {
                tracked.prefixes.iter().copied().collect()
            }
            _ => Vec::new(),
        }
    }
}

/// The gateways of `entry` the RIB may attach: not one that comes with its
/// interface, and not the end of a tunnel.
fn gateways(entry: &RibEntry) -> BTreeSet<IpAddr> {
    let plain = |uni: &&NexthopUni| {
        let link_local = matches!(uni.addr, IpAddr::V6(a) if a.is_unicast_link_local());
        uni.attachable() && uni.mpls_label.is_empty() && !link_local
    };
    match &entry.nexthop {
        Nexthop::Uni(uni) => Some(uni)
            .into_iter()
            .filter(plain)
            .map(|u| u.addr)
            .collect(),
        Nexthop::Multi(multi) => multi
            .nexthops
            .iter()
            .filter(plain)
            .map(|u| u.addr)
            .collect(),
        _ => BTreeSet::new(),
    }
}
