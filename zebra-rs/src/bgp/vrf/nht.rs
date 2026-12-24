//! The next hops the routes a per-VRF BGP task installed go through.
//!
//! The RIB attaches a BGP route to the egress its next hop resolves to
//! only while BGP tracks that next hop (`rib::nht`), and the attached
//! route stays where it is until BGP sends it again. So the task registers
//! the next hops of what it installs, for its own table, and installs the
//! routes again when one resolves in another way.
//!
//! Unlike in the global instance ([`super::super::nht::NexthopCache`]),
//! best path in a VRF does not ask whether a next hop resolves, nor at what
//! cost, but for one case: a path whose own prefix holds its next hop, as
//! when a CE announces the loopback it peers from. Installed over a shorter
//! route it would be what its next hop resolves by, which the RIB does not
//! follow: every route through that next hop would lose its egress. Such a
//! path waits for the RIB's answer and is a candidate while another route
//! resolves its next hop, by the rule of the global instance
//! ([`resolves_through_itself`]).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;

use crate::bgp::nht::{NhtDep, nht_tracked_target, resolves_through_itself};
use crate::bgp::route::BgpRib;
use crate::rib::client::RibClient;
use crate::rib::entry::RibEntry;
use crate::rib::nht::{NexthopResolution, NhtCovering};
use crate::rib::{Message, Nexthop, NexthopUni};

#[derive(Debug, Default)]
struct Tracked {
    /// What the RIB last said, `None` until it answers the registration.
    told: Option<NexthopResolution>,
    /// The gateways on the way, of the same answer
    /// ([`NexthopResolution::via`]): no installed route depends on them.
    via: BTreeMap<IpAddr, NhtCovering>,
    /// The installed routes through it.
    prefixes: BTreeSet<IpNet>,
    /// The prefixes that hold it and have a path through it, installed or
    /// not.
    holders: BTreeSet<IpNet>,
}

impl Tracked {
    /// Whether the next hop, `nh`, resolves without a route to `prefix`,
    /// which holds it: neither it nor a gateway on the way would go by that
    /// route. Not while the RIB has yet to answer, and not while it does
    /// not resolve: that may be the doing of `prefix`.
    fn resolves_without(&self, prefix: IpNet, nh: IpAddr) -> bool {
        let dep = match prefix {
            IpNet::V4(p) => NhtDep::V4(p),
            IpNet::V6(p) => NhtDep::V6(p),
        };
        let through = |target, covering| resolves_through_itself(&dep, target, covering);
        self.told.as_ref().is_some_and(|r| {
            r.reachable
                && !through(nh, r.covering.as_ref())
                && !self.via.iter().any(|(&gw, c)| through(gw, Some(c)))
        })
    }
}

/// What is to be done when the RIB says that a next hop resolves in another
/// way.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Moved {
    /// The best path stays: install it again.
    pub reinstall: Vec<IpNet>,
    /// A path became, or no longer is, a candidate
    /// ([`VrfNexthops::is_candidate`]).
    pub reselect: Vec<IpNet>,
}

#[derive(Debug)]
pub struct VrfNexthops {
    /// The name the task is registered with at the RIB.
    proto: String,
    table_id: u32,
    nexthops: BTreeMap<IpAddr, Tracked>,
    routes: BTreeMap<IpNet, BTreeSet<IpAddr>>,
    /// The next hops each prefix holds itself: the inverse of
    /// [`Tracked::holders`].
    held: BTreeMap<IpNet, BTreeSet<IpAddr>>,
    /// The prefixes whose paths may have changed under `held`, for the
    /// event loop to look at ([`Self::take_unsettled`]).
    unsettled: BTreeSet<IpNet>,
}

impl VrfNexthops {
    pub fn new(proto: String, table_id: u32) -> Self {
        Self {
            proto,
            table_id,
            nexthops: BTreeMap::new(),
            routes: BTreeMap::new(),
            held: BTreeMap::new(),
            unsettled: BTreeSet::new(),
        }
    }

    /// The state of `nh`, created and registered with the RIB when nothing
    /// used it.
    fn tracked(&mut self, rib: &RibClient, nh: IpAddr) -> &mut Tracked {
        self.nexthops.entry(nh).or_insert_with(|| {
            let _ = rib.send(Message::NexthopRegister {
                proto: self.proto.clone(),
                nh,
                vrf_id: self.table_id,
            });
            Tracked::default()
        })
    }

    /// Let go of `nh` when nothing uses it any more.
    fn release(&mut self, rib: &RibClient, nh: IpAddr) {
        let unused = |t: &Tracked| t.prefixes.is_empty() && t.holders.is_empty();
        if self.nexthops.get(&nh).is_some_and(unused) {
            self.nexthops.remove(&nh);
            let _ = rib.send(Message::NexthopUnregister {
                proto: self.proto.clone(),
                nh,
                vrf_id: self.table_id,
            });
        }
    }

    /// A path to `prefix` through `nh` was received: whether it is a
    /// candidate. A next hop its prefix holds is registered, and the path
    /// is none until the RIB has answered.
    pub fn received(&mut self, rib: &RibClient, prefix: IpNet, nh: IpAddr) -> bool {
        if !holds(prefix, nh) {
            return true;
        }
        self.held.entry(prefix).or_default().insert(nh);
        // The inbound policy may yet deny the path, which is not told here.
        self.unsettled.insert(prefix);
        let tracked = self.tracked(rib, nh);
        tracked.holders.insert(prefix);
        tracked.resolves_without(prefix, nh)
    }

    /// The paths to `prefix` changed and are now `paths`: remember to look
    /// at them when one of them is, or was, through a next hop the prefix
    /// holds. Several ways lead a path into the table without
    /// [`Self::received`], or with another next hop than it was asked for:
    /// the inbound policy sets one.
    pub fn paths_changed(&mut self, prefix: IpNet, paths: &[BgpRib]) {
        if self.held.contains_key(&prefix)
            || paths
                .iter()
                .any(|p| !p.nexthop_reachable || held_nexthop(prefix, p).is_some())
        {
            self.unsettled.insert(prefix);
        }
    }

    /// The prefixes [`Self::paths_changed`] remembered.
    pub fn take_unsettled(&mut self) -> BTreeSet<IpNet> {
        std::mem::take(&mut self.unsettled)
    }

    /// Follow the next hops `prefix` holds itself, of its `paths`.
    pub fn follow(&mut self, rib: &RibClient, prefix: IpNet, paths: &[BgpRib]) {
        let new: BTreeSet<IpAddr> = paths
            .iter()
            .filter_map(|p| held_nexthop(prefix, p))
            .collect();
        let old = if new.is_empty() {
            self.held.remove(&prefix)
        } else {
            self.held.insert(prefix, new.clone())
        }
        .unwrap_or_default();
        for &nh in &new {
            self.tracked(rib, nh).holders.insert(prefix);
        }
        for &nh in old.difference(&new) {
            if let Some(tracked) = self.nexthops.get_mut(&nh) {
                tracked.holders.remove(&prefix);
            }
            self.release(rib, nh);
        }
    }

    /// Whether `path`, a path to `prefix`, may be selected. That is of the
    /// path and not of its next hop: a route from the VPN has the router ID
    /// for one, which a CE may name too.
    pub fn is_candidate(&self, prefix: IpNet, path: &BgpRib) -> bool {
        held_nexthop(prefix, path).is_none_or(|nh| {
            self.nexthops
                .get(&nh)
                .is_some_and(|t| t.resolves_without(prefix, nh))
        })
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
            self.tracked(rib, nh).prefixes.insert(prefix);
        }
        for &nh in old.difference(&new) {
            if let Some(tracked) = self.nexthops.get_mut(&nh) {
                tracked.prefixes.remove(&prefix);
            }
            self.release(rib, nh);
        }
    }

    /// The RIB says how `nh` resolves. No prefix is to be installed again
    /// for the answer to a registration, by which the RIB attached the
    /// routes sent after it, and none when only the cost moved, which no
    /// installed route has.
    pub fn update(
        &mut self,
        table_id: u32,
        nh: IpAddr,
        mut resolution: NexthopResolution,
    ) -> Moved {
        if table_id != self.table_id {
            return Moved::default();
        }
        let Some(tracked) = self.nexthops.get_mut(&nh) else {
            return Moved::default();
        };
        let candidates = |t: &Tracked| -> BTreeSet<IpNet> {
            let holders = t.holders.iter().copied();
            holders.filter(|&p| t.resolves_without(p, nh)).collect()
        };
        let before = candidates(tracked);
        resolution.metric = 0;
        tracked.via = std::mem::take(&mut resolution.via);
        let old = tracked.told.replace(resolution);
        let after = candidates(tracked);
        let reselect: Vec<IpNet> = before.symmetric_difference(&after).copied().collect();
        let reinstall = if old.is_some() && old != tracked.told {
            let installed = tracked.prefixes.iter().copied();
            installed.filter(|p| !reselect.contains(p)).collect()
        } else {
            Vec::new()
        };
        Moved {
            reinstall,
            reselect,
        }
    }
}

/// Whether a route to `prefix` could be what `nh` resolves by. A default
/// route never is.
fn holds(prefix: IpNet, nh: IpAddr) -> bool {
    prefix.prefix_len() != 0 && prefix.contains(&nh)
}

/// The next hop of `path`, a path to `prefix`, when the prefix holds it. Not
/// that of a route of this router or from the VPN, which has no next hop to
/// resolve in the VRF, nor an SRv6 SID.
fn held_nexthop(prefix: IpNet, path: &BgpRib) -> Option<IpAddr> {
    if path.is_originated() || path.attr.srv6_l3_sid().is_some() {
        return None;
    }
    nht_tracked_target(path).filter(|&nh| holds(prefix, nh))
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
