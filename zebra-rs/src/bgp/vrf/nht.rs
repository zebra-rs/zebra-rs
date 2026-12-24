//! The next hops the routes a per-VRF BGP task installed go through.
//!
//! The RIB attaches a BGP route to the egress its next hop resolves to
//! only while BGP tracks that next hop (`rib::nht`), and the attached
//! route stays where it is until BGP sends it again. So the task registers
//! the next hops of what it installs, for its own table, and installs the
//! routes again when one resolves in another way.
//!
//! It follows the next hops of the paths of the CEs too, installed or not:
//! as in the global instance ([`super::super::nht::NexthopCache`]), a path
//! is a candidate while its next hop resolves, and not through the path
//! itself ([`resolves_through_itself`]). It waits for the RIB's answer
//! first. Best path in a VRF does not ask at what cost a next hop resolves.
//!
//! Such a route can come and go for ever: installed, it changes what its
//! own next hop resolves by, or that of a route it goes through, so that
//! one of them is withdrawn, which changes it back. Only a prefix that
//! holds an address another path resolves by can have a part in that
//! ([`VrfNexthops::supports`]). When a path to one has lost its next hop a
//! few times in a row, it waits before it is a candidate again, longer each
//! time ([`Damped`]). Other paths follow their next hops at once.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ipnet::IpNet;
use tokio::time::{Duration, Instant};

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
    /// The gateways on the way ([`NexthopResolution::via`]), of the last
    /// answer by which it resolved.
    via: BTreeMap<IpAddr, NhtCovering>,
    /// The installed routes through it.
    prefixes: BTreeSet<IpNet>,
    /// The prefixes with a path of a CE through it, installed or not.
    users: BTreeSet<IpNet>,
}

/// How often a path may lose its next hop before it has to wait.
const FREE_LOSSES: u32 = 3;
/// The first wait; it doubles with each loss, up to the last.
const FIRST_WAIT: Duration = Duration::from_secs(1);
const LAST_WAIT: Duration = Duration::from_secs(60);
/// The losses are forgotten when there was none for this long.
const FORGET: Duration = Duration::from_secs(180);
/// Between two paths that waited, for the RIB to say what the first one
/// did: let in together, they could go on as before.
const APART: Duration = Duration::from_millis(100);

/// The losses of a path to a prefix that supports others.
#[derive(Debug)]
struct Damped {
    losses: u32,
    last: Instant,
    /// It is no candidate until then.
    until: Option<Instant>,
}

impl Tracked {
    /// Whether the next hop, `nh`, resolves without a route to `prefix`:
    /// neither it nor a gateway on the way would go by that route. Not
    /// while the RIB has yet to answer.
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
    /// The next hops of the paths of the CEs to each prefix: the inverse of
    /// [`Tracked::users`].
    followed: BTreeMap<IpNet, BTreeSet<IpAddr>>,
    /// The gateways in [`Tracked::via`], with how many next hops go by each.
    gateways: BTreeMap<IpAddr, usize>,
    /// The prefixes whose paths may have changed under `followed`, for the
    /// event loop to look at ([`Self::take_unsettled`]).
    unsettled: BTreeSet<IpNet>,
    /// The paths, by prefix and next hop, that lost their next hop lately.
    damped: BTreeMap<(IpNet, IpAddr), Damped>,
    /// For a test without a RIB: every next hop resolves.
    #[cfg(test)]
    pub all_resolve: bool,
}

impl VrfNexthops {
    pub fn new(proto: String, table_id: u32) -> Self {
        Self {
            proto,
            table_id,
            nexthops: BTreeMap::new(),
            routes: BTreeMap::new(),
            followed: BTreeMap::new(),
            gateways: BTreeMap::new(),
            unsettled: BTreeSet::new(),
            damped: BTreeMap::new(),
            #[cfg(test)]
            all_resolve: false,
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
            #[cfg(test)]
            if self.all_resolve {
                let told = Some(NexthopResolution {
                    reachable: true,
                    ..Default::default()
                });
                return Tracked {
                    told,
                    ..Default::default()
                };
            }
            Tracked::default()
        })
    }

    /// Let go of `nh` when nothing uses it any more.
    fn release(&mut self, rib: &RibClient, nh: IpAddr) {
        let unused = |t: &Tracked| t.prefixes.is_empty() && t.users.is_empty();
        if self.nexthops.get(&nh).is_some_and(unused) {
            let gone = self.nexthops.remove(&nh).unwrap_or_default();
            self.replace_gateways(&gone.via, &BTreeMap::new());
            let _ = rib.send(Message::NexthopUnregister {
                proto: self.proto.clone(),
                nh,
                vrf_id: self.table_id,
            });
        }
    }

    /// Count the gateways of `new` in place of those of `old`.
    fn replace_gateways(
        &mut self,
        old: &BTreeMap<IpAddr, NhtCovering>,
        new: &BTreeMap<IpAddr, NhtCovering>,
    ) {
        for &gw in new.keys() {
            *self.gateways.entry(gw).or_default() += 1;
        }
        for &gw in old.keys() {
            if let Some(count) = self.gateways.get_mut(&gw) {
                *count -= 1;
                if *count == 0 {
                    self.gateways.remove(&gw);
                }
            }
        }
    }

    /// Whether `prefix` holds an address that a path resolves by, a next
    /// hop or a gateway on the way to one: only then does it matter to a
    /// next hop whether `prefix` is installed.
    fn supports(&self, prefix: IpNet) -> bool {
        let held = prefix.network()..=prefix.broadcast();
        prefix.prefix_len() != 0
            && (self.nexthops.range(held.clone()).next().is_some()
                || self.gateways.range(held).next().is_some())
    }

    fn waits(&self, prefix: IpNet, nh: IpAddr) -> bool {
        let damped = self.damped.get(&(prefix, nh));
        damped.is_some_and(|d| d.until.is_some())
    }

    /// The path to `prefix` through `nh`, a candidate until now, lost its
    /// next hop.
    fn lost(&mut self, prefix: IpNet, nh: IpAddr) {
        if !self.supports(prefix) {
            return;
        }
        let now = Instant::now();
        let damped = self.damped.entry((prefix, nh)).or_insert(Damped {
            losses: 0,
            last: now,
            until: None,
        });
        if now.duration_since(damped.last) >= FORGET {
            damped.losses = 0;
        }
        damped.losses += 1;
        damped.last = now;
        if let Some(doublings) = damped.losses.checked_sub(FREE_LOSSES + 1) {
            let wait = FIRST_WAIT * 2u32.pow(doublings.min(6));
            damped.until = Some(now + wait.min(LAST_WAIT));
        }
    }

    /// When the next path has waited long enough, if one waits.
    pub fn next_wait(&self) -> Option<Instant> {
        self.damped.values().filter_map(|d| d.until).min()
    }

    /// End the wait of the path whose time has come, for the event loop to
    /// look at its prefix. One at a time ([`APART`]).
    pub fn end_wait(&mut self) {
        let now = Instant::now();
        let due = self.damped.iter().filter_map(|(k, d)| Some((d.until?, *k)));
        let Some((_, first)) = due.min().filter(|(until, _)| *until <= now) else {
            return;
        };
        for (key, damped) in &mut self.damped {
            if *key == first {
                damped.until = None;
            } else {
                damped.until = damped.until.map(|until| until.max(now + APART));
            }
        }
        self.unsettled.insert(first.0);
        self.damped
            .retain(|_, d| d.until.is_some() || now.duration_since(d.last) < FORGET);
    }

    /// A path to `prefix` through `nh` was received: whether it is a
    /// candidate. It is none until the RIB has answered for `nh`.
    pub fn received(&mut self, rib: &RibClient, prefix: IpNet, nh: IpAddr) -> bool {
        self.followed.entry(prefix).or_default().insert(nh);
        // The inbound policy may yet deny the path, which is not told here.
        self.unsettled.insert(prefix);
        let tracked = self.tracked(rib, nh);
        tracked.users.insert(prefix);
        tracked.resolves_without(prefix, nh) && !self.waits(prefix, nh)
    }

    /// The paths to `prefix` changed and are now `paths`: remember to look
    /// at them when one of them is, or was, of a CE. Several ways lead a
    /// path into the table without [`Self::received`], or with another next
    /// hop than it was asked for: the inbound policy sets one.
    pub fn paths_changed(&mut self, prefix: IpNet, paths: &[BgpRib]) {
        if self.followed.contains_key(&prefix)
            || paths
                .iter()
                .any(|p| !p.nexthop_reachable || followed_nexthop(p).is_some())
        {
            self.unsettled.insert(prefix);
        }
    }

    /// The prefixes [`Self::paths_changed`] remembered.
    pub fn take_unsettled(&mut self) -> BTreeSet<IpNet> {
        std::mem::take(&mut self.unsettled)
    }

    /// Follow the next hops of `paths`, the paths to `prefix`, and note
    /// those of them that were lost.
    pub fn follow(&mut self, rib: &RibClient, prefix: IpNet, paths: &[BgpRib]) {
        let new: BTreeSet<IpAddr> = paths.iter().filter_map(followed_nexthop).collect();
        let old = if new.is_empty() {
            self.followed.remove(&prefix)
        } else {
            self.followed.insert(prefix, new.clone())
        }
        .unwrap_or_default();
        for &nh in &new {
            self.tracked(rib, nh).users.insert(prefix);
        }
        for &nh in old.difference(&new) {
            if let Some(tracked) = self.nexthops.get_mut(&nh) {
                tracked.users.remove(&prefix);
            }
            self.damped.remove(&(prefix, nh));
            self.release(rib, nh);
        }
        let lost: BTreeSet<IpAddr> = paths
            .iter()
            .filter(|p| p.nexthop_reachable && !self.is_candidate(prefix, p))
            .filter_map(followed_nexthop)
            .collect();
        for nh in lost {
            self.lost(prefix, nh);
        }
    }

    /// Whether `path`, a path to `prefix`, may be selected. That is of the
    /// path and not of its next hop: a route from the VPN has the router ID
    /// for one, which a CE may name too.
    pub fn is_candidate(&self, prefix: IpNet, path: &BgpRib) -> bool {
        followed_nexthop(path).is_none_or(|nh| {
            let tracked = self.nexthops.get(&nh);
            tracked.is_some_and(|t| t.resolves_without(prefix, nh))
                && (path.nexthop_reachable || !self.waits(prefix, nh))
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
        resolution.metric = 0;
        let via = std::mem::take(&mut resolution.via);
        let Some(tracked) = self.nexthops.get_mut(&nh) else {
            return Moved::default();
        };
        // While it does not resolve, keep the gateways it did resolve by:
        // they tell which prefixes may have a part in that.
        let moved = resolution.reachable && tracked.via != via;
        let same = tracked.told.as_ref() == Some(&resolution);
        if same && !moved {
            return Moved::default();
        }
        let candidates = |t: &Tracked| -> BTreeSet<IpNet> {
            let users = t.users.iter().copied();
            users.filter(|&p| t.resolves_without(p, nh)).collect()
        };
        let before = candidates(tracked);
        let old_via = moved.then(|| std::mem::replace(&mut tracked.via, via.clone()));
        let old = tracked.told.replace(resolution);
        let after = candidates(tracked);
        let reselect: BTreeSet<IpNet> = before.symmetric_difference(&after).copied().collect();
        let reinstall = if old.is_some() && !same {
            let installed = tracked.prefixes.iter().copied();
            installed.filter(|p| !reselect.contains(p)).collect()
        } else {
            Vec::new()
        };
        if let Some(old_via) = old_via {
            self.replace_gateways(&old_via, &via);
        }
        Moved {
            reinstall,
            reselect: reselect.into_iter().collect(),
        }
    }
}

/// The next hop `path` depends on. Not that of a route of this router or
/// from the VPN, which has no next hop to resolve in the VRF, nor an SRv6
/// SID.
fn followed_nexthop(path: &BgpRib) -> Option<IpAddr> {
    if path.is_originated() || path.attr.srv6_l3_sid().is_some() {
        return None;
    }
    nht_tracked_target(path)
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
