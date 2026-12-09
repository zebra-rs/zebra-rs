//! The Adj-RIBs-In as a monitoring station sees them (RFC 7854 §5): for
//! each neighbor of the default instance, the routes it sent and what
//! inbound policy left of them.
//!
//! * **Two views.** *Pre-policy* is a neighbor's Adj-RIB-In, as `show bgp
//!   neighbor <n> received-routes` lists it. *Post-policy* is the
//!   neighbor's candidate paths in the Loc-RIB's table: the routes policy
//!   accepted, with the attributes it left them. Both go under the
//!   neighbor's own per-peer header, the second with the L flag.
//! * **The changes.** Both views follow their table, not the UPDATEs: a
//!   path that enters, changes in or leaves a neighbor's Adj-RIB-In is
//!   noted where the table is written ([`ReceivedLog`]), and so is a
//!   candidate path ([`PathJournal`](crate::bgp::route::PathJournal)).
//!   A route sent again as it is says nothing, and neither does the
//!   withdrawal of one the router never kept. Both are read once per
//!   turn of the BGP task's loop.
//! * **The dump.** A session starts with the two RIBs of every neighbor
//!   that is Established then, each closed by an End-of-RIB (RFC 7854
//!   §3.3). An [`AdjInDump`] walks them a chunk at a time, as the
//!   Loc-RIB's dump is walked and under the same rules: changes are not
//!   held back meanwhile and share the queue with it. A neighbor whose
//!   session comes up later is in no dump: its Adj-RIB-In is empty at its
//!   Peer Up, and what it sends is reported as it arrives.
//! * **A session that ends.** A Peer Down takes every route of the
//!   neighbor with it, so the sweep of its tables is not reported
//!   ([`BgpShard::bmp_adj_in_pause`](crate::bgp::shard::BgpShard::bmp_adj_in_pause)).
//! * **Shard workers.** With `router bgp shards` above 1 the IPv4
//!   Adj-RIBs-In are held by the workers, each a part of every
//!   neighbor's. A worker keeps the same log of its part and sends it
//!   with its answers, and the dump asks the workers for a neighbor's
//!   table one after the other, a chunk at a time. Both come back on the
//!   one channel a worker answers on, in the order the worker saw its
//!   table, which is what lets a chunk and a change of the same prefix
//!   be told apart. A change is marked with the epoch of the Peer Up
//!   the worker was told of for the neighbor
//!   ([`ShardMsg::BmpPeer`](crate::bgp::shard::ShardMsg::BmpPeer)): what
//!   a worker noted of a session that has ended since is not passed on.
//! * **EVPN.** A neighbor's EVPN routes are on the peer, not in the
//!   shard, and named by the key of their route type ([`super::evpn`]).
//!   They are noted in the same log, where the receive path writes that
//!   table, and dumped behind the other families of the neighbor. The
//!   table does not keep an EVPN route the router turns down — one
//!   inbound policy denies, or one of the router's own that comes back —
//!   so the pre-policy view has it announced and withdrawn at once.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::ops::Bound;
use std::sync::Arc;

use bgp_packet::{BgpAttr, EvpnPrefix, MupPrefix, RouteDistinguisher};

use crate::bgp::adj_rib::{AdjRibTable, In};
use crate::bgp::route::{BgpRib, same_candidate, same_evpn_candidate, same_mup_candidate};

use super::adj_rib_out;
use super::config::{BmpFamily, BmpTargetConfig, BmpView};
use super::event::{self, BmpNlri, PeerFamilies};
use super::evpn;
use super::mup;
use super::tables::{Position, RouteKey, RouteName};

/// One change to a neighbor's Adj-RIB-In.
#[derive(Debug, Clone)]
pub struct Received {
    /// The neighbor, by `Peer::ident`.
    pub ident: usize,
    pub family: BmpFamily,
    /// The route, as the row says it: a prefix — under its route
    /// distinguisher in a VPN family, with the label the neighbor gave
    /// it in a family that has one — or an EVPN route.
    pub nlri: BmpNlri,
    /// The path identifier the neighbor gave, zero when it gives none.
    pub path_id: u32,
    /// The attributes, as the Adj-RIB-In keeps them. `None`: withdrawn.
    pub attr: Option<Arc<BgpAttr>>,
    /// The next hop the row keeps apart from its attributes
    /// ([`BmpRoute::nexthop`](super::event::BmpRoute::nexthop)).
    pub nexthop: Option<IpAddr>,
    /// From a shard worker: the epoch of the Peer Up the worker knew the
    /// neighbor by when the table changed. `None` from the BGP task's
    /// own shard, whose tables change in step with its sessions.
    pub epoch: Option<u32>,
}

/// The changes to the neighbors' Adj-RIBs-In of the families a target
/// can be shown since the log was last taken, in the order they
/// happened.
///
/// It is written by the shard that holds the tables, where a path is put
/// in or taken out ([`BgpShard::adj_in_add_v4`] and its siblings), so it
/// says what the tables say: the dump of a session and the changes after
/// it are read from the same rows. The EVPN and the MUP tables are on
/// the peer, not in the shard, and so are those of Flow Specification
/// and of BGP Link-State; the receive path that writes them tells
/// the log there ([`Self::added_evpn`], [`Self::removed_evpn`],
/// [`Self::added_mup`], [`Self::removed_mup`], [`Self::added_named`],
/// [`Self::removed_named`]). It is off unless a
/// target is shown the view, per family. A shard worker keeps one for the IPv4 unicast
/// tables it holds, hands it over with each answer
/// ([`Self::take_stamped`]), and the BGP task puts that at the end of
/// its own ([`Self::extend`]).
///
/// [`BgpShard::adj_in_add_v4`]: crate::bgp::shard::BgpShard::adj_in_add_v4
#[derive(Debug, Default)]
pub struct ReceivedLog {
    /// The families recorded, by their place in [`BmpFamily::ALL`].
    enabled: [bool; BmpFamily::ALL.len()],
    /// Recording is suspended ([`Self::pause`]).
    paused: bool,
    log: Vec<Received>,
}

impl ReceivedLog {
    /// Start or stop recording `family`. With no family recorded, what
    /// was recorded is forgotten.
    pub fn set_enabled(&mut self, family: BmpFamily, on: bool) {
        self.enabled[family.index()] = on;
        if !self.enabled.contains(&true) {
            self.log = Vec::new();
        }
    }

    pub fn is_enabled(&self, family: BmpFamily) -> bool {
        self.enabled[family.index()]
    }

    /// Whether what a neighbor says of `family` is noted right now.
    fn wants(&self, family: BmpFamily) -> bool {
        !self.paused && self.is_enabled(family)
    }

    /// Suspend or resume recording, and say whether it was suspended.
    pub fn pause(&mut self, paused: bool) -> bool {
        std::mem::replace(&mut self.paused, paused)
    }

    pub fn is_empty(&self) -> bool {
        self.log.is_empty()
    }

    /// `new` is in the neighbor's Adj-RIB-In of `family` now, as the
    /// route `key`, in place of `old`. Noted unless it says what `old`
    /// said.
    pub fn added(
        &mut self,
        ident: usize,
        family: BmpFamily,
        key: impl Into<RouteKey>,
        old: Option<&BgpRib>,
        new: &BgpRib,
    ) {
        if !self.wants(family) || old.is_some_and(|old| same_candidate(old, new)) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: key.into().nlri(family, Some(new)),
            path_id: new.remote_id,
            attr: Some(new.attr.clone()),
            nexthop: event::nexthop(family, Some(new)),
            epoch: None,
        });
    }

    /// [`Self::added`] for a flow specification or a Link-State object,
    /// which is its own key: `key` is the route as the table has it.
    pub fn added_named(
        &mut self,
        ident: usize,
        family: BmpFamily,
        key: &impl RouteName,
        old: Option<&BgpRib>,
        new: &BgpRib,
    ) {
        if !self.wants(family) || old.is_some_and(|old| same_candidate(old, new)) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: key.nlri(family, Some(new)),
            path_id: new.remote_id,
            attr: Some(new.attr.clone()),
            nexthop: None,
            epoch: None,
        });
    }

    /// [`Self::removed`] for a flow specification or a Link-State
    /// object.
    pub fn removed_named(
        &mut self,
        ident: usize,
        family: BmpFamily,
        key: &impl RouteName,
        path_id: u32,
    ) {
        if !self.wants(family) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: key.nlri(family, None),
            path_id,
            attr: None,
            nexthop: None,
            epoch: None,
        });
    }

    /// [`Self::added`] for the EVPN route `(rd, prefix)`.
    pub fn added_evpn(
        &mut self,
        ident: usize,
        rd: &RouteDistinguisher,
        prefix: &EvpnPrefix,
        old: Option<&BgpRib>,
        new: &BgpRib,
    ) {
        let family = BmpFamily::Evpn;
        if !self.wants(family) || old.is_some_and(|old| same_evpn_candidate(old, new)) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: BmpNlri::Evpn(evpn::announced(rd, prefix, new)),
            path_id: new.remote_id,
            attr: Some(new.attr.clone()),
            nexthop: None,
            epoch: None,
        });
    }

    /// [`Self::removed`] for the EVPN route `(rd, prefix)`.
    pub fn removed_evpn(
        &mut self,
        ident: usize,
        rd: &RouteDistinguisher,
        prefix: &EvpnPrefix,
        path_id: u32,
    ) {
        let family = BmpFamily::Evpn;
        if !self.wants(family) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: BmpNlri::Evpn(evpn::withdrawn(rd, prefix)),
            path_id,
            attr: None,
            nexthop: None,
            epoch: None,
        });
    }

    /// [`Self::added`] for the MUP route `(rd, prefix)`, of the family
    /// its key says.
    pub fn added_mup(
        &mut self,
        ident: usize,
        rd: &RouteDistinguisher,
        prefix: &MupPrefix,
        old: Option<&BgpRib>,
        new: &BgpRib,
    ) {
        let family = mup::family(prefix);
        if !self.wants(family) || old.is_some_and(|old| same_mup_candidate(old, new)) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: BmpNlri::Mup(mup::announced(rd, prefix, new)),
            path_id: new.remote_id,
            attr: Some(new.attr.clone()),
            nexthop: None,
            epoch: None,
        });
    }

    /// [`Self::removed`] for the MUP route `(rd, prefix)`.
    pub fn removed_mup(
        &mut self,
        ident: usize,
        rd: &RouteDistinguisher,
        prefix: &MupPrefix,
        path_id: u32,
    ) {
        let family = mup::family(prefix);
        if !self.wants(family) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: BmpNlri::Mup(mup::withdrawn(rd, prefix)),
            path_id,
            attr: None,
            nexthop: None,
            epoch: None,
        });
    }

    /// The path `path_id` of the route `key` left the neighbor's
    /// Adj-RIB-In of `family`.
    pub fn removed(
        &mut self,
        ident: usize,
        family: BmpFamily,
        key: impl Into<RouteKey>,
        path_id: u32,
    ) {
        if !self.wants(family) {
            return;
        }
        self.log.push(Received {
            ident,
            family,
            nlri: key.into().nlri(family, None),
            path_id,
            attr: None,
            nexthop: None,
            epoch: None,
        });
    }

    /// What a shard worker recorded since the last call, each change
    /// marked with the epoch `epoch_of` gives its neighbor. A change of
    /// a neighbor that has none — no Peer Up is out for it — is dropped.
    pub fn take_stamped(&mut self, epoch_of: impl Fn(usize) -> Option<u32>) -> Vec<Received> {
        let mut log = std::mem::take(&mut self.log);
        log.retain_mut(|change| {
            change.epoch = epoch_of(change.ident);
            change.epoch.is_some()
        });
        log
    }

    /// What a shard worker recorded goes after what is here, if its
    /// family is still followed.
    pub fn extend(&mut self, changes: Vec<Received>) {
        for change in changes {
            if self.is_enabled(change.family) {
                self.log.push(change);
            }
        }
    }

    /// What was recorded since the last call, in the order it happened.
    pub fn take(&mut self) -> Vec<Received> {
        std::mem::take(&mut self.log)
    }
}

/// A neighbor a session was told of when it opened: its RIBs are in the
/// session's initial dump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpPeer {
    /// The epoch of the Peer Up the session was sent. A neighbor that
    /// has gone down since, or come up again, is no longer this one.
    pub epoch: u32,
    pub families: PeerFamilies,
}

/// One table the initial dump has yet to walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DumpStep {
    /// What one neighbor sent of one family: its Adj-RIB-In.
    Received { ident: usize, family: BmpFamily },
    /// What inbound policy left of every neighbor's routes of one family:
    /// one walk of the candidate paths, whoever each is from.
    Accepted { family: BmpFamily },
    /// What one neighbor is sent of one family: its Adj-RIB-Out.
    Sent { ident: usize, family: BmpFamily },
}

/// Where the initial dump of the Adj-RIBs-In of one session is — or
/// that of the Adj-RIBs-Out ([`Self::sent`]), which is one more of these
/// behind it.
#[derive(Debug)]
pub struct AdjInDump {
    /// The neighbors the session was told of when it opened, by ident.
    peers: BTreeMap<usize, DumpPeer>,
    /// The tables not yet walked to their end. The first is the one being
    /// walked.
    steps: VecDeque<DumpStep>,
    /// The last route sent of that table; `None` before its first.
    after: Option<Position>,
    /// When shard workers hold the table: the worker whose part of it is
    /// being walked. `after` is a position in that part.
    worker: usize,
    /// That worker has been asked for the next chunk and has not
    /// answered.
    asked: bool,
    /// Routes sent so far.
    pub rows: u64,
    /// The last tick found no room in the queue.
    pub parked: bool,
}

impl AdjInDump {
    /// The dump of a session opened under `config` while `peers` were
    /// Established. `None` when there is nothing to walk: no neighbor, or
    /// no Adj-RIB-In to show.
    pub fn new(
        config: &BmpTargetConfig,
        peers: impl Iterator<Item = (usize, DumpPeer)>,
    ) -> Option<Self> {
        let peers: BTreeMap<usize, DumpPeer> = peers.collect();
        let carried = |family| {
            peers
                .values()
                .any(|peer| peer.families.add_path(family).is_some())
        };
        let mut steps = VecDeque::new();
        let received: Vec<BmpFamily> = config.families(BmpView::PrePolicy);
        for (ident, peer) in &peers {
            for family in &received {
                if peer.families.add_path(*family).is_some() {
                    steps.push_back(DumpStep::Received {
                        ident: *ident,
                        family: *family,
                    });
                }
            }
        }
        for family in config.families(BmpView::PostPolicy) {
            if carried(family) {
                steps.push_back(DumpStep::Accepted { family });
            }
        }
        (!steps.is_empty()).then_some(AdjInDump {
            peers,
            steps,
            after: None,
            worker: 0,
            asked: false,
            rows: 0,
            parked: false,
        })
    }

    /// The dump of the Adj-RIBs-Out of a session opened under `config`
    /// while `peers` were Established: for each, the families the session
    /// is shown as sent, that the neighbor's session carries, and that
    /// are reported from here ([`adj_rib_out`]). `None` when there is
    /// nothing to walk.
    pub fn sent(
        config: &BmpTargetConfig,
        peers: impl Iterator<Item = (usize, DumpPeer)>,
    ) -> Option<Self> {
        let peers: BTreeMap<usize, DumpPeer> = peers.collect();
        let shown: Vec<BmpFamily> = config
            .families(BmpView::OutPost)
            .into_iter()
            .filter(|family| adj_rib_out::reported(*family) && adj_rib_out::held_here(*family))
            .collect();
        let mut steps = VecDeque::new();
        for (ident, peer) in &peers {
            for family in &shown {
                if peer.families.add_path(*family).is_some() {
                    steps.push_back(DumpStep::Sent {
                        ident: *ident,
                        family: *family,
                    });
                }
            }
        }
        (!steps.is_empty()).then_some(AdjInDump {
            peers,
            steps,
            after: None,
            worker: 0,
            asked: false,
            rows: 0,
            parked: false,
        })
    }

    /// The table being walked, and the route to go on after.
    pub fn position(&self) -> Option<(DumpStep, Option<Position>)> {
        self.steps.front().map(|step| (*step, self.after.clone()))
    }

    /// The neighbor the session was told of under `ident`.
    pub fn peer(&self, ident: usize) -> Option<DumpPeer> {
        self.peers.get(&ident).copied()
    }

    /// The neighbors the session was told of when it opened.
    pub fn peers(&self) -> impl Iterator<Item = (usize, DumpPeer)> + '_ {
        self.peers.iter().map(|(ident, peer)| (*ident, *peer))
    }

    /// The shard worker whose part of the table is being walked, and
    /// whether it has been asked for the next chunk and not answered.
    pub fn worker(&self) -> (usize, bool) {
        (self.worker, self.asked)
    }

    /// The worker was asked for the next chunk.
    pub fn asked(&mut self) {
        self.asked = true;
    }

    /// `rows` routes were sent, the last route walked being `last`.
    pub fn advance(&mut self, rows: usize, last: Option<impl Into<Position>>) {
        self.rows += rows as u64;
        self.asked = false;
        if let Some(last) = last {
            self.after = Some(last.into());
        }
    }

    /// The worker's part of the table has no more rows: the walk goes on
    /// with the next worker's, from its first prefix.
    pub fn next_worker(&mut self) {
        self.worker += 1;
        self.after = None;
        self.asked = false;
    }

    /// The table being walked has no more rows. Says whether the dump is
    /// over.
    pub fn step_done(&mut self) -> bool {
        self.steps.pop_front();
        self.after = None;
        self.worker = 0;
        self.asked = false;
        self.steps.is_empty()
    }
}

/// Up to `max` prefixes of an Adj-RIB-In that follow `after`, each with
/// the paths the neighbor sent for it, and whether the table ends with
/// them.
///
/// As [`rows_after`](super::loc_rib::rows_after), the position is a
/// prefix, not an iterator: the table changes between two calls, and what
/// changes behind the position was reported as a change.
pub fn received_after<P>(
    table: &AdjRibTable<In, P>,
    after: Option<P>,
    max: usize,
) -> (Vec<(P, &[BgpRib])>, bool)
where
    P: Ord + Copy,
{
    let from = match after {
        Some(after) => Bound::Excluded(after),
        None => Bound::Unbounded,
    };
    let mut iter = table.0.range((from, Bound::Unbounded));
    let rows: Vec<(P, &[BgpRib])> = iter
        .by_ref()
        .take(max)
        .map(|(prefix, rows)| (*prefix, rows.as_slice()))
        .collect();
    let done = rows.len() < max || iter.next().is_none();
    (rows, done)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use ipnet::{IpNet, Ipv4Net};

    use crate::bgp::route::BgpRibType;

    use super::*;

    fn net(prefix: &str) -> IpNet {
        prefix.parse().unwrap()
    }

    /// A path with the identifier `id` and MED `med`.
    fn path(id: u32, med: u32) -> BgpRib {
        let attr = BgpAttr {
            med: Some(bgp_packet::Med::new(med)),
            ..Default::default()
        };
        BgpRib::new(
            3,
            Ipv4Addr::new(10, 0, 0, 3),
            BgpRibType::EBGP,
            id,
            0,
            &attr,
            None,
            None,
            false,
        )
    }

    fn both() -> ReceivedLog {
        let mut log = ReceivedLog::default();
        log.set_enabled(BmpFamily::Ipv4, true);
        log.set_enabled(BmpFamily::Ipv6, true);
        log
    }

    #[test]
    fn a_log_that_is_off_records_nothing() {
        let mut log = ReceivedLog::default();
        log.added(1, BmpFamily::Ipv4, net("10.1.0.0/16"), None, &path(0, 1));
        log.added(1, BmpFamily::Ipv6, net("2001:db8::/32"), None, &path(0, 1));
        log.removed(1, BmpFamily::Ipv4, net("10.1.0.0/16"), 0);
        log.removed(1, BmpFamily::Ipv6, net("2001:db8::/32"), 0);
        assert!(log.is_empty());
    }

    /// Each family is recorded when it is asked for, and only then.
    #[test]
    fn a_family_is_recorded_only_while_it_is_enabled() {
        let mut log = ReceivedLog::default();
        log.set_enabled(BmpFamily::Ipv6, true);
        log.added(1, BmpFamily::Ipv4, net("10.1.0.0/16"), None, &path(0, 1));
        log.removed(1, BmpFamily::Ipv4, net("10.1.0.0/16"), 0);
        assert!(log.is_empty(), "IPv4 is not asked for");
        log.added(1, BmpFamily::Ipv6, net("2001:db8::/32"), None, &path(0, 1));
        log.removed(1, BmpFamily::Ipv6, net("2001:db8::/32"), 0);
        assert_eq!(log.take().len(), 2);

        let mut log = ReceivedLog::default();
        log.set_enabled(BmpFamily::Ipv4, true);
        log.added(1, BmpFamily::Ipv6, net("2001:db8::/32"), None, &path(0, 1));
        log.removed(1, BmpFamily::Ipv6, net("2001:db8::/32"), 0);
        assert!(log.is_empty(), "IPv6 is not asked for");
        log.added(1, BmpFamily::Ipv4, net("10.1.0.0/16"), None, &path(0, 1));
        log.removed(1, BmpFamily::Ipv4, net("10.1.0.0/16"), 0);
        assert_eq!(log.take().len(), 2);
    }

    #[test]
    fn what_was_recorded_is_forgotten_when_nobody_reads_it() {
        let mut log = both();
        log.added(1, BmpFamily::Ipv4, net("10.1.0.0/16"), None, &path(0, 1));
        log.set_enabled(BmpFamily::Ipv4, false);
        assert!(!log.is_empty(), "IPv6 is still read");
        log.set_enabled(BmpFamily::Ipv6, false);
        assert!(log.is_empty());
    }

    /// The order is the order in which the tables changed, and a path is
    /// recorded with its identifier, the attributes the table keeps — the
    /// same allocation, not a copy — and its IPv6 next hop.
    #[test]
    fn a_change_is_recorded_as_the_table_has_it() {
        let mut log = both();
        let nexthop6: Ipv6Addr = "fe80::1".parse().unwrap();
        let mut first = path(5, 7);
        first.enhe_egress = Some((nexthop6, 3));
        let second = path(6, 7);
        log.added(3, BmpFamily::Ipv4, net("10.1.0.0/16"), None, &first);
        log.added(3, BmpFamily::Ipv4, net("10.2.0.0/16"), None, &second);
        log.removed(3, BmpFamily::Ipv4, net("10.1.0.0/16"), 5);
        log.added(4, BmpFamily::Ipv6, net("2001:db8::/32"), None, &second);
        log.removed(4, BmpFamily::Ipv6, net("2001:db8::/32"), 6);

        let taken = log.take();
        assert!(log.is_empty());
        let said: Vec<(usize, String, u32, bool)> = taken
            .iter()
            .map(|r| {
                assert_eq!(r.nlri.rd(), None);
                (
                    r.ident,
                    r.nlri.prefix().to_string(),
                    r.path_id,
                    r.attr.is_some(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (3, "10.1.0.0/16".to_string(), 5, true),
                (3, "10.2.0.0/16".to_string(), 6, true),
                (3, "10.1.0.0/16".to_string(), 5, false),
                (4, "2001:db8::/32".to_string(), 6, true),
                (4, "2001:db8::/32".to_string(), 6, false),
            ]
        );
        assert!(Arc::ptr_eq(taken[0].attr.as_ref().unwrap(), &first.attr));
        assert_eq!(taken[0].nexthop, Some(IpAddr::V6(nexthop6)));
        assert_eq!(taken[1].nexthop, None);
    }

    /// A path put in place of one that said the same is no change: a
    /// neighbor that sends its routes again after a route refresh has
    /// told the station nothing new. Other attributes, another IPv6 next
    /// hop, or a route that was kept past its session and is sent again,
    /// are a change.
    #[test]
    fn a_path_replaced_by_its_like_is_not_recorded() {
        let mut log = both();
        let prefix = net("10.1.0.0/16");
        let first = path(0, 7);
        log.added(3, BmpFamily::Ipv4, prefix, None, &first);
        assert_eq!(log.take().len(), 1, "a first path");

        log.added(3, BmpFamily::Ipv4, prefix, Some(&first), &path(0, 7));
        assert!(log.is_empty(), "the same again");

        log.added(3, BmpFamily::Ipv4, prefix, Some(&first), &path(0, 8));
        assert_eq!(log.take().len(), 1, "other attributes");

        let mut via = path(0, 7);
        via.enhe_egress = Some(("fe80::1".parse().unwrap(), 3));
        log.added(3, BmpFamily::Ipv4, prefix, Some(&first), &via);
        assert_eq!(log.take().len(), 1, "another next hop");

        let mut stale = path(0, 7);
        stale.stale = true;
        log.added(3, BmpFamily::Ipv4, prefix, Some(&stale), &first);
        assert_eq!(log.take().len(), 1, "sent again by a new session");
    }

    #[test]
    fn a_paused_log_records_nothing_and_goes_on_after() {
        let mut log = both();
        assert!(!log.pause(true));
        log.added(1, BmpFamily::Ipv4, net("10.1.0.0/16"), None, &path(0, 1));
        log.removed(1, BmpFamily::Ipv4, net("10.1.0.0/16"), 0);
        log.added(1, BmpFamily::Ipv6, net("2001:db8::/32"), None, &path(0, 1));
        log.removed(1, BmpFamily::Ipv6, net("2001:db8::/32"), 0);
        assert!(log.is_empty());
        assert!(log.pause(false), "it says it was paused");
        log.removed(1, BmpFamily::Ipv4, net("10.1.0.0/16"), 0);
        assert_eq!(log.take().len(), 1);
    }

    fn peer(epoch: u32, v4: Option<bool>, v6: Option<bool>) -> DumpPeer {
        DumpPeer {
            epoch,
            families: PeerFamilies::new(v4, v6),
        }
    }

    fn config(views: &[(BmpFamily, BmpView)]) -> BmpTargetConfig {
        let mut config = BmpTargetConfig::default();
        for (family, view) in views {
            config.afi_safi.entry(*family).or_default().set(*view, true);
        }
        config
    }

    fn steps(mut dump: AdjInDump) -> Vec<DumpStep> {
        let mut steps = Vec::new();
        while let Some((step, after)) = dump.position() {
            assert_eq!(after, None);
            steps.push(step);
            dump.step_done();
            assert!(steps.len() <= 100, "the dump never ends");
        }
        steps
    }

    const V4: BmpFamily = BmpFamily::Ipv4;
    const V6: BmpFamily = BmpFamily::Ipv6;

    /// Each neighbor's own tables first, a family at a time, then one
    /// walk per family for what policy left of them all.
    #[test]
    fn the_dump_walks_each_neighbor_then_the_candidates() {
        let config = config(&[
            (V4, BmpView::PrePolicy),
            (V4, BmpView::PostPolicy),
            (V6, BmpView::PrePolicy),
            (V6, BmpView::PostPolicy),
            (V6, BmpView::LocRib),
        ]);
        let peers = [
            (1, peer(10, Some(false), Some(false))),
            (2, peer(11, Some(true), None)),
        ];
        let dump = AdjInDump::new(&config, peers.into_iter()).unwrap();
        assert_eq!(dump.peer(2), Some(peer(11, Some(true), None)));
        assert_eq!(dump.peer(3), None);
        assert_eq!(dump.peers().count(), 2);
        assert_eq!(
            steps(dump),
            [
                DumpStep::Received {
                    ident: 1,
                    family: V4
                },
                DumpStep::Received {
                    ident: 1,
                    family: V6
                },
                // Neighbor 2 does not carry IPv6.
                DumpStep::Received {
                    ident: 2,
                    family: V4
                },
                DumpStep::Accepted { family: V4 },
                DumpStep::Accepted { family: V6 },
            ]
        );
    }

    /// Only what is configured is walked, and a family no neighbor
    /// carries is not.
    #[test]
    fn the_dump_walks_what_is_shown_and_carried() {
        let peers = || [(1, peer(10, Some(false), None))].into_iter();

        let only_post = config(&[(V4, BmpView::PostPolicy), (V6, BmpView::PostPolicy)]);
        assert_eq!(
            steps(AdjInDump::new(&only_post, peers()).unwrap()),
            [DumpStep::Accepted { family: V4 }]
        );

        let only_pre = config(&[(V4, BmpView::PrePolicy)]);
        assert_eq!(
            steps(AdjInDump::new(&only_pre, peers()).unwrap()),
            [DumpStep::Received {
                ident: 1,
                family: V4
            }]
        );
    }

    #[test]
    fn there_is_no_dump_without_a_neighbor_or_without_a_view() {
        let shown = config(&[(V4, BmpView::PrePolicy), (V4, BmpView::PostPolicy)]);
        assert!(AdjInDump::new(&shown, [].into_iter()).is_none());

        let loc_rib = config(&[(V4, BmpView::LocRib)]);
        let peers = [(1, peer(10, Some(false), Some(false)))];
        assert!(AdjInDump::new(&loc_rib, peers.into_iter()).is_none());

        // The neighbor carries only a family that is not shown.
        let v6 = config(&[(V6, BmpView::PrePolicy), (V6, BmpView::PostPolicy)]);
        let peers = [(1, peer(10, Some(false), None))];
        assert!(AdjInDump::new(&v6, peers.into_iter()).is_none());
    }

    /// A table held by shard workers is walked a worker at a time: the
    /// position is in one worker's part, the next worker's starts from
    /// its first prefix, and the next table from the first worker.
    #[test]
    fn the_dump_walks_a_table_a_worker_at_a_time() {
        let config = config(&[(V4, BmpView::PrePolicy), (V4, BmpView::PostPolicy)]);
        let peers = [(1, peer(10, Some(false), None))];
        let mut dump = AdjInDump::new(&config, peers.into_iter()).unwrap();
        assert_eq!(dump.worker(), (0, false));
        dump.asked();
        assert_eq!(dump.worker(), (0, true));
        let last: IpNet = "10.0.0.0/8".parse().unwrap();
        let last = RouteKey::from(last);
        dump.advance(3, Some(last));
        assert_eq!(dump.worker(), (0, false), "answered");
        assert_eq!(dump.position().unwrap().1, Some(last.into()));

        dump.asked();
        dump.next_worker();
        assert_eq!(dump.worker(), (1, false));
        assert_eq!(dump.position().unwrap().1, None, "from its first prefix");

        dump.asked();
        assert!(!dump.step_done());
        assert_eq!(dump.worker(), (0, false), "the next table");
        assert_eq!(dump.rows, 3);
    }

    /// A worker hands its log over marked with the epoch it knows each
    /// neighbor by, and without what it recorded of a neighbor it knows
    /// by none. The BGP task takes that after its own, family by family.
    #[test]
    fn a_workers_log_is_handed_over_marked_with_the_session() {
        let mut worker = both();
        worker.added(3, BmpFamily::Ipv4, net("10.1.0.0/16"), None, &path(0, 1));
        worker.added(4, BmpFamily::Ipv4, net("10.2.0.0/16"), None, &path(0, 1));
        worker.removed(3, BmpFamily::Ipv4, net("10.1.0.0/16"), 0);
        let handed = worker.take_stamped(|ident| (ident == 3).then_some(77));
        assert!(worker.is_empty());
        let said: Vec<(usize, Option<u32>, bool)> = handed
            .iter()
            .map(|r| (r.ident, r.epoch, r.attr.is_some()))
            .collect();
        assert_eq!(said, [(3, Some(77), true), (3, Some(77), false)]);

        let mut main = ReceivedLog::default();
        main.set_enabled(BmpFamily::Ipv4, true);
        main.added(9, BmpFamily::Ipv4, net("10.9.0.0/16"), None, &path(0, 1));
        main.extend(handed.clone());
        let order: Vec<(usize, Option<u32>)> =
            main.take().iter().map(|r| (r.ident, r.epoch)).collect();
        assert_eq!(order, [(9, None), (3, Some(77)), (3, Some(77))]);

        // A family nobody follows any more is not taken.
        let mut main = ReceivedLog::default();
        main.set_enabled(BmpFamily::Ipv6, true);
        main.extend(handed);
        assert!(main.is_empty());
    }

    #[test]
    fn the_dump_remembers_where_it_is_in_a_table() {
        let config = config(&[(V4, BmpView::PrePolicy), (V4, BmpView::PostPolicy)]);
        let peers = [(1, peer(10, Some(false), None))];
        let mut dump = AdjInDump::new(&config, peers.into_iter()).unwrap();
        let last: IpNet = "10.0.0.0/8".parse().unwrap();
        let last = RouteKey::from(last);
        dump.advance(3, Some(last));
        assert_eq!(dump.position().unwrap().1, Some(last.into()));
        // A chunk that held nothing leaves the position where it was.
        dump.advance(0, None::<Position>);
        assert_eq!(dump.position().unwrap().1, Some(last.into()));
        assert!(!dump.step_done());
        assert_eq!(
            dump.position(),
            Some((DumpStep::Accepted { family: V4 }, None))
        );
        dump.advance(2, None::<Position>);
        assert!(dump.step_done());
        assert_eq!(dump.position(), None);
        assert_eq!(dump.rows, 5);
    }

    fn row(id: u32) -> BgpRib {
        BgpRib::new(
            1,
            Ipv4Addr::new(10, 0, 0, 1),
            BgpRibType::EBGP,
            id,
            0,
            &BgpAttr::default(),
            None,
            None,
            false,
        )
    }

    const PREFIXES: [&str; 6] = [
        "10.0.0.0/8",
        "10.1.0.0/16",
        "10.2.0.0/16",
        "10.2.0.0/24",
        "10.3.0.0/16",
        "192.0.2.0/24",
    ];

    fn table() -> AdjRibTable<In, Ipv4Net> {
        let mut table = AdjRibTable::new();
        for prefix in PREFIXES {
            table.add(prefix.parse().unwrap(), row(0));
        }
        table
    }

    fn walk(table: &AdjRibTable<In, Ipv4Net>, chunk: usize) -> Vec<String> {
        let mut seen = Vec::new();
        let mut after = None;
        loop {
            let (rows, done) = received_after(table, after, chunk);
            seen.extend(rows.iter().map(|(prefix, _)| prefix.to_string()));
            after = rows.last().map(|(prefix, _)| *prefix).or(after);
            if done {
                return seen;
            }
            assert!(seen.len() <= 100, "the walk goes round in circles");
        }
    }

    /// Whatever the chunk, every prefix is seen once.
    #[test]
    fn a_walk_in_chunks_sees_every_prefix_once() {
        let table = table();
        let whole = walk(&table, 100);
        assert_eq!(whole.len(), PREFIXES.len());
        for chunk in 1..=PREFIXES.len() + 1 {
            assert_eq!(walk(&table, chunk), whole, "chunk {chunk}");
        }
    }

    #[test]
    fn an_empty_table_ends_at_once() {
        let table: AdjRibTable<In, Ipv4Net> = AdjRibTable::new();
        let (rows, done) = received_after(&table, None, 10);
        assert!(rows.is_empty() && done);
    }

    /// Every path the neighbor sent for a prefix comes with the prefix.
    #[test]
    fn a_prefix_comes_with_all_its_paths() {
        let mut table = table();
        let prefix: Ipv4Net = "10.1.0.0/16".parse().unwrap();
        table.add(prefix, row(7));
        table.add(prefix, row(9));
        let (rows, _) = received_after(&table, None, 100);
        let (_, paths) = rows.iter().find(|(p, _)| *p == prefix).unwrap();
        let ids: Vec<u32> = paths.iter().map(|path| path.remote_id).collect();
        assert_eq!(ids, [0, 7, 9]);
    }

    /// The walk goes on from where it was when the prefix it stopped at
    /// is gone, and does not see again what it passed.
    #[test]
    fn a_walk_survives_the_loss_of_the_prefix_it_stopped_at() {
        let mut table = table();
        let (first, done) = received_after(&table, None, 3);
        assert!(!done);
        let seen: Vec<Ipv4Net> = first.iter().map(|(prefix, _)| *prefix).collect();
        let stopped_at = seen[2];
        table.remove(stopped_at, 0);

        let (rest, done) = received_after(&table, Some(stopped_at), 100);
        assert!(done);
        let rest: Vec<Ipv4Net> = rest.iter().map(|(prefix, _)| *prefix).collect();
        assert_eq!(seen.len() + rest.len(), PREFIXES.len());
        assert!(rest.iter().all(|prefix| !seen.contains(prefix)));
    }
}
