//! BGP Monitoring Protocol (BMP, RFC 7854): the sender.
//!
//! A *target* is a monitoring station the router connects to and then tells,
//! one way, about its BGP. `docs/design/bgp-bmp-plan.md` has the whole
//! design; what is here so far is its first five steps:
//!
//! * [`config`] — `router bgp bmp target <name> { … }`, staged by the
//!   callbacks and applied at `CommitEnd`.
//! * [`target`] — one task per target: connect, back off, Initiation, write
//!   what it is fed, Termination.
//! * [`event`] — what the BGP task feeds a target, and how a session of the
//!   default instance becomes a Peer Up and a Peer Down.
//! * [`adj_rib_in`] — the Adj-RIBs-In (RFC 7854 §5), before and after
//!   inbound policy: what notes their changes, and their initial dump.
//! * [`adj_rib_out`] — the Adj-RIBs-Out (RFC 8671), after outbound
//!   policy, of every family: how their changes are read, and their
//!   initial dump.
//! * [`egress`] — the IPv4 unicast Adj-RIBs-Out that an egress task
//!   holds (the per-peer and the per-group egress models): what the task
//!   says of them, and how it is followed.
//! * [`loc_rib`] — the Loc-RIB (RFC 9069): the peer it is reported as, and
//!   the cursor of its initial dump.
//! * [`update`] — the UPDATE of a Route Monitoring message, made from a row
//!   of the RIB.
//! * [`tables`] — where the routes of each family of prefixes are kept:
//!   unicast, labeled unicast and VPN, of IPv4 and of IPv6
//!   ([`BmpFamily`]).
//! * [`held`] — the families whose routes are no prefixes and whose
//!   tables the shard does not hold: the name of a route, what notes the
//!   changes, and the walk of the tables. [`evpn`] and [`mup`] say what
//!   a route of each is and how its NLRI is put together.
//! * [`stats`] — the Statistics Reports (RFC 7854 §4.8), sent every
//!   `stats-interval`.
//! * [`show`] — `show bgp bmp`.
//!
//! [`Bmp`] is what a BGP task itself holds. With no target configured it
//! is empty and every tap is one `is_active()` that says no.
//!
//! **VRFs.** The targets belong to the default instance. The task of a
//! VRF that reports to some of them (`router bgp vrf <name> bmp target
//! <target>`) holds a [`Bmp`] of its own, whose handles follow those
//! targets ([`Bmp::follow`]): it is told of them, and of their sessions,
//! by the default instance ([`BmpVrfMsg`]), and feeds the same queues
//! under its own [`BmpInstance`]. It reports what the default instance
//! reports of itself — the sessions of its neighbors, their
//! Adj-RIBs-In, its Loc-RIB, and Statistics Reports about each — out of
//! its own tables, with the same taps, and each instance has an initial
//! dump of its own ([`target::DumpClaim`]). Its Loc-RIB is a peer of
//! its own next to the default instance's: the VRF's name, and the
//! distinguisher of its neighbors ([`LocRibOwner`]).

pub mod adj_rib_in;
pub mod adj_rib_out;
pub mod config;
pub mod egress;
pub mod event;
pub mod evpn;
pub mod flowspec;
pub mod held;
pub mod link_state;
pub mod loc_rib;
pub mod mup;
pub mod open_log;
pub mod show;
pub mod stats;
pub mod tables;
pub mod target;
pub mod update;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use bgp_packet::{BgpLsNlri, FlowspecNlri};
use ipnet::Ipv4Net;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::bgp::adj_rib::{AdjRibTable, In};
use crate::bgp::peer::{self, State};
use crate::bgp::peer_map::PeerMap;
use crate::bgp::route::{BgpRib, LocalRib, LocalRibTable, PathKey};
use crate::bgp::shard::pool::ShardPool;
use crate::bgp::shard::{BgpShard, ShardMsg};
use crate::bgp::tracing::BgpTracing;
use crate::bgp::update_group::UpdateGroupMap;
use crate::bgp_bmp_trace;

use adj_rib_in::{DumpPeer, Received, ReceivedLog};
pub use config::{BmpFamily, BmpTargetConfig, BmpView};
pub use event::{
    BmpEvent, BmpInstance, BmpNotice, BmpPeerId, BmpPeerUp, BmpScope, DownCause, PeerFamilies,
    StatsDue,
};
use event::{NeighborRib, RoutePath};
use evpn::EvpnKey;
pub use held::Held;
pub use loc_rib::{LocRibIdentity, LocRibOwner};
use mup::MupKey;
use stats::{StatsGather, WorkerCount};
pub use tables::RouteKey;
use tables::{ByAfi, Position, RouteName, TableKey, TableSet};
pub use target::TargetSeed;
use target::{DumpJob, TargetHandle};

/// How long a dump that found every queue half full waits before it looks
/// again.
const DUMP_PARK: Duration = Duration::from_millis(20);

/// The tables of an instance a dump walks and a Statistics Report
/// counts: the ones its shard holds, and those of EVPN, MUP, Flow
/// Specification and BGP Link-State, which the BGP task holds beside
/// it. A shard alone stands for an instance without those.
#[derive(Clone, Copy)]
pub struct Ribs<'a> {
    pub shard: &'a BgpShard,
    pub held: Option<Held<'a>>,
}

impl<'a> Ribs<'a> {
    pub fn new(shard: &'a BgpShard, local_rib: &'a LocalRib, peers: &'a PeerMap) -> Self {
        Ribs {
            shard,
            held: Some(Held {
                local_rib,
                peers,
                update_groups: None,
            }),
        }
    }
}

impl<'a> Ribs<'a> {
    /// The update groups of the instance too: their egress tasks hold
    /// IPv4 unicast Adj-RIBs-Out under the per-group egress model.
    pub fn with_groups(mut self, update_groups: &'a UpdateGroupMap) -> Self {
        if let Some(held) = &mut self.held {
            held.update_groups = Some(update_groups);
        }
        self
    }
}

impl<'a> From<&'a BgpShard> for Ribs<'a> {
    fn from(shard: &'a BgpShard) -> Self {
        Ribs { shard, held: None }
    }
}

/// What the default instance tells the task of a VRF about the targets
/// the VRF reports to.
#[derive(Debug)]
pub enum BmpVrfMsg {
    /// The targets the VRF reports to, as they are now: all of them,
    /// each with the session it has open.
    Targets(Vec<TargetSeed>),
    /// What the task of one of them said: a session opened or ended,
    /// or a round of Statistics Reports is due on it, of which the VRF
    /// sends its part.
    Notice(BmpNotice),
}

/// A BGP task's side of BMP: the default instance's, or a VRF's.
#[derive(Debug)]
pub struct Bmp {
    /// The targets as configured, staged by the config callbacks. In the
    /// default instance only: a VRF configures none.
    pub config: BTreeMap<String, BmpTargetConfig>,
    /// A callback touched [`Self::config`] in this commit.
    pub dirty: bool,
    /// The VRFs are to be told the targets they report to again: the
    /// targets changed in this commit, or what a VRF reports to did.
    pub vrfs_dirty: bool,
    /// The instance this is the BMP side of.
    from: BmpInstance,
    /// How the per-peer header of its neighbors names it. `None` for a
    /// VRF that nothing names ([`BmpScope::of_vrf`]): it reports to no
    /// target, whatever it is told to follow.
    pub scope: Option<BmpScope>,
    /// Whose Loc-RIB it reports: the table's name and its distinguisher.
    /// `None` for a VRF that has none a station could tell from another
    /// ([`LocRibOwner::of_a_vrf`]): its Loc-RIB is not reported.
    pub loc_rib_owner: Option<LocRibOwner>,
    /// The running targets, as of the last commit. In a VRF: the ones
    /// it reports to, followed ([`Self::follow`]).
    pub targets: BTreeMap<String, TargetHandle>,
    /// The Peer Up of every Established session, by peer ident: what a
    /// target that connects later is told, and what a Peer Down takes its
    /// per-peer header from, so that the two always name the same peer.
    /// Empty while there is no target.
    pub peers: BTreeMap<usize, Arc<BmpPeerUp>>,
    /// How many those are ([`Self::peers_up`]).
    peers_up: Arc<AtomicUsize>,
    /// The epoch of the last Peer Up made ([`BmpPeerUp::epoch`]).
    epoch: u32,
    /// With shard workers: the run their noting of the IPv4 Adj-RIBs-In
    /// is in, one for each time a target is first shown what was
    /// received of IPv4 ([`Self::received_run_starts`]).
    received_run: u32,
    /// The name of the last round of Statistics Reports the shard
    /// workers were asked for ([`Self::stats_gather`]).
    stats_round: u64,
    /// Raised by an Adj-RIB-Out that is followed when it notes a change
    /// ([`Self::adj_rib_out_upkeep`]).
    sent_noted: Arc<AtomicBool>,
    /// Wakes the BGP task for the next chunk of an initial dump
    /// ([`Self::dump_tick`]). The task polls [`Self::tick_rx`].
    tick_tx: UnboundedSender<()>,
    pub tick_rx: UnboundedReceiver<()>,
    /// A wake-up is on its way: one chain of them is enough, however many
    /// dumps run.
    tick_armed: bool,
}

impl Default for Bmp {
    fn default() -> Self {
        let (tick_tx, tick_rx) = mpsc::unbounded_channel();
        Bmp {
            config: BTreeMap::new(),
            dirty: false,
            vrfs_dirty: false,
            from: BmpInstance::DEFAULT,
            scope: Some(BmpScope::Global),
            loc_rib_owner: Some(LocRibOwner::global()),
            targets: BTreeMap::new(),
            peers: BTreeMap::new(),
            peers_up: Arc::default(),
            epoch: 0,
            received_run: 0,
            stats_round: 0,
            sent_noted: Arc::default(),
            tick_tx,
            tick_rx,
            tick_armed: false,
        }
    }
}

impl Bmp {
    /// The BMP side of the task of the VRF `name`, whose neighbors are
    /// reported as `scope` says, and its Loc-RIB under that name. It
    /// reports to nobody until it is told the targets to follow
    /// ([`Self::follow`]), and never without a scope.
    pub fn of_a_vrf(name: &str, scope: Option<BmpScope>) -> Self {
        Bmp {
            from: BmpInstance::of_a_vrf(),
            scope,
            loc_rib_owner: scope.and_then(|scope| LocRibOwner::of_a_vrf(name, scope)),
            ..Default::default()
        }
    }

    /// Whether there is anybody to report to. Every tap asks this first.
    pub fn is_active(&self) -> bool {
        !self.targets.is_empty()
    }

    fn feed(&mut self, event: BmpEvent) {
        for (name, target) in self.targets.iter_mut() {
            target.feed(name, event.clone());
        }
    }

    fn next_epoch(&mut self) -> u32 {
        self.epoch = self.epoch.wrapping_add(1);
        self.epoch
    }

    /// Keep the Peer Up of an Established session, to be sent to a target
    /// whose session opens later. `families` is what the session carries
    /// of the families a target can be shown.
    pub fn record_peer(
        &mut self,
        ident: usize,
        up: bmp_packet::PeerUp,
        families: PeerFamilies,
    ) -> Arc<BmpPeerUp> {
        let up = Arc::new(BmpPeerUp {
            id: BmpPeerId::Neighbor(ident),
            epoch: self.next_epoch(),
            up,
            families,
        });
        self.peers.insert(ident, up.clone());
        self.count_peers();
        up
    }

    /// A session reached Established. Its Adj-RIB-In is empty: what the
    /// neighbor sends from here on is reported as it arrives, and there
    /// is nothing to dump. Returns the epoch of its Peer Up.
    pub fn peer_up(&mut self, ident: usize, up: bmp_packet::PeerUp, families: PeerFamilies) -> u32 {
        let up = self.record_peer(ident, up, families);
        let epoch = up.epoch;
        self.feed(BmpEvent::PeerUp(up));
        epoch
    }

    /// A session ended. One that was never reported up is not reported
    /// down.
    pub fn peer_down(&mut self, ident: usize, cause: DownCause) {
        let Some(up) = self.peers.remove(&ident) else {
            return;
        };
        self.count_peers();
        let down = Arc::new(event::peer_down(&up.up, cause));
        self.feed(BmpEvent::PeerDown { id: up.id, down });
    }

    /// A session of the instance began or ended in the FSM step that
    /// just ran on `ident`. `prev` is the state before it; `received` is
    /// the NOTIFICATION the step's event carried, if it was one. Returns
    /// the epoch of the Peer Up, when the step made one.
    pub fn session_transition(
        &mut self,
        peers: &mut PeerMap,
        update_groups: &UpdateGroupMap,
        ident: usize,
        prev: Option<State>,
        received: Option<bytes::Bytes>,
    ) -> Option<u32> {
        let scope = self.scope?;
        let was = prev.is_some_and(|s| s.is_established());
        let peer = peers.get_mut_by_idx(ident)?;
        match (was, peer.state.is_established()) {
            (false, true) => match event::peer_up(peer, scope) {
                Some(up) => {
                    self.sent_session_starts(peer);
                    let epoch = self.peer_up(ident, up, PeerFamilies::of(peer));
                    // What it is sent so far is in the egress task's
                    // table, if one holds it, and in no dump.
                    self.follow_sent(peer, update_groups, true);
                    Some(epoch)
                }
                None => {
                    tracing::debug!(
                        peer = %peer.address,
                        "bmp: no OPEN on record for the session; not reported",
                    );
                    None
                }
            },
            (true, false) => {
                peer.bmp_sent = None;
                let cause = DownCause {
                    reason: peer
                        .last_reset
                        .map_or(peer::PeerDownReason::Unknown, |(reason, _)| reason),
                    sent: peer.notification_sent.take(),
                    received,
                };
                self.peer_down(ident, cause);
                None
            }
            _ => None,
        }
    }

    /// Record the Peer Up of every session of `peers` that is
    /// Established now: there is somebody to report to from here on. A
    /// neighbor on an interface has no address to be listed under, hence
    /// `iter_all`. Returns each neighbor recorded, with the epoch of its
    /// Peer Up.
    pub fn collect_peers(&mut self, peers: &PeerMap) -> Vec<(usize, u32)> {
        let mut recorded = Vec::new();
        let Some(scope) = self.scope else {
            return recorded;
        };
        for (_, peer) in peers.iter_all() {
            if peer.state.is_established()
                && let Some(up) = event::peer_up(peer, scope)
            {
                let up = self.record_peer(peer.ident, up, PeerFamilies::of(peer));
                recorded.push((peer.ident, up.epoch));
            }
        }
        recorded
    }

    /// The targets a VRF reports to, as they are now; `peers` are the
    /// VRF's neighbors. With the first target the Peer Up of every
    /// Established session is put on record, and with the last it is
    /// dropped: it is kept only while there is somebody to send it to. A
    /// target whose session is fed from here on, and was not before, is
    /// told of every one of them there, and of the VRF's Loc-RIB:
    /// `identity` is as for [`Self::notice`].
    pub fn follow(
        &mut self,
        seeds: Vec<TargetSeed>,
        peers: &PeerMap,
        identity: Option<LocRibIdentity>,
    ) {
        // A VRF that nothing names has no way to say whose a neighbor
        // is. The default instance does not tell it of a target.
        if self.scope.is_none() {
            return;
        }
        let was_active = self.is_active();
        let joined = self.follow_targets(seeds);
        match (was_active, self.is_active()) {
            (false, true) => {
                self.collect_peers(peers);
            }
            (true, false) => self.forget_peers(),
            _ => {}
        }
        for target in joined {
            self.session_opened(&target, identity);
        }
    }

    /// Bring the handles in step with `seeds`. A target that is no
    /// longer among them is left ([`Self::leave`]) — so is one whose
    /// name is now another target's, deleted and configured again. A new
    /// one is followed, and the others keep their handle, with the
    /// configuration and the session the target has now. Returns the
    /// targets whose session is fed from here on and was not before.
    fn follow_targets(&mut self, seeds: Vec<TargetSeed>) -> Vec<String> {
        let left: Vec<String> = self
            .targets
            .iter()
            .filter(|(name, target)| {
                !seeds
                    .iter()
                    .any(|seed| seed.name == **name && seed.id == target.id)
            })
            .map(|(name, _)| name.clone())
            .collect();
        for name in left {
            self.leave(&name);
        }
        let mut joined = Vec::new();
        for seed in seeds {
            let name = seed.name.clone();
            let fed = match self.targets.get_mut(&name) {
                Some(target) => target.refollow(seed),
                None => {
                    let target = TargetHandle::follow(seed, self.from);
                    let fed = target.is_up();
                    self.targets.insert(name.clone(), target);
                    fed
                }
            };
            if fed {
                joined.push(name);
            }
        }
        joined
    }

    /// Drop the record of the Established sessions: there is nobody
    /// left to report them to.
    pub fn forget_peers(&mut self) {
        self.peers.clear();
        self.count_peers();
    }

    /// The number of sessions reported up, where `show bgp bmp` reads
    /// it: for a VRF that is another task.
    pub fn peers_up(&self) -> Arc<AtomicUsize> {
        self.peers_up.clone()
    }

    fn count_peers(&self) {
        self.peers_up.store(self.peers.len(), Ordering::Relaxed);
    }

    /// Stop reporting to the target `name`. The sessions of the
    /// neighbors it was told of go on, so each is taken back with a Peer
    /// Down that says so (RFC 7854 §4.9, reason 5). The Loc-RIB, if the
    /// session was shown it, ends as the handle is dropped
    /// ([`BmpEvent::InstanceGone`]).
    fn leave(&mut self, name: &str) {
        let Some(mut target) = self.targets.remove(name) else {
            return;
        };
        for up in self.peers.values() {
            let down = Arc::new(event::peer_unmonitored(&up.up));
            target.feed(name, BmpEvent::PeerDown { id: up.id, down });
        }
    }

    /// A session of `target` is fed from here on: it has just opened, or
    /// this instance has just joined it. RFC 7854 §3.3: a Peer Up for
    /// every monitored peer that is Established; then the RIBs the
    /// target is shown — the Adj-RIBs-In of those peers, and the
    /// instance's Loc-RIB. `identity` is as for [`Self::notice`].
    pub fn session_opened(&mut self, target: &str, identity: Option<LocRibIdentity>) {
        let Some(handle) = self.targets.get_mut(target) else {
            return;
        };
        for up in self.peers.values() {
            handle.feed(target, BmpEvent::PeerUp(up.clone()));
        }
        // What each of them sent, and what policy left of it: every
        // route, and an End-of-RIB per neighbor.
        let peers = self.peers.iter().map(|(ident, up)| {
            let peer = DumpPeer {
                epoch: up.epoch,
                families: up.families,
            };
            (*ident, peer)
        });
        // And what each of them is sent.
        let sent = handle.adj_out_start(peers.clone());
        if handle.adj_in_start(peers) || sent {
            self.arm_tick(None);
        }
        // Then the Loc-RIB, and every route in it.
        self.loc_rib_sync(identity);
    }

    /// Have the tables of `shard` note what changes in a RIB exactly
    /// while a target this instance reports to is shown it: the selected
    /// paths for the Loc-RIB — if the instance has one to report — the
    /// candidate paths for what policy left of the Adj-RIBs-In, and what
    /// the neighbors send for what was received. Run whenever the
    /// targets, or what they are shown, may have changed.
    ///
    /// `shard` holds the tables of the families of prefixes, and the log
    /// of what the neighbors send, of every family; `local_rib` the
    /// tables of the other families.
    pub fn watch_ribs(&self, shard: &mut BgpShard, local_rib: &mut LocalRib) {
        let shown = |family, view| self.targets.values().any(|t| t.config.shows(family, view));
        for family in BmpFamily::ALL {
            let loc_rib = self.loc_rib_owner.is_some()
                && self.from.holds(family)
                && shown(family, BmpView::LocRib);
            let candidates = shown(family, BmpView::PostPolicy);
            match family {
                BmpFamily::Evpn => local_rib.bmp_evpn.watch(loc_rib, candidates),
                BmpFamily::MupV4 | BmpFamily::MupV6 => {
                    local_rib.bmp_mup.of(family).watch(loc_rib, candidates)
                }
                BmpFamily::FlowspecV4 | BmpFamily::FlowspecV6 => {
                    local_rib.bmp_flowspec.of(family).watch(loc_rib, candidates)
                }
                BmpFamily::LinkState => local_rib.bmp_link_state.watch(loc_rib, candidates),
                BmpFamily::Ipv4
                | BmpFamily::Ipv6
                | BmpFamily::LabelV4
                | BmpFamily::LabelV6
                | BmpFamily::VpnV4
                | BmpFamily::VpnV6 => tables::watch(shard, family, loc_rib, candidates),
            }
            shard
                .bmp_received
                .set_enabled(family, shown(family, BmpView::PrePolicy));
        }
    }

    /// Whether a target this instance reports to is shown what the
    /// neighbors are sent of `family`, and the tables are here to be
    /// read. A VRF's task holds the Adj-RIBs-Out of its own neighbors,
    /// as the BGP task holds those of the default instance's.
    fn sent_shown(&self, family: BmpFamily) -> bool {
        adj_rib_out::held_here(family)
            && self
                .targets
                .values()
                .any(|t| t.config.shows(family, BmpView::OutPost))
    }

    /// Have the Adj-RIB-Out of `peer` note what changes in it exactly
    /// while a target is shown it, family by family.
    fn watch_sent_of(&self, peer: &mut peer::Peer) {
        adj_rib_out::watch(peer, &self.sent_noted, |family| self.sent_shown(family));
    }

    /// A session of `peer` begins. Its Adj-RIB-Out is followed, if a
    /// target is shown it, with nothing noted: what a table noted before
    /// is of a session that is over. What this one has been sent already
    /// is in its table and in no dump, and is all noted: it is said as a
    /// change.
    pub fn sent_session_starts(&self, peer: &mut peer::Peer) {
        adj_rib_out::watch(peer, &self.sent_noted, |_| false);
        self.watch_sent_of(peer);
        adj_rib_out::note_all(peer);
    }

    /// [`Self::watch_sent_of`] for every neighbor: run whenever the
    /// targets, or what they are shown, may have changed. A table that
    /// is followed from here on has nothing noted, and needs nothing: a
    /// change of what a target is shown opens a new session, whose dump
    /// reads the table.
    pub fn watch_sent(&self, peers: &mut PeerMap, update_groups: &UpdateGroupMap) {
        for (_, peer) in peers.iter_mut_all() {
            self.watch_sent_of(peer);
            self.follow_sent(peer, update_groups, false);
        }
    }

    /// How the session of `peer` is reported, for an egress task that
    /// holds its IPv4 unicast Adj-RIB-Out: under the Peer Up it was
    /// reported with, and whether a target is shown what it is sent.
    /// `None` when it is not reported, and where no task holds the
    /// table: the BGP task's own is read where it is, and the egress
    /// snapshots carry nothing for BMP.
    fn sent_follow(
        &self,
        peer: &peer::Peer,
        update_groups: &UpdateGroupMap,
    ) -> Option<egress::SentFollow> {
        let tasks = !adj_rib_out::held_here(BmpFamily::Ipv4)
            || egress::holder(peer, Some(update_groups)).is_some();
        if !self.is_active() || !tasks {
            return None;
        }
        let up = self.peers.get(&peer.ident)?;
        let shown = self
            .targets
            .values()
            .any(|t| t.config.shows(BmpFamily::Ipv4, BmpView::OutPost));
        Some(egress::SentFollow {
            epoch: up.epoch,
            shown,
        })
    }

    /// Keep [`peer::Peer::bmp_sent`] as [`Self::sent_follow`] says, and
    /// tell the egress task that holds the IPv4 unicast Adj-RIB-Out of
    /// `peer`, if one does, when that changes — or when `all`: the
    /// station is to be told all the neighbor holds.
    pub fn follow_sent(&self, peer: &mut peer::Peer, update_groups: &UpdateGroupMap, all: bool) {
        let follow = self.sent_follow(peer, update_groups);
        if follow == peer.bmp_sent && !(all && follow.is_some()) {
            return;
        }
        peer.bmp_sent = follow;
        egress::tell(peer, update_groups, all);
    }

    /// What the turn changed in the Adj-RIBs-Out, each path as it is
    /// now: the tables say which changed, not how, so one that changed
    /// twice is reported once.
    ///
    /// A neighbor no session was told of has nothing reported: it went
    /// down in this turn and its Peer Down is on its way.
    pub fn adj_rib_out_upkeep(&mut self, peers: &mut PeerMap) {
        if !self.sent_noted.swap(false, Ordering::Relaxed) {
            return;
        }
        // No session right now: what changed is in the tables, where the
        // dump of the next session finds it.
        let fed = self.targets.values().any(|t| t.is_up());
        let now = Some(SystemTime::now());
        for (_, peer) in peers.iter_mut_all() {
            let up = self.peers.get(&peer.ident);
            let add_path = |family| up.is_some_and(|up| up.families.add_path_sent(family));
            // Read in any case: what is noted is not kept for later.
            let changes = adj_rib_out::changes(peer, add_path);
            let Some(up) = up.filter(|_| fed) else {
                continue;
            };
            let rib = NeighborRib::sent(peer.ident, up);
            for change in changes {
                let family = change.family;
                let path = change.path.unwrap_or_default();
                let route = rib.route_with(family, change.nlri, change.id, path, now);
                for (name, target) in self.targets.iter_mut() {
                    target.adj_in_route(name, family, BmpView::OutPost, &route);
                }
            }
        }
    }

    /// The neighbor `peer` is sent all its IPv4 unicast routes again,
    /// with another next hop (RFC 8950): the station is told all of them
    /// again too.
    pub fn sent_again_v4(&self, peer: &mut peer::Peer, update_groups: &UpdateGroupMap) {
        adj_rib_out::note_all_v4(peer);
        if peer.bmp_sent.is_some() {
            egress::tell(peer, update_groups, true);
        }
    }

    /// An egress task that holds IPv4 unicast Adj-RIBs-Out says what
    /// changed in them, or answers the dump of a session. `peers` are
    /// the instance's neighbors. What is said of a session that is not
    /// the one reported now is dropped: it ended while the note was on
    /// its way, and its Peer Down took its routes.
    pub fn sent_noted(&mut self, note: egress::SentNote, peers: &PeerMap) {
        match note {
            egress::SentNote::Changes(changes) => self.sent_changes(changes, peers),
            egress::SentNote::Chunk { asked, chunk } => self.sent_chunk(asked, chunk, peers),
        }
    }

    fn sent_changes(&mut self, changes: Vec<egress::SentV4>, peers: &PeerMap) {
        if !self.targets.values().any(|t| t.is_up()) {
            return;
        }
        let family = BmpFamily::Ipv4;
        let now = Some(SystemTime::now());
        for change in changes {
            let Some(up) = self
                .peers
                .get(&change.ident)
                .filter(|up| up.epoch == change.epoch)
            else {
                continue;
            };
            let Some(peer) = peers.get_by_idx(change.ident) else {
                continue;
            };
            let rib = NeighborRib::sent(change.ident, up);
            let key = RouteKey::new(None, change.prefix);
            let route = match &change.row {
                Some(row) => {
                    let sent = adj_rib_out::SentAs::of(peer);
                    // Held back: the neighbor is not sent it yet.
                    let Some(path) = sent.path(family, row) else {
                        continue;
                    };
                    let nlri = sent.nlri(family, &key, row);
                    rib.route_with(family, nlri, row.local_id, path, now)
                }
                None => {
                    let nlri = key.nlri(family, None);
                    rib.route_with(family, nlri, change.id, RoutePath::default(), now)
                }
            };
            for (name, target) in self.targets.iter_mut() {
                target.adj_in_route(name, family, BmpView::OutPost, &route);
            }
        }
    }

    /// The answer to the dump of a neighbor's IPv4 unicast Adj-RIB-Out
    /// that an egress task holds. If the dump that asked still waits for
    /// it, the chunk is queued and the dump goes on. A task that was gone
    /// before it answered is asked again, by the next tick: another may
    /// hold the table now.
    fn sent_chunk(
        &mut self,
        asked: egress::SentAsked,
        chunk: Option<egress::SentChunk>,
        peers: &PeerMap,
    ) {
        let Some((name, target)) = self
            .targets
            .iter_mut()
            .find(|(_, target)| target.id == asked.target)
        else {
            return;
        };
        let Some(dumped) = target.dump_sent_awaits(asked.session, asked.ident) else {
            return;
        };
        let current = self.peers.get(&asked.ident).map(|up| up.epoch) == Some(dumped.epoch);
        match (peers.get_by_idx(asked.ident).filter(|_| current), chunk) {
            (None, _) => target.dump_skip_sent(),
            (Some(_), None) => target.dump_sent_unasked(),
            (Some(peer), Some(chunk)) => {
                let rib = NeighborRib {
                    ident: asked.ident,
                    epoch: dumped.epoch,
                    families: dumped.families,
                    post_policy: true,
                    out: true,
                };
                let rows = chunk
                    .rows
                    .iter()
                    .map(|(prefix, rows)| (RouteKey::from(*prefix), rows))
                    .collect();
                let sent = adj_rib_out::SentAs::of(peer);
                target.dump_sent(name, rib, BmpFamily::Ipv4, rows, sent, chunk.done);
            }
        }
        self.arm_tick(None);
    }

    /// A target task reports. A notice from a task that is no longer the
    /// one running under that name is about nothing we hold. `identity`
    /// is who the Loc-RIB's peer is to say it is — the instance's AS and
    /// BGP Identifier — if the session that opened is shown a Loc-RIB;
    /// `None` leaves that to the next [`Self::loc_rib_upkeep`] that is
    /// told.
    ///
    /// Returns the round of Statistics Reports the notice asks for, if
    /// it asks for one: the numbers are the caller's to read
    /// ([`Self::stats_report`]).
    pub fn notice(
        &mut self,
        notice: BmpNotice,
        tracing: &BgpTracing,
        identity: Option<LocRibIdentity>,
    ) -> Option<StatsDue> {
        match notice {
            BmpNotice::Up {
                target,
                id,
                session,
                tx,
            } => {
                let handle = self.targets.get_mut(&target).filter(|t| t.id == id)?;
                // The default instance says it for the router: a VRF
                // that follows the target would say it again.
                if self.from.is_default() {
                    bgp_bmp_trace!(
                        tracing,
                        bmp_target = %target,
                        "session to the monitoring station is up",
                    );
                }
                handle.attach(session, tx);
                self.session_opened(&target, identity);
            }
            BmpNotice::Down {
                target,
                id,
                session,
                reason,
            } => {
                let handle = self.targets.get_mut(&target).filter(|t| t.id == id)?;
                if self.from.is_default() {
                    bgp_bmp_trace!(
                        tracing,
                        bmp_target = %target,
                        reason = %reason,
                        "session to the monitoring station is down",
                    );
                }
                handle.detach(session);
            }
            BmpNotice::StatsDue {
                target,
                id,
                session,
            } => {
                return self
                    .targets
                    .get(&target)
                    .is_some_and(|t| t.id == id)
                    .then_some(StatsDue { id, session });
            }
        }
        None
    }

    fn target_by_id(&mut self, id: u64) -> Option<(&String, &mut TargetHandle)> {
        self.targets.iter_mut().find(|(_, target)| target.id == id)
    }

    /// The neighbors whose IPv4 unicast routes come with path
    /// identifiers: a shard worker counts their paths, not their
    /// prefixes ([`stats::rows`]).
    pub fn add_path_v4(&self) -> Vec<usize> {
        self.peers
            .iter()
            .filter(|(_, up)| up.families.add_path(BmpFamily::Ipv4) == Some(true))
            .map(|(ident, _)| *ident)
            .collect()
    }

    /// The round `due` is to wait for `workers` shard workers, which
    /// hold the IPv4 unicast Adj-RIBs-In. Returns the name to ask them
    /// under; `None` when the round is not to be made: the session is
    /// over, or still waits for the round before.
    pub fn stats_gather(&mut self, due: StatsDue, workers: usize) -> Option<u64> {
        let round = self.stats_round.wrapping_add(1);
        let (_, target) = self.target_by_id(due.id)?;
        if !target.stats_begin(due.session, round, workers) {
            return None;
        }
        self.stats_round = round;
        Some(round)
    }

    /// A shard worker answers for the round `round`. When it is the last
    /// of a round a session still waits for: that round, and what the
    /// workers counted.
    pub fn stats_answer(
        &mut self,
        round: u64,
        counts: Vec<WorkerCount>,
    ) -> Option<(StatsDue, StatsGather)> {
        // One answer is for one round, and a round is one session's; the
        // other targets pass it on.
        let mut counts = Some(counts);
        self.targets.values_mut().find_map(|target| {
            if !target.stats_waits_for(round) {
                return None;
            }
            let (session, gather) = target.stats_answer(round, counts.take()?)?;
            let due = StatsDue {
                id: target.id,
                session,
            };
            Some((due, gather))
        })
    }

    /// Queue the round `due`: a Statistics Report for every neighbor the
    /// session was told of, then one for the Loc-RIB if it is shown one.
    ///
    /// `neighbor` gives what is said of a neighbor, by its ident and the
    /// epoch of its Peer Up; `None` leaves that neighbor out of this
    /// round. `ribs` holds the Loc-RIB's tables.
    ///
    /// The round is sent whole or not at all: when the session's queue
    /// has no room for it ([`TargetHandle::stats_feed`]) it is counted
    /// as skipped, and the station hears the same from the next.
    pub fn stats_report<'a>(
        &mut self,
        due: StatsDue,
        ribs: impl Into<Ribs<'a>>,
        mut neighbor: impl FnMut(usize, u32) -> Option<Vec<bmp_packet::Stat>>,
    ) {
        let ribs = ribs.into();
        let peers = &self.peers;
        let Some(target) = self
            .targets
            .values_mut()
            .find(|target| target.id == due.id && target.session() == Some(due.session))
        else {
            return;
        };
        let time = SystemTime::now();
        let mut round: Vec<BmpEvent> = peers
            .iter()
            .filter_map(|(ident, up)| {
                let stats = neighbor(*ident, up.epoch)?;
                Some(BmpEvent::Stats {
                    peer: up.id,
                    epoch: up.epoch,
                    time,
                    stats,
                })
            })
            .collect();
        if let Some(loc_rib) = target.loc_rib() {
            round.push(BmpEvent::Stats {
                peer: BmpPeerId::LocRib,
                epoch: loc_rib.up.epoch,
                time,
                stats: stats::loc_rib(ribs, &loc_rib.families),
            });
        }
        if !target.stats_feed(round) {
            target.stats_skip();
        }
    }

    /// Announce the Loc-RIB on every session that is to show it and
    /// does not, the instance being `identity`, and announce it again
    /// where it was announced as somebody else. `None`: who the instance
    /// is cannot be said right now (a commit is being applied), and
    /// everything stays as it is. Nothing is announced of an instance
    /// that has no Loc-RIB to report ([`Self::loc_rib_owner`]).
    fn loc_rib_sync(&mut self, identity: Option<LocRibIdentity>) {
        let (Some(identity), Some(owner)) = (identity, &self.loc_rib_owner) else {
            return;
        };
        let mut dumping = false;
        for (name, target) in self.targets.iter_mut() {
            if !target.loc_rib_in_step(identity) {
                self.epoch = self.epoch.wrapping_add(1);
                dumping |= target.loc_rib_sync(name, owner, identity, self.epoch);
            }
        }
        if dumping {
            self.arm_tick(None);
        }
    }

    /// Once per turn of the BGP task's loop: tell the targets what the
    /// turn changed in the RIBs they are shown. `shard` holds the tables
    /// — at N>1 main's mirror of the pool's IPv4 table, which is as good
    /// — but for the ones the BGP task holds itself, which
    /// [`Self::held_upkeep`] is given after this.
    pub fn upkeep(&mut self, shard: &mut BgpShard, identity: Option<LocRibIdentity>) {
        self.adj_rib_in_upkeep(shard);
        self.loc_rib_upkeep(shard, identity);
    }

    /// [`Self::upkeep`] for the tables `local_rib` holds — of EVPN, of
    /// MUP, of Flow Specification and of BGP Link-State: for each
    /// family, what the turn changed in
    /// what policy left of the neighbors' routes, then in the Loc-RIB.
    /// What the neighbors sent is in the log the families share, and
    /// [`Self::upkeep`] has told it. Run after that: it is what
    /// announces the Loc-RIB the routes go under.
    ///
    /// The journals name the routes and paths that changed, not how;
    /// each is reported as it is now, so one that changed twice is
    /// reported once. They are taken whether or not a session is fed:
    /// what changed is in the tables, where the dump of the next
    /// session finds it.
    pub fn held_upkeep(&mut self, local_rib: &mut LocalRib) {
        if local_rib.bmp_evpn.is_empty()
            && local_rib.bmp_mup.is_empty()
            && local_rib.bmp_flowspec.is_empty()
            && local_rib.bmp_link_state.is_empty()
        {
            return;
        }
        let evpn = (
            local_rib.bmp_evpn.candidates.take(),
            local_rib.bmp_evpn.selected.take(),
        );
        let mup = [BmpFamily::MupV4, BmpFamily::MupV6].map(|family| {
            let journal = local_rib.bmp_mup.of(family);
            (family, journal.candidates.take(), journal.selected.take())
        });
        let flows = [BmpFamily::FlowspecV4, BmpFamily::FlowspecV6].map(|family| {
            let journal = local_rib.bmp_flowspec.of(family);
            (family, journal.candidates.take(), journal.selected.take())
        });
        let objects = (
            local_rib.bmp_link_state.candidates.take(),
            local_rib.bmp_link_state.selected.take(),
        );
        let local_rib = &*local_rib;

        self.held_changes(
            BmpFamily::Evpn,
            evpn,
            |key| Some(&local_rib.evpn.get(&key.rd)?.cands.get(&key.prefix)?[..]),
            |key| local_rib.evpn.get(&key.rd)?.selected.get(&key.prefix),
        );
        for (family, paths, routes) in mup {
            self.held_changes(
                family,
                (paths, routes),
                |key| Some(&local_rib.mup.get(&key.rd)?.cands.get(&key.prefix)?[..]),
                |key| local_rib.mup.get(&key.rd)?.selected.get(&key.prefix),
            );
        }
        for (family, paths, routes) in flows {
            let table = flowspec::table(local_rib, family);
            self.held_changes(
                family,
                (paths, routes),
                |key: &FlowspecNlri| Some(&table.cands.get(key)?[..]),
                |key| flowspec::selected(table, key),
            );
        }
        let table = &local_rib.bgp_ls;
        self.held_changes(
            BmpFamily::LinkState,
            objects,
            |key: &BgpLsNlri| Some(&table.cands.get(key)?[..]),
            |key| table.selected.get(key),
        );
    }

    /// Tell the targets the candidate paths and the routes of `family`
    /// a turn noted as changed — `changed` is the two halves of its
    /// journal — each as the tables have it now: `paths_of` gives the
    /// candidate paths of a route, `selected_of` its selected one.
    fn held_changes<'r, K: RouteName + Ord>(
        &mut self,
        family: BmpFamily,
        changed: (Vec<PathKey<K>>, Vec<K>),
        paths_of: impl Fn(&K) -> Option<&'r [BgpRib]>,
        selected_of: impl Fn(&K) -> Option<&'r BgpRib>,
    ) {
        let (mut paths, mut routes) = changed;
        let now = Some(SystemTime::now());
        if self.targets.values().any(|t| t.is_up()) {
            paths.sort_unstable();
            paths.dedup();
            for (key, ident, id) in paths {
                let row = paths_of(&key)
                    .and_then(|rows| rows.iter().find(|r| r.ident == ident && r.remote_id == id));
                self.accepted(family, &key, (ident, id), row, now);
            }
        }
        if self.targets.values().any(|t| t.loc_rib().is_some()) {
            routes.sort_unstable();
            routes.dedup();
            for key in routes {
                let row = selected_of(&key);
                for (name, target) in self.targets.iter_mut() {
                    target.loc_rib_route(name, family, &key, row, now);
                }
            }
        }
    }

    /// What the turn changed in the Adj-RIBs-In: first in what the
    /// neighbors sent, in the order it happened, then in what policy
    /// left of it. The tables say which candidate paths changed, not
    /// how; each is reported as it is now, so one that changed twice is
    /// reported once.
    ///
    /// A neighbor no session was told of has nothing reported: it went
    /// down in this turn and its Peer Down is on its way, or the path is
    /// not a neighbor's at all (one the router originates). Neither has
    /// what a shard worker noted of a session that has ended since: the
    /// worker marked it with the Peer Up it knew, which is not the one
    /// that is out now.
    pub fn adj_rib_in_upkeep(&mut self, shard: &mut BgpShard) {
        if shard.bmp_received.is_empty() && tables::no_candidate_changed(shard) {
            return;
        }
        let received = shard.bmp_received.take();
        // No session right now: what changed is in the tables, where the
        // dump of the next session finds it.
        let fed = self.targets.values().any(|t| t.is_up());
        let now = Some(SystemTime::now());

        for change in received {
            if !fed {
                break;
            }
            let Some(up) = self.peers.get(&change.ident) else {
                continue;
            };
            if change.epoch.is_some_and(|epoch| epoch != up.epoch) {
                continue;
            }
            let path = RoutePath {
                attr: change.attr,
                nexthop: change.nexthop,
                link_local: None,
            };
            let route = NeighborRib::of(change.ident, up, false).route_with(
                change.family,
                change.nlri,
                change.path_id,
                path,
                now,
            );
            for (name, target) in self.targets.iter_mut() {
                target.adj_in_route(name, change.family, BmpView::PrePolicy, &route);
            }
        }

        // The candidate paths the tables noted, each as it is now — if
        // a session is fed.
        for family in BmpFamily::ALL {
            tables::candidate_changes(shard, family, fed, |key, ident, id, row| {
                self.accepted(family, &key, (ident, id), row, now)
            });
        }
    }

    /// The candidate path `path` — the neighbor it is from and the
    /// identifier the neighbor gave it — of the route `key` is `row`
    /// now; `None`: it is gone. Tell the targets that are shown what
    /// policy leaves of the family.
    fn accepted(
        &mut self,
        family: BmpFamily,
        key: &impl RouteName,
        path: (usize, u32),
        row: Option<&BgpRib>,
        time: Option<SystemTime>,
    ) {
        let (ident, id) = path;
        let Some(up) = self.peers.get(&ident) else {
            return;
        };
        let route = NeighborRib::of(ident, up, true).route(family, key, id, row, time);
        for (name, target) in self.targets.iter_mut() {
            target.adj_in_route(name, family, BmpView::PostPolicy, &route);
        }
    }

    /// Tell the targets what the turn changed in the Loc-RIB.
    ///
    /// The tables say which prefixes changed, not how; each is reported
    /// as it is now, so one that changed twice is reported once.
    pub fn loc_rib_upkeep(&mut self, shard: &mut BgpShard, identity: Option<LocRibIdentity>) {
        // First who the router is: a change of that goes out before any
        // route does under the new name.
        self.loc_rib_sync(identity);

        if tables::no_selected_changed(shard) {
            return;
        }
        // No session shows a Loc-RIB right now: what changed is in the
        // table, where the dump of the next session finds it.
        let shown = self.targets.values().any(|t| t.loc_rib().is_some());
        let now = Some(SystemTime::now());
        // The routes whose selected path the tables noted as changed,
        // each with what it has now.
        for family in BmpFamily::ALL {
            tables::selected_changes(shard, family, shown, |key, row| {
                for (name, target) in self.targets.iter_mut() {
                    target.loc_rib_route(name, family, &key, row, now);
                }
            });
        }
    }

    fn arm_tick(&mut self, after: Option<Duration>) {
        if std::mem::replace(&mut self.tick_armed, true) {
            return;
        }
        let tx = self.tick_tx.clone();
        match after {
            None => {
                let _ = tx.send(());
            }
            Some(wait) => {
                tokio::spawn(async move {
                    tokio::time::sleep(wait).await;
                    let _ = tx.send(());
                });
            }
        }
    }

    /// The shard workers are to note what changes in the IPv4
    /// Adj-RIBs-In from here on: the run they hand it over under.
    pub fn received_run_starts(&mut self) -> u32 {
        self.received_run = self.received_run.wrapping_add(1);
        self.received_run
    }

    /// A shard worker hands over what it noted under `run`: it goes
    /// after what `log` holds. Not if the run is over: the view was
    /// taken away and given back since, the workers' tables changed
    /// unnoted in between, and the sessions that are shown the view now
    /// start from what the tables hold.
    pub fn worker_noted(&self, log: &mut ReceivedLog, run: u32, changes: Vec<Received>) {
        if run == self.received_run {
            log.extend(changes);
        }
    }

    /// One chunk of every initial dump that is running, then a wake-up
    /// for the next. A dump whose queue is half full does nothing this
    /// time; when none could, the next look is a little later, and the
    /// target tasks write meanwhile. `ribs` holds the tables; an
    /// instance without EVPN and MUP tables has an empty one of each.
    pub fn dump_tick<'a>(&mut self, ribs: impl Into<Ribs<'a>>, pool: Option<&ShardPool>) {
        let Ribs { shard, held } = ribs.into();
        self.tick_armed = false;
        let mut running = false;
        let mut moved = false;
        let peers = &self.peers;
        let epoch_of = |ident: usize| peers.get(&ident).map(|up| up.epoch);
        for (name, target) in self.targets.iter_mut() {
            // The claim on the rows is held until they are queued, or
            // until this target is found to queue none now.
            let Some((job, room, _claim)) = target.dump_job() else {
                continue;
            };
            // A shard worker was asked for the next chunk: its answer
            // moves this dump on ([`Self::adj_in_gathered`]), not a tick.
            if matches!(
                job,
                DumpJob::Received { asked: true, .. } | DumpJob::Sent { asked: true, .. }
            ) {
                continue;
            }
            if room > 0 {
                moved = true;
                match job {
                    DumpJob::Received {
                        ident,
                        peer,
                        family,
                        after,
                        worker,
                        ..
                    } => {
                        // A neighbor that went down since the session
                        // opened took its routes with it, and one that
                        // came up again is reported as it sends.
                        if epoch_of(ident) != Some(peer.epoch) {
                            target.dump_skip();
                            running |= target.dump_running();
                            continue;
                        }
                        // With shard workers the IPv4 unicast table is
                        // theirs, each a part of it: ask the one whose
                        // part the dump is at, for as much as there is
                        // room for.
                        if let Some(pool) = pool
                            && family == BmpFamily::Ipv4
                            && let Some(session) = target.session()
                        {
                            pool.dispatch(
                                worker,
                                ShardMsg::BmpAdjInV4 {
                                    target: target.id,
                                    session,
                                    ident,
                                    after: Ipv4Net::position(
                                        after
                                            .as_ref()
                                            .and_then(Position::prefix)
                                            .map(|key| key.prefix),
                                    ),
                                    max: room,
                                },
                            );
                            target.dump_asked();
                            continue;
                        }
                        let rib = NeighborRib {
                            ident,
                            epoch: peer.epoch,
                            families: peer.families,
                            post_policy: false,
                            out: false,
                        };
                        let at = Walk::new(name, family, &after, room);
                        // A neighbor that has sent nothing yet has no
                        // table: its Adj-RIB-In is empty, and ends at
                        // once with its End-of-RIB.
                        let none = std::iter::empty::<(RouteKey, &[BgpRib])>;
                        // The tables the BGP task holds are on the
                        // neighbor itself.
                        let on_peer = held.and_then(|held| held.adj_in(ident));
                        match (family, on_peer) {
                            (BmpFamily::Evpn, Some(adj_in)) => {
                                let (rows, done) =
                                    evpn::received_after(&adj_in.evpn, at.evpn, room);
                                let rows =
                                    rows.into_iter().map(|(key, rows)| (key, rows.as_slice()));
                                target.dump_received(name, rib, family, rows, done);
                            }
                            (BmpFamily::MupV4 | BmpFamily::MupV6, Some(adj_in)) => {
                                let (rows, done) =
                                    mup::received_after(&adj_in.mup, family, at.mup, room);
                                let rows =
                                    rows.into_iter().map(|(key, rows)| (key, rows.as_slice()));
                                target.dump_received(name, rib, family, rows, done);
                            }
                            (BmpFamily::FlowspecV4 | BmpFamily::FlowspecV6, Some(adj_in)) => {
                                let table = flowspec::received(adj_in, family);
                                let (rows, done) = held::walk_one(table, at.flowspec, room);
                                let rows =
                                    rows.into_iter().map(|(key, rows)| (key, rows.as_slice()));
                                target.dump_received(name, rib, family, rows, done);
                            }
                            (BmpFamily::LinkState, Some(adj_in)) => {
                                let (rows, done) =
                                    held::walk_one(&adj_in.bgp_ls.0, at.link_state, room);
                                let rows =
                                    rows.into_iter().map(|(key, rows)| (key, rows.as_slice()));
                                target.dump_received(name, rib, family, rows, done);
                            }
                            _ => match shard
                                .adj_in(ident)
                                .and_then(|in_shard| tables::adj_in(in_shard, family))
                            {
                                Some(ByAfi::V4(tables)) => received_chunk(target, at, rib, tables),
                                Some(ByAfi::V6(tables)) => received_chunk(target, at, rib, tables),
                                None => target.dump_received(name, rib, family, none(), true),
                            },
                        }
                    }
                    DumpJob::Accepted { family, after } => {
                        let at = Walk::new(name, family, &after, room);
                        match tables::ribs(shard, family) {
                            Some(ByAfi::V4(tables)) => accepted_chunk(target, at, tables, epoch_of),
                            Some(ByAfi::V6(tables)) => accepted_chunk(target, at, tables, epoch_of),
                            // The BGP task's own.
                            None => match (family, held) {
                                (BmpFamily::MupV4 | BmpFamily::MupV6, Some(held)) => {
                                    let tables = &held.local_rib.mup;
                                    let (rows, done) =
                                        mup::candidates_after(tables, family, at.mup, room);
                                    let rows = rows.into_iter();
                                    target.dump_accepted(name, family, rows, done, room, epoch_of);
                                }
                                (BmpFamily::FlowspecV4 | BmpFamily::FlowspecV6, Some(held)) => {
                                    let table = flowspec::table(held.local_rib, family);
                                    let (rows, done) =
                                        held::walk_one(&table.cands, at.flowspec, room);
                                    let rows = rows.into_iter();
                                    target.dump_accepted(name, family, rows, done, room, epoch_of);
                                }
                                (BmpFamily::LinkState, Some(held)) => {
                                    let table = &held.local_rib.bgp_ls;
                                    let (rows, done) =
                                        held::walk_one(&table.cands, at.link_state, room);
                                    let rows = rows.into_iter();
                                    target.dump_accepted(name, family, rows, done, room, epoch_of);
                                }
                                (_, Some(held)) => {
                                    let tables = &held.local_rib.evpn;
                                    let (rows, done) =
                                        evpn::candidates_after(tables, at.evpn, room);
                                    let rows = rows.into_iter();
                                    target.dump_accepted(name, family, rows, done, room, epoch_of);
                                }
                                (_, None) => {
                                    let none = std::iter::empty::<(EvpnKey, &Vec<BgpRib>)>();
                                    target.dump_accepted(name, family, none, true, room, epoch_of);
                                }
                            },
                        }
                    }
                    DumpJob::Sent {
                        ident,
                        peer,
                        family,
                        after,
                        ..
                    } => {
                        // As for what it sent: a neighbor that went down
                        // took its routes with it, and one that came up
                        // again is reported as it is sent.
                        let sent_to = held
                            .and_then(|held| held.peers.get_by_idx(ident))
                            .filter(|_| epoch_of(ident) == Some(peer.epoch));
                        let Some(sent_to) = sent_to else {
                            target.dump_skip_sent();
                            running |= target.dump_running();
                            continue;
                        };
                        let rib = NeighborRib {
                            ident,
                            epoch: peer.epoch,
                            families: peer.families,
                            post_policy: true,
                            out: true,
                        };
                        let after = after.as_ref();
                        // A table an egress task holds is asked of it.
                        let groups = held.and_then(|held| held.update_groups);
                        if family == BmpFamily::Ipv4
                            && let Some(holder) = egress::holder(sent_to, groups)
                            && let Some(session) = target.session()
                        {
                            let asked = egress::SentAsked {
                                target: target.id,
                                session,
                                ident,
                            };
                            let at = adj_rib_out::v4_position(after);
                            holder.dump(asked, at, room, sent_to.tx.clone());
                            target.dump_sent_asked();
                            running |= target.dump_running();
                            continue;
                        }
                        adj_rib_out::dump(target, name, rib, sent_to, family, after, room);
                    }
                    DumpJob::LocRib { family, after } => {
                        let at = Walk::new(name, family, &after, room);
                        match tables::ribs(shard, family) {
                            Some(ByAfi::V4(tables)) => selected_chunk(target, at, tables),
                            Some(ByAfi::V6(tables)) => selected_chunk(target, at, tables),
                            // The BGP task's own.
                            None => match (family, held) {
                                (BmpFamily::MupV4 | BmpFamily::MupV6, Some(held)) => {
                                    let tables = &held.local_rib.mup;
                                    let (rows, done) =
                                        mup::selected_after(tables, family, at.mup, room);
                                    target.dump_rows(name, family, rows.into_iter(), done);
                                }
                                (BmpFamily::FlowspecV4 | BmpFamily::FlowspecV6, Some(held)) => {
                                    let table = flowspec::table(held.local_rib, family);
                                    let (rows, done) =
                                        flowspec::selected_after(table, at.flowspec, room);
                                    target.dump_rows(name, family, rows.into_iter(), done);
                                }
                                (BmpFamily::LinkState, Some(held)) => {
                                    let table = &held.local_rib.bgp_ls;
                                    let (rows, done) =
                                        held::walk_one(&table.selected, at.link_state, room);
                                    target.dump_rows(name, family, rows.into_iter(), done);
                                }
                                (_, Some(held)) => {
                                    let tables = &held.local_rib.evpn;
                                    let (rows, done) = evpn::selected_after(tables, at.evpn, room);
                                    target.dump_rows(name, family, rows.into_iter(), done);
                                }
                                (_, None) => {
                                    let none = std::iter::empty::<(EvpnKey, &BgpRib)>();
                                    target.dump_rows(name, family, none, true);
                                }
                            },
                        }
                    }
                }
            }
            running |= target.dump_running();
        }
        if running {
            self.arm_tick((!moved).then_some(DUMP_PARK));
        }
    }

    /// A shard worker answers for a chunk of a neighbor's IPv4
    /// Adj-RIB-In. If the dump that asked still waits for it, the chunk
    /// is queued and the dump goes on: in that worker's part of the
    /// table, in the next worker's, or — after the last — with the next
    /// table. An answer nobody waits for is of a session that is over.
    ///
    /// The rows are the neighbor's as the worker had them when it took
    /// the question, and the question was sent while the neighbor was
    /// the one the session was told of. If it no longer is, its session
    /// has ended since: its Peer Down took the table, and the walk of it
    /// stops.
    pub fn adj_in_gathered(&mut self, answer: Gathered) {
        let Some((name, target)) = self
            .targets
            .iter_mut()
            .find(|(_, target)| target.id == answer.target)
        else {
            return;
        };
        let Some(peer) = target.dump_awaits(answer.session, answer.ident, answer.worker) else {
            return;
        };
        if self.peers.get(&answer.ident).map(|up| up.epoch) != Some(peer.epoch) {
            target.dump_skip();
        } else {
            let rib = NeighborRib {
                ident: answer.ident,
                epoch: peer.epoch,
                families: peer.families,
                post_policy: false,
                out: false,
            };
            let last_worker = answer.worker + 1 >= answer.workers;
            target.dump_gathered(name, rib, &answer.rows, answer.done, last_worker);
        }
        self.arm_tick(None);
    }
}

/// A shard worker's answer to the dump of a neighbor's IPv4 Adj-RIB-In
/// ([`ShardOut::BmpAdjInV4`](crate::bgp::shard::ShardOut::BmpAdjInV4)).
pub struct Gathered {
    /// The worker that answers, of `workers`.
    pub worker: usize,
    pub workers: usize,
    /// The target and the session whose dump asked.
    pub target: u64,
    pub session: u64,
    pub ident: usize,
    pub rows: Vec<(Ipv4Net, Vec<BgpRib>)>,
    pub done: bool,
}

/// Where a dump is in the tables of `family` on the session of the
/// target `name`: the route to go on after — in a family of prefixes, in
/// EVPN, in MUP, in Flow Specification or in BGP Link-State — and the
/// routes there is room for.
struct Walk<'a> {
    name: &'a str,
    family: BmpFamily,
    after: Option<RouteKey>,
    evpn: Option<&'a EvpnKey>,
    mup: Option<&'a MupKey>,
    flowspec: Option<&'a FlowspecNlri>,
    link_state: Option<&'a BgpLsNlri>,
    room: usize,
}

impl<'a> Walk<'a> {
    fn new(name: &'a str, family: BmpFamily, after: &'a Option<Position>, room: usize) -> Self {
        Walk {
            name,
            family,
            after: after.as_ref().and_then(Position::prefix),
            evpn: after.as_ref().and_then(Position::evpn),
            mup: after.as_ref().and_then(Position::mup),
            flowspec: after.as_ref().and_then(Position::flowspec),
            link_state: after.as_ref().and_then(Position::link_state),
            room,
        }
    }
}

/// Queue the next chunk of a neighbor's Adj-RIB-In: of `tables`, as
/// `rib`.
fn received_chunk<P: TableKey>(
    target: &mut TargetHandle,
    at: Walk,
    rib: NeighborRib,
    tables: TableSet<'_, AdjRibTable<In, P>>,
) {
    let (rows, done) = tables::walk(tables, at.after, at.room, adj_rib_in::received_after);
    target.dump_received(at.name, rib, at.family, rows.into_iter(), done);
}

/// Queue the next chunk of what policy left of the neighbors' routes:
/// the candidate paths of `tables`. `current` gives the epoch a neighbor
/// has now.
fn accepted_chunk<P: TableKey>(
    target: &mut TargetHandle,
    at: Walk,
    tables: TableSet<'_, LocalRibTable<P>>,
    current: impl Fn(usize) -> Option<u32>,
) {
    let (rows, done) = tables::walk(tables, at.after, at.room, loc_rib::candidates_after);
    target.dump_accepted(at.name, at.family, rows.into_iter(), done, at.room, current);
}

/// Queue the next chunk of the Loc-RIB: the selected paths of `tables`.
fn selected_chunk<P: TableKey>(
    target: &mut TargetHandle,
    at: Walk,
    tables: TableSet<'_, LocalRibTable<P>>,
) {
    let (rows, done) = tables::walk(tables, at.after, at.room, loc_rib::rows_after);
    target.dump_rows(at.name, at.family, rows.into_iter(), done);
}
