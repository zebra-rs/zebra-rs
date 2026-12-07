//! BGP Monitoring Protocol (BMP, RFC 7854): the sender.
//!
//! A *target* is a monitoring station the router connects to and then tells,
//! one way, about its BGP. `docs/design/bgp-bmp-plan.md` has the whole
//! design; what is here so far is its first three steps:
//!
//! * [`config`] — `router bgp bmp target <name> { … }`, staged by the
//!   callbacks and applied at `CommitEnd`.
//! * [`target`] — one task per target: connect, back off, Initiation, write
//!   what it is fed, Termination.
//! * [`event`] — what the BGP task feeds a target, and how a session of the
//!   default instance becomes a Peer Up and a Peer Down.
//! * [`loc_rib`] — the Loc-RIB (RFC 9069): the peer it is reported as, and
//!   the cursor of its initial dump.
//! * [`update`] — the UPDATE of a Route Monitoring message, made from a row
//!   of the RIB.
//! * [`show`] — `show bgp bmp`.
//!
//! The Adj-RIBs and Statistics Reports are not sent yet.
//!
//! [`Bmp`] is what the BGP task itself holds. With no target configured it
//! is empty and every tap is one `is_active()` that says no.

pub mod config;
pub mod event;
pub mod loc_rib;
pub mod open_log;
pub mod show;
pub mod target;
pub mod update;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ipnet::IpNet;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::bgp::shard::BgpShard;
use crate::bgp::tracing::BgpTracing;
use crate::bgp_bmp_trace;

pub use config::{BmpFamily, BmpTargetConfig};
pub use event::{BmpEvent, BmpNotice, BmpPeerId, BmpPeerUp, DownCause};
pub use loc_rib::LocRibIdentity;
use target::TargetHandle;

/// How long a dump that found every queue half full waits before it looks
/// again.
const DUMP_PARK: Duration = Duration::from_millis(20);

/// The BGP task's side of BMP.
#[derive(Debug)]
pub struct Bmp {
    /// The targets as configured, staged by the config callbacks.
    pub config: BTreeMap<String, BmpTargetConfig>,
    /// A callback touched [`Self::config`] in this commit.
    pub dirty: bool,
    /// The running targets, as of the last commit.
    pub targets: BTreeMap<String, TargetHandle>,
    /// The Peer Up of every Established session, by peer ident: what a
    /// target that connects later is told, and what a Peer Down takes its
    /// per-peer header from, so that the two always name the same peer.
    /// Empty while there is no target.
    pub peers: BTreeMap<usize, Arc<BmpPeerUp>>,
    /// The epoch of the last Peer Up made ([`BmpPeerUp::epoch`]).
    epoch: u32,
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
            targets: BTreeMap::new(),
            peers: BTreeMap::new(),
            epoch: 0,
            tick_tx,
            tick_rx,
            tick_armed: false,
        }
    }
}

impl Bmp {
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
    /// whose session opens later.
    pub fn record_peer(&mut self, ident: usize, up: bmp_packet::PeerUp) -> Arc<BmpPeerUp> {
        let up = Arc::new(BmpPeerUp {
            id: BmpPeerId::Neighbor(ident),
            epoch: self.next_epoch(),
            up,
        });
        self.peers.insert(ident, up.clone());
        up
    }

    /// A session reached Established.
    pub fn peer_up(&mut self, ident: usize, up: bmp_packet::PeerUp) {
        let up = self.record_peer(ident, up);
        self.feed(BmpEvent::PeerUp(up));
    }

    /// A session ended. One that was never reported up is not reported
    /// down.
    pub fn peer_down(&mut self, ident: usize, cause: DownCause) {
        let Some(up) = self.peers.remove(&ident) else {
            return;
        };
        let down = Arc::new(event::peer_down(&up.up, cause));
        self.feed(BmpEvent::PeerDown { id: up.id, down });
    }

    /// A target task reports. A notice from a task that is no longer the
    /// one running under that name is about nothing we hold. `identity`
    /// is who the Loc-RIB's peer is to say it is, if the session that
    /// opened is shown a Loc-RIB; `None` leaves that to the next
    /// [`Self::loc_rib_upkeep`] that is told.
    pub fn notice(
        &mut self,
        notice: BmpNotice,
        tracing: &BgpTracing,
        identity: Option<LocRibIdentity>,
    ) {
        match notice {
            BmpNotice::Up {
                target,
                id,
                session,
                tx,
            } => {
                let Some(handle) = self.targets.get_mut(&target).filter(|t| t.id == id) else {
                    return;
                };
                bgp_bmp_trace!(
                    tracing,
                    bmp_target = %target,
                    "session to the monitoring station is up",
                );
                handle.attach(session, tx);
                // RFC 7854 §3.3: after the Initiation, a Peer Up for every
                // monitored peer that is Established.
                for up in self.peers.values() {
                    handle.feed(&target, BmpEvent::PeerUp(up.clone()));
                }
                // Then the Loc-RIB, and every route in it.
                self.loc_rib_sync(identity);
            }
            BmpNotice::Down {
                target,
                id,
                session,
                reason,
            } => {
                let Some(handle) = self.targets.get_mut(&target).filter(|t| t.id == id) else {
                    return;
                };
                bgp_bmp_trace!(
                    tracing,
                    bmp_target = %target,
                    reason = %reason,
                    "session to the monitoring station is down",
                );
                handle.detach(session);
            }
        }
    }

    /// Announce the Loc-RIB on every session that is to show it and
    /// does not, the router being `identity`, and announce it again where
    /// it was announced as somebody else. `None`: who the router is
    /// cannot be said right now (a commit is being applied), and
    /// everything stays as it is.
    fn loc_rib_sync(&mut self, identity: Option<LocRibIdentity>) {
        let Some(identity) = identity else {
            return;
        };
        let mut dumping = false;
        for (name, target) in self.targets.iter_mut() {
            if !target.loc_rib_in_step(identity) {
                self.epoch = self.epoch.wrapping_add(1);
                dumping |= target.loc_rib_sync(name, identity, self.epoch);
            }
        }
        if dumping {
            self.arm_tick(None);
        }
    }

    /// Once per turn of the BGP task's loop: tell the targets what the
    /// turn changed in the Loc-RIB. `shard` holds the tables — at N>1
    /// main's mirror of the pool's IPv4 table, which is as good.
    ///
    /// The tables say which prefixes changed, not how; each is reported
    /// as it is now, so one that changed twice is reported once.
    pub fn loc_rib_upkeep(&mut self, shard: &mut BgpShard, identity: Option<LocRibIdentity>) {
        // First who the router is: a change of that goes out before any
        // route does under the new name.
        self.loc_rib_sync(identity);

        if shard.v4.4.is_empty() && shard.v6.4.is_empty() {
            return;
        }
        // No session shows a Loc-RIB right now: what changed is in the
        // table, where the dump of the next session finds it.
        if !self.targets.values().any(|t| t.loc_rib().is_some()) {
            shard.v4.4.take();
            shard.v6.4.take();
            return;
        }
        let now = Some(SystemTime::now());
        let mut changed = shard.v4.4.take();
        changed.sort_unstable();
        changed.dedup();
        for prefix in changed {
            let row = shard.v4.1.get(&prefix);
            for (name, target) in self.targets.iter_mut() {
                target.loc_rib_route(name, BmpFamily::Ipv4, IpNet::V4(prefix), row, now);
            }
        }
        let mut changed = shard.v6.4.take();
        changed.sort_unstable();
        changed.dedup();
        for prefix in changed {
            let row = shard.v6.1.get(&prefix);
            for (name, target) in self.targets.iter_mut() {
                target.loc_rib_route(name, BmpFamily::Ipv6, IpNet::V6(prefix), row, now);
            }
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

    /// One chunk of every initial dump that is running, then a wake-up
    /// for the next. A dump whose queue is half full does nothing this
    /// time; when none could, the next look is a little later, and the
    /// target tasks write meanwhile.
    pub fn dump_tick(&mut self, shard: &BgpShard) {
        self.tick_armed = false;
        let mut running = false;
        let mut moved = false;
        for (name, target) in self.targets.iter_mut() {
            let Some((family, after, room)) = target.dump_next() else {
                continue;
            };
            if room > 0 {
                moved = true;
                match family {
                    BmpFamily::Ipv4 => {
                        let after = after.and_then(|p| match p {
                            IpNet::V4(p) => Some(p),
                            IpNet::V6(_) => None,
                        });
                        let (rows, done) = loc_rib::rows_after(&shard.v4, after, room);
                        let rows = rows.into_iter().map(|(p, row)| (IpNet::V4(p), row));
                        target.dump_rows(name, family, rows, done);
                    }
                    BmpFamily::Ipv6 => {
                        let after = after.and_then(|p| match p {
                            IpNet::V6(p) => Some(p),
                            IpNet::V4(_) => None,
                        });
                        let (rows, done) = loc_rib::rows_after(&shard.v6, after, room);
                        let rows = rows.into_iter().map(|(p, row)| (IpNet::V6(p), row));
                        target.dump_rows(name, family, rows, done);
                    }
                }
            }
            running |= target.dump_running();
        }
        if running {
            self.arm_tick((!moved).then_some(DUMP_PARK));
        }
    }
}
