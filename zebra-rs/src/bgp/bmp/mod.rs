//! BGP Monitoring Protocol (BMP, RFC 7854): the sender.
//!
//! A *target* is a monitoring station the router connects to and then tells,
//! one way, about its BGP sessions. `docs/design/bgp-bmp-plan.md` has the
//! whole design; what is here so far is its second step:
//!
//! * [`config`] — `router bgp bmp target <name> { … }`, staged by the
//!   callbacks and applied at `CommitEnd`.
//! * [`target`] — one task per target: connect, back off, Initiation, write
//!   what it is fed, Termination.
//! * [`event`] — what the BGP task feeds a target, and how a session of the
//!   default instance becomes a Peer Up and a Peer Down.
//! * [`show`] — `show bgp bmp`.
//!
//! Route Monitoring and Statistics Reports are not sent yet.
//!
//! [`Bmp`] is what the BGP task itself holds. With no target configured it
//! is empty and every tap is one `is_active()` that says no.

pub mod config;
pub mod event;
pub mod open_log;
pub mod show;
pub mod target;

#[cfg(test)]
mod tests;

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::bgp::tracing::BgpTracing;
use crate::bgp_bmp_trace;

pub use config::BmpTargetConfig;
pub use event::{BmpEvent, BmpNotice, DownCause};
use target::TargetHandle;

/// The BGP task's side of BMP.
#[derive(Debug, Default)]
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
    pub peers: BTreeMap<usize, Arc<bmp_packet::PeerUp>>,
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

    /// A session reached Established.
    pub fn peer_up(&mut self, ident: usize, up: bmp_packet::PeerUp) {
        let up = Arc::new(up);
        self.peers.insert(ident, up.clone());
        self.feed(BmpEvent::PeerUp(up));
    }

    /// A session ended. One that was never reported up is not reported
    /// down.
    pub fn peer_down(&mut self, ident: usize, cause: DownCause) {
        let Some(up) = self.peers.remove(&ident) else {
            return;
        };
        let down = Arc::new(event::peer_down(&up, cause));
        self.feed(BmpEvent::PeerDown(down));
    }

    /// A target task reports. A notice from a task that is no longer the
    /// one running under that name is about nothing we hold.
    pub fn notice(&mut self, notice: BmpNotice, tracing: &BgpTracing) {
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
}
