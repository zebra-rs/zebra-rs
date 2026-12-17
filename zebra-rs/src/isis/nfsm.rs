use isis_packet::*;
use num_enum::IntoPrimitive;
use strum_macros::{Display, EnumString};

use tokio::sync::mpsc::UnboundedSender;

use crate::bfd::session::SessionKey;
use crate::context::Timer;
use crate::isis::rib::spf_schedule;
use crate::isis_bfd_trace;

use super::link::LinkTop;
use super::{IfsmEvent, Level, Message};

use super::neigh::Neighbor;

// Neighbor state. The value corresponds to P2P Hello three way handshke TLV's
// state value.
#[repr(u8)]
#[derive(Debug, PartialEq, Eq, Clone, Copy, Display, EnumString, IntoPrimitive)]
pub enum NfsmState {
    #[strum(serialize = "Up")]
    Up = 0,
    #[strum(serialize = "Init")]
    Init = 1,
    #[strum(serialize = "Down")]
    Down = 2,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, Display, EnumString)]
pub enum NfsmEvent {
    #[strum(serialize = "HoldTimerExpire")]
    HoldTimerExpire,
}

pub fn nfsm_hold_timer(nbr: &Neighbor, level: Level) -> Timer {
    let tx = nbr.tx.clone();
    let sys_id = nbr.sys_id;
    let ifindex = nbr.ifindex;
    Timer::once(nbr.hold_time as u64, move || {
        let tx = tx.clone();
        let sys_id = sys_id;
        async move {
            tx.send(Message::Nfsm(
                NfsmEvent::HoldTimerExpire,
                level,
                ifindex,
                sys_id,
            ))
            .unwrap();
        }
    })
}

/// The timer that stands in for the hold timer of a neighbour held down
/// after a BFD failure, whose entry the teardown dropped. `hold_time` is
/// what the neighbour's last Hello asked for, so it runs out when the
/// hold timer would have, had no Hello come since.
pub fn bfd_held_timer(tx: &UnboundedSender<Message>, key: SessionKey, hold_time: u16) -> Timer {
    let tx = tx.clone();
    Timer::once(hold_time as u64, move || {
        let tx = tx.clone();
        async move {
            let _ = tx.send(Message::BfdHeldExpire(key));
        }
    })
}

/// Give back each of `sessions` that nothing on the link has a use for
/// any more. They are the sessions of an adjacency that has just ended:
/// the one it had while it was Up, and any it was held down on.
///
/// The neighbour may be adjacent at the other level still, over the same
/// session (`LinkState::bfd_session_in_use`), and then the session stays
/// for that adjacency. It went with the first of the two to end.
///
/// Without `release_bfd` nothing is given back: the caller is the BFD
/// failure, which keeps the session to see the neighbour return.
fn bfd_release_unused(
    link: &mut LinkTop,
    level: Level,
    sessions: Vec<SessionKey>,
    release_bfd: bool,
) {
    for key in sessions {
        // No adjacency is held down on it: the timer that stands in for a
        // hold timer has none to stand in for.
        if !link.state.bfd_holddown_nbr.contains_key(&key) {
            link.timer.bfd_held.remove(&key);
        }
        if !release_bfd || link.state.bfd_session_in_use(link.ifindex, &key) {
            continue;
        }
        isis_bfd_trace!(
            link.tracing.bfd_trace(),
            info,
            peer = %key.remote,
            ifindex = key.ifindex,
            ?level,
            "isis: the adjacency is gone and nothing else uses its bfd session; releasing it",
        );
        let _ = link.tx.send(Message::BfdUnsubscribe(key));
    }
}

pub fn nbr_hold_timer_expire(
    link: &mut LinkTop,
    level: Level,
    sys_id: IsisSysId,
    release_bfd: bool,
) {
    use IfsmEvent::*;

    // RFC 5882 §3.2: this adjacency is being torn down for real, so drop any
    // BFD hold-down pin for it (a no-op when none is set).
    //
    // A neighbour that was held down is not Up, so the session it was held
    // down on is not found from its entry further down, which may not be
    // there at all. It was kept to see the neighbour come back, and with
    // `release_bfd` the neighbour is gone: its Hellos have stopped for the
    // hold time. The session is given back with the pin, by
    // `bfd_release_unused`: it was kept for as long as the daemon ran.
    // Without `release_bfd` the caller is the BFD failure itself, which
    // sets the pin again and keeps the session.
    link.state.bfd_holddown.get_mut(&level).remove(&sys_id);
    let mut sessions = Vec::new();
    link.state.bfd_holddown_nbr.retain(|key, pins| {
        let held = pins.len();
        pins.retain(|pin| *pin != (level, sys_id));
        if pins.len() != held {
            sessions.push(*key);
        }
        !pins.is_empty()
    });

    let is_p2p = link.is_p2p();

    // When the link is P2P, cancel CSNP timer. For LAN interface, CSNP timer
    // will be handled by DIS election.
    if is_p2p {
        *link.timer.csnp.get_mut(&level) = None;
        *link.state.adj.get_mut(&level) = None;
        link.lsdb.get_mut(&level).adj_clear(link.ifindex);
    }

    // Find neighbor.
    let Some(nbr) = link.state.nbrs.get(&level).get(&sys_id) else {
        bfd_release_unused(link, level, sessions, release_bfd);
        return;
    };

    let was_up = nbr.state == NfsmState::Up;
    let ifindex = nbr.ifindex;
    // The session of an adjacency that was Up, to give back once the entry
    // is dropped: under the key it was asked for under, which the entry is
    // about to take with it, and without one under the key its addresses
    // give (`LinkState::bfd_key_of`).
    if was_up
        && link.config.bfd.resolve(&link.up_config.bfd).enable
        && let Some(key) = link.state.bfd_key_of(link.ifindex, nbr)
        && !sessions.contains(&key)
    {
        sessions.push(key);
    }
    let Some(nbr) = link.state.nbrs.get_mut(&level).get_mut(&sys_id) else {
        return;
    };

    // Originate Hello and LSP.
    if is_p2p {
        nbr.event(Message::Ifsm(HelloOriginate, ifindex, Some(level)));
        nbr.event(Message::LspOriginate(level, None));
    } else {
        // DIS election. Run before we drop the entry so the snapshot
        // it operates on still has this neighbor.
        nbr.event(Message::Ifsm(HelloOriginate, ifindex, Some(level)));
        if was_up {
            nbr.event(Message::Ifsm(DisSelection, ifindex, Some(level)));
        }
    }

    // Release labels.
    for value in nbr.addr4.values_mut() {
        if let Some(label) = value.label {
            if let Some(local_pool) = link.local_pool {
                local_pool.release(label);
            }
            value.label = None;
        }
    }

    // Release the End.X SID — function bits go back to the ELIB pool
    // and the registry drops the row before the show table runs again.
    nbr.release_endx_sid(link.elib, link.rib_client);

    // Drop the neighbor entry. Keeping it around with NfsmState::Down
    // (the previous behaviour) carried stale `addr4` (whose labels we
    // just released and zeroed), the consumed `endx_sid` slot, and a
    // newly-armed `hold_timer` from any in-flight hello that still
    // looked up this entry. When the peer's interface bounces and
    // hellos resume, `nbr_hello_interpret` would find the lingering
    // record, retain the existing addr entries with `label=None`
    // forever (no LSP adj-SID re-emission), and re-enter NFSM from
    // a half-populated state. Drop the row so the next hello starts
    // from scratch.
    link.state.nbrs.get_mut(&level).remove(&sys_id);

    // RFC 5882 §5: if the timed-out adjacency was Up and had BFD attached,
    // release the BFD session — but only when `release_bfd` is set. The
    // BFD-down hold-down path passes `false` so the session keeps probing and
    // can detect the peer returning. The entry is gone by now, so what is
    // left on the link says whether the session still has a use.
    bfd_release_unused(link, level, sessions, release_bfd);

    // The Up adjacency is gone — let the STAMP reconcile see the
    // removed neighbor and release the measurement session (diff-gated
    // no-op when none exists).
    if was_up {
        let _ = link.tx.send(Message::StampReconcile(link.ifindex));
    }

    spf_schedule(link, level);
}
