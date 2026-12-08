use isis_packet::*;
use num_enum::IntoPrimitive;
use strum_macros::{Display, EnumString};

use tokio::sync::mpsc::UnboundedSender;

use crate::bfd::session::SessionKey;
use crate::context::Timer;
use crate::isis::rib::spf_schedule;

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
    // A neighbour that was held down is not Up, so the release further down,
    // which is for an adjacency that was, does not see it. Its session was
    // kept to see the neighbour come back, and with `release_bfd` the
    // neighbour is gone: its Hellos have stopped for the hold time. The
    // session is given back here, with the pin. It was kept for as long as
    // the daemon ran. Without `release_bfd` the caller is the BFD failure
    // itself, which sets the pin again and keeps the session.
    link.state.bfd_holddown.get_mut(&level).remove(&sys_id);
    let mut held = Vec::new();
    link.state.bfd_holddown_nbr.retain(|key, (l, s)| {
        let other = *l != level || *s != sys_id;
        if !other {
            held.push(*key);
        }
        other
    });
    for key in held {
        link.timer.bfd_held.remove(&key);
        if release_bfd {
            if link.tracing.should_trace_bfd() {
                tracing::info!(
                    peer = %key.remote,
                    ifindex = key.ifindex,
                    ?level,
                    "isis: the neighbour held down on bfd-down is gone; releasing its session",
                );
            }
            let _ = link.tx.send(Message::BfdUnsubscribe(key));
        }
    }

    let is_p2p = link.is_p2p();

    // When the link is P2P, cancel CSNP timer. For LAN interface, CSNP timer
    // will be handled by DIS election.
    if is_p2p {
        *link.timer.csnp.get_mut(&level) = None;
        *link.state.adj.get_mut(&level) = None;
        link.lsdb.get_mut(&level).adj_clear(link.ifindex);
    }

    // Find neighbor.
    let Some(nbr) = link.state.nbrs.get_mut(&level).get_mut(&sys_id) else {
        return;
    };

    let was_up = nbr.state == NfsmState::Up;
    let ifindex = nbr.ifindex;
    // Snapshot the peer's IPv4 and IPv6 link-local so we can send a BFD
    // Unsubscribe after dropping the nbr borrow. nbr's addr maps are about to
    // be wiped along with the entire entry below. Must be the same pick the
    // subscribe path used (packet::bfd_session_key) or the Unsubscribe key
    // won't match the live session.
    let bfd_peer_v4 = super::link::nbr_v4_pick(&link.state.v4addr, &nbr.addr4);
    let bfd_peer_v6ll = super::link::nbr_v6ll_pick(&nbr.addr6l);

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
    // can detect the peer returning. Idempotent with the packet.rs regression
    // path that may already have sent the Unsubscribe.
    if release_bfd
        && was_up
        && link.config.bfd.resolve(&link.up_config.bfd).enable
        && let Some(key) = super::packet::bfd_session_key(link, bfd_peer_v4, bfd_peer_v6ll)
    {
        let _ = link.tx.send(Message::BfdUnsubscribe(key));
    }

    // The Up adjacency is gone — let the STAMP reconcile see the
    // removed neighbor and release the measurement session (diff-gated
    // no-op when none exists).
    if was_up {
        let _ = link.tx.send(Message::StampReconcile(link.ifindex));
    }

    spf_schedule(link, level);
}
