use std::cmp::min;

use bgp_packet::{AfiSafi, OpenPacket};
use rand::RngExt;

use crate::config::{Args, ConfigOp};
use crate::context::Timer;

use super::peer::{ConnId, Event, Peer, PeerType, State};
use super::{Bgp, Message};

#[derive(Debug, Default, Clone)]
pub struct Config {
    pub idle_hold_time: Option<u16>,
    pub delay_open_time: Option<u16>,
    pub hold_time: Option<u16>,
    pub connect_retry_time: Option<u16>,
    pub min_adv_interval: Option<u16>,
    pub orig_interval: Option<u16>,
}

/// Global MinRouteAdvertisementInterval (MRAI) per RFC 4271 §9.2.1.1,
/// split by peer type. Stored once on `Bgp` and snapshotted onto each
/// `Peer` / `UpdateGroup` so the timer-arming code path doesn't need
/// to reach the global instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvInterval {
    pub ibgp: u16,
    pub ebgp: u16,
}

impl AdvInterval {
    pub const DEFAULT_IBGP: u16 = 5;
    pub const DEFAULT_EBGP: u16 = 30;

    pub fn secs_for(&self, peer_type: PeerType) -> u64 {
        match peer_type {
            PeerType::IBGP => self.ibgp as u64,
            PeerType::EBGP => self.ebgp as u64,
        }
    }
}

impl Default for AdvInterval {
    fn default() -> Self {
        Self {
            ibgp: Self::DEFAULT_IBGP,
            ebgp: Self::DEFAULT_EBGP,
        }
    }
}

impl Config {
    const DEFAULT_IDLE_HOLD_TIME: u64 = 5;
    const DEFAULT_HOLD_TIME: u64 = 180;
    /// Paces the Connect⇄Active redial loop after a connection
    /// failure; set `timers connect-retry-time` on the neighbor to
    /// override.
    ///
    /// RFC 4271 §10 suggests 120s. We use 30s, matching FRR's
    /// `BGP_DEFAULT_CONNECT_RETRY` — two minutes is a long outage for
    /// a session that is merely waiting to redial, and every other
    /// redial path here is already paced by the much shorter
    /// idle-hold timer. The RFC value is a suggestion, not a
    /// conformance requirement.
    const DEFAULT_CONNECT_RETRY_TIME: u64 = 30;

    pub fn idle_hold_time(&self) -> u64 {
        if let Some(idle_hold_time) = self.idle_hold_time {
            idle_hold_time as u64
        } else {
            Self::DEFAULT_IDLE_HOLD_TIME
        }
    }

    pub fn hold_time(&self) -> u64 {
        if let Some(hold_time) = self.hold_time {
            hold_time as u64
        } else {
            Self::DEFAULT_HOLD_TIME
        }
    }

    pub fn connect_retry_time(&self) -> u64 {
        if let Some(connect_retry_time) = self.connect_retry_time {
            connect_retry_time as u64
        } else {
            Self::DEFAULT_CONNECT_RETRY_TIME
        }
    }
}

// `$chan` names the Peer channel field the fire lands on: `tx` (the
// normal event lane) or `ptx` (the priority lane drained ahead of the
// ingest backlog — reserved for the keepalive / hold timers, whose
// delayed servicing kills established sessions).
macro_rules! start_timer {
    ($peer:expr, $chan:ident, $time:expr, $ev:expr) => {{
        let ident = $peer.ident;
        let tx = $peer.$chan.clone();

        Timer::once($time, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::Event(ident, $ev)).await;
            }
        })
    }};
}

/// Advertise-debounce timer. Identical to `start_timer!` except an
/// adv-interval of 0 arms a next-tick (~1 ms) timer instead of letting
/// `Timer::once` clamp 0 s up to its 1 s floor. The one-timer-at-a-time
/// gate (`cache_*_timer.is_none()`) still coalesces a same-batch burst
/// into a single flush, so 0 means "flush as fast as the executor
/// turns over" without the artificial second of latency.
macro_rules! start_adv_timer {
    ($peer:expr, $secs:expr, $ev:expr) => {{
        let ident = $peer.ident;
        let tx = $peer.tx.clone();
        let secs = $secs;

        let cb = move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::Event(ident, $ev)).await;
            }
        };
        if secs == 0 {
            Timer::once_ms(1, cb)
        } else {
            Timer::once(secs, cb)
        }
    }};
}

macro_rules! start_repeater {
    ($peer:expr, $chan:ident, $time:expr, $ev:expr) => {{
        let ident = $peer.ident;
        let tx = $peer.$chan.clone();

        Timer::repeat($time, move || {
            let tx = tx.clone();
            async move {
                let _ = tx.send(Message::Event(ident, $ev)).await;
            }
        })
    }};
}

fn start_idle_hold_timer(peer: &mut Peer) -> Timer {
    let time = if let Some(time) = peer.config.timer.idle_hold_time {
        time as u64
    } else {
        if peer.first_start {
            if peer.ident > 10 {
                rand::rng().random_range(5..=60)
            } else {
                peer.config.timer.idle_hold_time()
            }
        } else {
            peer.config.timer.idle_hold_time()
        }
    };
    start_timer!(peer, tx, time, Event::Start)
}

pub fn start_max_prefix_restart_timer(peer: &Peer, minutes: u16) -> Timer {
    start_timer!(
        peer,
        tx,
        u64::from(minutes) * 60,
        Event::MaxPrefixRestartExpires
    )
}

pub fn start_connect_retry_timer(peer: &Peer) -> Timer {
    start_timer!(
        peer,
        tx,
        peer.config.timer.connect_retry_time(),
        Event::Start
    )
}

/// Fast redial pacer for a failed dial parked in Active (RFC 4271
/// Connect-state TcpConnectionFails → Active). Runs at the idle-hold
/// cadence (default 5s) instead of the 120s connect-retry default so a
/// refused dial retries promptly while the peer keeps accepting
/// inbound connections.
pub fn start_dial_retry_timer(peer: &Peer) -> Timer {
    start_timer!(peer, tx, peer.config.timer.idle_hold_time(), Event::Start)
}

fn start_hold_timer(peer: &Peer) -> Timer {
    start_timer!(
        peer,
        ptx,
        peer.param.hold_time as u64,
        Event::HoldTimerExpires
    )
}

/// How long a connection may sit in OpenSent before the remote's OPEN
/// arrives. RFC 4271 §8.2.2 sets the HoldTimer to "a large value" on
/// entering OpenSent and suggests 4 minutes.
pub const OPEN_SENT_HOLD_TIME: u64 = 240;

/// The hold timer of OpenSent: the connection is up and our OPEN is
/// out, and nothing else bounds the wait for the remote's. A remote
/// that takes the connection and stays silent sends no TCP error
/// either, so without this the peer sat in OpenSent for as long as the
/// remote kept the socket open. [`update_open_timers`] replaces it with
/// the negotiated hold timer when the OPEN arrives.
///
/// On the normal lane, unlike the hold timer of a live session: the
/// OPEN arrives on that lane too, and an expiry on the priority lane
/// could overtake one that is already queued behind an ingest backlog.
pub fn start_open_sent_hold_timer(peer: &Peer) -> Timer {
    start_timer!(peer, tx, OPEN_SENT_HOLD_TIME, Event::HoldTimerExpires)
}

/// The same timer for a connection parked for RFC 4271 §6.8, which is in
/// OpenSent too: our OPEN went out on it when it was parked. The primary's
/// timer does not cover it. Once the remote's OPEN has come on the
/// primary, that one runs at the negotiated hold time and the remote's
/// KEEPALIVEs refresh it, while the parked one can stay open and silent.
///
/// The expiry names the connection: by the time it is handled the conn
/// may have been promoted, or another parked in its place.
pub fn start_collision_hold_timer(peer: &Peer, conn_id: ConnId) -> Timer {
    start_timer!(
        peer,
        tx,
        OPEN_SENT_HOLD_TIME,
        Event::CollisionHoldTimerExpires(conn_id)
    )
}

/// How long a primary connection in OpenSent has to deliver its OPEN
/// once the remote's has come on the connection parked beside it and is
/// held there, because RFC 4271 §6.8 would keep the primary.
///
/// A remote sends its OPEN when it takes a connection, so one that has
/// spoken on its own dial and is alive on ours has spoken there too,
/// within a round trip. Across a run of the BDD suite at concurrency 32
/// the longest such wait was 14 ms. Ten seconds is three transmissions of
/// that OPEN lost in a row at a retransmission timeout of one second
/// (1 + 2 + 4), with room to spare, and well inside the hold time a
/// remote in OpenConfirm usually gives us to answer its own OPEN. A
/// remote with a shorter one dials again, and the time is not started
/// over for it ([`super::peer::Peer::held_open_since`]).
pub const HELD_OPEN_TIME: u64 = 10;

/// The rest of [`HELD_OPEN_TIME`] for the primary, armed on the parked
/// connection whose OPEN is held and named by the expiry: by the time it
/// is handled another conn may be parked.
///
/// On the normal lane, as the OpenSent hold timers: the primary's OPEN
/// arrives on that lane, and an expiry on the priority lane could
/// overtake one that is already queued.
pub fn start_held_open_timer(peer: &Peer, conn_id: ConnId, left: std::time::Duration) -> Timer {
    let ident = peer.ident;
    let tx = peer.tx.clone();

    Timer::once_ms(left.as_millis() as u64, move || {
        let tx = tx.clone();
        async move {
            let _ = tx
                .send(Message::Event(ident, Event::HeldOpenTimerExpires(conn_id)))
                .await;
        }
    })
}

/// Short re-arm used by the [`super::peer::fsm_holdtimer_expires`]
/// liveness guard: the wire was alive within the hold time, so park
/// the expiry for exactly the window that remains.
pub fn start_hold_timer_ms(peer: &Peer, ms: u64) -> Timer {
    let ident = peer.ident;
    let tx = peer.ptx.clone();

    Timer::once_ms(ms, move || {
        let tx = tx.clone();
        async move {
            let _ = tx
                .send(Message::Event(ident, Event::HoldTimerExpires))
                .await;
        }
    })
}

pub fn start_adv_timer_vpnv4(peer: &Peer) -> Timer {
    let secs = peer.adv_interval.secs_for(peer.peer_type);
    start_adv_timer!(peer, secs, Event::AdvTimerVpnv4Expires)
}

pub fn start_adv_timer_vpnv6(peer: &Peer) -> Timer {
    let secs = peer.adv_interval.secs_for(peer.peer_type);
    start_adv_timer!(peer, secs, Event::AdvTimerVpnv6Expires)
}

/// EVPN advertise debounce — same iBGP/eBGP cadence as the IPv4 /
/// VPNv4 timers. Buffers a burst of FDB learns into one MP_REACH
/// UPDATE per attribute group.
pub fn start_adv_timer_evpn(peer: &Peer) -> Timer {
    let secs = peer.adv_interval.secs_for(peer.peer_type);
    start_adv_timer!(peer, secs, Event::AdvTimerEvpnExpires)
}

fn start_keepalive_timer(peer: &Peer) -> Timer {
    start_repeater!(
        peer,
        ptx,
        peer.param.keepalive as u64,
        Event::KeepaliveTimerExpires
    )
}

pub fn start_stale_timer(peer: &Peer, afi_safi: AfiSafi, stale_time: u32) -> Timer {
    let ident = peer.ident;
    let tx = peer.tx.clone();

    Timer::once(stale_time as u64, move || {
        let tx = tx.clone();
        async move {
            let _ = tx.try_send(Message::Event(ident, Event::StaleTimerExpires(afi_safi)));
        }
    })
}

pub fn refresh_hold_timer(peer: &mut Peer) {
    // The negotiated hold timer is what traffic refreshes. The one that
    // runs in OpenSent bounds the wait for the OPEN, and only the OPEN
    // ends it: a KEEPALIVE that arrives there instead must not extend it.
    if !matches!(peer.state, State::OpenConfirm | State::Established) {
        return;
    }
    // A guard re-arm from `fsm_holdtimer_expires` runs shorter than
    // the negotiated hold time; refreshing it would keep expiring the
    // session early forever. Once real traffic is being processed
    // again, restore the full-length timer.
    let full = peer.param.hold_time as u64;
    match peer.timer.hold_timer.as_ref() {
        Some(hold_timer) if hold_timer.duration_sec() >= full => hold_timer.refresh(),
        Some(_) => peer.timer.hold_timer = Some(start_hold_timer(peer)),
        None => {}
    }
}

pub fn update_open_timers(peer: &mut Peer, packet: &OpenPacket) {
    // Record received hold time and calcuate keepalive value.
    peer.param_rx.hold_time = packet.hold_time;
    peer.param_rx.keepalive = packet.hold_time / 3;

    // Hold timer negotiation. With a hold time of zero neither timer
    // runs (RFC 4271 §4.2), so the one that ran in OpenSent has to go:
    // left in place it would expire a session that sends no KEEPALIVE.
    if packet.hold_time == 0 {
        peer.param.hold_time = 0;
        peer.param.keepalive = 0;
        peer.timer.hold_timer = None;
        peer.timer.keepalive = None;
    } else {
        let hold_time = peer.config.timer.hold_time() as u16;
        peer.param.hold_time = min(packet.hold_time, hold_time);
        peer.param.keepalive = peer.param.hold_time / 3;
    }
    if peer.param.keepalive > 0 {
        peer.timer.keepalive = Some(start_keepalive_timer(peer));
    }
    if peer.param.hold_time > 0 {
        peer.timer.hold_timer = Some(start_hold_timer(peer));
    }
}

pub fn update_timers(peer: &mut Peer) {
    use State::*;
    match peer.state {
        Idle => {
            if peer.max_prefix.overflow.is_some() {
                // Held until `clear bgp`, a config change or `restart`.
                peer.timer.idle_hold_timer = None;
            } else if !peer.is_dialable() {
                // No remote AS or no address: nothing to dial, and nothing
                // an OPEN could be checked against. `Peer::start` comes
                // when it has both.
                peer.timer.idle_hold_timer = None;
            } else if peer.is_passive() {
                // When the peer is configured as passive, its status will transition to
                // Active. This is the only place we manipulate the peer status outside the
                // FSM.
                peer.state = Active;
                peer.timer.idle_hold_timer = None;
            } else {
                if peer.timer.idle_hold_timer.is_none() {
                    peer.timer.idle_hold_timer = Some(start_idle_hold_timer(peer));
                }
            }
            peer.timer.connect_retry = None;
            peer.timer.hold_timer = None;
            peer.timer.keepalive = None;

            // Idle is quiescent: abort any in-flight dial so it can't
            // deliver a Connected event for a session the FSM just
            // tore down (e.g. Event::Stop while connecting).
            peer.task.connect = None;
            // Flush, don't abort, the writer: the transition into
            // Idle often *just queued* a NOTIFICATION (Bad Peer AS,
            // FSM error, hold-timer expiry) on its channel. Dropping
            // packet_tx closes the channel; the detached writer
            // drains the queue onto the wire and exits, so the FIN
            // follows the NOTIFICATION. Aborting it here sent the
            // FIN *instead of* the NOTIFICATION — the peer never
            // learned why the session died, and a `local-as dual-as`
            // peer never saw the Bad Peer AS that tells it to retry
            // under its other AS number.
            peer.packet_tx = None;
            if let Some(writer) = peer.task.writer.take() {
                writer.detach();
            }
            peer.task.reader = None;
            peer.primary_role = None;
            peer.primary_conn_id = None;
            // A pending §6.8 collision conn is meaningless once the
            // peer is back in Idle — drop it so its reader/writer
            // tasks cancel and the FD is released.
            peer.collision = None;
            peer.held_keepalive = None;
            peer.held_open_since = None;
        }
        Connect => {
            // The ConnectRetryTimer keeps running while we dial (RFC
            // 4271 Connect state): `fsm_start` (re)armed it, and if
            // it expires before the dial resolves — a blackholed SYN
            // — its Event::Start lands back in `fsm_start`, which
            // replaces the stuck dial and restarts the timer.
            peer.timer.idle_hold_timer = None;
            peer.timer.hold_timer = None;
            peer.timer.keepalive = None;
        }
        Active => {
            // `connect_retry` is deliberately left running here — it
            // paces the redial after a connection failure (RFC 4271
            // Connect/OpenSent TcpConnectionFails cells) and wakes a
            // peer parked by the connected-check holdoff.
            peer.timer.idle_hold_timer = None;
            peer.timer.hold_timer = None;
            peer.timer.keepalive = None;
        }
        OpenSent => {
            peer.timer.idle_hold_timer = None;
            // A connection is up: RFC 4271 stops the
            // ConnectRetryTimer on entering OpenSent, and a late fire
            // must not clobber the handshake. `fsm_conn_fail`
            // restarts it if this connection dies.
            peer.timer.connect_retry = None;
            // RFC 4271 §8.2.2: the HoldTimer runs at a large value
            // until the remote's OPEN arrives. `fsm_connected` armed
            // it; a session that falls back from OpenConfirm onto a
            // parked connection (`fall_back_to_collision`) comes here
            // with the negotiated one, and waits for an OPEN again.
            peer.timer.hold_timer = Some(start_open_sent_hold_timer(peer));
            peer.timer.keepalive = None;
        }
        OpenConfirm | Established => {
            // Hold and keepalive timers were armed by
            // `update_open_timers` when the peer's OPEN was received;
            // they must keep running across OpenConfirm and Established
            // so we keep refreshing the session.
            peer.timer.idle_hold_timer = None;
            peer.timer.connect_retry = None;
            if peer.timer.hold_timer.is_none() && peer.param.hold_time > 0 {
                peer.timer.hold_timer = Some(start_hold_timer(peer));
            }
            if peer.timer.keepalive.is_none() && peer.param.keepalive > 0 {
                peer.timer.keepalive = Some(start_keepalive_timer(peer));
            }
        }
    }
    if peer.state != Established {
        peer.cache_vpnv4_timer = None;
    }
}

pub mod config {
    use super::*;

    pub fn idle_hold_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let addr = args.addr()?;
        let idle_hold_time: u16 = args.u16()?;

        let peer = bgp.peers.get_mut(&addr)?;

        if op.is_set() {
            peer.config.timer.idle_hold_time = Some(idle_hold_time);
        } else {
            peer.config.timer.idle_hold_time = None;
        }
        peer.timer.idle_hold_timer = None;
        update_timers(peer);
        Some(())
    }

    pub fn delay_open_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let addr = args.addr()?;
        let delay_open_time: u16 = args.u16()?;

        let peer = bgp.peers.get_mut(&addr)?;

        if op.is_set() {
            peer.config.timer.delay_open_time = Some(delay_open_time);
        } else {
            peer.config.timer.delay_open_time = None;
        }
        Some(())
    }

    pub fn hold_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let addr = args.addr()?;
        let hold_time: u16 = args.u16()?;

        let peer = bgp.peers.get_mut(&addr)?;

        if op.is_set() {
            peer.config.timer.hold_time = Some(hold_time);
        } else {
            peer.config.timer.hold_time = None;
        }
        Some(())
    }

    pub fn connect_retry_time(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let addr = args.addr()?;
        let connect_retry_time: u16 = args.u16()?;

        let peer = bgp.peers.get_mut(&addr)?;

        if op.is_set() {
            peer.config.timer.connect_retry_time = Some(connect_retry_time);
        } else {
            peer.config.timer.connect_retry_time = None;
        }
        Some(())
    }

    pub fn adv_interval(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let addr = args.addr()?;
        let adv_interval: u16 = args.u16()?;

        let peer = bgp.peers.get_mut(&addr)?;

        if op.is_set() {
            peer.config.timer.min_adv_interval = Some(adv_interval);
        } else {
            peer.config.timer.min_adv_interval = None;
        }
        Some(())
    }

    pub fn orig_interval(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let addr = args.addr()?;
        let orig_interval: u16 = args.u16()?;

        let peer = bgp.peers.get_mut(&addr)?;

        if op.is_set() {
            peer.config.timer.orig_interval = Some(orig_interval);
        } else {
            peer.config.timer.orig_interval = None;
        }
        Some(())
    }

    /// `router bgp timer adv-interval ibgp <secs>` — global iBGP MRAI.
    /// Updating the value re-snapshots `peer.adv_interval` /
    /// `update_group.adv_interval` for every existing peer / group so
    /// the next timer arm picks up the new value. Already-armed timers
    /// keep their captured value until they fire — there is no
    /// observable benefit to cancelling them early since the
    /// adv-debounce is a coalescing knob, not a session timer.
    pub fn adv_interval_ibgp(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let val = if op.is_set() {
            args.u16()?
        } else {
            AdvInterval::DEFAULT_IBGP
        };
        bgp.adv_interval.ibgp = val;
        propagate_adv_interval(bgp);
        Some(())
    }

    /// `router bgp timer adv-interval ebgp <secs>` — global eBGP MRAI.
    /// See [`adv_interval_ibgp`] for the propagation contract.
    pub fn adv_interval_ebgp(bgp: &mut Bgp, mut args: Args, op: ConfigOp) -> Option<()> {
        let val = if op.is_set() {
            args.u16()?
        } else {
            AdvInterval::DEFAULT_EBGP
        };
        bgp.adv_interval.ebgp = val;
        propagate_adv_interval(bgp);
        Some(())
    }

    fn propagate_adv_interval(bgp: &mut Bgp) {
        let snapshot = bgp.adv_interval;
        for (_, peer) in bgp.peers.iter_mut_all() {
            peer.adv_interval = snapshot;
        }
        for af in bgp.update_groups.values_mut() {
            for group in af.groups.values_mut() {
                group.adv_interval = snapshot;
            }
        }
    }
}
