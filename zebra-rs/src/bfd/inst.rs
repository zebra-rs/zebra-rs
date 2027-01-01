use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};

use crate::config::{
    Args, ConfigChannel, ConfigOp, ConfigRequest, DisplayRequest, ShowChannel, path_from_command,
};
use crate::context::{ProtoContext, Task};

use super::fsm::Event;
use super::network::{WriteRequest, read_packet, read_packet_v6, write_packet, write_packet_v6};
use super::session::{Session, SessionKey, SessionParams, SessionTable, StateChange};
use super::socket::{BFD_MULTI_HOP_PORT, BFD_SINGLE_HOP_PORT, bfd_socket_ipv4, bfd_socket_ipv6};
use super::timer::{InitialParams, TimerCmd, session_timer};
use super::trace::{bfd_debug, bfd_info, bfd_warn};

/// Identifier for a BFD subscriber. Conventionally the proto name
/// ("bgp", "ospf", "isis", "static"), plus an optional disambiguator
/// when one process registers more than one logical client per
/// session (rare).
pub type ClientId = String;

/// `show <path>` dispatch handler. Mirrors [`crate::ospf::ShowCallback`]
/// and [`crate::isis`]'s equivalent: given the BFD instance, the parsed
/// trailing [`Args`], and the JSON flag, render the response text.
pub type ShowCallback = fn(&Bfd, Args, bool) -> Result<String, std::fmt::Error>;

/// Top-level BFD instance. Owns the IPv4 single-hop UDP socket, the
/// session table, a per-session timer handle map, and the
/// client-subscription registry. Read and write tasks are tokio-spawned
/// at construction and feed the event loop via `main_tx` / `write_tx`.
/// BFD's only own config is the top-level `bfd { tracing }` flag (handled
/// via `cm.rx` in [`Self::process_cm_msg`]); every other config-manager
/// broadcast is drained, and external clients (BGP / OSPF / IS-IS /
/// static) submit subscribe/unsubscribe requests through `client_req.rx`.
pub struct Bfd {
    pub rx: UnboundedReceiver<Message>,
    pub sessions: SessionTable,
    /// Local address the recv socket was bound to. Useful to tests
    /// that bind to ephemeral ports — `local_addr.port()` reveals the
    /// kernel-chosen value so the peer can be told where to send.
    pub local_addr: SocketAddrV4,
    /// Config-manager subscription endpoints. BFD's only own config is the
    /// `bfd { tracing }` flag; the receive half is processed in the event
    /// loop ([`Self::process_cm_msg`]) and every other commit is drained.
    /// Registering as a config client also lets the manager see BFD is
    /// already running and avoid a double-spawn.
    pub cm: ConfigChannel,
    /// `show bfd ...` subscription endpoints. The receive half drains
    /// in the event loop and dispatches through [`Self::show_cb`].
    pub show: ShowChannel,
    /// Show callback table — path → handler — populated by
    /// [`Bfd::show_build`] and consulted by [`Self::process_show_msg`].
    pub show_cb: HashMap<String, ShowCallback>,
    /// Inbound client request channel — protocol modules send
    /// `ClientReq::Subscribe` / `Unsubscribe` here to attach to BFD
    /// sessions. Clones of the sender half are distributed via
    /// `client_req.tx.clone()` (cf. [`Self::client_req_tx`]).
    pub client_req: ClientReqChannel,
    /// Per-session subscriber registry. The hot demux path uses this
    /// to fan state-change events out to every interested client.
    /// Empty for a session means no client is waiting — the session
    /// is torn down as soon as the last subscriber leaves
    /// ([`Self::unsubscribe`]).
    subscribers: HashMap<SessionKey, BTreeMap<ClientId, UnboundedSender<BfdEvent>>>,
    main_tx: UnboundedSender<Message>,
    write_tx: UnboundedSender<WriteRequest>,
    /// Egress channel for IPv6 sessions, drained by `write_packet_v6`
    /// on the v6 socket. `on_tx_tick` routes by the session's remote
    /// address family. Sends are dropped if the v6 listener never came
    /// up (the receiver is gone) — v6 simply doesn't work in that case.
    write_tx_v6: UnboundedSender<WriteRequest>,
    timer_handles: HashMap<SessionKey, TimerHandle>,
    /// Drives the Echo / detection offload in the eBPF data plane.
    /// Reference-counted by the single-hop echo sessions on each ifindex
    /// ([`Self::add_session`] / [`Self::remove_session`]).
    reflectors: super::reflector::EchoReflectors,
    /// The read loops of the listening sockets, held so that dropping
    /// the instance aborts them: each holds its socket, and would keep
    /// it open. The write loops end by themselves, with the senders above.
    _read_tasks: Vec<Task<()>>,
}

/// Sender/receiver pair for the inbound client-request channel.
/// Modelled on [`crate::config::ConfigChannel`] so cloning the sender
/// for distribution to other protocols is the obvious idiom.
#[derive(Debug)]
pub struct ClientReqChannel {
    pub tx: UnboundedSender<ClientReq>,
    pub rx: UnboundedReceiver<ClientReq>,
}

impl ClientReqChannel {
    pub fn new() -> Self {
        let (tx, rx) = mpsc::unbounded_channel();
        Self { tx, rx }
    }
}

impl Default for ClientReqChannel {
    fn default() -> Self {
        Self::new()
    }
}

/// Requests sent to the BFD instance by external clients (BGP / OSPF
/// / IS-IS / static) that want to attach to a BFD session.
#[derive(Debug)]
pub enum ClientReq {
    /// Register interest in `key`. If no session yet exists for that
    /// key, BFD creates one using `params`; otherwise the existing
    /// session is reused and the offload-affecting fields of `params`
    /// (Echo roles + detect-offload) are applied to it live
    /// (`Bfd::update_offload_params`) — so clients re-send `Subscribe`
    /// to push `bfd { echo-* | detect-offload }` config changes.
    /// State-change events for the session are forwarded to `notifier`
    /// until the matching [`ClientReq::Unsubscribe`] arrives.
    Subscribe {
        client: ClientId,
        key: SessionKey,
        params: SessionParams,
        notifier: UnboundedSender<BfdEvent>,
    },
    /// Drop `client`'s interest in `key`. When the last subscriber
    /// unsubscribes, BFD tears the session down.
    Unsubscribe { client: ClientId, key: SessionKey },
    /// `client`'s session is no longer the one at `old` but the one at
    /// `new`. When the two keys name the same session on another
    /// interface ([`SessionKey::differs_only_by_interface`]) the session
    /// itself moves there: it keeps its discriminators, its state and its
    /// timers, and the neighbor sees no change at all. A client whose
    /// view of the egress interface changes (BGP learns it when the
    /// session establishes, or when an interface address arrives) sends
    /// this and not `Unsubscribe` + `Subscribe`: that pair starts a new
    /// session in Down, which the neighbor takes for BFD going down.
    ///
    /// Any other case is that pair, done in one step: a change of
    /// address or of hop mode, a session someone else also uses, a key
    /// that already has a session, or one with Echo or detect-offload
    /// (see [`Bfd::rekey`]).
    Rekey {
        client: ClientId,
        old: SessionKey,
        new: SessionKey,
        params: SessionParams,
        notifier: UnboundedSender<BfdEvent>,
    },
    /// Drop every subscription `client` holds, in one shot, tearing down
    /// any session left with no subscribers. Used at task teardown when a
    /// client (e.g. a per-VRF BGP task) can't enumerate its own live keys —
    /// a runtime-added session may not be in any spawn-time snapshot. The
    /// BFD analog of the policy actor's `UnregisterProto`.
    UnsubscribeClient { client: ClientId },
}

/// While the in-kernel expiration watchdog owns detection for a session, its
/// userspace detection timer stays armed at this multiple of the real
/// detection time — a backstop that fires only if the helper/kernel path
/// failed without us noticing. Restored to 1× whenever the watchdog disarms.
const DETECT_BACKSTOP_FACTOR: u32 = 4;

/// Holds the per-session timer task and its command channel. Dropping
/// the `Task` aborts the timer loop; the `cmd_tx` is used to update
/// intervals, reset the detection timer, and request graceful
/// shutdown.
struct TimerHandle {
    cmd_tx: UnboundedSender<TimerCmd>,
    _task: Task<()>,
}

#[derive(Debug)]
pub enum Message {
    /// A parsed control packet arrived. The received IP TTL is carried
    /// up so [`Bfd::on_recv`] can enforce the per-session TTL floor
    /// (GTSM=255 for single-hop, the configured minimum for multihop)
    /// after the packet is demuxed to a session. `multihop` records
    /// which transport the packet arrived on (single-hop port 3784 vs
    /// multihop port 4784) so the demux can refuse to drive a session
    /// of the opposite hop type.
    Recv {
        packet: bfd_packet::ControlPacket,
        src: SocketAddr,
        dst: Option<IpAddr>,
        ifindex: u32,
        ttl: u8,
        multihop: bool,
    },
    /// Periodic transmission timer fired for the session with this local
    /// discriminator. `actual_tx_us` is the jittered interval (RFC 5880
    /// §6.8.7) the timer just scheduled, stored on the session for `show
    /// bfd peers` ("actual with jitter"). By discriminator and not by key,
    /// like the two helper events below: a session that moved to another
    /// interface ([`Bfd::rekey`]) has a new key and the same discriminator.
    TxTick { disc: u32, actual_tx_us: u32 },
    /// Detection timer fired for the session with this local
    /// discriminator. With the in-kernel expiration watchdog armed this is
    /// the stretched *backstop* firing (helper dead or wedged); otherwise
    /// it is the primary RFC 5880 §6.8.4 detection.
    DetectExpired { disc: u32 },
    /// The eBPF data plane reported that our originated Echo for the
    /// session with this local discriminator stopped returning (Echo detection
    /// timeout). Drives the session Down with `EchoFunctionFailed`.
    EchoDown { discr: u32 },
    /// The eBPF data plane reported that the in-kernel expiration
    /// watchdog fired for this local discriminator: no control packet arrived
    /// at the interface within the programmed detection time (RFC 5880 §6.8.4
    /// evaluated in XDP/`bpf_timer`). Drives the same transition as the
    /// userspace detection timer.
    DetectDown { discr: u32 },
    /// The cradle BFD engine became reachable (its `WatchBfd` stream
    /// connected). Sessions created before the async connection advertised
    /// echo-rx 0 and left the watchdog unarmed (readiness was false at
    /// creation); re-evaluate them now that the engine is confirmed up.
    HelperReady,
    /// The cradle BFD engine became unreachable (its `WatchBfd` stream
    /// dropped). Sessions still counting on the in-kernel watchdog revert to
    /// userspace detection.
    HelperGone,
}

/// Lifecycle events emitted by the instance for clients (tests today,
/// protocol modules like BGP / OSPF in later PRs) to observe.
#[derive(Debug, Clone, Copy)]
pub enum BfdEvent {
    StateChange {
        key: SessionKey,
        change: StateChange,
    },
}

impl Bfd {
    /// Production constructor — binds to `0.0.0.0:3784`.
    pub fn new(ctx: ProtoContext) -> std::io::Result<Self> {
        Self::new_with(
            ctx,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, BFD_SINGLE_HOP_PORT),
        )
    }

    /// Explicit constructor that lets the caller pick the bind
    /// address (used by the integration test to run two instances on
    /// loopback ephemeral ports). Client event notifications go
    /// through the [`Self::client_req`] channel — see
    /// [`Self::client_req_tx`] for the standard distribution path.
    pub fn new_with(ctx: ProtoContext, bind: SocketAddrV4) -> std::io::Result<Self> {
        let sock = bfd_socket_ipv4(&ctx, bind)?;
        let local_addr = sock
            .local_addr()?
            .as_socket_ipv4()
            .ok_or_else(|| std::io::Error::other("bound socket has no IPv4 local address"))?;
        let sock = Arc::new(crate::async_fd::register(sock)?);

        let (main_tx, rx) = mpsc::unbounded_channel::<Message>();
        let (write_tx, write_rx) = mpsc::unbounded_channel::<WriteRequest>();
        let (write_tx_v6, write_rx_v6) = mpsc::unbounded_channel::<WriteRequest>();

        let mut read_tasks = Vec::new();
        let read_sock = sock.clone();
        let read_tx = main_tx.clone();
        read_tasks.push(Task::spawn(async move {
            // Primary socket: single-hop port (3784) in production; an
            // ephemeral port in tests, which only carry single-hop
            // sessions. Either way these are single-hop reads.
            read_packet(read_sock, read_tx, false).await;
        }));

        let write_sock = sock.clone();
        tokio::spawn(async move {
            write_packet(write_sock, write_rx).await;
        });

        // Production instances also listen on the multihop port (4784,
        // RFC 5883) so iBGP / eBGP-multihop neighbours can be tracked.
        // Egress reuses the primary socket — `on_tx_tick` picks the
        // destination port per session — so only a second *receive*
        // socket is needed. Gated on the well-known bind so the
        // ephemeral-port test instances don't fight over 4784. A bind
        // failure here is non-fatal: single-hop still works.
        if bind.port() == BFD_SINGLE_HOP_PORT {
            match bfd_socket_ipv4(
                &ctx,
                SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, BFD_MULTI_HOP_PORT),
            )
            .and_then(crate::async_fd::register)
            {
                Ok(mh_sock) => {
                    let mh_sock = Arc::new(mh_sock);
                    let mh_tx = main_tx.clone();
                    read_tasks.push(Task::spawn(async move {
                        read_packet(mh_sock, mh_tx, true).await;
                    }));
                }
                Err(e) => bfd_warn!(
                    "bfd: multihop listener on {BFD_MULTI_HOP_PORT} unavailable, \
                     single-hop only: {e}"
                ),
            }
        }

        // IPv6 listeners (RFC 5881/5883 reuse the same ports on the v6
        // transport; `IPV6_V6ONLY` keeps them off the v4 sockets). The
        // 3784 socket is shared TX+RX (drains `write_rx_v6`); 4784 is
        // RX-only. Non-fatal: v4 keeps working if v6 is unavailable.
        // Gated on the well-known bind so ephemeral-port test instances
        // don't open them.
        if bind.port() == BFD_SINGLE_HOP_PORT {
            match bfd_socket_ipv6(
                &ctx,
                SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, BFD_SINGLE_HOP_PORT, 0, 0),
            )
            .and_then(crate::async_fd::register)
            {
                Ok(sock6) => {
                    let sock6 = Arc::new(sock6);
                    let read_sock = sock6.clone();
                    let read_tx = main_tx.clone();
                    read_tasks.push(Task::spawn(async move {
                        read_packet_v6(read_sock, read_tx, false).await;
                    }));
                    tokio::spawn(async move {
                        write_packet_v6(sock6, write_rx_v6).await;
                    });
                }
                Err(e) => bfd_warn!(
                    "bfd: IPv6 single-hop listener on {BFD_SINGLE_HOP_PORT} unavailable, \
                     IPv4 only: {e}"
                ),
            }
            match bfd_socket_ipv6(
                &ctx,
                SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, BFD_MULTI_HOP_PORT, 0, 0),
            )
            .and_then(crate::async_fd::register)
            {
                Ok(mh6) => {
                    let mh6 = Arc::new(mh6);
                    let mh_tx = main_tx.clone();
                    read_tasks.push(Task::spawn(async move {
                        read_packet_v6(mh6, mh_tx, true).await;
                    }));
                }
                Err(e) => bfd_warn!(
                    "bfd: IPv6 multihop listener on {BFD_MULTI_HOP_PORT} unavailable: {e}"
                ),
            }
        }

        let mut bfd = Self {
            rx,
            sessions: SessionTable::new(),
            local_addr,
            cm: ConfigChannel::new(),
            show: ShowChannel::new(),
            show_cb: HashMap::new(),
            client_req: ClientReqChannel::new(),
            subscribers: HashMap::new(),
            main_tx: main_tx.clone(),
            write_tx,
            write_tx_v6,
            timer_handles: HashMap::new(),
            reflectors: super::reflector::EchoReflectors::new(main_tx),
            _read_tasks: read_tasks,
        };
        bfd.show_build();
        Ok(bfd)
    }

    /// Clone the inbound client-request sender. Distribute this to
    /// other protocols (BGP / OSPF / IS-IS / static) so they can
    /// submit [`ClientReq::Subscribe`] / [`ClientReq::Unsubscribe`]
    /// after both BFD and the caller have been served.
    pub fn client_req_tx(&self) -> UnboundedSender<ClientReq> {
        self.client_req.tx.clone()
    }

    /// Wire the BFD → cradle auto-attach channel (from `ConfigManager`). The
    /// Echo/detect-offload refcount then drives `Acquire`/`Release` edges so
    /// the cradle port supervisor attaches `cradle_xdp` on each single-hop
    /// session's interface without an explicit `interface … ebpf enabled`.
    pub fn set_cradle_port_tx(&mut self, tx: UnboundedSender<crate::cradle::PortRequest>) {
        self.reflectors.set_cradle_port_tx(tx);
    }

    /// Wire the configured cradle endpoint (from `ConfigManager`), which the
    /// Echo / detect-offload driver dials and follows.
    pub fn set_cradle_endpoint_rx(&mut self, rx: tokio::sync::watch::Receiver<String>) {
        self.reflectors.set_cradle_endpoint_rx(rx);
    }

    /// Apply a [`ClientReq`]. Public so pre-`serve` callers (notably
    /// the integration test) can drive the API directly without going
    /// through the channel; production callers go through
    /// `client_req_tx`.
    pub fn process_client_req(&mut self, req: ClientReq) {
        match req {
            ClientReq::Subscribe {
                client,
                key,
                params,
                notifier,
            } => self.subscribe(client, key, params, notifier),
            ClientReq::Unsubscribe { client, key } => self.unsubscribe(&client, &key),
            ClientReq::Rekey {
                client,
                old,
                new,
                params,
                notifier,
            } => self.rekey(client, old, new, params, notifier),
            ClientReq::UnsubscribeClient { client } => self.unsubscribe_client(&client),
        }
    }

    /// Add `client` as a subscriber on `key`. Creates the underlying
    /// session if it does not yet exist; otherwise the session is
    /// reused and the offload-affecting fields of `params` are applied
    /// to it live (see [`Self::update_offload_params`]) — clients
    /// re-drive `Subscribe` from their `bfd {}` config callbacks, so a
    /// commit that flips `echo-mode` or `detect-offload` lands here. If
    /// the session is already Up, the new subscriber is informed via an
    /// immediate synthetic [`BfdEvent::StateChange`].
    pub fn subscribe(
        &mut self,
        client: ClientId,
        key: SessionKey,
        params: SessionParams,
        notifier: UnboundedSender<BfdEvent>,
    ) {
        // Lazy create the session on the first subscriber. Subsequent
        // Subscribes reuse the existing session, applying only the
        // offload params (Echo + detect-offload) — where several clients
        // share a session the last writer wins (control-plane timing
        // stays create-time-only).
        if self.sessions.get_by_key(&key).is_none() {
            self.add_session(key, params);
        } else {
            self.update_offload_params(&key, &params);
        }
        // Mirror the current state to the new subscriber so it can
        // act on already-Up sessions without waiting for the next
        // transition.
        if let Some(session) = self.sessions.get_by_key(&key) {
            let _ = notifier.send(BfdEvent::StateChange {
                key,
                change: StateChange {
                    from: session.local_state,
                    to: session.local_state,
                    diag: session.local_diag,
                },
            });
        }
        self.subscribers
            .entry(key)
            .or_default()
            .insert(client, notifier);
    }

    /// Drop `client`'s subscription on `key`. Tears down the
    /// underlying session if this was the last subscriber.
    pub fn unsubscribe(&mut self, client: &str, key: &SessionKey) {
        let now_empty = if let Some(subs) = self.subscribers.get_mut(key) {
            subs.remove(client);
            subs.is_empty()
        } else {
            return;
        };
        if now_empty {
            self.subscribers.remove(key);
            self.remove_session(key);
        }
    }

    /// Move `client` from the session at `old` to the one at `new`
    /// ([`ClientReq::Rekey`]).
    ///
    /// The session itself moves, in place, when all of these hold:
    ///
    /// - the keys differ by the interface alone, so it is the same session
    ///   between the same two addresses;
    /// - `client` is its only subscriber: anyone else still expects it at
    ///   `old`;
    /// - there is no session at `new` to collide with;
    /// - it runs neither Echo nor the in-kernel expiration watchdog. Both
    ///   live in the eBPF program attached to the session's interface, and
    ///   that program is attached to a new interface some time after it is
    ///   asked for. A watchdog armed there at once would report the session
    ///   down for packets it could not see yet. A fresh session does not
    ///   meet this: it is Down for a second or more before it arms anything.
    ///   The same goes for `params` that ask for either.
    ///
    /// What moves with it is everything but the key: both discriminators,
    /// the state, the negotiated timing, the counters, the running timer
    /// task with its deadlines, and the subscription. The next control
    /// packet leaves on the new interface with the same discriminators.
    ///
    /// Otherwise this is [`Self::unsubscribe`] at `old` and
    /// [`Self::subscribe`] at `new`.
    pub fn rekey(
        &mut self,
        client: ClientId,
        old: SessionKey,
        new: SessionKey,
        params: SessionParams,
        notifier: UnboundedSender<BfdEvent>,
    ) {
        if old == new {
            // Nothing to leave: a `Subscribe` on the session it has.
            self.subscribe(client, new, params, notifier);
            return;
        }
        if !self.can_move(&client, &old, &new, &params) {
            self.unsubscribe(&client, &old);
            self.subscribe(client, new, params, notifier);
            return;
        }
        self.sessions.rekey(&old, new);
        if let Some(handle) = self.timer_handles.remove(&old) {
            self.timer_handles.insert(new, handle);
        }
        self.subscribers.remove(&old);
        bfd_info!(
            ?old,
            ?new,
            "bfd: session moved to another interface, in place",
        );
        // From here it is a `Subscribe` on a session that exists: it
        // applies `params`, tells the client the state under the new key,
        // and records the client there.
        self.subscribe(client, new, params, notifier);
    }

    /// Whether the session at `old` can move to `new` in place for
    /// `client`; see [`Self::rekey`] for the conditions.
    fn can_move(
        &self,
        client: &str,
        old: &SessionKey,
        new: &SessionKey,
        params: &SessionParams,
    ) -> bool {
        old.differs_only_by_interface(new)
            && params.echo_mode.is_off()
            && !params.detect_offload
            && self.sessions.get_by_key(new).is_none()
            && self
                .sessions
                .get_by_key(old)
                .is_some_and(|s| s.echo_mode.is_off() && !s.detect_offload)
            && self
                .subscribers
                .get(old)
                .is_some_and(|subs| subs.len() == 1 && subs.contains_key(client))
    }

    /// Drop every subscription held by `client`, tearing down each session
    /// left with no remaining subscribers. Lets a client clear all its
    /// interest at teardown without enumerating its own keys — the per-key
    /// [`Self::unsubscribe`] applied client-wide. See
    /// [`ClientReq::UnsubscribeClient`].
    pub fn unsubscribe_client(&mut self, client: &str) {
        // Collect the keys that lose their last subscriber first — can't
        // remove a session while iterating `subscribers`.
        let mut orphaned: Vec<SessionKey> = Vec::new();
        for (key, subs) in self.subscribers.iter_mut() {
            if subs.remove(client).is_some() && subs.is_empty() {
                orphaned.push(*key);
            }
        }
        for key in orphaned {
            self.subscribers.remove(&key);
            self.remove_session(&key);
        }
    }

    /// Insert a new session and spawn its timer task. Returns the
    /// locally-assigned, non-zero, collision-free discriminator.
    pub fn add_session(&mut self, key: SessionKey, params: SessionParams) -> u32 {
        let disc = self.sessions.insert(key, params);

        // Echo and the expiration watchdog are single-hop only; both IPv4 and
        // IPv6 are handled (the XDP helper reflects/observes either family).
        // Any active Echo role or a detect-offload intent needs the
        // eBPF data plane: `receive` reflects a peer's Echo, `transmit`
        // sends + detects ours, `detect-offload` times the peer's control
        // packets in-kernel. Bring it up and mark the session `echo_ready`
        // once the child is confirmed running — until then we advertise 0 (an
        // honest promise to actually loop Echo back).
        if (!params.echo_mode.is_off() || params.detect_offload) && !key.multihop {
            self.reflectors.acquire(key.ifindex);
            let ready = self.reflectors.is_ready(key.ifindex);
            if ready && let Some(s) = self.sessions.get_by_key_mut(&key) {
                s.echo_ready = true;
            }
        }

        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let initial = InitialParams {
            // A fresh session starts Down, so the §6.8.3 slow-TX clamp
            // applies: transmit at no faster than 1 s until the session
            // reaches Up. The negotiated rate lands on the first Rx via
            // the Update command (`tx_interval_us`).
            tx_interval_us: params.desired_min_tx_us.max(1_000_000),
            // No peer reply yet → detection timer is not armed.
            detection_time_us: 0,
            detect_mult: params.detect_mult,
        };
        let main_tx = self.main_tx.clone();
        let task = Task::spawn(session_timer(disc, initial, cmd_rx, main_tx));
        self.timer_handles.insert(
            key,
            TimerHandle {
                cmd_tx,
                _task: task,
            },
        );

        disc
    }

    /// Apply the offload-affecting fields of `params` — the Echo roles and
    /// the expiration-detect offload intent — to an existing session: the
    /// runtime path for `bfd { echo-mode | echo-*-interval | detect-offload }`
    /// config changes, which clients re-drive via `Subscribe` on commit.
    /// Control timing (`desired_min_tx_us` / `required_min_rx_us` /
    /// `detect_mult`) stays create-time-only: a live change would need an
    /// RFC 5880 §6.8.3 Poll Sequence, and every client wires only these
    /// fields today.
    ///
    /// The reflector-helper refcount tracks "Echo or detect-offload
    /// configured on this single-hop session" (the `add_session` /
    /// `remove_session` predicate), so it is adjusted here on every off↔on
    /// edge to stay symmetric while the fields mutate.
    fn update_offload_params(&mut self, key: &SessionKey, params: &SessionParams) {
        let Some(s) = self.sessions.get_by_key(key) else {
            return;
        };
        if s.echo_mode == params.echo_mode
            && s.required_min_echo_rx_us == params.required_min_echo_rx_us
            && s.echo_transmit_us == params.echo_transmit_us
            && s.detect_offload == params.detect_offload
        {
            return;
        }
        let was_active = (!s.echo_mode.is_off() || s.detect_offload) && !key.multihop;
        let now_active = (!params.echo_mode.is_off() || params.detect_offload) && !key.multihop;
        // A change to the transmit role or rate invalidates a running
        // originator: stop it now, while the helper is guaranteed alive
        // (originating ⇒ `was_active` ⇒ we still hold a reflector
        // reference), and let the reconcile below re-add it under the new
        // params if it is still wanted.
        let restart = s.echo_originating
            && (s.echo_mode.transmits() != params.echo_mode.transmits()
                || s.echo_transmit_us != params.echo_transmit_us);
        if restart {
            self.reflectors
                .send_command(key.ifindex, format!("echo-del {}", s.local_disc));
        }
        if now_active && !was_active {
            self.reflectors.acquire(key.ifindex);
        }
        // Same honesty gate as `add_session`: advertise a non-zero echo-rx
        // only once the helper is confirmed running.
        let ready = now_active && self.reflectors.is_ready(key.ifindex);
        if let Some(s) = self.sessions.get_by_key_mut(key) {
            s.echo_mode = params.echo_mode;
            s.required_min_echo_rx_us = params.required_min_echo_rx_us;
            s.echo_transmit_us = params.echo_transmit_us;
            s.detect_offload = params.detect_offload;
            s.echo_ready = ready;
            if restart {
                s.echo_originating = false;
            }
        }
        // Re-evaluate the §6.8.9 originate gate under the new params: emits
        // the `echo-add` for a gained or restarted transmit role (a dropped
        // one was already stopped above — originating implies the old mode
        // transmitted, so a role drop always sets `restart`). The new
        // advertised echo-rx goes out on the next periodic control Tx.
        self.echo_originate_reconcile(*key);
        // Likewise re-aim the expiration watchdog: arms it on a gained
        // detect-offload (session already Up), disarms on a dropped one —
        // and the disarm's `detect-del` must precede the release below.
        self.detect_offload_reconcile(*key);
        // Release last: if this was the interface's final helper session the
        // child is torn down, so any `echo-del`/`detect-del` had to precede it.
        if was_active && !now_active {
            self.reflectors.release(key.ifindex);
        }
    }

    /// Remove a session and shut down its timer task. Returns the
    /// removed session, if any.
    pub fn remove_session(&mut self, key: &SessionKey) -> Option<Session> {
        if let Some(h) = self.timer_handles.remove(key) {
            let _ = h.cmd_tx.send(TimerCmd::Shutdown);
        }
        let removed = self.sessions.remove(key);
        // Mirror the `add_session` acquire predicate exactly. The fields can
        // mutate at runtime (`update_offload_params`), but that path adjusts
        // the reflector refcount on every off↔on edge, so releasing on the
        // *current* values stays symmetric.
        if let Some(s) = &removed
            && (!s.echo_mode.is_off() || s.detect_offload)
            && !s.key.multihop
        {
            // Stop any originator / armed watchdog first, while the helper is
            // still alive — the release below may be the last reference and
            // tear the child down.
            if s.echo_originating {
                self.reflectors
                    .send_command(s.key.ifindex, format!("echo-del {}", s.local_disc));
            }
            if s.kernel_detect_us > 0 {
                self.reflectors
                    .send_command(s.key.ifindex, format!("detect-del {}", s.local_disc));
            }
            self.reflectors.release(s.key.ifindex);
        }
        removed
    }

    /// Look up the show handler for `msg.paths` and invoke it. Mirrors
    /// [`crate::ospf`]/[`crate::isis`]'s `process_show_msg`.
    /// BFD's only own config is the top-level `bfd { tracing }` flag, which
    /// toggles the conditional-tracing gate (see [`super::trace`]). Every
    /// other broadcast config line is ignored. The flag is a process-global
    /// atomic so it reaches the spawned socket / reflector tasks too.
    fn process_cm_msg(&mut self, msg: ConfigRequest) {
        if !matches!(msg.op, ConfigOp::Set | ConfigOp::Delete) {
            return;
        }
        let (path, mut args) = path_from_command(&msg.paths);
        if path == "/bfd/tracing" {
            let enabled = msg.op.is_set() && args.boolean().unwrap_or(false);
            super::trace::set(enabled);
        }
    }

    async fn process_show_msg(&self, msg: DisplayRequest) {
        let (path, args) = path_from_command(&msg.paths);
        if let Some(f) = self.show_cb.get(&path) {
            let output = match f(self, args, msg.json) {
                Ok(result) => result,
                Err(e) => format!("Error formatting output: {}", e),
            };
            let _ = msg.resp.send(output).await;
        }
    }

    pub async fn event_loop(&mut self) {
        // `Bfd::new` runs on the sync config-commit path, so the Echo/detect
        // driver could not be spawned there. The event loop runs on the tokio
        // runtime, so start it now — this is the point cradle's WatchBfd stream
        // begins and readiness can flip on.
        self.reflectors.ensure_driver();
        loop {
            tokio::select! {
                Some(msg) = self.rx.recv() => match msg {
                    Message::Recv { packet, src, dst, ifindex, ttl, multihop } =>
                        self.on_recv(packet, src, dst, ifindex, ttl, multihop),
                    Message::TxTick { disc, actual_tx_us } => self.on_tx_tick(disc, actual_tx_us),
                    Message::DetectExpired { disc } => self.on_detect_expired(disc),
                    Message::EchoDown { discr } => self.on_echo_down(discr),
                    Message::DetectDown { discr } => self.on_detect_down(discr),
                    Message::HelperReady => self.on_helper_ready(),
                    Message::HelperGone => self.on_helper_gone(),
                },
                // BFD's only config is the top-level `bfd { tracing }` flag;
                // every other commit broadcast is drained here (we register as
                // a config client so the manager knows BFD is running).
                Some(msg) = self.cm.rx.recv() => self.process_cm_msg(msg),
                Some(msg) = self.show.rx.recv() => {
                    self.process_show_msg(msg).await;
                }
                Some(req) = self.client_req.rx.recv() => {
                    self.process_client_req(req);
                }
            }
        }
    }

    fn on_recv(
        &mut self,
        packet: bfd_packet::ControlPacket,
        src: SocketAddr,
        dst: Option<IpAddr>,
        ifindex: u32,
        ttl: u8,
        multihop: bool,
    ) {
        let lookup = if packet.your_disc != 0 {
            self.sessions.get_by_disc(packet.your_disc).map(|s| s.key)
        } else {
            self.bootstrap_lookup(src, ifindex, multihop)
        };
        let Some(key) = lookup else {
            bfd_debug!(
                ?src,
                ?dst,
                ifindex,
                multihop,
                your_disc = format_args!("{:#010x}", packet.your_disc),
                "bfd: no session matches received packet",
            );
            return;
        };

        // Hop-type segregation. RFC 5881 (single-hop) and RFC 5883
        // (multihop) use distinct UDP ports precisely so the two never
        // mix; a packet that arrived on the single-hop port must not
        // drive a multihop session and vice versa. The bootstrap path
        // already filtered on this, but the discriminator path resolves
        // purely on the (random) Your Discriminator, so re-check here.
        // Without it a peer's failing single-hop session (which keeps
        // emitting Down packets with `your_disc == 0`) can be matched to
        // our multihop session and knock it down.
        if key.multihop != multihop {
            if let Some(session) = self.sessions.get_by_key_mut(&key) {
                session.stats.rx_invalid_count += 1;
            }
            bfd_debug!(
                ?src,
                ?dst,
                ifindex,
                arrived_multihop = multihop,
                session_multihop = key.multihop,
                "bfd: hop-type mismatch, dropping packet",
            );
            return;
        }

        // Enforce the TTL floor now that the packet is matched to a
        // session whose hop mode we know. Single-hop sessions carry
        // `min_ttl = 255` (RFC 5881 §5 GTSM), multihop the configured
        // minimum (RFC 5883). A `u8` TTL can't exceed 255, so a single
        // `<` comparison covers both: single-hop accepts only 255.
        {
            let session = self
                .sessions
                .get_by_key_mut(&key)
                .expect("just looked up by key");
            if ttl < session.min_ttl {
                session.stats.rx_invalid_count += 1;
                bfd_debug!(
                    ?src,
                    ?dst,
                    ttl,
                    min_ttl = session.min_ttl,
                    multihop = session.key.multihop,
                    "bfd: received TTL below floor, dropping packet",
                );
                return;
            }
        }

        let (change, new_tx_us, new_detect_us, new_detect_mult, offloaded) = {
            let session = self
                .sessions
                .get_by_key_mut(&key)
                .expect("just looked up by key");
            let change = session.handle_packet(&packet);
            (
                change,
                session.tx_interval_us(),
                session.detection_time_us(),
                session.detect_mult,
                session.kernel_detect_us > 0,
            )
        };

        // Every valid Rx must reset the detection timer (RFC 5880
        // §6.8.4). When intervals are also negotiated freshly, the
        // Update command implicitly does the reset as part of arming.
        // While the in-kernel expiration watchdog owns detection, the
        // userspace timer is only a backstop — keep it stretched so the
        // kernel verdict (or its absence) always wins.
        if let Some(h) = self.timer_handles.get(&key) {
            let detection_time_us = if offloaded {
                new_detect_us.saturating_mul(DETECT_BACKSTOP_FACTOR)
            } else {
                new_detect_us
            };
            let _ = h.cmd_tx.send(TimerCmd::Update {
                tx_interval_us: new_tx_us,
                detection_time_us,
                detect_mult: new_detect_mult,
            });
        }

        // RFC 5880 §6.8.6: a received Poll (P) MUST be answered with a
        // Final (F) "as soon as practicable", independent of the
        // transmit timer. Without it a peer that changes its timers via
        // a Poll Sequence — e.g. FRR leaving its ≥1s slow-TX state
        // (§6.8.3) and speeding up to its configured rate when the
        // session comes Up — never completes the sequence, so it holds
        // the slow rate while we have already shortened our Detection
        // Time to the advertised fast rate, and we time out
        // (ControlDetectionTimeExpired). A packet with both P and F set
        // is malformed, so only answer a pure Poll.
        if packet.poll && !packet.final_bit {
            self.transmit(key, true);
        }

        if let Some(change) = change {
            self.notify_state_change(key, change);
        }

        // (Re)evaluate the §6.8.9 originate gate: a transition to/from Up, or a
        // freshly-learned non-zero peer echo-rx, can start or stop our Echo.
        self.echo_originate_reconcile(key);
        // Likewise the expiration watchdog: arm on the Up transition, disarm
        // on leaving Up, retune when negotiation changed the detection time.
        self.detect_offload_reconcile(key);
    }

    /// Find an existing session that matches an incoming packet whose
    /// `Your Discriminator` is zero (RFC 5880 §6.8.6 bootstrap path).
    /// Linear scan — fine for the small session counts a single
    /// process maintains; an explicit (local, remote, ifindex) index
    /// can be added later if it shows up in profiles.
    fn bootstrap_lookup(
        &self,
        src: SocketAddr,
        ifindex: u32,
        multihop: bool,
    ) -> Option<SessionKey> {
        let src_ip = src.ip();
        self.sessions.iter().find_map(|(_, s)| {
            let ifindex_match = s.key.ifindex == 0 || s.key.ifindex == ifindex;
            if s.key.remote == src_ip && s.key.multihop == multihop && ifindex_match {
                Some(s.key)
            } else {
                None
            }
        })
    }

    fn on_tx_tick(&mut self, disc: u32, actual_tx_us: u32) {
        // Record the jittered interval the timer just scheduled so `show bfd
        // peers` can report it ("actual with jitter"). Separate lookups keep
        // the mutable borrow from overlapping the `&self` send below.
        let Some(session) = self.sessions.get_by_disc_mut(disc) else {
            return; // A tick of a session that is gone.
        };
        session.actual_tx_us = actual_tx_us;
        let key = session.key;
        self.transmit(key, false);
    }

    /// Transmit one control packet for `key` and count it, for `show bfd
    /// counters`: `tx_count` when the packet is handed to the egress loop,
    /// `tx_failed_count` when the loop is gone. Neither was counted, so
    /// both always read 0.
    fn transmit(&mut self, key: SessionKey, final_bit: bool) {
        let Some(session) = self.sessions.get_by_key(&key) else {
            return;
        };
        let sent = self.send_control(session, final_bit);
        if let Some(session) = self.sessions.get_by_key_mut(&key) {
            if sent {
                session.stats.tx_count += 1;
            } else {
                session.stats.tx_failed_count += 1;
            }
        }
    }

    /// Transmit one control packet reflecting `session`'s current
    /// state. `final_bit` sets the Final (F) flag — used only when
    /// answering a peer's Poll (P) per RFC 5880 §6.8.6; the periodic
    /// [`Self::on_tx_tick`] path passes `false`. Returns whether the packet
    /// reached the egress loop.
    fn send_control(&self, session: &Session, final_bit: bool) -> bool {
        let dst = SocketAddr::new(session.key.remote, session.dst_port);
        let ifindex = (session.key.ifindex != 0).then_some(session.key.ifindex);
        // Stamp the configured local address as the packet source (e.g.
        // a BGP neighbor's update-source). The wildcard means "no
        // preference" — let the kernel choose the source per the route.
        let src = match session.key.local {
            IpAddr::V4(a) if a.is_unspecified() => None,
            IpAddr::V6(a) if a.is_unspecified() => None,
            addr => Some(addr),
        };
        let mut packet = session.build_packet();
        // A packet must never carry both Poll and Final (RFC 5880 §6.8.7).
        // When this transmission is a Final answering the peer's Poll,
        // it takes precedence: clear our own Poll bit on this packet
        // (our Poll Sequence, if any, continues on the next periodic Tx).
        if final_bit {
            packet.poll = false;
            packet.final_bit = true;
        }
        let req = WriteRequest {
            packet,
            dst,
            ifindex,
            src,
        };
        // Route to the egress loop matching the destination family.
        match session.key.remote {
            IpAddr::V4(_) => self.write_tx.send(req).is_ok(),
            IpAddr::V6(_) => self.write_tx_v6.send(req).is_ok(),
        }
    }

    fn on_detect_expired(&mut self, disc: u32) {
        let Some(session) = self.sessions.get_by_disc_mut(disc) else {
            return;
        };
        let key = session.key;
        let change = session.handle_event(Event::DetectExpired);
        if let Some(change) = change {
            self.notify_state_change(key, change);
        }
        // If the kernel watchdog was armed, this was the backstop firing —
        // the session left Up either way, so disarm it.
        self.detect_offload_reconcile(key);
    }

    /// The eBPF data plane reported that our originated Echo for the
    /// session with local discriminator `discr` stopped returning (RFC 5880
    /// §6.8.5). Drive the session Down with `EchoFunctionFailed`, then reconcile
    /// the originator — the session is no longer Up, so we stop sending Echo.
    fn on_echo_down(&mut self, discr: u32) {
        let Some(key) = self.sessions.get_by_disc(discr).map(|s| s.key) else {
            return;
        };
        let change = self
            .sessions
            .get_by_key_mut(&key)
            .and_then(|s| s.handle_event(Event::EchoDetectExpired));
        if let Some(change) = change {
            self.notify_state_change(key, change);
        }
        self.echo_originate_reconcile(key);
        self.detect_offload_reconcile(key);
    }

    /// The eBPF data plane reported that the in-kernel expiration
    /// watchdog fired for the session with local discriminator `discr`: no
    /// control packet arrived at the interface within the programmed
    /// detection time (RFC 5880 §6.8.4, evaluated in XDP/`bpf_timer`). Drive
    /// the same `DetectExpired` transition as the userspace detection timer
    /// (Down, `ControlDetectionTimeExpired`), then reconcile: the session
    /// left Up, so the watchdog disarms and Echo stops originating.
    fn on_detect_down(&mut self, discr: u32) {
        let Some(key) = self.sessions.get_by_disc(discr).map(|s| s.key) else {
            return;
        };
        let change = self
            .sessions
            .get_by_key_mut(&key)
            .and_then(|s| s.handle_event(Event::DetectExpired));
        if let Some(change) = change {
            self.notify_state_change(key, change);
        }
        self.echo_originate_reconcile(key);
        self.detect_offload_reconcile(key);
    }

    /// The cradle BFD engine became reachable (its `WatchBfd` stream connected).
    /// Unlike the old per-interface child — which spawned synchronously in
    /// `add_session`, so `is_ready` was already true when a session was created
    /// — the gRPC engine connects *asynchronously* after zebra starts. Sessions
    /// created in that window captured `echo_ready = false` and left the
    /// watchdog unarmed. Re-evaluate every single-hop Echo/detect session now:
    /// refresh `echo_ready` (so the honest non-zero echo-rx advertisement goes
    /// out on the next control Tx and the peer starts looping Echo back) and
    /// re-run the originate / detect reconciles (arming the watchdog). Runs on
    /// every (re)connect; idempotent — a no-op once sessions are already ready.
    fn on_helper_ready(&mut self) {
        let active: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter(|(k, s)| (!s.echo_mode.is_off() || s.detect_offload) && !k.multihop)
            .map(|(k, _)| *k)
            .collect();
        for key in active {
            let ready = self.reflectors.is_ready(key.ifindex);
            if let Some(s) = self.sessions.get_by_key_mut(&key) {
                s.echo_ready = ready;
            }
            self.echo_originate_reconcile(key);
            self.detect_offload_reconcile(key);
        }
    }

    /// The cradle BFD engine became unreachable (its `WatchBfd` stream dropped).
    /// Every session still counting on the in-kernel watchdog reverts to
    /// userspace detection: the reconcile sees the engine not-ready, clears the
    /// armed marker, and restores the unstretched detection timer. The normal
    /// release paths disarm sessions *before* going away, so this only acts on
    /// an unexpected engine loss. Engine-global now (the datapath is the shared
    /// cradle engine, not a per-interface child).
    fn on_helper_gone(&mut self) {
        let armed: Vec<SessionKey> = self
            .sessions
            .iter()
            .filter(|(_, s)| s.kernel_detect_us > 0)
            .map(|(k, _)| *k)
            .collect();
        for key in armed {
            bfd_warn!(
                ?key,
                "bfd: cradle engine gone; session reverts to userspace detection",
            );
            self.detect_offload_reconcile(key);
        }
    }

    /// Arm, retune, or disarm the in-kernel expiration watchdog for `key` —
    /// the `cradle_xdp` program's `CONTROL_TIMERS` `bpf_timer`, re-armed by
    /// every control packet arriving for our discriminator (see cradle-rs
    /// `crates/cradle-ebpf/src/bfd.rs`). Mirrors
    /// [`Self::echo_originate_reconcile`]: the desired kernel detection time
    /// is compared to the armed one (`Session::kernel_detect_us`) and
    /// `detect-add`/`detect-del` are sent exactly on the edges; a changed
    /// value re-sends `detect-add`, which cradle applies as an update.
    ///
    /// Armed only while the session is **Up** — before establishment the
    /// peer may send `Your Discriminator = 0`, which the XDP program cannot
    /// key — and only single-hop: `cradle_xdp` runs on attached ports, and
    /// multihop ingress isn't bound to one (its TTL floor is also below the
    /// GTSM 255 the observer requires). While armed, the userspace detection
    /// timer is stretched to a backstop ([`DETECT_BACKSTOP_FACTOR`]) so the
    /// kernel verdict normally wins; on disarm it is restored to primary.
    fn detect_offload_reconcile(&mut self, key: SessionKey) {
        let Some(s) = self.sessions.get_by_key(&key) else {
            return;
        };
        let gates_open = s.detect_offload
            && !s.key.multihop
            && s.local_state == bfd_packet::State::Up
            && s.detection_time_us() > 0;
        let (ifindex, discr, armed_us) = (s.key.ifindex, s.local_disc, s.kernel_detect_us);
        // The helper must be confirmed running before we hand detection to it
        // (and stretch the userspace timer on that promise).
        let want_us = if gates_open && self.reflectors.is_ready(ifindex) {
            self.sessions
                .get_by_key(&key)
                .map_or(0, |s| s.detection_time_us())
        } else {
            0
        };
        if want_us == armed_us {
            return;
        }
        if want_us > 0 {
            self.reflectors
                .send_command(ifindex, format!("detect-add {discr} {want_us}"));
        } else {
            self.reflectors
                .send_command(ifindex, format!("detect-del {discr}"));
        }
        // Re-aim the userspace detection timer for the new role: stretched
        // backstop while the kernel watchdog is armed, primary (1×) when not.
        // `Update` also re-arms the detection deadline, which is harmless —
        // this path runs right after a state change or a received packet.
        if let Some(h) = self.timer_handles.get(&key)
            && let Some(s) = self.sessions.get_by_key(&key)
        {
            let detection_time_us = if want_us > 0 {
                s.detection_time_us().saturating_mul(DETECT_BACKSTOP_FACTOR)
            } else {
                s.detection_time_us()
            };
            let _ = h.cmd_tx.send(TimerCmd::Update {
                tx_interval_us: s.tx_interval_us(),
                detection_time_us,
                detect_mult: s.detect_mult,
            });
        }
        if let Some(s) = self.sessions.get_by_key_mut(&key) {
            s.kernel_detect_us = want_us;
        }
    }

    /// RFC 5880 §6.8.9 — start or stop *originating* Echo for `key` based on the
    /// session's current gate, emitting `echo-add`/`echo-del` to the
    /// eBPF data plane exactly on the edges (tracked by
    /// [`Session::echo_originating`]).
    ///
    /// We originate only while the session is **Up**, our configured Echo mode
    /// transmits (`transmit`/`both`), the peer advertises a non-zero Required Min
    /// Echo RX Interval (it will loop our Echo back), it is single-hop, and both
    /// endpoints carry a concrete address (IPv4, or an IPv6 link-local) — the
    /// helper builds a self-addressed L2 frame and the forwarding plane hairpins
    /// it. The
    /// transmit interval is our configured `echo-transmit-interval`, clamped up
    /// to the peer's advertised floor; detection is `interval × detect_mult`.
    fn echo_originate_reconcile(&mut self, key: SessionKey) {
        let Some(s) = self.sessions.get_by_key(&key) else {
            return;
        };
        // Echo is single-hop only; `local` must be a concrete (non-unspecified)
        // source the helper can stamp as src==dst on the self-addressed frame.
        // Both families are supported — the helper builds a v4 or v6 frame from
        // the addresses (an IPv6 pair uses the two ends' link-locals).
        let pair = match (s.key.local, s.key.remote) {
            (IpAddr::V4(local), IpAddr::V4(peer)) if !s.key.multihop && !local.is_unspecified() => {
                Some((IpAddr::V4(local), IpAddr::V4(peer)))
            }
            (IpAddr::V6(local), IpAddr::V6(peer)) if !s.key.multihop && !local.is_unspecified() => {
                Some((IpAddr::V6(local), IpAddr::V6(peer)))
            }
            _ => None,
        };
        let want = pair.is_some()
            && s.local_state == bfd_packet::State::Up
            && s.echo_mode.transmits()
            && s.remote_min_echo_rx_us > 0;
        if want == s.echo_originating {
            return;
        }
        let ifindex = s.key.ifindex;
        let discr = s.local_disc;
        if want {
            let (local, peer) = pair.expect("want implies a concrete address pair");
            // §6.8.9: the interval MUST NOT be below the peer's advertised
            // Required Min Echo RX Interval. Send at our configured rate, but
            // never faster than the peer's floor.
            let tx_us = s.echo_transmit_us.max(s.remote_min_echo_rx_us).max(1);
            let mult = s.detect_mult.max(1);
            self.reflectors.send_command(
                ifindex,
                format!("echo-add {discr} {local} {peer} {tx_us} {mult}"),
            );
        } else {
            self.reflectors
                .send_command(ifindex, format!("echo-del {discr}"));
        }
        if let Some(s) = self.sessions.get_by_key_mut(&key) {
            s.echo_originating = want;
        }
    }

    fn notify_state_change(&self, key: SessionKey, change: StateChange) {
        bfd_info!(
            ?key,
            from = %change.from,
            to = %change.to,
            diag = %change.diag,
            "bfd: session state change",
        );
        if let Some(subs) = self.subscribers.get(&key) {
            for tx in subs.values() {
                let _ = tx.send(BfdEvent::StateChange { key, change });
            }
        }
    }
}

/// Spawn the event loop. Mirrors [`crate::ospf::serve`]. The returned
/// [`Task`] handle owns the spawned future; dropping it aborts the
/// loop (see [`crate::config::bfd::despawn_bfd`]).
pub fn serve(mut bfd: Bfd) -> Task<()> {
    Task::spawn(async move {
        bfd.event_loop().await;
    })
}

#[cfg(test)]
mod tests {
    use super::super::session::EchoMode;
    use super::*;

    fn fresh_bfd() -> Bfd {
        Bfd::new_with(
            ProtoContext::default_table_no_rib(),
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
        )
        .expect("bind loopback")
    }

    fn loopback_key(remote_octet: u8) -> SessionKey {
        SessionKey {
            local: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote: IpAddr::V4(Ipv4Addr::new(127, 0, 0, remote_octet)),
            ifindex: 0,
            multihop: false,
        }
    }

    /// Single-client subscribe creates the underlying session and
    /// fires an immediate StateChange (Down→Down) so the client can
    /// observe the starting state without waiting for a transition.
    #[tokio::test]
    async fn subscribe_creates_session_and_notifies() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(2);
        let (tx, mut rx) = mpsc::unbounded_channel();

        bfd.subscribe("test".into(), key, SessionParams::default(), tx);
        assert!(bfd.sessions.get_by_key(&key).is_some());

        let event = rx.try_recv().expect("immediate state event");
        let BfdEvent::StateChange { change, .. } = event;
        assert_eq!(change.from, bfd_packet::State::Down);
        assert_eq!(change.to, bfd_packet::State::Down);
    }

    /// A single-hop subscribe carrying a non-zero echo-rx refcounts the
    /// per-interface Echo reflector; unsubscribing the last such session
    /// releases it. The ifindex has no interface name here, so no child is
    /// actually spawned — only the refcount bookkeeping is exercised.
    #[tokio::test]
    async fn echo_subscribe_refcounts_reflector() {
        let mut bfd = fresh_bfd();
        let mut key = loopback_key(20);
        key.ifindex = 0xFFFF_FFF0; // no such interface
        let params = SessionParams {
            echo_mode: EchoMode::Both,
            required_min_echo_rx_us: 50_000,
            ..SessionParams::default()
        };
        let (tx, _rx) = mpsc::unbounded_channel();

        bfd.subscribe("test".into(), key, params, tx);
        assert_eq!(bfd.reflectors.refcount(key.ifindex), 1);

        bfd.unsubscribe("test", &key);
        assert_eq!(bfd.reflectors.refcount(key.ifindex), 0);
    }

    /// Echo is single-hop only (RFC 5883 multihop has no Echo), so a multihop
    /// session never brings up a reflector even with echo-rx configured.
    #[tokio::test]
    async fn echo_multihop_does_not_refcount_reflector() {
        let mut bfd = fresh_bfd();
        let mut key = loopback_key(21);
        key.ifindex = 0xFFFF_FFF1;
        key.multihop = true;
        let params = SessionParams {
            echo_mode: EchoMode::Both,
            required_min_echo_rx_us: 50_000,
            ..SessionParams::default()
        };
        let (tx, _rx) = mpsc::unbounded_channel();

        bfd.subscribe("test".into(), key, params, tx);
        assert_eq!(bfd.reflectors.refcount(key.ifindex), 0);
    }

    /// Each periodic transmission is counted for `show bfd counters`.
    /// Nothing counted them, so a session Up for hours read TX 0.
    #[tokio::test]
    async fn each_transmission_is_counted() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(9);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("test".into(), key, SessionParams::default(), tx);
        let disc = bfd.sessions.get_by_key(&key).unwrap().local_disc;
        bfd.on_tx_tick(disc, 1_000_000);
        bfd.on_tx_tick(disc, 1_000_000);
        let stats = bfd.sessions.get_by_key(&key).unwrap().stats;
        assert_eq!((stats.tx_count, stats.tx_failed_count), (2, 0));
    }

    /// The key a session moves to: the same session on interface 7.
    fn on_interface(key: SessionKey, ifindex: u32) -> SessionKey {
        SessionKey { ifindex, ..key }
    }

    /// The state the instance mirrors to a client at subscribe time.
    fn mirrored(rx: &mut mpsc::UnboundedReceiver<BfdEvent>) -> (SessionKey, bfd_packet::State) {
        match rx.try_recv().expect("a mirror event") {
            BfdEvent::StateChange { key, change } => {
                assert_eq!(change.from, change.to, "a mirror, not a transition");
                (key, change.to)
            }
        }
    }

    /// A session whose key changes by the interface alone moves in
    /// place: same discriminators, same state, same counters, the same
    /// timer task, and the client hears the state under the new key.
    /// Nothing about it restarts, so the neighbor sees no change.
    #[tokio::test]
    async fn rekey_moves_the_session_in_place() {
        let mut bfd = fresh_bfd();
        let old = loopback_key(40);
        let new = on_interface(old, 7);
        let (tx, mut rx) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), old, SessionParams::default(), tx.clone());
        assert_eq!(mirrored(&mut rx), (old, bfd_packet::State::Down));
        let disc = {
            let s = bfd.sessions.get_by_key_mut(&old).unwrap();
            s.local_state = bfd_packet::State::Up;
            s.remote_state = bfd_packet::State::Up;
            s.remote_disc = 0x00c0_ffee;
            s.stats.rx_count = 5;
            s.local_disc
        };

        bfd.process_client_req(ClientReq::Rekey {
            client: "bgp".into(),
            old,
            new,
            params: SessionParams::default(),
            notifier: tx,
        });

        assert!(bfd.sessions.get_by_key(&old).is_none());
        let s = bfd.sessions.get_by_key(&new).expect("the session, moved");
        assert_eq!(s.key, new);
        assert_eq!(s.local_disc, disc, "our discriminator is kept");
        assert_eq!(s.remote_disc, 0x00c0_ffee, "and the neighbor's");
        assert_eq!(s.local_state, bfd_packet::State::Up, "and the state");
        assert_eq!(s.stats.rx_count, 5);
        assert_eq!(bfd.sessions.len(), 1);
        // The client is told the state it is in, under the new key.
        assert_eq!(mirrored(&mut rx), (new, bfd_packet::State::Up));
        assert!(rx.try_recv().is_err(), "and no transition");
        // The subscription and the timer task went with it.
        assert!(!bfd.subscribers.contains_key(&old));
        assert!(bfd.subscribers[&new].contains_key("bgp"));
        assert!(!bfd.timer_handles.contains_key(&old));
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        assert!(
            !bfd.timer_handles[&new].cmd_tx.is_closed(),
            "the timer task was not shut down",
        );
    }

    /// The timer task names its session by discriminator, so a tick or
    /// an expiry queued before the move is not lost with the old key: a
    /// lost expiry would leave a dead session Up.
    #[tokio::test]
    async fn timer_events_find_a_moved_session() {
        let mut bfd = fresh_bfd();
        let old = loopback_key(41);
        let new = on_interface(old, 7);
        let (tx, mut rx) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), old, SessionParams::default(), tx.clone());
        let disc = {
            let s = bfd.sessions.get_by_key_mut(&old).unwrap();
            s.local_state = bfd_packet::State::Up;
            s.local_disc
        };
        bfd.rekey("bgp".into(), old, new, SessionParams::default(), tx);
        while rx.try_recv().is_ok() {}

        bfd.on_tx_tick(disc, 300_000);
        assert_eq!(bfd.sessions.get_by_key(&new).unwrap().stats.tx_count, 1);

        bfd.on_detect_expired(disc);
        match rx.try_recv().expect("the expiry takes the session down") {
            BfdEvent::StateChange { key, change } => {
                assert_eq!(key, new, "reported under the key the client holds");
                assert_eq!(change.to, bfd_packet::State::Down);
                assert_eq!(change.diag, bfd_packet::Diag::ControlDetectionTimeExpired);
            }
        }
    }

    /// Someone else still uses the session at the old key: it stays
    /// where it is for them, and the mover gets a session of its own.
    #[tokio::test]
    async fn rekey_of_a_shared_session_leaves_it_and_starts_another() {
        let mut bfd = fresh_bfd();
        let old = loopback_key(42);
        let new = on_interface(old, 7);
        let (tx_bgp, mut rx_bgp) = mpsc::unbounded_channel();
        let (tx_ospf, _rx_ospf) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), old, SessionParams::default(), tx_bgp.clone());
        bfd.subscribe("ospf".into(), old, SessionParams::default(), tx_ospf);
        let disc = bfd.sessions.get_by_key(&old).unwrap().local_disc;
        bfd.sessions.get_by_key_mut(&old).unwrap().local_state = bfd_packet::State::Up;
        while rx_bgp.try_recv().is_ok() {}

        bfd.rekey("bgp".into(), old, new, SessionParams::default(), tx_bgp);

        let kept = bfd.sessions.get_by_key(&old).expect("still there for ospf");
        assert_eq!(kept.local_disc, disc);
        assert_eq!(kept.local_state, bfd_packet::State::Up);
        assert!(bfd.subscribers[&old].contains_key("ospf"));
        assert!(!bfd.subscribers[&old].contains_key("bgp"));
        let fresh = bfd.sessions.get_by_key(&new).expect("a session for bgp");
        assert_ne!(fresh.local_disc, disc, "another session");
        assert_eq!(mirrored(&mut rx_bgp), (new, bfd_packet::State::Down));
    }

    /// The new key already has a session: the mover joins it, and the
    /// one it leaves is torn down as on any last unsubscribe.
    #[tokio::test]
    async fn rekey_onto_a_key_with_a_session_joins_that_one() {
        let mut bfd = fresh_bfd();
        let old = loopback_key(43);
        let new = on_interface(old, 7);
        let (tx_bgp, _rx_bgp) = mpsc::unbounded_channel();
        let (tx_ospf, _rx_ospf) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), old, SessionParams::default(), tx_bgp.clone());
        bfd.subscribe("ospf".into(), new, SessionParams::default(), tx_ospf);
        let theirs = bfd.sessions.get_by_key(&new).unwrap().local_disc;

        bfd.rekey("bgp".into(), old, new, SessionParams::default(), tx_bgp);

        assert!(bfd.sessions.get_by_key(&old).is_none());
        assert!(!bfd.timer_handles.contains_key(&old));
        assert_eq!(bfd.sessions.get_by_key(&new).unwrap().local_disc, theirs);
        assert_eq!(bfd.subscribers[&new].len(), 2);
        assert_eq!(bfd.sessions.len(), 1);
    }

    /// Another address or another hop mode is another session, whatever
    /// the interface: the old one ends and a new one starts in Down.
    #[tokio::test]
    async fn rekey_to_another_address_or_hop_mode_replaces_the_session() {
        let old = loopback_key(44);
        let other_local = SessionKey {
            local: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 200)),
            ifindex: 7,
            ..old
        };
        let other_remote = SessionKey {
            remote: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 201)),
            ifindex: 7,
            ..old
        };
        let other_hop = SessionKey {
            multihop: true,
            ..old
        };
        for new in [other_local, other_remote, other_hop] {
            let mut bfd = fresh_bfd();
            let (tx, mut rx) = mpsc::unbounded_channel();
            bfd.subscribe("bgp".into(), old, SessionParams::default(), tx.clone());
            let disc = bfd.sessions.get_by_key(&old).unwrap().local_disc;
            bfd.sessions.get_by_key_mut(&old).unwrap().local_state = bfd_packet::State::Up;
            while rx.try_recv().is_ok() {}

            bfd.rekey("bgp".into(), old, new, SessionParams::default(), tx);

            assert!(bfd.sessions.get_by_key(&old).is_none(), "{new:?}");
            assert!(bfd.sessions.get_by_disc(disc).is_none(), "{new:?}");
            assert!(!bfd.subscribers.contains_key(&old), "{new:?}");
            assert_eq!(mirrored(&mut rx), (new, bfd_packet::State::Down));
        }
    }

    /// A session with Echo or the in-kernel watchdog is not moved: both
    /// live in the program on its interface. Nor is one that would have
    /// either after the move. The session that replaces it holds the
    /// reference on the eBPF data plane of its own interface, and the
    /// old interface's is given back, also when the new one wants none.
    #[tokio::test]
    async fn rekey_of_an_offloaded_session_replaces_it() {
        let old = echo_key(45);
        let new = on_interface(old, ECHO_TEST_IFINDEX - 1);
        let echo = echo_params(EchoMode::Both, 50, 50);
        let plain = SessionParams::default();
        for (had, wants) in [
            (echo, echo),
            (detect_params(), detect_params()),
            (plain, echo),
            (plain, detect_params()),
            (echo, plain),
            (detect_params(), plain),
        ] {
            let mut bfd = fresh_bfd();
            let (tx, mut rx) = mpsc::unbounded_channel();
            bfd.subscribe("bgp".into(), old, had, tx.clone());
            let disc = bfd.sessions.get_by_key(&old).unwrap().local_disc;
            bfd.sessions.get_by_key_mut(&old).unwrap().local_state = bfd_packet::State::Up;
            while rx.try_recv().is_ok() {}

            bfd.rekey("bgp".into(), old, new, wants, tx);

            assert!(
                bfd.sessions.get_by_disc(disc).is_none(),
                "{had:?} {wants:?}"
            );
            assert_eq!(mirrored(&mut rx), (new, bfd_packet::State::Down));
            assert_eq!(bfd.reflectors.refcount(old.ifindex), 0, "{had:?} {wants:?}");
            assert_eq!(
                bfd.reflectors.refcount(new.ifindex),
                u32::from(wants != plain),
                "{had:?} {wants:?}",
            );
        }
    }

    /// A move to the key the session already has leaves it alone: it is
    /// not unsubscribed first, which would end it.
    #[tokio::test]
    async fn rekey_to_the_same_key_keeps_the_session() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(47);
        let (tx, mut rx) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), key, SessionParams::default(), tx.clone());
        let disc = bfd.sessions.get_by_key(&key).unwrap().local_disc;
        bfd.sessions.get_by_key_mut(&key).unwrap().local_state = bfd_packet::State::Up;
        while rx.try_recv().is_ok() {}

        bfd.rekey("bgp".into(), key, key, SessionParams::default(), tx);

        assert_eq!(bfd.sessions.get_by_key(&key).unwrap().local_disc, disc);
        assert_eq!(mirrored(&mut rx), (key, bfd_packet::State::Up));
    }

    /// A move from a key that has no session is a plain subscribe.
    #[tokio::test]
    async fn rekey_with_no_session_at_the_old_key_subscribes() {
        let mut bfd = fresh_bfd();
        let old = loopback_key(46);
        let new = on_interface(old, 7);
        let (tx, mut rx) = mpsc::unbounded_channel();

        bfd.rekey("bgp".into(), old, new, SessionParams::default(), tx);

        assert!(bfd.sessions.get_by_key(&new).is_some());
        assert!(bfd.subscribers[&new].contains_key("bgp"));
        assert_eq!(mirrored(&mut rx), (new, bfd_packet::State::Down));
    }

    /// A control packet whose received TTL is below a single-hop
    /// session's floor (255, GTSM) is rejected in `on_recv`: the
    /// invalid counter ticks and `handle_packet` never runs.
    #[tokio::test]
    async fn on_recv_drops_below_single_hop_floor() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(8); // multihop: false ⇒ min_ttl 255
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("test".into(), key, SessionParams::default(), tx);
        let disc = bfd.sessions.get_by_key(&key).unwrap().local_disc;

        let packet = bfd_packet::ControlPacket {
            state: bfd_packet::State::Up,
            my_disc: 0x1111_2222,
            your_disc: disc,
            ..bfd_packet::ControlPacket::default()
        };
        let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 8), 49152));
        bfd.on_recv(packet, src, None, 0, 254, false); // single-hop requires 255

        let session = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(session.stats.rx_invalid_count, 1);
        assert_eq!(session.stats.rx_count, 0, "rejected before handle_packet");
        assert_eq!(session.remote_disc, 0, "no peer discriminator learned");
    }

    /// A multihop session accepts a packet whose TTL equals its
    /// relaxed floor — `handle_packet` runs and the peer discriminator
    /// is learned.
    #[tokio::test]
    async fn on_recv_multihop_accepts_relaxed_ttl() {
        let mut bfd = fresh_bfd();
        let mut key = loopback_key(9);
        key.multihop = true;
        let params = SessionParams {
            min_ttl: 254,
            ..SessionParams::default()
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("test".into(), key, params, tx);
        let disc = bfd.sessions.get_by_key(&key).unwrap().local_disc;

        let packet = bfd_packet::ControlPacket {
            state: bfd_packet::State::Down,
            my_disc: 0x3333_4444,
            your_disc: disc,
            ..bfd_packet::ControlPacket::default()
        };
        let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 9), 49152));
        bfd.on_recv(packet, src, None, 0, 254, true); // == floor ⇒ accepted

        let session = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(session.stats.rx_count, 1, "ttl at floor is accepted");
        assert_eq!(session.stats.rx_invalid_count, 0);
        assert_eq!(session.remote_disc, 0x3333_4444);
    }

    /// Regression: a single-hop control packet must never be demuxed
    /// onto a multihop session. A peer running a failing single-hop
    /// session to us keeps emitting Down packets with `your_disc == 0`;
    /// before the hop-type filter those matched our multihop session by
    /// (remote, ifindex) alone and knocked it Down. With the filter the
    /// stray packet finds no single-hop session and is dropped.
    #[tokio::test]
    async fn single_hop_packet_does_not_disturb_multihop_session() {
        let mut bfd = fresh_bfd();
        let mut key = loopback_key(20);
        key.multihop = true;
        let params = SessionParams {
            min_ttl: 254,
            ..SessionParams::default()
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), key, params, tx);
        let disc = bfd.sessions.get_by_key(&key).unwrap().local_disc;

        const FRR_MH_DISC: u32 = 0xaaaa_0001;
        const FRR_SH_DISC: u32 = 0xbbbb_0002;
        let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 20), 49152));

        // Bring the multihop session Up via two multihop packets.
        let down = bfd_packet::ControlPacket {
            state: bfd_packet::State::Down,
            my_disc: FRR_MH_DISC,
            your_disc: 0,
            ..bfd_packet::ControlPacket::default()
        };
        bfd.on_recv(down, src, None, 0, 254, true);
        let up = bfd_packet::ControlPacket {
            state: bfd_packet::State::Up,
            my_disc: FRR_MH_DISC,
            your_disc: disc,
            ..bfd_packet::ControlPacket::default()
        };
        bfd.on_recv(up, src, None, 0, 254, true);

        let session = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(
            session.local_state,
            bfd_packet::State::Up,
            "session came up"
        );
        assert_eq!(session.remote_disc, FRR_MH_DISC);
        assert_eq!(session.stats.rx_count, 2);

        // Stray single-hop Down (your_disc == 0, single-hop transport):
        // no single-hop session exists → dropped, multihop untouched.
        let stray = bfd_packet::ControlPacket {
            state: bfd_packet::State::Down,
            my_disc: FRR_SH_DISC,
            your_disc: 0,
            ..bfd_packet::ControlPacket::default()
        };
        bfd.on_recv(stray, src, None, 0, 255, false);

        let session = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(
            session.local_state,
            bfd_packet::State::Up,
            "stray single-hop packet must not knock the multihop session down",
        );
        assert_eq!(
            session.remote_disc, FRR_MH_DISC,
            "remote discriminator must not be corrupted by the stray packet",
        );
        assert_eq!(session.stats.rx_count, 2, "stray packet not processed");

        // Defence in depth: a single-hop packet echoing our discriminator
        // (discriminator demux path) is rejected by the hop-type guard.
        let stray_disc = bfd_packet::ControlPacket {
            state: bfd_packet::State::Down,
            my_disc: FRR_SH_DISC,
            your_disc: disc,
            ..bfd_packet::ControlPacket::default()
        };
        bfd.on_recv(stray_disc, src, None, 0, 255, false);

        let session = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(session.local_state, bfd_packet::State::Up);
        assert_eq!(session.remote_disc, FRR_MH_DISC);
        assert_eq!(session.stats.rx_count, 2, "guarded packet not processed");
        assert_eq!(
            session.stats.rx_invalid_count, 1,
            "hop-type mismatch on the discriminator path is counted invalid",
        );
    }

    /// Two clients on the same key share one session; neither
    /// observes an extra session creation.
    #[tokio::test]
    async fn two_clients_share_one_session() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(3);

        let (tx_a, _rx_a) = mpsc::unbounded_channel();
        let (tx_b, _rx_b) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), key, SessionParams::default(), tx_a);
        bfd.subscribe("ospf".into(), key, SessionParams::default(), tx_b);

        assert_eq!(bfd.sessions.len(), 1, "subscribers share one session");
        assert_eq!(
            bfd.subscribers
                .get(&key)
                .map(BTreeMap::len)
                .unwrap_or_default(),
            2,
        );
    }

    /// Both subscribers observe a synthetic state-change notification
    /// when the FSM transitions — exercises the broadcast path.
    #[tokio::test]
    async fn broadcast_reaches_every_subscriber() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(4);
        let (tx_a, mut rx_a) = mpsc::unbounded_channel();
        let (tx_b, mut rx_b) = mpsc::unbounded_channel();

        bfd.subscribe("a".into(), key, SessionParams::default(), tx_a);
        bfd.subscribe("b".into(), key, SessionParams::default(), tx_b);

        // Drain the initial Down→Down event from both subscribers.
        let _ = rx_a.recv().await;
        let _ = rx_b.recv().await;

        // Synthesize a transition by feeding handle_event directly.
        let change = bfd
            .sessions
            .get_by_key_mut(&key)
            .unwrap()
            .handle_event(super::super::fsm::Event::Rx {
                remote_state: bfd_packet::State::Down,
            })
            .expect("Down + Rx Down → Init");
        bfd.notify_state_change(key, change);

        let got_a = rx_a.recv().await.expect("a sees Init");
        let got_b = rx_b.recv().await.expect("b sees Init");
        let BfdEvent::StateChange { change: a, .. } = got_a;
        let BfdEvent::StateChange { change: b, .. } = got_b;
        assert_eq!(a.to, bfd_packet::State::Init);
        assert_eq!(b.to, bfd_packet::State::Init);
    }

    /// Unsubscribing one of two clients leaves the session up so the
    /// remaining client keeps receiving events.
    #[tokio::test]
    async fn unsubscribe_one_keeps_session() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(5);

        let (tx_a, _rx_a) = mpsc::unbounded_channel();
        let (tx_b, _rx_b) = mpsc::unbounded_channel();
        bfd.subscribe("a".into(), key, SessionParams::default(), tx_a);
        bfd.subscribe("b".into(), key, SessionParams::default(), tx_b);

        bfd.unsubscribe("a", &key);
        assert!(
            bfd.sessions.get_by_key(&key).is_some(),
            "session must survive while b is still subscribed",
        );
        assert_eq!(
            bfd.subscribers.get(&key).map(BTreeMap::len),
            Some(1),
            "only b remains",
        );
    }

    /// Unsubscribing the last subscriber tears the session down and
    /// removes the per-key subscribers entry.
    #[tokio::test]
    async fn unsubscribe_last_tears_down_session() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(6);

        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("solo".into(), key, SessionParams::default(), tx);
        assert!(bfd.sessions.get_by_key(&key).is_some());

        bfd.unsubscribe("solo", &key);
        assert!(bfd.sessions.get_by_key(&key).is_none());
        assert!(!bfd.subscribers.contains_key(&key));
    }

    /// `unsubscribe_client` drops every session a client holds in one shot —
    /// tearing down those with no other subscriber, keeping a session another
    /// client still holds, and leaving that other client's own sessions
    /// intact. This is the teardown a per-VRF task uses at despawn without
    /// enumerating its own (possibly runtime-added) keys.
    #[tokio::test]
    async fn unsubscribe_client_drops_all_of_one_clients_sessions() {
        let mut bfd = fresh_bfd();
        let k1 = loopback_key(11);
        let k2 = loopback_key(12);
        let shared = loopback_key(13);
        let k_other = loopback_key(14);

        let (tx, _rx) = mpsc::unbounded_channel();
        // "vrf" holds k1, k2, and shares `shared` with "other".
        bfd.subscribe("vrf".into(), k1, SessionParams::default(), tx.clone());
        bfd.subscribe("vrf".into(), k2, SessionParams::default(), tx.clone());
        bfd.subscribe("vrf".into(), shared, SessionParams::default(), tx.clone());
        bfd.subscribe("other".into(), shared, SessionParams::default(), tx.clone());
        // "other" also has its own exclusive session.
        bfd.subscribe("other".into(), k_other, SessionParams::default(), tx);

        bfd.unsubscribe_client("vrf");

        // vrf's exclusive sessions are torn down.
        assert!(bfd.sessions.get_by_key(&k1).is_none());
        assert!(bfd.sessions.get_by_key(&k2).is_none());
        assert!(!bfd.subscribers.contains_key(&k1));
        assert!(!bfd.subscribers.contains_key(&k2));
        // The shared session survives — "other" still subscribes it, alone now.
        assert!(bfd.sessions.get_by_key(&shared).is_some());
        assert_eq!(bfd.subscribers.get(&shared).map(BTreeMap::len), Some(1));
        // "other"'s own session is untouched.
        assert!(bfd.sessions.get_by_key(&k_other).is_some());
    }

    /// process_client_req dispatches Subscribe / Unsubscribe so
    /// channel-based callers (BGP / OSPF / IS-IS in later PRs)
    /// see the same behaviour as the direct method.
    #[tokio::test]
    async fn process_client_req_dispatches() {
        let mut bfd = fresh_bfd();
        let key = loopback_key(7);
        let (tx, _rx) = mpsc::unbounded_channel();

        bfd.process_client_req(ClientReq::Subscribe {
            client: "x".into(),
            key,
            params: SessionParams::default(),
            notifier: tx,
        });
        assert!(bfd.sessions.get_by_key(&key).is_some());

        bfd.process_client_req(ClientReq::Unsubscribe {
            client: "x".into(),
            key,
        });
        assert!(bfd.sessions.get_by_key(&key).is_none());
    }

    /// A received Poll (P) is answered with a Final (F) on the wire
    /// (RFC 5880 §6.8.6). Without this a peer's timer-change Poll
    /// Sequence never completes, which manifested as a BGP/FRR BFD flap
    /// (ControlDetectionTimeExpired) once intervals dropped to 300 ms.
    /// Multi-threaded runtime so the spawned write task can run while
    /// the test blocks on the peer socket's `recv`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn poll_is_answered_with_final() {
        let peer = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind peer");
        peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let peer_port = peer.local_addr().unwrap().port();

        let mut bfd = fresh_bfd();
        let key = SessionKey {
            local: IpAddr::V4(Ipv4Addr::LOCALHOST),
            remote: IpAddr::V4(Ipv4Addr::LOCALHOST),
            ifindex: 0,
            multihop: false,
        };
        let params = SessionParams {
            dst_port: peer_port,
            min_ttl: 255,
            ..SessionParams::default()
        };
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("test".into(), key, params, tx);
        let disc = bfd.sessions.get_by_key(&key).unwrap().local_disc;

        // A pure Poll (P=1, F=0) from the peer.
        let mut pkt = bfd_packet::ControlPacket {
            state: bfd_packet::State::Down,
            detect_mult: 3,
            my_disc: 0x5151_5151,
            your_disc: disc,
            ..bfd_packet::ControlPacket::default()
        };
        pkt.poll = true;
        let src = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, peer_port));
        bfd.on_recv(pkt, src, None, 0, 255, false);

        // The write task must emit a Final (F=1, P=0) response.
        let mut buf = [0u8; 1500];
        let n = peer.recv(&mut buf).expect("final response received");
        let resp = bfd_packet::ControlPacket::parse(&buf[..n]).expect("parse final");
        assert!(resp.final_bit, "response carries Final");
        assert!(!resp.poll, "response clears Poll");
        assert_eq!(resp.your_disc, 0x5151_5151, "echoes the peer discriminator");
    }

    // ---- runtime Echo param updates (`Bfd::update_echo_params`) -------------

    /// An ifindex with no backing interface: `acquire` tracks the refcount
    /// but nothing reaches the data plane (there is no cradle engine under
    /// test), so these tests exercise the bookkeeping in isolation.
    const ECHO_TEST_IFINDEX: u32 = 0xfff0;

    fn echo_key(remote_octet: u8) -> SessionKey {
        SessionKey {
            ifindex: ECHO_TEST_IFINDEX,
            ..loopback_key(remote_octet)
        }
    }

    fn echo_params(echo_mode: EchoMode, rx_ms: u32, tx_ms: u32) -> SessionParams {
        SessionParams {
            echo_mode,
            required_min_echo_rx_us: rx_ms * 1_000,
            echo_transmit_us: tx_ms * 1_000,
            ..SessionParams::default()
        }
    }

    /// Force the §6.8.9 originate gate open: session Up with a peer that
    /// advertises a non-zero Required Min Echo RX Interval.
    fn force_up_with_peer_echo(bfd: &mut Bfd, key: &SessionKey) {
        let s = bfd.sessions.get_by_key_mut(key).unwrap();
        s.local_state = bfd_packet::State::Up;
        s.remote_min_echo_rx_us = 50_000;
    }

    /// Re-subscribing with Echo off applies to the live session — the
    /// `delete … bfd echo-mode` + commit path. The originator stops, the
    /// advertised echo-rx returns to 0 on the next control Tx, and the
    /// reflector reference is released. (Previously a re-Subscribe ignored
    /// `params`, so Echo kept transmitting until the session was
    /// re-established.)
    #[tokio::test]
    async fn resubscribe_turns_echo_off_live() {
        let mut bfd = fresh_bfd();
        let key = echo_key(8);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("isis".into(), key, echo_params(EchoMode::Both, 50, 50), tx);
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 1);
        force_up_with_peer_echo(&mut bfd, &key);
        bfd.echo_originate_reconcile(key);
        assert!(bfd.sessions.get_by_key(&key).unwrap().echo_originating);

        let (tx2, _rx2) = mpsc::unbounded_channel();
        bfd.subscribe("isis".into(), key, echo_params(EchoMode::Off, 0, 0), tx2);

        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(s.echo_mode, EchoMode::Off);
        assert!(
            !s.echo_originating,
            "originator stopped on the live session"
        );
        assert_eq!(s.build_packet().required_min_echo_rx_interval, 0);
        assert_eq!(
            s.echo_transmit_interval_us(),
            0,
            "show reports Echo disabled"
        );
        assert_eq!(
            bfd.reflectors.refcount(ECHO_TEST_IFINDEX),
            0,
            "helper reference released",
        );
    }

    /// Re-subscribing with Echo newly enabled acquires the reflector and
    /// starts originating on a session that is already Up with a
    /// reflecting peer.
    #[tokio::test]
    async fn resubscribe_turns_echo_on_live() {
        let mut bfd = fresh_bfd();
        let key = echo_key(9);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("isis".into(), key, SessionParams::default(), tx);
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 0);
        force_up_with_peer_echo(&mut bfd, &key);

        let (tx2, _rx2) = mpsc::unbounded_channel();
        bfd.subscribe(
            "isis".into(),
            key,
            echo_params(EchoMode::Transmit, 0, 50),
            tx2,
        );

        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(s.echo_mode, EchoMode::Transmit);
        assert_eq!(s.echo_transmit_us, 50_000);
        assert!(s.echo_originating, "originator started on the live session");
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 1);
    }

    /// A live transmit-interval change restarts the originator at the new
    /// rate (del + add toward the helper) without dropping the reflector
    /// reference.
    #[tokio::test]
    async fn resubscribe_retunes_echo_transmit_rate() {
        let mut bfd = fresh_bfd();
        let key = echo_key(10);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe(
            "isis".into(),
            key,
            echo_params(EchoMode::Transmit, 0, 50),
            tx,
        );
        force_up_with_peer_echo(&mut bfd, &key);
        bfd.echo_originate_reconcile(key);
        assert!(bfd.sessions.get_by_key(&key).unwrap().echo_originating);

        let (tx2, _rx2) = mpsc::unbounded_channel();
        bfd.subscribe(
            "isis".into(),
            key,
            echo_params(EchoMode::Transmit, 0, 100),
            tx2,
        );

        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert!(s.echo_originating, "originator restarted, not stopped");
        assert_eq!(s.echo_transmit_us, 100_000);
        assert_eq!(s.echo_transmit_interval_us(), 100_000, "live rate retuned");
        assert_eq!(
            bfd.reflectors.refcount(ECHO_TEST_IFINDEX),
            1,
            "no refcount churn while Echo stays active",
        );
    }

    /// Identical Echo params on re-subscribe are a no-op: no refcount
    /// churn, the originator keeps running undisturbed.
    #[tokio::test]
    async fn resubscribe_same_echo_params_is_noop() {
        let mut bfd = fresh_bfd();
        let key = echo_key(11);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("isis".into(), key, echo_params(EchoMode::Both, 50, 50), tx);
        force_up_with_peer_echo(&mut bfd, &key);
        bfd.echo_originate_reconcile(key);

        let (tx2, _rx2) = mpsc::unbounded_channel();
        bfd.subscribe("isis".into(), key, echo_params(EchoMode::Both, 50, 50), tx2);

        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert!(s.echo_originating, "originator untouched");
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 1);
    }

    /// Control-plane timing stays create-time-only on re-subscribe (a live
    /// change would need an RFC 5880 §6.8.3 Poll Sequence); only the Echo
    /// fields are applied.
    #[tokio::test]
    async fn resubscribe_keeps_control_timing() {
        let mut bfd = fresh_bfd();
        let key = echo_key(12);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("isis".into(), key, SessionParams::default(), tx);

        let retimed = SessionParams {
            desired_min_tx_us: 1_000_000,
            required_min_rx_us: 1_000_000,
            detect_mult: 5,
            ..echo_params(EchoMode::Receive, 50, 0)
        };
        let (tx2, _rx2) = mpsc::unbounded_channel();
        bfd.subscribe("isis".into(), key, retimed, tx2);

        let s = bfd.sessions.get_by_key(&key).unwrap();
        let defaults = SessionParams::default();
        assert_eq!(s.desired_min_tx_us, defaults.desired_min_tx_us);
        assert_eq!(s.required_min_rx_us, defaults.required_min_rx_us);
        assert_eq!(s.detect_mult, defaults.detect_mult);
        assert_eq!(s.echo_mode, EchoMode::Receive, "echo fields did apply");
        assert_eq!(s.required_min_echo_rx_us, 50_000);
    }

    /// Where several clients share one session the last writer's Echo
    /// params win — a second subscriber with Echo off silences the first
    /// subscriber's Echo. (Previously the first writer's params were
    /// frozen for the session's lifetime.)
    #[tokio::test]
    async fn second_subscriber_echo_params_win() {
        let mut bfd = fresh_bfd();
        let key = echo_key(13);
        let (tx_a, _rx_a) = mpsc::unbounded_channel();
        bfd.subscribe(
            "isis".into(),
            key,
            echo_params(EchoMode::Both, 50, 50),
            tx_a,
        );
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 1);

        let (tx_b, _rx_b) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, SessionParams::default(), tx_b);

        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(s.echo_mode, EchoMode::Off, "last writer wins");
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 0);
        assert_eq!(
            bfd.subscribers.get(&key).map(BTreeMap::len),
            Some(2),
            "both clients stay subscribed",
        );
    }

    // ---- expiration-detect offload (`Bfd::detect_offload_reconcile`) --------

    fn detect_params() -> SessionParams {
        SessionParams {
            detect_offload: true,
            ..SessionParams::default()
        }
    }

    /// Force the watchdog gates open: session Up with remote timing learned
    /// (default 300 ms × 3 ⇒ a 900 ms detection time).
    fn force_up_with_remote_timing(bfd: &mut Bfd, key: &SessionKey) {
        let s = bfd.sessions.get_by_key_mut(key).unwrap();
        s.local_state = bfd_packet::State::Up;
        s.remote_detect_mult = 3;
        s.remote_min_tx_us = 300_000;
    }

    /// A single-hop subscribe with detect-offload configured refcounts the
    /// eBPF data plane even with Echo off; the last unsubscribe
    /// releases it. Multihop never does.
    #[tokio::test]
    async fn detect_offload_refcounts_reflector() {
        let mut bfd = fresh_bfd();
        let key = echo_key(30);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, detect_params(), tx);
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 1);
        bfd.unsubscribe("ospf", &key);
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 0);

        let mut mh_key = echo_key(31);
        mh_key.multihop = true;
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("bgp".into(), mh_key, detect_params(), tx);
        assert_eq!(
            bfd.reflectors.refcount(ECHO_TEST_IFINDEX),
            0,
            "multihop never brings the helper up",
        );
    }

    /// The watchdog arms only while Up with the helper confirmed running,
    /// carries the negotiated detection time, retunes when negotiation
    /// changes it, and disarms when the session leaves Up.
    #[tokio::test]
    async fn detect_offload_arms_retunes_and_disarms() {
        let mut bfd = fresh_bfd();
        let key = echo_key(32);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, detect_params(), tx);

        // Up but helper not confirmed → stays in userspace.
        force_up_with_remote_timing(&mut bfd, &key);
        bfd.detect_offload_reconcile(key);
        assert_eq!(
            bfd.sessions.get_by_key(&key).unwrap().kernel_detect_us,
            0,
            "no arming on an unconfirmed helper",
        );

        // Helper confirmed → arm with the negotiated detection time.
        bfd.reflectors.set_ready_for_test(ECHO_TEST_IFINDEX);
        bfd.detect_offload_reconcile(key);
        assert_eq!(
            bfd.sessions.get_by_key(&key).unwrap().kernel_detect_us,
            900_000,
        );

        // Renegotiation (peer slows to 500 ms) retunes the armed value.
        bfd.sessions.get_by_key_mut(&key).unwrap().remote_min_tx_us = 500_000;
        bfd.detect_offload_reconcile(key);
        assert_eq!(
            bfd.sessions.get_by_key(&key).unwrap().kernel_detect_us,
            1_500_000,
        );

        // Leaving Up disarms.
        bfd.sessions.get_by_key_mut(&key).unwrap().local_state = bfd_packet::State::Down;
        bfd.detect_offload_reconcile(key);
        assert_eq!(bfd.sessions.get_by_key(&key).unwrap().kernel_detect_us, 0);
    }

    /// `detect-down` from the helper (the kernel watchdog fired) drives the
    /// session Down with ControlDetectionTimeExpired — the same transition as
    /// the userspace detection timer — and the watchdog disarms.
    #[tokio::test]
    async fn detect_down_drives_session_down() {
        let mut bfd = fresh_bfd();
        let key = echo_key(33);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, detect_params(), tx);
        bfd.reflectors.set_ready_for_test(ECHO_TEST_IFINDEX);
        force_up_with_remote_timing(&mut bfd, &key);
        bfd.detect_offload_reconcile(key);
        let disc = bfd.sessions.get_by_key(&key).unwrap().local_disc;
        assert!(bfd.sessions.get_by_key(&key).unwrap().kernel_detect_us > 0);

        bfd.on_detect_down(disc);

        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(s.local_state, bfd_packet::State::Down);
        assert_eq!(s.local_diag, bfd_packet::Diag::ControlDetectionTimeExpired);
        assert_eq!(s.kernel_detect_us, 0, "watchdog disarmed on Down");
    }

    /// Engine loss (`HelperGone`) reverts armed sessions to userspace
    /// detection without touching their state.
    #[tokio::test]
    async fn helper_gone_reverts_to_userspace_detection() {
        let mut bfd = fresh_bfd();
        let key = echo_key(34);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, detect_params(), tx);
        bfd.reflectors.set_ready_for_test(ECHO_TEST_IFINDEX);
        force_up_with_remote_timing(&mut bfd, &key);
        bfd.detect_offload_reconcile(key);
        assert!(bfd.sessions.get_by_key(&key).unwrap().kernel_detect_us > 0);

        bfd.reflectors.clear_ready_for_test(ECHO_TEST_IFINDEX);
        bfd.on_helper_gone();

        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert_eq!(s.kernel_detect_us, 0, "reverted to userspace detection");
        assert_eq!(
            s.local_state,
            bfd_packet::State::Up,
            "session state untouched by the revert",
        );
    }

    /// Re-subscribing with detect-offload turned off disarms a live watchdog
    /// and releases the helper reference (and vice versa for turning it on).
    #[tokio::test]
    async fn resubscribe_flips_detect_offload_live() {
        let mut bfd = fresh_bfd();
        let key = echo_key(35);
        let (tx, _rx) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, detect_params(), tx);
        bfd.reflectors.set_ready_for_test(ECHO_TEST_IFINDEX);
        force_up_with_remote_timing(&mut bfd, &key);
        bfd.detect_offload_reconcile(key);
        assert!(bfd.sessions.get_by_key(&key).unwrap().kernel_detect_us > 0);
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 1);

        // Turn it off live.
        let (tx2, _rx2) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, SessionParams::default(), tx2);
        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert!(!s.detect_offload);
        assert_eq!(s.kernel_detect_us, 0, "watchdog disarmed");
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 0);

        // And back on: re-acquires and re-arms on the still-Up session.
        let (tx3, _rx3) = mpsc::unbounded_channel();
        bfd.subscribe("ospf".into(), key, detect_params(), tx3);
        let s = bfd.sessions.get_by_key(&key).unwrap();
        assert!(s.detect_offload);
        assert_eq!(s.kernel_detect_us, 900_000, "re-armed live");
        assert_eq!(bfd.reflectors.refcount(ECHO_TEST_IFINDEX), 1);
    }
}

#[cfg(test)]
#[path = "tests/read_tasks.rs"]
mod read_tasks_tests;
