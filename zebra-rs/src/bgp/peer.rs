#![allow(dead_code)]
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use bytes::{Bytes, BytesMut};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
use tokio::sync::watch;

use bgp_packet::*;
use ipnet::{Ipv4Net, Ipv6Net};

use super::peer_key::{PeerKey, PeerOrigin};
use super::peer_map::PeerMap;

use caps::CapAs4;
use caps::CapRefresh;

use crate::bfd::session::{EchoMode, SessionKey, SessionParams};
use crate::bgp::cap::cap_register_recv;
use crate::bgp::route::{route_clean, route_sync};
use crate::bgp::tracing::{Direction, PacketKind};
use crate::bgp::{AdjRib, MainAdjIn, Out};
use crate::bgp::{stale_route_withdraw, timer};
use crate::config::Args;
use crate::context::task::*;
use crate::{bgp_fsm_trace, bgp_packet_trace};

use super::cap::{CapAfiMap, cap_addpath_recv, cap_register_send};
use super::inst::Message;
use super::route::LocalRib;
use super::route::route_from_peer;
use super::{BGP_PORT, PolicyListValue, PrefixSetValue};
use super::{Bgp, BgpAttrStore, InOuts};

#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub enum State {
    Idle,
    Connect,
    Active,
    OpenSent,
    OpenConfirm,
    Established,
}

/// Milliseconds on a process-local monotonic clock. Feeds the
/// wire-liveness stamp shared between reader tasks and the FSM
/// ([`Peer::last_rx_ms`]); 0 is reserved there for "never received",
/// so this never returns 0.
pub fn monotonic_ms() -> u64 {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    (EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64).max(1)
}

/// Which side opened the TCP connection. Required for RFC 4271 §6.8
/// collision resolution: the BGP-Identifier comparison picks the
/// surviving connection by role (the higher-ID endpoint's initiated
/// connection wins).
#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub enum Role {
    /// We initiated the connect.
    Active,
    /// Peer initiated; we accepted.
    Passive,
}

/// Identity of one TCP connection of a peer (one reader/writer
/// spawn), minted by [`Peer::alloc_conn_id`]. Events from a
/// connection carry its `ConnId`; the FSM resolves the id against the
/// peer's *current* slots at dispatch time ([`resolve_conn`]).
/// Identity must travel with the connection rather than as a role tag
/// baked into the reader at spawn: §6.8 promotion moves a connection
/// between slots while its reader keeps running, and a torn-down
/// connection's last events can still sit in the queue — both
/// misroute under a baked tag (a promoted conn's KEEPALIVEs were
/// ignored and its death never tore the session down).
pub type ConnId = u64;

/// Which slot a connection's event resolves to — the dispatch-time
/// product of [`resolve_conn`], never baked into a task. `Primary` is
/// the connection currently owning `Peer::packet_tx` and
/// `Peer::task.{reader,writer}`. `Collision` is the parallel
/// connection held in `Peer::collision` during §6.8 resolution.
#[derive(Debug, Eq, PartialEq, Clone, Copy)]
pub enum ConnTag {
    Primary,
    Collision,
}

/// Parallel TCP connection held while RFC 4271 §6.8 collision
/// resolution is pending. Mirrors the primary connection's
/// reader/writer/packet_tx triple plus the originating role so the
/// BGP-Identifier comparison can pick the winner.
#[derive(Debug)]
pub struct CollisionConn {
    pub snmp: super::snmp::Connection,
    /// This connection's identity; becomes `Peer::primary_conn_id` if
    /// it wins §6.8 resolution and is promoted.
    pub conn_id: ConnId,
    pub packet_tx: UnboundedSender<BytesMut>,
    pub reader: Task<()>,
    pub writer: Task<()>,
    pub role: Role,
    /// Endpoint addresses of this collision conn, written into
    /// `peer.param` if it wins §6.8 resolution and is promoted —
    /// `show bgp neighbor`' Local/Foreign host lines must
    /// describe the surviving connection, not the primary it
    /// replaced.
    pub local_addr: Option<SocketAddr>,
    pub remote_addr: Option<SocketAddr>,
    /// The remote's OPEN on this conn, held while this conn loses §6.8 to
    /// a primary whose own OPEN has yet to arrive: that primary may be
    /// dead. Processed if this conn takes the session over
    /// (`fall_back_to_collision`).
    pub open: Option<OpenPacket>,
    /// The timer of this conn. Until the remote's OPEN comes on it, the
    /// hold timer of OpenSent: our OPEN went out on it when it was
    /// parked ([`fsm_collision_hold_timer_expires`]). Once that OPEN is
    /// held (`open`), the time the primary has left to deliver its own
    /// ([`fsm_held_open_timer_expires`]). Held for its `Drop`, which
    /// stops it when the conn leaves the slot.
    #[allow(dead_code)]
    pub hold_timer: Timer,
}

impl State {
    pub fn to_str(self) -> &'static str {
        match self {
            Self::Idle => "Idle",
            Self::Connect => "Connect",
            Self::Active => "Active",
            Self::OpenSent => "OpenSent",
            Self::OpenConfirm => "OpenConfirm",
            Self::Established => "Established",
        }
    }

    pub fn is_established(&self) -> bool {
        *self == State::Established
    }
}

#[derive(Debug)]
pub enum Event {
    ConfigUpdate,          // 0
    Start,                 // 1
    Stop,                  // 2
    ConnRetryTimerExpires, // 9
    HoldTimerExpires,      // 10
    /// The OpenSent hold timer of a connection parked for RFC 4271 §6.8
    /// ([`CollisionConn::hold_timer`]): the remote's OPEN did not come
    /// on it.
    CollisionHoldTimerExpires(ConnId),
    /// The time the primary connection had to deliver its OPEN, once
    /// the remote's came on the parked connection named here and was
    /// held ([`timer::HELD_OPEN_TIME`]), is over.
    HeldOpenTimerExpires(ConnId),
    KeepaliveTimerExpires, // 11
    IdleHoldTimerExpires,  // 13
    Connected(TcpStream),  // 17
    ConnFail(ConnId),      // 18
    /// An active dial failed before any connection existed, so no
    /// `ConnId` was ever minted. Handled only in Connect — a stale
    /// dial failure must not tear down a session that superseded it.
    DialFail,
    BGPOpen(ConnId, OpenPacket), // 19
    /// The octets of the OPEN the [`Event::BGPOpen`] that follows was
    /// parsed from. They are kept for a BMP Peer Up
    /// ([`super::bmp::open_log::OpenLog`]) and mean nothing to the FSM.
    BGPOpenRaw(ConnId, Bytes),
    NotifMsg(ConnId, NotificationPacket), // 25
    KeepAliveMsg(ConnId),                 // 26
    UpdateMsg(UpdatePacket),              // 27
    /// A received UPDATE failed to parse with an error whose action is
    /// session reset (RFC 4271 §6.3, RFC 7606). Carries the connection it
    /// arrived on and the NOTIFICATION code, subcode, and Data field. The
    /// reader emits it before the connection drops; the FSM sends the
    /// NOTIFICATION on that connection and goes Idle.
    UpdateError(ConnId, NotifyCode, u8, Vec<u8>),
    /// `maximum-prefix`: the accepted count passed the limit. The FSM sends
    /// Cease/1 and holds the peer in Idle.
    MaxPrefixExceeded(super::max_prefix::MaxPrefixExceeded),
    /// Re-judge `maximum-prefix`: its config or the inbound policy changed.
    MaxPrefixCheck,
    /// The `maximum-prefix restart` hold is over.
    MaxPrefixRestartExpires,
    // RFC 2918 Route Refresh receive. Carries the AFI/SAFI from the
    // wire (raw u16/u8) so unknown-AF refreshes still dispatch
    // through the FSM rather than tearing the session down.
    RouteRefreshMsg(u16, u8),
    StaleTimerExpires(AfiSafi),
    AdvTimerVpnv4Expires,
    AdvTimerVpnv6Expires,
    AdvTimerEvpnExpires,
}

/// Why the last established session ended — FRR's `PEER_DOWN_*`
/// analog, shown as `Last reset …, due to <reason>` in
/// `show bgp neighbor`. Initiators that know the cause park it in
/// [`Peer::down_reason`] just before sending `Event::Stop`
/// (fast-external-failover, BFD-down, `clear … hard`); causes the FSM
/// can see for itself are derived from the triggering event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerDownReason {
    /// fast-external-failover: the session's interface went down.
    InterfaceDown,
    /// BFD declared the forwarding path dead (RFC 5882 §5).
    BfdDown,
    /// RFC 4271 hold timer expired.
    HoldTimerExpired,
    /// The peer sent a NOTIFICATION.
    NotificationReceived,
    /// The TCP connection failed (reset / EOF / unreachable).
    ConnectionFailed,
    /// A received UPDATE failed validation (NOTIFICATION sent).
    UpdateError,
    /// Operator `clear bgp … hard`.
    AdminReset,
    /// A neighbor knob change bounced the session.
    ConfigChange,
    /// Our BGP router-id changed: the session is reset so the neighbor
    /// learns the new identifier from our next OPEN.
    RouterIdChange,
    /// The VRF the session ran in was deleted.
    VrfDeleted,
    /// The neighbor exceeded `maximum-prefix` (NOTIFICATION sent).
    MaximumPrefix,
    /// The FSM left Established on an event with no self-evident cause.
    Unknown,
}

impl PeerDownReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InterfaceDown => "Interface down",
            Self::BfdDown => "BFD down",
            Self::HoldTimerExpired => "Hold timer expired",
            Self::NotificationReceived => "NOTIFICATION received",
            Self::ConnectionFailed => "TCP connection failed",
            Self::UpdateError => "Update error",
            Self::AdminReset => "Admin. reset",
            Self::ConfigChange => "Config change",
            Self::RouterIdChange => "Router ID changed",
            Self::VrfDeleted => "VRF deleted",
            Self::MaximumPrefix => "Maximum prefix exceeded",
            Self::Unknown => "Unknown",
        }
    }

    /// The cause implied by the FSM event that ended the session, for
    /// events whose meaning is self-evident. `Event::Stop` maps to
    /// `ConfigChange`: every Stop initiator with a more specific cause
    /// (clear / BFD / failover) parks it in [`Peer::down_reason`]
    /// first, so an unattributed Stop is a config-driven bounce.
    fn from_event(event: &Event) -> Option<Self> {
        match event {
            Event::Stop => Some(Self::ConfigChange),
            Event::HoldTimerExpires => Some(Self::HoldTimerExpired),
            Event::ConnFail(_) | Event::DialFail => Some(Self::ConnectionFailed),
            Event::NotifMsg(..) => Some(Self::NotificationReceived),
            Event::UpdateError(..) => Some(Self::UpdateError),
            Event::MaxPrefixExceeded(..) => Some(Self::MaximumPrefix),
            _ => None,
        }
    }
}

pub enum FsmEffect {
    None,
    RouteUpdate(UpdatePacket),
    StaleExpire(AfiSafi),
    // Peer asked us to re-send the Adj-RIB-Out for an AFI/SAFI
    // (RFC 2918). The current implementation re-runs the full
    // soft-out replay across every negotiated AFI/SAFI rather than
    // narrowing to the requested one — over-eager but correct, and
    // simpler than threading AFI/SAFI through the route layer. The
    // (afi, safi) pair is kept in the variant so a future revision
    // can do the targeted version without an FSM change.
    RouteRefreshRecv { afi: u16, safi: u8 },
    MaxPrefixCheck,
}

#[derive(Debug, Default)]
pub struct PeerTask {
    pub connect: Option<Task<()>>,
    pub reader: Option<Task<()>>,
    pub writer: Option<Task<()>>,
}

#[derive(Debug, Default)]
pub struct PeerTimer {
    pub idle_hold_timer: Option<Timer>,
    pub connect_retry: Option<Timer>,
    pub hold_timer: Option<Timer>,
    pub keepalive: Option<Timer>,
    pub min_as_origin: Option<Timer>,
    pub min_route_adv: Option<Timer>,
    pub stale_timer: BTreeMap<AfiSafi, Timer>,
    /// Ends the Idle hold after a `maximum-prefix` overflow.
    pub max_prefix_restart: Option<Timer>,
}

#[derive(Serialize, Debug, Default, Clone, Copy)]
pub struct PeerCounter {
    pub sent: u64,
    pub rcvd: u64,
}

/// The UPDATEs of a session whose routes were not taken, by what was
/// wrong with them, counted from the moment the session reached
/// Established. The counters wrap. A BMP Statistics Report carries them
/// (RFC 7854 §4.8).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UpdateFaults {
    /// UPDATEs refused for the router's own AS in the AS_PATH.
    pub as_path_loops: u32,
    /// UPDATEs refused for an ORIGINATOR_ID that is the router's own
    /// (RFC 4456 §8).
    pub originator_id_loops: u32,
    /// UPDATEs refused for the router's own id in the CLUSTER_LIST.
    pub cluster_list_loops: u32,
    /// UPDATEs whose routes were taken as withdrawn (RFC 7606 §2).
    pub treat_as_withdraw_updates: u32,
    /// The routes those UPDATEs announced.
    pub treat_as_withdraw_prefixes: u32,
}

impl UpdateFaults {
    /// An UPDATE was refused for a loop.
    pub fn looped(&mut self, which: super::route::InboundLoop) {
        use super::route::InboundLoop;
        let counter = match which {
            InboundLoop::AsPath => &mut self.as_path_loops,
            InboundLoop::OriginatorId => &mut self.originator_id_loops,
            InboundLoop::ClusterList => &mut self.cluster_list_loops,
        };
        *counter = counter.wrapping_add(1);
    }

    /// The `prefixes` routes an UPDATE announced were taken as withdrawn.
    pub fn treated_as_withdraw(&mut self, prefixes: usize) {
        self.treat_as_withdraw_updates = self.treat_as_withdraw_updates.wrapping_add(1);
        self.treat_as_withdraw_prefixes = self
            .treat_as_withdraw_prefixes
            .wrapping_add(prefixes as u32);
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum PasswordEncoding {
    #[default]
    Clear,
    Encrypted,
}

#[derive(Debug, Default, Clone)]
pub struct PeerTransportConfig {
    pub passive: bool,
    /// The address this neighbor's session is sourced from: bound
    /// before the connect ([`peer_connect`]) and taken as the local
    /// address of its BFD session. `update-source <address>` puts the
    /// address here as it is; `update-source <interface>` puts here
    /// what the interface gives ([`super::update_source::resolve`]),
    /// which `config::update_source_resolve` keeps current. `None`
    /// without [`Self::update_source_if`] leaves the choice to the
    /// kernel; `None` with it is a neighbor that waits
    /// ([`Peer::update_source_pending`]).
    pub update_source: Option<IpAddr>,
    /// `update-source <interface>`: the interface
    /// [`Self::update_source`] is taken from. `None` for the address
    /// form and when there is no statement.
    pub update_source_if: Option<String>,
    /// `port <1-65535>` (FRR `neighbor X port`): TCP destination port
    /// used when this router actively dials the neighbor. `None` is
    /// the IANA default [`BGP_PORT`] (179); deleting the leaf returns
    /// to it. Consulted only by [`peer_start_connection`] — inbound
    /// connections are matched to their neighbor by source address,
    /// never by port, so the listener side ignores this (move the
    /// listener with the instance-level `router bgp port` instead).
    /// A change bounces a live session (FRR `peer_change_reset`) so
    /// the new port takes effect immediately. See
    /// `zebra-bgp-transport.yang`.
    pub port: Option<u16>,
    /// GTSM / `ttl-security` (RFC 5082, originally RFC 3682): when set,
    /// this neighbor is treated as directly connected. Every BGP packet
    /// leaves with IP TTL / IPv6 Hop Limit 255 and inbound packets are
    /// accepted only at 255 (kernel `IP_MINTTL` / `IPV6_MINHOPCOUNT`).
    /// The options are installed on the session socket in
    /// [`fsm_connected`], the common active/passive convergence point,
    /// so one site covers both roles. Always 255 — there is no
    /// configurable hop count (the YANG node is a presence container). Mutually
    /// exclusive with ebgp-multihop. See `zebra-bgp-transport.yang`.
    pub ttl_security: bool,
    /// eBGP multihop TTL (`ebgp-multihop N`, RFC 4271 operational
    /// practice). `Some(n)` raises this eBGP session's egress IP TTL /
    /// IPv6 Hop Limit to `n` so a peer up to `n` hops away is reachable;
    /// `None` (the default) leaves a directly-connected eBGP peer at the
    /// `DEFAULT_EBGP_TTL` of 1. Ignored for iBGP (always 255) and
    /// overridden by `ttl_security` (255). Resolved by
    /// [`Peer::session_ttl`] and applied in [`fsm_connected`] /
    /// `peer_connect`. See `zebra-bgp-transport.yang`.
    pub ebgp_multihop: Option<u8>,
    /// `tcp-mss <1-65535>`: cap the TCP Maximum Segment Size on this
    /// neighbor's connection. `Some(n)` is installed on the active
    /// connect socket before `connect(2)` (`peer_connect`) and folded
    /// into the listener's minimum (`config::apply_tcp_mss_refresh_all`)
    /// so a passively-accepted child inherits it; both must precede the
    /// TCP handshake because `getsockopt(TCP_MAXSEG)` on an established
    /// socket returns the already-negotiated MSS. `None` leaves the
    /// kernel default (path-MTU derived). A change does not bounce a live
    /// session — like FRR, the new value takes effect on the next
    /// connect, so a `clear` is needed to apply it now. See `super::mss`
    /// and `zebra-bgp-transport.yang`.
    pub tcp_mss: Option<u16>,
    /// `disable-connected-check` (RFC 4271 operational practice). When
    /// `false` (the default), a single-hop eBGP session — egress TTL 1,
    /// i.e. neither `ebgp_multihop` nor `ttl_security` set — is only
    /// dialed when the neighbor's address is on a directly-connected
    /// subnet (FRR `shared_network`). When `true`, that requirement is
    /// dropped so the session can reach a non-connected address (e.g. a
    /// loopback one L2 hop away) while keeping TTL 1. Ignored for iBGP and
    /// for multihop / GTSM sessions (they are never gated). Consulted by
    /// [`Peer::connected_check_ok`]. See `zebra-bgp-transport.yang`.
    pub disable_connected_check: bool,
    /// `ip-transparent` (FRR 10.4): set IP_TRANSPARENT /
    /// IPV6_TRANSPARENT on this neighbor's TCP socket so the session
    /// can use a local address the host does not own. Applied on the
    /// active connect socket before bind() (`peer_connect`, gated on
    /// `update_source` being set — without a foreign source there is
    /// nothing to liberate) and folded onto the shared listener while
    /// any peer of the address family has it
    /// (`config::apply_ip_transparent_refresh_all`). A change bounces a
    /// live session (FRR `peer_change_reset`) — the option must precede
    /// bind()/connect(). See `super::transparent` and
    /// `zebra-bgp-transport.yang`.
    pub ip_transparent: bool,
    // TCP MD5 (RFC 2385) shared secret. When Some, installed on the
    // listening socket (for the peer's address) and on the active
    // TcpSocket before connect(). The encoding determines how the
    // bytes are interpreted when the kernel key is derived. See
    // zebra-bgp-auth.yang `tcp-md5`.
    pub md5_password: Option<String>,
    pub md5_encoding: PasswordEncoding,
    // TCP-AO (RFC 5925 / RFC 5926) configuration. When Some, the key
    // chain is resolved at connect/listen time and installed via
    // TCP_AO_ADD_KEY. MD5 and AO are mutually exclusive per session;
    // enforcement is at commit.
    pub ao_config: Option<super::auth::AoConfig>,
    // Resolved AO key selected from `ao_config`'s referenced chain.
    // Recomputed whenever ao_config or the chain changes; the active
    // side in peer_connect applies it directly.
    pub resolved_ao_key: Option<super::auth::ResolvedAoKey>,
}

/// Per-neighbor BFD attachment recorded from
/// `set router bgp neighbor <addr> bfd { enabled | multihop |
/// minimum-ttl }` (zebra-bgp-bfd.yang). The configuration is
/// stored here; `enabled` flips translate into subscribe / unsubscribe
/// calls on the BFD instance via `bfd::inst::Bfd::client_req_tx`.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PeerBfdConfig {
    /// Activate BFD. `None` ⇒ inherit the instance-level
    /// `router bgp { bfd { enabled } }`; `Some(false)` opts this neighbor out
    /// of a blanket instance enable. Off if unset everywhere.
    pub enable: Option<bool>,
    /// Hop-mode override. `None` (the default) means "infer": the
    /// session is multihop iff the BGP session is iBGP, mirroring FRR's
    /// `PEER_IS_MULTIHOP`. `Some(true)`/`Some(false)` force it — used
    /// for eBGP-over-loopback until a dedicated `ebgp-multihop` knob
    /// exists. See [`Peer::bfd_multihop`]. Per-neighbor only (not inherited).
    pub multihop: Option<bool>,
    /// Multihop minimum received TTL (RFC 5883). `None` falls back to
    /// [`crate::bfd::socket::BFD_MULTIHOP_DEFAULT_MIN_TTL`]. Ignored for
    /// single-hop sessions (GTSM requires 255 unconditionally).
    pub minimum_ttl: Option<u8>,
    /// BFD Echo role (`transmit` / `receive` / `both`); `None` ⇒ inherit
    /// (off if unset everywhere). **Single-hop only** — RFC 5883 multihop has
    /// no Echo, so this is inert on multihop sessions (iBGP / multihop eBGP).
    pub echo_mode: Option<EchoMode>,
    /// Echo transmit interval (ms); `None` ⇒ [`DEFAULT_ECHO_INTERVAL_MS`].
    pub echo_transmit_ms: Option<u32>,
    /// Advertised Required Min Echo RX (ms); `None` ⇒
    /// [`DEFAULT_ECHO_INTERVAL_MS`].
    pub echo_receive_ms: Option<u32>,
    /// Offload control-packet expiration detection (RFC 5880 §6.8.4) to the
    /// XDP data plane once the session is Up. Single-hop only —
    /// inert on multihop sessions (the helper attaches per interface).
    /// `None` ⇒ inherit (hard default `false`: detection in userspace).
    pub detect_offload: Option<bool>,
}

/// FRR default Echo interval (ms) — the hard default for the Echo intervals
/// when unset at every level.
pub const DEFAULT_ECHO_INTERVAL_MS: u32 = 50;

/// Effective BFD Echo settings for a neighbor after merging its per-neighbor
/// `bfd {}` over the instance-level default. (Hop-mode / min-ttl are
/// per-neighbor and not part of this merge.)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedPeerBfd {
    pub enable: bool,
    pub echo_mode: Option<EchoMode>,
    pub echo_transmit_ms: u32,
    pub echo_receive_ms: u32,
    pub detect_offload: bool,
}

impl PeerBfdConfig {
    /// Resolve `self` (per-neighbor) over `default` (instance-level
    /// `router bgp { bfd {} }`), per leaf, for the inheritable bits
    /// (enable + Echo + detect-offload). Hop-mode / min-ttl stay
    /// per-neighbor (read directly).
    pub fn resolve(&self, default: &PeerBfdConfig) -> ResolvedPeerBfd {
        ResolvedPeerBfd {
            enable: self.enable.or(default.enable).unwrap_or(false),
            echo_mode: self.echo_mode.or(default.echo_mode),
            echo_transmit_ms: self
                .echo_transmit_ms
                .or(default.echo_transmit_ms)
                .unwrap_or(DEFAULT_ECHO_INTERVAL_MS),
            echo_receive_ms: self
                .echo_receive_ms
                .or(default.echo_receive_ms)
                .unwrap_or(DEFAULT_ECHO_INTERVAL_MS),
            detect_offload: self
                .detect_offload
                .or(default.detect_offload)
                .unwrap_or(false),
        }
    }
}

/// Default occurrence budget for a bare `allowas-in` (FRR parity).
pub const ALLOWAS_IN_DEFAULT_COUNT: u8 = 3;

/// Per-neighbor `allowas-in` mode (zebra-bgp-allowas-in.yang). Relaxes
/// the RFC 4271 inbound AS_PATH loop check so routes carrying the local
/// AS are accepted. `None` on [`PeerConfig`] means the strict check
/// applies (the default).
/// Serializes as `{"mode":"count","count":N}` or `{"mode":"origin"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "mode", content = "count", rename_all = "lowercase")]
pub enum AllowAsIn {
    /// Accept while the local AS appears at most this many times in the
    /// AS_PATH (CLI `allowas-in` / `allowas-in count <1-10>`, default
    /// [`ALLOWAS_IN_DEFAULT_COUNT`]).
    Count(u8),
    /// Accept only when the local AS appears solely as the originating
    /// (right-most) AS (CLI `allowas-in origin`).
    Origin,
}

/// Per-neighbor `remove-private-as` mode (zebra-bgp-remove-private-as.yang).
/// FRR exposes four CLI forms; they collapse to two orthogonal
/// modifiers on the egress AS_PATH transform (eBGP only):
///
/// - `all` (`false` by default): when `false` the strip only runs if the
///   *entire* AS_PATH is private (FRR's bare `remove-private-AS`); when
///   `true` it runs even on a mixed public/private path
///   (`remove-private-AS all`).
/// - `replace_as` (`false` by default): when `false` each private AS is
///   dropped from the path; when `true` it is rewritten to the local AS
///   instead (`remove-private-AS [all] replace-AS`).
///
/// In every form the neighbor's own AS is preserved so its RFC 4271 loop
/// check still works. `None` on [`PeerConfig`] disables the feature.
/// Serializes flat as `{"all":bool,"replace_as":bool}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct RemovePrivateAs {
    pub all: bool,
    pub replace_as: bool,
}

/// Per-neighbor `local-as` (zebra-bgp-local-as.yang): present a
/// substitute AS number to this neighbor instead of the router's
/// global AS — the RFC 7705 AS-migration tool. The bare form changes
/// three planes of the session:
///
/// - OPEN: the My-AS field (and the AS4 capability) carry
///   [`Self::as_number`];
/// - outbound eBGP updates: the real AS is prepended first, then the
///   substitute (the receiver sees `substitute, real, …`);
/// - inbound updates from this peer: the substitute is prepended at
///   ingress so the rest of the network still sees the path through
///   the old AS.
///
/// The three boolean modifiers are independent, one per plane
/// (`no_prepend` = inbound, `replace_as` = outbound, `dual_as` =
/// session); FRR's CLI nests them but its northbound model does not.
/// `None` on [`PeerConfig`] disables the feature. The substitute must
/// differ from the router's global AS (config-callback-enforced).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct LocalAs {
    /// The substitute AS presented to this neighbor.
    pub as_number: u32,
    /// Inbound: skip the ingress prepend of the substitute AS on
    /// routes received from this neighbor.
    pub no_prepend: bool,
    /// Outbound: prepend only the substitute AS, hiding the real AS.
    pub replace_as: bool,
    /// Session: allow the neighbor to peer with either the real AS or
    /// the substitute — a Bad Peer AS NOTIFICATION makes the next OPEN
    /// retry with the other AS number (see
    /// [`Peer::local_as_dual_fallback`]).
    pub dual_as: bool,
}

#[derive(Debug, Clone)]
pub struct PeerConfig {
    pub transport: PeerTransportConfig,
    pub four_octet: bool,
    pub extended_message: bool,
    /// Effective multiprotocol family set — what the next OPEN
    /// advertises. Presence means enabled. Recomputed by
    /// [`super::neighbor_group::recompute_peer_mp`] as
    /// default (IPv4 unicast) < group opinions < [`Self::mp_explicit`];
    /// for a peer with no group reference it equals default + explicit.
    pub mp: AfiSafis<bool>,
    /// Verbatim per-peer `afi-safi <name> enabled <bool>` statements.
    /// Kept separately from the effective [`Self::mp`] so a referenced
    /// neighbor-group's opinions can be merged underneath them ("any
    /// field set explicitly on the neighbor wins") and re-merged when
    /// the group changes.
    pub mp_explicit: BTreeMap<AfiSafi, bool>,
    /// Verbatim per-peer `afi-safi <name> next-hop-self <bool>`
    /// statements — same explicit-vs-effective split as
    /// [`Self::mp_explicit`]; the effective value lives in
    /// [`Self::sub`].
    pub nhs_explicit: BTreeMap<AfiSafi, bool>,
    /// Verbatim per-peer statements for the whole-session knobs a
    /// `neighbor-group` can supply (passive, update-source,
    /// ttl-security, …). Same explicit-vs-effective split: the
    /// effective values live in their usual homes
    /// ([`Self::transport`], [`Self::allowas_in`], `Peer` fields, …),
    /// re-resolved through
    /// [`super::neighbor_group::resolve_knob`] whenever either side
    /// changes.
    pub knobs_explicit: super::neighbor_group::InheritableKnobs,
    pub llgr: AfiSafis<LlgrValue>,
    /// Verbatim per-peer `afi-safi <name> add-path <mode>` statements —
    /// same explicit-vs-effective split as [`Self::nhs_explicit`]; the
    /// effective value lives in [`Self::addpath`], resolved against a
    /// referenced neighbor-group's per-family opinion by
    /// [`super::neighbor_group::resolve_add_path`].
    /// Instance-level graceful restart, resolved from `Bgp` at config
    /// time. Layered UNDER the per-family `sub[af].graceful_restart`
    /// statements, which continue to win.
    pub gr_global: GracefulRestartGlobal,
    pub addpath_explicit: BTreeMap<AfiSafi, AddPathSendReceive>,
    pub addpath: AfiSafis<AddPathValue>,
    pub route_refresh: bool,
    // When true, the peer's pre-policy Adj-RIB-In is replayed locally
    // on `clear ... soft in` instead of (or in addition to) sending a
    // Route Refresh. Lets policy changes take effect without a session
    // bounce when the peer doesn't support RFC 2918, at the cost of
    // keeping received UPDATEs in memory.
    pub soft_reconfig_in: bool,
    /// BGP-PIC next-hop-gated route retention (`neighbor X pic-retention`).
    /// When `true`, a session-down marks this peer's VPN routes stale and
    /// keeps them while their next hop stays NHT-reachable, instead of
    /// withdrawing immediately. Used by IS-IS Mirror SID egress *node*
    /// protection so the ingress keeps forwarding toward the failed
    /// egress's SID (held alive + redirected by the PLR's IGP retention).
    pub pic_retention: bool,
    /// Per-neighbor BGP Flow Specification validation toggle (RFC 9117).
    /// `true` (default) validates received flow specs against the
    /// unicast RIB before re-advertising them; `false` accepts every
    /// flow spec from this neighbor as feasible (trusted controller).
    pub flowspec_validation: bool,
    pub timer: timer::Config,
    pub sub: BTreeMap<AfiSafi, PeerSubConfig>,
    /// Reference to a `neighbor-group` (zebra-bgp-neighbor-group.yang)
    /// whose attributes this peer should inherit. Recorded on
    /// `set router bgp neighbor <addr> neighbor-group <name>`. The
    /// peer's `remote_as` is resolved from the group when the operator
    /// has not set it explicitly on the neighbor; the `remote_as_inherited`
    /// flag below tracks which side won.
    pub neighbor_group: Option<String>,
    /// `true` when [`Peer::remote_as`] was populated from the
    /// referenced [`Self::neighbor_group`] rather than from an
    /// explicit per-peer `remote-as`. Used by the group-side and
    /// per-peer config callbacks to decide whether a change to the
    /// group should propagate (or unset) the peer's remote-as.
    pub remote_as_inherited: bool,
    /// `neighbor X enabled false`: administratively shut down. The session
    /// is ended and the peer is neither dialed nor accepted until the
    /// statement goes or turns true. Part of [`Peer::is_dialable`], so
    /// every gate that keeps an unresolved peer quiet keeps this one quiet.
    pub shutdown: bool,
    /// `remote-as external` (an `interface-neighbor` only, FRR's
    /// shorthand): any AS other than ours is accepted. [`Peer::remote_as`]
    /// holds the placeholder 0 until the neighbor's OPEN supplies the AS,
    /// and every OPEN is judged against our own AS instead of a stored
    /// one, so a neighbor re-cabled to another AS still comes up.
    pub remote_as_external: bool,
    /// BFD attachment for this neighbor.
    pub bfd: PeerBfdConfig,
    /// Per-neighbor `allowas-in` (zebra-bgp-allowas-in.yang). `None`
    /// keeps the strict RFC 4271 inbound AS_PATH loop check.
    pub allowas_in: Option<AllowAsIn>,
    /// Effective `afi-safi evpn default-encapsulation`: the neighbor's own,
    /// else the neighbor-group's.
    pub evpn_default_encap: Option<EvpnDefaultEncap>,
    /// Effective per-family `maximum-prefix`: the explicit block below,
    /// else the neighbor-group's. Empty when no limit applies.
    pub max_prefix: BTreeMap<AfiSafi, super::max_prefix::MaxPrefixConfig>,
    /// The neighbor's own `maximum-prefix` statements, verbatim.
    pub max_prefix_explicit: BTreeMap<AfiSafi, super::max_prefix::MaxPrefixConfig>,
    /// Per-neighbor `as-override` (zebra-bgp-as-override.yang). When
    /// `true`, the peer's own AS is replaced with the local AS in the
    /// AS_PATH of every outbound eBGP UPDATE (before the local-AS
    /// prepend), so the receiver's RFC 4271 loop check accepts routes
    /// that have transited its own AS. Ignored for iBGP peers (which do
    /// not prepend). Default `false`.
    pub as_override: bool,
    /// `rpki accept-state-community`: take the state of a route this
    /// neighbor sends from its RFC 8097 community while this router has
    /// no VRPs of its own, and keep the community from an eBGP neighbor
    /// rather than drop it. Default `false`.
    pub rpki_accept_state_community: bool,
    /// `rpki send-state-community`: attach the RFC 8097 community, with
    /// the state of the route as this router has it, to the IPv4 and IPv6
    /// unicast routes sent to this neighbor. Default `false`.
    pub rpki_send_state_community: bool,
    /// Per-neighbor `remove-private-as` (zebra-bgp-remove-private-as.yang).
    /// `None` leaves the AS_PATH untouched; `Some` strips (or, with
    /// `replace_as`, rewrites) private ASNs from every outbound eBGP
    /// UPDATE before the local-AS prepend. Ignored for iBGP peers.
    pub remove_private_as: Option<RemovePrivateAs>,
    /// Per-neighbor `enforce-first-as` (zebra-bgp-enforce-first-as.yang).
    /// When `true`, an inbound UPDATE from this eBGP neighbor is dropped
    /// unless the left-most AS_PATH segment is an AS_SEQUENCE beginning
    /// with the neighbor's own AS (its `remote_as`). Guards against a peer
    /// that forwards routes without prepending its AS. Ignored for iBGP
    /// peers (which never prepend). Default `false`.
    pub enforce_first_as: bool,
    /// RFC 9234 `otc-local-role` (zebra-bgp-otc.yang, IOS XR syntax):
    /// the local BGP Role toward this neighbor and whether strict mode
    /// is on. `None` = roles not configured (no Role capability sent,
    /// no role check on the peer's OPEN, no OTC processing). Ignored on
    /// iBGP sessions.
    pub otc_local_role: Option<OtcLocalRole>,
    /// RFC 7947 `route-server-client` (zebra-bgp-route-server.yang).
    /// When `true`, routes advertised to this eBGP neighbor keep the
    /// AS_PATH exactly as received (no local-AS prepend, and none of the
    /// prepend-time rewrites) and forwarded routes keep the received
    /// NEXT_HOP — this router acts as a transparent route server toward
    /// it. IPv4/IPv6 unicast only; ignored on iBGP. Default `false`.
    pub route_server_client: bool,
    /// Per-neighbor `local-as` (zebra-bgp-local-as.yang). `None` runs
    /// the session under the router's global AS; `Some` presents the
    /// substitute AS to this neighbor (see [`LocalAs`]).
    pub local_as: Option<LocalAs>,
    /// Debug/test knob (zebra-bgp-unknown-attr.yang): attach a synthetic
    /// unrecognized path attribute to every IPv4-unicast route advertised
    /// to this neighbor. Lets a test originate an unknown attribute with a
    /// chosen Type Code and Attribute Flags so the receiver's RFC 4271 §9
    /// handling (transitive-retain + Partial / non-transitive-drop /
    /// well-known NOTIFICATION) can be exercised end to end. `None` = off.
    pub attach_unknown_attr: Option<UnknownAttr>,
    /// Free-form operator note (`neighbor <addr> description <text>`),
    /// echoed under the header line of `show bgp neighbors`.
    pub description: Option<String>,
}

impl PeerConfig {
    /// The neighbor's own `default-encapsulation` for L2VPN/EVPN.
    pub fn evpn_default_encap_explicit(&self) -> Option<EvpnDefaultEncap> {
        self.sub
            .get(&AfiSafi::new(Afi::L2vpn, Safi::Evpn))
            .and_then(|sub| sub.default_encapsulation)
    }

    /// Record a per-neighbor `afi-safi <name> add-path` statement.
    ///
    /// The verbatim map and the effective value must move together: a
    /// neighbor-group's opinion is resolved by sweeping
    /// [`Self::addpath_explicit`], and an effective entry with no
    /// verbatim counterpart looks like an inherited value the sweep is
    /// free to clear. Writing [`Self::addpath`] directly is therefore a
    /// latent bug — this method is the only supported way to set the
    /// pair, so the invariant is enforced by the type rather than by
    /// remembering it.
    /// The per-family graceful-restart settings an OPEN is built from:
    /// each family's Restart Time (RFC 4724) and long-lived stale time
    /// (RFC 9494), for the families that set either. Two snapshots compare
    /// equal exactly when a session's OPEN would carry the same per-family
    /// part of the two capabilities; the instance-level half is
    /// [`Self::gr_global`]. A `sub` entry another knob created does not
    /// count.
    pub fn effective_graceful_restart(&self) -> BTreeMap<AfiSafi, (Option<u32>, Option<u32>)> {
        self.sub
            .iter()
            .filter(|(_, sub)| sub.graceful_restart.is_some() || sub.llgr.is_some())
            .map(|(family, sub)| (*family, (sub.graceful_restart, sub.llgr)))
            .collect()
    }

    /// The effective `add-path` mode per family: what the next OPEN's
    /// ADD-PATH capability is built from. Two snapshots compare equal
    /// exactly when a session's OPEN would carry the same capability.
    pub fn effective_add_path(&self) -> BTreeMap<AfiSafi, AddPathSendReceive> {
        self.addpath
            .iter()
            .map(|(family, value)| (*family, value.send_receive))
            .collect()
    }

    pub fn stage_add_path(&mut self, afi_safi: AfiSafi, mode: Option<AddPathSendReceive>) {
        match mode {
            Some(send_receive) => {
                self.addpath_explicit.insert(afi_safi, send_receive);
                self.addpath.insert(
                    afi_safi,
                    AddPathValue {
                        afi: afi_safi.afi,
                        safi: afi_safi.safi,
                        send_receive,
                    },
                );
            }
            None => {
                self.addpath_explicit.remove(&afi_safi);
                self.addpath.remove(&afi_safi);
            }
        }
    }
}

impl PeerSubConfig {
    /// The stale time advertised when LLGR is enabled and no
    /// `restart-time` is configured: the bare marker.
    pub const LLGR_BARE_STALE_TIME: u32 = 1;

    /// Resolve the two `long-lived-graceful-restart` leaves into
    /// [`Self::llgr`]. They are kept as configured and combined here, so
    /// the result does not depend on which statement arrived last:
    ///
    /// - `enabled false` turns LLGR off, whatever `restart-time` says;
    /// - `enabled true` turns it on, with `restart-time` or the bare
    ///   marker;
    /// - with no `enabled` leaf it is off as well: `restart-time` only
    ///   says how long, and `enabled` is what turns LLGR on. A
    ///   `restart-time` alone used to turn it on.
    pub fn resolve_llgr(&mut self) {
        self.llgr = (self.llgr_enabled == Some(true))
            .then(|| self.llgr_restart_time.unwrap_or(Self::LLGR_BARE_STALE_TIME));
    }
}

/// RFC 9234 BGP Role configured toward one neighbor —
/// `neighbor X otc-local-role <role> [strict]` (zebra-bgp-otc.yang,
/// Cisco IOS XR syntax).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OtcLocalRole {
    /// The local speaker's role, advertised in the OPEN as the Role
    /// capability (code 9) on eBGP sessions.
    pub role: BgpRole,
    /// Strict mode (RFC 9234 §4.2): a neighbor that sends no Role
    /// capability is rejected with a Role Mismatch NOTIFICATION instead
    /// of having its role inferred from ours.
    pub strict: bool,
}

impl OtcLocalRole {
    /// IOS XR `show bgp neighbor` spelling of the mode.
    pub fn mode_str(&self) -> &'static str {
        if self.strict { "Strict" } else { "Loose" }
    }
}

/// Why the peer's OPEN failed the RFC 9234 §4.2 role check. Kept on the
/// peer after the Role Mismatch NOTIFICATION so `show bgp neighbor` can
/// explain a session that never reaches Established.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OtcRoleMismatch {
    /// Both sides sent a role and the pair is not one of
    /// provider/customer, route-server/route-server-client, peer/peer.
    Pair { local: BgpRole, received: BgpRole },
    /// The peer sent a role value outside the IANA-assigned 0–4.
    Unassigned(u8),
    /// Strict mode and the peer sent no Role capability.
    Absent,
    /// The peer sent several Role capabilities with different values.
    Conflict,
}

impl std::fmt::Display for OtcRoleMismatch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pair { local, received } => {
                write!(f, "received {received}, local {local} (not a valid pair)")
            }
            Self::Unassigned(v) => write!(f, "received unassigned role value {v}"),
            Self::Absent => write!(f, "no BGP Role capability received (strict mode)"),
            Self::Conflict => write!(f, "conflicting BGP Role capabilities received"),
        }
    }
}

/// RFC 9234 §4.2 role correctness of a received OPEN against the local
/// `otc-local-role`. `Ok` when roles are not configured locally, on an
/// iBGP session (roles are defined for eBGP only), when the received
/// role forms a valid pair with ours, or — in loose mode — when the peer
/// sent no Role capability at all (its role is then inferred from ours).
/// Every `Err` is answered with a Role Mismatch NOTIFICATION (OPEN
/// Message Error, subcode 11).
pub fn otc_role_check(
    local: Option<OtcLocalRole>,
    is_ebgp: bool,
    caps: &BgpCap,
) -> Result<(), OtcRoleMismatch> {
    let Some(local) = local else {
        return Ok(());
    };
    if !is_ebgp {
        return Ok(());
    }
    if caps.role_conflict {
        return Err(OtcRoleMismatch::Conflict);
    }
    match caps.role {
        Some(cap) => match cap.role() {
            Some(received) if local.role.pairs_with(received) => Ok(()),
            Some(received) => Err(OtcRoleMismatch::Pair {
                local: local.role,
                received,
            }),
            None => Err(OtcRoleMismatch::Unassigned(cap.value)),
        },
        None if local.strict => Err(OtcRoleMismatch::Absent),
        None => Ok(()),
    }
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            transport: Default::default(),
            four_octet: Default::default(),
            extended_message: true,
            mp: Default::default(),
            mp_explicit: BTreeMap::new(),
            nhs_explicit: BTreeMap::new(),
            knobs_explicit: Default::default(),
            llgr: AfiSafis::new(),
            gr_global: GracefulRestartGlobal::default(),
            addpath_explicit: BTreeMap::new(),
            addpath: AfiSafis::new(),
            route_refresh: Default::default(),
            soft_reconfig_in: Default::default(),
            pic_retention: false,
            flowspec_validation: true,
            timer: Default::default(),
            sub: Default::default(),
            neighbor_group: None,
            remote_as_inherited: false,
            shutdown: false,
            remote_as_external: false,
            bfd: PeerBfdConfig::default(),
            allowas_in: None,
            evpn_default_encap: None,
            max_prefix: BTreeMap::new(),
            max_prefix_explicit: BTreeMap::new(),
            as_override: false,
            rpki_accept_state_community: false,
            rpki_send_state_community: false,
            remove_private_as: None,
            enforce_first_as: false,
            otc_local_role: None,
            route_server_client: false,
            local_as: None,
            attach_unknown_attr: None,
            description: None,
        }
    }
}

/// Per-neighbor, per-AFI/SAFI SRv6 encapsulation mode for the IPv6
/// unicast family (`afi-safi ipv6 encapsulation-type` in
/// ietf-bgp-neighbor). Selects how SRv6-SID-bearing routes are
/// exchanged on the session:
///
/// * [`Srv6`](Self::Srv6) — SRv6-only peer: only routes carrying an
///   SRv6 service SID (BGP Prefix-SID, RFC 9252) are advertised/accepted;
///   SID-less routes are filtered out on the session.
/// * [`Srv6Relax`](Self::Srv6Relax) — mixed session: routes with or
///   without an SRv6 SID may be exchanged with this peer.
///
/// Enforced symmetrically in `route_ipv6_update` (accept: drop a SID-less
/// route from a `Srv6` peer) and `route_update_ipv6` (advertise: withhold
/// a SID-less route from a `Srv6` peer). See [`Peer::ipv6_srv6_strict`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AfiSafiEncapType {
    Srv6,
    Srv6Relax,
}

impl AfiSafiEncapType {
    /// Parse the `encapsulation-type` enum value as it appears in the
    /// YANG / CLI (`srv6`, `srv6-relax`).
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "srv6" => Some(Self::Srv6),
            "srv6-relax" => Some(Self::Srv6Relax),
            _ => None,
        }
    }

    /// The CLI / YANG string form, for show output and round-tripping.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Srv6 => "srv6",
            Self::Srv6Relax => "srv6-relax",
        }
    }
}

/// `afi-safi evpn default-encapsulation`: how to read a route that names no
/// encapsulation (RFC 8365 §5.1.3). Unset is `Mpls`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvpnDefaultEncap {
    Vxlan,
    Mpls,
}

impl EvpnDefaultEncap {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "vxlan" => Some(Self::Vxlan),
            "mpls" => Some(Self::Mpls),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Vxlan => "vxlan",
            Self::Mpls => "mpls",
        }
    }
}

/// Default RFC 4724 Restart Time (seconds) advertised for a
/// graceful-restart-enabled family when no explicit value is
/// configured — matches FRR's `bgp graceful-restart restart-time`
/// default. The neighbor YANG has no per-family restart-time leaf, so
/// this is the effective value. Clamped to the 12-bit field (≤ 4095) at
/// emit time.
pub const GR_RESTART_TIME_DEFAULT: u32 = 120;

/// Instance-level graceful restart (`router bgp graceful-restart …`),
/// resolved onto each peer.
///
/// Copied here rather than read from `Bgp` because `build_open_packet`
/// takes only a `&mut Peer` — the same resolve-and-store shape the
/// neighbor-group knobs use. A config change sweeps every peer.
///
/// Deliberately NOT carrying `select-defer-time`: that governs how long
/// a *restarting* speaker defers best-path selection, and zebra-rs has
/// no such deferral. Storing the timer would advertise nothing and
/// change nothing, which is worse than not accepting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GracefulRestartGlobal {
    /// `graceful-restart enabled true`, and not overridden by
    /// `graceful-restart-disable`.
    pub enabled: bool,
    /// Advertised Restart Time. `None` uses [`GR_RESTART_TIME_DEFAULT`].
    pub restart_time: Option<u32>,
    /// `preserve-fw-state`: set the per-AF Forwarding State bit (RFC
    /// 4724 §3 "F" flag), telling peers our forwarding plane survives
    /// the restart. This is the flag SONiC's warm reboot depends on.
    pub preserve_fw_state: bool,
    /// Instance-level `long-lived-graceful-restart stale-time`.
    pub llgr_stale_time: Option<u32>,
}

impl GracefulRestartGlobal {
    /// Restart Time to advertise, clamped to the 12-bit wire field.
    pub fn restart_time_or_default(&self) -> u32 {
        self.restart_time.unwrap_or(GR_RESTART_TIME_DEFAULT)
    }
}

#[derive(Debug, Default, Clone)]
pub struct PeerSubConfig {
    /// `afi-safi <name> graceful-restart enabled`: the RFC 4724 Restart
    /// Time in **seconds** to advertise for this family, or `None` when
    /// GR is off. Set to [`GR_RESTART_TIME_DEFAULT`] on enable (there is
    /// no per-family restart-time leaf in the YANG). Previously stored a
    /// bare `1`, which the OPEN emitted verbatim — a helper then flushed
    /// retained routes after ~1 s, defeating the whole feature.
    pub graceful_restart: Option<u32>,
    /// The Long-Lived Graceful Restart stale time (RFC 9494) to advertise
    /// for this family, or `None` when LLGR is off: what the two
    /// `long-lived-graceful-restart` leaves below resolve to
    /// ([`Self::resolve_llgr`]). The OPEN is built from this.
    pub llgr: Option<u32>,
    /// `afi-safi <name> long-lived-graceful-restart enabled <bool>` as
    /// configured, or `None` while the leaf is absent.
    pub llgr_enabled: Option<bool>,
    /// `afi-safi <name> long-lived-graceful-restart restart-time` as
    /// configured, or `None` while the leaf is absent.
    pub llgr_restart_time: Option<u32>,
    /// `afi-safi <name> encapsulation-type` (ietf-bgp-neighbor). Only
    /// settable under `afi-safi ipv6` (YANG `when name = 'ipv6'`).
    /// `None` = no SRv6 encapsulation mode configured for this AF.
    pub encapsulation_type: Option<AfiSafiEncapType>,
    /// `afi-safi evpn default-encapsulation`, the neighbor's own statement.
    /// Read for L2VPN/EVPN only, to resolve [`PeerConfig::evpn_default_encap`].
    pub default_encapsulation: Option<EvpnDefaultEncap>,
    /// `afi-safi <name> next-hop-self` (ietf-bgp-neighbor). When `true`,
    /// routes re-advertised to this neighbor for this AF carry our own
    /// address as the next-hop even when they were learned from another
    /// peer (i.e. not just for eBGP / self-originated). Required on the
    /// iBGP labeled-unicast session an Inter-AS Option C ASBR runs toward
    /// its PE: the PE must resolve the ASBR (not the foreign-AS next-hop)
    /// and forward via the ASBR's swap label. Honored on the labeled-
    /// unicast advertise paths (`route_update_labelv4` / `…v6`).
    pub next_hop_self: bool,
    /// `afi-safi <name> next-hop-unchanged` (ietf-bgp-neighbor). When
    /// `true`, VPN routes re-advertised to this eBGP neighbor keep their
    /// received next-hop (and their received VPN label) instead of the
    /// default eBGP rewrite to self. Required on the multihop eBGP VPNv4
    /// session between the route reflectors of an RR-based Inter-AS
    /// Option C — the RRs are outside the forwarding path, so the
    /// reflected route must keep the originating PE as the LSP endpoint.
    /// EVPN routes likewise keep the originating VTEP: an EVPN transit
    /// speaker is not a tunnel endpoint, and the receiver builds its
    /// remote FDB from the Type-2 next-hop.
    /// Locally-originated routes still rewrite. Honored on the VPNv4
    /// (`route_update_ipv4` / `vpnv4_service_label`) and EVPN
    /// (`route_update_evpn`) advertise paths.
    pub next_hop_unchanged: bool,
}

#[derive(Debug, Eq, PartialEq, PartialOrd, Ord, Hash, Clone, Copy)]
pub enum PeerType {
    IBGP,
    EBGP,
}

impl PeerType {
    pub fn is_ibgp(&self) -> bool {
        *self == PeerType::IBGP
    }

    pub fn is_ebgp(&self) -> bool {
        *self == PeerType::EBGP
    }

    pub fn to_str(self) -> &'static str {
        match self {
            Self::IBGP => "internal",
            Self::EBGP => "external",
        }
    }
}

/// The parser's view of the session type (`ParseOption::peer_type`).
impl From<PeerType> for BgpPeerType {
    fn from(peer_type: PeerType) -> Self {
        match peer_type {
            PeerType::IBGP => BgpPeerType::Ibgp,
            PeerType::EBGP => BgpPeerType::Ebgp,
        }
    }
}

#[derive(Debug, Default, Serialize, Clone)]
pub struct PeerParam {
    pub hold_time: u16,
    pub keepalive: u16,
    pub local_addr: Option<SocketAddr>,
    /// Remote endpoint of the session's TCP connection, captured with
    /// [`Self::local_addr`] when the primary conn comes up (and
    /// refreshed if a §6.8 collision conn is promoted). For a dialed
    /// session the port is the neighbor's configured `port` (default
    /// 179); for an accepted one it is the peer's ephemeral source
    /// port. Rendered as `Foreign host/port` by `show bgp neighbor`,
    /// mirroring FRR's `su_remote`.
    pub remote_addr: Option<SocketAddr>,
}

#[derive(Debug, Default)]
pub struct PeerStatEntry {
    tx: u64,
    rx: u64,
}

#[derive(Debug, Default)]
pub struct PeerStat(BTreeMap<AfiSafi, PeerStatEntry>);

impl PeerStat {
    pub fn clear(&mut self) {
        for entry in self.0.values_mut() {
            entry.tx = 0;
            entry.rx = 0;
        }
    }

    pub fn rx(&self, afi: Afi, safi: Safi) -> u64 {
        let afi_safi = AfiSafi::new(afi, safi);
        if let Some(entry) = self.0.get(&afi_safi) {
            entry.rx
        } else {
            0
        }
    }

    pub fn tx(&self, afi: Afi, safi: Safi) -> u64 {
        let afi_safi = AfiSafi::new(afi, safi);
        if let Some(entry) = self.0.get(&afi_safi) {
            entry.tx
        } else {
            0
        }
    }

    pub fn rx_inc(&mut self, afi: Afi, safi: Safi) {
        let afi_safi = AfiSafi::new(afi, safi);
        let entry = self.0.entry(afi_safi).or_default();
        entry.rx += 1;
    }

    pub fn rx_dec(&mut self, afi: Afi, safi: Safi) {
        let afi_safi = AfiSafi::new(afi, safi);
        if let Some(entry) = self.0.get_mut(&afi_safi) {
            entry.rx -= 1;
        }
    }

    pub fn tx_inc(&mut self, afi: Afi, safi: Safi) {
        let afi_safi = AfiSafi::new(afi, safi);
        let entry = self.0.entry(afi_safi).or_default();
        entry.tx += 1;
    }

    pub fn tx_dec(&mut self, afi: Afi, safi: Safi) {
        let afi_safi = AfiSafi::new(afi, safi);
        if let Some(entry) = self.0.get_mut(&afi_safi) {
            entry.tx -= 1;
        }
    }
}

/// Identity of one EVPN advertisement in [`Peer::cache_evpn_rev`]:
/// `(RD, route key, AddPath path-id)` — the same triple the Adj-RIB-Out is
/// keyed on, and everything a withdraw can reconstruct. Deliberately
/// excludes the per-path forwarding properties (MPLS label / VNI, Type-5
/// gateway IP) that the NLRI also carries.
pub type EvpnCacheKey = (RouteDistinguisher, EvpnPrefix, u32);

/// The paths in the Adj-RIB-Out of an ADD-PATH neighbor that it was never
/// sent: queued for the first time, by prefix and path-id. The Adj-RIB-Out has
/// a path from when it is queued, and a queued path can also be a new version
/// of one the neighbor has.
///
/// A withdrawal has what is queued go out ahead of it when the neighbor was
/// sent the path that goes, and none of those that stay
/// ([`super::route::withdraw_addpath`]).
#[derive(Debug, Default)]
pub struct Unsent {
    pub v4: HashSet<(Ipv4Net, u32)>,
    pub v6: HashSet<(Ipv6Net, u32)>,
    pub vpnv4: HashSet<(RouteDistinguisher, Ipv4Net, u32)>,
    pub vpnv6: HashSet<(RouteDistinguisher, Ipv6Net, u32)>,
    pub evpn: HashSet<EvpnCacheKey>,
}

#[derive(Debug)]
pub struct Peer {
    pub ident: usize,
    pub address: IpAddr,
    /// Provenance of this peer — set to [`PeerOrigin::Static`] for
    /// peers configured by remote address; future commits will set
    /// `Interface { ifindex }` for unnumbered neighbors and
    /// `Dynamic { range_prefix }` for peers materialized on inbound
    /// accept by a configured listen-range.
    pub origin: PeerOrigin,
    /// IPv6 scope identifier for the outbound connect, populated for
    /// interface-keyed peers whose `address` is a link-local. The
    /// kernel rejects a `connect(2)` to `fe80::/10` without a scope,
    /// so this is the ifindex captured at materialization time
    /// (see [`super::interface_neighbor::materialize_peer`]). `None`
    /// for address-keyed peers — `connect(2)` treats the v4/v6 global
    /// case fine without it.
    pub scope_id: Option<u32>,
    /// Interface name for an interface-keyed (IPv6 unnumbered) peer —
    /// the operator-typed `interface-neighbor` list key, captured at
    /// materialization. It is the peer's operator-facing identity in
    /// `show`/`clear` output and lookups: the remote link-local in
    /// `address` is kernel-assigned and can change between RAs, so it
    /// is not something the operator can name. `None` for
    /// address-keyed peers.
    pub ifname: Option<String>,
    pub router_id: Ipv4Addr,
    pub local_identifier: Option<Ipv4Addr>,
    pub remote_id: Ipv4Addr,
    pub local_as: u32,
    pub remote_as: u32,
    /// `local-as … dual-as` runtime state: `true` after a Bad Peer AS
    /// NOTIFICATION flipped the session back to the router's global AS
    /// (the neighbor's `remote-as` no longer expects the substitute).
    /// The next Bad Peer AS flips it again, so the session oscillates
    /// between the two until one is accepted — FRR's retry scheme.
    /// Only consulted while `config.local_as` has `dual_as` set; reset
    /// whenever the `local-as` configuration changes.
    pub local_as_dual_fallback: bool,
    /// Local BGP speaker's hostname snapshot used to populate the FQDN
    /// capability in OPEN. Set at peer creation from `Bgp::hostname()`
    /// and refreshed by the global hostname callback so that re-opened
    /// sessions advertise the latest value.
    pub local_hostname: Option<String>,
    /// Per-protocol runtime context cloned from the owning `Bgp`.
    /// Carries the VRF identity the active-connect path uses to
    /// build TCP sockets through `ctx.tcp_socket_v4` / `v6` —
    /// SO_BINDTODEVICE happens inside the context, never at the
    /// peer call site. `RibClient` is reachable via `ctx.rib` if
    /// any per-peer code ever needs to send to RIB directly (none
    /// do today).
    pub ctx: crate::context::ProtoContext,
    pub active: bool,
    /// The VRF this peer's instance is configured for is not there: it
    /// was not created yet, it is being deleted
    /// ([`crate::rib::api::RibRx::VrfGoing`]), or it is gone. The
    /// neighbor's address, if it is reached at all, is reached through
    /// another table than the VRF's. An instance without its VRF runs
    /// no session: the peer rests in Idle like one with `enabled false`
    /// (see [`Self::is_dialable`]) until the VRF is there and the
    /// instance is spawned again, with new peers.
    pub no_vrf: bool,
    /// Cached "the neighbor's address is on one of our directly-connected
    /// subnets" (FRR `shared_network`). Maintained by the owning instance
    /// from interface-address events (`Bgp::refresh_connected`) rather
    /// than recomputed in the FSM, because the active-connect decision in
    /// [`fsm_start`] only has `&mut Peer`. Reads `true` while the instance
    /// has no interface-address knowledge yet, so the connected check
    /// fails open (see [`super::connected::ConnectedSubnets`]). Consulted
    /// only by [`Peer::connected_check_ok`].
    pub shared_network: bool,
    /// The interface the established session rides, snapshotted by the
    /// owning instance on the transition into Established (from
    /// [`Self::resolve_session_ifindex`]) and cleared when the session
    /// ends. Consulted first by fast-external-failover's link-down
    /// sweep, so a session outlives `AddrDel` reordering and parallel
    /// links: the mapping was pinned while the connection was up
    /// (FRR's cached `peer->nexthop.ifp`). `None` while not
    /// established — the sweep falls back to live resolution.
    pub session_ifindex: Option<u32>,
    /// The local socket address of the last connection that reached
    /// Established, which [`Self::resolve_session_ifindex`] reads. Set
    /// by the owning instance on the transition into Established and,
    /// for a dynamic neighbor, by the accept that creates it (the only
    /// connection it has). Unlike [`PeerParam::local_addr`] it is not
    /// touched by a connection that never establishes; unlike
    /// [`Self::session_ifindex`] it is kept when the session ends, so
    /// the interface the neighbor resolves to, and with it the
    /// single-hop BFD key, does not move with the BGP state.
    pub session_local_addr: Option<SocketAddr>,
    /// Whether the kernel chose [`Self::session_local_addr`]: the
    /// connection was dialed, and no `update-source` named its source.
    /// Such an address is on the interface the route to the neighbor
    /// leaves on. Any other was chosen by an operator, ours
    /// (`update-source`) or the neighbor's (an accepted connection
    /// arrives on the address the neighbor was told to dial), and may
    /// be on any interface. Recorded with the address
    /// ([`Self::keep_session_local_addr`]) and read with it
    /// ([`Self::resolve_session_ifindex`]).
    pub session_local_routed: bool,
    /// Pending session-down cause, parked by the initiator right
    /// before it sends `Event::Stop` (fast-external-failover,
    /// BFD-down, `clear … hard`). Consumed (`take`) by [`fsm`] when
    /// the session actually leaves Established; cleared on entering
    /// Established so a stale label cannot mis-attribute a later
    /// reset.
    pub down_reason: Option<PeerDownReason>,
    /// Why and when the last established session ended — the
    /// `Last reset …, due to <reason>` line in `show bgp neighbor`.
    /// Survives re-establishment (FRR semantics: it describes the
    /// *last* reset, not the current session).
    pub last_reset: Option<(PeerDownReason, Instant)>,
    /// `maximum-prefix` runtime state.
    pub max_prefix: super::max_prefix::MaxPrefixState,
    /// Why the last received OPEN failed the RFC 9234 role check (a
    /// Role Mismatch NOTIFICATION was sent). Cleared when an OPEN passes
    /// the check. Surfaced by `show bgp neighbor`, since a session that
    /// never reaches Established leaves no `last_reset`.
    pub otc_role_mismatch: Option<OtcRoleMismatch>,
    /// RFC 9234 §5 ingress rejections on this session, indexed by rule
    /// (`[0]` = IR1 leak from a Customer / RS-Client, `[1]` = IR2 OTC ≠
    /// remote AS from a Peer). Shown as "By OTC ingress rule 1/2".
    pub otc_denied: [u64; 2],
    pub peer_type: PeerType,
    /// RFC 9572 §6.1 region identifier, resolved from this peer's
    /// neighbor-group (`region-id`) by `apply_inherited`. `Some` marks the
    /// peer as belonging to a segmentation region; the EVPN receive /
    /// advertise paths use it for cross-region IMET suppression and Type-9
    /// Per-Region I-PMSI re-origination. `None` = not a region peer.
    pub region_id: Option<[u8; 8]>,
    pub state: State,
    pub task: PeerTask,
    pub timer: PeerTimer,
    pub snmp: super::snmp::History,
    pub counter: [PeerCounter; BgpType::Max as usize],
    /// What was wrong with the UPDATEs of the session that is up.
    pub update_faults: UpdateFaults,
    pub as4: bool,
    pub param: PeerParam,
    pub param_tx: PeerParam,
    pub param_rx: PeerParam,
    pub packet_tx: Option<UnboundedSender<BytesMut>>,
    /// Origin of the current primary connection. `Some(Active)` if we
    /// initiated, `Some(Passive)` if peer initiated. `None` while we
    /// have no primary (Idle/Connect/Active states).
    pub primary_role: Option<Role>,
    /// Identity of the connection in the primary slot, kept in
    /// lockstep with `packet_tx` / `task.{reader,writer}` /
    /// `primary_role`. Events whose [`ConnId`] matches neither this
    /// nor the collision slot come from a dead connection and are
    /// ignored at dispatch ([`resolve_conn`]).
    pub primary_conn_id: Option<ConnId>,
    /// Allocator backing [`Self::alloc_conn_id`].
    pub conn_id_next: ConnId,
    /// Parallel TCP connection awaiting RFC 4271 §6.8 resolution. Set
    /// when an inbound connect arrives while we already have a primary
    /// in OpenSent/OpenConfirm; cleared (one way or the other) when the
    /// first OPEN on either connection lets us pick the winner.
    pub collision: Option<CollisionConn>,
    /// The OPENs of this peer's connections, as sent and as received: a
    /// BMP Peer Up carries the pair of the connection the session runs
    /// on. Kept whether or not BMP is configured, since a target can be
    /// configured while the session is already up.
    pub open_log: super::bmp::open_log::OpenLog,
    /// The last NOTIFICATION sent on the primary connection, as it went
    /// out. Cleared when a session reaches Established, so at the end of a
    /// session it is the one that ended it: a BMP Peer Down carries it.
    pub notification_sent: Option<Bytes>,
    /// The primary conn whose KEEPALIVE arrived in OpenConfirm while the
    /// parked conn could still win §6.8 (`fsm_bgp_keepalive`). That
    /// conn's death completes the handshake on it (`collision_closed`).
    pub held_keepalive: Option<ConnId>,
    /// When the remote's OPEN was first held on a parked conn
    /// (`CollisionConn::open`) for the sake of the primary conn named
    /// here, which is in OpenSent. That primary has
    /// [`timer::HELD_OPEN_TIME`] from then on to deliver its own OPEN
    /// ([`held_open_time_left`]). The conn is named because the time is
    /// its own: a conn that takes the primary slot later starts anew.
    pub held_open_since: Option<(ConnId, Instant)>,
    pub tx: mpsc::Sender<Message>,
    /// Priority-lane sender ([`super::Bgp`]'s `ptx`) for the keepalive
    /// and hold timer events, so they are serviced ahead of an ingest
    /// backlog on the normal lane. Defaults to a clone of `tx` (the
    /// lanes collapse) until the owning instance wires its real
    /// priority sender in; per-VRF tasks and tests keep the default.
    pub ptx: mpsc::Sender<Message>,
    /// Wire-liveness stamp: [`monotonic_ms`] of the last complete BGP
    /// message a reader task parsed on this peer's connection(s), 0 =
    /// nothing received yet. Ground truth for hold-timer expiry — the
    /// expiry event rides the priority lane and can overtake
    /// refresh-carrying UPDATE / KEEPALIVE events still queued on the
    /// normal lane, so [`fsm_holdtimer_expires`] must judge liveness
    /// by receive time, not by processing time.
    pub last_rx_ms: Arc<AtomicU64>,
    /// The TCP-AO keys the key chain has for the session, for the reader
    /// of its connection to follow (`auth::rollover`).
    pub ao_keys: watch::Sender<Option<super::auth::rollover::AoKeys>>,
    /// What the reader tells of a key the connection is to leave.
    pub ao_still_under: super::auth::rollover::StillUnder,
    pub config: PeerConfig,
    pub cap_send: BgpCap,
    pub cap_recv: BgpCap,
    pub cap_map: CapAfiMap,
    /// The families for which the receive path has logged, this session,
    /// an UPDATE it ignored because the session does not carry the family.
    pub ignored_family_logged: BTreeSet<AfiSafi>,
    /// Adj-RIB-In for the main-owned families (EVPN, flowspec,
    /// BGP-LS). The sharded families' received routes live in
    /// `BgpShard::adj_in` keyed by this peer's `ident` (RIB sharding
    /// plan B.1 / D3).
    pub adj_in: MainAdjIn,
    pub adj_out: AdjRib<Out>,
    /// Resumable IPv4-unicast session-up sync cursor (Tier 1a).
    /// `Some` only while a chunked dump is in flight; gated on
    /// `ZEBRA_BGP_SYNC_CHUNK` (legacy one-shot `route_sync_ipv4` when
    /// the flag is off, so this stays `None`).
    pub sync_v4: Option<super::route::Ipv4SyncCursor>,
    /// The `req_id` of the session-up IPv4-unicast dump the shard pool is
    /// running for this session (N>1, `Bgp::broadcast_dump_v4`). Cleared
    /// when the dump completes and when the session ends (`route_clean`),
    /// so the completion of a dump whose session is gone matches nothing
    /// and is dropped.
    pub dump_v4_req: Option<u64>,
    /// For each shard of the pool, whether its part of that dump is still to
    /// be reported. Empty when no dump runs.
    pub dump_v4_shards: Vec<bool>,
    /// Per-peer egress task (A2 ⑥ / (a′)). `Some` only at gate-on
    /// (`ZEBRA_BGP_PEER_TASK`) while Established: it owns the v4-unicast
    /// egress off the main loop. `None` at gate-off (egress on main via
    /// update-groups, today's default) and between sessions. For now the
    /// task is spawned/torn down here but idle; routing the egress
    /// through it comes later.
    pub pet: Option<super::peer_egress::PeerEgressTask>,
    /// BMP: how this session is reported, for the egress task that holds
    /// its IPv4 unicast Adj-RIB-Out — it rides in every egress snapshot
    /// ([`Self::sync_ctx`]). `None` between sessions, and while the
    /// instance reports to no target.
    pub bmp_sent: Option<super::bmp::egress::SentFollow>,
    /// The RFC 8950 extended next-hop toward this peer as of the last
    /// refresh (`refresh_enhe_next_hop`: at session-up and on every address
    /// event for its interface). Carried in `sync_ctx` to the gate-on
    /// egress engines, and compared on an address event to tell when the
    /// routes held back or sent with an old next-hop must go out again
    /// (review finding #29).
    pub enhe_next_hop: super::route::EnheNextHop,
    /// Egress backlog gauge (Tier 1b backpressure): the per-peer writer
    /// task publishes `packet_rx.len()` (pending UPDATE messages) here
    /// after each write; the sync cursor reads it and parks itself when
    /// a slow socket lets the queue exceed the watermark, so a large
    /// dump can't outrun the peer and grow memory unboundedly. Shared
    /// (the writer holds a clone).
    pub egress_depth: Arc<AtomicUsize>,
    /// UPDATE messages written to this neighbor's socket, the `sent`
    /// half of `counter[BgpType::Update]`. UPDATEs are built where there
    /// is no `&mut Peer` (update groups, shard workers) and reach the
    /// socket only through the writer task, so that task counts them,
    /// here (the writer holds a clone). Read through
    /// [`Peer::message_counts`].
    pub updates_sent: Arc<AtomicU64>,
    pub opt: ParseOption,
    /// Per-AFI/SAFI inbound/outbound route-policy + prefix-set, bound via
    /// `neighbor X afi-safi <name> {policy,prefix-set} {in,out} <ref>`.
    /// An explicit entry for a family (name set) wins for that family;
    /// otherwise the family falls back to [`policy_list_legacy`] /
    /// [`prefix_set_legacy`]. Read through [`Peer::policy_list_at`] /
    /// [`Peer::prefix_set_at`], never indexed directly, so the fallback
    /// stays consistent across every apply site.
    pub policy_list: BTreeMap<AfiSafi, InOuts<PolicyListValue>>,
    pub prefix_set: BTreeMap<AfiSafi, InOuts<PrefixSetValue>>,
    /// Peer-wide fallback policy / prefix-set. Fed by the legacy
    /// top-level `neighbor X policy {in,out}` (kept for backward
    /// compatibility) and by `neighbor-group` inheritance, and used by
    /// any family without its own per-AFI binding.
    pub policy_list_legacy: InOuts<PolicyListValue>,
    pub prefix_set_legacy: InOuts<PrefixSetValue>,
    /// Cached owned snapshot of the effective IPv4-unicast *outbound*
    /// policy, rebuilt by `rebuild_out_policy` only when that policy
    /// resolves (`process_policy_msg`). `sync_ctx` clones the `Arc` into
    /// every (v4-unicast) `SyncCtx`, so the per-route egress evaluation
    /// (and later a shard worker) reads the policy without a deep clone.
    pub out_policy: Arc<super::policy::OutPolicy>,
    /// The instance's view of the validation database: an outbound
    /// policy of a neighbor whose egress changes the AS_PATH reads the
    /// state of the route as sent (RFC 8893). Every peer of a
    /// [`PeerMap`](super::peer_map::PeerMap) is given the map's.
    pub rpki: super::rpki::RpkiView,
    /// The exact Route Targets of the peer's RTC membership (RFC 4684).
    pub rtcv4: BTreeSet<ExtCommunityValue>,
    pub rtcv6: BTreeSet<ExtCommunityValue>,
    /// The exact memberships as received, `(RT, origin AS)`: two NLRIs may
    /// name one RT from different origin ASes, and the RT stays in
    /// `rtcv4` / `rtcv6` until the last of them is withdrawn.
    pub rtcv4_origins: BTreeSet<(ExtCommunityValue, u32)>,
    pub rtcv6_origins: BTreeSet<(ExtCommunityValue, u32)>,
    /// The peer's memberships broader than one exact Route Target — the
    /// default ("send me everything", prefix length 0) or a partial prefix —
    /// keyed by `(prefix length, origin AS, RT bits)` so a withdraw removes
    /// the right one. While any is held the peer is sent every VPN route of
    /// the family: a partial prefix is widened, since over-advertising only
    /// costs bandwidth while under-advertising blackholes VPN routes.
    pub rtcv4_broad: BTreeSet<(u8, u32, ExtCommunityValue)>,
    pub rtcv6_broad: BTreeSet<(u8, u32, ExtCommunityValue)>,
    /// Whether the peer has sent any RTC membership this session. Until it
    /// has, it declared no constraint and is sent every VPN route; once it
    /// has, an empty membership selects nothing (review finding #19).
    pub rtcv4_seen: bool,
    pub rtcv6_seen: bool,
    pub eor: BTreeMap<AfiSafi, bool>,
    /// The families whose End-of-RIB this session has brought.
    pub eor_received: BTreeSet<AfiSafi>,
    pub reflector_client: bool,
    pub instant: Option<Instant>,
    pub first_start: bool,
    pub unsent: Unsent,
    pub cache_vpnv4: HashMap<Arc<BgpAttr>, HashSet<Vpnv4Nlri>>,
    pub cache_vpnv4_rev: HashMap<Vpnv4Nlri, Arc<BgpAttr>>,
    /// VPNv6 advertise cache — same per-attribute batching shape as
    /// `cache_vpnv4`.
    pub cache_vpnv6: HashMap<Arc<BgpAttr>, HashSet<Vpnv6Nlri>>,
    pub cache_vpnv6_rev: HashMap<Vpnv6Nlri, Arc<BgpAttr>>,
    pub cache_vpnv6_timer: Option<Timer>,
    /// EVPN advertise cache. Mirrors `cache_vpnv4` shape — NLRIs
    /// grouped by attribute so a single MP_REACH UPDATE on flush can
    /// carry every route that shares one attr set.
    pub cache_evpn: HashMap<Arc<BgpAttr>, HashSet<EvpnRoute>>,
    /// Reverse index into `cache_evpn`, keyed by **route identity**
    /// ([`EvpnCacheKey`]) rather than by the `EvpnRoute` itself. The queued
    /// NLRI carries per-path forwarding properties — the MPLS label / VNI,
    /// the Type-5 gateway — that a withdraw does not know
    /// (`evpn_route_from_prefix` zeroes them), so an `EvpnRoute`-keyed index
    /// could not be looked up from the withdraw side. The value keeps the
    /// NLRI exactly as queued so the eviction can remove it from the
    /// attribute group. `Vpnv4Nlri` solves the same problem the other way
    /// round, with a label-blind `PartialEq`/`Hash`.
    pub cache_evpn_rev: HashMap<EvpnCacheKey, (Arc<BgpAttr>, EvpnRoute)>,
    pub cache_vpnv4_timer: Option<Timer>,
    pub cache_evpn_timer: Option<Timer>,
    // For a neighbor in a VRF, the TCP-AO key its VRF's listener has for
    // it (`reconcile_listener_ao` keeps those of the global one). Needed
    // because TCP_AO_DEL_KEY requires the exact IDs — we can't
    // "wildcard-delete" by address — and because the kernel does not
    // replace the material of a key with the same IDs. `None` when the
    // listener has no key of this peer.
    pub last_ao_installed: Option<super::auth::ResolvedAoKey>,
    /// Back-reference into `Bgp::update_groups`. One entry per AFI/SAFI
    /// the peer is in; written by `update_group::attach` on entering
    /// Established and cleared by `detach` on leaving. Empty otherwise.
    pub update_group_id: BTreeMap<AfiSafi, super::update_group::UpdateGroupId>,
    /// Families in which this peer is FROZEN: its update-group signature
    /// changed while its group had a flush in flight, so
    /// `update_group::regroup_if_stale` left the membership in place (the
    /// job holds this peer's sender, and its deferred withdraws must follow
    /// the job) and every advertise fan-out skips the peer meanwhile — it
    /// must be neither the canonical member nor a recipient of the shared
    /// cache under its new settings. `flush_done_*` moves it once that job
    /// completes, clears this, and the caller re-syncs it.
    pub regroup_frozen: BTreeSet<AfiSafi>,

    /// Snapshot of `Bgp::adv_interval` captured at peer construction
    /// and refreshed by the global config callback. Read by the VPNv4
    /// / EVPN adv-debounce timers (`start_adv_timer_vpnv4` /
    /// `start_adv_timer_evpn`) so the timer-arming path doesn't need
    /// to reach back into the global `Bgp`.
    pub adv_interval: timer::AdvInterval,

    /// The BFD [`SessionKey`] this peer currently has a live
    /// subscription for, or `None` if BFD is off. Runtime bookkeeping
    /// (not config): lets the reconcile path in `config::config_peer_bfd_*`
    /// unsubscribe the *old* key before subscribing a new one when the
    /// key changes (hop-mode flip, update-source change), so config
    /// callbacks that arrive in any order within a commit never leak or
    /// duplicate a session.
    pub bfd_session_key: Option<SessionKey>,

    /// The [`SessionParams`] sent with that subscription. Compared by
    /// `config::bfd_apply` so an Echo-param-only change (same key)
    /// re-sends `Subscribe`, which the BFD instance applies to the live
    /// session — without an Unsubscribe, which could tear the session
    /// down if we were its last subscriber.
    pub bfd_session_params: Option<SessionParams>,

    /// Per-neighbor conditional tracing config (zebra-bgp-tracing.yang
    /// `router bgp neighbor <addr> tracing`). Written by the tracing
    /// config dispatch; read (additively with `tracing_instance`) by
    /// the `trace_*` accessors the gated `bgp_*_trace!` macros call.
    pub tracing: super::tracing::BgpTracing,

    /// Snapshot of the instance-wide tracing config (`router bgp
    /// tracing`), refreshed at peer creation and whenever the instance
    /// config changes (`propagate_instance_tracing`). Per-neighbor
    /// tracing is *additive* to this, so the `trace_*` accessors OR the
    /// two — a peer with no per-neighbor config still gets instance
    /// tracing. Mirrors the `adv_interval` snapshot pattern.
    pub tracing_instance: super::tracing::BgpTracing,

    /// Negotiated TCP MSS read back from the session socket
    /// (`getsockopt(TCP_MAXSEG)`) at [`fsm_connected`] — the "synced"
    /// value `show bgp neighbor` reports next to the configured
    /// `tcp-mss`. Runtime bookkeeping, not config: captured once per
    /// connection (it is the kernel's cached `mss_cache`, fixed for the
    /// life of the socket) and only meaningful while Established, so the
    /// show path gates on state rather than clearing this on teardown.
    /// `None` until the first session comes up. See [`super::mss`].
    pub tcp_mss_synced: Option<u16>,

    /// When the first `NdEvent::NeighborDiscovered` materialized this
    /// interface-keyed peer. `None` for address-keyed peers and for
    /// dormant peers created at config time before any RA has arrived.
    pub nd_discovered_at: Option<Instant>,
    /// Timestamp of the most recent `NdEvent::NeighborDiscovered` for
    /// this peer. Updated on every RA that refreshes the remote
    /// link-local; equal to `nd_discovered_at` right after the first
    /// event.  `None` in the same cases as `nd_discovered_at`.
    pub nd_refreshed_at: Option<Instant>,
    /// Running total of `NdEvent::NeighborDiscovered` events applied to
    /// this peer. 0 for address-keyed and dormant peers; 1 after the
    /// first RA; incremented on every subsequent refresh. The render
    /// path reports `nd_event_count.saturating_sub(1)` as the refresh
    /// count (events after the initial discovery).
    pub nd_event_count: u64,
}

impl Peer {
    pub fn new(
        ident: usize,
        local_as: u32,
        router_id: Ipv4Addr,
        remote_as: u32,
        address: IpAddr,
        local_hostname: Option<String>,
        tx: mpsc::Sender<Message>,
        ctx: crate::context::ProtoContext,
    ) -> Self {
        let mut peer = Self {
            ident,
            router_id,
            local_as,
            remote_as,
            local_as_dual_fallback: false,
            local_hostname,
            address,
            ctx,
            origin: PeerOrigin::Static,
            scope_id: None,
            ifname: None,
            active: false,
            no_vrf: false,
            // Fail open until the instance computes connectedness from
            // interface-address events (see `shared_network`).
            shared_network: true,
            session_ifindex: None,
            session_local_addr: None,
            session_local_routed: false,
            down_reason: None,
            last_reset: None,
            otc_role_mismatch: None,
            otc_denied: [0; 2],
            peer_type: PeerType::IBGP,
            region_id: None,
            state: State::Idle,
            task: PeerTask::default(),
            timer: PeerTimer::default(),
            snmp: Default::default(),
            counter: [PeerCounter::default(); BgpType::Max as usize],
            ptx: tx.clone(),
            last_rx_ms: Arc::new(AtomicU64::new(0)),
            ao_keys: watch::Sender::new(None),
            ao_still_under: Default::default(),
            tx,
            remote_id: Ipv4Addr::UNSPECIFIED,
            local_identifier: None,
            config: PeerConfig::default(),
            as4: true,
            param: PeerParam::default(),
            param_tx: PeerParam::default(),
            param_rx: PeerParam::default(),
            // stat: PeerStat::default(),
            packet_tx: None,
            primary_role: None,
            primary_conn_id: None,
            conn_id_next: 0,
            collision: None,
            open_log: Default::default(),
            update_faults: UpdateFaults::default(),
            notification_sent: None,
            held_keepalive: None,
            held_open_since: None,
            cap_send: BgpCap::default(),
            cap_recv: BgpCap::default(),
            cap_map: CapAfiMap::new(),
            ignored_family_logged: BTreeSet::new(),
            adj_in: MainAdjIn::new(),
            adj_out: AdjRib::new(),
            max_prefix: Default::default(),
            sync_v4: None,
            dump_v4_req: None,
            dump_v4_shards: Vec::new(),
            pet: None,
            bmp_sent: None,
            enhe_next_hop: super::route::EnheNextHop::Off,
            egress_depth: Arc::new(AtomicUsize::new(0)),
            updates_sent: Arc::new(AtomicU64::new(0)),
            opt: ParseOption::default(),
            policy_list: BTreeMap::new(),
            prefix_set: BTreeMap::new(),
            policy_list_legacy: InOuts::<PolicyListValue>::default(),
            prefix_set_legacy: InOuts::<PrefixSetValue>::default(),
            out_policy: Arc::new(super::policy::OutPolicy::default()),
            rpki: Default::default(),
            rtcv4: BTreeSet::default(),
            rtcv6: BTreeSet::default(),
            rtcv4_origins: BTreeSet::default(),
            rtcv6_origins: BTreeSet::default(),
            rtcv4_broad: BTreeSet::default(),
            rtcv6_broad: BTreeSet::default(),
            rtcv4_seen: false,
            rtcv6_seen: false,
            eor: BTreeMap::default(),
            eor_received: BTreeSet::new(),
            reflector_client: false,
            instant: None,
            first_start: true,
            unsent: Unsent::default(),
            cache_vpnv4: HashMap::default(),
            cache_vpnv4_rev: HashMap::default(),
            cache_vpnv6: HashMap::default(),
            cache_vpnv6_rev: HashMap::default(),
            cache_vpnv6_timer: None,
            cache_evpn: HashMap::default(),
            cache_evpn_rev: HashMap::default(),
            cache_vpnv4_timer: None,
            cache_evpn_timer: None,
            last_ao_installed: None,
            update_group_id: BTreeMap::new(),
            regroup_frozen: BTreeSet::new(),
            adv_interval: timer::AdvInterval::default(),
            bfd_session_key: None,
            bfd_session_params: None,
            tracing: super::tracing::BgpTracing::default(),
            tracing_instance: super::tracing::BgpTracing::default(),
            tcp_mss_synced: None,
            nd_discovered_at: None,
            nd_refreshed_at: None,
            nd_event_count: 0,
        };
        peer.config
            .mp
            .set(AfiSafi::new(Afi::Ip, Safi::Unicast), true);
        peer.config.four_octet = true;
        peer.config.route_refresh = true;
        // peer.config.graceful_restart = Some(65535);
        peer
    }

    /// Whether the session-up dump of the shards may have sent this peer a
    /// path of `prefix` that main has not heard of. A shard reports what it
    /// sent behind all it had for main before, so what main learns from it
    /// after that is not in the dump.
    pub fn dump_v4_may_send(&self, prefix: Ipv4Net) -> bool {
        let n = self.dump_v4_shards.len();
        n > 0 && self.dump_v4_shards[super::shard::pool::shard_of(prefix.addr().into(), n)]
    }

    pub fn event(&self, ident: usize, event: Event) {
        let _ = self.tx.clone().send(Message::Event(ident, event));
    }

    /// Mint the identity for a freshly spawned connection.
    pub fn alloc_conn_id(&mut self) -> ConnId {
        self.conn_id_next += 1;
        self.conn_id_next
    }

    /// The connections that own a slot: the primary and the one parked
    /// for RFC 4271 §6.8.
    fn live_conns(&self) -> super::bmp::open_log::LiveConns {
        [
            self.primary_conn_id,
            self.collision.as_ref().map(|c| c.conn_id),
        ]
    }

    /// Keep the OPEN that is about to go out on `conn`.
    fn log_open_sent(&mut self, conn: ConnId, open: &BytesMut) {
        let live = self.live_conns();
        self.open_log
            .record_sent(conn, Bytes::copy_from_slice(open), live);
    }

    pub fn is_passive(&self) -> bool {
        self.config.transport.passive
    }

    /// Operator-facing identity for `show`/`clear`: the interface name
    /// for an unnumbered (interface-keyed) peer, the remote address
    /// otherwise. FRR renders unnumbered peers the same way in
    /// `show bgp summary`.
    pub fn display_name(&self) -> String {
        Self::name_of(self.ifname.as_deref(), &self.address)
    }

    /// [`Self::display_name`] from the two fields it reads, for a caller that
    /// holds another field of the peer mutably.
    pub fn name_of(ifname: Option<&str>, address: &IpAddr) -> String {
        match ifname {
            Some(name) => name.to_string(),
            None => address.to_string(),
        }
    }

    // ---- effective (instance ∪ per-neighbor) tracing checks --------
    // Per-neighbor tracing is additive to the instance config, so each
    // check ORs the peer's snapshot of the instance config
    // (`tracing_instance`) with its own per-neighbor config (`tracing`).
    // A peer with no per-neighbor config falls back to instance-only.

    pub fn trace_fsm(&self) -> bool {
        self.tracing_instance.should_trace_fsm() || self.tracing.should_trace_fsm()
    }

    pub fn trace_packet(&self, kind: PacketKind, dir: Direction) -> bool {
        self.tracing_instance.should_trace_packet(kind, dir)
            || self.tracing.should_trace_packet(kind, dir)
    }

    pub fn trace_packet_detail(&self, kind: PacketKind, dir: Direction) -> bool {
        self.tracing_instance.packet_detail(kind, dir) || self.tracing.packet_detail(kind, dir)
    }

    pub fn trace_adj_in(&self) -> bool {
        self.tracing_instance.should_trace_adj_in() || self.tracing.should_trace_adj_in()
    }

    pub fn trace_adj_out(&self) -> bool {
        self.tracing_instance.should_trace_adj_out() || self.tracing.should_trace_adj_out()
    }

    // ---- the same gates, opened by a monitor -------------------------
    // `monitor bgp …` opens a gate for as long as the session watches,
    // with no config change (`rib/monitor.rs`). A trace site asks these
    // when the config does not trace it, and logs to the monitor's
    // target, which the log leaves out. One atomic load when nobody
    // monitors.

    fn monitor_gate(&self, category: &str, packet: Option<(PacketKind, Direction)>) -> bool {
        crate::rib::monitor::traced(&crate::rib::monitor::Gate {
            proto: "bgp",
            category,
            peer: Some(self.address),
            packet: packet.map(|(kind, _)| kind.as_str()),
            direction: packet.map(|(_, dir)| dir.as_str()),
        })
    }

    pub fn monitor_fsm(&self) -> bool {
        self.monitor_gate("fsm", None)
    }

    pub fn monitor_packet(&self, kind: PacketKind, dir: Direction) -> bool {
        self.monitor_gate("packet", Some((kind, dir)))
    }

    pub fn monitor_adj_in(&self) -> bool {
        self.monitor_gate("adj-in", None)
    }

    pub fn monitor_adj_out(&self) -> bool {
        self.monitor_gate("adj-out", None)
    }

    pub fn max_packet_size(&self) -> usize {
        if self.opt.extended_message {
            BGP_EXTENDED_PACKET_LEN
        } else {
            BGP_PACKET_LEN
        }
    }

    /// An egress [`UpdatePacket`] sized and encoded for this session:
    /// the negotiated max message length and the RFC 6793 ASN width.
    /// Every per-peer UPDATE build must come through here (or copy the
    /// `as4` stamp) — a site that forgets sends 4-octet AS_PATHs to an
    /// OLD (non-AS4) peer, which misparses them.
    pub fn update_packet(&self) -> UpdatePacket {
        let mut update = UpdatePacket::with_max_packet_size(self.max_packet_size());
        update.as4 = self.as4;
        update
    }

    /// Whether the FSM may dial this peer: it needs a resolved remote AS
    /// (or `remote-as external`, which learns it from the OPEN) and a
    /// specified remote address.
    ///
    /// Both halves can be unmet on an `interface-neighbor`, which is
    /// materialized from config before the peer is reachable: one whose
    /// remote-as comes from a neighbor-group that has none yet sits at
    /// AS 0, and one materialized before its first Router Advertisement
    /// sits at `address == ::`.
    ///
    /// A peer can also stop being dialable: one that took its remote-as
    /// from a neighbor-group is reset to AS 0 when it leaves the group or
    /// the group loses its remote-as.
    ///
    /// An administratively shut down peer (`enabled false`) is not
    /// dialable either. It then rests in Idle, where an inbound connection
    /// is dropped (`handle_peer_connection`), so the remote cannot bring
    /// the session up from its side. The same holds for a peer of an
    /// instance whose VRF is not there ([`Self::no_vrf`]).
    ///
    /// [`timer::update_timers`] arms no idle-hold timer for a peer that
    /// is not dialable, and `fsm_start` does not dial one: a timer armed
    /// while it still was may fire after.
    pub fn is_dialable(&self) -> bool {
        !self.config.shutdown
            && !self.no_vrf
            && (self.remote_as != 0 || self.config.remote_as_external)
            && !self.address.is_unspecified()
    }

    /// Take the tasks that hold a socket of this peer out of it: the
    /// dial in flight, the session's reader and writer, those of a
    /// parked collision connection. For a caller that must know when the
    /// sockets are closed ([`Task::stopped`]); the reset that follows
    /// finds none of them and cleans up the rest.
    pub fn take_conn_tasks(&mut self) -> Vec<Task<()>> {
        let mut tasks: Vec<Task<()>> = [
            self.task.connect.take(),
            self.task.reader.take(),
            self.task.writer.take(),
        ]
        .into_iter()
        .flatten()
        .collect();
        if let Some(CollisionConn { reader, writer, .. }) = self.collision.take() {
            tasks.push(reader);
            tasks.push(writer);
        }
        tasks
    }

    pub fn start(&mut self) {
        if self.is_dialable() && !self.active {
            timer::update_timers(self);
            self.active = true;
        }
    }

    pub fn count_clear(&mut self) {
        for count in self.counter.iter_mut() {
            count.sent = 0;
            count.rcvd = 0;
        }
        self.updates_sent.store(0, Ordering::Relaxed);
    }

    /// The messages sent to and received from this neighbor, by type:
    /// `counter`, with the UPDATEs the writer task counted as sent.
    pub fn message_counts(&self) -> [PeerCounter; BgpType::Max as usize] {
        let mut counts = self.counter;
        counts[BgpType::Update as usize].sent = self.updates_sent.load(Ordering::Relaxed);
        counts
    }

    pub fn is_ebgp(&self) -> bool {
        self.peer_type.is_ebgp()
    }

    pub fn is_ibgp(&self) -> bool {
        self.peer_type.is_ibgp()
    }

    /// The neighbor's RFC 9234 role as this session sees it, with its
    /// provenance for `show bgp neighbor`: `"received"` when the peer
    /// sent a Role capability on the current session, `"inferred"` (the
    /// counterpart of our role, loose mode) otherwise. `None` unless an
    /// `otc-local-role` is configured on an eBGP session.
    pub fn otc_remote_role(&self) -> Option<(BgpRole, &'static str)> {
        let local = self.config.otc_local_role?;
        if !self.is_ebgp() {
            return None;
        }
        let negotiated = self.state.is_established() || matches!(self.state, State::OpenConfirm);
        match self.cap_recv.role.and_then(|cap| cap.role()) {
            Some(received) if negotiated => Some((received, "received")),
            _ => Some((local.role.counterpart(), "inferred")),
        }
    }

    /// The active `local-as` substitute for this session, if any.
    /// `None` when the knob is off — and also while the `dual-as`
    /// fallback has flipped the session to the router's global AS, so
    /// every consumer (OPEN, ingress/egress prepends, update-group
    /// signature) degrades to normal behavior in lockstep, mirroring
    /// FRR's `peer->change_local_as` toggling.
    pub fn change_local_as(&self) -> Option<u32> {
        match self.config.local_as {
            Some(la) if !(la.dual_as && self.local_as_dual_fallback) => Some(la.as_number),
            _ => None,
        }
    }

    /// The AS number this session presents in its OPEN (My-AS field
    /// and AS4 capability): the `local-as` substitute when active, the
    /// router's global AS otherwise.
    pub fn open_local_as(&self) -> u32 {
        self.change_local_as().unwrap_or(self.local_as)
    }

    /// Egress IP TTL / IPv6 Hop Limit for this session, per the BGP TTL
    /// convention (matches FRR):
    ///   - `ttl-security` (GTSM) ⇒ 255 (also floors the ingress TTL —
    ///     see [`super::ttl`]);
    ///   - iBGP ⇒ 255 (peers are typically several IGP hops away);
    ///   - eBGP with `ebgp-multihop N` ⇒ N (peer up to N hops away);
    ///   - eBGP, directly connected (the default) ⇒ 1 (the peer must be
    ///     a single hop away — a router in the path drops the packet).
    ///
    /// `ebgp-multihop` is silently ignored on an iBGP peer (which already
    /// uses 255), mirroring FRR. ttl-security and ebgp-multihop cannot
    /// both be configured on one neighbor — the config callbacks reject
    /// the second (see `config_ttl_security` / `config_ebgp_multihop`) —
    /// so the ttl-security-before-ebgp-multihop ordering here is only a
    /// defensive fallback.
    pub fn session_ttl(&self) -> u8 {
        if self.config.transport.ttl_security || self.is_ibgp() {
            return super::ttl::MAX_TTL;
        }
        self.config
            .transport
            .ebgp_multihop
            .unwrap_or(super::ttl::DEFAULT_EBGP_TTL)
    }

    /// Whether the eBGP directly-connected-network check governs this
    /// peer. It governs exactly a single-hop eBGP session — eBGP with an
    /// egress TTL of 1, i.e. neither `ebgp-multihop` nor `ttl-security`
    /// (both raise the TTL and signal an intentionally non-adjacent peer)
    /// — that the operator has not exempted with `disable-connected-check`.
    /// iBGP, multihop/GTSM, unresolved (`0.0.0.0`/`::`) and link-local /
    /// unnumbered peers are never governed: the last two are on-link by
    /// construction. Mirrors FRR's `peer->sort == BGP_PEER_EBGP &&
    /// peer->ttl == BGP_DEFAULT_TTL && !PEER_FLAG_DISABLE_CONNECTED_CHECK`.
    pub fn connected_check_applies(&self) -> bool {
        self.is_ebgp()
            && self.session_ttl() == super::ttl::DEFAULT_EBGP_TTL
            && !self.config.transport.disable_connected_check
            && !self.address.is_unspecified()
            && !addr_is_v6_link_local(&self.address)
    }

    /// `update-source <interface>` is in force and the interface has
    /// given no address: it is unknown, or has no usable address of
    /// this neighbor's family. Such a neighbor is not dialed
    /// ([`fsm_start`], [`peer_start_connection`]) and has no BFD
    /// session — neither may leave from an address the statement did
    /// not name. An inbound connection is still taken: it arrives on
    /// the address the remote chose.
    pub fn update_source_pending(&self) -> bool {
        self.config.transport.update_source_if.is_some()
            && self.config.transport.update_source.is_none()
    }

    /// `tcp-ao` is configured and its key chain has no key to use: it
    /// does not exist, or no key of it is complete. Such a neighbor has
    /// no session. It is not dialed ([`fsm_start`],
    /// [`peer_start_connection`]) and its connections are not taken
    /// ([`Self::refuses`]): without a key on the socket the kernel would
    /// make them unauthenticated.
    pub fn ao_key_pending(&self) -> bool {
        self.config.transport.resolved_ao_key.is_none() && self.has_tcp_ao()
    }

    pub(super) fn has_tcp_ao(&self) -> bool {
        let ao = self.config.transport.ao_config.as_ref();
        ao.is_some_and(|ao| !ao.key_chain.is_empty())
    }

    /// Whether `stream`, a connection this neighbor opened, is not taken:
    /// with `tcp-ao`, one that is not under the key to use. The listener
    /// lets such a connection in when it has no key for the address it is
    /// from: there is none to use, it could not be put there, or the
    /// neighbor of an interface has another link-local address than the
    /// one it is known by.
    fn refuses(&self, stream: &TcpStream) -> bool {
        use std::os::fd::AsRawFd;
        let key = self.config.transport.resolved_ao_key.as_ref();
        self.has_tcp_ao()
            && key.is_none_or(|key| super::auth::hold_to_key(stream.as_raw_fd(), key).is_err())
    }

    /// Whether an `update-source <interface>` applies to this neighbor.
    /// Not to one reached over an IPv6 link-local address — an
    /// `interface-neighbor`, dormant (`::`) or not, among them: its
    /// source is the link it is on, and another interface's global
    /// address cannot reach it.
    pub fn update_source_interface_applies(&self) -> bool {
        !matches!(self.origin, super::peer_key::PeerOrigin::Interface { .. })
            && !addr_is_v6_link_local(&self.address)
    }

    /// True when the directly-connected-network check is satisfied: either
    /// it does not apply to this peer (see [`Self::connected_check_applies`])
    /// or the neighbor sits on one of our connected subnets
    /// ([`Self::shared_network`], which also reads `true` when the instance
    /// has no interface-address knowledge yet — the check fails open).
    /// Consulted by [`fsm_start`] before dialing the peer.
    pub fn connected_check_ok(&self) -> bool {
        !self.connected_check_applies() || self.shared_network
    }

    /// Whether fast-external-failover governs this peer: single-hop
    /// eBGP. FRR parity (`bgp_ifp_down`): default TTL-1 eBGP and GTSM
    /// (`ttl-security` — connected-only in zebra-rs) participate;
    /// `ebgp-multihop` opts out; iBGP (TTL 255) never participates.
    /// Deliberately NOT [`Self::connected_check_applies`]: that also
    /// exempts `disable-connected-check` and link-local peers, which
    /// FRR does fail over.
    pub fn fast_failover_applies(&self) -> bool {
        self.is_ebgp() && self.config.transport.ebgp_multihop.is_none()
    }

    /// Resolve the interface this peer's session rides, most precise
    /// source first: the interface key itself for unnumbered peers; the
    /// link-local connect scope; then the *local* socket address of the
    /// last connection that reached Established
    /// ([`Self::session_local_addr`]: a v6 scope-id directly, else the
    /// connected subnet the local address sits on — unlike the peer
    /// address, the local address stays unambiguous across parallel
    /// links to the same neighbor); and only then the subnet covering
    /// the peer address. The owning instance snapshots this into
    /// [`Self::session_ifindex`] when the session establishes (FRR
    /// caches `peer->nexthop.ifp` the same way).
    ///
    /// The local address comes before the peer address only when the
    /// kernel chose it ([`Self::session_local_routed`]): it is then on
    /// the interface the route to the neighbor leaves on, which is why
    /// it names the link. One an operator chose is on the interface it
    /// is configured on, and that need not be the link: a neighbor on
    /// one link, sourced from the address of another (`update-source`,
    /// or the address the neighbor dials), is still reached over its
    /// own. For such a session the subnet covering the peer address is
    /// asked first, and the local address only for a neighbor on no
    /// connected network, where it is all there is to go by.
    ///
    /// Not `param.local_addr`: that is written by every connection,
    /// also one that never establishes, e.g. a dial sourced from
    /// another interface while the link was down, which must not move
    /// the session's interface. Nor is the answer tied to the FSM
    /// state: the single-hop BFD session is keyed by it, and a key
    /// that changed when the session ended would move a session that
    /// is Up at the next address event.
    ///
    /// A local address on an interface no neighbor can be on (`lo`, a
    /// dummy device, a VRF master) names nothing: the subnet lookup
    /// does not answer with such an interface
    /// ([`super::connected::ConnectedSubnets::ifindex_for`]), and the
    /// resolution goes on to the subnet of the peer address. A session
    /// between loopbacks rides whatever link its route takes, and
    /// resolves to none.
    pub fn resolve_session_ifindex(
        &self,
        subnets: &super::connected::ConnectedSubnets,
    ) -> Option<u32> {
        if let PeerOrigin::Interface { ifindex } = self.origin {
            return Some(ifindex);
        }
        if let Some(scope) = self.scope_id {
            // v6 link-local numbered peer
            return Some(scope);
        }
        let local = self.session_local_addr;
        if let Some(std::net::SocketAddr::V6(v6)) = local
            && v6.scope_id() != 0
        {
            return Some(v6.scope_id());
        }
        let of_local = || local.and_then(|local| subnets.ifindex_for(local.ip()));
        let of_peer = || subnets.ifindex_for(self.address);
        if self.session_local_routed {
            of_local().or_else(of_peer)
        } else {
            of_peer().or_else(of_local)
        }
    }

    /// The connection the peer has now is the session's: keep its local
    /// address ([`Self::session_local_addr`]) and whether the kernel
    /// chose it ([`Self::session_local_routed`]). For the owning
    /// instance on the transition into Established, and for the accept
    /// that creates a dynamic neighbor.
    pub fn keep_session_local_addr(&mut self) {
        self.session_local_addr = self.param.local_addr;
        self.session_local_routed = self.primary_role == Some(Role::Active)
            && self.config.transport.update_source.is_none();
    }

    /// The interface a link-local next-hop from this peer is on: the link
    /// its session rides. An interface neighbor carries it as its scope.
    /// A neighbor configured by address has it once its session
    /// establishes ([`Self::session_ifindex`]): the local socket's scope
    /// when the session itself runs between link-locals, else the
    /// interface of the local address, as FRR reads `peer->nexthop.ifp`.
    /// `None` when neither is known.
    pub fn link_local_ifindex(&self) -> Option<u32> {
        self.scope_id.or(self.session_ifindex)
    }

    /// Effective BFD hop mode for this neighbour: the explicit
    /// `bfd multihop` override if set, else inferred from the BGP
    /// session type (iBGP ⇒ multihop), mirroring FRR's
    /// `PEER_IS_MULTIHOP`. eBGP-over-loopback uses the explicit
    /// override until a dedicated `ebgp-multihop` knob exists.
    pub fn bfd_multihop(&self) -> bool {
        self.config.bfd.multihop.unwrap_or_else(|| self.is_ibgp())
    }

    pub fn is_reflector_client(&self) -> bool {
        self.reflector_client
    }

    /// Borrowed view of this peer's outbound policy. The
    /// egress build takes this instead of `&Peer` so the same evaluation
    /// can run in a shard worker (which holds a `SyncCtx`, not a `Peer`).
    /// Rebuild the cached outbound-policy snapshot from the current
    /// Output-direction `prefix_set` / `policy_list`. Called whenever that
    /// policy resolves (`process_policy_msg`) so the `Arc` every `SyncCtx`
    /// clones stays current; the deep clone of the route-map / prefix-list
    /// happens here — once per resolve, never per advertised route.
    pub fn rebuild_out_policy(&mut self) {
        // The cached snapshot drives only the IPv4-unicast egress (the
        // `SyncCtx` family); other families read the peer directly.
        let v4u = AfiSafi::new(Afi::Ip, Safi::Unicast);
        self.out_policy = Arc::new(super::policy::OutPolicy {
            prefix_set: self
                .prefix_set_at(v4u, super::policy::InOut::Output)
                .clone(),
            policy_list: self
                .policy_list_at(v4u, super::policy::InOut::Output)
                .clone(),
        });
    }

    /// The effective inbound/outbound prefix-set for `afi_safi`: the
    /// family's explicit per-AFI binding if it names one, else the
    /// peer-wide [`prefix_set_legacy`] fallback (top-level / inherited).
    pub fn prefix_set_at(
        &self,
        afi_safi: AfiSafi,
        dir: super::policy::InOut,
    ) -> &super::policy::PrefixSetValue {
        match self.prefix_set.get(&afi_safi).map(|io| io.get(&dir)) {
            Some(v) if v.name.is_some() => v,
            _ => self.prefix_set_legacy.get(&dir),
        }
    }

    /// The effective inbound/outbound policy-list for `afi_safi`. Same
    /// per-AFI-wins-else-legacy rule as [`prefix_set_at`].
    pub fn policy_list_at(
        &self,
        afi_safi: AfiSafi,
        dir: super::policy::InOut,
    ) -> &super::policy::PolicyListValue {
        match self.policy_list.get(&afi_safi).map(|io| io.get(&dir)) {
            Some(v) if v.name.is_some() => v,
            _ => self.policy_list_legacy.get(&dir),
        }
    }

    /// Mutable per-AFI prefix-set slot, creating the family entry on
    /// demand. Used by the config + resolve paths to bind a name and to
    /// fill the resolved object.
    pub fn prefix_set_slot(
        &mut self,
        afi_safi: AfiSafi,
        dir: super::policy::InOut,
    ) -> &mut super::policy::PrefixSetValue {
        self.prefix_set.entry(afi_safi).or_default().get_mut(&dir)
    }

    /// Mutable per-AFI policy-list slot (see [`prefix_set_slot`]).
    pub fn policy_list_slot(
        &mut self,
        afi_safi: AfiSafi,
        dir: super::policy::InOut,
    ) -> &mut super::policy::PolicyListValue {
        self.policy_list.entry(afi_safi).or_default().get_mut(&dir)
    }

    /// Snapshot this peer's IPv4-unicast egress context (A2). `router_id`
    /// is the local/global router-id (`*bgp.router_id`), used for the
    /// next-hop fallback and the cluster-id. Cheap (all-`Copy`); the
    /// egress build (`route_update_ipv4`) takes this instead of `&Peer`
    /// so the same build can run in a shard worker that has no `Peer`.
    pub fn sync_ctx(&self, router_id: Ipv4Addr, as_sets_withdraw: bool) -> super::route::SyncCtx {
        super::route::SyncCtx {
            ident: self.ident,
            peer_type: self.peer_type,
            reflector_client: self.reflector_client,
            local_addr_v4: self.param.local_addr.and_then(|sa| match sa.ip() {
                IpAddr::V4(v4) => Some(v4),
                _ => None,
            }),
            local_addr_v6: self.param.local_addr.and_then(|sa| match sa.ip() {
                IpAddr::V6(v6) => Some(v6),
                _ => None,
            }),
            router_id,
            remote_id: self.remote_id,
            remote_address: self.address,
            vpnv4_next_hop_self: self.next_hop_self(Afi::Ip, Safi::MplsVpn),
            vpnv4_next_hop_unchanged: self.next_hop_unchanged(Afi::Ip, Safi::MplsVpn),
            vpnv4_enhe: self.is_enhe_negotiated(Afi::Ip, Safi::MplsVpn),
            unicast_next_hop_self: self.next_hop_self(Afi::Ip, Safi::Unicast),
            // RFC 7947 §2.2.1: a route server never rewrites the next-hop
            // of a forwarded route — the client must reach the originating
            // member directly. Locally originated rows still rewrite
            // (`route_update_ipv4` applies this to forwarded rows only).
            unicast_next_hop_unchanged: self.next_hop_unchanged(Afi::Ip, Safi::Unicast)
                || (self.is_ebgp() && self.config.route_server_client),
            egress_as: self.egress_as(),
            out_policy: self.out_policy.clone(),
            rpki: self.rpki.clone(),
            packet_tx: self.packet_tx.clone(),
            egress_depth: self.egress_depth.clone(),
            extended_message: self.opt.extended_message,
            as4: self.as4,
            attach_unknown_attr: self.config.attach_unknown_attr.clone(),
            rpki_send_state_community: self.config.rpki_send_state_community,
            as_sets_withdraw,
            enhe: self.enhe_next_hop,
            bmp_sent: self.sent_tap(),
        }
    }

    /// BMP: how this session is reported, with the queue of the
    /// instance's task, as an egress task is given it.
    pub fn sent_tap(&self) -> Option<super::bmp::egress::SentTap> {
        self.bmp_sent.map(|follow| super::bmp::egress::SentTap {
            follow,
            tx: self.tx.clone(),
        })
    }

    /// Recompute [`Self::enhe_next_hop`] from our interface addresses;
    /// returns whether it changed.
    pub fn refresh_enhe_next_hop(
        &mut self,
        addrs: &super::interface_addrs::InterfaceAddrs,
    ) -> bool {
        let now = super::route::enhe_next_hop(self, addrs);
        std::mem::replace(&mut self.enhe_next_hop, now) != now
    }

    /// The eBGP AS_PATH egress transform inputs for this peer (A2). Shared
    /// across address families — the v6 / LU / VPN advertise builders call
    /// `ebgp_egress_aspath` with this too.
    pub fn egress_as(&self) -> super::route::EgressAs {
        super::route::EgressAs {
            is_ebgp: self.is_ebgp(),
            local_as: self.local_as,
            remote_as: self.remote_as,
            as_override: self.config.as_override,
            remove_private_as: self.config.remove_private_as,
            local_as_substitute: self.change_local_as(),
            local_as_replace: self.config.local_as.is_some_and(|la| la.replace_as),
            // Roles are defined for eBGP only (RFC 9234 §4): an iBGP
            // session never runs the OTC egress procedures.
            otc_local_role: if self.is_ebgp() {
                self.config.otc_local_role.map(|r| r.role)
            } else {
                None
            },
            route_server_client: self.is_ebgp() && self.config.route_server_client,
        }
    }

    /// Whether `afi-safi <name> next-hop-self` is set for this neighbor in
    /// the given address family. Forces next-hop-self on forwarded routes
    /// (not just eBGP / self-originated) — see [`PeerSubConfig::next_hop_self`].
    pub fn next_hop_self(&self, afi: Afi, safi: Safi) -> bool {
        self.config
            .sub
            .get(&AfiSafi::new(afi, safi))
            .map(|c| c.next_hop_self)
            .unwrap_or(false)
    }

    /// Whether `afi-safi <name> next-hop-unchanged` is set for this
    /// neighbor in the given address family. Keeps the received next-hop
    /// (and VPN label) on eBGP advertisement of forwarded VPN and EVPN
    /// routes — see [`PeerSubConfig::next_hop_unchanged`].
    pub fn next_hop_unchanged(&self, afi: Afi, safi: Safi) -> bool {
        self.config
            .sub
            .get(&AfiSafi::new(afi, safi))
            .map(|c| c.next_hop_unchanged)
            .unwrap_or(false)
    }

    /// Whether our OPEN is out on the current attempt (OpenSent,
    /// OpenConfirm or Established). What an OPEN carries is fixed once it
    /// is sent, so a change to it, such as the family set, needs the
    /// session restarted from here on; before that the OPEN still to be
    /// built carries the change.
    pub fn open_sent(&self) -> bool {
        matches!(
            self.state,
            State::OpenSent | State::OpenConfirm | State::Established
        )
    }

    pub fn is_afi_safi(&self, afi: Afi, safi: Safi) -> bool {
        self.cap_map
            .entries
            .get(&CapMultiProtocol::new(&afi, &safi))
            .is_some_and(|cap| cap.negotiated())
    }

    /// The configured SRv6 `encapsulation-type` for this peer's IPv6
    /// unicast family (`afi-safi ipv6 encapsulation-type`), or `None`
    /// when unset. See [`AfiSafiEncapType`].
    pub fn ipv6_srv6_encap(&self) -> Option<AfiSafiEncapType> {
        self.config
            .sub
            .get(&AfiSafi::new(Afi::Ip6, Safi::Unicast))
            .and_then(|s| s.encapsulation_type)
    }

    /// `true` when this peer is SRv6-strict for IPv6 unicast
    /// (`encapsulation-type srv6`): a plain IPv6 unicast route without
    /// an SRv6 service SID must not be advertised to / accepted from it.
    /// `srv6-relax` and the unset default both return `false` (no
    /// SID-presence filtering).
    pub fn ipv6_srv6_strict(&self) -> bool {
        matches!(self.ipv6_srv6_encap(), Some(AfiSafiEncapType::Srv6))
    }

    /// IPv6 link-local next-hop to advertise in MP_REACH for
    /// IPv4-unicast NLRI once RFC 8950 Extended Next Hop is
    /// negotiated on this peer. Returns `None` for any peer that
    /// isn't interface-keyed, or when the egress interface's
    /// link-local hasn't been observed yet via `RibRx::AddrAdd`.
    /// Callers should pair this with [`Self::is_enhe_v4_negotiated`]
    /// before emitting.
    pub fn next_hop_v6(
        &self,
        addrs: &super::interface_addrs::InterfaceAddrs,
    ) -> Option<std::net::Ipv6Addr> {
        if !matches!(self.origin, PeerOrigin::Interface { .. }) {
            return None;
        }
        addrs.link_local_for(self.scope_id?)
    }

    /// Global IPv6 next-hop for the egress interface, or `None` if
    /// none is registered (pure-unnumbered links typically have no
    /// global v6). When this returns `Some` and
    /// [`Self::next_hop_v6`] also returns `Some`, the encoder emits
    /// the RFC 8950 32-octet `global || link-local` form; otherwise
    /// it emits the 16-octet link-local-only form.
    pub fn next_hop_v6_global(
        &self,
        addrs: &super::interface_addrs::InterfaceAddrs,
    ) -> Option<std::net::Ipv6Addr> {
        if !matches!(self.origin, PeerOrigin::Interface { .. }) {
            return None;
        }
        addrs.global_for(self.scope_id?)
    }

    /// True iff both directions of the BGP capability exchange
    /// advertised RFC 8950 Extended Next Hop for (IPv4-unicast,
    /// IPv6 next-hop). Mirrors the per-AFI/SAFI gate used by
    /// `update_group::signature_of` so the encoder and the
    /// update-group accounting agree on what's negotiated.
    pub fn is_enhe_v4_negotiated(&self) -> bool {
        self.is_enhe_negotiated(Afi::Ip, Safi::Unicast)
    }

    /// True iff both directions advertised RFC 8950 Extended Next Hop
    /// for (`afi`, `safi`, IPv6 next-hop). For VPNv4 it gates sending a
    /// route whose next-hop is IPv6 (RFC 8950 §3: a speaker that has
    /// not received the tuple cannot be sent one).
    pub fn is_enhe_negotiated(&self, afi: Afi, safi: Safi) -> bool {
        let supports = |cap: &Option<CapExtendedNextHop>| {
            cap.as_ref()
                .is_some_and(|c| c.supports_v6_nexthop_for(afi, safi))
        };
        supports(&self.cap_send.extended_nexthop) && supports(&self.cap_recv.extended_nexthop)
    }
}

pub struct BgpTop<'a> {
    pub router_id: &'a Ipv4Addr,
    pub local_rib: &'a mut LocalRib,
    /// Shard-scope Loc-RIB tables (unicast/LU/VPN). Split from
    /// `local_rib` per the RIB sharding plan's B.1/D3 partition —
    /// these are the tables a future shard task will own.
    pub shard: &'a mut super::shard::BgpShard,
    pub tx: &'a mpsc::Sender<Message>,
    pub rib_client: &'a crate::rib::client::RibClient,
    pub attr_store: &'a mut BgpAttrStore,
    pub update_groups: &'a mut super::update_group::UpdateGroupMap,
    /// Per-ifindex IPv6 link-local registry, used to resolve the v6
    /// next-hop for RFC 8950 IPv4-over-IPv6 emit on interface peers.
    pub interface_addrs: &'a super::interface_addrs::InterfaceAddrs,
    /// Per-VRF export hook. `None` when the runtime is the global
    /// `Bgp` (no VPNv4 export happens from default-VRF traffic);
    /// `Some(...)` when running inside a `BgpVrf` task — the
    /// shared route pipeline calls `vrf_emit_export` /
    /// `vrf_emit_withdraw` on best-path transitions so the global
    /// instance's VPNv4 LocRIB picks them up.
    pub vrf_export: Option<&'a super::vrf::VrfExporter>,
    /// VRF import dispatcher. Inverse of `vrf_export`: `Some(...)`
    /// in the global `Bgp` task; the v4vpn ingest path fans
    /// incoming routes out to every VRF whose `import_rts_v4`
    /// intersects the route's RT extcomms via
    /// `BgpVrfMsg::ImportV4`. `None` inside per-VRF tasks (they
    /// never receive VPNv4 NLRI directly).
    pub vrf_import: Option<&'a super::vrf::VrfImportDispatcher<'a>>,
    /// Next-Hop Tracking cache. `Some(...)` only in the global `Bgp`
    /// task (it owns the `rib_rx` stream that delivers
    /// `RibRx::NexthopUpdate`); the received-route path registers
    /// next-hops here and gates best-path on their resolution. `None`
    /// in per-VRF tasks and the local-origination/advertise BgpTops
    /// (no gating there).
    pub nexthop_cache: Option<&'a mut super::nht::NexthopCache>,
    /// Per-VRF imported-route transport maps, keyed by prefix and the
    /// imported candidate's `remote_id`. `Some` only inside a `BgpVrf`
    /// task; they let `fib_install_v4`/`v6` program an imported VPN
    /// winner's `{transport,service}` labelled tunnel entry instead of
    /// the plain next-hop entry, so CE-learned and imported routes
    /// arbitrate through one install path. The winner is looked up by
    /// its own id, so whichever candidate best-path picks — also after
    /// a CE route withdraws — finds its own transport. `None` on the
    /// global instance (plain unicast / VPN take other paths).
    pub vrf_transport_v4: Option<
        &'a std::collections::BTreeMap<
            (ipnet::Ipv4Net, u32),
            Vec<crate::rib::nht::ResolvedNexthop>,
        >,
    >,
    pub vrf_transport_v6: Option<
        &'a std::collections::BTreeMap<
            (ipnet::Ipv6Net, u32),
            Vec<crate::rib::nht::ResolvedNexthop>,
        >,
    >,
    /// Colour-aware nexthop resolver inputs. Optional because
    /// per-VRF BGP runtimes don't carry them today — Color →
    /// Flex-Algo binding is a default-VRF concept; per-VRF support
    /// is a follow-up. `None` short-circuits the resolver to
    /// "no Color-based label push".
    pub color_policy: Option<&'a super::color_policy::ColorPolicy>,
    pub flex_algo_routes: Option<
        &'a std::collections::BTreeMap<
            u8,
            prefix_trie::PrefixMap<ipnet::Ipv4Net, crate::rib::api::FlexAlgoNexthop>,
        >,
    >,
    /// SRv6 twin of `flex_algo_routes` (borrowed `Bgp::flex_algo_srv6_routes`):
    /// per-algo (prefix → node End SID) for colour-aware SRv6 H.Encap
    /// steering. `None` in contexts without colour steering (per-VRF).
    pub flex_algo_srv6_routes: Option<&'a super::color_policy::FlexAlgoSrv6Shadow>,
    /// Precomputed global-IPv6 SRv6 export data (`segment-routing srv6
    /// ipv6-unicast`), borrowed from the owning [`super::inst::Bgp`].
    /// `Some` only when origination is enabled and the locator has
    /// resolved; the egress path (`route_update_ipv6`) then stamps
    /// locally-originated routes with its End.DT6 Prefix-SID + locator
    /// next-hop. `None` on per-VRF tasks and whenever origination is off.
    pub srv6_ipv6_export: Option<&'a super::inst::Srv6Ipv6Export>,
    /// RFC 9774 global toggle (`router bgp as-sets-withdraw`). Borrowed
    /// from the owning [`super::inst::Bgp`].
    pub as_sets_withdraw: bool,
}

/// Resolve a connection identity against the peer's current slots.
/// `None` means the event came from a connection that owns no slot —
/// it was torn down or superseded (e.g. the §6.8 loser whose last
/// events were still queued) — and the FSM must ignore it.
fn resolve_conn(peer: &Peer, id: ConnId) -> Option<ConnTag> {
    if peer.primary_conn_id == Some(id) {
        Some(ConnTag::Primary)
    } else if peer.collision.as_ref().map(|c| c.conn_id) == Some(id) {
        Some(ConnTag::Collision)
    } else {
        bgp_fsm_trace!(
            peer,
            conn_id = id,
            "bgp: ignoring event from a superseded connection",
        );
        None
    }
}

pub fn fsm_next_state(peer: &mut Peer, event: Event) -> (State, FsmEffect) {
    match event {
        Event::ConfigUpdate => (peer.state, FsmEffect::None),
        Event::Start => (fsm_start(peer), FsmEffect::None),
        Event::Stop => (fsm_stop(peer), FsmEffect::None),
        Event::ConnRetryTimerExpires => (fsm_conn_retry_expires(peer), FsmEffect::None),
        Event::HoldTimerExpires => (fsm_holdtimer_expires(peer), FsmEffect::None),
        Event::CollisionHoldTimerExpires(id) => {
            (fsm_collision_hold_timer_expires(peer, id), FsmEffect::None)
        }
        Event::HeldOpenTimerExpires(id) => (fsm_held_open_timer_expires(peer, id), FsmEffect::None),
        Event::KeepaliveTimerExpires => (fsm_keepalive_expires(peer), FsmEffect::None),
        Event::IdleHoldTimerExpires => (fsm_idle_hold_timer_expires(peer), FsmEffect::None),
        Event::Connected(stream) => match peer.state {
            // No primary conn yet — our completed dial becomes it
            // (Idle drops the stream inside `fsm_connected`).
            State::Idle | State::Connect | State::Active => {
                (fsm_connected(peer, Role::Active, stream), FsmEffect::None)
            }
            // A primary already exists: an inbound we accepted while
            // still dialing reached the FSM first and took the primary
            // slot (role Passive). Our dial completing now is the
            // *second* connection, not a replacement — park it as the
            // §6.8 collision conn (role Active, since we initiated it)
            // and let resolution pick the survivor. Overwriting the
            // primary here silently orphaned the accepted conn's reader
            // — the very conn the remote was establishing on — and the
            // stray OPEN/Cease that followed knocked one side to Idle
            // while the other sat in Active, both redialling in 5s
            // lockstep. Mirror image of the inbound-accept arm in
            // `handle_peer_connection`; a third connection (primary
            // already Active, or a collision already parked) is
            // dropped, as two conns is the RFC max.
            State::OpenSent | State::OpenConfirm => {
                if peer.primary_role == Some(Role::Passive) && peer.collision.is_none() {
                    start_collision_conn(peer, Role::Active, stream);
                } else {
                    drop(stream);
                }
                (peer.state, FsmEffect::None)
            }
            State::Established => {
                drop(stream);
                (peer.state, FsmEffect::None)
            }
        },
        Event::ConnFail(id) => match resolve_conn(peer, id) {
            Some(conn) => (fsm_conn_fail(peer, conn), FsmEffect::None),
            None => (peer.state, FsmEffect::None),
        },
        Event::DialFail => (fsm_dial_fail(peer), FsmEffect::None),
        Event::BGPOpen(id, packet) => match resolve_conn(peer, id) {
            Some(conn) => (fsm_bgp_open(peer, conn, packet), FsmEffect::None),
            None => (peer.state, FsmEffect::None),
        },
        Event::BGPOpenRaw(id, open) => {
            let live = peer.live_conns();
            peer.open_log.record_received(id, open, live);
            (peer.state, FsmEffect::None)
        }
        Event::NotifMsg(id, packet) => match resolve_conn(peer, id) {
            Some(conn) => (fsm_bgp_notification(peer, conn, packet), FsmEffect::None),
            None => (peer.state, FsmEffect::None),
        },
        Event::KeepAliveMsg(id) => match resolve_conn(peer, id) {
            Some(conn) => (fsm_bgp_keepalive(peer, conn), FsmEffect::None),
            None => (peer.state, FsmEffect::None),
        },
        Event::UpdateMsg(packet) => {
            // UPDATEs come from an Established remote only, and it
            // cannot be Established on a parked conn whose OPEN we have
            // not answered. One that arrives while a KEEPALIVE is held
            // shows the remote Established on the primary: it refused
            // the parked conn, or is about to. Complete the handshake
            // so the UPDATE is not lost.
            if peer.state == State::OpenConfirm && take_held_keepalive(peer) {
                if let Some(collision) = peer.collision.take() {
                    close_collision(collision, NotifyCode::Cease, 7); // ConnectionCollisionResolution
                }
                peer.state = State::Established;
            }
            // UpdateMsg carries no ConnId (unlike the other wire
            // events), so `resolve_conn` can't screen it. Now that a
            // priority-lane teardown can precede queued UPDATEs, gate
            // on state instead — a stale UPDATE from a dead session
            // must not resurrect it to Established.
            if peer.state == State::Established {
                peer.counter[BgpType::Update as usize].rcvd += 1;
                timer::refresh_hold_timer(peer);
                (State::Established, FsmEffect::RouteUpdate(packet))
            } else {
                (peer.state, FsmEffect::None)
            }
        }
        Event::UpdateError(id, code, sub_code, data) => match resolve_conn(peer, id) {
            Some(ConnTag::Primary) => (
                fsm_update_error(peer, code, sub_code, data),
                FsmEffect::None,
            ),
            // The NOTIFICATION would go down the primary session, which
            // is not the one in error. The collision conn's ConnFail,
            // which follows, drops it.
            Some(ConnTag::Collision) | None => (peer.state, FsmEffect::None),
        },
        Event::MaxPrefixExceeded(exceeded) => {
            (fsm_max_prefix_exceeded(peer, exceeded), FsmEffect::None)
        }
        Event::MaxPrefixCheck => (peer.state, FsmEffect::MaxPrefixCheck),
        Event::MaxPrefixRestartExpires => {
            super::max_prefix::clear_overflow(peer);
            (peer.state, FsmEffect::None)
        }
        Event::RouteRefreshMsg(afi, safi) => {
            peer.counter[BgpType::RouteRefresh as usize].rcvd += 1;
            timer::refresh_hold_timer(peer);
            (peer.state, FsmEffect::RouteRefreshRecv { afi, safi })
        }
        Event::StaleTimerExpires(afi_safi) => {
            peer.timer.stale_timer.remove(&afi_safi);
            (peer.state, FsmEffect::StaleExpire(afi_safi))
        }
        Event::AdvTimerVpnv4Expires => (fsm_adv_timer_vpnv4_expires(peer), FsmEffect::None),
        Event::AdvTimerVpnv6Expires => (fsm_adv_timer_vpnv6_expires(peer), FsmEffect::None),
        Event::AdvTimerEvpnExpires => (fsm_adv_timer_evpn_expires(peer), FsmEffect::None),
    }
}

fn fsm_effect(
    id: usize,
    effect: FsmEffect,
    bgp: &mut BgpTop,
    peers: &mut PeerMap,
    shards: Option<&super::shard::pool::ShardPool>,
) {
    match effect {
        FsmEffect::None => {}
        FsmEffect::RouteUpdate(packet) => {
            route_from_peer(id, packet, bgp, peers, shards);
        }
        FsmEffect::StaleExpire(afi_safi) => {
            stale_route_withdraw(id, afi_safi, bgp, peers);
        }
        FsmEffect::RouteRefreshRecv { afi: _, safi: _ } => {
            super::route::route_refresh_peer(id, bgp, peers);
        }
        // Judged by `fsm` right after the effect, like a received UPDATE.
        FsmEffect::MaxPrefixCheck => {}
    }
}

pub fn fsm(
    bgp_ref: &mut BgpTop,
    peer_map: &mut PeerMap,
    id: usize,
    event: Event,
    shards: Option<&super::shard::pool::ShardPool>,
) {
    // Captured before `event` is consumed: the down-cause this event
    // implies, in case it ends the established session below.
    let event_reason = PeerDownReason::from_event(&event);

    // Compute new state (single match, only &mut Peer).
    let (prev_state, new_state, effect) = {
        // Events carry a bare peer ident and sit queued in the event
        // channel: a config delete (`peers.remove`), interface-neighbor
        // delete, or the dynamic-peer reaper can remove the peer
        // before a queued event for it is dispatched. A missing peer
        // is therefore a normal race, not a bug — drop the event. The
        // ident is never reused, so the event can't reach a peer
        // re-added under the same key either. (No path inside the FSM
        // call graph removes peers, so this single entry guard covers
        // the later lookups in this function.)
        let Some(peer) = peer_map.get_mut_by_idx(id) else {
            tracing::debug!(ident = id, "bgp: dropping FSM event for a removed peer");
            return;
        };
        let prev_state = peer.state;
        let (new_state, effect) = fsm_next_state(peer, event);
        peer.snmp.transition(prev_state, new_state);
        peer.state = new_state;
        (prev_state, new_state, effect)
    };

    // Capture even short-lived transitions before a recursive max-prefix teardown.
    if prev_state != new_state && peer_map.snmp.is_some() {
        peer_map.notify_transition(id, prev_state);
    }

    // Keep the membership index in lockstep with the live
    // `state.is_established()` predicate the fan-outs used to scan:
    // the index must flip together with the state set above, before
    // the FSM effect and route_clean below can fan anything out —
    // withdraw-before-clean excludes the dying peer exactly as the
    // live-state filters did.
    {
        let now_established = peer_map
            .get_by_idx(id)
            .map(|p| p.state.is_established())
            .unwrap_or(false);
        if prev_state.is_established() && !now_established {
            peer_map.membership_withdraw(id);
        } else if !prev_state.is_established() && now_established {
            peer_map.membership_enroll(id);
        }
    }

    // Execute side effects that need peer_map.
    let check_limits = matches!(
        effect,
        FsmEffect::RouteUpdate(_) | FsmEffect::MaxPrefixCheck
    );
    fsm_effect(id, effect, bgp_ref, peer_map, shards);

    // Direct call rather than a queued event: UPDATEs already queued for this
    // peer must not be ingested past the limit. The return skips the
    // state-transition block below, which the teardown runs for itself.
    if check_limits
        && let Some(event) = super::max_prefix::check_limits(id, bgp_ref.shard, peer_map, shards)
    {
        if let Some(peer) = peer_map.get_mut_by_idx(id) {
            settle_before_max_prefix_teardown(peer, prev_state);
        }
        fsm(bgp_ref, peer_map, id, event, shards);
        return;
    }

    // Handle state-transition consequences.
    {
        let peer = peer_map.get_mut_by_idx(id).unwrap();
        if prev_state == peer.state {
            return;
        }
        if prev_state.is_established() && !peer.state.is_established() {
            peer.instant = Some(Instant::now());
            // Record why the session ended: the initiator's parked
            // cause wins; else derive from the event itself.
            peer.last_reset = Some((
                peer.down_reason
                    .take()
                    .or(event_reason)
                    .unwrap_or(PeerDownReason::Unknown),
                Instant::now(),
            ));
            peer.max_prefix.session_down();
        }
        if !prev_state.is_established() && peer.state.is_established() {
            peer.instant = Some(Instant::now());
            peer.eor_received.clear();
            // A parked cause that never fired (its Stop lost a race
            // with the session coming up) must not mislabel the next
            // reset.
            peer.down_reason = None;
            // Nor may a NOTIFICATION of an attempt before this session be
            // taken for the one that ends it.
            peer.notification_sent = None;
            // The UPDATEs counted are this session's.
            peer.update_faults = UpdateFaults::default();
            // The extended next-hop the egress engines and the session-up
            // dump below use (review finding #29).
            peer.refresh_enhe_next_hop(bgp_ref.interface_addrs);
            // A2 ⑥ (gate-on): spawn the per-peer egress task. For now it
            // is idle (lifecycle only); routing the v4 egress to it comes later.
            if super::peer_egress::peer_egress_task_enabled() {
                let ctx = peer.sync_ctx(*bgp_ref.router_id, bgp_ref.as_sets_withdraw);
                let add_path = peer.opt.is_add_path_send(Afi::Ip, Safi::Unicast);
                peer.pet = Some(super::peer_egress::PeerEgressTask::spawn(ctx, add_path));
            }
            route_sync(peer, bgp_ref, shards.is_some());
        }
        timer::update_timers(peer);
    }

    // route_clean if leaving Established (needs peer_map).
    if prev_state.is_established() && !peer_map.get_by_idx(id).unwrap().state.is_established() {
        route_clean(id, bgp_ref, peer_map, shards);
        // Drop any in-flight resumable sync cursor (Tier 1a) — a
        // pending tick for this peer no-ops in `drive_sync_v4`, but
        // clear it so the keys snapshot isn't held past the session.
        if let Some(peer) = peer_map.get_mut_by_idx(id) {
            peer.sync_v4 = None;
            // A2 ⑥: drop the per-peer egress task (abort-on-drop) so it
            // doesn't outlive the session.
            peer.pet = None;
            // Nor is what BMP said of the session kept for the next.
            peer.bmp_sent = None;
        }
    }

    // Maintain update-group membership across the Established
    // boundary. Detach must run *after* route_clean so observability
    // sees the peer leave the group only once routes have been torn
    // down; attach runs after route_sync so the group reflects the
    // post-sync state. (The membership index flipped earlier, with
    // the state itself.)
    {
        let now_established = peer_map
            .get_by_idx(id)
            .map(|p| p.state.is_established())
            .unwrap_or(false);
        if prev_state.is_established() && !now_established {
            super::update_group::detach(bgp_ref.update_groups, peer_map, id);
        } else if !prev_state.is_established() && now_established {
            super::update_group::attach(
                bgp_ref.update_groups,
                peer_map,
                id,
                *bgp_ref.router_id,
                bgp_ref.as_sets_withdraw,
            );
            // The session-up dump ran above, before the peer had a group:
            // record what it sent in the group's egress engine now.
            if let Some(peer) = peer_map.get_by_idx(id) {
                super::route::record_session_up_dump_in_group_engine(peer, bgp_ref.update_groups);
            }
        }
        peer_map.debug_verify_membership();
    }
}

/// What the skipped state-transition block must still do before a direct
/// `MaxPrefixExceeded`: an UPDATE that completed the handshake made the peer
/// Established, whose entry drops a cause parked before the session came up,
/// so that it does not label this teardown.
fn settle_before_max_prefix_teardown(peer: &mut Peer, prev_state: State) {
    if !prev_state.is_established() && peer.state.is_established() {
        peer.down_reason = None;
    }
}

// The three advertise-debounce expiries below return `peer.state`, not
// a hardcoded `State::Established`: a timer that outlives its session
// (`route_clean` now cancels them, but any future re-arm path must not
// resurrect the bug) would otherwise forge an Idle peer into
// Established with no session behind it. The flush is likewise gated —
// a stale timer firing after a fast reconnect must not push the dead
// session's cached routes onto the new session's writer.

pub fn fsm_adv_timer_vpnv4_expires(peer: &mut Peer) -> State {
    peer.cache_vpnv4_timer = None;
    if peer.state.is_established() {
        peer.flush_vpnv4();
    }
    peer.state
}

pub fn fsm_adv_timer_vpnv6_expires(peer: &mut Peer) -> State {
    peer.cache_vpnv6_timer = None;
    if peer.state.is_established() {
        peer.flush_vpnv6();
    }
    peer.state
}

pub fn fsm_adv_timer_evpn_expires(peer: &mut Peer) -> State {
    peer.cache_evpn_timer = None;
    if peer.state.is_established() {
        peer.flush_evpn();
    }
    peer.state
}

/// `fe80::/10` test (RFC 4291 §2.5.6). `Ipv6Addr::is_unicast_link_local`
/// is still unstable, so open-code it. A link-local / unnumbered peer is
/// directly attached by construction and is never subject to the eBGP
/// connected check.
fn addr_is_v6_link_local(addr: &IpAddr) -> bool {
    matches!(addr, IpAddr::V6(a) if (a.segments()[0] & 0xffc0) == 0xfe80)
}

pub fn fsm_start(peer: &mut Peer) -> State {
    // RFC 4271 §8.2.2: the start events are ignored in OpenSent,
    // OpenConfirm and Established. One reaches a peer there when the
    // timer or the kick that sent it was armed while the peer was still
    // parked: the redial pacer of Active is left running by an accepted
    // connection (`handle_peer_connection` runs no `update_timers`), and
    // `Bgp::link_up_kick` and `Bgp::refresh_connected` queue theirs
    // behind whatever the peer does next. Dialing here put the peer back
    // in Connect with the connection it had taken still attached: the
    // handshake on it was lost, and a neighbor that never completed it
    // kept the connection for good, the peer showing Active.
    //
    // What ends a wait in OpenSent is the hold timer of that state
    // (`timer::start_open_sent_hold_timer`), which a dial from here also
    // dropped. Without that timer this guard would leave a peer whose
    // neighbor connects in and stays silent in OpenSent for good.
    if matches!(
        peer.state,
        State::OpenSent | State::OpenConfirm | State::Established
    ) {
        return peer.state;
    }
    if peer.max_prefix.overflow.is_some() {
        return State::Idle;
    }
    if !peer.is_dialable() {
        // The timer that sent this was armed while the peer could still be
        // dialed. Idle to Idle runs no `update_timers`, so drop it here: left
        // in place, spent, it would keep `Peer::start` from arming a new one.
        peer.timer.idle_hold_timer = None;
        return State::Idle;
    }
    if peer.is_passive() {
        // A passive peer waits in Active for the neighbor's connection
        // and never dials. The timers hold to that: `update_timers` parks
        // it there with no idle hold timer, and a failed connection arms
        // no redial. But the instance queues a start event for every
        // parked peer whose link came up (`Bgp::link_up_kick`) or whose
        // subnet appeared (`Bgp::refresh_connected`), and that one dialed.
        // A dial in flight is from before the peer was passive: give it
        // up, with the ConnectRetryTimer that would repeat it.
        peer.task.connect = None;
        peer.timer.connect_retry = None;
        return State::Active;
    }
    peer.first_start = false;
    // eBGP directly-connected-network check: a single-hop eBGP peer that
    // is not on a connected subnet must not be dialed unless the operator
    // set `disable-connected-check`. FRR gates the same case through NHT;
    // we hold the active connection in Active and re-evaluate on the
    // connect-retry timer. The instance also re-kicks us with Event::Start
    // the moment a connected route to the peer appears
    // (`Bgp::refresh_connected`), and a relevant config change bounces the
    // peer through its callback — so the connect-retry tick is only a
    // backstop.
    if !peer.connected_check_ok() {
        bgp_fsm_trace!(
            peer,
            "bgp: holding eBGP session — neighbor is not on a connected network and disable-connected-check is off",
        );
        peer.timer.connect_retry = Some(timer::start_connect_retry_timer(peer));
        return State::Active;
    }
    // `update-source <interface>` with no address to give: hold the
    // active connection the same way. The instance sends Event::Start
    // when the interface gives one (`config::update_source_resolve`), so
    // the connect-retry tick is again only a backstop — it cannot find
    // the address itself, the FSM does not see the interface table.
    if peer.update_source_pending() {
        bgp_fsm_trace!(
            peer,
            "bgp: holding session — the update-source interface has no usable address for this neighbor",
        );
        peer.timer.connect_retry = Some(timer::start_connect_retry_timer(peer));
        return State::Active;
    }
    // `tcp-ao` with no key to use: held the same way. The instance sends
    // Event::Start when the key chain has one (`auth::adopt_key`).
    if peer.ao_key_pending() {
        bgp_fsm_trace!(
            peer,
            "bgp: holding session — the tcp-ao key-chain has no usable key",
        );
        peer.timer.connect_retry = Some(timer::start_connect_retry_timer(peer));
        return State::Active;
    }
    peer.task.connect = Some(peer_start_connection(peer));
    // RFC 4271: the ConnectRetryTimer runs while we dial — started on
    // leaving Idle, restarted on every redial. If it expires before
    // the dial resolves (a blackholed SYN), its Event::Start lands
    // back here and replaces the stuck dial.
    peer.timer.connect_retry = Some(timer::start_connect_retry_timer(peer));
    State::Connect
}

pub fn fsm_stop(_peer: &mut Peer) -> State {
    State::Idle
}

pub fn open_asn(packet: &OpenPacket) -> u32 {
    if let Some(as4) = &packet.bgp_cap.as4 {
        as4.asn
    } else {
        packet.asn as u32
    }
}

/// RFC 4271 §6.8 and RFC 6286 §2.3: keep the connection initiated
/// by the speaker with the greater identifier, breaking an eBGP tie
/// with the AS numbers visible to both speakers.
fn collision_winner(
    local_id: Ipv4Addr,
    remote_id: Ipv4Addr,
    local_as: u32,
    remote_as: u32,
) -> Role {
    if (local_id, local_as) > (remote_id, remote_as) {
        Role::Active
    } else {
        Role::Passive
    }
}

/// Compare at the same width on both ends. With a two-octet peer,
/// an unmappable ASN appears in My AS as AS_TRANS (RFC 6793 §3).
/// Use the arriving OPEN here, before we have recorded its capabilities.
fn open_collision_winner(
    peer: &Peer,
    remote_id: Ipv4Addr,
    remote_as: u32,
    remote_cap: &BgpCap,
) -> Role {
    let as4 = peer.cap_send.as4.is_some() && remote_cap.as4.is_some();
    let visible = |asn: u32| {
        if as4 {
            asn
        } else {
            u32::from(u16::try_from(asn).unwrap_or(AS_TRANS))
        }
    };
    collision_winner(
        peer.local_identifier.unwrap_or(peer.router_id),
        remote_id,
        visible(peer.open_local_as()),
        visible(remote_as),
    )
}

/// Send a NOTIFICATION on the collision conn's packet_tx and drop the
/// conn (its reader/writer tasks exit when the stream closes). Used to
/// tear down the loser of §6.8 resolution.
fn close_collision(collision: CollisionConn, code: NotifyCode, sub_code: u8) {
    let notif = NotificationPacket::new(code, sub_code, Vec::new());
    let bytes: BytesMut = notif.into();
    let _ = collision.packet_tx.send(bytes);
    // Drop packet_tx to close the writer's channel, cancel the
    // reader, and *detach* the writer so it drains the NOTIFICATION
    // onto the wire and exits — dropping it would abort the task
    // with the frame still queued, sending a bare FIN instead.
    let CollisionConn { reader, writer, .. } = collision;
    drop(reader);
    writer.detach();
}

/// The primary has died with a conn parked: the session goes on over
/// that conn, in OpenSent (its OPEN went out when it was parked). An OPEN
/// it delivered while the primary could still have won §6.8
/// (`CollisionConn::open`) is processed now, and a KEEPALIVE it
/// delivered since then (`held_keepalive`) completes the handshake.
fn fall_back_to_collision(peer: &mut Peer, mut collision: CollisionConn) -> State {
    let open = collision.open.take();
    promote_collision_to_primary(peer, collision);
    let Some(open) = open else {
        return State::OpenSent;
    };
    peer.state = State::OpenSent;
    let state = process_open(peer, ConnTag::Primary, open);
    if state == State::OpenConfirm && take_held_keepalive(peer) {
        State::Established
    } else {
        state
    }
}

/// What is left of the time the primary conn, in OpenSent, has to
/// deliver its OPEN now that the remote's is to be held on the parked
/// conn. The time starts with the first OPEN held for this primary and is
/// not started over by a later one: the remote gives a conn up when its
/// own hold timer finds its OPEN unanswered, and dials again. With a hold
/// time shorter than [`timer::HELD_OPEN_TIME`], a time started over for
/// each of those conns would never run out.
fn held_open_time_left(peer: &mut Peer) -> std::time::Duration {
    let since = match (peer.held_open_since, peer.primary_conn_id) {
        (Some((id, since)), Some(primary)) if id == primary => since,
        (_, primary) => {
            let now = Instant::now();
            peer.held_open_since = primary.map(|id| (id, now));
            now
        }
    };
    std::time::Duration::from_secs(timer::HELD_OPEN_TIME).saturating_sub(since.elapsed())
}

/// The remote's OPEN came on the parked conn, where it is held because
/// §6.8 would keep the primary, and [`timer::HELD_OPEN_TIME`] later the
/// primary has still not delivered its own. The remote is alive and
/// speaks on the conn it opened; on the one it would have answered at
/// once it says nothing. The primary is closed (Cease, Connection
/// Collision Resolution) and the session goes on over the parked conn,
/// as it does when the primary fails (`fsm_conn_fail`).
///
/// Before, only the hold timer of OpenSent ended this wait
/// ([`fsm_holdtimer_expires`]), four minutes after the primary came up.
/// The remote, meanwhile, waited in OpenConfirm for the KEEPALIVE that
/// answers its OPEN, gave the conn up at its own hold time and dialed
/// again, every time.
fn fsm_held_open_timer_expires(peer: &mut Peer, id: ConnId) -> State {
    // Only while the primary is still silent, and only the conn the
    // timer was armed for: by the time the expiry is handled the
    // primary's OPEN may have resolved the collision, or another conn
    // may be parked.
    if peer.state != State::OpenSent {
        return peer.state;
    }
    let Some(collision) = peer
        .collision
        .take_if(|collision| collision.conn_id == id && collision.open.is_some())
    else {
        return peer.state;
    };
    bgp_fsm_trace!(
        peer,
        secs = timer::HELD_OPEN_TIME,
        "bgp: no OPEN from the neighbor on the first connection within the held-OPEN time — closing it, the session goes on over the one the neighbor opened",
    );
    close_primary(peer, NotifyCode::Cease, 7); // ConnectionCollisionResolution
    fall_back_to_collision(peer, collision)
}

/// Whether the current primary conn's KEEPALIVE was held
/// (`fsm_bgp_keepalive`). Clears the hold either way.
fn take_held_keepalive(peer: &mut Peer) -> bool {
    peer.held_keepalive
        .take()
        .is_some_and(|id| peer.primary_conn_id == Some(id))
}

/// The parked conn is gone without winning §6.8, and the primary
/// carries the session. A KEEPALIVE held while the parked conn could
/// still win completes the handshake now.
fn collision_closed(peer: &mut Peer) -> State {
    if peer.state == State::OpenConfirm && take_held_keepalive(peer) {
        State::Established
    } else {
        peer.state
    }
}

/// Tear down the primary connection in place (send NOTIFICATION
/// first, then release the reader/writer/packet_tx triple — the
/// writer is detached, not aborted, so the NOTIFICATION drains onto
/// the wire before the socket closes).
fn close_primary(peer: &mut Peer, code: NotifyCode, sub_code: u8) {
    peer_send_notification(peer, code, sub_code, Vec::new());
    peer.packet_tx = None;
    peer.task.reader = None;
    if let Some(writer) = peer.task.writer.take() {
        writer.detach();
    }
    peer.primary_role = None;
    peer.primary_conn_id = None;
}

/// Move the collision conn into the primary slot. Caller is
/// responsible for having already torn down the previous primary.
/// Transferring `conn_id` is what re-routes the promoted conn's
/// events: from here on they resolve to `ConnTag::Primary` at
/// dispatch, so its KEEPALIVEs refresh the hold timer and its death
/// tears the session down — the two things the §6.8 winner's conn
/// silently lost when its role tag was baked in at spawn.
fn promote_collision_to_primary(peer: &mut Peer, collision: CollisionConn) {
    peer.snmp.connection = collision.snmp;
    peer.packet_tx = Some(collision.packet_tx);
    peer.task.reader = Some(collision.reader);
    peer.task.writer = Some(collision.writer);
    peer.primary_role = Some(collision.role);
    peer.primary_conn_id = Some(collision.conn_id);
    // Show the surviving connection's endpoints, not the dead
    // primary's (the collision conn is always accepted, so its
    // local port is the listen port and its remote port ephemeral).
    if collision.local_addr.is_some() {
        peer.param.local_addr = collision.local_addr;
    }
    if collision.remote_addr.is_some() {
        peer.param.remote_addr = collision.remote_addr;
    }
}

pub fn fsm_bgp_open(peer: &mut Peer, conn: ConnTag, packet: OpenPacket) -> State {
    peer.counter[BgpType::Open as usize].rcvd += 1;
    process_open(peer, conn, packet)
}

/// [`fsm_bgp_open`] without the count: also processes an OPEN received
/// earlier and held (`CollisionConn::open`).
fn process_open(peer: &mut Peer, conn: ConnTag, packet: OpenPacket) -> State {
    // Peer ASN — from the 4-octet AS capability when present, else the
    // 2-octet My-AS field (RFC 6793 §4.1).
    let asn = open_asn(&packet);

    // RFC 6793 §4.2 internal consistency of the peer's OPEN: the
    // capability must not name the AS_TRANS placeholder as a real AS,
    // and the My-AS field must be either AS_TRANS or the capability
    // value itself. (A 4-octet ASN has no 2-octet form, so AS_TRANS in
    // My-AS with the real ASN in the capability is the one legal way to
    // announce it — the check the old code failed: it re-compared the
    // raw 2-octet field against `remote_as` and sent every 4-byte-ASN
    // peer back to Idle.)
    let open_consistent = match &packet.bgp_cap.as4 {
        Some(cap) => {
            cap.asn != u32::from(AS_TRANS)
                && (packet.asn == AS_TRANS || u32::from(packet.asn) == cap.asn)
        }
        None => true,
    };

    // Compare with configured asn. `remote-as external` accepts any AS
    // but ours (FRR: an eBGP session with our own AS is a config error).
    let asn_ok = if peer.config.remote_as_external {
        asn != peer.local_as
    } else {
        peer.remote_as == asn
    };
    if !asn_ok || !open_consistent {
        // The OPEN that fails this check came on `conn`. For Primary
        // this matches today's behaviour. For Collision we just tear
        // the collision conn down and stay in our current state — the
        // primary conn is unaffected.
        if conn == ConnTag::Collision
            && let Some(collision) = peer.collision.take()
        {
            close_collision(
                collision,
                NotifyCode::OpenMsgError,
                OpenError::BadPeerAS.into(),
            );
            return collision_closed(peer);
        }
        peer_send_notification(
            peer,
            NotifyCode::OpenMsgError,
            OpenError::BadPeerAS.into(),
            Vec::new(),
        );
        return State::Idle;
    }
    // `remote-as external` learns the AS here, on every session: the
    // checks below and the session itself (enforce-first-as, show) read
    // the neighbor's actual AS.
    if peer.config.remote_as_external {
        peer.remote_as = asn;
    }

    // RFC 9234 §4.2 role correctness. Same connection-tag split as the
    // AS check above: a failing collision conn is torn down alone, a
    // failing primary conn takes the session to Idle.
    if let Err(mismatch) =
        otc_role_check(peer.config.otc_local_role, peer.is_ebgp(), &packet.bgp_cap)
    {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: OTC role mismatch — {mismatch}; sending Role Mismatch NOTIFICATION",
        );
        peer.otc_role_mismatch = Some(mismatch);
        if conn == ConnTag::Collision
            && let Some(collision) = peer.collision.take()
        {
            close_collision(
                collision,
                NotifyCode::OpenMsgError,
                OpenError::RoleMismatch.into(),
            );
            return collision_closed(peer);
        }
        peer_send_notification(
            peer,
            NotifyCode::OpenMsgError,
            OpenError::RoleMismatch.into(),
            Vec::new(),
        );
        return State::Idle;
    }
    peer.otc_role_mismatch = None;

    if peer.state != State::OpenSent && peer.state != State::OpenConfirm {
        // OPEN in an unexpected state — discard.
        return peer.state;
    }
    if packet.hold_time > 0 && packet.hold_time < 3 {
        return State::Idle;
    }
    let remote_id = Ipv4Addr::new(
        packet.bgp_id[0],
        packet.bgp_id[1],
        packet.bgp_id[2],
        packet.bgp_id[3],
    );

    // RFC 6286 §2.2 (updating RFC 4271 §6.2): a zero BGP Identifier is
    // a Bad BGP Identifier. It has to be refused before collision
    // resolution below, which would otherwise compare it as if it were a
    // real identifier; accepted, it also became the router-id every
    // lowest-identifier tie-break prefers. Same connection-tag split as
    // the AS check above: a collision conn is closed alone, a primary
    // conn takes the session to Idle.
    if remote_id.is_unspecified() {
        tracing::warn!(
            peer = %peer.display_name(),
            "bgp: OPEN carries BGP Identifier 0.0.0.0; sending Bad BGP Identifier NOTIFICATION",
        );
        if conn == ConnTag::Collision
            && let Some(collision) = peer.collision.take()
        {
            close_collision(
                collision,
                NotifyCode::OpenMsgError,
                OpenError::BadBgpIdentifier.into(),
            );
            return collision_closed(peer);
        }
        peer_send_notification(
            peer,
            NotifyCode::OpenMsgError,
            OpenError::BadBgpIdentifier.into(),
            Vec::new(),
        );
        return State::Idle;
    }

    // RFC 4271 §6.8 collision resolution. If we have both a primary
    // and a collision connection at the moment this OPEN arrives, the
    // peer's BGP Identifier (just learned) tells us which side's
    // connection should survive.
    if let Some(mut collision) = peer.collision.take() {
        let winner_role = open_collision_winner(peer, remote_id, asn, &packet.bgp_cap);
        let arriving_role = match conn {
            ConnTag::Primary => peer.primary_role.unwrap_or(Role::Active),
            ConnTag::Collision => collision.role,
        };
        if winner_role != arriving_role {
            match conn {
                ConnTag::Primary => {
                    // The primary loses to the parked conn — but that
                    // conn is still pre-OPEN, and §6.8 only resolves
                    // against a connection that has itself reached
                    // OpenConfirm. It may already be dead: when both
                    // sides dial at once, the remote that accepts our
                    // dial while still in Connect aborts its own, so
                    // its dial reaches us as a socket nobody will ever
                    // speak on. Closing the live primary in its favor
                    // (Cease/7) sent the remote to Idle and promoted a
                    // corpse; both sides then redialled in 5s lockstep
                    // and repeated it. Defer instead: take this OPEN to
                    // OpenConfirm, keep the parked conn — its OPEN, if
                    // one comes, resolves the collision below on the
                    // `ConnTag::Collision` arm, and its death just frees
                    // the slot. Until one of them happens a KEEPALIVE on
                    // this conn is held (`fsm_bgp_keepalive`).
                    peer.collision = Some(collision);
                }
                ConnTag::Collision if peer.state == State::OpenSent => {
                    // The arriving conn (collision) loses to the primary,
                    // whose OPEN is still to come — and may never come:
                    // the remote may have dropped that conn, refusing our
                    // dial while still Idle or aborting its own when it
                    // took ours. Closing this live conn for it sent the
                    // remote to Idle while the primary died, and both
                    // redialled after the idle hold. The mirror of the
                    // deferral above: keep both, and this OPEN. The
                    // primary's OPEN resolves the collision (the
                    // `ConnTag::Primary` arm below); its death leaves the
                    // session to this conn (`fall_back_to_collision`).
                    //
                    // So does its silence. A primary that is alive
                    // delivers its OPEN within moments of this one: the
                    // remote sends it when it takes the connection. One
                    // that has not within `timer::HELD_OPEN_TIME` is
                    // given up (`fsm_held_open_timer_expires`).
                    let left = held_open_time_left(peer);
                    if !left.is_zero() {
                        collision.open = Some(packet);
                        collision.hold_timer =
                            timer::start_held_open_timer(peer, collision.conn_id, left);
                        peer.collision = Some(collision);
                        return peer.state;
                    }
                    // The primary had that time already, while an earlier
                    // conn of the remote was parked here: the remote gave
                    // that one up, unanswered, and dialed again. The
                    // session goes on over this conn at once, and this
                    // OPEN is processed as the primary's.
                    bgp_fsm_trace!(
                        peer,
                        secs = timer::HELD_OPEN_TIME,
                        "bgp: no OPEN from the neighbor on the first connection within the held-OPEN time — closing it, the session goes on over the one the neighbor opened",
                    );
                    close_primary(peer, NotifyCode::Cease, 7); // ConnectionCollisionResolution
                    promote_collision_to_primary(peer, collision);
                }
                ConnTag::Collision => {
                    // The arriving conn (collision) loses to a primary
                    // whose OPEN has been processed: drop it and leave
                    // the primary in OpenConfirm. A crossed inbound can be
                    // accepted and parked after our dial reached
                    // OpenConfirm. Forcing OpenSent there discarded the
                    // winner's OPEN: we waited for an OPEN that never
                    // comes again and dropped the remote's KEEPALIVE,
                    // while the remote, holding ours, sat Established on
                    // the same connection until its hold timer expired.
                    close_collision(collision, NotifyCode::Cease, 7); // ConnectionCollisionResolution
                    return collision_closed(peer);
                }
            }
        } else {
            // Arriving conn is the winner. Close the other conn and
            // continue processing this OPEN.
            match conn {
                ConnTag::Primary => {
                    // Primary wins, collision loses.
                    close_collision(collision, NotifyCode::Cease, 7);
                }
                ConnTag::Collision => {
                    // Collision wins, primary loses (from OpenSent, or
                    // from OpenConfirm after a deferral above). Tear
                    // down primary, then move collision into the
                    // primary slot so the rest of fsm_bgp_open writes
                    // to the right tx.
                    close_primary(peer, NotifyCode::Cease, 7);
                    promote_collision_to_primary(peer, collision);
                }
            }
        }
    } else if conn == ConnTag::Collision {
        // OPEN arrived on a collision conn that the peer has already
        // forgotten about (e.g. a race where conn_fail cleared the
        // slot first). Discard.
        return peer.state;
    }

    peer.snmp.connection.version = packet.version;
    peer.snmp.connection.remote_as = Some(packet.asn);
    peer.snmp.connection.resolved_as = Some(asn);
    peer.remote_id = remote_id;

    timer::update_open_timers(peer, &packet);

    // Register recv caps.
    cap_register_recv(&packet.bgp_cap, &mut peer.cap_map);

    // Register add path caps.
    cap_addpath_recv(&packet.bgp_cap, &mut peer.opt, &peer.config.addpath);

    // RFC 6793: the session runs 4-octet AS encoding iff both sides
    // advertised the capability. `peer.as4` feeds the update-group
    // signature and the egress encode; `peer.opt.as4` mirrors it for
    // the parse option. (Our half was recorded when the OPEN we sent
    // was built.)
    peer.opt.as4.recv = packet.bgp_cap.as4.is_some();
    peer.as4 = peer.opt.is_as4();

    // Extended message negotiation (RFC 8654), for this OPEN: assigned,
    // not only set, so that an earlier attempt which negotiated it and
    // ended before Established does not leave it on.
    peer.opt.extended_message =
        peer.cap_send.extended.is_some() && packet.bgp_cap.extended.is_some();

    // Record received capability.
    peer.cap_recv = packet.bgp_cap;

    // Per RFC 4271 §8.2.2, after validating the peer's OPEN we send
    // KEEPALIVE and transition to OpenConfirm. The
    // OpenConfirm→Established move happens when the peer's KEEPALIVE
    // is received (handled in `fsm_bgp_keepalive`).
    peer_send_keepalive(peer);
    State::OpenConfirm
}

pub fn fsm_bgp_notification(peer: &mut Peer, conn: ConnTag, packet: NotificationPacket) -> State {
    if conn == ConnTag::Primary {
        peer.snmp.connection.notification(&packet, true);
    }
    peer.counter[BgpType::Notification as usize].rcvd += 1;
    // A NOTIFICATION is the peer telling us why it is tearing the session down.
    // The dispatch-level `recv NOTIFICATION` in `Bgp::process_msg` only records
    // that one arrived; this is the decoded reason, including any RFC 9003
    // shutdown communication — an operator's "maintenance window, back at 03:00"
    // is worth exactly as much as the numeric subcode next to it. Same
    // `tracing packet notification` gate as its sibling.
    bgp_packet_trace!(
        peer,
        PacketKind::Notification,
        Direction::Recv,
        "bgp: NOTIFICATION received: {} / {}{}",
        packet.code,
        bgp_packet::notify_sub_code_str(packet.code, packet.sub_code),
        packet
            .shutdown_communication()
            .map(|m| format!(" — \"{m}\""))
            .unwrap_or_default(),
    );
    // `local-as … dual-as` (RFC 7705 migration aid): a Bad Peer AS
    // means the neighbor's `remote-as` expects the other one of our
    // two AS numbers — flip which one the next OPEN presents. FRR
    // retries the same way on this NOTIFICATION (bgp_packet.c).
    if packet.code == NotifyCode::OpenMsgError
        && packet.sub_code == u8::from(OpenError::BadPeerAS)
        && peer.config.local_as.is_some_and(|la| la.dual_as)
    {
        peer.local_as_dual_fallback = !peer.local_as_dual_fallback;
        bgp_fsm_trace!(
            peer,
            "bgp: Bad Peer AS with local-as dual-as — next OPEN presents AS {}",
            peer.open_local_as(),
        );
    }
    // NOTIFICATION on the collision conn just kills that conn; the
    // primary session is unaffected.
    if conn == ConnTag::Collision
        && let Some(collision) = peer.collision.take()
    {
        drop(collision);
        return collision_closed(peer);
    }
    // NOTIFICATION on the primary closes that connection. With a §6.8
    // conn still parked, the session continues on it in OpenSent (its
    // OPEN went out when it was parked) rather than restarting from
    // Idle: this is the remote closing its collision loser, and it is
    // waiting for us on the other conn — a restart here drops that
    // conn too and puts both sides back into a lockstep redial.
    if let Some(collision) = peer.collision.take() {
        peer.packet_tx = None;
        peer.task.reader = None;
        peer.task.writer = None;
        return fall_back_to_collision(peer, collision);
    }
    State::Idle
}

pub fn fsm_bgp_keepalive(peer: &mut Peer, conn: ConnTag) -> State {
    peer.counter[BgpType::Keepalive as usize].rcvd += 1;
    // KEEPALIVE on a collision conn before §6.8 has resolved is
    // meaningless to us (we haven't decided whether to keep the conn).
    // Ignore it; the resolution will happen when an OPEN arrives. On one
    // holding the remote's OPEN, it completes the handshake if the conn
    // takes over (`fall_back_to_collision`): the remote sends no other
    // until its keepalive interval, and meanwhile takes the session as
    // up.
    if conn == ConnTag::Collision {
        if let Some(collision) = peer.collision.as_ref()
            && collision.open.is_some()
        {
            peer.held_keepalive = Some(collision.conn_id);
        }
        return peer.state;
    }
    timer::refresh_hold_timer(peer);
    match peer.state {
        // A conn still parked here sent its OPEN, which has not arrived
        // yet. If that conn wins §6.8, the remote resolves the collision
        // in its favor once our OPEN on it arrives there, and closes
        // this conn. Going Established here closed the winner instead:
        // each side closed the conn the other kept, and both reset. Two
        // peers that dial each other at once do this whenever each
        // takes the other's dial before its own, and one side's
        // KEEPALIVE overtakes the other's OPEN. Hold the KEEPALIVE until
        // the parked conn's OPEN resolves the collision
        // (`fsm_bgp_open`), or its death leaves this conn
        // (`collision_closed`). A parked conn that stays open and says
        // nothing is closed by its own hold timer
        // (`fsm_collision_hold_timer_expires`).
        State::OpenConfirm
            if peer.collision.as_ref().is_some_and(|collision| {
                collision.role
                    == open_collision_winner(peer, peer.remote_id, peer.remote_as, &peer.cap_recv)
            }) =>
        {
            peer.held_keepalive = peer.primary_conn_id;
            State::OpenConfirm
        }
        // RFC 4271 §8.2.2: KEEPALIVE in OpenConfirm completes the
        // handshake and moves us to Established. A conn still parked
        // here is the §6.8 loser, which §6.8 closes.
        State::OpenConfirm | State::Established => {
            if let Some(collision) = peer.collision.take() {
                close_collision(collision, NotifyCode::Cease, 7); // ConnectionCollisionResolution
            }
            State::Established
        }
        // KEEPALIVE arriving in any other state is unexpected. The
        // FSM should ignore it here rather than spuriously promote;
        // stricter handling (tear down to Idle) is deferred.
        other => other,
    }
}

/// Apply this session's TTL policy to a freshly-connected socket, once
/// the TCP handshake is complete and before OPEN is sent. eBGP is pinned
/// to TTL 1 (directly connected) unless `ebgp-multihop` raises it; iBGP
/// and `ttl-security` use 255. For a `ttl-security` neighbor the accepted
/// ingress TTL is additionally floored at 255 (GTSM, RFC 5082) — done
/// here, post-handshake, so it never drops the peer's default-TTL
/// SYN-ACK. setsockopt failures are logged, not fatal.
///
/// Called from **every** path that turns a `TcpStream` into a live BGP
/// connection: the active Connected event and passive accept (both via
/// [`fsm_connected`]) **and** the RFC 4271 §6.8 collision connection
/// ([`start_collision_conn`]). The collision path is easy to miss — a
/// promoted collision conn that skipped this would carry the OS-default
/// TTL and no ingress floor, silently defeating GTSM / ebgp-multihop.
fn apply_session_ttl(peer: &Peer, stream: &TcpStream) {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let is_v4 = peer.address.is_ipv4();
    if let Err(e) = super::ttl::set_egress_ttl(fd, is_v4, peer.session_ttl()) {
        tracing::warn!(
            peer = %peer.address,
            error = %e,
            "bgp: failed to set egress TTL on session socket",
        );
    }
    if peer.config.transport.ttl_security
        && let Err(e) = super::ttl::set_min_ttl(fd, is_v4, super::ttl::MAX_TTL)
    {
        tracing::warn!(
            peer = %peer.address,
            error = %e,
            "bgp: failed to set GTSM ingress TTL floor on session socket; continuing without it",
        );
    }
}

/// Read back the kernel's negotiated TCP MSS (`getsockopt(TCP_MAXSEG)`)
/// on the freshly established `stream` and record it on the peer as the
/// "synced" MSS shown by `show bgp neighbor`. The connection's MSS was
/// fixed during the TCP handshake (the configured `tcp-mss` is applied
/// pre-connect / on the listener), so one read per connection captures
/// it for the socket's life. Best-effort: a failure leaves the previous
/// value untouched (logged at debug).
fn record_session_mss(peer: &mut Peer, stream: &TcpStream) {
    use std::os::fd::AsRawFd;
    match super::mss::get_tcp_mss(stream.as_raw_fd()) {
        Ok(mss) => peer.tcp_mss_synced = Some(mss),
        Err(e) => {
            tracing::debug!(
                peer = %peer.address,
                error = %e,
                "bgp: failed to read synced TCP MSS on session socket",
            );
        }
    }
}

pub fn fsm_connected(peer: &mut Peer, role: Role, stream: TcpStream) -> State {
    // RFC 4271: Idle refuses all connections (the accept path already
    // drops inbound streams in Idle — see `handle_peer_connection`).
    // A Connected event can still arrive here from a dial whose
    // completion was queued just before the peer fell back to Idle;
    // promoting it would resurrect a session the FSM has torn down,
    // bypassing the idle hold damping.
    if peer.state == State::Idle {
        drop(stream);
        return State::Idle;
    }
    if let Ok(local_addr) = stream.local_addr() {
        peer.param.local_addr = Some(local_addr);
    }
    if let Ok(remote_addr) = stream.peer_addr() {
        peer.param.remote_addr = Some(remote_addr);
    }
    apply_session_ttl(peer, &stream);
    record_session_mss(peer, &stream);
    // This is our dial, done; an inbound one leaves ours in flight (see
    // `handle_peer_connection`).
    if role == Role::Active {
        peer.task.connect = None;
    }
    let conn_id = peer.alloc_conn_id();
    let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
    peer.packet_tx = Some(packet_tx);
    peer.primary_role = Some(role);
    peer.primary_conn_id = Some(conn_id);
    let (read_half, write_half) = stream.into_split();
    peer.snmp.connection = Default::default();
    peer.task.reader = Some(peer_start_reader(
        peer,
        conn_id,
        read_half,
        peer.snmp.connection.incoming.clone(),
    ));
    peer.task.writer = Some(peer_start_writer(
        write_half,
        packet_rx,
        peer.egress_depth.clone(),
        peer.snmp.connection.outgoing.clone(),
        peer.updates_sent.clone(),
    ));
    peer_send_open(peer);
    // RFC 4271 §8.2.2: bound the wait for the remote's OPEN. Armed here
    // and not only in `update_timers`, which an accepted connection
    // (`handle_peer_connection`) does not pass through.
    peer.timer.hold_timer = Some(timer::start_open_sent_hold_timer(peer));
    State::OpenSent
}

pub fn fsm_conn_retry_expires(peer: &mut Peer) -> State {
    peer.task.connect = Some(peer_start_connection(peer));
    State::Connect
}

pub fn fsm_holdtimer_expires(peer: &mut Peer) -> State {
    // The expiry event rides the priority lane, so it can overtake
    // refresh-carrying UPDATE / KEEPALIVE events still queued behind
    // an ingest backlog on the normal lane. The reader task's
    // `last_rx_ms` stamp is the ground truth for wire liveness: if the
    // remote has spoken within the hold time, this expiry is an
    // artifact of our own processing lag, not of a dead peer — re-arm
    // for the true remaining window instead of dropping the session.
    // Only a live session (the states that arm a hold timer) gets the
    // guard: a stale expiry event for an already-torn-down peer must
    // not re-arm anything.
    let live = matches!(peer.state, State::OpenConfirm | State::Established);
    let hold_ms = (peer.param.hold_time as u64) * 1000;
    // No hold timer runs before a connection is up, nor on a session
    // that negotiated a hold time of zero: an expiry there was queued
    // by a timer the peer has since left behind (the one of OpenSent,
    // overtaken by the OPEN or by the connection's failure), and must
    // not end what came after it.
    if matches!(peer.state, State::Idle | State::Connect | State::Active) || (live && hold_ms == 0)
    {
        return peer.state;
    }
    let last = peer.last_rx_ms.load(Ordering::Relaxed);
    if live && hold_ms > 0 && last != 0 {
        let elapsed = monotonic_ms().saturating_sub(last);
        if elapsed < hold_ms {
            peer.timer.hold_timer = Some(timer::start_hold_timer_ms(peer, hold_ms - elapsed));
            return peer.state;
        }
    }
    if peer.state == State::OpenSent {
        // Only the timer this wait runs on ends it. An expiry queued
        // by the one of an earlier connection, which failed and was
        // replaced while the event sat in the channel, finds a timer
        // that still has time left.
        if !peer
            .timer
            .hold_timer
            .as_ref()
            .is_some_and(|timer| timer.remaining().is_zero())
        {
            return peer.state;
        }
        // A conn the neighbor opened is parked, and its OPEN is held:
        // it lost §6.8 to this one for as long as this one could still
        // speak (`process_open`). It has not. The time an OPEN is held
        // is bounded on its own (`fsm_held_open_timer_expires`), and
        // this is the OPEN that came in the last seconds of the hold
        // time: Hold Timer Expired goes out on this conn, it is
        // closed, and the session goes on over the parked conn, as it
        // does when this one fails (`fsm_conn_fail`). Idle dropped both:
        // the neighbor saw the conn it had opened, and completed its
        // half of the handshake on, closed with no NOTIFICATION, and a
        // neighbor that never answers on the conns we open, but opens
        // its own, was dropped at every expiry and never established.
        if let Some(collision) = peer.collision.take_if(|collision| collision.open.is_some()) {
            bgp_fsm_trace!(
                peer,
                secs = timer::OPEN_SENT_HOLD_TIME,
                "bgp: no OPEN from the neighbor within the OpenSent hold time — closing the connection, the session goes on over the one the neighbor opened",
            );
            close_primary(peer, NotifyCode::HoldTimerExpired, 0);
            return fall_back_to_collision(peer, collision);
        }
        // RFC 4271 §8.2.2, OpenSent HoldTimer_Expires: NOTIFICATION,
        // drop the connection, Idle. The idle hold timer redials.
        bgp_fsm_trace!(
            peer,
            secs = timer::OPEN_SENT_HOLD_TIME,
            "bgp: no OPEN from the neighbor within the OpenSent hold time — closing the connection",
        );
    }
    peer_send_notification(peer, NotifyCode::HoldTimerExpired, 0, Vec::new());
    State::Idle
}

/// RFC 4271 §8.2.2, OpenSent HoldTimer_Expires, for a parked conn: our
/// OPEN went out on it when it was parked, and the remote's did not come
/// within the hold time. Hold Timer Expired goes out on it and it is
/// closed; the primary carries the session.
///
/// This is what ends the wait of a KEEPALIVE held for a parked conn
/// that could win §6.8 (`fsm_bgp_keepalive`) when that conn stays open
/// and silent. Nothing else did: the remote's KEEPALIVEs on the primary
/// kept refreshing the hold timer there, and the peer stayed in
/// OpenConfirm, sending the remote nothing, for as long as the remote
/// kept both conns open and sent no UPDATE.
fn fsm_collision_hold_timer_expires(peer: &mut Peer, id: ConnId) -> State {
    // Only the conn the timer was armed for, and only while it is
    // silent. One that has been promoted waits on the peer's own hold
    // timer, and one whose OPEN is held (`CollisionConn::open`) has
    // spoken: what is bounded then is the wait for the primary
    // (`fsm_held_open_timer_expires`).
    let Some(collision) = peer
        .collision
        .take_if(|collision| collision.conn_id == id && collision.open.is_none())
    else {
        return peer.state;
    };
    bgp_fsm_trace!(
        peer,
        secs = timer::OPEN_SENT_HOLD_TIME,
        "bgp: no OPEN from the neighbor on the parked connection within the OpenSent hold time — closing it",
    );
    close_collision(collision, NotifyCode::HoldTimerExpired, 0);
    collision_closed(peer)
}

/// RFC 4271 §6.3: a fatal UPDATE error (today, an unrecognized
/// well-known attribute) resets the session with a NOTIFICATION. Mirrors
/// [`fsm_holdtimer_expires`]: queue the NOTIFICATION on the writer, then
/// go Idle so the Established→Idle teardown drains it onto the wire (the
/// writer is detached, not aborted) and cleans the Adj-RIBs.
pub fn fsm_update_error(peer: &mut Peer, code: NotifyCode, sub_code: u8, data: Vec<u8>) -> State {
    peer_send_notification(peer, code, sub_code, data);
    State::Idle
}

/// RFC 4486 Cease/1. Like [`fsm_update_error`], the Established to Idle
/// teardown drains the NOTIFICATION and cleans the Adj-RIBs. A stale event for
/// a session that already ended changes nothing.
fn fsm_max_prefix_exceeded(
    peer: &mut Peer,
    exceeded: super::max_prefix::MaxPrefixExceeded,
) -> State {
    if peer.state != State::Established {
        return peer.state;
    }
    peer_send_notification(
        peer,
        NotifyCode::Cease,
        CeaseError::MaximumNumberOfPrefixReached.into(),
        exceeded.cease_data(),
    );
    peer.max_prefix.overflow = Some(exceeded);
    let restart = peer
        .config
        .max_prefix
        .get(&exceeded.afi_safi)
        .and_then(|cfg| cfg.restart);
    peer.timer.max_prefix_restart =
        restart.map(|minutes| timer::start_max_prefix_restart_timer(peer, minutes));
    tracing::warn!(
        peer = peer.display_name(),
        restart_minutes = restart,
        "bgp: maximum-prefix ended the session; held in Idle until clear bgp, a config change or restart",
    );
    State::Idle
}

pub fn fsm_idle_hold_timer_expires(peer: &mut Peer) -> State {
    peer.timer.idle_hold_timer = None;
    // An expiry already queued when the session ended.
    if peer.max_prefix.overflow.is_some() {
        return State::Idle;
    }
    peer.task.connect = Some(peer_start_connection(peer));
    State::Connect
}

pub fn fsm_keepalive_expires(peer: &mut Peer) -> State {
    // tracing::info!("Send keepalive {}", peer.ident);
    peer_send_keepalive(peer);
    // The keepalive *send* timer fires in both OpenConfirm and
    // Established (it is armed by `update_open_timers` after we
    // receive the peer's OPEN). It must not drive a transition —
    // sending a KEEPALIVE does not promote us to Established, the
    // peer's KEEPALIVE does.
    peer.state
}

/// An active dial failed before any connection existed (so no
/// [`ConnId`] was minted). Only an outstanding dial — Connect state —
/// can fail this way; a stale failure from a dial that an accept or a
/// teardown already superseded must not disturb the current session.
///
/// Park in Active per RFC 4271's Connect-state TcpConnectionFails
/// (Event 18) cell: the peer keeps accepting inbound connections while
/// it waits to redial. Routing through Idle here (as this function once
/// did for a fast idle-hold-paced redial) made a connect-only peer —
/// one that never listens, so our dial is refused instantly — spend
/// essentially the whole retry cycle in Idle, where
/// `handle_peer_connection` drops every inbound connect before its OPEN
/// is read; the session could never establish without passive-mode.
///
/// The RFC's ConnectRetryTimer default of 120s (RFC §10) is far too
/// slow a pacer for the common bring-up race where two peers boot
/// together, cross first SYNs before either listener is ready, and
/// *both* land here — so arm the connect-retry slot with an
/// idle-hold-paced (default 5s) timer instead; `update_timers` leaves
/// that slot running in Active, and its Event::Start redials via
/// [`fsm_start`]. Passive peers never dial, so they reach here only
/// defensively; keep them parked in Active listening for the remote to
/// reconnect.
pub fn fsm_dial_fail(peer: &mut Peer) -> State {
    if peer.state != State::Connect {
        return peer.state;
    }
    peer.task.connect = None;
    if peer.is_passive() {
        peer.timer.connect_retry = None;
        return State::Active;
    }
    peer.timer.connect_retry = Some(timer::start_dial_retry_timer(peer));
    State::Active
}

pub fn fsm_conn_fail(peer: &mut Peer, conn: ConnTag) -> State {
    // A failure on the collision conn just drops the collision slot;
    // the primary session is unaffected.
    if conn == ConnTag::Collision {
        if let Some(collision) = peer.collision.take() {
            drop(collision);
        }
        return collision_closed(peer);
    }
    // Primary conn failed. If a §6.8 conn is parked, fall back to it
    // instead of tearing the session down: promote it to primary and
    // wait for its OPEN in OpenSent. Closing it here (Cease) used to
    // send that Cease down the very connection the remote is
    // establishing on — when both peers dial at once, one side's dial
    // is refused/RST *after* it has already accepted the other's
    // inbound as a collision conn, and Cease-ing that live collision
    // knocked the remote back to Idle; both sides then redialled in 5s
    // lockstep and repeated it (the same crossed-dial family as the
    // OPEN/NOTIFICATION arms fixed in #2350). The parked conn is
    // pre-OPEN, so if it too is dead its own ConnFail lands right back
    // here — now with no collision parked — for the plain teardown
    // below, costing one reconnect round-trip but never a spurious
    // Cease to a healthy peer. Dispatch-time conn resolution
    // (`resolve_conn`) routes the promoted conn's events correctly, so
    // the historical "promotion wedges" hazard is gone. Mirrors the
    // NOTIFICATION-on-primary arm in `fsm_bgp_notification`.
    peer.task.writer = None;
    peer.task.reader = None;
    peer.packet_tx = None;
    peer.primary_role = None;
    peer.primary_conn_id = None;
    if let Some(collision) = peer.collision.take() {
        return fall_back_to_collision(peer, collision);
    }
    // RFC 4271 TcpConnectionFails cells, by the state the failure
    // arrived in. Either way the peer keeps retrying until the
    // connection succeeds — what differs is the pacer and whether we
    // keep accepting inbound connects in the meantime.
    match peer.state {
        // OpenSent: keep listening and go to Active, with the redial
        // paced by the idle-hold timer rather than the full
        // ConnectRetryTime. RFC 4271 §8.2.2 says "restart the
        // ConnectRetryTimer" here, and taking that literally left this
        // path on the 120s default while its sibling — a dial that
        // fails in Connect (`fsm_dial_fail`) — was already moved onto
        // the 5s pacer by the crossed-SYN fix. OpenSent is if anything
        // the more common half: in a collision the loser's connection
        // dies *after* it sent an OPEN, so the peer that backs off is
        // usually this one, and it then sat out up to two minutes
        // before redialling while the winner waited. Observed as a
        // BDD failure with the session Active, `uptime: never` and
        // `connect_retry_timer_rem: 99`.
        //
        // Passive peers still don't redial — they park in Active
        // listening.
        State::OpenSent => {
            if !peer.is_passive() {
                peer.timer.connect_retry = Some(timer::start_dial_retry_timer(peer));
            }
            State::Active
        }
        // Active / OpenConfirm / Established: release everything and
        // go to Idle. Entering Idle re-arms the idle hold timer (the
        // restart pacer firing Event::Start) and refuses inbound
        // connections while it runs — the peer-oscillation damping
        // RFC 4271 §8.1.1 ties to the IdleHoldTimer. Passive peers
        // skip the hold (`update_timers` flips them straight back to
        // Active listening). Historically every failure landed in
        // Active with a 120s connect-retry, so the idle hold timer
        // never ran again after the first failed redial.
        _ => State::Idle,
    }
}

pub async fn peer_packet_parse(
    rx: &[u8],
    ident: usize,
    conn: ConnId,
    tx: mpsc::Sender<Message>,
    config: &mut PeerConfig,
    opt: &mut ParseOption,
    name: &str,
) -> Result<(), String> {
    match BgpPacket::parse_packet(rx, opt.is_as4(), Some(opt.clone())) {
        Ok((_, p)) => {
            match p {
                BgpPacket::Open(p) => {
                    cap_addpath_recv(&p.bgp_cap, opt, &config.addpath);
                    if config.extended_message && p.bgp_cap.extended.is_some() {
                        opt.extended_message = true;
                    }
                    // RFC 6793: every UPDATE after this OPEN decodes
                    // AS_PATH / AGGREGATOR at the negotiated width —
                    // 4-octet iff both sides advertised the capability.
                    // (Our own half was stamped on `opt` when this
                    // reader was spawned, in `peer_start_reader`.)
                    opt.as4.recv = p.bgp_cap.as4.is_some();
                    // The octets first: by the time the FSM acts on the
                    // OPEN, and may make the session Established on it,
                    // they are on record.
                    let _ = tx
                        .send(Message::Event(
                            ident,
                            Event::BGPOpenRaw(conn, Bytes::copy_from_slice(rx)),
                        ))
                        .await;
                    let _ = tx
                        .send(Message::Event(ident, Event::BGPOpen(conn, *p)))
                        .await;
                }
                BgpPacket::Keepalive(_) => {
                    // tracing::info!("Recv keepavlie {}", ident);
                    let _ = tx
                        .send(Message::Event(ident, Event::KeepAliveMsg(conn)))
                        .await;
                }
                BgpPacket::Notification(p) => {
                    // tracing::info!("{p}");
                    let _ = tx
                        .send(Message::Event(ident, Event::NotifMsg(conn, p)))
                        .await;
                }
                BgpPacket::Update(p) => {
                    let _ = tx.send(Message::Event(ident, Event::UpdateMsg(*p))).await;
                }
                BgpPacket::RouteRefresh(p) => {
                    let _ = tx
                        .send(Message::Event(ident, Event::RouteRefreshMsg(p.afi, p.safi)))
                        .await;
                }
            }
            Ok(())
        }
        Err(e) => {
            let typ = rx.get(18).copied();
            let reason = parse_error_reason(&e);
            tracing::warn!(
                peer = name,
                "bgp: {} from the neighbor does not parse, the session is reset: {reason}",
                message_name(typ),
            );
            // RFC 4271 §6.3: an UPDATE in error is answered with a
            // NOTIFICATION (Update Message Error) before the session
            // drops. The reader has no `&mut Peer`, so hand the FSM the
            // code/subcode/Data via an event; the subsequent ConnFail is a
            // no-op once the FSM has gone Idle.
            if typ == Some(BgpType::Update as u8) {
                let (sub_code, data) = e.update_error();
                let _ = tx
                    .send(Message::Event(
                        ident,
                        Event::UpdateError(conn, NotifyCode::UpdateMsgError, sub_code.into(), data),
                    ))
                    .await;
            }
            Err(reason)
        }
    }
}

/// The name of a BGP message type for a log line, from its header octet.
fn message_name(typ: Option<u8>) -> &'static str {
    match typ {
        Some(1) => "an OPEN",
        Some(2) => "an UPDATE",
        Some(3) => "a NOTIFICATION",
        Some(4) => "a KEEPALIVE",
        Some(5) => "a ROUTE-REFRESH",
        _ => "a message",
    }
}

/// A parse error for a log line. A nom error carries the rest of the
/// message's bytes, which can run to thousands of octets: cut it short.
fn parse_error_reason(e: &BgpParseError) -> String {
    const MAX: usize = 256;
    let mut reason = e.to_string();
    if reason.len() > MAX {
        let mut cut = MAX;
        while !reason.is_char_boundary(cut) {
            cut -= 1;
        }
        reason.truncate(cut);
        reason.push('…');
    }
    reason
}

pub async fn peer_read(
    ident: usize,
    conn: ConnId,
    tx: mpsc::Sender<Message>,
    mut read_half: OwnedReadHalf,
    mut config: PeerConfig,
    mut opt: ParseOption,
    last_rx: Arc<AtomicU64>,
    traffic: Arc<super::snmp::Traffic>,
    name: String,
    mut ao: Option<super::auth::rollover::Follow>,
) {
    let fd = std::os::fd::AsRawFd::as_raw_fd(read_half.as_ref());
    let event_conn_fail = async |ident, conn| {
        let _ = tx.send(Message::Event(ident, Event::ConnFail(conn))).await;
    };

    let mut buf = BytesMut::with_capacity(BGP_EXTENDED_PACKET_LEN * 3);
    loop {
        let read = tokio::select! {
            read = read_half.read_buf(&mut buf) => read,
            why = async { ao.as_mut().unwrap().run(fd).await }, if ao.is_some() => {
                tracing::warn!(peer = name, "bgp: {why}, the session is reset");
                event_conn_fail(ident, conn).await;
                return;
            }
        };
        match read {
            Ok(read_len) => {
                if read_len == 0 {
                    event_conn_fail(ident, conn).await;
                    return;
                }

                while let Some(length) = peek_bgp_length(&buf) {
                    if length < BGP_HEADER_LEN.into() || length > opt.max_message_len() {
                        tracing::warn!(
                            peer = name,
                            "bgp: a message from the neighbor has a bad length {length} (at most {}), the session is reset",
                            opt.max_message_len(),
                        );
                        event_conn_fail(ident, conn).await;
                        return;
                    }

                    let mut remain = buf.split_off(length);
                    remain.reserve(BGP_EXTENDED_PACKET_LEN * 3);

                    traffic.record(&buf, Some(monotonic_ms()));
                    match peer_packet_parse(
                        &buf,
                        ident,
                        conn,
                        tx.clone(),
                        &mut config,
                        &mut opt,
                        &name,
                    )
                    .await
                    {
                        Ok(_) => {
                            last_rx.store(monotonic_ms(), Ordering::Relaxed);
                            buf = remain;
                        }
                        Err(_err) => {
                            event_conn_fail(ident, conn).await;
                            return;
                        }
                    }
                }
            }
            Err(_err) => {
                event_conn_fail(ident, conn).await;
                return;
            }
        }
    }
}

/// The parse options a new connection's reader starts with. Nothing is
/// negotiated yet, so nothing is taken from `peer.opt`: an attempt that
/// ended before Established leaves its ADD-PATH, extended message and
/// 4-octet AS state there, `route_clean` being the only place that clears
/// it. The OPEN this reader parses sets them (`peer_packet_parse`).
pub(super) fn reader_parse_option(peer: &Peer) -> ParseOption {
    ParseOption {
        // Our half of the RFC 6793 negotiation is fixed before the OPEN
        // exchange: it is what `build_open_packet` advertises (the knob,
        // or forced by a local AS with no 2-octet form).
        as4: Direct {
            send: peer.config.four_octet || peer.open_local_as() > u16::MAX as u32,
            recv: false,
        },
        // Internal or external, from configuration (RFC 4271 §1.1): the
        // parser discards a LOCAL_PREF received over an external session
        // (§5.1.5).
        peer_type: peer.peer_type.into(),
        evpn_default_vxlan: peer.config.evpn_default_encap == Some(EvpnDefaultEncap::Vxlan),
        ..Default::default()
    }
}

pub fn peer_start_reader(
    peer: &Peer,
    conn: ConnId,
    read_half: OwnedReadHalf,
    traffic: Arc<super::snmp::Traffic>,
) -> Task<()> {
    let ident = peer.ident;
    let tx = peer.tx.clone();
    let config = peer.config.clone();
    let opt = reader_parse_option(peer);
    // A fresh connection proves the remote alive right now; without
    // this stamp a pre-flood `last_rx_ms` of 0 would let the very
    // first hold-timer expiry kill a session whose traffic is still
    // queued unprocessed.
    let last_rx = peer.last_rx_ms.clone();
    last_rx.store(monotonic_ms(), Ordering::Relaxed);
    let name = peer.display_name();
    // A connection of a neighbor with `tcp-ao` is under its key: it was
    // dialed or taken under it, and is reset when that changes before the
    // session is up.
    let key = peer.config.transport.resolved_ao_key.clone();
    let ao = key.filter(|_| peer.has_tcp_ao()).map(|key| {
        let still_under = peer.ao_still_under.clone();
        super::auth::rollover::Follow {
            rollover: super::auth::rollover::Rollover::new(
                name.clone(),
                peer.address,
                key,
                still_under,
            ),
            keys: peer.ao_keys.subscribe(),
        }
    });
    Task::spawn(async move {
        peer_read(
            ident,
            conn,
            tx.clone(),
            read_half,
            config,
            opt,
            last_rx,
            traffic,
            name,
            ao,
        )
        .await;
    })
}

/// Test/debug knob: artificially slow the egress writer by N ms per
/// UPDATE (`ZEBRA_BGP_WRITER_DELAY_MS`, default 0 = off). Simulates a
/// slow peer at the application layer so the pending-UPDATE queue backs
/// up deterministically — used to exercise the Tier-1b sync-cursor park
/// without depending on kernel send-buffer / `tc` behaviour. Read once.
fn writer_delay_ms() -> u64 {
    use std::sync::OnceLock;
    static D: OnceLock<u64> = OnceLock::new();
    *D.get_or_init(|| {
        std::env::var("ZEBRA_BGP_WRITER_DELAY_MS")
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
    })
}

pub fn peer_start_writer(
    mut write_half: OwnedWriteHalf,
    mut rx: UnboundedReceiver<BytesMut>,
    egress_depth: Arc<AtomicUsize>,
    traffic: Arc<super::snmp::Traffic>,
    updates_sent: Arc<AtomicU64>,
) -> Task<()> {
    // Fresh connection ⇒ fresh queue: reset the in-flight gauge
    // synchronously (before any `send_packet` on the new channel) so it
    // doesn't carry a stale count across reconnects.
    egress_depth.store(0, Ordering::Relaxed);
    let delay = writer_delay_ms();
    Task::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_half.write_all(&msg).await.is_ok() {
                traffic.record(&msg, None);
                // One message per frame: byte 18 is the BGP type.
                if msg.get(18) == Some(&(BgpType::Update as u8)) {
                    updates_sent.fetch_add(1, Ordering::Relaxed);
                }
            }
            // Tier 1b: decrement the in-flight gauge that `send_packet`
            // incremented on queue. Saturating because control frames
            // (keepalive/OPEN) bypass `send_packet` so weren't counted,
            // yet the writer drains them too — clamp at 0 rather than
            // wrap. The pair (send +1 / write −1) keeps the gauge a
            // real-time count of queued route UPDATEs.
            egress_depth.update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                v.saturating_sub(1)
            });
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
        }
    })
}

pub fn peer_start_connection(peer: &mut Peer) -> Task<()> {
    let ident = peer.ident;
    let tx = peer.tx.clone();
    // Never dial without the source `update-source <interface>` asks
    // for: fail the dial, as FRR's `bgp_update_source()` does when the
    // interface or its address is missing. `fsm_start` holds such a
    // neighbor before it gets here; this is for the other ways in. Nor
    // without the key `tcp-ao` asks for.
    if peer.update_source_pending() || peer.ao_key_pending() {
        return Task::spawn(async move {
            let _ = tx.try_send(Message::Event(ident, Event::DialFail));
        });
    }
    let address = peer.address;
    let scope_id = peer.scope_id;
    let update_source = peer.config.transport.update_source;
    let md5_password = peer.config.transport.md5_password.clone();
    let ao_key = peer.config.transport.resolved_ao_key.clone();
    // eBGP egress TTL (1 directly connected / N for ebgp-multihop), or
    // 255 for iBGP / ttl-security. Set on the socket before connect so
    // the SYN carries it (see `peer_connect`).
    let ttl = peer.session_ttl();
    // `tcp-mss <1-65535>`, likewise set before connect so our SYN
    // advertises the clamp and the kernel caches the reduced MSS.
    let tcp_mss = peer.config.transport.tcp_mss;
    // `neighbor X port <1-65535>` — TCP destination port for the dial;
    // the IANA 179 unless overridden.
    let port = peer.config.transport.port.unwrap_or(BGP_PORT);
    // `ip-transparent` — IP_TRANSPARENT before bind so a non-local
    // `update-source` is accepted (see `peer_connect`).
    let ip_transparent = peer.config.transport.ip_transparent;
    let ctx = peer.ctx.clone();
    Task::spawn(async move {
        let tx = tx.clone();
        let remote: SocketAddr = match address {
            IpAddr::V4(addr) => SocketAddr::new(IpAddr::V4(addr), port),
            // Pass `scope_id` through `SocketAddrV6` so a link-local
            // target (fe80::/10) resolves to the right interface — the
            // kernel `connect(2)` returns EINVAL otherwise. For global
            // v6 addresses `scope_id = 0` is fine, which is what
            // `unwrap_or(0)` produces when the peer wasn't materialized
            // by interface-neighbor.
            IpAddr::V6(addr) => SocketAddr::V6(std::net::SocketAddrV6::new(
                addr,
                port,
                0,
                scope_id.unwrap_or(0),
            )),
        };
        let result = peer_connect(
            &ctx,
            remote,
            update_source,
            md5_password.as_deref(),
            ao_key,
            ttl,
            tcp_mss,
            ip_transparent,
        )
        .await;
        match result {
            Ok(stream) => {
                let _ = tx.try_send(Message::Event(ident, Event::Connected(stream)));
            }
            Err(_err) => {
                // The dial never produced a connection, so there is
                // no ConnId to attribute the failure to.
                let _ = tx.try_send(Message::Event(ident, Event::DialFail));
            }
        };
    })
}

async fn peer_connect(
    ctx: &crate::context::ProtoContext,
    remote: SocketAddr,
    update_source: Option<IpAddr>,
    md5_password: Option<&str>,
    ao_key: Option<super::auth::ResolvedAoKey>,
    ttl: u8,
    tcp_mss: Option<u16>,
    ip_transparent: bool,
) -> std::io::Result<TcpStream> {
    // Address family of the source must match the remote when specified.
    if let Some(src) = update_source
        && src.is_ipv4() != remote.is_ipv4()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "update-source address family does not match peer address",
        ));
    }

    let socket = if remote.is_ipv4() {
        ctx.tcp_socket_v4()?
    } else {
        ctx.tcp_socket_v6()?
    };

    // Install TCP MD5 / TCP-AO key BEFORE connect() so the outgoing
    // SYN carries a valid auth option. A mismatched or missing key
    // on the peer's listener causes the SYN to be silently dropped
    // by the kernel (no log, no SYN-ACK).
    use std::os::fd::AsRawFd;
    if let Some(password) = md5_password {
        super::auth::set_tcp_md5_key(socket.as_raw_fd(), remote.ip(), password.as_bytes())?;
    }
    if let Some(key) = ao_key {
        super::auth::set_tcp_ao_key(
            socket.as_raw_fd(),
            remote.ip(),
            key.alg_name,
            &key.key_material,
            key.send_id,
            key.recv_id,
            key.include_tcp_options,
        )?;
    }

    // IP_TRANSPARENT must precede the bind: it is what makes the kernel
    // accept a bind to the non-local `update-source` address and emit
    // the SYN with that source. Gated on update-source being present —
    // without a foreign source there is nothing to liberate (FRR's
    // bgp_connect() applies the same both-flags gate). NOT best-effort:
    // a failure (no CAP_NET_ADMIN) is surfaced as a dial failure,
    // because the bind below would fail with EADDRNOTAVAIL anyway and
    // this error names the actual cause.
    if ip_transparent && update_source.is_some() {
        super::transparent::set_ip_transparent(socket.as_raw_fd(), remote.is_ipv4(), true)
            .inspect_err(|e| {
                tracing::warn!(
                    peer = %remote.ip(),
                    error = %e,
                    "bgp: failed to set IP_TRANSPARENT before connect \
                     (CAP_NET_ADMIN required); cannot dial from a non-local update-source",
                );
            })?;
    }

    if let Some(src) = update_source {
        socket.bind(SocketAddr::new(src, 0))?;
    }

    // Set the egress TTL before connect so the SYN already carries it:
    // a directly-connected eBGP peer uses TTL 1 (a router in the path
    // drops the SYN — multihop needs explicit `ebgp-multihop`), while
    // iBGP / ttl-security use 255. The GTSM ingress floor is NOT set
    // here — it would drop the peer's default-TTL SYN-ACK — it is
    // applied post-handshake in `fsm_connected`. Best-effort: a failure
    // is logged, the connect proceeds at the OS default TTL.
    if let Err(e) = super::ttl::set_egress_ttl(socket.as_raw_fd(), remote.is_ipv4(), ttl) {
        tracing::warn!(
            peer = %remote.ip(),
            error = %e,
            "bgp: failed to set egress TTL before connect; using OS default",
        );
    }

    // Set the TCP MSS before connect so our SYN advertises the clamp and
    // the kernel caches the reduced MSS on this socket — a later set on
    // the established socket no longer changes `getsockopt(TCP_MAXSEG)`.
    // Best-effort: a failure is logged and the connect proceeds at the
    // path-MTU-derived default.
    if let Some(mss) = tcp_mss
        && let Err(e) = super::mss::set_tcp_mss(socket.as_raw_fd(), mss)
    {
        tracing::warn!(
            peer = %remote.ip(),
            error = %e,
            mss,
            "bgp: failed to set TCP MSS before connect; using path-MTU default",
        );
    }

    socket.connect(remote).await
}

pub fn peer_send_open(peer: &mut Peer) {
    let Some(packet_tx) = peer.packet_tx.clone() else {
        return;
    };
    peer.snmp.connection.local_as = Some(peer.open_local_as());
    let bytes = build_open_packet(peer);
    if let Some(conn) = peer.primary_conn_id {
        peer.log_open_sent(conn, &bytes);
    }
    peer.counter[BgpType::Open as usize].sent += 1;
    bgp_packet_trace!(peer, PacketKind::Open, Direction::Send, "send OPEN");
    let _ = packet_tx.send(bytes);
}

/// Build the serialized OPEN packet for this peer using its current
/// caps/config. Side-effects on the peer: records the sent caps and
/// hold/keepalive in `cap_send` / `param_tx`. Callers ship the
/// resulting bytes via whichever `packet_tx` (primary or collision)
/// they own.
fn build_open_packet(peer: &mut Peer) -> BytesMut {
    let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
    let router_id = if let Some(identifier) = peer.local_identifier {
        identifier
    } else {
        peer.router_id
    };
    // Sending 0.0.0.0 as the BGP Identifier is a protocol error per
    // RFC 4271 §4.2; the peer will respond with NOTIFICATION
    // (Bad BGP Identifier). Surface it loudly here so the operator
    // sees it before chasing FSM symptoms.
    if router_id.is_unspecified() {
        tracing::warn!(
            "peer {}: sending OPEN with router-id 0.0.0.0 — \
             configure `router bgp global router-id <ipv4>` or wait \
             for an interface address to seed the auto-derivation",
            peer.address
        );
    }
    let mut bgp_cap = BgpCap::default();

    for afi_safi in peer.config.mp.0.keys() {
        let cap = CapMultiProtocol::new(&afi_safi.afi, &afi_safi.safi);
        bgp_cap.mp.insert(*afi_safi, cap);
    }
    // A local AS above 65535 is only expressible through the 4-octet AS
    // capability (the My-AS field carries AS_TRANS), so it overrides a
    // disabled `capability four-octet` knob — without the capability the
    // peer could never learn our real AS (RFC 6793 §4.1).
    if peer.config.four_octet || peer.open_local_as() > u16::MAX as u32 {
        let cap = CapAs4::new(peer.open_local_as());
        bgp_cap.as4 = Some(cap);
    }
    if peer.config.route_refresh {
        let cap = CapRefresh::default();
        bgp_cap.refresh = Some(cap);
    }
    if peer.config.extended_message {
        bgp_cap.extended = Some(CapExtended::default());
    }
    // Advertise RFC 8950 receive support only for enabled MP families.
    //
    // IPv4 unicast over an IPv6 next-hop: interface-keyed (unnumbered)
    // peers only — the session has no IPv4 source address to carry.
    // Skipped when IPv4 unicast is disabled on the peer (e.g. via the
    // neighbor-group's `afi-safi ipv4 enabled false`).
    //
    // VPNv4 over an IPv6 next-hop (an SRv6 L3VPN, RFC 9252): every peer
    // with VPNv4 enabled, whatever its transport, since without the tuple
    // a peer may not send such a route (RFC 8950 §4), and zebra-rs sends
    // one only to a peer that advertised it (`SyncCtx::vpnv4_enhe`). An
    // unnumbered peer may send its link-local as the next-hop: a route
    // with an SRv6 service SID is forwarded by the SID, and one without is
    // pinned to the interface of the session (`vpn_link_local_egress`).
    let unnumbered = matches!(peer.origin, PeerOrigin::Interface { .. });
    let mut next_hops = Vec::new();
    if unnumbered && peer.config.mp.has(&AfiSafi::new(Afi::Ip, Safi::Unicast)) {
        next_hops.push(ExtendedNextHopValue::new(Afi::Ip, Safi::Unicast, Afi::Ip6));
    }
    if peer.config.mp.has(&AfiSafi::new(Afi::Ip, Safi::MplsVpn)) {
        next_hops.push(ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6));
    }
    if !next_hops.is_empty() {
        bgp_cap.extended_nexthop = Some(CapExtendedNextHop::new(next_hops));
    }
    if let Some(name) = &peer.local_hostname {
        // FQDN capability (draft-walton, code 73). Domain name is left
        // empty for now — operators have only asked for hostname.
        bgp_cap.fqdn = Some(CapFqdn::new(name, ""));
    }
    // RFC 9234 §4.1: "If the BGP Role is locally configured, the eBGP
    // speaker MUST advertise the BGP Role Capability". Roles are
    // defined for eBGP only, so an iBGP session never carries one.
    if peer.is_ebgp()
        && let Some(local) = peer.config.otc_local_role
    {
        bgp_cap.role = Some(CapRole::new(local.role));
    }
    for (key, addpath) in peer.config.addpath.iter() {
        // RFC 7911 §3: a negotiated Send obliges us to stamp a path-id
        // on every NLRI of that family. Only IPv4 unicast and VPNv4
        // have the per-path advertise pipeline, so withhold the Send
        // half for every other family — advertising it would negotiate
        // a session we then feed malformed (id-less withdraw) or no
        // (excluded-from-fan-out) UPDATEs. The Receive half is
        // family-generic and passes through.
        let value = if super::cap::addpath_send_implemented(key.afi, key.safi) {
            addpath.clone()
        } else {
            match addpath.send_receive {
                AddPathSendReceive::Send => {
                    tracing::warn!(
                        afi = %key.afi,
                        safi = %key.safi,
                        "add-path send is not implemented for this family; \
                         capability not advertised"
                    );
                    continue;
                }
                AddPathSendReceive::SendReceive => {
                    tracing::warn!(
                        afi = %key.afi,
                        safi = %key.safi,
                        "add-path send is not implemented for this family; \
                         advertising receive only"
                    );
                    AddPathValue {
                        afi: key.afi,
                        safi: key.safi,
                        send_receive: AddPathSendReceive::Receive,
                    }
                }
                _ => addpath.clone(),
            }
        };
        bgp_cap.addpath.insert(*key, value);
    }
    // Instance-level graceful restart applies to every family the peer
    // has enabled, so a device does not have to repeat the statement per
    // neighbor per AF. Runs BEFORE the per-family loop below, which
    // layers on top (its per-AF restart time still raises the advertised
    // value through the same max()).
    let gr = peer.config.gr_global;
    if gr.enabled {
        let time = gr.restart_time_or_default().min(0xfff) as u16;
        let cap = bgp_cap.restart.get_or_insert_with(CapRestart::default);
        if time > cap.flag_time.restart_time() {
            cap.set_restart_time(time);
        }
        for (key, enabled) in peer.config.mp.iter() {
            if !*enabled {
                continue;
            }
            let mut entry = RestartEntry::new(key.afi, key.safi);
            // RFC 4724 §3 "F" flag: our forwarding state survives the
            // restart, so the peer may keep forwarding through us
            // instead of withdrawing. Only claim it when configured —
            // asserting it falsely blackholes traffic for the whole
            // restart window.
            if gr.preserve_fw_state {
                entry.flags.set_f_flag(true);
            }
            cap.entries.push(entry);
        }
        if let Some(stale_time) = gr.llgr_stale_time {
            for (key, enabled) in peer.config.mp.iter() {
                if !*enabled {
                    continue;
                }
                bgp_cap
                    .llgr
                    .entry(*key)
                    .or_insert_with(|| LlgrValue::new(key.afi, key.safi, stale_time));
            }
        }
    }
    for (key, sub) in peer.config.sub.iter() {
        if let Some(restart_time) = sub.graceful_restart {
            // RFC 4724 carries a single Restart Time for the whole
            // capability; advertise the largest configured per-family
            // value (each enabled family stores GR_RESTART_TIME_DEFAULT),
            // clamped to the 12-bit field.
            let time = restart_time.min(0xfff) as u16;
            let cap = bgp_cap.restart.get_or_insert_with(CapRestart::default);
            if time > cap.flag_time.restart_time() {
                cap.set_restart_time(time);
            }
            if !cap
                .entries
                .iter()
                .any(|e| e.afi == key.afi && e.safi == key.safi)
            {
                cap.entries.push(RestartEntry::new(key.afi, key.safi));
            }
        }
        if let Some(llgr_time) = sub.llgr {
            let llgr = LlgrValue::new(key.afi, key.safi, llgr_time);
            bgp_cap.llgr.insert(*key, llgr);
        }
    }

    cap_register_send(&bgp_cap, &mut peer.cap_map);
    peer.opt.as4.send = bgp_cap.as4.is_some();
    peer.cap_send = bgp_cap.clone();

    // Remember sent hold time.
    let hold_time = peer.config.timer.hold_time() as u16;
    peer.param_tx.hold_time = hold_time;
    peer.param_tx.keepalive = hold_time / 3;

    // RFC 6793 §4.1: a local AS above 65535 has no 2-octet encoding —
    // the My Autonomous System field carries AS_TRANS and the real ASN
    // travels in the 4-octet AS capability set above. Truncating with
    // `as u16` sent a garbage AS the peer rejected with Bad Peer AS.
    let local_as = peer.open_local_as();
    let my_as = u16::try_from(local_as).unwrap_or(AS_TRANS);
    let open = OpenPacket::new(header, my_as, hold_time, &router_id, bgp_cap);
    let bytes: BytesMut = open.into();
    bytes
}

pub fn peer_send_notification(peer: &mut Peer, code: NotifyCode, sub_code: u8, data: Vec<u8>) {
    let Some(packet_tx) = peer.packet_tx.as_ref() else {
        return;
    };
    let notification = NotificationPacket::new(code, sub_code, data);
    peer.snmp.connection.notification(&notification, false);
    let mut bytes: BytesMut = notification.into();
    // RFC 8654: NOTIFICATION to non-extended peer MUST NOT exceed 4096.
    if !peer.opt.extended_message && bytes.len() > BGP_PACKET_LEN {
        bytes.truncate(BGP_PACKET_LEN);
        let length = bytes.len() as u16;
        bytes[16..18].copy_from_slice(&length.to_be_bytes());
    }
    peer.counter[BgpType::Notification as usize].sent += 1;
    bgp_packet_trace!(
        peer,
        PacketKind::Notification,
        Direction::Send,
        code = ?code,
        sub_code,
        "send NOTIFICATION"
    );
    peer.notification_sent = Some(Bytes::copy_from_slice(&bytes));
    let _ = packet_tx.send(bytes);
}

pub fn peer_send_keepalive(peer: &mut Peer) {
    let Some(packet_tx) = peer.packet_tx.as_ref() else {
        return;
    };
    let header = BgpHeader::new(BgpType::Keepalive, BGP_HEADER_LEN);
    let bytes: BytesMut = header.into();
    peer.counter[BgpType::Keepalive as usize].sent += 1;
    bgp_packet_trace!(
        peer,
        PacketKind::Keepalive,
        Direction::Send,
        "send KEEPALIVE"
    );
    let _ = packet_tx.send(bytes);
}

// Send a BGP Route Refresh (RFC 2918, type 5) for one AFI/SAFI. The
// caller is responsible for verifying the peer is established and
// advertised the Route Refresh capability — sending REFRESH to a peer
// that didn't advertise the cap is technically permitted but the peer
// is allowed to ignore it.
pub fn peer_send_route_refresh(peer: &mut Peer, afi: u16, safi: u8) {
    let Some(packet_tx) = peer.packet_tx.as_ref() else {
        return;
    };
    let pkt = RouteRefreshPacket::new(afi, safi);
    let bytes: BytesMut = pkt.into();
    peer.counter[BgpType::RouteRefresh as usize].sent += 1;
    bgp_packet_trace!(
        peer,
        PacketKind::RouteRefresh,
        Direction::Send,
        afi,
        safi,
        "send ROUTE-REFRESH"
    );
    let _ = packet_tx.send(bytes);
}

/// Reject a connection by sending a NOTIFICATION and closing the socket.
/// Spawns an async task with a timeout to prevent FD exhaustion.
fn reject_connection(stream: TcpStream, code: NotifyCode, sub_code: u8) {
    use std::time::Duration;
    use tokio::time::timeout;

    tokio::spawn(async move {
        let notification = NotificationPacket::new(code, sub_code, Vec::new());
        let bytes: BytesMut = notification.into();
        let mut stream = stream;
        // Use a short timeout to prevent FD exhaustion from slow/unresponsive peers
        let _ = timeout(Duration::from_secs(5), async {
            let _ = stream.write_all(&bytes).await;
            let _ = stream.shutdown().await;
        })
        .await;
        // Stream is dropped here, closing the socket regardless of timeout
    });
}

/// Stash an inbound TCP stream as the peer's collision connection,
/// starting a reader/writer pair under a fresh [`ConnId`] and sending
/// our OPEN over it. The §6.8 resolution is deferred until an OPEN
/// arrives on either connection; if this conn wins, promotion moves
/// its `ConnId` into the primary slot and its events resolve to
/// Primary from then on.
fn start_collision_conn(peer: &mut Peer, role: Role, stream: TcpStream) {
    // Same TTL policy as the primary connection: if this collision conn
    // wins §6.8 resolution it is promoted to primary, so it must carry
    // the egress TTL and (for ttl-security) the ingress floor too. Record
    // its negotiated MSS for the same reason — it negotiated the same
    // clamp as the primary (same config, same path), so capturing here
    // keeps the synced value correct whichever connection survives.
    apply_session_ttl(peer, &stream);
    record_session_mss(peer, &stream);
    let local_addr = stream.local_addr().ok();
    let remote_addr = stream.peer_addr().ok();
    let conn_id = peer.alloc_conn_id();
    let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
    let (read_half, write_half) = stream.into_split();
    let snmp = super::snmp::Connection {
        local_as: Some(peer.open_local_as()),
        ..Default::default()
    };
    let reader = peer_start_reader(peer, conn_id, read_half, snmp.incoming.clone());
    let writer = peer_start_writer(
        write_half,
        packet_rx,
        peer.egress_depth.clone(),
        snmp.outgoing.clone(),
        peer.updates_sent.clone(),
    );
    // RFC 4271 §8.2.2: this conn is in OpenSent once our OPEN is out,
    // and the wait for the remote's is bounded like the primary's
    // (`fsm_connected`).
    let hold_timer = timer::start_collision_hold_timer(peer, conn_id);
    // Stash before sending OPEN so peer_send_open_on_tx has the tx to
    // write into.
    peer.collision = Some(CollisionConn {
        snmp,
        conn_id,
        packet_tx: packet_tx.clone(),
        reader,
        writer,
        role,
        local_addr,
        remote_addr,
        open: None,
        hold_timer,
    });
    // Mirror peer_send_open but target the collision packet_tx.
    let bytes = build_open_packet(peer);
    peer.log_open_sent(conn_id, &bytes);
    peer.counter[BgpType::Open as usize].sent += 1;
    bgp_packet_trace!(
        peer,
        PacketKind::Open,
        Direction::Send,
        "send OPEN (collision conn)"
    );
    let _ = packet_tx.send(bytes);
}

/// Handle incoming connection for a peer based on current BGP state.
///
/// `scope_id` is the IPv6 scope of the accepted socket — for a
/// link-local source it is the arrival ifindex, which is how an
/// IPv6-unnumbered (`interface-neighbor`) peer is keyed. The lookup
/// prefers an address-keyed peer (numbered + dynamic peers, which is
/// every non-unnumbered case) and only falls back to the
/// interface-keyed peer when the source has no address-keyed match —
/// an unnumbered peer's remote link-local is never written into the
/// address map, so an inbound connection from it would otherwise be
/// dropped, and the session (both ends connect actively *and* accept
/// passively) could never resolve a collision into Established.
pub(super) fn handle_peer_connection(
    peers: &mut PeerMap,
    peer_addr: IpAddr,
    scope_id: Option<u32>,
    stream: TcpStream,
) -> Option<TcpStream> {
    let key = if peers.get(&peer_addr).is_some() {
        PeerKey::Addr(peer_addr)
    } else if let Some(ifindex) = scope_id
        && peers.get_by_key(&PeerKey::Interface(ifindex)).is_some()
    {
        PeerKey::Interface(ifindex)
    } else {
        return Some(stream);
    };
    if let Some(peer) = peers.get_mut_by_key(&key) {
        // Pin the egress TTL on the freshly accepted socket *before* we
        // decide its fate. For a `ttl-security` (GTSM) peer this is what
        // lets a rejected or dropped inbound connection be torn down
        // cleanly: the NOTIFICATION and the kernel FIN/RST that close the
        // socket must leave at TTL 255, or the peer's `IP_MINTTL` = 255
        // floor silently drops them and the peer never learns the
        // connection is gone — it keeps retransmitting its OPEN into a
        // black hole and stays wedged in OpenSent until its hold timer
        // (minutes) expires. This bites whenever two GTSM speakers connect
        // at once (a collision after a simultaneous restart / clear): the
        // loser's teardown is invisible to the winner. The keep paths
        // (`fsm_connected` / `start_collision_conn`) re-apply this together
        // with the ingress floor, so the early set is harmless redundancy
        // for them.
        {
            use std::os::fd::AsRawFd;
            let _ = super::ttl::set_egress_ttl(
                stream.as_raw_fd(),
                peer.address.is_ipv4(),
                peer.session_ttl(),
            );
        }
        if peer.refuses(&stream) {
            bgp_fsm_trace!(
                peer,
                "bgp: refusing connection — tcp-ao is configured and it is not under the key to use",
            );
            drop(stream);
            return None;
        }
        match peer.state {
            State::Idle => {
                // No session established yet - just drop (sends TCP RST/FIN)
                drop(stream);
                None
            }
            State::Connect => {
                // Our own dial stays in flight: the remote may have taken
                // it already. Cancelling it dropped a connection the
                // remote was establishing on. When both sides took the
                // other's dial while dialling, each killed the one the
                // other had kept, and both redialled after the idle hold.
                // If it completes, it is parked as the §6.8 collision
                // conn (`Event::Connected` in OpenSent).
                peer.state = fsm_connected(peer, Role::Passive, stream);
                None
            }
            State::Active => {
                peer.state = fsm_connected(peer, Role::Passive, stream);
                None
            }
            State::OpenSent | State::OpenConfirm => {
                // RFC 4271 §6.8 collision: we already have a primary
                // connection in flight. Stash this one as the
                // collision conn and wait for an OPEN on either side
                // to decide which survives. If a collision is already
                // pending, drop the new one — having three TCPs to
                // the same peer isn't worth modeling.
                if peer.primary_role == Some(Role::Active) && peer.collision.is_none() {
                    start_collision_conn(peer, Role::Passive, stream);
                    None
                } else {
                    reject_connection(stream, NotifyCode::Cease, 7); // ConnectionCollisionResolution
                    None
                }
            }
            State::Established => {
                // Session already established. Per RFC 4271 §6.8,
                // close the new connection with Cease
                // (ConnectionCollisionResolution).
                reject_connection(stream, NotifyCode::Cease, 7);
                None
            }
        }
    } else {
        Some(stream)
    }
}

pub fn accept(bgp: &mut Bgp, stream: TcpStream, sockaddr: SocketAddr) {
    let peer_addr = match sockaddr {
        SocketAddr::V4(addr) => IpAddr::V4(*addr.ip()),
        SocketAddr::V6(addr) => IpAddr::V6(*addr.ip()),
    };
    // For an IPv6-unnumbered (`interface-neighbor`) peer the inbound
    // connection is matched by the arrival interface, not the source
    // address (a link-local we never recorded). The accepted socket's
    // IPv6 sockaddr carries that ifindex as its scope_id; a non
    // link-local source has scope_id 0 and is matched by address only.
    let scope_id = match sockaddr {
        SocketAddr::V6(addr) if addr.scope_id() != 0 => Some(addr.scope_id()),
        _ => None,
    };
    let mut remaining_stream = handle_peer_connection(&mut bgp.peers, peer_addr, scope_id, stream);

    // Static lookup missed — try a configured listen-range. If LPM
    // hits and the per-range neighbor-group resolves to a usable
    // `remote-as`, synthesize a passive Peer and re-run the connection
    // handler so the new entry picks up the same FSM path as a
    // statically-configured one.
    if let Some(stream) = remaining_stream.take() {
        remaining_stream = try_dynamic_accept(bgp, peer_addr, stream);
    }

    if let Some(stream) = remaining_stream {
        // No configured peer found - just drop (sends TCP RST/FIN)
        drop(stream);
    }
}

/// Materialize a dynamic peer when `peer_addr` matches a configured
/// `listen-range`. Returns `Some(stream)` (i.e. caller should drop)
/// on any failure path so the listen-range never holds the socket
/// open while we sort out a config gap.
pub(super) fn try_dynamic_accept(
    bgp: &mut Bgp,
    peer_addr: IpAddr,
    stream: TcpStream,
) -> Option<TcpStream> {
    // Soft cap. The listen-limit guards against an attacker spamming
    // SYNs from many sources in a wide listen-range — once we hit
    // the limit, additional matches drop silently until a slot frees
    // up: `gc_dynamic_peer_if_session_ended` reclaims a peer whose
    // session ended, and `dynamic_neighbors::sweep_range_peers`
    // reclaims every peer of a deleted (or group-unbound) range.
    // `dynamic_neighbors::remove_dynamic_peers` reclaims those with no
    // session to end: held past `maximum-prefix`, then released or left
    // without their group.
    if bgp.dynamic_peer_count >= bgp.dynamic_neighbors.listen_limit {
        return Some(stream);
    }
    let (range_prefix, range) = bgp.dynamic_neighbors.lpm_match(&peer_addr)?;
    let group_name = range.neighbor_group.as_ref()?.clone();
    let remote_as = super::neighbor_group::group_remote_as(bgp, &group_name)?;
    // With `tcp-ao`, a connection that is not under the key is refused as
    // that of a configured neighbor is (`Peer::refuses`): before there is
    // a neighbor for it, which would take one of the slots.
    let ao_key = match bgp
        .neighbor_groups
        .get(&group_name)
        .and_then(|group| group.knobs.ao_config.as_ref())
        .filter(|ao| !ao.key_chain.is_empty())
    {
        Some(ao) => {
            use std::os::fd::AsRawFd;
            let key = ao.resolve(&bgp.key_chains, chrono::Utc::now());
            if key
                .as_ref()
                .is_none_or(|key| super::auth::hold_to_key(stream.as_raw_fd(), key).is_err())
            {
                return Some(stream);
            }
            key
        }
        None => None,
    };

    let mut peer = Peer::new(
        0,
        bgp.asn,
        bgp.router_id,
        remote_as,
        peer_addr,
        bgp.hostname(),
        bgp.tx.clone(),
        bgp.ctx.clone(),
    );
    peer.tracing_instance = bgp.tracing.clone();
    peer.ptx = bgp.ptx.clone();
    // Instance GR state — a dynamic peer materializes long after the
    // GR config callbacks ran, so it must be seeded here or its OPEN
    // (exchanged moments from now) advertises no GR capability.
    peer.config.gr_global = bgp.gr_global_resolved();
    // `Peer::new` defaults to iBGP; derive the session type from the
    // group's remote-as the way the addressed, group-sweep and
    // interface-neighbor paths do. It drives the AS_PATH prepend, the
    // eBGP next-hop rewrite, LOCAL_PREF handling (RFC 4271 §5.1.5, via
    // the reader's `ParseOption`), admin distance and the iBGP relay
    // rules — left at the default, every listen-range eBGP peer ran the
    // internal rules until an unrelated group remote-as change swept it.
    peer.peer_type = if remote_as == bgp.asn {
        PeerType::IBGP
    } else {
        PeerType::EBGP
    };
    peer.origin = super::peer_key::PeerOrigin::Dynamic { range_prefix };
    // Dynamic peers are passive-only — they never initiate a connect.
    peer.config.transport.passive = true;
    // The remote-as came from the listen-range's neighbor-group, so a
    // later change to the group must flow through to this peer. Stamp
    // the inherited flag and the back-reference for the reactive
    // sweep in `config_neighbor_group_remote_as` to consult.
    peer.config.neighbor_group = Some(group_name);
    peer.config.remote_as_inherited = true;

    bgp.peers.insert(peer_addr, peer);
    bgp.dynamic_peer_count += 1;

    // Resolve everything the group supplies (the MP family set for
    // the OPEN this very connection is about to exchange, plus the
    // whole-session knobs) — after insert so any timer the apply
    // ritual arms captures the real ident. Dynamic peers stay
    // passive regardless of the group's `passive` opinion (forced
    // above); the bounce flag is irrelevant for a fresh Idle peer.
    if let Some(peer) = bgp.peers.get_mut(&peer_addr) {
        let _ = super::neighbor_group::apply_inherited(&bgp.neighbor_groups, &bgp.policy_tx, peer);
        peer.config.transport.resolved_ao_key = ao_key;
        // Start the FSM the way a config commit does for a static
        // passive peer: `update_timers` flips a passive Idle peer to
        // Active, so the re-run of `handle_peer_connection` below
        // promotes this very stream instead of dropping it in Idle
        // (where the peer would otherwise be stuck forever — nothing
        // else ever starts a dynamic peer).
        peer.start();
    }

    // A dynamic peer inherits its afi-safi knobs from the listen-range's
    // neighbor-group (`apply_inherited` above), so it can arrive already
    // requiring next-hop-self on VPNv4 / Labeled-Unicast. Config commits
    // and label-block grants are the only other places the transit flags
    // are re-derived, and neither fires on accept — so without this a
    // dynamic Option B/C peer would be advertised routes with next-hop-self
    // while the reflector holds no swap ILM for the label. Re-derive now
    // that the peer's inherited config is resolved.
    bgp.reconcile_transit_labels(false);

    // Dynamic (listen-range) peers are always address-keyed, so no
    // interface scope is needed here.
    let rest = handle_peer_connection(&mut bgp.peers, peer_addr, None, stream);

    // This connection is the only one the peer has, and the peer goes
    // with it: its local address is the session's from the start,
    // where a static neighbor waits for Established
    // (`Peer::session_local_addr`). It is the address the neighbor
    // dialed, so it names the interface of a neighbor on no connected
    // network, and the neighbor's own subnet does of one that is on
    // one (`Peer::resolve_session_ifindex`).
    if let Some(peer) = bgp.peers.get_mut(&peer_addr) {
        peer.keep_session_local_addr();
    }

    // Attach BFD the way a config commit does for a static neighbor. A
    // dynamic peer has no `bfd` leaf of its own, so an instance-wide
    // `router bgp bfd enabled` is what turns it on, and nothing else
    // reconciles on accept: the session used to wait for an unrelated
    // BFD config change or address event. Run after the connection is
    // taken and its local address recorded above, so the single-hop
    // key's ifindex is the arrival interface from the start and not 0
    // until an address event after Established: a session that came Up
    // on the 0 key would be moved then, and the neighbor's BFD would
    // take that for a failure. The group's `update-source <interface>`
    // gives the session its local address, so find that first.
    if let Some(ident) = bgp.peers.get(&peer_addr).map(|peer| peer.ident) {
        super::config::update_source_resolve(bgp, ident);
    }
    let _ = super::config::bfd_apply(bgp, peer_addr);
    rest
}

/// Replay Adj-RIB-In through the current inbound policy for `peer_idx`,
/// without bouncing the session. If the peer has `soft-reconfiguration
/// inbound` configured we replay locally from the stored Adj-RIB-In.
/// Otherwise we fall back to RFC 2918 Route Refresh provided the peer
/// advertised the capability. With neither, the call is a silent no-op
/// — the peer will only converge on its next update.
///
/// Used by both the `clear bgp <afi> <peer> soft in` CLI dispatcher
/// (`clear_bgp_action`) and the policy-update path in
/// `process_policy_msg`.
pub fn apply_soft_in_peer(bgp: &mut Bgp, peer_idx: usize) {
    let Some(peer) = bgp.peers.get_by_idx(peer_idx) else {
        return;
    };
    if !peer.state.is_established() {
        return;
    }
    let soft_in = peer.config.soft_reconfig_in;
    let supports_refresh = peer.cap_recv.refresh.is_some();
    let mp_pairs: Vec<(u16, u8)> = peer
        .cap_recv
        .mp
        .keys()
        .map(|af| (u16::from(af.afi), u8::from(af.safi)))
        .collect();
    if soft_in {
        let import_dispatcher = super::vrf::VrfImportDispatcher {
            rib_known_vrfs: &bgp.rib_known_vrfs,
            vrf_registry: &bgp.vrf_registry,
        };
        let mut bgp_ref = BgpTop {
            router_id: &bgp.router_id,
            srv6_ipv6_export: bgp.srv6_ipv6_export.as_ref(),
            local_rib: &mut bgp.local_rib,
            shard: &mut bgp.shard,
            tx: &bgp.tx,
            rib_client: &bgp.ctx.rib,
            attr_store: &mut bgp.attr_store,
            update_groups: &mut bgp.update_groups,
            interface_addrs: &bgp.interface_addrs,
            vrf_export: None,
            color_policy: Some(&bgp.color_policy),
            flex_algo_routes: Some(&bgp.flex_algo_routes),
            flex_algo_srv6_routes: Some(&bgp.flex_algo_srv6_routes),
            // The VRFs follow what the policy makes of a VPN route.
            vrf_import: Some(&import_dispatcher),
            // The replay tracks next hops as ingest does: a route the old
            // policy denied, or a next hop the new one sets.
            nexthop_cache: Some(&mut bgp.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: bgp.as_sets_withdraw,
        };
        super::route::route_soft_in_peer(
            peer_idx,
            &mut bgp_ref,
            &mut bgp.peers,
            bgp.shards.as_ref(),
        );
    } else if supports_refresh {
        let peer = bgp.peers.get_mut_by_idx(peer_idx).expect("peer exists");
        for (afi, safi) in &mp_pairs {
            peer_send_route_refresh(peer, *afi, *safi);
        }
    }
    // The re-run policy can change the accepted count: judge it after the
    // replay, directly, as at CommitEnd, since a full event queue would refuse
    // a queued check.
    if bgp
        .peers
        .get_by_idx(peer_idx)
        .is_some_and(|peer| !peer.config.max_prefix.is_empty())
    {
        bgp.process_msg(Message::Event(peer_idx, Event::MaxPrefixCheck));
    }
}

/// Replay Loc-RIB through the current outbound policy for `peer_idx`,
/// without bouncing the session. Always works when the peer is
/// Established — no peer cooperation needed because we drive the
/// re-advertisement from our local RIB.
pub fn apply_soft_out_peer(bgp: &mut Bgp, peer_idx: usize) {
    let Some(peer) = bgp.peers.get_by_idx(peer_idx) else {
        return;
    };
    if !peer.state.is_established() {
        return;
    }
    // Frozen in some family: that family's old update-group has a flush
    // job in flight holding this peer's sender, so a direct re-send now
    // could be overtaken by the job's older bytes. `flush_done_*` re-syncs
    // the peer (every family) right after it moves; that covers this.
    if !peer.regroup_frozen.is_empty() {
        return;
    }
    let (mut bgp_ref, peers) = advertise_top(bgp);
    super::route::route_soft_out_peer(peer_idx, &mut bgp_ref, peers);
}

/// `clear bgp … soft out`: [`apply_soft_out_peer`], and what an egress task
/// holds is sent again though it did not change, as main sends it.
fn clear_soft_out_peer(bgp: &mut Bgp, peer_idx: usize) {
    apply_soft_out_peer(bgp, peer_idx);
    let (bgp_ref, peers) = advertise_top(bgp);
    super::route::resend_v4_from_task(peer_idx, &bgp_ref, peers);
}

/// The [`BgpTop`] view an advertise-only path needs (no NHT cache, no VRF
/// export/import), split from the peer map so both can be borrowed at
/// once. Shared by [`apply_soft_out_peer`] and the transit-label
/// reconcile's per-prefix Labeled-Unicast re-advertise.
pub fn advertise_top(bgp: &mut Bgp) -> (BgpTop<'_>, &mut PeerMap) {
    let top = BgpTop {
        router_id: &bgp.router_id,
        srv6_ipv6_export: bgp.srv6_ipv6_export.as_ref(),
        local_rib: &mut bgp.local_rib,
        shard: &mut bgp.shard,
        tx: &bgp.tx,
        rib_client: &bgp.ctx.rib,
        attr_store: &mut bgp.attr_store,
        update_groups: &mut bgp.update_groups,
        interface_addrs: &bgp.interface_addrs,
        vrf_export: None,
        color_policy: Some(&bgp.color_policy),
        flex_algo_routes: Some(&bgp.flex_algo_routes),
        flex_algo_srv6_routes: Some(&bgp.flex_algo_srv6_routes),
        vrf_import: None,
        nexthop_cache: None,
        vrf_transport_v4: None,
        vrf_transport_v6: None,
        as_sets_withdraw: bgp.as_sets_withdraw,
    };
    (top, &mut bgp.peers)
}

/// Action selector for the `clear bgp <afi> <peer> ...` family of
/// operational commands. `Hard` bounces the session; the soft variants
/// re-evaluate without disturbing the BGP FSM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BgpClearOp {
    Hard,
    SoftBoth,
    SoftIn,
    SoftOut,
}

/// Drive `clear bgp [<afi>] <peer-or-all> [soft [in|out]]` requests
/// from the YANG schema in zebra-bgp-clear.yang. The first arg is the
/// list key — either an IP literal or the keyword `all`.
///
/// `afi_safi` is `Some` for the per-AFI containers and `None` for the
/// AFI-less `clear bgp <peer-or-all>` form. Filtering by it only
/// matters when the key is `all`; for a concrete peer address we look
/// it up directly and skip the filter (the caller asked for *that*
/// peer specifically). EVPN soft-in is not yet wired into
/// `route_soft_in_peer`, so a soft-in/soft-both on EVPN logs a "not
/// yet implemented" notice and leaves the session alone.
pub fn clear_bgp_action(
    bgp: &mut Bgp,
    args: &mut Args,
    afi_safi: Option<(bgp_packet::Afi, bgp_packet::Safi)>,
    op: BgpClearOp,
) -> std::result::Result<String, std::fmt::Error> {
    let Some(target) = args.string() else {
        return Ok("missing peer or 'all' argument".to_string());
    };

    if matches!(op, BgpClearOp::SoftIn | BgpClearOp::SoftBoth)
        && afi_safi.map(|(_, safi)| safi) == Some(bgp_packet::Safi::Evpn)
    {
        return Ok("%% EVPN soft-in is not yet implemented".to_string());
    }

    // Resolve to peer idents, not addresses: interface-keyed (IPv6
    // unnumbered) peers are not reachable via the address map — their
    // CLI identity is the `interface-neighbor` name, and `all` must
    // cover them too (hence `iter_all`).
    let targets: Vec<usize> = if target == "all" {
        bgp.peers
            .iter_all()
            .filter_map(|(_, p)| {
                afi_safi
                    .is_none_or(|(afi, safi)| {
                        // A held peer has negotiated nothing, so go by its config.
                        p.is_afi_safi(afi, safi)
                            || (p.max_prefix.overflow.is_some()
                                && op == BgpClearOp::Hard
                                && p.config.mp.has(&AfiSafi::new(afi, safi)))
                    })
                    .then_some(p.ident)
            })
            .collect()
    } else {
        let peer = bgp.peers.get_by_name(&target);
        peer.map(|p| p.ident).into_iter().collect()
    };

    if targets.is_empty() {
        return Ok("%% no matching peers".to_string());
    }

    for &peer_idx in &targets {
        match op {
            BgpClearOp::Hard => {
                // A peer released from the hold has no session to stop, and a
                // passive one is Active again: a Stop could drop the
                // connection it accepts first.
                let released = bgp.peers.get_mut_by_idx(peer_idx).is_some_and(|peer| {
                    let released = super::max_prefix::clear_overflow(peer);
                    if !released {
                        peer.down_reason = Some(PeerDownReason::AdminReset);
                    }
                    released
                });
                super::max_prefix::reap_released(bgp, peer_idx);
                if !released && bgp.peers.get_by_idx(peer_idx).is_some() {
                    bgp.stop_peer(peer_idx);
                }
            }
            BgpClearOp::SoftBoth => {
                apply_soft_in_peer(bgp, peer_idx);
                clear_soft_out_peer(bgp, peer_idx);
            }
            BgpClearOp::SoftIn => apply_soft_in_peer(bgp, peer_idx),
            BgpClearOp::SoftOut => clear_soft_out_peer(bgp, peer_idx),
        }
    }
    Ok(format!(
        "%% cleared {} peer(s) (op={:?})",
        targets.len(),
        op
    ))
}

#[cfg(test)]
mod collision_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn higher_local_id_keeps_active_connection() {
        // local 10.0.0.2 > remote 10.0.0.1 → our active connect wins.
        let winner = collision_winner(
            Ipv4Addr::new(10, 0, 0, 2),
            Ipv4Addr::new(10, 0, 0, 1),
            65001,
            65002,
        );
        assert_eq!(winner, Role::Active);
    }

    #[test]
    fn lower_local_id_keeps_passive_connection() {
        // local 10.0.0.1 < remote 10.0.0.2 → peer-initiated wins.
        let winner = collision_winner(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            65002,
            65001,
        );
        assert_eq!(winner, Role::Passive);
    }

    #[test]
    fn equal_identifiers_keep_the_higher_asns_dial_at_both_ends() {
        let id = Ipv4Addr::new(10, 0, 0, 1);
        assert_eq!(
            collision_winner(id, id, 4_200_000_001, 4_200_000_000),
            Role::Active
        );
        assert_eq!(
            collision_winner(id, id, 4_200_000_000, 4_200_000_001),
            Role::Passive
        );
    }

    #[test]
    fn comparison_is_unsigned_big_endian() {
        // 192.0.2.1 (u32=0xC0_00_02_01) > 1.2.3.4 (u32=0x01_02_03_04)
        // — guard against accidental signed compare flipping the sign.
        let winner = collision_winner(
            Ipv4Addr::new(192, 0, 2, 1),
            Ipv4Addr::new(1, 2, 3, 4),
            65001,
            65002,
        );
        assert_eq!(winner, Role::Active);
    }
}

#[cfg(test)]
mod bfd_config_tests {
    use super::*;

    /// PeerBfdConfig default mirrors the YANG defaults (all unset ⇒
    /// inherit; off if unset everywhere).
    #[test]
    fn default_bfd_is_disabled() {
        let bfd = PeerBfdConfig::default();
        assert!(bfd.enable.is_none());
        assert!(!bfd.resolve(&PeerBfdConfig::default()).enable);

        // Lives on PeerConfig with the same default.
        let pc = PeerConfig::default();
        assert_eq!(pc.bfd, bfd);
    }

    /// Round-trip: setting enable + multihop + minimum-ttl mirrors the CLI
    /// flow (`bfd enabled true; bfd multihop true; bfd minimum-ttl 250`)
    /// producing the recorded state the BFD subscribe path reads.
    #[test]
    fn enable_and_multihop_round_trip() {
        let mut pc = PeerConfig::default();
        pc.bfd.enable = Some(true);
        pc.bfd.multihop = Some(true);
        pc.bfd.minimum_ttl = Some(250);

        assert_eq!(
            pc.bfd,
            PeerBfdConfig {
                enable: Some(true),
                multihop: Some(true),
                minimum_ttl: Some(250),
                ..PeerBfdConfig::default()
            },
        );
    }

    /// Per-neighbor Echo leaves override the instance default; unset inherit.
    #[test]
    fn bfd_resolve_merges_echo() {
        let default = PeerBfdConfig {
            enable: Some(true), // blanket
            echo_mode: Some(EchoMode::Receive),
            echo_transmit_ms: Some(100),
            ..PeerBfdConfig::default()
        };
        let inherit = PeerBfdConfig::default().resolve(&default);
        assert!(inherit.enable);
        assert_eq!(inherit.echo_mode, Some(EchoMode::Receive));
        assert_eq!(inherit.echo_transmit_ms, 100);
        assert_eq!(inherit.echo_receive_ms, DEFAULT_ECHO_INTERVAL_MS);

        let over = PeerBfdConfig {
            enable: Some(false),
            echo_mode: Some(EchoMode::Both),
            ..PeerBfdConfig::default()
        };
        let eff = over.resolve(&default);
        assert!(!eff.enable);
        assert_eq!(eff.echo_mode, Some(EchoMode::Both));
        assert_eq!(eff.echo_transmit_ms, 100); // inherits
    }
}

/// Peer wired to a parked event channel — timer callbacks and
/// dial tasks can send without erroring, and nothing reads.
#[cfg(test)]
pub(super) fn test_peer(passive: bool) -> Peer {
    let (tx, rx) = mpsc::channel::<Message>(64);
    Box::leak(Box::new(rx));
    let mut peer = Peer::new(
        1,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        65002,
        "10.0.0.2".parse().unwrap(),
        None,
        tx,
        crate::context::ProtoContext::default_table_no_rib(),
    );
    peer.config.transport.passive = passive;
    peer.first_start = false;
    peer
}

#[cfg(test)]
#[path = "tests/vpnv4_enhe.rs"]
mod vpnv4_enhe;

#[cfg(test)]
#[path = "tests/update_error_notification.rs"]
mod update_error_notification;

#[cfg(test)]
#[path = "tests/updates_sent.rs"]
mod updates_sent_tests;

#[cfg(test)]
mod fsm_start_passive_tests {
    use super::*;

    /// A passive peer waits for the neighbor's connection. The timers
    /// send it no start event, but the instance does, to every parked
    /// peer whose link came up or whose subnet appeared: it must not
    /// dial on one.
    #[tokio::test]
    async fn a_start_event_does_not_dial_a_passive_peer() {
        for state in [State::Idle, State::Active] {
            let mut peer = test_peer(true);
            peer.state = state;

            let (next, _) = fsm_next_state(&mut peer, Event::Start);

            assert_eq!(next, State::Active, "from {state:?}");
            assert!(peer.task.connect.is_none(), "from {state:?}");
            assert!(
                peer.timer.connect_retry.is_none(),
                "nothing to redial, from {state:?}"
            );
        }
    }

    /// A dial made before the peer was passive is given up at the next
    /// start event: in Connect that is the ConnectRetryTimer, which
    /// would otherwise dial again.
    #[tokio::test]
    async fn a_start_event_gives_up_the_dial_of_a_passive_peer() {
        let mut peer = test_peer(false);
        let (next, _) = fsm_next_state(&mut peer, Event::Start);
        assert_eq!(next, State::Connect);
        peer.state = next;
        assert!(peer.task.connect.is_some());
        assert!(peer.timer.connect_retry.is_some());

        peer.config.transport.passive = true;
        let (next, _) = fsm_next_state(&mut peer, Event::Start);

        assert_eq!(next, State::Active);
        assert!(peer.task.connect.is_none());
        assert!(peer.timer.connect_retry.is_none());
    }

    /// The other gates come first: a passive peer that cannot be
    /// started stays in Idle.
    #[tokio::test]
    async fn a_start_event_leaves_a_shut_down_passive_peer_idle() {
        let mut peer = test_peer(true);
        peer.config.shutdown = true;

        let (next, _) = fsm_next_state(&mut peer, Event::Start);

        assert_eq!(next, State::Idle);
        assert!(peer.task.connect.is_none());
    }
}

#[cfg(test)]
mod fsm_idle_hold_tests {
    use super::*;

    /// RFC 4271 OpenConfirm/Established TcpConnectionFails: the
    /// session lands back in Idle, where `update_timers` re-arms the
    /// idle hold timer — the restart pacer. Before the fix every
    /// failure parked in Active with a connect-retry, so the idle
    /// hold timer never ran again after the first failed redial.
    #[tokio::test]
    async fn conn_fail_lands_in_idle_and_rearms_idle_hold_timer() {
        let mut peer = test_peer(false);
        peer.state = State::OpenConfirm;

        let next = fsm_conn_fail(&mut peer, ConnTag::Primary);
        assert_eq!(next, State::Idle);

        // What `fsm()` does after a state change.
        peer.state = next;
        timer::update_timers(&mut peer);

        assert!(
            peer.timer.idle_hold_timer.is_some(),
            "idle hold timer must be re-armed after a connection failure"
        );
        assert!(peer.timer.connect_retry.is_none());
    }

    /// A peer that took its remote-as from a neighbor-group is reset to
    /// AS 0 and stopped when it leaves the group. Idle armed the idle hold
    /// timer all the same, whose Start dialed a peer that every OPEN then
    /// failed against, again and again.
    #[tokio::test]
    async fn a_peer_without_a_remote_as_is_not_redialed() {
        let mut peer = test_peer(false);
        peer.state = State::Established;
        peer.remote_as = 0;

        // What `fsm()` does for the Stop the config change sends.
        peer.state = fsm_stop(&mut peer);
        timer::update_timers(&mut peer);

        assert_eq!(peer.state, State::Idle);
        assert!(peer.timer.idle_hold_timer.is_none(), "no redial pacer");
    }

    /// The same for a peer that has no address yet, as an
    /// `interface-neighbor` before its first Router Advertisement.
    #[tokio::test]
    async fn a_peer_without_an_address_is_not_redialed() {
        let mut peer = test_peer(false);
        peer.address = "::".parse().unwrap();
        timer::update_timers(&mut peer);
        assert!(peer.timer.idle_hold_timer.is_none());
    }

    /// A passive peer is moved from Idle to Active to take connections.
    /// One without a remote-as has nothing to check their OPEN against.
    #[tokio::test]
    async fn a_passive_peer_without_a_remote_as_stays_idle() {
        let mut peer = test_peer(true);
        peer.remote_as = 0;
        timer::update_timers(&mut peer);
        assert_eq!(peer.state, State::Idle);

        peer.remote_as = 65002;
        peer.start();
        assert_eq!(peer.state, State::Active, "with one, it listens");
    }

    /// A timer armed while the peer could still be dialed may fire after.
    /// Its Start dials nothing, and the spent timer is dropped: left in
    /// place it would keep `Peer::start` from arming a new one when the
    /// remote-as is back.
    #[tokio::test]
    async fn a_start_on_its_way_does_not_dial_a_peer_that_lost_its_remote_as() {
        let mut peer = test_peer(false);
        timer::update_timers(&mut peer);
        assert!(peer.timer.idle_hold_timer.is_some(), "setup: armed");

        peer.remote_as = 0;
        assert_eq!(fsm_start(&mut peer), State::Idle);
        assert!(peer.task.connect.is_none(), "no dial");
        assert!(peer.timer.idle_hold_timer.is_none());

        peer.remote_as = 65002;
        peer.start();
        assert!(peer.timer.idle_hold_timer.is_some(), "paced again");
    }

    /// `remote-as external` keeps AS 0 as a placeholder until the OPEN
    /// says what it is, and is dialed.
    #[tokio::test]
    async fn remote_as_external_is_still_dialed() {
        let mut peer = test_peer(false);
        peer.remote_as = 0;
        peer.config.remote_as_external = true;
        timer::update_timers(&mut peer);
        assert!(peer.timer.idle_hold_timer.is_some());
    }

    /// An Established session dying at TCP level (RST, peer killed)
    /// takes the same path: through Idle with the idle hold timer
    /// armed — not the old direct hop to Active that skipped idle
    /// damping entirely.
    #[tokio::test]
    async fn established_tcp_death_takes_idle_hold_damping() {
        let mut peer = test_peer(false);
        peer.state = State::Established;

        let next = fsm_conn_fail(&mut peer, ConnTag::Primary);
        assert_eq!(next, State::Idle);

        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(peer.timer.idle_hold_timer.is_some());
    }

    /// RFC 4271 OpenSent TcpConnectionFails: keep listening and go to
    /// Active with a redial pacer armed. The pacer is the *idle-hold*
    /// interval, not the full ConnectRetryTime — asserted on the
    /// remaining seconds, because arming the wrong one still leaves
    /// the timer `is_some()` and would slip through a presence-only
    /// check (which is exactly how this path stayed on 120s while its
    /// `fsm_dial_fail` sibling moved to the short pacer).
    #[tokio::test]
    async fn opensent_tcp_failure_goes_active_with_short_redial_pacer() {
        let mut peer = test_peer(false);
        peer.state = State::OpenSent;
        let idle_hold = peer.config.timer.idle_hold_time();
        let connect_retry = peer.config.timer.connect_retry_time();
        assert!(
            idle_hold < connect_retry,
            "test is meaningless unless the two intervals differ"
        );

        let next = fsm_conn_fail(&mut peer, ConnTag::Primary);
        assert_eq!(next, State::Active);
        let rem = peer
            .timer
            .connect_retry
            .as_ref()
            .expect("a redial pacer must be armed")
            .rem_sec();
        assert!(
            rem <= idle_hold,
            "redial must be paced by the idle-hold interval ({idle_hold}s), got {rem}s \
             (ConnectRetryTime is {connect_retry}s — arming that strands a collision \
             loser in Active for minutes)"
        );

        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(peer.timer.connect_retry.is_some());
        assert!(peer.timer.idle_hold_timer.is_none());
    }

    /// Passive peers never dial: an OpenSent failure parks them in
    /// Active listening with no redial pacer armed.
    #[tokio::test]
    async fn conn_fail_passive_peer_returns_to_listening() {
        let mut peer = test_peer(true);
        peer.state = State::OpenSent;

        let next = fsm_conn_fail(&mut peer, ConnTag::Primary);
        assert_eq!(next, State::Active);
        assert!(
            peer.timer.connect_retry.is_none(),
            "a passive peer must not arm the redial pacer"
        );

        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(peer.timer.idle_hold_timer.is_none());
    }

    /// `clear bgp <peer>` hard reset (Event::Stop): the session drops
    /// to Idle and the idle hold timer is armed — the pacer whose
    /// Event::Start brings the session back up.
    #[tokio::test]
    async fn stop_lands_in_idle_and_arms_idle_hold_timer() {
        let mut peer = test_peer(false);
        peer.state = State::Established;

        let next = fsm_stop(&mut peer);
        assert_eq!(next, State::Idle);

        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(
            peer.timer.idle_hold_timer.is_some(),
            "a cleared peer must pace its restart with the idle hold timer"
        );
        assert!(peer.timer.connect_retry.is_none());
    }

    /// `clear bgp <peer>` on a passive neighbor: no idle hold, no
    /// redial — `update_timers` flips the peer straight to Active
    /// listening, waiting for the remote router to reconnect.
    #[tokio::test]
    async fn stop_passive_peer_returns_to_listening() {
        let mut peer = test_peer(true);
        peer.state = State::Established;

        let next = fsm_stop(&mut peer);
        assert_eq!(next, State::Idle);

        peer.state = next;
        timer::update_timers(&mut peer);
        assert_eq!(peer.state, State::Active);
        assert!(peer.timer.idle_hold_timer.is_none());
        assert!(
            peer.timer.connect_retry.is_none(),
            "a passive peer must not arm the redial pacer"
        );
    }

    /// The dial path arms the ConnectRetryTimer (RFC 4271: started on
    /// leaving Idle, restarted on every redial) so a blackholed SYN
    /// is bounded and a refused dial has its retry pacer ready.
    #[tokio::test]
    async fn dial_path_arms_connect_retry() {
        let mut peer = test_peer(false);
        let next = fsm_start(&mut peer);
        assert_eq!(next, State::Connect);
        assert!(peer.task.connect.is_some());
        assert!(peer.timer.connect_retry.is_some());
    }

    /// A collision-conn failure must not disturb the primary session.
    #[tokio::test]
    async fn collision_conn_fail_keeps_state() {
        let mut peer = test_peer(false);
        peer.state = State::OpenSent;
        let next = fsm_conn_fail(&mut peer, ConnTag::Collision);
        assert_eq!(next, State::OpenSent);
    }

    /// The eBGP connected-check holdoff parks in Active with the
    /// connect-retry backstop armed (and `show bgp neighbor`
    /// reports "Next connect retry timer fires in N seconds").
    #[tokio::test]
    async fn connected_check_holdoff_parks_active_with_connect_retry() {
        let mut peer = test_peer(false);
        peer.peer_type = PeerType::EBGP;
        peer.shared_network = false; // neighbor not on a connected subnet

        let next = fsm_start(&mut peer);
        assert_eq!(next, State::Active);
        assert!(peer.task.connect.is_none(), "holdoff must not dial");
        assert!(peer.timer.connect_retry.is_some());

        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(
            peer.timer.connect_retry.is_some(),
            "Active keeps the backstop running"
        );
    }

    /// ConnectRetryTimer lifecycle across states: it runs in Connect
    /// (bounding the dial) and Active (pacing the redial), and is
    /// retired entering OpenSent (RFC 4271 stops it on TCP success;
    /// a late fire must not clobber the handshake) and Idle (the
    /// idle hold timer takes over as pacer).
    #[tokio::test]
    async fn connect_retry_lifecycle_across_states() {
        for (state, kept) in [
            (State::Idle, false),
            (State::Connect, true),
            (State::Active, true),
            (State::OpenSent, false),
        ] {
            let mut peer = test_peer(false);
            peer.timer.connect_retry = Some(timer::start_connect_retry_timer(&peer));
            peer.state = state;
            timer::update_timers(&mut peer);
            assert_eq!(
                peer.timer.connect_retry.is_some(),
                kept,
                "{state:?}: connect-retry timer kept = {kept}"
            );
        }
    }

    /// A parked collision conn for tests: live channel, no-op tasks.
    fn test_collision_conn(conn_id: ConnId) -> CollisionConn {
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        Box::leak(Box::new(packet_rx));
        CollisionConn {
            snmp: Default::default(),
            conn_id,
            packet_tx,
            reader: Task::spawn(async {}),
            writer: Task::spawn(async {}),
            role: Role::Passive,
            local_addr: None,
            remote_addr: None,
            open: None,
            hold_timer: Timer::once(timer::OPEN_SENT_HOLD_TIME, || async {}),
        }
    }

    /// Peer in OpenSent with an active-role primary conn and a parked
    /// collision conn — the §6.8 staging position. Returns the two
    /// conn ids (primary, collision).
    fn peer_with_collision() -> (Peer, ConnId, ConnId) {
        let mut peer = test_peer(false);
        let primary_id = peer.alloc_conn_id();
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        Box::leak(Box::new(packet_rx));
        peer.packet_tx = Some(packet_tx);
        peer.primary_role = Some(Role::Active);
        peer.primary_conn_id = Some(primary_id);
        peer.state = State::OpenSent;
        let collision_id = peer.alloc_conn_id();
        peer.collision = Some(test_collision_conn(collision_id));
        (peer, primary_id, collision_id)
    }

    /// After §6.8 promotion the surviving conn's KEEPALIVEs must
    /// resolve to Primary and drive the session — with the old baked
    /// tag they were ignored, so the hold timer was never refreshed
    /// and a healthy quiet session died of hold-timer expiry.
    #[tokio::test]
    async fn promoted_conn_keepalive_reaches_the_fsm() {
        let (mut peer, _primary_id, collision_id) = peer_with_collision();
        let collision = peer.collision.take().unwrap();
        promote_collision_to_primary(&mut peer, collision);
        assert_eq!(peer.primary_conn_id, Some(collision_id));

        peer.state = State::OpenConfirm;
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id));
        assert_eq!(
            next,
            State::Established,
            "promoted conn's KEEPALIVE must complete the handshake"
        );
    }

    /// After §6.8 promotion the surviving conn's TCP death must tear
    /// the session down — with the old baked tag it hit the collision
    /// arm (empty slot, no-op) and the peer wedged in Established
    /// until hold-timer expiry.
    #[tokio::test]
    async fn promoted_conn_failure_tears_the_session_down() {
        let (mut peer, _primary_id, collision_id) = peer_with_collision();
        let collision = peer.collision.take().unwrap();
        promote_collision_to_primary(&mut peer, collision);

        peer.state = State::Established;
        let (next, _) = fsm_next_state(&mut peer, Event::ConnFail(collision_id));
        assert_eq!(next, State::Idle);
        assert!(peer.packet_tx.is_none());
        assert!(peer.primary_conn_id.is_none());
    }

    /// Events queued by the §6.8 loser (or any torn-down conn) before
    /// it died resolve to no slot and must be ignored — they must not
    /// be misattributed to whichever conn now owns the slot.
    #[tokio::test]
    async fn superseded_conn_events_are_ignored() {
        let (mut peer, old_primary_id, collision_id) = peer_with_collision();
        let collision = peer.collision.take().unwrap();
        promote_collision_to_primary(&mut peer, collision);
        assert_ne!(old_primary_id, collision_id);

        peer.state = State::Established;
        let (next, _) = fsm_next_state(&mut peer, Event::ConnFail(old_primary_id));
        assert_eq!(next, State::Established, "stale ConnFail must be ignored");
        assert!(peer.packet_tx.is_some(), "promoted conn must stay intact");

        let notif = NotificationPacket::new(NotifyCode::Cease, 0, Vec::new());
        let (next, _) = fsm_next_state(&mut peer, Event::NotifMsg(old_primary_id, notif));
        assert_eq!(
            next,
            State::Established,
            "stale NOTIFICATION must be ignored"
        );
    }

    /// `local-as … dual-as`: a Bad Peer AS NOTIFICATION toggles which
    /// of the two AS numbers the next OPEN presents (substitute ⇄
    /// global), and a second one toggles back. Without `dual-as` the
    /// substitute is pinned.
    #[tokio::test]
    async fn bad_peer_as_notification_toggles_dual_as_fallback() {
        let bad_peer_as = || {
            NotificationPacket::new(
                NotifyCode::OpenMsgError,
                OpenError::BadPeerAS.into(),
                Vec::new(),
            )
        };
        let mut peer = test_peer(false);
        peer.config.local_as = Some(LocalAs {
            as_number: 64999,
            no_prepend: false,
            replace_as: false,
            dual_as: true,
        });
        assert_eq!(peer.open_local_as(), 64999);

        fsm_bgp_notification(&mut peer, ConnTag::Primary, bad_peer_as());
        assert_eq!(peer.open_local_as(), 65001, "fallback to the global AS");
        assert!(
            peer.change_local_as().is_none(),
            "substitute fully inactive"
        );

        fsm_bgp_notification(&mut peer, ConnTag::Primary, bad_peer_as());
        assert_eq!(peer.open_local_as(), 64999, "second toggle flips back");

        // A non-Bad-Peer-AS NOTIFICATION must not touch the state.
        let cease = NotificationPacket::new(NotifyCode::Cease, 0, Vec::new());
        fsm_bgp_notification(&mut peer, ConnTag::Primary, cease);
        assert_eq!(peer.open_local_as(), 64999);

        // Without dual-as the substitute is pinned.
        peer.config.local_as = Some(LocalAs {
            as_number: 64999,
            no_prepend: false,
            replace_as: false,
            dual_as: false,
        });
        peer.local_as_dual_fallback = false;
        fsm_bgp_notification(&mut peer, ConnTag::Primary, bad_peer_as());
        assert_eq!(peer.open_local_as(), 64999);
    }

    /// A connection writer that is *detached* (the teardown path for
    /// connections with a queued NOTIFICATION) must drain its channel
    /// onto the wire before the socket closes — the receiver sees the
    /// frame, then FIN. The abort path used to send a bare FIN with
    /// the NOTIFICATION still queued, so the peer never learned why
    /// the session died (and `local-as dual-as` never saw the Bad
    /// Peer AS that drives its retry).
    #[tokio::test]
    async fn detached_writer_drains_queued_frames_before_fin() {
        use tokio::io::AsyncReadExt;
        use tokio::net::{TcpListener, TcpStream};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (mut server, _) = listener.accept().await.unwrap();

        let (_read_half, write_half) = client.into_split();
        let (tx, rx) = mpsc::unbounded_channel::<BytesMut>();
        let writer = peer_start_writer(
            write_half,
            rx,
            Arc::new(AtomicUsize::new(0)),
            Default::default(),
            Default::default(),
        );

        // Queue a frame, close the channel, detach — mirroring
        // `close_primary` / the Idle-entry teardown ordering.
        tx.send(BytesMut::from(&b"NOTIFICATION"[..])).unwrap();
        drop(tx);
        writer.detach();

        // read_to_end returns only at FIN, so a successful read of the
        // full frame proves frame-before-FIN ordering.
        let mut buf = Vec::new();
        server.read_to_end(&mut buf).await.unwrap();
        assert_eq!(&buf[..], b"NOTIFICATION");
    }

    /// A KEEPALIVE from a still-parked (unpromoted) collision conn is
    /// ignored, as before — §6.8 hasn't picked a winner yet.
    #[tokio::test]
    async fn parked_collision_keepalive_is_still_ignored() {
        let (mut peer, _primary_id, collision_id) = peer_with_collision();
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id));
        assert_eq!(next, State::OpenSent);
        assert!(peer.collision.is_some());
    }

    /// A dial failure is only meaningful while the dial is
    /// outstanding (Connect); arriving later it must not disturb the
    /// session that superseded it. A current one parks in Active — not
    /// Idle, which drops inbound connections — with an idle-hold-paced
    /// redial timer on the connect-retry slot (see `fsm_dial_fail`)
    /// rather than the 120s connect-retry backstop.
    #[tokio::test]
    async fn stale_dial_failure_does_not_touch_a_live_session() {
        let mut peer = test_peer(false);
        peer.state = State::Established;
        let (next, _) = fsm_next_state(&mut peer, Event::DialFail);
        assert_eq!(next, State::Established);

        peer.state = State::Connect;
        let (next, _) = fsm_next_state(&mut peer, Event::DialFail);
        assert_eq!(
            next,
            State::Active,
            "a current dial failure parks in Active so inbound connects are accepted"
        );
        assert!(
            peer.task.connect.is_none(),
            "the failed dial must be released"
        );

        // What `fsm()` does after a state change: re-arm timers.
        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(
            peer.timer.connect_retry.is_some(),
            "the fast redial pacer must survive update_timers in Active"
        );
        assert!(
            peer.timer.idle_hold_timer.is_none(),
            "Active must not run the idle-hold timer"
        );
    }

    /// A passive peer never initiates a dial, so it only reaches
    /// `fsm_dial_fail` defensively — park it in Active listening with no
    /// redial pacer, waiting for the remote router to reconnect.
    #[tokio::test]
    async fn dial_failure_passive_peer_parks_in_active() {
        let mut peer = test_peer(true);
        peer.state = State::Connect;
        let (next, _) = fsm_next_state(&mut peer, Event::DialFail);
        assert_eq!(next, State::Active);

        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(peer.timer.idle_hold_timer.is_none());
        assert!(
            peer.timer.connect_retry.is_none(),
            "a passive peer must not arm the redial pacer"
        );
    }

    /// Idle refuses connections: a stale dial completing after the
    /// peer fell back to Idle must not resurrect the session.
    #[tokio::test]
    async fn connected_event_in_idle_is_refused() {
        let mut peer = test_peer(false);
        assert_eq!(peer.state, State::Idle);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();

        let next = fsm_connected(&mut peer, Role::Active, stream);
        assert_eq!(next, State::Idle);
        assert!(peer.packet_tx.is_none());
        assert!(peer.task.reader.is_none());
        assert!(peer.task.writer.is_none());
    }

    /// The connect-only-peer scenario: our dial toward a peer that
    /// never listens just failed with RST, and the peer then connects
    /// in. The inbound must be promoted to a session. Before the fix
    /// the failed dial parked the peer in Idle between redials, so
    /// every inbound connect was dropped before its OPEN was read and
    /// the session could never establish without passive-mode.
    #[tokio::test]
    async fn inbound_connection_after_dial_failure_is_promoted() {
        let mut peer = test_peer(false);
        peer.state = State::Connect;
        let (next, _) = fsm_next_state(&mut peer, Event::DialFail);
        peer.state = next;
        timer::update_timers(&mut peer);

        let addr: IpAddr = "10.0.0.2".parse().unwrap();
        let mut peers = PeerMap::new();
        peers.insert(addr, peer);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();

        let leftover = handle_peer_connection(&mut peers, addr, None, stream);
        assert!(leftover.is_none(), "the inbound stream must be consumed");
        let peer = peers.get(&addr).unwrap();
        assert_eq!(
            peer.state,
            State::OpenSent,
            "the inbound connect must be promoted, not dropped"
        );
        assert_eq!(peer.primary_role, Some(Role::Passive));
        assert!(
            peer.packet_tx.is_some(),
            "our OPEN must be queued on the inbound conn"
        );
    }

    /// While the dial is still in flight (Connect), an inbound connect
    /// carries the session at once, and the dial goes on: the remote may
    /// have taken it already. Cancelling it dropped the connection the
    /// remote kept, and when both sides took the other's dial while
    /// dialling, both sessions died for an idle hold. Completing, the
    /// dial is parked as the collision conn
    /// (`dial_completing_after_accept_parks_as_collision`).
    #[tokio::test]
    async fn inbound_connection_while_dialing_is_promoted() {
        let mut peer = test_peer(false);
        peer.state = State::Connect;
        peer.task.connect = Some(Task::spawn(async {}));

        let addr: IpAddr = "10.0.0.2".parse().unwrap();
        let mut peers = PeerMap::new();
        peers.insert(addr, peer);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();

        let leftover = handle_peer_connection(&mut peers, addr, None, stream);
        assert!(leftover.is_none());
        let peer = peers.get(&addr).unwrap();
        assert_eq!(peer.state, State::OpenSent);
        assert!(peer.task.connect.is_some(), "the pending dial goes on");
        assert_eq!(peer.primary_role, Some(Role::Passive));
    }

    /// The OPENs kept for a BMP Peer Up are those of the conn the session
    /// runs on (`OpenLog`). Here that is a conn the neighbor opened while
    /// our dial was in OpenSent: it is parked, the dial dies, and the
    /// session goes on over the parked conn — reported with the OPEN that
    /// went out on it and the OPEN it brought, not with the dial's.
    #[tokio::test]
    async fn the_opens_on_record_are_those_of_the_conn_that_carries_the_session() {
        // Our dial is connected and its OPEN is out.
        let mut peer = test_peer(false);
        let primary_id = peer.alloc_conn_id();
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        Box::leak(Box::new(packet_rx));
        peer.packet_tx = Some(packet_tx);
        peer.primary_role = Some(Role::Active);
        peer.primary_conn_id = Some(primary_id);
        peer.state = State::OpenSent;
        peer_send_open(&mut peer);
        let on_the_dial = peer.open_log.sent(primary_id).expect("the dial's OPEN");

        // The neighbor's own connection is parked next to it.
        let addr: IpAddr = "10.0.0.2".parse().unwrap();
        let mut peers = PeerMap::new();
        peers.insert(addr, peer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert!(handle_peer_connection(&mut peers, addr, None, stream).is_none());
        let peer = peers.get_mut(&addr).unwrap();
        let parked_id = peer.collision.as_ref().expect("parked").conn_id;
        let on_the_parked = peer
            .open_log
            .sent(parked_id)
            .expect("the parked conn's OPEN");
        assert_eq!(
            peer.open_log.sent(primary_id),
            Some(on_the_dial),
            "the dial may still win: its OPEN is kept"
        );

        // The neighbor's OPEN on the parked conn, octets first as the
        // reader sends them. Its BGP Identifier is the lower one, so the
        // OPEN waits for the dial, which never speaks and then dies.
        let theirs = || open_with_id(Ipv4Addr::new(10, 0, 0, 0));
        let octets = BytesMut::from(theirs()).freeze();
        fsm_next_state(peer, Event::BGPOpenRaw(parked_id, octets.clone()));
        peer.state = fsm_next_state(peer, Event::BGPOpen(parked_id, theirs())).0;
        peer.state = fsm_next_state(peer, Event::ConnFail(primary_id)).0;
        assert_eq!(peer.state, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(parked_id));

        let up = super::super::bmp::event::peer_up(peer, Default::default())
            .expect("both OPENs are on record");
        assert_eq!(up.sent_open.as_bytes(), &on_the_parked[..]);
        assert_eq!(up.received_open.as_bytes(), &octets[..]);
    }

    /// The remote's OPEN as `test_peer` expects it (AS 65002), carrying
    /// the given BGP Identifier — `test_peer`'s own is 10.0.0.1, so
    /// `id > 10.0.0.1` makes the remote-initiated (parked) conn the §6.8
    /// winner and `id < 10.0.0.1` our own dial.
    fn open_with_id(id: Ipv4Addr) -> OpenPacket {
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        OpenPacket::new(header, 65002, 180, &id, BgpCap::default())
    }

    fn sent_notifications(peer: &Peer) -> u64 {
        peer.counter[BgpType::Notification as usize].sent
    }

    /// The remote's OPEN arrives on our dial while the parked conn (the
    /// remote's dial, which §6.8 says should win) is still pre-OPEN.
    /// Resolution is deferred: the live primary stays, this OPEN takes
    /// us to OpenConfirm, no Cease goes out. Closing the primary here is
    /// the bug that livelocked `bgp_otc_local_role`: the remote had
    /// already abandoned that dial, so we promoted a dead socket and sent
    /// the remote to Idle, every 5s.
    #[tokio::test]
    async fn open_on_primary_defers_to_a_pre_open_winning_collision() {
        let (mut peer, primary_id, _collision_id) = peer_with_collision();
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with_id(Ipv4Addr::new(10, 0, 0, 2)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(
            peer.primary_conn_id,
            Some(primary_id),
            "primary must survive"
        );
        assert!(peer.collision.is_some(), "parked conn stays parked");
        assert_eq!(sent_notifications(&peer), 0, "no Cease on a deferral");
    }

    #[tokio::test]
    async fn equal_ids_use_the_open_asn_for_both_open_and_keepalive() {
        // A two-octet neighbor sees our AS as 23456. Exercise both
        // sides of that boundary and the mirror case with AS4 off here.
        for (local_as, local_as4, remote_as, remote_as4, remote_wins) in [
            (4_200_000_001, true, 4_200_000_000, true, false),
            (4_200_000_001, true, 4_200_000_002, true, true),
            (4_200_000_001, true, 65002, false, true),
            (4_200_000_001, true, 100, false, false),
            (65002, false, 4_200_000_001, true, false),
            (65002, true, 4_200_000_001, true, true),
        ] {
            let (mut peer, primary, parked) = peer_with_collision();
            peer.peer_type = PeerType::EBGP;
            peer.local_as = local_as;
            peer.config.four_octet = local_as4;
            peer.config.remote_as_external = true;
            let _ = build_open_packet(&mut peer);
            let id = peer.router_id;
            let open = || {
                let mut packet = open_with_id(id);
                packet.asn = u16::try_from(remote_as).unwrap_or(AS_TRANS);
                packet.bgp_cap.as4 = remote_as4.then(|| CapAs4::new(remote_as));
                packet
            };
            peer.state = fsm_bgp_open(&mut peer, ConnTag::Primary, open());
            assert_eq!(peer.state, State::OpenConfirm);
            if remote_wins {
                assert!(peer.collision.is_some());
                assert_eq!(
                    fsm_bgp_keepalive(&mut peer, ConnTag::Primary),
                    State::OpenConfirm
                );
                assert_eq!(peer.held_keepalive, Some(primary));
                peer.state = fsm_bgp_open(&mut peer, ConnTag::Collision, open());
                assert_eq!(peer.primary_conn_id, Some(parked));
            } else {
                assert_eq!(peer.primary_conn_id, Some(primary));
            }
            assert!(peer.collision.is_none());
            assert_eq!(
                fsm_bgp_keepalive(&mut peer, ConnTag::Primary),
                State::Established
            );
        }
    }

    /// The parked conn's OPEN arrives after a deferral: now both conns
    /// are known live and §6.8 resolves — the primary is closed with
    /// Cease/7 and the parked conn is promoted, carrying the session on.
    #[tokio::test]
    async fn deferred_collision_open_resolves_from_open_confirm() {
        let (mut peer, _primary_id, collision_id) = peer_with_collision();
        let open = || open_with_id(Ipv4Addr::new(10, 0, 0, 2));
        peer.state = fsm_bgp_open(&mut peer, ConnTag::Primary, open());
        let next = fsm_bgp_open(&mut peer, ConnTag::Collision, open());
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(collision_id), "winner promoted");
        assert!(peer.collision.is_none());
        assert_eq!(sent_notifications(&peer), 1, "Cease/7 on the loser");
    }

    /// The parked conn dies after a deferral (the remote had aborted
    /// that dial): its slot is freed and the session on the primary is
    /// untouched.
    #[tokio::test]
    async fn deferred_collision_death_leaves_the_primary_intact() {
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        peer.state = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with_id(Ipv4Addr::new(10, 0, 0, 2)),
        );
        let (next, _) = fsm_next_state(&mut peer, Event::ConnFail(collision_id));
        assert_eq!(next, State::OpenConfirm);
        assert!(peer.collision.is_none());
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(peer.packet_tx.is_some());
    }

    /// The parked conn's OPEN loses §6.8 to the primary, whose own OPEN
    /// has yet to arrive. The primary may be dead, so the parked conn and
    /// its OPEN are kept, and nothing goes out: closing this live conn for
    /// the primary sent the remote to Idle while the primary died, and
    /// both redialled after the idle hold. Both sides of a collision: the
    /// primary our own dial (higher identifier), or the remote's (lower).
    #[tokio::test]
    async fn a_losing_collision_open_waits_for_the_primarys() {
        for (remote_id, primary_role) in [
            (Ipv4Addr::new(10, 0, 0, 0), Role::Active),
            (Ipv4Addr::new(10, 0, 0, 2), Role::Passive),
        ] {
            let (mut peer, primary_id, collision_id) = peer_with_collision();
            peer.primary_role = Some(primary_role);
            peer.collision.as_mut().unwrap().role = match primary_role {
                Role::Active => Role::Passive,
                Role::Passive => Role::Active,
            };
            let next = fsm_bgp_open(&mut peer, ConnTag::Collision, open_with_id(remote_id));
            assert_eq!(next, State::OpenSent, "{remote_id}");
            let parked = peer.collision.as_ref().expect("the parked conn stays");
            assert_eq!(parked.conn_id, collision_id);
            assert!(parked.open.is_some(), "{remote_id}: its OPEN kept");
            assert_eq!(peer.primary_conn_id, Some(primary_id));
            assert_eq!(sent_notifications(&peer), 0, "{remote_id}: no Cease");
        }
    }

    /// The primary's OPEN arrives after all: it wins, and the parked conn
    /// is closed with its OPEN.
    #[tokio::test]
    async fn the_primarys_open_resolves_a_waiting_collision() {
        let open = || open_with_id(Ipv4Addr::new(10, 0, 0, 0));
        let (mut peer, primary_id, _collision_id) = peer_with_collision();
        peer.state = fsm_bgp_open(&mut peer, ConnTag::Collision, open());
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open());
        assert_eq!(next, State::OpenConfirm);
        assert!(peer.collision.is_none(), "the loser is closed");
        assert_eq!(peer.primary_conn_id, Some(primary_id));
    }

    /// The primary dies instead (a FIN, or the remote's NOTIFICATION):
    /// the parked conn takes the session over, and its held OPEN takes it
    /// to OpenConfirm at once. A KEEPALIVE it delivered meanwhile
    /// completes the handshake. The OPEN counts once.
    #[tokio::test]
    async fn the_primarys_death_leaves_the_session_to_a_waiting_collision() {
        let open = || open_with_id(Ipv4Addr::new(10, 0, 0, 0));
        for (death, keepalive) in [
            ("closed", false),
            ("closed", true),
            ("refused", false),
            ("refused", true),
        ] {
            let (mut peer, primary_id, collision_id) = peer_with_collision();
            peer.state = fsm_bgp_open(&mut peer, ConnTag::Collision, open());
            if keepalive {
                peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id)).0;
                assert_eq!(peer.state, State::OpenSent, "{death}: still waiting");
            }
            let event = if death == "closed" {
                Event::ConnFail(primary_id)
            } else {
                let cease = NotificationPacket::new(NotifyCode::Cease, 7, Vec::new());
                Event::NotifMsg(primary_id, cease)
            };
            let (next, _) = fsm_next_state(&mut peer, event);
            let expected = if keepalive {
                State::Established
            } else {
                State::OpenConfirm
            };
            assert_eq!(next, expected, "{death}, keepalive={keepalive}");
            assert_eq!(peer.primary_conn_id, Some(collision_id));
            assert!(peer.collision.is_none());
            assert_eq!(peer.counter[BgpType::Open as usize].rcvd, 1, "{death}");
        }
    }

    /// A KEEPALIVE on a parked conn that holds no OPEN still does
    /// nothing.
    #[tokio::test]
    async fn a_keepalive_on_a_parked_conn_without_an_open_is_ignored() {
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id));
        assert_eq!(next, State::OpenSent);
        assert!(peer.held_keepalive.is_none());
        let (next, _) = fsm_next_state(&mut peer, Event::ConnFail(primary_id));
        assert_eq!(next, State::OpenSent, "a fall-back with nothing held");
    }

    /// The same loss after the winner's OPEN was already processed must
    /// leave the session in OpenConfirm. Both ends redial on link-up and
    /// the SYNs cross; our dial wins §6.8 and reaches OpenConfirm on the
    /// remote's OPEN, and only then is the remote's crossed dial accepted
    /// and parked (the accept path parks from OpenConfirm too) and its
    /// OPEN read. Forcing OpenSent here wedged `bgp_fast_external_failover`:
    /// the primary waited for an OPEN that had already come and dropped
    /// the remote's KEEPALIVE, while the remote, holding ours, sat
    /// Established on the same connection until its hold timer expired.
    #[tokio::test]
    async fn losing_collision_open_keeps_open_confirm() {
        let open = || open_with_id(Ipv4Addr::new(10, 0, 0, 0));
        let mut peer = test_peer(false);
        let primary_id = peer.alloc_conn_id();
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        Box::leak(Box::new(packet_rx));
        peer.packet_tx = Some(packet_tx);
        peer.primary_role = Some(Role::Active);
        peer.primary_conn_id = Some(primary_id);
        peer.state = State::OpenSent;
        peer.state = fsm_bgp_open(&mut peer, ConnTag::Primary, open());
        assert_eq!(peer.state, State::OpenConfirm);

        let addr: IpAddr = "10.0.0.2".parse().unwrap();
        let mut peers = PeerMap::new();
        peers.insert(addr, peer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        assert!(handle_peer_connection(&mut peers, addr, None, stream).is_none());
        let peer = peers.get_mut(&addr).unwrap();
        assert_eq!(
            peer.collision.as_ref().map(|c| c.role),
            Some(Role::Passive),
            "the late inbound is parked as the collision conn"
        );

        let next = fsm_bgp_open(peer, ConnTag::Collision, open());
        assert_eq!(
            next,
            State::OpenConfirm,
            "the winner's OPEN was already processed"
        );
        assert!(peer.collision.is_none(), "the losing conn is closed");
        assert_eq!(peer.primary_conn_id, Some(primary_id));

        peer.state = next;
        let (next, _) = fsm_next_state(peer, Event::KeepAliveMsg(primary_id));
        assert_eq!(
            next,
            State::Established,
            "the remote's KEEPALIVE completes the handshake"
        );
    }

    /// A KEEPALIVE on the primary while the parked conn, the §6.8
    /// winner, has yet to deliver its OPEN is held: the session stays in
    /// OpenConfirm and the parked conn stays. Going Established here
    /// closed the winner, while the remote, holding both conns, resolved
    /// the collision for it and closed this one: both reset. That is
    /// `bgp_router_id_change_v6`'s "due to NOTIFICATION received". Both
    /// sides of a collision: our dial losing to the remote's (lower
    /// identifier), and the remote's dial, taken while we dialled,
    /// losing to ours (higher identifier).
    #[tokio::test]
    async fn a_keepalive_waits_for_a_parked_winner() {
        for (remote_id, primary_role) in [
            (Ipv4Addr::new(10, 0, 0, 2), Role::Active),
            (Ipv4Addr::new(1, 1, 1, 1), Role::Passive),
        ] {
            let (mut peer, primary_id, collision_id) = peer_with_collision();
            peer.primary_role = Some(primary_role);
            peer.collision.as_mut().unwrap().role = match primary_role {
                Role::Active => Role::Passive,
                Role::Passive => Role::Active,
            };
            peer.state = fsm_bgp_open(&mut peer, ConnTag::Primary, open_with_id(remote_id));
            assert_eq!(peer.state, State::OpenConfirm, "{remote_id}: deferred");
            let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id));
            assert_eq!(next, State::OpenConfirm, "{remote_id}");
            assert_eq!(
                peer.collision.as_ref().map(|c| c.conn_id),
                Some(collision_id),
                "{remote_id}: the winner stays parked"
            );
            assert_eq!(peer.primary_conn_id, Some(primary_id));
        }
    }

    /// After a held KEEPALIVE the session goes to the parked winner,
    /// whichever reaches us first of its OPEN and the remote's Cease on
    /// the primary.
    #[tokio::test]
    async fn a_held_keepalive_leaves_the_session_to_the_parked_winner() {
        let open = || open_with_id(Ipv4Addr::new(10, 0, 0, 2));
        let cease = || NotificationPacket::new(NotifyCode::Cease, 7, Vec::new());
        for cease_first in [false, true] {
            let (mut peer, primary_id, collision_id) = peer_with_collision();
            peer.state = fsm_bgp_open(&mut peer, ConnTag::Primary, open());
            peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id)).0;
            if cease_first {
                peer.state = fsm_next_state(&mut peer, Event::NotifMsg(primary_id, cease())).0;
                assert_eq!(peer.state, State::OpenSent, "falls back to the winner");
            }
            peer.state = fsm_next_state(&mut peer, Event::BGPOpen(collision_id, open())).0;
            assert_eq!(peer.state, State::OpenConfirm, "cease_first={cease_first}");
            assert_eq!(peer.primary_conn_id, Some(collision_id));
            // The remote's Cease on the closed conn, if still to come,
            // is from a conn that no longer counts.
            peer.state = fsm_next_state(&mut peer, Event::NotifMsg(primary_id, cease())).0;
            peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id)).0;
            assert_eq!(peer.state, State::Established, "cease_first={cease_first}");
            assert_eq!(peer.primary_conn_id, Some(collision_id));
        }
    }

    /// The parked winner dies instead (the remote had aborted that dial,
    /// refused it from Established, or its OPEN is refused here): the
    /// held KEEPALIVE completes the handshake on the primary at once,
    /// without waiting a keepalive interval for the remote's next one.
    #[tokio::test]
    async fn the_parked_winners_death_completes_a_held_keepalive() {
        for death in ["closed", "refused", "bad OPEN"] {
            let (mut peer, primary_id, collision_id) = peer_with_collision();
            peer.state = fsm_bgp_open(
                &mut peer,
                ConnTag::Primary,
                open_with_id(Ipv4Addr::new(10, 0, 0, 2)),
            );
            peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id)).0;
            let event = match death {
                "closed" => Event::ConnFail(collision_id),
                "refused" => {
                    let cease = NotificationPacket::new(NotifyCode::Cease, 7, Vec::new());
                    Event::NotifMsg(collision_id, cease)
                }
                _ => {
                    let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
                    let id = Ipv4Addr::new(10, 0, 0, 2);
                    Event::BGPOpen(
                        collision_id,
                        OpenPacket::new(header, 65003, 180, &id, BgpCap::default()),
                    )
                }
            };
            let (next, _) = fsm_next_state(&mut peer, event);
            assert_eq!(next, State::Established, "{death}");
            assert!(peer.collision.is_none());
            assert_eq!(peer.primary_conn_id, Some(primary_id));
        }
    }

    /// A hold belongs to the conn whose KEEPALIVE it holds. Once the
    /// winner has taken the session, the death of a conn parked later
    /// does not complete a handshake the remote has not confirmed on it.
    #[tokio::test]
    async fn a_hold_belongs_to_its_conn() {
        let open = || open_with_id(Ipv4Addr::new(10, 0, 0, 2));
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        peer.state = fsm_bgp_open(&mut peer, ConnTag::Primary, open());
        peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id)).0;
        peer.state = fsm_next_state(&mut peer, Event::BGPOpen(collision_id, open())).0;
        assert_eq!(peer.primary_conn_id, Some(collision_id));
        let late_id = peer.alloc_conn_id();
        peer.collision = Some(test_collision_conn(late_id));
        let (next, _) = fsm_next_state(&mut peer, Event::ConnFail(late_id));
        assert_eq!(next, State::OpenConfirm);
    }

    /// A cause parked before the session came up is dropped when the
    /// UPDATE that trips the limit is also the one that completed the
    /// handshake. A cause set on a session that was already Established
    /// is left alone.
    #[tokio::test]
    async fn a_parked_cause_does_not_label_a_max_prefix_teardown() {
        let (mut peer, _primary_id, _collision_id) = peer_with_collision();
        peer.state = State::Established;
        peer.down_reason = Some(PeerDownReason::AdminReset);
        settle_before_max_prefix_teardown(&mut peer, State::OpenConfirm);
        assert!(
            peer.down_reason.is_none(),
            "this UPDATE made it Established"
        );

        peer.down_reason = Some(PeerDownReason::AdminReset);
        settle_before_max_prefix_teardown(&mut peer, State::Established);
        assert!(
            matches!(peer.down_reason, Some(PeerDownReason::AdminReset)),
            "an earlier session's cause is not this function's to drop"
        );
    }

    /// An UPDATE while a KEEPALIVE is held shows the remote Established
    /// on the primary: it cannot be on the parked conn, whose OPEN we
    /// have not answered. The handshake completes and the UPDATE is
    /// processed, where it used to be dropped as from a session not up.
    /// With no KEEPALIVE held an UPDATE in OpenConfirm is still dropped.
    #[tokio::test]
    async fn an_update_completes_a_held_keepalive() {
        let (mut peer, primary_id, _collision_id) = peer_with_collision();
        peer.state = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with_id(Ipv4Addr::new(10, 0, 0, 2)),
        );
        let (next, effect) = fsm_next_state(&mut peer, Event::UpdateMsg(UpdatePacket::new()));
        assert_eq!(next, State::OpenConfirm, "nothing held yet");
        assert!(matches!(effect, FsmEffect::None));

        peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id)).0;
        let (next, effect) = fsm_next_state(&mut peer, Event::UpdateMsg(UpdatePacket::new()));
        assert_eq!(next, State::Established);
        assert!(matches!(effect, FsmEffect::RouteUpdate(_)));
        assert!(peer.collision.is_none());
        assert_eq!(peer.primary_conn_id, Some(primary_id));
    }

    /// A conn parked after our handshake reached OpenConfirm that loses
    /// §6.8 holds nothing: the KEEPALIVE completes the handshake and the
    /// loser is closed, as before.
    #[tokio::test]
    async fn a_parked_loser_does_not_hold_the_keepalive() {
        let (mut peer, primary_id, _collision_id) = peer_with_collision();
        let crossed = peer.collision.take();
        // Our dial wins against the lower remote identifier.
        peer.state = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with_id(Ipv4Addr::new(1, 1, 1, 1)),
        );
        assert_eq!(peer.state, State::OpenConfirm);
        peer.collision = crossed;
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id));
        assert_eq!(next, State::Established);
        assert!(peer.collision.is_none());
    }

    /// When our dial is the §6.8 winner the pre-OPEN parked conn is the
    /// loser and is closed at once, as before — the deferral is only for
    /// the case where the *winner* is unproven.
    #[tokio::test]
    async fn open_on_winning_primary_still_closes_the_parked_loser() {
        let (mut peer, primary_id, _collision_id) = peer_with_collision();
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with_id(Ipv4Addr::new(1, 1, 1, 1)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(peer.collision.is_none());
    }

    /// A NOTIFICATION on the primary while a conn is parked closes only
    /// that connection: the session falls back to the parked conn in
    /// OpenSent instead of restarting from Idle. This is the remote
    /// closing its collision loser; it is waiting for us on the other
    /// conn, and a restart would drop that one too.
    #[tokio::test]
    async fn notification_on_primary_falls_back_to_the_parked_collision() {
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        let cease = NotificationPacket::new(NotifyCode::Cease, 7, Vec::new());
        let (next, _) = fsm_next_state(&mut peer, Event::NotifMsg(primary_id, cease));
        assert_eq!(next, State::OpenSent);
        assert_eq!(
            peer.primary_conn_id,
            Some(collision_id),
            "parked conn promoted"
        );
        assert!(peer.collision.is_none());
        assert!(peer.packet_tx.is_some());
    }

    /// Without a parked conn a NOTIFICATION on the primary still tears
    /// the session down to Idle.
    #[tokio::test]
    async fn notification_on_primary_without_collision_goes_idle() {
        let (mut peer, primary_id, _collision_id) = peer_with_collision();
        peer.collision = None;
        let cease = NotificationPacket::new(NotifyCode::Cease, 7, Vec::new());
        let (next, _) = fsm_next_state(&mut peer, Event::NotifMsg(primary_id, cease));
        assert_eq!(next, State::Idle);
    }

    /// A TCP failure on the primary while a §6.8 conn is parked falls
    /// back to that conn — promote it and wait for its OPEN in
    /// OpenSent — instead of Cease-closing it and tearing the session
    /// down. Closing it used to send a Cease down the very connection
    /// the remote was establishing on (the crossed-dial case where our
    /// dial is RST after we accepted the remote's inbound as the
    /// collision), knocking both sides into a 5s lockstep redial.
    /// Mirrors `notification_on_primary_falls_back_to_the_parked_collision`.
    #[tokio::test]
    async fn conn_fail_on_primary_falls_back_to_the_parked_collision() {
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        let (next, _) = fsm_next_state(&mut peer, Event::ConnFail(primary_id));
        assert_eq!(next, State::OpenSent);
        assert_eq!(
            peer.primary_conn_id,
            Some(collision_id),
            "parked conn promoted"
        );
        assert!(peer.collision.is_none());
        assert!(peer.packet_tx.is_some());
    }

    /// Without a parked conn a primary TCP failure in OpenSent still
    /// tears the connection down and parks in Active for the paced
    /// redial (unchanged behaviour).
    #[tokio::test]
    async fn conn_fail_on_primary_without_collision_parks_active() {
        let (mut peer, primary_id, _collision_id) = peer_with_collision();
        peer.collision = None;
        let (next, _) = fsm_next_state(&mut peer, Event::ConnFail(primary_id));
        assert_eq!(next, State::Active);
        assert!(peer.primary_conn_id.is_none());
        assert!(peer.packet_tx.is_none());
    }

    /// A dial that completes *after* we already accepted an inbound
    /// (primary role Passive) is the second connection, not a
    /// replacement: it must be parked as the §6.8 collision conn (role
    /// Active, since we initiated it), leaving the accepted primary —
    /// the conn the remote is establishing on — intact. Overwriting it
    /// silently orphaned that reader and drove the crossed-dial
    /// lockstep.
    #[tokio::test]
    async fn dial_completing_after_accept_parks_as_collision() {
        let mut peer = test_peer(false);
        let primary_id = peer.alloc_conn_id();
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        Box::leak(Box::new(packet_rx));
        peer.packet_tx = Some(packet_tx);
        peer.primary_role = Some(Role::Passive);
        peer.primary_conn_id = Some(primary_id);
        peer.state = State::OpenSent;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();

        let (next, _) = fsm_next_state(&mut peer, Event::Connected(stream));
        assert_eq!(next, State::OpenSent, "primary session must be preserved");
        assert_eq!(
            peer.primary_conn_id,
            Some(primary_id),
            "the accepted primary must not be overwritten"
        );
        let collision = peer.collision.as_ref().expect("dial parked as collision");
        assert_eq!(
            collision.role,
            Role::Active,
            "our own dial is the active side of §6.8"
        );
        assert_ne!(collision.conn_id, primary_id);
    }

    /// A spurious second dial completion when our own dial is already
    /// the primary (role Active) is dropped, not parked or promoted —
    /// two connections is the RFC max and the primary stays put.
    #[tokio::test]
    async fn dial_completing_with_active_primary_is_dropped() {
        let mut peer = test_peer(false);
        let primary_id = peer.alloc_conn_id();
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        Box::leak(Box::new(packet_rx));
        peer.packet_tx = Some(packet_tx);
        peer.primary_role = Some(Role::Active);
        peer.primary_conn_id = Some(primary_id);
        peer.state = State::OpenSent;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();

        let (next, _) = fsm_next_state(&mut peer, Event::Connected(stream));
        assert_eq!(next, State::OpenSent);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(peer.collision.is_none(), "no third connection is parked");
    }

    /// A parked conn whose outgoing messages the test can read.
    fn readable_collision_conn(conn_id: ConnId) -> (CollisionConn, UnboundedReceiver<BytesMut>) {
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        let mut collision = test_collision_conn(conn_id);
        collision.packet_tx = packet_tx;
        (collision, packet_rx)
    }

    /// The NOTIFICATIONs queued on a conn, as (code, subcode).
    fn notifications_on(rx: &mut UnboundedReceiver<BytesMut>) -> Vec<(u8, u8)> {
        let mut seen = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            if bytes[18] == BgpType::Notification as u8 {
                seen.push((bytes[19], bytes[20]));
            }
        }
        seen
    }

    const HOLD_TIMER_EXPIRED: (u8, u8) = (4, 0);

    /// The remote's OPEN and KEEPALIVE came on our dial, and the
    /// KEEPALIVE is held for the remote's dial, parked here, which §6.8
    /// would keep. That conn stays open and says nothing. The remote,
    /// which took the session as up on our dial, sends a KEEPALIVE there
    /// every interval: each refreshes the hold timer, none ends the
    /// wait, and the peer sat in OpenConfirm, sending the remote no
    /// route, for as long as the remote kept the parked conn open. The
    /// parked conn's own hold timer ends it: Hold Timer Expired goes out
    /// on that conn, and the held KEEPALIVE completes the handshake.
    #[tokio::test]
    async fn the_hold_timer_of_a_silent_parked_winner_completes_a_held_keepalive() {
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        let (collision, mut parked_rx) = readable_collision_conn(collision_id);
        peer.collision = Some(collision);
        peer.state = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with_id(Ipv4Addr::new(10, 0, 0, 2)),
        );
        for _ in 0..3 {
            peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id)).0;
            assert_eq!(peer.state, State::OpenConfirm, "held, however many come");
        }

        let (next, _) = fsm_next_state(&mut peer, Event::CollisionHoldTimerExpires(collision_id));

        assert_eq!(next, State::Established);
        assert!(peer.collision.is_none());
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert_eq!(notifications_on(&mut parked_rx), vec![HOLD_TIMER_EXPIRED]);
        assert_eq!(sent_notifications(&peer), 0, "nothing on the primary");
    }

    /// With no KEEPALIVE held the expiry closes the parked conn and
    /// changes nothing else: the primary goes on waiting for what it
    /// waited for, and a KEEPALIVE that comes later finds no parked conn
    /// to be held for.
    #[tokio::test]
    async fn the_hold_timer_of_a_silent_parked_conn_frees_the_slot() {
        for open_came in [false, true] {
            let (mut peer, primary_id, collision_id) = peer_with_collision();
            let (collision, mut parked_rx) = readable_collision_conn(collision_id);
            peer.collision = Some(collision);
            if open_came {
                peer.state = fsm_bgp_open(
                    &mut peer,
                    ConnTag::Primary,
                    open_with_id(Ipv4Addr::new(10, 0, 0, 2)),
                );
            }
            let before = peer.state;

            let (next, _) =
                fsm_next_state(&mut peer, Event::CollisionHoldTimerExpires(collision_id));

            assert_eq!(next, before, "open_came={open_came}");
            assert!(peer.collision.is_none());
            assert_eq!(peer.primary_conn_id, Some(primary_id));
            assert_eq!(notifications_on(&mut parked_rx), vec![HOLD_TIMER_EXPIRED]);
            if open_came {
                let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(primary_id));
                assert_eq!(next, State::Established);
            }
        }
    }

    /// The expiry names its conn, and by the time it is handled that
    /// conn may be parked no longer: it took the session over, or it is
    /// gone and another is parked in its place. Neither is the conn the
    /// timer ran for, and neither is closed.
    #[tokio::test]
    async fn the_hold_timer_of_a_conn_no_longer_parked_is_ignored() {
        // Promoted: the primary died and the session went on over it.
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        let (collision, mut promoted_rx) = readable_collision_conn(collision_id);
        peer.collision = Some(collision);
        peer.state = fsm_next_state(&mut peer, Event::ConnFail(primary_id)).0;
        assert_eq!(peer.primary_conn_id, Some(collision_id));

        let (next, _) = fsm_next_state(&mut peer, Event::CollisionHoldTimerExpires(collision_id));

        assert_eq!(next, State::OpenSent);
        assert_eq!(peer.primary_conn_id, Some(collision_id));
        assert!(peer.packet_tx.is_some(), "the conn is still the primary");
        assert!(notifications_on(&mut promoted_rx).is_empty());

        // Replaced: another conn is parked now.
        let (mut peer, _primary_id, collision_id) = peer_with_collision();
        let late_id = peer.alloc_conn_id();
        let (late, mut late_rx) = readable_collision_conn(late_id);
        peer.collision = Some(late);

        let (next, _) = fsm_next_state(&mut peer, Event::CollisionHoldTimerExpires(collision_id));

        assert_eq!(next, State::OpenSent);
        assert_eq!(peer.collision.as_ref().map(|c| c.conn_id), Some(late_id));
        assert!(notifications_on(&mut late_rx).is_empty());
    }

    /// A parked conn whose OPEN is held has spoken: it loses §6.8 to a
    /// primary whose own OPEN is still to come, and takes the session
    /// over if that one dies. The timer bounds the wait for an OPEN, and
    /// must not close a conn that sent one.
    #[tokio::test]
    async fn the_hold_timer_does_not_close_a_parked_conn_that_sent_its_open() {
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        let (collision, mut parked_rx) = readable_collision_conn(collision_id);
        peer.collision = Some(collision);
        // Our dial wins against the lower identifier; its OPEN is not in.
        let open = open_with_id(Ipv4Addr::new(1, 1, 1, 1));
        peer.state = fsm_next_state(&mut peer, Event::BGPOpen(collision_id, open)).0;
        assert_eq!(peer.state, State::OpenSent);
        assert!(peer.collision.as_ref().unwrap().open.is_some());

        let (next, _) = fsm_next_state(&mut peer, Event::CollisionHoldTimerExpires(collision_id));

        assert_eq!(next, State::OpenSent);
        assert!(peer.collision.as_ref().unwrap().open.is_some());
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(notifications_on(&mut parked_rx).is_empty());
    }

    /// Our dial in OpenSent on a conn whose NOTIFICATIONs the test can
    /// read, its hold timer `ms` from expiry, and a conn parked beside
    /// it. Returns the peer, the two conn ids (primary, parked) and what
    /// is queued on each conn.
    #[allow(clippy::type_complexity)]
    fn silent_primary_with_parked_conn(
        ms: u64,
    ) -> (
        Peer,
        ConnId,
        ConnId,
        UnboundedReceiver<BytesMut>,
        UnboundedReceiver<BytesMut>,
    ) {
        let (mut peer, primary_id, collision_id) = peer_with_collision();
        let (packet_tx, primary_rx) = mpsc::unbounded_channel::<BytesMut>();
        peer.packet_tx = Some(packet_tx);
        peer.timer.hold_timer = Some(timer::start_hold_timer_ms(&peer, ms));
        let (collision, parked_rx) = readable_collision_conn(collision_id);
        peer.collision = Some(collision);
        (peer, primary_id, collision_id, primary_rx, parked_rx)
    }

    /// The message types queued on a conn, in order.
    fn types_on(rx: &mut UnboundedReceiver<BytesMut>) -> Vec<u8> {
        let mut seen = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            seen.push(bytes[18]);
        }
        seen
    }

    /// Our dial is up and the remote never speaks on it; the remote's
    /// own dial is parked, and its OPEN came. That conn loses §6.8 to
    /// ours and was kept with its OPEN for the day ours dies. The hold
    /// timer of OpenSent is that day: Hold Timer Expired goes out on
    /// our dial, which is closed, and the session goes on over the
    /// parked conn, whose OPEN is answered now.
    ///
    /// It used to go to Idle, where both conns are dropped: the remote,
    /// waiting in OpenConfirm on a conn that worked, saw it closed with
    /// no NOTIFICATION, and the session started over with a redial.
    #[tokio::test]
    async fn a_silent_primary_leaves_the_session_to_a_parked_conn_that_sent_its_open() {
        let (mut peer, _primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(1);
        let remote_id = Ipv4Addr::new(1, 1, 1, 1); // lower: our dial wins
        peer.state = fsm_next_state(
            &mut peer,
            Event::BGPOpen(collision_id, open_with_id(remote_id)),
        )
        .0;
        assert_eq!(peer.state, State::OpenSent, "held, our dial may yet speak");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);

        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(collision_id));
        assert_eq!(peer.primary_role, Some(Role::Passive));
        assert!(peer.collision.is_none());
        assert_eq!(peer.remote_id, remote_id, "the held OPEN is processed");
        assert_eq!(notifications_on(&mut primary_rx), vec![HOLD_TIMER_EXPIRED]);
        assert_eq!(
            types_on(&mut parked_rx),
            vec![BgpType::Keepalive as u8],
            "the OPEN is answered, and nothing else is said on that conn",
        );
        // The hold timer the OPEN negotiated, not the one that expired.
        assert_eq!(
            peer.timer.hold_timer.as_ref().map(Timer::duration_sec),
            Some(u64::from(peer.param.hold_time)),
        );
        assert!(peer.timer.keepalive.is_some());
        // The remote's KEEPALIVE, which is still to come, completes it.
        peer.state = next;
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id));
        assert_eq!(next, State::Established);
    }

    /// The remote, in OpenConfirm on its own dial, has sent its
    /// KEEPALIVE there as well, and that one is held with the OPEN: the
    /// handshake is complete the moment the session goes over.
    #[tokio::test]
    async fn a_silent_primary_leaves_an_established_session_to_a_parked_conn_in_open_confirm() {
        let (mut peer, _primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(1);
        let open = open_with_id(Ipv4Addr::new(1, 1, 1, 1));
        peer.state = fsm_next_state(&mut peer, Event::BGPOpen(collision_id, open)).0;
        peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id)).0;
        assert_eq!(peer.state, State::OpenSent);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);

        assert_eq!(next, State::Established);
        assert_eq!(peer.primary_conn_id, Some(collision_id));
        assert_eq!(notifications_on(&mut primary_rx), vec![HOLD_TIMER_EXPIRED]);
        assert_eq!(types_on(&mut parked_rx), vec![BgpType::Keepalive as u8]);
    }

    /// A parked conn that is silent too is no session to go on with:
    /// the expiry ends the wait as it does with nothing parked. Hold
    /// Timer Expired goes out on our dial, and Idle drops both conns.
    #[tokio::test]
    async fn a_silent_primary_and_a_silent_parked_conn_go_to_idle() {
        let (mut peer, primary_id, _collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(1);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);

        assert_eq!(next, State::Idle);
        assert_eq!(peer.primary_conn_id, Some(primary_id), "not promoted");
        assert_eq!(notifications_on(&mut primary_rx), vec![HOLD_TIMER_EXPIRED]);
        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(peer.collision.is_none());
        assert!(peer.primary_conn_id.is_none());
        assert!(types_on(&mut parked_rx).is_empty());
    }

    /// An expiry queued by the timer of an earlier connection finds a
    /// timer with time left, and ends nothing: not the wait, and not
    /// the primary in favour of a parked conn that sent its OPEN.
    #[tokio::test]
    async fn a_stale_expiry_does_not_hand_the_session_to_the_parked_conn() {
        let (mut peer, primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);
        let open = open_with_id(Ipv4Addr::new(1, 1, 1, 1));
        peer.state = fsm_next_state(&mut peer, Event::BGPOpen(collision_id, open)).0;

        let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);

        assert_eq!(next, State::OpenSent);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(peer.collision.as_ref().unwrap().open.is_some());
        assert!(types_on(&mut primary_rx).is_empty());
        assert!(types_on(&mut parked_rx).is_empty());
    }

    const COLLISION_RESOLUTION: (u8, u8) = (6, 7);

    /// The remote's OPEN on the parked conn, which loses §6.8 to our
    /// dial: the remote's identifier is the lower one.
    fn hold_open(peer: &mut Peer, collision_id: ConnId) {
        let open = open_with_id(Ipv4Addr::new(1, 1, 1, 1));
        peer.state = fsm_next_state(peer, Event::BGPOpen(collision_id, open)).0;
    }

    fn held_open_time() -> std::time::Duration {
        std::time::Duration::from_secs(timer::HELD_OPEN_TIME)
    }

    /// The remote's OPEN on the parked conn is held for the sake of our
    /// dial, which §6.8 would keep and which has not spoken. From then
    /// on our dial has the held-OPEN time to deliver its own: the timer
    /// of the parked conn counts it, and the peer notes whose time it is.
    #[tokio::test]
    async fn a_held_open_gives_the_primary_the_held_open_time() {
        let (mut peer, primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);

        hold_open(&mut peer, collision_id);

        assert_eq!(peer.state, State::OpenSent);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        let collision = peer.collision.as_ref().unwrap();
        assert!(collision.open.is_some());
        let left = collision.hold_timer.remaining();
        assert!(left <= held_open_time(), "{left:?}");
        assert!(
            left > held_open_time() - std::time::Duration::from_secs(1),
            "{left:?}"
        );
        assert_eq!(peer.held_open_since.map(|(id, _)| id), Some(primary_id));
        assert!(types_on(&mut primary_rx).is_empty());
        assert!(types_on(&mut parked_rx).is_empty());

        // Idle forgets it with the conns.
        peer.state = State::Idle;
        timer::update_timers(&mut peer);
        assert!(peer.held_open_since.is_none());
    }

    /// The time is over and our dial has still said nothing. The remote
    /// is alive, on the conn it opened. Our dial is closed, with the
    /// Cease that closes the conn a collision does not keep, and the
    /// session goes on over the parked conn, whose OPEN is answered now.
    ///
    /// This wait used to last until the hold timer of OpenSent: four
    /// minutes, in which the remote, unanswered in OpenConfirm, gave its
    /// conn up at its own hold time and dialed again.
    #[tokio::test]
    async fn a_primary_silent_for_the_held_open_time_leaves_the_session_to_the_parked_conn() {
        let (mut peer, _primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);
        hold_open(&mut peer, collision_id);

        let (next, _) = fsm_next_state(&mut peer, Event::HeldOpenTimerExpires(collision_id));

        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(collision_id));
        assert_eq!(peer.primary_role, Some(Role::Passive));
        assert!(peer.collision.is_none());
        assert_eq!(peer.remote_id, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(
            notifications_on(&mut primary_rx),
            vec![COLLISION_RESOLUTION]
        );
        assert_eq!(types_on(&mut parked_rx), vec![BgpType::Keepalive as u8]);
        assert_eq!(
            peer.timer.hold_timer.as_ref().map(Timer::duration_sec),
            Some(u64::from(peer.param.hold_time)),
            "the hold timer the OPEN negotiated",
        );
        peer.state = next;
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id));
        assert_eq!(next, State::Established);
    }

    /// The remote's KEEPALIVE came on the parked conn as well and is
    /// held with the OPEN: the handshake is complete the moment the
    /// session goes over.
    #[tokio::test]
    async fn the_held_open_time_completes_a_handshake_whose_keepalive_is_held() {
        let (mut peer, _primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);
        hold_open(&mut peer, collision_id);
        peer.state = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id)).0;
        assert_eq!(peer.state, State::OpenSent);

        let (next, _) = fsm_next_state(&mut peer, Event::HeldOpenTimerExpires(collision_id));

        assert_eq!(next, State::Established);
        assert_eq!(peer.primary_conn_id, Some(collision_id));
        assert_eq!(
            notifications_on(&mut primary_rx),
            vec![COLLISION_RESOLUTION]
        );
        assert_eq!(types_on(&mut parked_rx), vec![BgpType::Keepalive as u8]);
    }

    /// The expiry names the parked conn its OPEN was held on, and ends
    /// the wait only while there is one: a conn parked in its place, a
    /// parked conn that has sent no OPEN, and a primary that has spoken
    /// in the meantime are left as they are.
    #[tokio::test]
    async fn a_held_open_expiry_with_nothing_to_end_is_ignored() {
        // Another conn is parked now, its OPEN held as well.
        let (mut peer, primary_id, collision_id, mut primary_rx, _parked_rx) =
            silent_primary_with_parked_conn(60_000);
        hold_open(&mut peer, collision_id);
        let earlier_id = peer.alloc_conn_id();

        let (next, _) = fsm_next_state(&mut peer, Event::HeldOpenTimerExpires(earlier_id));

        assert_eq!(next, State::OpenSent);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(peer.collision.as_ref().unwrap().open.is_some());
        assert!(types_on(&mut primary_rx).is_empty());

        // The parked conn has sent no OPEN: nothing is held.
        let (mut peer, primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);

        let (next, _) = fsm_next_state(&mut peer, Event::HeldOpenTimerExpires(collision_id));

        assert_eq!(next, State::OpenSent);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(peer.collision.is_some());
        assert!(types_on(&mut primary_rx).is_empty());
        assert!(types_on(&mut parked_rx).is_empty());

        // The primary is past OpenSent with an OPEN still held beside it.
        let (mut peer, primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);
        hold_open(&mut peer, collision_id);
        peer.state = State::OpenConfirm;

        let (next, _) = fsm_next_state(&mut peer, Event::HeldOpenTimerExpires(collision_id));

        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(peer.collision.as_ref().unwrap().open.is_some());
        assert!(types_on(&mut primary_rx).is_empty());
        assert!(types_on(&mut parked_rx).is_empty());
    }

    /// The primary's OPEN comes within the time: it resolves the
    /// collision as before, and the expiry that follows finds nothing
    /// parked.
    #[tokio::test]
    async fn a_primary_that_speaks_within_the_held_open_time_keeps_the_session() {
        let (mut peer, primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);
        hold_open(&mut peer, collision_id);

        let open = open_with_id(Ipv4Addr::new(1, 1, 1, 1));
        peer.state = fsm_next_state(&mut peer, Event::BGPOpen(primary_id, open)).0;
        assert_eq!(peer.state, State::OpenConfirm);
        assert!(peer.collision.is_none());
        assert_eq!(notifications_on(&mut parked_rx), vec![COLLISION_RESOLUTION]);

        let (next, _) = fsm_next_state(&mut peer, Event::HeldOpenTimerExpires(collision_id));

        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert!(notifications_on(&mut primary_rx).is_empty());
    }

    /// The time is the primary's and starts with the first OPEN held
    /// for it. A remote gives its conn up when its hold timer finds its
    /// OPEN unanswered, and dials again: the OPEN on that next conn is
    /// held for what is left, not for the whole time once more. With a
    /// hold time below the held-OPEN time, a time started over for each
    /// conn would never run out.
    #[tokio::test]
    async fn a_later_held_open_does_not_start_the_time_over() {
        let (mut peer, primary_id, collision_id, _primary_rx, _parked_rx) =
            silent_primary_with_parked_conn(60_000);
        let spent = std::time::Duration::from_secs(4);
        let since = Instant::now().checked_sub(spent).unwrap();
        peer.held_open_since = Some((primary_id, since));

        hold_open(&mut peer, collision_id);

        assert_eq!(peer.state, State::OpenSent);
        assert_eq!(peer.held_open_since, Some((primary_id, since)));
        let left = peer.collision.as_ref().unwrap().hold_timer.remaining();
        assert!(left <= held_open_time() - spent, "{left:?}");
        assert!(
            left > held_open_time() - spent - std::time::Duration::from_secs(1),
            "{left:?}"
        );
    }

    /// The primary had its time while an earlier conn of the remote was
    /// parked, and the remote gave that one up. Its next OPEN is not
    /// held: our dial is closed and the session goes on over the conn
    /// that OPEN came on, at once.
    #[tokio::test]
    async fn a_primary_that_had_its_time_gives_way_to_the_next_open() {
        let (mut peer, primary_id, collision_id, mut primary_rx, mut parked_rx) =
            silent_primary_with_parked_conn(60_000);
        let since = Instant::now().checked_sub(held_open_time()).unwrap();
        peer.held_open_since = Some((primary_id, since));

        let open = open_with_id(Ipv4Addr::new(1, 1, 1, 1));
        let (next, _) = fsm_next_state(&mut peer, Event::BGPOpen(collision_id, open));

        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.primary_conn_id, Some(collision_id));
        assert_eq!(peer.primary_role, Some(Role::Passive));
        assert!(peer.collision.is_none());
        assert_eq!(peer.remote_id, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(
            notifications_on(&mut primary_rx),
            vec![COLLISION_RESOLUTION]
        );
        assert_eq!(types_on(&mut parked_rx), vec![BgpType::Keepalive as u8]);
        assert_eq!(
            peer.timer.hold_timer.as_ref().map(Timer::duration_sec),
            Some(u64::from(peer.param.hold_time)),
        );
        peer.state = next;
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(collision_id));
        assert_eq!(next, State::Established);
    }

    /// The time belongs to the conn it was started for. One noted for a
    /// primary that is gone says nothing about the conn in the slot
    /// now, which gets the whole time.
    #[tokio::test]
    async fn the_time_of_an_earlier_primary_is_not_this_ones() {
        let (mut peer, primary_id, collision_id, mut primary_rx, _parked_rx) =
            silent_primary_with_parked_conn(60_000);
        let earlier_primary = peer.alloc_conn_id();
        let since = Instant::now().checked_sub(held_open_time()).unwrap();
        peer.held_open_since = Some((earlier_primary, since));

        hold_open(&mut peer, collision_id);

        assert_eq!(peer.state, State::OpenSent, "held, not taken over");
        assert_eq!(peer.primary_conn_id, Some(primary_id));
        assert_eq!(peer.held_open_since.map(|(id, _)| id), Some(primary_id));
        let left = peer.collision.as_ref().unwrap().hold_timer.remaining();
        assert!(
            left > held_open_time() - std::time::Duration::from_secs(1),
            "{left:?}"
        );
        assert!(types_on(&mut primary_rx).is_empty());
    }

    /// A conn the remote opens while our dial is in OpenSent is parked,
    /// with the hold timer of OpenSent: our OPEN goes out on it too.
    #[tokio::test]
    async fn an_accepted_conn_is_parked_with_the_open_sent_hold_timer() {
        let mut peers = PeerMap::default();
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        let (mut peer, _primary_id, _collision_id) = peer_with_collision();
        peer.collision = None;
        peer.address = addr;
        peers.insert(addr, peer);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _remote = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (stream, _) = listener.accept().await.unwrap();

        assert!(handle_peer_connection(&mut peers, addr, None, stream).is_none());

        let peer = peers.get(&addr).unwrap();
        let collision = peer.collision.as_ref().expect("parked");
        assert_eq!(
            collision.hold_timer.duration_sec(),
            timer::OPEN_SENT_HOLD_TIME
        );
    }

    /// The timer of a parked conn fires after four minutes, names that
    /// conn, and rides the normal lane: the OPEN it waits for arrives
    /// there, and an expiry on the priority lane could overtake one
    /// already queued. Here the parked conn is our own dial, completed
    /// after the remote's was taken.
    #[tokio::test(start_paused = true)]
    async fn the_hold_timer_of_a_parked_conn_fires_for_that_conn_on_the_normal_lane() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (tx, mut rx) = mpsc::channel::<Message>(64);
        let (ptx, mut prx) = mpsc::channel::<Message>(64);
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.ptx = ptx;
        let primary_id = peer.alloc_conn_id();
        let (packet_tx, _packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        peer.packet_tx = Some(packet_tx);
        peer.primary_role = Some(Role::Passive);
        peer.primary_conn_id = Some(primary_id);
        peer.state = State::OpenSent;

        let (next, _) = fsm_next_state(&mut peer, Event::Connected(stream));
        assert_eq!(next, State::OpenSent);
        let parked_id = peer.collision.as_ref().expect("parked").conn_id;
        assert_ne!(parked_id, primary_id);

        let before = std::time::Duration::from_secs(timer::OPEN_SENT_HOLD_TIME - 1);
        assert!(
            tokio::time::timeout(before, rx.recv()).await.is_err(),
            "not before four minutes"
        );
        let fired = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await;
        assert!(
            matches!(
                fired,
                Ok(Some(Message::Event(_, Event::CollisionHoldTimerExpires(id)))) if id == parked_id
            ),
            "{fired:?}"
        );
        assert!(prx.try_recv().is_err());
        drop(listener);
    }
}

#[cfg(test)]
mod fsm_start_with_connection_tests {
    use super::*;

    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// A peer whose dial failed sits in Active on the redial pacer, and
    /// takes the connection its neighbor opens. The pacer is still
    /// running (an accepted connection runs no `update_timers`), and
    /// its start event arrives in OpenSent. It must do nothing: the
    /// peer went back to Connect and dialed again, the accepted
    /// connection still attached and the OPEN on it never answered.
    #[tokio::test]
    async fn the_redial_pacer_does_not_dial_over_an_accepted_connection() {
        let mut peers = PeerMap::default();
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        let mut peer = test_peer(false);
        peer.address = addr;
        peer.state = State::Active;
        peer.timer.connect_retry = Some(timer::start_dial_retry_timer(&peer));
        peers.insert(addr, peer);
        let (stream, _remote) = tcp_pair().await;

        assert!(handle_peer_connection(&mut peers, addr, None, stream).is_none());
        let peer = peers.get_mut(&addr).unwrap();
        assert_eq!(peer.state, State::OpenSent);
        assert!(peer.timer.connect_retry.is_some(), "the pacer still runs");
        let accepted = peer.primary_conn_id;

        let (next, _) = fsm_next_state(peer, Event::Start);

        assert_eq!(next, State::OpenSent);
        assert!(peer.task.connect.is_none(), "no dial");
        assert_eq!(peer.primary_conn_id, accepted);

        // The neighbor's OPEN then completes the handshake on it.
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let open = OpenPacket::new(
            header,
            65002,
            180,
            &Ipv4Addr::new(2, 2, 2, 2),
            BgpCap::default(),
        );
        let (next, _) = fsm_next_state(peer, Event::BGPOpen(accepted.unwrap(), open));
        assert_eq!(next, State::OpenConfirm);
    }

    /// A neighbor that connects in and never sends its OPEN. The start
    /// event of the pacer leaves the hold timer of OpenSent running,
    /// and the wait ends when that timer does: the two changes need
    /// each other. With the start event obeyed, the dial dropped the
    /// timer and left the connection attached; with it ignored and no
    /// timer, nothing would take the peer out of OpenSent.
    #[tokio::test]
    async fn a_silent_accepted_connection_ends_at_the_hold_timer() {
        let mut peers = PeerMap::default();
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        let mut peer = test_peer(false);
        peer.address = addr;
        peer.state = State::Active;
        peer.timer.connect_retry = Some(timer::start_dial_retry_timer(&peer));
        peers.insert(addr, peer);
        let (stream, _silent) = tcp_pair().await;
        assert!(handle_peer_connection(&mut peers, addr, None, stream).is_none());
        let peer = peers.get_mut(&addr).unwrap();

        let (next, _) = fsm_next_state(peer, Event::Start);

        assert_eq!(next, State::OpenSent);
        let hold_timer = peer.timer.hold_timer.as_ref().expect("still running");
        assert_eq!(hold_timer.duration_sec(), timer::OPEN_SENT_HOLD_TIME);

        // Four minutes pass.
        peer.timer.hold_timer = Some(timer::start_hold_timer_ms(peer, 1));
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let (next, _) = fsm_next_state(peer, Event::HoldTimerExpires);
        assert_eq!(next, State::Idle);
    }

    /// The same for a start event that was queued while the peer was
    /// parked and is handled after its session came up: it used to end
    /// an Established session by dialing over it.
    #[tokio::test]
    async fn a_start_event_does_not_touch_a_connected_peer() {
        for state in [State::OpenSent, State::OpenConfirm, State::Established] {
            let mut peer = test_peer(false);
            peer.state = state;

            let (next, _) = fsm_next_state(&mut peer, Event::Start);

            assert_eq!(next, state);
            assert!(peer.task.connect.is_none(), "no dial in {state:?}");
            assert!(peer.timer.connect_retry.is_none());
        }
    }

    /// A parked peer still starts: in Connect the event is the
    /// ConnectRetryTimer replacing a dial that hangs.
    #[tokio::test]
    async fn a_start_event_still_dials_a_parked_peer() {
        for state in [State::Idle, State::Connect, State::Active] {
            let mut peer = test_peer(false);
            peer.state = state;

            let (next, _) = fsm_next_state(&mut peer, Event::Start);

            assert_eq!(next, State::Connect, "from {state:?}");
            assert!(peer.task.connect.is_some());
        }
    }
}

#[cfg(test)]
mod fsm_removed_slot_tests {
    use super::*;
    use std::net::IpAddr;

    /// A queued event whose peer was removed in the meantime (config
    /// delete of the neighbor, interface-neighbor delete, or the
    /// dynamic-peer reaper) must be dropped by `fsm()` — the old
    /// `unwrap` panicked and took the whole daemon down with it.
    #[tokio::test]
    async fn event_on_removed_peer_slot_is_dropped() {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let addr: IpAddr = "10.0.0.2".parse().unwrap();
        let peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            addr,
            None,
            tx.clone(),
            crate::context::ProtoContext::default_table_no_rib(),
        );
        let mut peers = PeerMap::new();
        peers.insert(addr, peer);
        let ident = peers.get(&addr).unwrap().ident;
        peers.remove(&addr);

        let router_id = Ipv4Addr::new(10, 0, 0, 1);
        let ctx = crate::context::ProtoContext::default_table_no_rib();
        let mut local_rib = LocalRib::default();
        let mut shard = crate::bgp::shard::BgpShard::default();
        let mut attr_store = BgpAttrStore::default();
        let mut update_groups = crate::bgp::update_group::empty_map();
        let interface_addrs = crate::bgp::interface_addrs::InterfaceAddrs::default();
        let mut top = BgpTop {
            router_id: &router_id,
            srv6_ipv6_export: None,
            local_rib: &mut local_rib,
            shard: &mut shard,
            tx: &tx,
            rib_client: &ctx.rib,
            attr_store: &mut attr_store,
            update_groups: &mut update_groups,
            interface_addrs: &interface_addrs,
            vrf_export: None,
            color_policy: None,
            flex_algo_routes: None,
            flex_algo_srv6_routes: None,
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: false,
        };

        // Timer and teardown events are exactly what stays queued
        // across a neighbor delete. Each must be a silent no-op.
        fsm(
            &mut top,
            &mut peers,
            ident,
            Event::ConnRetryTimerExpires,
            None,
        );
        fsm(&mut top, &mut peers, ident, Event::Stop, None);
        assert!(peers.get_by_idx(ident).is_none());
    }
}

#[cfg(test)]
mod cap_map_open_tests {
    use super::*;

    const V4: AfiSafi = AfiSafi {
        afi: Afi::Ip,
        safi: Safi::Unicast,
    };
    const EVPN: AfiSafi = AfiSafi {
        afi: Afi::L2vpn,
        safi: Safi::Evpn,
    };

    /// Peer in OpenSent configured for `families`.
    fn opensent_peer(families: &[AfiSafi]) -> Peer {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        for f in families {
            peer.config.mp.set(*f, true);
        }
        peer.state = State::OpenSent;
        peer
    }

    /// The neighbor's OPEN carrying the Multiprotocol capability for `families`.
    fn open_packet(families: &[AfiSafi]) -> OpenPacket {
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let mut bgp_cap = BgpCap::default();
        for f in families {
            bgp_cap
                .mp
                .insert(*f, CapMultiProtocol::new(&f.afi, &f.safi));
        }
        OpenPacket::new(header, 65002, 180, &Ipv4Addr::new(2, 2, 2, 2), bgp_cap)
    }

    /// An attempt that exchanges OPENs with IPv4 unicast and ends before
    /// Established leaves no `cap_map` bit behind: after IPv4 unicast is
    /// disabled on both ends, the next session is EVPN only.
    #[tokio::test]
    async fn a_failed_attempt_does_not_leave_its_families_behind() {
        let mut peer = opensent_peer(&[V4, EVPN]);
        let _ = build_open_packet(&mut peer);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(&[V4, EVPN]));
        assert_eq!(next, State::OpenConfirm);
        assert!(peer.is_afi_safi(Afi::Ip, Safi::Unicast));

        // The attempt ends before Established (no route_clean), and IPv4
        // unicast is disabled on both ends before the next one.
        peer.state = State::OpenSent;
        peer.config.mp.remove(&V4);
        let _ = build_open_packet(&mut peer);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(&[EVPN]));
        assert_eq!(next, State::OpenConfirm);

        let v4 = peer
            .cap_map
            .get(&CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast))
            .unwrap();
        assert!(!v4.send, "our current OPEN does not carry IPv4 unicast");
        assert!(!v4.recv, "nor does the neighbor's");
        assert!(!peer.is_afi_safi(Afi::Ip, Safi::Unicast));
        assert!(peer.is_afi_safi(Afi::L2vpn, Safi::Evpn));
    }

    /// A neighbor whose OPEN carries no Multiprotocol capability is taken
    /// to support the families FRR assumes, so the ones we enabled are
    /// carried in both directions. VPNv4 is not on that list.
    #[tokio::test]
    async fn an_open_without_multiprotocol_capability_carries_the_enabled_families() {
        let vpnv4 = AfiSafi::new(Afi::Ip, Safi::MplsVpn);
        let mut peer = opensent_peer(&[V4, EVPN, vpnv4]);
        let _ = build_open_packet(&mut peer);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(&[]));
        assert_eq!(next, State::OpenConfirm);

        assert!(peer.is_afi_safi(Afi::Ip, Safi::Unicast));
        assert!(peer.is_afi_safi(Afi::L2vpn, Safi::Evpn));
        assert!(!peer.is_afi_safi(Afi::Ip, Safi::MplsVpn), "not assumed");
        assert!(
            !peer.is_afi_safi(Afi::Ip6, Safi::Unicast),
            "assumed, but not enabled on our side"
        );
        let v4 = peer
            .cap_map
            .get(&CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast))
            .unwrap();
        assert!(!v4.recv, "`recv` stays what was on the wire");
        assert_eq!(
            v4.desc(),
            "advertised, taken as supported (no Multiprotocol capability received)"
        );
    }

    /// One Multiprotocol capability, for any family, means the neighbor
    /// negotiates: a family it left out is not carried.
    #[tokio::test]
    async fn an_open_with_a_multiprotocol_capability_is_not_assumed_to_have_more() {
        let mut peer = opensent_peer(&[V4, EVPN]);
        let _ = build_open_packet(&mut peer);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(&[EVPN]));
        assert_eq!(next, State::OpenConfirm);

        assert!(!peer.is_afi_safi(Afi::Ip, Safi::Unicast));
        assert!(peer.is_afi_safi(Afi::L2vpn, Safi::Evpn));
    }

    /// ADD-PATH and extended message are negotiated per OPEN, as the
    /// families are: an attempt that negotiated them and ended before
    /// Established does not hand them to a session whose OPEN has neither.
    #[tokio::test]
    async fn a_failed_attempt_does_not_leave_addpath_or_extended_message_behind() {
        let both = AddPathValue {
            afi: Afi::Ip,
            safi: Safi::Unicast,
            send_receive: AddPathSendReceive::SendReceive,
        };
        let mut peer = opensent_peer(&[V4]);
        peer.config.extended_message = true;
        peer.config.addpath.insert(V4, both.clone());
        let _ = build_open_packet(&mut peer);

        let mut open = open_packet(&[V4]);
        open.bgp_cap.extended = Some(CapExtended::default());
        open.bgp_cap.addpath.insert(V4, both);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open);
        assert_eq!(next, State::OpenConfirm);
        assert!(peer.opt.is_add_path_recv(Afi::Ip, Safi::Unicast));
        assert!(peer.opt.is_add_path_send(Afi::Ip, Safi::Unicast));
        assert!(peer.opt.extended_message);

        // The attempt ends before Established (no route_clean), and the
        // neighbor's next OPEN carries neither capability.
        peer.state = State::OpenSent;
        let _ = build_open_packet(&mut peer);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(&[V4]));
        assert_eq!(next, State::OpenConfirm);
        assert!(!peer.opt.is_add_path_recv(Afi::Ip, Safi::Unicast));
        assert!(!peer.opt.is_add_path_send(Afi::Ip, Safi::Unicast));
        assert!(!peer.opt.extended_message);
    }

    /// A new connection's reader starts with nothing negotiated, whatever
    /// an earlier attempt left in `peer.opt`. What comes from
    /// configuration, our 4-octet AS half and the session type, is kept.
    #[tokio::test]
    async fn a_new_reader_starts_with_nothing_negotiated() {
        let mut peer = opensent_peer(&[V4]);
        peer.opt.extended_message = true;
        peer.opt.as4.recv = true;
        peer.opt.add_path.insert(
            V4,
            Direct {
                send: true,
                recv: true,
            },
        );

        let opt = reader_parse_option(&peer);
        assert!(opt.add_path.is_empty());
        assert!(!opt.extended_message);
        assert!(!opt.as4.recv);
        assert_eq!(opt.as4.send, peer.config.four_octet);
        let session_type: BgpPeerType = peer.peer_type.into();
        assert_eq!(opt.peer_type, session_type);
    }

    /// The assumption belongs to the OPEN it was made for: an attempt that
    /// ends before Established does not pass it to the next one.
    #[tokio::test]
    async fn the_assumption_does_not_outlive_its_open() {
        let mut peer = opensent_peer(&[V4, EVPN]);
        let _ = build_open_packet(&mut peer);
        let _ = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(&[]));
        assert!(peer.is_afi_safi(Afi::Ip, Safi::Unicast));

        peer.state = State::OpenSent;
        let _ = build_open_packet(&mut peer);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(&[EVPN]));
        assert_eq!(next, State::OpenConfirm);
        assert!(!peer.is_afi_safi(Afi::Ip, Safi::Unicast));
    }
}

#[cfg(test)]
mod as4_negotiation_tests {
    use super::*;

    /// Peer in OpenSent with a parked event channel, ready to receive
    /// an OPEN. `remote_as` is what the operator configured.
    fn opensent_peer(remote_as: u32) -> Peer {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            remote_as,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.state = State::OpenSent;
        peer
    }

    fn open_packet(my_as: u16, as4_cap: Option<u32>) -> OpenPacket {
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let mut bgp_cap = BgpCap::default();
        if let Some(asn) = as4_cap {
            bgp_cap.as4 = Some(CapAs4::new(asn));
        }
        OpenPacket::new(header, my_as, 180, &Ipv4Addr::new(2, 2, 2, 2), bgp_cap)
    }

    /// Review finding #2 regression: a 4-byte-ASN neighbor announces
    /// itself with AS_TRANS in My-AS and the real ASN in the 4-octet AS
    /// capability (RFC 6793 §4.1). The old code re-compared the raw
    /// 2-octet field against `remote_as` and sent the session to Idle
    /// on every attempt — such a peer could never establish.
    #[tokio::test]
    async fn four_byte_asn_peer_establishes_via_as_trans() {
        let mut peer = opensent_peer(4_200_000_000);
        // Build (and discard) our own OPEN so cap_send / opt.as4.send
        // record what we advertised, as they would on a live session.
        let _ = build_open_packet(&mut peer);

        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_packet(AS_TRANS, Some(4_200_000_000)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.snmp.connection.remote_as, Some(AS_TRANS));
        assert_eq!(peer.snmp.connection.resolved_as, Some(4_200_000_000));
        assert!(peer.as4, "both sides advertised the capability");
        assert!(peer.opt.is_as4());
    }

    /// RFC 6793 §4.2 consistency: a My-AS field that is neither
    /// AS_TRANS nor the capability value is a Bad Peer AS.
    #[tokio::test]
    async fn my_as_disagreeing_with_as4_cap_is_rejected() {
        let mut peer = opensent_peer(4_200_000_000);
        let _ = build_open_packet(&mut peer);

        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_packet(65009, Some(4_200_000_000)),
        );
        assert_eq!(next, State::Idle);
    }

    /// AS_TRANS itself is not a real AS: a capability naming it leaves
    /// the peer's AS unknowable and must be rejected.
    #[tokio::test]
    async fn as_trans_in_capability_is_rejected() {
        let mut peer = opensent_peer(u32::from(AS_TRANS));
        let _ = build_open_packet(&mut peer);

        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_packet(AS_TRANS, Some(u32::from(AS_TRANS))),
        );
        assert_eq!(next, State::Idle);
    }

    /// A 2-byte peer that advertised no 4-octet AS capability leaves
    /// the session OLD: it still establishes, with `as4` off, so every
    /// UPDATE both ways uses the 2-octet encoding.
    #[tokio::test]
    async fn peer_without_as4_cap_negotiates_old_session() {
        let mut peer = opensent_peer(65002);
        let _ = build_open_packet(&mut peer);

        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(65002, None));
        assert_eq!(next, State::OpenConfirm);
        assert!(!peer.as4, "one-sided capability is not a negotiation");
        assert!(peer.opt.as4.send && !peer.opt.as4.recv);
    }

    /// `remote-as external` (an interface-neighbor): the placeholder AS 0
    /// does not stop the dial, and an OPEN from any AS but ours is
    /// accepted and becomes the peer's AS.
    #[tokio::test]
    async fn remote_as_external_accepts_another_as_and_learns_it() {
        let mut peer = opensent_peer(0);
        peer.config.remote_as_external = true;
        assert!(peer.is_dialable(), "AS 0 is a placeholder, not a gate");
        let _ = build_open_packet(&mut peer);

        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(65002, None));
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.remote_as, 65002, "the OPEN supplies the AS");
    }

    /// An eBGP session with our own AS is a configuration error: Bad
    /// Peer AS, and the placeholder stays.
    #[tokio::test]
    async fn remote_as_external_rejects_our_own_as() {
        let mut peer = opensent_peer(0);
        peer.config.remote_as_external = true;
        let _ = build_open_packet(&mut peer);

        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(65001, None));
        assert_eq!(next, State::Idle);
        assert_eq!(peer.remote_as, 0);
    }

    /// Every session judges the OPEN against our AS, not the one the
    /// last session learned: a neighbor re-cabled to another AS comes
    /// up, and a 4-octet AS is learned from the capability.
    #[tokio::test]
    async fn remote_as_external_relearns_the_as_on_every_session() {
        let mut peer = opensent_peer(0);
        peer.config.remote_as_external = true;
        let _ = build_open_packet(&mut peer);
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_packet(65002, None));
        assert_eq!(next, State::OpenConfirm);

        peer.state = State::OpenSent;
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_packet(AS_TRANS, Some(4_200_000_000)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.remote_as, 4_200_000_000);
    }

    /// Without `external`, AS 0 still means "not resolved yet": the peer
    /// does not dial.
    #[tokio::test]
    async fn an_unresolved_remote_as_is_not_dialable() {
        let peer = opensent_peer(0);
        assert!(!peer.is_dialable());
    }

    /// `enabled false`: a fully resolved peer is not dialed, `start` arms
    /// nothing, and a start event that was already queued leaves it in
    /// Idle. Turning it back on makes it dialable again.
    #[tokio::test]
    async fn a_shut_down_peer_is_not_dialed() {
        let mut peer = opensent_peer(65002);
        assert!(peer.is_dialable());

        peer.config.shutdown = true;
        assert!(!peer.is_dialable());
        peer.state = State::Idle;
        peer.active = false;
        peer.timer.idle_hold_timer = None;
        peer.start();
        assert!(!peer.active, "start must not arm a shut down peer");
        assert!(peer.timer.idle_hold_timer.is_none());
        assert_eq!(fsm_start(&mut peer), State::Idle);

        peer.config.shutdown = false;
        assert!(peer.is_dialable());
        peer.start();
        assert!(peer.active);
        assert!(peer.timer.idle_hold_timer.is_some());
    }

    /// A peer whose VRF is gone rests as a shut down one does: not
    /// dialed, not armed by `start`, and left in Idle by a start event
    /// that was already queued.
    #[tokio::test]
    async fn a_peer_of_a_vrf_that_is_gone_is_not_dialed() {
        let mut peer = opensent_peer(65002);
        assert!(peer.is_dialable());

        peer.no_vrf = true;
        assert!(!peer.is_dialable());
        peer.state = State::Idle;
        peer.active = false;
        peer.timer.idle_hold_timer = None;
        peer.start();
        assert!(!peer.active, "start must not arm it");
        assert!(peer.timer.idle_hold_timer.is_none());
        assert_eq!(fsm_start(&mut peer), State::Idle);
        assert!(peer.task.connect.is_none(), "no dial");
    }

    /// The tasks that hold a socket are handed over, all of them, and
    /// the peer keeps none: the dial, the session's reader and writer,
    /// the parked collision connection's.
    #[tokio::test]
    async fn the_tasks_that_hold_a_socket_are_taken_out_of_a_peer() {
        let mut peer = opensent_peer(65002);
        assert!(peer.take_conn_tasks().is_empty(), "it has none yet");

        peer.task.connect = Some(Task::spawn(async {}));
        peer.task.reader = Some(Task::spawn(async {}));
        peer.task.writer = Some(Task::spawn(async {}));
        assert_eq!(peer.take_conn_tasks().len(), 3);
        assert!(peer.task.connect.is_none());
        assert!(peer.task.reader.is_none());
        assert!(peer.task.writer.is_none());
        assert!(peer.take_conn_tasks().is_empty());
    }

    /// The OPEN we send for a >65535 local AS: AS_TRANS in My-AS (the
    /// old code truncated with `as u16`) and the real ASN in the
    /// capability — forced even when `capability four-octet` is off.
    #[tokio::test]
    async fn open_for_four_byte_local_as_carries_as_trans() {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            4_200_000_001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.config.four_octet = false;

        let bytes = build_open_packet(&mut peer);
        let (_, open) = OpenPacket::parse_packet(&bytes).expect("our OPEN must parse");
        assert_eq!(open.asn, AS_TRANS, "My-AS carries the placeholder");
        let cap = open.bgp_cap.as4.expect("capability forced by 4-byte AS");
        assert_eq!(cap.asn, 4_200_000_001);
        assert!(peer.opt.as4.send);
    }
}

#[cfg(test)]
mod bad_bgp_identifier_tests {
    use super::*;

    /// eBGP peer (local 65001, remote 65002) in OpenSent on an
    /// active-role primary conn whose outbound channel the test keeps.
    fn opensent_peer() -> (Peer, mpsc::UnboundedReceiver<BytesMut>) {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        peer.packet_tx = Some(packet_tx);
        peer.primary_role = Some(Role::Active);
        peer.primary_conn_id = Some(peer.alloc_conn_id());
        peer.state = State::OpenSent;
        let _ = build_open_packet(&mut peer);
        (peer, packet_rx)
    }

    fn open_from(bgp_id: Ipv4Addr) -> OpenPacket {
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let bgp_cap = BgpCap {
            as4: Some(CapAs4::new(65002)),
            ..Default::default()
        };
        OpenPacket::new(header, 65002, 180, &bgp_id, bgp_cap)
    }

    /// (code, sub-code) of every NOTIFICATION queued on `rx`.
    fn notifications(rx: &mut mpsc::UnboundedReceiver<BytesMut>) -> Vec<(u8, u8)> {
        let mut out = Vec::new();
        while let Ok(bytes) = rx.try_recv() {
            if bytes.len() >= BGP_HEADER_LEN as usize + 2
                && bytes[18] == BgpType::Notification as u8
            {
                out.push((bytes[19], bytes[20]));
            }
        }
        out
    }

    const BAD_BGP_IDENTIFIER: (u8, u8) = (2, 3); // OPEN Message Error / Bad BGP Identifier

    /// RFC 6286 §2.2 (updating RFC 4271 §6.2): an OPEN whose BGP
    /// Identifier is zero is answered with NOTIFICATION OPEN Message
    /// Error / Bad BGP Identifier. Accepting it gave the peer's routes a
    /// router-id of 0.0.0.0 — which wins every lowest-identifier
    /// tie-break — and resolved connection collisions against a value
    /// no real speaker holds.
    #[tokio::test]
    async fn open_with_zero_bgp_identifier_is_refused() {
        let (mut peer, mut rx) = opensent_peer();
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_from(Ipv4Addr::UNSPECIFIED),
        );
        assert_eq!(next, State::Idle, "the session must not proceed");
        assert_eq!(notifications(&mut rx), vec![BAD_BGP_IDENTIFIER]);
    }

    /// Control: the same peer with a real identifier proceeds.
    #[tokio::test]
    async fn open_with_nonzero_bgp_identifier_proceeds() {
        let (mut peer, mut rx) = opensent_peer();
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_from(Ipv4Addr::new(2, 2, 2, 2)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.remote_id, Ipv4Addr::new(2, 2, 2, 2));
        assert!(notifications(&mut rx).is_empty());
    }

    /// On a parked §6.8 collision conn the zero-identifier OPEN costs
    /// only that conn, the same split the Bad Peer AS check makes: the
    /// collision is closed with Bad BGP Identifier and the primary is
    /// left in its state, untouched. (Before the check, the zero ID was
    /// fed into collision resolution as if it were a real identifier.)
    #[tokio::test]
    async fn zero_bgp_identifier_on_collision_conn_closes_only_that_conn() {
        let (mut peer, mut primary_rx) = opensent_peer();
        let (packet_tx, mut collision_rx) = mpsc::unbounded_channel::<BytesMut>();
        let conn_id = peer.alloc_conn_id();
        peer.collision = Some(CollisionConn {
            snmp: Default::default(),
            conn_id,
            packet_tx,
            reader: Task::spawn(async {}),
            writer: Task::spawn(async {}),
            role: Role::Passive,
            local_addr: None,
            remote_addr: None,
            open: None,
            hold_timer: Timer::once(timer::OPEN_SENT_HOLD_TIME, || async {}),
        });

        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Collision,
            open_from(Ipv4Addr::UNSPECIFIED),
        );
        assert_eq!(next, State::OpenSent, "the primary keeps its state");
        assert!(peer.collision.is_none(), "the collision conn is closed");
        assert!(peer.packet_tx.is_some(), "the primary conn is kept");
        assert_eq!(notifications(&mut collision_rx), vec![BAD_BGP_IDENTIFIER]);
        assert!(notifications(&mut primary_rx).is_empty());
    }
}

#[cfg(test)]
mod adv_timer_phantom_tests {
    use std::str::FromStr;

    use super::*;

    fn idle_peer() -> Peer {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65001,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.state = State::Idle;
        peer
    }

    /// Review finding #10 regression (defense layer): a VPN / EVPN
    /// advertise-debounce timer that fires while the session is down
    /// must not forge the peer into `Established`. The old handlers
    /// returned `State::Established` unconditionally, so a timer armed
    /// before a bounce promoted the Idle peer — membership enroll,
    /// route-sync into a null `packet_tx`, update-group attach — with
    /// no session behind it.
    #[tokio::test]
    async fn adv_timer_on_idle_peer_does_not_forge_established() {
        let mut peer = idle_peer();
        assert_eq!(fsm_adv_timer_vpnv4_expires(&mut peer), State::Idle);
        assert_eq!(fsm_adv_timer_vpnv6_expires(&mut peer), State::Idle);
        assert_eq!(fsm_adv_timer_evpn_expires(&mut peer), State::Idle);

        // And an Established peer keeps behaving exactly as before.
        peer.state = State::Established;
        assert_eq!(fsm_adv_timer_vpnv4_expires(&mut peer), State::Established);
        assert_eq!(fsm_adv_timer_vpnv6_expires(&mut peer), State::Established);
        assert_eq!(fsm_adv_timer_evpn_expires(&mut peer), State::Established);
    }

    /// The same forgery through the full FSM dispatch: the events carry
    /// no state gate and `fsm()` applies the returned state blindly, so
    /// this is the exact path the stale timer took.
    #[tokio::test]
    async fn adv_timer_event_through_fsm_keeps_idle_peer_idle() {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peers = PeerMap::new();
        peers.insert("10.0.0.2".parse().unwrap(), idle_peer());
        let ident = peers.get(&"10.0.0.2".parse().unwrap()).unwrap().ident;

        let router_id = Ipv4Addr::new(10, 0, 0, 1);
        let ctx = crate::context::ProtoContext::default_table_no_rib();
        let mut local_rib = LocalRib::default();
        let mut shard = crate::bgp::shard::BgpShard::default();
        let mut attr_store = BgpAttrStore::default();
        let mut update_groups = crate::bgp::update_group::empty_map();
        let interface_addrs = crate::bgp::interface_addrs::InterfaceAddrs::default();
        let mut top = BgpTop {
            router_id: &router_id,
            srv6_ipv6_export: None,
            local_rib: &mut local_rib,
            shard: &mut shard,
            tx: &tx,
            rib_client: &ctx.rib,
            attr_store: &mut attr_store,
            update_groups: &mut update_groups,
            interface_addrs: &interface_addrs,
            vrf_export: None,
            color_policy: None,
            flex_algo_routes: None,
            flex_algo_srv6_routes: None,
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: false,
        };

        fsm(
            &mut top,
            &mut peers,
            ident,
            Event::AdvTimerVpnv4Expires,
            None,
        );
        let peer = peers.get_by_idx(ident).unwrap();
        assert_eq!(
            peer.state,
            State::Idle,
            "a stale advertise timer must not promote an Idle peer"
        );
    }

    /// Root-cause layer: peer teardown must cancel the VPN advertise
    /// debounce timers (and drop the reverse maps) exactly like the
    /// EVPN teardown always did — an armed timer outliving the session
    /// is what delivered the forged event.
    #[tokio::test]
    async fn route_clean_cancels_vpn_advertise_timers() {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peers = PeerMap::new();
        let mut peer = idle_peer();
        peer.cache_vpnv4_timer = Some(timer::start_adv_timer_vpnv4(&peer));
        peer.cache_vpnv6_timer = Some(timer::start_adv_timer_vpnv6(&peer));
        peers.insert("10.0.0.2".parse().unwrap(), peer);
        let ident = peers.get(&"10.0.0.2".parse().unwrap()).unwrap().ident;

        let router_id = Ipv4Addr::new(10, 0, 0, 1);
        let ctx = crate::context::ProtoContext::default_table_no_rib();
        let mut local_rib = LocalRib::default();
        let mut shard = crate::bgp::shard::BgpShard::default();
        let mut attr_store = BgpAttrStore::default();
        let mut update_groups = crate::bgp::update_group::empty_map();
        let interface_addrs = crate::bgp::interface_addrs::InterfaceAddrs::default();
        let mut top = BgpTop {
            router_id: &router_id,
            srv6_ipv6_export: None,
            local_rib: &mut local_rib,
            shard: &mut shard,
            tx: &tx,
            rib_client: &ctx.rib,
            attr_store: &mut attr_store,
            update_groups: &mut update_groups,
            interface_addrs: &interface_addrs,
            vrf_export: None,
            color_policy: None,
            flex_algo_routes: None,
            flex_algo_srv6_routes: None,
            vrf_import: None,
            nexthop_cache: None,
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: false,
        };

        route_clean(ident, &mut top, &mut peers, None);

        let peer = peers.get_by_idx(ident).unwrap();
        assert!(
            peer.cache_vpnv4_timer.is_none(),
            "route_clean must cancel the VPNv4 advertise timer"
        );
        assert!(
            peer.cache_vpnv6_timer.is_none(),
            "route_clean must cancel the VPNv6 advertise timer"
        );
    }

    /// Past `maximum-prefix` a pic-retention peer keeps nothing, in any family:
    /// the session reset is a Hard Reset.
    #[tokio::test]
    async fn route_clean_retains_nothing_past_the_limit() {
        use bgp_packet::{Afi, Safi};

        for (exceeded, kept) in [(false, 1), (true, 0)] {
            let (tx, rx) = mpsc::channel::<Message>(64);
            Box::leak(Box::new(rx));
            let mut peers = PeerMap::new();
            let mut peer = idle_peer();
            peer.config.pic_retention = true;
            if exceeded {
                peer.max_prefix.overflow = Some(super::super::max_prefix::MaxPrefixExceeded {
                    afi_safi: AfiSafi::new(Afi::Ip, Safi::Unicast),
                    count: 2,
                    limit: 1,
                });
            }
            peers.insert("10.0.0.2".parse().unwrap(), peer);
            let ident = peers.get(&"10.0.0.2".parse().unwrap()).unwrap().ident;

            let router_id = Ipv4Addr::new(10, 0, 0, 1);
            let ctx = crate::context::ProtoContext::default_table_no_rib();
            let mut local_rib = super::super::route::LocalRib::default();
            let mut shard = crate::bgp::shard::BgpShard::default();
            let rd: bgp_packet::RouteDistinguisher = "65000:1".parse().unwrap();
            let prefix: ipnet::Ipv4Net = "10.9.0.0/24".parse().unwrap();
            let row = crate::bgp::route::BgpRib::new_arc(
                ident,
                Ipv4Addr::new(10, 0, 0, 2),
                crate::bgp::route::BgpRibType::IBGP,
                0,
                0,
                std::sync::Arc::new(Default::default()),
                None,
                None,
                false,
            );
            shard.update(Some(rd), prefix, row.clone());
            shard.adj_in_mut(ident).add(Some(rd), prefix, row);
            let mut attr_store = BgpAttrStore::default();
            let mut update_groups = crate::bgp::update_group::empty_map();
            let interface_addrs = crate::bgp::interface_addrs::InterfaceAddrs::default();
            let mut top = BgpTop {
                router_id: &router_id,
                srv6_ipv6_export: None,
                local_rib: &mut local_rib,
                shard: &mut shard,
                tx: &tx,
                rib_client: &ctx.rib,
                attr_store: &mut attr_store,
                update_groups: &mut update_groups,
                interface_addrs: &interface_addrs,
                vrf_export: None,
                color_policy: None,
                flex_algo_routes: None,
                flex_algo_srv6_routes: None,
                vrf_import: None,
                nexthop_cache: None,
                vrf_transport_v4: None,
                vrf_transport_v6: None,
                as_sets_withdraw: false,
            };
            route_clean(ident, &mut top, &mut peers, None);
            let retained: usize = shard.v4vpn.values().map(|t| t.3.get(ident)).sum();
            assert_eq!(retained, kept, "exceeded: {exceeded}");
        }
    }

    // ── adv-interval 0: immediate flush, no timer ──

    /// `idle_peer()` leaks its receiver since the tests above only
    /// care about `peer.state`; the tests below need to inspect what
    /// actually lands on the channel, so build the peer inline keeping
    /// `rx`.
    fn peer_with_channel() -> (Peer, mpsc::Receiver<Message>) {
        let (tx, rx) = mpsc::channel::<Message>(64);
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65001,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.state = State::Idle;
        (peer, rx)
    }

    /// adv-interval 0 mirrors FRR's `bgp_adjust_routeadv`
    /// `v_routeadv == 0` case: arm a *next-tick* (~1 ms) debounce timer
    /// rather than the 1 s-clamped `Timer::once(0, …)`.
    /// `duration_sec() == 0` is the regression guard (the old clamp
    /// gave a 1 s timer); the flush event must also land on the channel
    /// well before the old 1 s floor.
    #[tokio::test]
    async fn send_vpnv4_zero_adv_interval_flushes_under_one_second_floor() {
        let (mut peer, mut rx) = peer_with_channel();
        peer.adv_interval = timer::AdvInterval { ibgp: 0, ebgp: 0 };
        let nlri = Vpnv4Nlri {
            label: Label::default(),
            rd: RouteDistinguisher::default(),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: "10.0.0.0/24".parse().unwrap(),
            },
        };

        peer.send_vpnv4(nlri, Arc::new(BgpAttr::new()), true);

        let timer = peer
            .cache_vpnv4_timer
            .as_ref()
            .expect("adv-interval 0 must still arm a debounce timer");
        assert_eq!(
            timer.duration_sec(),
            0,
            "adv-interval 0 must arm a sub-second timer, not the 1 s-clamped one"
        );
        let msg = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
            .await
            .expect("flush event must fire well under the old 1 s floor")
            .expect("channel open");
        match msg {
            Message::Event(ident, Event::AdvTimerVpnv4Expires) => assert_eq!(ident, peer.ident),
            other => panic!("expected AdvTimerVpnv4Expires, got {other:?}"),
        }
    }

    /// Non-zero adv-interval (the default) must keep debouncing via a
    /// multi-second timer exactly as before — no flush event before it
    /// fires.
    #[tokio::test]
    async fn send_vpnv4_nonzero_adv_interval_still_arms_timer() {
        let (mut peer, mut rx) = peer_with_channel();
        assert_eq!(peer.adv_interval, timer::AdvInterval::default());
        let nlri = Vpnv4Nlri {
            label: Label::default(),
            rd: RouteDistinguisher::default(),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: "10.0.0.0/24".parse().unwrap(),
            },
        };

        peer.send_vpnv4(nlri, Arc::new(BgpAttr::new()), true);

        let timer = peer
            .cache_vpnv4_timer
            .as_ref()
            .expect("non-zero interval must debounce via a timer");
        assert!(
            timer.duration_sec() >= 1,
            "non-zero interval must arm a multi-second timer, not the next-tick one"
        );
        assert!(
            rx.try_recv().is_err(),
            "flush must not fire before the debounce timer elapses"
        );
    }

    /// A route re-advertised with a *changed* attribute must not stay
    /// queued under its previous attribute group. `cache_evpn` groups
    /// pending NLRIs by attribute and `flush_evpn` emits one UPDATE per
    /// group, so a stale entry ships the route twice and the peer keeps
    /// whichever attribute happened to be emitted last — arbitrary, because
    /// the groups drain in `BTreeMap` key order.
    ///
    /// This is what made a DF-elected VPWS Type-1 flipping B -> P reach the
    /// peer as B: the local Loc-RIB said primary while the peer still
    /// believed backup.
    #[tokio::test]
    async fn send_evpn_readvertise_evicts_the_previous_attr_group() {
        let (mut peer, _rx) = peer_with_channel();
        let route = EvpnRoute::EthernetAd(EvpnEthernetAd {
            id: 0,
            rd: RouteDistinguisher::default(),
            esi: [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99],
            ether_tag: 101,
            label: 0,
        });

        // Queue it under one attribute, then re-advertise under another
        // before the debounce timer flushes.
        let backup = Arc::new(BgpAttr::new());
        let mut primary_attr = BgpAttr::new();
        primary_attr.local_pref = Some(bgp_packet::LocalPref { local_pref: 200 });
        let primary = Arc::new(primary_attr);

        peer.send_evpn(route.clone(), backup.clone(), true);
        peer.send_evpn(route.clone(), primary.clone(), true);

        // Exactly one group holds it, and it is the newer one.
        assert!(
            !peer.cache_evpn.contains_key(&backup),
            "the superseded attr group must be dropped, not emitted alongside"
        );
        assert!(
            peer.cache_evpn
                .get(&primary)
                .is_some_and(|set| set.contains(&route)),
            "the route must be queued under the attribute last advertised"
        );
        let (rd, prefix) = EvpnPrefix::from_route(&route);
        assert_eq!(
            peer.cache_evpn_rev.get(&(rd, prefix, 0)),
            Some(&(primary.clone(), route.clone()))
        );

        // Re-advertising with the *same* attribute is idempotent.
        peer.send_evpn(route.clone(), primary.clone(), true);
        assert_eq!(peer.cache_evpn.len(), 1);
        assert_eq!(
            peer.cache_evpn.get(&primary).map(|s| s.len()),
            Some(1),
            "a repeat advertise must not duplicate the NLRI"
        );
    }

    /// A withdraw must cancel the advertisement of the same route still
    /// sitting in the debounce cache, even though the two carry different
    /// label / gateway values: `evpn_route_from_prefix` rebuilds the NLRI
    /// from the RIB key alone and zeroes both, while the queued copy holds
    /// the real service label.
    ///
    /// Missing that eviction is what resurrected a withdrawn route: rebinding
    /// a peer's EVPN out-policy to an undefined name ran two soft-outs (the
    /// unbind of the old name, then the bind of the new one), the first
    /// queued a re-advertise and the second sent the withdraw — and the
    /// orphaned advertise reached the peer when the advertisement-interval
    /// timer fired five seconds later.
    #[tokio::test]
    async fn cache_remove_evpn_cancels_a_queued_advertise_with_a_label() {
        let (mut peer, _rx) = peer_with_channel();
        let rd = RouteDistinguisher::from_str("65001:100").unwrap();
        let advertised = EvpnRoute::Prefix(bgp_packet::EvpnIpPrefix {
            id: 0,
            rd,
            esi: [0; 10],
            ether_tag: 0,
            prefix: "10.1.0.0/24".parse().unwrap(),
            gw: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 1)),
            label: 16,
        });

        peer.send_evpn(advertised.clone(), Arc::new(BgpAttr::new()), true);
        assert_eq!(peer.cache_evpn.len(), 1);

        // The withdraw side knows only (rd, prefix, path-id).
        let (_, key) = EvpnPrefix::from_route(&advertised);
        peer.cache_remove_evpn(rd, &key, 0);

        assert!(
            peer.cache_evpn.is_empty(),
            "the queued advertise must be cancelled, not left to flush after the withdraw"
        );
        assert!(peer.cache_evpn_rev.is_empty());
    }

    /// EVPN twin of the VPNv4 zero-interval test above, using a
    /// distinct `EvpnRoute` shape to catch a copy-paste mistake in the
    /// mirrored wiring (VPNv6 is identical in shape to VPNv4, so it
    /// isn't repeated here).
    #[tokio::test]
    async fn send_evpn_zero_adv_interval_flushes_under_one_second_floor() {
        let (mut peer, mut rx) = peer_with_channel();
        peer.adv_interval = timer::AdvInterval { ibgp: 0, ebgp: 0 };
        let route = EvpnRoute::EthernetAd(EvpnEthernetAd {
            id: 0,
            rd: RouteDistinguisher::default(),
            esi: [0; 10],
            ether_tag: 0,
            label: 0,
        });

        peer.send_evpn(route, Arc::new(BgpAttr::new()), true);

        let timer = peer
            .cache_evpn_timer
            .as_ref()
            .expect("adv-interval 0 must still arm a debounce timer");
        assert_eq!(timer.duration_sec(), 0);
        let msg = tokio::time::timeout(std::time::Duration::from_millis(200), rx.recv())
            .await
            .expect("flush event must fire well under the old 1 s floor")
            .expect("channel open");
        match msg {
            Message::Event(ident, Event::AdvTimerEvpnExpires) => assert_eq!(ident, peer.ident),
            other => panic!("expected AdvTimerEvpnExpires, got {other:?}"),
        }
    }
}

#[cfg(test)]
mod gr_restart_time_tests {
    use super::*;
    use bgp_packet::{Afi, AfiSafi, Safi};

    fn gr_peer() -> Peer {
        let (tx, rx) = mpsc::channel::<Message>(8);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        // A router-id so the OPEN builds without the unspecified warning.
        peer.router_id = Ipv4Addr::new(10, 0, 0, 1);
        peer
    }

    /// Review finding #15: a GR-enabled family must advertise a usable
    /// Restart Time, not the bare `1` the enable marker used to store —
    /// which made a helper flush retained routes after ~1 s.
    #[tokio::test]
    async fn gr_open_advertises_default_restart_time() {
        let mut peer = gr_peer();
        peer.config.sub.insert(
            AfiSafi::new(Afi::Ip, Safi::Unicast),
            PeerSubConfig {
                graceful_restart: Some(GR_RESTART_TIME_DEFAULT),
                ..Default::default()
            },
        );

        let bytes = build_open_packet(&mut peer);
        let (_, open) = OpenPacket::parse_packet(&bytes).expect("OPEN parses");
        let restart = open.bgp_cap.restart.expect("GR capability advertised");
        assert_eq!(
            restart.flag_time.restart_time(),
            GR_RESTART_TIME_DEFAULT as u16,
            "Restart Time must be the sane default, not 1 second"
        );
        assert!(
            restart.flag_time.restart_time() >= 3,
            "a sub-hold-time Restart Time defeats graceful restart"
        );
    }

    /// `graceful-restart enabled false` must NOT enable GR (the old
    /// callback keyed on op.is_set() and ignored the boolean).
    #[test]
    fn gr_enabled_false_does_not_advertise() {
        let mut peer = gr_peer();
        // No GR family configured → no restart capability in the OPEN.
        let bytes = build_open_packet(&mut peer);
        let (_, open) = OpenPacket::parse_packet(&bytes).expect("OPEN parses");
        assert!(
            open.bgp_cap.restart.is_none(),
            "GR must be off when no family enabled it"
        );
    }
}

#[cfg(test)]
mod dynamic_accept_tests {
    use super::*;

    /// Peer shaped exactly like `try_dynamic_accept` materializes it:
    /// Dynamic origin, forced passive, wired to a parked event channel.
    fn dynamic_peer(addr: IpAddr) -> Peer {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            0,
            65000,
            Ipv4Addr::new(10, 99, 0, 10),
            65001,
            addr,
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.origin = PeerOrigin::Dynamic {
            range_prefix: "127.0.0.0/8".parse().unwrap(),
        };
        peer.config.transport.passive = true;
        peer
    }

    /// A loopback TCP pair standing in for the accepted inbound socket.
    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// The materialization ritual must start the FSM: `start()` on a
    /// passive peer flips Idle→Active via `update_timers`. Without it
    /// (the original bug) a dynamic peer stayed Idle forever and every
    /// inbound connection — including the one that materialized it —
    /// was dropped.
    #[tokio::test]
    async fn materialized_dynamic_peer_start_leaves_idle() {
        let mut peer = dynamic_peer("198.18.1.7".parse().unwrap());
        assert_eq!(peer.state, State::Idle);

        peer.start();

        assert!(peer.active);
        assert_eq!(
            peer.state,
            State::Active,
            "a started passive peer must listen in Active, not sit in Idle"
        );
        assert!(peer.timer.idle_hold_timer.is_none());
        assert!(peer.timer.connect_retry.is_none());
    }

    /// With the peer started (Active), the re-run of
    /// `handle_peer_connection` must promote the very stream that
    /// materialized the peer into a session (OpenSent), not return it
    /// to the caller for dropping.
    #[tokio::test]
    async fn active_dynamic_peer_promotes_inbound_stream() {
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        let mut peer = dynamic_peer(addr);
        peer.start();
        let mut peers = PeerMap::new();
        peers.insert(addr, peer);

        let (server, _client) = tcp_pair().await;
        let remaining = handle_peer_connection(&mut peers, addr, None, server);

        assert!(remaining.is_none(), "the stream must be consumed");
        assert_eq!(peers.get(&addr).unwrap().state, State::OpenSent);
    }

    /// The Idle branch of `handle_peer_connection` consumes and drops
    /// the stream — which is why an unstarted dynamic peer could never
    /// establish: the fix is to not be in Idle, not to change this
    /// RFC 4271 behavior.
    #[tokio::test]
    async fn idle_dynamic_peer_drops_inbound_stream() {
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        let mut peers = PeerMap::new();
        peers.insert(addr, dynamic_peer(addr));

        let (server, _client) = tcp_pair().await;
        let remaining = handle_peer_connection(&mut peers, addr, None, server);

        assert!(remaining.is_none());
        assert_eq!(peers.get(&addr).unwrap().state, State::Idle);
    }
}

#[cfg(test)]
mod holdtimer_starvation_tests {
    use super::*;

    /// Peer wired to a parked normal-lane channel, with `packet_tx`
    /// attached so NOTIFICATION sends are observable.
    fn established_peer() -> (Peer, UnboundedReceiver<BytesMut>) {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.state = State::Established;
        peer.param.hold_time = 90;
        peer.param.keepalive = 30;
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        peer.packet_tx = Some(packet_tx);
        (peer, packet_rx)
    }

    /// The hold-timer expiry event can overtake refresh-carrying
    /// UPDATE/KEEPALIVE events queued behind an ingest backlog. If the
    /// reader saw traffic within the hold time, the expiry must re-arm
    /// instead of killing the session.
    #[tokio::test]
    async fn holdtimer_expiry_rearms_when_wire_recently_alive() {
        let (mut peer, mut packet_rx) = established_peer();
        peer.last_rx_ms.store(monotonic_ms(), Ordering::Relaxed);

        let next = fsm_holdtimer_expires(&mut peer);

        assert_eq!(next, State::Established, "session must survive");
        let rearmed = peer
            .timer
            .hold_timer
            .as_ref()
            .expect("guard must re-arm the hold timer");
        assert!(rearmed.duration_sec() <= 90);
        assert!(
            packet_rx.try_recv().is_err(),
            "no NOTIFICATION may be sent for a live wire"
        );
    }

    /// A genuinely silent peer still dies at last-rx + hold-time.
    #[tokio::test]
    async fn holdtimer_expiry_kills_when_wire_silent() {
        let (mut peer, mut packet_rx) = established_peer();
        peer.param.hold_time = 1;
        peer.param.keepalive = 0;
        peer.last_rx_ms.store(monotonic_ms(), Ordering::Relaxed);
        // Real wall-clock silence: the guard measures the std
        // monotonic clock, which tokio's paused time can't drive.
        std::thread::sleep(std::time::Duration::from_millis(1100));

        let next = fsm_holdtimer_expires(&mut peer);

        assert_eq!(next, State::Idle);
        assert!(
            packet_rx.try_recv().is_ok(),
            "hold-timer expiry must send a NOTIFICATION"
        );
    }

    /// `last_rx_ms == 0` means nothing was ever received: no liveness
    /// evidence, so expiry proceeds.
    #[tokio::test]
    async fn holdtimer_expiry_kills_when_nothing_ever_received() {
        let (mut peer, mut packet_rx) = established_peer();
        assert_eq!(peer.last_rx_ms.load(Ordering::Relaxed), 0);

        let next = fsm_holdtimer_expires(&mut peer);

        assert_eq!(next, State::Idle);
        assert!(packet_rx.try_recv().is_ok());
    }

    /// Once traffic is processed again, `refresh_hold_timer` must
    /// replace a short guard re-arm with the full negotiated duration —
    /// refreshing the short timer would keep expiring early forever.
    #[tokio::test]
    async fn refresh_restores_full_hold_duration_after_guard_rearm() {
        let (mut peer, _packet_rx) = established_peer();
        peer.timer.hold_timer = Some(timer::start_hold_timer_ms(&peer, 3_000));

        timer::refresh_hold_timer(&mut peer);

        let restored = peer.timer.hold_timer.as_ref().unwrap();
        assert_eq!(restored.duration_sec(), 90);
    }

    /// The keepalive and hold timers must fire into the priority lane
    /// (`ptx`), not the normal lane the ingest backlog occupies.
    #[tokio::test]
    async fn keepalive_and_hold_timers_fire_into_priority_channel() {
        let (tx, mut rx) = mpsc::channel::<Message>(64);
        let (ptx, mut prx) = mpsc::channel::<Message>(64);
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.ptx = ptx;
        // Negotiate hold 3s / keepalive 1s via the real arming path
        // (`Timer` has whole-second granularity, so 1s keepalive is
        // the fastest a real fire can happen).
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        let open = OpenPacket::new(
            header,
            65002,
            3,
            &Ipv4Addr::new(2, 2, 2, 2),
            BgpCap::default(),
        );
        timer::update_open_timers(&mut peer, &open);
        // The guard re-arm variant must ride the same lane.
        let _guard = timer::start_hold_timer_ms(&peer, 10);

        let deadline = std::time::Duration::from_secs(3);
        let ka = tokio::time::timeout(deadline, async {
            loop {
                if let Some(Message::Event(_, Event::KeepaliveTimerExpires)) = prx.recv().await {
                    return;
                }
            }
        })
        .await;
        assert!(ka.is_ok(), "keepalive timer must use the priority lane");
        let hold = tokio::time::timeout(deadline, async {
            loop {
                if let Some(Message::Event(_, Event::HoldTimerExpires)) = prx.recv().await {
                    return;
                }
            }
        })
        .await;
        assert!(hold.is_ok(), "hold-timer re-arm must use the priority lane");
        assert!(
            rx.try_recv().is_err(),
            "liveness timers must not land on the normal lane"
        );
    }

    /// UpdateMsg carries no ConnId, so it cannot be screened by
    /// `resolve_conn`; a stale UPDATE processed after a teardown must
    /// not resurrect the session to Established.
    #[tokio::test]
    async fn update_msg_ignored_when_not_established() {
        let (mut peer, _packet_rx) = established_peer();
        peer.state = State::Idle;

        let update = UpdatePacket::new();
        let (next, effect) = fsm_next_state(&mut peer, Event::UpdateMsg(update));

        assert_eq!(next, State::Idle, "stale UPDATE must not resurrect");
        assert!(matches!(effect, FsmEffect::None));
        assert_eq!(peer.counter[BgpType::Update as usize].rcvd, 0);
    }
}

#[cfg(test)]
mod open_sent_hold_timer_tests {
    use super::*;

    /// A loopback TCP pair: the half the peer takes, and the remote's,
    /// which the test keeps open and silent.
    async fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = listener.accept().await.unwrap();
        (server, client)
    }

    /// A peer waiting in OpenSent on a connection whose NOTIFICATIONs
    /// the test can read, with a hold timer that has `ms` left.
    fn open_sent_peer(ms: u64) -> (Peer, UnboundedReceiver<BytesMut>) {
        let mut peer = test_peer(false);
        peer.state = State::OpenSent;
        let conn_id = peer.alloc_conn_id();
        peer.primary_role = Some(Role::Active);
        peer.primary_conn_id = Some(conn_id);
        let (packet_tx, packet_rx) = mpsc::unbounded_channel::<BytesMut>();
        peer.packet_tx = Some(packet_tx);
        peer.timer.hold_timer = Some(timer::start_hold_timer_ms(&peer, ms));
        (peer, packet_rx)
    }

    fn open_with_hold_time(hold_time: u16) -> OpenPacket {
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        OpenPacket::new(
            header,
            65002,
            hold_time,
            &Ipv4Addr::new(2, 2, 2, 2),
            BgpCap::default(),
        )
    }

    fn hold_timer_secs(peer: &Peer) -> Option<u64> {
        peer.timer.hold_timer.as_ref().map(Timer::duration_sec)
    }

    /// RFC 4271 §8.2.2: the connection our dial made is up, the OPEN is
    /// out, and the HoldTimer runs at the large value. `update_timers`,
    /// which the FSM driver runs on the transition, keeps it and stops
    /// the ConnectRetryTimer.
    #[tokio::test]
    async fn a_completed_dial_arms_the_open_sent_hold_timer() {
        let mut peer = test_peer(false);
        peer.state = State::Connect;
        peer.timer.connect_retry = Some(timer::start_connect_retry_timer(&peer));
        let (stream, _remote) = tcp_pair().await;

        let (next, _) = fsm_next_state(&mut peer, Event::Connected(stream));
        assert_eq!(next, State::OpenSent);
        assert_eq!(hold_timer_secs(&peer), Some(timer::OPEN_SENT_HOLD_TIME));

        peer.state = next;
        timer::update_timers(&mut peer);
        assert_eq!(hold_timer_secs(&peer), Some(timer::OPEN_SENT_HOLD_TIME));
        assert!(peer.timer.connect_retry.is_none());
        assert!(peer.timer.keepalive.is_none());
    }

    /// An accepted connection reaches OpenSent without the FSM driver
    /// (`handle_peer_connection` sets the state itself), so nothing
    /// runs `update_timers` for it. It is the connection a remote can
    /// open and leave silent, and it needs the timer the most.
    #[tokio::test]
    async fn an_accepted_connection_arms_the_open_sent_hold_timer() {
        let mut peers = PeerMap::default();
        let addr: IpAddr = "127.0.0.1".parse().unwrap();
        let mut peer = test_peer(true);
        peer.address = addr;
        peer.state = State::Active;
        peers.insert(addr, peer);
        let (stream, _remote) = tcp_pair().await;

        assert!(handle_peer_connection(&mut peers, addr, None, stream).is_none());

        let peer = peers.get(&addr).unwrap();
        assert_eq!(peer.state, State::OpenSent);
        assert_eq!(hold_timer_secs(peer), Some(timer::OPEN_SENT_HOLD_TIME));
    }

    /// The timer fires and no OPEN has come: Hold Timer Expired goes
    /// out and the peer is back in Idle, where the idle hold timer
    /// redials. Before, nothing ended the wait: the peer stayed in
    /// OpenSent for as long as the remote kept the socket open.
    #[tokio::test]
    async fn expiry_in_open_sent_notifies_and_goes_idle() {
        let (mut peer, mut packet_rx) = open_sent_peer(1);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;

        let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);

        assert_eq!(next, State::Idle);
        let bytes = packet_rx.try_recv().expect("a NOTIFICATION goes out");
        assert_eq!(bytes[18], BgpType::Notification as u8);
        assert_eq!(bytes[19], u8::from(NotifyCode::HoldTimerExpired));

        peer.state = next;
        timer::update_timers(&mut peer);
        assert!(peer.timer.hold_timer.is_none());
        assert!(peer.timer.idle_hold_timer.is_some(), "the redial is paced");
    }

    /// An expiry that sat in the channel while its connection failed
    /// and another took its place must not end the new one: the timer
    /// that runs now has time left.
    #[tokio::test]
    async fn expiry_of_an_earlier_timer_does_not_end_the_wait() {
        let (mut peer, mut packet_rx) = open_sent_peer(60_000);

        let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);

        assert_eq!(next, State::OpenSent);
        assert!(packet_rx.try_recv().is_err(), "no NOTIFICATION");
        assert!(peer.timer.hold_timer.is_some());
    }

    /// The same expiry, arriving after the connection failed and before
    /// another is up, finds no hold timer at all. It used to send the
    /// peer from Connect or Active to Idle, dropping the dial in flight.
    #[tokio::test]
    async fn expiry_without_a_connection_is_ignored() {
        for state in [State::Idle, State::Connect, State::Active] {
            let mut peer = test_peer(false);
            peer.state = state;

            let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);

            assert_eq!(next, state);
        }
    }

    /// The remote's OPEN ends the wait: the negotiated hold timer takes
    /// the place of the large one.
    #[tokio::test]
    async fn the_open_replaces_the_open_sent_hold_timer() {
        let (mut peer, _packet_rx) = open_sent_peer(60_000);
        peer.timer.hold_timer = Some(timer::start_open_sent_hold_timer(&peer));

        let conn = peer.primary_conn_id.unwrap();
        let (next, _) = fsm_next_state(&mut peer, Event::BGPOpen(conn, open_with_hold_time(90)));

        assert_eq!(next, State::OpenConfirm);
        assert_eq!(hold_timer_secs(&peer), Some(90));
        assert!(peer.timer.keepalive.is_some());
    }

    /// A hold time of zero means no hold timer and no KEEPALIVEs (RFC
    /// 4271 §4.2). The one of OpenSent must not stay behind: it would
    /// end, four minutes later, a session that is right to be silent.
    /// Nor may an expiry it had already queued.
    #[tokio::test]
    async fn an_open_with_hold_time_zero_stops_the_hold_timer() {
        let (mut peer, mut packet_rx) = open_sent_peer(60_000);
        peer.timer.hold_timer = Some(timer::start_open_sent_hold_timer(&peer));

        let conn = peer.primary_conn_id.unwrap();
        let (next, _) = fsm_next_state(&mut peer, Event::BGPOpen(conn, open_with_hold_time(0)));

        assert_eq!(next, State::OpenConfirm);
        assert!(peer.timer.hold_timer.is_none());
        assert!(peer.timer.keepalive.is_none());
        while packet_rx.try_recv().is_ok() {}

        for state in [State::OpenConfirm, State::Established] {
            peer.state = state;
            let (next, _) = fsm_next_state(&mut peer, Event::HoldTimerExpires);
            assert_eq!(next, state);
            assert!(packet_rx.try_recv().is_err(), "no NOTIFICATION");
        }
    }

    /// Only the OPEN ends the wait. A KEEPALIVE that arrives in OpenSent
    /// is not what the timer waits for, and must not start it over: a
    /// remote sending nothing but KEEPALIVEs would hold the peer in
    /// OpenSent for good.
    #[tokio::test]
    async fn a_keepalive_in_open_sent_does_not_restart_the_hold_timer() {
        let (mut peer, _packet_rx) = open_sent_peer(60_000);
        // What an earlier session negotiated is still in `param`.
        peer.param.hold_time = 30;
        let elapsed = std::time::Duration::from_millis(200);
        tokio::time::sleep(elapsed).await;

        let conn = peer.primary_conn_id.unwrap();
        let (next, _) = fsm_next_state(&mut peer, Event::KeepAliveMsg(conn));
        // Let the timer task take a refresh, had one been sent.
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        assert_eq!(next, State::OpenSent);
        let timer = peer.timer.hold_timer.as_ref().unwrap();
        assert_eq!(timer.duration_sec(), 60);
        assert!(timer.remaining() <= std::time::Duration::from_secs(60) - elapsed);
    }

    /// The primary dies in OpenConfirm with a connection parked whose
    /// OPEN has not come: the session goes on over it, in OpenSent, and
    /// waits for an OPEN again. The hold timer the dead connection
    /// negotiated gives way to the large one.
    #[tokio::test]
    async fn falling_back_to_open_sent_rearms_the_large_hold_timer() {
        let (mut peer, _packet_rx) = open_sent_peer(60_000);
        peer.param.hold_time = 9;
        peer.param.keepalive = 3;
        timer::update_open_timers(&mut peer, &open_with_hold_time(9));
        assert_eq!(hold_timer_secs(&peer), Some(9));

        timer::update_timers(&mut peer);

        assert_eq!(hold_timer_secs(&peer), Some(timer::OPEN_SENT_HOLD_TIME));
        assert!(peer.timer.keepalive.is_none());
    }

    /// The timer armed for a held OPEN runs for what is left of the
    /// time, names the parked conn, and rides the normal lane like the
    /// OPEN it races.
    #[tokio::test(start_paused = true)]
    async fn the_held_open_timer_names_its_conn_on_the_normal_lane() {
        let (tx, mut rx) = mpsc::channel::<Message>(64);
        let (ptx, mut prx) = mpsc::channel::<Message>(64);
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.ptx = ptx;
        let parked_id = peer.alloc_conn_id();
        let left = std::time::Duration::from_secs(3);
        let _timer = timer::start_held_open_timer(&peer, parked_id, left);

        let before = left - std::time::Duration::from_millis(500);
        assert!(
            tokio::time::timeout(before, rx.recv()).await.is_err(),
            "not before the time is over"
        );
        let fired = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await;
        assert!(matches!(
            fired,
            Ok(Some(Message::Event(_, Event::HeldOpenTimerExpires(id)))) if id == parked_id
        ));
        assert!(prx.try_recv().is_err());
    }

    /// The expiry rides the normal lane, behind the OPEN it races: on
    /// the priority lane it could overtake an OPEN already queued and
    /// end a handshake that had completed on the wire.
    #[tokio::test(start_paused = true)]
    async fn the_open_sent_hold_timer_fires_on_the_normal_lane() {
        let (tx, mut rx) = mpsc::channel::<Message>(64);
        let (ptx, mut prx) = mpsc::channel::<Message>(64);
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            65002,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.ptx = ptx;
        let _timer = timer::start_open_sent_hold_timer(&peer);

        let before = std::time::Duration::from_secs(timer::OPEN_SENT_HOLD_TIME - 1);
        assert!(
            tokio::time::timeout(before, rx.recv()).await.is_err(),
            "not before four minutes"
        );
        let fired = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv()).await;
        assert!(matches!(
            fired,
            Ok(Some(Message::Event(_, Event::HoldTimerExpires)))
        ));
        assert!(prx.try_recv().is_err());
    }
}

#[cfg(test)]
mod otc_role_tests {
    use super::*;
    use tokio::sync::mpsc;

    /// Peer in OpenSent with the given `otc-local-role`. `remote_as`
    /// 65002 makes it eBGP (local AS is 65001), 65001 makes it iBGP.
    fn opensent_peer(remote_as: u32, role: Option<OtcLocalRole>) -> Peer {
        let (tx, rx) = mpsc::channel::<Message>(64);
        Box::leak(Box::new(rx));
        let mut peer = Peer::new(
            1,
            65001,
            Ipv4Addr::new(10, 0, 0, 1),
            remote_as,
            "10.0.0.2".parse().unwrap(),
            None,
            tx,
            crate::context::ProtoContext::default_table_no_rib(),
        );
        peer.config.otc_local_role = role;
        // `Peer::new` leaves the session type to the `remote-as`
        // callback; derive it here the way that callback would.
        peer.peer_type = if remote_as == 65001 {
            PeerType::IBGP
        } else {
            PeerType::EBGP
        };
        peer.state = State::OpenSent;
        let _ = build_open_packet(&mut peer);
        peer
    }

    fn open_from(my_as: u16, bgp_cap: BgpCap) -> OpenPacket {
        let header = BgpHeader::new(BgpType::Open, BGP_HEADER_LEN + 10);
        OpenPacket::new(header, my_as, 180, &Ipv4Addr::new(2, 2, 2, 2), bgp_cap)
    }

    /// An OPEN from the eBGP neighbor (AS 65002).
    fn open_with(bgp_cap: BgpCap) -> OpenPacket {
        open_from(65002, bgp_cap)
    }

    fn caps_with_role(role: BgpRole) -> BgpCap {
        BgpCap {
            role: Some(CapRole::new(role)),
            ..Default::default()
        }
    }

    fn customer(strict: bool) -> Option<OtcLocalRole> {
        Some(OtcLocalRole {
            role: BgpRole::Customer,
            strict,
        })
    }

    /// RFC 9234 §4.1: a configured role is advertised on eBGP.
    #[tokio::test]
    async fn ebgp_open_advertises_configured_role() {
        let peer = opensent_peer(65002, customer(false));
        assert_eq!(
            peer.cap_send.role.and_then(|c| c.role()),
            Some(BgpRole::Customer)
        );
    }

    /// Roles are defined for eBGP only: an iBGP OPEN carries none even
    /// when the knob is set, and the peer's role is never checked.
    #[tokio::test]
    async fn ibgp_session_neither_sends_nor_checks_roles() {
        let mut peer = opensent_peer(65001, customer(true));
        assert!(peer.cap_send.role.is_none());
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_from(65001, caps_with_role(BgpRole::Customer)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.otc_remote_role(), None);
    }

    /// Provider<->Customer is a valid pair (§4.2 Table 2).
    #[tokio::test]
    async fn valid_pair_proceeds_with_received_role() {
        let mut peer = opensent_peer(65002, customer(true));
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with(caps_with_role(BgpRole::Provider)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.otc_role_mismatch, None);
        peer.state = State::OpenConfirm;
        assert_eq!(
            peer.otc_remote_role(),
            Some((BgpRole::Provider, "received"))
        );
    }

    /// Customer<->Customer is not: Role Mismatch, session to Idle.
    #[tokio::test]
    async fn invalid_pair_is_role_mismatch() {
        let mut peer = opensent_peer(65002, customer(false));
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with(caps_with_role(BgpRole::Customer)),
        );
        assert_eq!(next, State::Idle);
        assert_eq!(
            peer.otc_role_mismatch,
            Some(OtcRoleMismatch::Pair {
                local: BgpRole::Customer,
                received: BgpRole::Customer,
            })
        );
    }

    /// Loose mode (§4.2 backward compatibility): no Role capability
    /// from the peer is tolerated and its role inferred from ours.
    #[tokio::test]
    async fn loose_mode_infers_absent_role() {
        let mut peer = opensent_peer(65002, customer(false));
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_with(BgpCap::default()));
        assert_eq!(next, State::OpenConfirm);
        peer.state = State::OpenConfirm;
        assert_eq!(
            peer.otc_remote_role(),
            Some((BgpRole::Provider, "inferred"))
        );
    }

    /// Strict mode: a missing Role capability is a Role Mismatch.
    #[tokio::test]
    async fn strict_mode_rejects_absent_role() {
        let mut peer = opensent_peer(65002, customer(true));
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_with(BgpCap::default()));
        assert_eq!(next, State::Idle);
        assert_eq!(peer.otc_role_mismatch, Some(OtcRoleMismatch::Absent));
    }

    /// §4.2: differing duplicate Role capabilities are rejected.
    #[tokio::test]
    async fn conflicting_role_capabilities_rejected() {
        let mut peer = opensent_peer(65002, customer(false));
        let mut caps = caps_with_role(BgpRole::Provider);
        caps.role_conflict = true;
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_with(caps));
        assert_eq!(next, State::Idle);
        assert_eq!(peer.otc_role_mismatch, Some(OtcRoleMismatch::Conflict));
    }

    /// An unassigned role value pairs with nothing.
    #[tokio::test]
    async fn unassigned_role_value_rejected() {
        let mut peer = opensent_peer(65002, customer(false));
        let caps = BgpCap {
            role: Some(CapRole { value: 7 }),
            ..Default::default()
        };
        let next = fsm_bgp_open(&mut peer, ConnTag::Primary, open_with(caps));
        assert_eq!(next, State::Idle);
        assert_eq!(peer.otc_role_mismatch, Some(OtcRoleMismatch::Unassigned(7)));
    }

    /// Without a local role the peer's Role capability is simply
    /// ignored — today's behaviour for every existing deployment.
    #[tokio::test]
    async fn no_local_role_ignores_peer_role() {
        let mut peer = opensent_peer(65002, None);
        assert!(peer.cap_send.role.is_none());
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with(caps_with_role(BgpRole::Customer)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.otc_role_mismatch, None);
        assert_eq!(peer.otc_remote_role(), None);
    }

    /// A mismatch recorded by one OPEN is cleared by a later good one.
    #[tokio::test]
    async fn passing_open_clears_recorded_mismatch() {
        let mut peer = opensent_peer(65002, customer(true));
        let _ = fsm_bgp_open(&mut peer, ConnTag::Primary, open_with(BgpCap::default()));
        assert!(peer.otc_role_mismatch.is_some());
        peer.state = State::OpenSent;
        let next = fsm_bgp_open(
            &mut peer,
            ConnTag::Primary,
            open_with(caps_with_role(BgpRole::Provider)),
        );
        assert_eq!(next, State::OpenConfirm);
        assert_eq!(peer.otc_role_mismatch, None);
    }
}

/// `peer_start_reader` stamps the reader's [`ParseOption`] with the
/// peer's configured session type through this conversion (RFC 4271
/// §5.1.5: the parser discards a LOCAL_PREF from an external peer).
#[cfg(test)]
mod bgp_peer_type_conversion_tests {
    use super::*;

    #[test]
    fn peer_type_maps_onto_the_parser_session_type() {
        assert_eq!(BgpPeerType::from(PeerType::EBGP), BgpPeerType::Ebgp);
        assert_eq!(BgpPeerType::from(PeerType::IBGP), BgpPeerType::Ibgp);
        let mut opt = ParseOption::default();
        assert!(!opt.is_ebgp(), "a default option is internal");
        opt.peer_type = PeerType::EBGP.into();
        assert!(opt.is_ebgp());
    }
}
