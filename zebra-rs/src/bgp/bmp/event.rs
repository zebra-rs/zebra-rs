//! What crosses between the BGP task and a target task.
//!
//! BGP hands a target [`BmpEvent`]s, on a queue that belongs to one BMP
//! session; a target hands BGP [`BmpNotice`]s, on BGP's own message channel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use bmp_packet::{BgpPdu, PeerDown, PeerDownReason, PeerType, PerPeerHeader};
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use tokio::sync::mpsc;

use bgp_packet::{BgpAttr, NotificationPacket};

use crate::bgp::peer::{self, Peer};

use super::config::BmpFamily;

/// Who a BMP message is about, on one session: a neighbor, or a RIB of
/// the router's own that BMP reports as if a peer had sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BmpPeerId {
    /// A neighbor of the default instance, by `Peer::ident`.
    Neighbor(usize),
    /// The Loc-RIB of the default instance (RFC 9069).
    LocRib,
}

/// A Peer Up, with the name its peer goes by on the session and the
/// epoch of this announcement of it.
///
/// A route is reported under a name and an epoch. The target task sends
/// it only while that is the last Peer Up it sent under the name, so a
/// route can neither precede the Peer Up it belongs to nor follow the
/// Peer Down that ended it, whatever order the two reach the queue in.
#[derive(Debug)]
pub struct BmpPeerUp {
    pub id: BmpPeerId,
    pub epoch: u32,
    pub up: bmp_packet::PeerUp,
}

/// One route of a monitored RIB: what is to be said about `prefix`.
#[derive(Debug, Clone)]
pub struct BmpRoute {
    pub peer: BmpPeerId,
    pub epoch: u32,
    pub prefix: IpNet,
    /// The attributes of the path, as the RIB holds them. `None`: the
    /// prefix is withdrawn.
    pub attr: Option<Arc<BgpAttr>>,
    /// The next hop of an IPv4 route that has an IPv6 one (RFC 8950). It
    /// is not in the attributes: the row keeps it apart.
    pub nexthop6: Option<Ipv6Addr>,
    /// When the route changed. `None` for a row of the initial dump: the
    /// RIB does not record when a path was selected.
    pub time: Option<SystemTime>,
}

/// One thing for a target to tell its monitoring station. The target task
/// encodes it; the BGP task only builds the event, and shares what is large
/// in it between the targets by reference.
#[derive(Debug, Clone)]
pub enum BmpEvent {
    /// A session reached Established, or a RIB is announced.
    PeerUp(Arc<BmpPeerUp>),
    /// What was reported with [`BmpEvent::PeerUp`] under `id` is over.
    PeerDown { id: BmpPeerId, down: Arc<PeerDown> },
    /// A route of a RIB announced with [`BmpEvent::PeerUp`].
    Route(BmpRoute),
    /// Every route `family` had when the RIB was announced has been sent
    /// (RFC 7854 §3.3: the End-of-RIB that closes the initial dump).
    EndOfRib {
        peer: BmpPeerId,
        epoch: u32,
        family: BmpFamily,
    },
}

/// A target task reporting to the BGP task.
#[derive(Debug)]
pub enum BmpNotice {
    /// The session to the monitoring station is open and its Initiation is
    /// on its way. `tx` is the queue of this session, and of no other: BGP
    /// answers with a Peer Up for every Established peer, then with changes.
    Up {
        target: String,
        /// Which incarnation of the target says so (`TargetHandle::id`): a
        /// target deleted and configured again under the same name is
        /// another task, and the old one may still be speaking.
        id: u64,
        session: u64,
        tx: mpsc::Sender<BmpEvent>,
    },
    /// The session is over; its queue is gone.
    Down {
        target: String,
        id: u64,
        session: u64,
        reason: String,
    },
}

/// The Peer Up of an Established global-instance session, or `None` when
/// the peer has no record of the two OPENs of the connection the session
/// runs on. A Peer Up without them cannot be sent, and a session never
/// reported up is never reported down.
pub fn peer_up(peer: &Peer) -> Option<bmp_packet::PeerUp> {
    let conn = peer.primary_conn_id?;
    let sent_open = BgpPdu::new(peer.open_log.sent(conn)?).ok()?;
    let received_open = BgpPdu::new(peer.open_log.received(conn)?).ok()?;

    // The session's own addresses. A connection accepted on a dual-stack
    // socket names an IPv4 neighbor as an IPv4-mapped IPv6 address; BMP
    // wants the IPv4 one.
    let remote = peer.param.remote_addr;
    let local = peer.param.local_addr;
    let address = remote.map_or(peer.address, |a| a.ip()).to_canonical();

    let mut header = PerPeerHeader::new(
        PeerType::GlobalInstance,
        address,
        peer.remote_as,
        peer.remote_id,
    );
    // When the session came up, which is now unless this Peer Up is built
    // for a target configured later.
    let since = peer
        .instant
        .and_then(|at| SystemTime::now().checked_sub(at.elapsed()))
        .unwrap_or_else(SystemTime::now);
    header.set_time(since);

    Some(bmp_packet::PeerUp {
        peer: header,
        local_address: local.map_or_else(|| unspecified_like(address), |a| a.ip().to_canonical()),
        local_port: local.map_or(0, |a| a.port()),
        remote_port: remote.map_or(0, |a: SocketAddr| a.port()),
        sent_open,
        received_open,
        tlvs: Vec::new(),
    })
}

fn unspecified_like(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    }
}

/// RFC 4271 §8.1 event numbers, for a Peer Down of reason 2.
const FSM_EVENT_MANUAL_STOP: u16 = 2;
const FSM_EVENT_HOLD_TIMER_EXPIRES: u16 = 10;

/// What ended a session, as the BGP task saw it.
pub struct DownCause {
    /// Why the FSM says the session ended (`Peer::last_reset`).
    pub reason: peer::PeerDownReason,
    /// The NOTIFICATION we sent on the session, if we sent one.
    pub sent: Option<Bytes>,
    /// The NOTIFICATION the event that ended the session carried.
    pub received: Option<Bytes>,
}

impl DownCause {
    /// A neighbor removed from the configuration while Established: its
    /// connection is closed without a NOTIFICATION.
    pub fn deconfigured() -> Self {
        DownCause {
            reason: peer::PeerDownReason::ConfigChange,
            sent: None,
            received: None,
        }
    }

    /// The Peer Down reason (RFC 7854 §4.9).
    ///
    /// A NOTIFICATION we sent wins: whatever else happened, we closed the
    /// session and said why. Then one the neighbor sent, then a connection
    /// that went away by itself. What is left is a session we closed
    /// without a word, reported with the FSM event that did it.
    pub fn into_reason(self) -> PeerDownReason {
        use peer::PeerDownReason as Why;
        if let Some(pdu) = self.sent.and_then(|b| BgpPdu::new(b).ok()) {
            return PeerDownReason::LocalNotification(pdu);
        }
        match self.reason {
            Why::NotificationReceived => match self.received.and_then(|b| BgpPdu::new(b).ok()) {
                Some(pdu) => PeerDownReason::RemoteNotification(pdu),
                None => PeerDownReason::RemoteNoNotification,
            },
            Why::ConnectionFailed => PeerDownReason::RemoteNoNotification,
            Why::HoldTimerExpired => PeerDownReason::LocalNoNotification {
                fsm_event: FSM_EVENT_HOLD_TIMER_EXPIRES,
            },
            Why::InterfaceDown
            | Why::BfdDown
            | Why::AdminReset
            | Why::ConfigChange
            | Why::RouterIdChange => PeerDownReason::LocalNoNotification {
                fsm_event: FSM_EVENT_MANUAL_STOP,
            },
            // Both send a NOTIFICATION; without one on record no event of
            // RFC 4271 names what happened.
            Why::UpdateError | Why::MaximumPrefix | Why::Unknown => {
                PeerDownReason::LocalNoNotification { fsm_event: 0 }
            }
        }
    }
}

/// A received NOTIFICATION as it was on the wire. The parsed form keeps
/// every octet of it (code, subcode, data), so writing it out again gives
/// the message back.
pub fn notification_bytes(packet: &NotificationPacket) -> Bytes {
    let bytes: BytesMut =
        NotificationPacket::new(packet.code, packet.sub_code, packet.data.clone()).into();
    bytes.freeze()
}

/// The Peer Down that ends the session `up` announced.
pub fn peer_down(up: &bmp_packet::PeerUp, cause: DownCause) -> PeerDown {
    let mut peer = up.peer.clone();
    peer.set_time(SystemTime::now());
    PeerDown {
        peer,
        reason: cause.into_reason(),
    }
}
