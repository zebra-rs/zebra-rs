//! What crosses between the BGP task and a target task.
//!
//! BGP hands a target [`BmpEvent`]s, on a queue that belongs to one BMP
//! session; a target hands BGP [`BmpNotice`]s, on BGP's own message channel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::SystemTime;

use bmp_packet::{BgpPdu, PeerDown, PeerDownReason, PeerType, PerPeerHeader, Stat};
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use tokio::sync::mpsc;

use bgp_packet::{Afi, BgpAttr, NotificationPacket, Safi};

use crate::bgp::peer::{self, Peer};
use crate::bgp::route::BgpRib;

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
    /// What the session carries of the families a target can be shown.
    /// Nothing for the Loc-RIB, which is no session.
    pub families: PeerFamilies,
}

/// What a session negotiated for the families a target can be shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerFamilies {
    v4: Option<bool>,
    v6: Option<bool>,
}

impl PeerFamilies {
    pub fn of(peer: &Peer) -> Self {
        let family = |afi, safi| {
            peer.is_afi_safi(afi, safi)
                .then(|| peer.opt.is_add_path_recv(afi, safi))
        };
        PeerFamilies {
            v4: family(Afi::Ip, Safi::Unicast),
            v6: family(Afi::Ip6, Safi::Unicast),
        }
    }

    /// `None`: the session does not carry `family`. Otherwise whether the
    /// neighbor sends its routes with path identifiers (ADD-PATH, RFC
    /// 7911), which a station then expects in every UPDATE reported for
    /// the neighbor: it reads them as the two OPENs of the Peer Up say.
    pub fn add_path(self, family: BmpFamily) -> Option<bool> {
        match family {
            BmpFamily::Ipv4 => self.v4,
            BmpFamily::Ipv6 => self.v6,
        }
    }

    /// The path identifier a route of `family` is reported with.
    pub fn path_id(self, family: BmpFamily, id: u32) -> Option<u32> {
        self.add_path(family).unwrap_or(false).then_some(id)
    }

    #[cfg(test)]
    pub fn new(v4: Option<bool>, v6: Option<bool>) -> Self {
        PeerFamilies { v4, v6 }
    }
}

/// One route of a monitored RIB: what is to be said about `prefix`.
#[derive(Debug, Clone)]
pub struct BmpRoute {
    pub peer: BmpPeerId,
    pub epoch: u32,
    /// Of a neighbor: the route is what inbound policy left of the one
    /// received (the L flag, RFC 7854 §4.2), not the one received.
    pub post_policy: bool,
    pub prefix: IpNet,
    /// The path identifier, for a neighbor that sends them
    /// ([`PeerFamilies::add_path`]). Zero is one.
    pub path_id: Option<u32>,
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

impl BmpRoute {
    /// What the Loc-RIB says about `prefix`: `row` is the path selected
    /// for it, `None` when it has none left.
    pub fn loc_rib(
        epoch: u32,
        prefix: IpNet,
        row: Option<&BgpRib>,
        time: Option<SystemTime>,
    ) -> Self {
        BmpRoute {
            peer: BmpPeerId::LocRib,
            epoch,
            post_policy: false,
            prefix,
            path_id: None,
            attr: row.map(|r| r.attr.clone()),
            nexthop6: nexthop6(prefix, row),
            time,
        }
    }
}

/// The IPv6 next hop of an IPv4 route that has one (RFC 8950). It is not
/// in the attributes: the row keeps it apart.
fn nexthop6(prefix: IpNet, row: Option<&BgpRib>) -> Option<Ipv6Addr> {
    match prefix {
        IpNet::V4(_) => row.and_then(|r| r.enhe_egress).map(|(nexthop, _)| nexthop),
        IpNet::V6(_) => None,
    }
}

/// One of the two RIBs of a neighbor, as a session is told of it: whose
/// it is, under which announcement, and which of the two.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighborRib {
    /// The neighbor, by `Peer::ident`.
    pub ident: usize,
    /// The epoch of its Peer Up.
    pub epoch: u32,
    pub families: PeerFamilies,
    /// The RIB after inbound policy; before it otherwise.
    pub post_policy: bool,
}

impl NeighborRib {
    /// The RIB of the neighbor `up` announced.
    pub fn of(ident: usize, up: &BmpPeerUp, post_policy: bool) -> Self {
        NeighborRib {
            ident,
            epoch: up.epoch,
            families: up.families,
            post_policy,
        }
    }

    fn family(prefix: IpNet) -> BmpFamily {
        match prefix {
            IpNet::V4(_) => BmpFamily::Ipv4,
            IpNet::V6(_) => BmpFamily::Ipv6,
        }
    }

    /// What the RIB says about the path `id` of `prefix`: `row` is the
    /// path, `None` when it is gone.
    pub fn route(
        self,
        prefix: IpNet,
        id: u32,
        row: Option<&BgpRib>,
        time: Option<SystemTime>,
    ) -> BmpRoute {
        self.route_with(
            prefix,
            id,
            row.map(|r| r.attr.clone()),
            nexthop6(prefix, row),
            time,
        )
    }

    /// [`Self::route`] from the attributes and the next hop themselves.
    pub fn route_with(
        self,
        prefix: IpNet,
        id: u32,
        attr: Option<Arc<BgpAttr>>,
        nexthop6: Option<Ipv6Addr>,
        time: Option<SystemTime>,
    ) -> BmpRoute {
        BmpRoute {
            peer: BmpPeerId::Neighbor(self.ident),
            epoch: self.epoch,
            post_policy: self.post_policy,
            prefix,
            path_id: self.families.path_id(Self::family(prefix), id),
            attr,
            nexthop6,
            time,
        }
    }

    /// The End-of-RIB that closes the dump of `family` of the RIB.
    pub fn end_of_rib(self, family: BmpFamily) -> BmpEvent {
        BmpEvent::EndOfRib {
            peer: BmpPeerId::Neighbor(self.ident),
            epoch: self.epoch,
            post_policy: self.post_policy,
            family,
        }
    }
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
        /// As [`BmpRoute::post_policy`]: which of a neighbor's two RIBs.
        post_policy: bool,
        family: BmpFamily,
    },
    /// A Statistics Report (RFC 7854 §4.8) about what was announced with
    /// [`BmpEvent::PeerUp`] under `peer`: `stats`, as they were at `time`.
    Stats {
        peer: BmpPeerId,
        epoch: u32,
        time: SystemTime,
        stats: Vec<Stat>,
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
    /// `stats-interval` has passed on the session: BGP answers with a
    /// Statistics Report for every peer the session was told of.
    StatsDue {
        target: String,
        id: u64,
        session: u64,
    },
}

/// A round of Statistics Reports that is due: the target, by
/// `TargetHandle::id`, and its session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsDue {
    pub id: u64,
    pub session: u64,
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
