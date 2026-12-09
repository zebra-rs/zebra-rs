//! What crosses between the BGP task and a target task.
//!
//! BGP hands a target [`BmpEvent`]s, on a queue that belongs to one BMP
//! session; a target hands BGP [`BmpNotice`]s, on BGP's own message channel.
//!
//! The queue of a session is fed by more than one task: the default
//! instance, and the task of every VRF that reports to the target. What
//! each puts on it goes under its own [`BmpInstance`] ([`Fed`]), so that
//! the neighbors of two instances, which each count from the same idents,
//! stay two sets of peers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::SystemTime;

use bmp_packet::{BgpPdu, PeerDown, PeerDownReason, PeerType, PerPeerHeader, Stat};
use bytes::{Bytes, BytesMut};
use ipnet::IpNet;
use tokio::sync::mpsc;

use bgp_packet::{
    AfiSafi, BgpAttr, BgpLsNlri, EvpnPrefix, EvpnRoute, FlowspecNlri, Label, MupPrefix, MupRoute,
    NotificationPacket, RouteDistinguisher,
};

use crate::bgp::peer::{self, Peer};
use crate::bgp::route::{BgpRib, VpnNexthop};
use crate::bgp::show::mup_prefix_display;

use super::config::BmpFamily;
use super::loc_rib;
use super::tables::RouteName;

/// One of the router's BGP instances, as a session's queue tells them
/// apart: the default instance, or one run of the task of a VRF. A VRF's
/// task that is started again is another instance — whatever the one
/// before had announced went with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct BmpInstance(u32);

impl BmpInstance {
    /// The default instance.
    pub const DEFAULT: BmpInstance = BmpInstance(0);

    /// The instance a VRF's task is, from when it starts to when it ends.
    pub fn of_a_vrf() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(1);
        BmpInstance(NEXT.fetch_add(1, Ordering::Relaxed))
    }

    pub fn is_default(self) -> bool {
        self == Self::DEFAULT
    }

    /// Whether the instance has a Loc-RIB of `family`. A VRF has one of
    /// the two unicast families and of no other — not of the labeled
    /// ones, nor of the VPN ones, nor of EVPN: its neighbors do not
    /// carry them, and nothing puts a route in. Nor of MUP: what the
    /// task of a VRF holds of it is a copy of the routes the VRF
    /// imports, which are the default instance's. Nor of Flow
    /// Specification or Link-State, which a VRF has nothing of.
    pub fn holds(self, family: BmpFamily) -> bool {
        self.is_default() || matches!(family, BmpFamily::Ipv4 | BmpFamily::Ipv6)
    }
}

/// What a session's queue holds: an event, and the instance that says it.
#[derive(Debug)]
pub struct Fed {
    pub from: BmpInstance,
    pub event: BmpEvent,
}

/// Whose sessions an instance reports, as the per-peer header of each
/// says it (RFC 7854 §4.2): the peer type, and the distinguisher that
/// keeps the neighbors of two VRFs apart when their addresses are the
/// same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BmpScope {
    /// The default instance: peer type 0, and no distinguisher.
    #[default]
    Global,
    /// A VRF that has a Route Distinguisher: peer type 1, and the RD as
    /// a VPN route carries it.
    Rd([u8; 8]),
    /// A VRF that has none: peer type 2, and a value of the router's
    /// own, which is the table the VRF has in the kernel.
    Local(u32),
}

/// A route distinguisher as it is on the wire (RFC 4364 §4.2): its
/// type, then its value.
pub fn rd_octets(rd: RouteDistinguisher) -> [u8; 8] {
    let mut octets = [0u8; 8];
    octets[..2].copy_from_slice(&(rd.typ as u16).to_be_bytes());
    octets[2..].copy_from_slice(&rd.val);
    octets
}

impl BmpScope {
    /// The scope of a VRF with `rd`, in the kernel table `table` if it
    /// has one yet. `None` when it has neither: nothing tells its
    /// neighbors from those of another VRF, and they are not reported.
    pub fn of_vrf(rd: Option<RouteDistinguisher>, table: Option<u32>) -> Option<Self> {
        match (rd, table) {
            (Some(rd), _) => Some(BmpScope::Rd(rd_octets(rd))),
            (None, Some(table)) => Some(BmpScope::Local(table)),
            (None, None) => None,
        }
    }

    pub fn peer_type(self) -> PeerType {
        match self {
            BmpScope::Global => PeerType::GlobalInstance,
            BmpScope::Rd(_) => PeerType::RdInstance,
            BmpScope::Local(_) => PeerType::LocalInstance,
        }
    }

    pub fn distinguisher(self) -> [u8; 8] {
        match self {
            BmpScope::Global => [0; 8],
            BmpScope::Rd(octets) => octets,
            BmpScope::Local(table) => u64::from(table).to_be_bytes(),
        }
    }
}

/// Who a BMP message is about, among what one instance reports on a
/// session: a neighbor, or a RIB of the router's own that BMP reports as
/// if a peer had sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BmpPeerId {
    /// A neighbor of the instance, by `Peer::ident`.
    Neighbor(usize),
    /// The Loc-RIB of the instance (RFC 9069).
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

/// What a session negotiated for the families a target can be shown:
/// for each, by its place in [`BmpFamily::ALL`], what
/// [`Self::add_path`] says, and then what [`Self::add_path_sent`] does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerFamilies(
    [Option<bool>; BmpFamily::ALL.len()],
    [bool; BmpFamily::ALL.len()],
);

impl PeerFamilies {
    pub fn of(peer: &Peer) -> Self {
        let carried = |family: BmpFamily| {
            let AfiSafi { afi, safi } = family.afi_safi();
            peer.is_afi_safi(afi, safi).then_some((afi, safi))
        };
        PeerFamilies(
            BmpFamily::ALL.map(|family| {
                carried(family).map(|(afi, safi)| peer.opt.is_add_path_recv(afi, safi))
            }),
            BmpFamily::ALL.map(|family| {
                carried(family).is_some_and(|(afi, safi)| peer.opt.is_add_path_send(afi, safi))
            }),
        )
    }

    /// `None`: the session does not carry `family`. Otherwise whether the
    /// neighbor sends its routes with path identifiers (ADD-PATH, RFC
    /// 7911), which a station then expects in every UPDATE reported for
    /// the neighbor: it reads them as the two OPENs of the Peer Up say.
    pub fn add_path(self, family: BmpFamily) -> Option<bool> {
        self.0[family.index()]
    }

    /// The path identifier a route of `family` is reported with.
    pub fn path_id(self, family: BmpFamily, id: u32) -> Option<u32> {
        self.add_path(family).unwrap_or(false).then_some(id)
    }

    /// Whether the neighbor is sent the routes of `family` with path
    /// identifiers: the other direction of the capability, and what a
    /// station reads the neighbor's Adj-RIB-Out by.
    pub fn add_path_sent(self, family: BmpFamily) -> bool {
        self.1[family.index()]
    }

    /// The path identifier a route of `family` the neighbor is sent is
    /// reported with.
    pub fn path_id_sent(self, family: BmpFamily, id: u32) -> Option<u32> {
        self.add_path_sent(family).then_some(id)
    }

    /// The same, with `family` sent with path identifiers.
    #[cfg(test)]
    pub fn with_sent(mut self, family: BmpFamily) -> Self {
        self.1[family.index()] = true;
        self
    }

    /// A session that carries the two unicast families as said.
    #[cfg(test)]
    pub fn new(v4: Option<bool>, v6: Option<bool>) -> Self {
        PeerFamilies::default()
            .with(BmpFamily::Ipv4, v4)
            .with(BmpFamily::Ipv6, v6)
    }

    /// The same, with `family` carried as `add_path` says.
    #[cfg(test)]
    pub fn with(mut self, family: BmpFamily, add_path: Option<bool>) -> Self {
        self.0[family.index()] = add_path;
        self
    }
}

/// The route a [`BmpRoute`] is about, as its NLRI says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BmpNlri {
    /// Of a family of prefixes.
    Prefix {
        /// The route distinguisher of a VPN route (RFC 4364). `None` in
        /// the other families.
        rd: Option<RouteDistinguisher>,
        prefix: IpNet,
        /// Of a family whose routes have one — labeled unicast, VPN:
        /// the label the path has in the RIB, which is the one it was
        /// learned with. `None` for a path that has none on record, for
        /// a prefix that is withdrawn, and in the other families.
        label: Option<Label>,
    },
    /// An EVPN route (RFC 7432 §7), which says its route distinguisher
    /// itself, and its labels where it has any. Without a path
    /// identifier: that is [`BmpRoute::path_id`]. Of a route that is
    /// withdrawn, what is no part of its key is zero
    /// ([`evpn::withdrawn`](super::evpn::withdrawn)).
    Evpn(EvpnRoute),
    /// A MUP route (draft-ietf-bess-mup-safi §3), of either family,
    /// which says its route distinguisher itself. Without a path
    /// identifier, as an EVPN route; of a Type 1 Session Transformed
    /// route that is withdrawn, what is no part of its key is zero
    /// ([`mup::withdrawn`](super::mup::withdrawn)).
    Mup(MupRoute),
    /// A flow specification (RFC 8955 §4), of either family: its
    /// components, which are all it says, announced or withdrawn.
    /// Without a path identifier, as the others
    /// ([`flowspec::named`](super::flowspec::named)).
    Flowspec(FlowspecNlri),
    /// A Link-State object (RFC 9552 §5.2): the node, link or prefix
    /// its NLRI describes, which is all the NLRI says.
    LinkState(BgpLsNlri),
}

impl std::fmt::Display for BmpNlri {
    /// The route as `show bgp` names it: under its route distinguisher,
    /// when it has one.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BmpNlri::Prefix {
                rd: Some(rd),
                prefix,
                ..
            } => write!(f, "[{rd}]{prefix}"),
            BmpNlri::Prefix {
                rd: None, prefix, ..
            } => write!(f, "{prefix}"),
            BmpNlri::Evpn(route) => {
                let (rd, prefix) = EvpnPrefix::from_route(route);
                write!(f, "[{rd}]{prefix}")
            }
            BmpNlri::Mup(route) => {
                let (rd, prefix) = MupPrefix::from_route(route);
                let said = route.st1_fields();
                f.write_str(&mup_prefix_display(&rd, &prefix, said.as_ref()))
            }
            BmpNlri::Flowspec(flow) => write!(f, "{flow}"),
            BmpNlri::LinkState(object) => write!(f, "{object}"),
        }
    }
}

/// What the tests read of a route of a family of prefixes, and set.
#[cfg(test)]
impl BmpNlri {
    fn parts(&self) -> (Option<RouteDistinguisher>, IpNet, Option<Label>) {
        match self {
            BmpNlri::Prefix { rd, prefix, label } => (*rd, *prefix, *label),
            BmpNlri::Evpn(_) => panic!("an EVPN route has no prefix"),
            BmpNlri::Mup(_) => panic!("a MUP route is no prefix"),
            BmpNlri::Flowspec(_) => panic!("a flow specification is no prefix"),
            BmpNlri::LinkState(_) => panic!("a Link-State object is no prefix"),
        }
    }

    pub fn rd(&self) -> Option<RouteDistinguisher> {
        self.parts().0
    }

    pub fn prefix(&self) -> IpNet {
        self.parts().1
    }

    pub fn label(&self) -> Option<Label> {
        self.parts().2
    }

    pub fn set_rd(&mut self, to: Option<RouteDistinguisher>) {
        if let BmpNlri::Prefix { rd, .. } = self {
            *rd = to;
        }
    }

    pub fn set_label(&mut self, to: Option<Label>) {
        if let BmpNlri::Prefix { label, .. } = self {
            *label = to;
        }
    }
}

/// One route of a monitored RIB: what is to be said about the route
/// `nlri` of `family`.
#[derive(Debug, Clone)]
pub struct BmpRoute {
    pub peer: BmpPeerId,
    pub epoch: u32,
    /// Of a neighbor: the route is what inbound policy left of the one
    /// received (the L flag, RFC 7854 §4.2), not the one received.
    pub post_policy: bool,
    /// Of a neighbor: the route is one the neighbor is sent, not one it
    /// sent (the O flag, RFC 8671 §4). With [`Self::post_policy`]: as
    /// outbound policy left it.
    pub out: bool,
    pub family: BmpFamily,
    pub nlri: BmpNlri,
    /// The path identifier, for a neighbor that sends them
    /// ([`PeerFamilies::add_path`]). Zero is one.
    pub path_id: Option<u32>,
    /// The attributes of the path, as the RIB holds them. `None`: the
    /// prefix is withdrawn.
    pub attr: Option<Arc<BgpAttr>>,
    /// The next hop of a row that keeps it apart from its attributes:
    /// the IPv6 one of an IPv4 unicast route that has one (RFC 8950),
    /// and the one of a VPN route. `None` for a row whose next hop is in
    /// its attributes — as that of an EVPN route is — or that has none.
    pub nexthop: Option<IpAddr>,
    /// The link-local address that follows [`Self::nexthop`] in the next
    /// hop of an IPv4 unicast route a neighbor is sent with both (RFC
    /// 8950 §3: 32 octets).
    pub link_local: Option<Ipv6Addr>,
    /// When the route changed. `None` for a row of the initial dump: the
    /// RIB does not record when a path was selected.
    pub time: Option<SystemTime>,
}

impl BmpRoute {
    /// What the Loc-RIB says about the route `key` of `family`: `row`
    /// is the path selected for it, `None` when it has none left.
    pub fn loc_rib(
        epoch: u32,
        family: BmpFamily,
        key: &impl RouteName,
        row: Option<&BgpRib>,
        time: Option<SystemTime>,
    ) -> Self {
        BmpRoute {
            peer: BmpPeerId::LocRib,
            epoch,
            post_policy: false,
            out: false,
            family,
            nlri: key.nlri(family, row),
            path_id: None,
            attr: row.map(|r| r.attr.clone()),
            nexthop: nexthop(family, row),
            link_local: None,
            time,
        }
    }
}

/// The next hop `row` keeps apart from its attributes
/// ([`BmpRoute::nexthop`]). A route of the other families has its next
/// hop in its attributes, whichever family that is of.
pub fn nexthop(family: BmpFamily, row: Option<&BgpRib>) -> Option<IpAddr> {
    let row = row?;
    match family {
        BmpFamily::Ipv4 => row.enhe_egress.map(|(nexthop, _)| IpAddr::V6(nexthop)),
        BmpFamily::VpnV4 | BmpFamily::VpnV6 => match row.nexthop.as_ref()? {
            VpnNexthop::V4(nexthop) => Some(nexthop.nhop),
            VpnNexthop::V6(nexthop) => Some(IpAddr::V6(nexthop.nhop)),
        },
        _ => None,
    }
}

/// What a path of a RIB says beside its NLRI: as [`BmpRoute::attr`] and
/// [`BmpRoute::nexthop`].
#[derive(Debug, Clone, Default)]
pub struct RoutePath {
    pub attr: Option<Arc<BgpAttr>>,
    pub nexthop: Option<IpAddr>,
    /// As [`BmpRoute::link_local`].
    pub link_local: Option<Ipv6Addr>,
}

/// One of the RIBs of a neighbor, as a session is told of it: whose it
/// is, under which announcement, and which of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NeighborRib {
    /// The neighbor, by `Peer::ident`.
    pub ident: usize,
    /// The epoch of its Peer Up.
    pub epoch: u32,
    pub families: PeerFamilies,
    /// The RIB after policy; before it otherwise.
    pub post_policy: bool,
    /// The neighbor's Adj-RIB-Out; its Adj-RIB-In otherwise.
    pub out: bool,
}

impl NeighborRib {
    /// The RIB of the neighbor `up` announced.
    pub fn of(ident: usize, up: &BmpPeerUp, post_policy: bool) -> Self {
        NeighborRib {
            ident,
            epoch: up.epoch,
            families: up.families,
            post_policy,
            out: false,
        }
    }

    /// What the neighbor `up` announced is sent, as outbound policy
    /// leaves it: its Adj-RIB-Out (RFC 8671 §5.1).
    pub fn sent(ident: usize, up: &BmpPeerUp) -> Self {
        NeighborRib {
            ident,
            epoch: up.epoch,
            families: up.families,
            post_policy: true,
            out: true,
        }
    }

    /// What the RIB says about the path `id` of the route `key` of
    /// `family`: `row` is the path, `None` when it is gone.
    pub fn route(
        self,
        family: BmpFamily,
        key: &impl RouteName,
        id: u32,
        row: Option<&BgpRib>,
        time: Option<SystemTime>,
    ) -> BmpRoute {
        let path = RoutePath {
            attr: row.map(|r| r.attr.clone()),
            nexthop: nexthop(family, row),
            link_local: None,
        };
        self.route_with(family, key.nlri(family, row), id, path, time)
    }

    /// [`Self::route`] from what the route and its path say themselves.
    pub fn route_with(
        self,
        family: BmpFamily,
        nlri: BmpNlri,
        id: u32,
        path: RoutePath,
        time: Option<SystemTime>,
    ) -> BmpRoute {
        BmpRoute {
            peer: BmpPeerId::Neighbor(self.ident),
            epoch: self.epoch,
            post_policy: self.post_policy,
            out: self.out,
            family,
            nlri,
            path_id: if self.out {
                self.families.path_id_sent(family, id)
            } else {
                self.families.path_id(family, id)
            },
            attr: path.attr,
            nexthop: path.nexthop,
            link_local: path.link_local,
            time,
        }
    }

    /// The End-of-RIB that closes the dump of `family` of the RIB.
    pub fn end_of_rib(self, family: BmpFamily) -> BmpEvent {
        BmpEvent::EndOfRib {
            peer: BmpPeerId::Neighbor(self.ident),
            epoch: self.epoch,
            post_policy: self.post_policy,
            out: self.out,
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
        /// As [`BmpRoute::post_policy`] and [`BmpRoute::out`]: which of
        /// a neighbor's RIBs.
        post_policy: bool,
        out: bool,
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
    /// The instance that says so is over: the task of a VRF has ended,
    /// or the VRF no longer reports to the target. Whatever it announced
    /// with [`BmpEvent::PeerUp`] on the session and did not take back
    /// ended with it — its Loc-RIB among it.
    InstanceGone,
}

/// A target task reporting to the BGP task. The default instance passes
/// the notices about a session on to the VRFs that report to the target.
#[derive(Debug, Clone)]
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
        tx: mpsc::Sender<Fed>,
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

/// The Peer Up of an Established session of the instance `scope` is of,
/// or `None` when the peer has no record of the two OPENs of the
/// connection the session runs on. A Peer Up without them cannot be sent,
/// and a session never reported up is never reported down.
pub fn peer_up(peer: &Peer, scope: BmpScope) -> Option<bmp_packet::PeerUp> {
    let conn = peer.primary_conn_id?;
    let sent_open = BgpPdu::new(peer.open_log.sent(conn)?).ok()?;
    let received_open = BgpPdu::new(peer.open_log.received(conn)?).ok()?;

    // The session's own addresses. A connection accepted on a dual-stack
    // socket names an IPv4 neighbor as an IPv4-mapped IPv6 address; BMP
    // wants the IPv4 one.
    let remote = peer.param.remote_addr;
    let local = peer.param.local_addr;
    let address = remote.map_or(peer.address, |a| a.ip()).to_canonical();

    let mut header = PerPeerHeader::new(scope.peer_type(), address, peer.remote_as, peer.remote_id);
    header.distinguisher = scope.distinguisher();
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
            | Why::RouterIdChange
            | Why::VrfDeleted => PeerDownReason::LocalNoNotification {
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
    down_now(&up.peer, cause.into_reason())
}

/// The Peer Down for a session that goes on and is no longer reported:
/// the instance it is of stopped reporting to the target (RFC 7854 §4.9,
/// reason 5).
pub fn peer_unmonitored(up: &bmp_packet::PeerUp) -> PeerDown {
    down_now(&up.peer, PeerDownReason::PeerDeconfigured)
}

/// The Peer Down for the peer `up` announced, of an instance that is
/// over ([`BmpEvent::InstanceGone`]). A neighbor: the task of its VRF
/// ended and the connection closed with it, without a NOTIFICATION. The
/// VRF's Loc-RIB: taken back as any Loc-RIB is (RFC 9069 §5.3).
pub fn peer_down_with_instance(up: &BmpPeerUp) -> PeerDown {
    match up.id {
        BmpPeerId::Neighbor(_) => {
            let reason = PeerDownReason::LocalNoNotification {
                fsm_event: FSM_EVENT_MANUAL_STOP,
            };
            down_now(&up.up.peer, reason)
        }
        BmpPeerId::LocRib => loc_rib::peer_down(&up.up),
    }
}

fn down_now(header: &PerPeerHeader, reason: PeerDownReason) -> PeerDown {
    let mut peer = header.clone();
    peer.set_time(SystemTime::now());
    PeerDown { peer, reason }
}
