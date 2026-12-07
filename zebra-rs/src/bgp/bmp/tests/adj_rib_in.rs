//! The Adj-RIBs-In on the wire (RFC 7854 §5): the two RIBs of each
//! neighbor, the dump a session starts with, and the changes that follow.

use std::collections::BTreeMap;
use std::net::Ipv6Addr;
use std::str::FromStr;

use bgp_packet::{
    As4Path, BgpAttr, BgpNexthop, Ipv4Nlri, Ipv6Nlri, MpReachAttr, MpUnreachAttr, Origin,
};
use bmp_packet::RouteMonitoring;
use ipnet::{IpNet, Ipv4Net};

use crate::bgp::route::{BgpRib, BgpRibType, ORIGINATED_PEER};

use super::super::adj_rib_in::DumpPeer;
use super::super::config::BmpView;
use super::super::event::{BmpEvent, BmpPeerId, PeerFamilies};
use super::super::update::tests::{decode, decode_add_path};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const V6: BmpFamily = BmpFamily::Ipv6;
const PRE: BmpView = BmpView::PrePolicy;
const POST: BmpView = BmpView::PostPolicy;

/// A target that is shown `views`.
fn showing(port: u16, views: &[(BmpFamily, BmpView)]) -> BmpTargetConfig {
    let mut config = config(port);
    for (family, view) in views {
        config.afi_safi.entry(*family).or_default().set(*view, true);
    }
    config
}

/// A session that carries IPv4 unicast, without path identifiers.
fn v4_only() -> PeerFamilies {
    PeerFamilies::new(Some(false), None)
}

/// A session that carries both families, without path identifiers.
fn both() -> PeerFamilies {
    PeerFamilies::new(Some(false), Some(false))
}

/// The attributes of a route of `prefix` from the neighbor `ident` with
/// AS path `path`: its next hop is the neighbor.
fn attr(ident: usize, prefix: IpNet, path: &str) -> BgpAttr {
    let nexthop = match prefix {
        IpNet::V4(_) => BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, ident as u8)),
        IpNet::V6(_) => BgpNexthop::Ipv6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, ident as u16)),
    };
    BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(path).unwrap()),
        nexthop: Some(nexthop),
        ..Default::default()
    }
}

/// A path the neighbor `ident` sent under the path identifier `id`.
fn row(ident: usize, id: u32, attr: &BgpAttr) -> BgpRib {
    BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, ident as u8),
        BgpRibType::EBGP,
        id,
        0,
        attr,
        None,
        None,
        false,
    )
}

impl Router {
    /// The session of the neighbor `ident` is Established and carries
    /// `families`: AS 65000 + `ident`, at 192.0.2.`ident`.
    fn neighbor(&mut self, ident: usize, families: PeerFamilies) {
        self.bmp.peer_up(ident, peer_up(ident as u8), families);
    }

    /// The neighbor sends `prefix` with AS path `path` under the path
    /// identifier `id`: into its Adj-RIB-In, as the receive path puts it
    /// there. Whether policy accepts it is [`Self::accept`].
    fn receive(&mut self, ident: usize, prefix: &str, id: u32, path: &str) {
        self.receive_via(ident, prefix, id, path, None);
    }

    /// [`Self::receive`] of an IPv4 route that comes with an IPv6 next
    /// hop (RFC 8950).
    fn receive_via(
        &mut self,
        ident: usize,
        prefix: &str,
        id: u32,
        path: &str,
        nexthop6: Option<Ipv6Addr>,
    ) {
        let prefix: IpNet = prefix.parse().unwrap();
        let attr = attr(ident, prefix, path);
        let mut stored = row(ident, id, &attr);
        stored.enhe_egress = nexthop6.map(|nexthop| (nexthop, 3));
        match prefix {
            IpNet::V4(prefix) => self.shard.adj_in_add_v4(ident, None, prefix, &stored),
            IpNet::V6(prefix) => self.shard.adj_in_add_v6(ident, prefix, &stored),
        }
    }

    /// Inbound policy accepts the path, leaving it the AS path `path`: it
    /// is a candidate.
    fn accept(&mut self, ident: usize, prefix: &str, id: u32, path: &str) {
        self.accept_via(ident, prefix, id, path, None);
    }

    fn accept_via(
        &mut self,
        ident: usize,
        prefix: &str,
        id: u32,
        path: &str,
        nexthop6: Option<Ipv6Addr>,
    ) {
        let prefix: IpNet = prefix.parse().unwrap();
        let mut candidate = row(ident, id, &attr(ident, prefix, path));
        candidate.enhe_egress = nexthop6.map(|nexthop| (nexthop, 3));
        match prefix {
            IpNet::V4(prefix) => {
                self.shard.v4.update(prefix, candidate);
            }
            IpNet::V6(prefix) => {
                self.shard.v6.update(prefix, candidate);
            }
        }
    }

    /// Inbound policy no longer accepts the path: it stays in the
    /// Adj-RIB-In and is no candidate.
    fn reject(&mut self, ident: usize, prefix: &str, id: u32) {
        match prefix.parse().unwrap() {
            IpNet::V4(prefix) => {
                self.shard.v4.remove(prefix, id, ident);
                self.shard.v4.select_best_path(prefix);
            }
            IpNet::V6(prefix) => {
                self.shard.v6.remove(prefix, id, ident);
                self.shard.v6.select_best_path(prefix);
            }
        }
    }

    /// The neighbor withdraws the path.
    fn withdraw(&mut self, ident: usize, prefix: &str, id: u32) {
        match prefix.parse().unwrap() {
            IpNet::V4(prefix) => {
                self.shard.adj_in_remove_v4(ident, None, prefix, id);
            }
            IpNet::V6(prefix) => {
                self.shard.adj_in_remove_v6(ident, prefix, id);
            }
        }
        self.reject(ident, prefix, id);
    }

    /// The neighbor `ident` as a session that opens now is told of it.
    fn dump_peer(&self, ident: usize) -> (usize, DumpPeer) {
        let up = &self.bmp.peers[&ident];
        let peer = DumpPeer {
            epoch: up.epoch,
            families: up.families,
        };
        (ident, peer)
    }
}

/// What a message says, in a line. A Route Monitoring message: whose RIB
/// — `65002/pre` and `65002/post` for the two of the neighbor in AS
/// 65002, `loc` for the Loc-RIB — then `+prefix path=…` for a route,
/// `-prefix` for a withdraw, `eor <family>`. With `add_path` the UPDATE
/// is read as a station reads that of a neighbor that sends path
/// identifiers, and each prefix is followed by `#<identifier>`.
fn said_as(message: &BmpMessage, add_path: bool) -> String {
    let monitoring = match message {
        BmpMessage::RouteMonitoring(monitoring) => monitoring,
        BmpMessage::PeerUp(up) => return format!("up {}", up.peer.asn),
        BmpMessage::PeerDown(down) => return format!("down {}", down.peer.asn),
        _ => return format!("message of type {}", message.typ()),
    };
    let whose = match monitoring.peer.peer_type {
        PeerType::LocRibInstance => "loc".to_string(),
        _ if monitoring.peer.flags.post_policy() => format!("{}/post", monitoring.peer.asn),
        _ => format!("{}/pre", monitoring.peer.asn),
    };
    let update = if add_path {
        decode_add_path(&monitoring.update)
    } else {
        decode(&monitoring.update)
    };
    let named = |prefix: String, id: u32| {
        if add_path {
            format!("{prefix}#{id}")
        } else {
            prefix
        }
    };
    let path = update
        .bgp_attr
        .as_ref()
        .and_then(|attr| attr.aspath.as_ref())
        .map(|path| path.to_string())
        .unwrap_or_default();
    let what = if let Some(withdrawn) = update.ipv4_withdraw.first() {
        format!("-{}", named(withdrawn.prefix.to_string(), withdrawn.id))
    } else if let Some(nlri) = update.ipv4_update.first() {
        format!("+{} path={path}", named(nlri.prefix.to_string(), nlri.id))
    } else {
        match (&update.mp_withdraw, &update.mp_update) {
            (Some(MpUnreachAttr::Ipv6Nlri(withdrawn)), _) => format!(
                "-{}",
                named(withdrawn[0].prefix.to_string(), withdrawn[0].id)
            ),
            (Some(MpUnreachAttr::Ipv6Eor), _) => "eor ipv6".to_string(),
            (_, Some(MpReachAttr::Ipv6 { updates, .. })) => format!(
                "+{} path={path}",
                named(updates[0].prefix.to_string(), updates[0].id)
            ),
            (_, Some(MpReachAttr::Ipv4 { nhop, updates, .. })) => format!(
                "+{} via {nhop} path={path}",
                named(updates[0].prefix.to_string(), updates[0].id)
            ),
            _ => "eor ipv4".to_string(),
        }
    };
    format!("{whose} {what}")
}

fn said(message: &BmpMessage) -> String {
    said_as(message, false)
}

/// The next `count` messages, each in a line.
async fn read(conn: &mut Conn, count: usize) -> Vec<String> {
    let mut all = Vec::new();
    for _ in 0..count {
        all.push(said(&conn.expect().await));
    }
    all
}

async fn read_add_path(conn: &mut Conn, count: usize) -> Vec<String> {
    let mut all = Vec::new();
    for _ in 0..count {
        all.push(said_as(&conn.expect().await, true));
    }
    all
}

async fn monitorings(conn: &mut Conn, count: usize) -> Vec<RouteMonitoring> {
    let mut all = Vec::new();
    for _ in 0..count {
        let message = conn.expect().await;
        let BmpMessage::RouteMonitoring(monitoring) = message else {
            panic!("a Route Monitoring message, not {message:?}");
        };
        all.push(monitoring);
    }
    all
}

/// The session to `station` opens: the Initiation is read, and the Peer
/// Up of each neighbor in `neighbors`, named by AS. The dump is not yet.
async fn opened(router: &mut Router, station: &Station, neighbors: &[u32]) -> Conn {
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    for asn in neighbors {
        assert_eq!(said(&conn.expect().await), format!("up {asn}"));
    }
    conn
}

/// RFC 7854 §3.3: after the Peer Ups, the routes of every neighbor that
/// is Established, and an End-of-RIB for each. First what each sent, a
/// neighbor at a time; then what policy left of it, a family at a time.
#[tokio::test]
async fn a_session_opens_with_the_adj_ribs_in_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    router.neighbor(3, both());
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    // Policy denies this one: it is in the Adj-RIB-In and no candidate.
    router.receive(2, "10.2.0.0/16", 0, "65002 65009");
    // Policy changes this one.
    router.receive(3, "10.1.0.0/16", 0, "65003");
    router.accept(3, "10.1.0.0/16", 0, "65003 65003");
    router.receive(3, "2001:db8:1::/48", 0, "65003");
    router.accept(3, "2001:db8:1::/48", 0, "65003");
    // A candidate that is nobody's: a route the router originates.
    router.accept(ORIGINATED_PEER, "10.9.0.0/16", 0, "");
    // The turn ends with no session: there is nobody to tell.
    router.upkeep();

    router.add(
        "c1",
        showing(
            station.port(),
            &[(V4, PRE), (V4, POST), (V6, PRE), (V6, POST)],
        ),
    );
    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;

    let dumped = monitorings(&mut conn, 13).await;
    for monitoring in &dumped {
        // The header is the neighbor's Peer Up's, the L flag apart; when
        // a row of the dump was received is not known (RFC 7854 §4.2).
        assert_eq!(monitoring.peer.peer_type, PeerType::GlobalInstance);
        let last = (monitoring.peer.asn - 65000) as u8;
        assert_eq!(
            monitoring.peer.address,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
        );
        assert_eq!(monitoring.peer.bgp_id, Ipv4Addr::new(10, 0, 0, last));
        assert_eq!(monitoring.peer.time(), None);
        assert!(!monitoring.peer.flags.legacy_as_path());
        assert!(!monitoring.peer.flags.adj_rib_out());
    }
    let said: Vec<String> = dumped
        .into_iter()
        .map(|monitoring| said(&BmpMessage::RouteMonitoring(monitoring)))
        .collect();
    assert_eq!(
        said,
        [
            "65002/pre +10.1.0.0/16 path=65002",
            "65002/pre +10.2.0.0/16 path=65002 65009",
            "65002/pre eor ipv4",
            "65003/pre +10.1.0.0/16 path=65003",
            "65003/pre eor ipv4",
            "65003/pre +2001:db8:1::/48 path=65003",
            "65003/pre eor ipv6",
            "65002/post +10.1.0.0/16 path=65002",
            "65003/post +10.1.0.0/16 path=65003 65003",
            "65002/post eor ipv4",
            "65003/post eor ipv4",
            "65003/post +2001:db8:1::/48 path=65003",
            "65003/post eor ipv6",
        ]
    );
    assert!(!router.target("c1").dump_running());
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 7)));
}

/// A neighbor that is up and has sent nothing has an empty RIB, and an
/// End-of-RIB says so. After the dump each change is reported in the
/// view it is a change of.
#[tokio::test]
async fn what_a_neighbor_sends_is_reported_before_and_after_policy() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/pre eor ipv4", "65002/post eor ipv4"]
    );

    // A route arrives and policy lets it through: both views, what was
    // received first. A change is stamped with its time.
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.upkeep();
    let learned = monitorings(&mut conn, 2).await;
    assert!(learned.iter().all(|m| m.peer.time().is_some()));
    let learned: Vec<String> = learned
        .into_iter()
        .map(|m| said(&BmpMessage::RouteMonitoring(m)))
        .collect();
    assert_eq!(
        learned,
        [
            "65002/pre +10.1.0.0/16 path=65002",
            "65002/post +10.1.0.0/16 path=65002",
        ]
    );

    // One that policy denies is in the first view only: the next thing
    // said is of another route. One that policy changes is in the
    // second view as policy left it.
    router.receive(2, "10.2.0.0/16", 0, "65002 65009");
    router.upkeep();
    router.receive(2, "10.3.0.0/16", 0, "65002");
    router.accept(2, "10.3.0.0/16", 0, "65002 65002 65002");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "65002/pre +10.2.0.0/16 path=65002 65009",
            "65002/pre +10.3.0.0/16 path=65002",
            "65002/post +10.3.0.0/16 path=65002 65002 65002",
        ]
    );

    // A soft reset under a new policy: nothing was received, so the
    // first view has nothing to say. The second gains the route that is
    // accepted now, says nothing of the one that stays as it was, and
    // loses the one that is denied now.
    router.accept(2, "10.2.0.0/16", 0, "65002 65009");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.upkeep();
    router.reject(2, "10.3.0.0/16", 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/post +10.2.0.0/16 path=65002 65009",
            "65002/post -10.3.0.0/16",
        ]
    );

    // A path that changes twice within a turn is reported once, as it
    // is at the end of the turn. A withdraw takes it out of both views.
    router.accept(2, "10.1.0.0/16", 0, "65002 65007");
    router.accept(2, "10.1.0.0/16", 0, "65002 65008");
    router.upkeep();
    router.withdraw(2, "10.1.0.0/16", 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "65002/post +10.1.0.0/16 path=65002 65008",
            "65002/pre -10.1.0.0/16",
            "65002/post -10.1.0.0/16",
        ]
    );
}

/// What was received is the neighbor's Adj-RIB-In, and the station is
/// told when that changes. A route the neighbor sends again as it is — a
/// route refresh sends every one — says nothing; neither does the
/// withdrawal of a route the router never kept, as one it refused for its
/// own AS in the path. The next thing said is a change.
#[tokio::test]
async fn what_was_received_is_told_when_the_adj_rib_in_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, both());
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.receive(2, "2001:db8:1::/48", 0, "65002");
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V6, PRE)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre +10.1.0.0/16 path=65002",
            "65002/pre eor ipv4",
            "65002/pre +2001:db8:1::/48 path=65002",
            "65002/pre eor ipv6",
        ]
    );

    // Both again, as they are; and two withdrawals of routes that are
    // not there.
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.receive(2, "2001:db8:1::/48", 0, "65002");
    router.withdraw(2, "10.9.0.0/16", 0);
    router.withdraw(2, "2001:db8:9::/48", 0);
    assert!(router.shard.bmp_received.is_empty());
    router.upkeep();

    // With other attributes it is a change, and so is its going.
    router.receive(2, "10.1.0.0/16", 0, "65002 65009");
    router.receive(2, "2001:db8:1::/48", 0, "65002 65009");
    router.upkeep();
    router.withdraw(2, "10.1.0.0/16", 0);
    router.withdraw(2, "2001:db8:1::/48", 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre +10.1.0.0/16 path=65002 65009",
            "65002/pre +2001:db8:1::/48 path=65002 65009",
            "65002/pre -10.1.0.0/16",
            "65002/pre -2001:db8:1::/48",
        ]
    );
}

/// A target shown what policy left of IPv4 is sent that: not what was
/// received, and nothing of IPv6.
#[tokio::test]
async fn a_target_shown_one_view_is_sent_that_view() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, both());
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.receive(2, "2001:db8:1::/48", 0, "65002");
    router.accept(2, "2001:db8:1::/48", 0, "65002");
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, POST)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/post +10.1.0.0/16 path=65002", "65002/post eor ipv4"]
    );
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 1)));

    // An IPv6 route, and an IPv4 one that policy denies: neither is the
    // target's to see. The next thing it is sent is the IPv4 route that
    // policy accepts, and of that only what policy left.
    router.receive(2, "2001:db8:2::/48", 0, "65002");
    router.accept(2, "2001:db8:2::/48", 0, "65002");
    router.receive(2, "10.2.0.0/16", 0, "65002");
    router.upkeep();
    router.receive(2, "10.3.0.0/16", 0, "65002");
    router.accept(2, "10.3.0.0/16", 0, "65002 65002");
    router.upkeep();
    router.withdraw(2, "10.3.0.0/16", 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/post +10.3.0.0/16 path=65002 65002",
            "65002/post -10.3.0.0/16",
        ]
    );
}

/// The other way round: a target shown what was received of IPv6.
#[tokio::test]
async fn a_target_shown_what_was_received_is_not_sent_what_policy_left() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, both());
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.receive(2, "2001:db8:1::/48", 0, "65002");
    router.accept(2, "2001:db8:1::/48", 0, "65002 65002");
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V6, PRE)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre +2001:db8:1::/48 path=65002",
            "65002/pre eor ipv6"
        ]
    );

    // An IPv4 route, and a change policy alone makes to an IPv6 one.
    router.receive(2, "10.2.0.0/16", 0, "65002");
    router.accept(2, "10.2.0.0/16", 0, "65002");
    router.accept(2, "2001:db8:1::/48", 0, "65002 65002 65002");
    router.upkeep();
    router.receive(2, "2001:db8:3::/48", 0, "65002 65003");
    router.accept(2, "2001:db8:3::/48", 0, "65002 65003");
    router.upkeep();
    router.withdraw(2, "2001:db8:3::/48", 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre +2001:db8:3::/48 path=65002 65003",
            "65002/pre -2001:db8:3::/48",
        ]
    );
}

/// Each target is sent what it is shown, whatever another is.
#[tokio::test]
async fn two_targets_are_each_sent_their_own_views() {
    let first = Station::new().await;
    let second = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    router.add("c1", showing(first.port(), &[(V4, PRE)]));
    router.add("c2", showing(second.port(), &[(V4, POST)]));
    let mut conn1 = first.accept().await;
    let mut conn2 = second.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(router.notice().await, "up");
    for conn in [&mut conn1, &mut conn2] {
        assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
        assert_eq!(said(&conn.expect().await), "up 65002");
    }
    router.dump("c1").await;
    router.dump("c2").await;
    assert_eq!(said(&conn1.expect().await), "65002/pre eor ipv4");
    assert_eq!(said(&conn2.expect().await), "65002/post eor ipv4");

    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002 65002");
    router.upkeep();
    router.withdraw(2, "10.1.0.0/16", 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn1, 2).await,
        [
            "65002/pre +10.1.0.0/16 path=65002",
            "65002/pre -10.1.0.0/16"
        ]
    );
    assert_eq!(
        read(&mut conn2, 2).await,
        [
            "65002/post +10.1.0.0/16 path=65002 65002",
            "65002/post -10.1.0.0/16"
        ]
    );
}

/// A neighbor whose session comes up after the BMP session opened is in
/// no dump and gets no End-of-RIB: its Adj-RIB-In is empty at its Peer
/// Up, and what it sends is reported as it arrives.
#[tokio::test]
async fn a_neighbor_that_comes_up_later_is_reported_as_it_sends() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = opened(&mut router, &station, &[]).await;
    assert!(!router.target("c1").dump_running(), "nobody to dump");
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 0)));

    router.neighbor(2, v4_only());
    assert_eq!(said(&conn.expect().await), "up 65002");
    assert!(!router.target("c1").dump_running());

    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.upkeep();
    router.withdraw(2, "10.1.0.0/16", 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre +10.1.0.0/16 path=65002",
            "65002/post +10.1.0.0/16 path=65002",
            "65002/pre -10.1.0.0/16",
            "65002/post -10.1.0.0/16",
        ]
    );
}

/// A session that ends before the dump reaches its neighbor: the Peer
/// Down took the neighbor's routes, and the dump has nothing of it —
/// no route and no End-of-RIB — whatever its tables still hold.
#[tokio::test]
async fn a_neighbor_that_went_down_is_not_dumped() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    router.neighbor(3, v4_only());
    for ident in [2, 3] {
        let path = format!("6500{ident}");
        router.receive(ident, "10.1.0.0/16", 0, &path);
        router.accept(ident, "10.1.0.0/16", 0, &path);
    }
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;

    // With shard workers the sweep of its tables comes a moment later:
    // here they hold its routes throughout.
    router.bmp.peer_down(2, connection_failed());
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 5).await,
        [
            "down 65002",
            "65003/pre +10.1.0.0/16 path=65003",
            "65003/pre eor ipv4",
            "65003/post +10.1.0.0/16 path=65003",
            "65003/post eor ipv4",
        ]
    );
    // Not walked either: the target task would have dropped the rows,
    // but they were never queued.
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 2)));
}

/// A neighbor that went down and came up again before the dump reached
/// it is another announcement: the dump, which is of the one the session
/// opened with, has nothing of it, and what the new session sends is
/// reported as it arrives.
#[tokio::test]
async fn a_neighbor_that_came_up_again_is_not_dumped_as_the_one_it_was() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;

    router.bmp.peer_down(2, connection_failed());
    router.neighbor(2, v4_only());
    router.dump("c1").await;
    assert_eq!(read(&mut conn, 2).await, ["down 65002", "up 65002"]);
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 0)));

    router.receive(2, "10.2.0.0/16", 0, "65002");
    router.accept(2, "10.2.0.0/16", 0, "65002");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre +10.2.0.0/16 path=65002",
            "65002/post +10.2.0.0/16 path=65002",
        ]
    );
}

/// A neighbor that sends path identifiers (ADD-PATH) is reported with
/// them, zero included, in the dump and after it: a station reads the
/// UPDATEs as the neighbor's OPENs say. Each path of a prefix is a route
/// of its own.
#[tokio::test]
async fn the_paths_of_an_add_path_neighbor_keep_their_identifiers() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, PeerFamilies::new(Some(true), None));
    router.receive(2, "10.1.0.0/16", 0, "65002");
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.receive(2, "10.1.0.0/16", 7, "65002 65007");
    router.accept(2, "10.1.0.0/16", 7, "65002 65007");
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read_add_path(&mut conn, 6).await,
        [
            "65002/pre +10.1.0.0/16#0 path=65002",
            "65002/pre +10.1.0.0/16#7 path=65002 65007",
            "65002/pre eor ipv4",
            "65002/post +10.1.0.0/16#0 path=65002",
            "65002/post +10.1.0.0/16#7 path=65002 65007",
            "65002/post eor ipv4",
        ]
    );

    router.receive(2, "10.1.0.0/16", 9, "65002 65009");
    router.accept(2, "10.1.0.0/16", 9, "65002 65009");
    router.upkeep();
    router.withdraw(2, "10.1.0.0/16", 7);
    router.upkeep();
    assert_eq!(
        read_add_path(&mut conn, 4).await,
        [
            "65002/pre +10.1.0.0/16#9 path=65002 65009",
            "65002/post +10.1.0.0/16#9 path=65002 65009",
            "65002/pre -10.1.0.0/16#7",
            "65002/post -10.1.0.0/16#7",
        ]
    );
}

/// An IPv4 route that came with an IPv6 next hop (RFC 8950) is reported
/// with it, in MP_REACH_NLRI, in both views, in the dump and after it.
#[tokio::test]
async fn an_ipv4_route_with_an_ipv6_next_hop_keeps_it_in_both_views() {
    let station = Station::new().await;
    let mut router = Router::new();
    let nexthop: Ipv6Addr = "fe80::2".parse().unwrap();
    router.neighbor(2, v4_only());
    router.receive_via(2, "10.1.0.0/16", 0, "65002", Some(nexthop));
    router.accept_via(2, "10.1.0.0/16", 0, "65002", Some(nexthop));
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre +10.1.0.0/16 via fe80::2 path=65002",
            "65002/pre eor ipv4",
            "65002/post +10.1.0.0/16 via fe80::2 path=65002",
            "65002/post eor ipv4",
        ]
    );

    router.receive_via(2, "10.2.0.0/16", 0, "65002", Some(nexthop));
    router.accept_via(2, "10.2.0.0/16", 0, "65002", Some(nexthop));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre +10.2.0.0/16 via fe80::2 path=65002",
            "65002/post +10.2.0.0/16 via fe80::2 path=65002",
        ]
    );
}

/// At N>1 the pool accepts and main's table mirrors it: what policy left
/// of a neighbor's routes is reported from the mirror.
#[tokio::test]
async fn what_the_pool_accepts_is_reported_from_the_mirror() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    router.add("c1", showing(station.port(), &[(V4, POST)]));
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(said(&conn.expect().await), "65002/post eor ipv4");

    let prefix: Ipv4Net = "10.1.0.0/16".parse().unwrap();
    let net = IpNet::V4(prefix);
    let first = row(2, 0, &attr(2, net, "65002"));
    router
        .shard
        .mirror_v4(prefix, Some(&first), &[], Some(&first));
    router.upkeep();
    // The same row again, as a soft reset that changes nothing sends it.
    router.shard.mirror_v4(
        prefix,
        Some(&first),
        std::slice::from_ref(&first),
        Some(&first),
    );
    router.upkeep();
    // Then with another AS path, then gone.
    let second = row(2, 0, &attr(2, net, "65002 65009"));
    router.shard.mirror_v4(
        prefix,
        Some(&second),
        std::slice::from_ref(&first),
        Some(&second),
    );
    router.upkeep();
    router
        .shard
        .mirror_v4(prefix, None, std::slice::from_ref(&second), None);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "65002/post +10.1.0.0/16 path=65002",
            "65002/post +10.1.0.0/16 path=65002 65009",
            "65002/post -10.1.0.0/16",
        ]
    );
}

/// With shard workers holding the IPv4 Adj-RIBs-In, what was received of
/// IPv4 is not sent at all: no dump of it, no End-of-RIB that would
/// close a dump that was never made, and no change. Everything else is.
#[tokio::test]
async fn a_view_that_is_withheld_is_neither_dumped_nor_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    // As `Bgp::apply_bmp_commit_diff` leaves things with a shard pool.
    router.bmp.received_v4_withheld = true;
    router.shard.bmp_received.set_enabled(V4, false);
    router.neighbor(2, both());
    router.accept(2, "10.1.0.0/16", 0, "65002");
    router.receive(2, "2001:db8:1::/48", 0, "65002");
    router.upkeep();
    router.add(
        "c1",
        showing(station.port(), &[(V4, PRE), (V4, POST), (V6, PRE)]),
    );
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre +2001:db8:1::/48 path=65002",
            "65002/pre eor ipv6",
            "65002/post +10.1.0.0/16 path=65002",
            "65002/post eor ipv4",
        ]
    );

    router.receive(2, "10.2.0.0/16", 0, "65002");
    router.accept(2, "10.2.0.0/16", 0, "65002");
    router.upkeep();
    router.receive(2, "2001:db8:2::/48", 0, "65002");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/post +10.2.0.0/16 path=65002",
            "65002/pre +2001:db8:2::/48 path=65002",
        ]
    );
}

/// The events a queue holds, taken off it.
fn drain(rx: &mut mpsc::Receiver<BmpEvent>, into: &mut Vec<BmpEvent>) {
    while let Ok(event) = rx.try_recv() {
        into.push(event);
    }
}

/// An event in a line, as [`said`] has a message: `pre +prefix`,
/// `post -prefix`, `pre eor`.
fn event_said(event: &BmpEvent) -> String {
    let view = |post_policy: bool| if post_policy { "post" } else { "pre" };
    match event {
        BmpEvent::Route(route) => format!(
            "{} {}{}",
            view(route.post_policy),
            if route.attr.is_some() { '+' } else { '-' },
            route.prefix
        ),
        BmpEvent::EndOfRib { post_policy, .. } => format!("{} eor", view(*post_policy)),
        BmpEvent::PeerUp(_) => "up".to_string(),
        BmpEvent::PeerDown { .. } => "down".to_string(),
    }
}

/// The dump of the Adj-RIBs-In takes half the queue, as the Loc-RIB's
/// does, waits for room, and sends every route once, in the table's
/// order, each table closed by its End-of-RIB.
#[tokio::test]
async fn the_dump_takes_half_the_queue_and_waits_for_room() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    for third in 0..10 {
        let prefix = format!("10.{third}.0.0/16");
        router.receive(2, &prefix, 0, "65002");
        router.accept(2, &prefix, 0, "65002");
    }
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let _conn = station.accept().await;
    assert_eq!(router.notice().await, "up");

    // A queue of eight that nothing reads but this test, in place of the
    // session's own.
    let (tx, mut rx) = mpsc::channel(8);
    let peer = router.dump_peer(2);
    let handle = router.bmp.targets.get_mut("c1").unwrap();
    handle.attach(u64::MAX, tx);
    assert!(handle.adj_in_start([peer].into_iter(), true));

    // Half of eight is four.
    router.bmp.dump_tick(&router.shard);
    assert_eq!(router.target("c1").queued(), 4);
    assert_eq!(router.target("c1").adj_in_dump(), Some((true, 4)));
    // No room: nothing is queued, and nothing is skipped.
    router.bmp.dump_tick(&router.shard);
    assert_eq!(router.target("c1").queued(), 4);
    assert_eq!(router.target("c1").adj_in_dump(), Some((true, 4)));

    // Two are written: there is room for two more.
    let mut read = Vec::new();
    for _ in 0..2 {
        read.push(rx.recv().await.unwrap());
    }
    router.bmp.dump_tick(&router.shard);
    assert_eq!(router.target("c1").queued(), 4);
    assert_eq!(router.target("c1").adj_in_dump(), Some((true, 6)));

    // Read on until the dump is through.
    while router.target("c1").dump_running() {
        drain(&mut rx, &mut read);
        assert!(read.len() <= 100, "the dump goes round in circles");
        router.bmp.dump_tick(&router.shard);
    }
    drain(&mut rx, &mut read);
    let said: Vec<String> = read.iter().map(event_said).collect();
    let mut expected: Vec<String> = Vec::new();
    for view in ["pre", "post"] {
        expected.extend((0..10).map(|third| format!("{view} +10.{third}.0.0/16")));
        expected.push(format!("{view} eor"));
    }
    assert_eq!(said, expected, "every route once, in the table's order");
    assert_eq!(router.target("c1").overruns, 0);
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 20)));
    // Half the queue, and the End-of-RIB that closes a table.
    assert!(router.target("c1").queue_peak().0 <= 5);
}

/// One walk of the candidate paths serves every neighbor, so a prefix
/// may hold several routes to send. A chunk stops at the prefix that
/// fills it, and the End-of-RIBs of the neighbors wait for a chunk of
/// their own: the queue is never overrun.
#[tokio::test]
async fn a_walk_shared_by_many_neighbors_stays_within_the_queue() {
    let station = Station::new().await;
    let mut router = Router::new();
    for ident in [2, 3, 4] {
        router.neighbor(ident, v4_only());
        for third in 0..6 {
            let prefix = format!("10.{third}.0.0/16");
            router.accept(ident, &prefix, 0, &format!("6500{ident}"));
        }
    }
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, POST)]));
    let _conn = station.accept().await;
    assert_eq!(router.notice().await, "up");

    let (tx, mut rx) = mpsc::channel(8);
    let peers = [
        router.dump_peer(2),
        router.dump_peer(3),
        router.dump_peer(4),
    ];
    let handle = router.bmp.targets.get_mut("c1").unwrap();
    handle.attach(u64::MAX, tx);
    assert!(handle.adj_in_start(peers.into_iter(), true));

    // Room for four: the first prefix gives three routes, the second
    // takes the chunk past four, and the third waits.
    router.bmp.dump_tick(&router.shard);
    assert_eq!(router.target("c1").queued(), 6);

    let mut read = Vec::new();
    let mut turns = 0;
    while router.target("c1").dump_running() {
        drain(&mut rx, &mut read);
        turns += 1;
        assert!(turns <= 100, "the dump goes round in circles");
        router.bmp.dump_tick(&router.shard);
        assert!(router.target("c1").is_up(), "the queue was overrun");
    }
    drain(&mut rx, &mut read);
    assert_eq!(router.target("c1").overruns, 0);

    let routes: Vec<(String, usize)> = read
        .iter()
        .filter_map(|event| match event {
            BmpEvent::Route(route) => {
                let BmpPeerId::Neighbor(ident) = route.peer else {
                    panic!("a neighbor's route");
                };
                Some((route.prefix.to_string(), ident))
            }
            _ => None,
        })
        .collect();
    let mut expected = Vec::new();
    for third in 0..6 {
        for ident in [2, 3, 4] {
            expected.push((format!("10.{third}.0.0/16"), ident));
        }
    }
    assert_eq!(routes, expected, "every route once");
    // The three End-of-RIBs come last, a neighbor each, in a chunk that
    // holds nothing else.
    let ends: Vec<BmpPeerId> = read
        .iter()
        .filter_map(|event| match event {
            BmpEvent::EndOfRib {
                peer,
                post_policy: true,
                family: BmpFamily::Ipv4,
                ..
            } => Some(*peer),
            _ => None,
        })
        .collect();
    assert_eq!(
        ends,
        [
            BmpPeerId::Neighbor(2),
            BmpPeerId::Neighbor(3),
            BmpPeerId::Neighbor(4)
        ]
    );
    assert!(
        read[read.len() - 3..]
            .iter()
            .all(|event| matches!(event, BmpEvent::EndOfRib { .. }))
    );
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 18)));
}

/// A change during the dump is not held back, and the dump is not
/// disturbed by it: the station ends up with both RIBs as they are.
#[tokio::test]
async fn a_change_during_the_dump_is_reported_at_once() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, v4_only());
    for third in 0..20 {
        let prefix = format!("10.{third}.0.0/16");
        router.receive(2, &prefix, 0, "65002");
        router.accept(2, &prefix, 0, "65002");
    }
    router.upkeep();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let _conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    // A queue with room for the changes beside the half the dump takes.
    let (tx, mut rx) = mpsc::channel(32);
    let peer = router.dump_peer(2);
    let handle = router.bmp.targets.get_mut("c1").unwrap();
    handle.attach(u64::MAX, tx);
    assert!(handle.adj_in_start([peer].into_iter(), true));
    router.bmp.dump_tick(&router.shard);
    assert_eq!(router.target("c1").adj_in_dump(), Some((true, 16)));

    // The dump stands after 10.15.0.0/16 of what was received. One
    // prefix behind it is withdrawn, one ahead of it changes, one ahead
    // of it goes, one comes, and policy alone drops one.
    router.withdraw(2, "10.0.0.0/16", 0);
    router.receive(2, "10.17.0.0/16", 0, "65002 65009");
    router.accept(2, "10.17.0.0/16", 0, "65002 65009");
    router.withdraw(2, "10.18.0.0/16", 0);
    router.receive(2, "10.20.0.0/16", 0, "65002");
    router.accept(2, "10.20.0.0/16", 0, "65002");
    router.reject(2, "10.2.0.0/16", 0);

    // The two RIBs as the station holds them: (view, prefix) → AS path.
    let mut held: BTreeMap<(bool, String), String> = BTreeMap::new();
    let mut ends = 0;
    let mut turns = 0;
    loop {
        while let Ok(event) = rx.try_recv() {
            match event {
                BmpEvent::Route(route) => {
                    let key = (route.post_policy, route.prefix.to_string());
                    match route.attr {
                        Some(attr) => {
                            let path = attr.aspath.as_ref().unwrap().to_string();
                            held.insert(key, path);
                        }
                        None => {
                            held.remove(&key);
                        }
                    }
                }
                BmpEvent::EndOfRib { .. } => ends += 1,
                _ => {}
            }
        }
        assert!(router.target("c1").is_up(), "the queue was overrun");
        if !router.target("c1").dump_running() {
            break;
        }
        turns += 1;
        assert!(turns <= 100, "the dump goes round in circles");
        router.upkeep();
        router.bmp.dump_tick(&router.shard);
    }
    assert_eq!(ends, 2, "one End-of-RIB per view");

    let mut expected: BTreeMap<(bool, String), String> = BTreeMap::new();
    for third in (1..=20).filter(|third| *third != 18) {
        let prefix = format!("10.{third}.0.0/16");
        let path = if third == 17 { "65002 65009" } else { "65002" };
        expected.insert((false, prefix.clone()), path.to_string());
        if third != 2 {
            expected.insert((true, prefix), path.to_string());
        }
    }
    assert_eq!(held, expected);
}

mod instance {
    use bgp_packet::{
        AddPathSendReceive, AddPathValue, Afi, AfiSafi, BgpCap, CapMultiProtocol, Safi,
        UpdatePacket,
    };
    use bytes::BytesMut;

    use crate::bgp::inst::Bgp;
    use crate::bgp::policy::PolicyListValue;
    use crate::config::{Args, ConfigOp};
    use crate::policy::{PolicyAction, PolicyList};
    use crate::rib::api::RibRx;
    use crate::rib::nht::NexthopResolution;

    use super::super::instance::{
        NEIGHBOR, close_with_notification, config, configure_neighbor, fresh_bgp, neighbor,
        run_until, session_comes_up, session_comes_up_with, set, station_session, target_to,
    };
    use super::*;

    /// `afi-safi <family> <view>` of the target `c1`, staged.
    fn view(bgp: &mut Bgp, family: &str, view: &str) {
        set(bgp, "/router/bgp/bmp/target/afi-safi", &["c1", family]);
        let path = format!("/router/bgp/bmp/target/afi-safi/{view}");
        set(bgp, &path, &["c1", family]);
    }

    fn unview(bgp: &mut Bgp, family: &str, view: &str) {
        let path = format!("/router/bgp/bmp/target/afi-safi/{view}");
        config(bgp, ConfigOp::Delete, &path, &["c1", family]);
    }

    /// Take the dump's wake-ups, as the loop's `tick_rx` arm does.
    async fn dump(bgp: &mut Bgp) {
        let started = std::time::Instant::now();
        while bgp.bmp.targets["c1"].dump_running() {
            assert!(started.elapsed() < PATIENCE, "the dump does not end");
            timeout(PATIENCE, bgp.bmp.tick_rx.recv())
                .await
                .expect("the dump wakes the BGP task")
                .unwrap();
            bgp.bmp.dump_tick(&bgp.shard);
        }
    }

    /// An UPDATE as the neighbor sends it: one IPv4 prefix, AS path
    /// 65002, next hop `nexthop`. Two-octet AS numbers: the neighbor's
    /// OPEN did not offer four.
    fn update(prefix: &str, nexthop: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            nexthop: Some(BgpNexthop::Ipv4(nexthop.parse().unwrap())),
            ..Default::default()
        });
        packet.ipv4_update.push(Ipv4Nlri {
            id: 0,
            prefix: prefix.parse().unwrap(),
        });
        packet.try_emit().unwrap()
    }

    fn withdraw(prefix: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.ipv4_withdraw.push(Ipv4Nlri {
            id: 0,
            prefix: prefix.parse().unwrap(),
        });
        packet.try_emit().unwrap()
    }

    /// Whether the neighbor's Adj-RIB-In holds `prefix`.
    fn received(bgp: &Bgp, prefix: &str) -> bool {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        bgp.shard
            .adj_in(neighbor(bgp).ident)
            .is_some_and(|adj_in| adj_in.v4.0.contains_key(&prefix))
    }

    /// Whether the neighbor has a candidate path for `prefix`.
    fn accepted(bgp: &Bgp, prefix: &str) -> bool {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        !bgp.shard.v4.candidates(prefix).is_empty()
    }

    /// Bind an inbound policy that denies everything to the neighbor, or
    /// take it away, as the policy actor's answer does.
    fn deny_all(bgp: &mut Bgp, on: bool) {
        let ident = neighbor(bgp).ident;
        let policy = if on {
            let mut deny = PolicyList::default();
            deny.entry(10).action = PolicyAction::Deny;
            PolicyListValue {
                name: Some("IN".to_string()),
                policy_list: Some(deny),
            }
        } else {
            PolicyListValue::default()
        };
        bgp.peers
            .get_mut_by_idx(ident)
            .unwrap()
            .policy_list_legacy
            .input = policy;
        bgp.shard_replace_in_policy(ident);
    }

    /// `clear bgp <neighbor> soft in`, with the stored Adj-RIB-In.
    fn soft_in(bgp: &mut Bgp) {
        let ident = neighbor(bgp).ident;
        bgp.peers
            .get_mut_by_idx(ident)
            .unwrap()
            .config
            .soft_reconfig_in = true;
        crate::bgp::peer::apply_soft_in_peer(bgp, ident);
        bgp.event_upkeep();
    }

    /// What follows the Adj-RIBs-In is switched on by the views that are
    /// configured, a family and a view at a time, and off with them.
    #[tokio::test]
    async fn the_tables_note_changes_only_while_a_target_is_shown_them() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let noted = |bgp: &Bgp| {
            [
                bgp.shard.bmp_received.is_enabled(V4),
                bgp.shard.bmp_received.is_enabled(V6),
                bgp.shard.v4.5.is_recording(),
                bgp.shard.v6.5.is_recording(),
                bgp.shard.v4.4.is_enabled(),
                bgp.shard.v6.4.is_enabled(),
            ]
        };
        assert_eq!(noted(&bgp), [false; 6]);

        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, false, false, false, false]);
        assert!(!bgp.bmp.received_v4_withheld);

        view(&mut bgp, "ipv6", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, false, true, false, false]);

        unview(&mut bgp, "ipv4", "adj-rib-in-pre");
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        view(&mut bgp, "ipv6", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [false, true, true, true, false, false]);
        let staged = &bgp.bmp.targets["c1"].config;
        assert_eq!(staged.families(PRE), [V6]);
        assert_eq!(staged.families(POST), [V4, V6]);

        // The family's entry deleted whole, its leaves after it.
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target/afi-safi",
            &["c1", "ipv6"],
        );
        unview(&mut bgp, "ipv6", "adj-rib-in-pre");
        unview(&mut bgp, "ipv6", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [false, false, true, false, false, false]);
        assert!(!bgp.bmp.targets["c1"].config.afi_safi.contains_key(&V6));

        // With the target gone everything stops.
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target",
            &["c1"],
        );
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [false; 6]);
    }

    /// A change to the views is a change to what the station was
    /// promised: the session is closed and opened again.
    #[tokio::test]
    async fn a_change_of_views_starts_the_session_over() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;

        view(&mut bgp, "ipv4", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        assert!(!bgp.bmp.targets["c1"].is_up(), "given up at once");
        let rest = conn.rest().await;
        assert_eq!(
            rest.last().and_then(termination_reason),
            Some(TerminationReason::AdminClosed)
        );
        let _again = station_session(&mut bgp, &station).await;
    }

    /// With shard workers the IPv4 Adj-RIBs-In are theirs: what was
    /// received of IPv4 is withheld, `show` says so, and nothing else is
    /// affected.
    #[tokio::test]
    async fn with_shard_workers_what_was_received_of_ipv4_is_withheld() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        let (tx, rx) = mpsc::unbounded_channel();
        bgp.shards = Some(crate::bgp::shard::pool::ShardPool::spawn(
            (0..2).map(|_| Default::default()).collect(),
            tx,
        ));
        bgp.shard_results_rx = rx;
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        view(&mut bgp, "ipv6", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert!(!bgp.bmp.received_v4_withheld, "not asked for");
        let show = |bgp: &Bgp| {
            super::super::super::show::show_bgp_bmp(bgp, Args(Default::default()), false).unwrap()
        };
        assert!(!show(&bgp).contains("Not sent"), "{}", show(&bgp));

        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert!(bgp.bmp.received_v4_withheld);
        assert!(!bgp.shard.bmp_received.is_enabled(V4));
        assert!(bgp.shard.bmp_received.is_enabled(V6));
        assert!(bgp.shard.v4.5.is_recording());
        let out = show(&bgp);
        assert!(
            out.contains("  Not sent: ipv4 adj-rib-in-pre (router bgp shards is above 1)\n"),
            "{out}"
        );
        assert!(
            out.contains(
                "  Monitoring: ipv4 adj-rib-in-pre, ipv4 adj-rib-in-post, ipv6 adj-rib-in-pre\n"
            ),
            "{out}"
        );

        unview(&mut bgp, "ipv4", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert!(!bgp.bmp.received_v4_withheld);
        assert!(!show(&bgp).contains("Not sent"));
    }

    /// The whole way: an UPDATE off a real connection is reported as
    /// received and as accepted, under the neighbor's own header, and so
    /// is its withdrawal. A candidate needs no resolved next hop.
    #[tokio::test]
    async fn a_received_route_is_reported_before_and_after_policy() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(bgp.bmp.targets["c1"].adj_in_dump(), Some((false, 0)));

        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.1.0.0/16")).await;
        let prefix: Ipv4Net = "10.1.0.0/16".parse().unwrap();
        assert!(bgp.shard.v4.1.get(&prefix).is_none(), "not selected");
        let learned = monitorings(&mut conn, 2).await;
        for monitoring in &learned {
            assert_eq!(monitoring.peer.peer_type, PeerType::GlobalInstance);
            assert_eq!(monitoring.peer.address, IpAddr::V4(Ipv4Addr::LOCALHOST));
            assert_eq!(monitoring.peer.bgp_id, Ipv4Addr::new(2, 2, 2, 2));
            assert!(monitoring.peer.time().is_some());
        }
        let learned: Vec<String> = learned
            .into_iter()
            .map(|m| said(&BmpMessage::RouteMonitoring(m)))
            .collect();
        assert_eq!(
            learned,
            [
                "65002/pre +10.1.0.0/16 path=65002",
                "65002/post +10.1.0.0/16 path=65002",
            ]
        );

        far.send(&withdraw("10.1.0.0/16")).await;
        run_until(&mut bgp, |bgp| !accepted(bgp, "10.1.0.0/16")).await;
        assert_eq!(
            read(&mut conn, 2).await,
            ["65002/pre -10.1.0.0/16", "65002/post -10.1.0.0/16"]
        );
    }

    /// An UPDATE of one IPv4 prefix with the AS path `path`.
    fn update_via(prefix: &str, path: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            nexthop: Some(BgpNexthop::Ipv4("192.0.2.9".parse().unwrap())),
            ..Default::default()
        });
        packet.ipv4_update.push(Ipv4Nlri {
            id: 0,
            prefix: prefix.parse().unwrap(),
        });
        packet.try_emit().unwrap()
    }

    /// A route the router refuses on arrival — its own AS is in the
    /// path — never reaches the Adj-RIB-In: the station is told nothing
    /// of it, and nothing of its withdrawal. A route sent a second time
    /// as it is says nothing either. What the station is told next is
    /// the route that follows.
    #[tokio::test]
    async fn a_route_that_is_refused_on_arrival_is_in_neither_rib() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.1.0.0/16")).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre +10.1.0.0/16 path=65002",
                "65002/post +10.1.0.0/16 path=65002",
            ]
        );

        // The router's own AS, 65001, in the path; then that route taken
        // back; then the first route once more as it was. The last of
        // them is known to be through when the route after it is.
        far.send(&update_via("10.2.0.0/16", "65002 65001 65009"))
            .await;
        far.send(&withdraw("10.2.0.0/16")).await;
        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        far.send(&update("10.3.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.3.0.0/16")).await;
        assert!(!received(&bgp, "10.2.0.0/16"));
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre +10.3.0.0/16 path=65002",
                "65002/post +10.3.0.0/16 path=65002",
            ]
        );
    }

    /// A route that inbound policy denies is in the Adj-RIB-In as
    /// received and not in the one after policy. A soft reset under
    /// another policy changes the second and says nothing in the first.
    #[tokio::test]
    async fn a_route_that_policy_denies_is_reported_as_received_only() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        deny_all(&mut bgp, true);
        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| received(bgp, "10.1.0.0/16")).await;
        far.send(&update("10.2.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| received(bgp, "10.2.0.0/16")).await;
        assert!(!accepted(&bgp, "10.1.0.0/16") && !accepted(&bgp, "10.2.0.0/16"));
        // Had the first been reported as accepted, that would be the
        // second message.
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre +10.1.0.0/16 path=65002",
                "65002/pre +10.2.0.0/16 path=65002",
            ]
        );

        // The policy is taken away, and the Adj-RIB-In run through what
        // is left: both routes are accepted, neither was received anew.
        deny_all(&mut bgp, false);
        soft_in(&mut bgp);
        assert!(accepted(&bgp, "10.1.0.0/16") && accepted(&bgp, "10.2.0.0/16"));
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/post +10.1.0.0/16 path=65002",
                "65002/post +10.2.0.0/16 path=65002",
            ]
        );

        // The same again changes nothing and says nothing; the policy
        // back takes both out of the second view, and the first keeps
        // them.
        soft_in(&mut bgp);
        deny_all(&mut bgp, true);
        soft_in(&mut bgp);
        assert!(received(&bgp, "10.1.0.0/16") && !accepted(&bgp, "10.1.0.0/16"));
        assert_eq!(
            read(&mut conn, 2).await,
            ["65002/post -10.1.0.0/16", "65002/post -10.2.0.0/16"]
        );
    }

    /// An UPDATE as an ADD-PATH neighbor sends it for IPv6: one prefix
    /// under the path identifier `id`, AS path `path`.
    fn update6(prefix: &str, id: u32, path: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            ..Default::default()
        });
        packet.mp_update = Some(MpReachAttr::Ipv6 {
            snpa: 0,
            nhop: "2001:db8::9".parse().unwrap(),
            updates: vec![Ipv6Nlri {
                id,
                prefix: prefix.parse().unwrap(),
            }],
        });
        packet.try_emit().unwrap()
    }

    fn withdraw6(prefix: &str, id: u32) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Ipv6Nlri(vec![Ipv6Nlri {
            id,
            prefix: prefix.parse().unwrap(),
        }]));
        packet.try_emit().unwrap()
    }

    /// How many candidate paths `prefix` has.
    fn accepted6(bgp: &Bgp, prefix: &str) -> usize {
        bgp.shard.v6.candidates(prefix.parse().unwrap()).len()
    }

    /// The whole way for IPv6, from a neighbor whose OPEN says it sends
    /// path identifiers: each path is reported under its identifier, as
    /// a station that read the OPENs of the Peer Up expects it, and the
    /// End-of-RIB is of the families the session carries.
    #[tokio::test]
    async fn the_paths_of_an_ipv6_add_path_session_are_reported_with_their_identifiers() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(&mut bgp, enabled, &[NEIGHBOR, "ipv6", "true"]);
        let add_path = "/router/bgp/neighbor/afi-safi/add-path";
        set(&mut bgp, add_path, &[NEIGHBOR, "ipv6", "receive"]);
        let v6 = AfiSafi::new(Afi::Ip6, Safi::Unicast);
        let mut caps = BgpCap::default();
        for afi in [Afi::Ip, Afi::Ip6] {
            let family = AfiSafi::new(afi, Safi::Unicast);
            caps.mp
                .insert(family, CapMultiProtocol::new(&afi, &Safi::Unicast));
        }
        let sends = AddPathValue {
            afi: Afi::Ip6,
            safi: Safi::Unicast,
            send_receive: AddPathSendReceive::Send,
        };
        caps.addpath.insert(v6, sends);
        let (mut far, _, _) = session_comes_up_with(&mut bgp, caps).await;
        assert!(neighbor(&bgp).opt.is_add_path_recv(Afi::Ip6, Safi::Unicast));
        assert!(!neighbor(&bgp).opt.is_add_path_recv(Afi::Ip, Safi::Unicast));

        far.send(&update6("2001:db8:1::/48", 7, "65002")).await;
        run_until(&mut bgp, |bgp| accepted6(bgp, "2001:db8:1::/48") == 1).await;

        // A station that comes now is given the path in both RIBs, and
        // an End-of-RIB for each family of the session in each view.
        target_to(&mut bgp, &station);
        for family in ["ipv4", "ipv6"] {
            view(&mut bgp, family, "adj-rib-in-pre");
            view(&mut bgp, family, "adj-rib-in-post");
        }
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        dump(&mut bgp).await;
        // IPv4 comes without identifiers on this session, IPv6 with.
        assert_eq!(said(&conn.expect().await), "65002/pre eor ipv4");
        assert_eq!(
            read_add_path(&mut conn, 2).await,
            [
                "65002/pre +2001:db8:1::/48#7 path=65002",
                "65002/pre eor ipv6",
            ]
        );
        assert_eq!(said(&conn.expect().await), "65002/post eor ipv4");
        assert_eq!(
            read_add_path(&mut conn, 2).await,
            [
                "65002/post +2001:db8:1::/48#7 path=65002",
                "65002/post eor ipv6",
            ]
        );

        // A second path of the prefix, then the first one withdrawn.
        far.send(&update6("2001:db8:1::/48", 9, "65002 65009"))
            .await;
        run_until(&mut bgp, |bgp| accepted6(bgp, "2001:db8:1::/48") == 2).await;
        far.send(&withdraw6("2001:db8:1::/48", 7)).await;
        run_until(&mut bgp, |bgp| accepted6(bgp, "2001:db8:1::/48") == 1).await;
        assert_eq!(
            read_add_path(&mut conn, 4).await,
            [
                "65002/pre +2001:db8:1::/48#9 path=65002 65009",
                "65002/post +2001:db8:1::/48#9 path=65002 65009",
                "65002/pre -2001:db8:1::/48#7",
                "65002/post -2001:db8:1::/48#7",
            ]
        );
    }

    /// A BGP instance whose IPv4 routes are held by two shard workers.
    fn pooled_bgp() -> Bgp {
        let mut bgp = fresh_bgp();
        let (tx, rx) = mpsc::unbounded_channel();
        bgp.shards = Some(crate::bgp::shard::pool::ShardPool::spawn(
            (0..2).map(|_| Default::default()).collect(),
            tx,
        ));
        bgp.shard_results_rx = rx;
        bgp
    }

    /// [`run_until`] for an instance with shard workers: what they
    /// answer is handled too, as the BGP task's loop does.
    async fn run_pooled_until(bgp: &mut Bgp, mut done: impl FnMut(&Bgp) -> bool) {
        let started = std::time::Instant::now();
        while !done(bgp) {
            assert!(started.elapsed() < PATIENCE, "the workers do not answer");
            tokio::select! {
                Some(message) = bgp.rx.recv() => bgp.process_msg(message),
                Some(result) = bgp.shard_results_rx.recv() => bgp.process_shard_result(result),
                _ = tokio::time::sleep(Duration::from_millis(20)) => {}
            }
            bgp.event_upkeep();
        }
    }

    /// With shard workers the neighbor's IPv4 routes are theirs, and the
    /// main task mirrors what they accept. What policy left of them is
    /// reported from the mirror, live and in the dump; what was received
    /// of IPv4 is not sent; and a session that ends is one Peer Down,
    /// whatever the workers sweep afterwards.
    #[tokio::test]
    async fn with_shard_workers_what_policy_left_is_reported_from_the_mirror() {
        let station = Station::new().await;
        let mut bgp = pooled_bgp();
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        assert!(bgp.bmp.received_v4_withheld);
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        far.send(&update("10.2.0.0/16", "192.0.2.9")).await;
        run_pooled_until(&mut bgp, |bgp| {
            accepted(bgp, "10.1.0.0/16") && accepted(bgp, "10.2.0.0/16")
        })
        .await;
        // The Adj-RIB-In is not the main task's.
        assert!(!received(&bgp, "10.1.0.0/16"));
        let mut learned = read(&mut conn, 2).await;
        learned.sort();
        assert_eq!(
            learned,
            [
                "65002/post +10.1.0.0/16 path=65002",
                "65002/post +10.2.0.0/16 path=65002",
            ]
        );

        far.send(&withdraw("10.1.0.0/16")).await;
        run_pooled_until(&mut bgp, |bgp| !accepted(bgp, "10.1.0.0/16")).await;
        assert_eq!(said(&conn.expect().await), "65002/post -10.1.0.0/16");

        // A station that comes now gets the mirror's rows, and no table
        // of what was received.
        let again = Station::new().await;
        let port = again.port().to_string();
        set(&mut bgp, "/router/bgp/bmp/target", &["c2"]);
        set(
            &mut bgp,
            "/router/bgp/bmp/target/address",
            &["c2", "127.0.0.1"],
        );
        set(&mut bgp, "/router/bgp/bmp/target/port", &["c2", &port]);
        set(&mut bgp, "/router/bgp/bmp/target/afi-safi", &["c2", "ipv4"]);
        for leaf in ["adj-rib-in-pre", "adj-rib-in-post"] {
            let path = format!("/router/bgp/bmp/target/afi-safi/{leaf}");
            set(&mut bgp, &path, &["c2", "ipv4"]);
        }
        bgp.apply_bmp_commit_diff();
        let mut second = again.accept().await;
        run_pooled_until(&mut bgp, |bgp| bgp.bmp.targets["c2"].is_up()).await;
        assert!(matches!(second.expect().await, BmpMessage::Initiation(_)));
        assert_eq!(said(&second.expect().await), "up 65002");
        let started = std::time::Instant::now();
        while bgp.bmp.targets["c2"].dump_running() {
            assert!(started.elapsed() < PATIENCE, "the dump does not end");
            timeout(PATIENCE, bgp.bmp.tick_rx.recv())
                .await
                .expect("the dump wakes the BGP task")
                .unwrap();
            bgp.bmp.dump_tick(&bgp.shard);
        }
        assert_eq!(
            read(&mut second, 2).await,
            ["65002/post +10.2.0.0/16 path=65002", "65002/post eor ipv4"]
        );

        // The session ends. The workers sweep its routes and say so a
        // moment later; by then the neighbor is no longer one the
        // stations were told of, and they hear of no route: what follows
        // the Peer Down is the neighbor's next session.
        close_with_notification(&mut bgp);
        assert!(accepted(&bgp, "10.2.0.0/16"), "the workers have not said");
        run_pooled_until(&mut bgp, |bgp| !accepted(bgp, "10.2.0.0/16")).await;
        assert!(bgp.shard.v4.5.is_empty(), "read at the end of the turn");
        session_comes_up(&mut bgp).await;
        for conn in [&mut conn, &mut second] {
            assert_eq!(read(conn, 2).await, ["down 65002", "up 65002"]);
        }
    }

    /// The RIB says whether `nexthop` resolves.
    fn resolve(bgp: &mut Bgp, nexthop: &str, reachable: bool) {
        bgp.process_rib_msg(RibRx::NexthopUpdate {
            vrf_id: 0,
            nh: nexthop.parse().unwrap(),
            resolution: NexthopResolution {
                reachable,
                metric: 0,
                nexthops: Vec::new(),
            },
        });
        bgp.event_upkeep();
    }

    /// A session that ends is one Peer Down (RFC 7854 §4.9): the routes
    /// of the neighbor go with it, and its two RIBs are not taken back
    /// route by route. The Loc-RIB, which is nobody's session, does say
    /// what it lost.
    #[tokio::test]
    async fn a_session_that_ends_takes_its_routes_with_one_peer_down() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        view(&mut bgp, "ipv4", "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001", "the Loc-RIB");
        dump(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "loc eor ipv4");

        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.1.0.0/16")).await;
        resolve(&mut bgp, "192.0.2.9", true);
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "65002/pre +10.1.0.0/16 path=65002",
                "65002/post +10.1.0.0/16 path=65002",
                "loc +10.1.0.0/16 path=65002",
            ]
        );

        // The session ends. Its sweep leaves nothing to report for the
        // neighbor's own RIBs.
        close_with_notification(&mut bgp);
        assert!(!received(&bgp, "10.1.0.0/16") && !accepted(&bgp, "10.1.0.0/16"));
        assert!(bgp.shard.bmp_received.is_empty(), "the sweep was noted");
        assert!(bgp.shard.v4.5.is_empty(), "the sweep was noted");
        bgp.event_upkeep();
        // And what follows the Adj-RIBs-In looks again afterwards.
        assert!(bgp.shard.v4.5.is_recording());

        // Something the Loc-RIB alone has to say, to see the end of
        // what the session's end said.
        set(
            &mut bgp,
            "/router/bgp/afi-safi/network",
            &["ipv4", "10.5.0.0/16"],
        );
        bgp.event_upkeep();
        assert_eq!(
            read(&mut conn, 3).await,
            ["down 65002", "loc -10.1.0.0/16", "loc +10.5.0.0/16 path="]
        );
    }

    /// A target configured while a session is up and holds routes: the
    /// neighbor is announced with what its session negotiated, and both
    /// of its RIBs are dumped and closed.
    #[tokio::test]
    async fn a_target_configured_later_is_sent_what_the_neighbors_hold() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.1.0.0/16")).await;
        deny_all(&mut bgp, true);
        far.send(&update("10.2.0.0/16", "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| received(bgp, "10.2.0.0/16")).await;

        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-in-pre");
        view(&mut bgp, "ipv4", "adj-rib-in-post");
        view(&mut bgp, "ipv6", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        dump(&mut bgp).await;
        // The session does not carry IPv6: no End-of-RIB for it.
        assert_eq!(
            read(&mut conn, 5).await,
            [
                "65002/pre +10.1.0.0/16 path=65002",
                "65002/pre +10.2.0.0/16 path=65002",
                "65002/pre eor ipv4",
                "65002/post +10.1.0.0/16 path=65002",
                "65002/post eor ipv4",
            ]
        );
        assert_eq!(bgp.bmp.targets["c1"].adj_in_dump(), Some((false, 3)));

        // The next thing said is a change, not an End-of-RIB of IPv6.
        far.send(&withdraw("10.2.0.0/16")).await;
        run_until(&mut bgp, |bgp| !received(bgp, "10.2.0.0/16")).await;
        assert_eq!(said(&conn.expect().await), "65002/pre -10.2.0.0/16");
    }
}
