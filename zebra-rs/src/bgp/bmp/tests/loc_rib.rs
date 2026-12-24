//! The Loc-RIB on the wire (RFC 9069): the peer it is announced as, the
//! dump a session starts with, and the changes that follow.

use std::str::FromStr;

use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, MpReachAttr, MpUnreachAttr, OpenPacket, Origin,
    Safi,
};
use bmp_packet::{PeerDownTlv, PeerUpTlv, RouteMonitoring};
use ipnet::{Ipv4Net, Ipv6Net};

use crate::bgp::route::{BgpRib, BgpRibType};

use super::super::config::{BmpFamily, BmpViews};
use super::super::event::{BmpEvent, BmpNlri, BmpPeerId, BmpRoute};
use super::super::update::tests::decode;
use super::*;

/// A target that is shown the Loc-RIB of `families`.
fn monitoring(port: u16, families: &[BmpFamily]) -> BmpTargetConfig {
    let mut config = config(port);
    for family in families {
        let views = BmpViews {
            loc_rib: true,
            ..Default::default()
        };
        config.afi_safi.insert(*family, views);
    }
    config
}

fn attr(path: &str, nexthop: BgpNexthop) -> BgpAttr {
    BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(path).unwrap()),
        nexthop: Some(nexthop),
        ..Default::default()
    }
}

/// A path learned from the neighbor `ident`.
fn row(ident: usize, attr: &BgpAttr) -> BgpRib {
    BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, ident as u8),
        BgpRibType::EBGP,
        0,
        0,
        attr,
        None,
        None,
        false,
    )
}

impl Router {
    /// The neighbor `ident` announces `prefix` with AS path `path`. The
    /// table notes the change; [`Self::upkeep`] is the end of the turn.
    pub(super) fn learn(&mut self, ident: usize, prefix: &str, path: &str) {
        let nexthop = BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, ident as u8));
        let prefix: Ipv4Net = prefix.parse().unwrap();
        self.shard
            .v4
            .update(prefix, row(ident, &attr(path, nexthop)));
    }

    fn learn6(&mut self, ident: usize, prefix: &str, path: &str) {
        let nexthop = BgpNexthop::Ipv6("2001:db8::2".parse().unwrap());
        let prefix: Ipv6Net = prefix.parse().unwrap();
        self.shard
            .v6
            .update(prefix, row(ident, &attr(path, nexthop)));
    }

    /// The neighbor `ident` withdraws `prefix`.
    pub(super) fn forget(&mut self, ident: usize, prefix: &str) {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        self.shard.v4.remove(prefix, 0, ident);
        self.shard.v4.select_best_path(prefix);
    }

    /// What the BGP task does at the end of each turn of its loop.
    pub(super) fn upkeep(&mut self) {
        self.bmp.upkeep(&mut self.shard, Some(self.identity));
        self.bmp.held_upkeep(&mut self.local_rib);
    }

    /// The same in the middle of a commit, where who the router is
    /// cannot be said.
    fn upkeep_in_commit(&mut self) {
        self.bmp.upkeep(&mut self.shard, None);
    }

    /// Take the wake-ups of the initial dump until it is complete.
    pub(super) async fn dump(&mut self, name: &str) {
        let started = std::time::Instant::now();
        while self.target(name).dump_running() {
            assert!(started.elapsed() < PATIENCE, "the dump does not end");
            timeout(PATIENCE, self.bmp.tick_rx.recv())
                .await
                .expect("the dump wakes the BGP task")
                .unwrap();
            let ribs = Ribs::new(&self.shard, &self.local_rib, &self.peers);
            self.bmp.dump_tick(ribs, None);
        }
    }
}

/// What a Route Monitoring message of the Loc-RIB says, in a line:
/// `+prefix path=…` for a route, `-prefix` for a withdraw, `eor <family>`.
fn say(message: &BmpMessage) -> String {
    let BmpMessage::RouteMonitoring(monitoring) = message else {
        return format!("message of type {}", message.typ());
    };
    assert_eq!(monitoring.peer.peer_type, PeerType::LocRibInstance);
    let update = decode(&monitoring.update);
    if let Some(withdrawn) = update.ipv4_withdraw.first() {
        return format!("-{}", withdrawn.prefix);
    }
    match &update.mp_withdraw {
        Some(MpUnreachAttr::Ipv6Nlri(withdrawn)) => return format!("-{}", withdrawn[0].prefix),
        Some(MpUnreachAttr::Ipv6Eor) => return "eor ipv6".to_string(),
        _ => {}
    }
    let path = update
        .bgp_attr
        .as_ref()
        .and_then(|attr| attr.aspath.as_ref())
        .map(|path| path.to_string())
        .unwrap_or_default();
    if let Some(nlri) = update.ipv4_update.first() {
        return format!("+{} path={path}", nlri.prefix);
    }
    if let Some(MpReachAttr::Ipv6 { updates, .. }) = &update.mp_update {
        return format!("+{} path={path}", updates[0].prefix);
    }
    "eor ipv4".to_string()
}

fn monitoring_of(message: BmpMessage) -> RouteMonitoring {
    let BmpMessage::RouteMonitoring(monitoring) = message else {
        panic!("a Route Monitoring message, not {message:?}");
    };
    monitoring
}

/// A station on which the session is open and the Loc-RIB announced: the
/// Initiation and the Loc-RIB's Peer Up are read, the dump is not yet.
async fn opened(router: &mut Router, station: &Station) -> (Conn, bmp_packet::PeerUp) {
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("the Loc-RIB's Peer Up");
    };
    (conn, up)
}

/// The same, with the dump of an empty Loc-RIB read as well: two
/// End-of-RIBs when both families are monitored.
async fn opened_and_dumped(
    router: &mut Router,
    station: &Station,
    families: usize,
) -> (Conn, bmp_packet::PeerUp) {
    let (mut conn, up) = opened(router, station).await;
    router.dump("c1").await;
    for _ in 0..families {
        assert!(say(&conn.expect().await).starts_with("eor "));
    }
    (conn, up)
}

/// RFC 9069 §5.2 and RFC 7854 §3.3: the Loc-RIB is announced after the
/// Initiation, then every route in it is sent, family by family, each
/// closed by its End-of-RIB.
#[tokio::test]
async fn a_session_opens_with_the_whole_loc_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.learn(2, "10.1.0.0/16", "65002");
    router.learn(2, "10.2.0.0/16", "65002 65003");
    router.learn6(2, "2001:db8:1::/48", "65002");
    router.add(
        "c1",
        monitoring(station.port(), &[BmpFamily::Ipv4, BmpFamily::Ipv6]),
    );

    let (mut conn, up) = opened(&mut router, &station).await;
    assert_eq!(up.peer.peer_type, PeerType::LocRibInstance);
    assert_eq!(up.peer.asn, 65001);
    assert_eq!(up.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
    assert_eq!(up.tlvs, [PeerUpTlv::VrfTableName("global".to_string())]);
    // The OPEN says how to read what follows.
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    assert!(open.bgp_cap.as4.is_some());
    assert_eq!(open.bgp_cap.mp.len(), 2);

    router.dump("c1").await;
    let mut said = Vec::new();
    for _ in 0..5 {
        let monitoring = monitoring_of(conn.expect().await);
        // The header is the Peer Up's; when the row was selected is not
        // known (RFC 7854 §4.2: zero).
        assert_eq!(monitoring.peer.asn, 65001);
        assert_eq!(monitoring.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(monitoring.peer.time(), None);
        said.push(say(&BmpMessage::RouteMonitoring(monitoring)));
    }
    assert_eq!(
        said,
        [
            "+10.1.0.0/16 path=65002",
            "+10.2.0.0/16 path=65002 65003",
            "eor ipv4",
            "+2001:db8:1::/48 path=65002",
            "eor ipv6",
        ]
    );
    let loc_rib = router.target("c1").loc_rib().unwrap();
    assert!(loc_rib.dump.is_none());
    assert_eq!(loc_rib.dumped, 3);
}

/// A target that is shown no Loc-RIB is told of none: no Peer Up for it,
/// no route.
#[tokio::test]
async fn a_target_without_loc_rib_is_not_shown_one() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.learn(2, "10.1.0.0/16", "65002");
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    assert!(router.target("c1").loc_rib().is_none());

    router.learn(2, "10.2.0.0/16", "65002");
    router.upkeep();
    // The next thing it hears is the next thing it is told.
    let first = peer_up(1);
    router.bmp.peer_up(1, first.clone(), Default::default());
    assert_eq!(conn.expect().await, BmpMessage::PeerUp(first));
}

/// A prefix is reported as it is when the turn of the loop ends: once,
/// however often it changed, and with the time of the change.
#[tokio::test]
async fn a_change_is_reported_once_with_its_last_state() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.learn(2, "10.2.0.0/16", "65002");
    router.upkeep();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, _) = opened(&mut router, &station).await;
    router.dump("c1").await;
    assert_eq!(say(&conn.expect().await), "+10.2.0.0/16 path=65002");
    assert_eq!(say(&conn.expect().await), "eor ipv4");

    let before = std::time::SystemTime::now();
    router.learn(2, "10.1.0.0/16", "65002 65008");
    router.learn(2, "10.1.0.0/16", "65002 65009");
    router.forget(2, "10.2.0.0/16");
    router.upkeep();

    let changed = monitoring_of(conn.expect().await);
    assert!(
        changed
            .peer
            .time()
            .is_some_and(|at| at >= before - Duration::from_secs(1))
    );
    assert_eq!(
        say(&BmpMessage::RouteMonitoring(changed)),
        "+10.1.0.0/16 path=65002 65009"
    );
    assert_eq!(say(&conn.expect().await), "-10.2.0.0/16");

    // The same path announced again changes nothing, and a turn in which
    // nothing changed says nothing: the next message is the next change.
    router.learn(2, "10.1.0.0/16", "65002 65009");
    router.upkeep();
    router.upkeep();
    router.learn(2, "10.3.0.0/16", "65002");
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "+10.3.0.0/16 path=65002");
}

/// The path that is reported is the selected one: a second path that
/// loses says nothing, and when the first goes the second is announced —
/// not a withdraw followed by an announcement.
#[tokio::test]
async fn only_the_selected_path_is_reported() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, _) = opened_and_dumped(&mut router, &station, 1).await;

    router.learn(2, "10.1.0.0/16", "65002");
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002");

    // A longer path from another neighbor: not selected.
    router.learn(3, "10.1.0.0/16", "65003 65009 65002");
    router.upkeep();
    // The winner withdraws: the other path takes its place.
    router.forget(2, "10.1.0.0/16");
    router.upkeep();
    assert_eq!(
        say(&conn.expect().await),
        "+10.1.0.0/16 path=65003 65009 65002"
    );
    router.forget(3, "10.1.0.0/16");
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "-10.1.0.0/16");
}

/// With more than one shard the pool selects the IPv4 paths and the BGP
/// task's table is a copy that is told the result. The copy is what is
/// reported, so it notes its changes as a table that selects does.
#[tokio::test]
async fn a_selection_made_in_the_pool_is_reported_from_the_mirror() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, _) = opened_and_dumped(&mut router, &station, 1).await;

    let prefix: Ipv4Net = "10.1.0.0/16".parse().unwrap();
    let nexthop = BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, 2));
    let first = row(2, &attr("65002 65009", nexthop.clone()));
    router
        .shard
        .mirror_v4(prefix, Some(&first), &[], Some(&first));
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002 65009");

    // The pool replaces the path, then loses it.
    let second = row(2, &attr("65002", nexthop));
    router.shard.mirror_v4(
        prefix,
        Some(&second),
        std::slice::from_ref(&first),
        Some(&second),
    );
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002");
    router
        .shard
        .mirror_v4(prefix, None, std::slice::from_ref(&second), None);
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "-10.1.0.0/16");
}

/// What the configuration does not name is not sent, and the OPEN does
/// not promise it.
#[tokio::test]
async fn a_family_that_is_not_monitored_is_not_reported() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.learn6(2, "2001:db8:1::/48", "65002");
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, up) = opened(&mut router, &station).await;
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    let families: Vec<AfiSafi> = open.bgp_cap.mp.keys().copied().collect();
    assert_eq!(families, [AfiSafi::new(Afi::Ip, Safi::Unicast)]);

    router.dump("c1").await;
    assert_eq!(say(&conn.expect().await), "eor ipv4");

    router.learn6(2, "2001:db8:2::/48", "65002");
    router.learn(2, "10.1.0.0/16", "65002");
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002");
    // The IPv4 changes of a turn go out before its IPv6 ones, so the
    // route above says nothing about the IPv6 one. The next thing the
    // station hears does: it is the next IPv4 change.
    router.learn(2, "10.2.0.0/16", "65002");
    router.upkeep();
    assert_eq!(say(&conn.expect().await), "+10.2.0.0/16 path=65002");
}

/// The dump never fills the queue. It takes half of it, waits for the
/// target task to write, and goes on from the prefix it stopped at.
#[tokio::test]
async fn the_dump_takes_half_the_queue_and_waits_for_room() {
    let station = Station::new().await;
    let mut router = Router::new();
    for third in 0..10 {
        router.learn(2, &format!("10.{third}.0.0/16"), "65002");
    }
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let _conn = station.accept().await;
    assert_eq!(router.notice().await, "up");

    // A queue of eight that nothing reads but this test, in place of the
    // session's own.
    let (tx, mut rx) = mpsc::channel(8);
    let handle = router.bmp.targets.get_mut("c1").unwrap();
    handle.attach(u64::MAX, tx);
    assert!(handle.loc_rib_sync("c1", &LocRibOwner::global(), identity(), 77));
    assert_eq!(router.target("c1").queued(), 1, "the Peer Up");

    // Half of eight is four: three rows beside the Peer Up.
    router.bmp.dump_tick(&router.shard, None);
    assert_eq!(router.target("c1").queued(), 4);
    // No room: nothing is queued, and nothing is skipped.
    router.bmp.dump_tick(&router.shard, None);
    assert_eq!(router.target("c1").queued(), 4);
    let cursor = |router: &Router| {
        let loc_rib = router.target("c1").loc_rib().unwrap();
        loc_rib.dump.as_ref().map(|dump| (dump.rows, dump.parked))
    };
    assert_eq!(cursor(&router), Some((3, true)));

    // Two are written: there is room for two more.
    let mut read = Vec::new();
    for _ in 0..2 {
        read.push(rx.recv().await.unwrap().event);
    }
    router.bmp.dump_tick(&router.shard, None);
    assert_eq!(router.target("c1").queued(), 4);
    assert_eq!(cursor(&router), Some((5, false)));

    // Read on until the dump is through.
    while router.target("c1").dump_running() {
        while let Ok(fed) = rx.try_recv() {
            read.push(fed.event);
        }
        assert!(read.len() <= 100, "the dump goes round in circles");
        router.bmp.dump_tick(&router.shard, None);
    }
    while let Ok(fed) = rx.try_recv() {
        read.push(fed.event);
    }
    let prefixes: Vec<String> = read
        .iter()
        .filter_map(|event| match event {
            BmpEvent::Route(route) => Some(route.nlri.prefix().to_string()),
            _ => None,
        })
        .collect();
    let expected: Vec<String> = (0..10).map(|third| format!("10.{third}.0.0/16")).collect();
    assert_eq!(prefixes, expected, "every row once, in the table's order");
    assert!(matches!(read.first(), Some(BmpEvent::PeerUp(_))));
    assert!(matches!(
        read.last(),
        Some(BmpEvent::EndOfRib {
            family: BmpFamily::Ipv4,
            ..
        })
    ));
    assert_eq!(router.target("c1").overruns(), 0);
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 10);
    // Never more than half the queue.
    assert_eq!(router.target("c1").queue_peak(), (4, 8));
}

/// A change during the dump is not held back, and the dump is not
/// disturbed by it: the station ends up with the table as it is.
#[tokio::test]
async fn a_change_during_the_dump_is_reported_at_once() {
    let station = Station::new().await;
    let mut router = Router::new();
    for third in 0..6 {
        router.learn(2, &format!("10.{third}.0.0/16"), "65002");
    }
    router.upkeep();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let _conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    let (tx, mut rx) = mpsc::channel(8);
    let handle = router.bmp.targets.get_mut("c1").unwrap();
    handle.attach(u64::MAX, tx);
    assert!(handle.loc_rib_sync("c1", &LocRibOwner::global(), identity(), 77));
    router.bmp.dump_tick(&router.shard, None);

    // The dump stands after 10.2.0.0/16. One prefix behind it is
    // withdrawn, one ahead of it changes, one ahead of it goes.
    router.forget(2, "10.0.0.0/16");
    router.learn(2, "10.4.0.0/16", "65002 65009");
    router.forget(2, "10.5.0.0/16");
    let mut table: std::collections::BTreeMap<String, String> = Default::default();
    let mut turns = 0;
    loop {
        while let Ok(fed) = rx.try_recv() {
            if let BmpEvent::Route(route) = fed.event {
                match route.attr {
                    Some(attr) => {
                        let path = attr.aspath.as_ref().unwrap().to_string();
                        table.insert(route.nlri.prefix().to_string(), path);
                    }
                    None => {
                        table.remove(&route.nlri.prefix().to_string());
                    }
                }
            }
        }
        if !router.target("c1").dump_running() {
            break;
        }
        turns += 1;
        assert!(turns <= 100, "the dump goes round in circles");
        router.upkeep();
        router.bmp.dump_tick(&router.shard, None);
    }

    let expected: std::collections::BTreeMap<String, String> = [
        ("10.1.0.0/16", "65002"),
        ("10.2.0.0/16", "65002"),
        ("10.3.0.0/16", "65002"),
        ("10.4.0.0/16", "65002 65009"),
    ]
    .into_iter()
    .map(|(prefix, path)| (prefix.to_string(), path.to_string()))
    .collect();
    assert_eq!(table, expected);
}

/// A route goes out under the Peer Up it was queued for. One queued for
/// an announcement that is over, or for a peer never announced, is
/// dropped by the target task.
#[tokio::test]
async fn a_route_of_an_announcement_that_is_over_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, _) = opened_and_dumped(&mut router, &station, 1).await;

    let epoch = router.target("c1").loc_rib().unwrap().up.epoch;
    let nexthop = BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, 2));
    let route = |peer, epoch, prefix: &str| {
        BmpEvent::Route(BmpRoute {
            peer,
            epoch,
            post_policy: false,
            out: false,
            family: BmpFamily::Ipv4,
            nlri: BmpNlri::Prefix {
                rd: None,
                prefix: prefix.parse().unwrap(),
                label: None,
            },
            path_id: None,
            attr: Some(std::sync::Arc::new(attr("65002", nexthop.clone()))),
            nexthop: None,
            link_local: None,
            time: None,
        })
    };
    let handle = router.bmp.targets.get_mut("c1").unwrap();
    handle.feed(
        "c1",
        route(BmpPeerId::LocRib, epoch.wrapping_sub(1), "10.7.0.0/16"),
    );
    handle.feed("c1", route(BmpPeerId::Neighbor(9), epoch, "10.8.0.0/16"));
    handle.feed("c1", route(BmpPeerId::LocRib, epoch, "10.9.0.0/16"));
    assert_eq!(say(&conn.expect().await), "+10.9.0.0/16 path=65002");
}

/// RFC 9069 §5.3: when the router's BGP Identifier changes, the Loc-RIB
/// is no longer the peer it was announced as. It is taken back (reason 6,
/// under the old identifier) and announced again, and since a Peer Down
/// drops what a station holds, every route is sent again.
#[tokio::test]
async fn a_new_router_id_announces_the_loc_rib_again() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.learn(2, "10.1.0.0/16", "65002");
    router.upkeep();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, first) = opened(&mut router, &station).await;
    router.dump("c1").await;
    assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002");
    assert_eq!(say(&conn.expect().await), "eor ipv4");

    // Nothing changed: nothing is said.
    router.upkeep();
    router.identity.router_id = Ipv4Addr::new(9, 9, 9, 9);
    router.upkeep();

    let BmpMessage::PeerDown(down) = conn.expect().await else {
        panic!("a Peer Down");
    };
    assert_eq!(down.peer.peer_type, PeerType::LocRibInstance);
    assert_eq!(down.peer.bgp_id, first.peer.bgp_id);
    assert_eq!(
        down.reason,
        PeerDownReason::LocalSystemClosed(vec![PeerDownTlv::VrfTableName("global".to_string())])
    );
    let BmpMessage::PeerUp(second) = conn.expect().await else {
        panic!("a Peer Up");
    };
    assert_eq!(second.peer.bgp_id, Ipv4Addr::new(9, 9, 9, 9));
    assert_ne!(
        router.target("c1").loc_rib().unwrap().up.epoch,
        0,
        "announced under an epoch of its own"
    );

    router.dump("c1").await;
    let again = monitoring_of(conn.expect().await);
    assert_eq!(again.peer.bgp_id, Ipv4Addr::new(9, 9, 9, 9));
    assert_eq!(
        say(&BmpMessage::RouteMonitoring(again)),
        "+10.1.0.0/16 path=65002"
    );
    assert_eq!(say(&conn.expect().await), "eor ipv4");
}

/// A commit that replaces `router-id` deletes the old one first, and for
/// a moment the router goes by the identifier the RIB picked. Nobody is
/// told of that router: who it is is looked at when the commit is over.
/// Routes that change meanwhile still go out, under the announcement that
/// stands.
#[tokio::test]
async fn an_identifier_that_lasts_no_longer_than_a_commit_is_not_announced() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, _) = opened_and_dumped(&mut router, &station, 1).await;

    // `delete router-id`: the RIB's pick, for now.
    router.identity.router_id = Ipv4Addr::new(192, 168, 50, 1);
    router.learn(2, "10.1.0.0/16", "65002");
    router.upkeep_in_commit();
    // `set router-id 9.9.9.9`, and the commit ends.
    router.identity.router_id = Ipv4Addr::new(9, 9, 9, 9);
    router.upkeep_in_commit();
    router.upkeep();

    let learned = monitoring_of(conn.expect().await);
    assert_eq!(learned.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
    let BmpMessage::PeerDown(down) = conn.expect().await else {
        panic!("a Peer Down");
    };
    assert_eq!(down.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("a Peer Up");
    };
    assert_eq!(up.peer.bgp_id, Ipv4Addr::new(9, 9, 9, 9));
    router.dump("c1").await;
    assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002");
    assert_eq!(say(&conn.expect().await), "eor ipv4");
}

/// A router that has no BGP Identifier yet — it may come from the RIB,
/// after the session to the station is open — has no Loc-RIB to announce:
/// a peer with identifier 0.0.0.0 is nobody. It is announced, and dumped,
/// once the router knows who it is.
#[tokio::test]
async fn the_loc_rib_waits_for_the_router_to_know_who_it_is() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.identity.router_id = Ipv4Addr::UNSPECIFIED;
    router.learn(2, "10.1.0.0/16", "65002");
    router.upkeep();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    assert!(router.target("c1").loc_rib().is_none());

    // A change meanwhile is of a peer that is not announced.
    router.learn(2, "10.2.0.0/16", "65002");
    router.upkeep();
    assert!(router.target("c1").loc_rib().is_none());

    router.identity.router_id = Ipv4Addr::new(1, 1, 1, 1);
    router.upkeep();
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("the Loc-RIB's Peer Up");
    };
    assert_eq!(up.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
    router.dump("c1").await;
    assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002");
    assert_eq!(say(&conn.expect().await), "+10.2.0.0/16 path=65002");
    assert_eq!(say(&conn.expect().await), "eor ipv4");

    // And taken back, not announced again, when the router loses it.
    router.identity.router_id = Ipv4Addr::UNSPECIFIED;
    router.upkeep();
    assert!(matches!(conn.expect().await, BmpMessage::PeerDown(_)));
    assert!(router.target("c1").loc_rib().is_none());
    let first = peer_up(1);
    router.bmp.peer_up(1, first.clone(), Default::default());
    assert_eq!(conn.expect().await, BmpMessage::PeerUp(first));
}

/// A station cannot be told that a RIB it was promised is no longer
/// coming, nor be sent one it was not promised: a change to what is
/// monitored ends the session (Termination, reason 0) and the next one
/// starts from the Initiation.
#[tokio::test]
async fn a_change_to_what_is_monitored_starts_the_session_over() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", monitoring(station.port(), &[BmpFamily::Ipv4]));
    let (mut conn, _) = opened_and_dumped(&mut router, &station, 1).await;

    let both = monitoring(station.port(), &[BmpFamily::Ipv4, BmpFamily::Ipv6]);
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&both);
    assert!(!router.target("c1").is_up(), "given up at once");
    let rest = conn.rest().await;
    assert_eq!(
        rest.last().and_then(termination_reason),
        Some(TerminationReason::AdminClosed)
    );
    assert_eq!(router.notice().await, "down");

    let (_conn, up) = opened(&mut router, &station).await;
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    assert_eq!(open.bgp_cap.mp.len(), 2);

    // A family named with no RIB under it changes nothing.
    let id = router.target("c1").shared.status().sessions;
    let mut named = both.clone();
    named.afi_safi.get_mut(&BmpFamily::Ipv6).unwrap().loc_rib = true;
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&named);
    assert!(router.target("c1").is_up());
    assert_eq!(router.target("c1").shared.status().sessions, id);
}

/// The BGP task itself: the leaves, the tables' journals, and a route on
/// its way from a neighbor's UPDATE to the station.
mod instance {
    use bgp_packet::{Ipv4Nlri, UpdatePacket};
    use bytes::BytesMut;

    use crate::bgp::inst::Bgp;
    use crate::config::{ConfigOp, ConfigRequest};
    use crate::rib::api::RibRx;
    use crate::rib::nht::NexthopResolution;

    use super::super::instance::{
        config, fresh_bgp, session_comes_up, set, station_session, target_to,
    };
    use super::*;

    fn loc_rib(bgp: &mut Bgp, family: &str) {
        set(bgp, "/router/bgp/bmp/target/afi-safi", &["c1", family]);
        set(
            bgp,
            "/router/bgp/bmp/target/afi-safi/loc-rib",
            &["c1", family],
        );
    }

    /// The router is AS 65001, BGP Identifier 1.1.1.1.
    fn who(bgp: &mut Bgp) {
        set(bgp, "/router/bgp/global/as", &["65001"]);
        set(bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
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
            bgp.bmp.dump_tick(&bgp.shard, bgp.shards.as_ref());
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
                covering: None,
                shortest: None,
                vxlan: false,
                via: Default::default(),
            },
        });
        bgp.event_upkeep();
    }

    /// An UPDATE as the neighbor sends it: one IPv4 prefix, AS path
    /// 65002, next hop `nexthop`. Two-octet AS numbers: the neighbor's
    /// OPEN did not offer four.
    fn update(prefix: &str, nexthop: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(attr("65002", BgpNexthop::Ipv4(nexthop.parse().unwrap())));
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

    /// The tables note their changes only while a target is shown them.
    #[tokio::test]
    async fn the_tables_note_changes_only_while_a_target_is_shown_them() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        assert!(!bgp.shard.v4.4.is_enabled() && !bgp.shard.v6.4.is_enabled());

        loc_rib(&mut bgp, "ipv4");
        bgp.apply_bmp_commit_diff();
        assert!(bgp.shard.v4.4.is_enabled() && !bgp.shard.v6.4.is_enabled());
        assert_eq!(
            bgp.bmp.targets["c1"].config.loc_rib_families(),
            [BmpFamily::Ipv4]
        );

        loc_rib(&mut bgp, "ipv6");
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target/afi-safi/loc-rib",
            &["c1", "ipv4"],
        );
        bgp.apply_bmp_commit_diff();
        assert!(!bgp.shard.v4.4.is_enabled() && bgp.shard.v6.4.is_enabled());

        // The family's entry deleted whole, its leaf after it.
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target/afi-safi",
            &["c1", "ipv6"],
        );
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target/afi-safi/loc-rib",
            &["c1", "ipv6"],
        );
        bgp.apply_bmp_commit_diff();
        assert!(!bgp.shard.v4.4.is_enabled() && !bgp.shard.v6.4.is_enabled());
        let staged = &bgp.bmp.targets["c1"].config;
        assert!(!staged.afi_safi.contains_key(&BmpFamily::Ipv6));
        assert!(staged.loc_rib_families().is_empty());

        // A family the Loc-RIB of which cannot be monitored is refused.
        let callback = bgp.callbacks["/router/bgp/bmp/target/afi-safi/loc-rib"];
        let args = crate::config::Args(
            ["c1", "rtcv4"]
                .iter()
                .map(|s| s.to_string())
                .collect::<std::collections::VecDeque<_>>(),
        );
        assert!(callback(&mut bgp, args, ConfigOp::Set).is_none());

        // With the target gone the tables stop.
        loc_rib(&mut bgp, "ipv4");
        bgp.apply_bmp_commit_diff();
        assert!(bgp.shard.v4.4.is_enabled());
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target",
            &["c1"],
        );
        bgp.apply_bmp_commit_diff();
        assert!(!bgp.shard.v4.4.is_enabled());
    }

    /// From a neighbor's UPDATE to the station. The Loc-RIB holds a path
    /// only while its next hop resolves, and the station is shown what
    /// the Loc-RIB holds: nothing while the next hop is unknown, the route
    /// once it resolves, a withdraw when it stops resolving or the
    /// neighbor takes the route back.
    #[tokio::test]
    async fn a_neighbors_route_reaches_the_station_while_its_next_hop_resolves() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        who(&mut bgp);
        target_to(&mut bgp, &station);
        loc_rib(&mut bgp, "ipv4");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("the Loc-RIB's Peer Up");
        };
        assert_eq!(up.peer.peer_type, PeerType::LocRibInstance);
        assert_eq!(up.peer.asn, 65001);
        assert_eq!(up.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
        dump(&mut bgp).await;
        assert_eq!(say(&conn.expect().await), "eor ipv4");

        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        let BmpMessage::PeerUp(neighbor_up) = conn.expect().await else {
            panic!("the neighbor's Peer Up");
        };
        assert_eq!(neighbor_up.peer.peer_type, PeerType::GlobalInstance);

        // The route arrives; its next hop is not known to resolve yet.
        far.send(&update("10.1.0.0/16", "192.0.2.9")).await;
        let prefix: Ipv4Net = "10.1.0.0/16".parse().unwrap();
        super::super::instance::run_until(&mut bgp, |bgp| {
            !bgp.shard.v4.candidates(prefix).is_empty()
        })
        .await;
        assert!(bgp.shard.v4.1.get(&prefix).is_none(), "not selected");

        resolve(&mut bgp, "192.0.2.9", true);
        let learned = monitoring_of(conn.expect().await);
        assert!(learned.peer.time().is_some());
        assert_eq!(
            say(&BmpMessage::RouteMonitoring(learned)),
            "+10.1.0.0/16 path=65002"
        );

        resolve(&mut bgp, "192.0.2.9", false);
        assert_eq!(say(&conn.expect().await), "-10.1.0.0/16");
        resolve(&mut bgp, "192.0.2.9", true);
        assert_eq!(say(&conn.expect().await), "+10.1.0.0/16 path=65002");

        far.send(&withdraw("10.1.0.0/16")).await;
        super::super::instance::run_until(&mut bgp, |bgp| {
            bgp.shard.v4.candidates(prefix).is_empty()
        })
        .await;
        assert_eq!(say(&conn.expect().await), "-10.1.0.0/16");
    }

    /// The BGP Identifier comes from the RIB after the session to the
    /// station is open: the Loc-RIB is announced then, at the end of the
    /// turn, and again under the new one when the operator sets another.
    #[tokio::test]
    async fn the_loc_rib_is_announced_when_the_rib_names_the_router() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        target_to(&mut bgp, &station);
        loc_rib(&mut bgp, "ipv4");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert!(bgp.bmp.targets["c1"].loc_rib().is_none());

        bgp.process_rib_msg(RibRx::RouterIdUpdate(Ipv4Addr::new(3, 3, 3, 3)));
        bgp.event_upkeep();
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("the Loc-RIB's Peer Up");
        };
        assert_eq!(up.peer.peer_type, PeerType::LocRibInstance);
        assert_eq!(up.peer.bgp_id, Ipv4Addr::new(3, 3, 3, 3));
        dump(&mut bgp).await;
        assert_eq!(say(&conn.expect().await), "eor ipv4");

        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        bgp.event_upkeep();
        let BmpMessage::PeerDown(down) = conn.expect().await else {
            panic!("the Loc-RIB taken back");
        };
        assert_eq!(down.peer.bgp_id, Ipv4Addr::new(3, 3, 3, 3));
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("the Loc-RIB announced again");
        };
        assert_eq!(up.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
        dump(&mut bgp).await;
        assert_eq!(say(&conn.expect().await), "eor ipv4");
    }

    /// `set router-id` over a configured one, as a commit applies it: the
    /// old statement deleted, the new one set, between `CommitStart` and
    /// `CommitEnd`. In between the router goes by the RIB's identifier.
    /// The station sees one Peer Down and one Peer Up, old to new.
    #[tokio::test]
    async fn a_replaced_router_id_is_one_peer_down_and_one_peer_up() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        who(&mut bgp);
        bgp.process_rib_msg(RibRx::RouterIdUpdate(Ipv4Addr::new(3, 3, 3, 3)));
        assert_eq!(bgp.router_id, Ipv4Addr::new(1, 1, 1, 1), "configured wins");
        target_to(&mut bgp, &station);
        loc_rib(&mut bgp, "ipv4");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
        dump(&mut bgp).await;
        assert_eq!(say(&conn.expect().await), "eor ipv4");

        bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitStart));
        bgp.event_upkeep();
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/global/router-id",
            &["1.1.1.1"],
        );
        assert_eq!(bgp.router_id, Ipv4Addr::new(3, 3, 3, 3));
        bgp.event_upkeep();
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.9"]);
        bgp.event_upkeep();
        bgp.process_cm_msg(ConfigRequest::new(vec![], ConfigOp::CommitEnd));
        bgp.event_upkeep();

        let BmpMessage::PeerDown(down) = conn.expect().await else {
            panic!("the Loc-RIB taken back");
        };
        assert_eq!(down.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("the Loc-RIB announced again");
        };
        assert_eq!(up.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 9));
        dump(&mut bgp).await;
        assert_eq!(say(&conn.expect().await), "eor ipv4");
    }

    /// A route the router originates is in its Loc-RIB too (RFC 9069
    /// §1), with no AS in its path and no next hop but its own.
    #[tokio::test]
    async fn a_network_statement_is_reported() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        who(&mut bgp);
        target_to(&mut bgp, &station);
        loc_rib(&mut bgp, "ipv4");
        loc_rib(&mut bgp, "ipv6");
        bgp.apply_bmp_commit_diff();
        set(
            &mut bgp,
            "/router/bgp/afi-safi/network",
            &["ipv4", "10.5.0.0/16"],
        );
        bgp.event_upkeep();

        let mut conn = station_session(&mut bgp, &station).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
        dump(&mut bgp).await;
        let dumped = monitoring_of(conn.expect().await);
        let decoded = decode(&dumped.update);
        assert_eq!(decoded.ipv4_update[0].prefix.to_string(), "10.5.0.0/16");
        assert_eq!(
            decoded.bgp_attr.unwrap().nexthop,
            Some(BgpNexthop::Ipv4(Ipv4Addr::UNSPECIFIED))
        );
        assert_eq!(say(&conn.expect().await), "eor ipv4");
        assert_eq!(say(&conn.expect().await), "eor ipv6");

        set(
            &mut bgp,
            "/router/bgp/afi-safi/network",
            &["ipv6", "2001:db8:5::/48"],
        );
        bgp.event_upkeep();
        assert_eq!(say(&conn.expect().await), "+2001:db8:5::/48 path=");
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/afi-safi/network",
            &["ipv4", "10.5.0.0/16"],
        );
        bgp.event_upkeep();
        assert_eq!(say(&conn.expect().await), "-10.5.0.0/16");
    }
}
