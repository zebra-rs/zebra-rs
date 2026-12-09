//! Statistics Reports: when the target task asks for a round, what a
//! round puts on the wire, and when a round is not made.

use std::time::{Instant, SystemTime};

use bgp_packet::{As4Path, BgpAttr, BgpNexthop, Origin};
use bmp_packet::{Stat, StatisticsReport, TYPE_STATISTICS_REPORT};
use ipnet::{Ipv4Net, Ipv6Net};

use crate::bgp::route::{BgpRib, BgpRibType};

use super::super::config::BmpViews;
use super::super::event::{BmpEvent, BmpPeerId, PeerFamilies};
use super::*;

/// A target that is sent Statistics Reports every `every` seconds; none
/// with zero, which leaves the test to ask for a round itself.
fn reporting(port: u16, every: u32) -> BmpTargetConfig {
    BmpTargetConfig {
        stats_interval: every,
        ..config(port)
    }
}

/// The session to `station` opens: the Initiation is read.
async fn opened(router: &mut Router, station: &Station) -> Conn {
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    conn
}

async fn report(conn: &mut Conn) -> StatisticsReport {
    match conn.expect().await {
        BmpMessage::StatisticsReport(report) => report,
        other => panic!("a Statistics Report, not {other:?}"),
    }
}

/// What a test says of the neighbor `ident`: a number that is its own.
fn of_its_own(ident: usize, _epoch: u32) -> Option<Vec<Stat>> {
    Some(vec![Stat::AdjRibIn(ident as u64)])
}

/// A path of the neighbor `ident`.
fn row(ident: usize, nexthop: BgpNexthop) -> BgpRib {
    let attr = BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::default()),
        nexthop: Some(nexthop),
        ..Default::default()
    };
    BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, ident as u8),
        BgpRibType::EBGP,
        0,
        0,
        &attr,
        None,
        None,
        false,
    )
}

impl Router {
    /// The round the session of the target `c1` asks for.
    fn round(&self) -> StatsDue {
        let target = self.target("c1");
        StatsDue {
            id: target.id,
            session: target.session().expect("a session"),
        }
    }

    /// The neighbor `ident` comes up, and the station reads its Peer Up.
    /// Returns the epoch of that Peer Up.
    async fn neighbor_up(&mut self, ident: usize, conn: &mut Conn) -> u32 {
        let epoch = self
            .bmp
            .peer_up(ident, peer_up(ident as u8), Default::default());
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
        epoch
    }
}

/// The target task keeps the time: one `stats-interval` after the session
/// opened it asks the BGP task for a round, and again after each interval
/// that follows.
#[tokio::test]
async fn the_target_task_asks_for_a_round_every_stats_interval() {
    let station = Station::new().await;
    let mut router = Router::new();
    // Before the session can be open.
    let since = Instant::now();
    router.add("c1", reporting(station.port(), 1));
    let _conn = opened(&mut router, &station).await;
    for round in 1..=2 {
        assert_eq!(router.notice().await, "stats");
        assert_eq!(router.due, Some(router.round()));
        assert!(
            since.elapsed() >= Duration::from_secs(round),
            "round {round} after {:?}",
            since.elapsed()
        );
    }
}

/// `stats-interval` changes under a session without ending it, and the
/// time counts again from the change. Set to zero, no round is asked for.
#[tokio::test]
async fn a_changed_stats_interval_counts_from_the_change() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", reporting(station.port(), 3600));
    let mut conn = opened(&mut router, &station).await;
    let session = router.target("c1").session();

    let since = Instant::now();
    let target = router.bmp.targets.get_mut("c1").unwrap();
    target.reconfig(&reporting(station.port(), 1));
    assert_eq!(router.notice().await, "stats");
    assert!(since.elapsed() >= Duration::from_secs(1));
    assert_eq!(router.target("c1").session(), session);

    // The round that was due a second later is not asked for.
    let target = router.bmp.targets.get_mut("c1").unwrap();
    target.reconfig(&reporting(station.port(), 0));
    let quiet = timeout(Duration::from_millis(1500), router.rx.recv()).await;
    assert!(quiet.is_err(), "{quiet:?}");

    // The session is the one it was.
    assert_eq!(router.target("c1").session(), session);
    router.neighbor_up(1, &mut conn).await;
}

/// A round is a Statistics Report for every neighbor the session was told
/// of, under that neighbor's own header and stamped with the time of the
/// round, then one for the Loc-RIB the session is shown (RFC 9069 §5.6).
/// A neighbor nothing can be said of gets none.
#[tokio::test]
async fn a_round_is_a_report_for_each_neighbor_and_one_for_the_loc_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    let mut shown = reporting(station.port(), 0);
    let loc_rib = BmpViews {
        loc_rib: true,
        ..Default::default()
    };
    shown.afi_safi.insert(BmpFamily::Ipv4, loc_rib);
    shown.afi_safi.insert(BmpFamily::Ipv6, loc_rib);
    router.add("c1", shown);
    for prefix in ["10.1.0.0/16", "10.2.0.0/16"] {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        let nexthop = BgpNexthop::Ipv4(Ipv4Addr::new(192, 0, 2, 2));
        router.shard.v4.update(prefix, row(2, nexthop));
    }
    let prefix: Ipv6Net = "2001:db8:1::/48".parse().unwrap();
    let nexthop = BgpNexthop::Ipv6("2001:db8::2".parse().unwrap());
    router.shard.v6.update(prefix, row(2, nexthop));

    let mut conn = opened(&mut router, &station).await;
    let BmpMessage::PeerUp(loc_rib_up) = conn.expect().await else {
        panic!("the Loc-RIB's Peer Up");
    };
    // The dump: three routes, and an End-of-RIB for each family.
    router.dump("c1").await;
    for _ in 0..5 {
        let message = conn.expect().await;
        assert!(
            matches!(message, BmpMessage::RouteMonitoring(_)),
            "{message:?}"
        );
    }
    let mut epochs = Vec::new();
    for ident in [2, 3, 4] {
        epochs.push((ident, router.neighbor_up(ident, &mut conn).await));
    }

    let before = SystemTime::now();
    let due = router.round();
    let mut asked = Vec::new();
    router.bmp.stats_report(due, &router.shard, |ident, epoch| {
        asked.push((ident, epoch));
        (ident != 3).then(|| vec![Stat::AdjRibIn(ident as u64 * 10)])
    });
    // Each neighbor is asked about under the Peer Up that is out.
    assert_eq!(asked, epochs);

    let mut times = Vec::new();
    for ident in [2u8, 4] {
        let report = report(&mut conn).await;
        let told = peer_up(ident).peer;
        assert_eq!(report.peer.peer_type, PeerType::GlobalInstance);
        assert_eq!(report.peer.address, told.address);
        assert_eq!(report.peer.asn, told.asn);
        assert_eq!(report.peer.bgp_id, told.bgp_id);
        assert_eq!(report.peer.flags, told.flags, "not the post-policy RIB");
        assert_eq!(report.stats, [Stat::AdjRibIn(u64::from(ident) * 10)]);
        times.push(report.peer.time().expect("the time of the round"));
    }
    let of_loc_rib = report(&mut conn).await;
    assert_eq!(of_loc_rib.peer.peer_type, PeerType::LocRibInstance);
    assert_eq!(of_loc_rib.peer.asn, loc_rib_up.peer.asn);
    assert_eq!(of_loc_rib.peer.bgp_id, loc_rib_up.peer.bgp_id);
    assert_eq!(of_loc_rib.peer.flags, loc_rib_up.peer.flags);
    assert_eq!(
        of_loc_rib.stats,
        [
            Stat::LocRib(3),
            Stat::LocRibFamily {
                afi: 1,
                safi: 1,
                routes: 2
            },
            Stat::LocRibFamily {
                afi: 2,
                safi: 1,
                routes: 1
            },
        ]
    );
    times.push(of_loc_rib.peer.time().expect("the time of the round"));

    // One time for the round, and it is the time it was made: the wire
    // carries it to the microsecond.
    assert!(times.iter().all(|time| *time == times[0]), "{times:?}");
    assert!(times[0] + Duration::from_micros(1) > before, "{times:?}");
    assert!(times[0] <= SystemTime::now());

    assert_eq!(router.target("c1").stats_skipped(), 0);
    assert_eq!(router.target("c1").shared.sent(TYPE_STATISTICS_REPORT), 3);
}

/// A round is sent whole or not at all, and takes no more than half of
/// what is free in the session's queue: one that does not fit is skipped
/// and counted, and nothing of it is sent.
#[tokio::test]
async fn a_round_that_does_not_fit_is_skipped_whole() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add_with_queue("c1", reporting(station.port(), 0), 4);
    let mut conn = opened(&mut router, &station).await;
    for ident in [2, 3] {
        router.neighbor_up(ident, &mut conn).await;
    }
    let due = router.round();

    // Two reports into a queue of four that is empty: half of it.
    router.bmp.stats_report(due, &router.shard, of_its_own);
    for ident in [2, 3] {
        assert_eq!(report(&mut conn).await.stats, [Stat::AdjRibIn(ident)]);
    }
    assert_eq!(router.target("c1").stats_skipped(), 0);

    // With a third neighbor the round is three, and does not fit.
    router.neighbor_up(4, &mut conn).await;
    router.bmp.stats_report(due, &router.shard, of_its_own);
    assert_eq!(router.target("c1").stats_skipped(), 1);
    assert!(router.target("c1").is_up(), "skipped, not overrun");

    // Nothing of it was sent: what the station reads next is the Peer
    // Down that follows, and then the round that fits again.
    router.bmp.peer_down(4, connection_failed());
    let message = conn.expect().await;
    assert!(matches!(message, BmpMessage::PeerDown(_)), "{message:?}");
    router.bmp.stats_report(due, &router.shard, of_its_own);
    for ident in [2, 3] {
        assert_eq!(report(&mut conn).await.stats, [Stat::AdjRibIn(ident)]);
    }
    assert_eq!(router.target("c1").stats_skipped(), 1);
}

/// A round asked for by a session that is over, or by a task that is no
/// longer the target's, is not made — and is not one that was skipped.
#[tokio::test]
async fn a_round_of_a_session_that_is_over_is_not_made() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", reporting(station.port(), 0));
    let mut conn = opened(&mut router, &station).await;
    router.neighbor_up(2, &mut conn).await;
    let due = router.round();

    // A notice names the task it is from.
    let from = |target: &str, id: u64| BmpNotice::StatsDue {
        target: target.to_string(),
        id,
        session: due.session,
    };
    let tracing = Default::default();
    let asked = |router: &mut Router, notice| router.bmp.notice(notice, &tracing, None);
    assert_eq!(asked(&mut router, from("c1", due.id)), Some(due));
    assert_eq!(asked(&mut router, from("c1", due.id + 1)), None);
    assert_eq!(asked(&mut router, from("c9", due.id)), None);

    let another_session = StatsDue {
        session: due.session + 1,
        ..due
    };
    let another_task = StatsDue {
        id: due.id + 1,
        ..due
    };
    for stale in [another_session, another_task] {
        router.bmp.stats_report(stale, &router.shard, of_its_own);
        assert_eq!(router.bmp.stats_gather(stale, 2), None);
    }
    assert_eq!(router.target("c1").stats_skipped(), 0);

    // Nothing of them was sent: what the station reads next is the Peer
    // Up that follows, and then the round that is the session's.
    router.neighbor_up(3, &mut conn).await;
    router.bmp.stats_report(due, &router.shard, of_its_own);
    for ident in [2, 3] {
        assert_eq!(report(&mut conn).await.stats, [Stat::AdjRibIn(ident)]);
    }
    assert_eq!(router.target("c1").shared.sent(TYPE_STATISTICS_REPORT), 2);
}

/// The shard workers are told which neighbors send path identifiers with
/// their IPv4 routes: those whose session carries IPv4 unicast that way.
#[test]
fn the_neighbors_whose_ipv4_routes_have_path_identifiers_are_named() {
    let mut router = Router::new();
    for (ident, families) in [
        (2, PeerFamilies::new(Some(true), None)),
        (3, PeerFamilies::new(Some(false), Some(true))),
        (4, PeerFamilies::new(None, Some(true))),
        (5, PeerFamilies::new(Some(true), Some(false))),
    ] {
        router.bmp.peer_up(ident, peer_up(ident as u8), families);
    }
    assert_eq!(router.bmp.add_path_v4(), [2, 5]);
}

/// With shard workers a round waits for each of them, and a session
/// waits for one round at a time: a round that comes due while the one
/// before still waits is skipped. An answer to another round is nobody's.
#[tokio::test]
async fn a_round_waits_for_every_shard_worker() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", reporting(station.port(), 0));
    let mut conn = opened(&mut router, &station).await;
    let epoch = router.neighbor_up(2, &mut conn).await;
    let due = router.round();

    let round = router.bmp.stats_gather(due, 2).expect("the workers");
    assert_eq!(router.bmp.stats_gather(due, 2), None, "one at a time");
    assert_eq!(router.target("c1").stats_skipped(), 1);

    let other = router.bmp.stats_answer(round + 1, vec![(2, epoch, 9)]);
    assert!(other.is_none(), "not the round that waits");
    let first = router.bmp.stats_answer(round, vec![(2, epoch, 3)]);
    assert!(first.is_none(), "one worker is still to answer");
    let (whose, gathered) = router
        .bmp
        .stats_answer(round, vec![(2, epoch, 4)])
        .expect("the last worker's answer");
    assert_eq!(whose, due);
    assert_eq!(gathered.v4_unicast(2, epoch), Some(7));

    // The round is over: an answer that comes late is nobody's, and the
    // next round goes by another name.
    assert!(router.bmp.stats_answer(round, Vec::new()).is_none());
    let next = router.bmp.stats_gather(due, 2).expect("the workers");
    assert_ne!(next, round);
    assert_eq!(router.target("c1").stats_skipped(), 1);
}

/// An answer goes to the session whose round it is: two targets each wait
/// for their own.
#[tokio::test]
async fn each_session_waits_for_its_own_round() {
    let (one, two) = (Station::new().await, Station::new().await);
    let mut router = Router::new();
    router.add("c1", reporting(one.port(), 0));
    let _first = opened(&mut router, &one).await;
    router.add("c2", reporting(two.port(), 0));
    let _second = opened(&mut router, &two).await;
    let due = |router: &Router, name: &str| StatsDue {
        id: router.target(name).id,
        session: router.target(name).session().expect("a session"),
    };
    let (due1, due2) = (due(&router, "c1"), due(&router, "c2"));

    let round1 = router.bmp.stats_gather(due1, 1).expect("the worker");
    let round2 = router.bmp.stats_gather(due2, 1).expect("the worker");
    assert_ne!(round1, round2);
    let (whose, gathered) = router
        .bmp
        .stats_answer(round2, vec![(2, 5, 8)])
        .expect("the only worker's answer");
    assert_eq!(whose, due2);
    assert_eq!(gathered.v4_unicast(2, 5), Some(8));
    let (whose, gathered) = router
        .bmp
        .stats_answer(round1, vec![(2, 5, 1)])
        .expect("the only worker's answer");
    assert_eq!(whose, due1);
    assert_eq!(gathered.v4_unicast(2, 5), Some(1));
}

/// A session that ends takes the round it waited for with it: what the
/// workers answer afterwards is for nobody, and the session that follows
/// begins with no round out.
#[tokio::test]
async fn a_round_whose_session_ended_while_it_waited_is_dropped() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", reporting(station.port(), 0));
    let conn = opened(&mut router, &station).await;
    let round = router
        .bmp
        .stats_gather(router.round(), 1)
        .expect("the worker");

    drop(conn);
    assert_eq!(router.notice().await, "down");
    assert!(router.bmp.stats_answer(round, Vec::new()).is_none());

    let _conn = opened(&mut router, &station).await;
    let due = router.round();
    assert!(router.bmp.stats_gather(due, 1).is_some());
    assert_eq!(router.target("c1").stats_skipped(), 0);
}

/// A report is of one Peer Up. One made for a Peer Up that is no longer
/// the one out, or for a peer the session was never told of, is not sent.
#[tokio::test]
async fn a_report_of_a_peer_up_that_is_over_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", reporting(station.port(), 0));
    let mut conn = opened(&mut router, &station).await;
    let epoch = router.neighbor_up(2, &mut conn).await;

    let stats = |ident: usize, epoch: u32, routes: u64| BmpEvent::Stats {
        peer: BmpPeerId::Neighbor(ident),
        epoch,
        time: SystemTime::now(),
        stats: vec![Stat::AdjRibIn(routes)],
    };
    let target = router.bmp.targets.get_mut("c1").unwrap();
    target.feed("c1", stats(2, epoch.wrapping_add(1), 1));
    target.feed("c1", stats(9, epoch, 2));
    target.feed("c1", stats(2, epoch, 3));
    assert_eq!(report(&mut conn).await.stats, [Stat::AdjRibIn(3)]);
}

mod instance {
    use std::collections::VecDeque;
    use std::str::FromStr;

    use bgp_packet::{
        AddPathSendReceive, AddPathValue, Afi, AfiSafi, BgpCap, CapMultiProtocol, Ipv4Nlri, Safi,
        UpdatePacket,
    };
    use bytes::BytesMut;

    use crate::bgp::inst::Bgp;
    use crate::bgp::peer::UpdateFaults;
    use crate::bgp::shard::ShardOut;
    use crate::bgp::shard::pool::{ShardPool, ShardResult};
    use crate::config::{Args, ConfigOp};

    use super::super::instance::{
        NEIGHBOR, close_with_notification, config, configure_neighbor, fresh_bgp, neighbor,
        run_until, session_comes_up, session_comes_up_with, set, station_session, target_to,
    };
    use super::*;

    const STATS_INTERVAL: &str = "/router/bgp/bmp/target/stats-interval";

    /// `stats-interval <seconds>` of the target `c1`, committed.
    fn stats_every(bgp: &mut Bgp, seconds: &str) {
        set(bgp, STATS_INTERVAL, &["c1", seconds]);
        bgp.apply_bmp_commit_diff();
    }

    /// `show bgp bmp`.
    fn shown(bgp: &Bgp) -> String {
        crate::bgp::bmp::show::show_bgp_bmp(bgp, Args(VecDeque::new()), false).unwrap()
    }

    /// An UPDATE as the neighbor sends it: one IPv4 prefix with the AS
    /// path `path`. Two-octet AS numbers: the neighbor's OPEN did not
    /// offer four.
    fn update(prefix: &str, path: &str) -> BytesMut {
        update_path(prefix, 0, path)
    }

    /// [`update`] under the path identifier `id`, as a neighbor that
    /// sends them writes it; zero is one that sends none.
    fn update_path(prefix: &str, id: u32, path: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(path).unwrap()),
            nexthop: Some(BgpNexthop::Ipv4("192.0.2.9".parse().unwrap())),
            ..Default::default()
        });
        packet.ipv4_update.push(Ipv4Nlri {
            id,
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

    /// How many candidate paths there are for `prefix`.
    fn candidates(bgp: &Bgp, prefix: &str) -> usize {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        bgp.shard.v4.candidates(prefix).len()
    }

    /// Whether the neighbor has a candidate path for `prefix`.
    fn accepted(bgp: &Bgp, prefix: &str) -> bool {
        candidates(bgp, prefix) > 0
    }

    /// An instance with two shard workers.
    fn pooled_bgp() -> Bgp {
        let mut bgp = fresh_bgp();
        let (tx, rx) = mpsc::unbounded_channel();
        bgp.shards = Some(ShardPool::spawn(
            (0..2).map(|_| Default::default()).collect(),
            tx,
        ));
        bgp.shard_results_rx = rx;
        bgp
    }

    /// One turn of the BGP task's loop, short of its upkeep: a message,
    /// a shard worker's answer or a wake-up of the dump, whichever is
    /// there, or nothing for a moment.
    async fn turn(bgp: &mut Bgp) {
        tokio::select! {
            Some(message) = bgp.rx.recv() => bgp.process_msg(message),
            Some(result) = bgp.shard_results_rx.recv() => bgp.process_shard_result(result),
            Some(()) = bgp.bmp.tick_rx.recv() => {
                bgp.bmp.dump_tick(&bgp.shard, bgp.shards.as_ref());
            }
            _ = tokio::time::sleep(Duration::from_millis(20)) => {}
        }
    }

    async fn turn_until(bgp: &mut Bgp, mut done: impl FnMut(&Bgp) -> bool) {
        let started = Instant::now();
        while !done(bgp) {
            assert!(started.elapsed() < PATIENCE, "it does not come about");
            turn(bgp).await;
            bgp.event_upkeep();
        }
    }

    /// The next Statistics Report the station is sent, while the BGP
    /// task's loop turns. Nothing else is to come before it.
    async fn next_report(bgp: &mut Bgp, conn: &mut Conn) -> StatisticsReport {
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < PATIENCE, "the station is sent none");
            tokio::select! {
                message = conn.next() => match message.expect("a message") {
                    BmpMessage::StatisticsReport(report) => return report,
                    other => panic!("a Statistics Report, not {other:?}"),
                },
                _ = turn(bgp) => bgp.event_upkeep(),
            }
        }
    }

    /// What a report says of a neighbor that carries IPv4 unicast alone,
    /// has `routes` in its Adj-RIB-In and had `as_path_loops` UPDATEs
    /// refused for our AS in their path. It is sent nothing: its own
    /// routes do not go back to it.
    fn says(as_path_loops: u32, routes: u64) -> Vec<Stat> {
        vec![
            Stat::ClusterListLoops(0),
            Stat::AsPathLoops(as_path_loops),
            Stat::OriginatorIdLoops(0),
            Stat::AdjRibIn(routes),
            Stat::AdjRibInFamily {
                afi: 1,
                safi: 1,
                routes,
            },
            Stat::TreatAsWithdrawUpdates(0),
            Stat::TreatAsWithdrawPrefixes(0),
            Stat::AdjRibOutPost(0),
            Stat::AdjRibOutPostFamily {
                afi: 1,
                safi: 1,
                routes: 0,
            },
        ]
    }

    /// A 10.x.0.0/16 whose routes worker `worker` holds: the `nth` one.
    fn held_by(bgp: &Bgp, worker: usize, nth: usize) -> String {
        let pool = bgp.shards.as_ref().unwrap();
        (1..=255u8)
            .map(|second| Ipv4Addr::new(10, second, 0, 0))
            .filter(|addr| pool.shard_of((*addr).into()) == worker)
            .nth(nth)
            .map(|addr| format!("{addr}/16"))
            .expect("each worker holds some")
    }

    /// `stats-interval` is a leaf of its own: set and deleted without a
    /// new session.
    #[tokio::test]
    async fn the_stats_interval_follows_the_configuration_and_keeps_the_session() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let _conn = station_session(&mut bgp, &station).await;
        let (id, session) = {
            let target = &bgp.bmp.targets["c1"];
            assert_eq!(target.config.stats_interval, 0);
            assert_eq!(target.config.stats_interval(), None);
            (target.id, target.session())
        };

        assert!(!shown(&bgp).contains("Statistics:"), "{}", shown(&bgp));

        stats_every(&mut bgp, "30");
        let target = &bgp.bmp.targets["c1"];
        assert_eq!(target.config.stats_interval, 30);
        assert_eq!(
            target.config.stats_interval(),
            Some(Duration::from_secs(30))
        );
        assert!(
            shown(&bgp).contains("  Statistics: every 30 seconds, 0 rounds skipped\n"),
            "{}",
            shown(&bgp)
        );

        config(&mut bgp, ConfigOp::Delete, STATS_INTERVAL, &["c1"]);
        bgp.apply_bmp_commit_diff();
        let target = &bgp.bmp.targets["c1"];
        assert_eq!(target.config.stats_interval, 0);
        assert_eq!((target.id, target.session()), (id, session));
        assert!(target.is_up());
        assert!(!shown(&bgp).contains("Statistics:"), "{}", shown(&bgp));
    }

    /// The report of a neighbor says how many routes its Adj-RIB-In
    /// holds when the report is made, and how many of its UPDATEs were
    /// refused since its session came up.
    #[tokio::test]
    async fn a_neighbors_report_says_what_it_sent_and_what_was_refused() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        let BmpMessage::PeerUp(up) = conn.expect().await else {
            panic!("the neighbor's Peer Up");
        };

        far.send(&update("10.1.0.0/16", "65002")).await;
        far.send(&update("10.2.0.0/16", "65002")).await;
        // Our AS in its path: refused, and in no table.
        far.send(&update("10.3.0.0/16", "65002 65001")).await;
        run_until(&mut bgp, |bgp| {
            neighbor(bgp).update_faults.as_path_loops == 1
        })
        .await;
        assert!(accepted(&bgp, "10.2.0.0/16"));

        stats_every(&mut bgp, "1");
        let report = next_report(&mut bgp, &mut conn).await;
        assert_eq!(report.peer.address, up.peer.address);
        assert_eq!(report.peer.asn, 65002);
        assert_eq!(report.stats, says(1, 2));
        // It is among what was sent; no other kind of message was.
        let shown = shown(&bgp);
        assert!(shown.contains(" 0 route monitoring, "), "{shown}");
        assert!(!shown.contains(" 0 statistics report, "), "{shown}");

        // A route less: the reports that follow say so.
        far.send(&withdraw("10.1.0.0/16")).await;
        let started = Instant::now();
        loop {
            let report = next_report(&mut bgp, &mut conn).await;
            if report.stats == says(1, 1) {
                break;
            }
            assert_eq!(report.stats, says(1, 2), "made before the withdrawal");
            assert!(started.elapsed() < PATIENCE, "the report does not follow");
        }
        assert_eq!(bgp.bmp.targets["c1"].stats_skipped(), 0);
    }

    /// The counters are a session's: they start again when the neighbor
    /// comes up again.
    #[tokio::test]
    async fn the_counters_start_again_with_the_session() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        far.send(&update("10.3.0.0/16", "65002 65001")).await;
        run_until(&mut bgp, |bgp| {
            neighbor(bgp).update_faults.as_path_loops == 1
        })
        .await;

        close_with_notification(&mut bgp);
        let _far = session_comes_up(&mut bgp).await;
        assert_eq!(neighbor(&bgp).update_faults, UpdateFaults::default());
        for kind in ["up", "down", "up"] {
            let message = conn.expect().await;
            let read = match message {
                BmpMessage::PeerUp(_) => "up",
                BmpMessage::PeerDown(_) => "down",
                other => panic!("not a Peer Up or Peer Down: {other:?}"),
            };
            assert_eq!(read, kind);
        }

        stats_every(&mut bgp, "1");
        let report = next_report(&mut bgp, &mut conn).await;
        assert_eq!(report.stats, says(0, 0));
    }

    /// With shard workers the IPv4 unicast Adj-RIB-In of a neighbor is
    /// theirs, in parts: the report says the sum of what each holds. What
    /// was refused is counted where the UPDATE arrives, as without them.
    #[tokio::test]
    async fn with_shard_workers_a_report_adds_up_what_each_holds() {
        let station = Station::new().await;
        let mut bgp = pooled_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up(&mut bgp).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));

        // Two routes for one worker, one for the other.
        let prefixes = [
            held_by(&bgp, 0, 0),
            held_by(&bgp, 0, 1),
            held_by(&bgp, 1, 0),
        ];
        for prefix in &prefixes {
            far.send(&update(prefix, "65002")).await;
        }
        far.send(&update("172.16.0.0/16", "65002 65001")).await;
        turn_until(&mut bgp, |bgp| {
            prefixes.iter().all(|prefix| accepted(bgp, prefix))
                && neighbor(bgp).update_faults.as_path_loops == 1
        })
        .await;
        // The main task holds none of the table.
        let held = bgp.shard.adj_in(neighbor(&bgp).ident);
        assert!(held.is_none_or(|adj_in| adj_in.v4.0.is_empty()));

        stats_every(&mut bgp, "1");
        let report = next_report(&mut bgp, &mut conn).await;
        assert_eq!(report.stats, says(1, 3));
        assert_eq!(bgp.bmp.targets["c1"].stats_skipped(), 0);
    }

    /// With shard workers, of a neighbor that sends path identifiers
    /// with its IPv4 routes each path is a route: the workers are told
    /// which neighbors those are, and count their paths.
    #[tokio::test]
    async fn with_shard_workers_the_paths_of_an_add_path_neighbor_are_counted() {
        let station = Station::new().await;
        let mut bgp = pooled_bgp();
        configure_neighbor(&mut bgp);
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(&mut bgp, enabled, &[NEIGHBOR, "ipv4", "true"]);
        let add_path = "/router/bgp/neighbor/afi-safi/add-path";
        set(&mut bgp, add_path, &[NEIGHBOR, "ipv4", "receive"]);
        let v4 = AfiSafi::new(Afi::Ip, Safi::Unicast);
        let mut caps = BgpCap::default();
        caps.mp
            .insert(v4, CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast));
        let sends = AddPathValue {
            afi: Afi::Ip,
            safi: Safi::Unicast,
            send_receive: AddPathSendReceive::Send,
        };
        caps.addpath.insert(v4, sends);
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let (mut far, _, _) = session_comes_up_with(&mut bgp, caps).await;
        assert!(neighbor(&bgp).opt.is_add_path_recv(Afi::Ip, Safi::Unicast));
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));

        // Two paths for one prefix.
        let prefix = held_by(&bgp, 0, 0);
        far.send(&update_path(&prefix, 1, "65002")).await;
        far.send(&update_path(&prefix, 2, "65002 65009")).await;
        turn_until(&mut bgp, |bgp| candidates(bgp, &prefix) == 2).await;

        stats_every(&mut bgp, "1");
        let report = next_report(&mut bgp, &mut conn).await;
        assert_eq!(report.stats, says(0, 2));
    }

    /// With shard workers, a neighbor whose session is not the one the
    /// workers counted — it began, or ended and began again, after they
    /// were asked — is left out of the round. The round after says what
    /// they counted of the session that is up.
    #[tokio::test]
    async fn a_neighbor_the_workers_counted_under_another_session_is_left_out() {
        let station = Station::new().await;
        let mut bgp = pooled_bgp();
        target_to(&mut bgp, &station);
        let mut conn = station_session(&mut bgp, &station).await;
        let _far = session_comes_up(&mut bgp).await;
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));

        let ident = neighbor(&bgp).ident;
        let epoch = bgp.bmp.peers[&ident].epoch;
        let due = {
            let target = &bgp.bmp.targets["c1"];
            StatsDue {
                id: target.id,
                session: target.session().expect("a session"),
            }
        };
        // Both workers answer the round: five routes and two, counted
        // under the Peer Up `epoch`.
        let answer = |bgp: &mut Bgp, round: u64, epoch: u32| {
            for (shard, routes) in [5, 2].into_iter().enumerate() {
                bgp.process_shard_result(ShardResult {
                    shard,
                    out: vec![ShardOut::BmpStatsV4 {
                        round,
                        counts: vec![(ident, epoch, routes)],
                    }],
                });
            }
        };

        let round = bgp.bmp.stats_gather(due, 2).expect("the workers");
        answer(&mut bgp, round, epoch.wrapping_sub(1));
        let round = bgp.bmp.stats_gather(due, 2).expect("the round is over");
        answer(&mut bgp, round, epoch);

        // One report, and it is the second round's.
        let BmpMessage::StatisticsReport(report) = conn.expect().await else {
            panic!("a Statistics Report");
        };
        assert_eq!(report.stats, says(0, 7));
        assert_eq!(bgp.bmp.targets["c1"].stats_skipped(), 0);

        // A round that comes due while the workers are asked is skipped,
        // and `show bgp bmp` counts it.
        stats_every(&mut bgp, "3600");
        assert!(bgp.bmp.stats_gather(due, 2).is_some());
        assert!(bgp.bmp.stats_gather(due, 2).is_none());
        let shown = shown(&bgp);
        assert!(
            shown.contains("  Statistics: every 3600 seconds, 1 rounds skipped\n"),
            "{shown}"
        );
    }
}
