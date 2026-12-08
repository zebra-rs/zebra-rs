//! The task of a VRF reports to the targets of the default instance: on
//! the same sessions, under its own instance, as peers of its own.

use std::sync::atomic::Ordering;
use std::time::SystemTime;

use bmp_packet::Stat;

use crate::bgp::peer_map::PeerMap;

use super::super::config::BmpView;
use super::super::event::{BmpEvent, BmpPeerId, BmpScope, PeerFamilies};
use super::super::target::TargetSeed;
use super::*;

/// The route distinguisher 65000:`n`, as a VPN route carries it.
fn rd(n: u8) -> [u8; 8] {
    [0, 0, 0xfd, 0xe8, 0, 0, 0, n]
}

/// The BMP side of the task of a VRF whose route distinguisher is
/// 65000:`n`.
fn vrf(n: u8) -> Bmp {
    Bmp::of_a_vrf(Some(BmpScope::Rd(rd(n))))
}

/// The Peer Up of the neighbor 192.0.2.`last_octet` of that VRF.
fn vrf_peer_up(n: u8, last_octet: u8) -> bmp_packet::PeerUp {
    let mut up = peer_up(last_octet);
    up.peer.peer_type = PeerType::RdInstance;
    up.peer.distinguisher = rd(n);
    up
}

/// Who a per-peer header names: `global 192.0.2.1`, `rd1 192.0.2.1`.
fn who(peer: &PerPeerHeader) -> String {
    let instance = match peer.peer_type {
        PeerType::GlobalInstance => "global".to_string(),
        PeerType::RdInstance if peer.distinguisher == [0; 8] => "rd-zero".to_string(),
        PeerType::RdInstance => {
            assert_eq!(peer.distinguisher[..7], rd(0)[..7]);
            format!("rd{}", peer.distinguisher[7])
        }
        other => format!("{other:?}"),
    };
    format!("{instance} {}", peer.address)
}

/// A message in a line: `up rd1 192.0.2.1`, `down rd1 192.0.2.1
/// deconfigured`.
fn said(message: &BmpMessage) -> String {
    match message {
        BmpMessage::PeerUp(up) => format!("up {}", who(&up.peer)),
        BmpMessage::PeerDown(down) => {
            let why = match &down.reason {
                PeerDownReason::PeerDeconfigured => "deconfigured".to_string(),
                PeerDownReason::RemoteNoNotification => "remote".to_string(),
                PeerDownReason::LocalNoNotification { fsm_event } => format!("local/{fsm_event}"),
                other => format!("{other:?}"),
            };
            format!("down {} {why}", who(&down.peer))
        }
        BmpMessage::StatisticsReport(report) => format!("stats {}", who(&report.peer)),
        BmpMessage::Initiation(_) => "initiation".to_string(),
        BmpMessage::Termination(_) => "termination".to_string(),
        other => format!("{other:?}"),
    }
}

impl Router {
    /// What the default instance tells the task of a VRF that reports to
    /// `names`: each of them that runs, and the session it has open.
    fn seeds(&self, names: &[&str]) -> Vec<TargetSeed> {
        names
            .iter()
            .filter_map(|name| Some(self.bmp.targets.get(*name)?.seed(name)))
            .collect()
    }

    /// Take the next notice of a target task, pass it on to `vrfs` as
    /// the default instance does, and act on it. Says which it was.
    async fn notice_with(&mut self, vrfs: &mut [&mut Bmp]) -> &'static str {
        let message = timeout(PATIENCE, self.rx.recv())
            .await
            .expect("a notice")
            .unwrap();
        let Message::Bmp(notice) = message else {
            panic!("not a BMP notice: {message:?}");
        };
        let kind = match &notice {
            BmpNotice::Up { .. } => "up",
            BmpNotice::Down { .. } => "down",
            BmpNotice::StatsDue { .. } => "stats",
        };
        if kind != "stats" {
            for vrf in vrfs.iter_mut() {
                let due = vrf.notice(notice.clone(), &Default::default(), None);
                assert!(due.is_none());
            }
        }
        self.due = self
            .bmp
            .notice(notice, &Default::default(), Some(self.identity));
        kind
    }
}

/// A report about the neighbor `ident` of `bmp`, under the Peer Up that
/// is in force.
fn report(bmp: &mut Bmp, ident: usize) {
    let epoch = bmp.peers[&ident].epoch;
    bmp.feed(BmpEvent::Stats {
        peer: BmpPeerId::Neighbor(ident),
        epoch,
        time: SystemTime::now(),
        stats: vec![Stat::AsPathLoops(3)],
    });
}

/// A VRF that reports to a target whose session is open is announced on
/// it at once. Its neighbors go with the VRF's route distinguisher, next
/// to those of the default instance: the two count their neighbors from
/// the same idents, the addresses may be the same, and each is still a
/// peer of its own.
#[tokio::test]
async fn a_vrf_joins_the_session_that_is_open() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    router.bmp.peer_up(1, peer_up(1), Default::default());
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.1");

    // The same ident, and the same address, as the default instance's.
    let mut red = vrf(1);
    let up = vrf_peer_up(1, 1);
    red.record_peer(1, up.clone(), Default::default());
    assert_eq!(red.peers[&1].epoch, router.bmp.peers[&1].epoch);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert!(red.is_active());
    assert!(red.targets["c1"].is_up());
    assert_eq!(red.targets["c1"].id, router.target("c1").id);
    assert_eq!(conn.expect().await, BmpMessage::PeerUp(up));
    assert_eq!(red.peers_up().load(Ordering::Relaxed), 1);

    // What each says of its neighbor 1 is about its own.
    report(&mut router.bmp, 1);
    assert_eq!(said(&conn.expect().await), "stats global 192.0.2.1");
    report(&mut red, 1);
    assert_eq!(said(&conn.expect().await), "stats rd1 192.0.2.1");

    // A neighbor that comes up later is reported as it does.
    red.peer_up(2, vrf_peer_up(1, 2), Default::default());
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.2");
    assert_eq!(red.peers_up().load(Ordering::Relaxed), 2);

    // And each ends by itself.
    router.bmp.peer_down(1, connection_failed());
    assert_eq!(said(&conn.expect().await), "down global 192.0.2.1 remote");
    report(&mut red, 1);
    assert_eq!(said(&conn.expect().await), "stats rd1 192.0.2.1");
    red.peer_down(1, connection_failed());
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.1 remote");
    assert_eq!(red.peers_up().load(Ordering::Relaxed), 1);
}

/// A VRF that reports to a target with no session is told when one
/// opens, and its neighbors are announced on it: every one that is
/// Established, as on every session after that one.
#[tokio::test]
async fn a_session_that_opens_is_told_the_neighbors_of_a_vrf() {
    let station = Station::new().await;
    let mut router = Router::new();
    // No station yet: the target waits.
    router.add("c1", BmpTargetConfig::default());
    let mut red = vrf(1);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert!(red.is_active());
    assert!(!red.targets["c1"].is_up());
    red.peer_up(1, vrf_peer_up(1, 1), Default::default());
    red.peer_up(2, vrf_peer_up(1, 2), Default::default());

    // The station is configured. The session is another one, and the
    // VRF is told the target again, as after every commit.
    let located = config(station.port());
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&located);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert_eq!(red.targets["c1"].config, located);
    assert!(!red.targets["c1"].is_up());

    let mut conn = station.accept().await;
    assert_eq!(router.notice_with(&mut [&mut red]).await, "up");
    assert!(red.targets["c1"].is_up());
    assert_eq!(red.targets["c1"].session(), router.target("c1").session());
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.2");

    // Told again with nothing changed: nothing is said twice.
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    router.bmp.peer_up(9, peer_up(9), Default::default());
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.9");

    // The station goes, and comes back.
    drop(conn);
    assert_eq!(router.notice_with(&mut [&mut red]).await, "down");
    assert!(!red.targets["c1"].is_up());
    assert_eq!(red.peers.len(), 2, "the sessions of the VRF go on");
    let mut conn = station.accept().await;
    assert_eq!(router.notice_with(&mut [&mut red]).await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    let mut all = Vec::new();
    for _ in 0..3 {
        all.push(said(&conn.expect().await));
    }
    all.sort();
    assert_eq!(
        all,
        [
            "up global 192.0.2.9",
            "up rd1 192.0.2.1",
            "up rd1 192.0.2.2"
        ]
    );
}

/// A VRF that stops reporting to a target takes back what it told it:
/// its sessions go on, so each ends there with a Peer Down that says the
/// peer is no longer monitored (reason 5). The other targets are told
/// nothing, and nothing is said again when the task ends later.
#[tokio::test]
async fn a_vrf_that_stops_reporting_takes_its_neighbors_back() {
    let (first, second) = (Station::new().await, Station::new().await);
    let mut router = Router::new();
    router.add("c1", config(first.port()));
    router.add("c2", config(second.port()));
    let mut conns = Vec::new();
    for station in [&first, &second] {
        let mut conn = station.accept().await;
        assert_eq!(said(&conn.expect().await), "initiation");
        conns.push(conn);
    }
    let (mut c2, mut c1) = (conns.pop().unwrap(), conns.pop().unwrap());
    assert_eq!(router.notice().await, "up");
    assert_eq!(router.notice().await, "up");

    let mut red = vrf(1);
    red.record_peer(1, vrf_peer_up(1, 1), Default::default());
    red.record_peer(2, vrf_peer_up(1, 2), Default::default());
    red.follow(router.seeds(&["c1", "c2"]), &PeerMap::new());
    for conn in [&mut c1, &mut c2] {
        assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
        assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.2");
    }

    // No longer to c1.
    red.follow(router.seeds(&["c2"]), &PeerMap::new());
    assert!(!red.targets.contains_key("c1"));
    assert_eq!(said(&c1.expect().await), "down rd1 192.0.2.1 deconfigured");
    assert_eq!(said(&c1.expect().await), "down rd1 192.0.2.2 deconfigured");
    assert_eq!(red.peers.len(), 2, "c2 is still told of them");
    assert_eq!(red.peers_up().load(Ordering::Relaxed), 2);

    // A name no target has is none to report to.
    red.follow(router.seeds(&["c2", "c9"]), &PeerMap::new());
    assert_eq!(red.targets.len(), 1);

    // No longer to any.
    red.follow(Vec::new(), &PeerMap::new());
    assert!(!red.is_active());
    assert_eq!(said(&c2.expect().await), "down rd1 192.0.2.1 deconfigured");
    assert_eq!(said(&c2.expect().await), "down rd1 192.0.2.2 deconfigured");
    assert!(red.peers.is_empty(), "nobody is left to tell");
    assert_eq!(red.peers_up().load(Ordering::Relaxed), 0);

    // The task ends: neither station hears of the VRF again.
    drop(red);
    router.bmp.peer_up(9, peer_up(9), Default::default());
    assert_eq!(said(&c1.expect().await), "up global 192.0.2.9");
    assert_eq!(said(&c2.expect().await), "up global 192.0.2.9");
}

/// The task of a VRF ends — the VRF is deleted, or its task is started
/// again — and with it every session it had: each is reported down on
/// the sessions it was reported up on, as closed by the router without a
/// NOTIFICATION. The neighbors of the default instance and of the other
/// VRFs are not touched, whatever their idents and addresses.
#[tokio::test]
async fn a_vrf_whose_task_ends_has_its_neighbors_reported_down() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    router.bmp.peer_up(1, peer_up(1), Default::default());
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.1");

    let mut red = vrf(1);
    red.record_peer(1, vrf_peer_up(1, 1), Default::default());
    red.record_peer(2, vrf_peer_up(1, 2), Default::default());
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    let mut blue = vrf(2);
    blue.record_peer(1, vrf_peer_up(2, 1), Default::default());
    blue.follow(router.seeds(&["c1"]), &PeerMap::new());
    for up in ["up rd1 192.0.2.1", "up rd1 192.0.2.2", "up rd2 192.0.2.1"] {
        assert_eq!(said(&conn.expect().await), up);
    }
    // One of them ends before the task does: it is not ended twice.
    red.peer_up(3, vrf_peer_up(1, 3), Default::default());
    red.peer_down(3, connection_failed());
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.3");
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.3 remote");

    let before = SystemTime::now();
    drop(red);
    let BmpMessage::PeerDown(down) = conn.expect().await else {
        panic!("a Peer Down");
    };
    assert_eq!(who(&down.peer), "rd1 192.0.2.1");
    // The neighbor as its Peer Up named it, at the time it ended.
    assert_eq!(down.peer.asn, vrf_peer_up(1, 1).peer.asn);
    assert_eq!(down.peer.bgp_id, vrf_peer_up(1, 1).peer.bgp_id);
    assert!(down.peer.time() >= Some(before - Duration::from_secs(1)));
    assert_eq!(
        down.reason,
        PeerDownReason::LocalNoNotification { fsm_event: 2 }
    );
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.2 local/2");

    // The others are as they were.
    report(&mut blue, 1);
    assert_eq!(said(&conn.expect().await), "stats rd2 192.0.2.1");
    report(&mut router.bmp, 1);
    assert_eq!(said(&conn.expect().await), "stats global 192.0.2.1");
    blue.peer_down(1, connection_failed());
    assert_eq!(said(&conn.expect().await), "down rd2 192.0.2.1 remote");
    router.bmp.peer_down(1, connection_failed());
    assert_eq!(said(&conn.expect().await), "down global 192.0.2.1 remote");
}

/// The task of a VRF that is started again is another instance, and the
/// one before says that it is gone only when it is dropped. A neighbor
/// that is up in the new task before that takes the place of the old
/// announcement: the station reads down, then up, and never an up that a
/// late down of the old task would end.
#[tokio::test]
async fn a_vrf_started_again_takes_the_place_of_the_task_before() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");

    let mut old = vrf(1);
    old.record_peer(1, vrf_peer_up(1, 1), Default::default());
    old.record_peer(2, vrf_peer_up(1, 2), Default::default());
    old.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.2");

    // The new task, and its neighbor 192.0.2.1 under another ident.
    let mut new = vrf(1);
    new.follow(router.seeds(&["c1"]), &PeerMap::new());
    new.peer_up(7, vrf_peer_up(1, 1), Default::default());
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.1 local/2");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");

    // Whatever the old task still says of that neighbor is not sent.
    report(&mut old, 1);
    old.peer_down(1, connection_failed());
    // When it goes, what is left of it does: the other neighbor.
    drop(old);
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.2 local/2");
    // The new one's neighbor is up, and is the one a report is about.
    report(&mut new, 7);
    assert_eq!(said(&conn.expect().await), "stats rd1 192.0.2.1");

    // A neighbor of another VRF, or of the default instance, at the
    // same address is another peer and takes nobody's place.
    let mut blue = vrf(2);
    blue.follow(router.seeds(&["c1"]), &PeerMap::new());
    blue.peer_up(1, vrf_peer_up(2, 1), Default::default());
    assert_eq!(said(&conn.expect().await), "up rd2 192.0.2.1");
    router.bmp.peer_up(1, peer_up(1), Default::default());
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.1");
    // The peer type is part of who a peer is: a VRF whose route
    // distinguisher is all zeros is not the default instance.
    let mut zero = Bmp::of_a_vrf(Some(BmpScope::Rd([0; 8])));
    zero.follow(router.seeds(&["c1"]), &PeerMap::new());
    let mut up = peer_up(1);
    up.peer.peer_type = PeerType::RdInstance;
    zero.peer_up(1, up, Default::default());
    assert_eq!(said(&conn.expect().await), "up rd-zero 192.0.2.1");
    // Within one instance two neighbors may have one address — the same
    // link-local address on two interfaces — and both are up.
    router.bmp.peer_up(2, peer_up(1), Default::default());
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.1");
    report(&mut router.bmp, 1);
    assert_eq!(said(&conn.expect().await), "stats global 192.0.2.1");
    report(&mut router.bmp, 2);
    assert_eq!(said(&conn.expect().await), "stats global 192.0.2.1");
    new.peer_down(7, connection_failed());
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.1 remote");
    router.bmp.peer_down(1, connection_failed());
    assert_eq!(said(&conn.expect().await), "down global 192.0.2.1 remote");
    router.bmp.peer_down(2, connection_failed());
    assert_eq!(said(&conn.expect().await), "down global 192.0.2.1 remote");
}

/// What the default instance tells a VRF of its targets says which
/// session each has open. A VRF that was not told of a session when it
/// opened — its list named the target only later in the commit — is put
/// right by that: it joins the session and announces its neighbors.
#[tokio::test]
async fn a_vrf_that_was_not_told_of_a_session_joins_it_when_told_the_targets() {
    let station = Station::new().await;
    let mut router = Router::new();
    // No station yet: the target waits, and the VRF follows it so.
    router.add("c1", BmpTargetConfig::default());
    let mut red = vrf(1);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    red.peer_up(1, vrf_peer_up(1, 1), Default::default());
    let located = config(station.port());
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&located);

    // The session opens, and only the default instance hears of it.
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    assert!(!red.targets["c1"].is_up());

    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert_eq!(red.targets["c1"].session(), router.target("c1").session());
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
}

/// A change to a target that ends its session ends it for the VRF too:
/// the VRF lets go of the session the default instance let go of, and
/// its neighbors are announced on the next. A change that leaves the
/// session open leaves the VRF on it, and nothing is said twice.
#[tokio::test]
async fn a_vrf_follows_a_target_through_a_change_of_its_configuration() {
    let (station, moved) = (Station::new().await, Station::new().await);
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    let mut red = vrf(1);
    red.record_peer(1, vrf_peer_up(1, 1), Default::default());
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
    let session = red.targets["c1"].session();

    // Statistics Reports: the session goes on.
    let reporting = BmpTargetConfig {
        stats_interval: 3600,
        ..config(station.port())
    };
    router
        .bmp
        .targets
        .get_mut("c1")
        .unwrap()
        .reconfig(&reporting);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert_eq!(red.targets["c1"].config, reporting);
    assert_eq!(red.targets["c1"].session(), session);
    router.bmp.peer_up(9, peer_up(9), Default::default());
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.9");

    // Another station: the session ends.
    let elsewhere = BmpTargetConfig {
        stats_interval: 3600,
        ..config(moved.port())
    };
    router
        .bmp
        .targets
        .get_mut("c1")
        .unwrap()
        .reconfig(&elsewhere);
    assert!(!router.target("c1").is_up());
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert!(!red.targets["c1"].is_up());
    assert_eq!(red.targets["c1"].config, elsewhere);
    // Nothing of the VRF is taken back on the session that ends: the
    // Termination ends everything on it.
    let rest: Vec<String> = conn.rest().await.iter().map(said).collect();
    assert_eq!(rest, ["termination"]);
    assert_eq!(router.notice_with(&mut [&mut red]).await, "down");

    let mut conn = moved.accept().await;
    assert_eq!(router.notice_with(&mut [&mut red]).await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    let mut all = vec![said(&conn.expect().await), said(&conn.expect().await)];
    all.sort();
    assert_eq!(all, ["up global 192.0.2.9", "up rd1 192.0.2.1"]);
}

/// A target that is deleted and configured again under its name is
/// another target. The VRF leaves the one and follows the other, and
/// what the task of the first still says is not about the second.
#[tokio::test]
async fn a_target_configured_again_under_its_name_is_another_target() {
    let (station, again) = (Station::new().await, Station::new().await);
    let mut router = Router::new();
    router.add("c1", config(station.port()));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    let mut red = vrf(1);
    red.record_peer(1, vrf_peer_up(1, 1), Default::default());
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
    let (first, session) = (red.targets["c1"].id, red.targets["c1"].session().unwrap());

    router.bmp.targets.remove("c1").unwrap().stop();
    router.add("c1", BmpTargetConfig::default());
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert_ne!(red.targets["c1"].id, first);
    assert_eq!(red.targets["c1"].id, router.target("c1").id);
    assert!(!red.targets["c1"].is_up());
    assert_eq!(red.peers.len(), 1, "the VRF reports as before");

    // A notice of the target that is gone, late.
    let (tx, _rx) = mpsc::channel(4);
    let stale = BmpNotice::Up {
        target: "c1".to_string(),
        id: first,
        session,
        tx,
    };
    assert!(red.notice(stale, &Default::default(), None).is_none());
    assert!(!red.targets["c1"].is_up());

    let located = config(again.port());
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&located);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    let mut conn = again.accept().await;
    // The first task's Down, if it got to send one, then the second's Up.
    while router.notice_with(&mut [&mut red]).await != "up" {}
    assert!(red.targets["c1"].is_up());
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
}

/// So far a VRF reports its sessions and not its RIBs: on a target that
/// is shown the Adj-RIBs-In and the Loc-RIB, the VRF starts no dump and
/// announces no Loc-RIB of its own.
#[tokio::test]
async fn a_vrf_reports_its_sessions_and_not_its_ribs() {
    let station = Station::new().await;
    let mut router = Router::new();
    let mut shown = config(station.port());
    let views = shown.afi_safi.entry(BmpFamily::Ipv4).or_default();
    views.set(BmpView::PrePolicy, true);
    views.set(BmpView::LocRib, true);
    router.add("c1", shown);
    let v4 = PeerFamilies::new(Some(false), None);
    router.bmp.peer_up(1, peer_up(1), v4);
    let mut conn = station.accept().await;

    let mut red = vrf(1);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    red.peer_up(1, vrf_peer_up(1, 1), v4);
    assert_eq!(router.notice_with(&mut [&mut red]).await, "up");
    // The default instance has a dump to run and a Loc-RIB to show.
    assert!(router.target("c1").dump_running());
    assert!(router.target("c1").loc_rib().is_some());
    // The VRF has neither.
    assert!(red.targets["c1"].is_up());
    assert!(!red.targets["c1"].dump_running());
    assert!(red.targets["c1"].loc_rib().is_none());

    // The same for a VRF that joins the session when it is open.
    let mut blue = vrf(2);
    blue.record_peer(1, vrf_peer_up(2, 1), v4);
    blue.follow(router.seeds(&["c1"]), &PeerMap::new());
    assert!(blue.targets["c1"].is_up());
    assert!(!blue.targets["c1"].dump_running());
    assert!(blue.targets["c1"].loc_rib().is_none());

    // On the wire: the Peer Ups, and no route of either VRF.
    let mut ups = Vec::new();
    while ups.len() < 4 {
        match conn.expect().await {
            BmpMessage::PeerUp(up) => ups.push(who(&up.peer)),
            BmpMessage::Initiation(_) => {}
            other => panic!("not a Peer Up: {other:?}"),
        }
    }
    ups.sort();
    assert_eq!(
        ups[1..],
        ["global 192.0.2.1", "rd1 192.0.2.1", "rd2 192.0.2.1"]
    );
}

/// A VRF that finds the queue of a session full ends the session, as the
/// default instance does, and the session is counted once whoever found
/// it full. The next session starts with the neighbors of both.
#[tokio::test]
async fn a_vrf_that_finds_the_queue_full_resets_the_session() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add_with_queue("c1", config(station.port()), 4);
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    let mut red = vrf(1);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());

    // Big messages, which the station does not read.
    let big = {
        let mut up = peer_up_sized(1, 60_000);
        up.peer.peer_type = PeerType::RdInstance;
        up.peer.distinguisher = rd(1);
        up
    };
    let mut fed = 0;
    while red.targets["c1"].is_up() {
        red.peer_up(1, big.clone(), Default::default());
        fed += 1;
        assert!(fed < 100_000, "the queue never filled");
        if fed % 16 == 0 {
            tokio::task::yield_now().await;
        }
    }
    assert_eq!(router.target("c1").overruns(), 1);
    // The default instance finds the same queue full before the task
    // has ended the session: it is the same overrun.
    assert!(router.target("c1").is_up());
    let mut tried = 0;
    while router.target("c1").is_up() {
        router.bmp.peer_up(2, peer_up(2), Default::default());
        tried += 1;
        assert!(tried <= 5, "the queue of four was full");
    }
    assert_eq!(router.target("c1").overruns(), 1);

    let rest = conn.rest().await;
    assert_eq!(
        rest.last().and_then(termination_reason),
        Some(TerminationReason::OutOfResources),
    );
    assert_eq!(router.notice_with(&mut [&mut red]).await, "down");

    let mut conn = station.accept().await;
    assert_eq!(router.notice_with(&mut [&mut red]).await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    let mut all = vec![said(&conn.expect().await), said(&conn.expect().await)];
    all.sort();
    assert_eq!(all, ["up global 192.0.2.2", "up rd1 192.0.2.1"]);
    assert_eq!(router.target("c1").overruns(), 1);
}

/// The task of a VRF ends while the queue has no room to say so. The
/// session cannot go on with neighbors nobody will ever report down: it
/// is ended, and the next one starts without the VRF.
#[tokio::test]
async fn a_vrf_that_ends_on_a_full_queue_resets_the_session() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add_with_queue("c1", config(station.port()), 4);
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    let mut red = vrf(1);
    red.follow(router.seeds(&["c1"]), &PeerMap::new());
    // Four in a queue of four, with nothing read in between: the task
    // of the target does not run until this test waits.
    for ident in 1..=4 {
        red.peer_up(ident, vrf_peer_up(1, ident as u8), Default::default());
    }
    assert!(red.targets["c1"].is_up());
    assert_eq!(router.target("c1").queued(), 4);
    assert_eq!(router.target("c1").overruns(), 0);
    drop(red);
    assert_eq!(router.target("c1").overruns(), 1);

    let rest = conn.rest().await;
    assert_eq!(
        rest.last().and_then(termination_reason),
        Some(TerminationReason::OutOfResources),
    );
    assert_eq!(router.notice().await, "down");
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    router.bmp.peer_up(9, peer_up(9), Default::default());
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.9");
}

/// How a VRF's neighbors are named: by the VRF's route distinguisher, as
/// a VPN route carries it, when it has one; else by the kernel table of
/// the VRF; and not at all when it has neither.
#[test]
fn the_scope_of_a_vrf_is_its_rd_or_else_its_table() {
    use std::str::FromStr;

    use bgp_packet::RouteDistinguisher;

    let rd = |s: &str| Some(RouteDistinguisher::from_str(s).unwrap());
    // Type 0: a 2-octet AS and a 4-octet number.
    assert_eq!(
        BmpScope::of_vrf(rd("65000:1"), Some(1002)),
        Some(BmpScope::Rd([0, 0, 0xfd, 0xe8, 0, 0, 0, 1])),
    );
    // Type 1: an IPv4 address and a 2-octet number.
    assert_eq!(
        BmpScope::of_vrf(rd("192.0.2.1:258"), None),
        Some(BmpScope::Rd([0, 1, 192, 0, 2, 1, 1, 2])),
    );
    // Type 2: a 4-octet AS and a 2-octet number.
    assert_eq!(
        BmpScope::of_vrf(rd("4200000000:3"), None),
        Some(BmpScope::Rd([0, 2, 0xfa, 0x56, 0xea, 0x00, 0, 3])),
    );
    assert_eq!(
        BmpScope::of_vrf(None, Some(1002)),
        Some(BmpScope::Local(1002))
    );
    assert_eq!(BmpScope::of_vrf(None, None), None);

    // What the per-peer header of each says.
    assert_eq!(BmpScope::Global.peer_type(), PeerType::GlobalInstance);
    assert_eq!(BmpScope::Global.distinguisher(), [0; 8]);
    let by_rd = BmpScope::Rd([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
    assert_eq!(by_rd.peer_type(), PeerType::RdInstance);
    assert_eq!(by_rd.distinguisher(), [0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
    let by_table = BmpScope::Local(1002);
    assert_eq!(by_table.peer_type(), PeerType::LocalInstance);
    assert_eq!(by_table.distinguisher(), [0, 0, 0, 0, 0, 0, 0x03, 0xea]);
}

/// The default instance's part: which VRF is told what, and when.
mod default_instance {
    use tokio::sync::mpsc::UnboundedReceiver;

    use super::super::instance::{config, fresh_bgp, run_until, set, target_to};
    use super::*;
    use crate::bgp::bmp::BmpVrfMsg;
    use crate::bgp::inst::Bgp;
    use crate::bgp::vrf::BgpVrfHandle;
    use crate::bgp::vrf::msg::BgpVrfMsg;
    use crate::config::ConfigOp;
    use crate::context::Task;

    type Inbox = UnboundedReceiver<BgpVrfMsg>;

    /// Register the VRF `name` with the instance as if its task ran,
    /// its neighbors named to a station as `scope` says. Returns the
    /// receiving end of the task's inbox.
    fn add_vrf(bgp: &mut Bgp, name: &str, scope: Option<BmpScope>) -> Inbox {
        let (inbox, rx) = mpsc::unbounded_channel();
        let (show_tx, show_rx) = mpsc::unbounded_channel();
        Box::leak(Box::new(show_rx));
        bgp.vrfs.entry(name.to_string()).or_default();
        bgp.vrf_registry.insert(
            name.to_string(),
            BgpVrfHandle {
                inbox,
                router_id: Ipv4Addr::new(1, 1, 1, 1),
                asn: 65001,
                bfd_client_tx: None,
                bfd_client: String::new(),
                show_tx,
                task: Task::spawn(async {}),
                label: 100,
                ilm_decap_ifindex: None,
                srv6_sid: None,
                rd: None,
                evpn_advertise_v4: false,
                evpn_advertise_v6: false,
                bmp_scope: scope,
                bmp_peers_up: Default::default(),
            },
        );
        rx
    }

    /// The targets the VRF's task was just told, by name; `None` when
    /// it was told nothing.
    fn told(inbox: &mut Inbox) -> Option<Vec<TargetSeed>> {
        match inbox.try_recv().ok()? {
            BgpVrfMsg::Bmp(BmpVrfMsg::Targets(seeds)) => Some(seeds),
            other => panic!("not the targets: {other:?}"),
        }
    }

    fn names(seeds: &[TargetSeed]) -> Vec<&str> {
        seeds.iter().map(|seed| seed.name.as_str()).collect()
    }

    const VRF_TARGET: &str = "/router/bgp/vrf/bmp/target";

    /// `router bgp vrf <name> bmp target <target>` takes effect at the
    /// end of the commit: every VRF's task is told the targets it
    /// reports to — the ones of its list that run — whenever that list
    /// or a target changed, and not otherwise. A VRF nothing names is
    /// told nothing.
    #[tokio::test]
    async fn a_vrf_is_told_the_targets_it_reports_to() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let mut red = add_vrf(&mut bgp, "red", Some(BmpScope::Rd(rd(1))));
        let mut blue = add_vrf(&mut bgp, "blue", Some(BmpScope::Local(1002)));
        let mut green = add_vrf(&mut bgp, "green", None);

        set(&mut bgp, VRF_TARGET, &["red", "c1"]);
        set(&mut bgp, VRF_TARGET, &["red", "c9"]);
        set(&mut bgp, VRF_TARGET, &["green", "c1"]);
        assert!(bgp.vrfs["red"].bmp_targets.contains("c1"));
        assert!(told(&mut red).is_none(), "not before the commit ends");
        bgp.apply_bmp_commit_diff();
        let seeds = told(&mut red).expect("red is told");
        assert_eq!(names(&seeds), ["c1"], "c9 is no target");
        assert_eq!(seeds[0].id, bgp.bmp.targets["c1"].id);
        assert_eq!(seeds[0].config, bgp.bmp.targets["c1"].config);
        assert_eq!(told(&mut blue).as_deref().map(names), Some(vec![]));
        assert!(told(&mut green).is_none(), "nothing names its neighbors");
        assert!(told(&mut red).is_none(), "once");

        // A commit that is about something else.
        bgp.apply_bmp_commit_diff();
        assert!(told(&mut red).is_none());
        assert!(told(&mut blue).is_none());

        // The session of c1 opens: the VRF that reports to it is told.
        run_until(&mut bgp, |bgp| bgp.bmp.targets["c1"].is_up()).await;
        match red.try_recv().expect("red is told of the session") {
            BgpVrfMsg::Bmp(BmpVrfMsg::Notice(BmpNotice::Up { target, id, .. })) => {
                assert_eq!(target, "c1");
                assert_eq!(id, bgp.bmp.targets["c1"].id);
            }
            other => panic!("not the session: {other:?}"),
        }
        assert!(blue.try_recv().is_err(), "blue does not report to c1");
        assert!(green.try_recv().is_err());

        // A target changes: every VRF is told again, with the session
        // that is open.
        set(
            &mut bgp,
            "/router/bgp/bmp/target/stats-interval",
            &["c1", "60"],
        );
        bgp.apply_bmp_commit_diff();
        let seeds = told(&mut red).expect("red is told");
        assert_eq!(seeds[0].config.stats_interval, 60);
        let mut task = Bmp::of_a_vrf(Some(BmpScope::Rd(rd(1))));
        task.follow(seeds, &PeerMap::new());
        assert_eq!(
            task.targets["c1"].session(),
            bgp.bmp.targets["c1"].session()
        );
        assert!(task.targets["c1"].is_up());
        assert_eq!(told(&mut blue).as_deref().map(names), Some(vec![]));

        // A target the VRF names is configured: it is one from then on.
        set(&mut bgp, "/router/bgp/bmp/target", &["c9"]);
        bgp.apply_bmp_commit_diff();
        let seeds = told(&mut red).expect("red is told");
        assert_eq!(names(&seeds), ["c1", "c9"]);

        // The VRF no longer reports to c1.
        config(&mut bgp, ConfigOp::Delete, VRF_TARGET, &["red", "c1"]);
        assert!(!bgp.vrfs["red"].bmp_targets.contains("c1"));
        bgp.apply_bmp_commit_diff();
        assert_eq!(told(&mut red).as_deref().map(names), Some(vec!["c9"]));

        // The target itself is deleted: nothing is left to follow.
        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target",
            &["c9"],
        );
        bgp.apply_bmp_commit_diff();
        assert_eq!(told(&mut red).as_deref().map(names), Some(vec![]));
    }

    /// `show bgp bmp` lists the VRFs that are configured to report: how
    /// each is named to a station, how many of its sessions are
    /// reported up, to which targets, and which names of its list no
    /// target has.
    #[tokio::test]
    async fn show_lists_the_vrfs_that_report() {
        use std::collections::VecDeque;
        use std::str::FromStr;

        use crate::bgp::bmp::show::show_bgp_bmp;
        use crate::config::Args;

        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let _red = add_vrf(&mut bgp, "red", Some(BmpScope::Rd(rd(1))));
        let _blue = add_vrf(&mut bgp, "blue", Some(BmpScope::Local(1002)));
        let _green = add_vrf(&mut bgp, "green", None);
        // Not configured to report: not listed.
        let _grey = add_vrf(&mut bgp, "grey", Some(BmpScope::Local(1003)));
        let named = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
        bgp.vrf_registry.get_mut("red").unwrap().rd = Some(named);
        bgp.vrf_registry["red"]
            .bmp_peers_up
            .store(2, Ordering::Relaxed);
        set(&mut bgp, VRF_TARGET, &["red", "c1"]);
        set(&mut bgp, VRF_TARGET, &["blue", "c1"]);
        set(&mut bgp, VRF_TARGET, &["blue", "c9"]);
        set(&mut bgp, VRF_TARGET, &["green", "c1"]);
        bgp.apply_bmp_commit_diff();

        let shown = show_bgp_bmp(&bgp, Args(VecDeque::new()), false).unwrap();
        assert!(
            shown.starts_with(
                "Peers reported up: 0\n\
                 VRF blue: 0 peers reported up to c1, as peer type 2 with distinguisher \
                 1002; no target named c9\n\
                 VRF green: not reported, it has no route distinguisher and no kernel \
                 device\n\
                 VRF red: 2 peers reported up to c1, as peer type 1 with distinguisher \
                 65000:1\n\
                 \n\
                 BMP target c1\n"
            ),
            "{shown}"
        );

        let json = show_bgp_bmp(&bgp, Args(VecDeque::new()), true).unwrap();
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        let vrfs = json["vrfs"].as_array().unwrap();
        assert_eq!(vrfs.len(), 3);
        assert_eq!(vrfs[0]["name"], "blue");
        assert_eq!(vrfs[0]["peer_type"], 2);
        assert_eq!(vrfs[0]["distinguisher"], "1002");
        assert_eq!(vrfs[0]["no_such_target"][0], "c9");
        assert!(vrfs[1].get("peer_type").is_none());
        assert_eq!(vrfs[2]["peers_up"], 2);
        assert_eq!(vrfs[2]["targets"][0], "c1");
        assert!(vrfs[2].get("no_such_target").is_none());
    }
}
