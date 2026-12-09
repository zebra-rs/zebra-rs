//! The task of a VRF reports to the targets of the default instance: on
//! the same sessions, under its own instance, as peers of its own.

use std::sync::atomic::Ordering;
use std::time::SystemTime;

use bgp_packet::OpenPacket;
use bmp_packet::{PeerDownTlv, PeerUpTlv, Stat};
use ipnet::{IpNet, Ipv4Net};

use crate::bgp::peer_map::PeerMap;
use crate::bgp::route::ORIGINATED_PEER;

use super::super::config::BmpView;
use super::super::event::{BmpEvent, BmpPeerId, BmpScope, PeerFamilies};
use super::super::target::TargetSeed;
use super::adj_rib_in::{attr, row, showing};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const V6: BmpFamily = BmpFamily::Ipv6;
const PRE: BmpView = BmpView::PrePolicy;
const POST: BmpView = BmpView::PostPolicy;
const LOC: BmpView = BmpView::LocRib;

/// The route distinguisher 65000:`n`, as a VPN route carries it.
fn rd(n: u8) -> [u8; 8] {
    [0, 0, 0xfd, 0xe8, 0, 0, 0, n]
}

/// The BMP side of the task of a VRF whose route distinguisher is
/// 65000:`n`.
fn vrf(n: u8) -> Bmp {
    Bmp::of_a_vrf(&format!("vrf-{n}"), Some(BmpScope::Rd(rd(n))))
}

/// Who the Loc-RIB of that VRF says it is: the router's AS, and a BGP
/// Identifier of the VRF's own.
fn vrf_identity(n: u8) -> LocRibIdentity {
    LocRibIdentity {
        asn: 65001,
        router_id: Ipv4Addr::new(10, 255, 0, n),
    }
}

/// The Peer Up of the neighbor 192.0.2.`last_octet` of that VRF.
fn vrf_peer_up(n: u8, last_octet: u8) -> bmp_packet::PeerUp {
    let mut up = peer_up(last_octet);
    up.peer.peer_type = PeerType::RdInstance;
    up.peer.distinguisher = rd(n);
    up
}

/// Who a per-peer header names: `global 192.0.2.1`, `rd1 192.0.2.1`,
/// and for the Loc-RIB of an instance `loc-rib global`, `loc-rib rd1`.
fn who(peer: &PerPeerHeader) -> String {
    if peer.peer_type == PeerType::LocRibInstance {
        assert_eq!(peer.address, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        if peer.distinguisher == [0; 8] {
            return "loc-rib global".to_string();
        }
        assert_eq!(peer.distinguisher[..7], rd(0)[..7]);
        return format!("loc-rib rd{}", peer.distinguisher[7]);
    }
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
/// deconfigured`. A Loc-RIB comes and goes with the name of its table:
/// `up loc-rib rd1 vrf-1`, `down loc-rib rd1 closed vrf-1`.
fn said(message: &BmpMessage) -> String {
    match message {
        BmpMessage::PeerUp(up) => {
            let name: String = up
                .tlvs
                .iter()
                .filter_map(|tlv| match tlv {
                    PeerUpTlv::VrfTableName(name) => Some(format!(" {name}")),
                    _ => None,
                })
                .collect();
            format!("up {}{name}", who(&up.peer))
        }
        BmpMessage::PeerDown(down) => {
            let why = match &down.reason {
                PeerDownReason::LocalSystemClosed(tlvs) => {
                    let names: Vec<&str> = tlvs
                        .iter()
                        .filter_map(|tlv| match tlv {
                            PeerDownTlv::VrfTableName(name) => Some(name.as_str()),
                            _ => None,
                        })
                        .collect();
                    format!("closed {}", names.join(","))
                }
                PeerDownReason::PeerDeconfigured => "deconfigured".to_string(),
                PeerDownReason::RemoteNoNotification => "remote".to_string(),
                PeerDownReason::LocalNoNotification { fsm_event } => format!("local/{fsm_event}"),
                other => format!("{other:?}"),
            };
            format!("down {} {why}", who(&down.peer))
        }
        BmpMessage::StatisticsReport(report) => format!("stats {}", who(&report.peer)),
        // Whose neighbor, then what of its RIBs: `rd1 192.0.2.1
        // 65001/pre +10.1.0.0/16 path=65001`.
        BmpMessage::RouteMonitoring(monitoring) => format!(
            "{} {}",
            who(&monitoring.peer),
            super::adj_rib_in::said(message)
        ),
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
    /// None of the VRFs says who its Loc-RIB is: they report their
    /// neighbors.
    async fn notice_with(&mut self, vrfs: &mut [&mut Bmp]) -> &'static str {
        let mut vrfs: Vec<(&mut Bmp, Option<LocRibIdentity>)> =
            vrfs.iter_mut().map(|bmp| (&mut **bmp, None)).collect();
        self.notice_to(&mut vrfs).await
    }

    /// [`Self::notice_with`] as the task of each of `vrfs` takes the
    /// notice: saying who the VRF's Loc-RIB is.
    async fn notice_vrfs(&mut self, vrfs: &mut [&mut Vrf]) -> &'static str {
        let mut vrfs: Vec<(&mut Bmp, Option<LocRibIdentity>)> = vrfs
            .iter_mut()
            .map(|vrf| {
                let identity = vrf.identity();
                (&mut vrf.bmp, Some(identity))
            })
            .collect();
        self.notice_to(&mut vrfs).await
    }

    async fn notice_to(&mut self, vrfs: &mut [(&mut Bmp, Option<LocRibIdentity>)]) -> &'static str {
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
        for (vrf, identity) in vrfs.iter_mut() {
            let due = vrf.notice(notice.clone(), &Default::default(), *identity);
            assert_eq!(due.is_some(), kind == "stats");
        }
        self.due = self
            .bmp
            .notice(notice, &Default::default(), Some(self.identity));
        kind
    }
}

/// The task of a VRF without the task: its BMP side, and its tables.
struct Vrf {
    /// The VRF's route distinguisher is 65000:`n`.
    n: u8,
    bmp: Bmp,
    shard: BgpShard,
    local_rib: LocalRib,
}

impl Vrf {
    fn new(n: u8) -> Self {
        Vrf {
            n,
            bmp: vrf(n),
            shard: BgpShard::default(),
            local_rib: LocalRib::default(),
        }
    }

    /// Who the VRF's Loc-RIB says it is (`BgpVrf::bmp_identity`).
    fn identity(&self) -> LocRibIdentity {
        vrf_identity(self.n)
    }

    /// The default instance tells the VRF the targets it reports to, as
    /// the task takes that (`BgpVrf::process_global_msg`).
    fn follow(&mut self, seeds: Vec<TargetSeed>) {
        let identity = self.identity();
        self.bmp.follow(seeds, &PeerMap::new(), Some(identity));
        self.bmp.watch_ribs(&mut self.shard, &mut self.local_rib);
    }

    /// The session of the VRF's neighbor `ident` is Established and
    /// carries IPv4 unicast: AS 65000 + `ident`, at 192.0.2.`ident`.
    fn neighbor(&mut self, ident: usize) {
        let up = vrf_peer_up(self.n, ident as u8);
        self.bmp
            .peer_up(ident, up, PeerFamilies::new(Some(false), None));
    }

    /// The neighbor sends `prefix` with AS path `path`: into its
    /// Adj-RIB-In, as the receive path puts it there.
    fn receive(&mut self, ident: usize, prefix: &str, path: &str) {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        let attr = attr(ident, IpNet::V4(prefix), path);
        self.shard
            .adj_in_add_v4(ident, None, prefix, &row(ident, 0, &attr));
    }

    /// Inbound policy accepts the route, leaving it the AS path `path`:
    /// it is a candidate. So is, under [`ORIGINATED_PEER`], a route the
    /// VRF imports or originates.
    fn accept(&mut self, ident: usize, prefix: &str, path: &str) {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        let attr = attr(ident.min(250), IpNet::V4(prefix), path);
        self.shard.v4.update(prefix, row(ident, 0, &attr));
    }

    /// The neighbor withdraws the route.
    fn withdraw(&mut self, ident: usize, prefix: &str) {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        self.shard.adj_in_remove_v4(ident, None, prefix, 0);
        self.shard.v4.remove(prefix, 0, ident);
        self.shard.v4.select_best_path(prefix);
    }

    /// What the VRF's task does at the end of each turn of its loop
    /// (`BgpVrf::bmp_upkeep`).
    fn upkeep(&mut self) {
        let identity = self.identity();
        self.bmp.upkeep(&mut self.shard, Some(identity));
    }

    /// Take the wake-ups of the initial dump on `target` until it is
    /// complete, as the loop's `tick_rx` arm does.
    async fn dump(&mut self, target: &str) {
        let started = std::time::Instant::now();
        while self.bmp.targets[target].dump_running() {
            assert!(started.elapsed() < PATIENCE, "the dump does not end");
            timeout(PATIENCE, self.bmp.tick_rx.recv())
                .await
                .expect("the dump wakes the VRF's task")
                .unwrap();
            self.bmp.dump_tick(&self.shard, None);
        }
    }
}

/// The next `count` messages, each in a line.
async fn read(conn: &mut Conn, count: usize) -> Vec<String> {
    let mut all = Vec::new();
    for _ in 0..count {
        all.push(said(&conn.expect().await));
    }
    all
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
    assert!(red.is_active());
    assert!(!red.targets["c1"].is_up());
    red.peer_up(1, vrf_peer_up(1, 1), Default::default());
    red.peer_up(2, vrf_peer_up(1, 2), Default::default());

    // The station is configured. The session is another one, and the
    // VRF is told the target again, as after every commit.
    let located = config(station.port());
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&located);
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1", "c2"]), &PeerMap::new(), None);
    for conn in [&mut c1, &mut c2] {
        assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
        assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.2");
    }

    // No longer to c1.
    red.follow(router.seeds(&["c2"]), &PeerMap::new(), None);
    assert!(!red.targets.contains_key("c1"));
    assert_eq!(said(&c1.expect().await), "down rd1 192.0.2.1 deconfigured");
    assert_eq!(said(&c1.expect().await), "down rd1 192.0.2.2 deconfigured");
    assert_eq!(red.peers.len(), 2, "c2 is still told of them");
    assert_eq!(red.peers_up().load(Ordering::Relaxed), 2);

    // A name no target has is none to report to.
    red.follow(router.seeds(&["c2", "c9"]), &PeerMap::new(), None);
    assert_eq!(red.targets.len(), 1);

    // No longer to any.
    red.follow(Vec::new(), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
    let mut blue = vrf(2);
    blue.record_peer(1, vrf_peer_up(2, 1), Default::default());
    blue.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    old.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.2");

    // The new task, and its neighbor 192.0.2.1 under another ident.
    let mut new = vrf(1);
    new.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    blue.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
    blue.peer_up(1, vrf_peer_up(2, 1), Default::default());
    assert_eq!(said(&conn.expect().await), "up rd2 192.0.2.1");
    router.bmp.peer_up(1, peer_up(1), Default::default());
    assert_eq!(said(&conn.expect().await), "up global 192.0.2.1");
    // The peer type is part of who a peer is: a VRF whose route
    // distinguisher is all zeros is not the default instance.
    let mut zero = Bmp::of_a_vrf("zero", Some(BmpScope::Rd([0; 8])));
    zero.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
    red.peer_up(1, vrf_peer_up(1, 1), Default::default());
    let located = config(station.port());
    router.bmp.targets.get_mut("c1").unwrap().reconfig(&located);

    // The session opens, and only the default instance hears of it.
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    assert!(!red.targets["c1"].is_up());

    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
    let (first, session) = (red.targets["c1"].id, red.targets["c1"].session().unwrap());

    router.bmp.targets.remove("c1").unwrap().stop();
    router.add("c1", BmpTargetConfig::default());
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
    let mut conn = again.accept().await;
    // The first task's Down, if it got to send one, then the second's Up.
    while router.notice_with(&mut [&mut red]).await != "up" {}
    assert!(red.targets["c1"].is_up());
    assert_eq!(said(&conn.expect().await), "initiation");
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.1");
}

/// A VRF reports its own Loc-RIB next to the default instance's, on a
/// target that is shown it: an emulated peer under the VRF's name, the
/// distinguisher of the VRF's neighbors, and the VRF's AS and BGP
/// Identifier (RFC 9069 §5.1, §5.2.1). A session starts with every route
/// the VRF has selected — a neighbor's, or one it imports or originates —
/// after the Adj-RIBs-In of its neighbors.
#[tokio::test]
async fn a_vrf_announces_its_loc_rib_next_to_the_default_instances() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, LOC)]));
    let mut conn = station.accept().await;
    // The router's own table has the prefix too, with another path.
    router.learn(9, "10.1.0.0/16", "65009");
    router.upkeep();

    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    red.neighbor(1);
    // What the VRF has selected: a route of its neighbor, as policy left
    // it, and one it imported.
    red.receive(1, "10.1.0.0/16", "65001");
    red.accept(1, "10.1.0.0/16", "65001 65001");
    red.accept(ORIGINATED_PEER, "10.9.0.0/16", "65100");
    // A session that has not opened is told nothing.
    red.upkeep();
    assert!(red.bmp.targets["c1"].loc_rib().is_none());
    assert_eq!(router.notice_vrfs(&mut [&mut red]).await, "up");

    assert_eq!(read(&mut conn, 2).await, ["initiation", "up rd1 192.0.2.1"]);
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("the Peer Up of the VRF's Loc-RIB");
    };
    assert_eq!(up.peer.peer_type, PeerType::LocRibInstance);
    assert_eq!(up.peer.distinguisher, rd(1));
    assert_eq!(up.peer.address, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    assert_eq!(up.peer.asn, 65001);
    assert_eq!(up.peer.bgp_id, Ipv4Addr::new(10, 255, 0, 1));
    assert_eq!(up.tlvs, [PeerUpTlv::VrfTableName("vrf-1".to_string())]);
    // The OPEN nobody sent is the VRF's, not the router's.
    assert_eq!(up.sent_open, up.received_open);
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    assert_eq!(open.bgp_id, [10, 255, 0, 1]);
    // The router's own is as it ever was.
    let BmpMessage::PeerUp(global) = conn.expect().await else {
        panic!("the Peer Up of the router's Loc-RIB");
    };
    assert_eq!(global.peer.peer_type, PeerType::LocRibInstance);
    assert_eq!(global.peer.distinguisher, [0; 8]);
    assert_eq!(global.peer.bgp_id, Ipv4Addr::new(1, 1, 1, 1));
    assert_eq!(global.tlvs, [PeerUpTlv::VrfTableName("global".to_string())]);

    // Each instance dumps its own: the VRF its neighbor's routes, then
    // its Loc-RIB.
    red.dump("c1").await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 7).await,
        [
            "rd1 192.0.2.1 65001/pre +10.1.0.0/16 path=65001",
            "rd1 192.0.2.1 65001/pre eor ipv4",
            "loc-rib rd1 loc +10.1.0.0/16 path=65001 65001",
            "loc-rib rd1 loc +10.9.0.0/16 path=65100",
            "loc-rib rd1 loc eor ipv4",
            "loc-rib global loc +10.1.0.0/16 path=65009",
            "loc-rib global loc eor ipv4",
        ]
    );
    assert_eq!(red.bmp.targets["c1"].loc_rib().unwrap().dumped, 2);
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 1);
    // And nothing else was said.
    report(&mut red.bmp, 1);
    assert_eq!(said(&conn.expect().await), "stats rd1 192.0.2.1");
}

/// A VRF holds no labeled routes. Where a target is shown the Loc-RIB of
/// a labeled family, the VRF's Loc-RIB is announced with the unicast
/// families alone — its OPEN names no family the VRF has nothing of, and
/// no End-of-RIB closes a table that is not there — and a VRF is not
/// announced at all for the labeled families alone. The router's own
/// Loc-RIB has them.
#[tokio::test]
async fn a_vrf_announces_no_labeled_family() {
    a_vrf_announces_nothing_of(BmpFamily::LabelV4, |shard, _| shard.v4lu.4.is_enabled()).await;
}

/// Nor does a VRF hold VPN routes: what it exports is a route of the
/// router's VPN tables, under the VRF's distinguisher, and is reported
/// there.
#[tokio::test]
async fn a_vrf_announces_no_vpn_family() {
    a_vrf_announces_nothing_of(BmpFamily::VpnV4, |shard, _| shard.bmp_vpn4.watching().0).await;
    a_vrf_announces_nothing_of(BmpFamily::VpnV6, |shard, _| shard.bmp_vpn6.watching().0).await;
}

/// Nor EVPN routes: a VRF's neighbors do not carry the family, and what
/// a VRF has to do with it — the IP Prefix routes it exports and
/// imports — is in the router's EVPN tables, and is reported there.
#[tokio::test]
async fn a_vrf_announces_no_evpn() {
    a_vrf_announces_nothing_of(BmpFamily::Evpn, |_, local_rib| {
        local_rib.bmp_evpn.selected.is_enabled()
    })
    .await;
}

/// Nor MUP routes, of either address family. The task of a VRF does
/// have a table of them — the copy of the routes the VRF imports, which
/// `show bgp vrf <name> mup` lists — and nothing of it is the VRF's own:
/// they are routes of the router's MUP tables, and are reported there.
#[tokio::test]
async fn a_vrf_announces_no_mup() {
    a_vrf_announces_nothing_of(BmpFamily::MupV4, |_, local_rib| {
        local_rib.bmp_mup.v4.selected.is_enabled()
    })
    .await;
    a_vrf_announces_nothing_of(BmpFamily::MupV6, |_, local_rib| {
        local_rib.bmp_mup.v6.selected.is_enabled()
    })
    .await;
}

/// Nor flow specifications: a VRF's neighbors do not carry the family,
/// and its task holds no table of them.
#[tokio::test]
async fn a_vrf_announces_no_flow_specification() {
    a_vrf_announces_nothing_of(BmpFamily::FlowspecV4, |_, local_rib| {
        local_rib.bmp_flowspec.v4.selected.is_enabled()
    })
    .await;
    a_vrf_announces_nothing_of(BmpFamily::FlowspecV6, |_, local_rib| {
        local_rib.bmp_flowspec.v6.selected.is_enabled()
    })
    .await;
}

/// Nor Link-State objects: the topology IS-IS hands over is the
/// router's, and so is the table it is kept in.
#[tokio::test]
async fn a_vrf_announces_no_link_state() {
    a_vrf_announces_nothing_of(BmpFamily::LinkState, |_, local_rib| {
        local_rib.bmp_link_state.selected.is_enabled()
    })
    .await;
}

/// `family` is one a VRF has no table of; `noting` says whether an
/// instance's tables of it — in its shard, or beside it for the
/// families the BGP task holds itself — note the selected paths that
/// change.
async fn a_vrf_announces_nothing_of(family: BmpFamily, noting: fn(&BgpShard, &LocalRib) -> bool) {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, LOC), (family, LOC)]));
    router.add("c2", showing(station.port(), &[(family, LOC)]));
    router
        .bmp
        .watch_ribs(&mut router.shard, &mut router.local_rib);
    assert!(
        noting(&router.shard, &router.local_rib),
        "the router has the family"
    );
    let mut conn = station.accept().await;
    let mut other = station.accept().await;

    let mut red = Vrf::new(1);
    red.accept(ORIGINATED_PEER, "10.9.0.0/16", "65100");
    red.follow(router.seeds(&["c1", "c2"]));
    assert!(red.shard.v4.4.is_enabled());
    assert!(!noting(&red.shard, &red.local_rib), "nothing to note there");
    for _ in 0..2 {
        assert_eq!(router.notice_vrfs(&mut [&mut red]).await, "up");
    }
    assert!(red.bmp.targets["c1"].loc_rib().is_some());
    assert!(red.bmp.targets["c2"].loc_rib().is_none());

    // Which of the two connections is which target's is as they were
    // accepted: the one that is sent the VRF's Loc-RIB is `c1`.
    let mut first = read(&mut conn, 2).await;
    if first[1] != "up loc-rib rd1 vrf-1" {
        std::mem::swap(&mut conn, &mut other);
        first = read(&mut conn, 2).await;
    } else {
        assert_eq!(
            read(&mut other, 2).await,
            ["initiation", "up loc-rib global global"]
        );
    }
    assert_eq!(first, ["initiation", "up loc-rib rd1 vrf-1"]);
    let BmpMessage::PeerUp(global) = conn.expect().await else {
        panic!("the Peer Up of the router's Loc-RIB");
    };
    let families = |up: &bmp_packet::PeerUp| {
        let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
        open.bgp_cap.mp.len()
    };
    assert_eq!(families(&global), 2, "unicast and the other family");

    red.dump("c1").await;
    router.dump("c1").await;
    router.dump("c2").await;
    let closed = match family {
        BmpFamily::MupV4 => "loc-rib global loc eor mup afi=1".to_string(),
        BmpFamily::MupV6 => "loc-rib global loc eor mup afi=2".to_string(),
        BmpFamily::FlowspecV4 => "loc-rib global loc eor flowspec afi=1".to_string(),
        BmpFamily::FlowspecV6 => "loc-rib global loc eor flowspec afi=2".to_string(),
        _ => format!("loc-rib global loc eor {}", family.as_str()),
    };
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "loc-rib rd1 loc +10.9.0.0/16 path=65100",
            "loc-rib rd1 loc eor ipv4",
            "loc-rib global loc eor ipv4",
            closed.as_str(),
        ]
    );
    assert_eq!(read(&mut other, 1).await, [closed]);
}

/// What a VRF selects is told as it changes, under the VRF's Loc-RIB.
/// The default instance has the same prefix with another path, under a
/// Peer Up of the same epoch: each one's routes go under its own.
#[tokio::test]
async fn a_vrf_reports_its_loc_rib_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, LOC)]));
    let mut conn = station.accept().await;
    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    assert_eq!(router.notice_vrfs(&mut [&mut red]).await, "up");
    red.dump("c1").await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 5).await,
        [
            "initiation",
            "up loc-rib rd1 vrf-1",
            "up loc-rib global global",
            "loc-rib rd1 loc eor ipv4",
            "loc-rib global loc eor ipv4",
        ]
    );
    assert_eq!(
        red.bmp.targets["c1"].loc_rib().unwrap().up.epoch,
        router.target("c1").loc_rib().unwrap().up.epoch,
        "two instances number their Peer Ups alike"
    );

    red.accept(1, "10.1.0.0/16", "65001 65001");
    red.accept(ORIGINATED_PEER, "10.9.0.0/16", "65100");
    router.learn(1, "10.1.0.0/16", "65009");
    red.upkeep();
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "loc-rib rd1 loc +10.1.0.0/16 path=65001 65001",
            "loc-rib rd1 loc +10.9.0.0/16 path=65100",
            "loc-rib global loc +10.1.0.0/16 path=65009",
        ]
    );

    // A better path takes the prefix, and gives it back; with the last
    // path the prefix goes. Once each: a turn that changed nothing says
    // nothing.
    red.accept(2, "10.1.0.0/16", "65002");
    red.upkeep();
    red.upkeep();
    red.withdraw(2, "10.1.0.0/16");
    red.upkeep();
    red.withdraw(1, "10.1.0.0/16");
    red.upkeep();
    // The router's own route of that prefix stays, and then goes too.
    router.upkeep();
    router.forget(1, "10.1.0.0/16");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "loc-rib rd1 loc +10.1.0.0/16 path=65002",
            "loc-rib rd1 loc +10.1.0.0/16 path=65001 65001",
            "loc-rib rd1 loc -10.1.0.0/16",
            "loc-rib global loc -10.1.0.0/16",
        ]
    );
}

/// A VRF that stops reporting to a target takes its Loc-RIB back there:
/// after the Peer Downs of its neighbors, one with reason 6 and the
/// table's name (RFC 9069 §5.3). The router's own Loc-RIB is as it was.
/// When the VRF reports again its Loc-RIB is announced again, and
/// dumped from the start.
#[tokio::test]
async fn a_vrf_that_stops_reporting_takes_its_loc_rib_back() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, LOC)]));
    let mut conn = station.accept().await;
    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    red.neighbor(1);
    red.accept(1, "10.1.0.0/16", "65001");
    red.upkeep();
    assert_eq!(router.notice_vrfs(&mut [&mut red]).await, "up");
    red.dump("c1").await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 7).await,
        [
            "initiation",
            "up rd1 192.0.2.1",
            "up loc-rib rd1 vrf-1",
            "up loc-rib global global",
            "loc-rib rd1 loc +10.1.0.0/16 path=65001",
            "loc-rib rd1 loc eor ipv4",
            "loc-rib global loc eor ipv4",
        ]
    );

    red.follow(Vec::new());
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "down rd1 192.0.2.1 deconfigured",
            "down loc-rib rd1 closed vrf-1",
        ]
    );
    assert!(!red.shard.v4.4.is_enabled(), "nobody to note it for");
    // What the VRF selects meanwhile is nobody's business.
    red.accept(1, "10.2.0.0/16", "65001");
    red.upkeep();
    router.learn(1, "10.3.0.0/16", "65009");
    router.upkeep();
    assert_eq!(
        said(&conn.expect().await),
        "loc-rib global loc +10.3.0.0/16 path=65009"
    );

    // The neighbor is not told again here: the VRF's record of it went
    // with the last target, and this test has no peer table to read.
    red.follow(router.seeds(&["c1"]));
    red.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "up loc-rib rd1 vrf-1",
            "loc-rib rd1 loc +10.1.0.0/16 path=65001",
            "loc-rib rd1 loc +10.2.0.0/16 path=65001",
            "loc-rib rd1 loc eor ipv4",
        ]
    );
}

/// The task of a VRF that ends takes the VRF's Loc-RIB with it: after
/// the Peer Downs of its neighbors, the Loc-RIB's — reason 6 and the
/// table's name, as when a router takes a Loc-RIB back, under the header
/// it was announced with. The Loc-RIBs of the default instance and of
/// another VRF are not touched.
#[tokio::test]
async fn a_vrf_whose_task_ends_has_its_loc_rib_taken_back() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, LOC)]));
    let mut conn = station.accept().await;
    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    red.neighbor(1);
    let mut blue = Vrf::new(2);
    blue.follow(router.seeds(&["c1"]));
    assert_eq!(router.notice_vrfs(&mut [&mut red, &mut blue]).await, "up");
    red.dump("c1").await;
    blue.dump("c1").await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 8).await,
        [
            "initiation",
            "up rd1 192.0.2.1",
            "up loc-rib rd1 vrf-1",
            "up loc-rib rd2 vrf-2",
            "up loc-rib global global",
            "loc-rib rd1 loc eor ipv4",
            "loc-rib rd2 loc eor ipv4",
            "loc-rib global loc eor ipv4",
        ]
    );

    let before = SystemTime::now();
    drop(red);
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.1 local/2");
    let BmpMessage::PeerDown(down) = conn.expect().await else {
        panic!("the Peer Down of the VRF's Loc-RIB");
    };
    assert_eq!(down.peer.peer_type, PeerType::LocRibInstance);
    assert_eq!(down.peer.distinguisher, rd(1));
    assert_eq!(down.peer.asn, 65001);
    assert_eq!(down.peer.bgp_id, Ipv4Addr::new(10, 255, 0, 1));
    assert!(down.peer.time() >= Some(before - Duration::from_secs(1)));
    assert_eq!(
        down.reason,
        PeerDownReason::LocalSystemClosed(vec![PeerDownTlv::VrfTableName("vrf-1".to_string())])
    );

    // The others are as they were.
    blue.accept(ORIGINATED_PEER, "10.2.0.0/16", "65100");
    blue.upkeep();
    router.learn(1, "10.3.0.0/16", "65009");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "loc-rib rd2 loc +10.2.0.0/16 path=65100",
            "loc-rib global loc +10.3.0.0/16 path=65009",
        ]
    );
}

/// The task of a VRF that is started again is another instance, and the
/// one before says that it is gone only when it is dropped. The Loc-RIB
/// the new one announces takes the place of the old announcement: the
/// station reads down, then up, and what the old task still says of its
/// table is not sent — nor is the new Loc-RIB ended when the old task
/// goes.
#[tokio::test]
async fn a_vrf_started_again_announces_its_loc_rib_in_place_of_the_one_before() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, LOC)]));
    let mut conn = station.accept().await;
    let mut old = Vrf::new(1);
    old.accept(ORIGINATED_PEER, "10.1.0.0/16", "65100");
    old.follow(router.seeds(&["c1"]));
    assert_eq!(router.notice_vrfs(&mut [&mut old]).await, "up");
    old.dump("c1").await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 6).await,
        [
            "initiation",
            "up loc-rib rd1 vrf-1",
            "up loc-rib global global",
            "loc-rib rd1 loc +10.1.0.0/16 path=65100",
            "loc-rib rd1 loc eor ipv4",
            "loc-rib global loc eor ipv4",
        ]
    );

    // The new task: its table is built anew.
    let mut new = Vrf::new(1);
    new.accept(ORIGINATED_PEER, "10.2.0.0/16", "65100");
    new.follow(router.seeds(&["c1"]));
    new.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "down loc-rib rd1 closed vrf-1",
            "up loc-rib rd1 vrf-1",
            "loc-rib rd1 loc +10.2.0.0/16 path=65100",
            "loc-rib rd1 loc eor ipv4",
        ]
    );

    // Whatever the old task still says of its table is not sent, and
    // when it goes the Loc-RIB is not ended a second time.
    old.accept(ORIGINATED_PEER, "10.3.0.0/16", "65100");
    old.upkeep();
    drop(old);
    new.accept(ORIGINATED_PEER, "10.4.0.0/16", "65100");
    new.upkeep();
    assert_eq!(
        said(&conn.expect().await),
        "loc-rib rd1 loc +10.4.0.0/16 path=65100"
    );

    // The Loc-RIB of another VRF takes nobody's place, and the router's
    // own was never in question.
    let mut blue = Vrf::new(2);
    blue.follow(router.seeds(&["c1"]));
    router.learn(1, "10.5.0.0/16", "65009");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "up loc-rib rd2 vrf-2",
            "loc-rib global loc +10.5.0.0/16 path=65009",
        ]
    );
}

/// A VRF whose route distinguisher is all zeros has no Loc-RIB a station
/// could tell from the router's own: a zero distinguisher says the
/// default instance. Its neighbors are reported; its Loc-RIB is not, its
/// table notes nothing for it, and the router's own Loc-RIB is not taken
/// for it. Neither does a VRF that has no BGP Identifier announce one.
#[tokio::test]
async fn a_vrf_with_a_zero_distinguisher_reports_no_loc_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, LOC)]));
    let mut conn = station.accept().await;
    let mut zero = Vrf {
        n: 0,
        bmp: Bmp::of_a_vrf("zero", Some(BmpScope::Rd([0; 8]))),
        shard: BgpShard::default(),
        local_rib: LocalRib::default(),
    };
    assert_eq!(zero.bmp.loc_rib_owner, None);
    zero.accept(ORIGINATED_PEER, "10.1.0.0/16", "65100");
    zero.follow(router.seeds(&["c1"]));
    assert!(!zero.shard.v4.4.is_enabled());
    let mut up = peer_up(1);
    up.peer.peer_type = PeerType::RdInstance;
    zero.bmp
        .peer_up(1, up, PeerFamilies::new(Some(false), None));
    // A VRF that is named, and does not know who it is.
    let mut anon = Vrf::new(3);
    let nobody = LocRibIdentity {
        router_id: Ipv4Addr::UNSPECIFIED,
        ..anon.identity()
    };
    anon.bmp
        .follow(router.seeds(&["c1"]), &PeerMap::new(), Some(nobody));

    assert_eq!(router.notice_vrfs(&mut [&mut zero]).await, "up");
    zero.upkeep();
    anon.bmp.upkeep(&mut anon.shard, Some(nobody));
    assert!(zero.bmp.targets["c1"].loc_rib().is_none());
    assert!(!zero.bmp.targets["c1"].dump_running());
    assert!(anon.bmp.targets["c1"].loc_rib().is_none());
    router.dump("c1").await;
    router.learn(1, "10.2.0.0/16", "65009");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 5).await,
        [
            "initiation",
            "up rd-zero 192.0.2.1",
            "up loc-rib global global",
            "loc-rib global loc eor ipv4",
            "loc-rib global loc +10.2.0.0/16 path=65009",
        ]
    );
}

/// A round of Statistics Reports has one about the VRF's Loc-RIB where
/// the session is shown it, after those about the VRF's neighbors: the
/// routes the VRF has selected, counted in the VRF's tables and not in
/// the router's.
#[tokio::test]
async fn a_vrf_reports_the_statistics_of_its_loc_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, LOC)]));
    let mut conn = station.accept().await;
    for prefix in ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"] {
        router.learn(1, prefix, "65009");
    }
    router.upkeep();
    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    red.neighbor(1);
    red.accept(1, "10.1.0.0/16", "65001");
    red.accept(ORIGINATED_PEER, "10.9.0.0/16", "65100");
    red.upkeep();
    assert_eq!(router.notice_vrfs(&mut [&mut red]).await, "up");
    red.dump("c1").await;
    assert_eq!(
        read(&mut conn, 7).await,
        [
            "initiation",
            "up rd1 192.0.2.1",
            "up loc-rib rd1 vrf-1",
            "up loc-rib global global",
            "loc-rib rd1 loc +10.1.0.0/16 path=65001",
            "loc-rib rd1 loc +10.9.0.0/16 path=65100",
            "loc-rib rd1 loc eor ipv4",
        ]
    );

    let due = BmpNotice::StatsDue {
        target: "c1".to_string(),
        id: router.target("c1").id,
        session: router.target("c1").session().unwrap(),
    };
    let round = red
        .bmp
        .notice(due, &Default::default(), Some(red.identity()))
        .expect("a round for the VRF to make");
    red.bmp.stats_report(round, &red.shard, |ident, _| {
        Some(vec![Stat::AdjRibIn(ident as u64)])
    });
    assert_eq!(said(&conn.expect().await), "stats rd1 192.0.2.1");
    let BmpMessage::StatisticsReport(report) = conn.expect().await else {
        panic!("a Statistics Report");
    };
    assert_eq!(who(&report.peer), "loc-rib rd1");
    assert_eq!(
        report.stats,
        [
            Stat::LocRib(2),
            Stat::LocRibFamily {
                afi: 1,
                safi: 1,
                routes: 2
            }
        ]
    );
}

/// What a neighbor of a VRF sends, and what policy leaves of it, is told
/// as it changes, under the neighbor's Peer Up of the VRF. The default
/// instance has a neighbor of the same ident, at the same address, with
/// a Peer Up of the same epoch: each one's routes go under its own.
#[tokio::test]
async fn a_vrf_reports_what_its_neighbors_send_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");

    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    router
        .bmp
        .peer_up(1, peer_up(1), PeerFamilies::new(Some(false), None));
    red.neighbor(1);
    assert_eq!(red.bmp.peers[&1].epoch, router.bmp.peers[&1].epoch);
    assert_eq!(
        read(&mut conn, 2).await,
        ["up global 192.0.2.1", "up rd1 192.0.2.1"]
    );

    // The VRF's neighbor sends a route that policy changes, and one it
    // denies. A route the VRF imports is a candidate and nobody's.
    red.receive(1, "10.1.0.0/16", "65001");
    red.accept(1, "10.1.0.0/16", "65001 65001");
    red.receive(1, "10.2.0.0/16", "65001 65009");
    red.accept(ORIGINATED_PEER, "10.9.0.0/16", "");
    red.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "rd1 192.0.2.1 65001/pre +10.1.0.0/16 path=65001",
            "rd1 192.0.2.1 65001/pre +10.2.0.0/16 path=65001 65009",
            "rd1 192.0.2.1 65001/post +10.1.0.0/16 path=65001 65001",
        ]
    );

    // The default instance's neighbor sends the same prefix.
    let prefix: Ipv4Net = "10.1.0.0/16".parse().unwrap();
    let sent = attr(1, IpNet::V4(prefix), "65001 64999");
    router
        .shard
        .adj_in_add_v4(1, None, prefix, &row(1, 0, &sent));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["global 192.0.2.1 65001/pre +10.1.0.0/16 path=65001 64999"]
    );

    // A withdrawal in the VRF is the VRF's.
    red.withdraw(1, "10.1.0.0/16");
    red.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "rd1 192.0.2.1 65001/pre -10.1.0.0/16",
            "rd1 192.0.2.1 65001/post -10.1.0.0/16",
        ]
    );

    // After the Peer Down of the VRF's neighbor its routes are nothing
    // to report, and the default instance's neighbor goes on.
    red.bmp.peer_down(1, connection_failed());
    red.receive(1, "10.3.0.0/16", "65001");
    red.upkeep();
    router.shard.adj_in_remove_v4(1, None, prefix, 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "down rd1 192.0.2.1 remote",
            "global 192.0.2.1 65001/pre -10.1.0.0/16",
        ]
    );
}

/// RFC 7854 §3.3 for a VRF: a session that opens is sent the routes of
/// every neighbor of the VRF that is Established, and so is the session
/// a VRF joins while it is open — what each sent and its End-of-RIB,
/// then what policy left of it.
#[tokio::test]
async fn a_session_starts_with_the_adj_ribs_in_of_a_vrfs_neighbors() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, PRE), (V4, POST)]));
    let mut conn = station.accept().await;

    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    red.neighbor(1);
    red.neighbor(2);
    red.receive(1, "10.1.0.0/16", "65001");
    red.accept(1, "10.1.0.0/16", "65001");
    red.receive(2, "10.1.0.0/16", "65002");
    red.receive(2, "10.2.0.0/16", "65002");
    red.accept(2, "10.2.0.0/16", "65002");
    red.accept(ORIGINATED_PEER, "10.9.0.0/16", "");
    red.upkeep();

    assert_eq!(router.notice_with(&mut [&mut red.bmp]).await, "up");
    assert_eq!(said(&conn.expect().await), "initiation");
    red.dump("c1").await;
    assert_eq!(
        read(&mut conn, 11).await,
        [
            "up rd1 192.0.2.1",
            "up rd1 192.0.2.2",
            "rd1 192.0.2.1 65001/pre +10.1.0.0/16 path=65001",
            "rd1 192.0.2.1 65001/pre eor ipv4",
            "rd1 192.0.2.2 65002/pre +10.1.0.0/16 path=65002",
            "rd1 192.0.2.2 65002/pre +10.2.0.0/16 path=65002",
            "rd1 192.0.2.2 65002/pre eor ipv4",
            "rd1 192.0.2.1 65001/post +10.1.0.0/16 path=65001",
            "rd1 192.0.2.2 65002/post +10.2.0.0/16 path=65002",
            "rd1 192.0.2.1 65001/post eor ipv4",
            "rd1 192.0.2.2 65002/post eor ipv4",
        ]
    );
    assert_eq!(red.bmp.targets["c1"].adj_in_dump(), Some((false, 5)));

    // A VRF that starts to report while the session is open: its
    // tables note nothing until then, and the dump reads them.
    let mut blue = Vrf::new(2);
    blue.bmp
        .record_peer(1, vrf_peer_up(2, 1), PeerFamilies::new(Some(false), None));
    blue.receive(1, "10.7.0.0/16", "65001");
    blue.accept(1, "10.7.0.0/16", "65001");
    assert!(blue.shard.bmp_received.is_empty(), "nobody to tell yet");
    blue.follow(router.seeds(&["c1"]));
    blue.dump("c1").await;
    // What changes from here on is noted, and told after the dump.
    blue.receive(1, "10.8.0.0/16", "65001");
    blue.upkeep();
    assert_eq!(
        read(&mut conn, 6).await,
        [
            "up rd2 192.0.2.1",
            "rd2 192.0.2.1 65001/pre +10.7.0.0/16 path=65001",
            "rd2 192.0.2.1 65001/pre eor ipv4",
            "rd2 192.0.2.1 65001/post +10.7.0.0/16 path=65001",
            "rd2 192.0.2.1 65001/post eor ipv4",
            "rd2 192.0.2.1 65001/pre +10.8.0.0/16 path=65001",
        ]
    );
}

/// The tables of a VRF note what changes in a RIB exactly while a
/// target the VRF reports to is shown it: by family and by RIB — the two
/// Adj-RIBs-In and the Loc-RIB — whatever the default instance's other
/// targets are shown.
#[tokio::test]
async fn the_tables_of_a_vrf_note_what_its_targets_are_shown() {
    let mut router = Router::new();
    router.add("pre4", showing(1, &[(V4, PRE)]));
    router.add("post6", showing(1, &[(V6, POST)]));
    router.add("loc", {
        let mut config = config(1);
        config
            .afi_safi
            .entry(V4)
            .or_default()
            .set(BmpView::LocRib, true);
        config
    });
    let noting = |vrf: &Vrf| {
        (
            vrf.shard.bmp_received.is_enabled(V4),
            vrf.shard.bmp_received.is_enabled(V6),
            vrf.shard.v4.5.is_recording(),
            vrf.shard.v6.5.is_recording(),
        )
    };
    let mut red = Vrf::new(1);
    assert_eq!(noting(&red), (false, false, false, false));
    red.follow(router.seeds(&["pre4"]));
    assert_eq!(noting(&red), (true, false, false, false));
    red.follow(router.seeds(&["pre4", "post6"]));
    assert_eq!(noting(&red), (true, false, false, true));
    red.follow(router.seeds(&["post6"]));
    assert_eq!(noting(&red), (false, false, false, true));
    let loc_rib = |vrf: &Vrf| (vrf.shard.v4.4.is_enabled(), vrf.shard.v6.4.is_enabled());
    assert_eq!(loc_rib(&red), (false, false));
    // A target that is shown the Loc-RIB of IPv4 only: the selected
    // paths of that family, and nothing of the Adj-RIBs-In.
    red.follow(router.seeds(&["loc"]));
    assert_eq!(noting(&red), (false, false, false, false));
    assert_eq!(loc_rib(&red), (true, false));
    red.follow(router.seeds(&["loc", "post6"]));
    assert_eq!(noting(&red), (false, false, false, true));
    assert_eq!(loc_rib(&red), (true, false));
    red.follow(router.seeds(&["loc"]));
    // What a target is shown changed: the VRF is told the target again.
    let shown = showing(1, &[(V4, PRE), (V4, POST), (V6, LOC)]);
    router.bmp.targets.get_mut("loc").unwrap().reconfig(&shown);
    red.follow(router.seeds(&["loc"]));
    assert_eq!(noting(&red), (true, false, true, false));
    assert_eq!(loc_rib(&red), (false, true));
    red.follow(Vec::new());
    assert_eq!(noting(&red), (false, false, false, false));
    assert_eq!(loc_rib(&red), (false, false));
}

/// A round of Statistics Reports that is due on a session is due for
/// the VRFs that report on it too: each makes the reports about its own
/// neighbors, under their Peer Ups of the VRF. A VRF whose part does
/// not fit skips it whole, and the target counts that.
#[tokio::test]
async fn a_vrf_reports_the_statistics_of_its_neighbors() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add_with_queue("c1", config(station.port()), 4);
    let mut conn = station.accept().await;
    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    red.neighbor(1);
    red.neighbor(2);
    assert_eq!(router.notice_with(&mut [&mut red.bmp]).await, "up");
    assert_eq!(
        read(&mut conn, 3).await,
        ["initiation", "up rd1 192.0.2.1", "up rd1 192.0.2.2"]
    );

    let due = |router: &Router| BmpNotice::StatsDue {
        target: "c1".to_string(),
        id: router.target("c1").id,
        session: router.target("c1").session().unwrap(),
    };
    let of_its_own = |ident: usize, _| Some(vec![Stat::AdjRibIn(ident as u64)]);
    // Two reports into a queue of four that is empty: half of it.
    let round = red
        .bmp
        .notice(due(&router), &Default::default(), None)
        .expect("a round for the VRF to make");
    red.bmp.stats_report(round, &red.shard, of_its_own);
    for ident in [1, 2] {
        let BmpMessage::StatisticsReport(report) = conn.expect().await else {
            panic!("a Statistics Report");
        };
        assert_eq!(who(&report.peer), format!("rd1 192.0.2.{ident}"));
        assert_eq!(report.stats, [Stat::AdjRibIn(ident)]);
    }
    assert_eq!(router.target("c1").stats_skipped(), 0);

    // A round of a target that was configured again under the name is
    // not this VRF's to make.
    let stale = BmpNotice::StatsDue {
        target: "c1".to_string(),
        id: router.target("c1").id + 1,
        session: router.target("c1").session().unwrap(),
    };
    assert!(red.bmp.notice(stale, &Default::default(), None).is_none());

    // With a third neighbor the VRF's part is three, and does not fit.
    // It is skipped whole, and the target says so, whoever asks.
    red.neighbor(3);
    assert_eq!(said(&conn.expect().await), "up rd1 192.0.2.3");
    red.bmp.stats_report(round, &red.shard, of_its_own);
    assert_eq!(router.target("c1").stats_skipped(), 1);
    assert_eq!(red.bmp.targets["c1"].stats_skipped(), 1);
    assert!(red.bmp.targets["c1"].is_up(), "skipped, not overrun");
    red.bmp.peer_down(3, connection_failed());
    assert_eq!(said(&conn.expect().await), "down rd1 192.0.2.3 remote");
}

/// The initial dumps of several instances run on one queue at the same
/// time, and together take no more than half of it: what one is about
/// to queue is taken off what the next finds free.
#[tokio::test]
async fn the_dumps_of_two_instances_share_half_of_the_queue() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add_with_queue("c1", showing(station.port(), &[(V4, PRE)]), 8);
    let _conn = station.accept().await;
    router
        .bmp
        .peer_up(1, peer_up(1), PeerFamilies::new(Some(false), None));
    let mut red = Vrf::new(1);
    red.follow(router.seeds(&["c1"]));
    red.neighbor(1);
    assert_eq!(router.notice_with(&mut [&mut red.bmp]).await, "up");
    // The target task takes the two Peer Ups off the queue.
    let started = std::time::Instant::now();
    while router.target("c1").queued() > 0 {
        assert!(started.elapsed() < PATIENCE);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // Half of 8 is free for the dumps. The default instance claims it.
    let main = router.bmp.targets.get_mut("c1").unwrap();
    let (_, room, claim) = main.dump_job().expect("a dump to run");
    assert_eq!(room, 4);
    // The VRF's dump finds none while that chunk is on its way…
    let vrf = red.bmp.targets.get_mut("c1").unwrap();
    let (_, room, parked) = vrf.dump_job().expect("a dump to run");
    assert_eq!(room, 0);
    drop(parked);
    // …and all of it once the chunk is queued — here: not queued at all.
    drop(claim);
    let (_, room, _claim) = vrf.dump_job().expect("a dump to run");
    assert_eq!(room, 4);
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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);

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
    red.follow(router.seeds(&["c1"]), &PeerMap::new(), None);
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

        // A round of Statistics Reports comes due on it: the VRF that
        // reports to the target is told, and makes its own part.
        let (id, session) = (
            bgp.bmp.targets["c1"].id,
            bgp.bmp.targets["c1"].session().unwrap(),
        );
        bgp.process_msg(crate::bgp::inst::Message::Bmp(BmpNotice::StatsDue {
            target: "c1".to_string(),
            id,
            session,
        }));
        match red.try_recv().expect("red is told of the round") {
            BgpVrfMsg::Bmp(BmpVrfMsg::Notice(BmpNotice::StatsDue {
                target,
                id: of,
                session: on,
            })) => assert_eq!((target.as_str(), of, on), ("c1", id, session)),
            other => panic!("not the round: {other:?}"),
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
        let mut task = Bmp::of_a_vrf("vrf-1", Some(BmpScope::Rd(rd(1))));
        task.follow(seeds, &PeerMap::new(), None);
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
