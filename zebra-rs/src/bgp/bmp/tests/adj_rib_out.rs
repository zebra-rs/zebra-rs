//! The Adj-RIBs-Out on the wire (RFC 8671): what each neighbor is sent,
//! the dump a session starts with, and the changes that follow.

use std::net::Ipv6Addr;

use bgp_packet::{Afi, CapMultiProtocol, Ipv4MpReachNextHop, Safi};
use bmp_packet::Stat;
use ipnet::IpNet;

use crate::bgp::peer::Peer;
use crate::bgp::route::{BgpRib, EnheNextHop};
use crate::bgp::update_group::empty_map;

use super::super::config::BmpView;
use super::super::event::PeerFamilies;
use super::super::stats;
use super::adj_rib_in::{attr, monitorings, opened, read, read_add_path, row, said, showing};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const V6: BmpFamily = BmpFamily::Ipv6;
const OUT: BmpView = BmpView::OutPost;

/// The neighbor the routes a test sends are learned from.
const SOURCE: usize = 9;

/// A session that carries IPv4 unicast, without path identifiers.
fn v4_only() -> PeerFamilies {
    PeerFamilies::new(Some(false), None)
}

/// A session that carries both families, without path identifiers.
fn both() -> PeerFamilies {
    PeerFamilies::new(Some(false), Some(false))
}

/// The path of `prefix` the Loc-RIB has as its candidate `id`, as it is
/// sent: with the AS path `path`.
fn sent_row(prefix: IpNet, id: u32, path: &str) -> BgpRib {
    let mut sent = row(SOURCE, 0, &attr(SOURCE, prefix, path));
    sent.local_id = id;
    sent
}

impl Router {
    /// The session of the neighbor `ident` is Established and carries
    /// `families`. The neighbor is one the BGP task has: its Adj-RIB-Out
    /// is on it, and is followed if a target is shown it.
    pub(super) fn sent_neighbor(&mut self, ident: usize, families: PeerFamilies) {
        // The peers are numbered as they come.
        while self.peers.len() <= ident {
            let n = self.peers.len();
            let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, n as u8));
            let peer = Peer::new(
                0,
                65001,
                Ipv4Addr::new(1, 1, 1, 1),
                65000 + n as u32,
                address,
                None,
                self.tx.clone(),
                ProtoContext::default_table_no_rib(),
            );
            self.peers.insert(address, peer);
        }
        self.neighbor(ident, families);
        // As the step that takes a session to Established does.
        let peer = self.peers.get_mut_by_idx(ident).unwrap();
        self.bmp.sent_session_starts(peer);
    }

    pub(super) fn sent_to(&mut self, ident: usize) -> &mut Peer {
        self.peers.get_mut_by_idx(ident).unwrap()
    }

    /// Whether the neighbor is sent the routes of `family` with path
    /// identifiers, as its session says.
    pub(super) fn add_path_to(&self, ident: usize, family: BmpFamily) -> bool {
        let up = self.bmp.peers.get(&ident);
        up.is_some_and(|up| up.families.add_path_sent(family))
    }

    /// The neighbor is sent the candidate `id` of `prefix` with the AS
    /// path `path`: into its Adj-RIB-Out, as the fan-out puts it there.
    fn send(&mut self, ident: usize, prefix: &str, id: u32, path: &str) {
        let prefix: IpNet = prefix.parse().unwrap();
        let sent = sent_row(prefix, id, path);
        match prefix {
            IpNet::V4(prefix) => {
                let add_path = self.add_path_to(ident, V4);
                let table = &mut self.sent_to(ident).adj_out.v4;
                table.record_out(prefix, sent, add_path);
            }
            IpNet::V6(prefix) => {
                let add_path = self.add_path_to(ident, V6);
                let table = &mut self.sent_to(ident).adj_out.v6;
                table.record_out(prefix, sent, add_path);
            }
        }
    }

    /// The neighbor is sent the withdrawal of the path `id` of `prefix`
    /// — of the prefix, for `id` 0 and a neighbor without identifiers.
    fn unsend(&mut self, ident: usize, prefix: &str, id: u32) {
        match prefix.parse().unwrap() {
            IpNet::V4(prefix) => {
                self.sent_to(ident).adj_out.v4.remove(prefix, id);
            }
            IpNet::V6(prefix) => {
                self.sent_to(ident).adj_out.v6.remove(prefix, id);
            }
        }
    }

    /// What the BGP task does for the Adj-RIBs-Out at the end of each
    /// turn of its loop.
    pub(super) fn sent_upkeep(&mut self) {
        self.bmp.adj_rib_out_upkeep(&mut self.peers);
    }
}

/// RFC 8671 §4, §5.1: a session opens with what every neighbor that is
/// Established is sent, a neighbor and a family at a time, each closed
/// by an End-of-RIB, under the neighbor's own header with the O and the
/// L flag.
#[tokio::test]
async fn a_session_opens_with_the_adj_ribs_out_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, OUT), (V6, OUT)]));
    router.sent_neighbor(2, v4_only());
    router.sent_neighbor(3, both());
    router.send(2, "10.1.0.0/16", 1, "65001 65009");
    router.send(2, "10.2.0.0/16", 2, "65001");
    router.send(3, "10.1.0.0/16", 1, "65001 65009");
    router.send(3, "2001:db8:1::/48", 3, "65001");
    // The turn ends with no session: there is nobody to tell.
    router.sent_upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;

    let dumped = monitorings(&mut conn, 7).await;
    for monitoring in &dumped {
        // The header is the neighbor's Peer Up's, the two flags apart;
        // when a row of the dump was put in the table is not known.
        assert_eq!(monitoring.peer.peer_type, PeerType::GlobalInstance);
        let last = (monitoring.peer.asn - 65000) as u8;
        assert_eq!(
            monitoring.peer.address,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, last))
        );
        assert_eq!(monitoring.peer.bgp_id, Ipv4Addr::new(10, 0, 0, last));
        assert_eq!(monitoring.peer.time(), None);
        assert!(monitoring.peer.flags.adj_rib_out());
        assert!(monitoring.peer.flags.post_policy());
    }
    let said: Vec<String> = dumped
        .into_iter()
        .map(|monitoring| said(&BmpMessage::RouteMonitoring(monitoring)))
        .collect();
    assert_eq!(
        said,
        [
            "65002/out +10.1.0.0/16 path=65001 65009",
            "65002/out +10.2.0.0/16 path=65001",
            "65002/out eor ipv4",
            "65003/out +10.1.0.0/16 path=65001 65009",
            "65003/out eor ipv4",
            "65003/out +2001:db8:1::/48 path=65001",
            "65003/out eor ipv6",
        ]
    );
    assert!(!router.target("c1").dump_running());
    assert_eq!(router.target("c1").adj_out_dump(), Some((false, 4)));
    assert_eq!(router.target("c1").adj_in_dump(), None);
}

/// The dump of what the neighbors are sent comes behind the dump of
/// what they sent, and a session that is shown both is told of both.
#[tokio::test]
async fn what_the_neighbors_are_sent_is_dumped_behind_what_they_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    let views = [(V4, BmpView::PrePolicy), (V4, OUT)];
    router.add("c1", showing(station.port(), &views));
    router.sent_neighbor(2, v4_only());
    router.send(2, "10.1.0.0/16", 1, "65001");

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "65002/pre eor ipv4",
            "65002/out +10.1.0.0/16 path=65001",
            "65002/out eor ipv4",
        ]
    );
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 0)));
    assert_eq!(router.target("c1").adj_out_dump(), Some((false, 1)));
}

/// After the dump each change of a neighbor's Adj-RIB-Out is reported
/// as the table has it at the end of the turn: a route that is put in, one
/// that goes out with other attributes, one that is taken out. A route
/// sent again as it is says nothing — nor does another candidate of the
/// Loc-RIB that says the same.
#[tokio::test]
async fn what_a_neighbor_is_sent_is_told_when_its_adj_rib_out_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, OUT), (V6, OUT)]));
    router.sent_neighbor(2, both());
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/out eor ipv4", "65002/out eor ipv6"]
    );

    router.send(2, "10.1.0.0/16", 1, "65001");
    router.send(2, "2001:db8:1::/48", 1, "65001");
    router.sent_upkeep();
    let put_in = monitorings(&mut conn, 2).await;
    for monitoring in &put_in {
        assert!(monitoring.peer.flags.adj_rib_out());
        assert!(monitoring.peer.flags.post_policy());
        assert!(monitoring.peer.time().is_some(), "a change has its time");
    }
    let put_in: Vec<String> = put_in
        .into_iter()
        .map(|monitoring| said(&BmpMessage::RouteMonitoring(monitoring)))
        .collect();
    assert_eq!(
        put_in,
        [
            "65002/out +10.1.0.0/16 path=65001",
            "65002/out +2001:db8:1::/48 path=65001",
        ]
    );

    // Sent again as it is, and then as another candidate that says the
    // same: nothing. What the station reads next is the change after.
    router.send(2, "10.1.0.0/16", 1, "65001");
    router.sent_upkeep();
    router.send(2, "10.1.0.0/16", 2, "65001");
    router.sent_upkeep();
    // Twice in one turn: said once, as it is at the end.
    router.send(2, "10.1.0.0/16", 2, "65001 65008");
    router.send(2, "10.1.0.0/16", 1, "65001 65009");
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/out +10.1.0.0/16 path=65001 65009"]
    );
    let prefix = "10.1.0.0/16".parse().unwrap();
    assert_eq!(router.sent_to(2).adj_out.v4.0[&prefix].len(), 1);

    router.unsend(2, "10.1.0.0/16", 0);
    router.unsend(2, "2001:db8:1::/48", 1);
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/out -10.1.0.0/16", "65002/out -2001:db8:1::/48"]
    );
}

/// A neighbor that is sent path identifiers (RFC 7911) holds every path
/// it is sent, and each is reported under the identifier it goes out
/// with: in the dump, and as it changes.
#[tokio::test]
async fn the_paths_an_add_path_neighbor_is_sent_keep_their_identifiers() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, OUT)]));
    // It sends none itself: the two directions are apart.
    router.sent_neighbor(2, v4_only().with_sent(V4));
    router.send(2, "10.1.0.0/16", 1, "65001 65008");
    router.send(2, "10.1.0.0/16", 2, "65001 65009");

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read_add_path(&mut conn, 3).await,
        [
            "65002/out +10.1.0.0/16#1 path=65001 65008",
            "65002/out +10.1.0.0/16#2 path=65001 65009",
            "65002/out eor ipv4",
        ]
    );

    router.send(2, "10.1.0.0/16", 3, "65001 65007");
    router.send(2, "10.1.0.0/16", 2, "65001 65009 65009");
    router.unsend(2, "10.1.0.0/16", 1);
    router.sent_upkeep();
    assert_eq!(
        read_add_path(&mut conn, 3).await,
        [
            "65002/out -10.1.0.0/16#1",
            "65002/out +10.1.0.0/16#2 path=65001 65009 65009",
            "65002/out +10.1.0.0/16#3 path=65001 65007",
        ]
    );
}

/// The tables note what changes only while a target is shown the
/// family's view, and a target is sent the view only if it is shown it.
#[tokio::test]
async fn a_table_is_followed_only_while_a_target_is_shown_it() {
    let station = Station::new().await;
    let other = Station::new().await;
    let mut router = Router::new();
    router.sent_neighbor(2, both());
    let followed = |router: &mut Router| {
        let peer = router.sent_to(2);
        [peer.adj_out.v4.is_watched(), peer.adj_out.v6.is_watched()]
    };
    assert_eq!(followed(&mut router), [false, false]);

    // One target is shown what the neighbors are sent of IPv6, another
    // what they sent of IPv4.
    router.add("c1", showing(station.port(), &[(V6, OUT)]));
    router.add("c2", showing(other.port(), &[(V4, BmpView::PrePolicy)]));
    router.bmp.watch_sent(&mut router.peers, &empty_map());
    assert_eq!(followed(&mut router), [false, true]);
    let mut conn = opened(&mut router, &station, &[65002]).await;
    let mut conn2 = opened(&mut router, &other, &[65002]).await;
    router.dump("c1").await;
    router.dump("c2").await;
    assert_eq!(read(&mut conn, 1).await, ["65002/out eor ipv6"]);
    assert_eq!(read(&mut conn2, 1).await, ["65002/pre eor ipv4"]);

    router.send(2, "10.1.0.0/16", 1, "65001");
    router.send(2, "2001:db8:1::/48", 1, "65001");
    router.sent_upkeep();
    // The next thing either reads is a Peer Up: the first was sent the
    // IPv6 route alone, the second nothing.
    router.neighbor(4, v4_only());
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/out +2001:db8:1::/48 path=65001", "up 65004"]
    );
    assert_eq!(read(&mut conn2, 1).await, ["up 65004"]);

    // With the target gone the table is no longer followed, and what it
    // had noted is dropped.
    router.send(2, "2001:db8:2::/48", 1, "65001");
    router.bmp.targets.remove("c1");
    router.bmp.watch_sent(&mut router.peers, &empty_map());
    assert_eq!(followed(&mut router), [false, false]);
    assert!(router.sent_to(2).adj_out.v6.take_noted().is_empty());
}

/// RFC 8950: a neighbor on an interface is sent IPv4 routes with the
/// router's IPv6 addresses there as their next hop, which the row does
/// not hold. The station is told the next hop the session has; while it
/// has none the routes are held back, and none is reported; and when it
/// has one again the neighbor is sent its table again, and so is the
/// station.
#[tokio::test]
async fn an_ipv4_route_is_reported_with_the_ipv6_next_hop_it_is_sent_with() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, OUT)]));
    router.sent_neighbor(2, v4_only());
    let link_local: Ipv6Addr = "fe80::1".parse().unwrap();
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    router.sent_to(2).enhe_next_hop = EnheNextHop::Ready(Ipv4MpReachNextHop::LinkLocal(link_local));
    router.send(2, "10.1.0.0/16", 1, "65001");

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/out +10.1.0.0/16 via fe80::1 path=65001",
            "65002/out eor ipv4",
        ]
    );

    // The address goes: a route is recorded and not sent.
    router.sent_to(2).enhe_next_hop = EnheNextHop::Missing;
    let peer = router.peers.get_mut_by_idx(2).unwrap();
    router.bmp.sent_again_v4(peer, &empty_map());
    router.send(2, "10.2.0.0/16", 2, "65001");
    router.sent_upkeep();

    // Both addresses come: every route is sent, with both (32 octets).
    router.sent_to(2).enhe_next_hop =
        EnheNextHop::Ready(Ipv4MpReachNextHop::Dual { global, link_local });
    let peer = router.peers.get_mut_by_idx(2).unwrap();
    router.bmp.sent_again_v4(peer, &empty_map());
    router.sent_upkeep();
    let again = monitorings(&mut conn, 2).await;
    let mut both_addresses = vec![32u8];
    both_addresses.extend_from_slice(&global.octets());
    both_addresses.extend_from_slice(&link_local.octets());
    for monitoring in &again {
        let update = monitoring.update.as_bytes();
        assert!(
            update
                .windows(both_addresses.len())
                .any(|window| window == both_addresses),
            "the global address and the link-local one behind it: {update:02x?}"
        );
    }
    let again: Vec<String> = again
        .into_iter()
        .map(|monitoring| said(&BmpMessage::RouteMonitoring(monitoring)))
        .collect();
    assert_eq!(
        again,
        [
            "65002/out +10.1.0.0/16 via 2001:db8::1 path=65001",
            "65002/out +10.2.0.0/16 via 2001:db8::1 path=65001",
        ]
    );

    // A dump while there is no address has no route, and its End-of-RIB.
    router.sent_to(2).enhe_next_hop = EnheNextHop::Missing;
    let late = Station::new().await;
    router.add("c2", showing(late.port(), &[(V4, OUT)]));
    let mut conn2 = opened(&mut router, &late, &[65002]).await;
    router.dump("c2").await;
    assert_eq!(read(&mut conn2, 1).await, ["65002/out eor ipv4"]);
}

/// A Peer Down takes every route of the neighbor with it: the sweep of
/// its table says nothing, and neither does anything the table had
/// noted. The session that follows is told what it is sent.
#[tokio::test]
async fn a_session_that_ends_takes_what_its_table_noted_with_it() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add("c1", showing(station.port(), &[(V4, OUT)]));
    router.sent_neighbor(2, v4_only());
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(read(&mut conn, 1).await, ["65002/out eor ipv4"]);

    router.send(2, "10.1.0.0/16", 1, "65001");
    router.sent_upkeep();
    router.send(2, "10.2.0.0/16", 2, "65001");
    // The session ends in the turn: the table is swept.
    router.sent_to(2).adj_out.v4.clear();
    router.bmp.peer_down(2, connection_failed());
    router.sent_upkeep();
    // A table that changes while its neighbor is not up says nothing,
    // in that turn or to the session that follows.
    router.send(2, "10.3.0.0/16", 3, "65001");
    router.sent_upkeep();
    router.unsend(2, "10.3.0.0/16", 0);

    router.sent_neighbor(2, v4_only());
    router.send(2, "10.4.0.0/16", 4, "65001");
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/out +10.1.0.0/16 path=65001",
            "down 65002",
            "up 65002",
            "65002/out +10.4.0.0/16 path=65001",
        ]
    );
}

/// RFC 8671 §6.2: a Statistics Report says how many routes the neighbor
/// is sent, per family (type 17) — and in all (type 15) when the session
/// carries no family whose routes are not counted.
#[tokio::test]
async fn a_report_counts_the_routes_a_neighbor_is_sent() {
    let mut router = Router::new();
    router.sent_neighbor(2, both());
    let carry = |peer: &mut Peer, afi: Afi, safi: Safi| {
        let cap = peer
            .cap_map
            .entries
            .entry(CapMultiProtocol::new(&afi, &safi))
            .or_default();
        cap.send = true;
        cap.recv = true;
    };
    carry(router.sent_to(2), Afi::Ip, Safi::Unicast);
    carry(router.sent_to(2), Afi::Ip6, Safi::Unicast);
    router.send(2, "10.1.0.0/16", 1, "65001");
    router.send(2, "10.2.0.0/16", 2, "65001");
    router.send(2, "2001:db8:1::/48", 1, "65001");

    let sent = |router: &Router| -> Vec<Stat> {
        let peer = router.peers.get_by_idx(2).unwrap();
        stats::sent(peer, None)
    };
    let per_family = [
        Stat::AdjRibOutPostFamily {
            afi: 1,
            safi: 1,
            routes: 2,
        },
        Stat::AdjRibOutPostFamily {
            afi: 2,
            safi: 1,
            routes: 1,
        },
    ];
    let mut all = vec![Stat::AdjRibOutPost(3)];
    all.extend(per_family.clone());
    assert_eq!(sent(&router), all);

    // Another family the session carries is counted too, with nothing
    // in its table yet, and the total is of all of them.
    carry(router.sent_to(2), Afi::L2vpn, Safi::Evpn);
    all.push(Stat::AdjRibOutPostFamily {
        afi: 25,
        safi: 70,
        routes: 0,
    });
    assert_eq!(sent(&router), all);
}

/// The IPv4 unicast Adj-RIB-Out of a neighbor that a per-peer egress
/// task holds (`router bgp sharding peer-sharding`): the session's dump
/// asks the task for it, the task says what changes in it, and counts it.
mod egress_task {
    use ipnet::Ipv4Net;

    use crate::bgp::bmp::egress::{self, SentNote, SentV4};
    use crate::bgp::inst::Message;
    use crate::bgp::peer_egress::{EgressDeltaV4, PeerEgressTask};

    use super::*;

    impl Router {
        /// The neighbor `ident`'s IPv4 unicast Adj-RIB-Out is held by an
        /// egress task of its own.
        fn give_egress_task(&mut self, ident: usize) {
            let peer = self.sent_to(ident);
            let ctx = peer.sync_ctx(Ipv4Addr::new(1, 1, 1, 1), true);
            let add_path = peer.opt.is_add_path_send(Afi::Ip, Safi::Unicast);
            peer.pet = Some(PeerEgressTask::spawn(ctx, add_path));
        }

        /// The task is told how the neighbor's session is reported.
        fn follow_task(&mut self, ident: usize) {
            let peer = self.peers.get_mut_by_idx(ident).unwrap();
            self.bmp.follow_sent(peer, &empty_map(), false);
        }

        /// The neighbor's egress task records `prefix`, sent with the AS
        /// path `path`.
        fn task_sends(&mut self, ident: usize, prefix: &str, id: u32, path: &str) {
            let prefix: Ipv4Net = prefix.parse().unwrap();
            let rib = sent_row(IpNet::V4(prefix), id, path);
            let pet = self.sent_to(ident).pet.as_ref().unwrap();
            let _ = pet
                .delta_tx
                .send(EgressDeltaV4::RecordAdjOut { prefix, rib });
        }

        fn task_unsends(&mut self, ident: usize, prefix: &str) {
            let prefix: Ipv4Net = prefix.parse().unwrap();
            let pet = self.sent_to(ident).pet.as_ref().unwrap();
            let _ = pet.delta_tx.send(EgressDeltaV4::Withdraw { prefix, id: 0 });
        }

        /// Take what an egress task says, as the BGP task does, until
        /// `done` says so.
        async fn hear_tasks(&mut self, mut done: impl FnMut(&mut Router) -> bool) {
            let started = std::time::Instant::now();
            while !done(self) {
                assert!(started.elapsed() < PATIENCE, "the egress task says nothing");
                enum Woke {
                    Tick,
                    Message(Message),
                }
                let woke = tokio::select! {
                    Some(()) = self.bmp.tick_rx.recv() => Woke::Tick,
                    Some(message) = self.rx.recv() => Woke::Message(message),
                };
                match woke {
                    Woke::Tick => {
                        let ribs = Ribs::new(&self.shard, &self.local_rib, &self.peers);
                        self.bmp.dump_tick(ribs, None);
                    }
                    Woke::Message(Message::BmpSent(note)) => {
                        self.bmp.sent_noted(note, &self.peers);
                    }
                    Woke::Message(other) => panic!("not from an egress task: {other:?}"),
                }
            }
        }

        /// Take what the egress tasks say until they have said nothing
        /// for a while.
        async fn hear_quiet(&mut self) {
            let quiet = std::time::Duration::from_millis(200);
            while let Ok(message) = timeout(quiet, self.rx.recv()).await {
                match message {
                    Some(Message::BmpSent(note)) => self.bmp.sent_noted(note, &self.peers),
                    other => panic!("not from an egress task: {other:?}"),
                }
            }
        }

        /// What the egress task of `ident` counted it is sent.
        async fn task_count(&mut self, ident: usize, routes: Option<u64>) {
            let started = std::time::Instant::now();
            loop {
                let peer = self.peers.get_by_idx(ident).unwrap();
                let counted = egress::count(peer, &empty_map()).unwrap();
                if counted == routes {
                    return;
                }
                assert!(started.elapsed() < PATIENCE, "counted {counted:?}");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    }

    #[tokio::test]
    async fn an_adj_rib_out_an_egress_task_holds_is_dumped_followed_and_counted() {
        let station = Station::new().await;
        let mut router = Router::new();
        router.add("c1", showing(station.port(), &[(V4, OUT)]));
        router.sent_neighbor(2, v4_only());
        router.give_egress_task(2);
        router.task_sends(2, "10.1.0.0/16", 1, "65001 65009");
        router.task_sends(2, "10.2.0.0/16", 2, "65001");
        // Not what the BGP task's own table says: it holds nothing.
        assert!(router.sent_to(2).adj_out.v4.0.is_empty());

        let mut conn = opened(&mut router, &station, &[65002]).await;
        router.follow_task(2);
        router.task_count(2, Some(2)).await;
        let running = |router: &mut Router| !router.target("c1").dump_running();
        router.hear_tasks(running).await;
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "65002/out +10.1.0.0/16 path=65001 65009",
                "65002/out +10.2.0.0/16 path=65001",
                "65002/out eor ipv4",
            ]
        );

        // A route the task records, and one it withdraws, are told,
        // once the queue has room.
        router.task_sends(2, "10.3.0.0/16", 3, "65001 65003");
        router.task_unsends(2, "10.1.0.0/16");
        router.hear_quiet().await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/out -10.1.0.0/16",
                "65002/out +10.3.0.0/16 path=65001 65003",
            ],
            "in the order of the prefixes"
        );
        router.task_count(2, Some(2)).await;
        // The session carries IPv4 unicast, as its report says.
        let cap = router
            .sent_to(2)
            .cap_map
            .entries
            .entry(CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast))
            .or_default();
        cap.send = true;
        cap.recv = true;
        let peer = router.peers.get_by_idx(2).unwrap();
        let egress_v4 = egress::count(peer, &empty_map());
        assert_eq!(
            stats::sent(peer, egress_v4),
            [
                Stat::AdjRibOutPost(2),
                Stat::AdjRibOutPostFamily {
                    afi: 1,
                    safi: 1,
                    routes: 2
                }
            ]
        );

        // What is said of an earlier session of the neighbor is not
        // told: its Peer Down took its routes.
        let epoch = router.bmp.peers[&2].epoch;
        let stale = SentV4 {
            ident: 2,
            epoch: epoch.wrapping_sub(1),
            prefix: "10.9.0.0/16".parse().unwrap(),
            id: 0,
            row: None,
        };
        router
            .bmp
            .sent_noted(SentNote::Changes(vec![stale]), &router.peers);
        router.task_sends(2, "10.4.0.0/16", 4, "65001");
        router.hear_quiet().await;
        assert_eq!(
            read(&mut conn, 1).await,
            ["65002/out +10.4.0.0/16 path=65001"]
        );

        // No target: nothing is counted any more.
        router.bmp.targets.remove("c1");
        router.bmp.forget_peers();
        router.bmp.watch_sent(&mut router.peers, &empty_map());
        router.task_count(2, None).await;
    }
}

mod instance {
    use ipnet::Ipv4Net;

    use crate::bgp::inst::Bgp;
    use crate::rib::RibType;

    use super::super::instance::{
        fresh_bgp, neighbor, session_comes_up, set, station_session, target_to,
    };
    use super::*;

    /// `afi-safi <family> <view>` of the target `c1`, staged.
    fn view(bgp: &mut Bgp, family: &str, view: &str) {
        set(bgp, "/router/bgp/bmp/target/afi-safi", &["c1", family]);
        let path = format!("/router/bgp/bmp/target/afi-safi/{view}");
        set(bgp, &path, &["c1", family]);
    }

    /// Take the dump's wake-ups, as the loop's `tick_rx` arm does: with
    /// what that arm runs.
    async fn dump(bgp: &mut Bgp) {
        let started = std::time::Instant::now();
        while bgp.bmp.targets["c1"].dump_running() {
            assert!(started.elapsed() < PATIENCE, "the dump does not end");
            timeout(PATIENCE, bgp.bmp.tick_rx.recv())
                .await
                .expect("the dump wakes the BGP task")
                .unwrap();
            bgp.bmp_dump_tick();
        }
    }

    /// The flag is taken under every family a target can be shown.
    #[tokio::test]
    async fn the_flag_is_taken_for_every_family() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        for family in BmpFamily::ALL {
            view(&mut bgp, family.as_str(), "adj-rib-out-post");
        }
        bgp.apply_bmp_commit_diff();
        assert_eq!(bgp.bmp.targets["c1"].config.families(OUT), BmpFamily::ALL);
    }

    /// The whole way: a route the router originates is put in the
    /// neighbor's Adj-RIB-Out and reported from there, under the
    /// neighbor's own header, and so is its withdrawal. A neighbor that
    /// comes up is reported what it is sent from its first route on, and
    /// a session that opens later has it in its dump.
    #[tokio::test]
    async fn what_a_neighbor_is_sent_is_reported_from_its_table() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        view(&mut bgp, "ipv4", "adj-rib-out-post");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(bgp.bmp.targets["c1"].adj_out_dump(), Some((false, 0)));

        // A route that is there before the neighbor is.
        let first: Ipv4Net = "10.8.0.0/16".parse().unwrap();
        bgp.route_redist_inject(RibType::Connected, first, 0);
        bgp.event_upkeep();

        let (_far, _, _) = session_comes_up(&mut bgp).await;
        assert!(neighbor(&bgp).adj_out.v4.is_watched());
        assert_eq!(said(&conn.expect().await), "up 65002");
        let synced = monitorings(&mut conn, 1).await;
        assert_eq!(synced[0].peer.peer_type, PeerType::GlobalInstance);
        assert_eq!(synced[0].peer.address, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(synced[0].peer.bgp_id, Ipv4Addr::new(2, 2, 2, 2));
        assert!(synced[0].peer.flags.adj_rib_out());
        assert!(synced[0].peer.flags.post_policy());
        assert!(synced[0].peer.time().is_some());
        let synced = said(&BmpMessage::RouteMonitoring(synced[0].clone()));
        assert_eq!(synced, "65002/out +10.8.0.0/16 path=65001");

        let second: Ipv4Net = "10.9.0.0/16".parse().unwrap();
        bgp.route_redist_inject(RibType::Connected, second, 0);
        bgp.event_upkeep();
        assert_eq!(
            read(&mut conn, 1).await,
            ["65002/out +10.9.0.0/16 path=65001"]
        );

        bgp.route_redist_withdraw(RibType::Connected, first);
        bgp.event_upkeep();
        assert_eq!(read(&mut conn, 1).await, ["65002/out -10.8.0.0/16"]);

        // The station is shown another view too: the session starts
        // over, and its dump has what the neighbor holds now.
        view(&mut bgp, "ipv6", "adj-rib-out-post");
        bgp.apply_bmp_commit_diff();
        conn.rest().await;
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        dump(&mut bgp).await;
        assert_eq!(
            read(&mut conn, 2).await,
            ["65002/out +10.9.0.0/16 path=65001", "65002/out eor ipv4",]
        );
        assert_eq!(bgp.bmp.targets["c1"].adj_out_dump(), Some((false, 1)));
    }
}
