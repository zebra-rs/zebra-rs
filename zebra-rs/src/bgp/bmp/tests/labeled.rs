//! The labeled-unicast families on the wire (RFC 8277): a family of its
//! own next to unicast in each of the three RIBs, every route with its
//! label.

use bgp_packet::caps::ExtendedNextHopValue;
use bgp_packet::{Afi, BgpAttr, Label, OpenPacket, Safi};
use bmp_packet::Stat;
use ipnet::IpNet;

use crate::bgp::route::{BgpRib, BgpRibType, ORIGINATED_PEER};

use super::super::config::BmpView;
use super::super::event::PeerFamilies;
use super::super::stats;
use super::adj_rib_in::{attr, opened, read, read_add_path, said, showing};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const LU4: BmpFamily = BmpFamily::LabelV4;
const LU6: BmpFamily = BmpFamily::LabelV6;
const PRE: BmpView = BmpView::PrePolicy;
const POST: BmpView = BmpView::PostPolicy;
const LOC: BmpView = BmpView::LocRib;
const OUT: BmpView = BmpView::OutPost;

/// A session that carries IPv4 unicast and both labeled families,
/// without path identifiers.
fn labeled() -> PeerFamilies {
    PeerFamilies::new(Some(false), None)
        .with(LU4, Some(false))
        .with(LU6, Some(false))
}

/// A path of `prefix` the neighbor `ident` sent with AS path `path`,
/// under `label` when the route is a labeled one.
fn row(ident: usize, prefix: IpNet, path: &str, label: Option<u32>) -> BgpRib {
    BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, ident as u8),
        BgpRibType::EBGP,
        0,
        0,
        &attr(ident, prefix, path),
        label.map(|label| Label::new(label, 0, true)),
        None,
        false,
    )
}

impl Router {
    /// The target `c1`, shown `views`, and the tables noting what that
    /// takes, as a commit leaves them (`Bgp::apply_bmp_commit_diff`).
    pub(super) fn shown(&mut self, station: &Station, views: &[(BmpFamily, BmpView)]) {
        self.add("c1", showing(station.port(), views));
        self.bmp.watch_ribs(&mut self.shard, &mut self.local_rib);
    }

    /// The neighbor sends the labeled route `prefix` under `label`: into
    /// its Adj-RIB-In, as the receive path puts it there.
    fn lu_receive(&mut self, ident: usize, prefix: &str, path: &str, label: u32) {
        let prefix: IpNet = prefix.parse().unwrap();
        let stored = row(ident, prefix, path, Some(label));
        match prefix {
            IpNet::V4(prefix) => self.shard.adj_in_add_v4lu(ident, prefix, &stored),
            IpNet::V6(prefix) => self.shard.adj_in_add_v6lu(ident, prefix, &stored),
        }
    }

    /// Inbound policy accepts the labeled route, leaving it the AS path
    /// `path`: it is a candidate, and selected when it is the only one.
    /// The router binds a label of its own to it, as one that passes the
    /// route on with itself as next hop does: no RIB a station is shown
    /// says that one.
    fn lu_accept(&mut self, ident: usize, prefix: &str, path: &str, label: u32) {
        let prefix: IpNet = prefix.parse().unwrap();
        let mut candidate = row(ident, prefix, path, Some(label));
        candidate.local_label = Some(24_000 + label);
        match prefix {
            IpNet::V4(prefix) => {
                self.shard.update_v4lu(prefix, candidate);
            }
            IpNet::V6(prefix) => {
                self.shard.update_v6lu(prefix, candidate);
            }
        }
    }

    /// The neighbor withdraws the labeled route.
    fn lu_withdraw(&mut self, ident: usize, prefix: &str) {
        match prefix.parse().unwrap() {
            IpNet::V4(prefix) => {
                self.shard.adj_in_remove_v4lu(ident, prefix, 0);
                self.shard.remove_v4lu(prefix, 0, ident);
                self.shard.select_best_path_v4lu(prefix);
            }
            IpNet::V6(prefix) => {
                self.shard.adj_in_remove_v6lu(ident, prefix, 0);
                self.shard.remove_v6lu(prefix, 0, ident);
                self.shard.select_best_path_v6lu(prefix);
            }
        }
    }

    /// The neighbor sends the unicast route `prefix`, and policy accepts
    /// it: the same prefix may be a route of both families.
    fn unicast(&mut self, ident: usize, prefix: &str, path: &str) {
        let prefix: IpNet = prefix.parse().unwrap();
        let stored = row(ident, prefix, path, None);
        let IpNet::V4(v4) = prefix else {
            panic!("an IPv4 prefix");
        };
        self.shard.adj_in_add_v4(ident, None, v4, &stored);
        self.shard.v4.update(v4, stored);
    }

    /// The router originates the labeled route `prefix`, as `network`
    /// under `afi-safi label-v4` does: no next hop, implicit null.
    fn lu_originate(&mut self, prefix: &str) {
        let rib = BgpRib::new(
            ORIGINATED_PEER,
            Ipv4Addr::UNSPECIFIED,
            BgpRibType::Originated,
            0,
            32768,
            &BgpAttr::new(),
            Some(Label::new(3, 0, true)),
            None,
            false,
        );
        self.shard.update_v4lu(prefix.parse().unwrap(), rib);
    }
}

/// RFC 7854 §3.3 for the labeled families: the session opens with what
/// each neighbor sent of them and what policy left of it, each family of
/// each RIB closed by its own End-of-RIB — for the neighbors whose
/// session carries the family. A unicast route of the same prefix is a
/// route of another family, which this target is not shown.
#[tokio::test]
async fn a_session_opens_with_the_labeled_routes_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, labeled());
    // Unicast alone: nothing of this neighbor is in the dump.
    router.neighbor(3, PeerFamilies::new(Some(false), None));
    router.shown(
        &station,
        &[(LU4, PRE), (LU4, POST), (LU6, PRE), (LU6, POST)],
    );
    router.lu_receive(2, "10.1.0.0/16", "65002", 100);
    // Policy changes this one.
    router.lu_accept(2, "10.1.0.0/16", "65002 65002", 100);
    // And denies this one: it is in the Adj-RIB-In and no candidate.
    router.lu_receive(2, "10.2.0.0/16", "65002", 101);
    router.lu_receive(2, "2001:db8:1::/48", "65002", 200);
    router.lu_accept(2, "2001:db8:1::/48", "65002", 200);
    router.unicast(2, "10.1.0.0/16", "65002 65009");
    router.unicast(3, "10.3.0.0/16", "65003");
    // The turn ends with no session: there is nobody to tell.
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 9).await,
        [
            "65002/pre +10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "65002/pre +10.2.0.0/16 label=101 via 192.0.2.2 path=65002",
            "65002/pre eor label-v4",
            "65002/pre +2001:db8:1::/48 label=200 via 2001:db8::2 path=65002",
            "65002/pre eor label-v6",
            "65002/post +10.1.0.0/16 label=100 via 192.0.2.2 path=65002 65002",
            "65002/post eor label-v4",
            "65002/post +2001:db8:1::/48 label=200 via 2001:db8::2 path=65002",
            "65002/post eor label-v6",
        ]
    );
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 5)));

    // Nothing else was sent: the next message is the next change.
    router.lu_withdraw(2, "10.2.0.0/16");
    router.upkeep();
    assert_eq!(read(&mut conn, 1).await, ["65002/pre -10.2.0.0/16 label"]);
}

/// After the dump each change to a neighbor's labeled routes is
/// reported, in both RIBs: a route that comes, one whose label alone
/// changes — a labeled route says its label, so that is a change — and
/// one that goes. A route sent again as it is says nothing, and neither
/// does a unicast route of the same prefix.
#[tokio::test]
async fn a_labeled_route_is_reported_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, labeled());
    router.shown(&station, &[(LU4, PRE), (LU4, POST)]);
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/pre eor label-v4", "65002/post eor label-v4"]
    );

    router.lu_receive(2, "10.1.0.0/16", "65002", 100);
    router.lu_accept(2, "10.1.0.0/16", "65002", 100);
    router.upkeep();
    let learned = [conn.expect().await, conn.expect().await];
    for message in &learned {
        let BmpMessage::RouteMonitoring(monitoring) = message else {
            panic!("a Route Monitoring message, not {message:?}");
        };
        // A change is stamped with when it happened.
        assert!(monitoring.peer.time().is_some());
    }
    assert_eq!(
        learned.iter().map(said).collect::<Vec<_>>(),
        [
            "65002/pre +10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "65002/post +10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
        ]
    );

    // The same again, and the prefix as a unicast route: nothing.
    router.lu_receive(2, "10.1.0.0/16", "65002", 100);
    router.lu_accept(2, "10.1.0.0/16", "65002", 100);
    router.unicast(2, "10.1.0.0/16", "65002");
    router.upkeep();
    // Another label for the same path.
    router.lu_receive(2, "10.1.0.0/16", "65002", 101);
    router.lu_accept(2, "10.1.0.0/16", "65002", 101);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre +10.1.0.0/16 label=101 via 192.0.2.2 path=65002",
            "65002/post +10.1.0.0/16 label=101 via 192.0.2.2 path=65002",
        ]
    );

    router.lu_withdraw(2, "10.1.0.0/16");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre -10.1.0.0/16 label",
            "65002/post -10.1.0.0/16 label",
        ]
    );
}

/// A target shown what policy left of the labeled families, and nothing
/// else, is told each change of it: nothing is noted of what the
/// neighbor sent, so the candidate paths the labeled tables noted are
/// all that says there is something to tell.
#[tokio::test]
async fn what_policy_left_of_a_labeled_family_is_told_by_itself() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, labeled());
    router.shown(&station, &[(LU4, POST), (LU6, POST)]);
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/post eor label-v4", "65002/post eor label-v6"]
    );

    router.lu_receive(2, "10.1.0.0/16", "65002", 100);
    router.lu_accept(2, "10.1.0.0/16", "65002", 100);
    router.lu_receive(2, "2001:db8:1::/48", "65002", 200);
    router.lu_accept(2, "2001:db8:1::/48", "65002", 200);
    assert!(router.shard.bmp_received.is_empty(), "nobody is shown it");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/post +10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "65002/post +2001:db8:1::/48 label=200 via 2001:db8::2 path=65002",
        ]
    );

    router.lu_withdraw(2, "2001:db8:1::/48");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/post -2001:db8:1::/48 label"]
    );
}

/// A neighbor that sends path identifiers (ADD-PATH, RFC 7911) sends
/// them for its labeled routes too, and is reported with them: the
/// identifier in front of the length, the label behind it, in both RIBs,
/// in the dump and after it. Each path of a prefix is a route of its
/// own, with its own label, and a withdrawal names the path it takes
/// back. A station reads all of it as the neighbor's OPENs say.
#[tokio::test]
async fn the_labeled_paths_of_an_add_path_neighbor_keep_their_identifiers() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, PeerFamilies::default().with(LU4, Some(true)));
    router.shown(&station, &[(LU4, PRE), (LU4, POST)]);
    let prefix: ipnet::Ipv4Net = "10.1.0.0/16".parse().unwrap();
    let path = |id: u32, label: u32| {
        let mut path = row(2, IpNet::V4(prefix), "65002", Some(label));
        path.remote_id = id;
        path
    };
    for (id, label) in [(0, 100), (7, 107)] {
        router.shard.adj_in_add_v4lu(2, prefix, &path(id, label));
        router.shard.update_v4lu(prefix, path(id, label));
    }
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read_add_path(&mut conn, 6).await,
        [
            "65002/pre +10.1.0.0/16#0 label=100 via 192.0.2.2 path=65002",
            "65002/pre +10.1.0.0/16#7 label=107 via 192.0.2.2 path=65002",
            "65002/pre eor label-v4",
            "65002/post +10.1.0.0/16#0 label=100 via 192.0.2.2 path=65002",
            "65002/post +10.1.0.0/16#7 label=107 via 192.0.2.2 path=65002",
            "65002/post eor label-v4",
        ]
    );

    router.shard.adj_in_add_v4lu(2, prefix, &path(9, 109));
    router.shard.update_v4lu(prefix, path(9, 109));
    router.upkeep();
    router.shard.adj_in_remove_v4lu(2, prefix, 7);
    router.shard.remove_v4lu(prefix, 7, 2);
    router.shard.select_best_path_v4lu(prefix);
    router.upkeep();
    assert_eq!(
        read_add_path(&mut conn, 4).await,
        [
            "65002/pre +10.1.0.0/16#9 label=109 via 192.0.2.2 path=65002",
            "65002/post +10.1.0.0/16#9 label=109 via 192.0.2.2 path=65002",
            "65002/pre -10.1.0.0/16#7 label",
            "65002/post -10.1.0.0/16#7 label",
        ]
    );
}

/// RFC 9069 for the labeled families: the Loc-RIB's OPEN names each
/// family monitored, and that the IPv4 ones may come with an IPv6 next
/// hop; the dump walks the families one after the other, each closed by
/// its End-of-RIB; a route says the label its path was learned with, and
/// one the router originates implicit null and no next hop.
#[tokio::test]
async fn the_loc_rib_of_a_labeled_family_is_announced_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(V4, LOC), (LU4, LOC), (LU6, LOC)]);
    router.unicast(2, "10.1.0.0/16", "65002 65009");
    router.lu_accept(2, "10.1.0.0/16", "65002", 100);
    router.lu_accept(2, "2001:db8:1::/48", "65002", 200);
    router.lu_originate("10.9.0.0/16");
    router.upkeep();

    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("the Loc-RIB's Peer Up");
    };
    assert_eq!(up.peer.peer_type, PeerType::LocRibInstance);
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    let families: Vec<(Afi, Safi)> = open
        .bgp_cap
        .mp
        .keys()
        .map(|family| (family.afi, family.safi))
        .collect();
    assert_eq!(
        families,
        [
            (Afi::Ip, Safi::Unicast),
            (Afi::Ip, Safi::MplsLabel),
            (Afi::Ip6, Safi::MplsLabel),
        ]
    );
    assert_eq!(
        open.bgp_cap.extended_nexthop.unwrap().values,
        [
            ExtendedNextHopValue::new(Afi::Ip, Safi::Unicast, Afi::Ip6),
            ExtendedNextHopValue::new(Afi::Ip, Safi::MplsLabel, Afi::Ip6),
        ]
    );

    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 7).await,
        [
            "loc +10.1.0.0/16 path=65002 65009",
            "loc eor ipv4",
            "loc +10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "loc +10.9.0.0/16 label=3 via 0.0.0.0 path=",
            "loc eor label-v4",
            "loc +2001:db8:1::/48 label=200 via 2001:db8::2 path=65002",
            "loc eor label-v6",
        ]
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 4);

    // The label of the selected path changes, and nothing else of it.
    router.lu_accept(2, "10.1.0.0/16", "65002", 150);
    router.upkeep();
    // Then the routes go, one of each labeled family; the unicast route
    // of the same prefix stays.
    router.lu_withdraw(2, "10.1.0.0/16");
    router.lu_withdraw(2, "2001:db8:1::/48");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "loc +10.1.0.0/16 label=150 via 192.0.2.2 path=65002",
            "loc -10.1.0.0/16 label",
            "loc -2001:db8:1::/48 label",
        ]
    );
    let prefix: ipnet::Ipv4Net = "10.1.0.0/16".parse().unwrap();
    assert!(router.shard.v4.1.get(&prefix).is_some());
}

/// A session is shown the labeled families it was configured for and no
/// other: with `label-v4` alone the Loc-RIB is announced with that one
/// family, and what changes in the others is not sent.
#[tokio::test]
async fn a_family_that_is_not_shown_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(LU4, LOC)]);
    // The tables of the other families note nothing.
    assert!(router.shard.v4lu.4.is_enabled());
    assert!(!router.shard.v6lu.4.is_enabled());
    assert!(!router.shard.v4.4.is_enabled());
    assert!(!router.shard.v4lu.5.is_recording());
    assert!(!router.shard.bmp_received.is_enabled(LU4));

    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("the Loc-RIB's Peer Up");
    };
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    assert_eq!(open.bgp_cap.mp.len(), 1);
    router.dump("c1").await;

    router.unicast(2, "10.1.0.0/16", "65002");
    router.lu_accept(2, "2001:db8:1::/48", "65002", 200);
    router.lu_accept(2, "10.2.0.0/16", "65002", 100);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "loc eor label-v4",
            "loc +10.2.0.0/16 label=100 via 192.0.2.2 path=65002",
        ]
    );
}

/// RFC 9069 §5.6: the Loc-RIB's report counts each family in its own
/// table. The same prefix as a unicast and as a labeled route is one of
/// each.
#[test]
fn the_loc_rib_is_counted_per_family() {
    let mut router = Router::new();
    router.unicast(2, "10.1.0.0/16", "65002");
    router.unicast(2, "10.2.0.0/16", "65002");
    router.lu_accept(2, "10.1.0.0/16", "65002", 100);
    router.lu_accept(2, "2001:db8:1::/48", "65002", 200);
    router.lu_accept(2, "2001:db8:2::/48", "65002", 201);
    router.lu_accept(2, "2001:db8:3::/48", "65002", 202);

    assert_eq!(
        stats::loc_rib(&router.shard, &[V4, LU4, LU6]),
        [
            Stat::LocRib(6),
            Stat::LocRibFamily {
                afi: 1,
                safi: 1,
                routes: 2
            },
            Stat::LocRibFamily {
                afi: 1,
                safi: 4,
                routes: 1
            },
            Stat::LocRibFamily {
                afi: 2,
                safi: 4,
                routes: 3
            },
        ]
    );
    assert_eq!(
        stats::loc_rib(&router.shard, &[LU6]),
        [
            Stat::LocRib(3),
            Stat::LocRibFamily {
                afi: 2,
                safi: 4,
                routes: 3
            },
        ]
    );
}

/// RFC 8671: what a neighbor is sent of the labeled families. The row
/// of its Adj-RIB-Out is the path as it goes out (`advertised_form`):
/// the label the router sends, and the next hop among the attributes.
#[tokio::test]
async fn what_a_neighbor_is_sent_of_labeled_unicast_is_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(LU4, OUT), (LU6, OUT)]);
    router.sent_neighbor(2, labeled());
    let sent = |prefix: &str, id: u32, path: &str, label: u32| {
        let mut sent = row(9, prefix.parse().unwrap(), path, Some(label));
        sent.local_id = id;
        sent
    };
    let p4 = "10.1.0.0/16".parse().unwrap();
    let p6 = "2001:db8:1::/48".parse().unwrap();
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out
        .v4lu
        .record_out(p4, sent("10.1.0.0/16", 1, "65001 65009", 24_100), false);
    adj_out
        .v6lu
        .record_out(p6, sent("2001:db8:1::/48", 2, "65001", 24_200), false);
    router.sent_upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/out +10.1.0.0/16 label=24100 via 192.0.2.9 path=65001 65009",
            "65002/out eor label-v4",
            "65002/out +2001:db8:1::/48 label=24200 via 2001:db8::9 path=65001",
            "65002/out eor label-v6",
        ]
    );

    // Another label for the same path is a change; the same row is
    // none; a withdrawal takes the route out.
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out
        .v4lu
        .record_out(p4, sent("10.1.0.0/16", 1, "65001 65009", 24_101), false);
    adj_out
        .v6lu
        .record_out(p6, sent("2001:db8:1::/48", 2, "65001", 24_200), false);
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/out +10.1.0.0/16 label=24101 via 192.0.2.9 path=65001 65009"]
    );
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.v4lu.remove(p4, 0);
    adj_out.v6lu.remove(p6, 0);
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/out -10.1.0.0/16 label",
            "65002/out -2001:db8:1::/48 label",
        ]
    );
}

mod instance {
    use std::str::FromStr;

    use bgp_packet::{
        AfiSafi, As4Path, BgpCap, CapMultiProtocol, Ipv4Nlri, Ipv6Nlri, Labelv4Nlri, Labelv6Nlri,
        MpReachAttr, MpUnreachAttr, Origin, UpdatePacket,
    };
    use bytes::BytesMut;
    use ipnet::{Ipv4Net, Ipv6Net};

    use crate::bgp::inst::Bgp;
    use crate::config::ConfigOp;

    use super::super::instance::{
        NEIGHBOR, close_with_notification, config, configure_neighbor, fresh_bgp, neighbor,
        run_until, session_comes_up_with, set, station_session, target_to,
    };
    use super::*;

    /// `afi-safi <family> <view>` of the target `c1`, staged.
    fn view(bgp: &mut Bgp, family: &str, view: &str) {
        set(bgp, "/router/bgp/bmp/target/afi-safi", &["c1", family]);
        let path = format!("/router/bgp/bmp/target/afi-safi/{view}");
        set(bgp, &path, &["c1", family]);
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

    fn nlri(prefix: &str, label: u32) -> Labelv4Nlri {
        Labelv4Nlri {
            label: Label::new(label, 0, true),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: prefix.parse().unwrap(),
            },
        }
    }

    /// An UPDATE as the neighbor sends it: one IPv4 labeled route under
    /// `label`, AS path 65002, next hop `nexthop`.
    fn update(prefix: &str, label: u32, nexthop: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            ..Default::default()
        });
        packet.mp_update = Some(MpReachAttr::Labelv4 {
            snpa: 0,
            nhop: nexthop.parse().unwrap(),
            updates: vec![nlri(prefix, label)],
        });
        packet.try_emit().unwrap()
    }

    fn withdraw(prefix: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Labelv4(vec![nlri(prefix, 0)]));
        packet.try_emit().unwrap()
    }

    /// The label the neighbor's Adj-RIB-In holds `prefix` under.
    fn received(bgp: &Bgp, prefix: &str) -> Option<u32> {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        let rows = bgp.shard.adj_in(neighbor(bgp).ident)?.v4lu.0.get(&prefix)?;
        rows.first()?.label.map(|label| label.label)
    }

    /// Whether the neighbor has a candidate path for `prefix`.
    fn accepted(bgp: &Bgp, prefix: &str) -> bool {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        !bgp.shard.v4lu.candidates(prefix).is_empty()
    }

    /// The neighbor, which is configured, is to carry both labeled
    /// families, and its OPEN offers them next to IPv4 unicast.
    async fn labeled_session(bgp: &mut Bgp) -> super::super::instance::Far {
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(bgp, enabled, &[NEIGHBOR, "label-v4", "true"]);
        set(bgp, enabled, &[NEIGHBOR, "label-v6", "true"]);
        let mut caps = BgpCap::default();
        for (afi, safi) in [
            (Afi::Ip, Safi::Unicast),
            (Afi::Ip, Safi::MplsLabel),
            (Afi::Ip6, Safi::MplsLabel),
        ] {
            let family = AfiSafi::new(afi, safi);
            caps.mp.insert(family, CapMultiProtocol::new(&afi, &safi));
        }
        let (far, _, _) = session_comes_up_with(bgp, caps).await;
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip, Safi::MplsLabel));
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip6, Safi::MplsLabel));
        far
    }

    fn nlri6(prefix: &str, label: u32) -> Labelv6Nlri {
        Labelv6Nlri {
            label: Label::new(label, 0, true),
            nlri: Ipv6Nlri {
                id: 0,
                prefix: prefix.parse().unwrap(),
            },
        }
    }

    /// Whether the neighbor has a candidate path for the IPv6 `prefix`.
    fn accepted6(bgp: &Bgp, prefix: &str) -> bool {
        let prefix: Ipv6Net = prefix.parse().unwrap();
        !bgp.shard.v6lu.candidates(prefix).is_empty()
    }

    /// The whole way for IPv6: a labeled route learned over an IPv4
    /// session comes with an IPv4-mapped next hop (RFC 4798) and is
    /// reported with it, in both RIBs, and so is its withdrawal. The
    /// dump of a session that opens later closes each labeled family
    /// the neighbor's session carries.
    #[tokio::test]
    async fn a_received_ipv6_labeled_route_is_reported_before_and_after_policy() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        for family in ["label-v4", "label-v6"] {
            view(&mut bgp, family, "adj-rib-in-pre");
            view(&mut bgp, family, "adj-rib-in-post");
        }
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        let mut far = labeled_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            ..Default::default()
        });
        packet.mp_update = Some(MpReachAttr::Labelv6 {
            snpa: 0,
            nhop: "::ffff:192.0.2.9".parse().unwrap(),
            updates: vec![nlri6("2001:db8:1::/48", 200)],
        });
        far.send(&packet.try_emit().unwrap()).await;
        run_until(&mut bgp, |bgp| accepted6(bgp, "2001:db8:1::/48")).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre +2001:db8:1::/48 label=200 via ::ffff:192.0.2.9 path=65002",
                "65002/post +2001:db8:1::/48 label=200 via ::ffff:192.0.2.9 path=65002",
            ]
        );

        // A station that comes now is given the route in both RIBs, and
        // an End-of-RIB for each labeled family in each.
        set(&mut bgp, "/router/bgp/bmp/target", &["c2"]);
        let port = station.port().to_string();
        set(
            &mut bgp,
            "/router/bgp/bmp/target/address",
            &["c2", "127.0.0.1"],
        );
        set(&mut bgp, "/router/bgp/bmp/target/port", &["c2", &port]);
        for family in ["label-v4", "label-v6"] {
            set(&mut bgp, "/router/bgp/bmp/target/afi-safi", &["c2", family]);
            for leaf in ["adj-rib-in-pre", "adj-rib-in-post"] {
                let path = format!("/router/bgp/bmp/target/afi-safi/{leaf}");
                set(&mut bgp, &path, &["c2", family]);
            }
        }
        bgp.apply_bmp_commit_diff();
        let mut late = station.accept().await;
        run_until(&mut bgp, |bgp| bgp.bmp.targets["c2"].is_up()).await;
        assert!(matches!(late.expect().await, BmpMessage::Initiation(_)));
        assert_eq!(said(&late.expect().await), "up 65002");
        let started = std::time::Instant::now();
        while bgp.bmp.targets["c2"].dump_running() {
            assert!(started.elapsed() < PATIENCE, "the dump does not end");
            timeout(PATIENCE, bgp.bmp.tick_rx.recv())
                .await
                .expect("the dump wakes the BGP task")
                .unwrap();
            bgp.bmp.dump_tick(&bgp.shard, bgp.shards.as_ref());
        }
        assert_eq!(
            read(&mut late, 6).await,
            [
                "65002/pre eor label-v4",
                "65002/pre +2001:db8:1::/48 label=200 via ::ffff:192.0.2.9 path=65002",
                "65002/pre eor label-v6",
                "65002/post eor label-v4",
                "65002/post +2001:db8:1::/48 label=200 via ::ffff:192.0.2.9 path=65002",
                "65002/post eor label-v6",
            ]
        );

        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Labelv6(vec![nlri6("2001:db8:1::/48", 0)]));
        far.send(&packet.try_emit().unwrap()).await;
        run_until(&mut bgp, |bgp| !accepted6(bgp, "2001:db8:1::/48")).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre -2001:db8:1::/48 label",
                "65002/post -2001:db8:1::/48 label",
            ]
        );
    }

    /// What follows the labeled families is switched on by the views
    /// that are configured, a family and a view at a time, under the
    /// names the families have under `router bgp afi-safi`.
    #[tokio::test]
    async fn the_tables_note_changes_only_while_a_target_is_shown_them() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        target_to(&mut bgp, &station);
        let noted = |bgp: &Bgp| {
            [
                bgp.shard.bmp_received.is_enabled(LU4),
                bgp.shard.bmp_received.is_enabled(LU6),
                bgp.shard.v4lu.5.is_recording(),
                bgp.shard.v6lu.5.is_recording(),
                bgp.shard.v4lu.4.is_enabled(),
                bgp.shard.v6lu.4.is_enabled(),
            ]
        };
        assert_eq!(noted(&bgp), [false; 6]);

        view(&mut bgp, "label-v4", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, false, false, false, false]);

        view(&mut bgp, "label-v6", "adj-rib-in-post");
        view(&mut bgp, "label-v6", "loc-rib");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, false, true, false, true]);
        let staged = &bgp.bmp.targets["c1"].config;
        assert_eq!(staged.families(PRE), [LU4]);
        assert_eq!(staged.families(POST), [LU6]);
        assert_eq!(staged.loc_rib_families(), [LU6]);
        // Unicast is another family: nothing of it is noted.
        assert!(!bgp.shard.bmp_received.is_enabled(V4));
        assert!(!bgp.shard.v6.4.is_enabled() && !bgp.shard.v6.5.is_recording());

        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target",
            &["c1"],
        );
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [false; 6]);
    }

    /// The whole way: a labeled route off a real connection is reported
    /// as received and as accepted with the label the neighbor gave it,
    /// and so are a new label for it and its withdrawal. The session's
    /// end is one Peer Down: the sweep of its labeled routes says
    /// nothing route by route.
    #[tokio::test]
    async fn a_received_labeled_route_is_reported_before_and_after_policy() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        // The router knows who it is: its Loc-RIB is announced.
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        view(&mut bgp, "label-v4", "adj-rib-in-pre");
        view(&mut bgp, "label-v4", "adj-rib-in-post");
        view(&mut bgp, "ipv4", "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001");
        dump(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "loc eor ipv4");

        let mut far = labeled_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        far.send(&update("10.1.0.0/16", 100, "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.1.0.0/16")).await;
        assert_eq!(received(&bgp, "10.1.0.0/16"), Some(100));
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre +10.1.0.0/16 label=100 via 192.0.2.9 path=65002",
                "65002/post +10.1.0.0/16 label=100 via 192.0.2.9 path=65002",
            ]
        );

        // The neighbor binds another label to the route.
        far.send(&update("10.1.0.0/16", 101, "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| received(bgp, "10.1.0.0/16") == Some(101)).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre +10.1.0.0/16 label=101 via 192.0.2.9 path=65002",
                "65002/post +10.1.0.0/16 label=101 via 192.0.2.9 path=65002",
            ]
        );

        far.send(&withdraw("10.1.0.0/16")).await;
        run_until(&mut bgp, |bgp| !accepted(bgp, "10.1.0.0/16")).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre -10.1.0.0/16 label",
                "65002/post -10.1.0.0/16 label",
            ]
        );

        // A route is held when the session ends.
        far.send(&update("10.2.0.0/16", 102, "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.2.0.0/16")).await;
        assert_eq!(read(&mut conn, 2).await.len(), 2);
        close_with_notification(&mut bgp);
        assert!(!accepted(&bgp, "10.2.0.0/16"));
        assert_eq!(received(&bgp, "10.2.0.0/16"), None);
        assert!(bgp.shard.bmp_received.is_empty(), "the sweep was noted");
        assert!(bgp.shard.v4lu.5.is_empty(), "the sweep was noted");
        bgp.event_upkeep();
        assert!(bgp.shard.v4lu.5.is_recording());

        // Something the Loc-RIB has to say, to see the end of what the
        // session's end said.
        set(
            &mut bgp,
            "/router/bgp/afi-safi/network",
            &["ipv4", "10.5.0.0/16"],
        );
        bgp.event_upkeep();
        assert_eq!(
            read(&mut conn, 2).await,
            ["down 65002", "loc +10.5.0.0/16 path="]
        );
    }

    /// `network` under `afi-safi label-v4` is a route of the labeled
    /// Loc-RIB: reported under implicit null, without a next hop, when
    /// it comes, and withdrawn when the statement goes.
    #[tokio::test]
    async fn a_labeled_network_is_reported_in_the_loc_rib() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        target_to(&mut bgp, &station);
        view(&mut bgp, "label-v4", "loc-rib");
        bgp.apply_bmp_commit_diff();
        let network = "/router/bgp/afi-safi/network";
        set(&mut bgp, network, &["label-v4", "10.5.0.0/16"]);
        bgp.event_upkeep();

        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001");
        dump(&mut bgp).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "loc +10.5.0.0/16 label=3 via 0.0.0.0 path=",
                "loc eor label-v4",
            ]
        );

        set(&mut bgp, network, &["label-v4", "10.6.0.0/16"]);
        config(
            &mut bgp,
            ConfigOp::Delete,
            network,
            &["label-v4", "10.5.0.0/16"],
        );
        bgp.event_upkeep();
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "loc -10.5.0.0/16 label",
                "loc +10.6.0.0/16 label=3 via 0.0.0.0 path=",
            ]
        );
    }
}
