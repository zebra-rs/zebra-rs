//! MUP (draft-ietf-bess-mup-safi): the three views of its two families,
//! their dumps and their changes. IPv4 MUP and IPv6 MUP share the tables
//! — one per distinguisher, the BGP task's own and the neighbors' — and
//! a station is shown each as a RIB of its own; a session's route says
//! its tunnel beside its key.

use std::str::FromStr;

use bgp_packet::{
    Afi, As4Path, BgpAttr, BgpNexthop, MupPrefix, MupSt1Fields, OpenPacket, Origin,
    RouteDistinguisher, Safi,
};
use bmp_packet::Stat;

use crate::bgp::peer::Peer;
use crate::bgp::route::{BgpRib, BgpRibType, ORIGINATED_PEER};

use super::super::config::{BmpView, BmpViews};
use super::super::event::PeerFamilies;
use super::super::loc_rib::DUMP_CHUNK;
use super::super::mup::family as family_of;
use super::super::stats;
use super::adj_rib_in::{opened, read, read_add_path, said};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const MUP4: BmpFamily = BmpFamily::MupV4;
const MUP6: BmpFamily = BmpFamily::MupV6;
const PRE: BmpView = BmpView::PrePolicy;
const POST: BmpView = BmpView::PostPolicy;
const LOC: BmpView = BmpView::LocRib;
const OUT: BmpView = BmpView::OutPost;

/// The two distinguishers most routes here are under.
const RED: &str = "65000:1";
const BLUE: &str = "65000:2";

fn rd(text: &str) -> RouteDistinguisher {
    text.parse().unwrap()
}

/// The Interwork Segment Discovery route of `prefix`.
fn isd(prefix: &str) -> MupPrefix {
    MupPrefix::Isd {
        prefix: prefix.parse().unwrap(),
    }
}

/// The Direct Segment Discovery route of the segment at `address`.
fn dsd(address: &str) -> MupPrefix {
    MupPrefix::Dsd {
        address: address.parse().unwrap(),
    }
}

/// The Type 1 Session Transformed route of the UE `prefix`.
fn st1(prefix: &str) -> MupPrefix {
    MupPrefix::T1st {
        prefix: prefix.parse().unwrap(),
    }
}

/// The Type 2 Session Transformed route of the tunnel `teid` at
/// `endpoint`.
fn st2(endpoint: &str, teid: u32) -> MupPrefix {
    MupPrefix::T2st {
        endpoint: endpoint.parse().unwrap(),
        teid,
    }
}

/// What a session says beside its key: the tunnel `teid` to the gNB at
/// 192.0.2.9, with the QFI 9.
fn tunnel(teid: u32) -> MupSt1Fields {
    MupSt1Fields {
        teid,
        qfi: 9,
        endpoint: "192.0.2.9".parse().unwrap(),
        source: None,
    }
}

/// A path of a MUP route from `ident` under the path identifier `id`,
/// with AS path `path`, by way of `via` — as the receive path makes the
/// row: the next hop is in the attributes, an IPv4 or an IPv6 one, and
/// what a session says beside its key is on the row ([`with_tunnel`]).
fn row_via(ident: usize, id: u32, path: &str, via: &str) -> BgpRib {
    let nexthop = match via.parse().unwrap() {
        IpAddr::V4(via) => BgpNexthop::Ipv4(via),
        IpAddr::V6(via) => BgpNexthop::Ipv6(via),
    };
    let attr = BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(path).unwrap()),
        nexthop: Some(nexthop),
        ..Default::default()
    };
    BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, ident as u8),
        BgpRibType::EBGP,
        id,
        0,
        &attr,
        None,
        None,
        false,
    )
}

/// [`row_via`] the neighbor itself, at 192.0.2.`ident`.
fn row(ident: usize, id: u32, path: &str) -> BgpRib {
    row_via(ident, id, path, &format!("192.0.2.{ident}"))
}

/// The same path of a session whose tunnel is `teid`.
fn with_tunnel(mut row: BgpRib, teid: u32) -> BgpRib {
    row.mup_st1 = Some(tunnel(teid));
    row
}

impl Router {
    /// The session of the neighbor `ident` is Established and carries
    /// `families` — MUP's, or those of another family whose tables the
    /// BGP task holds — each with path identifiers or without. The
    /// neighbor is one the BGP task has: its Adj-RIB-In is on it.
    pub(super) fn held_neighbor(&mut self, ident: usize, families: &[(BmpFamily, bool)]) {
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
        assert!(self.peers.get_by_idx(ident).is_some());
        let mut carried = PeerFamilies::default();
        for (family, add_path) in families {
            carried = carried.with(*family, Some(*add_path));
        }
        self.neighbor(ident, carried);
    }

    /// The neighbor sends `row` for the route `prefix` under `in_rd`:
    /// into its Adj-RIB-In, as the receive path puts it there
    /// (`route_mup_update`).
    fn mup_receive(&mut self, ident: usize, in_rd: &str, prefix: &MupPrefix, row: &BgpRib) {
        let rd = rd(in_rd);
        let peer = self.peers.get_mut_by_idx(ident).unwrap();
        let old = peer.adj_in.add_mup(rd, prefix.clone(), row.clone());
        self.shard
            .bmp_received
            .added_mup(ident, &rd, prefix, old.as_ref(), row);
    }

    /// `row` is a candidate path of the route, and selected when it is
    /// the best there is: the receive path took it, or the router
    /// originates it.
    fn mup_accept(&mut self, in_rd: &str, prefix: &MupPrefix, row: BgpRib) {
        let rd = rd(in_rd);
        self.local_rib.update_mup(rd, prefix.clone(), row);
        self.local_rib.select_best_path_mup(&rd, prefix);
    }

    /// Both: the route is received and taken as it came.
    fn mup_learn(&mut self, in_rd: &str, prefix: &MupPrefix, row: BgpRib) {
        self.mup_receive(row.ident, in_rd, prefix, &row);
        self.mup_accept(in_rd, prefix, row);
    }

    /// The neighbor withdraws the path `id` of the route
    /// (`route_mup_withdraw`).
    fn mup_withdraw(&mut self, ident: usize, in_rd: &str, prefix: &MupPrefix, id: u32) {
        let rd = rd(in_rd);
        let peer = self.peers.get_mut_by_idx(ident).unwrap();
        if peer.adj_in.remove_mup(rd, prefix, id).is_some() {
            self.shard.bmp_received.removed_mup(ident, &rd, prefix, id);
        }
        self.local_rib.remove_mup(rd, prefix, id, ident);
        self.local_rib.select_best_path_mup(&rd, prefix);
    }

    /// What the tables note of the MUP family `family`: what a neighbor
    /// sends, the candidate paths that change, the selected ones that
    /// do.
    fn mup_noted(&mut self, family: BmpFamily) -> [bool; 3] {
        let journal = self.local_rib.bmp_mup.of(family);
        [
            self.shard.bmp_received.is_enabled(family),
            journal.candidates.is_recording(),
            journal.selected.is_enabled(),
        ]
    }
}

/// RFC 7854 §3.3 for MUP: the session opens with what each neighbor sent
/// of each of the two families and what was left of it, each closed by
/// the End-of-RIB of its family — for the neighbors whose session
/// carries that family. The two share the tables: a route is in the RIB
/// of the family its key's address is of, in the UPDATE of that address
/// family, and no route is in both. The routes of a family are those of
/// every distinguisher, one distinguisher after the other and in each
/// the route types in the order the tables have them.
#[tokio::test]
async fn a_session_opens_with_the_mup_routes_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, false), (MUP6, false)]);
    // IPv4 MUP alone: nothing of IPv6 MUP is said of this neighbor.
    router.held_neighbor(3, &[(MUP4, false)]);
    // Unicast alone: nothing of this neighbor is in the dump.
    router.neighbor(4, PeerFamilies::new(Some(false), None));
    router.shown(
        &station,
        &[(MUP4, PRE), (MUP4, POST), (MUP6, PRE), (MUP6, POST)],
    );
    // The later distinguisher first: the dump goes by distinguisher.
    router.mup_learn(BLUE, &isd("10.0.2.0/24"), row(2, 0, "65002"));
    router.mup_learn(RED, &isd("2001:db8:1::/48"), row(2, 0, "65002"));
    router.mup_learn(RED, &isd("10.0.1.0/24"), row(2, 0, "65002"));
    router.mup_learn(RED, &dsd("2001:db8::7"), row(2, 0, "65002"));
    router.mup_learn(RED, &dsd("192.0.2.7"), row(2, 0, "65002"));
    router.mup_learn(
        RED,
        &st1("10.9.0.1/32"),
        with_tunnel(row(2, 0, "65002"), 1000),
    );
    router.mup_learn(RED, &st2("192.0.2.8", 2000), row(2, 0, "65002"));
    // This one is in the Adj-RIB-In and no candidate.
    router.mup_receive(2, BLUE, &dsd("192.0.2.7"), &row(2, 0, "65002"));
    router.mup_learn(RED, &isd("10.0.1.0/24"), row(3, 0, "65003"));
    // A unicast route is a route of another family.
    router.learn(2, "10.1.0.0/16", "65002 65009");
    // The turn ends with no session: there is nobody to tell.
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003, 65004]).await;
    router.dump("c1").await;
    let via = "via 192.0.2.2 path=65002";
    let mut all: Vec<String> = [
        "+[DSD][65000:1][192.0.2.7] afi=1",
        "+[ISD][65000:1][10.0.1.0/24] afi=1",
        "+[ST1][65000:1][ue=10.9.0.1/32][teid=1000][qfi=9][ep=192.0.2.9] afi=1",
        "+[ST2][65000:1][ep=192.0.2.8][teid=2000] afi=1",
        "+[DSD][65000:2][192.0.2.7] afi=1",
        "+[ISD][65000:2][10.0.2.0/24] afi=1",
    ]
    .iter()
    .map(|route| format!("65002/pre {route} {via}"))
    .collect();
    all.push("65002/pre eor mup afi=1".to_string());
    all.extend(
        [
            "+[DSD][65000:1][2001:db8::7] afi=2",
            "+[ISD][65000:1][2001:db8:1::/48] afi=2",
        ]
        .iter()
        .map(|route| format!("65002/pre {route} {via}")),
    );
    all.push("65002/pre eor mup afi=2".to_string());
    all.push("65003/pre +[ISD][65000:1][10.0.1.0/24] afi=1 via 192.0.2.3 path=65003".to_string());
    all.push("65003/pre eor mup afi=1".to_string());
    // What was left of it: every candidate path of a family, whoever it
    // is from, then the End-of-RIB of each neighbor that carries it.
    all.extend(
        [
            "65002/post +[DSD][65000:1][192.0.2.7] afi=1 via 192.0.2.2 path=65002",
            "65002/post +[ISD][65000:1][10.0.1.0/24] afi=1 via 192.0.2.2 path=65002",
            "65003/post +[ISD][65000:1][10.0.1.0/24] afi=1 via 192.0.2.3 path=65003",
            "65002/post +[ST1][65000:1][ue=10.9.0.1/32][teid=1000][qfi=9][ep=192.0.2.9] afi=1 \
             via 192.0.2.2 path=65002",
            "65002/post +[ST2][65000:1][ep=192.0.2.8][teid=2000] afi=1 via 192.0.2.2 path=65002",
            "65002/post +[ISD][65000:2][10.0.2.0/24] afi=1 via 192.0.2.2 path=65002",
            "65002/post eor mup afi=1",
            "65003/post eor mup afi=1",
            "65002/post +[DSD][65000:1][2001:db8::7] afi=2 via 192.0.2.2 path=65002",
            "65002/post +[ISD][65000:1][2001:db8:1::/48] afi=2 via 192.0.2.2 path=65002",
            "65002/post eor mup afi=2",
        ]
        .map(String::from),
    );
    assert_eq!(read(&mut conn, all.len()).await, all);
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 17)));

    // Nothing else was sent: the next message is the next change.
    router.mup_withdraw(2, BLUE, &dsd("192.0.2.7"), 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/pre -[DSD][65000:2][192.0.2.7] afi=1"]
    );
}

/// After the dump each change to a neighbor's MUP routes is reported, in
/// both RIBs of the family the route is of. A session's route is another
/// when its tunnel is another — which is no part of its key — as much as
/// when its attributes are; a route that is sent again as it is, is not
/// reported. A withdrawal names the route by its key, with zero where a
/// session said its tunnel.
#[tokio::test]
async fn what_a_neighbor_sends_of_mup_is_reported_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, false), (MUP6, false)]);
    router.shown(
        &station,
        &[(MUP4, PRE), (MUP4, POST), (MUP6, PRE), (MUP6, POST)],
    );
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre eor mup afi=1",
            "65002/pre eor mup afi=2",
            "65002/post eor mup afi=1",
            "65002/post eor mup afi=2",
        ]
    );
    let both = |what: &str| [format!("65002/pre {what}"), format!("65002/post {what}")];
    let via = "via 192.0.2.2 path=65002";

    let ue = st1("10.9.0.1/32");
    router.mup_learn(RED, &ue, with_tunnel(row(2, 0, "65002"), 1000));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!(
            "+[ST1][65000:1][ue=10.9.0.1/32][teid=1000][qfi=9][ep=192.0.2.9] afi=1 {via}"
        ))
    );

    // The same route again: nothing. Then the session moves to another
    // tunnel, and nothing else of the route is another.
    router.mup_learn(RED, &ue, with_tunnel(row(2, 0, "65002"), 1000));
    router.upkeep();
    router.mup_learn(RED, &ue, with_tunnel(row(2, 0, "65002"), 1001));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!(
            "+[ST1][65000:1][ue=10.9.0.1/32][teid=1001][qfi=9][ep=192.0.2.9] afi=1 {via}"
        ))
    );

    // Its attributes are others.
    router.mup_learn(RED, &ue, with_tunnel(row(2, 0, "65002 65009"), 1001));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(
            "+[ST1][65000:1][ue=10.9.0.1/32][teid=1001][qfi=9][ep=192.0.2.9] afi=1 \
             via 192.0.2.2 path=65002 65009"
        )
    );

    // Twice in a turn: before policy each is told as it came, what was
    // left of it once, as it is at the end.
    router.mup_learn(RED, &ue, with_tunnel(row(2, 0, "65002"), 1002));
    router.mup_learn(RED, &ue, with_tunnel(row(2, 0, "65002"), 1003));
    router.upkeep();
    let moved = |teid: u32| {
        format!("+[ST1][65000:1][ue=10.9.0.1/32][teid={teid}][qfi=9][ep=192.0.2.9] afi=1 {via}")
    };
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre {}", moved(1002)),
            format!("65002/pre {}", moved(1003)),
            format!("65002/post {}", moved(1003)),
        ]
    );

    // A route of the other family, by way of an IPv6 next hop; and an
    // IPv4 MUP route by way of one, as over SRv6.
    router.mup_learn(
        BLUE,
        &isd("2001:db8:1::/48"),
        row_via(2, 0, "65002", "2001:db8::2"),
    );
    router.upkeep();
    router.mup_learn(
        BLUE,
        &dsd("192.0.2.7"),
        row_via(2, 0, "65002", "2001:db8::2"),
    );
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            both("+[ISD][65000:2][2001:db8:1::/48] afi=2 via 2001:db8::2 path=65002"),
            both("+[DSD][65000:2][192.0.2.7] afi=1 via 2001:db8::2 path=65002"),
        ]
        .concat()
    );

    // The withdrawals: before policy in the order they happened, then
    // what was left of each.
    router.mup_withdraw(2, RED, &ue, 0);
    router.mup_withdraw(2, BLUE, &isd("2001:db8:1::/48"), 0);
    // One of a route that is not there says nothing.
    router.mup_withdraw(2, BLUE, &isd("2001:db8:9::/48"), 0);
    router.upkeep();
    let session = "-[ST1][65000:1][ue=10.9.0.1/32][teid=0][qfi=0][ep=0.0.0.0] afi=1";
    let segment = "-[ISD][65000:2][2001:db8:1::/48] afi=2";
    assert_eq!(
        read(&mut conn, 4).await,
        [
            format!("65002/pre {session}"),
            format!("65002/pre {segment}"),
            format!("65002/post {session}"),
            format!("65002/post {segment}"),
        ]
    );
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_mup.is_empty());
}

/// A neighbor that sends path identifiers for a MUP family has each of
/// its paths reported under its own, zero included, in front of the
/// route; one that does not has none. The two families are told apart:
/// a neighbor may send identifiers in one and not in the other.
#[tokio::test]
async fn the_mup_paths_of_a_neighbor_that_sends_path_identifiers_are_told_apart() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, true), (MUP6, false)]);
    router.shown(&station, &[(MUP4, PRE), (MUP4, POST), (MUP6, PRE)]);
    let segment = isd("10.0.1.0/24");
    router.mup_learn(RED, &segment, row(2, 0, "65002"));
    router.mup_learn(RED, &segment, row(2, 7, "65002 65007"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read_add_path(&mut conn, 2).await,
        [
            "65002/pre +[ISD][65000:1][10.0.1.0/24]#0 afi=1 via 192.0.2.2 path=65002",
            "65002/pre +[ISD][65000:1][10.0.1.0/24]#7 afi=1 via 192.0.2.2 path=65002 65007",
        ]
    );
    // IPv6 MUP has no identifiers on this session.
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/pre eor mup afi=1", "65002/pre eor mup afi=2"]
    );
    assert_eq!(
        read_add_path(&mut conn, 2).await,
        [
            "65002/post +[ISD][65000:1][10.0.1.0/24]#0 afi=1 via 192.0.2.2 path=65002",
            "65002/post +[ISD][65000:1][10.0.1.0/24]#7 afi=1 via 192.0.2.2 path=65002 65007",
        ]
    );
    assert_eq!(read(&mut conn, 1).await, ["65002/post eor mup afi=1"]);

    // One of the two paths goes: the other stays.
    router.mup_withdraw(2, RED, &segment, 7);
    router.upkeep();
    assert_eq!(
        read_add_path(&mut conn, 2).await,
        [
            "65002/pre -[ISD][65000:1][10.0.1.0/24]#7 afi=1",
            "65002/post -[ISD][65000:1][10.0.1.0/24]#7 afi=1",
        ]
    );
    // A route of the family without identifiers has none.
    router.mup_learn(RED, &isd("2001:db8:1::/48"), row(2, 0, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/pre +[ISD][65000:1][2001:db8:1::/48] afi=2 via 192.0.2.2 path=65002"]
    );
}

/// A change is of one path: that of the neighbor it is from, under the
/// path identifier it has. Two neighbors send the same route, neither
/// with identifiers — which is the same identifier, zero — and what one
/// of them changes is reported under that one, as its own path is.
#[tokio::test]
async fn a_mup_path_that_changes_is_reported_as_its_neighbors() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, false)]);
    router.held_neighbor(3, &[(MUP4, false)]);
    router.shown(&station, &[(MUP4, POST)]);
    let segment = isd("10.0.1.0/24");
    router.mup_learn(RED, &segment, row(2, 0, "65002"));
    router.mup_learn(RED, &segment, row(3, 0, "65003"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    let name = "[ISD][65000:1][10.0.1.0/24] afi=1";
    assert_eq!(
        read(&mut conn, 4).await,
        [
            format!("65002/post +{name} via 192.0.2.2 path=65002"),
            format!("65003/post +{name} via 192.0.2.3 path=65003"),
            "65002/post eor mup afi=1".to_string(),
            "65003/post eor mup afi=1".to_string(),
        ]
    );

    // The second neighbor's path is another now, and the first one's as
    // it was; then the first one's goes, and the second one's stays.
    router.mup_learn(RED, &segment, row(3, 0, "65003 65009"));
    router.upkeep();
    router.mup_withdraw(2, RED, &segment, 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("65003/post +{name} via 192.0.2.3 path=65003 65009"),
            format!("65002/post -{name}"),
        ]
    );
}

/// RFC 9069 for MUP: the Loc-RIB is announced with both families in its
/// OPEN, each is dumped with an End-of-RIB of its own, and followed. A
/// route the router originates is in it as one a neighbor sent is, and
/// one whose row has no next hop says the unspecified address of its
/// family; what is reported of a route is its selected path — a better
/// one that comes, the next one when that goes, and nothing of a
/// candidate that is not selected.
#[tokio::test]
async fn the_loc_rib_of_mup_is_announced_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(V4, LOC), (MUP4, LOC), (MUP6, LOC)]);
    router.learn(2, "10.1.0.0/16", "65002 65009");
    router.mup_accept(BLUE, &isd("10.0.2.0/24"), row(2, 0, "65002"));
    router.mup_accept(RED, &isd("10.0.1.0/24"), row(2, 0, "65002 65009"));
    router.mup_accept(
        RED,
        &st1("2001:db8:9::1/128"),
        with_tunnel(row_via(2, 0, "65002", "2001:db8::2"), 1000),
    );
    // The router's own segments: the one that goes over SRv6 by way of
    // its locator, the other with no next hop in its row.
    let mut own = row_via(ORIGINATED_PEER, 0, "", "2001:db8:f::");
    own.typ = BgpRibType::Originated;
    router.mup_accept(RED, &dsd("192.0.2.1"), own.clone());
    let mut bare = BgpAttr::clone(&own.attr);
    bare.nexthop = None;
    own.attr = std::sync::Arc::new(bare);
    router.mup_accept(RED, &dsd("192.0.2.5"), own.clone());
    router.mup_accept(RED, &dsd("2001:db8::5"), own);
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
            (Afi::Ip, Safi::Mup),
            (Afi::Ip6, Safi::Mup)
        ]
    );
    // An IPv4 MUP route may have an IPv6 next hop — the router's own
    // segments over SRv6 do — and the OPEN says so (RFC 8950).
    let over_ipv6: Vec<(Afi, Safi, Afi)> = open
        .bgp_cap
        .extended_nexthop
        .iter()
        .flat_map(|cap| &cap.values)
        .map(|value| (value.nlri_afi, value.nlri_safi, value.nexthop_afi))
        .collect();
    assert_eq!(
        over_ipv6,
        [
            (Afi::Ip, Safi::Unicast, Afi::Ip6),
            (Afi::Ip, Safi::Mup, Afi::Ip6)
        ]
    );

    router.dump("c1").await;
    let segment = "[ISD][65000:1][10.0.1.0/24] afi=1";
    assert_eq!(
        read(&mut conn, 10).await,
        [
            "loc +10.1.0.0/16 path=65002 65009".to_string(),
            "loc eor ipv4".to_string(),
            "loc +[DSD][65000:1][192.0.2.1] afi=1 via 2001:db8:f:: path=".to_string(),
            "loc +[DSD][65000:1][192.0.2.5] afi=1 via 0.0.0.0 path=".to_string(),
            format!("loc +{segment} via 192.0.2.2 path=65002 65009"),
            "loc +[ISD][65000:2][10.0.2.0/24] afi=1 via 192.0.2.2 path=65002".to_string(),
            "loc eor mup afi=1".to_string(),
            "loc +[DSD][65000:1][2001:db8::5] afi=2 via :: path=".to_string(),
            "loc +[ST1][65000:1][ue=2001:db8:9::1/128][teid=1000][qfi=9][ep=192.0.2.9] afi=2 \
             via 2001:db8::2 path=65002"
                .to_string(),
            "loc eor mup afi=2".to_string(),
        ]
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 7);

    // Another neighbor has a shorter path to the segment: it is
    // selected.
    let red = rd(RED);
    router.mup_accept(RED, &isd("10.0.1.0/24"), row(3, 0, "65003"));
    router.upkeep();
    // The path that is no longer selected changes: nothing to say.
    router.mup_accept(RED, &isd("10.0.1.0/24"), row(2, 0, "65002 65008"));
    router.upkeep();
    // It goes: the route is by way of the first neighbor again. Then
    // that one goes too, and the route with it; the route of the same
    // prefix under the other distinguisher stays.
    router.local_rib.remove_mup(red, &isd("10.0.1.0/24"), 0, 3);
    router
        .local_rib
        .select_best_path_mup(&red, &isd("10.0.1.0/24"));
    router.upkeep();
    router.local_rib.remove_mup(red, &isd("10.0.1.0/24"), 0, 2);
    router
        .local_rib
        .select_best_path_mup(&red, &isd("10.0.1.0/24"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("loc +{segment} via 192.0.2.3 path=65003"),
            format!("loc +{segment} via 192.0.2.2 path=65002 65008"),
            format!("loc -{segment}"),
        ]
    );
    assert!(
        router.local_rib.mup[&rd(BLUE)]
            .selected
            .contains_key(&isd("10.0.2.0/24"))
    );
    assert!(router.local_rib.bmp_mup.is_empty());

    // The session moves to another tunnel, twice in a turn: the route
    // is told once, as it is at the end.
    let ue = st1("2001:db8:9::1/128");
    for teid in [1001, 1002] {
        let moved = with_tunnel(row_via(2, 0, "65002", "2001:db8::2"), teid);
        router.mup_accept(RED, &ue, moved);
    }
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        [
            "loc +[ST1][65000:1][ue=2001:db8:9::1/128][teid=1002][qfi=9][ep=192.0.2.9] afi=2 \
             via 2001:db8::2 path=65002"
        ]
    );
    // And once: the next message is the next change, the session
    // ending — named by its key, with zero where its tunnel was.
    router.local_rib.remove_mup(red, &ue, 0, 2);
    router.local_rib.select_best_path_mup(&red, &ue);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["loc -[ST1][65000:1][ue=2001:db8:9::1/128][teid=0][qfi=0][ep=::] afi=2"]
    );
}

/// The two families are shown one by one: a target shown IPv4 MUP alone
/// is sent no IPv6 MUP route — not in the dump, where the walk passes
/// them by in the tables the two share, and not as they change — and no
/// End-of-RIB of the other family; and nothing of it is noted.
#[tokio::test]
async fn a_mup_family_that_is_not_shown_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, false), (MUP6, false)]);
    router.shown(&station, &[(MUP4, PRE), (MUP4, POST), (MUP4, LOC)]);
    assert_eq!(router.mup_noted(MUP4), [true; 3]);
    assert_eq!(router.mup_noted(MUP6), [false; 3]);
    router.mup_learn(RED, &dsd("2001:db8::7"), row(2, 0, "65002"));
    router.mup_learn(RED, &isd("10.0.1.0/24"), row(2, 0, "65002"));
    router.mup_learn(RED, &isd("2001:db8:1::/48"), row(2, 0, "65002"));
    router.mup_learn(BLUE, &isd("2001:db8:2::/48"), row(2, 0, "65002"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let segment = "+[ISD][65000:1][10.0.1.0/24] afi=1 via 192.0.2.2 path=65002";
    assert_eq!(
        read(&mut conn, 6).await,
        [
            format!("65002/pre {segment}"),
            "65002/pre eor mup afi=1".to_string(),
            format!("65002/post {segment}"),
            "65002/post eor mup afi=1".to_string(),
            format!("loc {segment}"),
            "loc eor mup afi=1".to_string(),
        ]
    );

    // A change of the other family, then one of this: the next message
    // is the latter.
    router.mup_learn(BLUE, &isd("2001:db8:3::/48"), row(2, 0, "65002"));
    router.mup_withdraw(2, RED, &dsd("2001:db8::7"), 0);
    router.upkeep();
    assert!(router.local_rib.bmp_mup.is_empty());
    router.mup_withdraw(2, RED, &isd("10.0.1.0/24"), 0);
    router.upkeep();
    let gone = "-[ISD][65000:1][10.0.1.0/24] afi=1";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre {gone}"),
            format!("65002/post {gone}"),
            format!("loc {gone}"),
        ]
    );
}

/// A dump is walked a chunk at a time, and a chunk ends where it ends:
/// in the middle of a distinguisher's table, at the end of one, among
/// routes of the other family. Every route of a family is sent once, in
/// the order of the tables, and none of the other — in each of the
/// three RIBs, which are three tables.
#[tokio::test]
async fn the_dump_of_mup_goes_on_through_the_tables_the_families_share() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, false), (MUP6, false)]);
    router.shown(
        &station,
        &[
            (MUP4, PRE),
            (MUP4, POST),
            (MUP4, LOC),
            (MUP6, PRE),
            (MUP6, POST),
            (MUP6, LOC),
        ],
    );
    // A chunk and a half of sessions of each family under one
    // distinguisher, the two families' routes one among the other, and
    // one route of each under another.
    let half = DUMP_CHUNK / 2;
    let ue4 = |n: usize| st1(&format!("10.9.{}.{}/32", n >> 8, n & 0xff));
    let ue6 = |n: usize| st1(&format!("2001:db8:9::{n:x}/128"));
    for n in 0..DUMP_CHUNK + half {
        router.mup_learn(RED, &ue4(n), with_tunnel(row(2, 0, "65002"), n as u32));
        router.mup_learn(RED, &ue6(n), with_tunnel(row(2, 0, "65002"), n as u32));
    }
    router.mup_learn(BLUE, &isd("10.0.2.0/24"), row(2, 0, "65002"));
    router.mup_learn(BLUE, &isd("2001:db8:2::/48"), row(2, 0, "65002"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let each = DUMP_CHUNK + half + 1;
    // The routes of a family as the tables have them.
    let of = |local_rib: &LocalRib, family: BmpFamily| -> Vec<String> {
        let afi = if family == MUP6 { 2 } else { 1 };
        local_rib
            .mup
            .iter()
            .flat_map(|(rd, table)| {
                table
                    .selected
                    .iter()
                    .map(move |(prefix, row)| (rd, prefix, row))
            })
            .filter(|(_, prefix, _)| family_of(prefix) == family)
            .map(|(rd, prefix, row)| {
                let name = crate::bgp::show::mup_prefix_display(rd, prefix, row.mup_st1.as_ref());
                format!("+{name} afi={afi} via 192.0.2.2 path=65002")
            })
            .collect()
    };
    for whose in ["65002/pre", "65002/post", "loc"] {
        for family in [MUP4, MUP6] {
            let afi = if family == MUP6 { 2 } else { 1 };
            let told = read(&mut conn, each + 1).await;
            let mut expected: Vec<String> = of(&router.local_rib, family)
                .into_iter()
                .map(|route| format!("{whose} {route}"))
                .collect();
            assert_eq!(expected.len(), each);
            expected.push(format!("{whose} eor mup afi={afi}"));
            assert_eq!(told, expected, "{whose} afi={afi}");
        }
    }
    let per_rib = 2 * each as u64;
    assert_eq!(
        router.target("c1").adj_in_dump(),
        Some((false, 2 * per_rib))
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, per_rib);
}

/// What changes while no session is fed is not kept to be told later:
/// the dump of the next session has the tables as they are, and the
/// changes that follow it are told once.
#[tokio::test]
async fn what_changes_in_mup_with_no_session_is_in_the_dump_and_not_told_twice() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, false), (MUP6, false)]);
    router.shown(
        &station,
        &[(MUP4, PRE), (MUP4, POST), (MUP4, LOC), (MUP6, LOC)],
    );
    router.mup_learn(RED, &isd("10.0.1.0/24"), row(2, 0, "65002"));
    router.mup_learn(RED, &isd("10.0.9.0/24"), row(2, 0, "65002"));
    router.mup_withdraw(2, RED, &isd("10.0.9.0/24"), 0);
    router.mup_learn(RED, &isd("2001:db8:1::/48"), row(2, 0, "65002"));
    router.upkeep();
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_mup.is_empty());

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let segment = "+[ISD][65000:1][10.0.1.0/24] afi=1 via 192.0.2.2 path=65002";
    assert_eq!(
        read(&mut conn, 8).await,
        [
            format!("65002/pre {segment}"),
            "65002/pre eor mup afi=1".to_string(),
            format!("65002/post {segment}"),
            "65002/post eor mup afi=1".to_string(),
            format!("loc {segment}"),
            "loc eor mup afi=1".to_string(),
            "loc +[ISD][65000:1][2001:db8:1::/48] afi=2 via 192.0.2.2 path=65002".to_string(),
            "loc eor mup afi=2".to_string(),
        ]
    );
    router.mup_learn(RED, &dsd("192.0.2.7"), row(2, 0, "65002"));
    router.upkeep();
    let direct = "+[DSD][65000:1][192.0.2.7] afi=1 via 192.0.2.2 path=65002";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre {direct}"),
            format!("65002/post {direct}"),
            format!("loc {direct}"),
        ]
    );
}

/// A route the router originates is a candidate path that is nobody's:
/// it is in the Loc-RIB and in no neighbor's RIB, in the dump — which
/// goes on past such routes to the neighbors' behind them — and as it
/// changes.
#[tokio::test]
async fn an_originated_mup_route_is_in_no_neighbors_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(MUP4, false)]);
    router.shown(&station, &[(MUP4, POST), (MUP4, LOC)]);
    let mut own = row_via(ORIGINATED_PEER, 0, "", "1.1.1.1");
    own.typ = BgpRibType::Originated;
    // More of the router's own than a chunk holds, in front of the one
    // route a neighbor sent.
    for n in 0..DUMP_CHUNK + 1 {
        let segment = isd(&format!("10.{}.{}.0/24", n >> 8, n & 0xff));
        router.mup_accept(RED, &segment, own.clone());
    }
    router.mup_learn(RED, &isd("172.16.0.0/24"), row(2, 0, "65002"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/post +[ISD][65000:1][172.16.0.0/24] afi=1 via 192.0.2.2 path=65002",
            "65002/post eor mup afi=1",
        ]
    );
    let told = read(&mut conn, DUMP_CHUNK + 3).await;
    assert!(told.iter().all(|line| line.starts_with("loc ")));
    assert_eq!(told.last().unwrap(), "loc eor mup afi=1");

    router.mup_accept(RED, &dsd("192.0.2.1"), own);
    router.upkeep();
    router.mup_learn(RED, &dsd("192.0.2.7"), row(2, 0, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "loc +[DSD][65000:1][192.0.2.1] afi=1 via 1.1.1.1 path=",
            "65002/post +[DSD][65000:1][192.0.2.7] afi=1 via 192.0.2.2 path=65002",
            "loc +[DSD][65000:1][192.0.2.7] afi=1 via 192.0.2.2 path=65002",
        ]
    );
}

/// A Statistics Report says how many routes each family has in the
/// Loc-RIB (RFC 9069 §5.6): each MUP family its own, out of the tables
/// they share.
#[test]
fn the_loc_rib_counts_each_mup_family() {
    let mut router = Router::new();
    router.mup_accept(RED, &isd("10.0.1.0/24"), row(2, 0, "65002"));
    router.mup_accept(RED, &isd("10.0.1.0/24"), row(3, 0, "65003 65009"));
    router.mup_accept(RED, &dsd("192.0.2.7"), row(2, 0, "65002"));
    router.mup_accept(BLUE, &isd("10.0.1.0/24"), row(2, 0, "65002"));
    router.mup_accept(BLUE, &isd("2001:db8:1::/48"), row(2, 0, "65002"));
    let ribs = Ribs::new(&router.shard, &router.local_rib, &router.peers);
    assert_eq!(
        stats::loc_rib(ribs, &[MUP4, MUP6]),
        [
            Stat::LocRib(4),
            Stat::LocRibFamily {
                afi: 1,
                safi: 85,
                routes: 3
            },
            Stat::LocRibFamily {
                afi: 2,
                safi: 85,
                routes: 1
            },
        ]
    );
    // One of the two alone.
    assert_eq!(
        stats::loc_rib(ribs, &[MUP6]),
        [
            Stat::LocRib(1),
            Stat::LocRibFamily {
                afi: 2,
                safi: 85,
                routes: 1
            },
        ]
    );
    // An instance that holds no such tables has none.
    assert_eq!(
        stats::loc_rib(&router.shard, &[MUP4]),
        [
            Stat::LocRib(0),
            Stat::LocRibFamily {
                afi: 1,
                safi: 85,
                routes: 0
            },
        ]
    );
}

/// RFC 8671: what a neighbor is sent of MUP. The two families share
/// the neighbor's tables, a route being of the family its key says, and
/// the row keeps the next hop the route goes out with among its
/// attributes (`mup_adj_out_attr`), under the identifier zero.
#[tokio::test]
async fn what_a_neighbor_is_sent_of_mup_is_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add(
        "c1",
        super::adj_rib_in::showing(station.port(), &[(MUP4, OUT), (MUP6, OUT)]),
    );
    // A second target is shown the IPv4 family alone.
    let other = Station::new().await;
    router.add(
        "c2",
        super::adj_rib_in::showing(other.port(), &[(MUP4, OUT)]),
    );
    router.sent_neighbor(
        2,
        PeerFamilies::default()
            .with(MUP4, Some(false))
            .with(MUP6, Some(false)),
    );
    let sent = |path: &str, via: &str| {
        let mut sent = row_via(9, 0, path, via);
        sent.local_id = 0;
        sent
    };
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.add_mup(
        rd(RED),
        isd("10.0.1.0/24"),
        sent("65001 65009", "192.0.2.1"),
    );
    adj_out.add_mup(
        rd(RED),
        isd("2001:db8:1::/64"),
        sent("65001", "2001:db8::1"),
    );
    adj_out.add_mup(
        rd(BLUE),
        st1("10.9.0.1/32"),
        with_tunnel(sent("65001", "192.0.2.1"), 77),
    );
    router.sent_upkeep();

    let mut conn = station.accept().await;
    let mut conn2 = other.accept().await;
    for _ in 0..2 {
        assert_eq!(router.notice().await, "up");
    }
    for conn in [&mut conn, &mut conn2] {
        assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
        assert_eq!(said(&conn.expect().await), "up 65002");
    }
    router.dump("c1").await;
    router.dump("c2").await;
    let v4 = [
        "65002/out +[ISD][65000:1][10.0.1.0/24] afi=1 via 192.0.2.1 path=65001 65009",
        "65002/out +[ST1][65000:2][ue=10.9.0.1/32][teid=77][qfi=9][ep=192.0.2.9] afi=1 via 192.0.2.1 path=65001",
        "65002/out eor mup afi=1",
    ];
    assert_eq!(read(&mut conn, 3).await, v4);
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/out +[ISD][65000:1][2001:db8:1::/64] afi=2 via 2001:db8::1 path=65001",
            "65002/out eor mup afi=2",
        ]
    );
    assert_eq!(read(&mut conn2, 3).await, v4);
    let peer = router.peers.get_by_idx(2).unwrap();
    assert_eq!(super::super::adj_rib_out::routes(peer, MUP4, false), 2);
    assert_eq!(super::super::adj_rib_out::routes(peer, MUP6, false), 1);

    // A session's tunnel changes, an IPv6 route goes and an IPv4 one:
    // each target is told what is of a family it is shown.
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.add_mup(
        rd(BLUE),
        st1("10.9.0.1/32"),
        with_tunnel(sent("65001", "192.0.2.1"), 78),
    );
    adj_out.remove_mup(rd(RED), &isd("2001:db8:1::/64"), 0);
    adj_out.remove_mup(rd(RED), &isd("10.0.1.0/24"), 0);
    router.sent_upkeep();
    let v4 = [
        "65002/out -[ISD][65000:1][10.0.1.0/24] afi=1",
        "65002/out +[ST1][65000:2][ue=10.9.0.1/32][teid=78][qfi=9][ep=192.0.2.9] afi=1 via 192.0.2.1 path=65001",
    ];
    assert_eq!(
        read(&mut conn, 3).await,
        [
            v4[0],
            "65002/out -[ISD][65000:1][2001:db8:1::/64] afi=2",
            v4[1],
        ]
    );
    assert_eq!(read(&mut conn2, 2).await, v4);
}

mod instance {
    use bgp_packet::{
        AfiSafi, BgpCap, CapMultiProtocol, MpReachAttr, MpUnreachAttr, MupRoute, UpdatePacket,
    };
    use bytes::BytesMut;

    use crate::bgp::inst::Bgp;
    use crate::config::ConfigOp;

    use super::super::instance::{
        NEIGHBOR, close_with_notification, config, configure_neighbor, fresh_bgp, neighbor,
        run_until, session_comes_up_with, set, station_session, target_to,
    };
    use super::*;

    /// `afi-safi mup <view>` of the target `c1`, staged.
    fn view(bgp: &mut Bgp, view: &str) {
        set(bgp, "/router/bgp/bmp/target/afi-safi", &["c1", "mup"]);
        let path = format!("/router/bgp/bmp/target/afi-safi/{view}");
        set(bgp, &path, &["c1", "mup"]);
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

    /// The route `prefix` under 65000:1 as the neighbor writes it: a
    /// session with the tunnel `teid`.
    fn route(prefix: &MupPrefix, teid: u32) -> MupRoute {
        prefix.to_route_with(rd(RED), Some(&tunnel(teid)))
    }

    /// An UPDATE as the neighbor sends it: one MUP route, in the
    /// address family its key is of, AS path 65002, next hop `nexthop`.
    fn update(route: MupRoute, nexthop: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            ..Default::default()
        });
        packet.mp_update = Some(MpReachAttr::Mup {
            afi: MupPrefix::from_route(&route).1.afi(),
            snpa: 0,
            nhop: nexthop.parse().unwrap(),
            updates: vec![route],
        });
        packet.try_emit().unwrap()
    }

    fn withdraw(route: MupRoute) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Mup {
            afi: MupPrefix::from_route(&route).1.afi(),
            withdraws: vec![route],
        });
        packet.try_emit().unwrap()
    }

    /// The path the neighbor's Adj-RIB-In holds for `prefix`.
    fn received<'a>(bgp: &'a Bgp, prefix: &MupPrefix) -> Option<&'a BgpRib> {
        let held = neighbor(bgp).adj_in.mup.get(&rd(RED))?;
        held.0.get(prefix)?.first()
    }

    /// Whether the neighbor has a candidate path for `prefix`.
    fn accepted(bgp: &Bgp, prefix: &MupPrefix) -> bool {
        let table = bgp.local_rib.mup.get(&rd(RED));
        table.is_some_and(|table| table.cands.get(prefix).is_some_and(|rows| !rows.is_empty()))
    }

    /// The neighbor, which is configured, is to carry MUP — the one
    /// name is both address families — and its OPEN offers both next to
    /// IPv4 unicast.
    async fn mup_session(bgp: &mut Bgp) -> super::super::instance::Far {
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(bgp, enabled, &[NEIGHBOR, "mup", "true"]);
        let mut caps = BgpCap::default();
        for (afi, safi) in [
            (Afi::Ip, Safi::Unicast),
            (Afi::Ip, Safi::Mup),
            (Afi::Ip6, Safi::Mup),
        ] {
            let family = AfiSafi::new(afi, safi);
            caps.mp.insert(family, CapMultiProtocol::new(&afi, &safi));
        }
        let (far, _, _) = session_comes_up_with(bgp, caps).await;
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip, Safi::Mup));
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip6, Safi::Mup));
        far
    }

    /// What follows MUP is switched on by the views that are
    /// configured, a view at a time, under the name the family has
    /// under `router bgp afi-safi` — `mup`, which is both address
    /// families there and here: a target is shown the two or neither,
    /// and `show bgp bmp` says the one name once.
    #[tokio::test]
    async fn the_mup_tables_note_changes_only_while_a_target_is_shown_them() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        // Who the router is: without it there is no Loc-RIB to follow.
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        target_to(&mut bgp, &station);
        let noted = |bgp: &mut Bgp| {
            [MUP4, MUP6].map(|family| {
                let journal = bgp.local_rib.bmp_mup.of(family);
                [
                    bgp.shard.bmp_received.is_enabled(family),
                    journal.candidates.is_recording(),
                    journal.selected.is_enabled(),
                ]
            })
        };
        assert_eq!(noted(&mut bgp), [[false; 3]; 2]);

        view(&mut bgp, "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[true, false, false]; 2]);

        view(&mut bgp, "loc-rib");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[true, false, true]; 2]);

        view(&mut bgp, "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[true; 3]; 2]);
        let staged = &bgp.bmp.targets["c1"].config;
        assert_eq!(staged.families(PRE), [MUP4, MUP6]);
        assert_eq!(staged.families(POST), [MUP4, MUP6]);
        assert_eq!(staged.loc_rib_families(), [MUP4, MUP6]);
        let all = BmpViews {
            adj_rib_in_pre: true,
            adj_rib_in_post: true,
            loc_rib: true,
            ..Default::default()
        };
        assert_eq!(staged.monitored(), [(MUP4, all), (MUP6, all)]);
        assert_eq!(staged.monitored_names(), [("mup", all)]);
        // EVPN is another family, held the same way: nothing of it is
        // noted.
        assert!(!bgp.shard.bmp_received.is_enabled(BmpFamily::Evpn));
        assert!(!bgp.local_rib.bmp_evpn.selected.is_enabled());
        assert!(!bgp.local_rib.bmp_evpn.candidates.is_recording());

        // A view is taken away from both, and so is the family.
        let post = "/router/bgp/bmp/target/afi-safi/adj-rib-in-post";
        config(&mut bgp, ConfigOp::Delete, post, &["c1", "mup"]);
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[true, false, true]; 2]);
        let family = "/router/bgp/bmp/target/afi-safi";
        config(&mut bgp, ConfigOp::Delete, family, &["c1", "mup"]);
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[false; 3]; 2]);
        assert!(bgp.bmp.targets["c1"].config.monitored_names().is_empty());
    }

    /// The whole way: a MUP route off a real connection is reported as
    /// received, as what was left of it and as selected, in the RIBs of
    /// the family it is of, with its tunnel and by way of the next hop
    /// the neighbor gave it; so is a change of the tunnel and nothing
    /// else, and its withdrawal. A route sent again as it is says
    /// nothing. The session's end is one Peer Down: the sweep says
    /// nothing route by route of what the neighbor sent and of what was
    /// left of it, and the Loc-RIB says what it lost.
    #[tokio::test]
    async fn a_received_mup_route_is_reported_in_every_rib() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        view(&mut bgp, "adj-rib-in-pre");
        view(&mut bgp, "adj-rib-in-post");
        view(&mut bgp, "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001");
        dump(&mut bgp).await;
        assert_eq!(
            read(&mut conn, 2).await,
            ["loc eor mup afi=1", "loc eor mup afi=2"]
        );

        let mut far = mup_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        let all = |what: &str| {
            [
                format!("65002/pre {what}"),
                format!("65002/post {what}"),
                format!("loc {what}"),
            ]
        };

        let ue = st1("10.9.0.1/32");
        far.send(&update(route(&ue, 1000), "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &ue)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all(
                "+[ST1][65000:1][ue=10.9.0.1/32][teid=1000][qfi=9][ep=192.0.2.9] afi=1 \
                 via 192.0.2.9 path=65002"
            )
        );

        // The same route again, which says nothing; then the session
        // has another tunnel, and nothing else of the route is another.
        far.send(&update(route(&ue, 1000), "192.0.2.9")).await;
        far.send(&update(route(&ue, 1001), "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| {
            received(bgp, &ue).is_some_and(|row| row.mup_st1 == Some(tunnel(1001)))
        })
        .await;
        assert_eq!(
            read(&mut conn, 3).await,
            all(
                "+[ST1][65000:1][ue=10.9.0.1/32][teid=1001][qfi=9][ep=192.0.2.9] afi=1 \
                 via 192.0.2.9 path=65002"
            )
        );

        // A route of the other family, in the UPDATE of its address
        // family, by way of an IPv6 next hop.
        let segment = isd("2001:db8:1::/48");
        far.send(&update(route(&segment, 0), "2001:db8::9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &segment)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("+[ISD][65000:1][2001:db8:1::/48] afi=2 via 2001:db8::9 path=65002")
        );

        // draft-ietf-bess-mup-safi §3.1.4.1: a Type 2 route without a
        // TEID is not taken. It is in no table, and nothing is said of
        // it: the next message is the withdrawal that follows.
        far.send(&update(route(&st2("192.0.2.8", 0), 0), "192.0.2.9"))
            .await;
        far.send(&withdraw(route(&ue, 0))).await;
        run_until(&mut bgp, |bgp| !accepted(bgp, &ue)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("-[ST1][65000:1][ue=10.9.0.1/32][teid=0][qfi=0][ep=0.0.0.0] afi=1")
        );
        assert!(received(&bgp, &st2("192.0.2.8", 0)).is_none());
        // A withdrawal of what is not there says nothing: the next
        // message is the next route.
        far.send(&withdraw(route(&ue, 0))).await;

        // A route of each family is held, and selected, when the
        // session ends.
        let direct = dsd("192.0.2.7");
        far.send(&update(route(&direct, 0), "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &direct)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("+[DSD][65000:1][192.0.2.7] afi=1 via 192.0.2.9 path=65002")
        );
        close_with_notification(&mut bgp);
        assert!(!accepted(&bgp, &direct) && !accepted(&bgp, &segment));
        assert!(received(&bgp, &direct).is_none());
        assert!(bgp.shard.bmp_received.is_empty(), "the sweep was noted");
        for family in [MUP4, MUP6] {
            let journal = bgp.local_rib.bmp_mup.of(family);
            assert!(journal.candidates.is_empty(), "the sweep was noted");
            assert!(!journal.selected.is_empty(), "the Loc-RIB lost a route");
        }
        bgp.event_upkeep();
        for family in [MUP4, MUP6] {
            assert!(bgp.local_rib.bmp_mup.of(family).candidates.is_recording());
        }
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "down 65002",
                "loc -[DSD][65000:1][192.0.2.7] afi=1",
                "loc -[ISD][65000:1][2001:db8:1::/48] afi=2",
            ]
        );
    }

    /// The dump of a session that opens later has what the neighbor
    /// sent, what was left of it and what the router selected, of each
    /// family, as the loop's turn hands the tables to it; and the
    /// Statistics Reports count each family by itself.
    #[tokio::test]
    async fn a_session_that_opens_later_is_dumped_the_mup_tables() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        let mut far = mup_session(&mut bgp).await;
        let (ue, other, segment) = (
            st1("10.9.0.1/32"),
            st1("10.9.0.2/32"),
            isd("2001:db8:1::/48"),
        );
        far.send(&update(route(&ue, 1000), "192.0.2.9")).await;
        far.send(&update(route(&other, 1001), "192.0.2.9")).await;
        far.send(&update(route(&segment, 0), "2001:db8::9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &segment)).await;

        target_to(&mut bgp, &station);
        view(&mut bgp, "adj-rib-in-pre");
        view(&mut bgp, "adj-rib-in-post");
        view(&mut bgp, "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        dump(&mut bgp).await;
        let v4 = [
            "+[ST1][65000:1][ue=10.9.0.1/32][teid=1000][qfi=9][ep=192.0.2.9] afi=1 \
             via 192.0.2.9 path=65002",
            "+[ST1][65000:1][ue=10.9.0.2/32][teid=1001][qfi=9][ep=192.0.2.9] afi=1 \
             via 192.0.2.9 path=65002",
            "eor mup afi=1",
        ];
        let v6 = [
            "+[ISD][65000:1][2001:db8:1::/48] afi=2 via 2001:db8::9 path=65002",
            "eor mup afi=2",
        ];
        let mut expected = vec!["up 65001".to_string(), "up 65002".to_string()];
        for whose in ["65002/pre", "65002/post", "loc"] {
            for what in v4.iter().chain(&v6) {
                expected.push(format!("{whose} {what}"));
            }
        }
        let mut all = read(&mut conn, expected.len()).await;
        // The two Peer Ups come in the order the session took them.
        all[..2].sort();
        assert_eq!(all, expected);

        // A round of Statistics Reports comes due, and the loop takes
        // the notice: the neighbor's report counts each MUP family in
        // what it sent, the Loc-RIB's in what is selected.
        let (id, session) = (
            bgp.bmp.targets["c1"].id,
            bgp.bmp.targets["c1"].session().unwrap(),
        );
        bgp.process_msg(crate::bgp::inst::Message::Bmp(BmpNotice::StatsDue {
            target: "c1".to_string(),
            id,
            session,
        }));
        let mut of_mup = Vec::new();
        for _ in 0..2 {
            let BmpMessage::StatisticsReport(report) = conn.expect().await else {
                panic!("a Statistics Report");
            };
            of_mup.extend(report.stats.into_iter().filter(|stat| {
                matches!(
                    stat,
                    Stat::AdjRibInFamily { safi: 85, .. } | Stat::LocRibFamily { safi: 85, .. }
                )
            }));
        }
        let count = |afi, routes| (afi, 85u8, routes);
        let counted: Vec<(u16, u8, u64)> = of_mup
            .iter()
            .map(|stat| match stat {
                Stat::AdjRibInFamily { afi, safi, routes }
                | Stat::LocRibFamily { afi, safi, routes } => (*afi, *safi, *routes),
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(
            counted,
            [count(1, 2), count(2, 1), count(1, 2), count(2, 1)]
        );
        assert!(matches!(of_mup[0], Stat::AdjRibInFamily { .. }));
        assert!(matches!(of_mup[3], Stat::LocRibFamily { .. }));
    }
}
