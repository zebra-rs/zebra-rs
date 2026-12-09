//! Flow Specification (RFC 8955, RFC 8956): the three views of its two
//! families, their dumps and their changes. Each family is one table —
//! no distinguisher — in the order rules are applied in; a route is its
//! components and has no next hop; and the tables keep it under the
//! path identifier it came with, which a station is told in front of a
//! neighbor's path and not at all in the Loc-RIB.

use std::str::FromStr;

use bgp_packet::{
    Afi, As4Path, BgpAttr, FlowspecComponent, FlowspecNlri, FlowspecOp, FlowspecPrefix, OpenPacket,
    Origin, Safi,
};
use bmp_packet::Stat;
use ipnet::IpNet;

use crate::bgp::route::{BgpRib, BgpRibType};

use super::super::config::{BmpView, BmpViews};
use super::super::event::PeerFamilies;
use super::super::flowspec::family as family_of;
use super::super::loc_rib::DUMP_CHUNK;
use super::super::stats;
use super::adj_rib_in::{opened, read, read_add_path, said};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const FS4: BmpFamily = BmpFamily::FlowspecV4;
const FS6: BmpFamily = BmpFamily::FlowspecV6;
const PRE: BmpView = BmpView::PrePolicy;
const POST: BmpView = BmpView::PostPolicy;
const LOC: BmpView = BmpView::LocRib;
const OUT: BmpView = BmpView::OutPost;

/// The flow specification of the packets to `dst`, port `port` — of
/// IPv4 or of IPv6, as `dst` is — as a neighbor that sends no path
/// identifiers sends it, and as a station is told it.
fn flow(dst: &str, port: u64) -> FlowspecNlri {
    let (afi, prefix) = match dst.parse().unwrap() {
        IpNet::V4(net) => (Afi::Ip, FlowspecPrefix::V4(net)),
        IpNet::V6(net) => {
            let length = net.prefix_len();
            let octets = net.network().octets();
            let pattern = octets[..usize::from(length).div_ceil(8)].to_vec();
            let prefix = FlowspecPrefix::V6 {
                length,
                offset: 0,
                pattern,
            };
            (Afi::Ip6, prefix)
        }
    };
    FlowspecNlri::new(
        afi,
        vec![
            FlowspecComponent::DestinationPrefix(prefix),
            FlowspecComponent::DestinationPort(vec![FlowspecOp::numeric(
                false, false, false, true, port,
            )]),
        ],
    )
}

/// `flow` as the tables keep the path that came under the identifier
/// `id`.
fn under(flow: &FlowspecNlri, id: u32) -> FlowspecNlri {
    FlowspecNlri { id, ..flow.clone() }
}

/// A path of a flow specification from `ident` under the path
/// identifier `id`, with AS path `path` — as the receive path makes the
/// row (`route_flowspec_update`): it has no next hop.
fn row(ident: usize, id: u32, path: &str) -> BgpRib {
    let attr = BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(path).unwrap()),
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

impl Router {
    /// The neighbor `row` is from sends it for `flow`: into its
    /// Adj-RIB-In, under the row's path identifier, as the receive path
    /// puts it there (`route_flowspec_update`).
    fn flow_receive(&mut self, flow: &FlowspecNlri, row: &BgpRib) {
        let key = under(flow, row.remote_id);
        let peer = self.peers.get_mut_by_idx(row.ident).unwrap();
        let old = peer.adj_in.add_flowspec(key.afi, key.clone(), row.clone());
        self.shard
            .bmp_received
            .added_named(row.ident, family_of(key.afi), &key, old.as_ref(), row);
    }

    /// `row` is a candidate path of `flow`, and selected when it is the
    /// best there is.
    fn flow_accept(&mut self, flow: &FlowspecNlri, row: BgpRib) {
        let key = under(flow, row.remote_id);
        self.local_rib.update_flowspec(key.afi, key, row);
    }

    /// Both: there is no policy between the two.
    fn flow_learn(&mut self, flow: &FlowspecNlri, row: BgpRib) {
        self.flow_receive(flow, &row);
        self.flow_accept(flow, row);
    }

    /// The neighbor withdraws the path `id` of `flow`
    /// (`route_flowspec_withdraw`).
    fn flow_withdraw(&mut self, ident: usize, flow: &FlowspecNlri, id: u32) {
        let key = under(flow, id);
        let family = family_of(key.afi);
        let peer = self.peers.get_mut_by_idx(ident).unwrap();
        if peer.adj_in.remove_flowspec(key.afi, &key, id).is_some() {
            self.shard
                .bmp_received
                .removed_named(ident, family, &key, id);
        }
        self.local_rib.remove_flowspec(key.afi, &key, id, ident);
        self.local_rib.select_best_path_flowspec(key.afi, &key);
    }

    /// What the tables note of the family: what a neighbor sends, the
    /// candidate paths that change, the selected ones that do.
    fn flow_noted(&mut self, family: BmpFamily) -> [bool; 3] {
        let journal = self.local_rib.bmp_flowspec.of(family);
        [
            self.shard.bmp_received.is_enabled(family),
            journal.candidates.is_recording(),
            journal.selected.is_enabled(),
        ]
    }
}

/// RFC 7854 §3.3 for Flow Specification: the session opens with what
/// each neighbor sent of each of the two families and what was left of
/// it, each closed by the End-of-RIB of its family — for the neighbors
/// whose session carries that family. A route is in the UPDATE of its
/// address family, under SAFI 133, with no next hop; the routes of a
/// family come in the order the table has them, which is the order
/// rules are applied in (RFC 8955 §5.1): the longer destination prefix
/// first.
#[tokio::test]
async fn a_session_opens_with_the_flow_specifications_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(FS4, false), (FS6, false)]);
    // IPv4 alone: nothing of IPv6 is said of this neighbor.
    router.held_neighbor(3, &[(FS4, false)]);
    // Unicast alone: nothing of this neighbor is in the dump.
    router.neighbor(4, PeerFamilies::new(Some(false), None));
    router.shown(
        &station,
        &[(FS4, PRE), (FS4, POST), (FS6, PRE), (FS6, POST)],
    );
    // The one that is applied last first: the dump goes by the table.
    router.flow_learn(&flow("10.0.0.0/8", 80), row(2, 0, "65002"));
    router.flow_learn(&flow("10.9.1.0/24", 80), row(2, 0, "65002"));
    router.flow_learn(&flow("10.9.0.0/24", 443), row(2, 0, "65002"));
    router.flow_learn(&flow("10.9.0.0/24", 80), row(2, 0, "65002"));
    router.flow_learn(&flow("2001:db8:9::/64", 80), row(2, 0, "65002"));
    // This one is in the Adj-RIB-In and no candidate.
    router.flow_receive(&flow("10.9.2.0/24", 80), &row(2, 0, "65002"));
    router.flow_learn(&flow("10.9.0.0/24", 80), row(3, 0, "65003"));
    // A unicast route is a route of another family.
    router.learn(2, "10.1.0.0/16", "65002 65009");
    // The turn ends with no session: there is nobody to tell.
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003, 65004]).await;
    router.dump("c1").await;
    let mut all: Vec<String> = [
        "+dst 10.9.0.0/24,dport =80 afi=1",
        "+dst 10.9.0.0/24,dport =443 afi=1",
        "+dst 10.9.1.0/24,dport =80 afi=1",
        "+dst 10.9.2.0/24,dport =80 afi=1",
        "+dst 10.0.0.0/8,dport =80 afi=1",
    ]
    .iter()
    .map(|route| format!("65002/pre {route} path=65002"))
    .collect();
    all.extend(
        [
            "65002/pre eor flowspec afi=1",
            "65002/pre +dst 2001:db8:9::/64,dport =80 afi=2 path=65002",
            "65002/pre eor flowspec afi=2",
            "65003/pre +dst 10.9.0.0/24,dport =80 afi=1 path=65003",
            "65003/pre eor flowspec afi=1",
            // What was left of it: every candidate path of a family,
            // whoever it is from, then the End-of-RIB of each neighbor
            // that carries it.
            "65002/post +dst 10.9.0.0/24,dport =80 afi=1 path=65002",
            "65003/post +dst 10.9.0.0/24,dport =80 afi=1 path=65003",
            "65002/post +dst 10.9.0.0/24,dport =443 afi=1 path=65002",
            "65002/post +dst 10.9.1.0/24,dport =80 afi=1 path=65002",
            "65002/post +dst 10.0.0.0/8,dport =80 afi=1 path=65002",
            "65002/post eor flowspec afi=1",
            "65003/post eor flowspec afi=1",
            "65002/post +dst 2001:db8:9::/64,dport =80 afi=2 path=65002",
            "65002/post eor flowspec afi=2",
        ]
        .map(String::from),
    );
    assert_eq!(read(&mut conn, all.len()).await, all);
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 13)));

    // Nothing else was sent: the next message is the next change.
    router.flow_withdraw(2, &flow("10.9.2.0/24", 80), 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/pre -dst 10.9.2.0/24,dport =80 afi=1"]
    );
}

/// After the dump each change to a neighbor's flow specifications is
/// reported, in both RIBs of the family the route is of: one whose
/// attributes are others — where its action is — and its withdrawal,
/// which names it by its components. A route that is sent again as it
/// is, is not reported.
#[tokio::test]
async fn what_a_neighbor_sends_of_flowspec_is_reported_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(FS4, false), (FS6, false)]);
    router.shown(
        &station,
        &[(FS4, PRE), (FS4, POST), (FS6, PRE), (FS6, POST)],
    );
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre eor flowspec afi=1",
            "65002/pre eor flowspec afi=2",
            "65002/post eor flowspec afi=1",
            "65002/post eor flowspec afi=2",
        ]
    );
    let both = |what: &str| [format!("65002/pre {what}"), format!("65002/post {what}")];

    let web = flow("10.9.0.0/24", 80);
    router.flow_learn(&web, row(2, 0, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both("+dst 10.9.0.0/24,dport =80 afi=1 path=65002")
    );

    // The same route again: nothing. Then its attributes are others.
    router.flow_learn(&web, row(2, 0, "65002"));
    router.upkeep();
    router.flow_learn(&web, row(2, 0, "65002 65009"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both("+dst 10.9.0.0/24,dport =80 afi=1 path=65002 65009")
    );

    // Twice in a turn: before policy each is told as it came, what was
    // left of it once, as it is at the end.
    router.flow_learn(&web, row(2, 0, "65002 65008"));
    router.flow_learn(&web, row(2, 0, "65002 65007"));
    router.upkeep();
    let again = |path: &str| format!("+dst 10.9.0.0/24,dport =80 afi=1 path=65002 {path}");
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre {}", again("65008")),
            format!("65002/pre {}", again("65007")),
            format!("65002/post {}", again("65007")),
        ]
    );

    // A route of the other family.
    let web6 = flow("2001:db8:9::/64", 443);
    router.flow_learn(&web6, row(2, 0, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both("+dst 2001:db8:9::/64,dport =443 afi=2 path=65002")
    );

    // The withdrawals: before policy in the order they happened, then
    // what was left of each.
    router.flow_withdraw(2, &web6, 0);
    router.flow_withdraw(2, &web, 0);
    // One of a route that is not there says nothing.
    router.flow_withdraw(2, &flow("10.9.9.0/24", 80), 0);
    router.upkeep();
    let (gone, gone6) = (
        "-dst 10.9.0.0/24,dport =80 afi=1",
        "-dst 2001:db8:9::/64,dport =443 afi=2",
    );
    assert_eq!(
        read(&mut conn, 4).await,
        [
            format!("65002/pre {gone6}"),
            format!("65002/pre {gone}"),
            format!("65002/post {gone}"),
            format!("65002/post {gone6}"),
        ]
    );
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_flowspec.is_empty());
}

/// A neighbor that sends path identifiers for a family has each of its
/// paths reported under its own, zero included, in front of the flow
/// specification — once: the tables keep the identifier in the route's
/// key, and it is not said a second time. A neighbor that sends none
/// has none. The two families are told apart: a neighbor may send
/// identifiers in one and not in the other.
#[tokio::test]
async fn the_flow_specifications_of_a_neighbor_that_sends_path_identifiers_are_told_apart() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(FS4, true), (FS6, false)]);
    router.shown(&station, &[(FS4, PRE), (FS4, POST), (FS6, PRE)]);
    let web = flow("10.9.0.0/24", 80);
    router.flow_learn(&web, row(2, 0, "65002"));
    router.flow_learn(&web, row(2, 7, "65002 65007"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read_add_path(&mut conn, 2).await,
        [
            "65002/pre +dst 10.9.0.0/24,dport =80#0 afi=1 path=65002",
            "65002/pre +dst 10.9.0.0/24,dport =80#7 afi=1 path=65002 65007",
        ]
    );
    // IPv6 has no identifiers on this session.
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre eor flowspec afi=1",
            "65002/pre eor flowspec afi=2"
        ]
    );
    assert_eq!(
        read_add_path(&mut conn, 2).await,
        [
            "65002/post +dst 10.9.0.0/24,dport =80#0 afi=1 path=65002",
            "65002/post +dst 10.9.0.0/24,dport =80#7 afi=1 path=65002 65007",
        ]
    );
    assert_eq!(read(&mut conn, 1).await, ["65002/post eor flowspec afi=1"]);

    // One of the two paths changes, then goes: the other stays.
    router.flow_learn(&web, row(2, 7, "65002 65008"));
    router.upkeep();
    router.flow_withdraw(2, &web, 7);
    router.upkeep();
    assert_eq!(
        read_add_path(&mut conn, 4).await,
        [
            "65002/pre +dst 10.9.0.0/24,dport =80#7 afi=1 path=65002 65008",
            "65002/post +dst 10.9.0.0/24,dport =80#7 afi=1 path=65002 65008",
            "65002/pre -dst 10.9.0.0/24,dport =80#7 afi=1",
            "65002/post -dst 10.9.0.0/24,dport =80#7 afi=1",
        ]
    );
    let key = under(&web, 0);
    assert!(router.local_rib.flowspec_v4.selected.contains_key(&key));
    // A route of the family without identifiers has none.
    router.flow_learn(&flow("2001:db8:9::/64", 80), row(2, 0, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/pre +dst 2001:db8:9::/64,dport =80 afi=2 path=65002"]
    );
}

/// A change is of one path: that of the neighbor it is from. Two
/// neighbors send the same flow specification, neither with identifiers
/// — which is the same identifier, zero — and what one of them changes
/// is reported under that one, as its own path is.
#[tokio::test]
async fn a_flow_specification_that_changes_is_reported_as_its_neighbors() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(FS4, false)]);
    router.held_neighbor(3, &[(FS4, false)]);
    router.shown(&station, &[(FS4, POST)]);
    let web = flow("10.9.0.0/24", 80);
    router.flow_learn(&web, row(2, 0, "65002"));
    router.flow_learn(&web, row(3, 0, "65003"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    let name = "dst 10.9.0.0/24,dport =80 afi=1";
    assert_eq!(
        read(&mut conn, 4).await,
        [
            format!("65002/post +{name} path=65002"),
            format!("65003/post +{name} path=65003"),
            "65002/post eor flowspec afi=1".to_string(),
            "65003/post eor flowspec afi=1".to_string(),
        ]
    );

    // The second neighbor's path is another now, and the first one's as
    // it was; then the first one's goes, and the second one's stays.
    router.flow_learn(&web, row(3, 0, "65003 65009"));
    router.upkeep();
    router.flow_withdraw(2, &web, 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("65003/post +{name} path=65003 65009"),
            format!("65002/post -{name}"),
        ]
    );
}

/// RFC 9069 for Flow Specification: the Loc-RIB is announced with both
/// families in its OPEN, each is dumped with an End-of-RIB of its own,
/// and followed. What is reported of a route is its selected path — a
/// better one that comes, the next one when that goes, and nothing of a
/// candidate that is not selected.
#[tokio::test]
async fn the_loc_rib_of_flowspec_is_announced_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(V4, LOC), (FS4, LOC), (FS6, LOC)]);
    router.learn(2, "10.1.0.0/16", "65002 65009");
    let web = flow("10.9.0.0/24", 80);
    router.flow_accept(&flow("10.0.0.0/8", 80), row(2, 0, "65002"));
    router.flow_accept(&web, row(2, 0, "65002 65009"));
    router.flow_accept(&flow("2001:db8:9::/64", 80), row(2, 0, "65002"));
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
            (Afi::Ip, Safi::Flowspec),
            (Afi::Ip6, Safi::Flowspec)
        ]
    );
    // An IPv4 flow specification has no next hop, and so none of the
    // other address family: the OPEN says that of unicast alone.
    let over_ipv6: Vec<(Afi, Safi, Afi)> = open
        .bgp_cap
        .extended_nexthop
        .iter()
        .flat_map(|cap| &cap.values)
        .map(|value| (value.nlri_afi, value.nlri_safi, value.nexthop_afi))
        .collect();
    assert_eq!(over_ipv6, [(Afi::Ip, Safi::Unicast, Afi::Ip6)]);

    router.dump("c1").await;
    let name = "dst 10.9.0.0/24,dport =80 afi=1";
    assert_eq!(
        read(&mut conn, 7).await,
        [
            "loc +10.1.0.0/16 path=65002 65009".to_string(),
            "loc eor ipv4".to_string(),
            format!("loc +{name} path=65002 65009"),
            "loc +dst 10.0.0.0/8,dport =80 afi=1 path=65002".to_string(),
            "loc eor flowspec afi=1".to_string(),
            "loc +dst 2001:db8:9::/64,dport =80 afi=2 path=65002".to_string(),
            "loc eor flowspec afi=2".to_string(),
        ]
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 4);

    // Another neighbor has a shorter path: it is selected.
    router.flow_accept(&web, row(3, 0, "65003"));
    router.upkeep();
    // The path that is no longer selected changes: nothing to say.
    router.flow_accept(&web, row(2, 0, "65002 65008"));
    router.upkeep();
    // It goes: the route is by way of the first neighbor again. Then
    // that one goes too, and the route with it; the other routes stay.
    router.local_rib.remove_flowspec(Afi::Ip, &web, 0, 3);
    router.local_rib.select_best_path_flowspec(Afi::Ip, &web);
    router.upkeep();
    router.local_rib.remove_flowspec(Afi::Ip, &web, 0, 2);
    router.local_rib.select_best_path_flowspec(Afi::Ip, &web);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("loc +{name} path=65003"),
            format!("loc +{name} path=65002 65008"),
            format!("loc -{name}"),
        ]
    );
    assert_eq!(router.local_rib.flowspec_v4.selected.len(), 1);
    assert!(router.local_rib.bmp_flowspec.is_empty());

    // A route changes twice in a turn: it is told once, as it is at
    // the end.
    let all = flow("10.0.0.0/8", 80);
    router.flow_accept(&all, row(2, 0, "65002 65007"));
    router.flow_accept(&all, row(2, 0, "65002 65006"));
    router.upkeep();
    router.flow_accept(&flow("2001:db8:9::/64", 80), row(2, 0, "65002 65005"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "loc +dst 10.0.0.0/8,dport =80 afi=1 path=65002 65006",
            "loc +dst 2001:db8:9::/64,dport =80 afi=2 path=65002 65005",
        ]
    );
}

/// The tables keep a flow specification under the path identifier it
/// came with, in the Loc-RIB too: the same one learned under two
/// identifiers is two rows there, each selected. The Loc-RIB a station
/// is shown says no identifier, and has the flow specification once:
/// with the path of the lowest identifier, in the dump and as the rows
/// come and go, and withdrawn when the last of them is gone. A
/// Statistics Report counts it once.
#[tokio::test]
async fn a_flow_specification_under_two_identifiers_is_one_route_of_the_loc_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(FS4, LOC)]);
    let web = flow("10.9.0.0/24", 80);
    let other = flow("10.9.1.0/24", 80);
    router.flow_accept(&web, row(2, 5, "65002 65005"));
    router.flow_accept(&web, row(2, 7, "65002 65007"));
    router.flow_accept(&other, row(2, 7, "65002"));
    router.upkeep();
    assert_eq!(router.local_rib.flowspec_v4.selected.len(), 3);
    let counted = |router: &Router| {
        let ribs = Ribs::new(&router.shard, &router.local_rib, &router.peers);
        stats::loc_rib(ribs, &[FS4])[0].clone()
    };
    assert_eq!(counted(&router), Stat::LocRib(2));

    let mut conn = opened(&mut router, &station, &[65001]).await;
    router.dump("c1").await;
    let name = "dst 10.9.0.0/24,dport =80 afi=1";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("loc +{name} path=65002 65005"),
            "loc +dst 10.9.1.0/24,dport =80 afi=1 path=65002".to_string(),
            "loc eor flowspec afi=1".to_string(),
        ]
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 2);

    // A row under a lower identifier comes: the route is that one's.
    router.flow_accept(&web, row(3, 0, "65003"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        [format!("loc +{name} path=65003")]
    );
    assert_eq!(counted(&router), Stat::LocRib(2));
    // It goes, and so does the next: the route is what is left of it,
    // and is not withdrawn while a row is.
    for (id, ident) in [(0, 3), (5, 2)] {
        let key = under(&web, id);
        router.local_rib.remove_flowspec(Afi::Ip, &key, id, ident);
        router.local_rib.select_best_path_flowspec(Afi::Ip, &key);
        router.upkeep();
    }
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("loc +{name} path=65002 65005"),
            format!("loc +{name} path=65002 65007"),
        ]
    );
    let key = under(&web, 7);
    router.local_rib.remove_flowspec(Afi::Ip, &key, 7, 2);
    router.local_rib.select_best_path_flowspec(Afi::Ip, &key);
    router.upkeep();
    assert_eq!(read(&mut conn, 1).await, [format!("loc -{name}")]);
    assert_eq!(counted(&router), Stat::LocRib(1));
}

/// The two families are shown one by one: a target shown IPv4 Flow
/// Specification alone is sent no IPv6 one — not in the dump and not
/// as they change — and no End-of-RIB of the other family; and nothing
/// of it is noted.
#[tokio::test]
async fn a_flowspec_family_that_is_not_shown_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(FS4, false), (FS6, false)]);
    router.shown(&station, &[(FS4, PRE), (FS4, POST), (FS4, LOC)]);
    assert_eq!(router.flow_noted(FS4), [true; 3]);
    assert_eq!(router.flow_noted(FS6), [false; 3]);
    let web = flow("10.9.0.0/24", 80);
    router.flow_learn(&flow("2001:db8:9::/64", 80), row(2, 0, "65002"));
    router.flow_learn(&web, row(2, 0, "65002"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let route = "+dst 10.9.0.0/24,dport =80 afi=1 path=65002";
    assert_eq!(
        read(&mut conn, 6).await,
        [
            format!("65002/pre {route}"),
            "65002/pre eor flowspec afi=1".to_string(),
            format!("65002/post {route}"),
            "65002/post eor flowspec afi=1".to_string(),
            format!("loc {route}"),
            "loc eor flowspec afi=1".to_string(),
        ]
    );

    // A change of the other family, then one of this: the next message
    // is the latter.
    router.flow_learn(&flow("2001:db8:8::/64", 80), row(2, 0, "65002"));
    router.flow_withdraw(2, &flow("2001:db8:9::/64", 80), 0);
    router.upkeep();
    assert!(router.local_rib.bmp_flowspec.is_empty());
    router.flow_withdraw(2, &web, 0);
    router.upkeep();
    let gone = "-dst 10.9.0.0/24,dport =80 afi=1";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre {gone}"),
            format!("65002/post {gone}"),
            format!("loc {gone}"),
        ]
    );
}

/// A dump is walked a chunk at a time, and a chunk ends where it ends.
/// Every route of a family is sent once, in the order of its table — in
/// each of the three RIBs, which are three tables.
#[tokio::test]
async fn the_dump_of_flowspec_goes_on_chunk_after_chunk() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(FS4, false), (FS6, false)]);
    router.shown(
        &station,
        &[
            (FS4, PRE),
            (FS4, POST),
            (FS4, LOC),
            (FS6, PRE),
            (FS6, POST),
            (FS6, LOC),
        ],
    );
    // Two chunks and a half of IPv4, one route more than a chunk of
    // IPv6.
    let count4 = 2 * DUMP_CHUNK + DUMP_CHUNK / 2;
    let count6 = DUMP_CHUNK + 1;
    for n in 0..count4 {
        let dst = format!("10.{}.{}.0/24", n >> 8, n & 0xff);
        router.flow_learn(&flow(&dst, 80), row(2, 0, "65002"));
    }
    for n in 0..count6 {
        let dst = format!("2001:db8:{n:x}::/64");
        router.flow_learn(&flow(&dst, 80), row(2, 0, "65002"));
    }
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    // The routes of a family as the table has them.
    let of = |router: &Router, family: BmpFamily| -> Vec<String> {
        let (table, afi) = match family {
            FS6 => (&router.local_rib.flowspec_v6, 2),
            _ => (&router.local_rib.flowspec_v4, 1),
        };
        table
            .selected
            .keys()
            .map(|flow| format!("+{flow} afi={afi} path=65002"))
            .collect()
    };
    for whose in ["65002/pre", "65002/post", "loc"] {
        for (family, afi, count) in [(FS4, 1, count4), (FS6, 2, count6)] {
            let told = read(&mut conn, count + 1).await;
            let mut expected: Vec<String> = of(&router, family)
                .into_iter()
                .map(|route| format!("{whose} {route}"))
                .collect();
            assert_eq!(expected.len(), count);
            expected.push(format!("{whose} eor flowspec afi={afi}"));
            assert_eq!(told, expected, "{whose} afi={afi}");
        }
    }
    let per_rib = (count4 + count6) as u64;
    assert_eq!(
        router.target("c1").adj_in_dump(),
        Some((false, 2 * per_rib))
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, per_rib);
}

/// The Loc-RIB's dump where a flow specification has more rows than
/// one: a chunk that ends among them goes on behind them, and the
/// flow specification is sent once.
#[tokio::test]
async fn the_loc_rib_dump_of_flowspec_passes_the_rows_of_one_route() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(FS4, LOC)]);
    // A chunk less one of routes, then one with three rows — the chunk
    // ends on the first of them — then one more; and the last route of
    // the table has two.
    let dst = |n: usize| format!("10.{}.{}.0/24", n >> 8, n & 0xff);
    for n in 0..DUMP_CHUNK - 1 {
        router.flow_accept(&flow(&dst(n), 80), row(2, 0, "65002"));
    }
    let many = flow(&dst(DUMP_CHUNK - 1), 80);
    for id in [3, 4, 9] {
        router.flow_accept(&many, row(2, id, &format!("65002 6500{id}")));
    }
    router.flow_accept(&flow(&dst(DUMP_CHUNK), 80), row(2, 0, "65002"));
    let last = flow("10.0.0.0/8", 80);
    for id in [0, 1] {
        router.flow_accept(&last, row(2, id, &format!("65002 6500{id}")));
    }
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65001]).await;
    router.dump("c1").await;
    let told = read(&mut conn, DUMP_CHUNK + 3).await;
    let tail: Vec<&str> = told[DUMP_CHUNK - 1..].iter().map(String::as_str).collect();
    let (many, next) = (dst(DUMP_CHUNK - 1), dst(DUMP_CHUNK));
    assert_eq!(
        tail,
        [
            format!("loc +dst {many},dport =80 afi=1 path=65002 65003"),
            format!("loc +dst {next},dport =80 afi=1 path=65002"),
            "loc +dst 10.0.0.0/8,dport =80 afi=1 path=65002 65000".to_string(),
            "loc eor flowspec afi=1".to_string(),
        ]
    );
    assert_eq!(
        router.target("c1").loc_rib().unwrap().dumped,
        DUMP_CHUNK as u64 + 2
    );
}

/// What changes while no session is fed is not kept to be told later:
/// the dump of the next session has the tables as they are, and the
/// changes that follow it are told once.
#[tokio::test]
async fn what_changes_in_flowspec_with_no_session_is_in_the_dump_and_not_told_twice() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(FS4, false), (FS6, false)]);
    router.shown(&station, &[(FS4, PRE), (FS4, POST), (FS4, LOC), (FS6, LOC)]);
    router.flow_learn(&flow("10.9.0.0/24", 80), row(2, 0, "65002"));
    router.flow_learn(&flow("10.9.9.0/24", 80), row(2, 0, "65002"));
    router.flow_withdraw(2, &flow("10.9.9.0/24", 80), 0);
    router.flow_learn(&flow("2001:db8:9::/64", 80), row(2, 0, "65002"));
    router.upkeep();
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_flowspec.is_empty());

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let route = "+dst 10.9.0.0/24,dport =80 afi=1 path=65002";
    assert_eq!(
        read(&mut conn, 8).await,
        [
            format!("65002/pre {route}"),
            "65002/pre eor flowspec afi=1".to_string(),
            format!("65002/post {route}"),
            "65002/post eor flowspec afi=1".to_string(),
            format!("loc {route}"),
            "loc eor flowspec afi=1".to_string(),
            "loc +dst 2001:db8:9::/64,dport =80 afi=2 path=65002".to_string(),
            "loc eor flowspec afi=2".to_string(),
        ]
    );
    router.flow_learn(&flow("10.9.1.0/24", 443), row(2, 0, "65002"));
    router.upkeep();
    let next = "+dst 10.9.1.0/24,dport =443 afi=1 path=65002";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre {next}"),
            format!("65002/post {next}"),
            format!("loc {next}"),
        ]
    );
}

/// A Statistics Report says how many routes each family has in the
/// Loc-RIB (RFC 9069 §5.6): each Flow Specification family its own.
#[test]
fn the_loc_rib_counts_each_flowspec_family() {
    let mut router = Router::new();
    let web = flow("10.9.0.0/24", 80);
    router.flow_accept(&web, row(2, 0, "65002"));
    router.flow_accept(&web, row(3, 0, "65003 65009"));
    router.flow_accept(&flow("10.9.1.0/24", 80), row(2, 0, "65002"));
    router.flow_accept(&flow("10.0.0.0/8", 80), row(2, 0, "65002"));
    router.flow_accept(&flow("2001:db8:9::/64", 80), row(2, 0, "65002"));
    let ribs = Ribs::new(&router.shard, &router.local_rib, &router.peers);
    assert_eq!(
        stats::loc_rib(ribs, &[FS4, FS6]),
        [
            Stat::LocRib(4),
            Stat::LocRibFamily {
                afi: 1,
                safi: 133,
                routes: 3
            },
            Stat::LocRibFamily {
                afi: 2,
                safi: 133,
                routes: 1
            },
        ]
    );
    // One of the two alone.
    assert_eq!(
        stats::loc_rib(ribs, &[FS6]),
        [
            Stat::LocRib(1),
            Stat::LocRibFamily {
                afi: 2,
                safi: 133,
                routes: 1
            },
        ]
    );
    // An instance that holds no such tables has none.
    assert_eq!(
        stats::loc_rib(&router.shard, &[FS4]),
        [
            Stat::LocRib(0),
            Stat::LocRibFamily {
                afi: 1,
                safi: 133,
                routes: 0
            },
        ]
    );
}

/// RFC 8671: what a neighbor is sent of the Flow Specification
/// families, each in a table of its own, keyed by the flow
/// specification itself.
#[tokio::test]
async fn what_a_neighbor_is_sent_of_flowspec_is_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add(
        "c1",
        super::adj_rib_in::showing(station.port(), &[(FS4, OUT), (FS6, OUT)]),
    );
    router.sent_neighbor(
        2,
        PeerFamilies::default()
            .with(FS4, Some(false))
            .with(FS6, Some(false)),
    );
    let sent = |id: u32, path: &str| {
        let mut sent = row(9, 0, path);
        sent.local_id = id;
        sent
    };
    let web = flow("10.9.0.0/24", 80);
    let web6 = flow("2001:db8:9::/64", 80);
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.add_flowspec(Afi::Ip, web.clone(), sent(1, "65001 65009"));
    adj_out.add_flowspec(Afi::Ip6, web6.clone(), sent(2, "65001"));
    router.sent_upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/out +dst 10.9.0.0/24,dport =80 afi=1 path=65001 65009",
            "65002/out eor flowspec afi=1",
            "65002/out +dst 2001:db8:9::/64,dport =80 afi=2 path=65001",
            "65002/out eor flowspec afi=2",
        ]
    );

    // Other attributes for the same flow specification, and the IPv6
    // one withdrawn.
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.add_flowspec(Afi::Ip, web.clone(), sent(1, "65001 65008"));
    adj_out.remove_flowspec(Afi::Ip6, &web6, 0);
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/out +dst 10.9.0.0/24,dport =80 afi=1 path=65001 65008",
            "65002/out -dst 2001:db8:9::/64,dport =80 afi=2",
        ]
    );
    let peer = router.peers.get_by_idx(2).unwrap();
    assert_eq!(super::super::adj_rib_out::routes(peer, FS4, false), 1);
    assert_eq!(super::super::adj_rib_out::routes(peer, FS6, false), 0);
}

mod instance {
    use bgp_packet::{AfiSafi, BgpCap, CapMultiProtocol, MpReachAttr, MpUnreachAttr, UpdatePacket};
    use bytes::BytesMut;

    use crate::bgp::inst::Bgp;
    use crate::config::ConfigOp;

    use super::super::instance::{
        NEIGHBOR, close_with_notification, config, configure_neighbor, fresh_bgp, neighbor,
        run_until, session_comes_up_with, set, station_session, target_to,
    };
    use super::*;

    /// `afi-safi <name> <view>` of the target `c1`, staged.
    fn view(bgp: &mut Bgp, name: &str, view: &str) {
        set(bgp, "/router/bgp/bmp/target/afi-safi", &["c1", name]);
        let path = format!("/router/bgp/bmp/target/afi-safi/{view}");
        set(bgp, &path, &["c1", name]);
    }

    /// Every view of both families.
    fn every_view(bgp: &mut Bgp) {
        for name in ["flowspec-ipv4", "flowspec-ipv6"] {
            for which in ["adj-rib-in-pre", "adj-rib-in-post", "loc-rib"] {
                view(bgp, name, which);
            }
        }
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

    /// An UPDATE as the neighbor sends it: one flow specification, in
    /// the address family it is of, AS path 65002 and then `path`.
    fn update(flow: &FlowspecNlri, path: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str(&format!("65002 {path}")).unwrap()),
            ..Default::default()
        });
        packet.mp_update = Some(MpReachAttr::Flowspec {
            afi: flow.afi,
            updates: vec![flow.clone()],
        });
        packet.try_emit().unwrap()
    }

    fn withdraw(flow: &FlowspecNlri) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Flowspec {
            afi: flow.afi,
            withdraws: vec![flow.clone()],
        });
        packet.try_emit().unwrap()
    }

    /// The path the neighbor's Adj-RIB-In holds for `flow`.
    fn received<'a>(bgp: &'a Bgp, flow: &FlowspecNlri) -> Option<&'a BgpRib> {
        let table = crate::bgp::bmp::flowspec::received(&neighbor(bgp).adj_in, family_of(flow.afi));
        table.get(flow)?.first()
    }

    /// Whether the Loc-RIB has a candidate path for `flow`.
    fn accepted(bgp: &Bgp, flow: &FlowspecNlri) -> bool {
        let table = crate::bgp::bmp::flowspec::table(&bgp.local_rib, family_of(flow.afi));
        table.cands.get(flow).is_some_and(|rows| !rows.is_empty())
    }

    /// The neighbor, which is configured, is to carry both families,
    /// and its OPEN offers both next to IPv4 unicast.
    async fn flowspec_session(bgp: &mut Bgp) -> super::super::instance::Far {
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(bgp, enabled, &[NEIGHBOR, "flowspec-ipv4", "true"]);
        set(bgp, enabled, &[NEIGHBOR, "flowspec-ipv6", "true"]);
        let mut caps = BgpCap::default();
        for (afi, safi) in [
            (Afi::Ip, Safi::Unicast),
            (Afi::Ip, Safi::Flowspec),
            (Afi::Ip6, Safi::Flowspec),
        ] {
            let family = AfiSafi::new(afi, safi);
            caps.mp.insert(family, CapMultiProtocol::new(&afi, &safi));
        }
        let (far, _, _) = session_comes_up_with(bgp, caps).await;
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip, Safi::Flowspec));
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip6, Safi::Flowspec));
        far
    }

    /// What follows Flow Specification is switched on by the views that
    /// are configured, a view at a time and a family at a time, under
    /// the names the families have under `router bgp afi-safi`.
    #[tokio::test]
    async fn the_flowspec_tables_note_changes_only_while_a_target_is_shown_them() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        // Who the router is: without it there is no Loc-RIB to follow.
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        target_to(&mut bgp, &station);
        let noted = |bgp: &mut Bgp| {
            [FS4, FS6].map(|family| {
                let journal = bgp.local_rib.bmp_flowspec.of(family);
                [
                    bgp.shard.bmp_received.is_enabled(family),
                    journal.candidates.is_recording(),
                    journal.selected.is_enabled(),
                ]
            })
        };
        assert_eq!(noted(&mut bgp), [[false; 3]; 2]);

        view(&mut bgp, "flowspec-ipv4", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[true, false, false], [false; 3]]);

        view(&mut bgp, "flowspec-ipv6", "loc-rib");
        bgp.apply_bmp_commit_diff();
        assert_eq!(
            noted(&mut bgp),
            [[true, false, false], [false, false, true]]
        );

        view(&mut bgp, "flowspec-ipv4", "adj-rib-in-post");
        view(&mut bgp, "flowspec-ipv4", "loc-rib");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[true; 3], [false, false, true]]);
        let staged = &bgp.bmp.targets["c1"].config;
        assert_eq!(staged.families(PRE), [FS4]);
        assert_eq!(staged.families(POST), [FS4]);
        assert_eq!(staged.loc_rib_families(), [FS4, FS6]);
        let all = BmpViews {
            adj_rib_in_pre: true,
            adj_rib_in_post: true,
            loc_rib: true,
            ..Default::default()
        };
        let loc = BmpViews {
            loc_rib: true,
            ..Default::default()
        };
        assert_eq!(
            staged.monitored_names(),
            [("flowspec-ipv4", all), ("flowspec-ipv6", loc)]
        );
        // The other families the BGP task holds note nothing.
        assert!(!bgp.shard.bmp_received.is_enabled(BmpFamily::LinkState));
        assert!(!bgp.local_rib.bmp_link_state.selected.is_enabled());
        assert!(!bgp.local_rib.bmp_evpn.selected.is_enabled());

        // A view is taken away, and so is a family.
        let post = "/router/bgp/bmp/target/afi-safi/adj-rib-in-post";
        config(&mut bgp, ConfigOp::Delete, post, &["c1", "flowspec-ipv4"]);
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[true, false, true], [false, false, true]]);
        let family = "/router/bgp/bmp/target/afi-safi";
        config(&mut bgp, ConfigOp::Delete, family, &["c1", "flowspec-ipv4"]);
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [[false; 3], [false, false, true]]);
        assert_eq!(
            bgp.bmp.targets["c1"].config.monitored_names(),
            [("flowspec-ipv6", loc)]
        );
    }

    /// The whole way: a flow specification off a real connection is
    /// reported as received, as what was left of it — which is all of
    /// it: no policy is between the two — and as selected, in the RIBs
    /// of the family it is of; so is a change of its attributes, and
    /// its withdrawal. A route sent again as it is says nothing. The
    /// session's end is one Peer Down: the sweep says nothing route by
    /// route of what the neighbor sent and of what was left of it, and
    /// the Loc-RIB says what it lost.
    #[tokio::test]
    async fn a_received_flow_specification_is_reported_in_every_rib() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        every_view(&mut bgp);
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001");
        dump(&mut bgp).await;
        assert_eq!(
            read(&mut conn, 2).await,
            ["loc eor flowspec afi=1", "loc eor flowspec afi=2"]
        );

        let mut far = flowspec_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        let all = |what: &str| {
            [
                format!("65002/pre {what}"),
                format!("65002/post {what}"),
                format!("loc {what}"),
            ]
        };

        let web = flow("10.9.0.0/24", 80);
        far.send(&update(&web, "65009")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &web)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("+dst 10.9.0.0/24,dport =80 afi=1 path=65002 65009")
        );

        // The same route again, which says nothing; then its attributes
        // are others.
        far.send(&update(&web, "65009")).await;
        far.send(&update(&web, "65008")).await;
        run_until(&mut bgp, |bgp| {
            received(bgp, &web).is_some_and(|row| {
                let path = row.attr.aspath.as_ref().unwrap();
                path.to_string() == "65002 65008"
            })
        })
        .await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("+dst 10.9.0.0/24,dport =80 afi=1 path=65002 65008")
        );

        // A route of the other family, in the UPDATE of its address
        // family.
        let web6 = flow("2001:db8:9::/64", 443);
        far.send(&update(&web6, "65009")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &web6)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("+dst 2001:db8:9::/64,dport =443 afi=2 path=65002 65009")
        );

        far.send(&withdraw(&web)).await;
        run_until(&mut bgp, |bgp| !accepted(bgp, &web)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("-dst 10.9.0.0/24,dport =80 afi=1")
        );
        // A withdrawal of what is not there says nothing: the next
        // message is the next route.
        far.send(&withdraw(&web)).await;

        // A route of each family is held, and selected, when the
        // session ends.
        let other = flow("10.9.1.0/24", 80);
        far.send(&update(&other, "65009")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &other)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("+dst 10.9.1.0/24,dport =80 afi=1 path=65002 65009")
        );
        close_with_notification(&mut bgp);
        assert!(!accepted(&bgp, &other) && !accepted(&bgp, &web6));
        assert!(received(&bgp, &other).is_none());
        assert!(bgp.shard.bmp_received.is_empty(), "the sweep was noted");
        for family in [FS4, FS6] {
            let journal = bgp.local_rib.bmp_flowspec.of(family);
            assert!(journal.candidates.is_empty(), "the sweep was noted");
            assert!(!journal.selected.is_empty(), "the Loc-RIB lost a route");
        }
        bgp.event_upkeep();
        for family in [FS4, FS6] {
            let journal = bgp.local_rib.bmp_flowspec.of(family);
            assert!(journal.candidates.is_recording());
        }
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "down 65002",
                "loc -dst 10.9.1.0/24,dport =80 afi=1",
                "loc -dst 2001:db8:9::/64,dport =443 afi=2",
            ]
        );
    }

    /// The dump of a session that opens later has what the neighbor
    /// sent, what was left of it and what the router selected, of each
    /// family, as the loop's turn hands the tables to it; and the
    /// Statistics Reports count each family by itself.
    #[tokio::test]
    async fn a_session_that_opens_later_is_dumped_the_flowspec_tables() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        let mut far = flowspec_session(&mut bgp).await;
        let (web, other, web6) = (
            flow("10.9.0.0/24", 80),
            flow("10.9.1.0/24", 80),
            flow("2001:db8:9::/64", 443),
        );
        far.send(&update(&web, "65009")).await;
        far.send(&update(&other, "65009")).await;
        far.send(&update(&web6, "65009")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &web6)).await;

        target_to(&mut bgp, &station);
        every_view(&mut bgp);
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        dump(&mut bgp).await;
        let v4 = [
            "+dst 10.9.0.0/24,dport =80 afi=1 path=65002 65009",
            "+dst 10.9.1.0/24,dport =80 afi=1 path=65002 65009",
            "eor flowspec afi=1",
        ];
        let v6 = [
            "+dst 2001:db8:9::/64,dport =443 afi=2 path=65002 65009",
            "eor flowspec afi=2",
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
        // the notice: the neighbor's report counts each family in what
        // it sent, the Loc-RIB's in what is selected.
        let (id, session) = (
            bgp.bmp.targets["c1"].id,
            bgp.bmp.targets["c1"].session().unwrap(),
        );
        bgp.process_msg(crate::bgp::inst::Message::Bmp(BmpNotice::StatsDue {
            target: "c1".to_string(),
            id,
            session,
        }));
        let mut of_flowspec = Vec::new();
        for _ in 0..2 {
            let BmpMessage::StatisticsReport(report) = conn.expect().await else {
                panic!("a Statistics Report");
            };
            of_flowspec.extend(report.stats.into_iter().filter(|stat| {
                matches!(
                    stat,
                    Stat::AdjRibInFamily { safi: 133, .. } | Stat::LocRibFamily { safi: 133, .. }
                )
            }));
        }
        let count = |afi, routes| (afi, 133u8, routes);
        let counted: Vec<(u16, u8, u64)> = of_flowspec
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
        assert!(matches!(of_flowspec[0], Stat::AdjRibInFamily { .. }));
        assert!(matches!(of_flowspec[3], Stat::LocRibFamily { .. }));
    }
}
