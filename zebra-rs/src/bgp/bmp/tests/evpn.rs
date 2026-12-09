//! EVPN (RFC 7432): the three views of the family, its dump and its
//! changes. A route is told from the others by its distinguisher and the
//! key of its route type, and its NLRI says more than the key; the
//! tables are the BGP task's own and the neighbors', not the shard's.

use std::str::FromStr;

use bgp_packet::{
    Afi, As4Path, BgpAttr, BgpNexthop, EvpnPrefix, Label, OpenPacket, Origin, RouteDistinguisher,
    Safi,
};
use bmp_packet::Stat;

use crate::bgp::peer::Peer;
use crate::bgp::route::{BgpRib, BgpRibType, ORIGINATED_PEER};

use super::super::config::BmpView;
use super::super::event::PeerFamilies;
use super::super::loc_rib::DUMP_CHUNK;
use super::super::stats;
use super::adj_rib_in::{opened, read, read_add_path, said, showing};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const EVPN: BmpFamily = BmpFamily::Evpn;
const PRE: BmpView = BmpView::PrePolicy;
const POST: BmpView = BmpView::PostPolicy;
const LOC: BmpView = BmpView::LocRib;
const OUT: BmpView = BmpView::OutPost;

/// The two distinguishers most routes here are under.
const RED: &str = "65000:1";
const BLUE: &str = "65000:2";

/// An Ethernet Segment: what tells it from another is its last octet.
const SEGMENT: [u8; 10] = [0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 9];

fn rd(text: &str) -> RouteDistinguisher {
    text.parse().unwrap()
}

/// The MAC/IP route (type 2) of the MAC address 02:00:00:00:`n`.
fn mac(n: usize) -> EvpnPrefix {
    EvpnPrefix::MacIp {
        eth_tag: 0,
        mac: [2, 0, 0, 0, (n >> 8) as u8, n as u8],
        ip: None,
    }
}

/// The Inclusive Multicast route (type 3) of the router `orig`.
fn imet(orig: &str) -> EvpnPrefix {
    EvpnPrefix::InclusiveMulticast {
        eth_tag: 0,
        orig: orig.parse().unwrap(),
    }
}

/// The IP Prefix route (type 5) of `prefix`.
fn ip_prefix(prefix: &str) -> EvpnPrefix {
    EvpnPrefix::IpPrefix {
        eth_tag: 0,
        prefix: prefix.parse().unwrap(),
    }
}

/// The Selective Multicast route (type 6) of the receivers of `group`
/// behind the router `orig`.
fn smet(group: &str, orig: &str) -> EvpnPrefix {
    EvpnPrefix::Smet {
        eth_tag: 0,
        src: None,
        grp: group.parse().unwrap(),
        orig: orig.parse().unwrap(),
    }
}

/// A path of an EVPN route from `ident` under the path identifier `id`,
/// with AS path `path`, by way of `via` — as the receive path makes the
/// row: the next hop is in the attributes, and what the NLRI says beside
/// the key is on the row ([`with_label`] and the fields the tests set).
fn row_via(ident: usize, id: u32, path: &str, via: &str) -> BgpRib {
    let attr = BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(path).unwrap()),
        nexthop: Some(BgpNexthop::Evpn(via.parse().unwrap())),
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

/// The same path under `label`: the label of a MAC/IP, an IP Prefix or
/// an Ethernet A-D route, which is a VNI where the overlay is VXLAN.
fn with_label(mut row: BgpRib, label: u32) -> BgpRib {
    row.label = Some(Label::new(label, 0, true));
    row
}

impl Router {
    /// The session of the neighbor `ident` is Established and carries
    /// EVPN, with path identifiers when `add_path`. The neighbor is one
    /// the BGP task has: its Adj-RIB-In is on it.
    fn evpn_neighbor(&mut self, ident: usize, add_path: bool) {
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
        self.neighbor(ident, PeerFamilies::default().with(EVPN, Some(add_path)));
    }

    /// The neighbor sends `row` for the route `prefix` under `in_rd`:
    /// into its Adj-RIB-In, as the receive path puts it there
    /// (`route_evpn_update`).
    fn evpn_receive(&mut self, ident: usize, in_rd: &str, prefix: &EvpnPrefix, row: &BgpRib) {
        let rd = rd(in_rd);
        let peer = self.peers.get_mut_by_idx(ident).unwrap();
        let old = peer.adj_in.add_evpn(rd, prefix.clone(), row.clone());
        self.shard
            .bmp_received
            .added_evpn(ident, &rd, prefix, old.as_ref(), row);
    }

    /// `row` is a candidate path of the route, and selected when it is
    /// the best there is: inbound policy accepted it, or the router
    /// originates it.
    fn evpn_accept(&mut self, in_rd: &str, prefix: &EvpnPrefix, row: BgpRib) {
        let rd = rd(in_rd);
        self.local_rib.update_evpn(rd, prefix.clone(), row);
        self.local_rib.select_best_path_evpn(&rd, prefix);
    }

    /// Both: the route is received and accepted as it came.
    fn evpn_learn(&mut self, in_rd: &str, prefix: &EvpnPrefix, row: BgpRib) {
        self.evpn_receive(row.ident, in_rd, prefix, &row);
        self.evpn_accept(in_rd, prefix, row);
    }

    /// The neighbor withdraws the path `id` of the route
    /// (`route_evpn_withdraw`).
    fn evpn_withdraw(&mut self, ident: usize, in_rd: &str, prefix: &EvpnPrefix, id: u32) {
        let rd = rd(in_rd);
        let peer = self.peers.get_mut_by_idx(ident).unwrap();
        if peer.adj_in.remove_evpn(rd, prefix, id).is_some() {
            self.shard.bmp_received.removed_evpn(ident, &rd, prefix, id);
        }
        self.local_rib.remove_evpn(rd, prefix, id, ident);
        self.local_rib.select_best_path_evpn(&rd, prefix);
    }

    /// What the EVPN tables note: what a neighbor sends, the candidate
    /// paths that change, the selected ones that do.
    fn evpn_noted(&self) -> [bool; 3] {
        [
            self.shard.bmp_received.is_enabled(EVPN),
            self.local_rib.bmp_evpn.candidates.is_recording(),
            self.local_rib.bmp_evpn.selected.is_enabled(),
        ]
    }
}

/// RFC 7854 §3.3 for EVPN: the session opens with what each neighbor
/// sent of the family and what policy left of it, each closed by its
/// End-of-RIB — for the neighbors whose session carries the family. The
/// routes are those of every distinguisher, one distinguisher after the
/// other and in each the route types in their order; the same MAC
/// address under two distinguishers is two routes. Each route is
/// reported with what its NLRI says beside the key: the label, and the
/// gateway and Ethernet Segment of an IP Prefix route.
#[tokio::test]
async fn a_session_opens_with_the_evpn_routes_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, false);
    // Unicast alone: nothing of this neighbor is in the dump.
    router.neighbor(3, PeerFamilies::new(Some(false), None));
    router.shown(&station, &[(EVPN, PRE), (EVPN, POST)]);
    // The later distinguisher first: the dump goes by distinguisher.
    router.evpn_learn(BLUE, &mac(1), with_label(row(2, 0, "65002"), 200));
    router.evpn_receive(2, RED, &mac(1), &with_label(row(2, 0, "65002"), 100));
    // Policy changes this one.
    router.evpn_accept(RED, &mac(1), with_label(row(2, 0, "65002 65002"), 100));
    // This one is in the Adj-RIB-In and no candidate.
    router.evpn_receive(2, RED, &mac(2), &with_label(row(2, 0, "65002"), 100));
    let mut routed = with_label(row(2, 0, "65002"), 300);
    routed.esi = Some(SEGMENT);
    routed.evpn_gw_ip = Some("10.1.0.1".parse().unwrap());
    router.evpn_learn(RED, &ip_prefix("10.1.0.0/24"), routed);
    router.evpn_learn(RED, &imet("192.0.2.2"), row(2, 0, "65002"));
    // A unicast route is a route of another family.
    router.learn(2, "10.1.0.0/16", "65002 65009");
    // The turn ends with no session: there is nobody to tell.
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 11).await,
        [
            "65002/pre +[65000:1][2]:[0]:[48]:[02:00:00:00:00:01] label=100 via 192.0.2.2 path=65002",
            "65002/pre +[65000:1][2]:[0]:[48]:[02:00:00:00:00:02] label=100 via 192.0.2.2 path=65002",
            "65002/pre +[65000:1][3]:[0]:[32]:[192.0.2.2] via 192.0.2.2 path=65002",
            "65002/pre +[65000:1][5]:[0]:[24]:[10.1.0.0] label=300 gw=10.1.0.1 esi=9 via 192.0.2.2 path=65002",
            "65002/pre +[65000:2][2]:[0]:[48]:[02:00:00:00:00:01] label=200 via 192.0.2.2 path=65002",
            "65002/pre eor evpn",
            "65002/post +[65000:1][2]:[0]:[48]:[02:00:00:00:00:01] label=100 via 192.0.2.2 path=65002 65002",
            "65002/post +[65000:1][3]:[0]:[32]:[192.0.2.2] via 192.0.2.2 path=65002",
            "65002/post +[65000:1][5]:[0]:[24]:[10.1.0.0] label=300 gw=10.1.0.1 esi=9 via 192.0.2.2 path=65002",
            "65002/post +[65000:2][2]:[0]:[48]:[02:00:00:00:00:01] label=200 via 192.0.2.2 path=65002",
            "65002/post eor evpn",
        ]
    );
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 9)));

    // Nothing else was sent: the next message is the next change.
    router.evpn_withdraw(2, RED, &mac(2), 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/pre -[65000:1][2]:[0]:[48]:[02:00:00:00:00:02] label=0"]
    );
}

/// After the dump each change to a neighbor's EVPN routes is reported,
/// in both RIBs. A route is another when what its NLRI says beside the
/// key is another — the labels and the Ethernet Segment of a MAC/IP
/// route, the gateway of an IP Prefix route, the flags of a multicast
/// one — as much as when its attributes are; a route that is sent again
/// as it is, is not reported. A withdrawal names the route by its key,
/// with zero in every other field.
#[tokio::test]
async fn what_a_neighbor_sends_of_evpn_is_reported_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, false);
    router.shown(&station, &[(EVPN, PRE), (EVPN, POST)]);
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/pre eor evpn", "65002/post eor evpn"]
    );
    // What each view says of one change: before policy, then after.
    let both = |what: &str| [format!("65002/pre {what}"), format!("65002/post {what}")];
    let host = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";

    let learned = with_label(row(2, 0, "65002"), 100);
    router.evpn_learn(RED, &mac(1), learned.clone());
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!("+{host} label=100 via 192.0.2.2 path=65002"))
    );

    // The same route again: nothing. Then a second label, which a
    // symmetric IRB route has (RFC 9135 §5.1).
    router.evpn_learn(RED, &mac(1), learned.clone());
    router.upkeep();
    let mut second = learned.clone();
    second.evpn_label2 = Some(5000);
    router.evpn_learn(RED, &mac(1), second.clone());
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!(
            "+{host} label=100 label2=5000 via 192.0.2.2 path=65002"
        ))
    );

    // The host is behind an Ethernet Segment now, and nothing else of
    // the route changed.
    let mut homed = second.clone();
    homed.esi = Some(SEGMENT);
    router.evpn_learn(RED, &mac(1), homed.clone());
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!(
            "+{host} label=100 label2=5000 esi=9 via 192.0.2.2 path=65002"
        ))
    );

    // Another label, another next hop, other attributes: one at a time.
    router.evpn_learn(RED, &mac(1), with_label(homed.clone(), 101));
    router.upkeep();
    let mut elsewhere = with_label(row_via(2, 0, "65002", "192.0.2.77"), 101);
    (elsewhere.evpn_label2, elsewhere.esi) = (Some(5000), Some(SEGMENT));
    router.evpn_learn(RED, &mac(1), elsewhere);
    router.upkeep();
    let mut longer = with_label(row_via(2, 0, "65002 65009", "192.0.2.77"), 101);
    (longer.evpn_label2, longer.esi) = (Some(5000), Some(SEGMENT));
    router.evpn_learn(RED, &mac(1), longer);
    router.upkeep();
    let mut said = Vec::new();
    for (via, path) in [
        ("192.0.2.2", "65002"),
        ("192.0.2.77", "65002"),
        ("192.0.2.77", "65002 65009"),
    ] {
        said.extend(both(&format!(
            "+{host} label=101 label2=5000 esi=9 via {via} path={path}"
        )));
    }
    assert_eq!(read(&mut conn, 6).await, said);

    // The other route types that say more than their key.
    let subnet = "[65000:1][5]:[0]:[24]:[10.1.0.0]";
    let routed = with_label(row(2, 0, "65002"), 300);
    router.evpn_learn(RED, &ip_prefix("10.1.0.0/24"), routed.clone());
    router.upkeep();
    let mut by_gateway = routed.clone();
    by_gateway.evpn_gw_ip = Some("10.1.0.1".parse().unwrap());
    router.evpn_learn(RED, &ip_prefix("10.1.0.0/24"), by_gateway);
    router.upkeep();
    let group = "[65000:1][6]:[0]:[0]:[*]:[32]:[239.1.1.1]:[32]:[192.0.2.2]";
    let listeners = smet("239.1.1.1", "192.0.2.2");
    router.evpn_learn(RED, &listeners, row(2, 0, "65002"));
    router.upkeep();
    let mut versions = row(2, 0, "65002");
    versions.smet_flags = 0x06;
    router.evpn_learn(RED, &listeners, versions);
    router.upkeep();
    let mut said = Vec::new();
    for what in [
        format!("+{subnet} label=300 via 192.0.2.2 path=65002"),
        format!("+{subnet} label=300 gw=10.1.0.1 via 192.0.2.2 path=65002"),
        format!("+{group} via 192.0.2.2 path=65002"),
        format!("+{group} flags=6 via 192.0.2.2 path=65002"),
    ] {
        said.extend(both(&what));
    }
    assert_eq!(read(&mut conn, 8).await, said);

    // Each is withdrawn: the key, and nothing of what the path said.
    router.evpn_withdraw(2, RED, &mac(1), 0);
    router.evpn_withdraw(2, RED, &ip_prefix("10.1.0.0/24"), 0);
    router.evpn_withdraw(2, RED, &listeners, 0);
    // A route the neighbor never sent: there is nothing to withdraw.
    router.evpn_withdraw(2, RED, &mac(7), 0);
    router.upkeep();
    // What the neighbors sent goes first, in the order it happened;
    // then what policy left of it, in the order of the tables.
    assert_eq!(
        read(&mut conn, 6).await,
        [
            format!("65002/pre -{host} label=0"),
            format!("65002/pre -{subnet} label=0"),
            format!("65002/pre -{group}"),
            format!("65002/post -{host} label=0"),
            format!("65002/post -{subnet} label=0"),
            format!("65002/post -{group}"),
        ]
    );
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_evpn.is_empty());
}

/// RFC 7911: a neighbor that sends path identifiers has each path of a
/// route reported under the one it gave, zero included, and withdrawn
/// under it. The identifier goes in front of the NLRI, as the neighbor
/// wrote it, in the dump and in what follows.
#[tokio::test]
async fn the_evpn_paths_of_a_neighbor_that_sends_path_identifiers_are_told_apart() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, true);
    router.shown(&station, &[(EVPN, PRE), (EVPN, POST)]);
    router.evpn_learn(RED, &mac(1), with_label(row(2, 0, "65002"), 100));
    router.evpn_learn(RED, &mac(1), with_label(row(2, 7, "65002 65009"), 100));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    let host = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";
    assert_eq!(
        read_add_path(&mut conn, 6).await,
        [
            format!("65002/pre +{host}#0 label=100 via 192.0.2.2 path=65002"),
            format!("65002/pre +{host}#7 label=100 via 192.0.2.2 path=65002 65009"),
            "65002/pre eor evpn".to_string(),
            format!("65002/post +{host}#0 label=100 via 192.0.2.2 path=65002"),
            format!("65002/post +{host}#7 label=100 via 192.0.2.2 path=65002 65009"),
            "65002/post eor evpn".to_string(),
        ]
    );

    // One more path, and one of the three goes: the others stay.
    router.evpn_learn(RED, &mac(1), with_label(row(2, 9, "65002 65010"), 100));
    router.upkeep();
    router.evpn_withdraw(2, RED, &mac(1), 7);
    router.upkeep();
    assert_eq!(
        read_add_path(&mut conn, 4).await,
        [
            format!("65002/pre +{host}#9 label=100 via 192.0.2.2 path=65002 65010"),
            format!("65002/post +{host}#9 label=100 via 192.0.2.2 path=65002 65010"),
            format!("65002/pre -{host}#7 label=0"),
            format!("65002/post -{host}#7 label=0"),
        ]
    );
    let held = &router.peers.get_by_idx(2).unwrap().adj_in.evpn[&rd(RED)];
    assert_eq!(held.0[&mac(1)].len(), 2);
}

/// RFC 9069 for EVPN: the Loc-RIB is announced with the family in its
/// OPEN, dumped with an End-of-RIB of its own, and followed. A route the
/// router originates is in it as one a neighbor sent is; an IPv6 next
/// hop is said as it is; and what is reported of a route is its selected
/// path — a better one that comes, the next one when that goes, and
/// nothing of a candidate that is not selected.
#[tokio::test]
async fn the_loc_rib_of_evpn_is_announced_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(V4, LOC), (EVPN, LOC)]);
    router.learn(2, "10.1.0.0/16", "65002 65009");
    router.evpn_accept(BLUE, &mac(1), with_label(row(2, 0, "65002"), 200));
    router.evpn_accept(RED, &mac(1), with_label(row(2, 0, "65002 65009"), 100));
    router.evpn_accept(
        RED,
        &ip_prefix("2001:db8:1::/64"),
        with_label(row_via(2, 0, "65002", "2001:db8::2"), 300),
    );
    // The router's own Inclusive Multicast route.
    let mut own = row_via(ORIGINATED_PEER, 0, "", "1.1.1.1");
    own.typ = BgpRibType::Originated;
    router.evpn_accept(RED, &imet("1.1.1.1"), own);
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
        [(Afi::Ip, Safi::Unicast), (Afi::L2vpn, Safi::Evpn)]
    );

    router.dump("c1").await;
    let host = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";
    assert_eq!(
        read(&mut conn, 7).await,
        [
            "loc +10.1.0.0/16 path=65002 65009".to_string(),
            "loc eor ipv4".to_string(),
            format!("loc +{host} label=100 via 192.0.2.2 path=65002 65009"),
            "loc +[65000:1][3]:[0]:[32]:[1.1.1.1] via 1.1.1.1 path=".to_string(),
            "loc +[65000:1][5]:[0]:[64]:[2001:db8:1::] label=300 via 2001:db8::2 path=65002"
                .to_string(),
            "loc +[65000:2][2]:[0]:[48]:[02:00:00:00:00:01] label=200 via 192.0.2.2 path=65002"
                .to_string(),
            "loc eor evpn".to_string(),
        ]
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 5);

    // Another neighbor has a shorter path to the host: it is selected.
    router.evpn_accept(RED, &mac(1), with_label(row(3, 0, "65003"), 110));
    router.upkeep();
    // The path that is no longer selected changes: nothing to say.
    router.evpn_accept(RED, &mac(1), with_label(row(2, 0, "65002 65009"), 120));
    router.upkeep();
    // The selected path has a second label now, and nothing else of it
    // changed.
    let mut second = with_label(row(3, 0, "65003"), 110);
    second.evpn_label2 = Some(5000);
    router.evpn_accept(RED, &mac(1), second);
    router.upkeep();
    // It goes: the route is by way of the first neighbor again. Then
    // that one goes too, and the route with it; the route of the same
    // MAC address under the other distinguisher stays.
    router.local_rib.remove_evpn(rd(RED), &mac(1), 0, 3);
    router.local_rib.select_best_path_evpn(&rd(RED), &mac(1));
    router.upkeep();
    router.local_rib.remove_evpn(rd(RED), &mac(1), 0, 2);
    router.local_rib.select_best_path_evpn(&rd(RED), &mac(1));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            format!("loc +{host} label=110 via 192.0.2.3 path=65003"),
            format!("loc +{host} label=110 label2=5000 via 192.0.2.3 path=65003"),
            format!("loc +{host} label=120 via 192.0.2.2 path=65002 65009"),
            format!("loc -{host} label=0"),
        ]
    );
    assert!(
        router.local_rib.evpn[&rd(BLUE)]
            .selected
            .contains_key(&mac(1))
    );
    assert!(router.local_rib.bmp_evpn.is_empty());

    // A turn in which a route changed twice says how it is at the end.
    router.evpn_accept(BLUE, &mac(2), with_label(row(2, 0, "65002"), 200));
    router.evpn_accept(BLUE, &mac(2), with_label(row(2, 0, "65002"), 201));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["loc +[65000:2][2]:[0]:[48]:[02:00:00:00:00:02] label=201 via 192.0.2.2 path=65002"]
    );
}

/// A dump is walked a chunk at a time, and a chunk ends where it ends:
/// in the middle of a distinguisher's table, at the end of one, or at
/// the end of the family. Every route is sent once, in the order of the
/// distinguishers and in each of its keys — in each of the three RIBs,
/// which are three tables.
#[tokio::test]
async fn the_dump_of_evpn_goes_on_from_one_table_into_the_next() {
    // More than a chunk in the first table, the rest of the second
    // chunk in the next two.
    let tables = [("65000:1", DUMP_CHUNK + 5), ("65000:2", 3), ("65000:3", 2)];
    for (view, whose) in [(PRE, "65002/pre"), (POST, "65002/post"), (LOC, "loc")] {
        let station = Station::new().await;
        let mut router = Router::new();
        router.evpn_neighbor(2, false);
        router.shown(&station, &[(EVPN, view)]);
        for (in_rd, routes) in tables {
            // The last first: the order is the table's, not the arrival's.
            for n in (0..routes).rev() {
                router.evpn_learn(in_rd, &mac(n), with_label(row(2, 0, "65002"), 100));
            }
        }
        router.upkeep();

        let mut conn = station.accept().await;
        assert_eq!(router.notice().await, "up");
        assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
        // The neighbor's Peer Up, and the Loc-RIB's where it is shown.
        let ups = if view == LOC { 2 } else { 1 };
        for _ in 0..ups {
            assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
        }
        router.dump("c1").await;
        let mut expected = Vec::new();
        for (in_rd, routes) in tables {
            for n in 0..routes {
                expected.push(format!(
                    "{whose} +[{in_rd}]{} label=100 via 192.0.2.2 path=65002",
                    mac(n)
                ));
            }
        }
        expected.push(format!("{whose} eor evpn"));
        assert_eq!(read(&mut conn, expected.len()).await, expected, "{view:?}");
    }
}

/// A route two neighbors send has a candidate path from each, and both
/// under the same path identifier: what policy left of the route is
/// told for each neighbor with its own path, a change in one is told
/// for that one, and a neighbor that withdraws takes its own away.
#[tokio::test]
async fn the_paths_two_neighbors_sent_of_an_evpn_route_are_each_its_own() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, false);
    router.evpn_neighbor(3, false);
    router.shown(&station, &[(EVPN, POST)]);
    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/post eor evpn", "65003/post eor evpn"]
    );
    let host = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";

    router.evpn_learn(RED, &mac(1), with_label(row(2, 0, "65002"), 100));
    router.evpn_learn(RED, &mac(1), with_label(row(3, 0, "65003"), 100));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("65002/post +{host} label=100 via 192.0.2.2 path=65002"),
            format!("65003/post +{host} label=100 via 192.0.2.3 path=65003"),
        ]
    );

    // The second neighbor's path changes; the first one's is as it was.
    router.evpn_learn(RED, &mac(1), with_label(row(3, 0, "65003 65009"), 100));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        [format!(
            "65003/post +{host} label=100 via 192.0.2.3 path=65003 65009"
        )]
    );

    // The first neighbor withdraws, then the second.
    router.evpn_withdraw(2, RED, &mac(1), 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        [format!("65002/post -{host} label=0")]
    );
    router.evpn_withdraw(3, RED, &mac(1), 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        [format!("65003/post -{host} label=0")]
    );
}

/// The tables say which routes changed in a turn of the BGP task, not
/// how often: a route that changed twice is told once, as it is at the
/// end of the turn — in what policy left of it and in the Loc-RIB.
#[tokio::test]
async fn an_evpn_route_that_changes_twice_in_a_turn_is_told_once() {
    for (view, whose) in [(POST, "65002/post"), (LOC, "loc")] {
        let station = Station::new().await;
        let mut router = Router::new();
        router.evpn_neighbor(2, false);
        router.shown(&station, &[(EVPN, view)]);
        let mut conn = station.accept().await;
        assert_eq!(router.notice().await, "up");
        assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
        // The neighbor's Peer Up, and the Loc-RIB's where it is shown.
        let ups = if view == LOC { 2 } else { 1 };
        for _ in 0..ups {
            assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
        }
        router.dump("c1").await;
        assert_eq!(read(&mut conn, 1).await, [format!("{whose} eor evpn")]);

        // Learned, and learned again with another label, in one turn.
        router.evpn_learn(RED, &mac(1), with_label(row(2, 0, "65002"), 100));
        router.evpn_learn(RED, &mac(1), with_label(row(2, 0, "65002"), 101));
        router.upkeep();
        // What the next turn tells is right behind it.
        router.evpn_learn(RED, &mac(2), with_label(row(2, 0, "65002"), 100));
        router.upkeep();
        let told = |n, label| {
            format!(
                "{whose} +[{RED}]{} label={label} via 192.0.2.2 path=65002",
                mac(n)
            )
        };
        assert_eq!(
            read(&mut conn, 2).await,
            [told(1, 101), told(2, 100)],
            "{view:?}"
        );
    }
}

/// What policy left of the neighbors' routes is read from the table of
/// the candidate paths, where the paths that are nobody's — the routes
/// the router originates — are too. A chunk of the walk in which no
/// path is a neighbor's sends nothing and does not end the dump: the
/// neighbor's routes behind it are sent, and then its End-of-RIB.
#[tokio::test]
async fn the_dump_of_what_policy_left_of_evpn_goes_on_past_the_routers_own_routes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, false);
    router.shown(&station, &[(EVPN, POST)]);
    // A chunk of routes the router originates, then the neighbor's.
    let mut own = with_label(row_via(ORIGINATED_PEER, 0, "", "1.1.1.1"), 100);
    own.typ = BgpRibType::Originated;
    for n in 0..DUMP_CHUNK {
        router.evpn_accept(RED, &mac(n), own.clone());
    }
    let learned = DUMP_CHUNK..DUMP_CHUNK + 3;
    for n in learned.clone() {
        router.evpn_learn(RED, &mac(n), with_label(row(2, 0, "65002"), 100));
    }
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    let mut expected: Vec<String> = learned
        .map(|n| {
            format!(
                "65002/post +[{RED}]{} label=100 via 192.0.2.2 path=65002",
                mac(n)
            )
        })
        .collect();
    expected.push("65002/post eor evpn".into());
    assert_eq!(read(&mut conn, expected.len()).await, expected);
}

/// A session is shown the views of EVPN it was configured for and no
/// other: the tables note what a view takes, and nothing while nobody
/// is shown it. With the Loc-RIB alone the selected paths are noted and
/// reported; what the neighbor sent and what policy left of it are not.
#[tokio::test]
async fn an_evpn_view_that_is_not_shown_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, false);
    assert_eq!(router.evpn_noted(), [false; 3]);
    // A route that is there before anybody is shown the family.
    router.evpn_learn(RED, &mac(1), with_label(row(2, 0, "65002"), 100));
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_evpn.is_empty());

    // Another family in every view: EVPN is still nobody's.
    let mut other = Router::new();
    other.shown(&Station::new().await, &[(V4, PRE), (V4, POST), (V4, LOC)]);
    assert_eq!(other.evpn_noted(), [false; 3]);

    router.shown(&station, &[(EVPN, LOC)]);
    assert_eq!(router.evpn_noted(), [false, false, true]);
    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    // The neighbor's Peer Up, then the Loc-RIB's.
    assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("the Loc-RIB's Peer Up");
    };
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    assert_eq!(open.bgp_cap.mp.len(), 1);
    router.dump("c1").await;

    router.evpn_learn(RED, &mac(2), with_label(row(2, 0, "65002"), 100));
    router.learn(2, "10.1.0.0/16", "65002");
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_evpn.candidates.is_empty());
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "loc +[65000:1][2]:[0]:[48]:[02:00:00:00:00:01] label=100 via 192.0.2.2 path=65002",
            "loc eor evpn",
            "loc +[65000:1][2]:[0]:[48]:[02:00:00:00:00:02] label=100 via 192.0.2.2 path=65002",
        ]
    );

    // The two views of what the neighbor sends, and not the Loc-RIB.
    router.bmp.targets.clear();
    router.add("c1", showing(station.port(), &[(EVPN, PRE)]));
    router
        .bmp
        .watch_ribs(&mut router.shard, &mut router.local_rib);
    assert_eq!(router.evpn_noted(), [true, false, false]);
    router.add("c2", showing(station.port(), &[(EVPN, POST)]));
    router
        .bmp
        .watch_ribs(&mut router.shard, &mut router.local_rib);
    assert_eq!(router.evpn_noted(), [true, true, false]);

    // Nobody is shown it: the tables note nothing.
    router.bmp.targets.clear();
    router
        .bmp
        .watch_ribs(&mut router.shard, &mut router.local_rib);
    assert_eq!(router.evpn_noted(), [false; 3]);
    router.evpn_learn(RED, &mac(3), with_label(row(2, 0, "65002"), 100));
    router.evpn_withdraw(2, RED, &mac(1), 0);
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_evpn.is_empty());
}

/// What a turn changed in the EVPN tables is taken whether or not a
/// session is there to be told: the tables have it, and the dump of the
/// next session finds it there — once.
#[tokio::test]
async fn what_changes_in_evpn_with_no_session_is_in_the_dump_and_not_told_twice() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, false);
    router.shown(&station, &[(EVPN, PRE), (EVPN, POST), (EVPN, LOC)]);
    router.evpn_learn(RED, &mac(1), with_label(row(2, 0, "65002"), 100));
    assert!(!router.shard.bmp_received.is_empty());
    assert!(!router.local_rib.bmp_evpn.is_empty());
    router.upkeep();
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_evpn.is_empty());

    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    for _ in 0..2 {
        assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
    }
    router.dump("c1").await;
    let host = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";
    assert_eq!(
        read(&mut conn, 6).await,
        [
            format!("65002/pre +{host} label=100 via 192.0.2.2 path=65002"),
            "65002/pre eor evpn".to_string(),
            format!("65002/post +{host} label=100 via 192.0.2.2 path=65002"),
            "65002/post eor evpn".to_string(),
            format!("loc +{host} label=100 via 192.0.2.2 path=65002"),
            "loc eor evpn".to_string(),
        ]
    );

    // The next message is the next change.
    router.evpn_withdraw(2, RED, &mac(1), 0);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre -{host} label=0"),
            format!("65002/post -{host} label=0"),
            format!("loc -{host} label=0"),
        ]
    );
}

/// A candidate path that is nobody's — a route the router originates —
/// is in no neighbor's RIB: what policy left of the neighbors' routes
/// does not have it, in the dump or after.
#[tokio::test]
async fn an_originated_evpn_route_is_in_no_neighbors_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.evpn_neighbor(2, false);
    router.shown(&station, &[(EVPN, POST)]);
    let mut own = row_via(ORIGINATED_PEER, 0, "", "1.1.1.1");
    own.typ = BgpRibType::Originated;
    router.evpn_accept(RED, &imet("1.1.1.1"), own.clone());
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    router.evpn_accept(RED, &mac(1), with_label(own, 100));
    router.evpn_learn(RED, &imet("192.0.2.2"), row(2, 0, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/post eor evpn",
            "65002/post +[65000:1][3]:[0]:[32]:[192.0.2.2] via 192.0.2.2 path=65002",
        ]
    );
}

/// RFC 9069 §5.6: the Loc-RIB's report counts EVPN in the tables of
/// every distinguisher, each route once however many paths it has. The
/// same MAC address under two distinguishers is two routes.
#[test]
fn the_loc_rib_counts_evpn_over_its_distinguishers() {
    let mut router = Router::new();
    router.learn(2, "10.1.0.0/16", "65002");
    router.evpn_accept(RED, &mac(1), with_label(row(2, 0, "65002"), 100));
    router.evpn_accept(RED, &mac(1), with_label(row(3, 0, "65003 65009"), 100));
    router.evpn_accept(RED, &imet("192.0.2.2"), row(2, 0, "65002"));
    router.evpn_accept(BLUE, &mac(1), with_label(row(2, 0, "65002"), 200));

    let ribs = Ribs::new(&router.shard, &router.local_rib, &router.peers);
    assert_eq!(
        stats::loc_rib(ribs, &[V4, EVPN]),
        [
            Stat::LocRib(4),
            Stat::LocRibFamily {
                afi: 1,
                safi: 1,
                routes: 1
            },
            Stat::LocRibFamily {
                afi: 25,
                safi: 70,
                routes: 3
            },
        ]
    );
    // Without the tables there is nothing of the family to count.
    assert_eq!(
        stats::loc_rib(&router.shard, &[EVPN]),
        [
            Stat::LocRib(0),
            Stat::LocRibFamily {
                afi: 25,
                safi: 70,
                routes: 0
            },
        ]
    );
}

/// RFC 8671: what a neighbor is sent of EVPN — a table for each
/// distinguisher, the NLRI put together from the row as it is for the
/// other views, each path under its own identifier for a neighbor that
/// is sent them.
#[tokio::test]
async fn what_a_neighbor_is_sent_of_evpn_is_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(EVPN, OUT)]);
    router.sent_neighbor(2, PeerFamilies::default().with(EVPN, Some(false)));
    router.sent_neighbor(
        3,
        PeerFamilies::default()
            .with(EVPN, Some(false))
            .with_sent(EVPN),
    );
    // The Loc-RIB's candidate `id` from neighbor 9, as it goes out.
    let sent = |id: u32, path: &str, label: u32| {
        let mut sent = with_label(row(9, 0, path), label);
        sent.local_id = id;
        sent
    };
    for (ident, add_path) in [(2, false), (3, true)] {
        let adj_out = &mut router.sent_to(ident).adj_out;
        adj_out.record_out_evpn(rd(RED), mac(1), sent(1, "65001 65009", 100), add_path);
        adj_out.record_out_evpn(rd(RED), mac(1), sent(2, "65001 65008", 100), add_path);
        adj_out.record_out_evpn(rd(BLUE), imet("192.0.2.9"), sent(3, "65001", 0), add_path);
    }
    router.sent_upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    // The one path the plain neighbor holds for the route: the last.
    let host = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";
    let flood = "[65000:2][3]:[0]:[32]:[192.0.2.9]";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/out +{host} label=100 via 192.0.2.9 path=65001 65008"),
            format!("65002/out +{flood} via 192.0.2.9 path=65001"),
            "65002/out eor evpn".to_string(),
        ]
    );
    assert_eq!(
        read_add_path(&mut conn, 4).await,
        [
            format!("65003/out +{host}#1 label=100 via 192.0.2.9 path=65001 65009"),
            format!("65003/out +{host}#2 label=100 via 192.0.2.9 path=65001 65008"),
            format!("65003/out +{flood}#3 via 192.0.2.9 path=65001"),
            "65003/out eor evpn".to_string(),
        ]
    );

    // One path of two is withdrawn from the neighbor with identifiers;
    // the route from the one without, and a route under a new
    // distinguisher is sent it.
    router.sent_to(3).adj_out.remove_evpn(rd(RED), &mac(1), 1);
    router.sent_upkeep();
    assert_eq!(
        read_add_path(&mut conn, 1).await,
        [format!("65003/out -{host}#1 label=0")]
    );
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.remove_evpn(rd(RED), &mac(1), 0);
    adj_out.record_out_evpn(rd("65000:3"), mac(2), sent(4, "65001", 200), false);
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("65002/out -{host} label=0"),
            "65002/out +[65000:3][2]:[0]:[48]:[02:00:00:00:00:02] label=200 via 192.0.2.9 path=65001"
                .to_string(),
        ]
    );
    let peer = router.peers.get_by_idx(3).unwrap();
    assert_eq!(super::super::adj_rib_out::routes(peer, EVPN, true), 2);
}

mod instance {
    use bgp_packet::{
        AfiSafi, BgpCap, CapMultiProtocol, EvpnMac, EvpnRoute, EvpnSmet, MpReachAttr,
        MpUnreachAttr, UpdatePacket,
    };
    use bytes::BytesMut;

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

    /// The MAC/IP route of the MAC address 02:00:00:00:00:`n` under
    /// 65000:1, as the neighbor writes it: under `label`, and with the
    /// second label a symmetric IRB route has.
    fn host(n: u8, label: u32, label2: Option<u32>) -> EvpnRoute {
        EvpnRoute::Mac(EvpnMac {
            id: 0,
            rd: rd(RED),
            esi: [0; 10],
            ether_tag: 0,
            mac: [2, 0, 0, 0, 0, n],
            ip: None,
            vni: label,
            label2,
        })
    }

    /// The Selective Multicast route of the receivers of 239.1.1.1
    /// behind 192.0.2.9, with the Flags octet `flags`.
    fn listeners(flags: u8) -> EvpnRoute {
        EvpnRoute::Smet(EvpnSmet {
            id: 0,
            rd: rd(RED),
            ether_tag: 0,
            src: None,
            grp: "239.1.1.1".parse().unwrap(),
            orig: "192.0.2.9".parse().unwrap(),
            flags,
        })
    }

    /// An UPDATE as the neighbor sends it: one EVPN route, AS path
    /// 65002, next hop `nexthop`.
    fn update(route: EvpnRoute, nexthop: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            ..Default::default()
        });
        packet.mp_update = Some(MpReachAttr::Evpn {
            snpa: 0,
            nhop: nexthop.parse().unwrap(),
            updates: vec![route],
        });
        packet.try_emit().unwrap()
    }

    fn withdraw(route: EvpnRoute) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Evpn(vec![route]));
        packet.try_emit().unwrap()
    }

    /// The path the neighbor's Adj-RIB-In holds for `prefix`.
    fn received<'a>(bgp: &'a Bgp, prefix: &EvpnPrefix) -> Option<&'a BgpRib> {
        let held = neighbor(bgp).adj_in.evpn.get(&rd(RED))?;
        held.0.get(prefix)?.first()
    }

    /// Whether the neighbor has a candidate path for `prefix`.
    fn accepted(bgp: &Bgp, prefix: &EvpnPrefix) -> bool {
        let table = bgp.local_rib.evpn.get(&rd(RED));
        table.is_some_and(|table| table.cands.get(prefix).is_some_and(|rows| !rows.is_empty()))
    }

    /// The neighbor, which is configured, is to carry EVPN, and its
    /// OPEN offers it next to IPv4 unicast.
    async fn evpn_session(bgp: &mut Bgp) -> super::super::instance::Far {
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(bgp, enabled, &[NEIGHBOR, "evpn", "true"]);
        let mut caps = BgpCap::default();
        for (afi, safi) in [(Afi::Ip, Safi::Unicast), (Afi::L2vpn, Safi::Evpn)] {
            let family = AfiSafi::new(afi, safi);
            caps.mp.insert(family, CapMultiProtocol::new(&afi, &safi));
        }
        let (far, _, _) = session_comes_up_with(bgp, caps).await;
        assert!(neighbor(bgp).is_afi_safi(Afi::L2vpn, Safi::Evpn));
        far
    }

    /// What follows EVPN is switched on by the views that are
    /// configured, a view at a time, under the name the family has
    /// under `router bgp afi-safi`.
    #[tokio::test]
    async fn the_evpn_tables_note_changes_only_while_a_target_is_shown_them() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        // Who the router is: without it there is no Loc-RIB to follow.
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        target_to(&mut bgp, &station);
        let noted = |bgp: &Bgp| {
            [
                bgp.shard.bmp_received.is_enabled(EVPN),
                bgp.local_rib.bmp_evpn.candidates.is_recording(),
                bgp.local_rib.bmp_evpn.selected.is_enabled(),
            ]
        };
        assert_eq!(noted(&bgp), [false; 3]);

        view(&mut bgp, "evpn", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, false]);

        view(&mut bgp, "evpn", "loc-rib");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, true]);

        view(&mut bgp, "evpn", "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true; 3]);
        let staged = &bgp.bmp.targets["c1"].config;
        assert_eq!(staged.families(PRE), [EVPN]);
        assert_eq!(staged.families(POST), [EVPN]);
        assert_eq!(staged.loc_rib_families(), [EVPN]);
        // Unicast is another family: nothing of it is noted.
        assert!(!bgp.shard.bmp_received.is_enabled(V4));
        assert!(!bgp.shard.v4.4.is_enabled() && !bgp.shard.v4.5.is_recording());

        config(
            &mut bgp,
            ConfigOp::Delete,
            "/router/bgp/bmp/target",
            &["c1"],
        );
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [false; 3]);
    }

    /// The whole way: an EVPN route off a real connection is reported
    /// as received, as accepted and as selected, with what its NLRI
    /// says beside the key and by way of the next hop the neighbor gave
    /// it; so is a change of what the NLRI says and nothing else, and
    /// its withdrawal. A route sent again as it is says nothing. The
    /// session's end is one Peer Down: the sweep says nothing route by
    /// route of what the neighbor sent and of what policy left of it,
    /// and the Loc-RIB says what it lost.
    #[tokio::test]
    async fn a_received_evpn_route_is_reported_in_every_rib() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        view(&mut bgp, "evpn", "adj-rib-in-pre");
        view(&mut bgp, "evpn", "adj-rib-in-post");
        view(&mut bgp, "evpn", "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001");
        dump(&mut bgp).await;
        assert_eq!(read(&mut conn, 1).await, ["loc eor evpn"]);

        let mut far = evpn_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        let all = |what: &str| {
            [
                format!("65002/pre {what}"),
                format!("65002/post {what}"),
                format!("loc {what}"),
            ]
        };
        let name = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";

        far.send(&update(host(1, 100, None), "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &mac(1))).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all(&format!("+{name} label=100 via 192.0.2.9 path=65002"))
        );

        // The same route again, which says nothing; then with a second
        // label, and nothing else of it another.
        far.send(&update(host(1, 100, None), "192.0.2.9")).await;
        far.send(&update(host(1, 100, Some(5000)), "192.0.2.9"))
            .await;
        run_until(&mut bgp, |bgp| {
            received(bgp, &mac(1)).is_some_and(|row| row.evpn_label2 == Some(5000))
        })
        .await;
        assert_eq!(
            read(&mut conn, 3).await,
            all(&format!(
                "+{name} label=100 label2=5000 via 192.0.2.9 path=65002"
            ))
        );

        // RFC 9251 §9.1: the flags of a Selective Multicast route are
        // reported as the neighbor wrote them.
        let group = smet("239.1.1.1", "192.0.2.9");
        far.send(&update(listeners(0x06), "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &group)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all(
                "+[65000:1][6]:[0]:[0]:[*]:[32]:[239.1.1.1]:[32]:[192.0.2.9] flags=6 \
                 via 192.0.2.9 path=65002"
            )
        );

        far.send(&withdraw(host(1, 0, None))).await;
        run_until(&mut bgp, |bgp| !accepted(bgp, &mac(1))).await;
        assert_eq!(read(&mut conn, 3).await, all(&format!("-{name} label=0")));
        // A withdrawal of what is not there says nothing: the next
        // message is the next route.
        far.send(&withdraw(host(1, 0, None))).await;

        // A route is held, and selected, when the session ends.
        far.send(&update(host(2, 100, None), "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &mac(2))).await;
        let other = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:02]";
        assert_eq!(
            read(&mut conn, 3).await,
            all(&format!("+{other} label=100 via 192.0.2.9 path=65002"))
        );
        close_with_notification(&mut bgp);
        assert!(!accepted(&bgp, &mac(2)) && !accepted(&bgp, &group));
        assert!(received(&bgp, &mac(2)).is_none());
        assert!(bgp.shard.bmp_received.is_empty(), "the sweep was noted");
        assert!(
            bgp.local_rib.bmp_evpn.candidates.is_empty(),
            "the sweep was noted"
        );
        bgp.event_upkeep();
        assert!(bgp.local_rib.bmp_evpn.candidates.is_recording());
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "down 65002".to_string(),
                format!("loc -{other} label=0"),
                "loc -[65000:1][6]:[0]:[0]:[*]:[32]:[239.1.1.1]:[32]:[192.0.2.9]".to_string(),
            ]
        );
    }

    /// What is reported before policy is what the neighbor's Adj-RIB-In
    /// holds, and the router does not keep there an EVPN route it turns
    /// down: one of its own that comes back, here by its next hop, is
    /// put in and taken out again. So it is reported: announced, then
    /// withdrawn. No other RIB had it.
    #[tokio::test]
    async fn an_evpn_route_the_router_turns_down_is_announced_and_withdrawn() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        view(&mut bgp, "evpn", "adj-rib-in-pre");
        view(&mut bgp, "evpn", "adj-rib-in-post");
        view(&mut bgp, "evpn", "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001");
        dump(&mut bgp).await;
        assert_eq!(read(&mut conn, 1).await, ["loc eor evpn"]);
        let mut far = evpn_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        // The next hop is one of the router's own VTEPs.
        bgp.local_rib
            .evpn_vteps
            .insert("192.0.2.200".parse().unwrap());
        far.send(&update(host(1, 100, None), "192.0.2.200")).await;
        // And a route of somebody else's, to see the end of the first.
        far.send(&update(host(2, 100, None), "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &mac(2))).await;
        assert!(received(&bgp, &mac(1)).is_none());
        assert!(!accepted(&bgp, &mac(1)));
        let own = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";
        let other = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:02]";
        assert_eq!(
            read(&mut conn, 5).await,
            [
                format!("65002/pre +{own} label=100 via 192.0.2.200 path=65002"),
                format!("65002/pre -{own} label=0"),
                format!("65002/pre +{other} label=100 via 192.0.2.9 path=65002"),
                format!("65002/post +{other} label=100 via 192.0.2.9 path=65002"),
                format!("loc +{other} label=100 via 192.0.2.9 path=65002"),
            ]
        );
    }

    /// The dump of a session that opens later has what the neighbor
    /// sent, what policy left of it and what the router selected, as
    /// the loop's turn hands the tables to it.
    #[tokio::test]
    async fn a_session_that_opens_later_is_dumped_the_evpn_tables() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        let mut far = evpn_session(&mut bgp).await;
        far.send(&update(host(1, 100, Some(5000)), "192.0.2.9"))
            .await;
        run_until(&mut bgp, |bgp| accepted(bgp, &mac(1))).await;

        target_to(&mut bgp, &station);
        view(&mut bgp, "evpn", "adj-rib-in-pre");
        view(&mut bgp, "evpn", "adj-rib-in-post");
        view(&mut bgp, "evpn", "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        dump(&mut bgp).await;
        let name = "[65000:1][2]:[0]:[48]:[02:00:00:00:00:01]";
        let what = format!("+{name} label=100 label2=5000 via 192.0.2.9 path=65002");
        let mut all = read(&mut conn, 8).await;
        // The two Peer Ups come in the order the session took them.
        all[..2].sort();
        assert_eq!(
            all,
            [
                "up 65001".to_string(),
                "up 65002".to_string(),
                format!("65002/pre {what}"),
                "65002/pre eor evpn".to_string(),
                format!("65002/post {what}"),
                "65002/post eor evpn".to_string(),
                format!("loc {what}"),
                "loc eor evpn".to_string(),
            ]
        );

        // A round of Statistics Reports comes due, and the loop takes
        // the notice: the neighbor's report counts EVPN in what it
        // sent, the Loc-RIB's in what is selected.
        let (id, session) = (
            bgp.bmp.targets["c1"].id,
            bgp.bmp.targets["c1"].session().unwrap(),
        );
        bgp.process_msg(crate::bgp::inst::Message::Bmp(BmpNotice::StatsDue {
            target: "c1".to_string(),
            id,
            session,
        }));
        let mut of_evpn = Vec::new();
        for _ in 0..2 {
            let BmpMessage::StatisticsReport(report) = conn.expect().await else {
                panic!("a Statistics Report");
            };
            of_evpn.extend(report.stats.into_iter().filter(|stat| {
                matches!(
                    stat,
                    Stat::AdjRibInFamily { afi: 25, .. } | Stat::LocRibFamily { afi: 25, .. }
                )
            }));
        }
        assert_eq!(
            of_evpn,
            [
                Stat::AdjRibInFamily {
                    afi: 25,
                    safi: 70,
                    routes: 1
                },
                Stat::LocRibFamily {
                    afi: 25,
                    safi: 70,
                    routes: 1
                },
            ]
        );
    }
}
