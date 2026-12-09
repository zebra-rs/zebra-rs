//! BGP Link-State (RFC 9552): the three views of its one family, their
//! dumps and their changes. The objects of a topology — nodes, links,
//! prefixes — are in one table, each its own key; what is known of an
//! object is in the BGP-LS Attribute of its path, and a path is another
//! when that is. The router's own objects, which IS-IS gives it, are in
//! the Loc-RIB and in no neighbor's RIB.

use std::str::FromStr;
use std::sync::Arc;

use bgp_packet::{
    Afi, As4Path, BgpAttr, BgpLsAttr, BgpLsNlri, BgpNexthop, LsLinkDescriptor, LsLinkNlri,
    LsNodeDescSub, LsNodeDescriptor, LsNodeNlri, LsPrefixDescriptor, LsPrefixNlri, LsProtocolId,
    OpenPacket, Origin, Safi,
};
use bmp_packet::Stat;
use ipnet::IpNet;

use crate::bgp::route::{BgpRib, BgpRibType, route_bgpls_originate};
use crate::bgp::store::BgpAttrStore;

use super::super::config::{BmpView, BmpViews};
use super::super::event::PeerFamilies;
use super::super::loc_rib::DUMP_CHUNK;
use super::super::stats;
use super::adj_rib_in::{opened, read, said};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const LS: BmpFamily = BmpFamily::LinkState;
const PRE: BmpView = BmpView::PrePolicy;
const POST: BmpView = BmpView::PostPolicy;
const LOC: BmpView = BmpView::LocRib;
const OUT: BmpView = BmpView::OutPost;

/// The TLV of the BGP-LS Attribute that says a node's name (RFC 9552
/// §5.3.1.3), and the one that says a link's IGP metric (§5.3.2.4).
const NODE_NAME: u16 = 1026;
const IGP_METRIC: u16 = 1095;

/// The IS-IS router `n` as a descriptor names it: by its system id.
fn at(n: usize) -> LsNodeDescriptor {
    LsNodeDescriptor {
        subs: vec![LsNodeDescSub::IgpRouterId(vec![
            0,
            0,
            0,
            0,
            (n >> 8) as u8,
            n as u8,
        ])],
    }
}

/// The node `n` of the level-2 topology.
fn node(n: usize) -> BgpLsNlri {
    BgpLsNlri::Node(LsNodeNlri {
        protocol_id: LsProtocolId::IsisL2,
        identifier: 0,
        local_node: at(n),
    })
}

/// The link from the node `from` to the node `to`, at 10.0.`from`.`to`.
fn link(from: u8, to: u8) -> BgpLsNlri {
    BgpLsNlri::Link(LsLinkNlri {
        protocol_id: LsProtocolId::IsisL2,
        identifier: 0,
        local_node: at(from.into()),
        remote_node: at(to.into()),
        link_descs: vec![LsLinkDescriptor::Ipv4InterfaceAddr(Ipv4Addr::new(
            10, 0, from, to,
        ))],
    })
}

/// The prefix `prefix` the node `n` reaches: an IPv4 Prefix object or
/// an IPv6 one, as `prefix` is.
fn prefix(n: usize, prefix: &str) -> BgpLsNlri {
    let net: IpNet = prefix.parse().unwrap();
    let octets = match net.network() {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    };
    let reach = LsPrefixDescriptor::IpReachability {
        prefix_len: net.prefix_len(),
        prefix: octets[..usize::from(net.prefix_len()).div_ceil(8)].to_vec(),
    };
    let object = LsPrefixNlri {
        protocol_id: LsProtocolId::IsisL2,
        identifier: 0,
        local_node: at(n),
        prefix_descs: vec![reach],
    };
    match net {
        IpNet::V4(_) => BgpLsNlri::Ipv4Prefix(object),
        IpNet::V6(_) => BgpLsNlri::Ipv6Prefix(object),
    }
}

/// A path of a Link-State object from `ident` with AS path `path`, by
/// way of `via` — as the receive path makes the row
/// (`route_bgpls_update`): the next hop of the MP_REACH is in the
/// attributes, and there is no path identifier.
fn row_via(ident: usize, path: &str, via: &str) -> BgpRib {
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
        0,
        0,
        &attr,
        None,
        None,
        false,
    )
}

/// [`row_via`] the neighbor itself, at 192.0.2.`ident`.
fn row(ident: usize, path: &str) -> BgpRib {
    row_via(ident, path, &format!("192.0.2.{ident}"))
}

/// The same path saying `value` of its object in the TLV `typ` of the
/// BGP-LS Attribute, behind what it says already.
fn saying(mut row: BgpRib, typ: u16, value: &[u8]) -> BgpRib {
    let mut attr = BgpAttr::clone(&row.attr);
    attr.bgp_ls
        .get_or_insert_with(BgpLsAttr::new)
        .push(typ, value.to_vec());
    row.attr = Arc::new(attr);
    row
}

impl Router {
    /// The neighbor `row` is from sends it for `object`: into its
    /// Adj-RIB-In, as the receive path puts it there
    /// (`route_bgpls_update`).
    fn ls_receive(&mut self, object: &BgpLsNlri, row: &BgpRib) {
        let peer = self.peers.get_mut_by_idx(row.ident).unwrap();
        let old = peer.adj_in.add_bgpls(object.clone(), row.clone());
        self.shard
            .bmp_received
            .added_named(row.ident, LS, object, old.as_ref(), row);
    }

    /// `row` is a candidate path of `object`, and selected when it is
    /// the best there is.
    fn ls_accept(&mut self, object: &BgpLsNlri, row: BgpRib) {
        self.local_rib.update_bgpls(object.clone(), row);
    }

    /// Both: there is no policy between the two.
    fn ls_learn(&mut self, object: &BgpLsNlri, row: BgpRib) {
        self.ls_receive(object, &row);
        self.ls_accept(object, row);
    }

    /// The neighbor withdraws `object` (`route_bgpls_withdraw`).
    fn ls_withdraw(&mut self, ident: usize, object: &BgpLsNlri) {
        let peer = self.peers.get_mut_by_idx(ident).unwrap();
        if peer.adj_in.remove_bgpls(object, 0).is_some() {
            self.shard.bmp_received.removed_named(ident, LS, object, 0);
        }
        self.local_rib.remove_bgpls(object, 0, ident);
        self.local_rib.select_best_path_bgpls(object);
    }

    /// The router has `object` of its own, saying `said` of it: as
    /// IS-IS hands it over (`route_bgpls_originate`).
    fn ls_originate(&mut self, object: &BgpLsNlri, said: &[(u16, &[u8])]) {
        let mut attr = BgpLsAttr::new();
        for (typ, value) in said {
            attr.push(*typ, value.to_vec());
        }
        let mut store = BgpAttrStore::new();
        route_bgpls_originate(object.clone(), attr, &mut self.local_rib, &mut store);
    }

    /// What the tables note of Link-State: what a neighbor sends, the
    /// candidate paths that change, the selected ones that do.
    fn ls_noted(&mut self) -> [bool; 3] {
        let journal = &self.local_rib.bmp_link_state;
        [
            self.shard.bmp_received.is_enabled(LS),
            journal.candidates.is_recording(),
            journal.selected.is_enabled(),
        ]
    }
}

/// RFC 7854 §3.3 for BGP Link-State: the session opens with what each
/// neighbor sent of it and what was left of that, each closed by the
/// End-of-RIB of the family — for the neighbors whose session carries
/// it. An object is in an UPDATE of AFI 16388, SAFI 71, by way of the
/// next hop its neighbor gave, of either address family, and with the
/// BGP-LS Attribute its path has; the objects come in the order the
/// table has them: nodes, links, IPv4 prefixes, IPv6 prefixes.
#[tokio::test]
async fn a_session_opens_with_the_link_state_objects_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(LS, false)]);
    router.held_neighbor(3, &[(LS, false)]);
    // Unicast alone: nothing of this neighbor is in the dump.
    router.neighbor(4, PeerFamilies::new(Some(false), None));
    router.shown(&station, &[(LS, PRE), (LS, POST)]);
    // The last of the table first: the dump goes by the table.
    router.ls_learn(&prefix(1, "2001:db8:1::/64"), row(2, "65002"));
    router.ls_learn(&prefix(1, "10.1.0.0/24"), row(2, "65002"));
    router.ls_learn(
        &link(1, 2),
        saying(row(2, "65002"), IGP_METRIC, &[0, 0, 10]),
    );
    router.ls_learn(&node(2), row(2, "65002"));
    router.ls_learn(&node(1), saying(row(2, "65002"), NODE_NAME, b"r1"));
    // This one is in the Adj-RIB-In and no candidate.
    router.ls_receive(&node(9), &row(2, "65002"));
    router.ls_learn(&node(1), row_via(3, "65003", "2001:db8::3"));
    // A unicast route is a route of another family.
    router.learn(2, "10.1.0.0/16", "65002 65009");
    // The turn ends with no session: there is nobody to tell.
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003, 65004]).await;
    router.dump("c1").await;
    let via = "via 192.0.2.2 path=65002";
    let r1 = "Node proto=IsisL2 [router-id 0000.0000.0001]";
    let own: Vec<String> = [
        format!("+{r1} {via} ls=1026:7231"),
        format!("+Node proto=IsisL2 [router-id 0000.0000.0002] {via}"),
        format!(
            "+Link proto=IsisL2 [router-id 0000.0000.0001] -> [router-id 0000.0000.0002] \
             {{ipv4-iface 10.0.1.2}} {via} ls=1095:00000a"
        ),
        format!("+IPv4-Prefix proto=IsisL2 [router-id 0000.0000.0001] 10.1.0.0/24 {via}"),
        format!("+IPv6-Prefix proto=IsisL2 [router-id 0000.0000.0001] 2001:db8:1::/64 {via}"),
    ]
    .into();
    let mut all: Vec<String> = Vec::new();
    all.push(format!("65002/pre {}", own[0]));
    all.push(format!("65002/pre {}", own[1]));
    all.push(format!(
        "65002/pre +Node proto=IsisL2 [router-id 0000.0000.0009] {via}"
    ));
    all.extend(own[2..].iter().map(|object| format!("65002/pre {object}")));
    all.push("65002/pre eor link-state".to_string());
    all.push(format!("65003/pre +{r1} via 2001:db8::3 path=65003"));
    all.push("65003/pre eor link-state".to_string());
    // What was left of it: every candidate path, whoever it is from,
    // then the End-of-RIB of each neighbor that carries the family.
    all.push(format!("65002/post {}", own[0]));
    all.push(format!("65003/post +{r1} via 2001:db8::3 path=65003"));
    all.extend(own[1..].iter().map(|object| format!("65002/post {object}")));
    all.push("65002/post eor link-state".to_string());
    all.push("65003/post eor link-state".to_string());
    assert_eq!(read(&mut conn, all.len()).await, all);
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 13)));

    // Nothing else was sent: the next message is the next change.
    router.ls_withdraw(2, &node(9));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/pre -Node proto=IsisL2 [router-id 0000.0000.0009]"]
    );
}

/// After the dump each change to a neighbor's objects is reported, in
/// both RIBs. An object's path is another when its BGP-LS Attribute is
/// — which is where a link's metric and a node's name are, and what
/// most changes of a topology change — as much as when its next hop or
/// another attribute is; one that is sent again as it is, is not
/// reported.
#[tokio::test]
async fn what_a_neighbor_sends_of_link_state_is_reported_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(LS, false)]);
    router.shown(&station, &[(LS, PRE), (LS, POST)]);
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/pre eor link-state", "65002/post eor link-state"]
    );
    let both = |what: &str| [format!("65002/pre {what}"), format!("65002/post {what}")];
    let name = "Link proto=IsisL2 [router-id 0000.0000.0001] -> [router-id 0000.0000.0002] \
                {ipv4-iface 10.0.1.2}";
    let via = "via 192.0.2.2 path=65002";

    let wire = link(1, 2);
    let metric = |metric: u8| saying(row(2, "65002"), IGP_METRIC, &[0, 0, metric]);
    router.ls_learn(&wire, metric(10));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!("+{name} {via} ls=1095:00000a"))
    );

    // The same object again: nothing. Then the link has another metric,
    // and nothing else of its path is another.
    router.ls_learn(&wire, metric(10));
    router.upkeep();
    router.ls_learn(&wire, metric(20));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!("+{name} {via} ls=1095:000014"))
    );

    // Its next hop is another; then its AS path.
    let moved = saying(row_via(2, "65002", "2001:db8::2"), IGP_METRIC, &[0, 0, 20]);
    router.ls_learn(&wire, moved);
    router.upkeep();
    router.ls_learn(
        &wire,
        saying(row(2, "65002 65009"), IGP_METRIC, &[0, 0, 20]),
    );
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            both(&format!(
                "+{name} via 2001:db8::2 path=65002 ls=1095:000014"
            )),
            both(&format!(
                "+{name} via 192.0.2.2 path=65002 65009 ls=1095:000014"
            )),
        ]
        .concat()
    );

    // Twice in a turn: before policy each is told as it came, what was
    // left of it once, as it is at the end. The second has nothing to
    // say of the link.
    router.ls_learn(&wire, metric(30));
    router.ls_learn(&wire, row(2, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre +{name} {via} ls=1095:00001e"),
            format!("65002/pre +{name} {via}"),
            format!("65002/post +{name} {via}"),
        ]
    );

    // The withdrawals: before policy in the order they happened, then
    // what was left of each.
    router.ls_learn(&node(1), row(2, "65002"));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        both(&format!(
            "+Node proto=IsisL2 [router-id 0000.0000.0001] {via}"
        ))
    );
    router.ls_withdraw(2, &wire);
    router.ls_withdraw(2, &node(1));
    // One of an object that is not there says nothing.
    router.ls_withdraw(2, &node(7));
    router.upkeep();
    let gone = "-Node proto=IsisL2 [router-id 0000.0000.0001]";
    assert_eq!(
        read(&mut conn, 4).await,
        [
            format!("65002/pre -{name}"),
            format!("65002/pre {gone}"),
            format!("65002/post {gone}"),
            format!("65002/post -{name}"),
        ]
    );
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_link_state.is_empty());
}

/// A change is of one path: that of the neighbor it is from. Two
/// neighbors send the same object, and what one of them changes is
/// reported under that one, as its own path is.
#[tokio::test]
async fn a_link_state_object_that_changes_is_reported_as_its_neighbors() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(LS, false)]);
    router.held_neighbor(3, &[(LS, false)]);
    router.shown(&station, &[(LS, POST)]);
    router.ls_learn(&node(1), row(2, "65002"));
    router.ls_learn(&node(1), row(3, "65003"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    let name = "Node proto=IsisL2 [router-id 0000.0000.0001]";
    assert_eq!(
        read(&mut conn, 4).await,
        [
            format!("65002/post +{name} via 192.0.2.2 path=65002"),
            format!("65003/post +{name} via 192.0.2.3 path=65003"),
            "65002/post eor link-state".to_string(),
            "65003/post eor link-state".to_string(),
        ]
    );

    // The second neighbor says the node's name now, and the first one's
    // path is as it was; then the first one's goes, and the second
    // one's stays.
    router.ls_learn(&node(1), saying(row(3, "65003"), NODE_NAME, b"r1"));
    router.upkeep();
    router.ls_withdraw(2, &node(1));
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("65003/post +{name} via 192.0.2.3 path=65003 ls=1026:7231"),
            format!("65002/post -{name}"),
        ]
    );
}

/// RFC 9069 for BGP Link-State: the Loc-RIB is announced with the
/// family in its OPEN, dumped with an End-of-RIB, and followed. An
/// object the router has of its own — from IS-IS — is in it as one a
/// neighbor sent is, with what IS-IS says of it in the BGP-LS
/// Attribute; its row has no next hop, and it says the unspecified
/// address. What is reported of an object is its selected path.
#[tokio::test]
async fn the_loc_rib_of_link_state_is_announced_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(V4, LOC), (LS, LOC)]);
    router.learn(2, "10.1.0.0/16", "65002 65009");
    router.ls_originate(&node(1), &[(NODE_NAME, b"r1")]);
    router.ls_originate(&link(1, 2), &[(IGP_METRIC, &[0, 0, 10])]);
    router.ls_accept(&node(2), row(2, "65002 65009"));
    router.ls_accept(
        &prefix(2, "2001:db8:2::/64"),
        row_via(2, "65002", "2001:db8::2"),
    );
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
        [(Afi::Ip, Safi::Unicast), (Afi::LinkState, Safi::LinkState)]
    );

    router.dump("c1").await;
    let r2 = "Node proto=IsisL2 [router-id 0000.0000.0002]";
    let wire = "Link proto=IsisL2 [router-id 0000.0000.0001] -> [router-id 0000.0000.0002] \
                {ipv4-iface 10.0.1.2}";
    assert_eq!(
        read(&mut conn, 7).await,
        [
            "loc +10.1.0.0/16 path=65002 65009".to_string(),
            "loc eor ipv4".to_string(),
            "loc +Node proto=IsisL2 [router-id 0000.0000.0001] via 0.0.0.0 path= ls=1026:7231"
                .to_string(),
            format!("loc +{r2} via 192.0.2.2 path=65002 65009"),
            format!("loc +{wire} via 0.0.0.0 path= ls=1095:00000a"),
            "loc +IPv6-Prefix proto=IsisL2 [router-id 0000.0000.0002] 2001:db8:2::/64 \
             via 2001:db8::2 path=65002"
                .to_string(),
            "loc eor link-state".to_string(),
        ]
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 5);

    // Another neighbor has a shorter path to the node: it is selected.
    router.ls_accept(&node(2), row(3, "65003"));
    router.upkeep();
    // The path that is no longer selected changes: nothing to say.
    router.ls_accept(&node(2), row(2, "65002 65008"));
    router.upkeep();
    // It goes: the object is by way of the first neighbor again. Then
    // that one goes too, and the object with it.
    for ident in [3, 2] {
        router.local_rib.remove_bgpls(&node(2), 0, ident);
        router.local_rib.select_best_path_bgpls(&node(2));
        router.upkeep();
    }
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("loc +{r2} via 192.0.2.3 path=65003"),
            format!("loc +{r2} via 192.0.2.2 path=65002 65008"),
            format!("loc -{r2}"),
        ]
    );
    assert!(router.local_rib.bmp_link_state.is_empty());

    // IS-IS has another metric for the link, twice in a turn: the link
    // is told once, as it is at the end. The same again says nothing.
    router.ls_originate(&link(1, 2), &[(IGP_METRIC, &[0, 0, 20])]);
    router.ls_originate(&link(1, 2), &[(IGP_METRIC, &[0, 0, 30])]);
    router.upkeep();
    router.ls_originate(&link(1, 2), &[(IGP_METRIC, &[0, 0, 30])]);
    router.upkeep();
    // The link goes down.
    crate::bgp::route::route_bgpls_withdraw_originated(&link(1, 2), &mut router.local_rib);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("loc +{wire} via 0.0.0.0 path= ls=1095:00001e"),
            format!("loc -{wire}"),
        ]
    );
}

/// A target that is not shown the family is sent nothing of it — not
/// in the dump, not as it changes, and no End-of-RIB — and nothing of
/// it is noted.
#[tokio::test]
async fn link_state_that_is_not_shown_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(LS, false)]);
    router.neighbor(3, PeerFamilies::new(Some(false), None));
    router.shown(&station, &[(V4, POST), (V4, LOC)]);
    assert_eq!(router.ls_noted(), [false; 3]);
    router.ls_learn(&node(1), row(2, "65002"));
    router.ls_originate(&node(2), &[]);
    router.upkeep();
    assert!(router.local_rib.bmp_link_state.is_empty());

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65003/post eor ipv4", "loc eor ipv4"]
    );
    // A change of Link-State, then one of unicast: the next message is
    // the latter.
    router.ls_learn(&node(3), row(2, "65002"));
    router.ls_withdraw(2, &node(1));
    router.upkeep();
    router.learn(3, "10.1.0.0/16", "65003");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65003/post +10.1.0.0/16 path=65003",
            "loc +10.1.0.0/16 path=65003"
        ]
    );
}

/// A dump is walked a chunk at a time, and a chunk ends where it ends.
/// Every object is sent once, in the order of the table — in each of
/// the three RIBs, which are three tables.
#[tokio::test]
async fn the_dump_of_link_state_goes_on_chunk_after_chunk() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(LS, false)]);
    router.shown(&station, &[(LS, PRE), (LS, POST), (LS, LOC)]);
    // Two chunks and a half of nodes, and a prefix behind them.
    let count = 2 * DUMP_CHUNK + DUMP_CHUNK / 2;
    for n in 0..count {
        router.ls_learn(&node(n), row(2, "65002"));
    }
    router.ls_learn(&prefix(1, "10.1.0.0/24"), row(2, "65002"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let objects: Vec<String> = router
        .local_rib
        .bgp_ls
        .selected
        .keys()
        .map(|object| format!("+{object} via 192.0.2.2 path=65002"))
        .collect();
    assert_eq!(objects.len(), count + 1);
    for whose in ["65002/pre", "65002/post", "loc"] {
        let told = read(&mut conn, count + 2).await;
        let mut expected: Vec<String> = objects
            .iter()
            .map(|object| format!("{whose} {object}"))
            .collect();
        expected.push(format!("{whose} eor link-state"));
        assert_eq!(told, expected, "{whose}");
    }
    let per_rib = count as u64 + 1;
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
async fn what_changes_in_link_state_with_no_session_is_in_the_dump_and_not_told_twice() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(LS, false)]);
    router.shown(&station, &[(LS, PRE), (LS, POST), (LS, LOC)]);
    router.ls_learn(&node(1), row(2, "65002"));
    router.ls_learn(&node(9), row(2, "65002"));
    router.ls_withdraw(2, &node(9));
    router.upkeep();
    assert!(router.shard.bmp_received.is_empty());
    assert!(router.local_rib.bmp_link_state.is_empty());

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let object = "+Node proto=IsisL2 [router-id 0000.0000.0001] via 192.0.2.2 path=65002";
    assert_eq!(
        read(&mut conn, 6).await,
        [
            format!("65002/pre {object}"),
            "65002/pre eor link-state".to_string(),
            format!("65002/post {object}"),
            "65002/post eor link-state".to_string(),
            format!("loc {object}"),
            "loc eor link-state".to_string(),
        ]
    );
    router.ls_learn(&node(2), row(2, "65002"));
    router.upkeep();
    let next = "+Node proto=IsisL2 [router-id 0000.0000.0002] via 192.0.2.2 path=65002";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            format!("65002/pre {next}"),
            format!("65002/post {next}"),
            format!("loc {next}"),
        ]
    );
}

/// An object the router has of its own is a candidate path that is
/// nobody's: it is in the Loc-RIB and in no neighbor's RIB, in the dump
/// — which goes on past such objects to the neighbors' behind them —
/// and as it changes.
#[tokio::test]
async fn an_originated_link_state_object_is_in_no_neighbors_rib() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.held_neighbor(2, &[(LS, false)]);
    router.shown(&station, &[(LS, POST), (LS, LOC)]);
    // More of the router's own than a chunk holds, in front of the one
    // object a neighbor sent.
    for n in 0..DUMP_CHUNK + 1 {
        router.ls_originate(&node(n), &[]);
    }
    router.ls_learn(&prefix(1, "10.1.0.0/24"), row(2, "65002"));
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    assert_eq!(said(&conn.expect().await), "up 65001");
    router.dump("c1").await;
    let theirs = "+IPv4-Prefix proto=IsisL2 [router-id 0000.0000.0001] 10.1.0.0/24 \
                  via 192.0.2.2 path=65002";
    assert_eq!(
        read(&mut conn, 2).await,
        [
            format!("65002/post {theirs}"),
            "65002/post eor link-state".to_string()
        ]
    );
    let told = read(&mut conn, DUMP_CHUNK + 3).await;
    assert!(told.iter().all(|line| line.starts_with("loc ")));
    assert_eq!(told.last().unwrap(), "loc eor link-state");

    router.ls_originate(&link(1, 2), &[]);
    router.upkeep();
    router.ls_learn(&link(2, 1), row(2, "65002"));
    router.upkeep();
    let back = "+Link proto=IsisL2 [router-id 0000.0000.0002] -> [router-id 0000.0000.0001] \
                {ipv4-iface 10.0.2.1} via 192.0.2.2 path=65002";
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "loc +Link proto=IsisL2 [router-id 0000.0000.0001] -> [router-id 0000.0000.0002] \
             {ipv4-iface 10.0.1.2} via 0.0.0.0 path="
                .to_string(),
            format!("65002/post {back}"),
            format!("loc {back}"),
        ]
    );
}

/// A Statistics Report says how many objects the Loc-RIB has (RFC 9069
/// §5.6): under AFI 16388, SAFI 71.
#[test]
fn the_loc_rib_counts_link_state() {
    let mut router = Router::new();
    router.ls_accept(&node(1), row(2, "65002"));
    router.ls_accept(&node(1), row(3, "65003 65009"));
    router.ls_accept(&link(1, 2), row(2, "65002"));
    router.ls_originate(&node(2), &[]);
    let ribs = Ribs::new(&router.shard, &router.local_rib, &router.peers);
    assert_eq!(
        stats::loc_rib(ribs, &[LS]),
        [
            Stat::LocRib(3),
            Stat::LocRibFamily {
                afi: 16388,
                safi: 71,
                routes: 3
            },
        ]
    );
    // An instance that holds no such table has none.
    assert_eq!(
        stats::loc_rib(&router.shard, &[LS]),
        [
            Stat::LocRib(0),
            Stat::LocRibFamily {
                afi: 16388,
                safi: 71,
                routes: 0
            },
        ]
    );
}

/// RFC 8671: what a neighbor is sent of BGP Link-State. The row keeps
/// the next hop the object goes out with among its attributes
/// (`bgpls_send_reach`), beside the BGP-LS Attribute.
#[tokio::test]
async fn what_a_neighbor_is_sent_of_link_state_is_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.add(
        "c1",
        super::adj_rib_in::showing(station.port(), &[(LS, OUT)]),
    );
    router.sent_neighbor(2, PeerFamilies::default().with(LS, Some(false)));
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.bgp_ls.add(node(9), row_via(2, "65001", "10.0.0.1"));
    adj_out.bgp_ls.add(
        link(9, 8),
        saying(row_via(2, "65001", "10.0.0.1"), IGP_METRIC, &[10]),
    );
    router.sent_upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    let said = read(&mut conn, 3).await;
    assert_eq!(
        said[0],
        "65002/out +Node proto=IsisL2 [router-id 0000.0000.0009] via 10.0.0.1 path=65001"
    );
    assert!(said[1].starts_with("65002/out +Link "), "{}", said[1]);
    assert!(
        said[1].ends_with(&format!("via 10.0.0.1 path=65001 ls={IGP_METRIC}:0a")),
        "{}",
        said[1]
    );
    assert_eq!(said[2], "65002/out eor link-state");

    // The link's metric changes; the same node again says nothing; then
    // the node is withdrawn.
    let adj_out = &mut router.sent_to(2).adj_out;
    adj_out.bgp_ls.add(
        link(9, 8),
        saying(row_via(2, "65001", "10.0.0.1"), IGP_METRIC, &[20]),
    );
    adj_out.bgp_ls.add(node(9), row_via(2, "65001", "10.0.0.1"));
    router.sent_upkeep();
    let said = read(&mut conn, 1).await;
    assert!(
        said[0].ends_with(&format!("path=65001 ls={IGP_METRIC}:14")),
        "{}",
        said[0]
    );
    router.sent_to(2).adj_out.bgp_ls.remove(node(9), 0);
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/out -Node proto=IsisL2 [router-id 0000.0000.0009]"]
    );
    let peer = router.peers.get_by_idx(2).unwrap();
    assert_eq!(super::super::adj_rib_out::routes(peer, LS, false), 1);
}

mod instance {
    use bgp_packet::{AfiSafi, BgpCap, CapMultiProtocol, MpReachAttr, MpUnreachAttr, UpdatePacket};
    use bytes::BytesMut;

    use crate::bgp::inst::{Bgp, Message};
    use crate::config::ConfigOp;

    use super::super::instance::{
        NEIGHBOR, close_with_notification, config, configure_neighbor, fresh_bgp, neighbor,
        run_until, session_comes_up_with, set, station_session, target_to,
    };
    use super::*;

    /// `afi-safi link-state <view>` of the target `c1`, staged.
    fn view(bgp: &mut Bgp, view: &str) {
        set(
            bgp,
            "/router/bgp/bmp/target/afi-safi",
            &["c1", "link-state"],
        );
        let path = format!("/router/bgp/bmp/target/afi-safi/{view}");
        set(bgp, &path, &["c1", "link-state"]);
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

    /// An UPDATE as the neighbor sends it: one object, AS path 65002,
    /// next hop `nexthop`, and `said` of it in the BGP-LS Attribute.
    fn update(object: &BgpLsNlri, nexthop: &str, said: &[(u16, &[u8])]) -> BytesMut {
        let mut ls = BgpLsAttr::new();
        for (typ, value) in said {
            ls.push(*typ, value.to_vec());
        }
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            bgp_ls: (!ls.is_empty()).then_some(ls),
            ..Default::default()
        });
        packet.mp_update = Some(MpReachAttr::LinkState {
            nhop: nexthop.parse().unwrap(),
            updates: vec![object.clone()],
        });
        packet.try_emit().unwrap()
    }

    fn withdraw(object: &BgpLsNlri) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::LinkState {
            withdraws: vec![object.clone()],
        });
        packet.try_emit().unwrap()
    }

    /// The path the neighbor's Adj-RIB-In holds for `object`.
    fn received<'a>(bgp: &'a Bgp, object: &BgpLsNlri) -> Option<&'a BgpRib> {
        neighbor(bgp).adj_in.bgp_ls.0.get(object)?.first()
    }

    /// Whether the neighbor has a candidate path for `object`.
    fn accepted(bgp: &Bgp, object: &BgpLsNlri) -> bool {
        let rows = bgp.local_rib.bgp_ls.cands.get(object);
        rows.is_some_and(|rows| rows.iter().any(|row| row.ident == neighbor(bgp).ident))
    }

    /// The neighbor, which is configured, is to carry Link-State, and
    /// its OPEN offers it next to IPv4 unicast.
    async fn link_state_session(bgp: &mut Bgp) -> super::super::instance::Far {
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(bgp, enabled, &[NEIGHBOR, "link-state", "true"]);
        let mut caps = BgpCap::default();
        for (afi, safi) in [(Afi::Ip, Safi::Unicast), (Afi::LinkState, Safi::LinkState)] {
            let family = AfiSafi::new(afi, safi);
            caps.mp.insert(family, CapMultiProtocol::new(&afi, &safi));
        }
        let (far, _, _) = session_comes_up_with(bgp, caps).await;
        assert!(neighbor(bgp).is_afi_safi(Afi::LinkState, Safi::LinkState));
        far
    }

    /// What follows Link-State is switched on by the views that are
    /// configured, a view at a time, under the name the family has
    /// under `router bgp afi-safi`.
    #[tokio::test]
    async fn the_link_state_table_notes_changes_only_while_a_target_is_shown_it() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        // Who the router is: without it there is no Loc-RIB to follow.
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        target_to(&mut bgp, &station);
        let noted = |bgp: &mut Bgp| {
            let journal = &bgp.local_rib.bmp_link_state;
            [
                bgp.shard.bmp_received.is_enabled(LS),
                journal.candidates.is_recording(),
                journal.selected.is_enabled(),
            ]
        };
        assert_eq!(noted(&mut bgp), [false; 3]);

        view(&mut bgp, "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [true, false, false]);

        view(&mut bgp, "loc-rib");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [true, false, true]);

        view(&mut bgp, "adj-rib-in-post");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [true; 3]);
        let staged = &bgp.bmp.targets["c1"].config;
        assert_eq!(staged.families(PRE), [LS]);
        assert_eq!(staged.families(POST), [LS]);
        assert_eq!(staged.loc_rib_families(), [LS]);
        let all = BmpViews {
            adj_rib_in_pre: true,
            adj_rib_in_post: true,
            loc_rib: true,
            ..Default::default()
        };
        assert_eq!(staged.monitored_names(), [("link-state", all)]);
        // The other families the BGP task holds note nothing.
        for family in [BmpFamily::FlowspecV4, BmpFamily::FlowspecV6] {
            assert!(!bgp.shard.bmp_received.is_enabled(family));
            assert!(!bgp.local_rib.bmp_flowspec.of(family).selected.is_enabled());
        }
        assert!(!bgp.local_rib.bmp_evpn.selected.is_enabled());

        // A view is taken away, and so is the family.
        let post = "/router/bgp/bmp/target/afi-safi/adj-rib-in-post";
        config(&mut bgp, ConfigOp::Delete, post, &["c1", "link-state"]);
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [true, false, true]);
        let family = "/router/bgp/bmp/target/afi-safi";
        config(&mut bgp, ConfigOp::Delete, family, &["c1", "link-state"]);
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&mut bgp), [false; 3]);
        assert!(bgp.bmp.targets["c1"].config.monitored_names().is_empty());
    }

    /// The whole way: a Link-State object off a real connection is
    /// reported as received, as what was left of it — which is all of
    /// it: no policy is between the two — and as selected, by way of
    /// the next hop the neighbor gave it and with its BGP-LS Attribute;
    /// so is a change of that attribute and nothing else, and the
    /// object's withdrawal. One sent again as it is says nothing. The
    /// session's end is one Peer Down: the sweep says nothing object by
    /// object of what the neighbor sent and of what was left of it, and
    /// the Loc-RIB says what it lost.
    #[tokio::test]
    async fn a_received_link_state_object_is_reported_in_every_rib() {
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
        assert_eq!(read(&mut conn, 1).await, ["loc eor link-state"]);

        let mut far = link_state_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");
        let all = |what: &str| {
            [
                format!("65002/pre {what}"),
                format!("65002/post {what}"),
                format!("loc {what}"),
            ]
        };
        let name = "Link proto=IsisL2 [router-id 0000.0000.0001] -> [router-id 0000.0000.0002] \
                    {ipv4-iface 10.0.1.2}";

        let wire = link(1, 2);
        let metric =
            |metric: u8| update(&link(1, 2), "192.0.2.9", &[(IGP_METRIC, &[0, 0, metric])]);
        far.send(&metric(10)).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &wire)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all(&format!("+{name} via 192.0.2.9 path=65002 ls=1095:00000a"))
        );

        // The same object again, which says nothing; then the link has
        // another metric, and nothing else of its path is another.
        far.send(&metric(10)).await;
        far.send(&metric(20)).await;
        run_until(&mut bgp, |bgp| {
            received(bgp, &wire).is_some_and(|row| {
                let ls = row.attr.bgp_ls.as_ref().unwrap();
                ls.get(IGP_METRIC) == Some(&[0, 0, 20][..])
            })
        })
        .await;
        assert_eq!(
            read(&mut conn, 3).await,
            all(&format!("+{name} via 192.0.2.9 path=65002 ls=1095:000014"))
        );

        // An object by way of an IPv6 next hop, with nothing said of
        // it.
        let r1 = node(1);
        far.send(&update(&r1, "2001:db8::9", &[])).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &r1)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            all("+Node proto=IsisL2 [router-id 0000.0000.0001] via 2001:db8::9 path=65002")
        );

        far.send(&withdraw(&wire)).await;
        run_until(&mut bgp, |bgp| !accepted(bgp, &wire)).await;
        assert_eq!(read(&mut conn, 3).await, all(&format!("-{name}")));
        // A withdrawal of what is not there says nothing: the next
        // message is what follows.
        far.send(&withdraw(&wire)).await;

        // The node is held, and selected, when the session ends.
        close_with_notification(&mut bgp);
        assert!(
            bgp.local_rib
                .bgp_ls
                .cands
                .get(&r1)
                .is_none_or(Vec::is_empty)
        );
        assert!(bgp.shard.bmp_received.is_empty(), "the sweep was noted");
        let journal = &bgp.local_rib.bmp_link_state;
        assert!(journal.candidates.is_empty(), "the sweep was noted");
        assert!(!journal.selected.is_empty(), "the Loc-RIB lost an object");
        bgp.event_upkeep();
        assert!(bgp.local_rib.bmp_link_state.candidates.is_recording());
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "down 65002",
                "loc -Node proto=IsisL2 [router-id 0000.0000.0001]",
            ]
        );
    }

    /// What IS-IS hands the BGP task is reported in the Loc-RIB, as it
    /// comes, changes and goes, and in no neighbor's RIB; a neighbor's
    /// path to an object the router has of its own is that neighbor's,
    /// and the Loc-RIB keeps the router's own.
    #[tokio::test]
    async fn what_is_is_gives_the_router_is_reported_in_the_loc_rib() {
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
        assert_eq!(read(&mut conn, 1).await, ["loc eor link-state"]);
        let mut far = link_state_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        let said_of = |typ: u16, value: &[u8]| {
            let mut ls = BgpLsAttr::new();
            ls.push(typ, value.to_vec());
            ls
        };
        let r1 = "Node proto=IsisL2 [router-id 0000.0000.0001]";
        bgp.process_msg(Message::BgpLs {
            add: vec![(node(1), said_of(NODE_NAME, b"r1"))],
            withdraw: vec![],
        });
        bgp.event_upkeep();
        assert_eq!(
            read(&mut conn, 1).await,
            [format!("loc +{r1} via 0.0.0.0 path= ls=1026:7231")]
        );

        // The neighbor has a path to the same node: it is the
        // neighbor's, before policy and after it, and the Loc-RIB's is
        // the router's own as it was.
        far.send(&update(&node(1), "192.0.2.9", &[])).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &node(1))).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                format!("65002/pre +{r1} via 192.0.2.9 path=65002"),
                format!("65002/post +{r1} via 192.0.2.9 path=65002"),
            ]
        );

        // IS-IS says another name, then takes the node back: the route
        // is the neighbor's now.
        bgp.process_msg(Message::BgpLs {
            add: vec![(node(1), said_of(NODE_NAME, b"r9"))],
            withdraw: vec![],
        });
        bgp.event_upkeep();
        bgp.process_msg(Message::BgpLs {
            add: vec![],
            withdraw: vec![node(1)],
        });
        bgp.event_upkeep();
        assert_eq!(
            read(&mut conn, 2).await,
            [
                format!("loc +{r1} via 0.0.0.0 path= ls=1026:7239"),
                format!("loc +{r1} via 192.0.2.9 path=65002"),
            ]
        );
    }

    /// The dump of a session that opens later has what the neighbor
    /// sent, what was left of it and what the router selected — its own
    /// objects among it — as the loop's turn hands the tables to it;
    /// and the Statistics Reports count the family.
    #[tokio::test]
    async fn a_session_that_opens_later_is_dumped_the_link_state_tables() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        let mut far = link_state_session(&mut bgp).await;
        far.send(&update(&node(1), "192.0.2.9", &[(NODE_NAME, b"r1")]))
            .await;
        far.send(&update(&link(1, 2), "192.0.2.9", &[])).await;
        run_until(&mut bgp, |bgp| accepted(bgp, &link(1, 2))).await;
        bgp.process_msg(Message::BgpLs {
            add: vec![(node(2), BgpLsAttr::new())],
            withdraw: vec![],
        });

        target_to(&mut bgp, &station);
        view(&mut bgp, "adj-rib-in-pre");
        view(&mut bgp, "adj-rib-in-post");
        view(&mut bgp, "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        dump(&mut bgp).await;
        let theirs = [
            "+Node proto=IsisL2 [router-id 0000.0000.0001] via 192.0.2.9 path=65002 ls=1026:7231",
            "+Link proto=IsisL2 [router-id 0000.0000.0001] -> [router-id 0000.0000.0002] \
             {ipv4-iface 10.0.1.2} via 192.0.2.9 path=65002",
        ];
        let mut expected = vec!["up 65001".to_string(), "up 65002".to_string()];
        for whose in ["65002/pre", "65002/post"] {
            expected.extend(theirs.iter().map(|what| format!("{whose} {what}")));
            expected.push(format!("{whose} eor link-state"));
        }
        expected.extend(
            [
                theirs[0],
                "+Node proto=IsisL2 [router-id 0000.0000.0002] via 0.0.0.0 path=",
                theirs[1],
                "eor link-state",
            ]
            .map(|what| format!("loc {what}")),
        );
        let mut all = read(&mut conn, expected.len()).await;
        // The two Peer Ups come in the order the session took them.
        all[..2].sort();
        assert_eq!(all, expected);

        // A round of Statistics Reports comes due, and the loop takes
        // the notice: the neighbor's report counts what it sent, the
        // Loc-RIB's what is selected.
        let (id, session) = (
            bgp.bmp.targets["c1"].id,
            bgp.bmp.targets["c1"].session().unwrap(),
        );
        bgp.process_msg(Message::Bmp(BmpNotice::StatsDue {
            target: "c1".to_string(),
            id,
            session,
        }));
        let mut of_link_state = Vec::new();
        for _ in 0..2 {
            let BmpMessage::StatisticsReport(report) = conn.expect().await else {
                panic!("a Statistics Report");
            };
            of_link_state.extend(report.stats.into_iter().filter(|stat| {
                matches!(
                    stat,
                    Stat::AdjRibInFamily { safi: 71, .. } | Stat::LocRibFamily { safi: 71, .. }
                )
            }));
        }
        assert_eq!(
            of_link_state,
            [
                Stat::AdjRibInFamily {
                    afi: 16388,
                    safi: 71,
                    routes: 2
                },
                Stat::LocRibFamily {
                    afi: 16388,
                    safi: 71,
                    routes: 3
                },
            ]
        );
    }
}
