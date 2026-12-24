//! The VPN families on the wire (RFC 4364, RFC 4659): a family of its
//! own in each of the three RIBs, every route under its route
//! distinguisher and with its label, whichever of the tables — one per
//! distinguisher — it is kept in.

use std::net::Ipv6Addr;
use std::str::FromStr;

use bgp_packet::caps::ExtendedNextHopValue;
use bgp_packet::{
    Afi, As4Path, BgpAttr, BgpNexthop, Label, OpenPacket, Origin, RouteDistinguisher, Safi,
    Vpnv4Nexthop, Vpnv6Nexthop,
};
use bmp_packet::Stat;
use ipnet::IpNet;

use crate::bgp::route::{BgpRib, BgpRibType, ORIGINATED_PEER, VpnNexthop};

use super::super::config::BmpView;
use super::super::event::PeerFamilies;
use super::super::loc_rib::DUMP_CHUNK;
use super::super::stats;
use super::adj_rib_in::{opened, read, read_add_path, said};
use super::*;

const V4: BmpFamily = BmpFamily::Ipv4;
const VPN4: BmpFamily = BmpFamily::VpnV4;
const VPN6: BmpFamily = BmpFamily::VpnV6;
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

/// A session that carries both VPN families, without path identifiers.
fn vpn() -> PeerFamilies {
    PeerFamilies::default()
        .with(VPN4, Some(false))
        .with(VPN6, Some(false))
}

/// The address the neighbor `ident` gives as next hop of `prefix`.
fn address(ident: usize, prefix: IpNet) -> IpAddr {
    match prefix {
        IpNet::V4(_) => IpAddr::V4(Ipv4Addr::new(192, 0, 2, ident as u8)),
        IpNet::V6(_) => IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, ident as u16)),
    }
}

/// A path of the VPN route `prefix` from `ident`, with AS path `path`,
/// under `label` if it has one, by way of `via` — as the receive path
/// makes the row: the next hop is kept on the row, not in the
/// attributes, where a VPN-IPv4 route has none and a VPN-IPv6 route has
/// a copy.
fn row_via(ident: usize, prefix: IpNet, path: &str, label: Option<u32>, via: IpAddr) -> BgpRib {
    let mut attr = BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(path).unwrap()),
        ..Default::default()
    };
    let none = RouteDistinguisher::default();
    let nexthop = match (prefix, via) {
        (IpNet::V4(_), nhop) => VpnNexthop::V4(Vpnv4Nexthop { rd: none, nhop }),
        (IpNet::V6(_), IpAddr::V6(nhop)) => {
            let nexthop = Vpnv6Nexthop { rd: none, nhop };
            attr.nexthop = Some(BgpNexthop::Vpnv6(nexthop.clone()));
            VpnNexthop::V6(nexthop)
        }
        (IpNet::V6(_), IpAddr::V4(nhop)) => {
            let nhop = nhop.to_ipv6_mapped();
            let nexthop = Vpnv6Nexthop { rd: none, nhop };
            attr.nexthop = Some(BgpNexthop::Vpnv6(nexthop.clone()));
            VpnNexthop::V6(nexthop)
        }
    };
    BgpRib::new(
        ident,
        Ipv4Addr::new(10, 0, 0, ident as u8),
        BgpRibType::EBGP,
        0,
        0,
        &attr,
        label.map(|label| Label::new(label, 0, true)),
        Some(nexthop),
        false,
    )
}

/// [`row_via`] the neighbor itself.
fn row(ident: usize, prefix: IpNet, path: &str, label: u32) -> BgpRib {
    row_via(ident, prefix, path, Some(label), address(ident, prefix))
}

impl Router {
    /// `row` is in the neighbor's Adj-RIB-In as the route `prefix` under
    /// `rd`, as the receive path puts it there.
    fn vpn_store(&mut self, ident: usize, rd: RouteDistinguisher, prefix: IpNet, row: &BgpRib) {
        match prefix {
            IpNet::V4(prefix) => self.shard.adj_in_add_v4(ident, Some(rd), prefix, row),
            IpNet::V6(prefix) => self.shard.adj_in_add_v6vpn(ident, rd, prefix, row),
        }
    }

    /// `row` is a candidate path of the route `prefix` under `rd`, and
    /// selected when it is the best there is.
    fn vpn_put(&mut self, rd: RouteDistinguisher, prefix: IpNet, row: BgpRib) {
        match prefix {
            IpNet::V4(prefix) => {
                self.shard.update(Some(rd), prefix, row);
            }
            IpNet::V6(prefix) => {
                self.shard.update_v6vpn(rd, prefix, row);
            }
        }
    }

    /// The neighbor sends the VPN route `prefix` under `in_rd` with
    /// `label`.
    fn vpn_receive(&mut self, ident: usize, in_rd: &str, prefix: &str, path: &str, label: u32) {
        let prefix: IpNet = prefix.parse().unwrap();
        self.vpn_store(ident, rd(in_rd), prefix, &row(ident, prefix, path, label));
    }

    /// Inbound policy accepts the route, leaving it the AS path `path`.
    /// The router binds a label of its own to it, as one that passes
    /// the route on between two ASes does (RFC 4364 §10 b): no RIB a
    /// station is shown says that one.
    fn vpn_accept(&mut self, ident: usize, in_rd: &str, prefix: &str, path: &str, label: u32) {
        let prefix: IpNet = prefix.parse().unwrap();
        let mut candidate = row(ident, prefix, path, label);
        candidate.local_label = Some(24_000 + label);
        self.vpn_put(rd(in_rd), prefix, candidate);
    }

    /// Both: the route is received and accepted as it came.
    fn vpn_learn(&mut self, ident: usize, in_rd: &str, prefix: &str, path: &str, label: u32) {
        self.vpn_receive(ident, in_rd, prefix, path, label);
        self.vpn_accept(ident, in_rd, prefix, path, label);
    }

    /// The neighbor withdraws the route.
    fn vpn_withdraw(&mut self, ident: usize, in_rd: &str, prefix: &str) {
        let rd = rd(in_rd);
        match prefix.parse().unwrap() {
            IpNet::V4(prefix) => {
                self.shard.adj_in_remove_v4(ident, Some(rd), prefix, 0);
                self.shard.remove(Some(rd), prefix, 0, ident);
                self.shard.select_best_path_vpn(&rd, prefix);
            }
            IpNet::V6(prefix) => {
                self.shard.adj_in_remove_v6vpn(ident, rd, prefix, 0);
                self.shard.remove_v6vpn(rd, prefix, 0, ident);
                self.shard.select_best_path_vpn_v6(&rd, prefix);
            }
        }
    }

    /// The neighbor sends the unicast route `prefix`, and policy accepts
    /// it: a route of another family.
    fn plain(&mut self, ident: usize, prefix: &str, path: &str) {
        let prefix: ipnet::Ipv4Net = prefix.parse().unwrap();
        let stored = super::adj_rib_in::row(
            ident,
            0,
            &super::adj_rib_in::attr(ident, IpNet::V4(prefix), path),
        );
        self.shard.adj_in_add_v4(ident, None, prefix, &stored);
        self.shard.v4.update(prefix, stored);
    }

    /// A VRF with the distinguisher `in_rd` exports `prefix`, as
    /// `Bgp::export_vrf_route` does: a route that is nobody's, with the
    /// router as next hop — `via` — and under the label of the VRF, or
    /// under none where the VRF is reached over SRv6.
    fn export(&mut self, in_rd: &str, prefix: &str, label: Option<u32>, via: &str) {
        let prefix: IpNet = prefix.parse().unwrap();
        let mut row = row_via(ORIGINATED_PEER, prefix, "", label, via.parse().unwrap());
        row.typ = BgpRibType::Originated;
        self.vpn_put(rd(in_rd), prefix, row);
    }
}

/// RFC 7854 §3.3 for the VPN families: the session opens with what each
/// neighbor sent of them and what policy left of it, each family of each
/// RIB closed by its own End-of-RIB — for the neighbors whose session
/// carries the family. The routes of a family are those of every
/// distinguisher, one distinguisher after the other, and the same prefix
/// under two of them is two routes. A unicast route of that prefix is a
/// route of another family, which this target is not shown.
#[tokio::test]
async fn a_session_opens_with_the_vpn_routes_of_the_neighbors_that_are_up() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, vpn());
    // Unicast alone: nothing of this neighbor is in the dump.
    router.neighbor(3, PeerFamilies::new(Some(false), None));
    router.shown(
        &station,
        &[(VPN4, PRE), (VPN4, POST), (VPN6, PRE), (VPN6, POST)],
    );
    // The later distinguisher first: the dump goes by distinguisher.
    router.vpn_learn(2, BLUE, "10.1.0.0/16", "65002", 200);
    router.vpn_receive(2, RED, "10.1.0.0/16", "65002", 100);
    // Policy changes this one.
    router.vpn_accept(2, RED, "10.1.0.0/16", "65002 65002", 100);
    // And denies this one: it is in the Adj-RIB-In and no candidate.
    router.vpn_receive(2, RED, "10.2.0.0/16", "65002", 101);
    router.vpn_learn(2, RED, "2001:db8:1::/48", "65002", 300);
    router.plain(2, "10.1.0.0/16", "65002 65009");
    router.plain(3, "10.3.0.0/16", "65003");
    // The turn ends with no session: there is nobody to tell.
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 11).await,
        [
            "65002/pre +[65000:1]10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "65002/pre +[65000:1]10.2.0.0/16 label=101 via 192.0.2.2 path=65002",
            "65002/pre +[65000:2]10.1.0.0/16 label=200 via 192.0.2.2 path=65002",
            "65002/pre eor vpnv4",
            "65002/pre +[65000:1]2001:db8:1::/48 label=300 via 2001:db8::2 path=65002",
            "65002/pre eor vpnv6",
            "65002/post +[65000:1]10.1.0.0/16 label=100 via 192.0.2.2 path=65002 65002",
            "65002/post +[65000:2]10.1.0.0/16 label=200 via 192.0.2.2 path=65002",
            "65002/post eor vpnv4",
            "65002/post +[65000:1]2001:db8:1::/48 label=300 via 2001:db8::2 path=65002",
            "65002/post eor vpnv6",
        ]
    );
    assert_eq!(router.target("c1").adj_in_dump(), Some((false, 7)));

    // Nothing else was sent: the next message is the next change.
    router.vpn_withdraw(2, RED, "10.2.0.0/16");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/pre -[65000:1]10.2.0.0/16 label"]
    );
}

/// After the dump each change to a neighbor's VPN routes is reported, in
/// both RIBs, under the distinguisher of the route that changed: a route
/// that comes, one whose label alone changes, one whose next hop alone
/// changes — a VPN route keeps it beside its attributes, which then say
/// the same as before — and one that goes. A route sent again as it is
/// says nothing, and what happens to a route says nothing of the route
/// the prefix is under another distinguisher.
#[tokio::test]
async fn a_vpn_route_is_reported_as_it_changes() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, vpn());
    router.shown(&station, &[(VPN4, PRE), (VPN4, POST)]);
    router.vpn_learn(2, BLUE, "10.1.0.0/16", "65002", 200);
    router.upkeep();
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre +[65000:2]10.1.0.0/16 label=200 via 192.0.2.2 path=65002",
            "65002/pre eor vpnv4",
            "65002/post +[65000:2]10.1.0.0/16 label=200 via 192.0.2.2 path=65002",
            "65002/post eor vpnv4",
        ]
    );

    // The first route under a distinguisher: its table is made now.
    router.vpn_learn(2, RED, "10.1.0.0/16", "65002", 100);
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
            "65002/pre +[65000:1]10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "65002/post +[65000:1]10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
        ]
    );

    // The same again, and the prefix as a unicast route: nothing.
    router.vpn_learn(2, RED, "10.1.0.0/16", "65002", 100);
    router.plain(2, "10.1.0.0/16", "65002");
    router.upkeep();
    // Another label for the same path.
    router.vpn_learn(2, RED, "10.1.0.0/16", "65002", 101);
    router.upkeep();
    // Then another next hop, and nothing else.
    let prefix: IpNet = "10.1.0.0/16".parse().unwrap();
    let elsewhere = row_via(2, prefix, "65002", Some(101), "192.0.2.77".parse().unwrap());
    router.vpn_store(2, rd(RED), prefix, &elsewhere);
    router.vpn_put(rd(RED), prefix, elsewhere);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "65002/pre +[65000:1]10.1.0.0/16 label=101 via 192.0.2.2 path=65002",
            "65002/post +[65000:1]10.1.0.0/16 label=101 via 192.0.2.2 path=65002",
            "65002/pre +[65000:1]10.1.0.0/16 label=101 via 192.0.2.77 path=65002",
            "65002/post +[65000:1]10.1.0.0/16 label=101 via 192.0.2.77 path=65002",
        ]
    );

    router.vpn_withdraw(2, RED, "10.1.0.0/16");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/pre -[65000:1]10.1.0.0/16 label",
            "65002/post -[65000:1]10.1.0.0/16 label",
        ]
    );
    // The route under the other distinguisher is where it was.
    let prefix: ipnet::Ipv4Net = "10.1.0.0/16".parse().unwrap();
    assert!(router.shard.v4vpn[&rd(BLUE)].1.get(&prefix).is_some());
}

/// A target shown what policy left of the VPN families, and nothing
/// else, is told each change of it: nothing is noted of what the
/// neighbor sent, so the tables that were written are all that says
/// there is something to tell.
#[tokio::test]
async fn what_policy_left_of_a_vpn_family_is_told_by_itself() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, vpn());
    router.shown(&station, &[(VPN4, POST), (VPN6, POST)]);
    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 2).await,
        ["65002/post eor vpnv4", "65002/post eor vpnv6"]
    );

    router.vpn_learn(2, RED, "10.1.0.0/16", "65002", 100);
    router.vpn_learn(2, BLUE, "2001:db8:1::/48", "65002", 300);
    assert!(router.shard.bmp_received.is_empty(), "nobody is shown it");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 2).await,
        [
            "65002/post +[65000:1]10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "65002/post +[65000:2]2001:db8:1::/48 label=300 via 2001:db8::2 path=65002",
        ]
    );
    // What the tables noted was taken, and so was which of them had.
    assert!(router.shard.bmp_vpn4.touched_candidates.is_empty());
    assert!(router.shard.bmp_vpn6.touched_candidates.is_empty());

    router.vpn_withdraw(2, BLUE, "2001:db8:1::/48");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/post -[65000:2]2001:db8:1::/48 label"]
    );
}

/// A neighbor that sends path identifiers (ADD-PATH, RFC 7911) sends
/// them for its VPN routes too, and is reported with them: the
/// identifier in front of the length, the label and the distinguisher
/// behind it, in both RIBs, in the dump and after it. Each path of a
/// route is reported by itself, with its own label, and a withdrawal
/// names the path it takes back.
#[tokio::test]
async fn the_vpn_paths_of_an_add_path_neighbor_keep_their_identifiers() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.neighbor(2, PeerFamilies::default().with(VPN4, Some(true)));
    router.shown(&station, &[(VPN4, PRE), (VPN4, POST)]);
    let prefix: IpNet = "10.1.0.0/16".parse().unwrap();
    let IpNet::V4(prefix4) = prefix else {
        unreachable!();
    };
    let path = |id: u32, label: u32| {
        let mut path = row(2, prefix, "65002", label);
        path.remote_id = id;
        path
    };
    for (id, label) in [(0, 100), (7, 107)] {
        router.vpn_store(2, rd(RED), prefix, &path(id, label));
        router.vpn_put(rd(RED), prefix, path(id, label));
    }
    router.upkeep();

    let mut conn = opened(&mut router, &station, &[65002]).await;
    router.dump("c1").await;
    assert_eq!(
        read_add_path(&mut conn, 6).await,
        [
            "65002/pre +[65000:1]10.1.0.0/16#0 label=100 via 192.0.2.2 path=65002",
            "65002/pre +[65000:1]10.1.0.0/16#7 label=107 via 192.0.2.2 path=65002",
            "65002/pre eor vpnv4",
            "65002/post +[65000:1]10.1.0.0/16#0 label=100 via 192.0.2.2 path=65002",
            "65002/post +[65000:1]10.1.0.0/16#7 label=107 via 192.0.2.2 path=65002",
            "65002/post eor vpnv4",
        ]
    );

    router.vpn_store(2, rd(RED), prefix, &path(9, 109));
    router.vpn_put(rd(RED), prefix, path(9, 109));
    router.upkeep();
    router.shard.adj_in_remove_v4(2, Some(rd(RED)), prefix4, 7);
    router.shard.remove(Some(rd(RED)), prefix4, 7, 2);
    router.shard.select_best_path_vpn(&rd(RED), prefix4);
    router.upkeep();
    assert_eq!(
        read_add_path(&mut conn, 4).await,
        [
            "65002/pre +[65000:1]10.1.0.0/16#9 label=109 via 192.0.2.2 path=65002",
            "65002/post +[65000:1]10.1.0.0/16#9 label=109 via 192.0.2.2 path=65002",
            "65002/pre -[65000:1]10.1.0.0/16#7 label",
            "65002/post -[65000:1]10.1.0.0/16#7 label",
        ]
    );
}

/// RFC 9069 for the VPN families: the Loc-RIB's OPEN names each family
/// monitored, and that a VPN-IPv4 route may come with an IPv6 next hop;
/// the dump walks the families one after the other and in each the
/// distinguishers, each family closed by its End-of-RIB. A route says
/// the label and the next hop its path was learned with. One a VRF of
/// the router exports says the VRF's label and the router as next hop —
/// or, where the VRF is reached over SRv6, label zero and the router's
/// IPv6 address, as the router sends it to its neighbors.
#[tokio::test]
async fn the_loc_rib_of_a_vpn_family_is_announced_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(V4, LOC), (VPN4, LOC), (VPN6, LOC)]);
    router.plain(2, "10.1.0.0/16", "65002 65009");
    router.vpn_accept(2, BLUE, "10.1.0.0/16", "65002", 200);
    router.vpn_accept(2, RED, "10.1.0.0/16", "65002", 100);
    router.vpn_accept(2, RED, "2001:db8:1::/48", "65002", 300);
    router.export(RED, "10.9.0.0/16", Some(80), "1.1.1.1");
    router.export(BLUE, "10.9.0.0/16", None, "2001:db8:ffff::1");
    router.export(BLUE, "2001:db8:9::/48", Some(81), "1.1.1.1");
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
            (Afi::Ip, Safi::MplsVpn),
            (Afi::Ip6, Safi::MplsVpn),
        ]
    );
    assert_eq!(
        open.bgp_cap.extended_nexthop.unwrap().values,
        [
            ExtendedNextHopValue::new(Afi::Ip, Safi::Unicast, Afi::Ip6),
            ExtendedNextHopValue::new(Afi::Ip, Safi::MplsVpn, Afi::Ip6),
        ]
    );

    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 10).await,
        [
            "loc +10.1.0.0/16 path=65002 65009",
            "loc eor ipv4",
            "loc +[65000:1]10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "loc +[65000:1]10.9.0.0/16 label=80 via 1.1.1.1 path=",
            "loc +[65000:2]10.1.0.0/16 label=200 via 192.0.2.2 path=65002",
            "loc +[65000:2]10.9.0.0/16 label=0 via 2001:db8:ffff::1 path=",
            "loc eor vpnv4",
            "loc +[65000:1]2001:db8:1::/48 label=300 via 2001:db8::2 path=65002",
            "loc +[65000:2]2001:db8:9::/48 label=81 via ::ffff:1.1.1.1 path=",
            "loc eor vpnv6",
        ]
    );
    assert_eq!(router.target("c1").loc_rib().unwrap().dumped, 7);

    // The label of a selected path changes, and nothing else of it.
    router.vpn_accept(2, RED, "10.1.0.0/16", "65002", 150);
    router.upkeep();
    // Its next hop does, and nothing else of it.
    let prefix: IpNet = "10.1.0.0/16".parse().unwrap();
    let elsewhere = row_via(2, prefix, "65002", Some(150), "192.0.2.77".parse().unwrap());
    router.vpn_put(rd(RED), prefix, elsewhere);
    router.upkeep();
    // Then routes go, one of each family; the unicast route of the same
    // prefix stays, and so does the route under the other
    // distinguisher.
    router.vpn_withdraw(2, RED, "10.1.0.0/16");
    router.vpn_withdraw(2, RED, "2001:db8:1::/48");
    router.upkeep();
    assert_eq!(
        read(&mut conn, 4).await,
        [
            "loc +[65000:1]10.1.0.0/16 label=150 via 192.0.2.2 path=65002",
            "loc +[65000:1]10.1.0.0/16 label=150 via 192.0.2.77 path=65002",
            "loc -[65000:1]10.1.0.0/16 label",
            "loc -[65000:1]2001:db8:1::/48 label",
        ]
    );
    let prefix: ipnet::Ipv4Net = "10.1.0.0/16".parse().unwrap();
    assert!(router.shard.v4.1.get(&prefix).is_some());
    assert!(router.shard.v4vpn[&rd(BLUE)].1.get(&prefix).is_some());
    assert!(router.shard.bmp_vpn4.touched_selected.is_empty());
    assert!(router.shard.bmp_vpn6.touched_selected.is_empty());

    // A turn in which a VPN-IPv6 route is all that changed.
    router.vpn_accept(2, BLUE, "2001:db8:2::/48", "65002", 301);
    router.upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["loc +[65000:2]2001:db8:2::/48 label=301 via 2001:db8::2 path=65002"]
    );
    assert!(router.shard.bmp_vpn6.touched_selected.is_empty());
}

/// A dump is walked a chunk at a time, and a chunk ends where it ends:
/// in the middle of a distinguisher's table, at the end of one, or at
/// the end of the family. Every route is sent once, in the order of the
/// distinguishers and in each of its prefixes, whatever the tables are
/// when the walk goes on: one that is gone, one that came.
#[tokio::test]
async fn the_dump_of_a_vpn_family_goes_on_from_one_table_into_the_next() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(VPN4, LOC)]);
    // More than a chunk in the first table, the rest of the second
    // chunk in the next two.
    let tables = [("65000:1", DUMP_CHUNK + 5), ("65000:2", 3), ("65000:3", 2)];
    let prefix = |n: usize| format!("10.{}.{}.0/24", n / 256, n % 256);
    for (in_rd, routes) in tables {
        for n in 0..routes {
            router.vpn_accept(2, in_rd, &prefix(n), "65002", 100);
        }
    }
    router.upkeep();

    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    assert!(matches!(conn.expect().await, BmpMessage::PeerUp(_)));
    router.dump("c1").await;
    let mut expected = Vec::new();
    for (in_rd, routes) in tables {
        let mut prefixes: Vec<ipnet::Ipv4Net> =
            (0..routes).map(|n| prefix(n).parse().unwrap()).collect();
        prefixes.sort();
        for prefix in prefixes {
            expected.push(format!(
                "loc +[{in_rd}]{prefix} label=100 via 192.0.2.2 path=65002"
            ));
        }
    }
    expected.push("loc eor vpnv4".to_string());
    assert_eq!(read(&mut conn, expected.len()).await, expected);
    assert_eq!(
        router.target("c1").loc_rib().unwrap().dumped,
        (DUMP_CHUNK + 10) as u64
    );
}

/// A session is shown the VPN families it was configured for and no
/// other: with `vpnv4` alone the Loc-RIB is announced with that one
/// family, the VPN-IPv4 tables note what changes — those that were
/// there, and those made later — and what changes in the others is not
/// sent. When nobody is shown the family any more, its tables stop.
#[tokio::test]
async fn a_vpn_family_that_is_not_shown_is_not_sent() {
    let station = Station::new().await;
    let mut router = Router::new();
    // A table that is there before anybody is shown the family.
    router.vpn_accept(2, RED, "10.1.0.0/16", "65002", 100);
    router.vpn_accept(2, RED, "2001:db8:1::/48", "65002", 300);
    assert!(!router.shard.v4vpn[&rd(RED)].4.is_enabled());
    assert!(router.shard.bmp_vpn4.touched_selected.is_empty());

    router.shown(&station, &[(VPN4, LOC)]);
    assert!(router.shard.v4vpn[&rd(RED)].4.is_enabled());
    assert!(!router.shard.v4vpn[&rd(RED)].5.is_recording());
    assert!(!router.shard.v6vpn[&rd(RED)].4.is_enabled());
    assert!(!router.shard.v4.4.is_enabled());
    assert!(!router.shard.bmp_received.is_enabled(VPN4));

    let mut conn = station.accept().await;
    assert_eq!(router.notice().await, "up");
    assert!(matches!(conn.expect().await, BmpMessage::Initiation(_)));
    let BmpMessage::PeerUp(up) = conn.expect().await else {
        panic!("the Loc-RIB's Peer Up");
    };
    let (_, open) = OpenPacket::parse_packet(up.sent_open.as_bytes()).unwrap();
    assert_eq!(open.bgp_cap.mp.len(), 1);
    router.dump("c1").await;

    router.plain(2, "10.1.0.0/16", "65002");
    router.vpn_accept(2, BLUE, "2001:db8:2::/48", "65002", 301);
    // A table that is made while the family is shown.
    router.vpn_accept(2, BLUE, "10.2.0.0/16", "65002", 200);
    assert!(router.shard.v4vpn[&rd(BLUE)].4.is_enabled());
    assert!(!router.shard.v6vpn[&rd(BLUE)].4.is_enabled());
    assert!(router.shard.bmp_vpn6.touched_selected.is_empty());
    router.upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "loc +[65000:1]10.1.0.0/16 label=100 via 192.0.2.2 path=65002",
            "loc eor vpnv4",
            "loc +[65000:2]10.2.0.0/16 label=200 via 192.0.2.2 path=65002",
        ]
    );

    // Nobody is shown it: the tables note nothing, and none is marked.
    router.vpn_accept(2, RED, "10.3.0.0/16", "65002", 102);
    router.bmp.targets.clear();
    router
        .bmp
        .watch_ribs(&mut router.shard, &mut router.local_rib);
    assert!(!router.shard.v4vpn[&rd(RED)].4.is_enabled());
    assert!(!router.shard.v4vpn[&rd(BLUE)].4.is_enabled());
    assert!(router.shard.bmp_vpn4.touched_selected.is_empty());
    router.vpn_accept(2, RED, "10.4.0.0/16", "65002", 103);
    assert!(router.shard.bmp_vpn4.touched_selected.is_empty());
}

/// RFC 9069 §5.6: the Loc-RIB's report counts each family in its own
/// tables, a VPN family in those of every distinguisher. The same prefix
/// as a unicast route and under two distinguishers is three routes.
#[test]
fn the_loc_rib_counts_a_vpn_family_over_its_distinguishers() {
    let mut router = Router::new();
    router.plain(2, "10.1.0.0/16", "65002");
    router.vpn_accept(2, RED, "10.1.0.0/16", "65002", 100);
    router.vpn_accept(2, RED, "10.2.0.0/16", "65002", 101);
    router.vpn_accept(2, BLUE, "10.1.0.0/16", "65002", 200);
    router.vpn_accept(2, BLUE, "2001:db8:1::/48", "65002", 300);

    assert_eq!(
        stats::loc_rib(&router.shard, &[V4, VPN4, VPN6]),
        [
            Stat::LocRib(5),
            Stat::LocRibFamily {
                afi: 1,
                safi: 1,
                routes: 1
            },
            Stat::LocRibFamily {
                afi: 1,
                safi: 128,
                routes: 3
            },
            Stat::LocRibFamily {
                afi: 2,
                safi: 128,
                routes: 1
            },
        ]
    );
}

/// `row` as a neighbor is sent it: the Loc-RIB's candidate `id`, with
/// the attributes that go out, whose next hop is `via` — where the
/// fan-out's builders put it (`route_update_ipv4`, `route_update_ipv6`).
/// The row keeps the next hop and the label the route was learned with.
fn sent_via(mut row: BgpRib, prefix: IpNet, id: u32, via: &str) -> BgpRib {
    let none = RouteDistinguisher::default();
    let mut attr = BgpAttr::clone(&row.attr);
    attr.nexthop = Some(match (prefix, via.parse().unwrap()) {
        (IpNet::V4(_), nhop) => BgpNexthop::Vpnv4(Vpnv4Nexthop { rd: none, nhop }),
        (IpNet::V6(_), IpAddr::V6(nhop)) => BgpNexthop::Vpnv6(Vpnv6Nexthop { rd: none, nhop }),
        (IpNet::V6(_), IpAddr::V4(nhop)) => BgpNexthop::Vpnv6(Vpnv6Nexthop {
            rd: none,
            nhop: nhop.to_ipv6_mapped(),
        }),
    });
    row.attr = std::sync::Arc::new(attr);
    row.local_id = id;
    row
}

impl Router {
    /// The neighbor is sent `row` for the VPN route `prefix` under
    /// `in_rd`: into its Adj-RIB-Out, as the fan-out puts it there.
    fn vpn_send(&mut self, ident: usize, in_rd: &str, prefix: &str, row: BgpRib) {
        let rd = rd(in_rd);
        match prefix.parse().unwrap() {
            IpNet::V4(prefix) => {
                let add_path = self.add_path_to(ident, VPN4);
                let adj_out = &mut self.sent_to(ident).adj_out;
                adj_out.record_out(Some(rd), prefix, row, add_path);
            }
            IpNet::V6(prefix) => {
                let add_path = self.add_path_to(ident, VPN6);
                let adj_out = &mut self.sent_to(ident).adj_out;
                adj_out.v6vpn.table(rd).record_out(prefix, row, add_path);
            }
        }
    }

    /// The neighbor is sent the withdrawal of the route.
    fn vpn_unsend(&mut self, ident: usize, in_rd: &str, prefix: &str) {
        let rd = rd(in_rd);
        let adj_out = &mut self.sent_to(ident).adj_out;
        match prefix.parse().unwrap() {
            IpNet::V4(prefix) => {
                adj_out.remove(Some(rd), prefix, 0);
            }
            IpNet::V6(prefix) => {
                if let Some(table) = adj_out.v6vpn.get_mut(&rd) {
                    table.remove(prefix, 0);
                }
            }
        }
    }
}

/// RFC 8671: what a neighbor is sent of the VPN families is its
/// Adj-RIB-Out too — a table for each distinguisher, dumped when a
/// session opens and followed after. The label is the one the router
/// sends that neighbor: its own, where it puts itself in the next hop
/// of a route it learned and has bound one (RFC 4364 §10 b), and the
/// one the row has otherwise.
#[tokio::test]
async fn what_a_neighbor_is_sent_of_vpn_is_dumped_and_followed() {
    let station = Station::new().await;
    let mut router = Router::new();
    router.shown(&station, &[(VPN4, OUT), (VPN6, OUT)]);
    router.sent_neighbor(2, vpn());
    router.sent_neighbor(3, vpn());
    // Neighbor 2 is external, neighbor 3 internal.
    router.sent_to(2).peer_type = crate::bgp::peer::PeerType::EBGP;

    // Learned from neighbor 9 under label 100, bound 24100 here, and
    // sent on with the router as its next hop: the neighbor is external.
    let p4: IpNet = "10.1.0.0/16".parse().unwrap();
    let mut learned = row(9, p4, "65001 65009", 100);
    learned.local_label = Some(24_100);
    router.vpn_send(2, RED, "10.1.0.0/16", sent_via(learned, p4, 1, "192.0.2.1"));
    // A path the router has bound no label to — as one it exports from
    // a VRF — goes out under the label it has.
    router.vpn_send(
        2,
        BLUE,
        "10.1.0.0/16",
        sent_via(row(9, p4, "65001", 200), p4, 2, "192.0.2.1"),
    );
    // VPN-IPv6: the router's label behind its own address, the label
    // the route came with behind the next hop it came with.
    let p6: IpNet = "2001:db8:1::/48".parse().unwrap();
    let mut learned = row(9, p6, "65001 65009", 300);
    learned.local_label = Some(24_300);
    router.vpn_send(
        2,
        RED,
        "2001:db8:1::/48",
        sent_via(learned.clone(), p6, 3, "2001:db8::1"),
    );
    learned.label = Some(Label::new(301, 0, true));
    router.vpn_send(
        2,
        RED,
        "2001:db8:2::/48",
        sent_via(learned, p6, 4, "2001:db8::9"),
    );
    // The internal neighbor is sent the first route as it came: the
    // next hop it was learned with, and so the label it was learned
    // with, whatever the router has bound.
    let mut learned = row(9, p4, "65001 65009", 100);
    learned.local_label = Some(24_100);
    router.vpn_send(3, RED, "10.1.0.0/16", sent_via(learned, p4, 1, "192.0.2.9"));
    router.sent_upkeep();

    let mut conn = opened(&mut router, &station, &[65002, 65003]).await;
    router.dump("c1").await;
    assert_eq!(
        read(&mut conn, 9).await,
        [
            "65002/out +[65000:1]10.1.0.0/16 label=24100 via 192.0.2.1 path=65001 65009",
            "65002/out +[65000:2]10.1.0.0/16 label=200 via 192.0.2.1 path=65001",
            "65002/out eor vpnv4",
            "65002/out +[65000:1]2001:db8:1::/48 label=24300 via 2001:db8::1 path=65001 65009",
            "65002/out +[65000:1]2001:db8:2::/48 label=301 via 2001:db8::9 path=65001 65009",
            "65002/out eor vpnv6",
            "65003/out +[65000:1]10.1.0.0/16 label=100 via 192.0.2.9 path=65001 65009",
            "65003/out eor vpnv4",
            "65003/out eor vpnv6",
        ]
    );
    assert_eq!(router.target("c1").adj_out_dump(), Some((false, 5)));

    // A route under a distinguisher the neighbor had no table for: the
    // table is made now, and is followed from its first row.
    let p: IpNet = "10.3.0.0/16".parse().unwrap();
    router.vpn_send(
        2,
        "65000:3",
        "10.3.0.0/16",
        sent_via(row(9, p, "65001", 500), p, 5, "192.0.2.1"),
    );
    // The same path again says nothing; a withdrawal does.
    router.vpn_send(
        2,
        BLUE,
        "10.1.0.0/16",
        sent_via(row(9, p4, "65001", 200), p4, 2, "192.0.2.1"),
    );
    router.vpn_unsend(2, RED, "10.1.0.0/16");
    router.vpn_unsend(2, RED, "2001:db8:1::/48");
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 3).await,
        [
            "65002/out -[65000:1]10.1.0.0/16 label",
            "65002/out +[65000:3]10.3.0.0/16 label=500 via 192.0.2.1 path=65001",
            "65002/out -[65000:1]2001:db8:1::/48 label",
        ]
    );

    // The label alone: the router binds one of its own to a path it
    // sent on with the one it had, and sends it again.
    let mut bound = row(9, p4, "65001", 200);
    bound.local_label = Some(24_200);
    router.vpn_send(2, BLUE, "10.1.0.0/16", sent_via(bound, p4, 2, "192.0.2.1"));
    router.sent_upkeep();
    assert_eq!(
        read(&mut conn, 1).await,
        ["65002/out +[65000:2]10.1.0.0/16 label=24200 via 192.0.2.1 path=65001"]
    );

    // What the report counts: the routes of every table.
    let peer = router.peers.get_by_idx(2).unwrap();
    assert_eq!(super::super::adj_rib_out::routes(peer, VPN4, false), 2);
    assert_eq!(super::super::adj_rib_out::routes(peer, VPN6, false), 1);
}

mod instance {
    use bgp_packet::{
        AfiSafi, BgpCap, CapMultiProtocol, Ipv4Nlri, Ipv6Nlri, MpReachAttr, MpUnreachAttr,
        UpdatePacket, Vpnv4Nlri, Vpnv4Reach, Vpnv6Nlri, Vpnv6Reach,
    };
    use bytes::BytesMut;
    use ipnet::{Ipv4Net, Ipv6Net};

    use crate::bgp::inst::Bgp;
    use crate::config::ConfigOp;
    use crate::rib::api::RibRx;
    use crate::rib::nht::NexthopResolution;

    use super::super::instance::{
        NEIGHBOR, close_with_notification, config, configure_neighbor, fresh_bgp, neighbor,
        run_until, session_comes_up_with, set, station_session, target_to,
    };
    use super::*;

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

    /// The attributes the neighbor sends its routes with.
    fn attributes() -> BgpAttr {
        BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65002").unwrap()),
            ..Default::default()
        }
    }

    fn nlri(prefix: &str, label: u32) -> Vpnv4Nlri {
        Vpnv4Nlri {
            label: Label::new(label, 0, true),
            rd: rd(RED),
            nlri: Ipv4Nlri {
                id: 0,
                prefix: prefix.parse().unwrap(),
            },
        }
    }

    /// An UPDATE as the neighbor sends it: one VPN-IPv4 route under
    /// 65000:1 and `label`, AS path 65002, next hop `nexthop`.
    fn update(prefix: &str, label: u32, nexthop: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(attributes());
        packet.mp_update = Some(MpReachAttr::Vpnv4(Vpnv4Reach {
            snpa: 0,
            nhop: Vpnv4Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: nexthop.parse().unwrap(),
            },
            updates: vec![nlri(prefix, label)],
        }));
        packet.try_emit().unwrap()
    }

    fn withdraw(prefix: &str) -> BytesMut {
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Vpnv4(vec![nlri(prefix, 0)]));
        packet.try_emit().unwrap()
    }

    fn nlri6(prefix: &str, label: u32) -> Vpnv6Nlri {
        Vpnv6Nlri {
            label: Label::new(label, 0, true),
            rd: rd(RED),
            nlri: Ipv6Nlri {
                id: 0,
                prefix: prefix.parse().unwrap(),
            },
        }
    }

    /// The label the neighbor's Adj-RIB-In holds `prefix` under.
    fn received(bgp: &Bgp, prefix: &str) -> Option<u32> {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        let held = bgp.shard.adj_in(neighbor(bgp).ident)?;
        let rows = held.v4vpn.get(&rd(RED))?.0.get(&prefix)?;
        rows.first()?.label.map(|label| label.label)
    }

    /// Whether the neighbor has a candidate path for `prefix`.
    fn accepted(bgp: &Bgp, prefix: &str) -> bool {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        let table = bgp.shard.v4vpn.get(&rd(RED));
        table.is_some_and(|table| !table.candidates(prefix).is_empty())
    }

    fn accepted6(bgp: &Bgp, prefix: &str) -> bool {
        let prefix: Ipv6Net = prefix.parse().unwrap();
        let table = bgp.shard.v6vpn.get(&rd(RED));
        table.is_some_and(|table| !table.candidates(prefix).is_empty())
    }

    /// The neighbor, which is configured, is to carry both VPN
    /// families, and its OPEN offers them next to IPv4 unicast.
    async fn vpn_session(bgp: &mut Bgp) -> super::super::instance::Far {
        let enabled = "/router/bgp/neighbor/afi-safi/enabled";
        set(bgp, enabled, &[NEIGHBOR, "vpnv4", "true"]);
        set(bgp, enabled, &[NEIGHBOR, "vpnv6", "true"]);
        let mut caps = BgpCap::default();
        for (afi, safi) in [
            (Afi::Ip, Safi::Unicast),
            (Afi::Ip, Safi::MplsVpn),
            (Afi::Ip6, Safi::MplsVpn),
        ] {
            let family = AfiSafi::new(afi, safi);
            caps.mp.insert(family, CapMultiProtocol::new(&afi, &safi));
        }
        let (far, _, _) = session_comes_up_with(bgp, caps).await;
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip, Safi::MplsVpn));
        assert!(neighbor(bgp).is_afi_safi(Afi::Ip6, Safi::MplsVpn));
        far
    }

    /// What follows the VPN families is switched on by the views that
    /// are configured, a family and a view at a time, under the names
    /// the families have under `router bgp afi-safi`.
    #[tokio::test]
    async fn the_vpn_tables_note_changes_only_while_a_target_is_shown_them() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        // Who the router is: without it there is no Loc-RIB to follow.
        set(&mut bgp, "/router/bgp/global/as", &["65001"]);
        set(&mut bgp, "/router/bgp/global/router-id", &["1.1.1.1"]);
        target_to(&mut bgp, &station);
        let noted = |bgp: &Bgp| {
            let (selected4, candidates4) = bgp.shard.bmp_vpn4.watching();
            let (selected6, candidates6) = bgp.shard.bmp_vpn6.watching();
            [
                bgp.shard.bmp_received.is_enabled(VPN4),
                bgp.shard.bmp_received.is_enabled(VPN6),
                candidates4,
                candidates6,
                selected4,
                selected6,
            ]
        };
        assert_eq!(noted(&bgp), [false; 6]);

        view(&mut bgp, "vpnv4", "adj-rib-in-pre");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, false, false, false, false]);

        view(&mut bgp, "vpnv6", "adj-rib-in-post");
        view(&mut bgp, "vpnv6", "loc-rib");
        bgp.apply_bmp_commit_diff();
        assert_eq!(noted(&bgp), [true, false, false, true, false, true]);
        let staged = &bgp.bmp.targets["c1"].config;
        assert_eq!(staged.families(PRE), [VPN4]);
        assert_eq!(staged.families(POST), [VPN6]);
        assert_eq!(staged.loc_rib_families(), [VPN6]);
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

    /// Next-hop tracking comes to a VPN table the way a route does: a
    /// table it is the first to ask for notes what the family is watched
    /// for, as the routes that come to it later are to be told.
    #[tokio::test]
    async fn a_vpn_table_that_next_hop_tracking_makes_notes_too() {
        use crate::bgp::nht::NhtDep;

        let mut bgp = fresh_bgp();
        crate::bgp::bmp::tables::watch(&mut bgp.shard, VPN4, true, true);
        crate::bgp::bmp::tables::watch(&mut bgp.shard, VPN6, true, true);
        let nexthop = "192.0.2.9".parse().unwrap();
        let prefix: Ipv4Net = "10.1.0.0/16".parse().unwrap();
        let prefix6: Ipv6Net = "2001:db8:1::/48".parse().unwrap();

        bgp.nht_reeval_dep(
            0,
            nexthop,
            crate::bgp::nht::NexthopState::UNTRACKED,
            NhtDep::V4vpn(rd(RED), prefix),
        );
        bgp.nht_reeval_dep(
            0,
            nexthop,
            crate::bgp::nht::NexthopState::UNTRACKED,
            NhtDep::V6vpn(rd(RED), prefix6),
        );
        let (table, table6) = (&bgp.shard.v4vpn[&rd(RED)], &bgp.shard.v6vpn[&rd(RED)]);
        assert!(table.4.is_enabled() && table.5.is_recording());
        assert!(table6.4.is_enabled() && table6.5.is_recording());
    }

    /// The whole way: a VPN-IPv4 route off a real connection is reported
    /// as received and as accepted under the distinguisher, with the
    /// label and by way of the next hop the neighbor gave it, and so
    /// are a new label for it and its withdrawal. The Loc-RIB has the
    /// route while its next hop resolves, and says so as that changes.
    /// The session's end is one Peer Down: the sweep says nothing route
    /// by route of what the neighbor sent and of what policy left of
    /// it, and the Loc-RIB says what it lost.
    #[tokio::test]
    async fn a_received_vpn_route_is_reported_in_every_rib() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        view(&mut bgp, "vpnv4", "adj-rib-in-pre");
        view(&mut bgp, "vpnv4", "adj-rib-in-post");
        view(&mut bgp, "vpnv4", "loc-rib");
        view(&mut bgp, "ipv4", "loc-rib");
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        assert_eq!(said(&conn.expect().await), "up 65001");
        dump(&mut bgp).await;
        assert_eq!(read(&mut conn, 2).await, ["loc eor ipv4", "loc eor vpnv4"]);

        let mut far = vpn_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        // The next hop is not known to resolve: no path is selected.
        far.send(&update("10.1.0.0/16", 100, "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.1.0.0/16")).await;
        assert_eq!(received(&bgp, "10.1.0.0/16"), Some(100));
        resolve(&mut bgp, "192.0.2.9", true);
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "65002/pre +[65000:1]10.1.0.0/16 label=100 via 192.0.2.9 path=65002",
                "65002/post +[65000:1]10.1.0.0/16 label=100 via 192.0.2.9 path=65002",
                "loc +[65000:1]10.1.0.0/16 label=100 via 192.0.2.9 path=65002",
            ]
        );

        // The neighbor binds another label to the route.
        far.send(&update("10.1.0.0/16", 101, "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| received(bgp, "10.1.0.0/16") == Some(101)).await;
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "65002/pre +[65000:1]10.1.0.0/16 label=101 via 192.0.2.9 path=65002",
                "65002/post +[65000:1]10.1.0.0/16 label=101 via 192.0.2.9 path=65002",
                "loc +[65000:1]10.1.0.0/16 label=101 via 192.0.2.9 path=65002",
            ]
        );

        // The next hop stops resolving, and resolves again: the route
        // leaves the Loc-RIB and comes back; the neighbor's RIBs say
        // nothing, they are as they were.
        resolve(&mut bgp, "192.0.2.9", false);
        resolve(&mut bgp, "192.0.2.9", true);
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "loc -[65000:1]10.1.0.0/16 label",
                "loc +[65000:1]10.1.0.0/16 label=101 via 192.0.2.9 path=65002",
            ]
        );

        far.send(&withdraw("10.1.0.0/16")).await;
        run_until(&mut bgp, |bgp| !accepted(bgp, "10.1.0.0/16")).await;
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "65002/pre -[65000:1]10.1.0.0/16 label",
                "65002/post -[65000:1]10.1.0.0/16 label",
                "loc -[65000:1]10.1.0.0/16 label",
            ]
        );

        // A route is held, and selected, when the session ends. Nothing
        // used the next hop any more: whether it resolves is asked anew.
        far.send(&update("10.2.0.0/16", 102, "192.0.2.9")).await;
        run_until(&mut bgp, |bgp| accepted(bgp, "10.2.0.0/16")).await;
        resolve(&mut bgp, "192.0.2.9", true);
        assert_eq!(
            read(&mut conn, 3).await[2],
            "loc +[65000:1]10.2.0.0/16 label=102 via 192.0.2.9 path=65002"
        );
        close_with_notification(&mut bgp);
        assert!(!accepted(&bgp, "10.2.0.0/16"));
        assert_eq!(received(&bgp, "10.2.0.0/16"), None);
        assert!(bgp.shard.bmp_received.is_empty(), "the sweep was noted");
        assert!(
            bgp.shard.bmp_vpn4.touched_candidates.is_empty(),
            "the sweep was noted"
        );
        bgp.event_upkeep();
        assert!(bgp.shard.v4vpn[&rd(RED)].5.is_recording());

        // Something the Loc-RIB has to say, to see the end of what the
        // session's end said.
        set(
            &mut bgp,
            "/router/bgp/afi-safi/network",
            &["ipv4", "10.5.0.0/16"],
        );
        bgp.event_upkeep();
        assert_eq!(
            read(&mut conn, 3).await,
            [
                "down 65002",
                "loc -[65000:1]10.2.0.0/16 label",
                "loc +10.5.0.0/16 path=",
            ]
        );
    }

    /// The whole way for VPN-IPv6: a route learned over an IPv4 session
    /// comes with an IPv4-mapped next hop (RFC 4659 §3.2.1.2) and is
    /// reported with it, in both of the neighbor's RIBs, and so is its
    /// withdrawal. The dump of a session that opens later closes each
    /// VPN family the neighbor's session carries.
    #[tokio::test]
    async fn a_received_vpn_ipv6_route_is_reported_before_and_after_policy() {
        let station = Station::new().await;
        let mut bgp = fresh_bgp();
        configure_neighbor(&mut bgp);
        target_to(&mut bgp, &station);
        for family in ["vpnv4", "vpnv6"] {
            view(&mut bgp, family, "adj-rib-in-pre");
            view(&mut bgp, family, "adj-rib-in-post");
        }
        bgp.apply_bmp_commit_diff();
        let mut conn = station_session(&mut bgp, &station).await;
        let mut far = vpn_session(&mut bgp).await;
        assert_eq!(said(&conn.expect().await), "up 65002");

        let mut packet = UpdatePacket::new();
        packet.as4 = false;
        packet.bgp_attr = Some(attributes());
        packet.mp_update = Some(MpReachAttr::Vpnv6(Vpnv6Reach {
            snpa: 0,
            nhop: Vpnv6Nexthop {
                rd: RouteDistinguisher::default(),
                nhop: "::ffff:192.0.2.9".parse().unwrap(),
            },
            updates: vec![nlri6("2001:db8:1::/48", 300)],
        }));
        far.send(&packet.try_emit().unwrap()).await;
        run_until(&mut bgp, |bgp| accepted6(bgp, "2001:db8:1::/48")).await;
        let route = "+[65000:1]2001:db8:1::/48 label=300 via ::ffff:192.0.2.9 path=65002";
        assert_eq!(
            read(&mut conn, 2).await,
            [format!("65002/pre {route}"), format!("65002/post {route}")]
        );

        // A station that comes now is given the route in both RIBs, and
        // an End-of-RIB for each VPN family in each.
        set(&mut bgp, "/router/bgp/bmp/target", &["c2"]);
        let port = station.port().to_string();
        set(
            &mut bgp,
            "/router/bgp/bmp/target/address",
            &["c2", "127.0.0.1"],
        );
        set(&mut bgp, "/router/bgp/bmp/target/port", &["c2", &port]);
        for family in ["vpnv4", "vpnv6"] {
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
                "65002/pre eor vpnv4".to_string(),
                format!("65002/pre {route}"),
                "65002/pre eor vpnv6".to_string(),
                "65002/post eor vpnv4".to_string(),
                format!("65002/post {route}"),
                "65002/post eor vpnv6".to_string(),
            ]
        );

        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(MpUnreachAttr::Vpnv6(vec![nlri6("2001:db8:1::/48", 0)]));
        far.send(&packet.try_emit().unwrap()).await;
        run_until(&mut bgp, |bgp| !accepted6(bgp, "2001:db8:1::/48")).await;
        assert_eq!(
            read(&mut conn, 2).await,
            [
                "65002/pre -[65000:1]2001:db8:1::/48 label",
                "65002/post -[65000:1]2001:db8:1::/48 label",
            ]
        );
    }
}
