//! The next hop `show` gives an IPv4 unicast route of an unnumbered
//! neighbor (RFC 8950). It is not in the attributes of the path: a route
//! the neighbor sent goes to `enhe_egress`, and a route it is sent goes
//! out with our address on its interface.

use super::local_withdraw_noop_tests::{V4U, add_peer, fresh_bgp, source_rib};
use super::*;
use crate::bgp::route::{BgpRib, EnheNextHop};
use bgp_packet::{BgpNexthop, Ipv4MpReachNextHop};
use ipnet::Ipv4Net;
use std::net::{Ipv4Addr, Ipv6Addr};

const PREFIX: &str = "10.31.9.0/24";
/// The neighbor the route is from, and the NEXT_HOP it may send too.
const THEIRS: &str = "fe80::aaaa";
const IGNORED: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const OURS: &str = "fe80::bbbb";

/// A route an unnumbered neighbor sent, with a NEXT_HOP beside the
/// MP_REACH_NLRI or without.
fn learned(next_hop: Option<Ipv4Addr>) -> BgpRib {
    let mut rib = source_rib(IGNORED.into(), false);
    let mut attr = (*rib.attr).clone();
    attr.nexthop = next_hop.map(BgpNexthop::Ipv4);
    rib.attr = std::sync::Arc::new(attr);
    rib.enhe_egress = Some((THEIRS.parse().unwrap(), 7));
    rib
}

fn show(bgp: &Bgp, path: &str, args: &[&str], json: bool) -> String {
    let args = args.iter().map(|arg| arg.to_string()).collect();
    bgp.show_cb[path](bgp, crate::config::Args(args), json).unwrap()
}

/// The line of the route in a table.
fn line(table: &str) -> &str {
    let mut lines = table.lines().filter(|line| line.contains(PREFIX));
    let line = lines.next().unwrap_or_else(|| panic!("no route: {table}"));
    assert_eq!(lines.next(), None);
    line
}

fn json_next_hop(json: &str) -> String {
    let routes: serde_json::Value = serde_json::from_str(json).unwrap();
    assert_eq!(routes.as_array().unwrap().len(), 1);
    routes[0]["next_hop"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn a_learned_route_is_shown_with_its_ipv6_next_hop() {
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    for next_hop in [None, Some(IGNORED)] {
        let (mut bgp, _rib) = fresh_bgp();
        let c = add_peer(&mut bgp, "10.0.0.2", V4U);
        bgp.shard.v4.update(prefix, learned(next_hop));
        bgp.shard.adj_in_mut(c).v4.add(prefix, learned(next_hop));

        let received = "/show/bgp/neighbor/received-routes";
        let tables: [(&str, &[&str]); 2] = [("/show/bgp", &[]), (received, &["10.0.0.2"])];
        for (path, args) in tables {
            let shown = show(&bgp, path, args, false);
            assert_eq!(line(&shown).split_whitespace().nth(2), Some(THEIRS));
            assert_eq!(json_next_hop(&show(&bgp, path, args, true)), THEIRS);
        }
        let detail = show(&bgp, "/show/bgp", &[PREFIX], false);
        assert!(detail.contains(&format!("  {THEIRS} (")), "{detail}");
    }
}

/// The row of the Adj-RIB-Out says who the route is from, and that is not
/// the next hop it is sent with.
#[tokio::test]
async fn a_sent_route_is_shown_with_the_next_hop_it_is_sent_with() {
    let ours: Ipv6Addr = OURS.parse().unwrap();
    let global: Ipv6Addr = "2001:db8::1".parse().unwrap();
    let both = Ipv4MpReachNextHop::Dual {
        global,
        link_local: ours,
    };
    for (enhe, expected) in [
        (EnheNextHop::Off, "1.1.1.1"),
        (
            EnheNextHop::Ready(Ipv4MpReachNextHop::LinkLocal(ours)),
            OURS,
        ),
        (EnheNextHop::Ready(both), "2001:db8::1"),
    ] {
        let (mut bgp, _rib) = fresh_bgp();
        let c = add_peer(&mut bgp, "10.0.0.2", V4U);
        let peer = bgp.peers.get_mut_by_idx(c).unwrap();
        peer.enhe_next_hop = enhe;
        let prefix = PREFIX.parse().unwrap();
        peer.adj_out
            .v4
            .record_out(prefix, learned(Some(IGNORED)), false);

        let path = "/show/bgp/neighbor/advertised-routes";
        let shown = show(&bgp, path, &["10.0.0.2"], false);
        assert_eq!(line(&shown).split_whitespace().nth(2), Some(expected));
        let json = show(&bgp, path, &["10.0.0.2"], true);
        assert_eq!(json_next_hop(&json), expected);
    }
}

/// An unnumbered neighbor is named by its interface in every view of its
/// routes, as it is in `show bgp neighbor <name>`.
#[tokio::test]
async fn the_routes_of_an_unnumbered_neighbor_are_shown_by_its_interface() {
    let (mut bgp, _rib) = fresh_bgp();
    let c = add_peer(&mut bgp, "10.0.0.2", V4U);
    let mut peer = bgp.peers.remove(&"10.0.0.2".parse().unwrap()).unwrap();
    assert_eq!(peer.ident, c);
    peer.ifname = Some("i1".to_string());
    peer.address = THEIRS.parse().unwrap();
    let key = crate::bgp::peer_key::PeerKey::Interface(7);
    bgp.peers.insert_with_key(key, peer);
    let peer = bgp.peers.get_mut_by_key(&key).unwrap();
    let ident = peer.ident;
    let ours = Ipv4MpReachNextHop::LinkLocal(OURS.parse().unwrap());
    peer.enhe_next_hop = EnheNextHop::Ready(ours);
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    peer.adj_out.v4.record_out(prefix, learned(None), false);
    bgp.shard.adj_in_mut(ident).v4.add(prefix, learned(None));

    let base = "/show/bgp/neighbor";
    for (view, next_hop) in [("received-routes", THEIRS), ("advertised-routes", OURS)] {
        let shown = show(&bgp, &format!("{base}/{view}"), &["i1"], false);
        assert_eq!(line(&shown).split_whitespace().nth(2), Some(next_hop));
    }
    let views = ["received-routes", "advertised-routes"]
        .iter()
        .flat_map(|view| ["", "/ipv6", "/vpnv4", "/evpn"].map(|family| format!("{view}{family}")))
        .chain(["rtcv4".to_string()]);
    for view in views {
        let path = format!("{base}/{view}");
        let shown = show(&bgp, &path, &["i1"], false);
        assert!(!shown.starts_with('%'), "{view}: {shown}");
        // Its link-local address is no name: it may be on several links.
        for name in ["i2", THEIRS] {
            let shown = show(&bgp, &path, &[name], false);
            assert_eq!(shown, format!("% No such neighbor: {name}"), "{view}");
        }
    }
    let json = show(&bgp, "/show/bgp/neighbor/rtcv4", &["i1"], true);
    assert!(json.contains(r#""neighbor": "i1""#), "{json}");
    let json = show(&bgp, "/show/bgp/neighbor/rtcv4", &["i2"], true);
    assert_eq!(json, r#"{"error":"No such neighbor: i2"}"#);
}
