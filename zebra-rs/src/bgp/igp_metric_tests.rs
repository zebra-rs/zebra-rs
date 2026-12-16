//! RFC 4271 §9.1.2.2 (e): between paths that tie through eBGP-over-iBGP,
//! the one whose next hop is closer by the IGP wins, ahead of the BGP
//! Identifier. The cost is the metric of the RIB route that resolves the
//! next hop, which the RIB sends with every next-hop reply.
//!
//! Everything goes through the entry points a running router takes: a
//! received UPDATE (`route_from_peer`), a RIB next-hop reply
//! (`Bgp::nht_handle_update`) and a soft-in replay (`route_soft_in_peer`).
use super::*;
use crate::bgp::peer::{Peer, PeerType, State};
use crate::bgp::route::{Reason, route_from_peer, route_soft_in_peer};
use crate::rib::nht::NexthopResolution;
use bgp_packet::{
    Afi, As4Path, BgpAttr, BgpNexthop, CapMultiProtocol, Ipv4Nlri, Origin, Safi, UpdatePacket,
};
use ipnet::Ipv4Net;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use tokio::sync::mpsc;

const ROUTER_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 9);
const PREFIX: &str = "10.99.0.0/24";

fn fresh_bgp() -> Bgp {
    let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
    let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
    let client =
        crate::rib::client::RibClient::new(inbound_tx, crate::rib::client::ProtoId::from_raw(0));
    Box::leak(Box::new(inbound_rx));
    let ctx = crate::context::ProtoContext::default_table(client);
    let (rib_tx, rib_out_rx) = mpsc::unbounded_channel();
    let (rib_inbound_tx, sub_inbound_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new(rib_out_rx));
    Box::leak(Box::new(sub_inbound_rx));
    let subscriber = crate::config::RibSubscriber::for_test(
        rib_tx,
        rib_inbound_tx,
        std::sync::Arc::new(std::sync::atomic::AtomicU32::new(1)),
    );
    let (policy_tx, policy_rx) = mpsc::unbounded_channel();
    Box::leak(Box::new(policy_rx));
    let mut bgp = Bgp::new(
        ctx,
        rib_rx,
        subscriber,
        policy_tx,
        None,
        None,
        mpsc::channel(1).0,
    );
    bgp.router_id = ROUTER_ID;
    bgp
}

/// An Established iBGP neighbor at `addr` whose BGP Identifier is `addr`,
/// with IPv4 unicast negotiated.
fn add_ibgp_peer(bgp: &mut Bgp, addr: &str) -> usize {
    let (tx, rx) = mpsc::channel(64);
    Box::leak(Box::new(rx));
    let ip: IpAddr = addr.parse().unwrap();
    let mut peer = Peer::new(
        0,
        65001,
        ROUTER_ID,
        65001,
        ip,
        None,
        tx,
        crate::context::ProtoContext::default_table_no_rib(),
    );
    peer.state = State::Established;
    peer.peer_type = PeerType::IBGP;
    peer.remote_id = addr.parse().unwrap();
    let entry = peer
        .cap_map
        .entries
        .entry(CapMultiProtocol::new(&Afi::Ip, &Safi::Unicast))
        .or_default();
    entry.send = true;
    entry.recv = true;
    peer.param.local_addr = Some("10.0.0.99:179".parse().unwrap());
    let (ptx, prx) = mpsc::unbounded_channel();
    Box::leak(Box::new(prx));
    peer.packet_tx = Some(ptx);
    bgp.peers.insert(ip, peer);
    let id = bgp.peers.get(&ip).unwrap().ident;
    bgp.peers.membership_enroll(id);
    crate::bgp::update_group::attach(&mut bgp.update_groups, &mut bgp.peers, id, ROUTER_ID, false);
    id
}

/// The route-level view of `bgp`, with the NHT cache, next to its peers.
fn split(bgp: &mut Bgp) -> (BgpTop<'_>, &mut PeerMap) {
    (
        BgpTop {
            router_id: &bgp.router_id,
            srv6_ipv6_export: bgp.srv6_ipv6_export.as_ref(),
            local_rib: &mut bgp.local_rib,
            shard: &mut bgp.shard,
            tx: &bgp.tx,
            rib_client: &bgp.ctx.rib,
            attr_store: &mut bgp.attr_store,
            update_groups: &mut bgp.update_groups,
            interface_addrs: &bgp.interface_addrs,
            vrf_export: None,
            color_policy: Some(&bgp.color_policy),
            flex_algo_routes: Some(&bgp.flex_algo_routes),
            flex_algo_srv6_routes: Some(&bgp.flex_algo_srv6_routes),
            vrf_import: None,
            nexthop_cache: Some(&mut bgp.nexthop_cache),
            vrf_transport_v4: None,
            vrf_transport_v6: None,
            as_sets_withdraw: bgp.as_sets_withdraw,
        },
        &mut bgp.peers,
    )
}

/// A received UPDATE for `PREFIX` from `from`, next hop `nh`.
fn announce(bgp: &mut Bgp, from: usize, nh: &str) {
    let mut packet = UpdatePacket::new();
    packet.bgp_attr = Some(BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str("").unwrap()),
        nexthop: Some(BgpNexthop::Ipv4(nh.parse().unwrap())),
        ..Default::default()
    });
    packet.ipv4_update.push(Ipv4Nlri {
        id: 0,
        prefix: PREFIX.parse().unwrap(),
    });
    let (mut top, peers) = split(bgp);
    route_from_peer(from, packet, &mut top, peers, None);
}

/// A RIB next-hop reply: `nh` resolves at IGP cost `metric`.
fn resolve(bgp: &mut Bgp, nh: &str, metric: u32) {
    let resolution = NexthopResolution {
        reachable: true,
        metric,
        nexthops: Vec::new(),
    };
    bgp.nht_handle_update(0, nh.parse().unwrap(), &resolution);
}

/// The best path for `PREFIX`: its neighbor and the reason it won.
fn best(bgp: &Bgp) -> (usize, Reason) {
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    let best = bgp
        .shard
        .v4
        .candidates(prefix)
        .iter()
        .find(|r| r.best_path)
        .expect("a best path")
        .clone();
    (best.ident, best.best_reason)
}

/// The IGP cost `ident`'s path for `PREFIX` carries.
fn metric_of(bgp: &Bgp, ident: usize) -> u32 {
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    bgp.shard
        .v4
        .candidates(prefix)
        .iter()
        .find(|r| r.ident == ident)
        .unwrap()
        .igp_metric
}

/// Two iBGP paths, the lower BGP Identifier's next hop the farther one:
/// the nearer next hop wins. Then the IGP alone moves (both next hops
/// stay reachable) and the best path follows it.
#[tokio::test]
async fn the_nearer_next_hop_wins_and_follows_the_igp() {
    let mut bgp = fresh_bgp();
    let low_id = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let high_id = add_ibgp_peer(&mut bgp, "10.0.0.2");
    announce(&mut bgp, low_id, "192.0.2.1");
    announce(&mut bgp, high_id, "192.0.2.2");
    resolve(&mut bgp, "192.0.2.1", 30);
    resolve(&mut bgp, "192.0.2.2", 10);

    assert_eq!(metric_of(&bgp, low_id), 30);
    assert_eq!(metric_of(&bgp, high_id), 10);
    let (winner, reason) = best(&bgp);
    assert_eq!(
        winner, high_id,
        "IGP cost 10 beats 30, whatever the Identifier"
    );
    assert!(matches!(reason, Reason::IgpMetric), "{reason:?}");

    // Only the cost to 192.0.2.2 changes: the next hop stays reachable
    // and its transport is the same.
    resolve(&mut bgp, "192.0.2.2", 50);
    assert_eq!(metric_of(&bgp, high_id), 50);
    let (winner, reason) = best(&bgp);
    assert_eq!(winner, low_id, "the best path follows the IGP");
    assert!(matches!(reason, Reason::IgpMetric), "{reason:?}");

    // Equal costs: the BGP Identifier decides again.
    resolve(&mut bgp, "192.0.2.2", 30);
    let (winner, reason) = best(&bgp);
    assert_eq!(winner, low_id);
    assert!(matches!(reason, Reason::RouterId), "{reason:?}");
}

/// A path received after its next hop resolved takes the cost at ingest.
#[tokio::test]
async fn a_path_received_later_takes_the_cached_cost() {
    let mut bgp = fresh_bgp();
    let first = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let later = add_ibgp_peer(&mut bgp, "10.0.0.2");
    announce(&mut bgp, first, "192.0.2.1");
    resolve(&mut bgp, "192.0.2.1", 30);
    announce(&mut bgp, later, "192.0.2.1");
    assert_eq!(metric_of(&bgp, later), 30);
}

/// A soft-in replay rebuilds the Loc-RIB rows from the Adj-RIB-In, which
/// holds no NHT state: the rows keep the cost (and the selection) they had.
#[tokio::test]
async fn a_soft_in_replay_keeps_the_cost() {
    let mut bgp = fresh_bgp();
    let low_id = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let high_id = add_ibgp_peer(&mut bgp, "10.0.0.2");
    announce(&mut bgp, low_id, "192.0.2.1");
    announce(&mut bgp, high_id, "192.0.2.2");
    resolve(&mut bgp, "192.0.2.1", 30);
    resolve(&mut bgp, "192.0.2.2", 10);
    assert_eq!(best(&bgp).0, high_id);

    for ident in [low_id, high_id] {
        let (mut top, peers) = split(&mut bgp);
        route_soft_in_peer(ident, &mut top, peers, None);
    }
    assert_eq!(metric_of(&bgp, low_id), 30);
    assert_eq!(metric_of(&bgp, high_id), 10);
    assert_eq!(best(&bgp).0, high_id, "the replay must not reset the costs");
}
