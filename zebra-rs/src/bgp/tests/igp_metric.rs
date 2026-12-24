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
        covering: None,
        shortest: None,
        vxlan: false,
        via: Default::default(),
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

/// Bind `list` as `ident`'s IPv4-unicast inbound policy, where both the
/// ingest (the shard's snapshot) and a soft-in replay read it.
fn bind_in(bgp: &mut Bgp, ident: usize, list: crate::policy::PolicyList) {
    let slot = bgp.peers.get_mut_by_idx(ident).unwrap().policy_list_slot(
        bgp_packet::AfiSafi::new(Afi::Ip, Safi::Unicast),
        crate::bgp::policy::InOut::Input,
    );
    slot.name = Some("IN".into());
    slot.policy_list = Some(list);
    bgp.shard_replace_in_policy(ident);
}

fn soft_in(bgp: &mut Bgp, ident: usize) {
    let (mut top, peers) = split(bgp);
    route_soft_in_peer(ident, &mut top, peers, None);
}

/// The next-hop cache entry for `nh`: whether it is tracked, and for
/// `PREFIX`.
fn tracked_for_prefix(bgp: &Bgp, nh: &str) -> bool {
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    bgp.nexthop_cache
        .entries
        .get(&(0, nh.parse().unwrap()))
        .is_some_and(|e| e.deps.contains(&crate::bgp::nht::NhtDep::V4(prefix)))
}

fn row_of(bgp: &Bgp, ident: usize) -> crate::bgp::route::BgpRib {
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    bgp.shard
        .v4
        .candidates(prefix)
        .iter()
        .find(|r| r.ident == ident)
        .expect("a Loc-RIB row")
        .clone()
}

/// A route the old inbound policy denied has no Loc-RIB row to take the
/// next hop's state from. When a new policy lets it in, the path reads
/// the state from the next-hop cache (here: registered, no answer yet)
/// and waits for the RIB as a received one does, instead of reading
/// reachable at cost 0 and winning on it.
#[tokio::test]
async fn a_route_the_old_policy_denied_comes_back_tracked() {
    use crate::policy::{PolicyAction, PolicyList};
    let mut bgp = fresh_bgp();
    let a = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let b = add_ibgp_peer(&mut bgp, "10.0.0.2");
    let mut deny = PolicyList::default();
    deny.entry(10).action = PolicyAction::Deny;
    bind_in(&mut bgp, a, deny);
    announce(&mut bgp, a, "192.0.2.1");
    announce(&mut bgp, b, "192.0.2.2");
    resolve(&mut bgp, "192.0.2.2", 10);
    assert_eq!(best(&bgp).0, b);

    let mut permit = PolicyList::default();
    permit.entry(10).action = PolicyAction::Permit;
    bind_in(&mut bgp, a, permit);
    soft_in(&mut bgp, a);
    assert!(
        tracked_for_prefix(&bgp, "192.0.2.1"),
        "the replay registers the next hop of the route it lets in"
    );
    assert!(
        !row_of(&bgp, a).nexthop_reachable,
        "unresolved until the RIB answers"
    );
    assert_eq!(best(&bgp).0, b, "an unresolved next hop does not win");

    resolve(&mut bgp, "192.0.2.1", 5);
    assert_eq!(metric_of(&bgp, a), 5);
    let (winner, reason) = best(&bgp);
    assert_eq!(winner, a, "the RIB's answer re-runs the selection");
    assert!(matches!(reason, Reason::IgpMetric), "{reason:?}");
}

/// A new inbound policy sets another next hop: the replay tracks the new
/// one, takes its state from the cache, and releases the old one.
#[tokio::test]
async fn a_next_hop_the_policy_sets_is_tracked_and_the_old_one_released() {
    use crate::policy::{PolicyAction, PolicyList, SetNextHop};
    let mut bgp = fresh_bgp();
    let a = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let b = add_ibgp_peer(&mut bgp, "10.0.0.2");
    let c = add_ibgp_peer(&mut bgp, "10.0.0.3");
    announce(&mut bgp, a, "192.0.2.1");
    announce(&mut bgp, b, "192.0.2.2");
    resolve(&mut bgp, "192.0.2.1", 30);
    resolve(&mut bgp, "192.0.2.2", 10);
    // 192.0.2.3 is already resolved, at cost 5, for another prefix's
    // route: tracking it again brings no RIB answer.
    let mut other = UpdatePacket::new();
    other.bgp_attr = Some(BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str("").unwrap()),
        nexthop: Some(BgpNexthop::Ipv4("192.0.2.3".parse().unwrap())),
        ..Default::default()
    });
    other.ipv4_update.push(Ipv4Nlri {
        id: 0,
        prefix: "10.98.0.0/24".parse().unwrap(),
    });
    {
        let (mut top, peers) = split(&mut bgp);
        route_from_peer(c, other, &mut top, peers, None);
    }
    resolve(&mut bgp, "192.0.2.3", 5);
    assert_eq!(best(&bgp).0, b);

    let mut set = PolicyList::default();
    set.entry(10).action = PolicyAction::Permit;
    set.entry(10).set_next_hop = Some(SetNextHop::Address("192.0.2.3".parse().unwrap()));
    bind_in(&mut bgp, a, set);
    soft_in(&mut bgp, a);

    assert!(tracked_for_prefix(&bgp, "192.0.2.3"));
    assert!(
        !tracked_for_prefix(&bgp, "192.0.2.1"),
        "no path of the prefix uses the old next hop any more"
    );
    assert!(
        !bgp.nexthop_cache
            .entries
            .contains_key(&(0, "192.0.2.1".parse().unwrap())),
        "nothing else uses it: unregistered"
    );
    let row = row_of(&bgp, a);
    assert!(row.nexthop_reachable);
    assert_eq!(
        row.igp_metric, 5,
        "the state of the next hop the policy set"
    );
    let (winner, reason) = best(&bgp);
    assert_eq!(winner, a);
    assert!(matches!(reason, Reason::IgpMetric), "{reason:?}");
}

/// Inbound policy `set next-hop 192.0.2.3` on `ident`.
fn set_next_hop(bgp: &mut Bgp, ident: usize, nh: &str) {
    use crate::policy::{PolicyAction, PolicyList, SetNextHop};
    let mut set = PolicyList::default();
    set.entry(10).action = PolicyAction::Permit;
    set.entry(10).set_next_hop = Some(SetNextHop::Address(nh.parse().unwrap()));
    bind_in(bgp, ident, set);
}

/// A received route whose inbound policy sets the next hop: the row is
/// tracked on that next hop, not on the received one, and follows it.
/// Here the RIB resolves it after the route came in.
#[tokio::test]
async fn ingest_tracks_the_next_hop_the_inbound_policy_sets() {
    let mut bgp = fresh_bgp();
    let a = add_ibgp_peer(&mut bgp, "10.0.0.1");
    set_next_hop(&mut bgp, a, "192.0.2.3");
    announce(&mut bgp, a, "192.0.2.1");
    bgp.nht_restated_drain();
    assert!(tracked_for_prefix(&bgp, "192.0.2.3"));
    assert!(
        !tracked_for_prefix(&bgp, "192.0.2.1"),
        "no path uses the received next hop: the prefix no longer depends on it"
    );
    assert!(
        !row_of(&bgp, a).nexthop_reachable,
        "pending until the RIB answers"
    );

    // The received next hop resolving says nothing about the row.
    resolve(&mut bgp, "192.0.2.1", 30);
    assert!(!row_of(&bgp, a).nexthop_reachable);

    resolve(&mut bgp, "192.0.2.3", 5);
    let row = row_of(&bgp, a);
    assert!(
        row.nexthop_reachable,
        "the RIB's answer for the policy's next hop"
    );
    assert_eq!(row.igp_metric, 5);
    assert!(row.best_path);

    resolve(&mut bgp, "192.0.2.3", 7);
    assert_eq!(metric_of(&bgp, a), 7, "and it follows the IGP");
}

/// The same with a next hop the RIB resolved already, for another
/// route: no RIB answer comes, so the event loop re-evaluates the row.
#[tokio::test]
async fn ingest_takes_the_state_of_a_policy_next_hop_resolved_already() {
    let mut bgp = fresh_bgp();
    let a = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let b = add_ibgp_peer(&mut bgp, "10.0.0.2");
    announce(&mut bgp, b, "192.0.2.3");
    resolve(&mut bgp, "192.0.2.3", 5);
    resolve(&mut bgp, "192.0.2.1", 30);
    set_next_hop(&mut bgp, a, "192.0.2.3");
    announce(&mut bgp, a, "192.0.2.1");
    assert!(
        !row_of(&bgp, a).nexthop_reachable,
        "pending until the event loop's turn"
    );

    bgp.nht_restated_drain();
    let row = row_of(&bgp, a);
    assert!(row.nexthop_reachable);
    assert_eq!(row.igp_metric, 5, "192.0.2.3's cost, not 192.0.2.1's");
}

/// An instance with two shard workers of the global instance's kind.
fn pooled_bgp() -> Bgp {
    let mut bgp = fresh_bgp();
    let (tx, rx) = mpsc::unbounded_channel();
    bgp.shards = Some(crate::bgp::shard::pool::ShardPool::spawn(
        (0..2)
            .map(|_| crate::bgp::shard::BgpShard {
                nht: crate::bgp::shard::ShardNht::Pool,
                ..Default::default()
            })
            .collect(),
        tx,
    ));
    bgp.shard_results_rx = rx;
    bgp
}

/// Turns of the BGP task's loop (a shard worker's answer, then the
/// upkeep) until `done`.
async fn turn_until(bgp: &mut Bgp, mut done: impl FnMut(&Bgp) -> bool) {
    let started = std::time::Instant::now();
    while !done(bgp) {
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "it does not come about"
        );
        tokio::select! {
            Some(result) = bgp.shard_results_rx.recv() => bgp.process_shard_result(result),
            _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
        }
        bgp.event_upkeep();
    }
}

/// A received UPDATE for `prefix` from `from`, next hop `nh`, through the
/// shard pool.
fn announce_pooled(bgp: &mut Bgp, from: usize, prefix: &str, nh: &str) {
    let mut packet = UpdatePacket::new();
    packet.bgp_attr = Some(BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str("").unwrap()),
        nexthop: Some(BgpNexthop::Ipv4(nh.parse().unwrap())),
        ..Default::default()
    });
    packet.ipv4_update.push(Ipv4Nlri {
        id: 0,
        prefix: prefix.parse().unwrap(),
    });
    let shards = bgp.shards.take();
    {
        let (mut top, peers) = split(bgp);
        route_from_peer(from, packet, &mut top, peers, shards.as_ref());
    }
    bgp.shards = shards;
}

/// `row_of`, while the pool's answer may not have come yet.
fn row_now(bgp: &Bgp, ident: usize) -> Option<crate::bgp::route::BgpRib> {
    let prefix: Ipv4Net = PREFIX.parse().unwrap();
    bgp.shard
        .v4
        .candidates(prefix)
        .iter()
        .find(|r| r.ident == ident)
        .cloned()
}

/// With a shard pool: the worker puts the row in pending and main tracks
/// the next hop the policy set, both when it is resolved already and
/// when it is seen for the first time.
#[tokio::test]
async fn a_pool_tracks_the_next_hop_the_inbound_policy_sets() {
    let mut bgp = pooled_bgp();
    let a = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let b = add_ibgp_peer(&mut bgp, "10.0.0.2");
    // 192.0.2.3 resolved for another prefix's route.
    announce_pooled(&mut bgp, b, "10.98.0.0/24", "192.0.2.3");
    resolve(&mut bgp, "192.0.2.3", 5);
    let other: Ipv4Net = "10.98.0.0/24".parse().unwrap();
    turn_until(&mut bgp, |bgp| {
        bgp.shard
            .v4
            .candidates(other)
            .iter()
            .any(|r| r.nexthop_reachable)
    })
    .await;

    set_next_hop(&mut bgp, a, "192.0.2.3");
    announce_pooled(&mut bgp, a, PREFIX, "192.0.2.1");
    turn_until(&mut bgp, |bgp| {
        row_now(bgp, a).is_some_and(|r| r.nexthop_reachable && r.igp_metric == 5)
    })
    .await;
    assert!(tracked_for_prefix(&bgp, "192.0.2.3"));

    // Another next hop, seen for the first time: pending until the RIB
    // answers for it.
    set_next_hop(&mut bgp, a, "192.0.2.4");
    announce_pooled(&mut bgp, a, PREFIX, "192.0.2.1");
    turn_until(&mut bgp, |bgp| {
        row_now(bgp, a)
            .is_some_and(|r| r.attr.nexthop == Some(BgpNexthop::Ipv4("192.0.2.4".parse().unwrap())))
    })
    .await;
    assert!(!row_of(&bgp, a).nexthop_reachable);
    assert!(tracked_for_prefix(&bgp, "192.0.2.4"));
    assert!(
        !tracked_for_prefix(&bgp, "192.0.2.3"),
        "the replaced row's next hop is released"
    );
    assert!(
        tracked_for_prefix(&bgp, "192.0.2.1"),
        "a pool keeps the received next hop (ShardNht::Pool)"
    );
    resolve(&mut bgp, "192.0.2.4", 8);
    turn_until(&mut bgp, |bgp| {
        row_now(bgp, a).is_some_and(|r| r.nexthop_reachable && r.igp_metric == 8)
    })
    .await;
    // A change of cost alone reaches main's read replica too (`show bgp`
    // reads it at N>1).
    resolve(&mut bgp, "192.0.2.4", 9);
    turn_until(&mut bgp, |bgp| {
        row_now(bgp, a).is_some_and(|r| r.igp_metric == 9)
    })
    .await;
}

/// An inbound policy that denies a route, or sets another next hop:
/// the prefix stops depending on the received next hop, which ingest
/// registered, unless another of its paths uses it.
#[tokio::test]
async fn the_received_next_hop_is_released_when_no_path_uses_it() {
    use crate::policy::{PolicyAction, PolicyList};
    let mut bgp = fresh_bgp();
    let a = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let b = add_ibgp_peer(&mut bgp, "10.0.0.2");
    let mut deny = PolicyList::default();
    deny.entry(10).action = PolicyAction::Deny;
    bind_in(&mut bgp, a, deny);
    announce(&mut bgp, a, "192.0.2.1");
    assert!(
        !tracked_for_prefix(&bgp, "192.0.2.1"),
        "denied: nothing uses it"
    );
    assert!(
        bgp.nexthop_cache
            .entries
            .contains_key(&(0, "192.0.2.1".parse().unwrap())),
        "the registration stays, for the next route with it"
    );

    // b's path uses 192.0.2.1: a's denied route releases nothing.
    announce(&mut bgp, b, "192.0.2.1");
    announce(&mut bgp, a, "192.0.2.1");
    assert!(tracked_for_prefix(&bgp, "192.0.2.1"));

    // a's policy now sets another next hop; b's path still uses 192.0.2.1.
    set_next_hop(&mut bgp, a, "192.0.2.3");
    announce(&mut bgp, a, "192.0.2.1");
    assert!(tracked_for_prefix(&bgp, "192.0.2.1"));
    assert!(tracked_for_prefix(&bgp, "192.0.2.3"));
}

/// A withdrawal through the shard pool, of `prefix` from `from`.
fn withdraw_pooled(bgp: &mut Bgp, from: usize, prefix: &str) {
    let mut packet = UpdatePacket::new();
    packet.ipv4_withdraw.push(Ipv4Nlri {
        id: 0,
        prefix: prefix.parse().unwrap(),
    });
    let shards = bgp.shards.take();
    {
        let (mut top, peers) = split(bgp);
        route_from_peer(from, packet, &mut top, peers, shards.as_ref());
    }
    bgp.shards = shards;
}

/// With a shard pool, main tracks a next hop when it dispatches an
/// UPDATE, and releases one when the shard reports a path gone and no
/// other path of the prefix using it. a's withdrawal reaches the worker
/// before b's UPDATE with the same next hop, which main has tracked
/// already: the release must not take the tracking from b's path.
#[tokio::test]
async fn a_release_does_not_take_the_tracking_an_update_on_its_way_needs() {
    let mut bgp = pooled_bgp();
    let a = add_ibgp_peer(&mut bgp, "10.0.0.1");
    let b = add_ibgp_peer(&mut bgp, "10.0.0.2");
    announce_pooled(&mut bgp, a, PREFIX, "192.0.2.1");
    resolve(&mut bgp, "192.0.2.1", 10);
    turn_until(&mut bgp, |bgp| {
        row_now(bgp, a).is_some_and(|r| r.nexthop_reachable && r.igp_metric == 10)
    })
    .await;

    // Both dispatched before either answer is reduced.
    withdraw_pooled(&mut bgp, a, PREFIX);
    announce_pooled(&mut bgp, b, PREFIX, "192.0.2.1");
    turn_until(&mut bgp, |bgp| {
        row_now(bgp, a).is_none() && row_now(bgp, b).is_some()
    })
    .await;
    assert!(
        tracked_for_prefix(&bgp, "192.0.2.1"),
        "b's path uses the next hop"
    );

    // And b's path follows it.
    resolve(&mut bgp, "192.0.2.1", 20);
    turn_until(&mut bgp, |bgp| {
        row_now(bgp, b).is_some_and(|r| r.nexthop_reachable && r.igp_metric == 20)
    })
    .await;
}
