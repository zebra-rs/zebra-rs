//! A unicast path whose next hop would resolve through the path's own
//! prefix is not selected (RFC 4271 §9.1.2).
//!
//! The RIB installs a BGP route through the attached next hop its BGP
//! next hop resolves to, and does not let a plain BGP route cover its own
//! next hop. A leaf that learns a spine's loopback route over an eBGP
//! underlay and again from a multihop session between the loopbacks, with
//! the loopback itself as next hop, ran into that: the second path
//! resolved the loopback through the route learned on the link and joined
//! the selection, the RIB then saw the loopback route covering its own
//! next hop and reported the loopback unreachable, the path left, the
//! loopback resolved again, and the loop restarted.
//!
//! The same holds for a prefix that holds its next hop under a shorter
//! cover: installed, the prefix would be the next hop's longest match.
//! A route under the prefix that is not a plain BGP one (IGP, static,
//! connected, kernel) or a more specific route keeps the next hop
//! resolved, and the path eligible.

use super::*;
use crate::bgp::nht::NhtDep;
use crate::bgp::peer::{Peer, PeerType, State};
use crate::bgp::route::route_from_peer;
use crate::rib::client::RibInbound;
use crate::rib::inst::nht_install_tests as rib_tests;
use crate::rib::nht::{NexthopResolution, NhtCovering};
use bgp_packet::{
    Afi, AfiSafi, As4Path, BgpAttr, BgpNexthop, CapMultiProtocol, Ipv4Nlri, Origin, Safi,
    UpdatePacket,
};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::str::FromStr;
use std::time::Duration;
use tokio::sync::mpsc;

const ROUTER_ID: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 11);
const V4U: AfiSafi = AfiSafi {
    afi: Afi::Ip,
    safi: Safi::Unicast,
};

/// The spine loopback, learned both ways.
const LOOPBACK: &str = "10.0.0.101/32";
const SPINE_LO: &str = "10.0.0.101";
const SPINE_LINK: &str = "10.1.1.1";

/// What the RIB was asked to install: the next hops of each prefix
/// (empty after a delete), and how many install / delete messages each
/// prefix got.
struct Fib {
    rx: mpsc::UnboundedReceiver<RibInbound>,
    legs: BTreeMap<Ipv4Net, Vec<IpAddr>>,
    sent: BTreeMap<Ipv4Net, usize>,
}

impl Fib {
    /// The install / delete messages `prefix` got since the last call.
    fn sent(&mut self, prefix: &str) -> usize {
        self.drain();
        let prefix: Ipv4Net = prefix.parse().unwrap();
        self.sent.remove(&prefix).unwrap_or(0)
    }

    fn legs(&mut self, prefix: &str) -> Vec<IpAddr> {
        self.drain();
        let prefix: Ipv4Net = prefix.parse().unwrap();
        self.legs.get(&prefix).cloned().unwrap_or_default()
    }

    fn drain(&mut self) {
        while let Ok(m) = self.rx.try_recv() {
            match &m.msg {
                crate::rib::Message::Ipv4Add { prefix, .. }
                | crate::rib::Message::Ipv4Del { prefix, .. } => {
                    *self.sent.entry(*prefix).or_default() += 1;
                }
                _ => {}
            }
            match m.msg {
                crate::rib::Message::Ipv4Add { prefix, rib } => {
                    let legs = match rib.nexthop {
                        crate::rib::Nexthop::Uni(uni) => vec![uni.addr],
                        crate::rib::Nexthop::Multi(multi) => {
                            multi.nexthops.iter().map(|u| u.addr).collect()
                        }
                        _ => Vec::new(),
                    };
                    self.legs.insert(prefix, legs);
                }
                crate::rib::Message::Ipv4Del { prefix, .. } => {
                    self.legs.insert(prefix, Vec::new());
                }
                _ => {}
            }
        }
    }
}

fn new_bgp(shards: usize) -> (Bgp, Fib) {
    let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
    let (_rib_rx_tx, rib_rx) = mpsc::unbounded_channel();
    let client =
        crate::rib::client::RibClient::new(inbound_tx, crate::rib::client::ProtoId::from_raw(0));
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
    bgp.asn = 65011;
    bgp.router_id = ROUTER_ID;
    if shards > 1 {
        let (tx, rx) = mpsc::unbounded_channel();
        bgp.shards = Some(crate::bgp::shard::pool::ShardPool::spawn(
            (0..shards).map(|_| Default::default()).collect(),
            tx,
        ));
        bgp.shard_results_rx = rx;
    }
    (
        bgp,
        Fib {
            rx: inbound_rx,
            legs: BTreeMap::new(),
            sent: BTreeMap::new(),
        },
    )
}

/// An Established eBGP neighbor of AS `remote_as` at `addr`, with AddPath send
/// toward it when `addpath`.
fn add_peer(bgp: &mut Bgp, addr: &str, remote_as: u32, addpath: bool) -> (usize, Rx) {
    let (tx, rx) = mpsc::channel(64);
    Box::leak(Box::new(rx));
    let ip: IpAddr = addr.parse().unwrap();
    let mut peer = Peer::new(
        0,
        65011,
        ROUTER_ID,
        remote_as,
        ip,
        None,
        tx,
        crate::context::ProtoContext::default_table_no_rib(),
    );
    peer.state = State::Established;
    peer.peer_type = PeerType::EBGP;
    // Both sessions to the spine carry its BGP Identifier.
    peer.remote_id = SPINE_LO.parse().unwrap();
    let entry = peer
        .cap_map
        .entries
        .entry(CapMultiProtocol::new(&V4U.afi, &V4U.safi))
        .or_default();
    entry.send = true;
    entry.recv = true;
    if addpath {
        peer.opt.add_path.entry(V4U).or_default().send = true;
    }
    peer.param.local_addr = Some("10.0.0.11:179".parse().unwrap());
    let (ptx, prx) = mpsc::unbounded_channel();
    peer.packet_tx = Some(ptx);
    bgp.peers.insert(ip, peer);
    let id = bgp.peers.get(&ip).unwrap().ident;
    bgp.peers.membership_enroll(id);
    crate::bgp::update_group::attach(&mut bgp.update_groups, &mut bgp.peers, id, ROUTER_ID, false);
    (id, prx)
}

type Rx = mpsc::UnboundedReceiver<bytes::BytesMut>;

/// `maximum-paths <n>` for IPv4 unicast, handed to the pool at N>1.
fn set_max_paths(bgp: &mut Bgp, max_paths: u32) {
    bgp.shard.v4.2.max_paths = max_paths;
    bgp.multipath_resync(V4U);
}

/// One UPDATE from `from` for `prefixes` via `nh`, through the ingest.
fn announce(bgp: &mut Bgp, from: usize, prefixes: &[&str], nh: &str) {
    let mut packet = UpdatePacket::new();
    packet.bgp_attr = Some(BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str("65000").unwrap()),
        nexthop: Some(BgpNexthop::Ipv4(nh.parse().unwrap())),
        ..Default::default()
    });
    for prefix in prefixes {
        packet.ipv4_update.push(Ipv4Nlri {
            id: 0,
            prefix: prefix.parse().unwrap(),
        });
    }
    receive(bgp, from, packet);
}

/// One UPDATE from `from` withdrawing `prefixes`.
fn withdraw(bgp: &mut Bgp, from: usize, prefixes: &[&str]) {
    let mut packet = UpdatePacket::new();
    for prefix in prefixes {
        packet.ipv4_withdraw.push(Ipv4Nlri {
            id: 0,
            prefix: prefix.parse().unwrap(),
        });
    }
    receive(bgp, from, packet);
}

fn receive(bgp: &mut Bgp, from: usize, packet: UpdatePacket) {
    let mut top = BgpTop {
        router_id: &bgp.router_id,
        srv6_ipv6_export: None,
        local_rib: &mut bgp.local_rib,
        shard: &mut bgp.shard,
        tx: &bgp.tx,
        rib_client: &bgp.ctx.rib,
        attr_store: &mut bgp.attr_store,
        update_groups: &mut bgp.update_groups,
        interface_addrs: &bgp.interface_addrs,
        vrf_export: None,
        color_policy: None,
        flex_algo_routes: None,
        flex_algo_srv6_routes: None,
        vrf_import: None,
        nexthop_cache: Some(&mut bgp.nexthop_cache),
        vrf_transport_v4: None,
        vrf_transport_v6: None,
        as_sets_withdraw: bgp.as_sets_withdraw,
    };
    route_from_peer(from, packet, &mut top, &mut bgp.peers, bgp.shards.as_ref());
}

/// The RIB's NHT reply: `nh` resolves through `covering` (a prefix and
/// whether a non-BGP resolver there survives a BGP install at that
/// prefix), or does not resolve.
fn resolve(bgp: &mut Bgp, nh: &str, covering: Option<(&str, bool)>) {
    resolve_at(bgp, nh, covering, 0);
}

/// [`resolve`] at IGP cost `metric`.
fn resolve_at(bgp: &mut Bgp, nh: &str, covering: Option<(&str, bool)>, metric: u32) {
    let resolution = NexthopResolution {
        reachable: covering.is_some(),
        metric,
        nexthops: Vec::new(),
        covering: covering.map(|(prefix, underlay)| NhtCovering {
            prefix: prefix.parse().unwrap(),
            underlay,
            igp: None,
        }),
        shortest: None,
        vxlan: false,
        via: Default::default(),
    };
    bgp.nht_handle_update(0, nh.parse().unwrap(), &resolution);
}

/// The loopback route as the RIB holds it once the underlay path is in:
/// spine link connected; at the loopback prefix only the plain BGP route.
fn underlay_up(bgp: &mut Bgp) {
    resolve(bgp, SPINE_LINK, Some(("10.1.1.0/30", true)));
    resolve(bgp, SPINE_LO, Some((LOOPBACK, false)));
}

/// Main reduces every pool result dispatched so far (no-op at N=1).
async fn settle(bgp: &mut Bgp) {
    let Some(pool) = bgp.shards.as_ref() else {
        return;
    };
    let mut barriers = Vec::new();
    pool.broadcast(|| {
        let (reply, rx) = tokio::sync::oneshot::channel();
        barriers.push(rx);
        crate::bgp::shard::ShardMsg::CountAdjInV4All { reply }
    });
    for rx in barriers {
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .expect("the pool answers")
            .unwrap();
    }
    while let Ok(result) = bgp.shard_results_rx.try_recv() {
        bgp.process_shard_result(result);
    }
}

fn addr(s: &str) -> IpAddr {
    s.parse().unwrap()
}

/// The overlay session (next hop = the loopback) has the lower peer
/// address (10.0.0.101 < 10.1.1.1), so it would win the final tie-break
/// between the two sessions to the same spine.
async fn loopback_both_ways(shards: usize, max_paths: u32) -> (Bgp, Fib, usize, usize) {
    let (mut bgp, fib) = new_bgp(shards);
    set_max_paths(&mut bgp, max_paths);
    let (overlay, _) = add_peer(&mut bgp, SPINE_LO, 65000, false);
    let (underlay, _) = add_peer(&mut bgp, SPINE_LINK, 65000, false);
    announce(&mut bgp, overlay, &[LOOPBACK], SPINE_LO);
    announce(&mut bgp, underlay, &[LOOPBACK], SPINE_LINK);
    underlay_up(&mut bgp);
    settle(&mut bgp).await;
    (bgp, fib, overlay, underlay)
}

#[tokio::test]
async fn a_host_route_through_itself_is_neither_best_nor_multipath() {
    for shards in [1, 2] {
        for max_paths in [1, 8] {
            let (_bgp, mut fib, _, _) = loopback_both_ways(shards, max_paths).await;
            assert_eq!(
                fib.legs(LOOPBACK),
                vec![addr(SPINE_LINK)],
                "N={shards} maximum-paths {max_paths}: only the underlay leg"
            );
        }
    }
}

/// The underlay leaves: the loopback no longer resolves, and the self
/// path cannot hold the loopback route up on its own.
#[tokio::test]
async fn the_self_path_does_not_survive_the_underlay() {
    for shards in [1, 2] {
        let (mut bgp, mut fib, _, _) = loopback_both_ways(shards, 8).await;
        resolve(&mut bgp, SPINE_LINK, None);
        resolve(&mut bgp, SPINE_LO, None);
        settle(&mut bgp).await;
        assert!(fib.legs(LOOPBACK).is_empty(), "N={shards}");
    }
}

/// The self path is withdrawn and announced again, then the underlay
/// path is withdrawn: the self path stays out throughout and drops its
/// NHT dependency when withdrawn.
#[tokio::test]
async fn withdraws_around_the_self_path_keep_it_out() {
    let prefix: Ipv4Net = LOOPBACK.parse().unwrap();
    for shards in [1, 2] {
        let (mut bgp, mut fib, overlay, underlay) = loopback_both_ways(shards, 8).await;
        withdraw(&mut bgp, overlay, &[LOOPBACK]);
        settle(&mut bgp).await;
        assert_eq!(fib.legs(LOOPBACK), vec![addr(SPINE_LINK)], "N={shards}");
        let tracked = bgp
            .nexthop_cache
            .entries
            .get(&(0, addr(SPINE_LO)))
            .is_some_and(|e| e.deps.contains(&NhtDep::V4(prefix)));
        assert!(!tracked, "N={shards}: the withdrawn path is untracked");

        announce(&mut bgp, overlay, &[LOOPBACK], SPINE_LO);
        resolve(&mut bgp, SPINE_LO, Some((LOOPBACK, false)));
        settle(&mut bgp).await;
        assert_eq!(fib.legs(LOOPBACK), vec![addr(SPINE_LINK)], "N={shards}");

        withdraw(&mut bgp, underlay, &[LOOPBACK]);
        settle(&mut bgp).await;
        assert!(fib.legs(LOOPBACK).is_empty(), "N={shards}");
    }
}

/// A route that covers its next hop is eligible while a more specific
/// route resolves the next hop: an aggregate holding the peer's link, or
/// the BGP copy of a connected prefix.
#[tokio::test]
async fn a_more_specific_or_non_bgp_cover_keeps_the_path_eligible() {
    let (mut bgp, mut fib) = new_bgp(1);
    let (peer, _) = add_peer(&mut bgp, SPINE_LINK, 65000, false);
    announce(&mut bgp, peer, &["10.1.0.0/16", "10.1.1.0/30"], SPINE_LINK);
    resolve(&mut bgp, SPINE_LINK, Some(("10.1.1.0/30", true)));
    assert_eq!(fib.legs("10.1.0.0/16"), vec![addr(SPINE_LINK)]);
    assert_eq!(fib.legs("10.1.1.0/30"), vec![addr(SPINE_LINK)]);
}

/// An IGP underlay carries the spine loopback, and the multihop session
/// advertises it again with the loopback as next hop. The IGP route at
/// the loopback prefix resolves the loopback before and after the BGP
/// route goes in, so the path stays eligible; when NHT then resolves the
/// loopback through the installed BGP entry only the egress changes, and
/// nothing is withdrawn.
#[tokio::test]
async fn an_igp_route_at_the_same_prefix_keeps_the_path_installed() {
    let (mut bgp, mut fib) = new_bgp(1);
    let (overlay, _) = add_peer(&mut bgp, SPINE_LO, 65000, false);
    announce(&mut bgp, overlay, &[LOOPBACK], SPINE_LO);
    resolve(&mut bgp, SPINE_LO, Some((LOOPBACK, true)));
    assert_eq!(fib.legs(LOOPBACK), vec![addr(SPINE_LO)]);
    let installed = NexthopResolution {
        reachable: true,
        metric: 0,
        nexthops: vec![crate::rib::nht::ResolvedNexthop {
            addr: addr(SPINE_LO),
            ifindex: 3,
            labels: vec![],
            segs: vec![],
            seg_encap: None,
        }],
        covering: Some(NhtCovering {
            prefix: LOOPBACK.parse().unwrap(),
            underlay: true,
            igp: None,
        }),
        shortest: None,
        vxlan: false,
        via: Default::default(),
    };
    bgp.nht_handle_update(0, addr(SPINE_LO), &installed);
    assert_eq!(fib.legs(LOOPBACK), vec![addr(SPINE_LO)]);
    let prefix: Ipv4Net = LOOPBACK.parse().unwrap();
    assert!(bgp.shard.v4.candidates(prefix)[0].nexthop_reachable);
}

/// An AddPath neighbor is sent every eligible candidate; the self path is
/// not one.
#[tokio::test]
async fn the_addpath_neighbor_is_not_sent_the_self_path() {
    let (mut bgp, _fib, _overlay, underlay) = loopback_both_ways(1, 8).await;
    let (c, _rx) = add_peer(&mut bgp, "10.0.0.12", 65012, true);
    let mut top = BgpTop {
        router_id: &bgp.router_id,
        srv6_ipv6_export: None,
        local_rib: &mut bgp.local_rib,
        shard: &mut bgp.shard,
        tx: &bgp.tx,
        rib_client: &bgp.ctx.rib,
        attr_store: &mut bgp.attr_store,
        update_groups: &mut bgp.update_groups,
        interface_addrs: &bgp.interface_addrs,
        vrf_export: None,
        color_policy: None,
        flex_algo_routes: None,
        flex_algo_srv6_routes: None,
        vrf_import: None,
        nexthop_cache: Some(&mut bgp.nexthop_cache),
        vrf_transport_v4: None,
        vrf_transport_v6: None,
        as_sets_withdraw: bgp.as_sets_withdraw,
    };
    let peer = bgp.peers.get_mut_by_idx(c).unwrap();
    crate::bgp::route::route_sync_ipv4(peer, &mut top);
    let prefix: Ipv4Net = LOOPBACK.parse().unwrap();
    let underlay_id = bgp
        .shard
        .v4
        .candidates(prefix)
        .iter()
        .find(|r| r.ident == underlay)
        .unwrap()
        .local_id;
    let held: Vec<u32> = bgp
        .peers
        .get_by_idx(c)
        .unwrap()
        .adj_out
        .v4
        .0
        .get(&prefix)
        .map_or(Vec::new(), |rows| rows.iter().map(|r| r.local_id).collect());
    assert_eq!(held, vec![underlay_id]);
}

/// leaf2's loopback reaches leaf1 over the underlay and, from the multihop
/// session, with the spine's loopback as next hop, which only the BGP
/// route for that loopback resolves. The prefix does not hold that next
/// hop, so the path is eligible: the RIB installs it
/// through the attached next hop. It has the lower peer address and wins
/// the final tie-break.
#[tokio::test]
async fn a_next_hop_only_bgp_resolves_is_selected_for_another_prefix() {
    const LEAF2_LO: &str = "10.0.0.12/32";
    for shards in [1, 2] {
        for max_paths in [1, 8] {
            let (mut bgp, mut fib) = new_bgp(shards);
            set_max_paths(&mut bgp, max_paths);
            let (overlay, _) = add_peer(&mut bgp, SPINE_LO, 65000, false);
            let (underlay, _) = add_peer(&mut bgp, SPINE_LINK, 65000, false);
            announce(&mut bgp, overlay, &[LEAF2_LO], SPINE_LO);
            announce(&mut bgp, underlay, &[LEAF2_LO], SPINE_LINK);
            underlay_up(&mut bgp);
            settle(&mut bgp).await;
            let mut legs = fib.legs(LEAF2_LO);
            legs.sort();
            let mut want = vec![addr(SPINE_LO)];
            if max_paths > 1 {
                want.push(addr(SPINE_LINK));
            }
            want.sort();
            assert_eq!(legs, want, "N={shards} maximum-paths {max_paths}");
        }
    }
}

/// One next hop tracked by a unicast path, a VPNv4 path and a
/// labeled-unicast path for the prefix that holds it. When only BGP
/// resolves it there, the unicast path is gated off and the other two
/// become reachable: a VPN prefix lives in a VRF table and a labeled
/// route is one the RIB resolves through, so the gate is per family.
#[tokio::test]
async fn the_gate_closes_for_unicast_only_on_a_shared_next_hop() {
    use crate::bgp::route::{BgpRib, BgpRibType, VpnNexthop};
    use bgp_packet::{Label, RouteDistinguisher, Vpnv4Nexthop};
    let (mut bgp, _fib) = new_bgp(1);
    let (peer, _) = add_peer(&mut bgp, SPINE_LO, 65000, false);
    let prefix: Ipv4Net = LOOPBACK.parse().unwrap();
    let nh = addr(SPINE_LO);
    let nh4: Ipv4Addr = SPINE_LO.parse().unwrap();
    let rd = RouteDistinguisher::from_str("65000:1").unwrap();
    let row = |nexthop: BgpNexthop, label: Option<Label>, vpn: Option<VpnNexthop>| {
        let attr = BgpAttr {
            origin: Some(Origin::Igp),
            aspath: Some(As4Path::from_str("65000").unwrap()),
            nexthop: Some(nexthop),
            ..Default::default()
        };
        let mut rib = BgpRib::new(peer, nh4, BgpRibType::EBGP, 0, 0, &attr, label, vpn, false);
        rib.nexthop_reachable = false;
        rib
    };
    bgp.shard
        .v4
        .update(prefix, row(BgpNexthop::Ipv4(nh4), None, None));
    let v = Vpnv4Nexthop { rd, nhop: nh };
    bgp.shard.v4vpn.entry(rd).or_default().update(
        prefix,
        row(
            BgpNexthop::Vpnv4(v.clone()),
            Some(Label::new(100, 0, true)),
            Some(VpnNexthop::V4(v)),
        ),
    );
    bgp.shard.v4lu.update(
        prefix,
        row(BgpNexthop::Ipv4(nh4), Some(Label::new(200, 0, true)), None),
    );
    for dep in [
        NhtDep::V4(prefix),
        NhtDep::V4vpn(rd, prefix),
        NhtDep::V4lu(prefix),
    ] {
        bgp.nexthop_cache.track(0, nh, dep);
    }
    resolve(&mut bgp, SPINE_LO, Some((LOOPBACK, false)));
    assert!(!bgp.shard.v4.candidates(prefix)[0].nexthop_reachable);
    assert!(bgp.shard.v4vpn[&rd].candidates(prefix)[0].nexthop_reachable);
    assert!(bgp.shard.v4lu.candidates(prefix)[0].nexthop_reachable);
}

/// A path that would resolve through itself is not advertised either: a
/// plain neighbor holds it only while a more specific route resolves its
/// next hop.
#[tokio::test]
async fn a_path_through_itself_is_not_advertised() {
    const PREFIX: &str = "10.0.0.0/24";
    let (mut bgp, mut fib) = new_bgp(1);
    let (source, _) = add_peer(&mut bgp, SPINE_LO, 65000, false);
    let (plain, _rx) = add_peer(&mut bgp, "10.0.0.12", 65012, false);
    announce(&mut bgp, source, &[PREFIX], SPINE_LO);
    let held = |bgp: &Bgp| {
        let prefix: Ipv4Net = PREFIX.parse().unwrap();
        bgp.peers
            .get_by_idx(plain)
            .unwrap()
            .adj_out
            .v4
            .0
            .get(&prefix)
            .map_or(0, |rows| rows.len())
    };
    resolve(&mut bgp, SPINE_LO, Some(("10.0.0.0/16", true)));
    assert_eq!(held(&bgp), 0);
    assert!(fib.legs(PREFIX).is_empty());
    resolve(&mut bgp, SPINE_LO, Some((LOOPBACK, true)));
    assert_eq!(held(&bgp), 1);
    assert_eq!(fib.legs(PREFIX), vec![addr(SPINE_LO)]);
    resolve(&mut bgp, SPINE_LO, Some(("10.0.0.0/16", true)));
    assert_eq!(held(&bgp), 0);
    assert!(fib.legs(PREFIX).is_empty());
}

/// A best-path recompute (a MED knob change) re-evaluates the tracked
/// prefixes with each next hop's cached reachability; it must not reopen
/// the gate.
#[tokio::test]
async fn a_bestpath_recompute_keeps_the_gate() {
    for shards in [1, 2] {
        for max_paths in [1, 8] {
            let (mut bgp, mut fib, _, _) = loopback_both_ways(shards, max_paths).await;
            bgp.bestpath_recompute_all();
            settle(&mut bgp).await;
            assert_eq!(
                fib.legs(LOOPBACK),
                vec![addr(SPINE_LINK)],
                "N={shards} maximum-paths {max_paths}"
            );
        }
    }
}

/// The IGP route at the loopback's prefix goes and a plain BGP route
/// stays: the next hop is still reachable, but the path for that prefix
/// would now resolve through itself. Only that dep is re-evaluated, and
/// gated off.
#[test]
fn the_cache_reevaluates_when_the_route_under_the_prefix_goes() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    let lo = addr(SPINE_LO);
    let dep = NhtDep::V4(LOOPBACK.parse().unwrap());
    let via = |underlay| NexthopResolution {
        reachable: true,
        covering: Some(NhtCovering {
            prefix: LOOPBACK.parse().unwrap(),
            underlay,
            igp: None,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    c.track(0, lo, dep.clone());
    c.update(0, lo, &via(true));
    assert_eq!(c.track(0, lo, dep.clone()), (false, true));
    assert_eq!(
        c.update(0, lo, &via(false)),
        CacheChange::Gate {
            moved: vec![dep.clone()],
            rest: vec![],
        }
    );
    assert_eq!(c.track(0, lo, dep.clone()), (false, false));
}

/// A refresh of a path whose next hop would resolve through its own
/// prefix re-runs the ingest gate, which must keep it out — also when the
/// same UPDATE carries an eligible prefix (one N>1 batch per shard used to
/// share a single gate value). 10.5.5.0/24 holds its next hop 10.5.5.5,
/// which an IGP 10.5.0.0/16 resolves: installed, the /24 would be the
/// next hop's longest match.
#[tokio::test]
async fn a_refresh_keeps_the_self_path_out_next_to_an_eligible_prefix() {
    const SELF: &str = "10.5.5.0/24";
    for shards in [1, 2] {
        let (mut bgp, mut fib) = new_bgp(shards);
        set_max_paths(&mut bgp, 1);
        let (peer, _) = add_peer(&mut bgp, "10.9.9.9", 65000, false);
        // A prefix on the same shard, so both ride one batch.
        let other = (0..=255u8)
            .map(|i| format!("10.40.{i}.0/24"))
            .find(|p| {
                bgp.shards.as_ref().is_none_or(|pool| {
                    let p: Ipv4Net = p.parse().unwrap();
                    let s: Ipv4Net = SELF.parse().unwrap();
                    pool.shard_of(IpAddr::V4(p.addr())) == pool.shard_of(IpAddr::V4(s.addr()))
                })
            })
            .unwrap();
        announce(&mut bgp, peer, &[&other], "10.5.5.5");
        resolve(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)));
        settle(&mut bgp).await;
        // The self prefix first, the eligible one last.
        announce(&mut bgp, peer, &[SELF, &other], "10.5.5.5");
        settle(&mut bgp).await;
        assert!(fib.legs(SELF).is_empty(), "N={shards}");
        assert_eq!(fib.legs(&other), vec![addr("10.5.5.5")], "N={shards}");
    }
}

/// The textbook case: 10.5.5.0/24 via 10.5.5.5, which resolves through an
/// IGP 10.5.0.0/16. Installed, the /24 would be the next hop's longest
/// match and could not resolve it. A more specific IGP route makes the
/// path eligible; when it goes, the path is ineligible again — a move of
/// the covering route alone, with reachability unchanged.
#[tokio::test]
async fn a_covering_route_move_reopens_and_closes_the_gate() {
    let (mut bgp, mut fib) = new_bgp(1);
    let (peer, _) = add_peer(&mut bgp, "10.9.9.9", 65000, false);
    announce(&mut bgp, peer, &["10.5.5.0/24"], "10.5.5.5");
    resolve(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)));
    assert!(fib.legs("10.5.5.0/24").is_empty());
    resolve(&mut bgp, "10.5.5.5", Some(("10.5.5.0/28", true)));
    assert_eq!(fib.legs("10.5.5.0/24"), vec![addr("10.5.5.5")]);
    resolve(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)));
    assert!(fib.legs("10.5.5.0/24").is_empty());
}

#[test]
fn resolves_through_itself_by_prefix_and_cover() {
    use crate::bgp::nht::resolves_through_itself;
    let v4 = |p: &str| NhtDep::V4(p.parse().unwrap());
    let v6 = |p: &str| NhtDep::V6(p.parse::<Ipv6Net>().unwrap());
    let cover = |p: &str, underlay| {
        Some(NhtCovering {
            prefix: p.parse::<IpNet>().unwrap(),
            underlay,
            igp: None,
        })
    };
    let nh = addr("10.5.5.5");
    let through =
        |dep: &NhtDep, nh, c: Option<NhtCovering>| resolves_through_itself(dep, nh, c.as_ref());
    // A shorter cover would be replaced as the longest match, whatever
    // resolves the next hop there.
    for underlay in [true, false] {
        assert!(through(
            &v4("10.5.5.0/24"),
            nh,
            cover("10.5.0.0/16", underlay)
        ));
    }
    // A more specific cover keeps resolving it.
    for underlay in [true, false] {
        assert!(!through(
            &v4("10.5.0.0/16"),
            nh,
            cover("10.5.5.0/24", underlay)
        ));
    }
    // A default route never resolves a next hop (`resolve_v4_inner`),
    // so a cover is never /0; a default-route path is less specific
    // than any cover and keeps the next hop resolved.
    for underlay in [true, false] {
        assert!(!through(
            &v4("0.0.0.0/0"),
            nh,
            cover("10.5.0.0/16", underlay)
        ));
    }
    // At the prefix itself: a route of another protocol keeps resolving
    // it, a BGP route alone does not.
    assert!(!through(&v4("10.5.5.0/24"), nh, cover("10.5.5.0/24", true)));
    assert!(through(&v4("10.5.5.0/24"), nh, cover("10.5.5.0/24", false)));
    assert!(through(&v4("10.5.5.5/32"), nh, cover("10.5.5.5/32", false)));
    // The prefix does not hold the next hop.
    for underlay in [true, false] {
        assert!(!through(
            &v4("10.6.0.0/24"),
            nh,
            cover("10.5.0.0/16", underlay)
        ));
        assert!(!through(
            &v4("10.6.0.0/24"),
            nh,
            cover("10.5.5.5/32", underlay)
        ));
    }
    // Unresolved: the reachability gate already decides.
    assert!(!through(&v4("10.5.5.0/24"), nh, None));
    // IPv6, and a family mismatch.
    let nh6 = addr("2001:db8:5::5");
    assert!(through(
        &v6("2001:db8:5::/64"),
        nh6,
        cover("2001:db8::/32", true)
    ));
    assert!(through(
        &v6("2001:db8:5::5/128"),
        nh6,
        cover("2001:db8:5::5/128", false)
    ));
    assert!(!through(
        &v6("2001:db8:5::5/128"),
        nh6,
        cover("2001:db8:5::5/128", true)
    ));
    assert!(!through(
        &v6("2001:db8:5::/64"),
        nh,
        cover("10.5.0.0/16", false)
    ));
    // Only unicast deps.
    let rd = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
    let vpn = NhtDep::V4vpn(rd, "10.5.5.0/24".parse().unwrap());
    assert!(!through(&vpn, nh, cover("10.5.0.0/16", false)));
    let lu = NhtDep::V4lu("10.5.5.0/24".parse().unwrap());
    assert!(!through(&lu, nh, cover("10.5.0.0/16", false)));
}

/// The cache gates each dep, and a cover move re-evaluates the deps whose
/// gate it changes, and only those.
#[test]
fn the_cache_gates_each_dep_and_flags_a_cover_move() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    let nh = addr("10.5.5.5");
    let own = NhtDep::V4("10.5.5.0/24".parse().unwrap());
    let other = NhtDep::V4("10.40.0.0/24".parse().unwrap());
    let via = |prefix: &str| NexthopResolution {
        reachable: true,
        covering: Some(NhtCovering {
            prefix: prefix.parse().unwrap(),
            underlay: true,
            igp: None,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    assert_eq!(c.track(0, nh, own.clone()), (true, false));
    assert!(matches!(
        c.update(0, nh, &via("10.5.0.0/16")),
        CacheChange::Selection(_)
    ));
    assert_eq!(
        c.track(0, nh, own.clone()),
        (false, false),
        "through itself"
    );
    assert_eq!(
        c.track(0, nh, other.clone()),
        (false, true),
        "another prefix"
    );
    // A more specific cover appears and the self dep's gate opens.
    assert_eq!(
        c.update(0, nh, &via("10.5.5.0/28")),
        CacheChange::Gate {
            moved: vec![own.clone()],
            rest: vec![],
        }
    );
    assert_eq!(c.track(0, nh, own.clone()), (false, true));
    // A move that changes no dep's gate is not a reachability change.
    let mut c = NexthopCache::default();
    c.track(0, nh, other.clone());
    c.update(0, nh, &via("10.5.0.0/16"));
    assert_eq!(c.update(0, nh, &via("10.0.0.0/8")), CacheChange::Unchanged);
    // Nor is a move over a dep that holds the next hop when its gate
    // stays as it was: /8 and /16 are both shorter than the /24.
    c.track(0, nh, own.clone());
    assert_eq!(c.update(0, nh, &via("10.5.0.0/16")), CacheChange::Unchanged);
    // IPv6: the dep that holds the next hop is found among the others.
    let nh6 = addr("2001:db8:5::5");
    let own6 = NhtDep::V6("2001:db8:5::/64".parse().unwrap());
    let other6 = NhtDep::V6("2001:db8:40::/64".parse().unwrap());
    let mut c = NexthopCache::default();
    c.track(0, nh6, own6.clone());
    c.track(0, nh6, other6.clone());
    c.update(0, nh6, &via("2001:db8:5::5/128"));
    assert_eq!(c.track(0, nh6, own6.clone()), (false, true));
    assert_eq!(
        c.update(0, nh6, &via("2001:db8::/32")),
        CacheChange::Gate {
            moved: vec![own6.clone()],
            rest: vec![],
        }
    );
    assert_eq!(c.track(0, nh6, own6.clone()), (false, false));
    assert_eq!(c.track(0, nh6, other6.clone()), (false, true));
}

/// A cover move that flips one prefix's gate leaves the next hop's other
/// deps alone: another unicast prefix and a VPNv4 prefix are not
/// re-evaluated. When the egress moves at the same time, they get the
/// transport-only re-install a reroute gives them.
#[test]
fn a_cover_move_reevaluates_only_the_prefix_whose_gate_flips() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    use crate::rib::nht::ResolvedNexthop;
    use std::collections::BTreeSet;
    let nh = addr("10.5.5.5");
    let own = NhtDep::V4("10.5.5.0/24".parse().unwrap());
    let other = NhtDep::V4("10.40.0.0/24".parse().unwrap());
    let rd = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
    let vpn = NhtDep::V4vpn(rd, "10.5.5.0/24".parse().unwrap());
    let via = |prefix: &str, ifindex: u32| NexthopResolution {
        reachable: true,
        nexthops: vec![ResolvedNexthop {
            addr: addr("10.1.1.1"),
            ifindex,
            labels: vec![],
            segs: vec![],
            seg_encap: None,
        }],
        covering: Some(NhtCovering {
            prefix: prefix.parse().unwrap(),
            underlay: true,
            igp: None,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    for d in [&own, &other, &vpn] {
        c.track(0, nh, d.clone());
    }
    c.update(0, nh, &via("10.5.0.0/16", 2));
    assert_eq!(
        c.update(0, nh, &via("10.5.5.0/28", 2)),
        CacheChange::Gate {
            moved: vec![own.clone()],
            rest: vec![],
        }
    );
    // Back under the /16 over another link.
    match c.update(0, nh, &via("10.5.0.0/16", 3)) {
        CacheChange::Gate { moved, rest } => {
            assert_eq!(moved, vec![own.clone()]);
            assert_eq!(
                rest.into_iter().collect::<BTreeSet<_>>(),
                BTreeSet::from([other.clone(), vpn.clone()])
            );
        }
        change => panic!("expected a gate change, got {change:?}"),
    }
}

/// At N>1 one NHT reply gates the prefixes on one shard apart: the one
/// holding its next hop under a shorter cover stays out, its neighbour on
/// the same shard goes in (one NHT batch per shard used to carry a single
/// gate value).
#[tokio::test]
async fn one_nht_reply_gates_prefixes_on_one_shard_apart() {
    const SELF: &str = "10.5.5.0/24";
    let (mut bgp, mut fib) = new_bgp(2);
    let (peer, _) = add_peer(&mut bgp, "10.9.9.9", 65000, false);
    let other = (0..=255u8)
        .map(|i| format!("10.40.{i}.0/24"))
        .find(|p| {
            let pool = bgp.shards.as_ref().unwrap();
            let p: Ipv4Net = p.parse().unwrap();
            let s: Ipv4Net = SELF.parse().unwrap();
            pool.shard_of(IpAddr::V4(p.addr())) == pool.shard_of(IpAddr::V4(s.addr()))
        })
        .unwrap();
    // Both wait for the next hop's first resolution.
    announce(&mut bgp, peer, &[SELF, &other], "10.5.5.5");
    settle(&mut bgp).await;
    resolve(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)));
    settle(&mut bgp).await;
    assert!(fib.legs(SELF).is_empty());
    assert_eq!(fib.legs(&other), vec![addr("10.5.5.5")]);
}

/// A cover move that flips one prefix's gate, with the cost and the
/// transport to the next hop unchanged, goes through `Bgp` as a re-run
/// of that prefix alone: the other prefix on the same next hop gets no
/// install or delete, and keeps its route.
#[tokio::test]
async fn a_cover_move_sends_nothing_for_a_prefix_whose_gate_stays() {
    const SELF: &str = "10.5.5.0/24";
    const OTHER: &str = "10.40.0.0/24";
    let (mut bgp, mut fib) = new_bgp(1);
    let (peer, _) = add_peer(&mut bgp, "10.9.9.9", 65000, false);
    announce(&mut bgp, peer, &[SELF, OTHER], "10.5.5.5");
    resolve(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)));
    assert!(fib.legs(SELF).is_empty());
    assert_eq!(fib.legs(OTHER), vec![addr("10.5.5.5")]);
    fib.sent(SELF);
    fib.sent(OTHER);

    resolve(&mut bgp, "10.5.5.5", Some(("10.5.5.0/28", true)));
    assert_eq!(fib.sent(SELF), 1, "the self prefix goes in");
    assert_eq!(fib.legs(SELF), vec![addr("10.5.5.5")]);
    assert_eq!(fib.sent(OTHER), 0, "the other prefix is left alone");
    assert_eq!(fib.legs(OTHER), vec![addr("10.5.5.5")]);
}

/// The covering route moves and the IGP cost to the next hop changes in
/// the same NHT reply: the cost reaches every path on the next hop, not
/// only the one whose gate the move flips.
#[tokio::test]
async fn a_cover_move_with_a_cost_change_reaches_every_path() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    const SELF: &str = "10.5.5.0/24";
    const OTHER: &str = "10.40.0.0/24";
    for shards in [1, 2] {
        let (mut bgp, mut fib) = new_bgp(shards);
        let (peer, _) = add_peer(&mut bgp, "10.9.9.9", 65000, false);
        announce(&mut bgp, peer, &[SELF, OTHER], "10.5.5.5");
        resolve_at(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)), 10);
        settle(&mut bgp).await;
        assert!(fib.legs(SELF).is_empty(), "N={shards}");

        resolve_at(&mut bgp, "10.5.5.5", Some(("10.5.5.0/28", true)), 20);
        settle(&mut bgp).await;
        assert_eq!(fib.legs(SELF), vec![addr("10.5.5.5")], "N={shards}");
        for prefix in [SELF, OTHER] {
            let p: Ipv4Net = prefix.parse().unwrap();
            assert_eq!(
                bgp.shard.v4.candidates(p)[0].igp_metric,
                20,
                "N={shards} {prefix}: the new cost"
            );
        }
    }
    // In the cache: a cost change is a selection change for every dep,
    // whatever the cover does.
    let nh = addr("10.5.5.5");
    let own = NhtDep::V4(SELF.parse().unwrap());
    let other = NhtDep::V4(OTHER.parse().unwrap());
    let via = |prefix: &str, metric| NexthopResolution {
        reachable: true,
        metric,
        covering: Some(NhtCovering {
            prefix: prefix.parse().unwrap(),
            underlay: true,
            igp: None,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    c.track(0, nh, own.clone());
    c.track(0, nh, other.clone());
    c.update(0, nh, &via("10.5.0.0/16", 10));
    assert_eq!(
        c.update(0, nh, &via("10.5.5.0/28", 20)),
        CacheChange::Selection(vec![own, other])
    );
}

/// Bind `list` as `ident`'s IPv4-unicast inbound policy.
fn bind_in(bgp: &mut Bgp, ident: usize, list: crate::policy::PolicyList) {
    let slot = bgp
        .peers
        .get_mut_by_idx(ident)
        .unwrap()
        .policy_list_slot(V4U, crate::bgp::policy::InOut::Input);
    slot.name = Some("IN".into());
    slot.policy_list = Some(list);
    bgp.shard_replace_in_policy(ident);
}

/// Inbound policy `set next-hop <nh>` on `ident`.
fn set_next_hop(bgp: &mut Bgp, ident: usize, nh: &str) {
    use crate::policy::{PolicyAction, PolicyList, SetNextHop};
    let mut set = PolicyList::default();
    set.entry(10).action = PolicyAction::Permit;
    set.entry(10).set_next_hop = Some(SetNextHop::Address(nh.parse().unwrap()));
    bind_in(bgp, ident, set);
}

/// The gate looks at the next hop the inbound policy sets, not the one
/// received: a policy that moves the next hop into the prefix keeps the
/// path out while only a shorter cover resolves it, and one that moves
/// it out of the prefix lets the path in.
#[tokio::test]
async fn the_gate_follows_the_next_hop_an_inbound_policy_sets() {
    const SELF: &str = "10.5.5.0/24";
    for shards in [1, 2] {
        // Received via the link, set into the prefix.
        let (mut bgp, mut fib) = new_bgp(shards);
        let (peer, _) = add_peer(&mut bgp, "10.9.9.9", 65000, false);
        resolve(&mut bgp, SPINE_LINK, Some(("10.1.1.0/30", true)));
        set_next_hop(&mut bgp, peer, "10.5.5.5");
        announce(&mut bgp, peer, &[SELF], SPINE_LINK);
        settle(&mut bgp).await;
        bgp.nht_restated_drain();
        resolve(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)));
        settle(&mut bgp).await;
        assert!(fib.legs(SELF).is_empty(), "N={shards}: set into the prefix");
        resolve(&mut bgp, "10.5.5.5", Some(("10.5.5.0/28", true)));
        settle(&mut bgp).await;
        assert_eq!(fib.legs(SELF), vec![addr("10.5.5.5")], "N={shards}");

        // Received inside the prefix, set to the link.
        let (mut bgp, mut fib) = new_bgp(shards);
        let (peer, _) = add_peer(&mut bgp, "10.9.9.9", 65000, false);
        set_next_hop(&mut bgp, peer, SPINE_LINK);
        announce(&mut bgp, peer, &[SELF], "10.5.5.5");
        settle(&mut bgp).await;
        bgp.nht_restated_drain();
        resolve(&mut bgp, "10.5.5.5", Some(("10.5.0.0/16", true)));
        resolve(&mut bgp, SPINE_LINK, Some(("10.1.1.0/30", true)));
        settle(&mut bgp).await;
        assert_eq!(
            fib.legs(SELF),
            vec![addr(SPINE_LINK)],
            "N={shards}: set out of the prefix"
        );
    }
}

/// With `no-fib-install` BGP installs nothing, so no path can take its
/// next hop's resolution away: the gate lets the path through while the
/// knob is set, and holds it off again once it is cleared.
#[tokio::test]
async fn no_fib_install_takes_the_gate_away() {
    const PREFIX: &str = "10.0.0.0/24";
    const LATER: &str = "10.0.0.0/25";
    let (mut bgp, _fib) = new_bgp(1);
    let (source, _) = add_peer(&mut bgp, SPINE_LO, 65000, false);
    let (plain, _rx) = add_peer(&mut bgp, "10.0.0.12", 65012, false);
    announce(&mut bgp, source, &[PREFIX], SPINE_LO);
    let held = |bgp: &Bgp, prefix: &str| {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        bgp.peers
            .get_by_idx(plain)
            .unwrap()
            .adj_out
            .v4
            .0
            .get(&prefix)
            .map_or(0, |rows| rows.len())
    };
    resolve(&mut bgp, SPINE_LO, Some(("10.0.0.0/16", true)));
    assert_eq!(held(&bgp, PREFIX), 0);
    bgp.ctx.rib.set_suppress_install(true);
    bgp.nht_set_install_suppressed(true);
    assert_eq!(held(&bgp, PREFIX), 1, "set: re-evaluated");
    announce(&mut bgp, source, &[LATER], SPINE_LO);
    assert_eq!(held(&bgp, LATER), 1, "set: received");
    bgp.ctx.rib.set_suppress_install(false);
    bgp.nht_set_install_suppressed(false);
    assert_eq!(held(&bgp, PREFIX), 0, "cleared");
    assert_eq!(held(&bgp, LATER), 0, "cleared");
}

/// One address tracked as an SRv6 SID by service routes and as the BGP
/// next hop of a plain route. The gate holds off the plain route, whose
/// prefix holds the address under a shorter cover, and leaves the SRv6
/// routes as on main, also one whose prefix holds its own SID: in either
/// arrival order, when received after the resolution, and when
/// re-evaluated after the plain route is withdrawn.
#[tokio::test]
async fn the_gate_leaves_routes_tracking_an_srv6_sid_as_they_were() {
    use bgp_packet::{Ipv6Nlri, MpReachAttr};
    const SID: &str = "2001:db8:5:1::";
    const SERVICE: &str = "2001:db8:100::/48";
    const PLAIN: &str = "2001:db8:5:1::/128";
    const OWN_SID: &str = "2001:db8:5::/48";
    for plain_first in [false, true] {
        let (mut bgp, _fib) = new_bgp(1);
        let (source, _) = add_peer(&mut bgp, SPINE_LO, 65000, false);
        {
            let peer = bgp.peers.get_mut(&addr(SPINE_LO)).unwrap();
            let entry = peer
                .cap_map
                .entries
                .entry(CapMultiProtocol::new(&Afi::Ip6, &Safi::Unicast))
                .or_default();
            entry.send = true;
            entry.recv = true;
        }
        let announce_v6 = |bgp: &mut Bgp, prefix: &str, nhop: &str, sid: Option<&str>| {
            let mut attr = BgpAttr {
                origin: Some(Origin::Igp),
                aspath: Some(As4Path::from_str("65000").unwrap()),
                ..Default::default()
            };
            if let Some(sid) = sid {
                attr.prefix_sid = Some(bgp_packet::PrefixSid {
                    tlvs: vec![bgp_packet::PrefixSidTlv::Srv6L3Service(
                        bgp_packet::Srv6ServiceTlv {
                            sids: vec![bgp_packet::Srv6SidInfo::new(
                                sid.parse().unwrap(),
                                0,
                                bgp_packet::SRV6_BEHAVIOR_END_DT6,
                                None,
                            )],
                            ..Default::default()
                        },
                    )],
                });
            }
            let mut packet = UpdatePacket::new();
            packet.bgp_attr = Some(attr);
            packet.mp_update = Some(MpReachAttr::Ipv6 {
                snpa: 0,
                nhop: addr(nhop),
                updates: vec![Ipv6Nlri {
                    id: 0,
                    prefix: prefix.parse().unwrap(),
                }],
            });
            receive(bgp, source, packet);
        };
        let reachable = |bgp: &Bgp, prefix: &str| {
            let prefix: Ipv6Net = prefix.parse().unwrap();
            bgp.shard.v6.candidates(prefix)[0].nexthop_reachable
        };
        if plain_first {
            announce_v6(&mut bgp, PLAIN, SID, None);
        }
        announce_v6(&mut bgp, SERVICE, "2001:db8:9::1", Some(SID));
        announce_v6(&mut bgp, OWN_SID, "2001:db8:9::1", Some(SID));
        if !plain_first {
            announce_v6(&mut bgp, PLAIN, SID, None);
        }
        resolve(&mut bgp, SID, Some(("2001:db8::/32", true)));
        assert!(
            reachable(&bgp, SERVICE),
            "plain first {plain_first}: service"
        );
        assert!(!reachable(&bgp, PLAIN), "plain first {plain_first}: plain");
        assert!(
            reachable(&bgp, OWN_SID),
            "plain first {plain_first}: own SID"
        );
        // Received after the resolution: the ingest gives each its state.
        announce_v6(&mut bgp, "2001:db8:5:1::/64", "2001:db8:9::1", Some(SID));
        assert!(
            reachable(&bgp, "2001:db8:5:1::/64"),
            "plain first {plain_first}: own SID, late"
        );
        // The plain route goes; a cost change re-evaluates the others,
        // which keep their state.
        let mut packet = UpdatePacket::new();
        packet.mp_withdraw = Some(bgp_packet::MpUnreachAttr::Ipv6Nlri(vec![Ipv6Nlri {
            id: 0,
            prefix: PLAIN.parse().unwrap(),
        }]));
        receive(&mut bgp, source, packet);
        resolve_at(&mut bgp, SID, Some(("2001:db8::/32", true)), 10);
        assert!(
            reachable(&bgp, SERVICE),
            "plain first {plain_first}: service"
        );
        assert!(
            reachable(&bgp, OWN_SID),
            "plain first {plain_first}: own SID"
        );
    }
}

/// The cache side of `no-fib-install`: a dep that holds the next hop is
/// out of the gate, and a cover move then re-evaluates nothing. Setting
/// and clearing the knob names the deps whose state it moves.
#[test]
fn the_gate_is_off_without_installs() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    let nh = addr("10.5.5.5");
    let own = NhtDep::V4("10.5.5.0/24".parse().unwrap());
    let other = NhtDep::V4("10.40.0.0/24".parse().unwrap());
    let via = |prefix: &str| NexthopResolution {
        reachable: true,
        covering: Some(NhtCovering {
            prefix: prefix.parse().unwrap(),
            underlay: true,
            igp: None,
        }),
        ..Default::default()
    };
    let mut c = NexthopCache::default();
    c.track(0, nh, own.clone());
    c.track(0, nh, other.clone());
    c.update(0, nh, &via("10.5.0.0/16"));
    assert!(!c.state_for(0, nh, &own).reachable);
    assert_eq!(
        c.set_install_suppressed(true),
        vec![(0, nh, vec![own.clone()])]
    );
    assert!(c.set_install_suppressed(true).is_empty(), "already set");
    assert!(c.state_for(0, nh, &own).reachable);
    assert!(c.state_for(0, nh, &other).reachable);
    assert_eq!(c.update(0, nh, &via("10.5.5.0/28")), CacheChange::Unchanged);
    assert_eq!(c.update(0, nh, &via("10.5.0.0/16")), CacheChange::Unchanged);
    assert_eq!(
        c.set_install_suppressed(false),
        vec![(0, nh, vec![own.clone()])]
    );
    assert!(!c.state_for(0, nh, &own).reachable);
    // An unreachable next hop holds every dep off either way.
    let mut c = NexthopCache::default();
    c.track(0, nh, own.clone());
    assert!(c.set_install_suppressed(true).is_empty());
}

/// The IGP route under a BGP one moves and nothing else does: only the
/// path of the covering prefix is installed again. A cost change with it
/// re-evaluates every dep, and an egress that moves with it re-installs
/// every dep.
#[test]
fn an_igp_move_under_bgp_reinstalls_only_the_covering_prefix() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    use crate::rib::nht::ResolvedNexthop;
    use std::collections::BTreeSet;
    let nh = addr(SPINE_LO);
    let own = NhtDep::V4(LOOPBACK.parse().unwrap());
    let shorter = NhtDep::V4("10.0.0.0/24".parse().unwrap());
    let other = NhtDep::V4("10.99.0.0/24".parse().unwrap());
    let rd = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
    let vpn = NhtDep::V4vpn(rd, LOOPBACK.parse().unwrap());
    let at = |igp: u32, egress: u32, metric: u32| NexthopResolution {
        reachable: true,
        metric,
        nexthops: vec![ResolvedNexthop {
            addr: addr(SPINE_LINK),
            ifindex: egress,
            labels: vec![],
            segs: vec![],
            seg_encap: None,
        }],
        covering: Some(NhtCovering {
            prefix: LOOPBACK.parse().unwrap(),
            underlay: true,
            igp: Some((addr(SPINE_LINK), igp)),
        }),
        shortest: None,
        vxlan: false,
        via: Default::default(),
    };
    let mut c = NexthopCache::default();
    let all = BTreeSet::from([own.clone(), shorter, other, vpn]);
    for d in &all {
        c.track(0, nh, d.clone());
    }
    c.update(0, nh, &at(7, 7, 0));
    assert_eq!(
        c.update(0, nh, &at(8, 7, 0)),
        CacheChange::Transport(vec![own])
    );
    assert_eq!(c.update(0, nh, &at(8, 7, 0)), CacheChange::Unchanged);
    let deps = |change| match change {
        CacheChange::Transport(d) => ("transport", d.into_iter().collect::<BTreeSet<_>>()),
        CacheChange::Selection(d) => ("selection", d.into_iter().collect()),
        change => panic!("{change:?}"),
    };
    assert_eq!(
        deps(c.update(0, nh, &at(7, 8, 0))),
        ("transport", all.clone())
    );
    assert_eq!(deps(c.update(0, nh, &at(8, 7, 5))), ("selection", all));
}

/// BGP and a RIB run against each other, in the order the daemon has: NHT
/// is computed again after each route BGP or the test installs, before the
/// deferred resolve, and what it then has for a next hop is queued for
/// BGP.
struct Loop {
    bgp: Bgp,
    rx: mpsc::UnboundedReceiver<RibInbound>,
    rib: crate::rib::Rib,
    told: BTreeMap<IpAddr, NexthopResolution>,
    updates: std::collections::VecDeque<(IpAddr, NexthopResolution)>,
}

impl Loop {
    fn new(shards: usize) -> Self {
        let (bgp, fib) = new_bgp(shards);
        Loop {
            bgp,
            rx: fib.rx,
            rib: rib_tests::two_links(),
            told: BTreeMap::new(),
            updates: Default::default(),
        }
    }

    /// Queue what NHT has now where BGP was told something else.
    fn queue_updates(&mut self) {
        for ((_, nh), e) in &self.rib.nht.entries {
            if self.told.get(nh) != Some(&e.resolution) {
                self.told.insert(*nh, e.resolution.clone());
                self.updates.push_back((*nh, e.resolution.clone()));
            }
        }
    }

    async fn add(&mut self, prefix: &str, entry: crate::rib::entry::RibEntry) {
        rib_tests::add(&mut self.rib, prefix, entry).await;
        self.queue_updates();
    }

    async fn del(&mut self, prefix: &str, entry: crate::rib::entry::RibEntry) {
        self.rib
            .ipv4_route_del(&prefix.parse().unwrap(), entry, 254)
            .await;
        self.rib.nht_recompute_and_notify();
        self.queue_updates();
    }

    /// Run until neither side has anything for the other. Panics when that
    /// does not come.
    async fn converge(&mut self) {
        for _ in 0..200 {
            self.bgp.nht_restated_drain();
            settle(&mut self.bgp).await;
            if let Ok(m) = self.rx.try_recv() {
                match m.msg {
                    crate::rib::Message::Ipv4Add { prefix, rib } => {
                        self.add(&prefix.to_string(), rib).await;
                    }
                    crate::rib::Message::Ipv4Del { prefix, rib } => {
                        self.del(&prefix.to_string(), rib).await;
                    }
                    crate::rib::Message::NexthopRegister { proto, vrf_id, nh } => {
                        self.rib.nht.register(proto, vrf_id, nh);
                        self.rib.nht_recompute_and_notify();
                        self.told.remove(&nh);
                        self.queue_updates();
                    }
                    crate::rib::Message::NexthopUnregister { proto, vrf_id, nh } => {
                        self.rib.nht.unregister(&proto, vrf_id, nh);
                        self.told.remove(&nh);
                    }
                    _ => {}
                }
            } else if let Some((nh, r)) = self.updates.pop_front() {
                self.bgp.nht_handle_update(0, nh, &r);
            } else {
                // `Message::Resolve`: NHT is not computed after it.
                self.rib.ipv4_route_resolve().await;
                return;
            }
        }
        panic!("BGP and the RIB do not settle");
    }

    /// [`Self::converge`], and again after each wait of a path that kept
    /// losing its next hop, without the time that takes. Returns how often it waited;
    /// panics when there is always another wait.
    async fn converge_after_waits(&mut self) -> usize {
        for waits in 0..100 {
            self.converge().await;
            let Some(at) = self.bgp.nexthop_cache.next_wait() else {
                return waits;
            };
            // Not paused while the shard pool works.
            tokio::time::pause();
            tokio::time::advance(at.saturating_duration_since(tokio::time::Instant::now())).await;
            self.bgp.nexthop_cache.end_waits();
            tokio::time::resume();
        }
        panic!("a path always waits");
    }

    async fn ospf(&mut self, prefix: &str, gateway: &str, cost: u32) {
        self.add(prefix, rib_tests::ospf(gateway, cost)).await;
    }

    /// The interfaces the BGP route at `prefix` leaves by.
    fn egress(&self, prefix: &str) -> Vec<u32> {
        rib_tests::bgp_legs(&self.rib, prefix)
            .iter()
            .filter_map(|leg| leg.1)
            .collect()
    }
}

/// eBGP between loopbacks OSPF carries too. OSPF moves to the other link
/// and back while the session stays up: the loopback route and one behind
/// the peer move with it.
#[tokio::test]
async fn routes_through_a_loopback_follow_the_igp_out_and_back() {
    for shards in [1, 2] {
        let mut l = Loop::new(shards);
        let (overlay, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
        l.ospf(LOOPBACK, SPINE_LINK, 20).await;
        announce(&mut l.bgp, overlay, &[LOOPBACK, "10.99.0.0/24"], SPINE_LO);
        l.converge().await;
        for (gateway, ifindex, cost) in [
            (SPINE_LINK, 7, 20),
            ("10.1.2.1", 8, 30),
            (SPINE_LINK, 7, 20),
            // Another link at the same cost.
            ("10.1.2.1", 8, 20),
        ] {
            l.ospf(LOOPBACK, gateway, cost).await;
            l.converge().await;
            for prefix in [LOOPBACK, "10.99.0.0/24"] {
                assert_eq!(
                    l.egress(prefix),
                    [ifindex],
                    "N={shards}, OSPF by {gateway}: {prefix}"
                );
            }
        }
    }
}

/// Two paths to the loopback: one with it as next hop, one through a
/// nearer loopback, plain or steered into an SR Policy (a labeled route in
/// the RIB, which resolves next hops as a transport).
#[tokio::test]
async fn two_paths_to_a_loopback_settle() {
    const OTHER_LO: &str = "10.0.0.102";
    for steered in [false, true] {
        for cost in [10, 40] {
            let mut l = Loop::new(1);
            if steered {
                sr_policy(&mut l.bgp, 100, OTHER_LO, 16102);
            }
            let (own, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
            let (other, _) = add_peer(&mut l.bgp, OTHER_LO, 65000, false);
            l.ospf(LOOPBACK, SPINE_LINK, 20).await;
            l.ospf("10.0.0.102/32", "10.1.2.1", cost).await;
            announce(&mut l.bgp, own, &[LOOPBACK], SPINE_LO);
            l.converge().await;
            announce_with(&mut l.bgp, other, LOOPBACK, OTHER_LO, "65000", 0, Some(100));
            l.converge().await;
        }
    }
}

/// The loopback is first learned through another router, over eth2, and
/// then from the peer itself with a shorter AS path. OSPF has it on eth1
/// all along: the route that takes over is attached there, not to the
/// egress of the one it replaces.
#[tokio::test]
async fn a_loopback_route_is_not_attached_to_the_route_it_replaces() {
    const OTHER_LO: &str = "10.0.0.102";
    for shards in [1, 2] {
        let mut l = Loop::new(shards);
        let (own, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
        let (other, _) = add_peer(&mut l.bgp, OTHER_LO, 65002, false);
        l.ospf(LOOPBACK, SPINE_LINK, 20).await;
        l.ospf("10.0.0.102/32", "10.1.2.1", 20).await;
        announce_with(
            &mut l.bgp,
            other,
            LOOPBACK,
            OTHER_LO,
            "65002 65000",
            0,
            None,
        );
        l.converge().await;
        assert_eq!(l.egress(LOOPBACK), [8], "N={shards}");
        announce_with(&mut l.bgp, own, LOOPBACK, SPINE_LO, "65000", 0, None);
        l.converge().await;
        assert_eq!(l.egress(LOOPBACK), [7], "N={shards}");
    }
}

/// Two prefixes, each with a path through the other's address, and MEDs
/// that become the metric of the route installed. The egress of the IGP
/// route is not part of the cost best path compares, so no pick comes
/// back to itself through the other prefix.
#[tokio::test]
async fn paths_through_each_other_s_prefix_settle() {
    const P: &str = "10.0.0.101";
    const Q: &str = "10.0.0.102";
    const R: &str = "10.0.0.103";
    let mut l = Loop::new(1);
    let (a, _) = add_peer(&mut l.bgp, P, 65000, false);
    let (b, _) = add_peer(&mut l.bgp, Q, 65002, false);
    for (nh, cost) in [(P, 20), (Q, 25), (R, 20)] {
        l.ospf(&format!("{nh}/32"), SPINE_LINK, cost).await;
    }
    for (from, prefix, nh, asn, med) in [
        (a, "10.0.0.101/32", P, "65000", 0),
        (a, "10.0.0.102/32", P, "65000", 10),
        (b, "10.0.0.102/32", R, "65002", 30),
        (b, "10.0.0.101/32", Q, "65002", 40),
    ] {
        announce_with(&mut l.bgp, from, prefix, nh, asn, med, None);
        l.converge().await;
    }
}

/// Routes of one peer that hold each other's next hops, over a shorter
/// route that resolves them all. Those that come in together are all let
/// in first, and none resolves then. They do not come and go for ever, one
/// is left out, and the others stay on the link.
#[tokio::test]
async fn routes_that_hold_each_other_s_next_hops_settle() {
    let prefix = |i: usize| format!("10.{}.0.0/16", 11 + i);
    let nexthop = |i: usize| format!("10.{}.99.9", 11 + i);
    for shards in [1, 2] {
        for n in 2..=3 {
            for together in [true, false] {
                let case = format!("N={shards}, {n} routes, together {together}");
                let mut l = Loop::new(shards);
                let (peer, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
                l.ospf("10.0.0.0/8", SPINE_LINK, 20).await;
                for i in 0..n {
                    announce(&mut l.bgp, peer, &[&prefix(i)], &nexthop((i + 1) % n));
                    if !together {
                        l.converge().await;
                    }
                }
                let waits = l.converge_after_waits().await;
                assert_eq!(waits > 0, together, "{case}: {waits} waits");
                let installed = |l: &Loop| -> Vec<usize> {
                    (0..n)
                        .filter(|i| !rib_tests::rows(&l.rib, &prefix(*i)).is_empty())
                        .collect()
                };
                let left = installed(&l);
                assert_eq!(left.len(), n - 1, "{case}: {left:?}");
                for i in &left {
                    assert_eq!(l.egress(&prefix(*i)), [7], "{case}");
                }

                // One of them goes, and nothing keeps the one left out off.
                withdraw(&mut l.bgp, peer, &[&prefix(left[0])]);
                l.converge_after_waits().await;
                let rest: Vec<usize> = (0..n).filter(|i| *i != left[0]).collect();
                assert_eq!(installed(&l), rest, "{case}");
            }
        }
    }
}

/// A static route through an address BGP has a route for, whose next hop is
/// in the static route. The BGP route is there while an IGP route resolves
/// the address without it. Without that the two do not hold each other up.
#[tokio::test]
async fn a_route_does_not_hold_itself_up_through_a_static_route() {
    const PREFIX: &str = "10.19.0.0/16";
    for shards in [1, 2] {
        let mut l = Loop::new(shards);
        let (peer, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
        l.ospf("10.19.0.9/32", SPINE_LINK, 20).await;
        l.add("10.17.0.0/16", rib_tests::recursive(1, "10.19.0.9"))
            .await;
        announce(&mut l.bgp, peer, &[PREFIX], "10.17.0.9");
        assert_eq!(l.converge_after_waits().await, 0, "N={shards}");
        assert_eq!(l.egress(PREFIX), [7], "N={shards}");

        l.del("10.19.0.9/32", rib_tests::ospf(SPINE_LINK, 20)).await;
        l.converge_after_waits().await;
        assert_eq!(rib_tests::rows(&l.rib, PREFIX), [], "N={shards}");

        l.ospf("10.19.0.9/32", SPINE_LINK, 20).await;
        l.converge_after_waits().await;
        // The static route resolves in the deferred resolve. NHT is computed
        // with the next route, whichever that is.
        l.ospf("10.98.0.0/16", SPINE_LINK, 20).await;
        l.converge_after_waits().await;
        assert_eq!(l.egress(PREFIX), [7], "N={shards}: back");
    }
}

/// The event loop ends the wait. With the BGP route in the table a static
/// route to its next hop goes through that route in place of the IGP: it is
/// withdrawn, the IGP route is back in use, and so on.
#[tokio::test(start_paused = true)]
async fn the_event_loop_ends_a_wait() {
    const PREFIX: &str = "10.16.1.0/24";
    let mut l = Loop::new(1);
    let (peer, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
    l.ospf("10.17.0.0/16", SPINE_LINK, 20).await;
    announce(&mut l.bgp, peer, &[PREFIX], "10.17.2.9");
    l.converge().await;
    l.add("10.17.0.0/16", rib_tests::recursive(1, "10.16.1.9"))
        .await;
    l.converge().await;
    let candidate = |l: &Loop| {
        let rows = l.bgp.shard.v4.candidates(PREFIX.parse().unwrap());
        rows[0].nexthop_reachable
    };
    assert!(l.bgp.nexthop_cache.next_wait().is_some() && !candidate(&l));
    let _ = tokio::time::timeout(Duration::from_secs(3), l.bgp.event_loop()).await;
    assert!(l.bgp.nexthop_cache.next_wait().is_none() && candidate(&l));
}

/// A resolution through `covering` by way of `via`, each a prefix and
/// whether another protocol has a route there.
fn by_way_of(covering: (&str, bool), via: &[(&str, &str, bool)]) -> NexthopResolution {
    let cover = |prefix: &str, underlay| NhtCovering {
        prefix: prefix.parse().unwrap(),
        underlay,
        igp: None,
    };
    NexthopResolution {
        reachable: true,
        covering: Some(cover(covering.0, covering.1)),
        via: via
            .iter()
            .map(|(gw, prefix, underlay)| (addr(gw), cover(prefix, *underlay)))
            .collect(),
        ..Default::default()
    }
}

/// The gate looks at the gateways on the way too, and a move of them alone
/// re-evaluates the prefixes whose gate it flips, and only those.
#[test]
fn the_cache_gates_a_prefix_that_holds_a_gateway() {
    use crate::bgp::nht::{CacheChange, NexthopCache};
    let v4 = |p: &str| NhtDep::V4(p.parse().unwrap());
    let v6 = |p: &str| NhtDep::V6(p.parse().unwrap());
    for (nh, cover, gw, shorter, longer, holds, other) in [
        (
            "10.17.0.9",
            "10.17.0.0/16",
            "10.16.1.9",
            "10.0.0.0/8",
            "10.16.1.9/32",
            v4("10.16.1.0/24"),
            v4("10.40.0.0/24"),
        ),
        (
            "2001:db8:17::9",
            "2001:db8:17::/48",
            "2001:db8:16::9",
            "2001:db8::/32",
            "2001:db8:16::9/128",
            v6("2001:db8:16::/48"),
            v6("2001:db8:40::/48"),
        ),
    ] {
        let nh = addr(nh);
        let mut c = NexthopCache::default();
        c.track(0, nh, holds.clone());
        c.track(0, nh, other.clone());
        c.update(0, nh, &by_way_of((cover, true), &[(gw, shorter, true)]));
        assert!(!c.state_for(0, nh, &holds).reachable, "{gw}");
        assert!(c.state_for(0, nh, &other).reachable, "{gw}");
        let gate = |dep: &NhtDep| CacheChange::Gate {
            moved: vec![dep.clone()],
            rest: vec![],
        };
        // A route to the gateway itself; no gateway; the shorter one again.
        let own = by_way_of((cover, true), &[(gw, longer, true)]);
        assert_eq!(c.update(0, nh, &own), gate(&holds));
        assert!(c.state_for(0, nh, &holds).reachable);
        let none = by_way_of((cover, true), &[]);
        assert_eq!(c.update(0, nh, &none), CacheChange::Unchanged);
        let again = by_way_of((cover, true), &[(gw, shorter, true)]);
        assert_eq!(c.update(0, nh, &again), gate(&holds));
        assert!(!c.state_for(0, nh, &holds).reachable);

        // Nothing is installed: no gate, for this prefix as for others.
        assert_eq!(
            c.set_install_suppressed(true),
            vec![(0, nh, vec![holds.clone()])]
        );
        assert!(c.state_for(0, nh, &holds).reachable);
    }
}

/// A path that keeps losing its next hop waits, if its prefix holds an
/// address another path resolves by, a next hop or a gateway. One that
/// holds none follows its next hop at once, however often that goes.
#[tokio::test(start_paused = true)]
async fn only_a_prefix_others_resolve_by_waits() {
    use crate::bgp::nht::NexthopCache;
    let v4 = |p: &str| NhtDep::V4(p.parse().unwrap());
    let v6 = |p: &str| NhtDep::V6(p.parse().unwrap());
    let rd = bgp_packet::RouteDistinguisher::from_str("65000:1").unwrap();
    let vpn = NhtDep::V4vpn(rd, "10.16.1.0/24".parse().unwrap());
    let sid = NhtDep::V4("10.16.1.0/24".parse().unwrap());
    // The next hop, what covers it, another next hop, and its gateway.
    let n4 = ("10.17.0.9", "10.17.0.0/16", "10.16.1.9", "10.16.2.9");
    let n6 = (
        "2001:db8:17::9",
        "2001:db8:17::/48",
        "2001:db8:16:1::9",
        "2001:db8:16:2::9",
    );
    for ((nh, cover, held, gw), dep, waits) in [
        (n4, v4("10.16.1.0/24"), true),
        (n4, v4("10.16.2.0/24"), true),
        (n4, v4("10.16.3.0/24"), false),
        (n4, v4("0.0.0.0/0"), false),
        (n4, vpn, false),
        // IPv4 with an SRv6 SID, which is not gated.
        (n6, sid, false),
        (n6, v6("2001:db8:16:1::/64"), true),
        (n6, v6("2001:db8:16:2::/64"), true),
        (n6, v6("2001:db8:16:3::/64"), false),
    ] {
        let nh = addr(nh);
        let mut c = NexthopCache::default();
        for held in [held, "10.16.1.9"] {
            c.track(0, addr(held), v4("192.0.2.0/24"));
        }
        c.update(
            0,
            addr(held),
            &by_way_of((cover, true), &[(gw, cover, true)]),
        );
        c.track(0, nh, dep.clone());
        let up = by_way_of((cover, true), &[]);
        let flap = |c: &mut NexthopCache, times: usize| {
            for _ in 0..times {
                c.update(0, nh, &up);
                c.update(0, nh, &NexthopResolution::default());
            }
            c.update(0, nh, &up);
        };
        flap(&mut c, 3);
        assert!(c.state_for(0, nh, &dep).reachable, "{dep:?}: three times");
        flap(&mut c, 1);
        assert_eq!(c.state_for(0, nh, &dep).reachable, !waits, "{dep:?}");
        assert_eq!(c.track(0, nh, dep.clone()), (false, !waits), "{dep:?}");
        assert_eq!(c.next_wait().is_some(), waits, "{dep:?}");
        if !waits {
            continue;
        }
        // Over: it is a candidate, and queued to be looked at.
        tokio::time::advance(Duration::from_secs(1)).await;
        c.end_waits();
        assert!(c.state_for(0, nh, &dep).reachable, "{dep:?}");
        let queued = |c: &mut NexthopCache| c.take_restated().remove(&nh);
        assert_eq!(queued(&mut c), Some(vec![dep.clone()]));

        // `no-fib-install` ends it too.
        flap(&mut c, 1);
        assert!(!c.state_for(0, nh, &dep).reachable, "{dep:?}");
        c.set_install_suppressed(true);
        assert!(c.state_for(0, nh, &dep).reachable, "{dep:?}");
        assert_eq!(queued(&mut c), Some(vec![dep.clone()]));
        flap(&mut c, 9);
        assert!(c.state_for(0, nh, &dep).reachable, "{dep:?}: no installs");
        c.set_install_suppressed(false);

        // And a withdrawal.
        flap(&mut c, 4);
        assert!(!c.state_for(0, nh, &dep).reachable, "{dep:?}");
        assert!(c.untrack(0, nh, &dep));
        assert_eq!(c.next_wait(), None);
    }
}

/// Static routes resolved through the BGP route of a loopback, one of them
/// a floating route to that same loopback. They do not become what the BGP
/// route to its own next hop stands on: BGP keeps the path through the
/// other loopback and follows it.
#[tokio::test]
async fn static_routes_through_a_bgp_route_do_not_hold_it() {
    const VIA: &str = "10.0.0.103";
    let mut l = Loop::new(1);
    let (own, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
    let (other, _) = add_peer(&mut l.bgp, VIA, 65003, false);
    l.ospf("10.0.0.103/32", SPINE_LINK, 10).await;
    announce_with(&mut l.bgp, other, LOOPBACK, VIA, "65003", 60, None);
    l.converge().await;
    l.add("10.0.0.102/32", rib_tests::recursive(1, SPINE_LO))
        .await;
    l.converge().await;
    l.add(LOOPBACK, rib_tests::recursive(250, "10.0.0.102"))
        .await;
    l.converge().await;
    announce_with(&mut l.bgp, own, LOOPBACK, SPINE_LO, "65000", 60, None);
    l.converge().await;
    assert_eq!(l.egress(LOOPBACK), [7]);

    l.ospf("10.0.0.103/32", "10.1.2.1", 10).await;
    l.converge().await;
    assert_eq!(l.egress(LOOPBACK), [8]);
}

/// The IGP route goes and the loopback route has only itself left: it is
/// withdrawn, and comes back with the IGP route.
#[tokio::test]
async fn a_loopback_route_goes_and_comes_with_the_igp_route_under_it() {
    let mut l = Loop::new(1);
    let (overlay, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
    l.ospf(LOOPBACK, SPINE_LINK, 20).await;
    announce(&mut l.bgp, overlay, &[LOOPBACK, "10.99.0.0/24"], SPINE_LO);
    l.converge().await;
    let is_bgp = |l: &Loop, prefix: &str| {
        rib_tests::rows(&l.rib, prefix)
            .iter()
            .any(|(t, _)| *t == crate::rib::RibType::Bgp)
    };
    assert!(is_bgp(&l, LOOPBACK) && is_bgp(&l, "10.99.0.0/24"));

    l.del(LOOPBACK, rib_tests::ospf(SPINE_LINK, 20)).await;
    l.converge().await;
    assert!(!is_bgp(&l, LOOPBACK) && !is_bgp(&l, "10.99.0.0/24"));

    l.ospf(LOOPBACK, "10.1.2.1", 20).await;
    l.converge().await;
    assert_eq!(l.egress(LOOPBACK), [8]);
    assert_eq!(l.egress("10.99.0.0/24"), [8]);
}

/// The IS-IS SR-MPLS route to the loopback as IS-IS installs it: the
/// shortest path over eth1, and a TI-LFA repair over eth2 that reaches the
/// loopback only with its label stack. `promoted` is `fast-reroute
/// backup-as-primary`.
fn isis_with_repair(promoted: bool) -> crate::rib::entry::RibEntry {
    isis_by(SPINE_LINK, promoted)
}

/// [`isis_with_repair`] with its shortest path by `gateway` on eth1.
fn isis_by(gateway: &str, promoted: bool) -> crate::rib::entry::RibEntry {
    use crate::isis::Level;
    use crate::isis::rib::{SpfNexthop, SpfRoute, V4, make_rib_entry};
    use crate::isis::tilfa::RepairPathMpls;
    use crate::rib::Label;
    let primary = SpfNexthop::<V4> {
        ifindex: 7,
        adjacency: false,
        sys_id: None,
        backup: Some(RepairPathMpls {
            ifindex: 8,
            addr: "10.1.2.1".parse().unwrap(),
            labels: [16500, 15003, 16101].map(Label::Explicit).to_vec(),
        }),
    };
    let route = SpfRoute::<V4> {
        metric_excess: 0,
        metric: 20,
        nhops: BTreeMap::from([(gateway.parse().unwrap(), primary)]),
        sid: Some(16101),
        prefix_sid: None,
        no_php: false,
        dest_vertex: None,
        external: false,
        down: false,
        backup_as_primary: promoted,
    };
    make_rib_entry(&route, Level::L2)
}

/// `fast-reroute backup-as-primary` puts the repair in the primary slot of
/// the IS-IS route under the BGP one. A BGP route is installed without the
/// labels of the repair, so it is not attached to the repair's first hop,
/// whose own shortest path may lead back here: it keeps the shortest path.
#[tokio::test]
async fn a_loopback_route_is_not_attached_to_a_promoted_repair() {
    for shards in [1, 2] {
        let mut l = Loop::new(shards);
        let (overlay, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
        l.add(LOOPBACK, isis_with_repair(false)).await;
        announce(&mut l.bgp, overlay, &[LOOPBACK, "10.99.0.0/24"], SPINE_LO);
        l.converge().await;
        for promoted in [false, true, false] {
            l.add(LOOPBACK, isis_with_repair(promoted)).await;
            l.converge().await;
            for prefix in [LOOPBACK, "10.99.0.0/24"] {
                assert_eq!(
                    l.egress(prefix),
                    [7],
                    "N={shards}, promoted {promoted}: {prefix}"
                );
            }
        }
    }
}

/// The same with the repair promoted before BGP has the route.
#[tokio::test]
async fn a_new_loopback_route_is_not_attached_to_a_promoted_repair() {
    let mut l = Loop::new(1);
    let (overlay, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
    l.add(LOOPBACK, isis_with_repair(true)).await;
    announce(&mut l.bgp, overlay, &[LOOPBACK, "10.99.0.0/24"], SPINE_LO);
    l.converge().await;
    for prefix in [LOOPBACK, "10.99.0.0/24"] {
        assert_eq!(l.egress(prefix), [7], "{prefix}");
    }
}

/// A prefix behind the peer, whose loopback only IS-IS has: the next hop
/// resolves through the IS-IS route itself. The route takes none of the
/// labels, so it stays on the shortest path while the repair is promoted,
/// and follows it when it moves under a repair that stays.
#[tokio::test]
async fn a_route_behind_the_peer_is_not_attached_to_a_promoted_repair() {
    for shards in [1, 2] {
        for first in [false, true] {
            let mut l = Loop::new(shards);
            let (overlay, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
            l.add(LOOPBACK, isis_with_repair(first)).await;
            announce(&mut l.bgp, overlay, &[BEHIND], SPINE_LO);
            l.converge().await;
            for (gateway, promoted) in [
                (SPINE_LINK, first),
                (SPINE_LINK, true),
                ("10.1.1.2", true),
                (SPINE_LINK, true),
                (SPINE_LINK, false),
            ] {
                l.add(LOOPBACK, isis_by(gateway, promoted)).await;
                l.converge().await;
                assert_eq!(
                    rib_tests::bgp_legs(&l.rib, BEHIND),
                    [(addr(gateway), Some(7), Some(addr(SPINE_LO)))],
                    "N={shards}, first {first}, promoted {promoted}, by {gateway}"
                );
            }
        }
    }
}

/// Bind an IPv4-unicast `table-map` that sets the next hop `nh` (or, with
/// `None`, denies), or unbind it, and run it over the Loc-RIB as a commit
/// or a policy edit does.
fn table_map(bgp: &mut Bgp, map: Option<Option<&str>>) {
    use crate::bgp::route::BgpTableMap;
    use crate::policy::{PolicyAction, PolicyList, SetNextHop};
    match map {
        Some(nh) => {
            let mut policy = PolicyList::default();
            policy.entry(10).action = match nh {
                Some(_) => PolicyAction::Permit,
                None => PolicyAction::Deny,
            };
            policy.entry(10).set_next_hop = nh.map(|nh| SetNextHop::Address(addr(nh)));
            let map = BgpTableMap {
                name: Some("TM".into()),
                policy: Some(policy),
            };
            bgp.local_rib.table_map.insert(V4U, map);
        }
        None => {
            bgp.local_rib.table_map.remove(&V4U);
        }
    }
    bgp.table_map_resync(V4U);
}

/// Next hops two hops away that only a `table-map` names.
const FAR: &str = "10.0.0.44";
const FAR2: &str = "10.0.0.45";
const BEHIND: &str = "10.99.0.0/24";

/// A next hop a `table-map` sets is attached to the egress it resolves to,
/// as one that was received is: the kernel cannot reach a gateway that is
/// not on the link it is given. The route follows the IGP, leaves the FIB
/// with the IGP's route to the next hop, and comes back with it.
#[tokio::test]
async fn a_next_hop_a_table_map_sets_is_attached_and_follows_the_igp() {
    let far = &format!("{FAR}/32");
    for shards in [1, 2] {
        for map_first in [false, true] {
            let case = format!("N={shards}, map first {map_first}");
            let mut l = Loop::new(shards);
            let (peer, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
            l.ospf(LOOPBACK, SPINE_LINK, 20).await;
            l.ospf(far, SPINE_LINK, 20).await;
            if map_first {
                table_map(&mut l.bgp, Some(Some(FAR)));
            }
            announce(&mut l.bgp, peer, &[BEHIND], SPINE_LO);
            l.converge().await;
            table_map(&mut l.bgp, Some(Some(FAR)));
            l.converge().await;
            for (gateway, ifindex, cost) in [
                (SPINE_LINK, 7, 20),
                ("10.1.2.1", 8, 30),
                // Another link at the same cost.
                (SPINE_LINK, 7, 30),
            ] {
                l.ospf(far, gateway, cost).await;
                l.converge().await;
                assert_eq!(
                    rib_tests::bgp_legs(&l.rib, BEHIND),
                    [(addr(gateway), Some(ifindex), Some(addr(FAR)))],
                    "{case}, OSPF by {gateway}"
                );
            }
            l.del(far, rib_tests::ospf(SPINE_LINK, 30)).await;
            l.converge().await;
            assert_eq!(
                rib_tests::rows(&l.rib, BEHIND),
                [(crate::rib::RibType::Bgp, false)],
                "{case}: no route to the next hop"
            );
            l.ospf(far, SPINE_LINK, 20).await;
            l.converge().await;
            assert_eq!(l.egress(BEHIND), [7], "{case}: the route is back");
            assert_eq!(
                rib_tests::rows(&l.rib, BEHIND),
                [(crate::rib::RibType::Bgp, true)],
                "{case}: the route is back"
            );
        }
    }
}

/// BGP holds the next hop a `table-map` sets for as long as a route is
/// installed through it, and no longer: not after the map sets another,
/// denies the route or goes, nor after the route itself has gone.
#[tokio::test]
async fn the_next_hop_of_a_table_map_is_tracked_while_a_route_uses_it() {
    let tracked = |l: &Loop, nh: &str| {
        let rib = l.rib.nht.entries.contains_key(&(0, addr(nh)));
        let bgp = l.bgp.nexthop_cache.entries.contains_key(&(0, addr(nh)));
        assert_eq!(rib, bgp, "{nh}: the RIB and BGP disagree");
        rib
    };
    const BEHIND2: &str = "10.98.0.0/24";
    for shards in [1, 2] {
        let mut l = Loop::new(shards);
        let (peer, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
        for lo in [SPINE_LO, FAR, FAR2] {
            l.ospf(&format!("{lo}/32"), SPINE_LINK, 20).await;
        }
        announce(&mut l.bgp, peer, &[BEHIND, BEHIND2], SPINE_LO);
        l.converge().await;
        assert!(!tracked(&l, FAR), "N={shards}: no map");
        for (what, map, far, far2) in [
            ("set", Some(Some(FAR)), true, false),
            ("another", Some(Some(FAR2)), false, true),
            ("back", Some(Some(FAR)), true, false),
            ("deny", Some(None), false, false),
            ("set again", Some(Some(FAR)), true, false),
            ("unbound", None, false, false),
            // The next hop the route came with: tracked for the route.
            ("the same", Some(Some(SPINE_LO)), false, false),
            ("at last", Some(Some(FAR)), true, false),
        ] {
            table_map(&mut l.bgp, map);
            l.converge().await;
            assert_eq!(tracked(&l, FAR), far, "N={shards}, {what}: {FAR}");
            assert_eq!(tracked(&l, FAR2), far2, "N={shards}, {what}: {FAR2}");
            assert!(
                tracked(&l, SPINE_LO),
                "N={shards}, {what}: the received one"
            );
        }
        withdraw(&mut l.bgp, peer, &[BEHIND]);
        l.converge().await;
        assert!(tracked(&l, FAR), "N={shards}: {BEHIND2} uses it");
        withdraw(&mut l.bgp, peer, &[BEHIND2]);
        l.converge().await;
        assert!(!tracked(&l, FAR), "N={shards}: no route is left");
        assert!(!tracked(&l, SPINE_LO), "N={shards}: no route is left");
    }
}

/// Deleting a neighbor releases the next hops of its routes, the received
/// one and the one a `table-map` set, as the loss of its session does.
#[tokio::test]
async fn deleting_a_neighbor_releases_the_next_hops_of_its_routes() {
    for shards in [1, 2] {
        for mapped in [false, true] {
            let case = format!("N={shards}, table-map {mapped}");
            let mut l = Loop::new(shards);
            let (peer, _) = add_peer(&mut l.bgp, SPINE_LO, 65000, false);
            for lo in [SPINE_LO, FAR] {
                l.ospf(&format!("{lo}/32"), SPINE_LINK, 20).await;
            }
            if mapped {
                table_map(&mut l.bgp, Some(Some(FAR)));
            }
            announce(&mut l.bgp, peer, &[BEHIND], SPINE_LO);
            l.converge().await;
            assert_eq!(l.rib.nht.entries.len(), 1 + mapped as usize, "{case}");
            crate::bgp::config::remove_peer_full(&mut l.bgp, addr(SPINE_LO)).unwrap();
            l.converge().await;
            assert!(rib_tests::rows(&l.rib, BEHIND).is_empty(), "{case}");
            assert!(l.bgp.nexthop_cache.entries.is_empty(), "{case}: BGP");
            assert!(l.rib.nht.entries.is_empty(), "{case}: the RIB");
        }
    }
}

/// An SR-MPLS policy <`color`, `endpoint`> with one segment.
fn sr_policy(bgp: &mut Bgp, color: u32, endpoint: &str, label: u32) {
    use crate::bgp::sr_policy::{CandidatePath, CandidatePathKey, SrPolicyKey};
    use bgp_packet::{Segment, SegmentList};
    let key = SrPolicyKey {
        color,
        endpoint: addr(endpoint),
    };
    let path = CandidatePath {
        key: CandidatePathKey {
            protocol_origin: 20,
            originator: (65000, addr(endpoint)),
            discriminator: 1,
        },
        peer: 0,
        from_client: false,
        preference: 100,
        priority: 128,
        binding_sid: None,
        srv6_binding_sid: None,
        enlp: None,
        segment_lists: vec![SegmentList {
            weight: None,
            segments: vec![Segment::TypeA { flags: 0, label }],
        }],
        policy_name: None,
        cp_name: None,
        valid: true,
    };
    bgp.local_rib.sr_policy.insert(key, path);
}

/// [`announce`] of one prefix with an AS path, a MED and a color.
fn announce_with(
    bgp: &mut Bgp,
    from: usize,
    prefix: &str,
    nh: &str,
    asn: &str,
    med: u32,
    color: Option<u32>,
) {
    use bgp_packet::{ExtCommunity, ExtCommunityValue, Med};
    let mut packet = UpdatePacket::new();
    packet.bgp_attr = Some(BgpAttr {
        origin: Some(Origin::Igp),
        aspath: Some(As4Path::from_str(asn).unwrap()),
        nexthop: Some(BgpNexthop::Ipv4(nh.parse().unwrap())),
        med: Some(Med::new(med)),
        ecom: color.map(|c| ExtCommunity::from([ExtCommunityValue::from_color(0, c)])),
        ..Default::default()
    });
    packet.ipv4_update.push(Ipv4Nlri {
        id: 0,
        prefix: prefix.parse().unwrap(),
    });
    receive(bgp, from, packet);
}

/// An address that no path uses any more, which `release_dep` leaves in the
/// cache, does not make the prefix that holds it wait: neither a next hop
/// nor a gateway on the way to one. It does again once a path uses it.
#[tokio::test(start_paused = true)]
async fn a_next_hop_without_a_path_holds_no_prefix_back() {
    use crate::bgp::nht::NexthopCache;
    let dep = NhtDep::V4("10.16.1.0/24".parse().unwrap());
    let user = NhtDep::V4("192.0.2.0/24".parse().unwrap());
    let nh = addr("10.17.0.9");
    let cover = ("10.17.0.0/16", true);
    let up = by_way_of(cover, &[]);
    let flap = |c: &mut NexthopCache| {
        for _ in 0..4 {
            c.update(0, nh, &up);
            c.update(0, nh, &NexthopResolution::default());
        }
        c.update(0, nh, &up);
    };
    let gw = |a: &'static str| by_way_of(cover, &[(a, cover.0, true)]);
    // The other next hop, and how it resolves: the first one is in the
    // prefix itself, the second one has its gateway there.
    for (other, how) in [("10.16.1.9", up.clone()), ("10.18.0.9", gw("10.16.1.7"))] {
        let other = addr(other);
        let waits = |released: bool, again: bool| {
            let mut c = NexthopCache::default();
            c.track(0, other, user.clone());
            c.update(0, other, &how);
            if released {
                c.release_dep(0, other, &user);
                // The registration stays, and so do its updates.
                c.update(0, other, &NexthopResolution::default());
                c.update(0, other, &gw("10.16.1.8"));
                c.update(0, other, &how);
            }
            if again {
                c.track(0, other, user.clone());
            }
            c.track(0, nh, dep.clone());
            flap(&mut c);
            !c.state_for(0, nh, &dep).reachable
        };
        assert!(waits(false, false), "{other}: used");
        assert!(!waits(true, false), "{other}: released");
        assert!(waits(true, true), "{other}: used again");

        // Released twice, and then withdrawn: the count is not taken twice.
        let mut c = NexthopCache::default();
        let second = addr("10.18.0.10");
        for nh in [other, second] {
            c.track(0, nh, user.clone());
            c.update(0, nh, &how);
        }
        c.release_dep(0, other, &user);
        c.release_dep(0, other, &user);
        assert!(c.untrack(0, other, &user));
        c.track(0, nh, dep.clone());
        flap(&mut c);
        let held = how.via.contains_key(&addr("10.16.1.7"));
        assert_eq!(!c.state_for(0, nh, &dep).reachable, held, "{other}");
    }
}
