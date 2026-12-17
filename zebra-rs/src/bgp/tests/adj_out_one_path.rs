//! A neighbor that is not sent path identifiers holds one path for a
//! prefix, and its Adj-RIB-Out says which. The fan-out recorded the
//! path under the identifier the Loc-RIB gives the candidate, so a best
//! path that moved to another candidate was put beside the one it
//! replaced: `show bgp neighbor <n> advertised-routes` listed both, and
//! whatever sends the table again — the catch-up of an unnumbered
//! neighbor whose next hop changed is one — sent both, in no order.

use super::local_withdraw_noop_tests::{
    ROUTER_ID, SOURCE, V4U, V6U, add_peer, fresh_bgp, source_rib,
};
use super::*;
use crate::bgp::route::{BgpRibType, EnheNextHop};
use crate::rib::RibType;
use bgp_packet::{Ipv4MpReachNextHop, MpReachAttr, UpdatePacket};
use ipnet::{Ipv4Net, Ipv6Net};
use tokio::sync::mpsc;

/// The paths C's Adj-RIB-Out holds for an IPv4 prefix: who each is from.
fn sent_v4(bgp: &Bgp, c: usize, prefix: Ipv4Net) -> Vec<(usize, BgpRibType)> {
    let peer = bgp.peers.get_by_idx(c).unwrap();
    let rows = peer.adj_out.v4.0.get(&prefix);
    rows.map(|rows| rows.iter().map(|r| (r.ident, r.typ)).collect())
        .unwrap_or_default()
}

fn sent_v6(bgp: &Bgp, c: usize, prefix: Ipv6Net) -> Vec<(usize, BgpRibType)> {
    let peer = bgp.peers.get_by_idx(c).unwrap();
    let rows = peer.adj_out.v6.0.get(&prefix);
    rows.map(|rows| rows.iter().map(|r| (r.ident, r.typ)).collect())
        .unwrap_or_default()
}

/// The best path of a prefix moves from a redistributed route to a
/// neighbor's and back: C holds the one it was sent last, each time.
#[tokio::test]
async fn a_plain_neighbor_holds_the_path_it_was_sent_last_v4() {
    let (mut bgp, _rib) = fresh_bgp();
    let c = add_peer(&mut bgp, "10.0.0.2", V4U);
    let prefix: Ipv4Net = "10.31.9.0/24".parse().unwrap();
    bgp.shard
        .v4
        .update(prefix, source_rib("10.0.0.100".parse().unwrap(), false));

    bgp.route_redist_inject(RibType::Connected, prefix, 0);
    assert_eq!(sent_v4(&bgp, c, prefix).len(), 1);
    assert_eq!(sent_v4(&bgp, c, prefix)[0].1, BgpRibType::Originated);

    // The redistributed route goes: the neighbor's path is the best one,
    // another candidate of the Loc-RIB under another identifier.
    bgp.route_redist_withdraw(RibType::Connected, prefix);
    assert_eq!(
        sent_v4(&bgp, c, prefix),
        vec![(SOURCE, BgpRibType::EBGP)],
        "the path sent before is replaced, not kept beside the new one"
    );

    bgp.route_redist_inject(RibType::Connected, prefix, 0);
    let rows = sent_v4(&bgp, c, prefix);
    assert_eq!(rows.len(), 1, "and back: {rows:?}");
    assert_eq!(rows[0].1, BgpRibType::Originated);
}

#[tokio::test]
async fn a_plain_neighbor_holds_the_path_it_was_sent_last_v6() {
    let (mut bgp, _rib) = fresh_bgp();
    let c = add_peer(&mut bgp, "2001:db8::2", V6U);
    let prefix: Ipv6Net = "2001:db8:39::/64".parse().unwrap();
    bgp.shard
        .v6
        .update(prefix, source_rib("2001:db8::100".parse().unwrap(), false));

    bgp.route_redist_inject_v6(RibType::Connected, prefix, 0);
    assert_eq!(sent_v6(&bgp, c, prefix).len(), 1);
    assert_eq!(sent_v6(&bgp, c, prefix)[0].1, BgpRibType::Originated);

    bgp.route_redist_withdraw_v6(RibType::Connected, prefix);
    assert_eq!(
        sent_v6(&bgp, c, prefix),
        vec![(SOURCE, BgpRibType::EBGP)],
        "the path sent before is replaced, not kept beside the new one"
    );

    bgp.route_redist_inject_v6(RibType::Connected, prefix, 0);
    let rows = sent_v6(&bgp, c, prefix);
    assert_eq!(rows.len(), 1, "and back: {rows:?}");
    assert_eq!(rows[0].1, BgpRibType::Originated);
}

/// What the stale row did on the wire. An unnumbered neighbor whose
/// IPv6 next hop changes is sent its IPv4 Adj-RIB-Out again
/// (`resend_ipv4_enhe`), row by row: with two rows for the prefix it was
/// sent two paths without path identifiers, and kept whichever came
/// last.
#[tokio::test]
async fn a_table_sent_again_says_each_prefix_once() {
    let (mut bgp, _rib) = fresh_bgp();
    let c = add_peer(&mut bgp, "10.0.0.2", V4U);
    let prefix: Ipv4Net = "10.31.9.0/24".parse().unwrap();
    bgp.shard
        .v4
        .update(prefix, source_rib("10.0.0.100".parse().unwrap(), false));
    bgp.route_redist_inject(RibType::Connected, prefix, 0);
    bgp.route_redist_withdraw(RibType::Connected, prefix);

    let (ptx, mut prx) = mpsc::unbounded_channel();
    let peer = bgp.peers.get_mut_by_idx(c).unwrap();
    peer.packet_tx = Some(ptx);
    peer.enhe_next_hop =
        EnheNextHop::Ready(Ipv4MpReachNextHop::LinkLocal("fe80::99".parse().unwrap()));
    crate::bgp::update_group::resend_ipv4_enhe(peer, ROUTER_ID, false);

    let mut paths = Vec::new();
    while let Ok(bytes) = prx.try_recv() {
        let update = UpdatePacket::parse_packet(&bytes, true, None).unwrap().1;
        let Some(MpReachAttr::Ipv4 { updates, .. }) = update.mp_update else {
            panic!("an IPv4 route with an IPv6 next hop goes in MP_REACH_NLRI");
        };
        assert!(updates.iter().all(|nlri| nlri.prefix == prefix));
        let path = update.bgp_attr.unwrap().aspath.unwrap();
        paths.extend(updates.iter().map(|_| path.to_string()));
    }
    assert_eq!(
        paths,
        vec!["65000 65100".to_string()],
        "the path the neighbor holds, once"
    );
}
