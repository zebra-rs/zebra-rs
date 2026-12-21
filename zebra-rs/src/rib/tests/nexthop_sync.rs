//! What the deferred resolve (`ipv4_nexthop_sync`, `ipv6_nexthop_sync`)
//! sends to the kernel for a gateway the RIB resolves itself: one its
//! source gave no interface for.
use super::*;
use crate::rib::Label;
use crate::rib::nexthop::{Group, GroupTrait, GroupUni};

fn gateway(addr: &str) -> GroupUni {
    GroupUni::new(1, &NexthopUni::new(addr.parse().unwrap(), 0, vec![]), 0)
}

#[test]
fn a_gateway_is_sent_when_missing_or_not_on_its_link() {
    let not_asked = || panic!("the answer does not depend on it");
    let mut g = gateway("10.1.1.1");
    assert!(g.needs_send(7, not_asked), "not in the kernel");

    g.sent(7, true);
    assert!(!g.needs_send(7, not_asked), "there on its link");
    assert!(g.needs_send(9, || true), "its link is another one");
    assert!(!g.needs_send(9, || false), "now behind another router");
}

/// A refused replace leaves the object on its old link: the group stays
/// installed, for the object to go with its last route, and is sent again.
#[test]
fn a_refused_replace_keeps_the_old_object_and_is_sent_again() {
    let mut g = gateway("10.1.1.1");
    g.sent(9, true);

    g.sent(7, false);

    assert!(g.is_installed());
    assert_eq!(g.ifindex_sent, Some(9));
    assert!(g.needs_send(7, || true));
}

#[test]
fn a_refused_first_send_leaves_nothing_installed() {
    let mut g = gateway("10.1.1.1");

    g.sent(7, false);

    assert!(!g.is_installed());
    assert!(g.needs_send(7, || true));
}

fn connected_on(ifindex: u32) -> RibEntry {
    let mut e = RibEntry::new(RibType::Connected);
    e.ifindex = ifindex;
    e.valid = true;
    e.selected = true;
    e
}

fn static_via(router: &str) -> RibEntry {
    let mut e = RibEntry::new(RibType::Static);
    e.nexthop = Nexthop::Uni(NexthopUni::new(router.parse().unwrap(), 0, vec![]));
    e.valid = true;
    e.selected = true;
    e
}

/// A RIB that writes no nexthop object to the kernel: every send succeeds.
fn rib_without_nhid() -> Rib {
    let mut rib = Rib::new(false).unwrap();
    rib.fib_handle.use_nhid = false;
    rib
}

/// The group of `gateway`, sent to the kernel on link `sent_on`.
fn group_sent_on(rib: &mut Rib, gateway: &str, sent_on: u32) -> usize {
    let uni = NexthopUni::new(gateway.parse().unwrap(), 0, vec![]);
    nexthop_sent_on(rib, &uni, sent_on)
}

fn nexthop_sent_on(rib: &mut Rib, uni: &NexthopUni, sent_on: u32) -> usize {
    let group = rib.nmap.fetch(uni, RT_TABLE_MAIN).unwrap();
    group.set_valid(true);
    if let Group::Uni(g) = group {
        g.ifindex_resolved = Some(sent_on);
        g.sent(sent_on, true);
    }
    group.gid()
}

fn sent_on(rib: &Rib, gid: usize) -> Option<u32> {
    match rib.nmap.get(gid) {
        Some(Group::Uni(g)) => g.ifindex_sent,
        _ => panic!("a gateway is a uni group"),
    }
}

/// The group is in the kernel on link 7, and the RIB has it on link 9.
fn assert_left_behind(rib: &Rib, gid: usize) {
    let Some(Group::Uni(g)) = rib.nmap.get(gid) else {
        panic!("a gateway is a uni group");
    };
    assert!(g.is_valid() && g.is_installed());
    assert_eq!(g.ifindex_resolved, Some(9));
    assert_eq!(g.ifindex_sent, Some(7));
}

/// A link down took the gateway's object out of the kernel; while it was
/// down the gateway resolved through eth2 (link 9) and was sent there.
/// Once eth1 (link 7) is back the RIB resolves it on eth1 and sends it
/// again, or every route on it keeps leaving by eth2, where the gateway
/// is no neighbor.
#[tokio::test]
async fn an_installed_gateway_that_moves_to_another_link_is_sent_again() {
    let mut rib = rib_without_nhid();
    rib.table
        .insert("10.1.1.0/30".parse().unwrap(), vec![connected_on(7)]);
    let gid = group_sent_on(&mut rib, "10.1.1.1", 9);

    ipv4_nexthop_sync(
        &mut rib.nmap,
        &rib.table,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_eq!(sent_on(&rib, gid), Some(7));
}

#[tokio::test]
async fn an_installed_v6_gateway_that_moves_to_another_link_is_sent_again() {
    let mut rib = rib_without_nhid();
    rib.table_v6
        .insert("2001:db8:1::/64".parse().unwrap(), vec![connected_on(7)]);
    let gid = group_sent_on(&mut rib, "2001:db8:1::1", 9);

    ipv6_nexthop_sync(
        &mut rib.nmap,
        &rib.table_v6,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_eq!(sent_on(&rib, gid), Some(7));
}

/// The other way round: the object is on eth1 (link 7) and works there,
/// and a route sends the gateway through a router on eth2 (link 9).
/// Moving the object would have the kernel ask for the gateway on eth2,
/// where only that router is, and cut off the routes on it.
#[tokio::test]
async fn an_installed_gateway_that_moves_behind_a_router_is_left_alone() {
    let mut rib = rib_without_nhid();
    rib.table
        .insert("10.1.1.0/30".parse().unwrap(), vec![static_via("10.1.2.1")]);
    rib.table
        .insert("10.1.2.0/30".parse().unwrap(), vec![connected_on(9)]);
    let gid = group_sent_on(&mut rib, "10.1.1.1", 7);

    ipv4_nexthop_sync(
        &mut rib.nmap,
        &rib.table,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_left_behind(&rib, gid);
}

#[tokio::test]
async fn an_installed_v6_gateway_that_moves_behind_a_router_is_left_alone() {
    let mut rib = rib_without_nhid();
    rib.table_v6.insert(
        "2001:db8:1::/64".parse().unwrap(),
        vec![static_via("2001:db8:2::1")],
    );
    rib.table_v6
        .insert("2001:db8:2::/64".parse().unwrap(), vec![connected_on(9)]);
    let gid = group_sent_on(&mut rib, "2001:db8:1::1", 7);

    ipv6_nexthop_sync(
        &mut rib.nmap,
        &rib.table_v6,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_left_behind(&rib, gid);
}

/// These stay too, although a connected route has them on link 9: a
/// labeled and an SRv6 next hop share their object with routes that may
/// still belong on link 7, and a link-local is on both links.
#[tokio::test]
async fn an_installed_nexthop_that_is_no_plain_gateway_is_left_alone() {
    let mut rib = rib_without_nhid();
    rib.table
        .insert("10.1.1.0/30".parse().unwrap(), vec![connected_on(9)]);
    for prefix in ["2001:db8:1::/64", "fe80::/64"] {
        rib.table_v6
            .insert(prefix.parse().unwrap(), vec![connected_on(9)]);
    }
    let labeled = NexthopUni::new("10.1.1.1".parse().unwrap(), 0, vec![Label::Explicit(100)]);
    let mut srv6 = NexthopUni::new("2001:db8:1::1".parse().unwrap(), 0, vec![]);
    srv6.segs = vec!["2001:db8:f::1".parse().unwrap()];
    let link_local = NexthopUni::new("fe80::1".parse().unwrap(), 0, vec![]);
    let gids = [labeled, srv6, link_local].map(|uni| nexthop_sent_on(&mut rib, &uni, 7));

    ipv4_nexthop_sync(
        &mut rib.nmap,
        &rib.table,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;
    ipv6_nexthop_sync(
        &mut rib.nmap,
        &rib.table_v6,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    for gid in gids {
        assert_left_behind(&rib, gid);
    }
}

/// A route can install its gateway's object itself, as on startup before
/// the deferred resolve runs. The resolve then finds the gateway on the
/// link it was sent on and does not send the same object again.
#[tokio::test]
async fn a_gateway_installed_with_its_route_is_not_sent_again() {
    let mut rib = rib_without_nhid();
    let mut uni = NexthopUni::new("10.1.1.1".parse().unwrap(), 0, vec![]);
    let group = rib.nmap.fetch_uni(&uni, RT_TABLE_MAIN).unwrap();
    group.set_valid(true);
    if let Group::Uni(g) = group {
        g.ifindex_resolved = Some(7);
    }
    uni.gid = group.gid();
    let gid = uni.gid;
    let mut entry = RibEntry::new(RibType::Static);
    entry.nexthop = Nexthop::Uni(uni);

    entry.nexthop_sync(&mut rib.nmap, &rib.fib_handle).await;

    let Some(Group::Uni(g)) = rib.nmap.get(gid) else {
        panic!("a gateway is a uni group");
    };
    assert!(g.is_installed());
    assert_eq!(g.ifindex_sent, Some(7));
    assert!(!g.needs_send(7, || true));
}

/// An IGP route for the attached subnet, on link `ifindex`: what OSPF
/// rewrites its entry to once the link is back, `0.0.0.0` on the link.
fn igp_on(unspecified: &str, ifindex: u32) -> RibEntry {
    let mut e = RibEntry::new(RibType::Ospf);
    let mut uni = NexthopUni::new(unspecified.parse().unwrap(), 10, vec![]);
    uni.ifindex_origin = Some(ifindex);
    e.nexthop = Nexthop::Uni(uni);
    e.valid = true;
    e
}

/// After a flap the connected route is back behind the IGP route OSPF
/// learned while the link was down, which it then rewrote onto the link:
/// [Ospf on 7, Connected on 7]. The resolver takes the OSPF entry first
/// and says `Recursive(7)`, but the gateway is a neighbor on link 7 and
/// is sent there again.
#[tokio::test]
async fn a_gateway_whose_connected_route_is_behind_an_igp_route_is_sent_again() {
    let mut rib = rib_without_nhid();
    rib.table.insert(
        "10.1.1.0/30".parse().unwrap(),
        vec![igp_on("0.0.0.0", 7), connected_on(7)],
    );
    let gid = group_sent_on(&mut rib, "10.1.1.1", 9);

    ipv4_nexthop_sync(
        &mut rib.nmap,
        &rib.table,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_eq!(sent_on(&rib, gid), Some(7));
}

#[tokio::test]
async fn a_v6_gateway_whose_connected_route_is_behind_an_igp_route_is_sent_again() {
    let mut rib = rib_without_nhid();
    rib.table_v6.insert(
        "2001:db8:1::/64".parse().unwrap(),
        vec![igp_on("::", 7), connected_on(7)],
    );
    let gid = group_sent_on(&mut rib, "2001:db8:1::1", 9);

    ipv6_nexthop_sync(
        &mut rib.nmap,
        &rib.table_v6,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_eq!(sent_on(&rib, gid), Some(7));
}

/// Only a connected route that is usable makes the gateway a neighbor:
/// an IGP route on the link alone does not, nor one that is no longer
/// valid, nor one on another link.
#[tokio::test]
async fn a_gateway_with_no_usable_connected_route_on_the_link_is_left_alone() {
    let mut invalid = connected_on(7);
    invalid.valid = false;
    for entries in [
        vec![igp_on("0.0.0.0", 7)],
        vec![igp_on("0.0.0.0", 7), invalid],
        vec![igp_on("0.0.0.0", 7), connected_on(9)],
    ] {
        let mut rib = rib_without_nhid();
        rib.table.insert("10.1.1.0/30".parse().unwrap(), entries);
        // In the kernel on 9; the resolver takes the IGP route, on 7.
        let gid = group_sent_on(&mut rib, "10.1.1.1", 9);

        ipv4_nexthop_sync(
            &mut rib.nmap,
            &rib.table,
            &rib.vrf_tables,
            &rib.links,
            &rib.fib_handle,
        )
        .await;

        assert_eq!(sent_on(&rib, gid), Some(9));
    }
}

/// The reproducer of #2896 while its static route is still there: eth1
/// (link 7) went down, a static route sent its subnet through a router
/// on eth2 (link 9), and eth1 came back. The connected route is now
/// stored behind the static one: [Static, Connected 7]. The RIB installs
/// the connected route, and the gateway goes back to eth1 with it, not
/// once the static route is gone.
#[tokio::test]
async fn a_gateway_goes_back_to_its_link_while_the_outage_route_is_there() {
    let mut rib = rib_without_nhid();
    let mut outage = static_via("10.1.2.1");
    outage.distance = 1;
    outage.selected = false;
    rib.table.insert(
        "10.1.1.0/30".parse().unwrap(),
        vec![outage, connected_on(7)],
    );
    rib.table
        .insert("10.1.2.0/30".parse().unwrap(), vec![connected_on(9)]);
    let gid = group_sent_on(&mut rib, "10.1.1.1", 9);

    ipv4_nexthop_sync(
        &mut rib.nmap,
        &rib.table,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_eq!(sent_on(&rib, gid), Some(7));
}

#[tokio::test]
async fn a_v6_gateway_goes_back_to_its_link_while_the_outage_route_is_there() {
    let mut rib = rib_without_nhid();
    let mut outage = static_via("2001:db8:2::1");
    outage.distance = 1;
    outage.selected = false;
    rib.table_v6.insert(
        "2001:db8:1::/64".parse().unwrap(),
        vec![outage, connected_on(7)],
    );
    rib.table_v6
        .insert("2001:db8:2::/64".parse().unwrap(), vec![connected_on(9)]);
    let gid = group_sent_on(&mut rib, "2001:db8:1::1", 9);

    ipv6_nexthop_sync(
        &mut rib.nmap,
        &rib.table_v6,
        &rib.vrf_tables,
        &rib.links,
        &rib.fib_handle,
    )
    .await;

    assert_eq!(sent_on(&rib, gid), Some(7));
}
