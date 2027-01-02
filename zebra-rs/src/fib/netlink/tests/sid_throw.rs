//! Which throw routes a VRF's table has: those of the SIDs its routes
//! send to, from before the first of them until after the last.
use super::*;
use crate::fib::netlink::handle::route_from_msg_with;
use crate::rib::nexthop::{NexthopList, NexthopMember, NexthopMulti, NexthopProtect};

const TABLE: u32 = 1001;

fn sid(last: u16) -> Ipv6Addr {
    Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, last)
}

fn sids(last: &[u16]) -> BTreeSet<Ipv6Addr> {
    last.iter().copied().map(sid).collect()
}

fn prefix(p: &str) -> IpNet {
    p.parse().unwrap()
}

fn route_to(p: &str) -> User {
    User::Route(prefix(p))
}

fn uni(segs: &[u16]) -> NexthopUni {
    NexthopUni {
        segs: segs.iter().copied().map(sid).collect(),
        ..Default::default()
    }
}

/// The throw routes of `last` in `table`.
fn throws_of(table: u32, last: &[u16]) -> Vec<Throw> {
    last.iter().map(|last| (table, sid(*last))).collect()
}

/// What the FIB does around an install: hold, and every throw route the
/// kernel is asked for taken.
fn hold(throws: &mut SidThrows, table: u32, route: &str, want: &[u16]) -> Vec<Throw> {
    let new = throws.hold(table, route_to(route), &sids(want));
    for throw in &new {
        throws.installed(*throw);
    }
    new
}

fn settle(throws: &mut SidThrows, table: u32, route: &str, want: &[u16]) -> Vec<Throw> {
    throws.settle(table, route_to(route), &sids(want))
}

fn open() -> SidThrows {
    let mut throws = SidThrows::default();
    throws.open(TABLE, |_| false);
    throws
}

#[test]
fn a_throw_route_is_shared_by_the_routes_to_its_sid() {
    let mut t = open();
    assert_eq!(
        hold(&mut t, TABLE, "10.1.0.0/16", &[1]),
        throws_of(TABLE, &[1])
    );
    assert!(hold(&mut t, TABLE, "2001:db8:1::/48", &[1]).is_empty());
    // One of the two goes, of either family: the other still needs it.
    assert!(settle(&mut t, TABLE, "10.1.0.0/16", &[]).is_empty());
    assert_eq!(
        settle(&mut t, TABLE, "2001:db8:1::/48", &[]),
        throws_of(TABLE, &[1])
    );
    // And is asked for again by the next.
    assert_eq!(
        hold(&mut t, TABLE, "10.1.0.0/16", &[1]),
        throws_of(TABLE, &[1])
    );
}

#[test]
fn a_replaced_routes_sid_stays_until_it_is_settled() {
    let mut t = open();
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    hold(&mut t, TABLE, "10.9.0.0/16", &[9]);
    assert!(settle(&mut t, TABLE, "10.1.0.0/16", &[1]).is_empty());
    // The new route goes in beside the old one, which still forwards.
    assert_eq!(
        hold(&mut t, TABLE, "10.1.0.0/16", &[2]),
        throws_of(TABLE, &[2])
    );
    assert_eq!(
        settle(&mut t, TABLE, "10.1.0.0/16", &[2]),
        throws_of(TABLE, &[1])
    );
    // Installed again as it is, it counts once.
    assert!(hold(&mut t, TABLE, "10.1.0.0/16", &[2]).is_empty());
    assert_eq!(
        settle(&mut t, TABLE, "10.1.0.0/16", &[]),
        throws_of(TABLE, &[2])
    );
}

#[test]
fn a_throw_route_the_kernel_refused_is_asked_for_again() {
    let mut t = open();
    let route = route_to("10.1.0.0/16");
    assert_eq!(t.hold(TABLE, route, &sids(&[1])), throws_of(TABLE, &[1]));
    // Not taken: the next try asks again, and there is none to remove.
    assert_eq!(t.hold(TABLE, route, &sids(&[1])), throws_of(TABLE, &[1]));
    assert!(t.settle(TABLE, route, &sids(&[])).is_empty());
}

/// The way to a VRF's SID can encapsulate in its turn: a table with SRv6
/// routes has the throw routes of the main table's SIDs too, whichever
/// comes first, and one without has none.
#[test]
fn the_main_tables_sids_have_throw_routes_where_srv6_routes_are() {
    const OTHER: u32 = 1002;
    let mut t = open();
    t.open(OTHER, |_| false);
    // No table has an SRv6 route yet.
    assert!(hold(&mut t, RT_TABLE_MAIN, "fc00:2::/48", &[7]).is_empty());
    assert_eq!(
        hold(&mut t, TABLE, "10.1.0.0/16", &[1]),
        throws_of(TABLE, &[1, 7])
    );
    assert!(hold(&mut t, TABLE, "10.2.0.0/16", &[1]).is_empty());
    // One that comes later, for the table that has SRv6 routes alone.
    assert_eq!(
        hold(&mut t, RT_TABLE_MAIN, "fc00:3::/48", &[8]),
        throws_of(TABLE, &[8])
    );
    assert_eq!(
        settle(&mut t, RT_TABLE_MAIN, "fc00:3::/48", &[]),
        throws_of(TABLE, &[8])
    );
    // With the last SRv6 route of the table they all go.
    assert!(settle(&mut t, TABLE, "10.1.0.0/16", &[]).is_empty());
    assert_eq!(
        settle(&mut t, TABLE, "10.2.0.0/16", &[]),
        throws_of(TABLE, &[1, 7])
    );
    assert!(settle(&mut t, RT_TABLE_MAIN, "fc00:2::/48", &[]).is_empty());
}

/// A SID both the VRF and the main table send to goes with the last of
/// the two.
#[test]
fn a_sid_of_both_tables_stays_for_the_other() {
    let mut t = open();
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    hold(&mut t, TABLE, "10.2.0.0/16", &[2]);
    assert!(hold(&mut t, RT_TABLE_MAIN, "fc00:2::/48", &[1]).is_empty());
    assert!(settle(&mut t, TABLE, "10.1.0.0/16", &[]).is_empty());
    assert!(hold(&mut t, TABLE, "10.1.0.0/16", &[1]).is_empty());
    assert!(settle(&mut t, RT_TABLE_MAIN, "fc00:2::/48", &[]).is_empty());
    assert_eq!(
        settle(&mut t, TABLE, "10.1.0.0/16", &[]),
        throws_of(TABLE, &[1])
    );
}

/// An encapsulated packet is an IPv6 one: no IPv4 route of the main table
/// is on its way.
#[test]
fn an_ipv4_route_of_the_main_table_does_not_count() {
    let mut t = open();
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    assert!(hold(&mut t, RT_TABLE_MAIN, "10.3.0.0/16", &[7]).is_empty());
    assert!(settle(&mut t, RT_TABLE_MAIN, "10.3.0.0/16", &[]).is_empty());
}

#[test]
fn a_table_without_the_unreachable_default_has_no_throw_routes() {
    let mut t = SidThrows::default();
    assert!(hold(&mut t, TABLE, "10.1.0.0/16", &[1]).is_empty());
    t.open(TABLE, |_| false);
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    hold(&mut t, TABLE, "10.2.0.0/16", &[1, 2]);
    // Said twice, it does not forget what the table has.
    t.open(TABLE, |_| false);
    assert_eq!(t.close(TABLE), sids(&[1, 2]));
    assert!(t.close(TABLE).is_empty());
    assert!(settle(&mut t, TABLE, "10.1.0.0/16", &[]).is_empty());
}

/// A route of a VRF that goes out through the core (interface 1).
fn out(segs: &[u16]) -> NexthopUni {
    NexthopUni {
        ifindex_origin: Some(1),
        ..uni(segs)
    }
}

/// [`sids_in_main`] of a VRF with interface 2.
fn of_vrf(nexthop: Nexthop) -> BTreeSet<Ipv6Addr> {
    sids_in_main(&nexthop, TABLE, |ifindex| ifindex == 2)
}

/// A SID of this node goes on to the next segment of the list, and the
/// kernel moves between the paths: all of them count.
#[test]
fn every_segment_of_every_path_needs_a_throw_route() {
    assert!(of_vrf(Nexthop::Uni(out(&[]))).is_empty());
    assert_eq!(of_vrf(Nexthop::Uni(out(&[1, 2]))), sids(&[1, 2]));
    let multi = NexthopMulti {
        nexthops: vec![out(&[1, 9]), out(&[2]), out(&[])],
        ..Default::default()
    };
    assert_eq!(of_vrf(Nexthop::Multi(multi.clone())), sids(&[1, 2, 9]));
    let list = NexthopList {
        nexthops: vec![
            NexthopMember::Uni(out(&[3])),
            NexthopMember::Multi(multi.clone()),
        ],
    };
    assert_eq!(of_vrf(Nexthop::List(list)), sids(&[1, 2, 3, 9]));
    let protect = NexthopProtect {
        primary: NexthopMember::Uni(out(&[4])),
        backup: NexthopMember::Uni(out(&[5, 4])),
        gid: 0,
        promoted: false,
    };
    assert_eq!(of_vrf(Nexthop::Protect(protect)), sids(&[4, 5]));
}

/// The throw route would take the packets out of the VRF, where the way
/// to the SID is.
#[test]
fn a_sid_behind_an_interface_of_the_vrf_needs_none() {
    // Resolved in the VRF's table, and given one of its interfaces.
    assert!(of_vrf(Nexthop::Uni(uni(&[1]))).is_empty());
    let mut given = uni(&[1]);
    given.ifindex_origin = Some(2);
    assert!(of_vrf(Nexthop::Uni(given)).is_empty());
    // Each path by itself.
    let multi = NexthopMulti {
        nexthops: vec![uni(&[1]), out(&[2])],
        ..Default::default()
    };
    assert_eq!(of_vrf(Nexthop::Multi(multi)), sids(&[2]));
    // In the main table they all are in the main table.
    let main = sids_in_main(&Nexthop::Uni(uni(&[1])), RT_TABLE_MAIN, |_| true);
    assert_eq!(main, sids(&[1]));
}

/// A SID of this node that encapsulates counts beside the route the RIB
/// has to the same prefix.
#[test]
fn a_sid_of_this_node_and_the_route_to_its_prefix_are_two_users() {
    let mut t = open();
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    let here = User::Sid("fc00:2::/48".parse().unwrap());
    assert_eq!(
        t.hold(RT_TABLE_MAIN, here, &sids(&[7])),
        throws_of(TABLE, &[7])
    );
    t.installed((TABLE, sid(7)));
    assert!(settle(&mut t, RT_TABLE_MAIN, "fc00:2::/48", &[]).is_empty());
    assert_eq!(
        t.settle(RT_TABLE_MAIN, here, &BTreeSet::new()),
        throws_of(TABLE, &[7])
    );
}

/// The routes of the main table are not installed again for a throw route
/// that one table lacks, so it is tried for itself.
#[test]
fn a_refused_throw_route_is_tried_again_while_it_is_needed() {
    let mut t = open();
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    assert!(!t.has_refused());
    let main = route_to("fc00:2::/48");
    assert_eq!(
        t.hold(RT_TABLE_MAIN, main, &sids(&[7])),
        throws_of(TABLE, &[7])
    );
    assert!(t.refused((TABLE, sid(7))));
    assert!(!t.refused((TABLE, sid(7))), "logged once");
    assert!(t.has_refused());
    assert_eq!(t.retry(), throws_of(TABLE, &[7]));
    t.installed((TABLE, sid(7)));
    assert!(!t.has_refused());
    assert!(t.retry().is_empty());
    // The route went in the meantime.
    t.refused((TABLE, sid(8)));
    assert!(t.retry().is_empty());
    assert!(!t.has_refused());
}

#[test]
fn what_the_kernel_dropped_is_missing_again() {
    let mut t = open();
    t.open(1002, |_| false);
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    hold(&mut t, RT_TABLE_MAIN, "fc00:2::/48", &[7]);
    assert!(t.missing(None).is_empty());
    t.lost();
    assert_eq!(t.open_tables(), [TABLE, 1002]);
    assert_eq!(t.missing(None), throws_of(TABLE, &[1, 7]));
}

fn left(table_id: u32, route: &str, last: &[(u16, Option<u32>)]) -> Leftover {
    Leftover {
        table_id,
        prefix: prefix(route),
        priority: 20,
        sids: last.iter().map(|(last, via)| (sid(*last), *via)).collect(),
    }
}

/// An earlier run's SRv6 routes forward until the sweep: their throw
/// routes come before the unreachable default, and go after the sweep but
/// for those this run needs.
#[test]
fn the_routes_an_earlier_run_left_have_their_throw_routes() {
    let mut t = SidThrows::default();
    t.leftover(left(
        TABLE,
        "10.1.0.0/16",
        &[(1, Some(1)), (2, None), (3, Some(2))],
    ));
    t.leftover(left(1002, "10.1.0.0/16", &[(4, Some(1))]));
    t.leftover(left(RT_TABLE_MAIN, "fc00:2::/48", &[(7, Some(1))]));
    t.leftover(left(RT_TABLE_MAIN, "10.3.0.0/16", &[(8, Some(1))]));
    // Interface 2 is the VRF's own.
    let throws = t.open(TABLE, |ifindex| ifindex == 2);
    assert_eq!(throws, throws_of(TABLE, &[1, 2, 7]));
    for throw in throws {
        t.installed(throw);
    }
    // BGP is back with one of the two.
    assert!(hold(&mut t, TABLE, "10.1.0.0/16", &[1]).is_empty());
    assert!(settle(&mut t, TABLE, "10.1.0.0/16", &[1]).is_empty());
    let mut unused = t.leftovers_swept();
    unused.sort();
    assert_eq!(unused, throws_of(TABLE, &[2, 7]));
    // A VRF made after the sweep starts with none.
    assert!(t.open(1002, |_| false).is_empty());
}

/// What the kernel dump shows of such a route: the SIDs of a route with
/// one path and with two, and of a Binding SID.
#[test]
fn a_leftover_is_read_from_the_kernels_message() {
    use netlink_packet_route::route::{RouteNextHop, RouteSeg6LocalIpTunnel};

    let seg6 = |segs: &[u16]| {
        let segs: Vec<_> = segs.iter().copied().map(sid).collect();
        let (encap, kind) = crate::fib::netlink::srv6::build_seg6_attrs(
            &segs,
            isis_packet::srv6::EncapType::HInsert,
        )
        .unwrap();
        vec![encap, kind]
    };
    // A throw route has the same header, and no SIDs to follow.
    let base = sid_throw(TABLE, sid(99));
    assert_eq!(leftover(&base), None);
    let route = "fc00::63/128";
    let expect = |last: &[(u16, Option<u32>)]| {
        Some(Leftover {
            priority: SID_THROW_METRIC,
            ..left(TABLE, route, last)
        })
    };

    let mut msg = base.clone();
    msg.attributes.extend(seg6(&[1, 2]));
    msg.attributes.push(RouteAttribute::Oif(3));
    assert_eq!(leftover(&msg), expect(&[(1, Some(3)), (2, Some(3))]));

    let mut msg = base.clone();
    let path = |ifindex: u32, segs: &[u16]| {
        let mut path = RouteNextHop::default();
        path.interface_index = ifindex;
        path.attributes = seg6(segs);
        path
    };
    msg.attributes.push(RouteAttribute::MultiPath(vec![
        path(3, &[1]),
        path(4, &[2]),
    ]));
    assert_eq!(leftover(&msg), expect(&[(1, Some(3)), (2, Some(4))]));

    let mut msg = base.clone();
    let srh = netlink_packet_route::route::Ipv6SrHdr {
        segments: vec![sid(5)],
        ..Default::default()
    };
    msg.attributes
        .push(RouteAttribute::Encap(vec![RouteLwTunnelEncap::Seg6Local(
            RouteSeg6LocalIpTunnel::Srh(srh),
        )]));
    assert_eq!(leftover(&msg), expect(&[(5, None)]));

    // Another program's.
    msg.header.protocol = RouteProtocol::Boot;
    assert_eq!(leftover(&msg), None);
}

/// The RIB is told of no throw route, when the kernel is read at startup
/// or when it reports a change; an operator's is not taken for ours.
#[test]
fn a_throw_route_stays_out_of_the_rib() {
    let msg = sid_throw(TABLE, sid(1));
    assert!(is_sid_throw(&msg));
    for dump in [true, false] {
        assert!(route_from_msg_with(msg.clone(), &BTreeMap::new(), dump).is_none());
    }
    let mut operators = msg;
    operators.header.protocol = RouteProtocol::Boot;
    assert!(!is_sid_throw(&operators));
}
