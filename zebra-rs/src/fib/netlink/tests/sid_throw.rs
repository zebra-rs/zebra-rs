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
    let new = throws.hold(table, prefix(route), &sids(want));
    for throw in &new {
        throws.installed(*throw);
    }
    new
}

fn settle(throws: &mut SidThrows, table: u32, route: &str, want: &[u16]) -> Vec<Throw> {
    throws.settle(table, prefix(route), &sids(want))
}

fn open() -> SidThrows {
    let mut throws = SidThrows::default();
    throws.open(TABLE);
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
    let route = prefix("10.1.0.0/16");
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
    t.open(OTHER);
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
    t.open(TABLE);
    hold(&mut t, TABLE, "10.1.0.0/16", &[1]);
    hold(&mut t, TABLE, "10.2.0.0/16", &[1, 2]);
    // Said twice, it does not forget what the table has.
    t.open(TABLE);
    assert_eq!(t.close(TABLE), sids(&[1, 2]));
    assert!(t.close(TABLE).is_empty());
    assert!(settle(&mut t, TABLE, "10.1.0.0/16", &[]).is_empty());
}

/// The outer destination is the first segment; every path counts.
#[test]
fn the_first_segment_of_every_path_needs_a_throw_route() {
    assert!(first_sids(&Nexthop::Uni(uni(&[]))).is_empty());
    assert_eq!(first_sids(&Nexthop::Uni(uni(&[1, 2]))), sids(&[1]));
    let multi = NexthopMulti {
        nexthops: vec![uni(&[1, 9]), uni(&[2]), uni(&[])],
        ..Default::default()
    };
    assert_eq!(first_sids(&Nexthop::Multi(multi.clone())), sids(&[1, 2]));
    let list = NexthopList {
        nexthops: vec![
            NexthopMember::Uni(uni(&[3])),
            NexthopMember::Multi(multi.clone()),
        ],
    };
    assert_eq!(first_sids(&Nexthop::List(list)), sids(&[1, 2, 3]));
    let protect = NexthopProtect {
        primary: NexthopMember::Uni(uni(&[4])),
        backup: NexthopMember::Uni(uni(&[5, 4])),
        gid: 0,
        promoted: false,
    };
    assert_eq!(first_sids(&Nexthop::Protect(protect)), sids(&[4, 5]));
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
