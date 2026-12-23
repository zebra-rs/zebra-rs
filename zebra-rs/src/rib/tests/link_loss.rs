//! What the RIB takes out when the kernel dropped IPv4 routes with an
//! interface and did not say so. `kernel_exchange.rs` holds the RIB next to
//! a real kernel's own list (`the_rib_follows_the_kernel_as_links_go`).
use super::*;
use crate::fib::message::{FibAddr, FibLink};
use crate::fib::netlink::route_from_msg_with;
use crate::fib::{FibMessage, FibRoute};
use netlink_packet_route::AddressFamily;
use netlink_packet_route::link::LinkFlags;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteMessageBuffer, RouteNextHop, RouteProtocol,
    RouteScope, RouteType,
};
use netlink_packet_utils::{Emitable, Parseable};
use std::collections::BTreeMap;

const A: u32 = 3;
const B: u32 = 4;
const VRF: u32 = 100;
const OTHER: u32 = 77;

fn link(index: u32, flags: LinkFlags) -> FibLink {
    FibLink {
        index,
        name: format!("zzloss{index}"),
        flags,
        mtu: 1500,
        ..Default::default()
    }
}

fn up() -> LinkFlags {
    LinkFlags::Up | LinkFlags::LowerUp | LinkFlags::Running
}

fn addr(index: u32, addr: &str) -> FibAddr {
    FibAddr {
        addr: addr.parse().unwrap(),
        link_index: index,
        ..Default::default()
    }
}

/// A leg: its gateway, if it has one, and its interface.
type Leg = (Option<&'static str>, u32);

const VIA_A: Leg = (Some("192.0.2.2"), A);
const VIA_B: Leg = (Some("198.51.100.2"), B);

struct Spec {
    legs: &'static [Leg],
    protocol: RouteProtocol,
    object: u32,
    dump: bool,
}

fn via(legs: &'static [Leg]) -> Spec {
    Spec {
        legs,
        protocol: RouteProtocol::Boot,
        object: 0,
        dump: false,
    }
}

/// `spec` for `prefix`, decoded from what the kernel would send.
fn route(prefix: &str, table_id: u32, spec: &Spec) -> FibRoute {
    let prefix: Ipv4Net = prefix.parse().unwrap();
    let gateway = |g: &str| RouteAttribute::Gateway(RouteAddress::Inet(g.parse().unwrap()));
    let mut msg = RouteMessage::default();
    msg.header.address_family = AddressFamily::Inet;
    msg.header.destination_prefix_length = prefix.prefix_len();
    msg.header.protocol = spec.protocol;
    msg.header.kind = match spec.legs {
        [] => RouteType::BlackHole,
        _ => RouteType::Unicast,
    };
    msg.header.scope = match spec.legs {
        [(None, _)] => RouteScope::Link,
        _ => RouteScope::Universe,
    };
    msg.attributes.extend([
        RouteAttribute::Table(table_id),
        RouteAttribute::Destination(RouteAddress::Inet(prefix.addr())),
    ]);
    if spec.object != 0 {
        msg.attributes.push(RouteAttribute::Nhid(spec.object));
    }
    match spec.legs {
        [] => {}
        [(gw, ifindex)] => {
            msg.attributes.extend(gw.map(gateway));
            msg.attributes.push(RouteAttribute::Oif(*ifindex));
        }
        legs => {
            let hops = legs.iter().map(|(gw, ifindex)| {
                let mut hop = RouteNextHop::default();
                hop.interface_index = *ifindex;
                hop.attributes.extend(gw.map(gateway));
                hop
            });
            msg.attributes
                .push(RouteAttribute::MultiPath(hops.collect()));
        }
    }
    // By way of the bytes: the attribute that names a next-hop object does
    // not come back as it went in.
    let mut buf = vec![0; msg.buffer_len()];
    msg.emit(&mut buf);
    let msg = RouteMessage::parse(&RouteMessageBuffer::new(&buf)).unwrap();
    route_from_msg_with(msg, &BTreeMap::new(), spec.dump).expect("a route")
}

/// Links A and B with an address each, a VRF table, and one route of every
/// kind in the main table.
async fn rib() -> Rib {
    let mut rib = Rib::new(false).unwrap();
    for (index, a) in [(A, "192.0.2.1/24"), (B, "198.51.100.1/24")] {
        rib.links.insert(index, Link::from(link(index, up())));
        rib.addr_add(addr(index, a), false);
    }
    rib.vrf_tables.entry(VRF).or_default();
    for (id, ifindex, group) in [(21, A, vec![]), (22, B, vec![]), (23, 0, vec![21, 22])] {
        let gateway = [VIA_A, VIA_B].into_iter().find(|leg| leg.1 == ifindex);
        rib.process_fib_msg(FibMessage::NewNexthop(crate::fib::FibNexthop {
            id,
            ours: false,
            gateway: gateway.map(|leg| leg.0.unwrap().parse().unwrap()),
            ifindex: (ifindex != 0).then_some(ifindex),
            group,
        }))
        .await;
    }
    let object = |object, legs| Spec {
        object,
        ..via(legs)
    };
    let by = |protocol, legs| Spec {
        protocol,
        ..via(legs)
    };
    let routes = [
        ("10.0.1.0/24", via(&[VIA_A])),
        ("10.0.2.0/24", via(&[(None, A)])),
        ("10.0.3.0/24", by(RouteProtocol::Dhcp, &[VIA_A])),
        ("10.0.4.0/24", by(RouteProtocol::Kernel, &[(None, A)])),
        ("10.0.5.0/24", via(&[VIA_A, VIA_B])),
        ("10.0.6.0/24", via(&[VIA_A, (None, B)])),
        ("10.0.7.0/24", object(21, &[VIA_A])),
        ("10.0.8.0/24", object(23, &[VIA_A, VIA_B])),
        ("10.0.9.0/24", via(&[VIA_B])),
        ("10.0.10.0/24", via(&[])),
        (
            "10.0.11.0/24",
            Spec {
                dump: true,
                ..by(RouteProtocol::Zebra, &[VIA_A])
            },
        ),
    ];
    for (prefix, spec) in &routes {
        learn(&mut rib, route(prefix, RT_TABLE_MAIN, spec)).await;
    }
    assert_eq!(main_table(&rib), (1..=11).collect::<Vec<_>>());
    rib
}

async fn learn(rib: &mut Rib, route: FibRoute) {
    rib.process_fib_msg(FibMessage::NewRoute(route)).await;
}

async fn set_flags(rib: &mut Rib, index: u32, flags: LinkFlags) {
    rib.process_fib_msg(FibMessage::NewLink(link(index, flags)))
        .await;
}

/// The routes left of [`rib`]'s, by their third octet.
fn main_table(rib: &Rib) -> Vec<u8> {
    let mut left: Vec<u8> = rib
        .table
        .iter()
        .filter(|(prefix, entries)| prefix.addr().octets()[0] == 10 && !entries.is_empty())
        .map(|(prefix, _)| prefix.addr().octets()[2])
        .collect();
    left.sort();
    left
}

/// Set down: what has no leg left on another interface is gone, the group
/// of next-hop objects too once it is empty.
#[tokio::test]
async fn a_link_set_down_takes_the_routes_without_another_leg() {
    let mut rib = rib().await;
    set_flags(&mut rib, A, LinkFlags::empty()).await;
    assert_eq!(main_table(&rib), [5, 6, 8, 9, 10]);
    set_flags(&mut rib, B, LinkFlags::empty()).await;
    assert_eq!(main_table(&rib), [10]);
}

/// When only the carrier goes, the kernel keeps every route except those
/// through a next-hop object. A link that lost it first and is then set
/// down gives no `LinkDown`: it was down.
#[tokio::test]
async fn loss_of_carrier_takes_next_hop_objects_only() {
    let mut rib = rib().await;
    set_flags(&mut rib, A, LinkFlags::Up).await;
    while let Ok(msg) = rib.rx.try_recv() {
        rib.process_msg(msg, RT_TABLE_MAIN).await;
    }
    assert_eq!(main_table(&rib), [1, 2, 3, 4, 5, 6, 8, 9, 10, 11]);
    set_flags(&mut rib, A, LinkFlags::empty()).await;
    assert_eq!(main_table(&rib), [5, 6, 8, 9, 10]);
    // The group's other member goes with the carrier of its interface, the
    // first not having come back with its own.
    set_flags(&mut rib, A, up()).await;
    set_flags(&mut rib, B, LinkFlags::Up).await;
    assert_eq!(main_table(&rib), [5, 6, 9, 10]);
}

/// Deleted: a route with next hops of its own goes whole, a live leg or
/// not. A group of next-hop objects loses the member only.
#[tokio::test]
async fn a_deleted_link_takes_multipath_routes_too() {
    let mut rib = rib().await;
    rib.process_fib_msg(FibMessage::DelLink(link(A, LinkFlags::empty())))
        .await;
    assert_eq!(main_table(&rib), [8, 9, 10]);
}

/// What is connected through a deleted link goes with it, in either
/// family, when its addresses were gone before `LinkDown` was handled.
#[tokio::test]
async fn a_deleted_link_leaves_nothing_connected() {
    let mut rib = rib().await;
    rib.process_fib_msg(FibMessage::NewAddr(addr(A, "2001:db8:1::1/64")))
        .await;
    let pending = |rib: &mut Rib| std::iter::from_fn(|| rib.rx.try_recv().ok()).collect::<Vec<_>>();
    for msg in pending(&mut rib) {
        rib.process_msg(msg, RT_TABLE_MAIN).await;
    }
    let (v4, v6) = ("192.0.2.0/24", "2001:db8:1::/64");
    let held = |rib: &Rib| {
        (
            rib.table
                .get(&v4.parse().unwrap())
                .is_some_and(|e| !e.is_empty()),
            rib.table_v6
                .get(&v6.parse().unwrap())
                .is_some_and(|e| !e.is_empty()),
        )
    };
    assert_eq!(held(&rib), (true, true));
    for msg in [
        FibMessage::NewLink(link(A, LinkFlags::empty())),
        FibMessage::DelAddr(addr(A, "192.0.2.1/24")),
        FibMessage::DelAddr(addr(A, "2001:db8:1::1/64")),
        FibMessage::DelLink(link(A, LinkFlags::empty())),
    ] {
        rib.process_fib_msg(msg).await;
    }
    for msg in pending(&mut rib) {
        rib.process_msg(msg, RT_TABLE_MAIN).await;
    }
    assert_eq!(held(&rib), (false, false));
}

/// The last IPv4 address takes the routes along, except those through
/// next-hop objects. One of several does not.
#[tokio::test]
async fn the_last_address_takes_the_routes() {
    let mut rib = rib().await;
    rib.addr_add(addr(A, "203.0.113.1/24"), false);
    rib.process_fib_msg(FibMessage::DelAddr(addr(A, "203.0.113.1/24")))
        .await;
    assert_eq!(main_table(&rib), (1..=11).collect::<Vec<_>>());
    rib.process_fib_msg(FibMessage::DelAddr(addr(A, "192.0.2.1/24")))
        .await;
    assert_eq!(main_table(&rib), [5, 6, 7, 8, 9, 10]);
    // B is the last live leg of 5 and 6, A having no address.
    set_flags(&mut rib, B, LinkFlags::empty()).await;
    assert_eq!(main_table(&rib), [7, 8, 10]);
}

/// An address that is added again makes the legs on its interface good
/// again, and so does setting the interface up.
#[tokio::test]
async fn an_address_added_again_revives_the_legs() {
    for by_address in [true, false] {
        let mut rib = rib().await;
        rib.process_fib_msg(FibMessage::DelAddr(addr(A, "192.0.2.1/24")))
            .await;
        if by_address {
            rib.addr_add(addr(A, "192.0.2.1/24"), false);
        } else {
            set_flags(&mut rib, A, LinkFlags::empty()).await;
            set_flags(&mut rib, A, up()).await;
        }
        set_flags(&mut rib, B, LinkFlags::empty()).await;
        let left = main_table(&rib);
        assert!(left.contains(&5) && left.contains(&6), "{left:?}");
        assert!(!left.contains(&9), "{left:?}");
    }
}

/// The secondary addresses of a subnet go with the primary one, so that
/// deleting that one may leave the interface without any.
#[test]
fn a_primary_address_takes_its_secondaries_along() {
    let mut l = Link::from(link(A, up()));
    for (a, secondary) in [("192.0.2.1/24", false), ("192.0.2.5/24", true)] {
        let mut held = LinkAddr::from(addr(A, a));
        held.secondary = secondary;
        l.addr4.push(held);
    }
    let net = |a: &str| a.parse::<IpNet>().unwrap();
    assert!(takes_last_ipv4(&l, &net("192.0.2.1/24"), || false));
    assert!(!takes_last_ipv4(&l, &net("192.0.2.1/24"), || true));
    assert!(!takes_last_ipv4(&l, &net("192.0.2.5/24"), || false));
    // One of another subnet stays, one the kernel does not have never was.
    l.addr4.push(LinkAddr::from(addr(A, "198.51.100.1/24")));
    assert!(!takes_last_ipv4(&l, &net("192.0.2.1/24"), || false));
    l.addr4[2].fib = false;
    assert!(takes_last_ipv4(&l, &net("192.0.2.1/24"), || false));
    assert!(!takes_last_ipv4(&l, &net("198.51.100.1/24"), || false));
    assert!(!takes_last_ipv4(&l, &net("2001:db8::1/64"), || false));
}

/// Down and up again before `LinkDown` is handled, with a route added
/// again in between: that one is in the kernel, and stays.
#[tokio::test]
async fn a_route_added_again_survives_the_queued_link_down() {
    let mut rib = rib().await;
    set_flags(&mut rib, A, LinkFlags::empty()).await;
    set_flags(&mut rib, A, up()).await;
    learn(
        &mut rib,
        route("10.0.1.0/24", RT_TABLE_MAIN, &via(&[VIA_A])),
    )
    .await;
    while let Ok(msg) = rib.rx.try_recv() {
        rib.process_msg(msg, RT_TABLE_MAIN).await;
    }
    assert_eq!(main_table(&rib), [1, 5, 6, 8, 9, 10]);
}

/// A VRF's table, and one that is kept for `redistribute table`, lose
/// their routes as the main one does.
#[tokio::test]
async fn every_table_loses_its_routes() {
    let mut rib = rib().await;
    for table_id in [VRF, OTHER] {
        for (prefix, legs) in [
            ("10.0.1.0/24", &[VIA_A][..]),
            ("10.0.5.0/24", &[VIA_A, VIA_B]),
            ("10.0.9.0/24", &[VIA_B]),
        ] {
            learn(&mut rib, route(prefix, table_id, &via(legs))).await;
        }
    }
    let left = |rib: &Rib| {
        let octet = |p: &Ipv4Net| p.addr().octets()[2];
        let vrf: Vec<u8> = rib.vrf_tables[&VRF]
            .table
            .iter()
            .filter(|(_, entries)| !entries.is_empty())
            .map(|(p, _)| octet(&p))
            .collect();
        let other: Vec<u8> = rib
            .table_routes_v4
            .get(&OTHER)
            .map(|routes| routes.keys().map(octet).collect())
            .unwrap_or_default();
        (vrf, other)
    };
    assert_eq!(left(&rib), (vec![1, 5, 9], vec![1, 5, 9]));
    set_flags(&mut rib, A, LinkFlags::empty()).await;
    assert_eq!(left(&rib), (vec![5, 9], vec![5, 9]));
    set_flags(&mut rib, B, LinkFlags::empty()).await;
    assert_eq!(left(&rib), (vec![], vec![]));
}

/// What zebra-rs installs is not looked at here, whatever it leaves by.
#[test]
fn our_own_routes_have_no_kernel_links() {
    let mut entry = RibEntry::new(RibType::Static);
    entry.ifindex = A;
    assert_eq!(KernelLinks::of(&entry), None);
    entry.stale = true;
    assert!(KernelLinks::of(&entry).is_some());
}
