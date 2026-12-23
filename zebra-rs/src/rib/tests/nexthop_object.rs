//! What becomes of a learned route when a next-hop object goes that it, or
//! its group, has. `kernel_exchange.rs` holds the RIB next to a real
//! kernel (`the_rib_follows_the_kernel_as_links_go`).
use super::*;
use crate::fib::FibMessage;
use crate::rib::api::RibRx;
use crate::rib::client::ProtoId;
use crate::rib::nexthop::{NexthopMulti, NexthopUni};
use crate::rib::{RedistAfi, RibType, RouteBatch};
use ipnet::Ipv4Net;

fn object(id: u32, via: Option<(&str, u32)>, group: &[u32]) -> FibNexthop {
    FibNexthop {
        id,
        ours: false,
        gateway: via.map(|(gateway, _)| gateway.parse().unwrap()),
        ifindex: via.map(|(_, ifindex)| ifindex),
        group: group.to_vec(),
    }
}

fn uni(gateway: &str, ifindex: u32) -> NexthopUni {
    NexthopUni {
        addr: gateway.parse().unwrap(),
        ifindex_origin: Some(ifindex),
        ..Default::default()
    }
}

/// A route through object `id`, with those legs.
fn through(id: u32, legs: &[NexthopUni], bare_links: &[u32]) -> RibEntry {
    let mut entry = RibEntry::new(RibType::Kernel);
    entry.set_valid(true);
    entry.kernel_object = id;
    match (legs, bare_links) {
        ([leg], []) => {
            entry.ifindex = leg.ifindex_origin.unwrap();
            entry.nexthop = Nexthop::Uni(leg.clone());
        }
        _ => {
            entry.nexthop = Nexthop::Multi(NexthopMulti {
                nexthops: legs.to_vec(),
                bare_links: bare_links.to_vec(),
                ..Default::default()
            });
        }
    }
    entry
}

/// Objects 11 and 12, and group 13 of both.
fn objects() -> BTreeMap<u32, FibNexthop> {
    [
        object(11, Some(("192.0.2.2", 3)), &[]),
        object(12, Some(("198.51.100.2", 4)), &[]),
        object(13, None, &[11, 12]),
        object(14, None, &[11]),
    ]
    .into_iter()
    .map(|object| (object.id, object))
    .collect()
}

/// A member takes the groups it was the last of along, and leaves the
/// others.
#[test]
fn a_group_goes_with_its_last_member() {
    let mut held = objects();
    let gone = take_out(&mut held, &[11]);
    assert_eq!(gone.objects, BTreeSet::from([11, 14]));
    assert_eq!(gone.members.keys().copied().collect::<Vec<_>>(), [13]);
    assert_eq!(gone.members[&13][0].id, 11);
    assert_eq!(held[&13].group, [12]);

    let gone = take_out(&mut held, &[12]);
    assert_eq!(gone.objects, BTreeSet::from([12, 13]));
    assert!(gone.members.is_empty());
    assert!(held.is_empty());

    // Both at once: the group is gone, and lost no single one.
    let gone = take_out(&mut objects(), &[11, 12]);
    assert_eq!(gone.objects, BTreeSet::from([11, 12, 13, 14]));
    assert!(gone.members.is_empty());

    // One nobody told of.
    let mut held = objects();
    assert_eq!(take_out(&mut held, &[99]), Gone::default());
    assert_eq!(held, objects());
}

/// A route is left with the legs its group is left with, and is no
/// multipath route with one.
#[test]
fn a_route_loses_the_leg_of_a_member() {
    let (a, b, c) = (
        uni("192.0.2.2", 3),
        uni("198.51.100.2", 4),
        uni("192.0.2.2", 5),
    );
    let member = object(11, Some(("192.0.2.2", 3)), &[]);
    let mut entry = through(13, &[c.clone(), a.clone(), b.clone()], &[]);
    assert!(drop_leg(&mut entry, &member));
    let Nexthop::Multi(multi) = &entry.nexthop else {
        panic!("{:?}", entry.nexthop);
    };
    assert_eq!(multi.nexthops, [c, b.clone()]);
    assert!(!drop_leg(&mut entry, &member), "once");

    let mut entry = through(13, &[a.clone(), b.clone()], &[]);
    assert!(drop_leg(&mut entry, &member));
    assert_eq!(entry.nexthop, Nexthop::Uni(b));
    assert_eq!(entry.ifindex, 4);

    // A leg without a gateway: the interface alone tells it.
    let mut entry = through(13, &[a], &[4]);
    assert!(drop_leg(&mut entry, &member));
    assert_eq!((entry.nexthop, entry.ifindex), (Nexthop::default(), 4));
}

/// The routes through an object go when it is deleted, of either family;
/// those through others and through none stay. The group's keep its other
/// member.
#[tokio::test]
async fn routes_go_with_their_object() {
    let mut rib = Rib::new(false).unwrap();
    for object in objects().into_values() {
        rib.process_fib_msg(FibMessage::NewNexthop(object)).await;
    }
    let (a, b) = (uni("192.0.2.2", 3), uni("198.51.100.2", 4));
    let routes = [
        ("10.0.1.0/24", through(11, std::slice::from_ref(&a), &[])),
        ("10.0.2.0/24", through(12, std::slice::from_ref(&b), &[])),
        ("10.0.3.0/24", through(13, &[a.clone(), b.clone()], &[])),
        ("10.0.4.0/24", through(14, std::slice::from_ref(&a), &[])),
        ("10.0.5.0/24", through(0, std::slice::from_ref(&a), &[])),
    ];
    for (prefix, entry) in routes {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        rib.ipv4_route_add(&prefix, entry, RT_TABLE_MAIN).await;
    }
    let v6: Ipv6Net = "2001:db8:1::/64".parse().unwrap();
    let mut entry = through(11, std::slice::from_ref(&a), &[]);
    entry.metric = 1024;
    rib.ipv6_route_add(&v6, entry, RT_TABLE_MAIN).await;

    let nexthops = |rib: &Rib| -> Vec<(u8, Nexthop)> {
        let held = rib.table.iter().flat_map(|(prefix, entries)| {
            entries
                .iter()
                .map(move |e| (prefix.addr().octets()[2], e.nexthop.clone()))
        });
        held.collect()
    };
    let multi = Nexthop::Multi(NexthopMulti {
        nexthops: vec![a.clone(), b.clone()],
        ..Default::default()
    });
    assert_eq!(nexthops(&rib)[2], (3, multi));

    rib.process_fib_msg(FibMessage::DelNexthop(11)).await;
    let left = [
        (2, Nexthop::Uni(b.clone())),
        (3, Nexthop::Uni(b)),
        (5, Nexthop::Uni(a.clone())),
    ];
    assert_eq!(nexthops(&rib), left);
    assert!(rib.table_v6.get(&v6).is_none_or(|e| e.is_empty()));

    // The kernel's own word on the group, after ours, changes nothing.
    rib.process_fib_msg(FibMessage::NewNexthop(object(13, None, &[12])))
        .await;
    assert_eq!(nexthops(&rib), left);
    rib.process_fib_msg(FibMessage::DelNexthop(12)).await;
    assert_eq!(nexthops(&rib), [(5, Nexthop::Uni(a))]);
    assert!(rib.kernel_nexthops.is_empty());
}

/// Our own objects come and go with BGP's routes: they are not kept, so
/// that their going looks through no table. An earlier run's are.
#[tokio::test]
async fn our_own_objects_are_not_kept() {
    let mut rib = Rib::new(false).unwrap();
    let ours = |id| FibNexthop {
        ours: true,
        ..object(id, Some(("192.0.2.2", 3)), &[])
    };
    rib.process_fib_msg(FibMessage::NewNexthop(ours(11))).await;
    assert!(rib.kernel_nexthops.is_empty());
    rib.process_fib_msg(FibMessage::KernelNexthop(ours(12)))
        .await;
    assert_eq!(
        rib.kernel_nexthops.keys().copied().collect::<Vec<_>>(),
        [12]
    );

    // One a route names that nobody told of is kept as the route has it.
    rib.nexthop_object_named(&through(20, &[uni("192.0.2.2", 3)], &[]));
    assert_eq!(rib.kernel_nexthops[&20].ifindex, Some(3));
    rib.nexthop_object_named(&through(0, &[uni("192.0.2.2", 3)], &[]));
    assert!(!rib.kernel_nexthops.contains_key(&0));
}

/// A route that loses a leg is still there: who redistributes it hears of
/// its new form, never of a withdrawal, and of nothing when what it is told
/// of, the first of the legs, is the same. One that goes with its object is
/// withdrawn.
#[tokio::test]
async fn a_lost_leg_withdraws_nothing() {
    let mut rib = Rib::new(false).unwrap();
    for object in objects().into_values() {
        rib.process_fib_msg(FibMessage::NewNexthop(object)).await;
    }
    let (a, b) = (uni("192.0.2.2", 3), uni("198.51.100.2", 4));
    let c = uni("203.0.113.2", 5);
    for (prefix, legs) in [("10.0.1.0/24", [&a, &b, &c]), ("10.0.2.0/24", [&b, &a, &c])] {
        let prefix: Ipv4Net = prefix.parse().unwrap();
        let entry = through(13, &legs.map(Clone::clone), &[]);
        rib.ipv4_route_add(&prefix, entry, RT_TABLE_MAIN).await;
    }
    // As the sync selects them, which no kernel is here for.
    for (_, entries) in rib.table.iter_mut() {
        entries.iter_mut().for_each(|entry| entry.selected = true);
    }
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    rib.client_registry
        .register_with_id(ProtoId::from_raw(0), "bgp", tx, 0, false);
    let row = ((RedistAfi::Ipv4, RibType::Kernel), BTreeSet::new());
    rib.redist_filters
        .insert("bgp".to_string(), [row].into_iter().collect());
    let mut heard = || {
        let mut heard = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            let (add, routes) = match msg {
                RibRx::RouteAdd { routes, .. } => (true, routes),
                RibRx::RouteDel { routes, .. } => (false, routes),
                _ => continue,
            };
            let RouteBatch::V4(routes) = routes else {
                panic!("an IPv6 route");
            };
            heard.extend(
                routes
                    .into_iter()
                    .map(|r| (add, r.prefix.to_string(), r.nexthop.to_string())),
            );
        }
        heard.sort();
        heard
    };

    rib.process_fib_msg(FibMessage::DelNexthop(11)).await;
    let changed = (true, "10.0.1.0/24".into(), "198.51.100.2".into());
    assert_eq!(heard(), [changed]);

    rib.process_fib_msg(FibMessage::DelNexthop(12)).await;
    let gone = heard();
    assert_eq!(gone.len(), 2, "{gone:?}");
    assert!(gone.iter().all(|(add, ..)| !add), "{gone:?}");
}
