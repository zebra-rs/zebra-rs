//! IPv4 routes with a device and no gateway (link scope): typed by the
//! protocol number of the program that added them, and resolving next hops
//! as a connected route does.
use super::*;
use crate::fib::fpm::RouteOp;
use crate::fib::netlink::route_from_msg_with;
use crate::rib::RibSubType;
use netlink_packet_route::AddressFamily;
use netlink_packet_route::route::{
    RouteAddress, RouteAttribute, RouteMessage, RouteProtocol, RouteScope, RouteType,
};

/// `ip route add <prefix> dev <ifindex> proto <protocol> metric <metric>`,
/// as the kernel reports it.
fn dev_route(prefix: &str, ifindex: u32, protocol: RouteProtocol, metric: u32) -> RouteMessage {
    let prefix: IpNet = prefix.parse().unwrap();
    let mut msg = RouteMessage::default();
    let (family, scope, dst) = match prefix {
        IpNet::V4(p) => (
            AddressFamily::Inet,
            RouteScope::Link,
            RouteAddress::Inet(p.addr()),
        ),
        // IPv6 has no scope: every route is reported as universe.
        IpNet::V6(p) => (
            AddressFamily::Inet6,
            RouteScope::Universe,
            RouteAddress::Inet6(p.addr()),
        ),
    };
    msg.header.address_family = family;
    msg.header.scope = scope;
    msg.header.destination_prefix_length = prefix.prefix_len();
    msg.header.protocol = protocol;
    msg.header.kind = RouteType::Unicast;
    msg.attributes.extend([
        RouteAttribute::Table(RT_TABLE_MAIN),
        RouteAttribute::Destination(dst),
        RouteAttribute::Priority(metric),
        RouteAttribute::Oif(ifindex),
    ]);
    msg
}

fn decode(msg: RouteMessage, dump: bool) -> crate::fib::FibRoute {
    route_from_msg_with(msg, &BTreeMap::new(), dump).expect("a route")
}

fn rows(rib: &Rib, prefix: &str) -> Vec<(RibType, Option<u32>, bool)> {
    rib.table
        .get(&prefix.parse::<Ipv4Net>().unwrap())
        .map(|entries| {
            entries
                .iter()
                .map(|e| (e.rtype, e.on_link(), e.is_selected()))
                .collect()
        })
        .unwrap_or_default()
}

fn connected(ifindex: u32) -> RibEntry {
    let mut entry = RibEntry::new(RibType::Connected);
    entry.ifindex = ifindex;
    entry.set_valid(true);
    entry
}

/// Only the prefix route the kernel adds with an address is connected.
/// Another program's has the type of its protocol number, found at startup
/// or later, and names the link its destinations are on.
#[test]
fn a_route_out_of_an_interface_has_the_type_of_its_protocol() {
    for dump in [true, false] {
        for (protocol, rtype) in [
            (RouteProtocol::Kernel, RibType::Connected),
            (RouteProtocol::Boot, RibType::Kernel),
            (RouteProtocol::Static, RibType::Kernel),
            (RouteProtocol::Other(200), RibType::Kernel),
            (RouteProtocol::Dhcp, RibType::Dhcp),
        ] {
            let entry = decode(dev_route("10.244.0.12/32", 3, protocol, 0), dump).entry;
            assert_eq!(entry.rtype, rtype, "{protocol:?}");
            assert_eq!(entry.rsubtype, RibSubType::Default, "{protocol:?}");
            assert_eq!(entry.on_link(), Some(3), "{protocol:?}");
        }
        // BGP's stays marked, so that no protocol redistributes it.
        let bgp = decode(dev_route("10.244.0.12/32", 3, RouteProtocol::Bgp, 0), dump);
        assert_eq!(bgp.entry.rtype, RibType::Kernel);
        assert_eq!(bgp.entry.rsubtype, RibSubType::KernelBgp);

        // With a gateway a route is on no link of its own.
        let mut via = dev_route("10.244.0.12/32", 3, RouteProtocol::Boot, 0);
        via.header.scope = RouteScope::Universe;
        via.attributes
            .push(RouteAttribute::Gateway(RouteAddress::Inet(
                "192.0.2.1".parse().unwrap(),
            )));
        assert_eq!(decode(via, dump).entry.on_link(), None);

        // IPv6 is as it was.
        let v6 = decode(
            dev_route("2001:db8:9::1/128", 3, RouteProtocol::Boot, 1024),
            dump,
        );
        assert_eq!(v6.entry.rtype, RibType::Kernel);
        assert_eq!(v6.entry.on_link(), None);
    }
    // An earlier run's leftover is its owner's, and leaves the kernel with
    // it: nothing resolves through it.
    let leftover = decode(
        dev_route("10.244.0.12/32", 3, RouteProtocol::Zebra, 0),
        true,
    )
    .entry;
    assert_eq!((leftover.rtype, leftover.stale), (RibType::Static, true));
    assert_eq!(leftover.on_link(), None);
}

/// The type is not what makes such a route resolve a next hop: a static
/// route, or a BGP one, through a host route of a container network or of a
/// DHCP client to its gateway keeps working.
#[tokio::test]
async fn it_resolves_next_hops_as_a_connected_route_does() {
    use crate::rib::resolve::{Resolve, ResolveOpt, rib_on_link, rib_resolve};
    for protocol in [
        RouteProtocol::Kernel,
        RouteProtocol::Boot,
        RouteProtocol::Dhcp,
    ] {
        let mut rib = Rib::new(false).unwrap();
        let route = || decode(dev_route("10.244.0.12/32", 3, protocol, 100), false);
        let host: Ipv4Addr = "10.244.0.12".parse().unwrap();
        rib.process_fib_msg(FibMessage::NewRoute(route())).await;

        let opt = ResolveOpt::default();
        assert!(
            matches!(rib_resolve(&rib.table, host, &opt), Resolve::Onlink(3)),
            "{protocol:?}"
        );
        assert!(rib_on_link(&rib.table, host, 3), "{protocol:?}");
        assert!(!rib_on_link(&rib.table, host, 4), "{protocol:?}");

        let nht = crate::rib::nht::resolve_v4(&rib.table, host);
        assert!(nht.reachable, "{protocol:?}");
        assert_eq!(nht.nexthops.len(), 1, "{protocol:?}");
        assert_eq!(nht.nexthops[0].ifindex, 3, "{protocol:?}");
        assert_eq!(nht.nexthops[0].addr, IpAddr::V4(host), "{protocol:?}");

        rib.process_fib_msg(FibMessage::DelRoute(route())).await;
        assert!(
            matches!(rib_resolve(&rib.table, host, &opt), Resolve::NotFound),
            "{protocol:?}"
        );
        assert!(!crate::rib::nht::resolve_v4(&rib.table, host).reachable);
    }
}

/// The subnet of an interface is the interface's, whatever routes to it a
/// program adds next to the kernel's, and stays when those go. Deleting one
/// took the connected route along.
#[tokio::test]
async fn the_subnet_of_an_interface_stays_connected() {
    let subnet = "10.0.0.0/24";
    for (metric, append) in [(0, true), (50, false)] {
        // The kernel's own report and the address each bring the
        // connected route; there is one.
        let mut rib = Rib::new(false).unwrap();
        rib.ipv4_route_add(&subnet.parse().unwrap(), connected(2), RT_TABLE_MAIN)
            .await;
        let kernel = decode(dev_route(subnet, 2, RouteProtocol::Kernel, 0), false);
        rib.process_fib_msg(FibMessage::NewRoute(kernel)).await;
        assert_eq!(rows(&rib, subnet), [(RibType::Connected, Some(2), true)]);

        let mut route = decode(dev_route(subnet, 2, RouteProtocol::Boot, metric), false);
        route.entry.kernel_append = append;
        rib.process_fib_msg(FibMessage::NewRoute(route)).await;
        assert_eq!(
            rows(&rib, subnet),
            [
                (RibType::Connected, Some(2), true),
                (RibType::Kernel, Some(2), false)
            ],
            "metric {metric}"
        );
        let gone = decode(dev_route(subnet, 2, RouteProtocol::Boot, metric), false);
        rib.process_fib_msg(FibMessage::DelRoute(gone)).await;
        assert_eq!(
            rows(&rib, subnet),
            [(RibType::Connected, Some(2), true)],
            "metric {metric}"
        );
    }
}

/// Two such routes for one prefix at one priority sit side by side. The
/// interface says which of them a deletion is about.
#[tokio::test]
async fn a_deletion_names_the_route_by_its_interface() {
    let host = "10.8.0.1/32";
    let route = |ifindex, append| {
        let mut route = decode(dev_route(host, ifindex, RouteProtocol::Boot, 0), false);
        route.entry.kernel_append = append;
        route
    };
    let mut rib = Rib::new(false).unwrap();
    rib.process_fib_msg(FibMessage::NewRoute(route(3, false)))
        .await;
    rib.process_fib_msg(FibMessage::NewRoute(route(4, true)))
        .await;
    rib.process_fib_msg(FibMessage::DelRoute(route(4, false)))
        .await;
    assert_eq!(rows(&rib, host), [(RibType::Kernel, Some(3), true)]);
}

/// SONiC's forwarding plane needs these routes to deliver to the hosts on
/// the link, and got them while they were typed connected.
#[tokio::test]
async fn it_goes_to_the_fpm_like_a_connected_route() {
    let rib = Rib::new(false).unwrap();
    let encoded = |protocol| {
        let route = decode(dev_route("10.244.0.12/32", 3, protocol, 0), false);
        rib.fib_handle
            .fpm_prepare(RouteOp::Add, route.prefix, &route.entry, RT_TABLE_MAIN)
    };
    let connected = encoded(RouteProtocol::Kernel).expect("connected");
    assert_eq!(encoded(RouteProtocol::Boot), Some(connected.clone()));
    assert_eq!(encoded(RouteProtocol::Dhcp), Some(connected));

    // One with a gateway stays out.
    let mut via = dev_route("10.244.0.12/32", 3, RouteProtocol::Boot, 0);
    via.header.scope = RouteScope::Universe;
    via.attributes
        .push(RouteAttribute::Gateway(RouteAddress::Inet(
            "192.0.2.1".parse().unwrap(),
        )));
    let via = decode(via, false);
    assert!(
        rib.fib_handle
            .fpm_prepare(RouteOp::Add, via.prefix, &via.entry, RT_TABLE_MAIN)
            .is_none()
    );
}
