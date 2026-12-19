//! What NHT tells BGP once a BGP route is really installed: right after
//! `ipv4_route_add`, as `Message::Ipv4Add` recomputes it, and after the
//! deferred resolve. The outcome BGP's next-hop gate foresees from the
//! covering route.
use super::*;
use crate::rib::nexthop::NexthopMulti;
use crate::rib::nht::NexthopResolution;
use std::net::IpAddr;

/// Link 7, up: an attached next hop on it stays valid through the
/// deferred resolve (`ipv4_nexthop_sync`).
fn link_up(rib: &mut Rib) {
    rib.links.insert(
        7,
        Link {
            index: 7,
            name: "eth1".to_string(),
            mtu: 1500,
            original_mtu: 1500,
            metric: 1,
            flags: netlink_packet_route::link::LinkFlags::Up
                | netlink_packet_route::link::LinkFlags::LowerUp
                | netlink_packet_route::link::LinkFlags::Running,
            link_type: crate::rib::LinkType::Ethernet,
            label: false,
            mac: None,
            addr4: Vec::new(),
            addr6: Vec::new(),
            master: None,
            vni: None,
            vrf_table: None,
            bridge: false,
            has_port: false,
            vxlan_local: None,
            vxlan_metadata: None,
            parent: None,
            vlan_id: None,
            mtu_error: None,
        },
    );
}

/// A RIB with 10.1.1.0/30 connected on link 7.
fn new_rib() -> Rib {
    let mut rib = Rib::new(false).unwrap();
    link_up(&mut rib);
    connected(&mut rib, "10.1.1.0/30");
    rib
}

fn connected(rib: &mut Rib, prefix: &str) {
    let mut e = RibEntry::new(RibType::Connected);
    e.ifindex = 7;
    e.valid = true;
    e.selected = true;
    rib.table.insert(prefix.parse().unwrap(), vec![e]);
}

fn via(rtype: RibType, distance: u8, legs: &[&str], label: Option<u32>) -> RibEntry {
    let leg = |a: &&str| {
        let mut u = NexthopUni::new(a.parse().unwrap(), 0, vec![]);
        u.mpls = label.map(crate::rib::Label::Explicit).into_iter().collect();
        u
    };
    let mut e = RibEntry::new(rtype);
    e.distance = distance;
    e.nexthop = match legs {
        [one] => Nexthop::Uni(leg(one)),
        _ => Nexthop::Multi(NexthopMulti {
            nexthops: legs.iter().map(leg).collect(),
            ..Default::default()
        }),
    };
    e
}

fn bgp(legs: &[&str]) -> RibEntry {
    via(RibType::Bgp, 20, legs, None)
}

/// Add `entry` at `prefix` as `Message::Ipv4Add` does: NHT is told
/// right away, before the deferred resolve.
async fn add(rib: &mut Rib, prefix: &str, entry: RibEntry) {
    rib.ipv4_route_add(&prefix.parse().unwrap(), entry, RT_TABLE_MAIN)
        .await;
    rib.nht_recompute_and_notify();
}

/// The deferred resolve (`Message::Resolve`), then NHT once more.
async fn settle(rib: &mut Rib) {
    rib.ipv4_route_resolve().await;
    rib.nht_recompute_and_notify();
}

/// Add `entry` at `prefix` and let the deferred resolve run.
async fn install(rib: &mut Rib, prefix: &str, entry: RibEntry) {
    add(rib, prefix, entry).await;
    settle(rib).await;
}

fn track(rib: &mut Rib, nh: &str) -> IpAddr {
    let nh: IpAddr = nh.parse().unwrap();
    rib.nht.register("bgp".into(), 0, nh);
    rib.nht_recompute_and_notify();
    nh
}

/// The resolution BGP was last told for `nh`.
fn told(rib: &Rib, nh: IpAddr) -> NexthopResolution {
    rib.nht.entries[&(0, nh)].resolution.clone()
}

fn rows(rib: &Rib, prefix: &str) -> Vec<(RibType, bool)> {
    rib.table
        .get(&prefix.parse().unwrap())
        .map(|es| es.iter().map(|e| (e.rtype, e.is_valid())).collect())
        .unwrap_or_default()
}

/// A peer's own link address as a /32, next hop that address: more
/// specific than the connected route the next hop resolves through,
/// so BGP keeps it out. Installed, it leaves its next hop unresolved,
/// itself and every route through that next hop with it.
#[tokio::test]
async fn a_route_to_its_own_next_hop_on_a_link_strands_that_next_hop() {
    let mut rib = new_rib();
    let nh = track(&mut rib, "10.1.1.1");
    let before = told(&rib, nh);
    assert!(before.reachable);
    assert_eq!(
        before.covering.map(|c| (c.prefix, c.underlay)),
        Some(("10.1.1.0/30".parse().unwrap(), true))
    );
    install(&mut rib, "10.0.0.101/32", bgp(&["10.1.1.1"])).await;
    assert_eq!(rows(&rib, "10.0.0.101/32"), [(RibType::Bgp, true)]);

    install(&mut rib, "10.1.1.1/32", bgp(&["10.1.1.1"])).await;
    assert!(!told(&rib, nh).reachable);
    assert_eq!(rows(&rib, "10.1.1.1/32"), [(RibType::Bgp, false)]);
    assert_eq!(rows(&rib, "10.0.0.101/32"), [(RibType::Bgp, false)]);
}

/// One ECMP leg through the route's own prefix is enough: NHT reports
/// the next hop unreachable although the other leg is on a link.
#[tokio::test]
async fn a_self_leg_in_ecmp_takes_the_next_hop_away() {
    let mut rib = new_rib();
    install(&mut rib, "10.0.0.101/32", bgp(&["10.1.1.1"])).await;
    let nh = track(&mut rib, "10.0.0.101");
    assert!(told(&rib, nh).reachable);

    install(&mut rib, "10.0.0.101/32", bgp(&["10.1.1.1", "10.0.0.101"])).await;
    assert!(!told(&rib, nh).reachable);

    install(&mut rib, "10.0.0.101/32", bgp(&["10.1.1.1"])).await;
    assert!(told(&rib, nh).reachable);
}

/// `underlay` foretells the install at the next hop's own prefix: a
/// route of another protocol stays and keeps resolving it, also a
/// static one that resolves recursively; a labeled BGP route is
/// replaced and does not, nor does an invalid route next to it. A
/// floating static discard route stays (`kept`) but resolves nothing.
/// A discard route above an IGP route there leaves the installed route
/// the resolver, its gateway resolving through the IGP route.
#[tokio::test]
async fn the_cover_underlay_foretells_a_bgp_install_at_its_prefix() {
    let ospf = |nh: &str| via(RibType::Ospf, 110, &[nh], None);
    let labeled = via(RibType::Bgp, 20, &["10.1.1.1"], Some(16101));
    let discard = |nexthop: Nexthop, distance: u8| {
        let mut e = RibEntry::new(RibType::Static);
        e.distance = distance;
        e.nexthop = nexthop;
        e
    };
    let floating = |nexthop: Nexthop| discard(nexthop, 250);
    // As the kernel hands it over: on its interface, never resolved.
    let kernel = || {
        let mut e = via(RibType::Kernel, 0, &["10.1.1.1"], None);
        e.valid = true;
        if let Nexthop::Uni(uni) = &mut e.nexthop {
            uni.ifindex_origin = Some(7);
            uni.valid = true;
        }
        e
    };
    for (case, others, underlay, kept) in [
        ("ospf", vec![ospf("10.1.1.1")], true, true),
        (
            "recursive static",
            vec![via(RibType::Static, 1, &["10.2.2.2"], None)],
            true,
            true,
        ),
        ("labeled bgp", vec![labeled.clone()], false, false),
        (
            "invalid ospf, labeled bgp",
            vec![ospf("192.0.2.1"), labeled],
            false,
            false,
        ),
        (
            "floating static blackhole",
            vec![floating(Nexthop::blackhole(0)), bgp(&["10.1.1.1"])],
            false,
            true,
        ),
        (
            "floating static unreachable",
            vec![floating(Nexthop::unreachable(0)), bgp(&["10.1.1.1"])],
            false,
            true,
        ),
        (
            "static blackhole above ospf",
            vec![
                discard(Nexthop::blackhole(0), 100),
                ospf("10.1.1.1"),
                bgp(&["10.1.1.1"]),
            ],
            true,
            true,
        ),
        (
            "static unreachable above ospf",
            vec![
                discard(Nexthop::unreachable(0), 100),
                ospf("10.1.1.1"),
                bgp(&["10.1.1.1"]),
            ],
            true,
            true,
        ),
        (
            "ospf above a floating static blackhole",
            vec![
                floating(Nexthop::blackhole(0)),
                ospf("10.1.1.1"),
                bgp(&["10.1.1.1"]),
            ],
            true,
            true,
        ),
        ("kernel", vec![kernel(), bgp(&["10.1.1.1"])], true, true),
        (
            "kernel, floating static blackhole",
            vec![
                kernel(),
                floating(Nexthop::blackhole(0)),
                bgp(&["10.1.1.1"]),
            ],
            false,
            true,
        ),
    ] {
        let mut rib = new_rib();
        install(&mut rib, "10.2.2.0/24", ospf("10.1.1.1")).await;
        let kinds: Vec<_> = others.iter().map(|e| e.rtype).collect();
        for other in others {
            install(&mut rib, "10.0.0.101/32", other).await;
        }
        let nh = track(&mut rib, "10.0.0.101");
        let before = told(&rib, nh);
        assert!(before.reachable, "{case}");
        assert_eq!(
            before.covering.map(|c| c.underlay),
            Some(underlay),
            "{case}"
        );

        // The route itself is valid: what NHT answers comes from the
        // resolution, right after the add and after the deferred resolve.
        add(&mut rib, "10.0.0.101/32", bgp(&["10.0.0.101"])).await;
        assert!(
            rows(&rib, "10.0.0.101/32").contains(&(RibType::Bgp, true)),
            "{case}"
        );
        assert_eq!(told(&rib, nh).reachable, underlay, "{case}: added");
        settle(&mut rib).await;
        assert!(
            rows(&rib, "10.0.0.101/32").contains(&(RibType::Bgp, true)),
            "{case}"
        );
        assert_eq!(told(&rib, nh).reachable, underlay, "{case}: resolved");
        let rows = rows(&rib, "10.0.0.101/32");
        assert_eq!(
            kinds
                .iter()
                .any(|k| *k != RibType::Bgp && rows.contains(&(*k, true))),
            kept,
            "{case}"
        );
    }
}

/// A discard route ranked above the BGP route at the next hop's prefix
/// is what NHT picks before the install as well: the next hop is
/// unreachable, so the gate does not come into play.
#[tokio::test]
async fn a_discard_route_above_bgp_takes_the_next_hop_away_before_the_install() {
    let mut rib = new_rib();
    let mut discard = RibEntry::new(RibType::Static);
    discard.distance = 10;
    discard.nexthop = Nexthop::blackhole(0);
    install(&mut rib, "10.0.0.101/32", discard).await;
    install(
        &mut rib,
        "10.0.0.101/32",
        via(RibType::Ospf, 110, &["10.1.1.1"], None),
    )
    .await;
    install(&mut rib, "10.0.0.101/32", bgp(&["10.1.1.1"])).await;
    let nh = track(&mut rib, "10.0.0.101");
    assert!(!told(&rib, nh).reachable);
}

/// A BGP route more specific than the IGP route its next hop resolves
/// through, holding that next hop: installed, it is the next hop's
/// longest match and NHT reports the next hop unreachable. BGP foresees
/// this from a cover shorter than the path's prefix.
#[tokio::test]
async fn a_route_more_specific_than_an_igp_cover_strands_its_next_hop() {
    let mut rib = new_rib();
    install(
        &mut rib,
        "10.0.0.0/24",
        via(RibType::Ospf, 110, &["10.1.1.1"], None),
    )
    .await;
    let nh = track(&mut rib, "10.0.0.101");
    let before = told(&rib, nh);
    assert!(before.reachable);
    assert_eq!(
        before.covering.map(|c| (c.prefix, c.underlay)),
        Some(("10.0.0.0/24".parse().unwrap(), true))
    );
    add(&mut rib, "10.0.0.101/32", bgp(&["10.0.0.101"])).await;
    assert!(!told(&rib, nh).reachable, "added");
    settle(&mut rib).await;
    assert!(!told(&rib, nh).reachable, "resolved");
}

/// An ECMP route with one leg through its own prefix and one on a link,
/// next to an IGP route at that prefix: `underlay` holds and the next hop
/// stays reachable after the install.
#[tokio::test]
async fn an_ecmp_route_with_a_self_leg_over_an_igp_route_keeps_its_next_hop() {
    let mut rib = new_rib();
    install(
        &mut rib,
        "10.0.0.101/32",
        via(RibType::Ospf, 110, &["10.1.1.1"], None),
    )
    .await;
    let nh = track(&mut rib, "10.0.0.101");
    assert_eq!(told(&rib, nh).covering.map(|c| c.underlay), Some(true));
    add(&mut rib, "10.0.0.101/32", bgp(&["10.1.1.1", "10.0.0.101"])).await;
    assert!(told(&rib, nh).reachable, "added");
    settle(&mut rib).await;
    assert!(told(&rib, nh).reachable, "resolved");
}

/// IPv6: `underlay` foretells the install at the next hop's own prefix,
/// with the next hop resolved by a BGP route alone and with an OSPF
/// route there.
#[tokio::test]
async fn the_cover_underlay_foretells_an_ipv6_install() {
    let lo = "2001:db8::101/128";
    for (ospf, underlay) in [(false, false), (true, true)] {
        let mut rib = new_rib();
        let mut c = RibEntry::new(RibType::Connected);
        c.ifindex = 7;
        c.valid = true;
        c.selected = true;
        rib.table_v6
            .insert("2001:db8:1::/64".parse().unwrap(), vec![c]);
        let add6 = async |rib: &mut Rib, entry: RibEntry| {
            rib.ipv6_route_add(&lo.parse().unwrap(), entry, RT_TABLE_MAIN)
                .await;
            rib.nht_recompute_and_notify();
        };
        if ospf {
            add6(&mut rib, via(RibType::Ospf, 110, &["2001:db8:1::1"], None)).await;
        }
        add6(&mut rib, bgp(&["2001:db8:1::1"])).await;
        rib.ipv6_route_resolve().await;
        let nh = track(&mut rib, "2001:db8::101");
        let before = told(&rib, nh);
        assert!(before.reachable, "ospf {ospf}");
        assert_eq!(
            before.covering.map(|c| c.underlay),
            Some(underlay),
            "ospf {ospf}"
        );
        add6(&mut rib, bgp(&["2001:db8::101"])).await;
        assert_eq!(told(&rib, nh).reachable, underlay, "ospf {ospf}: added");
        rib.ipv6_route_resolve().await;
        rib.nht_recompute_and_notify();
        assert_eq!(told(&rib, nh).reachable, underlay, "ospf {ospf}: resolved");
    }
}
