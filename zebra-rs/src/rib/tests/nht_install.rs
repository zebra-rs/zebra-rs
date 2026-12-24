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
pub(crate) fn new_rib() -> Rib {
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

pub(crate) fn via(rtype: RibType, distance: u8, legs: &[&str], label: Option<u32>) -> RibEntry {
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
pub(crate) async fn add(rib: &mut Rib, prefix: &str, entry: RibEntry) {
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

pub(crate) fn rows(rib: &Rib, prefix: &str) -> Vec<(RibType, bool)> {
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

/// The RIB of [`new_rib`] with a second link: eth2 (ifindex 8) on
/// 10.1.2.0/30, next to eth1 (ifindex 7) on 10.1.1.0/30.
pub(crate) fn two_links() -> Rib {
    let mut rib = new_rib();
    let mut eth2 = rib.links[&7].clone();
    eth2.index = 8;
    eth2.name = "eth2".to_string();
    rib.links.insert(8, eth2);
    let mut c = RibEntry::new(RibType::Connected);
    c.ifindex = 8;
    c.valid = true;
    c.selected = true;
    rib.table.insert("10.1.2.0/30".parse().unwrap(), vec![c]);
    rib
}

/// An OSPF route through `nh` at `cost`.
pub(crate) fn ospf(nh: &str, cost: u32) -> RibEntry {
    let mut e = via(RibType::Ospf, 110, &[nh], None);
    if let Nexthop::Uni(u) = &mut e.nexthop {
        u.metric = cost;
    }
    e
}

/// The BGP route's next hops as the RIB keeps them: forwarding address,
/// interface, and the gateway BGP named when it was attached.
pub(crate) fn bgp_legs(rib: &Rib, prefix: &str) -> Vec<(IpAddr, Option<u32>, Option<IpAddr>)> {
    let es = rib.table.get(&prefix.parse().unwrap()).unwrap();
    let e = es.iter().find(|e| e.rtype == RibType::Bgp).unwrap();
    let leg = |u: &NexthopUni| (u.addr, u.ifindex(), u.addr_origin);
    match &e.nexthop {
        Nexthop::Uni(u) => vec![leg(u)],
        Nexthop::Multi(m) => m.nexthops.iter().map(leg).collect(),
        other => panic!("{prefix}: {other:?}"),
    }
}

/// A static route to `gw` as the config makes it, resolved through NHT.
pub(crate) fn recursive(distance: u8, gw: &str) -> RibEntry {
    let mut e = via(RibType::Static, distance, &[gw], None);
    if let Nexthop::Uni(u) = &mut e.nexthop {
        u.addr_origin = Some(u.addr);
    }
    e
}

/// The IGP egress BGP was last told for the covering prefix of `nh`.
fn told_igp(rib: &Rib, nh: IpAddr) -> Option<(IpAddr, u32)> {
    told(rib, nh).covering.unwrap().igp
}

/// The peer's loopback by OSPF and by BGP with that loopback as next hop.
/// The BGP route is what the next hop resolves through; an OSPF move is
/// still told, and the route sent again takes the new egress.
#[tokio::test]
async fn a_bgp_route_to_its_own_next_hop_is_attached_by_the_igp_route_under_it() {
    let a = |s: &str| s.parse::<IpAddr>().unwrap();
    for (prefix, legs) in [
        ("10.0.0.101/32", &["10.0.0.101"][..]),
        // An ECMP route, and a shorter prefix that holds its next hop.
        ("10.0.0.101/32", &["10.0.0.101", "10.1.2.1"]),
        ("10.0.0.0/24", &["10.0.0.101"]),
    ] {
        let mut rib = two_links();
        install(&mut rib, prefix, ospf("10.1.1.1", 20)).await;
        let nh = track(&mut rib, "10.0.0.101");
        install(&mut rib, prefix, bgp(legs)).await;
        let own = |rib: &Rib| bgp_legs(rib, prefix)[0];
        assert_eq!(own(&rib), (a("10.1.1.1"), Some(7), Some(nh)), "{prefix}");

        // Told right after the OSPF route is in, not by a later resolve.
        let before = told(&rib, nh);
        add(&mut rib, prefix, ospf("10.1.2.1", 30)).await;
        assert_eq!(told_igp(&rib, nh), Some((a("10.1.2.1"), 8)), "{prefix}");
        let after = told(&rib, nh);
        assert_eq!(
            (&before.nexthops, before.metric),
            (&after.nexthops, after.metric),
            "{prefix}: the resolution is the BGP route throughout"
        );
        add(&mut rib, prefix, bgp(legs)).await;
        assert_eq!(own(&rib), (a("10.1.2.1"), Some(8), Some(nh)), "{prefix}");
    }
}

/// Only an IGP route gives the egress, and only as the one NHT would pick
/// there without BGP (`nht_order`: a kernel route last, whatever its
/// distance). A static route may have been resolved through BGP, and a
/// kernel route may be a shadow of what BGP installed.
#[tokio::test]
async fn only_an_igp_route_under_bgp_gives_the_egress() {
    let a = |s: &str| s.parse::<IpAddr>().unwrap();
    let kernel = via(RibType::Kernel, 0, &["10.1.2.1"], None);
    for (others, igp) in [
        (vec![], None),
        (vec![kernel.clone()], None),
        (vec![recursive(250, "10.1.2.1")], None),
        (vec![recursive(90, "10.1.2.1"), ospf("10.1.1.1", 20)], None),
        (
            vec![recursive(250, "10.1.2.1"), ospf("10.1.1.1", 20)],
            Some((a("10.1.1.1"), 7)),
        ),
        (vec![kernel, ospf("10.1.1.1", 20)], Some((a("10.1.1.1"), 7))),
    ] {
        let mut rib = two_links();
        install(&mut rib, "10.0.0.101/32", bgp(&["10.1.1.1"])).await;
        let nh = track(&mut rib, "10.0.0.101");
        let names: Vec<_> = others.iter().map(|e| (e.rtype, e.distance)).collect();
        for e in others {
            install(&mut rib, "10.0.0.101/32", e).await;
        }
        assert_eq!(told_igp(&rib, nh), igp, "{names:?}");
    }
}

/// The egress is the first path of the IGP route that is up, and the one
/// for its own prefix only.
#[test]
fn the_igp_egress_is_the_first_live_path_for_the_covering_prefix() {
    for (addr, gw, prefix) in [
        ("10.0.0.101", ["10.1.1.1", "10.1.2.1"], "10.0.0.101/32"),
        ("2001:db8::3", ["fe80::1", "fe80::2"], "2001:db8::3/128"),
    ] {
        let prefix: ipnet::IpNet = prefix.parse().unwrap();
        for live in [[true, true], [false, true], [false, false]] {
            let mut e = via(RibType::Ospf, 110, &gw, None);
            e.valid = true;
            if let Nexthop::Multi(m) = &mut e.nexthop {
                for (k, u) in m.nexthops.iter_mut().enumerate() {
                    u.ifindex_origin = Some(7 + k as u32);
                    u.valid = live[k];
                }
            }
            let nh: IpAddr = addr.parse().unwrap();
            let covering = match (nh, prefix) {
                (IpAddr::V4(a), ipnet::IpNet::V4(p)) => {
                    let mut t = prefix_trie::PrefixMap::new();
                    t.insert(p, vec![e]);
                    crate::rib::nht::resolve_v4(&t, a).covering
                }
                (IpAddr::V6(a), ipnet::IpNet::V6(p)) => {
                    let mut t = prefix_trie::PrefixMap::new();
                    t.insert(p, vec![e]);
                    crate::rib::nht::resolve_v6(&t, a).covering
                }
                _ => unreachable!(),
            }
            .unwrap();
            let want = live
                .iter()
                .position(|l| *l)
                .map(|k| (gw[k].parse().unwrap(), 7 + k as u32));
            assert_eq!(covering.igp_for(prefix), want, "{addr} {live:?}");
            assert_eq!(covering.igp_for("10.99.0.0/24".parse().unwrap()), None);
        }
    }
}

/// A `Protect` route of IS-IS: `shortest` over eth1 (7) and `repair` over
/// eth2 (8), in the slots `promoted` puts them in.
fn protect(shortest: NexthopUni, repair: NexthopUni, promoted: bool) -> RibEntry {
    use crate::rib::nexthop::{NexthopMember, NexthopProtect};
    let on = |mut u: NexthopUni, ifindex| {
        u.ifindex_origin = Some(ifindex);
        NexthopMember::Uni(u)
    };
    let (shortest, repair) = (on(shortest, 7), on(repair, 8));
    let (primary, backup) = if promoted {
        (repair, shortest)
    } else {
        (shortest, repair)
    };
    let mut e = RibEntry::new(RibType::Isis);
    e.distance = 115;
    e.valid = true;
    e.nexthop = Nexthop::Protect(NexthopProtect {
        primary,
        backup,
        gid: 0,
        promoted,
    });
    e
}

/// While a repair is promoted, who carries its labels is told the repair
/// and who does not is attached to the shortest path, also when the next
/// hop gets to the protected route through another one.
#[test]
fn a_promoted_repair_is_told_with_its_labels_and_not_attached_to() {
    use crate::rib::Label;
    use crate::rib::nht::{attached, resolve_v4};
    let a = |s: &str| s.parse::<IpAddr>().unwrap();
    let uni = |gw: &str, labels: &[u32]| {
        let labels = labels.iter().copied().map(Label::Explicit).collect();
        NexthopUni::new(a(gw), 20, labels)
    };
    for promoted in [false, true] {
        let mut t = prefix_trie::PrefixMap::new();
        let isis = protect(
            uni("10.1.1.1", &[16101]),
            uni("10.1.2.1", &[16500, 15003]),
            promoted,
        );
        t.insert("10.0.0.101/32".parse().unwrap(), vec![isis]);
        let mut over = via(RibType::Static, 1, &["10.0.0.101"], None);
        over.valid = true;
        t.insert("10.5.0.0/16".parse().unwrap(), vec![over]);
        for nh in ["10.0.0.101", "10.5.0.1"] {
            let r = resolve_v4(&t, nh.parse().unwrap());
            let told: Vec<_> = r.nexthops.iter().map(|e| (e.addr, &e.labels[..])).collect();
            let want = if promoted {
                (a("10.1.2.1"), &[16500, 15003][..])
            } else {
                (a("10.1.1.1"), &[16101][..])
            };
            assert_eq!(told, [want], "{nh}, promoted {promoted}");
            assert_eq!(r.shortest.is_some(), promoted, "{nh}");
            assert_eq!(attached(a(nh), &r), Some((a("10.1.1.1"), 7)), "{nh}");
        }
    }
}

/// The same with an SRv6 repair. A plain next hop cannot carry its
/// segments, and the shortest path needs none.
#[test]
fn a_promoted_srv6_repair_leaves_the_shortest_path_to_attach_to() {
    use crate::rib::nht::{attached, resolve_v6};
    let nh: IpAddr = "2001:db8::3".parse().unwrap();
    let uni = |gw: &str| NexthopUni::new(gw.parse().unwrap(), 20, vec![]);
    for promoted in [false, true] {
        let mut repair = uni("fe80::2");
        repair.segs = vec!["fcbb:bbbb:5::".parse().unwrap()];
        let mut t = prefix_trie::PrefixMap::new();
        t.insert(
            "2001:db8::3/128".parse().unwrap(),
            vec![protect(uni("fe80::1"), repair, promoted)],
        );
        let r = resolve_v6(&t, "2001:db8::3".parse().unwrap());
        assert_eq!(!r.nexthops[0].segs.is_empty(), promoted);
        assert_eq!(attached(nh, &r), Some(("fe80::1".parse().unwrap(), 7)));
    }
}

/// The interface of the nexthop group the BGP route at `prefix` of
/// `table_id` uses.
fn group_link(rib: &Rib, table_id: u32, prefix: &str) -> Option<u32> {
    use crate::rib::nexthop::Group;
    let (v4, v6) = match rib.vrf_tables.get(&table_id) {
        Some(vrf) => (&vrf.table, &vrf.table_v6),
        None => (&rib.table, &rib.table_v6),
    };
    let entries = match prefix.parse().unwrap() {
        ipnet::IpNet::V4(p) => v4.get(&p),
        ipnet::IpNet::V6(p) => v6.get(&p),
    };
    let e = entries.unwrap().iter().find(|e| e.rtype == RibType::Bgp)?;
    let Nexthop::Uni(uni) = &e.nexthop else {
        panic!("{:?}", e.nexthop);
    };
    assert_eq!(uni.addr_origin, None, "not attached: nobody tracks it");
    match rib.nmap.get(uni.gid) {
        Some(Group::Uni(g)) => {
            assert_eq!(g.table_id, table_id);
            g.ifindex()
        }
        _ => None,
    }
}

/// The RIB of [`two_links`] with VRF `table` that has both links, and
/// `proto` as the BGP task of that VRF.
pub(crate) fn vrf_client(
    table: u32,
    proto: &str,
) -> (
    Rib,
    tokio::sync::mpsc::UnboundedReceiver<crate::rib::api::RibRx>,
) {
    let mut rib = two_links();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let id = crate::rib::client::ProtoId::from_raw(0);
    rib.client_registry
        .register_with_id(id, proto, tx, table, false);
    let connected = |ifindex| {
        let mut e = RibEntry::new(RibType::Connected);
        e.ifindex = ifindex;
        e.valid = true;
        e.selected = true;
        vec![e]
    };
    let vrf = rib.vrf_tables.entry(table).or_default();
    for (v4, v6, ifindex) in [
        ("10.1.1.0/30", "2001:db8:1::/64", 7),
        ("10.1.2.0/30", "2001:db8:2::/64", 8),
    ] {
        vrf.table.insert(v4.parse().unwrap(), connected(ifindex));
        vrf.table_v6.insert(v6.parse().unwrap(), connected(ifindex));
    }
    (rib, rx)
}

/// One message of a client, as the RIB's task takes it in.
pub(crate) async fn inbound(rib: &mut Rib, env: crate::rib::client::RibInbound) {
    rib.process_inbound(env).await;
}

/// `proto` is gone.
pub(crate) async fn client_gone(rib: &mut Rib, proto: &str) {
    rib.proto_cleanup(proto.to_string()).await;
}

/// The next hops of the BGP route at `prefix` of VRF `table`, as
/// [`bgp_legs`]; `None` while it is not in the RIB.
pub(crate) fn vrf_bgp_legs(
    rib: &Rib,
    table: u32,
    prefix: &str,
) -> Option<Vec<(IpAddr, Option<u32>, Option<IpAddr>)>> {
    let vrf = &rib.vrf_tables[&table];
    let entries = match prefix.parse().unwrap() {
        ipnet::IpNet::V4(p) => vrf.table.get(&p),
        ipnet::IpNet::V6(p) => vrf.table_v6.get(&p),
    };
    let e = entries?.iter().find(|e| e.rtype == RibType::Bgp)?;
    let leg = |u: &NexthopUni| (u.addr, u.ifindex(), u.addr_origin);
    Some(match &e.nexthop {
        Nexthop::Uni(u) => vec![leg(u)],
        Nexthop::Multi(m) => m.nexthops.iter().map(leg).collect(),
        other => panic!("{prefix}: {other:?}"),
    })
}

/// Add `entry` at `prefix` of `table_id` and let the deferred resolve run.
pub(crate) async fn install_in(rib: &mut Rib, table_id: u32, prefix: &str, entry: RibEntry) {
    let main = table_id == RT_TABLE_MAIN;
    match prefix.parse().unwrap() {
        ipnet::IpNet::V4(p) if main => rib.ipv4_route_add(&p, entry, table_id).await,
        ipnet::IpNet::V4(p) => rib.ipv4_route_add_vrf(table_id, &p, entry).await,
        ipnet::IpNet::V6(p) if main => rib.ipv6_route_add(&p, entry, table_id).await,
        ipnet::IpNet::V6(p) => rib.ipv6_route_add_vrf(table_id, &p, entry).await,
    }
    rib.ipv4_route_resolve().await;
    rib.ipv6_route_resolve().await;
}

/// A next hop nobody tracks is not attached: its nexthop group takes an
/// interface from the route that covers it, and nothing else of that route.
/// While the repair of the route is promoted it is the interface of the
/// shortest path, not of the repair, whose labels the group does not have.
#[tokio::test]
async fn an_untracked_next_hop_does_not_take_the_link_of_a_promoted_repair() {
    let uni = |gw: &str| NexthopUni::new(gw.parse().unwrap(), 20, vec![]);
    for (table, first) in [
        (RT_TABLE_MAIN, false),
        (RT_TABLE_MAIN, true),
        (100, false),
        (100, true),
    ] {
        let mut rib = two_links();
        if table != RT_TABLE_MAIN {
            rib.vrf_tables.entry(table).or_default();
        }
        let igp = async |rib: &mut Rib, promoted| {
            let v4 = protect(uni("10.1.1.1"), uni("10.1.2.1"), promoted);
            let v6 = protect(uni("fe80::1"), uni("fe80::2"), promoted);
            install_in(rib, table, "10.0.0.101/32", v4).await;
            install_in(rib, table, "2001:db8::3/128", v6).await;
        };
        igp(&mut rib, first).await;
        install_in(&mut rib, table, "10.99.0.0/24", bgp(&["10.0.0.101"])).await;
        install_in(&mut rib, table, "2001:db8:99::/48", bgp(&["2001:db8::3"])).await;
        for promoted in [first, true, false] {
            igp(&mut rib, promoted).await;
            for prefix in ["10.99.0.0/24", "2001:db8:99::/48"] {
                assert_eq!(
                    group_link(&rib, table, prefix),
                    Some(7),
                    "table {table}, first {first}, promoted {promoted}: {prefix}"
                );
            }
        }
    }
}

/// The same where the paths of the covering route name no interface: the
/// resolver goes on from the gateway of the shortest path. When only the
/// repair names one, it is still taken: the next hop is reachable.
#[tokio::test]
async fn the_resolver_asks_the_shortest_path_of_a_promoted_repair_first() {
    use crate::rib::resolve::{ResolveOpt, rib_resolve};
    let uni = |gw: &str| NexthopUni::new(gw.parse().unwrap(), 20, vec![]);
    for (promoted, links, want) in [
        (false, [None, None], 7),
        (true, [None, None], 7),
        (false, [None, Some(8)], 8),
        (true, [None, Some(8)], 8),
        (true, [Some(7), Some(8)], 7),
    ] {
        let mut rib = two_links();
        let mut e = protect(uni("10.1.1.1"), uni("10.1.2.1"), promoted);
        let Nexthop::Protect(pro) = &mut e.nexthop else {
            panic!("{:?}", e.nexthop);
        };
        let (short, repair) = if promoted {
            (&mut pro.backup, &mut pro.primary)
        } else {
            (&mut pro.primary, &mut pro.backup)
        };
        for (member, link) in [(short, links[0]), (repair, links[1])] {
            member.iter_unis_mut().for_each(|u| u.ifindex_origin = link);
        }
        e.valid = true;
        rib.table.insert("10.0.0.101/32".parse().unwrap(), vec![e]);
        let got = rib_resolve(
            &rib.table,
            "10.0.0.101".parse().unwrap(),
            &ResolveOpt::default(),
        );
        assert_eq!(got.is_valid(), want, "promoted {promoted}, links {links:?}");
    }
}

/// A prefix whose last route is gone is no longer the longest match of a
/// next hop: that resolves by the shorter route again.
#[tokio::test]
async fn a_prefix_without_routes_covers_no_next_hop() {
    for (vrf, shorter, host, gw, link) in [
        (0, "10.0.0.0/24", "10.0.0.3/32", "10.1.1.1", 7),
        (100, "10.0.0.0/24", "10.0.0.3/32", "10.1.1.1", 7),
        (0, "2001:db8::/64", "2001:db8::3/128", "2001:db8:1::1", 7),
        (100, "2001:db8::/64", "2001:db8::3/128", "2001:db8:1::1", 7),
    ] {
        let (mut rib, _rx) = vrf_client(100, "bgp");
        let link6: ipnet::Ipv6Net = "2001:db8:1::/64".parse().unwrap();
        let on_link = rib.vrf_tables[&100].table_v6.get(&link6).cloned();
        rib.table_v6.insert(link6, on_link.unwrap());
        let nh = host.parse::<ipnet::IpNet>().unwrap().addr();
        rib.nht.register("bgp".to_string(), vrf, nh);
        let table = if vrf == 0 { RT_TABLE_MAIN } else { vrf };
        let via = |rtype| via(rtype, 1, &[gw], None);
        install_in(&mut rib, table, shorter, via(RibType::Static)).await;
        install_in(&mut rib, table, host, via(RibType::Isis)).await;
        rib.nht_recompute_and_notify();
        let covering = |rib: &Rib| {
            let r = &rib.nht.entries[&(vrf, nh)].resolution;
            assert_eq!(r.nexthops.first().map(|n| n.ifindex), Some(link), "{host}");
            r.covering.unwrap().prefix.to_string()
        };
        assert_eq!(covering(&rib), host);

        let gone = via(RibType::Isis);
        match (host.parse().unwrap(), vrf) {
            (ipnet::IpNet::V4(p), 0) => rib.ipv4_route_del(&p, gone, table).await,
            (ipnet::IpNet::V4(p), _) => rib.ipv4_route_del_vrf(table, &p, gone).await,
            (ipnet::IpNet::V6(p), 0) => rib.ipv6_route_del(&p, gone, table).await,
            (ipnet::IpNet::V6(p), _) => rib.ipv6_route_del_vrf(table, &p, gone).await,
        }
        rib.nht_recompute_and_notify();
        assert_eq!(covering(&rib), shorter, "table {table}");
    }
}
