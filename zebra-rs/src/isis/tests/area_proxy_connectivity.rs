use super::*;
use crate::isis::config::MetricStyle;
use crate::isis::graph::two_way_tests::isis;
use crate::isis::graph::two_way_tests::{id, wide};
use crate::isis::lsdb::Lsa;
use isis_packet::IsisLsp;

fn sys(n: u8) -> IsisSysId {
    id((n, 0)).sys_id()
}

fn insert(db: &mut Lsdb, from: u8, fragment: u8, to: &[u8], metric: u32, ol: bool) {
    let mut tlv = wide(&to.iter().map(|n| (*n, 0)).collect::<Vec<_>>());
    if let IsisTlv::ExtIsReach(t) = &mut tlv {
        for e in &mut t.entries {
            e.metric = metric;
        }
    }
    let key = IsisLspId::new(sys(from), 0, fragment);
    let mut lsp = IsisLsp {
        lsp_id: key,
        hold_time: 1200,
        tlvs: vec![tlv],
        ..Default::default()
    };
    lsp.types = lsp.types.with_ol_bits(ol);
    db.map.insert(key, Lsa::new(lsp));
}

#[test]
fn both_candidates_see_the_same_component_during_a_drain() {
    let mut db = Lsdb::default();
    insert(&mut db, 0, 0, &[1], 10, false);
    insert(&mut db, 1, 0, &[0], 10, true);
    insert(&mut db, 1, 1, &[2], 10, false);
    insert(&mut db, 2, 0, &[1, 3], 0xffffff, false);
    insert(&mut db, 3, 0, &[], 10, false);
    for candidate in [0, 2] {
        assert_eq!(
            l1_reachable(&db, sys(candidate)),
            BTreeSet::from([sys(0), sys(1), sys(2)])
        );
    }
    db.map
        .get_mut(&IsisLspId::new(sys(1), 0, 0))
        .unwrap()
        .lsp
        .hold_time = 0;
    assert_eq!(l1_reachable(&db, sys(2)), BTreeSet::from([sys(2)]));
}

fn line() -> Isis {
    let mut db = isis(
        MetricStyle::Wide,
        vec![
            ((0, 0), 0, vec![wide(&[(1, 0)])]),
            ((1, 0), 0, vec![wide(&[(0, 0), (2, 0)])]),
            ((2, 0), 0, vec![wide(&[(1, 0)])]),
        ],
        &[],
    );
    db.lsdb.l1 = std::mem::take(&mut db.lsdb.l2);
    for link in db.links.map.values_mut() {
        link.state.adj.l1 = link.state.adj.l2.take();
    }
    db
}

fn run_l1(db: &mut Isis) {
    let (graph, root, _) = crate::isis::graph::graph(&mut db.top(), Level::L1);
    db.spf_result.l1 = Some(crate::spf::spf(
        &graph,
        root.unwrap(),
        &crate::spf::SpfOpt::default(),
    ));
    db.graph.l1 = Some(graph);
}

#[tokio::test]
async fn proxy_drains_only_exits_without_a_healthy_alternative() {
    let mut isis = line();
    run_l1(&mut isis);
    let l2 = isis.lsdb.get_mut(&Level::L2);
    insert(l2, 0, 0, &[1, 8], 100, false);
    insert(l2, 1, 0, &[0], 10, true);
    insert(l2, 1, 1, &[8, 9], 10, false);
    let proxy = proxy_generate(&mut isis.top(), sys(10), None, None);
    let costs: BTreeMap<_, _> = proxy
        .iter()
        .flat_map(|lsp| crate::isis::graph::ReachTopology::Base.entries(lsp))
        .map(|e| (e.neighbor_id.sys_id(), e.metric))
        .collect();
    assert_eq!(costs, BTreeMap::from([(sys(8), 100), (sys(9), 0xffffff)]));
}

fn add_prefix(db: &mut Isis, n: u8) {
    use isis_packet::{IsisTlvExtIpReach, IsisTlvExtIpReachEntry};
    let prefix = format!("192.0.2.{n}/32").parse().unwrap();
    db.lsdb
        .l1
        .map
        .get_mut(&IsisLspId::new(sys(n), 0, 0))
        .unwrap()
        .lsp
        .tlvs
        .push(IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: vec![IsisTlvExtIpReachEntry {
                prefix,
                metric: 10,
                flags: isis_packet::prefix::Ipv4ControlInfo::new(),
                subs: vec![],
            }],
        }));
}

fn advertised(proxy: &[IsisLsp], n: u8) -> bool {
    let prefix = format!("192.0.2.{n}/32").parse::<ipnet::Ipv4Net>().unwrap();
    proxy
        .iter()
        .flat_map(|l| &l.tlvs)
        .any(|t| matches!(t,IsisTlv::ExtIpReach(t) if t.entries.iter().any(|e|e.prefix==prefix)))
}

#[tokio::test]
async fn proxy_follows_ingress_even_when_transit_overload_hides_it_from_leader() {
    let mut db = line();
    insert(&mut db.lsdb.l2, 2, 0, &[9], 10, false);
    for n in 0..=2 {
        add_prefix(&mut db, n);
    }
    for overloaded in [false, true, false] {
        let b = &mut db
            .lsdb
            .l1
            .map
            .get_mut(&IsisLspId::new(sys(1), 0, 0))
            .unwrap()
            .lsp;
        b.types = b.types.with_ol_bits(overloaded);
        run_l1(&mut db);
        assert!(l1_reachable(&db.lsdb.l1, sys(0)).contains(&sys(2)));
        let proxy = proxy_generate(&mut db.top(), sys(10), None, None);
        assert!(
            proxy
                .iter()
                .flat_map(|l| crate::isis::graph::ReachTopology::Base.entries(l))
                .any(|e| e.neighbor_id.sys_id() == sys(9))
        );
        assert!(advertised(&proxy, 2) && advertised(&proxy, 1));
        assert_eq!(advertised(&proxy, 0), !overloaded);
    }
}

#[tokio::test]
async fn all_edges_overloaded_keep_only_edge_leaves() {
    let mut db = line();
    db.overloaded = true;
    let leader = &mut db
        .lsdb
        .l1
        .map
        .get_mut(&IsisLspId::new(sys(0), 0, 0))
        .unwrap()
        .lsp;
    leader.types = leader.types.with_ol_bits(true);
    insert(&mut db.lsdb.l1, 2, 0, &[1], 10, true);
    insert(&mut db.lsdb.l2, 2, 0, &[9], 10, true);
    for n in 0..=2 {
        add_prefix(&mut db, n);
    }
    run_l1(&mut db);
    let proxy = proxy_generate(&mut db.top(), sys(10), None, None);
    assert!(advertised(&proxy, 2));
    assert!(!advertised(&proxy, 0) && !advertised(&proxy, 1));
    assert!(
        proxy
            .iter()
            .flat_map(|l| crate::isis::graph::ReachTopology::Base.entries(l))
            .any(|e| e.neighbor_id.sys_id() == sys(9) && e.metric == 0xffffff)
    );
}

#[tokio::test]
async fn proxy_waits_for_the_first_l1_tree() {
    let mut db = line();
    let proxy = sys(10);
    assert!(proxy_generate(&mut db.top(), proxy, None, None).is_empty());
    run_l1(&mut db);
    assert!(!proxy_generate(&mut db.top(), proxy, None, None).is_empty());
}

#[tokio::test]
async fn overloaded_leader_is_a_leaf_from_the_ingress_edge() {
    use isis_packet::{IsisTlvExtIpReach, IsisTlvExtIpReachEntry};
    let mut db = isis(
        MetricStyle::Wide,
        vec![
            ((0, 0), 0, vec![wide(&[(1, 0), (2, 0)])]),
            ((1, 0), 0, vec![wide(&[(0, 0)])]),
            ((2, 0), 0, vec![wide(&[(0, 0)])]),
        ],
        &[],
    );
    db.lsdb.l1 = std::mem::take(&mut db.lsdb.l2);
    for link in db.links.map.values_mut() {
        link.state.adj.l1 = link.state.adj.l2.take();
    }
    // The edges have a direct L2 path independent of the L1 leader.
    for n in [1, 2] {
        insert(&mut db.lsdb.l2, n, 0, &[n + 6, 3 - n], 10, false);
        let router = &mut db
            .lsdb
            .l1
            .map
            .get_mut(&IsisLspId::new(sys(n), 0, 0))
            .unwrap()
            .lsp;
        router.tlvs.push(IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: vec![IsisTlvExtIpReachEntry {
                prefix: format!("192.0.2.{n}/32").parse().unwrap(),
                metric: 10,
                flags: isis_packet::prefix::Ipv4ControlInfo::new(),
                subs: vec![],
            }],
        }));
    }
    for (overload, bypass) in [(false, false), (true, false), (true, true)] {
        db.overloaded = overload;
        let leader = &mut db
            .lsdb
            .l1
            .map
            .get_mut(&IsisLspId::new(sys(0), 0, 0))
            .unwrap()
            .lsp;
        leader.types = leader.types.with_ol_bits(overload);
        if bypass {
            insert(&mut db.lsdb.l1, 1, 1, &[2], 10, false);
            insert(&mut db.lsdb.l1, 2, 1, &[1], 10, false);
        }
        run_l1(&mut db);
        assert_eq!(db.spf_result.l1.as_ref().unwrap().len(), 3);
        let proxy = proxy_generate(&mut db.top(), sys(10), None, None);
        let mut exits = BTreeSet::new();
        let mut prefixes = BTreeSet::new();
        for tlv in proxy.iter().flat_map(|frag| &frag.tlvs) {
            match tlv {
                IsisTlv::ExtIsReach(t) => {
                    exits.extend(t.entries.iter().map(|e| e.neighbor_id.sys_id()))
                }
                IsisTlv::ExtIpReach(t) => {
                    prefixes.extend(t.entries.iter().map(|e| e.prefix.to_string()))
                }
                _ => {}
            }
        }
        let far = !overload || bypass;
        assert!(exits.contains(&sys(7)) && prefixes.contains("192.0.2.1/32"));
        assert_eq!(exits.contains(&sys(8)), far);
        assert_eq!(prefixes.contains("192.0.2.2/32"), far);
    }
}

#[tokio::test]
async fn deferred_proxy_reclaims_the_highest_reflected_sequence() {
    let mut db = line();
    db.in_commit = false;
    db.config.area_proxy_sys_id = Some(sys(10));
    db.area_proxy.advertise_proxy_id = true;
    process_originate(&mut db, Some(90));
    process_originate(&mut db, Some(60));
    let key = IsisLspId::new(sys(10), 0, 0);
    assert!(db.lsdb.l2.live_get(&key).is_none());
    run_l1(&mut db);
    process_originate(&mut db, None);
    assert_eq!(db.lsdb.l2.live_get(&key).unwrap().lsp.seq_number, 91);
}

fn star() -> Isis {
    let mut db = isis(
        MetricStyle::Wide,
        vec![
            ((0, 0), 0, vec![wide(&[(1, 0), (2, 0), (3, 0)])]),
            ((1, 0), 0, vec![wide(&[(0, 0)])]),
            ((2, 0), 0, vec![wide(&[(0, 0)])]),
            ((3, 0), 0, vec![wide(&[(0, 0)])]),
        ],
        &[],
    );
    db.lsdb.l1 = std::mem::take(&mut db.lsdb.l2);
    for link in db.links.map.values_mut() {
        link.state.adj.l1 = link.state.adj.l2.take();
    }
    // Keep L2 transit intact while tests vary L1 and outside metrics.
    for n in 1..=3 {
        insert(&mut db.lsdb.l2, n, 0, &[n + 6], 10, false);
        let peers: Vec<_> = (1..=3).filter(|&peer| peer != n).collect();
        insert(&mut db.lsdb.l2, n, 1, &peers, 10, false);
    }
    for n in 0..=3 {
        add_prefix(&mut db, n);
    }
    db
}

fn check_proxy(db: &mut Isis, expected: &[u8], exits: &[u8]) {
    let proxy = proxy_generate(&mut db.top(), sys(10), None, None);
    let prefixes: Vec<_> = (0..=3).filter(|&n| advertised(&proxy, n)).collect();
    assert_eq!(prefixes, expected);
    let actual: BTreeSet<_> = proxy
        .iter()
        .flat_map(|l| crate::isis::graph::ReachTopology::Base.entries(l))
        .map(|e| e.neighbor_id.sys_id())
        .collect();
    assert_eq!(actual, exits.iter().copied().map(sys).collect());
}

#[tokio::test]
async fn drained_edge_keeps_its_prefix_without_attracting_ingress() {
    let mut db = star();
    insert(&mut db.lsdb.l1, 1, 0, &[0], 0xffffff, false);
    add_prefix(&mut db, 1);
    run_l1(&mut db);
    check_proxy(&mut db, &[0, 1, 2, 3], &[8, 9]);
}

#[tokio::test]
async fn restored_edge_contributes_before_next_l1_spf() {
    let mut db = star();
    insert(&mut db.lsdb.l1, 1, 0, &[], 10, false);
    run_l1(&mut db);
    check_proxy(&mut db, &[0, 2, 3], &[8, 9]);
    insert(&mut db.lsdb.l1, 1, 0, &[0], 10, false);
    add_prefix(&mut db, 1);
    check_proxy(&mut db, &[0, 1, 2, 3], &[7, 8, 9]);
}

#[tokio::test]
async fn split_area_prefers_more_edges_then_more_routers() {
    let mut db = star();
    db.overloaded = true;
    insert(&mut db.lsdb.l1, 2, 0, &[0, 3], 10, false);
    insert(&mut db.lsdb.l1, 3, 0, &[0, 2], 10, false);
    for n in [2, 3] {
        add_prefix(&mut db, n);
    }
    run_l1(&mut db);
    check_proxy(&mut db, &[0, 2, 3], &[8, 9]);
    db.lsdb.l2.map.remove(&IsisLspId::new(sys(3), 0, 0));
    check_proxy(&mut db, &[0, 2, 3], &[8]);
    db.lsdb.l2.map.clear();
    check_proxy(&mut db, &[0, 1, 2, 3], &[]);
}

/// Drain edge 1 towards itself: the hub lists it at the reserved
/// metric, edge 1 still lists the hub at 10.
fn drain_inbound(db: &mut Isis) {
    run_l1(db);
    insert(&mut db.lsdb.l1, 0, 0, &[2, 3], 10, false);
    insert(&mut db.lsdb.l1, 0, 1, &[1], 0xffffff, false);
    add_prefix(db, 0);
}

#[tokio::test]
async fn inbound_drained_edge_does_not_displace_the_connected_majority() {
    let mut db = star();
    drain_inbound(&mut db);
    check_proxy(&mut db, &[0, 2, 3], &[8, 9]);
}

#[tokio::test]
async fn inbound_drained_edge_does_not_displace_a_single_healthy_edge() {
    let mut db = star();
    drain_inbound(&mut db);
    db.lsdb.l2.map.remove(&IsisLspId::new(sys(3), 0, 0));
    check_proxy(&mut db, &[0, 2, 3], &[8]);
}

#[tokio::test]
async fn outbound_drained_edge_does_not_displace_a_single_healthy_edge() {
    let mut db = star();
    run_l1(&mut db);
    insert(&mut db.lsdb.l1, 1, 0, &[0], 0xffffff, false);
    add_prefix(&mut db, 1);
    db.lsdb.l2.map.remove(&IsisLspId::new(sys(3), 0, 0));
    check_proxy(&mut db, &[0, 1, 2, 3], &[8]);
}

/// Two edges joined by one inside link, with nothing else inside. Edge 0
/// is drained on both ends of that link and on its outside link.
#[tokio::test]
async fn fully_drained_edge_does_not_displace_a_working_edge() {
    let mut db = isis(
        MetricStyle::Wide,
        vec![
            ((0, 0), 0, vec![wide(&[(1, 0)])]),
            ((1, 0), 0, vec![wide(&[(0, 0)])]),
        ],
        &[],
    );
    db.lsdb.l1 = std::mem::take(&mut db.lsdb.l2);
    for link in db.links.map.values_mut() {
        link.state.adj.l1 = link.state.adj.l2.take();
    }
    run_l1(&mut db);
    insert(&mut db.lsdb.l1, 0, 0, &[1], 0xffffff, false);
    insert(&mut db.lsdb.l1, 1, 0, &[0], 0xffffff, false);
    insert(&mut db.lsdb.l2, 0, 0, &[7], 0xffffff, false);
    insert(&mut db.lsdb.l2, 1, 0, &[8], 10, false);
    add_prefix(&mut db, 0);
    add_prefix(&mut db, 1);
    check_proxy(&mut db, &[1], &[8]);
}

/// Edges 1 and 2 have no usable exit and are split from edge 3.
#[tokio::test]
async fn drained_group_does_not_outrank_a_single_working_edge() {
    let mut db = star();
    run_l1(&mut db);
    insert(&mut db.lsdb.l1, 0, 0, &[3], 10, false);
    insert(&mut db.lsdb.l1, 0, 1, &[1], 0xffffff, false);
    insert(&mut db.lsdb.l1, 1, 0, &[2], 10, false);
    insert(&mut db.lsdb.l1, 1, 1, &[0], 0xffffff, false);
    insert(&mut db.lsdb.l1, 2, 0, &[1], 10, false);
    for n in 0..=2 {
        add_prefix(&mut db, n);
    }
    for n in [1, 2] {
        insert(&mut db.lsdb.l2, n, 0, &[n + 6], 0xffffff, false);
    }
    check_proxy(&mut db, &[0, 3], &[9]);
}

/// Edge 1 has no usable exit. Its outside adjacency stays only while it
/// can forward into the area.
#[tokio::test]
async fn edge_without_usable_exit_is_listed_only_when_it_reaches_the_area() {
    let mut db = star();
    run_l1(&mut db);
    insert(&mut db.lsdb.l2, 1, 0, &[7], 0xffffff, false);
    check_proxy(&mut db, &[0, 1, 2, 3], &[7, 8, 9]);
    insert(&mut db.lsdb.l1, 1, 0, &[0], 0xffffff, false);
    add_prefix(&mut db, 1);
    check_proxy(&mut db, &[0, 1, 2, 3], &[8, 9]);
}

/// E1 (0, this router) - M (1) - E2 (2), M overloaded in L2 only.
#[tokio::test]
async fn proxy_exits_must_be_connected_in_l2() {
    for overloaded in [false, true] {
        let mut db = line();
        for link in db.links.map.values_mut() {
            link.state.adj.l2 = link.state.adj.l1;
        }
        db.config.area_proxy = true;
        db.area_proxy.proxy_sys_id = Some(sys(10));
        insert(&mut db.lsdb.l2, 0, 0, &[1, 7], 10, false);
        db.lsdb
            .l2
            .map
            .get_mut(&IsisLspId::new(sys(0), 0, 0))
            .unwrap()
            .originated = true;
        insert(&mut db.lsdb.l2, 1, 0, &[0, 2], 10, overloaded);
        insert(&mut db.lsdb.l2, 2, 0, &[1, 8], 10, false);
        insert(&mut db.lsdb.l2, 7, 0, &[10], 10, false);
        insert(&mut db.lsdb.l2, 8, 0, &[10], 10, false);
        for n in 0..=2 {
            add_prefix(&mut db, n);
        }
        run_l1(&mut db);

        let (graph, root, _) = crate::isis::graph::graph(&mut db.top(), Level::L2);
        let tree = crate::spf::spf(&graph, root.unwrap(), &crate::spf::SpfOpt::default());
        let forwards = tree
            .keys()
            .any(|&id| db.lsp_map.l2.resolve_neighbor(id).map(|n| n.sys_id()) == Some(sys(8)));
        let proxy = proxy_generate(&mut db.top(), sys(10), None, None);
        assert!((0..=2).all(|n| advertised(&proxy, n)));
        let exits: BTreeMap<_, _> = proxy
            .iter()
            .flat_map(|l| crate::isis::graph::ReachTopology::Base.entries(l))
            .map(|e| (e.neighbor_id.sys_id(), e.metric))
            .collect();
        assert_eq!(forwards, !overloaded);
        assert_eq!(exits.get(&sys(7)), Some(&10));
        assert_eq!(exits.get(&sys(8)), forwards.then_some(&10));
    }
}

#[tokio::test]
async fn outside_shortcut_cannot_restore_inside_l2_transit() {
    let mut db = star();
    db.config.area_proxy = true;
    db.area_proxy.proxy_sys_id = Some(sys(10));
    run_l1(&mut db);
    // Edge 1 can reach the other edges only via the outside 7--8
    // link. Outside routers advertise their return links to the proxy.
    insert(&mut db.lsdb.l2, 1, 1, &[], 10, false);
    insert(&mut db.lsdb.l2, 7, 0, &[10, 8], 10, false);
    insert(&mut db.lsdb.l2, 8, 0, &[10, 7], 10, false);
    check_proxy(&mut db, &[0, 1, 2, 3], &[8, 9]);
    // A one-way internal drain still prevents transit.
    insert(&mut db.lsdb.l2, 1, 1, &[2], 0xffffff, false);
    check_proxy(&mut db, &[0, 1, 2, 3], &[8, 9]);
    insert(&mut db.lsdb.l2, 1, 1, &[2], 10, false);
    check_proxy(&mut db, &[0, 1, 2, 3], &[7, 8, 9]);
}

fn set_overload(db: &mut Isis, n: u8) {
    for lsdb in [&mut db.lsdb.l1, &mut db.lsdb.l2] {
        let lsp = &mut lsdb.map.get_mut(&IsisLspId::new(sys(n), 0, 0)).unwrap().lsp;
        lsp.types = lsp.types.with_ol_bits(true);
    }
}

/// Edges 1 and 2 meet at router 0. With `drained`, the link between 0 and
/// 2 has the reserved metric on both ends. Router 3 is not an edge.
fn two_edges(drained: bool) -> Isis {
    let mut db = star();
    run_l1(&mut db);
    db.lsdb.l2.map.remove(&IsisLspId::new(sys(3), 0, 0));
    if drained {
        insert(&mut db.lsdb.l1, 0, 0, &[1, 3], 10, false);
        insert(&mut db.lsdb.l1, 0, 1, &[2], 0xffffff, false);
        insert(&mut db.lsdb.l1, 2, 0, &[0], 0xffffff, false);
        add_prefix(&mut db, 0);
        add_prefix(&mut db, 2);
    }
    db
}

#[tokio::test]
async fn overloaded_edges_must_reach_each_other_to_share_the_proxy() {
    for drained in [false, true] {
        let mut db = two_edges(drained);
        set_overload(&mut db, 1);
        set_overload(&mut db, 2);
        if drained {
            check_proxy(&mut db, &[1], &[7]);
        } else {
            check_proxy(&mut db, &[1, 2], &[7, 8]);
        }
    }
}

#[tokio::test]
async fn drained_edge_does_not_displace_an_overloaded_working_edge() {
    for overloaded in [false, true] {
        let mut db = two_edges(true);
        insert(&mut db.lsdb.l2, 2, 0, &[8], 0xffffff, false);
        if overloaded {
            set_overload(&mut db, 1);
        }
        let proxy = proxy_generate(&mut db.top(), sys(10), None, None);
        let prefixes: Vec<_> = (0..=3).filter(|&n| advertised(&proxy, n)).collect();
        let exits: Vec<_> = proxy
            .iter()
            .flat_map(|l| crate::isis::graph::ReachTopology::Base.entries(l))
            .map(|e| (e.neighbor_id.sys_id().id[5], e.metric))
            .collect();
        if overloaded {
            assert_eq!(prefixes, [1]);
            assert_eq!(exits, [(7, 0xffffff)]);
        } else {
            assert_eq!(prefixes, [0, 1, 3]);
            assert_eq!(exits, [(7, 10)]);
        }
    }
}

#[tokio::test]
async fn overloaded_middle_edge_cannot_join_two_isolated_leaves() {
    let mut db = line();
    for n in 0..=2 {
        insert(&mut db.lsdb.l2, n, 0, &[n + 7], 10, false);
        add_prefix(&mut db, n);
        set_overload(&mut db, n);
    }
    db.overloaded = true;
    run_l1(&mut db);
    check_proxy(&mut db, &[0, 1], &[7, 8]);
}

#[tokio::test]
async fn healthy_active_edge_wins_over_an_overloaded_edge() {
    let mut db = two_edges(true);
    set_overload(&mut db, 1);
    check_proxy(&mut db, &[2], &[8]);
}

#[tokio::test]
async fn overloaded_edge_needs_a_return_path_to_the_working_edge() {
    let mut db = two_edges(false);
    set_overload(&mut db, 2);
    // L1 still delivers both prefixes. In L2 the only link from 2
    // towards 1 is drained, so 2 cannot serve as a second ingress.
    insert(&mut db.lsdb.l2, 2, 1, &[1], 0xffffff, false);
    check_proxy(&mut db, &[0, 1, 2, 3], &[7]);
    insert(&mut db.lsdb.l2, 2, 1, &[1], 10, false);
    check_proxy(&mut db, &[0, 1, 2, 3], &[7, 8]);
}

/// Edge 1 fits both {0, 1} and {1, 2, 3}. Trying the smaller group
/// first must leave it available to the larger group.
#[tokio::test]
async fn overloaded_edge_can_fit_in_more_than_one_group() {
    for zero_overloaded in [true, false] {
        let mut db = star();
        run_l1(&mut db);
        for (n, to) in [(0, &[1][..]), (1, &[0, 2, 3]), (2, &[1, 3]), (3, &[1, 2])] {
            let overloaded = n != 0 || zero_overloaded;
            // Also try a non-overloaded root with a drained outside link.
            let metric = if overloaded { 10 } else { 0xffffff };
            insert(&mut db.lsdb.l1, n, 0, to, 10, overloaded);
            insert(&mut db.lsdb.l2, n, 0, &[n + 6], metric, overloaded);
            add_prefix(&mut db, n);
        }
        db.overloaded = zero_overloaded;
        check_proxy(&mut db, &[1, 2, 3], &[7, 8, 9]);
    }
}

/// Edge 1 serves the area while edge 3 has its outside link drained. Edge
/// 2 is behind edge 1. Edges 1 and 2 are overloaded. Together they would
/// advertise only themselves, and the area would lose router 0.
#[tokio::test]
async fn overloaded_edges_do_not_hide_an_area_one_of_them_serves() {
    let mut db = star();
    run_l1(&mut db);
    insert(&mut db.lsdb.l1, 0, 0, &[1, 3], 10, false);
    insert(&mut db.lsdb.l1, 1, 0, &[0, 2], 10, true);
    insert(&mut db.lsdb.l1, 2, 0, &[1], 10, true);
    for n in 0..=2 {
        add_prefix(&mut db, n);
    }
    insert(&mut db.lsdb.l2, 1, 0, &[7], 10, true);
    insert(&mut db.lsdb.l2, 2, 0, &[8], 10, true);
    insert(&mut db.lsdb.l2, 3, 0, &[9], 0xffffff, false);
    check_proxy(&mut db, &[0, 1, 3], &[7, 9]);
}

#[tokio::test]
async fn working_overloaded_edge_beats_a_larger_fully_drained_group() {
    let mut db = two_edges(true);
    // Edge 1 could advertise 0, 1 and 3, but only edge 2 still has
    // an outside link below the reserved metric.
    insert(&mut db.lsdb.l2, 1, 0, &[7], 0xffffff, false);
    set_overload(&mut db, 2);
    check_proxy(&mut db, &[2], &[8]);
}
