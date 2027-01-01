use super::metric_style_tests::{domain, routes, wide_neighbours, wide_prefixes};
use super::*;
use crate::isis::config::MetricStyle;

const LOCAL: &str = "192.0.2.1/32";
const REMOTE: &str = "192.0.2.2/32";

#[tokio::test]
async fn prefix_above_max_path_metric_is_excluded() {
    let mut isis = domain(
        MetricStyle::Wide,
        &[(1, 1, 10)],
        vec![(
            1,
            vec![
                wide_neighbours(&[(0, 10)]),
                wide_prefixes(&[(LOCAL, 0xfe000000), (REMOTE, 0xfe000001)]),
            ],
        )],
    );
    let rib = routes(&mut isis);
    assert_eq!(rib[LOCAL].0, 0xfe000000);
    assert!(!rib.contains_key(REMOTE), "{rib:?}");
}

fn ipv6_routes(metric: u32) -> Option<u32> {
    let mut isis = domain(
        MetricStyle::Wide,
        &[(1, 1, 10)],
        vec![(1, vec![wide_neighbours(&[(0, 10)])])],
    );
    let rib =
        super::metric_style_tests::routes_v6(&mut isis, &[(1, "2001:db8::1/128", metric)], false);
    rib.get("2001:db8::1/128").copied()
}

#[tokio::test]
async fn ipv6_path_cost_is_capped() {
    assert_eq!(ipv6_routes(0xfe000000 - 1), Some(0xfe000000));
}

#[tokio::test]
async fn ipv6_prefix_above_max_path_metric_is_excluded() {
    assert_eq!(ipv6_routes(0), Some(10));
    assert_eq!(ipv6_routes(0xfe000001), None);
}

#[tokio::test]
async fn long_spf_paths_saturate_in_both_directions() {
    use crate::spf::{Link, SpfOpt, Vertex};
    let mut isis = domain(
        MetricStyle::Wide,
        &[(1, 1, 10)],
        vec![(1, vec![wide_neighbours(&[(0, 10)])])],
    );
    let (mut g, source, _) = graph(&mut isis.top(), Level::L2);
    let root = source.unwrap();
    let limit = g[&root].max_path_metric;
    assert_eq!(limit, Some(0xfe000000));
    g.clear();
    for id in 0..=260 {
        let mut vertex = Vertex::new_node("router", id);
        vertex.max_path_metric = limit;
        g.insert(id, vertex);
        if id > 0 {
            let link = Link::with_id(id - 1, id, 0xfffffe, 1);
            g.get_mut(&(id - 1)).unwrap().olinks.push(link.clone());
            g.get_mut(&id).unwrap().ilinks.push(link);
        }
    }
    let forward = spf::spf(&g, 0, &SpfOpt::default());
    assert_eq!(forward[&254].cost, 254 * 0xfffffe);
    assert_eq!(forward[&260].cost, 0xfe000000);
    let reverse = spf::spf_reverse(&g, 260, &SpfOpt::default());
    assert_eq!(reverse[&0].cost, 0xfe000000);
}

#[test]
fn saturated_vertices_do_not_merge_a_longer_path_while_queued() {
    let mut g = spf::Graph::new();
    for id in 0..3 {
        let mut v = spf::Vertex::new_node("router", id);
        v.max_path_metric = Some(10);
        g.insert(id, v);
    }
    for (src, dst, cost) in [(0, 1, 10), (0, 2, 10), (1, 2, 1), (2, 1, 1)] {
        g.get_mut(&src)
            .unwrap()
            .olinks
            .push(spf::Link::with_id(src, dst, cost, 1));
    }
    let paths = spf::spf(&g, 0, &spf::SpfOpt::full_path());
    for id in [1, 2] {
        assert_eq!(paths[&id].paths, vec![vec![id]]);
    }
}

#[tokio::test]
async fn only_true_equal_cost_anycast_origins_share_traffic() {
    use super::metric_style_tests::sys;
    for (a, b, expected) in [(10, 20, vec![1]), (20, 10, vec![2]), (10, 10, vec![1, 2])] {
        for flex in [false, true] {
            let limit = if flex { u32::MAX } else { 0xfe000000 };
            let lsps = (1..=2)
                .map(|n| {
                    (
                        n,
                        vec![
                            wide_neighbours(&[(0, 10)]),
                            wide_prefixes(&[(LOCAL, limit)]),
                        ],
                    )
                })
                .collect();
            let mut isis = domain(MetricStyle::Wide, &[(1, 1, a), (2, 2, b)], lsps);
            if !flex {
                assert_eq!(routes(&mut isis)[LOCAL], (limit, false, expected.clone()));
                continue;
            }
            let prefix: Ipv4Net = LOCAL.parse().unwrap();
            for n in 1..=2 {
                isis.peer_algo_sid.get_mut(&Level::L2).insert(
                    sys(n),
                    BTreeMap::from([((128, prefix), SidLabelValue::Label(16001))]),
                );
            }
            let mut top = isis.top();
            let (g, root, _) = graph(&mut top, Level::L2);
            let root = root.unwrap();
            let tree = spf::spf(&g, root, &spf::SpfOpt::full_path());
            let rib =
                build_rib_from_flex_algo(&mut top, Level::L2, 128, root, &tree, &BTreeMap::new());
            let route = rib.get(&prefix).unwrap();
            assert_eq!(route.metric, limit);
            assert_eq!(
                route
                    .nhops
                    .values()
                    .map(|nh| nh.ifindex)
                    .collect::<Vec<_>>(),
                expected
            );
        }
    }
}
