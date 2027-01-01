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
