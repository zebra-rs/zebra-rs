use super::metric_style_tests::{domain, routes, sys, wide_neighbours, wide_prefixes};
use super::*;
use crate::isis::config::MetricStyle;

const LOCAL: &str = "192.0.2.1/32";
const REMOTE: &str = "192.0.2.2/32";

fn line(metric: u32) -> crate::isis::inst::Isis {
    domain(
        MetricStyle::Wide,
        &[(1, 1, 10)],
        vec![
            (
                1,
                vec![
                    wide_neighbours(&[(0, 10), (2, metric)]),
                    wide_prefixes(&[(LOCAL, 0)]),
                ],
            ),
            (
                2,
                vec![wide_neighbours(&[(1, 10)]), wide_prefixes(&[(REMOTE, 0)])],
            ),
        ],
    )
}

#[tokio::test]
async fn overloaded_router_is_a_leaf() {
    let mut isis = line(10);
    assert_eq!(routes(&mut isis)[REMOTE].0, 20);
    let id = IsisLspId::new(sys(1), 0, 0);
    let lsp = &mut isis.lsdb.get_mut(&Level::L2).map.get_mut(&id).unwrap().lsp;
    lsp.types = lsp.types.with_ol_bits(true);
    let rib = routes(&mut isis);
    assert_eq!(rib[LOCAL].0, 10);
    assert!(!rib.contains_key(REMOTE), "{rib:?}");
}
