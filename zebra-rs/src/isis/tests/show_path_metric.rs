use super::*;
use crate::isis::rib::metric_style_tests::{domain, sys, wide_neighbours, wide_prefixes};

#[tokio::test]
async fn text_and_json_use_the_installed_metric_limit() {
    let valid = "192.0.2.1/32";
    let excluded = "192.0.2.2/32";
    let mut db = domain(
        crate::isis::config::MetricStyle::Wide,
        &[(1, 1, 10)],
        vec![(
            1,
            vec![
                wide_neighbours(&[(0, 10)]),
                wide_prefixes(&[(valid, 0xfe000000), (excluded, u32::MAX)]),
            ],
        )],
    );
    let (g, root, _) = crate::isis::graph::graph(&mut db.top(), Level::L2);
    let tree = spf::spf(&g, root.unwrap(), &spf::SpfOpt::full_path());
    let mut text = String::new();
    write_spf_tree::<V4>(
        &mut text,
        &db,
        &Level::L2,
        &sys(0),
        &tree,
        false,
        TreeMetric::Normal,
    )
    .unwrap();
    assert!(
        text.contains(valid) && text.contains("4261412864") && !text.contains(excluded),
        "{text}"
    );
    let rows = spf_tree_json::<V4>(&db, &Level::L2, &sys(0), &tree, false, TreeMetric::Normal);
    let prefixes: Vec<_> = rows
        .iter()
        .flat_map(|v| &v.prefixes)
        .map(|p| (p.prefix.as_str(), p.metric))
        .collect();
    assert_eq!(prefixes, vec![(valid, 0xfe000000)]);
    let rows = spf_tree_json::<V4>(&db, &Level::L2, &sys(0), &tree, false, TreeMetric::FlexAlgo);
    assert!(
        rows.iter()
            .flat_map(|v| &v.prefixes)
            .any(|p| p.prefix == excluded && p.metric == u32::MAX)
    );
}
