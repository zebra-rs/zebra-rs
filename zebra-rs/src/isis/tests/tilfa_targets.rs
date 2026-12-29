use super::*;
use crate::isis::config::MetricStyle;
use crate::isis::graph::graph;
use crate::isis::graph::two_way_tests::{Node, US, isis, wide};

/// The routers this router plans a repair for, each with the router the
/// repair avoids, where every system of `network` lists its neighbours.
/// Every link costs 10.
fn targets(network: &[(Node, &[Node])]) -> Vec<(u8, u8)> {
    let lsps = network
        .iter()
        .map(|(node, neighbours)| (*node, 0, vec![wide(neighbours)]))
        .collect();
    let mut isis = isis(MetricStyle::Wide, lsps, &[]);
    let (graph, source, _) = graph(&mut isis.top(), Level::L2);
    let source = source.expect("this router's vertex");
    let tree = spf::spf(&graph, source, &spf::SpfOpt::full_path());
    let map = isis.lsp_map.get(&Level::L2);
    let router = |vertex| map.resolve(vertex).unwrap().id[5];
    let mut targets: Vec<_> = tilfa_targets(map, source, &tree)
        .iter()
        .map(|target| (router(target.d), router(target.x)))
        .collect();
    targets.sort();
    targets
}

/// 9 sends to 6 over 8 and over 7, and this router to 6 over 9 alone. All
/// of it is lost with 9: 6 has a repair, as the others have.
#[tokio::test]
async fn traffic_that_splits_beyond_the_first_hop_has_a_repair() {
    let planned = targets(&[
        (US, &[(9, 0), (5, 0)]),
        ((9, 0), &[US, (8, 0), (7, 0)]),
        ((8, 0), &[(9, 0), (6, 0)]),
        ((7, 0), &[(9, 0), (6, 0)]),
        ((6, 0), &[(8, 0), (7, 0)]),
        ((5, 0), &[US]),
    ]);
    assert_eq!(planned, [(5, 5), (6, 9), (7, 9), (8, 9), (9, 9)]);
}

/// This router sends to 6 over 8 and over 7: each is there when the other
/// fails.
#[tokio::test]
async fn traffic_that_splits_here_is_ecmp() {
    let planned = targets(&[
        (US, &[(8, 0), (7, 0)]),
        ((8, 0), &[US, (6, 0)]),
        ((7, 0), &[US, (6, 0)]),
        ((6, 0), &[(8, 0), (7, 0)]),
    ]);
    assert_eq!(planned, [(7, 7), (8, 8)]);
}

const LAN: Node = (9, 1);

/// 9 and 8 are on one LAN with this router, and it sends to 7 over both:
/// one link, and two routers. It sends to 6 over 9 alone, where the
/// traffic splits over 5 and 4.
#[tokio::test]
async fn two_members_of_one_lan_are_ecmp_and_one_is_not() {
    let planned = targets(&[
        (US, &[LAN]),
        (LAN, &[US, (9, 0), (8, 0)]),
        ((9, 0), &[LAN, (7, 0), (5, 0), (4, 0)]),
        ((8, 0), &[LAN, (7, 0)]),
        ((7, 0), &[(9, 0), (8, 0)]),
        ((5, 0), &[(9, 0), (6, 0)]),
        ((4, 0), &[(9, 0), (6, 0)]),
        ((6, 0), &[(5, 0), (4, 0)]),
    ]);
    assert_eq!(planned, [(4, 9), (5, 9), (6, 9), (8, 8), (9, 9)]);
}
