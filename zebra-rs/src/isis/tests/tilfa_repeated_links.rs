use super::*;
use crate::isis::config::MetricStyle;
use crate::isis::graph::graph;
use crate::isis::graph::two_way_tests::{Node, US, isis, wide};

const LAN: Node = (9, 1);

/// The routers this router plans a repair for. This router - 9 - 8 - 7 - 4 -
/// 5 - this router is a ring with 6 behind 8. Routers 9 and 8 are on a LAN that
/// each lists `entries` times, and this router has `links` links to 9.
fn protected(entries: usize, links: usize) -> Vec<u8> {
    let to_lan = vec![LAN; entries];
    let lsps = vec![
        (US, 0, vec![wide(&vec![(9, 0); links]), wide(&[(5, 0)])]),
        ((9, 0), 0, vec![wide(&vec![US; links]), wide(&to_lan)]),
        (LAN, 0, vec![wide(&[(9, 0), (8, 0)])]),
        ((8, 0), 0, vec![wide(&to_lan), wide(&[(7, 0), (6, 0)])]),
        ((7, 0), 0, vec![wide(&[(8, 0), (4, 0)])]),
        ((4, 0), 0, vec![wide(&[(7, 0), (5, 0)])]),
        ((6, 0), 0, vec![wide(&[(8, 0)])]),
        ((5, 0), 0, vec![wide(&[(4, 0), US])]),
    ];
    let mut isis = isis(MetricStyle::Wide, lsps, &[]);
    let (graph, source, _) = graph(&mut isis.top(), Level::L2);
    let source = source.expect("this router's vertex");
    let tree = spf::spf(&graph, source, &spf::SpfOpt::full_path());
    let map = isis.lsp_map.get(&Level::L2);
    tilfa_targets(&graph, map, source, &tree)
        .iter()
        .map(|target| map.resolve(target.d).unwrap().id[5])
        .collect()
}

/// A router lists a LAN more than once when its SIDs for the members are
/// more than one entry holds. To the routers behind the LAN there was a
/// path for each entry, which was read as ECMP, and they had no repair.
#[tokio::test]
async fn a_router_behind_a_lan_listed_twice_has_a_repair() {
    let mut all = protected(1, 1);
    all.sort();
    assert_eq!(all, [4, 5, 6, 7, 8, 9]);
    for entries in [2, 3] {
        let mut found = protected(entries, 1);
        found.sort();
        assert_eq!(found, all, "{entries} entries");
    }
}

/// Over two links of this router to one neighbour the traffic is on both,
/// and each is there when the other fails.
#[tokio::test]
async fn a_router_behind_two_links_of_ours_is_ecmp() {
    let mut found = protected(1, 2);
    found.sort();
    assert_eq!(found, [4, 5, 7]);
}
