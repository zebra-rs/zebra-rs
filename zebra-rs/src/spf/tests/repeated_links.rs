use super::*;

fn graph(routers: usize, links: &[(usize, usize, u32, u32)]) -> Graph {
    let mut graph: Graph = (0..routers)
        .map(|id| (id, Vertex::new_node(&format!("R{id}"), id)))
        .collect();
    for &(from, to, cost, link_id) in links {
        let link = Link::with_id(from, to, cost, link_id);
        graph.get_mut(&from).unwrap().olinks.push(link.clone());
        graph.get_mut(&to).unwrap().ilinks.push(link);
    }
    graph
}

/// Three links from each router to the next are one path to the last.
/// There were 3 * 3 * 3 * 3 * 3 of it, each the same.
#[test]
fn a_path_over_repeated_links_is_one_path() {
    let links: Vec<_> = (0..5)
        .flat_map(|r| [(r, r + 1, 10, 0), (r + 1, r, 10, 0)])
        .flat_map(|link| [link; 3])
        .collect();
    let graph = graph(6, &links);
    let tree = spf(&graph, 0, &SpfOpt::full_path());
    assert_eq!(tree[&5].cost, 50);
    assert_eq!(tree[&5].paths, [vec![1, 2, 3, 4, 5]]);
    let reverse = spf_reverse(&graph, 5, &SpfOpt::full_path());
    assert_eq!(reverse[&0].paths, [vec![4, 3, 2, 1, 0]]);
}

/// The cheapest of the links between two routers is the one that counts,
/// wherever it is among them.
#[test]
fn the_cheapest_of_several_links_is_the_path() {
    for costs in [[5, 3, 3], [3, 5, 3], [3, 3, 5]] {
        let links: Vec<_> = [(0, 1, 7, 9)]
            .into_iter()
            .chain(costs.map(|cost| (1, 2, cost, 0)))
            .collect();
        let tree = spf(&graph(3, &links), 0, &SpfOpt::full_path());
        assert_eq!(tree[&2].cost, 10, "{costs:?}");
        assert_eq!(tree[&2].paths, [vec![1, 2]], "{costs:?}");
    }
}

/// Paths over different routers stay different paths, each once.
#[test]
fn paths_over_different_routers_are_all_kept() {
    let links = [
        (0, 1, 10, 7),
        (0, 2, 10, 8),
        (1, 3, 10, 0),
        (1, 3, 10, 0),
        (2, 3, 10, 0),
        (2, 3, 10, 0),
    ];
    let tree = spf(&graph(4, &links), 0, &SpfOpt::full_path());
    assert_eq!(tree[&3].paths, [vec![1, 3], vec![2, 3]]);
    assert_eq!(tree[&3].first_hop_links, HashSet::from([(1, 7), (2, 8)]));
}

/// Two links of the root to one neighbour are one path over two links.
#[test]
fn every_link_of_the_root_is_kept() {
    let links = [(0, 1, 10, 7), (0, 1, 10, 8), (1, 2, 10, 0)];
    let tree = spf(&graph(3, &links), 0, &SpfOpt::full_path());
    for (router, path) in [(1, vec![1]), (2, vec![1, 2])] {
        assert_eq!(tree[&router].paths, [path]);
        let links = HashSet::from([(1, 7), (1, 8)]);
        assert_eq!(tree[&router].first_hop_links, links);
    }
}
