//! Where a TI-LFA repair releases the packet. Every router the packet is
//! left to its own forwarding at still forwards as before the failure, by
//! all its equal-cost paths, so none of them may cross the protected node.

use super::fixtures::*;
use super::*;

/// Routers 0..n joined by `edges`, each with one cost for both directions.
fn network(n: usize, edges: &[(usize, usize, u32)]) -> Graph {
    let mut graph: Graph = (0..n)
        .map(|id| (id, Vertex::new_node(&format!("N{id}"), id)))
        .collect();
    for &(a, b, cost) in edges {
        for (from, to) in [(a, b), (b, a)] {
            let link = Link::new(from, to, cost);
            graph.get_mut(&from).unwrap().olinks.push(link.clone());
            graph.get_mut(&to).unwrap().ilinks.push(link);
        }
    }
    graph
}

fn segments(graph: &Graph, s: usize, d: usize, x: usize) -> Vec<Vec<SrSegment>> {
    let repairs = tilfa(graph, s, d, &[x]);
    repairs.into_iter().map(|repair| repair.segs).collect()
}

/// A ring s - d - b - a - s with c behind b. Protecting d, a is the only
/// P-node and b the first Q-node: a itself reaches c back through s and d.
/// The repair has to carry the packet over a - b.
#[test]
fn a_repair_crosses_the_link_between_the_p_and_the_q_node() {
    let (s, d, a, b, c) = (0, 1, 2, 3, 4);
    let graph = network(
        5,
        &[(s, d, 1), (d, b, 1), (s, a, 1), (a, b, 1000), (b, c, 1)],
    );
    assert_eq!(q_space_vertices(&graph, c, &[d]), BTreeSet::from([b]));
    assert_eq!(
        segments(&graph, s, c, d),
        [[SrSegment::NodeSid(a), SrSegment::AdjSid(a, b, None)]]
    );
}

/// The same over a LAN between a and b: the adjacency names its pseudonode.
#[test]
fn the_link_between_the_p_and_the_q_node_can_be_a_lan() {
    let (s, d, a, b, c, lan) = (0, 1, 2, 3, 4, 5);
    let mut graph = network(5, &[(s, d, 1), (d, b, 1), (s, a, 1), (b, c, 1)]);
    add_lan(&mut graph, lan, "LAN", &[(a, 1000), (b, 1000)]);
    assert_eq!(
        segments(&graph, s, c, d),
        [[SrSegment::NodeSid(a), SrSegment::AdjSid(a, b, Some(lan))]]
    );
}

/// A P-node that is a Q-node too releases the packet: its node SID is all.
#[test]
fn a_node_in_both_spaces_ends_the_repair() {
    // Ring 0 - 1 - 2 - 3 - 4 - 5 - 6 - 0; 4 reaches 2 through 3.
    let ring: Vec<_> = (0..7).map(|i| (i, (i + 1) % 7, 10)).collect();
    let graph = network(7, &ring);
    assert_eq!(segments(&graph, 0, 2, 1), [[SrSegment::NodeSid(4)]]);
}

/// b reaches d at the same cost through z and through the protected x, and
/// forwards over both: it is no Q-node, and the repair goes on to z.
#[test]
fn a_node_with_an_equal_cost_path_through_the_failure_is_no_q_node() {
    let (s, x, d, a, b, z) = (0, 1, 2, 3, 4, 5);
    let graph = network(
        6,
        &[
            (s, x, 1),
            (x, d, 1),
            (s, a, 10),
            (a, b, 10),
            (b, z, 3),
            (z, d, 3),
            (b, x, 5),
        ],
    );
    assert_eq!(q_space_vertices(&graph, d, &[x]), BTreeSet::from([z]));
    assert_eq!(
        segments(&graph, s, d, x),
        [[
            SrSegment::NodeSid(a),
            SrSegment::AdjSid(a, b, None),
            SrSegment::AdjSid(b, z, None),
        ]]
    );
}

/// f, the first hop of the repair, reaches p at the same cost through m and
/// through the protected x. The node SID of p would be split over both.
#[test]
fn a_node_the_first_hop_also_reaches_through_the_failure_is_no_p_node() {
    let (s, x, f, m, p, d) = (0, 1, 2, 3, 4, 5);
    let graph = network(
        6,
        &[
            (s, x, 2),
            (s, f, 1),
            (f, m, 1),
            (m, p, 1),
            (f, x, 1),
            (x, p, 1),
            (x, d, 1),
            (p, d, 10),
        ],
    );
    assert_eq!(
        segments(&graph, s, d, x),
        [[
            SrSegment::NodeSid(m),
            SrSegment::AdjSid(m, p, None),
            SrSegment::AdjSid(p, d, None),
        ]]
    );
}

/// s reaches r through the protected x as well, but the repair leaves over
/// f, which does not: r stays a P-node (R1 in the example of RFC 9855).
#[test]
fn an_equal_cost_path_of_the_source_over_another_first_hop_does_not_count() {
    let (s, x, f, r, d) = (0, 1, 2, 3, 4);
    let graph = network(
        5,
        &[
            (s, x, 1),
            (s, f, 1),
            (x, r, 1),
            (f, r, 1),
            (x, d, 1),
            (r, d, 1000),
        ],
    );
    assert_eq!(
        segments(&graph, s, d, x),
        [[SrSegment::NodeSid(r), SrSegment::AdjSid(r, d, None)]]
    );
}

/// Forward from `from` to `to` as before the failure, over every equal-cost
/// path, and fail when one of them crosses `x`.
fn forward(graph: &Graph, from: usize, to: usize, x: usize) -> Result<(), String> {
    if from == to {
        return Ok(());
    }
    let tree = spf(graph, from, &SpfOpt::full_path());
    let paths = &tree
        .get(&to)
        .ok_or(format!("{from} has no route to {to}"))?
        .paths;
    match paths.iter().find(|path| path.contains(&x)) {
        Some(path) => Err(format!("{from} forwards to {to} by {path:?}")),
        None => Ok(()),
    }
}

/// Carry a packet over `repair`, whose post-convergence path starts at the
/// router `first`, and then to `d`.
fn deliver(
    graph: &Graph,
    (s, d, x): (usize, usize, usize),
    first: usize,
    repair: &RepairPath,
) -> Result<(), String> {
    let (_, carried) = repair.split_local_adjacency(s);
    let mut at = first;
    for segment in carried {
        match *segment {
            SrSegment::NodeSid(node) => {
                forward(graph, at, node, x)?;
                at = node;
            }
            SrSegment::AdjSid(from, to, _) => {
                if from != at {
                    return Err(format!("{at} is given the adjacency {from} - {to}"));
                }
                if to == x {
                    return Err(format!("the adjacency {from} - {to} ends at the failure"));
                }
                at = to;
            }
        }
    }
    forward(graph, at, d, x)
}

/// Ring of `n` with `n` chords, costs 1 to 4 so that equal-cost paths are
/// common.
fn random_network(seed: u64, n: usize) -> Graph {
    let mut state = seed;
    let mut next = |bound: usize| {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as usize % bound
    };
    let mut pairs: BTreeSet<(usize, usize)> = (0..n - 1).map(|i| (i, i + 1)).collect();
    pairs.insert((0, n - 1));
    for _ in 0..n {
        let (a, b) = (next(n), next(n));
        if a != b {
            pairs.insert((a.min(b), a.max(b)));
        }
    }
    let edges: Vec<_> = pairs
        .into_iter()
        .map(|(a, b)| (a, b, 1 + next(4) as u32))
        .collect();
    network(n, &edges)
}

/// No repair, for any source, destination and protected neighbour, sends
/// any of its traffic to the protected node.
#[test]
fn every_repair_delivers_without_the_protected_node() {
    let mut graphs = vec![tilfa_graph(), isis_lan_graph(), mixed_lan_p2p_graph()];
    graphs.extend((1..=60).map(|seed| random_network(seed, 6 + seed as usize % 7)));

    let mut repairs = 0;
    let mut failures = Vec::new();
    for (index, graph) in graphs.iter().enumerate() {
        let router = |id: &usize| !graph[id].is_pseudo_node();
        let routers: Vec<usize> = graph.keys().copied().filter(router).collect();
        for &s in &routers {
            let primary = spf(graph, s, &SpfOpt::full_path());
            for &d in routers.iter().filter(|d| **d != s) {
                // As `isis::tilfa::tilfa_targets`: one path, and the first
                // router on it is the protected one.
                let [path] = &primary[&d].paths[..] else {
                    continue;
                };
                let x = *path.iter().find(|id| router(id)).unwrap();
                let (pc, _) = pc_paths(graph, s, d, &[x]);
                for (path, repair) in pc.iter().zip(tilfa(graph, s, d, &[x])) {
                    let first = *path.iter().find(|id| router(id)).unwrap();
                    repairs += 1;
                    if let Err(why) = deliver(graph, (s, d, x), first, &repair) {
                        failures.push(format!(
                            "graph {index}: {s} to {d} without {x}, {:?}: {why}",
                            repair.segs
                        ));
                    }
                }
            }
        }
    }
    assert!(repairs > 1000, "only {repairs} repairs");
    assert!(
        failures.is_empty(),
        "{} of {repairs} repairs fail, the first: {}",
        failures.len(),
        failures[0]
    );
}
