use super::two_way_tests::{Node, US, id, isis, mt2, wide};
use super::*;
use crate::isis::config::MetricStyle;

/// Every router of the ring US - 9 - 8 - 7 - 6 - 5 - 4 - US lists its two
/// neighbours in the base topology and in MT 2. This router reaches 8
/// through 9, and the other way round without it. It reaches 6 that way
/// already, so 6 is in the P space, and 7 reaches 8 without 9, so 7 is in
/// the Q space: the repair is the node SID of 6, whose next hop is 7.
///
/// The MT 2 graph had no incoming links. No router was in a Q space
/// there, and the repair went on with the adjacencies 6 - 7 and 7 - 8.
#[tokio::test]
async fn a_repair_is_as_short_in_mt2_as_in_the_base_topology() {
    let ring: [Node; 7] = [US, (9, 0), (8, 0), (7, 0), (6, 0), (5, 0), (4, 0)];
    let lsps = (0..ring.len())
        .map(|i| {
            let neighbours = [ring[(i + 6) % 7], ring[(i + 1) % 7]];
            (ring[i], 0, vec![wide(&neighbours), mt2(&neighbours)])
        })
        .collect();
    let mut isis = isis(MetricStyle::Wide, lsps, &[]);
    let (base, source, _) = graph(&mut isis.top(), Level::L2);
    let (ipv6, ipv6_source, _) = graph_mt2(&mut isis.top(), Level::L2);
    let source = source.expect("this router's vertex");
    assert_eq!(ipv6_source, Some(source));

    let mut vertex = |node| isis.lsp_map.get_mut(&Level::L2).get(&id(node));
    let (protected, destination, release) = (vertex((9, 0)), vertex((8, 0)), vertex((6, 0)));

    let in_base = spf::tilfa(&base, source, destination, &[protected]);
    let lists: Vec<_> = in_base.iter().map(|repair| &repair.segs).collect();
    assert_eq!(lists, [&vec![spf::SrSegment::NodeSid(release)]]);
    assert_eq!(
        spf::tilfa(&ipv6, source, destination, &[protected]),
        in_base
    );
}
