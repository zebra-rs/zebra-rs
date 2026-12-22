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

/// This router - 9 - 8 - 6 - this router is a ring with 7 behind 8, and the
/// link 6 - 8 is a costly one. Without 9 this router reaches 7 through 6,
/// the only one in the P space, and 8, the only one in the Q space: 6 itself
/// reaches 7 back through this router and 9. The repair has to name the
/// link 6 - 8, or 6 returns the packet.
#[tokio::test]
async fn an_mt2_repair_names_the_link_between_the_p_and_the_q_node() {
    let (protected, release, destination, first) = ((9, 0), (8, 0), (7, 0), (6, 0));
    let links: [(Node, Node, u32); 5] = [
        (US, protected, 10),
        (protected, release, 10),
        (US, first, 10),
        (first, release, 1000),
        (release, destination, 10),
    ];
    let entry = |to, metric| IsisTlvExtIsReachEntry {
        neighbor_id: id(to),
        metric,
        subs: vec![],
    };
    let lsps = [US, protected, release, destination, first]
        .into_iter()
        .map(|node| {
            let entries = links
                .iter()
                .filter_map(|&(a, b, metric)| match node {
                    _ if node == a => Some(entry(b, metric)),
                    _ if node == b => Some(entry(a, metric)),
                    _ => None,
                })
                .collect();
            let reach = isis_packet::IsisTlvMtIsReach {
                mt: isis_packet::MultiTopologyId::from(MtId::Ipv6Unicast.wire_id()),
                entries,
            };
            (node, 0, vec![IsisTlv::MtIsReach(reach)])
        })
        .collect();
    let mut isis = isis(MetricStyle::Wide, lsps, &[]);
    let (graph, source, _) = graph_mt2(&mut isis.top(), Level::L2);
    let source = source.expect("this router's vertex");
    let mut vertex = |node| isis.lsp_map.get_mut(&Level::L2).get(&id(node));
    let (protected, destination) = (vertex(protected), vertex(destination));
    let (release, first) = (vertex(release), vertex(first));

    let repairs = spf::tilfa(&graph, source, destination, &[protected]);
    let lists: Vec<_> = repairs.iter().map(|repair| &repair.segs).collect();
    assert_eq!(
        lists,
        [&vec![
            spf::SrSegment::NodeSid(first),
            spf::SrSegment::AdjSid(first, release, None),
        ]]
    );
}
