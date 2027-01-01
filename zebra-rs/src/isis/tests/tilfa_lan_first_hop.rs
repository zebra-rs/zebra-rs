//! A repair that leaves over a LAN goes to the router its path crosses the
//! LAN to, not to another member of it.

use isis_packet::prefix::Ipv4ControlInfo;
use isis_packet::prefix::IsisSubTlv as PrefixSubTlv;
use isis_packet::{Behavior, IsisSubPrefixSid, IsisTlvExtIpReachEntry, PrefixSidFlags};

use super::*;
use crate::isis::config::MetricStyle;
use crate::isis::graph::graph;
use crate::isis::graph::two_way_tests::{Node, US, id, isis, wide};
use crate::isis::inst::Isis;
use crate::isis::link::NetworkType;
use crate::isis::neigh::Neighbor;
use crate::isis::packet::NeighborAddr4;
use crate::isis::srv6::{Srv6EndSidInfo, Srv6EndSids};

const LAN: Node = (4, 1);
const PROTECTED: Node = (4, 0);
const DESTINATION: Node = (5, 0);
const RELEASE: Node = (7, 0);
const OTHER: Node = (9, 0);

/// This router, 4 and 9 share a LAN, and 4 - 5 - 6 - 7 - 8 - 9 is a line.
/// The way to 5 is through 4. Without 4 it is through 9, and the repair is
/// the node SID of 7.
fn network() -> Isis {
    let mut isis = isis(
        MetricStyle::Wide,
        vec![
            (US, 0, vec![wide(&[LAN])]),
            (LAN, 0, vec![wide(&[US, PROTECTED, OTHER])]),
            (PROTECTED, 0, vec![wide(&[LAN, DESTINATION])]),
            (DESTINATION, 0, vec![wide(&[PROTECTED, (6, 0)])]),
            ((6, 0), 0, vec![wide(&[DESTINATION, RELEASE])]),
            (RELEASE, 0, vec![wide(&[(6, 0), (8, 0)])]),
            ((8, 0), 0, vec![wide(&[RELEASE, OTHER])]),
            (OTHER, 0, vec![wide(&[(8, 0), LAN])]),
        ],
        &[],
    );

    let link = isis.links.values_mut().next().expect("the LAN circuit");
    for node in [PROTECTED, OTHER] {
        let sys_id = id(node).sys_id();
        let (tx, _) = tokio::sync::mpsc::unbounded_channel();
        let mut nbr = Neighbor::new(tx, link.ifindex, NetworkType::Lan, sys_id, None);
        let addr = addr4(node);
        nbr.addr4.insert(addr, NeighborAddr4::new(addr, None));
        nbr.addr6l.push(addr6(node));
        link.state.nbrs.get_mut(&Level::L2).insert(sys_id, nbr);
    }

    let release = id(RELEASE).sys_id();
    let entry = IsisTlvExtIpReachEntry {
        metric: 0,
        flags: Ipv4ControlInfo::new(),
        prefix: "10.0.0.7/32".parse().unwrap(),
        subs: vec![PrefixSubTlv::PrefixSid(IsisSubPrefixSid {
            flags: PrefixSidFlags::from(0u8),
            algo: Algo::Spf,
            sid: SidLabelValue::Label(16007),
        })],
    };
    isis.reach_map
        .get_mut(&Level::L2)
        .get_mut(&Afi::Ip)
        .insert(release, vec![entry.into()]);
    let end = Srv6EndSidInfo {
        sid: "2001:db8:7::".parse().unwrap(),
        behavior: Behavior::End,
        structure: None,
    };
    isis.srv6_end_map.get_mut(&Level::L2).insert(
        release,
        Srv6EndSids {
            base: Some(end),
            ..Default::default()
        },
    );
    isis
}

fn addr4(node: Node) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, node.0)
}

fn addr6(node: Node) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, node.0.into())
}

/// 4 has the lower system ID and is first in the circuit's neighbour table.
/// The repair for its loss was sent to it.
#[tokio::test]
async fn a_repair_over_a_lan_is_not_sent_to_the_protected_router() {
    let mut isis = network();
    let (graph, source, _) = graph(&mut isis.top(), Level::L2);
    let source = source.expect("this router's vertex");
    let mut vertex = |node| isis.lsp_map.get_mut(&Level::L2).get(&id(node));
    let (protected, destination) = (vertex(PROTECTED), vertex(DESTINATION));
    let (release, other) = (vertex(RELEASE), vertex(OTHER));

    let repairs = spf::tilfa(&graph, source, destination, &[protected]);
    let [repair] = &repairs[..] else {
        panic!("one repair, not {repairs:?}");
    };
    assert_eq!(repair.segs, [spf::SrSegment::NodeSid(release)]);

    let top = isis.top();
    let mpls = build_repair_path_mpls(&top, Level::L2, source, None, repair).expect("MPLS");
    assert_eq!(mpls.addr, addr4(OTHER));
    let base = ReachTopology::Base;
    let srv6 = build_repair_path_srv6(&top, Level::L2, source, base, None, repair).expect("SRv6");
    assert_eq!(srv6.addr, addr6(OTHER));
    assert_eq!(repair.first_hop, other);
}
