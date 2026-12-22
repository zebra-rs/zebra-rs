//! RFC 9350 §14.2: "When the algorithm value advertised with a locator
//! represents a Flex-Algorithm, the paths to the locator prefix MUST be
//! calculated using the specified Flex-Algorithm in the associated
//! topology."
use std::collections::{BTreeMap, BTreeSet};

use isis_packet::neigh::{IsisSubSrv6EndXSid, IsisSubTlv as NeighSubTlv};
use isis_packet::prefix::Srv6TlvFlags;
use isis_packet::{
    Algo, Behavior, IsisSubAsla, IsisSubLinkLoss, IsisTlv, IsisTlvExtIsReach,
    IsisTlvExtIsReachEntry, IsisTlvMtIsReach, IsisTlvSrv6, MultiTopologyId, Srv6Locator,
};

use super::metric_style_tests::{domain, sys, wide_neighbours};
use super::*;
use crate::config::{Args, ConfigOp};
use crate::isis::config::{MetricStyle, MtId};
use crate::isis::srv6::{Srv6AlgoLocs, Srv6EndSidInfo};

const ALGO: u8 = 128;
const LOC: &str = "2001:db8:a::/48";
const LOC2: &str = "2001:db8:b::/48";

/// The links of the base topology: router 10 is behind 9 at 20, and
/// behind 8 at 60.
const BASE: &[(u8, &[(u8, u32)])] = &[
    (9, &[(0, 10), (10, 10)]),
    (8, &[(0, 10), (10, 50)]),
    (10, &[(9, 10), (8, 50)]),
];

/// Those of MT 2: the link between 9 and 10 is not in it.
const MT2: &[(u8, &[(u8, u32)])] = &[
    (0, &[(9, 10), (8, 10)]),
    (9, &[(0, 10)]),
    (8, &[(0, 10), (10, 50)]),
    (10, &[(8, 50)]),
];

fn mt2_neighbours(entries: Vec<IsisTlvExtIsReachEntry>) -> IsisTlv {
    IsisTlv::MtIsReach(IsisTlvMtIsReach {
        mt: MultiTopologyId::from(2),
        entries,
    })
}

fn entries(to: &[(u8, u32)]) -> Vec<IsisTlvExtIsReachEntry> {
    match wide_neighbours(to) {
        IsisTlv::ExtIsReach(IsisTlvExtIsReach { entries }) => entries,
        _ => unreachable!(),
    }
}

/// Our router (system 0) in algorithm 128 on the SRv6 dataplane, with the
/// links `BASE` and `MT2`: interface 7 to router 9 and 8 to router 8. The
/// others are in the algorithm and in MT 2.
fn network(mt2_enabled: bool) -> Isis {
    let lsps = BASE
        .iter()
        .map(|(from, to)| (*from, vec![wide_neighbours(to)]))
        .collect();
    let mut isis = domain(MetricStyle::Wide, &[(7, 9, 10), (8, 8, 10)], lsps);
    for (from, to) in MT2 {
        lsp(&mut isis, *from).push(mt2_neighbours(entries(to)));
    }
    for router in [8, 9, 10] {
        isis.peer_algos
            .l2
            .insert(sys(router), BTreeSet::from([ALGO]));
        isis.mt_membership.l2.insert(
            sys(router),
            BTreeSet::from([MtId::Standard, MtId::Ipv6Unicast]),
        );
    }
    for (ifindex, link) in isis.links.map.iter_mut() {
        link.config.enable.v6 = true;
        for nbr in link.state.nbrs.l2.values_mut() {
            nbr.addr6l.push(format!("fe80::{ifindex}").parse().unwrap());
        }
    }
    isis.config.mt_enabled = mt2_enabled;
    if mt2_enabled {
        isis.config.mt_topologies.insert(MtId::Ipv6Unicast);
    }
    for leaf in ["advertise-definition", "dataplane/srv6"] {
        let args = Args(["128", "true"].map(String::from).into());
        isis.flex_algo
            .exec(
                format!("/router/isis/flex-algo/{leaf}"),
                args,
                ConfigOp::Set,
            )
            .unwrap();
    }
    isis.flex_algo.commit();
    isis
}

fn lsp(isis: &mut Isis, from: u8) -> &mut Vec<IsisTlv> {
    let id = IsisLspId::new(sys(from), 0, 0);
    &mut isis.lsdb.l2.map.get_mut(&id).unwrap().lsp.tlvs
}

/// `router` advertises these locators of the algorithm, each with the
/// first address of the locator as its End SID.
fn advertise_from(isis: &mut Isis, router: u8, locators: &[(ReachTopology, &str)]) {
    let mut locs = Srv6AlgoLocs::default();
    for (topology, prefix) in locators {
        let prefix: Ipv6Net = prefix.parse().unwrap();
        let end = Srv6EndSidInfo {
            sid: prefix.addr(),
            behavior: Behavior::End,
            structure: None,
        };
        locs.get_mut(*topology).learn(prefix, Some(end));
    }
    isis.peer_algo_srv6
        .l2
        .insert(sys(router), BTreeMap::from([(ALGO, locs)]));
}

/// The same of router 10, the destination.
fn advertise(isis: &mut Isis, locators: &[(ReachTopology, &str)]) {
    advertise_from(isis, 10, locators);
}

fn run_spf(isis: &mut Isis) {
    let input = build_spf_input(&mut isis.top(), Level::L2).expect("our own LSP");
    let output = compute_spf(input);
    apply_spf_result(&mut isis.top(), output);
}

/// The algorithm's locator routes: prefix to (metric, interfaces).
fn routes(isis: &mut Isis) -> Vec<(String, u32, Vec<u32>)> {
    run_spf(isis);
    isis.rib6_flex_algo.l2[&ALGO]
        .iter()
        .map(|(prefix, route)| {
            let interfaces = route.nhops.values().map(|nhop| nhop.ifindex).collect();
            (prefix.to_string(), route.metric, interfaces)
        })
        .collect()
}

fn in_base(prefix: &str) -> (String, u32, Vec<u32>) {
    (prefix.to_string(), 20, vec![7])
}

fn in_mt2(prefix: &str) -> (String, u32, Vec<u32>) {
    (prefix.to_string(), 60, vec![8])
}

/// The defect: a locator advertised with MTID 2 only was routed over the
/// base topology, here over the link between 9 and 10, which is not in
/// MT 2.
#[tokio::test]
async fn a_locator_of_mt2_is_routed_in_mt2() {
    let mut isis = network(true);
    advertise(&mut isis, &[(ReachTopology::Mt2, LOC)]);
    assert_eq!(routes(&mut isis), vec![in_mt2(LOC)]);
}

/// zebra-rs up to v26.12.4 advertises its algorithms' locators with MTID
/// 0 only: they keep their route.
#[tokio::test]
async fn a_locator_of_the_base_topology_is_routed_in_it() {
    let mut isis = network(true);
    advertise(&mut isis, &[(ReachTopology::Base, LOC)]);
    assert_eq!(routes(&mut isis), vec![in_base(LOC)]);
}

/// Another locator in each topology: each by the paths of its own. One
/// locator in both: by those of MT 2, as every IPv6 prefix.
#[tokio::test]
async fn each_locator_is_routed_in_its_topology_and_one_of_both_in_mt2() {
    let mut isis = network(true);
    advertise(
        &mut isis,
        &[(ReachTopology::Base, LOC), (ReachTopology::Mt2, LOC2)],
    );
    assert_eq!(routes(&mut isis), vec![in_base(LOC), in_mt2(LOC2)]);

    advertise(
        &mut isis,
        &[(ReachTopology::Base, LOC), (ReachTopology::Mt2, LOC)],
    );
    assert_eq!(routes(&mut isis), vec![in_mt2(LOC)]);
}

/// A locator in both topologies that MT 2 does not reach has no route: it
/// is not routed in the base topology in place of MT 2.
#[tokio::test]
async fn a_locator_of_both_that_mt2_does_not_reach_has_no_route() {
    let mut isis = network(true);
    isis.mt_membership.l2.remove(&sys(8));
    advertise(
        &mut isis,
        &[(ReachTopology::Base, LOC), (ReachTopology::Mt2, LOC)],
    );
    assert_eq!(routes(&mut isis), vec![]);
}

/// RFC 9350 §14.2: forwarding entries for the locators of a topology "in
/// which the node is not participating MUST NOT be installed".
#[tokio::test]
async fn without_mt2_only_the_locators_of_the_base_topology_are_routed() {
    let mut isis = network(false);
    advertise(&mut isis, &[(ReachTopology::Mt2, LOC)]);
    assert_eq!(routes(&mut isis), vec![]);
    assert!(isis.mt2_flex_algo.l2.is_empty());

    advertise(
        &mut isis,
        &[(ReachTopology::Base, LOC), (ReachTopology::Mt2, LOC)],
    );
    assert_eq!(routes(&mut isis), vec![in_base(LOC)]);
}

/// MT 2 turned off: the locators of MT 2 lose their routes, and the
/// algorithm's MT 2 graph is gone from the show commands.
#[tokio::test]
async fn mt2_turned_off_takes_its_routes_away() {
    let mut isis = network(true);
    advertise(&mut isis, &[(ReachTopology::Mt2, LOC)]);
    assert_eq!(routes(&mut isis), vec![in_mt2(LOC)]);
    assert!(isis.mt2_flex_algo.l2[&ALGO].graph.is_some());

    isis.config.mt_enabled = false;
    isis.config.mt_topologies.clear();
    assert_eq!(routes(&mut isis), vec![]);
    assert!(isis.mt2_flex_algo.l2.is_empty());
}

/// Colour steering is for the prefixes of the topology that is routed, and
/// encapsulates to the End SID of it: MT 2, and without MT 2 the base
/// topology.
#[tokio::test]
async fn colour_steering_uses_the_end_sid_of_the_routed_topology() {
    for (mt2_enabled, end_sid) in [(true, "2001:db8:b::"), (false, "2001:db8:a::")] {
        let mut isis = network(mt2_enabled);
        advertise(
            &mut isis,
            &[(ReachTopology::Base, LOC), (ReachTopology::Mt2, LOC2)],
        );
        let entry = |prefix: &str| IsisTlvIpv6ReachEntry {
            metric: 0,
            flags: Default::default(),
            prefix: prefix.parse().unwrap(),
            subs: vec![],
        };
        let prefix = if mt2_enabled {
            let map = &mut isis.mt2_reach_map_v6.l2;
            map.insert(sys(10), vec![entry("2001:db8::2/128")]);
            "2001:db8::2/128"
        } else {
            let map = &mut isis.reach_map_v6.l2;
            map.insert(sys(10), vec![entry("2001:db8::1/128")]);
            "2001:db8::1/128"
        };
        run_spf(&mut isis);
        assert_eq!(
            isis.flex_algo_srv6_export.l2[&ALGO],
            BTreeMap::from([(prefix.parse().unwrap(), end_sid.parse().unwrap())]),
            "MT 2 enabled: {mt2_enabled}"
        );
    }
}

/// The links of a graph, by the last octets of the routers' system IDs.
fn links(isis: &mut Isis, topology: ReachTopology, max_loss: Option<u32>) -> BTreeSet<(u8, u8)> {
    let constraints = FadConstraints {
        max_link_loss: max_loss,
        ..Default::default()
    };
    let (graph, _, _) = graph_flex_algo(&mut isis.top(), Level::L2, topology, ALGO, &constraints);
    let map = &isis.lsp_map.l2;
    let octet = |vertex: usize| map.resolve(vertex).unwrap().id[5];
    graph
        .values()
        .flat_map(|vertex| vertex.olinks.iter())
        .map(|link| (octet(link.from), octet(link.to)))
        .collect()
}

/// The algorithm's constraints apply to the link attributes of the
/// topology: a loss that router 8 advertises in TLV 222 takes its link to
/// 10 out of the MT 2 graph alone.
#[tokio::test]
async fn the_constraints_read_the_attributes_of_the_topology() {
    let mut isis = network(true);
    let mut to = entries(&[(0, 10), (10, 50)]);
    to[1].subs.push(NeighSubTlv::Asla(IsisSubAsla {
        l_flag: false,
        sabm: vec![0x10],
        udabm: vec![],
        subs: vec![NeighSubTlv::LinkLoss(IsisSubLinkLoss {
            anomalous: false,
            loss: 3_333_334,
        })],
    }));
    *lsp(&mut isis, 8) = vec![wide_neighbours(&[(0, 10), (10, 50)]), mt2_neighbours(to)];
    let mt2 = BTreeSet::from([(0, 8), (0, 9), (8, 0), (8, 10), (9, 0), (10, 8)]);
    assert_eq!(links(&mut isis, ReachTopology::Mt2, None), mt2);

    let mut constrained = mt2;
    constrained.remove(&(8, 10));
    let max = Some(1_666_667);
    assert_eq!(links(&mut isis, ReachTopology::Mt2, max), constrained);
    assert!(links(&mut isis, ReachTopology::Base, max).contains(&(8, 10)));

    let pruned = |topology| {
        let constraints = FadConstraints {
            max_link_loss: max,
            ..Default::default()
        };
        crate::isis::graph::flex_algo_pruned_edges(
            &isis.lsdb.l2,
            topology,
            &isis.mt_membership.l2,
            &isis.peer_algos.l2,
            ALGO,
            &constraints,
        )
        .len()
    };
    assert_eq!(pruned(ReachTopology::Mt2), 1);
    assert_eq!(pruned(ReachTopology::Base), 0);
}

/// A router is in the MT 2 graph of the algorithm when it is in both the
/// algorithm and MT 2.
#[tokio::test]
async fn a_router_is_in_the_graph_when_in_mt2_and_in_the_algorithm() {
    let mut isis = network(true);
    isis.mt_membership.l2.remove(&sys(10));
    let without_10 = BTreeSet::from([(0, 8), (0, 9), (8, 0), (9, 0)]);
    assert_eq!(links(&mut isis, ReachTopology::Mt2, None), without_10);
    assert!(links(&mut isis, ReachTopology::Base, None).contains(&(10, 8)));

    let mut isis = network(true);
    isis.peer_algos.l2.remove(&sys(10));
    assert_eq!(links(&mut isis, ReachTopology::Mt2, None), without_10);
}

/// A pseudonode lists the routers of its LAN in the base topology's TLV
/// only: the MT 2 graph has the LAN's links from there.
#[tokio::test]
async fn a_lan_is_in_the_mt2_graph() {
    let mut isis = network(true);
    let lan = IsisNeighborId::from_sys_id(&sys(10), 1);
    for router in [8, 10] {
        let mut to = entries(&[(0, 5)]);
        to[0].neighbor_id = lan;
        *lsp(&mut isis, router) = vec![mt2_neighbours(to)];
    }
    let pseudonode = IsisLsp {
        lsp_id: IsisLspId::new(sys(10), 1, 0),
        hold_time: 1200,
        tlvs: vec![wide_neighbours(&[(8, 0), (10, 0)])],
        ..Default::default()
    };
    let lsa = crate::isis::lsdb::Lsa::new(pseudonode);
    isis.lsdb.l2.map.insert(lsa.lsp.lsp_id, lsa);

    let constraints = FadConstraints::default();
    let (graph, _, _) = graph_flex_algo(
        &mut isis.top(),
        Level::L2,
        ReachTopology::Mt2,
        ALGO,
        &constraints,
    );
    let map = &isis.lsp_map.l2;
    let members: BTreeSet<u8> = graph
        .values()
        .flat_map(|vertex| vertex.olinks.iter())
        .filter(|link| map.is_pseudo(link.from))
        .map(|link| map.resolve(link.to).unwrap().id[5])
        .collect();
    assert_eq!(members, BTreeSet::from([8, 10]));
}

/// Router 9's link to 10 costs 1000 in MT 2, and is the repair for the
/// loss of 8. Router 9 has another locator and End.X SID of the algorithm
/// in each topology: the repair of an MT 2 route takes those of MT 2.
#[tokio::test]
async fn a_repair_in_mt2_takes_the_sids_of_mt2() {
    let mut isis = network(true);
    isis.config.ti_lfa_enabled = true;
    advertise(&mut isis, &[(ReachTopology::Mt2, LOC)]);
    let (base, mt2) = ("2001:db8:90::/48", "2001:db8:92::/48");
    advertise_from(
        &mut isis,
        9,
        &[(ReachTopology::Base, base), (ReachTopology::Mt2, mt2)],
    );

    let to_10 = |metric: u32, sid: &str| {
        let mut to = entries(&[(0, 10), (10, metric)]);
        to[1]
            .subs
            .push(NeighSubTlv::Srv6EndXSid(IsisSubSrv6EndXSid {
                flags: 0,
                algo: Algo::FlexAlgo(ALGO),
                weight: 0,
                behavior: Behavior::EndX,
                sid: sid.parse().unwrap(),
                sub2s: vec![],
            }));
        to
    };
    let locator = |mtid: u16, prefix: &str| {
        IsisTlv::Srv6(IsisTlvSrv6 {
            flags: Srv6TlvFlags::new().with_mtid(mtid),
            locators: vec![Srv6Locator {
                metric: 0,
                flags: 0,
                algo: Algo::FlexAlgo(ALGO),
                locator: prefix.parse().unwrap(),
                subs: vec![],
            }],
        })
    };
    *lsp(&mut isis, 9) = vec![
        IsisTlv::ExtIsReach(IsisTlvExtIsReach {
            entries: to_10(10, "2001:db8:90:e000::"),
        }),
        mt2_neighbours(to_10(1000, "2001:db8:92:e000::")),
        locator(0, base),
        locator(2, mt2),
    ];
    *lsp(&mut isis, 10) = vec![
        wide_neighbours(&[(9, 10), (8, 50)]),
        mt2_neighbours(entries(&[(9, 1000), (8, 50)])),
    ];

    assert!(routes(&mut isis).contains(&in_mt2(LOC)));
    let table = &isis.rib6_flex_algo.l2[&ALGO];
    let route = table.get(&LOC.parse().unwrap()).unwrap();
    let backup = route.nhops.values().next().unwrap().backup.as_ref();
    let backup = backup.expect("a repair");
    assert_eq!(backup.ifindex, 7);
    assert_eq!(
        backup.segs,
        ["2001:db8:92::", "2001:db8:92:e000::"].map(|sid| sid.parse::<Ipv6Addr>().unwrap())
    );
}
