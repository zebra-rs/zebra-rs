use isis_packet::neigh::IsisSubSrv6EndXSid;
use isis_packet::prefix::Srv6TlvFlags;
use isis_packet::{
    Behavior, IsisLsp, IsisLspId, IsisTlvExtIsReach, IsisTlvExtIsReachEntry, IsisTlvIpv6ReachEntry,
    IsisTlvMtIsReach, IsisTlvSrv6, MultiTopologyId, Srv6Locator,
};

use super::*;
use crate::isis::inst::Isis;
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
use crate::isis::lsdb::Lsa;

fn sys(n: u8) -> IsisSysId {
    IsisSysId {
        id: [0, 0, 0, 0, 0, n],
    }
}

fn end_x(algo: Algo, sid: &str) -> neigh::IsisSubTlv {
    neigh::IsisSubTlv::Srv6EndXSid(IsisSubSrv6EndXSid {
        flags: 0,
        algo,
        weight: 0,
        behavior: Behavior::EndX,
        sid: sid.parse().unwrap(),
        sub2s: vec![],
    })
}

fn locators(mtid: u16, locators: &[(Algo, &str)]) -> IsisTlv {
    IsisTlv::Srv6(IsisTlvSrv6 {
        flags: Srv6TlvFlags::new().with_mtid(mtid),
        locators: locators
            .iter()
            .map(|(algo, prefix)| Srv6Locator {
                metric: 0,
                flags: 0,
                algo: *algo,
                locator: prefix.parse().unwrap(),
                subs: vec![],
            })
            .collect(),
    })
}

/// The End.X SID that `srv6_endx_sid_for_link` picks for the link from
/// router 9 to router 8, when router 9's LSP carries `end_xs` on that
/// link and `srv6` as its SRv6 Locator TLVs.
fn picked(
    end_xs: Vec<neigh::IsisSubTlv>,
    srv6: Vec<IsisTlv>,
    want: Option<u8>,
) -> Option<Ipv6Addr> {
    let mut tlvs = vec![IsisTlv::ExtIsReach(IsisTlvExtIsReach {
        entries: vec![to_router_8(end_xs)],
    })];
    tlvs.extend(srv6);
    picked_for(ReachTopology::Base, tlvs, want)
}

/// Router 9 advertises `prefix` in MT 2.
fn advertise_in_mt2(isis: &mut Isis, prefix: &str) {
    let entry = IsisTlvIpv6ReachEntry {
        metric: 0,
        flags: Default::default(),
        prefix: prefix.parse().unwrap(),
        subs: vec![],
    };
    isis.mt2_reach_map_v6
        .get_mut(&Level::L2)
        .insert(sys(9), vec![entry]);
}

fn to_router_8(subs: Vec<neigh::IsisSubTlv>) -> IsisTlvExtIsReachEntry {
    IsisTlvExtIsReachEntry {
        neighbor_id: IsisNeighborId::from_sys_id(&sys(8), 0),
        metric: 10,
        subs,
    }
}

/// The End.X SID picked for a repair in `topology` over the link from
/// router 9 to router 8, when router 9's LSP carries `tlvs`.
fn picked_for(topology: ReachTopology, tlvs: Vec<IsisTlv>, want: Option<u8>) -> Option<Ipv6Addr> {
    picked_with_mt2_prefix(topology, tlvs, want, None)
}

/// The same, with router 9 advertising `mt2_prefix` in MT 2 (TLV 237).
fn picked_with_mt2_prefix(
    topology: ReachTopology,
    tlvs: Vec<IsisTlv>,
    want: Option<u8>,
    mt2_prefix: Option<&str>,
) -> Option<Ipv6Addr> {
    let key = IsisLspId::new(sys(9), 0, 0);
    let lsp = IsisLsp {
        lsp_id: key,
        hold_time: 1200,
        tlvs,
        ..Default::default()
    };
    let mut isis = fresh_isis();
    if let Some(prefix) = mt2_prefix {
        advertise_in_mt2(&mut isis, prefix);
    }
    isis.lsdb.get_mut(&Level::L2).map.insert(key, Lsa::new(lsp));
    let from = isis.lsp_map.get_mut(&Level::L2).get_sys(&sys(9));
    let to = isis.lsp_map.get_mut(&Level::L2).get_sys(&sys(8));
    let top = isis.top();
    srv6_endx_sid_for_link(&top, Level::L2, from, to, None, topology, want).map(|info| info.sid)
}

/// RFC 9352 §8: an End.X SID inside a locator of its algorithm is used.
#[tokio::test]
async fn rfc9352_8_endx_sid_inside_locator_is_used() {
    let got = picked(
        vec![end_x(Algo::Spf, "2001:db8:9:e000::")],
        vec![locators(0, &[(Algo::Spf, "2001:db8:9::/48")])],
        None,
    );
    assert_eq!(got, Some("2001:db8:9:e000::".parse().unwrap()));
}

/// RFC 9352 §8: "SIDs that do not meet this requirement MUST be
/// ignored." An End.X SID outside every locator of its advertiser is
/// not used.
#[tokio::test]
async fn rfc9352_8_endx_sid_outside_locator_is_ignored() {
    let got = picked(
        vec![end_x(Algo::Spf, "2001:db8:99:e000::")],
        vec![locators(0, &[(Algo::Spf, "2001:db8:9::/48")])],
        None,
    );
    assert_eq!(got, None);
}

/// RFC 9352 §8: an End.X SID whose advertiser has no SRv6 Locator TLV
/// at all is not used.
#[tokio::test]
async fn rfc9352_8_endx_sid_without_any_locator_is_ignored() {
    let got = picked(vec![end_x(Algo::Spf, "2001:db8:9:e000::")], vec![], None);
    assert_eq!(got, None);
}

/// RFC 9352 §8: the locator must match the algorithm of the End.X SID.
/// An algorithm 128 End.X SID inside only the algorithm 0 locator is
/// ignored, and the algorithm 0 End.X SID is used in its place.
#[tokio::test]
async fn rfc9352_8_endx_sid_needs_a_locator_of_its_algorithm() {
    let got = picked(
        vec![
            end_x(Algo::FlexAlgo(128), "2001:db8:9:1::"),
            end_x(Algo::Spf, "2001:db8:9:e000::"),
        ],
        vec![locators(
            0,
            &[
                (Algo::Spf, "2001:db8:9::/48"),
                (Algo::FlexAlgo(128), "2001:db8:a::/48"),
            ],
        )],
        Some(128),
    );
    assert_eq!(got, Some("2001:db8:9:e000::".parse().unwrap()));
}

/// RFC 9352 §8: an algorithm 128 End.X SID inside the algorithm 128
/// locator is preferred when algorithm 128 is asked for.
#[tokio::test]
async fn rfc9352_8_flex_algo_endx_sid_inside_its_locator_is_used() {
    let got = picked(
        vec![
            end_x(Algo::FlexAlgo(128), "2001:db8:a:e000::"),
            end_x(Algo::Spf, "2001:db8:9:e000::"),
        ],
        vec![locators(
            0,
            &[
                (Algo::Spf, "2001:db8:9::/48"),
                (Algo::FlexAlgo(128), "2001:db8:a::/48"),
            ],
        )],
        Some(128),
    );
    assert_eq!(got, Some("2001:db8:a:e000::".parse().unwrap()));
}

/// RFC 9352 §8: the locator must match the topology. The End.X SIDs read
/// here are those of the base topology (MTID 0), so a locator advertised
/// only for MTID 2 does not cover them.
#[tokio::test]
async fn rfc9352_8_endx_sid_needs_a_locator_of_its_topology() {
    let got = picked(
        vec![end_x(Algo::Spf, "2001:db8:9:e000::")],
        vec![locators(2, &[(Algo::Spf, "2001:db8:9::/48")])],
        None,
    );
    assert_eq!(got, None);
}

/// Router 9's link to router 8 in both topologies: `base` in TLV 22 and
/// `mt2` in TLV 222.
fn links(base: &str, mt2: &str) -> Vec<IsisTlv> {
    vec![
        IsisTlv::ExtIsReach(IsisTlvExtIsReach {
            entries: vec![to_router_8(vec![end_x(Algo::Spf, base)])],
        }),
        IsisTlv::MtIsReach(IsisTlvMtIsReach {
            mt: MultiTopologyId::from(2),
            entries: vec![to_router_8(vec![end_x(Algo::Spf, mt2)])],
        }),
    ]
}

/// RFC 9352 §8: End.X SIDs "inherit the topology from the associated
/// neighbor advertisement". A repair takes the End.X SID of its own
/// topology, inside the locator of that topology.
#[tokio::test]
async fn rfc9352_8_a_repair_takes_the_endx_sid_of_its_topology() {
    let mut tlvs = links("2001:db8:9:e000::", "2001:db8:a:e000::");
    tlvs.push(locators(0, &[(Algo::Spf, "2001:db8:9::/48")]));
    tlvs.push(locators(2, &[(Algo::Spf, "2001:db8:a::/48")]));
    assert_eq!(
        picked_for(ReachTopology::Base, tlvs.clone(), None),
        Some("2001:db8:9:e000::".parse().unwrap())
    );
    assert_eq!(
        picked_for(ReachTopology::Mt2, tlvs, None),
        Some("2001:db8:a:e000::".parse().unwrap())
    );
}

/// An advertiser that has its locator in MT 2 only: an MT 2 repair
/// resolves by TLV 222, and one in the base topology does not.
#[tokio::test]
async fn an_mt2_only_locator_serves_mt2_repairs_only() {
    let mut tlvs = links("2001:db8:9:e000::", "2001:db8:9:e000::");
    tlvs.push(locators(2, &[(Algo::Spf, "2001:db8:9::/48")]));
    assert_eq!(
        picked_for(ReachTopology::Mt2, tlvs.clone(), None),
        Some("2001:db8:9:e000::".parse().unwrap())
    );
    assert_eq!(picked_for(ReachTopology::Base, tlvs, None), None);
}

/// zebra-rs up to v26.12.4 has the End.X SID in both TLVs, its locator
/// with MTID 0 only, and the locator prefix in TLV 237. An MT 2 repair
/// falls back to the TLV 22 End.X SID. Without the prefix in MT 2 nothing
/// there leads to the SID, and it is not used.
#[tokio::test]
async fn an_mt2_repair_falls_back_to_a_base_endx_sid_that_mt2_reaches() {
    let mut tlvs = links("2001:db8:9:e000::", "2001:db8:9:e001::");
    tlvs.push(locators(0, &[(Algo::Spf, "2001:db8:9::/48")]));
    let pick =
        |mt2_prefix| picked_with_mt2_prefix(ReachTopology::Mt2, tlvs.clone(), None, mt2_prefix);
    assert_eq!(
        pick(Some("2001:db8:9::/48")),
        Some("2001:db8:9:e000::".parse().unwrap())
    );
    assert_eq!(pick(Some("2001:db8:a::/48")), None);
    assert_eq!(pick(None), None);
}

/// The End SID of router 9 for a repair in `topology`, when it has `base`
/// and `mt2` as its End SIDs and advertises `mt2_prefix` in MT 2.
fn node_sid(
    topology: ReachTopology,
    base: Option<&str>,
    mt2: Option<&str>,
    mt2_prefix: &str,
) -> Option<Ipv6Addr> {
    let end = |sid: &str| crate::isis::srv6::Srv6EndSidInfo {
        sid: sid.parse().unwrap(),
        behavior: Behavior::End,
        structure: None,
    };
    let mut isis = fresh_isis();
    advertise_in_mt2(&mut isis, mt2_prefix);
    isis.srv6_end_map.get_mut(&Level::L2).insert(
        sys(9),
        crate::isis::srv6::Srv6EndSids {
            base: base.map(end),
            mt2: mt2.map(end),
            ..Default::default()
        },
    );
    let vertex = isis.lsp_map.get_mut(&Level::L2).get_sys(&sys(9));
    node_sid_info(&isis.top(), Level::L2, vertex, topology, None).map(|info| info.sid)
}

/// RFC 9352 §7.2: "SRv6 End SIDs inherit the topology/algorithm from the
/// parent locator." A repair takes the End SID of its own topology.
#[tokio::test]
async fn rfc9352_7_2_a_repair_takes_the_end_sid_of_its_topology() {
    let (base, mt2) = (Some("2001:db8:9::"), Some("2001:db8:a::"));
    let pick = |topology| node_sid(topology, base, mt2, "2001:db8:a::/48");
    assert_eq!(pick(ReachTopology::Base), base.map(|s| s.parse().unwrap()));
    assert_eq!(pick(ReachTopology::Mt2), mt2.map(|s| s.parse().unwrap()));
    // An End SID of MT 2 is not one of the base topology.
    assert_eq!(
        node_sid(ReachTopology::Base, None, mt2, "2001:db8:a::/48"),
        None
    );
}

/// Without an End SID in MT 2, an MT 2 repair takes the base topology's
/// when the router's MT 2 prefixes cover it, and no other.
#[tokio::test]
async fn an_mt2_repair_falls_back_to_a_base_end_sid_that_mt2_reaches() {
    let base = Some("2001:db8:9::");
    let pick = |mt2_prefix| node_sid(ReachTopology::Mt2, base, None, mt2_prefix);
    assert_eq!(
        pick("2001:db8:9::/48"),
        Some("2001:db8:9::".parse().unwrap())
    );
    assert_eq!(pick("2001:db8:a::/48"), None);
}

/// The End SID of an algorithm for a repair hop in a topology is the one
/// whose locator is routed there: with MT 2, a locator in both topologies
/// is routed in MT 2 only. Without MT 2 the base topology has them all.
#[tokio::test]
async fn a_flex_algo_repair_takes_the_end_sid_routed_in_its_topology() {
    use crate::isis::srv6::{Srv6AlgoLocs, Srv6EndSidInfo};

    let picked =
        |mt2_enabled: bool, topology: ReachTopology, locators: &[(ReachTopology, &str)]| {
            let mut locs = Srv6AlgoLocs::default();
            for (topology, prefix) in locators {
                let prefix: ipnet::Ipv6Net = prefix.parse().unwrap();
                let end = Srv6EndSidInfo {
                    sid: prefix.addr(),
                    behavior: Behavior::End,
                    structure: None,
                };
                locs.get_mut(*topology).learn(prefix, Some(end));
            }
            let mut isis = fresh_isis();
            isis.config.mt_enabled = mt2_enabled;
            isis.config
                .mt_topologies
                .insert(crate::isis::config::MtId::Ipv6Unicast);
            isis.peer_algo_srv6
                .l2
                .insert(sys(9), [(128, locs)].into_iter().collect());
            let vertex = isis.lsp_map.l2.get_sys(&sys(9));
            node_sid_info(&isis.top(), Level::L2, vertex, topology, Some(128))
                .map(|end| end.sid.to_string())
        };
    let (base, mt2) = (ReachTopology::Base, ReachTopology::Mt2);
    let (a, b) = ("2001:db8:a::/48", "2001:db8:b::/48");
    let sid = |sid: &str| Some(sid.to_string());

    let apart = [(base, a), (mt2, b)];
    assert_eq!(picked(true, base, &apart), sid("2001:db8:a::"));
    assert_eq!(picked(true, mt2, &apart), sid("2001:db8:b::"));

    let both = [(base, a), (mt2, a)];
    assert_eq!(picked(true, base, &both), None);
    assert_eq!(picked(true, mt2, &both), sid("2001:db8:a::"));
    assert_eq!(picked(false, base, &both), sid("2001:db8:a::"));

    assert_eq!(picked(true, mt2, &[(base, a)]), None);
}

#[tokio::test]
async fn endx_follows_the_effective_locator_metric_in_each_topology() {
    for topology in [ReachTopology::Base, ReachTopology::Mt2] {
        for (metric, advertised, usable) in [
            (10, vec![u32::MAX], false),
            (u32::MAX, vec![10], true),
            (u32::MAX, vec![u32::MAX, 10], true),
            (u32::MAX, vec![], false),
        ] {
            let mut db = fresh_isis();
            let key = IsisLspId::new(sys(9), 0, 0);
            let mut tlv = locators(topology.mtid(), &[(Algo::Spf, "2001:db8:9::/48")]);
            let IsisTlv::Srv6(t) = &mut tlv else {
                unreachable!()
            };
            t.locators[0].metric = metric;
            let lsp = IsisLsp {
                lsp_id: key,
                hold_time: 1200,
                tlvs: vec![tlv],
                ..Default::default()
            };
            db.lsdb.l2.map.insert(key, Lsa::new(lsp));
            let reach = match topology {
                ReachTopology::Base => &mut db.reach_map_v6.l2,
                ReachTopology::Mt2 => &mut db.mt2_reach_map_v6.l2,
            };
            reach.insert(
                sys(9),
                advertised
                    .into_iter()
                    .map(|metric| IsisTlvIpv6ReachEntry {
                        metric,
                        flags: Default::default(),
                        prefix: "2001:db8:9::/48".parse().unwrap(),
                        subs: vec![],
                    })
                    .collect(),
            );
            let selected = srv6_locators(&db.top(), Level::L2, &sys(9), topology, topology);
            assert_eq!(!selected.is_empty(), usable, "{topology:?} metric {metric}");
        }
    }
}

#[tokio::test]
async fn mt2_end_uses_its_own_covering_metric_when_base_is_excluded() {
    use isis_packet::{IsisSubSrv6EndSid, IsisTlvMtIpv6Reach};
    let sid = "2001:db8:9::1".parse::<Ipv6Addr>().unwrap();
    let prefix = "2001:db8:9::/48";
    for metric in [10, u32::MAX] {
        let mut db = fresh_isis();
        let mut tlv = locators(0, &[(Algo::Spf, prefix)]);
        let IsisTlv::Srv6(t) = &mut tlv else {
            unreachable!()
        };
        t.locators[0].metric = u32::MAX;
        t.locators[0]
            .subs
            .push(isis_packet::prefix::IsisSubTlv::Srv6EndSid(
                IsisSubSrv6EndSid {
                    flags: 0,
                    behavior: Behavior::End,
                    sid,
                    sub2s: vec![],
                },
            ));
        let key = IsisLspId::new(sys(9), 0, 0);
        let lsp = IsisLsp {
            lsp_id: key,
            hold_time: 1200,
            tlvs: vec![
                tlv,
                IsisTlv::MtIpv6Reach(IsisTlvMtIpv6Reach {
                    mt: MultiTopologyId::from(2),
                    entries: vec![IsisTlvIpv6ReachEntry {
                        metric,
                        prefix: prefix.parse().unwrap(),
                        flags: Default::default(),
                        subs: vec![],
                    }],
                }),
            ],
            ..Default::default()
        };
        db.lsdb.l2.map.insert(key, Lsa::new(lsp));
        crate::isis::lsdb::reread_sys_state(&mut db.top(), Level::L2, &sys(9));
        let vertex = db.lsp_map.l2.get_sys(&sys(9));
        let top = db.top();
        let pick =
            |topology| node_sid_info(&top, Level::L2, vertex, topology, None).map(|end| end.sid);
        assert_eq!(pick(ReachTopology::Base), None);
        assert_eq!(pick(ReachTopology::Mt2), (metric == 10).then_some(sid));
    }
}

#[tokio::test]
async fn mt2_endx_uses_its_own_covering_metric_when_base_is_excluded() {
    let prefix = "2001:db8:9::/48";
    let sid = "2001:db8:9:e000::";
    let mut tlvs = links(sid, "2001:db8:9:e001::");
    let mut tlv = locators(0, &[(Algo::Spf, prefix)]);
    let IsisTlv::Srv6(t) = &mut tlv else {
        unreachable!()
    };
    t.locators[0].metric = u32::MAX;
    tlvs.push(tlv);
    let pick = |topology, p| picked_with_mt2_prefix(topology, tlvs.clone(), None, p);
    assert_eq!(pick(ReachTopology::Base, Some(prefix)), None);
    assert_eq!(pick(ReachTopology::Mt2, None), None);
    assert_eq!(
        pick(ReachTopology::Mt2, Some(prefix)),
        Some(sid.parse().unwrap())
    );
}
