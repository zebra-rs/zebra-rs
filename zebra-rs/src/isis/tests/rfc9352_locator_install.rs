use ipnet::Ipv6Net;

use isis_packet::prefix::IsisSubTlv as PrefixSubTlv;
use isis_packet::prefix::Srv6TlvFlags;
use isis_packet::{Behavior, IsisSubSrv6EndSid, IsisTlvSrv6, Srv6Locator};

use super::*;

struct Learned {
    reach_v6: ReachMapV6,
    mt2_reach_v6: ReachMapV6,
    srv6_end_map: BTreeMap<IsisSysId, crate::isis::srv6::Srv6EndSids>,
    peer_algo_srv6: BTreeMap<IsisSysId, BTreeMap<u8, crate::isis::srv6::Srv6AlgoLocs>>,
}

fn peer() -> IsisSysId {
    IsisSysId {
        id: [0, 0, 0, 0, 0, 12],
    }
}

fn learn(tlvs: Vec<IsisTlv>) -> Learned {
    learn_fragments(vec![tlvs])
}

fn learn_fragments(fragments: Vec<Vec<IsisTlv>>) -> Learned {
    let mut lsdb = Lsdb::default();
    for (fragment, tlvs) in (0u8..).zip(fragments) {
        let lsp = IsisLsp {
            lsp_id: IsisLspId::new(peer(), 0, fragment),
            hold_time: 1200,
            tlvs,
            ..Default::default()
        };
        lsdb.map.insert(lsp.lsp_id, Lsa::new(lsp));
    }

    let mut hostname = Hostname::default();
    let mut label_map = IsisLabelMap::default();
    let mut reach_v4 = ReachMapV4::default();
    let mut reach_v6 = ReachMapV6::default();
    let mut mt_membership: BTreeMap<IsisSysId, BTreeSet<MtId>> = BTreeMap::new();
    let mut mt2_reach_v6 = ReachMapV6::default();
    let mut srv6_end_map = BTreeMap::new();
    let mut peer_fad: BTreeMap<IsisSysId, BTreeMap<u8, IsisSubFlexAlgoDef>> = BTreeMap::new();
    let mut peer_algo_sid: BTreeMap<IsisSysId, BTreeMap<(u8, Ipv4Net), SidLabelValue>> =
        BTreeMap::new();
    let mut peer_algos: BTreeMap<IsisSysId, BTreeSet<u8>> = BTreeMap::new();
    let mut peer_algo_srv6 = BTreeMap::new();
    rebuild_sys_state(
        &lsdb,
        &IsisSysId {
            id: [0, 0, 0, 0, 0, 0xff],
        },
        &peer(),
        SysStateRefs {
            hostname: &mut hostname,
            label_map: &mut label_map,
            reach_v4: &mut reach_v4,
            metric_style: MetricStyle::Wide,
            reach_v6: &mut reach_v6,
            mt_membership: &mut mt_membership,
            mt2_reach_v6: &mut mt2_reach_v6,
            srv6_end_map: &mut srv6_end_map,
            peer_fad: &mut peer_fad,
            peer_algo_sid: &mut peer_algo_sid,
            peer_algos: &mut peer_algos,
            peer_algo_srv6: &mut peer_algo_srv6,
        },
    );
    Learned {
        reach_v6,
        mt2_reach_v6,
        srv6_end_map,
        peer_algo_srv6,
    }
}

fn net(s: &str) -> Ipv6Net {
    s.parse().unwrap()
}

fn end_sid(sid: &str) -> PrefixSubTlv {
    PrefixSubTlv::Srv6EndSid(IsisSubSrv6EndSid {
        flags: 0,
        behavior: Behavior::End,
        sid: sid.parse().unwrap(),
        sub2s: Vec::new(),
    })
}

fn locator(algo: Algo, metric: u32, prefix: &str, subs: Vec<PrefixSubTlv>) -> Srv6Locator {
    Srv6Locator {
        metric,
        flags: 0,
        algo,
        locator: net(prefix),
        subs,
    }
}

fn srv6(mtid: u16, locators: Vec<Srv6Locator>) -> IsisTlv {
    IsisTlv::Srv6(IsisTlvSrv6 {
        flags: Srv6TlvFlags::new().with_mtid(mtid),
        locators,
    })
}

fn ipv6_reach(metric: u32, prefix: &str) -> IsisTlv {
    IsisTlv::Ipv6Reach(IsisTlvIpv6Reach {
        entries: vec![IsisTlvIpv6ReachEntry {
            metric,
            flags: prefix::Ipv6ControlInfo::new(),
            prefix: net(prefix),
            subs: Vec::new(),
        }],
    })
}

fn reach(map: &ReachMapV6) -> Vec<(Ipv6Net, u32, bool)> {
    map.get(&peer())
        .map(|v| {
            v.iter()
                .map(|e| (e.prefix, e.metric, e.flags.dist_up()))
                .collect()
        })
        .unwrap_or_default()
}

fn algo_locators(learned: &Learned, algo: u8) -> Vec<Ipv6Net> {
    learned
        .peer_algo_srv6
        .get(&peer())
        .and_then(|m| m.get(&algo))
        .map(|l| l.base.locators.clone())
        .unwrap_or_default()
}

/// RFC 9352 §5: "Forwarding entries for the locators advertised in the
/// SRv6 Locator TLV MUST be installed in the forwarding plane of
/// receiving SRv6-capable routers when the associated topology/algorithm
/// is supported by the receiving node." A Flex-Algo locator that carries
/// no End SID sub-TLV is still a locator to route to.
#[test]
fn rfc9352_5_flex_algo_locator_without_end_sid_is_learned() {
    let learned = learn(vec![srv6(
        0,
        vec![locator(
            Algo::FlexAlgo(128),
            10,
            "2001:db8:128::/48",
            vec![],
        )],
    )]);
    assert_eq!(algo_locators(&learned, 128), vec![net("2001:db8:128::/48")]);
    let loc = &learned.peer_algo_srv6[&peer()][&128].base;
    assert_eq!(loc.end, None);
}

/// RFC 9352 §5 (same text). Every locator of one algorithm advertised by
/// one node gets a forwarding entry, and the node End SID is the first
/// one advertised under them.
#[test]
fn rfc9352_5_every_locator_of_one_algo_is_learned() {
    let learned = learn(vec![srv6(
        0,
        vec![
            locator(
                Algo::FlexAlgo(128),
                10,
                "2001:db8:128::/48",
                vec![end_sid("2001:db8:128::")],
            ),
            locator(
                Algo::FlexAlgo(128),
                10,
                "2001:db8:129::/48",
                vec![end_sid("2001:db8:129::")],
            ),
        ],
    )]);
    assert_eq!(
        algo_locators(&learned, 128),
        vec![net("2001:db8:128::/48"), net("2001:db8:129::/48")]
    );
    let loc = &learned.peer_algo_srv6[&peer()][&128].base;
    assert_eq!(
        loc.end.as_ref().map(|e| e.sid),
        Some("2001:db8:128::".parse().unwrap())
    );
}

/// RFC 9352 §5: "The processing of the prefix advertised in the SRv6
/// Locator TLV, the calculation of its reachability, and the installation
/// in the forwarding plane follows the process defined for the Prefix
/// Reachability TLV 236 [RFC5308] or TLV 237 [RFC5120]." An algo-0
/// locator advertised only in the SRv6 Locator TLV is a reachable prefix
/// of its advertiser, with the locator's metric.
#[test]
fn rfc9352_5_algo0_locator_only_in_tlv27_is_reachable() {
    let learned = learn(vec![srv6(
        0,
        vec![locator(
            Algo::Spf,
            20,
            "2001:db8:1::/48",
            vec![end_sid("2001:db8:1::")],
        )],
    )]);
    assert_eq!(
        reach(&learned.reach_v6),
        vec![(net("2001:db8:1::/48"), 20, false)]
    );
    assert_eq!(
        node_end_sid(&learned),
        Some("2001:db8:1::".parse().unwrap())
    );
}

/// RFC 9352 §5: "In cases where the same prefix with the same prefix
/// length, Multi-Topology Identifier (MTID), and algorithm is received in
/// both a Prefix Reachability TLV and an SRv6 Locator TLV, the Prefix
/// Reachability advertisement MUST be preferred when installing entries
/// in the forwarding plane."
#[test]
fn rfc9352_5_tlv236_is_preferred_over_tlv27() {
    let learned = learn(vec![
        srv6(0, vec![locator(Algo::Spf, 20, "2001:db8:1::/48", vec![])]),
        ipv6_reach(0, "2001:db8:1::/48"),
    ]);
    assert_eq!(
        reach(&learned.reach_v6),
        vec![(net("2001:db8:1::/48"), 0, false)]
    );
}

/// RFC 9352 §5 (same text): the TLV 237 counterpart is per MTID. A
/// locator of an MTID 2 SRv6 Locator TLV is an MT 2 (IPv6 unicast)
/// prefix, not a prefix of the standard topology.
#[test]
fn rfc9352_5_mtid2_locator_is_an_mt2_prefix() {
    let learned = learn(vec![srv6(
        2,
        vec![locator(Algo::Spf, 20, "2001:db8:2::/48", vec![])],
    )]);
    assert_eq!(
        reach(&learned.mt2_reach_v6),
        vec![(net("2001:db8:2::/48"), 20, false)]
    );
    assert!(reach(&learned.reach_v6).is_empty());
}

/// RFC 9352 §7.1: "D-flag: "up/down bit" as described in Section 4.1 of
/// [RFC5305]." A locator leaked down keeps the up/down bit of the prefix
/// it is processed as, so it ranks as a down route.
#[test]
fn rfc9352_7_1_locator_d_flag_is_the_up_down_bit() {
    let mut loc = locator(Algo::Spf, 20, "2001:db8:1::/48", vec![]);
    loc.flags = 0x80;
    let learned = learn(vec![srv6(0, vec![loc])]);
    assert_eq!(
        reach(&learned.reach_v6),
        vec![(net("2001:db8:1::/48"), 20, true)]
    );
}

fn node_end_sid(learned: &Learned) -> Option<std::net::Ipv6Addr> {
    let ends = learned.srv6_end_map.get(&peer())?;
    ends.base.as_ref().map(|e| e.sid)
}

fn algo_end_sid(learned: &Learned, algo: u8) -> Option<std::net::Ipv6Addr> {
    learned
        .peer_algo_srv6
        .get(&peer())
        .and_then(|m| m.get(&algo))
        .and_then(|l| l.base.end.as_ref())
        .map(|e| e.sid)
}

/// RFC 9352 §7.2: "SRv6 End SIDs that are not allocated from the
/// associated locator MUST be ignored."
#[test]
fn rfc9352_7_2_end_sid_outside_locator_is_ignored() {
    let learned = learn(vec![srv6(
        0,
        vec![locator(
            Algo::Spf,
            10,
            "2001:db8:1::/48",
            vec![end_sid("2001:db8:99::")],
        )],
    )]);
    assert_eq!(node_end_sid(&learned), None);
}

/// RFC 9352 §7.2: an End SID outside the locator is skipped, and one
/// inside it under the same locator is the node End SID.
#[test]
fn rfc9352_7_2_end_sid_inside_locator_wins_over_one_outside() {
    let learned = learn(vec![srv6(
        0,
        vec![locator(
            Algo::Spf,
            10,
            "2001:db8:1::/48",
            vec![end_sid("2001:db8:99::"), end_sid("2001:db8:1::")],
        )],
    )]);
    assert_eq!(
        node_end_sid(&learned),
        Some("2001:db8:1::".parse().unwrap())
    );
}

/// RFC 9352 §7.2: an End SID must come from its own locator, not from
/// another locator the node advertises.
#[test]
fn rfc9352_7_2_end_sid_from_another_locator_is_ignored() {
    let learned = learn(vec![srv6(
        0,
        vec![
            locator(
                Algo::Spf,
                10,
                "2001:db8:1::/48",
                vec![end_sid("2001:db8:2::")],
            ),
            locator(Algo::Spf, 10, "2001:db8:2::/48", Vec::new()),
        ],
    )]);
    assert_eq!(node_end_sid(&learned), None);
}

/// RFC 9352 §7.2: a Flex-Algo locator whose End SID lies outside it is
/// still a locator to route to (§5), with no node End SID.
#[test]
fn rfc9352_7_2_flex_algo_end_sid_outside_locator_is_ignored() {
    let learned = learn(vec![srv6(
        0,
        vec![locator(
            Algo::FlexAlgo(128),
            10,
            "2001:db8:128::/48",
            vec![end_sid("2001:db8:99::")],
        )],
    )]);
    assert_eq!(algo_locators(&learned, 128), vec![net("2001:db8:128::/48")]);
    assert_eq!(algo_end_sid(&learned, 128), None);
}

/// RFC 9352 §7.2: "SRv6 End SIDs inherit the topology/algorithm from the
/// parent locator." A node with a locator in each topology has an End SID
/// in each, whichever TLV comes first.
#[test]
fn rfc9352_7_2_an_end_sid_is_of_the_topology_of_its_locator() {
    let in_topology = |mtid, prefix, sid| {
        let entry = locator(Algo::Spf, 10, prefix, vec![end_sid(sid)]);
        srv6(mtid, vec![entry])
    };
    let base = in_topology(0, "2001:db8:1::/48", "2001:db8:1::");
    let mt2 = in_topology(2, "2001:db8:2::/48", "2001:db8:2::");
    let other = in_topology(3, "2001:db8:3::/48", "2001:db8:3::");
    for tlvs in [
        vec![base.clone(), mt2.clone(), other.clone()],
        vec![other.clone(), mt2, base],
    ] {
        let learned = learn(tlvs);
        let ends = &learned.srv6_end_map[&peer()];
        let sid = |end: &Option<crate::isis::srv6::Srv6EndSidInfo>| end.as_ref().map(|e| e.sid);
        assert_eq!(sid(&ends.base), Some("2001:db8:1::".parse().unwrap()));
        assert_eq!(sid(&ends.mt2), Some("2001:db8:2::".parse().unwrap()));
    }
    assert!(learn(vec![other]).srv6_end_map.is_empty());
}

/// RFC 9350 §14.2: the MTID "associates the locator with a specific
/// topology". A Flex-Algo locator and its End SID are kept under the
/// topology of their TLV, and one of a topology we do not compute is not
/// kept.
#[test]
fn rfc9350_14_2_a_flex_algo_locator_is_of_the_topology_of_its_tlv() {
    let in_topology = |mtid, prefix, sid| {
        let entry = locator(Algo::FlexAlgo(128), 10, prefix, vec![end_sid(sid)]);
        srv6(mtid, vec![entry])
    };
    let learned = learn(vec![
        in_topology(2, "2001:db8:a2::/48", "2001:db8:a2::"),
        in_topology(0, "2001:db8:a0::/48", "2001:db8:a0::"),
    ]);
    let locs = &learned.peer_algo_srv6[&peer()][&128];
    for (loc, prefix, sid) in [
        (&locs.base, "2001:db8:a0::/48", "2001:db8:a0::"),
        (&locs.mt2, "2001:db8:a2::/48", "2001:db8:a2::"),
    ] {
        assert_eq!(loc.locators, vec![net(prefix)]);
        assert_eq!(loc.end.as_ref().map(|e| e.sid), Some(sid.parse().unwrap()));
    }

    let other = learn(vec![in_topology(3, "2001:db8:a3::/48", "2001:db8:a3::")]);
    assert!(other.peer_algo_srv6.is_empty());
}

#[test]
fn excluded_locator_cannot_supply_a_repair_end_sid() {
    let loc = |metric| {
        srv6(
            0,
            vec![locator(
                Algo::Spf,
                metric,
                "2001:db8:1::/48",
                vec![end_sid("2001:db8:1::")],
            )],
        )
    };
    assert!(node_end_sid(&learn(vec![loc(0xfe000001)])).is_none());
    assert!(
        node_end_sid(&learn(vec![
            loc(10),
            ipv6_reach(u32::MAX, "2001:db8:1::/48")
        ]))
        .is_none()
    );
    assert!(node_end_sid(&learn(vec![loc(0xfe000000)])).is_some());
}

#[test]
fn duplicate_ipv6_reach_keeps_an_end_sid_if_any_entry_is_usable() {
    let prefix = "2001:db8:1::/48";
    let sid = "2001:db8:1::";
    for (a, b) in [(u32::MAX, 10), (10, u32::MAX), (u32::MAX, u32::MAX)] {
        let learned = learn(vec![
            srv6(0, vec![locator(Algo::Spf, 10, prefix, vec![end_sid(sid)])]),
            ipv6_reach(a, prefix),
            ipv6_reach(b, prefix),
        ]);
        assert_eq!(node_end_sid(&learned).is_some(), a == 10 || b == 10);
    }
}

#[test]
fn duplicate_locator_fragments_keep_the_usable_copy_in_either_order() {
    let prefix = "2001:db8:1::/48";
    let sid = "2001:db8:1::1";
    for mtid in [0, 2] {
        for sid_metric in [10, u32::MAX, 20] {
            let other = if sid_metric == 10 { u32::MAX } else { 10 };
            for metrics in [[sid_metric, other], [other, sid_metric]] {
                let fragments = metrics
                    .into_iter()
                    .map(|metric| {
                        let subs = if metric == sid_metric {
                            vec![end_sid(sid)]
                        } else {
                            vec![]
                        };
                        vec![srv6(mtid, vec![locator(Algo::Spf, metric, prefix, subs)])]
                    })
                    .collect();
                let learned = learn_fragments(fragments);
                let (map, topology) = if mtid == 0 {
                    (&learned.reach_v6, ReachTopology::Base)
                } else {
                    (&learned.mt2_reach_v6, ReachTopology::Mt2)
                };
                assert_eq!(reach(map), vec![(net(prefix), 10, false)]);
                assert_eq!(
                    learned.srv6_end_map[&peer()].get(topology).unwrap().sid,
                    sid.parse::<std::net::Ipv6Addr>().unwrap()
                );
            }
        }
    }
}
