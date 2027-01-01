use super::*;
use crate::isis::config::MetricStyle;
use crate::isis::graph::two_way_tests::isis;
use crate::isis::graph::two_way_tests::{id, wide};
use crate::isis::lsdb::Lsa;
use isis_packet::IsisLsp;

fn sys(n: u8) -> IsisSysId {
    id((n, 0)).sys_id()
}

fn insert(db: &mut Lsdb, from: u8, fragment: u8, to: &[u8], metric: u32, ol: bool) {
    let mut tlv = wide(&to.iter().map(|n| (*n, 0)).collect::<Vec<_>>());
    if let IsisTlv::ExtIsReach(t) = &mut tlv {
        for e in &mut t.entries {
            e.metric = metric;
        }
    }
    let key = IsisLspId::new(sys(from), 0, fragment);
    let mut lsp = IsisLsp {
        lsp_id: key,
        hold_time: 1200,
        tlvs: vec![tlv],
        ..Default::default()
    };
    lsp.types = lsp.types.with_ol_bits(ol);
    db.map.insert(key, Lsa::new(lsp));
}

#[test]
fn both_candidates_see_the_same_component_during_a_drain() {
    let mut db = Lsdb::default();
    insert(&mut db, 0, 0, &[1], 10, false);
    insert(&mut db, 1, 0, &[0], 10, true);
    insert(&mut db, 1, 1, &[2], 10, false);
    insert(&mut db, 2, 0, &[1, 3], 0xffffff, false);
    insert(&mut db, 3, 0, &[], 10, false);
    for candidate in [0, 2] {
        assert_eq!(
            l1_reachable(&db, sys(candidate)),
            BTreeSet::from([sys(0), sys(1), sys(2)])
        );
    }
    db.map
        .get_mut(&IsisLspId::new(sys(1), 0, 0))
        .unwrap()
        .lsp
        .hold_time = 0;
    assert_eq!(l1_reachable(&db, sys(2)), BTreeSet::from([sys(2)]));
}

fn line() -> Isis {
    let mut db = isis(
        MetricStyle::Wide,
        vec![
            ((0, 0), 0, vec![wide(&[(1, 0)])]),
            ((1, 0), 0, vec![wide(&[(0, 0), (2, 0)])]),
            ((2, 0), 0, vec![wide(&[(1, 0)])]),
        ],
        &[],
    );
    db.lsdb.l1 = std::mem::take(&mut db.lsdb.l2);
    for link in db.links.map.values_mut() {
        link.state.adj.l1 = link.state.adj.l2.take();
    }
    db
}

fn run_l1(db: &mut Isis) {
    let (graph, root, _) = crate::isis::graph::graph(&mut db.top(), Level::L1);
    db.spf_result.l1 = Some(crate::spf::spf(
        &graph,
        root.unwrap(),
        &crate::spf::SpfOpt::default(),
    ));
}

#[tokio::test]
async fn proxy_drains_only_exits_without_a_healthy_alternative() {
    let mut isis = line();
    run_l1(&mut isis);
    let l2 = isis.lsdb.get_mut(&Level::L2);
    insert(l2, 0, 0, &[8], 100, false);
    insert(l2, 1, 0, &[], 10, true);
    insert(l2, 1, 1, &[8, 9], 10, false);
    let proxy = proxy_generate(&mut isis.top(), sys(10), None, None);
    let costs: BTreeMap<_, _> = proxy
        .iter()
        .flat_map(|lsp| crate::isis::graph::ReachTopology::Base.entries(lsp))
        .map(|e| (e.neighbor_id.sys_id(), e.metric))
        .collect();
    assert_eq!(costs, BTreeMap::from([(sys(8), 100), (sys(9), 0xffffff)]));
}

#[tokio::test]
async fn proxy_contributions_follow_forwarding_while_election_follows_flooding() {
    use isis_packet::{IsisTlvExtIpReach, IsisTlvExtIpReachEntry};
    let mut db = line();
    insert(&mut db.lsdb.l2, 2, 0, &[9], 10, false);
    let prefix = "192.0.2.2/32".parse().unwrap();
    db.lsdb
        .l1
        .map
        .get_mut(&IsisLspId::new(sys(2), 0, 0))
        .unwrap()
        .lsp
        .tlvs
        .push(IsisTlv::ExtIpReach(IsisTlvExtIpReach {
            entries: vec![IsisTlvExtIpReachEntry {
                prefix,
                metric: 10,
                flags: isis_packet::prefix::Ipv4ControlInfo::new(),
                subs: vec![],
            }],
        }));
    for overloaded in [false, true, false] {
        let b = &mut db
            .lsdb
            .l1
            .map
            .get_mut(&IsisLspId::new(sys(1), 0, 0))
            .unwrap()
            .lsp;
        b.types = b.types.with_ol_bits(overloaded);
        run_l1(&mut db);
        assert!(l1_reachable(&db.lsdb.l1, sys(0)).contains(&sys(2)));
        let proxy = proxy_generate(&mut db.top(), sys(10), None, None);
        let exit=proxy.iter().flat_map(|l|&l.tlvs).any(|t|matches!(t,IsisTlv::ExtIsReach(t) if t.entries.iter().any(|e|e.neighbor_id.sys_id()==sys(9))));
        let advertised = proxy.iter().flat_map(|l| &l.tlvs).any(
            |t| matches!(t,IsisTlv::ExtIpReach(t) if t.entries.iter().any(|e|e.prefix==prefix)),
        );
        assert_eq!((exit, advertised), (!overloaded, !overloaded));
    }
}
