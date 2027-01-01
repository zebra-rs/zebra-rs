use super::*;
use crate::isis::graph::two_way_tests::{id, wide};
use crate::isis::inst::commit_and_microloop_gate_tests::fresh_isis;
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

#[tokio::test]
async fn proxy_drains_only_exits_without_a_healthy_alternative() {
    let mut isis = fresh_isis();
    let l1 = isis.lsdb.get_mut(&Level::L1);
    insert(l1, 0, 0, &[1], 10, false);
    insert(l1, 1, 0, &[0], 10, false);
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
