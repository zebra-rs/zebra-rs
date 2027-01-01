use super::lifetime_tests::{both, links_of_each_graph};
use super::two_way_tests::{US, id, isis};
use super::*;
use isis_packet::{IsisTlvMultiTopology, MultiTopologyId};

#[tokio::test]
async fn overload_is_per_topology_and_applies_to_all_fragments() {
    let r = (9, 0);
    let far = (8, 0);
    let mut db = isis(
        MetricStyle::Wide,
        vec![
            (US, 0, both(&[r])),
            (r, 0, both(&[US])),
            (r, 1, both(&[far])),
            (far, 0, both(&[r])),
        ],
        &[],
    );
    let all = BTreeSet::from([(US, r), (r, US), (r, far), (far, r)]);
    let leaf = BTreeSet::from([(US, r), (far, r)]);
    for node in [US, r] {
        let key = IsisLspId::from_neighbor_id(id(node), 0);
        let lsp = &mut db.lsdb.get_mut(&Level::L2).map.get_mut(&key).unwrap().lsp;
        lsp.types = lsp.types.with_ol_bits(true);
    }
    assert_eq!(
        links_of_each_graph(&mut db),
        [leaf.clone(), all.clone(), leaf.clone()]
    );
    let (g, source, _) = graph(&mut db.top(), Level::L2);
    let tree = spf::spf(&g, source.unwrap(), &spf::SpfOpt::full_path());
    assert_eq!(tree.len(), 2);
    assert_eq!(g.values().map(|v| v.ilinks.len()).sum::<usize>(), 2);
    let key = IsisLspId::from_neighbor_id(id(r), 0);
    let lsp = &mut db.lsdb.get_mut(&Level::L2).map.get_mut(&key).unwrap().lsp;
    lsp.types = lsp.types.with_ol_bits(false);
    lsp.tlvs.push(IsisTlv::MultiTopology(IsisTlvMultiTopology {
        entries: vec![MultiTopologyId::from(0x8002)],
    }));
    assert_eq!(links_of_each_graph(&mut db), [all.clone(), leaf, all]);
}
