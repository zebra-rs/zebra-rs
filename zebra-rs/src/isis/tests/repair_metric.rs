use super::*;
use crate::isis::rib::metric_style_tests::{domain, sys, wide_neighbours, wide_prefixes};
use isis_packet::{
    IsisSubPrefixSid,
    prefix::{IsisSubTlv, PrefixSidFlags},
};

#[tokio::test]
async fn node_segment_skips_an_excluded_prefix() {
    let mut tlv = wide_prefixes(&[("192.0.2.1/32", 0xfe000001), ("192.0.2.2/32", 10)]);
    let IsisTlv::ExtIpReach(t) = &mut tlv else {
        unreachable!()
    };
    for (entry, label) in t.entries.iter_mut().zip([16001, 16002]) {
        entry.subs.push(IsisSubTlv::PrefixSid(IsisSubPrefixSid {
            flags: PrefixSidFlags::new(),
            algo: Algo::Spf,
            sid: SidLabelValue::Label(label),
        }));
    }
    let mut db = domain(
        crate::isis::config::MetricStyle::Wide,
        &[(1, 1, 10)],
        vec![(1, vec![wide_neighbours(&[(0, 10)]), tlv])],
    );
    let vertex = db.lsp_map.get_mut(&Level::L2).get_sys(&sys(1));
    assert_eq!(
        node_sid_label_for_vertex(&db.top(), Level::L2, vertex, None),
        Some(16002)
    );
}
