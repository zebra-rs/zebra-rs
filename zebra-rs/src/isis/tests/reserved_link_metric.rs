use super::lifetime_tests::{both, links_of_each_graph};
use super::two_way_tests::{US, isis};
use super::*;

#[tokio::test]
async fn only_the_direction_at_maximum_cost_is_excluded() {
    let a = (9, 0);
    let b = (8, 0);
    for metric in [MAX_LINK_METRIC - 1, MAX_LINK_METRIC] {
        let mut advertised = both(&[US, b]);
        for tlv in &mut advertised {
            let entries = match tlv {
                IsisTlv::ExtIsReach(tlv) => &mut tlv.entries,
                IsisTlv::MtIsReach(tlv) => &mut tlv.entries,
                _ => unreachable!(),
            };
            entries[1].metric = metric;
        }
        let mut db = isis(
            MetricStyle::Wide,
            vec![(US, 0, both(&[a])), (a, 0, advertised), (b, 0, both(&[a]))],
            &[],
        );
        let mut expected = BTreeSet::from([(US, a), (a, US), (b, a)]);
        if metric < MAX_LINK_METRIC {
            expected.insert((a, b));
        }
        for actual in links_of_each_graph(&mut db) {
            assert_eq!(actual, expected);
        }
        let (g, _, _) = graph(&mut db.top(), Level::L2);
        assert_eq!(
            g.values().map(|v| v.ilinks.len()).sum::<usize>(),
            expected.len()
        );
    }
}

#[test]
fn area_proxy_preserves_the_exclusion_before_packing() {
    for intra in [false, true] {
        assert_eq!(proxy_metric(MAX_LINK_METRIC, intra), MAX_LINK_METRIC);
        assert_ne!(proxy_metric(MAX_LINK_METRIC - 1, intra), MAX_LINK_METRIC);
    }
}

#[test]
fn an_old_configuration_cannot_wrap_the_wire_cost() {
    let mut cfg = crate::isis::link::LinkConfig {
        metric: Some(u32::MAX),
        ..Default::default()
    };
    assert_eq!(cfg.metric(), MAX_LINK_METRIC);
    cfg.mt_metrics
        .insert(MtId::Ipv6Unicast, MAX_LINK_METRIC + 1);
    assert_eq!(cfg.mt_metric(MtId::Ipv6Unicast), MAX_LINK_METRIC);
    assert_eq!(proxy_metric(u32::MAX, false), MAX_LINK_METRIC);
}

#[test]
fn transition_keeps_the_wide_exclusion_when_tlv_2_is_present() {
    use super::two_way_tests::listed;
    let mut tlvs = listed(MetricStyle::Transition, &[(1, 0)]);
    for tlv in &mut tlvs {
        match tlv {
            IsisTlv::ExtIsReach(t) => t.entries[0].metric = MAX_LINK_METRIC,
            IsisTlv::IsReach(t) => t.entries[0].metric = 63,
            _ => unreachable!(),
        }
    }
    let lsp = IsisLsp {
        tlvs,
        ..Default::default()
    };
    for style in [
        MetricStyle::Transition,
        MetricStyle::WideTransition,
        MetricStyle::NarrowTransition,
    ] {
        let base = BaseTopology::read(style, std::iter::once(&lsp));
        assert_eq!(base.entries(&lsp.lsp_id)[0].metric, MAX_LINK_METRIC);
    }
    let narrow = BaseTopology::read(MetricStyle::Narrow, std::iter::once(&lsp));
    assert_eq!(narrow.entries(&lsp.lsp_id)[0].metric, 63);
}

#[test]
fn a_packed_inter_area_cost_may_exceed_24_bits() {
    let cost = proxy_metric(300, false);
    assert!(cost > MAX_LINK_METRIC);
    let mut g = spf::Graph::new();
    let mut v = spf::Vertex::new_node("edge", 1);
    v.olinks.push(spf::Link::with_id(1, 2, cost, 0));
    g.insert(1, v);
    retain_two_way(&mut g, &ReportedLinks::from([(2, 1)]), FadMetricType::Igp);
    assert_eq!(g[&1].olinks.len(), 1);
}
