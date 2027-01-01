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
