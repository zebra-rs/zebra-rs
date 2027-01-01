use super::metric_style_tests::lan;
use crate::isis::config::MetricStyle;
use crate::isis::level::Level;
use crate::isis::lsp::{dis_generate, lsp_generate};

#[tokio::test]
async fn overloaded_dis_only_marks_its_router_lsp() {
    for overloaded in [false, true] {
        let (mut isis, lan_id) = lan(MetricStyle::Wide);
        isis.overloaded = overloaded;
        let router = lsp_generate(&mut isis.top(), Level::L2, None);
        assert_eq!(router[0].types.ol_bits(), overloaded);
        let fragments = dis_generate(&mut isis.top(), Level::L2, 7, None);
        assert!(!fragments.is_empty());
        for fragment in fragments {
            assert_eq!(fragment.lsp_id.neighbor_id(), lan_id);
            assert!(!fragment.types.ol_bits());
            assert_eq!(fragment.types.is_bits(), router[0].types.is_bits());
        }
    }
}
