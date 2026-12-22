use isis_packet::neigh::IsisSubSrv6EndXSid;
use isis_packet::prefix::Srv6TlvFlags;
use isis_packet::{
    Behavior, IsisLsp, IsisLspId, IsisTlvExtIsReach, IsisTlvExtIsReachEntry, IsisTlvSrv6,
    Srv6Locator,
};

use super::*;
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
    let key = IsisLspId::new(sys(9), 0, 0);
    let mut tlvs = vec![IsisTlv::ExtIsReach(IsisTlvExtIsReach {
        entries: vec![IsisTlvExtIsReachEntry {
            neighbor_id: IsisNeighborId::from_sys_id(&sys(8), 0),
            metric: 10,
            subs: end_xs,
        }],
    })];
    tlvs.extend(srv6);
    let lsp = IsisLsp {
        lsp_id: key,
        hold_time: 1200,
        tlvs,
        ..Default::default()
    };
    let mut isis = fresh_isis();
    isis.lsdb.get_mut(&Level::L2).map.insert(key, Lsa::new(lsp));
    let from = isis.lsp_map.get_mut(&Level::L2).get_sys(&sys(9));
    let to = isis.lsp_map.get_mut(&Level::L2).get_sys(&sys(8));
    let top = isis.top();
    srv6_endx_sid_for_link(&top, Level::L2, from, to, None, want).map(|info| info.sid)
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
