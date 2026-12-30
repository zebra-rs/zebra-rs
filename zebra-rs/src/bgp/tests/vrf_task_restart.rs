//! A commit that changes what a VRF's task is started with (`rd`,
//! `router-id`, `encapsulation`, ...) replaces the task, and the new one
//! starts with no routes. A route is imported when it arrives, so those
//! already held have to be imported again.
use super::vrf_rt_change_review_tests::{fresh_bgp_and_rib, vrf_created};
use super::*;
use crate::bgp::route::{BgpRib, BgpRibType};
use crate::bgp::vrf::BgpGlobalMsg;
use crate::bgp::vrf_config::BgpVrfConfig;
use bgp_packet::{BgpAttr, BgpNexthop, EvpnPrefix, Label, RouteDistinguisher};
use std::collections::BTreeSet;

const PREFIXES: [&str; 2] = ["10.2.0.0/24", "2001:db8:2::/64"];

/// The VRF re-exports what it imports (`inter-as-hybrid`), which shows
/// here what its task holds.
#[tokio::test]
async fn a_task_started_again_imports_the_routes_already_held() {
    let (mut bgp, rib) = fresh_bgp_and_rib();
    Box::leak(Box::new(rib));
    let cfg = BgpVrfConfig {
        rd: Some("65000:4000".parse().unwrap()),
        inter_as_hybrid: true,
        ..Default::default()
    };
    bgp.vrfs.insert("red".to_string(), cfg);
    bgp.apply_vrf_commit_diff();
    vrf_created(&mut bgp, "red", 10, 7);

    let rts = BTreeSet::from(["65000:1".parse::<RouteDistinguisher>().unwrap()]);
    let known = bgp.rib_known_vrfs.get_mut("red").unwrap();
    known.import_rts_v4 = rts.clone();
    known.import_rts_v6 = rts.clone();
    let attr = tag_attr_with_export_rts(
        BgpAttr {
            nexthop: Some(BgpNexthop::Evpn("192.0.2.2".parse().unwrap())),
            ..Default::default()
        },
        &rts,
    );
    for prefix in PREFIXES {
        let held = BgpRib::new(
            2,
            "192.0.2.2".parse().unwrap(),
            BgpRibType::EBGP,
            0,
            0,
            &attr,
            Some(Label::new(100, 0, true)),
            None,
            false,
        );
        let prefix = EvpnPrefix::IpPrefix {
            eth_tag: 0,
            prefix: prefix.parse().unwrap(),
        };
        bgp.local_rib
            .update_evpn("65011:4000".parse().unwrap(), prefix, held);
    }

    bgp.replace_vrf_tasks(vec!["red".to_string()], vec!["red".to_string()]);
    let mut exported = BTreeSet::new();
    while exported.len() < PREFIXES.len() {
        let wait = std::time::Duration::from_secs(5);
        let msg = tokio::time::timeout(wait, bgp.vrf_global_rx.recv()).await;
        match msg.expect("the held routes are imported").unwrap() {
            BgpGlobalMsg::Export { prefix, .. } => {
                exported.insert(prefix.to_string());
            }
            BgpGlobalMsg::ExportV6 { prefix, .. } => {
                exported.insert(prefix.to_string());
            }
            _ => {}
        }
    }
    assert_eq!(exported, PREFIXES.map(String::from).into());
}
