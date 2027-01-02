//! What an `inter-as-hybrid` VRF (Inter-AS Option AB) exports of the VPN
//! routes that iBGP peers sent. A second ASBR of the AS makes a route of its
//! own from the one the other AS sent, and each ASBR imports the other's.
//! Neither may send iBGP peers a route that stands on the other's copy.
use bgp_packet::{As4Path, BgpAttr, LocalPref, Med};
use std::str::FromStr;

use super::ImportSource::{Evpn, Vpn};
use super::gateway_pe_tests::{PREFIXES, Vrf, gateway};
use super::*;

/// From the other AS, and the other ASBR's copy of that.
const REMOTE: &str = "65001:104";
const COPY: &str = "65000:102";

fn hybrid() -> Reexport {
    Reexport {
        inter_as_hybrid: true,
        gateway_pe: false,
    }
}

fn med(med: u32) -> BgpAttr {
    BgpAttr {
        med: Some(Med::new(med)),
        ..Default::default()
    }
}

/// The export to the VPN table since: its MED and whether it is kept from
/// iBGP peers, or `None` for a withdrawal. The last one counts.
fn vpn(red: &mut Vrf) -> Option<(u32, bool)> {
    let mut last = Err("nothing exported");
    while let Ok(msg) = red.global.try_recv() {
        match msg {
            BgpGlobalMsg::Export {
                to, attr, via_ibgp, ..
            }
            | BgpGlobalMsg::ExportV6 {
                to, attr, via_ibgp, ..
            } if to.vpn() => last = Ok(Some((attr.med.map_or(0, |m| m.med), via_ibgp))),
            BgpGlobalMsg::WithdrawExport { to, .. } | BgpGlobalMsg::WithdrawExportV6 { to, .. }
                if to.vpn() =>
            {
                last = Ok(None)
            }
            _ => {}
        }
    }
    last.unwrap()
}

/// The path from the other AS is exported to all, also where the copy is the
/// better one, in either order. With that path gone the copy is exported for
/// eBGP peers alone.
#[tokio::test]
async fn the_path_of_the_other_as_goes_before_the_other_asbrs_copy() {
    for prefix in PREFIXES {
        // The MED of the copy: better than the other, the same, and worse.
        for copy in [60, 70, 80] {
            for copy_first in [false, true] {
                let what = format!("{prefix} {copy} {copy_first}");
                let mut red = Vrf::new(hybrid());
                if copy_first {
                    red.import_via(COPY, Vpn, prefix, med(copy), true);
                    assert_eq!(vpn(&mut red), Some((copy, true)), "{what}");
                }
                red.import_via(REMOTE, Vpn, prefix, med(70), false);
                assert_eq!(vpn(&mut red), Some((70, false)), "{what}");
                if !copy_first {
                    red.import_via(COPY, Vpn, prefix, med(copy), true);
                    assert_eq!(vpn(&mut red), Some((70, false)), "{what}");
                }
                red.withdraw_import(REMOTE, Vpn, prefix);
                assert_eq!(vpn(&mut red), Some((copy, true)), "{what}");
                red.withdraw_import(COPY, Vpn, prefix);
                assert_eq!(vpn(&mut red), None, "{what}");
            }
        }
    }
}

/// A route of the VRF's own, or one from the fabric, goes to all as well.
#[tokio::test]
async fn an_own_route_and_one_from_the_fabric_go_before_the_copy() {
    let preferred = BgpAttr {
        local_pref: Some(LocalPref::new(200)),
        ..med(60)
    };
    for prefix in PREFIXES {
        let mut red = Vrf::new(hybrid());
        red.import_via(COPY, Vpn, prefix, preferred.clone(), true);
        assert_eq!(vpn(&mut red), Some((60, true)), "{prefix}");
        red.network(prefix, true);
        assert_eq!(vpn(&mut red), Some((0, false)), "{prefix}");
        red.network(prefix, false);
        assert_eq!(vpn(&mut red), Some((60, true)), "{prefix}");

        // An iBGP peer sends these too, but not as a VPN route.
        red.import_via("65000:110", Evpn, prefix, med(75), true);
        assert_eq!(vpn(&mut red), Some((75, false)), "{prefix}");
    }
}

/// The other VRFs export as before: an ordinary one and a gateway do not
/// export a VPN import to the VPN table at all.
#[tokio::test]
async fn other_vrfs_do_not_export_the_copy() {
    for reexport in [Reexport::default(), gateway()] {
        for prefix in PREFIXES {
            let mut red = Vrf::new(reexport);
            red.network(prefix, true);
            assert_eq!(vpn(&mut red), Some((0, false)), "{prefix} {reexport:?}");
            red.import_via(COPY, Vpn, prefix, med(60), true);
            red.network(prefix, false);
            assert_eq!(vpn(&mut red), None, "{prefix} {reexport:?}");
        }
    }
}

/// `always-compare-med` picks another of two paths from other ASes, while
/// the best path, the other ASBR's copy, stays: the export follows.
#[tokio::test]
async fn a_med_policy_change_reaches_the_path_behind_the_copy() {
    let path = |aspath: &str, med_value, local_pref| BgpAttr {
        aspath: Some(As4Path::from_str(aspath).unwrap()),
        local_pref: Some(LocalPref::new(local_pref)),
        ..med(med_value)
    };
    for prefix in PREFIXES {
        let mut red = Vrf::new(hybrid());
        red.import_via(REMOTE, Vpn, prefix, path("65001", 80, 100), false);
        red.import_via("65002:1", Vpn, prefix, path("65002", 70, 100), false);
        red.import_via(COPY, Vpn, prefix, path("65001", 90, 200), true);
        let (first, _) = vpn(&mut red).unwrap();
        assert_eq!(first, 80, "{prefix}: the first one, without the MED");

        let always = MedPolicy {
            always_compare: true,
            ..Default::default()
        };
        red.vrf
            .process_global_msg(super::super::msg::BgpVrfMsg::ReselectMed(always));
        assert_eq!(vpn(&mut red), Some((70, false)), "{prefix}");
    }
}
