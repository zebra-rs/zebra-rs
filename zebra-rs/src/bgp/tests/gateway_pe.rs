//! `router bgp vrf <name> gateway-pe`: one VRF between an EVPN VXLAN
//! fabric and a VPN core (RFC 10039). Its VPNv4 / VPNv6 routes go as
//! `encapsulation` says, its Type-5 routes over VXLAN.
use super::vrf_rt_change_review_tests::{export, fresh_bgp_and_rib, locator, vrf_created};
use super::*;
use crate::bgp::route::{BgpRib, ORIGINATED_PEER};
use crate::bgp::vrf_config::{BgpVrfConfig, BgpVrfEncapsulation, runtime_structure_eq};
use bgp_packet::{BgpNexthop, EvpnPrefix, RouteDistinguisher};
use std::net::IpAddr;

const RD: &str = "65000:4000";
const L3VNI: u32 = 4000;
const RMAC: [u8; 6] = [2, 0, 0, 0x40, 0, 1];
const PREFIXES: [&str; 2] = ["10.2.0.0/24", "2001:db8:2::/64"];

fn vtep() -> IpAddr {
    "192.0.2.1".parse().unwrap()
}

fn gateway(encapsulation: BgpVrfEncapsulation) -> BgpVrfConfig {
    BgpVrfConfig {
        rd: Some(RD.parse().unwrap()),
        encapsulation,
        gateway_pe: true,
        evpn_advertise_v4: true,
        evpn_advertise_v6: true,
        l3vni: Some(L3VNI),
        router_mac: Some(RMAC),
        ..Default::default()
    }
}

/// An instance with the VRF `red` of `cfg`, which exports [`PREFIXES`].
fn exporting(cfg: BgpVrfConfig, device: bool) -> Bgp {
    let (mut bgp, rib) = fresh_bgp_and_rib();
    Box::leak(Box::new(rib));
    locator(&mut bgp, "fd00:1::/48");
    bgp.vrfs.insert("red".to_string(), cfg);
    bgp.apply_vrf_commit_diff();
    vrf_created(&mut bgp, "red", 10, 7);
    if device {
        device_added(&mut bgp);
    }
    for prefix in PREFIXES {
        export(&mut bgp, "red", prefix);
    }
    bgp
}

fn device_added(bgp: &mut Bgp) {
    bgp.process_rib_msg(RibRx::VxlanAdd {
        vni: L3VNI,
        vtep_local: vtep(),
    });
}

fn rd() -> RouteDistinguisher {
    RD.parse().unwrap()
}

/// The VPNv4 or VPNv6 route of `prefix`.
fn vpn(bgp: &Bgp, prefix: &str) -> BgpRib {
    let ribs = match prefix.parse().unwrap() {
        ipnet::IpNet::V4(p) => bgp.shard.v4vpn[&rd()].0.get(&p).cloned(),
        ipnet::IpNet::V6(p) => bgp.shard.v6vpn[&rd()].0.get(&p).cloned(),
    };
    ribs.unwrap()[0].clone()
}

/// The Type-5 route of `prefix`, if there is one.
fn type5(bgp: &Bgp, prefix: &str) -> Option<BgpRib> {
    let key = EvpnPrefix::IpPrefix {
        eth_tag: 0,
        prefix: prefix.parse().unwrap(),
    };
    let ribs = bgp.local_rib.evpn.get(&rd())?.cands.get(&key)?;
    ribs.iter().find(|r| r.ident == ORIGINATED_PEER).cloned()
}

fn assert_vxlan(bgp: &Bgp, prefix: &str) {
    let route = type5(bgp, prefix).unwrap_or_else(|| panic!("{prefix}: a Type-5"));
    assert_eq!(route.label.unwrap().label, L3VNI, "{prefix}");
    assert_eq!(
        route.attr.nexthop,
        Some(BgpNexthop::Evpn(vtep())),
        "{prefix}"
    );
    assert!(route.attr.prefix_sid.is_none(), "{prefix}: no SID");
    let ecom = route.attr.ecom.as_ref().unwrap();
    let macs = ecom.0.iter().filter(|v| v.is_router_mac()).count();
    assert_eq!(macs, 1, "{prefix}: one router MAC");
}

/// An SRv6 core: the VPN route has the VRF's SID, the Type-5 route the
/// L3VNI, VTEP and router MAC, and no SID.
#[tokio::test]
async fn an_srv6_gateway_sends_its_type5_over_vxlan() {
    let bgp = exporting(gateway(BgpVrfEncapsulation::Srv6), true);
    for prefix in PREFIXES {
        assert!(vpn(&bgp, prefix).attr.prefix_sid.is_some(), "{prefix}");
        assert_vxlan(&bgp, prefix);
    }
}

/// An MPLS core: the VPN route has the VRF's label.
#[tokio::test]
async fn an_mpls_gateway_sends_its_type5_over_vxlan() {
    let bgp = exporting(gateway(BgpVrfEncapsulation::Mpls), true);
    let label = bgp.vrf_registry["red"].label;
    assert_ne!(label, L3VNI);
    for prefix in PREFIXES {
        assert_eq!(vpn(&bgp, prefix).label.unwrap().label, label, "{prefix}");
        assert_vxlan(&bgp, prefix);
    }
}

/// Without the L3VNI's device there is no VTEP, and no Type-5: the fabric
/// is not sent the SID in its place. The routes come and go with the
/// device, and the VPN routes stay.
#[tokio::test]
async fn a_gateway_without_its_vxlan_device_has_no_type5() {
    let mut bgp = exporting(gateway(BgpVrfEncapsulation::Srv6), false);
    let none = |bgp: &Bgp, when: &str| {
        for prefix in PREFIXES {
            assert!(type5(bgp, prefix).is_none(), "{prefix} {when}");
            assert!(vpn(bgp, prefix).attr.prefix_sid.is_some(), "{prefix}");
        }
    };
    none(&bgp, "before the device");

    device_added(&mut bgp);
    for prefix in PREFIXES {
        assert_vxlan(&bgp, prefix);
    }

    bgp.process_rib_msg(RibRx::VxlanDel { vni: L3VNI });
    none(&bgp, "after the device");
}

/// An SRv6 VRF that is no gateway keeps its SID in both routes.
#[tokio::test]
async fn an_ordinary_srv6_vrf_keeps_the_sid_in_its_type5() {
    let mut cfg = gateway(BgpVrfEncapsulation::Srv6);
    cfg.gateway_pe = false;
    let bgp = exporting(cfg, true);
    for prefix in PREFIXES {
        let route = type5(&bgp, prefix).unwrap();
        assert!(route.attr.prefix_sid.is_some(), "{prefix}");
        assert_ne!(route.attr.nexthop, Some(BgpNexthop::Evpn(vtep())));
    }
}

/// The setting makes the VRF re-export what it imports, and a change of it
/// starts the VRF's task again, which reads it once.
#[test]
fn the_setting_re_exports_and_restarts_the_task() {
    let on = gateway(BgpVrfEncapsulation::Srv6);
    let mut off = on.clone();
    off.gateway_pe = false;
    assert!(on.reexports_imports());
    assert!(!off.reexports_imports());
    let groups = Default::default();
    assert!(runtime_structure_eq(&on, &groups, &on, &groups));
    assert!(!runtime_structure_eq(&off, &groups, &on, &groups));
}
