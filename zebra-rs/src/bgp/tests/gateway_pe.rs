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
    assert!(on.reexport().any());
    assert!(!off.reexport().any());
    let groups = Default::default();
    assert!(runtime_structure_eq(&on, &groups, &on, &groups));
    assert!(!runtime_structure_eq(&off, &groups, &on, &groups));
}

fn rts(list: &[&str]) -> std::collections::BTreeSet<RouteDistinguisher> {
    list.iter().map(|rt| rt.parse().unwrap()).collect()
}

/// The VRF's route targets, as the RIB delivers a commit: the import and
/// export set of VPNv4 / VPNv6, and of EVPN.
fn set_rts(bgp: &mut Bgp, vpn: [&[&str]; 2], evpn: [&[&str]; 2]) {
    bgp.process_rib_msg(RibRx::VrfRouteTargets {
        name: "red".to_string(),
        ipv4_import_rts: rts(vpn[0]),
        ipv4_export_rts: rts(vpn[1]),
        ipv6_import_rts: rts(vpn[0]),
        ipv6_export_rts: rts(vpn[1]),
        mup_import_rts: Default::default(),
        mup_export_rts: Default::default(),
        evpn_import_rts: rts(evpn[0]),
        evpn_export_rts: rts(evpn[1]),
    });
}

fn route_targets(route: &BgpRib) -> Vec<String> {
    let rts = route_rts_from_ecom(&route.attr.ecom);
    rts.iter().map(|rt| rt.to_string()).collect()
}

/// `vrf red evpn route-target export` is for the Type-5 routes, and
/// without it they have those of the address family. A change reaches the
/// routes that are there.
#[tokio::test]
async fn type5_routes_have_the_evpn_route_targets() {
    let mut bgp = exporting(gateway(BgpVrfEncapsulation::Srv6), true);
    let tagged = |bgp: &Bgp, vpn_rt: &str, evpn_rt: &str| {
        for prefix in PREFIXES {
            assert_eq!(route_targets(&vpn(bgp, prefix)), [vpn_rt], "{prefix}");
            let route = type5(bgp, prefix).unwrap();
            assert_eq!(route_targets(&route), [evpn_rt], "{prefix}");
            assert_vxlan(bgp, prefix);
        }
    };
    set_rts(&mut bgp, [&[], &["65000:1"]], [&[], &[]]);
    tagged(&bgp, "65000:1", "65000:1");
    set_rts(&mut bgp, [&[], &["65000:1"]], [&[], &["65000:4000"]]);
    tagged(&bgp, "65000:1", "65000:4000");
    set_rts(&mut bgp, [&[], &["65000:2"]], [&[], &["65000:4000"]]);
    tagged(&bgp, "65000:2", "65000:4000");
    for prefix in PREFIXES {
        export(&mut bgp, "red", prefix);
    }
    tagged(&bgp, "65000:2", "65000:4000");
    set_rts(&mut bgp, [&[], &["65000:2"]], [&[], &[]]);
    tagged(&bgp, "65000:2", "65000:2");
}

/// The Type-5 of a route that came from the core has no VPN route beside
/// it. It is made again all the same when the device or the route targets
/// change, and goes with its own withdraw.
#[tokio::test]
async fn a_type5_needs_no_vpn_route_beside_it() {
    use crate::bgp::vrf::{BgpGlobalMsg, ExportTo};
    let mut bgp = exporting(gateway(BgpVrfEncapsulation::Srv6), true);
    let withdraw = |bgp: &mut Bgp, to: ExportTo| {
        for prefix in PREFIXES {
            let vrf = "red".to_string();
            bgp.process_vrf_global_msg(match prefix.parse().unwrap() {
                ipnet::IpNet::V4(prefix) => BgpGlobalMsg::WithdrawExport { vrf, prefix, to },
                ipnet::IpNet::V6(prefix) => BgpGlobalMsg::WithdrawExportV6 { vrf, prefix, to },
            });
        }
    };
    let vpn_routes = |bgp: &Bgp| {
        let v4 = bgp.shard.v4vpn.get(&rd()).map_or(0, |t| t.0.len());
        let v6 = bgp.shard.v6vpn.get(&rd()).map_or(0, |t| t.0.len());
        v4 + v6
    };
    assert_eq!(vpn_routes(&bgp), 2);
    withdraw(&mut bgp, ExportTo::Vpn);
    assert_eq!(vpn_routes(&bgp), 0);
    for prefix in PREFIXES {
        assert_vxlan(&bgp, prefix);
    }

    set_rts(&mut bgp, [&[], &[]], [&[], &["65000:4000"]]);
    bgp.process_rib_msg(RibRx::VxlanDel { vni: L3VNI });
    assert!(PREFIXES.iter().all(|p| type5(&bgp, p).is_none()));
    device_added(&mut bgp);
    for prefix in PREFIXES {
        assert_vxlan(&bgp, prefix);
        let route = type5(&bgp, prefix).unwrap();
        assert_eq!(route_targets(&route), ["65000:4000"], "{prefix}");
    }
    assert_eq!(vpn_routes(&bgp), 0);

    withdraw(&mut bgp, ExportTo::Evpn);
    assert!(PREFIXES.iter().all(|p| type5(&bgp, p).is_none()));
    // Nothing is left to bring back.
    device_added(&mut bgp);
    assert!(PREFIXES.iter().all(|p| type5(&bgp, p).is_none()));
}

/// The VRF deleted, a Type-5 without a VPN route beside it goes too.
#[tokio::test]
async fn a_type5_goes_with_its_vrf() {
    use crate::bgp::vrf::{BgpGlobalMsg, ExportTo};
    let mut bgp = exporting(gateway(BgpVrfEncapsulation::Srv6), true);
    bgp.process_vrf_global_msg(BgpGlobalMsg::WithdrawExport {
        vrf: "red".to_string(),
        prefix: PREFIXES[0].parse().unwrap(),
        to: ExportTo::Vpn,
    });
    assert!(type5(&bgp, PREFIXES[0]).is_some());
    bgp.vrfs.remove("red");
    bgp.apply_vrf_commit_diff();
    assert!(PREFIXES.iter().all(|p| type5(&bgp, p).is_none()));
}

/// An EVPN route is imported by the EVPN route targets where the VRF has
/// them, a VPN route by those of the address family, and a neighbor is
/// asked for both.
#[test]
fn each_table_is_imported_by_its_own_route_targets() {
    use crate::bgp::vrf::ImportSource::{Evpn, Vpn};
    let mut known = RibKnownVrf {
        import_rts_v4: rts(&["65000:1"]),
        import_rts_v6: rts(&["65000:1"]),
        ..Default::default()
    };
    let imported = |known: &RibKnownVrf, rt: &str, source| {
        let index = BTreeMap::from([("red".to_string(), known.clone())]);
        let ecom = tag_attr_with_export_rts(Default::default(), &rts(&[rt])).ecom;
        let v4 = !import_targets(&index, source, &ecom, None).is_empty();
        let v6 = !import_targets_v6(&index, source, &ecom, None).is_empty();
        assert_eq!(v4, v6);
        v4
    };
    assert!(imported(&known, "65000:1", Vpn));
    assert!(imported(&known, "65000:1", Evpn));

    known.evpn_import_rts = rts(&["65000:4000"]);
    assert!(imported(&known, "65000:1", Vpn));
    assert!(!imported(&known, "65000:1", Evpn));
    assert!(!imported(&known, "65000:4000", Vpn));
    assert!(imported(&known, "65000:4000", Evpn));
    for afi in [bgp_packet::Afi::Ip, bgp_packet::Afi::Ip6] {
        let asked: std::collections::BTreeSet<_> = known.rtc_rts(afi).collect();
        assert_eq!(asked, rts(&["65000:1", "65000:4000"]));
    }
}

/// The task is told of a `domain-id` while it runs: it does not start again,
/// and the routes go out with the domain. With one of the two sides alone,
/// or `inter-as-hybrid`, D-PATH is not used.
#[tokio::test]
async fn a_change_of_the_domains_reaches_the_running_task() {
    use crate::bgp::vrf::{BgpGlobalMsg, DomainIds, ImportSource};
    let mut cfg = gateway(BgpVrfEncapsulation::Srv6);
    let groups = Default::default();
    let ids = DomainIds {
        evpn: Some("6500:1".parse().unwrap()),
        vpn: Some("6500:2".parse().unwrap()),
        local: Some("6500:100".parse().unwrap()),
    };
    let off = cfg.clone();
    cfg.domain_ids = ids;
    assert!(cfg.domains().is_some());
    assert!(runtime_structure_eq(&off, &groups, &cfg, &groups));
    for unused in [
        BgpVrfConfig {
            inter_as_hybrid: true,
            ..cfg.clone()
        },
        BgpVrfConfig {
            gateway_pe: false,
            ..cfg.clone()
        },
    ] {
        assert_eq!(unused.domains(), None);
    }

    let mut bgp = exporting(off.clone(), true);
    let known = bgp.rib_known_vrfs.get_mut("red").unwrap();
    known.import_rts_v4 = rts(&["65000:1"]);
    let label = bgp.vrf_registry["red"].label;
    // A route the task holds, which it exports on a change.
    let held = crate::bgp::vrf::msg::BgpVrfMsg::ImportV4 {
        origin: crate::bgp::vrf::msg::ImportOrigin::Received,
        rd: rd(),
        source: ImportSource::Evpn,
        prefix: "10.9.0.0/24".parse().unwrap(),
        attr: Default::default(),
        label: 0,
        transport: vec![crate::rib::nht::ResolvedNexthop {
            addr: "192.0.2.1".parse().unwrap(),
            ifindex: 2,
            labels: Vec::new(),
            segs: Vec::new(),
            seg_encap: None,
        }],
        via_ibgp: false,
    };
    bgp.vrf_registry["red"].inbox.send(held).unwrap();
    for (after, want) in [(cfg, Some("6500:1:EVPN")), (off, None)] {
        bgp.vrf_commit_baseline.clone_from(&bgp.vrfs);
        bgp.vrfs.insert("red".to_string(), after);
        bgp.apply_vrf_commit_diff();
        loop {
            let wait = std::time::Duration::from_secs(5);
            let msg = tokio::time::timeout(wait, bgp.vrf_global_rx.recv()).await;
            if let BgpGlobalMsg::Export { attr, .. } = msg.expect("an export").unwrap() {
                let d_path = attr.d_path.map(|d| d.to_string());
                if d_path.as_deref() == want {
                    break;
                }
            }
        }
        assert_eq!(bgp.vrf_registry["red"].label, label, "the same task");
    }
}

#[tokio::test]
async fn local_import_type5_never_falls_back_to_the_router_id() {
    use crate::bgp::vrf::{BgpGlobalMsg, Type5Path};
    let mut cfg = gateway(BgpVrfEncapsulation::Vxlan);
    cfg.gateway_pe = false;
    let mut bgp = exporting(cfg, false);
    for prefix in PREFIXES {
        let attr = bgp_packet::BgpAttr {
            med: Some(bgp_packet::Med::new(123)),
            ..Default::default()
        };
        bgp.process_vrf_global_msg(BgpGlobalMsg::LocalType5 {
            vrf: "red".into(),
            prefix: prefix.parse().unwrap(),
            import: Type5Path {
                attr,
                via_ibgp: false,
            },
            other: None,
            label: 99,
        });
        assert!(type5(&bgp, prefix).is_none());
    }
    for _ in 0..2 {
        device_added(&mut bgp);
        set_rts(&mut bgp, [&[], &[]], [&[], &["65000:4000"]]);
        for prefix in PREFIXES {
            assert_vxlan(&bgp, prefix);
            let route = type5(&bgp, prefix).unwrap();
            assert_eq!(route_targets(&route), ["65000:4000"]);
            assert_eq!(route.attr.med.as_ref().unwrap().med, 123);
            assert_ne!(
                vpn(&bgp, prefix).attr.med.as_ref().map(|m| m.med),
                Some(123)
            );
        }
        bgp.process_rib_msg(RibRx::VxlanDel { vni: L3VNI });
        assert!(PREFIXES.iter().all(|p| type5(&bgp, p).is_none()));
    }
}

#[tokio::test]
async fn local_import_no_export_withdraws_only_from_ebgp_and_survives_sync() {
    use crate::bgp::route::{evpn_vtep_tests::peer, route_sync_evpn};
    use crate::bgp::vrf::{BgpGlobalMsg, Type5Path};
    use bgp_packet::CommunityValue;

    let mut bgp = exporting(gateway(BgpVrfEncapsulation::Vxlan), true);
    let (external, _external_rx) = peer(&mut bgp, "10.1.1.1", true);
    let (internal, _internal_rx) = peer(&mut bgp, "10.1.1.2", false);
    let key = EvpnPrefix::IpPrefix {
        eth_tag: 0,
        prefix: PREFIXES[0].parse().unwrap(),
    };
    let advertised = |bgp: &Bgp, id| {
        bgp.peers
            .get_by_idx(id)
            .unwrap()
            .adj_out
            .evpn
            .get(&rd())
            .is_some_and(|t| t.0.contains_key(&key))
    };
    let update = |bgp: &mut Bgp, suppress: bool| {
        let mut communities = vec![65000 << 16 | 1];
        if suppress {
            communities.push(CommunityValue::NO_EXPORT.value());
        }
        bgp.process_vrf_global_msg(BgpGlobalMsg::LocalType5 {
            vrf: "red".into(),
            prefix: PREFIXES[0].parse().unwrap(),
            import: Type5Path {
                attr: bgp_packet::BgpAttr {
                    com: Some(communities.into_iter().collect()),
                    ..Default::default()
                },
                via_ibgp: false,
            },
            other: None,
            label: 0,
        });
    };
    update(&mut bgp, false);
    assert!(advertised(&bgp, external));
    update(&mut bgp, true);
    assert!(!advertised(&bgp, external));
    assert!(advertised(&bgp, internal));

    let (mut joining, _rib) = fresh_bgp_and_rib();
    for (addr, ebgp) in [("10.1.1.3", true), ("10.1.1.4", false)] {
        let (id, _rx) = peer(&mut joining, addr, ebgp);
        route_sync_evpn(
            joining.peers.get_mut_by_idx(id).unwrap(),
            &mut bgp.nht_install_top(),
        );
        assert_eq!(advertised(&joining, id), !ebgp);
    }
    update(&mut bgp, false);
    assert!(advertised(&bgp, external));
}

/// A VRF whose Type-5 routes do not go over VXLAN, or not now, advertises its
/// own network still when a leak it cannot advertise is the best path.
#[tokio::test]
async fn g6_the_own_type5_stays_beside_a_leak_without_vxlan() {
    use crate::bgp::vrf::inst::local_type5_tests::own_then_leak;
    use BgpVrfEncapsulation::{Mpls, Srv6, Vxlan};
    let mut failed = Vec::new();
    for prefix in PREFIXES {
        for (encapsulation, device) in [(Mpls, false), (Srv6, false), (Vxlan, true)] {
            let what = format!("{prefix} {encapsulation:?}");
            let cfg = BgpVrfConfig {
                gateway_pe: false,
                ..gateway(encapsulation)
            };
            let mut bgp = exporting(cfg, device);
            let [own, leak] = own_then_leak(prefix);
            for msg in own {
                bgp.process_vrf_global_msg(msg);
            }
            assert!(type5(&bgp, prefix).is_some(), "control {what}");
            for msg in leak {
                bgp.process_vrf_global_msg(msg);
            }
            vpn(&bgp, prefix);
            if type5(&bgp, prefix).is_none() {
                failed.push(what);
                continue;
            }
            if !device {
                continue;
            }
            // The leak goes over VXLAN; without the device, the own path
            // goes as it did before the leak.
            assert_vxlan(&bgp, prefix);
            bgp.process_rib_msg(crate::rib::api::RibRx::VxlanDel { vni: 4000 });
            if type5(&bgp, prefix).is_none() {
                failed.push(format!("{what}, device gone"));
            }
            device_added(&mut bgp);
            assert_vxlan(&bgp, prefix);
        }
    }
    assert!(failed.is_empty(), "no Type-5: {failed:?}");
}
