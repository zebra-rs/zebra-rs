use super::vrf_rt_change_review_tests::fresh_bgp_and_rib;
use crate::config::{Args, ConfigOp, test_support};

#[tokio::test]
async fn local_vrf_sources_round_trip_and_self_import_is_rejected() {
    let path = std::env::temp_dir().join(format!("local-vrf-{}", std::process::id()));
    let cm = test_support::manager(&path, vec![], Default::default());
    let lines = [
        "set router bgp vrf red afi-safi ipv4 import-vrf blue",
        "set router bgp vrf red afi-safi ipv4 import-vrf green",
        "set router bgp vrf red afi-safi ipv6 import-vrf blue",
        "set router bgp vrf blue afi-safi ipv4 import-vrf red",
        "set policy SELECT entry 10 match source-vrf blue",
        "set policy SELECT entry 10 action permit",
        "set router bgp vrf red afi-safi ipv4 policy import SELECT",
    ];
    test_support::commit(&cm, &lines);
    let running = test_support::running(&cm);
    for line in lines {
        assert!(running.contains(&line[4..]), "{running}");
    }
    for af in ["ipv4", "ipv6"] {
        let binding = format!("router bgp vrf red afi-safi {af} import-vrf red");
        test_support::edit(&cm, &format!("set {binding}"));
        let err = cm.commit_config().unwrap_err();
        assert!(err.to_string().contains("cannot import itself"), "{err}");
        assert_eq!(test_support::running(&cm), running);
        test_support::edit(&cm, &format!("delete {binding}"));
    }
    test_support::commit(
        &cm,
        &["delete router bgp vrf red afi-safi ipv4 import-vrf blue"],
    );
    let remaining = test_support::running(&cm);
    assert!(!remaining.contains(&lines[0][4..]));
    assert!(remaining.contains(&lines[1][4..]));
    assert!(remaining.contains(&lines[2][4..]));
}

#[tokio::test]
async fn local_vrf_callbacks_keep_sources_per_family() {
    let (mut bgp, _rib) = fresh_bgp_and_rib();
    let mut change = |af: &str, source: &str, op| {
        let path = format!("/router/bgp/vrf/afi-safi/{af}/import-vrf");
        let args = Args(["red".into(), source.into()].into());
        let callback = bgp.callbacks[&path];
        callback(&mut bgp, args, op)
    };
    change("ipv4", "blue", ConfigOp::Set).unwrap();
    change("ipv4", "green", ConfigOp::Set).unwrap();
    change("ipv6", "blue", ConfigOp::Set).unwrap();
    change("ipv4", "blue", ConfigOp::Delete).unwrap();
    assert!(change("ipv6", "red", ConfigOp::Set).is_none());
    let red = &bgp.vrfs["red"];
    assert_eq!(
        red.ipv4_unicast.as_ref().unwrap().import_vrfs,
        ["green".to_string()].into()
    );
    assert_eq!(
        red.ipv6_unicast.as_ref().unwrap().import_vrfs,
        ["blue".to_string()].into()
    );
    assert_eq!(bgp.vrfs.len(), 1);
}

use super::vrf_rt_change_review_tests::add_vrf;
use crate::bgp::vrf::{BgpGlobalMsg, inst::tests::export_test_vrf, msg::BgpVrfMsg};

#[tokio::test]
async fn deleting_a_subscriber_prioritizes_closing_sessions() {
    deletion_order(false).await;
    deletion_order(true).await;
}

async fn deletion_order(source_first: bool) {
    let (mut bgp, _rib) = fresh_bgp_and_rib();
    let mut red = add_vrf(&mut bgp, "red", "65000:1", Default::default());
    let mut blue = add_vrf(&mut bgp, "blue", "65000:2", Default::default());
    bgp.vrfs
        .get_mut("blue")
        .unwrap()
        .ipv4_unicast
        .get_or_insert_default()
        .import_vrfs
        .insert("red".into());
    bgp.reconcile_local_imports();
    let (mut src, mut rx) = export_test_vrf("red", 10);
    src.process_global_msg(red.try_recv().unwrap());
    src.originate_self_network_v4("10.1.0.0/24".parse().unwrap());
    src.publish_local_changes();
    while let Ok(msg) = rx.try_recv() {
        if let BgpGlobalMsg::Local(update) = msg {
            bgp.local_imports.publish(update);
        }
    }
    assert!(matches!(
        blue.try_recv(),
        Ok(BgpVrfMsg::LocalImport { path: Some(_), .. })
    ));
    if source_first {
        let (hold, _released) = crate::rib::api::vrf_hold();
        bgp.process_rib_msg(crate::rib::api::RibRx::VrfGoing {
            name: "red".into(),
            hold,
        });
    }
    let (hold, _released) = crate::rib::api::vrf_hold();
    bgp.process_rib_msg(crate::rib::api::RibRx::VrfGoing {
        name: "blue".into(),
        hold,
    });
    assert!(matches!(
        blue.recv().await,
        Some(BgpVrfMsg::VrfGoing { .. })
    ));
    if source_first {
        assert!(matches!(
            blue.try_recv(),
            Ok(BgpVrfMsg::LocalImport { path: None, .. })
        ));
    }
    assert!(
        blue.try_recv().is_err(),
        "no per-prefix cleanup for a departing subscriber"
    );
}

#[tokio::test]
#[ignore = "changes process-wide MED policy, run alone"]
async fn med_change_reselects_vrf_paths_and_notifies_subscribers() {
    use crate::bgp::route::{BgpRib, BgpRibType, MedPolicy};
    use bgp_packet::{As4Path, BgpAttr, Med};
    use std::str::FromStr;
    struct Restore(MedPolicy);
    impl Drop for Restore {
        fn drop(&mut self) {
            self.0.install();
        }
    }
    let _restore = Restore(MedPolicy::current());
    MedPolicy::default().install();
    let (mut bgp, _rib) = fresh_bgp_and_rib();
    let mut red = add_vrf(&mut bgp, "red", "65000:1", Default::default());
    let (mut src, mut rx) = export_test_vrf("red", 10);
    let p = "10.1.0.0/24".parse().unwrap();
    let p6 = "2001:db8:1::/64".parse().unwrap();
    for (id, asn, med) in [(1, "65001", 100), (2, "65002", 50)] {
        let attr = BgpAttr {
            aspath: Some(As4Path::from_str(asn).unwrap()),
            med: Some(Med::new(med)),
            ..Default::default()
        };
        let rib = BgpRib::new(
            id,
            format!("192.0.2.{id}").parse().unwrap(),
            BgpRibType::EBGP,
            0,
            0,
            &attr,
            None,
            None,
            false,
        );
        src.shard.v4.update(p, rib.clone());
        src.shard.v6.update(p6, rib);
    }
    assert_eq!(src.shard.v4.1.get(&p).unwrap().ident, 1);
    assert_eq!(src.shard.v6.1.get(&p6).unwrap().ident, 1);
    for family in [
        crate::bgp::vrf::local::Family::V4,
        crate::bgp::vrf::local::Family::V6,
    ] {
        src.process_global_msg(BgpVrfMsg::LocalWatch {
            family,
            generation: Some(1),
        });
    }
    src.publish_local_changes();
    while rx.try_recv().is_ok() {}
    MedPolicy {
        always_compare: true,
        ..Default::default()
    }
    .install();
    // An import queued ahead of ReselectMed already selects with the
    // new policy. Ordinary imports do not refresh the VPN export.
    src.process_global_msg(BgpVrfMsg::ImportV4 {
        origin: crate::bgp::vrf::msg::ImportOrigin::Received,
        rd: "65000:9".parse().unwrap(),
        source: crate::bgp::vrf::ImportSource::Vpn,
        prefix: p,
        attr: BgpAttr {
            aspath: Some(As4Path::from_str("65003 65004").unwrap()),
            ..Default::default()
        },
        label: 42,
        transport: vec![],
    });
    assert_eq!(src.shard.v4.1.get(&p).unwrap().ident, 2);
    assert!(rx.try_recv().is_err());
    bgp.bestpath_recompute_all();
    while let Ok(msg) = red.try_recv() {
        src.process_global_msg(msg);
    }
    src.publish_local_changes();
    assert_eq!(src.shard.v4.1.get(&p).unwrap().ident, 2);
    assert_eq!(src.shard.v6.1.get(&p6).unwrap().ident, 2);
    let (mut exports, mut publications) = (0, 0);
    while let Ok(msg) = rx.try_recv() {
        match msg {
            BgpGlobalMsg::Export { attr, .. } | BgpGlobalMsg::ExportV6 { attr, .. } => {
                assert_eq!(attr.med, Some(Med::new(50)));
                exports += 1;
            }
            BgpGlobalMsg::Local(_) => publications += 1,
            _ => {}
        }
    }
    assert_eq!((exports, publications), (2, 2));

    // Both paths have a MED. Changing how a missing MED is handled
    // must not replay the VPN exports or CE updates.
    MedPolicy {
        always_compare: true,
        missing_as_worst: true,
    }
    .install();
    bgp.bestpath_recompute_all();
    while let Ok(msg) = red.try_recv() {
        src.process_global_msg(msg);
    }
    assert!(
        rx.try_recv().is_err(),
        "unchanged VRF selections were exported again"
    );
    // A hidden own path can change while a higher-weight import wins.
    let mut imported = src.shard.v4.candidates(p)[0].clone();
    imported.ident = crate::bgp::route::ORIGINATED_PEER;
    imported.remote_id = crate::bgp::vrf::inst::IMPORT_ID_BASE;
    imported.vrf_imported = true;
    imported.weight = 100;
    src.shard.v4.update(p, imported);
    MedPolicy::default().install();
    bgp.bestpath_recompute_all();
    while let Ok(msg) = red.try_recv() {
        src.process_global_msg(msg);
    }
    assert!(src.shard.v4.1.get(&p).unwrap().vrf_imported);
    assert!(
        std::iter::from_fn(|| rx.try_recv().ok()).any(|msg| matches!(msg,
        BgpGlobalMsg::Export{attr,..} if attr.med==Some(Med::new(100))))
    );
}
