use super::*;
use crate::bgp::vrf::{
    ImportSource,
    inst::tests::{export_test_vrf, transport},
};
use tokio::sync::mpsc::UnboundedReceiver;

const PREFIX: &str = "10.1.0.0/24";

fn import(source: ImportSource, sibling: bool, label: u32) -> BgpVrfMsg {
    BgpVrfMsg::ImportV4 {
        rd: "65001:1".parse().unwrap(),
        source,
        origin: if sibling {
            crate::bgp::vrf::msg::ImportOrigin::Sibling(None)
        } else {
            crate::bgp::vrf::msg::ImportOrigin::Received
        },
        prefix: PREFIX.parse().unwrap(),
        attr: Default::default(),
        label: 100,
        transport: transport("192.0.2.1", label),
        via_ibgp: false,
    }
}

fn next(rx: &mut UnboundedReceiver<BgpGlobalMsg>) -> Publication {
    loop {
        if let BgpGlobalMsg::Local(update) = rx.try_recv().unwrap() {
            return update;
        }
    }
}

#[tokio::test]
async fn replaced_source_and_older_snapshot_cannot_revive_a_withdrawal() {
    let (mut src, mut rx) = export_test_vrf("red", 10);
    src.process_global_msg(import(ImportSource::Vpn, false, 16));
    src.local_watch(Family::V4, Some(2));
    src.publish_local_changes();
    let snapshot = next(&mut rx);
    let (tx, mut dest) = BgpVrfInbox::channel();
    let mut cache = LocalImports::default();
    cache.feeds.insert(
        ("red".into(), Family::V4),
        Feed {
            generation: 2,
            revision: 0,
            publisher: BgpVrfInbox::channel().0,
            subscribers: BTreeMap::from([("blue".into(), tx)]),
            paths: Default::default(),
        },
    );
    let update = |generation, revision, path| Publication {
        source: "red".into(),
        generation,
        revision,
        prefix: PREFIX.parse().unwrap(),
        path,
    };
    let path = snapshot.path.clone();
    cache.publish(snapshot);
    assert!(matches!(
        dest.try_recv(),
        Ok(BgpVrfMsg::LocalImport { path: Some(_), .. })
    ));
    cache.publish(update(2, 2, path.clone()));
    assert!(dest.try_recv().is_err());
    cache.publish(update(2, 3, None));
    assert!(matches!(
        dest.try_recv(),
        Ok(BgpVrfMsg::LocalImport { path: None, .. })
    ));
    cache.publish(update(2, 1, path.clone()));
    cache.publish(update(1, 99, path));
    cache.replay("blue", VrfPolicyTable::Ipv4);
    assert!(dest.try_recv().is_err());
}

#[tokio::test]
async fn transport_changes_and_sibling_replacement_follow_the_selected_row() {
    let (mut src, mut rx) = export_test_vrf("red", 10);
    src.local_watch(Family::V4, Some(1));
    for label in [16, 17] {
        src.process_global_msg(import(ImportSource::Vpn, false, label));
        src.publish_local_changes();
        let path = next(&mut rx).path.unwrap();
        assert_eq!(path.transport, transport("192.0.2.1", label));
        assert_eq!(path.table_id, 10);
    }
    src.process_global_msg(import(ImportSource::Vpn, true, 17));
    src.publish_local_changes();
    assert!(next(&mut rx).path.is_none());
    src.process_global_msg(import(ImportSource::Vpn, false, 17));
    src.publish_local_changes();
    assert!(next(&mut rx).path.is_some());
}

#[tokio::test]
async fn same_rd_sources_coexist_with_both_fabric_candidates() {
    let (mut dest, _) = export_test_vrf("blue", 30);
    let prefix = PREFIX.parse().unwrap();
    for (name, table) in [("red", 10), ("green", 20)] {
        let (mut src, mut rx) = export_test_vrf(name, table);
        src.process_global_msg(import(ImportSource::Vpn, false, 16));
        src.local_watch(Family::V4, Some(table.into()));
        src.publish_local_changes();
        let update = next(&mut rx);
        dest.local_import(name.into(), update.prefix, update.path);
    }
    assert_eq!(dest.shard.v4.candidates(prefix).len(), 2);
    assert!(dest.shard.v4.1.get(&prefix).is_none());
    let best = dest
        .shard
        .v4
        .candidates(prefix)
        .iter()
        .find(|c| c.best_path)
        .unwrap()
        .local_import
        .as_ref()
        .unwrap()
        .path
        .source
        .clone();
    for kind in [ImportSource::Vpn, ImportSource::Evpn] {
        dest.process_global_msg(import(kind, false, 20));
    }
    assert_eq!(dest.shard.v4.candidates(prefix).len(), 4);
    assert!(dest.shard.v4.1.get(&prefix).unwrap().local_import.is_none());
    dest.local_import(best.clone(), IpNet::V4(prefix), None);
    for source in [ImportSource::Vpn, ImportSource::Evpn] {
        dest.process_global_msg(BgpVrfMsg::WithdrawImport {
            rd: "65001:1".parse().unwrap(),
            source,
            prefix,
        });
    }
    let [remaining] = dest.shard.v4.candidates(prefix) else {
        panic!("expected a single alternate")
    };
    assert_ne!(remaining.local_import.as_ref().unwrap().path.source, best);
    assert!(remaining.best_path && !remaining.nexthop_reachable);
    assert!(dest.shard.v4.1.get(&prefix).is_none());
}

fn ce(ident: usize, weight: u32) -> BgpRib {
    BgpRib::new_arc(
        ident,
        "192.0.2.10".parse().unwrap(),
        BgpRibType::EBGP,
        0,
        weight,
        Default::default(),
        None,
        None,
        false,
    )
}

#[tokio::test]
async fn sibling_winner_does_not_hide_a_remote_paths_transport_or_withdrawal() {
    let (mut src, mut rx) = export_test_vrf("red", 10);
    let p = PREFIX.parse().unwrap();
    // On a tie, the EVPN row wins over VPN for the same RD.
    src.process_global_msg(import(ImportSource::Vpn, false, 16));
    src.process_global_msg(import(ImportSource::Evpn, true, 25));
    assert_eq!(
        src.import_transport_v4[&(p, src.shard.v4.1.get(&p).unwrap().remote_id)],
        transport("192.0.2.1", 25)
    );
    src.local_watch(Family::V4, Some(1));
    for label in [16, 17] {
        if label == 17 {
            src.process_global_msg(import(ImportSource::Vpn, false, label));
        }
        src.publish_local_changes();
        assert_eq!(
            next(&mut rx).path.unwrap().transport,
            transport("192.0.2.1", label)
        );
    }
    src.process_global_msg(BgpVrfMsg::WithdrawImport {
        rd: "65001:1".parse().unwrap(),
        source: ImportSource::Vpn,
        prefix: p,
    });
    src.publish_local_changes();
    assert!(next(&mut rx).path.is_none());
    assert!(src.shard.v4.1.get(&p).is_some());
}

#[tokio::test]
async fn validation_updates_are_published_without_reselection() {
    use crate::rpki::{AspaState, RpkiState, Validity};
    let (mut src, mut rx) = export_test_vrf("red", 10);
    let p = PREFIX.parse().unwrap();
    src.shard.v4.update(p, ce(1, 0));
    src.local_watch(Family::V4, Some(1));
    src.publish_local_changes();
    let initial = next(&mut rx).path.unwrap();
    let mut state = Validity::default();
    for (origin, aspa) in [
        (RpkiState::Invalid, AspaState::Unverified),
        (RpkiState::Invalid, AspaState::Invalid),
        (RpkiState::Valid, AspaState::Valid),
    ] {
        state.origin = origin;
        state.aspa = aspa;
        assert!(crate::bgp::rpki::set_state(
            &mut src.shard.v4,
            &p,
            1,
            0,
            state
        ));
        src.publish_local_changes();
        let path = next(&mut rx).path.unwrap();
        assert_eq!(path.winner.rpki, state);
        assert!(!initial.unchanged(&path));
    }
}

#[tokio::test]
async fn pending_edits_leave_the_installed_ce_selection_untouched() {
    let (mut src, mut rx) = export_test_vrf("red", 10);
    src.process_global_msg(import(ImportSource::Vpn, false, 16));
    src.local_watch(Family::V4, Some(1));
    src.publish_local_changes();
    let update = next(&mut rx);
    let (mut dest, _) = export_test_vrf("blue", 30);
    let p = PREFIX.parse().unwrap();
    dest.shard.v4.update(p, ce(1, 10));
    dest.shard.v4.update(p, ce(2, 0));
    // Model a ranking change awaiting reconciliation without mutating
    // process-wide MED settings in a parallel test.
    dest.shard.v4.0.get_mut(&p).unwrap()[1].weight = 20;
    for path in [update.path.clone(), update.path, None] {
        dest.local_import("red".into(), update.prefix, path);
        assert_eq!(dest.shard.v4.1.get(&p).unwrap().ident, 1);
        assert_eq!(
            dest.shard
                .v4
                .candidates(p)
                .iter()
                .find(|c| c.best_path)
                .unwrap()
                .ident,
            1
        );
    }
}

#[tokio::test]
async fn preferred_local_paths_in_a_ring_leave_each_publication_stable() {
    let p = "2001:db8:1::/64".parse().unwrap();
    let mut routers = [("red", 10), ("blue", 20), ("green", 30)].map(|(name, table)| {
        let (mut vrf, mut rx) = export_test_vrf(name, table);
        vrf.shard.v6.update(p, ce(table as usize, 0));
        vrf.local_watch(Family::V6, Some(1));
        vrf.publish_local_changes();
        let original = next(&mut rx).path.unwrap();
        (vrf, rx, original)
    });
    for i in 0..routers.len() {
        let source = routers[(i + 1) % routers.len()].2.clone();
        let (vrf, rx, own) = &mut routers[i];
        vrf.local_import(source.source.clone(), IpNet::V6(p), Some(source));
        // Simulate usable forwarding and an import policy preferring
        // the next VRF. Production imports remain pending in Phase 3.
        let mut imported = vrf
            .shard
            .v6
            .candidates(p)
            .iter()
            .find(|r| r.local_import.is_some())
            .unwrap()
            .clone();
        imported.nexthop_reachable = true;
        Arc::make_mut(&mut imported.attr).local_pref = Some(bgp_packet::LocalPref::new(200));
        vrf.shard.v6.update(p, imported);
        assert!(vrf.shard.v6.1.get(&p).unwrap().local_import.is_some());
        vrf.publish_local_changes();
        assert!(own.unchanged(&next(rx).path.unwrap()));
    }

    // A validation change behind the installed import still belongs to
    // the CE publication. Losing the CE must finally withdraw it.
    let (vrf, rx, own) = &mut routers[0];
    let id = own.winner.ident;
    let invalid = crate::rpki::Validity {
        origin: crate::rpki::RpkiState::Invalid,
        ..Default::default()
    };
    assert!(crate::bgp::rpki::set_state(
        &mut vrf.shard.v6,
        &p,
        id,
        0,
        invalid
    ));
    vrf.publish_local_changes();
    assert_eq!(next(rx).path.unwrap().winner.rpki, invalid);
    vrf.shard.v6.remove(p, 0, id);
    vrf.shard.v6.select_best_path(p);
    vrf.publish_local_changes();
    assert!(next(rx).path.is_none());
    assert!(vrf.shard.v6.1.get(&p).unwrap().local_import.is_some());
}
