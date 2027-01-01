use super::*;
use crate::bgp::vrf::{
    ImportSource,
    inst::tests::{export_test_vrf, transport},
};
use tokio::sync::mpsc::{UnboundedReceiver, unbounded_channel};

const PREFIX: &str = "10.1.0.0/24";

fn import(source: ImportSource, sibling: bool, label: u32) -> BgpVrfMsg {
    BgpVrfMsg::ImportV4 {
        rd: "65001:1".parse().unwrap(),
        source,
        sibling,
        prefix: PREFIX.parse().unwrap(),
        attr: Default::default(),
        label: 100,
        transport: transport("192.0.2.1", label),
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
    let (tx, mut dest) = unbounded_channel();
    let mut cache = LocalImports::default();
    cache.feeds.insert(
        ("red".into(), Family::V4),
        Feed {
            generation: 2,
            revision: 0,
            publisher: unbounded_channel().0,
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
    assert_ne!(remaining.local_import.as_ref().unwrap().source, best);
    assert!(remaining.best_path && !remaining.nexthop_reachable);
    assert!(dest.shard.v4.1.get(&prefix).is_none());
}
