//! VRF devices that are another program's (`Rib::vrf_devices_foreign`,
//! set with `--feature sonic`): none is a leftover, none is made, and a
//! VRF of the configuration is its device when there is one and waits
//! for it when there is not.
//!
//! What must not happen is in the kernel, a device removed or a device
//! made, and is seen on a SONiC virtual switch. Here: what the RIB lists,
//! reserves and waits for.
use super::*;
use crate::fib::FibLink;
use crate::rib::vrf::Vrf;

/// Names no device of the host has.
const THEIRS: &str = "zz-ut-theirs";
const MGMT: &str = "zz-ut-mgmt";

/// A table nothing of the host uses.
const TABLE: u32 = 4_000_201;

fn device(index: u32, name: &str, table: u32) -> FibLink {
    FibLink {
        index,
        name: name.to_string(),
        vrf_table: Some(table),
        ..Default::default()
    }
}

/// A RIB in a namespace whose VRF devices are another program's, after a
/// startup dump that found `devices`.
fn foreign_rib(devices: &[FibLink]) -> Rib {
    let mut rib = Rib::new(false).expect("rib");
    rib.vrf_devices_foreign = true;
    for link in devices {
        rib.links.insert(link.index, Link::from(link.clone()));
    }
    rib.vrf_leftovers_note();
    rib
}

fn vrf(name: &str, table_id: u32, ifindex: u32) -> Vrf {
    Vrf {
        name: name.to_string(),
        table_id,
        ifindex,
        router_id: Ipv4Addr::UNSPECIFIED,
        router_id_config: None,
        mpls_ttl_propagate: None,
        ipv4_import_rts: Default::default(),
        ipv4_export_rts: Default::default(),
        ipv6_import_rts: Default::default(),
        ipv6_export_rts: Default::default(),
        mup_import_rts: Default::default(),
        mup_export_rts: Default::default(),
        evpn_import_rts: Default::default(),
        evpn_export_rts: Default::default(),
    }
}

/// The messages the RIB has sent itself.
fn queued(rib: &mut Rib) -> Vec<String> {
    let mut seen = Vec::new();
    while let Ok(message) = rib.rx.try_recv() {
        seen.push(match message {
            Message::VrfAdd { name } => format!("add {name}"),
            Message::VrfDel { name } => format!("del {name}"),
            _ => "other".to_string(),
        });
    }
    seen
}

/// The devices the startup dump finds are nobody's leftovers: none is
/// listed, so the sweep has nothing to remove, and no table is reserved.
/// With the devices zebra-rs's own, the same dump lists both.
#[tokio::test]
async fn the_devices_found_at_startup_are_not_leftovers() {
    let found = [device(10, THEIRS, 1001), device(11, MGMT, 6000)];
    let mut rib = foreign_rib(&found);
    assert!(rib.vrf_leftovers.is_empty());
    assert!(!rib.vrf_id_alloc.in_use(1001));
    assert!(rib.vrf_leftovers_take().is_empty());

    let mut own = Rib::new(false).expect("rib");
    for link in &found {
        own.links.insert(link.index, Link::from(link.clone()));
    }
    own.vrf_leftovers_note();
    assert_eq!(own.vrf_leftovers.len(), 2);
}

/// A VRF the configuration names, with no device: none is made. The VRF
/// waits, and is added when the kernel reports its device.
#[tokio::test]
async fn a_vrf_without_its_device_waits_for_it() {
    let mut rib = foreign_rib(&[]);
    rib.process_msg(
        Message::VrfAdd {
            name: THEIRS.to_string(),
        },
        RT_TABLE_MAIN,
    )
    .await;
    assert!(rib.vrfs.is_empty());
    assert!(rib.vrf_awaited.contains(THEIRS));
    // No table was given out for it.
    assert_eq!(
        rib.vrf_id_alloc.allocate_skipping(&BTreeSet::new()),
        Some(1)
    );

    // Another VRF device appears: not the one waited for.
    rib.vrf_device_appeared(&device(20, MGMT, 6000));
    assert!(queued(&mut rib).is_empty());
    // An interface of the name that is no VRF device is not it either.
    rib.vrf_device_appeared(&FibLink {
        index: 21,
        name: THEIRS.to_string(),
        ..Default::default()
    });
    assert!(queued(&mut rib).is_empty());

    rib.vrf_device_appeared(&device(22, THEIRS, TABLE));
    assert_eq!(queued(&mut rib), [format!("add {THEIRS}")]);
    assert!(rib.vrf_awaited.is_empty());
}

/// A VRF the configuration deletes while it waits for its device waits
/// no more.
#[tokio::test]
async fn a_deleted_vrf_waits_for_nothing() {
    let mut rib = foreign_rib(&[]);
    rib.vrf_awaited.insert(THEIRS.to_string());
    rib.process_msg(
        Message::VrfDel {
            name: THEIRS.to_string(),
        },
        RT_TABLE_MAIN,
    )
    .await;
    assert!(rib.vrf_awaited.is_empty());
    rib.vrf_device_appeared(&device(22, THEIRS, TABLE));
    assert!(queued(&mut rib).is_empty());
}

/// The owner of a device removes it under a VRF of the configuration:
/// what zebra-rs holds for the VRF goes, and the VRF waits for its device
/// again. The removal of some other link of the same name does nothing.
#[tokio::test]
async fn a_vrf_whose_device_is_removed_waits_again() {
    let mut rib = foreign_rib(&[device(10, THEIRS, TABLE)]);
    rib.vrfs.insert(THEIRS.to_string(), vrf(THEIRS, TABLE, 10));
    rib.vrf_tables.entry(TABLE).or_default();

    rib.vrf_device_gone(&device(99, THEIRS, TABLE));
    assert!(queued(&mut rib).is_empty());

    rib.vrf_device_gone(&device(10, THEIRS, TABLE));
    assert_eq!(queued(&mut rib), [format!("del {THEIRS}")]);
    rib.process_msg(
        Message::VrfDel {
            name: THEIRS.to_string(),
        },
        RT_TABLE_MAIN,
    )
    .await;
    assert!(rib.vrfs.is_empty());
    assert!(!rib.vrf_tables.contains_key(&TABLE));
    assert!(rib.vrf_awaited.contains(THEIRS));
}

/// Where the devices are zebra-rs's own, none of this is so: a link that
/// appears or goes sends the RIB nothing.
#[tokio::test]
async fn devices_of_its_own_are_not_watched() {
    let mut rib = Rib::new(false).expect("rib");
    rib.vrf_awaited.insert(THEIRS.to_string());
    rib.vrfs.insert(MGMT.to_string(), vrf(MGMT, TABLE, 10));
    rib.vrf_device_appeared(&device(22, THEIRS, TABLE));
    rib.vrf_device_gone(&device(10, MGMT, TABLE));
    assert!(queued(&mut rib).is_empty());
}
