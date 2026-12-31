//! The VRF devices an earlier run left (`Rib::vrf_leftovers`): what the
//! startup dump found is listed and its tables reserved, a device the
//! configuration names leaves the list, and the rest is removed at the
//! sweep.
//!
//! What reaches the kernel (a device made on the next table, a device
//! taken away, a device the daemon takes with it when it stops) is in the
//! `vrf_leftover_device` feature.
use super::*;
use crate::fib::FibLink;
use crate::rib::vrf::Vrf;

/// Names no device of the host has. A test that gets as far as the FIB
/// handle finds nothing under them to take away.
const LEFT_A: &str = "zz-ut-left-a";
const LEFT_B: &str = "zz-ut-left-b";
const NAMED: &str = "zz-ut-named";

/// Tables nothing of the host uses, for the tests that reach the FIB
/// handle.
const TABLE_A: u32 = 4_000_101;
const TABLE_B: u32 = 4_000_102;

/// A RIB whose startup dump found `devices`: a name, and the table of a
/// VRF device or `None` for any other interface.
fn rib_after_dump(devices: &[(&str, Option<u32>)]) -> Rib {
    let mut rib = Rib::new(false).expect("rib");
    for (index, (name, vrf_table)) in (10..).zip(devices) {
        let link = FibLink {
            index,
            name: name.to_string(),
            vrf_table: *vrf_table,
            ..Default::default()
        };
        rib.links.insert(index, Link::from(link));
    }
    rib.vrf_leftovers_note();
    rib
}

/// A VRF record as `Message::VrfAdd` leaves it.
fn vrf(name: &str, table_id: u32) -> Vrf {
    Vrf {
        name: name.to_string(),
        table_id,
        ifindex: 0,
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

fn leftovers(rib: &Rib) -> Vec<(&str, u32)> {
    rib.vrf_leftovers
        .iter()
        .map(|(name, table_id)| (name.as_str(), *table_id))
        .collect()
}

/// Every VRF device the dump found is listed, and no other interface.
/// The first VRF made afterwards is given the lowest table none of them
/// has, not the lowest the allocator has not given out itself.
#[tokio::test]
async fn the_tables_of_the_devices_found_at_startup_are_not_given_out() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(1)), ("zz-ut-eth", None), (LEFT_B, Some(3))]);
    assert_eq!(leftovers(&rib), [(LEFT_A, 1), (LEFT_B, 3)]);
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(2));
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(4));
}

/// A startup with no VRF device lists nothing, and the first VRF is
/// given table 1 as before.
#[tokio::test]
async fn a_startup_without_a_vrf_device_lists_nothing() {
    let mut rib = rib_after_dump(&[("zz-ut-eth", None)]);
    assert!(rib.vrf_leftovers.is_empty());
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(1));
}

/// The configuration names a device the dump found, and the device is
/// there on its table: it leaves the list and its table stays in use.
/// The others stay listed, with their tables.
#[tokio::test]
async fn a_device_the_configuration_names_is_no_leftover_and_keeps_its_table() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(1)), (LEFT_B, Some(2))]);
    rib.vrf_named(LEFT_A, Some(1));
    assert_eq!(leftovers(&rib), [(LEFT_B, 2)]);
    assert!(rib.vrf_id_alloc.in_use(1));
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(3));
}

/// The configuration names a device the dump found, and it is gone by
/// now (taken away by hand): its table is free, and the VRF about to be
/// made is given it.
#[tokio::test]
async fn a_named_device_that_is_gone_leaves_its_table_free() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(1)), (LEFT_B, Some(2))]);
    rib.vrf_named(LEFT_A, None);
    assert_eq!(leftovers(&rib), [(LEFT_B, 2)]);
    assert!(!rib.vrf_id_alloc.in_use(1));
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(1));
}

/// The device was made again by hand on another table since the dump:
/// the table it is on now is in use, the one it was on is free.
#[tokio::test]
async fn a_named_device_made_again_on_another_table() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(1))]);
    rib.vrf_named(LEFT_A, Some(7));
    assert!(rib.vrf_leftovers.is_empty());
    assert!(!rib.vrf_id_alloc.in_use(1));
    assert!(rib.vrf_id_alloc.in_use(7));
}

/// A device made by hand after the dump was never listed. Named, its
/// table is in use like any other's, and the list is as it was.
#[tokio::test]
async fn a_named_device_the_dump_did_not_find() {
    let mut rib = rib_after_dump(&[(LEFT_B, Some(2))]);
    rib.vrf_named(NAMED, Some(1));
    assert_eq!(leftovers(&rib), [(LEFT_B, 2)]);
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(3));

    // A VRF with no device yet changes nothing: it is made next.
    rib.vrf_named("zz-ut-new", None);
    assert_eq!(leftovers(&rib), [(LEFT_B, 2)]);
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(4));
}

/// A leftover's table is not given back while a VRF of the configuration
/// is on it: the device was taken away by hand and its table given to a
/// device the configuration names. Given back, the table would be handed
/// to the next VRF made.
#[tokio::test]
async fn a_table_a_vrf_of_the_configuration_is_on_is_not_given_back() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(1)), (LEFT_B, Some(2))]);
    rib.vrfs.insert(NAMED.to_string(), vrf(NAMED, 1));
    rib.vrf_named(LEFT_A, None);
    assert_eq!(leftovers(&rib), [(LEFT_B, 2)]);
    assert!(rib.vrf_id_alloc.in_use(1));
    assert_eq!(rib.vrf_id_alloc.allocate(), Some(3));
}

/// What the sweep removes: every device still listed, with its table.
/// The list is empty afterwards and those tables are free. A table a VRF
/// of the configuration is on by now does not go with the leftover that
/// had it, and stays in use.
#[tokio::test]
async fn the_sweep_takes_the_devices_nothing_named_with_their_tables() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(1)), (LEFT_B, Some(2))]);
    rib.vrfs.insert(NAMED.to_string(), vrf(NAMED, 2));

    let gone = rib.vrf_leftovers_take();
    assert_eq!(
        gone,
        [(LEFT_A.to_string(), Some(1)), (LEFT_B.to_string(), None)]
    );
    assert!(rib.vrf_leftovers.is_empty());
    assert!(!rib.vrf_id_alloc.in_use(1));
    assert!(rib.vrf_id_alloc.in_use(2));

    // A second sweep has nothing to take.
    assert!(rib.vrf_leftovers_take().is_empty());
    assert!(rib.vrf_id_alloc.in_use(2));
}

/// A VRF of the configuration is never among what the sweep removes,
/// even if the list still had its name: what is returned is deleted.
#[tokio::test]
async fn a_vrf_of_the_configuration_is_not_taken_with_the_leftovers() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(1)), (LEFT_B, Some(2))]);
    rib.vrfs.insert(LEFT_A.to_string(), vrf(LEFT_A, 1));

    assert_eq!(rib.vrf_leftovers_take(), [(LEFT_B.to_string(), Some(2))]);
    assert!(rib.vrf_leftovers.is_empty());
    assert!(rib.vrf_id_alloc.in_use(1));
}

/// The removal takes a leftover's table out of the RIB, and leaves the
/// table a VRF of the configuration is on. The devices are not in the
/// kernel here, so nothing is taken away there.
#[tokio::test]
async fn the_tables_of_the_removed_devices_leave_the_rib() {
    let mut rib = rib_after_dump(&[(LEFT_A, Some(TABLE_A)), (LEFT_B, Some(TABLE_B))]);
    rib.vrf_tables.entry(TABLE_A).or_default();
    rib.vrf_tables.entry(TABLE_B).or_default();
    rib.vrfs.insert(NAMED.to_string(), vrf(NAMED, TABLE_B));

    rib.vrf_leftovers_remove().await;
    assert!(rib.vrf_leftovers.is_empty());
    assert!(!rib.vrf_tables.contains_key(&TABLE_A));
    assert!(!rib.vrf_id_alloc.in_use(TABLE_A));
    assert!(rib.vrf_tables.contains_key(&TABLE_B));
    assert!(rib.vrf_id_alloc.in_use(TABLE_B));
}

/// The sweep of the leftovers removes the devices too. It also sweeps
/// what an earlier run left in the kernel's tables, which as root on the
/// host would be the host's.
#[tokio::test]
async fn the_leftover_sweep_removes_the_devices() {
    if super::kernel_exchange_tests::fib_writes_would_reach_the_host() {
        return;
    }
    let mut rib = rib_after_dump(&[(LEFT_A, Some(TABLE_A))]);
    rib.vrf_tables.entry(TABLE_A).or_default();
    rib.process_msg(Message::SweepLeftovers, RT_TABLE_MAIN)
        .await;
    assert!(rib.vrf_leftovers.is_empty());
    assert!(!rib.vrf_id_alloc.in_use(TABLE_A));
}
