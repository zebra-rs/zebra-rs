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
