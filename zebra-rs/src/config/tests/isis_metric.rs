use super::test_support::{edit, manager, running};

const LEAVES: [&str; 3] = [
    "router isis interface eth0 metric",
    "router isis interface eth1 multi-topology ipv6-unicast metric",
    "router isis vrf blue interface eth2 metric",
];

#[tokio::test]
async fn startup_keeps_legacy_isis_metrics_for_the_protocol_clamp() {
    let path = std::env::temp_dir().join(format!("zebra-isis-old-metrics-{}", std::process::id()));
    let file = LEAVES
        .map(|leaf| format!("set {leaf} 4294967295\n"))
        .concat();
    std::fs::write(&path, file).unwrap();
    let cm = manager(&path, Vec::new(), Default::default());
    cm.load_config();
    std::fs::remove_file(path).unwrap();
    let loaded = running(&cm);
    for leaf in LEAVES {
        assert!(
            loaded.lines().any(|l| l == format!("{leaf} 4294967295")),
            "{leaf} missing in {loaded}"
        );
    }
}

#[test]
fn new_isis_link_metrics_must_fit_the_wire() {
    let cm = manager(
        std::path::Path::new("unused"),
        Vec::new(),
        Default::default(),
    );
    for leaf in LEAVES {
        assert!(
            cm.value_errors(std::iter::once(format!("{leaf} 16777215")), false)
                .is_empty()
        );
        edit(&cm, &format!("set {leaf} 16777216"));
        let error = cm.commit_config().unwrap_err().to_string();
        assert!(error.contains("16777215"), "{error}");
        cm.store.discard();
    }
}
