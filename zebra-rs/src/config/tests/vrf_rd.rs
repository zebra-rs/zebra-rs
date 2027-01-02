//! `router bgp vrf <name> rd <rd>`: one RD for two VRFs is refused.
use super::test_support::{edit, manager, running};
use super::*;

fn unconfigured() -> ConfigManager {
    let path = std::path::Path::new("unused");
    manager(path, Vec::new(), Default::default())
}

/// A router whose startup config has `lines`.
fn started(name: &str, lines: &[&str]) -> ConfigManager {
    let file = format!("zebra-vrf-rd-{name}-{}", std::process::id());
    let path = std::env::temp_dir().join(file);
    std::fs::write(&path, set_lines(lines)).unwrap();
    let cm = manager(&path, Vec::new(), Default::default());
    cm.load_config();
    std::fs::remove_file(path).unwrap();
    cm
}

fn set_lines(lines: &[&str]) -> String {
    lines.iter().map(|line| format!("set {line}\n")).collect()
}

fn refused(cm: &ConfigManager) -> String {
    let error = cm.commit_config().expect_err("refused").to_string();
    cm.store.discard();
    error
}

#[tokio::test]
async fn one_rd_for_two_vrfs_fails_the_commit() {
    let cm = unconfigured();
    edit(&cm, "set router bgp vrf blue rd 65000:1");
    edit(&cm, "set router bgp vrf red rd 65000:2");
    cm.commit_config().expect("an RD for each VRF");

    let before = running(&cm);
    edit(&cm, "set router bgp vrf red rd 65000:1");
    assert_eq!(
        refused(&cm),
        "router bgp: rd 65000:1 is set for the VRFs blue, red; each VRF needs its own"
    );
    assert_eq!(running(&cm), before);

    // In one commit the RD can go from one VRF to another.
    edit(&cm, "set router bgp vrf blue rd 65000:2");
    edit(&cm, "set router bgp vrf red rd 65000:1");
    cm.commit_config().expect("exchanged");
    edit(&cm, "delete router bgp vrf blue");
    edit(&cm, "set router bgp vrf green rd 65000:2");
    cm.commit_config().expect("the RD of a VRF that goes");
}

/// One number is another RD as an AS and as an address.
#[tokio::test]
async fn rds_of_two_types_are_not_one() {
    let cm = unconfigured();
    edit(&cm, "set router bgp vrf blue rd 1:1");
    edit(&cm, "set router bgp vrf red rd 0.0.0.1:1");
    cm.commit_config().expect("two RDs");
}

/// A startup config of an earlier release with a duplicate is loaded. The
/// next commit has to give each VRF its own.
#[tokio::test]
async fn a_duplicate_of_the_startup_config_is_loaded() {
    let lines = [
        "router bgp vrf blue rd 65000:1",
        "router bgp vrf red rd 65000:1",
    ];
    let cm = started("legacy", &lines);
    for line in lines {
        assert!(running(&cm).lines().any(|l| l == line), "{line}");
    }
    edit(&cm, "set router bgp vrf blue label-mode per-vrf");
    assert!(refused(&cm).contains("the VRFs blue, red"));
    edit(&cm, "set router bgp vrf blue label-mode per-vrf");
    edit(&cm, "set router bgp vrf red rd 65000:2");
    cm.commit_config().expect("an RD for each VRF");
}

/// `zebra-rs --check-config` says what the startup load only warns about.
#[tokio::test]
async fn check_config_reports_a_duplicate() {
    let cm = unconfigured();
    let text = [
        "router bgp vrf blue rd 65000:1",
        "router bgp vrf red rd 65000:1",
    ];
    let problems = cm.check_document(&set_lines(&text));
    assert_eq!(problems.len(), 1);
    assert!(problems[0].message.contains("rd 65000:1"));
}
