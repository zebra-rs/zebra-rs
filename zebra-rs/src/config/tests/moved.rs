use std::path::Path;

use super::super::ExecCode;
use super::super::manager::ConfigManager;
use super::super::manager::test_support::{candidate, edit, manager};
use super::*;

fn cm() -> ConfigManager {
    manager(
        Path::new("/nonexistent/zebra-rs.conf"),
        Vec::new(),
        Default::default(),
    )
}

fn refused(cm: &ConfigManager, line: &str) -> bool {
    let mode = cm.modes.get("configure").expect("configure mode");
    cm.execute(mode, line).0 != ExecCode::Show
}

/// The candidate's lines below `router bgp vrf red`, in order.
fn vrf_lines(cm: &ConfigManager) -> Vec<String> {
    let mut lines: Vec<String> = candidate(cm)
        .lines()
        .filter_map(|line| line.strip_prefix("router bgp vrf red "))
        .map(str::to_string)
        .collect();
    lines.sort();
    lines
}

const NOW: [&str; 5] = [
    "afi-safi evpn advertise-ipv4 true",
    "afi-safi evpn advertise-ipv6 true",
    "afi-safi evpn l3vni 4000",
    "afi-safi evpn router-mac 02:00:00:40:00:01",
    "rd 65000:1",
];

/// A document of an earlier release, in each format, is valid as it is, and
/// makes the configuration that one with the new place makes.
#[test]
fn a_document_with_the_old_place_is_taken_in_every_format() {
    let block = "router {\n  bgp {\n    vrf red {\n      rd 65000:1;\n      evpn {\n        \
                 advertise-ipv4 true;\n        advertise-ipv6 true;\n        l3vni 4000;\n        \
                 router-mac 02:00:00:40:00:01;\n      }\n    }\n  }\n}\n";
    let yaml = "router:\n  bgp:\n    vrf:\n    - name: red\n      rd: \"65000:1\"\n      evpn:\n        \
                advertise-ipv4: true\n        advertise-ipv6: true\n        l3vni: 4000\n        \
                router-mac: \"02:00:00:40:00:01\"\n";
    let json = r#"{"router": {"bgp": {"vrf": [{"name": "red", "rd": "65000:1", "evpn": {
        "advertise-ipv4": true, "advertise-ipv6": true, "l3vni": 4000,
        "router-mac": "02:00:00:40:00:01"}}]}}}"#;
    let lines = "set router bgp vrf red rd 65000:1\n\
                 set router bgp vrf red evpn advertise-ipv4 true\n\
                 set router bgp vrf red evpn advertise-ipv6 true\n\
                 set router bgp vrf red evpn l3vni 4000\n\
                 set router bgp vrf red evpn router-mac 02:00:00:40:00:01\n";
    for text in [block, yaml, json, lines] {
        let cm = cm();
        let problems = cm.check_document(text);
        assert!(problems.is_empty(), "{text}: {problems:?}");
        assert_eq!(vrf_lines(&cm), NOW, "{text}");
    }
}

/// Both places are one setting: the last line holds, and a word that is not
/// spelled out makes no difference to a `set`.
#[test]
fn the_two_places_are_one_setting() {
    let cm = cm();
    edit(&cm, "set router bgp vrf red afi-safi evpn l3vni 1");
    edit(&cm, "set router bgp vrf red evpn l3vni 2");
    assert_eq!(vrf_lines(&cm), ["afi-safi evpn l3vni 2"]);
    edit(&cm, "set router bgp vrf red evpn l3v 3");
    assert_eq!(vrf_lines(&cm), ["afi-safi evpn l3vni 3"]);
    edit(&cm, "set router bgp vrf red afi-safi evpn l3vni 4");
    assert_eq!(vrf_lines(&cm), ["afi-safi evpn l3vni 4"]);
}

/// A `delete` of the old place deletes at the new one: a value, a setting,
/// or all of them. What is not there is refused, as anywhere.
#[test]
fn a_delete_of_the_old_place_deletes_the_setting() {
    let cm = cm();
    edit(&cm, "set router bgp vrf red rd 65000:1");
    for leaf in ["advertise-ipv4 true", "advertise-ipv6 true", "l3vni 4000"] {
        edit(&cm, &format!("set router bgp vrf red evpn {leaf}"));
    }
    assert!(refused(&cm, "delete router bgp vrf red evpn router-mac"));
    assert!(refused(&cm, "delete router bgp vrf blue evpn l3vni"));
    edit(&cm, "delete router bgp vrf red evpn advertise-ipv6");
    assert_eq!(
        vrf_lines(&cm),
        [
            "afi-safi evpn advertise-ipv4 true",
            "afi-safi evpn l3vni 4000",
            "rd 65000:1"
        ]
    );
    edit(&cm, "delete router bgp vrf red evpn");
    assert_eq!(vrf_lines(&cm), ["rd 65000:1"]);
}

/// `policy` never was at the old place in a release. Neither `vrf red evpn`,
/// which has the route targets, nor a VRF or a neighbor of that name is
/// taken for it.
#[test]
fn nothing_else_is_moved() {
    let cm = cm();
    assert!(refused(
        &cm,
        "set router bgp vrf red evpn policy import FROM-FABRIC"
    ));
    edit(
        &cm,
        "set router bgp vrf red afi-safi evpn policy import FROM-FABRIC",
    );
    edit(&cm, "set vrf red evpn route-target import 65000:1");
    edit(&cm, "set router bgp vrf evpn rd 65000:2");
    let before = candidate(&cm);
    let mut lines: Vec<&str> = before.lines().collect();
    lines.sort();
    assert_eq!(
        lines,
        [
            "router bgp vrf evpn",
            "router bgp vrf evpn rd 65000:2",
            "router bgp vrf red",
            "router bgp vrf red afi-safi evpn policy import FROM-FABRIC",
            "vrf red",
            "vrf red evpn route-target import 65000:1",
        ]
    );
    for line in [
        "delete vrf red evpn route-target",
        "delete router bgp vrf evpn rd",
        "delete router bgp vrf red afi-safi evpn policy",
        "set router bgp vrf red evpn l3vni 1",
    ] {
        assert_eq!(delete_command(line), line);
    }
}
