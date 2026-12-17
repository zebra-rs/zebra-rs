//! `monitor …` through the manager: answered with ExecCode::Monitor and
//! the command's paths, which the client turns into a MonitorRequest
//! (`vtyhelper` `monitor_request`). The shape of the paths is pinned
//! here; the helper's tests take it as given.

use super::*;

fn manager() -> ConfigManager {
    let path = std::env::temp_dir().join(format!("zebra-rs-monitor-{}", std::process::id()));
    test_support::manager(&path, Vec::new(), Default::default())
}

/// The code `line` is answered with in `mode`, and its paths as
/// `(name, key)`.
fn exec(cm: &ConfigManager, mode: &str, line: &str) -> (ExecCode, Vec<(String, String)>) {
    let mode = cm.modes.get(mode).expect("mode");
    let (code, _output, paths) = cm.execute(mode, line);
    (code, paths.into_iter().map(|p| (p.name, p.key)).collect())
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, k)| (n.to_string(), k.to_string()))
        .collect()
}

const MONITOR_LOG: [(&str, &str); 2] = [("monitor", ""), ("log", "log")];

#[test]
fn monitor_log_is_answered_monitor() {
    let cm = manager();
    assert_eq!(
        exec(&cm, "exec", "monitor log"),
        (ExecCode::Monitor, pairs(&MONITOR_LOG))
    );
}

#[test]
fn each_option_is_a_path_keyed_by_its_leaf() {
    let cm = manager();
    for (line, tail) in [
        (
            "monitor log proto bgp",
            vec![("proto", "proto"), ("bgp", "name")],
        ),
        (
            "monitor log proto bgp category fsm",
            vec![
                ("proto", "proto"),
                ("bgp", "name"),
                ("category", ""),
                ("fsm", "category"),
            ],
        ),
        (
            "monitor log peer 2001:db8::1",
            vec![("peer", ""), ("2001:db8::1", "peer")],
        ),
        (
            "monitor log severity warn",
            vec![("severity", ""), ("warn", "severity")],
        ),
        (
            "monitor log match hold",
            vec![("match", ""), ("hold", "match")],
        ),
    ] {
        let mut want = MONITOR_LOG.to_vec();
        want.extend(tail);
        assert_eq!(
            exec(&cm, "exec", line),
            (ExecCode::Monitor, pairs(&want)),
            "`{line}`"
        );
    }
}

#[test]
fn an_abbreviation_is_a_monitor_too() {
    let cm = manager();
    let (code, paths) = exec(&cm, "exec", "mon lo pr bgp");
    assert_eq!(code, ExecCode::Monitor);
    assert_eq!(paths[3], ("bgp".to_string(), "name".to_string()));
}

/// From configure mode through `run`, with `run` taken off the paths.
#[test]
fn run_monitor_in_configure_mode() {
    let cm = manager();
    let (code, paths) = exec(&cm, "configure", "run monitor log");
    assert_eq!((code, paths), (ExecCode::Monitor, pairs(&MONITOR_LOG)));
}

#[test]
fn what_the_schema_does_not_have_is_refused() {
    let cm = manager();
    assert_eq!(exec(&cm, "exec", "monitor").0, ExecCode::Incomplete);
    // `debug` is not a severity the monitor shows.
    assert_eq!(
        exec(&cm, "exec", "monitor log severity debug").0,
        ExecCode::Nomatch
    );
    assert_eq!(exec(&cm, "exec", "monitor log peer x").0, ExecCode::Nomatch);
    // One option per line, except category after proto.
    assert_eq!(
        exec(&cm, "exec", "monitor log severity warn match hold").0,
        ExecCode::Nomatch
    );
}

/// `monitor bgp …`: the empty leaves are their names with no key; the
/// neighbor is keyed `address`, the packet type `packet`.
#[test]
fn monitor_bgp_paths() {
    let cm = manager();
    let head = [("monitor", ""), ("bgp", "")];
    for (line, tail) in [
        ("monitor bgp fsm", vec![("fsm", "")]),
        ("monitor bgp adj-out", vec![("adj-out", "")]),
        (
            "monitor bgp packet update",
            vec![("packet", ""), ("update", "packet")],
        ),
        (
            "monitor bgp neighbor 10.0.0.5 adj-in",
            vec![("neighbor", ""), ("10.0.0.5", "address"), ("adj-in", "")],
        ),
        (
            "monitor bgp neighbor 2001:db8::1 packet all",
            vec![
                ("neighbor", ""),
                ("2001:db8::1", "address"),
                ("packet", ""),
                ("all", "packet"),
            ],
        ),
        (
            "monitor bgp neighbor 10.0.0.5",
            vec![("neighbor", ""), ("10.0.0.5", "address")],
        ),
    ] {
        let mut want = head.to_vec();
        want.extend(tail);
        assert_eq!(
            exec(&cm, "exec", line),
            (ExecCode::Monitor, pairs(&want)),
            "`{line}`"
        );
    }
    assert_eq!(exec(&cm, "exec", "monitor bgp").0, ExecCode::Incomplete);
    assert_eq!(
        exec(&cm, "exec", "monitor bgp packet hello").0,
        ExecCode::Nomatch
    );
}

/// `monitor ospf …` and `monitor ospfv3 …`: as `monitor bgp …`, with no
/// neighbor (an OSPF event names no neighbor address).
#[test]
fn monitor_ospf_paths() {
    let cm = manager();
    for proto in ["ospf", "ospfv3"] {
        let head = [("monitor", ""), (proto, "")];
        for (option, tail) in [
            ("fsm", vec![("fsm", "")]),
            ("event", vec![("event", "")]),
            ("packet all", vec![("packet", ""), ("all", "packet")]),
            (
                "packet ls-update",
                vec![("packet", ""), ("ls-update", "packet")],
            ),
        ] {
            let line = format!("monitor {proto} {option}");
            let mut want = head.to_vec();
            want.extend(tail);
            assert_eq!(
                exec(&cm, "exec", &line),
                (ExecCode::Monitor, pairs(&want)),
                "`{line}`"
            );
        }
        let line = format!("monitor {proto}");
        assert_eq!(exec(&cm, "exec", &line).0, ExecCode::Incomplete, "`{line}`");
        let line = format!("monitor {proto} packet update");
        assert_eq!(exec(&cm, "exec", &line).0, ExecCode::Nomatch, "`{line}`");
    }
}

/// `monitor isis …`: as `monitor ospf …`, with the IS-IS categories and
/// PDU types.
#[test]
fn monitor_isis_paths() {
    let cm = manager();
    let head = [("monitor", ""), ("isis", "")];
    for (option, tail) in [
        ("fsm", vec![("fsm", "")]),
        ("event", vec![("event", "")]),
        ("database", vec![("database", "")]),
        ("bfd", vec![("bfd", "")]),
        ("packet all", vec![("packet", ""), ("all", "packet")]),
        ("packet psnp", vec![("packet", ""), ("psnp", "packet")]),
    ] {
        let line = format!("monitor isis {option}");
        let mut want = head.to_vec();
        want.extend(tail);
        assert_eq!(
            exec(&cm, "exec", &line),
            (ExecCode::Monitor, pairs(&want)),
            "`{line}`"
        );
    }
    assert_eq!(exec(&cm, "exec", "monitor isis").0, ExecCode::Incomplete);
    assert_eq!(
        exec(&cm, "exec", "monitor isis packet ls-update").0,
        ExecCode::Nomatch
    );
}

/// `monitor rib …` and `monitor fib …`: one category each.
#[test]
fn monitor_rib_and_fib_paths() {
    let cm = manager();
    for (proto, categories) in [
        ("rib", &["route", "nexthop", "interface", "srv6"][..]),
        (
            "fib",
            &[
                "route", "nexthop", "srv6", "link", "vrf", "vxlan", "fdb", "mdb",
            ][..],
        ),
    ] {
        for category in categories {
            let line = format!("monitor {proto} {category}");
            assert_eq!(
                exec(&cm, "exec", &line),
                (
                    ExecCode::Monitor,
                    pairs(&[("monitor", ""), (proto, ""), (category, "")])
                ),
                "`{line}`"
            );
        }
        let line = format!("monitor {proto}");
        assert_eq!(exec(&cm, "exec", &line).0, ExecCode::Incomplete, "`{line}`");
    }
    assert_eq!(
        exec(&cm, "exec", "monitor fib interface").0,
        ExecCode::Nomatch
    );
}
