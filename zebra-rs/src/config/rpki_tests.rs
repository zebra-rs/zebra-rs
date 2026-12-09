//! `rpki` through the manager: the grammar of `set rpki static …`, of
//! `set rpki aspa …`, of `set rpki cache …` and of `show rpki …`, the
//! commit checks, and a commit's lines as the RPKI task takes them. The
//! task is the real one, fed what the manager sends its subscriber.

use super::test_support::{commit, edit, running};
use super::*;
use crate::rpki::Rpki;
use crate::rpki::cache_tests::{self, Dials};

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("zebra-rs-rpki-{name}-{}", std::process::id()))
}

fn manager(name: &str) -> ConfigManager {
    test_support::manager(&temp_path(name), Vec::new(), Default::default())
}

/// An RPKI task subscribed to `cm` as `main` subscribes it.
fn subscribed(cm: &ConfigManager) -> Rpki {
    let rpki = Rpki::for_test();
    cm.subscribe("rpki", rpki.cm.tx.clone());
    rpki
}

/// As [`subscribed`], with a task that opens no socket: the connections
/// it asks for are noted in what comes with it.
fn subscribed_offline(cm: &ConfigManager) -> (Rpki, Dials) {
    let (rpki, dials) = cache_tests::rpki();
    cm.subscribe("rpki", rpki.cm.tx.clone());
    (rpki, dials)
}

/// Where the connections asked for since the last call go to.
fn dialed(dials: &Dials) -> Vec<String> {
    std::mem::take(&mut *dials.lock().unwrap())
        .iter()
        .map(|dial| dial.remote.to_string())
        .collect()
}

/// Give the task everything the manager has sent it, and return the
/// `Set`, `Delete` and `Clear` lines among it, sorted: a commit promises
/// no order.
fn deliver(rpki: &mut Rpki) -> Vec<String> {
    let mut lines = Vec::new();
    while let Ok(msg) = rpki.cm.rx.try_recv() {
        if matches!(msg.op, ConfigOp::Set | ConfigOp::Delete | ConfigOp::Clear) {
            let (path, args) = path_from_command(&msg.paths);
            let args: Vec<&str> = args.0.iter().map(String::as_str).collect();
            lines.push(format!("{:?} {path} {}", msg.op, args.join(" ")));
        }
        rpki.process_cm_msg(msg);
    }
    lines.sort();
    lines
}

/// The VRPs in the task's database, as `prefix max-length AS`.
fn vrps(rpki: &Rpki) -> Vec<String> {
    let table = rpki.db.read();
    table
        .iter_v4()
        .chain(table.iter_v6())
        .map(|(vrp, _)| format!("{} {} {}", vrp.prefix, vrp.max_len, vrp.asn))
        .collect()
}

const NONE: [&str; 0] = [];

/// The config grammar: a prefix, under it origin ASes, under each a
/// max-length. Each line parses to the path the task dispatches on.
#[test]
fn rpki_static_grammar() {
    let cm = manager("grammar");
    let cases: [(&str, &str, &[&str]); 5] = [
        (
            "rpki static 192.0.2.0/24",
            "/rpki/static",
            &["192.0.2.0/24"],
        ),
        (
            "rpki static 192.0.2.0/24 origin-as 65001",
            "/rpki/static/origin-as",
            &["192.0.2.0/24", "65001"],
        ),
        (
            "rpki static 192.0.2.0/24 origin-as 65001 max-length 28",
            "/rpki/static/origin-as/max-length",
            &["192.0.2.0/24", "65001", "28"],
        ),
        // AS 0 and the largest AS; an IPv6 prefix to its host route.
        (
            "rpki static 2001:db8::/32 origin-as 0 max-length 128",
            "/rpki/static/origin-as/max-length",
            &["2001:db8::/32", "0", "128"],
        ),
        (
            "rpki static 0.0.0.0/0 origin-as 4294967295 max-length 0",
            "/rpki/static/origin-as/max-length",
            &["0.0.0.0/0", "4294967295", "0"],
        ),
    ];
    for (line, path, args) in cases {
        let paths = cm
            .paths(line.to_string())
            .unwrap_or_else(|| panic!("`{line}` parses"));
        let (got, got_args) = path_from_command(&paths);
        assert_eq!(got, path, "`{line}`");
        assert_eq!(got_args.0, args, "`{line}`");
    }

    let configure = cm.modes.get("configure").expect("configure mode");
    let refused = [
        ("set rpki", ExecCode::Incomplete),
        ("set rpki static", ExecCode::Incomplete),
        (
            "set rpki static 192.0.2.0/24 origin-as",
            ExecCode::Incomplete,
        ),
        ("set rpki static nonsense origin-as 1", ExecCode::Nomatch),
        (
            "set rpki static 192.0.2.0/33 origin-as 1",
            ExecCode::Nomatch,
        ),
        (
            "set rpki static 192.0.2.0/24 origin-as x",
            ExecCode::Nomatch,
        ),
        (
            "set rpki static 192.0.2.0/24 origin-as 4294967296",
            ExecCode::Nomatch,
        ),
        (
            "set rpki static 192.0.2.0/24 origin-as 1 max-length 129",
            ExecCode::Nomatch,
        ),
        (
            "set rpki static 192.0.2.0/24 origin-as 1 max-length -1",
            ExecCode::Nomatch,
        ),
        // A max-length is an origin AS's, not the prefix's.
        (
            "set rpki static 192.0.2.0/24 max-length 24",
            ExecCode::Nomatch,
        ),
    ];
    for (line, code) in refused {
        assert_eq!(cm.execute(configure, line).0, code, "`{line}`");
    }
    assert_eq!(test_support::candidate(&cm), "");
}

/// The show grammar: every command parses to a path the RPKI task has a
/// handler for, every handler has a command, and the manager routes all
/// of them to that task.
#[test]
fn show_rpki_grammar_routes_to_the_rpki_task() {
    let cm = manager("show");
    let exec = cm.modes.get("exec").expect("exec mode");
    let cases: [(&str, &str, &[&str]); 16] = [
        ("show rpki", "/show/rpki", &[]),
        ("show rpki aspa", "/show/rpki/aspa", &[]),
        (
            "show rpki aspa customer 64496",
            "/show/rpki/aspa/customer",
            &["64496"],
        ),
        (
            "show rpki aspa customer 4200000000",
            "/show/rpki/aspa/customer",
            &["4200000000"],
        ),
        ("show rpki cache", "/show/rpki/cache", &[]),
        ("show rpki cache rtr1", "/show/rpki/cache", &["rtr1"]),
        ("show rpki table", "/show/rpki/table", &[]),
        ("show rpki table ipv4", "/show/rpki/table/ipv4", &[]),
        ("show rpki table ipv6", "/show/rpki/table/ipv6", &[]),
        (
            "show rpki prefix 192.0.2.0/24",
            "/show/rpki/prefix",
            &["192.0.2.0/24"],
        ),
        (
            "show rpki prefix 192.0.2.1",
            "/show/rpki/prefix",
            &["192.0.2.1"],
        ),
        (
            "show rpki prefix 2001:db8::/32",
            "/show/rpki/prefix",
            &["2001:db8::/32"],
        ),
        (
            "show rpki prefix 2001:db8::1",
            "/show/rpki/prefix",
            &["2001:db8::1"],
        ),
        (
            "show rpki prefix 192.0.2.0/24 origin-as 65001",
            "/show/rpki/prefix/origin-as",
            &["192.0.2.0/24", "65001"],
        ),
        (
            "show rpki prefix 2001:db8::1 origin-as 0",
            "/show/rpki/prefix/origin-as",
            &["2001:db8::1", "0"],
        ),
        (
            "show rpki as-number 65001",
            "/show/rpki/as-number",
            &["65001"],
        ),
    ];
    let mut seen: Vec<String> = Vec::new();
    for (cmd, path, args) in cases {
        let (code, _, state) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
        let (got, got_args) = path_from_command(&state.paths);
        assert_eq!(got, path, "`{cmd}`");
        assert_eq!(got_args.0, args, "`{cmd}`");
        assert_eq!(show_proto(&state.paths), "rpki", "routing for `{cmd}`");
        assert_eq!(show_proto_name(&state.paths), "RPKI", "name for `{cmd}`");
        seen.push(path.to_string());
    }
    seen.sort();
    seen.dedup();
    assert_eq!(seen, Rpki::for_test().show_paths());

    let refused = [
        ("show rpki prefix", ExecCode::Incomplete),
        ("show rpki as-number", ExecCode::Incomplete),
        (
            "show rpki prefix 192.0.2.0/24 origin-as",
            ExecCode::Incomplete,
        ),
        ("show rpki table ipv5", ExecCode::Nomatch),
        ("show rpki prefix nonsense", ExecCode::Nomatch),
        ("show rpki as-number x", ExecCode::Nomatch),
        // One database for the daemon: there is no per-VRF view.
        ("show rpki vrf red", ExecCode::Nomatch),
        // One cache at a time, or all of them.
        ("show rpki cache rtr1 rtr2", ExecCode::Nomatch),
    ];
    for (cmd, code) in refused {
        let (got, _, _) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(got, code, "`{cmd}`");
    }

    // The same commands at the configure prompt, bare and under `run`.
    let configure = cm.modes.get("configure").expect("configure mode");
    for cmd in ["show rpki table ipv6", "run show rpki table ipv6"] {
        let (code, _, paths) = cm.execute(configure, cmd);
        assert_eq!(code, ExecCode::RedirectShow, "`{cmd}`");
        assert_eq!(show_proto(&paths), "rpki", "routing for `{cmd}`");
        assert_eq!(path_from_command(&paths).0, "/show/rpki/table/ipv6");
    }
}

/// `rpki` routes a show command to the RPKI task only as its root: the
/// word further down a command is that command's own.
#[test]
fn show_rpki_routing_is_anchored_on_the_root() {
    let paths = |names: &[&str]| -> Vec<CommandPath> {
        names
            .iter()
            .map(|name| CommandPath {
                name: name.to_string(),
                ..Default::default()
            })
            .collect()
    };
    assert!(is_rpki(&paths(&["show", "rpki"])));
    assert!(is_rpki(&paths(&["show", "rpki", "table", "ipv4"])));
    assert!(!is_rpki(&paths(&[
        "show", "bgp", "ipv4", "rpki", "invalid"
    ])));
    assert!(!is_rpki(&paths(&["show", "prefix-set", "rpki"])));
    assert!(!is_rpki(&paths(&["clear", "rpki"])));
    assert!(!is_rpki(&paths(&["rpki"])));
    assert!(!is_rpki(&paths(&["show"])));
    assert!(!is_rpki(&[]));
    assert_eq!(
        show_proto(&paths(&["show", "bgp", "ipv4", "rpki", "invalid"])),
        "bgp"
    );
    // And nothing under `show rpki` is another task's, whatever it is
    // called.
    assert_eq!(show_proto(&paths(&["show", "rpki", "bgp"])), "rpki");
    assert_eq!(show_proto(&paths(&["show", "rpki", "policy"])), "rpki");
}

/// `policy P entry N match rpki <state>`: the three states parse to the
/// path the policy task dispatches on, anything else is refused, and a
/// commit keeps the line.
#[test]
fn match_rpki_grammar() {
    let cm = manager("match-rpki");
    for state in ["valid", "invalid", "not-found"] {
        let line = format!("policy P entry 10 match rpki {state}");
        let paths = cm
            .paths(line.clone())
            .unwrap_or_else(|| panic!("`{line}` parses"));
        let (path, args) = path_from_command(&paths);
        assert_eq!(path, "/policy/entry/match/rpki", "`{line}`");
        assert_eq!(args.0, ["P", "10", state], "`{line}`");
    }

    let configure = cm.modes.get("configure").expect("configure mode");
    let refused = [
        ("set policy P entry 10 match rpki", ExecCode::Incomplete),
        (
            "set policy P entry 10 match rpki notfound",
            ExecCode::Nomatch,
        ),
        (
            "set policy P entry 10 match rpki unknown",
            ExecCode::Nomatch,
        ),
        ("set policy P entry 10 match rpki 1", ExecCode::Nomatch),
        // One state to an entry: it is a leaf.
        (
            "set policy P entry 10 match rpki valid invalid",
            ExecCode::Nomatch,
        ),
    ];
    for (line, code) in refused {
        assert_eq!(cm.execute(configure, line).0, code, "`{line}`");
    }
    assert_eq!(test_support::candidate(&cm), "");

    commit(
        &cm,
        &[
            "set policy P entry 10 match rpki invalid",
            "set policy P entry 10 action deny",
        ],
    );
    let config = running(&cm);
    assert!(
        config.contains("policy P entry 10 match rpki invalid"),
        "{config}"
    );
    // The leaf takes the last state set, and goes with a delete.
    commit(&cm, &["set policy P entry 10 match rpki not-found"]);
    let config = running(&cm);
    assert!(
        config.contains("policy P entry 10 match rpki not-found"),
        "{config}"
    );
    assert!(!config.contains("match rpki invalid"), "{config}");
    commit(&cm, &["delete policy P entry 10 match rpki"]);
    assert!(!running(&cm).contains("rpki"), "{}", running(&cm));
}

/// `show bgp rpki <state> [ipv4|ipv6]`: a BGP command — it shows BGP's
/// routes — although `rpki` is in it.
#[test]
fn show_bgp_rpki_grammar_routes_to_bgp() {
    let cm = manager("show-bgp-rpki");
    let exec = cm.modes.get("exec").expect("exec mode");
    let cases: [(&str, &str, &[&str]); 6] = [
        ("show bgp rpki valid", "/show/bgp/rpki", &["valid"]),
        ("show bgp rpki invalid", "/show/bgp/rpki", &["invalid"]),
        ("show bgp rpki not-found", "/show/bgp/rpki", &["not-found"]),
        (
            "show bgp rpki invalid ipv4",
            "/show/bgp/rpki/ipv4",
            &["invalid"],
        ),
        (
            "show bgp rpki not-found ipv6",
            "/show/bgp/rpki/ipv6",
            &["not-found"],
        ),
        (
            "show bgp rpki valid ipv6",
            "/show/bgp/rpki/ipv6",
            &["valid"],
        ),
    ];
    for (cmd, path, args) in cases {
        let (code, _, state) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
        let (got, got_args) = path_from_command(&state.paths);
        assert_eq!(got, path, "`{cmd}`");
        assert_eq!(got_args.0, args, "`{cmd}`");
        assert_eq!(show_proto(&state.paths), "bgp", "routing for `{cmd}`");
    }

    let refused = [
        ("show bgp rpki", ExecCode::Incomplete),
        ("show bgp rpki notfound", ExecCode::Nomatch),
        ("show bgp rpki invalid ipv5", ExecCode::Nomatch),
        ("show bgp rpki invalid vpnv4", ExecCode::Nomatch),
    ];
    for (cmd, code) in refused {
        let (got, _, _) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(got, code, "`{cmd}`");
    }

    // `show bgp` and its families parse as they did.
    for (cmd, path) in [
        ("show bgp", "/show/bgp"),
        ("show bgp ipv4", "/show/bgp/ipv4"),
        ("show bgp ipv6", "/show/bgp/ipv6"),
    ] {
        let (code, _, state) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
        assert_eq!(path_from_command(&state.paths).0, path, "`{cmd}`");
    }
}

/// `show bgp vrf X rpki <state> [ipv4|ipv6]`: the same selector inside
/// a VRF. The manager takes `vrf X` out and hands the VRF's task the
/// command the default instance would get; while no task runs for the
/// VRF the default instance answers under the path with `vrf` in it.
#[test]
fn show_bgp_vrf_rpki_grammar_routes_to_the_vrf() {
    let cm = manager("show-bgp-vrf-rpki");
    let exec = cm.modes.get("exec").expect("exec mode");
    let cases: [(&str, &str, &str, &[&str]); 5] = [
        (
            "show bgp vrf red rpki valid",
            "/show/bgp/vrf/rpki",
            "/show/bgp/rpki",
            &["valid"],
        ),
        (
            "show bgp vrf red rpki invalid",
            "/show/bgp/vrf/rpki",
            "/show/bgp/rpki",
            &["invalid"],
        ),
        (
            "show bgp vrf red rpki not-found",
            "/show/bgp/vrf/rpki",
            "/show/bgp/rpki",
            &["not-found"],
        ),
        (
            "show bgp vrf red rpki invalid ipv4",
            "/show/bgp/vrf/rpki/ipv4",
            "/show/bgp/rpki/ipv4",
            &["invalid"],
        ),
        (
            "show bgp vrf red rpki invalid ipv6",
            "/show/bgp/vrf/rpki/ipv6",
            "/show/bgp/rpki/ipv6",
            &["invalid"],
        ),
    ];
    for (cmd, path, in_vrf, args) in cases {
        let (code, _, state) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
        assert_eq!(show_proto(&state.paths), "bgp", "routing for `{cmd}`");
        // As the default instance gets it, with the VRF's name first.
        let (got, got_args) = path_from_command(&state.paths);
        assert_eq!(got, path, "`{cmd}`");
        assert_eq!(got_args.0[0], "red", "`{cmd}`");
        assert_eq!(
            got_args.0.iter().skip(1).collect::<Vec<_>>(),
            args,
            "`{cmd}`"
        );
        // As the VRF's task gets it.
        let (name, rewritten) = vrf_redirect_split(&state.paths).expect("a VRF command");
        assert_eq!(name, "red", "`{cmd}`");
        let (got, got_args) = path_from_command(&rewritten);
        assert_eq!(got, in_vrf, "`{cmd}`");
        assert_eq!(got_args.0, args, "`{cmd}`");
    }

    let refused = [
        ("show bgp vrf red rpki", ExecCode::Incomplete),
        ("show bgp vrf red rpki notfound", ExecCode::Nomatch),
        ("show bgp vrf red rpki invalid vpnv4", ExecCode::Nomatch),
    ];
    for (cmd, code) in refused {
        let (got, _, _) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(got, code, "`{cmd}`");
    }

    // What was there under `show bgp vrf X` parses as it did: an
    // address after the name is still a lookup in the IPv4 table.
    for (cmd, path) in [
        ("show bgp vrf red", "/show/bgp/vrf"),
        ("show bgp vrf red ipv4", "/show/bgp/vrf/ipv4"),
        ("show bgp vrf red 10.0.0.1", "/show/bgp/vrf/ipv4"),
        ("show bgp vrf red ipv6", "/show/bgp/vrf/ipv6"),
        ("show bgp vrf red summary", "/show/bgp/vrf/summary"),
    ] {
        let (code, _, state) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
        assert_eq!(path_from_command(&state.paths).0, path, "`{cmd}`");
    }
}

/// `policy P entry N match aspa <state>`: the three outcomes parse to
/// the path the policy task dispatches on, anything else is refused —
/// `unverified` among it, which is not an outcome a clause can name —
/// and a commit keeps the line, beside a `match rpki` of the entry.
#[test]
fn match_aspa_grammar() {
    let cm = manager("match-aspa");
    for state in ["valid", "unknown", "invalid"] {
        let line = format!("policy P entry 10 match aspa {state}");
        let paths = cm
            .paths(line.clone())
            .unwrap_or_else(|| panic!("`{line}` parses"));
        let (path, args) = path_from_command(&paths);
        assert_eq!(path, "/policy/entry/match/aspa", "`{line}`");
        assert_eq!(args.0, ["P", "10", state], "`{line}`");
    }

    let configure = cm.modes.get("configure").expect("configure mode");
    let refused = [
        ("set policy P entry 10 match aspa", ExecCode::Incomplete),
        (
            "set policy P entry 10 match aspa unverified",
            ExecCode::Nomatch,
        ),
        (
            "set policy P entry 10 match aspa not-found",
            ExecCode::Nomatch,
        ),
        ("set policy P entry 10 match aspa 1", ExecCode::Nomatch),
        // One outcome to an entry: it is a leaf.
        (
            "set policy P entry 10 match aspa valid invalid",
            ExecCode::Nomatch,
        ),
    ];
    for (line, code) in refused {
        assert_eq!(cm.execute(configure, line).0, code, "`{line}`");
    }
    assert_eq!(test_support::candidate(&cm), "");

    commit(
        &cm,
        &[
            "set policy P entry 10 match aspa invalid",
            "set policy P entry 10 match rpki invalid",
            "set policy P entry 10 action deny",
        ],
    );
    let config = running(&cm);
    assert!(
        config.contains("policy P entry 10 match aspa invalid"),
        "{config}"
    );
    assert!(
        config.contains("policy P entry 10 match rpki invalid"),
        "{config}"
    );
    // The leaf takes the last outcome set, and goes with a delete that
    // leaves the other clause.
    commit(&cm, &["set policy P entry 10 match aspa unknown"]);
    let config = running(&cm);
    assert!(
        config.contains("policy P entry 10 match aspa unknown"),
        "{config}"
    );
    assert!(!config.contains("match aspa invalid"), "{config}");
    commit(&cm, &["delete policy P entry 10 match aspa"]);
    let config = running(&cm);
    assert!(!config.contains("aspa"), "{config}");
    assert!(
        config.contains("policy P entry 10 match rpki invalid"),
        "{config}"
    );
}

/// `show bgp aspa <state> [ipv4|ipv6]`: a BGP command, as `show bgp
/// rpki` is. `show rpki aspa` is another one: the records, which the
/// RPKI task shows.
#[test]
fn show_bgp_aspa_grammar_routes_to_bgp() {
    let cm = manager("show-bgp-aspa");
    let exec = cm.modes.get("exec").expect("exec mode");
    let cases: [(&str, &str, &[&str]); 6] = [
        ("show bgp aspa valid", "/show/bgp/aspa", &["valid"]),
        ("show bgp aspa unknown", "/show/bgp/aspa", &["unknown"]),
        ("show bgp aspa invalid", "/show/bgp/aspa", &["invalid"]),
        (
            "show bgp aspa invalid ipv4",
            "/show/bgp/aspa/ipv4",
            &["invalid"],
        ),
        (
            "show bgp aspa unknown ipv6",
            "/show/bgp/aspa/ipv6",
            &["unknown"],
        ),
        (
            "show bgp aspa valid ipv6",
            "/show/bgp/aspa/ipv6",
            &["valid"],
        ),
    ];
    for (cmd, path, args) in cases {
        let (code, _, state) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
        let (got, got_args) = path_from_command(&state.paths);
        assert_eq!(got, path, "`{cmd}`");
        assert_eq!(got_args.0, args, "`{cmd}`");
        assert_eq!(show_proto(&state.paths), "bgp", "routing for `{cmd}`");
    }

    let refused = [
        ("show bgp aspa", ExecCode::Incomplete),
        ("show bgp aspa unverified", ExecCode::Nomatch),
        ("show bgp aspa not-found", ExecCode::Nomatch),
        ("show bgp aspa invalid ipv5", ExecCode::Nomatch),
        ("show bgp aspa invalid vpnv4", ExecCode::Nomatch),
    ];
    for (cmd, code) in refused {
        let (got, _, _) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(got, code, "`{cmd}`");
    }

    // The records are the RPKI task's to show, as they were.
    let (code, _, state) = parse("show rpki aspa", exec.entry.clone(), None, State::new());
    assert_eq!(code, ExecCode::Success);
    assert_eq!(show_proto(&state.paths), "rpki");
    // And `show bgp rpki` parses as it did.
    let (code, _, state) = parse(
        "show bgp rpki invalid",
        exec.entry.clone(),
        None,
        State::new(),
    );
    assert_eq!(code, ExecCode::Success);
    assert_eq!(path_from_command(&state.paths).0, "/show/bgp/rpki");
}

/// `show bgp vrf X aspa <state> [ipv4|ipv6]`: the same selector inside
/// a VRF. The manager takes `vrf X` out and hands the VRF's task the
/// command the default instance would get; while no task runs for the
/// VRF the default instance answers under the path with `vrf` in it.
#[test]
fn show_bgp_vrf_aspa_grammar_routes_to_the_vrf() {
    let cm = manager("show-bgp-vrf-aspa");
    let exec = cm.modes.get("exec").expect("exec mode");
    let cases: [(&str, &str, &str, &[&str]); 5] = [
        (
            "show bgp vrf red aspa valid",
            "/show/bgp/vrf/aspa",
            "/show/bgp/aspa",
            &["valid"],
        ),
        (
            "show bgp vrf red aspa unknown",
            "/show/bgp/vrf/aspa",
            "/show/bgp/aspa",
            &["unknown"],
        ),
        (
            "show bgp vrf red aspa invalid",
            "/show/bgp/vrf/aspa",
            "/show/bgp/aspa",
            &["invalid"],
        ),
        (
            "show bgp vrf red aspa invalid ipv4",
            "/show/bgp/vrf/aspa/ipv4",
            "/show/bgp/aspa/ipv4",
            &["invalid"],
        ),
        (
            "show bgp vrf red aspa invalid ipv6",
            "/show/bgp/vrf/aspa/ipv6",
            "/show/bgp/aspa/ipv6",
            &["invalid"],
        ),
    ];
    for (cmd, path, in_vrf, args) in cases {
        let (code, _, state) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(code, ExecCode::Success, "parse `{cmd}`");
        assert_eq!(show_proto(&state.paths), "bgp", "routing for `{cmd}`");
        // As the default instance gets it, with the VRF's name first.
        let (got, got_args) = path_from_command(&state.paths);
        assert_eq!(got, path, "`{cmd}`");
        assert_eq!(got_args.0[0], "red", "`{cmd}`");
        assert_eq!(
            got_args.0.iter().skip(1).collect::<Vec<_>>(),
            args,
            "`{cmd}`"
        );
        // As the VRF's task gets it.
        let (name, rewritten) = vrf_redirect_split(&state.paths).expect("a VRF command");
        assert_eq!(name, "red", "`{cmd}`");
        let (got, got_args) = path_from_command(&rewritten);
        assert_eq!(got, in_vrf, "`{cmd}`");
        assert_eq!(got_args.0, args, "`{cmd}`");
    }

    let refused = [
        ("show bgp vrf red aspa", ExecCode::Incomplete),
        ("show bgp vrf red aspa unverified", ExecCode::Nomatch),
        ("show bgp vrf red aspa invalid vpnv4", ExecCode::Nomatch),
    ];
    for (cmd, code) in refused {
        let (got, _, _) = parse(cmd, exec.entry.clone(), None, State::new());
        assert_eq!(got, code, "`{cmd}`");
    }
}

/// A commit reaches the task as one line per node that differs, and the
/// database follows each commit: an entry added, its max-length changed
/// and removed, an origin AS added and removed, a prefix removed, the
/// whole container removed.
#[test]
fn a_commit_is_in_the_database_when_it_ends() {
    let cm = manager("commit");
    let mut rpki = subscribed(&cm);

    commit(
        &cm,
        &[
            "set rpki static 192.0.2.0/24 origin-as 65001",
            "set rpki static 2001:db8::/32 origin-as 65002 max-length 48",
        ],
    );
    assert_eq!(
        running(&cm),
        "rpki static 192.0.2.0/24\n\
         rpki static 192.0.2.0/24 origin-as 65001\n\
         rpki static 2001:db8::/32\n\
         rpki static 2001:db8::/32 origin-as 65002\n\
         rpki static 2001:db8::/32 origin-as 65002 max-length 48\n"
    );
    assert_eq!(vrps(&rpki), NONE, "nothing before the task takes its lines");
    assert_eq!(
        deliver(&mut rpki),
        [
            "Set /rpki/static 192.0.2.0/24",
            "Set /rpki/static 2001:db8::/32",
            "Set /rpki/static/origin-as 192.0.2.0/24 65001",
            "Set /rpki/static/origin-as 2001:db8::/32 65002",
            "Set /rpki/static/origin-as/max-length 2001:db8::/32 65002 48",
        ]
    );
    assert_eq!(
        vrps(&rpki),
        ["192.0.2.0/24 24 65001", "2001:db8::/32 48 65002"]
    );

    // A changed max-length: the old value deleted, the new one set.
    commit(
        &cm,
        &["set rpki static 2001:db8::/32 origin-as 65002 max-length 64"],
    );
    assert_eq!(
        deliver(&mut rpki),
        [
            "Delete /rpki/static/origin-as/max-length 2001:db8::/32 65002 48",
            "Set /rpki/static/origin-as/max-length 2001:db8::/32 65002 64",
        ]
    );
    assert_eq!(
        vrps(&rpki),
        ["192.0.2.0/24 24 65001", "2001:db8::/32 64 65002"]
    );

    // The max-length alone deleted: back to the prefix's own length.
    commit(
        &cm,
        &["delete rpki static 2001:db8::/32 origin-as 65002 max-length"],
    );
    assert_eq!(
        deliver(&mut rpki),
        ["Delete /rpki/static/origin-as/max-length 2001:db8::/32 65002 64"]
    );
    assert_eq!(
        vrps(&rpki),
        ["192.0.2.0/24 24 65001", "2001:db8::/32 32 65002"]
    );

    // A second origin AS for a prefix, then the first one deleted.
    commit(&cm, &["set rpki static 192.0.2.0/24 origin-as 0"]);
    deliver(&mut rpki);
    assert_eq!(
        vrps(&rpki),
        [
            "192.0.2.0/24 24 0",
            "192.0.2.0/24 24 65001",
            "2001:db8::/32 32 65002"
        ]
    );
    commit(&cm, &["delete rpki static 192.0.2.0/24 origin-as 65001"]);
    assert_eq!(
        deliver(&mut rpki),
        ["Delete /rpki/static/origin-as 192.0.2.0/24 65001"]
    );
    assert_eq!(vrps(&rpki), ["192.0.2.0/24 24 0", "2001:db8::/32 32 65002"]);

    // A commit of something else changes nothing here.
    commit(&cm, &["set system hostname r1"]);
    assert_eq!(deliver(&mut rpki), ["Set /system/hostname r1"]);
    assert_eq!(vrps(&rpki), ["192.0.2.0/24 24 0", "2001:db8::/32 32 65002"]);

    // A prefix deleted: a line for it and one for each node under it.
    commit(&cm, &["delete rpki static 2001:db8::/32"]);
    assert_eq!(
        deliver(&mut rpki),
        [
            "Delete /rpki/static 2001:db8::/32",
            "Delete /rpki/static/origin-as 2001:db8::/32 65002",
        ]
    );
    assert_eq!(vrps(&rpki), ["192.0.2.0/24 24 0"]);

    // The whole container.
    commit(&cm, &["delete rpki"]);
    deliver(&mut rpki);
    assert_eq!(vrps(&rpki), NONE);
    assert_eq!(running(&cm), "system hostname r1\n");
}

/// The schema takes more than one spelling of a prefix and of a number,
/// each a list entry of its own. They are one VRP, there while any of
/// the entries is.
#[test]
fn two_spellings_of_an_entry_are_one_vrp_while_either_is_configured() {
    let cm = manager("spellings");
    let mut rpki = subscribed(&cm);
    commit(
        &cm,
        &[
            "set rpki static 2001:db8::/32 origin-as 65001",
            "set rpki static 2001:DB8::/32 origin-as 065001",
        ],
    );
    deliver(&mut rpki);
    assert_eq!(
        running(&cm)
            .lines()
            .filter(|l| l.contains("origin-as"))
            .count(),
        2,
        "two entries of the list: {}",
        running(&cm)
    );
    assert_eq!(vrps(&rpki), ["2001:db8::/32 32 65001"]);

    commit(&cm, &["delete rpki static 2001:db8::/32"]);
    deliver(&mut rpki);
    assert_eq!(vrps(&rpki), ["2001:db8::/32 32 65001"]);

    commit(&cm, &["delete rpki static 2001:DB8::/32"]);
    deliver(&mut rpki);
    assert_eq!(vrps(&rpki), NONE);
}

/// What the schema's types let through and a VRP cannot be — a prefix
/// with host bits, a max-length outside the prefix's range — fails the
/// commit: nothing of it reaches the running config or the task.
#[test]
fn a_static_vrp_the_schema_cannot_refuse_fails_the_commit() {
    let cm = manager("check");
    let mut rpki = subscribed(&cm);
    commit(&cm, &["set rpki static 198.51.100.0/24 origin-as 65009"]);
    deliver(&mut rpki);
    let before = running(&cm);

    edit(&cm, "set rpki static 192.0.2.1/24 origin-as 65001");
    assert_eq!(
        cm.commit_config().expect_err("host bits").to_string(),
        "'rpki static 192.0.2.1/24': 192.0.2.1/24 has host bits set; \
         the prefix is 192.0.2.0/24"
    );
    cm.store.discard();

    edit(
        &cm,
        "set rpki static 192.0.2.0/24 origin-as 65001 max-length 33",
    );
    assert_eq!(
        cm.commit_config().expect_err("too long").to_string(),
        "'rpki static 192.0.2.0/24 origin-as 65001 max-length 33': \
         max-length 33 must be between 24 and 32 for 192.0.2.0/24"
    );
    cm.store.discard();

    edit(
        &cm,
        "set rpki static 2001:db8::/32 origin-as 65001 max-length 24",
    );
    assert_eq!(
        cm.commit_config().expect_err("too short").to_string(),
        "'rpki static 2001:db8::/32 origin-as 65001 max-length 24': \
         max-length 24 must be between 32 and 128 for 2001:db8::/32"
    );
    cm.store.discard();

    // A max-length made too short for an entry already committed.
    edit(
        &cm,
        "set rpki static 198.51.100.0/24 origin-as 65009 max-length 16",
    );
    assert!(cm.commit_config().is_err());
    cm.store.discard();

    assert_eq!(running(&cm), before);
    assert_eq!(deliver(&mut rpki), NONE);
    assert_eq!(vrps(&rpki), ["198.51.100.0/24 24 65009"]);

    // The edges pass.
    commit(
        &cm,
        &[
            "set rpki static 192.0.2.0/24 origin-as 65001 max-length 24",
            "set rpki static 192.0.2.0/24 origin-as 65002 max-length 32",
            "set rpki static 2001:db8::/32 origin-as 65001 max-length 128",
            "set rpki static 192.0.2.1/32 origin-as 65003",
        ],
    );
    deliver(&mut rpki);
    assert_eq!(
        vrps(&rpki),
        [
            "192.0.2.0/24 24 65001",
            "192.0.2.0/24 32 65002",
            "192.0.2.1/32 32 65003",
            "198.51.100.0/24 24 65009",
            "2001:db8::/32 128 65001",
        ]
    );
}

/// The startup config: what `save` writes for `rpki static` is what a
/// start reads back into the database.
#[test]
fn the_saved_config_loads_into_the_database_at_startup() {
    let saved = "rpki {\n\
                 \x20 static 192.0.2.0/24 {\n\
                 \x20   origin-as 65001;\n\
                 \x20   origin-as 65002 {\n\
                 \x20     max-length 28;\n\
                 \x20   }\n\
                 \x20 }\n\
                 \x20 static 2001:db8::/32 {\n\
                 \x20   origin-as 0 {\n\
                 \x20     max-length 128;\n\
                 \x20   }\n\
                 \x20 }\n\
                 }\n";

    let cm = manager("save");
    commit(
        &cm,
        &[
            "set rpki static 192.0.2.0/24 origin-as 65001",
            "set rpki static 192.0.2.0/24 origin-as 65002 max-length 28",
            "set rpki static 2001:db8::/32 origin-as 0 max-length 128",
        ],
    );
    assert_eq!(cm.serialize_running(ConfigFormat::Cli), saved);
    // The same as the YAML document `vtyctl apply` and the BDD configs
    // are written in.
    let yaml = cm.serialize_running(ConfigFormat::Yaml);
    assert_eq!(
        yaml,
        "rpki:\n\
         \x20 static:\n\
         \x20 - prefix: 192.0.2.0/24\n\
         \x20   origin-as:\n\
         \x20   - as: 65001\n\
         \x20   - as: 65002\n\
         \x20     max-length: 28\n\
         \x20 - prefix: 2001:db8::/32\n\
         \x20   origin-as:\n\
         \x20   - as: 0\n\
         \x20     max-length: 128\n"
    );

    for (name, text) in [("startup-cli", saved), ("startup-yaml", yaml.as_str())] {
        let path = temp_path(name);
        std::fs::write(&path, text).expect("startup config written");
        let cm = test_support::manager(&path, Vec::new(), Default::default());
        let mut rpki = subscribed(&cm);
        cm.load_config();
        let _ = std::fs::remove_file(&path);
        deliver(&mut rpki);
        assert_eq!(
            vrps(&rpki),
            [
                "192.0.2.0/24 24 65001",
                "192.0.2.0/24 28 65002",
                "2001:db8::/32 128 0",
            ],
            "{name}"
        );
    }
}

/// The ASPA records in the task's database, as `customer: providers`.
fn aspas(rpki: &Rpki) -> Vec<String> {
    let table = rpki.db.aspa();
    table
        .iter()
        .map(|entry| {
            let providers: Vec<String> = entry.providers.iter().map(u32::to_string).collect();
            format!("{}: {}", entry.customer, providers.join(" "))
        })
        .collect()
}

/// The config grammar of `rpki aspa`: a customer AS, and under it the
/// ASes it names as its providers.
#[test]
fn rpki_aspa_grammar() {
    let cm = manager("aspa-grammar");
    let cases: [(&str, &str, &[&str]); 4] = [
        (
            "rpki aspa customer 64496",
            "/rpki/aspa/customer",
            &["64496"],
        ),
        (
            "rpki aspa customer 64496 provider 64497",
            "/rpki/aspa/customer/provider",
            &["64496", "64497"],
        ),
        (
            "rpki aspa customer 4294967295 provider 0",
            "/rpki/aspa/customer/provider",
            &["4294967295", "0"],
        ),
        (
            "rpki aspa customer 1 provider 4294967295",
            "/rpki/aspa/customer/provider",
            &["1", "4294967295"],
        ),
    ];
    for (line, path, args) in cases {
        let paths = cm
            .paths(line.to_string())
            .unwrap_or_else(|| panic!("`{line}` parses"));
        let (got, got_args) = path_from_command(&paths);
        assert_eq!(got, path, "`{line}`");
        assert_eq!(got_args.0, args, "`{line}`");
    }

    let configure = cm.modes.get("configure").expect("configure mode");
    let refused = [
        ("set rpki aspa", ExecCode::Incomplete),
        ("set rpki aspa customer", ExecCode::Incomplete),
        (
            "set rpki aspa customer 64496 provider",
            ExecCode::Incomplete,
        ),
        ("set rpki aspa customer x", ExecCode::Nomatch),
        ("set rpki aspa customer 4294967296", ExecCode::Nomatch),
        ("set rpki aspa customer 64496 provider x", ExecCode::Nomatch),
        (
            "set rpki aspa customer 64496 provider 4294967296",
            ExecCode::Nomatch,
        ),
        // A provider is a customer AS's.
        ("set rpki aspa provider 64497", ExecCode::Nomatch),
        // One provider to a line.
        (
            "set rpki aspa customer 64496 provider 64497 64498",
            ExecCode::Nomatch,
        ),
    ];
    for (line, code) in refused {
        assert_eq!(cm.execute(configure, line).0, code, "`{line}`");
    }
    assert_eq!(test_support::candidate(&cm), "");
}

/// A commit of `rpki aspa` is in the ASPA table when it ends: a record
/// made, a provider added and taken away, a record removed, the whole
/// container removed.
#[test]
fn a_commit_of_aspa_records_is_in_the_table_when_it_ends() {
    let cm = manager("aspa-commit");
    let mut rpki = subscribed(&cm);

    commit(
        &cm,
        &[
            "set rpki aspa customer 64496 provider 64498",
            "set rpki aspa customer 64496 provider 64497",
            "set rpki aspa customer 64499 provider 0",
        ],
    );
    assert_eq!(
        running(&cm),
        "rpki aspa customer 64496\n\
         rpki aspa customer 64496 provider 64497\n\
         rpki aspa customer 64496 provider 64498\n\
         rpki aspa customer 64499\n\
         rpki aspa customer 64499 provider 0\n"
    );
    assert_eq!(
        aspas(&rpki),
        NONE,
        "nothing before the task takes its lines"
    );
    assert_eq!(
        deliver(&mut rpki),
        [
            "Set /rpki/aspa/customer 64496",
            "Set /rpki/aspa/customer 64499",
            "Set /rpki/aspa/customer/provider 64496 64497",
            "Set /rpki/aspa/customer/provider 64496 64498",
            "Set /rpki/aspa/customer/provider 64499 0",
        ]
    );
    assert_eq!(aspas(&rpki), ["64496: 64497 64498", "64499: 0"]);
    // An ASPA record is no VRP.
    assert_eq!(vrps(&rpki), NONE);
    assert!(!rpki.db.active());

    // A provider added, and one taken away.
    commit(
        &cm,
        &[
            "set rpki aspa customer 64496 provider 64500",
            "delete rpki aspa customer 64496 provider 64497",
        ],
    );
    assert_eq!(
        deliver(&mut rpki),
        [
            "Delete /rpki/aspa/customer/provider 64496 64497",
            "Set /rpki/aspa/customer/provider 64496 64500",
        ]
    );
    assert_eq!(aspas(&rpki), ["64496: 64498 64500", "64499: 0"]);

    // Provider 0 gives way to a provider in one commit.
    commit(
        &cm,
        &[
            "delete rpki aspa customer 64499 provider 0",
            "set rpki aspa customer 64499 provider 64497",
        ],
    );
    deliver(&mut rpki);
    assert_eq!(aspas(&rpki), ["64496: 64498 64500", "64499: 64497"]);

    // A commit of something else changes nothing here.
    commit(&cm, &["set rpki static 192.0.2.0/24 origin-as 65001"]);
    deliver(&mut rpki);
    assert_eq!(aspas(&rpki), ["64496: 64498 64500", "64499: 64497"]);
    assert_eq!(vrps(&rpki), ["192.0.2.0/24 24 65001"]);

    // A customer AS deleted: a line for it and one for each provider.
    commit(&cm, &["delete rpki aspa customer 64496"]);
    assert_eq!(
        deliver(&mut rpki),
        [
            "Delete /rpki/aspa/customer 64496",
            "Delete /rpki/aspa/customer/provider 64496 64498",
            "Delete /rpki/aspa/customer/provider 64496 64500",
        ]
    );
    assert_eq!(aspas(&rpki), ["64499: 64497"]);

    // The whole container; the static VRPs are not under it.
    commit(&cm, &["delete rpki aspa"]);
    deliver(&mut rpki);
    assert_eq!(aspas(&rpki), NONE);
    assert_eq!(vrps(&rpki), ["192.0.2.0/24 24 65001"]);
    assert_eq!(
        running(&cm),
        "rpki static 192.0.2.0/24\nrpki static 192.0.2.0/24 origin-as 65001\n"
    );
}

/// What the schema lets through and an ASPA record cannot be fails the
/// commit: nothing of it reaches the running config or the task.
#[test]
fn an_aspa_record_the_schema_cannot_refuse_fails_the_commit() {
    let cm = manager("aspa-check");
    let mut rpki = subscribed(&cm);
    commit(&cm, &["set rpki aspa customer 64496 provider 64497"]);
    deliver(&mut rpki);
    let before = running(&cm);

    let cases: [(&[&str], &str); 6] = [
        (
            &["set rpki aspa customer 0 provider 64497"],
            "rpki aspa customer 0: AS 0 is no customer AS",
        ),
        (
            &["set rpki aspa customer 64499"],
            "rpki aspa customer 64499: no provider; \
             `provider 0` is how a customer AS says that it has none",
        ),
        (
            &["set rpki aspa customer 64499 provider 64499"],
            "rpki aspa customer 64499: AS 64499 is not its own provider",
        ),
        (
            &[
                "set rpki aspa customer 64499 provider 0",
                "set rpki aspa customer 64499 provider 64497",
            ],
            "rpki aspa customer 64499: provider 0 says that the AS has no provider; \
             it does not go with provider 64497",
        ),
        // To a record already committed.
        (
            &["set rpki aspa customer 64496 provider 0"],
            "rpki aspa customer 64496: provider 0 says that the AS has no provider; \
             it does not go with provider 64497",
        ),
        // Its last provider taken away: the customer AS is still there.
        (
            &["delete rpki aspa customer 64496 provider 64497"],
            "rpki aspa customer 64496: no provider; \
             `provider 0` is how a customer AS says that it has none",
        ),
    ];
    for (lines, why) in cases {
        for line in lines {
            edit(&cm, line);
        }
        assert_eq!(
            cm.commit_config().expect_err(why).to_string(),
            why,
            "{lines:?}"
        );
        cm.store.discard();
    }
    // Each finding has its line.
    edit(&cm, "set rpki aspa customer 0 provider 1");
    edit(&cm, "set rpki aspa customer 64499 provider 64499");
    assert_eq!(
        cm.commit_config().expect_err("two findings").to_string(),
        "rpki aspa customer 0: AS 0 is no customer AS\n\
         rpki aspa customer 64499: AS 64499 is not its own provider"
    );
    cm.store.discard();

    assert_eq!(running(&cm), before);
    assert_eq!(deliver(&mut rpki), NONE);
    assert_eq!(aspas(&rpki), ["64496: 64497"]);

    // The customer AS deleted with its last provider passes.
    commit(&cm, &["delete rpki aspa customer 64496"]);
    deliver(&mut rpki);
    assert_eq!(aspas(&rpki), NONE);
}

/// The startup config: what `save` writes for `rpki aspa` is what a
/// start reads back into the table. A record a commit would refuse is
/// left out at startup, and the others are there.
#[test]
fn the_saved_aspa_records_load_at_startup() {
    let saved = "rpki {\n\
                 \x20 aspa {\n\
                 \x20   customer 64496 {\n\
                 \x20     provider 64497;\n\
                 \x20     provider 64498;\n\
                 \x20   }\n\
                 \x20   customer 64499 {\n\
                 \x20     provider 0;\n\
                 \x20   }\n\
                 \x20 }\n\
                 }\n";

    let cm = manager("aspa-save");
    commit(
        &cm,
        &[
            "set rpki aspa customer 64496 provider 64497",
            "set rpki aspa customer 64496 provider 64498",
            "set rpki aspa customer 64499 provider 0",
        ],
    );
    assert_eq!(cm.serialize_running(ConfigFormat::Cli), saved);
    let yaml = cm.serialize_running(ConfigFormat::Yaml);
    assert_eq!(
        yaml,
        "rpki:\n\
         \x20 aspa:\n\
         \x20   customer:\n\
         \x20   - as: 64496\n\
         \x20     provider:\n\
         \x20     - as: 64497\n\
         \x20     - as: 64498\n\
         \x20   - as: 64499\n\
         \x20     provider:\n\
         \x20     - as: 0\n"
    );

    for (name, text) in [
        ("aspa-startup-cli", saved),
        ("aspa-startup-yaml", yaml.as_str()),
    ] {
        let path = temp_path(name);
        std::fs::write(&path, text).expect("startup config written");
        let cm = test_support::manager(&path, Vec::new(), Default::default());
        let mut rpki = subscribed(&cm);
        cm.load_config();
        let _ = std::fs::remove_file(&path);
        deliver(&mut rpki);
        assert_eq!(aspas(&rpki), ["64496: 64497 64498", "64499: 0"], "{name}");
    }

    // A startup config is not refused for a record that is none.
    let bad = "rpki {\n\
               \x20 aspa {\n\
               \x20   customer 64496 {\n\
               \x20     provider 64497;\n\
               \x20   }\n\
               \x20   customer 64499 {\n\
               \x20     provider 0;\n\
               \x20     provider 64497;\n\
               \x20   }\n\
               \x20   customer 64500;\n\
               \x20 }\n\
               }\n";
    let path = temp_path("aspa-startup-bad");
    std::fs::write(&path, bad).expect("startup config written");
    let cm = test_support::manager(&path, Vec::new(), Default::default());
    let mut rpki = subscribed(&cm);
    cm.load_config();
    let _ = std::fs::remove_file(&path);
    deliver(&mut rpki);
    assert_eq!(aspas(&rpki), ["64496: 64497"]);
    assert!(running(&cm).contains("rpki aspa customer 64499 provider 0"));
}

/// The config grammar of a cache: a name, and under it the address, the
/// port, how it is reached (the VRF, the source address, TCP-AO) and the
/// three intervals, each inside the range RFC 8210 §6 gives it. `rpki
/// tracing` beside it.
#[test]
fn rpki_cache_grammar() {
    let cm = manager("cache-grammar");
    let cases: [(&str, &str, &[&str]); 20] = [
        ("rpki cache rtr1", "/rpki/cache", &["rtr1"]),
        (
            "rpki cache rtr1 address 192.0.2.10",
            "/rpki/cache/address",
            &["rtr1", "192.0.2.10"],
        ),
        (
            "rpki cache rtr1 address 2001:db8::10",
            "/rpki/cache/address",
            &["rtr1", "2001:db8::10"],
        ),
        (
            "rpki cache rtr1 port 3323",
            "/rpki/cache/port",
            &["rtr1", "3323"],
        ),
        (
            "rpki cache rtr1 port 65535",
            "/rpki/cache/port",
            &["rtr1", "65535"],
        ),
        (
            "rpki cache rtr1 refresh-interval 1",
            "/rpki/cache/refresh-interval",
            &["rtr1", "1"],
        ),
        (
            "rpki cache rtr1 refresh-interval 86400",
            "/rpki/cache/refresh-interval",
            &["rtr1", "86400"],
        ),
        (
            "rpki cache rtr1 retry-interval 7200",
            "/rpki/cache/retry-interval",
            &["rtr1", "7200"],
        ),
        (
            "rpki cache rtr1 expire-interval 600",
            "/rpki/cache/expire-interval",
            &["rtr1", "600"],
        ),
        (
            "rpki cache rtr1 expire-interval 172800",
            "/rpki/cache/expire-interval",
            &["rtr1", "172800"],
        ),
        (
            "rpki cache rtr1 vrf mgmt",
            "/rpki/cache/vrf",
            &["rtr1", "mgmt"],
        ),
        (
            "rpki cache rtr1 source-address 192.0.2.1",
            "/rpki/cache/source-address",
            &["rtr1", "192.0.2.1"],
        ),
        (
            "rpki cache rtr1 source-address 2001:db8::1",
            "/rpki/cache/source-address",
            &["rtr1", "2001:db8::1"],
        ),
        ("rpki cache rtr1 tcp-ao", "/rpki/cache/tcp-ao", &["rtr1"]),
        (
            "rpki cache rtr1 tcp-ao key-chain RTR",
            "/rpki/cache/tcp-ao/key-chain",
            &["rtr1", "RTR"],
        ),
        (
            "rpki cache rtr1 tcp-ao include-tcp-options false",
            "/rpki/cache/tcp-ao/include-tcp-options",
            &["rtr1", "false"],
        ),
        ("rpki tracing all", "/rpki/tracing/all", &[]),
        ("rpki tracing session", "/rpki/tracing/session", &[]),
        ("rpki tracing packet", "/rpki/tracing/packet", &[]),
        ("rpki tracing table", "/rpki/tracing/table", &[]),
    ];
    for (line, path, args) in cases {
        let paths = cm
            .paths(line.to_string())
            .unwrap_or_else(|| panic!("`{line}` parses"));
        let (got, got_args) = path_from_command(&paths);
        assert_eq!(got, path, "`{line}`");
        assert_eq!(got_args.0, args, "`{line}`");
    }

    let configure = cm.modes.get("configure").expect("configure mode");
    let refused = [
        ("set rpki cache", ExecCode::Incomplete),
        ("set rpki cache rtr1 address", ExecCode::Incomplete),
        ("set rpki cache rtr1 address nonsense", ExecCode::Nomatch),
        // An address, not a prefix and not a host name.
        (
            "set rpki cache rtr1 address 192.0.2.0/24",
            ExecCode::Nomatch,
        ),
        (
            "set rpki cache rtr1 address rpki.example.net",
            ExecCode::Nomatch,
        ),
        ("set rpki cache rtr1 port 0", ExecCode::Nomatch),
        ("set rpki cache rtr1 port 65536", ExecCode::Nomatch),
        ("set rpki cache rtr1 refresh-interval 0", ExecCode::Nomatch),
        (
            "set rpki cache rtr1 refresh-interval 86401",
            ExecCode::Nomatch,
        ),
        ("set rpki cache rtr1 retry-interval 0", ExecCode::Nomatch),
        ("set rpki cache rtr1 retry-interval 7201", ExecCode::Nomatch),
        ("set rpki cache rtr1 expire-interval 599", ExecCode::Nomatch),
        (
            "set rpki cache rtr1 expire-interval 172801",
            ExecCode::Nomatch,
        ),
        ("set rpki cache rtr1 vrf", ExecCode::Incomplete),
        // An address, as `address` is.
        (
            "set rpki cache rtr1 source-address 192.0.2.0/24",
            ExecCode::Nomatch,
        ),
        ("set rpki cache rtr1 source-address eth0", ExecCode::Nomatch),
        ("set rpki cache rtr1 tcp-ao key-chain", ExecCode::Incomplete),
        (
            "set rpki cache rtr1 tcp-ao include-tcp-options maybe",
            ExecCode::Nomatch,
        ),
        // A BGP neighbor has it; RTR is not spoken over TCP MD5 here.
        ("set rpki cache rtr1 tcp-md5 password x", ExecCode::Nomatch),
        ("set rpki tracing bogus", ExecCode::Nomatch),
    ];
    for (line, code) in refused {
        assert_eq!(cm.execute(configure, line).0, code, "`{line}`");
    }
    assert_eq!(test_support::candidate(&cm), "");
}

/// A commit's `rpki cache` lines reach the task, which dials the cache
/// at the commit's end, starts it over when its address or port changes
/// and on `clear rpki cache`, and forgets it when it is deleted.
#[test]
fn a_commit_starts_changes_and_removes_a_cache() {
    let cm = manager("cache-commit");
    let (mut rpki, dials) = subscribed_offline(&cm);

    commit(
        &cm,
        &[
            "set rpki cache rtr1 address 192.0.2.10",
            "set rpki cache rtr1 retry-interval 30",
            "set rpki cache rtr2 address 2001:db8::10",
            "set rpki cache rtr2 port 3323",
            "set rpki tracing session",
        ],
    );
    assert_eq!(
        running(&cm),
        "rpki cache rtr1\n\
         rpki cache rtr1 address 192.0.2.10\n\
         rpki cache rtr1 retry-interval 30\n\
         rpki cache rtr2\n\
         rpki cache rtr2 address 2001:db8::10\n\
         rpki cache rtr2 port 3323\n\
         rpki tracing session\n"
    );
    assert!(!rpki.db.active());
    assert_eq!(
        deliver(&mut rpki),
        [
            "Set /rpki/cache rtr1",
            "Set /rpki/cache rtr2",
            "Set /rpki/cache/address rtr1 192.0.2.10",
            "Set /rpki/cache/address rtr2 2001:db8::10",
            "Set /rpki/cache/port rtr2 3323",
            "Set /rpki/cache/retry-interval rtr1 30",
            "Set /rpki/tracing/session ",
        ]
    );
    assert!(rpki.db.active());
    assert_eq!(dialed(&dials), ["192.0.2.10:323", "[2001:db8::10]:3323"]);

    // An interval, and tracing: no session is touched.
    commit(
        &cm,
        &[
            "set rpki cache rtr1 retry-interval 60",
            "set rpki tracing packet",
        ],
    );
    deliver(&mut rpki);
    assert_eq!(dialed(&dials), NONE);

    // The port: that cache starts over.
    commit(&cm, &["set rpki cache rtr2 port 8282"]);
    assert_eq!(
        deliver(&mut rpki),
        [
            "Delete /rpki/cache/port rtr2 3323",
            "Set /rpki/cache/port rtr2 8282",
        ]
    );
    assert_eq!(dialed(&dials), ["[2001:db8::10]:8282"]);

    // `clear rpki cache [NAME]`: `vtyctl clear` has the line parsed in
    // configure mode, where the `clear` tree is.
    let configure = cm.modes.get("configure").expect("configure mode");
    let clear = |line: &str| cm.execute(configure, line).0;
    assert_eq!(clear("clear rpki cache rtr1"), ExecCode::Show);
    assert_eq!(deliver(&mut rpki), ["Clear /clear/rpki/cache rtr1"]);
    assert_eq!(dialed(&dials), ["192.0.2.10:323"]);
    assert_eq!(clear("clear rpki cache"), ExecCode::Show);
    assert_eq!(deliver(&mut rpki), ["Clear /clear/rpki/cache "]);
    assert_eq!(dialed(&dials), ["192.0.2.10:323", "[2001:db8::10]:8282"]);
    assert_eq!(clear("clear rpki cache nope"), ExecCode::Show);
    assert_eq!(deliver(&mut rpki), ["Clear /clear/rpki/cache nope"]);
    assert_eq!(dialed(&dials), NONE);
    assert_eq!(clear("clear rpki cache rtr1 rtr2"), ExecCode::Nomatch);
    assert_eq!(clear("clear rpki"), ExecCode::Incomplete);
    assert_eq!(deliver(&mut rpki), NONE);

    // One cache deleted, then the other: nothing feeds the table.
    commit(&cm, &["delete rpki cache rtr1"]);
    assert_eq!(
        deliver(&mut rpki),
        [
            "Delete /rpki/cache rtr1",
            "Delete /rpki/cache/address rtr1 192.0.2.10",
            "Delete /rpki/cache/retry-interval rtr1 60",
        ]
    );
    assert!(rpki.db.active());
    commit(&cm, &["delete rpki cache"]);
    deliver(&mut rpki);
    assert!(!rpki.db.active());
    assert_eq!(dialed(&dials), NONE);
    assert_eq!(running(&cm), "rpki tracing packet\nrpki tracing session\n");
}

/// How a cache is reached, through the manager: the lines of `vrf`,
/// `source-address` and `tcp-ao` as the task takes them, and what it
/// then dials with.
#[test]
fn a_commit_says_how_a_cache_is_reached() {
    let cm = manager("cache-reach");
    let (mut rpki, dials) = subscribed_offline(&cm);

    commit(
        &cm,
        &[
            "set rpki cache rtr1 address 192.0.2.10",
            "set rpki cache rtr1 source-address 192.0.2.1",
        ],
    );
    assert_eq!(
        deliver(&mut rpki),
        [
            "Set /rpki/cache rtr1",
            "Set /rpki/cache/address rtr1 192.0.2.10",
            "Set /rpki/cache/source-address rtr1 192.0.2.1",
        ]
    );
    let dial = dials.lock().unwrap().pop().expect("dialed");
    assert_eq!(dial.how.source, Some("192.0.2.1".parse().unwrap()));
    assert_eq!((&dial.how.vrf, &dial.how.ao), (&None, &None));

    // In a VRF, under TCP-AO: no connection before the one is in the
    // kernel and the other has a key.
    commit(
        &cm,
        &[
            "set rpki cache rtr1 vrf mgmt",
            "set rpki cache rtr1 tcp-ao key-chain RTR",
            "set rpki cache rtr1 tcp-ao include-tcp-options false",
        ],
    );
    assert_eq!(
        deliver(&mut rpki),
        [
            "Set /rpki/cache/tcp-ao rtr1",
            "Set /rpki/cache/tcp-ao/include-tcp-options rtr1 false",
            "Set /rpki/cache/tcp-ao/key-chain rtr1 RTR",
            "Set /rpki/cache/vrf rtr1 mgmt",
        ]
    );
    assert_eq!(dialed(&dials), NONE);
    assert_eq!(
        running(&cm),
        "rpki cache rtr1\n\
         rpki cache rtr1 address 192.0.2.10\n\
         rpki cache rtr1 source-address 192.0.2.1\n\
         rpki cache rtr1 tcp-ao\n\
         rpki cache rtr1 tcp-ao include-tcp-options false\n\
         rpki cache rtr1 tcp-ao key-chain RTR\n\
         rpki cache rtr1 vrf mgmt\n"
    );

    // `tcp-ao` deleted as a whole: a line for each node under it.
    commit(&cm, &["delete rpki cache rtr1 tcp-ao"]);
    assert_eq!(
        deliver(&mut rpki),
        [
            "Delete /rpki/cache/tcp-ao rtr1",
            "Delete /rpki/cache/tcp-ao/include-tcp-options rtr1 false",
            "Delete /rpki/cache/tcp-ao/key-chain rtr1 RTR",
        ]
    );
    commit(&cm, &["delete rpki cache rtr1 vrf"]);
    assert_eq!(deliver(&mut rpki), ["Delete /rpki/cache/vrf rtr1 mgmt"]);
    assert_eq!(dialed(&dials), ["192.0.2.10:323"]);
}

/// What the schema cannot say about the cache list fails the commit
/// (`check::rpki_cache`).
#[test]
fn a_cache_list_the_schema_cannot_refuse_fails_the_commit() {
    let cm = manager("cache-check");
    let (mut rpki, dials) = subscribed_offline(&cm);
    commit(&cm, &["set rpki cache rtr1 address 192.0.2.10"]);
    deliver(&mut rpki);
    dialed(&dials);
    let before = running(&cm);

    let refused: [(&[&str], &str); 10] = [
        (
            &["set rpki cache static address 192.0.2.11"],
            "rpki cache static: `static` names the local configuration (rpki static); \
             use another name",
        ),
        // Against the other two as configured.
        (
            &[
                "set rpki cache rtr1 expire-interval 600",
                "set rpki cache rtr1 refresh-interval 600",
                "set rpki cache rtr1 retry-interval 60",
            ],
            "rpki cache rtr1: expire-interval 600 must be greater than refresh-interval 600",
        ),
        (
            &[
                "set rpki cache rtr1 expire-interval 700",
                "set rpki cache rtr1 refresh-interval 60",
                "set rpki cache rtr1 retry-interval 701",
            ],
            "rpki cache rtr1: expire-interval 700 must be greater than retry-interval 701",
        ),
        // And against their defaults where they are not.
        (
            &["set rpki cache rtr1 expire-interval 3600"],
            "rpki cache rtr1: expire-interval 3600 must be greater than \
             refresh-interval 3600 (the default)",
        ),
        (
            &[
                "set rpki cache rtr1 expire-interval 600",
                "set rpki cache rtr1 refresh-interval 300",
            ],
            "rpki cache rtr1: expire-interval 600 must be greater than \
             retry-interval 600 (the default)",
        ),
        (
            &["set rpki cache rtr1 refresh-interval 7200"],
            "rpki cache rtr1: expire-interval 7200 (the default) must be greater than \
             refresh-interval 7200",
        ),
        // How the cache is reached. The address is the one in the
        // running configuration.
        (
            &["set rpki cache rtr1 source-address 2001:db8::1"],
            "rpki cache rtr1: source-address 2001:db8::1 is not of the address family \
             of address 192.0.2.10",
        ),
        (
            &["set rpki cache rtr1 vrf default"],
            "rpki cache rtr1: vrf default: no VRF has that name; \
             without `vrf` the cache is reached through the global routing table",
        ),
        (
            &["set rpki cache rtr1 tcp-ao"],
            "rpki cache rtr1: tcp-ao needs a key-chain",
        ),
        // With a leaf under it the schema says so first: `key-chain` is
        // mandatory in the grouping a BGP neighbor's `tcp-ao` is made of.
        (
            &["set rpki cache rtr1 tcp-ao include-tcp-options false"],
            "'rpki cache rtr1 tcp-ao' missing mandatory node 'key-chain'",
        ),
    ];
    for (lines, error) in refused {
        for line in lines {
            edit(&cm, line);
        }
        assert_eq!(
            cm.commit_config().expect_err(error).to_string(),
            error,
            "{lines:?}"
        );
        cm.store.discard();
    }
    assert_eq!(running(&cm), before);
    assert_eq!(deliver(&mut rpki), NONE);
    assert_eq!(dialed(&dials), NONE);

    // The edges pass.
    commit(
        &cm,
        &[
            "set rpki cache rtr1 expire-interval 601",
            "set rpki cache rtr1 refresh-interval 600",
            "set rpki cache rtr1 retry-interval 600",
            "set rpki cache rtr2 refresh-interval 7199",
            "set rpki cache rtr3 expire-interval 3601",
            "set rpki cache rtr1 source-address 192.0.2.1",
            "set rpki cache rtr1 vrf mgmt",
            "set rpki cache rtr1 tcp-ao key-chain RTR",
            // A source address with no address to be of the family of.
            "set rpki cache rtr2 source-address 2001:db8::1",
        ],
    );

    // A cache for every source bit there is, and one too many.
    let cm = manager("cache-check-count");
    let lines: Vec<String> = (0..31).map(|i| format!("set rpki cache c{i:02}")).collect();
    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
    commit(&cm, &lines);
    edit(&cm, "set rpki cache c31");
    assert_eq!(
        cm.commit_config().expect_err("32 caches").to_string(),
        "rpki cache: 32 caches, 31 at most"
    );
}

/// The startup config: what `save` writes for `rpki cache` is what a
/// start reads back, and the caches are dialed.
#[test]
fn the_saved_caches_are_dialed_at_startup() {
    let saved = "rpki {\n\
                 \x20 cache rtr1 {\n\
                 \x20   address 192.0.2.10;\n\
                 \x20   expire-interval 900;\n\
                 \x20   port 3323;\n\
                 \x20   refresh-interval 300;\n\
                 \x20   retry-interval 60;\n\
                 \x20 }\n\
                 \x20 cache rtr2 {\n\
                 \x20   address 2001:db8::10;\n\
                 \x20 }\n\
                 \x20 tracing {\n\
                 \x20   session;\n\
                 \x20 }\n\
                 }\n";

    let cm = manager("cache-save");
    commit(
        &cm,
        &[
            "set rpki cache rtr1 address 192.0.2.10",
            "set rpki cache rtr1 port 3323",
            "set rpki cache rtr1 refresh-interval 300",
            "set rpki cache rtr1 retry-interval 60",
            "set rpki cache rtr1 expire-interval 900",
            "set rpki cache rtr2 address 2001:db8::10",
            "set rpki tracing session",
        ],
    );
    assert_eq!(cm.serialize_running(ConfigFormat::Cli), saved);
    let yaml = cm.serialize_running(ConfigFormat::Yaml);
    assert_eq!(
        yaml,
        "rpki:\n\
         \x20 cache:\n\
         \x20 - name: rtr1\n\
         \x20   address: 192.0.2.10\n\
         \x20   expire-interval: 900\n\
         \x20   port: 3323\n\
         \x20   refresh-interval: 300\n\
         \x20   retry-interval: 60\n\
         \x20 - name: rtr2\n\
         \x20   address: 2001:db8::10\n\
         \x20 tracing:\n\
         \x20   session: null\n"
    );

    for (name, text) in [
        ("cache-startup-cli", saved),
        ("cache-startup-yaml", yaml.as_str()),
    ] {
        let path = temp_path(name);
        std::fs::write(&path, text).expect("startup config written");
        let cm = test_support::manager(&path, Vec::new(), Default::default());
        let (mut rpki, dials) = subscribed_offline(&cm);
        cm.load_config();
        let _ = std::fs::remove_file(&path);
        deliver(&mut rpki);
        assert_eq!(
            dialed(&dials),
            ["192.0.2.10:3323", "[2001:db8::10]:323"],
            "{name}"
        );
        assert!(rpki.db.active(), "{name}");
    }

    // A startup config the commit check would refuse is loaded all the
    // same, with a warning: the cache runs.
    let path = temp_path("cache-startup-bad");
    std::fs::write(
        &path,
        "rpki {\n  cache rtr1 {\n    address 192.0.2.10;\n    expire-interval 600;\n  }\n}\n",
    )
    .expect("startup config written");
    let cm = test_support::manager(&path, Vec::new(), Default::default());
    let (mut rpki, dials) = subscribed_offline(&cm);
    cm.load_config();
    let _ = std::fs::remove_file(&path);
    deliver(&mut rpki);
    assert_eq!(dialed(&dials), ["192.0.2.10:323"]);
}
