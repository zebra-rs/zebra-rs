//! `rpki` through the manager: the grammar of `set rpki static …` and of
//! `show rpki …`, the commit check, and a commit's lines as the RPKI
//! task takes them. The task is the real one, fed what the manager sends
//! its subscriber.

use super::test_support::{commit, edit, running};
use super::*;
use crate::rpki::Rpki;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("zebra-rs-rpki-{name}-{}", std::process::id()))
}

fn manager(name: &str) -> ConfigManager {
    test_support::manager(&temp_path(name), Vec::new(), Default::default())
}

/// An RPKI task subscribed to `cm` as `main` subscribes it.
fn subscribed(cm: &ConfigManager) -> Rpki {
    let rpki = Rpki::new();
    cm.subscribe("rpki", rpki.cm.tx.clone());
    rpki
}

/// Give the task everything the manager has sent it, and return the
/// `Set` and `Delete` lines among it, sorted: a commit promises no order.
fn deliver(rpki: &mut Rpki) -> Vec<String> {
    let mut lines = Vec::new();
    while let Ok(msg) = rpki.cm.rx.try_recv() {
        if matches!(msg.op, ConfigOp::Set | ConfigOp::Delete) {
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
    let cases: [(&str, &str, &[&str]); 11] = [
        ("show rpki", "/show/rpki", &[]),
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
    assert_eq!(seen, Rpki::new().show_paths());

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
