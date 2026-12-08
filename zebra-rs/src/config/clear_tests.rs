//! The `clear` commands through the manager. Each command of the schema,
//! typed in configure mode, is sent to the tasks once, as the path and the
//! values they dispatch on. A line that is refused is not sent.
//!
//! `vtyctl clear` sends the line the same way and nothing after it
//! (`vtyctl/src/clear.rs`), so this is all there is to a clear.

use super::*;

fn temp_path(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("zebra-rs-clear-{name}-{}", std::process::id()))
}

fn manager(name: &str) -> ConfigManager {
    test_support::manager(&temp_path(name), Vec::new(), Default::default())
}

/// A task subscribed to `cm`, as `main` subscribes each protocol.
fn subscribed(cm: &ConfigManager) -> mpsc::UnboundedReceiver<ConfigRequest> {
    let (tx, rx) = mpsc::unbounded_channel();
    cm.subscribe("task", tx);
    rx
}

/// Type `line` in configure mode. Returns the code it is answered with
/// and what the task was sent for it, each as its path and its values.
fn typed(
    cm: &ConfigManager,
    task: &mut mpsc::UnboundedReceiver<ConfigRequest>,
    line: &str,
) -> (ExecCode, Vec<String>) {
    let mode = cm.modes.get("configure").expect("configure mode");
    let (code, _output, _paths) = cm.execute(mode, line);
    let mut sent = Vec::new();
    while let Ok(msg) = task.try_recv() {
        let (path, args) = path_from_command(&msg.paths);
        let args: Vec<&str> = args.0.iter().map(String::as_str).collect();
        sent.push(
            format!("{:?} {path} {}", msg.op, args.join(" "))
                .trim_end()
                .to_string(),
        );
    }
    (code, sent)
}

/// Every command of the `clear` tree, with the path and the values a task
/// is sent for it: each list with and without its key, and each BGP
/// address family with each of hard, `soft`, `soft in` and `soft out`.
const CLEARS: &[(&str, &str)] = &[
    ("clear rpki cache", "/clear/rpki/cache"),
    ("clear rpki cache rtr1", "/clear/rpki/cache rtr1"),
    ("clear isis spf", "/clear/isis/spf"),
    ("clear isis spf level-1", "/clear/isis/spf level-1"),
    ("clear isis spf level-2", "/clear/isis/spf level-2"),
    ("clear isis neighbor", "/clear/isis/neighbor"),
    (
        "clear isis neighbor 0000.0000.0002",
        "/clear/isis/neighbor 0000.0000.0002",
    ),
    (
        "clear isis checkpoint write",
        "/clear/isis/checkpoint/write",
    ),
    (
        "clear isis checkpoint clear",
        "/clear/isis/checkpoint/clear",
    ),
    (
        "clear isis graceful-restart begin",
        "/clear/isis/graceful-restart/begin",
    ),
    (
        "clear isis graceful-restart abort",
        "/clear/isis/graceful-restart/abort",
    ),
    ("clear ospf spf", "/clear/ospf/spf"),
    ("clear ospf neighbor", "/clear/ospf/neighbor"),
    (
        "clear ospf neighbor 10.0.0.2",
        "/clear/ospf/neighbor 10.0.0.2",
    ),
    (
        "clear ospf checkpoint write",
        "/clear/ospf/checkpoint/write",
    ),
    (
        "clear ospf checkpoint clear",
        "/clear/ospf/checkpoint/clear",
    ),
    (
        "clear ospf graceful-restart begin",
        "/clear/ospf/graceful-restart/begin",
    ),
    (
        "clear ospf graceful-restart abort",
        "/clear/ospf/graceful-restart/abort",
    ),
    ("clear ospfv3 spf", "/clear/ospfv3/spf"),
    ("clear ospfv3 neighbor", "/clear/ospfv3/neighbor"),
    (
        "clear ospfv3 neighbor 10.0.0.2",
        "/clear/ospfv3/neighbor 10.0.0.2",
    ),
    (
        "clear ospfv3 checkpoint write",
        "/clear/ospfv3/checkpoint/write",
    ),
    (
        "clear ospfv3 checkpoint clear",
        "/clear/ospfv3/checkpoint/clear",
    ),
    (
        "clear ospfv3 graceful-restart begin",
        "/clear/ospfv3/graceful-restart/begin",
    ),
    (
        "clear ospfv3 graceful-restart abort",
        "/clear/ospfv3/graceful-restart/abort",
    ),
    ("clear bgp all", "/clear/bgp/neighbor all"),
    ("clear bgp 10.0.0.2", "/clear/bgp/neighbor 10.0.0.2"),
    (
        "clear bgp neighbor 10.0.0.2",
        "/clear/bgp/neighbor 10.0.0.2",
    ),
    ("clear bgp all soft", "/clear/bgp/neighbor/soft all"),
    ("clear bgp all soft in", "/clear/bgp/neighbor/soft/in all"),
    ("clear bgp all soft out", "/clear/bgp/neighbor/soft/out all"),
    ("clear bgp ipv4 all", "/clear/bgp/ipv4/neighbor all"),
    (
        "clear bgp ipv4 10.0.0.2 soft in",
        "/clear/bgp/ipv4/neighbor/soft/in 10.0.0.2",
    ),
    (
        "clear bgp ipv4 neighbor 10.0.0.2 soft out",
        "/clear/bgp/ipv4/neighbor/soft/out 10.0.0.2",
    ),
    ("clear bgp ipv6 all", "/clear/bgp/ipv6/neighbor all"),
    (
        "clear bgp ipv6 all soft",
        "/clear/bgp/ipv6/neighbor/soft all",
    ),
    ("clear bgp vpnv4 all", "/clear/bgp/vpnv4/neighbor all"),
    (
        "clear bgp vpnv4 all soft out",
        "/clear/bgp/vpnv4/neighbor/soft/out all",
    ),
    ("clear bgp evpn all", "/clear/bgp/evpn/neighbor all"),
    (
        "clear bgp evpn all soft out",
        "/clear/bgp/evpn/neighbor/soft/out all",
    ),
    (
        "clear bgp ipv4 all soft",
        "/clear/bgp/ipv4/neighbor/soft all",
    ),
    (
        "clear bgp ipv6 all soft in",
        "/clear/bgp/ipv6/neighbor/soft/in all",
    ),
    (
        "clear bgp ipv6 all soft out",
        "/clear/bgp/ipv6/neighbor/soft/out all",
    ),
    (
        "clear bgp vpnv4 all soft",
        "/clear/bgp/vpnv4/neighbor/soft all",
    ),
    (
        "clear bgp vpnv4 all soft in",
        "/clear/bgp/vpnv4/neighbor/soft/in all",
    ),
    (
        "clear bgp evpn all soft",
        "/clear/bgp/evpn/neighbor/soft all",
    ),
    (
        "clear bgp evpn all soft in",
        "/clear/bgp/evpn/neighbor/soft/in all",
    ),
    (
        "clear bgp evpn dup-addr vni all",
        "/clear/bgp/evpn/dup-addr/vni all",
    ),
    (
        "clear bgp evpn dup-addr vni 100",
        "/clear/bgp/evpn/dup-addr/vni 100",
    ),
    (
        "clear bgp evpn dup-addr vni 100 mac 00:11:22:33:44:55",
        "/clear/bgp/evpn/dup-addr/vni/mac 100 00:11:22:33:44:55",
    ),
    (
        "clear bgp evpn dup-addr vni 100 ip 10.1.1.1",
        "/clear/bgp/evpn/dup-addr/vni/ip 100 10.1.1.1",
    ),
    (
        "clear bgp debug igmp-join-sync-originate 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1",
        "/clear/bgp/debug/igmp-join-sync-originate 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1",
    ),
    (
        "clear bgp debug igmp-join-sync-withdraw 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1",
        "/clear/bgp/debug/igmp-join-sync-withdraw 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1",
    ),
    (
        "clear bgp debug igmp-leave-sync-originate 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1,10.0.0.1",
        "/clear/bgp/debug/igmp-leave-sync-originate 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1,10.0.0.1",
    ),
    (
        "clear bgp debug igmp-leave-sync-withdraw 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1,10.0.0.1",
        "/clear/bgp/debug/igmp-leave-sync-withdraw 10,00:01:02:03:04:05:06:07:08:09,239.1.1.1,10.0.0.1",
    ),
    (
        "clear ospf graceful-restart commit",
        "/clear/ospf/graceful-restart/commit",
    ),
    (
        "clear ospfv3 graceful-restart commit",
        "/clear/ospfv3/graceful-restart/commit",
    ),
    (
        "clear isis graceful-restart commit",
        "/clear/isis/graceful-restart/commit",
    ),
];

/// A clear typed in configure mode is sent to a task once.
#[test]
fn each_clear_command_is_sent_to_a_task_once() {
    let cm = manager("once");
    let mut task = subscribed(&cm);

    for (line, clear) in CLEARS {
        let (code, sent) = typed(&cm, &mut task, line);

        assert_eq!(code, ExecCode::Show, "`{line}`");
        assert_eq!(sent, [format!("Clear {clear}")], "`{line}`");
    }
}

/// A clear the schema does not have is refused, and no part of it is
/// sent: the bare `clear ospf neighbor` resets every adjacency, and it is
/// what is left of the line when the router ID does not parse.
#[test]
fn a_clear_that_is_refused_is_not_sent() {
    let cm = manager("refused");
    let mut task = subscribed(&cm);

    for line in [
        "clear",
        "clear bogus",
        "clear bgp ipv4",
        "clear bgp ipv4 10.0.0.2 soft inn",
        "clear isis spf level-3",
        "clear ospf neighbor 10.0.0.300",
        "clear ospfv3 neighbor not-a-router-id",
    ] {
        let (code, sent) = typed(&cm, &mut task, line);

        assert!(
            matches!(
                code,
                ExecCode::Nomatch | ExecCode::Incomplete | ExecCode::Ambiguous
            ),
            "`{line}`: {code:?}"
        );
        assert_eq!(sent, [""; 0], "`{line}`");
    }
}
