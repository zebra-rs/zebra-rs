use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use bdd::{feature_tag, netns, toolchain, vpp};
use cucumber::tag::Ext as _;
use cucumber::writer::Stats as _;
use cucumber::{World as CucumberWorld, WriterExt, cli, given, then, when, writer};
use futures::stream::{self, StreamExt};
use serde_json::Value;

#[path = "steps/snmp.rs"]
mod snmp;

#[derive(Debug, Default, CucumberWorld)]
pub struct World {
    snmp: Option<snmp::Lab>,
    topology_running: bool,
    feature_tag: String,
    /// Byte length of `logs/<ns>.log` when this run started the daemon
    /// in `<ns>` (0 when the file did not exist). Daemon logs append
    /// across runs, so the log-content steps only look past this
    /// offset — a line from an earlier run must never satisfy an
    /// assertion about the daemon started now.
    log_offsets: HashMap<String, u64>,
}

impl World {
    fn short_id(&self) -> String {
        let mut hash: u32 = 0x811c_9dc5;
        for byte in self.feature_tag.as_bytes() {
            hash ^= *byte as u32;
            hash = hash.wrapping_mul(0x0100_0193);
        }
        format!("{:08x}", hash)
    }

    fn ns(&self, logical: &str) -> String {
        format!("{}_{}", self.feature_tag, logical)
    }

    /// Remember where `logs/<scoped>.log` ends right now; called by every
    /// daemon-start step so `daemon_log_since` reads only this run's lines.
    fn mark_log_start(&mut self, scoped: &str) {
        let len = fs::metadata(format!("logs/{}.log", scoped))
            .map(|m| m.len())
            .unwrap_or(0);
        self.log_offsets.insert(scoped.to_string(), len);
    }

    /// The daemon log of `scoped` from this run's start mark onward
    /// (whole file if the daemon was started outside a start step).
    fn daemon_log_since(&self, scoped: &str) -> String {
        let content = fs::read_to_string(format!("logs/{}.log", scoped)).unwrap_or_default();
        let offset = self.log_offsets.get(scoped).copied().unwrap_or(0) as usize;
        content.get(offset..).unwrap_or("").to_string()
    }

    fn bridge(&self, _logical: &str) -> String {
        format!("br_{}", self.short_id())
    }

    fn host_veth(&self, logical: &str) -> String {
        // `{ns}_{hash}` order (no `v` prefix) so `ip link` output
        // groups veths by namespace name, which is the field
        // operators read first when debugging a failed run.
        format!("{}_{}", logical, self.short_id())
    }

    fn ns_veth(&self, logical: &str) -> String {
        format!("v{}ns", logical)
    }

    fn pid_file(&self, logical: &str) -> String {
        format!("/tmp/{}.pid", self.ns(logical))
    }

    /// Resource-name prefixes belonging to feature tags that *extend* this
    /// one's — for `bgp_evpn_vpws`, those of `bgp_evpn_vpws_multihoming`.
    ///
    /// Every per-feature resource is named `<feature-tag>_<logical>`, so a
    /// sibling whose tag extends this one's shares this feature's `<tag>_`
    /// prefix. A bare prefix scan therefore mistakes the sibling's resources
    /// for this feature's, and when the two run concurrently that does real
    /// damage in three places: the startup liveness check aborts this feature
    /// ("another run is in progress"), the startup sweep deletes the
    /// sibling's *live* namespaces, and the clean-environment check reports
    /// them as this feature's leaked ones. Bridges and host veths are
    /// unaffected — they carry `short_id()`, a hash of the whole tag.
    ///
    /// The sibling's *tag* is what has to be read, not its file name: a
    /// resource is named from the tag, and seven features here declare a tag
    /// that differs from their stem (`isis_tilfa_srv6.feature` is
    /// `@tilfa_srv6`). Going by file name both invents siblings that own
    /// nothing and, if a future tag diverges the other way, misses a real
    /// one — which is the whole bug, back again.
    fn sibling_prefixes(&self) -> Vec<String> {
        let own = format!("{}_", self.feature_tag);
        let Ok(entries) = fs::read_dir("tests/features") else {
            return Vec::new();
        };
        entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("feature"))
            .filter_map(|p| fs::read_to_string(&p).ok())
            .filter_map(|text| feature_tag::parse(&text))
            .filter(|tag| tag.len() > self.feature_tag.len() && tag.starts_with(&own))
            .map(|tag| format!("{tag}_"))
            .collect()
    }
}

/// True when a `<feature-tag>_<logical>` resource name belongs to one of
/// `siblings` rather than to the feature that scanned for it.
fn owned_by_sibling(name: &str, siblings: &[String]) -> bool {
    siblings.iter().any(|p| name.starts_with(p.as_str()))
}

#[given("a clean test environment")]
async fn clean_test_environment(world: &mut World) {
    // Per-feature deterministic prefix lets parallel runs of *different*
    // features coexist without colliding on host-global namespace, bridge,
    // or veth names. We sweep only resources owned by this feature.
    assert!(
        !world.feature_tag.is_empty(),
        "feature must declare a tag (e.g. @bgp_basic_ibgp) for parallel-safe scoping"
    );

    let ns_prefix = format!("{}_", world.feature_tag);
    let pid_prefix = ns_prefix.clone();
    let bridge_name = world.bridge("");
    // Resources of a feature whose tag extends ours share our prefix; never
    // touch them (see `World::sibling_prefixes`).
    let siblings = world.sibling_prefixes();

    // 1. Detect concurrent run of the same feature: if any pid file in
    // /tmp matching this feature points to a live process, abort. The
    // operator should wait for the other run to finish (or use a
    // different feature for parallelism).
    //
    // Only the feature's FIRST clean in this process refuses: a feature's
    // scenarios run sequentially in one worker, so once we've cleaned for
    // it a live pid file can only be our own leftover from an earlier
    // scenario whose step failure skipped its remaining teardown steps —
    // sweep it instead of wedging every later scenario of the feature.
    static FEATURES_CLEANED: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let first_clean_in_process = FEATURES_CLEANED
        .get_or_init(|| Mutex::new(HashSet::new()))
        .lock()
        .unwrap()
        .insert(world.feature_tag.clone());
    // The same for a VPP of this feature (`bdd::vpp`), which has no pid
    // file in /tmp: it is known by its command line, which names its
    // runtime directory, which is named after its namespace.
    let vpp_running: Vec<(u32, String)> = vpp::processes(&ns_prefix)
        .into_iter()
        .filter(|(_, ns)| !owned_by_sibling(ns, &siblings))
        .collect();
    if first_clean_in_process && let Some((pid, ns)) = vpp_running.first() {
        panic!(
            "another run of feature {} is in progress (VPP pid {} is running in namespace {}); refusing to clobber its resources",
            world.feature_tag, pid, ns
        );
    }
    if let Ok(pidfiles) = netns::list_pidfiles(Path::new("/tmp"), &pid_prefix).await {
        let pidfiles: Vec<PathBuf> = pidfiles
            .into_iter()
            .filter(|p| {
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                !owned_by_sibling(&name, &siblings)
            })
            .collect();
        for path in &pidfiles {
            if first_clean_in_process && netns::pidfile_alive(path).await {
                panic!(
                    "another run of feature {} is in progress (live pid file {:?}); refusing to clobber its resources",
                    world.feature_tag, path
                );
            }
        }
        // Stale pid files from a crashed prior run: best-effort kill +
        // remove. kill_pidfile tolerates missing process / file.
        for path in pidfiles {
            let _ = netns::kill_pidfile(&path).await;
        }
    }

    // 1b. Stop this feature's VPPs and remove what each kept outside its
    // namespace: the runtime directory under /run and the shared-memory
    // files in /dev/shm. Before the namespaces go: a namespace deleted
    // under a running VPP lives on, unnamed, for as long as the VPP does.
    // A directory can be there without a process (a VPP that crashed) and
    // a process without a directory (one removed by hand), hence both.
    let mut vpp_stale: Vec<String> = vpp::instances(&ns_prefix);
    vpp_stale.extend(vpp_running.into_iter().map(|(_, ns)| ns));
    vpp_stale.sort();
    vpp_stale.dedup();
    for ns in vpp_stale {
        if owned_by_sibling(&ns, &siblings) {
            continue;
        }
        if let Err(e) = vpp::stop(&ns).await {
            println!("  stale VPP of namespace {ns}: {e:#}");
        }
    }
    for shm in vpp::shm_files(&ns_prefix) {
        if !owned_by_sibling(&shm, &siblings) {
            let _ = vpp::remove_shm_file(&shm).await;
        }
    }

    // 2. Sweep stale namespaces from a crashed prior run of THIS feature.
    // Note: `ip netns del` returns in-namespace interfaces to the host
    // namespace rather than destroying them, so host-side veths may linger;
    // step 4 below sweeps those separately.
    if let Ok(stale) = netns::list_netns_with_prefix(&ns_prefix).await {
        for ns in stale {
            if owned_by_sibling(&ns, &siblings) {
                continue; // a sibling feature's namespace, possibly live
            }
            let _ = netns::delete_netns(&ns).await;
        }
    }

    // 3. Sweep stale bridges. We use a single bridge name per feature
    // (br_{short_id}); list-by-prefix picks it up if it survived.
    if let Ok(stale) = netns::list_bridges_with_prefix(&bridge_name).await {
        for br in stale {
            let _ = netns::delete_bridge(&br).await;
        }
    }

    // 4. Sweep orphaned host-side veths from bridge topologies. These are
    // named `{logical}_{short_id}` — a `_{short_id}` suffix uniquely
    // identifies this feature's veths. A crashed prior scenario may leave
    // them behind even after the namespace and bridge are gone, because
    // `ip netns del` moves the ns-side veth to the host namespace rather than
    // deleting it, and neither end is auto-removed when the bridge is deleted.
    let veth_suffix = format!("_{}", world.short_id());
    if let Ok(stale) = netns::list_veths_with_suffix(&veth_suffix).await {
        for veth in stale {
            let _ = netns::delete_veth(&veth).await;
        }
    }

    // 5. Sweep stray global-scope addresses off the HOST loopback. Unlike
    // the per-feature resources above this is host-global, but it is only
    // ever leaked test addresses (a router `interface lo` /32 whose daemon
    // ran in the host namespace) — never anything a live feature needs —
    // so an unconditional sweep is safe and self-healing. A leaked address
    // here makes the host answer ARP for a bridge subnet and black-holes
    // loopback-peered sessions (see `sweep_host_loopback_addrs`).
    let _ = netns::sweep_host_loopback_addrs().await;

    // Note: the shared daemon startup config `/etc/zebra-rs/zebra-rs.conf` is
    // deliberately NOT swept here. BDD daemons are launched with `-c /dev/null`
    // (see `netns::spawn_in_netns_env`), so each cold-starts from an empty
    // config and never reads that host-global file — leaving the operator's
    // copy untouched instead of deleting it.

    println!(
        "✓ Test environment cleaned for feature {}",
        world.feature_tag
    );
}

#[when(expr = "I create namespace {string}")]
async fn create_namespace_plain(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    netns::create_netns(&scoped)
        .await
        .expect("Failed to create namespace");
    println!("✓ Namespace {} created (no bridge)", scoped);
}

#[when(
    expr = "I connect namespace {string} interface {string} to namespace {string} interface {string}"
)]
async fn connect_two_namespaces(
    world: &mut World,
    ns_a: String,
    iface_a: String,
    ns_b: String,
    iface_b: String,
) {
    let a = world.ns(&ns_a);
    let b = world.ns(&ns_b);
    let short = world.short_id();
    netns::connect_netns_pair(&short, &a, &iface_a, &b, &iface_b)
        .await
        .expect("Failed to connect namespace pair");
    println!("✓ Linked {}:{} <-> {}:{}", a, iface_a, b, iface_b);
}

#[when(expr = "I create bridge {string}")]
async fn create_bridge(world: &mut World, bridge_name: String) {
    let scoped = world.bridge(&bridge_name);
    netns::create_bridge(&scoped)
        .await
        .expect("Failed to create bridge");
    println!("✓ Bridge {} created and up", scoped);
}

#[when(expr = "I create namespace {string} with IP {string} on bridge {string}")]
async fn create_namespace_with_ip(
    world: &mut World,
    namespace: String,
    ip: String,
    bridge_name: String,
) {
    let scoped_ns = world.ns(&namespace);
    let scoped_br = world.bridge(&bridge_name);
    let short = world.short_id();
    let host_veth = world.host_veth(&namespace);
    let ns_veth = world.ns_veth(&namespace);

    netns::create_netns(&scoped_ns)
        .await
        .expect("Failed to create namespace");

    netns::connect_netns_to_bridge(&short, &scoped_ns, &scoped_br, &host_veth, &ns_veth)
        .await
        .expect("Failed to connect namespace to bridge");

    netns::exec_in_netns(&scoped_ns, "ip", &["addr", "add", &ip, "dev", &ns_veth])
        .await
        .expect("Failed to assign IP address to namespace veth");

    println!(
        "✓ Namespace {} created with IP {} on bridge {}",
        scoped_ns, ip, scoped_br
    );
}

#[when(
    expr = "I create namespace {string} with loopback and veth interface on the bridge {string}"
)]
async fn create_namespace_with_loopback(world: &mut World, namespace: String, bridge_name: String) {
    let scoped_ns = world.ns(&namespace);
    let scoped_br = world.bridge(&bridge_name);
    let short = world.short_id();
    let host_veth = world.host_veth(&namespace);
    let ns_veth = world.ns_veth(&namespace);

    netns::create_netns(&scoped_ns)
        .await
        .expect("Failed to create namespace");

    netns::connect_netns_to_bridge(&short, &scoped_ns, &scoped_br, &host_veth, &ns_veth)
        .await
        .expect("Failed to connect namespace to bridge");

    println!(
        "✓ Namespace {} created with loopback and veth on bridge {}",
        scoped_ns, scoped_br
    );
}

#[when(expr = "I bring link down in namespace {string}")]
async fn bring_link_down(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let veth = world.ns_veth(&namespace);
    netns::set_link_state(&scoped, &veth, false)
        .await
        .expect("Failed to bring link down");
    println!("✓ Link brought down in namespace {}", scoped);
}

#[when(expr = "I bring link up in namespace {string}")]
async fn bring_link_up(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let veth = world.ns_veth(&namespace);
    netns::set_link_state(&scoped, &veth, true)
        .await
        .expect("Failed to bring link up");
    println!("✓ Link brought up in namespace {}", scoped);
}

#[when(expr = "I make namespace {string} interface {string} {word}")]
async fn set_namespace_interface_state(
    world: &mut World,
    namespace: String,
    interface: String,
    state: String,
) {
    let up = match state.as_str() {
        "up" => true,
        "down" => false,
        other => panic!(
            "invalid interface state '{}', expected 'up' or 'down'",
            other
        ),
    };
    let scoped = world.ns(&namespace);
    netns::set_interface_state(&scoped, &interface, up)
        .await
        .expect("Failed to set interface state");
    println!(
        "✓ Interface {} in namespace {} set {}",
        interface, scoped, state
    );
}

/// Set the kernel MTU of an interface inside a namespace. zebra-rs has no
/// interface `mtu` config leaf — it mirrors the kernel value via netlink
/// (`Isis::link_mtu`) — so this is THE way a test controls the MTU that
/// IS-IS hello padding and LSP sizing see.
#[given(expr = "I set mtu {int} on interface {string} in namespace {string}")]
#[when(expr = "I set mtu {int} on interface {string} in namespace {string}")]
async fn set_namespace_interface_mtu(
    world: &mut World,
    mtu: u64,
    interface: String,
    namespace: String,
) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(
        &scoped,
        "ip",
        &["link", "set", "dev", &interface, "mtu", &mtu.to_string()],
    )
    .await
    .expect("Failed to set interface MTU");
    println!(
        "✓ Interface {} in namespace {} mtu {}",
        interface, scoped, mtu
    );
}

/// Set the kernel hardware address of an interface inside a namespace.
/// zebra-rs has no MAC config leaf — it mirrors the kernel value via
/// netlink (`Rib::link_add` adopts it, `RibRx::LinkMac` fans it out,
/// `Isis::link_mac` refreshes the SNPA) — so this is THE way a test
/// moves the address that IS-IS's LAN three-way check and DIS election
/// read.
#[given(expr = "I set mac {string} on interface {string} in namespace {string}")]
#[when(expr = "I set mac {string} on interface {string} in namespace {string}")]
async fn set_namespace_interface_mac(
    world: &mut World,
    mac: String,
    interface: String,
    namespace: String,
) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(
        &scoped,
        "ip",
        &["link", "set", "dev", &interface, "address", &mac],
    )
    .await
    .expect("Failed to set interface MAC");
    println!(
        "✓ Interface {} in namespace {} address {}",
        interface, scoped, mac
    );
}

// Keyword-agnostic on purpose: cucumber-rs binds a step to its
// attribute keyword, and an `And` inherits the preceding `Given`/
// `When`/`Then` — a `when`-only utility step silently SKIPS (along
// with every step after it in the scenario) when it follows a `Then`.
// That exact pattern hid the bgp_unnumbered_neighbor route assertions.
#[given(expr = "I wait {int} seconds")]
#[when(expr = "I wait {int} seconds")]
#[then(expr = "I wait {int} seconds")]
async fn wait_seconds(_world: &mut World, seconds: u64) {
    tokio::time::sleep(tokio::time::Duration::from_secs(seconds)).await;
}

#[then(expr = "ping from {string} to {string} should succeed")]
async fn ping_should_succeed(world: &mut World, namespace: String, target: String) {
    let scoped = world.ns(&namespace);
    // Pick the address family from the target literal so one step covers
    // both: anything with a ':' is IPv6, otherwise IPv4.
    let success = if target.contains(':') {
        netns::ping6(&scoped, &target, 3, 2).await
    } else {
        netns::ping4(&scoped, &target, 3, 2).await
    }
    .expect("ping failed to run");
    assert!(
        success,
        "ping from {} to {} did not succeed",
        scoped, target
    );
    println!("✓ ping from {} to {} succeeded", scoped, target);
}

/// Polled sibling of `ping … should succeed` for assertions that race
/// protocol convergence — e.g. the reverse direction of a path right
/// after topology bring-up, where the forward direction converged
/// first. The plain step is a single 3-packet probe; this one retries
/// a 1-packet ping every second for up to 30 seconds.
#[then(expr = "ping from {string} to {string} should eventually succeed")]
async fn ping_eventually_succeeds(world: &mut World, namespace: String, target: String) {
    let scoped = world.ns(&namespace);
    // 60 ≈ the `show … should eventually` budget. The shorter 30s here let a
    // load-sensitive convergence flake through (`@ospfv3_tilfa`: d's route to
    // the source loopback /128 lands just past 30s under full-suite CPU load —
    // it polls to success in isolation). A longer budget only delays the
    // failure of a genuinely-broken path; it never turns a fail into a pass.
    const ATTEMPTS: u32 = 60;
    for i in 0..ATTEMPTS {
        let ok = if target.contains(':') {
            netns::ping6(&scoped, &target, 1, 1).await
        } else {
            netns::ping4(&scoped, &target, 1, 1).await
        }
        .unwrap_or(false);
        if ok {
            println!(
                "✓ ping from {} to {} succeeded (attempt {})",
                scoped,
                target,
                i + 1
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "ping from {} to {} did not succeed within {} attempts",
        scoped, target, ATTEMPTS
    );
}

#[then(expr = "ping from {string} to {string} should fail")]
async fn ping_should_fail(world: &mut World, namespace: String, target: String) {
    let scoped = world.ns(&namespace);
    let is_v6 = target.contains(':');
    // A route just withdrawn from the IS-IS RIB can linger briefly in the
    // kernel FIB — more so under concurrent load — so a single immediate ping
    // may still succeed even though forwarding is on its way down. Poll until
    // the target becomes unreachable; only a target still reachable after the
    // whole window is a real failure. The common case (no route at all) fails
    // on the first probe and breaks immediately, adding no delay.
    // 30 attempts (up to 29s) covers heavy concurrent runs (20-way) where
    // the netlink write path is delayed well past the IS-IS RIB withdrawal.
    const ATTEMPTS: u32 = 30;
    let mut reachable = true;
    for i in 0..ATTEMPTS {
        reachable = if is_v6 {
            netns::ping6(&scoped, &target, 1, 1).await
        } else {
            netns::ping4(&scoped, &target, 1, 1).await
        }
        .expect("ping failed to run");
        if !reachable {
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    assert!(
        !reachable,
        "ping from {} to {} still succeeded after waiting for it to become unreachable",
        scoped, target
    );
    println!("✓ ping from {} to {} failed (as expected)", scoped, target);
}

/// The end of every `I start zebra-rs …` step: wait until the daemon
/// answers on its vty socket (`netns::wait_zebra_ready`), which is what
/// the next step talks to, once and with no second try.
///
/// A daemon that needed more than the first question says so in the
/// feature's log, so that a run shows how often a start outlasted the
/// second every start waits. One that never answers fails the start step
/// itself, with what it has logged since it was started, rather than the
/// step after it with `Can't connect`.
async fn zebra_rs_ready(world: &World, scoped: &str, pid_file: &str) {
    match netns::wait_zebra_ready(scoped).await {
        Ok(answered) if answered.probes > 1 => println!(
            "  zebra-rs in namespace {} was not on its vty socket after {:?}: it answered {:.1} s later, at question {}",
            scoped,
            netns::ZEBRA_START_SETTLE,
            answered.after.as_secs_f64(),
            answered.probes
        ),
        Ok(_) => {}
        Err(e) => {
            let process = if netns::pidfile_alive(Path::new(pid_file)).await {
                "its process is running"
            } else {
                "its process is not running"
            };
            // Of this start only: the file holds earlier runs' lines too.
            let log = world.daemon_log_since(scoped);
            let lines: Vec<&str> = log.lines().collect();
            let logged = if lines.is_empty() {
                "it has logged nothing since it was started".to_string()
            } else {
                format!(
                    "the last lines it logged:\n{}",
                    lines[lines.len().saturating_sub(10)..].join("\n")
                )
            };
            panic!(
                "zebra-rs in namespace {scoped} does not answer on its vty socket ({process}): {e:#}\n{logged}"
            );
        }
    }
}

#[when(expr = "I start zebra-rs in namespace {string}")]
async fn start_zebra_rs(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);

    // BFD Echo reflection off a bridge-enslaved veth needs generic (SKB) XDP:
    // cradle's native `XDP_TX` only delivers to a peer that also has XDP, which
    // the LAN topology's host bridge port does not. `CRADLE_XDP_MODE=skb` (read
    // by the cradle child, which inherits this env) forces generic attach.
    // Scoped to the BFD features so the SRv6/EVPN datapaths keep native XDP —
    // generic mode skips the XDP pop/decap for TC-redirected skbs.
    let env: &[(&str, &str)] = if world.feature_tag.starts_with("isis_bfd") {
        &[("CRADLE_XDP_MODE", "skb")]
    } else {
        &[]
    };
    let _child = netns::spawn_in_netns_env(
        &scoped,
        env,
        "zebra-rs",
        &[
            // --daemon double-forks + setsid so the daemon leaves the cargo-test
            // session. Without it the daemon runs in the harness's session and is
            // reaped by the end-of-run hangup, which killed BDD_KEEP=1 daemons a
            // couple of minutes after the run finished. The pid file is written
            // post-fork, so it holds the real daemonized pid for kill_pidfile.
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");

    zebra_rs_ready(world, &scoped, &pid_file).await;

    println!(
        "✓ zebra-rs started in namespace {} (pid file {})",
        scoped, pid_file
    );
}

/// Start zebra-rs with `--leftover-sweep-time`: the routes and MPLS labels
/// an earlier run left in the kernel that nothing replaced are swept that
/// many seconds after startup, instead of after the default 120.
#[when(expr = "I start zebra-rs in namespace {string} sweeping leftovers after {int} seconds")]
async fn start_zebra_rs_leftover_sweep(world: &mut World, namespace: String, secs: u64) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);
    let _child = netns::spawn_in_netns_env(
        &scoped,
        &[],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
            &format!("--leftover-sweep-time={secs}"),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");
    zebra_rs_ready(world, &scoped, &pid_file).await;
    println!(
        "✓ zebra-rs started in namespace {} sweeping leftovers after {}s (pid file {})",
        scoped, secs, pid_file
    );
}

/// Start zebra-rs with `--claim-main-bgp`: it is the only BGP speaker of
/// the namespace, so a `proto bgp` route an earlier run left in the main
/// table is a leftover to sweep, not a kernel route to keep. A router whose
/// data plane is an engine zebra-rs programs needs it: the kernel route
/// would outrank the BGP route learned afresh, and a kernel route is not
/// sent to the engine.
#[when(expr = "I start zebra-rs in namespace {string} claiming the BGP routes of the main table")]
async fn start_zebra_rs_claim_main_bgp(world: &mut World, namespace: String) {
    start_zebra_rs_claiming(world, &namespace, None).await;
}

/// The same, with `--leftover-sweep-time`: how long after its start
/// zebra-rs removes what an earlier run left and no protocol has installed
/// again. That is also when it ends the resync of an engine which kept the
/// state of that run, and 120 s, the default, is long for a scenario which
/// waits for it.
#[when(
    expr = "I start zebra-rs in namespace {string} claiming the BGP routes of the main table and sweeping leftovers after {int} seconds"
)]
async fn start_zebra_rs_claim_main_bgp_sweep(world: &mut World, namespace: String, seconds: u64) {
    start_zebra_rs_claiming(world, &namespace, Some(seconds)).await;
}

async fn start_zebra_rs_claiming(world: &mut World, namespace: &str, sweep: Option<u64>) {
    let scoped = world.ns(namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(namespace);
    let mut args = vec![
        "--daemon".to_string(),
        "--log-output=file".to_string(),
        format!("--log-file={}", log_file),
        format!("--pid-file={}", pid_file),
        "--claim-main-bgp".to_string(),
    ];
    if let Some(seconds) = sweep {
        args.push(format!("--leftover-sweep-time={seconds}"));
    }
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let _child = netns::spawn_in_netns_env(&scoped, &[], "zebra-rs", &args)
        .await
        .expect("Failed to start zebra-rs");
    zebra_rs_ready(world, &scoped, &pid_file).await;
    println!(
        "✓ zebra-rs started in namespace {} claiming main-table BGP routes (pid file {})",
        scoped, pid_file
    );
}

/// Start zebra-rs with `--feature <name>`: the schema nodes gated on that
/// optional feature (`zebra-features.yang`) exist only for this daemon.
#[when(expr = "I start zebra-rs in namespace {string} with feature {string}")]
async fn start_zebra_rs_feature(world: &mut World, namespace: String, feature: String) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);
    let _child = netns::spawn_in_netns_env(
        &scoped,
        &[],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
            &format!("--feature={feature}"),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");
    zebra_rs_ready(world, &scoped, &pid_file).await;
    println!(
        "✓ zebra-rs started in namespace {} with feature {} (pid file {})",
        scoped, feature, pid_file
    );
}

/// One file of the system host name stand-in of `scoped`
/// (`netns::hostname_stub_dir`), trimmed; `None` when there is no such
/// file. Read as root: the daemon that wrote it is.
async fn hostname_stub_read(scoped: &str, file: &str) -> Option<String> {
    let path = format!("{}/{file}", netns::hostname_stub_dir(scoped));
    let out = tokio::process::Command::new("sudo")
        .args(["cat", &path])
        .output()
        .await
        .expect("Failed to run cat");
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Poll one stand-in file of `namespace` until it reads `expected`
/// (`None`: until it is gone).
async fn hostname_stub_eventually(
    world: &World,
    namespace: &str,
    file: &str,
    expected: Option<&str>,
) {
    let scoped = world.ns(namespace);
    const ATTEMPTS: u32 = 30;
    let mut last = None;
    for i in 0..ATTEMPTS {
        last = hostname_stub_read(&scoped, file).await;
        if last.as_deref() == expected {
            println!("✓ stand-in {file} of namespace {scoped} is {expected:?}");
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "stand-in {file} of namespace {scoped} is {last:?} after {ATTEMPTS} attempts, not {expected:?}"
    );
}

/// Start from a system nobody has named: the stand-in directory outlives
/// a run, and a leftover record would be "restored" by the next one.
#[given(expr = "the system hostname stand-in of namespace {string} is empty")]
async fn hostname_stub_reset(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let dir = netns::hostname_stub_dir(&scoped);
    let status = tokio::process::Command::new("sudo")
        .args(["rm", "-rf", &dir])
        .status()
        .await
        .expect("Failed to run rm");
    assert!(status.success(), "rm -rf {dir} failed");
    println!("✓ stand-in of namespace {scoped} is empty");
}

/// The kernel host name zebra-rs set, as the stand-in holds it.
#[then(expr = "the system host name of namespace {string} should eventually be {string}")]
async fn hostname_stub_kernel_eventually(world: &mut World, namespace: String, name: String) {
    hostname_stub_eventually(world, &namespace, "kernel", Some(&name)).await;
}

/// Immediate sibling, for a name that must NOT have changed: pair it with
/// a preceding wait, and with a positive control showing the daemon did
/// take the commit.
#[then(expr = "the system host name of namespace {string} should be {string}")]
async fn hostname_stub_kernel_is(world: &mut World, namespace: String, name: String) {
    let scoped = world.ns(&namespace);
    let kernel = hostname_stub_read(&scoped, "kernel").await;
    assert_eq!(
        kernel.as_deref(),
        Some(name.as_str()),
        "stand-in kernel name of namespace {scoped}"
    );
    println!("✓ stand-in kernel name of namespace {scoped} is {name}");
}

/// The static host name (`/etc/hostname`), as the stand-in holds it.
#[then(expr = "the static host name of namespace {string} should eventually be {string}")]
async fn hostname_stub_static_eventually(world: &mut World, namespace: String, name: String) {
    hostname_stub_eventually(world, &namespace, "hostname", Some(&name)).await;
}

/// The static host name file is gone: the system had none when zebra-rs
/// took the name over, and gets none back.
#[then(expr = "the static host name of namespace {string} should eventually be unset")]
async fn hostname_stub_static_unset(world: &mut World, namespace: String) {
    hostname_stub_eventually(world, &namespace, "hostname", None).await;
}

/// The record of the name found at the first takeover exists (`kept`) or
/// is gone (`removed`).
#[then(expr = "the saved host name of namespace {string} should eventually be {word}")]
async fn hostname_stub_saved(world: &mut World, namespace: String, state: String) {
    let scoped = world.ns(&namespace);
    let kept = match state.as_str() {
        "kept" => true,
        "removed" => false,
        other => panic!("saved host name should be `kept` or `removed`, not `{other}`"),
    };
    const ATTEMPTS: u32 = 30;
    for i in 0..ATTEMPTS {
        if hostname_stub_read(&scoped, "saved.json").await.is_some() == kept {
            println!("✓ saved host name of namespace {scoped} is {state}");
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!("saved host name of namespace {scoped} is not {state} after {ATTEMPTS} attempts");
}

/// Nothing was written: zebra-rs had no name to apply, or does not apply
/// one at all. Immediate — pair it with a preceding wait.
#[then(expr = "the system hostname stand-in of namespace {string} should hold no files")]
async fn hostname_stub_untouched(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let dir = netns::hostname_stub_dir(&scoped);
    let out = tokio::process::Command::new("sudo")
        .args(["find", &dir, "-type", "f"])
        .output()
        .await
        .expect("Failed to run find");
    // No directory at all is no files; `find` then fails with nothing on
    // stdout.
    let files = String::from_utf8_lossy(&out.stdout);
    assert!(
        files.trim().is_empty(),
        "stand-in of namespace {scoped} holds files:\n{files}"
    );
    println!("✓ stand-in of namespace {scoped} holds no files");
}

#[when(expr = "I start zebra-rs in namespace {string} with {int} shards")]
async fn start_zebra_rs_sharded(world: &mut World, namespace: String, shards: usize) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);
    let shards = shards.to_string();

    let _child = netns::spawn_in_netns_env(
        &scoped,
        // ZEBRA_BGP_SHARDS runs the BGP RIB sharded (N>1) so inbound policy
        // flows through the shard workers + PolicyReplace rather than the
        // synchronous N=1 path.
        &[("ZEBRA_BGP_SHARDS", shards.as_str())],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");

    zebra_rs_ready(world, &scoped, &pid_file).await;

    println!(
        "✓ zebra-rs started in namespace {} with {} shards (pid file {})",
        scoped, shards, pid_file
    );
}

#[when(expr = "I start zebra-rs in namespace {string} with {int} shards and peer task")]
async fn start_zebra_rs_sharded_peer_task(world: &mut World, namespace: String, shards: usize) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);
    let shards = shards.to_string();

    let _child = netns::spawn_in_netns_env(
        &scoped,
        // A2 ⑥ gate-on: ZEBRA_BGP_PEER_TASK runs the v4-unicast egress in
        // per-peer tasks (the GoBGP model, no update-groups) instead of on
        // the main task. Combined with ZEBRA_BGP_SHARDS>1 this exercises
        // both axes — sharded ingest + per-peer egress.
        &[
            ("ZEBRA_BGP_SHARDS", shards.as_str()),
            ("ZEBRA_BGP_PEER_TASK", "1"),
        ],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");

    zebra_rs_ready(world, &scoped, &pid_file).await;

    println!(
        "✓ zebra-rs started in namespace {} with {} shards + peer task (pid file {})",
        scoped, shards, pid_file
    );
}

#[when(expr = "I start zebra-rs in namespace {string} with egress group task")]
async fn start_zebra_rs_egress_group_task(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);

    let _child = netns::spawn_in_netns_env(
        &scoped,
        // Group-task migration Phase 0: ZEBRA_BGP_EGRESS_GROUP_TASK spawns one
        // egress task per update-group. Phase 0 is idle (it tracks members and
        // routes no egress yet), so this exercises the spawn/teardown lifecycle
        // without changing egress.
        &[("ZEBRA_BGP_EGRESS_GROUP_TASK", "1")],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");

    zebra_rs_ready(world, &scoped, &pid_file).await;

    println!(
        "✓ zebra-rs started in namespace {} with egress group task (pid file {})",
        scoped, pid_file
    );
}

#[when(expr = "I start zebra-rs in namespace {string} with {int} shards and egress group task")]
async fn start_zebra_rs_sharded_egress_group_task(
    world: &mut World,
    namespace: String,
    shards: usize,
) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);
    let shards = shards.to_string();

    let _child = netns::spawn_in_netns_env(
        &scoped,
        // The group-task migration's N>1 axis: sharded ingest
        // (ZEBRA_BGP_SHARDS) feeds the per-update-group egress tasks
        // (ZEBRA_BGP_EGRESS_GROUP_TASK), exercising the DumpV4 session-up
        // sync recording into the group adj_out (Phase 5b / N>1 DumpV4 ③).
        &[
            ("ZEBRA_BGP_SHARDS", shards.as_str()),
            ("ZEBRA_BGP_EGRESS_GROUP_TASK", "1"),
        ],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");

    zebra_rs_ready(world, &scoped, &pid_file).await;

    println!(
        "✓ zebra-rs started in namespace {} with {} shards + egress group task (pid file {})",
        scoped, shards, pid_file
    );
}

#[when(expr = "I start zebra-rs in namespace {string} with sync chunk {int}")]
async fn start_zebra_rs_sync_chunk(world: &mut World, namespace: String, chunk: usize) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);
    let chunk = chunk.to_string();

    let _child = netns::spawn_in_netns_env(
        &scoped,
        // ZEBRA_BGP_SYNC_CHUNK enables the Tier-1a resumable IPv4 sync
        // cursor: the session-up dump runs `chunk` prefixes per main-loop
        // tick instead of one uninterruptible pass. A small chunk forces
        // many ticks so the chunked path is actually exercised.
        &[("ZEBRA_BGP_SYNC_CHUNK", chunk.as_str())],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");

    zebra_rs_ready(world, &scoped, &pid_file).await;

    println!(
        "✓ zebra-rs started in namespace {} with sync chunk {} (pid file {})",
        scoped, chunk, pid_file
    );
}

#[when(
    expr = "I start zebra-rs in namespace {string} with sync chunk {int} egress high {int} writer delay {int}"
)]
async fn start_zebra_rs_sync_chunk_egress(
    world: &mut World,
    namespace: String,
    chunk: usize,
    egress_high: usize,
    writer_delay: usize,
) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    world.mark_log_start(&scoped);
    let pid_file = world.pid_file(&namespace);
    let chunk = chunk.to_string();
    let egress_high = egress_high.to_string();
    let writer_delay = writer_delay.to_string();

    let _child = netns::spawn_in_netns_env(
        &scoped,
        // Tier-1b exercise: a low ZEBRA_BGP_SYNC_EGRESS_HIGH parks the
        // cursor after only a few queued UPDATEs, and ZEBRA_BGP_WRITER_
        // DELAY_MS slows the egress writer so the pending-UPDATE queue
        // backs up deterministically (no kernel-buffer / tc dependence).
        &[
            ("ZEBRA_BGP_SYNC_CHUNK", chunk.as_str()),
            ("ZEBRA_BGP_SYNC_EGRESS_HIGH", egress_high.as_str()),
            ("ZEBRA_BGP_WRITER_DELAY_MS", writer_delay.as_str()),
        ],
        "zebra-rs",
        &[
            "--daemon",
            "--log-output=file",
            &format!("--log-file={}", log_file),
            &format!("--pid-file={}", pid_file),
        ],
    )
    .await
    .expect("Failed to start zebra-rs");

    zebra_rs_ready(world, &scoped, &pid_file).await;
    println!(
        "✓ zebra-rs started in namespace {} (sync chunk {}, egress high {}, writer delay {}ms)",
        scoped, chunk, egress_high, writer_delay
    );
}

/// When `BDD_KEEP` is set in the environment, the teardown steps
/// (`stop zebra-rs`, `delete namespace`/`bridge`, and the clean-environment
/// check) turn into no-ops so the daemons, namespaces, and bridge survive the
/// run and can be inspected by hand. Use it to debug a scenario without
/// editing the feature file: `BDD_KEEP=1 make ospf_clear_neighbor`. The next
/// run's `Given a clean test environment` sweeps whatever was left behind, so
/// a kept topology never leaks into a later run of the same feature.
fn keep_topology() -> bool {
    std::env::var_os("BDD_KEEP").is_some()
}

#[when(expr = "I stop zebra-rs in namespace {string}")]
async fn stop_zebra_rs(world: &mut World, namespace: String) {
    if keep_topology() {
        println!(
            "⏭  BDD_KEEP set — leaving zebra-rs running in namespace {}",
            world.ns(&namespace)
        );
        return;
    }
    let pid_file = world.pid_file(&namespace);
    let _ = netns::kill_pidfile(Path::new(&pid_file)).await;
    println!(
        "✓ zebra-rs stopped in namespace {} (via {})",
        world.ns(&namespace),
        pid_file
    );
}

#[then(expr = "the zebra-rs log in namespace {string} should contain {string}")]
async fn log_should_contain(world: &mut World, namespace: String, needle: String) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    if !Path::new(&log_file).exists() {
        panic!("failed to read zebra-rs log {log_file}: no such file");
    }
    let contents = world.daemon_log_since(&scoped);
    assert!(
        contents.contains(&needle),
        "zebra-rs log {} for namespace {} does not contain {:?}",
        log_file,
        scoped,
        needle
    );
    println!("✓ log {} contains {:?}", log_file, needle);
}

/// Negative sibling of [`log_should_contain`]: what the daemon has logged
/// since its start in this scenario does not have `needle`. One read,
/// with no polling, so it goes after a step that waits for something the
/// daemon does later than it would have written the line. A log file that
/// is missing is a failure, not a log with nothing in it.
#[then(expr = "the zebra-rs log in namespace {string} should not contain {string}")]
async fn log_should_not_contain(world: &mut World, namespace: String, needle: String) {
    let scoped = world.ns(&namespace);
    let log_file = format!("logs/{}.log", scoped);
    if !Path::new(&log_file).exists() {
        panic!("failed to read zebra-rs log {log_file}: no such file");
    }
    let contents = world.daemon_log_since(&scoped);
    let found: Vec<&str> = contents
        .lines()
        .filter(|line| line.contains(&needle))
        .take(5)
        .collect();
    assert!(
        found.is_empty(),
        "zebra-rs log {} for namespace {} contains {:?}:\n{}",
        log_file,
        scoped,
        needle,
        found.join("\n")
    );
    println!("✓ log {} does not contain {:?}", log_file, needle);
}

#[when(expr = "I apply config {string} to namespace {string}")]
async fn apply_config(world: &mut World, config_file: String, namespace: String) {
    let config_path = format!("tests/configs/{}/{}", world.feature_tag, config_file);
    let scoped = world.ns(&namespace);

    let stdout = netns::exec_in_netns(&scoped, "vtyctl", &["apply", "-f", &config_path])
        .await
        .expect("Failed to apply config");

    // `vtyctl apply` exits 0 even when the server rejects the config: it
    // prints `applied` on success, or `error reply: <command>` for the
    // first command the server refused. Without this check a silently-
    // rejected config would let the scenario continue past the apply
    // step and fail later at a ping or a show with no obvious cause.
    // Match on `error` so both `error:` and `error reply:` are caught;
    // no successful apply output contains the word. Bail loudly with the
    // offending line so the failure is diagnosable from the log alone.
    let trimmed = stdout.trim();
    assert!(
        !trimmed.contains("error"),
        "vtyctl apply rejected {} in namespace {}: {}",
        config_file,
        scoped,
        trimmed
    );

    println!(
        "✓ Config {} applied to namespace {} ({})",
        config_file, scoped, trimmed
    );
}

/// Apply raw config lines (`set …` / `delete …`, `\n`-separated) and commit —
/// the runtime-reconfiguration sibling of `I apply config`. NOTE the two
/// steps differ in replace semantics: `vtyctl apply` with a FILE clears the
/// candidate and rebuilds it from the file (declarative whole-config
/// replace — a partial file deletes everything it omits), while `-c` lines
/// are additive against the running config. Use this step for a surgical
/// runtime `set`/`delete`; keep config files full restatements.
#[when(expr = "I apply command {string} in namespace {string}")]
async fn apply_config_command(world: &mut World, command: String, namespace: String) {
    let scoped = world.ns(&namespace);

    let stdout = netns::exec_in_netns(&scoped, "vtyctl", &["apply", "-c", &command])
        .await
        .expect("Failed to apply config command");

    // Same rejection check as `apply_config`: `vtyctl apply` exits 0 even
    // when the server refuses the line, printing `error reply: <command>`.
    let trimmed = stdout.trim();
    assert!(
        !trimmed.contains("error"),
        "vtyctl apply rejected '{}' in namespace {}: {}",
        command,
        scoped,
        trimmed
    );

    println!(
        "✓ Applied '{}' in namespace {} ({})",
        command, scoped, trimmed
    );
}

/// Give a key of a key chain a start or an end that is some seconds away,
/// the same point in time in both namespaces. One with an end is given a
/// start in the past too, which an end needs.
#[when(
    expr = "key {int} of key-chain {string} is used {word} {int} seconds from now in namespaces {string} and {string}"
)]
async fn key_lifetime_from_now(
    world: &mut World,
    key: u64,
    chain: String,
    which: String,
    seconds: u64,
    first: String,
    second: String,
) {
    let date = async |when: String| {
        let out = tokio::process::Command::new("date")
            .args(["-u", "+%Y-%m-%dT%H:%M:%SZ", "-d", &when])
            .output()
            .await
            .expect("Failed to run date");
        assert!(out.status.success(), "date -d {when:?}");
        String::from_utf8_lossy(&out.stdout).trim().to_string()
    };
    let path = format!("set key-chains key-chain {chain} key {key} lifetime send-accept-lifetime");
    let at = date(format!("now + {seconds} seconds")).await;
    let command = match which.as_str() {
        "from" => format!("{path} start-date-time {at}"),
        "until" => format!(
            "{path} start-date-time {}\n{path} end-date-time {at}",
            date("now - 1 hour".to_string()).await
        ),
        other => panic!("a key is used `from` or `until` a time, not {other:?}"),
    };
    for namespace in [first, second] {
        apply_config_command(world, command.clone(), namespace).await;
    }
}

/// The daemon must refuse a config line: `vtyctl apply -c` echoes the
/// line, then prints `error reply: <why>` (and still exits 0), and the
/// reply must carry `reason`. A refused line is discarded, so it never reaches the
/// running config — assert that separately against a positive control.
#[then(expr = "applying command {string} in namespace {string} should be rejected with {string}")]
async fn apply_config_command_rejected(
    world: &mut World,
    command: String,
    namespace: String,
    reason: String,
) {
    let scoped = world.ns(&namespace);

    let stdout = netns::exec_in_netns(&scoped, "vtyctl", &["apply", "-c", &command])
        .await
        .expect("Failed to run vtyctl apply");

    let trimmed = stdout.trim();
    assert!(
        trimmed.contains("error reply:") && trimmed.contains(&reason),
        "vtyctl apply should have rejected '{}' in namespace {} with '{}', got: {}",
        command,
        scoped,
        reason,
        trimmed
    );

    println!(
        "✓ Rejected '{}' in namespace {} ({})",
        command, scoped, trimmed
    );
}

#[when(expr = "I wait {int} seconds for BGP to operate")]
async fn wait_for_bgp(_world: &mut World, seconds: u64) {
    tokio::time::sleep(tokio::time::Duration::from_secs(seconds)).await;
    println!("✓ Waited {} seconds for BGP to operate", seconds);
}

/// Soft-clear OUTBOUND toward a BGP neighbor: re-run the egress
/// policy over the Loc-RIB and re-advertise (with diff-withdraws),
/// WITHOUT bouncing the session. Every feature uses this step to
/// "force an immediate re-flood" after a config change, with waits as
/// short as 5 s — a hard reset (bounce + reconnect) would overrun
/// those. For a hard reset, use the generic run step with
/// `clear bgp ipv4 <peer>` instead.
///
/// Deliberately `soft out` (not `soft`): every feature uses this step
/// for its egress re-flood effect; inbound re-evaluation already runs
/// automatically when an inbound policy changes, so the IN leg adds
/// nothing here.
///
/// History: this step used to issue the legacy `clear ip bgp
/// neighbors <X>` grammar, which was never wired into
/// zebra-bgp-clear.yang and silently no-op'd (the clear surface is
/// garbage-tolerant). The spelling below is pinned by the
/// `clear_bgp_grammar` parse test in zebra-rs/src/config/parse.rs, so
/// grammar rot now fails unit tests instead of silently no-opping.
#[when(expr = "I clear namespace {string} neighbor {string}")]
async fn clear_bgp_neighbor(world: &mut World, namespace: String, neighbor: String) {
    let scoped = world.ns(&namespace);
    let cmd = format!("clear bgp ipv4 {} soft out", neighbor);
    netns::exec_in_netns(&scoped, "vtyctl", &["clear", &cmd])
        .await
        .expect("Failed to clear BGP neighbor");

    println!(
        "✓ Soft-cleared (out) BGP neighbor {} in namespace {}",
        neighbor, scoped
    );
}

/// Run an operational command (anything `vtyctl clear "<cmd>"` accepts —
/// the `clear ...` surface) inside a namespace. Generic sibling of the
/// BGP-specific `clear_bgp_neighbor`; used by the OSPF feature to issue
/// `clear ospf neighbor [<router-id>]`.
#[when(expr = "I run {string} in namespace {string}")]
async fn run_exec_command(world: &mut World, command: String, namespace: String) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(&scoped, "vtyctl", &["clear", &command])
        .await
        .unwrap_or_else(|e| panic!("Failed to run '{}' in {}: {}", command, scoped, e));
    println!("✓ Ran '{}' in namespace {}", command, scoped);
}

/// `vtyctl clear` must refuse a line the daemon does not have: it ends
/// with a non-zero status and says `reason`. Such a line clears nothing,
/// which this step does not show: assert it on what the line would have
/// cleared, after something that takes longer than the clear would.
#[then(expr = "running {string} in namespace {string} should be rejected with {string}")]
async fn run_exec_command_rejected(
    world: &mut World,
    command: String,
    namespace: String,
    reason: String,
) {
    let scoped = world.ns(&namespace);
    match netns::exec_in_netns(&scoped, "vtyctl", &["clear", &command]).await {
        Ok(stdout) => panic!(
            "vtyctl clear should have refused '{}' in namespace {} with '{}', and took it: {}",
            command,
            scoped,
            reason,
            stdout.trim()
        ),
        Err(e) => {
            let said = e.to_string();
            assert!(
                said.contains(&reason),
                "vtyctl clear should have refused '{}' in namespace {} with '{}', got: {}",
                command,
                scoped,
                reason,
                said.trim()
            );
            println!(
                "✓ Refused '{}' in namespace {} ({})",
                command,
                scoped,
                said.trim()
            );
        }
    }
}

/// Run an arbitrary shell command (split on whitespace into argv) inside
/// a namespace via `sudo ip netns exec`. Unlike `I run …` (which targets
/// the vtyctl `clear` surface), this reaches the real `ip`/`bridge`
/// tools — used to build the EVPN snooping bridge and inject IGMP/MLD
/// membership for the SMET tests.
/// Spawn a long-running command inside a namespace WITHOUT waiting for
/// it (whitespace argv, no shell) — background traffic sources and
/// receivers for multicast tests (e.g. a socat IGMP joiner). The child
/// is detached and namespace deletion does not kill it, so wrap it in
/// `timeout N` sized to the scenario. A short pause lets the process
/// start (and e.g. emit its IGMP join) before the next step asserts.
#[when(expr = "I spawn {string} in namespace {string}")]
async fn spawn_background_command(world: &mut World, command: String, namespace: String) {
    let scoped = world.ns(&namespace);
    // The spawned command may launch this namespace's daemon (e.g. the
    // IPsec node script): log assertions must not see earlier runs.
    world.mark_log_start(&scoped);
    let parts: Vec<&str> = command.split_whitespace().collect();
    let (cmd, args) = parts
        .split_first()
        .unwrap_or_else(|| panic!("empty command in 'I spawn' for {}", scoped));
    let _child = netns::spawn_in_netns(&scoped, cmd, args)
        .await
        .unwrap_or_else(|e| panic!("Failed to spawn '{}' in {}: {}", command, scoped, e));
    tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
    println!("✓ Spawned '{}' in namespace {}", command, scoped);
}

#[when(expr = "I execute {string} in namespace {string}")]
async fn execute_command(world: &mut World, command: String, namespace: String) {
    let scoped = world.ns(&namespace);
    let parts: Vec<&str> = command.split_whitespace().collect();
    let (cmd, args) = parts
        .split_first()
        .unwrap_or_else(|| panic!("empty command in 'I execute' for {}", scoped));
    netns::exec_in_netns(&scoped, cmd, args)
        .await
        .unwrap_or_else(|e| panic!("Failed to execute '{}' in {}: {}", command, scoped, e));
    println!("✓ Executed '{}' in namespace {}", command, scoped);
}

/// Wait until the kernel has `interface` in `namespace`.
///
/// The daemon creates a configured device (a `vxlan`, for one) when its RIB
/// task gets to the commit's message, which is after `I apply config`
/// returns. A step that names the device straight away, such as `ip link
/// set vxlan10 master br10`, can therefore run before the device exists:
/// under a 32-way run it sometimes did, with "Cannot find device", and the
/// rest of the feature failed with it. Stacked on all three keywords, as
/// the other utility steps are, so that it matches after a `Then` too.
#[given(expr = "I wait for interface {string} in namespace {string}")]
#[when(expr = "I wait for interface {string} in namespace {string}")]
#[then(expr = "I wait for interface {string} in namespace {string}")]
async fn wait_for_interface(world: &mut World, interface: String, namespace: String) {
    let scoped = world.ns(&namespace);
    // 15 s in 100 ms steps: the device is normally there within a few
    // milliseconds, so the common case costs one `ip` call.
    const ATTEMPTS: u32 = 150;
    for i in 0..ATTEMPTS {
        if netns::exec_in_netns(&scoped, "ip", &["link", "show", "dev", &interface])
            .await
            .is_ok()
        {
            println!("✓ Interface {} exists in namespace {}", interface, scoped);
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
        }
    }
    panic!(
        "interface {} did not appear in namespace {} within {} s",
        interface,
        scoped,
        ATTEMPTS / 10
    );
}

/// SIGKILL the cradle engine running in `namespace`, and only that one.
/// Network namespaces share the host's PID space, so a `pkill -x cradle`
/// run inside one kills every concurrent feature's engine as well.
#[when(expr = "I kill the cradle engine in namespace {string}")]
async fn kill_cradle_engine(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let out = tokio::process::Command::new("sudo")
        .args(["ip", "netns", "pids", &scoped])
        .output()
        .await
        .expect("Failed to run ip netns pids");
    let mut killed = 0;
    for pid in String::from_utf8_lossy(&out.stdout).split_whitespace() {
        let comm = std::fs::read_to_string(format!("/proc/{pid}/comm")).unwrap_or_default();
        if comm.trim() != "cradle" {
            continue;
        }
        let status = tokio::process::Command::new("sudo")
            .args(["kill", "-9", pid])
            .status()
            .await
            .expect("Failed to run kill");
        assert!(status.success(), "kill -9 {pid} in {scoped} failed");
        killed += 1;
    }
    assert!(killed > 0, "no cradle engine is running in {scoped}");
    println!("✓ Killed {killed} cradle engine(s) in namespace {scoped}");
}

#[when(expr = "I delete namespace {string}")]
async fn delete_namespace(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let host_veth = world.host_veth(&namespace);
    if keep_topology() {
        println!("⏭  BDD_KEEP set — leaving namespace {} up", scoped);
        return;
    }
    // Delete the host-side veth before deleting the namespace. Deleting one
    // end of a veth pair removes both ends regardless of which netns each
    // lives in, so this also destroys the ns-side peer. Without this, the
    // ns-side veth is returned to the host namespace by `ip netns del` and
    // both halves linger, causing "File exists" when the next scenario tries
    // to create a veth with the same host name. No-op for P2P topologies
    // (no host-side veth with this name exists there).
    let _ = netns::delete_veth(&host_veth).await;
    netns::delete_netns(&scoped)
        .await
        .expect("Failed to delete namespace");

    println!("✓ Namespace {} deleted", scoped);
}

#[when(expr = "I delete bridge {string}")]
async fn delete_bridge(world: &mut World, bridge_name: String) {
    let scoped = world.bridge(&bridge_name);
    if keep_topology() {
        println!("⏭  BDD_KEEP set — leaving bridge {} up", scoped);
        return;
    }
    netns::delete_bridge(&scoped)
        .await
        .expect("Failed to delete bridge");

    println!("✓ Bridge {} deleted", scoped);
}

#[then(expr = "BGP session in {string} to {string} should be {string}")]
async fn verify_bgp_session(
    world: &mut World,
    namespace: String,
    neighbor: String,
    expected_state: String,
) {
    let scoped = world.ns(&namespace);
    let cmd = format!("show bgp neighbor {}", neighbor);
    let binding = ["show", "-j", &cmd];
    let output = netns::exec_in_netns(&scoped, "vtyctl", &binding)
        .await
        .expect("Failed to get BGP neighbor state");

    let json: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");
    let state = json.get("state").and_then(|s| s.as_str()).unwrap_or("");

    assert!(
        state
            .to_lowercase()
            .contains(&expected_state.to_lowercase()),
        "BGP session {} -> {} is not {}, got: {}",
        scoped,
        neighbor,
        expected_state,
        output
    );

    println!(
        "✓ BGP session {} -> {} is {}",
        scoped, neighbor, expected_state
    );
}

#[then(expr = "BGP session in {string} to {string} should not be {string}")]
async fn verify_bgp_session_not(
    world: &mut World,
    namespace: String,
    neighbor: String,
    unexpected_state: String,
) {
    let scoped = world.ns(&namespace);
    let cmd = format!("show bgp neighbor {}", neighbor);
    let binding = ["show", "-j", &cmd];
    let output = netns::exec_in_netns(&scoped, "vtyctl", &binding)
        .await
        .expect("Failed to get BGP neighbor state");

    let json: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");
    let state = json.get("state").and_then(|s| s.as_str()).unwrap_or("");

    assert!(
        state.to_lowercase() != unexpected_state.to_lowercase(),
        "BGP session {} -> {} should not be {}, got: {}",
        scoped,
        neighbor,
        unexpected_state,
        state
    );

    println!(
        "✓ BGP session {} -> {} is not {}",
        scoped, neighbor, unexpected_state
    );
}

/// Poll `show bgp neighbor <addr>` (JSON) until the addressed peer's
/// `state` matches `expected` (`want_match = true`) or stops matching it
/// (`want_match = false`). Returns `(satisfied, last_output)`.
///
/// The polling siblings of [`verify_bgp_session`] /
/// [`verify_bgp_session_not`]: a state *transition* driven by a config
/// change (an auth-key bounce, say) reaches the reconfigured speaker
/// promptly but the far side only reflects it once the teardown or
/// re-handshake propagates, so a single fixed-wait check races. Polling
/// absorbs that lag.
async fn poll_bgp_session_state(
    scoped: &str,
    neighbor: &str,
    expected: &str,
    want_match: bool,
) -> (bool, String) {
    const ATTEMPTS: u32 = 30;
    let cmd = format!("show bgp neighbor {}", neighbor);
    let mut last = String::new();
    for i in 0..ATTEMPTS {
        last = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", &cmd])
            .await
            .expect("Failed to get BGP neighbor state");
        let matched = serde_json::from_str::<Value>(&last)
            .ok()
            .and_then(|v| {
                v.get("state")
                    .and_then(|s| s.as_str())
                    .map(|s| s.eq_ignore_ascii_case(expected))
            })
            .unwrap_or(false);
        if matched == want_match {
            return (true, last);
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    (false, last)
}

#[then(expr = "BGP session in {string} to {string} should eventually be {string}")]
async fn verify_bgp_session_eventually(
    world: &mut World,
    namespace: String,
    neighbor: String,
    expected_state: String,
) {
    let scoped = world.ns(&namespace);
    let (ok, last) = poll_bgp_session_state(&scoped, &neighbor, &expected_state, true).await;
    assert!(
        ok,
        "BGP session {} -> {} never reached {}; last output:\n{}",
        scoped, neighbor, expected_state, last
    );
    println!(
        "✓ BGP session {} -> {} reached {}",
        scoped, neighbor, expected_state
    );
}

#[then(expr = "BGP session in {string} to {string} should eventually not be {string}")]
async fn verify_bgp_session_eventually_not(
    world: &mut World,
    namespace: String,
    neighbor: String,
    unexpected_state: String,
) {
    let scoped = world.ns(&namespace);
    let (ok, last) = poll_bgp_session_state(&scoped, &neighbor, &unexpected_state, false).await;
    assert!(
        ok,
        "BGP session {} -> {} stayed {}; last output:\n{}",
        scoped, neighbor, unexpected_state, last
    );
    println!(
        "✓ BGP session {} -> {} is no longer {}",
        scoped, neighbor, unexpected_state
    );
}

/// Poll `show bgp neighbor` (all peers, JSON) until some peer's
/// `state` matches `expected` (`want_match = true`) or no peer matches
/// it (`want_match = false`). Returns `(satisfied, last_output)`.
///
/// Unlike [`verify_bgp_session`], this matches on state across whatever
/// peers exist instead of by remote address — IPv6-unnumbered
/// (`interface-neighbor`) peers are keyed by interface and their remote
/// link-local is a kernel-assigned address the scenario can't name. The
/// topologies that use this step have exactly one peer, so "some peer"
/// is unambiguous. Polling (rather than a fixed wait) absorbs the RA
/// discovery delay, which is bounded but not instant.
async fn poll_unnumbered_session_state(
    scoped: &str,
    expected: &str,
    want_match: bool,
) -> (bool, String) {
    const ATTEMPTS: u32 = 60;
    let mut last = String::new();
    for i in 0..ATTEMPTS {
        last = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", "show bgp neighbor"])
            .await
            .expect("Failed to get BGP neighbors");
        let matched = serde_json::from_str::<Value>(&last)
            .ok()
            .and_then(|v| {
                v.as_array().map(|peers| {
                    peers.iter().any(|peer| {
                        peer.get("state")
                            .and_then(|s| s.as_str())
                            .is_some_and(|s| s.eq_ignore_ascii_case(expected))
                    })
                })
            })
            .unwrap_or(false);
        if matched == want_match {
            return (true, last);
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    (false, last)
}

#[then(expr = "BGP session in namespace {string} should eventually be {string}")]
async fn verify_unnumbered_session_eventually(
    world: &mut World,
    namespace: String,
    expected_state: String,
) {
    let scoped = world.ns(&namespace);
    let (ok, last) = poll_unnumbered_session_state(&scoped, &expected_state, true).await;
    assert!(
        ok,
        "no BGP peer in {} reached state {}; last neighbors output:\n{}",
        scoped, expected_state, last
    );
    println!("✓ BGP session in {} reached {}", scoped, expected_state);
}

#[then(expr = "BGP session in namespace {string} should eventually not be {string}")]
async fn verify_unnumbered_session_eventually_not(
    world: &mut World,
    namespace: String,
    unexpected_state: String,
) {
    let scoped = world.ns(&namespace);
    let (ok, last) = poll_unnumbered_session_state(&scoped, &unexpected_state, false).await;
    assert!(
        ok,
        "a BGP peer in {} stayed in state {}; last neighbors output:\n{}",
        scoped, unexpected_state, last
    );
    println!("✓ no BGP session in {} is {}", scoped, unexpected_state);
}

#[then(expr = "BGP route in {string} has {string}")]
async fn verify_bgp_route(world: &mut World, namespace: String, expected_prefix: String) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(
        &scoped,
        "vtyctl",
        &["show", "-j", bgp_table_show(&expected_prefix)],
    )
    .await
    .expect("Failed to get BGP routes");

    let routes: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");

    let has_prefix = routes
        .as_array()
        .map(|arr| {
            arr.iter()
                .any(|route| route.get("prefix").and_then(|p| p.as_str()) == Some(&expected_prefix))
        })
        .unwrap_or(false);

    assert!(
        has_prefix,
        "BGP route {} not found in namespace {}, got: {}",
        expected_prefix, scoped, output
    );

    println!(
        "✓ BGP route {} found in namespace {}",
        expected_prefix, scoped
    );
}

#[then(expr = "BGP route in {string} does not have {string}")]
async fn verify_bgp_route_not(world: &mut World, namespace: String, unexpected_prefix: String) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(
        &scoped,
        "vtyctl",
        &["show", "-j", bgp_table_show(&unexpected_prefix)],
    )
    .await
    .expect("Failed to get BGP routes");

    let routes: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");

    let has_prefix = routes
        .as_array()
        .map(|arr| {
            arr.iter().any(|route| {
                route.get("prefix").and_then(|p| p.as_str()) == Some(&unexpected_prefix)
            })
        })
        .unwrap_or(false);

    assert!(
        !has_prefix,
        "BGP route {} should not be in namespace {}, got: {}",
        unexpected_prefix, scoped, output
    );

    println!(
        "✓ BGP route {} not found in namespace {}",
        unexpected_prefix, scoped
    );
}

/// Poll `show bgp` (JSON) until `prefix` is present (`want_present =
/// true`) or absent (`want_present = false`). Returns
/// `(satisfied, last_output)`. Polling siblings of [`verify_bgp_route`] /
/// [`verify_bgp_route_not`] for convergence-dependent asserts — a fixed
/// wait plus a bare assert is the c=16 load-margin floor.
async fn poll_bgp_route_presence(scoped: &str, prefix: &str, want_present: bool) -> (bool, String) {
    const ATTEMPTS: u32 = 60;
    let mut last = String::new();
    for i in 0..ATTEMPTS {
        last = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", bgp_table_show(prefix)])
            .await
            .expect("Failed to get BGP routes");
        let present = serde_json::from_str::<Value>(&last)
            .ok()
            .and_then(|v| {
                v.as_array().map(|arr| {
                    arr.iter()
                        .any(|route| route.get("prefix").and_then(|p| p.as_str()) == Some(prefix))
                })
            })
            .unwrap_or(false);
        if present == want_present {
            return (true, last);
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    (false, last)
}

/// Assert the mixed-candidate precondition before transit reconciliation;
/// merely finding the prefix would also pass with only an originated row.
#[then(
    expr = "labeled-unicast prefix {string} in namespace {string} should eventually have {int} paths"
)]
async fn labeled_unicast_path_count(
    world: &mut World,
    prefix: String,
    namespace: String,
    expected: usize,
) {
    let scoped = world.ns(&namespace);
    let mut last = String::new();
    for attempt in 0..30 {
        last = netns::exec_in_netns(
            &scoped,
            "vtyctl",
            &["show", "-j", "show bgp labeled-unicast"],
        )
        .await
        .expect("Failed to get labeled-unicast routes");
        let routes: Value = serde_json::from_str(&last).expect("Invalid LU route JSON");
        let rows = routes.as_array().expect("Expected LU route array");
        let count = rows
            .iter()
            .filter(|row| row.get("prefix").and_then(Value::as_str) == Some(prefix.as_str()))
            .count();
        if count == expected {
            return;
        }
        if attempt < 29 {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!("LU prefix {prefix} in {scoped} did not have {expected} paths; last output:\n{last}");
}

#[then(expr = "BGP route in {string} should eventually have {string}")]
async fn verify_bgp_route_eventually(
    world: &mut World,
    namespace: String,
    expected_prefix: String,
) {
    let scoped = world.ns(&namespace);
    let (ok, last) = poll_bgp_route_presence(&scoped, &expected_prefix, true).await;
    assert!(
        ok,
        "BGP route {} never appeared in namespace {}; last output:\n{}",
        expected_prefix, scoped, last
    );
    println!(
        "✓ BGP route {} found in namespace {}",
        expected_prefix, scoped
    );
}

#[then(expr = "BGP route in {string} should eventually not have {string}")]
async fn verify_bgp_route_eventually_not(
    world: &mut World,
    namespace: String,
    unexpected_prefix: String,
) {
    let scoped = world.ns(&namespace);
    let (ok, last) = poll_bgp_route_presence(&scoped, &unexpected_prefix, false).await;
    assert!(
        ok,
        "BGP route {} never left namespace {}; last output:\n{}",
        unexpected_prefix, scoped, last
    );
    println!(
        "✓ BGP route {} not present in namespace {}",
        unexpected_prefix, scoped
    );
}

#[then(expr = "BGP route in {string} has {string} with {string} value {string}")]
async fn verify_bgp_route_field(
    world: &mut World,
    namespace: String,
    expected_prefix: String,
    field_name: String,
    expected_value: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(
        &scoped,
        "vtyctl",
        &["show", "-j", bgp_table_show(&expected_prefix)],
    )
    .await
    .expect("Failed to get BGP routes");

    let routes: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");

    let route = routes.as_array().and_then(|arr| {
        arr.iter()
            .find(|r| r.get("prefix").and_then(|p| p.as_str()) == Some(&expected_prefix))
    });

    let route = route.unwrap_or_else(|| {
        panic!(
            "BGP route {} not found in namespace {}, got: {}",
            expected_prefix, scoped, output
        )
    });

    let actual_value = route.get(&field_name).unwrap_or_else(|| {
        panic!(
            "Field {} not found in route {}",
            field_name, expected_prefix
        )
    });

    let actual_str = json_scalar(actual_value);

    assert!(
        actual_str == expected_value,
        "BGP route {} field {} expected {}, got: {}",
        expected_prefix,
        field_name,
        expected_value,
        actual_str
    );

    println!(
        "✓ BGP route {} in namespace {} has {} = {}",
        expected_prefix, scoped, field_name, expected_value
    );
}

/// The Loc-RIB table `show` for a prefix's family: the unicast tables are
/// rendered by one routine for both families, so the IPv6 twin of every
/// `show bgp` route step is the same step with the IPv6 table selected.
fn bgp_table_show(prefix: &str) -> &'static str {
    if prefix.contains(':') {
        "show bgp ipv6"
    } else {
        "show bgp"
    }
}

/// Render a JSON scalar the way `verify_bgp_route_field` compares it.
fn json_scalar(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => value.to_string(),
    }
}

/// The next-hop of the SELECTED path for a prefix, read from the `show
/// bgp` text table: the row flagged `*>` (`path_marker`). The JSON form
/// cannot answer this — `render_unicast_table` stamps `best: true` on
/// every row — and a prefix with several candidates lists one row per
/// path in arrival order, so "first row with the prefix" is not the
/// selection either.
/// Message-rate guard: sample what `namespace` has RECEIVED from `neighbor`
/// (`msg_rcvd` in `show bgp summary -j`) twice, `window` seconds apart, and
/// require the difference to stay under `max`. The received side is the
/// one that counts: the daemon counts every received message by type but
/// never counts sent UPDATEs, so a sender-side check would see nothing. A
/// re-send loop between two AddPath labeled-unicast peers runs at line
/// rate, so one window separates it from the keepalive trickle (at most
/// one keepalive per window here).
#[then(
    expr = "BGP neighbor {string} in {string} receives fewer than {int} messages over {int} seconds"
)]
async fn verify_bgp_neighbor_receive_rate(
    world: &mut World,
    neighbor: String,
    namespace: String,
    max: u64,
    window: u64,
) {
    let scoped = world.ns(&namespace);
    async fn msg_rcvd(scoped: &str, neighbor: &str) -> u64 {
        let out = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", "show bgp summary"])
            .await
            .expect("Failed to run show bgp summary");
        let v: Value = serde_json::from_str(&out)
            .unwrap_or_else(|e| panic!("summary JSON in {}: {} — {}", scoped, e, out));
        fn find(v: &Value, neighbor: &str) -> Option<u64> {
            match v {
                Value::Array(items) => items.iter().find_map(|i| find(i, neighbor)),
                Value::Object(map) => {
                    if map.get("neighbor").and_then(|n| n.as_str()) == Some(neighbor) {
                        return map.get("msg_rcvd").and_then(|m| m.as_u64());
                    }
                    map.values().find_map(|c| find(c, neighbor))
                }
                _ => None,
            }
        }
        find(&v, neighbor)
            .unwrap_or_else(|| panic!("no summary row for {} in {}: {}", neighbor, scoped, out))
    }
    let before = msg_rcvd(&scoped, &neighbor).await;
    tokio::time::sleep(tokio::time::Duration::from_secs(window)).await;
    let after = msg_rcvd(&scoped, &neighbor).await;
    let received = after.saturating_sub(before);
    assert!(
        received < max,
        "BGP neighbor {} in {} received {} messages in {}s (limit {}): a re-send loop",
        neighbor,
        scoped,
        received,
        window,
        max
    );
    println!(
        "✓ BGP neighbor {} in {} received {} messages in {}s (< {})",
        neighbor, scoped, received, window, max
    );
}

#[then(expr = "BGP best path in {string} for {string} has next-hop {string}")]
async fn verify_bgp_best_path_nexthop(
    world: &mut World,
    namespace: String,
    expected_prefix: String,
    expected_nexthop: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(
        &scoped,
        "vtyctl",
        &["show", bgp_table_show(&expected_prefix)],
    )
    .await
    .expect("Failed to run show bgp");
    // Row shape: `{stale}{valid}{best}{internal} {prefix:18} {nexthop:18} …`;
    // the marker block is one whitespace-delimited token (`*>`, `*>i`,
    // `*=`, `*`), so the prefix and the next-hop are the two tokens that
    // follow it.
    let best_row = output.lines().find(|line| {
        let mut tokens = line.split_whitespace();
        matches!(
            (tokens.next(), tokens.next()),
            (Some(marker), Some(prefix)) if marker.starts_with("*>") && prefix == expected_prefix
        )
    });
    let row = best_row.unwrap_or_else(|| {
        panic!(
            "no `*>` row for {} in namespace {}, got:\n{}",
            expected_prefix, scoped, output
        )
    });
    let actual_nexthop = row.split_whitespace().nth(2).unwrap_or("");
    assert!(
        actual_nexthop == expected_nexthop,
        "BGP best path for {} in namespace {} expected next-hop {}, got {} (row: {:?})",
        expected_prefix,
        scoped,
        expected_nexthop,
        actual_nexthop,
        row
    );
    println!(
        "✓ BGP best path for {} in namespace {} has next-hop {}",
        expected_prefix, scoped, expected_nexthop
    );
}

/// The field must be ABSENT from the prefix's row: `show bgp -j` omits
/// `local_pref` / `metric` / `as_path` / … when the attribute is not
/// carried, so "absent" is how "the attribute was discarded" reads.
/// Positive guard: the route itself must exist (a missing route would
/// make any "without" assertion pass vacuously).
#[then(expr = "BGP route in {string} has {string} without {string}")]
async fn verify_bgp_route_field_absent(
    world: &mut World,
    namespace: String,
    expected_prefix: String,
    field_name: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(
        &scoped,
        "vtyctl",
        &["show", "-j", bgp_table_show(&expected_prefix)],
    )
    .await
    .expect("Failed to get BGP routes");
    let routes: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");
    let route = routes
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("prefix").and_then(|p| p.as_str()) == Some(&expected_prefix))
        })
        .unwrap_or_else(|| {
            panic!(
                "BGP route {} not found in namespace {}, got: {}",
                expected_prefix, scoped, output
            )
        });
    if let Some(value) = route.get(&field_name) {
        panic!(
            "BGP route {} in namespace {} must not carry {}, got {} (row: {})",
            expected_prefix,
            scoped,
            field_name,
            json_scalar(value),
            route
        );
    }
    println!(
        "✓ BGP route {} in namespace {} has no {}",
        expected_prefix, scoped, field_name
    );
}

/// Fetch the `unknown_attributes` JSON array for a prefix from
/// `show bgp -j`, panicking if the route itself is missing. Returns an
/// empty Vec when the route has no unrecognized attributes (the field is
/// `skip_serializing_if = "Vec::is_empty"`, so it is simply absent).
async fn route_unknown_attrs(world: &World, namespace: &str, prefix: &str) -> Vec<Value> {
    let scoped = world.ns(namespace);
    let output = netns::exec_in_netns(&scoped, "vtyctl", &["show", "-j", "show bgp"])
        .await
        .expect("Failed to get BGP routes");
    let routes: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");
    let route = routes
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("prefix").and_then(|p| p.as_str()) == Some(prefix))
        })
        .unwrap_or_else(|| {
            panic!(
                "BGP route {} not found in namespace {}, got: {}",
                prefix, scoped, output
            )
        });
    route
        .get("unknown_attributes")
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default()
}

/// Assert the route carries an unrecognized attribute of the given Type
/// Code (RFC 4271 §9 — an optional transitive unknown attribute that was
/// accepted and retained).
#[then(expr = "BGP route in {string} has {string} with unknown attribute type {int}")]
async fn verify_unknown_attr_present(
    world: &mut World,
    namespace: String,
    prefix: String,
    type_code: u8,
) {
    let attrs = route_unknown_attrs(world, &namespace, &prefix).await;
    let found = attrs
        .iter()
        .any(|a| a.get("type_code").and_then(|t| t.as_u64()) == Some(type_code as u64));
    assert!(
        found,
        "route {} in {} should carry unknown attribute type {}, got: {:?}",
        prefix,
        world.ns(&namespace),
        type_code,
        attrs
    );
    println!(
        "✓ route {} in {} carries unknown attribute type {}",
        prefix,
        world.ns(&namespace),
        type_code
    );
}

/// Assert the route carries an unrecognized attribute of the given Type
/// Code AND that its Partial bit is set — proving a downstream speaker
/// set Partial on receipt of an unrecognized transitive attribute
/// (RFC 4271 §9).
#[then(expr = "BGP route in {string} has {string} with partial unknown attribute type {int}")]
async fn verify_unknown_attr_partial(
    world: &mut World,
    namespace: String,
    prefix: String,
    type_code: u8,
) {
    let attrs = route_unknown_attrs(world, &namespace, &prefix).await;
    let entry = attrs
        .iter()
        .find(|a| a.get("type_code").and_then(|t| t.as_u64()) == Some(type_code as u64))
        .unwrap_or_else(|| {
            panic!(
                "route {} in {} missing unknown attribute type {}, got: {:?}",
                prefix,
                world.ns(&namespace),
                type_code,
                attrs
            )
        });
    let partial = entry
        .get("partial")
        .and_then(|p| p.as_bool())
        .unwrap_or(false);
    assert!(
        partial,
        "unknown attribute type {} on {} in {} must have Partial set, got: {}",
        type_code,
        prefix,
        world.ns(&namespace),
        entry
    );
    println!(
        "✓ route {} in {} carries unknown attribute type {} with Partial set",
        prefix,
        world.ns(&namespace),
        type_code
    );
}

/// Assert the route carries NO unrecognized attributes — proving an
/// optional non-transitive unknown attribute was dropped and not
/// propagated (RFC 4271 §9).
#[then(expr = "BGP route in {string} has {string} without unknown attributes")]
async fn verify_no_unknown_attr(world: &mut World, namespace: String, prefix: String) {
    let attrs = route_unknown_attrs(world, &namespace, &prefix).await;
    assert!(
        attrs.is_empty(),
        "route {} in {} must carry no unknown attributes, got: {:?}",
        prefix,
        world.ns(&namespace),
        attrs
    );
    println!(
        "✓ route {} in {} carries no unknown attributes",
        prefix,
        world.ns(&namespace)
    );
}

/// Assert the route carries no RFC 9234 OTC attribute (`otc_as` absent
/// from the `show bgp -j` row). Presence is asserted with the generic
/// `... with "otc_as" value "<asn>"` step.
#[then(expr = "BGP route in {string} has {string} without OTC")]
async fn verify_no_otc(world: &mut World, namespace: String, prefix: String) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(&scoped, "vtyctl", &["show", "-j", "show bgp"])
        .await
        .expect("Failed to get BGP routes");
    let routes: Value = serde_json::from_str(&output).expect("Failed to parse JSON output");
    let route = routes
        .as_array()
        .and_then(|arr| {
            arr.iter()
                .find(|r| r.get("prefix").and_then(|p| p.as_str()) == Some(prefix.as_str()))
        })
        .unwrap_or_else(|| {
            panic!(
                "BGP route {} not found in namespace {}, got: {}",
                prefix, scoped, output
            )
        });
    assert!(
        route.get("otc_as").is_none(),
        "route {} in {} must carry no OTC, got: {}",
        prefix,
        scoped,
        route
    );
    println!("✓ route {} in {} carries no OTC", prefix, scoped);
}

#[given("the test topology exists")]
async fn test_topology_exists(world: &mut World) {
    let z1 = world.ns("z1");
    let z2 = world.ns("z2");
    world.topology_running = netns::netns_exists(&z1).await.unwrap_or(false)
        && netns::netns_exists(&z2).await.unwrap_or(false);
}

/// Run a `vtyctl show <command>` inside a namespace and assert the
/// stdout contains the given substring. Used by the IS-IS multi-
/// topology feature to verify MT TLVs land in `show isis database
/// detail`; intentionally generic so other features can reuse it
/// for LSDB / route-table assertions.
#[then(expr = "show command {string} in namespace {string} should contain {string}")]
async fn show_command_contains(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
        .await
        .expect("Failed to run show command");
    assert!(
        output.contains(&needle),
        "show '{}' in namespace {} did not contain '{}'\nfull output:\n{}",
        show_cmd,
        scoped,
        needle,
        output,
    );
    println!(
        "✓ show '{}' in namespace {} contains '{}'",
        show_cmd, scoped, needle
    );
}

/// Best-effort diagnostic snapshot for debugging a route that fails to
/// withdraw. Gathers the IS-IS adjacency / LSDB / route views, the
/// zebra-rs RIB, and the kernel FIB for the namespace, concatenated into
/// one string so a failing route assertion can embed it in its panic
/// message — which the per-feature cucumber log (`logs/<feature>.cucumber.log`
/// under concurrent runs) captures verbatim. Each probe is best-effort;
/// a failed command is recorded inline rather than aborting the dump.
async fn route_failure_diagnostics(scoped: &str) -> String {
    let mut buf = String::from("---- route-withdrawal diagnostics ----");
    for cmd in [
        "show isis neighbor",
        "show isis database detail",
        "show isis route",
        "show ip route",
        "show ipv6 route",
    ] {
        let out = match netns::exec_in_netns(scoped, "vtyctl", &["show", cmd]).await {
            Ok(s) => s,
            Err(e) => format!("<failed: {e}>"),
        };
        buf.push_str(&format!("\n===== vtyctl {cmd} =====\n{}", out.trim_end()));
    }
    for (label, args) in [
        ("kernel ip route", &["route"][..]),
        ("kernel ip -6 route", &["-6", "route"][..]),
    ] {
        let out = match netns::exec_in_netns(scoped, "ip", args).await {
            Ok(s) => s,
            Err(e) => format!("<failed: {e}>"),
        };
        buf.push_str(&format!("\n===== {label} =====\n{}", out.trim_end()));
    }
    buf
}

/// Negative sibling of `show_command_contains`: assert the `vtyctl show`
/// output does NOT contain the given substring. Used to verify a
/// suppressed entry is absent (e.g. the local Prefix-SID label withdrawn
/// from `show mpls ilm` once `no-local-prefix-sid` is configured).
#[then(expr = "show command {string} in namespace {string} should eventually not contain {string}")]
async fn show_command_eventually_not_contains(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    // Poll until the output no longer contains the needle. This is needed
    // when the check spans multiple layers (e.g. an IS-IS withdrawal must
    // propagate through the zebra-rs RIB task and into the kernel FIB before
    // a subsequent ping-should-fail can pass). The common case (already gone)
    // exits on the first attempt with no added delay.
    const ATTEMPTS: u32 = 60;
    let mut still_contains = true;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
            .await
            .expect("Failed to run show command");
        if !last_output.contains(&needle) {
            still_contains = false;
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    if still_contains {
        let diag = route_failure_diagnostics(&scoped).await;
        panic!(
            "show '{}' in namespace {} still contained '{}' after {} attempts\nlast output:\n{}\n{}",
            show_cmd, scoped, needle, ATTEMPTS, last_output, diag
        );
    }
    println!(
        "✓ show '{}' in namespace {} does not contain '{}'",
        show_cmd, scoped, needle
    );
}

/// Positive polling sibling of `show_command_eventually_not_contains`:
/// assert the `vtyctl show` output comes to contain the substring within
/// the attempt budget. Used when the value arrives asynchronously after
/// convergence — e.g. a STAMP-measured te-metric needs a full damping
/// period of probes before the sub-TLVs appear in the LSDB.
#[then(expr = "show command {string} in namespace {string} should eventually contain {string}")]
async fn show_command_eventually_contains(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 60;
    let mut found = false;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
            .await
            .expect("Failed to run show command");
        if last_output.contains(&needle) {
            found = true;
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    if !found {
        let diag = route_failure_diagnostics(&scoped).await;
        panic!(
            "show '{}' in namespace {} did not contain '{}' after {} attempts\nlast output:\n{}\n{}",
            show_cmd, scoped, needle, ATTEMPTS, last_output, diag
        );
    }
    println!(
        "✓ show '{}' in namespace {} eventually contains '{}'",
        show_cmd, scoped, needle
    );
}

/// JSON sibling of `show command … should eventually contain`: polls
/// `vtyctl show -j` until the output contains the substring. A needle
/// holding double quotes goes in single quotes: `'"interface": "eth0"'`.
#[then(
    expr = "show command {string} as JSON in namespace {string} should eventually contain {string}"
)]
async fn show_json_eventually_contains(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 60;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "vtyctl", &["show", "-j", &show_cmd])
            .await
            .expect("Failed to run show command");
        if last_output.contains(&needle) {
            println!(
                "✓ show -j '{}' in namespace {} eventually contains '{}'",
                show_cmd, scoped, needle
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "show -j '{}' in namespace {} did not contain '{}' after {} attempts\nlast output:\n{}",
        show_cmd, scoped, needle, ATTEMPTS, last_output
    );
}

/// Negative JSON sibling: `vtyctl show -j` output does not contain the
/// substring. Pair it with a positive check that the object is there,
/// or it passes on an empty answer.
#[then(expr = "show command {string} as JSON in namespace {string} should not contain {string}")]
async fn show_json_not_contains(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(&scoped, "vtyctl", &["show", "-j", &show_cmd])
        .await
        .expect("Failed to run show command");
    assert!(
        !output.contains(&needle),
        "show -j '{}' in namespace {} contains '{}':\n{}",
        show_cmd,
        scoped,
        needle,
        output
    );
    println!(
        "✓ show -j '{}' in namespace {} does not contain '{}'",
        show_cmd, scoped, needle
    );
}

/// Does this `show isis database` line hold a *pseudonode* LSP originated
/// by `host`? LSP IDs render as `<host>.<pseudo-id>-<fragment>`; the
/// pseudo-id byte is zero for a router's own LSP and non-zero for a
/// pseudonode.
///
/// Matching on the pseudo-id rather than a literal is deliberate: it is
/// derived from the circuit's ifindex, so it is whatever the host handed
/// out — 0x02 in a fresh hand-built namespace, but routinely 0xa6 under
/// the BDD harness, which has created many veths by then. A test that
/// hardcodes it passes vacuously on any run where the number moves.
fn is_pseudonode_lsp_line(line: &str, host: &str) -> bool {
    let Some(id) = line.split_whitespace().next() else {
        return false;
    };
    let Some(rest) = id.strip_prefix(host).and_then(|r| r.strip_prefix('.')) else {
        return false;
    };
    let Some((pseudo, _fragment)) = rest.split_once('-') else {
        return false;
    };
    pseudo.len() == 2 && pseudo != "00" && pseudo.chars().all(|c| c.is_ascii_hexdigit())
}

async fn pseudonode_lsp_present(scoped: &str, host: &str) -> (bool, String) {
    let out = netns::exec_in_netns(scoped, "vtyctl", &["show", "show isis database"])
        .await
        .expect("Failed to run show isis database");
    let present = out.lines().any(|l| is_pseudonode_lsp_line(l, host));
    (present, out)
}

/// Precondition sibling of the "no pseudonode" assertion below: the named
/// host must actually have originated a pseudonode LSP (i.e. it really is
/// the DIS) before a later purge assertion means anything.
#[then(expr = "namespace {string} should eventually have a pseudonode LSP from {string}")]
async fn pseudonode_lsp_eventually_present(world: &mut World, namespace: String, host: String) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 60;
    let mut last = String::new();
    for i in 0..ATTEMPTS {
        let (present, out) = pseudonode_lsp_present(&scoped, &host).await;
        last = out;
        if present {
            println!("✓ namespace {} has a pseudonode LSP from {}", scoped, host);
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "namespace {} never showed a pseudonode LSP from {} after {} attempts\nlast LSDB:\n{}",
        scoped, host, ATTEMPTS, last
    );
}

/// A router that stops being DIS must purge the pseudonode LSP it
/// originated (ISO 10589 §7.3.4.6). The purged copy lingers for
/// ZeroAgeLifetime (60s) before eviction, so the budget here has to
/// outlast that; a router that never purged keeps the LSP for MaxAge
/// (~20 min) and fails.
#[then(expr = "namespace {string} should eventually have no pseudonode LSP from {string}")]
async fn pseudonode_lsp_eventually_absent(world: &mut World, namespace: String, host: String) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 90;
    let mut last = String::new();
    for i in 0..ATTEMPTS {
        let (present, out) = pseudonode_lsp_present(&scoped, &host).await;
        last = out;
        if !present {
            println!(
                "✓ namespace {} has no pseudonode LSP from {} (purged)",
                scoped, host
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "namespace {} still holds a pseudonode LSP from {} after {} attempts \
         (it was left to age out instead of being purged)\nlast LSDB:\n{}",
        scoped, host, ATTEMPTS, last
    );
}

#[then(expr = "show command {string} in namespace {string} should not contain {string}")]
async fn show_command_not_contains(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
        .await
        .expect("Failed to run show command");
    assert!(
        !output.contains(&needle),
        "show '{}' in namespace {} unexpectedly contained '{}'\nfull output:\n{}",
        show_cmd,
        scoped,
        needle,
        output,
    );
    println!(
        "✓ show '{}' in namespace {} does not contain '{}'",
        show_cmd, scoped, needle
    );
}

/// Kernel-state sibling of `show_command_eventually_contains`: run an
/// arbitrary command (argv split on whitespace) inside a namespace and
/// poll until its stdout contains the needle, or fail after the budget.
/// Unlike `show command …` (which targets the vtyctl show surface) this
/// reaches the real `ip`/`bridge` tools — used to assert async netlink
/// effects, e.g. a port being enslaved to a bridge (`ip -o link show
/// <if>` gaining `master <bridge>`).
#[then(expr = "command {string} in namespace {string} should eventually contain {string}")]
async fn command_eventually_contains(
    world: &mut World,
    command: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let parts: Vec<&str> = command.split_whitespace().collect();
    let (cmd, args) = parts
        .split_first()
        .unwrap_or_else(|| panic!("empty command in 'command …' for {}", scoped));
    const ATTEMPTS: u32 = 30;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, cmd, args)
            .await
            .unwrap_or_else(|e| panic!("Failed to run '{}' in {}: {}", command, scoped, e));
        if last_output.contains(&needle) {
            println!(
                "✓ '{}' in namespace {} contains '{}'",
                command, scoped, needle
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "'{}' in namespace {} did not contain '{}' after {} attempts\nlast output:\n{}",
        command, scoped, needle, ATTEMPTS, last_output
    );
}

/// Negative polling sibling: run the command and poll until its stdout no
/// longer contains the needle (e.g. a port losing `master <bridge>` after
/// the bridge is deleted and the kernel releases it).
#[then(expr = "command {string} in namespace {string} should eventually not contain {string}")]
async fn command_eventually_not_contains(
    world: &mut World,
    command: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let parts: Vec<&str> = command.split_whitespace().collect();
    let (cmd, args) = parts
        .split_first()
        .unwrap_or_else(|| panic!("empty command in 'command …' for {}", scoped));
    const ATTEMPTS: u32 = 30;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, cmd, args)
            .await
            .unwrap_or_else(|e| panic!("Failed to run '{}' in {}: {}", command, scoped, e));
        if !last_output.contains(&needle) {
            println!(
                "✓ '{}' in namespace {} no longer contains '{}'",
                command, scoped, needle
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "'{}' in namespace {} still contained '{}' after {} attempts\nlast output:\n{}",
        command, scoped, needle, ATTEMPTS, last_output
    );
}

/// Immediate (non-polling) negative assertion: run the command once and
/// require its stdout does NOT contain the needle. Pair with a preceding
/// `I wait N seconds` to give any erroneous async effect time to manifest
/// before asserting absence (e.g. a binding that must stay pending must
/// NOT have enslaved the port).
#[then(expr = "command {string} in namespace {string} should not contain {string}")]
async fn command_not_contains(
    world: &mut World,
    command: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let parts: Vec<&str> = command.split_whitespace().collect();
    let (cmd, args) = parts
        .split_first()
        .unwrap_or_else(|| panic!("empty command in 'command …' for {}", scoped));
    let output = netns::exec_in_netns(&scoped, cmd, args)
        .await
        .unwrap_or_else(|e| panic!("Failed to run '{}' in {}: {}", command, scoped, e));
    assert!(
        !output.contains(&needle),
        "'{}' in namespace {} unexpectedly contained '{}'\nfull output:\n{}",
        command,
        scoped,
        needle,
        output,
    );
    println!(
        "✓ '{}' in namespace {} does not contain '{}'",
        command, scoped, needle
    );
}

/// Assert the IS-IS LSDB at the given level (`L1` or `L2`) in a namespace
/// holds at least one self-originated LSP. Reads
/// `vtyctl show -j "show isis database"`, whose JSON is
/// `{ "level_1": [...], "level_2": [...] }` with each entry carrying an
/// `originated` boolean. A level-1-2 router must originate a self-LSP into
/// BOTH databases — checking the `originated` flag in JSON is far more
/// precise than substring-matching the text table (the hostname appears
/// for every LSP, self-originated or learned).
#[then(expr = "isis database in namespace {string} has a self-originated LSP at {string}")]
async fn isis_database_self_originated(world: &mut World, namespace: String, level: String) {
    let scoped = world.ns(&namespace);
    let key = match level.as_str() {
        "L1" => "level_1",
        "L2" => "level_2",
        other => panic!("invalid IS-IS level '{}', expected 'L1' or 'L2'", other),
    };
    let output = netns::exec_in_netns(&scoped, "vtyctl", &["show", "-j", "show isis database"])
        .await
        .expect("Failed to run show isis database");
    let db: Value = serde_json::from_str(&output).unwrap_or_else(|e| {
        panic!(
            "show isis database -j in {} was not valid JSON: {}\nfull output:\n{}",
            scoped, e, output
        )
    });
    let entries = db.get(key).and_then(|v| v.as_array()).unwrap_or_else(|| {
        panic!(
            "show isis database -j in {} had no '{}' array:\n{}",
            scoped, key, output
        )
    });
    let has_self = entries
        .iter()
        .any(|e| e.get("originated").and_then(|o| o.as_bool()) == Some(true));
    assert!(
        has_self,
        "IS-IS {} database in {} has no self-originated LSP:\n{}",
        level, scoped, output
    );
    println!(
        "✓ IS-IS {} database in {} has a self-originated LSP",
        level, scoped
    );
}

/// Map an `L1`/`L2` level label to the JSON key used by
/// `show isis database -j` (`level_1` / `level_2`).
fn isis_db_level_key(level: &str) -> &'static str {
    match level {
        "L1" => "level_1",
        "L2" => "level_2",
        other => panic!("invalid IS-IS level '{}', expected 'L1' or 'L2'", other),
    }
}

/// Whether the IS-IS LSDB at `level` in `scoped` holds an LSP matching
/// `ident` in either its `lsp_id` or its `system_id` field. Match `ident`
/// against the originator's system-id (e.g. `0000.0000.0004`) for a check
/// that is robust the instant the LSP is installed; the dynamic hostname
/// in `system_id` only resolves once the peer's TLV-137 LSP has been
/// processed, which lags adjacency formation. Returns the match flag plus
/// the raw JSON so callers can quote it on failure.
async fn isis_db_level_has_lsp_from(scoped: &str, level: &str, ident: &str) -> (bool, String) {
    let key = isis_db_level_key(level);
    let output = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", "show isis database"])
        .await
        .expect("Failed to run show isis database");
    let db: Value = serde_json::from_str(&output).unwrap_or_else(|e| {
        panic!(
            "show isis database -j in {} was not valid JSON: {}\nfull output:\n{}",
            scoped, e, output
        )
    });
    let found = db
        .get(key)
        .and_then(|v| v.as_array())
        .map(|entries| {
            entries.iter().any(|e| {
                ["lsp_id", "system_id"].iter().any(|field| {
                    e.get(*field)
                        .and_then(|s| s.as_str())
                        .is_some_and(|s| s.contains(ident))
                })
            })
        })
        .unwrap_or(false);
    (found, output)
}

/// Assert the IS-IS LSDB at `level` in a namespace holds an LSP from the
/// given originator (matched by system-id or dynamic hostname). Used to
/// confirm a flooded LSP reached this router's database.
#[then(expr = "isis database in namespace {string} at {string} has LSP from {string}")]
async fn isis_database_has_lsp_from(
    world: &mut World,
    namespace: String,
    level: String,
    ident: String,
) {
    let scoped = world.ns(&namespace);
    let (found, output) = isis_db_level_has_lsp_from(&scoped, &level, &ident).await;
    assert!(
        found,
        "IS-IS {} database in {} has no LSP from '{}':\n{}",
        level, scoped, ident, output
    );
    println!(
        "✓ IS-IS {} database in {} has LSP from '{}'",
        level, scoped, ident
    );
}

/// Negative sibling: assert the IS-IS LSDB at `level` holds NO LSP from
/// the given originator. Used to confirm a purge fully evicted the peer's
/// LSP (after the ZeroAgeLifetime hold-down, not just RemainingLifetime=0).
#[then(expr = "isis database in namespace {string} at {string} does not have LSP from {string}")]
async fn isis_database_not_has_lsp_from(
    world: &mut World,
    namespace: String,
    level: String,
    ident: String,
) {
    let scoped = world.ns(&namespace);
    let (found, output) = isis_db_level_has_lsp_from(&scoped, &level, &ident).await;
    assert!(
        !found,
        "IS-IS {} database in {} still has an LSP from '{}':\n{}",
        level, scoped, ident, output
    );
    println!(
        "✓ IS-IS {} database in {} has no LSP from '{}'",
        level, scoped, ident
    );
}

/// Every IS-IS frame in a classic-format pcap byte stream, as
/// `(on-wire length, frame bytes)`. The length is what tcpdump records:
/// Ethernet header included, FCS not. Frames are picked out by hand:
/// 14-byte Ethernet header, 3-byte LLC `FE FE 03`, ISO discriminator
/// 0x83; the PDU type is then the low 5 bits of byte 21 (see
/// `isis_pdu_type`). Doing the discrimination here lets the BPF filter
/// side stay coarse (LLC bytes plus discriminator).
fn pcap_isis_frames(bytes: &[u8]) -> Vec<(usize, Vec<u8>)> {
    if bytes.len() < 24 {
        return Vec::new();
    }
    // Classic pcap magic, microsecond or nanosecond, either endianness.
    let le = match &bytes[0..4] {
        [0xd4, 0xc3, 0xb2, 0xa1] | [0x4d, 0x3c, 0xb2, 0xa1] => true,
        [0xa1, 0xb2, 0xc3, 0xd4] | [0xa1, 0xb2, 0x3c, 0x4d] => false,
        magic => panic!("not a classic pcap capture (magic {:02x?})", magic),
    };
    let read_u32 = |b: &[u8]| -> usize {
        let arr: [u8; 4] = b.try_into().unwrap();
        (if le {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }) as usize
    };
    let mut frames = Vec::new();
    let mut off = 24;
    while off + 16 <= bytes.len() {
        let incl = read_u32(&bytes[off + 8..off + 12]);
        let orig = read_u32(&bytes[off + 12..off + 16]);
        let frame_start = off + 16;
        if frame_start + incl > bytes.len() {
            break; // truncated final record from a killed tcpdump
        }
        let frame = &bytes[frame_start..frame_start + incl];
        off = frame_start + incl;
        if frame.len() < 22 || frame[14..17] != [0xFE, 0xFE, 0x03] || frame[17] != 0x83 {
            continue;
        }
        frames.push((orig, frame.to_vec()));
    }
    frames
}

/// IS-IS PDU type of a frame from `pcap_isis_frames`: 15/16/17 are the
/// L1-LAN / L2-LAN / P2P IIH, 18/20 the L1/L2 LSP, 24/25 the L1/L2 CSNP,
/// 26/27 the L1/L2 PSNP.
fn isis_pdu_type(frame: &[u8]) -> u8 {
    frame[21] & 0x1f
}

/// The IS-IS Hello frames from a classic-format pcap byte stream, as
/// `(on-wire length, Ethernet length/type field)` pairs. LSP / CSNP /
/// PSNP frames in the same capture are simply skipped, not miscounted.
///
/// The length/type field comes along because it is load-bearing for
/// interop: an LLC payload of 1500 bytes or less states its own length
/// there, while a longer one must carry the jumbo LLC EtherType 0x8870
/// instead (IEEE 802.1AC-2016/Cor 1-2018) — a raw length above 1500 is
/// read as a nonsense EtherType and dropped by peers that classify
/// ingress frames that way.
fn pcap_iih_frames(bytes: &[u8]) -> Vec<(usize, u16)> {
    pcap_isis_frames(bytes)
        .into_iter()
        .filter(|(_, frame)| matches!(isis_pdu_type(frame), 15..=17))
        .map(|(orig, frame)| (orig, u16::from_be_bytes([frame[12], frame[13]])))
        .collect()
}

/// Capture IS-IS frames *sent* on `interface` in `scoped` (`-Q out`, so
/// inbound frames from the peer never pollute the sample) and return the
/// wire lengths of the IIH frames among them. tcpdump runs under
/// `timeout`, so it ends either by reaching the frame count (exit 0) or
/// at the deadline (exit 124, which `exec_in_netns` reports as Err) —
/// both leave a parseable `-U`-flushed pcap, so the Err is deliberately
/// ignored and the assertion is made on whatever was captured. `-Z root`
/// stops Ubuntu's tcpdump from dropping privileges before it opens the
/// dump file.
///
/// The BPF filter matches the LLC + ISO discriminator bytes by offset
/// rather than using libpcap's `isis` primitive: that primitive first
/// requires the Ethernet length/type field to be 1500 or less (an 802.3
/// length), so it silently misses every IIH padded above a 1500-byte
/// MTU — whether the frame carries the jumbo LLC EtherType 0x8870 that
/// zebra-rs now sends, or the raw payload length it used to — which is
/// exactly the frames this capture exists to measure.
async fn capture_iih_frames(scoped: &str, interface: &str) -> Vec<(usize, u16)> {
    let pcap = format!("/tmp/{}_{}_iih.pcap", scoped, interface);
    let _ = netns::exec_in_netns(scoped, "rm", &["-f", &pcap]).await;
    let _ = netns::exec_in_netns(
        scoped,
        "timeout",
        &[
            "15",
            "tcpdump",
            "-c",
            "8",
            "-i",
            interface,
            "-Q",
            "out",
            "-Z",
            "root",
            "-U",
            "-w",
            &pcap,
            "ether[14:2] = 0xfefe and ether[16] = 3 and ether[17] = 0x83",
        ],
    )
    .await;
    // The dump file is root-owned; make it readable for the harness user.
    let _ = netns::exec_in_netns(scoped, "chmod", &["644", &pcap]).await;
    let bytes = fs::read(&pcap)
        .unwrap_or_else(|e| panic!("no capture file {} ({}): did tcpdump start?", pcap, e));
    pcap_iih_frames(&bytes)
}

/// The captured IIH lengths alone, for the size assertions.
async fn capture_iih_frame_lens(scoped: &str, interface: &str) -> Vec<usize> {
    capture_iih_frames(scoped, interface)
        .await
        .into_iter()
        .map(|(len, _)| len)
        .collect()
}

/// Assert the padded size of transmitted IS-IS Hellos: every captured IIH
/// frame must be `expected` bytes on the wire, minus at most 2 bytes of
/// tolerance. `expected` is interface MTU + 14: the padder fills the PDU
/// to MTU − 3, the send path prepends the 3-byte LLC header (payload =
/// exactly MTU), and the capture counts the 14-byte Ethernet header. The
/// tolerance exists because a remainder of 1–2 bytes cannot form a
/// padding TLV (2-byte header), so those land unused; the padder never
/// overshoots.
#[then(
    expr = "IS-IS hellos sent on interface {string} in namespace {string} should be {int} bytes on the wire"
)]
async fn isis_hellos_should_be_size(
    world: &mut World,
    interface: String,
    namespace: String,
    expected: u64,
) {
    let scoped = world.ns(&namespace);
    let lens = capture_iih_frame_lens(&scoped, &interface).await;
    let expected = expected as usize;
    assert!(
        lens.len() >= 2,
        "captured only {} IIH frame(s) on {} in {}; need at least 2 for a stable size assertion",
        lens.len(),
        interface,
        scoped
    );
    assert!(
        lens.iter()
            .all(|&l| l <= expected && l >= expected.saturating_sub(2)),
        "IIH frames on {} in {} measured {:?} bytes on the wire, expected {} (−2 tolerated)",
        interface,
        scoped,
        lens,
        expected
    );
    println!(
        "✓ {} IIH frames on {} in {} all {} bytes on the wire (expected {})",
        lens.len(),
        interface,
        scoped,
        lens[0],
        expected
    );
}

/// Negative sibling for the padding-disabled case: every captured IIH must
/// be strictly smaller than `bound` bytes on the wire.
#[then(
    expr = "IS-IS hellos sent on interface {string} in namespace {string} should be smaller than {int} bytes on the wire"
)]
async fn isis_hellos_should_be_smaller(
    world: &mut World,
    interface: String,
    namespace: String,
    bound: u64,
) {
    let scoped = world.ns(&namespace);
    let lens = capture_iih_frame_lens(&scoped, &interface).await;
    let bound = bound as usize;
    assert!(
        lens.len() >= 2,
        "captured only {} IIH frame(s) on {} in {}; need at least 2 for a stable size assertion",
        lens.len(),
        interface,
        scoped
    );
    assert!(
        lens.iter().all(|&l| l < bound),
        "IIH frames on {} in {} measured {:?} bytes on the wire, expected all under {}",
        interface,
        scoped,
        lens,
        bound
    );
    println!(
        "✓ {} IIH frames on {} in {} all under {} bytes on the wire",
        lens.len(),
        interface,
        scoped,
        bound
    );
}

/// Assert every transmitted IIH is marked with the jumbo LLC EtherType
/// 0x8870 — required once the LLC payload passes 1500 bytes, because the
/// 802.3 length field cannot express the length and a receiver reads any
/// value from 1536 up as an EtherType. Sending the raw length there (the
/// pre-fix behaviour, still FRR's) stamps the frame with a nonsense
/// EtherType that peers classifying ingress by EtherType drop, which
/// looks exactly like an MTU black hole: pings pass, adjacency stuck.
#[then(
    expr = "IS-IS hellos sent on interface {string} in namespace {string} should carry the jumbo LLC ethertype"
)]
async fn isis_hellos_should_carry_jumbo_llc(
    world: &mut World,
    interface: String,
    namespace: String,
) {
    let scoped = world.ns(&namespace);
    let frames = capture_iih_frames(&scoped, &interface).await;
    assert!(
        frames.len() >= 2,
        "captured only {} IIH frame(s) on {} in {}; need at least 2 for a stable assertion",
        frames.len(),
        interface,
        scoped
    );
    assert!(
        frames.iter().all(|&(_, ethertype)| ethertype == 0x8870),
        "IIH frames on {} in {} carried length/type fields {:04x?}, expected 0x8870 (jumbo LLC)",
        interface,
        scoped,
        frames.iter().map(|&(_, t)| t).collect::<Vec<_>>()
    );
    println!(
        "✓ {} IIH frames on {} in {} all carry the jumbo LLC ethertype 0x8870",
        frames.len(),
        interface,
        scoped
    );
}

/// The sub-1500 sibling: a frame whose LLC payload still fits the 802.3
/// length field must state that length there, not the jumbo EtherType.
/// This is the plain form every IS-IS implementation emits on a
/// standard-MTU link, and implementations are entitled to reject 0x8870
/// on a frame of 1500 bytes or less.
#[then(
    expr = "IS-IS hellos sent on interface {string} in namespace {string} should carry the 802.3 length {int}"
)]
async fn isis_hellos_should_carry_802_3_length(
    world: &mut World,
    interface: String,
    namespace: String,
    expected: u64,
) {
    let scoped = world.ns(&namespace);
    let frames = capture_iih_frames(&scoped, &interface).await;
    let expected = expected as u16;
    assert!(
        frames.len() >= 2,
        "captured only {} IIH frame(s) on {} in {}; need at least 2 for a stable assertion",
        frames.len(),
        interface,
        scoped
    );
    // Same −2 tolerance as the size assertion: a 1–2-byte remainder
    // cannot form a padding TLV, so the payload may land just short.
    assert!(
        frames
            .iter()
            .all(|&(_, t)| t <= expected && t >= expected.saturating_sub(2)),
        "IIH frames on {} in {} carried length/type fields {:?}, expected the 802.3 length {} (−2 tolerated)",
        interface,
        scoped,
        frames.iter().map(|&(_, t)| t).collect::<Vec<_>>(),
        expected
    );
    println!(
        "✓ {} IIH frames on {} in {} carry the 802.3 length {} (expected {})",
        frames.len(),
        interface,
        scoped,
        frames[0].1,
        expected
    );
}

/// Where the background capture of IS-IS frames sent on `interface` lands.
fn isis_out_capture_path(scoped: &str, interface: &str) -> String {
    format!("/tmp/{}_{}_isis_out.pcap", scoped, interface)
}

/// Start capturing, in the background, every IS-IS frame *sent* on
/// `interface` in `namespace`, for a later
/// `... should all be addressed to AllISs` step to read. Unlike the
/// synchronous IIH capture this has to be running before the adjacency
/// forms: the LSP exchange and its PSNP acknowledgements happen once, at
/// adjacency Up, and only periodic CSNPs follow. tcpdump is bounded by
/// `timeout` because namespace deletion does not kill it; `-U` flushes
/// per packet so the file is readable while it still runs.
#[when(expr = "I start capturing IS-IS frames sent on interface {string} in namespace {string}")]
async fn start_isis_out_capture(world: &mut World, interface: String, namespace: String) {
    let scoped = world.ns(&namespace);
    let pcap = isis_out_capture_path(&scoped, &interface);
    let _ = netns::exec_in_netns(&scoped, "rm", &["-f", &pcap]).await;
    let _child = netns::spawn_in_netns(
        &scoped,
        "timeout",
        &[
            "60",
            "tcpdump",
            "-i",
            &interface,
            "-Q",
            "out",
            "-Z",
            "root",
            "-U",
            "-w",
            &pcap,
            "ether[14:2] = 0xfefe and ether[16] = 3 and ether[17] = 0x83",
        ],
    )
    .await
    .unwrap_or_else(|e| {
        panic!(
            "Failed to start tcpdump on {} in {}: {}",
            interface, scoped, e
        )
    });
    // Let tcpdump open the socket before the steps that make traffic.
    tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    println!(
        "✓ Capturing IS-IS frames sent on {} in {}",
        interface, scoped
    );
}

/// Assert that the LSPs, CSNPs and PSNPs captured by
/// `I start capturing IS-IS frames sent on interface ...` were all sent
/// to AllISs (09:00:2b:00:00:05), which is what a point-to-point circuit
/// uses for every PDU (RFC 5309). Unicasting them to the neighbour's MAC
/// works against a Linux peer but not against a hardware NOS that traps
/// IS-IS to its CPU by group DMAC: there the adjacency comes Up on the
/// multicast Hellos while every LSP and SNP is dropped. Waits (up to
/// 30 s) until each of the three PDU kinds has been captured, so a
/// missing send path fails here rather than passing vacuously.
#[then(
    expr = "IS-IS LSPs, CSNPs and PSNPs sent on interface {string} in namespace {string} should all be addressed to AllISs"
)]
async fn isis_lsp_snp_should_go_to_allis(world: &mut World, interface: String, namespace: String) {
    const ALL_ISS: [u8; 6] = [0x09, 0x00, 0x2b, 0x00, 0x00, 0x05];
    let scoped = world.ns(&namespace);
    let pcap = isis_out_capture_path(&scoped, &interface);
    let mut frames = Vec::new();
    for _ in 0..30 {
        // The dump file is root-owned; make it readable for the harness user.
        let _ = netns::exec_in_netns(&scoped, "chmod", &["644", &pcap]).await;
        let bytes = fs::read(&pcap).unwrap_or_else(|e| {
            panic!("no capture file {} ({}): was the capture started?", pcap, e)
        });
        frames = pcap_isis_frames(&bytes)
            .into_iter()
            .map(|(_, frame)| (isis_pdu_type(&frame), frame))
            .filter(|(pdu_type, _)| *pdu_type >= 18)
            .collect::<Vec<_>>();
        let seen = |types: &[u8]| frames.iter().any(|(t, _)| types.contains(t));
        if seen(&[18, 20]) && seen(&[24, 25]) && seen(&[26, 27]) {
            break;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    }
    let summary = frames
        .iter()
        .map(|(t, frame)| format!("type {} -> {:02x?}", t, &frame[0..6]))
        .collect::<Vec<_>>();
    for (kind, types) in [("LSP", [18, 20]), ("CSNP", [24, 25]), ("PSNP", [26, 27])] {
        assert!(
            frames.iter().any(|(t, _)| types.contains(t)),
            "no {} captured leaving {} in {}; captured: {:?}",
            kind,
            interface,
            scoped,
            summary
        );
    }
    assert!(
        frames.iter().all(|(_, frame)| frame[0..6] == ALL_ISS),
        "IS-IS PDUs leaving {} in {} were not all addressed to AllISs 09:00:2b:00:00:05: {:?}",
        interface,
        scoped,
        summary
    );
    println!(
        "✓ {} LSP/CSNP/PSNP frames leaving {} in {} all addressed to AllISs",
        frames.len(),
        interface,
        scoped
    );
}

/// Assert that the capture started by
/// `I start capturing IS-IS frames sent on interface ...` holds no IS-IS
/// frame: nothing was sent on `interface` since it began. For an
/// interface IS-IS does not run on — never enabled, or taken off — where
/// a Hello, an LSP and a sequence-numbers PDU are each a fault.
///
/// The capture has to have started. tcpdump writes the 24-octet file
/// header as soon as it opens the dump file (`-U`), so a file that is
/// missing or shorter fails the step: a tcpdump that never ran must not
/// read as silence.
#[then(expr = "no IS-IS frame should have been sent on interface {string} in namespace {string}")]
async fn isis_no_frame_sent(world: &mut World, interface: String, namespace: String) {
    let scoped = world.ns(&namespace);
    let pcap = isis_out_capture_path(&scoped, &interface);
    // The dump file is root-owned; make it readable for the harness user.
    let _ = netns::exec_in_netns(&scoped, "chmod", &["644", &pcap]).await;
    let bytes = fs::read(&pcap)
        .unwrap_or_else(|e| panic!("no capture file {} ({}): was the capture started?", pcap, e));
    assert!(
        bytes.len() >= 24,
        "capture file {} has no pcap header ({} octets): tcpdump did not start",
        pcap,
        bytes.len()
    );
    let frames = pcap_isis_frames(&bytes);
    let summary = frames
        .iter()
        .map(|(_, frame)| format!("type {} -> {:02x?}", isis_pdu_type(frame), &frame[0..6]))
        .collect::<Vec<_>>();
    assert!(
        frames.is_empty(),
        "{} IS-IS frame(s) were sent on {} in {}: {:?}",
        frames.len(),
        interface,
        scoped,
        summary
    );
    println!("✓ No IS-IS frame sent on {} in {}", interface, scoped);
}

/// Assert that the capture started by
/// `I start capturing IS-IS frames sent on interface ...` comes to hold
/// the purge of `lsp_id` (written `0000.0000.0099.00-00`): an LSP of
/// either level with that ID and a Remaining Lifetime of zero. Waits up
/// to 30 s for it.
///
/// The lifetime is read off the wire because a database cannot show it:
/// a router that is sent the purge with seconds of lifetime left stores
/// an LSP, with the same sequence number, the same TLVs and a hold time
/// that counts down from the same minute. A failure lists every version
/// of the LSP that did leave, with the lifetime it left with.
#[then(
    expr = "the LSP {string} should be sent on interface {string} in namespace {string} with no remaining lifetime"
)]
async fn isis_lsp_sent_with_no_lifetime(
    world: &mut World,
    lsp_id: String,
    interface: String,
    namespace: String,
) {
    // In a frame: 14 octets of Ethernet header and 3 of LLC, then the
    // PDU, which has its Remaining Lifetime at 10, its LSP ID at 12 and
    // its sequence number at 20.
    const PDU: usize = 17;
    let digits: String = lsp_id.chars().filter(char::is_ascii_hexdigit).collect();
    let wanted: Vec<u8> = (0..digits.len() / 2)
        .map(|i| u8::from_str_radix(&digits[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    assert!(
        wanted.len() == 8 && digits.len() == 16,
        "'{}' is not an LSP ID: eight octets, as in 0000.0000.0099.00-00",
        lsp_id
    );
    let scoped = world.ns(&namespace);
    let pcap = isis_out_capture_path(&scoped, &interface);
    let mut sent: Vec<(u32, u16)> = Vec::new();
    for _ in 0..30 {
        // The dump file is root-owned; make it readable for the harness user.
        let _ = netns::exec_in_netns(&scoped, "chmod", &["644", &pcap]).await;
        let bytes = fs::read(&pcap).unwrap_or_else(|e| {
            panic!("no capture file {} ({}): was the capture started?", pcap, e)
        });
        sent = pcap_isis_frames(&bytes)
            .into_iter()
            .map(|(_, frame)| frame)
            .filter(|frame| {
                matches!(isis_pdu_type(frame), 18 | 20)
                    && frame.len() >= PDU + 24
                    && frame[PDU + 12..PDU + 20] == wanted[..]
            })
            .map(|frame| {
                (
                    u32::from_be_bytes(frame[PDU + 20..PDU + 24].try_into().unwrap()),
                    u16::from_be_bytes(frame[PDU + 10..PDU + 12].try_into().unwrap()),
                )
            })
            .collect();
        if sent.iter().any(|(_, lifetime)| *lifetime == 0) {
            println!(
                "✓ The purge of {} left {} in {}; (sequence number, remaining lifetime) of what was sent: {:?}",
                lsp_id, interface, scoped, sent
            );
            return;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    }
    panic!(
        "no LSP {} with a Remaining Lifetime of zero left {} in {} within 30 seconds; \
         (sequence number, remaining lifetime) of what was sent: {:?}",
        lsp_id, interface, scoped, sent
    );
}

/// Model a peer that only accepts IS-IS frames sent to a group MAC — how
/// a hardware NOS behaves when its IS-IS CPU trap matches the AllISs /
/// AllL1ISs / AllL2ISs DMACs and a unicast IS-IS frame, not being IP,
/// dies in the forwarding plane. An nftables rule drops every IS-IS
/// frame (LLC `FE FE 03` + discriminator 0x83) whose destination MAC has
/// the group bit clear.
///
/// The drop sits on the SENDER's egress, not the receiver's ingress,
/// because zebra-rs's IS-IS socket is bound to ETH_P_ALL: Linux hands a
/// received frame to ETH_P_ALL packet sockets before the tc and netdev
/// ingress hooks run, so an ingress drop would never hide it. On egress,
/// an AF_PACKET send goes through `dev_queue_xmit`, which runs the netdev
/// egress hook before the frame reaches the wire.
#[when(expr = "I drop unicast IS-IS frames leaving interface {string} in namespace {string}")]
async fn drop_unicast_isis_egress(world: &mut World, interface: String, namespace: String) {
    let scoped = world.ns(&namespace);
    let commands: [&[&str]; 3] = [
        &["add", "table", "netdev", "isis_trap"],
        &[
            "add",
            "chain",
            "netdev",
            "isis_trap",
            "unicast",
            "{",
            "type",
            "filter",
            "hook",
            "egress",
            "device",
            &interface,
            "priority",
            "0",
            ";",
            "}",
        ],
        &[
            "add",
            "rule",
            "netdev",
            "isis_trap",
            "unicast",
            "@ll,0,8",
            "&",
            "0x01",
            "==",
            "0x00",
            "@ll,112,32",
            "0xfefe0383",
            "counter",
            "drop",
        ],
    ];
    for args in commands {
        netns::exec_in_netns(&scoped, "nft", args)
            .await
            .unwrap_or_else(|e| panic!("nft {:?} failed in {}: {}", args, scoped, e));
    }
    println!(
        "✓ Unicast IS-IS frames leaving {} in {} are dropped",
        interface, scoped
    );
}

/// Install (or replace) the STAMP probe drop in `scoped`: an nftables
/// input rule on UDP 862 — the Session-Reflector port, so it catches the
/// *peer's* probes to this node and nothing else (this node's own replies
/// come back to an ephemeral port). `every` = N drops exactly every Nth
/// probe with `numgen inc mod N`, which is deterministic where netem's
/// random loss would make a percentage assertion flaky; `None` drops
/// them all. Measured-loss design §7.
async fn stamp_probe_drop(scoped: &str, every: Option<u32>) {
    stamp_drop(scoped, "dport", every).await;
}

/// The rule behind [`stamp_probe_drop`], on UDP port 862 as `port`:
/// `dport` catches the peer's probes arriving here, `sport` the peer's
/// replies to this node's own probes — loss on this node's return path
/// alone (measured-loss design D3).
async fn stamp_drop(scoped: &str, port: &str, every: Option<u32>) {
    let _ = netns::exec_in_netns(scoped, "nft", &["delete", "table", "inet", "stamp_loss"]).await;
    let chain: &[&str] = &[
        "add",
        "chain",
        "inet",
        "stamp_loss",
        "input",
        "{",
        "type",
        "filter",
        "hook",
        "input",
        "priority",
        "0",
        ";",
        "}",
    ];
    let modulus = every.map(|n| n.to_string());
    let mut rule: Vec<&str> = vec![
        "add",
        "rule",
        "inet",
        "stamp_loss",
        "input",
        "udp",
        port,
        "862",
    ];
    if let Some(m) = &modulus {
        rule.extend(["numgen", "inc", "mod", m.as_str(), "==", "0"]);
    }
    rule.extend(["counter", "drop"]);
    for args in [&["add", "table", "inet", "stamp_loss"][..], chain, &rule] {
        netns::exec_in_netns(scoped, "nft", args)
            .await
            .unwrap_or_else(|e| panic!("nft {:?} failed in {}: {}", args, scoped, e));
    }
}

#[when(expr = "I drop every {int}th STAMP probe arriving in namespace {string}")]
async fn drop_every_nth_stamp_probe(world: &mut World, every: u32, namespace: String) {
    assert!(
        every >= 2,
        "use \"I drop all STAMP probes\" to drop every probe"
    );
    let scoped = world.ns(&namespace);
    stamp_probe_drop(&scoped, Some(every)).await;
    println!(
        "✓ Every {}th STAMP probe arriving in {} is dropped",
        every, scoped
    );
}

/// Loss on the return path alone: every Nth reply from the peer's
/// reflector to this node's probes is dropped on arrival here. Replaces
/// any STAMP drop already installed in this namespace.
#[when(expr = "I drop every {int}th STAMP reply arriving in namespace {string}")]
async fn drop_every_nth_stamp_reply(world: &mut World, every: u32, namespace: String) {
    assert!(every >= 2, "dropping every reply is silence, not loss");
    let scoped = world.ns(&namespace);
    stamp_drop(&scoped, "sport", Some(every)).await;
    println!(
        "✓ Every {}th STAMP reply arriving in {} is dropped",
        every, scoped
    );
}

#[when(expr = "I drop all STAMP probes arriving in namespace {string}")]
async fn drop_all_stamp_probes(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    stamp_probe_drop(&scoped, None).await;
    println!("✓ All STAMP probes arriving in {} are dropped", scoped);
}

#[when(expr = "I stop dropping STAMP probes in namespace {string}")]
async fn stop_dropping_stamp_probes(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(&scoped, "nft", &["delete", "table", "inet", "stamp_loss"])
        .await
        .unwrap_or_else(|e| panic!("nft delete table failed in {}: {}", scoped, e));
    println!(
        "✓ STAMP probes arriving in {} are no longer dropped",
        scoped
    );
}

/// `show command … should contain …` with an explicit deadline. The
/// generic "eventually" steps poll a fixed 60 times; this one is for a
/// scenario whose point *is* the deadline — something must happen within
/// N seconds, not merely at some point.
#[then(
    expr = "show command {string} in namespace {string} should contain {string} within {int} seconds"
)]
async fn show_command_contains_within(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
    seconds: u64,
) {
    let scoped = world.ns(&namespace);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let last = loop {
        let out = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
            .await
            .expect("Failed to run show command");
        if out.contains(&needle) {
            println!(
                "✓ '{}' in {} contains '{}' within {}s",
                show_cmd, scoped, needle, seconds
            );
            return;
        }
        if std::time::Instant::now() >= deadline {
            break out;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    };
    panic!(
        "'{}' in {} did not contain '{}' within {} seconds\nlast output:\n{}",
        show_cmd, scoped, needle, seconds, last
    );
}

/// The negative twin of the step above, with its own deadline: the
/// needle must be gone within N seconds. For state that takes longer
/// than the ~60 s `should eventually not contain` polls for — a loss
/// A bit clearing only after a whole loss interval of recovery.
#[then(
    expr = "show command {string} in namespace {string} should not contain {string} within {int} seconds"
)]
async fn show_command_not_contains_within(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    needle: String,
    seconds: u64,
) {
    let scoped = world.ns(&namespace);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let last = loop {
        let out = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
            .await
            .expect("Failed to run show command");
        if !out.contains(&needle) {
            println!(
                "✓ '{}' in {} no longer contains '{}' within {}s",
                show_cmd, scoped, needle, seconds
            );
            return;
        }
        if std::time::Instant::now() >= deadline {
            break out;
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
    };
    panic!(
        "'{}' in {} still contained '{}' after {} seconds\nlast output:\n{}",
        show_cmd, scoped, needle, seconds, last
    );
}

/// Every `Unidirectional Link Loss: <pct>` value in a show output — the
/// IS-IS (`9.999999%`) and OSPF (`9.999999 %`) renderings alike.
fn link_loss_values(output: &str) -> Vec<f64> {
    const LABEL: &str = "Unidirectional Link Loss: ";
    output
        .match_indices(LABEL)
        .filter_map(|(i, _)| {
            let rest = &output[i + LABEL.len()..];
            let end = rest
                .find(|c: char| !(c.is_ascii_digit() || c == '.'))
                .unwrap_or(rest.len());
            rest[..end].parse().ok()
        })
        .collect()
}

/// Measured loss is a ratio of probe counts, so the exact advertised
/// value moves with where 30 s bucket boundaries fall. Assert a range
/// instead of a string: at least one advertised link loss must fall in
/// `[low, high]`.
#[then(
    expr = "show command {string} in namespace {string} should eventually show link loss between {float} and {float} percent"
)]
async fn show_link_loss_between(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    low: f64,
    high: f64,
) {
    let scoped = world.ns(&namespace);
    let mut last = String::new();
    for i in 0..60 {
        last = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
            .await
            .expect("Failed to run show command");
        if link_loss_values(&last)
            .iter()
            .any(|v| (low..=high).contains(v))
        {
            println!(
                "✓ '{}' in {} shows link loss in [{}, {}]",
                show_cmd, scoped, low, high
            );
            return;
        }
        if i < 59 {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "'{}' in {} never showed link loss in [{}, {}]; values {:?}\nlast output:\n{}",
        show_cmd,
        scoped,
        low,
        high,
        link_loss_values(&last),
        last
    );
}

/// Negative sibling: eventually *no* advertised link loss falls in
/// `[low, high]` — for a withdrawal, or a value that must not appear.
#[then(
    expr = "show command {string} in namespace {string} should eventually show no link loss between {float} and {float} percent"
)]
async fn show_no_link_loss_between(
    world: &mut World,
    show_cmd: String,
    namespace: String,
    low: f64,
    high: f64,
) {
    let scoped = world.ns(&namespace);
    let mut last = String::new();
    for i in 0..60 {
        last = netns::exec_in_netns(&scoped, "vtyctl", &["show", &show_cmd])
            .await
            .expect("Failed to run show command");
        if !link_loss_values(&last)
            .iter()
            .any(|v| (low..=high).contains(v))
        {
            println!(
                "✓ '{}' in {} shows no link loss in [{}, {}]",
                show_cmd, scoped, low, high
            );
            return;
        }
        if i < 59 {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "'{}' in {} still showed link loss in [{}, {}]; values {:?}\nlast output:\n{}",
        show_cmd,
        scoped,
        low,
        high,
        link_loss_values(&last),
        last
    );
}

/// Whether an IS-IS adjacency at `level` (1/2) on `interface` in `scoped`
/// has reached the Up state. Reads `show isis neighbor -j`, a flat array of
/// `{system_id, interface, level, state, ...}`. Matching by (interface,
/// level) rather than by the peer's hostname is robust: it does not depend
/// on the dynamic hostname having propagated, and pins the assertion to the
/// specific circuit under test. Returns the flag plus raw JSON for failures.
async fn isis_neighbor_up(scoped: &str, level: u64, interface: &str) -> (bool, String) {
    let output = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", "show isis neighbor"])
        .await
        .expect("Failed to run show isis neighbor");
    let nbrs: Value = serde_json::from_str(&output).unwrap_or_else(|e| {
        panic!(
            "show isis neighbor -j in {} was not valid JSON: {}\nfull output:\n{}",
            scoped, e, output
        )
    });
    let up = nbrs
        .as_array()
        .map(|arr| {
            arr.iter().any(|n| {
                n.get("level").and_then(|l| l.as_u64()) == Some(level)
                    && n.get("interface").and_then(|i| i.as_str()) == Some(interface)
                    && n.get("state").and_then(|s| s.as_str()) == Some("Up")
            })
        })
        .unwrap_or(false);
    (up, output)
}

/// Assert an IS-IS adjacency at the given level on the given interface is
/// Up — e.g. the area-independent Level-2 backbone adjacency.
///
/// Polls for up to 60 seconds (the suite's standard convergence budget): after
/// BFD recovers the hold-down pin is cleared immediately, but the adjacency
/// only promotes Init→Up on the next inbound IIH (default 3 s interval), so a
/// single-shot check races that window.
#[then(
    expr = "isis neighbor in namespace {string} at level {int} on interface {string} should be up"
)]
async fn isis_neighbor_should_be_up(
    world: &mut World,
    namespace: String,
    level: u64,
    interface: String,
) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 60;
    let mut up = false;
    let mut output = String::new();
    for i in 0..ATTEMPTS {
        let (u, o) = isis_neighbor_up(&scoped, level, &interface).await;
        up = u;
        output = o;
        if up {
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    assert!(
        up,
        "no Up L{} IS-IS adjacency on {} in {}:\n{}",
        level, interface, scoped, output
    );
    println!(
        "✓ L{} IS-IS adjacency on {} in {} is Up",
        level, interface, scoped
    );
}

/// Negative sibling: assert NO Up adjacency at the given level on the given
/// interface. Used to verify a Level-1 adjacency across an area boundary is
/// (correctly) refused — the L1 common-area gate of ISO 10589 §8.4.3.
///
/// Polls for up to 10 seconds: the BFD-down event propagates asynchronously
/// from the BFD task to IS-IS, so an immediate check races the teardown.
#[then(
    expr = "isis neighbor in namespace {string} at level {int} on interface {string} should not be up"
)]
async fn isis_neighbor_should_not_be_up(
    world: &mut World,
    namespace: String,
    level: u64,
    interface: String,
) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 10;
    let mut up = true;
    let mut output = String::new();
    for i in 0..ATTEMPTS {
        let (u, o) = isis_neighbor_up(&scoped, level, &interface).await;
        up = u;
        output = o;
        if !up {
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    assert!(
        !up,
        "unexpected Up L{} IS-IS adjacency on {} in {}:\n{}",
        level, interface, scoped, output
    );
    println!(
        "✓ no Up L{} IS-IS adjacency on {} in {} (as expected)",
        level, interface, scoped
    );
}

/// Whether a single-hop BFD session on `interface` in `scoped` has reached the
/// Up state. Reads `show bfd peers -j`, a flat array of session objects
/// carrying `{interface, local_state, peer, local, ...}`. Matching by
/// `interface` rather than the peer address keeps the assertion stable for
/// IPv6 link-local sessions, whose `fe80::` addresses are EUI-derived and not
/// known to the test. Returns the flag plus the raw JSON for failure output.
async fn bfd_session_up(scoped: &str, interface: &str) -> (bool, String) {
    let output = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", "show bfd peers"])
        .await
        .expect("Failed to run show bfd peers");
    let peers: Value = serde_json::from_str(&output).unwrap_or_else(|e| {
        panic!(
            "show bfd peers -j in {} was not valid JSON: {}\nfull output:\n{}",
            scoped, e, output
        )
    });
    let up = peers
        .as_array()
        .map(|arr| {
            arr.iter().any(|p| {
                p.get("interface").and_then(|i| i.as_str()) == Some(interface)
                    && p.get("local_state").and_then(|s| s.as_str()) == Some("Up")
            })
        })
        .unwrap_or(false);
    (up, output)
}

/// Assert a single-hop BFD session on the given interface reaches Up. Polls
/// for up to 60 seconds (the suite's standard convergence budget) so the step
/// tolerates the session's negotiation / detection latency without the
/// feature needing a hard-coded long wait.
#[then(expr = "bfd session in namespace {string} on interface {string} should be up")]
async fn bfd_session_should_be_up(world: &mut World, namespace: String, interface: String) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 60;
    let mut up = false;
    let mut output = String::new();
    for i in 0..ATTEMPTS {
        let (u, o) = bfd_session_up(&scoped, &interface).await;
        up = u;
        output = o;
        if up {
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    assert!(
        up,
        "no Up BFD session on {} in {}:\n{}",
        interface, scoped, output
    );
    println!("✓ BFD session on {} in {} is Up", interface, scoped);
}

/// Negative sibling: assert the BFD session on the interface is NOT Up — it has
/// either gone Down or been torn down entirely (when IS-IS unsubscribes on
/// adjacency teardown the session disappears from `show bfd peers`). Both
/// satisfy "not Up". Polls until the session leaves Up so the step is robust
/// against detection timing.
#[then(expr = "bfd session in namespace {string} on interface {string} should be down")]
async fn bfd_session_should_be_down(world: &mut World, namespace: String, interface: String) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 60;
    let mut up = true;
    let mut output = String::new();
    for i in 0..ATTEMPTS {
        let (u, o) = bfd_session_up(&scoped, &interface).await;
        up = u;
        output = o;
        if !up {
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    assert!(
        !up,
        "BFD session on {} in {} is still Up (expected Down):\n{}",
        interface, scoped, output
    );
    println!(
        "✓ BFD session on {} in {} is not Up (as expected)",
        interface, scoped
    );
}

/// Assert the Echo role active on a BFD session, as reported by
/// `show bfd peers -j`. `role` is one of `transmit` (we originate Echo),
/// `receive` (we reflect a peer's Echo), `both`, or `off`. The JSON exposes
/// per-session `echo_transmit_active` / `echo_receive_active` booleans
/// (absent ⇒ false), so this stays red until the IPv6 Echo dataplane is wired.
/// Polls because Echo activates only once the session is Up and the reflector
/// child is confirmed running.
#[then(expr = "bfd session in namespace {string} on interface {string} should have echo {word}")]
async fn bfd_session_should_have_echo(
    world: &mut World,
    namespace: String,
    interface: String,
    role: String,
) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 60;
    let mut ok = false;
    let mut output = String::new();
    for i in 0..ATTEMPTS {
        output = netns::exec_in_netns(&scoped, "vtyctl", &["show", "-j", "show bfd peers"])
            .await
            .expect("Failed to run show bfd peers");
        let peers: Value = serde_json::from_str(&output).unwrap_or_else(|e| {
            panic!(
                "show bfd peers -j in {} was not valid JSON: {}\nfull output:\n{}",
                scoped, e, output
            )
        });
        ok = peers
            .as_array()
            .map(|arr| {
                arr.iter().any(|p| {
                    if p.get("interface").and_then(|i| i.as_str()) != Some(interface.as_str()) {
                        return false;
                    }
                    let tx = p
                        .get("echo_transmit_active")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    let rx = p
                        .get("echo_receive_active")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    match role.as_str() {
                        "transmit" => tx && !rx,
                        "receive" => rx && !tx,
                        "both" => tx && rx,
                        "off" => !tx && !rx,
                        other => panic!(
                            "invalid echo role '{}', expected transmit|receive|both|off",
                            other
                        ),
                    }
                })
            })
            .unwrap_or(false);
        if ok {
            break;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    assert!(
        ok,
        "BFD session on {} in {} did not have echo '{}':\n{}",
        interface, scoped, role, output
    );
    println!(
        "✓ BFD session on {} in {} has echo '{}'",
        interface, scoped, role
    );
}

/// Drop inbound single-hop BFD control packets (UDP/3784) inside a namespace.
/// The interface stays up and IS-IS hellos (L2 ISO PDUs, not IP/UDP) keep
/// flowing, so the peer's BFD session times out while the adjacency would
/// otherwise stay up — isolating BFD as the cause of the teardown (vs. carrier
/// loss or the much slower IS-IS hold timer). RFC 5882 hold-down then keeps the
/// adjacency down until the drop is removed. Per-netns iptables rules vanish
/// when the namespace is deleted, so no explicit cleanup step is needed.
///
/// The rule is installed for both address families (iptables for IPv4, ip6tables
/// for IPv6) so the same step serves the IPv4 and IPv6 BFD features — a single-hop
/// session runs over whichever family carries the link, and a rule in the family
/// that isn't in use is simply inert.
///
/// Fallback trigger (no new IS-IS state required) if [ip6]tables is unavailable:
/// `tc qdisc add dev <peer-if> root netem loss 100%` on the peer's egress.
#[when(expr = "I drop bfd control packets in namespace {string}")]
async fn drop_bfd_control_packets(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    for tool in ["iptables", "ip6tables"] {
        netns::exec_in_netns(
            &scoped,
            tool,
            &["-I", "INPUT", "-p", "udp", "--dport", "3784", "-j", "DROP"],
        )
        .await
        .unwrap_or_else(|e| panic!("Failed to install {} BFD drop rule: {}", tool, e));
    }
    println!(
        "✓ Dropping inbound BFD control packets (UDP/3784) in {}",
        scoped
    );
}

/// Make a namespace deliver inbound TCP destined to addresses it does not
/// own: mark all inbound TCP in mangle PREROUTING, send marked packets to
/// routing table 100, and give that table a single `local default dev lo`
/// route — the TPROXY-style policy-routing recipe from FRR's
/// bgp_tcp_ip_transparent topotest. With this in place, the only thing
/// still standing between a `neighbor X update-source <foreign-addr>` BGP
/// session and Established is IP_TRANSPARENT on the socket (the kernel's
/// bind / source-address checks) — which is exactly what `ip-transparent`
/// must provide, so the feature is isolated as the discriminating knob.
/// Per-netns iptables rules, ip rules and routing tables vanish with the
/// namespace, so no cleanup step is needed.
#[given(expr = "I enable transparent return-path routing in namespace {string}")]
#[when(expr = "I enable transparent return-path routing in namespace {string}")]
async fn enable_transparent_return_path(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(
        &scoped,
        "iptables",
        &[
            "-t",
            "mangle",
            "-A",
            "PREROUTING",
            "-p",
            "tcp",
            "-j",
            "MARK",
            "--set-mark",
            "0x100",
        ],
    )
    .await
    .unwrap_or_else(|e| panic!("Failed to install transparent mangle MARK rule: {}", e));
    netns::exec_in_netns(
        &scoped,
        "ip",
        &["rule", "add", "fwmark", "0x100", "lookup", "100"],
    )
    .await
    .unwrap_or_else(|e| panic!("Failed to add fwmark ip rule: {}", e));
    netns::exec_in_netns(
        &scoped,
        "ip",
        &[
            "route", "add", "local", "default", "dev", "lo", "table", "100",
        ],
    )
    .await
    .unwrap_or_else(|e| panic!("Failed to add local default route in table 100: {}", e));
    println!("✓ Transparent return-path routing enabled in {}", scoped);
}

/// Remove the BFD-control drop rules installed by the step above (both address
/// families), letting the session re-establish and IS-IS lift the hold-down.
#[when(expr = "I restore bfd control packets in namespace {string}")]
async fn restore_bfd_control_packets(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    for tool in ["iptables", "ip6tables"] {
        netns::exec_in_netns(
            &scoped,
            tool,
            &["-D", "INPUT", "-p", "udp", "--dport", "3784", "-j", "DROP"],
        )
        .await
        .unwrap_or_else(|e| panic!("Failed to remove {} BFD drop rule: {}", tool, e));
    }
    println!("✓ Restored BFD control packets (UDP/3784) in {}", scoped);
}

/// Parse the OSPF `show ospf neighbor` up-time string (the
/// `format_uptime` output: "0m08s", "1h02m03s", "1d02h03m") into whole
/// seconds. Any hours/days component is far past the thresholds this
/// test uses, so the coarse conversion is sufficient.
fn parse_ospf_uptime(s: &str) -> Option<u64> {
    let mut secs = 0u64;
    let mut num = String::new();
    for ch in s.chars() {
        if ch.is_ascii_digit() {
            num.push(ch);
        } else {
            let v: u64 = num.parse().ok()?;
            num.clear();
            secs += match ch {
                'd' => v * 86400,
                'h' => v * 3600,
                'm' => v * 60,
                's' => v,
                _ => return None,
            };
        }
    }
    Some(secs)
}

/// Assert an OSPFv2 neighbor's up-time is below a bound, read from
/// `vtyctl show -j "show ospf neighbor"`. A freshly (re)formed
/// adjacency has a small up-time; this is the deterministic proof that
/// `clear ospf neighbor` actually destroyed and re-learned the
/// neighbor instance rather than leaving it untouched (whose up-time
/// would keep climbing past the bound).
#[then(expr = "ospf neighbor {string} uptime in namespace {string} should be under {int} seconds")]
async fn ospf_neighbor_uptime_under(
    world: &mut World,
    neighbor_id: String,
    namespace: String,
    max_secs: u64,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(&scoped, "vtyctl", &["show", "-j", "show ospf neighbor"])
        .await
        .expect("Failed to run show ospf neighbor");
    let nbrs: serde_json::Value = serde_json::from_str(&output).unwrap_or_else(|e| {
        panic!(
            "show ospf neighbor -j in {} was not valid JSON: {}\nfull output:\n{}",
            scoped, e, output
        )
    });
    let arr = nbrs.as_array().unwrap_or_else(|| {
        panic!(
            "ospf neighbor JSON in {} was not an array:\n{}",
            scoped, output
        )
    });
    let nbr = arr
        .iter()
        .find(|n| n.get("neighbor_id").and_then(|v| v.as_str()) == Some(neighbor_id.as_str()))
        .unwrap_or_else(|| {
            panic!(
                "neighbor {} not present in {} ospf neighbor table:\n{}",
                neighbor_id, scoped, output
            )
        });
    let up = nbr
        .get("up_time")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("neighbor {} has no up_time field:\n{}", neighbor_id, output));
    let secs = parse_ospf_uptime(up)
        .unwrap_or_else(|| panic!("could not parse neighbor {} up_time {:?}", neighbor_id, up));
    assert!(
        secs < max_secs,
        "neighbor {} up-time {} ({}s) in {} was not under {}s — clear did not reset the adjacency",
        neighbor_id,
        up,
        secs,
        scoped,
        max_secs
    );
    println!(
        "✓ neighbor {} up-time {} (<{}s) in {}",
        neighbor_id, up, max_secs, scoped
    );
}

/// Fetch the local labels installed in the MPLS LFIB of `scoped` via
/// `vtyctl show -j "show mpls ilm"` (JSON is far more robust than
/// substring-matching the text table — a bare "16100" could appear as an
/// outgoing label, a metric, or an address octet).
async fn ilm_local_labels(scoped: &str) -> Vec<u64> {
    let output = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", "show mpls ilm"])
        .await
        .expect("Failed to run show mpls ilm");
    let json: Value = serde_json::from_str(&output).expect("Failed to parse ILM JSON");
    json.get("entries")
        .and_then(|e| e.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.get("local_label").and_then(|l| l.as_u64()))
                .collect()
        })
        .unwrap_or_default()
}

/// Fetch the `outgoing_label` the ILM entry for `local_label` renders:
/// "Pop" for a penultimate-hop PHP pop, or the numeric out-label (as a
/// string) for a swap. Returns None when no ILM matches that incoming
/// label. Used to distinguish PHP from no-PHP (RFC 8667 P flag) on the
/// penultimate hop.
async fn ilm_outgoing_label(scoped: &str, local_label: u64) -> Option<String> {
    let output = netns::exec_in_netns(scoped, "vtyctl", &["show", "-j", "show mpls ilm"])
        .await
        .expect("Failed to run show mpls ilm");
    let json: Value = serde_json::from_str(&output).expect("Failed to parse ILM JSON");
    json.get("entries")
        .and_then(|e| e.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|e| e.get("local_label").and_then(|l| l.as_u64()) == Some(local_label))
        })
        .and_then(|e| e.get("outgoing_label"))
        .and_then(|l| l.as_str())
        .map(|s| s.to_string())
}

#[then(expr = "mpls ilm outgoing label for label {int} in namespace {string} should be {string}")]
async fn ilm_outgoing_label_should_be(
    world: &mut World,
    label: u64,
    namespace: String,
    expected: String,
) {
    let scoped = world.ns(&namespace);
    let actual = ilm_outgoing_label(&scoped, label).await;
    assert_eq!(
        actual.as_deref(),
        Some(expected.as_str()),
        "MPLS ILM in {} outgoing label for {} is {:?}, expected {:?}",
        scoped,
        label,
        actual,
        expected,
    );
    println!(
        "✓ MPLS ILM in {} label {} -> outgoing {}",
        scoped, label, expected
    );
}

#[then(expr = "mpls ilm in namespace {string} should contain label {int}")]
async fn ilm_should_contain_label(world: &mut World, namespace: String, label: u64) {
    let scoped = world.ns(&namespace);
    let labels = ilm_local_labels(&scoped).await;
    assert!(
        labels.contains(&label),
        "MPLS ILM in {} does not contain label {} (have {:?})",
        scoped,
        label,
        labels,
    );
    println!("✓ MPLS ILM in {} contains label {}", scoped, label);
}

#[then(expr = "mpls ilm in namespace {string} should not contain label {int}")]
async fn ilm_should_not_contain_label(world: &mut World, namespace: String, label: u64) {
    let scoped = world.ns(&namespace);
    let labels = ilm_local_labels(&scoped).await;
    assert!(
        !labels.contains(&label),
        "MPLS ILM in {} unexpectedly contains label {} (have {:?})",
        scoped,
        label,
        labels,
    );
    println!("✓ MPLS ILM in {} does not contain label {}", scoped, label);
}

#[then(expr = "mpls ilm in namespace {string} should be empty")]
async fn ilm_should_be_empty(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let labels = ilm_local_labels(&scoped).await;
    assert!(
        labels.is_empty(),
        "MPLS ILM in {} is not empty, has labels {:?}",
        scoped,
        labels,
    );
    println!("✓ MPLS ILM in {} is empty", scoped);
}

#[then(expr = "mpls ilm in namespace {string} should not be empty")]
async fn ilm_should_not_be_empty(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let labels = ilm_local_labels(&scoped).await;
    assert!(!labels.is_empty(), "MPLS ILM in {} is empty", scoped);
    println!("✓ MPLS ILM in {} has labels {:?}", scoped, labels);
}

/// Add a secondary IP address to an existing interface inside a namespace.
/// Used to create a truly-external prefix (not in the OSPF domain) for
/// redistribute-connected AS-External testing without needing a separate
/// veth pair or physical interface.
#[when(expr = "I add address {string} to interface {string} in namespace {string}")]
async fn add_address_to_interface(
    world: &mut World,
    addr: String,
    iface: String,
    namespace: String,
) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(&scoped, "ip", &["addr", "add", &addr, "dev", &iface])
        .await
        .expect("Failed to add address to interface");
    println!(
        "✓ Added address {} to {} in namespace {}",
        addr, iface, scoped
    );
}

/// Add a static route inside a namespace, family inferred from the
/// prefix (use `::/0` for an IPv6 default). Gives plain host
/// namespaces — LAN endpoints with no routing daemon — their route
/// toward the segment's router in dataplane end-to-end tests.
#[given(expr = "I add route {string} via {string} in namespace {string}")]
#[when(expr = "I add route {string} via {string} in namespace {string}")]
async fn add_route_via(world: &mut World, prefix: String, via: String, namespace: String) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(&scoped, "ip", &["route", "add", &prefix, "via", &via])
        .await
        .expect("Failed to add route");
    println!(
        "✓ Added route {} via {} in namespace {}",
        prefix, via, scoped
    );
}

/// Create a standalone dummy interface (not wired into any OSPF/IS-IS
/// area) and give it an address. The resulting connected route is a
/// genuine *external* prefix for redistribution tests — unlike an
/// address added to an OSPF-enabled interface, which OSPF advertises as
/// an intra-area stub and would mask the redistributed external LSA.
#[when(expr = "I create dummy interface {string} with address {string} in namespace {string}")]
async fn create_dummy_interface(world: &mut World, iface: String, addr: String, namespace: String) {
    let scoped = world.ns(&namespace);
    netns::exec_in_netns(&scoped, "ip", &["link", "add", &iface, "type", "dummy"])
        .await
        .expect("Failed to create dummy interface");
    netns::exec_in_netns(&scoped, "ip", &["link", "set", &iface, "up"])
        .await
        .expect("Failed to set dummy interface up");
    netns::exec_in_netns(&scoped, "ip", &["addr", "add", &addr, "dev", &iface])
        .await
        .expect("Failed to add address to dummy interface");
    println!(
        "✓ Created dummy interface {} ({}) in namespace {}",
        iface, addr, scoped
    );
}

/// Assert the kernel FIB (not the zebra-rs RIB) carries `prefix` with
/// `needle` in its `ip route show <prefix>` rendering — e.g.
/// `via inet6 fe80::` pins the RFC 8950/5549 v4-over-v6 install.
/// Polls because the install crosses the zebra-rs RIB task and a
/// netlink round-trip after the BGP-table assertion that precedes it.
/// Address-family flag for `ip route show <prefix>`. `ip` does NOT
/// infer the family from the prefix argument — without `-6` an IPv6
/// prefix silently returns nothing, which would make the negative
/// (`should eventually be gone`) step pass vacuously.
fn route_family_flag(prefix: &str) -> &'static str {
    if prefix.contains(':') { "-6" } else { "-4" }
}

#[then(expr = "kernel route {string} in namespace {string} should eventually contain {string}")]
async fn kernel_route_eventually_contains(
    world: &mut World,
    prefix: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let family = route_family_flag(&prefix);
    const ATTEMPTS: u32 = 30;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "ip", &[family, "route", "show", &prefix])
            .await
            .expect("Failed to run ip route show");
        if last_output.contains(&needle) {
            println!(
                "✓ kernel route {} in namespace {} contains '{}'",
                prefix, scoped, needle
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    let diag = route_failure_diagnostics(&scoped).await;
    panic!(
        "kernel route {} in namespace {} did not contain '{}' after {} attempts\nlast `ip route show {}` output:\n{}\n{}",
        prefix, scoped, needle, ATTEMPTS, prefix, last_output, diag
    );
}

/// Negative sibling of `kernel_route_eventually_contains`: poll until the
/// kernel's `ip route show <prefix>` rendering no longer contains
/// `needle`, while the prefix itself may remain — e.g. a withdrawn ECMP
/// leg (`nexthop via <addr>`) must leave the kernel FIB without the
/// route's other legs going with it. The route disappearing entirely
/// also satisfies this step; assert the surviving leg separately with
/// the positive sibling.
#[then(expr = "kernel route {string} in namespace {string} should eventually not contain {string}")]
async fn kernel_route_eventually_not_contains(
    world: &mut World,
    prefix: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let family = route_family_flag(&prefix);
    const ATTEMPTS: u32 = 30;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "ip", &[family, "route", "show", &prefix])
            .await
            .expect("Failed to run ip route show");
        if !last_output.contains(&needle) {
            println!(
                "✓ kernel route {} in namespace {} does not contain '{}'",
                prefix, scoped, needle
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    let diag = route_failure_diagnostics(&scoped).await;
    panic!(
        "kernel route {} in namespace {} still contained '{}' after {} attempts\nlast `ip route show {}` output:\n{}\n{}",
        prefix, scoped, needle, ATTEMPTS, prefix, last_output, diag
    );
}

/// Poll `bridge fdb show dev <dev>` inside a namespace until it contains
/// `needle`. Used to observe the EVPN BUM flood list: the daemon programs
/// zero-MAC (`00:00:00:00:00:00`) FDB rows on the VXLAN device, one `dst`
/// per flood target. An AR-LEAF (RFC 9574) collapses these to a single
/// AR-IP `dst`; an RNVE keeps one per remote VTEP.
#[then(expr = "bridge fdb {string} in namespace {string} should eventually contain {string}")]
async fn bridge_fdb_eventually_contains(
    world: &mut World,
    dev: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 30;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "bridge", &["fdb", "show", "dev", &dev])
            .await
            .expect("Failed to run bridge fdb show");
        if last_output.contains(&needle) {
            println!(
                "✓ bridge fdb {} in namespace {} contains '{}'",
                dev, scoped, needle
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "bridge fdb {} in namespace {} did not contain '{}' after {} attempts\nlast `bridge fdb show dev {}` output:\n{}",
        dev, scoped, needle, ATTEMPTS, dev, last_output
    );
}

/// Assert `bridge fdb show dev <dev>` does NOT contain `needle`. A
/// point-in-time check — order it AFTER a positive
/// `should eventually contain` on the same device so the flood list has
/// converged and the assertion isn't vacuously true on an empty table.
#[then(expr = "bridge fdb {string} in namespace {string} should not contain {string}")]
async fn bridge_fdb_not_contains(
    world: &mut World,
    dev: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(&scoped, "bridge", &["fdb", "show", "dev", &dev])
        .await
        .expect("Failed to run bridge fdb show");
    assert!(
        !output.contains(&needle),
        "bridge fdb {} in namespace {} unexpectedly contained '{}'\n`bridge fdb show dev {}` output:\n{}",
        dev,
        scoped,
        needle,
        dev,
        output
    );
}

/// Poll `bridge mdb show dev <dev>` inside a namespace until it contains
/// `needle`. Used to observe EVPN selective multicast (RFC 9251 SMET):
/// a received Type-6 SMET installs a kernel bridge MDB entry whose `dst`
/// is the originator's VTEP, so the snooping bridge delivers that group
/// selectively. `dev` is the bridge.
#[then(expr = "bridge mdb {string} in namespace {string} should eventually contain {string}")]
async fn bridge_mdb_eventually_contains(
    world: &mut World,
    dev: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    const ATTEMPTS: u32 = 30;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "bridge", &["mdb", "show", "dev", &dev])
            .await
            .expect("Failed to run bridge mdb show");
        if last_output.contains(&needle) {
            println!(
                "✓ bridge mdb {} in namespace {} contains '{}'",
                dev, scoped, needle
            );
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    panic!(
        "bridge mdb {} in namespace {} did not contain '{}' after {} attempts\nlast `bridge mdb show dev {}` output:\n{}",
        dev, scoped, needle, ATTEMPTS, dev, last_output
    );
}

/// Assert `bridge mdb show dev <dev>` does NOT contain `needle`. A
/// point-in-time check — order it AFTER a positive
/// `should eventually contain` so the MDB has converged.
#[then(expr = "bridge mdb {string} in namespace {string} should not contain {string}")]
async fn bridge_mdb_not_contains(
    world: &mut World,
    dev: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let output = netns::exec_in_netns(&scoped, "bridge", &["mdb", "show", "dev", &dev])
        .await
        .expect("Failed to run bridge mdb show");
    assert!(
        !output.contains(&needle),
        "bridge mdb {} in namespace {} unexpectedly contained '{}'\n`bridge mdb show dev {}` output:\n{}",
        dev,
        scoped,
        needle,
        dev,
        output
    );
}

/// Poll the namespace's daemon log (`logs/<scoped>.log`, where
/// `start_zebra_rs` pointed --log-file) for a substring. This is how a
/// scenario asserts on internal events that leave no stable external
/// state — e.g. the fast-reroute switchover, whose kernel effect is
/// superseded by SPF reconvergence within milliseconds while the log
/// line is durable. Stacked given/when/then so utility use anywhere in
/// a scenario can't trip the cucumber-rs keyword-context skip.
#[given(expr = "daemon log in namespace {string} should eventually contain {string}")]
#[when(expr = "daemon log in namespace {string} should eventually contain {string}")]
#[then(expr = "daemon log in namespace {string} should eventually contain {string}")]
async fn daemon_log_eventually_contains(world: &mut World, namespace: String, needle: String) {
    let scoped = world.ns(&namespace);
    let path = format!("logs/{}.log", scoped);
    const ATTEMPTS: u32 = 30;
    let mut last_len = 0usize;
    for i in 0..ATTEMPTS {
        let content = world.daemon_log_since(&scoped);
        if content.contains(&needle) {
            println!("✓ daemon log {} contains '{}'", path, needle);
            return;
        }
        last_len = content.len();
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    let tail: String = fs::read_to_string(&path)
        .unwrap_or_default()
        .lines()
        .rev()
        .take(20)
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect::<Vec<_>>()
        .join("\n");
    panic!(
        "daemon log {} ({} bytes) did not contain '{}' after {} attempts; last lines:\n{}",
        path, last_len, needle, ATTEMPTS, tail
    );
}

/// Negative sibling: poll until `ip route show <prefix>` returns
/// nothing — the route has been withdrawn from the kernel FIB.
#[then(expr = "kernel route {string} in namespace {string} should eventually be gone")]
async fn kernel_route_eventually_gone(world: &mut World, prefix: String, namespace: String) {
    let scoped = world.ns(&namespace);
    let family = route_family_flag(&prefix);
    const ATTEMPTS: u32 = 30;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = netns::exec_in_netns(&scoped, "ip", &[family, "route", "show", &prefix])
            .await
            .expect("Failed to run ip route show");
        if last_output.trim().is_empty() {
            println!("✓ kernel route {} in namespace {} is gone", prefix, scoped);
            return;
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    let diag = route_failure_diagnostics(&scoped).await;
    panic!(
        "kernel route {} in namespace {} still present after {} attempts\nlast `ip route show {}` output:\n{}\n{}",
        prefix, scoped, ATTEMPTS, prefix, last_output, diag
    );
}

// ── fd.io VPP as the data plane of a router namespace (`bdd::vpp`) ──────
//
// A router is a namespace with one VPP, the linux-cp taps of its
// interfaces and one zebra-rs. The steps below make the VPP and its
// interfaces; every step that names an interface of the router names the
// TAP, which is what zebra-rs's config and the other steps (`I make
// namespace … interface … down`, `ping from …`) see. The VPP-side names
// are fixed by the order of creation, per router: the first memif link is
// `memif1/0`, the first tap to a host `tap1`, the first loopback `loop0`.

/// Where the standard output and error of the VPP of `scoped` are kept:
/// beside the daemon log of its namespace, and like it after the run.
fn vpp_output(scoped: &str) -> PathBuf {
    PathBuf::from(format!("logs/{scoped}.vpp.log"))
}

/// Start one VPP inside an existing namespace and wait until it answers on
/// its CLI socket. Create the namespaces it will be linked to first: a tap
/// to a host needs the host's namespace.
///
/// Fails at once, naming `ZEBRA_VPP_BIN`, when there is no VPP to start.
#[when(expr = "I start VPP in namespace {string}")]
async fn start_vpp(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let output = vpp_output(&scoped);
    let pid = vpp::start(&scoped, &output, vpp::Fib::Mirror)
        .await
        .unwrap_or_else(|e| panic!("{e:#}"));
    println!(
        "✓ VPP started in namespace {} (pid {}, runtime directory {}, output in {})",
        scoped,
        pid,
        vpp::runtime_dir(&scoped),
        output.display()
    );
}

/// Start one VPP with the cradle plugin: zebra-rs programs its FIB through
/// the plugin's gRPC socket, `unix:/run/zebra-rs-bdd/vpp/<tag>_<namespace>/
/// cradle.sock` (`vpp::cradle_socket`), which the zebra-rs configuration
/// names as `system cradle grpc-endpoint`; linux-nl leaves the routes of the
/// kernel alone.
///
/// Fails at once on a VPP that has no such plugin, as fd.io's has none.
#[when(expr = "I start VPP with the cradle plugin in namespace {string}")]
async fn start_vpp_cradle(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    let output = vpp_output(&scoped);
    let pid = vpp::start(&scoped, &output, vpp::Fib::Cradle)
        .await
        .unwrap_or_else(|e| panic!("{e:#}"));
    println!(
        "✓ VPP with the cradle plugin started in namespace {} (pid {}, gRPC socket {}, output in {})",
        scoped,
        pid,
        vpp::cradle_socket(&scoped),
        output.display()
    );
}

/// Stop the VPP of a namespace and remove its runtime directory and
/// shared-memory files. Before `I delete namespace`: deleting a namespace
/// does not end the VPP in it. A namespace without a VPP is not an error,
/// so that a teardown runs through after a setup that failed half-way.
#[when(expr = "I stop VPP in namespace {string}")]
async fn stop_vpp(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    if keep_topology() {
        println!("⏭  BDD_KEEP set — leaving VPP running in namespace {scoped}");
        return;
    }
    vpp::stop(&scoped)
        .await
        .unwrap_or_else(|e| panic!("Failed to stop VPP in namespace {scoped}: {e:#}"));
    println!("✓ VPP stopped in namespace {scoped}");
}

/// Assert the VPP of a namespace is running. The opening step of a
/// scenario that needs it: a debug VPP that hit an assertion is gone, and
/// without this the scenario finds out from a ping that times out. It is
/// also what ends every scenario at once, with the reason, when there was
/// no VPP to start in the first place. Stacked on all three keywords, as
/// the other utility steps are.
#[given(expr = "VPP is running in namespace {string}")]
#[when(expr = "VPP is running in namespace {string}")]
#[then(expr = "VPP is running in namespace {string}")]
async fn vpp_is_running(world: &mut World, namespace: String) {
    let scoped = world.ns(&namespace);
    if let Err(why) = toolchain::vpp().check() {
        panic!("{why}");
    }
    match vpp::pids(&scoped).first() {
        Some(pid) => println!("✓ VPP is running in namespace {scoped} (pid {pid})"),
        None => panic!(
            "no VPP is running in namespace {scoped}; {}",
            vpp::tail(&vpp_output(&scoped), 20)
        ),
    }
}

/// Connect two VPP routers with a memif link. Each interface name is the
/// linux-cp tap the router's end gets, in the router's namespace; both taps
/// are brought up. The first namespace's VPP is the memif master.
#[when(
    expr = "I connect VPP in namespace {string} interface {string} to VPP in namespace {string} interface {string} with memif"
)]
async fn connect_vpp_memif(
    world: &mut World,
    ns_a: String,
    iface_a: String,
    ns_b: String,
    iface_b: String,
) {
    let a = world.ns(&ns_a);
    let b = world.ns(&ns_b);
    let (phy_a, phy_b) = vpp::connect_memif(&a, &iface_a, &b, &iface_b)
        .await
        .unwrap_or_else(|e| panic!("Failed to connect {a} and {b} with memif: {e:#}"));
    println!("✓ Linked {a}:{iface_a} ({phy_a}) <-> {b}:{iface_b} ({phy_b}) with memif");
}

/// Connect a VPP router to a plain namespace with a tap: the first
/// interface is the linux-cp tap in the router's namespace, the second the
/// tap's kernel end in the host's namespace. Both are brought up; the
/// host's addresses and routes are for `I add address …` / `I add route …`.
#[when(
    expr = "I connect VPP in namespace {string} interface {string} to namespace {string} interface {string} with a tap"
)]
async fn connect_vpp_host(
    world: &mut World,
    namespace: String,
    iface: String,
    host_namespace: String,
    host_iface: String,
) {
    let scoped = world.ns(&namespace);
    let host = world.ns(&host_namespace);
    let phy = vpp::connect_host(&scoped, &iface, &host, &host_iface)
        .await
        .unwrap_or_else(|e| panic!("Failed to connect {scoped} to {host} with a tap: {e:#}"));
    println!("✓ Linked {scoped}:{iface} ({phy}) <-> {host}:{host_iface} with a tap");
}

/// Create a loopback in the VPP of a namespace. The name is its linux-cp
/// tap, which is brought up.
#[when(expr = "I create VPP loopback {string} in namespace {string}")]
async fn create_vpp_loopback(world: &mut World, iface: String, namespace: String) {
    let scoped = world.ns(&namespace);
    let phy = vpp::create_loopback(&scoped, &iface)
        .await
        .unwrap_or_else(|e| panic!("Failed to create a VPP loopback in {scoped}: {e:#}"));
    println!("✓ Created VPP loopback {phy} with tap {iface} in namespace {scoped}");
}

/// Run a VPP CLI command for its effect (`lcp osi-proto enable 0x83`,
/// `trace add memif-input 50`). `vppctl` exits 0 whatever VPP made of the
/// command, so a refusal is read from the text (`vpp::refusal`): type the
/// command in full.
#[given(expr = "I run VPP command {string} in namespace {string}")]
#[when(expr = "I run VPP command {string} in namespace {string}")]
async fn run_vpp_command(world: &mut World, command: String, namespace: String) {
    let scoped = world.ns(&namespace);
    let output = vpp::ctl(&scoped, &command)
        .await
        .unwrap_or_else(|e| panic!("{e:#}"));
    if let Some(said) = vpp::refusal(&command, &output) {
        panic!("VPP in namespace {scoped} refused '{command}': {said}");
    }
    println!("✓ Ran VPP command '{command}' in namespace {scoped}");
}

/// VPP sibling of `show command … should contain`: run a CLI command on
/// the VPP of a namespace, once, and assert on what it printed.
#[then(expr = "VPP command {string} in namespace {string} should contain {string}")]
async fn vpp_command_contains(
    world: &mut World,
    command: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let output = vpp::ctl(&scoped, &command)
        .await
        .unwrap_or_else(|e| panic!("{e:#}"));
    assert!(
        output.contains(&needle),
        "VPP '{}' in namespace {} did not contain '{}'\nfull output:\n{}",
        command,
        scoped,
        needle,
        output,
    );
    println!("✓ VPP '{command}' in namespace {scoped} contains '{needle}'");
}

/// Poll a VPP CLI command until what it prints contains the needle
/// (`want = true`) or no longer does. Returns whether it came to, and the
/// last output. 60 attempts a second apart, the budget of the `show
/// command … should eventually` steps: what is waited for is mostly
/// zebra-rs converging, with linux-nl's mirroring after it.
async fn poll_vpp_command(scoped: &str, command: &str, needle: &str, want: bool) -> (bool, String) {
    const ATTEMPTS: u32 = 60;
    let mut last_output = String::new();
    for i in 0..ATTEMPTS {
        last_output = vpp::ctl(scoped, command)
            .await
            .unwrap_or_else(|e| panic!("{e:#}"));
        if last_output.contains(needle) == want {
            return (true, last_output);
        }
        if i + 1 < ATTEMPTS {
            tokio::time::sleep(tokio::time::Duration::from_secs(1)).await;
        }
    }
    (false, last_output)
}

/// Polling sibling of `VPP command … should contain`, for what reaches VPP
/// through linux-nl after the kernel has it: an address, a route, link
/// state.
#[then(expr = "VPP command {string} in namespace {string} should eventually contain {string}")]
async fn vpp_command_eventually_contains(
    world: &mut World,
    command: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let (found, last_output) = poll_vpp_command(&scoped, &command, &needle, true).await;
    assert!(
        found,
        "VPP '{}' in namespace {} did not come to contain '{}'\nlast output:\n{}",
        command, scoped, needle, last_output
    );
    println!("✓ VPP '{command}' in namespace {scoped} eventually contains '{needle}'");
}

/// Negative polling sibling: until the needle is gone from the output.
#[then(expr = "VPP command {string} in namespace {string} should eventually not contain {string}")]
async fn vpp_command_eventually_not_contains(
    world: &mut World,
    command: String,
    namespace: String,
    needle: String,
) {
    let scoped = world.ns(&namespace);
    let (gone, last_output) = poll_vpp_command(&scoped, &command, &needle, false).await;
    assert!(
        gone,
        "VPP '{}' in namespace {} still contained '{}'\nlast output:\n{}",
        command, scoped, needle, last_output
    );
    println!("✓ VPP '{command}' in namespace {scoped} no longer contains '{needle}'");
}

#[then("the test environment should be clean")]
async fn verify_clean_environment(world: &mut World) {
    if keep_topology() {
        // The teardown steps were skipped, so the namespaces/bridge/pid files
        // are still present by design — asserting cleanliness here would
        // falsely fail. Skip the check and leave everything for inspection.
        println!("⏭  BDD_KEEP set — skipping clean-environment check (topology left up)");
        return;
    }
    let ns_prefix = format!("{}_", world.feature_tag);
    // A concurrently-running feature whose tag extends ours owns namespaces
    // under our prefix; they are not our leak (see `World::sibling_prefixes`).
    let siblings = world.sibling_prefixes();
    let leftover_ns: Vec<String> = netns::list_netns_with_prefix(&ns_prefix)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|ns| !owned_by_sibling(ns, &siblings))
        .collect();
    assert!(
        leftover_ns.is_empty(),
        "Namespaces still exist: {:?}",
        leftover_ns
    );

    let bridge = world.bridge("");
    let leftover_br = netns::list_bridges_with_prefix(&bridge)
        .await
        .unwrap_or_default();
    assert!(
        leftover_br.is_empty(),
        "Bridges still exist: {:?}",
        leftover_br
    );

    let leftover_pid: Vec<PathBuf> = netns::list_pidfiles(Path::new("/tmp"), &ns_prefix)
        .await
        .unwrap_or_default()
        .into_iter()
        .filter(|p| {
            let name = p.file_name().unwrap_or_default().to_string_lossy();
            !owned_by_sibling(&name, &siblings)
        })
        .collect();
    assert!(
        leftover_pid.is_empty(),
        "PID files still exist: {:?}",
        leftover_pid
    );

    // What a VPP of this feature has outside its namespace (`bdd::vpp`):
    // the process itself, which deleting its namespace does not end, its
    // runtime directory, and its shared-memory files.
    let leftover_vpp: Vec<(u32, String)> = vpp::processes(&ns_prefix)
        .into_iter()
        .filter(|(_, ns)| !owned_by_sibling(ns, &siblings))
        .collect();
    assert!(
        leftover_vpp.is_empty(),
        "VPP processes still running (pid, namespace): {:?}",
        leftover_vpp
    );
    let leftover_vpp_dirs: Vec<String> = vpp::instances(&ns_prefix)
        .into_iter()
        .filter(|ns| !owned_by_sibling(ns, &siblings))
        .map(|ns| vpp::runtime_dir(&ns))
        .collect();
    assert!(
        leftover_vpp_dirs.is_empty(),
        "VPP runtime directories still exist: {:?}",
        leftover_vpp_dirs
    );
    let leftover_vpp_shm: Vec<String> = vpp::shm_files(&ns_prefix)
        .into_iter()
        .filter(|shm| !owned_by_sibling(shm, &siblings))
        .map(|shm| format!("/dev/shm/{}{}", vpp::SHM_PREFIX, shm))
        .collect();
    assert!(
        leftover_vpp_shm.is_empty(),
        "VPP shared-memory files still exist: {:?}",
        leftover_vpp_shm
    );

    println!("✓ Test environment is clean");
}

/// Output sink for a single feature's [`writer::Basic`] console report.
///
/// Serial runs (feature-concurrency 1) write to the real stdout, preserving
/// the previous single-stream behaviour. Concurrent runs send each feature's
/// report to its own `logs/<feature>.cucumber.log` so parallel features don't
/// interleave their output on the terminal.
enum FeatureOut {
    Stdout(std::io::Stdout),
    File(fs::File),
}

impl Write for FeatureOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Stdout(o) => o.write(buf),
            Self::File(f) => f.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Stdout(o) => o.flush(),
            Self::File(f) => f.flush(),
        }
    }
}

/// Result of running one feature in its own cucumber instance.
struct FeatureOutcome {
    name: String,
    /// Scenarios that passed the `--tags` / `--name` filter (0 ⇒ skipped).
    matched: usize,
    failed: bool,
    failed_steps: usize,
}

#[tokio::main]
async fn main() {
    // Per-namespace daemon logs land in `logs/` so they don't litter
    // the bdd crate root alongside features/configs. Created up front
    // because `start_zebra_rs` doesn't go through netns helpers and
    // would otherwise fail with "no such file or directory" when
    // zebra-rs opens its --log-file.
    let _ = fs::create_dir_all("logs");
    let _ = fs::create_dir_all("allure-results");

    // Say which binaries and schemas this run executes. A failure caused by
    // a stale or foreign toolchain (another worktree's `make install`) is
    // otherwise indistinguishable from a product bug, so the run log has to
    // carry the evidence. See `bdd::toolchain`.
    println!("{}", bdd::toolchain::describe());

    // Parse the standard cucumber CLI ourselves. Each feature is run in its
    // own cucumber instance with scenarios forced serial (and in declaration
    // order) via `max_concurrent_scenarios(1)`, while *different* features run
    // concurrently here. So `--concurrency=N` means "run up to N features at
    // the same time" (not N scenarios); `--tags` / `--name` filter scenarios
    // as usual. This is safe because every feature scopes its netns / bridge /
    // veth / pid by its feature tag (see `World`), and Allure output is scoped
    // per-PID *and* per-feature below.
    type CliOpts = cli::Opts<
        cucumber::parser::basic::Cli,
        cucumber::runner::basic::Cli,
        cucumber::writer::basic::Cli,
        cli::Empty,
    >;
    let opts = CliOpts::parsed();
    let feature_concurrency = opts.runner.concurrency.unwrap_or(1).max(1);
    let tags_filter = opts.tags_filter;
    let re_filter = opts.re_filter;

    let mut features: Vec<PathBuf> = fs::read_dir("tests/features")
        .expect("read tests/features directory")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("feature"))
        .collect();
    features.sort();

    let pid = std::process::id();
    let outcomes: Vec<FeatureOutcome> = stream::iter(features)
        .map(|path| {
            let tags_filter = tags_filter.clone();
            let re_filter = re_filter.clone();
            async move {
                let name = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("feature")
                    .to_owned();

                // Scope Allure output by PID *and* feature so concurrent
                // features (and concurrent `cargo test` invocations) don't
                // clobber each other's results.
                let json_path = format!("allure-results/results-{pid}-{name}.json");
                let log_path = format!("logs/{name}.cucumber.log");
                let json_file = fs::File::create(&json_path).expect("create Allure results file");

                let (out, coloring) = if feature_concurrency > 1 {
                    let log = fs::File::create(&log_path).expect("create cucumber log file");
                    (FeatureOut::File(log), writer::Coloring::Never)
                } else {
                    (
                        FeatureOut::Stdout(std::io::stdout()),
                        writer::Coloring::Auto,
                    )
                };

                // Count scenarios that pass the filter so we can drop the
                // empty artifacts of features with no matching scenarios
                // (e.g. non-IS-IS features under `--tags @isis`).
                let matched = Arc::new(AtomicUsize::new(0));
                let counter = Arc::clone(&matched);

                let writer = World::cucumber()
                    .max_concurrent_scenarios(1)
                    .before(|feature, _rule, _scenario, world| {
                        Box::pin(async move {
                            // First feature tag (excluding special tags like
                            // @serial) — drives per-feature resource scoping.
                            world.feature_tag = feature
                                .tags
                                .iter()
                                .find(|t| {
                                    *t != "serial" && *t != "allow.skipped" && *t != "disabled"
                                })
                                .cloned()
                                .unwrap_or_default();
                        })
                    })
                    .with_writer(
                        writer::Basic::new(out, coloring, writer::Verbosity::Default)
                            .summarized()
                            .tee::<World, _>(writer::Json::for_tee(json_file))
                            .normalized(),
                    )
                    // Treat a SKIPPED step as a FAILURE. cucumber silently
                    // skips a step whose phrasing matches no step definition
                    // (a typo'd `When`/`Then`, or a wait like `I wait 90
                    // seconds for OSPF and BGP to operate` when only `I wait
                    // {int} seconds [for BGP to operate]` is registered). A
                    // skipped wait reads identically to "converged instantly"
                    // and the *next* assertion then fails on an un-converged
                    // topology — which looks like a product bug. Failing on
                    // skip surfaces the real cause (the unmatched step) loudly
                    // at its own line. Wraps the whole writer so the terminal
                    // output, the summary stats, and the Allure JSON all agree.
                    // A scenario that legitimately expects a skip can opt out
                    // with the `@allow.skipped` tag (already excluded from
                    // `feature_tag` selection in the `before` hook above).
                    .fail_on_skipped()
                    // Ignore the process CLI for the per-feature runner so
                    // `--concurrency` doesn't override `max_concurrent_scenarios`;
                    // the tag / name filter is re-applied in the closure below.
                    .with_default_cli()
                    .filter_run(path, move |feat, rule, scenario| {
                        // A feature/scenario tagged `@disabled` is turned off
                        // by annotation: never run it, even under an explicit
                        // `--tags` / `--name` selection. Used to park scenarios
                        // whose product feature is temporarily compiled out
                        // (e.g. `@bgp_lua_gbp` while the `lua` build feature is
                        // off). Remove the tag to re-enable. Skipped features
                        // stay at `matched == 0`, so their empty artifacts are
                        // dropped below like any unmatched feature.
                        let disabled = feat
                            .tags
                            .iter()
                            .chain(rule.iter().flat_map(|r| &r.tags))
                            .chain(scenario.tags.iter())
                            .any(|t| t == "disabled");
                        if disabled {
                            return false;
                        }
                        let pass = match &re_filter {
                            Some(re) => re.is_match(&scenario.name),
                            None => match &tags_filter {
                                // Mirrors cucumber's own Feature → Rule →
                                // Scenario tag merge order.
                                Some(tags) => tags.eval(
                                    feat.tags
                                        .iter()
                                        .chain(rule.iter().flat_map(|r| &r.tags))
                                        .chain(scenario.tags.iter()),
                                ),
                                None => true,
                            },
                        };
                        if pass {
                            counter.fetch_add(1, Ordering::Relaxed);
                        }
                        pass
                    })
                    .await;

                let matched = matched.load(Ordering::Relaxed);
                let outcome = FeatureOutcome {
                    name,
                    matched,
                    failed: writer.execution_has_failed(),
                    failed_steps: writer.failed_steps(),
                };
                drop(writer);

                if matched == 0 {
                    let _ = fs::remove_file(&json_path);
                    if feature_concurrency > 1 {
                        let _ = fs::remove_file(&log_path);
                    }
                }
                outcome
            }
        })
        .buffer_unordered(feature_concurrency)
        .collect()
        .await;

    // Aggregate summary for humans watching the terminal. Suite pass/fail is
    // still reported through the Allure results files — like before, this
    // harness does not set the process exit code.
    let mut ran: Vec<&FeatureOutcome> = outcomes.iter().filter(|o| o.matched > 0).collect();
    ran.sort_by(|a, b| a.name.cmp(&b.name));
    let failed = ran.iter().filter(|o| o.failed).count();

    println!("\n──── cucumber summary ({feature_concurrency}-way feature concurrency) ────");
    for o in &ran {
        let mark = if o.failed { "✗" } else { "✓" };
        let detail = if o.failed {
            format!(" — {} step(s) failed", o.failed_steps)
        } else {
            String::new()
        };
        println!("  {mark} {} ({} scenario(s){detail})", o.name, o.matched);
    }
    println!(
        "{} feature(s) ran, {} passed, {} failed",
        ran.len(),
        ran.len() - failed,
        failed,
    );
}
