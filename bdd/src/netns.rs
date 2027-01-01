use anyhow::{Context, Result, bail};
use std::future::Future;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::fs;
use tokio::process::Command;

use crate::toolchain;

/// Per-process counter for generating unique temporary veth names in
/// `connect_netns_pair` and `connect_netns_to_bridge`. Names get renamed
/// and moved into namespaces immediately after creation, so they only need
/// to be unique on the host between `ip link add` and `ip link set`.
static PAIR_COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Throwaway host-namespace name for one veth end: `v`, the feature's
/// 8-hex-digit `short_id`, a `kind` letter (`p` pair, `b` bridge link), the
/// counter as exactly 4 hex digits, then `end` (`a`/`b` for the two ends of
/// a pair, empty for a bridge link) — 15 bytes at most, the IFNAMSIZ limit.
///
/// The counter is shared by every feature in the run, so it must not widen
/// the name: a full suite creates 1000+ links, and a decimal counter pushed
/// the pair names to 16 bytes, which `ip link add` rejects as "not a valid
/// ifname". Wrapping at 0x10000 is harmless because `short_id` scopes the
/// name to one feature, whose links are created one at a time and leave the
/// host namespace immediately.
fn tmp_veth_name(short_id: &str, kind: char, n: usize, end: &str) -> String {
    format!("v{}{}{:04x}{}", short_id, kind, n & 0xffff, end)
}

/// Run a command and check for success
async fn run_cmd(args: &[&str], error_msg: &str) -> Result<()> {
    let output = Command::new("sudo")
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| error_msg.to_string())?;

    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!("{}: {}", error_msg, stderr.trim())
    }
}

/// Build the `sudo ip netns exec <netns> [env KEY=VAL …]` prelude shared by
/// every in-namespace command.
///
/// `assignments` are pre-rendered `KEY=VAL` strings. When this worktree has
/// a staged toolchain (see [`crate::toolchain`]), a `PATH=` assignment
/// leading with the stage's `bin/` is prepended, so commands built from this
/// repo — `zebra-rs`, `vtyctl`, `pfcp-inject`, and anything a feature file
/// names — resolve to this worktree's copies instead of whatever another
/// worktree last installed under `/usr/bin`. System tools (`ip`, `bridge`,
/// `timeout`, `python3`) resolve exactly as before.
///
/// `sudo` resets the environment, which is why the assignments ride on an
/// `env` prefix rather than on the harness process. GNU `env` applies them
/// to its own environment before `execvp`, so the command name is looked up
/// against the PATH set here.
fn netns_prelude(c: &mut Command, netns: &str, assignments: &[String]) {
    c.arg("ip").arg("netns").arg("exec").arg(netns);

    let path = toolchain::prefix().map(|p| p.path_env());
    if path.is_some() || !assignments.is_empty() {
        c.arg("env");
        if let Some(path) = path {
            c.arg(path);
        }
        c.args(assignments);
    }
}

/// Execute a command in a network namespace
pub async fn exec_in_netns(netns: &str, cmd: &str, args: &[&str]) -> Result<String> {
    let mut c = Command::new("sudo");
    netns_prelude(&mut c, netns, &[]);
    let output = c
        .arg(cmd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("Failed to execute {} in netns {}", cmd, netns))?;

    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        anyhow::bail!("Command failed in netns {}: {}", netns, stderr)
    }
}

/// Check if a network namespace exists
pub async fn netns_exists(netns: &str) -> Result<bool> {
    let output = Command::new("sudo")
        .arg("ip")
        .arg("netns")
        .arg("list")
        .stdout(Stdio::piped())
        .output()
        .await
        .context("Failed to list network namespaces")?;

    let list = String::from_utf8_lossy(&output.stdout);
    Ok(list
        .lines()
        .any(|line| line.split_whitespace().next() == Some(netns)))
}

/// Where a namespace's zebra-rs keeps the DHCP client's state
/// (`ZEBRA_DHCP_STATE_DIR`): its leases, the RIB's record of their routes
/// and the resolver's record of the interfaces it gave name servers.
///
/// Per namespace, because the default `/var/lib/zebra-rs/dhcp` is the
/// host's and every file in it is keyed by interface name alone. Stable
/// for the namespace's life, so a restarted daemon finds its state again.
/// Under `/run`, where only root makes entries: `create_netns` removes
/// this directory as root, and in `/tmp` another user could have put a
/// link at that name first.
pub fn dhcp_state_dir(netns: &str) -> String {
    format!("/run/zebra-rs-bdd/dhcp/{netns}")
}

/// Where a namespace's zebra-rs keeps its graceful-restart checkpoints,
/// `ospf.cbor`, `ospfv3.cbor` and `isis.cbor`. Under `/run` for the reason
/// `dhcp_state_dir` is.
pub fn checkpoint_dir(netns: &str) -> String {
    format!("/run/zebra-rs-bdd/ckpt/{netns}")
}

/// Where the stand-in for `resolvectl` keeps what a namespace's
/// zebra-rs told it (tests/scripts/resolvectl_stub.sh, which has the
/// same path).
pub fn resolvectl_stub_dir(netns: &str) -> String {
    format!("/run/zebra-rs-bdd/resolvectl/{netns}")
}

/// Create a network namespace
pub async fn create_netns(netns: &str) -> Result<()> {
    // The name becomes a directory name below.
    if netns.is_empty() || netns.contains('/') || netns.starts_with('.') {
        bail!("{netns:?} is not a name for a network namespace");
    }
    run_cmd(
        &["ip", "netns", "add", netns],
        &format!("Failed to create netns {}", netns),
    )
    .await?;

    // A new namespace is a new machine: what a namespace of this name left
    // in an earlier run is not its own. All of it is read back at startup
    // as what the run before this one left, a lease to resume and routes
    // and name servers to take back. And nothing in those files tells the
    // two namespaces apart: the interface names, their indexes and even
    // the number that names the namespace (`/proc/self/ns/net`) come out
    // the same from run to run. A zebra-rs that never wrote its resolver
    // record passed every restart scenario on the record of the run
    // before.
    //
    // The same goes for what the stand-in for `resolvectl` holds
    // (tests/scripts/resolvectl_stub.sh): it keeps an interface's
    // settings by its index, and the indexes of a namespace made anew
    // are those of the one before it.
    for state in [dhcp_state_dir(netns), resolvectl_stub_dir(netns)] {
        run_cmd(
            &["rm", "-rf", "--", &state],
            &format!("Failed to remove {state}"),
        )
        .await?;
    }

    // Bring up loopback
    exec_in_netns(netns, "ip", &["link", "set", "lo", "up"]).await?;

    // Neutralize host-inherited IPv4 reverse-path filtering. A new
    // namespace inherits the host's conf/{all,default} IPv4 devconf
    // (devconf_inherit_init_net=0), so a hardened host's rp_filter=2
    // leaks in and silently drops test traffic whose source has no
    // return route — e.g. multicast payloads at a PIM receiver host
    // that only has its own subnet. Both all and default must be 0:
    // the effective value is max(all, iface) and later-created
    // interfaces start from default.
    exec_in_netns(
        netns,
        "sysctl",
        &[
            "-qw",
            "net.ipv4.conf.all.rp_filter=0",
            "net.ipv4.conf.default.rp_filter=0",
        ],
    )
    .await?;
    Ok(())
}

/// Delete a network namespace.
///
/// Best-effort on a namespace that was never created: if setup fails partway
/// (e.g. the second of two namespaces is never reached), the teardown
/// scenario still runs `delete namespace` for the missing one. Erroring there
/// would abort the scenario before its later `delete bridge` step, leaking
/// the bridge into the next run. A namespace that exists but genuinely fails
/// to delete still surfaces the error.
pub async fn delete_netns(netns: &str) -> Result<()> {
    if !netns_exists(netns).await.unwrap_or(false) {
        return Ok(());
    }
    run_cmd(
        &["ip", "netns", "del", netns],
        &format!("Failed to delete netns {}", netns),
    )
    .await
}

/// Create a bridge
pub async fn create_bridge(bridge_name: &str) -> Result<()> {
    run_cmd(
        &["ip", "link", "add", "name", bridge_name, "type", "bridge"],
        &format!("Failed to create bridge {}", bridge_name),
    )
    .await?;

    run_cmd(
        &["ip", "link", "set", bridge_name, "up"],
        &format!("Failed to bring up bridge {}", bridge_name),
    )
    .await
}

/// Delete a bridge
pub async fn delete_bridge(bridge_name: &str) -> Result<()> {
    run_cmd(
        &["ip", "link", "del", bridge_name],
        &format!("Failed to delete bridge {}", bridge_name),
    )
    .await
}

/// Remove stray global-scope addresses left on the HOST loopback.
///
/// A router config that puts a `/32` on `interface lo` adds it to the
/// loopback of whatever namespace the daemon runs in. When such a daemon
/// leaks into — or is run by hand in — the host namespace, its loopback
/// address persists on the host `lo` after teardown (deleting a netns
/// can't reclaim an address that was added to the host's own `lo`). That
/// stray address then poisons every later feature that peers over
/// loopbacks across a bridge: the bridge lives in the host namespace, so
/// when a namespace ARPs for its bridge-subnet next-hop the host answers
/// for the leaked address with the bridge's MAC and silently black-holes
/// one direction of the session — the peer wedges in Connect until the
/// ~120s ConnectRetryTimer, far past any scenario wait. (Diagnosed on
/// `@bgp_disable_connected_check`, whose z2→z1 loopback path died exactly
/// this way against a stale `10.0.0.1/32` on the host `lo`.)
///
/// `scope global` excludes real loopback (127.0.0.0/8 and ::1 are scope
/// host), so this only ever deletes leaked test addresses — there is no
/// legitimate global address on a BDD host's `lo`.
pub async fn sweep_host_loopback_addrs() -> Result<()> {
    let output = Command::new("ip")
        .args(["-o", "addr", "show", "dev", "lo", "scope", "global"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .context("Failed to list host loopback addresses")?;

    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        // `N: lo    inet 10.0.0.1/32 scope global lo \ ...` — pull the
        // CIDR token right after `inet` / `inet6`.
        let mut tokens = line.split_whitespace();
        while let Some(tok) = tokens.next() {
            if tok == "inet" || tok == "inet6" {
                if let Some(addr) = tokens.next() {
                    let _ = run_cmd(
                        &["ip", "addr", "del", addr, "dev", "lo"],
                        &format!("Failed to delete stray host lo address {}", addr),
                    )
                    .await;
                }
                break;
            }
        }
    }
    Ok(())
}

/// Create a veth pair and connect a namespace to a bridge.
///
/// `veth_host` must be unique in the host's default namespace.
/// `veth_ns` is the name the veth takes inside `netns` and need only be
/// unique within that namespace; YAML configs and feature-file step
/// arguments reference this name, so callers typically pick the bare
/// `v{logical}ns` form (e.g. `vz1ns`).
///
/// `short_id` is the caller's per-feature hash, used only to derive a
/// collision-free throwaway name for the namespace end while it lives in
/// the host namespace. The bare `veth_ns` (e.g. `vz1ns`) is NOT unique
/// across features, so creating the pair under that name races with any
/// other feature creating its own `vz1ns` concurrently — the second
/// `ip link add ... peer name vz1ns` fails with "File exists". We instead
/// create the pair with a unique temp name and rename it to `veth_ns` as
/// it moves into the namespace, the same trick `connect_netns_pair` uses.
pub async fn connect_netns_to_bridge(
    short_id: &str,
    netns: &str,
    bridge_name: &str,
    veth_host: &str,
    veth_ns: &str,
) -> Result<()> {
    // Unique throwaway name for the namespace end during the brief window
    // it sits in the host namespace (between `ip link add` and the move).
    let n = PAIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_ns = tmp_veth_name(short_id, 'b', n, "");

    // Create veth pair
    run_cmd(
        &[
            "ip", "link", "add", veth_host, "type", "veth", "peer", "name", &tmp_ns,
        ],
        &format!("Failed to create veth pair for {}", netns),
    )
    .await?;

    // Move veth into the namespace, renaming it to the caller's `veth_ns`.
    run_cmd(
        &[
            "ip", "link", "set", &tmp_ns, "netns", netns, "name", veth_ns,
        ],
        &format!("Failed to move veth to namespace {}", netns),
    )
    .await?;

    // Add host veth to bridge
    run_cmd(
        &["ip", "link", "set", veth_host, "master", bridge_name],
        &format!("Failed to add veth to bridge {}", bridge_name),
    )
    .await?;

    // Bring up host veth
    run_cmd(
        &["ip", "link", "set", veth_host, "up"],
        &format!("Failed to bring up host veth {}", veth_host),
    )
    .await?;

    // Bring up namespace veth
    exec_in_netns(netns, "ip", &["link", "set", veth_ns, "up"]).await?;

    Ok(())
}

/// Create a point-to-point veth pair between two existing namespaces and
/// rename each end to a caller-chosen interface name. Brings both ends
/// administratively up but does not assign addresses — that is left to the
/// router's own config so the test fixtures stay self-describing.
///
/// The pair is created in the host namespace with throwaway names (an
/// `ip link add NAME ...` in the host ns requires globally unique names),
/// then `ip link set <link> netns <ns> name <newname>` moves and renames
/// each end in one atomic step.
pub async fn connect_netns_pair(
    short_id: &str,
    netns_a: &str,
    iface_a: &str,
    netns_b: &str,
    iface_b: &str,
) -> Result<()> {
    // Temporary names live briefly in the host namespace; they need to be
    // unique on the host between `ip link add` and `ip link set ... netns`.
    // `tmp_veth_name` keeps them within IFNAMSIZ (15) regardless of how
    // long `netns_a` / `netns_b` are or how many links the run has made.
    let n = PAIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_a = tmp_veth_name(short_id, 'p', n, "a");
    let tmp_b = tmp_veth_name(short_id, 'p', n, "b");

    run_cmd(
        &[
            "ip", "link", "add", &tmp_a, "type", "veth", "peer", "name", &tmp_b,
        ],
        &format!(
            "Failed to create veth pair between {} and {}",
            netns_a, netns_b
        ),
    )
    .await?;

    run_cmd(
        &[
            "ip", "link", "set", &tmp_a, "netns", netns_a, "name", iface_a,
        ],
        &format!(
            "Failed to move/rename veth {} into {} as {}",
            tmp_a, netns_a, iface_a
        ),
    )
    .await?;

    run_cmd(
        &[
            "ip", "link", "set", &tmp_b, "netns", netns_b, "name", iface_b,
        ],
        &format!(
            "Failed to move/rename veth {} into {} as {}",
            tmp_b, netns_b, iface_b
        ),
    )
    .await?;

    exec_in_netns(netns_a, "ip", &["link", "set", iface_a, "up"]).await?;
    exec_in_netns(netns_b, "ip", &["link", "set", iface_b, "up"]).await?;

    Ok(())
}

/// Delete a host-side veth interface by name. Best-effort: missing
/// interface is not an error.
pub async fn delete_veth(veth_host: &str) -> Result<()> {
    let _ = Command::new("sudo")
        .args(["ip", "link", "del", veth_host])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    Ok(())
}

/// The directory standing in for the system's host name for the zebra-rs
/// of `netns` (`ZEBRA_HOSTNAME_STUB_DIR`, see `zebra-rs/src/rib/hostname.rs`):
/// `kernel` for the kernel name, `hostname` for `/etc/hostname`,
/// `saved.json` for the name found at the first takeover. Stable per
/// namespace, so a restarted daemon finds what the last one left — and so
/// does the next run: a feature that asserts on it empties it first.
///
/// Under `/run` like the directories above, not `/tmp`: the daemon writes
/// here as root at a name anybody can predict, and in a world-writable
/// directory another user could put a symbolic link there first. Only
/// root creates entries in `/run`. The daemon makes the directory itself.
pub fn hostname_stub_dir(netns: &str) -> String {
    format!("/run/zebra-rs-bdd/hostname/{netns}")
}

/// Spawn a process in a network namespace (non-blocking)
pub async fn spawn_in_netns(
    netns: &str,
    cmd: &str,
    args: &[&str],
) -> Result<tokio::process::Child> {
    spawn_in_netns_env(netns, &[], cmd, args).await
}

/// Spawn a process in a network namespace with extra environment variables.
///
/// Uses `env KEY=VAL …` before the command so the variables survive the
/// `sudo ip netns exec` chain (sudo resets the environment by default).
pub async fn spawn_in_netns_env(
    netns: &str,
    env: &[(&str, &str)],
    cmd: &str,
    args: &[&str],
) -> Result<tokio::process::Child> {
    let is_zebra = cmd == "zebra-rs";
    let mut assignments: Vec<String> = Vec::new();

    // Give each zebra-rs daemon per-namespace OSPF and IS-IS
    // graceful-restart checkpoint dirs. The daemon otherwise reads/writes
    // the fixed host-global /var/lib/zebra-rs/checkpoint/<proto>.cbor, but a netns
    // isolates the network, NOT the filesystem — so under concurrency an
    // OSPF daemon can restore a checkpoint written by a DIFFERENT
    // namespace's daemon on startup (e.g. ospfv2_auth's node inheriting
    // ospfv2_graceful_restart's node-b router-id 10.0.0.2 + LSDB), enter
    // graceful-restart over a cold start, and mis-converge — the route to
    // the peer's loopback never lands and a non-retrying ping fails.
    // Keying the dir by the scoped namespace makes each daemon's
    // checkpoint private while staying STABLE across a same-namespace
    // restart, so graceful-restart resume still works; the daemon
    // create_dir_all's it on write.
    if is_zebra {
        let ckpt = checkpoint_dir(netns);
        assignments.push(format!("ZEBRA_OSPF_CHECKPOINT_DIR={ckpt}"));
        assignments.push(format!("ZEBRA_ISIS_CHECKPOINT_DIR={ckpt}"));
        // The DHCP client's state, for the same reason (`dhcp_state_dir`).
        assignments.push(format!("ZEBRA_DHCP_STATE_DIR={}", dhcp_state_dir(netns)));
        // `system hostname` with `--feature insomnia` is made the system's
        // host name, and a network namespace shares the HOST's: the real
        // `sethostname(2)` from a BDD daemon would rename the development
        // machine. zebra-rs refuses outside the default network namespace by
        // itself; this stand-in directory keeps every BDD daemon off the
        // real name a second time, and is what the features assert on.
        assignments.push(format!(
            "ZEBRA_HOSTNAME_STUB_DIR={}",
            hostname_stub_dir(netns)
        ));
        // Name the cradle engine outright. Otherwise zebra-rs prefers
        // `$HOME/.zebra/bin/cradle`, and under sudo that is root's: a stale
        // dev copy there replaced the packaged engine for every BDD daemon
        // without a trace. See `toolchain::cradle_bin`.
        assignments.push(format!(
            "ZEBRA_CRADLE_BIN={}",
            toolchain::cradle_bin().display()
        ));
        // A stand-in for `resolvectl`, for every daemon and not only the
        // ones whose feature looks at it. `resolvectl` hands the system
        // bus an interface index; the bus is the host's, the index this
        // namespace's, so the real one would give a lease's name servers
        // to whichever host interface has that index. zebra-rs refuses to
        // run it outside the host's namespace by itself; this keeps the
        // host out of reach of a bug there too, and lets a feature read
        // what would have been set (tests/scripts/resolvectl_stub.sh).
        // An absolute path: the daemon does not stay in this directory.
        if let Ok(dir) = std::env::current_dir() {
            assignments.push(format!(
                "ZEBRA_RESOLVECTL={}",
                dir.join("tests/scripts/resolvectl_stub.sh").display()
            ));
        }
    }
    assignments.extend(env.iter().map(|(k, v)| format!("{k}={v}")));

    let mut c = Command::new("sudo");
    netns_prelude(&mut c, netns, &assignments);
    c.arg(cmd);
    // Force every BDD daemon to cold-start from an empty config. Without an
    // explicit `--config-file`, zebra-rs loads its default config file; under
    // `sudo ip netns exec` (HOME=/root, no `~/.zebra-rs/zebra-rs.conf`) that
    // resolves to the host-global `/etc/zebra-rs/zebra-rs.conf`, which a netns
    // does NOT isolate (it isolates the network, not the filesystem).
    // A stale copy there (a manual `save`, a debug session) would be loaded by
    // EVERY namespace's daemon before its feature config is applied, and since
    // `vtyctl apply` is a diff, any overlapping element keeps the leftover's
    // stale attributes — silently breaking dozens of unrelated features.
    // Pointing `-c` at `/dev/null` reads as an empty document (skips the config
    // parsers entirely) and leaves the operator's `/etc/zebra-rs/zebra-rs.conf`
    // untouched, so we neither depend on nor delete it.
    if is_zebra {
        c.arg("-c").arg("/dev/null");

        // Pin the schemas to this worktree's staged copy. Without it the
        // daemon walks its own search order — `~/.zebra-rs/yang` then
        // `/usr/share/zebra-rs/yang` (see `yang_path()` in zebra-rs's
        // main.rs) — and both are host-global. Under `sudo` HOME is /root,
        // so a stray `/root/.zebra-rs/yang` shadows even the installed set;
        // whichever wins, a schema from a different worktree rejects config
        // this binary supports, surfacing as "unknown key" at apply time.
        if let Some(prefix) = toolchain::prefix() {
            c.arg("--yang-path").arg(prefix.yang_dir());
        }
    }
    c.args(args);
    c.stdout(Stdio::null()).stderr(Stdio::null());
    c.spawn()
        .with_context(|| format!("Failed to spawn {} in netns {}", cmd, netns))
}

/// What every start of a zebra-rs daemon waits before the daemon is asked
/// anything, however early it answers. A second is what the start steps
/// slept before they waited for an answer at all, and scenarios lean on
/// it: a step that reads a log line or a kernel route once, right after a
/// start, counts on the daemon having had this long.
pub const ZEBRA_START_SETTLE: Duration = Duration::from_secs(1);

/// How long, after [`ZEBRA_START_SETTLE`], a started zebra-rs is given to
/// answer on its vty socket. A release build needs none of it, also in a
/// 32-feature burst: of the 1,440 starts of a full run not one needed a
/// second question. A debug build in the same burst has been seen to
/// take two seconds.
pub const ZEBRA_READY_TIMEOUT: Duration = Duration::from_secs(30);

/// The pause between two questions to a daemon that has not answered yet.
pub const ZEBRA_READY_INTERVAL: Duration = Duration::from_millis(200);

/// How a wait for an answer ended: how many times the question was asked,
/// and how long after the first one the answer came.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answered {
    pub probes: u32,
    pub after: Duration,
}

/// Ask `probe` until it answers `Ok`, `interval` apart, and give up once
/// `timeout` has passed since the first question: the error is the last
/// refusal, with the number of questions asked. The first question is
/// asked at once, and at least one is asked whatever `timeout` is.
pub async fn poll_until<F, Fut>(
    timeout: Duration,
    interval: Duration,
    mut probe: F,
) -> Result<Answered>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let started = Instant::now();
    let mut probes = 0;
    loop {
        probes += 1;
        match probe().await {
            Ok(()) => {
                return Ok(Answered {
                    probes,
                    after: started.elapsed(),
                });
            }
            Err(e) if started.elapsed() >= timeout => {
                return Err(e.context(format!(
                    "no answer to {probes} question(s) in {:.1} s",
                    started.elapsed().as_secs_f64()
                )));
            }
            Err(_) => tokio::time::sleep(interval).await,
        }
    }
}

/// Wait until the zebra-rs daemon just spawned in `netns` answers on its
/// vty socket, which is what the next step will talk to.
///
/// A start step used to sleep a second and return. `vtyctl` connects once
/// and does not try again, so a daemon that was not on its socket after
/// the second failed the step after the start with `Can't connect to
/// unix:zebra-rs/vty`, and every scenario after that one with it —
/// whether it was late or had not started at all, which the message
/// does not tell apart. A daemon that has not started says nothing
/// anywhere: with `--daemon` its standard error is `/dev/null`.
///
/// The question is `show version`, which the configuration manager
/// answers itself: an answer says that the socket is bound and that the
/// manager's event loop, which an `apply` goes through, is running.
pub async fn wait_zebra_ready(netns: &str) -> Result<Answered> {
    tokio::time::sleep(ZEBRA_START_SETTLE).await;
    poll_until(ZEBRA_READY_TIMEOUT, ZEBRA_READY_INTERVAL, || async {
        exec_in_netns(netns, "vtyctl", &["show", "show version"])
            .await
            .map(|_| ())
    })
    .await
}

/// Bring the namespace-side veth administratively up or down.
/// Caller passes the veth name (typically `v{logical}ns`).
pub async fn set_link_state(netns: &str, veth: &str, up: bool) -> Result<()> {
    set_interface_state(netns, veth, up).await
}

/// Bring an arbitrary interface inside a namespace administratively up or down.
pub async fn set_interface_state(netns: &str, interface: &str, up: bool) -> Result<()> {
    let state = if up { "up" } else { "down" };
    exec_in_netns(netns, "ip", &["link", "set", interface, state]).await?;
    Ok(())
}

/// Read a PID from a file. Returns None if the file is missing or
/// unparseable.
async fn read_pid(path: &Path) -> Option<u32> {
    let contents = fs::read_to_string(path).await.ok()?;
    contents.trim().parse::<u32>().ok()
}

/// Returns true if the PID written in `path` is currently a live
/// process. Sends signal 0 (no-op signal that still triggers the
/// permission/existence check). Missing file or unparseable contents
/// count as not alive.
pub async fn pidfile_alive(path: &Path) -> bool {
    let Some(pid) = read_pid(path).await else {
        return false;
    };
    Command::new("sudo")
        .args(["kill", "-0", &pid.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

/// How long a killed process is given to be gone. A zebra-rs is gone a
/// quarter of a second after its SIGKILL at the latest measured.
pub const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

/// The pause between two looks at a process that is still there.
const EXIT_INTERVAL: Duration = Duration::from_millis(10);

/// Wait until process `pid` is gone from the process table, for at most
/// `timeout`. A process that has been sent SIGKILL is not gone yet: it
/// still has to be torn down, and what it held is released on the way.
pub async fn wait_pid_gone(pid: u32, timeout: Duration) -> Result<Answered> {
    let proc_dir = format!("/proc/{pid}");
    poll_until(timeout, EXIT_INTERVAL, || async {
        if Path::new(&proc_dir).exists() {
            bail!("process {pid} is still there")
        }
        Ok(())
    })
    .await
}

/// SIGKILL the PID recorded in `path`, wait until that process is gone,
/// and remove the file. Best-effort: missing file, dead process, or
/// unparseable contents are not errors.
///
/// The wait is what makes a stop a stop. `kill` returns when the signal
/// is sent, and a zebra-rs holds the address of its vty socket until it
/// has been torn down: for one or two milliseconds when it has no
/// configuration, for 70 to 230 with `router isis` and one to sixteen
/// interfaces, the process and the address going in the same
/// millisecond. A daemon started in the namespace before that finds the
/// address in use and exits, on a standard error nobody reads, having
/// logged nothing. A scenario that stops a daemon and starts it again
/// with nothing in between took about twenty milliseconds from the one
/// to the other.
///
/// We delete via `sudo rm` because zebra-rs is launched with `sudo ip
/// netns exec ...`, so the pid file is owned by root and `/tmp` has
/// the sticky bit set — non-root deletion silently fails.
pub async fn kill_pidfile(path: &Path) -> Result<()> {
    if let Some(pid) = read_pid(path).await {
        let _ = Command::new("sudo")
            .args(["kill", "-9", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .await;
        if let Err(e) = wait_pid_gone(pid, EXIT_TIMEOUT).await {
            println!("  killed process of {}: {e:#}", path.display());
        }
    }
    let _ = Command::new("sudo")
        .arg("rm")
        .arg("-f")
        .arg(path)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await;
    Ok(())
}

/// List all network namespaces whose name starts with `prefix`.
pub async fn list_netns_with_prefix(prefix: &str) -> Result<Vec<String>> {
    let output = Command::new("sudo")
        .args(["ip", "netns", "list"])
        .stdout(Stdio::piped())
        .output()
        .await
        .context("Failed to list network namespaces")?;
    let list = String::from_utf8_lossy(&output.stdout);
    Ok(list
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| name.starts_with(prefix))
        .map(String::from)
        .collect())
}

/// List host bridges whose name starts with `prefix`.
pub async fn list_bridges_with_prefix(prefix: &str) -> Result<Vec<String>> {
    let output = Command::new("sudo")
        .args(["ip", "-o", "link", "show", "type", "bridge"])
        .stdout(Stdio::piped())
        .output()
        .await
        .context("Failed to list bridges")?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        // `ip -o link show` emits lines like:
        //   "12: br_3f2a: <BROADCAST,...> mtu 1500 ..."
        if let Some(rest) = line.split_once(": ")
            && let Some((name, _)) = rest.1.split_once(": ")
            && name.starts_with(prefix)
        {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// List host-namespace veth interfaces whose names end with `suffix`.
/// Used by the crash-recovery sweep in `clean_test_environment` to find
/// orphaned bridge-topology host-side veths (named `{logical}_{short_id}`).
pub async fn list_veths_with_suffix(suffix: &str) -> Result<Vec<String>> {
    let output = Command::new("sudo")
        .args(["ip", "-o", "link", "show", "type", "veth"])
        .stdout(Stdio::piped())
        .output()
        .await
        .context("Failed to list veth interfaces")?;
    let text = String::from_utf8_lossy(&output.stdout);
    let mut out = Vec::new();
    for line in text.lines() {
        // `ip -o link show` lines: "12: z1_4c4f5c2e: <BROADCAST,...> ..."
        if let Some(rest) = line.split_once(": ")
            && let Some((name, _)) = rest.1.split_once(": ")
            && name.ends_with(suffix)
        {
            out.push(name.to_string());
        }
    }
    Ok(out)
}

/// List PID files in `dir` whose filename starts with `prefix` and ends
/// with `.pid`. Returns absolute paths.
pub async fn list_pidfiles(dir: &Path, prefix: &str) -> Result<Vec<std::path::PathBuf>> {
    let mut entries = fs::read_dir(dir)
        .await
        .with_context(|| format!("Failed to read dir {:?}", dir))?;
    let mut out = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(prefix) && name.ends_with(".pid") {
            out.push(entry.path());
        }
    }
    Ok(out)
}

/// Ping a target from inside a namespace, forcing address family via
/// `family` (`-4` or `-6`). Returns true on success, false on failure.
/// Errors only when the ping process itself cannot be run.
async fn ping_family(
    netns: &str,
    family: &str,
    target: &str,
    count: u32,
    timeout_secs: u32,
) -> Result<bool> {
    let count_str = count.to_string();
    let timeout_str = timeout_secs.to_string();
    let output = Command::new("sudo")
        .arg("ip")
        .arg("netns")
        .arg("exec")
        .arg(netns)
        .arg("ping")
        .arg(family)
        .arg("-c")
        .arg(&count_str)
        .arg("-W")
        .arg(&timeout_str)
        .arg(target)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .await
        .with_context(|| format!("Failed to ping {} from netns {}", target, netns))?;
    Ok(output.status.success())
}

/// Ping an IPv6 target from inside a namespace. Returns true on success,
/// false on failure. Errors only when the ping process itself cannot be run.
pub async fn ping6(netns: &str, target: &str, count: u32, timeout_secs: u32) -> Result<bool> {
    ping_family(netns, "-6", target, count, timeout_secs).await
}

/// Ping an IPv4 target from inside a namespace. IPv4 sibling of `ping6`,
/// used by the dual-stack IS-IS features.
pub async fn ping4(netns: &str, target: &str, count: u32, timeout_secs: u32) -> Result<bool> {
    ping_family(netns, "-4", target, count, timeout_secs).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::collections::HashSet;

    const TICK: Duration = Duration::from_millis(5);

    /// A probe that refuses its first `refusals` questions and counts
    /// every one it is asked.
    async fn refuse_first(asked: &Cell<u32>, refusals: u32) -> Result<()> {
        asked.set(asked.get() + 1);
        if asked.get() > refusals {
            Ok(())
        } else {
            bail!("refused question {}", asked.get())
        }
    }

    #[tokio::test]
    async fn a_probe_answered_at_once_is_asked_once() {
        let asked = Cell::new(0);
        let answered = poll_until(Duration::from_secs(5), TICK, || refuse_first(&asked, 0))
            .await
            .unwrap();
        assert_eq!(answered.probes, 1);
        assert_eq!(asked.get(), 1);
        assert!(answered.after < Duration::from_secs(1), "{answered:?}");
    }

    #[tokio::test]
    async fn a_probe_is_asked_again_until_it_answers() {
        let asked = Cell::new(0);
        let answered = poll_until(Duration::from_secs(5), TICK, || refuse_first(&asked, 3))
            .await
            .unwrap();
        assert_eq!(answered.probes, 4);
        assert_eq!(asked.get(), 4);
        // Three refusals, a pause after each.
        assert!(answered.after >= TICK * 3, "{answered:?}");
    }

    #[tokio::test]
    async fn a_probe_never_answered_is_given_up_at_the_timeout() {
        let asked = Cell::new(0);
        let timeout = TICK * 10;
        let started = Instant::now();
        let err = poll_until(timeout, TICK, || refuse_first(&asked, u32::MAX))
            .await
            .unwrap_err();
        let took = started.elapsed();
        assert!(took >= timeout, "gave up after {took:?}");
        assert!(took < Duration::from_secs(5), "gave up after {took:?}");
        // The last refusal, and how many questions it took to get there.
        let text = format!("{err:#}");
        let last = format!("refused question {}", asked.get());
        assert!(text.contains(&last), "{text}");
        let count = format!("no answer to {} question(s)", asked.get());
        assert!(text.contains(&count), "{text}");
    }

    /// A child process of this test, which is its parent: killed, it
    /// stays in the process table until this test waits for it.
    fn child() -> std::process::Child {
        std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("sleep")
    }

    #[tokio::test]
    async fn a_process_that_is_gone_is_not_waited_for() {
        let mut child = child();
        let pid = child.id();
        child.kill().unwrap();
        child.wait().unwrap();
        let gone = wait_pid_gone(pid, Duration::from_secs(5)).await.unwrap();
        assert_eq!(gone.probes, 1, "{gone:?}");
    }

    /// Killed is not gone: a killed child stays in the process table until
    /// its parent, this test, waits for it. However long that takes, the
    /// wait does not end before it.
    #[tokio::test]
    async fn a_killed_process_is_there_until_it_is_gone() {
        let mut child = child();
        let pid = child.id();
        child.kill().unwrap();
        let err = wait_pid_gone(pid, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(
            format!("{err:#}").contains(&format!("process {pid} is still there")),
            "{err:#}"
        );
        child.wait().unwrap();
        let gone = wait_pid_gone(pid, Duration::from_secs(5)).await.unwrap();
        assert_eq!(gone.probes, 1, "{gone:?}");
    }

    #[tokio::test]
    async fn a_process_that_stays_is_given_up_at_the_timeout() {
        let mut child = child();
        let pid = child.id();
        let timeout = Duration::from_millis(50);
        let started = Instant::now();
        let result = wait_pid_gone(pid, timeout).await;
        let took = started.elapsed();
        child.kill().unwrap();
        child.wait().unwrap();
        let text = format!("{:#}", result.unwrap_err());
        assert!(
            text.contains(&format!("process {pid} is still there")),
            "{text}"
        );
        // At the timeout it was given, not at the one a stop uses.
        assert!(took >= timeout, "gave up after {took:?}");
        assert!(took < EXIT_TIMEOUT / 2, "gave up after {took:?}");
    }

    #[tokio::test]
    async fn a_probe_is_asked_once_when_there_is_no_time_at_all() {
        let asked = Cell::new(0);
        let err = poll_until(Duration::ZERO, TICK, || refuse_first(&asked, u32::MAX))
            .await
            .unwrap_err();
        assert_eq!(asked.get(), 1);
        assert!(format!("{err:#}").contains("refused question 1"), "{err:#}");
    }

    /// IFNAMSIZ (16) less the trailing NUL.
    const IFNAME_MAX: usize = 15;

    #[test]
    fn tmp_veth_name_format() {
        assert_eq!(tmp_veth_name("deadbeef", 'p', 1000, "a"), "vdeadbeefp03e8a");
        assert_eq!(tmp_veth_name("deadbeef", 'b', 1000, ""), "vdeadbeefb03e8");
    }

    #[test]
    fn tmp_veth_names_fit_ifnamsiz_for_any_counter() {
        for n in [0, 999, 1000, 9999, 10000, 0xffff, 0x10000, usize::MAX] {
            for (kind, end) in [('p', "a"), ('p', "b"), ('b', "")] {
                let name = tmp_veth_name("deadbeef", kind, n, end);
                assert!(name.len() <= IFNAME_MAX, "{name} is {} bytes", name.len());
            }
        }
    }

    #[test]
    fn tmp_veth_names_are_unique_until_the_counter_wraps() {
        let mut seen = HashSet::new();
        for n in 0..=0xffff {
            for (kind, end) in [('p', "a"), ('p', "b"), ('b', "")] {
                assert!(seen.insert(tmp_veth_name("deadbeef", kind, n, end)));
            }
        }
    }
}
