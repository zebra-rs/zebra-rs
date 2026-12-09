//! fd.io VPP as the data plane of a router namespace.
//!
//! A router is one network namespace that holds one VPP process, the Linux
//! taps VPP's linux-cp plugin makes for its interfaces, and one zebra-rs.
//! zebra-rs is unmodified: it sees the taps as its interfaces and installs
//! in the kernel, and VPP's linux-nl plugin mirrors addresses, link state,
//! neighbours and routes from the kernel into VPP, which forwards.
//!
//! ```text
//!  namespace <tag>_r1
//!  ┌──────────────────────────────────────────────┐
//!  │ zebra-rs ── netlink ── kernel: e0  e1  loop0 │   the linux-cp taps
//!  │                                │   │    │    │
//!  │ VPP ─────── linux-nl ──────────┴───┴────┘    │
//!  │   memif1/0   tap1   loop0                    │   the VPP interfaces
//!  └──────│────────│──────────────────────────────┘
//!       memif     tap, kernel end in a host's namespace
//! ```
//!
//! Everything one VPP owns outside its namespace is named after that
//! namespace, which the feature's tag scopes (`<tag>_<logical>`):
//!
//!   - its runtime directory [`runtime_dir`], `/run/zebra-rs-bdd/vpp/<netns>`:
//!     startup configuration, CLI/API/stats sockets, pid file, CLI log, and
//!     the sockets of the memif links it is the master of;
//!   - its process, recognised by its command line, `<vpp> -c <that
//!     directory>/startup.conf` ([`instance_of`]);
//!   - the shared-memory files of its binary API, `/dev/shm/zebra-rs-bdd-
//!     <netns>-*` ([`SHM_PREFIX`]; VPP releases that still make them).
//!
//! So a feature's sweep and its clean-environment check find them by the
//! feature's prefix, as they find its namespaces, and nothing here ever
//! looks for a process by name: network namespaces share the host's PID
//! space, and the host may run other VPPs.
//!
//! Which `vpp` runs is `toolchain::vpp()`.
//!
//! A VPP can also be started with the **cradle plugin** ([`Fib::Cradle`]):
//! then zebra-rs programs VPP's FIB itself, over the plugin's gRPC socket
//! ([`cradle_socket`]), and linux-nl keeps links, addresses and neighbours
//! and leaves the routes alone. The plugin is no part of fd.io VPP: such a
//! VPP is a build of the tree that has it.

use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::netns;
use crate::toolchain;

/// Where every VPP of the harness keeps its files, one directory per
/// namespace. Under `/run`, as `netns::hostname_stub_dir` is and for its
/// reason: root writes here at names anybody can predict.
pub const RUNTIME_ROOT: &str = "/run/zebra-rs-bdd/vpp";

/// What the name of a shared-memory file of a harness VPP starts with; the
/// namespace follows.
pub const SHM_PREFIX: &str = "zebra-rs-bdd-";

const SHM_DIR: &str = "/dev/shm";

/// How long a started VPP is given to answer on its CLI socket. A debug
/// build answers 0.2 s after it is started on an idle machine; the rest is
/// for a full suite running beside it.
pub const READY_TIMEOUT: Duration = Duration::from_secs(60);

/// The pause between two questions to a VPP that has not answered yet.
const READY_INTERVAL: Duration = Duration::from_millis(200);

/// How long a VPP whose process has not been seen yet is waited for. The
/// process is there as soon as `setsid` has made it, a few milliseconds
/// after the start; one that is not there after this long never was.
const SPAWN_GRACE: Duration = Duration::from_secs(5);

/// How long VPP is given to exit after SIGTERM before it is killed. It
/// takes 60 ms.
const TERM_TIMEOUT: Duration = Duration::from_secs(5);

/// The most seconds one CLI command may take. `vppctl` waits for its answer
/// for ever, and a VPP whose main loop is stuck never gives one.
const CTL_TIMEOUT_SECS: u32 = 30;

/// The runtime directory of the VPP of `netns`.
pub fn runtime_dir(netns: &str) -> String {
    format!("{RUNTIME_ROOT}/{netns}")
}

fn startup_conf_path(netns: &str) -> String {
    format!("{}/startup.conf", runtime_dir(netns))
}

fn cli_sock(netns: &str) -> String {
    format!("{}/cli.sock", runtime_dir(netns))
}

/// Where the cradle plugin of the VPP of `netns` serves `cradle.v1`: what a
/// zebra-rs configuration names as `system cradle grpc-endpoint`, after
/// `unix:`.
pub fn cradle_socket(netns: &str) -> String {
    format!("{}/cradle.sock", runtime_dir(netns))
}

/// Who fills the FIB of a VPP.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fib {
    /// linux-nl, from the routes zebra-rs installs in the kernel. Stock VPP.
    Mirror,
    /// zebra-rs, through the cradle plugin. linux-nl runs with
    /// `no-route-sync`.
    Cradle,
}

/// The pid file VPP writes itself. For a person looking at a topology that
/// was left up: the harness goes by the command line ([`pids`]), which
/// a recycled pid cannot match.
pub fn pid_file(netns: &str) -> String {
    format!("{}/vpp.pid", runtime_dir(netns))
}

/// The `api-segment` prefix of the VPP of `netns`: its shared-memory files
/// are `/dev/shm/<this>-<region>`.
fn shm_prefix(netns: &str) -> String {
    format!("{SHM_PREFIX}{netns}")
}

/// `netns` becomes a directory name that root removes, and a word of VPP's
/// startup configuration.
fn check_name(netns: &str) -> Result<()> {
    if netns.is_empty()
        || netns.starts_with('.')
        || netns.contains(|c: char| c == '/' || c == '\0' || c.is_whitespace())
    {
        bail!("{netns:?} is not a name for a namespace with a VPP in it");
    }
    Ok(())
}

/// The startup configuration of the VPP of `netns`.
///
/// What each line is for, since every one of them was learned the hard way
/// (`bdd/vpp-lab/setup-topo.sh` is the same recipe by hand):
///
///   - `nosyslog`: errors go to standard error, which the harness keeps,
///     not to the host's journal. With it VPP stays in the foreground
///     whether or not `nodaemon` is given; the harness detaches it.
///   - `poll-sleep-usec`: a VPP main loop polls, and without a sleep each
///     VPP of each feature takes a core of the host.
///   - `runtime-dir`, `cli-listen`, `socksvr`, `statseg`, `pidfile`: the
///     defaults are host-global (`/run/vpp/…`); two VPPs cannot share them.
///   - `api-segment prefix`: the same for the binary API's shared memory,
///     `/dev/shm/{global_vm,vpe-api}` without it.
///   - `buffers … page-size default`: as root VPP otherwise allocates its
///     buffers from hugepages, raising the host's `nr_hugepages` to do so,
///     and leaves it raised.
///   - `plugins`: only what a router needs. linux-cp takes IS-IS frames
///     from the osi plugin, and osi does not load without ppp.
///   - `linux-cp`: `lcp-sync` copies VPP-side changes to the taps,
///     `lcp-auto-subint` makes a pair for a sub-interface made in VPP. The
///     other direction, Linux to VPP, is linux-nl and needs no option.
///   - [`Fib::Cradle`]: the plugin, its socket in the runtime directory
///     like the others, and `linux-nl { no-route-sync }`, without which
///     every route would be in the FIB twice, once from each source. And
///     the vxlan plugin: the tunnels of EVPN over VXLAN are its, made by
///     the cradle plugin, which refuses a VNI without it.
pub fn startup_conf(netns: &str, plugin_path: Option<&Path>, fib: Fib) -> String {
    let dir = runtime_dir(netns);
    let plugin_path = match plugin_path {
        Some(path) => format!("  path {}\n", path.display()),
        None => String::new(),
    };
    let (cradle_plugin, cradle) = match fib {
        Fib::Mirror => ("", String::new()),
        Fib::Cradle => (
            "  plugin vxlan_plugin.so { enable }\n  plugin cradle_plugin.so { enable }\n",
            format!(
                "cradle {{ socket-name {} }}\nlinux-nl {{ no-route-sync }}\n",
                cradle_socket(netns)
            ),
        ),
    };
    format!(
        "unix {{
  nodaemon
  nosyslog
  log {dir}/vpp.log
  cli-listen {dir}/cli.sock
  runtime-dir {dir}
  pidfile {dir}/vpp.pid
  poll-sleep-usec 100
}}
api-segment {{ prefix {shm} }}
socksvr {{ socket-name {dir}/api.sock }}
statseg {{ socket-name {dir}/stats.sock }}
buffers {{ buffers-per-numa 8192 page-size default }}
plugins {{
{plugin_path}  plugin default {{ disable }}
  plugin linux_cp_plugin.so {{ enable }}
  plugin linux_nl_plugin.so {{ enable }}
  plugin memif_plugin.so {{ enable }}
  plugin tap_plugin.so {{ enable }}
  plugin ppp_plugin.so {{ enable }}
  plugin osi_plugin.so {{ enable }}
  plugin ping_plugin.so {{ enable }}
{cradle_plugin}}}
linux-cp {{ lcp-sync lcp-auto-subint }}
{cradle}",
        shm = shm_prefix(netns),
    )
}

/// The namespace whose VPP a process is, from its `/proc/<pid>/cmdline`:
/// `<vpp> -c <RUNTIME_ROOT>/<netns>/startup.conf`, and nothing else.
///
/// This is how the harness knows a VPP for its own. The path is written
/// by the harness and holds the feature's tag, so it tells one feature's
/// VPP from another's and from a VPP the host runs for itself; and the
/// `sudo`, `ip` and `setsid` that led up to the process carry the same
/// path further along their command lines, not second.
fn instance_of(cmdline: &[u8]) -> Option<String> {
    let mut args = cmdline.split(|byte| *byte == 0);
    args.next()?;
    if args.next()? != b"-c" {
        return None;
    }
    let conf = std::str::from_utf8(args.next()?).ok()?;
    let netns = conf
        .strip_prefix(RUNTIME_ROOT)?
        .strip_prefix('/')?
        .strip_suffix("/startup.conf")?;
    check_name(netns).ok()?;
    Some(netns.to_string())
}

/// Every running VPP of the harness whose namespace starts with `prefix`,
/// as `(pid, namespace)`.
pub fn processes(prefix: &str) -> Vec<(u32, String)> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut found: Vec<(u32, String)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let pid = entry.file_name().to_str()?.parse::<u32>().ok()?;
            let cmdline = std::fs::read(entry.path().join("cmdline")).ok()?;
            Some((pid, instance_of(&cmdline)?))
        })
        .filter(|(_, netns)| netns.starts_with(prefix))
        .collect();
    found.sort();
    found
}

/// The pids of the VPP of `netns`: none, or one.
pub fn pids(netns: &str) -> Vec<u32> {
    processes(netns)
        .into_iter()
        .filter(|(_, of)| of == netns)
        .map(|(pid, _)| pid)
        .collect()
}

/// The namespaces starting with `prefix` that have a VPP runtime directory.
pub fn instances(prefix: &str) -> Vec<String> {
    names_in(RUNTIME_ROOT, prefix)
}

/// The shared-memory files of the harness's VPPs whose namespace starts
/// with `prefix`, by what follows [`SHM_PREFIX`] in their name: the
/// namespace, a dash, the region.
pub fn shm_files(prefix: &str) -> Vec<String> {
    names_in(SHM_DIR, &format!("{SHM_PREFIX}{prefix}"))
        .into_iter()
        .filter_map(|name| name.strip_prefix(SHM_PREFIX).map(str::to_string))
        .collect()
}

/// The entries of `dir` whose name starts with `prefix`, sorted. A
/// directory that is not there has none.
fn names_in(dir: &str, prefix: &str) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| name.starts_with(prefix))
        .collect();
    names.sort();
    names
}

/// Run `sudo <args>` and return its standard output.
async fn sudo(args: &[&str]) -> Result<String> {
    let output = Command::new("sudo")
        .args(args)
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("Failed to run sudo {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "sudo {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Write `content` to `path` as root.
async fn write_as_root(path: &str, content: &str) -> Result<()> {
    let mut child = Command::new("sudo")
        .args(["tee", "--", path])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Failed to write {path}"))?;
    let mut stdin = child.stdin.take().context("tee has no standard input")?;
    stdin.write_all(content.as_bytes()).await?;
    drop(stdin);
    let output = child.wait_with_output().await?;
    if !output.status.success() {
        bail!(
            "Failed to write {path}: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    Ok(())
}

/// The last `lines` lines of the file at `path`, for an error message.
pub fn tail(path: &Path, lines: usize) -> String {
    let content = std::fs::read(path).unwrap_or_default();
    let content = String::from_utf8_lossy(&content);
    let all: Vec<&str> = content.lines().collect();
    if all.is_empty() {
        return format!("{} is empty", path.display());
    }
    format!(
        "the end of {}:\n{}",
        path.display(),
        all[all.len().saturating_sub(lines)..].join("\n")
    )
}

/// Start a VPP inside `netns` and wait until it answers on its CLI socket.
/// Its standard output and error go to `output`, which is started anew.
/// Returns its pid.
///
/// VPP is started through `setsid -f`, which puts it in a session of its
/// own: it must outlive the harness when `BDD_KEEP` leaves a topology up,
/// as a zebra-rs started with `--daemon` does, and with `nosyslog` VPP does
/// not detach itself.
pub async fn start(netns: &str, output: &Path, fib: Fib) -> Result<u32> {
    check_name(netns)?;
    let vpp = toolchain::vpp();
    vpp.check().map_err(anyhow::Error::msg)?;
    if let Some(pid) = pids(netns).first() {
        bail!("a VPP is already running in namespace {netns} (pid {pid})");
    }

    // A directory of its own, and nothing in it from a VPP before this one:
    // a CLI socket left there would look like an answer about to come.
    let dir = runtime_dir(netns);
    sudo(&["rm", "-rf", "--", &dir]).await?;
    sudo(&["mkdir", "-p", "--", &dir]).await?;
    let conf = startup_conf_path(netns);
    write_as_root(&conf, &startup_conf(netns, vpp.plugin_path.as_deref(), fib)).await?;
    forget_ids(netns);

    let out = std::fs::File::create(output)
        .with_context(|| format!("Failed to create {}", output.display()))?;
    let err = out.try_clone()?;
    let bin = vpp.bin.to_string_lossy();
    let status = Command::new("sudo")
        .args(["ip", "netns", "exec", netns, "setsid", "-f"])
        .args([bin.as_ref(), "-c", &conf])
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err)
        .status()
        .await
        .with_context(|| format!("Failed to start VPP in namespace {netns}"))?;
    if !status.success() {
        bail!(
            "Failed to start VPP in namespace {netns} ({status}); {}",
            tail(output, 20)
        );
    }

    let started = Instant::now();
    let mut seen = false;
    let failure = loop {
        let refusal = match ctl(netns, "show version").await {
            Ok(_) => break None,
            Err(e) => e,
        };
        let alive = !pids(netns).is_empty();
        seen |= alive;
        let waited = started.elapsed();
        if !alive && (seen || waited >= SPAWN_GRACE) {
            // Not seen at all: it was gone before the first look, as a VPP
            // that rejects its startup configuration is.
            break Some(format!(
                "VPP in namespace {netns} {} ({:.1} s after its start)",
                if seen {
                    "exited before it answered on its CLI socket"
                } else {
                    "did not stay up: it has no process"
                },
                waited.as_secs_f64()
            ));
        }
        if waited >= READY_TIMEOUT {
            break Some(format!(
                "VPP in namespace {netns} is running but does not answer on its CLI socket \
                 after {:.0} s ({refusal:#})",
                waited.as_secs_f64()
            ));
        }
        tokio::time::sleep(READY_INTERVAL).await;
    };
    if let Some(failure) = failure {
        // Nothing of a VPP that did not come up is left behind.
        let _ = stop(netns).await;
        bail!("{failure}; {}", tail(output, 20));
    }
    // A VPP without the plugin starts all the same: it skips the plugin it
    // does not find. Its CLI then has no `show cradle`.
    if fib == Fib::Cradle {
        let command = "show cradle";
        let said = ctl(netns, command).await?;
        if let Some(refused) = refusal(command, &said) {
            let _ = stop(netns).await;
            bail!(
                "the VPP of this run has no cradle plugin (`{command}`: {refused}). It is \
                 no part of fd.io VPP: set ZEBRA_VPP_BIN and ZEBRA_VPP_PLUGIN_PATH to a build \
                 of the VPP tree that has src/plugins/cradle"
            );
        }
    }
    // An ARP request of Linux leaves through a tap and is answered by the
    // VPP of the neighbour, not by its Linux, and VPP answers only a sender
    // whose address is in the subnet of the link. Linux by default asks
    // with the source address of the packet it wants to send, which for a
    // session between two loopbacks is the loopback: then nothing answers
    // and the session never comes up. With arp_announce 2 it asks with its
    // address on the link. A router with linux-cp needs this, whoever
    // programs its routes; of both `all` and `default`, as the taps are
    // made later.
    netns::exec_in_netns(
        netns,
        "sysctl",
        &[
            "-qw",
            "net.ipv4.conf.all.arp_announce=2",
            "net.ipv4.conf.default.arp_announce=2",
        ],
    )
    .await
    .with_context(|| format!("Failed to set arp_announce in namespace {netns}"))?;
    pids(netns)
        .first()
        .copied()
        .with_context(|| format!("VPP in namespace {netns} answered and is gone"))
}

/// Stop the VPP of `netns` and remove what it had outside the namespace:
/// its runtime directory and its shared-memory files. Nothing to stop and
/// nothing to remove is not an error, so that a teardown runs through
/// after a setup that failed half-way.
///
/// SIGTERM first: VPP then deletes its taps and closes its memif sockets
/// itself. SIGKILL if that does not end it.
pub async fn stop(netns: &str) -> Result<()> {
    check_name(netns)?;
    for pid in pids(netns) {
        let pid_arg = pid.to_string();
        let _ = sudo(&["kill", "-TERM", &pid_arg]).await;
        if netns::wait_pid_gone(pid, TERM_TIMEOUT).await.is_err() {
            println!("  VPP in namespace {netns} (pid {pid}) did not exit on SIGTERM: killing it");
            let _ = sudo(&["kill", "-KILL", &pid_arg]).await;
            netns::wait_pid_gone(pid, netns::EXIT_TIMEOUT)
                .await
                .with_context(|| format!("VPP in namespace {netns} survived SIGKILL"))?;
        }
    }
    sudo(&["rm", "-rf", "--", &runtime_dir(netns)]).await?;
    for name in shm_files(&format!("{netns}-")) {
        remove_shm_file(&name).await?;
    }
    forget_ids(netns);
    Ok(())
}

/// Remove one shared-memory file, by the name [`shm_files`] gave it.
pub async fn remove_shm_file(name: &str) -> Result<()> {
    check_name(name)?;
    let path = format!("{SHM_DIR}/{SHM_PREFIX}{name}");
    sudo(&["rm", "-f", "--", &path]).await?;
    Ok(())
}

/// Run one CLI command on the VPP of `netns` and return what it printed.
///
/// `vppctl` exits 0 whatever VPP made of the command: a refusal is in the
/// text (`create tap: …`, ``unknown input `…'``). Only not reaching VPP
/// is an error here; see [`configure`] and [`refusal`].
pub async fn ctl(netns: &str, command: &str) -> Result<String> {
    check_name(netns)?;
    let vpp = toolchain::vpp();
    vpp.check().map_err(anyhow::Error::msg)?;
    let sock = cli_sock(netns);
    let timeout = CTL_TIMEOUT_SECS.to_string();
    let output = Command::new("sudo")
        .args(["timeout", &timeout])
        .arg(&vpp.ctl)
        .args(["-s", &sock])
        .args(command.split_whitespace())
        .stdin(Stdio::null())
        .output()
        .await
        .with_context(|| format!("Failed to run {}", vpp.ctl.display()))?;
    if !output.status.success() {
        let said = [&output.stdout[..], &output.stderr[..]].concat();
        let said = String::from_utf8_lossy(&said);
        let said = said.trim();
        if output.status.code() == Some(124) {
            bail!("VPP in namespace {netns} did not answer `{command}` in {timeout} s: {said}");
        }
        bail!("VPP in namespace {netns} cannot be asked `{command}` on {sock}: {said}");
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// What VPP said when it refused `command`, if `output` is a refusal.
///
/// A command that fails prints `<its path>: <why>`, where the path is the
/// words of the command VPP matched (`create tap: clib_netns_open …`);
/// one it does not know prints ``unknown input `…'``. A command that
/// worked prints nothing, or what it made. This reads the text only, so it
/// is for commands typed in full: VPP also takes `sh int`, and would name
/// the path in full in its refusal.
pub fn refusal(command: &str, output: &str) -> Option<String> {
    let said = output.trim();
    let mut path = String::new();
    let failed = said.starts_with("unknown input `")
        || command.split_whitespace().any(|word| {
            if !path.is_empty() {
                path.push(' ');
            }
            path.push_str(word);
            said.starts_with(&format!("{path}: "))
        });
    failed.then(|| said.to_string())
}

/// Run a CLI command that changes VPP and must print exactly `expected`:
/// nothing, or the name of the interface it made.
async fn configure(netns: &str, command: &str, expected: &str) -> Result<()> {
    let output = ctl(netns, command).await?;
    if output.trim() != expected {
        bail!(
            "VPP in namespace {netns} did not take `{command}`: {}",
            output.trim()
        );
    }
    Ok(())
}

/// The next free number of each kind of interface in one VPP.
///
/// VPP names an interface by a number the creator picks. Counted per VPP
/// and per kind, from where the lab recipe starts, the names come out the
/// same in every run and a feature can write them down: the first memif
/// link of a router is `memif1/0`, its first tap to a host `tap1`, its
/// first loopback `loop0`. (linux-cp's own taps start at `tap4096`.)
#[derive(Clone, Copy)]
struct Ids {
    memif: u32,
    tap: u32,
    loopback: u32,
}

/// Kept for the life of the harness process, not in the cucumber world,
/// which is made anew for every scenario. A VPP started by an earlier
/// process and added to by this one would be numbered from the start
/// again, and refuse the number: [`start`] is where the count begins.
static IDS: Mutex<Option<HashMap<String, Ids>>> = Mutex::new(None);

fn next_id(netns: &str, pick: impl FnOnce(&mut Ids) -> &mut u32) -> u32 {
    let mut ids = IDS.lock().unwrap();
    let ids = ids
        .get_or_insert_with(HashMap::new)
        .entry(netns.to_string())
        .or_insert(Ids {
            memif: 1,
            tap: 1,
            loopback: 0,
        });
    let id = pick(ids);
    *id += 1;
    *id - 1
}

fn forget_ids(netns: &str) {
    if let Some(ids) = IDS.lock().unwrap().as_mut() {
        ids.remove(netns);
    }
}

/// Give the VPP interface `phy` of `netns` its linux-cp tap `host_if`, in
/// VPP's own namespace, and bring the tap up: linux-nl brings the VPP
/// interface up after it.
async fn pair(netns: &str, phy: &str, host_if: &str) -> Result<()> {
    configure(netns, &format!("lcp create {phy} host-if {host_if}"), "").await?;
    netns::set_interface_state(netns, host_if, true).await
}

/// Connect the VPPs of two namespaces with a memif link, and give each end
/// its linux-cp tap. Returns the two VPP interface names.
///
/// The VPP of `netns_a` is the master and owns the socket, in its runtime
/// directory. A network namespace does not divide the file system, so the
/// other VPP reaches it there.
pub async fn connect_memif(
    netns_a: &str,
    host_if_a: &str,
    netns_b: &str,
    host_if_b: &str,
) -> Result<(String, String)> {
    let id_a = next_id(netns_a, |ids| &mut ids.memif);
    let id_b = next_id(netns_b, |ids| &mut ids.memif);
    let socket = format!("{}/memif-{id_a}.sock", runtime_dir(netns_a));
    for (netns, id, role) in [(netns_a, id_a, "master"), (netns_b, id_b, "slave")] {
        configure(
            netns,
            &format!("create memif socket id {id} filename {socket}"),
            "",
        )
        .await?;
        configure(
            netns,
            &format!("create interface memif socket-id {id} id 0 {role}"),
            "",
        )
        .await?;
    }
    let phy_a = format!("memif{id_a}/0");
    let phy_b = format!("memif{id_b}/0");
    pair(netns_a, &phy_a, host_if_a).await?;
    pair(netns_b, &phy_b, host_if_b).await?;
    Ok((phy_a, phy_b))
}

/// Connect the VPP of `netns` to the plain namespace `host_netns` with a
/// tap: its kernel end appears in `host_netns` as `host_if`, and the VPP
/// end gets the linux-cp tap `router_if`. Both kernel interfaces are
/// brought up. Returns the VPP interface name.
pub async fn connect_host(
    netns: &str,
    router_if: &str,
    host_netns: &str,
    host_if: &str,
) -> Result<String> {
    let id = next_id(netns, |ids| &mut ids.tap);
    let phy = format!("tap{id}");
    configure(
        netns,
        &format!("create tap id {id} host-ns {host_netns} host-if-name {host_if}"),
        &phy,
    )
    .await?;
    pair(netns, &phy, router_if).await?;
    netns::set_interface_state(host_netns, host_if, true).await?;
    Ok(phy)
}

/// Create a loopback in the VPP of `netns` with the linux-cp tap `host_if`,
/// and bring it up. Returns the VPP interface name.
pub async fn create_loopback(netns: &str, host_if: &str) -> Result<String> {
    let id = next_id(netns, |ids| &mut ids.loopback);
    let phy = format!("loop{id}");
    configure(
        netns,
        &format!("create loopback interface instance {id}"),
        &phy,
    )
    .await?;
    pair(netns, &phy, host_if).await?;
    Ok(phy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmdline(args: &[&str]) -> Vec<u8> {
        let mut line = Vec::new();
        for arg in args {
            line.extend_from_slice(arg.as_bytes());
            line.push(0);
        }
        line
    }

    #[test]
    fn a_vpp_is_known_by_its_startup_configuration() {
        let conf = "/run/zebra-rs-bdd/vpp/vpp_baseline_r1/startup.conf";
        assert_eq!(startup_conf_path("vpp_baseline_r1"), conf);
        assert_eq!(
            instance_of(&cmdline(&["/usr/bin/vpp", "-c", conf])),
            Some("vpp_baseline_r1".to_string())
        );
        // Whichever build it is.
        assert_eq!(
            instance_of(&cmdline(&["/b/vpp/bin/vpp", "-c", conf])),
            Some("vpp_baseline_r1".to_string())
        );
    }

    #[test]
    fn what_led_up_to_a_vpp_is_not_one() {
        let conf = "/run/zebra-rs-bdd/vpp/vpp_baseline_r1/startup.conf";
        for wrapper in [
            &[
                "sudo",
                "ip",
                "netns",
                "exec",
                "vpp_baseline_r1",
                "setsid",
                "-f",
                "/usr/bin/vpp",
                "-c",
                conf,
            ][..],
            &["ip", "netns", "exec", "vpp_baseline_r1", "setsid", "-f"],
            &["setsid", "-f", "/usr/bin/vpp", "-c", conf],
            &["sudo", "tee", "--", conf],
            &["vim", conf],
        ] {
            assert_eq!(instance_of(&cmdline(wrapper)), None, "{wrapper:?}");
        }
    }

    #[test]
    fn a_vpp_of_the_host_is_not_one_of_the_harness() {
        for conf in [
            "/etc/vpp/startup.conf",
            "/run/vpp-lab/r1/startup.conf",
            "/run/zebra-rs-bdd/vpp/startup.conf",
            "/run/zebra-rs-bdd/vpp//startup.conf",
            "/run/zebra-rs-bdd/vpp/a/b/startup.conf",
            "/run/zebra-rs-bdd/vpp/../startup.conf",
            "/run/zebra-rs-bdd/vpp/r1/startup.conf.bak",
            "/run/zebra-rs-bdd/vpp-other/r1/startup.conf",
        ] {
            assert_eq!(
                instance_of(&cmdline(&["/usr/bin/vpp", "-c", conf])),
                None,
                "{conf}"
            );
        }
        assert_eq!(instance_of(&cmdline(&["/usr/bin/vpp"])), None);
        assert_eq!(instance_of(&cmdline(&["/usr/bin/vpp", "-c"])), None);
        assert_eq!(instance_of(b""), None);
    }

    #[test]
    fn a_name_that_is_not_one_directory_is_refused() {
        for name in ["", ".", "..", ".hidden", "a/b", "a b", "a\tb", "a\0b"] {
            assert!(check_name(name).is_err(), "{name:?}");
        }
        for name in ["r1", "vpp_baseline_r1", "isis-x_r1.2"] {
            assert!(check_name(name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn the_startup_configuration_keeps_a_vpp_to_itself() {
        let conf = startup_conf("vpp_baseline_r1", None, Fib::Mirror);
        let dir = "/run/zebra-rs-bdd/vpp/vpp_baseline_r1";
        for line in [
            format!("  runtime-dir {dir}"),
            format!("  cli-listen {dir}/cli.sock"),
            format!("  pidfile {dir}/vpp.pid"),
            format!("socksvr {{ socket-name {dir}/api.sock }}"),
            format!("statseg {{ socket-name {dir}/stats.sock }}"),
            "api-segment { prefix zebra-rs-bdd-vpp_baseline_r1 }".to_string(),
            // Not the host's hugepages, and not a core of the host.
            "buffers { buffers-per-numa 8192 page-size default }".to_string(),
            "  poll-sleep-usec 100".to_string(),
            "  nosyslog".to_string(),
        ] {
            assert!(
                conf.lines().any(|l| l == line),
                "no line {line:?} in:\n{conf}"
            );
        }
        // VPP's own plugin path unless one is given.
        assert!(!conf.contains("  path "), "{conf}");
        let conf = startup_conf(
            "vpp_baseline_r1",
            Some(Path::new("/b/vpp_plugins")),
            Fib::Mirror,
        );
        assert!(
            conf.contains("plugins {\n  path /b/vpp_plugins\n  plugin default { disable }\n"),
            "{conf}"
        );
        // Braces balance: `format!` doubles them, and one missed is a
        // configuration VPP does not start with.
        assert_eq!(conf.matches('{').count(), conf.matches('}').count());
        // Stock VPP is asked for nothing it does not have.
        assert!(!conf.contains("cradle"), "{conf}");
        assert!(!conf.contains("no-route-sync"), "{conf}");
    }

    #[test]
    fn a_vpp_with_the_cradle_plugin_leaves_the_routes_to_zebra_rs() {
        let conf = startup_conf("vpp_cradle_r1", None, Fib::Cradle);
        let dir = "/run/zebra-rs-bdd/vpp/vpp_cradle_r1";
        assert_eq!(cradle_socket("vpp_cradle_r1"), format!("{dir}/cradle.sock"));
        for line in [
            "  plugin cradle_plugin.so { enable }".to_string(),
            // What the plugin makes the tunnels of EVPN over VXLAN with.
            "  plugin vxlan_plugin.so { enable }".to_string(),
            format!("cradle {{ socket-name {dir}/cradle.sock }}"),
            "linux-nl { no-route-sync }".to_string(),
            // linux-nl still mirrors the rest.
            "  plugin linux_nl_plugin.so { enable }".to_string(),
        ] {
            assert!(
                conf.lines().any(|l| l == line),
                "no line {line:?} in:\n{conf}"
            );
        }
        // The plugin is enabled inside `plugins { }`.
        assert!(
            conf.contains("  plugin cradle_plugin.so { enable }\n}\nlinux-cp"),
            "{conf}"
        );
        assert_eq!(conf.matches('{').count(), conf.matches('}').count());
    }

    #[test]
    fn a_refusal_is_told_from_an_answer() {
        for (command, output) in [
            (
                "create tap id 1 host-ns nosuch host-if-name eth0",
                "create tap: clib_netns_open 'nosuch': No such file or directory\n",
            ),
            (
                "lcp create nosuchif host-if e9",
                "lcp create: unknown input `nosuchif host-if e9'\n",
            ),
            (
                "create loopback interface instance 0",
                "create loopback interface: vnet_create_loopback_interface failed\n",
            ),
            ("bogus command", "unknown input `bogus command'\n"),
        ] {
            assert_eq!(
                refusal(command, output),
                Some(output.trim().to_string()),
                "{command}"
            );
        }
        for (command, output) in [
            ("lcp osi-proto enable 0x83", ""),
            ("create loopback interface instance 0", "loop0\n"),
            ("trace add memif-input 50", ""),
            ("show lcp", "lcp default netns '<unset>'\nlcp lcp-sync on\n"),
            (
                "show interface address",
                "local0 (dn):\nloop0 (up):\n  L3 192.0.2.1/32\n",
            ),
            // Another command's words, not this one's path.
            ("show trace", "create tap: something a packet said\n"),
        ] {
            assert_eq!(refusal(command, output), None, "{command}");
        }
    }

    #[test]
    fn interfaces_are_numbered_per_vpp_and_per_kind() {
        let a = "ids_test_a";
        let b = "ids_test_b";
        assert_eq!(next_id(a, |ids| &mut ids.memif), 1);
        assert_eq!(next_id(a, |ids| &mut ids.memif), 2);
        assert_eq!(next_id(a, |ids| &mut ids.tap), 1);
        assert_eq!(next_id(a, |ids| &mut ids.loopback), 0);
        assert_eq!(next_id(a, |ids| &mut ids.loopback), 1);
        // Another VPP counts for itself.
        assert_eq!(next_id(b, |ids| &mut ids.memif), 1);
        // A VPP started anew is numbered from the start.
        forget_ids(a);
        assert_eq!(next_id(a, |ids| &mut ids.memif), 1);
        assert_eq!(next_id(b, |ids| &mut ids.memif), 2);
        forget_ids(a);
        forget_ids(b);
    }

    #[test]
    fn the_shared_memory_of_a_vpp_is_named_after_its_namespace() {
        assert_eq!(
            shm_prefix("vpp_baseline_r1"),
            "zebra-rs-bdd-vpp_baseline_r1"
        );
        // Nothing of the harness is in a directory that is not there.
        assert!(names_in("/nonexistent/zebra-rs-bdd", "").is_empty());
    }
}
