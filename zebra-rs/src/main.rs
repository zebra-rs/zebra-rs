use std::path::Path;
use std::path::PathBuf;

use clap::Parser;
use daemonize::Daemonize;

// Per-thread-caching allocator. The N-shard worker pool (RIB sharding
// Phase C) has up to 64 threads allocating concurrently on the hot path
// (intern, BgpRib, attr clones); a profile of an N=12 convergence put
// ~12% of CPU in the global allocator's `osq_lock`. mimalloc's per-thread
// heaps remove that contention.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod agentx;
mod async_fd;
mod bfd;
mod bgp;
mod config;
mod context;
mod dhcpc;
use config::{Cli, ConfigManager};
#[cfg(target_os = "linux")]
mod cradle;
mod fib;
mod flex_algo;
mod fmt;
mod isis;
mod log_limit;
mod mup_c;
mod nd;
mod policy;
mod resolver;
use policy::Policy;
mod rib;
mod rpki;
use rib::{LogFormatType, LogOutputType, Rib, logging_config, tracing_set};
mod ospf;
mod pim;
// Embedded Lua scripting engine, behind the `lua` feature. PR1 is the
// engine skeleton only; the route.rs Loc-RIB hooks that call it land in a
// later PR, so nothing references it yet — drop the allow once wired.
#[allow(dead_code)]
mod script;
mod spf;
mod srv6;
mod stamp;
#[cfg(test)]
mod test_log;
mod throttle;
mod version;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
struct Arg {
    #[arg(short, long, help = "YANG load path", default_value = "")]
    yang_path: String,

    #[arg(
        short = 'c',
        long = "config-file",
        value_name = "FILENAME",
        help = "Configuration file to load at startup (CLI, JSON, YAML, or set/delete format); overrides the default zebra-rs.conf"
    )]
    config_file: Option<String>,

    #[arg(
        long = "feature",
        value_name = "[MODULE:]FEATURE",
        help = "Enable a YANG feature (RFC 7950); schema nodes guarded by if-feature exist only while their feature is enabled. A bare name refers to the zebra-features module. Repeatable."
    )]
    feature: Vec<String>,

    #[arg(short, long, help = "Run as daemon in background")]
    daemon: bool,

    #[arg(
        long,
        value_enum,
        help = "Logging output destination",
        default_value = "stdout"
    )]
    log_output: LogOutputType,

    #[arg(
        long,
        help = "Log file path (optional, defaults to ./zebra-rs.log when --log-output=file)"
    )]
    log_file: Option<String>,

    #[arg(long, value_enum, help = "Logging format", default_value = "terminal")]
    log_format: LogFormatType,

    #[arg(
        long,
        help = "Disable nexthop ID and use embedded nexthop in routes (for kernels < 5.3)"
    )]
    no_nhid: bool,

    #[arg(
        long,
        help = "Write PID to this file on startup; in --daemon mode replaces /var/run/zebra-rs.pid"
    )]
    pid_file: Option<String>,

    #[arg(
        long,
        help = "Seconds after startup to remove routes an earlier run left in the kernel that no protocol has reinstalled, and name servers it left with the system resolver that no interface has learned again",
        default_value_t = 120
    )]
    leftover_sweep_time: u64,

    #[arg(
        long,
        help = "Treat main-table `proto bgp` routes found in the kernel at startup as an earlier run's leftovers: the BGP routes learned again replace them and the rest are removed after --leftover-sweep-time. Only where zebra-rs is the sole BGP speaker installing routes on the host (as in SONiC's bgp container); without it such routes are assumed to be another daemon's and are left alone"
    )]
    claim_main_bgp: bool,

    #[arg(
        long,
        help = "Print the configuration schema (the tree a YAML or JSON config is checked against, with the --feature set) as JSON and exit; nothing is started"
    )]
    dump_schema: bool,

    #[arg(
        long,
        value_name = "FILENAME",
        help = "Check a configuration file (CLI, JSON, YAML or set/delete; - for standard input) as a commit would, and exit: 0 valid, 1 invalid, 2 not checked. Nothing is started"
    )]
    check_config: Option<String>,

    #[arg(
        long,
        value_enum,
        help = "Report format of --check-config",
        default_value = "text"
    )]
    check_format: config::CheckFormat,

    #[arg(
        long,
        help = "VTY gRPC listen address. Forms: unix:NAME (Linux abstract socket), unix:/PATH (filesystem socket) or tcp:HOST:PORT",
        default_value = "unix:zebra-rs/vty"
    )]
    vty_socket: String,
}

// YANG schema directory search order:
//   1. `--yang-path` argument, if the path exists
//   2. `~/.zebra-rs/yang`, if it exists
//   3. `/usr/share/zebra-rs/yang`, if it exists (`make install` + .deb layout)
// Returns `None` if none resolve, which causes startup to abort.
fn yang_path(arg: &Arg) -> Option<String> {
    if !arg.yang_path.is_empty() {
        let path = Path::new(&arg.yang_path);
        if path.exists() {
            return Some(path.to_string_lossy().to_string());
        }
    }
    if let Some(mut home_dir) = dirs::home_dir() {
        home_dir.push(".zebra-rs");
        home_dir.push("yang");
        if home_dir.exists() {
            return Some(home_dir.to_string_lossy().to_string());
        }
    }
    let path = Path::new("/usr/share/zebra-rs/yang");
    if path.exists() {
        Some(path.to_string_lossy().to_string())
    } else {
        None
    }
}

fn daemonize() -> anyhow::Result<()> {
    // Preserve the original cwd in the daemonized child so relative paths for
    // --yang-path or --pid-file still resolve the same way they would in
    // foreground mode.
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    Daemonize::new()
        .working_directory(cwd)
        // The daemonize crate defaults to umask 0o027, which makes a
        // root daemon's pid file (and log files) mode 0640 — unreadable
        // by unprivileged tooling. The BDD harness reads the pid file as
        // the test user to stop the daemon at teardown, so 0o027 made
        // every teardown silently skip the kill and leak the daemon.
        // Use the conventional 0o022 to match foreground behavior.
        .umask(0o022)
        .start()
        .map_err(|e| anyhow::anyhow!("Failed to daemonize: {}", e))
}

fn write_pid_file(path: &str) -> anyhow::Result<()> {
    std::fs::write(path, format!("{}\n", std::process::id()))
        .map_err(|e| anyhow::anyhow!("Failed to write PID to {}: {}", path, e))
}

/// Hard RLIMIT_NOFILE requested at startup when the process is
/// privileged enough to raise hard limits (root or CAP_SYS_RESOURCE).
const NOFILE_TARGET: libc::rlim_t = 1_048_576;

/// macOS `OPEN_MAX` (<sys/syslimits.h>): the kernel rejects a soft
/// RLIMIT_NOFILE above this with EINVAL even when the hard limit is
/// RLIM_INFINITY. Not exposed by the libc crate for apple targets.
#[cfg(target_os = "macos")]
const MACOS_OPEN_MAX: libc::rlim_t = 10_240;

fn raise_fd_limit() -> std::io::Result<(libc::rlim_t, libc::rlim_t)> {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit/setrlimit only read or fill the rlimit struct
    // passed by pointer.
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if rlim.rlim_max < NOFILE_TARGET {
            let want = libc::rlimit {
                rlim_cur: NOFILE_TARGET,
                rlim_max: NOFILE_TARGET,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &want) == 0 {
                rlim = want;
            }
        }
        #[cfg(target_os = "macos")]
        let soft = rlim.rlim_max.min(MACOS_OPEN_MAX);
        #[cfg(not(target_os = "macos"))]
        let soft = rlim.rlim_max;
        if soft > rlim.rlim_cur {
            let want = libc::rlimit {
                rlim_cur: soft,
                rlim_max: rlim.rlim_max,
            };
            if libc::setrlimit(libc::RLIMIT_NOFILE, &want) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            rlim.rlim_cur = soft;
        }
    }
    Ok((rlim.rlim_cur, rlim.rlim_max))
}

/// Say why the start failed: in the log, and on standard error.
///
/// After `--daemon` standard error is `/dev/null`, and whoever started the
/// daemon was told that all went well the moment it went to the
/// background. The log is then the one place left where the reason can be
/// read, which is why `main` sets the log up before anything else that can
/// fail in the background. A daemon that found its vty address taken used
/// to exit without a line anywhere.
fn report_start_failure(e: &anyhow::Error) {
    tracing::error!("zebra-rs failed to start: {e:#}");
    eprintln!("zebra-rs: {e:#}");
}

/// [`report_start_failure`], and exit.
fn start_failed(e: &anyhow::Error) -> ! {
    report_start_failure(e);
    std::process::exit(1);
}

fn main() {
    let arg = Arg::parse();

    // Offline modes: the schema alone, before any daemon state.
    if arg.dump_schema || arg.check_config.is_some() {
        if let Err(e) = config::yang_path_given(&arg.yang_path) {
            eprintln!("zebra-rs: {e:#}");
            std::process::exit(config::OFFLINE_EXIT_ERROR);
        }
        let Some(yang_path) = yang_path(&arg) else {
            eprintln!("zebra-rs: Can't find YANG load path");
            std::process::exit(config::OFFLINE_EXIT_ERROR);
        };
        let code = match &arg.check_config {
            Some(file) => config::check_config(yang_path, &arg.feature, file, arg.check_format),
            None => config::dump_schema(yang_path, &arg.feature),
        };
        std::process::exit(code);
    }

    // Daemonize before building the tokio runtime. A failure of it is
    // still said on the terminal: what can fail in there comes before the
    // standard streams are redirected.
    if arg.daemon {
        daemonize().unwrap_or_else(|e| {
            eprintln!("zebra-rs: {e:#}");
            std::process::exit(1);
        });
    }

    // The log first: every failure from here on goes through
    // `start_failed`. After the fork, so that a syslog record carries the
    // daemon's process ID and not that of the process that started it.
    let log_config = logging_config(&arg.log_output, &arg.log_file, &arg.log_format);
    tracing_set(arg.daemon, Some(log_config));

    if let Some(ref path) = arg.pid_file {
        write_pid_file(path).unwrap_or_else(|e| start_failed(&e));
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| start_failed(&e.into()));

    // `run` returns an error only from the start: once the daemon is up it
    // stays in the configuration manager's event loop. The exit is taken
    // in here, with the runtime still up, so that it does not wait for
    // whatever the start had already set going.
    rt.block_on(async {
        if let Err(e) = run(arg).await {
            start_failed(&e);
        }
    });
}

async fn run(arg: Arg) -> anyhow::Result<()> {
    let Some(yang_path) = yang_path(&arg) else {
        anyhow::bail!("Can't find YANG load path");
    };

    if let Err(e) = raise_fd_limit() {
        tracing::warn!("failed to raise file descriptor limit: {}", e);
    }

    #[cfg(target_os = "linux")]
    fib::netlink::handle::set_claim_main_bgp(arg.claim_main_bgp);
    let mut rib = Rib::new(arg.no_nhid)?;
    rib.leftover_sweep_time = std::time::Duration::from_secs(arg.leftover_sweep_time);
    // `--feature sonic`: the VRF devices of the namespace are SONiC's
    // (vrfmgrd's, and the management VRF of the host's network
    // configuration). zebra-rs uses them and makes, removes and sweeps
    // none.
    rib.vrf_devices_foreign = config::feature_enabled(&arg.feature, "zebra-features", "sonic");
    // With `--feature insomnia` zebra-rs is the configuration owner of the
    // whole box, and `system hostname` names the system itself rather than
    // only the daemon (docs/design/system-hostname.md).
    if config::feature_enabled(&arg.feature, "zebra-features", "insomnia") {
        rib.system_hostname = Some(rib::hostname::SystemHostname::from_env());
    }

    // With `--feature sdplane` the data plane reads the kernel's routes
    // by device: a cross-connect SID is installed on the interface its
    // next hop is on (`Rib::cross_connect_ifindex`).
    rib.sdplane = config::feature_enabled(&arg.feature, "zebra-features", "sdplane");

    let policy = Policy::new();

    let config = ConfigManager::new(
        yang_path,
        arg.feature.clone(),
        arg.config_file.clone(),
        rib.tx.clone(),
        rib.inbound_tx.clone(),
        policy.tx.clone(),
        rib.label_space.clone(),
    )?;

    // The RPKI task takes the VRFs from the RIB (a cache can be reached
    // through one) and the key chains of its caches from the policy
    // task.
    let (rpki_rib, rpki_rib_rx) = config.subscribe_to_rib("rpki");
    let rpki = rpki::Rpki::new(rpki_rib, rpki_rib_rx, policy.tx.clone());
    *config.rpki.borrow_mut() = Some(rpki.handle());
    config.subscribe("rib", rib.cm.tx.clone());
    config.subscribe("policy", policy.cm.tx.clone());
    config.subscribe("rpki", rpki.cm.tx.clone());
    config.subscribe_show("rib", rib.show.tx.clone());
    config.subscribe_show("policy", policy.show.tx.clone());
    config.subscribe_show("rpki", rpki.show.tx.clone());

    let cli = Cli::new(config.tx.clone(), config.config_db_writer.clone());

    let vty_addr = config::VtyAddr::parse(&arg.vty_socket)?;

    config::serve(cli, vty_addr)?;

    policy::serve(policy);

    rpki::serve(rpki);

    rib::serve(rib);

    // Background drainer for Lua scripts' non-blocking side-effects
    // (sideeffect.nft → nftables). Must run inside the tokio runtime.
    #[cfg(feature = "lua")]
    script::sideeffect::spawn_drainer();

    tracing::info!("zebra-rs started");

    // Name servers a run before this one left with the system resolver
    // are taken back when the leftover time is over, unless learned
    // again by then: also by a run whose configuration has no source of
    // name servers any more, so before the configuration is read.
    config
        .leftover_sweep_time
        .set(std::time::Duration::from_secs(arg.leftover_sweep_time));
    config::resume_resolver(&config);

    config::event_loop(config).await;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_failure_is_an_error_in_the_log() {
        let e = anyhow::anyhow!("abstract VTY socket '@zebra-rs/vty' is already in use.");
        let logged = test_log::logs(|| report_start_failure(&e));
        assert_eq!(
            logged,
            "ERROR zebra-rs failed to start: abstract VTY socket '@zebra-rs/vty' is already in use.\n"
        );
    }

    /// With every cause of the error, on the one line (`{:#}`): the
    /// outermost message says what failed, the ones under it why.
    #[test]
    fn a_start_failure_is_logged_with_its_cause() {
        let e = anyhow::anyhow!("Permission denied (os error 13)")
            .context("Failed to write PID to /run/zebra-rs.pid");
        let logged = test_log::logs(|| report_start_failure(&e));
        assert_eq!(
            logged,
            "ERROR zebra-rs failed to start: Failed to write PID to /run/zebra-rs.pid: Permission denied (os error 13)\n"
        );
    }
}
