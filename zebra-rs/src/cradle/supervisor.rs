//! Child-process lifecycle for the managed cradle engine: adopt-or-spawn,
//! restart with backoff, graceful stop, and log forwarding. Engine
//! availability transitions are reported to the [`super::inst`] task as
//! [`EngineEvent`]s, which drive the port reconcile (a fresh engine has
//! empty maps, so every port must be re-applied).
//!
//! An external engine (`system cradle enabled` alone) gets [`run_external`]
//! instead: it is never spawned and never killed. The same events come
//! from probing with `system cradle probe`; without it the engine is
//! reported up once and that is all.

use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::mpsc::UnboundedSender;
use tokio::sync::watch;
use tokio::time::Instant;
use tracing::{info, warn};

use crate::fib::cradle::EngineProbe;

/// Engine availability, as observed by the supervisor loop. Consumers must
/// treat both as idempotent (`Down` may arrive for an engine that never
/// went `Up`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineEvent {
    /// The engine answers its gRPC API (spawned child became ready, a
    /// running instance was adopted, or an external engine started
    /// answering or restarted).
    Up {
        /// The child's pid when we spawned it; `None` for an adopted
        /// instance or an external engine (not ours — we only probe it).
        pid: Option<u32>,
        adopted: bool,
    },
    /// The engine is gone (child exited, adopted instance or external
    /// engine stopped answering, or the supervisor is stopping).
    Down,
}

/// Binary resolution override for the engine.
const BIN_ENV: &str = "ZEBRA_CRADLE_BIN";
/// Liveness-probe cadence for an adopted (externally-started) engine.
const PROBE_INTERVAL: Duration = Duration::from_secs(5);
/// Probe cadence for an external engine, while waiting for it and while it
/// is up alike: one cheap unary call, and the only thing that notices the
/// engine starting or restarting.
const EXTERNAL_PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// Readiness-probe cadence for a just-spawned child (it loads the eBPF
/// object before serving gRPC).
const READY_INTERVAL: Duration = Duration::from_millis(500);
/// Respawn backoff bounds; reset after a run this long counts as healthy.
const BACKOFF_MIN: Duration = Duration::from_secs(1);
const BACKOFF_MAX: Duration = Duration::from_secs(30);
const HEALTHY_RESET: Duration = Duration::from_secs(60);
/// Grace period between SIGTERM and SIGKILL on stop.
const STOP_GRACE: Duration = Duration::from_secs(5);

/// Resolve the cradle binary: `$ZEBRA_CRADLE_BIN`, else the dev install
/// (`~/.zebra/bin/cradle`), else the packaged location (`/usr/bin/cradle`,
/// where the cradle-rs deb installs it).
fn resolve_bin() -> PathBuf {
    if let Some(p) = std::env::var_os(BIN_ENV) {
        return PathBuf::from(p);
    }
    if let Some(home) = std::env::var_os("HOME") {
        let dev = PathBuf::from(home).join(".zebra/bin/cradle");
        if dev.exists() {
            return dev;
        }
    }
    PathBuf::from("/usr/bin/cradle")
}

/// Is a cradle gRPC server answering on `endpoint`?
async fn probe(endpoint: &str) -> bool {
    crate::fib::cradle::probe_endpoint(endpoint).await
}

/// Strip ANSI escape sequences (CSI/OSC/two-byte) from a relayed engine log
/// line. The engine colorizes even into a pipe, and our own subscriber
/// escapes embedded control bytes (tracing-subscriber >= 0.3.20), which
/// would otherwise land in the log as literal `\x1b[2m...` noise.
fn strip_ansi(line: &str) -> std::borrow::Cow<'_, str> {
    if !line.contains('\x1b') {
        return std::borrow::Cow::Borrowed(line);
    }
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        if c != '\x1b' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('[') => {
                // CSI: parameter/intermediate bytes, then one final byte.
                for c in chars.by_ref() {
                    if ('\x40'..='\x7e').contains(&c) {
                        break;
                    }
                }
            }
            Some(']') => {
                // OSC: terminated by BEL or ST (ESC \).
                let mut prev_esc = false;
                for c in chars.by_ref() {
                    if c == '\x07' || (prev_esc && c == '\\') {
                        break;
                    }
                    prev_esc = c == '\x1b';
                }
            }
            // Two-byte escape: the consumed byte is the whole sequence.
            _ => {}
        }
    }
    std::borrow::Cow::Owned(out)
}

/// Spawn `cradle serve --grpc <endpoint>` with its lifetime bound to ours:
/// `kill_on_drop` (SIGKILL if the handle is dropped) plus
/// `PR_SET_PDEATHSIG=SIGTERM` (the kernel signals the child even if zebra-rs
/// is SIGKILLed), so no root engine process can leak past the daemon.
/// stdout/stderr are piped into zebra-rs tracing under the `cradle` target.
fn spawn_child(bin: &PathBuf, endpoint: &str, ebpf_mode: Option<&str>) -> std::io::Result<Child> {
    let mut cmd = Command::new(bin);
    cmd.args(["serve", "--grpc", endpoint]);
    // Single-hook benchmark mode: restrict the engine to plain IPv4 L3
    // forwarding through one hook (docs/design/xdp-tc-fast-path.md).
    if let Some(mode) = ebpf_mode {
        cmd.args(["--ebpf-mode", mode]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let mut child = cmd.spawn()?;
    if let Some(out) = child.stdout.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(out).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                info!(target: "cradle", "{}", strip_ansi(&line));
            }
        });
    }
    if let Some(err) = child.stderr.take() {
        tokio::spawn(async move {
            let mut lines = BufReader::new(err).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                warn!(target: "cradle", "{}", strip_ansi(&line));
            }
        });
    }
    Ok(child)
}

/// SIGTERM the child (cradle handles it and detaches cleanly), escalate to
/// SIGKILL after [`STOP_GRACE`], and reap it.
async fn graceful_stop(mut child: Child) {
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(pid as libc::pid_t, libc::SIGTERM);
        }
        if tokio::time::timeout(STOP_GRACE, child.wait()).await.is_ok() {
            return;
        }
        warn!("cradle: engine ignored SIGTERM for {STOP_GRACE:?}; killing");
    }
    let _ = child.kill().await;
}

/// The supervisor loop for one endpoint. Adopt-or-spawn, then hold: an
/// adopted engine is probed for liveness (and never killed — it isn't
/// ours); a spawned child is probed until ready, then waited on and
/// respawned with backoff. Exits when `shutdown` flips, stopping only a
/// child we spawned. Every path that leaves the engine unusable sends
/// [`EngineEvent::Down`] (idempotently) so the port reconcile resets.
pub(crate) async fn run(
    endpoint: String,
    ebpf_mode: Option<String>,
    mut shutdown: watch::Receiver<bool>,
    events: UnboundedSender<EngineEvent>,
) {
    let mut backoff = BACKOFF_MIN;
    loop {
        if *shutdown.borrow() {
            return;
        }
        // Adopt an engine already listening there (an operator- or
        // harness-started cradle; spawning a second one would just fail to
        // bind the endpoint). If it dies later, fall through and spawn.
        if probe(&endpoint).await {
            info!("cradle: adopting already-running engine at {endpoint}");
            let _ = events.send(EngineEvent::Up {
                pid: None,
                adopted: true,
            });
            loop {
                tokio::select! {
                    _ = shutdown.changed() => {
                        let _ = events.send(EngineEvent::Down);
                        return;
                    }
                    _ = tokio::time::sleep(PROBE_INTERVAL) => {
                        if !probe(&endpoint).await {
                            warn!("cradle: adopted engine at {endpoint} stopped answering");
                            let _ = events.send(EngineEvent::Down);
                            break;
                        }
                    }
                }
            }
            backoff = BACKOFF_MIN;
        }
        let bin = resolve_bin();
        let started = Instant::now();
        match spawn_child(&bin, &endpoint, ebpf_mode.as_deref()) {
            Ok(mut child) => {
                info!(
                    "cradle: spawned engine {} (pid {:?}) serving {endpoint}",
                    bin.display(),
                    child.id()
                );
                // Probe until the engine serves its API (readiness), then
                // hold until it exits or we are asked to stop.
                let mut ready = false;
                let status = loop {
                    tokio::select! {
                        _ = shutdown.changed() => {
                            graceful_stop(child).await;
                            let _ = events.send(EngineEvent::Down);
                            info!("cradle: engine stopped (system ebpf disabled)");
                            return;
                        }
                        status = child.wait() => break status,
                        _ = tokio::time::sleep(READY_INTERVAL), if !ready => {
                            if probe(&endpoint).await {
                                ready = true;
                                info!("cradle: engine ready at {endpoint}");
                                let _ = events.send(EngineEvent::Up {
                                    pid: child.id(),
                                    adopted: false,
                                });
                            }
                        }
                    }
                };
                let _ = events.send(EngineEvent::Down);
                warn!("cradle: engine exited ({status:?}); respawning in {backoff:?}");
                if started.elapsed() >= HEALTHY_RESET {
                    backoff = BACKOFF_MIN;
                }
            }
            Err(e) => {
                warn!(
                    "cradle: spawning {} failed: {e}; retrying in {backoff:?} \
                     (set {BIN_ENV} or install cradle)",
                    bin.display()
                );
            }
        }
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(BACKOFF_MAX);
    }
}

/// The `Up` of an external engine: no pid, since it is not ours.
const EXTERNAL_UP: EngineEvent = EngineEvent::Up {
    pid: None,
    adopted: true,
};

/// The supervisor loop for an external engine at one endpoint — one that is
/// not ours to start or stop, such as VPP serving the cradle API from a
/// plugin. It never spawns a process and never kills one. With `probe`
/// (`system cradle probe`) it probes the endpoint, see [`watch_external`]
/// for the events; without, it takes the engine to be there, see
/// [`assume_external`].
pub(crate) async fn run_external(
    endpoint: String,
    probe: bool,
    shutdown: watch::Receiver<bool>,
    events: UnboundedSender<EngineEvent>,
) {
    if probe {
        let probe = || crate::fib::cradle::probe_engine(&endpoint);
        watch_external(&endpoint, probe, shutdown, events).await;
    } else {
        assume_external(shutdown, events).await;
    }
}

/// [`run_external`] without a probe: the engine is reported `Up` once, at
/// the start, so that its ports are attached and the FIB mirror is replayed
/// into it, and `Down` only when `shutdown` flips. Nothing is dialed here,
/// so an engine that is slow to answer is never mistaken for a dead one —
/// and one that restarts is not noticed either.
async fn assume_external(
    mut shutdown: watch::Receiver<bool>,
    events: UnboundedSender<EngineEvent>,
) {
    let _ = events.send(EXTERNAL_UP);
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
    let _ = events.send(EngineEvent::Down);
}

/// [`run_external`] over any `probe`. Sends [`EngineEvent::Up`] when the
/// engine starts answering and [`EngineEvent::Down`] when it stops; an
/// engine that answers as another instance than on the previous probe
/// restarted in between, which is a `Down` then an `Up`, so it too gets its
/// ports and the FIB mirror replayed. An engine that reports no instance id
/// is only ever answering or not. Probes every [`EXTERNAL_PROBE_INTERVAL`]
/// until `shutdown` flips, then reports a still-up engine `Down`.
async fn watch_external<P, F>(
    endpoint: &str,
    mut probe: P,
    mut shutdown: watch::Receiver<bool>,
    events: UnboundedSender<EngineEvent>,
) where
    P: FnMut() -> F,
    F: Future<Output = Option<EngineProbe>>,
{
    const UP: EngineEvent = EXTERNAL_UP;
    // The instance last reported `Up`; `None` while the engine is down.
    let mut up: Option<EngineProbe> = None;
    while !*shutdown.borrow() {
        // A stop does not wait out a probe of an engine that hangs.
        let seen = tokio::select! {
            _ = shutdown.changed() => break,
            seen = probe() => seen,
        };
        match (up, seen) {
            (None, Some(_)) => {
                info!("cradle: external engine at {endpoint} is answering");
                let _ = events.send(UP);
            }
            (Some(_), None) => {
                warn!("cradle: external engine at {endpoint} stopped answering");
                let _ = events.send(EngineEvent::Down);
            }
            (Some(was), Some(now)) if was != now => {
                warn!("cradle: external engine at {endpoint} restarted");
                let _ = events.send(EngineEvent::Down);
                let _ = events.send(UP);
            }
            _ => {}
        }
        up = seen;
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tokio::time::sleep(EXTERNAL_PROBE_INTERVAL) => {}
        }
    }
    if up.is_some() {
        let _ = events.send(EngineEvent::Down);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::sync::mpsc::{self, UnboundedReceiver};
    use tokio::task::JoinHandle;

    use super::*;

    const UP: EngineEvent = EngineEvent::Up {
        pid: None,
        adopted: true,
    };
    const DOWN: EngineEvent = EngineEvent::Down;

    /// An engine that answers, reporting `instance` as its id if it has one.
    fn answering(instance: Option<u64>) -> Option<EngineProbe> {
        Some(EngineProbe { instance })
    }

    /// [`watch_external`] running over a scripted engine, under a paused
    /// clock.
    struct Watched {
        /// What the next probe sees; `None` = nothing answers.
        engine: Arc<Mutex<Option<EngineProbe>>>,
        events: UnboundedReceiver<EngineEvent>,
        shutdown: watch::Sender<bool>,
        task: JoinHandle<()>,
    }

    impl Watched {
        /// Start the loop against an engine that is not there. It probes at
        /// once and then every interval; returning half an interval later
        /// puts each [`Self::probe`] between two of the loop's probes.
        async fn start() -> Self {
            let engine = Arc::new(Mutex::new(None));
            let (events_tx, events) = mpsc::unbounded_channel();
            let (shutdown, shutdown_rx) = watch::channel(false);
            let probed = engine.clone();
            let task = tokio::spawn(async move {
                let probe = || std::future::ready(*probed.lock().unwrap());
                watch_external("test", probe, shutdown_rx, events_tx).await;
            });
            tokio::time::sleep(EXTERNAL_PROBE_INTERVAL / 2).await;
            let mut watched = Self {
                engine,
                events,
                shutdown,
                task,
            };
            assert_eq!(watched.sent(), vec![], "no engine yet: nothing to report");
            watched
        }

        /// The events sent since the last call.
        fn sent(&mut self) -> Vec<EngineEvent> {
            std::iter::from_fn(|| self.events.try_recv().ok()).collect()
        }

        /// Let exactly one probe see the engine as `engine`; the events it
        /// sent.
        async fn probe(&mut self, engine: Option<EngineProbe>) -> Vec<EngineEvent> {
            *self.engine.lock().unwrap() = engine;
            tokio::time::sleep(EXTERNAL_PROBE_INTERVAL).await;
            self.sent()
        }

        /// Stop the loop; the events it sent on the way out.
        async fn stop(mut self) -> Vec<EngineEvent> {
            self.shutdown.send(true).unwrap();
            (&mut self.task).await.unwrap();
            self.sent()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_external_engine_is_up_once_it_answers() {
        let mut w = Watched::start().await;
        assert_eq!(w.probe(None).await, vec![], "still waiting");
        assert_eq!(w.probe(answering(Some(1))).await, vec![UP]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_external_engine_is_down_when_it_stops_answering() {
        let mut w = Watched::start().await;
        assert_eq!(w.probe(answering(Some(1))).await, vec![UP]);
        assert_eq!(w.probe(None).await, vec![DOWN]);
        assert_eq!(w.probe(None).await, vec![], "down is reported once");
        // The loop never gives up on the endpoint: the engine comes back.
        assert_eq!(w.probe(answering(Some(2))).await, vec![UP]);
    }

    /// A restart that fits between two probes never shows as an unanswered
    /// probe; the new instance id gives it away.
    #[tokio::test(start_paused = true)]
    async fn another_instance_id_is_a_restart() {
        let mut w = Watched::start().await;
        assert_eq!(w.probe(answering(Some(1))).await, vec![UP]);
        assert_eq!(w.probe(answering(Some(2))).await, vec![DOWN, UP]);
        assert_eq!(w.probe(answering(Some(2))).await, vec![]);
        // An engine that starts or stops reporting an id is another one too.
        assert_eq!(w.probe(answering(None)).await, vec![DOWN, UP]);
        assert_eq!(w.probe(answering(Some(3))).await, vec![DOWN, UP]);
    }

    #[tokio::test(start_paused = true)]
    async fn the_same_instance_id_is_no_event() {
        let mut w = Watched::start().await;
        assert_eq!(w.probe(answering(Some(1))).await, vec![UP]);
        for _ in 0..5 {
            assert_eq!(w.probe(answering(Some(1))).await, vec![]);
        }
    }

    /// The eBPF cradle daemon reports no instance id: it is only ever
    /// answering or not, as an adopted engine is.
    #[tokio::test(start_paused = true)]
    async fn an_engine_without_an_instance_id_is_only_up_or_down() {
        let mut w = Watched::start().await;
        assert_eq!(w.probe(answering(None)).await, vec![UP]);
        for _ in 0..5 {
            assert_eq!(w.probe(answering(None)).await, vec![]);
        }
        assert_eq!(w.probe(None).await, vec![DOWN]);
        assert_eq!(w.probe(answering(None)).await, vec![UP]);
    }

    #[tokio::test(start_paused = true)]
    async fn stopping_the_loop_reports_an_up_engine_down() {
        let mut w = Watched::start().await;
        assert_eq!(w.probe(answering(Some(1))).await, vec![UP]);
        assert_eq!(w.stop().await, vec![DOWN]);

        let w = Watched::start().await;
        assert_eq!(w.stop().await, vec![], "it never went up");
    }

    /// Without a probe the engine is up from the start until the loop is
    /// stopped, and nothing else is ever said of it.
    #[tokio::test(start_paused = true)]
    async fn an_unprobed_engine_is_up_until_the_loop_stops() {
        let (events_tx, mut events) = mpsc::unbounded_channel();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let task = tokio::spawn(assume_external(shutdown_rx, events_tx));
        assert_eq!(events.recv().await, Some(UP));
        tokio::time::sleep(EXTERNAL_PROBE_INTERVAL * 60).await;
        assert!(events.try_recv().is_err(), "it is never declared down");
        shutdown.send(true).unwrap();
        task.await.unwrap();
        assert_eq!(events.recv().await, Some(DOWN));
    }

    /// A probe of an engine that hangs takes its whole budget; a stop does
    /// not wait for it.
    #[tokio::test(start_paused = true)]
    async fn stopping_the_loop_does_not_wait_for_a_probe() {
        let (events_tx, mut events) = mpsc::unbounded_channel();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let hung = std::future::pending::<Option<EngineProbe>>;
        let task = tokio::spawn(watch_external("test", hung, shutdown_rx, events_tx));
        tokio::time::sleep(EXTERNAL_PROBE_INTERVAL / 2).await;
        shutdown.send(true).unwrap();
        tokio::time::timeout(EXTERNAL_PROBE_INTERVAL, task)
            .await
            .expect("the loop stops while its probe is in flight")
            .unwrap();
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn strip_ansi_plain_line_is_borrowed() {
        let line = "port enp0s6: derived v4 192.168.10.1/24 (vrf 0)";
        assert!(matches!(
            strip_ansi(line),
            std::borrow::Cow::Borrowed(s) if s == line
        ));
    }

    #[test]
    fn strip_ansi_removes_sgr_colors() {
        let line = "\x1b[2m2026-07-11T23:02:57.671010Z\x1b[0m \x1b[32m INFO\x1b[0m \
                    \x1b[2mcradle::l7\x1b[0m\x1b[2m:\x1b[0m L7 proxy listening";
        assert_eq!(
            strip_ansi(line),
            "2026-07-11T23:02:57.671010Z  INFO cradle::l7: L7 proxy listening"
        );
    }

    #[test]
    fn strip_ansi_removes_csi_with_params_osc_and_two_byte() {
        assert_eq!(strip_ansi("a\x1b[1;31mb\x1b[Kc"), "abc");
        assert_eq!(strip_ansi("a\x1b]0;title\x07b"), "ab");
        assert_eq!(strip_ansi("a\x1b]0;title\x1b\\b"), "ab");
        assert_eq!(strip_ansi("a\x1bMb"), "ab");
        assert_eq!(strip_ansi("trailing\x1b["), "trailing");
    }
}
