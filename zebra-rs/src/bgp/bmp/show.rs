//! `show bgp bmp` — the targets and their sessions, and the VRFs that
//! report to them.

use std::fmt::Write;
use std::time::{Duration, Instant};

use bmp_packet::{
    TYPE_INITIATION, TYPE_PEER_DOWN, TYPE_PEER_UP, TYPE_ROUTE_MONITORING, TYPE_STATISTICS_REPORT,
    TYPE_TERMINATION,
};
use serde::Serialize;

use crate::bgp::inst::Bgp;
use crate::config::Args;

use super::adj_rib_out;
use super::config::{BmpFamily, BmpView};
use super::event::BmpScope;
use super::target::{TargetHandle, TargetState};

#[derive(Debug, Serialize, PartialEq, Eq)]
struct SentJson {
    initiation: u64,
    termination: u64,
    peer_up: u64,
    peer_down: u64,
    route_monitoring: u64,
    statistics_report: u64,
    octets: u64,
}

/// The Statistics Reports of a target that is sent them.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct StatsJson {
    /// Seconds between two rounds.
    interval: u32,
    /// Rounds that were due and not sent.
    skipped: u64,
}

/// What of one family the target is shown.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct MonitorJson {
    afi_safi: &'static str,
    views: Vec<&'static str>,
}

/// The initial dump of a RIB on the session that is up.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct DumpJson {
    /// `running` or `complete`.
    dump: &'static str,
    /// Routes the initial dump has sent.
    dumped: u64,
}

impl DumpJson {
    fn new(running: bool, dumped: u64) -> Self {
        DumpJson {
            dump: if running { "running" } else { "complete" },
            dumped,
        }
    }
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct LastCloseJson {
    /// Seconds since.
    ago: u64,
    reason: String,
}

/// One target. Times are whole seconds.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct TargetJson {
    name: String,
    state: &'static str,
    /// Seconds in `state`.
    state_for: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_address: Option<String>,
    /// The session's own endpoint on this router, while it is up.
    #[serde(skip_serializing_if = "Option::is_none")]
    local: Option<String>,
    min_retry: u32,
    max_retry: u32,
    /// Seconds until the next connection attempt, while waiting for one.
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_in: Option<u64>,
    sessions: u64,
    failed_connects: u64,
    overruns: u64,
    queued: usize,
    /// The most events the queue of the session that is up has held at
    /// once, and the bound past which the session is reset.
    queue_peak: usize,
    queue_limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_close: Option<LastCloseJson>,
    monitor: Vec<MonitorJson>,
    /// The Adj-RIBs-In, before and after policy together.
    #[serde(skip_serializing_if = "Option::is_none")]
    adj_rib_in: Option<DumpJson>,
    /// The Adj-RIBs-Out.
    #[serde(skip_serializing_if = "Option::is_none")]
    adj_rib_out: Option<DumpJson>,
    /// The families whose Adj-RIBs-Out the target is shown and the BGP
    /// task does not hold: an egress task does, and they are not sent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    adj_rib_out_not_sent: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    loc_rib: Option<DumpJson>,
    #[serde(skip_serializing_if = "Option::is_none")]
    statistics: Option<StatsJson>,
    sent: SentJson,
}

/// A VRF that is configured to report to a target.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct VrfJson {
    name: String,
    /// The peer type its neighbors are reported with (RFC 7854 §4.2):
    /// 1 with the VRF's route distinguisher, 2 with its kernel table.
    /// Absent when the VRF has neither, and is not reported.
    #[serde(skip_serializing_if = "Option::is_none")]
    peer_type: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    distinguisher: Option<String>,
    /// Established sessions of the VRF reported with a Peer Up.
    peers_up: usize,
    /// The targets it reports to.
    targets: Vec<String>,
    /// The names it is configured with that no target has.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    no_such_target: Vec<String>,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct BmpJson {
    /// Established sessions of the default instance reported, or to be
    /// reported, with a Peer Up.
    peers_up: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    vrfs: Vec<VrfJson>,
    targets: Vec<TargetJson>,
}

/// The VRFs that are configured to report to a target, each as its task
/// reports: a VRF with `bmp target` and no task yet is not among them.
fn vrfs_json(bgp: &Bgp) -> Vec<VrfJson> {
    bgp.vrf_registry
        .iter()
        .filter_map(|(name, handle)| {
            let cfg = bgp.vrfs.get(name).filter(|c| !c.bmp_targets.is_empty())?;
            let (targets, no_such_target) = cfg
                .bmp_targets
                .iter()
                .cloned()
                .partition(|target| bgp.bmp.targets.contains_key(target));
            // A VRF that cannot be reported is listed all the same: the
            // line says why nothing of it reaches the station.
            let distinguisher = handle.bmp_scope.and_then(|scope| match scope {
                BmpScope::Global => None,
                BmpScope::Rd(_) => handle.rd.map(|rd| rd.to_string()),
                BmpScope::Local(table) => Some(table.to_string()),
            });
            Some(VrfJson {
                name: name.clone(),
                peer_type: handle.bmp_scope.map(|scope| u8::from(scope.peer_type())),
                distinguisher,
                peers_up: handle
                    .bmp_peers_up
                    .load(std::sync::atomic::Ordering::Relaxed),
                targets,
                no_such_target,
            })
        })
        .collect()
}

fn render_vrf(buf: &mut String, vrf: &VrfJson) -> std::fmt::Result {
    write!(buf, "VRF {}: ", vrf.name)?;
    match (vrf.peer_type, &vrf.distinguisher) {
        (Some(peer_type), Some(distinguisher)) => {
            write!(buf, "{} peers reported up", vrf.peers_up)?;
            if vrf.targets.is_empty() {
                write!(buf, ", to no target")?;
            } else {
                write!(buf, " to {}", vrf.targets.join(", "))?;
            }
            write!(
                buf,
                ", as peer type {peer_type} with distinguisher {distinguisher}"
            )?;
        }
        _ => write!(
            buf,
            "not reported, it has no route distinguisher and no kernel device"
        )?,
    }
    if !vrf.no_such_target.is_empty() {
        write!(buf, "; no target named {}", vrf.no_such_target.join(", "))?;
    }
    writeln!(buf)
}

fn target_json(name: &str, target: &TargetHandle, now: Instant) -> TargetJson {
    let status = target.shared.status();
    let since = |at: Instant| now.saturating_duration_since(at).as_secs();
    TargetJson {
        name: name.to_string(),
        state: status.state.as_str(),
        state_for: status.since.map_or(0, since),
        address: target.config.address.map(|a| a.to_string()),
        port: target.config.port,
        source_address: target.config.source_address.map(|a| a.to_string()),
        local: status.local.map(|a| a.to_string()),
        min_retry: target.config.min_retry,
        max_retry: target.config.max_retry,
        retry_in: status
            .retry_at
            .filter(|_| status.state == TargetState::Waiting)
            .map(|at| at.saturating_duration_since(now).as_secs()),
        sessions: status.sessions,
        failed_connects: status.failures,
        overruns: target.overruns(),
        queued: target.queued(),
        queue_peak: target.queue_peak().0,
        queue_limit: target.queue_peak().1,
        last_close: status.last_close.map(|(at, reason)| LastCloseJson {
            ago: since(at),
            reason,
        }),
        monitor: target
            .config
            .monitored_names()
            .into_iter()
            .map(|(afi_safi, views)| MonitorJson {
                afi_safi,
                views: views.iter().map(BmpView::as_str).collect(),
            })
            .collect(),
        adj_rib_in: target
            .adj_in_dump()
            .map(|(running, dumped)| DumpJson::new(running, dumped)),
        adj_rib_out: target
            .adj_out_dump()
            .map(|(running, dumped)| DumpJson::new(running, dumped)),
        adj_rib_out_not_sent: target
            .config
            .families(BmpView::OutPost)
            .into_iter()
            .filter(|family| !adj_rib_out::held_here(*family))
            .map(BmpFamily::as_str)
            .collect(),
        loc_rib: target
            .loc_rib()
            .map(|loc_rib| DumpJson::new(loc_rib.dump.is_some(), loc_rib.dumped)),
        statistics: (target.config.stats_interval > 0).then_some(StatsJson {
            interval: target.config.stats_interval,
            skipped: target.stats_skipped(),
        }),
        sent: SentJson {
            initiation: target.shared.sent(TYPE_INITIATION),
            termination: target.shared.sent(TYPE_TERMINATION),
            peer_up: target.shared.sent(TYPE_PEER_UP),
            peer_down: target.shared.sent(TYPE_PEER_DOWN),
            route_monitoring: target.shared.sent(TYPE_ROUTE_MONITORING),
            statistics_report: target.shared.sent(TYPE_STATISTICS_REPORT),
            octets: target
                .shared
                .octets
                .load(std::sync::atomic::Ordering::Relaxed),
        },
    }
}

/// `1d02h03m`, `02:03:04`: as `show bgp summary` writes an uptime.
fn elapsed(seconds: u64) -> String {
    let d = Duration::from_secs(seconds);
    let (days, rest) = (d.as_secs() / 86_400, d.as_secs() % 86_400);
    let (h, m, s) = (rest / 3600, rest % 3600 / 60, rest % 60);
    if days > 0 {
        format!("{days}d{h:02}h{m:02}m")
    } else {
        format!("{h:02}:{m:02}:{s:02}")
    }
}

fn render(view: &BmpJson) -> Result<String, std::fmt::Error> {
    let mut buf = String::new();
    if view.targets.is_empty() {
        writeln!(buf, "No BMP target is configured")?;
        return Ok(buf);
    }
    writeln!(buf, "Peers reported up: {}", view.peers_up)?;
    for vrf in &view.vrfs {
        render_vrf(&mut buf, vrf)?;
    }
    for t in &view.targets {
        writeln!(buf)?;
        writeln!(buf, "BMP target {}", t.name)?;
        match t.retry_in {
            Some(retry_in) => writeln!(
                buf,
                "  State: {} for {}, next attempt in {} s",
                t.state,
                elapsed(t.state_for),
                retry_in
            )?,
            None => writeln!(buf, "  State: {} for {}", t.state, elapsed(t.state_for))?,
        }
        match (&t.address, t.port) {
            (Some(address), Some(port)) => {
                writeln!(buf, "  Monitoring station: {address} port {port}")?
            }
            (Some(address), None) => {
                writeln!(buf, "  Monitoring station: {address}, no port configured")?
            }
            (None, Some(port)) => writeln!(
                buf,
                "  Monitoring station: no address configured, port {port}"
            )?,
            (None, None) => writeln!(buf, "  Monitoring station: not configured")?,
        }
        if let Some(source) = &t.source_address {
            writeln!(buf, "  Source address: {source}")?;
        }
        if let Some(local) = &t.local {
            writeln!(buf, "  Local endpoint: {local}")?;
        }
        writeln!(buf, "  Retry: {} to {} seconds", t.min_retry, t.max_retry)?;
        writeln!(
            buf,
            "  Sessions: {} opened, {} failed connects, {} overruns",
            t.sessions, t.failed_connects, t.overruns
        )?;
        if let Some(last) = &t.last_close {
            writeln!(
                buf,
                "  Last close: {} ago, {}",
                elapsed(last.ago),
                last.reason
            )?;
        }
        if t.monitor.is_empty() {
            writeln!(buf, "  Monitoring: sessions only")?;
        } else {
            let monitored: Vec<String> = t
                .monitor
                .iter()
                .flat_map(|m| {
                    m.views
                        .iter()
                        .map(move |view| format!("{} {view}", m.afi_safi))
                })
                .collect();
            writeln!(buf, "  Monitoring: {}", monitored.join(", "))?;
        }
        if let Some(adj_rib_in) = &t.adj_rib_in {
            writeln!(
                buf,
                "  Adj-RIB-In: initial dump {}, {} routes",
                adj_rib_in.dump, adj_rib_in.dumped
            )?;
        }
        if let Some(adj_rib_out) = &t.adj_rib_out {
            writeln!(
                buf,
                "  Adj-RIB-Out: initial dump {}, {} routes",
                adj_rib_out.dump, adj_rib_out.dumped
            )?;
        }
        if !t.adj_rib_out_not_sent.is_empty() {
            writeln!(
                buf,
                "  Adj-RIB-Out: {} not sent, an egress task holds it",
                t.adj_rib_out_not_sent.join(", ")
            )?;
        }
        if let Some(loc_rib) = &t.loc_rib {
            writeln!(
                buf,
                "  Loc-RIB: initial dump {}, {} routes",
                loc_rib.dump, loc_rib.dumped
            )?;
        }
        if let Some(statistics) = &t.statistics {
            writeln!(
                buf,
                "  Statistics: every {} seconds, {} rounds skipped",
                statistics.interval, statistics.skipped
            )?;
        }
        writeln!(
            buf,
            "  Sent: {} initiation, {} peer up, {} peer down, {} route monitoring, \
             {} statistics report, {} termination, {} octets",
            t.sent.initiation,
            t.sent.peer_up,
            t.sent.peer_down,
            t.sent.route_monitoring,
            t.sent.statistics_report,
            t.sent.termination,
            t.sent.octets
        )?;
        if t.queue_limit == 0 {
            writeln!(buf, "  Queued: {}", t.queued)?;
        } else {
            writeln!(
                buf,
                "  Queued: {}, at most {} of {}",
                t.queued, t.queue_peak, t.queue_limit
            )?;
        }
    }
    Ok(buf)
}

/// `show bgp bmp`
pub fn show_bgp_bmp(bgp: &Bgp, _args: Args, json: bool) -> Result<String, std::fmt::Error> {
    let now = Instant::now();
    let view = BmpJson {
        peers_up: bgp.bmp.peers.len(),
        vrfs: vrfs_json(bgp),
        targets: bgp
            .bmp
            .targets
            .iter()
            .map(|(name, target)| target_json(name, target, now))
            .collect(),
    };
    if json {
        return Ok(serde_json::to_string_pretty(&view)
            .unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}")));
    }
    render(&view)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target() -> TargetJson {
        TargetJson {
            name: "c1".to_string(),
            state: "up",
            state_for: 3_725,
            address: Some("192.0.2.10".to_string()),
            port: Some(5000),
            source_address: None,
            local: Some("192.0.2.1:40000".to_string()),
            min_retry: 30,
            max_retry: 720,
            retry_in: None,
            sessions: 2,
            failed_connects: 1,
            overruns: 0,
            queued: 0,
            queue_peak: 0,
            queue_limit: 0,
            last_close: Some(LastCloseJson {
                ago: 90_061,
                reason: "the monitoring station closed the connection".to_string(),
            }),
            monitor: Vec::new(),
            adj_rib_in: None,
            adj_rib_out: None,
            adj_rib_out_not_sent: Vec::new(),
            loc_rib: None,
            statistics: None,
            sent: SentJson {
                initiation: 2,
                termination: 0,
                peer_up: 3,
                peer_down: 1,
                route_monitoring: 0,
                statistics_report: 0,
                octets: 512,
            },
        }
    }

    #[test]
    fn renders_a_session_that_is_up() {
        let out = render(&BmpJson {
            peers_up: 2,
            vrfs: Vec::new(),
            targets: vec![target()],
        })
        .unwrap();
        assert_eq!(
            out,
            "Peers reported up: 2\n\
             \n\
             BMP target c1\n\
             \x20 State: up for 01:02:05\n\
             \x20 Monitoring station: 192.0.2.10 port 5000\n\
             \x20 Local endpoint: 192.0.2.1:40000\n\
             \x20 Retry: 30 to 720 seconds\n\
             \x20 Sessions: 2 opened, 1 failed connects, 0 overruns\n\
             \x20 Last close: 1d01h01m ago, the monitoring station closed the connection\n\
             \x20 Monitoring: sessions only\n\
             \x20 Sent: 2 initiation, 3 peer up, 1 peer down, 0 route monitoring, \
             0 statistics report, 0 termination, 512 octets\n\
             \x20 Queued: 0\n"
        );
    }

    #[test]
    fn renders_what_is_monitored_and_where_the_dump_is() {
        let running = TargetJson {
            monitor: vec![
                MonitorJson {
                    afi_safi: "ipv4",
                    views: vec!["adj-rib-in-pre", "adj-rib-in-post", "loc-rib"],
                },
                MonitorJson {
                    afi_safi: "ipv6",
                    views: vec!["loc-rib"],
                },
            ],
            adj_rib_in: Some(DumpJson::new(false, 1200)),
            adj_rib_out: Some(DumpJson::new(true, 30)),
            adj_rib_out_not_sent: vec!["ipv4"],
            loc_rib: Some(DumpJson::new(true, 4000)),
            queued: 32_768,
            queue_peak: 32_768,
            queue_limit: 65_536,
            ..target()
        };
        let out = render(&BmpJson {
            peers_up: 2,
            vrfs: Vec::new(),
            targets: vec![running],
        })
        .unwrap();
        assert!(
            out.contains(
                "  Monitoring: ipv4 adj-rib-in-pre, ipv4 adj-rib-in-post, ipv4 loc-rib, \
                 ipv6 loc-rib\n"
            ),
            "{out}"
        );
        assert!(
            out.contains("  Adj-RIB-In: initial dump complete, 1200 routes\n"),
            "{out}"
        );
        assert!(
            out.contains(
                "  Adj-RIB-Out: initial dump running, 30 routes\n\
                 \x20 Adj-RIB-Out: ipv4 not sent, an egress task holds it\n"
            ),
            "{out}"
        );
        assert!(
            out.contains("  Loc-RIB: initial dump running, 4000 routes\n"),
            "{out}"
        );
        assert!(
            out.contains("  Queued: 32768, at most 32768 of 65536\n"),
            "{out}"
        );
    }

    #[test]
    fn renders_the_statistics_reports_of_a_target_that_is_sent_them() {
        let reporting = TargetJson {
            statistics: Some(StatsJson {
                interval: 60,
                skipped: 2,
            }),
            sent: SentJson {
                statistics_report: 14,
                ..target().sent
            },
            ..target()
        };
        let out = render(&BmpJson {
            peers_up: 2,
            vrfs: Vec::new(),
            targets: vec![reporting],
        })
        .unwrap();
        assert!(
            out.contains("  Statistics: every 60 seconds, 2 rounds skipped\n"),
            "{out}"
        );
        assert!(
            out.contains("0 route monitoring, 14 statistics report, 0 termination"),
            "{out}"
        );
        // A target that is sent none has no such line.
        let silent = render(&BmpJson {
            peers_up: 2,
            vrfs: Vec::new(),
            targets: vec![target()],
        })
        .unwrap();
        assert!(!silent.contains("Statistics:"), "{silent}");
    }

    #[test]
    fn renders_a_wait_and_a_target_without_an_endpoint() {
        let waiting = TargetJson {
            state: "waiting",
            state_for: 12,
            retry_in: Some(18),
            local: None,
            last_close: None,
            ..target()
        };
        let idle = TargetJson {
            name: "c2".to_string(),
            state: "idle",
            state_for: 0,
            address: None,
            port: None,
            local: None,
            last_close: None,
            ..target()
        };
        let out = render(&BmpJson {
            peers_up: 0,
            vrfs: Vec::new(),
            targets: vec![waiting, idle],
        })
        .unwrap();
        assert!(
            out.contains("  State: waiting for 00:00:12, next attempt in 18 s\n"),
            "{out}"
        );
        assert!(
            out.contains("  Monitoring station: not configured\n"),
            "{out}"
        );
    }

    #[test]
    fn says_so_when_there_is_no_target() {
        let out = render(&BmpJson {
            peers_up: 0,
            vrfs: Vec::new(),
            targets: Vec::new(),
        })
        .unwrap();
        assert_eq!(out, "No BMP target is configured\n");
    }

    fn vrf(name: &str) -> VrfJson {
        VrfJson {
            name: name.to_string(),
            peer_type: Some(1),
            distinguisher: Some("65000:1".to_string()),
            peers_up: 1,
            targets: vec!["c1".to_string()],
            no_such_target: Vec::new(),
        }
    }

    #[test]
    fn renders_the_vrfs_that_report_to_a_target() {
        let by_table = VrfJson {
            peer_type: Some(2),
            distinguisher: Some("1002".to_string()),
            peers_up: 0,
            targets: vec!["c1".to_string(), "c2".to_string()],
            ..vrf("blue")
        };
        let unnamed = VrfJson {
            peer_type: None,
            distinguisher: None,
            peers_up: 0,
            ..vrf("green")
        };
        let astray = VrfJson {
            targets: Vec::new(),
            no_such_target: vec!["c8".to_string(), "c9".to_string()],
            peers_up: 0,
            ..vrf("red")
        };
        let out = render(&BmpJson {
            peers_up: 2,
            vrfs: vec![vrf("amber"), by_table, unnamed, astray],
            targets: vec![target()],
        })
        .unwrap();
        assert!(
            out.starts_with(
                "Peers reported up: 2\n\
                 VRF amber: 1 peers reported up to c1, as peer type 1 with distinguisher \
                 65000:1\n\
                 VRF blue: 0 peers reported up to c1, c2, as peer type 2 with distinguisher \
                 1002\n\
                 VRF green: not reported, it has no route distinguisher and no kernel \
                 device\n\
                 VRF red: 0 peers reported up, to no target, as peer type 1 with \
                 distinguisher 65000:1; no target named c8, c9\n\
                 \n\
                 BMP target c1\n"
            ),
            "{out}"
        );
    }
}
