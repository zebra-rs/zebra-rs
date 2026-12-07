//! `show bgp bmp` — the targets and their sessions.

use std::fmt::Write;
use std::time::{Duration, Instant};

use bmp_packet::{
    TYPE_INITIATION, TYPE_PEER_DOWN, TYPE_PEER_UP, TYPE_ROUTE_MONITORING, TYPE_TERMINATION,
};
use serde::Serialize;

use crate::bgp::inst::Bgp;
use crate::config::Args;

use super::config::{BmpFamily, BmpView};
use super::target::{TargetHandle, TargetState};

#[derive(Debug, Serialize, PartialEq, Eq)]
struct SentJson {
    initiation: u64,
    termination: u64,
    peer_up: u64,
    peer_down: u64,
    route_monitoring: u64,
    octets: u64,
}

/// What of one family the target is shown.
#[derive(Debug, Serialize, PartialEq, Eq)]
struct MonitorJson {
    afi_safi: &'static str,
    views: Vec<&'static str>,
    /// The views among them that are configured and not sent.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    withheld: Vec<&'static str>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    loc_rib: Option<DumpJson>,
    sent: SentJson,
}

#[derive(Debug, Serialize, PartialEq, Eq)]
struct BmpJson {
    /// Established sessions reported, or to be reported, with a Peer Up.
    peers_up: usize,
    targets: Vec<TargetJson>,
}

/// `received_v4_withheld`: `Bmp::received_v4_withheld`.
fn target_json(
    name: &str,
    target: &TargetHandle,
    now: Instant,
    received_v4_withheld: bool,
) -> TargetJson {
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
        overruns: target.overruns,
        queued: target.queued(),
        queue_peak: target.queue_peak().0,
        queue_limit: target.queue_peak().1,
        last_close: status.last_close.map(|(at, reason)| LastCloseJson {
            ago: since(at),
            reason,
        }),
        monitor: target
            .config
            .monitored()
            .into_iter()
            .map(|(family, views)| MonitorJson {
                afi_safi: family.as_str(),
                views: views.iter().map(BmpView::as_str).collect(),
                withheld: views
                    .iter()
                    .filter(|view| {
                        received_v4_withheld
                            && family == BmpFamily::Ipv4
                            && *view == BmpView::PrePolicy
                    })
                    .map(BmpView::as_str)
                    .collect(),
            })
            .collect(),
        adj_rib_in: target
            .adj_in_dump()
            .map(|(running, dumped)| DumpJson::new(running, dumped)),
        loc_rib: target
            .loc_rib()
            .map(|loc_rib| DumpJson::new(loc_rib.dump.is_some(), loc_rib.dumped)),
        sent: SentJson {
            initiation: target.shared.sent(TYPE_INITIATION),
            termination: target.shared.sent(TYPE_TERMINATION),
            peer_up: target.shared.sent(TYPE_PEER_UP),
            peer_down: target.shared.sent(TYPE_PEER_DOWN),
            route_monitoring: target.shared.sent(TYPE_ROUTE_MONITORING),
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
        let withheld: Vec<String> = t
            .monitor
            .iter()
            .flat_map(|m| {
                m.withheld
                    .iter()
                    .map(move |view| format!("{} {view}", m.afi_safi))
            })
            .collect();
        if !withheld.is_empty() {
            writeln!(
                buf,
                "  Not sent: {} (router bgp shards is above 1)",
                withheld.join(", ")
            )?;
        }
        if let Some(adj_rib_in) = &t.adj_rib_in {
            writeln!(
                buf,
                "  Adj-RIB-In: initial dump {}, {} routes",
                adj_rib_in.dump, adj_rib_in.dumped
            )?;
        }
        if let Some(loc_rib) = &t.loc_rib {
            writeln!(
                buf,
                "  Loc-RIB: initial dump {}, {} routes",
                loc_rib.dump, loc_rib.dumped
            )?;
        }
        writeln!(
            buf,
            "  Sent: {} initiation, {} peer up, {} peer down, {} route monitoring, \
             {} termination, {} octets",
            t.sent.initiation,
            t.sent.peer_up,
            t.sent.peer_down,
            t.sent.route_monitoring,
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
        targets: bgp
            .bmp
            .targets
            .iter()
            .map(|(name, target)| target_json(name, target, now, bgp.bmp.received_v4_withheld))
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
            loc_rib: None,
            sent: SentJson {
                initiation: 2,
                termination: 0,
                peer_up: 3,
                peer_down: 1,
                route_monitoring: 0,
                octets: 512,
            },
        }
    }

    #[test]
    fn renders_a_session_that_is_up() {
        let out = render(&BmpJson {
            peers_up: 2,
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
             0 termination, 512 octets\n\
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
                    withheld: Vec::new(),
                },
                MonitorJson {
                    afi_safi: "ipv6",
                    views: vec!["loc-rib"],
                    withheld: Vec::new(),
                },
            ],
            adj_rib_in: Some(DumpJson::new(false, 1200)),
            loc_rib: Some(DumpJson::new(true, 4000)),
            queued: 32_768,
            queue_peak: 32_768,
            queue_limit: 65_536,
            ..target()
        };
        let out = render(&BmpJson {
            peers_up: 2,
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
        assert!(!out.contains("Not sent"), "{out}");
        assert!(
            out.contains("  Adj-RIB-In: initial dump complete, 1200 routes\n"),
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

    /// A view that is configured and not sent is listed as configured,
    /// and then as not sent.
    #[test]
    fn renders_a_view_that_is_withheld() {
        let withheld = TargetJson {
            monitor: vec![MonitorJson {
                afi_safi: "ipv4",
                views: vec!["adj-rib-in-pre", "adj-rib-in-post"],
                withheld: vec!["adj-rib-in-pre"],
            }],
            ..target()
        };
        let out = render(&BmpJson {
            peers_up: 2,
            targets: vec![withheld],
        })
        .unwrap();
        assert!(
            out.contains(
                "  Monitoring: ipv4 adj-rib-in-pre, ipv4 adj-rib-in-post\n\
                 \x20 Not sent: ipv4 adj-rib-in-pre (router bgp shards is above 1)\n"
            ),
            "{out}"
        );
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
            targets: Vec::new(),
        })
        .unwrap();
        assert_eq!(out, "No BMP target is configured\n");
    }
}
