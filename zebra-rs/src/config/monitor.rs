//! The `Monitor` RPC: the daemon's log events, filtered, streamed to the
//! client that asks until it goes (`vtyctl monitor`). The events come
//! from the monitor layer of the subscriber (`rib/monitor.rs`).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use super::serve::enforce_admin;
use super::session::SessionTable;
use super::vty::monitor_server::Monitor;
use super::vty::{MonitorEvent, MonitorRequest};
use crate::rib::monitor::{self, MonitorHandle, MonitorLine, MonitorSpec};

/// How often a client that gets no line is told of the lines left out
/// for it: after a burst overflowed its queue the events may stop, and
/// the count would otherwise never come.
const DROPPED_REPORT: Duration = Duration::from_secs(1);

/// Watching needs no role, as `Show` needs none; opening a trace gate
/// (`trace`) needs the admin role, as turning the trace on in the
/// configuration does.
pub(super) struct MonitorService {
    pub sessions: Arc<SessionTable>,
}

fn field(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// A protocol whose trace gates a monitor opens: the categories, and the
/// message types its `packet` field names.
struct Traced {
    proto: &'static str,
    categories: &'static [&'static str],
    packets: &'static [&'static str],
    /// Its events name the neighbor address (`peer`).
    peer: bool,
}

const OSPF_CATEGORIES: &[&str] = &["fsm", "packet", "event"];
const OSPF_PACKETS: &[&str] = &["hello", "dd", "ls-req", "ls-update", "ls-ack"];

/// BGP: the categories traced per neighbor. OSPF v2 and v3, IS-IS, the
/// RIB and the FIB: every one, as the events name it in their `category`
/// field.
const TRACED: [Traced; 6] = [
    Traced {
        proto: "bgp",
        categories: &["fsm", "packet", "adj-in", "adj-out"],
        packets: &[
            "open",
            "update",
            "keepalive",
            "notification",
            "route-refresh",
        ],
        peer: true,
    },
    Traced {
        proto: "ospf",
        categories: OSPF_CATEGORIES,
        packets: OSPF_PACKETS,
        peer: false,
    },
    Traced {
        proto: "ospfv3",
        categories: OSPF_CATEGORIES,
        packets: OSPF_PACKETS,
        peer: false,
    },
    Traced {
        proto: "isis",
        categories: &["fsm", "packet", "event", "database", "bfd"],
        packets: &["hello", "lsp", "csnp", "psnp"],
        peer: false,
    },
    Traced {
        proto: "rib",
        categories: &["route", "nexthop", "interface", "srv6"],
        packets: &[],
        peer: false,
    },
    Traced {
        proto: "fib",
        categories: &[
            "route", "nexthop", "srv6", "link", "vrf", "vxlan", "fdb", "mdb",
        ],
        packets: &[],
        peer: false,
    },
];

fn traced(proto: Option<&str>) -> Option<&'static Traced> {
    let proto = proto?;
    TRACED.iter().find(|t| t.proto.eq_ignore_ascii_case(proto))
}

/// The request as the monitor layer takes it.
fn spec(request: &MonitorRequest) -> Result<MonitorSpec, Status> {
    let severity =
        monitor::parse_severity(request.severity.trim()).map_err(Status::invalid_argument)?;
    let bad = |what: String| Err(Status::invalid_argument(what));
    let peer = field(&request.peer);
    if let Some(peer) = &peer
        && peer.parse::<IpAddr>().is_err()
    {
        return bad(format!("peer {peer}: not an address"));
    }
    let proto = field(&request.proto);
    let category = field(&request.category);
    let gates = traced(proto.as_deref());
    // The protocol's message types; with no protocol of these, any of
    // theirs.
    let packets: Vec<&str> = match gates {
        Some(t) => t.packets.to_vec(),
        None => {
            let mut all: Vec<&str> = Vec::new();
            for p in TRACED.iter().flat_map(|t| t.packets) {
                if !all.contains(p) {
                    all.push(p);
                }
            }
            all
        }
    };
    let packet = match field(&request.packet).map(|p| p.to_ascii_lowercase()) {
        Some(p) if p == "all" => None,
        Some(p) if !packets.contains(&p.as_str()) => {
            return bad(format!(
                "packet {p}: not one of all, {}",
                packets.join(", ")
            ));
        }
        other => other,
    };
    let direction = match field(&request.direction).map(|d| d.to_ascii_lowercase()) {
        Some(d) if d == "recv" => Some("receive".to_string()),
        Some(d) if d != "send" && d != "receive" => {
            return bad(format!("direction {d}: not send or receive"));
        }
        other => other,
    };
    // No category opens every one of them.
    if request.trace {
        let Some(gates) = gates else {
            let protos: Vec<&str> = TRACED.iter().map(|t| t.proto).collect();
            return bad(format!("trace: needs proto {}", protos.join(", ")));
        };
        if let Some(c) = category.as_deref()
            && !gates.categories.contains(&c)
        {
            return bad(format!(
                "trace: {} has a category of {} or none",
                gates.proto,
                gates.categories.join(", ")
            ));
        }
        if peer.is_some() && !gates.peer {
            return bad(format!(
                "trace: {} events name no neighbor address; leave peer out",
                gates.proto
            ));
        }
        // A trace is an `info` event: a monitor that shows only
        // warnings would open the gate and drop all it made.
        if severity != tracing::Level::INFO {
            return bad(String::from(
                "trace: the traces are info; leave severity out",
            ));
        }
        if category.as_deref().is_some_and(|c| c != "packet")
            && (packet.is_some() || direction.is_some())
        {
            return bad(String::from(
                "trace: packet and direction go with category packet",
            ));
        }
    }
    Ok(MonitorSpec {
        proto,
        category,
        peer,
        severity,
        // Taken as it is: a space can be part of what is looked for.
        pattern: (!request.r#match.is_empty()).then(|| request.r#match.clone()),
        json: request.json,
        packet,
        direction,
        trace: request.trace,
    })
}

#[tonic::async_trait]
impl Monitor for MonitorService {
    type MonitorStream = ReceiverStream<Result<MonitorEvent, Status>>;

    async fn monitor(
        &self,
        request: Request<MonitorRequest>,
    ) -> Result<Response<Self::MonitorStream>, Status> {
        // Counted per uid: the peer's credentials on the Unix socket,
        // none over TCP.
        let owner = request
            .extensions()
            .get::<tonic::transport::server::UdsConnectInfo>()
            .and_then(|info| info.peer_cred)
            .map(|cred| cred.uid());
        let spec = spec(request.get_ref())?;
        if spec.trace {
            // No session over TCP: refused.
            enforce_admin(&self.sessions, &request)?;
            tracing::info!(
                uid = owner,
                proto = spec.proto.as_deref().unwrap_or_default(),
                category = spec.category.as_deref().unwrap_or("all"),
                peer = spec.peer.as_deref().unwrap_or("all"),
                "monitor opened a trace"
            );
        }
        if !monitor::installed() {
            return Err(Status::unavailable(
                "this daemon's logging has no monitor (TOKIO_CONSOLE)",
            ));
        }
        let (handle, lines) = monitor::subscribe(spec, owner)
            .map_err(|refused| Status::resource_exhausted(refused.to_string()))?;
        let (tx, rx) = mpsc::channel(16);
        tokio::spawn(forward(handle, lines, tx));
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

/// Move the subscription's lines to the reply stream until the client
/// goes. It owns the handle: when it returns, the subscription ends.
/// The reply stream closing ends it even while no event comes.
async fn forward(
    handle: MonitorHandle,
    mut lines: mpsc::Receiver<MonitorLine>,
    tx: mpsc::Sender<Result<MonitorEvent, Status>>,
) {
    let mut tick = tokio::time::interval(DROPPED_REPORT);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        let event = tokio::select! {
            _ = tx.closed() => break,
            line = lines.recv() => match line {
                Some(MonitorLine { line, dropped }) => MonitorEvent { line, dropped },
                None => break,
            },
            _ = tick.tick() => match handle.take_dropped() {
                0 => continue,
                dropped => MonitorEvent { line: String::new(), dropped },
            },
        };
        if tx.send(Ok(event)).await.is_err() {
            break;
        }
    }
    drop(handle);
}

#[cfg(test)]
mod tests {
    use super::*;
    use tracing::Level;

    #[test]
    fn an_empty_request_is_every_event_at_info_and_above() {
        let s = spec(&MonitorRequest::default()).unwrap();
        assert_eq!(s, MonitorSpec::default());
    }

    #[test]
    fn the_request_becomes_the_spec() {
        let s = spec(&MonitorRequest {
            proto: " bgp ".into(),
            category: "fsm".into(),
            peer: "10.0.0.5".into(),
            severity: "warn".into(),
            r#match: "hold timer".into(),
            json: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.proto.as_deref(), Some("bgp"));
        assert_eq!(s.category.as_deref(), Some("fsm"));
        assert_eq!(s.peer.as_deref(), Some("10.0.0.5"));
        assert_eq!(s.severity, Level::WARN);
        assert_eq!(s.pattern.as_deref(), Some("hold timer"));
        assert!(s.json);
    }

    #[test]
    fn debug_is_refused_as_an_argument() {
        let err = spec(&MonitorRequest {
            severity: "debug".into(),
            ..Default::default()
        })
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[test]
    fn a_trace_request_names_a_bgp_gate() {
        let s = spec(&MonitorRequest {
            proto: "bgp".into(),
            category: "packet".into(),
            peer: "10.0.0.5".into(),
            packet: "all".into(),
            direction: "recv".into(),
            trace: true,
            ..Default::default()
        })
        .unwrap();
        assert!(s.trace);
        // `all` is any message type; `recv` is the field's `receive`.
        assert_eq!(s.packet, None);
        assert_eq!(s.direction.as_deref(), Some("receive"));
    }

    /// `monitor ospf …` and `monitor ospfv3 …`: every OSPF category.
    #[test]
    fn a_trace_request_names_an_ospf_gate() {
        for proto in ["ospf", "ospfv3", "OSPF"] {
            for (category, packet, direction) in [
                ("", "", ""),
                ("fsm", "", ""),
                ("event", "", ""),
                ("packet", "all", ""),
                ("packet", "ls-update", "send"),
            ] {
                let request = MonitorRequest {
                    proto: proto.into(),
                    category: category.into(),
                    packet: packet.into(),
                    direction: direction.into(),
                    trace: true,
                    ..Default::default()
                };
                let s = spec(&request).unwrap_or_else(|e| panic!("{request:?}: {e}"));
                assert!(s.trace);
            }
        }
        // Without a protocol, any protocol's message type filters.
        let s = spec(&MonitorRequest {
            packet: "hello".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(s.packet.as_deref(), Some("hello"));
    }

    /// `monitor isis …`: every IS-IS category, a PDU type and a
    /// direction.
    #[test]
    fn a_trace_request_names_an_isis_gate() {
        for (category, packet, direction) in [
            ("", "", ""),
            ("fsm", "", ""),
            ("event", "", ""),
            ("database", "", ""),
            ("bfd", "", ""),
            ("packet", "all", ""),
            ("packet", "csnp", "receive"),
        ] {
            let request = MonitorRequest {
                proto: "isis".into(),
                category: category.into(),
                packet: packet.into(),
                direction: direction.into(),
                trace: true,
                ..Default::default()
            };
            let s = spec(&request).unwrap_or_else(|e| panic!("{request:?}: {e}"));
            assert!(s.trace);
        }
    }

    /// `monitor rib …` and `monitor fib …`: every category.
    #[test]
    fn a_trace_request_names_a_rib_or_fib_gate() {
        for (proto, categories) in [
            ("rib", &["", "route", "nexthop", "interface", "srv6"][..]),
            (
                "fib",
                &[
                    "", "route", "nexthop", "srv6", "link", "vrf", "vxlan", "fdb", "mdb",
                ][..],
            ),
        ] {
            for category in categories {
                let request = MonitorRequest {
                    proto: proto.into(),
                    category: category.to_string(),
                    trace: true,
                    ..Default::default()
                };
                let s = spec(&request).unwrap_or_else(|e| panic!("{request:?}: {e}"));
                assert!(s.trace);
            }
        }
    }

    /// `monitor bgp neighbor A`: every category traced per neighbor.
    #[test]
    fn a_trace_request_without_a_category_is_every_one() {
        let s = spec(&MonitorRequest {
            proto: "bgp".into(),
            peer: "10.0.0.5".into(),
            trace: true,
            ..Default::default()
        })
        .unwrap();
        assert!(s.trace && s.category.is_none());
    }

    #[test]
    fn a_trace_request_is_refused_what_it_cannot_open() {
        for request in [
            // No protocol.
            MonitorRequest {
                category: "fsm".into(),
                trace: true,
                ..Default::default()
            },
            // Not a protocol whose gates a monitor opens.
            MonitorRequest {
                proto: "static".into(),
                category: "fsm".into(),
                trace: true,
                ..Default::default()
            },
            // An instance category.
            MonitorRequest {
                proto: "bgp".into(),
                category: "vpn".into(),
                trace: true,
                ..Default::default()
            },
            // A packet type on another category.
            MonitorRequest {
                proto: "bgp".into(),
                category: "fsm".into(),
                packet: "update".into(),
                trace: true,
                ..Default::default()
            },
            MonitorRequest {
                proto: "bgp".into(),
                category: "fsm".into(),
                severity: "warn".into(),
                trace: true,
                ..Default::default()
            },
            // Not a BGP message type.
            MonitorRequest {
                proto: "bgp".into(),
                packet: "hello".into(),
                ..Default::default()
            },
            // Not a message type of any protocol.
            MonitorRequest {
                packet: "hullo".into(),
                ..Default::default()
            },
            // Not an OSPF category.
            MonitorRequest {
                proto: "ospf".into(),
                category: "adj-in".into(),
                trace: true,
                ..Default::default()
            },
            // Not an OSPF message type.
            MonitorRequest {
                proto: "ospfv3".into(),
                category: "packet".into(),
                packet: "update".into(),
                trace: true,
                ..Default::default()
            },
            // Not an IS-IS category: `lsdb` is the configuration's name,
            // `database` the events'.
            MonitorRequest {
                proto: "isis".into(),
                category: "lsdb".into(),
                trace: true,
                ..Default::default()
            },
            // Not an IS-IS PDU type.
            MonitorRequest {
                proto: "isis".into(),
                category: "packet".into(),
                packet: "ls-update".into(),
                trace: true,
                ..Default::default()
            },
            // `interface` is a RIB category, not a FIB one.
            MonitorRequest {
                proto: "fib".into(),
                category: "interface".into(),
                trace: true,
                ..Default::default()
            },
            // `l2 fdb` is the configuration's path, `fdb` the events'.
            MonitorRequest {
                proto: "fib".into(),
                category: "l2-fdb".into(),
                trace: true,
                ..Default::default()
            },
            // The RIB has no packets.
            MonitorRequest {
                proto: "rib".into(),
                category: "route".into(),
                packet: "hello".into(),
                trace: true,
                ..Default::default()
            },
            // An IS-IS event names no neighbor address either.
            MonitorRequest {
                proto: "isis".into(),
                category: "fsm".into(),
                peer: "10.0.0.5".into(),
                trace: true,
                ..Default::default()
            },
            // An OSPF event names no neighbor address: the gate would
            // never open.
            MonitorRequest {
                proto: "ospf".into(),
                category: "fsm".into(),
                peer: "10.0.0.5".into(),
                trace: true,
                ..Default::default()
            },
            MonitorRequest {
                direction: "up".into(),
                ..Default::default()
            },
            MonitorRequest {
                peer: "r2".into(),
                ..Default::default()
            },
        ] {
            let err = spec(&request).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{request:?}");
        }
    }

    /// Opening a trace gate is turning a trace on: the admin role, as in
    /// the configuration. Watching needs none.
    #[tokio::test]
    async fn a_trace_needs_the_admin_role() {
        use super::super::session::SessionContext;
        let sessions = SessionTable::new();
        let service = MonitorService {
            sessions: sessions.clone(),
        };
        let trace = MonitorRequest {
            proto: "bgp".into(),
            category: "fsm".into(),
            trace: true,
            ..Default::default()
        };
        let ask = |request: MonitorRequest, key: Option<(u32, u32)>| {
            let mut request = Request::new(request);
            if let Some(key) = key {
                request.extensions_mut().insert(SessionContext { key });
            }
            request
        };
        let code = |r: Result<Response<_>, Status>| r.err().map(|e| e.code());

        // No session (TCP): refused.
        let got = service.monitor(ask(trace.clone(), None)).await;
        assert_eq!(code(got), Some(tonic::Code::Unauthenticated));
        // A view session: refused.
        sessions.insert_for_test((1000, 999), std::time::Instant::now());
        let got = service.monitor(ask(trace.clone(), Some((1000, 999)))).await;
        assert_eq!(code(got), Some(tonic::Code::PermissionDenied));
        // The same session watching: past the role check (this test's
        // process has no monitor layer, so it ends there).
        let got = service
            .monitor(ask(MonitorRequest::default(), Some((1000, 999))))
            .await;
        assert_eq!(code(got), Some(tonic::Code::Unavailable));
        // After `enable`: past the role check.
        sessions.promote_to_admin(
            &(1000, 999),
            Duration::from_secs(60),
            Duration::from_secs(60),
        );
        let got = service.monitor(ask(trace, Some((1000, 999)))).await;
        assert_eq!(code(got), Some(tonic::Code::Unavailable));
    }

    /// The client going ends the subscription, with no event to notice
    /// it by. The only test here on the daemon's table.
    #[tokio::test]
    async fn a_client_that_goes_ends_the_subscription() {
        let before = monitor::subscriptions();
        let (handle, lines) = monitor::subscribe(MonitorSpec::default(), None).unwrap();
        assert_eq!(monitor::subscriptions(), before + 1);
        let (tx, rx) = mpsc::channel(1);
        let task = tokio::spawn(forward(handle, lines, tx));
        drop(rx);
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the forwarder ends")
            .unwrap();
        assert_eq!(monitor::subscriptions(), before);
    }
}
