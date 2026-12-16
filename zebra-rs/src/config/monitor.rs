//! The `Monitor` RPC: the daemon's log events, filtered, streamed to the
//! client that asks until it goes (`vtyctl monitor`). The events come
//! from the monitor layer of the subscriber (`rib/monitor.rs`).

use std::time::Duration;

use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use super::vty::monitor_server::Monitor;
use super::vty::{MonitorEvent, MonitorRequest};
use crate::rib::monitor::{self, MonitorHandle, MonitorLine, MonitorSpec};

/// How often a client that gets no line is told of the lines left out
/// for it: after a burst overflowed its queue the events may stop, and
/// the count would otherwise never come.
const DROPPED_REPORT: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
pub(super) struct MonitorService;

fn field(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// The request as the monitor layer takes it.
fn spec(request: &MonitorRequest) -> Result<MonitorSpec, Status> {
    let severity =
        monitor::parse_severity(request.severity.trim()).map_err(Status::invalid_argument)?;
    Ok(MonitorSpec {
        proto: field(&request.proto),
        category: field(&request.category),
        peer: field(&request.peer),
        severity,
        // Taken as it is: a space can be part of what is looked for.
        pattern: (!request.r#match.is_empty()).then(|| request.r#match.clone()),
        json: request.json,
    })
}

#[tonic::async_trait]
impl Monitor for MonitorService {
    type MonitorStream = ReceiverStream<Result<MonitorEvent, Status>>;

    async fn monitor(
        &self,
        request: Request<MonitorRequest>,
    ) -> Result<Response<Self::MonitorStream>, Status> {
        if !monitor::installed() {
            return Err(Status::unavailable(
                "this daemon's logging has no monitor (TOKIO_CONSOLE)",
            ));
        }
        // Counted per uid: the peer's credentials on the Unix socket,
        // none over TCP.
        let owner = request
            .extensions()
            .get::<tonic::transport::server::UdsConnectInfo>()
            .and_then(|info| info.peer_cred)
            .map(|cred| cred.uid());
        let spec = spec(request.get_ref())?;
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
