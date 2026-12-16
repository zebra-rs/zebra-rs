//! `vtyctl monitor`: the daemon's log events, filtered, as they happen,
//! until interrupted.

use crate::outln;
use anyhow::Result;
use std::process::exit;
use tonic::Request;

use crate::vty::monitor_client::MonitorClient;
use crate::vty::{MonitorEvent, MonitorRequest};

/// What to print of one event: the note of events left out, if any, then
/// the line. In JSON the note is an object of its own, so that every
/// line still parses.
fn render(event: &MonitorEvent, json: bool) -> Vec<String> {
    let mut lines = Vec::new();
    if event.dropped > 0 {
        let n = event.dropped;
        lines.push(if json {
            format!("{{\"dropped\":{n}}}")
        } else {
            format!("% {n} event{} dropped", if n == 1 { "" } else { "s" })
        });
    }
    if !event.line.is_empty() {
        lines.push(event.line.clone());
    }
    lines
}

pub async fn monitor(host: &str, request: MonitorRequest) -> Result<()> {
    let uri = crate::endpoint::host_uri(host);
    let channel = match crate::endpoint::connect(&uri).await {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Can't connect to {uri}: {e}");
            exit(3);
        }
    };
    let json = request.json;
    let mut client = MonitorClient::new(channel);
    let mut stream = match client.monitor(Request::new(request)).await {
        Ok(reply) => reply.into_inner(),
        Err(status) => {
            eprintln!("% {}", status.message());
            exit(if status.code() == tonic::Code::InvalidArgument {
                2
            } else {
                1
            });
        }
    };
    loop {
        match stream.message().await {
            Ok(Some(event)) => {
                for line in render(&event, json) {
                    outln!("{line}");
                }
            }
            Ok(None) => {
                eprintln!("% the daemon ended the monitor");
                exit(1);
            }
            Err(status) => {
                eprintln!("% monitor lost: {}", status.message());
                exit(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(line: &str, dropped: u64) -> MonitorEvent {
        MonitorEvent {
            line: line.into(),
            dropped,
        }
    }

    #[test]
    fn a_line_alone() {
        assert_eq!(render(&event("x", 0), false), vec!["x"]);
    }

    #[test]
    fn drops_come_before_the_line() {
        assert_eq!(
            render(&event("x", 3), false),
            vec!["% 3 events dropped", "x"]
        );
        assert_eq!(render(&event("", 1), false), vec!["% 1 event dropped"]);
    }

    #[test]
    fn in_json_the_drop_note_is_an_object() {
        assert_eq!(render(&event("{}", 2), true), vec!["{\"dropped\":2}", "{}"]);
    }
}
