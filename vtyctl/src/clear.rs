use crate::show::FetchError;
use crate::{out, outln};
use anyhow::Result;
use std::process::exit;
use tonic::Request;
use vty::exec_client::ExecClient;
use vty::{ExecCode, ExecRequest, ExecType};

pub mod vty {
    tonic::include_proto!("vty");
}

pub async fn clear(host: &str, command: &str) -> Result<()> {
    if command.is_empty() {
        eprintln!("vtyctl clear: command argument is required");
        eprintln!("Usage: vtyctl clear <command>");
        eprintln!("Example: vtyctl clear 'clear bgp ipv4 all'");
        exit(1);
    }

    match run(host, command).await {
        Ok(output) => {
            if !output.is_empty() {
                out!("{}", output);
                if !output.ends_with('\n') {
                    outln!();
                }
            }
        }
        Err(FetchError::Connect(why)) => {
            eprintln!("Can't connect to {why}");
            exit(3);
        }
        Err(FetchError::Rejected(why)) | Err(FetchError::Failed(why)) => {
            eprintln!("vtyctl clear: {why}");
            exit(1);
        }
    }

    Ok(())
}

/// Send a clear command to the daemon and return what it answers.
///
/// The command goes as ONE request: the line, executed in configure mode,
/// which is what a vty sends when the operator types it there. The daemon
/// acts on the line as it takes it (`ConfigManager::execute`), so there is
/// nothing to send after it. The `Clear` RPC is not used: it acts on the
/// paths it is given, and sent behind the line it made every clear arrive
/// twice, and a line the daemon had refused arrive as the part of it that
/// parsed (`clear ospf neighbor` for a mistyped router ID).
///
/// A line the daemon does not have is an error, and nothing is cleared.
pub async fn run(host: &str, command: &str) -> Result<String, FetchError> {
    let uri = crate::endpoint::host_uri(host);
    let channel = crate::endpoint::connect(&uri)
        .await
        .map_err(|e| FetchError::Connect(format!("{uri}: {e}")))?;
    let mut exec_client = ExecClient::new(channel);
    let exec_request = ExecRequest {
        r#type: ExecType::Exec as i32,
        mode: String::from("configure"),
        privilege: 15,
        line: command.to_string(),
        args: Vec::new(),
        ..Default::default()
    };
    let reply = exec_client
        .do_exec(Request::new(exec_request))
        .await
        .map_err(|e| FetchError::Failed(e.message().to_string()))?
        .into_inner();
    if let Some(msg) = crate::show::exec_reply_error(reply.code, &reply.lines) {
        return Err(FetchError::Rejected(msg));
    }
    // `Show` is the answer to a line the daemon executed, and its lines
    // are what the line printed. Under any other code they are not output:
    // a `show` comes back as the line itself, to be asked for again.
    match ExecCode::try_from(reply.code) {
        Ok(ExecCode::Show) => Ok(reply.lines),
        _ => Ok(String::new()),
    }
}

#[cfg(test)]
mod tests {
    use super::vty::clear_server::{Clear, ClearServer};
    use super::vty::exec_server::{Exec, ExecServer};
    use super::vty::{
        ClearReply, ClearRequest, DisableReply, DisableRequest, EnableReply, EnableRequest,
        ExecReply, LogoutReply, LogoutRequest,
    };
    use super::*;
    use std::sync::{Arc, Mutex};
    use tonic::{Response, Status};

    type Answer<T> = std::result::Result<Response<T>, Status>;

    /// What a daemon was sent, in the order it came.
    #[derive(Clone, Default)]
    struct Sent(Arc<Mutex<Vec<String>>>);

    impl Sent {
        fn note(&self, what: String) {
            self.0.lock().unwrap().push(what);
        }

        fn all(&self) -> Vec<String> {
            self.0.lock().unwrap().clone()
        }
    }

    /// A daemon's vty: every line is answered with `code` and `lines`.
    struct Vty {
        sent: Sent,
        code: ExecCode,
        lines: &'static str,
    }

    #[tonic::async_trait]
    impl Exec for Vty {
        async fn do_exec(&self, request: Request<ExecRequest>) -> Answer<ExecReply> {
            let request = request.into_inner();
            let kind = match ExecType::try_from(request.r#type) {
                Ok(ExecType::Exec) => "exec",
                _ => "not an exec",
            };
            self.sent
                .note(format!("{kind}, {} mode: {}", request.mode, request.line));
            Ok(Response::new(ExecReply {
                code: self.code as i32,
                lines: self.lines.to_string(),
                ..Default::default()
            }))
        }

        async fn logout(&self, _: Request<LogoutRequest>) -> Answer<LogoutReply> {
            Err(Status::unimplemented("logout"))
        }

        async fn enable(&self, _: Request<EnableRequest>) -> Answer<EnableReply> {
            Err(Status::unimplemented("enable"))
        }

        async fn disable(&self, _: Request<DisableRequest>) -> Answer<DisableReply> {
            Err(Status::unimplemented("disable"))
        }
    }

    #[tonic::async_trait]
    impl Clear for Sent {
        async fn clear(&self, request: Request<ClearRequest>) -> Answer<ClearReply> {
            self.note(format!("Clear RPC: {}", request.into_inner().line));
            Ok(Response::new(ClearReply::default()))
        }
    }

    /// Start a daemon's vty that answers every line with `code` and
    /// `lines`. Returns the host to reach it at and what it is sent.
    async fn daemon(code: ExecCode, lines: &'static str) -> (String, Sent) {
        let sent = Sent::default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = format!("http://{}", listener.local_addr().unwrap());
        let vty = Vty {
            sent: sent.clone(),
            code,
            lines,
        };
        let serve = tonic::transport::Server::builder()
            .add_service(ExecServer::new(vty))
            .add_service(ClearServer::new(sent.clone()))
            .serve_with_incoming(tonic::transport::server::TcpIncoming::from(listener));
        tokio::spawn(serve);
        (host, sent)
    }

    /// A clear is one request to the daemon: the line, in configure mode,
    /// where the daemon acts on it. Sent with a `Clear` RPC behind it, as it
    /// was, every clear arrived twice.
    #[tokio::test]
    async fn a_clear_is_sent_to_the_daemon_once() {
        let (host, sent) = daemon(ExecCode::Show, "").await;

        let output = run(&host, "clear bgp ipv4 all").await.unwrap();

        assert_eq!(output, "");
        assert_eq!(sent.all(), ["exec, configure mode: clear bgp ipv4 all"]);
    }

    /// A line the daemon refuses is an error, and nothing follows it. It
    /// was followed by a `Clear` RPC with the part of the line that had
    /// parsed, which the daemon acted on: every OSPF adjacency was reset
    /// for `clear ospf neighbor` with a mistyped router ID.
    #[tokio::test]
    async fn a_line_the_daemon_refuses_is_an_error_and_is_not_sent_on() {
        for (code, why) in [
            (ExecCode::Nomatch, "NoMatch"),
            (ExecCode::Incomplete, "Incomplete"),
            (ExecCode::Ambiguous, "Ambiguous"),
        ] {
            let (host, sent) = daemon(code, "").await;

            let refused = run(&host, "clear ospf neighbor 10.0.0.300").await;

            match refused {
                Err(FetchError::Rejected(said)) => assert!(said.contains(why), "{said}"),
                other => panic!("{why}: {other:?}"),
            }
            assert_eq!(
                sent.all(),
                ["exec, configure mode: clear ospf neighbor 10.0.0.300"],
                "{why}"
            );
        }
    }

    /// What a line prints at the daemon is what the caller gets.
    #[tokio::test]
    async fn what_the_line_prints_is_returned() {
        let (host, _sent) = daemon(ExecCode::Show, "two sessions reset\n").await;

        let output = run(&host, "clear bgp ipv4 all").await.unwrap();

        assert_eq!(output, "two sessions reset\n");
    }

    /// A line the daemon did not execute printed nothing: a `show` comes
    /// back as the line itself, for the `Show` RPC, and that is no output.
    #[tokio::test]
    async fn a_line_that_was_not_executed_prints_nothing() {
        let (host, _sent) = daemon(ExecCode::RedirectShow, "show version").await;

        let output = run(&host, "show version").await.unwrap();

        assert_eq!(output, "");
    }

    /// No daemon to send the line to is its own error: `vtyctl clear`
    /// ends with status 3 on it, and the `vtysh` shim says FRR's words.
    #[tokio::test]
    async fn no_daemon_is_a_connect_error() {
        // A port nothing listens on: bound, read, and closed again.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let host = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);

        let refused = run(&host, "clear bgp ipv4 all").await;

        assert!(
            matches!(refused, Err(FetchError::Connect(_))),
            "{refused:?}"
        );
    }
}
