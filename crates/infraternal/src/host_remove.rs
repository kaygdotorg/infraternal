//! Adapts the remote plugin's removal action to private-stdin HTTPS requests and organized CLI
//! results [16][168][202], #87. The finish step exchanges the dry run for an exact approval
//! link (D427). Approval can remove the installation and its data (D398).
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    io::{self, Read},
    process::ExitCode,
};
use uuid::Uuid;

use crate::cli::output::{CommandResult, CommandState, Exit, emit};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    session: String,
    #[serde(default)]
    review: Option<String>,
}
/// Which removal request one run sends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Step {
    /// The dry run.
    Start,
    /// Ask for approval of the removal reviewed in the dry run.
    Finish,
}
impl Step {
    /// Use `--finish` to submit the dry-run review.
    pub(crate) fn from_flags(finish: bool) -> Self {
        if finish { Self::Finish } else { Self::Start }
    }
    /// The server route this step posts to.
    fn path(self) -> &'static str {
        match self {
            Self::Start => "/remote/hosts/remove/start",
            Self::Finish => "/remote/hosts/remove/finish",
        }
    }
}
/// Why a removal request stopped, carrying a plain server sentence when one was supplied.
enum RequestFailure {
    /// The request was refused without a user-facing reason.
    Denied,
    /// The server returned a plain reason that the person should read.
    Refused(String),
}
impl From<io::Error> for RequestFailure {
    /// Treat transport and input failures as the generic refusal.
    fn from(_: io::Error) -> Self {
        Self::Denied
    }
}
/// Session cookies and reviews enter only through bounded private stdin.
pub(crate) fn run(server: &str, host: Uuid, step: Step, machine: bool) -> ExitCode {
    let operation = || -> std::result::Result<Value, RequestFailure> {
        let mut bytes = Vec::new();
        io::stdin().take(32769).read_to_end(&mut bytes)?;
        if bytes.len() > 32768 {
            return Err(RequestFailure::Denied);
        }
        let input: Input = serde_json::from_slice(&bytes).map_err(|_| RequestFailure::Denied)?;
        let body = match step {
            Step::Finish => {
                json!({"host_id":host,"review":input.review.ok_or(RequestFailure::Denied)?})
            }
            Step::Start => json!({"host_id":host,"uninstall":true}),
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        crate::block_on(&runtime, async {
            tokio::time::timeout(
                std::time::Duration::from_secs(20),
                request(server, &input.session, step.path(), body),
            )
            .await
            .map_err(|_| RequestFailure::Denied)?
        })
    };
    match operation() {
        // The review or the result of the hosted action travels in `data`; the
        // sentence says which step the person is on.
        Ok(value) => {
            if !machine
                && value["type"] == "challenge"
                && url::Url::parse(server)
                    .ok()
                    .and_then(|server| {
                        crate::cli::api_actions::print_action_approval(
                            &server,
                            "action-approval",
                            &value,
                        )
                    })
                    .is_none()
            {
                return super::output::refuse(
                    false,
                    infraternal_plugin_remote::REMOVE.id,
                    "The server returned an invalid approval link.",
                    "Run the host removal dry run again.",
                    Exit::NotAllowed,
                );
            }
            let result = command_result(value, step == Step::Finish, machine);
            emit(result, machine, Exit::Ok)
        }
        Err(RequestFailure::Refused(message)) => super::output::refuse(
            machine,
            infraternal_plugin_remote::REMOVE.id,
            &message,
            "",
            Exit::NotAllowed,
        ),
        Err(RequestFailure::Denied) => super::output::refuse(
            machine,
            infraternal_plugin_remote::REMOVE.id,
            "Host removal was refused.",
            "Use a live owner session and pass the dry-run review on standard input.",
            Exit::NotAllowed,
        ),
    }
}
/// Present the dry run or final response, keeping structured fields for scripts.
/// Human output hides the private review but includes any manual uninstall command.
fn command_result(value: Value, finish: bool, machine: bool) -> CommandResult<Value> {
    if finish && value["type"] == "challenge" && value["action_id"] == "remote.host.remove" {
        return CommandResult::new(
            "remove-host",
            CommandState::Pending,
            "Approval needed.",
            value,
        );
    }
    let (state, message, next) = if finish {
        (
            if value["state"] == "pending" {
                CommandState::Pending
            } else {
                CommandState::Ready
            },
            value["message"]
                .as_str()
                .unwrap_or("The host was removed.")
                .to_owned(),
            "",
        )
    } else {
        (
            CommandState::Pending,
            "Review what removing this host does.".to_owned(),
            "To ask for approval, pass the session and review on standard input with --finish within two minutes.",
        )
    };
    // A short pending status must not hide the separate ownership-checked
    // uninstall command. Avoid repeating it when the sentence includes it.
    let manual = value["manual"]
        .as_str()
        .filter(|command| finish && !machine && !command.is_empty() && !message.contains(*command))
        .map(str::to_owned);
    // The review is for scripts; a person at a terminal needs the sentence, not the capability.
    let data = if machine { value } else { json!({}) };
    let mut result = CommandResult::new("remove-host", state, message, data);
    if !next.is_empty() {
        result = result.with_next_step(next);
    }
    if let Some(manual) = manual {
        result = result.with_next_step(manual);
    }
    result
}

/// Read a 409 response as the plain sentence the CLI shows. Other statuses and malformed
/// bodies return `None`, keeping the generic refusal.
fn conflict_failure(status: hyper::StatusCode, bytes: &[u8]) -> Option<RequestFailure> {
    if status != hyper::StatusCode::CONFLICT {
        return None;
    }
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let message = value["error"]
        .as_str()
        .filter(|text| !text.is_empty() && text.len() <= 256)?;
    Some(RequestFailure::Refused(message.to_owned()))
}

/// Post `body` to `path` on `server` over verified TLS with the session cookie,
/// and read a bounded JSON answer or a typed approval challenge.
async fn request(
    server: &str,
    cookie: &str,
    path: &str,
    body: Value,
) -> std::result::Result<Value, RequestFailure> {
    use http_body_util::BodyExt;
    let url = url::Url::parse(server).map_err(|_| RequestFailure::Denied)?;
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(RequestFailure::Denied);
    }
    let name = url.host_str().ok_or(RequestFailure::Denied)?;
    let connector =
        crate::remote::outbound_tls_connector(None).map_err(|_| RequestFailure::Denied)?;
    let socket = tokio::net::TcpStream::connect((
        name,
        url.port_or_known_default().ok_or(RequestFailure::Denied)?,
    ))
    .await?;
    let stream = crate::remote::connect_public_https(&connector, name, socket)
        .await
        .map_err(|_| RequestFailure::Denied)?;
    let (mut sender, connection) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream))
            .await
            .map_err(|_| RequestFailure::Denied)?;
    let task = Connection(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let request = hyper::Request::builder()
        .method("POST")
        .uri(path)
        .header(
            "host",
            url[url::Position::BeforeHost..url::Position::AfterPort].to_owned(),
        )
        .header("origin", url.origin().ascii_serialization())
        .header(infraternal_plugin_api::authority::SURFACE_HEADER, "cli")
        .header("cookie", cookie)
        .header("content-type", "application/json")
        .body(http_body_util::Full::new(bytes::Bytes::from(
            serde_json::to_vec(&body).map_err(|_| RequestFailure::Denied)?,
        )))
        .map_err(|_| RequestFailure::Denied)?;
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| RequestFailure::Denied)?;
    let status = response.status();
    let bytes = http_body_util::Limited::new(response.into_body(), 32768)
        .collect()
        .await
        .map_err(|_| RequestFailure::Denied)?
        .to_bytes();
    drop(task);
    if let Some(failure) = conflict_failure(status, &bytes) {
        return Err(failure);
    }
    if !matches!(
        status,
        hyper::StatusCode::OK | hyper::StatusCode::PRECONDITION_REQUIRED
    ) {
        return Err(RequestFailure::Denied);
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| RequestFailure::Denied)?;
    if status == hyper::StatusCode::PRECONDITION_REQUIRED
        && (value["type"] != "challenge" || value["action_id"] != "remote.host.remove")
    {
        return Err(RequestFailure::Denied);
    }
    Ok(value)
}
struct Connection(tokio::task::JoinHandle<()>);
impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    //! Human rendering and transport regressions for reviewed host removal.
    /// Human output must include the structured leftover-install command even
    /// when a pending response has only a short status sentence.
    #[test]
    fn pending_removal_prints_manual_command_for_people() {
        use crate::cli::output::{RenderOptions, render_pretty};
        let command =
            "/usr/local/bin/infraternal --bootstrap-uninstall 0123456789abcdef0123456789abcdef";
        let value = serde_json::json!({"state":"pending", "message":"worker: revoked, cleanup pending.", "manual":command});
        let result = super::command_result(value, true, false);
        let output = render_pretty(
            &result,
            RenderOptions {
                terminal: false,
                color: infraternal_plugin_api::present::ColorDepth::None,
                hyperlinks: false,
                width: 100,
            },
        )
        .unwrap();
        assert!(
            output.contains(command),
            "manual uninstall missing from human output: {output}"
        );
        assert_eq!(result.state, crate::cli::output::CommandState::Pending);
        assert_eq!(result.data, serde_json::json!({}));
    }

    /// A connected host's answer comes back in the removal result (#409): people
    /// read which kernel objects it left in place, scripts get them as `left`.
    #[test]
    fn removed_result_names_what_the_host_left() {
        use crate::cli::output::{RenderOptions, render_pretty};
        let line = "Left infraternal0 because infraternal didn't create it here.";
        let value = serde_json::json!({"state":"removed", "host_cleanup":"requested",
            "message":format!("worker was removed. Its infraternal agent is uninstalling itself. {line}"),
            "manual":null, "left":["infraternal0"]});
        let human = super::command_result(value.clone(), true, false);
        let output = render_pretty(
            &human,
            RenderOptions {
                terminal: false,
                color: infraternal_plugin_api::present::ColorDepth::None,
                hyperlinks: false,
                width: 120,
            },
        )
        .unwrap();
        // The renderer wraps long sentences; compare the words, not the breaks.
        let words = output.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            words.contains(line),
            "left object missing from human output: {output}"
        );
        assert_eq!(human.state, crate::cli::output::CommandState::Ready);
        let machine = super::command_result(value, true, true);
        assert_eq!(machine.data["left"], serde_json::json!(["infraternal0"]));
    }
    /// A 409 reply carries the server's plain protected-host sentence into the CLI failure.
    #[test]
    fn conflict_status_returns_the_server_agent_sentence() {
        let body = br#"{"error":"This is the infraternal agent on your server, so it can't be removed.","code":"server_agent"}"#;
        match super::conflict_failure(hyper::StatusCode::CONFLICT, body) {
            Some(super::RequestFailure::Refused(message)) => assert_eq!(
                message,
                "This is the infraternal agent on your server, so it can't be removed."
            ),
            _ => panic!("the CLI did not keep the server's 409 sentence"),
        }
        assert!(
            super::conflict_failure(hyper::StatusCode::FORBIDDEN, body).is_none(),
            "only a 409 carries the protected-host reason"
        );
        assert!(
            super::conflict_failure(hyper::StatusCode::CONFLICT, b"not json").is_none(),
            "a malformed 409 body falls back to the generic refusal"
        );
    }
}
