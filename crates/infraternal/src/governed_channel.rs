//! Where a command sends a governed action (#686): the control socket of the server on this
//! machine, or, with `--server`, a signed-in server with this machine's saved key.
//!
//! Both reach the same handler through the server's one authority check, so a command prints the
//! same answer either way. Only the way it is carried, and the sentences about that, differ.

use crate::cli::output::Exit;
use infraternal_server::release_control::{CallError, call};
use serde_json::Value;
use std::time::Duration;

/// A refused or impossible command: its sentence, the next step and the exit code.
pub(crate) type Explained = (String, &'static str, Exit);

/// How a command reaches the server that runs its action.
pub(crate) enum ServerChannel {
    /// The private control socket under this data folder (D400).
    Local(std::path::PathBuf),
    /// A signed-in server over bearer HTTPS.
    #[cfg(feature = "remote")]
    Remote(crate::cli::api_actions::Remote),
}

/// The next step after a remote refusal that more authority could change.
#[cfg(feature = "remote")]
const REMOTE_AUTHORITY: &str = "Check that your account holds the grant (updates: the owner or an administrator; publish nodes: also a Mesh role covering the node), then sign in with the scope the command names.";

impl ServerChannel {
    /// Choose the channel from `--server` (the shared option) and `--data`.
    ///
    /// # Errors
    /// Both options together, a build without remote commands, or no usable saved key.
    pub(crate) fn open(matches: &clap::ArgMatches) -> Result<Self, Explained> {
        let server = matches
            .try_get_one::<String>("server_override")
            .ok()
            .flatten();
        let data = matches.try_get_one::<String>("data").ok().flatten();
        let Some(server) = server else {
            return Ok(Self::Local(crate::server_data_directory(
                data.map(String::as_str),
                infraternal_status::Roots::detect,
            )));
        };
        if data.is_some() {
            return Err((
                "Use --data for the server on this machine or --server for another one, not both."
                    .into(),
                "Leave out --data to use your signed-in key.",
                Exit::Usage,
            ));
        }
        #[cfg(feature = "remote")]
        {
            crate::cli::api_actions::Remote::signed_in(
                Some(server),
                infraternal_plugin_api::authority::Surface::Cli,
            )
            .map(Self::Remote)
            .map_err(|(message, exit)| {
                (
                    message,
                    "Sign in with infraternal sign-in <server> and approve with your passkey.",
                    exit,
                )
            })
        }
        #[cfg(not(feature = "remote"))]
        {
            let _ = server;
            Err((
                "This build cannot manage another server.".into(),
                "Run the command on the server machine.",
                Exit::NotAllowed,
            ))
        }
    }

    /// Refuse before sending anything when the saved key was not approved for `definition`.
    ///
    /// # Errors
    /// The missing scope and how to get it. The local operator needs none.
    pub(crate) fn require(
        &self,
        definition: infraternal_plugin_api::ActionDef,
    ) -> Result<(), Explained> {
        match self {
            Self::Local(_) => {
                let _ = definition;
                Ok(())
            }
            #[cfg(feature = "remote")]
            Self::Remote(remote) => {
                let Some(scope) = definition.api_scope else {
                    return Err((
                        "This action has no API-key scope.".into(),
                        "Run the command on the server machine.",
                        Exit::NotAllowed,
                    ));
                };
                remote.require_scope(scope).map_err(|message| {
                    (
                        message,
                        "Approve the new key with your passkey, then run the command again.",
                        Exit::NotAllowed,
                    )
                })
            }
        }
    }

    /// Whether this channel can run `definition` at all, without reporting why not.
    pub(crate) fn permits(&self, definition: infraternal_plugin_api::ActionDef) -> bool {
        self.require(definition).is_ok()
    }

    /// Whether the server is another machine, reached with this machine's saved key.
    pub(crate) const fn is_remote(&self) -> bool {
        !matches!(self, Self::Local(_))
    }

    /// How often to read the status while a switch runs. A key is limited to 30 calls a minute.
    pub(crate) fn poll_interval(&self) -> Duration {
        match self {
            Self::Local(_) => Duration::from_secs(1),
            #[cfg(feature = "remote")]
            Self::Remote(_) => Duration::from_secs(5),
        }
    }

    /// Run `action` with `input` and return its result.
    ///
    /// # Errors
    /// The control socket's outcomes, which a remote call is translated into: nothing sent is
    /// [`CallError::NotRunning`], and a request without an answer is [`CallError::Closed`].
    pub(crate) async fn call(&self, action: &str, input: &Value) -> Result<Value, CallError> {
        match self {
            Self::Local(data) => call(data, action, input).await,
            #[cfg(feature = "remote")]
            Self::Remote(remote) => remote.call(action, input).await.map_err(remote_outcome),
        }
    }

    /// The sentences for a failure of a remote call; `None` for the local socket, whose commands
    /// have their own.
    pub(crate) fn explain(&self, error: &CallError) -> Option<Explained> {
        match self {
            Self::Local(_) => {
                let _ = error;
                None
            }
            #[cfg(feature = "remote")]
            Self::Remote(_) => Some(explain_remote(error)),
        }
    }
}

/// Translate a remote failure into the outcomes the commands already handle.
#[cfg(feature = "remote")]
fn remote_outcome(failure: crate::cli::api_actions::RemoteFailure) -> CallError {
    use crate::cli::api_actions::RemoteFailure;
    use hyper::StatusCode;
    match failure {
        RemoteFailure::NotSent => CallError::NotRunning,
        RemoteFailure::NoAnswer => CallError::Closed,
        RemoteFailure::Unreadable => CallError::Broken,
        RemoteFailure::Challenge(event) => CallError::Challenge(event),
        RemoteFailure::Refused(status, reason) => match (status, reason) {
            (StatusCode::TOO_MANY_REQUESTS, _) => {
                CallError::Refused("this key reached its action limit".into())
            }
            (_, Some(reason)) => CallError::Refused(reason),
            (StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN, None) => CallError::NotAllowed,
            (StatusCode::NOT_FOUND, None) => {
                CallError::Refused("the server does not offer this action".into())
            }
            // A proxy answering for a server that is restarting.
            (
                StatusCode::BAD_GATEWAY
                | StatusCode::SERVICE_UNAVAILABLE
                | StatusCode::GATEWAY_TIMEOUT,
                None,
            ) => CallError::Closed,
            (_, None) => CallError::Broken,
        },
    }
}

/// The remote sentences, each with its next step.
#[cfg(feature = "remote")]
fn explain_remote(error: &CallError) -> Explained {
    match error {
        CallError::NotRunning => (
            "The server could not be reached securely.".into(),
            "Check the address given to --server and your network, then try again.",
            Exit::Unreachable,
        ),
        CallError::NotAllowed => (
            "The saved server key is no longer authorized.".into(),
            "Sign in again with infraternal sign-in <server> and the scope the command needs.",
            Exit::NotAllowed,
        ),
        CallError::Closed => (
            "The server did not answer.".into(),
            "Wait a moment, then read the current state before you repeat a change.",
            Exit::Unreachable,
        ),
        CallError::Challenge(event) => (
            crate::cli::api_actions::challenge_details(event),
            "Complete the requested approval, then run the command again.",
            Exit::NotAllowed,
        ),
        CallError::Refused(reason) if reason == "not permitted" => (
            "The server refused: not permitted.".into(),
            REMOTE_AUTHORITY,
            Exit::NotAllowed,
        ),
        CallError::Refused(reason) if reason == "invalid input" => (
            "The server did not accept those inputs.".into(),
            "See the command's --help.",
            Exit::Usage,
        ),
        CallError::Refused(reason) => (
            format!("The server refused: {reason}."),
            "Read the current state, then try again.",
            Exit::Failed,
        ),
        CallError::Broken => (
            "The server's answer could not be read.".into(),
            "Run it again; if it keeps failing, check the server's version.",
            Exit::Failed,
        ),
    }
}

/// Which channel the options choose, and the translation of remote outcomes.
#[cfg(all(test, feature = "remote"))]
#[path = "governed_channel_tests.rs"]
mod tests;
