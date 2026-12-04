//! `infraternal mcp`: infraternal's own small MCP server over the action registry (D318, #686).
//!
//! An AI tool starts the command and speaks the Model Context Protocol on its standard input and
//! output: one JSON-RPC 2.0 message per line. Both eras of the protocol are served, and each
//! request says which it is: one carrying the per-request protocol version in `params._meta` (the
//! stateless revision, with `server/discover`) is answered in that revision's shapes, and any
//! other is a client that opens with `initialize`. Each tool is one registry entry, so its name, input
//! schema and instructions are the ones every other surface uses, and calling it sends that action
//! to a signed-in server with this machine's saved API key (D27, D371). Authority is the server's:
//! the same check and audit (surface `mcp`). Ordinary scoped actions run with the key (D333).
//! Exact-tap actions return the shared approval challenge (D427).
//!
//! The tools are the governed actions: the server's update actions and the publish node
//! assignment, plus People and host approval requests and result reads. A roll back is marked
//! destructive for the AI tool, because it discards what was written since the database copy.
//!
//! Messages are handled one at a time, in order, and a line is bounded to [`MAX_MESSAGE`]. The key
//! is read for each call, so signing in again with another scope takes effect without restarting
//! the AI tool. Standard output carries protocol messages only.

use crate::cli::api_actions::{Remote, RemoteFailure};
use infraternal_plugin_api::{ActionDef, Effect, JsonSchema, authority::Surface};
use serde_json::{Value, json};
use std::{future::Future, process::ExitCode};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The stateless revision: every request names it in `_meta`.
const STATELESS_VERSION: &str = "2026-07-28";
/// Revisions opened with `initialize`, newest first. A client that asks for one of them gets it;
/// any other request is answered with the newest.
const INITIALIZE_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
/// The `_meta` key that carries a stateless request's protocol version.
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// The `_meta` key that carries a stateless request's client capabilities.
const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// The `_meta` key under which a stateless result names this server.
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";
/// The longest message line read. Inputs are an action's few fields.
const MAX_MESSAGE: usize = 64 * 1024;

/// Describe the JSON-RPC response lines this command writes to standard output.
pub(crate) fn output_schema() -> JsonSchema {
    let mut result = JsonSchema::empty_object().with_description("Method-specific response.");
    result.additional_properties = Some(true);
    let error = JsonSchema::object(
        [
            (
                "code".to_owned(),
                JsonSchema::integer("JSON-RPC error code."),
            ),
            ("message".to_owned(), JsonSchema::string("What went wrong.")),
            (
                "data".to_owned(),
                JsonSchema::any("Optional error details."),
            ),
        ],
        ["code".to_owned(), "message".to_owned()],
    );
    JsonSchema::object(
        [
            (
                "jsonrpc".to_owned(),
                JsonSchema::string("JSON-RPC version 2.0."),
            ),
            (
                "id".to_owned(),
                JsonSchema::any("Echoed request ID, or null for an invalid request."),
            ),
            ("result".to_owned(), result),
            ("error".to_owned(), error),
        ],
        ["jsonrpc".to_owned(), "id".to_owned()],
    )
    .with_description(
        "One JSON-RPC object per output line. Each reply carries a result or an error.",
    )
}

/// The actions offered as tools: the same entries every other surface is built from.
fn actions() -> Vec<ActionDef> {
    let mut actions = infraternal_plugin_release::descriptor::UPDATE_ACTIONS.to_vec();
    #[cfg(feature = "plugin-mesh")]
    actions.extend(infraternal_plugin_mesh::descriptor::PUBLISH_ACTIONS);
    actions.extend(infraternal_plugin_api::PEOPLE_APPROVAL_ACTIONS.map(|(_, action)| action));
    actions.push(infraternal_plugin_api::PEOPLE_APPROVAL_RESULT);
    actions.push(infraternal_plugin_remote::REMOVE);
    actions.push(infraternal_plugin_api::HOST_APPROVAL_RESULT);
    actions
}

/// A tool's name: the action id with `_` for `.`, which every MCP client accepts.
fn tool_name(action: &ActionDef) -> String {
    action.id.replace('.', "_")
}

/// Whether an AI tool should treat the action as destroying data, and ask before it runs it.
///
/// The update roll back is declared as an ordinary change, because a destructive action must offer
/// a dry run and it has a plan in the status instead; it restores an older database copy, so
/// everything written since is lost.
fn discards(action: &ActionDef) -> bool {
    action.effect == Effect::Destructive
        || action.id == infraternal_plugin_release::descriptor::UPDATE_ROLLBACK.id
}

/// The `tools/list` entry of one action.
fn tool(action: &ActionDef) -> Value {
    let mut description = action.summary.to_owned();
    for instruction in action.instructions {
        description.push('\n');
        description.push_str(instruction);
    }
    // Every governed entry declares its input as a JSON schema; a test keeps it so.
    let schema =
        serde_json::from_str::<Value>(action.input.0).unwrap_or_else(|_| json!({"type":"object"}));
    json!({
        "name": tool_name(action),
        "description": description,
        "inputSchema": schema,
        "annotations": {
            "readOnlyHint": action.effect == Effect::Read,
            "destructiveHint": discards(action),
        },
    })
}

/// A tool refusal or the route's typed challenge ready for its adapter to display.
#[derive(Clone)]
enum ToolFailure {
    /// The action failed with this message.
    Refused(String),
    /// The server sent an approval or sign-in event.
    Challenge(Value),
}

impl From<String> for ToolFailure {
    fn from(message: String) -> Self {
        Self::Refused(message)
    }
}

impl From<&str> for ToolFailure {
    fn from(message: &str) -> Self {
        Self::Refused(message.to_owned())
    }
}

/// What runs a tool call: the signed-in server in the command, a fake in tests.
trait Server {
    /// Run `action` with `input`; the error is a sentence an AI tool can act on.
    fn call(
        &self,
        action: ActionDef,
        input: &Value,
    ) -> impl Future<Output = Result<Value, ToolFailure>>;
}

/// The server chosen by `--server`, or the only one this machine is signed in to.
struct SignedIn<'a> {
    /// The `--server` origin, if given.
    server: Option<&'a str>,
}

impl Server for SignedIn<'_> {
    async fn call(&self, action: ActionDef, input: &Value) -> Result<Value, ToolFailure> {
        let remote =
            Remote::signed_in(self.server, Surface::Mcp).map_err(|(message, _)| message)?;
        if let Some(scope) = action.api_scope {
            remote.require_scope(scope)?;
        }
        remote
            .call(action.id, input)
            .await
            .map_err(|failure| match failure {
                RemoteFailure::Challenge(event) => ToolFailure::Challenge(event),
                failure => ToolFailure::Refused(refusal(&failure)),
            })
    }
}

/// The sentence a tool result carries for a call without a result.
fn refusal(failure: &RemoteFailure) -> String {
    match failure {
        RemoteFailure::NotSent => {
            "The server could not be reached securely. Nothing was sent.".to_owned()
        }
        RemoteFailure::NoAnswer => "The server did not answer. The action may have run: read the current state before you repeat a change.".to_owned(),
        RemoteFailure::Refused(status, reason) => {
            let reason = reason.as_deref().unwrap_or(match status.as_u16() {
                401 | 403 => "the saved key is not authorized",
                429 => "this key reached its action limit; wait a minute",
                _ => "the server could not complete the action",
            });
            format!("The server refused: {reason}.")
        }
        RemoteFailure::Challenge(_) => "Approval needed.".to_owned(),
        RemoteFailure::Unreadable => "The server's answer could not be read.".to_owned(),
    }
}

/// A JSON-RPC success.
fn result(id: &Value, body: &Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"result":body})
}

/// A JSON-RPC error.
fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}})
}

/// This server's name and version.
fn server_info() -> Value {
    json!({"name": "infraternal", "version": infraternal_plugin_api::VERSION})
}

/// Answer one message line. Notifications and responses get no answer.
async fn answer(server: &impl Server, line: &[u8]) -> Option<Value> {
    let Ok(message) = serde_json::from_slice::<Value>(line) else {
        return Some(error(&Value::Null, -32700, "Parse error"));
    };
    let Some(object) = message.as_object() else {
        return Some(error(&Value::Null, -32600, "Invalid request"));
    };
    let id = object.get("id");
    let Some(method) = object.get("method").and_then(Value::as_str) else {
        // A response to a request this server never sends.
        if object.contains_key("result") || object.contains_key("error") {
            return None;
        }
        return Some(error(id.unwrap_or(&Value::Null), -32600, "Invalid request"));
    };
    let id = id?;
    let params = object.get("params").unwrap_or(&Value::Null);
    let meta = &params["_meta"];
    let stateless = !meta[META_VERSION].is_null() || method == "server/discover";
    if stateless {
        let Some(version) = meta[META_VERSION].as_str() else {
            return Some(error(id, -32602, "The request names no protocol version"));
        };
        if version != STATELESS_VERSION {
            let mut refusal = error(id, -32022, "Unsupported protocol version");
            refusal["error"]["data"] =
                json!({"supported": [STATELESS_VERSION], "requested": version});
            return Some(refusal);
        }
        if !meta[META_CAPABILITIES].is_object() {
            return Some(error(
                id,
                -32602,
                "The request names no client capabilities",
            ));
        }
    }
    // Neither the tools nor this answer depend on the key, but both name this build.
    let cached = json!({"ttlMs": 0, "cacheScope": "private"});
    let outcome = match method {
        "initialize" if !stateless => {
            let asked = params["protocolVersion"].as_str();
            let version = INITIALIZE_VERSIONS
                .iter()
                .find(|version| asked == Some(**version))
                .unwrap_or(&INITIALIZE_VERSIONS[0]);
            Ok(json!({
                "protocolVersion": version,
                "capabilities": {"tools": {}},
                "serverInfo": server_info(),
            }))
        }
        "server/discover" => {
            let mut discovery = cached;
            discovery["supportedVersions"] = json!([STATELESS_VERSION]);
            discovery["capabilities"] = json!({"tools": {}});
            Ok(discovery)
        }
        "ping" => Ok(json!({})),
        "tools/list" => {
            let mut list = if stateless { cached } else { json!({}) };
            list["tools"] = actions().iter().map(tool).collect();
            Ok(list)
        }
        "tools/call" => call(server, params).await,
        _ => Err((-32601, "Method not found")),
    };
    Some(match outcome {
        Ok(mut body) => {
            if stateless {
                body["resultType"] = json!("complete");
                body["_meta"] = json!({META_SERVER: server_info()});
            }
            result(id, &body)
        }
        Err((code, message)) => error(id, code, message),
    })
}

/// Run one `tools/call`. A refused or failed action is a tool result marked as an error, so the
/// AI tool reads why; only an unknown tool or malformed arguments are protocol errors.
async fn call(server: &impl Server, params: &Value) -> Result<Value, (i32, &'static str)> {
    let action = params["name"]
        .as_str()
        .and_then(|name| {
            actions()
                .into_iter()
                .find(|action| tool_name(action) == name)
        })
        .ok_or((-32602, "Unknown tool"))?;
    let input = match params.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(arguments @ Value::Object(_)) => arguments.clone(),
        Some(_) => return Err((-32602, "Tool arguments must be an object")),
    };
    Ok(match server.call(action, &input).await {
        Ok(value) => {
            let text = serde_json::to_string(&value).unwrap_or_default();
            let mut body = json!({"content":[{"type":"text","text":text}],"isError":false});
            if value.is_object() {
                body["structuredContent"] = value;
            }
            body
        }
        Err(ToolFailure::Refused(message)) => {
            json!({"content":[{"type":"text","text":message}],"isError":true})
        }
        Err(ToolFailure::Challenge(event)) => {
            let text = serde_json::to_string(&event).unwrap_or_default();
            json!({"content":[{"type":"text","text":text}], "structuredContent":event, "isError":true})
        }
    })
}

/// Serve messages from `input` to `output` until the input ends.
///
/// # Errors
/// A failed read or write of the two streams.
async fn serve(
    server: &impl Server,
    mut input: impl AsyncBufRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
) -> std::io::Result<()> {
    let mut line = Vec::new();
    // Set while the rest of an oversized line is still arriving.
    let mut skipping = false;
    let limit = u64::try_from(MAX_MESSAGE + 1).unwrap_or(u64::MAX);
    loop {
        line.clear();
        if (&mut input)
            .take(limit)
            .read_until(b'\n', &mut line)
            .await?
            == 0
        {
            return Ok(());
        }
        let ended = line.last() == Some(&b'\n');
        if skipping {
            skipping = !ended;
            continue;
        }
        let reply = if !ended && line.len() > MAX_MESSAGE {
            skipping = true;
            Some(error(&Value::Null, -32600, "Message too large"))
        } else if line.iter().all(u8::is_ascii_whitespace) {
            None
        } else {
            answer(server, &line).await
        };
        if let Some(reply) = reply {
            let mut bytes = serde_json::to_vec(&reply).map_err(std::io::Error::other)?;
            bytes.push(b'\n');
            output.write_all(&bytes).await?;
            output.flush().await?;
        }
    }
}

/// Run `infraternal mcp` on the process's standard streams.
pub(crate) fn run(matches: &clap::ArgMatches) -> ExitCode {
    let server = matches
        .try_get_one::<String>("server_override")
        .ok()
        .flatten()
        .map(String::as_str);
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("infraternal mcp could not start its async runtime.");
        return ExitCode::FAILURE;
    };
    let outcome = crate::block_on(&runtime, async {
        serve(
            &SignedIn { server },
            tokio::io::BufReader::new(tokio::io::stdin()),
            tokio::io::stdout(),
        )
        .await
    });
    // The runtime's blocking stdin read cannot be cancelled; do not wait for it.
    runtime.shutdown_background();
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

/// The protocol, the tool list and the bounds, against a fake server.
#[cfg(test)]
#[path = "mcp_tests.rs"]
mod tests;
