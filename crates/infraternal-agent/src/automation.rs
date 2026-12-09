//! Saved-shell CLI actions stay within the caller's host and account; no environment value grants authority (D288/D314).
//!
//! The bounded local action socket checks peer credentials, live shim credentials and the
//! caller's kernel ancestry. That saved-shell check applies to this CLI action path. Raw
//! shim sockets use the separate OS-user boundary in `contracts/shim.md`: same-UID processes
//! are trusted, while other UIDs are refused. No server or account boundary is crossed.
mod metadata;
mod operations;
/// Strips terminal controls from output for `wait --match` and `watch`.
mod visible;
/// `infraternal windows`: checks a request and relays it to the server (D493).
pub(crate) mod windows;
use crate::sessions::{self, Session};
use serde::Serialize;
use serde_json::{Value, json};
use std::{io, os::unix::fs::MetadataExt, path::Path, time::Duration};
pub use visible::Visible;

/// Shared definitions generate command parsing, help and short skills.
#[must_use]
pub fn actions() -> Vec<infraternal_plugin_api::ActionDefinition> {
    let mut actions = metadata::actions();
    actions.extend(windows::actions());
    actions.push(tmux_action());
    actions
}

/// `infraternal tmux <command> …`: the tmux-compatible subset (D311, D314, D493). The CLI
/// reads the tmux words itself and runs each as the `sessions` or `windows` verb it means,
/// so this definition only gives the command its help, skill and trailing words.
fn tmux_action() -> infraternal_plugin_api::ActionDefinition {
    use infraternal_plugin_api::{
        ActionContract, ActionDefinition, ActionEffect, ActionTarget, CliDryRun, CliHandler,
        JsonSchema,
    };
    ActionDefinition::new(
        ["tmux"],
        "Run a tmux command from the supported subset on your sessions.",
        "Use the tmux commands you know on your own sessions on this host.",
        [
            "Supported: new-session, send-keys, capture-pane, list-sessions, kill-session, split-window.",
            "split-window puts a new session beside (-h) or below (-v) the window this runs in.",
            "Anything else answers \"not supported\"; nothing ever attaches.",
        ],
        JsonSchema::object(
            [
                (
                    "state".to_owned(),
                    JsonSchema::string("Private state folder of the local infraternal agent."),
                ),
                (
                    "args".to_owned(),
                    JsonSchema::array(
                        JsonSchema::string("A tmux word."),
                        "The tmux command and its options, such as send-keys -t build make Enter.",
                    ),
                ),
            ],
            ["args".to_owned()],
        ),
        JsonSchema::command_result_with(JsonSchema::empty_object()),
        ActionContract::new(
            ActionTarget::Session,
            ActionEffect::Write,
            "sessions.tmux",
            CliDryRun::Unsupported,
        ),
    )
    .with_cli_handler(CliHandler::Sessions)
    .with_cli_positionals(["args"])
    .with_example(
        "infraternal tmux send-keys -t build 'make test' Enter",
        "Type make test and press Enter in the session named build.",
    )
}

/// Validate a request for one local action id (`sessions.read`, `windows.open`)
/// before connecting; the infraternal agent repeats this on what it receives.
/// # Errors
/// Returns a usage result with a concrete correction.
pub fn validate_action(action: &str, input: &Value) -> Result<(), Reply> {
    match action.split_once('.') {
        Some(("windows", verb)) => windows::validate(verb, input),
        Some(("sessions", verb)) => validate(verb, input),
        _ => Err(Reply::error(
            2,
            "Unknown command.",
            "Run infraternal --help.",
        )),
    }
}

/// Bounded result carried inside the existing public Call/Result framing.
#[derive(Debug, Serialize)]
pub struct Reply {
    pub code: u8,
    pub message: String,
    pub next: String,
    pub data: Value,
}
impl Reply {
    /// Decode through the shared JSON parser, avoiding a second typed visitor.
    /// # Errors
    /// Refuses malformed results while permitting additive future fields.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        let mut value: Value = serde_json::from_slice(bytes)?;
        let code = value["code"]
            .as_u64()
            .and_then(|n| u8::try_from(n).ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        let Value::String(message) = value["message"].take() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let Value::String(next) = value["next"].take() else {
            return Err(io::ErrorKind::InvalidData.into());
        };
        let data = value
            .as_object_mut()
            .and_then(|object| object.remove("data"))
            .ok_or(io::ErrorKind::InvalidData)?;
        Ok(Self {
            code,
            message,
            next,
            data,
        })
    }
    fn ok(message: &str, data: Value) -> Self {
        Self {
            code: 0,
            message: message.into(),
            next: String::new(),
            data,
        }
    }
    /// The reply when too many waits and watches already run on this host.
    #[must_use]
    pub fn busy() -> Self {
        Self::error(
            5,
            "Too many session waits and watches are running on this host.",
            "Finish or stop one of them (Ctrl-C), then try again.",
        )
    }
    /// A refusal with result `code`, a message for the caller and the `next` step to try.
    pub(super) fn error(code: u8, message: impl Into<String>, next: &str) -> Self {
        Self {
            code,
            message: message.into(),
            next: next.into(),
            data: json!({}),
        }
    }
}

/// Fuzz hook: the saved-names decoder must refuse or return only valid rows.
#[cfg(any(test, feature = "parser-checks"))]
pub(crate) fn check_names_sample(bytes: &[u8]) {
    if let Ok(names) = operations::decode_names(bytes) {
        for (id, entry) in &names {
            assert!(uuid::Uuid::parse_str(id).is_ok());
            assert!(entry["name"].as_str().is_some_and(name));
            assert!(
                entry["uid"]
                    .as_u64()
                    .is_some_and(|uid| u32::try_from(uid).is_ok())
            );
        }
    }
}

/// Validate syntax before connecting; the daemon repeats this on untrusted socket input.
/// # Errors
/// Returns a usage result with a concrete correction.
pub fn validate(verb: &str, input: &Value) -> Result<(), Reply> {
    let bad = || {
        Reply::error(
            2,
            "Invalid session arguments.",
            "Run infraternal sessions --help; targets use <host>:<session>.",
        )
    };
    let object = input.as_object().ok_or_else(bad)?;
    let definitions = metadata::actions();
    let definition = definitions
        .iter()
        .find(|a| a.command.last().map(String::as_str) == Some(verb))
        .or_else(|| (verb == "list").then(|| &definitions[0]))
        .ok_or_else(bad)?;
    if object
        .keys()
        .any(|key| key == "state" || !definition.input_schema.properties.contains_key(key))
        || definition
            .input_schema
            .required
            .iter()
            .any(|key| !object.contains_key(key))
    {
        return Err(bad());
    }
    if verb == "wait" && !object.contains_key("until_idle") && !object.contains_key("match") {
        return Err(Reply::error(
            2,
            "Say what to wait for.",
            "Add --until-idle <duration> (such as 2s) or --match <regex>, or both.",
        ));
    }
    for (key, value) in object {
        let valid = match key.as_str() {
            "after" => value
                .as_str()
                .is_some_and(|s| uuid::Uuid::parse_str(s).is_ok()),
            "last" => value.as_u64().is_some_and(|n| (1..=10000).contains(&n)),
            "name" | "host" => value.as_str().is_some_and(name),
            "target" => value
                .as_str()
                .and_then(|t| t.split_once(':'))
                .is_some_and(|(m, s)| name(m) && name(s)),
            "text" => value.as_str().is_some_and(|t| t.len() <= 4096),
            "until_idle" | "timeout" => value.as_str().and_then(duration).is_some(),
            "match" => value
                .as_str()
                .is_some_and(|pattern| pattern_of(pattern).is_some()),
            "from" => value.as_u64().is_some(),
            "command" => value.as_array().is_some_and(|args| {
                !args.is_empty()
                    && args
                        .iter()
                        .all(|a| a.as_str().is_some_and(|a| !a.contains('\0')))
                    && args[0].as_str().is_some_and(|a| !a.is_empty())
            }),
            _ => false,
        };
        if !valid {
            return Err(bad());
        }
    }
    Ok(())
}
/// Longest wait or idle period a caller may ask for. A day covers any build;
/// a longer wait is better written as a loop the caller controls.
const MAX_WAIT: Duration = Duration::from_hours(24);

/// Reads a duration such as `500ms`, `2s`, `10m` or `1h` (D314's `--until-idle`
/// and `--timeout`). A bare number means seconds. Zero and anything over a day
/// are refused, so a typo can't turn into a wait that never ends.
#[must_use]
pub fn duration(text: &str) -> Option<Duration> {
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    if number.is_empty() || number.len() > 9 {
        return None;
    }
    let number: u64 = number.parse().ok()?;
    let value = match unit {
        "ms" => Duration::from_millis(number),
        "" | "s" => Duration::from_secs(number),
        "m" => Duration::from_secs(number.checked_mul(60)?),
        "h" => Duration::from_secs(number.checked_mul(3600)?),
        _ => return None,
    };
    (!value.is_zero() && value <= MAX_WAIT).then_some(value)
}

/// Compiles a `--match` pattern with bounded size, so a hostile pattern costs
/// the infraternal agent a refusal and never a stall. The engine is linear in
/// the text it scans.
#[must_use]
pub fn pattern_of(pattern: &str) -> Option<regex_lite::Regex> {
    if pattern.is_empty() || pattern.len() > 512 {
        return None;
    }
    regex_lite::RegexBuilder::new(pattern)
        .size_limit(256 * 1024)
        .nest_limit(64)
        .build()
        .ok()
}

fn name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 64
        && text != "."
        && text != ".."
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

fn parent(pid: u32, uid: u32) -> io::Result<u32> {
    let path = format!("/proc/{pid}");
    if std::fs::metadata(&path)?.uid() != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let record = std::fs::read_to_string(format!("{path}/stat"))?;
    record
        .rsplit_once(')')
        .and_then(|(_, rest)| rest.split_whitespace().nth(1))
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| io::ErrorKind::InvalidData.into())
}
fn belongs(mut pid: u32, uid: u32, shim: u32) -> bool {
    // Bound kernel-tree work, fail closed on reparenting, inaccessible records or UID transitions.
    for _ in 0..128 {
        if pid == shim {
            return true;
        }
        let Ok(next) = parent(pid, uid) else {
            return false;
        };
        if next <= 1 || next == pid {
            return false;
        }
        pid = next;
    }
    false
}
fn same_account(session: &Session, uid: u32, names: &operations::Names) -> bool {
    session.peer.peer_cred().is_ok_and(|peer| {
        peer.pid()
            .is_some_and(|pid| u32::try_from(pid).ok() == Some(session.pid))
    }) && ((uid != 0 && session.peer.peer_cred().is_ok_and(|peer| peer.uid() == uid))
        || names
            .get(&uuid::Uuid::from_bytes(session.id).to_string())
            .is_some_and(|entry| entry["uid"].as_u64() == Some(u64::from(uid)))
        || std::fs::read_to_string(format!(
            "/proc/{}/task/{}/children",
            session.pid, session.pid
        ))
        .is_ok_and(|children| {
            children
                .split_whitespace()
                .filter_map(|pid| pid.parse::<u32>().ok())
                .any(|pid| parent(pid, uid).ok() == Some(session.pid))
        }))
}

/// The checks every session and window request passes before it touches a
/// session: the caller runs inside one of its own saved sessions on this host
/// (code 3 otherwise), and the request names no other host (code 3, D288).
/// Hands on the live sessions of the caller's account and their saved names.
async fn check(state: &Path, uid: u32, pid: u32, input: &Value) -> io::Result<Step> {
    let names = operations::load(state)?;
    let mut live = sessions::discover(state).await?;
    live.retain(|session| same_account(session, uid, &names));
    if !live.iter().any(|s| belongs(pid, uid, s.pid)) {
        return Ok(Step::Done(Reply::error(
            3,
            "Run this command from your saved infraternal session.",
            "Open a terminal in the app on this host and account, then run the command there.",
        )));
    }
    let hostname = nix::unistd::gethostname()?.to_string_lossy().into_owned();
    let elsewhere = ["host", "target", "beside", "below"].iter().any(|key| {
        let value = input.get(*key).and_then(Value::as_str);
        let host = if *key == "host" {
            value
        } else {
            value.and_then(|s| s.split_once(':').map(|(m, _)| m))
        };
        host.is_some_and(|m| m != "local" && m != hostname)
    });
    if elsewhere {
        return Ok(Step::Done(Reply::error(
            3,
            "Cross-host session automation is not allowed yet.",
            "Run on the target host in your saved session; remote control requires an access rule and approval.",
        )));
    }
    Ok(Step::Ready(live, names))
}

/// The saved session the caller runs inside, by its kernel process tree.
fn caller(live: &[Session], uid: u32, pid: u32) -> Option<[u8; 16]> {
    live.iter().find(|s| belongs(pid, uid, s.pid)).map(|s| s.id)
}

/// Follow a session's output for `infraternal sessions watch`, sending each
/// chunk as a reply on `chunks` (the local socket writes them in order). Ends
/// with one final reply: the session ended, or a refusal with its fix. Stops
/// without a reply when the receiver is dropped (the CLI went away).
///
/// Same authority as [`execute`]; watching never writes to the session.
pub(crate) async fn watch(
    state: &Path,
    uid: u32,
    pid: u32,
    bytes: &[u8],
    chunks: tokio::sync::mpsc::Sender<Reply>,
) {
    let refusal = async {
        let input: Value = serde_json::from_slice(bytes).map_err(|_| {
            Reply::error(2, "Invalid session request.", "Use infraternal sessions --help.")
        })?;
        validate("watch", &input)?;
        let (mut live, names) = match check(state, uid, pid, &input).await {
            Ok(Step::Ready(live, names)) => (live, names),
            Ok(Step::Done(reply)) => return Err(reply),
            Err(_) => return Err(Reply::error(5, "The session list could not be read.", "Check that the infraternal agent is running, then try again.")),
        };
        let wanted = input["target"].as_str().and_then(|t| t.split_once(':')).map_or("", |(_, s)| s);
        let Some(index) = live.iter().position(|s| operations::matches(s, &names, wanted)) else {
            return Err(operations::missing(wanted, &live, &names));
        };
        let session = live.swap_remove(index);
        drop(live);
        operations::watch(session, &input, &chunks).await.map_err(|_| {
            Reply::error(1, "Lost the link to the session while watching.", "Check whether it is still running with infraternal sessions, then watch again.")
        })
    }
    .await;
    if let Err(reply) = refusal {
        let _ = chunks.send(reply).await;
    }
}

/// What the caller checks in [`execute`] hand on.
enum Step {
    /// A reply decided by the checks themselves (a refusal).
    Done(Reply),
    /// The live sessions and names for a request that passed every check.
    Ready(Vec<Session>, operations::Names),
}

/// Hang guard for one verb's exchange with a shim (`read`, `send`, `close`,
/// or `list`, which has none). It only detects a stuck shim; it is not a
/// latency budget. A loaded host may answer slowly and still succeeds.
const EXCHANGE_HANG: Duration = Duration::from_secs(30);

/// Runs one `infraternal sessions` request for a local caller and returns its
/// reply envelope. This is the infraternal agent's side of the CLI's
/// `sessions list/new/send/read/close`.
///
/// - `state` is the infraternal agent's state directory (session sockets and
///   saved names live under it).
/// - `uid` and `pid` are the caller's kernel-authenticated user and process.
/// - `verb` is the subcommand; `bytes` is its JSON input, validated against
///   the verb's schema before anything touches the filesystem.
///
/// Authority: the caller must run inside one of its own saved sessions on this
/// machine. Its process tree must descend from a live session shim of the same
/// account (code 3 otherwise), and a target on another machine is refused
/// (code 3). Only sessions of the caller's account are visible.
///
/// Bounds: discovery bounds each shim's Hello by `HANDSHAKE`; `new` launches
/// under the launch's own progress rule; other verbs' shim exchange is
/// bounded by the hang-only `EXCHANGE_HANG`, whose expiry replies code 5. A
/// successful `new` replies only after its saved name is durable; a failed
/// name save closes the new session and replies code 1.
pub(crate) async fn execute(state: &Path, uid: u32, pid: u32, verb: &str, bytes: &[u8]) -> Reply {
    let Ok(input) = serde_json::from_slice::<Value>(bytes) else {
        return Reply::error(
            2,
            "Invalid session request.",
            "Use infraternal sessions --help.",
        );
    };
    if let Err(reply) = validate(verb, &input) {
        return reply;
    }
    let mut pending = None;
    // No clock covers the whole request (kayg on #355, 79296). Each part is
    // bounded by its own progress rule instead:
    // - discovery bounds every shim's Hello with `HANDSHAKE` (2 s), so a stuck
    //   shim still fails fast;
    // - a `new` launch fails on launcher exit, with `LAUNCH` only detecting a
    //   hang (#324);
    // - the verb's shim exchange has the hang-only `EXCHANGE_HANG`.
    // The old 4 s whole-request deadline reported a loaded but progressing
    // host as unreachable (exit 5), and could cut a launch mid-start.
    let checked = check(state, uid, pid, &input).await;
    let result = match checked {
        Ok(Step::Ready(live, names)) if verb == "new" => {
            Ok(operations::create(state, uid, &input, &live, names, &mut pending).await)
        }
        // A wait is bounded by the caller's own --timeout, not the hang guard.
        Ok(Step::Ready(live, names)) if verb == "wait" => {
            Ok(operations::run(state, uid, verb, &input, live, names, &mut pending).await)
        }
        Ok(Step::Ready(live, names)) => {
            tokio::time::timeout(
                EXCHANGE_HANG,
                operations::run(state, uid, verb, &input, live, names, &mut pending),
            )
            .await
        }
        Ok(Step::Done(reply)) => Ok(Ok(reply)),
        Err(error) => Ok(Err(error)),
    };
    // A created session's name is made durable off the reactor and outside
    // every bound above: success still means the name is saved, and a disk busy with
    // writeback delays only this reply, never other terminals (#334).
    let published = match pending {
        Some(publication) => publication
            .await
            .unwrap_or_else(|error| Err(io::Error::other(error))),
        None => Ok(()),
    };
    match result {
        Ok(Ok(reply)) if published.is_ok() => reply,
        Ok(_) => Reply::error(
            1,
            "The session operation failed.",
            "List sessions and check whether the target is still running before retrying.",
        ),
        Err(_) => Reply::error(
            5,
            "The session did not reply in time; the operation may have started.",
            "List sessions before retrying a change.",
        ),
    }
}

#[cfg(test)]
mod tests {
    //! Rejects malformed requests before filesystem/process discovery and unproven caller trees.
    use super::*;

    /// A loaded but progressing host is not reported unreachable. The fake
    /// shim answers discovery's Hello after 1.9 s (inside `HANDSHAKE`) and the
    /// read after another 2.5 s: 4.4 s in all, with every step progressing. The
    /// old 4 s whole-request clock returned exit 5 here (#355; kayg on 79296).
    /// Paused tokio time makes the schedule exact and the test instant.
    #[tokio::test(start_paused = true)]
    async fn slow_but_progressing_read_is_not_reported_unreachable() {
        use infraternal_shim::frame::Frame as Shim;
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        use tokio::io::AsyncWriteExt;
        let uid = nix::unistd::Uid::effective().as_raw();
        if uid == 0 {
            return; // Root sessions need saved names; this checks only the clock.
        }
        let id = *uuid::Uuid::new_v4().as_bytes();
        let fixture = crate::socket_test_dir(format!(
            "state/sessions/{}.sock",
            uuid::Uuid::from_bytes(id).simple()
        ));
        let state = fixture.path().join("state");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(state.join("sessions"))
            .unwrap();
        let socket = sessions::rendezvous(&state, id);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600)).unwrap();
        let shim = tokio::spawn(async move {
            let (mut peer, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(1900)).await;
            let hello = Shim::Hello {
                version: 1,
                caps: 0,
                session: id,
                pid: std::process::id(),
                created: 0,
                cols: 80,
                rows: 24,
                head: 3,
                start: 0,
            };
            peer.write_all(&hello.encode().unwrap()).await.unwrap();
            let mut reader = sessions::Reader::default();
            while let Ok(frame) = reader.read(&mut peer).await {
                if let Shim::ReadFrom(seq) = frame {
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                    let output = Shim::Output(seq, b"abc".to_vec());
                    peer.write_all(&output.encode().unwrap()).await.unwrap();
                }
            }
        });
        let request = json!({"target": format!("local:{}", uuid::Uuid::from_bytes(id)), "last": 1});
        let reply = execute(
            &state,
            uid,
            std::process::id(),
            "read",
            &serde_json::to_vec(&request).unwrap(),
        )
        .await;
        shim.abort();
        let _ = std::fs::remove_dir_all(&state);
        assert_eq!(reply.code, 0, "{}", reply.message);
    }
    /// Every field is checked before connecting, including the #797 durations, regexes and cursors.
    #[test]
    fn rejects_unknown_fields_types_bounds_and_path_names() {
        for (verb, value) in [
            ("list", json!([])),
            ("attach", json!({})),
            ("list", json!({"uid": 0})),
            ("list", json!({"state": "/other"})),
            ("new", json!({"host": "local", "name": "../escape"})),
            ("new", json!({"host": "local", "name": "ok", "command": []})),
            (
                "new",
                json!({"host": "local", "name": "ok", "command": [""]}),
            ),
            (
                "new",
                json!({"host": "local", "name": "ok", "command": ["a\0b"]}),
            ),
            ("read", json!({"target": "local:ok", "last": -1})),
            ("read", json!({"target": "local:ok", "last": 10001})),
            (
                "send",
                json!({"target": "local:ok", "text": "x".repeat(4097)}),
            ),
            ("send", json!({"target": "bad", "text": "x"})),
        ] {
            assert_eq!(validate(verb, &value).unwrap_err().code, 2, "{verb}");
        }
        assert!(validate("list", &json!({})).is_ok());
        assert!(
            validate(
                "new",
                &json!({"host":"local", "name":"ok", "command":["/bin/echo", "", "literal; safe"]})
            )
            .is_ok()
        );
    }
    #[test]
    fn reply_decoder_keeps_additive_fields_and_refuses_malformed_fields() {
        let reply = Reply::ok("ok", json!({"bytes_sent": 7}));
        let mut value = serde_json::to_value(&reply).unwrap();
        value["future"] = json!(true);
        let decoded = Reply::decode(&serde_json::to_vec(&value).unwrap()).unwrap();
        assert_eq!(decoded.code, 0);
        assert_eq!(decoded.data, reply.data);
        for malformed in [
            json!([]),
            json!({"code": 256, "message":"", "next":"", "data":{}}),
            json!({"code": 0, "message":false, "next":"", "data":{}}),
            json!({"code":0, "message":"", "next":""}),
        ] {
            assert!(Reply::decode(&serde_json::to_vec(&malformed).unwrap()).is_err());
        }
    }
    #[test]
    fn caller_tree_is_kernel_derived_and_account_scoped() {
        let pid = std::process::id();
        let uid = nix::unistd::Uid::effective().as_raw();
        let parent = parent(pid, uid).unwrap();
        assert!(belongs(pid, uid, parent));
        assert!(!belongs(pid, uid.wrapping_add(1), parent));
        assert!(!belongs(pid, uid, u32::MAX));
        assert!(!belongs(u32::MAX, uid, parent));
    }

    #[tokio::test]
    async fn cross_account_session_name_has_the_same_not_found_reply_as_absent() {
        fn session(number: u128) -> (Session, u32) {
            let (peer, _shim) = tokio::net::UnixStream::pair().unwrap();
            let credentials = peer.peer_cred().unwrap();
            let pid = u32::try_from(credentials.pid().unwrap()).unwrap();
            (
                Session {
                    id: uuid::Uuid::from_u128(number).into_bytes(),
                    path: Path::new("/unused").to_owned(),
                    peer,
                    head: 0,
                    size: (80, 24),
                    pid,
                    caps: 0,
                    supports_owner: false,
                },
                credentials.uid(),
            )
        }

        let (caller, caller_peer_uid) = session(1);
        let (foreign, foreign_peer_uid) = session(2);
        let caller_uid = caller_peer_uid.wrapping_add(1);
        let caller_session_id = uuid::Uuid::from_bytes(caller.id).to_string();
        let foreign_id = uuid::Uuid::from_bytes(foreign.id).to_string();
        let mut names = operations::Names::new();
        names.insert(
            caller_session_id,
            json!({"name":"caller", "uid":caller_uid}),
        );
        names.insert(
            foreign_id,
            json!({"name":"private", "uid":foreign_peer_uid}),
        );

        let visible: Vec<_> = [caller, foreign]
            .into_iter()
            .filter(|session| same_account(session, caller_uid, &names))
            .collect();
        assert_eq!(visible.len(), 1, "the foreign-UID session must be filtered");

        let input = json!({"target":"local:private", "last":1});
        let cross_account = operations::run(
            Path::new("/unused"),
            caller_uid,
            "read",
            &input,
            visible,
            names.clone(),
            &mut None,
        )
        .await
        .unwrap();
        let absent = operations::run(
            Path::new("/unused"),
            caller_uid,
            "read",
            &input,
            Vec::new(),
            names,
            &mut None,
        )
        .await
        .unwrap();

        assert_eq!(cross_account.code, 4);
        assert_eq!(cross_account.message, absent.message);
        assert_eq!(cross_account.next, absent.next);
    }
}
