//! `infraternal windows`: put a session on the person's screen from inside a session (D288, D314, D491).
//!
//! The command runs in a saved session on this host. The infraternal agent checks it exactly
//! like `infraternal sessions` (the caller runs inside its own saved session, same host, same
//! account), resolves the session names to IDs, and sends one small `windows.request` event up
//! its existing link to the server. The server works out which person owns the calling
//! session, hands the request to that person's last-used device (or queues it until one
//! opens, D491) and answers with a `windows.reply` call, which [`Relay::answer`] routes back
//! to the waiting command.
//!
//! Nothing here places windows: devices do. The request names sessions, never pixels.
use super::{Reply, Step};
use infraternal_plugin_api::{
    ActionContract, ActionDefinition, ActionEffect, ActionTarget, CliDryRun, CliHandler, JsonSchema,
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::oneshot;

/// Longest a `windows` command waits for the server's answer. The server answers
/// within its own device wait (a queued request is an answer too), so this only
/// detects a lost link.
const ANSWER_WAIT: Duration = Duration::from_secs(20);
/// Longest note shown with a new window, in characters.
const MAX_NOTE: usize = 280;

/// One `windows` verb as the CLI shows it.
struct Verb {
    name: &'static str,
    description: &'static str,
    positionals: &'static [&'static str],
    required: &'static [&'static str],
    optional: &'static [&'static str],
    invocation: &'static str,
    example: &'static str,
}

/// Every `infraternal windows` verb (D491; amends D314's `canvas`).
const VERBS: &[Verb] = &[
    Verb {
        name: "",
        description: "List the windows on your screen.",
        positionals: &[],
        required: &[],
        optional: &[],
        invocation: "windows --json",
        example: "List the windows on the device you used last.",
    },
    Verb {
        name: "open",
        description: "Open a session in a window on your screen, without taking the keyboard.",
        positionals: &["target"],
        required: &["target"],
        optional: &["beside", "below", "note", "workspace"],
        invocation: "windows open local:build --beside --note 'Build output'",
        example: "Open the build session in a window beside this one, with a note saying why.",
    },
    Verb {
        name: "focus",
        description: "Bring a session's window to the front and give it the keyboard.",
        positionals: &["target"],
        required: &["target"],
        optional: &[],
        invocation: "windows focus local:build",
        example: "Show the build session's window and move the keyboard to it.",
    },
    Verb {
        name: "close",
        description: "Close a session's window. The session keeps running.",
        positionals: &["target"],
        required: &["target"],
        optional: &[],
        invocation: "windows close local:build",
        example: "Remove the build session's window from your screen; the session stays.",
    },
];

/// The input schema for one `windows` field.
fn field_schema(field: &str) -> JsonSchema {
    match field {
        "target" => JsonSchema::string("Session to show, as <host>:<session>."),
        "beside" => JsonSchema::string(
            "Place it beside this window (<host>:<session>). Alone, beside the window you run this in.",
        ),
        "below" => JsonSchema::string(
            "Place it below this window (<host>:<session>). Alone, below the window you run this in.",
        ),
        "note" => JsonSchema::string("A short note shown with the new window: why it appeared."),
        "workspace" => {
            JsonSchema::string("Open it in this named workspace instead of the current place.")
        }
        _ => JsonSchema::string("Private state folder of the local infraternal agent."),
    }
}

/// Register the `windows` verbs for CLI parsing, help and generated skills.
pub(super) fn actions() -> Vec<ActionDefinition> {
    VERBS
        .iter()
        .map(|verb| {
            let mut fields = vec![("state".to_owned(), field_schema("state"))];
            for field in verb.positionals.iter().chain(verb.required).chain(verb.optional) {
                if !fields.iter().any(|(name, _)| name == field) {
                    fields.push(((*field).to_owned(), field_schema(field)));
                }
            }
            let path = if verb.name.is_empty() {
                vec!["windows"]
            } else {
                vec!["windows", verb.name]
            };
            ActionDefinition::new(
                path,
                verb.description,
                "Put your sessions on your screen from a saved shell on this host.",
                [
                    "Run from a saved infraternal session on this account.",
                    "The device you used last acts; with none open, the request waits for the next one you open.",
                    "A new window never takes the keyboard; only windows focus does.",
                ],
                JsonSchema::object(fields, verb.required.iter().map(|f| (*f).to_owned())),
                JsonSchema::command_result_with(output_schema(verb.name)),
                ActionContract::new(
                    ActionTarget::Session,
                    if verb.name.is_empty() {
                        ActionEffect::Read
                    } else {
                        ActionEffect::Write
                    },
                    format!(
                        "windows.{}",
                        if verb.name.is_empty() { "list" } else { verb.name }
                    ),
                    CliDryRun::Unsupported,
                ),
            )
            .with_cli_handler(CliHandler::Sessions)
            .with_cli_positionals(verb.positionals.to_vec())
            .with_example(verb.invocation, verb.example)
        })
        .collect()
}

/// The data each `windows` verb returns.
fn output_schema(verb: &str) -> JsonSchema {
    let mut properties = vec![(
        "queued".to_owned(),
        JsonSchema::boolean("No device had infraternal open; it shows when you next open it."),
    )];
    if verb.is_empty() {
        let window = JsonSchema::object(
            [
                (
                    "place".to_owned(),
                    JsonSchema::string("Section or workspace that holds it."),
                ),
                (
                    "kind".to_owned(),
                    JsonSchema::string("What the window shows, such as terminal."),
                ),
                (
                    "title".to_owned(),
                    JsonSchema::string("The window's title."),
                ),
                (
                    "session".to_owned(),
                    JsonSchema::string("Session UUID, for terminal windows."),
                ),
                (
                    "focused".to_owned(),
                    JsonSchema::boolean("This window has the keyboard."),
                ),
            ],
            ["place".to_owned(), "kind".to_owned()],
        );
        properties.push((
            "windows".to_owned(),
            JsonSchema::array(window, "Windows on the device you used last."),
        ));
    } else {
        properties.push((
            "session".to_owned(),
            JsonSchema::string("UUID of the session the window shows."),
        ));
        properties.push((
            "suggested_session".to_owned(),
            JsonSchema::string(
                "Similar session name offered when the requested session is absent.",
            ),
        ));
    }
    JsonSchema::object(properties, std::iter::empty())
}

/// Check a `windows` request's fields before anything else runs.
/// # Errors
/// A usage reply that names the fix.
pub(super) fn validate(verb: &str, input: &Value) -> Result<(), Reply> {
    let bad = || {
        Reply::error(
            2,
            "Invalid window arguments.",
            "Run infraternal windows --help; sessions are named <host>:<session>.",
        )
    };
    let object = input.as_object().ok_or_else(bad)?;
    let wanted = if verb == "list" { "" } else { verb };
    let definition = VERBS.iter().find(|v| v.name == wanted).ok_or_else(bad)?;
    let known = |key: &str| {
        definition.positionals.contains(&key)
            || definition.required.contains(&key)
            || definition.optional.contains(&key)
    };
    if object.keys().any(|key| !known(key))
        || definition
            .required
            .iter()
            .any(|key| !object.contains_key(*key))
    {
        return Err(bad());
    }
    if object.contains_key("beside") && object.contains_key("below") {
        return Err(Reply::error(
            2,
            "Choose one place: --beside or --below.",
            "Drop one of the two options.",
        ));
    }
    for (key, value) in object {
        let Some(text) = value.as_str() else {
            return Err(bad());
        };
        let valid = match key.as_str() {
            "target" => session_ref(text).is_some(),
            // Empty means "the window this command runs in".
            "beside" | "below" => text.is_empty() || session_ref(text).is_some(),
            "note" => text.chars().count() <= MAX_NOTE && !text.chars().any(char::is_control),
            "workspace" => {
                !text.is_empty() && text.len() <= 64 && !text.chars().any(char::is_control)
            }
            _ => false,
        };
        if !valid {
            return Err(if key == "note" {
                Reply::error(
                    2,
                    format!("The note is too long or has control characters (at most {MAX_NOTE})."),
                    "Shorten the note to one plain line.",
                )
            } else {
                bad()
            });
        }
    }
    Ok(())
}

/// Splits `<host>:<session>` and checks both names.
fn session_ref(text: &str) -> Option<(&str, &str)> {
    text.split_once(':')
        .filter(|(host, session)| super::name(host) && super::name(session))
}

/// One request on its way up the server link, with the session the request
/// shows when the link should start reporting it.
pub(crate) struct Up {
    /// The `windows.request` event, ready to send.
    pub(crate) json: Vec<u8>,
    /// A session made with `sessions new` is not yet in the census this link
    /// sends to the server; the link adds it before sending the request, so the
    /// server never sees a window for a session it believes has ended.
    pub(crate) adopt: Option<crate::sessions::Session>,
}

/// The `infraternal windows` requests of one infraternal agent: those waiting
/// to go up the server link, and those waiting for the server's answer.
///
/// [`ask`] queues a request; the server link takes it with [`Relay::link`],
/// sends it, and later hands the server's `windows.reply` to [`Relay::answer`].
pub(crate) struct Relay {
    next: AtomicU64,
    waiting: Mutex<HashMap<u64, oneshot::Sender<Vec<u8>>>>,
    up: tokio::sync::mpsc::Sender<Up>,
    pending: std::sync::Arc<tokio::sync::Mutex<tokio::sync::mpsc::Receiver<Up>>>,
    /// True while a server link holds the receiving end.
    linked: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Default for Relay {
    fn default() -> Self {
        // Each request is a Lasting task, so their number is already bounded.
        let (up, pending) = tokio::sync::mpsc::channel(8);
        Self {
            next: AtomicU64::default(),
            waiting: Mutex::default(),
            up,
            pending: std::sync::Arc::new(tokio::sync::Mutex::new(pending)),
            linked: std::sync::Arc::default(),
        }
    }
}

/// The server link's hold on the request queue. Requests are refused at once
/// while no link holds it.
pub(crate) struct Link {
    queue: tokio::sync::OwnedMutexGuard<tokio::sync::mpsc::Receiver<Up>>,
    linked: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl Link {
    /// The next request to send up.
    pub(crate) async fn next(&mut self) -> Option<Up> {
        self.queue.recv().await
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.linked.store(false, Ordering::Release);
    }
}

impl Relay {
    /// Take the request queue for a server link, or `None` if another link has it.
    pub(crate) fn link(&self) -> Option<Link> {
        let queue = std::sync::Arc::clone(&self.pending).try_lock_owned().ok()?;
        self.linked.store(true, Ordering::Release);
        Some(Link {
            queue,
            linked: std::sync::Arc::clone(&self.linked),
        })
    }

    /// Route the server's answer to the request it names. Returns false for an
    /// answer nobody waits for (late, or not ours), which the link ignores.
    pub(crate) fn answer(&self, json: &[u8]) -> bool {
        let Ok(mut value) = serde_json::from_slice::<Value>(json) else {
            return false;
        };
        let Some(number) = value["request"].as_u64() else {
            return false;
        };
        let reply = value["reply"].take();
        let waiter = self
            .waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&number);
        match (waiter, serde_json::to_vec(&reply)) {
            (Some(waiter), Ok(bytes)) => waiter.send(bytes).is_ok(),
            _ => false,
        }
    }
}

/// Queue one request for the server link and wait for its answer.
async fn ask(relay: &Relay, mut request: Value, adopt: Option<crate::sessions::Session>) -> Reply {
    let number = relay.next.fetch_add(1, Ordering::Relaxed) + 1;
    request["request"] = json!(number);
    let (answer, answered) = oneshot::channel();
    relay
        .waiting
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(number, answer);
    let forget = || {
        relay
            .waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&number);
    };
    let queued = match serde_json::to_vec(&request) {
        Ok(json) if relay.linked.load(Ordering::Acquire) => {
            relay.up.try_send(Up { json, adopt }).is_ok()
        }
        _ => false,
    };
    if !queued {
        forget();
        return Reply::error(
            5,
            "This host is not connected to your infraternal server right now.",
            "Check the connection with infraternal status, then try again.",
        );
    }
    if let Ok(Ok(bytes)) = tokio::time::timeout(ANSWER_WAIT, answered).await {
        Reply::decode(&bytes).unwrap_or_else(|_| {
            Reply::error(
                1,
                "The server's answer could not be read.",
                "Update infraternal on this host and the server, then try again.",
            )
        })
    } else {
        forget();
        Reply::error(
            5,
            "The server did not answer in time; the window may still appear.",
            "Run infraternal windows to see what is on your screen before trying again.",
        )
    }
}

/// Run one `infraternal windows` request for a local caller (see the module docs).
///
/// Authority is the same as `infraternal sessions` (D288): the caller must run inside one of
/// its own saved sessions on this host, and every named session must be a live session of the
/// same account here. The server then refuses a calling session that belongs to no person, and
/// a target that belongs to another person.
pub(crate) async fn execute(
    state: &Path,
    uid: u32,
    pid: u32,
    verb: &str,
    bytes: &[u8],
    relay: &Relay,
) -> Reply {
    let Ok(input) = serde_json::from_slice::<Value>(bytes) else {
        return Reply::error(
            2,
            "Invalid window request.",
            "Use infraternal windows --help.",
        );
    };
    if let Err(reply) = validate(verb, &input) {
        return reply;
    }
    let (mut live, names) = match super::check(state, uid, pid, &input).await {
        Ok(Step::Ready(live, names)) => (live, names),
        Ok(Step::Done(reply)) => return reply,
        Err(_) => {
            return Reply::error(
                5,
                "The session list could not be read.",
                "Check that the infraternal agent is running, then try again.",
            );
        }
    };
    let Some(caller) = super::caller(&live, uid, pid) else {
        return Reply::error(
            3,
            "Run this command from your saved infraternal session.",
            "Open a terminal in the app on this host and account, then run the command there.",
        );
    };
    let id = |session: &crate::sessions::Session| uuid::Uuid::from_bytes(session.id).to_string();
    // Resolve a `<host>:<session>` field to a live session of this account.
    let resolve = |text: &str| -> Result<(String, String), Reply> {
        let wanted = session_ref(text).map_or("", |(_, session)| session);
        live.iter()
            .find(|s| super::operations::matches(s, &names, wanted))
            .map(|s| (id(s), super::operations::label(s, &names)))
            .ok_or_else(|| super::operations::missing(wanted, &live, &names))
    };
    let mut request = json!({
        "type": "windows.request",
        "verb": verb,
        "caller": uuid::Uuid::from_bytes(caller).to_string(),
    });
    let mut target_session = None;
    if let Some(target) = input["target"].as_str() {
        match resolve(target) {
            Ok((session, name)) => {
                request["target"] = json!({"session": session, "name": name});
                target_session = Some(session);
            }
            Err(reply) => return reply,
        }
    }
    for side in ["beside", "below"] {
        if let Some(anchor) = input[side].as_str() {
            let anchor = if anchor.is_empty() {
                uuid::Uuid::from_bytes(caller).to_string()
            } else {
                match resolve(anchor) {
                    Ok((session, _)) => session,
                    Err(reply) => return reply,
                }
            };
            request["place"] = json!({"side": side, "session": anchor});
        }
    }
    for key in ["note", "workspace"] {
        if let Some(text) = input[key].as_str() {
            request[key] = json!(text);
        }
    }
    // The target is adopted by the census before the request leaves, so the server never
    // closes the row it is about to record (see `Up::adopt`).
    let adopt = target_session.and_then(|session| {
        let index = live.iter().position(|s| id(s) == session)?;
        Some(live.swap_remove(index))
    });
    drop(live);
    ask(relay, request, adopt).await
}

#[cfg(test)]
mod tests {
    //! Window requests refuse bad input before anything runs, and answers reach only their waiter.
    use super::*;

    /// Bad targets, both sides at once and notes that are too long or hold controls are usage errors.
    #[test]
    fn rejects_bad_targets_both_sides_and_long_notes() {
        for (verb, input) in [
            ("open", json!({})),
            ("open", json!({"target": "nocolon"})),
            (
                "open",
                json!({"target": "local:a", "beside": "", "below": ""}),
            ),
            (
                "open",
                json!({"target": "local:a", "note": "x".repeat(281)}),
            ),
            ("open", json!({"target": "local:a", "note": "line\nbreak"})),
            ("focus", json!({"target": "local:a", "note": "no"})),
            ("list", json!({"target": "local:a"})),
            ("split", json!({})),
        ] {
            assert_eq!(
                validate(verb, &input).unwrap_err().code,
                2,
                "{verb} {input}"
            );
        }
        assert!(validate("open", &json!({"target": "local:a", "beside": ""})).is_ok());
        assert!(
            validate(
                "open",
                &json!({"target": "local:a", "below": "web01:b", "note": "why"})
            )
            .is_ok()
        );
        assert!(validate("list", &json!({})).is_ok());
    }

    /// The server's answer goes to the request it names; an answer for nothing is dropped.
    #[tokio::test]
    async fn an_answer_reaches_its_request_and_a_stray_answer_is_ignored() {
        let relay = std::sync::Arc::new(Relay::default());
        let mut link = relay.link().unwrap();
        assert!(relay.link().is_none(), "one server link holds the queue");
        let asking = tokio::spawn({
            let relay = relay.clone();
            async move { ask(&relay, json!({"type": "windows.request"}), None).await }
        });
        let sent: Value = serde_json::from_slice(&link.next().await.unwrap().json).unwrap();
        let number = sent["request"].as_u64().unwrap();
        assert!(!relay.answer(br#"{"request": 999, "reply": {}}"#));
        let answer = json!({"request": number, "reply": {"code": 0, "message": "Opened.", "next": "", "data": {"queued": false}}});
        assert!(relay.answer(&serde_json::to_vec(&answer).unwrap()));
        let reply = asking.await.unwrap();
        assert_eq!(reply.code, 0);
        assert_eq!(reply.message, "Opened.");
    }

    /// With no link to the server, a request fails at once with the fix, instead of waiting.
    #[tokio::test]
    async fn no_server_link_is_a_clear_refusal() {
        let relay = Relay::default();
        drop(relay.link().unwrap());
        let reply = ask(&relay, json!({}), None).await;
        assert_eq!(reply.code, 5);
        assert!(relay.waiting.lock().unwrap().is_empty());
    }
}
