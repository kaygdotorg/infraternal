//! The device-side readiness check for a fresh install (D422 as amended 2026-12-11, D491, #893).
//!
//! The server's SSH setup used to prove a new install by opening a private terminal here and
//! reading its output for a marker. No server link reads a terminal any more, so the
//! infraternal agent runs that same check itself and tells the server one bounded word:
//!
//! 1. The server calls [`infraternal_plugin_api::channel::DEVICE_READINESS_ACTION`] on the
//!    control stream with `{"uid": N}`, the account the setup enrolled. [`request`] accepts
//!    that account only where a terminal open accepted it: it must be this link's enrolled
//!    account, and a rootless agent can only name itself. Nothing else is read from the
//!    server: not the command, its size or any text.
//! 2. [`check`] passes the same node admission a terminal does (so a device short of memory
//!    says so), starts the shim's fixed private readiness command under that account, sends it
//!    one newline through the ordinary relay, and reads its output here, on the device, until
//!    the command exits.
//! 3. [`reply`] answers `{"ok":true}` when the marker appeared and the command exited with
//!    status 0, else `{"ok":false,"reason":"<word>"}` with a [`Reason`]. The output itself never
//!    leaves this module.
//!
//! The whole check is bounded by [`BOUND`]. On any failure after the command started, the
//! check asks the shim to end it, and the shim also ends an unanswered probe by itself.

use super::{
    Command, Manager, Message, PRIORITY_CAPACITY, PriorityMessage, Shim, session_commands,
    sessions, terminal_with_priority,
};
use infraternal_plugin_api::admission::OpenRefusal;
use std::{io, path::PathBuf, sync::Arc, time::Duration};
use tokio::{sync::mpsc, task::JoinSet};

/// How long one whole check may take: admission, starting the command and reading its exit.
/// The shim itself ends an unanswered probe after 10 s; the rest covers a slow start.
pub(super) const BOUND: Duration = Duration::from_secs(15);

/// How long a failed check waits for the shim to end the command it started.
const END_BOUND: Duration = Duration::from_secs(5);

/// How long a passed check lets the relay acknowledge the exit to the shim before it stops it.
const EXIT_ACK_BOUND: Duration = Duration::from_secs(2);

/// The most output the check reads before it gives up. The fixed command prints one short
/// line; anything longer is not that command.
const OUTPUT_LIMIT: usize = 64 * 1024;

/// What the fixed readiness command prints once it has read its line.
const MARKER: &[u8] = b"infraternal-ready";

/// The size of the private terminal the command runs in. Fixed here, never the server's.
const COLS: u16 = 80;
/// See [`COLS`].
const ROWS: u16 = 24;

/// The relay's stream id for the check. Any even id works: the relay is private to this
/// check and never shares a writer with the server's link.
const STREAM: u32 = 2;

/// How many checks one link runs at once. Setup checks a device once; a second concurrent
/// check (a retry racing the first) is allowed, a third is answered `unavailable`.
pub(super) const MAX_CHECKS: usize = 2;

/// Why a check failed. These words are the only thing about the check that leaves the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Reason {
    /// The request was not `{"uid": N}`.
    Invalid,
    /// The request named an account this link may not run the check as.
    Permission,
    /// The device has no account for that uid.
    NoLogin,
    /// A root device without systemd could not start the command (D354).
    NoSystemd,
    /// The device is short of memory, so node admission refused.
    HostMemoryLow,
    /// The device is busy or could not check its resources; asking again may work.
    Unavailable,
    /// The command could not be started.
    SpawnFailed,
    /// The check did not finish within [`BOUND`].
    Timeout,
    /// The command exited without printing the marker, or with a status other than 0.
    MarkerMismatch,
}

impl Reason {
    /// Every reason, for tests that check each one.
    #[cfg(test)]
    pub(super) const ALL: [Self; 9] = [
        Self::Invalid,
        Self::Permission,
        Self::NoLogin,
        Self::NoSystemd,
        Self::HostMemoryLow,
        Self::Unavailable,
        Self::SpawnFailed,
        Self::Timeout,
        Self::MarkerMismatch,
    ];

    /// The reason's word on the wire. Where a terminal refusal already had a word for the same
    /// thing (`no_login`, `no_systemd`, `host_memory_low`), it is the same word.
    #[must_use]
    pub(super) const fn word(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Permission => "permission",
            Self::NoLogin => "no_login",
            Self::NoSystemd => "no_systemd",
            Self::HostMemoryLow => "host_memory_low",
            Self::Unavailable => "unavailable",
            Self::SpawnFailed => "spawn_failed",
            Self::Timeout => "timeout",
            Self::MarkerMismatch => "marker_mismatch",
        }
    }

    /// The word for a terminal refusal from admission or from starting the command;
    /// `otherwise` covers the refusals the check has no word of its own for.
    #[must_use]
    fn from_refusal(refusal: OpenRefusal, otherwise: Self) -> Self {
        match refusal {
            OpenRefusal::HostMemoryLow { .. } => Self::HostMemoryLow,
            OpenRefusal::NoLogin { .. } => Self::NoLogin,
            OpenRefusal::NoSystemd => Self::NoSystemd,
            OpenRefusal::ProbeTimeout => Self::Timeout,
            OpenRefusal::Permission => Self::Permission,
            _ => otherwise,
        }
    }
}

/// The reply JSON for a finished check: `{"ok":true}` or `{"ok":false,"reason":"<word>"}`.
/// Built from fixed words only, so it cannot carry anything the command printed.
#[must_use]
pub(super) fn reply(outcome: Result<(), Reason>) -> Vec<u8> {
    match outcome {
        Ok(()) => br#"{"ok":true}"#.to_vec(),
        Err(reason) => format!(r#"{{"ok":false,"reason":"{}"}}"#, reason.word()).into_bytes(),
    }
}

/// The request body: the account to run the check as, and nothing else.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    /// The enrolled account's uid.
    uid: u32,
}

/// Read the server's request and return the uid the check may run as.
///
/// The account rules are the ones a terminal open had: on an enrolled link the uid must be
/// the enrolled one (`execution_uid`), and an agent that is not root can only name itself.
/// # Errors
/// [`Reason::Invalid`] for anything but `{"uid": N}` within the control size limit, and
/// [`Reason::Permission`] for an account this link may not use.
pub(super) fn request(input: &[u8], execution_uid: Option<u32>) -> Result<u32, Reason> {
    if input.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
        return Err(Reason::Invalid);
    }
    // Serde structs also accept positional arrays (`[0]`); the request is declared as an
    // object, so anything that does not start as one is refused before serde sees it.
    if input.iter().find(|byte| !byte.is_ascii_whitespace()) != Some(&b'{') {
        return Err(Reason::Invalid);
    }
    let Request { uid } = serde_json::from_slice(input).map_err(|_| Reason::Invalid)?;
    let effective = nix::unistd::Uid::effective();
    if execution_uid.is_some_and(|enrolled| enrolled != uid)
        || (!effective.is_root() && uid != effective.as_raw())
    {
        return Err(Reason::Permission);
    }
    Ok(uid)
}

/// Everything one check needs, taken from the channel loop when the call arrives.
pub(super) struct Task {
    /// The agent's own executable, which the shim runs as.
    pub(super) exe: PathBuf,
    /// The agent's state directory, where the shim's rendezvous socket lives.
    pub(super) state: PathBuf,
    /// The loop's service-manager cell, as a terminal open without a person used.
    pub(super) manager: Arc<tokio::sync::OnceCell<Manager>>,
    /// Node admission, the same a terminal open passes.
    pub(super) plugins: crate::plugin_control::Registry,
    /// The device's load when the call arrived, for admission.
    pub(super) context: infraternal_plugin_api::admission::NodeContext,
    /// The account from [`request`].
    pub(super) uid: u32,
}

/// Start one check as its own task, so a slow start never blocks the channel loop. The task
/// yields the call id and the reply JSON.
#[cold]
#[inline(never)]
pub(super) fn spawn(checks: &mut JoinSet<(u32, Vec<u8>)>, call_id: u32, task: Task) {
    checks.spawn(async move { (call_id, reply(check(&task).await)) });
}

/// Run one check within [`BOUND`] and end the command it started if the check failed.
///
/// The reply never waits for that ending: [`Started`] hands it to a detached task, so a
/// wedged shim cannot push the answer past [`BOUND`] (the server waits 20 s, leaving 5 s for
/// the link), and a check dropped with its link still ends its command at once.
async fn check(task: &Task) -> Result<(), Reason> {
    let mut started = Started(None);
    let outcome = bounded(bound(&task.state), run(task, &mut started)).await;
    if outcome.is_ok() {
        // The command exited by itself and the relay acknowledged it: nothing to end.
        started.0 = None;
    }
    outcome
}

/// The session of the readiness command a check started, until the check passes.
///
/// Dropping it while it still names a session (a failed, timed-out or cancelled check) asks
/// the shim to end that session from a detached task bounded by [`END_BOUND`]. Best effort:
/// the shim also ends an unanswered probe by itself after 10 s.
struct Started(Option<(PathBuf, [u8; 16])>);

impl Drop for Started {
    fn drop(&mut self) {
        let Some((path, id)) = self.0.take() else {
            return;
        };
        // Outside a runtime (only while the process exits) there is nothing left to end it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                let _ = tokio::time::timeout(END_BOUND, sessions::end_terminal(path, id)).await;
            });
        }
    }
}

/// `work` within `bound`, or [`Reason::Timeout`].
async fn bounded(
    bound: Duration,
    work: impl Future<Output = Result<(), Reason>>,
) -> Result<(), Reason> {
    tokio::time::timeout(bound, work)
        .await
        .unwrap_or(Err(Reason::Timeout))
}

/// Admission, the fixed command, then its output. `started` names the command's session as
/// soon as it exists, so the caller can end it even when this future is dropped by the bound.
async fn run(task: &Task, started: &mut Started) -> Result<(), Reason> {
    task.plugins
        .admit("terminal.open", task.context)
        .await
        .map_err(|refusal| Reason::from_refusal(refusal, Reason::Unavailable))?;
    let manager = Manager::resolve(&task.manager).await;
    let session = sessions::launch_with_readiness(
        &task.exe,
        &task.state,
        manager,
        task.uid,
        COLS,
        ROWS,
        true,
    )
    .await
    .map_err(|error| launch_reason(&error))?;
    let (path, id) = (session.path.clone(), session.id);
    started.0 = Some((path.clone(), id));
    // The launch connection is not needed: the relay makes its own, as it did for the server.
    drop(session);
    #[cfg(debug_assertions)]
    hold_for_test(&task.state).await;
    read_marker(path, id).await
}

/// The bound for one whole check: [`BOUND`].
///
/// Debug builds only: an oracle may put a decimal millisecond count in
/// `<state>/test-readiness-bound-ms` to allow longer. The revoke-readiness oracle holds a
/// check across a revoke, which a loaded build host can stretch past [`BOUND`]. Release builds
/// never read the file, as for the shim's `test-readiness-lifetime-ms`.
fn bound(state: &std::path::Path) -> Duration {
    #[cfg(debug_assertions)]
    if let Some(milliseconds) = std::fs::read_to_string(state.join("test-readiness-bound-ms"))
        .ok()
        .and_then(|text| text.trim().parse().ok())
    {
        return Duration::from_millis(milliseconds);
    }
    #[cfg(not(debug_assertions))]
    let _ = state;
    BOUND
}

/// Debug builds only: while `<state>/test-readiness-hold` exists, a started check waits before
/// it sends its line, so an oracle can see the readiness command running and act while it
/// runs (the revoke-readiness oracle revokes a person then, #893). [`BOUND`] still ends the
/// whole check. Release builds never read the file; the state directory is private to the
/// account, as for the shim's `test-readiness-lifetime-ms`.
#[cfg(debug_assertions)]
async fn hold_for_test(state: &std::path::Path) {
    let hold = state.join("test-readiness-hold");
    while hold.exists() {
        // sleep: a file the oracle removes has no event to wait on; 5 ms polls a debug-only hold.
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// The word for a failed start of the fixed command.
fn launch_reason(error: &io::Error) -> Reason {
    Reason::from_refusal(super::open_refusal(error), Reason::SpawnFailed)
}

/// Stops the relay task when the check returns or is dropped.
struct Relay(tokio::task::JoinHandle<io::Result<()>>);

impl Drop for Relay {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Send the command its newline through the ordinary relay and read its output until it
/// exits. The output is kept only here, to look for [`MARKER`], and is dropped on return.
///
/// # Errors
/// [`Reason::MarkerMismatch`] when the command exits without the marker, with another status,
/// as another session, or prints more than [`OUTPUT_LIMIT`]; [`Reason::Unavailable`] when the
/// relay ends without an exit; [`Reason::SpawnFailed`] when the relay cannot be fed.
pub(super) async fn read_marker(path: PathBuf, id: [u8; 16]) -> Result<(), Reason> {
    let (mut commands, receiver) = session_commands::channel();
    let (tx, mut messages) = mpsc::channel(8);
    let (priority, mut priorities) = mpsc::channel(PRIORITY_CAPACITY);
    // Credit first, then the line, as the server's attachment sent them: the command prints
    // only after it reads the line, so its output cannot come before the relay is attached.
    let credit = u32::try_from(OUTPUT_LIMIT).map_err(|_| Reason::SpawnFailed)?;
    commands
        .try_send(Command::Credit(credit))
        .map_err(|_| Reason::SpawnFailed)?;
    commands
        .try_send(Command::Input(0, b"\n".to_vec()))
        .map_err(|_| Reason::SpawnFailed)?;
    let mut relay = Relay(tokio::spawn(terminal_with_priority(
        path, id, STREAM, 0, 0, receiver, tx, priority,
    )));
    let mut output = Vec::new();
    loop {
        // Biased, priority lane first: a repaint sent there just before the exit must be read
        // before the exit is judged, never lose a coin toss to it.
        let bytes = tokio::select! {
            biased;
            Some(priority) = priorities.recv() => match priority {
                // A fast command's output can arrive inside the first repaint.
                PriorityMessage::Snapshot { bytes, .. } => bytes,
                PriorityMessage::InputAck { .. } | PriorityMessage::Release { .. } => continue,
            },
            message = messages.recv() => match message {
                // Output, or a repaint that took no reserved slot: either may hold the marker.
                Some(Message::Shim(
                    _,
                    Shim::Output(_, bytes)
                    | Shim::Snapshot(_, bytes)
                    | Shim::SnapshotWithFlags(_, _, bytes),
                )) => bytes,
                Some(Message::Exited(_, json, delivered)) => {
                    let _ = delivered.send(());
                    drain_priorities(&mut priorities, &mut output)?;
                    let outcome = exit_outcome(&json, id, &output)
                        .unwrap_or(Err(Reason::MarkerMismatch));
                    // Let the relay acknowledge the exit to the shim before it is stopped.
                    let _ = tokio::time::timeout(EXIT_ACK_BOUND, &mut relay.0).await;
                    return outcome;
                }
                // A retired shim reports its saved exit as a plain event.
                Some(Message::Event(_, json)) => {
                    drain_priorities(&mut priorities, &mut output)?;
                    match exit_outcome(&json, id, &output) {
                        Some(outcome) => return outcome,
                        None => continue,
                    }
                }
                Some(_) => continue,
                None => return Err(Reason::Unavailable),
            },
        };
        keep(&mut output, &bytes)?;
    }
}

/// Add the repaints already waiting on the priority lane to `output`, so an exit is judged
/// on everything the command printed before it.
///
/// # Errors
/// [`Reason::MarkerMismatch`] when that would pass [`OUTPUT_LIMIT`].
fn drain_priorities(
    priorities: &mut mpsc::Receiver<PriorityMessage>,
    output: &mut Vec<u8>,
) -> Result<(), Reason> {
    while let Ok(priority) = priorities.try_recv() {
        if let PriorityMessage::Snapshot { bytes, .. } = priority {
            keep(output, &bytes)?;
        }
    }
    Ok(())
}

/// Append `bytes` to the output read so far.
///
/// # Errors
/// [`Reason::MarkerMismatch`] when the output would pass [`OUTPUT_LIMIT`]: the fixed command
/// prints one short line, so that much is not that command.
fn keep(output: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Reason> {
    if output.len() + bytes.len() > OUTPUT_LIMIT {
        return Err(Reason::MarkerMismatch);
    }
    output.extend_from_slice(bytes);
    Ok(())
}

/// The check's outcome if `json` is this session's exit notice, else `None`.
///
/// It passes only when the exit names `id`, its status is 0 and `output` holds the marker.
fn exit_outcome(json: &[u8], id: [u8; 16], output: &[u8]) -> Option<Result<(), Reason>> {
    let notice: serde_json::Value = serde_json::from_slice(json).ok()?;
    if notice["type"] != "terminal.exited" {
        return None;
    }
    let this_session = notice["session_id"]
        .as_str()
        .and_then(|text| uuid::Uuid::parse_str(text).ok())
        .is_some_and(|exited| exited.as_bytes() == &id);
    let marker = output.windows(MARKER.len()).any(|window| window == MARKER);
    Some(if this_session && marker && notice["status"] == 0 {
        Ok(())
    } else {
        Err(Reason::MarkerMismatch)
    })
}

/// Request parsing, reply words and the marker read, without a real shim.
#[cfg(test)]
#[path = "daemon_device_readiness_tests.rs"]
mod tests;
