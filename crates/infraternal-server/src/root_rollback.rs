//! The server's side of root's roll back of the unprivileged system server (D436, #892;
//! plan r5 H3, r6 I2, r7 J1, J2).
//!
//! The unprivileged system server cannot move root's `releases/current`, and a server
//! that could pick its own older release could downgrade itself into a known hole. So a
//! committed update is rolled back by root's CLI (`sudo infraternal server update
//! rollback`), which talks to the running server over the control socket with a root-only
//! opcode. One connection carries the whole exchange, one short line per message:
//!
//! 1. The CLI takes `releases/.lock`, connects and sends [`REQUEST`].
//! 2. The server answers `RUNNING <B>`: the release it runs. Nothing is prepared yet.
//! 3. The CLI finishes a roll back that was killed between its two renames
//!    (`reconcile_half_flip`, plan r7 J4), then sends `PREPARE <A>`, A being the
//!    `previous` root's record names.
//! 4. The server takes its update lock without waiting, checks that root's record and its
//!    own `previous/` agree on A, checks root's image of A, writes `pending.json`
//!    ([`apply::begin_root_rollback`]), freezes input and answers `READY`, or answers
//!    `REFUSED <reason>` having changed nothing.
//! 5. The CLI checks its deadline (10 s) and that the server is still there, flips
//!    `current` to A and then `installed.json`, and sends `GO`; on any failure before the
//!    flip it sends `ABORT`.
//! 6. On `GO` the server execs root's image of A, which restores the database copy before
//!    it opens the database. On `ABORT` it removes the marker, unfreezes and keeps serving
//!    B. On EOF (the CLI died) it reads root's record: when the link and `installed.json`
//!    both still name B nothing was flipped and it acts as for `ABORT`; otherwise it goes
//!    on to A, which is what root's record now starts ([`proceed_after_close`]).
//!
//! The server never times out while the CLI's socket is open (r7 J1): the CLI owns the
//! deadline, so the server cannot give up just as root flips. Freezing input lasts only
//! from `READY` to the exec, the time of two renames.

use crate::update_apply::{SwitchRequest, availability, image_digest, releases_for};
use infraternal_plugin_release::{
    apply::{self, Releases},
    helper::Helper,
};
use std::path::Path;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::oneshot;

/// The control socket's opcode for root's roll back. Opcodes 1 (CA status), 2 (open
/// database) and 3 (release action) are taken.
pub const OPCODE: u8 = 4;
/// The control socket's header for root's roll back: a zero length, then [`OPCODE`].
pub const REQUEST: [u8; 3] = [0, 0, OPCODE];
/// The longest line either side sends, newline included. A release name is about 30
/// bytes and a refusal one fixed sentence.
pub const MAX_LINE: usize = 256;

/// The server's first line: `RUNNING <version>`.
pub const RUNNING: &str = "RUNNING";
/// The CLI's second line: `PREPARE <version>` names the release to go back to.
pub const PREPARE: &str = "PREPARE";
/// The server is prepared and frozen; it waits for [`GO`] or [`ABORT`].
pub const READY: &str = "READY";
/// The server refused (`REFUSED <reason>`) and changed nothing.
pub const REFUSED: &str = "REFUSED";
/// Root flipped `current` and `installed.json`: exec A.
pub const GO: &str = "GO";
/// Root flipped nothing: keep serving.
pub const ABORT: &str = "ABORT";
/// After [`GO`]: the restart loop took the exec; the connection closes with it.
pub const RESTARTING: &str = "RESTARTING";
/// After [`GO`]: the restart loop refused A's image. The server stays frozen and keeps
/// the marker, so the next start (root's `current` now names A) restores the copy.
pub const FAILED: &str = "FAILED";
/// After [`ABORT`] or an EOF before any flip: the server keeps serving the release it
/// ran, unchanged.
pub const CANCELLED: &str = "CANCELLED";

/// What root's CLI said after [`READY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// [`GO`].
    Go,
    /// [`ABORT`].
    Abort,
    /// The connection closed, broke, or carried something else: decide from root's own
    /// record ([`proceed_after_close`]).
    Closed,
}

/// Read one line of at most [`MAX_LINE`] bytes, without the newline. `None` on EOF before
/// a newline, on a read error, on an over-long line and on bytes that are not UTF-8.
///
/// It reads one byte at a time so nothing after the newline is consumed; the lines are
/// a few bytes and there are at most three per roll back.
pub async fn read_line<R: AsyncRead + Unpin>(reader: &mut R) -> Option<String> {
    let mut line = Vec::new();
    loop {
        let byte = reader.read_u8().await.ok()?;
        if byte == b'\n' {
            return String::from_utf8(line).ok();
        }
        if line.len() + 1 >= MAX_LINE {
            return None;
        }
        line.push(byte);
    }
}

/// Write `word`, then ` <value>` when given, then a newline. A value never holds a
/// newline: callers pass release names and fixed sentences.
/// # Errors
/// The peer is gone.
pub async fn write_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    word: &str,
    value: Option<&str>,
) -> std::io::Result<()> {
    let mut line = word.to_owned();
    if let Some(value) = value {
        line.push(' ');
        line.push_str(&value.replace('\n', " "));
    }
    line.push('\n');
    writer.write_all(line.as_bytes()).await
}

/// Read root's answer to [`READY`]. Waits as long as the CLI keeps the socket open
/// (plan r7 J1: the CLI owns the deadline).
pub async fn read_answer<R: AsyncRead + Unpin>(reader: &mut R) -> Answer {
    match read_line(reader).await.as_deref() {
        Some(GO) => Answer::Go,
        Some(ABORT) => Answer::Abort,
        _ => Answer::Closed,
    }
}

/// Whether to go on to A after root's CLI went away without a word (plan r7 J1).
///
/// `running` is the release this server runs (B). `linked` is what root's `current`
/// link names and `recorded` what `installed.json` names as current, `None` when either
/// cannot be read. Only when both still name B is it certain root flipped nothing; then
/// the roll back is cancelled. In every other case root's record may start A on the next
/// boot, so the server goes on to A rather than keep serving writes A's restored copy
/// would drop.
#[must_use]
pub fn proceed_after_close(running: &str, linked: Option<&str>, recorded: Option<&str>) -> bool {
    !(linked == Some(running) && recorded == Some(running))
}

/// How the exchange after [`READY`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Exec A.
    Proceed,
    /// Keep serving the running release.
    Cancel,
}

/// Wait for root's answer to [`READY`] and decide. `root_record` reads root's link and
/// record (see [`proceed_after_close`]); it runs only when the CLI went away.
pub async fn decide<R: AsyncRead + Unpin>(
    reader: &mut R,
    running: &str,
    root_record: impl FnOnce() -> (Option<String>, Option<String>),
) -> Decision {
    match read_answer(reader).await {
        Answer::Go => Decision::Proceed,
        Answer::Abort => Decision::Cancel,
        Answer::Closed => {
            let (linked, recorded) = root_record();
            if proceed_after_close(running, linked.as_deref(), recorded.as_deref()) {
                Decision::Proceed
            } else {
                Decision::Cancel
            }
        }
    }
}

/// Root's `current` link and the current release in `installed.json`, each `None` when
/// it cannot be read.
fn root_record(helper: &Helper) -> (Option<String>, Option<String>) {
    let recorded = helper
        .installed()
        .ok()
        .flatten()
        .map(|record| record.current);
    (helper.current(), recorded)
}

/// Answer one root roll back on `socket`, whose header ([`REQUEST`]) was already read.
///
/// The caller must have checked that the peer is root. `data` is the served data folder.
/// Runs the exchange in the module docs; returns once the roll back was handed to the
/// restart loop, cancelled, or refused.
pub async fn answer(socket: &mut tokio::net::UnixStream, data: &Path) {
    let running = infraternal_plugin_api::VERSION;
    if write_line(socket, RUNNING, Some(running)).await.is_err() {
        return;
    }
    let Some(line) = read_line(socket).await else {
        return;
    };
    let Some(target) = line
        .strip_prefix(PREPARE)
        .and_then(|rest| rest.strip_prefix(' '))
    else {
        let _ = write_line(socket, REFUSED, Some("the request is malformed")).await;
        return;
    };
    let target = target.to_owned();
    let prepared = match prepare(data, running, &target).await {
        Ok(prepared) => prepared,
        Err(reason) => {
            tracing::info!(reason, "root_rollback_refused");
            let _ = write_line(socket, REFUSED, Some(reason)).await;
            return;
        }
    };
    let Prepared {
        rollback,
        helper,
        sender,
    } = prepared;
    // Nothing new may be acknowledged to a shim between here and the exec (J1085).
    crate::update_activity::freeze(true);
    if write_line(socket, READY, None).await.is_err() {
        // Gone before it could flip anything it was told about: decide as on EOF.
        tracing::info!("root_rollback_peer_gone_before_ready");
    }
    let decision = decide(socket, running, || root_record(&helper)).await;
    match decision {
        Decision::Cancel => {
            let cancelled = tokio::task::spawn_blocking(move || rollback.cancel()).await;
            crate::update_activity::freeze(false);
            if !matches!(cancelled, Ok(Ok(()))) {
                tracing::warn!("root_rollback_marker_not_removed");
            }
            tracing::info!(to = target.as_str(), "root_rollback_cancelled");
            let _ = write_line(socket, CANCELLED, None).await;
        }
        Decision::Proceed => {
            let undo = rollback.proceed();
            let (reply, answer) = oneshot::channel();
            let taken = sender
                .send(SwitchRequest::Undo { undo, reply })
                .await
                .is_ok()
                && matches!(answer.await, Ok(Ok(())));
            if taken {
                tracing::info!(to = target.as_str(), "root_rollback_restarting");
                let _ = write_line(socket, RESTARTING, None).await;
            } else {
                // Root's `current` names A now. Serving on would take writes that A's
                // restored copy drops, so input stays frozen and the marker stays: the
                // next start runs A and restores the copy.
                tracing::warn!(to = target.as_str(), "root_rollback_exec_refused");
                let _ = write_line(socket, FAILED, None).await;
            }
        }
    }
}

/// The server's half of root's roll back, prepared and waiting for root's answer.
struct Prepared {
    /// The update lock and the marker ([`apply::begin_root_rollback`]).
    rollback: apply::RootRollback,
    /// Root's helper, to read root's record if the CLI goes away.
    helper: Helper,
    /// The restart loop that execs A.
    sender: tokio::sync::mpsc::Sender<SwitchRequest>,
}

/// Check that this server rolls back through root and prepare its half: updates are on
/// here, the restart loop is there to exec A, and [`apply::begin_root_rollback`] passed
/// with `target` as the release root goes back to.
async fn prepare(
    data: &Path,
    running: &'static str,
    target: &str,
) -> Result<Prepared, &'static str> {
    let Releases::Root(helper) = releases_for(data) else {
        return Err("this server rolls back through its own update controls");
    };
    let artifact = availability(data)?;
    let sender = crate::update_apply::switch_sender()
        .ok_or("this server has no restart control to switch with")?;
    let data = data.to_owned();
    let target = target.to_owned();
    let worker = helper.clone();
    let rollback = tokio::task::spawn_blocking(move || {
        let running_image = std::fs::File::open("/proc/self/exe")
            .map_err(|_| "the running image could not be read")?;
        let own = image_digest(&running_image)?;
        let rollback = apply::begin_root_rollback(&data, artifact, running, &own, &worker)?;
        if rollback.to_version() != target {
            rollback.cancel()?;
            return Err("root's record names another earlier release");
        }
        Ok(rollback)
    })
    .await
    .map_err(|_| "the roll back could not be prepared")??;
    Ok(Prepared {
        rollback,
        helper,
        sender,
    })
}

/// Checks for the line format and the decision after `READY`.
#[cfg(test)]
#[path = "root_rollback_tests.rs"]
mod tests;
