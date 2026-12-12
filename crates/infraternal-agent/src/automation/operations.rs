//! Implements serialized local session operations using the existing shim codec and private state.
use super::Reply;
use crate::sessions::{self, Manager, Reader, Session, send};
use infraternal_shim::frame::Frame;
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

// Reuse the existing JSON object representation instead of instantiating a
// second ordered-map implementation and serde visitors for private name rows.
pub(super) type Names = serde_json::Map<String, Value>;
/// Decodes `session-names.json`: an object of UUID keys, each holding exactly
/// a valid `name` and a `uid` that fits `u32`; anything else is refused.
pub(super) fn decode_names(bytes: &[u8]) -> io::Result<Names> {
    let Value::Object(names) = serde_json::from_slice(bytes)? else {
        return Err(io::ErrorKind::InvalidData.into());
    };
    for (id, entry) in &names {
        if uuid::Uuid::parse_str(id).is_err()
            || entry.as_object().is_none_or(|row| row.len() != 2)
            || !entry["name"].as_str().is_some_and(super::name)
            || entry["uid"]
                .as_u64()
                .is_none_or(|uid| u32::try_from(uid).is_err())
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
    Ok(names)
}
pub(super) fn load(state: &Path) -> io::Result<Names> {
    match fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(state.join("session-names.json"))
    {
        Ok(file) => {
            let meta = file.metadata()?;
            if !meta.is_file()
                || meta.uid() != nix::unistd::Uid::effective().as_raw()
                || meta.mode() & 0o777 != 0o600
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let mut bytes = Vec::new();
            file.take(1_048_577).read_to_end(&mut bytes)?;
            if bytes.len() > 1_048_576 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            decode_names(&bytes)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Names::new()),
        Err(error) => Err(error),
    }
}
fn save(state: &Path, names: &Names) -> io::Result<()> {
    #[cfg(test)]
    tests::hold_publication(state);
    let bytes = serde_json::to_vec(names)?;
    if bytes.len() > 1_048_576 {
        return Err(io::ErrorKind::OutOfMemory.into());
    }
    let path = state.join(format!(".session-names-{}", uuid::Uuid::new_v4().simple()));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&path, state.join("session-names.json"))?;
        fs::File::open(state)?.sync_all()
    })();
    let _ = fs::remove_file(path);
    result
}
fn id(session: &Session) -> String {
    uuid::Uuid::from_bytes(session.id).to_string()
}
/// The saved name of a session, or its UUID when it has none.
pub(super) fn label(session: &Session, names: &Names) -> String {
    names
        .get(&id(session))
        .and_then(|entry| entry["name"].as_str())
        .map_or_else(|| id(session), str::to_owned)
}
/// One session as list and rename show it: its UUID, saved name and host.
fn row(session: &Session, names: &Names) -> Value {
    json!({"id": id(session), "name": label(session, names), "host": "local"})
}
/// True when `wanted` names this session, by saved name or UUID.
pub(super) fn matches(session: &Session, names: &Names, wanted: &str) -> bool {
    id(session) == wanted || label(session, names) == wanted
}
/// Suggest a visible session name for the caller to check before retrying.
pub(super) fn missing(wanted: &str, live: &[Session], names: &Names) -> Reply {
    let mut reply = Reply::error(
        4,
        format!("No session called \"{wanted}\" on this host."),
        "Run infraternal sessions to see available session names.",
    );
    // Adjacent transpositions and a single edit cover the common misspellings,
    // without pulling a fuzzy-search dependency into every host image.
    if let Some(candidate) = live
        .iter()
        .map(|s| label(s, names))
        .find(|n| similar(wanted, n))
    {
        let _ = write!(reply.message, " Did you mean \"{candidate}\"?");
        reply.next = "Confirm the suggested session before retrying.".into();
        reply.data = json!({"suggested_session": candidate});
    }
    reply
}
fn similar(a: &str, b: &str) -> bool {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    if a.len() == b.len() {
        let differences: Vec<_> = a
            .iter()
            .zip(b)
            .enumerate()
            .filter(|(_, (a, b))| a != b)
            .map(|(i, _)| i)
            .collect();
        return differences.len() == 1
            || (differences.len() == 2
                && differences[1] == differences[0] + 1
                && a[differences[0]] == b[differences[1]]
                && a[differences[1]] == b[differences[0]]);
    }
    let (short, long) = if a.len() < b.len() { (a, b) } else { (b, a) };
    (0..long.len()).any(|skip| {
        short.iter().copied().eq(long
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != skip)
            .map(|(_, c)| *c))
    })
}

/// Durable work that must finish before a successful reply is sent.
pub(super) type Publication = tokio::task::JoinHandle<io::Result<()>>;

/// Run one verb. `new` leaves its name publication in `pending`; the caller
/// awaits it outside the action deadline before replying.
pub(super) async fn run(
    state: &Path,
    uid: u32,
    verb: &str,
    input: &Value,
    mut live: Vec<Session>,
    names: Names,
    pending: &mut Option<Publication>,
) -> io::Result<Reply> {
    if verb == "list" {
        let mut rows: Vec<_> = live.iter().map(|s| row(s, &names)).collect();
        rows.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        let after = input["after"].as_str().unwrap_or("");
        rows.retain(|row| row["id"].as_str().is_some_and(|id| id > after));
        // The 8 KiB result frame funds 32 worst-case rows, never a session cap.
        let next_after = if rows.len() > 32 {
            rows.truncate(32);
            rows.last()
                .and_then(|row| row["id"].as_str())
                .map(str::to_owned)
        } else {
            None
        };
        return Ok(Reply::ok(
            "Saved sessions on this host.",
            json!({"sessions": rows, "next_after": next_after}),
        ));
    }
    if verb == "new" {
        return create(state, uid, input, &live, names, pending).await;
    }
    let target = input["target"]
        .as_str()
        .and_then(|s| s.split_once(':').map(|(_, s)| s))
        .ok_or(io::ErrorKind::InvalidInput)?;
    let Some(index) = live
        .iter()
        .position(|s| id(s) == target || label(s, &names) == target)
    else {
        return Ok(missing(target, &live, &names));
    };
    let mut session = live.swap_remove(index);
    match verb {
        "close" => {
            drop(session.peer);
            session = sessions::connect_sequenced(session.path, session.id).await?;
            if session.caps & infraternal_shim::frame::CLOSE_SESSION == 0 {
                return Ok(Reply::error(
                    5,
                    "This saved session cannot accept a close request.",
                    "Upgrade the infraternal session shim, or close this session in the app and recreate it.",
                ));
            }
            // A requested end is not a finished command (#893, #770).
            crate::lifecycle::closing(session.id);
            send(&mut session.peer, &Frame::CloseSession).await?;
            Ok(Reply::ok(
                "Session close requested.",
                json!({"session": row(&session, &names), "close_requested": true}),
            ))
        }
        "send" => send_text(session, input).await,
        "rename" => rename(state, uid, input, &session, &live, names, pending),
        "wait" => wait(session, input, &names).await,
        "read" => {
            capture(
                &mut session,
                usize::try_from(input["last"].as_u64().ok_or(io::ErrorKind::InvalidInput)?)
                    .map_err(io::Error::other)?,
            )
            .await
        }
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
async fn capture(session: &mut Session, last: usize) -> io::Result<Reply> {
    let head = session.head;
    let start = head.saturating_sub(4096);
    let mut cursor = start;
    let mut bytes = Vec::new();
    send(&mut session.peer, &Frame::ReadFrom(start)).await?;
    let mut reader = Reader::default();
    let mut snapshot = false;
    while cursor < head {
        match reader.read(&mut session.peer).await? {
            Frame::Output(seq, data) if seq <= cursor => {
                let skip = usize::try_from(cursor - seq).map_err(io::Error::other)?;
                let end = data
                    .len()
                    .min(usize::try_from(head - seq).map_err(io::Error::other)?);
                if skip > end {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                bytes.extend_from_slice(&data[skip..end]);
                cursor = seq + end as u64;
            }
            Frame::Snapshot(seq, data) => {
                bytes = data;
                cursor = seq;
                snapshot = true;
            }
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    }
    // Bound the existing 8 KiB JSON action result even for control-heavy output.
    // Raw retained bytes are returned as text, never interpreted as control requests.
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    // A final newline terminates a line; it does not add a phantom line after it.
    let boundary = last
        .saturating_sub(1)
        .saturating_add(usize::from(text.ends_with('\n')));
    let cut = text
        .rmatch_indices('\n')
        .nth(boundary)
        .map_or(0, |(i, _)| i + 1);
    text.drain(..cut);
    let mut truncated = start > 0 || snapshot || cut > 0;
    loop {
        let reply = Reply::ok(
            "Retained session output.",
            json!({"text": text, "truncated": truncated, "snapshot": snapshot}),
        );
        if serde_json::to_vec(&reply)?.len() <= infraternal_plugin_api::MAX_ACTION_BYTES {
            return Ok(reply);
        }
        let cut = text.char_indices().nth(256).map_or(text.len(), |(i, _)| i);
        text.drain(..cut);
        truncated = true;
    }
}

/// Create a named session: refuse a name already in use, launch the shell or
/// `command`, and leave the name's durable publication in `pending`.
/// [`super::execute`] calls this after its request deadline, because the
/// launch has its own progress-based bound (#324, #355).
pub(super) async fn create(
    state: &Path,
    uid: u32,
    input: &Value,
    live: &[Session],
    mut names: Names,
    pending: &mut Option<Publication>,
) -> io::Result<Reply> {
    let name = input["name"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
    if live
        .iter()
        .any(|s| label(s, &names) == name || id(s) == name)
    {
        return Ok(Reply::error(
            2,
            format!("A session called \"{name}\" already exists."),
            "Choose another --name, or use the existing session.",
        ));
    }
    let command: Vec<String> = input["command"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect();
    let session = sessions::launch_with_command(
        &std::env::current_exe()?,
        state,
        Manager::Detached,
        uid,
        80,
        24,
        false,
        true,
        &command,
    )
    .await?;
    names.insert(id(&session), json!({"name": name, "uid": uid}));
    let reply = Reply::ok(
        "Session created.",
        json!({"session": row(&session, &names)}),
    );
    *pending = Some(publish(state, names, session.path.clone(), session.id));
    Ok(reply)
}

/// Make a created session's name durable without running its two fsyncs on the
/// infraternal agent's reactor. That reactor is the only thread serving every
/// terminal on this host, and on a disk busy with writeback the syncs took up
/// to 32 s on a build VM: `sessions new` went unanswered past 15 s, and every
/// other terminal froze for as long (#334). The spawned task owns completion,
/// so a dropped caller cannot skip the cleanup of a name that failed to persist.
fn publish(
    state: &Path,
    names: Names,
    session: std::path::PathBuf,
    session_id: [u8; 16],
) -> Publication {
    let state = state.to_owned();
    tokio::spawn(async move {
        let saved = tokio::task::spawn_blocking(move || save(&state, &names))
            .await
            .unwrap_or_else(|error| Err(io::Error::other(error)));
        // A failed name publication cannot leave a successful unnamed create.
        if saved.is_err()
            && let Ok(mut cleanup) = sessions::connect_sequenced(session, session_id).await
        {
            crate::lifecycle::closing(session_id);
            let _ = send(&mut cleanup.peer, &Frame::CloseSession).await;
        }
        saved
    })
}
/// Give a live session a new saved name. The name must not belong to another
/// live session of this account. The rename is durable before the reply: like
/// `new`, the save runs off the reactor and [`super::execute`] awaits it.
fn rename(
    state: &Path,
    uid: u32,
    input: &Value,
    session: &Session,
    others: &[Session],
    mut names: Names,
    pending: &mut Option<Publication>,
) -> io::Result<Reply> {
    let name = input["name"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
    if others
        .iter()
        .any(|other| label(other, &names) == name || id(other) == name)
    {
        return Ok(Reply::error(
            2,
            format!("A session called \"{name}\" already exists."),
            "Choose another name, or close the other session first.",
        ));
    }
    let old = label(session, &names);
    names.insert(id(session), json!({"name": name, "uid": uid}));
    let reply = Reply::ok(
        &format!("Renamed \"{old}\" to \"{name}\"."),
        json!({"session": row(session, &names)}),
    );
    let state = state.to_owned();
    *pending = Some(tokio::spawn(async move {
        tokio::task::spawn_blocking(move || save(&state, &names))
            .await
            .unwrap_or_else(|error| Err(io::Error::other(error)))
    }));
    Ok(reply)
}

/// The most visible text `wait --match` keeps to match against. A pattern is
/// matched against the text since the wait began, trimmed to this tail, so a
/// long build's output costs bounded memory and bounded scanning per chunk.
const MATCH_WINDOW: usize = 64 * 1024;
/// How long `wait` waits when the caller gives no `--timeout`.
const DEFAULT_WAIT: std::time::Duration = std::time::Duration::from_secs(300);

/// Wait until the session prints nothing for `until_idle`, or its visible text
/// matches `match`, whichever comes first, giving up after `timeout`.
///
/// Output is read from `from` (default: the output head when the request
/// arrived), so a caller that passes the cursor from `send` cannot miss output
/// that arrived before the wait started. The wait holds one read-only link to
/// the session and costs no CPU while the session is quiet.
async fn wait(mut session: Session, input: &Value, names: &Names) -> io::Result<Reply> {
    let idle = input["until_idle"].as_str().and_then(super::duration);
    let pattern = input["match"].as_str().and_then(super::pattern_of);
    let limit = input["timeout"]
        .as_str()
        .and_then(super::duration)
        .unwrap_or(DEFAULT_WAIT);
    let name = label(&session, names);
    let mut cursor = input["from"].as_u64().unwrap_or(session.head);
    send(&mut session.peer, &Frame::ReadFrom(cursor)).await?;
    let mut reader = Reader::default();
    let mut visible = super::visible::Visible::new();
    let mut text = String::new();
    let deadline = tokio::time::Instant::now() + limit;
    let mut quiet_until = idle.map(|idle| tokio::time::Instant::now() + idle);
    let finished = |reason: &str, matched: Option<&str>, cursor: u64| {
        let mut data = json!({"reason": reason, "from": cursor});
        if let Some(matched) = matched {
            data["matched"] = json!(matched);
        }
        let message = if reason == "idle" {
            format!("\"{name}\" is idle.")
        } else {
            format!("\"{name}\" printed matching text.")
        };
        Reply::ok(&message, data)
    };
    // A pattern may already match output that arrived since `from`.
    loop {
        let idle_at = quiet_until.unwrap_or(deadline).min(deadline);
        let frame = tokio::select! {
            biased;
            frame = reader.read(&mut session.peer) => frame?,
            () = tokio::time::sleep_until(idle_at) => {
                if quiet_until.is_some_and(|at| at <= tokio::time::Instant::now()) {
                    return Ok(finished("idle", None, cursor));
                }
                return Ok(Reply {
                    code: 1,
                    message: format!("Gave up after {} without {}.", show(limit), if pattern.is_some() { "a match" } else { "a quiet moment" }),
                    next: format!("Read the latest output with infraternal sessions read local:{name} --last 20, or wait again with a longer --timeout."),
                    data: json!({"reason": "timeout", "from": cursor}),
                });
            }
        };
        let bytes = match frame {
            Frame::Output(seq, data) => {
                // Skip any part already seen; a later start means output scrolled away.
                let skip = usize::try_from(cursor.saturating_sub(seq)).map_err(io::Error::other)?;
                cursor = cursor.max(seq + data.len() as u64);
                data.get(skip..).unwrap_or_default().to_vec()
            }
            Frame::Snapshot(seq, data) => {
                cursor = seq;
                data
            }
            Frame::Exited(..) => {
                if idle.is_some() && pattern.is_none() {
                    return Ok(finished("idle", None, cursor));
                }
                return Ok(Reply::error(
                    1,
                    format!("\"{name}\" ended before its output matched."),
                    "Read its last output with infraternal sessions read, then start it again if needed.",
                ));
            }
            _ => continue,
        };
        if bytes.is_empty() {
            continue;
        }
        if let Some(idle) = idle {
            quiet_until = Some(tokio::time::Instant::now() + idle);
        }
        if let Some(pattern) = &pattern {
            visible.push(&bytes, &mut text);
            if text.len() > MATCH_WINDOW {
                let mut cut = text.len() - MATCH_WINDOW;
                while !text.is_char_boundary(cut) {
                    cut += 1;
                }
                text.drain(..cut);
            }
            if let Some(found) = pattern.find(&text) {
                let matched: String = found.as_str().chars().take(256).collect();
                return Ok(finished("match", Some(&matched), cursor));
            }
        }
    }
}

/// Write a duration the way a person would type it back, for messages.
fn show(duration: std::time::Duration) -> String {
    let millis = duration.as_millis();
    if millis.is_multiple_of(3_600_000) {
        format!("{}h", millis / 3_600_000)
    } else if millis.is_multiple_of(60_000) {
        format!("{}m", millis / 60_000)
    } else if millis.is_multiple_of(1000) {
        format!("{}s", millis / 1000)
    } else {
        format!("{millis}ms")
    }
}

/// Largest output chunk `watch` sends in one reply, leaving room for the
/// envelope inside the 8 KiB action result.
const WATCH_CHUNK: usize = 6 * 1024;
/// How long `watch` gathers more output before sending what it has. Output
/// that arrives together is sent together; a lone keystroke echo waits at most this.
const WATCH_GATHER: std::time::Duration = std::time::Duration::from_millis(15);

/// Follow a session's output read-only, sending each chunk to `chunks` until the
/// session ends or the receiver is dropped (the CLI went away).
///
/// Each chunk says where it ends (`from`), whether output was skipped because it
/// scrolled out of the retained buffer (`gap`), and whether the session ended.
pub(super) async fn watch(
    mut session: Session,
    input: &Value,
    chunks: &tokio::sync::mpsc::Sender<Reply>,
) -> io::Result<()> {
    let mut cursor = input["from"].as_u64().unwrap_or(session.head);
    send(&mut session.peer, &Frame::ReadFrom(cursor)).await?;
    let mut reader = Reader::default();
    let mut pending = Vec::new();
    let mut gap = false;
    loop {
        let frame = if pending.is_empty() {
            tokio::select! {
                frame = reader.read(&mut session.peer) => Some(frame?),
                () = chunks.closed() => return Ok(()),
            }
        } else {
            tokio::time::timeout(WATCH_GATHER, reader.read(&mut session.peer))
                .await
                .ok()
                .transpose()?
        };
        let timed_out = frame.is_none();
        let ended = match frame {
            Some(Frame::Output(seq, data)) => {
                gap |= seq > cursor;
                let skip = usize::try_from(cursor.saturating_sub(seq)).map_err(io::Error::other)?;
                pending.extend_from_slice(data.get(skip..).unwrap_or_default());
                cursor = cursor.max(seq + data.len() as u64);
                false
            }
            Some(Frame::Snapshot(seq, data)) => {
                gap = true;
                pending.extend_from_slice(&data);
                cursor = seq;
                false
            }
            Some(Frame::Exited(..)) => true,
            _ => false,
        };
        // Send when gathering timed out, the chunk is full, or the session ended.
        if timed_out || pending.len() >= WATCH_CHUNK || ended {
            while !pending.is_empty() || ended {
                let take = pending.len().min(WATCH_CHUNK);
                let mut end = take;
                // Keep UTF-8 characters whole across chunks where possible.
                while end > 0 && end < pending.len() && (pending[end] & 0xc0) == 0x80 {
                    end -= 1;
                }
                let end = if end == 0 { take } else { end };
                let part: Vec<u8> = pending.drain(..end).collect();
                let last = ended && pending.is_empty();
                let chunk_end = cursor - pending.len() as u64;
                let reply = Reply::ok(
                    if last {
                        "The session ended."
                    } else {
                        "Session output."
                    },
                    json!({
                        "text": String::from_utf8_lossy(&part),
                        "from": chunk_end,
                        "gap": std::mem::take(&mut gap),
                        "ended": last,
                    }),
                );
                if chunks.send(reply).await.is_err() || last {
                    return Ok(());
                }
            }
        }
    }
}

/// Types `text` into the session and reports the bytes written and the output cursor before them,
/// so `wait --from` can look only at what the typed command printed.
async fn send_text(session: Session, input: &Value) -> io::Result<Reply> {
    let from = session.head;
    let text = input["text"].as_str().ok_or(io::ErrorKind::InvalidInput)?;
    // One serialized socket owns automation input; query its current cursor,
    // then await written acknowledgement. Never retry an uncertain write.
    drop(session.peer);
    let mut session = sessions::connect_sequenced(session.path, session.id).await?;
    if session.caps & infraternal_shim::frame::SEQUENCED_INPUT == 0 {
        return Err(io::ErrorKind::Unsupported.into());
    }
    send(&mut session.peer, &Frame::InputStateRequest).await?;
    let mut reader = Reader::default();
    let accepted = loop {
        match reader.read(&mut session.peer).await? {
            Frame::InputState(_, accepted) => break accepted,
            // Reconnecting the sequenced legacy writer may publish its previous
            // written cursor before answering the explicit state request.
            Frame::InputAck(_) => {}
            _ => return Err(io::ErrorKind::InvalidData.into()),
        }
    };
    let end = accepted
        .checked_add(text.len() as u64)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if !text.is_empty() {
        send(
            &mut session.peer,
            &Frame::SequencedInput(accepted, text.as_bytes().to_vec()),
        )
        .await?;
        loop {
            match reader.read(&mut session.peer).await? {
                Frame::InputAck(written) if written >= end => break,
                Frame::InputAck(_) => {}
                _ => return Err(io::ErrorKind::BrokenPipe.into()),
            }
        }
    }
    Ok(Reply::ok(
        "Text sent.",
        json!({"bytes_sent": text.len(), "from": from}),
    ))
}

#[cfg(test)]
mod tests {
    //! A bounded transport page must not turn into a cap on the available sessions,
    //! and durable name publication must never occupy the shared reactor.
    use super::*;

    /// Holds `save` for one armed state directory, standing in for an fsync that
    /// the disk does not complete, until the test or its watchdog releases it.
    #[derive(Default)]
    struct Gate {
        armed: Option<std::path::PathBuf>,
        entered: bool,
        released: bool,
    }
    static GATE: std::sync::Mutex<Gate> = std::sync::Mutex::new(Gate {
        armed: None,
        entered: false,
        released: false,
    });
    static GATE_CHANGED: std::sync::Condvar = std::sync::Condvar::new();

    pub(super) fn hold_publication(state: &Path) {
        let mut gate = GATE.lock().unwrap();
        if gate.armed.as_deref() != Some(state) {
            return;
        }
        gate.entered = true;
        GATE_CHANGED.notify_all();
        while !gate.released {
            gate = GATE_CHANGED.wait(gate).unwrap();
        }
    }

    #[tokio::test]
    async fn a_held_name_publication_leaves_the_reactor_serving_other_work() {
        let state = crate::test_state_root().join(format!("n{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&state).unwrap();
        *GATE.lock().unwrap() = Gate {
            armed: Some(state.clone()),
            ..Gate::default()
        };
        // Detects a hang only: it frees a publication that holds the reactor,
        // so the assertion below can report it instead of deadlocking.
        let watchdog = std::thread::spawn(|| {
            let gate = GATE.lock().unwrap();
            let (mut gate, waited) = GATE_CHANGED
                .wait_timeout_while(gate, std::time::Duration::from_secs(30), |gate| {
                    !gate.released
                })
                .unwrap();
            let fired = waited.timed_out();
            gate.released = true;
            GATE_CHANGED.notify_all();
            fired
        });
        let mut names = Names::new();
        let session = uuid::Uuid::from_u128(7);
        names.insert(session.to_string(), json!({"name": "build", "uid": 1000}));
        let publication = publish(&state, names, "/unused".into(), session.into_bytes());
        // This loop runs on the same current-thread reactor. It can observe the
        // held publication only if that publication is not occupying the reactor.
        while !GATE.lock().unwrap().entered {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
        GATE.lock().unwrap().released = true;
        GATE_CHANGED.notify_all();
        publication.await.unwrap().unwrap();
        assert!(
            !watchdog.join().unwrap(),
            "the name publication held the reactor until the watchdog released it"
        );
        assert_eq!(load(&state).unwrap()[&session.to_string()]["name"], "build");
        fs::remove_dir_all(state).unwrap();
    }
    #[test]
    fn private_names_keep_the_existing_shape_and_strict_validation() {
        let id = uuid::Uuid::from_u128(1).to_string();
        let good = json!({id.clone(): {"name":"build", "uid":1000}});
        let parsed = decode_names(&serde_json::to_vec(&good).unwrap()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(), good);
        for entry in [
            json!([]),
            json!({"name":"build", "uid":-1}),
            json!({"name":"build", "uid":4_294_967_296_u64}),
            json!({"name":"../escape", "uid":1000}),
            json!({"name":"build", "uid":1000, "extra":true}),
            json!({"name":"build"}),
        ] {
            assert!(
                decode_names(&serde_json::to_vec(&json!({id.clone():entry})).unwrap()).is_err()
            );
        }
    }
    #[tokio::test]
    async fn lists_500_sessions_across_bounded_pages_without_loss() {
        let mut after = None;
        let mut seen = std::collections::BTreeSet::new();
        loop {
            let mut names = Names::new();
            let live = (1..=500)
                .map(|number| {
                    let id = uuid::Uuid::from_u128(number);
                    names.insert(
                        id.to_string(),
                        json!({"name": format!("{:0<64}", number), "uid": 1000}),
                    );
                    let (peer, _) = tokio::net::UnixStream::pair().unwrap();
                    Session {
                        id: id.into_bytes(),
                        path: "/unused".into(),
                        peer,
                        head: 0,
                        size: (80, 24),
                        pid: 0,
                        caps: 0,
                        supports_owner: false,
                    }
                })
                .collect();
            let input = after
                .as_ref()
                .map_or_else(|| json!({}), |after: &String| json!({"after": after}));
            let page = run(
                Path::new("/unused"),
                1000,
                "list",
                &input,
                live,
                names,
                &mut None,
            )
            .await
            .unwrap();
            assert!(
                serde_json::to_vec(&page).unwrap().len()
                    <= infraternal_plugin_api::MAX_ACTION_BYTES
            );
            for row in page.data["sessions"].as_array().unwrap() {
                assert!(seen.insert(row["id"].as_str().unwrap().to_owned()));
            }
            after = page.data["next_after"].as_str().map(str::to_owned);
            if after.is_none() {
                break;
            }
        }
        assert_eq!(seen.len(), 500);
    }

    #[tokio::test]
    async fn read_last_line_keeps_a_trailing_blank_line() {
        let output = b"first\n\n";
        let (peer, mut shim) = tokio::net::UnixStream::pair().unwrap();
        let mut session = Session {
            id: [0; 16],
            path: Path::new("/unused").to_path_buf(),
            peer,
            head: u64::try_from(output.len()).unwrap(),
            size: (80, 24),
            pid: 0,
            caps: 0,
            supports_owner: false,
        };
        let shim_task = tokio::spawn(async move {
            let mut reader = Reader::default();
            assert!(matches!(
                reader.read(&mut shim).await,
                Ok(Frame::ReadFrom(0))
            ));
            send(&mut shim, &Frame::Output(0, output.to_vec()))
                .await
                .unwrap();
        });

        let reply = capture(&mut session, 1).await.unwrap();
        shim_task.await.unwrap();
        assert!(!reply.data["text"].as_str().unwrap().contains("first"));
        assert!(reply.data["truncated"].as_bool().unwrap());
    }
}
