//! Single-threaded bounded PTY/socket pump; replay precedes live output at one cursor.
//!
//! A fresh input Ack may pass only whole, unstarted raw Output frames so a
//! credit-starved relay can request its repaint. A partially written frame and
//! every non-Ack control fence retain their original order.
#![forbid(unsafe_code)]
use crate::{
    frame::{
        APPROXIMATE_SNAPSHOT, CLOSE_SESSION, Decoder, ECHO_HIDDEN, ECHO_STATE, Frame, FrameRef,
        MAX_FRAME, MULTI_WRITER, PROGRAM_STATUS, QUERY_REPLIES, SEQUENCED_INPUT, SESSION_LABEL,
        SESSION_OWNER, SHARED_WRITER, SHELL_CLEANUP, SessionLabel,
    },
    pty::Pty,
    ring::{DEFAULT_CAPACITY, Ring},
    terminal::Terminal,
};
use nix::{
    poll::{PollFd, PollFlags, poll},
    sys::{
        signal::{SigSet, Signal},
        stat::{Mode, umask},
    },
    unistd::Uid,
};
use std::fmt::Write as _;
#[cfg(feature = "host-diagnostics")]
use std::os::fd::AsRawFd;
use std::{
    collections::VecDeque,
    fs::{self, DirBuilder},
    io::{self, Read, Write},
    os::{
        fd::AsFd,
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::ExitStatusExt,
        },
    },
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
/// Statically dispatched state boundary shared with the optional hosting experiment.
trait SessionTerminal {
    fn snapshot(&self) -> io::Result<Vec<u8>>;
    fn approximate_snapshot(&self) -> Vec<u8>;
    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()>;
    fn resize_with_ring(&mut self, cols: u16, rows: u16, ring: Option<&Ring>) -> io::Result<()>;
    fn requires_approximation(&self) -> bool;
}
impl SessionTerminal for Terminal {
    fn snapshot(&self) -> io::Result<Vec<u8>> {
        self.snapshot()
    }
    fn approximate_snapshot(&self) -> Vec<u8> {
        self.approximate_snapshot()
    }
    fn resize(&mut self, cols: u16, rows: u16) -> io::Result<()> {
        self.resize(cols, rows)
    }
    fn resize_with_ring(&mut self, cols: u16, rows: u16, ring: Option<&Ring>) -> io::Result<()> {
        self.resize_with_ring(cols, rows, ring)
    }
    fn requires_approximation(&self) -> bool {
        self.requires_approximation()
    }
}
#[cfg(feature = "process-per-user")]
#[path = "user_host.rs"]
pub(crate) mod user_host;
const CHUNK: usize = 16 * 1024;
const MAX_PEERS: usize = 32;
/// A viewer that reattaches further behind than this gets an exact Snapshot of
/// the screen first, then live output, instead of a raw replay of its whole
/// backlog (#583, D13, D381).
///
/// Measured on perf-01 (`scripts/bench-reattach-backlog.py`, #583): a raw
/// replay that fits the browser's opening grant (the 1 MiB bulk window plus
/// the 64 KiB repaint reserve) costs one round trip, the same as a Snapshot,
/// and every further MiB costs one more; the browser also parses about 26 ms
/// per MiB, against about 5 ms to apply a Snapshot. Below this value the raw
/// replay is as fast and keeps the browser's own copy of every line; above it
/// the Snapshot saves at least one round trip.
pub const SNAPSHOT_FIRST_BACKLOG: u64 = 1024 * 1024;
#[path = "inputs.rs"]
mod inputs;
use inputs::Inputs;
/// Startup parameters passed only by the local infraternal agent.
#[derive(Clone, Debug)]
pub struct Config {
    /// A private fixed non-login readiness command; no caller-supplied shell text.
    pub readiness: bool,
    /// Literal program arguments; empty selects the account login shell.
    pub command: Vec<std::ffi::OsString>,
    /// Automation has no persistent viewer; keep output until the existing one-shot exit deadline.
    pub retain_output: bool,
    /// Durable pre-PTY proof for a person-attributed Mac launch.
    #[cfg(target_os = "macos")]
    pub(crate) launch_proof: Option<std::sync::Arc<crate::launch_proof::LaunchProof>>,
    pub session: [u8; 16],
    pub uid: u32,
    /// Private host-login worker endpoint; None retains legacy local startup.
    pub login_socket: Option<PathBuf>,
    /// Kernel-authenticated worker PID pins the proxy connection to the validated unit.
    pub login_worker_pid: Option<i32>,
    /// Original privileged host login parent; None for systemd workers.
    pub login_worker_parent: Option<i32>,
    /// Root controller descriptor link to the authenticated process directory.
    pub login_worker_proc: Option<PathBuf>,
    pub cols: u16,
    pub rows: u16,
    /// None selects /run/infraternal or $`XDG_RUNTIME_DIR/infraternal`.
    pub state: Option<PathBuf>,
    /// Output retention; production callers use the default 8 MiB.
    pub ring_capacity: usize,
}
impl Config {
    #[must_use]
    pub fn new(session: [u8; 16], uid: u32) -> Self {
        Self {
            readiness: false,
            command: Vec::new(),
            retain_output: false,
            #[cfg(target_os = "macos")]
            launch_proof: None,
            session,
            uid,
            login_socket: None,
            login_worker_pid: None,
            login_worker_parent: None,
            login_worker_proc: None,
            cols: 80,
            rows: 24,
            state: None,
            ring_capacity: DEFAULT_CAPACITY,
        }
    }
}
/// How long a private readiness probe may wait for its canary input before
/// the shim ends it: 10 s.
///
/// Debug builds only: an integration oracle may put a decimal millisecond
/// count in `<state>/test-readiness-lifetime-ms` to hold a probe longer. The
/// revoke-readiness oracle keeps its probe alive across a launch and a revoke,
/// which can exceed 10 s on a loaded build host (#355). Release builds never
/// read the file. The state directory is private to the account.
fn readiness_lifetime(config: &Config) -> Duration {
    #[cfg(debug_assertions)]
    if let Some(milliseconds) = config
        .state
        .as_ref()
        .and_then(|state| fs::read_to_string(state.join("test-readiness-lifetime-ms")).ok())
        .and_then(|text| text.trim().parse().ok())
    {
        return Duration::from_millis(milliseconds);
    }
    #[cfg(not(debug_assertions))]
    let _ = config;
    Duration::from_secs(10)
}
struct SocketPath(PathBuf, bool);
impl Drop for SocketPath {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
        if self.1 {
            // Preserve the exemption until the probe's socket is unlinked.
            let _ = fs::remove_file(self.0.with_extension("readiness"));
        }
    }
}
/// What a peer asked for and has not been served yet.
enum Request {
    /// Stream raw output from this cursor.
    Read(u64),
    /// Send a Snapshot of the screen, then stream from the head.
    Snapshot,
    /// For a large or resize-crossing backlog, try an exact Snapshot before
    /// falling back to raw replay at this retained cursor.
    SnapshotFirst(u64),
    /// Repaint the screen for a viewer at least as large as the session
    /// whose own size is only staged (D74), then stream from the head (#521).
    /// It needs absolute positions, so it uses the approximate painter on a
    /// link that negotiated it; see [`Peer::repaint_for_larger_viewer`].
    Repaint,
}
/// The input cursor response a peer has requested but has not received yet.
#[derive(Clone, Copy)]
enum InputReply {
    Ack,
    State,
}
/// What the next size report needs to check against the attach replay.
#[derive(Default)]
enum ReplaySizeCheck {
    /// There is no attach replay to check.
    #[default]
    None,
    /// A different grid may require the ordinary attach repaint.
    Ordinary,
    /// The initial replay crosses a resize. Try the exact shortcut after the
    /// viewer confirms the current grid. Carries the original raw cursor.
    ResizeCrossing(u64),
}
/// One connection to this shim (a viewer through the agent, an owner or a
/// cleanup link): its socket, decoder and queued output, the writer it types
/// as, how far its output cursor has got, and the one request (raw read or
/// Snapshot) waiting to be served.
// Attachment, shared selection, exit delivery and cleanup are independent states.
// Keep their valid combinations compact rather than imposing exclusive phases.
#[allow(clippy::struct_excessive_bools)]
struct Peer {
    stream: UnixStream,
    decoder: Decoder,
    // One decoder-owned deferred frame plus at most one CHUNK of trailing wire.
    trailing: Vec<u8>,
    deferred: Option<u64>,
    attached: bool,
    caps: u64,
    input_reply: Option<InputReply>,
    writer: Option<u32>,
    // Selection mode belongs to this socket, never to the retained writer cursor.
    shared_writer: bool,
    ack_queued: u64,
    size: (u16, u16, u16, u16),
    cursor: Option<u64>,
    pending: Vec<u8>,
    written: usize,
    exited_sent: bool,
    stopping: bool,
    request: Option<Request>,
    /// Set from a `ReadFrom` that started a replay of bytes already
    /// written until this viewer's next `Resize` or input. Raw bytes are only
    /// right at the size they were written for, and a viewer reports its size
    /// just after attaching, before it types. If that size differs from the
    /// session's (once a viewer has ever sized it), the viewer gets a Snapshot
    /// of the engine instead (#521).
    replay_awaits_size: ReplaySizeCheck,
    /// The echo state this peer was last told with [`Frame::EchoState`]; a new
    /// link starts at "echo on" (false), so only a hidden state needs a report.
    echo_hidden_told: bool,
    /// A label-only peer arms the watch with an explicit request.
    label_watch: Option<Box<LabelWatch>>,
}

/// The last output turn sampled and last value sent to one label peer.
struct LabelWatch {
    /// Cursor sampled for this peer. Output advances it without waking a timer.
    head: u64,
    /// Last sent value, including a missing foreground process.
    label: Option<SessionLabel>,
    /// Whether the PTY had drained and its owned process had exited.
    exited: bool,
}

/// Gives up the session size once the writer that owns it has no attached
/// peer left (D74 as amended by the owner on 2026-11-16, #521).
///
/// D74 lets the device that typed last keep the session's size, but only
/// while it is attached. A tab that reopens after that device left reports
/// its size right after attaching. Clearing the owner here lets that
/// `Resize` apply through the same path as a new session's first viewer, so
/// the reopened tab gets the shim's screen reflowed to its own size instead
/// of a replay laid out for a size it does not have (and the approximate
/// repaint fits it exactly, rows included).
///
/// Call it as soon as a departure is observed, after marking that peer detached,
/// or after removing peers. It walks the remaining attached peers once, so
/// the attach and same-size resize paths cost nothing more. A link that
/// still carries the owner's writer (an already attached replacement after a
/// reconnect, or a shared link of the same writer) keeps the size. Nothing
/// is resized here: the size changes only when a viewer next reports one or
/// types, as D74 says ("the next device that reports a size takes it").
fn release_size_of_departed_typist<'a>(
    peers: impl IntoIterator<Item = &'a Peer>,
    cursors: &mut Inputs,
) {
    if let Some(owner) = cursors.active_writer
        && !peers
            .into_iter()
            .any(|p| p.attached && p.writer == Some(owner))
    {
        cursors.active_writer = None;
    }
}

impl Peer {
    /// An in-flight status or label reply must reach the peer before exit retirement.
    /// The same one-shot deadline bounds status, label, and output delivery.
    fn blocks_exit(&self) -> bool {
        (self.cursor.is_some() && (!self.exited_sent || !self.pending.is_empty()))
            || (matches!(self.caps, PROGRAM_STATUS | SESSION_LABEL) && !self.pending.is_empty())
    }

    /// Heap bytes retained for this peer's wire buffers and label watch state,
    /// accounted against the shared host's per-session `PEER_BYTES` budget.
    #[cfg(all(feature = "process-per-user", target_os = "linux"))]
    fn buffer_bytes(&self) -> usize {
        self.decoder.allocated_bytes()
            + self.pending.capacity()
            + self.trailing.capacity()
            + self.label_watch.as_ref().map_or(0, |watch| {
                std::mem::size_of::<LabelWatch>()
                    + watch
                        .label
                        .as_ref()
                        .map_or(0, SessionLabel::allocated_bytes)
            })
    }
    /// Capacity cannot hide a malformed range. Shared requests reserve space
    /// before acceptance; neither geometry nor durable ownership changes here.
    fn input_waits(
        &self,
        sequence: u64,
        length: usize,
        accepted: u64,
        available: usize,
        reserved: bool,
    ) -> io::Result<bool> {
        if self.caps & SHARED_WRITER == 0 && !reserved {
            return Ok(false);
        }
        let end = sequence
            .checked_add(length as u64)
            .ok_or_else(invalid_input)?;
        if sequence > accepted {
            return Err(invalid_input());
        }
        let unseen = usize::try_from(end.saturating_sub(accepted)).map_err(|_| invalid_input())?;
        if unseen > 0 && reserved && self.caps & SHARED_WRITER == 0 {
            // Reserved space is unavailable to a fresh legacy request. Keep
            // capacity refusal, while duplicates and control requests proceed.
            return Err(invalid_input());
        }
        Ok(unseen > 0 && (reserved || unseen > available))
    }
    /// After live PTY output, report a changed label if the peer can take it.
    /// An idle or blocked peer consumes no timer, queue, or extra OS lookup.
    fn report_label(
        &mut self,
        pty: &mut Pty,
        config: &Config,
        head: u64,
        exited: bool,
    ) -> io::Result<()> {
        let Some(watch) = self.label_watch.as_mut() else {
            return Ok(());
        };
        if !self.pending.is_empty() || (watch.head == head && watch.exited == exited) {
            return Ok(());
        }
        watch.head = head;
        watch.exited = exited;
        let label = if exited {
            None
        } else {
            pty.session_label
                .report(&pty.master, config.command.is_empty())
        };
        if watch.label.as_ref() != label {
            let label = label.cloned();
            watch.label.clone_from(&label);
            self.queue(&Frame::SessionLabel(label))?;
        }
        Ok(())
    }

    /// Ownership links never enter writer replacement or output backpressure.
    fn attach(&mut self, caps: u64) -> io::Result<()> {
        if self.attached {
            return Err(invalid_input());
        }
        self.attached = true;
        self.caps = caps
            & (SEQUENCED_INPUT
                | MULTI_WRITER
                | APPROXIMATE_SNAPSHOT
                | SESSION_OWNER
                | SHARED_WRITER
                | QUERY_REPLIES
                | CLOSE_SESSION
                | SHELL_CLEANUP
                | ECHO_STATE
                | PROGRAM_STATUS
                | SESSION_LABEL);
        if self.caps & (SESSION_OWNER | SHELL_CLEANUP | PROGRAM_STATUS | SESSION_LABEL) != 0 {
            if !matches!(
                self.caps,
                SESSION_OWNER | SHELL_CLEANUP | PROGRAM_STATUS | SESSION_LABEL
            ) {
                return Err(invalid_input());
            }
            self.writer = None;
        } else if self.caps & SHARED_WRITER != 0
            && self.caps & (SEQUENCED_INPUT | MULTI_WRITER) != (SEQUENCED_INPUT | MULTI_WRITER)
        {
            return Err(invalid_input());
        } else if self.caps & MULTI_WRITER != 0 {
            if self.caps & SEQUENCED_INPUT == 0 {
                return Err(invalid_input());
            }
            self.writer = None;
        }
        Ok(())
    }
    fn queue(&mut self, frame: &Frame) -> io::Result<()> {
        frame.encode_into(&mut self.pending)?;
        self.written = 0;
        Ok(())
    }
    /// Queue the current input reply, moving it ahead of only an unstarted raw Output.
    fn queue_input_reply(&mut self, written: u64, accepted: u64) -> io::Result<bool> {
        let Some(reply) = self.input_reply else {
            return Ok(false);
        };
        let frame = match reply {
            InputReply::State => Frame::InputState(written, accepted),
            InputReply::Ack => Frame::InputAck(written),
        };
        let queued = if self.pending.is_empty() {
            self.queue(&frame)?;
            true
        } else {
            crate::frame::insert_input_reply_before_unstarted_output(
                &mut self.pending,
                self.written,
                &frame,
            )?
        };
        if queued {
            self.input_reply = None;
            self.ack_queued = written;
        }
        Ok(queued)
    }
    /// Queue a repaint of the screen valid at `head` and start streaming from
    /// there. An engine that cannot restore exactly sends the approximate repaint
    /// to a link that negotiated it, and a bounded Error to any other link.
    fn snapshot(&mut self, terminal: &impl SessionTerminal, head: u64) -> io::Result<()> {
        match terminal.snapshot() {
            Ok(bytes) => {
                self.queue(&Frame::Snapshot(head, bytes))?;
                self.cursor = Some(head);
            }
            Err(_) if self.caps & APPROXIMATE_SNAPSHOT != 0 => {
                self.queue(&Frame::SnapshotWithFlags(
                    head,
                    1,
                    terminal.approximate_snapshot(),
                ))?;
                self.cursor = Some(head);
            }
            Err(error) => {
                // A restoration API gap is not a frame-size overflow. Legacy
                // peers get the real bounded reason, with no source mutation.
                let code = if error.kind() == io::ErrorKind::Unsupported {
                    2
                } else {
                    1
                };
                self.queue(&Frame::Error(code, error.to_string()))?;
                self.cursor = None;
            }
        }
        Ok(())
    }
    /// Queue a repaint of the screen valid at `head` for a viewer larger than
    /// the session, whose size is only staged, then stream from there (#521).
    ///
    /// An exact Snapshot is no good here: it recreates each soft-wrapped row
    /// by printing to the session's right margin and letting the viewer wrap,
    /// so in a wider viewer the continuation would land on the same row. The
    /// approximate painter positions every row absolutely, which fits any
    /// viewer at least as large; it is flagged, so the client says the screen
    /// may be out of date (D110). A link without the capability gets
    /// [`Self::snapshot`]'s answer, as before.
    fn repaint_for_larger_viewer(
        &mut self,
        terminal: &impl SessionTerminal,
        head: u64,
    ) -> io::Result<()> {
        if self.caps & APPROXIMATE_SNAPSHOT == 0 {
            return self.snapshot(terminal, head);
        }
        self.queue(&Frame::SnapshotWithFlags(
            head,
            1,
            terminal.approximate_snapshot(),
        ))?;
        self.cursor = Some(head);
        Ok(())
    }
    /// Serve a large or resize-crossing backlog with an exact Snapshot at `head`,
    /// or, when the engine cannot make one, with the raw replay from `seq`.
    ///
    /// Only the exact Snapshot is a shortcut here. The ring still holds every
    /// byte from `seq`, so fallback preserves the PTY stream even if its
    /// original geometry differed. It never sends an approximate repaint or
    /// an Error here (unlike [`Self::snapshot`]).
    /// A live shell's engine exports exactly unless the shell marks its prompt
    /// with OSC 133 (#521); such a reattach keeps the raw replay, because the
    /// owner chose exact-only snapshot-first (2026-11-25, #583). The browser
    /// keeps its own history above the Snapshot, with a "skipped" marker
    /// (#569); the skipped lines stay in the host's scrollback (D381).
    fn snapshot_first(
        &mut self,
        terminal: &impl SessionTerminal,
        head: u64,
        seq: u64,
    ) -> io::Result<()> {
        if let Ok(bytes) = terminal.snapshot() {
            self.queue(&Frame::Snapshot(head, bytes))?;
            self.cursor = Some(head);
        } else {
            self.cursor = Some(seq);
        }
        Ok(())
    }
    /// Tell this link the terminal's echo mode if it changed since its last report.
    ///
    /// Only a streaming link (it has a cursor, so its handshake replies are
    /// over) that selected [`ECHO_STATE`] hears it, and only between whole
    /// frames, so the report is ordered with output and is never split. `cache`
    /// holds the pass's sample; the ioctl runs only when the cache was cleared
    /// by PTY traffic and some link can take a report (#569).
    fn report_echo(&mut self, pty: &Pty, head: u64, cache: &mut Option<bool>) -> io::Result<()> {
        if self.caps & ECHO_STATE == 0 || self.cursor.is_none() || !self.pending.is_empty() {
            return Ok(());
        }
        let hidden = *cache.get_or_insert_with(|| echo_is_hidden(&pty.master));
        if hidden != self.echo_hidden_told {
            let flags = if hidden { ECHO_HIDDEN } else { 0 };
            self.queue(&Frame::EchoState(head, flags))?;
            self.echo_hidden_told = hidden;
        }
        Ok(())
    }
    /// Both explicit resizing and last-typist selection share refusal recovery.
    /// Accepted input stays owned by the shim even when native geometry is refused.
    fn resize(
        &mut self,
        pty: &mut Pty,
        terminal: &mut impl SessionTerminal,
        ring: &Ring,
        config: &mut Config,
        cursors: &mut Inputs,
    ) -> io::Result<bool> {
        let (cols, rows, px_w, px_h) = self.size;
        pty.resize(cols, rows, px_w, px_h)?;
        // Origin bytes alone cannot certify history at a changed geometry;
        // the terminal independently verifies provenance before reconstructing.
        trace_host!(
            ResizeStart,
            config.session,
            pty.master.as_raw_fd(),
            ring.head(),
            0
        );
        let resized = if ring.start() == 0 {
            terminal.resize_with_ring(cols, rows, Some(ring))
        } else {
            terminal.resize(cols, rows)
        };
        trace_host!(
            ResizeDone,
            config.session,
            pty.master.as_raw_fd(),
            ring.head(),
            0
        );
        if resized.is_err() {
            pty.resize(config.cols, config.rows, 0, 0)?;
            // Do not retry the refused geometry on the next accepted key.
            self.size = (config.cols, config.rows, 0, 0);
            if self.cursor.is_some()
                || matches!(
                    self.request,
                    Some(Request::Read(_) | Request::SnapshotFirst(_))
                )
            {
                self.request = Some(Request::Snapshot);
            }
            // Control-only peers keep their ordered InputState fence; the
            // terminal provenance selects a notice on their next ReadFrom.
            return Ok(false);
        }
        if (config.cols, config.rows) != (cols, rows) {
            cursors.last_resize_at = ring.head();
        }
        config.cols = cols;
        config.rows = rows;
        Ok(true)
    }
    #[cfg(not(feature = "process-per-user"))]
    fn flush(&mut self) -> io::Result<()> {
        while self.written < self.pending.len() {
            match self.stream.write(&self.pending[self.written..]) {
                Ok(0) => return Err(io::ErrorKind::BrokenPipe.into()),
                Ok(n) => self.written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        self.pending.clear();
        self.written = 0;
        Ok(())
    }
    #[cfg(feature = "process-per-user")]
    fn flush(&mut self) -> io::Result<()> {
        let mut bytes = usize::MAX;
        let mut attempts = usize::MAX;
        self.flush_bounded(&mut bytes, &mut attempts)
    }
    /// Shared hosts spend one byte/syscall budget across state and output
    /// frames. A partial write retains the original frame and cursor; only a
    /// completed frame may release its storage or admit a following frame.
    #[cfg(feature = "process-per-user")]
    fn flush_bounded(&mut self, bytes: &mut usize, attempts: &mut usize) -> io::Result<()> {
        while self.written < self.pending.len() && *bytes > 0 && *attempts > 0 {
            let end = self.pending.len().min(self.written.saturating_add(*bytes));
            *attempts -= 1;
            trace_host!(
                SocketWriteStart,
                [0; 16],
                self.stream.as_raw_fd(),
                self.cursor.unwrap_or(0),
                end - self.written
            );
            match self.stream.write(&self.pending[self.written..end]) {
                Ok(0) => return Err(io::ErrorKind::BrokenPipe.into()),
                Ok(n) => {
                    self.written += n;
                    *bytes -= n;
                    trace_host!(
                        SocketWriteDone,
                        [0; 16],
                        self.stream.as_raw_fd(),
                        u64::try_from(self.written).map_err(io::Error::other)?,
                        n,
                        self.pending.len()
                    );
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        if self.written == self.pending.len() {
            self.pending.clear();
            if self.pending.capacity() > CHUNK * 4 {
                // Completion may be the last event before an indefinite idle
                // wait. Release large repaint storage at that boundary.
                self.pending = Vec::new();
            }
            self.written = 0;
        }
        Ok(())
    }
}

#[cfg(test)]
mod input_ack_order_tests {
    //! Checks that input replies can pass only wholly unstarted raw output.
    use super::*;

    /// A minimal subscribed peer with a live Unix socket pair.
    fn peer() -> (Peer, UnixStream) {
        let (stream, client) = UnixStream::pair().unwrap();
        let peer = Peer {
            stream,
            decoder: Decoder::default(),
            trailing: Vec::new(),
            deferred: None,
            attached: true,
            caps: SEQUENCED_INPUT,
            input_reply: Some(InputReply::Ack),
            writer: Some(0),
            shared_writer: false,
            ack_queued: 0,
            size: (80, 24, 0, 0),
            cursor: Some(0),
            pending: Vec::new(),
            written: 0,
            exited_sent: false,
            stopping: false,
            request: None,
            replay_awaits_size: ReplaySizeCheck::default(),
            echo_hidden_told: false,
            label_watch: None,
        };
        (peer, client)
    }

    /// A blocked reply belongs to the group that was foreground at the query.
    #[test]
    fn j1692_capability_retry_drops_after_group_changes() {
        let old = nix::unistd::Pid::from_raw(10);
        let current = nix::unistd::Pid::from_raw(11);
        let mut pending = Some(old);
        settle_capability_reply(
            &mut pending,
            || Some(old),
            || true,
            |_| Err(io::ErrorKind::WouldBlock.into()),
        )
        .unwrap();
        assert_eq!(pending, Some(old));
        settle_capability_reply(
            &mut pending,
            || Some(current),
            || panic!("mode of another group was read"),
            |_| {
                panic!("stale reply reached new group");
            },
        )
        .unwrap();
        assert_eq!(pending, None);
    }

    /// Run `script` on a real PTY, answer `queries` capability queries once it
    /// prints `READY`, type `typed`, and return the output up to `until`.
    fn answer_queries_on_pty(script: &str, queries: usize, typed: &[u8], until: &[u8]) -> Vec<u8> {
        let command = ["/bin/sh", "-c", script].map(std::ffi::OsString::from);
        let mut pty = Pty::spawn_with_command(
            Uid::effective().as_raw(),
            80,
            24,
            false,
            &command,
            crate::pty::disable_shim_thp().unwrap(),
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let read_until = |master: &fs::File, mark: &[u8]| {
            let mut output = Vec::new();
            while !output.windows(mark.len()).any(|part| part == mark) {
                let mut byte = [0];
                match (&*master).read(&mut byte) {
                    Ok(n) if n > 0 => output.push(byte[0]),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        assert!(Instant::now() < deadline, "no mark in {output:?}");
                        // sleep: wait for the real program to reach its next step
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    other => panic!("PTY read {other:?} after {output:?}"),
                }
            }
            output
        };
        read_until(&pty.master, b"READY");
        for _ in 0..queries {
            scan_program_status(&mut pty, b"\x1b]7501;?\x07", true);
            assert!(pty.capability_reply.is_some());
            flush_program_status_reply(&mut pty).unwrap();
            assert_eq!(pty.capability_reply, None);
        }
        (&pty.master).write_all(typed).unwrap();
        let output = read_until(&pty.master, until);
        pty.child.kill().unwrap();
        pty.child.wait().unwrap();
        output
    }

    /// Unread replies used to fill the kernel's line buffer, and the typed line
    /// was then discarded. The line reader must get exactly what was typed.
    #[test]
    fn j1692_line_reader_gets_typed_input_intact() {
        for mode in ["icanon -echo", "icanon echo"] {
            let output = answer_queries_on_pty(
                &format!(
                    "stty {mode}; printf READY; IFS= read -r line; printf '<%s>' \"$line\"; sleep 9"
                ),
                128,
                b"owner-typed-intact\n",
                b">",
            );
            assert!(
                output.ends_with(b"<owner-typed-intact>"),
                "{mode}: {output:?}"
            );
        }
    }

    /// Echo without line editing would print the reply on the user's screen.
    #[test]
    fn j1692_echoing_reader_sees_no_reply() {
        let output = answer_queries_on_pty(
            "stty -icanon echo; printf READY; sleep 9",
            1,
            b"typed",
            b"typed",
        );
        assert_eq!(output, b"typed");
    }

    /// The mode check must not cost a raw program its answer, before its typing.
    #[test]
    fn j1692_raw_reader_still_gets_its_reply() {
        let output = answer_queries_on_pty(
            "stty raw -echo; printf READY; head -c 85; sleep 9",
            1,
            b"typed",
            b"typed",
        );
        assert_eq!(
            output,
            [crate::program_status::QUERY_REPLY, b"typed"].concat()
        );
    }

    /// Metadata roles are exclusive on attach, refuse data or cross-role frames,
    /// and hold exit retirement while a final reply is still queued.
    #[test]
    fn j1710_metadata_roles_are_exclusive_and_refuse_data_frames() {
        for combined in [
            PROGRAM_STATUS | SESSION_LABEL,
            PROGRAM_STATUS | SEQUENCED_INPUT,
            PROGRAM_STATUS | MULTI_WRITER,
            PROGRAM_STATUS | SESSION_OWNER,
            PROGRAM_STATUS | SHELL_CLEANUP,
            SESSION_LABEL | SEQUENCED_INPUT,
            SESSION_LABEL | ECHO_STATE,
            SESSION_LABEL | SESSION_OWNER,
            SESSION_LABEL | SHELL_CLEANUP,
        ] {
            let (mut p, _client) = peer();
            p.attached = false;
            p.caps = 0;
            assert_eq!(
                p.attach(combined).unwrap_err().kind(),
                io::ErrorKind::InvalidData,
                "combined caps {combined:#x} must be refused"
            );
        }

        let command = ["/bin/true"].map(std::ffi::OsString::from);
        let mut pty = Pty::spawn_with_command(
            Uid::effective().as_raw(),
            80,
            24,
            false,
            &command,
            crate::pty::disable_shim_thp().unwrap(),
        )
        .unwrap();
        let mut terminal = Terminal::new(80, 24).unwrap();
        let ring = Ring::new(4096);
        let mut config = Config::new([0; 16], Uid::effective().as_raw());
        let mut input = VecDeque::new();
        let mut cursors = Inputs::default();

        for (role, forbidden) in [
            (
                PROGRAM_STATUS,
                vec![
                    Frame::Input(b"a".to_vec()),
                    Frame::ReadFrom(0),
                    Frame::SessionLabelRequest,
                    Frame::Resize {
                        cols: 80,
                        rows: 24,
                        px_w: 0,
                        px_h: 0,
                    },
                ],
            ),
            (
                SESSION_LABEL,
                vec![
                    Frame::Input(b"a".to_vec()),
                    Frame::ReadFrom(0),
                    Frame::ProgramStatusRequest,
                    Frame::Resize {
                        cols: 80,
                        rows: 24,
                        px_w: 0,
                        px_h: 0,
                    },
                ],
            ),
        ] {
            let (mut p, _client) = peer();
            p.attached = false;
            p.caps = 0;
            p.cursor = None;
            p.attach(role).unwrap();
            assert_eq!(p.writer, None);
            assert!(!p.blocks_exit());
            p.pending.push(1);
            assert!(p.blocks_exit());
            p.pending.clear();

            for frame in forbidden {
                let err = handle(
                    frame,
                    &mut p,
                    &mut pty,
                    &mut terminal,
                    &ring,
                    &mut config,
                    &mut input,
                    &mut cursors,
                    false,
                    false,
                )
                .unwrap_err();
                assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            }
        }
        let _ = pty.child.wait();
    }

    /// Solo shim exit and PTY drain clear transient working status while
    /// keeping sticky done status on a subsequent `ProgramStatusRequest`.
    ///
    /// Runs in a dedicated child test process because `run_with_retention`
    /// installs process-wide signal and child-reaping state that would
    /// otherwise race with parallel unit tests that spawn child processes.
    #[test]
    fn j1710_solo_shim_exit_drain_clears_transient_status() {
        const FIXTURE: &str = "INFRATERNAL_SOLO_SHIM_EXIT_DRAIN_FIXTURE";
        if std::env::var_os(FIXTURE).is_none() {
            let mut fixture = std::process::Command::new(std::env::current_exe().unwrap());
            fixture
                .args([
                    "--exact",
                    "session::input_ack_order_tests::j1710_solo_shim_exit_drain_clears_transient_status",
                    "--test-threads=1",
                    "--nocapture",
                ])
                .env(FIXTURE, "1");
            // libtest's main thread starts before this test runs, so the
            // child's mask must block SIGCHLD from exec on (#754).
            crate::pty::block_sigchld_after_exec(&mut fixture);
            let output = fixture.output().unwrap();
            assert!(
                output.status.success(),
                "isolated solo-shim fixture failed ({:?}):\nstdout:\n{}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        // `run_with_retention`'s signalfd sees the PTY exit only when no
        // thread in this process can take SIGCHLD. If any thread can, the
        // signal may be discarded there; when the PTY drains before the child
        // is reapable, the shim then waits for an exit it never hears about.
        // The parent test blocks SIGCHLD before exec, so this thread inherits
        // the block from libtest's main thread.
        assert!(
            SigSet::thread_get_mask().unwrap().contains(Signal::SIGCHLD),
            "run this fixture through its parent test, which blocks SIGCHLD in every thread"
        );

        let state = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT")
            .map_or_else(std::env::temp_dir, PathBuf::from)
            .join(format!("j1710-m11-{}", std::process::id()));
        let _ = fs::remove_dir_all(&state);
        fs::create_dir_all(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();

        let id = [0x42; 16];
        let mut config = Config::new(id, Uid::effective().as_raw());
        config.state = Some(state.clone());
        config.command = [
            "/bin/sh",
            "-c",
            "printf '\\033]7501;state=working:id=w\\007\\033]7501;state=done:id=d\\007'; IFS= read -r _",
        ]
        .map(std::ffi::OsString::from)
        .into();

        let sock = state
            .join("sessions")
            .join(format!("{}.sock", "42".repeat(16)));
        let shim = std::thread::spawn(move || run_with_retention(config, Duration::from_secs(5)));

        let deadline = Instant::now() + Duration::from_secs(5);
        while !sock.exists() {
            assert!(Instant::now() < deadline, "shim socket did not appear");
            // sleep: wait for the shim thread to bind its rendezvous socket
            std::thread::sleep(Duration::from_millis(2));
        }

        let read_one = |stream: &mut UnixStream,
                        decoder: &mut Decoder,
                        queue: &mut VecDeque<Frame>|
         -> Frame {
            let mut buf = [0u8; 4096];
            loop {
                if let Some(frame) = queue.pop_front() {
                    return frame;
                }
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "unexpected EOF waiting for shim frame");
                queue.extend(decoder.feed(&buf[..n]).unwrap());
            }
        };

        // Hold ownership so the shim stays alive after child exit until we query status.
        let mut owner = UnixStream::connect(&sock).unwrap();
        owner
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (mut owner_dec, mut owner_q) = (Decoder::default(), VecDeque::new());
        assert!(matches!(
            read_one(&mut owner, &mut owner_dec, &mut owner_q),
            Frame::Hello { .. }
        ));
        owner
            .write_all(&Frame::Attach(SESSION_OWNER).encode().unwrap())
            .unwrap();
        owner
            .write_all(&Frame::InputStateRequest.encode().unwrap())
            .unwrap();
        assert_eq!(
            read_one(&mut owner, &mut owner_dec, &mut owner_q),
            Frame::InputState(0, 0)
        );

        // Release the child and wait for Frame::Exited to prove exit + PTY drain completed.
        let mut viewer = UnixStream::connect(&sock).unwrap();
        viewer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (mut viewer_dec, mut viewer_q) = (Decoder::default(), VecDeque::new());
        assert!(matches!(
            read_one(&mut viewer, &mut viewer_dec, &mut viewer_q),
            Frame::Hello { .. }
        ));
        viewer
            .write_all(&Frame::Attach(0).encode().unwrap())
            .unwrap();
        viewer
            .write_all(&Frame::ReadFrom(0).encode().unwrap())
            .unwrap();
        viewer
            .write_all(&Frame::Input(b"\n".to_vec()).encode().unwrap())
            .unwrap();
        loop {
            if matches!(
                read_one(&mut viewer, &mut viewer_dec, &mut viewer_q),
                Frame::Exited(0, _)
            ) {
                break;
            }
        }
        drop(viewer);

        // Now query ProgramStatus: transient `working` must be cleared, `done` kept.
        let mut status = UnixStream::connect(&sock).unwrap();
        status
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (mut status_dec, mut status_q) = (Decoder::default(), VecDeque::new());
        assert!(matches!(
            read_one(&mut status, &mut status_dec, &mut status_q),
            Frame::Hello { .. }
        ));
        status
            .write_all(&Frame::Attach(PROGRAM_STATUS).encode().unwrap())
            .unwrap();
        status
            .write_all(&Frame::ProgramStatusRequest.encode().unwrap())
            .unwrap();
        let Frame::ProgramStatus(records) = read_one(&mut status, &mut status_dec, &mut status_q)
        else {
            panic!("expected ProgramStatus frame");
        };
        assert_eq!(records.len(), 1, "transient working status survived exit");
        assert_eq!(records[0].id, "d");
        assert_eq!(records[0].state, crate::program_status::State::Done);

        drop(status);
        drop(owner);
        shim.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&state);
    }

    /// Keep a fresh Ack before a wholly unsent flood frame and retain both exact wire frames.
    #[test]
    fn ack_passes_an_unstarted_output_frame() {
        let (mut peer, _client) = peer();
        let output = Frame::Output(0, b"flood".to_vec());
        peer.pending = output.encode().unwrap();

        assert!(peer.queue_input_reply(5, 5).unwrap());
        assert_eq!(
            Decoder::default().feed(&peer.pending).unwrap(),
            vec![Frame::InputAck(5), output]
        );
        assert_eq!(peer.ack_queued, 5);
        assert!(peer.input_reply.is_none());
    }

    /// Keep route-liveness state from waiting behind a wholly unstarted flood frame.
    #[test]
    fn state_reply_passes_an_unstarted_output_frame() {
        let (mut peer, _client) = peer();
        let output = Frame::Output(0, b"flood".to_vec());
        peer.pending = output.encode().unwrap();
        peer.input_reply = Some(InputReply::State);

        assert!(peer.queue_input_reply(5, 5).unwrap());
        assert_eq!(
            Decoder::default().feed(&peer.pending).unwrap(),
            vec![Frame::InputState(5, 5), output]
        );
        assert_eq!(peer.ack_queued, 5);
        assert!(peer.input_reply.is_none());
    }

    /// Keep a partially sent frame ahead of its Ack so the stream remains decodable.
    #[test]
    fn ack_waits_for_a_partially_written_output_frame() {
        let (mut peer, _client) = peer();
        let output = Frame::Output(0, b"flood".to_vec());
        peer.pending = output.encode().unwrap();
        peer.written = 1;
        let before = peer.pending.clone();

        assert!(!peer.queue_input_reply(5, 5).unwrap());
        assert_eq!(peer.pending, before);
        assert!(matches!(peer.input_reply, Some(InputReply::Ack)));
        assert_eq!(peer.ack_queued, 0);
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != Uid::effective().as_raw()
        || metadata.mode() & 0o777 != 0o700
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "session directory must be owned by shim uid with mode 0700",
        ));
    }
    Ok(())
}

/// Same-UID shim clients are trusted; other UIDs need root privileges to connect.
fn shim_peer_uid_allowed(peer_uid: u32, agent_uid: u32) -> bool {
    peer_uid == 0 || peer_uid == agent_uid
}

#[cfg(test)]
mod peer_uid_tests {
    use super::shim_peer_uid_allowed;

    #[test]
    fn different_uid_shim_socket_peer_is_refused() {
        assert!(shim_peer_uid_allowed(1500, 1500));
        assert!(shim_peer_uid_allowed(0, 1500));
        assert!(!shim_peer_uid_allowed(65534, 1500));
    }
}

/// The connecting process's effective uid, recorded by the kernel at connect
/// time: `SO_PEERCRED` on Linux, `getpeereid` (`LOCAL_PEERCRED`) on macOS.
#[cfg(target_os = "linux")]
pub(crate) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    use nix::sys::socket::{getsockopt, sockopt::PeerCredentials};
    Ok(getsockopt(stream, PeerCredentials)
        .map_err(io::Error::from)?
        .uid())
}
#[cfg(target_os = "macos")]
/// The connecting process's effective uid on macOS, from `getpeereid` (`LOCAL_PEERCRED`).
pub(crate) fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    Ok(nix::unistd::getpeereid(stream)
        .map_err(io::Error::from)?
        .0
        .as_raw())
}

/// SIGCHLD readiness for the poll loop, with SIGCHLD blocked so no handler runs:
/// a signalfd on Linux; on macOS a kqueue `EVFILT_SIGNAL` filter, which records
/// delivery attempts of the blocked signal and whose descriptor is pollable.
#[cfg(target_os = "linux")]
struct ChildSignals(nix::sys::signalfd::SignalFd);
#[cfg(target_os = "linux")]
impl ChildSignals {
    /// A signalfd for `mask`, which the caller has blocked.
    fn new(mask: SigSet) -> io::Result<Self> {
        use nix::sys::signalfd::{SfdFlags, SignalFd};
        SignalFd::with_flags(&mask, SfdFlags::SFD_NONBLOCK | SfdFlags::SFD_CLOEXEC)
            .map(Self)
            .map_err(io::Error::from)
    }
    /// The descriptor the poll loop waits on.
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
    /// Consume every queued signal so the descriptor reads as idle again.
    fn drain(&self) -> io::Result<()> {
        while self.0.read_signal().map_err(io::Error::from)?.is_some() {}
        Ok(())
    }
}
#[cfg(target_os = "macos")]
/// SIGCHLD readiness on macOS: a kqueue with one `EVFILT_SIGNAL` filter per signal.
struct ChildSignals(nix::sys::event::Kqueue);
#[cfg(target_os = "macos")]
impl ChildSignals {
    /// A zero timeout: register or drain without blocking.
    const NOW: nix::libc::timespec = nix::libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    /// A kqueue watching each signal in `mask`, which the caller has blocked.
    fn new(mask: SigSet) -> io::Result<Self> {
        use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent, Kqueue};
        let queue = Kqueue::new().map_err(io::Error::from)?;
        let changes: Vec<KEvent> = mask
            .iter()
            .map(|signal| {
                KEvent::new(
                    signal as usize,
                    EventFilter::EVFILT_SIGNAL,
                    EvFlags::EV_ADD | EvFlags::EV_CLEAR,
                    FilterFlag::empty(),
                    0,
                    0,
                )
            })
            .collect();
        queue
            .kevent(&changes, &mut [], Some(Self::NOW))
            .map_err(io::Error::from)?;
        Ok(Self(queue))
    }
    /// The kqueue descriptor, which poll(2) reports readable when a signal arrived.
    fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
        self.0.as_fd()
    }
    /// Read queued signal events until none are left.
    fn drain(&self) -> io::Result<()> {
        use nix::sys::event::{EvFlags, EventFilter, FilterFlag, KEvent};
        let mut events = [KEvent::new(
            0,
            EventFilter::EVFILT_SIGNAL,
            EvFlags::empty(),
            FilterFlag::empty(),
            0,
            0,
        ); 4];
        while self
            .0
            .kevent(&[], &mut events, Some(Self::NOW))
            .map_err(io::Error::from)?
            == events.len()
        {}
        Ok(())
    }
}

/// Creates the session's private rendezvous socket under the runtime state
/// directory (the configured one, the root runtime directory, or the
/// account's private runtime directory) and returns it with its path.
/// Bind the shim in the same private session directory the host will watch.
fn socket(config: &Config) -> io::Result<(UnixListener, SocketPath)> {
    let state = if let Some(path) = &config.state {
        path.clone()
    } else if Uid::effective().is_root() {
        // Root runtime state that the OS clears at boot: /run on Linux,
        // /var/run (/private/var/run) on macOS, which has no /run.
        PathBuf::from(if cfg!(target_os = "macos") {
            "/var/run/infraternal"
        } else {
            "/run/infraternal"
        })
    } else {
        // The same lookup as the agent, so both name one directory (macOS has no XDG_RUNTIME_DIR).
        let runtime = crate::runtime_dir::user_runtime_dir()?;
        runtime.join("infraternal")
    };
    private_dir(&state)?;
    let (sessions, _) = crate::runtime_dir::create_session_dir(&state)?;
    let mut id = String::with_capacity(32);
    for byte in config.session {
        let _ = write!(id, "{byte:02x}");
    }
    let path = sessions.join(format!("{id}.sock"));
    // Never remove an existing socket: a second startup must not steal a live
    // session's rendezvous. Stale cleanup belongs to the infraternal agent.
    if path.with_extension("ended").try_exists()? {
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "session identity already ended",
        ));
    }
    let listener = UnixListener::bind(&path)?;
    let mut guard = SocketPath(path, false);
    fs::set_permissions(&guard.0, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;
    if config.readiness {
        // Only the fixed non-login probe publishes this role, before admitting
        // peers. A person terminal must never acquire this cleanup exemption.
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(guard.0.with_extension("readiness"))?;
        guard.1 = true;
    }
    Ok((listener, guard))
}
/// Run one Linux session through final delivery, owner release or the bounded exit ceiling.
/// # Errors
/// Returns invalid startup configuration, account, PTY, socket or resource failures.
pub fn run(config: Config) -> io::Result<()> {
    run_with_retention(config, crate::ended::MAX_RETENTION)
}

/// Run with a shortened exit ceiling for deterministic real-PTY verification.
/// # Errors
/// Returns the same errors as [`run`]; durations above ten minutes are clamped.
pub fn run_with_retention(config: Config, retention: Duration) -> io::Result<()> {
    run_configured(config, retention, None, None)
}

/// Place the privileged PTY owner in its authenticated login before Hello.
/// The account worker starts the real shell first, so shell initialization can
/// overlap the owner's cgroup migration. Account sockets remain authenticated
/// on the descriptor-transfer connection; this does not change shell membership.
/// # Errors
/// Rejects invalid placement coordinates and returns normal shim startup errors.
#[cfg(feature = "host-login")]
pub fn run_with_login_group(config: Config, retention: Duration, group: &Path) -> io::Result<()> {
    // Placement failure is cleaned up by the authenticated worker's terminal
    // lease. Local/probe Child drop cannot provide that lifetime guarantee.
    if config.login_socket.is_none() || config.readiness {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "host login placement requires a login worker terminal",
        ));
    }
    run_configured(config, retention, Some(group), None)
}

/// Adopt a controller-prestarted shell on the same pinned worker connection.
/// Inherited descriptor integers are borrowed for this dedicated shim process;
/// all originals must close when it exits. No pathname reconnect can substitute
/// a different worker. Placement still precedes framed Hello.
/// # Errors
/// Rejects local/probe modes, absent identity, invalid descriptors and startup refusal.
#[cfg(feature = "host-login")]
pub fn run_with_prestarted_login(
    config: Config,
    retention: Duration,
    group: Option<&Path>,
    master: i32,
    lease: i32,
) -> io::Result<()> {
    if config.readiness
        || config.login_socket.is_none()
        || (!Uid::effective().is_root() && config.uid != Uid::effective().as_raw())
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let pid = config.login_worker_pid.ok_or(io::ErrorKind::InvalidInput)?;
    let pin = config
        .login_worker_proc
        .as_deref()
        .ok_or(io::ErrorKind::InvalidInput)?;
    let pty = crate::login_handoff::adopt(
        master,
        lease,
        config.uid,
        pid,
        pin,
        config.login_worker_parent,
        std::env::var_os(crate::login_handoff::HOME_VARIABLE).map(PathBuf::from),
    )?;
    run_configured(config, retention, group, Some(pty))
}

/// The shim's main loop once its PTY exists (prestarted or not), with the
/// selected output retention: accepts peers, moves PTY output into the engine,
/// the ring and each peer's cursor, feeds peer frames to `handle`, and serves
/// each peer's pending request when its queue drains.
fn run_configured(
    mut config: Config,
    retention: Duration,
    group: Option<&Path>,
    prestarted: Option<Pty>,
) -> io::Result<()> {
    // The shim's one loop moves every key and every byte of output: keep it on a fast core (#554).
    let _ = crate::qos::set_current_thread(crate::qos::Qos::UserInteractive);
    #[cfg(feature = "host-login")]
    let placement = group
        .map(|path| {
            use std::os::unix::fs::OpenOptionsExt as _;
            if !path.starts_with("/sys/fs/cgroup")
                || path.file_name().is_none_or(|name| name != "cgroup.procs")
            {
                return Err(io::Error::other("invalid host login cgroup path"));
            }
            fs::OpenOptions::new()
                .write(true)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(path)
        })
        .transpose()?;
    #[cfg(not(feature = "host-login"))]
    debug_assert!(group.is_none());
    if config.cols == 0
        || config.rows == 0
        || usize::from(config.cols) * usize::from(config.rows) > 200_000
        || config.ring_capacity == 0
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid terminal dimensions or ring capacity",
        ));
    }
    // Sparse terminal mappings can gain ~2 MiB of resident holes while idle
    // when khugepaged collapses them (#24). Opt out before allocating terminal
    // state; the PTY child restores the inherited policy before exec.
    let child_thp = crate::pty::disable_shim_thp()?;
    // Startup is single threaded; restrictive umask also protects bind's brief
    // interval before chmod. The shim retains this mask for its whole lifetime.
    umask(Mode::from_bits_truncate(0o077));
    let mut mask = SigSet::empty();
    mask.add(Signal::SIGCHLD);
    mask.thread_block().map_err(io::Error::from)?;
    let signals = ChildSignals::new(mask)?;
    // A root shim on macOS refuses debugger attach for its lifetime; core files
    // are already refused by the hard RLIMIT_CORE of 0 set in main (#328).
    #[cfg(target_os = "macos")]
    crate::pty::deny_debugger()?;
    #[cfg(feature = "host-login")]
    if !Uid::effective().is_root() && config.login_socket.is_none() && !config.readiness {
        // Own only this terminal's descendants, never every process of the
        // inherited host account. Detached jobs are adopted for revocation.
        nix::sys::prctl::set_child_subreaper(true).map_err(io::Error::from)?;
    }
    let (listener, path) = socket(&config)?;
    // Bind before spawning: a conflicting endpoint must not leave a new
    // untracked shell behind. Cleanup Hello carries identity only.
    #[cfg(any(feature = "host-login", target_os = "macos"))]
    let mut cleanup =
        if !Uid::effective().is_root() && config.login_socket.is_none() && !config.readiness {
            Some(terminal_cleanup(&path.0, &config)?)
        } else {
            None
        };

    // From here a failure leaves no terminal child, so it is sealed as an exit and
    // revocation finishes instead of waiting for a shim that is gone (#629).
    #[cfg(target_os = "macos")]
    if let Some(proof) = config.launch_proof.take()
        && let Err(error) = proof.begin_pty()
    {
        return Err(seal_failed_start(&path, &config, cleanup.as_ref(), error));
    }
    let spawned = if let Some(pty) = prestarted {
        Ok(pty)
    } else if config.readiness {
        Pty::spawn_with_readiness(config.uid, config.cols, config.rows, true, child_thp)
    } else if config.login_socket.is_some() {
        Pty::spawn_with_login(
            config.uid,
            config.cols,
            config.rows,
            &config.session,
            config.login_socket.as_deref(),
            config.login_worker_pid,
            config.login_worker_parent,
            config.login_worker_proc.as_deref(),
        )
    } else {
        Pty::spawn_with_command(
            config.uid,
            config.cols,
            config.rows,
            false,
            &config.command,
            child_thp,
        )
    };
    // A spawn that fails has started no child (the builder reaps one it cannot hand over).
    #[cfg(any(feature = "host-login", target_os = "macos"))]
    let mut pty = match spawned {
        Ok(pty) => pty,
        Err(error) => return Err(seal_failed_start(&path, &config, cleanup.as_ref(), error)),
    };
    #[cfg(not(any(feature = "host-login", target_os = "macos")))]
    let mut pty = spawned?;
    #[cfg(feature = "host-login")]
    if let Some(mut placement) = placement {
        placement.write_all(nix::unistd::getpid().as_raw().to_string().as_bytes())?;
    }
    let created = u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_millis(),
    )
    .map_err(io::Error::other)?;
    let mut terminal = Terminal::new(config.cols, config.rows)?;
    let mut ring = Ring::new(config.ring_capacity);
    let mut input = VecDeque::new();
    let mut cursors = Inputs::with_geometry((config.cols, config.rows, 0, 0));
    let mut peers: Vec<Peer> = Vec::new();
    let mut exit = None;
    let mut exit_deadline = None;
    let mut drained = false;
    // A private probe owns no durable terminal. A lost open reply or server
    // transport cannot leave its read waiting forever; ordinary live PTYs have no timer.
    let readiness_deadline = config
        .readiness
        .then(|| Instant::now() + readiness_lifetime(&config));
    let mut next_deferred = 0_u64;
    // The PTY's echo mode as last sampled, or None once PTY traffic may have
    // changed it. It is sampled lazily, at most once per pass and only for a
    // peer that can take a report, so idle sessions and links without
    // ECHO_STATE never pay for the ioctl (#569).
    let mut echo_hidden: Option<bool> = None;
    loop {
        if readiness_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            if exit.is_none() {
                pty.child.kill()?;
                let _ = pty.child.wait()?;
            }
            return Ok(());
        }
        if exit.is_none()
            && let Some(status) = pty.child.try_wait()?
        {
            if drained {
                pty.program_status.records.prompt_or_exit();
            }
            exit_deadline = Some(Instant::now() + retention.min(crate::ended::MAX_RETENTION));
            exit = Some(
                status
                    .code()
                    .unwrap_or_else(|| -status.signal().unwrap_or(1)),
            );
        }
        #[cfg(any(feature = "host-login", target_os = "macos"))]
        if let Some(cleanup) = &mut cleanup
            && cleanup.requested()
        {
            if exit.is_none() {
                pty.child.kill()?;
            } else {
                #[cfg(feature = "host-login")]
                crate::login::finish_children()?;
                cleanup.confirm();
            }
        }
        // The oldest deferred request reserves newly freed queue space. Smaller
        // fresh inputs cannot repeatedly consume it; duplicates need no space.
        let oldest = peers.iter().filter_map(|p| p.deferred).min();
        let mut retired = Vec::new();
        for index in 0..peers.len() {
            let p = &mut peers[index];
            if p.deferred.is_none() && p.trailing.is_empty() {
                continue;
            }
            let mut trailing = std::mem::take(&mut p.trailing);
            if let Ok((false, used)) = consume_peer(
                &trailing,
                p,
                &mut pty,
                &mut terminal,
                &ring,
                &mut config,
                &mut input,
                &mut cursors,
                exit.is_some() && drained,
                oldest.is_some() && p.deferred != oldest,
                &mut next_deferred,
            ) {
                trailing.drain(..used);
                p.trailing = trailing;
            } else {
                retired.push(index);
                // Buffered frames obey the same departure ordering as
                // socket reads: the next peer must see the owner leave.
                p.attached = false;
                release_size_of_departed_typist(&peers, &mut cursors);
            }
        }
        if !retired.is_empty() {
            for index in retired.into_iter().rev() {
                peers.remove(index);
            }
            release_size_of_departed_typist(&peers, &mut cursors);
        }
        if peers.iter().filter_map(|p| p.deferred).min() != oldest {
            // Successful admission (or malformed-peer removal) advances the
            // reservation before polling; another deferred frame may now fit.
            continue;
        }
        if std::mem::take(&mut cursors.wrote_to_pty) {
            // The key may be the first one a silent `read -s` sees.
            echo_hidden = None;
        }
        for p in &mut peers {
            // Cleanup is independent of output credit and a retained owner.
            // SIGCHLD/try_wait supplies proof; sending a signal alone does not.
            if p.stopping && exit.is_some() && p.pending.is_empty() {
                #[cfg(feature = "host-login")]
                crate::login::finish_children()?;
                p.queue(&Frame::ShellStopped)?;
                p.stopping = false;
            }
            if p.caps & SEQUENCED_INPUT != 0
                && p.writer.is_some()
                && cursors.get(p.writer)?.written > p.ack_queued
                && p.input_reply.is_none()
            {
                p.input_reply = Some(InputReply::Ack);
            }
            if p.input_reply.is_some() {
                let state = cursors.get(p.writer)?;
                p.queue_input_reply(state.written, state.accepted)?;
            }
            // Before output, so a flood cannot starve the report.
            p.report_echo(&pty, ring.head(), &mut echo_hidden)?;
            p.report_label(&mut pty, &config, ring.head(), exit.is_some() && drained)?;
            if p.pending.is_empty()
                && let Some(request) = p.request.take()
            {
                match request {
                    Request::Read(seq) => p.cursor = Some(seq),
                    Request::Snapshot => p.snapshot(&terminal, ring.head())?,
                    Request::SnapshotFirst(seq) => p.snapshot_first(&terminal, ring.head(), seq)?,
                    Request::Repaint => p.repaint_for_larger_viewer(&terminal, ring.head())?,
                }
            }
            if p.pending.is_empty()
                && let Some(seq) = p.cursor
            {
                if seq < ring.start() {
                    p.snapshot(&terminal, ring.head())?;
                } else if seq < ring.head() {
                    let bytes = ring
                        .read(seq, CHUNK)
                        .ok_or_else(|| io::Error::other("delivery cursor invariant"))?;
                    p.cursor = Some(seq + bytes.len() as u64);
                    p.queue(&Frame::Output(seq, bytes))?;
                } else if drained
                    && !p.exited_sent
                    && let Some(status) = exit
                {
                    p.queue(&Frame::Exited(status, ring.head()))?;
                    p.exited_sent = true;
                }
            }
            // A link whose replay just started with nothing to send hears the
            // current state now rather than at the next PTY event.
            p.report_echo(&pty, ring.head(), &mut echo_hidden)?;
        }
        // Private probes are not resumable: retire once confirmed exit delivery
        // has drained. Ordinary terminal ownership and exit acknowledgment stay unchanged.
        if config.readiness
            && exit.is_some()
            && drained
            // An input-only control peer can finish the fixed command before
            // its output peer attaches. Empty all() is not delivery evidence.
            && peers.iter().any(|p| p.cursor.is_some() && p.exited_sent)
            && peers
                .iter()
                .filter(|p| p.cursor.is_some())
                .all(|p| p.exited_sent && p.pending.is_empty())
        {
            return Ok(());
        }
        // Ownership is independent of data peers: an unfunded window releases
        // its data link but retains this small control link until ordered delivery
        // or close. The one-shot deadline cannot be renewed by another attach.
        let expired = exit_deadline.is_some_and(|deadline| Instant::now() >= deadline);
        let owned = peers
            .iter()
            .any(|p| p.attached && matches!(p.caps, SESSION_OWNER | SHELL_CLEANUP))
            || {
                #[cfg(any(feature = "host-login", target_os = "macos"))]
                {
                    cleanup
                        .as_ref()
                        .is_some_and(|cleanup| cleanup.peer().is_some())
                }
                #[cfg(not(any(feature = "host-login", target_os = "macos")))]
                {
                    false
                }
            };
        if !config.readiness
            && let Some(status) = exit
            && (expired
                || (drained
                    && !config.retain_output
                    && !owned
                    && !peers.iter().any(Peer::blocks_exit)))
        {
            #[cfg(feature = "host-login")]
            if !Uid::effective().is_root() && config.login_socket.is_none() {
                // An ended record also certifies retirement of adopted jobs.
                // Never leave descendants beyond the owning shim's lifetime.
                crate::login::finish_children()?;
            }
            #[cfg(any(feature = "host-login", target_os = "macos"))]
            seal_exit(&path, &config, cleanup.as_ref(), status, ring.head())?;
            #[cfg(not(any(feature = "host-login", target_os = "macos")))]
            crate::ended::record(&path.0, status, ring.head())?;
            return Ok(());
        }
        // Borrow descriptors only through poll. Every queue and ownership
        // mutation happens after this scope, so replacement cannot leave a
        // PollFd referring to a closed/reused file descriptor.
        // A fast viewer permits PTY progress. Lagging viewers catch up from
        // the ring or a snapshot; when every viewer stalls the old bounded
        // backpressure rule still applies until their daemon links detach.
        let can_read = !drained
            && (!peers.iter().any(|p| p.cursor.is_some())
                || peers.iter().any(|p| {
                    p.pending.is_empty() && p.cursor.is_some_and(|seq| seq == ring.head())
                }));
        let ready = {
            let has_input = !input.is_empty() || can_write_capability(&pty, &peers, exit);
            // Stack slots preserve the allocation-free readiness loop. Disabled
            // PTYs are omitted because level-triggered HUP would otherwise spin.
            let mut fds: [PollFd<'_>; MAX_PEERS + 6] =
                std::array::from_fn(|_| PollFd::new(listener.as_fd(), PollFlags::empty()));
            fds[0] = PollFd::new(listener.as_fd(), PollFlags::POLLIN);
            fds[1] = PollFd::new(signals.as_fd(), PollFlags::POLLIN);
            if can_read || has_input {
                fds[2] = PollFd::new(
                    pty.master.as_fd(),
                    (if can_read {
                        PollFlags::POLLIN
                    } else {
                        PollFlags::empty()
                    }) | (if has_input {
                        PollFlags::POLLOUT
                    } else {
                        PollFlags::empty()
                    }),
                );
            }
            // A login shell is reaped by its worker. Its fixed status arrives
            // on the retained lease socket, replacing proxy SIGCHLD readiness.
            #[cfg(feature = "host-login")]
            if let Some(descriptor) = pty.child.descriptor() {
                fds[3] = PollFd::new(descriptor, PollFlags::POLLIN);
            }
            #[cfg(any(feature = "host-login", target_os = "macos"))]
            if let Some(cleanup) = &cleanup {
                fds[4] = PollFd::new(cleanup.listener().as_fd(), PollFlags::POLLIN);
                if let Some(peer) = cleanup.peer() {
                    fds[5] = PollFd::new(
                        peer.as_fd(),
                        (if cleanup.reading() {
                            PollFlags::POLLIN
                        } else {
                            PollFlags::empty()
                        }) | if cleanup.writable() {
                            PollFlags::POLLOUT
                        } else {
                            PollFlags::empty()
                        },
                    );
                }
            }
            for (index, p) in peers.iter().enumerate() {
                let mut flags = PollFlags::empty();
                if p.deferred.is_none() && p.trailing.is_empty() {
                    flags |= PollFlags::POLLIN;
                }
                if !p.pending.is_empty() {
                    flags |= PollFlags::POLLOUT;
                }
                // Empty flags still observe HUP. A deferred peer is retired on
                // HUP without reading; live deferred sockets create no wakeups.
                fds[index + 6] = PollFd::new(p.stream.as_fd(), flags);
            }
            // Once the owned child exits, a descendant may hold the slave open
            // without producing a readiness event. Probe the nonblocking master
            // immediately, while retaining viewer backpressure during the drain.
            // Wake at the earliest private-probe or ordinary exit deadline;
            // no deadline keeps the live PTY fully event-driven.
            let timeout = if exit.is_some() && can_read {
                nix::poll::PollTimeout::ZERO
            } else {
                exit_deadline
                    .into_iter()
                    .chain(readiness_deadline)
                    .min()
                    .map_or(nix::poll::PollTimeout::NONE, |deadline| {
                        // Round upward: a submillisecond remainder must not busy-loop.
                        nix::poll::PollTimeout::try_from(
                            deadline.saturating_duration_since(Instant::now())
                                + Duration::from_millis(1),
                        )
                        .unwrap_or(nix::poll::PollTimeout::MAX)
                    })
            };
            match poll(&mut fds[..peers.len() + 6], timeout) {
                Ok(_) => {}
                Err(nix::errno::Errno::EINTR) => continue,
                Err(e) => return Err(e.into()),
            }
            let flags = |i: usize| fds[i].revents().unwrap_or_else(PollFlags::empty);
            let peer_flags: [PollFlags; MAX_PEERS] = std::array::from_fn(|i| flags(i + 6));
            (flags(0), flags(1), flags(2), peer_flags, flags(4), flags(5))
        };
        if ready.1.contains(PollFlags::POLLIN) {
            signals.drain()?;
            #[cfg(feature = "host-login")]
            if !Uid::effective().is_root() && config.login_socket.is_none() && !config.readiness {
                // Reap only on child readiness, with no idle scan or timer.
                // OwnedChild must retain the main shell's actual exit status.
                // Once status is owned, its old numeric PID can be reused and
                // must no longer exclude another adopted job from reaping.
                crate::login::reap_terminal_jobs(exit.is_none().then(|| pty.child.id()))?;
            }
        }
        #[cfg(any(feature = "host-login", target_os = "macos"))]
        if let Some(cleanup) = &mut cleanup {
            // Lifecycle descriptors never depend on input capacity or ordinary
            // link admission. Its fixed request is independent of input bytes.
            if ready.5.intersects(PollFlags::POLLHUP | PollFlags::POLLERR) {
                cleanup.disconnect();
            } else if ready.5.contains(PollFlags::POLLOUT) {
                cleanup.flush();
            }
            if ready.5.contains(PollFlags::POLLIN) {
                cleanup.read_request();
                if cleanup.requested() {
                    continue;
                }
            }
            if ready.4.contains(PollFlags::POLLIN) {
                cleanup.accept()?;
                if cleanup.requested() {
                    continue;
                }
            }
        }
        if ready.0.contains(PollFlags::POLLIN) {
            // Accept at most one per iteration: a peer flooding connect cannot
            // starve PTY progress. Authenticate before replacing the old peer.
            match listener.accept() {
                Ok((stream, _)) => {
                    if shim_peer_uid_allowed(peer_uid(&stream)?, Uid::effective().as_raw())
                        && peers.len() < MAX_PEERS
                    {
                        stream.set_nonblocking(true)?;
                        let mut next = Peer {
                            stream,
                            decoder: Decoder::default(),
                            trailing: Vec::new(),
                            deferred: None,
                            attached: false,
                            caps: 0,
                            input_reply: None,
                            writer: Some(0),
                            shared_writer: false,
                            ack_queued: 0,
                            size: (config.cols, config.rows, 0, 0),
                            cursor: None,
                            pending: Vec::new(),
                            written: 0,
                            exited_sent: false,
                            stopping: false,
                            request: None,
                            replay_awaits_size: ReplaySizeCheck::default(),
                            echo_hidden_told: false,
                            label_watch: None,
                        };
                        next.queue(&Frame::Hello {
                            version: 1,
                            caps: SEQUENCED_INPUT
                                | MULTI_WRITER
                                | APPROXIMATE_SNAPSHOT
                                | SHARED_WRITER
                                | QUERY_REPLIES
                                | CLOSE_SESSION
                                | ECHO_STATE
                                | PROGRAM_STATUS
                                | SESSION_LABEL
                                // A private probe has no durable ended record.
                                // Its ownership EOF could otherwise overtake
                                // buffered output/Exited in the host relay.
                                | if config.readiness { 0 } else { SESSION_OWNER }
                                | if cfg!(any(feature = "host-login", target_os = "macos")) && !Uid::effective().is_root() && config.login_socket.is_none() && !config.readiness { SHELL_CLEANUP } else { 0 }
                                | SHARED_WRITER,
                            session: config.session,
                            pid: std::process::id(),
                            cols: config.cols,
                            rows: config.rows,
                            created,
                            head: ring.head(),
                            start: ring.start(),
                        })?;
                        peers.push(next);
                        continue; // descriptors added after poll have no readiness yet
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        if ready.2.contains(PollFlags::POLLOUT) && !input.is_empty() {
            {
                let (first, second) = input.as_slices();
                let bytes = if first.is_empty() { second } else { first };
                match pty.master.write(bytes) {
                    Ok(n) => {
                        input.drain(..n);
                        cursors.advance(n)?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => {
                        input.clear();
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        if !drained
            && (ready.2.intersects(PollFlags::POLLIN | PollFlags::POLLHUP)
                || (exit.is_some() && can_read))
        {
            let mut bytes = [0; CHUNK];
            let limit = CHUNK.min(config.ring_capacity);
            let mut used = 0;
            // Linux PTYs commonly return ~4 KiB despite a 16 KiB destination.
            // Drain immediately-ready bytes, but never wait to fill a batch.
            // Both byte and syscall bounds preserve input/resize/socket fairness.
            for _ in 0..16 {
                match pty.master.read(&mut bytes[used..limit]) {
                    Ok(0) => {
                        drained = true;
                        break;
                    }
                    Ok(n) => {
                        used += n;
                        if used == limit {
                            break;
                        }
                    }
                    Err(e) if e.raw_os_error() == Some(nix::libc::EIO) => {
                        drained = true;
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        // Background descendants may keep the slave open after
                        // the owned shell exits. Drain ready bytes, never wait
                        // indefinitely for an unrelated descendant to close it.
                        drained = exit.is_some();
                        break;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) => return Err(e),
                }
            }
            if used > 0 {
                pty.check_resize_after_output();
                scan_program_status(&mut pty, &bytes[..used], exit.is_none());
                terminal.process(&bytes[..used]);
                ring.append(&bytes[..used])?;
                // A prompt usually turns echo off just before printing itself.
                echo_hidden = None;
            }
            if drained && exit.is_some() {
                pty.program_status.records.prompt_or_exit();
            }
        }

        let mut disconnects = [false; MAX_PEERS];
        for index in 0..peers.len() {
            let p = &mut peers[index];
            let flags = ready.3[index];
            let mut disconnect = flags.intersects(PollFlags::POLLERR | PollFlags::POLLNVAL);
            if p.deferred.is_some() && flags.contains(PollFlags::POLLHUP) {
                disconnect = true;
            }
            if p.deferred.is_none() && flags.intersects(PollFlags::POLLIN | PollFlags::POLLHUP) {
                let mut bytes = [0; CHUNK];
                match p.stream.read(&mut bytes) {
                    Ok(0) => disconnect = true,
                    Ok(n) => {
                        let reserved = oldest.is_some();
                        match consume_peer(
                            &bytes[..n],
                            p,
                            &mut pty,
                            &mut terminal,
                            &ring,
                            &mut config,
                            &mut input,
                            &mut cursors,
                            exit.is_some() && drained,
                            reserved,
                            &mut next_deferred,
                        ) {
                            Ok((false, used)) => p.trailing.extend_from_slice(&bytes[used..n]),
                            Ok((true, _)) | Err(_) => disconnect = true,
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(_) => disconnect = true,
                }
            }
            if flags.contains(PollFlags::POLLOUT) && !disconnect {
                if p.input_reply.is_some() {
                    let state = cursors.get(p.writer)?;
                    p.queue_input_reply(state.written, state.accepted)?;
                }
                if p.flush().is_err() {
                    disconnect = true;
                }
            }
            disconnects[index] = disconnect;
            if disconnect {
                // Keep readiness indices stable until removal, but settle this
                // departure before a later peer can report its size (D74).
                p.attached = false;
                release_size_of_departed_typist(&peers, &mut cursors);
            }
        }
        // A peer serviced above may have just typed into the PTY. Even when
        // its immediate write filled the kernel queue, its remaining input
        // must drain before a best-effort capability response.
        if ready.2.contains(PollFlags::POLLOUT)
            && input.is_empty()
            && can_write_capability(&pty, &peers, exit)
        {
            flush_program_status_reply(&mut pty)?;
        }
        // Coexisting ordinary/shared sockets use the same durable input cursor.
        // Replacement stays within a mode, including legacy writer zero. Decide
        // before removal so rejected successors and shifting indices cannot evict
        // a live peer; no admission failure mutates retained writer ownership.
        for index in 0..peers.len() {
            let p = &peers[index];
            let duplicate = p.attached
                && p.writer.is_some_and(|id| {
                    peers[index + 1..].iter().enumerate().any(|(offset, next)| {
                        !disconnects[index + 1 + offset]
                            && next.attached
                            && next.writer == Some(id)
                            && next.shared_writer == p.shared_writer
                    })
                });
            disconnects[index] |= duplicate;
        }
        if disconnects.contains(&true) {
            for index in (0..peers.len()).rev() {
                if disconnects[index] {
                    peers.remove(index);
                }
            }
            release_size_of_departed_typist(&peers, &mut cursors);
        }
    }
}

/// Publish the exit record and release the person's attribution for a terminal that ended.
///
/// The record comes first: attribution may be released only after the sealed proof exists.
#[cfg(any(feature = "host-login", target_os = "macos"))]
fn seal_exit(
    path: &SocketPath,
    config: &Config,
    cleanup: Option<&crate::cleanup::Cleanup>,
    status: i32,
    head: u64,
) -> io::Result<()> {
    crate::ended::record(&path.0, status, head)?;
    if let Some(cleanup) = cleanup {
        // An explicit state path can keep sockets in a separate Mac cache.
        let state = config
            .state
            .as_deref()
            .or_else(|| path.0.parent().and_then(Path::parent))
            .ok_or(io::ErrorKind::InvalidInput)?;
        cleanup.retire_attribution(state)?;
    }
    Ok(())
}

/// A person-attributed start failed after launch proof was withdrawn and before any child ran.
///
/// Without a record the shim's exit would leave attribution that nothing can ever prove
/// stopped, and revocation would wait for ever. Seal an exit (status 1, no output) so the
/// infraternal agent's stop check, or this shim's own release, finishes it. Sealing is best
/// effort: when it fails the original error is returned and attribution stays (fail closed).
#[cfg(any(feature = "host-login", target_os = "macos"))]
#[cold]
fn seal_failed_start(
    path: &SocketPath,
    config: &Config,
    cleanup: Option<&crate::cleanup::Cleanup>,
    error: io::Error,
) -> io::Error {
    if cleanup.is_some() {
        let _ = seal_exit(path, config, cleanup, 1, 0);
    }
    error
}

#[cfg(any(feature = "host-login", target_os = "macos"))]
#[cold]
fn terminal_cleanup(path: &Path, config: &Config) -> io::Result<crate::cleanup::Cleanup> {
    let mut proof = Vec::new();
    Frame::Hello {
        version: 1,
        caps: SHELL_CLEANUP,
        session: config.session,
        pid: std::process::id(),
        cols: config.cols,
        rows: config.rows,
        created: 0,
        head: 0,
        start: 0,
    }
    .encode_into(&mut proof)?;
    // encode_into resets reusable storage; these are two consecutive frames.
    proof.extend_from_slice(&Frame::ShellStopped.encode()?);
    crate::cleanup::Cleanup::bind(path, Uid::effective().as_raw(), proof)
}
/// Stop the owned child for a peer that negotiated the cleanup capability.
/// Keep this on the cold path so ordinary terminal input stays small.
#[cold]
#[inline(never)]
fn stop_shell(
    frame: &FrameRef<'_>,
    p: &mut Peer,
    pty: &mut Pty,
    config: &Config,
    exited: bool,
) -> io::Result<bool> {
    if !matches!(frame, FrameRef::Owned(Frame::StopShell))
        || !cfg!(any(feature = "host-login", target_os = "macos"))
        || Uid::effective().is_root()
        || config.login_socket.is_some()
        || config.readiness
    {
        return Err(invalid_input());
    }
    // Kill the owned shell, even when a foreground job has a different group.
    // Only its reaped exit and retired descendants produce ShellStopped.
    if !exited && pty.child.try_wait()?.is_none() {
        pty.child.kill()?;
    }
    p.stopping = true;
    Ok(false)
}

/// Observe live PTY output and coalesce capability queries to one fixed reply.
fn scan_program_status(pty: &mut Pty, bytes: &[u8], live: bool) {
    let mut queried = false;
    pty.program_status.process(bytes, || queried = true);
    if queried && live {
        pty.capability_reply = nix::unistd::tcgetpgrp(&pty.master)
            .ok()
            .filter(|group| group.as_raw() > 0);
    }
}

/// A reply owns no typing credit. Deferred user input still gets first choice.
fn can_write_capability(pty: &Pty, peers: &[Peer], exit: Option<i32>) -> bool {
    exit.is_none()
        && pty.capability_reply.is_some()
        && !peers
            .iter()
            .any(|p| p.deferred.is_some() || !p.trailing.is_empty())
}

/// Call only after human input has had its turn. Recheck the group and the
/// input mode at each attempt, including a retry after EAGAIN. A successful
/// short write consumes the reply: a later foreground job or keystroke must
/// never see its tail. Both checks run only while a reply is pending, so
/// ordinary typing and output never pay for them.
fn flush_program_status_reply(pty: &mut Pty) -> io::Result<()> {
    settle_capability_reply(
        &mut pty.capability_reply,
        || nix::unistd::tcgetpgrp(&pty.master).ok(),
        || reads_raw_input(&pty.master),
        |bytes| (&pty.master).write(bytes),
    )
}

/// Keep only a blocked attempt for the same foreground process group that
/// still reads raw input. Any other reply is dropped, never held for later: a
/// program that asks before it enters raw mode gets no answer.
fn settle_capability_reply(
    reply: &mut Option<nix::unistd::Pid>,
    foreground: impl FnOnce() -> Option<nix::unistd::Pid>,
    raw: impl FnOnce() -> bool,
    write: impl FnOnce(&[u8]) -> io::Result<usize>,
) -> io::Result<()> {
    let Some(group) = reply.take() else {
        return Ok(());
    };
    if foreground() != Some(group) || !raw() {
        return Ok(());
    }
    match write(crate::program_status::QUERY_REPLY) {
        Ok(_) => Ok(()),
        Err(error)
            if error.kind() == io::ErrorKind::WouldBlock
                || error.kind() == io::ErrorKind::Interrupted =>
        {
            *reply = Some(group);
            Ok(())
        }
        Err(error) if error.raw_os_error() == Some(nix::libc::EIO) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Stop exactly at an unaccepted input frame; trailing wire belongs to this peer.
fn consume_peer(
    bytes: &[u8],
    p: &mut Peer,
    pty: &mut Pty,
    terminal: &mut impl SessionTerminal,
    ring: &Ring,
    config: &mut Config,
    input: &mut VecDeque<u8>,
    cursors: &mut Inputs,
    exited: bool,
    mut reserved: bool,
    next_deferred: &mut u64,
) -> io::Result<(bool, usize)> {
    let mut decoder = std::mem::take(&mut p.decoder);
    let mut acknowledged_exit = false;
    let mut paused = false;
    let result = decoder.feed_until(bytes, |frame| {
        if acknowledged_exit {
            return Ok(true);
        }
        match handle(
            frame, p, pty, terminal, ring, config, input, cursors, exited, reserved,
        ) {
            Ok(acknowledged) => {
                if p.deferred.take().is_some() {
                    // The completed request releases its ticket. Fresh input in
                    // the same read must yield to already waiting peers; give it
                    // a new ticket on the next pause. Duplicates/control are free.
                    reserved = true;
                }
                acknowledged_exit = acknowledged;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                paused = true;
                Ok(false)
            }
            Err(error) => Err(error),
        }
    });
    p.decoder = decoder;
    let used = result?;
    if paused {
        if p.deferred.is_none() {
            p.deferred = Some(*next_deferred);
            *next_deferred = next_deferred.checked_add(1).ok_or_else(invalid_input)?;
        }
        debug_assert!(bytes.len() - used <= CHUNK);
    } else {
        p.deferred = None;
    }
    Ok((acknowledged_exit, used))
}

/// Applies one frame from peer `p` to the session: input, resizes, replay
/// and Snapshot requests, writer selection, signals and exit. Returns true
/// once the peer has acknowledged the exit and may be dropped. A raw replay
/// is only served at the size it was written for; a viewer that reports
/// another size right after attaching gets a Snapshot instead (#521).
fn handle<'a>(
    frame: impl Into<FrameRef<'a>>,
    p: &mut Peer,
    pty: &mut Pty,
    terminal: &mut impl SessionTerminal,
    ring: &Ring,
    config: &mut Config,
    input: &mut VecDeque<u8>,
    cursors: &mut Inputs,
    exited: bool,
    reserved: bool,
) -> io::Result<bool> {
    let invalid = invalid_request;
    let frame = frame.into();
    if let FrameRef::Owned(Frame::Attach(caps)) = frame {
        p.attach(caps)?;
        return Ok(false);
    }
    if p.attached && p.caps == SHELL_CLEANUP {
        return stop_shell(&frame, p, pty, config, exited);
    }
    if p.attached && p.caps == SESSION_LABEL {
        if matches!(frame, FrameRef::Owned(Frame::SessionLabelRequest)) && p.pending.is_empty() {
            let label = if exited {
                None
            } else {
                pty.session_label
                    .report(&pty.master, config.command.is_empty())
                    .cloned()
            };
            p.label_watch = Some(Box::new(LabelWatch {
                head: ring.head(),
                label: label.clone(),
                exited,
            }));
            p.queue(&Frame::SessionLabel(label))?;
            return Ok(false);
        }
        return Err(invalid());
    }
    if p.attached && p.caps == PROGRAM_STATUS {
        if matches!(frame, FrameRef::Owned(Frame::ProgramStatusRequest)) && p.pending.is_empty() {
            p.queue(&Frame::ProgramStatus(pty.program_status.records.snapshot()))?;
            return Ok(false);
        }
        return Err(invalid());
    }
    if p.attached && p.caps == SESSION_OWNER {
        // A fixed zero State reply is a handshake barrier, never writer state.
        // It proves ownership was installed before the data link may detach.
        if matches!(frame, FrameRef::Owned(Frame::InputStateRequest)) && p.pending.is_empty() {
            p.queue(&Frame::InputState(0, 0))?;
            return Ok(false);
        }
        return Err(invalid());
    }
    if !p.attached
        || (p.writer.is_none()
            && !matches!(
                &frame,
                FrameRef::Owned(Frame::SelectWriter(_) | Frame::SelectSharedWriter(_))
            ))
    {
        return Err(invalid());
    }
    if let Some((offset, bytes)) = frame.input() {
        if exited || (offset.is_some() != (p.caps & SEQUENCED_INPUT != 0)) {
            return Err(invalid());
        }
        let writer = p.writer.ok_or_else(invalid)?;
        let accepted = cursors.get(p.writer)?.accepted;
        #[cfg(not(feature = "process-per-user"))]
        let available = MAX_FRAME - input.len();
        #[cfg(feature = "process-per-user")]
        let available = cursors.available(writer, input.len());
        if p.input_waits(
            offset.unwrap_or(accepted),
            bytes.len(),
            accepted,
            available,
            reserved,
        )? {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        cursors.accept(writer, offset.unwrap_or(accepted), bytes, input)?;
        // Typing means this peer is past its attach (browsers report their
        // size before any input), so a later Resize is a live one (#521).
        p.replay_awaits_size = ReplaySizeCheck::None;
        trace_host!(
            InputQueued,
            config.session,
            p.stream.as_raw_fd(),
            accepted,
            usize::try_from(cursors.get(p.writer)?.accepted - accepted)
                .map_err(io::Error::other)?,
            writer as usize
        );
        if cursors.get(p.writer)?.accepted > accepted {
            // Only newly accepted input changes the active size [74]. Replayed
            // duplicate bytes cannot steal the last typist's terminal geometry.
            if cursors.active_writer != Some(writer) {
                p.size = cursors.get(p.writer)?.requested_size;
                let applied = p.resize(pty, terminal, ring, config, cursors)?;
                p.size = cursors.finish_resize(p.writer, applied)?;
                if applied {
                    cursors.active_writer = Some(writer);
                    cursors.viewer_sized = true;
                }
            }
        }
        if offset.is_some() && p.input_reply.is_none() {
            p.input_reply = Some(InputReply::Ack);
        }
        // The only input copy is into the surviving bounded queue. Try the PTY
        // immediately so batching output never adds a keystroke round trip.
        let (first, _) = input.as_slices();
        if !first.is_empty() {
            trace_host!(
                PtyWriteStart,
                config.session,
                pty.master.as_raw_fd(),
                0,
                first.len()
            );
            match pty.master.write(first) {
                Ok(n) => {
                    input.drain(..n);
                    cursors.advance(n)?;
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e),
            }
        }
        return Ok(false);
    }
    // Output/Snapshot are invalid peer requests. Refuse without allocating.
    let FrameRef::Owned(frame) = frame else {
        return Err(invalid());
    };
    match frame {
        Frame::QueryReply(bytes) if p.caps & QUERY_REPLIES != 0 && !exited => {
            // Replies expire on reserved or full capacity without disconnecting
            // the peer; admission refusal leaves typing cursors intact [307].
            let _ = cursors.reply(reserved, &bytes, input);
        }
        Frame::SelectWriter(id) if p.caps & MULTI_WRITER != 0 && p.writer.is_none() && id != 0 => {
            cursors.select(id, p.size)?;
            p.writer = Some(id);
        }
        Frame::SelectSharedWriter(id)
            if p.caps & SHARED_WRITER != 0 && p.writer.is_none() && id != 0 =>
        {
            // Priming cannot invent a cursor or alter geometry, accepted input,
            // or an existing peer. Its input is deduplicated by this same writer.
            cursors.get(Some(id))?;
            p.writer = Some(id);
            p.shared_writer = true;
        }
        Frame::InputStateRequest if p.caps & SEQUENCED_INPUT != 0 && p.writer.is_some() => {
            p.input_reply = Some(InputReply::State);
        }
        Frame::Resize {
            cols,
            rows,
            px_w,
            px_h,
        } => {
            if cols == 0 || rows == 0 || usize::from(cols) * usize::from(rows) > 200_000 {
                return Err(invalid());
            }
            p.size = (cols, rows, px_w, px_h);
            cursors.request_resize(p.writer, p.size)?;
            // This viewer has just attached and is reporting its size. Its raw
            // replay was written at the session's size, so if the viewer has
            // another one, whatever part of it has already gone out lands on
            // the wrong rows; a live viewer's own resize instead reflows its
            // screen locally and needs no repaint (#521).
            let session_size = (config.cols, config.rows);
            let size_check = std::mem::take(&mut p.replay_awaits_size);
            let replay_wrong_size = !matches!(size_check, ReplaySizeCheck::None)
                && cursors.viewer_sized
                && (cols, rows) != session_size;
            if cursors.active_writer.is_none() || cursors.active_writer == p.writer {
                let applied = p.resize(pty, terminal, ring, config, cursors)?;
                p.size = cursors.finish_resize(p.writer, applied)?;
                if applied {
                    cursors.active_writer = p.writer;
                    cursors.viewer_sized = true;
                }
            }
            // If the size applied, the engine has reflowed to this viewer and
            // its repaint fits exactly. If it is only staged (the writer that
            // owns the geometry is still attached, D74; a departed one gave it
            // up in `release_size_of_departed_typist`), the repaint keeps the session's
            // size with absolute positions: that fits a viewer at least as
            // large, but piles up in the last column of a smaller one. D74
            // leaves smaller viewers to scaling, which the client does not do
            // yet, so they keep the raw replay as before.
            let applied_here = (config.cols, config.rows) == (cols, rows);
            let fits = cols >= session_size.0 && rows >= session_size.1;
            if replay_wrong_size && applied_here {
                p.request = Some(Request::Snapshot);
            } else if replay_wrong_size && fits {
                p.request = Some(Request::Repaint);
            } else if (cols, rows) == session_size
                && let ReplaySizeCheck::ResizeCrossing(from) = size_check
                && !matches!(p.request, Some(Request::Snapshot))
            {
                // Some raw frames may already be queued. A refusal continues
                // at the next unsent byte.
                let next = p.cursor.unwrap_or(from);
                if next >= ring.start() {
                    p.request = Some(Request::SnapshotFirst(next));
                }
            }
        }
        Frame::ReadFrom(seq) if seq <= ring.head() => {
            // A new peer or a later request can replace the resize's queued
            // repaint. Lost native state must still be announced, even when
            // raw bytes cover this viewer's cursor; byte retention alone does
            // not cover omitted output. Raw bytes are laid out for the size
            // they were written at: the viewer's Resize right after this
            // decides whether they still fit it (#521).
            //
            // A viewer far behind gets the exact screen first when the engine
            // can export it (#583, `SNAPSHOT_FIRST_BACKLOG`). A cursor the ring
            // no longer holds is served by a Snapshot through `Read` already.
            let raw = !terminal.requires_approximation();
            let retained = seq >= ring.start();
            let large_backlog = retained && ring.head() - seq > SNAPSHOT_FIRST_BACKLOG;
            // Viewer relays select a writer. Legacy readers (such as terminal
            // capture) still consume their retained byte range as before.
            let crosses_resize = retained
                && p.caps & MULTI_WRITER != 0
                && p.cursor.is_none()
                && seq < cursors.last_resize_at;
            p.request = Some(if !raw {
                Request::Snapshot
            } else if large_backlog {
                Request::SnapshotFirst(seq)
            } else {
                Request::Read(seq)
            });
            p.replay_awaits_size = if !raw || seq == ring.head() {
                ReplaySizeCheck::None
            } else if crosses_resize && !large_backlog {
                ReplaySizeCheck::ResizeCrossing(seq)
            } else {
                ReplaySizeCheck::Ordinary
            };
        }
        Frame::SnapshotRequest => p.request = Some(Request::Snapshot),
        Frame::Signal(signal) => pty.signal_unless_exited(signal, exited)?,
        Frame::CloseSession if p.caps & CLOSE_SESSION != 0 => pty.close_session(exited)?,
        Frame::ExitAck if exited && p.exited_sent && p.pending.is_empty() => return Ok(true),
        Frame::Error(..) => {}
        _ => return Err(invalid()),
    }
    Ok(false)
}

#[cfg(test)]
#[path = "../tests/unit/session_budgets.rs"]
mod measurements;

/// Survives peer replacement; accepted bytes are retained until a successful write.
#[derive(Default)]
struct InputCursors {
    written: u64,
    accepted: u64,
    // Inactive Resize is staged for the next typist. Keep the last successful
    // size separately so allocation refusal cannot overwrite durable geometry.
    requested_size: (u16, u16, u16, u16),
    accepted_size: (u16, u16, u16, u16),
}
impl InputCursors {
    fn accept(&mut self, seq: u64, bytes: &[u8], queue: &mut VecDeque<u8>) -> io::Result<()> {
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid input range or full queue",
            )
        };
        let end = seq.checked_add(bytes.len() as u64).ok_or_else(invalid)?;
        if seq > self.accepted {
            return Err(invalid());
        }
        if end <= self.accepted {
            return Ok(());
        }
        let skip = usize::try_from(self.accepted - seq).map_err(|_| invalid())?;
        let suffix = &bytes[skip..];
        // Full policy is refusal before mutation, never silent input loss.
        if queue.len() + suffix.len() > MAX_FRAME {
            return Err(invalid());
        }
        queue.extend(suffix);
        self.accepted = end;
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/unit/sequenced_input.rs"]
mod sequenced_checks;

/// Whether the terminal reads a hidden line: canonical (line) mode with echo
/// off, the termios state every password prompt (getpass, `read -s`, sudo,
/// ssh's own passphrase prompt) sets regardless of the prompt's language. A
/// shell's line editor turns both flags off, and a running program usually
/// has both on, so neither is mistaken for a secret (#569, D130).
///
/// This is one `tcgetattr` ioctl with no allocation. A failure (the PTY hung
/// up) reads as "not hidden": the report only stops predictions, it is never a
/// security boundary, and the client keeps its own prompt-text check.
fn echo_is_hidden(master: &impl AsFd) -> bool {
    use nix::sys::termios::{LocalFlags, tcgetattr};
    tcgetattr(master).is_ok_and(|modes| {
        modes.local_flags & (LocalFlags::ICANON | LocalFlags::ECHO) == LocalFlags::ICANON
    })
}

/// Whether the terminal hands each input byte to its program unchanged and
/// unseen: line editing (canonical mode) and echo are both off. Programs that
/// query the terminal set this state first; every other reader gets lines.
///
/// An automatic reply must not enter a canonical line. It would become part
/// of the text the user is typing, and unread replies fill the kernel's fixed
/// line buffer, after which the kernel accepts keystrokes and discards them
/// (4,095 bytes on Linux, about 1 KiB on macOS). With echo on, the reply would
/// be printed as text.
///
/// One `tcgetattr` ioctl, no allocation. Failure reads as false: a missing
/// reply is harmless, a lost keystroke is not. A program can change the mode
/// between this check and the write; the kernel offers no atomic form.
fn reads_raw_input(master: &impl AsFd) -> bool {
    use nix::sys::termios::{LocalFlags, tcgetattr};
    tcgetattr(master).is_ok_and(|modes| {
        !modes
            .local_flags
            .intersects(LocalFlags::ICANON | LocalFlags::ECHO)
    })
}

/// An opaque error kind keeps invalid writer data out of diagnostics without allocation.
fn invalid_input() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn invalid_request() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid shim request ordering or payload",
    )
}
#[cfg(test)]
#[path = "../tests/unit/session_resize.rs"]
mod resize_checks;
/// A reopened viewer sees the shim's screen, not bytes laid out for another width (#521).
#[cfg(test)]
#[path = "../tests/unit/resume_geometry.rs"]
mod resume_geometry_checks;

#[cfg(test)]
mod readiness_marker_checks {
    //! A fixed private probe publishes its role before admission and removes it with its socket.
    use super::*;

    #[test]
    fn readiness_role_lives_only_as_long_as_its_socket() {
        let root = PathBuf::from(std::env::var_os("HOME").unwrap())
            .join(format!(".cache/codex-scratch/rl12/m{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        for readiness in [false, true] {
            let mut config = Config::new([u8::from(readiness); 16], Uid::effective().as_raw());
            config.state = Some(root.clone());
            config.readiness = readiness;
            let (listener, guard) = socket(&config).unwrap();
            let path = guard.0.clone();
            let marker = path.with_extension("readiness");
            assert_eq!(marker.exists(), readiness);
            if readiness {
                let metadata = fs::symlink_metadata(&marker).unwrap();
                assert!(metadata.is_file());
                assert_eq!(metadata.mode() & 0o7777, 0o600);
                assert_eq!(metadata.len(), 0);
                assert_eq!(metadata.uid(), Uid::effective().as_raw());
            }
            drop(listener);
            drop(guard);
            assert!(!path.exists());
            assert!(!marker.exists());
        }
        fs::remove_dir_all(root).unwrap();
    }
}

/// A person-attributed start that fails before any child runs must end in a sealed exit (#629).
#[cfg(all(test, any(feature = "host-login", target_os = "macos")))]
mod failed_start_checks {
    use super::*;

    /// Names the private state folder for the helper process that runs the shim.
    const STATE: &str = "INFRATERNAL_FAILED_START_STATE";
    /// Both identities are fixed: the person's record names the terminal it attributes.
    const SESSION: [u8; 16] = [7; 16];
    /// An account number no host assigns, so the PTY builder fails before it starts a child.
    const NO_ACCOUNT: u32 = 4_000_000_000;

    /// The shim seals an exit and releases the person's record, so revocation can finish.
    ///
    /// The shim sets process-wide state (umask, signal mask, subreaper), so the test runs it in
    /// a second process: the test binary starts itself with the state folder in its environment.
    #[test]
    fn a_failed_start_seals_an_exit_and_releases_the_person() {
        if let Some(state) = std::env::var_os(STATE) {
            helper(&PathBuf::from(state));
            return;
        }
        let directory = infraternal_test_support::SocketTempDir::new("failed").unwrap();
        let state = directory.path().join("state");
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let locks = state.join("infraternal-login-locks");
        fs::create_dir(&locks).unwrap();
        fs::set_permissions(&locks, fs::Permissions::from_mode(0o700)).unwrap();
        let record = locks.join(format!(
            "{}-{}.terminal",
            "1".repeat(32),
            SESSION.map(|byte| format!("{byte:02x}")).concat()
        ));
        fs::write(&record, []).unwrap();
        fs::set_permissions(&record, fs::Permissions::from_mode(0o600)).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "session::failed_start_checks::a_failed_start_seals_an_exit_and_releases_the_person",
                "--test-threads=1",
                "--nocapture",
            ])
            .env(STATE, &state)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!record.exists(), "the person's record must be released");
    }

    /// Run the shim for a terminal whose account does not exist, and check what it leaves.
    fn helper(state: &Path) {
        let mut config = Config::new(SESSION, NO_ACCOUNT);
        config.state = Some(state.to_owned());
        // On macOS the launch carries its real pre-PTY marker, so the shim withdraws it
        // (`begin_pty`) before the build that fails, as in a person-attributed launch.
        #[cfg(target_os = "macos")]
        let marker = {
            let marker = crate::launch_proof::path(state, SESSION);
            let file = crate::launch_proof::create(&marker).unwrap();
            let descriptor = nix::fcntl::fcntl(&file, nix::fcntl::FcntlArg::F_DUPFD(50)).unwrap();
            config.launch_proof = Some(std::sync::Arc::new(
                crate::launch_proof::LaunchProof::inherit(state, SESSION, descriptor).unwrap(),
            ));
            // The marker is open in this process through `file`: keep it until the run ends.
            (marker, file)
        };
        let error = run(config).expect_err("an unknown account cannot start a terminal");
        assert!(error.to_string().contains("no login account"), "{error}");
        let sessions = crate::runtime_dir::create_session_dir(state).unwrap().0;
        let socket = sessions.join(format!(
            "{}.sock",
            SESSION.map(|byte| format!("{byte:02x}")).concat()
        ));
        assert_eq!(crate::ended::read(&socket).unwrap(), Some((1, 0)));
        #[cfg(target_os = "macos")]
        assert!(!marker.0.exists(), "the pre-PTY marker was withdrawn");
    }
}
