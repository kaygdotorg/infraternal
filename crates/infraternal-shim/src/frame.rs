//! Frozen v1 local framing; lengths are validated before allocation [12][40].
#![forbid(unsafe_code)]
use crate::program_status::{MAX_RECORDS, Record};
use std::io;

/// Maximum type plus payload length, excluding the four-byte prefix.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Capability bit 0 selects shim-owned input deduplication and PTY-write cursors.
pub const SEQUENCED_INPUT: u64 = 1;

/// Capability bit 1 selects independent writer cursors and concurrent viewers.
/// It requires `SEQUENCED_INPUT`; a selected writer identity survives peer loss.
pub const MULTI_WRITER: u64 = 2;
/// Capability bit 2 selects additive bounded Snapshots with an approximation flag.
pub const APPROXIMATE_SNAPSHOT: u64 = 4;
/// Capability bit 3 selects an ownership-only link. It neither selects a writer
/// nor reads output; closing it releases the window independently of data credit.
pub const SESSION_OWNER: u64 = 8;
/// Capability bit 7 selects a cleanup-only link whose reply proves shell reaping.
pub const SHELL_CLEANUP: u64 = 128;
/// Capability bit 4 permits a shared peer and bounded sequenced-input deferral.
/// It requires [`SEQUENCED_INPUT`] and [`MULTI_WRITER`]. Deferral applies
/// independently of peer selection mode; ordinary writer selection and
/// replacement remain unchanged.
pub const SHARED_WRITER: u64 = 16;
/// Capability bit 5 permits bounded renderer replies without typing cursors or geometry changes [307].
pub const QUERY_REPLIES: u64 = 32;
/// Capability bit 6 permits an explicit saved-shell shutdown request [314].
pub const CLOSE_SESSION: u64 = 64;
/// Capability bit 8 asks the shim to report when the terminal stops echoing
/// typed keys (a password prompt) and when it echoes again, as [`Frame::EchoState`]
/// (#569, D130). The shim sends the report only on a streaming link (after its
/// first `ReadFrom` or `SnapshotRequest`), so handshake replies never interleave
/// with it, and only on a change.
pub const ECHO_STATE: u64 = 256;
/// Capability bit 9 selects a read-only connection for retained OSC 7501 metadata.
pub const PROGRAM_STATUS: u64 = 1 << 9;
/// Capability bit 10 selects a read-only connection for D236 labels.
pub const SESSION_LABEL: u64 = 1 << 10;
/// Maximum UTF-8 bytes in one short label.
pub(crate) const MAX_LABEL_BYTES: usize = 240;
/// Covers 64 maximally escaped records. Bound input before decoding JSON.
const STATUS_BYTES: usize = 320 * 1024;
/// The one defined [`Frame::EchoState`] flag: the terminal is in line mode with
/// echo off (termios `ICANON` set and `ECHO` clear), which is how password
/// prompts read a secret in every language. Every other bit is refused.
pub const ECHO_HIDDEN: u8 = 1;

/// Short, untrusted metadata read from the live foreground process (D236).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionLabel {
    /// Executable basename of a foreground job, when the OS can supply it.
    pub program: Option<String>,
    /// Current directory basename, with `~` for the account's home directory.
    pub folder: String,
}

impl SessionLabel {
    /// Heap retained by the two short labels.
    #[cfg(all(feature = "process-per-user", target_os = "linux"))]
    pub(crate) fn allocated_bytes(&self) -> usize {
        self.folder.capacity() + self.program.as_ref().map_or(0, String::capacity)
    }

    /// Prefer the person's chosen name, then the foreground program, then the folder.
    #[must_use]
    pub fn name<'a>(&'a self, chosen: Option<&'a str>) -> &'a str {
        chosen.or(self.program.as_deref()).unwrap_or(&self.folder)
    }
}

/// Refuse empty or oversized labels and controls at the wire boundary.
fn valid_label(label: &str) -> bool {
    !label.is_empty() && label.len() <= MAX_LABEL_BYTES && !label.chars().any(char::is_control)
}

/// Frozen v1 messages. Byte vectors are owned only after length validation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Hello {
        version: u16,
        caps: u64,
        session: [u8; 16],
        pid: u32,
        cols: u16,
        rows: u16,
        created: u64,
        head: u64,
        start: u64,
    },
    Attach(u64),
    Input(Vec<u8>),
    /// Additive 0x1E; server-arbitrated reply bytes, at most 1024 bytes.
    QueryReply(Vec<u8>),
    Output(u64, Vec<u8>),
    Resize {
        cols: u16,
        rows: u16,
        px_w: u16,
        px_h: u16,
    },
    ReadFrom(u64),
    SnapshotRequest,
    Snapshot(u64, Vec<u8>),
    /// Additive 0x1C, legal only after selecting `APPROXIMATE_SNAPSHOT`.
    SnapshotWithFlags(u64, u8, Vec<u8>),
    Signal(u8),
    /// Additive 0x1F; requires negotiated `CLOSE_SESSION`, with no payload.
    CloseSession,
    SequencedInput(u64, Vec<u8>),
    InputAck(u64),
    InputStateRequest,
    InputState(u64, u64),
    SelectWriter(u32),
    /// Additive 0x1D; shares an existing nonzero writer without evicting its ordinary peer.
    SelectSharedWriter(u32),
    Exited(i32, u64),
    ExitAck,
    /// Additive cleanup request, legal only on a `SHELL_CLEANUP` link.
    StopShell,
    /// Sent only after the shim has reaped its owned shell.
    ShellStopped,
    /// Additive 0x24, legal only after selecting [`ECHO_STATE`]: the terminal's
    /// echo mode changed. The payload is the output head when the mode was read
    /// (u64, so relays can drop a stale duplicate) and one flag byte; only
    /// [`ECHO_HIDDEN`] is defined. It is not replayed: a new link starts as
    /// "echo on" and hears the current state once it streams.
    EchoState(u64, u8),
    /// Request the current program records on a status-only link (0x25).
    ProgramStatusRequest,
    /// Retained program records as a bounded JSON array (0x26).
    ProgramStatus(Vec<Record>),
    /// Request an OS-derived report on a label-only link (0x27).
    SessionLabelRequest,
    /// The sampled label, absent when the foreground process is unavailable (0x28).
    SessionLabel(Option<SessionLabel>),
    Error(u16, String),
}
/// Borrowed payload decoding for frame-scoped consumers; scalar layouts reuse
/// the frozen owned codec. No payload allocation precedes frame validation.
#[derive(Debug, PartialEq, Eq)]
pub enum FrameRef<'a> {
    Input(&'a [u8]),
    Output(u64, &'a [u8]),
    Snapshot(u64, &'a [u8]),
    SequencedInput(u64, &'a [u8]),
    Owned(Frame),
}
impl<'a> FrameRef<'a> {
    /// Decode without copying hot-path payloads.
    /// # Errors
    /// Rejects exactly the same malformed layouts as `Frame::decode`.
    pub fn decode(body: &'a [u8]) -> io::Result<Self> {
        if body.len() > MAX_FRAME {
            return Err(invalid());
        }
        let (&kind, bytes) = body.split_first().ok_or_else(invalid)?;
        if kind == 0x10 {
            return Ok(Self::Input(bytes));
        }
        if matches!(kind, 0x11 | 0x15 | 0x17) {
            let mut payload = Payload(bytes);
            let seq = payload.u64()?;
            return Ok(match kind {
                0x11 => Self::Output(seq, payload.0),
                0x15 => Self::Snapshot(seq, payload.0),
                _ => Self::SequencedInput(seq, payload.0),
            });
        }
        Frame::decode(body).map(Self::Owned)
    }
    /// Cross an ownership boundary explicitly; immediate consumers stay borrowed.
    #[must_use]
    pub fn into_owned(self) -> Frame {
        match self {
            Self::Input(bytes) => Frame::Input(bytes.to_vec()),
            Self::Output(seq, bytes) => Frame::Output(seq, bytes.to_vec()),
            Self::Snapshot(seq, bytes) => Frame::Snapshot(seq, bytes.to_vec()),
            Self::SequencedInput(seq, bytes) => Frame::SequencedInput(seq, bytes.to_vec()),
            Self::Owned(frame) => frame,
        }
    }
    /// Input slices, including owned compatibility requests, without cloning.
    #[must_use]
    pub fn input(&self) -> Option<(Option<u64>, &[u8])> {
        match self {
            Self::Input(bytes) => Some((None, bytes)),
            Self::SequencedInput(seq, bytes) => Some((Some(*seq), bytes)),
            Self::Owned(Frame::Input(bytes)) => Some((None, bytes)),
            Self::Owned(Frame::SequencedInput(seq, bytes)) => Some((Some(*seq), bytes)),
            _ => None,
        }
    }
}
impl From<Frame> for FrameRef<'_> {
    fn from(frame: Frame) -> Self {
        Self::Owned(frame)
    }
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid shim v1 frame")
}
struct Payload<'a>(&'a [u8]);
impl Payload<'_> {
    fn take<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let (value, rest) = self.0.split_at_checked(N).ok_or_else(invalid)?;
        self.0 = rest;
        value.try_into().map_err(|_| invalid())
    }
    fn u16(&mut self) -> io::Result<u16> {
        Ok(u16::from_le_bytes(self.take()?))
    }
    fn u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take()?))
    }
    fn bytes(&mut self) -> Vec<u8> {
        let bytes = self.0.to_vec();
        self.0 = &[];
        bytes
    }
}
impl Frame {
    /// Encode one complete frame.
    /// # Errors
    /// Rejects frames larger than the frozen limit.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let mut wire = Vec::new();
        self.encode_into(&mut wire)?;
        Ok(wire)
    }
    /// Encode into reusable storage, rejecting oversized payloads before growth.
    /// # Errors
    /// Rejects frames beyond the frozen limit without changing the buffer.
    pub fn encode_into(&self, wire: &mut Vec<u8>) -> io::Result<()> {
        self.encode_mode::<false>(wire)
    }
    /// Appends a complete frame to a batch to send in wire order.
    /// # Errors
    /// Rejects oversized frames without changing the existing batch.
    pub fn append_to(&self, wire: &mut Vec<u8>) -> io::Result<()> {
        self.encode_mode::<true>(wire)
    }
    /// Encode retained output directly from a possibly wrapped ring. The
    /// complete frame size is validated before touching any preceding batch.
    /// # Errors
    /// Rejects payloads beyond the frozen frame bound without changing `wire`.
    #[cfg(feature = "process-per-user")]
    pub(crate) fn output_slices_into<const APPEND: bool>(
        seq: u64,
        first: &[u8],
        second: &[u8],
        wire: &mut Vec<u8>,
    ) -> io::Result<()> {
        let size = first
            .len()
            .checked_add(second.len())
            .and_then(|bytes| bytes.checked_add(9))
            .filter(|size| *size <= MAX_FRAME)
            .ok_or_else(invalid)?;
        let length = u32::try_from(size).map_err(|_| invalid())?;
        if !APPEND {
            wire.clear();
        }
        wire.reserve(size + 4);
        wire.extend_from_slice(&length.to_le_bytes());
        wire.push(0x11);
        wire.extend_from_slice(&seq.to_le_bytes());
        wire.extend_from_slice(first);
        wire.extend_from_slice(second);
        Ok(())
    }
    /// Encode one frame, appending to `wire` when `APPEND` and replacing it
    /// otherwise. The whole size is checked first, so a refused frame leaves
    /// `wire` unchanged.
    fn encode_mode<const APPEND: bool>(&self, wire: &mut Vec<u8>) -> io::Result<()> {
        #[cfg(feature = "process-per-user")]
        if let Self::Output(seq, bytes) = self {
            return Self::output_slices_into::<APPEND>(*seq, bytes, &[], wire);
        }
        if let Self::ProgramStatus(records) = self {
            return encode_program_status::<APPEND>(records, wire);
        }
        let size = match self {
            Self::SessionLabel(Some(label)) => {
                if !valid_label(&label.folder)
                    || label
                        .program
                        .as_deref()
                        .is_some_and(|program| !valid_label(program))
                {
                    return Err(invalid());
                }
                3 + label.folder.len() + label.program.as_ref().map_or(0, String::len)
            }
            Self::QueryReply(bytes) => {
                if bytes.is_empty() || bytes.len() > 1024 {
                    return Err(invalid());
                }
                1 + bytes.len()
            }
            Self::Input(bytes) => 1 + bytes.len(),
            Self::Output(_, bytes) | Self::Snapshot(_, bytes) | Self::SequencedInput(_, bytes) => {
                9 + bytes.len()
            }
            Self::SnapshotWithFlags(_, flags, bytes) => {
                if flags & !1 != 0 {
                    return Err(invalid());
                }
                10 + bytes.len()
            }
            Self::Error(_, message) => 3 + message.len(),
            Self::EchoState(_, flags) => {
                if flags & !ECHO_HIDDEN != 0 {
                    return Err(invalid());
                }
                10
            }
            _ => 59,
        };
        if size > MAX_FRAME {
            return Err(invalid());
        }
        if !APPEND {
            wire.clear();
        }
        let start = wire.len();
        wire.resize(start + 4, 0);
        let body = wire;
        macro_rules! put {
            ($value:expr) => {
                body.extend_from_slice(&$value.to_le_bytes())
            };
        }
        match self {
            Self::ProgramStatus(_) => (),
            Self::ProgramStatusRequest => body.push(0x25),
            Self::SessionLabelRequest => body.push(0x27),
            Self::SessionLabel(label) => {
                body.push(0x28);
                if let Some(label) = label {
                    // The bound was checked above. Folder uses the remaining bytes.
                    let program = label.program.as_deref().unwrap_or_default();
                    body.push(1);
                    body.push(u8::try_from(program.len()).map_err(|_| invalid())?);
                    body.extend_from_slice(program.as_bytes());
                    body.extend_from_slice(label.folder.as_bytes());
                } else {
                    body.push(0);
                }
            }
            Self::Hello {
                version,
                caps,
                session,
                pid,
                cols,
                rows,
                created,
                head,
                start,
            } => {
                body.push(1);
                put!(version);
                put!(caps);
                body.extend_from_slice(session);
                put!(pid);
                put!(cols);
                put!(rows);
                put!(created);
                put!(head);
                put!(start);
            }
            Self::Attach(caps) => {
                body.push(2);
                put!(caps);
            }
            Self::QueryReply(bytes) => {
                body.push(0x1e);
                body.extend_from_slice(bytes);
            }
            Self::Input(bytes) => {
                body.push(0x10);
                body.extend_from_slice(bytes);
            }
            Self::Output(seq, bytes) | Self::Snapshot(seq, bytes) => {
                body.push(if matches!(self, Self::Output(..)) {
                    0x11
                } else {
                    0x15
                });
                put!(seq);
                body.extend_from_slice(bytes);
            }
            Self::SnapshotWithFlags(seq, flags, bytes) => {
                body.push(0x1c);
                put!(seq);
                body.push(*flags);
                body.extend_from_slice(bytes);
            }
            Self::Resize {
                cols,
                rows,
                px_w,
                px_h,
            } => {
                body.push(0x12);
                put!(cols);
                put!(rows);
                put!(px_w);
                put!(px_h);
            }
            Self::ReadFrom(seq) => {
                body.push(0x13);
                put!(seq);
            }
            Self::SnapshotRequest => body.push(0x14),
            Self::CloseSession => body.push(0x1f),
            Self::Signal(signal) => {
                body.push(0x16);
                body.push(*signal);
            }
            Self::SequencedInput(seq, bytes) => {
                body.push(0x17);
                put!(seq);
                body.extend_from_slice(bytes);
            }
            Self::InputAck(seq) => {
                body.push(0x18);
                put!(seq);
            }
            Self::InputStateRequest => body.push(0x19),
            Self::InputState(written, accepted) => {
                body.push(0x1a);
                put!(written);
                put!(accepted);
            }
            Self::SelectWriter(writer) => {
                body.push(0x1b);
                put!(writer);
            }
            Self::SelectSharedWriter(writer) => {
                body.push(0x1d);
                put!(writer);
            }
            Self::Exited(status, seq) => {
                body.push(0x20);
                put!(status);
                put!(seq);
            }
            Self::ExitAck => body.push(0x21),
            Self::StopShell => body.push(0x22),
            Self::ShellStopped => body.push(0x23),
            Self::EchoState(seq, flags) => {
                body.push(0x24);
                put!(seq);
                body.push(*flags);
            }
            Self::Error(code, message) => {
                body.push(0x7f);
                put!(code);
                body.extend_from_slice(message.as_bytes());
            }
        }
        let size = u32::try_from(body.len() - start - 4).map_err(|_| invalid())?;
        body[start..start + 4].copy_from_slice(&size.to_le_bytes());
        Ok(())
    }
    /// Decode a complete type plus payload (without the length prefix).
    /// # Errors
    /// Rejects unknown types, invalid UTF-8, and noncanonical payload lengths.
    pub fn decode(body: &[u8]) -> io::Result<Self> {
        if body.len() > MAX_FRAME {
            return Err(invalid());
        }
        let (&kind, bytes) = body.split_first().ok_or_else(invalid)?;
        let mut p = Payload(bytes);
        let frame = match kind {
            1 => Self::Hello {
                version: p.u16()?,
                caps: p.u64()?,
                session: p.take()?,
                pid: u32::from_le_bytes(p.take()?),
                cols: p.u16()?,
                rows: p.u16()?,
                created: p.u64()?,
                head: p.u64()?,
                start: p.u64()?,
            },
            2 => Self::Attach(p.u64()?),
            0x10 => Self::Input(p.bytes()),
            0x1e if !p.0.is_empty() && p.0.len() <= 1024 => Self::QueryReply(p.bytes()),
            0x11 => Self::Output(p.u64()?, p.bytes()),
            0x12 => Self::Resize {
                cols: p.u16()?,
                rows: p.u16()?,
                px_w: p.u16()?,
                px_h: p.u16()?,
            },
            0x13 => Self::ReadFrom(p.u64()?),
            0x14 => Self::SnapshotRequest,
            0x15 => Self::Snapshot(p.u64()?, p.bytes()),
            0x16 => Self::Signal(p.take::<1>()?[0]),
            0x1f => Self::CloseSession,
            0x17 => Self::SequencedInput(p.u64()?, p.bytes()),
            0x18 => Self::InputAck(p.u64()?),
            0x19 => Self::InputStateRequest,
            0x1a => Self::InputState(p.u64()?, p.u64()?),
            0x1b => Self::SelectWriter(u32::from_le_bytes(p.take()?)),
            0x1d => Self::SelectSharedWriter(u32::from_le_bytes(p.take()?)),
            0x1c => {
                let seq = p.u64()?;
                let flags = p.take::<1>()?[0];
                if flags & !1 != 0 {
                    return Err(invalid());
                }
                Self::SnapshotWithFlags(seq, flags, p.bytes())
            }
            0x20 => Self::Exited(i32::from_le_bytes(p.take()?), p.u64()?),
            0x21 => Self::ExitAck,
            0x22 => Self::StopShell,
            0x23 => Self::ShellStopped,
            0x24 => {
                let seq = p.u64()?;
                let flags = p.take::<1>()?[0];
                if flags & !ECHO_HIDDEN != 0 {
                    return Err(invalid());
                }
                Self::EchoState(seq, flags)
            }
            0x25 => Self::ProgramStatusRequest,
            0x26 => return decode_program_status(p.0),
            0x27 => Self::SessionLabelRequest,
            0x28 => return decode_session_label(p.0),
            0x7f => Self::Error(
                p.u16()?,
                String::from_utf8(p.bytes()).map_err(|_| invalid())?,
            ),
            _ => return Err(invalid()),
        };
        if !p.0.is_empty() {
            return Err(invalid());
        }
        Ok(frame)
    }
}

/// Decode the presence byte and length-delimited program name before allocation.
fn decode_session_label(bytes: &[u8]) -> io::Result<Frame> {
    let (program, folder) = match bytes {
        [0] => return Ok(Frame::SessionLabel(None)),
        [1, length, label @ ..] => label
            .split_at_checked(usize::from(*length))
            .ok_or_else(invalid)?,
        _ => return Err(invalid()),
    };
    let program = std::str::from_utf8(program).map_err(|_| invalid())?;
    let folder = std::str::from_utf8(folder).map_err(|_| invalid())?;
    if !(program.is_empty() || valid_label(program)) || !valid_label(folder) {
        return Err(invalid());
    }
    Ok(Frame::SessionLabel(Some(SessionLabel {
        program: (!program.is_empty()).then(|| program.to_owned()),
        folder: folder.to_owned(),
    })))
}

/// Encode validated records without leaving a partial frame on error.
fn encode_program_status<const APPEND: bool>(
    records: &[Record],
    wire: &mut Vec<u8>,
) -> io::Result<()> {
    if !valid_program_status(records) {
        return Err(invalid());
    }
    let bytes = serde_json::to_vec(records)?;
    let length = u32::try_from(1 + bytes.len()).map_err(|_| invalid())?;
    if bytes.len() > STATUS_BYTES {
        return Err(invalid());
    }
    if !APPEND {
        wire.clear();
    }
    wire.extend_from_slice(&length.to_le_bytes());
    wire.push(0x26);
    wire.extend_from_slice(&bytes);
    Ok(())
}

/// Validate a bounded snapshot as strictly as a live report.
fn decode_program_status(bytes: &[u8]) -> io::Result<Frame> {
    if bytes.len() > STATUS_BYTES {
        return Err(invalid());
    }
    let records: Vec<Record> = serde_json::from_slice(bytes)?;
    if !valid_program_status(&records) {
        return Err(invalid());
    }
    Ok(Frame::ProgramStatus(records))
}

/// An id appears once, and every field obeys the terminal report limits.
fn valid_program_status(records: &[Record]) -> bool {
    records.len() <= MAX_RECORDS
        && records.iter().enumerate().all(|(index, record)| {
            record.valid() && !records[..index].iter().any(|other| record.id == other.id)
        })
}

/// Put a fresh input reply before wholly unstarted raw `Output` while keeping earlier replies ordered.
///
/// A partially written frame cannot be moved without corrupting the wire
/// stream. Other control frames are ordering fences, so this only crosses zero
/// or more complete `InputAck`/`InputState` frames before the first unstarted
/// `Output`. This also keeps liveness replies from waiting behind a flood.
/// # Errors
/// Returns the encoder error if the small reply frame cannot be encoded.
pub(crate) fn insert_input_reply_before_unstarted_output(
    wire: &mut Vec<u8>,
    written: usize,
    reply: &Frame,
) -> io::Result<bool> {
    if written != 0 || !matches!(reply, Frame::InputAck(_) | Frame::InputState(_, _)) {
        return Ok(false);
    }

    let mut insertion = 0;
    loop {
        if insertion == wire.len() || wire.len() - insertion < 5 {
            return Ok(false);
        }
        let body_len = u32::from_le_bytes(
            wire[insertion..insertion + 4]
                .try_into()
                .map_err(|_| invalid())?,
        ) as usize;
        let Some(frame_end) = insertion
            .checked_add(4)
            .and_then(|n| n.checked_add(body_len))
        else {
            return Ok(false);
        };
        if body_len == 0 || body_len > MAX_FRAME || frame_end > wire.len() {
            return Ok(false);
        }
        match FrameRef::decode(&wire[insertion + 4..frame_end])? {
            FrameRef::Owned(Frame::InputAck(_) | Frame::InputState(_, _)) => insertion = frame_end,
            FrameRef::Output(_, _) => break,
            _ => return Ok(false),
        }
    }

    let reply = reply.encode()?;
    let old_len = wire.len();
    wire.reserve(reply.len());
    wire.resize(old_len + reply.len(), 0);
    wire.copy_within(insertion..old_len, insertion + reply.len());
    wire[insertion..insertion + reply.len()].copy_from_slice(&reply);
    Ok(true)
}

/// Incremental stream decoder; callers must not feed more than one bounded frame at once.
#[derive(Default)]
pub struct Decoder {
    bytes: Vec<u8>,
}
impl Decoder {
    #[cfg(feature = "process-per-user")]
    pub(crate) fn allocated_bytes(&self) -> usize {
        self.bytes.capacity()
    }
    #[cfg(feature = "process-per-user")]
    pub(crate) fn growth_bound(&self, incoming: usize) -> usize {
        let needed = self.bytes.len().saturating_add(incoming);
        if needed <= self.bytes.capacity() {
            0
        } else {
            self.bytes.capacity().saturating_mul(2).max(needed).max(8) - self.bytes.capacity()
        }
    }
    /// Consume bytes and return complete frames, preserving an incomplete suffix.
    /// # Errors
    /// Rejects invalid frames and storage beyond one maximum-sized frame.
    pub fn feed(&mut self, bytes: &[u8]) -> io::Result<Vec<Frame>> {
        let mut frames = Vec::new();
        self.feed_with(bytes, |frame| {
            frames.push(frame.into_owned());
            Ok(())
        })?;
        Ok(frames)
    }

    /// Consume complete frames before reusing bounded receive storage. The
    /// callback cannot retain borrowed payloads across the next frame.
    /// # Errors
    /// Returns framing or callback errors; callers disconnect on either.
    pub fn feed_with(
        &mut self,
        bytes: &[u8],
        mut consume: impl FnMut(FrameRef<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        self.feed_until(bytes, |frame| {
            consume(frame)?;
            Ok(true)
        })?;
        Ok(())
    }

    /// Consume a prefix, retaining the complete current frame when the callback
    /// returns false. The caller retains the unused suffix and retries, including
    /// with an empty slice, before reading more bytes. No payload is copied on pause.
    /// # Errors
    /// Returns framing or callback errors without accepting a deferred frame.
    pub fn feed_until(
        &mut self,
        bytes: &[u8],
        mut consume: impl FnMut(FrameRef<'_>) -> io::Result<bool>,
    ) -> io::Result<usize> {
        // Copy contiguous runs rather than repeatedly parsing the same length
        // for every payload byte. At most one validated frame is retained.
        let mut rest = bytes;
        loop {
            let target = if self.bytes.len() < 4 {
                4
            } else {
                let length =
                    u32::from_le_bytes(self.bytes[..4].try_into().map_err(|_| invalid())?) as usize;
                if length == 0 || length > MAX_FRAME {
                    return Err(invalid());
                }
                length + 4
            };
            if self.bytes.len() == target && target > 4 {
                if !consume(FrameRef::decode(&self.bytes[4..])?)? {
                    return Ok(bytes.len() - rest.len());
                }
                self.bytes.clear();
                continue;
            }
            if rest.is_empty() {
                return Ok(bytes.len());
            }
            let count = (target - self.bytes.len()).min(rest.len());
            self.bytes.extend_from_slice(&rest[..count]);
            rest = &rest[count..];
            if self.bytes.len() >= 4 {
                let length =
                    u32::from_le_bytes(self.bytes[..4].try_into().map_err(|_| invalid())?) as usize;
                if length == 0 || length > MAX_FRAME {
                    return Err(invalid());
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/frame.rs"]
mod checks;
