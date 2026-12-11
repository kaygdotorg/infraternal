//! The native leg-A client for one selected terminal. Swift supplies WebSocket
//! I/O and applies ordered updates to the terminal view before returning credit.

use std::{
    collections::{HashSet, VecDeque},
    sync::{Arc, Mutex, MutexGuard},
};

use infraternal_protocol::{Frame, MuxStreamDecoder, encode_muxed_frame_into};
use serde::Deserialize;
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Match the web client's initial replay credit, including the snapshot allowance.
const REPLAY_CREDIT: u32 = 1024 * 1024 + 64 * 1024;
/// Maximum retained input while its writer is awaiting acknowledgement.
const MAX_PENDING_INPUT: usize = 1024 * 1024;
/// The wire limit on the payload of a single Input frame.
const MAX_INPUT_FRAME: usize = 16 * 1024;
/// Leave room in the server's eight-request FIFO for resize and other control work.
const INPUT_FLIGHT: usize = 4;
/// Renew the leg-A connection before its retained writers approach the D214 limit.
const LAST_NATIVE_STREAM: u32 = 127;
/// Bound admitted and filtered IDs together across an entire inventory walk.
const MAX_HOST_INVENTORY: usize = 4096;
/// Bound session snapshot JSON payloads on control subscription 1.
const MAX_SESSIONS_EVENT_BYTES: usize = 64 * 1024;
/// The subscription that carries the account's canvas document and its look (A1, #726).
const LOOK_SUBSCRIPTION: u32 = 2;
/// The subscription that says which of the person's hosts are online (#726).
const MESH_SUBSCRIPTION: u32 = 3;
/// Bound the number of session IDs accepted in one session snapshot.
const MAX_SESSION_IDS: usize = 512;
/// Server-enforced resize bounds, validated before emitting a Resize frame.
const MAX_RESIZE_COLS: u16 = 500;
/// Maximum terminal rows accepted by the server's Resize handler.
const MAX_RESIZE_ROWS: u16 = 300;
/// Maximum pixel dimension accepted by the server's Resize handler.
const MAX_RESIZE_PIXELS: u16 = 16_384;
/// Requests a resumable connection on the next wire frame.
const RESUME_NEXT: u64 = 1;
/// Keep host inventory replies separate from open actions.
const HOST_LIST_CALL: u32 = u32::MAX;
/// The call that reads the mesh list again after a `changed` notice (#726). Terminal
/// opens count up from 1 and never reach it.
const MESH_LIST_CALL: u32 = u32::MAX - 1;
/// Base prefix for monotonic control-stream Ping nonces that pace idle Resize bursts (J1722 P3-A).
const RESIZE_PACE_NONCE_BASE: u64 = 0x5245_535a_0000_0000;

/// Delay before the next reconnect attempt. An offline or exhausted Console waits for a path event.
#[uniffi::export]
pub fn terminal_retry_delay(attempt: u8, online: bool) -> Option<u32> {
    if !online {
        return None;
    }
    [1, 2, 4, 8].get(usize::from(attempt)).copied()
}

/// The refusal an action result carries when the server no longer opens terminals on
/// this connection (D422 as amended 2026-12-11, D491, #893). The server may put it in
/// `reason` or in `error`; either one means the same thing.
const NO_PRIVATE_PATH_REFUSAL: &str = "no_private_path";

/// Seconds to wait before asking again for a terminal that has no private path yet.
///
/// The app counts its attempts from 0 and passes the count here: the first waits are
/// 2, 4, 8 and 16 seconds, and every later one is 30 seconds, for as long as the app
/// stays in the foreground. It never gives up, because the missing path is expected to
/// appear (U8, the apps over the mesh) and the person shouldn't have to come back and
/// press anything. This is separate from [`terminal_retry_delay`], whose four quick
/// tries are for a dropped connection, not for a terminal the server refuses to carry.
/// Coming back to the foreground asks at once, without waiting for this delay.
#[uniffi::export]
pub fn no_private_path_retry_delay(attempt: u32) -> u32 {
    match attempt {
        0 => 2,
        1 => 4,
        2 => 8,
        3 => 16,
        _ => 30,
    }
}

/// An operation the client could not safely apply.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum TerminalError {
    /// The returned message violated the terminal protocol.
    #[error("invalid terminal message")]
    InvalidFrame,
    /// The action requires a live connection or a selected terminal.
    #[error("the terminal is still connecting")]
    Unavailable,
    /// This input would exceed the client's bounded retry buffer.
    #[error("the terminal input buffer is full")]
    InputLimit,
}

/// A server update in the order it must be applied to the terminal.
#[derive(uniffi::Enum)]
#[expect(
    clippy::large_enum_variant,
    reason = "the account look rides one event per change and crosses the FFI by value; uniffi records cannot hold a box"
)]
pub enum TerminalEvent {
    /// The server accepted the connection and can receive actions.
    Connected,
    /// Replace the local-server session picker with the current census.
    Sessions {
        /// Open session identifiers visible to this account.
        ids: Vec<String>,
    },
    /// Replace the available terminal hosts after all pages arrive.
    Hosts {
        /// Server-admitted hosts that can run a shell.
        hosts: Vec<TerminalHost>,
    },
    /// Successful open or selection of an existing terminal.
    Selected {
        /// Session ID to remember within this account and origin.
        id: String,
    },
    /// Feed these bytes to the terminal state.
    Output {
        /// Raw PTY output including control sequences.
        data: Vec<u8>,
    },
    /// Replace the visible screen with a repair supplied by the host.
    Snapshot {
        /// VT repaint from the host, followed by later Output events.
        data: Vec<u8>,
    },
    /// The ordered replay fence arrived. Input can now reach the shell.
    Ready,
    /// The host is reattaching the selected terminal.
    CatchingUp,
    /// A fresh writer replaced one whose last input was unconfirmed.
    InputUnconfirmed,
    /// The terminal ended. The view can still show its retained scrollback.
    Ended,
    /// This person's access to the terminal ended (a sign-out or a rule); the shell
    /// itself keeps running. Final for this attachment: the socket stays open and the
    /// view must not attach again until the person signs in.
    AccessEnded {
        /// What to tell the person: the standard words, or the written next step.
        reason: String,
    },
    /// The terminal can't reach its device over a private path yet. The server no
    /// longer carries terminals (Close 4409 on an attach, or a `no_private_path`
    /// refusal of a new terminal; D422 as amended, D491, #893), and this app has no
    /// other path until it joins the mesh. Unlike [`TerminalEvent::AccessEnded`] this
    /// is not final: the shell keeps running and nothing the person did is wrong. The
    /// app says so, keeps asking on [`no_private_path_retry_delay`]'s schedule by
    /// selecting or opening again, and never offers another path. The attachment is
    /// dropped and the control socket stays, so a reconnect does not attach again on
    /// its own.
    NoPrivatePath,
    /// The new-terminal action was refused by the server.
    OpenRefused,
    /// The socket must be reopened, possibly after checking session authority.
    Disconnected,
    /// The account's look changed, or arrived for the first time on this connection.
    Look {
        /// What the app draws from it, or `None` when the account has no look this
        /// version can read: the app then shows the D390 defaults.
        look: Option<crate::look::AccountLook>,
    },
    /// Which mesh nodes the server sees online, replacing the last list. Empty when the
    /// person can't see the mesh; a node missing from the list is unknown, not offline.
    Presence {
        /// Each listed node and whether it is online.
        hosts: Vec<crate::presence::HostPresence>,
    },
}

/// Frames to send and state changes to apply after one core operation.
#[derive(Default, uniffi::Record)]
pub struct TerminalUpdate {
    /// Apply events before sending any returned replay credit.
    pub events: Vec<TerminalEvent>,
    /// Complete binary WebSocket messages in order.
    pub messages: Vec<Vec<u8>>,
}

/// Online, executable host shown in the launch menu.
#[derive(Deserialize, uniffi::Record)]
pub struct TerminalHost {
    /// The server-assigned identity used for Open.
    pub id: String,
    /// The person's label for the host.
    pub name: String,
    /// Whether this host is currently reachable.
    pub online: bool,
    /// Device-only enrolments never run terminals.
    #[serde(default)]
    pub device: bool,
}

/// The currently advertised identity and proof for resuming one writer.
struct Resume {
    /// Public connection identity.
    id: [u8; 16],
    /// Private resume proof, held only in memory.
    token: Zeroizing<[u8; 32]>,
}

/// Remember the grid so every fresh attachment reports the latest dimensions.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Grid {
    /// Character dimensions.
    cols: u16,
    rows: u16,
    /// Pixel dimensions from the backing layer.
    width: u16,
    height: u16,
}

/// The input writer and output cursor belong to this one attachment.
struct Attachment {
    /// Remote shell identity, durable across connections.
    id: Uuid,
    /// Odd stream ID, never reused for a different session on this connection.
    stream: u32,
    /// Next expected output byte.
    output: u64,
    /// Confirmed byte cursor of this connection's writer.
    ack: u64,
    /// Last offered byte cursor, including bytes that may have reached a disconnected writer.
    sent: u64,
    /// End offsets of the in-flight frames. Small typing frames use the same budget as paste.
    flight: VecDeque<u64>,
    /// Retained unacknowledged input starting at `ack`.
    pending: Zeroizing<Vec<u8>>,
    /// Index of the first live byte in `pending`.
    head: usize,
    /// Whether the host confirmed replay and can now receive input.
    ready: bool,
    /// Last grid (cells and pixels) sent on this attachment, to suppress duplicate frames.
    reported_grid: Option<Grid>,
    /// True after one Resize was sent during the current input flight or pace-Ping window.
    resize_in_flight: bool,
    /// True when a newer grid is waiting for the next Ack or matching Pong to flush.
    resize_pending: bool,
    /// Latest control-stream Ping nonce pacing an idle Resize; stale Pongs never release the gate.
    resize_pace_nonce: Option<u64>,
}

/// One session cursor and the state needed to rebuild its stream on reconnect.
#[derive(Default)]
struct State {
    /// Handles frames split over multiple WebSocket messages.
    decoder: MuxStreamDecoder,
    /// Set by a compatible server Welcome and cleared on transport loss.
    welcomed: bool,
    /// Proof of the previous connection, for reattaching the same writer.
    resume: Option<Resume>,
    /// Current selected terminal, retained across socket loss.
    attachment: Option<Attachment>,
    /// Highest stream ID allocated to a terminal.
    stream: u32,
    /// Unique ID of the next terminal-open action.
    call: u32,
    /// At most one open can be outstanding. Never reissue it after a disconnect.
    opening: bool,
    /// A rebuilt host inventory, published only after the last page.
    hosts: Vec<TerminalHost>,
    /// Detect repeated host IDs and cursors while reading pages.
    host_ids: HashSet<Uuid>,
    /// Most recently fitted terminal grid.
    grid: Option<Grid>,
    /// Monotonic counter for idle Resize pace Pings so stale Pongs cannot release a newer gate.
    resize_pace_counter: u64,
    /// Where the `mesh.list` call that refreshes presence stands; at most one is out.
    mesh_list: MeshList,
}

/// Where the `mesh.list` call that refreshes host presence stands (#726, Neon P1).
///
/// One value instead of two flags, so "a call is owed" can only be true while one is out.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum MeshList {
    /// No call is out: a `changed` notice sends one, and a result is not ours to read.
    #[default]
    Idle,
    /// A call is out.
    Out,
    /// A call is out and a `changed` notice came meanwhile, so one more is owed.
    OutOwed,
}

/// Shared protocol state used by both Apple apps.
#[derive(Default, uniffi::Object)]
pub struct TerminalClient {
    /// Serialize each complete state transition across the binding.
    state: Mutex<State>,
}

#[uniffi::export]
#[allow(clippy::needless_pass_by_value)] // UniFFI takes owned values across the binding.
impl TerminalClient {
    /// Start with no selected terminal. A saved session can be selected before connecting.
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Greet the authenticated socket and offer to resume the previous connection.
    ///
    /// # Errors
    /// Returns an error if the connection state or greeting is unusable.
    pub fn connect(&self) -> Result<TerminalUpdate, TerminalError> {
        let mut state = self.state()?;
        state.disconnect();
        let mut output = TerminalUpdate::default();
        output.push(
            0,
            &Frame::Hello {
                version: 1,
                caps: if state.resume.is_some() {
                    RESUME_NEXT
                } else {
                    0
                },
                client_info: "infraternal-native",
            },
        )?;
        // Hello and Resume share the first binary message, as on the web client.
        if let Some(resume) = &state.resume {
            let mut message = Vec::new();
            encode_muxed_frame_into(
                0,
                &Frame::Resume {
                    connection_id: &resume.id,
                    resume_token: &resume.token,
                },
                &mut message,
            )
            .map_err(|_| TerminalError::InvalidFrame)?;
            if let Some(hello) = output.messages.first_mut() {
                hello.extend_from_slice(&message);
            }
        }
        Ok(output)
    }

    /// Stop sending input as soon as the socket is lost. Cursors survive.
    ///
    /// # Errors
    /// Returns an error if the connection state cannot be accessed.
    pub fn disconnect(&self) -> Result<(), TerminalError> {
        self.state()?.disconnect();
        Ok(())
    }

    /// Decode a server message, preserving mux order across all its frames.
    ///
    /// # Errors
    /// Returns an error if the connection state cannot be accessed.
    pub fn receive(&self, message: Vec<u8>) -> Result<TerminalUpdate, TerminalError> {
        let mut output = TerminalUpdate::default();
        let mut state = self.state()?;
        let mut decoder = std::mem::take(&mut state.decoder);
        let mut result = Ok(());
        let framing = decoder.feed(&message, |stream, frame| {
            if result.is_ok() {
                result = state.receive(stream, &frame, &mut output);
            }
        });
        if result.is_err() || framing.is_err() {
            // Deliver the accepted prefix before reconnecting from its cursor.
            state.disconnect();
            output.messages.clear();
            output.events.push(TerminalEvent::Disconnected);
        } else {
            state.decoder = decoder;
        }
        Ok(output)
    }

    /// Open a shell using the server's default host or a chosen host ID.
    ///
    /// # Errors
    /// Returns an error if the connection cannot accept an open or the host ID is invalid.
    pub fn open(&self, host: Option<String>) -> Result<TerminalUpdate, TerminalError> {
        let mut state = self.state()?;
        if !state.welcomed || state.opening {
            return Err(TerminalError::Unavailable);
        }
        let input = host.map_or_else(
            || Ok("{}".to_owned()),
            |host| uuid(&host).map(|id| serde_json::json!({"host_id":id}).to_string()),
        )?;
        state.call = state
            .call
            .checked_add(1)
            .filter(|id| *id < MESH_LIST_CALL)
            .ok_or(TerminalError::Unavailable)?;
        let mut output = TerminalUpdate::default();
        output.push(
            0,
            &Frame::Call {
                call_id: state.call,
                action_id: "ssh.session.open",
                input_json: input.as_bytes(),
            },
        )?;
        state.opening = true;
        Ok(output)
    }

    /// Select a listed or remembered terminal, then attach when a socket is available.
    ///
    /// # Errors
    /// Returns an error if the session ID or stream state is invalid.
    pub fn select(&self, session: String) -> Result<TerminalUpdate, TerminalError> {
        let mut output = TerminalUpdate::default();
        self.state()?.select(uuid(&session)?, &mut output)?;
        Ok(output)
    }

    /// Send typing or paste once the ordered replay fence makes the writer ready.
    ///
    /// # Errors
    /// Returns an error when the writer cannot accept the input.
    pub fn input(&self, bytes: Vec<u8>) -> Result<TerminalUpdate, TerminalError> {
        let bytes = Zeroizing::new(bytes);
        let mut state = self.state()?;
        let mut output = TerminalUpdate::default();
        let attachment = state
            .attachment
            .as_mut()
            .filter(|a| a.ready)
            .ok_or(TerminalError::Unavailable)?;
        let retained = attachment.pending.len() - attachment.head;
        if bytes.len() > MAX_PENDING_INPUT - retained {
            return Err(TerminalError::InputLimit);
        }
        if attachment.pending.len() + bytes.len() > MAX_PENDING_INPUT {
            attachment.pending.copy_within(attachment.head.., 0);
            attachment.pending[retained..].zeroize();
            attachment.pending.truncate(retained);
            attachment.head = 0;
        }
        attachment.pending.extend_from_slice(&bytes);
        attachment.flush_input(&mut output)?;
        Ok(output)
    }

    /// Update both the stored fit and the attached terminal, when ready.
    ///
    /// Pixel-only changes with the same `(cols, rows)` are coalesced, and cell-grid
    /// changes while input chunks are in flight wait until acknowledgements drain the
    /// flight window so resize bursts cannot overflow the server's 8-slot input FIFO.
    ///
    /// # Errors
    /// Returns [`TerminalError::InvalidFrame`] if dimensions are zero or exceed protocol
    /// bounds, or [`TerminalError::Unavailable`] if the internal lock is poisoned.
    pub fn resize(
        &self,
        cols: u16,
        rows: u16,
        width: u16,
        height: u16,
    ) -> Result<TerminalUpdate, TerminalError> {
        if cols == 0
            || cols > MAX_RESIZE_COLS
            || rows == 0
            || rows > MAX_RESIZE_ROWS
            || width > MAX_RESIZE_PIXELS
            || height > MAX_RESIZE_PIXELS
        {
            return Err(TerminalError::InvalidFrame);
        }
        let mut state = self.state()?;
        let grid = Grid {
            cols,
            rows,
            width,
            height,
        };
        state.grid = Some(grid);
        let mut output = TerminalUpdate::default();
        let state = &mut *state;
        if let Some(attachment) = state.attachment.as_mut().filter(|a| a.ready) {
            attachment.maybe_report_resize(grid, &mut state.resize_pace_counter, &mut output)?;
        }
        Ok(output)
    }
}

impl TerminalClient {
    /// Get exclusive state access for the duration of one binding call.
    fn state(&self) -> Result<MutexGuard<'_, State>, TerminalError> {
        self.state.lock().map_err(|_| TerminalError::Unavailable)
    }
}

impl TerminalUpdate {
    /// Append one encoded outbound frame.
    fn push(&mut self, stream: u32, frame: &Frame<'_>) -> Result<(), TerminalError> {
        let mut message = Vec::new();
        encode_muxed_frame_into(stream, frame, &mut message)
            .map_err(|_| TerminalError::InvalidFrame)?;
        self.messages.push(message);
        Ok(())
    }
}

impl Grid {
    /// Send the fitted geometry on its own terminal stream.
    fn report(self, stream: u32, update: &mut TerminalUpdate) -> Result<(), TerminalError> {
        update.push(
            stream,
            &Frame::Resize {
                cols: self.cols,
                rows: self.rows,
                px_w: self.width,
                px_h: self.height,
            },
        )
    }
}

impl State {
    /// Asks for the mesh list again after a `changed` notice; its result comes back as
    /// `MESH_LIST_CALL`.
    fn list_mesh(&mut self, update: &mut TerminalUpdate) -> Result<(), TerminalError> {
        update.push(
            0,
            &Frame::Call {
                call_id: MESH_LIST_CALL,
                action_id: "mesh.list",
                input_json: b"{}",
            },
        )?;
        self.mesh_list = MeshList::Out;
        Ok(())
    }

    /// Shut down liveness without forgetting output or the resumable writer.
    fn disconnect(&mut self) {
        self.decoder = MuxStreamDecoder::new();
        self.welcomed = false;
        self.opening = false;
        // The server forgets the call with the connection; the next Welcome's snapshot
        // brings the list back.
        self.mesh_list = MeshList::Idle;
        self.hosts.clear();
        self.host_ids.clear();
        if let Some(attachment) = &mut self.attachment {
            attachment.ready = false;
            attachment.reported_grid = None;
            attachment.resize_in_flight = false;
            attachment.resize_pending = false;
            attachment.resize_pace_nonce = None;
        }
    }

    /// Change selections while leaving the previous shell running on its host.
    fn select(&mut self, id: Uuid, update: &mut TerminalUpdate) -> Result<(), TerminalError> {
        let renew = self.stream >= LAST_NATIVE_STREAM;
        if let Some(previous) = &self.attachment {
            if previous.id == id {
                return Ok(());
            }
            if previous.has_pending_input() {
                update.events.push(TerminalEvent::InputUnconfirmed);
            }
            if self.welcomed && !renew {
                update.push(
                    previous.stream,
                    &Frame::Close {
                        code: 1000,
                        reason: "detached",
                    },
                )?;
            }
        }
        if renew {
            self.resume = None;
            self.stream = 0;
            self.disconnect();
            update.events.push(TerminalEvent::Disconnected);
        }
        self.stream = if self.stream == 0 {
            1
        } else {
            self.stream
                .checked_add(2)
                .ok_or(TerminalError::Unavailable)?
        };
        self.attachment = Some(Attachment {
            id,
            stream: self.stream,
            output: 0,
            ack: 0,
            sent: 0,
            flight: VecDeque::new(),
            pending: Zeroizing::new(Vec::new()),
            head: 0,
            ready: false,
            reported_grid: None,
            resize_in_flight: false,
            resize_pending: false,
            resize_pace_nonce: None,
        });
        update
            .events
            .push(TerminalEvent::Selected { id: id.to_string() });
        if self.welcomed {
            self.attach(update)?;
        }
        Ok(())
    }

    /// Send the acknowledged output and input positions followed by initial credit.
    fn attach(&self, update: &mut TerminalUpdate) -> Result<(), TerminalError> {
        if let Some(attachment) = &self.attachment {
            update.push(
                attachment.stream,
                &Frame::AttachTerm {
                    session_id: attachment.id.as_bytes(),
                    last_out_seq: attachment.output,
                    last_in_seq: attachment.ack,
                },
            )?;
            update.push(
                attachment.stream,
                &Frame::Credit {
                    bytes: REPLAY_CREDIT,
                },
            )?;
            update.events.push(TerminalEvent::CatchingUp);
        }
        Ok(())
    }

    /// Dispatch one frame to the control stream or the current attachment.
    fn receive(
        &mut self,
        stream: u32,
        frame: &Frame<'_>,
        update: &mut TerminalUpdate,
    ) -> Result<(), TerminalError> {
        if let Frame::Ping { nonce, sent_us } = *frame {
            return update.push(stream, &Frame::Pong { nonce, sent_us });
        }
        if stream == 0 {
            return self.control(frame, update);
        }
        let Some(attachment) = self.attachment.as_mut().filter(|a| a.stream == stream) else {
            // The previous terminal may have in-flight output when detached.
            return Ok(());
        };
        if let Frame::Close {
            code: infraternal_protocol::CLOSE_SESSION_GONE,
            ..
        } = frame
        {
            self.attachment = None;
            update.events.push(TerminalEvent::Ended);
            return Ok(());
        }
        // Access ended is final for this stream too, but the shell lives on: drop the
        // attachment (so the next welcome does not attach it again) and keep the
        // control socket. Treating it as a disconnect would reconnect and be refused
        // again, forever.
        if let Frame::Close {
            code: infraternal_protocol::CLOSE_ACCESS_ENDED,
            reason,
        } = frame
        {
            self.attachment = None;
            update.events.push(TerminalEvent::AccessEnded {
                reason: (*reason).to_owned(),
            });
            return Ok(());
        }
        // No private path is final for this path but not for the shell: drop the
        // attachment like access ended, so a reconnect doesn't ask the server again on
        // its own, and keep the control socket. The app asks again on its own schedule.
        if let Frame::Close {
            code: infraternal_protocol::CLOSE_NO_PRIVATE_PATH,
            ..
        } = frame
        {
            self.attachment = None;
            update.events.push(TerminalEvent::NoPrivatePath);
            return Ok(());
        }
        if attachment.receive(frame, self.grid, &mut self.resize_pace_counter, update)? {
            self.attachment = None;
        }
        Ok(())
    }

    /// Apply handshake, action replies and inventory events.
    fn control(
        &mut self,
        frame: &Frame<'_>,
        update: &mut TerminalUpdate,
    ) -> Result<(), TerminalError> {
        match *frame {
            Frame::Hello { version: 1, .. } if !self.welcomed => {}
            Frame::Welcome {
                connection_id,
                resume_token,
                ..
            } if !self.welcomed => {
                let resumed = self.resume.as_ref().is_some_and(|r| r.id == *connection_id);
                if !resumed {
                    self.stream = 0;
                    if let Some(attachment) = &mut self.attachment {
                        if attachment.has_pending_input() {
                            update.events.push(TerminalEvent::InputUnconfirmed);
                        }
                        attachment.reset_input();
                        attachment.stream = 1;
                        self.stream = 1;
                    }
                }
                self.resume = Some(Resume {
                    id: *connection_id,
                    token: Zeroizing::new(*resume_token),
                });
                self.welcomed = true;
                update.events.push(TerminalEvent::Connected);
                update.push(
                    0,
                    &Frame::Subscribe {
                        sub_id: 1,
                        filter_json: br#"{"topic":"terminal.sessions"}"#,
                    },
                )?;
                host_page(None, update)?;
                self.attach(update)?;
                // The look rides on the same connection, after the terminal's own work, so
                // a signed-in app follows the account's Appearance without a second socket.
                update.push(
                    0,
                    &Frame::Subscribe {
                        sub_id: LOOK_SUBSCRIPTION,
                        filter_json: br#"{"topic":"canvas.layout"}"#,
                    },
                )?;
                // Presence comes last for the same reason: the terminal and its list
                // first, then what the Mesh list adds on top.
                update.push(
                    0,
                    &Frame::Subscribe {
                        sub_id: MESH_SUBSCRIPTION,
                        filter_json: br#"{"topic":"mesh"}"#,
                    },
                )?;
            }
            Frame::Result {
                call_id: HOST_LIST_CALL,
                ok,
                json,
            } if self.welcomed => {
                self.host_page_reply(ok, json, update)?;
            }
            // The list a `changed` notice asked for. Best effort like the watch: an
            // unreadable result changes nothing, and a notice that came meanwhile asks once
            // more.
            Frame::Result {
                call_id: MESH_LIST_CALL,
                ok,
                json,
            } if self.welcomed => {
                // A result with no call out (one nobody asked for) is not a presence list:
                // ignored, like any best-effort reply, rather than ending the connection.
                let was = std::mem::take(&mut self.mesh_list);
                if was != MeshList::Idle {
                    if let crate::presence::Heard::Presence(hosts) =
                        crate::presence::from_list(ok, json)
                    {
                        update.events.push(TerminalEvent::Presence { hosts });
                    }
                    if was == MeshList::OutOwed {
                        self.list_mesh(update)?;
                    }
                }
            }
            Frame::Result { call_id, ok, json } if self.opening && call_id == self.call => {
                self.opening = false;
                if ok {
                    let result: Open = parse(json)?;
                    self.select(uuid(&result.session_id)?, update)?;
                } else if refused_for_no_private_path(json) {
                    update.events.push(TerminalEvent::NoPrivatePath);
                } else {
                    update.events.push(TerminalEvent::OpenRefused);
                }
            }
            Frame::Event {
                sub_id: 1,
                event_json,
            } if self.welcomed && event_json.len() <= MAX_SESSIONS_EVENT_BYTES => {
                let result: Inventory = parse(event_json)?;
                if result.kind == "terminal.sessions.snapshot" {
                    if result.session_ids.len() > MAX_SESSION_IDS {
                        return Err(TerminalError::InvalidFrame);
                    }
                    let mut ids = Vec::with_capacity(result.session_ids.len());
                    for id in result.session_ids {
                        ids.push(uuid(&id)?.to_string());
                    }
                    update.events.push(TerminalEvent::Sessions { ids });
                }
            }
            // Layout edits, error events and oversized events are ignored; the look is
            // never a reason to drop the terminal's connection.
            Frame::Event {
                sub_id: LOOK_SUBSCRIPTION,
                event_json,
            } if self.welcomed => {
                if let crate::look::Heard::Look(look) = crate::look::from_event(event_json) {
                    update.events.push(TerminalEvent::Look { look });
                }
            }
            // Presence is best effort too: unreadable events are ignored, a change notice
            // reads the list again, and none of them ends the connection.
            Frame::Event {
                sub_id: MESH_SUBSCRIPTION,
                event_json,
            } if self.welcomed => {
                match crate::presence::from_event(event_json) {
                    crate::presence::Heard::Presence(hosts) => {
                        update.events.push(TerminalEvent::Presence { hosts });
                    }
                    // Coalesced: a burst of notices costs one call, plus one if any came
                    // while it was out.
                    crate::presence::Heard::Changed if self.mesh_list != MeshList::Idle => {
                        self.mesh_list = MeshList::OutOwed;
                    }
                    crate::presence::Heard::Changed => self.list_mesh(update)?,
                    crate::presence::Heard::Nothing => {}
                }
            }
            Frame::Pong { nonce, .. } if self.welcomed => {
                if let Some(attachment) = self.attachment.as_mut().filter(|a| a.ready)
                    && attachment.resize_pace_nonce == Some(nonce)
                {
                    attachment.resize_in_flight = false;
                    attachment.resize_pace_nonce = None;
                    if attachment.resize_pending
                        && let Some(grid) = self.grid
                    {
                        attachment.maybe_report_resize(
                            grid,
                            &mut self.resize_pace_counter,
                            update,
                        )?;
                    }
                }
            }
            Frame::Close { .. } => {
                self.disconnect();
                update.events.push(TerminalEvent::Disconnected);
            }
            _ => return Err(TerminalError::InvalidFrame),
        }
        Ok(())
    }

    /// Read a bounded page. Publish only once every cursor has been checked.
    fn host_page_reply(
        &mut self,
        ok: bool,
        json: &[u8],
        update: &mut TerminalUpdate,
    ) -> Result<(), TerminalError> {
        if !ok {
            self.hosts.clear();
            self.host_ids.clear();
            update
                .events
                .push(TerminalEvent::Hosts { hosts: Vec::new() });
            return Ok(());
        }
        let page: HostPage = parse(json)?;
        if page.hosts.len() > 128 {
            return Err(TerminalError::InvalidFrame);
        }
        let next = page.next.as_deref().map(uuid).transpose()?;
        if let Some(next) = next
            && (!page
                .hosts
                .iter()
                .any(|host| uuid(&host.id).is_ok_and(|id| id == next))
                || self.host_ids.contains(&next))
        {
            return Err(TerminalError::InvalidFrame);
        }
        for mut host in page.hosts {
            if self.host_ids.len() == MAX_HOST_INVENTORY {
                break;
            }
            let id = uuid(&host.id)?;
            if !self.host_ids.insert(id) || host.name.is_empty() || host.name.len() > 1024 {
                return Err(TerminalError::InvalidFrame);
            }
            if host.online && !host.device {
                host.id = id.to_string();
                self.hosts.push(host);
            }
        }
        if let Some(next) = next.filter(|_| self.host_ids.len() < MAX_HOST_INVENTORY) {
            host_page(Some(next), update)?;
        } else {
            self.host_ids.clear();
            update.events.push(TerminalEvent::Hosts {
                hosts: std::mem::take(&mut self.hosts),
            });
        }
        Ok(())
    }
}

impl Attachment {
    /// Whether leaving this writer needs a visible warning.
    fn has_pending_input(&self) -> bool {
        self.head < self.pending.len()
    }

    /// A fresh writer starts at zero. Unconfirmed old bytes must never be sent to it.
    fn reset_input(&mut self) {
        self.ack = 0;
        self.sent = 0;
        self.flight.clear();
        self.pending.zeroize();
        self.head = 0;
    }

    /// Offer a bounded number of chunks and grant more only as the writer confirms them.
    fn flush_input(&mut self, update: &mut TerminalUpdate) -> Result<(), TerminalError> {
        let sent =
            usize::try_from(self.sent - self.ack).map_err(|_| TerminalError::InvalidFrame)?;
        let bytes = &self.pending[self.head + sent..];
        for chunk in bytes
            .chunks(MAX_INPUT_FRAME)
            .take(INPUT_FLIGHT - self.flight.len())
        {
            update.push(
                self.stream,
                &Frame::Input {
                    in_seq: self.sent,
                    bytes: chunk,
                },
            )?;
            self.sent = self
                .sent
                .checked_add(chunk.len() as u64)
                .ok_or(TerminalError::InvalidFrame)?;
            self.flight.push_back(self.sent);
        }
        Ok(())
    }

    /// Emit a Resize frame whenever cells or pixels changed, pacing to at most one
    /// Resize in flight at a time (both with and without in-flight input) so drags
    /// never overflow the server's 8-slot FIFO, latest size wins, and the final size
    /// is always delivered on the next `Ack` or matching control `Pong` (J1722 P2-C, P3-A).
    fn maybe_report_resize(
        &mut self,
        grid: Grid,
        pace_counter: &mut u64,
        update: &mut TerminalUpdate,
    ) -> Result<(), TerminalError> {
        if self.reported_grid == Some(grid) {
            self.resize_pending = false;
            return Ok(());
        }
        if self.resize_in_flight {
            self.resize_pending = true;
            return Ok(());
        }
        grid.report(self.stream, update)?;
        self.reported_grid = Some(grid);
        self.resize_in_flight = true;
        self.resize_pending = false;
        if self.flight.is_empty() {
            *pace_counter = pace_counter.wrapping_add(1);
            let nonce = RESIZE_PACE_NONCE_BASE ^ *pace_counter;
            self.resize_pace_nonce = Some(nonce);
            update.push(0, &Frame::Ping { nonce, sent_us: 0 })?;
        } else {
            self.resize_pace_nonce = None;
        }
        Ok(())
    }

    /// Deliver output, release confirmed input and handle the replay fence.
    fn receive(
        &mut self,
        frame: &Frame<'_>,
        grid: Option<Grid>,
        pace_counter: &mut u64,
        update: &mut TerminalUpdate,
    ) -> Result<bool, TerminalError> {
        match *frame {
            Frame::Ack { in_seq_acked } => {
                let count = in_seq_acked
                    .checked_sub(self.ack)
                    .and_then(|n| usize::try_from(n).ok())
                    .filter(|_| in_seq_acked <= self.sent)
                    .ok_or(TerminalError::InvalidFrame)?;
                self.pending[self.head..self.head + count].zeroize();
                self.head += count;
                self.ack = in_seq_acked;
                while self.flight.front().is_some_and(|end| *end <= self.ack) {
                    self.flight.pop_front();
                }
                if self.head == self.pending.len() {
                    self.pending.clear();
                    self.head = 0;
                }
                if self.ready {
                    self.flush_input(update)?;
                    self.resize_in_flight = false;
                    self.resize_pace_nonce = None;
                    if self.resize_pending
                        && let Some(grid) = grid
                    {
                        self.maybe_report_resize(grid, pace_counter, update)?;
                    }
                }
            }
            Frame::Output { out_seq, bytes } if out_seq == self.output => {
                self.output = out_seq
                    .checked_add(bytes.len() as u64)
                    .ok_or(TerminalError::InvalidFrame)?;
                update.events.push(TerminalEvent::Output {
                    data: bytes.to_vec(),
                });
                self.credit(bytes.len(), update)?;
            }
            Frame::Snapshot { out_seq, bytes } if out_seq >= self.output => {
                self.output = out_seq;
                update.events.push(TerminalEvent::Snapshot {
                    data: bytes.to_vec(),
                });
                self.credit(bytes.len(), update)?;
            }
            Frame::Event {
                sub_id: 0,
                event_json,
            } if event_json.len() <= 1024 => {
                return self.notice(&parse(event_json)?, grid, pace_counter, update);
            }
            Frame::Close { .. } => {
                self.ready = false;
                update.events.push(TerminalEvent::Disconnected);
            }
            _ => return Err(TerminalError::InvalidFrame),
        }
        Ok(false)
    }

    /// Credit output and snapshots only after the view has taken responsibility for them.
    fn credit(&self, length: usize, update: &mut TerminalUpdate) -> Result<(), TerminalError> {
        let bytes = u32::try_from(length).map_err(|_| TerminalError::InvalidFrame)?;
        if bytes != 0 {
            update.push(self.stream, &Frame::Credit { bytes })?;
        }
        Ok(())
    }

    /// Only the matching replay fence enables terminal input.
    fn notice(
        &mut self,
        notice: &Notice,
        grid: Option<Grid>,
        pace_counter: &mut u64,
        update: &mut TerminalUpdate,
    ) -> Result<bool, TerminalError> {
        if uuid(&notice.session_id)? != self.id {
            return Err(TerminalError::InvalidFrame);
        }
        match notice.kind.as_str() {
            "terminal.replay_complete" => {
                if notice.out_seq.as_deref().and_then(|n| n.parse().ok()) != Some(self.output) {
                    return Err(TerminalError::InvalidFrame);
                }
                if !self.ready {
                    self.sent = self.ack;
                    self.flight.clear();
                    self.flush_input(update)?;
                    if let Some(grid) = grid {
                        self.maybe_report_resize(grid, pace_counter, update)?;
                    }
                    self.ready = true;
                    update.events.push(TerminalEvent::Ready);
                }
            }
            "terminal.reconnecting" => {
                self.ready = false;
                update.events.push(TerminalEvent::CatchingUp);
            }
            "terminal.exited" => {
                update.events.push(TerminalEvent::Ended);
                return Ok(true);
            }
            _ => {}
        }
        Ok(false)
    }
}

/// An opened shell's stable ID.
#[derive(Deserialize)]
struct Open {
    /// ID assigned by the host and returned by the server.
    session_id: String,
}

/// Account-filtered sessions published by the local host census.
#[derive(Deserialize)]
struct Inventory {
    /// Snapshot or temporarily unavailable.
    #[serde(rename = "type")]
    kind: String,
    /// IDs in the snapshot.
    #[serde(default)]
    session_ids: Vec<String>,
}

/// One page from the existing authenticated host list action.
#[derive(Deserialize)]
struct HostPage {
    /// Admitted hosts, including non-execution devices that the client filters.
    hosts: Vec<TerminalHost>,
    /// Last host ID to pass to the next page, when more remain.
    next: Option<String>,
}

/// Fetch one page from the same account-scoped action as the web client.
fn host_page(after: Option<Uuid>, update: &mut TerminalUpdate) -> Result<(), TerminalError> {
    let body = after.map_or_else(
        || "{}".to_owned(),
        |after| serde_json::json!({ "after": after }).to_string(),
    );
    update.push(
        0,
        &Frame::Call {
            call_id: HOST_LIST_CALL,
            action_id: "remote.host.list",
            input_json: body.as_bytes(),
        },
    )
}

/// An ordered terminal event attached to a particular session ID.
#[derive(Deserialize)]
struct Notice {
    /// The notice's wire tag.
    #[serde(rename = "type")]
    kind: String,
    /// Verify against the selected terminal before acting on a notice.
    session_id: String,
    /// Byte cursor recorded in the replay fence.
    out_seq: Option<String>,
}

/// Decode one JSON record without exposing an untrusted value in the error.
fn parse<T: serde::de::DeserializeOwned>(json: &[u8]) -> Result<T, TerminalError> {
    serde_json::from_slice(json).map_err(|_| TerminalError::InvalidFrame)
}

/// Validate session and host IDs with the UUID codec used by the Rust server.
fn uuid(value: &str) -> Result<Uuid, TerminalError> {
    Uuid::parse_str(value).map_err(|_| TerminalError::InvalidFrame)
}

/// The words of a refused action result, as far as this client reads them. Both are
/// optional: a refusal with neither is an ordinary refusal. They are owned strings so
/// an escaped character elsewhere in the reply can't make it unreadable.
#[derive(Deserialize)]
struct Refusal {
    /// The short error the server sent.
    #[serde(default)]
    error: Option<String>,
    /// The machine-readable reason, when the server sent one.
    #[serde(default)]
    reason: Option<String>,
}

/// Whether a refused open says the server no longer carries terminals. Unreadable JSON
/// is an ordinary refusal, never this state, so a broken reply can't start the retry
/// loop.
fn refused_for_no_private_path(json: &[u8]) -> bool {
    serde_json::from_slice::<Refusal>(json).is_ok_and(|refusal| {
        refusal.reason.as_deref() == Some(NO_PRIVATE_PATH_REFUSAL)
            || refusal.error.as_deref() == Some(NO_PRIVATE_PATH_REFUSAL)
    })
}

/// Checks the wire cursors at the same boundary used by Apple.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use infraternal_protocol::decode_muxed_frame;

    use super::*;

    /// A stable shell selected before the first connection.
    const SHELL: &str = "f3f4dc5a-343a-48ed-aa1e-f7e0d841dea8";

    /// Encode one server frame and feed it as a WebSocket message.
    fn receive(client: &TerminalClient, stream: u32, frame: &Frame<'_>) -> TerminalUpdate {
        let mut message = Vec::new();
        encode_muxed_frame_into(stream, frame, &mut message).unwrap();
        client.receive(message).unwrap()
    }

    /// Welcome the client, with the same ID only if the writer survived.
    fn welcome(client: &TerminalClient, id: u8) -> TerminalUpdate {
        receive(
            client,
            0,
            &Frame::Welcome {
                connection_id: &[id; 16],
                resume_token: &[7; 32],
                resume_window_seconds: 120,
                session_incarnation: None,
            },
        )
    }

    /// Send the replay fence that allows new input or resends.
    fn fence(client: &TerminalClient, cursor: u64) -> TerminalUpdate {
        let json = serde_json::json!({
            "type": "terminal.replay_complete", "session_id": SHELL, "out_seq": cursor.to_string()
        })
        .to_string();
        receive(
            client,
            1,
            &Frame::Event {
                sub_id: 0,
                event_json: json.as_bytes(),
            },
        )
    }

    /// Resume one writer and replay only the unacknowledged tail.
    #[test]
    fn reconnect_resumes_output_and_only_unacknowledged_input() {
        let client = TerminalClient::new();
        client.select(SHELL.into()).unwrap();
        client.connect().unwrap();
        welcome(&client, 1);
        assert!(client.input(vec![b'x']).is_err());
        receive(
            &client,
            1,
            &Frame::Output {
                out_seq: 0,
                bytes: b"hello",
            },
        );
        fence(&client, 5);
        client.input(b"xy".to_vec()).unwrap();
        receive(&client, 1, &Frame::Ack { in_seq_acked: 1 });
        let request = client.connect().unwrap();
        let hello = decode_muxed_frame(&request.messages[0]).unwrap();
        assert!(matches!(
            hello.frame,
            Frame::Hello {
                caps: RESUME_NEXT,
                ..
            }
        ));
        assert!(matches!(
            decode_muxed_frame(&request.messages[0][hello.wire_len..])
                .unwrap()
                .frame,
            Frame::Resume { .. }
        ));
        let next = welcome(&client, 1);
        assert!(matches!(
            decode_muxed_frame(&next.messages[2]).unwrap().frame,
            Frame::AttachTerm {
                last_out_seq: 5,
                last_in_seq: 1,
                ..
            }
        ));
        let ready = fence(&client, 5);
        assert_eq!(
            decode_muxed_frame(&ready.messages[0]).unwrap().frame,
            Frame::Input {
                in_seq: 1,
                bytes: b"y"
            }
        );
    }

    /// A final access-ended close drops the attachment without a disconnect: the next
    /// welcome does not attach it again, and the person is told why.
    #[test]
    fn access_ended_is_final_for_the_stream_and_keeps_the_socket() {
        let client = TerminalClient::new();
        client.select(SHELL.into()).unwrap();
        client.connect().unwrap();
        welcome(&client, 1);
        let update = receive(
            &client,
            1,
            &Frame::Close {
                code: infraternal_protocol::CLOSE_ACCESS_ENDED,
                reason: infraternal_protocol::ACCESS_ENDED_REASON,
            },
        );
        assert!(matches!(
            update.events.as_slice(),
            [TerminalEvent::AccessEnded { reason }] if reason == infraternal_protocol::ACCESS_ENDED_REASON
        ));
        assert!(
            !update
                .events
                .iter()
                .any(|e| matches!(e, TerminalEvent::Disconnected)),
            "no disconnect: the control socket stays"
        );
        // A new welcome (a fresh writer) must not attach the ended terminal again.
        let next = welcome(&client, 2);
        assert!(
            next.messages.iter().all(|message| !matches!(
                decode_muxed_frame(message).unwrap().frame,
                Frame::AttachTerm { .. }
            )),
            "the ended attachment is not sent again"
        );
    }

    /// Close 4409 is its own state, not access ended and not a disconnect: the attachment
    /// is dropped so a reconnect doesn't attach on its own, the socket stays, and a
    /// fresh select asks again (D422 as amended, D491, #893).
    #[test]
    fn no_private_path_close_is_its_own_state_and_keeps_the_socket() {
        let client = TerminalClient::new();
        client.select(SHELL.into()).unwrap();
        client.connect().unwrap();
        welcome(&client, 1);
        let update = receive(
            &client,
            1,
            &Frame::Close {
                code: infraternal_protocol::CLOSE_NO_PRIVATE_PATH,
                reason: infraternal_protocol::NO_PRIVATE_PATH_REASON,
            },
        );
        assert!(matches!(
            update.events.as_slice(),
            [TerminalEvent::NoPrivatePath]
        ));
        assert!(update.messages.is_empty(), "nothing is sent back");
        // A real reconnect: greet again, then a fresh writer's welcome.
        client.connect().unwrap();
        let next = welcome(&client, 2);
        assert!(
            next.events
                .iter()
                .any(|e| matches!(e, TerminalEvent::Connected)),
            "the reconnect itself works"
        );
        assert!(
            next.messages.iter().all(|message| !matches!(
                decode_muxed_frame(message).unwrap().frame,
                Frame::AttachTerm { .. }
            )),
            "a reconnect does not ask again on its own"
        );
        let retry = client.select(SHELL.into()).unwrap();
        assert!(
            retry.messages.iter().any(|message| matches!(
                decode_muxed_frame(message).unwrap().frame,
                Frame::AttachTerm { .. }
            )),
            "the app's retry attaches again"
        );
    }

    /// A refused open that names `no_private_path`, in `error` or in `reason`, is the
    /// no-private-path state; any other refusal, or an unreadable one, stays an ordinary
    /// refusal.
    #[test]
    fn no_private_path_refusal_of_an_open_is_its_own_state() {
        let cases: [(&[u8], bool); 5] = [
            (br#"{"error":"no_private_path"}"#, true),
            (
                br#"{"error":"terminal unavailable","reason":"no_private_path"}"#,
                true,
            ),
            (
                br#"{"error":"terminal unavailable","reason":"invalid"}"#,
                false,
            ),
            (br#"{"error":"permission"}"#, false),
            (b"not json", false),
        ];
        for (json, private) in cases {
            let client = TerminalClient::new();
            client.connect().unwrap();
            welcome(&client, 1);
            client.open(None).unwrap();
            let update = receive(
                &client,
                0,
                &Frame::Result {
                    call_id: 1,
                    ok: false,
                    json,
                },
            );
            if private {
                assert!(matches!(
                    update.events.as_slice(),
                    [TerminalEvent::NoPrivatePath]
                ));
            } else {
                assert!(matches!(
                    update.events.as_slice(),
                    [TerminalEvent::OpenRefused]
                ));
            }
            // Either way the open is over, so the app's retry can open again.
            client.open(None).unwrap();
        }
    }

    /// The no-private-path schedule is 2, 4, 8, 16, then 30 seconds for good; it never
    /// runs out the way the reconnect burst does.
    #[test]
    fn no_private_path_retry_backs_off_then_holds_at_thirty_seconds() {
        assert_eq!(
            (0..7).map(no_private_path_retry_delay).collect::<Vec<_>>(),
            [2, 4, 8, 16, 30, 30, 30]
        );
        assert_eq!(no_private_path_retry_delay(u32::MAX), 30);
    }

    /// A new writer keeps the output cursor but must never send uncertain input.
    #[test]
    fn fresh_connection_keeps_scrollback_cursor_without_resending_input() {
        let client = TerminalClient::new();
        client.select(SHELL.into()).unwrap();
        client.connect().unwrap();
        welcome(&client, 1);
        receive(
            &client,
            1,
            &Frame::Output {
                out_seq: 0,
                bytes: b"hello",
            },
        );
        fence(&client, 5);
        client.input(b"xy".to_vec()).unwrap();
        client.connect().unwrap();
        let next = welcome(&client, 2);
        assert!(
            next.events
                .iter()
                .any(|e| matches!(e, TerminalEvent::InputUnconfirmed))
        );
        assert!(matches!(
            decode_muxed_frame(&next.messages[2]).unwrap().frame,
            Frame::AttachTerm {
                last_out_seq: 5,
                last_in_seq: 0,
                ..
            }
        ));
        assert_eq!(fence(&client, 5).messages, [] as [Vec<u8>; 0]);
    }

    /// The review regression: the old writer's input must stay visible as unconfirmed.
    #[test]
    fn switching_warns_before_discarding_pending_input() {
        let client = TerminalClient::new();
        client.select(SHELL.into()).unwrap();
        client.connect().unwrap();
        welcome(&client, 1);
        fence(&client, 0);
        client.input(b"x".to_vec()).unwrap();
        let next = client.select(Uuid::from_u128(2).to_string()).unwrap();
        assert!(matches!(
            next.events.as_slice(),
            [
                TerminalEvent::InputUnconfirmed,
                TerminalEvent::Selected { .. },
                TerminalEvent::CatchingUp
            ]
        ));
    }

    /// Selecting beyond the reserved writer budget retires the socket and its proof.
    #[test]
    fn writer_budget_renews_the_connection_without_old_input() {
        let client = TerminalClient::new();
        client.connect().unwrap();
        welcome(&client, 1);
        for id in 1..=u128::from(LAST_NATIVE_STREAM.div_ceil(2)) {
            assert_eq!(
                client
                    .select(Uuid::from_u128(id).to_string())
                    .unwrap()
                    .messages
                    .len(),
                if id == 1 { 2 } else { 3 }
            );
        }
        let next = client.select(SHELL.into()).unwrap();
        assert!(matches!(
            next.events.first(),
            Some(TerminalEvent::Disconnected)
        ));
        assert_eq!(next.messages, [] as [Vec<u8>; 0]);
        let hello = client.connect().unwrap();
        let decoded = decode_muxed_frame(&hello.messages[0]).unwrap();
        assert!(matches!(decoded.frame, Frame::Hello { caps: 0, .. }));
        let attached = welcome(&client, 2);
        let frame = decode_muxed_frame(&attached.messages[2]).unwrap();
        assert_eq!(frame.stream_id, 1);
        assert!(matches!(
            frame.frame,
            Frame::AttachTerm { last_in_seq: 0, .. }
        ));
    }

    /// A slow writer deliberately parks all input. Each ACK admits only the next chunk.
    /// Reattaching the same writer repeats that bound and uses its confirmed offset.
    #[test]
    fn slow_writer_keeps_paste_and_replay_under_the_request_budget() {
        let client = TerminalClient::new();
        client.select(SHELL.into()).unwrap();
        client.connect().unwrap();
        welcome(&client, 1);
        fence(&client, 0);
        let paste = vec![b'x'; MAX_INPUT_FRAME * (INPUT_FLIGHT + 3)];
        assert_eq!(client.input(paste).unwrap().messages.len(), INPUT_FLIGHT);
        assert_eq!(
            client.input(b"end".to_vec()).unwrap().messages,
            [] as [Vec<u8>; 0]
        );
        let first = receive(
            &client,
            1,
            &Frame::Ack {
                in_seq_acked: MAX_INPUT_FRAME as u64,
            },
        );
        assert_eq!(first.messages.len(), 1);
        assert!(matches!(
            decode_muxed_frame(&first.messages[0]).unwrap().frame,
            Frame::Input { in_seq, .. } if in_seq == (INPUT_FLIGHT * MAX_INPUT_FRAME) as u64
        ));
        client.connect().unwrap();
        welcome(&client, 1);
        let replay = fence(&client, 0);
        assert_eq!(replay.messages.len(), INPUT_FLIGHT);
        assert!(matches!(
            decode_muxed_frame(&replay.messages[0]).unwrap().frame,
            Frame::Input { in_seq, .. } if in_seq == MAX_INPUT_FRAME as u64
        ));
        let mut delivered = INPUT_FLIGHT;
        for chunk in 2..=(INPUT_FLIGHT + 3) {
            let next = receive(
                &client,
                1,
                &Frame::Ack {
                    in_seq_acked: (chunk * MAX_INPUT_FRAME) as u64,
                },
            );
            assert!(next.messages.len() <= 1);
            delivered += next.messages.len();
        }
        assert_eq!(delivered, INPUT_FLIGHT + 3);
    }

    /// A valid next cursor cannot make one walk retain more than the inventory limit.
    #[test]
    fn host_walk_stops_at_the_total_inventory_limit() {
        let mut state = State::default();
        for page in 0..MAX_HOST_INVENTORY.div_ceil(128) {
            let mut update = TerminalUpdate::default();
            let first = page * 128 + 1;
            let hosts: Vec<_> = (first..first + 128).map(|n| serde_json::json!({
                "id": Uuid::from_u128(n as u128).to_string(), "name": "Host", "online": false
            })).collect();
            let reply = serde_json::json!({"hosts":hosts,"next":hosts[127]["id"]});
            state
                .host_page_reply(true, reply.to_string().as_bytes(), &mut update)
                .unwrap();
            if first + 127 == MAX_HOST_INVENTORY {
                assert_eq!(update.messages, [] as [Vec<u8>; 0]);
                assert!(state.host_ids.is_empty());
                assert!(
                    matches!(update.events.as_slice(), [TerminalEvent::Hosts { hosts }] if hosts.is_empty())
                );
            } else {
                assert_eq!(update.messages.len(), 1);
            }
        }
    }

    /// There is no timed retry offline or after a fixed burst on a usable path.
    #[test]
    fn reconnect_delay_requires_network_and_stops_after_four_retries() {
        assert_eq!(
            (0..5)
                .map(|n| terminal_retry_delay(n, true))
                .collect::<Vec<_>>(),
            [Some(1), Some(2), Some(4), Some(8), None]
        );
        assert!((0..5).all(|n| terminal_retry_delay(n, false).is_none()));
    }

    /// Welcome also subscribes to the account's canvas document; a look in it becomes a
    /// Look update, and a refusal or a layout edit on that subscription keeps the
    /// connection (A1, #726).
    #[test]
    fn the_look_subscription_never_drops_the_connection() {
        let client = TerminalClient::new();
        client.connect().unwrap();
        let welcomed = welcome(&client, 1);
        let mut subscribe = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Subscribe {
                sub_id: LOOK_SUBSCRIPTION,
                filter_json: br#"{"topic":"canvas.layout"}"#,
            },
            &mut subscribe,
        )
        .unwrap();
        assert!(welcomed.messages.contains(&subscribe));

        let look = serde_json::json!({"type": "canvas.layout.snapshot", "revision": 1, "initialized": true,
            "document": {"look": {"v": 1, "selected": "t", "uiSizeBase": 1, "themeChosen": true,
                "basics": {"colors": "nord", "font": "maple", "uiSize": 100},
                "themes": [{"id": "t", "name": "T", "tint": 75, "blur": 25, "grain": 0, "font": "maple",
                    "colors": "nord", "uiSize": 100, "background": "aurora", "customSolid": "#000000",
                    "custom": {"stops": ["#000000", "#ffffff"], "angle": 90}}]}}})
        .to_string();
        let read = receive(
            &client,
            0,
            &Frame::Event {
                sub_id: LOOK_SUBSCRIPTION,
                event_json: look.as_bytes(),
            },
        );
        assert!(matches!(
            read.events.as_slice(),
            [TerminalEvent::Look { look: Some(look) }] if look.colors == "nord" && look.background == "aurora"
        ));

        for ignored in [
            &br#"{"type":"error","error":"invalid canvas operation"}"#[..],
            br#"{"type":"canvas.layout.operation","revision":2,"intent":{"type":"view.add"}}"#,
            b"{",
        ] {
            let update = receive(
                &client,
                0,
                &Frame::Event {
                    sub_id: LOOK_SUBSCRIPTION,
                    event_json: ignored,
                },
            );
            assert!(
                update.events.is_empty(),
                "a look event must never disconnect"
            );
        }

        // A document without a look means the defaults, never the last account's look.
        let bare = receive(
            &client,
            0,
            &Frame::Event {
                sub_id: LOOK_SUBSCRIPTION,
                event_json: br#"{"type":"canvas.layout.snapshot","document":{"views":[]}}"#,
            },
        );
        assert!(matches!(
            bare.events.as_slice(),
            [TerminalEvent::Look { look: None }]
        ));

        // Every Welcome, a resumed one too, subscribes again: the server forgets
        // subscriptions with the old connection.
        client.disconnect().unwrap();
        client.connect().unwrap();
        assert!(welcome(&client, 1).messages.contains(&subscribe));
    }

    /// A host that wakes by its agent's heartbeat reaches the watch only as a `changed`
    /// notice. The client reads the list again with one `mesh.list` call, owes one more
    /// for notices that arrive meanwhile, and shows each result (#726, Neon P1).
    #[test]
    fn a_mesh_change_notice_reads_the_list_again_once_at_a_time() {
        let client = TerminalClient::new();
        client.connect().unwrap();
        welcome(&client, 1);
        let mut call = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Call {
                call_id: MESH_LIST_CALL,
                action_id: "mesh.list",
                input_json: b"{}",
            },
            &mut call,
        )
        .unwrap();
        let notice = |client: &TerminalClient| {
            receive(
                client,
                0,
                &Frame::Event {
                    sub_id: MESH_SUBSCRIPTION,
                    event_json: br#"{"type":"changed","revision":8}"#,
                },
            )
        };
        let listed = |client: &TerminalClient, live: bool| {
            let json = serde_json::json!({"revision": 8, "nodes": [
                {"node": {"id": 9, "public_key": [0], "host": "10.254.0.9", "tags": []}, "live": live}]})
            .to_string();
            receive(
                client,
                0,
                &Frame::Result {
                    call_id: MESH_LIST_CALL,
                    ok: true,
                    json: json.as_bytes(),
                },
            )
        };
        let shown = |update: &TerminalUpdate| match update.events.as_slice() {
            [TerminalEvent::Presence { hosts }] => hosts.clone(),
            other => panic!("expected one presence event, got {}", other.len()),
        };

        let first = notice(&client);
        assert_eq!(
            first.messages,
            vec![call.clone()],
            "a change notice reads the list"
        );
        assert!(first.events.is_empty());
        // Two more notices while the call is out owe one call between them, not two.
        assert_eq!(notice(&client).messages, Vec::<Vec<u8>>::new());
        assert_eq!(notice(&client).messages, Vec::<Vec<u8>>::new());

        let woke = listed(&client, true);
        assert_eq!(
            shown(&woke),
            vec![crate::presence::HostPresence {
                node: 9,
                online: true
            }]
        );
        assert_eq!(woke.messages, vec![call.clone()], "the owed call goes out");
        let settled = listed(&client, false);
        assert_eq!(
            shown(&settled),
            vec![crate::presence::HostPresence {
                node: 9,
                online: false
            }]
        );
        assert_eq!(
            settled.messages,
            Vec::<Vec<u8>>::new(),
            "nothing more is owed"
        );

        // A result nobody asked for is not a presence list.
        assert!(listed(&client, true).events.is_empty());
        // A lost connection forgets the call: the next notice asks again.
        notice(&client);
        client.disconnect().unwrap();
        client.connect().unwrap();
        welcome(&client, 2);
        assert_eq!(notice(&client).messages, vec![call]);
    }

    /// A look event before Welcome is a protocol error, the same as the sessions topic.
    #[test]
    fn a_look_event_before_welcome_disconnects() {
        let client = TerminalClient::new();
        client.connect().unwrap();
        let early = receive(
            &client,
            0,
            &Frame::Event {
                sub_id: LOOK_SUBSCRIPTION,
                event_json: br#"{"type":"canvas.layout.snapshot","document":{"views":[]}}"#,
            },
        );
        assert!(matches!(
            early.events.as_slice(),
            [TerminalEvent::Disconnected]
        ));
    }

    /// Control subscription 1 requires Welcome, ignores non-snapshot events without wiping
    /// sessions, and bounds `session_ids` and payload size (J1709 P2 #5).
    #[test]
    fn session_events_require_welcome_preserve_list_and_enforce_limits() {
        let client = TerminalClient::new();
        client.connect().unwrap();
        let snapshot = br#"{"type":"terminal.sessions.snapshot","session_ids":["00000000-0000-0000-0000-000000000001"]}"#;
        let before = receive(
            &client,
            0,
            &Frame::Event {
                sub_id: 1,
                event_json: snapshot,
            },
        );
        assert!(
            matches!(before.events.as_slice(), [TerminalEvent::Disconnected]),
            "Event before Welcome must disconnect"
        );

        client.connect().unwrap();
        welcome(&client, 1);
        let first = receive(
            &client,
            0,
            &Frame::Event {
                sub_id: 1,
                event_json: snapshot,
            },
        );
        assert!(matches!(
            first.events.as_slice(),
            [TerminalEvent::Sessions { ids }] if ids.len() == 1
        ));

        let unavailable = receive(
            &client,
            0,
            &Frame::Event {
                sub_id: 1,
                event_json: br#"{"type":"terminal.sessions.unavailable","session_ids":[]}"#,
            },
        );
        assert!(
            unavailable.events.is_empty(),
            "non-snapshot event must not wipe the session list"
        );

        let too_many: Vec<String> = (1..=MAX_SESSION_IDS + 1)
            .map(|n| Uuid::from_u128(n as u128).to_string())
            .collect();
        let big = serde_json::json!({
            "type": "terminal.sessions.snapshot",
            "session_ids": too_many,
        })
        .to_string();
        let over = receive(
            &client,
            0,
            &Frame::Event {
                sub_id: 1,
                event_json: big.as_bytes(),
            },
        );
        assert!(
            matches!(over.events.as_slice(), [TerminalEvent::Disconnected]),
            "oversized session snapshot must disconnect"
        );
    }

    /// Resize suppresses pixel-only changes and coalesces bursts while input is in flight
    /// so rapid window drags during paste cannot overflow the server's 8-slot FIFO (J1709 P2 #6).
    #[test]
    fn resize_coalesces_pixel_changes_and_paces_around_in_flight_input() {
        let client = TerminalClient::new();
        client.connect().unwrap();
        welcome(&client, 1);
        client.select(SHELL.into()).unwrap();
        fence(&client, 0);

        // Out-of-bounds dimensions are refused.
        assert!(client.resize(0, 24, 800, 600).is_err());
        assert!(client.resize(501, 24, 800, 600).is_err());
        assert!(client.resize(80, 301, 800, 600).is_err());
        assert!(client.resize(80, 24, 16_385, 600).is_err());

        // First cell-grid resize emits one Frame::Resize + one pace Ping (empty flight).
        let first = client.resize(80, 24, 800, 600).unwrap();
        assert_eq!(first.messages.len(), 2);
        assert!(matches!(
            decode_muxed_frame(&first.messages[0]).unwrap().frame,
            Frame::Resize {
                cols: 80,
                rows: 24,
                px_w: 800,
                px_h: 600
            }
        ));
        let first_nonce = match decode_muxed_frame(&first.messages[1]).unwrap().frame {
            Frame::Ping { nonce, .. } => nonce,
            other => panic!("expected pace Ping, got {other:?}"),
        };
        // Exact duplicate emits nothing.
        let duplicate = client.resize(80, 24, 800, 600).unwrap();
        assert_eq!(duplicate.messages, [] as [Vec<u8>; 0]);

        // Rapid pixel-drag with NOTHING in flight paces to zero extra frames until matching Pong,
        // latest pixel size wins, and final size is delivered on Pong (J1722 P2-C).
        for px in 801..=820 {
            let drag = client.resize(80, 24, px, 603).unwrap();
            assert_eq!(drag.messages, [] as [Vec<u8>; 0]);
        }
        let settled = receive(
            &client,
            0,
            &Frame::Pong {
                nonce: first_nonce,
                sent_us: 0,
            },
        );
        assert_eq!(settled.messages.len(), 2);
        assert!(matches!(
            decode_muxed_frame(&settled.messages[0]).unwrap().frame,
            Frame::Resize {
                cols: 80,
                rows: 24,
                px_w: 820,
                px_h: 603
            }
        ));
        let second_nonce = match decode_muxed_frame(&settled.messages[1]).unwrap().frame {
            Frame::Ping { nonce, .. } => nonce,
            other => panic!("expected pace Ping, got {other:?}"),
        };
        assert_ne!(second_nonce, first_nonce, "pace Ping nonces must advance");
        // Variant 19 (J1722 P3-A): a stale Pong from an earlier Ping must NOT release a newer gate.
        let queued = client.resize(80, 24, 825, 603).unwrap();
        assert_eq!(queued.messages, [] as [Vec<u8>; 0]);
        let stale = receive(
            &client,
            0,
            &Frame::Pong {
                nonce: first_nonce,
                sent_us: 0,
            },
        );
        assert_eq!(
            stale.messages,
            [] as [Vec<u8>; 0],
            "stale Pong must not clear the latest resize gate"
        );
        // Only the latest Pong releases the gate and delivers the queued size.
        let latest = receive(
            &client,
            0,
            &Frame::Pong {
                nonce: second_nonce,
                sent_us: 0,
            },
        );
        assert_eq!(latest.messages.len(), 2);
        assert!(matches!(
            decode_muxed_frame(&latest.messages[0]).unwrap().frame,
            Frame::Resize {
                cols: 80,
                rows: 24,
                px_w: 825,
                px_h: 603
            }
        ));
        let third_nonce = match decode_muxed_frame(&latest.messages[1]).unwrap().frame {
            Frame::Ping { nonce, .. } => nonce,
            other => panic!("expected pace Ping, got {other:?}"),
        };
        // Clear the pace gate with the matching Pong before starting the paste check.
        let idle = receive(
            &client,
            0,
            &Frame::Pong {
                nonce: third_nonce,
                sent_us: 0,
            },
        );
        assert_eq!(idle.messages, [] as [Vec<u8>; 0]);

        // Start a paste that keeps input in flight across multiple Acks.
        let paste = client.input(vec![b'a'; MAX_INPUT_FRAME * 2]).unwrap();
        assert_eq!(paste.messages.len(), 2);

        // First resize during in-flight paste sends immediately (never starves behind paste, P3-2);
        // subsequent rapid drags coalesce into one pending resize until the next Ack.
        let first_drag = client.resize(81, 25, 810, 625).unwrap();
        assert_eq!(first_drag.messages.len(), 1);
        for cols in 82..=100 {
            let drag = client.resize(cols, 25, cols * 10, 625).unwrap();
            assert!(
                drag.messages.is_empty(),
                "further resizes in the same flight cycle must be coalesced"
            );
        }

        // First Ack frees a FIFO slot while 1 input chunk is still in flight -> flushes the
        // coalesced Resize immediately without waiting for flight to drain completely (P3-2).
        let partial = receive(
            &client,
            1,
            &Frame::Ack {
                in_seq_acked: MAX_INPUT_FRAME as u64,
            },
        );
        assert_eq!(partial.messages.len(), 1);
        assert!(matches!(
            decode_muxed_frame(&partial.messages[0]).unwrap().frame,
            Frame::Resize {
                cols: 100,
                rows: 25,
                px_w: 1000,
                px_h: 625,
            }
        ));

        // Final Ack has no pending resize left.
        let drained = receive(
            &client,
            1,
            &Frame::Ack {
                in_seq_acked: (MAX_INPUT_FRAME * 2) as u64,
            },
        );
        assert_eq!(drained.messages, [] as [Vec<u8>; 0]);
    }

    /// Variant 20 (J1722 round 3): disconnect clears an in-flight resize gate so reconnect
    /// immediately re-reports the fitted grid instead of stalling behind a lost Pong.
    #[test]
    fn disconnect_clears_resize_gate_for_reconnect() {
        let client = TerminalClient::new();
        client.connect().unwrap();
        welcome(&client, 1);
        client.select(SHELL.into()).unwrap();
        fence(&client, 0);

        // Leave a Resize in flight without ever delivering its Pong.
        let first = client.resize(80, 24, 800, 600).unwrap();
        assert_eq!(first.messages.len(), 2);

        // Disconnect and reconnect on a fresh connection.
        client.disconnect().unwrap();
        client.connect().unwrap();
        welcome(&client, 2);
        let after_fence = receive(
            &client,
            1,
            &Frame::Event {
                sub_id: 0,
                event_json: format!(
                    r#"{{"type":"terminal.replay_complete","session_id":"{SHELL}","out_seq":"0"}}"#
                )
                .as_bytes(),
            },
        );
        assert!(
            after_fence.messages.iter().any(|msg| matches!(
                decode_muxed_frame(msg).unwrap().frame,
                Frame::Resize {
                    cols: 80,
                    rows: 24,
                    px_w: 800,
                    px_h: 600
                }
            )),
            "reconnect fence must re-send Resize rather than staying blocked by pre-disconnect gate"
        );
    }
}
