//! Relays control calls and resumable terminal streams through local socketpair or admitted remote infraternal agents [9][13][64].

#[cfg(feature = "remote")]
use crate::remote_link::RemoteLink;
#[cfg(not(feature = "remote"))]
type RemoteLink = ();
use crate::liveness::{Liveness, TICK};
use crate::stream_close::{CloseWho, safe_agent_close_reason};
use bytes::{Buf, Bytes, BytesMut};
use infraternal_plugin_api::authority::{Admission, Challenge, Refusal};
pub use infraternal_plugin_api::login_access::LoginGrant;
use infraternal_protocol::{
    DecodeError, Frame, MAX_FRAME_LEN, decode_muxed_frame, encode_muxed_frame_into,
};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    time::Duration,
};
use thiserror::Error;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    net::unix::{OwnedReadHalf, OwnedWriteHalf},
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot, watch},
};

const CONTROL_STREAM: u32 = 0;
// Callers await bounded command capacity; output never waits on a browser receiver.
const COMMAND_CAPACITY: usize = 64;
/// Largest input of a `privilege.*` call: one pump of relay bytes, base64 in
/// JSON (D376, #399). Matches the infraternal agent's own bound for these
/// actions and stays under the protocol's 4 MiB frame.
#[cfg(feature = "remote")]
pub(crate) const PRIVILEGE_INPUT_BYTES: usize = 2 * 1024 * 1024;
// Trusted lifecycle requests have their own mailbox and never consume ordinary
// command or pending-call quota. Only authorized host removal can produce them.
// Call ids are opaque u32 values on the wire. Only opportunistic login
// preparations use this bit, so late canceled replies can be discarded without
// accepting an unknown result for an ordinary action or restarting terminals.
const PREPARATION_CALL_BIT: u32 = 1 << 31;
const RETIREMENT_CALL_BIT: u32 = 1 << 30;
const BACKGROUND_CALL_BITS: u32 = PREPARATION_CALL_BIT | RETIREMENT_CALL_BIT;
// A full output queue retires only that attachment; reconnect replays from its last offset.
/// Each browser stream's output queue, bounded in bytes tied to the credit window [D381, #477].
#[path = "embedded_output_queue.rs"]
mod output_queue;
#[cfg(test)]
use output_queue::OUTPUT_QUEUE_SLOTS;
use output_queue::OutputQueue;
/// The most unspent output credit one browser stream may hold; it also sizes the queue cap.
const MAX_OUTPUT_CREDIT: u64 = 8 * 1024 * 1024;
// Bounded actor input queues backpressure each attachment forwarding worker.
#[cfg(test)]
const INPUT_CAPACITY: usize = 4;
const READ_CHUNK: usize = 16 * 1024;
const MAX_BUFFERED_WIRE: usize = MAX_FRAME_LEN + READ_CHUNK + 10;
#[cfg(all(test, feature = "remote"))]
#[path = "login_limit_tests.rs"]
mod login_limit_tests;
/// Reconnect pauses for a lost infraternal agent link, and how long a link must
/// live before a loss counts as fresh rather than as the same failure again.
const RECONNECT_FLOOR: Duration = Duration::from_millis(200);
const RECONNECT_CEILING: Duration = Duration::from_secs(30);
const STABLE_LINK: Duration = Duration::from_secs(10);

/// The error for a refused terminal open from the agent's reply `json`. A
/// known refusal reason passes through. A refusal envelope
/// (`"error":"terminal unavailable"`) whose reason this server does not know,
/// from a newer infraternal agent, becomes "could not start a shell, try
/// again" (`ResourceUnavailable`), never "offline": the host answered (J308
/// P3-3, #355). Anything else is a protocol error.
fn refused_open(json: &[u8]) -> AgentError {
    #[derive(serde::Deserialize)]
    struct Envelope<'a> {
        error: &'a str,
        reason: &'a str,
    }
    if json.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
        return AgentError::Rejected;
    }
    if let Ok(refusal) = serde_json::from_slice(json) {
        return AgentError::OpenRefused(refusal);
    }
    match serde_json::from_slice::<Envelope<'_>>(json) {
        Ok(envelope) if envelope.error == "terminal unavailable" && !envelope.reason.is_empty() => {
            AgentError::OpenRefused(
                infraternal_plugin_api::admission::OpenRefusal::ResourceUnavailable,
            )
        }
        _ => AgentError::Rejected,
    }
}

/// Why a device refused a `browser_peer.*` call, read from the `error` of its refusal
/// (`{"error":"permission"}`, ...). The browser mesh lease turns it into the reason it answers
/// with (#893, D422 as amended), so a refusal that is final, such as `permission`, is never
/// retried like a busy device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BrowserPeerRefusal {
    /// The device's login rules do not allow the account the shell would run as.
    Permission,
    /// The device is short of memory for another terminal.
    HostMemoryLow,
    /// A root device without systemd opens no person logins (D354).
    NoSystemd,
    /// The device could not find the account to open.
    NoLogin,
    /// The device could not check or reserve what a terminal needs; asking again may work.
    ResourceUnavailable,
    /// The device already carries as many browser links as it may.
    LinksFull,
    /// The device found the request malformed.
    Invalid,
}

impl BrowserPeerRefusal {
    /// Read a refusal from the JSON of a failed action, or `None` when its `error` is not
    /// one of the refusals above (any other failure stays a plain [`AgentError::Rejected`]).
    fn parse(json: &[u8]) -> Option<Self> {
        if json.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
            return None;
        }
        let reply: serde_json::Value = serde_json::from_slice(json).ok()?;
        Some(match reply.get("error")?.as_str()? {
            "permission" => Self::Permission,
            "host_memory_low" => Self::HostMemoryLow,
            "no_systemd" => Self::NoSystemd,
            "no_login" => Self::NoLogin,
            "resource_unavailable" => Self::ResourceUnavailable,
            "links_full" => Self::LinksFull,
            "invalid" => Self::Invalid,
            _ => return None,
        })
    }
}

/// Protocol or process failures are deliberately independent of user input and agent log output.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub(crate) enum AgentError {
    /// The embedded infraternal agent could not start or stopped unexpectedly.
    #[error("embedded infraternal agent is unavailable")]
    Unavailable,
    /// The embedded infraternal agent violated the shared wire contract.
    #[error("embedded infraternal agent sent an invalid protocol frame")]
    Protocol,
    /// The terminal action was rejected by the embedded infraternal agent.
    #[error("terminal action failed")]
    Rejected,
    /// A live browser publication grant stopped being usable before dispatch.
    #[error("publication removal was refused")]
    Governed(Refusal),
    /// The link already carries the most terminal streams it may (#562). The
    /// browser's attach is refused at once, instead of waiting for a reply the
    /// host will never send.
    #[error("terminal stream limit reached")]
    StreamLimit,
    /// A public terminal admission refusal; transport failures remain generic.
    #[error("terminal open refused")]
    OpenRefused(infraternal_plugin_api::admission::OpenRefusal),
    /// The remote peer did not negotiate a required transport capability.
    #[error("remote infraternal agent lacks a required capability")]
    #[cfg(feature = "remote")]
    Unsupported,
    /// A device refused an action with one of the refusals a browser mesh lease passes on
    /// (#893). Every other refused action stays [`AgentError::Rejected`].
    #[error("action refused by the device")]
    Refused(BrowserPeerRefusal),
}

/// Dimensions passed to the core terminal.open action.
#[derive(Clone, Copy, Debug, Serialize)]
pub(crate) struct TerminalSize {
    /// Character columns.
    pub cols: u16,
    /// Character rows.
    pub rows: u16,
    /// Pixel width.
    pub px_w: u16,
    /// Pixel height.
    pub px_h: u16,
}

/// Output returned by one attached terminal stream. Only tests read it: no production code
/// attaches to a terminal since the server relay went (#893, D422 as amended, D491).
#[derive(Debug)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "#893: only tests read leg-A terminal output")
)]
pub(crate) enum TerminalOutput {
    /// PTY bytes and their absolute offset.
    Output { out_seq: u64, bytes: Bytes },
    /// Repaint bytes valid at the given absolute offset.
    Snapshot { out_seq: u64, bytes: Bytes },
    /// Ordered, session-bound recovery or lifecycle notice.
    Event { event_json: Bytes },
    /// Highest input sequence written to the PTY.
    Ack { in_seq_acked: u64 },
    /// The shared host link is rebinding; keep this stream and its input writer.
    Reconnecting,
    /// The shared host link missed one reply but is kept: show that it may be
    /// reconnecting while live output, terminal replies and input keep flowing.
    /// Unlike `Reconnecting`, nothing is replaced and nothing is replayed [D300].
    LinkDoubt,
    /// The doubted host link answered again: clear only the `LinkDoubt`
    /// indicator. It never confirms a replay; replays own their fences [D300].
    Recovered,
    /// The server or infraternal agent retired one terminal stream with a safe reason.
    Closed {
        #[expect(dead_code, reason = "#893: only the removed relay close log read it")]
        who: CloseWho,
        code: u16,
        #[expect(dead_code, reason = "#893: only the removed relay close log read it")]
        reason: &'static str,
    },
}

/// A single client attachment to a terminal session owned by its host infraternal agent.
/// Test-only since the server relay went (#893): tests drive the leg-B engine through it.
#[cfg(test)]
pub(crate) struct TerminalAttachment {
    handle: AttachmentHandle,
    output: mpsc::Receiver<TerminalOutput>,
}

/// A cloneable attachment sender; its last drop detaches the leg-B stream. Test-only (#893).
#[cfg(test)]
#[derive(Clone)]
pub(crate) struct AttachmentHandle(Arc<AttachmentHandleInner>);

/// The shared state behind [`AttachmentHandle`]: its ids, input queue and Ack cursor.
#[cfg(test)]
struct AttachmentHandleInner {
    id: u64,
    stream_id: u32,
    input: mpsc::Sender<ForwardInput>,
    input_acked: watch::Receiver<u64>,
    commands: mpsc::Sender<Command>,
}

/// A fence completes only after all earlier frames reached the host command FIFO.
#[cfg(test)]
enum ForwardInput {
    Frame(Bytes),
    Fence(oneshot::Sender<()>),
}

#[cfg(test)]
impl AttachmentHandle {
    /// The server-opened, even-numbered leg-B stream corresponding to this client attachment.
    #[must_use]
    pub fn stream_id(&self) -> u32 {
        self.0.stream_id
    }

    /// Queue one complete leg-A muxed terminal frame for forwarding to leg B.
    pub async fn send_frame(&self, frame: Bytes) -> Result<(), AgentError> {
        let decoded = decode_muxed_frame(&frame).map_err(|_| AgentError::Protocol)?;
        if let Frame::Input { in_seq, bytes } = decoded.frame {
            let end = in_seq
                .checked_add(bytes.len() as u64)
                .ok_or(AgentError::Protocol)?;
            let mut acknowledged = self.0.input_acked.clone();
            // The absolute shim cursor supplies byte credit, including across path
            // replacement. Waiting here leaves the shared host actor runnable.
            while end.saturating_sub(*acknowledged.borrow_and_update()) > MAX_FRAME_LEN as u64 {
                acknowledged
                    .changed()
                    .await
                    .map_err(|_| AgentError::Unavailable)?;
            }
        }
        self.0
            .input
            .send(ForwardInput::Frame(frame))
            .await
            .map_err(|_| AgentError::Unavailable)
    }

    /// Wait until the input forwarder has put every preceding frame in the
    /// host command FIFO. The caller can then enqueue work behind those frames.
    pub(crate) async fn publish_queued_input(&self) -> Result<(), AgentError> {
        let (completed, fence) = oneshot::channel();
        self.0
            .input
            .send(ForwardInput::Fence(completed))
            .await
            .map_err(|_| AgentError::Unavailable)?;
        fence.await.map_err(|_| AgentError::Unavailable)
    }
}

#[cfg(test)]
impl Drop for AttachmentHandleInner {
    fn drop(&mut self) {
        let _ = self.commands.try_send(Command::Detach {
            attachment_id: self.id,
        });
    }
}

#[cfg(test)]
impl TerminalAttachment {
    /// Separate the cloneable input handle from its single output receiver.
    pub fn split(self) -> (AttachmentHandle, mpsc::Receiver<TerminalOutput>) {
        (self.handle, self.output)
    }
}

/// Full inventory availability from the infraternal agent, separate from session liveness.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SessionInventoryState {
    /// No agent census has arrived during this server run; subscribers must hide cached rows.
    Pending,
    /// The agent link dropped; cached rows cannot be offered until a fresh census arrives.
    Unavailable,
    /// Authoritative shim identities from one complete agent census.
    Available(Arc<[[u8; 16]]>),
}

/// One session a device reported ended (`terminal.session.ended`, contracts/wire.md).
/// Carries only the session id and whether it was taken down rather than ended
/// by its program; never an exit status (D475).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SessionEnd {
    /// The session id.
    pub(crate) id: [u8; 16],
    /// True when the session was retired or its shim died without a saved
    /// ended record; only `false` may lead to a "command finished" notification.
    pub(crate) retired: bool,
}

/// Reports one actor buffers for each slow receiver; matches the device's own
/// ended-report queue (`ENDED_QUEUE` in the infraternal agent's lifecycle).
const SESSION_ENDS: usize = 128;

/// Bounded command sender for the embedded agent actor.
#[derive(Clone)]
pub(crate) struct EmbeddedAgent {
    commands: mpsc::Sender<Command>,
    #[cfg(feature = "remote")]
    cleanup: mpsc::UnboundedSender<Retirement>,
    changes: tokio::sync::watch::Receiver<()>,
    restarts: tokio::sync::watch::Receiver<()>,
    #[cfg(feature = "mesh")]
    relay_wakes: tokio::sync::broadcast::Sender<infraternal_protocol::RelayWake>,
    /// Browser mesh links this host's infraternal agent accepted, by link (#580).
    #[cfg(all(feature = "remote", feature = "mesh"))]
    browser_links: BrowserLinks,
    /// The next test attachment's id (#893: only tests attach).
    #[cfg(test)]
    next_attachment_id: Arc<AtomicU64>,
    session_inventory: watch::Sender<SessionInventoryState>,
    /// `infraternal windows` requests from the host's sessions (D493), for [`crate::windows`].
    window_requests: tokio::sync::broadcast::Sender<Bytes>,
    /// Sessions the host's infraternal agent reported ended, after the actor
    /// checked them against its latest census (#893, #770). See [`SessionEnd`].
    session_ends: tokio::sync::broadcast::Sender<SessionEnd>,
    /// What the host's infraternal agent said about itself in its latest Hello:
    /// its OS ("macOS" or "Linux") and whether its enrollment has the server's
    /// direct address. `None` before a Hello, for the server itself and for
    /// older agents.
    #[cfg(feature = "remote")]
    reported_os: watch::Sender<Option<infraternal_agent::host_os::Reported>>,
    /// The capability bits of the latest Hello from this host's infraternal agent
    /// (`infraternal_plugin_api::channel`). Zero before a Hello, and always zero for the
    /// server's own embedded agent, which ends no browser mesh peers (#893).
    peer_caps: Arc<AtomicU64>,
}

/// Weak retirement routing never keeps a remote infraternal agent actor alive.
#[cfg(feature = "remote")]
#[derive(Clone)]
pub(crate) struct WeakEmbeddedAgent {
    commands: mpsc::WeakSender<Command>,
    cleanup: mpsc::WeakUnboundedSender<Retirement>,
}

/// One login revocation for the actor's cleanup lane, and where its result goes.
#[cfg(feature = "remote")]
struct Retirement {
    person: uuid::Uuid,
    /// Whether the person's access report (D356) is wanted; a host removal
    /// does not want it (D398).
    report: bool,
    reply: oneshot::Sender<Result<Revoked, AgentError>>,
}

/// A confirmed login revocation, with D356's report of the person's access
/// files (already bounded). A reply without one is an agent older than D356.
#[cfg(feature = "remote")]
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Revoked {
    /// The host's report; every decoded reply has one (an older agent's says
    /// so). `None` only in test fixtures that confirm without a reply.
    pub(crate) report: Option<crate::access_report::AccessReport>,
}
#[cfg(feature = "remote")]
impl WeakEmbeddedAgent {
    /// Call an action on the host's infraternal agent while its actor still runs.
    /// Holding the weak handle never keeps the actor alive.
    pub(crate) async fn call(
        &self,
        action_id: &str,
        input_json: Vec<u8>,
    ) -> Result<Vec<u8>, AgentError> {
        let commands = self.commands.upgrade().ok_or(AgentError::Unavailable)?;
        let (reply, result) = oneshot::channel();
        commands
            .send(Command::Call {
                action_id: action_id.to_owned(),
                input_json,
                reply: ActionReply {
                    reply,
                    publication: None,
                },
            })
            .await
            .map_err(|_| AgentError::Unavailable)?;
        drop(commands);
        result.await.map_err(|_| AgentError::Unavailable)?
    }

    /// Revoke `person`'s login on this host through the cleanup lane, and
    /// return the host's confirmation with its D356 report when `report` asks
    /// for one. A host removal passes `false` (D398): the agent then scans
    /// nothing, and whatever it sends is ignored, so no report exists.
    pub(crate) async fn revoke_login(
        &self,
        person: uuid::Uuid,
        report: bool,
    ) -> Result<Revoked, AgentError> {
        // Retain actor lifetime, but never acquire ordinary queue capacity.
        let _lifetime = self.commands.upgrade().ok_or(AgentError::Unavailable)?;
        let sender = self.cleanup.upgrade().ok_or(AgentError::Unavailable)?;
        let (reply, result) = oneshot::channel();
        sender
            .send(Retirement {
                person,
                report,
                reply,
            })
            .map_err(|_| AgentError::Unavailable)?;
        let revoked = result.await.map_err(|_| AgentError::Unavailable)??;
        Ok(if report { revoked } else { Revoked::default() })
    }
}

impl EmbeddedAgent {
    #[cfg(feature = "remote")]
    pub(crate) fn downgrade(&self) -> WeakEmbeddedAgent {
        WeakEmbeddedAgent {
            commands: self.commands.downgrade(),
            cleanup: self.cleanup.downgrade(),
        }
    }

    /// Private notifications from this actor's authenticated peer.
    #[cfg(feature = "mesh")]
    pub(crate) fn relay_wakes(
        &self,
    ) -> tokio::sync::broadcast::Receiver<infraternal_protocol::RelayWake> {
        self.relay_wakes.subscribe()
    }

    /// Offer a one-way wake. A busy or absent peer must not delay the sender.
    #[cfg(feature = "mesh")]
    pub(crate) fn offer_relay_wake(&self, wake: infraternal_protocol::RelayWake) {
        let _ = self.commands.try_send(Command::RelayWake(wake));
    }

    /// Receive the node's datagrams for browser `link` until the link or the agent connection
    /// ends (#580). A second registration of the same link replaces the first.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    pub(crate) fn browser_link(&self, link: u32) -> mpsc::Receiver<Vec<u8>> {
        self.browser_links.register(link)
    }

    /// Forget browser `link`; its receiver ends.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    pub(crate) fn forget_browser_link(&self, link: u32) {
        self.browser_links.forget(link);
    }

    /// Whether browser `link` is still registered with this agent (tests only: a link the
    /// coordinator ended must have been forgotten).
    #[cfg(all(test, feature = "remote", feature = "mesh"))]
    pub(crate) fn has_browser_link(&self, link: u32) -> bool {
        self.browser_links.table().contains_key(&link)
    }

    /// Send one browser datagram to the node's `link`, waiting for queue room: leg B is ordered
    /// and reliable, so this path never drops a datagram it accepted.
    ///
    /// # Errors
    /// Reports an agent that is gone.
    #[cfg(all(feature = "remote", feature = "mesh"))]
    pub(crate) async fn send_browser_datagram(
        &self,
        link: u32,
        bytes: Vec<u8>,
    ) -> Result<(), AgentError> {
        self.commands
            .send(Command::BrowserPeer(link, bytes))
            .await
            .map_err(|_| AgentError::Unavailable)
    }

    pub(crate) fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        let mut changes = self.changes.clone();
        changes.borrow_and_update();
        changes
    }

    /// Subscribe to future embedded infraternal agent process replacements.
    pub(crate) fn restarts(&self) -> tokio::sync::watch::Receiver<()> {
        let mut restarts = self.restarts.clone();
        restarts.borrow_and_update();
        restarts
    }

    /// Start the on-demand agent supervisor for the server's own executable.
    #[cfg(test)]
    pub fn spawn(executable: PathBuf) -> Self {
        Self::spawn_inner(executable, None, None, None, None, ChildGrants::default())
    }

    /// Give the embedded node its coordinator hostname before it restores DNS, and its host
    /// identity folder so it is a roster host like any other (U5, #801, D436).
    ///
    /// `session_state` is the folder the child keeps its sessions in (its `--state`). The
    /// unprivileged system server passes `<data>/sessions`, because it has no root runtime
    /// folder (D436, #892); `None` keeps the child's default. `grants` is what every child
    /// this supervisor starts is handed besides (see [`ChildGrants`]).
    pub(crate) fn spawn_for_server(
        executable: PathBuf,
        mesh_state: Option<PathBuf>,
        identity: Option<crate::server_host::ServerHost>,
        session_state: Option<PathBuf>,
        mesh_server_host: String,
        grants: ChildGrants,
    ) -> Self {
        Self::spawn_inner(
            executable,
            mesh_state,
            identity,
            session_state,
            Some(mesh_server_host),
            grants,
        )
    }

    /// Build the on-demand supervisor with its optional Mesh-only state path, host identity and
    /// session state path.
    fn spawn_inner(
        executable: PathBuf,
        mesh_state: Option<PathBuf>,
        identity: Option<crate::server_host::ServerHost>,
        session_state: Option<PathBuf>,
        mesh_server_host: Option<String>,
        grants: ChildGrants,
    ) -> Self {
        let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
        #[cfg(feature = "remote")]
        let (cleanup, cleanup_rx) = mpsc::unbounded_channel();
        let (changes, notice) = tokio::sync::watch::channel(());
        let (restarts, restart_notice) = tokio::sync::watch::channel(());
        let (session_inventory, _) = watch::channel(SessionInventoryState::Pending);
        let window_requests = tokio::sync::broadcast::channel(8).0;
        let session_ends = tokio::sync::broadcast::channel(SESSION_ENDS).0;
        #[cfg(all(feature = "remote", feature = "mesh"))]
        let browser_links = BrowserLinks::default();
        #[cfg(feature = "mesh")]
        let (relay_wakes, _) = tokio::sync::broadcast::channel(8);
        tokio::spawn(run_actor(
            Source::Embedded {
                executable,
                mesh_state,
                identity,
                session_state,
                mesh_server_host,
                grants,
                initial: None,
                slot: child_slot(),
            },
            receiver,
            #[cfg(feature = "remote")]
            cleanup_rx,
            changes,
            restarts,
            session_inventory.clone(),
            #[cfg(feature = "mesh")]
            relay_wakes.clone(),
            window_requests.clone(),
            session_ends.clone(),
            #[cfg(all(feature = "remote", feature = "mesh"))]
            browser_links.clone(),
        ));
        Self {
            commands,
            #[cfg(feature = "remote")]
            cleanup,
            changes: notice,
            restarts: restart_notice,
            #[cfg(test)]
            next_attachment_id: Arc::new(AtomicU64::new(1)),
            session_inventory,
            window_requests,
            session_ends,
            #[cfg(feature = "mesh")]
            relay_wakes,
            #[cfg(all(feature = "remote", feature = "mesh"))]
            browser_links,
            #[cfg(feature = "remote")]
            reported_os: watch::channel(None).0,
            peer_caps: Arc::default(),
        }
    }

    /// Fail the unused embedded route in remote-only fixtures; fallback must not create local PTYs.
    #[cfg(all(test, feature = "remote"))]
    pub(crate) fn unavailable() -> Self {
        let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
        #[cfg(feature = "remote")]
        let (cleanup, cleanup_rx) = mpsc::unbounded_channel();
        let (_changes, notice) = tokio::sync::watch::channel(());
        let (_restarts, restart_notice) = tokio::sync::watch::channel(());
        drop(receiver);
        #[cfg(feature = "remote")]
        drop(cleanup_rx);
        let (session_inventory, _) = watch::channel(SessionInventoryState::Pending);
        let window_requests = tokio::sync::broadcast::channel(8).0;
        let session_ends = tokio::sync::broadcast::channel(SESSION_ENDS).0;
        #[cfg(all(feature = "remote", feature = "mesh"))]
        let browser_links = BrowserLinks::default();
        #[cfg(feature = "mesh")]
        let (relay_wakes, _) = tokio::sync::broadcast::channel(8);
        Self {
            commands,
            #[cfg(feature = "remote")]
            cleanup,
            changes: notice,
            restarts: restart_notice,
            #[cfg(test)]
            next_attachment_id: Arc::new(AtomicU64::new(1)),
            session_inventory,
            window_requests,
            session_ends,
            #[cfg(feature = "mesh")]
            relay_wakes,
            #[cfg(all(feature = "remote", feature = "mesh"))]
            browser_links,
            reported_os: watch::channel(None).0,
            peer_caps: Arc::default(),
        }
    }

    /// Reuse the terminal actor for an enrolled host; only admitted listeners supply links.
    #[cfg(feature = "remote")]
    pub(crate) fn remote(uid: u32) -> (Self, mpsc::Sender<RemoteLink>) {
        let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
        #[cfg(feature = "remote")]
        let (cleanup, cleanup_rx) = mpsc::unbounded_channel();
        let (changes, notice) = tokio::sync::watch::channel(());
        let (restarts, restart_notice) = tokio::sync::watch::channel(());
        let (accepts, incoming) = mpsc::channel(1);
        let (session_inventory, _) = watch::channel(SessionInventoryState::Pending);
        let window_requests = tokio::sync::broadcast::channel(8).0;
        let session_ends = tokio::sync::broadcast::channel(SESSION_ENDS).0;
        #[cfg(all(feature = "remote", feature = "mesh"))]
        let browser_links = BrowserLinks::default();
        #[cfg(feature = "mesh")]
        let (relay_wakes, _) = tokio::sync::broadcast::channel(8);
        let (reported_os, _) = watch::channel(None);
        let peer_caps = Arc::new(AtomicU64::new(0));
        tokio::spawn(run_actor(
            Source::Remote {
                incoming,
                uid,
                pending: None,
                reported_os: reported_os.clone(),
                peer_caps: Arc::clone(&peer_caps),
            },
            receiver,
            #[cfg(feature = "remote")]
            cleanup_rx,
            changes,
            restarts,
            session_inventory.clone(),
            #[cfg(feature = "mesh")]
            relay_wakes.clone(),
            window_requests.clone(),
            session_ends.clone(),
            #[cfg(all(feature = "remote", feature = "mesh"))]
            browser_links.clone(),
        ));
        (
            Self {
                commands,
                #[cfg(feature = "remote")]
                cleanup,
                changes: notice,
                restarts: restart_notice,
                #[cfg(test)]
                next_attachment_id: Arc::new(AtomicU64::new(1)),
                session_inventory,
                window_requests,
                session_ends,
                #[cfg(feature = "mesh")]
                relay_wakes,
                #[cfg(all(feature = "remote", feature = "mesh"))]
                browser_links,
                reported_os,
                peer_caps,
            },
            accepts,
        )
    }

    /// Observe the currently greeted route without opening or replaying any remote work.
    #[cfg(all(feature = "remote", feature = "ssh"))]
    pub(crate) async fn installed_route(&self) -> Result<bool, AgentError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::InstalledRoute(reply))
            .await
            .map_err(|_| AgentError::Unavailable)?;
        result.await.map_err(|_| AgentError::Unavailable)
    }
    /// The secondary joins this actor only after enrolled identity admission.
    #[cfg(feature = "remote")]
    pub(crate) async fn prime(&self, link: RemoteLink) -> Result<(), AgentError> {
        let mut admission = link.priming_admission();
        let (reply, receive) = oneshot::channel();
        self.commands
            .try_send(Command::Prime {
                link: Box::new(link),
                reply,
            })
            .map_err(|_| AgentError::Unavailable)?;
        let result = tokio::time::timeout(Duration::from_secs(5), receive)
            .await
            .map_err(|_| AgentError::Unavailable)?
            .map_err(|_| AgentError::Unavailable)?;
        admission.admitted = result.is_ok();
        result
    }

    /// Component shutdown retires SSH fallback without ending installed transports.
    #[cfg(all(feature = "remote", feature = "ssh"))]
    pub(crate) async fn retire_ssh(&self) -> Result<(), AgentError> {
        let (reply, retired) = oneshot::channel();
        tokio::time::timeout(Duration::from_secs(10), async {
            self.commands
                .send(Command::RetireSsh(reply))
                .await
                .map_err(|_| AgentError::Unavailable)?;
            retired.await.map_err(|_| AgentError::Unavailable)
        })
        .await
        .map_err(|_| AgentError::Unavailable)?
    }

    /// A bounded control call shares the existing id allocator and reply dispatcher.
    #[cfg(feature = "remote")]
    pub(crate) async fn control_call(
        &self,
        action: &'static str,
        json: Vec<u8>,
    ) -> Result<Vec<u8>, AgentError> {
        if json.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON {
            return Err(AgentError::Rejected);
        }
        let (reply, result) = oneshot::channel();
        tokio::time::timeout(Duration::from_secs(5), async {
            self.commands
                .send(Command::Control {
                    action,
                    json,
                    reply,
                })
                .await
                .map_err(|_| AgentError::Unavailable)?;
            result.await.map_err(|_| AgentError::Unavailable)?
        })
        .await
        .map_err(|_| AgentError::Unavailable)?
    }

    /// Close the old identity stream after its candidate certificate was durably acknowledged.
    #[cfg(feature = "remote")]
    pub(crate) async fn retire_connection(&self) -> Result<(), AgentError> {
        let (reply, retired) = oneshot::channel();
        tokio::time::timeout(Duration::from_secs(5), async {
            self.commands
                .send(Command::RetireConnection(reply))
                .await
                .map_err(|_| AgentError::Unavailable)?;
            retired.await.map_err(|_| AgentError::Unavailable)
        })
        .await
        .map_err(|_| AgentError::Unavailable)?
    }
    /// Open a terminal on the embedded infraternal agent's host (legacy fixtures).
    #[cfg_attr(not(test), allow(dead_code))]
    pub async fn open(&self, size: TerminalSize) -> Result<[u8; 16], AgentError> {
        self.open_metadata(size, None)
            .await
            .map(|opened| opened.session_id)
    }

    /// Open for the authenticated person using an account name resolved by the server.
    #[allow(dead_code)] // Compatibility adapter for id-only trusted callers.
    pub async fn open_for(
        &self,
        size: TerminalSize,
        person: uuid::Uuid,
        account: Option<String>,
        grant: LoginGrant,
    ) -> Result<[u8; 16], AgentError> {
        self.open_for_with_metadata(size, person, account, grant)
            .await
            .map(|opened| opened.session_id)
    }

    /// Preserve the host's resolved account and fallback note for the terminal window.
    /// `grant` is the person's login access on this host; the infraternal
    /// agent opens nothing it does not allow (D235 Q14).
    pub async fn open_for_with_metadata(
        &self,
        size: TerminalSize,
        person: uuid::Uuid,
        account: Option<String>,
        grant: LoginGrant,
    ) -> Result<TerminalOpened, AgentError> {
        self.open_metadata(
            size,
            Some(PersonLogin {
                person,
                account,
                grant,
            }),
        )
        .await
    }
    /// Ask the device to open a terminal of `size`, optionally for a person's login, and return
    /// what it opened or the device's refusal.
    async fn open_metadata(
        &self,
        size: TerminalSize,
        login: Option<PersonLogin>,
    ) -> Result<TerminalOpened, AgentError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::Open { size, login, reply })
            .await
            .map_err(|_| AgentError::Unavailable)?;
        result.await.map_err(|_| AgentError::Unavailable)?
    }
    /// Prepare one person's host login in advance without starting a terminal.
    #[cfg_attr(not(feature = "ssh"), allow(dead_code))]
    pub async fn prepare_login(
        &self,
        person: uuid::Uuid,
        account: Option<String>,
        grant: LoginGrant,
    ) -> Result<(), AgentError> {
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::PrepareLogin {
                login: PersonLogin {
                    person,
                    account,
                    grant,
                },
                reply,
            })
            .await
            .map_err(|_| AgentError::Unavailable)?;
        result.await.map_err(|_| AgentError::Unavailable)??;
        Ok(())
    }

    /// Apply a passed enrollment's explicit login restore and require the host's durable receipt.
    #[cfg(all(feature = "remote", any(feature = "mesh", feature = "ssh", test)))]
    pub(crate) async fn restore_login(&self, person: uuid::Uuid) -> Result<(), AgentError> {
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Restored {
            restored: bool,
        }
        let input = serde_json::to_vec(&serde_json::json!({"person": person}))
            .map_err(|_| AgentError::Rejected)?;
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.call("terminal.login.restore".into(), input),
        )
        .await
        .map_err(|_| AgentError::Unavailable)??;
        if reply.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{')
            && serde_json::from_slice::<Restored>(&reply).is_ok_and(|reply| reply.restored)
        {
            Ok(())
        } else {
            Err(AgentError::Unavailable)
        }
    }

    /// Calls one bounded action declared by the embedded agent's plugin registry.
    pub async fn call(
        &self,
        action_id: String,
        input_json: Vec<u8>,
    ) -> Result<Vec<u8>, AgentError> {
        self.call_with_publication_admission(action_id, input_json, None)
            .await
    }

    /// Preserve the caller-verified publication token until the actor is about to send the mutation.
    pub(crate) async fn call_with_publication_admission(
        &self,
        action_id: String,
        input_json: Vec<u8>,
        publication: Option<CheckedPublication>,
    ) -> Result<Vec<u8>, AgentError> {
        if action_id.len() > 128 || input_json.len() > infraternal_plugin_api::MAX_ACTION_BYTES {
            if let Some(checked) = publication {
                checked
                    .admission
                    .finish(Err("publish removal failed"))
                    .await;
            }
            return Err(AgentError::Rejected);
        }
        let (reply, result) = oneshot::channel();
        if let Err(error) = self
            .commands
            .send(Command::Call {
                action_id,
                input_json,
                reply: ActionReply { reply, publication },
            })
            .await
        {
            if let Command::Call { reply, .. } = error.0 {
                reply.finish(Err(AgentError::Unavailable));
            }
            return Err(AgentError::Unavailable);
        }
        result.await.map_err(|_| AgentError::Unavailable)?
    }

    /// Calls one of the rootless infraternal agent's `privilege.*` actions of
    /// a root upgrade (D376, #399).
    ///
    /// Separate from [`Self::call`] because `privilege.pump` carries relay
    /// bytes (install steps and the payload) and so needs up to
    /// [`PRIVILEGE_INPUT_BYTES`]; every other action keeps the 8 KiB bound.
    /// The infraternal agent routes these outside its plugin worker.
    #[cfg(feature = "remote")]
    pub(crate) async fn privilege_call(
        &self,
        action_id: &'static str,
        input_json: Vec<u8>,
    ) -> Result<Vec<u8>, AgentError> {
        if !action_id.starts_with("privilege.") || input_json.len() > PRIVILEGE_INPUT_BYTES {
            return Err(AgentError::Rejected);
        }
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::Call {
                action_id: action_id.to_owned(),
                input_json,
                reply: ActionReply {
                    reply,
                    publication: None,
                },
            })
            .await
            .map_err(|_| AgentError::Unavailable)?;
        result.await.map_err(|_| AgentError::Unavailable)?
    }

    /// Stand in for an agent census in tests of code that reads it.
    #[cfg(all(test, feature = "remote", feature = "ssh"))]
    pub(crate) fn set_session_inventory_for_test(&self, state: SessionInventoryState) {
        self.session_inventory.send_replace(state);
    }

    /// Watch the latest authoritative live-shim set reported by this infraternal agent.
    pub(crate) fn session_inventory(&self) -> watch::Receiver<SessionInventoryState> {
        self.session_inventory.subscribe()
    }

    /// Future `infraternal windows` requests sent by this host's infraternal agent.
    #[cfg_attr(not(feature = "remote"), allow(dead_code))]
    pub(crate) fn window_requests(&self) -> tokio::sync::broadcast::Receiver<Bytes> {
        self.window_requests.subscribe()
    }

    /// Sessions this link's infraternal agent reported ended and its latest
    /// census no longer lists (`terminal.session.ended`, #893, #770). A slow
    /// receiver that lags loses the oldest reports: each costs only one
    /// "command finished" notification, never a row, which the census retires.
    pub(crate) fn session_ends(&self) -> tokio::sync::broadcast::Receiver<SessionEnd> {
        self.session_ends.subscribe()
    }

    /// The capability bits the host's infraternal agent offered in its latest Hello
    /// (`infraternal_plugin_api::channel`). The browser mesh lease and pin check
    /// `BROWSER_PEER_CAPABILITY` here, and setup's readiness check
    /// `DEVICE_READINESS_CAPABILITY`, before they ask the device anything (#893). Zero
    /// before the first Hello and for the server's own embedded agent.
    #[cfg_attr(
        not(all(feature = "remote", any(feature = "mesh", feature = "ssh"))),
        allow(dead_code)
    )]
    pub(crate) fn peer_capabilities(&self) -> u64 {
        self.peer_caps.load(Ordering::Acquire)
    }

    /// Pretend the host's agent offered `caps` in its Hello, for fixtures whose fake agent
    /// is not a remote link (the browser mesh lease, and setup's readiness check, #893).
    #[cfg(all(test, feature = "remote", any(feature = "mesh", feature = "ssh")))]
    pub(crate) fn with_peer_capabilities(self, caps: u64) -> Self {
        self.peer_caps.store(caps, Ordering::Release);
        self
    }

    /// The OS the host's infraternal agent named in its latest Hello, if it named one.
    #[cfg(feature = "remote")]
    pub(crate) fn reported_os(&self) -> Option<&'static str> {
        self.reported_os.borrow().map(|reported| reported.os)
    }

    /// True when the host's latest Hello said its enrollment has no direct
    /// server address, so it links only over HTTPS and can never open App
    /// Windows lanes until it is added again (#146, D349). False when it has
    /// the address, before a Hello, and for agents that do not say.
    #[cfg(feature = "remote")]
    pub(crate) fn lacks_direct_endpoint(&self) -> bool {
        self.reported_os
            .borrow()
            .is_some_and(|reported| !reported.direct_endpoint)
    }

    /// Attach one stream to a terminal session and ask for replay from its last offsets.
    /// The host actor reports liveness for the shared link while the stream is attached.
    /// Test-only (#893): no production code attaches since the server relay went.
    #[cfg(test)]
    pub async fn attach(
        &self,
        session_id: [u8; 16],
        last_out_seq: u64,
        last_in_seq: u64,
        stream_id: u32,
    ) -> Result<TerminalAttachment, AgentError> {
        self.attach_session(session_id, last_out_seq, last_in_seq, stream_id)
            .await
    }

    /// Attach one terminal stream and carry its cursor and credit state into the actor.
    #[cfg(test)]
    async fn attach_session(
        &self,
        session_id: [u8; 16],
        last_out_seq: u64,
        last_in_seq: u64,
        stream_id: u32,
    ) -> Result<TerminalAttachment, AgentError> {
        let (output_tx, output) = mpsc::channel(OUTPUT_QUEUE_SLOTS);
        let (input, input_rx) = mpsc::channel(INPUT_CAPACITY);
        let (input_credit, input_acked) = watch::channel(last_in_seq);
        let id = self
            .next_attachment_id
            .fetch_add(1, Ordering::Relaxed)
            .max(1);
        let (reply, result) = oneshot::channel();
        self.commands
            .send(Command::Attach {
                id,
                session_id,
                stream_id,
                last_out_seq,
                last_in_seq,
                output: output_tx,
                input_credit,
                reply,
            })
            .await
            .map_err(|_| AgentError::Unavailable)?;
        let (id, stream_id) = result.await.map_err(|_| AgentError::Unavailable)??;
        let command_tx = self.commands.clone();
        tokio::spawn(async move {
            forward_inputs(id, input_rx, command_tx).await;
        });
        Ok(TerminalAttachment {
            handle: AttachmentHandle(Arc::new(AttachmentHandleInner {
                id,
                stream_id,
                input,
                input_acked,
                commands: self.commands.clone(),
            })),
            output,
        })
    }

    /// Hold this fixture's dispatcher so callers can enqueue independently.
    #[cfg(test)]
    pub(crate) async fn pause_test_dispatch(&self) -> oneshot::Sender<()> {
        let (entered, reached) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        assert!(
            self.commands
                .send(Command::TestDispatchBarrier { entered, resume })
                .await
                .is_ok()
        );
        assert!(reached.await.is_ok());
        release
    }

    /// Observe queued work while the fixture's dispatcher is held.
    #[cfg(test)]
    pub(crate) fn has_queued_test_command(&self) -> bool {
        self.commands.capacity() < self.commands.max_capacity()
    }

    /// Build an embedded supervisor around an already-connected test socket.
    #[cfg(test)]
    pub(crate) fn from_test_socket(stream: UnixStream) -> Self {
        let (commands, receiver) = mpsc::channel(COMMAND_CAPACITY);
        #[cfg(feature = "remote")]
        let (cleanup, cleanup_rx) = mpsc::unbounded_channel();
        let (changes, notice) = tokio::sync::watch::channel(());
        let (restarts, restart_notice) = tokio::sync::watch::channel(());
        let (session_inventory, _) = watch::channel(SessionInventoryState::Pending);
        let window_requests = tokio::sync::broadcast::channel(8).0;
        let session_ends = tokio::sync::broadcast::channel(SESSION_ENDS).0;
        #[cfg(all(feature = "remote", feature = "mesh"))]
        let browser_links = BrowserLinks::default();
        #[cfg(feature = "mesh")]
        let (relay_wakes, _) = tokio::sync::broadcast::channel(8);
        tokio::spawn(run_actor(
            Source::Embedded {
                executable: PathBuf::new(),
                mesh_state: None,
                identity: None,
                session_state: None,
                mesh_server_host: None,
                grants: ChildGrants::default(),
                initial: Some(stream),
                slot: child_slot(),
            },
            receiver,
            #[cfg(feature = "remote")]
            cleanup_rx,
            changes,
            restarts,
            session_inventory.clone(),
            #[cfg(feature = "mesh")]
            relay_wakes.clone(),
            window_requests.clone(),
            session_ends.clone(),
            #[cfg(all(feature = "remote", feature = "mesh"))]
            browser_links.clone(),
        ));
        Self {
            commands,
            #[cfg(feature = "remote")]
            cleanup,
            changes: notice,
            restarts: restart_notice,
            #[cfg(test)]
            next_attachment_id: Arc::new(AtomicU64::new(1)),
            session_inventory,
            window_requests,
            session_ends,
            #[cfg(feature = "mesh")]
            relay_wakes,
            #[cfg(all(feature = "remote", feature = "mesh"))]
            browser_links,
            #[cfg(feature = "remote")]
            reported_os: watch::channel(None).0,
            peer_caps: Arc::default(),
        }
    }
}

/// One person's login on a host: the account the server prefers and the
/// login access grant the host checks the opened account against.
struct PersonLogin {
    person: uuid::Uuid,
    account: Option<String>,
    grant: LoginGrant,
}

/// A request to the embedded agent actor, answered on its own reply channel.
enum Command {
    /// Pause test dispatch inside the embedded actor so callers can enqueue work deterministically.
    #[cfg(test)]
    TestDispatchBarrier {
        entered: oneshot::Sender<()>,
        resume: oneshot::Receiver<()>,
    },
    #[cfg(feature = "mesh")]
    RelayWake(infraternal_protocol::RelayWake),
    /// One browser mesh datagram for the node's link (#580).
    #[cfg(all(feature = "remote", feature = "mesh"))]
    BrowserPeer(u32, Vec<u8>),
    #[cfg(all(feature = "remote", feature = "ssh"))]
    InstalledRoute(oneshot::Sender<bool>),
    #[cfg(all(feature = "remote", feature = "ssh"))]
    RetireSsh(oneshot::Sender<()>),
    #[cfg(feature = "remote")]
    Prime {
        link: Box<RemoteLink>,
        reply: oneshot::Sender<Result<(), AgentError>>,
    },
    #[cfg(feature = "remote")]
    Control {
        action: &'static str,
        json: Vec<u8>,
        reply: oneshot::Sender<Result<Vec<u8>, AgentError>>,
    },
    #[cfg(feature = "remote")]
    RetireConnection(oneshot::Sender<()>),
    Open {
        size: TerminalSize,
        login: Option<PersonLogin>,
        reply: oneshot::Sender<Result<TerminalOpened, AgentError>>,
    },
    PrepareLogin {
        login: PersonLogin,
        reply: oneshot::Sender<Result<Vec<u8>, AgentError>>,
    },
    #[cfg(feature = "remote")]
    RevokeLogin {
        person: uuid::Uuid,
        report: bool,
        reply: oneshot::Sender<Result<Revoked, AgentError>>,
    },
    Call {
        action_id: String,
        input_json: Vec<u8>,
        reply: ActionReply,
    },
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "#893: only test attachments send it")
    )]
    Attach {
        id: u64,
        session_id: [u8; 16],
        stream_id: u32,
        last_out_seq: u64,
        last_in_seq: u64,
        output: mpsc::Sender<TerminalOutput>,
        input_credit: watch::Sender<u64>,
        reply: oneshot::Sender<Result<(u64, u32), AgentError>>,
    },
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "#893: only test attachments send it")
    )]
    Input { attachment_id: u64, frame: Bytes },
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "#893: only test attachments send it")
    )]
    Reply {
        attachment_id: u64,
        query_seq: u64,
        bytes: Bytes,
        expires: std::time::Instant,
    },
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "#893: only test attachments send it")
    )]
    Detach { attachment_id: u64 },
}

/// The host-link actor's state for one browser attachment: its cursors, retained unacknowledged
/// input, granted output credit, and the byte-bounded queue its output goes to.
struct AttachmentState {
    session_id: [u8; 16],
    stream_id: u32,
    last_out_seq: u64,
    last_in_seq: u64,
    last_input_end: u64,
    // Retained bytes span [last_in_seq, last_input_end); only a shim Ack releases them.
    // Allocate on input, cap at one protocol frame, and free after a full Ack.
    unacknowledged: BytesMut,
    input_credit: watch::Sender<u64>,
    credit: u64,
    awaiting_ack: bool,
    // Initial attachment stays cut-through; only replacement orders replay behind an Ack.
    replaying: bool,
    // Every send goes through the byte-bounded queue so its ledger sees each item.
    output: OutputQueue,
}

enum Peer {
    Local {
        reader: OwnedReadHalf,
        writer: OwnedWriteHalf,
    },
    #[cfg(feature = "remote")]
    Remote(Arc<RemoteLink>),
}

/// Describes how the server supervisor reconnects to an embedded or remote child.
enum Source {
    /// Already-greeted fixture links expose actor retry policy under a paused clock.
    #[cfg(test)]
    Fixture {
        connections: std::collections::VecDeque<AgentConnection>,
        attempts: mpsc::UnboundedSender<tokio::time::Instant>,
    },
    Embedded {
        executable: PathBuf,
        mesh_state: Option<PathBuf>,
        /// The server host's identity folder and installation ID (U5, #801).
        identity: Option<crate::server_host::ServerHost>,
        /// The child's `--state` session folder; `None` keeps its default (D436, #892).
        session_state: Option<PathBuf>,
        /// Coordinator hostname from the validated public origin.
        mesh_server_host: Option<String>,
        /// What each child is handed besides; a respawn hands it again (D436, #892).
        grants: ChildGrants,
        initial: Option<UnixStream>,
        /// One permit: the embedded child that may run now (#562). See [`child_slot`].
        slot: Arc<Semaphore>,
    },
    #[cfg(feature = "remote")]
    Remote {
        incoming: mpsc::Receiver<RemoteLink>,
        uid: u32,
        pending: Option<Box<RemoteLink>>,
        /// Where each greeted link publishes the OS its agent named (#146).
        reported_os: watch::Sender<Option<infraternal_agent::host_os::Reported>>,
        /// Where each greeted link publishes its agent's Hello capabilities (#893).
        peer_caps: Arc<AtomicU64>,
    },
}

impl Source {
    /// Open the next child connection, consuming the inherited socket on first use.
    /// # Errors
    /// Returns unavailable when the child process or remote channel cannot connect.
    async fn connect(&mut self) -> Result<AgentConnection, AgentError> {
        match self {
            #[cfg(test)]
            Self::Fixture {
                connections,
                attempts,
            } => {
                attempts
                    .send(tokio::time::Instant::now())
                    .map_err(|_| AgentError::Unavailable)?;
                connections.pop_front().ok_or(AgentError::Unavailable)
            }
            Self::Embedded {
                executable,
                mesh_state,
                identity,
                session_state,
                mesh_server_host,
                grants,
                initial,
                slot,
            } => {
                connect_agent(
                    executable,
                    initial.take(),
                    mesh_state.as_deref(),
                    identity.as_ref(),
                    session_state.as_deref(),
                    mesh_server_host.as_deref(),
                    grants,
                    slot,
                )
                .await
            }
            #[cfg(feature = "remote")]
            Self::Remote {
                incoming,
                uid,
                pending,
                reported_os,
                peer_caps,
            } => {
                let link = if let Some(link) = pending.take() {
                    *link
                } else {
                    incoming.recv().await.ok_or(AgentError::Unavailable)?
                };
                connect_remote(link, *uid, reported_os, peer_caps).await
            }
        }
    }
    async fn replacement(&mut self) -> Option<RemoteLink> {
        match self {
            #[cfg(feature = "remote")]
            Self::Remote { incoming, .. } => incoming.recv().await,
            Self::Embedded { .. } => std::future::pending().await,
            #[cfg(test)]
            Self::Fixture { .. } => std::future::pending().await,
        }
    }
    fn closed(&self) -> bool {
        match self {
            Self::Embedded { .. } => false,
            #[cfg(test)]
            Self::Fixture { connections, .. } => connections.is_empty(),
            #[cfg(feature = "remote")]
            Self::Remote {
                incoming, pending, ..
            } => pending.is_none() && incoming.is_closed() && incoming.is_empty(),
        }
    }
    fn remote(&self) -> bool {
        #[cfg(test)]
        if matches!(self, Self::Fixture { .. }) {
            return false;
        }
        !matches!(self, Self::Embedded { .. })
    }
}

/// Greets one admitted host link: sends the server Hello, reads the agent's,
/// records the capabilities and the OS the agent named (#146), and wraps the
/// link as the actor's connection. The whole greeting has a 5 s deadline.
#[cfg(feature = "remote")]
async fn connect_remote(
    link: RemoteLink,
    uid: u32,
    reported_os: &watch::Sender<Option<infraternal_agent::host_os::Reported>>,
    peer_caps: &AtomicU64,
) -> Result<AgentConnection, AgentError> {
    let mut receive = BytesMut::with_capacity(4096);
    let mut scratch = vec![0; READ_CHUNK];
    let hello = Frame::Hello {
        version: 1,
        caps: infraternal_agent::remote_quic::REMOTE_WRITER_BINDING
            | infraternal_plugin_api::channel::REMOTE_STANDBY
            | if link.native() {
                infraternal_plugin_api::channel::REMOTE_PRIMED_WRITERS
                    | infraternal_plugin_api::channel::REMOTE_PATH_BACKUP
                    | infraternal_plugin_api::channel::REMOTE_PATH_PROOF
            } else {
                0
            },
        client_info: "infraternal-server/0.1",
    };
    let mut encode = Vec::new();
    encode_muxed_frame_into(0, &hello, &mut encode).map_err(|_| AgentError::Protocol)?;
    let handshake = async {
        link.write(0, &hello, &encode)
            .await
            .map_err(|_| AgentError::Unavailable)?;
        loop {
            match decode_muxed_frame(&receive) {
                Ok(decoded) => {
                    if decoded.stream_id != 0
                        || !matches!(decoded.frame, Frame::Hello { version: 1, .. })
                    {
                        return Err(AgentError::Protocol);
                    }
                    link.hello(&decoded.frame)
                        .map_err(|_| AgentError::Protocol)?;
                    if let Frame::Hello {
                        client_info, caps, ..
                    } = decoded.frame
                    {
                        // Only the exact forms the agent sends are kept (#146).
                        reported_os.send_replace(infraternal_agent::host_os::reported(client_info));
                        // Each greeting replaces the last, so an agent that stops offering a
                        // capability loses it at its next connection (#893).
                        peer_caps.store(caps, Ordering::Release);
                    }
                    receive.advance(decoded.wire_len);
                    return Ok(());
                }
                Err(DecodeError::Incomplete) => {}
                Err(_) => return Err(AgentError::Protocol),
            }
            if link
                .read(&mut receive, &mut scratch)
                .await
                .map_err(|_| AgentError::Unavailable)?
                == 0
            {
                return Err(AgentError::Unavailable);
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), handshake)
        .await
        .map_err(|_| AgentError::Unavailable)??;
    let link = Arc::new(link);
    #[cfg(test)]
    RemoteLink::register_test_probe(&link);
    Ok(AgentConnection {
        peer: Peer::Remote(link),
        execution_uid: uid,
        pid: None,
        _child_slot: None,
        receive,
        scratch,
        encode: Vec::new(),
        next_call_id: 1,
        #[cfg(feature = "remote")]
        owned_control: None,
        #[cfg(feature = "remote")]
        owned_cleanup: None,
    })
}

/// One greeted link to an infraternal agent (the embedded child or an admitted remote host),
/// with its read/encode buffers and call ids. Dropping it fences the link at once and, for an
/// embedded child, stops and reaps that child before its child slot frees (#562).
struct AgentConnection {
    peer: Peer,
    execution_uid: u32,
    pid: Option<nix::unistd::Pid>,
    /// The embedded child's turn in its supervisor's one-child slot, if this connection started
    /// one. It is released only when the connection is gone and `pid` has been reaped (#562).
    _child_slot: Option<OwnedSemaphorePermit>,
    receive: BytesMut,
    scratch: Vec<u8>,
    encode: Vec<u8>,
    next_call_id: u32,
    #[cfg(feature = "remote")]
    owned_control: Option<mpsc::Sender<Bytes>>,
    #[cfg(feature = "remote")]
    owned_cleanup: Option<mpsc::UnboundedSender<Bytes>>,
}

// Actor exit must fence the connection immediately even when an opening task
// still owns an Arc. The JoinSet aborts those futures and their reservations.
impl Drop for AgentConnection {
    fn drop(&mut self) {
        #[cfg(feature = "remote")]
        {
            if let Peer::Remote(link) = &self.peer {
                link.retire();
            }
        }
        // Runtime cancellation can bypass the async connection cleanup task. Reap the embedded
        // child before this drop returns so no local writer survives a server restart handoff.
        if let Some(pid) = self.pid.take() {
            stop_child_sync(pid);
        }
        // `_child_slot` drops after this body, so the next child can start only now.
    }
}
impl AgentConnection {
    /// Retire a remote link immediately. Local connections have no link to retire.
    #[cfg_attr(
        not(feature = "remote"),
        expect(
            clippy::unused_self,
            reason = "only remote builds use the connection to retire its link"
        )
    )]
    fn interrupt(&mut self) {
        #[cfg(feature = "remote")]
        if let Peer::Remote(link) = &self.peer {
            link.retire();
        }
    }
}

/// Decoded host messages handled by the embedded connection actor.
enum Incoming {
    #[cfg(feature = "mesh")]
    RelayWake(infraternal_protocol::RelayWake),
    /// One browser mesh datagram from the node for one of its links (#580).
    #[cfg(feature = "remote")]
    BrowserPeer {
        link: u32,
        bytes: Vec<u8>,
    },
    #[cfg(feature = "remote")]
    Activate,
    Hello {
        version: u16,
    },
    Result {
        call_id: u32,
        ok: bool,
        json: Vec<u8>,
    },
    Output {
        stream_id: u32,
        out_seq: u64,
        bytes: Bytes,
    },
    Snapshot {
        stream_id: u32,
        out_seq: u64,
        bytes: Bytes,
    },
    Event {
        stream_id: u32,
        event_json: Bytes,
    },
    ControlEvent,
    SessionInventory(Vec<[u8; 16]>),
    /// A device's `terminal.session.ended` report (#893, #770).
    SessionEnded(SessionEnd),
    /// A device's content-free `terminal.activity` flag (#893, D251).
    Activity,
    /// An `infraternal windows` request from one of the host's sessions (D493).
    WindowRequest(Bytes),
    Ack {
        stream_id: u32,
        in_seq_acked: u64,
    },
    Close {
        stream_id: u32,
        code: u16,
        reason: &'static str,
    },
    Ping {
        nonce: u64,
        sent_us: u64,
    },
    Pong {
        stream_id: u32,
        nonce: u64,
        sent_us: u64,
    },
    Disconnected,
}

/// Caller-verified publication dispatch token checked purely in memory before `write_frame`.
///
/// The durable SQLite check runs in the caller's task before enqueueing. Inside the embedded
/// transport actor, only memory checks run (no SQLite, no lock across await): caller liveness,
/// account revocation generation, and the admin window deadline.
pub(crate) struct CheckedPublication {
    /// Admitted audit handle settled on node reply or any early refusal.
    pub(crate) admission: Arc<dyn Admission>,
    /// Account revocation subscription captured before durable admission.
    pub(crate) revoked: crate::auth::AccountSubscription,
    /// Last passkey tap from the admitted session, in Unix seconds.
    pub(crate) fresh_at: i64,
    /// Live duration so shortening the window can stop a queued write.
    pub(crate) admin_window: infraternal_plugin_api::AdminWindow,
    /// Admin-window deadline in Unix seconds from the durable check.
    pub(crate) window_deadline: i64,
    /// Monotonic deadline matching the remaining admin window at admission.
    pub(crate) monotonic_deadline: tokio::time::Instant,
}

/// Keep the governed audit alive through the node result, even if the browser leaves after dispatch.
struct ActionReply {
    reply: oneshot::Sender<Result<Vec<u8>, AgentError>>,
    publication: Option<CheckedPublication>,
}

impl ActionReply {
    /// Check caller liveness, revocation, and window deadline in memory without touching SQLite.
    fn check_publication(&self) -> Result<(), AgentError> {
        let Some(checked) = &self.publication else {
            return Ok(());
        };
        if self.reply.is_closed() {
            return Err(AgentError::Unavailable);
        }
        if checked.revoked.has_changed().unwrap_or(true) {
            return Err(AgentError::Governed(Refusal::NotPermitted));
        }
        if tokio::time::Instant::now() >= checked.monotonic_deadline {
            return Err(AgentError::Governed(Refusal::Challenge(
                Challenge::RENEW_ADMIN_WINDOW,
            )));
        }
        let now = crate::runtime::unix_seconds().map_err(|_| AgentError::Unavailable)?;
        if now >= checked.window_deadline
            || now
                >= checked
                    .fresh_at
                    .saturating_add(checked.admin_window.seconds())
        {
            return Err(AgentError::Governed(Refusal::Challenge(
                Challenge::RENEW_ADMIN_WINDOW,
            )));
        }
        Ok(())
    }

    /// Settle any governed publication audit and deliver the reply to the waiting caller.
    fn finish(self, result: Result<Vec<u8>, AgentError>) {
        let Self { reply, publication } = self;
        let Some(checked) = publication else {
            let _ = reply.send(result);
            return;
        };
        let admission = checked.admission;
        // Audit storage must not hold the embedded transport actor.
        tokio::spawn(async move {
            let outcome = match &result {
                Err(AgentError::Governed(refusal)) => {
                    admission.note_refusal(*refusal);
                    Err("publish removal refused")
                }
                _ => name_removed_publication(admission.as_ref(), result.as_deref().ok()),
            };
            admission.finish(outcome).await;
            let _ = reply.send(result);
        });
    }
}

/// Resolve the port selector to a trusted publication identity after the node returns it.
fn name_removed_publication(
    admission: &dyn Admission,
    reply: Option<&[u8]>,
) -> Result<(), &'static str> {
    #[derive(Deserialize)]
    struct Removed {
        data: RemovedPublication,
        error: Option<serde_json::Value>,
    }
    #[derive(Deserialize)]
    struct RemovedPublication {
        port: std::num::NonZeroU16,
        hostname: String,
    }
    let Some(removed) = reply
        .and_then(|json| serde_json::from_slice::<Removed>(json).ok())
        .filter(|removed| removed.error.is_none())
    else {
        return Err("publish removal failed");
    };
    let target = if infraternal_plugin_api::publication::valid_selector(&removed.data.hostname) {
        removed.data.hostname
    } else {
        removed.data.port.to_string()
    };
    admission.name_target(target);
    Ok(())
}

/// A call sent to the infraternal agent and waiting for its result, by kind.
enum PendingCall {
    #[cfg(feature = "remote")]
    Revoke(oneshot::Sender<Result<Revoked, AgentError>>),
    Preparation(oneshot::Sender<Result<Vec<u8>, AgentError>>),
    Action(ActionReply),
    Open(oneshot::Sender<Result<TerminalOpened, AgentError>>),
    #[cfg(feature = "remote")]
    Control(oneshot::Sender<Result<Vec<u8>, AgentError>>),
}
impl PendingCall {
    /// Fail an in-flight call and settle any attached governed publication audit.
    fn refuse(self, error: AgentError) {
        match self {
            #[cfg(feature = "remote")]
            Self::Revoke(reply) => {
                let _ = reply.send(Err(error));
            }
            Self::Open(reply) => {
                let _ = reply.send(Err(error));
            }
            Self::Action(reply) => reply.finish(Err(error)),
            Self::Preparation(reply) => {
                let _ = reply.send(Err(error));
            }
            #[cfg(feature = "remote")]
            Self::Control(reply) => {
                let _ = reply.send(Err(error));
            }
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenResult {
    session_id: String,
    #[serde(default)]
    account: Option<String>,
    #[serde(default)]
    requested_account: Option<String>,
    #[serde(default)]
    fallback: bool,
    #[serde(default)]
    note: Option<String>,
}
/// Trusted host open metadata; account fallback is visible without exposing uid selection to clients.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "#893: only the removed relay showed the account metadata; tests still check it"
    )
)]
pub struct TerminalOpened {
    pub session_id: [u8; 16],
    pub account: Option<String>,
    pub requested_account: Option<String>,
    pub fallback: bool,
    pub note: Option<String>,
}

/// Forward one test attachment's queued input frames, in order, to the host actor.
#[cfg(test)]
async fn forward_inputs(
    attachment_id: u64,
    mut input: mpsc::Receiver<ForwardInput>,
    commands: mpsc::Sender<Command>,
) {
    while let Some(request) = input.recv().await {
        let frame = match request {
            ForwardInput::Frame(frame) => frame,
            ForwardInput::Fence(completed) => {
                let _ = completed.send(());
                continue;
            }
        };
        if commands
            .send(Command::Input {
                attachment_id,
                frame,
            })
            .await
            .is_err()
        {
            return;
        }
    }
    let _ = commands.send(Command::Detach { attachment_id }).await;
}

/// Run the embedded host actor and notify observers whenever its infraternal agent reconnects.
async fn run_actor(
    mut source: Source,
    mut commands: mpsc::Receiver<Command>,
    #[cfg(feature = "remote")] mut cleanup: mpsc::UnboundedReceiver<Retirement>,
    changes: tokio::sync::watch::Sender<()>,
    restarts: tokio::sync::watch::Sender<()>,
    session_inventory: watch::Sender<SessionInventoryState>,
    #[cfg(feature = "mesh")] relay_wakes: tokio::sync::broadcast::Sender<
        infraternal_protocol::RelayWake,
    >,
    window_requests: tokio::sync::broadcast::Sender<Bytes>,
    session_ends: tokio::sync::broadcast::Sender<SessionEnd>,
    #[cfg(all(feature = "remote", feature = "mesh"))] browser_links: BrowserLinks,
) {
    let mut attachments = HashMap::<u64, AttachmentState>::new();
    let mut routes = HashMap::<u32, u64>::new();
    let mut pending = HashMap::<u32, PendingCall>::new();
    let mut connection: Option<AgentConnection> = None;
    // Keep the old SSH channel until the new transport proves writer replay.
    // A failed replacement can still reattach the same shim through SSH.
    let mut fallback: Option<AgentConnection> = None;
    let mut backoff = RECONNECT_FLOOR;
    let mut connected_at = std::time::Instant::now();
    let mut first_attempt = true;
    let mut connected_once = false;
    #[cfg(feature = "remote")]
    let mut hot = priming::State::default();
    #[cfg(feature = "remote")]
    let mut writes = writes::State::default();
    #[cfg(not(feature = "remote"))]
    let mut hot = ();
    #[cfg(not(feature = "remote"))]
    let mut writes = ();
    let mut liveness = Liveness::host_link();
    // Windows told about the current doubt episode on the current link; only
    // they get its recovery. Every lease reset and every lost link clears it.
    let mut doubted = Vec::new();
    let mut ticks = tokio::time::interval(TICK);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        // A doubt belongs to the link it was raised on. Once that link is gone,
        // its windows were told Reconnecting and only the replacement's own
        // replay fence may confirm them [D300, #234].
        if connection.is_none() {
            doubted.clear();
            // The agent's links ended with its connection; their relay pumps end too.
            #[cfg(all(feature = "remote", feature = "mesh"))]
            browser_links.clear();
        }
        #[cfg(feature = "remote")]
        hot.observe(&attachments);
        #[cfg(feature = "remote")]
        if hot.active() {
            writes.enable(&attachments);
        }
        #[cfg(feature = "remote")]
        if let Some(link) = connection.as_mut() {
            writes.install(link);
            writes.schedule(link, &attachments);
        }
        #[cfg(feature = "remote")]
        if connection.is_none()
            && hot.active()
            && matches!(&source, Source::Remote { pending: None, .. })
        {
            // Only recv is cancellation-safe here: once admission supplies a new
            // link, ordinary connect owns its greeting through completion.
            tokio::select! {
                event = hot.next(&attachments) => {
                    if matches!(event, priming::Event::Incoming(Some(Incoming::Activate))) {
                        writes.stop().await;
                        // The promoted connection has not answered this link's probes yet.
                        fresh_host_lease(&mut liveness, &mut doubted);
                    }
                    process_priming(event, &mut hot, &mut connection, &mut attachments, &mut routes, &mut pending, &changes, &mut writes).await;
                },
                replacement = source.replacement() => {
                    let Some(replacement) = replacement else { return; };
                    hot.cancel().await;
                    if let Source::Remote { pending, .. } = &mut source { *pending = Some(Box::new(replacement)); }
                }
            }
            continue;
        }
        if connection.is_none() {
            if source.closed() {
                return;
            }
            if commands.is_closed() {
                return;
            }
            if !first_attempt && !source.remote() {
                tokio::time::sleep(backoff).await;
            }
            first_attempt = false;
            if let Some(fresh) =
                connect_with_fallback(&mut source, &mut attachments, &mut routes, &mut fallback)
                    .await
            {
                connection = Some(fresh);
                connected_at = std::time::Instant::now();
                changes.send_replace(());
                // Remote admission replaces plugin workers itself, including
                // after path promotion. The embedded worker survives replacement.
                if !source.remote() {
                    if connected_once {
                        restarts.send_replace(());
                    }
                    connected_once = true;
                }
                fresh_host_lease(&mut liveness, &mut doubted);
            } else {
                tracing::warn!("infraternal agent connection failed; awaiting reconnect");
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        }

        #[cfg(feature = "remote")]
        hot.observe(&attachments);
        let Some(link) = connection.as_mut() else {
            continue;
        };
        // Nothing probes an unused host link. A later attachment gets one fresh shared lease.
        if attachments.is_empty() {
            fresh_host_lease(&mut liveness, &mut doubted);
        }
        #[cfg(feature = "remote")]
        let control_ready = writes.can_admit();
        #[cfg(not(feature = "remote"))]
        let control_ready = true;
        #[cfg(feature = "remote")]
        if let Peer::Remote(remote) = &link.peer {
            remote.control_read_ready(control_ready);
        }
        tokio::select! {
            (stream, success) = next_writes(&mut writes) => {
                #[cfg(not(feature = "remote"))]
                let _ = (stream, success);
                #[cfg(feature = "remote")]
                if !success {
                    if stream != CONTROL_STREAM && !attachments.values().any(|a| a.stream_id == stream) { continue; }
                    if let Peer::Remote(remote) = &link.peer { remote.retire_writer(stream).await; }
                    if stream == CONTROL_STREAM || !hot.ready(stream) {
                        writes.stop().await;
                        if let Some(old) = connection.take() { connection_lost(old, &mut attachments, &mut routes, &mut pending); }
                    }
                }
            }
            event = next_priming(&mut hot, &attachments) => {
                #[cfg(feature = "remote")]
                if matches!(event, priming::Event::Incoming(Some(Incoming::Activate))) {
                    writes.stop().await;
                    // The promoted connection has not answered this link's probes yet.
                    fresh_host_lease(&mut liveness, &mut doubted);
                }
                #[cfg(feature = "remote")]
                process_priming(event, &mut hot, &mut connection, &mut attachments, &mut routes, &mut pending, &changes, &mut writes).await;
                #[cfg(not(feature = "remote"))]
                match event {}
            }
            _ = ticks.tick(), if !attachments.is_empty() => {
                // One control-stream lease detects host-link death for every viewer. Terminal
                // streams carry terminal data only and never receive independent liveness probes.
                // Local FIFO pressure says nothing about peer health. A skipped
                // probe starts no reply lease; outstanding leases still expire.
                let probe_ok = !control_ready || {
                    let (nonce, sent_us) = liveness.ping();
                    write_frame(link, 0, &Frame::Ping { nonce, sent_us }).await
                };
                // One miss may be a single lost packet held behind retransmission:
                // the windows show reconnecting and the link stays [D300].
                report_doubt(&mut liveness, &mut doubted, &attachments);
                if (liveness.retired() || !probe_ok)
                    && let Some(old) = connection.take() {
                        #[cfg(feature = "remote")]
                        writes.stop().await;
                        connection_lost(old, &mut attachments, &mut routes, &mut pending);
                        session_inventory.send_replace(SessionInventoryState::Unavailable);
                        first_attempt = true;
                }
            }
            replacement = source.replacement(), if source.remote() => {
                #[cfg(feature = "remote")]
                let Some(replacement) = replacement else { return; };
                #[cfg(not(feature = "remote"))]
                let Some(()) = replacement else { return; };
                #[cfg(feature = "remote")]
                hot.cancel().await;
                #[cfg(feature = "remote")]
                writes.stop().await;
                #[cfg(feature = "remote")]
                if let Source::Remote { pending,.. } = &mut source { *pending = Some(Box::new(replacement)); }
                if let Some(old) = connection.take() {
                    retain_fallback(old, &mut fallback, &mut routes, &mut pending).await;
                    session_inventory.send_replace(SessionInventoryState::Unavailable);
                }
            }
            command = next_command(&mut commands, control_ready, #[cfg(feature = "remote")] &mut cleanup) => {
                let Some(command) = command else { return; };
                #[cfg(feature = "remote")]
                if let Command::Prime { link: secondary, reply } = command {
                    hot.start(*secondary, link.execution_uid, &attachments, reply);
                    continue;
                }
                #[cfg(all(feature = "remote", feature = "ssh"))]
                if let Command::RetireSsh(reply) = command {
                    if fallback.as_ref().is_some_and(ssh_backed)
                        && let Some(old) = fallback.take()
                    {
                        cleanup_connection(old).await;
                    }
                    if connection.as_ref().is_some_and(ssh_backed)
                        && let Some(old) = connection.take()
                    {
                        connection_lost(old, &mut attachments, &mut routes, &mut pending);
                        session_inventory.send_replace(SessionInventoryState::Unavailable);
                    }
                    let _ = reply.send(());
                    continue;
                }
                #[cfg(feature = "remote")]
                if writes.enabled() && matches!(&link.peer, Peer::Remote(remote) if remote.native())
                    && let Some(ok) = retain_owned_input(&command, &mut attachments, &mut routes, &mut writes) {
                        if !ok { writes.stop().await; if let Some(old) = connection.take() { connection_lost(old, &mut attachments, &mut routes, &mut pending); } }
                        continue;
                }
                let ok = process_command(
                    command,
                    link,
                    &mut attachments,
                    &mut routes,
                    &mut pending,
                ).await;
                if !ok {
                    let link = connection.take();
                    if let Some(link) = link {
                        #[cfg(feature = "remote")]
                        writes.stop().await;
                        connection_lost(link, &mut attachments, &mut routes, &mut pending);
                        session_inventory.send_replace(SessionInventoryState::Unavailable);
                        backoff = after_loss(backoff, connected_at);
                        first_attempt = attachments.values().any(|a| !a.awaiting_ack);
                    }
                }
            }
            incoming = read_incoming(link) => {
                let Some(incoming) = incoming else {
                    let link = connection.take();
                    if let Some(link) = link {
                        #[cfg(feature = "remote")]
                        writes.stop().await;
                        connection_lost(link, &mut attachments, &mut routes, &mut pending);
                        session_inventory.send_replace(SessionInventoryState::Unavailable);
                        backoff = after_loss(backoff, connected_at);
                        first_attempt = attachments.values().any(|a| !a.awaiting_ack);
                    }
                    continue;
                };
                #[cfg(feature = "remote")]
                let mut incoming = incoming;
                #[cfg(feature = "remote")]
                if let Incoming::Close { stream_id, .. } = &incoming
                    && writes.owns(*stream_id) {
                    let stream = *stream_id;
                    writes.block(stream);
                    if let Peer::Remote(remote) = &link.peer { remote.retire_writer(stream).await; }
                    if !hot.ready(stream) { writes.stop().await; if let Some(old) = connection.take() { connection_lost(old, &mut attachments, &mut routes, &mut pending); } }
                    continue;
                }
                #[cfg(feature = "remote")]
                if writes.enabled()
                    && let Incoming::Ack { stream_id, .. } = &incoming
                        && let Some(id) = routes.get(stream_id)
                        && let Some(attachment) = attachments.get_mut(id) { attachment.replaying = false; }
                #[cfg(feature = "remote")]
                hot.trim(&mut incoming, &attachments);
                #[cfg(feature = "mesh")]
                if let Incoming::RelayWake(wake) = incoming {
                    let _ = relay_wakes.send(wake);
                    continue;
                }
                #[cfg(feature = "remote")]
                if let Incoming::BrowserPeer { link, bytes } = incoming {
                    // A server without mesh has no registered links. As for any unknown
                    // link, consume the frame without closing the host connection.
                    #[cfg(feature = "mesh")]
                    browser_links.deliver(link, bytes);
                    #[cfg(not(feature = "mesh"))]
                    let _ = (link, bytes);
                    continue;
                }
                // Public plugin events invalidate capability consumers; no feature
                // payload is interpreted by terminal routing. A reconnect also invalidates.
                if let Incoming::Event {stream_id:0,event_json}=&incoming
                    && serde_json::from_slice::<serde_json::Value>(event_json).is_ok_and(|value|value["type"]=="plugin.event" || value["type"]=="plugins.resync") {
                    changes.send_replace(());continue;
                }
                if let Incoming::Pong { stream_id: 0, nonce, sent_us } = incoming {
                    // The reply that clears doubt confirms the same windows on the same link.
                    let doubtful = liveness.doubtful();
                    if liveness.pong(nonce, sent_us) && doubtful {
                        notify_doubt(true, &mut doubted, &attachments);
                    }
                    continue;
                }
                if let Incoming::WindowRequest(event) = incoming {
                    // No receiver just means nobody serves windows here; the command times out.
                    let _ = window_requests.send(event);
                    continue;
                }
                if matches!(incoming, Incoming::Activity) {
                    // Someone typed or attached on this device: keep the update
                    // quiet window closed (D251). Nothing else is learned.
                    crate::update_activity::note();
                    continue;
                }
                if let Incoming::SessionEnded(end) = incoming {
                    // A census that still lists the session outranks the report:
                    // the device sends it only after the census that dropped it,
                    // so this is a device bug. Ignore it; the id stays out of logs
                    // a person reads.
                    let listed = matches!(
                        &*session_inventory.borrow(),
                        SessionInventoryState::Available(ids) if ids.contains(&end.id)
                    );
                    if listed {
                        tracing::debug!("ignored a session-ended report for a session the census lists");
                    } else {
                        // No receiver just means nothing records ends here.
                        let _ = session_ends.send(end);
                    }
                    continue;
                }
                if let Incoming::SessionInventory(ids) = incoming {
                    session_inventory
                        .send_replace(SessionInventoryState::Available(Arc::from(ids)));
                    retire_fallback(&attachments, &mut fallback).await;
                    continue;
                }
                if !process_incoming(incoming, link, &mut attachments, &mut routes, &mut pending).await {
                    let link = connection.take();
                    if let Some(link) = link {
                        #[cfg(feature = "remote")]
                        writes.stop().await;
                        connection_lost(link, &mut attachments, &mut routes, &mut pending);
                        session_inventory.send_replace(SessionInventoryState::Unavailable);
                        backoff = after_loss(backoff, connected_at);
                        first_attempt = attachments.values().any(|a| !a.awaiting_ack);
                    }
                }
                retire_fallback(&attachments, &mut fallback).await;
            }
        }
    }
}

#[cfg(all(feature = "remote", feature = "ssh"))]
fn ssh_backed(connection: &AgentConnection) -> bool {
    matches!(&connection.peer, Peer::Remote(link) if link.ssh_backed())
}

async fn connect_with_fallback(
    source: &mut Source,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    fallback: &mut Option<AgentConnection>,
) -> Option<AgentConnection> {
    // A replacement that dies before its first writer Ack has consumed its
    // admission. Restore SSH before waiting for an unrelated future admission.
    #[cfg(feature = "remote")]
    if fallback.is_some() && matches!(source, Source::Remote { pending: None, .. }) {
        return restore_fallback(fallback, attachments, routes).await;
    }
    if let Ok(mut fresh) = source.connect().await {
        if reattach_all(&mut fresh, attachments, routes).await {
            return Some(fresh);
        }
        routes.clear();
        cleanup_connection(fresh).await;
    }
    restore_fallback(fallback, attachments, routes).await
}

async fn retain_fallback(
    old: AgentConnection,
    fallback: &mut Option<AgentConnection>,
    routes: &mut HashMap<u32, u64>,
    pending: &mut HashMap<u32, PendingCall>,
) {
    routes.clear();
    for (_, call) in pending.drain() {
        call.refuse(AgentError::Unavailable);
    }
    if let Some(previous) = fallback.replace(old) {
        cleanup_connection(previous).await;
    }
}

async fn restore_fallback(
    fallback: &mut Option<AgentConnection>,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
) -> Option<AgentConnection> {
    let mut old = fallback.take()?;
    if reattach_all(&mut old, attachments, routes).await {
        Some(old)
    } else {
        cleanup_connection(old).await;
        None
    }
}

async fn retire_fallback(
    attachments: &HashMap<u64, AttachmentState>,
    fallback: &mut Option<AgentConnection>,
) {
    if attachments
        .values()
        .all(|attachment| !attachment.awaiting_ack)
        && let Some(old) = fallback.take()
    {
        cleanup_connection(old).await;
    }
}

/// The pause before the next infraternal agent start after a lost link. A link
/// that lived for a while starts over at the floor; one that died young doubles
/// the pause, up to the ceiling. Resetting on every successful connect let a
/// request that kills each new process (a dead session's re-sent `AttachTerm`
/// did) restart it about twice a second, forever (#158).
fn after_loss(backoff: Duration, connected_at: std::time::Instant) -> Duration {
    if connected_at.elapsed() >= STABLE_LINK {
        RECONNECT_FLOOR
    } else {
        (backoff * 2).min(RECONNECT_CEILING)
    }
}

/// The embedded supervisor's one-child slot: at most one embedded infraternal agent per
/// supervisor runs at a time (#562).
///
/// A lost link retires its child on a detached task (SIGTERM, a 2 s grace, then SIGKILL and
/// reap), so the actor can tell windows and refuse calls at once. The replacement, though, must
/// not start while the old child lives: the old child still owns the infraternal agent's
/// per-user sockets (`plugins.sock`), so a replacement started beside it found that socket
/// answering and exited with `address in use`. Under CPU starvation (J1034: load ~60, 1,000
/// sessions) the old child took most of its grace to exit, and every replacement started within
/// that window failed. Each connection that started a child holds this slot's permit until the
/// child is reaped; the next `connect_agent` waits for it. The wait overlaps the reconnect pause
/// and is bounded by `stop_child`'s grace plus the reap.
///
/// Waiting also keeps the old child's stop hooks (#221: for example mesh SSH removing its
/// firewall redirect) from running while its replacement installs the same host state.
///
/// Rejected: retrying the bind in the new child (it would still run beside a live predecessor
/// and its stop hooks), and SIGKILL without grace (the stop hooks need the SIGTERM window,
/// `infraternal-agent/src/shutdown.rs`).
fn child_slot() -> Arc<Semaphore> {
    Arc::new(Semaphore::new(1))
}

/// Start or attach to the embedded infraternal agent and finish its handshake.
/// # Errors
/// Returns unavailable when the child cannot start or the channel handshake fails.
///
/// A new child starts only after the previous one has been reaped: it waits for `slot`, which the
/// previous connection holds until its child is gone (see [`child_slot`], #562).
async fn connect_agent(
    executable: &Path,
    initial: Option<UnixStream>,
    mesh_state: Option<&Path>,
    identity: Option<&crate::server_host::ServerHost>,
    session_state: Option<&Path>,
    mesh_server_host: Option<&str>,
    grants: &ChildGrants,
    slot: &Arc<Semaphore>,
) -> Result<AgentConnection, AgentError> {
    let child_slot = Arc::clone(slot)
        .acquire_owned()
        .await
        .map_err(|_| AgentError::Unavailable)?;
    let (mut socket, pid) = if let Some(socket) = initial {
        (socket, None)
    } else {
        spawn_socketpair_agent_with_paths(
            executable,
            mesh_state,
            identity,
            session_state,
            mesh_server_host,
            grants,
        )
        .map_err(|_| AgentError::Unavailable)?
    };
    let setup = async {
        let mut encode = Vec::with_capacity(128);
        encode_muxed_frame_into(
            CONTROL_STREAM,
            &Frame::Hello {
                version: 1,
                caps: 0,
                client_info: "infraternal-server/0.1",
            },
            &mut encode,
        )
        .map_err(|_| AgentError::Protocol)?;
        socket
            .write_all(&encode)
            .await
            .map_err(|_| AgentError::Unavailable)?;
        let mut receive = BytesMut::with_capacity(4096);
        let mut scratch = vec![0_u8; READ_CHUNK];
        let incoming = read_frame_from_socket(&mut socket, &mut receive, &mut scratch).await?;
        if !matches!(incoming, Incoming::Hello { version: 1 }) {
            return Err(AgentError::Protocol);
        }
        Ok::<_, AgentError>((receive, scratch))
    };
    // Unit fixtures may be starved by host load while running both sides in one test process.
    // The deployed embedded-agent greeting keeps its fixed five-second cap.
    #[cfg(test)]
    let greeting_timeout = Duration::from_secs(30);
    #[cfg(not(test))]
    let greeting_timeout = Duration::from_secs(5);
    let Ok(Ok((receive, scratch))) = tokio::time::timeout(greeting_timeout, setup).await else {
        if let Some(pid) = pid {
            stop_child(pid).await;
        }
        // `child_slot` is released here, after the failed child was reaped.
        return Err(AgentError::Unavailable);
    };
    let (reader, writer) = socket.into_split();
    Ok(AgentConnection {
        peer: Peer::Local { reader, writer },
        execution_uid: nix::unistd::Uid::effective().as_raw(),
        pid,
        _child_slot: Some(child_slot),
        receive,
        scratch,
        encode: Vec::with_capacity(4096),
        next_call_id: 1,
        #[cfg(feature = "remote")]
        owned_control: None,
        #[cfg(feature = "remote")]
        owned_cleanup: None,
    })
}

async fn read_frame_from_socket(
    socket: &mut UnixStream,
    receive: &mut BytesMut,
    scratch: &mut [u8],
) -> Result<Incoming, AgentError> {
    loop {
        match decode_muxed_frame(receive) {
            Ok(decoded) => {
                if decoded.wire_len > receive.len() {
                    return Err(AgentError::Protocol);
                }
                if decoded.stream_id != CONTROL_STREAM
                    || !matches!(decoded.frame, Frame::Hello { version: 1, .. })
                {
                    return Err(AgentError::Protocol);
                }
                receive.advance(decoded.wire_len);
                return Ok(Incoming::Hello { version: 1 });
            }
            Err(DecodeError::Incomplete) => {}
            Err(_) => return Err(AgentError::Protocol),
        }
        if receive.len() >= MAX_BUFFERED_WIRE {
            return Err(AgentError::Protocol);
        }
        let read = socket
            .read(scratch)
            .await
            .map_err(|_| AgentError::Unavailable)?;
        if read == 0 {
            return Err(AgentError::Unavailable);
        }
        receive.extend_from_slice(&scratch[..read]);
    }
}

/// The next command for the actor loop. A lifecycle request is produced only by the
/// authorized internal finalizer; neither the ordinary queue nor another person's
/// outstanding work admits it.
async fn next_command(
    commands: &mut mpsc::Receiver<Command>,
    control_ready: bool,
    #[cfg(feature = "remote")] cleanup: &mut mpsc::UnboundedReceiver<Retirement>,
) -> Option<Command> {
    #[cfg(feature = "remote")]
    {
        tokio::select! {
            biased;
            Some(retirement) = cleanup.recv() => Some(Command::RevokeLogin { person: retirement.person, report: retirement.report, reply: retirement.reply }),
            command = commands.recv(), if control_ready => command,
        }
    }
    #[cfg(not(feature = "remote"))]
    if control_ready {
        commands.recv().await
    } else {
        std::future::pending().await
    }
}

/// Counts calls charged to the ordinary request budget. Remote revocations use a separate budget.
fn ordinary_pending(pending: &HashMap<u32, PendingCall>) -> usize {
    #[cfg(not(feature = "remote"))]
    {
        pending.len()
    }
    #[cfg(feature = "remote")]
    pending
        .values()
        .filter(|call| {
            #[cfg(feature = "remote")]
            !matches!(call, PendingCall::Revoke(_))
        })
        .count()
}

// The command variants mutate one shared route table, so they remain in one bounded actor turn.
/// Reconciles the validated shadow cursor before owned primary replay resumes.
#[cfg(feature = "remote")]
async fn apply_cached_ack(
    stream: u32,
    acknowledged: u64,
    connection: &mut AgentConnection,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    pending: &mut HashMap<u32, PendingCall>,
) -> bool {
    // Promotion reconciles durable ownership only. The owned write lane
    // replays its bounded suffix after this Ack; generic replay here would
    // await socket capacity inside the shared actor and exceed the shim frame.
    if let Some(attachment) = routes.get(&stream).and_then(|id| attachments.get_mut(id)) {
        attachment.replaying = false;
    }
    process_incoming(
        Incoming::Ack {
            stream_id: stream,
            in_seq_acked: acknowledged,
        },
        connection,
        attachments,
        routes,
        pending,
    )
    .await
}

/// One handler services the owned shadow whether the primary is live or gone.
#[cfg(feature = "remote")]
async fn process_priming(
    event: priming::Event,
    hot: &mut priming::State,
    connection: &mut Option<AgentConnection>,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    pending: &mut HashMap<u32, PendingCall>,
    changes: &tokio::sync::watch::Sender<()>,
    writes: &mut writes::State,
) {
    if connection.is_none() {
        for (id, attachment) in attachments.iter() {
            routes.insert(attachment.stream_id, *id);
        }
    }
    match event {
        priming::Event::Prepared => {}
        priming::Event::Hedge => {
            if !hot.hedge(attachments).await {
                hot.cancel().await;
            }
        }
        priming::Event::Incoming(None) => hot.cancel().await,
        priming::Event::Incoming(Some(Incoming::Activate)) => {
            if let Ok((mut promoted, slots)) = hot.promote().await {
                if let Some(old) = connection.take() {
                    connection_lost(old, attachments, routes, pending);
                }
                let mut valid = true;
                for (id, attachment) in attachments.iter_mut() {
                    routes.insert(attachment.stream_id, *id);
                    attachment.awaiting_ack = true;
                    attachment.replaying = true;
                    let cached = slots.get(&attachment.stream_id);
                    valid &= writes.promote_writer(attachment, cached);
                    if let Some((ack, _, _)) = cached {
                        // A cached shadow sample cannot move a validated
                        // durable primary cursor backwards.
                        let acknowledged = attachment.last_in_seq.max(*ack);
                        attachment.last_input_end = attachment.last_input_end.max(acknowledged);
                    }
                }
                for (stream, (ack, _, _)) in slots {
                    let acknowledged = routes
                        .get(&stream)
                        .and_then(|id| attachments.get(id))
                        .map_or(ack, |a| a.last_in_seq.max(ack));
                    valid &= apply_cached_ack(
                        stream,
                        acknowledged,
                        &mut promoted,
                        attachments,
                        routes,
                        pending,
                    )
                    .await;
                }
                if valid {
                    writes.enable(attachments);
                    writes.install(&mut promoted);
                    *connection = Some(promoted);
                    changes.send_replace(());
                } else {
                    cleanup_connection(promoted).await;
                    hot.cancel().await;
                }
            } else {
                hot.cancel().await;
            }
        }
        priming::Event::Incoming(Some(Incoming::Close { stream_id, .. })) => {
            hot.retire_slot(stream_id).await;
        }
        priming::Event::Incoming(Some(mut incoming)) => {
            let stream = match &incoming {
                Incoming::Ack { stream_id, .. }
                | Incoming::Output { stream_id, .. }
                | Incoming::Snapshot { stream_id, .. }
                | Incoming::Event { stream_id, .. } => Some(*stream_id),
                _ => None,
            };
            if hot.accept(&mut incoming, attachments) {
                if let Incoming::Ack { stream_id, .. } = &incoming
                    && (!hot.hedged(*stream_id)
                        || routes
                            .get(stream_id)
                            .and_then(|id| attachments.get(id))
                            .is_some_and(|a| a.awaiting_ack))
                {
                    return;
                }
                let link = if let Some(link) = connection.as_mut() {
                    link
                } else {
                    let Some(link) = hot.connection() else {
                        return;
                    };
                    link
                };
                if !process_incoming(incoming, link, attachments, routes, pending).await {
                    if let Some(stream) = stream {
                        hot.retire_slot(stream).await;
                    } else {
                        hot.cancel().await;
                    }
                }
            } else if let Some(stream) = stream {
                hot.retire_slot(stream).await;
            } else {
                hot.cancel().await;
            }
        }
    }
}

#[cfg(feature = "remote")]
fn retain_owned_input(
    command: &Command,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    writes: &mut writes::State,
) -> Option<bool> {
    let Command::Input {
        attachment_id,
        frame,
    } = command
    else {
        return None;
    };
    let Ok(decoded) = decode_muxed_frame(frame) else {
        return Some(true);
    };
    if decoded.stream_id == 0 || decoded.stream_id % 2 == 0 {
        return Some(false);
    }
    let Some(a) = attachments.get_mut(attachment_id) else {
        return Some(true);
    };
    let (in_seq, bytes) = match decoded.frame {
        Frame::Input { in_seq, bytes } => (in_seq, bytes),
        Frame::Credit { bytes } => {
            let Some(credit) = a.credit.checked_add(u64::from(bytes)) else {
                return Some(false);
            };
            if credit > MAX_OUTPUT_CREDIT || !writes.credit(a.stream_id, a.session_id, bytes) {
                return Some(false);
            }
            a.credit = credit;
            return Some(true);
        }
        Frame::Resize {
            cols,
            rows,
            px_w,
            px_h,
        } => {
            writes.resize(a.stream_id, a.session_id, [cols, rows, px_w, px_h]);
            return Some(true);
        }
        // Probes carry no retained input: the ordinary route sends them through
        // the shim fence, including when this native writer owns input flights.
        Frame::Ping { .. } => return None,
        _ => return Some(false),
    };
    let Some(end) = in_seq.checked_add(bytes.len() as u64) else {
        return Some(false);
    };
    if in_seq > a.last_input_end {
        return Some(false);
    }
    let append = in_seq.max(a.last_input_end);
    if end > append {
        let Ok(skip) = usize::try_from(append - in_seq) else {
            return Some(false);
        };
        let extra = &bytes[skip..];
        if a.unacknowledged.len().saturating_add(extra.len()) > MAX_FRAME_LEN {
            let stream = a.stream_id;
            let _ = a.output.try_send(TerminalOutput::Closed {
                who: CloseWho::Server,
                code: 1013,
                reason: "terminal command queue full; reattach and replay unacknowledged input",
            });
            attachments.remove(attachment_id);
            routes.remove(&stream);
            return Some(true);
        }
        a.unacknowledged.extend_from_slice(extra);
    }
    a.last_input_end = a.last_input_end.max(end);
    Some(true)
}

/// The command variants mutate one shared route table in one bounded actor turn.
async fn process_command(
    command: Command,
    connection: &mut AgentConnection,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    pending: &mut HashMap<u32, PendingCall>,
) -> bool {
    match command {
        #[cfg(test)]
        Command::TestDispatchBarrier { entered, resume } => {
            let _ = entered.send(());
            let _ = resume.await;
            true
        }
        // The actor consumes this command before entering ordinary dispatch.
        #[cfg(all(feature = "remote", feature = "ssh"))]
        Command::RetireSsh(_) => false,
        #[cfg(all(feature = "remote", feature = "ssh"))]
        Command::InstalledRoute(reply) => {
            // Commands run only after greeting. Registry queue admission can
            // precede replacement, so it cannot stand in for this local fence.
            let _ =
                reply.send(matches!(&connection.peer, Peer::Remote(link) if !link.ssh_backed()));
            true
        }
        #[cfg(feature = "remote")]
        Command::Prime { reply, .. } => {
            let _ = reply.send(Err(AgentError::Unavailable));
            true
        }
        #[cfg(feature = "remote")]
        Command::Control {
            action,
            json,
            reply,
        } => {
            if reply.is_closed() {
                return true;
            }
            // Every action the server sends on the control stream is listed here,
            // with the link capability it needs; anything else is refused before
            // it reaches the wire. Removal's uninstall needs only a remote link:
            // every infraternal agent build answers a control-stream plugin call,
            // by running its uninstall handler or by refusing (#409, #235). It was
            // missing after #285 made this list, so Remove never asked the host.
            let supported = match action {
                uninstall if uninstall == infraternal_plugin_remote::UNINSTALL.id => {
                    matches!(&connection.peer, Peer::Remote(_))
                }
                "transport.csr" | "transport.certificate" => {
                    matches!(&connection.peer, Peer::Remote(link) if link.supports_renewal())
                }
                "transport.csr.rotate"
                | "transport.identity.rotate.certificate"
                | "transport.identity.rotate.ack" => {
                    matches!(&connection.peer, Peer::Remote(link) if link.supports_identity_rotation())
                }
                _ => false,
            };
            if !supported {
                let _ = reply.send(Err(AgentError::Unsupported));
                return true;
            }
            prune_cancelled_preparations(pending);
            if json.len() > infraternal_plugin_api::channel::MAX_CONTROL_JSON
                || pending
                    .values()
                    .any(|call| matches!(call, PendingCall::Control(_)))
            {
                let _ = reply.send(Err(AgentError::Rejected));
                return true;
            }
            let Some(call_id) = allocate_call_id(connection, pending, 0) else {
                let _ = reply.send(Err(AgentError::Unavailable));
                return true;
            };
            let frame = Frame::Call {
                call_id,
                action_id: action,
                input_json: &json,
            };
            if !write_frame(connection, CONTROL_STREAM, &frame).await {
                let _ = reply.send(Err(AgentError::Unavailable));
                return false;
            }
            pending.insert(call_id, PendingCall::Control(reply));
            true
        }
        #[cfg(feature = "remote")]
        Command::RetireConnection(reply) => {
            if let Peer::Remote(remote) = &connection.peer {
                remote.retire();
            }
            let _ = reply.send(());
            false
        }
        Command::Open { size, login, reply } => {
            #[cfg(feature = "remote")]
            if let Peer::Remote(link) = &connection.peer
                && link.admit_operation().await.is_err()
            {
                let _ = reply.send(Err(AgentError::Unavailable));
                return false;
            }
            prune_cancelled_preparations(pending);
            if ordinary_pending(pending) >= COMMAND_CAPACITY {
                let _ = reply.send(Err(AgentError::Unavailable));
                return true;
            }
            let Some(call_id) = allocate_call_id(connection, pending, 0) else {
                let _ = reply.send(Err(AgentError::Unavailable));
                return true;
            };
            // Person, account and enrolled/local uid come from server authority.
            // Pixel geometry follows through Resize; legacy fixtures keep the
            // old size/uid input while real opens include login identity [229][231].
            let mut request = serde_json::json!({
                "uid": connection.execution_uid,
                "cols": size.cols,
                "rows": size.rows,
            });
            if let Some(login) = login {
                request["person"] = serde_json::json!(login.person);
                request["account"] = serde_json::json!(login.account);
                request["grant"] = serde_json::json!(login.grant);
            }
            let Ok(json) = serde_json::to_vec(&request) else {
                let _ = reply.send(Err(AgentError::Protocol));
                return true;
            };
            let frame = Frame::Call {
                call_id,
                action_id: "terminal.open",
                input_json: &json,
            };
            if !write_frame(connection, CONTROL_STREAM, &frame).await {
                let _ = reply.send(Err(AgentError::Unavailable));
                return false;
            }
            pending.insert(call_id, PendingCall::Open(reply));
            true
        }
        Command::PrepareLogin { login, reply } => {
            if reply.is_closed() {
                return true;
            }
            #[cfg(feature = "remote")]
            if let Peer::Remote(link) = &connection.peer
                && link.admit_operation().await.is_err()
            {
                let _ = reply.send(Err(AgentError::Unavailable));
                return false;
            }
            // A timeout may cancel this receiver during a remote ledger check.
            if reply.is_closed() {
                return true;
            }
            prune_cancelled_preparations(pending);
            if ordinary_pending(pending) >= COMMAND_CAPACITY {
                let _ = reply.send(Err(AgentError::Unavailable));
                return true;
            }
            let Some(call_id) = allocate_call_id(connection, pending, PREPARATION_CALL_BIT) else {
                let _ = reply.send(Err(AgentError::Unavailable));
                return true;
            };
            let Ok(json) = serde_json::to_vec(
                &serde_json::json!({"uid":connection.execution_uid,"person":login.person,"account":login.account,"grant":login.grant,"cols":80,"rows":24}),
            ) else {
                let _ = reply.send(Err(AgentError::Protocol));
                return true;
            };
            let frame = Frame::Call {
                call_id,
                action_id: "terminal.login.prepare",
                input_json: &json,
            };
            if !write_frame(connection, CONTROL_STREAM, &frame).await {
                let _ = reply.send(Err(AgentError::Unavailable));
                return false;
            }
            pending.insert(call_id, PendingCall::Preparation(reply));
            true
        }
        #[cfg(feature = "remote")]
        Command::RevokeLogin {
            person,
            report,
            reply,
        } => {
            // Once queued, cleanup remains owned even if its caller times out.
            prune_cancelled_preparations(pending);
            // Pending ordinary calls and other people cannot fence lifecycle
            // requests. Canceled recipients are pruned; host cleanup survives.
            let Some(call_id) = allocate_call_id(connection, pending, RETIREMENT_CALL_BIT) else {
                let _ = reply.send(Err(AgentError::Unavailable));
                return true;
            };
            // Only the authorized host tombstone finalizer can submit this
            // fixed action. Its writer transaction already owns authority;
            // rereading the same pool here could wait behind that transaction.
            let Ok(json) =
                serde_json::to_vec(&serde_json::json!({"person":person,"report":report}))
            else {
                let _ = reply.send(Err(AgentError::Protocol));
                return true;
            };
            let frame = Frame::Call {
                call_id,
                action_id: "terminal.login.revoke",
                input_json: &json,
            };
            if !write_frame(connection, CONTROL_STREAM, &frame).await {
                let _ = reply.send(Err(AgentError::Unavailable));
                return false;
            }
            if !reply.is_closed() {
                pending.insert(call_id, PendingCall::Revoke(reply));
            }
            true
        }
        #[cfg(feature = "mesh")]
        Command::RelayWake(wake) => {
            write_frame(connection, CONTROL_STREAM, &Frame::MeshRelayWake(wake)).await
        }
        #[cfg(all(feature = "remote", feature = "mesh"))]
        Command::BrowserPeer(link, bytes) => {
            write_frame(
                connection,
                CONTROL_STREAM,
                &Frame::BrowserPeer {
                    link,
                    bytes: &bytes,
                },
            )
            .await
        }
        Command::Call {
            action_id,
            mut input_json,
            reply,
        } => {
            prune_cancelled_preparations(pending);
            if ordinary_pending(pending) >= COMMAND_CAPACITY {
                reply.finish(Err(AgentError::Unavailable));
                return true;
            }
            let Some(call_id) = allocate_call_id(connection, pending, 0) else {
                reply.finish(Err(AgentError::Unavailable));
                return true;
            };
            if action_id == "terminal.startup" {
                let Ok(mut input) = serde_json::from_slice::<serde_json::Value>(&input_json) else {
                    reply.finish(Err(AgentError::Rejected));
                    return true;
                };
                let Some(object) = input.as_object_mut() else {
                    reply.finish(Err(AgentError::Rejected));
                    return true;
                };
                // This identity is the actor's admitted host login, never browser JSON.
                object.insert("uid".to_owned(), connection.execution_uid.into());
                let Ok(json) = serde_json::to_vec(&input) else {
                    reply.finish(Err(AgentError::Rejected));
                    return true;
                };
                input_json = json;
            }
            if let Err(error) = reply.check_publication() {
                reply.finish(Err(error));
                return true;
            }
            let frame = Frame::Call {
                call_id,
                action_id: &action_id,
                input_json: &input_json,
            };
            if !write_frame(connection, CONTROL_STREAM, &frame).await {
                reply.finish(Err(AgentError::Unavailable));
                return false;
            }
            pending.insert(call_id, PendingCall::Action(reply));
            true
        }
        Command::Attach {
            id: attachment_id,
            session_id,
            stream_id,
            last_out_seq,
            last_in_seq,
            output,
            input_credit,
            reply,
        } => {
            #[cfg(feature = "remote")]
            if let Peer::Remote(link) = &connection.peer
                && link.admit_operation().await.is_err()
            {
                let _ = reply.send(Err(AgentError::Unavailable));
                return false;
            }
            if stream_id == 0 || stream_id % 2 != 0 {
                let _ = reply.send(Err(AgentError::Protocol));
                return true;
            }
            // The leg-B reserve (D214) bounds the streams of one link. A new
            // stream past the bound is refused here, before anything is sent,
            // so the browser hears a Close at once. A reattach of a stream
            // already routed is not new and passes.
            if !routes.contains_key(&stream_id)
                && routes.len() >= infraternal_plugin_api::channel::MAX_TERMINAL_STREAMS
            {
                let _ = reply.send(Err(AgentError::StreamLimit));
                return true;
            }
            #[cfg(feature = "remote")]
            if let Peer::Remote(link) = &connection.peer
                && !link.admits_terminal(stream_id)
            {
                let _ = reply.send(Err(AgentError::Rejected));
                return true;
            }
            if let Some(previous) = routes.get(&stream_id).copied() {
                if attachments
                    .get(&previous)
                    .is_none_or(|old| old.session_id != session_id)
                {
                    let _ = reply.send(Err(AgentError::Protocol));
                    return true;
                }
                // A resumed browser may reclaim its writer before the old
                // handle's best-effort Detach arrives. Retire the remote route
                // too: shared dispatch rejects Attach on an already-open stream.
                if !write_frame(
                    connection,
                    stream_id,
                    &Frame::Close {
                        code: 1000,
                        reason: "writer reattached",
                    },
                )
                .await
                {
                    let _ = reply.send(Err(AgentError::Unavailable));
                    return false;
                }
                attachments.remove(&previous);
                routes.remove(&stream_id);
            }
            if !send_attach(connection, stream_id, session_id, last_out_seq, last_in_seq).await {
                let _ = reply.send(Err(AgentError::Unavailable));
                // Only this terminal is refused when the rest of the link still works;
                // the browser attaches it again after its usual backoff (#562).
                return contain_terminal_failure(connection, stream_id).await;
            }
            routes.insert(stream_id, attachment_id);
            attachments.insert(
                attachment_id,
                AttachmentState {
                    session_id,
                    stream_id,
                    last_out_seq,
                    last_in_seq,
                    last_input_end: last_in_seq,
                    unacknowledged: BytesMut::new(),
                    input_credit,
                    credit: 0,
                    awaiting_ack: true,
                    replaying: false,
                    output: output.into(),
                },
            );
            let _ = reply.send(Ok((attachment_id, stream_id)));
            true
        }
        Command::Reply {
            attachment_id,
            query_seq,
            bytes,
            expires,
        } => {
            let Some(attachment) = attachments.get(&attachment_id) else {
                crate::terminal_queries::record_drop();
                return true;
            };
            if std::time::Instant::now() >= expires || attachment.replaying {
                crate::terminal_queries::record_drop();
                return true;
            }
            // A timed-out partial frame retires the link rather than leaving an
            // ambiguous stream prefix. Accepted replies are never replayed.
            let delivered = tokio::time::timeout_at(
                expires.into(),
                write_frame(
                    connection,
                    attachment.stream_id,
                    &Frame::InputReply {
                        query_seq,
                        bytes: &bytes,
                    },
                ),
            )
            .await
            .unwrap_or(false);
            if !delivered {
                crate::terminal_queries::record_drop();
            }
            delivered
        }
        Command::Input {
            attachment_id,
            frame,
        } => {
            let Some(attachment) = attachments.get(&attachment_id) else {
                return true;
            };
            let Ok(decoded) = decode_muxed_frame(&frame) else {
                return true;
            };
            if decoded.stream_id == CONTROL_STREAM || decoded.stream_id % 2 == 0 {
                return false;
            }
            let stream_id = attachment.stream_id;
            let b_frame = match decoded.frame {
                Frame::Input { in_seq, bytes } => {
                    let Some(end) = in_seq.checked_add(bytes.len() as u64) else {
                        return false;
                    };
                    let Some(attachment) = attachments.get_mut(&attachment_id) else {
                        return false;
                    };
                    if in_seq > attachment.last_input_end {
                        return false;
                    }
                    let append_from = in_seq.max(attachment.last_input_end);
                    if end > append_from {
                        let Ok(skip) = usize::try_from(append_from - in_seq) else {
                            return false;
                        };
                        let additional = &bytes[skip..];
                        if attachment
                            .unacknowledged
                            .len()
                            .saturating_add(additional.len())
                            > MAX_FRAME_LEN
                        {
                            // Public handles wait for byte credit. A bypass or
                            // invalid producer may retire only its own writer;
                            // it cannot close the host transport or lose silently.
                            return retire_stream(
                                connection,
                                attachments,
                                routes,
                                attachment_id,
                                stream_id,
                                "input credit exceeded; reattach",
                            )
                            .await;
                        }
                        attachment.unacknowledged.extend_from_slice(additional);
                    }
                    attachment.last_input_end = attachment.last_input_end.max(end);
                    // A replacement must learn the authoritative cursor before it
                    // forwards queued input, including input accepted during the move.
                    if attachment.replaying {
                        return true;
                    }
                    let forward_from = in_seq.max(attachment.last_in_seq);
                    if end <= forward_from {
                        return true;
                    }
                    let Ok(skip) = usize::try_from(forward_from - in_seq) else {
                        return false;
                    };
                    let Some(bytes) = bytes.get(skip..) else {
                        return false;
                    };
                    Frame::Input {
                        in_seq: forward_from,
                        bytes,
                    }
                }
                Frame::Resize {
                    cols,
                    rows,
                    px_w,
                    px_h,
                } => Frame::Resize {
                    cols,
                    rows,
                    px_w,
                    px_h,
                },
                Frame::Ping { nonce, sent_us } => Frame::Ping { nonce, sent_us },
                Frame::Credit { bytes } => {
                    let Some(attachment) = attachments.get_mut(&attachment_id) else {
                        return false;
                    };
                    let Some(credit) = attachment.credit.checked_add(u64::from(bytes)) else {
                        return false;
                    };
                    if credit > MAX_OUTPUT_CREDIT {
                        return false;
                    }
                    attachment.credit = credit;
                    Frame::Credit { bytes }
                }
                _ => return false,
            };
            write_frame(connection, stream_id, &b_frame).await
        }
        Command::Detach { attachment_id } => {
            if let Some(attachment) = attachments.remove(&attachment_id) {
                routes.remove(&attachment.stream_id);
                return write_frame(
                    connection,
                    attachment.stream_id,
                    &Frame::Close {
                        code: 1000,
                        reason: "detached",
                    },
                )
                .await;
            }
            true
        }
    }
}

// Receiver cancellation frees bounded admission on the next control request.
// The preparation namespace handles any later reply without retaining tombstones.
fn prune_cancelled_preparations(pending: &mut HashMap<u32, PendingCall>) {
    pending.retain(|_, call| {
        #[cfg(feature = "remote")]
        if let PendingCall::Revoke(reply) = call {
            return !reply.is_closed();
        }
        !matches!(call, PendingCall::Preparation(reply) if reply.is_closed())
    });
}

fn allocate_call_id(
    connection: &mut AgentConnection,
    pending: &HashMap<u32, PendingCall>,
    purpose: u32,
) -> Option<u32> {
    let start = connection.next_call_id;
    loop {
        let candidate = connection.next_call_id | purpose;
        connection.next_call_id =
            (connection.next_call_id.wrapping_add(1) & !BACKGROUND_CALL_BITS).max(1);
        if !pending.contains_key(&candidate) {
            return Some(candidate);
        }
        if connection.next_call_id == start {
            return None;
        }
    }
}

async fn send_attach(
    connection: &mut AgentConnection,
    stream_id: u32,
    session_id: [u8; 16],
    last_out_seq: u64,
    last_in_seq: u64,
) -> bool {
    write_frame(
        connection,
        stream_id,
        &Frame::AttachTerm {
            session_id: &session_id,
            last_out_seq,
            last_in_seq,
        },
    )
    .await
}

async fn reattach_all(
    connection: &mut AgentConnection,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
) -> bool {
    for (id, attachment) in attachments.iter_mut() {
        let stream_id = attachment.stream_id;
        if !reattach(connection, attachment).await {
            return false;
        }
        routes.insert(stream_id, *id);
    }
    true
}

/// Close/Attach reuse the same durable writer; only unspent output credit returns.
async fn reattach(connection: &mut AgentConnection, attachment: &mut AttachmentState) -> bool {
    let stream_id = attachment.stream_id;
    attachment.awaiting_ack = true;
    attachment.replaying = true;
    if !send_attach(
        connection,
        stream_id,
        attachment.session_id,
        attachment.last_out_seq,
        attachment.last_in_seq,
    )
    .await
    {
        return false;
    }
    if attachment.credit != 0 {
        let Ok(bytes) = u32::try_from(attachment.credit) else {
            return false;
        };
        if !write_frame(connection, stream_id, &Frame::Credit { bytes }).await {
            return false;
        }
    }
    true
}

/// Content-free notices are bounded and bound to the attached session before forwarding.
#[derive(Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
enum TerminalNotice {
    #[serde(rename = "terminal.snapshot")]
    Snapshot {
        session_id: String,
        seq: u64,
        approximate: bool,
    },
    #[serde(rename = "terminal.snapshot_unavailable")]
    Unavailable { session_id: String, seq: u64 },
    #[serde(rename = "terminal.replay_complete")]
    ReplayComplete {
        session_id: String,
        #[serde(deserialize_with = "deserialize_replay_cursor")]
        out_seq: u64,
        #[serde(default)]
        cols: Option<u16>,
        #[serde(default)]
        rows: Option<u16>,
    },
    #[serde(rename = "terminal.query_replies_unavailable")]
    QueryRepliesUnavailable { session_id: String },
    #[serde(rename = "terminal.exited")]
    Exited {
        session_id: String,
        status: i32,
        final_seq: u64,
        #[serde(default)]
        retired: bool,
    },
    /// The host terminal stopped or resumed echoing typed keys (#569). It
    /// only stops the viewer's predictive echo, so it is forwarded as is.
    #[serde(rename = "terminal.echo")]
    Echo {
        session_id: String,
        seq: u64,
        hidden: bool,
    },
}

impl TerminalNotice {
    /// The session the notice names, checked against the attachment before
    /// it is forwarded; the other fields are only shape-checked here.
    fn session_id(&self) -> &str {
        // Cursor/status fields validate JSON shape; wire Snapshot/Ack remain authoritative.
        match self {
            Self::Snapshot {
                session_id,
                seq,
                approximate,
            } => {
                let _ = (seq, approximate);
                session_id
            }
            Self::Unavailable { session_id, seq } => {
                let _ = seq;
                session_id
            }
            Self::ReplayComplete {
                session_id,
                out_seq,
                cols,
                rows,
            } => {
                let _ = (out_seq, cols, rows);
                session_id
            }
            Self::QueryRepliesUnavailable { session_id } => session_id,
            Self::Echo {
                session_id,
                seq,
                hidden,
            } => {
                let _ = (seq, hidden);
                session_id
            }
            Self::Exited {
                session_id,
                status,
                final_seq,
                retired,
            } => {
                let _ = (status, final_seq, retired);
                session_id
            }
        }
    }
}

/// Replay fences encode their full u64 cursor as canonical decimal JSON text.
fn deserialize_replay_cursor<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let decimal = String::deserialize(deserializer)?;
    if decimal.is_empty()
        || (decimal.len() > 1 && decimal.starts_with('0'))
        || !decimal.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(<D::Error as serde::de::Error>::custom(
            "invalid replay cursor",
        ));
    }
    decimal
        .parse::<u64>()
        .map_err(<D::Error as serde::de::Error>::custom)
}

/// Enforce the maximum plugin action payload size on incoming node replies.
fn bounded_action_result(json: Vec<u8>) -> Result<Vec<u8>, AgentError> {
    if json.len() <= infraternal_plugin_api::MAX_ACTION_BYTES {
        Ok(json)
    } else {
        Err(AgentError::Protocol)
    }
}

// Incoming wire cases share actor-owned sequence accounting and bounded output senders.
/// Applies one frame from the infraternal agent to this connection's state:
/// attachments and routes, and the reply to the pending call it answers
/// (opens, actions, revocations). Returns whether the connection stays
/// usable; a protocol error ends it.
async fn process_incoming(
    incoming: Incoming,
    connection: &mut AgentConnection,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    pending: &mut HashMap<u32, PendingCall>,
) -> bool {
    match incoming {
        #[cfg(feature = "remote")]
        Incoming::Activate => false,
        Incoming::Result { call_id, ok, json } => {
            let Some(call) = pending.remove(&call_id) else {
                // A preparation or cleanup timeout can win before the node reply.
                // Unknown ordinary results still fail closed as protocol errors.
                return call_id & BACKGROUND_CALL_BITS != 0;
            };
            if !ok {
                match call {
                    #[cfg(feature = "remote")]
                    PendingCall::Revoke(reply) => {
                        let _ = reply.send(Err(AgentError::Rejected));
                    }
                    PendingCall::Open(reply) => {
                        let _ = reply.send(Err(refused_open(&json)));
                    }
                    // The device's reason survives (#893): a lease must tell a final
                    // refusal (`permission`) from a busy device.
                    PendingCall::Action(reply) => reply
                        .finish(Err(BrowserPeerRefusal::parse(&json)
                            .map_or(AgentError::Rejected, AgentError::Refused))),
                    PendingCall::Preparation(reply) => {
                        let _ = reply.send(Err(AgentError::Rejected));
                    }
                    #[cfg(feature = "remote")]
                    PendingCall::Control(reply) => {
                        let _ = reply.send(Err(AgentError::Rejected));
                    }
                }
                return true;
            }
            match call {
                #[cfg(feature = "remote")]
                PendingCall::Revoke(reply) => {
                    // Strict about shape, but it accepts the agent's D353
                    // warning ("background programs may remain"): a revoke
                    // that carried it was a protocol error, so the server
                    // never recorded the revocation as done and kept
                    // retrying it (#355).
                    #[derive(serde::Deserialize)]
                    #[serde(deny_unknown_fields)]
                    struct RevokeReply {
                        revoked: bool,
                        #[serde(default)]
                        warning: Option<String>,
                        // D356: what the agent found in the person's access
                        // files, for the owner. Bounded and cleaned again
                        // here, because the host is less trusted than the
                        // server. Never logged.
                        #[serde(default)]
                        access: Option<crate::access_report::AccessReport>,
                    }
                    // Serde structs also accept positional arrays. Cleanup
                    // acknowledgements declare an object, so reject that shape.
                    let outcome =
                        if json.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'{') {
                            serde_json::from_slice::<RevokeReply>(&json)
                                .map_err(|_| AgentError::Protocol)
                                .and_then(|result| {
                                    if result.revoked {
                                        // An agent older than D356 sends no
                                        // report: say so, never "unchanged".
                                        let mut report = result.access.unwrap_or_else(|| {
                                            crate::access_report::AccessReport::not_checked(
                                                crate::access_report::Reason::OlderAgent,
                                            )
                                        });
                                        // D353's warning is kept for the owner.
                                        report.warning = result.warning;
                                        Ok(Revoked {
                                            report: Some(report.bounded()),
                                        })
                                    } else {
                                        Err(AgentError::Rejected)
                                    }
                                })
                        } else {
                            Err(AgentError::Protocol)
                        };
                    let _ = reply.send(outcome);
                }
                PendingCall::Open(reply) => {
                    let session = serde_json::from_slice::<OpenResult>(&json);
                    let result = session
                        .ok()
                        .and_then(|value| {
                            decode_session_id(&value.session_id).map(|session_id| TerminalOpened {
                                session_id,
                                account: value.account,
                                requested_account: value.requested_account,
                                fallback: value.fallback,
                                note: value.note,
                            })
                        })
                        .ok_or(AgentError::Protocol);
                    let _ = reply.send(result);
                }
                #[cfg(feature = "remote")]
                PendingCall::Control(reply) => {
                    let _ = reply.send(Ok(json));
                }
                PendingCall::Action(reply) => reply.finish(bounded_action_result(json)),
                PendingCall::Preparation(reply) => {
                    let _ = reply.send(bounded_action_result(json));
                }
            }
            true
        }
        Incoming::Output {
            stream_id,
            out_seq,
            bytes,
        } => {
            let Some(attachment_id) = routes.get(&stream_id).copied() else {
                return true;
            };
            let Some(attachment) = attachments.get_mut(&attachment_id) else {
                return false;
            };
            let Some(end) = out_seq.checked_add(bytes.len() as u64) else {
                return false;
            };
            if end <= attachment.last_out_seq {
                return true;
            }
            if out_seq != attachment.last_out_seq {
                return retire_stream(
                    connection,
                    attachments,
                    routes,
                    attachment_id,
                    stream_id,
                    "reader fell behind; reattach",
                )
                .await;
            }
            if end - out_seq > attachment.credit {
                return false;
            }
            if attachment
                .output
                .try_send(TerminalOutput::Output { out_seq, bytes })
                .is_err()
            {
                return retire_stream(
                    connection,
                    attachments,
                    routes,
                    attachment_id,
                    stream_id,
                    "reader fell behind; reattach",
                )
                .await;
            }
            attachment.credit -= end - out_seq;
            attachment.last_out_seq = end;
            // Ready socket bursts otherwise retire a healthy four-frame receiver before it runs.
            tokio::task::yield_now().await;
            true
        }
        Incoming::Snapshot {
            stream_id,
            out_seq,
            bytes,
        } => {
            let Some(attachment_id) = routes.get(&stream_id).copied() else {
                return true;
            };
            let Some(attachment) = attachments.get_mut(&attachment_id) else {
                return false;
            };
            if out_seq < attachment.last_out_seq {
                return false;
            }
            let length = bytes.len() as u64;
            if length > attachment.credit {
                return false;
            }
            if attachment
                .output
                .try_send(TerminalOutput::Snapshot { out_seq, bytes })
                .is_err()
            {
                return retire_stream(
                    connection,
                    attachments,
                    routes,
                    attachment_id,
                    stream_id,
                    "reader fell behind; reattach",
                )
                .await;
            }
            attachment.credit -= length;
            attachment.last_out_seq = out_seq;
            true
        }
        Incoming::Event {
            stream_id,
            event_json,
        } => {
            let Some(attachment_id) = routes.get(&stream_id).copied() else {
                return true;
            };
            let Some(attachment) = attachments.get_mut(&attachment_id) else {
                return false;
            };
            let Ok(notice) = serde_json::from_slice::<TerminalNotice>(&event_json) else {
                return false;
            };
            if decode_session_id(notice.session_id()) != Some(attachment.session_id) {
                return false;
            }
            // The same queue preserves notice/repaint ordering and retires a slow viewer only.
            if attachment
                .output
                .try_send(TerminalOutput::Event { event_json })
                .is_err()
            {
                return retire_stream(
                    connection,
                    attachments,
                    routes,
                    attachment_id,
                    stream_id,
                    "reader fell behind; reattach",
                )
                .await;
            }
            true
        }
        Incoming::Ack {
            stream_id,
            in_seq_acked,
        } => {
            let Some(attachment_id) = routes.get(&stream_id).copied() else {
                return true;
            };
            let Some(attachment) = attachments.get_mut(&attachment_id) else {
                return false;
            };
            if in_seq_acked < attachment.last_in_seq {
                return true;
            }
            if !attachment.awaiting_ack && in_seq_acked > attachment.last_input_end {
                return false;
            }
            // The backend may have accepted input whose Ack died with the old browser.
            // Its first reattach Ack is authoritative for this same durable writer.
            let replay = attachment.replaying;
            attachment.replaying = false;
            let acknowledged = usize::try_from(in_seq_acked - attachment.last_in_seq)
                .unwrap_or(usize::MAX)
                .min(attachment.unacknowledged.len());
            let _ = attachment.unacknowledged.split_to(acknowledged);
            if attachment.unacknowledged.is_empty() {
                attachment.unacknowledged = BytesMut::new();
            }
            attachment.last_input_end = attachment.last_input_end.max(in_seq_acked);
            attachment.awaiting_ack = false;
            attachment.last_in_seq = in_seq_acked;
            attachment.input_credit.send_replace(in_seq_acked);
            if attachment
                .output
                .try_send(TerminalOutput::Ack { in_seq_acked })
                .is_err()
            {
                return retire_stream(
                    connection,
                    attachments,
                    routes,
                    attachment_id,
                    stream_id,
                    "reader fell behind; reattach",
                )
                .await;
            }
            if replay && !attachment.unacknowledged.is_empty() {
                // Retention bounds aggregate payload, while the wire limit
                // also counts Input's type byte and eight-byte sequence.
                let mut sequence = in_seq_acked;
                for bytes in attachment
                    .unacknowledged
                    .chunks(MAX_FRAME_LEN - 1 - size_of::<u64>())
                {
                    if !write_frame(
                        connection,
                        stream_id,
                        &Frame::Input {
                            in_seq: sequence,
                            bytes,
                        },
                    )
                    .await
                    {
                        return false;
                    }
                    let Ok(length) = u64::try_from(bytes.len()) else {
                        return false;
                    };
                    let Some(next) = sequence.checked_add(length) else {
                        return false;
                    };
                    sequence = next;
                }
            }
            true
        }
        Incoming::Close {
            stream_id,
            code,
            reason,
        } => {
            let Some(attachment_id) = routes.remove(&stream_id) else {
                return true;
            };
            let Some(attachment) = attachments.remove(&attachment_id) else {
                return false;
            };
            // Retirement is local even when the consumer has already dropped or filled its queue.
            let _ = attachment.output.try_send(TerminalOutput::Closed {
                who: CloseWho::InfraternalAgent,
                code,
                reason,
            });
            true
        }
        Incoming::Ping { nonce, sent_us } => {
            write_frame(connection, CONTROL_STREAM, &Frame::Pong { nonce, sent_us }).await
        }
        Incoming::Pong { .. } => {
            // Stream-zero Pongs were correlated with the shared host lease above. Any terminal
            // stream reply is stale and must not renew an attachment-specific lease.
            true
        }
        #[cfg(feature = "mesh")]
        Incoming::RelayWake(_) => true,
        #[cfg(feature = "remote")]
        Incoming::BrowserPeer { .. } => true,
        Incoming::ControlEvent
        | Incoming::SessionInventory(_)
        | Incoming::SessionEnded(_)
        | Incoming::Activity
        | Incoming::WindowRequest(_) => true,
        Incoming::Disconnected | Incoming::Hello { .. } => false,
    }
}

/// A full reader or an invalid input producer retires only its attachment. The PTY/ring remain
/// in the shim; reconnect can catch up from the browser's last delivered offset.
async fn retire_stream(
    connection: &mut AgentConnection,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    attachment_id: u64,
    stream_id: u32,
    reason: &'static str,
) -> bool {
    attachments.remove(&attachment_id);
    routes.remove(&stream_id);
    write_frame(connection, stream_id, &Frame::Close { code: 1013, reason }).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionInventoryEvent {
    #[serde(rename = "type")]
    kind: String,
    session_ids: Vec<uuid::Uuid>,
}

/// Accept only the agent's bounded, full live-shim snapshot on the control stream.
fn decode_session_inventory(event: &[u8]) -> Option<Vec<[u8; 16]>> {
    let snapshot: SessionInventoryEvent = serde_json::from_slice(event).ok()?;
    if snapshot.kind != "terminal.sessions.snapshot" {
        return None;
    }
    let ids: Vec<[u8; 16]> = snapshot
        .session_ids
        .into_iter()
        .map(|id| *id.as_bytes())
        .collect();
    let unique: std::collections::HashSet<[u8; 16]> = ids.iter().copied().collect();
    (unique.len() == ids.len()).then_some(ids)
}

/// The exact `terminal.session.ended` report: at most 1024 bytes, these three
/// fields and nothing else (contracts/wire.md). Anything else is not one.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionEndedEvent {
    /// The Event type; only `terminal.session.ended` is a report.
    #[serde(rename = "type")]
    kind: String,
    /// The session that ended.
    session_id: uuid::Uuid,
    /// True when the session was taken down rather than its program ending by itself.
    retired: bool,
}

/// Whether the Event is a JSON object at all. A derived struct decoder also
/// accepts the array form (`["terminal.session.ended", "<id>", false]`), which
/// the wire contract does not allow, so the exact-shape decoders check this
/// first.
fn is_json_object(event: &[u8]) -> bool {
    event.trim_ascii_start().first() == Some(&b'{')
}

/// Decode a device's session-ended report, or `None` when the Event is not one
/// or is malformed (a malformed report is dropped like any unknown Event).
fn decode_session_ended(event: &[u8]) -> Option<SessionEnd> {
    if event.len() > 1024 || !is_json_object(event) {
        return None;
    }
    let report: SessionEndedEvent = serde_json::from_slice(event).ok()?;
    (report.kind == "terminal.session.ended").then_some(SessionEnd {
        id: *report.session_id.as_bytes(),
        retired: report.retired,
    })
}

/// The exact `terminal.activity` flag: its type and no other field
/// (contracts/wire.md). A struct with a field, not a unit variant, so that
/// `deny_unknown_fields` applies.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActivityFlag {
    /// The Event type; only `terminal.activity` is a flag.
    #[serde(rename = "type")]
    kind: String,
}

/// Whether the Event is exactly a device's activity flag, at most 64 bytes.
fn is_activity_flag(event: &[u8]) -> bool {
    event.len() <= 64
        && is_json_object(event)
        && serde_json::from_slice::<ActivityFlag>(event)
            .is_ok_and(|flag| flag.kind == "terminal.activity")
}

/// Leave other bounded control Events available for protocol extensions.
fn is_session_inventory_event(event: &[u8]) -> bool {
    serde_json::from_slice::<serde_json::Value>(event).is_ok_and(|value| {
        value.get("type").and_then(serde_json::Value::as_str) == Some("terminal.sessions.snapshot")
    })
}

/// Keep inventory Events separate from bounded terminal notices on the data streams.
fn decode_event(stream_id: u32, sub_id: u32, event_json: &[u8], wire: &Bytes) -> Option<Incoming> {
    if sub_id != 0 {
        return None;
    }
    if stream_id == CONTROL_STREAM {
        if is_session_inventory_event(event_json) {
            return decode_session_inventory(event_json).map(Incoming::SessionInventory);
        }
        if let Some(end) = decode_session_ended(event_json) {
            return Some(Incoming::SessionEnded(end));
        }
        if is_activity_flag(event_json) {
            return Some(Incoming::Activity);
        }
        // An `infraternal windows` request has its own, larger bound for its note (D493).
        if event_json.len() <= crate::WINDOW_REQUEST_BYTES
            && serde_json::from_slice::<serde_json::Value>(event_json)
                .is_ok_and(|value| value["type"] == "windows.request")
        {
            return Some(Incoming::WindowRequest(share_payload(wire, event_json)?));
        }
        if event_json.len() > 1024 {
            return None;
        }
        // Capability notices share the control stream with full session censuses.
        // Retain their bounded payload for the actor's independent capability watch.
        if serde_json::from_slice::<serde_json::Value>(event_json)
            .is_ok_and(|value| value["type"] == "plugin.event" || value["type"] == "plugins.resync")
        {
            return Some(Incoming::Event {
                stream_id,
                event_json: share_payload(wire, event_json)?,
            });
        }
        return Some(Incoming::ControlEvent);
    }
    if event_json.len() > 1024 {
        return None;
    }
    Some(Incoming::Event {
        stream_id,
        event_json: share_payload(wire, event_json)?,
    })
}

/// Decode the next complete host-link frame while preserving its borrowed payload.
/// Correlated Pong frames carry only scalar state, so consume them without
/// allocating or retaining a payload buffer.
async fn read_incoming(connection: &mut AgentConnection) -> Option<Incoming> {
    loop {
        match decode_muxed_frame(&connection.receive) {
            Ok(decoded) => {
                // Pongs contain only liveness scalars. Consume their already
                // validated envelope without sharing a buffer or decoding it
                // again; payload frames retain the existing borrowed path.
                if let Frame::Pong { nonce, sent_us } = decoded.frame {
                    let stream_id = decoded.stream_id;
                    let wire_len = decoded.wire_len;
                    if stream_id % 2 != 0 {
                        return None;
                    }
                    connection.receive.advance(wire_len);
                    return Some(Incoming::Pong {
                        stream_id,
                        nonce,
                        sent_us,
                    });
                }
                let wire = connection.receive.split_to(decoded.wire_len).freeze();
                let decoded = decode_muxed_frame(&wire).ok()?;
                let stream_id = decoded.stream_id;
                let frame = match decoded.frame {
                    #[cfg(feature = "remote")]
                    Frame::Call {
                        call_id: 0,
                        action_id: "transport.activate",
                        input_json,
                    } if stream_id == 0
                        && crate::remote_standby::activation(input_json).is_ok()
                        && matches!(&connection.peer, Peer::Remote(link) if link.primed()) =>
                    {
                        Incoming::Activate
                    }
                    Frame::Result { call_id, ok, json }
                        if json.len() <= infraternal_plugin_api::channel::MAX_CONTROL_JSON =>
                    {
                        Incoming::Result {
                            call_id,
                            ok,
                            json: json.to_vec(),
                        }
                    }
                    Frame::Output { out_seq, bytes } => Incoming::Output {
                        stream_id,
                        out_seq,
                        bytes: share_payload(&wire, bytes)?,
                    },
                    Frame::Snapshot { out_seq, bytes } => Incoming::Snapshot {
                        stream_id,
                        out_seq,
                        bytes: share_payload(&wire, bytes)?,
                    },
                    #[cfg(feature = "mesh")]
                    Frame::MeshRelayWake(wake) if stream_id == CONTROL_STREAM => {
                        Incoming::RelayWake(wake)
                    }
                    #[cfg(feature = "remote")]
                    Frame::BrowserPeer { link, bytes } if stream_id == CONTROL_STREAM => {
                        Incoming::BrowserPeer {
                            link,
                            bytes: bytes.to_vec(),
                        }
                    }
                    Frame::Event { sub_id, event_json } => {
                        decode_event(stream_id, sub_id, event_json, &wire)?
                    }
                    Frame::Ack { in_seq_acked } => Incoming::Ack {
                        stream_id,
                        in_seq_acked,
                    },
                    Frame::Close { .. } if stream_id == CONTROL_STREAM => Incoming::Disconnected,
                    Frame::Close { code, reason } => Incoming::Close {
                        stream_id,
                        code,
                        reason: safe_agent_close_reason(reason),
                    },
                    Frame::Pong { nonce, sent_us } if stream_id % 2 == 0 => Incoming::Pong {
                        stream_id,
                        nonce,
                        sent_us,
                    },
                    Frame::Ping { nonce, sent_us } if stream_id == CONTROL_STREAM => {
                        Incoming::Ping { nonce, sent_us }
                    }
                    _ => return None,
                };
                if matches!(&frame, Incoming::Result { .. }) && stream_id != CONTROL_STREAM {
                    return None;
                }
                if matches!(
                    &frame,
                    Incoming::Output { .. }
                        | Incoming::Snapshot { .. }
                        | Incoming::Ack { .. }
                        | Incoming::Close { .. }
                ) && (stream_id == CONTROL_STREAM || stream_id % 2 != 0)
                {
                    return None;
                }
                // decode_event admits only capability notices as control-stream
                // Event payloads; ordinary terminal Events still require an even stream.
                if matches!(&frame, Incoming::Event {stream_id, ..} if stream_id % 2 != 0) {
                    return None;
                }
                return Some(frame);
            }
            Err(DecodeError::Incomplete) => {}
            Err(_) => return None,
        }
        if connection.receive.len() >= MAX_BUFFERED_WIRE {
            return None;
        }
        let read = match &mut connection.peer {
            Peer::Local { reader, .. } => {
                let count = reader.read(&mut connection.scratch).await.ok()?;
                connection
                    .receive
                    .extend_from_slice(&connection.scratch[..count]);
                count
            }
            #[cfg(feature = "remote")]
            Peer::Remote(link) => link
                .read(&mut connection.receive, &mut connection.scratch)
                .await
                .ok()?,
        };
        if read == 0 {
            return Some(Incoming::Disconnected);
        }
    }
}

/// Keep terminal payloads backed by the receive allocation instead of copying each frame.
fn share_payload(wire: &Bytes, payload: &[u8]) -> Option<Bytes> {
    if payload.is_empty() {
        return Some(Bytes::new());
    }
    let start = (payload.as_ptr() as usize).checked_sub(wire.as_ptr() as usize)?;
    let end = start.checked_add(payload.len())?;
    (end <= wire.len()).then(|| wire.slice(start..end))
}

/// Write one frame to the host within one second, saying whether the link can go on being used.
///
/// `false` means the caller must treat the link as lost. A control frame is handed to the owned
/// control lane when the link has one. On a QUIC link a frame that would open a terminal stream
/// fails at once if the agent has granted none, and a terminal's `Close` that cannot be written
/// retires that stream and still counts as delivered (#562).
async fn write_frame(connection: &mut AgentConnection, stream_id: u32, frame: &Frame<'_>) -> bool {
    #[cfg(feature = "remote")]
    if stream_id == CONTROL_STREAM
        && let Some(sender) = &connection.owned_control
    {
        let mut encoded = Vec::new();
        if infraternal_protocol::encode_frame_into(frame, &mut encoded).is_err()
            || encoded.len() > writes::CONTROL_FLIGHT
        {
            return false;
        }
        // Only the trusted retirement finalizer produces this fixed action.
        // Its dedicated mailbox stays available while ordinary control is full;
        // the write owner drains it before admitting another ordinary flight.
        if matches!(
            frame,
            Frame::Call {
                action_id: "terminal.login.revoke",
                ..
            }
        ) {
            return connection
                .owned_cleanup
                .as_ref()
                .is_some_and(|cleanup| cleanup.send(Bytes::from(encoded)).is_ok());
        }
        // Reliable control admission is guarded by readiness in the single
        // actor turn. A best-effort Pong may lose that slot to queued work;
        // let the peer's reply deadline decide health instead of retiring here.
        return match sender.try_send(Bytes::from(encoded)) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => matches!(frame, Frame::Pong { .. }),
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        };
    }
    let (peer, encode) = (&mut connection.peer, &mut connection.encode);
    if encode_muxed_frame_into(stream_id, frame, encode).is_err() {
        return false;
    }
    let delivered = matches!(
        tokio::time::timeout(Duration::from_secs(1), async {
            match peer {
                Peer::Local { writer, .. } => writer.write_all(encode).await,
                // The actor never waits for the agent to grant a stream (#562).
                #[cfg(feature = "remote")]
                Peer::Remote(link) => {
                    link.write_without_waiting_for_a_stream(stream_id, frame, encode)
                        .await
                }
            }
        })
        .await,
        Ok(Ok(()))
    );
    // A terminal's Close that cannot be written (the agent stopped reading that stream) is
    // delivered by retiring the stream, which ends the terminal on the host just as well.
    delivered
        || (matches!(frame, Frame::Close { .. })
            && contain_terminal_failure(connection, stream_id).await)
}

/// After a failed write on one terminal's stream, retire that stream alone when the rest of
/// the host link still works (#562).
///
/// Returns `false` when nothing can be contained, so the caller must treat the link as lost:
/// the control stream, a local or single-stream peer, or a remote link that is closed or no
/// longer authorized.
#[cfg_attr(
    not(feature = "remote"),
    expect(
        clippy::unused_async,
        reason = "Keep the async signature identical when remote hosts are compiled out."
    )
)]
async fn contain_terminal_failure(connection: &mut AgentConnection, stream_id: u32) -> bool {
    #[cfg(feature = "remote")]
    if stream_id != CONTROL_STREAM
        && let Peer::Remote(link) = &connection.peer
        && link.survives_terminal_failure()
    {
        link.retire_writer(stream_id).await;
        return true;
    }
    #[cfg(not(feature = "remote"))]
    let _ = (connection, stream_id);
    false
}

/// Retire a failed link before notifying viewers and handing it to background cleanup.
#[cfg_attr(test, track_caller)]
fn connection_lost(
    mut connection: AgentConnection,
    attachments: &mut HashMap<u64, AttachmentState>,
    routes: &mut HashMap<u32, u64>,
    pending: &mut HashMap<u32, PendingCall>,
) {
    connection.interrupt();
    // Measurement fixtures name the actor branch that retired a primary.
    #[cfg(test)]
    TEST_CLOSE_LINES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .push(std::panic::Location::caller().line());
    routes.clear();
    notify_reconnecting(attachments);
    for (_, call) in pending.drain() {
        call.refuse(AgentError::Unavailable);
    }
    // An old child gets bounded TERM/KILL cleanup independently of recovery.
    // Accepted shim input and surviving session processes remain authoritative.
    tokio::spawn(cleanup_connection(connection));
}

/// A new or promoted host link restarts the lease without reusing correlation IDs;
/// a doubt raised earlier never confirms windows on the current link [#234].
fn fresh_host_lease(liveness: &mut Liveness, doubted: &mut Vec<u64>) {
    liveness.restart();
    doubted.clear();
}

/// One tick of doubt reporting for the primary host link [D300]. Every tick of
/// a doubt episode offers the notice again, so a window whose queue was full
/// when the episode began is told once it has room (it is skipped while it is
/// already in `doubted`). The recovery side retries the same way [#234].
fn report_doubt(
    liveness: &mut Liveness,
    doubted: &mut Vec<u64>,
    attachments: &HashMap<u64, AttachmentState>,
) {
    if liveness.doubt_started() || liveness.doubtful() {
        notify_doubt(false, doubted, attachments);
    } else if !doubted.is_empty() {
        notify_doubt(true, doubted, attachments);
    }
}

/// Tells settled windows that the shared host link is doubtful, or that it
/// answered again [D300]. Doubt never changes the link, and recovery confirms
/// only the windows that doubt reached; replays and rebinds own their fences.
/// A window whose queue is full keeps its place: it is told on a later tick,
/// so none waits for a confirmation it never receives and none is retired.
fn notify_doubt(
    recovered: bool,
    doubted: &mut Vec<u64>,
    attachments: &HashMap<u64, AttachmentState>,
) {
    let settled = |a: &AttachmentState| !a.awaiting_ack;
    if recovered {
        doubted.retain(|id| {
            attachments.get(id).is_some_and(|a| {
                settled(a) && a.output.try_send(TerminalOutput::Recovered).is_err()
            })
        });
    } else {
        for (&id, a) in attachments {
            if settled(a)
                && !doubted.contains(&id)
                && a.output.try_send(TerminalOutput::LinkDoubt).is_ok()
            {
                doubted.push(id);
            }
        }
    }
}

/// A stalled host does not retire its surviving PTYs. A full consumer still
/// retires locally; never hold shared reconnection behind one output queue.
fn notify_reconnecting(attachments: &mut HashMap<u64, AttachmentState>) {
    attachments.retain(|_, attachment| {
        attachment
            .output
            .try_send(TerminalOutput::Reconnecting)
            .is_ok()
    });
}

/// Retire a lost or replaced connection: fence its remote link, then stop and reap its child.
/// Its child slot is released when `connection` drops at the end, after the reap (#562).
async fn cleanup_connection(mut connection: AgentConnection) {
    connection.interrupt();
    if let Some(pid) = connection.pid.take() {
        stop_child(pid).await;
    }
}

fn decode_session_id(value: &str) -> Option<[u8; 16]> {
    let parsed = uuid::Uuid::parse_str(value).ok()?;
    // Accept the real daemon's canonical UUID and the existing 32-hex core
    // result, but reject alternate spellings rather than normalizing authority.
    (value == parsed.simple().to_string() || value == parsed.hyphenated().to_string())
        .then(|| parsed.into_bytes())
}

/// Spawn a child with its default paths for process-boundary regression tests.
/// # Errors
/// Returns unavailable when socket, spawn or stream setup fails.
#[cfg(all(test, unix))]
fn spawn_socketpair_agent(
    executable: &std::path::Path,
) -> Result<(UnixStream, Option<nix::unistd::Pid>), AgentError> {
    spawn_socketpair_agent_with_mesh_state(executable, None, None, None)
}

/// Spawn the embedded child with a private Mesh-only state override when present.
///
/// The ordinary `--state` remains unset, so session rendezvous and non-Mesh plugin files retain
/// their existing runtime location.
/// # Errors
/// Returns unavailable when socket, argument, spawn or stream setup fails.
#[cfg(all(test, unix))]
fn spawn_socketpair_agent_with_mesh_state(
    executable: &std::path::Path,
    mesh_state: Option<&std::path::Path>,
    identity: Option<&crate::server_host::ServerHost>,
    mesh_server_host: Option<&str>,
) -> Result<(UnixStream, Option<nix::unistd::Pid>), AgentError> {
    spawn_socketpair_agent_with_paths(
        executable,
        mesh_state,
        identity,
        None,
        mesh_server_host,
        &ChildGrants::default(),
    )
}

/// What the server hands each embedded infraternal agent it starts, besides its control
/// socket and paths (D436, #892). The default hands nothing extra.
#[derive(Clone, Debug, Default)]
pub(crate) struct ChildGrants {
    /// The relay's UDP socket from the `relay-udp` socket unit (plan r8). The server never
    /// uses it; it keeps this close-on-exec copy and gives each child its own duplicate as
    /// `--relay-fd <n>`, so the socket outlives every child restart.
    #[cfg(unix)]
    pub(crate) relay_socket: Option<Arc<std::os::fd::OwnedFd>>,
    /// The relay port `relay_socket` is bound to, from the server's options. Each child is
    /// told it as `--relay-port` and keeps the socket only when it is bound there (#801 L1 d).
    /// Without it the socket is not handed on.
    #[cfg(unix)]
    pub(crate) relay_port: Option<u16>,
    /// Tell the child to refuse logins and shells as its own account
    /// (`--refuse-own-account`). Only the unprivileged system server sets it: its child runs
    /// as `infraternal-server`, and a shell there could read the server's data (D422).
    pub(crate) refuse_own_account: bool,
}

/// Spawn the embedded child with its optional private Mesh state and session folder.
///
/// `session_state`, when given, becomes the child's `--state`: its sessions and non-Mesh
/// plugin files live there instead of the default runtime folder. The unprivileged system
/// server uses `<data>/sessions`, since `/run/infraternal` is root's (D436, #892). `grants`
/// adds the relay socket (`--relay-fd`) when the server holds one. `identity` names the server
/// host's identity folder and installation ID, never key material (U5, #801, D436).
/// # Errors
/// Returns unavailable when socket, argument, spawn or stream setup fails.
#[cfg(unix)]
fn spawn_socketpair_agent_with_paths(
    executable: &std::path::Path,
    mesh_state: Option<&std::path::Path>,
    identity: Option<&crate::server_host::ServerHost>,
    session_state: Option<&std::path::Path>,
    mesh_server_host: Option<&str>,
    grants: &ChildGrants,
) -> Result<(UnixStream, Option<nix::unistd::Pid>), AgentError> {
    use std::{
        os::unix::net::UnixStream as StdUnixStream,
        process::{Command, Stdio},
    };

    let (parent, child) = StdUnixStream::pair().map_err(|_| AgentError::Unavailable)?;
    parent
        .set_nonblocking(true)
        .map_err(|_| AgentError::Unavailable)?;
    let stream = UnixStream::from_std(parent).map_err(|_| AgentError::Unavailable)?;
    let mut command = Command::new(executable);
    command.stdin(Stdio::null());
    infraternal_shim::prepare_child(&mut command);
    // Reserve a real, CLOEXEC slot in the parent. Only this handle is admitted
    // after fork, without taking a fixed slot that might hold the exec error pipe.
    let control = infraternal_shim::inherit_child_descriptor(&mut command, &child)
        .map_err(|_| AgentError::Unavailable)?;
    command.arg("agent").arg("--fd").arg(control.to_string());
    if let (Some(relay), Some(port)) = (grants.relay_socket.as_deref(), grants.relay_port) {
        // The same mechanism as the control socket: a close-on-exec duplicate in this process
        // whose flag is cleared only in the child, so no other program the server starts
        // inherits the relay's port (plan r10: two calls on one command are fine).
        let relay = infraternal_shim::inherit_child_descriptor(&mut command, relay)
            .map_err(|_| AgentError::Unavailable)?;
        command.arg("--relay-fd").arg(relay.to_string());
        command.arg("--relay-port").arg(port.to_string());
    }
    if grants.refuse_own_account {
        command.arg("--refuse-own-account");
    }
    if let Some(session_state) = session_state {
        command.arg("--state").arg(session_state);
    }
    if let Some(mesh_state) = mesh_state {
        command.arg("--mesh-state").arg(mesh_state);
    }
    if let Some(host) = mesh_server_host {
        command.arg("--mesh-server-host").arg(host);
    }
    // The server host's identity folder and ID, never key material (U5, #801, D436).
    if let Some(identity) = identity {
        command
            .arg("--identity-data")
            .arg(&identity.data)
            .arg("--installation")
            .arg(identity.installation.hyphenated().to_string());
    }
    if let Some(soft) = infraternal_shim::open_files::launcher_soft_limit() {
        command.env(infraternal_shim::open_files::HANDOFF_ENV, soft.to_string());
    }
    let process = command.spawn().map_err(|_| AgentError::Unavailable)?;
    let pid = nix::unistd::Pid::from_raw(process.id().cast_signed());
    // Command holds the reserved descriptor until it is dropped. The caller
    // owns process reaping through the existing PID-based shutdown path.
    drop(command);
    drop(child);
    tracing::debug!(
        pid = pid.as_raw(),
        "started embedded infraternal agent over inherited socketpair"
    );
    Ok((stream, Some(pid)))
}

/// Spawn the embedded child with its state paths on Unix platforms only.
/// # Errors
/// Returns unavailable on platforms without inherited Unix socketpairs.
#[cfg(not(unix))]
fn spawn_socketpair_agent_with_paths(
    _executable: &std::path::Path,
    _mesh_state: Option<&std::path::Path>,
    _identity: Option<&crate::server_host::ServerHost>,
    _session_state: Option<&std::path::Path>,
    _mesh_server_host: Option<&str>,
    _grants: &ChildGrants,
) -> Result<(UnixStream, Option<nix::unistd::Pid>), AgentError> {
    Err(AgentError::Unavailable)
}

/// Stop one embedded child and wait for its process to finish.
#[cfg(unix)]
async fn stop_child(pid: nix::unistd::Pid) {
    let _ = tokio::task::spawn_blocking(move || stop_child_sync(pid)).await;
}

/// Terminate and reap one embedded child even when no async runtime remains.
///
/// Actor cancellation runs `AgentConnection::drop` synchronously, before a restart can hand mesh
/// state to an older build. Keep the graceful signal window, then wait after `SIGKILL` so no
/// writer can survive that handoff.
#[cfg(unix)]
fn stop_child_sync(pid: nix::unistd::Pid) {
    use nix::sys::{
        signal::{Signal, kill},
        wait::{WaitPidFlag, WaitStatus, waitpid},
    };
    let mut graceful = None;
    loop {
        match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
            Ok(WaitStatus::StillAlive) | Err(nix::errno::Errno::EINTR) => {}
            // Reap only this child. On return, no later signal can target a
            // reused PID; ECHILD also retires the identity immediately.
            _ => return,
        }
        if graceful.is_none() {
            // Confirm the PID is still our unreaped child before signaling it; this avoids ever
            // sending a late signal to a process that reused a stale PID.
            let _ = kill(pid, Signal::SIGTERM);
            graceful = Some(std::time::Instant::now() + Duration::from_secs(2));
        }
        if graceful.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            let _ = kill(pid, Signal::SIGKILL);
            loop {
                match waitpid(pid, None) {
                    // Only an interrupted wait is retryable; every other result retires this child.
                    Err(nix::errno::Errno::EINTR) => {}
                    _ => return,
                }
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(not(unix))]
async fn stop_child(_pid: nix::unistd::Pid) {}

/// Keep non-Unix builds compatible with the connection's unconditional drop guard.
#[cfg(not(unix))]
fn stop_child_sync(_pid: nix::unistd::Pid) {}

#[cfg(test)]
#[path = "embedded_regressions.rs"]
mod regressions;

#[cfg(test)]
#[path = "session_exit_latency_tests.rs"]
mod exit_latency_tests;

/// Decoding and census checks for device session-ended reports and activity flags (#893, #770, D251).
#[cfg(test)]
#[path = "embedded_session_end_tests.rs"]
mod session_end_tests;

#[cfg(feature = "remote")]
#[path = "embedded_priming.rs"]
mod priming;

#[cfg(feature = "remote")]
async fn next_priming(
    hot: &mut priming::State,
    attachments: &HashMap<u64, AttachmentState>,
) -> priming::Event {
    hot.next(attachments).await
}
#[cfg(not(feature = "remote"))]
enum NoPriming {}
#[cfg(not(feature = "remote"))]
async fn next_priming(_state: &mut (), _: &HashMap<u64, AttachmentState>) -> NoPriming {
    std::future::pending().await
}

#[cfg(feature = "remote")]
#[path = "embedded_writes.rs"]
mod writes;
#[cfg(feature = "remote")]
async fn next_writes(writes: &mut writes::State) -> (u32, bool) {
    writes.next().await
}
#[cfg(not(feature = "remote"))]
async fn next_writes(_state: &mut ()) -> (u32, bool) {
    std::future::pending().await
}

/// Source lines of every `connection_lost` call, in order, for diagnostics.
#[cfg(test)]
pub(crate) static TEST_CLOSE_LINES: std::sync::Mutex<Vec<u32>> = std::sync::Mutex::new(Vec::new());

#[cfg(all(test, feature = "remote"))]
pub(crate) fn test_control_queue_state(peer: std::net::SocketAddr) -> Option<(bool, usize)> {
    writes::test_control_queue_state(peer)
}

/// Where the node's browser mesh datagrams go: one bounded queue per link the coordinator is
/// pumping (`crate::browser_mesh`, #580). The actor delivers without waiting; a link whose
/// pump fell [`BROWSER_LINK_QUEUE`] datagrams behind is forgotten, which ends its pump.
#[cfg(all(feature = "remote", feature = "mesh"))]
#[derive(Clone, Default)]
pub(crate) struct BrowserLinks(Arc<std::sync::Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>>);

/// Datagrams queued for one browser link's pump before the link is dropped.
#[cfg(all(feature = "remote", feature = "mesh"))]
const BROWSER_LINK_QUEUE: usize = 512;

#[cfg(all(feature = "remote", feature = "mesh"))]
impl BrowserLinks {
    /// The link table, even after a panic elsewhere poisoned its lock (entries stay valid).
    fn table(&self) -> std::sync::MutexGuard<'_, HashMap<u32, mpsc::Sender<Vec<u8>>>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Start a queue for `link`.
    fn register(&self, link: u32) -> mpsc::Receiver<Vec<u8>> {
        let (sender, receiver) = mpsc::channel(BROWSER_LINK_QUEUE);
        self.table().insert(link, sender);
        receiver
    }

    /// End `link`'s queue.
    fn forget(&self, link: u32) {
        self.table().remove(&link);
    }

    /// End every queue: the agent connection that held the links is gone.
    fn clear(&self) {
        let mut table = self.table();
        if !table.is_empty() {
            table.clear();
        }
    }

    /// Hand one datagram to `link`'s pump; drop it for an unknown link.
    fn deliver(&self, link: u32, bytes: Vec<u8>) {
        let mut table = self.table();
        // An empty datagram is the node's "link ended": hand it on (the bridge unlinks the relay
        // pair) and forget the link, which also ends its pump.
        let ended = bytes.is_empty();
        if let Some(sender) = table.get(&link)
            && (sender.try_send(bytes).is_err() || ended)
        {
            table.remove(&link);
        }
    }
}
