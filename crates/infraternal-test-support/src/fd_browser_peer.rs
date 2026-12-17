//! A test stand-in for a browser and its coordinator, so the real-binary terminal oracles reach
//! a shell over the private path (#893, D422 as amended 2026-12-11, D491).
//!
//! Since the cut, an infraternal agent refuses every terminal open and attach that arrives on a
//! server link. A browser reaches a shell only through a browser mesh link: the coordinator
//! calls `browser_peer.open`, the browser and the device run the post-quantum exchange and a
//! `WireGuard` tunnel over `BrowserPeer` datagrams, and leg A runs inside that tunnel. The Python
//! oracles in `scripts/` still speak plain leg A and leg B to `infraternal agent --fd`. This
//! module sits between them and translates, so they keep their assertions while every terminal
//! byte crosses the real browser path of the real binary.
//!
//! **This is test code only.** It drives an agent built with the debug-only
//! `test-only-fd-browser-peers` feature, which is the only build whose `--fd` link serves
//! browser peers. Nothing here is linked into a shipped binary: it lives behind this crate's
//! `fd-browser-peer` feature, which only dev-dependencies turn on.
//!
//! # How a test uses it
//!
//! 1. The Rust test starts one [`FdBrowserPeer`] and gives its [`FdBrowserPeer::socket`] path to
//!    the Python oracle in the [`SOCKET_ENV`] variable. The socket is created 0600 in a fresh
//!    0700 directory that only this account can enter.
//! 2. For each agent it starts, the oracle opens two connections to that socket with the same
//!    random 16-byte pairing token:
//!    - the *agent* connection, which first sends `b'A'` + token and is then handed to the agent
//!      as its `--fd` (so the agent's leg B ends here);
//!    - the *plain* connection, which first sends `b'P'` + token + a 16-byte client id, and then
//!      carries the oracle's own leg-A and leg-B frames in clear, exactly as before the cut.
//! 3. This side forwards every control frame unchanged, except:
//!    - `terminal.open` on stream 0 becomes a `login prepare` (when the oracle names no person),
//!      a `browser_peer.open` grant that opens the shell, the post-quantum exchange, the tunnel
//!      handshake and leg-A `Hello`/`Welcome`; the oracle gets the session id back;
//!    - frames on a terminal stream travel inside that stream's own tunnel, and the frames the
//!      device sends back inside it are handed to the oracle on the same stream. Inside the
//!      tunnel every such stream is `TUNNEL_STREAM`, as a browser's first terminal stream
//!      is: the device takes only odd client stream ids there, while oracles also open even
//!      ones (a second device on stream 2).
//!
//! Each oracle stream gets its own link, keyed by (client id, stream id, session), and the
//! link's `WireGuard` key is kept for the life of the test process. The device derives a
//! writer's identity from that key, so a stream that reattaches after the agent restarted is
//! the same writer again, as it was when the writer id was the stream id.

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use infraternal_browser_peer::{
    BrowserPeer, LocalKey, PeerEvent,
    pq::{
        self, Binding, PQ_KIND_HELLO, PQ_KIND_REPLY, PqAssembler,
        providers::{MlKem1024Initiator, PinnedNodeVerifier},
    },
};
use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
use std::{
    collections::HashMap,
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{
        UnixListener, UnixStream,
        unix::{OwnedReadHalf, OwnedWriteHalf},
    },
    sync::{mpsc, oneshot},
};
use uuid::Uuid;

/// The environment variable that names the stand-in's socket for a Python oracle.
pub const SOCKET_ENV: &str = "INFRATERNAL_FD_BROWSER_PEER";

/// The socket's name inside its private directory.
const SOCKET_NAME: &str = "fd-browser-peer.sock";

/// How long one half of a pair waits for the other, and how long any single exchange with the
/// agent may take before the stand-in gives up on it. Only a hang reaches it: under gate load a
/// debug agent can take a long time to start a shell, so it is generous.
const HANG: Duration = Duration::from_secs(120);

/// How often each tunnel's `WireGuard` timers are advanced. The browser owns keepalives and
/// rekeys, so without this a link longer than the rekey limit would go silent.
const TIMER_TICK: Duration = Duration::from_millis(250);

/// The first call id this side uses for its own calls on leg B. Oracles number their calls
/// from small integers, so these never collide with one of theirs.
const FIRST_OWN_CALL: u32 = 0xF000_0000;

/// The tunnel addresses every link uses. Each link has its own tunnel, so they never meet.
const BROWSER_IPV4: [u8; 4] = [100, 64, 200, 2];
/// See [`BROWSER_IPV4`].
const NODE_IPV4: [u8; 4] = [100, 64, 200, 1];

/// Leg-A frame kinds this side reads (see `contracts/wire.md`).
const KIND_ATTACH: u8 = 0x16;
/// A control call.
const KIND_CALL: u8 = 0x30;
/// A control call's result.
const KIND_RESULT: u8 = 0x31;
/// A browser mesh datagram on leg B.
const KIND_BROWSER_PEER: u8 = 0x35;
/// The stream id an oracle stream's frames carry inside its own tunnel. A link carries one
/// terminal, and a browser numbers its streams with odd ids starting at 1, which is all the
/// device accepts on a link; the oracle's own id, which may be even, is restored on the way
/// back.
const TUNNEL_STREAM: u32 = 1;

/// The device's per-link datagram queue (`LINK_QUEUE` in the agent's `browser_peers`). A burst
/// longer than this on one link drops the link: the device never waits for a link's queue, so
/// a sender has to pace itself. Kept here as a number because this crate does not link the agent.
const DEVICE_LINK_QUEUE: usize = 512;

/// Datagrams of one leg-A message this side sends back to back before it pauses: an eighth of
/// [`DEVICE_LINK_QUEUE`], so even a slow debug agent under gate load drains a batch long before
/// the queue is in danger. Messages of one batch or less (every keystroke, resize, credit and
/// ping) are never paced.
const PACE_BATCH: usize = DEVICE_LINK_QUEUE / 8;

/// The pause between two batches of one long message. 64 datagrams per 20 ms is about 3 MB/s,
/// so a 440 KiB paste takes about 140 ms. The pause only spreads a burst out. It proves nothing
/// about the device, whose link task may not run at all under load (#1094), so
/// [`MAX_MESSAGE_DATAGRAMS`] is what keeps a message inside the queue.
const PACE_PAUSE: Duration = Duration::from_millis(20);

/// The most datagrams one leg-A message may take: [`DEVICE_LINK_QUEUE`] less one
/// [`PACE_BATCH`] (448, about 448 KiB of payload). The device's leg-B loop and its link tasks
/// share one thread, and the loop can queue a whole message before the link task runs, so only
/// a message that fits the queue, with room left for tunnel timers and the next small frames,
/// arrives whatever the scheduling. A longer one is refused here with its size, before it is
/// sent. Otherwise the device drops the link without a word on the stream, and the oracle waits
/// for output that never comes (#1094: a 512 KiB Input is 513 datagrams).
const MAX_MESSAGE_DATAGRAMS: usize = DEVICE_LINK_QUEUE - PACE_BATCH;

/// Whether a leg-A message of `datagrams` tunnel datagrams always fits the device's link queue
/// (see [`MAX_MESSAGE_DATAGRAMS`]).
fn fits_link_queue(datagrams: usize) -> bool {
    datagrams <= MAX_MESSAGE_DATAGRAMS
}

/// Whether the datagram at `index` within one message waits for [`PACE_PAUSE`] first: the
/// first of every batch after the first.
fn paces_before(index: usize) -> bool {
    index > 0 && index.is_multiple_of(PACE_BATCH)
}

/// Frames one [`Outbox`] may hold before the bridge waits for its writer: far more than any
/// oracle sends in one burst (the resume oracle's paste is 441 datagrams).
///
/// The bounded queue is what keeps the bridge reading while a write waits. The device reads its
/// `--fd` link only while its own queue toward this side has room (the `control_ready` gate on
/// the leg-B read in the agent's daemon loop). A bridge that writes inline stops reading while
/// its write waits. When the oracle pastes into the tunnel while the shell's output fills the
/// other way, each side then waits for the other to read, for good (#1094: the resume oracle
/// after its restart, on a loaded or paused agent).
const OUTBOX_FRAMES: usize = 1 << 16;

/// One direction of a bridge's output, written by its own task.
///
/// [`Bridge`] queues every frame here instead of writing it, so its single loop never stops
/// reading the agent and the oracle while a write waits for the other side (see
/// [`OUTBOX_FRAMES`]). Frames leave in the order they were queued. When the writer fails (the
/// other side closed), it says so on the test's captured output and every later
/// [`Outbox::send`] fails with `BrokenPipe`.
struct Outbox {
    /// Where the bridge queues frames.
    frames: mpsc::Sender<Vec<u8>>,
    /// Frames queued so far.
    queued: u64,
    /// Frames the writer task has written so far.
    written: Arc<AtomicU64>,
    /// Which side this writes to, for the captured output.
    name: &'static str,
}

impl Outbox {
    /// Start the writer task for `half`. Call it from inside the bridge's runtime.
    fn start(mut half: OwnedWriteHalf, name: &'static str) -> Self {
        let (frames, mut queue) = mpsc::channel::<Vec<u8>>(OUTBOX_FRAMES);
        let written = Arc::new(AtomicU64::new(0));
        let count = Arc::clone(&written);
        tokio::spawn(async move {
            while let Some(frame) = queue.recv().await {
                if let Err(error) = half.write_all(&frame).await {
                    eprintln!("fd-browser-peer: writing to the {name} failed: {error}");
                    return;
                }
                count.fetch_add(1, Ordering::Relaxed);
            }
        });
        Self {
            frames,
            queued: 0,
            written,
            name,
        }
    }

    /// Queue one whole frame for writing.
    async fn send(&mut self, frame: Vec<u8>) -> io::Result<()> {
        self.queued += 1;
        self.frames
            .send(frame)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }

    /// One line for the test's captured output: how far the writer got.
    fn summary(&self) -> String {
        let written = self.written.load(Ordering::Relaxed);
        format!(
            "{written} of {} frames queued for the {} were written",
            self.queued, self.name
        )
    }
}

/// Which link a key belongs to: (client id, oracle stream, session).
type KeyId = ([u8; 16], u32, Uuid);

/// A table of link keys by [`KeyId`].
type KeyTable = HashMap<KeyId, Arc<LocalKey>>;

/// The `WireGuard` keys of every link this process opened. Kept so a stream that reattaches
/// after an agent restart is the same writer.
static KEYS: LazyLock<Mutex<KeyTable>> = LazyLock::new(|| Mutex::new(HashMap::new()));

/// A running stand-in: a private socket and the thread that serves it. Dropping it stops the
/// thread and removes the socket's directory.
pub struct FdBrowserPeer {
    socket: PathBuf,
    _directory: crate::SocketTempDir,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl FdBrowserPeer {
    /// Bind the socket (0600, in a fresh 0700 directory) and start serving it on its own thread.
    ///
    /// # Errors
    /// Fails when the directory or socket cannot be made or the runtime cannot start.
    pub fn start() -> io::Result<Self> {
        let directory = crate::SocketTempDir::new(SOCKET_NAME)?;
        let socket = directory.path().join(SOCKET_NAME);
        let listener = std::os::unix::net::UnixListener::bind(&socket)?;
        std::fs::set_permissions(
            &socket,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )?;
        listener.set_nonblocking(true)?;
        let (stop, stopped) = oneshot::channel();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let thread = std::thread::Builder::new()
            .name("fd-browser-peer".to_owned())
            .spawn(move || {
                runtime.block_on(async move {
                    let Ok(listener) = UnixListener::from_std(listener) else {
                        return;
                    };
                    tokio::select! {
                        () = serve(listener) => {}
                        _ = stopped => {}
                    }
                });
            })?;
        Ok(Self {
            socket,
            _directory: directory,
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    /// The socket a Python oracle connects to; pass it in [`SOCKET_ENV`].
    #[must_use]
    pub fn socket(&self) -> &Path {
        &self.socket
    }
}

impl Drop for FdBrowserPeer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// One half of a pair that arrived first, waiting for its partner.
enum Half {
    /// The agent's leg B.
    Agent(UnixStream),
    /// The oracle's plain connection and its client id.
    Plain(UnixStream, [u8; 16]),
}

/// Accept connections and pair each agent connection with the plain one of the same token.
async fn serve(listener: UnixListener) {
    let (pairs_tx, mut pairs_rx) = mpsc::channel::<([u8; 16], Half)>(64);
    let mut waiting: HashMap<[u8; 16], Half> = HashMap::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, _)) = accepted else { continue };
                let pairs = pairs_tx.clone();
                tokio::spawn(async move {
                    if let Ok(Ok((token, half))) = tokio::time::timeout(HANG, introduce(stream)).await {
                        let _ = pairs.send((token, half)).await;
                    }
                });
            }
            Some((token, half)) = pairs_rx.recv() => {
                match (waiting.remove(&token), half) {
                    (Some(Half::Agent(agent)), Half::Plain(plain, client))
                    | (Some(Half::Plain(plain, client)), Half::Agent(agent)) => {
                        tokio::spawn(async move {
                            // An agent that exits ends its bridge; the oracle sees the plain
                            // connection close, as it saw the agent's socket close before. The
                            // reason goes to the test's captured output: a bridge that ends on
                            // its own error otherwise looks to the oracle like an agent that
                            // closed its connection (#1094).
                            if let Err(error) = Bridge::new(agent, plain, client).run().await {
                                eprintln!(
                                    "fd-browser-peer: a bridge ended: {error} ({:?})",
                                    error.kind()
                                );
                            }
                        });
                    }
                    (_, half) => {
                        // A repeated role for one token replaces the earlier half.
                        waiting.insert(token, half);
                    }
                }
            }
        }
    }
}

/// Read a new connection's introduction: its role, its pairing token and, for the plain
/// connection, the client id.
async fn introduce(mut stream: UnixStream) -> io::Result<([u8; 16], Half)> {
    let role = stream.read_u8().await?;
    let mut token = [0_u8; 16];
    stream.read_exact(&mut token).await?;
    match role {
        b'A' => Ok((token, Half::Agent(stream))),
        b'P' => {
            let mut client = [0_u8; 16];
            stream.read_exact(&mut client).await?;
            Ok((token, Half::Plain(stream, client)))
        }
        _ => Err(io::Error::new(io::ErrorKind::InvalidData, "unknown role")),
    }
}

/// One whole mux frame as it travels: its stream, its kind byte, and every byte of it.
struct Raw {
    stream: u32,
    kind: u8,
    wire: Vec<u8>,
}

/// Buffered whole-frame reader for one direction of a mux connection.
struct Reader {
    half: OwnedReadHalf,
    buffer: Vec<u8>,
}

impl Reader {
    /// Read the next whole frame. Frames are split by their own varint prefixes, so a kind this
    /// side does not know is still forwarded intact.
    async fn next(&mut self) -> io::Result<Raw> {
        loop {
            if let Some(raw) = split(&mut self.buffer)? {
                return Ok(raw);
            }
            read_more(&mut self.half, &mut self.buffer).await?;
        }
    }
}

/// Append whatever `half` has to `buffer`; end of stream is an error.
async fn read_more(half: &mut (impl AsyncRead + Unpin), buffer: &mut Vec<u8>) -> io::Result<()> {
    // Small enough that the futures holding it stay small; reads simply loop more often.
    let mut chunk = [0_u8; 4 * 1024];
    let read = half.read(&mut chunk).await?;
    if read == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    buffer.extend_from_slice(&chunk[..read]);
    Ok(())
}

/// Take one whole frame off the front of `buffer`, if it holds one.
fn split(buffer: &mut Vec<u8>) -> io::Result<Option<Raw>> {
    let Some((stream, stream_len)) = varint(buffer, 0)? else {
        return Ok(None);
    };
    let Some((length, length_len)) = varint(buffer, stream_len)? else {
        return Ok(None);
    };
    let length = usize::try_from(length).map_err(io::Error::other)?;
    if length == 0 || length > infraternal_protocol::MAX_FRAME_LEN {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "frame length"));
    }
    let header = stream_len + length_len;
    if buffer.len() < header + length {
        return Ok(None);
    }
    let kind = buffer[header];
    let wire: Vec<u8> = buffer.drain(..header + length).collect();
    Ok(Some(Raw { stream, kind, wire }))
}

/// `wire`, one whole mux frame, with its stream id replaced by `stream`. Only the varint prefix
/// changes, so a frame kind this side does not know keeps its bytes.
fn restream(wire: &[u8], stream: u32) -> io::Result<Vec<u8>> {
    let Some((_, prefix)) = varint(wire, 0)? else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame stream id",
        ));
    };
    let mut out = Vec::with_capacity(wire.len() + 5);
    let mut value = stream;
    loop {
        let byte = u8::try_from(value & 0x7f).map_err(io::Error::other)?;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out.extend_from_slice(&wire[prefix..]);
    Ok(out)
}

/// Read one LEB128 `u32` at `offset`: the value and its length, or `None` if incomplete.
fn varint(buffer: &[u8], offset: usize) -> io::Result<Option<(u32, usize)>> {
    let mut value = 0_u32;
    for index in 0..5 {
        let Some(&byte) = buffer.get(offset + index) else {
            return Ok(None);
        };
        value |= u32::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Ok(Some((value, index + 1)));
        }
    }
    Err(io::Error::new(io::ErrorKind::InvalidData, "varint"))
}

/// One browser mesh link: the tunnel of one oracle stream to one session.
struct Link {
    /// The link number the device chose.
    number: u32,
    /// The session the link's grant names.
    session: Uuid,
    /// The browser end of the tunnel.
    tunnel: BrowserPeer,
    /// Leg-A bytes from the device not yet decoded into whole frames.
    pending: Vec<u8>,
    /// What crossed this link, printed when it ends (see [`LinkStats`]).
    stats: LinkStats,
}

/// Counters of one link, printed to the test's captured output when the link or its bridge
/// ends. A stalled oracle then shows which side went quiet: the device (no datagrams back),
/// the tunnel (datagrams but no terminal frames) or this side (#1094).
struct LinkStats {
    /// When the link came up.
    since: tokio::time::Instant,
    /// Datagrams this side sent the device on the link.
    to_device: u64,
    /// Datagrams the device sent on the link.
    from_device: u64,
    /// When the device last sent a datagram on the link.
    last_from_device: Option<tokio::time::Instant>,
    /// Terminal frames handed to the oracle.
    to_oracle: u64,
    /// Frames the device sent on the tunnel's control stream, which the oracle never sees.
    control: u64,
}

impl LinkStats {
    /// Fresh counters for a link that just came up.
    fn new() -> Self {
        Self {
            since: tokio::time::Instant::now(),
            to_device: 0,
            from_device: 0,
            last_from_device: None,
            to_oracle: 0,
            control: 0,
        }
    }

    /// One line for the test's captured output.
    fn summary(&self) -> String {
        let age = self.since.elapsed().as_millis();
        let quiet = self.last_from_device.map_or_else(
            || "never".to_owned(),
            |at| format!("{} ms ago", at.elapsed().as_millis()),
        );
        format!(
            "up {age} ms, {} datagrams to the device, {} from it (last {quiet}), {} terminal \
             frames to the oracle, {} control frames",
            self.to_device, self.from_device, self.to_oracle, self.control
        )
    }
}

/// A link whose shell this side opened for `terminal.open`, before a stream attaches to it.
struct Opened {
    link: Link,
    key: Arc<LocalKey>,
}

/// The two connections of one agent: its leg B and the oracle's plain connection.
struct Bridge {
    /// The oracle's client id: the same across the agents one oracle client starts.
    client: [u8; 16],
    /// The person a `terminal.open` that names none is opened for.
    person: Uuid,
    /// The host id bound into every link's transcript; any value both ends agree on.
    host: Uuid,
    agent_in: Reader,
    /// Frames for the agent's leg B, written by their own task.
    agent_out: Outbox,
    plain_in: Reader,
    /// Frames for the oracle's plain connection, written by their own task.
    plain_out: Outbox,
    next_call: u32,
    /// The device's browser identity key, read from `browser_peer.identity` once per agent.
    identity: Option<Vec<u8>>,
    /// Links by oracle stream.
    links: HashMap<u32, Link>,
    /// Shells opened by `terminal.open` and not yet attached, by session.
    opened: HashMap<Uuid, Opened>,
    /// Oracle frames dropped because their stream had no link, by stream (#1094).
    unlinked: HashMap<u32, u64>,
    /// Device datagrams for a link this side does not know (#1094).
    stray: u64,
}

impl Drop for Bridge {
    /// Say what every link carried when the bridge ends, so a stalled oracle's output shows
    /// where the bytes stopped (#1094).
    fn drop(&mut self) {
        for (stream, link) in &self.links {
            eprintln!(
                "fd-browser-peer: at bridge end, link {} of oracle stream {stream}: {}",
                link.number,
                link.stats.summary()
            );
        }
        for (session, opened) in &self.opened {
            eprintln!(
                "fd-browser-peer: at bridge end, unattached link {} of session {session}: {}",
                opened.link.number,
                opened.link.stats.summary()
            );
        }
        for (stream, dropped) in &self.unlinked {
            eprintln!("fd-browser-peer: {dropped} oracle frames on stream {stream} had no link");
        }
        eprintln!(
            "fd-browser-peer: at bridge end, {}; {}",
            self.agent_out.summary(),
            self.plain_out.summary()
        );
        if self.stray > 0 {
            eprintln!(
                "fd-browser-peer: {} device datagrams named no known link",
                self.stray
            );
        }
    }
}

impl Bridge {
    /// A bridge for one agent connection and its oracle.
    fn new(agent: UnixStream, plain: UnixStream, client: [u8; 16]) -> Self {
        let (agent_read, agent_out) = agent.into_split();
        let (plain_read, plain_out) = plain.into_split();
        let (agent_out, plain_out) = (
            Outbox::start(agent_out, "agent"),
            Outbox::start(plain_out, "oracle"),
        );
        Self {
            client,
            person: Uuid::from_bytes(client),
            host: Uuid::from_bytes(client),
            agent_in: Reader {
                half: agent_read,
                buffer: Vec::new(),
            },
            agent_out,
            plain_in: Reader {
                half: plain_read,
                buffer: Vec::new(),
            },
            plain_out,
            next_call: FIRST_OWN_CALL,
            identity: None,
            links: HashMap::new(),
            opened: HashMap::new(),
            unlinked: HashMap::new(),
            stray: 0,
        }
    }

    /// Move frames both ways until either side closes.
    async fn run(mut self) -> io::Result<()> {
        let mut timers = tokio::time::interval(TIMER_TICK);
        loop {
            tokio::select! {
                raw = self.plain_in.next() => {
                    let raw = raw?;
                    self.on_plain(&raw).await?;
                }
                raw = self.agent_in.next() => {
                    let raw = raw?;
                    self.on_agent(&raw).await?;
                }
                _ = timers.tick() => self.tick().await?,
            }
        }
    }

    /// Advance every tunnel's timers and send what they produce.
    async fn tick(&mut self) -> io::Result<()> {
        let mut due = Vec::new();
        for link in self
            .links
            .values_mut()
            .chain(self.opened.values_mut().map(|o| &mut o.link))
        {
            if let Some(bytes) = link.tunnel.poll_timer_native() {
                due.push((link.number, bytes));
            }
        }
        for (number, bytes) in due {
            self.datagram(number, &bytes).await?;
        }
        Ok(())
    }

    /// One frame from the oracle.
    async fn on_plain(&mut self, raw: &Raw) -> io::Result<()> {
        if raw.stream == 0 && raw.kind == KIND_CALL {
            let decoded = decode_muxed_frame(&raw.wire).map_err(io::Error::other)?;
            if let Frame::Call {
                call_id,
                action_id: "terminal.open",
                input_json,
            } = decoded.frame
            {
                let input = input_json.to_vec();
                return self.open_terminal(call_id, &input).await;
            }
        }
        if raw.stream == 0 {
            return self.agent_out.send(raw.wire.clone()).await;
        }
        if raw.kind == KIND_ATTACH {
            let decoded = decode_muxed_frame(&raw.wire).map_err(io::Error::other)?;
            if let Frame::AttachTerm { session_id, .. } = decoded.frame {
                let session = Uuid::from_bytes(*session_id);
                self.link_stream(raw.stream, session).await?;
            }
        }
        // A frame for a stream with no link (its attach was refused) is dropped, as the device
        // drops frames for a stream that already ended.
        let Some(link) = self.links.get_mut(&raw.stream) else {
            let dropped = self.unlinked.entry(raw.stream).or_default();
            *dropped += 1;
            if *dropped == 1 {
                eprintln!(
                    "fd-browser-peer: oracle stream {} has no link; dropping its frames",
                    raw.stream
                );
            }
            return Ok(());
        };
        let wire = restream(&raw.wire, TUNNEL_STREAM)?;
        let datagrams = link
            .tunnel
            .send_message_frames(&wire)
            .map_err(io::Error::other)?;
        if !fits_link_queue(datagrams.len()) {
            // The frame never reaches the device, so this side has to end the oracle's run.
            // Ending the bridge fails the oracle at once, and the bridge error names the frame.
            let (bytes, stream, needed) = (raw.wire.len(), raw.stream, datagrams.len());
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "a {bytes}-byte frame on oracle stream {stream} needs {needed} datagrams, \
                     more than the {MAX_MESSAGE_DATAGRAMS} that always fit the device's link \
                     queue; send it in smaller frames"
                ),
            ));
        }
        let number = link.number;
        link.stats.to_device += u64::try_from(datagrams.len()).unwrap_or(u64::MAX);
        for (index, datagram) in datagrams.iter().enumerate() {
            if paces_before(index) {
                // The tunnel has no flow control and the device drops a link whose queue
                // overflows, so a long message (a large paste) is sent in paced batches.
                // sleep: pause between batches so the device's link queue drains
                tokio::time::sleep(PACE_PAUSE).await;
            }
            self.datagram(number, datagram).await?;
        }
        Ok(())
    }

    /// Give oracle `stream` a link to `session`: the shell `terminal.open` just opened, the
    /// stream's own link if it already reaches that session, or a new attach-only link.
    async fn link_stream(&mut self, stream: u32, session: Uuid) -> io::Result<()> {
        if self
            .links
            .get(&stream)
            .is_some_and(|link| link.session == session)
        {
            return Ok(());
        }
        if let Some(previous) = self.links.remove(&stream) {
            self.close_link(previous.number).await?;
        }
        let ids = (self.client, stream, session);
        if let Some(opened) = self.opened.remove(&session) {
            keys().insert(ids, opened.key);
            self.links.insert(stream, opened.link);
            return Ok(());
        }
        let key = match keys().get(&ids) {
            Some(key) => Arc::clone(key),
            None => Arc::new(LocalKey::generate_native().map_err(io::Error::other)?),
        };
        keys().insert(ids, Arc::clone(&key));
        let grant = self.grant(&key, session, false, self.person, None, None);
        let started = tokio::time::Instant::now();
        let (ok, answer) = self.call("browser_peer.open", &grant).await?;
        timed("browser_peer.open to attach", ok, started);
        if !ok {
            // The oracle attached a session the device will not reach (it ended, or never
            // existed): leave the stream without a link, so its frames are dropped.
            return Ok(());
        }
        if let Some(link) = self.connect(&key, session, &answer).await? {
            self.links.insert(stream, link);
        } else {
            eprintln!("fd-browser-peer: the attach answer for stream {stream} named no link");
        }
        Ok(())
    }

    /// Serve the oracle's `terminal.open` over the private path and answer it on stream 0.
    async fn open_terminal(&mut self, call_id: u32, input: &[u8]) -> io::Result<()> {
        let values: serde_json::Value =
            serde_json::from_slice(input).unwrap_or(serde_json::Value::Null);
        if values["readiness"].as_bool() == Some(true) {
            // The readiness probe opened a shell through the server and read its output; no
            // path does that any more. The device readiness action replaced it.
            return self
                .answer(call_id, false, &refusal("no_private_path"))
                .await;
        }
        let account = values["account"].as_str().map(str::to_owned);
        let person = match values["person"].as_str().map(Uuid::parse_str) {
            Some(Ok(person)) => person,
            Some(Err(_)) => return self.answer(call_id, false, &refusal("invalid")).await,
            None => {
                // A real browser's person always has a login grant on the device; an oracle
                // that names no person gets one for this client's person, as the server's
                // login sync gives it.
                let user = own_account()?;
                let prepare = serde_json::to_vec(&serde_json::json!({
                    "person": self.person,
                    "account": user,
                    "uid": nix::unistd::Uid::effective().as_raw(),
                    "cols": 80,
                    "rows": 24,
                    "grant": {"accounts": [user]},
                }))?;
                let started = tokio::time::Instant::now();
                let (ok, answer) = self.call("terminal.login.prepare", &prepare).await?;
                timed("terminal.login.prepare", ok, started);
                if !ok {
                    return self.answer(call_id, false, &answer).await;
                }
                self.person
            }
        };
        let login = if values["grant"].is_object() {
            values["grant"].clone()
        } else {
            serde_json::json!({"accounts": [own_account()?]})
        };
        let session = Uuid::new_v4();
        let key = Arc::new(LocalKey::generate_native().map_err(io::Error::other)?);
        let grant = self.grant(&key, session, true, person, account.as_deref(), Some(login));
        let started = tokio::time::Instant::now();
        let (ok, answer) = self.call("browser_peer.open", &grant).await?;
        timed("browser_peer.open", ok, started);
        if !ok {
            let reason = serde_json::from_slice::<serde_json::Value>(&answer)
                .ok()
                .and_then(|value| value["error"].as_str().map(str::to_owned))
                .unwrap_or_else(|| "unavailable".to_owned());
            return self.answer(call_id, false, &refusal(&reason)).await;
        }
        let Some(link) = self.connect(&key, session, &answer).await? else {
            return self.answer(call_id, false, &refusal("unavailable")).await;
        };
        let opened_account = serde_json::from_slice::<serde_json::Value>(&answer)
            .ok()
            .and_then(|value| value["account"].as_str().map(str::to_owned));
        self.opened.insert(session, Opened { link, key });
        let reply = serde_json::to_vec(&serde_json::json!({
            "session_id": session,
            "account": opened_account,
            "requested_account": account,
            "fallback": false,
        }))?;
        self.answer(call_id, true, &reply).await
    }

    /// The coordinator's `browser_peer.open` grant for one link.
    fn grant(
        &self,
        key: &LocalKey,
        session: Uuid,
        opens: bool,
        person: Uuid,
        account: Option<&str>,
        login: Option<serde_json::Value>,
    ) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "person": person,
            "session": session,
            "opens": opens,
            "account": account,
            "login": login.unwrap_or_else(|| serde_json::json!({})),
            "browser_wg": BASE64.encode(key.public_key_array()),
            "target_host": self.host,
            "pair_token": BASE64.encode(pair_token(session)),
            "browser_ipv4": "100.64.200.2",
            "node_ipv4": "100.64.200.1",
        }))
        .unwrap_or_default()
    }

    /// Bring up the link the device answered with: the post-quantum exchange, the tunnel
    /// handshake and leg-A `Hello`/`Welcome`. `None` when the answer is not a link.
    async fn connect(
        &mut self,
        key: &LocalKey,
        session: Uuid,
        answer: &[u8],
    ) -> io::Result<Option<Link>> {
        let answer: serde_json::Value = serde_json::from_slice(answer)?;
        let (Some(number), Some(node_wg)) = (
            answer["link"].as_u64().and_then(|n| u32::try_from(n).ok()),
            answer["node_wg"]
                .as_str()
                .and_then(|text| BASE64.decode(text).ok())
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok()),
        ) else {
            return Ok(None);
        };
        let verifier = self.verifier().await?;
        let kem = MlKem1024Initiator::generate().map_err(pq_error)?;
        let hello = pq::initiator_hello(&kem).map_err(pq_error)?;
        for fragment in pq::fragment(PQ_KIND_HELLO, &hello).map_err(pq_error)? {
            self.datagram(number, &fragment).await?;
        }
        let mut assembler = PqAssembler::new(PQ_KIND_REPLY);
        let reply = loop {
            let datagram = self.await_datagram(number).await?;
            if let Some(reply) = assembler.push(&datagram).map_err(pq_error)? {
                break reply;
            }
        };
        let binding = Binding {
            browser_wg: key.public_key_array(),
            node_wg,
            target_host_id: self.host.into_bytes(),
            pair_token: pair_token(session),
        };
        let psk = pq::initiator_finish(&binding, &kem, &reply, &verifier).map_err(pq_error)?;
        let mut tunnel = key
            .connect(&node_wg, &BROWSER_IPV4, &NODE_IPV4, &psk)
            .map_err(io::Error::other)?;
        let initiation = tunnel.initiate_native().map_err(io::Error::other)?;
        self.datagram(number, &initiation).await?;
        let response = self.await_datagram(number).await?;
        let mut link = Link {
            number,
            session,
            tunnel,
            pending: Vec::new(),
            stats: LinkStats::new(),
        };
        for event in link
            .tunnel
            .receive_datagram_events(&response)
            .map_err(io::Error::other)?
        {
            if let PeerEvent::SendToRelay(bytes) = event {
                self.datagram(number, &bytes).await?;
            }
        }
        let mut hello = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Hello {
                version: 1,
                caps: 0,
                client_info: "fd-browser-peer",
            },
            &mut hello,
        )
        .map_err(io::Error::other)?;
        for datagram in link
            .tunnel
            .send_message_frames(&hello)
            .map_err(io::Error::other)?
        {
            self.datagram(number, &datagram).await?;
        }
        // The device answers `Hello` then `Welcome` on the tunnel's control stream.
        let mut welcomed = false;
        while !welcomed {
            let datagram = self.await_datagram(number).await?;
            for frame in self.open_datagram(&mut link, &datagram).await? {
                if frame.stream == 0
                    && let Ok(decoded) = decode_muxed_frame(&frame.wire)
                    && matches!(decoded.frame, Frame::Welcome { .. })
                {
                    welcomed = true;
                }
            }
        }
        Ok(Some(link))
    }

    /// A verifier pinned to the device's browser identity, which is asked for once per agent.
    async fn verifier(&mut self) -> io::Result<PinnedNodeVerifier> {
        if self.identity.is_none() {
            let (ok, answer) = self.call("browser_peer.identity", b"{}").await?;
            if !ok {
                return Err(io::Error::other("the device has no browser identity"));
            }
            let answer: serde_json::Value = serde_json::from_slice(&answer)?;
            let key = answer["identity"]
                .as_str()
                .and_then(|text| BASE64.decode(text).ok())
                .ok_or_else(|| io::Error::other("identity"))?;
            self.identity = Some(key);
        }
        let key = self.identity.as_deref().unwrap_or_default();
        PinnedNodeVerifier::new(self.host.into_bytes(), key).map_err(pq_error)
    }

    /// Call `action` on the agent's leg B and wait for its result, handling every other frame
    /// the agent sends meanwhile as usual.
    async fn call(&mut self, action: &str, input: &[u8]) -> io::Result<(bool, Vec<u8>)> {
        let call_id = self.next_call;
        self.next_call = self.next_call.wrapping_add(1).max(FIRST_OWN_CALL);
        let mut wire = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Call {
                call_id,
                action_id: action,
                input_json: input,
            },
            &mut wire,
        )
        .map_err(io::Error::other)?;
        self.agent_out.send(wire).await?;
        tokio::time::timeout(HANG, async {
            loop {
                let raw = self.agent_in.next().await?;
                if raw.stream == 0 && raw.kind == KIND_RESULT {
                    let decoded = decode_muxed_frame(&raw.wire).map_err(io::Error::other)?;
                    if let Frame::Result {
                        call_id: answered,
                        ok,
                        json,
                    } = decoded.frame
                        && answered == call_id
                    {
                        return Ok((ok, json.to_vec()));
                    }
                }
                self.on_agent(&raw).await?;
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    /// Wait for the next datagram of link `number`, handling every other frame meanwhile.
    async fn await_datagram(&mut self, number: u32) -> io::Result<Vec<u8>> {
        tokio::time::timeout(HANG, async {
            loop {
                let raw = self.agent_in.next().await?;
                if raw.stream == 0 && raw.kind == KIND_BROWSER_PEER {
                    let decoded = decode_muxed_frame(&raw.wire).map_err(io::Error::other)?;
                    if let Frame::BrowserPeer { link, bytes } = decoded.frame
                        && link == number
                    {
                        if bytes.is_empty() {
                            return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
                        }
                        return Ok(bytes.to_vec());
                    }
                }
                self.on_agent(&raw).await?;
            }
        })
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    /// One frame from the agent: a datagram of a link goes through its tunnel; anything else
    /// goes to the oracle unchanged.
    async fn on_agent(&mut self, raw: &Raw) -> io::Result<()> {
        if raw.stream == 0 && raw.kind == KIND_BROWSER_PEER {
            let decoded = decode_muxed_frame(&raw.wire).map_err(io::Error::other)?;
            let Frame::BrowserPeer {
                link: number,
                bytes,
            } = decoded.frame
            else {
                return Ok(());
            };
            let bytes = bytes.to_vec();
            return self.link_datagram(number, &bytes).await;
        }
        self.plain_out.send(raw.wire.clone()).await
    }

    /// A datagram for link `number`: decrypt it and hand the oracle the terminal frames inside.
    async fn link_datagram(&mut self, number: u32, bytes: &[u8]) -> io::Result<()> {
        let stream = self
            .links
            .iter()
            .find_map(|(stream, link)| (link.number == number).then_some(*stream));
        let Some(stream) = stream else {
            // A shell opened but not yet attached: keep its tunnel answering.
            let session = self
                .opened
                .iter()
                .find_map(|(session, opened)| (opened.link.number == number).then_some(*session));
            if let Some(session) = session {
                if bytes.is_empty() {
                    eprintln!(
                        "fd-browser-peer: the device ended link {number} of opened session {session}"
                    );
                    self.opened.remove(&session);
                    return Ok(());
                }
                if let Some(mut opened) = self.opened.remove(&session) {
                    opened.link.stats.from_device += 1;
                    opened.link.stats.last_from_device = Some(tokio::time::Instant::now());
                    let frames = self.open_datagram(&mut opened.link, bytes).await;
                    self.opened.insert(session, opened);
                    frames?;
                }
            } else {
                self.stray += 1;
            }
            return Ok(());
        };
        if bytes.is_empty() {
            // The device ended the link. A Close on the stream usually said why first; a link
            // the device dropped (a full datagram queue) says nothing on the stream, and the
            // oracle would only wait. Name it in the test's captured output (#1094).
            if let Some(link) = self.links.remove(&stream) {
                eprintln!(
                    "fd-browser-peer: the device ended link {number} of oracle stream {stream}: {}",
                    link.stats.summary()
                );
            }
            return Ok(());
        }
        let Some(mut link) = self.links.remove(&stream) else {
            return Ok(());
        };
        link.stats.from_device += 1;
        link.stats.last_from_device = Some(tokio::time::Instant::now());
        let frames = self.open_datagram(&mut link, bytes).await;
        let frames = match frames {
            Ok(frames) => frames,
            Err(error) => {
                self.links.insert(stream, link);
                return Err(error);
            }
        };
        for frame in &frames {
            if frame.stream == 0 {
                link.stats.control += 1;
            } else {
                link.stats.to_oracle += 1;
            }
        }
        self.links.insert(stream, link);
        for frame in frames {
            if frame.stream != 0 {
                self.plain_out.send(restream(&frame.wire, stream)?).await?;
            }
        }
        Ok(())
    }

    /// Run one datagram through `link`'s tunnel: send what the tunnel answers, and return the
    /// whole leg-A frames the device sent inside it.
    async fn open_datagram(&mut self, link: &mut Link, bytes: &[u8]) -> io::Result<Vec<Raw>> {
        let events = link
            .tunnel
            .receive_datagram_events(bytes)
            .map_err(io::Error::other)?;
        for event in events {
            match event {
                PeerEvent::SendToRelay(answer) => self.datagram(link.number, &answer).await?,
                PeerEvent::Message(message) => link.pending.extend_from_slice(&message),
            }
        }
        let mut frames = Vec::new();
        while let Some(frame) = split(&mut link.pending)? {
            frames.push(frame);
        }
        Ok(frames)
    }

    /// Send one datagram of link `number` to the agent.
    async fn datagram(&mut self, number: u32, bytes: &[u8]) -> io::Result<()> {
        let mut wire = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::BrowserPeer {
                link: number,
                bytes,
            },
            &mut wire,
        )
        .map_err(io::Error::other)?;
        self.agent_out.send(wire).await
    }

    /// Tell the agent a link ended, as the coordinator does when its browser leaves.
    async fn close_link(&mut self, number: u32) -> io::Result<()> {
        let input = serde_json::to_vec(&serde_json::json!({ "link": number }))?;
        self.call("browser_peer.close", &input).await.map(|_| ())
    }

    /// Answer the oracle's call `call_id` on stream 0.
    async fn answer(&mut self, call_id: u32, ok: bool, json: &[u8]) -> io::Result<()> {
        let mut wire = Vec::new();
        encode_muxed_frame_into(0, &Frame::Result { call_id, ok, json }, &mut wire)
            .map_err(io::Error::other)?;
        self.plain_out.send(wire).await
    }
}

/// Print how long the device took to answer `action` for an oracle's `terminal.open`, and
/// whether it agreed, to the test's captured output.
///
/// The device answers a shell it could not start within its own bound (`OPEN_BOUND` in the
/// agent's `browser_peers`) as `resource_unavailable`. That answer looks the same as a real
/// shortage, so these lines show how close a loaded host came to the bound. Run a test with
/// `--nocapture` to collect them from passing runs too (#1094).
fn timed(action: &str, ok: bool, started: tokio::time::Instant) {
    let millis = started.elapsed().as_millis();
    let outcome = if ok { "ok" } else { "refused" };
    eprintln!("fd-browser-peer: {action} {outcome} in {millis} ms");
}

/// The process-wide key table, tolerating a test that panicked while holding it.
fn keys() -> std::sync::MutexGuard<'static, KeyTable> {
    KEYS.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The relay pair token bound into a link's transcript. Any value both ends agree on works;
/// one derived from the session keeps it stable without storing it.
fn pair_token(session: Uuid) -> [u8; 16] {
    session.into_bytes()
}

/// A refusal in the shape the oracles read: the reason under both `error` and `reason`.
fn refusal(reason: &str) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({"error": reason, "reason": reason})).unwrap_or_default()
}

/// The name of the account this test runs as.
fn own_account() -> io::Result<String> {
    nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .map_err(io::Error::other)?
        .map(|user| user.name)
        .ok_or_else(|| io::Error::other("this account has no name"))
}

/// A post-quantum exchange failure as an I/O error.
fn pq_error(error: pq::PqError) -> io::Error {
    io::Error::other(error)
}

#[cfg(test)]
mod tests {
    //! The stream rewrite that carries even oracle streams over a link.
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// A frame moved to another stream decodes as the same frame on that stream, for one- and
    /// two-byte stream ids alike, and moving it back restores the original bytes.
    #[test]
    fn restream_moves_a_frame_to_another_stream_and_back() {
        let mut wire = Vec::new();
        encode_muxed_frame_into(2, &Frame::Credit { bytes: 7 }, &mut wire).unwrap();
        for stream in [TUNNEL_STREAM, 300] {
            let moved = restream(&wire, stream).unwrap();
            let decoded = decode_muxed_frame(&moved).unwrap();
            assert_eq!(decoded.stream_id, stream);
            assert!(matches!(decoded.frame, Frame::Credit { bytes: 7 }));
            assert_eq!(decoded.wire_len, moved.len());
            assert_eq!(restream(&moved, 2).unwrap(), wire);
        }
        assert!(
            restream(&[0x80], 1).is_err(),
            "an unfinished stream id is refused"
        );
    }

    /// A long message goes out in batches of [`PACE_BATCH`], so no run of unpaced datagrams
    /// comes near the device's link queue; a message of one batch or less is never paced.
    #[test]
    fn long_messages_are_paced_below_the_device_link_queue() {
        let mut run = 0;
        let mut longest = 0;
        for index in 0..MAX_MESSAGE_DATAGRAMS {
            if paces_before(index) {
                run = 0;
            }
            run += 1;
            longest = longest.max(run);
        }
        assert_eq!(longest, PACE_BATCH);
        assert!(longest * 4 <= DEVICE_LINK_QUEUE);
        assert!((0..PACE_BATCH).all(|index| !paces_before(index)));
    }

    /// The resume oracle's 440 KiB Input fits the device's link queue even if the device drains
    /// none of it before the last datagram arrives. The 512 KiB Input it sent before (513
    /// datagrams, one more than the whole queue) is refused before it is sent (#1094).
    #[test]
    fn only_messages_that_fit_the_device_link_queue_are_sent() {
        // An established tunnel sends one datagram per segment of the leg-A frame.
        let datagrams = |payload: usize| {
            let mut wire = Vec::new();
            let bytes = vec![b'z'; payload];
            encode_muxed_frame_into(
                TUNNEL_STREAM,
                &Frame::Input {
                    in_seq: 0,
                    bytes: &bytes,
                },
                &mut wire,
            )
            .unwrap();
            wire.len()
                .div_ceil(infraternal_browser_peer::MAX_SEGMENT_PAYLOAD)
        };
        assert_eq!(datagrams(512 * 1024), 513);
        assert!(!fits_link_queue(datagrams(512 * 1024)));
        assert_eq!(datagrams(440 * 1024), 441);
        assert!(fits_link_queue(datagrams(440 * 1024)));
        assert!(fits_link_queue(MAX_MESSAGE_DATAGRAMS));
        assert!(!fits_link_queue(MAX_MESSAGE_DATAGRAMS + 1));
    }
}
