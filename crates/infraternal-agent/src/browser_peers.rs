//! Browser mesh peers that end on this node: the post-quantum responder, the per-browser
//! `WireGuard` tunnel and the terminal it carries (D163, D422, D427, D432, D434; #580 U6/N1).
//!
//! # How a browser reaches a terminal here
//!
//! 1. The signed-in browser asks the coordinator for a lease on this host. The coordinator runs
//!    the same checks as a terminal open on the server path (ownership, upgrade admission, a fresh
//!    login grant, the account), records the new session, and calls `browser_peer.open` on this
//!    node over the authenticated leg-B control stream. That call is the whole authority for one
//!    browser: the person, the one session it may open, the account and login grant, and the
//!    browser's `WireGuard` key. [`Peers::open`] answers with a link number and a fresh `WireGuard`
//!    key for this browser only.
//! 2. The browser's relay datagrams arrive as [`Frame::BrowserPeer`] on the same control stream.
//!    The first ones are the post-quantum hello (`pq::PQ_TAG`). The node answers once per link
//!    with an ML-KEM-1024 ciphertext and a composite ML-DSA-65 + Ed25519 proof over the
//!    transcript, signed by this node's browser identity key ([`identity`]). Both sides derive
//!    the `WireGuard` preshared key from it (D434).
//! 3. After that, every datagram is `WireGuard` ciphertext for a bare `Tunn` owned by this link
//!    ([`infraternal_browser_peer::BrowserPeer`]). It is not a peer of the mesh TUN device, so a
//!    rootless host can serve it too, and the private key never leaves this process.
//! 4. Inside the tunnel the browser speaks leg A (contracts/wire.md). This node answers the
//!    connection frames itself, answers `ssh.session.open` with the one session its grant names,
//!    and serves `AttachTerm` for that session through the direct-viewer terminal relay
//!    ([`crate::daemon::run_bound_terminal_mode`] with an odd writer, exactly as a direct client
//!    on the node listener is served). Every other action is refused: this path carries one
//!    terminal.
//!
//! # Security invariants (strict review)
//!
//! - The coordinator sees only post-quantum handshake fragments and `WireGuard` ciphertext. No
//!   terminal byte leaves this process unencrypted (D427, D432).
//! - Nothing a browser sends is interpreted before the coordinator opened its link, and nothing
//!   but the post-quantum hello is accepted before the preshared key exists. A link answers one
//!   hello; a second hello, a non-handshake datagram first, or a malformed fragment ends the link.
//! - The tunnel is built only with the post-quantum preshared key
//!   ([`infraternal_browser_peer::LocalKey::connect`] takes a `PresharedSecret`); there is no
//!   X25519-only tunnel.
//! - A link opens at most the one shell its grant names and attaches only that session. Ending
//!   the link (sign-out, revocation, the browser leaving) detaches the terminal; the shell keeps
//!   running (D432).
//! - Every table and queue is bounded: [`MAX_LINKS`] links, [`LINK_QUEUE`] queued datagrams per
//!   link, [`MAX_PQ_IN_FLIGHT`] concurrent responder computations, and the leg-A message bound.
//! - The identity key file is created 0600 in a 0700 directory owned by this process's user,
//!   and refused when it is anything else. Its seed is never logged.

use crate::{channel::Channel, daemon::Viewer, reply_arbiter::DirectViewer, transport::Receive};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use infraternal_browser_peer::{
    BrowserPeer, LocalKey, MAX_SEGMENT_PAYLOAD, PeerEvent,
    pq::{
        self, Binding, PQ_KIND_HELLO, PQ_KIND_REPLY, PqAssembler,
        providers::{CompositeNodeProver, MlKem1024Responder},
    },
};
use infraternal_plugin_api::login_access::LoginGrant;
use infraternal_protocol::{
    Frame, MAX_BROWSER_PEER_DATAGRAM, decode_muxed_frame, encode_frame_into,
    encode_muxed_frame_into,
};
use infraternal_sig::SecretKey;
use serde::Deserialize;
use std::{
    collections::HashMap,
    io,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, Semaphore, mpsc};
use uuid::Uuid;

/// Most browser links one node holds at once, across every person.
pub const MAX_LINKS: usize = 64;
/// Datagrams queued for one link before the link is dropped. Leg B is ordered and reliable, so
/// a full queue means the link's task is stuck, not that the network is slow.
pub const LINK_QUEUE: usize = 512;
/// Responder computations (one ML-KEM-1024 encapsulation and one composite signature each) that
/// may run at once on this node. A hello costs a signature, so this bounds what a flood of
/// leases can make the node spend.
pub const MAX_PQ_IN_FLIGHT: usize = 2;
/// Time a link has for its post-quantum hello after it opened.
const HELLO_TIME: Duration = Duration::from_secs(10);
/// Terminal frames queued between the terminal relay and the tunnel, per link.
const TERMINAL_QUEUE: usize = 64;
/// Leg-A version this node speaks inside the tunnel.
const LEG_A_VERSION: u16 = 1;
/// Hello caps bit 0: a `Resume` follows the client's `Hello`.
const RESUME_NEXT: u64 = 1;
/// The control stream of the leg-A mux.
const CONTROL_STREAM: u32 = 0;
/// Size of a new shell before the browser's first `Resize` (the server path uses the same).
const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// Bounds the responder computations across every link of this process.
static PQ_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_PQ_IN_FLIGHT)));

/// Datagrams this process moved for browser peers, in both directions (for the proof counters).
pub static DATAGRAMS: AtomicU64 = AtomicU64::new(0);

/// What the coordinator grants one browser in `browser_peer.open`.
///
/// Every field comes from the coordinator's checks at lease time; the browser cannot change any
/// of them. Unknown fields are refused so a newer coordinator cannot grant more than this node
/// understands.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenRequest {
    /// The signed-in person the terminal belongs to.
    person: Uuid,
    /// The one session this link may attach, and open first when `opens` says so.
    session: Uuid,
    /// Whether the coordinator granted a new shell. `false` is an attach: the link reaches only
    /// a shell that already runs here and has not ended, and never starts one.
    opens: bool,
    /// The account the shell runs as; `None` is this node's execution account.
    #[serde(default)]
    account: Option<String>,
    /// The person's login access on this host, checked again when the shell starts.
    login: LoginGrant,
    /// The browser's `WireGuard` public key (base64, 32 bytes), also signed into its lease.
    browser_wg: String,
    /// This host's id as the lease names it; bound into the post-quantum transcript.
    target_host: Uuid,
    /// The lease's relay pair token (base64, 16 bytes); bound into the transcript.
    pair_token: String,
    /// The browser's address inside the tunnel.
    browser_ipv4: Ipv4Addr,
    /// This node's address inside the tunnel.
    node_ipv4: Ipv4Addr,
}

/// What a link may do: the coordinator's grant, checked once at open.
#[derive(Clone)]
struct Grant {
    person: Uuid,
    session: Uuid,
    opens: bool,
    account: Option<String>,
    login: LoginGrant,
    browser_wg: [u8; 32],
    binding: Binding,
    browser_ipv4: [u8; 4],
    node_ipv4: [u8; 4],
}

/// Where new shells start and how they are admitted; shared by every link.
pub(crate) struct Host {
    /// The terminal service of this node (its shell opener and component admission).
    terminals: Arc<crate::node_terminals::Terminals>,
    /// The infraternal agent's runtime state directory.
    state: PathBuf,
}

impl Host {
    /// A host whose shells live under `state`, start from `executable` and pass `plugins`.
    pub(crate) fn new(
        state: PathBuf,
        executable: PathBuf,
        plugins: Option<crate::plugin_control::Registry>,
    ) -> Self {
        let terminals = crate::node_terminals::Terminals::new(state.clone(), executable);
        let terminals = match plugins {
            Some(plugins) => terminals.with_plugins(plugins),
            None => terminals,
        };
        Self {
            terminals: Arc::new(terminals),
            state,
        }
    }
}

/// The browser links of one leg-B connection. Dropping it ends every link.
pub(crate) struct Peers {
    host: Arc<Host>,
    links: HashMap<u32, mpsc::Sender<Vec<u8>>>,
    outbound_tx: mpsc::Sender<(u32, Vec<u8>)>,
    outbound_rx: mpsc::Receiver<(u32, Vec<u8>)>,
}

impl Peers {
    /// No links yet; shells start through `host`.
    pub(crate) fn new(host: Host) -> Self {
        let (outbound_tx, outbound_rx) = mpsc::channel(LINK_QUEUE);
        Self {
            host: Arc::new(host),
            links: HashMap::new(),
            outbound_tx,
            outbound_rx,
        }
    }

    /// Answer `browser_peer.identity`: this node's composite browser identity public key, which
    /// the coordinator publishes in host inventory for the browser to pin.
    ///
    /// # Errors
    /// Fails when the identity key cannot be created or read.
    pub(crate) fn identity_json(&self) -> io::Result<Vec<u8>> {
        let key = identity(&self.host.state)?;
        Ok(serde_json::to_vec(&serde_json::json!({
            "identity": BASE64.encode(key.public_key().to_bytes()),
        }))?)
    }

    /// Answer `browser_peer.open`: accept one browser under the coordinator's grant in `input`
    /// and return its link number and this link's `WireGuard` public key.
    ///
    /// # Errors
    /// Refuses a malformed grant, a full link table, or a node without a usable identity key.
    pub(crate) fn open(&mut self, input: &[u8]) -> io::Result<Vec<u8>> {
        let invalid = |reason: &'static str| io::Error::new(io::ErrorKind::InvalidInput, reason);
        let request: OpenRequest =
            serde_json::from_slice(input).map_err(|_| invalid("malformed browser peer grant"))?;
        self.links.retain(|_, link| !link.is_closed());
        if self.links.len() >= MAX_LINKS {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "too many browser links",
            ));
        }
        let browser_wg = decode::<32>(&request.browser_wg).ok_or(invalid("browser key"))?;
        let pair_token = decode::<16>(&request.pair_token).ok_or(invalid("pair token"))?;
        let identity = identity(&self.host.state)?;
        let key = LocalKey::generate_native().map_err(|_| invalid("no random source"))?;
        let node_wg = key.public_key_array();
        let grant = Grant {
            person: request.person,
            session: request.session,
            opens: request.opens,
            account: request.account,
            login: request.login,
            browser_wg,
            binding: Binding {
                browser_wg,
                node_wg,
                target_host_id: request.target_host.into_bytes(),
                pair_token,
            },
            browser_ipv4: request.browser_ipv4.octets(),
            node_ipv4: request.node_ipv4.octets(),
        };
        let link = loop {
            let candidate = rand_u32();
            if candidate != 0 && !self.links.contains_key(&candidate) {
                break candidate;
            }
        };
        let (inbound_tx, inbound_rx) = mpsc::channel(LINK_QUEUE);
        self.links.insert(link, inbound_tx);
        let outbound = self.outbound_tx.clone();
        let host = Arc::clone(&self.host);
        tokio::spawn(async move {
            let ended = outbound.clone();
            if let Err(error) =
                run_link(link, grant, key, identity, inbound_rx, outbound, host).await
            {
                // The kind only: nothing the browser sent and no key material is logged.
                infraternal_plugin_api::log_line!("Browser mesh link ended: {:?}", error.kind());
            }
            // Tell the coordinator at once (an empty datagram), so it unlinks the relay pair and
            // the browser falls back instead of waiting for an answer that never comes.
            let _ = ended.send((link, Vec::new())).await;
        });
        Ok(serde_json::to_vec(&serde_json::json!({
            "link": link,
            "node_wg": BASE64.encode(node_wg),
        }))?)
    }

    /// Answer `browser_peer.close`: end the link the coordinator names (its browser left, signed
    /// out or lost access). The terminal detaches; the shell keeps running.
    pub(crate) fn close(&mut self, input: &[u8]) -> bool {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Close {
            link: u32,
        }
        serde_json::from_slice::<Close>(input)
            .ok()
            .and_then(|close| self.links.remove(&close.link))
            .is_some()
    }

    /// Hand one datagram from the coordinator to its link. A datagram for an unknown link is
    /// dropped; a link whose queue is full is ended rather than allowed to grow.
    pub(crate) fn deliver(&mut self, link: u32, bytes: &[u8]) {
        // An empty datagram is the coordinator's "link ended"; `browser_peer.close` ends it too.
        if bytes.is_empty() {
            self.links.remove(&link);
            return;
        }
        let Some(sender) = self.links.get(&link) else {
            return;
        };
        DATAGRAMS.fetch_add(1, Ordering::Relaxed);
        if sender.try_send(bytes.to_vec()).is_err() {
            self.links.remove(&link);
        }
    }

    /// The next datagram a link wants sent to the coordinator.
    pub(crate) async fn next_outbound(&mut self) -> Option<(u32, Vec<u8>)> {
        self.outbound_rx.recv().await
    }
}

/// Decode base64 `text` into exactly `N` bytes.
fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    BASE64.decode(text).ok()?.try_into().ok()
}

/// A random link number from the OS random source (through a version 4 UUID).
fn rand_u32() -> u32 {
    let bytes = Uuid::new_v4().into_bytes();
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// This node's browser identity key: the composite ML-DSA-65 + Ed25519 key that signs every
/// post-quantum reply (D434), loaded once per process.
///
/// It lives in `<state>/browser-peer/identity` as the 64-byte seed. The directory is 0700 and
/// the file 0600, both owned by this process's user; anything else is refused rather than
/// trusted or repaired, so another account cannot plant or read the key.
///
/// # Errors
/// Fails when the file is not private, has the wrong size, or cannot be created.
fn identity(state: &Path) -> io::Result<Arc<SecretKey>> {
    static KEY: std::sync::Mutex<Option<(PathBuf, Arc<SecretKey>)>> = std::sync::Mutex::new(None);
    let mut cached = KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((path, key)) = cached.as_ref()
        && path == state
    {
        return Ok(Arc::clone(key));
    }
    let key = Arc::new(load_or_create_identity(&state.join("browser-peer"))?);
    *cached = Some((state.to_path_buf(), Arc::clone(&key)));
    Ok(key)
}

/// Read the identity seed in `directory`, or create it once.
fn load_or_create_identity(directory: &Path) -> io::Result<SecretKey> {
    use std::{
        fs::{self, OpenOptions},
        io::{Read as _, Write as _},
        os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
    };
    let owner = nix::unistd::geteuid().as_raw();
    // No group or other permission bits at all (the mask reads better than a bit count).
    #[allow(clippy::verbose_bit_mask)]
    let private = |metadata: &fs::Metadata, kind_ok: bool| {
        kind_ok && metadata.uid() == owner && metadata.mode() & 0o077 == 0
    };
    match fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(directory)?;
    if !private(&metadata, metadata.is_dir()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "browser identity directory is not private",
        ));
    }
    let path = directory.join("identity");
    let seed_len = infraternal_sig::SECRET_KEY_BYTES;
    match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(mut file) => {
            let metadata = file.metadata()?;
            if !private(&metadata, metadata.is_file()) || metadata.len() != seed_len as u64 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "browser identity key is not a private seed",
                ));
            }
            let mut seed = zeroize::Zeroizing::new([0_u8; infraternal_sig::SECRET_KEY_BYTES]);
            file.read_exact(seed.as_mut_slice())?;
            Ok(SecretKey::from_seed_bytes(seed))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = SecretKey::generate().map_err(|_| io::Error::other("no random source"))?;
            let temporary = directory.join(format!("identity.{}", std::process::id()));
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&temporary)?;
            let written = file
                .write_all(key.seed_bytes())
                .and_then(|()| file.sync_all());
            if let Err(error) = written {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
            // A concurrent first start may have won: its key is the one, so read it back.
            match fs::hard_link(&temporary, &path) {
                Ok(()) => {
                    let _ = fs::remove_file(&temporary);
                    fs::File::open(directory)?.sync_all()?;
                    Ok(key)
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let _ = fs::remove_file(&temporary);
                    load_or_create_identity(directory)
                }
                Err(error) => {
                    let _ = fs::remove_file(&temporary);
                    Err(error)
                }
            }
        }
        Err(error) => Err(error),
    }
}

/// One link from its post-quantum hello to its end.
async fn run_link(
    link: u32,
    grant: Grant,
    key: LocalKey,
    identity: Arc<SecretKey>,
    mut inbound: mpsc::Receiver<Vec<u8>>,
    outbound: mpsc::Sender<(u32, Vec<u8>)>,
    host: Arc<Host>,
) -> io::Result<()> {
    let refused = |reason: &'static str| io::Error::new(io::ErrorKind::InvalidData, reason);
    // Phase 1: the hello, and only the hello.
    let hello = tokio::time::timeout(HELLO_TIME, async {
        let mut assembler = PqAssembler::new(PQ_KIND_HELLO);
        loop {
            let Some(datagram) = inbound.recv().await else {
                return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
            };
            if !pq::is_pq_datagram(&datagram) {
                return Err(refused("tunnel traffic before the post-quantum hello"));
            }
            if let Some(hello) = assembler
                .push(&datagram)
                .map_err(|_| refused("malformed post-quantum hello"))?
            {
                return Ok(hello);
            }
        }
    })
    .await
    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    let binding = grant.binding;
    let slot = Arc::clone(&PQ_SLOTS)
        .acquire_owned()
        .await
        .map_err(|_| io::Error::other("responder closed"))?;
    let (reply, psk) = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        pq::responder_reply(
            &binding,
            &hello,
            &MlKem1024Responder,
            &CompositeNodeProver { key: &identity },
        )
    })
    .await
    .map_err(io::Error::other)?
    .map_err(|_| refused("post-quantum hello refused"))?;
    for fragment in pq::fragment(PQ_KIND_REPLY, &reply).map_err(|_| refused("reply too large"))? {
        send(&outbound, link, fragment).await?;
    }
    // Phase 2: the tunnel, built only with the post-quantum key.
    let peer = key
        .connect(
            &grant.browser_wg,
            &grant.node_ipv4,
            &grant.browser_ipv4,
            &psk,
        )
        .map_err(|_| refused("tunnel setup"))?;
    drop(psk);
    drop(key);
    Tunnel::new(link, grant, peer, outbound, host)
        .run(inbound)
        .await
}

/// Queue one datagram for the coordinator.
async fn send(
    outbound: &mpsc::Sender<(u32, Vec<u8>)>,
    link: u32,
    bytes: Vec<u8>,
) -> io::Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_BROWSER_PEER_DATAGRAM {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "browser datagram out of bounds",
        ));
    }
    DATAGRAMS.fetch_add(1, Ordering::Relaxed);
    outbound
        .send((link, bytes))
        .await
        .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
}

/// The leg-A side of one established tunnel: the connection frames, the one session open and
/// the one terminal stream.
struct Tunnel {
    link: u32,
    grant: Grant,
    peer: BrowserPeer,
    outbound: mpsc::Sender<(u32, Vec<u8>)>,
    host: Arc<Host>,
    /// Leg-A bytes from the browser not yet decoded into a whole frame.
    pending: Vec<u8>,
    /// Whether the client's `Hello` arrived and asked for a `Resume` we still wait for.
    awaiting_resume: bool,
    /// Whether the connection is welcomed.
    welcomed: bool,
    /// Whether this link's shell exists (opened or found).
    opened: bool,
    /// The terminal stream, once attached: its mux id and the frames queued for its relay.
    terminal: Option<(u32, mpsc::Sender<Vec<u8>>)>,
    /// Frames the terminal relay wrote, already in their mux envelope, to pack and encrypt.
    terminal_out_tx: mpsc::Sender<Vec<u8>>,
    terminal_out_rx: mpsc::Receiver<Vec<u8>>,
}

impl Tunnel {
    /// A tunnel for `link` under `grant`, before the browser's `Hello`.
    fn new(
        link: u32,
        grant: Grant,
        peer: BrowserPeer,
        outbound: mpsc::Sender<(u32, Vec<u8>)>,
        host: Arc<Host>,
    ) -> Self {
        let (terminal_out_tx, terminal_out_rx) = mpsc::channel(TERMINAL_QUEUE);
        Self {
            link,
            grant,
            peer,
            outbound,
            host,
            pending: Vec::new(),
            awaiting_resume: false,
            welcomed: false,
            opened: false,
            terminal: None,
            terminal_out_tx,
            terminal_out_rx,
        }
    }

    /// Move datagrams and frames until the coordinator ends the link or the browser closes it.
    ///
    /// There is no idle timer: `WireGuard` timers are advanced on each datagram in either
    /// direction, and the browser (the initiator) owns keepalives and rekeys, so an idle
    /// terminal wakes nothing here (D81).
    async fn run(mut self, mut inbound: mpsc::Receiver<Vec<u8>>) -> io::Result<()> {
        loop {
            tokio::select! {
                datagram = inbound.recv() => {
                    let Some(datagram) = datagram else { return Ok(()) };
                    self.receive(&datagram).await?;
                }
                frame = self.terminal_out_rx.recv() => {
                    // The tunnel holds a sender, so this never ends while it runs.
                    let Some(wrapped) = frame else { return Ok(()) };
                    self.send_terminal_frames(wrapped).await?;
                }
            }
        }
    }

    /// One `WireGuard` datagram from the browser.
    async fn receive(&mut self, datagram: &[u8]) -> io::Result<()> {
        if pq::is_pq_datagram(datagram) {
            // A link answers one hello; a second one ends it.
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "second post-quantum hello",
            ));
        }
        let events = self
            .peer
            .receive_datagram_events(datagram)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tunnel refused a datagram"))?;
        for event in events {
            match event {
                PeerEvent::SendToRelay(bytes) => send(&self.outbound, self.link, bytes).await?,
                PeerEvent::Message(message) => {
                    if self.pending.len() + message.len()
                        > infraternal_browser_peer::MAX_MESSAGE_BYTES
                    {
                        return Err(io::Error::new(io::ErrorKind::InvalidData, "leg-A backlog"));
                    }
                    self.pending.extend_from_slice(&message);
                    self.drain_frames().await?;
                }
            }
        }
        self.tick().await
    }

    /// Advance the tunnel's timers once and send what they produce.
    async fn tick(&mut self) -> io::Result<()> {
        if let Some(bytes) = self.peer.poll_timer_native() {
            send(&self.outbound, self.link, bytes).await?;
        }
        Ok(())
    }

    /// Decode and handle every whole leg-A frame the browser sent.
    async fn drain_frames(&mut self) -> io::Result<()> {
        loop {
            let (stream, frame_bytes, used) = match decode_muxed_frame(&self.pending) {
                Ok(decoded) => {
                    let mut raw = Vec::new();
                    encode_frame_into(&decoded.frame, &mut raw).map_err(io::Error::other)?;
                    (decoded.stream_id, raw, decoded.wire_len)
                }
                Err(infraternal_protocol::DecodeError::Incomplete) => return Ok(()),
                Err(_) => {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "leg-A frame"));
                }
            };
            self.pending.drain(..used);
            self.handle(stream, &frame_bytes).await?;
        }
    }

    /// Handle one leg-A frame (`raw` is the frame without its mux envelope).
    async fn handle(&mut self, stream: u32, raw: &[u8]) -> io::Result<()> {
        let decoded = infraternal_protocol::decode_frame(raw).map_err(io::Error::other)?;
        if stream != CONTROL_STREAM {
            return self.terminal_frame(stream, decoded.frame, raw).await;
        }
        match decoded.frame {
            Frame::Hello { version, caps, .. } if !self.welcomed && !self.awaiting_resume => {
                if version != LEG_A_VERSION {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, "leg-A version"));
                }
                self.send_control(&Frame::Hello {
                    version: LEG_A_VERSION,
                    caps: 0,
                    client_info: "infraternal-node",
                })
                .await?;
                if caps & RESUME_NEXT == 0 {
                    self.welcome().await?;
                } else {
                    self.awaiting_resume = true;
                }
            }
            // This path keeps no resumable connections: a resume is welcomed as a fresh one,
            // which the browser handles by attaching its terminal again (contracts/wire.md §5).
            Frame::Resume { .. } if self.awaiting_resume => {
                self.awaiting_resume = false;
                self.welcome().await?;
            }
            Frame::Ping { nonce, sent_us } if self.welcomed => {
                self.send_control(&Frame::Pong { nonce, sent_us }).await?;
            }
            Frame::Call {
                call_id,
                action_id,
                input_json,
            } if self.welcomed => {
                // A shell this node cannot open ends the link without an answer, so the
                // browser falls back to the server path and opens it there (D422).
                let (ok, json) = self.call(action_id, input_json).await?;
                self.send_control(&Frame::Result {
                    call_id,
                    ok,
                    json: &json,
                })
                .await?;
            }
            // Subscriptions and page notices have no producer on this path; ignoring them is
            // the same answer a server gives a topic it does not publish.
            Frame::Subscribe { .. } | Frame::Event { .. } | Frame::Pong { .. } if self.welcomed => {
            }
            Frame::Close { .. } => {
                return Err(io::Error::from(io::ErrorKind::ConnectionAborted));
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unexpected leg-A control frame",
                ));
            }
        }
        Ok(())
    }

    /// Send a fresh `Welcome` with random connection credentials the path never honours later.
    async fn welcome(&mut self) -> io::Result<()> {
        // Random but never honoured: this path resumes nothing, so they carry no authority.
        let connection_id = Uuid::new_v4().into_bytes();
        let mut resume_token = [0_u8; 32];
        resume_token[..16].copy_from_slice(&Uuid::new_v4().into_bytes());
        resume_token[16..].copy_from_slice(&Uuid::new_v4().into_bytes());
        self.send_control(&Frame::Welcome {
            connection_id: &connection_id,
            resume_token: &resume_token,
            resume_window_seconds: 0,
            session_incarnation: None,
        })
        .await?;
        self.welcomed = true;
        Ok(())
    }

    /// Answer one action call: only `ssh.session.open` for this host, once, with the grant's
    /// session. An open grant starts the shell; an attach grant only finds it running (as a
    /// signed `TerminalAttach` permission does), so an attach lease can never start a shell.
    /// The reply never says why a call was refused beyond "unavailable".
    ///
    /// # Errors
    /// When this node cannot open the granted shell (for example the account it must run as does
    /// not exist here, and a direct open never falls back to another account), or an attach finds
    /// no live shell, the link ends instead of answering: the browser's connection then falls
    /// back to the server path, which handles the shell its own way (D422). An answer would show
    /// the person a refusal instead.
    async fn call(&mut self, action: &str, input: &[u8]) -> io::Result<(bool, Vec<u8>)> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Open {
            host_id: Uuid,
        }
        let unavailable = || {
            Ok((
                false,
                br#"{"error":"unavailable","reason":"unavailable"}"#.to_vec(),
            ))
        };
        if action != "ssh.session.open" {
            return unavailable();
        }
        let Ok(open) = serde_json::from_slice::<Open>(input) else {
            return unavailable();
        };
        if open.host_id.into_bytes() != self.grant.binding.target_host_id {
            return unavailable();
        }
        if !self.opened {
            let (cols, rows) = DEFAULT_SIZE;
            let ready = if self.grant.opens {
                self.host
                    .terminals
                    .open_for_browser(
                        self.grant.person,
                        self.grant.session,
                        self.grant.account.clone(),
                        self.grant.login.clone(),
                        cols,
                        rows,
                    )
                    .await
            } else {
                self.host.terminals.attach_for_browser(self.grant.session)
            };
            if ready.is_err() {
                return Err(io::Error::other(
                    "this node cannot open the granted shell; the browser uses the server path",
                ));
            }
            self.opened = true;
        }
        let mut reply = serde_json::json!({ "session_id": self.grant.session });
        if let Some(account) = &self.grant.account {
            reply["account"] = serde_json::Value::String(account.clone());
        }
        Ok((true, serde_json::to_vec(&reply).unwrap_or_default()))
    }

    /// Route one frame of a terminal stream: `AttachTerm` starts the relay for the grant's
    /// session; later frames go to it; `Close` ends it.
    async fn terminal_frame(
        &mut self,
        stream: u32,
        frame: Frame<'_>,
        raw: &[u8],
    ) -> io::Result<()> {
        if stream & 1 == 0 || !self.welcomed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "client stream id",
            ));
        }
        if let Some((current, frames)) = &self.terminal
            && *current == stream
        {
            if matches!(frame, Frame::Close { .. }) {
                self.terminal = None;
                return Ok(());
            }
            if frames.try_send(raw.to_vec()).is_err() {
                // The relay stopped or cannot keep up with input it already acknowledges in
                // order: end the stream, as a server ends a stuck attachment.
                self.terminal = None;
                self.send_wrapped(stream, &close_frame(1011, "terminal unavailable")?)
                    .await?;
            }
            return Ok(());
        }
        let Frame::AttachTerm { session_id, .. } = frame else {
            // Frames for a stream that already ended are dropped until the browser's own Close.
            return Ok(());
        };
        if *session_id != self.grant.session.into_bytes() || !self.opened && !self.attachable() {
            return self
                .send_wrapped(
                    stream,
                    &close_frame(infraternal_protocol::CLOSE_SESSION_GONE, "session ended")?,
                )
                .await;
        }
        // One terminal per link: a new attach replaces the previous stream.
        let (frames_tx, frames_rx) = mpsc::channel(TERMINAL_QUEUE);
        frames_tx
            .try_send(raw.to_vec())
            .map_err(|_| io::Error::other("terminal queue"))?;
        self.terminal = Some((stream, frames_tx));
        let writer = crate::node_terminals::writer_id(&self.grant.browser_wg, self.grant.session);
        let channel = TunnelChannel {
            stream,
            writer,
            inbound: Mutex::new((frames_rx, Vec::new(), 0)),
            outbound: self.terminal_out_tx.clone(),
            viewer: DirectViewer::new(self.grant.session.into_bytes()),
        };
        let state = self.host.state.clone();
        let session = self.grant.session.into_bytes();
        tokio::spawn(async move {
            let served = crate::daemon::run_bound_terminal_mode(
                &channel,
                Some(state),
                false,
                Receive::default(),
                #[cfg(any(test, feature = "native-streams"))]
                None,
                Viewer::Direct {
                    session,
                    writer,
                    input: true,
                },
            )
            .await;
            if let Err(error) = served {
                infraternal_plugin_api::log_line!(
                    "Browser mesh terminal ended: {:?}",
                    error.kind()
                );
            }
        });
        Ok(())
    }

    /// Whether the grant's shell already runs here and has not ended (a reattach on a fresh
    /// link, after a drop).
    fn attachable(&self) -> bool {
        self.host
            .terminals
            .attach_for_browser(self.grant.session)
            .is_ok()
    }

    /// Send one control-stream frame to the browser.
    async fn send_control(&mut self, frame: &Frame<'_>) -> io::Result<()> {
        let mut bytes = Vec::new();
        encode_muxed_frame_into(CONTROL_STREAM, frame, &mut bytes).map_err(io::Error::other)?;
        self.send_message(&bytes).await
    }

    /// Wrap one encoded frame in the mux envelope of `stream` and send it.
    async fn send_wrapped(&mut self, stream: u32, raw: &[u8]) -> io::Result<()> {
        let mut bytes = Vec::with_capacity(raw.len() + 5);
        wrap_into(stream, raw, &mut bytes);
        self.send_message(&bytes).await
    }

    /// Send `first` and every terminal frame already queued behind it, packing frames that fit
    /// together into one leg-A message.
    ///
    /// A keystroke makes the terminal write its `Ack` and the echoed `Output` back to back. Sent
    /// one by one they cost two encryptions, two leg-B frames, two relay messages and two browser
    /// decrypts, and the echo waits behind the Ack on each hop. Packed, they travel as one
    /// datagram. Nothing waits for more frames: only frames that are already queued are taken.
    /// A packed message stays within one tunnel segment ([`MAX_SEGMENT_PAYLOAD`]), so the
    /// browser never holds packed frames back to reassemble a longer message; a frame that is
    /// larger on its own still goes alone, as before. Leg A is a byte stream of whole frames, so
    /// the browser reads a packed message exactly as it reads the same frames one at a time.
    ///
    /// Frames arrive already wrapped (the terminal channel wraps each one as it queues it), so a
    /// lone frame is encrypted straight from the buffer it was queued in, with no copy here.
    async fn send_terminal_frames(&mut self, first: Vec<u8>) -> io::Result<()> {
        let (message, overflow) = pack_queued(first, &mut self.terminal_out_rx);
        self.send_message(&message).await?;
        if let Some(overflow) = overflow {
            self.send_message(&overflow).await?;
        }
        Ok(())
    }

    /// Encrypt one leg-A message and send its datagrams.
    async fn send_message(&mut self, message: &[u8]) -> io::Result<()> {
        let datagrams = self
            .peer
            .send_message_frames(message)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "tunnel send"))?;
        for datagram in datagrams {
            send(&self.outbound, self.link, datagram).await?;
        }
        Ok(())
    }
}

/// Pack `first` and the terminal frames already queued behind it (each already in its mux
/// envelope), in order, into one leg-A message of at most one tunnel segment
/// ([`MAX_SEGMENT_PAYLOAD`]). The message is `first`'s own buffer, so a lone frame is never copied.
///
/// Draining stops at the first queued frame that does not fit: that frame comes back as its own
/// message (the overflow) and everything behind it stays queued for the link task's next turn.
/// So one turn sends at most one segment and one frame, however fast a terminal refills the
/// queue, and the task's `select!` gets back to the browser's datagrams (input, an interrupt, a
/// ping or a rekey) in between. A `first` frame that fills a segment on its own takes nothing
/// from the queue. Order is kept, so the browser's stream decoder reads the same frames in the
/// same order as when each travelled alone.
fn pack_queued(
    mut message: Vec<u8>,
    queue: &mut mpsc::Receiver<Vec<u8>>,
) -> (Vec<u8>, Option<Vec<u8>>) {
    while message.len() < MAX_SEGMENT_PAYLOAD {
        let Ok(next) = queue.try_recv() else {
            break;
        };
        if message.len() + next.len() > MAX_SEGMENT_PAYLOAD {
            return (message, Some(next));
        }
        message.extend_from_slice(&next);
    }
    (message, None)
}

/// Append one encoded frame to `out` in the mux envelope of `stream` (its varint stream id, then
/// the frame bytes unchanged).
fn wrap_into(stream: u32, raw: &[u8], out: &mut Vec<u8>) {
    out.reserve(raw.len() + 5);
    let mut value = stream;
    loop {
        let byte = u8::try_from(value & 0x7f).unwrap_or(0);
        value >>= 7;
        if value == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out.extend_from_slice(raw);
}

/// Encode a `Close` frame without a mux envelope.
fn close_frame(code: u16, reason: &str) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    encode_frame_into(&Frame::Close { code, reason }, &mut bytes).map_err(io::Error::other)?;
    Ok(bytes)
}

/// One terminal stream of a tunnel as a native leg-B channel for the terminal relay: raw frames,
/// bound to the direct writer of the browser's key and the grant's session.
struct TunnelChannel {
    stream: u32,
    writer: u32,
    /// Frames from the browser, the one being read, and how much of it was read.
    inbound: Mutex<(mpsc::Receiver<Vec<u8>>, Vec<u8>, usize)>,
    /// Where written frames go, each already in the mux envelope of `stream`.
    outbound: mpsc::Sender<Vec<u8>>,
    /// Query replies are arbitrated from the output this viewer is sent.
    viewer: DirectViewer,
}

impl Channel for TunnelChannel {
    fn native_stream_id(&self) -> Option<u32> {
        Some(self.writer)
    }

    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let mut inbound = self.inbound.lock().await;
        let (frames, current, offset) = &mut *inbound;
        if *offset >= current.len() {
            let Some(next) = frames.recv().await else {
                return Ok(0);
            };
            *current = next;
            *offset = 0;
        }
        let take = bytes.len().min(current.len() - *offset);
        bytes[..take].copy_from_slice(&current[*offset..*offset + take]);
        *offset += take;
        Ok(take)
    }

    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        let mut rest = bytes;
        while let Ok(decoded) = infraternal_protocol::decode_frame(rest) {
            if let Frame::Output { out_seq, bytes } = decoded.frame {
                self.viewer.observe(out_seq, bytes);
            }
            rest = &rest[decoded.wire_len..];
        }
        // Wrap here, in the one copy the queue needs anyway, so the link task sends it as is.
        let mut wrapped = Vec::with_capacity(bytes.len() + 5);
        wrap_into(self.stream, bytes, &mut wrapped);
        self.outbound
            .send(wrapped)
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

/// Native browser-side runs of the exchange, the tunnel and the leg-A endpoint.
#[cfg(test)]
#[path = "browser_peers_tests.rs"]
mod tests;
