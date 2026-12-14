//! Browser mesh peers that end on this node: the post-quantum responder, the per-browser
//! `WireGuard` tunnel and the terminal it carries (D163, D422, D427, D432, D434; #580 U6/N1).
//!
//! # How a browser reaches a terminal here
//!
//! 1. The signed-in browser asks the coordinator for a lease on this host. The coordinator checks
//!    ownership, upgrade admission, a fresh login grant and the account, then calls
//!    `browser_peer.open` on this node over the authenticated leg-B control stream. That call is
//!    the whole authority for one browser: the person, the one session it may open (an id the
//!    coordinator chose), the account and login grant, and the browser's `WireGuard` key.
//!    [`Peers::open_call`] answers an attach grant at once with a link number and a fresh
//!    `WireGuard` key for this browser only. For an opening grant this node first opens the
//!    shell under exactly that id, off the leg-B loop and within [`OPEN_BOUND`], resolving the
//!    account it runs as when the grant names none; only then does it answer, adding the
//!    session and account, so the coordinator records only shells that really opened. A refusal
//!    answers `{"error": ...}` with one reason from a fixed list ([`BrowserPeerRefusal`]).
//! 2. The browser's relay datagrams arrive as [`Frame::BrowserPeer`] on the same control stream.
//!    The first ones are the post-quantum hello (`pq::PQ_TAG`). The node answers once per link
//!    with an ML-KEM-1024 ciphertext and a composite ML-DSA-65 + Ed25519 proof over the
//!    transcript, signed by this node's browser identity key ([`identity`]). Both sides derive
//!    the `WireGuard` preshared key from it (D434).
//! 3. After that, every datagram is `WireGuard` ciphertext for a bare `Tunn` owned by this link
//!    ([`infraternal_browser_peer::BrowserPeer`]). It is not a peer of the mesh TUN device, so a
//!    rootless host can serve it too, and the private key never leaves this process.
//! 4. Inside the tunnel the browser speaks leg A (contracts/wire.md). This node answers the
//!    connection frames itself, answers `ssh.session.open` with the one session its grant names
//!    once it has checked that shell is still live, and serves `AttachTerm` for that session
//!    through the direct-viewer terminal relay ([`crate::daemon::run_bound_terminal_mode`] with
//!    an odd writer, exactly as a direct client on the node listener is served). Every other
//!    action is refused: this path carries one terminal. This is the only way a browser reaches
//!    a terminal: no server link may read one (D422 as amended 2026-12-11, D491).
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
//! - An open the coordinator gave up on never leaves an untracked shell: `terminal.end` or the
//!   [`OPEN_BOUND`] answer marks it cancelled, and the shell it makes is ended as soon as it
//!   exists.
//! - Every table and queue is bounded: [`MAX_LINKS`] links and opens together, [`LINK_QUEUE`]
//!   queued datagrams per link, [`MAX_PQ_IN_FLIGHT`] concurrent responder computations, and the
//!   leg-A message bound.
//! - The identity key file is created 0600 in a 0700 directory owned by this process's user,
//!   and refused when it is anything else. Its seed is never logged.
//! - The identity key is durable: it lives in the infraternal agent's data folder, not in the
//!   runtime folder the OS clears at boot, so a reboot or an upgrade keeps it (#801 U5, owner
//!   2026-12-10). It is bound to this installation's host ID; a key left behind by an earlier
//!   installation in the same folder is replaced, never reused, because a reinstall is a new host.
//!   See [`IdentityHome`].

use crate::daemon_writer::Message;
use crate::{channel::Channel, daemon::Viewer, reply_arbiter::DirectViewer, transport::Receive};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use infraternal_browser_peer::{
    BrowserPeer, LocalKey, MAX_SEGMENT_PAYLOAD, PeerEvent,
    pq::{
        self, Binding, PQ_KIND_HELLO, PQ_KIND_REPLY, PqAssembler,
        providers::{CompositeNodeProver, MlKem1024Responder},
    },
};
use infraternal_plugin_api::{
    admission::OpenRefusal,
    login_access::{LoginGrant, OrdinaryUids},
};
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
        Arc, LazyLock, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{Mutex, Semaphore, mpsc},
    task::JoinSet,
};
use uuid::Uuid;

/// Most browser links one node holds at once, across every person.
pub const MAX_LINKS: usize = 64;
/// Datagrams queued for one link before the link is dropped. Leg B is ordered and reliable, so
/// a full queue means the link's task fell this far behind: it is stuck, or one burst outran it.
/// The leg-B loop and every link task share one thread, and the loop can hand over a whole read
/// of datagrams before the link task runs, so a single leg-A message of more than this many
/// segments (about 512 KiB) can fill it on its own. The size is a memory budget per link, not a
/// tuning knob: a sender that bursts must pace itself. Every drop is logged and counted
/// ([`OVERFLOWED_LINKS`]).
pub const LINK_QUEUE: usize = 512;
/// Responder computations (one ML-KEM-1024 encapsulation and one composite signature each) that
/// may run at once on this node. A hello costs a signature, so this bounds what a flood of
/// leases can make the node spend.
pub const MAX_PQ_IN_FLIGHT: usize = 2;
/// How long this device gives a new browser shell before it answers the coordinator anyway:
/// below the coordinator's own 10 s bound on a node call, so the coordinator never gives up
/// first and leaves a shell it does not know about. The open keeps running past it and its
/// shell is then ended ([`Peers::next_message`]).
const OPEN_BOUND: Duration = Duration::from_secs(8);
/// Time a link has for its post-quantum hello after it opened.
const HELLO_TIME: Duration = Duration::from_secs(10);
/// Terminal frames queued between the terminal relay and the tunnel, per link.
const TERMINAL_QUEUE: usize = 64;
/// The `Close` code a browser terminal stream gets when its relay fails: the code the daemon's
/// own stream table sends for a failed relay, so the browser handles both alike.
const TERMINAL_FAILED_CODE: u16 = 1;
/// The reason sent with [`TERMINAL_FAILED_CODE`]. It names no session, account or path.
const TERMINAL_FAILED_REASON: &str = "terminal shim disconnected";
/// Leg-A version this node speaks inside the tunnel.
const LEG_A_VERSION: u16 = 1;
/// Hello caps bit 0: a `Resume` follows the client's `Hello`.
const RESUME_NEXT: u64 = 1;
/// The control stream of the leg-A mux.
const CONTROL_STREAM: u32 = 0;
/// Size of a new shell before the browser's first `Resize`.
const DEFAULT_SIZE: (u16, u16) = (80, 24);

/// Bounds the responder computations across every link of this process.
static PQ_SLOTS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_PQ_IN_FLIGHT)));

/// Datagrams this process moved for browser peers, in both directions (for the proof counters).
pub static DATAGRAMS: AtomicU64 = AtomicU64::new(0);

/// Links this process dropped because their datagram queue ([`LINK_QUEUE`]) was full. Nothing
/// reads it outside tests yet; the trace a browser whose link vanished mid-paste leaves is the
/// log line each drop also writes.
pub static OVERFLOWED_LINKS: AtomicU64 = AtomicU64::new(0);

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

/// A stand-in for the real shell opener in tests: it gets the session id and decides how long
/// the open takes and whether it succeeds.
#[cfg(test)]
pub(crate) type TestOpener = Arc<
    dyn Fn(Uuid) -> std::pin::Pin<Box<dyn Future<Output = io::Result<()>> + Send>> + Send + Sync,
>;

/// Shell openers that tests register for one state directory. A channel loop builds its own
/// browser peers host, so a test that drives the whole loop registers its opener here under the
/// loop's state directory first, and [`Host::sharing_manager`] picks it up. Keyed by state, so
/// tests running side by side never see each other's opener.
#[cfg(test)]
pub(crate) static TEST_OPENERS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, TestOpener>>,
> = std::sync::LazyLock::new(std::sync::Mutex::default);

/// Identity homes that tests register for one state directory, as [`TEST_OPENERS`] does for
/// shell openers. A test that drives the whole channel loop cannot call
/// [`Host::with_identity_home`] on the host the loop builds, so [`Host::sharing_manager`] looks
/// here when no process-wide home is set. Without a home a host refuses every browser open
/// (#801 U5). Keyed by state, so tests running side by side never share a key.
#[cfg(test)]
pub(crate) static TEST_IDENTITY_HOMES: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<PathBuf, IdentityHome>>,
> = std::sync::LazyLock::new(std::sync::Mutex::default);

/// Where this host keeps its durable node identity key, and which installation owns it.
///
/// The infraternal agent service names it once at start with [`set_identity_home`], before it
/// dials the server. The key file is `<data>/node-identity/key`.
///
/// Why the data folder: the runtime folder (`/run/infraternal`, or `XDG_RUNTIME_DIR` for a
/// rootless install) is cleared at every boot, so a key kept there changed on every reboot and
/// the signed roster's pin for this host went stale (#801 U5, JPIN finding). The data folder
/// survives reboots and upgrades and goes away only when the installation is removed.
///
/// Why the installation ID: a reinstall makes a new host ID, and the owner's rule is that a
/// reinstall outside our own tools is a new host (2026-12-10). The roster also never lets a key
/// return once its host was removed. So a key file written for another host ID is replaced with
/// a fresh key rather than carried over to the new installation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityHome {
    /// The infraternal agent's private data folder (0700 or tighter, owned by this user).
    pub data: PathBuf,
    /// This installation's host ID, written into the key file beside the seed.
    pub installation: Uuid,
}

/// The process-wide identity home, set once by the infraternal agent service.
static IDENTITY_HOME: OnceLock<IdentityHome> = OnceLock::new();

/// Name the folder and installation of this host's durable node identity key.
///
/// Call it once, before the first leg-B connection. Returns `false` (and changes nothing) when a
/// different home was already set: one process serves one installation.
#[must_use]
pub fn set_identity_home(home: IdentityHome) -> bool {
    match IDENTITY_HOME.set(home) {
        Ok(()) => true,
        Err(home) => IDENTITY_HOME.get() == Some(&home),
    }
}

/// The identity home a link loop on `state` gets: the process-wide one, or in unit tests one
/// registered in [`TEST_IDENTITY_HOMES`] for `state`.
///
/// [`Host::sharing_manager`] and [`claims_browser_peers`] both read it, so the host a loop
/// builds and the Hello a QUIC session sends before that loop starts always agree.
fn identity_home_for(state: &Path) -> Option<IdentityHome> {
    IDENTITY_HOME
        .get()
        .cloned()
        .or_else(|| test_identity_home(state))
}

/// The home a unit test registered for `state` in [`TEST_IDENTITY_HOMES`], if any.
#[cfg(test)]
fn test_identity_home(state: &Path) -> Option<IdentityHome> {
    TEST_IDENTITY_HOMES
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(state)
        .cloned()
}

/// Outside unit tests only the process-wide home counts. Not a `const fn`, so lints never
/// suggest evaluating the lookup eagerly.
#[cfg(not(test))]
fn test_identity_home(_: &Path) -> Option<IdentityHome> {
    None
}

/// Whether a channel loop on `state` will have an identity home, and so claim browser peers.
///
/// A native QUIC session sends its Hello before the loop starts, and the loop's own Hello must
/// match it byte for byte. The session asks here so the early Hello claims browser peers only
/// when the loop will (#801 U5): without a home the loop claims none, and a Hello that still
/// claimed them would end the session at the first write.
pub(crate) fn claims_browser_peers(state: &Path) -> bool {
    identity_home_for(state).is_some()
}

/// The identity home set with [`set_identity_home`], if any.
///
/// Host roles (#801 U5) read the data folder from it to check where a role would keep its data.
pub(crate) fn identity_home() -> Option<&'static IdentityHome> {
    IDENTITY_HOME.get()
}

/// This host's durable identity key, the same key browser links sign with.
///
/// Host statements (capability reports and role statuses, #801 U5) are signed with it, so the
/// key the roster pins for this host checks them. There is never a second host key.
///
/// # Errors
/// Fails as [`identity`] does; with no home set it is [`io::ErrorKind::NotFound`].
pub(crate) fn durable_identity() -> io::Result<Arc<SecretKey>> {
    identity(IDENTITY_HOME.get())
}

/// Where new shells start and how they are admitted; shared by every link.
pub(crate) struct Host {
    /// The terminal service of this node (its shell opener and component admission).
    terminals: Arc<crate::node_terminals::Terminals>,
    /// The infraternal agent's runtime state directory (where sessions live).
    state: PathBuf,
    /// Tests replace the shell opener to control its timing.
    #[cfg(test)]
    pub(crate) opener: Option<TestOpener>,
    /// Tests read which sessions had their shell ended after a cancelled open.
    #[cfg(test)]
    pub(crate) ended: std::sync::Mutex<Vec<Uuid>>,
    /// Where the durable identity key lives. `None` means this process has no installation to
    /// bind a key to (the embedded agent, the SSH session bridge, or any other process that did
    /// not call [`set_identity_home`]); browser links are then refused rather than keyed by a
    /// throwaway.
    identity: Option<IdentityHome>,
}

impl Host {
    /// A host whose shells live under `state`, start from `executable` and pass `plugins`,
    /// with its own login backend detection. Its identity home is chosen as in
    /// [`Host::sharing_manager`].
    #[cfg(test)]
    pub(crate) fn new(
        state: PathBuf,
        executable: PathBuf,
        plugins: Option<crate::plugin_control::Registry>,
    ) -> Self {
        Self::sharing_manager(state, executable, plugins, Arc::default())
    }

    /// A host whose shells live under `state`, start from `executable`, pass `plugins`, and
    /// share `manager`: the channel loop's login backend cell, the same one
    /// `terminal.login.prepare` uses, so the first browser shell does not probe again (#893).
    ///
    /// The identity key comes from the home set with [`set_identity_home`]. Test builds fall
    /// back to a home registered in [`TEST_IDENTITY_HOMES`] for `state`.
    pub(crate) fn sharing_manager(
        state: PathBuf,
        executable: PathBuf,
        plugins: Option<crate::plugin_control::Registry>,
        manager: Arc<tokio::sync::OnceCell<crate::sessions::Manager>>,
    ) -> Self {
        let terminals =
            crate::node_terminals::Terminals::new(state.clone(), executable).with_manager(manager);
        let terminals = match plugins {
            Some(plugins) => terminals.with_plugins(plugins),
            None => terminals,
        };
        #[cfg(test)]
        let opener = TEST_OPENERS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&state)
            .cloned();
        let identity = identity_home_for(&state);
        Self {
            terminals: Arc::new(terminals),
            state,
            identity,
            #[cfg(test)]
            opener,
            #[cfg(test)]
            ended: std::sync::Mutex::default(),
        }
    }

    /// Whether this host has a durable identity home, and so may claim and serve browser links.
    /// A process without one (the SSH session bridge, the embedded agent) claims none in its
    /// Hello, so the coordinator says "no private route" instead of leasing a terminal that
    /// every open would refuse (#801 U5, #893). The one exception is a debug build with
    /// `test-only-fd-browser-peers`, where the embedded link gets a scratch home so the
    /// real-binary test oracles can open browser links.
    pub(crate) const fn has_identity(&self) -> bool {
        self.identity.is_some()
    }

    /// The same host with its identity key in `home`. Unit tests use a scratch folder; the
    /// debug-only `test-only-fd-browser-peers` build uses it to give the embedded `--fd` link,
    /// which has no installation of its own, a home in its state folder (#801 U5, #893).
    #[cfg(any(test, feature = "test-only-fd-browser-peers"))]
    pub(crate) fn with_identity_home(mut self, home: IdentityHome) -> Self {
        self.identity = Some(home);
        self
    }
}

/// Why this device refused a browser mesh open. The coordinator turns it into the lease's
/// `reason` (one fixed list, plan r5 section 2); it never carries anything the browser sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BrowserPeerRefusal {
    /// The person's login rules do not allow the account the shell would run as.
    Permission,
    /// The device is short of memory for another shell.
    HostMemoryLow,
    /// A root device without systemd opens no person logins (D354).
    NoSystemd,
    /// The account the shell would run as does not exist here.
    NoLogin,
    /// A passing failure: asking again may work.
    ResourceUnavailable,
    /// Every link slot is taken or reserved ([`MAX_LINKS`]).
    LinksFull,
    /// The grant was malformed, or names a session already opening.
    Invalid,
}

impl BrowserPeerRefusal {
    /// The refusal's name on the wire.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Permission => "permission",
            Self::HostMemoryLow => "host_memory_low",
            Self::NoSystemd => "no_systemd",
            Self::NoLogin => "no_login",
            Self::ResourceUnavailable => "resource_unavailable",
            Self::LinksFull => "links_full",
            Self::Invalid => "invalid",
        }
    }

    /// The answer to `browser_peer.open`: `{"error":"<name>"}`.
    pub(crate) fn json(self) -> Vec<u8> {
        format!(r#"{{"error":"{}"}}"#, self.as_str()).into_bytes()
    }

    /// The browser reason for a terminal open refusal this device already names.
    fn of_open(refusal: OpenRefusal) -> Self {
        match refusal {
            OpenRefusal::HostMemoryLow { .. } => Self::HostMemoryLow,
            OpenRefusal::Permission => Self::Permission,
            OpenRefusal::NoLogin { .. } => Self::NoLogin,
            OpenRefusal::NoSystemd => Self::NoSystemd,
            OpenRefusal::Invalid => Self::Invalid,
            OpenRefusal::ProbeTimeout
            | OpenRefusal::HostUpgrading
            | OpenRefusal::Unavailable
            | OpenRefusal::ResourceUnavailable
            | OpenRefusal::HostMemoryUnavailable => Self::ResourceUnavailable,
        }
    }

    /// Classify a failed shell open. A component admission refusal keeps its own reason; any
    /// other error goes through the same classification as a terminal open, where a bare
    /// `PermissionDenied` (no login access to the account, no such account) reads `permission`
    /// and anything unclassified reads `resource_unavailable`, never a dropped link.
    fn of_error(error: &io::Error) -> Self {
        if let Some(refusal) = crate::node_terminals::admission_refusal(error) {
            return Self::of_open(refusal);
        }
        match crate::daemon::open_refusal(error) {
            OpenRefusal::Invalid if error.kind() == io::ErrorKind::PermissionDenied => {
                Self::Permission
            }
            refusal => Self::of_open(refusal),
        }
    }
}

/// The account a new browser shell runs as when its grant names none: this device's own
/// execution account, which the person's login rules must allow (the D319 rule a direct open
/// applies, through [`LoginGrant::allows`]). Every opening grant gets an account this way, so
/// no browser open is ever recorded without one (plan r5 section 1).
///
/// # Errors
/// `NoLogin` when this device cannot name its own account; `Permission` when the rules do not
/// allow it.
fn execution_account(login: &LoginGrant) -> Result<String, BrowserPeerRefusal> {
    let user = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .ok()
        .flatten()
        .ok_or(BrowserPeerRefusal::NoLogin)?;
    let uid = user.uid.as_raw();
    admit_account(login, user.name, uid)
}

/// Admit account `name`, which resolves to `uid` here, under the person's `login` rules.
/// A rule that names the person's own username matches only an ordinary account
/// ([`OrdinaryUids::host`]), so a system account such as root is admitted only by a rule that
/// allows any account or names it.
///
/// # Errors
/// `Permission` when the rules do not allow the account.
fn admit_account(login: &LoginGrant, name: String, uid: u32) -> Result<String, BrowserPeerRefusal> {
    if login.allows(&name, uid, OrdinaryUids::host()) {
        Ok(name)
    } else {
        Err(BrowserPeerRefusal::Permission)
    }
}

/// A browser link that is ready to start: the grant and this link's own keys.
struct Prepared {
    grant: Grant,
    key: LocalKey,
    identity: Arc<SecretKey>,
}

/// What [`Peers::begin`] decided for one `browser_peer.open`.
enum Begin {
    /// An attach grant: the link exists already, and this is the coordinator's answer.
    Linked(Vec<u8>),
    /// An opening grant: its shell must open first, off the leg-B loop. Boxed because it
    /// carries the link's keys and grant, many times the size of an answer, and it moves
    /// through the open task once per shell.
    Shell(Box<Prepared>),
}

/// One new shell still opening for a browser, keyed in [`Peers`] by the session id the
/// coordinator chose. The coordinator never learns the link this device will mint, so that
/// id is the only key both sides share.
struct PendingOpen {
    /// The coordinator's `browser_peer.open` call, while it still waits for its answer.
    call: Option<u32>,
    /// The coordinator ended the session, or this device answered the call at
    /// [`OPEN_BOUND`]: the shell the open makes is ended at once and no link is made.
    cancelled: bool,
}

/// What one task of [`Peers`]'s open set reports.
enum OpenStep {
    /// A shell open finished, with the prepared link (boxed, as in [`Begin::Shell`]) or the
    /// reason it was refused, and, for a shell that opened, its shim as read back from its
    /// rendezvous (`None` when that read failed).
    Done {
        session: Uuid,
        opened: Result<Box<Prepared>, BrowserPeerRefusal>,
        observed: Option<crate::sessions::Session>,
    },
    /// A cancelled open's shell was ended (or there was none to end).
    Ended,
}

/// The browser links of one leg-B connection. Dropping it ends every link.
///
/// Opening a new shell (`opens == true`) runs off the leg-B loop in a bounded task set, so
/// datagrams, heartbeats, `browser_peer.close` and `terminal.end` keep flowing while a login
/// starts (plan r6 section 1, r7 section 1). Its answer comes later from
/// [`Peers::next_message`].
pub(crate) struct Peers {
    host: Arc<Host>,
    links: HashMap<u32, mpsc::Sender<Vec<u8>>>,
    outbound_tx: mpsc::Sender<(u32, Vec<u8>)>,
    outbound_rx: mpsc::Receiver<(u32, Vec<u8>)>,
    /// Shells still opening, by session id. Each holds a link slot: `links` plus these never
    /// pass [`MAX_LINKS`].
    pending_opens: HashMap<Uuid, PendingOpen>,
    /// The tasks opening those shells, and the tasks ending cancelled ones.
    opens: JoinSet<OpenStep>,
    /// The session of each opening task, so a task that failed still frees its slot.
    open_tasks: HashMap<tokio::task::Id, Uuid>,
    /// Opens that passed [`OPEN_BOUND`], whose call is answered now.
    expired_tx: mpsc::Sender<Uuid>,
    expired_rx: mpsc::Receiver<Uuid>,
    /// Shims of shells that opened and whose answer [`Peers::next_message`] just returned.
    /// The leg-B loop lists them in its session census before it sends that answer
    /// ([`Peers::take_opened`]), as it does for a shell it opened itself, so the coordinator
    /// never sees a private shell missing from the census and closes its row as gone (#893).
    opened: Vec<crate::sessions::Session>,
}

impl Peers {
    /// No links yet; shells start through `host`.
    pub(crate) fn new(host: Host) -> Self {
        let (outbound_tx, outbound_rx) = mpsc::channel(LINK_QUEUE);
        let (expired_tx, expired_rx) = mpsc::channel(MAX_LINKS);
        Self {
            host: Arc::new(host),
            links: HashMap::new(),
            outbound_tx,
            outbound_rx,
            pending_opens: HashMap::new(),
            opens: JoinSet::new(),
            open_tasks: HashMap::new(),
            expired_tx,
            expired_rx,
            opened: Vec::new(),
        }
    }

    /// The shims of the shells whose open answer the last [`Peers::next_message`] returned.
    /// The caller registers them in its session census and publishes it before it sends that
    /// answer.
    pub(crate) fn take_opened(&mut self) -> Vec<crate::sessions::Session> {
        std::mem::take(&mut self.opened)
    }

    /// Answer `browser_peer.identity`: this node's composite browser identity public key, which
    /// the coordinator publishes in host inventory for the browser to pin.
    ///
    /// # Errors
    /// Fails when the identity key cannot be created or read.
    pub(crate) fn identity_json(&self) -> io::Result<Vec<u8>> {
        let key = identity(self.host.identity.as_ref())?;
        Ok(serde_json::to_vec(&serde_json::json!({
            "identity": BASE64.encode(key.public_key().to_bytes()),
        }))?)
    }

    /// Answer `browser_peer.open` call `call` under the coordinator's grant in `input`.
    ///
    /// Returns the answer when it is known now: an attach grant's `{link, node_wg}`, or a
    /// refusal `{"error": ...}`. Returns `None` when a new shell is opening off the loop;
    /// [`Peers::next_message`] answers it later with `{link, node_wg, session, account}` or a
    /// refusal, within [`OPEN_BOUND`].
    pub(crate) fn open_call(&mut self, call: u32, input: &[u8]) -> Option<(bool, Vec<u8>)> {
        match self.begin(input) {
            Ok(Begin::Linked(json)) => Some((true, json)),
            Ok(Begin::Shell(prepared)) => {
                self.spawn_open(call, prepared);
                None
            }
            Err(refusal) => Some((false, refusal.json())),
        }
    }

    /// Check one grant and reserve its link slot: link an attach grant at once, or prepare an
    /// opening grant's link for after its shell opens.
    fn begin(&mut self, input: &[u8]) -> Result<Begin, BrowserPeerRefusal> {
        let request: OpenRequest =
            serde_json::from_slice(input).map_err(|_| BrowserPeerRefusal::Invalid)?;
        // A second open of a session already opening could only make a second shell race the
        // first for one id.
        if request.opens && self.pending_opens.contains_key(&request.session) {
            return Err(BrowserPeerRefusal::Invalid);
        }
        self.links.retain(|_, link| !link.is_closed());
        if self.links.len() + self.pending_opens.len() >= MAX_LINKS {
            return Err(BrowserPeerRefusal::LinksFull);
        }
        let browser_wg = decode::<32>(&request.browser_wg).ok_or(BrowserPeerRefusal::Invalid)?;
        let pair_token = decode::<16>(&request.pair_token).ok_or(BrowserPeerRefusal::Invalid)?;
        // An attach never resolves an account: it reaches only a shell that already runs.
        let account = match request.account {
            None if request.opens => Some(execution_account(&request.login)?),
            account => account,
        };
        let identity = identity(self.host.identity.as_ref())
            .map_err(|_| BrowserPeerRefusal::ResourceUnavailable)?;
        let key =
            LocalKey::generate_native().map_err(|_| BrowserPeerRefusal::ResourceUnavailable)?;
        let node_wg = key.public_key_array();
        let prepared = Prepared {
            grant: Grant {
                person: request.person,
                session: request.session,
                opens: request.opens,
                account,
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
            },
            key,
            identity,
        };
        if request.opens {
            Ok(Begin::Shell(Box::new(prepared)))
        } else {
            Ok(Begin::Linked(self.link(prepared)))
        }
    }

    /// Start opening `prepared`'s shell off the loop, holding its link slot until it finishes.
    ///
    /// At [`OPEN_BOUND`] the call is answered `resource_unavailable` and the open is marked
    /// cancelled, but nothing is dropped mid-spawn: the task keeps running, and when it
    /// finishes, [`Peers::finish`] ends the shell it made. A launch that never binds its socket
    /// is bounded by the launch's own deadline, whose drop kills and reaps it.
    fn spawn_open(&mut self, call: u32, prepared: Box<Prepared>) {
        let session = prepared.grant.session;
        self.pending_opens.insert(
            session,
            PendingOpen {
                call: Some(call),
                cancelled: false,
            },
        );
        let host = Arc::clone(&self.host);
        let rendezvous = crate::sessions::rendezvous(&host.state, session.into_bytes());
        let expired = self.expired_tx.clone();
        let task = self.opens.spawn(async move {
            // One deadline for the open and its read-back, so the answer still leaves within
            // `OPEN_BOUND`, ahead of the coordinator's own bound.
            let deadline = tokio::time::Instant::now() + OPEN_BOUND;
            let open = open_shell(host, prepared);
            tokio::pin!(open);
            let finished = tokio::select! {
                opened = &mut open => Some(opened),
                () = tokio::time::sleep_until(deadline) => None,
            };
            let (opened, observed) = if let Some(opened) = finished {
                // Read the new shim's identity back off the loop, in what is left of the
                // bound, so the loop can list it in the census before the answer (see
                // `Peers::opened`). A shell that cannot be read back is not answered as
                // opened: [`Peers::finish`] ends it, because a shell the census never lists
                // would have its row closed as gone while it still ran.
                let observed = if opened.is_ok() {
                    tokio::time::timeout_at(
                        deadline,
                        crate::sessions::observe(rendezvous, session.into_bytes()),
                    )
                    .await
                    .ok()
                    .and_then(Result::ok)
                } else {
                    None
                };
                (opened, observed)
            } else {
                // Room is reserved: at most `MAX_LINKS` opens are pending.
                let _ = expired.send(session).await;
                // The open is already answered and its shell will be ended: no read-back.
                (open.await, None)
            };
            OpenStep::Done {
                session,
                opened,
                observed,
            }
        });
        self.open_tasks.insert(task.id(), session);
    }

    /// `terminal.end(session)` from the coordinator: an open of that session that is still
    /// running is marked cancelled, so the shell it makes is ended at once and no link is made
    /// (plan r7 section 1). The daemon marks it before it checks its own ending lane, so a full
    /// lane never leaves the shell running untracked. Returns whether an open was marked.
    pub(crate) fn cancel_open(&mut self, session: Uuid) -> bool {
        if let Some(pending) = self.pending_opens.get_mut(&session) {
            pending.cancelled = true;
            true
        } else {
            false
        }
    }

    /// The next control message the browser links want sent: a datagram for the coordinator,
    /// or the answer to a `browser_peer.open` whose shell finished, failed or passed
    /// [`OPEN_BOUND`].
    pub(crate) async fn next_message(&mut self) -> Option<Message> {
        loop {
            tokio::select! {
                outbound = self.outbound_rx.recv() => {
                    return outbound.map(|(link, bytes)| Message::BrowserPeer(link, bytes));
                }
                Some(session) = self.expired_rx.recv() => {
                    if let Some(pending) = self.pending_opens.get_mut(&session)
                        && let Some(call) = pending.call.take()
                    {
                        pending.cancelled = true;
                        return Some(Message::Result(
                            0,
                            call,
                            false,
                            BrowserPeerRefusal::ResourceUnavailable.json(),
                        ));
                    }
                }
                Some(joined) = self.opens.join_next_with_id(), if !self.opens.is_empty() => {
                    if let Some(message) = self.finish(joined) {
                        return Some(message);
                    }
                }
            }
        }
    }

    /// Settle one finished task of the open set, and return the call's answer if one is due.
    ///
    /// The pending entry goes on every outcome. A cancelled open makes no link and its shell
    /// is ended off the loop; a refused one answers its reason; a successful one becomes a
    /// link and answers `{link, node_wg, session, account}`.
    fn finish(
        &mut self,
        joined: Result<(tokio::task::Id, OpenStep), tokio::task::JoinError>,
    ) -> Option<Message> {
        let (session, opened, observed) = match joined {
            Ok((
                id,
                OpenStep::Done {
                    session,
                    opened,
                    observed,
                },
            )) => {
                self.open_tasks.remove(&id);
                (session, opened, observed)
            }
            Ok((_, OpenStep::Ended)) => return None,
            // A task that failed may have started a shell before it did: end it to be sure.
            Err(error) => (
                self.open_tasks.remove(&error.id())?,
                Err(BrowserPeerRefusal::ResourceUnavailable),
                None,
            ),
        };
        let pending = self.pending_opens.remove(&session)?;
        let refused = |call: u32, refusal: BrowserPeerRefusal| {
            Message::Result(0, call, false, refusal.json())
        };
        match opened {
            Ok(prepared) if !pending.cancelled => match (pending.call, observed) {
                (Some(call), Some(observed)) => {
                    self.opened.push(observed);
                    Some(Message::Result(0, call, true, self.link(*prepared)))
                }
                // The shell started but could not be read back in time: the census could not
                // list it, so it is ended and the open refused as a busy device's would be.
                (Some(call), None) => {
                    self.end_shell(session);
                    Some(refused(call, BrowserPeerRefusal::ResourceUnavailable))
                }
                // Cannot happen: only a cancel takes the call. Fail closed all the same.
                (None, _) => {
                    self.end_shell(session);
                    None
                }
            },
            Err(refusal) if !pending.cancelled => pending.call.map(|call| refused(call, refusal)),
            _ => {
                self.end_shell(session);
                pending
                    .call
                    .map(|call| refused(call, BrowserPeerRefusal::ResourceUnavailable))
            }
        }
    }

    /// End `session`'s shell off the loop, within the daemon's terminal end bound. A session
    /// that never got a shell answers "not found" at once.
    fn end_shell(&mut self, session: Uuid) {
        #[cfg(test)]
        self.host
            .ended
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(session);
        let path = crate::sessions::rendezvous(&self.host.state, session.into_bytes());
        self.opens.spawn(async move {
            let _ = tokio::time::timeout(
                crate::daemon::TERMINAL_END_TIMEOUT,
                crate::sessions::end_terminal(path, session.into_bytes()),
            )
            .await;
            OpenStep::Ended
        });
    }

    /// Mint a link for `prepared`, start its task, and return the coordinator's answer:
    /// `{link, node_wg}`, plus `session` and `account` for a link whose shell this device
    /// opened. The caller has already reserved the slot.
    fn link(&mut self, prepared: Prepared) -> Vec<u8> {
        let Prepared {
            grant,
            key,
            identity,
        } = prepared;
        let node_wg = grant.binding.node_wg;
        let opened = grant.opens.then(|| (grant.session, grant.account.clone()));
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
            // Tell the coordinator at once (an empty datagram), so it unlinks the relay pair
            // and the browser's window shows the private retry instead of waiting.
            let _ = ended.send((link, Vec::new())).await;
        });
        let mut reply = serde_json::json!({
            "link": link,
            "node_wg": BASE64.encode(node_wg),
        });
        if let Some((session, account)) = opened {
            reply["session"] = serde_json::json!(session);
            reply["account"] = serde_json::json!(account);
        }
        serde_json::to_vec(&reply).unwrap_or_default()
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
        let Err(error) = sender.try_send(bytes.to_vec()) else {
            return;
        };
        self.links.remove(&link);
        if matches!(error, mpsc::error::TrySendError::Full(_)) {
            // Never wait here: this runs on the leg-B loop, and waiting for one link would stall
            // every other link and the control stream. Dropping the link frees its slot, and its
            // task tells the coordinator (an empty datagram) once it sees the queue close. A
            // closed queue is a link whose task already ended and said so; it is only forgotten.
            OVERFLOWED_LINKS.fetch_add(1, Ordering::Relaxed);
            // Counts only: nothing the browser sent and no key material is logged. One line per
            // link at most, since the link is gone after it.
            infraternal_plugin_api::log_line!(
                "Browser mesh link dropped: {LINK_QUEUE} datagrams already queued"
            );
        }
    }

    /// The next datagram a link wants sent to the coordinator (tests read datagrams alone; the
    /// daemon reads [`Peers::next_message`]).
    #[cfg(test)]
    pub(crate) async fn next_outbound(&mut self) -> Option<(u32, Vec<u8>)> {
        self.outbound_rx.recv().await
    }
}

/// Open the shell `prepared`'s grant names, under this device's checks (component admission,
/// the account exists and the rules allow it, an ended shell never reopens), and hand the
/// prepared link back for [`Peers::finish`].
fn open_shell(
    host: Arc<Host>,
    prepared: Box<Prepared>,
) -> impl Future<Output = Result<Box<Prepared>, BrowserPeerRefusal>> + Send {
    // Copied out first so the future holds no borrow of `prepared` across an await.
    let (person, session) = (prepared.grant.person, prepared.grant.session);
    let (account, login) = (prepared.grant.account.clone(), prepared.grant.login.clone());
    async move {
        #[cfg(test)]
        if let Some(opener) = host.opener.clone() {
            opener(session)
                .await
                .map_err(|error| BrowserPeerRefusal::of_error(&error))?;
            return Ok(prepared);
        }
        let (cols, rows) = DEFAULT_SIZE;
        host.terminals
            .open_for_browser(person, session, account, login, cols, rows)
            .await
            .map_err(|error| BrowserPeerRefusal::of_error(&error))?;
        Ok(prepared)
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

/// Folder under the data folder that holds the node identity key.
pub(crate) const IDENTITY_DIRECTORY: &str = "node-identity";
/// Name of the key file inside [`IDENTITY_DIRECTORY`].
const IDENTITY_FILE: &str = "key";
/// Format marker at the start of the key file ("infraternal node identity, version 1").
const IDENTITY_MARKER: [u8; 4] = *b"INI1";
/// Exact size of the key file: marker, host ID, then the composite seed.
const IDENTITY_FILE_BYTES: usize = IDENTITY_MARKER.len() + 16 + infraternal_sig::SECRET_KEY_BYTES;
/// Folder inside [`IDENTITY_DIRECTORY`] that holds the mesh node's files.
pub(crate) const MESH_DIRECTORY: &str = "mesh";
/// File inside [`IDENTITY_DIRECTORY`] holding a prepared key rotation (`host_rotation`).
pub(crate) const ROTATION_PENDING_FILE: &str = "rotation-pending";

/// What kind of entry the infraternal agent writes at a name in [`IDENTITY_DIRECTORY`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A regular file.
    File,
    /// A symbolic link (the roster pointer).
    Link,
    /// A folder the agent owns whole: it removes it whole itself (`host_roster`), or the
    /// mesh crate retires it.
    Folder,
}

/// How the agent names the copy of an entry it is still writing, before it renames (or hard
/// links) the copy into place. A copy left behind by a stop in between has exactly this name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TempName {
    /// The entry is never written through a copy.
    None,
    /// `<entry>.<32 lowercase hex digits>.new`: a random version 4 UUID in its simple form
    /// ([`uuid_temporary`]).
    Uuid,
    /// `<entry>.<decimal process ID>.new` ([`pid_temporary`]).
    Pid,
}

/// One name the infraternal agent writes inside [`IDENTITY_DIRECTORY`]: the name, the kind of
/// entry at it, and how a half-written copy of it is named. `up --start-over` removes an entry
/// only when both the name and the kind match ([`Self::kind_of`]) and keeps everything else
/// (#801 L1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityEntry {
    /// The entry's name, the constant the agent writes with.
    pub name: &'static str,
    /// What the agent puts at that name.
    pub kind: EntryKind,
    /// How the agent names a copy it is still writing.
    pub temp: TempName,
}

impl IdentityEntry {
    /// The kind of entry the agent writes at `name` when `name` is this entry or a copy of it
    /// the agent was writing, else `None`. A copy is a regular file, except for the roster
    /// pointer's, which is a link like the pointer itself. A name that only looks like a copy
    /// (another token, an upper-case or short UUID, hex that is not a version 4 UUID, a
    /// process ID with a leading zero or past `u32::MAX`) is not the agent's.
    #[must_use]
    pub fn kind_of(&self, name: &[u8]) -> Option<EntryKind> {
        if name == self.name.as_bytes() {
            return Some(self.kind);
        }
        let token = name
            .strip_prefix(self.name.as_bytes())?
            .strip_prefix(b".")?
            .strip_suffix(b".new")?;
        let copy = if self.kind == EntryKind::Link {
            EntryKind::Link
        } else {
            EntryKind::File
        };
        match self.temp {
            TempName::None => None,
            TempName::Uuid => is_v4_simple(token).then_some(copy),
            TempName::Pid => is_process_id(token).then_some(copy),
        }
    }
}

/// Whether `token` is a random version 4 UUID in the simple form [`uuid_temporary`] writes:
/// 32 lowercase hex digits, version nibble `4` (the 13th digit) and an RFC 4122 variant
/// nibble `8`, `9`, `a` or `b` (the 17th). Any other 32 hex digits, all zeros among them, is
/// a name someone else chose.
fn is_v4_simple(token: &[u8]) -> bool {
    token.len() == 32
        && token
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        && token[12] == b'4'
        && matches!(token[16], b'8' | b'9' | b'a' | b'b')
}

/// Whether `token` is a process ID as [`pid_temporary`] writes it: the canonical decimal
/// form of a positive `u32` (no sign, no leading zero, at most `u32::MAX`).
fn is_process_id(token: &[u8]) -> bool {
    token
        .first()
        .is_some_and(|first| (b'1'..=b'9').contains(first))
        && token.iter().all(u8::is_ascii_digit)
        && std::str::from_utf8(token).is_ok_and(|digits| digits.parse::<u32>().is_ok())
}

/// The name of a fresh copy of `path` to write before renaming it into place:
/// `<file name>.<simple UUID>.new` beside it ([`TempName::Uuid`]). Public so a test of
/// `up --start-over` can make the copy the agent leaves, under the exact name it gives it.
#[must_use]
pub fn uuid_temporary(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}.new", Uuid::new_v4().simple()));
    path.with_file_name(name)
}

/// The name of this process's copy of `path`: `<file name>.<process ID>.new` beside it
/// ([`TempName::Pid`]). Public for the same tests as [`uuid_temporary`].
#[must_use]
pub fn pid_temporary(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_owned();
    name.push(format!(".{}.new", std::process::id()));
    path.with_file_name(name)
}

/// Every name the infraternal agent writes inside [`IDENTITY_DIRECTORY`]:
/// - the identity key and the mesh folder;
/// - the roster anchor, the pin store and the genesis deployment (`host_roster`);
/// - the re-joining state, its roster sets and their pointer;
/// - a prepared key rotation (`host_rotation`).
///
/// Each entry is the constant the agent itself writes with, its kind and its copy's name
/// scheme ([`IdentityEntry`]); the writers build their copies' names with [`uuid_temporary`]
/// and [`pid_temporary`], so a renamed file or a changed scheme stays in the list.
/// `up --start-over` removes these entries from a pending join's identity folder and nothing
/// else (#801 L1). A file the agent starts writing there belongs in this list; `up` keeps and
/// names one that is missing, and never removes it.
pub const IDENTITY_ENTRIES: [IdentityEntry; 9] = [
    IdentityEntry {
        name: IDENTITY_FILE,
        kind: EntryKind::File,
        temp: TempName::Uuid,
    },
    IdentityEntry {
        name: MESH_DIRECTORY,
        kind: EntryKind::Folder,
        temp: TempName::None,
    },
    IdentityEntry {
        name: crate::host_roster::ANCHOR_FILE,
        kind: EntryKind::File,
        temp: TempName::Uuid,
    },
    IdentityEntry {
        name: crate::host_roster::STORE_DIRECTORY,
        kind: EntryKind::Folder,
        temp: TempName::None,
    },
    IdentityEntry {
        name: crate::host_roster::GENESIS_DEPLOYMENT_FILE,
        kind: EntryKind::File,
        temp: TempName::Uuid,
    },
    IdentityEntry {
        name: crate::host_roster::REJOINING_FILE,
        kind: EntryKind::File,
        temp: TempName::None,
    },
    IdentityEntry {
        name: crate::host_roster::SETS_DIRECTORY,
        kind: EntryKind::Folder,
        temp: TempName::None,
    },
    IdentityEntry {
        name: crate::host_roster::CURRENT_LINK,
        kind: EntryKind::Link,
        temp: TempName::Pid,
    },
    IdentityEntry {
        name: ROTATION_PENDING_FILE,
        kind: EntryKind::File,
        temp: TempName::Uuid,
    },
];

/// The folder where this host's mesh node keeps its files, its `WireGuard` private key included.
///
/// With an identity home set (every installed infraternal agent on Linux), that is
/// `<data>/node-identity/mesh`, beside the node identity key. Without one (the server's embedded
/// agent, tests), it stays the runtime folder `runtime`, as before.
///
/// Why: a host joined with `infraternal up` runs with its runtime folder in `/run/infraternal`,
/// which the OS empties at boot. The mesh key lived there, so the host came back from every
/// reboot with a new `WireGuard` key, and the signed roster's `wireguard_key` for it went stale
/// (#801 U5 S3). The data folder survives reboots and upgrades. The mesh files keep their own
/// installation binding: `mesh-enrolment.json` names this host ID, its server and its machine,
/// and a changed enrolment retires the old key before anything is restored.
///
/// Nothing an earlier build left in `runtime` is read or moved (kayg, 2026-12-12: no backwards
/// compatibility; hosts are installed fresh). A host whose mesh files were only in `runtime`
/// starts with an empty folder and a new key.
///
/// The folders are created 0700 and must be owned by this user with no group or other access;
/// anything else is refused, never repaired.
///
/// # Errors
/// Fails when a folder cannot be created or is not private.
#[cfg(feature = "mesh")]
pub(crate) fn mesh_home(runtime: &Path) -> io::Result<PathBuf> {
    mesh_home_in(runtime, IDENTITY_HOME.get())
}

/// [`mesh_home`] for an explicit identity home (tests pass a scratch folder).
#[cfg(feature = "mesh")]
pub(crate) fn mesh_home_in(runtime: &Path, home: Option<&IdentityHome>) -> io::Result<PathBuf> {
    let Some(home) = home else {
        return Ok(runtime.to_owned());
    };
    mesh_folder(&home.data)
}

/// Create (or check) `<data>/node-identity/mesh` and return it; see [`mesh_home`].
#[cfg(feature = "mesh")]
fn mesh_folder(data: &Path) -> io::Result<PathBuf> {
    let identity = data.join(IDENTITY_DIRECTORY);
    private_directory(&identity)?;
    let mesh = identity.join(MESH_DIRECTORY);
    private_directory(&mesh)?;
    Ok(mesh)
}

/// Create `directory` with mode 0700 when it is missing, then require that it is a real folder
/// (not a link) owned by this process's user with no group or other permission bits.
pub(crate) fn private_directory(directory: &Path) -> io::Result<()> {
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt as _, MetadataExt as _},
    };
    match fs::DirBuilder::new().mode(0o700).create(directory) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(directory)?;
    // No group or other permission bits at all (the mask reads better than a bit count).
    #[allow(clippy::verbose_bit_mask)]
    let private = metadata.is_dir()
        && metadata.uid() == nix::unistd::geteuid().as_raw()
        && metadata.mode() & 0o077 == 0;
    if private {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "node identity directory is not private",
        ))
    }
}

/// This node's identity key: the composite ML-DSA-65 + Ed25519 key that signs every
/// post-quantum reply (D434), loaded once per process and installation.
///
/// It lives in `<data>/node-identity/key` (see [`IdentityHome`]). The folder is 0700 and the
/// file 0600, both owned by this process's user; anything else is refused rather than trusted
/// or repaired, so another account cannot plant or read the key.
///
/// # Errors
/// Fails when no home was set, the file is not private or not a key file, or it cannot be
/// created.
pub(crate) fn identity(home: Option<&IdentityHome>) -> io::Result<Arc<SecretKey>> {
    let home = home.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "this host has no durable identity folder",
        )
    })?;
    let mut cached = IDENTITY_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((cached_home, key)) = cached.as_ref()
        && cached_home == home
    {
        return Ok(Arc::clone(key));
    }
    let key = Arc::new(load_or_create_identity(
        &home.data.join(IDENTITY_DIRECTORY),
        home.installation,
    )?);
    *cached = Some((home.clone(), Arc::clone(&key)));
    Ok(key)
}

/// The installation ID stored with the identity key in `data`, or `None` when there is no key
/// yet. `up` link mode reuses it, so a second run after a crash or a lost commit offers the
/// same installation ID and keys and the approver can answer anchor-only (join-link §7, "A
/// record only a person can recover from"). The file gets the same checks as when the key is
/// loaded: private, owned by this user, not a link, the exact size and format.
///
/// # Errors
/// The key file is not private, has another size or format, or cannot be read.
pub fn stored_installation(data: &Path) -> io::Result<Option<Uuid>> {
    use std::{
        fs::OpenOptions,
        io::Read as _,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    };
    let path = data.join(IDENTITY_DIRECTORY).join(IDENTITY_FILE);
    let mut file = match OpenOptions::new()
        .read(true)
        // Nonblocking, so a FIFO at the name is opened, refused as not a key file, and never
        // waited on (#901).
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.len() != IDENTITY_FILE_BYTES as u64
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "node identity key is not a private key file",
        ));
    }
    let mut bytes = zeroize::Zeroizing::new([0_u8; IDENTITY_FILE_BYTES]);
    file.read_exact(bytes.as_mut_slice())?;
    let (marker, rest) = bytes.split_at(IDENTITY_MARKER.len());
    if marker != IDENTITY_MARKER {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "node identity key has an unknown format",
        ));
    }
    let mut installation = [0; 16];
    installation.copy_from_slice(&rest[..16]);
    Ok(Some(Uuid::from_bytes(installation)))
}

/// The current identity shared by new requests. Links that already authenticated
/// keep the key they started with through their handshake.
static IDENTITY_KEY: std::sync::Mutex<Option<(IdentityHome, Arc<SecretKey>)>> =
    std::sync::Mutex::new(None);

/// Persist the pending key after the verified roster names it, then replace the process key.
#[cfg(feature = "mesh")]
pub(crate) fn install_rotated_identity(home: &IdentityHome, key: SecretKey) -> io::Result<()> {
    let mut cached = IDENTITY_KEY
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let directory = home.data.join(IDENTITY_DIRECTORY);
    write_identity_key(
        &directory,
        &directory.join(IDENTITY_FILE),
        home.installation,
        true,
        &key,
    )?;
    *cached = Some((home.clone(), Arc::new(key)));
    Ok(())
}

/// Read the identity key in `directory` that belongs to `installation`, or create it.
///
/// A missing file gets a fresh key. A well-formed file written for another installation is
/// replaced with a fresh key (a reinstall is a new host). A file that is not private, has the
/// wrong size or the wrong marker is refused, never overwritten: that is damage or tampering,
/// and replacing it silently would hide it.
fn load_or_create_identity(directory: &Path, installation: Uuid) -> io::Result<SecretKey> {
    use std::{
        fs::{self, OpenOptions},
        io::Read as _,
        os::unix::fs::{MetadataExt as _, OpenOptionsExt as _},
    };
    let owner = nix::unistd::geteuid().as_raw();
    // No group or other permission bits at all (the mask reads better than a bit count).
    #[allow(clippy::verbose_bit_mask)]
    let private = |metadata: &fs::Metadata, kind_ok: bool| {
        kind_ok && metadata.uid() == owner && metadata.mode() & 0o077 == 0
    };
    private_directory(directory)?;
    let path = directory.join(IDENTITY_FILE);
    match OpenOptions::new()
        .read(true)
        // Nonblocking, so a FIFO at the name is opened, refused as not a key file, and never
        // waited on (#901).
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(&path)
    {
        Ok(mut file) => {
            let metadata = file.metadata()?;
            if !private(&metadata, metadata.is_file())
                || metadata.len() != IDENTITY_FILE_BYTES as u64
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "node identity key is not a private key file",
                ));
            }
            let mut bytes = zeroize::Zeroizing::new([0_u8; IDENTITY_FILE_BYTES]);
            file.read_exact(bytes.as_mut_slice())?;
            let (marker, rest) = bytes.split_at(IDENTITY_MARKER.len());
            let (owner_id, seed_bytes) = rest.split_at(16);
            if marker != IDENTITY_MARKER {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "node identity key has an unknown format",
                ));
            }
            if owner_id != installation.as_bytes() {
                // Left by an earlier installation: that host is gone, so is its key.
                write_identity(directory, &path, installation, true)?;
                return load_or_create_identity(directory, installation);
            }
            let mut seed = zeroize::Zeroizing::new([0_u8; infraternal_sig::SECRET_KEY_BYTES]);
            seed.copy_from_slice(seed_bytes);
            Ok(SecretKey::from_seed_bytes(seed))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            // Read back what is on disk: if a concurrent first start won, its key is the one.
            write_identity(directory, &path, installation, false)?;
            load_or_create_identity(directory, installation)
        }
        Err(error) => Err(error),
    }
}

/// Write a fresh key for `installation` to `path`, durably (temporary file, fsync, link or
/// rename, folder fsync).
///
/// With `replace`, the new file takes the place of an existing one atomically. Without it, an
/// existing file wins and the fresh key is dropped (two first starts racing). Returns whether
/// this call's key is the one on disk now.
fn write_identity(
    directory: &Path,
    path: &Path,
    installation: Uuid,
    replace: bool,
) -> io::Result<bool> {
    let key = SecretKey::generate().map_err(|_| io::Error::other("no random source"))?;
    write_identity_key(directory, path, installation, replace, &key)
}

/// Write the seed in the identity file format so restart loads the same key.
fn write_identity_key(
    directory: &Path,
    path: &Path,
    installation: Uuid,
    replace: bool,
    key: &SecretKey,
) -> io::Result<bool> {
    let mut bytes = zeroize::Zeroizing::new([0_u8; IDENTITY_FILE_BYTES]);
    bytes[..IDENTITY_MARKER.len()].copy_from_slice(&IDENTITY_MARKER);
    bytes[IDENTITY_MARKER.len()..IDENTITY_MARKER.len() + 16]
        .copy_from_slice(installation.as_bytes());
    bytes[IDENTITY_MARKER.len() + 16..].copy_from_slice(key.seed_bytes());
    write_identity_file(directory, path, IDENTITY_FILE, bytes.as_slice(), replace)
}

/// Publish an owner-only identity file. The file is synced before it is named,
/// and the directory is synced before the caller relies on the new name.
pub(crate) fn write_identity_file(
    directory: &Path,
    path: &Path,
    name: &str,
    bytes: &[u8],
    replace: bool,
) -> io::Result<bool> {
    use std::{
        fs::{self, OpenOptions},
        io::Write as _,
        os::unix::fs::OpenOptionsExt as _,
    };
    let temporary = uuid_temporary(&directory.join(name));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(error) = written {
        let _ = fs::remove_file(&temporary);
        return Err(error);
    }
    let placed = if replace {
        fs::rename(&temporary, path).map(|()| true)
    } else {
        match fs::hard_link(&temporary, path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(error) => Err(error),
        }
    };
    let _ = fs::remove_file(&temporary);
    let placed = placed?;
    fs::File::open(directory)?.sync_all()?;
    Ok(placed)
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
                // Every call gets an answer, a refusal included: there is no other path to
                // fall back to, so the window shows the refusal instead (D422 as amended).
                let (ok, json) = self.call(action_id, input_json);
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

    /// Answer one action call: only `ssh.session.open` for this host, with the grant's session.
    ///
    /// The tunnel never starts a shell. An opening grant's shell was opened at
    /// `browser_peer.open`, before the lease was answered (plan r5 section 1); an attach
    /// grant's shell must already run. Either way the call only checks that the shell is still
    /// live, and answers `{"session_id", "account"}`.
    ///
    /// A refusal is an answer, never a dropped link: a session that is gone for good
    /// (`NotFound`: no socket, or it ended) answers `session_gone`, so the window shows
    /// "Session ended"; any other failure answers `unavailable`, which the window retries
    /// privately. Any other action, or another host, answers `unavailable`. No session row is
    /// touched here.
    fn call(&mut self, action: &str, input: &[u8]) -> (bool, Vec<u8>) {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Open {
            host_id: Uuid,
        }
        let refused = |reason: &str| {
            (
                false,
                format!(r#"{{"error":"{reason}","reason":"{reason}"}}"#).into_bytes(),
            )
        };
        if action != "ssh.session.open" {
            return refused("unavailable");
        }
        let Ok(open) = serde_json::from_slice::<Open>(input) else {
            return refused("unavailable");
        };
        if open.host_id.into_bytes() != self.grant.binding.target_host_id {
            return refused("unavailable");
        }
        // The shell may have ended between the lease and this call.
        match self.host.terminals.attach_for_browser(self.grant.session) {
            Ok(()) => self.opened = true,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return refused("session_gone");
            }
            Err(_) => return refused("unavailable"),
        }
        let mut reply = serde_json::json!({ "session_id": self.grant.session });
        if let Some(account) = &self.grant.account {
            reply["account"] = serde_json::Value::String(account.clone());
        }
        (true, serde_json::to_vec(&reply).unwrap_or_default())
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
        // The tunnel holds the only strong sender while this stream is current. The relay task
        // keeps a weak one, so it can tell whether the tunnel already ended the stream (the
        // browser's Close, a 1011, or a newer attach) before it reports a failure.
        let current = frames_tx.downgrade();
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
                // A relay that fails (its shim died mid-stream, or vanished before it greeted)
                // queues no Close of its own, and the link stays up for the next attach, so
                // without this the browser would wait on a dead stream until it next typed.
                // Tell it now, with the Close the daemon's stream table sends for the same
                // failure. A relay that ends cleanly has already sent its own final frames.
                // A stream the tunnel already ended gets nothing more: the browser closed it,
                // a 1011 ended it, or a newer attach replaced it, and dropping the relay's
                // input also ends the relay with an error.
                let still_current = current.upgrade().is_some();
                if still_current
                    && let Ok(close) = close_frame(TERMINAL_FAILED_CODE, TERMINAL_FAILED_REASON)
                {
                    // Best effort: a link that already ended has nobody left to tell.
                    let _ = channel.write(&close).await;
                }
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
