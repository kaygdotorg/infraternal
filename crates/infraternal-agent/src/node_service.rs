//! The node's service listener: clients and other nodes reach a service directly,
//! admitted by a coordinator permission, with no call to the coordinator
//! [D10 amended, D416], #580.
//!
//! The contract is contracts/node-service.md. This module owns everything that
//! is the same for every service: the listener on the mesh addresses, TLS with
//! the node's certificate, the permission and proof checks, the login refusal
//! check and the connection bounds. It then hands the admitted connection to
//! the [`Handler`] that serves the permission's grant. Terminals are
//! [`crate::node_terminals`]; logs and files add their own handler.
//!
//! # How to add a service
//!
//! 1. Add a [`Grant`] kind to
//!    [`infraternal_plugin_remote::node_permission`] and to the contract.
//! 2. Implement [`Handler`]: say which grants it [`Handler::serves`], check
//!    what only the service knows, send the reply with
//!    [`Admitted::accept`], then speak the service's frames over
//!    [`Admitted::connection`], reading through [`Admitted::receive`] (it may
//!    already hold frames the client sent with the admission).
//! 3. Register it with [`NodeService::new`].
//!
//! # Security invariants (strict review)
//!
//! - Nothing a client sends reaches a handler before the signature, node,
//!   times, proof and person refusal checks all passed.
//! - A peer that has not proven a permission can use a fixed number of
//!   connections, bytes and seconds ([`PENDING_TOTAL`], [`ADMISSION_BYTES`],
//!   [`ADMISSION_TIME`]).
//! - The listener binds mesh addresses only, on the mesh interface, and takes
//!   only sources a mesh peer owns. These are second lines of defence: the
//!   permission and TLS are what authenticate.
//! - Admission ends nothing later: an admitted connection outlives the
//!   coordinator, its permission's expiry and a rebound listener (D416).

use crate::{channel::Channel, transport::Receive};
use infraternal_plugin_api::{mesh_view::MeshView, pending::PendingBound};
use infraternal_plugin_remote::{
    node_permission::{self, Grant, MAX_PERMISSION, Permission, Subject},
    node_transport::{self, ADMISSION_TIME, ADMIT_ACTION, ADMIT_CALL, Admit, Native},
    remote_tls::{Identity, ServerConfig},
};
use infraternal_protocol::{Frame, decode_frame, encode_frame_into};
use openssl::{hash::MessageDigest, x509::X509};
use std::{
    collections::HashMap,
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    path::PathBuf,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex, PoisonError,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    net::{TcpListener, TcpSocket},
    sync::watch,
    task::JoinHandle,
};
use uuid::Uuid;

/// Unauthenticated connections from one source address.
pub const PENDING_PER_SOURCE: usize = 8;
/// Unauthenticated connections from all sources.
pub const PENDING_TOTAL: usize = 64;
/// The most a peer may send before it is admitted.
pub const ADMISSION_BYTES: usize = 16 * 1024;
/// The room the admission leaves for the client's request after the largest
/// valid permission and proof, in bytes.
pub const REQUEST_ROOM: usize = 2048;
/// What the first frame needs besides the hex of the permission, the proof and
/// the request: the frame header, the field names and punctuation, and a
/// service frame sent in the same flight.
const ENVELOPE_ROOM: usize = 512;
// The largest valid permission (hex, so twice its bytes), its 64-byte proof (hex)
// and the request room must all fit before the peer is admitted.
const _: () =
    assert!(2 * MAX_PERMISSION + 2 * 64 + REQUEST_ROOM + ENVELOPE_ROOM <= ADMISSION_BYTES);
/// Admitted connections of one subject, which bounds handler memory (D214).
pub const SUBJECT_CONNECTIONS: usize = infraternal_plugin_api::channel::MAX_TERMINAL_STREAMS;
/// The longest wait between attempts to bind an address that refused.
const BIND_RETRY: Duration = Duration::from_secs(30);

/// A handler's future for one connection. It owns the connection; returning
/// closes it.
pub type Served = Pin<Box<dyn Future<Output = io::Result<()>> + Send>>;

/// One service behind the listener.
pub trait Handler: Send + Sync + 'static {
    /// Whether this handler serves `grant`.
    fn serves(&self, grant: &Grant) -> bool;

    /// Serve one admitted connection until the service ends it. An error closes
    /// the connection; the client learns nothing more.
    fn serve(self: Arc<Self>, admitted: Admitted) -> Served;
}

/// A connection whose permission and proof the node has checked.
pub struct Admitted {
    /// The verified permission: who, what, and the client's key.
    pub permission: Permission,
    /// What the client asked the service for.
    pub request: serde_json::Value,
    /// The connection to speak the service's frames on.
    pub connection: Connection,
    /// The frame reader, which may already hold frames sent with the admission.
    pub receive: Receive,
    /// Whether this admission resumed a permission that had expired: the service
    /// must then find the shell alive and must never create one.
    pub resumed: bool,
    /// Where an accepted admission is remembered, so it can be resumed later.
    resumable: Arc<crate::node_sign_ins::Resumable>,
    /// Closes the connection when a cut covers its generation; registered in the
    /// same step as the denial check, and taken by the dispatcher.
    pub(crate) signed_out: Option<crate::node_sign_ins::Watch>,
    /// Mesh source of this admitted connection.
    #[cfg(feature = "logs")]
    pub(crate) peer: (u64, IpAddr),
    /// Applied Mesh ownership updates for the logs service.
    #[cfg(feature = "logs")]
    pub(crate) mesh: watch::Receiver<Option<MeshView>>,
}

impl Admitted {
    /// Answer the admission with the service's `reply`. Call it once, before any
    /// service frame, and only after the service's own checks passed: this is
    /// the moment the node remembers the permission as resumable (so a
    /// permission a service refused is never resumed).
    ///
    /// # Errors
    /// Reports an unencodable reply or a closed connection.
    pub async fn accept(&self, reply: &serde_json::Value) -> io::Result<()> {
        let json = serde_json::to_vec(reply)?;
        let mut bytes = Vec::new();
        encode_frame_into(
            &Frame::Result {
                call_id: ADMIT_CALL,
                ok: true,
                json: &json,
            },
            &mut bytes,
        )
        .map_err(io::Error::other)?;
        self.connection.write(&bytes).await?;
        if !self.resumed {
            self.resumable.admitted(&self.permission);
        }
        Ok(())
    }
}

/// Sees every frame a handler writes, before it is sent.
type Tap = Box<dyn Fn(&Frame<'_>) + Send + Sync>;

/// A node connection as a native leg-B channel: raw frames, one service.
pub struct Connection {
    tls: Native,
    /// Bytes the peer may still send before admission; `usize::MAX` after.
    budget: AtomicUsize,
    tap: Option<Tap>,
}

impl Connection {
    /// Cap new reads for a service request before allocating its full payload.
    /// The service also checks the length of any frame already in Receive.
    #[cfg(feature = "logs")]
    pub(crate) fn limit_next_read(&self, bytes: usize) {
        self.budget.store(bytes, Ordering::Relaxed);
    }

    /// Report `writer` as this channel's native stream id (a terminal's shim
    /// writer identity).
    pub fn bind(&mut self, writer: u32) {
        self.tls.bind(writer);
    }

    /// Let `tap` see each frame written from now on.
    pub fn tap(&mut self, tap: impl Fn(&Frame<'_>) + Send + Sync + 'static) {
        self.tap = Some(Box::new(tap));
    }
}

impl Channel for Connection {
    fn native_stream_id(&self) -> Option<u32> {
        self.tls.native_stream_id()
    }
    fn frame_timeout(&self) -> Option<Duration> {
        self.tls.frame_timeout()
    }
    fn retire(&self) {
        self.tls.retire();
    }
    async fn read(&self, bytes: &mut [u8]) -> io::Result<usize> {
        let budget = self.budget.load(Ordering::Relaxed);
        if budget == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "admission exceeds its byte bound",
            ));
        }
        let take = bytes.len().min(budget);
        let read = self.tls.read(&mut bytes[..take]).await?;
        if budget != usize::MAX {
            self.budget.store(budget - read, Ordering::Relaxed);
        }
        Ok(read)
    }
    async fn write(&self, bytes: &[u8]) -> io::Result<()> {
        if let Some(tap) = &self.tap {
            let mut rest = bytes;
            while let Ok(decoded) = decode_frame(rest) {
                tap(&decoded.frame);
                rest = &rest[decoded.wire_len..];
            }
        }
        self.tls.write(bytes).await
    }
}

/// The newest applied mesh configuration of this process, for the listener.
static MESH_VIEW: LazyLock<watch::Sender<Option<MeshView>>> =
    LazyLock::new(|| watch::Sender::new(None));

/// Record an applied mesh configuration, or the end of one.
// Only a build with the mesh has configurations to publish.
#[cfg_attr(not(feature = "mesh"), allow(dead_code))]
pub(crate) fn publish_mesh_view(view: Option<MeshView>) {
    MESH_VIEW.send_replace(view);
}

/// Follow this process's applied mesh configuration.
#[must_use]
pub(crate) fn mesh_views() -> watch::Receiver<Option<MeshView>> {
    MESH_VIEW.subscribe()
}

/// The listener a remote infraternal agent runs while it lives.
pub(crate) struct Running {
    /// The component registry its terminal admission uses.
    pub(crate) plugins: crate::plugin_control::Registry,
    _task: Owned,
}

/// Start the listener with the terminal service for the node `node`, passing
/// new shells through `plugins`. The returned handle stops it when dropped.
pub(crate) fn start(
    node: Node,
    executable: PathBuf,
    plugins: crate::plugin_control::Registry,
) -> Running {
    // The listener is off until its TLS and the permit signature meet D434
    // (post-quantum by default); see `infraternal_plugin_api::direct_lane_enabled`.
    if !infraternal_plugin_api::direct_lane_enabled() {
        return Running {
            plugins,
            _task: Owned(tokio::spawn(std::future::ready(()))),
        };
    }
    // The stored denials are loaded before the first admission. A list that cannot
    // be read fails closed: the node listens for nobody rather than forget a denial.
    if let Err(error) = crate::node_sign_ins::attach(&node.state) {
        infraternal_plugin_api::log_line!(
            "Direct connections are off: the stored sign-out list cannot be read ({:?})",
            error.kind()
        );
        return Running {
            plugins,
            _task: Owned(tokio::spawn(std::future::ready(()))),
        };
    }
    let terminals = crate::node_terminals::Terminals::new(node.state.clone(), executable)
        .with_plugins(plugins.clone());
    let handlers: Vec<Arc<dyn Handler>> = vec![
        Arc::new(terminals),
        #[cfg(feature = "logs")]
        crate::node_logs::Logs::shared(node.state.join("logs-summary.sqlite")),
    ];
    let service = NodeService::new(node, handlers);
    Running {
        plugins,
        _task: Owned(tokio::spawn(service.serve(mesh_views()))),
    }
}

/// What the listener needs to know about its node.
pub struct Node {
    /// This node's host id; a permission must name it.
    pub host: Uuid,
    /// The pinned machine CA certificates.
    pub roots: Vec<X509>,
    /// The current host certificate and key, read for each connection so a
    /// renewal needs no restart.
    pub identity: Box<dyn Fn() -> io::Result<Identity> + Send + Sync>,
    /// The infraternal agent's runtime state directory.
    pub state: PathBuf,
}

/// The listener and its handlers; one per infraternal agent process.
pub struct NodeService {
    node: Node,
    handlers: Vec<Arc<dyn Handler>>,
    pending: PendingBound,
    /// Admitted connections of each subject.
    subjects: Arc<Mutex<HashMap<Subject, usize>>>,
    /// The TLS settings built for the certificate with this digest.
    tls: Mutex<Option<([u8; 32], ServerConfig)>>,
    /// Refusals so far, to sample the log.
    refusals: AtomicU64,
    /// The permissions admitted, which a client may resume after they expire.
    resumable: Arc<crate::node_sign_ins::Resumable>,
    /// A further cap on how long an admitted connection may run, in seconds:
    /// unlimited in production, so only the signed bound applies; tests shorten it.
    stream_cap_s: AtomicU64,
}

/// One admitted connection counted against its subject until dropped.
struct SubjectSlot {
    subjects: Arc<Mutex<HashMap<Subject, usize>>>,
    subject: Subject,
}

impl Drop for SubjectSlot {
    fn drop(&mut self) {
        let mut subjects = self.subjects.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(count) = subjects.get_mut(&self.subject) {
            *count -= 1;
            if *count == 0 {
                subjects.remove(&self.subject);
            }
        }
    }
}

/// A task that ends when its owner drops it.
struct Owned(JoinHandle<()>);

impl Drop for Owned {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Unix seconds now; zero on a clock before 1970, which every permission's
/// issue time then lies after.
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

/// Decode `text` of at most `bound` bytes of hexadecimal.
pub(crate) fn unhex(text: &str, bound: usize) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || text.len() / 2 > bound {
        return None;
    }
    let mut bytes = vec![0; text.len() / 2];
    base16ct::mixed::decode(text.as_bytes(), &mut bytes).ok()?;
    Some(bytes)
}

impl NodeService {
    /// Shorten the local bound of admitted connections (tests only).
    #[cfg(test)]
    pub(crate) fn set_stream_cap(&self, seconds: u64) {
        self.stream_cap_s.store(seconds, Ordering::Relaxed);
    }

    /// A service for `node` with `handlers`. Nothing listens until
    /// [`NodeService::serve`] or [`NodeService::accept_on`] runs.
    #[must_use]
    pub fn new(node: Node, handlers: Vec<Arc<dyn Handler>>) -> Arc<Self> {
        crate::node_sign_ins::trust_renewals(node.host, &node.roots);
        Arc::new(Self {
            node,
            handlers,
            pending: PendingBound::new(PENDING_PER_SOURCE, PENDING_TOTAL),
            subjects: Arc::default(),
            tls: Mutex::new(None),
            refusals: AtomicU64::new(0),
            resumable: Arc::default(),
            stream_cap_s: AtomicU64::new(u64::MAX),
        })
    }

    /// Listen on this node's mesh addresses for as long as the mesh view feed
    /// lives, following the addresses as they change. Cancelling stops the
    /// listeners; admitted connections continue.
    pub async fn serve(self: Arc<Self>, mut mesh: watch::Receiver<Option<MeshView>>) {
        let mut listeners: HashMap<(IpAddr, String), Owned> = HashMap::new();
        let mut retry = Duration::from_millis(100);
        loop {
            let wanted: Vec<(IpAddr, String)> =
                mesh.borrow_and_update().as_ref().map_or_default(|view| {
                    view.addresses
                        .iter()
                        .map(|address| (*address, view.interface.clone()))
                        .collect()
                });
            listeners.retain(|key, task| wanted.contains(key) && !task.0.is_finished());
            let mut refused = false;
            for (address, interface) in wanted {
                let key = (address, interface);
                if listeners.contains_key(&key) {
                    continue;
                }
                let socket = SocketAddr::new(key.0, node_transport::PORT);
                match listen(socket, &key.1) {
                    Ok(listener) => {
                        let task =
                            tokio::spawn(Arc::clone(&self).accept_on(listener, mesh.clone()));
                        listeners.insert(key, Owned(task));
                    }
                    Err(error) => {
                        // An address can be listed a moment before the
                        // interface carries it; say so once, then retry.
                        if retry == Duration::from_millis(100) {
                            infraternal_plugin_api::log_line!(
                                "Direct connections are not listening yet ({:?}); retrying",
                                error.kind()
                            );
                        }
                        refused = true;
                    }
                }
            }
            if refused {
                tokio::select! {
                    changed = mesh.changed() => if changed.is_err() { break },
                    () = tokio::time::sleep(retry) => {}
                }
                retry = (retry * 2).min(BIND_RETRY);
            } else {
                // A healthy listener arms no timer (D81).
                retry = Duration::from_millis(100);
                if mesh.changed().await.is_err() {
                    break;
                }
            }
        }
    }

    /// Accept connections on one bound listener, taking only sources a mesh peer
    /// in the current view owns.
    pub async fn accept_on(
        self: Arc<Self>,
        listener: TcpListener,
        mesh: watch::Receiver<Option<MeshView>>,
    ) {
        // Connections are detached, not owned by this accept loop: a rebound
        // listener must not end them (D416).
        let mut backoff = Duration::from_millis(10);
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                // Out of descriptors: wait instead of spinning.
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(1));
                continue;
            };
            backoff = Duration::from_millis(10);
            let source = peer.ip().to_canonical();
            let peer_id = mesh.borrow().as_ref().and_then(|view| {
                view.peers
                    .iter()
                    .find_map(|(&id, peer)| peer.addresses.contains(&source).then_some(id))
            });
            // Over a bound or from no peer: close before any protocol work.
            let Some(peer_id) = peer_id else { continue };
            let Some(slot) = self.pending.admit(source) else {
                continue;
            };
            #[cfg(not(feature = "logs"))]
            let _ = peer_id;
            let service = Arc::clone(&self);
            #[cfg(feature = "logs")]
            let applied_mesh = mesh.clone();
            tokio::spawn(async move {
                let admitted = tokio::time::timeout(
                    ADMISSION_TIME,
                    service.admission(
                        stream,
                        #[cfg(feature = "logs")]
                        (peer_id, source),
                        #[cfg(feature = "logs")]
                        applied_mesh,
                    ),
                )
                .await;
                drop(slot);
                let result = match admitted {
                    Ok(Ok(admitted)) => service.dispatch(admitted).await,
                    Ok(Err(reason)) => Err(reason),
                    Err(_) => Err("admission took too long"),
                };
                if let Err(reason) = result {
                    service.note_refusal(reason);
                }
            });
        }
    }

    /// Log a refusal with its fixed reason, sampled so a peer cannot flood the log.
    fn note_refusal(&self, reason: &'static str) {
        let count = self
            .refusals
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1);
        if count.is_power_of_two() {
            infraternal_plugin_api::log_line!(
                "Direct connection refused: {reason} ({count} refused so far)"
            );
        }
    }

    /// The TLS settings for the node's current certificate.
    fn acceptor(&self) -> Result<ServerConfig, &'static str> {
        const UNAVAILABLE: &str = "this node's certificate is unavailable";
        let identity = (self.node.identity)().map_err(|_| UNAVAILABLE)?;
        let digest: [u8; 32] = identity
            .certificate
            .digest(MessageDigest::sha256())
            .ok()
            .and_then(|digest| digest.as_ref().try_into().ok())
            .ok_or(UNAVAILABLE)?;
        let mut cached = self.tls.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((current, acceptor)) = cached.as_ref()
            && *current == digest
        {
            return Ok(acceptor.clone());
        }
        let acceptor = node_transport::acceptor(&identity).map_err(|_| UNAVAILABLE)?;
        *cached = Some((digest, acceptor.clone()));
        Ok(acceptor)
    }

    /// Run the handshake and every check of contracts/node-service.md §2.
    async fn admission(
        &self,
        stream: tokio::net::TcpStream,
        #[cfg(feature = "logs")] peer: (u64, IpAddr),
        #[cfg(feature = "logs")] mesh: watch::Receiver<Option<MeshView>>,
    ) -> Result<Admitted, &'static str> {
        let acceptor = self.acceptor()?;
        let (tls, exporter) = node_transport::accept(stream, &acceptor)
            .await
            .map_err(|_| "TLS handshake failed")?;
        let connection = Connection {
            tls,
            budget: AtomicUsize::new(ADMISSION_BYTES),
            tap: None,
        };
        let mut receive = Receive::default();
        let admit: Admit = {
            let first = receive
                .next(&connection)
                .await
                .map_err(|_| "no admission frame")?;
            match first.frame {
                Frame::Call {
                    call_id: ADMIT_CALL,
                    action_id: ADMIT_ACTION,
                    input_json,
                } => serde_json::from_slice(input_json).map_err(|_| "malformed admission")?,
                _ => return Err("the first frame was not an admission"),
            }
        };
        let bytes = unhex(&admit.permission, MAX_PERMISSION).ok_or("malformed admission")?;
        let proof = unhex(&admit.proof, 64).ok_or("malformed admission")?;
        // A permission that expired since the node admitted it may be resumed
        // (provisional), never used for a first admission.
        let (permission, resumed) =
            match node_permission::verify(&bytes, &self.node.roots, self.node.host, now()) {
                Ok(permission) => (permission, false),
                Err(
                    refused @ (node_permission::Refused::Time | node_permission::Refused::GrantKey),
                ) => {
                    let permission =
                        node_permission::verify_at_issue(&bytes, &self.node.roots, self.node.host)
                            .map_err(|_| refused.reason())?;
                    if !self.resumable.may_resume(&permission) {
                        return Err(refused.reason());
                    }
                    (permission, true)
                }
                Err(refused) => return Err(refused.reason()),
            };
        node_permission::verify_proof(&permission.client_key, &exporter, &bytes, &proof)
            .map_err(node_permission::Refused::reason)?;
        if let Subject::Person(person) = permission.subject {
            crate::logins::refused(&self.node.state, person)
                .map_err(|_| "this person's access to the node is revoked")?;
        }
        // The last check, and in one step with registering the watch: an end the
        // coordinator commits from here on finds this connection and closes it, and
        // one committed before is refused here, so none falls between.
        // The connection's end is measured once, here, on the boot clock, from the
        // signed bound and the end of the certificate the same bytes chained to.
        let certificate_end =
            node_permission::grant_key_end(&bytes).map_err(node_permission::Refused::reason)?;
        let mut ends_at = crate::node_sign_ins::ends_at(
            now(),
            crate::node_sign_ins::boot_now(),
            permission.stream_until,
            certificate_end,
        );
        // A test may shorten it further; nothing can lengthen it.
        ends_at = ends_at.min(
            crate::node_sign_ins::boot_now()
                .saturating_add(self.stream_cap_s.load(Ordering::Relaxed)),
        );
        let signed_out = match permission.sign_in {
            Some(sign_in) => Some(
                crate::node_sign_ins::admit(
                    sign_in,
                    Some(
                        permission
                            .grant
                            .terminal_session()
                            .ok_or("this grant has no terminal sign-in")?,
                    ),
                    permission.generation,
                    crate::node_sign_ins::Stream {
                        person: match permission.subject {
                            Subject::Person(person) => Some(person),
                            Subject::Node(_) => None,
                        },
                        account: match &permission.grant {
                            Grant::TerminalOpen { account, .. } => account.clone(),
                            _ => None,
                        },
                        ends_at,
                    },
                )
                .ok_or("the sign-in this permission was issued under has ended")?,
            ),
            None => None,
        };
        connection.budget.store(usize::MAX, Ordering::Relaxed);
        Ok(Admitted {
            permission,
            request: admit.request,
            connection,
            receive,
            resumed,
            resumable: Arc::clone(&self.resumable),
            signed_out,
            #[cfg(feature = "logs")]
            peer,
            #[cfg(feature = "logs")]
            mesh,
        })
    }

    /// Hand an admitted connection to its handler, within the subject's bound.
    async fn dispatch(&self, admitted: Admitted) -> Result<(), &'static str> {
        let handler = self
            .handlers
            .iter()
            .find(|handler| handler.serves(&admitted.permission.grant))
            .cloned()
            .ok_or("this node runs no service for the grant")?;
        let subject = admitted.permission.subject;
        let _slot = {
            let mut subjects = self.subjects.lock().unwrap_or_else(PoisonError::into_inner);
            let count = subjects.entry(subject).or_default();
            if *count >= SUBJECT_CONNECTIONS {
                return Err("too many connections for one subject");
            }
            *count += 1;
            SubjectSlot {
                subjects: Arc::clone(&self.subjects),
                subject,
            }
        };
        // A cut for this connection's generation closes it (the shell goes on
        // running), and so does its bound (D432): with no word from the
        // coordinator, a connection ends when its pass does. The handler gets the
        // watcher too so it can tell the client why; this is the backstop for a
        // handler that does not, after a short grace to finish its goodbye.
        let mut signed_out = admitted.signed_out.clone();
        let serve = handler.serve(admitted);
        tokio::pin!(serve);
        match signed_out.as_mut() {
            Some(signed_out) => {
                // Biased: the cut is looked at before the service on every poll. The
                // grace that follows only lets a handler finish writing its goodbye;
                // the handler itself stops serving the moment it sees the same cut,
                // so no authority-bearing work runs in it.
                tokio::select! { biased;
                    _ = signed_out.ended() => {
                        let _ = tokio::time::timeout(Duration::from_secs(2), &mut serve).await;
                    }
                    _ = &mut serve => {}
                }
            }
            None => {
                let _ = serve.await;
            }
        }
        Ok(())
    }
}

/// Bind one mesh address on the mesh interface, so a packet for that address
/// that arrives on another interface never reaches the listener.
fn listen(address: SocketAddr, interface: &str) -> io::Result<TcpListener> {
    // A wildcard address would answer on every interface, so the mesh-only
    // promise would rest on the device binding alone.
    if address.ip().is_unspecified() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind_device(Some(interface.as_bytes()))?;
    socket.bind(address)?;
    socket.listen(128)
}

/// Tests of the listener are in `node_service_tests.rs`.
#[cfg(test)]
#[path = "node_service_tests.rs"]
mod tests;
