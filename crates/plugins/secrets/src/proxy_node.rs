//! Runs the credential proxy only on the applied mesh interface of an assigned node (D415).
//!
//! The coordinator provides approved scopes over the authenticated link. The
//! mesh configuration supplies peer addresses. The HTTP adapter trusts neither
//! a caller-supplied node ID nor any proxy or forwarding header.

use crate::{
    VaultId, VaultKey,
    proxy_approval::DeviceVerifier,
    proxy_policy::{
        Assignment, Credential, Destination, Grant, GrantScope, MeshPeer, REQUEST_METHODS,
        RenewalKey,
    },
    proxy_service::{AuditRow, CredentialProxy, Use},
    proxy_tls,
    proxy_vault::{HostMode, KeyPolicy, ProxyVault, VaultFailure},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode, body::Incoming, header};
use hyper_util::rt::TokioIo;
use infraternal_plugin_api::mesh_view::MeshView;
use nix::{
    fcntl::{Flock, FlockArg},
    unistd::Uid,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicI64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Private HTTP port on the mesh interface of an assigned proxy node.
pub const PORT: u16 = 7445;
/// Maximum number of open HTTP connections, including requests still reading.
const CONNECTION_LIMIT: usize = 32;

// The audit writer's recovery looks back over at most one growth step of unsynced rows.
// Every open connection can leave `AUDIT_ROWS_PER_USE` rows of at most `MAX_AUDIT_ROW_BYTES`.
// Raising `CONNECTION_LIMIT` past this bound breaks the build instead of recovery.
const _: () = assert!(
    CONNECTION_LIMIT
        * crate::proxy_service::AUDIT_ROWS_PER_USE
        * crate::proxy_service::MAX_AUDIT_ROW_BYTES
        <= crate::proxy_service::AUDIT_UNSYNCED_LIMIT
);
/// Total time for one inbound connection, including request and upstream delivery.
const CONNECTION_TTL: Duration = Duration::from_secs(25);
/// A account can submit a small request body to an approved HTTPS service.
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Local root-only state directory within the installed node state directory.
const DIRECTORY: &str = "credential-proxy";
/// Persisted role marker. The listener also needs a fresh coordinator snapshot.
const ROLE_MARKER: &str = "assigned";
/// Durable replay boundary for coordinator snapshots.
const SNAPSHOT_MARKER: &str = "grant-set.json";
/// A standing grant has no expiry. Refuse updates before a tombstone can be lost.
const MAX_KNOWN_GRANTS: usize = 16_384;
/// Bound disk input before decoding the root-owned replay state.
const MAX_SNAPSHOT_BYTES: u64 = 2 * 1024 * 1024;
/// Private file holding a random ID and the KDBX key.
const VAULT_IDENTITY: &str = "vault.identity";
/// Stable TLS private key published before any approved account can connect.
const TLS_IDENTITY: &str = "tls.identity";
/// Use metadata kept on the proxy node.
const AUDIT: &str = "audit.jsonl";

/// Private node state shared by the CLI and listener.
struct State {
    /// Files under the root-owned node state directory.
    directory: PathBuf,
}

/// Metadata needed to reject revisions and withdrawals across restarts.
#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GrantSet {
    /// Enrollment identity, so a new enrollment cannot revive old state.
    node: u64,
    /// Greatest applied coordinator revision.
    generation: i64,
    /// Full immutable scope fingerprints for the most recent complete snapshot.
    grants: BTreeMap<Uuid, [u8; 32]>,
    /// IDs removed from a complete snapshot. A standing approval can be replayed indefinitely.
    withdrawn: BTreeSet<Uuid>,
    /// Last acknowledged role state.
    assigned: bool,
}

impl GrantSet {
    /// Accept only monotonic snapshots. Return whether to retire the key before
    /// clearing its replay history.
    fn apply(&mut self, assignment: &Assignment, pin: Option<&str>) -> io::Result<bool> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidData);
        if assignment.generation <= 0
            || assignment.generation < self.generation
            || self.node != 0 && self.node != assignment.node
            || !assignment.assigned && !assignment.grants.is_empty()
            || assignment.generation == self.generation && assignment.assigned && !self.assigned
        {
            return Err(invalid());
        }
        let mut next = BTreeMap::new();
        for scope in &assignment.grants {
            if scope.proxy_node != assignment.node
                || scope
                    .host_decision
                    .is_some_and(|stamp| stamp.generation > assignment.generation)
            {
                return Err(invalid());
            }
            // A scope signed for a retired key cannot occupy the new ledger.
            if pin.is_some_and(|pin| scope.proxy_identity.as_deref() != Some(pin)) {
                continue;
            }
            let id = Uuid::from_bytes(scope.id);
            let encoded = serde_json::to_vec(scope).map_err(io::Error::other)?;
            let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &encoded);
            let fingerprint = hash.as_ref().try_into().map_err(|_| invalid())?;
            if self.withdrawn.contains(&id)
                || match self.grants.get(&id) {
                    Some(current) => *current != fingerprint,
                    None => self.generation == assignment.generation,
                }
                || next.insert(id, fingerprint).is_some()
            {
                return Err(invalid());
            }
        }
        let removed = self.grants.keys().filter(|id| !next.contains_key(id));
        if self.withdrawn.len() + removed.clone().count() + next.len() > MAX_KNOWN_GRANTS {
            return Err(invalid());
        }
        let rotate =
            !assignment.assigned && self.generation > 0 && assignment.generation > self.generation;
        self.withdrawn.extend(removed.copied());
        self.node = assignment.node;
        self.generation = assignment.generation;
        self.assigned = assignment.assigned;
        self.grants = next;
        Ok(rotate)
    }
}

impl State {
    /// Commit the replay boundary. A versioned role removal retires the TLS key
    /// before dropping its tombstones, so old standing proofs stay unusable.
    fn record_snapshot(&self, assignment: &Assignment, pin: Option<&str>) -> io::Result<()> {
        let _guard = self.guard()?;
        let mut last = match private_options()
            .read(true)
            .open(self.directory.join(SNAPSHOT_MARKER))
        {
            Ok(file) => {
                checked_file(&file)?;
                if file.metadata()?.len() > MAX_SNAPSHOT_BYTES {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                serde_json::from_reader(file.take(MAX_SNAPSHOT_BYTES)).map_err(io::Error::other)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => GrantSet::default(),
            Err(error) => return Err(error),
        };
        if last.apply(assignment, pin)? {
            self.rotate_tls()?;
            last.withdrawn.clear();
        }
        let encoded = serde_json::to_vec(&last).map_err(io::Error::other)?;
        if u64::try_from(encoded.len()).map_or(true, |size| size > MAX_SNAPSHOT_BYTES) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.publish_private(SNAPSHOT_MARKER, &encoded)
    }

    /// Open only a root-owned role directory under trusted installer state.
    fn open(node: &Path) -> io::Result<Self> {
        if !Uid::effective().is_root() || !node.is_absolute() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let node = fs::canonicalize(node)?;
        for parent in node.ancestors() {
            let metadata = fs::symlink_metadata(parent)?;
            if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
        }
        let directory = node.join(DIRECTORY);
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => File::open(node)?.sync_all()?,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(&directory)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o077 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self { directory })
    }

    /// Apply the coordinator's role under the same lock as local vault changes.
    fn set_assigned(&self, node: u64, assigned: bool) -> io::Result<()> {
        let _guard = self.guard()?;
        let marker = self.directory.join(ROLE_MARKER);
        if assigned {
            return self.publish_private(ROLE_MARKER, &node.to_be_bytes());
        } else if let Err(error) = fs::remove_file(marker)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
        File::open(&self.directory)?.sync_all()
    }

    /// Publish complete state under the state lock, recovering an interrupted staging file.
    fn publish_private(&self, name: &str, bytes: &[u8]) -> io::Result<()> {
        let staged = self.directory.join(format!(".{name}.staged"));
        if let Err(error) = fs::remove_file(&staged)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
        let mut file = crate::store::create_private_file(&staged)?;
        let result = file.write_all(bytes).and_then(|()| file.sync_all());
        drop(file);
        if let Err(error) = result.and_then(|()| fs::rename(&staged, self.directory.join(name))) {
            let _ = fs::remove_file(&staged);
            return Err(error);
        }
        File::open(&self.directory)?.sync_all()
    }

    /// Serialize vault bootstrap and CLI edits across processes.
    fn guard(&self) -> io::Result<Flock<File>> {
        let lock = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.directory.join("vault.lock"))?;
        checked_file(&lock)?;
        Flock::lock(lock, FlockArg::LockExclusive).map_err(|(_, error)| error.into())
    }

    /// Check current local role before a CLI command can touch the vault.
    fn require_assignment(&self) -> io::Result<u64> {
        let mut marker = private_options()
            .read(true)
            .open(self.directory.join(ROLE_MARKER))?;
        checked_file(&marker)?;
        let mut node = [0; 8];
        marker.read_exact(&mut node)?;
        let node = u64::from_be_bytes(node);
        if node == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(node)
    }

    /// Load or initialize the TLS private key under the proxy state lock.
    fn tls(&self) -> io::Result<(tokio_rustls::TlsAcceptor, String)> {
        let path = self.directory.join(TLS_IDENTITY);
        let mut bytes = Zeroizing::new(Vec::with_capacity(513));
        let tls_error = |_| io::Error::from(io::ErrorKind::InvalidData);
        let key = match private_options().read(true).open(&path) {
            Ok(file) => {
                checked_file(&file)?;
                file.take(513).read_to_end(&mut bytes)?;
                if bytes.len() > 512 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                openssl::pkey::PKey::private_key_from_der(&bytes).map_err(tls_error)?
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => self.rotate_tls()?,
            Err(error) => return Err(error),
        };
        proxy_tls::acceptor(&key)
    }

    /// Publish a fresh key while exclusively holding the role state lock.
    fn rotate_tls(&self) -> io::Result<openssl::pkey::PKey<openssl::pkey::Private>> {
        let key = proxy_tls::new_key().map_err(io::Error::other)?;
        let der = Zeroizing::new(key.private_key_to_der().map_err(io::Error::other)?);
        self.publish_private(TLS_IDENTITY, &der)?;
        Ok(key)
    }

    /// Load or initialize the one private vault. The caller holds the state lock.
    fn vault(&self) -> io::Result<ProxyVault> {
        let path = self.directory.join(VAULT_IDENTITY);
        let mut data = Zeroizing::new([0u8; 70]);
        match private_options().read(true).open(&path) {
            Ok(mut file) => {
                checked_file(&file)?;
                if file.metadata()?.len() != 70 {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                file.read_exact(data.as_mut())?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                let id = VaultId::generate().map_err(io::Error::other)?;
                let key = VaultKey::generate().map_err(io::Error::other)?;
                data[..38].copy_from_slice(id.as_str().as_bytes());
                data[38..].copy_from_slice(key.as_bytes());
                self.publish_private(VAULT_IDENTITY, data.as_ref())?;
            }
            Err(error) => return Err(error),
        }
        let id = std::str::from_utf8(&data[..38])
            .ok()
            .and_then(|id| VaultId::parse(id).ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut key = Zeroizing::new([0; 32]);
        key.copy_from_slice(&data[38..]);
        ProxyVault::new(
            self.directory.join("vaults"),
            id,
            VaultKey::from_bytes(*key),
        )
        .map_err(vault_error)
    }
}

/// Add a key through the local root operator surface on an assigned node.
///
/// # Errors
/// Refuses an unassigned node, unsafe state, malformed policy or unusable vault.
pub fn add_local_key(node: &Path, name: &str, policy: &KeyPolicy, secret: &str) -> io::Result<()> {
    let state = State::open(node)?;
    let _guard = state.guard()?;
    let node_id = state.require_assignment()?;
    let vault = state.vault()?;
    let now = crate::proxy_service::now().map_err(|_| io::ErrorKind::Other)?;
    let add = || vault.add(name, policy, secret, now).map_err(vault_error);
    if policy.host_policy.mode == HostMode::Listed {
        add()
    } else if crate::auth::is_safe_identifier(name) {
        crate::proxy_service::audit_mode_change(
            state.directory.join(AUDIT),
            node_id,
            name,
            policy.host_policy.mode,
            add,
        )
    } else {
        Err(io::ErrorKind::InvalidInput.into())
    }
}

/// Set and audit the global host policy for a key already on this node.
///
/// # Errors
/// Refuses unsafe state, a missing key or an unconfirmed log or vault write.
pub fn set_local_mode(node: &Path, name: &str, mode: HostMode) -> io::Result<()> {
    if !crate::auth::is_safe_identifier(name) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let state = State::open(node)?;
    let _guard = state.guard()?;
    let node_id = state.require_assignment()?;
    let vault = state.vault()?;
    let now = crate::proxy_service::now().map_err(|_| io::ErrorKind::Other)?;
    crate::proxy_service::audit_mode_change(
        state.directory.join(AUDIT),
        node_id,
        name,
        mode,
        || vault.set_mode(name, mode, now).map_err(vault_error),
    )
}

/// Map vault errors to fixed local CLI messages without exposing values.
fn vault_error(error: VaultFailure) -> io::Error {
    match error {
        VaultFailure::Duplicate => io::ErrorKind::AlreadyExists,
        VaultFailure::Invalid => io::ErrorKind::InvalidInput,
        VaultFailure::HostApprovalRequired
        | VaultFailure::HostApprovalPending
        | VaultFailure::HostDenied => io::ErrorKind::PermissionDenied,
        VaultFailure::Unavailable | VaultFailure::Write => io::ErrorKind::Other,
    }
    .into()
}

/// Read recent uses from the assigned node's private audit log.
///
/// # Errors
/// Refuses an unassigned node or a log that cannot be read safely.
pub fn local_uses(node: &Path) -> io::Result<Vec<AuditRow>> {
    let state = State::open(node)?;
    let _guard = state.guard()?;
    state.require_assignment()?;
    crate::proxy_service::read_audit(&state.directory.join(AUDIT))
}

/// Open only ordinary private files without following links or blocking on a pipe.
fn private_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    options
}

/// Reject an unsafe role, identity, lock or endpoint review file.
fn checked_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || metadata.nlink() != 1
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Running listener owned by one authenticated proxy assignment.
pub struct NodeProxy {
    /// Stable local mesh address.
    address: SocketAddr,
    /// Fingerprint reported to the coordinator over its authenticated node channel.
    pin: String,
    /// Current state shared by both network entry points.
    active: Arc<RwLock<Active>>,
    /// Current local vault and checked HTTPS configuration.
    proxy: Arc<CredentialProxy>,
    /// The role owns the one listener, so removal can close it before acknowledging.
    listener: Arc<Mutex<Option<TcpListener>>>,
    /// Accept and client workers stop together when the assignment is removed.
    worker: tokio::task::JoinHandle<()>,
    /// Ends writes even for sockets that have not named a grant yet.
    closed: watch::Sender<bool>,
}

impl NodeProxy {
    /// Start or replace the role's mesh listener using the applied interface view.
    ///
    /// # Errors
    /// Refuses mismatched identities, unsafe disk state or an unavailable mesh listener.
    pub fn apply(
        current: &mut Option<Self>,
        node_state: &Path,
        mesh: Option<&MeshView>,
        assignment: Assignment,
        verifier: Option<&dyn DeviceVerifier>,
    ) -> io::Result<()> {
        if !assignment.assigned {
            *current = None;
            if assignment.generation > 0 || node_state.join(DIRECTORY).try_exists()? {
                let state = State::open(node_state)?;
                state.set_assigned(assignment.node, false)?;
                // A broken coordinator link is a local suspension. Only a
                // positive revision commits a withdrawal.
                if assignment.generation > 0 {
                    state.record_snapshot(&assignment, None)?;
                }
            }
            return Ok(());
        }
        let mesh = mesh
            .filter(|mesh| mesh.node == assignment.node)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let address = mesh
            .addresses
            .iter()
            .find(|address| address.is_ipv4())
            .map(|address| SocketAddr::new(*address, PORT))
            .ok_or(io::ErrorKind::AddrNotAvailable)?;
        let state = State::open(node_state)?;
        let reusable = current
            .as_ref()
            .filter(|proxy| proxy.address == address && !proxy.worker.is_finished());
        let mut new_listener = None;
        let pin = if let Some(existing) = reusable {
            &existing.pin
        } else {
            let guard = state.guard()?;
            let (tls, pin) = state.tls()?;
            drop(guard);
            &new_listener.insert((tls, pin)).1
        };
        let active = match state
            .record_snapshot(&assignment, Some(pin))
            .and_then(|()| {
                let mut active = Active::from_mesh(mesh, assignment.grants, verifier)?;
                active.keep_pinned(pin);
                Ok(active)
            }) {
            Ok(active) => active,
            Err(error) => {
                *current = None;
                return Err(error);
            }
        };
        let Some((tls, pin)) = new_listener else {
            let existing = current.as_mut().ok_or(io::ErrorKind::NotConnected)?;
            let applied = apply_host_policies(&existing.proxy, &active).and_then(|()| {
                existing
                    .active
                    .write()
                    .map_err(|_| io::ErrorKind::Other.into())
                    .map(|mut previous| previous.replace(active))
            });
            if applied.is_err() {
                *current = None;
            }
            return applied;
        };
        *current = None;
        let guard = state.guard()?;
        let vault = state.vault()?;
        let proxy = Arc::new(CredentialProxy::new(
            mesh.node,
            vault,
            state.directory.join(AUDIT),
        )?);
        drop(guard);
        let listener = Arc::new(Mutex::new(Some(bind(address, &mesh.interface)?)));
        apply_host_policies(&proxy, &active)?;
        state.set_assigned(assignment.node, true)?;
        let active = Arc::new(RwLock::new(active));
        let (closed, role) = watch::channel(false);
        let worker = tokio::spawn(serve(
            Arc::clone(&listener),
            Arc::clone(&active),
            Arc::clone(&proxy),
            role,
            Arc::new(tls),
        ));
        *current = Some(Self {
            address,
            pin,
            active,
            proxy,
            listener,
            worker,
            closed,
        });
        Ok(())
    }

    /// Return the public TLS identity for this accepted role, never its private key.
    #[must_use]
    pub fn identity(&self) -> &str {
        &self.pin
    }

    /// Return the grants whose device proof and listener pin were verified.
    #[must_use]
    pub fn active_grants(&self) -> Vec<Uuid> {
        self.active.read().map_or_else(
            |_| Vec::new(),
            |active| active.grants.keys().copied().collect(),
        )
    }

    /// Return the grants refused by the local verifier or the listener pin check.
    #[must_use]
    pub fn rejected_grants(&self) -> Vec<Uuid> {
        self.active.read().map_or_else(
            |_| Vec::new(),
            |active| active.rejected.iter().copied().collect(),
        )
    }
}

/// Install lasting decisions before admitting calls under the new snapshot.
fn apply_host_policies(proxy: &CredentialProxy, active: &Active) -> io::Result<()> {
    for grant in active.grants.values() {
        proxy.apply_host_policy(grant).map_err(vault_error)?;
    }
    proxy
        .set_active_keys(active.grants.values().map(Arc::as_ref))
        .map_err(vault_error)
}

impl Drop for NodeProxy {
    /// Close sockets and cancel all live use when the mesh or coordinator withdraws the role.
    fn drop(&mut self) {
        self.closed.send_replace(true);
        if let Ok(mut listener) = self.listener.lock() {
            *listener = None;
        }
        if let Ok(state) = self.active.write() {
            for grant in state.grants.values() {
                grant.revoke();
            }
        }
        self.worker.abort();
    }
}

/// One coherent snapshot of current scopes and authenticated source addresses.
struct Active {
    /// Grants materialized only from the coordinator snapshot.
    grants: HashMap<Uuid, Arc<Grant>>,
    /// Scopes checked and rejected by the proxy. Unchecked scopes stay pending.
    rejected: BTreeSet<Uuid>,
    /// Source addresses from the currently applied mesh configuration.
    peers: BTreeMap<IpAddr, u64>,
}

impl Active {
    /// Build a fresh view and refuse duplicate IDs or grants for a different proxy.
    fn from_mesh(
        mesh: &MeshView,
        scopes: Vec<GrantScope>,
        verifier: Option<&dyn DeviceVerifier>,
    ) -> io::Result<Self> {
        let mut grants = HashMap::new();
        let mut rejected = BTreeSet::new();
        for scope in scopes {
            if scope.proxy_node != mesh.node {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let id = Uuid::from_bytes(scope.id);
            // A snapshot only carries scopes. It cannot supply the verification authority.
            let Some(verifier) = verifier else {
                continue;
            };
            let Ok(grant) = Grant::from_device_approval(scope, verifier) else {
                if grants.contains_key(&id) || !rejected.insert(id) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                continue;
            };
            if rejected.contains(&id) || grants.insert(id, Arc::new(grant)).is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        let peers = mesh
            .peers
            .iter()
            .flat_map(|(node, peer)| peer.addresses.iter().map(move |address| (*address, *node)))
            .collect();
        Ok(Self {
            grants,
            rejected,
            peers,
        })
    }

    /// Old grants and grants pinned to a different listener cannot deliver credentials.
    fn keep_pinned(&mut self, pin: &str) {
        self.grants.retain(|id, grant| {
            if grant.pins_listener(pin) {
                true
            } else {
                self.rejected.insert(*id);
                false
            }
        });
    }

    /// Preserve live credentials only for unchanged, still-approved grant IDs.
    fn replace(&mut self, mut next: Self) {
        for (id, grant) in self.grants.drain() {
            if let Some(keep) = next
                .grants
                .get_mut(&id)
                .filter(|new| new.same_scope(&grant))
            {
                *keep = grant;
            } else {
                grant.revoke();
            }
        }
        *self = next;
    }

    /// Match the real socket's mesh source to a node and the requested live grant.
    fn get(&self, source: IpAddr, id: Uuid) -> Option<(MeshPeer, Arc<Grant>)> {
        let node = *self.peers.get(&source)?;
        let grant = Arc::clone(self.grants.get(&id)?);
        // The coordinator admits an account node to a grant only while that node
        // has no proxy role. That check and role assignment share one transaction.
        Some((
            MeshPeer {
                node,
                credential_proxy: false,
            },
            grant,
        ))
    }
}

/// Bind both the address and the authenticated device. The address alone does not fence a LAN source.
fn bind(address: SocketAddr, interface: &str) -> io::Result<TcpListener> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    socket.bind_device(Some(interface.as_bytes()))?;
    socket.set_reuse_address(true)?;
    socket.set_nonblocking(true)?;
    socket.bind(&address.into())?;
    socket.listen(64)?;
    TcpListener::from_std(socket.into())
}

/// Poll the role's listener without keeping a socket reference across a wait.
async fn accept(listener: &Mutex<Option<TcpListener>>) -> io::Result<(TcpStream, SocketAddr)> {
    std::future::poll_fn(|cx| {
        let Ok(listener) = listener.lock() else {
            return Poll::Ready(Err(io::ErrorKind::Other.into()));
        };
        listener.as_ref().map_or_else(
            || Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
            |socket| socket.poll_accept(cx),
        )
    })
    .await
}

/// Track all connection workers under the role so role removal closes them too.
async fn serve(
    listener: Arc<Mutex<Option<TcpListener>>>,
    active: Arc<RwLock<Active>>,
    proxy: Arc<CredentialProxy>,
    role: watch::Receiver<bool>,
    tls: Arc<tokio_rustls::TlsAcceptor>,
) {
    let slots = Arc::new(Semaphore::new(CONNECTION_LIMIT));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = accept(&listener) => {
                let Ok((socket, source)) = accepted else { return };
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else { continue };
                let active = Arc::clone(&active);
                let proxy = Arc::clone(&proxy);
                let role = role.clone();
                let tls = Arc::clone(&tls);
                connections.spawn(async move {
                    let _slot = slot;
                    let delivery = Arc::new(Delivery::new());
                    let (notify, registered) = tokio::sync::oneshot::channel();
                    let notify = std::sync::Mutex::new(Some(notify));
                    let handler = hyper::service::service_fn(|request| {
                        let active = Arc::clone(&active);
                        let proxy = Arc::clone(&proxy);
                        let delivery = Arc::clone(&delivery);
                        let notify = notify.lock().ok().and_then(|mut sender| sender.take());
                        async move {
                            let reply = dispatch(&active, &proxy, source.ip(), request, &delivery, notify).await;
                            Ok::<_, std::convert::Infallible>(reply.unwrap_or_else(|| {
                                response(StatusCode::FORBIDDEN, Bytes::new())
                            }))
                        }
                    });
                    let connection = async {
                        let socket = DeliverySocket {
                            socket, role: role.clone(), delivery: Arc::clone(&delivery),
                        };
                        serve_http(&tls, socket, handler).await;
                    };
                    let mut close_role = role.clone();
                    tokio::select! {
                        biased;
                        _ = close_role.wait_for(|closed| *closed) => {}
                        () = wait_for_grant_end(registered) => {}
                        _ = tokio::time::timeout(CONNECTION_TTL, connection) => {}
                    }
                });
            }
        }
    }
}

/// Serve one proxy HTTP exchange with wiping at both sides of the TLS boundary.
pub(crate) async fn serve_http<S, H>(tls: &tokio_rustls::TlsAcceptor, socket: S, handler: H)
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: hyper::service::Service<
            Request<Incoming>,
            Response = Response<Full<Bytes>>,
            Error = std::convert::Infallible,
        >,
{
    let Ok(stream) = tls
        .accept_with(socket, |connection| {
            connection.enable_receive_buffer_wiping();
        })
        .await
    else {
        return;
    };
    let _ = hyper::server::conn::http1::Builder::new()
        .keep_alive(false)
        .wipe_read_buffers(true)
        .wipe_write_buffers(true)
        .allowed_request_methods(REQUEST_METHODS)
        .serve_connection(TokioIo::new(stream), handler)
        .await;
}

/// Drop the whole HTTP connection when its selected grant closes.
async fn wait_for_grant_end(registered: tokio::sync::oneshot::Receiver<watch::Receiver<bool>>) {
    if let Ok(mut grant) = registered.await {
        let _ = grant.wait_for(|closed| *closed).await;
    } else {
        std::future::pending::<()>().await;
    }
}

/// Grant and bearer deadlines for one HTTP reply.
struct Delivery {
    /// Set once before processing a request that refers to a known grant.
    grant: OnceLock<Arc<Grant>>,
    /// Set only for a reply to an authenticated use or successful renewal.
    expires_at: AtomicI64,
}

impl Delivery {
    /// Keep the TLS handshake and local refusal path open before authentication.
    fn new() -> Self {
        Self {
            grant: OnceLock::new(),
            expires_at: AtomicI64::new(i64::MAX),
        }
    }

    /// Restrict all subsequent reply bytes to the authenticated deadline.
    fn limit(&self, expires_at: i64) {
        self.expires_at.store(expires_at, Ordering::Relaxed);
    }
}

/// Serialize final socket writes with grant and role revocation acknowledgments.
struct DeliverySocket<S> {
    /// The transport being driven by HTTP.
    socket: S,
    /// Role withdrawal closes all reply paths, including requests with no grant.
    role: watch::Receiver<bool>,
    /// Checked by every write, including pending TLS record flushes.
    delivery: Arc<Delivery>,
}

impl<S: AsyncRead + Unpin> AsyncRead for DeliverySocket<S> {
    /// Read from the transport directly. The connection worker watches revocation.
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.socket).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> DeliverySocket<S> {
    /// Hold the read side of the close flag until the nonblocking transport poll returns.
    fn poll_open<T>(
        &mut self,
        write: impl FnOnce(Pin<&mut S>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        let role = self.role.borrow();
        if *role {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        if let Some(grant) = self.delivery.grant.get() {
            let Ok(now) = crate::proxy_service::now() else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            if now >= self.delivery.expires_at.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            return grant
                .while_open(now, || write(Pin::new(&mut self.socket)))
                .unwrap_or_else(|| Poll::Ready(Err(io::ErrorKind::BrokenPipe.into())));
        }
        write(Pin::new(&mut self.socket))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DeliverySocket<S> {
    /// Stop new bytes once role or grant revocation is acknowledged.
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll_open(|socket| socket.poll_write(cx, buf))
    }

    /// Flush protocol buffers only while delivery is still allowed.
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_open(|socket| socket.poll_flush(cx))
    }

    /// Avoid protocol shutdown writes after the grant or role closes.
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_open(|socket| socket.poll_shutdown(cx))
    }
}

/// The renew path returns only a account credential. The request path sends only an authorized body.
async fn dispatch(
    active: &RwLock<Active>,
    proxy: &CredentialProxy,
    source: IpAddr,
    request: Request<Incoming>,
    delivery: &Delivery,
    notify: Option<tokio::sync::oneshot::Sender<watch::Receiver<bool>>>,
) -> Option<Response<Full<Bytes>>> {
    if request.uri().query().is_some() {
        return None;
    }
    let id = Uuid::parse_str(one_header(request.headers(), "x-infraternal-grant")?).ok()?;
    let (peer, grant) = active.read().ok()?.get(source, id)?;
    delivery.grant.set(Arc::clone(&grant)).ok()?;
    if let Some(notify) = notify {
        let _ = notify.send(grant.revocations());
    }
    if request.method() == Method::POST && request.uri().path() == "/renew" {
        let encoded = one_header(request.headers(), "authorization")?
            .strip_prefix("Renewal ")
            .filter(|value| value.len() == 43)?;
        let mut decoded = Zeroizing::new([0; 33]);
        if URL_SAFE_NO_PAD
            .decode_slice(encoded, decoded.as_mut())
            .ok()?
            != 32
        {
            return None;
        }
        let proof = RenewalKey::from_bytes(decoded[..32].try_into().ok()?);
        let credential = proxy.renew(&grant, peer, &proof).ok()?;
        delivery.limit(credential.expires_at());
        return Some(response(
            StatusCode::OK,
            Bytes::from_owner(Zeroizing::new(credential.encode().as_bytes().to_vec())),
        ));
    }
    if request.uri().path() != "/use" {
        return None;
    }
    let (parts, body) = request.into_parts();
    let auth = one_header(&parts.headers, "authorization")?;
    let destination = Destination {
        method: parts.method.as_str().into(),
        url: one_header(&parts.headers, "x-infraternal-target")?.into(),
    };
    let credential = Credential::decode(auth.strip_prefix("Bearer ")?).ok()?;
    let (body, _) = crate::proxy_reply::read_received_body(body, MAX_REQUEST_BYTES).await?;
    let body = Bytes::from_owner(body);
    let reply = proxy
        .execute_with_delivery(
            &grant,
            Use {
                caller: peer,
                credential: &credential,
                destination: &destination,
                body,
            },
            |deadline| delivery.limit(deadline),
        )
        .await;
    Some(reply)
}

/// Reject duplicate identity headers instead of letting adapters pick different values.
fn one_header<'a>(headers: &'a hyper::HeaderMap, name: &'static str) -> Option<&'a str> {
    let values = headers.get_all(name);
    let mut iter = values.iter();
    let first = iter.next()?.to_str().ok()?;
    iter.next().is_none().then_some(first)
}

/// Send a local response with no cacheable account credential.
fn response(status: StatusCode, bytes: Bytes) -> Response<Full<Bytes>> {
    let mut reply = Response::new(Full::new(bytes));
    *reply.status_mut() = status;
    reply.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    reply
}

/// Check the effect of control updates without opening a privileged mesh socket.
#[cfg(test)]
mod tests {
    use super::*;
    use infraternal_plugin_api::mesh_view::MeshPeer as PeerFacts;

    /// Withdrawing a grant invalidates the instance held by a live connection.
    #[test]
    fn released_scope_revokes_a_connection_that_already_borrowed_it() {
        /// Accept only the synthetic proof for this fixture.
        struct FixtureVerifier;
        impl DeviceVerifier for FixtureVerifier {
            /// Match the fixture proof without requiring a cryptographic implementation.
            fn verify(
                &self,
                _: &str,
                _: &[u8],
                proof: &crate::proxy_approval::DeviceApproval,
            ) -> bool {
                proof.device == "test-device" && proof.signature == "test-proof"
            }
        }

        let source: IpAddr = "127.0.0.1".parse().unwrap();
        let mesh = MeshView {
            node: 2,
            addresses: vec![],
            interface: "test".into(),
            userspace_filter: false,
            peers: [(
                1,
                PeerFacts {
                    addresses: vec![source],
                    ssh_allowed: false,
                },
            )]
            .into(),
        };
        let mut scope = GrantScope {
            id: [5; 16],
            proxy_node: 2,
            account: crate::proxy_policy::Account {
                node: 1,
                uid: 4,
                name: "ci-bot".into(),
                node_name: "build-01".into(),
            },
            key_name: "test".into(),
            expires_at: None,
            renewal_verifier: RenewalKey::generate().unwrap().verifier(),
            host_approval: None,
            host_decision: None,
            proxy_identity: None,
            device_approval: None,
        };
        scope.device_approval = Some(crate::proxy_approval::DeviceApproval {
            device: "test-device".into(),
            signature: "test-proof".into(),
        });
        let id = Uuid::from_bytes([5; 16]);
        let mut wrong: GrantScope =
            serde_json::from_slice(&serde_json::to_vec(&scope).unwrap()).unwrap();
        wrong.device_approval.as_mut().unwrap().signature = "wrong-proof".into();
        let rejected = Active::from_mesh(&mesh, vec![wrong], Some(&FixtureVerifier)).unwrap();
        assert!(rejected.rejected.contains(&id));
        assert!(rejected.get(source, id).is_none());
        let unverified: GrantScope =
            serde_json::from_slice(&serde_json::to_vec(&scope).unwrap()).unwrap();
        let pending = Active::from_mesh(&mesh, vec![unverified], None).unwrap();
        assert!(pending.rejected.is_empty());
        assert!(pending.get(source, id).is_none());

        let mut state = Active::from_mesh(&mesh, vec![scope], Some(&FixtureVerifier)).unwrap();
        let (_, connection) = state.get(source, id).unwrap();
        let revocations = connection.revocations();
        assert!(!*revocations.borrow());
        state.replace(Active::from_mesh(&mesh, vec![], None).unwrap());
        assert!(*revocations.borrow());
        assert!(state.get(source, id).is_none());
    }

    /// A stale or inflated revision cannot restore a previously withdrawn approval.
    #[test]
    fn withdrawal_survives_reopening_the_replay_boundary() {
        let snapshot = |generation, assigned, include_grant| {
            let scope = GrantScope {
                id: [2; 16],
                proxy_node: 2,
                account: crate::proxy_policy::Account {
                    node: 3,
                    uid: 4,
                    name: "fixture".into(),
                    node_name: "fixture-node".into(),
                },
                key_name: "fixture".into(),
                expires_at: None,
                renewal_verifier: RenewalKey::generate().unwrap().verifier(),
                host_approval: None,
                host_decision: None,
                proxy_identity: None,
                device_approval: None,
            };
            Assignment {
                node: 2,
                generation,
                assigned,
                grants: if include_grant {
                    vec![scope]
                } else {
                    Vec::new()
                },
            }
        };
        let mut replay = GrantSet::default();
        let initial = snapshot(1, true, true);
        assert!(!replay.apply(&initial, None).unwrap());
        assert!(!replay.apply(&initial, None).unwrap());
        assert!(replay.apply(&snapshot(2, false, false), None).unwrap());
        let mut reopened: GrantSet =
            serde_json::from_slice(&serde_json::to_vec(&replay).unwrap()).unwrap();
        assert!(reopened.apply(&initial, None).is_err());
        assert!(reopened.apply(&snapshot(2, true, false), None).is_err());
        assert!(reopened.apply(&snapshot(3, true, true), None).is_err());
        reopened.apply(&snapshot(3, true, false), None).unwrap();

        // At the cap, a fresh removal can retire the key. Until rotation
        // succeeds, the old in-memory map still contains every tombstone.
        reopened
            .withdrawn
            .extend((0..MAX_KNOWN_GRANTS).map(|n| Uuid::from_u128(n as u128)));
        let _ = reopened.withdrawn.pop_last();
        let mut old_scope = snapshot(5, true, true);
        old_scope.grants[0].proxy_identity = Some("retired-pin".into());
        assert!(reopened.apply(&old_scope, Some("retired-pin")).is_err());
        let withdrawal = snapshot(4, false, false);
        assert!(reopened.apply(&withdrawal, None).unwrap());
        assert!(!reopened.apply(&withdrawal, None).unwrap());
        reopened.withdrawn.clear();
        assert!(!reopened.apply(&old_scope, Some("replacement-pin")).unwrap());
        assert!(reopened.grants.is_empty());
        let mut fresh = snapshot(6, true, true);
        fresh.grants[0].id = [6; 16];
        fresh.grants[0].proxy_identity = Some("replacement-pin".into());
        assert!(!reopened.apply(&fresh, Some("replacement-pin")).unwrap());
        assert!(reopened.grants.contains_key(&Uuid::from_bytes([6; 16])));
    }

    /// A ready reply cannot write after its bearer expires or its selected grant closes.
    #[tokio::test]
    async fn socket_writer_stops_after_revocation() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let grant = Grant::from_approval(GrantScope {
            id: [1; 16],
            proxy_node: 2,
            account: crate::proxy_policy::Account {
                node: 1,
                uid: 2,
                name: "ci-bot".into(),
                node_name: "account".into(),
            },
            key_name: "test".into(),
            expires_at: None,
            renewal_verifier: [0; 32],
            host_approval: None,
            host_decision: None,
            proxy_identity: None,
            device_approval: None,
        })
        .unwrap();
        let grant = Arc::new(grant);
        let delivery = Arc::new(Delivery::new());
        assert!(delivery.grant.set(Arc::clone(&grant)).is_ok());
        let (_role, open) = watch::channel(false);
        let (socket, mut peer) = tokio::io::duplex(64);
        let mut transport = DeliverySocket {
            socket,
            role: open,
            delivery,
        };
        transport.write_all(b"first").await.unwrap();
        transport
            .delivery
            .limit(crate::proxy_service::now().unwrap());
        assert!(transport.write_all(b"expired").await.is_err());
        transport.delivery.limit(i64::MAX);
        grant.revoke();
        assert!(transport.write_all(b"second").await.is_err());
        assert!(transport.flush().await.is_err());
        drop(transport);
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"first");
    }

    /// A crash before publishing a private file leaves a staging file that can be retried.
    #[test]
    fn private_state_recovers_from_interrupted_publish() {
        let root = tempfile::tempdir().unwrap();
        let state = State {
            directory: root.path().to_owned(),
        };
        std::fs::write(root.path().join(".assigned.staged"), [0]).unwrap();
        state
            .publish_private(ROLE_MARKER, &2u64.to_be_bytes())
            .unwrap();
        assert_eq!(
            std::fs::read(root.path().join(ROLE_MARKER)).unwrap(),
            2u64.to_be_bytes()
        );
        assert!(!root.path().join(".assigned.staged").exists());
    }

    /// Role withdrawal takes the listener from the worker before it observes cancellation.
    #[tokio::test]
    async fn role_removal_closes_the_listener_synchronously() {
        use std::future::Future as _;

        let socket = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let listener = Arc::new(Mutex::new(Some(socket)));
        let scratch = tempfile::tempdir().unwrap();
        let vault = ProxyVault::new(
            scratch.path().join("vaults"),
            VaultId::generate().unwrap(),
            VaultKey::generate().unwrap(),
        )
        .unwrap();
        let (closed, mut observer) = watch::channel(false);
        let proxy = NodeProxy {
            address,
            pin: String::new(),
            active: Arc::new(RwLock::new(Active {
                grants: HashMap::new(),
                rejected: BTreeSet::new(),
                peers: BTreeMap::new(),
            })),
            proxy: Arc::new(CredentialProxy::new(2, vault, scratch.path().join(AUDIT)).unwrap()),
            listener: Arc::clone(&listener),
            worker: tokio::spawn(std::future::pending()),
            closed,
        };
        // Hold the worker's shared listener and an in-flight accept. Rebinding
        // after release measures a race for a system-wide ephemeral port. This
        // checks what the worker can do without yielding to its abort.
        let mut accept = std::pin::pin!(accept(&listener));
        let mut context = Context::from_waker(std::task::Waker::noop());
        assert!(accept.as_mut().poll(&mut context).is_pending());
        drop(proxy);
        assert!(*observer.borrow_and_update());
        assert!(matches!(
            accept.as_mut().poll(&mut context),
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::NotConnected
        ));
    }
}
