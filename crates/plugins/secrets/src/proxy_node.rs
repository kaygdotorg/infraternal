//! Runs the credential proxy only on the applied mesh interface of an assigned node (D415).
//!
//! The coordinator provides approved scopes over the authenticated link. The
//! mesh configuration supplies peer addresses. The HTTP adapter trusts neither
//! a caller-supplied node ID nor any proxy or forwarding header.

use crate::{
    VaultId, VaultKey,
    proxy_http::ReviewedEndpoint,
    proxy_policy::{Assignment, Credential, Destination, Grant, GrantScope, MeshPeer, RenewalKey},
    proxy_service::{AuditRow, CredentialProxy, Use},
    proxy_vault::{HostMode, KeyPolicy, ProxyVault, VaultFailure},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, header};
use hyper_util::rt::TokioIo;
use infraternal_plugin_api::mesh_view::MeshView;
use nix::{
    fcntl::{Flock, FlockArg},
    unistd::Uid,
};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    collections::{BTreeMap, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    net::{IpAddr, SocketAddr},
    os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Semaphore, task::JoinSet};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Private HTTP port on the mesh interface of an assigned proxy node.
pub const PORT: u16 = 7445;
/// Maximum number of open HTTP connections, including requests still reading.
const CONNECTION_LIMIT: usize = 32;
/// Total time for one inbound connection, including request and upstream delivery.
const CONNECTION_TTL: Duration = Duration::from_secs(25);
/// A program can submit a small request body to a reviewed API.
const MAX_REQUEST_BYTES: usize = 1024 * 1024;
/// Local root-only state directory within the installed node state directory.
const DIRECTORY: &str = "credential-proxy";
/// Independent review list supplied by the operator on this node.
const REVIEW_LIST: &str = "reviewed-endpoints.json";
/// Persisted role marker. The listener also needs a fresh coordinator snapshot.
const ROLE_MARKER: &str = "assigned";
/// Private file holding a random ID and the KDBX key.
const VAULT_IDENTITY: &str = "vault.identity";
/// Use metadata kept on the proxy node.
const AUDIT: &str = "audit.jsonl";
/// Limit the locally reviewed list before parsing a configuration file.
const MAX_REVIEW_BYTES: u64 = 256 * 1024;

/// Private node state shared by the CLI and listener.
struct State {
    /// Files under the root-owned node state directory.
    directory: PathBuf,
}

impl State {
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
            let mut file = private_options()
                .write(true)
                .create(true)
                .truncate(false)
                .open(marker)?;
            checked_file(&file)?;
            file.set_len(0)?;
            file.write_all(&node.to_be_bytes())?;
            file.sync_all()?;
        } else if let Err(error) = fs::remove_file(marker)
            && error.kind() != io::ErrorKind::NotFound
        {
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
                let id = VaultId::generate();
                let key = VaultKey::generate();
                data[..38].copy_from_slice(id.as_str().as_bytes());
                data[38..].copy_from_slice(key.as_bytes());
                let mut file = crate::store::create_private_file(&path)?;
                file.write_all(data.as_ref())?;
                file.sync_all()?;
                File::open(&self.directory)?.sync_all()?;
            }
            Err(error) => return Err(error),
        }
        let id = std::str::from_utf8(&data[..38])
            .ok()
            .and_then(|id| VaultId::parse(id).ok())
            .ok_or(io::ErrorKind::InvalidData)?;
        let mut key = [0; 32];
        key.copy_from_slice(&data[38..]);
        ProxyVault::new(self.directory.join("vaults"), id, VaultKey::from_bytes(key))
            .map_err(vault_error)
    }

    /// Read the independent endpoint review before serving a key.
    fn reviewed(&self) -> io::Result<Vec<ReviewedEndpoint>> {
        let path = self.directory.join(REVIEW_LIST);
        let file = private_options().read(true).open(path)?;
        checked_file(&file)?;
        let mut body = Vec::new();
        file.take(MAX_REVIEW_BYTES + 1).read_to_end(&mut body)?;
        if body.len() as u64 > MAX_REVIEW_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let rules: Vec<Destination> = serde_json::from_slice(&body)?;
        rules
            .into_iter()
            .map(|rule| ReviewedEndpoint::new(rule).ok_or(io::ErrorKind::InvalidData.into()))
            .collect()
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
    let reviewed = state.reviewed()?;
    if policy
        .destinations
        .iter()
        .any(|rule| !reviewed.iter().any(|entry| &entry.destination == rule))
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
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
    crate::proxy_service::read_audit(state.directory.join(AUDIT))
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
    /// Current state shared by both network entry points.
    active: Arc<RwLock<Active>>,
    /// Current local vault and checked HTTPS configuration.
    proxy: Arc<CredentialProxy>,
    /// Accept and client workers stop together when the assignment is removed.
    worker: tokio::task::JoinHandle<()>,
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
    ) -> io::Result<()> {
        if !assignment.assigned {
            *current = None;
            if node_state.join(DIRECTORY).try_exists()? {
                State::open(node_state)?.set_assigned(assignment.node, false)?;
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
        let active = match Active::from_mesh(mesh, assignment.grants) {
            Ok(active) => active,
            Err(error) => {
                *current = None;
                return Err(error);
            }
        };
        let state = State::open(node_state)?;
        if let Some(existing) = current
            .as_mut()
            .filter(|proxy| proxy.address == address && !proxy.worker.is_finished())
        {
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
        }
        *current = None;
        state.set_assigned(assignment.node, true)?;
        let guard = state.guard()?;
        let vault = state.vault()?;
        let reviewed = state.reviewed()?;
        let proxy = Arc::new(CredentialProxy::new(
            mesh.node,
            vault,
            reviewed,
            state.directory.join(AUDIT),
        )?);
        drop(guard);
        let listener = bind(address, &mesh.interface)?;
        apply_host_policies(&proxy, &active)?;
        let active = Arc::new(RwLock::new(active));
        let worker = tokio::spawn(serve(listener, Arc::clone(&active), Arc::clone(&proxy)));
        *current = Some(Self {
            address,
            active,
            proxy,
            worker,
        });
        Ok(())
    }
}

/// Install lasting decisions before admitting calls under the new snapshot.
fn apply_host_policies(proxy: &CredentialProxy, active: &Active) -> io::Result<()> {
    for grant in active.grants.values() {
        proxy.apply_host_policy(grant).map_err(vault_error)?;
    }
    Ok(())
}

impl Drop for NodeProxy {
    /// Close sockets and cancel all live use when the mesh or coordinator withdraws the role.
    fn drop(&mut self) {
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
    /// Source addresses from the currently applied mesh configuration.
    peers: BTreeMap<IpAddr, u64>,
}

impl Active {
    /// Build a fresh view and refuse duplicate IDs or grants for a different proxy.
    fn from_mesh(mesh: &MeshView, scopes: Vec<GrantScope>) -> io::Result<Self> {
        let mut grants = HashMap::new();
        for scope in scopes {
            if scope.proxy_node != mesh.node {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let id = Uuid::from_bytes(scope.id);
            let grant = Grant::from_approval(scope).map_err(|_| io::ErrorKind::InvalidData)?;
            if grants.insert(id, Arc::new(grant)).is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        let peers = mesh
            .peers
            .iter()
            .flat_map(|(node, peer)| peer.addresses.iter().map(move |address| (*address, *node)))
            .collect();
        Ok(Self { grants, peers })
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
        // The coordinator admits a program node to a grant only while that node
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

/// Track all connection workers under the role so role removal closes them too.
async fn serve(listener: TcpListener, active: Arc<RwLock<Active>>, proxy: Arc<CredentialProxy>) {
    let slots = Arc::new(Semaphore::new(CONNECTION_LIMIT));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => {}
            accepted = listener.accept() => {
                let Ok((socket, source)) = accepted else { return };
                let Ok(slot) = Arc::clone(&slots).try_acquire_owned() else { continue };
                let active = Arc::clone(&active);
                let proxy = Arc::clone(&proxy);
                connections.spawn(async move {
                    let _slot = slot;
                    let handler = hyper::service::service_fn(|request| {
                        let active = Arc::clone(&active);
                        let proxy = Arc::clone(&proxy);
                        async move {
                            let reply = dispatch(&active, &proxy, source.ip(), request).await;
                            Ok::<_, std::convert::Infallible>(reply.unwrap_or_else(|| {
                                response(StatusCode::FORBIDDEN, Bytes::new())
                            }))
                        }
                    });
                    let connection = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false).serve_connection(TokioIo::new(socket), handler);
                    let _ = tokio::time::timeout(CONNECTION_TTL, connection).await;
                });
            }
        }
    }
}

/// The renew path returns only a program credential. The request path sends only an authorized body.
async fn dispatch(
    active: &RwLock<Active>,
    proxy: &CredentialProxy,
    source: IpAddr,
    request: Request<Incoming>,
) -> Option<Response<Full<Bytes>>> {
    if request.uri().query().is_some() {
        return None;
    }
    let id = Uuid::parse_str(one_header(request.headers(), "x-infraternal-grant")?).ok()?;
    let (peer, grant) = active.read().ok()?.get(source, id)?;
    let auth = one_header(request.headers(), "authorization")?;
    if request.method() == Method::POST && request.uri().path() == "/renew" {
        let encoded = auth
            .strip_prefix("Renewal ")
            .filter(|value| value.len() == 43)?;
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).ok()?);
        let mut key = [0; 32];
        if bytes.len() != key.len() {
            return None;
        }
        key.copy_from_slice(&bytes);
        let proof = RenewalKey::from_bytes(key);
        let credential = proxy.renew(&grant, peer, &proof).ok()?;
        return Some(response(
            StatusCode::OK,
            Bytes::copy_from_slice(credential.encode().as_bytes()),
        ));
    }
    if request.uri().path() != "/use" {
        return None;
    }
    let destination = Destination {
        method: request.method().as_str().to_owned(),
        url: one_header(request.headers(), "x-infraternal-target")?.to_owned(),
    };
    let credential = Credential::decode(auth.strip_prefix("Bearer ")?).ok()?;
    let body = Limited::new(request.into_body(), MAX_REQUEST_BYTES)
        .collect()
        .await
        .ok()?
        .to_bytes();
    let reply = proxy
        .execute(
            &grant,
            Use {
                caller: peer,
                credential: &credential,
                destination: &destination,
                body,
            },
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

/// Send a local response with no cacheable program credential.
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
        let scope = GrantScope {
            id: [5; 16],
            proxy_node: 2,
            program: crate::proxy_policy::Program {
                node: 1,
                uid: [4; 16],
            },
            key_name: "test".into(),
            destinations: vec![Destination {
                method: "GET".into(),
                url: "https://api.example.com/status".into(),
            }],
            expires_at: None,
            renewal_verifier: RenewalKey::generate().verifier(),
            host_approval: None,
        };
        let mut state = Active::from_mesh(&mesh, vec![scope]).unwrap();
        let id = Uuid::from_bytes([5; 16]);
        let (_, connection) = state.get(source, id).unwrap();
        let revocations = connection.revocations();
        assert!(!*revocations.borrow());
        state.replace(Active::from_mesh(&mesh, vec![]).unwrap());
        assert!(*revocations.borrow());
        assert!(state.get(source, id).is_none());
    }
}
