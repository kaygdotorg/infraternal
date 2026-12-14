//! Persists accepted public node intent, engine identity records and journaled key rotation
//! [166,198]. Kernel `WireGuard` keeps its key in kernel memory; Linux and Mac `GotaTun` keep it in
//! a private 0600 file. That key never leaves its node (D163), so backups (D147: database, CA key,
//! configuration) must never include this directory's private Mesh key. A clean `down` or host
//! uninstall retires the key, interface record and rotation journal, so a later `up` starts with a
//! fresh identity (#260, #367).
use crate::dataplane::Config;
#[cfg(target_os = "linux")]
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    net::IpAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Mutex,
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(target_os = "linux")]
use infraternal_mesh_node::state_journal::Delta;

/// Public snapshot persisted by the host store.
pub use infraternal_mesh_node::node_state::State;
/// Authority and rotation records consumed by the durable host store.
pub(crate) use infraternal_mesh_node::node_state::{
    AuthorityRecord, RotationSecret, encode_state, merge_authority,
};

/// Public revision journal used by the Linux node.
#[cfg(target_os = "linux")]
#[path = "node_state_delta.rs"]
mod delta;

/// Bound public snapshots consistently with the macOS node's state reader.
#[cfg(target_os = "linux")]
const MAX_PUBLIC_STATE_BYTES: u64 = 16 * 1024 * 1024;
/// Why [`Store::read_private_key`] refused the private key file it found: the file breaks a key
/// rule (not a plain file of this user's, a second link, other mode bits than 0600) or is not 32
/// bytes. It rides inside the `io::Error` (`PermissionDenied` or `InvalidData`, as before), so a
/// caller can tell this key, which no later read will accept, apart from a failure to read it
/// (an `EACCES` from the system, an I/O error), which a later run may not see: `up`'s recovery
/// asks to start over only for this refusal (#801 L1). Look for it with
/// `error.get_ref().is_some_and(|inner| inner.is::<KeyFileRefused>())`.
#[derive(Debug)]
pub struct KeyFileRefused(&'static str);

impl std::fmt::Display for KeyFileRefused {
    /// The refusal's own text, which names the rule the file breaks.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.0)
    }
}

/// So the refusal can be the payload of an `io::Error`.
impl std::error::Error for KeyFileRefused {}

/// One node's durable local state: public snapshot, routes, identity record, private key and rotation journal.
/// A shared directory lease stays open for this store's lifetime, so migration cannot move state while
/// this handle can write. Short writer locks serialize updates from independent stores.
pub struct Store {
    /// Keeps migration's exclusive directory lock out while this store can still write.
    directory_lease: nix::fcntl::Flock<fs::File>,
    path: PathBuf,
    route_path: PathBuf,
    // The key of the interface this installation created (#235). It lives in
    // its own file so the accepted snapshot keeps the format older binaries
    // read; a rollback never meets an unknown field.
    interface_path: PathBuf,
    // Pending local rotation keys are separate from the public snapshot and are
    // readable only by this installation's effective UID.
    rotation_path: PathBuf,
    #[cfg(target_os = "linux")]
    engine_path: PathBuf,
    /// The networks this node advertises as subnet routes (D197 M3): the operator's word, kept
    /// across restarts and `mesh down`, and read by the coordinator's identity probe.
    #[cfg(target_os = "linux")]
    advertised_path: PathBuf,
    /// Present while this node has turned IPv4 forwarding on for its served networks and owes the
    /// host turning it off again (D197 M3); survives a crash so the next start can settle it.
    #[cfg(target_os = "linux")]
    ip_forward_path: PathBuf,
    /// The non-secret UDP port selected for the next automatic node start.
    listen_port_path: PathBuf,
    key_path: PathBuf,
    // Authority epoch and reset marker live beside the public snapshot, which keeps the shape
    // the previous release parses (D295, #382 P2). See [`AuthorityRecord`].
    authority_path: PathBuf,
    /// Compacted checkpoint and appended revisions selected by the public snapshot.
    #[cfg(target_os = "linux")]
    delta_path: PathBuf,
    /// The journal position last checked under the Store writer lock.
    #[cfg(target_os = "linux")]
    delta_cursor: Mutex<Option<delta::Cursor>>,
    /// Local roster authority can narrow an already accepted peer revision.
    #[cfg(target_os = "linux")]
    peer_gate: Option<crate::peer_gate::PeerGate>,
    // Canonical public bytes avoid repeated journal fsyncs on endpoint updates
    // without retaining a second per-peer tree. No private material is cached.
    route_body: Mutex<Vec<u8>>,
}

/// Stable private lock file used to serialize short updates from independent stores.
const STORE_WRITE_LOCK: &str = ".mesh-store-write.lock";
/// Keep the same staging suffix for compatibility with existing private journals.
const ROTATION_TEMP_SUFFIX: &str = "49.new";
/// The bytes of the engine record (`mesh-engine.json`): the JSON string `GotaTun`'s serde name
/// always had, so records written before the kernel engine was removed still read the same.
#[cfg(target_os = "linux")]
const ENGINE_RECORD: &[u8] = br#""gotatun""#;

/// Holds a live-store directory lease and one serialized update lock.
struct MeshStoreWriteGuard {
    _directory: fs::File,
    _writer: nix::fcntl::Flock<fs::File>,
}

/// Open the private state directory without following a replacement symlink.
/// # Errors
/// Refuses a changed owner or any mode other than the required private 0700 mode.
fn open_mesh_directory(path: &Path) -> io::Result<fs::File> {
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_CLOEXEC | nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o7777 != 0o700
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(directory)
}

/// Keep migration's exclusive lock from moving a directory while a store is open.
/// # Errors
/// Returns an unsafe-directory or lock error to the caller.
fn lock_mesh_directory_shared(path: &Path) -> io::Result<nix::fcntl::Flock<fs::File>> {
    nix::fcntl::Flock::lock(open_mesh_directory(path)?, nix::fcntl::FlockArg::LockShared)
        .map_err(|(_, error)| io::Error::from(error))
}

/// A DNS switch owed by one accepted local binding.
#[cfg(all(feature = "mesh-dns", target_os = "linux"))]
#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct DnsHandoff {
    /// Address the host may still use, if still unassigned to another peer.
    pub(crate) old: Option<crate::policy::model::Addresses>,
    /// New address in the accepted configuration.
    next: crate::policy::model::Addresses,
    /// Identity that accepted the replacement address.
    node: crate::policy::model::NodeId,
    /// Accepted peer revision, even when the local binding did not change.
    version: u64,
    /// Authority that allocated both addresses.
    authority_epoch: Option<String>,
    /// Resolver that owned the suffix route when the address changed.
    pub(crate) resolver: Option<crate::dns_integration::LinuxMode>,
    /// The names to withdraw and any full snapshot waiting to reuse their addresses.
    pub(crate) reuse: crate::node_dns_reuse::Reuse,
}

#[cfg(all(feature = "mesh-dns", target_os = "linux"))]
impl DnsHandoff {
    /// Matches the local binding that committed the obligation.
    fn matches(&self, config: &Config) -> bool {
        self.node == config.node
            && self.version == config.version
            && self.next == config.addresses
            && self.authority_epoch == config.authority_epoch
    }
}

#[cfg(all(feature = "mesh-dns", target_os = "linux"))]
impl Store {
    /// Recovers an obligation only if the corresponding local binding actually committed.
    pub(crate) fn pending_dns_handoff(
        &self,
        config: Option<&Config>,
    ) -> io::Result<Option<DnsHandoff>> {
        let Some(config) = config else {
            return Ok(None);
        };
        let pending: Option<Vec<DnsHandoff>> = read_public(&self.dns_handoff_path())?;
        Ok(pending
            .into_iter()
            .flatten()
            .find(|entry| entry.matches(config))
            .map(|mut entry| {
                if entry.reuse.deferred.as_deref() == Some(config) {
                    // Promotion saved the full policy after proof. Restart still has
                    // to publish its new answers and confirm the host route.
                    entry.reuse = crate::node_dns_reuse::Reuse::promoted();
                }
                entry.old = entry.old.filter(|alias| {
                    alias.ipv4 != config.addresses.ipv4
                        && !config
                            .peers
                            .values()
                            .any(|peer| peer.peer.addresses.ipv4 == alias.ipv4)
                });
                entry
            }))
    }

    /// Writes the obligation before committing the new binding.
    pub(crate) fn record_dns_handoff(
        &self,
        previous: Option<&Config>,
        config: &Config,
        old: Option<crate::policy::model::Addresses>,
        resolver: Option<crate::dns_integration::LinuxMode>,
        reuse: &crate::node_dns_reuse::Reuse,
    ) -> io::Result<()> {
        let path = self.dns_handoff_path();
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let _writer = lock_mesh_store_writer(parent, &self.directory_lease)?;
        let pending = DnsHandoff {
            old,
            next: config.addresses,
            node: config.node,
            version: config.version,
            authority_epoch: config.authority_epoch.clone(),
            resolver,
            reuse: reuse.clone(),
        };
        // Keep the accepted obligation until the candidate binding commits.
        let mut entries = vec![pending];
        if let Some(previous) = previous
            && !entries[0].matches(previous)
            && let Some(accepted) = self.pending_dns_handoff(Some(previous))?
        {
            entries.push(accepted);
        }
        write_public(
            &path,
            &serde_json::to_vec(&entries).map_err(io::Error::other)?,
        )
    }

    /// Forgets a settled DNS switch and syncs the directory entry.
    pub(crate) fn clear_dns_handoff(&self) -> io::Result<()> {
        let path = self.dns_handoff_path();
        let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let _writer = lock_mesh_store_writer(parent, &self.directory_lease)?;
        match fs::remove_file(&path) {
            Ok(()) => fs::File::open(parent)?.sync_all(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Locates the DNS obligation beside this node's public snapshot.
    fn dns_handoff_path(&self) -> PathBuf {
        self.path.with_file_name("dns-handoff.json")
    }
}

/// Serialize one state update while the caller's Store holds its shared directory lease.
///
/// Migration takes the exclusive directory lock and waits for every Store to close. A separate
/// stable file lets independent Stores serialize writes without reacquiring the shared lock while
/// a migration is waiting.
/// # Errors
/// Refuses an unsafe directory or lock file and reports lock failures.
fn lock_mesh_store_writer(
    path: &Path,
    directory_lease: &nix::fcntl::Flock<fs::File>,
) -> io::Result<MeshStoreWriteGuard> {
    let directory = open_mesh_directory(path)?;
    let opened = directory.metadata()?;
    let leased = directory_lease.metadata()?;
    if opened.dev() != leased.dev() || opened.ino() != leased.ino() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let file = fs::File::from(nix::fcntl::openat(
        &directory,
        STORE_WRITE_LOCK,
        nix::fcntl::OFlag::O_CLOEXEC
            | nix::fcntl::OFlag::O_NOFOLLOW
            | nix::fcntl::OFlag::O_NONBLOCK
            | nix::fcntl::OFlag::O_RDWR
            | nix::fcntl::OFlag::O_CREAT,
        nix::sys::stat::Mode::from_bits_truncate(0o600),
    )?);
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.nlink() != 1
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    if file.metadata()?.mode() & 0o7777 != 0o600 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let writer = nix::fcntl::Flock::lock(file, nix::fcntl::FlockArg::LockExclusive)
        .map_err(|(_, error)| io::Error::from(error))?;
    Ok(MeshStoreWriteGuard {
        _directory: directory,
        _writer: writer,
    })
}

/// Holds one update of a file in the mesh state directory for a caller with no Store handle.
///
/// The writer lock is declared first so it is released before the directory lease.
#[cfg(target_os = "macos")]
pub(crate) struct MeshStateUpdateGuard {
    _writer: MeshStoreWriteGuard,
    _lease: nix::fcntl::Flock<fs::File>,
}

/// Serialize one update of a file in the mesh state directory `path` with every Store's writes.
///
/// The Mac node's compare-and-replace of a full snapshot uses this instead of an exclusive lock
/// on the directory itself. That exclusive lock now belongs to migration alone, and the node keeps its
/// own Store open, so its shared lease would block an exclusive lock taken in the same process
/// forever. The lease taken here is shared too, so a waiting migration still keeps this update out.
/// # Errors
/// Refuses an unsafe directory or lock file and reports lock failures.
#[cfg(target_os = "macos")]
pub(crate) fn lock_mesh_state_update(path: &Path) -> io::Result<MeshStateUpdateGuard> {
    let lease = lock_mesh_directory_shared(path)?;
    let writer = lock_mesh_store_writer(path, &lease)?;
    Ok(MeshStateUpdateGuard {
        _writer: writer,
        _lease: lease,
    })
}

/// Private sidecar keeps the public snapshot compatible with older executables.
#[cfg(target_os = "linux")]
const ENROLMENT_FILE: &str = "mesh-enrolment.json";

/// The enrollment and, where available, the original machine for a remote Mesh directory.
#[cfg(target_os = "linux")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrolmentRecord {
    /// Fingerprint of the persistent machine ID. Older records without one are refused.
    machine: Option<[u8; 32]>,
    /// Public authority, host ID and key from the enrolled infraternal agent.
    pub(crate) enrolment: crate::enrolment::Enrolment,
}

/// Read only a persistent Linux machine ID and store its fingerprint, never the original ID.
#[cfg(target_os = "linux")]
pub(crate) fn machine_fingerprint() -> Option<[u8; 32]> {
    machine_fingerprint_at(
        Path::new("/etc/machine-id"),
        Path::new("/var/lib/dbus/machine-id"),
    )
}

/// Read the machine ID from the primary file or the legacy D-Bus location.
#[cfg(target_os = "linux")]
fn machine_fingerprint_at(primary: &Path, dbus: &Path) -> Option<[u8; 32]> {
    use nix::sys::statfs::{TMPFS_MAGIC, fstatfs};

    let path = match fs::canonicalize(primary) {
        Ok(path) => path,
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::canonicalize(dbus).ok()?,
        Err(_) => return None,
    };
    if path.starts_with("/run") || path.starts_with("/var/run") {
        return None;
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOFOLLOW)
        .open(&path)
        .ok()?;
    let metadata = file.metadata().ok()?;
    // Check the descriptor we read, including an ID bind-mounted over the disk file.
    if !metadata.is_file()
        || metadata.dev() != fs::metadata(path.parent()?).ok()?.dev()
        || fstatfs(&file).ok()?.filesystem_type() == TMPFS_MAGIC
    {
        return None;
    }
    let mut id = String::new();
    // A machine ID is 32 hex bytes with an optional newline. Bound reads even of invalid files.
    if file.take(65).read_to_string(&mut id).ok()? == 65 {
        return None;
    }
    let id = id.trim();
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut digest = openssl::sha::Sha256::new();
    digest.update(b"infraternal remote mesh machine binding v1\0");
    digest.update(id.as_bytes());
    Some(digest.finish())
}

/// Read the sidecar and refuse a copy bound to a different or unavailable machine ID.
#[cfg(target_os = "linux")]
pub(crate) fn read_enrolment(parent: &Path) -> io::Result<Option<EnrolmentRecord>> {
    read_enrolment_with(parent, machine_fingerprint)
}

/// Read the binding and compare it with the current machine fingerprint.
#[cfg(target_os = "linux")]
pub(crate) fn read_enrolment_with(
    parent: &Path,
    fingerprint: impl FnOnce() -> Option<[u8; 32]>,
) -> io::Result<Option<EnrolmentRecord>> {
    use crate::enrolment::MachineBindingError;

    let record: Option<EnrolmentRecord> = read_public(&parent.join(ENROLMENT_FILE))?;
    if let Some(record) = &record {
        let refusal = match (record.machine, fingerprint()) {
            (_, None) => Some(MachineBindingError::MissingId),
            (None, Some(_)) => Some(MachineBindingError::UnboundRecord),
            (Some(saved), Some(current)) if saved != current => {
                Some(MachineBindingError::ForeignMachine)
            }
            _ => None,
        };
        if let Some(error) = refusal {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, error));
        }
    }
    Ok(record)
}

/// The private key file's name in a mesh folder.
#[cfg(target_os = "linux")]
const PRIVATE_KEY_FILE: &str = "mesh-private-key";

/// Files whose presence means a node ran, or is bound, in a join's mesh folder: the rotation
/// journal, the interface and engine records, the publish assignment and the enrolment.
#[cfg(target_os = "linux")]
const RUN_FILES: [&str; 5] = [
    "mesh-key-rotation.bin",
    "mesh-interface.json",
    "mesh-engine.json",
    infraternal_plugin_api::mesh_publish::FILE,
    ENROLMENT_FILE,
];

/// What a join link's mesh folder holds (#801 L1), after [`join_mesh_shape`] checked every
/// entry.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JoinShape {
    /// No key yet.
    Empty,
    /// The key and at most the store's empty write lock: what `ensure_local_key` leaves.
    Fresh,
    /// The key plus public files and no run file: a retired baseline if its contents say so
    /// (`Node::is_retired_baseline` reads them).
    MaybeRetired,
    /// A key and at least one run file: a node ran or bound here.
    Used,
}

/// Check a join's mesh folder and say what it holds. The folder must be a real directory owned
/// by this user with mode 0700; every entry a regular file (never a link) owned by this user,
/// one link, mode 0600; the key exactly 32 bytes and the write lock empty. Nothing is
/// followed and nothing is repaired.
///
/// # Errors
/// `PermissionDenied` naming the first rule broken, or a filesystem error.
#[cfg(target_os = "linux")]
pub(crate) fn join_mesh_shape(parent: &Path) -> io::Result<JoinShape> {
    let refused = |what: &'static str| io::Error::new(io::ErrorKind::PermissionDenied, what);
    let euid = nix::unistd::Uid::effective().as_raw();
    let folder = fs::symlink_metadata(parent)?;
    if !folder.is_dir() || folder.uid() != euid || folder.mode() & 0o7777 != 0o700 {
        return Err(refused("the mesh folder is not this join's private folder"));
    }
    let (mut key, mut public, mut ran) = (false, false, false);
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let metadata = fs::symlink_metadata(entry.path())?;
        let length_ok = match name.to_str() {
            Some(PRIVATE_KEY_FILE) => metadata.len() == 32,
            Some(STORE_WRITE_LOCK) => metadata.len() == 0,
            _ => true,
        };
        if !metadata.is_file()
            || metadata.uid() != euid
            || metadata.nlink() != 1
            || metadata.mode() & 0o7777 != 0o600
            || !length_ok
        {
            return Err(refused("a mesh file is not a private regular file"));
        }
        match name.to_str() {
            Some(PRIVATE_KEY_FILE) => key = true,
            Some(STORE_WRITE_LOCK) => {}
            Some(name) if RUN_FILES.contains(&name) => ran = true,
            _ => public = true,
        }
    }
    Ok(match (key, ran, public) {
        (false, false, false) => JoinShape::Empty,
        (true, false, false) => JoinShape::Fresh,
        (true, false, true) => JoinShape::MaybeRetired,
        _ => JoinShape::Used,
    })
}

/// Remove `parent`'s enrolment binding, if any, and sync the folder (`Node::unbind_fresh_key`,
/// `Node::reset_to_fresh_key`).
///
/// # Errors
/// The file cannot be removed or the folder synced.
#[cfg(target_os = "linux")]
pub(crate) fn forget_enrolment(parent: &Path) -> io::Result<()> {
    match fs::remove_file(parent.join(ENROLMENT_FILE)) {
        Ok(()) => fs::File::open(parent)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

impl Store {
    /// Read an owned private directory's public snapshot without following symlinks.
    /// # Errors
    /// Refuses ownership/mode changes, invalid snapshots or filesystem errors.
    pub fn open(parent: &Path) -> io::Result<(Self, State)> {
        let meta = fs::symlink_metadata(parent)?;
        if !meta.is_dir()
            || meta.uid() != nix::unistd::Uid::effective().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory_lease = lock_mesh_directory_shared(parent)?;
        #[cfg(target_os = "linux")]
        read_enrolment(parent)?;
        let path = parent.join("mesh-public.json");
        let route_path = parent.join("mesh-routes.json");
        let interface_path = parent.join("mesh-interface.json");
        let rotation_path = parent.join("mesh-key-rotation.bin");
        #[cfg(target_os = "linux")]
        let engine_path = parent.join("mesh-engine.json");
        #[cfg(target_os = "linux")]
        let advertised_path = parent.join("mesh-advertised-routes.json");
        #[cfg(target_os = "linux")]
        let ip_forward_path = parent.join("mesh-ip-forward.json");
        let listen_port_path = parent.join("mesh-listen-port.json");
        let key_path = parent.join("mesh-private-key");
        let authority_path = parent.join(AUTHORITY_FILE);
        sweep_private_temporaries(&key_path, &directory_lease)?;
        sweep_rotation_temporaries(&rotation_path, &directory_lease)?;
        #[cfg(target_os = "linux")]
        let delta_path = parent.join("mesh-public.journal");
        #[cfg(target_os = "linux")]
        let (state, cursor) = {
            let _writer = lock_mesh_store_writer(parent, &directory_lease)?;
            read_journaled_state(&path, &authority_path, &delta_path)?
        };
        #[cfg(target_os = "macos")]
        let state = read_legacy_state(&path, &authority_path)?;
        let state = state.unwrap_or_default();
        if state
            .config
            .as_ref()
            .and_then(|config| config.authority_epoch.as_deref())
            .is_some_and(|epoch| !crate::dataplane::valid_authority_epoch(epoch))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if state.authority_reset_pending
            && state.config.as_ref().is_none_or(|config| {
                !config.peers.is_empty()
                    || config.default_policy != crate::dataplane::DefaultPolicy::Deny
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let routes: BTreeSet<IpAddr> = read_public(&route_path)?.unwrap_or_default();
        let route_body = serde_json::to_vec(&routes).map_err(io::Error::other)?;
        Ok((
            Self {
                directory_lease,
                path,
                route_path,
                interface_path,
                rotation_path,
                #[cfg(target_os = "linux")]
                engine_path,
                #[cfg(target_os = "linux")]
                advertised_path,
                #[cfg(target_os = "linux")]
                ip_forward_path,
                listen_port_path,
                key_path,
                authority_path,
                #[cfg(target_os = "linux")]
                delta_path,
                #[cfg(target_os = "linux")]
                delta_cursor: Mutex::new(cursor),
                #[cfg(target_os = "linux")]
                peer_gate: None,
                route_body: Mutex::new(route_body),
            },
            state,
        ))
    }

    /// Whether a pre-binding directory already owns Mesh intent, proofs, or key material.
    #[cfg(target_os = "linux")]
    pub(crate) fn has_mesh_state(&self) -> io::Result<bool> {
        for path in [
            &self.path,
            &self.route_path,
            &self.interface_path,
            &self.rotation_path,
            &self.engine_path,
            &self.key_path,
            &self.authority_path,
        ] {
            match fs::symlink_metadata(path) {
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(false)
    }

    /// Drop stale peer and engine intent after retiring the owned kernel state and keys.
    #[cfg(target_os = "linux")]
    pub(crate) fn reset_enrolment_state(&self, enabled: bool) -> io::Result<()> {
        self.save(&State {
            enabled,
            ..State::default()
        })?;
        self.record_routes(&BTreeSet::new())?;
        match fs::remove_file(&self.engine_path) {
            Ok(()) => FileSync::parent(&self.engine_path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Publish the binding only after stale state is fully retired, so restart can retry cleanup.
    #[cfg(target_os = "linux")]
    pub(crate) fn record_enrolment(
        &self,
        parent: &Path,
        machine: [u8; 32],
        enrolment: crate::enrolment::Enrolment,
    ) -> io::Result<()> {
        let _writer = lock_mesh_store_writer(parent, &self.directory_lease)?;
        let record = EnrolmentRecord {
            machine: Some(machine),
            enrolment,
        };
        write_public(
            &parent.join(ENROLMENT_FILE),
            &serde_json::to_vec(&record).map_err(io::Error::other)?,
        )
    }

    /// Open the shared journal beside the Mac public snapshot without decoding that platform's state.
    ///
    /// Mac and Linux use the same durable rotation files, while their public snapshots have
    /// different schemas. The Mac constructor binds the shared store to `mesh-wireguard.key`.
    /// # Errors
    /// Refuses an unsafe state directory or key-file temporary.
    #[cfg(target_os = "macos")]
    pub(crate) fn open_for_macos(parent: &Path) -> io::Result<Self> {
        let metadata = fs::symlink_metadata(parent)?;
        if !metadata.is_dir()
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.mode() & 0o777 != 0o700
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let directory_lease = lock_mesh_directory_shared(parent)?;
        let key_path = parent.join(crate::macos_key::KEY_FILE);
        let rotation_path = parent.join("mesh-key-rotation.bin");
        sweep_private_temporaries(&key_path, &directory_lease)?;
        sweep_rotation_temporaries(&rotation_path, &directory_lease)?;
        let route_body =
            serde_json::to_vec(&BTreeSet::<IpAddr>::new()).map_err(io::Error::other)?;
        Ok(Self {
            directory_lease,
            path: parent.join("mesh-public.json"),
            route_path: parent.join("mesh-routes.json"),
            interface_path: parent.join("mesh-interface.json"),
            rotation_path,
            listen_port_path: parent.join("mesh-listen-port.json"),
            key_path,
            authority_path: parent.join(AUTHORITY_FILE),
            route_body: Mutex::new(route_body),
        })
    }
    /// Read only the public host addresses recorded before kernel mutation.
    /// # Errors
    /// Refuses a poisoned cache or invalid journal without changing kernel state.
    pub fn route_inventory(&self) -> io::Result<BTreeSet<IpAddr>> {
        let body = self.route_body.lock().map_err(|_| io::ErrorKind::Other)?;
        serde_json::from_slice(&body).map_err(io::Error::other)
    }
    /// Record the public key this installation owns or is about to create.
    ///
    /// Initial creation writes before the kernel object exists, so every
    /// interface this installation made is named here. Rotation updates this
    /// marker only after the kernel accepts the candidate key. The fixed
    /// interface name and component marker are shared by every infraternal
    /// agent on a machine (the server's embedded one joins the same mesh);
    /// only this random key tells this installation's interface apart (#235).
    /// # Errors
    /// Uses the same private-file checks and atomic durable writer as `save`.
    pub fn record_interface(&self, key: &crate::policy::model::PublicKey) -> io::Result<()> {
        let _writer = lock_mesh_store_writer(
            self.interface_path
                .parent()
                .ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        write_public(
            &self.interface_path,
            &serde_json::to_vec(key).map_err(io::Error::other)?,
        )
    }
    /// The key of the interface this installation last created, if any.
    /// # Errors
    /// Refuses an unsafe or malformed record.
    pub fn recorded_interface(&self) -> io::Result<Option<crate::policy::model::PublicKey>> {
        read_public(&self.interface_path)
    }

    /// Persist a candidate key and interface identity as one journal-authorized store operation.
    ///
    /// The interface record is written first. During either half of the update, the open journal
    /// proves both possible identities and startup completes the operation before opening a link.
    /// # Errors
    /// Refuses a stale operation or a candidate that is not the journaled private key.
    #[cfg(target_os = "macos")]
    pub(crate) fn record_rotation_identity(
        &self,
        operation_id: &str,
        sequence: u64,
        private_key: &[u8],
        public_key: &crate::policy::model::PublicKey,
    ) -> io::Result<()> {
        let rotation = self.rotation_secret()?.ok_or(io::ErrorKind::NotFound)?;
        let candidate_private = Zeroizing::new(rotation.candidate);
        let candidate_secret = gotatun::x25519::StaticSecret::from(*candidate_private);
        let candidate_public = crate::policy::model::PublicKey(
            *gotatun::x25519::PublicKey::from(&candidate_secret).as_bytes(),
        );
        if rotation.operation_id != operation_id
            || rotation.sequence != sequence
            || !rotation.commit_requested
            || rotation.completed
            || private_key != &candidate_private[..]
            || candidate_public != *public_key
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.record_interface(public_key)?;
        #[cfg(all(test, target_os = "macos"))]
        crate::macos_node::rotation_crash_checkpoint("rotation_interface_recorded");
        self.replace_private_key(private_key)?;
        #[cfg(all(test, target_os = "macos"))]
        crate::macos_node::rotation_crash_checkpoint("rotation_private_key_saved");
        Ok(())
    }

    /// Remove only the rotation journal after its live key has been settled.
    ///
    /// An authority replacement abandons the previous server's sequence space but must keep the
    /// interface ownership marker and selected private key. The directory lock prevents removal
    /// from racing a journal writer, and the parent sync makes retirement durable.
    /// # Errors
    /// Refuses unsafe journal files and reports failed removal or directory syncs.
    pub(crate) fn discard_rotation_journal(&self) -> io::Result<()> {
        use std::os::unix::fs::MetadataExt;

        let parent = self
            .rotation_path
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let _writer = lock_mesh_store_writer(parent, &self.directory_lease)?;
        sweep_rotation_temporaries_locked(&self.rotation_path)?;
        match fs::symlink_metadata(&self.rotation_path) {
            Ok(metadata)
                if metadata.is_file()
                    && metadata.uid() == nix::unistd::Uid::effective().as_raw()
                    && metadata.nlink() == 1
                    && metadata.mode() & 0o777 == 0o600 =>
            {
                fs::remove_file(&self.rotation_path)?;
                FileSync::parent(&self.rotation_path)
            }
            Ok(_) => Err(io::ErrorKind::PermissionDenied.into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Remove the saved interface identity and rotation journal when this node forgets or retires its mesh identity.
    ///
    /// Call after the engine has stopped; `remove_private_key` separately retires its key file.
    /// # Errors
    /// Refuses unsafe records and reports failed removals or directory syncs.
    pub(crate) fn discard_rotation_state(&self) -> io::Result<()> {
        let _writer = lock_mesh_store_writer(
            self.rotation_path
                .parent()
                .ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        let mut removed = false;
        for path in [&self.rotation_path, &self.interface_path] {
            match fs::symlink_metadata(path) {
                Ok(metadata)
                    if metadata.is_file()
                        && metadata.uid() == nix::unistd::Uid::effective().as_raw()
                        && metadata.nlink() == 1
                        && metadata.mode() & 0o777 == 0o600 =>
                {
                    fs::remove_file(path)?;
                    removed = true;
                }
                Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        if removed {
            FileSync::parent(&self.rotation_path)?;
        }
        Ok(())
    }

    /// Read a pending key pair or completed-operation marker from a private, no-follow file.
    /// # Errors
    /// Refuses unsafe ownership, modes, lengths, operation IDs or key-state encodings.
    pub(crate) fn rotation_secret(&self) -> io::Result<Option<RotationSecret>> {
        use std::os::unix::fs::MetadataExt;
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&self.rotation_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != nix::unistd::Uid::effective().as_raw()
            || metadata.nlink() != 1
            || metadata.mode() & 0o777 != 0o600
            || metadata.len() != u64::try_from(RotationSecret::RECORD_BYTES).unwrap_or(u64::MAX)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(RotationSecret::RECORD_BYTES));
        file.read_to_end(&mut bytes)?;
        RotationSecret::decode_record(&bytes).map(Some)
    }
    /// Durably replace pending keys or a finished marker before the server publishes a candidate.
    /// # Errors
    /// Refuses malformed state, unsafe paths or failed fsync/rename.
    pub(crate) fn save_rotation_secret(&self, state: &RotationSecret) -> io::Result<()> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let bytes = state.encode_record()?;
        let parent = self
            .rotation_path
            .parent()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let _writer = lock_mesh_store_writer(parent, &self.directory_lease)?;
        if let Ok(metadata) = fs::symlink_metadata(&self.rotation_path)
            && (!metadata.is_file()
                || metadata.uid() != nix::unistd::Uid::effective().as_raw()
                || metadata.nlink() != 1
                || metadata.mode() & 0o777 != 0o600)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_nanos();
        let temporary = self.rotation_path.with_extension(format!(
            "{}.{}.{ROTATION_TEMP_SUFFIX}",
            std::process::id(),
            nonce
        ));
        // Keep the stable writer lock through cleanup and replacement so a concurrent writer
        // never sweeps another process's live journal temporary.
        sweep_rotation_temporaries_locked(&self.rotation_path)?;
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&temporary)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.rotation_path)?;
            fs::File::open(
                self.rotation_path
                    .parent()
                    .ok_or(io::ErrorKind::InvalidInput)?,
            )?
            .sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
    /// Prove that a replacement snapshot still names this journal's exact operation.
    /// Missing or different operations retire the journal through the ordinary authority fence.
    /// # Errors
    /// Refuses an unsafe or malformed journal instead of guessing at continuity.
    pub(crate) fn rotation_matches(
        &self,
        operation: Option<&crate::dataplane::RotationContinuation>,
    ) -> io::Result<bool> {
        let Some(operation) = operation else {
            return Ok(false);
        };
        Ok(self.rotation_secret()?.is_some_and(|state| {
            state.operation_id == operation.operation_id && state.sequence == operation.sequence
        }))
    }
    /// Retire the predecessor private bytes and keep its public key in the retry marker.
    /// # Errors
    /// Refuses a stale operation or a failed atomic durable replacement.
    pub(crate) fn complete_rotation_secret(
        &self,
        operation_id: &str,
        sequence: u64,
    ) -> io::Result<()> {
        let mut state = self.rotation_secret()?.ok_or(io::ErrorKind::NotFound)?;
        if state.operation_id != operation_id || state.sequence != sequence {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if state.completed {
            return Ok(());
        }
        if !state.commit_requested {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let predecessor_public = rotation_public_key(&state.previous)?;
        state.previous.zeroize();
        state.previous.copy_from_slice(&predecessor_public.0);
        state.completed = true;
        self.save_rotation_secret(&state)
    }
    /// Record that this node's state belongs to the `GotaTun` engine, separately from the legacy
    /// accepted snapshot. `GotaTun` is the only engine (owner, 2026-12-05, #260): the record is
    /// part of the ownership proof for the persisted TUN, so a start writes it before it creates
    /// or adopts a link. Writing it also replaces a record of the removed kernel engine.
    /// # Errors
    /// Refuses unsafe state files and reports durable-write failures.
    #[cfg(target_os = "linux")]
    pub(crate) fn record_engine(&self) -> io::Result<()> {
        let _writer = lock_mesh_store_writer(
            self.engine_path
                .parent()
                .ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        write_public(&self.engine_path, ENGINE_RECORD)
    }
    /// What the engine record says: `None` when this node never recorded one, `Some(true)` for
    /// `GotaTun`, and `Some(false)` for the removed kernel engine (owner, 2026-12-05, #260).
    ///
    /// A kernel record is not an error: such a node starts on `GotaTun`, and its next start
    /// rewrites the record (see [`Store::record_engine`]). Until then it proves no TUN, because
    /// a kernel node never had a `GotaTun` link.
    /// # Errors
    /// Refuses unsafe metadata and values no engine ever wrote.
    #[cfg(target_os = "linux")]
    pub(crate) fn recorded_engine(&self) -> io::Result<Option<bool>> {
        match read_public::<String>(&self.engine_path)?.as_deref() {
            None => Ok(None),
            Some("gotatun") => Ok(Some(true)),
            Some("kernel") => Ok(Some(false)),
            Some(_) => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    /// Remember the automatic listener choice outside the public peer snapshot.
    ///
    /// The record keeps the default port stable and lets a node reuse an ephemeral fallback
    /// after the default was occupied. Explicit environment overrides still win on each start;
    /// callers record the standard port after a successful override so removing it resets to the
    /// product default.
    /// # Errors
    /// Rejects zero and the reserved kernel `WireGuard` port, or reports an unsafe state file.
    pub(crate) fn record_listen_port(&self, port: u16) -> io::Result<()> {
        if port == 0 || port == 51_820 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let body = serde_json::to_vec(&port).map_err(io::Error::other)?;
        // Every start records the port it already has; leave an unchanged record alone (#221).
        // Only this record and the Mac snapshot skip: the Linux journal and snapshot saves keep
        // their write-always shape, which the failure-injection tests rely on.
        if existing_matches(&self.listen_port_path, &body) {
            return Ok(());
        }
        write_public(&self.listen_port_path, &body)
    }

    /// Save the networks this node advertises (D197 M3), replacing the previous list.
    ///
    /// The list is sorted and free of duplicates, so the file only changes when the set does.
    /// An empty list removes nothing else: approvals live on the server, and a network the node
    /// stops advertising simply stops being routed.
    /// # Errors
    /// Reports an unsafe state file or a failed write.
    #[cfg(target_os = "linux")]
    pub(crate) fn record_advertised_routes(
        &self,
        networks: &BTreeSet<crate::policy::networks::Network>,
    ) -> io::Result<()> {
        let body = serde_json::to_vec(networks).map_err(io::Error::other)?;
        if existing_matches(&self.advertised_path, &body) {
            return Ok(());
        }
        write_public(&self.advertised_path, &body)
    }

    /// The networks this node advertises; empty when it never advertised any.
    /// # Errors
    /// Rejects a malformed or non-canonical list and unsafe state-file metadata.
    #[cfg(target_os = "linux")]
    pub(crate) fn advertised_routes(
        &self,
    ) -> io::Result<BTreeSet<crate::policy::networks::Network>> {
        Ok(read_public(&self.advertised_path)?.unwrap_or_default())
    }

    /// Record whether this node owes the host turning IPv4 forwarding off again (D197 M3).
    /// # Errors
    /// Reports an unsafe state file or a failed write or removal.
    #[cfg(target_os = "linux")]
    pub(crate) fn record_ip_forward_owed(&self, owed: bool) -> io::Result<()> {
        if owed {
            let body = serde_json::to_vec(&true).map_err(io::Error::other)?;
            if existing_matches(&self.ip_forward_path, &body) {
                return Ok(());
            }
            return write_public(&self.ip_forward_path, &body);
        }
        match std::fs::remove_file(&self.ip_forward_path) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Whether this node turned IPv4 forwarding on and has not turned it off yet.
    /// # Errors
    /// Rejects a malformed record and unsafe state-file metadata.
    #[cfg(target_os = "linux")]
    pub(crate) fn ip_forward_owed(&self) -> io::Result<bool> {
        Ok(read_public::<bool>(&self.ip_forward_path)?.unwrap_or(false))
    }

    /// Read the saved automatic listener choice, if this node has started before.
    /// # Errors
    /// Rejects malformed or reserved values and unsafe state-file metadata.
    pub(crate) fn recorded_listen_port(&self) -> io::Result<Option<u16>> {
        let port = read_public(&self.listen_port_path)?;
        if port.is_some_and(|port| port == 0 || port == 51_820) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Ok(port)
    }

    /// Create a durable private key file without replacing an existing identity.
    /// The bytes never enter the public state snapshot or a log.
    /// # Errors
    /// Refuses malformed key sizes, existing files and unsafe directory state.
    pub fn write_private_key(&self, key: &[u8]) -> io::Result<()> {
        if key.len() != 32 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let _writer = lock_mesh_store_writer(
            self.key_path.parent().ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        if self.key_path.exists() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        write_private(&self.key_path, key)
    }
    /// Atomically replace the private key after the rotation journal authorizes the candidate.
    ///
    /// The directory lock keeps temporary-file cleanup and another local writer from racing this
    /// replacement. The file and parent directory are synced before success is returned.
    /// # Errors
    /// Refuses malformed keys, unsafe existing files and failed durable replacements.
    pub(crate) fn replace_private_key(&self, key: &[u8]) -> io::Result<()> {
        if key.len() != 32 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let parent = self.key_path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let _writer = lock_mesh_store_writer(parent, &self.directory_lease)?;
        if self
            .read_private_key()?
            .is_some_and(|current| current.as_slice() == key)
        {
            return Ok(());
        }
        let temporary = self
            .key_path
            .with_extension(format!("{}.new", std::process::id()));
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(nix::libc::O_NOFOLLOW)
                .open(&temporary)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            file.write_all(key)?;
            file.sync_all()?;
            fs::rename(&temporary, &self.key_path)?;
            FileSync::parent(&self.key_path)
        })();
        if result.is_err() {
            let _ = fs::remove_file(temporary);
        }
        result
    }
    /// Read the private key through a checked no-follow descriptor.
    /// # Errors
    /// Refuses a file of another kind, owner, link count or mode, and non-32-byte data, each
    /// with a [`KeyFileRefused`] inside. A link at the name fails the no-follow open; that and
    /// every other error is a failure to read the file.
    pub fn read_private_key(&self) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
        match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&self.key_path)
        {
            Ok(mut file) => {
                let metadata = file.metadata()?;
                if !metadata.is_file()
                    || metadata.uid() != nix::unistd::Uid::effective().as_raw()
                    || metadata.nlink() != 1
                    || metadata.mode() & 0o777 != 0o600
                    || metadata.len() != 32
                {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        KeyFileRefused("the mesh private key is not a private 32-byte key file"),
                    ));
                }
                let mut key = Zeroizing::new(Vec::with_capacity(32));
                file.read_to_end(&mut key)?;
                if key.len() != 32 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        KeyFileRefused("the mesh private key is not 32 bytes"),
                    ));
                }
                Ok(Some(key))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
    /// The `WireGuard` public key of the stored private key, or `None` before one exists. The
    /// host's roster record names this key (U5, #801).
    /// # Errors
    /// The same refusals as [`Self::read_private_key`].
    pub fn public_key(&self) -> io::Result<Option<crate::policy::model::PublicKey>> {
        self.read_private_key()?
            .map(|key| rotation_public_key(&key))
            .transpose()
    }
    /// Remove the private key only after the owned userspace engine has stopped.
    /// # Errors
    /// Refuses unsafe key files and reports durable directory failures.
    pub fn remove_private_key(&self) -> io::Result<()> {
        let _writer = lock_mesh_store_writer(
            self.key_path.parent().ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        if self.read_private_key()?.is_none() {
            return Ok(());
        }
        fs::remove_file(&self.key_path)?;
        FileSync::parent(&self.key_path)
    }
    /// Persist route ownership separately from accepting an in-flight config.
    /// # Errors
    /// Uses the same private-file checks and atomic durable writer as `save`.
    pub fn record_routes(&self, routes: &BTreeSet<IpAddr>) -> io::Result<()> {
        let body = serde_json::to_vec(routes).map_err(io::Error::other)?;
        let _writer = lock_mesh_store_writer(
            self.route_path
                .parent()
                .ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        let mut previous = self.route_body.lock().map_err(|_| io::ErrorKind::Other)?;
        if *previous != body {
            write_public(&self.route_path, &body)?;
            *previous = body;
        }
        Ok(())
    }
    /// Prove a same-version binding advance from an accepted `GotaTun` predecessor to its candidate.
    ///
    /// Restart may finish applying an already committed identity while replaying the same public
    /// revision. The journal must select the candidate, and both the private key file and recorded
    /// interface identity must already name it. An open journal proves the snapshot's predecessor
    /// from its private key; a completed marker checks the retained predecessor public key, when
    /// present, and accepts no other snapshot binding.
    fn rotation_binding_advance_is_proven(
        &self,
        previous: crate::policy::model::PublicKey,
        candidate: crate::policy::model::PublicKey,
    ) -> io::Result<bool> {
        let Some(rotation) = self.rotation_secret()? else {
            return Ok(false);
        };
        if !rotation.commit_requested {
            return Ok(false);
        }
        let journal_candidate = rotation_public_key(&rotation.candidate)?;
        if candidate != journal_candidate {
            return Ok(false);
        }
        if !rotation.completed {
            let journal_previous = rotation_public_key(&rotation.previous)?;
            if previous != journal_previous {
                return Ok(false);
            }
        } else if !rotation.completed_binding_matches(previous, journal_candidate) {
            return Ok(false);
        }
        #[cfg(target_os = "linux")]
        if self.recorded_engine()? != Some(true) {
            return Ok(false);
        }
        if self.recorded_interface()? != Some(journal_candidate) {
            return Ok(false);
        }
        let Some(private_key) = self.read_private_key()? else {
            return Ok(false);
        };
        let private_public = rotation_public_key(&private_key)?;
        Ok(private_public == journal_candidate)
    }
    /// Atomically publish public intent and fsync the replacement and directory.
    /// # Errors
    /// Refuses stale/conflicting revisions or incomplete persistence; no existing
    /// temporary file is overwritten. Identical replay, legacy binding upgrades and journal-proven
    /// `GotaTun` binding advances retain their established semantics.
    pub fn save(&self, state: &State) -> io::Result<()> {
        self.save_checked(state, None, false)
    }

    /// Allow this host to persist the peer subset admitted by its verified roster.
    #[cfg(target_os = "linux")]
    pub(crate) fn set_peer_gate(&mut self, gate: Option<crate::peer_gate::PeerGate>) {
        self.peer_gate = gate;
    }

    /// Whether the local gate's projection and any stopped subnet serving explain
    /// every difference at this revision.
    #[cfg(target_os = "linux")]
    fn only_narrows_local_policy(&self, old: &Config, next: &Config) -> bool {
        if let Some(gate) = &self.peer_gate {
            let mut admitted = old.clone();
            if gate.filter_config(&mut admitted) {
                return crate::subnet_routes::only_stops_serving(&admitted, next);
            }
        }
        crate::subnet_routes::only_stops_serving(old, next)
    }
    /// Clear the separate Publish marker from this installation's validated mesh directory.
    /// # Errors
    /// Reports unsafe directory ownership, or a failed unlink or directory sync.
    pub(crate) fn clear_publish_assignment(&self) -> io::Result<()> {
        let directory = self.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let _writer = lock_mesh_store_writer(directory, &self.directory_lease)?;
        set_publish_assignment(directory, false)
    }

    /// Save a complete snapshot against the exact accepted config it replaces.
    ///
    /// This narrow compare-and-set permits a same-authority full snapshot to lower its revision,
    /// and permits the first full snapshot after an authority reset to complete at an equal
    /// revision. Ordinary saves keep the monotonic revision fence.
    /// # Errors
    /// Refuses a stale base, a changed authority, or an equal-revision conflict outside a reset.
    #[cfg(target_os = "linux")]
    pub(crate) fn save_full_snapshot(&self, state: &State, expected: &Config) -> io::Result<()> {
        self.save_checked(state, Some(expected), false)
    }
    /// Commits the exact deferred policy after the node verifies live DNS withdrawal.
    #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
    pub(crate) fn save_dns_reuse(&self, state: &State, expected: &Config) -> io::Result<()> {
        self.save_checked(state, Some(expected), true)
    }

    /// Commit an ordinary stable revision, writing only changed peer policies and names where a
    /// durable base exists. Whole snapshots still own version rewinds and authority transitions.
    #[cfg(target_os = "linux")]
    pub(crate) fn save_peer_revision(
        &self,
        previous: &Config,
        next: &Config,
        backend: Option<crate::firewall::Backend>,
    ) -> io::Result<()> {
        let state = || State {
            enabled: true,
            config: Some(next.clone()),
            authority_reset_pending: false,
            backend,
        };
        #[cfg(feature = "cutoff-measure")]
        let diff = crate::cutoff_measure::Stage::new(next.node, next.version, "journal_delta_diff");
        let change = Delta::between(previous, next);
        #[cfg(feature = "cutoff-measure")]
        drop(diff);
        let Some(change) = change else {
            return self.save(&state());
        };
        #[cfg(feature = "cutoff-measure")]
        let _write =
            crate::cutoff_measure::Stage::new(next.node, next.version, "journal_delta_write");
        let result = self.commit_peer_revision(previous, next, backend, &change, state);
        if result
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::FileTooLarge)
        {
            // Keep supporting full snapshots that exceed the append format's checkpoint bound.
            return self.save(&state());
        }
        result
    }

    /// Check the durable base and publish a record while no other Store can write it.
    #[cfg(target_os = "linux")]
    fn commit_peer_revision(
        &self,
        previous: &Config,
        next: &Config,
        backend: Option<crate::firewall::Backend>,
        change: &Delta,
        state: impl FnOnce() -> State,
    ) -> io::Result<()> {
        let writer = lock_mesh_store_writer(
            self.path.parent().ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        let mut cursor = self.delta_cursor.lock().map_err(|_| io::ErrorKind::Other)?;
        if let Some(active) = cursor.as_mut()
            && let Some(file) = delta::open(&self.delta_path, true)?
            && active.matches(&self.path, &file, previous.version, backend)?
        {
            return active.append(file, &self.delta_path, change, next.peers.len(), state);
        }

        // Another Store, an old binary or recovery may have written while this handle was open.
        // Recheck the exact accepted base before trusting a cursor from that file.
        let (disk, loaded) =
            read_journaled_state(&self.path, &self.authority_path, &self.delta_path)?;
        let Some(disk) = disk else {
            drop(cursor);
            drop(writer);
            return self.save(&state());
        };
        if disk.enabled
            && !disk.authority_reset_pending
            && disk.config.as_ref() == Some(next)
            && disk.backend == backend
        {
            *cursor = loaded;
            return Ok(());
        }
        if !disk.enabled || disk.authority_reset_pending || disk.config.as_ref() != Some(previous) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if disk.backend != backend {
            drop(cursor);
            drop(writer);
            return self.save(&state());
        }
        let active = if let Some(mut active) = loaded {
            let file = delta::open(&self.delta_path, true)?.ok_or(io::ErrorKind::InvalidData)?;
            active.append(file, &self.delta_path, change, next.peers.len(), state)?;
            active
        } else {
            delta::start(&self.path, &self.delta_path, &state())?
        };
        *cursor = Some(active);
        Ok(())
    }
    /// Validate revision ownership under the directory lock before replacing the public file.
    /// # Errors
    /// Reports a stale revision, a mismatched base, or a durable write failure.
    fn save_checked(
        &self,
        state: &State,
        full_snapshot_base: Option<&Config>,
        completing_dns: bool,
    ) -> io::Result<()> {
        if state.authority_reset_pending
            && state.config.as_ref().is_none_or(|config| {
                !config.peers.is_empty()
                    || config.default_policy != crate::dataplane::DefaultPolicy::Deny
            })
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Serialize revision checks and renames without upgrading this Store's shared directory
        // lease; migration takes the exclusive directory lock only after every Store closes.
        let _writer = lock_mesh_store_writer(
            self.path.parent().ok_or(io::ErrorKind::InvalidInput)?,
            &self.directory_lease,
        )?;
        // No-config intent carries no access revision. Avoid parsing the old file
        // so explicit off can replace unreadable retained state; peer-bearing and
        // full-snapshot writes still require a readable revision base.
        let previous = if state.config.is_none() && full_snapshot_base.is_none() {
            None
        } else {
            #[cfg(target_os = "linux")]
            let previous =
                read_journaled_state(&self.path, &self.authority_path, &self.delta_path)?.0;
            #[cfg(target_os = "macos")]
            let previous = read_legacy_state(&self.path, &self.authority_path)?;
            previous
        };
        #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
        let mut dns_completion = false;
        #[cfg(not(all(feature = "mesh-dns", target_os = "linux")))]
        let dns_completion = false;
        if let Some(expected) = full_snapshot_base {
            let previous = previous.as_ref().ok_or(io::ErrorKind::InvalidData)?;
            let old = previous.config.as_ref().ok_or(io::ErrorKind::InvalidData)?;
            let next = state.config.as_ref().ok_or(io::ErrorKind::InvalidData)?;
            let completes_reset = previous.authority_reset_pending
                && !state.authority_reset_pending
                && next.authority_epoch == old.authority_epoch;
            if completing_dns {
                #[cfg(all(feature = "mesh-dns", target_os = "linux"))]
                {
                    dns_completion = self
                        .pending_dns_handoff(Some(old))?
                        .is_some_and(|pending| pending.reuse.deferred.as_deref() == Some(next));
                }
                if !dns_completion {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            if old != expected
                || next.authority_epoch != old.authority_epoch
                || !(next.version < old.version || completes_reset || dns_completion)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        if let Some(next) = &state.config
            && let Some(previous) = previous.as_ref()
            && let Some(old) = previous.config.as_ref()
        {
            if next
                .authority_epoch
                .as_deref()
                .is_some_and(|epoch| !crate::dataplane::valid_authority_epoch(epoch))
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let same_authority = next.authority_epoch == old.authority_epoch;
            if !same_authority
                && (!next.peers.is_empty()
                    || next.default_policy != crate::dataplane::DefaultPolicy::Deny)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let authorized_reset_completion = full_snapshot_base == Some(old)
                && previous.authority_reset_pending
                && !state.authority_reset_pending;
            // A lower revision is accepted only by the exact-base replacement transaction above.
            if next.version < old.version && same_authority && full_snapshot_base != Some(old) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            // The local roster can withdraw peer keys and restart drops subnet
            // serving this host no longer advertises (#724). Both only remove access
            // from the already accepted revision.
            #[cfg(target_os = "linux")]
            let narrowed = next.version == old.version
                && same_authority
                && self.only_narrows_local_policy(old, next);
            #[cfg(not(target_os = "linux"))]
            let narrowed = false;
            if next.version == old.version
                && same_authority
                && !crate::dataplane::same_runtime_content(next, old)
                && !authorized_reset_completion
                && !dns_completion
                && !narrowed
            {
                // Equal-revision changes only normalize an enrollment binding or a journal-proven
                // GotaTun key advance; the revision itself never authorizes new policy.
                let binding_advance = match (old.local_key, next.local_key) {
                    (Some(previous), Some(candidate)) if previous != candidate => {
                        self.rotation_binding_advance_is_proven(previous, candidate)?
                    }
                    _ => false,
                };
                let legacy_binding = old.local_key.is_none() && next.local_key.is_some();
                if !binding_advance && !legacy_binding {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let mut bound = old.clone();
                bound.local_key = next.local_key;
                #[cfg(target_os = "linux")]
                let narrowed =
                    self.peer_gate.is_some() && self.only_narrows_local_policy(&bound, next);
                #[cfg(not(target_os = "linux"))]
                let narrowed = false;
                if &bound != next && !narrowed {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
        }
        #[cfg(feature = "cutoff-measure")]
        let encode = state.config.as_ref().map(|config| {
            crate::cutoff_measure::Stage::new(config.node, config.version, "journal_encode")
        });
        let (body, authority) = encode_state(state)?;
        #[cfg(feature = "cutoff-measure")]
        drop(encode);
        #[cfg(feature = "cutoff-measure")]
        let _write = state.config.as_ref().map(|config| {
            crate::cutoff_measure::Stage::new(config.node, config.version, "journal_write")
        });
        // The snapshot goes first: a stop before the authority record leaves the older record,
        // which restore honours only where it is safe (see [`merge_authority`]).
        write_public(&self.path, &body)?;
        write_authority(&self.authority_path, &authority)
    }
    /// Persist peer-free intent before fencing an authority at runtime.
    ///
    /// Atomic replacement is preferred. If that fails, the existing private snapshot is rewritten
    /// in place so a failed temporary-file write cannot make the retired peer copy restartable.
    /// A torn in-place write is invalid JSON and therefore fails closed at the next restore.
    /// # Errors
    /// Refuses snapshots that still carry peers and reports when neither safe write can complete.
    #[cfg(target_os = "linux")]
    pub(crate) fn save_retired(&self, state: &State) -> io::Result<()> {
        if state.authority_reset_pending && state.config.is_none()
            || state.config.as_ref().is_some_and(|config| {
                !config.peers.is_empty()
                    || config.default_policy != crate::dataplane::DefaultPolicy::Deny
            })
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (body, authority) = encode_state(state)?;
        if body.len() as u64 > MAX_PUBLIC_STATE_BYTES {
            return Err(io::ErrorKind::InvalidData.into());
        }
        match self.save(state) {
            Ok(()) => Ok(()),
            Err(atomic_error) => {
                write_public_in_place(&self.path, &body, &self.directory_lease).inspect_err(
                    |fallback_error| {
                        tracing::error!(
                            atomic_error_kind = ?atomic_error.kind(),
                            fallback_error_kind = ?fallback_error.kind(),
                            "atomic and in-place fail-closed mesh state writes both failed"
                        );
                    },
                )?;
                // The peer-free snapshot is the safety-critical write. Without the record, restore
                // keeps that peer-free state and waits for the server's next full snapshot.
                if let Err(error) = write_authority(&self.authority_path, &authority) {
                    tracing::warn!(
                        error_kind = ?error.kind(),
                        "mesh authority record not updated after an in-place fail-closed write"
                    );
                }
                Ok(())
            }
        }
    }
}

/// Derive a `GotaTun` public identity from a private key in the journal or key file.
///
/// This shared proof runs on Linux and macOS, where the kernel `WireGuard` adapter is not available
/// on both targets. `GotaTun` uses the same X25519 bytes on each platform.
/// # Errors
/// Returns `InvalidData` when the journal or private-key file does not contain exactly 32 bytes.
fn rotation_public_key(private_key: &[u8]) -> io::Result<crate::policy::model::PublicKey> {
    let private_bytes: [u8; 32] = private_key
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidData)?;
    let private_bytes = Zeroizing::new(private_bytes);
    let secret = gotatun::x25519::StaticSecret::from(*private_bytes);
    let public = gotatun::x25519::PublicKey::from(&secret);
    Ok(crate::policy::model::PublicKey(*public.as_bytes()))
}

/// File beside `mesh-public.json` that holds a node's authority metadata.
pub(crate) const AUTHORITY_FILE: &str = "mesh-authority.json";

/// Read the authority record, treating a missing, unreadable or malformed file as empty.
///
/// An empty record is always safe to act on (see [`AuthorityRecord`]), so a damaged file is
/// logged and skipped rather than blocking restore.
pub(crate) fn read_authority(path: &Path) -> AuthorityRecord {
    match read_public::<AuthorityRecord>(path) {
        Ok(record) => {
            let record = record.unwrap_or_default();
            if record
                .epoch
                .as_deref()
                .is_some_and(|epoch| !crate::dataplane::valid_authority_epoch(epoch))
            {
                tracing::warn!("mesh authority record ignored: its epoch is malformed");
                return AuthorityRecord::default();
            }
            record
        }
        Err(error) => {
            tracing::warn!(error_kind = ?error.kind(), "mesh authority record ignored: unreadable");
            AuthorityRecord::default()
        }
    }
}

/// Persist `record`, or remove the file when it is empty. Unchanged records are not rewritten,
/// so ordinary snapshot saves cost no extra fsync.
/// # Errors
/// Reports a failed durable write or removal.
pub(crate) fn write_authority(path: &Path, record: &AuthorityRecord) -> io::Result<()> {
    // A malformed file reads as empty; leaving it in place is harmless for the same reason.
    if read_authority(path) == *record {
        return Ok(());
    }
    if *record == AuthorityRecord::default() {
        return match fs::remove_file(path) {
            Ok(()) => fs::File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all(),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        };
    }
    write_public(path, &serde_json::to_vec(record).map_err(io::Error::other)?)
}

/// Read `mesh-public.json` and merge its authority record (see [`merge_authority`]).
/// # Errors
/// Reports an unsafe or unreadable snapshot file.
#[cfg(target_os = "macos")]
fn read_legacy_state(path: &Path, authority_path: &Path) -> io::Result<Option<State>> {
    let Some(mut state) = read_public::<State>(path)? else {
        return Ok(None);
    };
    merge_authority(
        state.config.as_mut(),
        &mut state.authority_reset_pending,
        read_authority(authority_path),
    );
    Ok(Some(state))
}

/// Restore the journal selected by a legacy snapshot, or read its safe fallback. The caller
/// holds the writer lock so neither file can transition while the two are being matched.
#[cfg(target_os = "linux")]
fn read_journaled_state(
    path: &Path,
    authority_path: &Path,
    journal_path: &Path,
) -> io::Result<(Option<State>, Option<delta::Cursor>)> {
    let Some((mut state, token)) = delta::read_anchor(path)? else {
        return Ok((None, None));
    };
    if let Some(token) = token
        && let Some(journal) = delta::open(journal_path, false)?
        && let Some((state, cursor)) = delta::replay(path, journal, token)?
    {
        return Ok((Some(state), Some(cursor)));
    }
    merge_authority(
        state.config.as_mut(),
        &mut state.authority_reset_pending,
        read_authority(authority_path),
    );
    Ok((Some(state), None))
}

/// Read an owned public state file without following links.
///
/// Both public files pass the same owner, mode, hard-link and no-follow checks. The checked open
/// descriptor is used for decoding so a path replacement cannot change which bytes are read.
/// # Errors
/// Refuses unsafe metadata, malformed JSON, or filesystem errors.
pub(crate) fn read_public<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
    {
        Ok(mut file) => {
            let meta = file.metadata()?;
            if !meta.is_file()
                || meta.uid() != nix::unistd::Uid::effective().as_raw()
                || meta.nlink() != 1
                || meta.mode() & 0o777 != 0o600
            {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            // Reuse the slice decoder already used for peer/access frames,
            // avoiding a second JSON specialization for public file input. Read
            // the checked descriptor so replacement cannot bypass no-follow or
            // ownership validation. These bytes contain no private key material.
            let mut body = Vec::new();
            file.read_to_end(&mut body)?;
            serde_json::from_slice(&body)
                .map(Some)
                .map_err(io::Error::other)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}
/// Reports whether `path` already holds exactly `body`, so the caller can skip the save.
///
/// A restart rewrites most public records with the bytes they already hold. Replacing the file
/// costs a temporary file, two fsyncs and a rename; on a Mac that is about 9 ms on every start
/// for no change (#221). An fsync of an unchanged file is also not free there: it waits for
/// whatever else the volume has dirty, about 4 ms in the trace, so this does not sync either.
///
/// What that gives up: the earlier save of these bytes returned only after its own syncs, or it
/// died part-way. If it died between the rename and the directory sync, a power cut before the
/// OS flushes could still bring back the older record. That is the same state a crash during
/// that earlier save leaves, which restore already recovers from, so no new state appears.
///
/// Only a file that is ours (owner, mode 0600, one link, no symlink) counts as equal; anything
/// else is replaced as before. `false` also covers missing and unreadable files.
pub(crate) fn existing_matches(path: &Path, body: &[u8]) -> bool {
    let Ok(mut file) = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)
    else {
        return false;
    };
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if !meta.is_file()
        || meta.uid() != nix::unistd::Uid::effective().as_raw()
        || meta.nlink() != 1
        || meta.mode() & 0o777 != 0o600
        || meta.len() != body.len() as u64
    {
        return false;
    }
    let mut current = Vec::with_capacity(body.len());
    file.read_to_end(&mut current).is_ok() && current == body
}

/// Atomically replace a public state file through a synced temporary file.
// Write the journal before kernel mutation and the accepted snapshot afterwards.
// A crash between writes can recover ownership from the journal, the accepted
// peer list and the retained kernel peer list; no cross-file atomicity is assumed.
pub(crate) fn write_public(path: &Path, body: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(format!("{}.new", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    let result = (|| {
        file.write_all(body)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        fs::File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

/// Check the small standalone Publish marker. It is a cache for status only.
pub(crate) fn publish_assigned(directory: &Path) -> bool {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(directory.join(infraternal_plugin_api::mesh_publish::FILE))
        .is_ok_and(|file| infraternal_plugin_api::mesh_publish::is_assigned(&file))
}

/// Durably record or clear Publish intent in the validated node directory.
/// # Errors
/// Returns a write, removal or directory sync failure so the coordinator can retry.
pub(crate) fn set_publish_assignment(directory: &Path, assigned: bool) -> io::Result<()> {
    use infraternal_plugin_api::mesh_publish::{ASSIGNED, FILE};
    let path = directory.join(FILE);
    if assigned {
        return write_public(&path, ASSIGNED);
    }
    match fs::remove_file(path) {
        Ok(()) => fs::File::open(directory)?.sync_all(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Overwrite an existing private public-state file after runtime peers are already fenced.
///
/// This is the last safe write when a directory rename fails: truncation can leave invalid JSON,
/// which restore rejects, but it cannot silently retain the old peer snapshot after a complete
/// write. The regular atomic writer remains the normal path.
/// # Errors
/// Refuses unsafe parent/file metadata, oversized state or failed durable writes.
#[cfg(target_os = "linux")]
fn write_public_in_place(
    path: &Path,
    body: &[u8],
    directory_lease: &nix::fcntl::Flock<fs::File>,
) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let metadata = fs::symlink_metadata(parent)?;
    if !metadata.is_dir()
        || metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if body.len() as u64 > MAX_PUBLIC_STATE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let _writer = lock_mesh_store_writer(parent, directory_lease)?;
    let mut file = OpenOptions::new()
        .write(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)?;
    let file_metadata = file.metadata()?;
    if !file_metadata.is_file()
        || file_metadata.uid() != nix::unistd::Uid::effective().as_raw()
        || file_metadata.nlink() != 1
        || file_metadata.mode() & 0o777 != 0o600
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    file.set_len(0)?;
    file.write_all(body)?;
    file.sync_all()?;
    FileSync::parent(path)
}

/// Save a private key through a synced 0600 temporary, without replacing an existing identity.
///
/// The temporary is hard-linked into place so a concurrent first key cannot be overwritten.
/// # Errors
/// Returns a temporary-file, link, write, sync, or directory-sync error.
fn write_private(path: &Path, key: &[u8]) -> io::Result<()> {
    let temporary = path.with_extension(format!("{}.new", std::process::id()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&temporary)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    let result = (|| {
        file.write_all(key)?;
        file.sync_all()?;
        fs::hard_link(&temporary, path)?;
        fs::remove_file(&temporary)?;
        FileSync::parent(path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

/// Remove the `<key>.<pid>.new` files that a stop between `create_new` and the cleanup in
/// `write_private` leaves behind. Each holds a copy of the key, and nothing else ever removes
/// one (#260 J143 P3-3). This holds the directory lock that `write_private_key` holds, so it
/// never removes a live writer's file.
fn sweep_private_temporaries(
    key_path: &Path,
    directory_lease: &nix::fcntl::Flock<fs::File>,
) -> io::Result<()> {
    let parent = key_path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let prefix = format!(
        "{}.",
        key_path
            .file_name()
            .and_then(|name| name.to_str())
            .ok_or(io::ErrorKind::InvalidInput)?
    );
    let _writer = lock_mesh_store_writer(parent, directory_lease)?;
    let mut removed = false;
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let name = entry.file_name();
        let is_temporary = name
            .to_str()
            .and_then(|name| name.strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.strip_suffix(".new"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|byte| byte.is_ascii_digit()));
        // The entry's own type: a symlink with this name is not followed, and not ours.
        if is_temporary && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        FileSync::parent(key_path)?;
    }
    Ok(())
}

/// Remove journal replacement files left by a stop before rename while holding the state-directory lock.
///
/// Only the numeric `<pid>.<nonce>.<version>.new` form is ours. A symlink or directory with that
/// name is left alone, and syncing the parent makes successful removals durable.
fn sweep_rotation_temporaries(
    rotation_path: &Path,
    directory_lease: &nix::fcntl::Flock<fs::File>,
) -> io::Result<()> {
    let parent = rotation_path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let _writer = lock_mesh_store_writer(parent, directory_lease)?;
    sweep_rotation_temporaries_locked(rotation_path)
}

/// Remove regular journal temporaries; the caller holds the exclusive parent-directory lock.
fn sweep_rotation_temporaries_locked(rotation_path: &Path) -> io::Result<()> {
    let parent = rotation_path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let stem = rotation_path
        .file_stem()
        .and_then(|name| name.to_str())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let prefix = format!("{stem}.");
    let mut removed = false;
    for entry in fs::read_dir(parent)? {
        let entry = entry?;
        let is_temporary = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(&prefix))
            .is_some_and(|rest| {
                let mut fields = rest.split('.');
                let pid = fields.next().unwrap_or_default();
                let nonce = fields.next().unwrap_or_default();
                let version = fields.next().unwrap_or_default();
                !pid.is_empty()
                    && !nonce.is_empty()
                    && !version.is_empty()
                    && [pid, nonce, version]
                        .iter()
                        .all(|value| value.bytes().all(|byte| byte.is_ascii_digit()))
                    && fields.next() == Some("new")
                    && fields.next().is_none()
            });
        // `file_type` does not follow symlinks; only interrupted regular-file writes belong here.
        if is_temporary && entry.file_type()?.is_file() {
            fs::remove_file(entry.path())?;
            removed = true;
        }
    }
    if removed {
        FileSync::parent(rotation_path)?;
    }
    Ok(())
}

struct FileSync;
impl FileSync {
    fn parent(path: &Path) -> io::Result<()> {
        fs::File::open(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?.sync_all()
    }
}

#[cfg(all(test, target_os = "linux"))]
pub(crate) mod tests {
    //! Provides isolated filesystem state for node persistence tests.
    #![allow(clippy::expect_used)]
    use super::*;
    use std::{
        collections::BTreeMap,
        os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink},
        sync::atomic::{AtomicU64, Ordering},
    };

    // Tests run concurrently; this counter keeps their temporary paths distinct.
    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

    pub(crate) struct Directory(pub(crate) PathBuf);
    impl Directory {
        /// Create a private fixture under the test's temporary directory.
        pub(crate) fn new() -> Self {
            Self::new_in(&std::env::temp_dir())
        }

        /// Create a private, automatically removed fixture on the specified filesystem.
        pub(crate) fn new_in(parent: &Path) -> Self {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("test clock")
                .as_nanos();
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = parent.join(format!(
                "infraternal-mesh-state-{}-{nonce}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("test directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("test mode");
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    /// Staging a new revision with the same binding preserves the accepted DNS alias.
    #[cfg(feature = "mesh-dns")]
    #[test]
    fn dns_journal_keeps_the_accepted_alias_until_the_same_binding_advances() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("open mesh store");
        let accepted: Config = serde_json::from_value(serde_json::json!({
            "node": 1, "version": 2, "name": "node", "dns_suffix": "internal",
            "addresses": {"ipv4":"10.254.0.3", "ipv6":"fd01::3"}, "default_policy":"Deny",
            "peers": {}
        }))
        .expect("accepted snapshot");
        let mut candidate = accepted.clone();
        candidate.version += 1;
        let alias = crate::policy::model::Addresses {
            ipv4: "10.254.0.2".parse().expect("IPv4 alias"),
            ipv6: "fd01::2".parse().expect("IPv6 alias"),
        };
        store
            .record_dns_handoff(
                None,
                &accepted,
                Some(alias),
                None,
                &crate::node_dns_reuse::Reuse::default(),
            )
            .expect("record accepted");
        store
            .record_dns_handoff(
                Some(&accepted),
                &candidate,
                None,
                None,
                &crate::node_dns_reuse::Reuse::default(),
            )
            .expect("stage candidate");
        assert_eq!(
            store
                .pending_dns_handoff(Some(&accepted))
                .expect("read accepted")
                .and_then(|entry| entry.old),
            Some(alias)
        );
        assert_eq!(
            store
                .pending_dns_handoff(Some(&candidate))
                .expect("read candidate")
                .expect("candidate entry")
                .old,
            None
        );
    }

    /// Keeps migration's exclusive directory lock out while a live store may write state.
    #[test]
    fn live_mesh_store_excludes_exclusive_migration_lock() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("open mesh store");
        let routes = BTreeSet::from(["10.254.0.2".parse().expect("route address")]);
        store
            .record_routes(&routes)
            .expect("a live store can write while holding its shared lease");
        store
            .write_private_key(&[0x5a; 32])
            .expect("a live store can persist a private key");
        assert_eq!(store.route_inventory().expect("route cache"), routes);
        store
            .remove_private_key()
            .expect("a live store can retire a private key");
        let directory_fd = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
            .open(&directory.0)
            .expect("open mesh directory for migration lock");

        assert!(
            nix::fcntl::Flock::lock(directory_fd, nix::fcntl::FlockArg::LockExclusiveNonblock)
                .is_err(),
            "migration must wait while a live mesh store can write its files"
        );

        drop(store);
        let directory_fd = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
            .open(&directory.0)
            .expect("reopen mesh directory after store exit");
        let _migration_lock =
            nix::fcntl::Flock::lock(directory_fd, nix::fcntl::FlockArg::LockExclusiveNonblock)
                .expect("migration lock is released after the store closes");
    }

    /// Build a minimal accepted mesh view with one local identity binding.
    fn binding_state(local_key: crate::policy::model::PublicKey) -> State {
        State {
            enabled: true,
            authority_reset_pending: false,
            config: Some(Config {
                authority_epoch: None,
                rotation_operation: None,
                local_key: Some(local_key),
                server: None,
                node: crate::policy::model::NodeId(1),
                #[cfg(feature = "mesh-dns")]
                name: None,
                #[cfg(feature = "mesh-dns")]
                dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
                version: 7,
                addresses: crate::policy::model::Addresses {
                    ipv4: "10.254.0.1".parse().expect("IPv4"),
                    ipv6: "fd01::1".parse().expect("IPv6"),
                },
                default_policy: crate::dataplane::DefaultPolicy::Deny,
                exposure: None,
                peers: std::collections::BTreeMap::new(),
                #[cfg(feature = "mesh-dns")]
                peer_names: std::collections::BTreeMap::new(),
            }),
            #[cfg(target_os = "linux")]
            backend: Some(crate::firewall::Backend::Nft),
        }
    }

    /// The public snapshot shape the previous release reads with `deny_unknown_fields`
    /// (dev `966c52e07`, before authority epochs). A rollback (D295) must still parse it.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PreviousReleaseState {
        #[allow(dead_code)]
        enabled: bool,
        #[allow(dead_code)]
        config: Option<PreviousReleaseConfig>,
        #[allow(dead_code)]
        #[serde(default)]
        backend: Option<serde_json::Value>,
    }

    /// The previous release's `Config` fields; any other key makes it refuse the file.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct PreviousReleaseConfig {
        #[serde(default)]
        local_key: Option<serde_json::Value>,
        #[serde(default)]
        server: Option<serde_json::Value>,
        node: serde_json::Value,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        dns_suffix: Option<String>,
        version: u64,
        addresses: serde_json::Value,
        default_policy: serde_json::Value,
        #[serde(default)]
        exposure: Option<PreviousReleaseExposure>,
        peers: serde_json::Value,
        #[serde(default)]
        peer_names: Option<serde_json::Value>,
    }

    /// The previous release also decodes the exposure object's fields strictly.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct PreviousReleaseExposure {
        machine_name: String,
        dns_suffix: String,
    }

    /// A marked node must leave its public mesh snapshot readable on rollback (D295, #640).
    #[test]
    fn marked_publish_node_preserves_the_previous_release_snapshot() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("empty state");
        let mut state = binding_state(crate::policy::model::PublicKey([4; 32]));
        state.config.as_mut().expect("bound configuration").exposure =
            Some(crate::dataplane::ExposureIdentity {
                machine_name: "host-2".to_owned(),
                dns_suffix: "internal".to_owned(),
            });
        store.save(&state).expect("save ordinary mesh state");
        set_publish_assignment(&directory.0, true).expect("save the separate Publish marker");
        assert!(publish_assigned(&directory.0));
        let body = fs::read(&store.path).expect("read public snapshot");
        let previous = serde_json::from_slice::<PreviousReleaseState>(&body)
            .expect("previous release reads a marked node's snapshot");
        assert!(previous.config.expect("saved config").exposure.is_some());
    }

    /// #382 P2 (J418): a node that saved an authority epoch and a pending reset must leave a
    /// snapshot the previous release can parse, and must restore both values itself.
    #[test]
    fn authority_metadata_keeps_the_snapshot_readable_by_the_previous_release() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("empty state");
        let mut state = binding_state(crate::policy::model::PublicKey([4; 32]));
        let epoch = "00000000-0000-4000-8000-0000000002c1";
        if let Some(config) = state.config.as_mut() {
            config.authority_epoch = Some(epoch.to_owned());
        }
        state.authority_reset_pending = true;
        store
            .save_retired(&state)
            .expect("save fenced authority state");

        let body = fs::read(&store.path).expect("public snapshot");
        serde_json::from_slice::<PreviousReleaseState>(&body)
            .expect("the previous release parses the snapshot");

        let (_, restored) = Store::open(&directory.0).expect("restore");
        assert_eq!(
            restored
                .config
                .as_ref()
                .and_then(|config| config.authority_epoch.as_deref()),
            Some(epoch)
        );
        assert!(restored.authority_reset_pending);
    }

    /// A reset marker left over from before a later peer-bearing save is not applied to it,
    /// so a stop between the two files can never reopen as a reset over live peers.
    #[test]
    fn stale_reset_record_is_ignored_over_a_peer_bearing_snapshot() {
        let mut state = binding_state(crate::policy::model::PublicKey([5; 32]));
        let config = state.config.as_mut().expect("config");
        config.default_policy = crate::dataplane::DefaultPolicy::Allow;
        merge_authority(
            state.config.as_mut(),
            &mut state.authority_reset_pending,
            AuthorityRecord {
                epoch: Some("00000000-0000-4000-8000-0000000002c1".to_owned()),
                rotation_operation: None,
                reset_pending: true,
            },
        );
        assert!(!state.authority_reset_pending);
        assert_eq!(
            state
                .config
                .as_ref()
                .and_then(|config| config.authority_epoch.as_deref()),
            Some("00000000-0000-4000-8000-0000000002c1")
        );
    }

    /// Operation metadata stays out of the rollback snapshot but round-trips for exact-base saves.
    #[test]
    fn rotation_metadata_uses_the_authority_record_not_the_legacy_snapshot() {
        let mut state = binding_state(crate::policy::model::PublicKey([5; 32]));
        let operation = crate::dataplane::RotationContinuation {
            operation_id: "00000000-0000-4000-8000-000000000534".into(),
            sequence: 1,
        };
        state
            .config
            .as_mut()
            .expect("bound fixture snapshot")
            .rotation_operation = Some(operation.clone());
        let (body, record) = encode_state(&state).expect("encode the legacy snapshot");
        let json: serde_json::Value =
            serde_json::from_slice(&body).expect("decode the legacy snapshot");
        assert!(json["config"].get("rotation_operation").is_none());
        let mut restored: State =
            serde_json::from_slice(&body).expect("decode the legacy snapshot");
        merge_authority(
            restored.config.as_mut(),
            &mut restored.authority_reset_pending,
            record,
        );
        assert_eq!(
            restored
                .config
                .expect("restored fixture snapshot")
                .rotation_operation,
            Some(operation)
        );
    }

    /// A committed `GotaTun` journal authorizes persisting its candidate binding at the same revision.
    #[test]
    fn a_commit_journal_authorizes_the_same_version_gotatun_binding_advance() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let previous = [0x11; 32];
        let candidate = [0x22; 32];
        let previous_public = crate::wireguard::Key::from_private(&previous)
            .expect("previous key")
            .1;
        let candidate_public = crate::wireguard::Key::from_private(&candidate)
            .expect("candidate key")
            .1;
        store
            .save(&binding_state(previous_public))
            .expect("save the accepted predecessor binding");
        store
            .save_rotation_secret(&RotationSecret {
                operation_id: "00000000-0000-4000-8000-000000000367".to_owned(),
                sequence: 1,
                previous,
                candidate,
                commit_requested: true,
                completed: false,
            })
            .expect("durable commit intent");
        #[cfg(target_os = "linux")]
        store.record_engine().expect("record the userspace engine");
        store
            .record_interface(&candidate_public)
            .expect("record the candidate interface identity");
        store
            .write_private_key(&candidate)
            .expect("save the candidate private key");

        store
            .save(&binding_state(candidate_public))
            .expect("journal-proven binding advance at the same config revision");

        let (_, restored) = Store::open(&directory.0).expect("restore candidate binding");
        assert_eq!(
            restored.config.and_then(|config| config.local_key),
            Some(candidate_public),
            "the candidate binding is durable after snapshot replacement"
        );
    }

    /// A completed journal still authorizes normalizing a snapshot that retained its old binding.
    #[test]
    fn a_completed_journal_authorizes_normalizing_a_stale_gotatun_binding() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let operation_id = "00000000-0000-4000-8000-000000000367";
        let previous = [0x11; 32];
        let candidate = [0x22; 32];
        let previous_public = crate::wireguard::Key::from_private(&previous)
            .expect("previous key")
            .1;
        let candidate_public = crate::wireguard::Key::from_private(&candidate)
            .expect("candidate key")
            .1;
        store
            .save(&binding_state(previous_public))
            .expect("save the accepted predecessor binding");
        store
            .save_rotation_secret(&RotationSecret {
                operation_id: operation_id.to_owned(),
                sequence: 1,
                previous,
                candidate,
                commit_requested: true,
                completed: false,
            })
            .expect("durable commit intent");
        #[cfg(target_os = "linux")]
        store.record_engine().expect("record the userspace engine");
        store
            .record_interface(&candidate_public)
            .expect("record the candidate interface identity");
        store
            .write_private_key(&candidate)
            .expect("save the candidate private key");
        store
            .complete_rotation_secret(operation_id, 1)
            .expect("retire the predecessor before snapshot normalization");

        store
            .save(&binding_state(candidate_public))
            .expect("normalize the stale binding after finish");
    }

    /// A completed marker cannot authorize replacing an unrelated predecessor binding.
    #[test]
    fn a_completed_journal_refuses_an_unrelated_predecessor_binding() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let operation_id = "00000000-0000-4000-8000-000000000367";
        let previous = [0x11; 32];
        let candidate = [0x22; 32];
        let unrelated = [0x33; 32];
        let candidate_public = crate::wireguard::Key::from_private(&candidate)
            .expect("candidate key")
            .1;
        let unrelated_public = crate::wireguard::Key::from_private(&unrelated)
            .expect("unrelated key")
            .1;
        store
            .save(&binding_state(unrelated_public))
            .expect("save the unrelated old binding");
        store
            .save_rotation_secret(&RotationSecret {
                operation_id: operation_id.to_owned(),
                sequence: 1,
                previous,
                candidate,
                commit_requested: true,
                completed: false,
            })
            .expect("durable commit intent");
        #[cfg(target_os = "linux")]
        store.record_engine().expect("record the userspace engine");
        store
            .record_interface(&candidate_public)
            .expect("record the candidate interface identity");
        store
            .write_private_key(&candidate)
            .expect("save the candidate private key");
        store
            .complete_rotation_secret(operation_id, 1)
            .expect("finish the rotation");

        assert_eq!(
            store
                .save(&binding_state(candidate_public))
                .expect_err("an unrelated prior binding cannot advance after finish")
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// A same-revision binding cannot move to a key that the commit journal does not select.
    #[test]
    fn an_unproven_same_version_gotatun_binding_advance_is_refused() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let previous = [0x11; 32];
        let candidate = [0x22; 32];
        let unrelated = [0x33; 32];
        let previous_public = crate::wireguard::Key::from_private(&previous)
            .expect("previous key")
            .1;
        let candidate_public = crate::wireguard::Key::from_private(&candidate)
            .expect("candidate key")
            .1;
        let unrelated_public = crate::wireguard::Key::from_private(&unrelated)
            .expect("unrelated key")
            .1;
        store
            .save(&binding_state(previous_public))
            .expect("save the accepted predecessor binding");
        store
            .save_rotation_secret(&RotationSecret {
                operation_id: "00000000-0000-4000-8000-000000000367".to_owned(),
                sequence: 1,
                previous,
                candidate,
                commit_requested: true,
                completed: false,
            })
            .expect("durable commit intent");
        #[cfg(target_os = "linux")]
        store.record_engine().expect("record the userspace engine");
        store
            .record_interface(&candidate_public)
            .expect("record the candidate interface identity");
        store
            .write_private_key(&candidate)
            .expect("save the candidate private key");

        assert_eq!(
            store
                .save(&binding_state(unrelated_public))
                .expect_err("an unrelated key cannot replace the accepted binding")
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    /// Explicitly disabled state survives restart without persisting private keys.
    #[test]
    fn explicit_off_survives_restart_and_snapshot_contains_only_public_fields() {
        let directory = Directory::new();
        let (store, initial) = Store::open(&directory.0).expect("initial state");
        assert!(initial.enabled);
        store
            .save(&State {
                enabled: false,
                config: None,
                authority_reset_pending: false,
                backend: Some(crate::firewall::Backend::Nft),
            })
            .expect("save");
        let (_, restored) = Store::open(&directory.0).expect("restore");
        assert!(!restored.enabled);
        let value: serde_json::Value =
            serde_json::from_slice(&fs::read(&store.path).expect("public file"))
                .expect("public JSON");
        assert_eq!(value.as_object().expect("object").len(), 3);
        assert_eq!(
            fs::metadata(&store.path).expect("mode").mode() & 0o777,
            0o600
        );
    }
    /// Ordinary persistence cannot move an accepted authority's revision backwards.
    #[test]
    fn ordinary_save_rejects_a_lower_same_authority_revision() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let mut config = Config {
            authority_epoch: Some("00000000-0000-4000-8000-000000000001".to_owned()),
            rotation_operation: None,
            local_key: None,
            server: Some(crate::policy::model::NodeId(1)),
            node: crate::policy::model::NodeId(2),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            version: 11,
            addresses: crate::policy::model::Addresses {
                ipv4: "10.254.0.2".parse().expect("IPv4"),
                ipv6: "fd01::2".parse().expect("IPv6"),
            },
            default_policy: crate::dataplane::DefaultPolicy::Deny,
            exposure: None,
            peers: BTreeMap::new(),
            #[cfg(feature = "mesh-dns")]
            peer_names: BTreeMap::new(),
        };
        store
            .save(&State {
                enabled: true,
                config: Some(config.clone()),
                authority_reset_pending: false,
                backend: None,
            })
            .expect("accepted snapshot");
        config.version = 2;

        let result = store.save(&State {
            enabled: true,
            config: Some(config),
            authority_reset_pending: false,
            backend: None,
        });

        assert_eq!(
            result
                .expect_err("ordinary save must keep its revision fence")
                .kind(),
            io::ErrorKind::InvalidData
        );
    }
    /// Finishing a rotation removes only the predecessor key, and finishing it again is harmless.
    #[test]
    fn completed_rotation_retires_only_the_predecessor_and_is_retryable() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let operation_id = "00000000-0000-4000-8000-000000000001";
        let previous = [0x11; 32];
        let previous_public =
            rotation_public_key(&previous).expect("derive predecessor public key");
        store
            .save_rotation_secret(&RotationSecret {
                operation_id: operation_id.to_owned(),
                sequence: 1,
                previous,
                candidate: [0x22; 32],
                commit_requested: true,
                completed: false,
            })
            .expect("candidate already active");

        store
            .complete_rotation_secret(operation_id, 1)
            .expect("retire predecessor");
        store
            .complete_rotation_secret(operation_id, 1)
            .expect("retry lost completion response");
        let completed = store
            .rotation_secret()
            .expect("read completed marker")
            .expect("completion marker retained");
        assert!(completed.completed);
        assert_eq!(completed.previous, previous_public.0);
        assert_eq!(completed.candidate, [0x22; 32]);
        let bytes = fs::read(&store.rotation_path).expect("private rotation record");
        assert!(!bytes.windows(32).any(|window| window == previous));
        assert!(bytes.windows(32).any(|window| window == previous_public.0));
        assert_eq!(
            fs::metadata(&store.rotation_path)
                .expect("private record mode")
                .mode()
                & 0o777,
            0o600
        );
    }

    /// A record of the removed kernel engine reads as such, not as an error, and the next
    /// `GotaTun` record replaces it with the open rotation journal kept (owner, 2026-12-05, #260).
    #[test]
    fn kernel_engine_record_reads_as_removed_and_is_replaced() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let operation_id = "00000000-0000-4000-8000-000000000367";
        store
            .save_rotation_secret(&RotationSecret {
                operation_id: operation_id.to_owned(),
                sequence: 1,
                previous: [0x11; 32],
                candidate: [0x22; 32],
                commit_requested: false,
                completed: false,
            })
            .expect("prepared journal");
        write_public(&store.engine_path, br#""kernel""#).expect("an older kernel record");
        assert_eq!(
            store.recorded_engine().expect("read kernel record"),
            Some(false)
        );
        store.record_engine().expect("record GotaTun");
        assert_eq!(store.recorded_engine().expect("read record"), Some(true));
        let carried = store
            .rotation_secret()
            .expect("read journal after the record changed")
            .expect("GotaTun keeps the pending operation");
        assert_eq!(carried.operation_id, operation_id);
        write_public(&store.engine_path, br#""other""#).expect("an unknown record");
        assert_eq!(
            store.recorded_engine().map_err(|error| error.kind()),
            Err(io::ErrorKind::InvalidData)
        );
    }

    /// A stop inside `write_private` leaves `mesh-private-key.<pid>.new` holding the key. Opening
    /// the store removes it and nothing else (#260 J143 P3-3).
    #[test]
    fn open_sweeps_stray_private_key_temporaries_only() {
        let directory = Directory::new();
        let stray = directory.0.join("mesh-private-key.4242.new");
        fs::write(&stray, [7_u8; 32]).expect("stray key copy");
        let kept = [
            "mesh-private-key.new",
            "mesh-private-key.x1.new",
            "mesh-public.4242.new",
        ];
        for name in kept {
            fs::write(directory.0.join(name), b"x").expect("unrelated file");
        }
        symlink(&stray, directory.0.join("mesh-private-key.99.new")).expect("symlink");
        let (store, _) = Store::open(&directory.0).expect("open");
        assert!(!stray.exists(), "the stray key copy is removed");
        for name in kept {
            assert!(directory.0.join(name).exists(), "{name} stays");
        }
        assert!(
            fs::symlink_metadata(directory.0.join("mesh-private-key.99.new")).is_ok(),
            "a symlink is never followed or removed"
        );
        store.write_private_key(&[9; 32]).expect("key");
        drop(Store::open(&directory.0).expect("reopen"));
        assert_eq!(
            store
                .read_private_key()
                .expect("read")
                .expect("key")
                .as_slice(),
            &[9; 32],
            "the key itself is never swept"
        );
    }

    /// A killed journal replacement may leave both private keys in a temporary that startup must sweep.
    #[test]
    fn j356_open_sweeps_rotation_journal_temporaries() {
        let directory = Directory::new();
        drop(Store::open(&directory.0).expect("initial state"));
        let temporary = directory
            .0
            .join("mesh-key-rotation.4242.1762500000000000000.49.new");
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .expect("temporary");
            file.write_all(&[0x5a; 117])
                .expect("write journal-shaped bytes");
        }
        let unrelated = directory
            .0
            .join("mesh-key-rotation.4242.not-a-nonce.49.new");
        fs::write(&unrelated, b"keep").expect("unrelated file");
        let temporary_link = directory
            .0
            .join("mesh-key-rotation.99.1762500000000000001.49.new");
        symlink(&temporary, &temporary_link).expect("temporary symlink");

        drop(Store::open(&directory.0).expect("reopen after interrupted write"));

        assert!(
            !temporary.exists(),
            "journal temporary with both keys survives restart"
        );
        assert!(
            unrelated.exists(),
            "a nonnumeric nonce is not a journal temporary"
        );
        assert!(
            fs::symlink_metadata(&temporary_link).is_ok(),
            "a symlink matching the temporary name is never followed or removed"
        );
    }

    /// Every journal replacement sweeps an older crash-left temporary before it writes a new record.
    #[test]
    fn save_rotation_secret_sweeps_old_journal_temporaries() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let temporary = directory
            .0
            .join("mesh-key-rotation.4242.1762500000000000000.49.new");
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)
                .expect("temporary");
            file.write_all(&[0x5a; 117])
                .expect("write journal-shaped bytes");
        }

        store
            .save_rotation_secret(&RotationSecret {
                operation_id: "00000000-0000-4000-8000-000000000367".to_owned(),
                sequence: 1,
                previous: [0x11; 32],
                candidate: [0x22; 32],
                commit_requested: false,
                completed: false,
            })
            .expect("write prepared journal");

        assert!(
            !temporary.exists(),
            "a journal write leaves no older temporary"
        );
    }

    /// A `GotaTun` identity can be restored from its private file without weakening its mode.
    #[test]
    fn gotatun_private_key_round_trips_only_as_a_private_file() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let key = [0x5a; 32];

        store.write_private_key(&key).expect("persist engine key");
        let restored = store
            .read_private_key()
            .expect("read engine key")
            .expect("persisted engine key");
        assert_eq!(restored.as_slice(), key);
        assert_eq!(
            fs::metadata(&store.key_path)
                .expect("private key metadata")
                .mode()
                & 0o777,
            0o600
        );
        store.remove_private_key().expect("remove private key");
        assert!(store.read_private_key().expect("key removed").is_none());
    }

    /// Rotation replaces the old key atomically while keeping its restrictive file mode.
    #[test]
    fn replacing_a_private_key_is_durable_private_and_idempotent() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let previous = [0x31; 32];
        let candidate = [0x42; 32];
        store.write_private_key(&previous).expect("initial key");
        let abandoned = store.key_path.with_extension("4242.new");
        fs::write(&abandoned, [0x77; 32]).expect("simulate a stop before the replacement rename");
        drop(store);
        let (store, _) =
            Store::open(&directory.0).expect("reopen after the interrupted replacement");
        assert!(
            !abandoned.exists(),
            "restart removes the private temporary left by a stopped replacement"
        );
        store
            .replace_private_key(&candidate)
            .expect("replace with the journaled key");
        let bytes = store
            .read_private_key()
            .expect("read replacement")
            .expect("replacement exists");
        assert_eq!(bytes.as_slice(), &candidate);
        assert_eq!(
            fs::metadata(&store.key_path)
                .expect("replacement metadata")
                .mode()
                & 0o777,
            0o600
        );
        store
            .replace_private_key(&candidate)
            .expect("replaying the same replacement is harmless");
        assert!(
            fs::read_dir(&directory.0)
                .expect("list private state")
                .all(|entry| !entry
                    .expect("state entry")
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".new")),
            "no private temporary remains after a completed replacement"
        );
    }

    /// The engine record lives in its own file, so it survives a rewrite of the public snapshot.
    #[test]
    fn selected_engine_is_durable_outside_the_legacy_public_snapshot() {
        let directory = Directory::new();
        let (store, state) = Store::open(&directory.0).expect("initial state");
        assert!(store.recorded_engine().expect("no saved engine").is_none());
        store.save(&state).expect("save the legacy snapshot");
        store.record_engine().expect("save engine");
        assert_eq!(store.recorded_engine().expect("saved engine"), Some(true));
        assert_eq!(
            fs::metadata(&store.engine_path)
                .expect("engine metadata")
                .mode()
                & 0o777,
            0o600
        );
        assert!(
            !fs::read(&store.path)
                .expect("legacy state remains readable")
                .windows(b"gotatun".len())
                .any(|window| window == b"gotatun")
        );
    }

    /// Saving the bytes a record already holds leaves the file alone; a changed value replaces it
    /// and a file that is not ours is never trusted as "already saved" (#221).
    #[test]
    fn identical_public_record_is_not_rewritten() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        store.record_listen_port(10_254).expect("first save");
        let inode = fs::metadata(&store.listen_port_path)
            .expect("metadata")
            .ino();

        store.record_listen_port(10_254).expect("repeat save");
        assert_eq!(
            fs::metadata(&store.listen_port_path)
                .expect("metadata")
                .ino(),
            inode,
            "an identical record must not be replaced"
        );

        store.record_listen_port(10_255).expect("changed save");
        assert_eq!(store.recorded_listen_port().expect("read"), Some(10_255));
        assert_ne!(
            fs::metadata(&store.listen_port_path)
                .expect("metadata")
                .ino(),
            inode,
            "a changed record is replaced atomically"
        );

        fs::set_permissions(&store.listen_port_path, fs::Permissions::from_mode(0o644))
            .expect("loosen mode");
        store.record_listen_port(10_255).expect("repair save");
        assert_eq!(
            fs::metadata(&store.listen_port_path)
                .expect("metadata")
                .mode()
                & 0o777,
            0o600,
            "equal bytes in a file with the wrong mode are rewritten, not trusted"
        );
    }

    /// A default listener choice survives a new Store without entering the public peer snapshot.
    #[test]
    fn selected_mesh_listener_port_is_durable_and_private() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");

        assert_eq!(store.recorded_listen_port().expect("no saved port"), None);
        store
            .record_listen_port(10_254)
            .expect("save listener port");
        drop(store);

        let (store, state) = Store::open(&directory.0).expect("reopen listener state");
        assert_eq!(
            store.recorded_listen_port().expect("saved port"),
            Some(10_254)
        );
        assert_eq!(
            state.config, None,
            "the listener port stays outside the peer snapshot"
        );
        assert_eq!(
            fs::metadata(&store.listen_port_path)
                .expect("listener metadata")
                .mode()
                & 0o777,
            0o600
        );
        store
            .record_listen_port(49_123)
            .expect("replace fallback port");
        assert_eq!(
            store.recorded_listen_port().expect("updated port"),
            Some(49_123)
        );
    }

    /// Records owned routes separately while preserving the legacy accepted-state bytes.
    #[test]
    fn route_recording_preserves_the_legacy_accepted_state_format() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let config = Config {
            authority_epoch: None,
            rotation_operation: None,
            local_key: None,
            server: None,
            node: crate::policy::model::NodeId(1),
            #[cfg(feature = "mesh-dns")]
            name: None,
            #[cfg(feature = "mesh-dns")]
            dns_suffix: crate::dataplane::DEFAULT_DNS_SUFFIX.to_owned(),
            version: 7,
            addresses: crate::policy::model::Addresses {
                ipv4: "10.254.0.1".parse().expect("IPv4"),
                ipv6: "fd01::1".parse().expect("IPv6"),
            },
            default_policy: crate::dataplane::DefaultPolicy::Deny,
            exposure: None,
            peers: std::collections::BTreeMap::new(),
            #[cfg(feature = "mesh-dns")]
            peer_names: std::collections::BTreeMap::new(),
        };
        store
            .save(&State {
                enabled: false,
                config: Some(config.clone()),
                authority_reset_pending: false,
                backend: Some(crate::firewall::Backend::Nft),
            })
            .expect("accepted intent");
        let before = fs::read(&store.path).expect("accepted bytes");
        assert!(
            store
                .route_inventory()
                .expect("legacy inventory")
                .is_empty()
        );
        let routes = BTreeSet::from([
            "10.254.0.2".parse().expect("peer IPv4"),
            "fd01::2".parse().expect("peer IPv6"),
        ]);
        store.record_routes(&routes).expect("write-ahead record");
        assert_eq!(fs::read(&store.path).expect("accepted bytes"), before);
        let (restored, state) = Store::open(&directory.0).expect("restore journal");
        assert_eq!(restored.route_inventory().expect("recorded routes"), routes);
        assert_eq!(state.config, Some(config));
        assert!(!state.enabled);
        assert!(matches!(state.backend, Some(crate::firewall::Backend::Nft)));
        assert_eq!(
            fs::metadata(&store.route_path)
                .expect("journal mode")
                .mode()
                & 0o777,
            0o600
        );
    }
    #[test]
    fn unsafe_route_journal_and_existing_temporary_files_are_preserved() {
        let directory = Directory::new();
        let (store, _) = Store::open(&directory.0).expect("initial state");
        let routes = BTreeSet::from(["10.254.0.2".parse().expect("peer IPv4")]);
        let temporary = store
            .route_path
            .with_extension(format!("{}.new", std::process::id()));
        fs::write(&temporary, b"unrelated").expect("collision fixture");
        assert_eq!(
            store.record_routes(&routes).expect_err("collision").kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(
            fs::read(&temporary).expect("preserved collision"),
            b"unrelated"
        );
        assert!(store.route_inventory().expect("unchanged cache").is_empty());
        fs::remove_file(temporary).expect("remove fixture");
        store.record_routes(&routes).expect("record");
        fs::set_permissions(&store.route_path, fs::Permissions::from_mode(0o644))
            .expect("unsafe mode");
        assert!(Store::open(&directory.0).is_err());
        fs::remove_file(&store.route_path).expect("remove fixture");
        let other = directory.0.join("other-public-routes");
        fs::write(&other, b"[\"10.254.0.2\"]").expect("public fixture");
        fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).expect("private mode");
        symlink(&other, &store.route_path).expect("journal symlink");
        assert!(Store::open(&directory.0).is_err());
        assert_eq!(fs::read(other).expect("foreign bytes"), b"[\"10.254.0.2\"]");
    }
    #[test]
    fn unsafe_snapshots_and_preexisting_temporary_files_are_not_followed_or_removed() {
        let directory = Directory::new();
        let (store, state) = Store::open(&directory.0).expect("initial state");
        let other = directory.0.join("other");
        fs::write(&other, b"unrelated").expect("fixture");
        symlink(&other, &store.path).expect("symlink");
        assert!(Store::open(&directory.0).is_err());
        fs::remove_file(&store.path).expect("unlink fixture");
        let temporary = store
            .path
            .with_extension(format!("{}.new", std::process::id()));
        fs::write(&temporary, b"unrelated").expect("fixture");
        assert_eq!(
            store.save(&state).expect_err("collision").kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&temporary).expect("retained"), b"unrelated");
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755))
            .expect("expose fixture");
        assert!(Store::open(&directory.0).is_err());
    }
}

#[cfg(all(test, target_os = "linux"))]
#[path = "node_state_order_tests.rs"]
mod order_tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "node_state_restore_tests.rs"]
mod restore_tests;

/// Tests for the join link's fresh mesh key: the bind, reset and start-over exception to
/// retiring unbound state (#801 L1, #265, #325).
#[cfg(all(test, target_os = "linux"))]
#[path = "node_state_fresh_key_tests.rs"]
mod fresh_key_tests;
