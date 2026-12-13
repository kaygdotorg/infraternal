//! This host's durable node identity: where it lives, the composite key itself, and the private
//! folders beside it (#801 U5, #876).
//!
//! Every installed infraternal agent names its identity home once at start
//! ([`set_identity_home`]): its private data folder and its installation's host ID. The node
//! identity key (`<data>/node-identity/key`) signs browser-link handshakes on Linux, the host's
//! statements, and its own record in the signed roster. The host roster keeps its anchor and pin
//! store in the same folder.
//!
//! The module is shared by Linux and macOS. It used to sit inside the Linux-only browser peers
//! module; a Mac needs the same home and key to hold a verified roster and gate its mesh peers
//! (#876, D531), so it moved here unchanged. Browser peers, host roles and key rotation still
//! use it from there on Linux.
//!
//! # Security invariants
//!
//! - The key file is created 0600 in a 0700 folder owned by this process's user, opened without
//!   following links, and refused (never repaired) when it is anything else. Its seed is never
//!   logged.
//! - The key is bound to this installation's host ID: a key left by an earlier installation in
//!   the same folder is replaced, never reused, because a reinstall is a new host.

use infraternal_sig::SecretKey;
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, OnceLock},
};
use uuid::Uuid;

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

/// The identity home set with [`set_identity_home`], if any.
///
/// Host roles (#801 U5) read the data folder from it to check where a role would keep its data,
/// and the host roster (Linux and macOS, #876) keeps its anchor and pin store under it.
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
#[cfg(target_os = "linux")]
pub(crate) fn durable_identity() -> io::Result<Arc<SecretKey>> {
    identity(IDENTITY_HOME.get())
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
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub(crate) fn mesh_home(runtime: &Path) -> io::Result<PathBuf> {
    mesh_home_in(runtime, IDENTITY_HOME.get())
}

/// [`mesh_home`] for an explicit identity home (tests pass a scratch folder).
#[cfg(all(feature = "mesh", target_os = "linux"))]
pub(crate) fn mesh_home_in(runtime: &Path, home: Option<&IdentityHome>) -> io::Result<PathBuf> {
    let Some(home) = home else {
        return Ok(runtime.to_owned());
    };
    mesh_folder(&home.data)
}

/// Create (or check) `<data>/node-identity/mesh` and return it; see [`mesh_home`].
#[cfg(all(feature = "mesh", target_os = "linux"))]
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
        // waited on (Astra #901 r13).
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
/// Only the Linux host rotates its identity under the roster (`host_rotation`).
#[cfg(all(feature = "mesh", target_os = "linux"))]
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
pub(crate) fn load_or_create_identity(
    directory: &Path,
    installation: Uuid,
) -> io::Result<SecretKey> {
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
        // waited on (Astra #901 r13).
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

/// The identity key file, its folder and the mesh folder beside it.
#[cfg(test)]
#[path = "node_identity_tests.rs"]
mod tests;
