//! Binds the embedded server node's Mesh identity in `<data>/mesh` to the host it runs on
//! (J595 P2-3, D392).
//!
//! A data directory restored or copied to another machine would bring its Mesh identity along,
//! and two nodes would then share one key and overlay address. Before the server's infraternal
//! agent starts, [`bind_to_host`] refuses an identity recorded for another host and records an
//! unbound one for this host. The record is a domain-separated hash of the machine ID, never
//! the ID itself.
//!
//! This module used to also move Mesh state between the legacy runtime folder and `<data>/mesh`
//! and mirror it back for older builds (J501, #489). Nothing is deployed, so that compatibility
//! code is gone (#1137, D548); only the binding is left.

use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

/// Durable record of the hashed machine ID the identity belongs to (J595 P2-3).
const HOST_BINDING_RECORD: &str = ".mesh-host-binding";

/// Versioned header of [`HOST_BINDING_RECORD`]; the second line is the hex hash.
const HOST_BINDING_HEADER: &str = "J598 mesh host binding v1";

/// Domain separation so the stored hash is not a plain hash of the machine ID.
const HOST_BINDING_DOMAIN: &[u8] = b"infraternal mesh host binding v1\0";

/// Longest wait for a live mesh store to release its directory before start fails.
const LOCK_WAIT_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Retry interval while waiting for that lock; short against a 30 s limit, cheap in CPU.
const LOCK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(20);

/// Bind the embedded node's Mesh identity in `durable` (`<data>/mesh`) to this host, before the
/// child starts (J595 P2-3, D392).
///
/// A data directory restored or copied to another machine would bring its Mesh identity along,
/// and two nodes would then share one key and overlay address. So an identity recorded for
/// another host refuses start with recovery commands, and an identity this host has not bound
/// yet is bound to it. A host without a persistent machine ID records no binding, and refuses
/// an identity that was bound elsewhere, because it cannot tell a copy from the original (J628).
/// An empty folder records nothing: a key the child mints is bound at the next start.
///
/// It runs under the same directory lock as every mesh-store write, as its own start step: it
/// used to run inside the legacy runtime-state move, which is going away (#1137).
/// # Errors
/// Unsafe folder or record, a lock timeout, a failed record write, or `PermissionDenied` for an
/// identity bound to another host or bound at all on a host without a persistent machine ID.
pub(crate) fn bind_to_host(durable: &Path) -> io::Result<()> {
    bind_to_host_on(durable, &host_identity(), LOCK_WAIT_LIMIT)
}

/// [`bind_to_host`] with an explicit host identity and lock budget, so tests can play two
/// machines and queue starts.
/// # Errors
/// Everything [`bind_to_host`] refuses, with `TimedOut` after `lock_limit`.
fn bind_to_host_on(
    durable: &Path,
    host: &HostIdentity,
    lock_limit: std::time::Duration,
) -> io::Result<()> {
    let uid = nix::unistd::Uid::effective().as_raw();
    ensure_mesh_directory(durable, uid)?;
    let _durable_lock = lock_mesh_directory_within(durable, lock_limit)?;
    sweep_record_temporaries(durable, uid)?;
    match host {
        HostIdentity::Stable(host) => {
            check_host_binding(durable, host, uid)?;
            record_host_binding(durable, host, uid)
        }
        HostIdentity::Unusable(reason) => check_unbound_host(durable, reason, uid),
    }
}

/// What this host offers to bind a Mesh identity to (D392).
#[derive(Clone, Debug, Eq, PartialEq)]
enum HostIdentity {
    /// A persistent machine ID, stored only as a domain-separated SHA-256 (never the ID itself).
    Stable([u8; 32]),
    /// No machine ID that survives a reboot; the text says what was found, for the operator.
    Unusable(&'static str),
}

/// Read this host's machine ID the way systemd and D-Bus keep it.
fn host_identity() -> HostIdentity {
    host_identity_in(Path::new("/etc"), Path::new("/var/lib/dbus/machine-id"))
}

/// Classify the machine ID under `etc`, falling back to the D-Bus copy at `dbus` when the
/// systemd file does not exist.
///
/// Binding to an ID that changes at every boot would refuse every reboot, so only a persistent
/// ID counts. systemd treats an empty file or the literal `uninitialized` as "not set yet" and,
/// on a read-only root, mounts a transient random ID over `/etc/machine-id` from `/run` at each
/// boot. That mount shows up as a different device than `/etc` (a symlink keeps `/etc`'s device,
/// because its own metadata is read). Anything other than 32 hex digits is not a valid ID.
fn host_identity_in(etc: &Path, dbus: &Path) -> HostIdentity {
    use sha2::Digest as _;

    let primary = etc.join("machine-id");
    let (path, text) = match fs::read_to_string(&primary) {
        Ok(text) => (primary.as_path(), text),
        Err(error) if error.kind() == io::ErrorKind::NotFound => match fs::read_to_string(dbus) {
            Ok(text) => (dbus, text),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return HostIdentity::Unusable("missing");
            }
            Err(_) => return HostIdentity::Unusable("unreadable"),
        },
        Err(_) => return HostIdentity::Unusable("unreadable"),
    };
    let id = text.trim();
    if id.is_empty() {
        return HostIdentity::Unusable("empty");
    }
    if id == "uninitialized" {
        return HostIdentity::Unusable("\"uninitialized\"");
    }
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return HostIdentity::Unusable("malformed");
    }
    match (fs::symlink_metadata(path), path.parent().map(fs::metadata)) {
        (Ok(file), Some(Ok(directory))) if file.dev() != directory.dev() => {
            return HostIdentity::Unusable("transient (mounted over at boot)");
        }
        (Ok(_), Some(Ok(_))) => {}
        _ => return HostIdentity::Unusable("unreadable"),
    }
    let mut digest = sha2::Sha256::new();
    digest.update(HOST_BINDING_DOMAIN);
    digest.update(id.as_bytes());
    HostIdentity::Stable(digest.finalize().into())
}

/// Note the one case host binding cannot see, shared by every message about it.
const VM_CLONE_LIMIT: &str = "This check compares machine IDs, so a virtual machine cloned \
     together with its /etc/machine-id looks like the same host and is not detected; give every \
     clone a new machine ID.";

/// Handle a host without a persistent machine ID.
///
/// No binding is recorded, so a reboot that changes the ID never refuses start. An identity that
/// was already bound to some machine is refused: this host cannot tell whether it is that machine
/// or a copy, and accepting it silently would let a copied data directory clone the identity.
/// # Errors
/// Returns `PermissionDenied` after logging the recovery commands, or a record read error.
fn check_unbound_host(durable: &Path, reason: &str, uid: u32) -> io::Result<()> {
    if read_private_key(durable, uid)?.is_none() {
        return Ok(());
    }
    let record = durable.join(HOST_BINDING_RECORD);
    if read_hex_record(&record, HOST_BINDING_HEADER, uid)?.is_none() {
        tracing::warn!(
            mesh_state = %durable.display(),
            machine_id = reason,
            "this host has no persistent machine ID, so its Mesh identity is not bound to it and \
             a copy of this data directory on another machine would not be detected. Give the \
             host a persistent machine ID (on systemd hosts: systemd-machine-id-setup)."
        );
        return Ok(());
    }
    let message = format!(
        "this host's machine ID is {reason}, so it has none that survives a reboot, but this Mesh \
         identity was bound to a machine; start cannot tell whether this data directory was \
         copied here, so it refuses to start a possible second node with the same key. If this is \
         the machine the identity was created on, make its machine ID persistent again (on \
         systemd hosts: systemd-machine-id-setup, or systemd-machine-id-setup --commit for a \
         transient ID) and start the server again. If you are sure no other machine runs this \
         identity, run it unbound here: rm '{}'. If this is a copy, give it its own identity: \
         rm -r '{}'. {VM_CLONE_LIMIT}",
        record.display(),
        durable.display(),
    );
    tracing::error!(mesh_state = %durable.display(), "{message}");
    Err(io::ErrorKind::PermissionDenied.into())
}

/// Refuse a durable identity that was recorded on another host.
/// # Errors
/// Returns `PermissionDenied` after logging the recovery commands, or a record read error.
fn check_host_binding(durable: &Path, host: &[u8; 32], uid: u32) -> io::Result<()> {
    if read_private_key(durable, uid)?.is_none() {
        return Ok(());
    }
    match read_hex_record(&durable.join(HOST_BINDING_RECORD), HOST_BINDING_HEADER, uid)? {
        Some(bound) if bound != *host => {
            let message = format!(
                "this Mesh identity was created on another machine, so this data directory was \
                 copied or restored here; refusing to start a second node with the same key. If \
                 the server moved here for good and the old machine's server is stopped, keep the \
                 identity: rm '{}'. If this is a copy, give it its own identity: rm -r '{}'. Then \
                 start the server again. {VM_CLONE_LIMIT}",
                durable.join(HOST_BINDING_RECORD).display(),
                durable.display(),
            );
            tracing::error!(mesh_state = %durable.display(), "{message}");
            Err(io::ErrorKind::PermissionDenied.into())
        }
        _ => Ok(()),
    }
}

/// Bind the current durable identity to this host, writing only when the record changes.
/// # Errors
/// Reports a failed private write; a missing key records nothing.
fn record_host_binding(durable: &Path, host: &[u8; 32], uid: u32) -> io::Result<()> {
    if read_private_key(durable, uid)?.is_none() {
        return Ok(());
    }
    let path = durable.join(HOST_BINDING_RECORD);
    if read_hex_record(&path, HOST_BINDING_HEADER, uid)? == Some(*host) {
        return Ok(());
    }
    replace_private_file(
        &path,
        format!("{HOST_BINDING_HEADER}\n{}\n", hex_key(host)).as_bytes(),
    )
}

/// Read a small private record made of a header line and one 32-byte hex value.
/// # Errors
/// Refuses an unsafe file, a wrong header, or a malformed value.
fn read_hex_record(path: &Path, header: &str, uid: u32) -> io::Result<Option<[u8; 32]>> {
    if !owned_file(path, uid, true)? {
        return Ok(None);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(path)?;
    if file.metadata()?.len() > 256 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut body = String::new();
    file.read_to_string(&mut body)?;
    let mut lines = body.lines();
    if lines.next() != Some(header) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let hex = lines.next().ok_or(io::ErrorKind::InvalidData)?;
    if lines.next().is_some() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    parse_hex_key(hex).map(Some)
}

/// Decode exactly 64 hex digits into a 32-byte public value.
/// # Errors
/// Returns `InvalidData` for any other length or a non-hex digit.
fn parse_hex_key(hex: &str) -> io::Result<[u8; 32]> {
    if hex.len() != 64 || !hex.is_ascii() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut value = [0_u8; 32];
    for (index, byte) in value.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16)
            .map_err(|_| io::ErrorKind::InvalidData)?;
    }
    Ok(value)
}

/// Read one directory's private key without following links; `None` means no key file exists.
///
/// The bytes stay in a zeroizing buffer and never leave this module: callers only check
/// whether a key exists.
/// # Errors
/// Refuses an unsafe file or one whose length is not exactly 32 bytes.
fn read_private_key(
    directory: &Path,
    uid: u32,
) -> io::Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
    let path = directory.join("mesh-private-key");
    if !owned_file(&path, uid, true)? {
        return Ok(None);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(&path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != uid || metadata.nlink() != 1 || metadata.len() != 32
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut key = zeroize::Zeroizing::new([0_u8; 32]);
    file.read_exact(key.as_mut())?;
    Ok(Some(key))
}

/// Format a public key for logs and records; public keys are not secret.
fn hex_key(key: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    key.iter()
        .fold(String::with_capacity(64), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        })
}

/// Create a mesh directory privately or tighten one owned by this service.
/// # Errors
/// Rejects a symlink, non-directory, different owner, or failed permission update.
fn ensure_mesh_directory(path: &Path, uid: u32) -> io::Result<()> {
    let mut path_may_be_new = false;
    let mut mode_changed = false;
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() && metadata.uid() == uid => {
            if metadata.mode() & 0o7777 != 0o700 {
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
                mode_changed = true;
            }
        }
        Ok(_) => return Err(io::ErrorKind::PermissionDenied.into()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            path_may_be_new = true;
            // Concurrent server starts may both observe the missing path; the loser verifies
            // and secures the directory created by the winner below.
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    }
    if owned_directory(path, uid, true)? {
        if path_may_be_new || mode_changed {
            sync_directory(path)?;
        }
        if path_may_be_new {
            sync_parent(path)?;
        }
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}

/// Check a directory without following symlinks, optionally tightening it to 0700.
/// # Errors
/// Rejects a non-directory, unowned path, or a directory that cannot be secured.
fn owned_directory(path: &Path, uid: u32, repair_mode: bool) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !metadata.is_dir() || metadata.uid() != uid {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if metadata.mode() & 0o7777 != 0o700 {
        if !repair_mode {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
        let secured = fs::symlink_metadata(path)?;
        if !secured.is_dir() || secured.uid() != uid || secured.mode() & 0o7777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(true)
}

/// Check a singly-linked regular file and optionally set its mode to exactly 0600.
/// # Errors
/// Rejects symlinks, hard links, non-files, different owners, and failed permission updates.
fn owned_file(path: &Path, uid: u32, repair_mode: bool) -> io::Result<bool> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !metadata.is_file() || metadata.uid() != uid || metadata.nlink() != 1 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    if repair_mode && metadata.mode() & 0o7777 != 0o600 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        let secured = fs::symlink_metadata(path)?;
        if !secured.is_file()
            || secured.uid() != uid
            || secured.nlink() != 1
            || secured.mode() & 0o7777 != 0o600
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    Ok(true)
}

/// Take the mesh directory lock, waiting at most `limit`; tests pass a short limit.
/// # Errors
/// Returns path validation or open failures, a lock failure, or `TimedOut` after `limit`.
fn lock_mesh_directory_within(
    path: &Path,
    limit: std::time::Duration,
) -> io::Result<nix::fcntl::Flock<File>> {
    let mut directory = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(path)?;
    let started = std::time::Instant::now();
    let mut logged = false;
    loop {
        match nix::fcntl::Flock::lock(directory, nix::fcntl::FlockArg::LockExclusiveNonblock) {
            Ok(lock) => {
                if logged {
                    tracing::info!(
                        mesh_state = %path.display(),
                        waited_ms = started.elapsed().as_millis(),
                        "Mesh state lock acquired"
                    );
                }
                return Ok(lock);
            }
            Err((file, nix::errno::Errno::EWOULDBLOCK | nix::errno::Errno::EINTR)) => {
                directory = file;
            }
            Err((_, error)) => return Err(error.into()),
        }
        if !logged {
            tracing::warn!(
                mesh_state = %path.display(),
                limit_ms = limit.as_millis(),
                "waiting for a running Mesh store to release its state directory"
            );
            logged = true;
        }
        if started.elapsed() >= limit {
            tracing::error!(
                mesh_state = %path.display(),
                "a Mesh store still holds its state directory; stop the leftover infraternal \
                 agent process using it, then start the server again"
            );
            return Err(io::ErrorKind::TimedOut.into());
        }
        // sleep: polling a non-blocking flock is the only way to bound the wait portably.
        std::thread::sleep(LOCK_POLL_INTERVAL);
    }
}

/// Atomically replace a small private file through a unique synced 0600 temporary.
///
/// The temporary is named `.<name>.write-<pid>-<nonce>.new`, which [`sweep_record_temporaries`]
/// removes if a crash leaves it behind.
/// # Errors
/// Refuses an unsafe existing file and reports failed staging, rename, or directory sync.
fn replace_private_file(path: &Path, body: &[u8]) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let uid = nix::unistd::Uid::effective().as_raw();
    let _ = owned_file(path, uid, true)?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(io::ErrorKind::InvalidInput)?;
    let temporary = path.with_file_name(format!(
        ".{name}.write-{}-{}.new",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&temporary)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(body)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    result
}

/// Sync the directory containing path after publishing or removing an entry.
/// # Errors
/// Returns a parent lookup, open, or sync error.
fn sync_parent(path: &Path) -> io::Result<()> {
    let parent = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    sync_directory(parent)
}

/// Sync a directory entry set after a durable move step.
/// # Errors
/// Returns an open or sync error.
fn sync_directory(path: &Path) -> io::Result<()> {
    OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
        .open(path)?
        .sync_all()
}

/// Remove a binding record's crash-left staging copies while holding the directory's lock.
///
/// [`replace_private_file`] writes `.<record>.write-<pid>-<nonce>.new` and renames it over the
/// record, so a leftover copy was never the record and is safe to delete.
/// # Errors
/// Refuses an unsafe temporary entry and reports directory enumeration or unlink failures.
fn sweep_record_temporaries(directory: &Path, uid: u32) -> io::Result<()> {
    let prefix = format!(".{HOST_BINDING_RECORD}.write-");
    let mut removed = false;
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        let is_temporary = name.starts_with(&prefix)
            && Path::new(&name)
                .extension()
                .is_some_and(|extension| extension.eq_ignore_ascii_case("new"));
        if !is_temporary {
            continue;
        }
        if !entry.file_type()?.is_file() || !owned_file(&entry.path(), uid, true)? {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        fs::remove_file(entry.path())?;
        removed = true;
    }
    if removed {
        sync_directory(directory)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! Proves the host binding: copies refused, unusable machine IDs never bound, lock timeouts.

    use std::{
        fs,
        os::unix::fs::PermissionsExt,
        path::{Path, PathBuf},
        process::Command,
    };

    /// Build a unique fixture root outside the repository so no private test key is committed.
    fn fixture_root() -> PathBuf {
        std::env::temp_dir().join(format!("j501-mesh-state-{}", uuid::Uuid::new_v4()))
    }

    /// Create a private `<data>/mesh` fixture directory under one fixture root.
    fn mesh_directory(root: &Path) -> PathBuf {
        let durable = root.join("var/lib/infraternal/mesh");
        fs::create_dir_all(&durable).expect("create fixture directory");
        fs::set_permissions(&durable, fs::Permissions::from_mode(0o700))
            .expect("make fixture directory private");
        durable
    }

    /// Write one private 0600 fixture file.
    fn write_private(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("write fixture file");
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .expect("make fixture file private");
    }

    /// A lock held past the limit fails start with `TimedOut` instead of hanging it (J595 P3-3).
    #[test]
    fn a_lock_held_past_the_limit_times_out() {
        use std::{os::unix::fs::OpenOptionsExt, time::Duration};

        let root = fixture_root();
        let durable = mesh_directory(&root);
        let directory = fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
            .open(&durable)
            .expect("open the mesh store directory");
        let lease = nix::fcntl::Flock::lock(directory, nix::fcntl::FlockArg::LockShared)
            .expect("hold a live store's shared lease");

        let started = std::time::Instant::now();
        let result = super::lock_mesh_directory_within(&durable, Duration::from_millis(200));
        let waited = started.elapsed();
        drop(lease);
        fs::remove_dir_all(root).expect("remove fixture root");

        assert_eq!(
            result.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::TimedOut)
        );
        assert!(waited >= Duration::from_millis(200), "waited {waited:?}");
    }

    /// A durable identity copied to another host refuses start and changes nothing (J595 P2-3).
    #[test]
    fn an_identity_copied_to_another_host_refuses_to_start() {
        use super::HostIdentity::Stable;
        let root = fixture_root();
        let durable = mesh_directory(&root);
        write_private(&durable.join("mesh-private-key"), &[0x71; 32]);
        let bind = |host| super::bind_to_host_on(&durable, &host, super::LOCK_WAIT_LIMIT);
        bind(Stable([0xa1; 32])).expect("first start binds the identity to host A");

        let on_other_host = bind(Stable([0xb2; 32]));
        let again_on_first = bind(Stable([0xa1; 32]));
        fs::remove_file(durable.join(super::HOST_BINDING_RECORD)).expect("operator keeps the move");
        let after_rebind = bind(Stable([0xb2; 32]));
        let key = fs::read(durable.join("mesh-private-key")).ok();
        fs::remove_dir_all(root).expect("remove fixture root");

        assert_eq!(
            on_other_host.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert!(again_on_first.is_ok(), "the original host still starts");
        assert!(after_rebind.is_ok(), "removing the record accepts the move");
        assert_eq!(key.as_deref(), Some([0x71; 32].as_slice()));
    }

    /// A host without a persistent machine ID records no binding, so a reboot that changes the
    /// ID never refuses start, but it refuses an identity already bound to a machine (J628).
    #[test]
    fn a_host_without_a_persistent_machine_id_never_binds_and_refuses_a_bound_copy() {
        use super::HostIdentity::{Stable, Unusable};
        let root = fixture_root();
        let durable = mesh_directory(&root);
        write_private(&durable.join("mesh-private-key"), &[0x75; 32]);
        let record = durable.join(super::HOST_BINDING_RECORD);
        let bind = |host| super::bind_to_host_on(&durable, &host, super::LOCK_WAIT_LIMIT);

        let first_boot = bind(Unusable("empty"));
        let recorded_unbound = record.exists();
        let next_boot = bind(Unusable("empty"));
        bind(Stable([0xc1; 32])).expect("a persistent ID binds the identity");
        let bound_copy = bind(Unusable("missing"));
        let key = fs::read(durable.join("mesh-private-key")).ok();
        fs::remove_file(&record).expect("the operator runs it unbound");
        let after_unbind = bind(Unusable("missing"));
        fs::remove_dir_all(root).expect("remove fixture root");

        assert!(first_boot.is_ok() && next_boot.is_ok());
        assert!(!recorded_unbound, "an unusable ID must not be recorded");
        assert_eq!(
            bound_copy.err().map(|error| error.kind()),
            Some(std::io::ErrorKind::PermissionDenied)
        );
        assert_eq!(key.as_deref(), Some([0x75; 32].as_slice()));
        assert!(
            after_unbind.is_ok(),
            "removing the record runs the identity unbound"
        );
    }

    /// Only a valid machine ID counts; systemd's "not set yet" values and a missing file do not.
    #[test]
    fn only_a_valid_machine_id_binds() {
        use super::{HostIdentity, host_identity_in};
        let root = fixture_root();
        let etc = root.join("etc");
        fs::create_dir_all(&etc).expect("create fixture etc");
        let dbus = root.join("dbus-machine-id");
        let mut seen = Vec::new();
        for body in [
            None,
            Some("\n"),
            Some("uninitialized\n"),
            Some("not-a-machine-id\n"),
            Some("0123456789abcdef0123456789abcdef\n"),
        ] {
            let _ = fs::remove_file(etc.join("machine-id"));
            if let Some(body) = body {
                fs::write(etc.join("machine-id"), body).expect("write fixture machine ID");
            }
            seen.push(host_identity_in(&etc, &dbus));
        }
        fs::remove_file(etc.join("machine-id")).expect("remove the systemd copy");
        fs::write(&dbus, "0123456789abcdef0123456789abcdef\n").expect("write the D-Bus copy");
        let from_dbus = host_identity_in(&etc, &dbus);
        fs::remove_dir_all(root).expect("remove fixture root");

        assert_eq!(
            seen[..4],
            [
                HostIdentity::Unusable("missing"),
                HostIdentity::Unusable("empty"),
                HostIdentity::Unusable("\"uninitialized\""),
                HostIdentity::Unusable("malformed"),
            ]
        );
        assert!(matches!(seen[4], HostIdentity::Stable(_)));
        assert_eq!(
            from_dbus, seen[4],
            "the D-Bus copy of the same ID binds the same way"
        );
    }

    /// J628 note (b): a machine ID mounted over `/etc/machine-id` at boot never binds.
    ///
    /// On a read-only root with an empty or "uninitialized" file, systemd mounts a fresh random
    /// ID over it from `/run` at every boot. Binding to that would make every reboot refuse start,
    /// so `host_identity_in` treats a file on another device than its directory as transient. Only
    /// a mount can make that true, so the check runs as a child in a private user and mount
    /// namespace: it bind-mounts a tmpfs ID over one fixture's `machine-id` and leaves a second
    /// fixture with the same ID as a plain file, which must still bind. Without `unshare` (macOS)
    /// there is nothing to run, as in the remote plugin's split-device test.
    #[test]
    fn a_machine_id_mounted_over_at_boot_never_binds() {
        let root = fixture_root();
        for directory in ["mounted/etc", "plain/etc", "run"] {
            fs::create_dir_all(root.join(directory)).expect("create fixture directories");
        }
        for file in ["mounted/etc/machine-id", "plain/etc/machine-id"] {
            fs::write(root.join(file), "0123456789abcdef0123456789abcdef\n")
                .expect("write fixture machine ID");
        }
        let script = "set -e; cd \"$2\"; mount -t tmpfs run run; \
            printf '0123456789abcdef0123456789abcdef\\n' > run/machine-id; \
            mount --bind run/machine-id mounted/etc/machine-id; \
            J647_MACHINE_ID_ROOT=\"$2\" exec \"$1\" --exact \
            embedded_mesh_state::tests::machine_id_mounted_over_inner --ignored --test-threads=1";
        let Ok(status) = Command::new("unshare")
            .args(["-Urm", "sh", "-c", script, "sh"])
            .arg(std::env::current_exe().expect("find the test binary"))
            .arg(&root)
            .status()
        else {
            let _ = fs::remove_dir_all(&root);
            return;
        };
        fs::remove_dir_all(&root).expect("remove fixture root");
        assert!(
            status.success(),
            "a machine ID mounted over /etc/machine-id was treated as persistent"
        );
    }

    /// The namespace half of [`a_machine_id_mounted_over_at_boot_never_binds`].
    #[test]
    #[ignore = "Child-only fixture: started by the mounted machine ID test inside its namespace; does nothing alone."]
    fn machine_id_mounted_over_inner() {
        use super::{HostIdentity, host_identity_in};
        let Some(root) = std::env::var_os("J647_MACHINE_ID_ROOT").map(PathBuf::from) else {
            return;
        };
        let dbus = root.join("no-dbus-machine-id");
        assert_eq!(
            host_identity_in(&root.join("mounted/etc"), &dbus),
            HostIdentity::Unusable("transient (mounted over at boot)")
        );
        assert!(
            matches!(
                host_identity_in(&root.join("plain/etc"), &dbus),
                HostIdentity::Stable(_)
            ),
            "the same ID as a plain file still binds"
        );
    }
}
