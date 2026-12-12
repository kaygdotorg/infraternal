//! Files a Secrets host keeps in its infraternal agent state folder (#830, D404, D491).
//!
//! Layout under `<state>/secrets/` (the folder is `0700`):
//!
//! - `authority.key`: the host's own 32-byte [`TransferAuthority`] secret,
//!   `0600`. Drawn from the operating system once, published under its final
//!   name with an exclusive link so two starting processes can never both
//!   write one, and read back on every later start. It never leaves the host:
//!   the server does not hold it (D491), it is never logged and never passed
//!   in argv. A file that is not a regular file of exactly 32 bytes, or that
//!   group or others may read, is refused instead of repaired, so a damaged
//!   or widened key is noticed rather than silently replaced.
//! - `vaults/`: the [`crate::store::SecretsNodeStore`] root. Created only when
//!   a vault is first written while the role is on.
//!
//! No file here records the `secrets` role: a host takes it from its role
//! source ([`crate::role_source`]), the U5 signed role tag, on every start
//! (#830, D491).
//!
//! # File hygiene (P8 in docs/ENGINEERING.md)
//!
//! The agent may run as root, and on a rootless host every program of the
//! person shares its user, so both files are checked on the open descriptor,
//! not by name: the folder is opened with `O_DIRECTORY | O_NOFOLLOW` and must
//! be owned by the effective user with no group or other bits; the key's name
//! must be a regular file before anything opens it (so a FIFO can never block
//! the open), it is opened with `O_NOFOLLOW | O_NONBLOCK`, and the descriptor
//! must be that same regular file, mode `0600`, owned by the effective user.
//! Anything else is refused, never repaired: a folder this code creates is
//! created `0700` from the start, and an existing folder with a wider mode is
//! an error the person fixes, not something chmod quietly hides.
//!
//! The key file is created when the plugin is built, even with the role off,
//! because the store is bound to one authority for its whole life. Creating
//! it only when the role is granted would mean swapping the store under
//! live transfers; 32 private bytes beside an empty folder cost less.

use crate::{
    auth::TransferAuthority,
    store::{effective_uid, ensure_private_dir},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read as _, Write as _},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

/// Folder under the infraternal agent state folder that holds every Secrets file.
pub const SECRETS_DIR: &str = "secrets";
/// File name of the host's own transfer authority key inside [`SECRETS_DIR`].
pub const AUTHORITY_FILE: &str = "authority.key";
/// Folder name of the ciphertext vault store inside [`SECRETS_DIR`].
pub const VAULTS_DIR: &str = "vaults";
/// Length in bytes of the authority key file.
const AUTHORITY_LEN: usize = 32;

/// Paths of one host's Secrets files, rooted at `<state>/secrets`.
#[derive(Clone, Debug)]
pub struct NodeFiles {
    base: PathBuf,
}

impl NodeFiles {
    /// Names the Secrets files under the infraternal agent state folder `state`.
    ///
    /// Touches nothing on disk.
    #[must_use]
    pub fn under(state: &Path) -> Self {
        Self {
            base: state.join(SECRETS_DIR),
        }
    }

    /// The `<state>/secrets` folder.
    #[must_use]
    pub fn base(&self) -> &Path {
        &self.base
    }

    /// The vault store root, `<state>/secrets/vaults`.
    #[must_use]
    pub fn vaults(&self) -> PathBuf {
        self.base.join(VAULTS_DIR)
    }

    /// Reads the host's authority key, creating it on first use.
    ///
    /// # Errors
    /// Fails when the folder cannot be made private, the operating system
    /// gives no random bytes, or an existing key file is not a private
    /// regular file of exactly 32 bytes.
    pub fn load_or_create_authority(&self) -> io::Result<TransferAuthority> {
        ensure_private_dir(&self.base)?;
        self.sweep_staging();
        let path = self.base.join(AUTHORITY_FILE);
        match read_authority(&path, effective_uid()) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            other => return other,
        }
        let mut secret = Zeroizing::new([0u8; AUTHORITY_LEN]);
        crate::os_random::fill(secret.as_mut())
            .map_err(|_| io::Error::other("no random bytes for the Secrets authority"))?;
        let suffix = crate::os_random::hex::<8>()
            .map_err(|_| io::Error::other("no random bytes for a temporary name"))?;
        let staging = self.base.join(format!(".authority.{suffix}.tmp"));
        let written = write_private(&staging, secret.as_ref()).and_then(|()| {
            // An exclusive link publishes a complete file or fails because
            // another process published first; neither ever overwrites a key.
            match fs::hard_link(&staging, &path) {
                Ok(()) => sync_dir(&self.base),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                Err(error) => Err(error),
            }
        });
        let _ = fs::remove_file(&staging);
        written?;
        read_authority(&path, effective_uid())
    }

    /// Removes staging files a crash left in the folder (`.authority.*.tmp`):
    /// each holds at most a copy of the key that never got its final name.
    ///
    /// Runs once when the plugin is built, before this process stages
    /// anything. One infraternal agent owns a state folder (its startup
    /// guard), so no other live process is staging here. A file that cannot
    /// be removed now is tried again at the next start.
    fn sweep_staging(&self) {
        let Ok(entries) = fs::read_dir(&self.base) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            // Exact, case-sensitive match on purpose: only the names this
            // module stages (always a lowercase `.tmp`) are ever removed.
            let staged = name
                .strip_suffix(".tmp")
                .is_some_and(|stem| stem.starts_with(".authority."));
            if staged {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
}

/// The error for a key file that is anything but what [`read_authority`] accepts.
fn damaged_key() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "the Secrets authority file is damaged",
    )
}

/// Reads `path` as an authority key, refusing anything but a regular file of
/// exactly 32 bytes, mode `0600`, owned by `owner` (the effective user; a
/// parameter so tests can name another owner without root).
///
/// Order matters: the name is checked with `lstat` first, so a FIFO, socket,
/// device or link is refused before any `open` could block on it or follow it;
/// the open adds `O_NOFOLLOW | O_NONBLOCK` in case the name was swapped in
/// between, and every check is repeated on the descriptor, which must be the
/// very file the name showed.
fn read_authority(path: &Path, owner: u32) -> io::Result<TransferAuthority> {
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let named = fs::symlink_metadata(path)?;
    if !named.file_type().is_file() {
        return Err(damaged_key());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || named.dev() != meta.dev()
        || named.ino() != meta.ino()
        || u64::try_from(AUTHORITY_LEN).ok() != Some(meta.len())
    {
        return Err(damaged_key());
    }
    if meta.uid() != owner || meta.mode() & 0o777 != 0o600 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the Secrets authority file is not private to this user",
        ));
    }
    let mut secret = Zeroizing::new([0u8; AUTHORITY_LEN]);
    file.read_exact(secret.as_mut())?;
    Ok(TransferAuthority::from_bytes(*secret))
}

/// Creates `path` with `O_EXCL` and mode `0600`, writes `bytes` and flushes it.
fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut file = crate::store::create_private_file(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// Flushes a folder's entries so a new or removed name survives a power loss.
fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
