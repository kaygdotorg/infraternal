//! Keeps public, attempt-bound recovery coordinates across CLI restarts.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use infraternal_plugin_ssh::{install::Cleanup, transport::DirectTarget};
use nix::fcntl::{Flock, FlockArg};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// A receipt exists before the first remote mutation and outlives a lost reply.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt {
    /// Only the original host and journal may be touched during recovery.
    pub(super) cleanup: Cleanup,
    /// Only the person who obtained the release reference can recover its decision.
    pub(super) person_id: String,
    /// Do not replay this journal against a different target, even under the same alias.
    pub(super) ssh_target: DirectTarget,
    /// Save the real service policy and alias outcomes before asking for completion.
    pub(super) installed: Option<Installed>,
}

/// Preserve results even if the command disconnects after the coordinator decides.
#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Installed {
    /// Whether the user service can outlive the SSH login.
    pub(super) linger: bool,
    /// Whether the user already had a different command at the short CLI alias.
    pub(super) alias_skipped: bool,
}

/// A lock and a separate replaceable receipt serialize the same local attempt.
pub(super) struct AttemptFile {
    dir: File,
    path: PathBuf,
    _lock: Flock<File>,
}

impl AttemptFile {
    /// Open a private receipt for these exact server, SSH address and mode coordinates.
    pub(super) fn open(config: &Path, origin: &str, address: &str, root: bool) -> io::Result<Self> {
        let directory = config.join("host-setup");
        match DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_DIRECTORY)
            .open(&directory)?;
        let metadata = dir.metadata()?;
        if metadata.uid() != nix::unistd::geteuid().as_raw() || metadata.mode() & 0o777 != 0o700 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let name = URL_SAFE_NO_PAD.encode(openssl::sha::sha256(
            format!("{origin}\n{address}\n{root}").as_bytes(),
        ));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(directory.join(format!("{name}.lock")))?;
        if !lock.metadata()?.is_file() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let lock = Flock::lock(lock, FlockArg::LockExclusiveNonblock)
            .map_err(|(_, error)| io::Error::from(error))?;
        Ok(Self {
            dir,
            path: directory.join(name),
            _lock: lock,
        })
    }

    /// Bound reads and reject invalid receipts before any SSH mutation.
    pub(super) fn read(&self) -> io::Result<Option<Receipt>> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&self.path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.len() > 1024 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = Vec::new();
        file.take(1025).read_to_end(&mut bytes)?;
        serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(io::Error::from)
    }

    /// Sync both contents and the atomic rename before the target can change.
    pub(super) fn write(&self, receipt: &Receipt) -> io::Result<()> {
        let temporary = self
            .path
            .with_extension(uuid::Uuid::new_v4().simple().to_string());
        let result = (|| {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temporary)?;
            serde_json::to_writer(&mut file, receipt)?;
            file.flush()?;
            file.sync_all()?;
            fs::rename(&temporary, &self.path)?;
            self.dir.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Retire the receipt only after exact target commit or rollback succeeded.
    pub(super) fn clear(&self) -> io::Result<()> {
        fs::remove_file(&self.path)?;
        self.dir.sync_all()
    }
}
