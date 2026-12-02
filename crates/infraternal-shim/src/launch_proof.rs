//! Durable proof that an attributed Mac launch stopped before it could create a PTY.

use std::{
    fs::{self, File, Metadata, OpenOptions, TryLockError},
    io,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Store the marker beside the person reservation, under the same private state.
#[must_use]
pub fn path(state: &Path, session: [u8; 16]) -> PathBuf {
    state
        .join("infraternal-login-locks")
        .join(format!("{:032x}.launch", u128::from_be_bytes(session)))
}

/// Create a locked marker before publishing the person reservation or spawning.
///
/// The launcher inherits the locked open file description. The lock persists until the
/// last process in that launch releases it, including across infraternal agent restarts.
/// # Errors
/// Returns file creation or locking errors. The reservation syncs the shared directory.
pub fn create(path: &Path) -> io::Result<File> {
    let file = options().create_new(true).mode(0o600).open(path)?;
    if let Err(error) = file.try_lock() {
        let _ = fs::remove_file(path);
        return Err(io::Error::from(error));
    }
    Ok(file)
}

/// Acquire pre-PTY proof only when the marker still exists and no launcher holds it.
///
/// Keep the returned lock until the person record has been removed.
/// # Errors
/// Returns invalid marker metadata and filesystem or lock errors.
pub fn completed(path: &Path) -> io::Result<Option<File>> {
    let file = match options().open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Ok(None),
        Err(TryLockError::Error(error)) => return Err(error),
    }
    match matches_path(path, &file) {
        Ok(()) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// The inherited marker, kept across detach until the last safe point before PTY creation.
#[derive(Debug)]
pub(crate) struct LaunchProof {
    /// The locked file as inherited from the infraternal agent.
    file: File,
    /// The path whose presence would allow pre-PTY retirement after exit.
    path: PathBuf,
}

impl LaunchProof {
    /// Keep the parent's lock through a double fork and check its session-specific identity.
    pub(crate) fn inherit(state: &Path, session: [u8; 16], descriptor: i32) -> io::Result<Self> {
        let path = path(state, session);
        let file = crate::pty::duplicate_inherited_descriptor(descriptor)?;
        matches_path(&path, &file)?;
        Ok(Self { file, path })
    }

    /// Withdraw pre-PTY proof before creating any process that could outlive the shim.
    ///
    /// The removal is not synced to disk. A crash of this process or of the infraternal agent
    /// leaves the unlink visible to every later reader. Only a crash of the whole machine can
    /// bring the marker back, and then no terminal child survives either, so retiring the
    /// launch from the returned marker stays correct. Syncing the directory (a full flush on
    /// macOS) measured about 1.35 ms per terminal open against 10 us for the unlink alone (#629).
    pub(crate) fn begin_pty(&self) -> io::Result<()> {
        matches_path(&self.path, &self.file)?;
        fs::remove_file(&self.path)
    }
}

/// Open only a private marker; a malformed FIFO or symlink must never block or redirect cleanup.
fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    options
}

/// Verify that the checked path still names the same private file as the held descriptor.
fn matches_path(path: &Path, file: &File) -> io::Result<()> {
    let handle = file.metadata()?;
    let named = fs::symlink_metadata(path)?;
    if !private_marker(&handle)
        || !private_marker(&named)
        || (handle.dev(), handle.ino()) != (named.dev(), named.ino())
    {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// A marker has no content and is reachable through exactly one name owned by this user.
fn private_marker(metadata: &Metadata) -> bool {
    metadata.is_file()
        && metadata.uid() == nix::unistd::Uid::effective().as_raw()
        && metadata.mode() & 0o7777 == 0o600
        && metadata.nlink() == 1
        && metadata.len() == 0
}

/// Check the marker operations that run in the real shim before it creates a PTY.
#[cfg(test)]
mod tests {
    use super::*;

    /// A path stays unavailable while the launch holds its lock, and loses all proof before PTY launch.
    #[test]
    fn entering_pty_irrevocably_withdraws_pre_pty_proof() {
        let directory = infraternal_test_support::SocketTempDir::new("marker").unwrap();
        let path = directory.path().join("marker");
        let file = create(&path).unwrap();
        assert!(completed(&path).unwrap().is_none());
        let proof = LaunchProof {
            file,
            path: path.clone(),
        };
        proof.begin_pty().unwrap();
        drop(proof);
        assert!(completed(&path).unwrap().is_none());
        assert!(!path.exists());
    }
}
