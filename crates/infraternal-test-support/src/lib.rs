//! Holds small test-only helpers shared across packages without entering product builds.

/// A test stand-in browser and coordinator for the real-binary terminal oracles (#893).
#[cfg(feature = "fd-browser-peer")]
pub mod fd_browser_peer;
/// On-disk SQLite pools for tests, switched to WAL without fsync before they open (#963).
#[cfg(feature = "sqlite")]
pub mod sqlite;

use std::{
    fs::{self, DirBuilder},
    io,
    ops::Deref,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, PermissionsExt},
        net::SocketAddr,
    },
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

/// Gives each test process a fresh directory name and retries collisions safely.
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

/// Owns one private directory whose socket paths fit the current Unix platform.
///
/// The helper first tries the requested temporary root. If the longest socket
/// suffix supplied by the caller would not fit, it uses a unique directory below
/// [`fallback_root`]. The same directory stays alive until this value drops.
pub struct SocketTempDir {
    path: PathBuf,
}

impl SocketTempDir {
    /// Creates a private socket directory below `TMPDIR` when its socket path fits.
    ///
    /// `socket_suffix` is the longest path, relative to the returned directory,
    /// that the fixture will pass to a Unix socket bind or connect call.
    ///
    /// # Errors
    ///
    /// Returns an error when `socket_suffix` is not a plain relative path, or when no
    /// private directory can be created below `TMPDIR` or `/tmp`.
    pub fn new(socket_suffix: impl AsRef<Path>) -> io::Result<Self> {
        Self::in_root(std::env::temp_dir(), socket_suffix)
    }

    /// Creates a private socket directory below `root`, falling back to [`fallback_root`] if needed.
    ///
    /// This variant lets fixtures honor a job-specific state root and lets the
    /// regression tests model a long `TMPDIR` without changing process-global environment.
    ///
    /// # Errors
    ///
    /// Returns an error when `socket_suffix` is not a plain relative path, or when neither
    /// `root` nor the fallback root can hold a private directory whose socket path fits.
    pub fn in_root(root: impl AsRef<Path>, socket_suffix: impl AsRef<Path>) -> io::Result<Self> {
        let root = root.as_ref();
        let suffix = socket_suffix.as_ref();
        validate_suffix(suffix)?;

        if let Some(directory) = create_below(root, suffix)? {
            return Ok(directory);
        }
        // Prefer the account's runtime directory, which passes trusted-path checks. Its path is
        // longer than /tmp's, so a suffix that only fits under /tmp is still served from there.
        for fallback in [fallback_root(), PathBuf::from("/tmp")] {
            if let Some(directory) = create_below(&fallback, suffix)? {
                return Ok(directory);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket path suffix is too long for the private fallback directories",
        ))
    }

    /// Returns the directory that owns this fixture's temporary files and sockets.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl AsRef<Path> for SocketTempDir {
    /// Lets standard path APIs use the owned directory without copying it.
    fn as_ref(&self) -> &Path {
        self.path()
    }
}

impl AsRef<std::ffi::OsStr> for SocketTempDir {
    /// Lets command arguments and environment builders borrow the owned path.
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.path.as_os_str()
    }
}

impl Deref for SocketTempDir {
    type Target = PathBuf;

    /// Lets fixture code use standard path methods while this value owns cleanup.
    fn deref(&self) -> &PathBuf {
        &self.path
    }
}

impl Drop for SocketTempDir {
    /// Removes this fixture directory, including any socket files left behind.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Returns the private directory where socket fixtures go when `TMPDIR` is too long.
///
/// The per-user runtime directory `/run/user/<uid>` is owned by the account and is mode 0700,
/// so the product's trusted-path checks accept fixtures placed under it. Shared `/tmp` is only
/// the last resort: its sticky, world-writable ancestor fails those checks. The owner is read
/// from `/proc/self`, which the kernel gives to the running process's effective uid, so no libc
/// call is needed.
#[must_use]
pub fn fallback_root() -> PathBuf {
    let Ok(own) = fs::metadata("/proc/self") else {
        return PathBuf::from("/tmp");
    };
    let runtime = PathBuf::from(format!("/run/user/{}", own.uid()));
    match fs::metadata(&runtime) {
        // No group or other bits: the directory is private to its owner.
        Ok(dir) if dir.is_dir() && dir.uid() == own.uid() && dir.mode().trailing_zeros() >= 6 => {
            runtime
        }
        _ => PathBuf::from("/tmp"),
    }
}

/// Rejects absolute and parent-relative suffixes before they are joined to a private root.
fn validate_suffix(suffix: &Path) -> io::Result<()> {
    if suffix.as_os_str().is_empty()
        || suffix
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unix socket suffix must be a non-empty relative path without parent components",
        ));
    }
    Ok(())
}

/// Creates a private unique child of `parent` when `suffix` fits in `sun_path`.
fn create_below(parent: &Path, suffix: &Path) -> io::Result<Option<SocketTempDir>> {
    for _ in 0..128 {
        let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
        let name = format!("is-{:x}-{:x}", std::process::id(), sequence);
        let path = parent.join(name);
        let socket_path = path.join(suffix);
        if SocketAddr::from_pathname(&socket_path).is_err() {
            return Ok(None);
        }

        fs::create_dir_all(parent)?;
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&path) {
            Ok(()) => {
                // `mode(0o700)` is already private under every umask; set the exact mode too.
                let directory = SocketTempDir { path };
                fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
                return Ok(Some(directory));
            }
            // A clash with another fixture's name retries with the next sequence number.
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not choose an unused Unix socket fixture directory",
    ))
}

#[cfg(test)]
mod tests {
    //! Checks private directory ownership for ordinary and overlong temporary roots.

    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::os::unix::{ffi::OsStrExt, fs::PermissionsExt, net::UnixListener};

    /// Uses the requested root when the complete socket pathname fits.
    #[test]
    fn a_short_root_keeps_the_socket_below_the_requested_directory() {
        let fixture = SocketTempDir::in_root("/tmp", "probe.sock").unwrap();
        let socket = fixture.path().join("probe.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        assert_eq!(fixture.path().parent(), Some(Path::new("/tmp")));
        assert_eq!(
            fs::metadata(fixture.path()).unwrap().permissions().mode() & 0o777,
            0o700
        );
        drop(listener);
    }

    /// Runs a real helper call with a long TMPDIR in an isolated test process.
    #[test]
    fn a_long_tmpdir_uses_a_private_short_socket_root_and_cleans_up_on_drop() {
        const CHILD: &str = "INFRATERAL_TEST_SUPPORT_LONG_TMPDIR_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let tmpdir = std::env::temp_dir();
            assert!(tmpdir.as_os_str().as_bytes().len() >= 60);
            let suffix = PathBuf::from("sessions").join(format!("{}.sock", "a".repeat(32)));
            let fixture = SocketTempDir::new(&suffix).unwrap();
            let directory = fixture.path().to_path_buf();
            let socket = directory.join(&suffix);
            fs::create_dir_all(socket.parent().unwrap()).unwrap();
            let listener = UnixListener::bind(&socket).unwrap();
            assert_eq!(directory.parent(), Some(fallback_root().as_path()));
            assert_eq!(
                fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
                0o700
            );
            drop(listener);
            drop(fixture);
            assert!(
                !directory.exists(),
                "the owned socket directory was not removed"
            );
            assert!(!tmpdir.exists(), "the too-long TMPDIR was created");
            return;
        }

        let long_tmpdir = PathBuf::from("/tmp").join("j1391-".to_owned() + &"x".repeat(60));
        let test_name = std::thread::current().name().unwrap().to_owned();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &test_name, "--nocapture"])
            .env(CHILD, "1")
            .env("TMPDIR", &long_tmpdir)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "long-TMPDIR child failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
