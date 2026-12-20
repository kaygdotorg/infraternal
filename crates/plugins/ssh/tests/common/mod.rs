//! Gives SSH fixtures owned roots short enough for their longest Linux Unix-socket path.
#![allow(clippy::expect_used)]

use infraternal_test_support::SocketTempDir;
use std::{ops::Deref, path::PathBuf};

const RECOVERY_SOCKET_SUFFIX_BYTES: usize = 72;

/// Must outlive fixture children; its unique directory is removed on drop.
pub struct ScratchRoot {
    directory: SocketTempDir,
}

impl Deref for ScratchRoot {
    type Target = std::path::Path;

    fn deref(&self) -> &std::path::Path {
        self.directory.path()
    }
}

impl AsRef<std::path::Path> for ScratchRoot {
    fn as_ref(&self) -> &std::path::Path {
        self.directory.path()
    }
}

impl AsRef<std::ffi::OsStr> for ScratchRoot {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.directory.path().as_os_str()
    }
}

/// A fresh scratch folder for one test, under this account's cache, removed when it drops.
pub fn scratch() -> ScratchRoot {
    let home = PathBuf::from(std::env::var_os("HOME").expect("HOME for test scratch"));
    let process_id = format!("{:x}", std::process::id());
    let default_root = home.join(".cache").join(&process_id);
    let requested = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map(PathBuf::from);
    scratch_root(requested, default_root)
}

/// Chooses the requested scratch root, or the default, and gives it a private socket directory.
fn scratch_root(requested: Option<PathBuf>, default_root: PathBuf) -> ScratchRoot {
    let requested = requested.unwrap_or(default_root);
    // Reserve the same 80-byte relative pathname used by the limit regression
    // below; the fixture root itself stays independently owned and private.
    let socket_suffix = "a".repeat(RECOVERY_SOCKET_SUFFIX_BYTES + 8);
    let directory =
        SocketTempDir::in_root(requested, socket_suffix).expect("create private SSH fixture root");
    ScratchRoot { directory }
}

/// A deep scratch root falls back to a private, short socket directory that is removed on drop.
#[test]
#[allow(clippy::unwrap_used)]
fn deep_scratch_fallback_is_private_short_and_owned() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};

    let deep = PathBuf::from("/unavailable").join("deep-worktree-".repeat(12));
    let scratch = scratch_root(Some(deep.clone()), deep);
    let path = scratch.directory.path().to_path_buf();
    // The helper uses the runtime directory when the suffix fits there, and /tmp otherwise.
    let parent = path.parent().unwrap();
    assert!(
        parent == infraternal_test_support::fallback_root()
            || parent == std::path::Path::new("/tmp"),
        "fallback fixture left the private roots: {}",
        parent.display()
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o700
    );
    // Exercise the full reserved suffix, including the fixture's subdirectory.
    let socket = path.join("a".repeat(RECOVERY_SOCKET_SUFFIX_BYTES + 8));
    drop(UnixListener::bind(socket).unwrap());
    drop(scratch);
    assert!(!path.exists());
}

/// A foreground fake master owns a private socket for public-option tests only.
/// Real authentication, connection reuse and trust are tested by the sshd fixture.
/// `master.ready` acknowledges the bound socket so virtual-clock tests can wake
/// readiness polling after external work, without charging it to a deadline.
#[allow(
    dead_code,
    reason = "Shared fixture is also compiled into tests without an SSH master."
)]
pub fn master_fixture(root: &std::path::Path) -> PathBuf {
    let path = root.join("master.py");
    std::fs::write(
        &path,
        r#""""Own a synthetic control socket until the test's process-group scope retires."""
import os
import socket
import sys
import time
path = sys.argv[sys.argv.index('-S') + 1]
# Publish a private socket at bind; chmod afterwards can race the client's
# strict metadata check when the fixture is preempted on a loaded host.
os.umask(0o177)
listener = socket.socket(socket.AF_UNIX)
listener.bind(path)
os.chmod(path, 0o600)
listener.listen(1)
with open(os.path.join(os.path.dirname(__file__), 'master.ready'), 'w'):
    pass
while True:
    time.sleep(3600)
"#,
    )
    .expect("write public-policy master fixture");
    path
}
