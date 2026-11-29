//! Short per-run socket state paths for native fixtures, independent of build and home paths.
use infraternal_test_support::SocketTempDir;
use std::{ops::Deref, path::PathBuf};

/// Retains the private parent while callers pass path copies to real sessions.
pub(crate) struct FixtureState {
    path: PathBuf,
    #[expect(dead_code, reason = "keeps the shared private socket root alive")]
    socket_directory: SocketTempDir,
}

impl Deref for FixtureState {
    type Target = PathBuf;

    fn deref(&self) -> &PathBuf {
        &self.path
    }
}

impl AsRef<std::path::Path> for FixtureState {
    fn as_ref(&self) -> &std::path::Path {
        &self.path
    }
}

impl AsRef<std::ffi::OsStr> for FixtureState {
    fn as_ref(&self) -> &std::ffi::OsStr {
        self.path.as_os_str()
    }
}

impl Drop for FixtureState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

pub(crate) fn fixture_state() -> FixtureState {
    let default_root = PathBuf::from(std::env::var_os("HOME").expect("HOME for test scratch"))
        .join(".cache/codex-scratch/infraternal");
    let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or(default_root, PathBuf::from);
    fixture_state_in(&root)
}

/// Builds the fixture state under `root`, keeping its socket root private and short. The state
/// itself stays absent, so startup-refusal tests see no earlier state.
fn fixture_state_in(root: &std::path::Path) -> FixtureState {
    let socket_directory = SocketTempDir::in_root(
        root,
        "state/base/sessions/sessions/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.sock",
    )
    .expect("create private socket fixture root");
    // Leave the state itself absent for startup-refusal tests. The session
    // constructor must still create and validate its own private directory.
    FixtureState {
        path: socket_directory.path().join("state"),
        socket_directory,
    }
}

/// A deep root still yields private, short socket paths, and dropping the fixture removes them.
#[test]
fn deep_root_keeps_real_sockets_private_and_cleans_up_on_drop() {
    use std::os::unix::{fs::PermissionsExt, net::UnixListener};

    let fixture =
        fixture_state_in(&PathBuf::from("/unavailable").join("deep-worktree-".repeat(12)));
    let parent = fixture.parent().unwrap().to_path_buf();
    assert_eq!(
        parent.parent().unwrap(),
        infraternal_test_support::fallback_root().as_path()
    );
    assert_eq!(
        std::fs::metadata(&parent).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert!(!fixture.exists(), "startup-refusal tests need absent state");
    std::fs::create_dir_all(fixture.join("sessions")).unwrap();
    for suffix in ["sock", "upstream"] {
        let path = fixture.join(format!("sessions/{}.{}", "a".repeat(32), suffix));
        drop(UnixListener::bind(path).unwrap());
    }
    drop(fixture);
    assert!(!parent.exists());
}
