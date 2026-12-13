//! The Mac start-over set aside on a scratch root (#876, Astra #901 r14 and r15 on the Mac).
//! The root, its folders and its files belong to the account running the tests, which stands
//! in for root. launchd's answer to "is the job stopped?" is given, and each question counted.
//! So these tests need no root and no launchd, and they cover the proofs and the move, not
//! launchd itself.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "a scratch-folder test fails loudly on any setup error"
)]

use std::cell::Cell;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use super::{Job, Refused, SetAside, held_path, set_aside};

/// The job's label.
const LABEL: &str = "kayg.infraternal.mesh";
/// The property list's name in the scratch root's `Library/LaunchDaemons`.
const PLIST: &str = "kayg.infraternal.mesh.plist";
/// The user-mode helper's label, which a set aside leaves alone.
const HELPER: &str = "kayg.infraternal.mesh-helper";
/// The install's program, the target of the command link `up` makes.
const PROGRAM: &str = "/Library/Application Support/infraternal/bin/infraternal";
/// The bytes the scratch install's own property list holds.
const OUR_PLIST: &[u8] = b"<plist>this build</plist>";

/// The tests' stand-in for `macos_service::is_written_machine_plist`.
fn ours(contents: &[u8]) -> bool {
    contents == OUR_PLIST
}

/// A private scratch root for one test, removed when it drops. It lives under the gate's state
/// root when one is set, else under the account's own cache, never in a shared folder.
struct Root(PathBuf);

impl Root {
    /// A fresh root with a whole install in it: the install folder with its program, receipt,
    /// agent and state, the property list and the command link. Folders are 0755 like a Mac's,
    /// the agent's own 0700.
    fn installed() -> Self {
        let parent = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
            || {
                nix::unistd::User::from_uid(nix::unistd::Uid::effective())
                    .unwrap()
                    .expect("test account has a home directory")
                    .dir
                    .join(".cache/infraternal-link-tests")
            },
            PathBuf::from,
        );
        std::fs::create_dir_all(&parent).unwrap();
        let root = nix::unistd::mkdtemp(&parent.join("sa-XXXXXX")).unwrap();
        // The kernel names files by their real path; the root is compared in that form.
        let root = Self(std::fs::canonicalize(root).unwrap());
        root.mode(Path::new(""), 0o755);
        for folder in [
            "Library",
            "Library/Application Support",
            "Library/Application Support/infraternal",
            "Library/Application Support/infraternal/bin",
            "Library/Application Support/infraternal/state",
            "Library/LaunchDaemons",
            "usr",
            "usr/local",
            "usr/local/bin",
        ] {
            root.folder(folder, 0o755);
        }
        root.folder("Library/Application Support/infraternal/agent", 0o700);
        root.file(
            "Library/Application Support/infraternal/bin/infraternal",
            b"program",
        );
        root.file(
            "Library/Application Support/infraternal/.machine-owner",
            b"receipt",
        );
        root.file(
            "Library/Application Support/infraternal/agent/key",
            b"agent key",
        );
        root.file(
            "Library/Application Support/infraternal/state/key",
            b"mesh key",
        );
        root.file(&format!("Library/LaunchDaemons/{PLIST}"), OUR_PLIST);
        std::os::unix::fs::symlink(PROGRAM, root.path("usr/local/bin/infraternal")).unwrap();
        root
    }

    /// A root with only the agent's data in its install folder: no program, receipt,
    /// property list or command link.
    fn data_only() -> Self {
        let root = Self::installed();
        for path in [
            "Library/Application Support/infraternal/bin/infraternal",
            "Library/Application Support/infraternal/.machine-owner",
            "usr/local/bin/infraternal",
        ] {
            std::fs::remove_file(root.path(path)).unwrap();
        }
        std::fs::remove_dir(root.path("Library/Application Support/infraternal/bin")).unwrap();
        std::fs::remove_file(root.path(&format!("Library/LaunchDaemons/{PLIST}"))).unwrap();
        root
    }

    /// `relative` under the root.
    fn path(&self, relative: &str) -> PathBuf {
        self.0.join(relative)
    }

    /// Make the folder `relative` with `mode`.
    fn folder(&self, relative: &str, mode: u32) {
        std::fs::create_dir(self.path(relative)).unwrap();
        self.mode(Path::new(relative), mode);
    }

    /// Write the file `relative`, 0644.
    fn file(&self, relative: &str, contents: &[u8]) {
        std::fs::write(self.path(relative), contents).unwrap();
        self.mode(Path::new(relative), 0o644);
    }

    /// Set the mode of `relative`.
    fn mode(&self, relative: &Path, mode: u32) {
        std::fs::set_permissions(self.0.join(relative), std::fs::Permissions::from_mode(mode))
            .unwrap();
    }

    /// Whether `relative` exists, without following a link.
    fn has(&self, relative: &str) -> bool {
        std::fs::symlink_metadata(self.path(relative)).is_ok()
    }

    /// The pending join's first retired folder.
    fn retired(&self) -> PathBuf {
        self.path("Library/Application Support/infraternal-join/retired-1")
    }
}

impl Drop for Root {
    /// Remove only this test's root, also after a failed assertion.
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run [`set_aside`] on `root`, launchd answering `stopped`. Returns the result and how many
/// times launchd was asked.
fn run(root: &Root, stopped: bool) -> (Result<Option<SetAside>, Refused>, u32) {
    let asked = Cell::new(0);
    let owner = nix::unistd::geteuid().as_raw();
    let done = set_aside(
        &root.0,
        owner,
        ours,
        &mut Job {
            label: LABEL,
            leave: &[HELPER],
            stopped: &mut || {
                asked.set(asked.get() + 1);
                Ok(stopped)
            },
        },
    );
    (done, asked.get())
}

/// With only the agent's data in the install folder and launchd showing the job stopped, the
/// whole folder goes into `retired-1`, root-only, and launchd is asked once.
#[test]
fn a_start_over_moves_an_install_folder_with_only_agent_data() {
    let root = Root::data_only();
    let (done, asked) = run(&root, true);
    let done = done.unwrap().expect("the folder was set aside");
    assert_eq!(asked, 1);
    assert_eq!(done.retired, root.retired());
    assert_eq!(done.kept, [root.retired()]);
    let retired = root.retired();
    assert_eq!(
        std::fs::read(retired.join("agent/agent/key")).unwrap(),
        b"agent key"
    );
    assert_eq!(
        std::fs::read(retired.join("agent/state/key")).unwrap(),
        b"mesh key"
    );
    assert!(!root.has("Library/Application Support/infraternal"));
    let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o777;
    assert_eq!(mode(&retired), 0o700);
    assert_eq!(mode(&retired.join("agent")), 0o700);

    // No install folder: nothing to do.
    let (done, _) = run(&root, true);
    assert!(done.unwrap().is_none());
}

/// Any install file refuses before launchd is asked, and nothing moves (D545): the program
/// folder, the receipt, this job's own property list, or anything at the command's place.
#[test]
fn any_install_file_refuses_and_moves_nothing() {
    let root = Root::installed();
    let (done, asked) = run(&root, true);
    assert!(matches!(done, Err(Refused::Installed)), "{done:?}");
    assert_eq!(asked, 0);
    assert!(root.has("Library/Application Support/infraternal/agent/key"));
    assert!(!root.retired().exists());

    for (relative, contents) in [
        (format!("Library/LaunchDaemons/{PLIST}"), OUR_PLIST),
        ("usr/local/bin/infraternal".to_owned(), b"a file".as_slice()),
        (
            "Library/Application Support/infraternal/.machine-owner".to_owned(),
            b"receipt".as_slice(),
        ),
    ] {
        let root = Root::data_only();
        root.file(&relative, contents);
        let (done, asked) = run(&root, true);
        assert!(
            matches!(done, Err(Refused::Installed)),
            "{relative}: {done:?}"
        );
        assert_eq!(asked, 0);
        assert!(root.has("Library/Application Support/infraternal/agent/key"));
    }
}

/// A job launchd shows loaded or running refuses, and nothing moves.
#[test]
fn a_running_job_refuses_and_moves_nothing() {
    let root = Root::data_only();
    let (done, asked) = run(&root, false);
    assert!(matches!(done, Err(Refused::Running)), "{done:?}");
    assert_eq!(asked, 1);
    assert!(root.has("Library/Application Support/infraternal/state/key"));
    assert!(!root.retired().exists());
}

/// A property list `up` didn't write is named and refused, launchd not asked: one of this
/// job's with other bytes, or one of the old `org.infraternal` labels. The user-mode helper's
/// is `up`'s own and doesn't stop the set aside.
#[test]
fn a_property_list_up_did_not_write_is_named_and_nothing_moves() {
    for (name, contents) in [
        (PLIST, b"<plist>someone else</plist>".as_slice()),
        (
            "org.infraternal.mesh.plist",
            b"<plist>old</plist>".as_slice(),
        ),
    ] {
        let root = Root::data_only();
        root.file(&format!("Library/LaunchDaemons/{name}"), contents);
        let (done, asked) = run(&root, true);
        match done {
            Err(Refused::UnknownJob(path)) => {
                assert_eq!(path, root.path(&format!("Library/LaunchDaemons/{name}")));
            }
            other => panic!("not refused: {other:?}"),
        }
        assert_eq!(asked, 0);
        assert!(root.has("Library/Application Support/infraternal/agent/key"));
    }

    let root = Root::data_only();
    root.file(
        &format!("Library/LaunchDaemons/{HELPER}.plist"),
        b"<plist>helper</plist>",
    );
    let (done, _) = run(&root, true);
    done.unwrap().expect("set aside");
    assert!(root.has(&format!("Library/LaunchDaemons/{HELPER}.plist")));
}

/// A folder on the way that others may change, or that is a link, is never trusted: nothing
/// moves and launchd is not asked.
#[test]
fn an_untrusted_folder_on_the_way_refuses_before_anything() {
    let root = Root::data_only();
    root.mode(Path::new("Library/Application Support"), 0o777);
    let (done, asked) = run(&root, true);
    assert!(matches!(done, Err(Refused::Failed(_))), "{done:?}");
    assert_eq!(asked, 0);
    assert!(root.has("Library/Application Support/infraternal/state/key"));

    let root = Root::data_only();
    std::fs::rename(
        root.path("Library/LaunchDaemons"),
        root.path("Library/LaunchDaemons.real"),
    )
    .unwrap();
    std::os::unix::fs::symlink("LaunchDaemons.real", root.path("Library/LaunchDaemons")).unwrap();
    let (done, asked) = run(&root, true);
    assert!(matches!(done, Err(Refused::Failed(_))), "{done:?}");
    assert_eq!(asked, 0);
    assert!(root.has("Library/Application Support/infraternal/state/key"));
}

/// The root helper finds its own program wherever it is now (Astra #901 r14 P2-3): a handle
/// opened before a rename names the new place after it, and it is the same file. A path that
/// now names another file is never taken for the program.
#[test]
fn the_held_program_is_found_after_a_rename() {
    let root = Root::installed();
    let program = root.path("Library/Application Support/infraternal/bin/infraternal");
    let held = std::fs::File::open(&program).unwrap();
    assert_eq!(held_path(&held).unwrap(), program);
    let moved = root.path("Library/Application Support/infraternal/bin/moved");
    std::fs::rename(&program, &moved).unwrap();
    assert_eq!(held_path(&held).unwrap(), moved);
    assert_eq!(std::fs::read(&moved).unwrap(), b"program");

    std::fs::remove_file(&moved).unwrap();
    std::fs::write(&moved, b"something else").unwrap();
    assert!(held_path(&held).is_err());
}
