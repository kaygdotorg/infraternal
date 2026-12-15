//! Unit tests for the world-executable CLI image and `/usr/local/bin/infraternal` link (#211).
#![expect(
    clippy::unwrap_used,
    reason = "unit tests unwrap fixture setup and assertions"
)]
use super::*;
use std::io::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Isolated temporary root for one CLI-link test, removed on drop.
struct Fixture {
    /// Root folder under `TMPDIR`.
    root: PathBuf,
    /// Configured `lib_dir` and `path_link` inside `root`.
    paths: CliPaths,
}

impl Fixture {
    /// Create a fresh temporary root with a `sources/` folder for fake release images.
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!("cli-link-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o755)
            .recursive(true)
            .create(root.join("sources"))
            .unwrap();
        let paths = CliPaths {
            lib_dir: root.join("usr/local/lib/infraternal"),
            path_link: root.join("usr/local/bin/infraternal"),
        };
        Self { root, paths }
    }

    /// Write a private (`0700`) release image named `name` with `bytes`, like `<data>/updates/releases/`.
    fn image(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.root.join("sources").join(name);
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// A labeller that labels nothing, for tests that focus on file and symlink behavior; it only
/// checks the staged file can still be read.
fn noop_label(file: &File) -> io::Result<()> {
    file.metadata().map(drop)
}

/// Every readable copy counts as labelled: the test folders have no `SELinux` policy.
fn labelled(file: &File) -> io::Result<bool> {
    file.metadata().map(|_| true)
}

/// Test steps: no label, every copy labelled, and the real folder syncs.
fn steps() -> Steps<'static> {
    Steps::new(&noop_label, &labelled)
}

/// Makes [`check_link`] treat a symlink owned by the current account as owned by another
/// account until dropped, so an unprivileged test can stand in for a foreign-owned link.
struct OtherOwner;

impl OtherOwner {
    /// Start treating the current account's links as another account's.
    fn new() -> Self {
        super::TEST_LINK_OWNER.set(Some(nix::unistd::geteuid().as_raw().wrapping_add(1)));
        Self
    }
}

impl Drop for OtherOwner {
    /// Restore the process's own account.
    fn drop(&mut self) {
        super::TEST_LINK_OWNER.set(None);
    }
}

/// The raw targets that read like the copy but are not the exact link: trailing slash, `.`
/// component, and a relative target.
fn noncanonical_targets(f: &Fixture) -> [String; 3] {
    [
        format!("{}/", f.paths.active().display()),
        format!("{}/./infraternal", f.paths.lib_dir.display()),
        "../lib/infraternal/infraternal".to_owned(),
    ]
}

/// Fresh publish creates `lib_dir` (0755), installs a world-executable copy (0755), and links `path_link`.
#[test]
fn publish_fresh_creates_world_executable_copy_and_link() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");

    let outcome = publish(&img_a, &f.paths, &steps()).unwrap();
    assert_eq!(
        outcome,
        PublishOutcome::Updated {
            previous_saved: false
        }
    );
    assert_eq!(
        std::fs::symlink_metadata(&f.paths.lib_dir).unwrap().mode() & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::symlink_metadata(f.paths.active()).unwrap().mode() & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v1-binary"
    );
    assert!(!f.paths.previous().exists());
    assert_eq!(
        std::fs::read_link(&f.paths.path_link).unwrap(),
        f.paths.active()
    );
    assert_eq!(check_link(&f.paths).unwrap(), LinkStatus::Current);
}

/// Upgrading replaces the active copy atomically, preserves the previous copy, and idempotent
/// re-publishing does not clobber the preserved previous copy.
#[test]
fn publish_upgrade_keeps_previous_and_idempotent_republish_preserves_it() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");

    publish(&img_a, &f.paths, &steps()).unwrap();
    let inode_a = std::fs::symlink_metadata(f.paths.active()).unwrap().ino();

    // A stop can leave the previous image saved while the old CLI is still active.
    std::fs::hard_link(f.paths.active(), f.paths.previous()).unwrap();
    let outcome = publish(&img_b, &f.paths, &steps()).unwrap();
    assert_eq!(
        outcome,
        PublishOutcome::Updated {
            previous_saved: true
        }
    );
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v2-binary"
    );
    assert_eq!(
        std::fs::read(f.paths.previous()).unwrap(),
        b"release-v1-binary"
    );
    assert_eq!(
        std::fs::symlink_metadata(f.paths.previous()).unwrap().ino(),
        inode_a,
        "previous copy preserves the original active inode"
    );
    let mut names: Vec<_> = std::fs::read_dir(&f.paths.lib_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            std::ffi::OsStr::new(ACTIVE_NAME),
            std::ffi::OsStr::new(PREVIOUS_NAME)
        ],
        "a rename onto a second name of the same file left the temporary name"
    );

    // A stop after publishing the active image can leave no PATH link.
    std::fs::remove_file(&f.paths.path_link).unwrap();
    let repeat = publish(&img_b, &f.paths, &steps()).unwrap();
    assert_eq!(repeat, PublishOutcome::Unchanged);
    assert_eq!(check_link(&f.paths).unwrap(), LinkStatus::Current);
    assert_eq!(
        std::fs::read(f.paths.previous()).unwrap(),
        b"release-v1-binary"
    );
}

/// Existing symlinks to earlier infraternal releases (such as `/opt/infraternal/.../infraternal`)
/// are recognized as ours and atomically re-pointed.
#[test]
fn publish_repoints_older_infraternal_symlink() {
    let f = Fixture::new();
    let img_b = f.image("v2", b"release-v2-binary");
    std::fs::create_dir_all(f.paths.path_link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink(
        "/opt/infraternal/edge-20261122T202819Z/infraternal",
        &f.paths.path_link,
    )
    .unwrap();

    assert!(matches!(check_link(&f.paths).unwrap(), LinkStatus::Ours(_)));
    publish(&img_b, &f.paths, &steps()).unwrap();
    assert_eq!(
        std::fs::read_link(&f.paths.path_link).unwrap(),
        f.paths.active()
    );
    assert_eq!(
        std::fs::read(&f.paths.path_link).unwrap(),
        b"release-v2-binary"
    );
}

/// A foreign regular file at `/usr/local/bin/infraternal` is refused loudly and never overwritten,
/// and `lib_dir` is not created.
#[test]
fn publish_refuses_foreign_regular_file_without_touching_anything() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    std::fs::create_dir_all(f.paths.path_link.parent().unwrap()).unwrap();
    std::fs::write(&f.paths.path_link, b"custom-user-script").unwrap();

    let err = publish(&img_a, &f.paths, &steps()).unwrap_err();
    assert!(matches!(err, CliLinkError::Foreign { .. }), "{err}");
    assert_eq!(
        std::fs::read(&f.paths.path_link).unwrap(),
        b"custom-user-script"
    );
    assert!(!f.paths.lib_dir.exists());
}

/// A symlink to a non-infraternal binary is refused loudly and left untouched.
#[test]
fn publish_refuses_foreign_symlink_without_touching_anything() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    std::fs::create_dir_all(f.paths.path_link.parent().unwrap()).unwrap();
    std::os::unix::fs::symlink("/usr/bin/some-other-tool", &f.paths.path_link).unwrap();

    let err = publish(&img_a, &f.paths, &steps()).unwrap_err();
    assert!(matches!(err, CliLinkError::Foreign { .. }), "{err}");
    assert_eq!(
        std::fs::read_link(&f.paths.path_link).unwrap(),
        Path::new("/usr/bin/some-other-tool")
    );
    assert!(!f.paths.lib_dir.exists());
}

/// A folder named `infraternal` above the target never makes a link ours (#805).
///
/// The earlier rule accepted any target with an `infraternal` folder anywhere
/// in its path, so root would have replaced a link into `/home/infraternal/`.
/// Every target here sits below such a folder but outside the CLI image folder
/// and the system install folders, so the link must be refused and kept.
#[test]
fn a_folder_named_infraternal_above_the_target_does_not_make_it_ours() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    std::fs::create_dir_all(f.paths.path_link.parent().unwrap()).unwrap();
    let home = f.root.join("home/infraternal");
    for target in [
        home.join("tool/infraternal"),
        home.join("src/infraternal/target/release/live"),
        PathBuf::from("/opt/infraternal-other/current"),
        PathBuf::from("/home/infraternal/bin/infraternal"),
    ] {
        std::os::unix::fs::symlink(&target, &f.paths.path_link).unwrap();
        let err = publish(&img_a, &f.paths, &steps()).unwrap_err();
        assert!(
            matches!(err, CliLinkError::Foreign { .. }),
            "{target:?}: {err}"
        );
        assert_eq!(std::fs::read_link(&f.paths.path_link).unwrap(), target);
        std::fs::remove_file(&f.paths.path_link).unwrap();
    }
    assert!(!f.paths.lib_dir.exists());

    // The same names inside the CLI image folder or a system install folder are ours.
    for target in [
        f.paths.lib_dir.join("old/live"),
        PathBuf::from("/var/lib/infraternal/updates/current/infraternal"),
    ] {
        std::os::unix::fs::symlink(&target, &f.paths.path_link).unwrap();
        assert_eq!(check_link(&f.paths).unwrap(), LinkStatus::Ours(target));
        std::fs::remove_file(&f.paths.path_link).unwrap();
    }
}

/// A directory at `/usr/local/bin/infraternal` is refused loudly and left untouched.
#[test]
fn publish_refuses_foreign_directory() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    std::fs::create_dir_all(&f.paths.path_link).unwrap();

    let err = publish(&img_a, &f.paths, &steps()).unwrap_err();
    assert!(matches!(err, CliLinkError::Foreign { .. }), "{err}");
    assert!(f.paths.path_link.is_dir());
}

/// Rollback restores `infraternal.previous` over the active CLI copy while keeping `0755` and the symlink.
#[test]
fn restore_puts_previous_cli_back_on_rollback() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");

    publish(&img_a, &f.paths, &steps()).unwrap();
    publish(&img_b, &f.paths, &steps()).unwrap();
    assert_eq!(
        std::fs::read(&f.paths.path_link).unwrap(),
        b"release-v2-binary"
    );

    let outcome = restore(&f.paths, None, &steps()).unwrap();
    assert_eq!(outcome, RestoreOutcome::RestoredPrevious);
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v1-binary"
    );
    assert_eq!(
        std::fs::read(&f.paths.path_link).unwrap(),
        b"release-v1-binary"
    );
    assert_eq!(
        std::fs::symlink_metadata(f.paths.active()).unwrap().mode() & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::read(f.paths.previous()).unwrap(),
        b"release-v2-binary",
        "the image rolled back from is kept as the previous copy"
    );
}

/// When `infraternal.previous` does not exist yet (first rollback after upgrading from a pre-J1147
/// server), `restore` copies the fallback image into place.
#[test]
fn restore_uses_fallback_when_previous_copy_is_absent() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");

    // Simulate a server that upgraded to v2 without a prior `/usr/local/lib/infraternal` copy.
    publish(&img_b, &f.paths, &steps()).unwrap();
    assert!(!f.paths.previous().exists());

    let outcome = restore(&f.paths, Some(&img_a), &steps()).unwrap();
    assert_eq!(outcome, RestoreOutcome::RestoredFromFallback);
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v1-binary"
    );
    assert_eq!(
        std::fs::symlink_metadata(f.paths.active()).unwrap().mode() & 0o777,
        0o755
    );
    assert_eq!(
        std::fs::read_link(&f.paths.path_link).unwrap(),
        f.paths.active()
    );
}

/// Rollback also refuses a foreign `/usr/local/bin/infraternal` loudly without modifying anything.
#[test]
fn restore_refuses_foreign_link() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    publish(&img_b, &f.paths, &steps()).unwrap();

    // Replace the symlink with a foreign file.
    std::fs::remove_file(&f.paths.path_link).unwrap();
    std::fs::write(&f.paths.path_link, b"foreign").unwrap();

    let err = restore(&f.paths, None, &steps()).unwrap_err();
    assert!(matches!(err, CliLinkError::Foreign { .. }), "{err}");
    assert_eq!(std::fs::read(&f.paths.path_link).unwrap(), b"foreign");
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v2-binary"
    );
}

/// The `SELinux` label callback runs on the staged file before rename; if labeling fails, the
/// active copy is unchanged and the staged temporary file is removed.
#[test]
fn publish_labels_before_rename_and_cleans_up_on_label_failure() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");

    let calls = AtomicUsize::new(0);
    let counting = |_: &File| -> io::Result<()> {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    publish(&img_a, &f.paths, &Steps::new(&counting, &labelled)).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let refusing = |_: &File| -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "simulated SELinux refusal",
        ))
    };
    let err = publish(&img_b, &f.paths, &Steps::new(&refusing, &labelled)).unwrap_err();
    assert!(matches!(err, CliLinkError::Label(_)), "{err}");
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v1-binary"
    );
    let leftovers: Vec<_> = std::fs::read_dir(&f.paths.lib_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(leftovers, [std::ffi::OsStr::new(ACTIVE_NAME)]);
}

/// A group- or world-writable `lib_dir`, or a symlinked `lib_dir`, is refused as unsafe.
#[test]
fn publish_refuses_unsafe_lib_dir() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    std::fs::create_dir_all(&f.paths.lib_dir).unwrap();
    std::fs::set_permissions(&f.paths.lib_dir, std::fs::Permissions::from_mode(0o775)).unwrap();

    let err = publish(&img_a, &f.paths, &steps()).unwrap_err();
    assert!(matches!(err, CliLinkError::UnsafeDir { .. }), "{err}");

    // Symlinked `lib_dir` is also refused.
    std::fs::remove_dir(&f.paths.lib_dir).unwrap();
    let other = f.root.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::os::unix::fs::symlink(&other, &f.paths.lib_dir).unwrap();
    let err = publish(&img_a, &f.paths, &steps()).unwrap_err();
    assert!(matches!(err, CliLinkError::UnsafeDir { .. }), "{err}");
}

/// An update with the same bytes over a copy that already is `0755` and labelled writes
/// nothing: no label call, the same inode.
#[test]
fn an_identical_conforming_copy_is_never_relabelled() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    let inode = std::fs::symlink_metadata(f.paths.active()).unwrap().ino();

    let calls = AtomicUsize::new(0);
    let counting = |_: &File| -> io::Result<()> {
        calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    };
    let outcome = publish(&img_a, &f.paths, &Steps::new(&counting, &labelled)).unwrap();

    assert_eq!(outcome, PublishOutcome::Unchanged);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the copy was relabelled");
    assert_eq!(
        std::fs::symlink_metadata(f.paths.active()).unwrap().ino(),
        inode
    );
}

/// An identical copy with the wrong mode is replaced by a fresh `0755` copy, never `chmod`ed
/// in place, and `infraternal.previous` stays as it was.
#[test]
fn an_identical_copy_with_the_wrong_mode_is_replaced_not_chmodded() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    publish(&img_b, &f.paths, &steps()).unwrap();
    std::fs::set_permissions(f.paths.active(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let inode = std::fs::symlink_metadata(f.paths.active()).unwrap().ino();

    assert_eq!(
        publish(&img_b, &f.paths, &steps()).unwrap(),
        PublishOutcome::Unchanged
    );

    let active = std::fs::symlink_metadata(f.paths.active()).unwrap();
    assert_ne!(active.ino(), inode, "the copy was changed in place");
    assert_eq!(active.mode() & 0o7777, 0o755);
    assert_eq!(
        std::fs::read(f.paths.previous()).unwrap(),
        b"release-v1-binary"
    );
}

/// An update replaces a trailing-slash link, a `./` link and a relative link to the copy with
/// the exact absolute link, never leaving them as the current link.
#[test]
fn publish_replaces_noncanonical_links_to_the_copy() {
    let f = Fixture::new();
    let img = f.image("v1", b"release-v1-binary");
    publish(&img, &f.paths, &steps()).unwrap();
    for target in noncanonical_targets(&f) {
        std::fs::remove_file(&f.paths.path_link).unwrap();
        std::os::unix::fs::symlink(&target, &f.paths.path_link).unwrap();
        assert!(
            matches!(check_link(&f.paths).unwrap(), LinkStatus::Ours(_)),
            "{target}"
        );
        let before = std::fs::symlink_metadata(&f.paths.path_link).unwrap();

        assert_eq!(
            publish(&img, &f.paths, &steps()).unwrap(),
            PublishOutcome::Unchanged
        );

        assert_eq!(
            std::fs::read_link(&f.paths.path_link).unwrap(),
            f.paths.active()
        );
        assert_ne!(
            std::fs::symlink_metadata(&f.paths.path_link).unwrap().ino(),
            before.ino(),
            "the link was left as it was after {target}"
        );
    }
}

/// A rollback replaces a trailing-slash link, a `./` link and a relative link to the copy with
/// the exact absolute link, never leaving them as the current link.
#[test]
fn restore_replaces_noncanonical_links_to_the_copy() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    publish(&img_b, &f.paths, &steps()).unwrap();
    for target in noncanonical_targets(&f) {
        std::fs::remove_file(&f.paths.path_link).unwrap();
        std::os::unix::fs::symlink(&target, &f.paths.path_link).unwrap();
        assert!(
            matches!(check_link(&f.paths).unwrap(), LinkStatus::Ours(_)),
            "{target}"
        );
        let before = std::fs::symlink_metadata(&f.paths.path_link).unwrap();
        assert_eq!(
            restore(&f.paths, None, &steps()).unwrap(),
            RestoreOutcome::RestoredPrevious
        );
        assert_eq!(
            std::fs::read_link(&f.paths.path_link).unwrap(),
            f.paths.active()
        );
        assert_ne!(
            std::fs::symlink_metadata(&f.paths.path_link).unwrap().ino(),
            before.ino(),
            "the link was left as it was after {target}"
        );
    }
}

/// A link owned by another account is never the current link: update and rollback replace it
/// with a link this account owns, even when it names the exact copy.
#[test]
fn publish_and_restore_replace_a_link_owned_by_another_account() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    let before = std::fs::symlink_metadata(&f.paths.path_link).unwrap();
    {
        let _other = OtherOwner::new();
        assert!(matches!(check_link(&f.paths).unwrap(), LinkStatus::Ours(_)));
        assert_eq!(
            publish(&img_a, &f.paths, &steps()).unwrap(),
            PublishOutcome::Unchanged
        );
        assert_eq!(
            std::fs::read_link(&f.paths.path_link).unwrap(),
            f.paths.active()
        );
        assert_ne!(
            std::fs::symlink_metadata(&f.paths.path_link).unwrap().ino(),
            before.ino()
        );
    }
    publish(&img_b, &f.paths, &steps()).unwrap();
    let before = std::fs::symlink_metadata(&f.paths.path_link).unwrap();
    {
        let _other = OtherOwner::new();
        assert_eq!(
            restore(&f.paths, None, &steps()).unwrap(),
            RestoreOutcome::RestoredPrevious
        );
        assert_eq!(
            std::fs::read_link(&f.paths.path_link).unwrap(),
            f.paths.active()
        );
        assert_ne!(
            std::fs::symlink_metadata(&f.paths.path_link).unwrap().ino(),
            before.ino()
        );
    }
}

/// An update refuses a symlink, directory or writable file at the active copy's name instead
/// of overwriting it or removing it in a failed undo.
#[test]
fn publish_refuses_a_foreign_entry_at_the_active_name() {
    for kind in ["symlink", "directory", "writable"] {
        let f = Fixture::new();
        let img = f.image("v1", b"release-v1-binary");
        publish(&img, &f.paths, &steps()).unwrap();
        let active = f.paths.active();
        std::fs::remove_file(&active).unwrap();
        match kind {
            "symlink" => std::os::unix::fs::symlink(&img, &active).unwrap(),
            "directory" => std::fs::create_dir(&active).unwrap(),
            "writable" => {
                std::fs::write(&active, b"foreign").unwrap();
                std::fs::set_permissions(&active, std::fs::Permissions::from_mode(0o777)).unwrap();
            }
            _ => unreachable!(),
        }
        let before = std::fs::symlink_metadata(&active).unwrap();

        let err = publish(&img, &f.paths, &steps()).unwrap_err();
        assert!(
            matches!(err, CliLinkError::UnsafeImage { .. }),
            "{kind}: {err}"
        );

        let after = std::fs::symlink_metadata(&active).unwrap();
        assert_eq!(after.file_type(), before.file_type(), "{kind}");
        assert_eq!(after.ino(), before.ino(), "{kind}");
        match kind {
            "symlink" => assert_eq!(std::fs::read_link(&active).unwrap(), img),
            "directory" => assert!(active.is_dir()),
            "writable" => assert_eq!(std::fs::read(&active).unwrap(), b"foreign"),
            _ => unreachable!(),
        }
        assert!(!f.paths.previous().exists(), "{kind}");
    }
}

/// A sync failing after the new link was renamed into place puts the copy, the previous copy
/// and the old link back, exactly as they were.
#[test]
fn a_late_link_failure_puts_everything_back() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    let img_c = f.image("v3", b"release-v3-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    publish(&img_b, &f.paths, &steps()).unwrap();
    std::fs::remove_file(&f.paths.path_link).unwrap();
    std::os::unix::fs::symlink("/opt/infraternal/infraternal", &f.paths.path_link).unwrap();
    let inode = std::fs::symlink_metadata(f.paths.active()).unwrap().ino();
    let failing = |folder: Held<'_>, at: cli_swap::Point| {
        if at == cli_swap::Point::Link {
            return Err(io::Error::from(io::ErrorKind::ReadOnlyFilesystem));
        }
        cli_swap::sync_folder(folder, at)
    };
    let failing_steps = Steps {
        label: &noop_label,
        labelled: &labelled,
        sync: &failing,
    };

    let err = publish(&img_c, &f.paths, &failing_steps).unwrap_err();

    assert!(matches!(err, CliLinkError::Io { .. }), "{err}");
    assert_eq!(
        std::fs::symlink_metadata(f.paths.active()).unwrap().ino(),
        inode
    );
    assert_eq!(
        std::fs::read(f.paths.previous()).unwrap(),
        b"release-v1-binary"
    );
    assert_eq!(
        std::fs::read_link(&f.paths.path_link).unwrap(),
        Path::new("/opt/infraternal/infraternal")
    );
    let mut names: Vec<_> = std::fs::read_dir(&f.paths.lib_dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            std::ffi::OsStr::new(ACTIVE_NAME),
            std::ffi::OsStr::new(PREVIOUS_NAME)
        ]
    );
}

/// An update waits while another publish (a system `server init`) holds the lock on the
/// copy's folder, and goes on once it is released.
#[test]
fn an_update_waits_for_the_publish_lock() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    let folder = File::open(&f.paths.lib_dir).unwrap();
    let held = nix::fcntl::Flock::lock(folder, nix::fcntl::FlockArg::LockExclusive).unwrap();

    std::thread::scope(|scope| {
        let update = scope.spawn(|| publish(&img_b, &f.paths, &steps()));
        // sleep: wait past the point where an unlocked update would already finish.
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            !update.is_finished(),
            "the update did not wait for the lock"
        );
        assert_eq!(
            std::fs::read(f.paths.active()).unwrap(),
            b"release-v1-binary"
        );
        drop(held);
        update.join().unwrap().unwrap();
    });
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v2-binary"
    );
}

/// A publisher takes an exclusive lock: it waits while another account holds only a shared
/// lock on the copy's folder, and goes on once that lock is released.
#[test]
fn an_update_waits_for_a_shared_lock_holder() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();
    let folder = File::open(&f.paths.lib_dir).unwrap();
    let held = nix::fcntl::Flock::lock(folder, nix::fcntl::FlockArg::LockShared).unwrap();

    std::thread::scope(|scope| {
        let update = scope.spawn(|| publish(&img_b, &f.paths, &steps()));
        // sleep: wait past the point where a shared lock would let the update finish.
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(
            !update.is_finished(),
            "the update did not wait for the shared lock"
        );
        assert_eq!(
            std::fs::read(f.paths.active()).unwrap(),
            b"release-v1-binary"
        );
        drop(held);
        update.join().unwrap().unwrap();
    });
    assert_eq!(
        std::fs::read(f.paths.active()).unwrap(),
        b"release-v2-binary"
    );
}

/// A publish sweeps crash-left temporary files with our exact prefixes in `lib_dir` and leaves
/// every other file or directory untouched (#1077).
#[test]
fn publish_sweeps_only_our_own_crash_temporaries_in_lib_dir() {
    let f = Fixture::new();
    let img_a = f.image("v1", b"release-v1-binary");
    let img_b = f.image("v2", b"release-v2-binary");
    publish(&img_a, &f.paths, &steps()).unwrap();

    let swept = [
        ".infraternal.new-0123456789abcdef",
        ".infraternal.old-0123456789abcdef",
        ".infraternal.kept-0123456789abcdef",
        ".infraternal.previous-0123456789abcdef",
    ];
    for name in swept {
        std::fs::write(f.paths.lib_dir.join(name), b"leftover").unwrap();
    }
    let kept = [
        ".infraternal.other-0123456789abcdef",
        ".infraternal.new",
        ".infraternal.new-",
        "unrelated.tmp",
    ];
    for name in kept {
        std::fs::write(f.paths.lib_dir.join(name), b"bystander").unwrap();
    }
    let dir_bystander = f.paths.lib_dir.join(".infraternal.new-dir");
    std::fs::create_dir(&dir_bystander).unwrap();
    std::fs::write(dir_bystander.join("inside"), b"keep").unwrap();
    let outside = f.root.join("outside.txt");
    std::fs::write(&outside, b"outside-target").unwrap();
    let link_bystander = f.paths.lib_dir.join(".infraternal.old-link");
    std::os::unix::fs::symlink(&outside, &link_bystander).unwrap();

    publish(&img_b, &f.paths, &steps()).unwrap();

    for name in swept {
        assert!(
            !f.paths.lib_dir.join(name).exists(),
            "crash temporary {name} was not swept"
        );
    }
    for name in kept {
        assert_eq!(
            std::fs::read(f.paths.lib_dir.join(name)).unwrap(),
            b"bystander",
            "unrelated entry {name} was modified or removed"
        );
    }
    assert!(
        dir_bystander.is_dir(),
        "directory with temp prefix was removed"
    );
    assert_eq!(
        std::fs::read(dir_bystander.join("inside")).unwrap(),
        b"keep"
    );
    assert_eq!(
        std::fs::read_link(&link_bystander).unwrap(),
        outside,
        "symlink with temp prefix was removed or changed"
    );
    assert_eq!(
        std::fs::read(&outside).unwrap(),
        b"outside-target",
        "symlink target outside lib_dir was modified"
    );
}

/// When `active_copy` refuses a foreign entry at `infraternal`, `publish` neither creates a
/// missing `PATH` link folder nor widens an existing `0700` `lib_dir` (#1079).
#[test]
fn publish_does_not_create_path_link_dir_before_active_copy_refuses() {
    let f = Fixture::new();
    let img = f.image("v1", b"release-v1-binary");
    std::fs::create_dir_all(&f.paths.lib_dir).unwrap();
    std::fs::set_permissions(&f.paths.lib_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(&img, f.paths.active()).unwrap();
    let bin_dir = f.paths.path_link.parent().unwrap();
    assert!(!bin_dir.exists());

    let err = publish(&img, &f.paths, &steps()).unwrap_err();
    assert!(matches!(err, CliLinkError::UnsafeImage { .. }), "{err}");
    assert!(
        !bin_dir.exists(),
        "PATH link folder was created before active_copy refused"
    );
    assert_eq!(
        std::fs::symlink_metadata(&f.paths.lib_dir).unwrap().mode() & 0o777,
        0o700,
        "lib_dir permissions were changed before active_copy refused"
    );
}

/// When creating or opening the `PATH` link folder fails, `publish` leaves an existing `0700`
/// `lib_dir`'s permissions unchanged (#1079).
#[test]
fn publish_does_not_widen_lib_dir_when_path_link_dir_fails_to_open() {
    let f = Fixture::new();
    let img = f.image("v1", b"release-v1-binary");
    let lib_dir = f.root.join("lib");
    let readonly_parent = f.root.join("readonly");
    let paths = CliPaths {
        lib_dir: lib_dir.clone(),
        path_link: readonly_parent.join("bin/infraternal"),
    };
    std::fs::create_dir_all(&lib_dir).unwrap();
    std::fs::set_permissions(&lib_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::create_dir_all(&readonly_parent).unwrap();
    std::fs::set_permissions(&readonly_parent, std::fs::Permissions::from_mode(0o500)).unwrap();

    let err = publish(&img, &paths, &steps()).unwrap_err();
    let mode = std::fs::symlink_metadata(&lib_dir).unwrap().mode() & 0o777;
    // Restore write permission so `Fixture::drop` can remove the scratch tree cleanly.
    let _ = std::fs::set_permissions(&readonly_parent, std::fs::Permissions::from_mode(0o755));

    assert!(matches!(err, CliLinkError::Io { .. }), "{err}");
    assert_eq!(
        mode, 0o700,
        "lib_dir was widened before the PATH link folder succeeded"
    );
}
