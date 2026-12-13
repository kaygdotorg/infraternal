//! The unprivileged system-scope server's warm restart rules (D436, #892): when it may hand
//! its CA to an image, which data folder makes it that scope, and how its reload resolves
//! root's `releases/current` link.
//!
//! Production requires root to own the release folder. These tests run as an ordinary
//! account, so they pass that account's own UID as the required owner; the checks are the
//! same.

use super::{current_release, unprivileged_system_scope, warm_allowed};
use crate::restart_binary::fixture::Directory;
use std::{
    io,
    os::unix::fs::{PermissionsExt as _, symlink},
    path::{Path, PathBuf},
};

/// A release folder like root's, owned by the test account: `releases/` and `releases/v1/`
/// at mode 0755. The `Directory` keeps it alive and removes it at the end.
fn release_folder() -> (Directory, PathBuf) {
    let directory = Directory::new();
    let releases = directory.0.join("releases");
    std::fs::create_dir(&releases).unwrap();
    std::fs::create_dir(releases.join("v1")).unwrap();
    for folder in [&releases, &releases.join("v1")] {
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    (directory, releases)
}

/// The test account's UID, standing in for root as the owner of the release folder.
fn owner() -> u32 {
    nix::unistd::Uid::effective().as_raw()
}

/// The error kind `current_release` gives for `releases`, or `None` when it resolves.
fn refusal(releases: &Path, owner: u32) -> Option<io::ErrorKind> {
    current_release(releases, owner)
        .err()
        .map(|error| error.kind())
}

/// `current -> v1` resolves to the image inside `v1`.
#[test]
fn unpriv_current_resolves_to_the_named_release() {
    let (_directory, releases) = release_folder();
    symlink("v1", releases.join("current")).unwrap();
    assert_eq!(
        current_release(&releases, owner()).unwrap(),
        releases.join("v1").join(super::artifact_name())
    );
}

/// A link that names anything but one folder beside it is refused: a parent, an absolute
/// path, a path with two parts, or itself.
#[test]
fn unpriv_current_refuses_links_that_leave_the_release_folder() {
    for target in ["../v1", "/tmp", "v1/infraternal", ".", "current"] {
        let (_directory, releases) = release_folder();
        symlink(target, releases.join("current")).unwrap();
        let refused = refusal(&releases, owner());
        // `current -> current` names a link, not a folder, so its own check refuses it.
        let expected = if target == "current" {
            io::ErrorKind::PermissionDenied
        } else {
            io::ErrorKind::InvalidData
        };
        assert_eq!(refused, Some(expected), "current -> {target}");
    }
}

/// The release folder and the named release must not be writable by group or others, and
/// `current` must be a link, all owned by the required owner.
#[test]
fn unpriv_current_refuses_writable_or_foreign_folders() {
    let (_directory, releases) = release_folder();
    symlink("v1", releases.join("current")).unwrap();
    assert_eq!(
        refusal(&releases, owner().wrapping_add(1)),
        Some(io::ErrorKind::PermissionDenied),
        "another owner"
    );
    for (folder, mode) in [(releases.clone(), 0o775), (releases.join("v1"), 0o757)] {
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(
            refusal(&releases, owner()),
            Some(io::ErrorKind::PermissionDenied),
            "{} at {mode:o}",
            folder.display()
        );
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(refusal(&releases, owner()).is_none());

    let (_directory, releases) = release_folder();
    std::fs::create_dir(releases.join("current")).unwrap();
    assert_eq!(
        refusal(&releases, owner()),
        Some(io::ErrorKind::PermissionDenied),
        "a folder named current"
    );

    let (_directory, releases) = release_folder();
    symlink(releases.join("v1"), releases.join("v2")).unwrap();
    symlink("v2", releases.join("current")).unwrap();
    assert_eq!(
        refusal(&releases, owner()),
        Some(io::ErrorKind::PermissionDenied),
        "a release that is itself a link"
    );

    let (_directory, releases) = release_folder();
    assert_eq!(
        refusal(&releases, owner()),
        Some(io::ErrorKind::NotFound),
        "no current link"
    );
}

/// An unprivileged server hands its CA only to root-protected images inside the release
/// folder; root keeps handing it to any root-protected image.
#[test]
fn unpriv_warm_only_for_protected_images_in_the_release_folder() {
    let releases = Path::new("/var/lib/infraternal/releases");
    let release = releases.join("v1/infraternal");
    let elsewhere = Path::new("/usr/local/bin/infraternal");
    let climbing = Path::new("/var/lib/infraternal/releases/../server/infraternal");
    let lookalike = Path::new("/var/lib/infraternal/releases-old/v1/infraternal");
    assert!(warm_allowed(60_600, true, &release, releases));
    assert!(!warm_allowed(60_600, false, &release, releases));
    assert!(!warm_allowed(60_600, true, elsewhere, releases));
    assert!(!warm_allowed(60_600, true, climbing, releases));
    assert!(!warm_allowed(60_600, true, lookalike, releases));
    assert!(warm_allowed(0, true, elsewhere, releases));
    assert!(!warm_allowed(0, false, &release, releases));
}

/// Only a non-root server with the system data folder is the unprivileged system scope.
#[test]
fn unpriv_system_scope_needs_the_system_data_folder_and_no_root() {
    let system = Path::new("/var/lib/infraternal/server");
    let user = Path::new("/home/someone/.local/state/infraternal");
    let base = Path::new("/var/lib/infraternal");
    assert!(unprivileged_system_scope(60_600, system));
    assert!(!unprivileged_system_scope(0, system));
    assert!(!unprivileged_system_scope(1000, user));
    assert!(!unprivileged_system_scope(60_600, base));
}

/// The server crate's system folder is the binary crate's combined server folder, so the
/// server's start-up and the restart code name the same scope (#892).
#[test]
fn unpriv_system_scope_folder_matches_install_paths() {
    assert_eq!(
        infraternal_server::system_scope::SYSTEM_SERVER_DATA,
        crate::install_paths::LINUX_COMBINED_SERVER
    );
}
