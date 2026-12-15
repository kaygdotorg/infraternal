//! The first join's data folder, `/var/lib/infraternal` (#1061). On a device that never had
//! infraternal, `up` opens the join folder before any install, so it makes the data folder
//! itself: staged, given the installer's mode and published whole, refused on a filesystem
//! without a no-replace rename, and checked when it is already there or appears meanwhile.
//! Each test works under its own folder, which stands in for the filesystem root.

use super::install_system_service;
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

/// A folder of this test's, removed with everything in it when dropped.
struct TemporaryDirectory(PathBuf);

impl TemporaryDirectory {
    /// A fresh, empty folder under the temporary folder.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("up-data-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for TemporaryDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A first join on a device that never had infraternal (#1061): there is no
/// `/var/lib/infraternal` yet, and the join folder is opened before any install. It makes
/// the data folder as the installer would (this account's, mode 0711) and the join folder
/// inside it, then `up`'s preflight does not read that folder as another install and a
/// full install over it succeeds, leaving the folder as the installer itself leaves it.
/// Before the fix the first step failed with "No such file or directory".
#[test]
fn a_first_join_on_a_fresh_device_makes_the_data_folder_install_accepts() {
    use std::os::unix::fs::MetadataExt as _;
    let temporary = TemporaryDirectory::new();
    // A fresh device: /var/lib is the system's, nothing of infraternal's is there.
    fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
    let base = temporary.0.join("var/lib/infraternal");
    let join = base.join("join");
    assert!(!base.exists());

    crate::up_link_helper::open_join_folder(&join).unwrap();

    let owner = nix::unistd::geteuid().as_raw();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&base), crate::up_link_helper::DATA_FOLDER_MODE);
    assert_eq!(mode(&base), 0o711, "others pass through, never list");
    assert_eq!(fs::metadata(&base).unwrap().uid(), owner);
    assert_eq!(mode(&join), 0o700, "the pending join stays private");
    // Opening it again changes nothing and is not refused.
    crate::up_link_helper::open_join_folder(&join).unwrap();
    assert_eq!(mode(&base), 0o711);

    // `up`'s preflight finds no install it didn't make, and a full install goes over it.
    super::install::preflight(&temporary.0, owner).unwrap();
    let source = temporary.0.join("running-infraternal");
    let systemctl = temporary.0.join("systemctl");
    fs::write(&source, b"binary").unwrap();
    fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
    crate::test_executable::write(
        &systemctl,
        "#!/bin/sh\n[ \"$1\" != is-active ] || echo active\n",
        0o755,
    );
    install_system_service(&temporary.0, &source, &systemctl, owner).unwrap();
    assert_eq!(
        mode(&base),
        0o711,
        "the installer keeps the folder as it found it"
    );
    assert_eq!(mode(&base.join("agent")), 0o700);
}

/// A first join cut off after the data folder was staged and before it was published
/// (#1061 review): nothing exists under `/var/lib/infraternal`, only the staging folder,
/// already 0711, so no folder with a wrong mode can stop every later run. The next run
/// removes that leftover, publishes the folder 0711 and leaves no staging entry behind.
/// Anything under the staging name that is not an empty folder of this account's is
/// refused and left as it is.
#[test]
fn a_first_join_cut_off_before_the_data_folder_is_published_recovers() {
    use crate::up_link_helper::{DataFolderSeam, data_folder_seam};
    let temporary = TemporaryDirectory::new();
    fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
    let base = temporary.0.join("var/lib/infraternal");
    let join = base.join("join");
    let staging = temporary.0.join("var/lib/.infraternal-up-data.pending");
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;

    data_folder_seam(DataFolderSeam::StopBeforePublish);
    let stopped = crate::up_link_helper::open_join_folder(&join);
    data_folder_seam(DataFolderSeam::Off);
    assert_eq!(stopped.unwrap_err().kind(), std::io::ErrorKind::Interrupted);
    assert!(
        fs::symlink_metadata(&base).is_err(),
        "nothing is under the data folder's name before the publish"
    );
    assert_eq!(mode(&staging), 0o711, "staged with its final mode");

    crate::up_link_helper::open_join_folder(&join).unwrap();
    assert_eq!(mode(&base), 0o711);
    assert_eq!(mode(&join), 0o700);
    assert!(
        fs::symlink_metadata(&staging).is_err(),
        "no staging entry is left"
    );
    let names: Vec<_> = fs::read_dir(temporary.0.join("var/lib"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, [std::ffi::OsString::from("infraternal")]);

    // Something under the staging name that no cut-off run left is refused, never removed.
    let other = TemporaryDirectory::new();
    fs::create_dir_all(other.0.join("var/lib")).unwrap();
    let foreign = other.0.join("var/lib/.infraternal-up-data.pending");
    fs::create_dir(&foreign).unwrap();
    fs::write(foreign.join("kept"), b"").unwrap();
    let refused =
        crate::up_link_helper::open_join_folder(&other.0.join("var/lib/infraternal/join"));
    assert!(refused.is_err());
    assert!(foreign.join("kept").exists());
    assert!(fs::symlink_metadata(other.0.join("var/lib/infraternal")).is_err());
}

/// On a filesystem without the no-replace rename (#1061 review), a first join makes
/// nothing: no data folder, no staging folder, and a plain refusal. With the rename back,
/// the next run makes the folder 0711.
#[test]
fn a_first_join_without_a_no_replace_rename_makes_nothing() {
    use crate::up_link_helper::{DataFolderSeam, data_folder_seam};
    let temporary = TemporaryDirectory::new();
    fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
    let base = temporary.0.join("var/lib/infraternal");
    let join = base.join("join");
    data_folder_seam(DataFolderSeam::Unsupported);
    let refused = crate::up_link_helper::open_join_folder(&join);
    data_folder_seam(DataFolderSeam::Off);
    let error = refused.unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    assert!(
        error.to_string().contains("can't make that folder safely"),
        "{error}"
    );
    assert!(fs::symlink_metadata(&base).is_err(), "no data folder");
    assert_eq!(
        fs::read_dir(temporary.0.join("var/lib")).unwrap().count(),
        0,
        "no staging left"
    );

    crate::up_link_helper::open_join_folder(&join).unwrap();
    assert_eq!(
        fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
        0o711
    );
}

/// A data folder another run made just before this one's publish (#1061 review) is never
/// replaced and is held to the same rule as one that was already there: one that others
/// can write is refused, and no join folder is made in it. One that passes is used.
#[test]
fn a_data_folder_that_appears_at_publish_is_checked_before_join() {
    use crate::up_link_helper::{DataFolderSeam, data_folder_seam};
    let staging = |root: &Path| root.join("var/lib/.infraternal-up-data.pending");
    let temporary = TemporaryDirectory::new();
    fs::create_dir_all(temporary.0.join("var/lib")).unwrap();
    let base = temporary.0.join("var/lib/infraternal");
    data_folder_seam(DataFolderSeam::AppearsWithMode(0o777));
    let refused = crate::up_link_helper::open_join_folder(&base.join("join"));
    data_folder_seam(DataFolderSeam::Off);
    assert_eq!(
        refused.unwrap_err().kind(),
        std::io::ErrorKind::PermissionDenied
    );
    assert!(
        !base.join("join").exists(),
        "no join folder in a folder others can write"
    );
    assert!(fs::symlink_metadata(staging(&temporary.0)).is_err());
    assert_eq!(
        fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
        0o777,
        "never replaced"
    );
    // The same folder, already there on a later run, is refused by the same rule.
    assert_eq!(
        crate::up_link_helper::open_join_folder(&base.join("join"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );

    let other = TemporaryDirectory::new();
    fs::create_dir_all(other.0.join("var/lib")).unwrap();
    let base = other.0.join("var/lib/infraternal");
    data_folder_seam(DataFolderSeam::AppearsWithMode(0o711));
    let opened = crate::up_link_helper::open_join_folder(&base.join("join"));
    data_folder_seam(DataFolderSeam::Off);
    opened.unwrap();
    assert!(base.join("join").is_dir());
    assert!(fs::symlink_metadata(staging(&other.0)).is_err());
}
