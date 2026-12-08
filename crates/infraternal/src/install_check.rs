//! Whether an installed release set is the one `infraternal up` would install now (#615).
//!
//! `up` on a Mac that already runs this release only repairs what is not current. "Current" is
//! more than the same bytes: code signatures do not seal file modes, and a byte-identical copy
//! that lost its execute bit, gained group or other write access, or became a symlink is still
//! broken (the desktop helper refuses such a capture app) or unsafe. So each check here compares
//! the bytes **and** the type, owner and modes the installer gives a file:
//!
//! - an executable (`stage_binary`) is a regular file, not a symlink, owned as expected, mode 0755;
//! - a signed app bundle (`copy_capture_app`) has the release's shape and bytes, every entry
//!   owned as expected, and every mode the release's without set-id bits or group/other write.
//!
//! A path that fails any check is re-staged and replaced by the existing update path. The checks
//! only read metadata and bytes; they never follow a symlink in an installed path. Used by the
//! user-mode and system refreshes on macOS; plain Unix code, so the tests run anywhere.
use std::{fs, io::Read, os::unix::fs::MetadataExt, path::Path};

/// The set-id bits and group/other write access an install never publishes.
#[cfg(any(feature = "desktop", test))]
const STRIPPED: u32 = 0o6022;

/// Whether `path` is an installed executable with exactly the metadata the installer gives it: a
/// regular file (not a symlink) owned by `owner`, mode 0755.
pub(crate) fn installed_executable(path: &Path, owner: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.file_type().is_file()
            && metadata.uid() == owner
            && metadata.mode() & 0o7777 == 0o755
    })
}

/// Whether the installed file holds the same bytes as the release's. Any read failure counts as
/// different, and so does an installed path that is a symlink rather than a regular file.
pub(crate) fn same_bytes(installed: &Path, release: &Path) -> bool {
    if !fs::symlink_metadata(installed).is_ok_and(|metadata| metadata.file_type().is_file()) {
        return false;
    }
    let (Ok(mut left), Ok(mut right)) = (fs::File::open(installed), fs::File::open(release)) else {
        return false;
    };
    match (left.metadata(), right.metadata()) {
        (Ok(a), Ok(b)) if a.len() == b.len() => {}
        _ => return false,
    }
    let mut a = vec![0_u8; 1 << 16];
    let mut b = vec![0_u8; 1 << 16];
    loop {
        let Ok(read) = left.read(&mut a) else {
            return false;
        };
        if read == 0 {
            return true;
        }
        if right.read_exact(&mut b[..read]).is_err() || a[..read] != b[..read] {
            return false;
        }
    }
}

/// Whether the installed app bundle matches the release's: directory shape and file contents
/// without following links, symlink targets equal, every other entry owned by `owner`, and every
/// mode the release's without set-id bits or group/other write. Only a build with app
/// windows installs an app bundle to compare.
#[cfg(any(feature = "desktop", test))]
pub(crate) fn same_tree(installed: &Path, release: &Path, owner: u32) -> bool {
    let mut pending = vec![(installed.to_owned(), release.to_owned())];
    while let Some((left, right)) = pending.pop() {
        let (Ok(left_metadata), Ok(right_metadata)) =
            (fs::symlink_metadata(&left), fs::symlink_metadata(&right))
        else {
            return false;
        };
        let left_type = left_metadata.file_type();
        let right_type = right_metadata.file_type();
        if !left_type.is_symlink()
            && (left_metadata.uid() != owner
                || left_metadata.mode() & 0o7777 != right_metadata.mode() & 0o7777 & !STRIPPED)
        {
            return false;
        }
        if left_type.is_file() && right_type.is_file() {
            if !same_bytes(&left, &right) {
                return false;
            }
        } else if left_type.is_dir() && right_type.is_dir() {
            let (Ok(mut left_names), Ok(mut right_names)) = (names(&left), names(&right)) else {
                return false;
            };
            left_names.sort();
            right_names.sort();
            if left_names != right_names {
                return false;
            }
            pending.extend(
                left_names
                    .into_iter()
                    .map(|name| (left.join(&name), right.join(name))),
            );
        } else if left_type.is_symlink() && right_type.is_symlink() {
            if fs::read_link(&left).ok() != fs::read_link(&right).ok() {
                return false;
            }
        } else {
            return false;
        }
    }
    true
}

/// The entry names of directory `path`.
#[cfg(any(feature = "desktop", test))]
fn names(path: &Path) -> std::io::Result<Vec<std::ffi::OsString>> {
    fs::read_dir(path)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect()
}

#[cfg(test)]
/// The metadata cases J1405 found `up` accepting as current (#615).
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A scratch folder removed on drop.
    struct Scratch(std::path::PathBuf);
    impl Scratch {
        /// A fresh, empty folder named for `name` and this process.
        fn new(name: &str) -> Self {
            let path = std::env::temp_dir().join(format!("ic-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    /// Writes `bytes` at `path` with `mode`.
    fn file(path: &Path, bytes: &[u8], mode: u32) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }
    /// This process's effective uid: the owner the installer would give its files.
    fn me() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    /// The same bytes with a lost execute bit or shared write access are not current, and
    /// neither is a symlink to a byte-identical file; the exact install is.
    #[test]
    fn an_executable_with_the_same_bytes_but_wrong_metadata_is_not_current() {
        let scratch = Scratch::new("exe");
        let release = scratch.0.join("release");
        file(&release, b"signed helper", 0o755);
        for (mode, current) in [
            (0o755, true),
            (0o600, false),
            (0o722, false),
            (0o775, false),
        ] {
            let installed = scratch.0.join(format!("installed-{mode:o}"));
            file(&installed, b"signed helper", mode);
            assert!(same_bytes(&installed, &release), "bytes match at {mode:o}");
            assert_eq!(
                installed_executable(&installed, me()),
                current,
                "mode {mode:o}"
            );
        }
        let linked = scratch.0.join("linked");
        symlink(&release, &linked).unwrap();
        assert!(
            !same_bytes(&linked, &release),
            "a symlink is not an installed file"
        );
        assert!(!installed_executable(&linked, me()));
        let exact = scratch.0.join("installed-755");
        assert!(
            !installed_executable(&exact, me().wrapping_add(1)),
            "another owner"
        );
    }

    /// A bundle whose capture executable lost its execute bit (0600 against 0700), or gained
    /// group/other write (0722), is not current; the release modes minus shared write are.
    #[test]
    fn a_bundle_with_the_same_bytes_but_wrong_modes_is_not_current() {
        let scratch = Scratch::new("tree");
        let bundle = |root: &Path, executable_mode: u32| {
            fs::create_dir_all(root.join("Contents/MacOS")).unwrap();
            file(&root.join("Contents/Info.plist"), b"plist", 0o644);
            file(
                &root.join("Contents/MacOS/Capture"),
                b"capture",
                executable_mode,
            );
        };
        let release = scratch.0.join("release.app");
        bundle(&release, 0o775);
        for (mode, current) in [(0o755, true), (0o600, false), (0o722, false)] {
            let installed = scratch.0.join(format!("installed-{mode:o}.app"));
            bundle(&installed, mode);
            assert_eq!(
                same_tree(&installed, &release, me()),
                current,
                "mode {mode:o}"
            );
        }
        assert!(!same_tree(
            &scratch.0.join("installed-755.app"),
            &release,
            me().wrapping_add(1)
        ));
    }
}
