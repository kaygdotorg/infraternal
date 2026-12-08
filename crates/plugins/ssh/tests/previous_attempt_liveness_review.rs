//! Verifies that the read-only check keeps seeing a process that holds an
//! unfinished setup open: through a permitted home alias (#195, D17/D139), and
//! while other processes exit during its scan (#798).
#![allow(clippy::unwrap_used, clippy::expect_used)]

mod common;

use infraternal_plugin_ssh::{model::InstallMode, previous_attempt};
use std::{
    ffi::OsString,
    fs::{self, File},
    os::unix::fs::{MetadataExt, PermissionsExt, symlink},
    path::{Path, PathBuf},
    process::{Command, Output},
};

/// Removes the fixture tree when a test ends, pass or fail.
struct Fixture(PathBuf);

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// An interrupted fresh setup under `real-home`, with its rollback receipt,
/// plus a `home-alias` symlink to that home.
struct Setup {
    fixture: Fixture,
    home: PathBuf,
    alias: PathBuf,
    marker: PathBuf,
}

/// Builds the interrupted setup the check judges, under `scratch`.
fn interrupted_setup(scratch: &Path) -> Setup {
    let root = scratch.join(format!("liveness-{}", uuid::Uuid::new_v4().simple()));
    let fixture = Fixture(root.clone());
    let home = root.join("real-home");
    let parent = home.join(".local/share");
    let base = parent.join("infraternal");
    for directory in [&root, &home, &home.join(".local"), &parent, &base] {
        fs::create_dir(directory).unwrap();
        fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let host = uuid::Uuid::new_v4().simple().to_string();
    let transaction = uuid::Uuid::new_v4().simple().to_string();
    let marker = base.join(".bootstrap-owner");
    fs::write(&marker, format!("{host}\n")).unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
    let metadata = fs::metadata(&base).unwrap();
    let receipt = parent.join(format!("infraternal.bootstrap-rollback-{transaction}"));
    fs::write(
        &receipt,
        format!(
            "{host} {transaction} fresh {}:{}\n",
            metadata.dev(),
            metadata.ino()
        ),
    )
    .unwrap();
    fs::set_permissions(&receipt, fs::Permissions::from_mode(0o600)).unwrap();
    let alias = root.join("home-alias");
    symlink(&home, &alias).unwrap();
    Setup {
        fixture,
        home,
        alias,
        marker,
    }
}

/// Runs the shipped read-only check for `home`, with `path` as its PATH when given.
fn check(home: &Path, path: Option<&OsString>) -> Output {
    let mut command = Command::new("/bin/sh");
    command
        .args(["-c", &previous_attempt::check_script(InstallMode::Rootless)])
        .env("HOME", home)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent-review-bus",
        );
    if let Some(path) = path {
        command.env("PATH", path);
    }
    command.output().unwrap()
}

#[test]
fn home_alias_keeps_open_setup_descriptor_live() {
    let scratch = common::scratch();
    let setup = interrupted_setup(&scratch);

    // Keep the same inode open across both checks. The canonical control proves
    // this process's descriptor is visible to the production /proc traversal.
    let held = File::open(&setup.marker).unwrap();
    assert_eq!(check(&setup.home, None).status.code(), Some(73));
    let observed = check(&setup.alias, None);
    let stale = observed
        .stdout
        .windows(b"INFRATERNAL_SETUP_STALE".len())
        .any(|window| window == b"INFRATERNAL_SETUP_STALE");
    println!(
        "canonical_status=73 alias_status={:?} alias_reports_stale={stale}",
        observed.status.code()
    );
    assert_eq!(
        observed.status.code(),
        Some(73),
        "a permitted home alias must keep the same open setup descriptor live"
    );
    drop(held);
    drop(setup.fixture);
}

/// #798: on a loaded host many processes exit while `find` reads them, and
/// `find` reports each one on stderr. The check once captured those reports
/// and the matches through one pipe, where a match could land inside a
/// half-written report line and read as an exited process, so this held
/// setup was judged stale (status 0) instead of in use (73).
///
/// A stand-in `find` first on PATH prints 100 such reports for processes that
/// do not exist, waits briefly so the old pipeline had flushed part of them,
/// then runs the real `find`. Each report is 65 bytes once labelled, so a
/// 4 KiB buffer boundary falls inside a line, which made the old pipeline
/// lose the match every time.
#[test]
fn processes_exiting_during_the_scan_cannot_hide_a_holder() {
    let scratch = common::scratch();
    let setup = interrupted_setup(&scratch);
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let real_find = std::env::split_paths(&inherited)
        .map(|directory| directory.join("find"))
        .find(|candidate| candidate.is_file())
        .expect("a find binary for the check");
    let real_find = real_find.to_str().expect("a UTF-8 find path");
    let tools = setup.fixture.0.join("tools");
    fs::create_dir(&tools).unwrap();
    let stand_in = tools.join("find");
    fs::write(
        &stand_in,
        format!(
            "#!/bin/sh\n\
             i=0\n\
             while [ $i -lt 100 ]; do\n\
             printf \"find: '/proc/4%06d/exe': No such file or directory\\n\" $i >&2\n\
             i=$((i + 1))\n\
             done\n\
             sleep 0.2\n\
             exec '{real_find}' \"$@\"\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o700)).unwrap();
    let mut path = OsString::from(&tools);
    path.push(":");
    path.push(&inherited);

    let held = File::open(&setup.marker).unwrap();
    for home in [&setup.home, &setup.alias] {
        let observed = check(home, Some(&path));
        assert_eq!(
            observed.status.code(),
            Some(73),
            "a held setup must stay live while other processes exit: {}",
            String::from_utf8_lossy(&observed.stdout)
        );
    }
    drop(held);
    drop(setup.fixture);
}
