//! Verifies that the read-only check keeps seeing a process that holds an
//! unfinished setup open: through a permitted home alias (#195, D17/D139), and
//! while other processes exit during its scan, and refuses when its scan
//! cannot be trusted (#798).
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

/// A setup reached through a symlinked home stays live while a process holds its descriptor open,
/// exactly as through the canonical home: the alias must not make it look stale.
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

/// What the stand-in `find` does when the check runs its holder scan (the
/// call with `-lname`); every other call goes straight to the real `find`.
const VANISHED_FLOOD: &str = "i=0
while [ $i -lt 100 ]; do
printf \"find: '/proc/4%06d/exe': No such file or directory\\n\" $i >&2
i=$((i + 1))
done
sleep 0.2";
/// An error the check cannot explain.
const UNEXPECTED_ERROR: &str = "echo 'find: something unexpected' >&2";

/// Builds a PATH whose first entry holds a stand-in `find` that runs
/// `scan_step` before the scan, then the real `find` by name, so that its
/// own errors still begin with `find:` as on a real host.
fn path_with_stand_in_find(setup: &Setup, scan_step: &str, then_real: bool) -> OsString {
    let inherited = std::env::var_os("PATH").unwrap_or_default();
    let inherited_text = inherited.to_str().expect("a UTF-8 PATH");
    assert!(
        !inherited_text.contains('\''),
        "PATH quoted for the stand-in"
    );
    let tools = setup.fixture.0.join("tools");
    fs::create_dir_all(&tools).unwrap();
    let stand_in = tools.join("find");
    let real = format!("PATH='{inherited_text}' exec find \"$@\"");
    let tail = if then_real { real.as_str() } else { "exit 0" };
    fs::write(
        &stand_in,
        format!(
            "#!/bin/sh\n\
             case \" $* \" in *\" -lname \"*) :;; *) {real};; esac\n\
             {scan_step}\n\
             {tail}\n"
        ),
    )
    .unwrap();
    fs::set_permissions(&stand_in, fs::Permissions::from_mode(0o700)).unwrap();
    let mut path = OsString::from(&tools);
    path.push(":");
    path.push(&inherited);
    path
}

/// Whether the check reported the setup as stale (no holder, may start fresh).
fn reports_stale(observed: &Output) -> bool {
    observed
        .stdout
        .windows(b"INFRATERNAL_SETUP_STALE".len())
        .any(|window| window == b"INFRATERNAL_SETUP_STALE")
}

/// #798: on a loaded host many processes exit while `find` reads them, and
/// `find` reports each one on stderr. The check once captured those reports
/// and the matches through one pipe, where a match could land inside a
/// half-written report line and read as an exited process, so this held
/// setup was judged stale (status 0) instead of in use (73).
///
/// The stand-in prints 100 such reports for processes that do not exist,
/// waits briefly so the old pipeline had flushed part of them, then runs the
/// real `find`. Each report is 65 bytes once labelled, so a 4 KiB buffer
/// boundary falls inside a line, which made the old pipeline lose the match
/// every time.
#[test]
fn processes_exiting_during_the_scan_cannot_hide_a_holder() {
    let scratch = common::scratch();
    let setup = interrupted_setup(&scratch);
    let path = path_with_stand_in_find(&setup, VANISHED_FLOOD, true);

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

/// The other side of the test above: reports about processes that exited
/// during the scan are no holders, so with nothing holding the setup it is
/// still stale and may be started fresh.
#[test]
fn processes_exiting_during_the_scan_are_not_holders() {
    let scratch = common::scratch();
    let setup = interrupted_setup(&scratch);
    let path = path_with_stand_in_find(&setup, VANISHED_FLOOD, true);
    let observed = check(&setup.home, Some(&path));
    assert_eq!(
        observed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&observed.stdout)
    );
    assert!(reports_stale(&observed));
    drop(setup.fixture);
}

/// #798 review: a scan that cannot be trusted refuses (73) even when nothing
/// holds the setup. That covers an error the check cannot explain, a `find`
/// killed mid-scan (as by the out-of-memory killer), and a `find` that fails
/// without a word. The last two once read as "no holders".
#[test]
fn a_scan_that_cannot_be_trusted_refuses() {
    let scratch = common::scratch();
    let setup = interrupted_setup(&scratch);
    let control = check(&setup.home, None);
    assert_eq!(control.status.code(), Some(0));
    assert!(reports_stale(&control));
    let mut wrong = Vec::new();
    for (name, scan_step, then_real) in [
        ("unexpected error", UNEXPECTED_ERROR, true),
        ("killed", "kill -9 $$", false),
        ("silent failure", "exit 1", false),
    ] {
        let path = path_with_stand_in_find(&setup, scan_step, then_real);
        let observed = check(&setup.home, Some(&path));
        if observed.status.code() != Some(73) {
            wrong.push(format!(
                "{name}: status {:?}, {}",
                observed.status.code(),
                String::from_utf8_lossy(&observed.stdout).trim_end()
            ));
        }
    }
    assert!(wrong.is_empty(), "these scans did not refuse: {wrong:#?}");
    drop(setup.fixture);
}

/// #798 review: the scan runs `find` from `/`. Started from a working
/// directory it cannot open (as after `sudo` or `runuser` from another
/// account's home), `find` cannot restore its working directory and says so,
/// which must not read as a holder.
#[test]
fn an_unreadable_working_directory_is_not_a_holder() {
    let scratch = common::scratch();
    let setup = interrupted_setup(&scratch);
    let closed = setup.fixture.0.join("closed");
    fs::create_dir(&closed).unwrap();
    // Enter the directory first, then close it, as a shell left in another
    // account's home would be.
    let observed = Command::new("/bin/sh")
        .args([
            "-c",
            "cd \"$1\" && chmod 000 . && exec /bin/sh -c \"$2\"",
            "sh",
        ])
        .arg(&closed)
        .arg(previous_attempt::check_script(InstallMode::Rootless))
        .env("HOME", &setup.home)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            "unix:path=/nonexistent-review-bus",
        )
        .output()
        .unwrap();
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        observed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&observed.stdout)
    );
    assert!(reports_stale(&observed));
    drop(setup.fixture);
}
