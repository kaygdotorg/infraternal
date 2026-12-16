//! `server uninstall` against scratch folders (#1064): the record decides what may go, a
//! hand-written unit and someone else's link stay, a dry run and a refusal change nothing, and
//! the record goes last.

use super::*;
use std::os::unix::fs::{PermissionsExt as _, symlink};

/// The copy's real path, the target of init's `PATH` link.
const ACTIVE: &str = "/usr/local/lib/infraternal/infraternal";

/// The unit every test records and writes.
const SERVER_UNIT: &str = "infraternal-server.service";

/// One scratch system: `/` with the command published, a record folder and a unit folder.
struct Scratch {
    /// The scratch folder, removed on drop; `root`, `base` and `units` live under it.
    top: PathBuf,
}

impl Scratch {
    /// A fresh scratch system with nothing installed.
    fn new() -> Self {
        let top = std::env::temp_dir().join(format!("iun-{}", uuid::Uuid::new_v4().simple()));
        for folder in [
            "root/usr/local/lib/infraternal",
            "root/usr/local/bin",
            "base",
            "units",
        ] {
            fs::create_dir_all(top.join(folder)).unwrap();
        }
        for folder in [
            "root",
            "root/usr",
            "root/usr/local",
            "root/usr/local/lib",
            "root/usr/local/lib/infraternal",
            "root/usr/local/bin",
            "base",
        ] {
            fs::set_permissions(top.join(folder), fs::Permissions::from_mode(0o755)).unwrap();
        }
        Self { top }
    }

    /// The folder standing in for `/`.
    fn root(&self) -> PathBuf {
        self.top.join("root")
    }

    /// The folder standing in for `/var/lib/infraternal`.
    fn base(&self) -> PathBuf {
        self.top.join("base")
    }

    /// The folder standing in for `/etc/systemd/system`.
    fn unit(&self, name: &str) -> PathBuf {
        self.top.join("units").join(name)
    }

    /// The copy under the scratch root.
    fn copy(&self) -> PathBuf {
        self.root().join(ACTIVE.trim_start_matches('/'))
    }

    /// The `PATH` link under the scratch root.
    fn link(&self) -> PathBuf {
        self.root().join("usr/local/bin/infraternal")
    }

    /// Publish the command the way init leaves it: the copy (`0755`) and a link naming it.
    fn publish(&self) {
        fs::write(self.copy(), b"server image").unwrap();
        fs::set_permissions(self.copy(), fs::Permissions::from_mode(0o755)).unwrap();
        symlink(ACTIVE, self.link()).unwrap();
    }

    /// Write a unit file as init does, its first line the marker.
    fn write_unit(&self, name: &str) {
        fs::write(self.unit(name), format!("{}\n[Unit]\n", units::MARKER)).unwrap();
    }

    /// Record what init made, through the same step init uses.
    fn record(&self, units: &[&str], firewall: bool, command: bool) {
        record_init(
            &self.base(),
            owner(),
            &Record {
                units: units.iter().map(|name| (*name).to_owned()).collect(),
                firewall,
                command,
            },
        )
        .unwrap();
    }

    /// Run uninstall here; returns its result, the `systemctl` calls and whether the firewall
    /// step ran.
    fn uninstall(&self, dry_run: bool) -> (Result<Outcome, InstallError>, Vec<String>, bool) {
        let mut calls = Vec::new();
        let cleared = std::cell::Cell::new(false);
        let root = self.root();
        let mut systemctl = |arguments: &[&str]| -> Result<bool, InstallError> {
            calls.push(arguments.join(" "));
            Ok(true)
        };
        let clear = || -> Result<String, String> {
            cleared.set(true);
            Ok("the server role was removed".to_owned())
        };
        let result = uninstall_with(
            &mut Context {
                base: self.base(),
                unit_dir: self.top.join("units"),
                owner: owner(),
                cli: cli::Layout {
                    root: &root,
                    owner: owner(),
                },
                systemctl: &mut systemctl,
                clear_firewall: &clear,
            },
            dry_run,
        );
        (result, calls, cleared.get())
    }

    /// Every path under the scratch folder with its bytes or link target, to see that nothing
    /// changed.
    fn snapshot(&self) -> Vec<(PathBuf, Vec<u8>)> {
        let mut seen = Vec::new();
        let mut folders = vec![self.top.clone()];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(&folder).unwrap() {
                let path = entry.unwrap().path();
                let metadata = fs::symlink_metadata(&path).unwrap();
                if metadata.is_dir() {
                    folders.push(path.clone());
                    seen.push((path, Vec::new()));
                } else if metadata.is_symlink() {
                    let target = fs::read_link(&path).unwrap();
                    seen.push((path, target.into_os_string().into_encoded_bytes()));
                } else {
                    let bytes = fs::read(&path).unwrap();
                    seen.push((path, bytes));
                }
            }
        }
        seen.sort();
        seen
    }
}

impl Drop for Scratch {
    /// Remove the scratch folder.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

/// The test account, standing in for root.
fn owner() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// The full run takes away the recorded unit (after `disable --now` and before
/// `daemon-reload`), the firewall role, the command and finally the record.
#[test]
fn uninstall_removes_what_the_record_names_and_the_record_last() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], true, true);
    let (result, calls, cleared) = scratch.uninstall(false);
    let outcome = result.unwrap();
    assert_eq!(
        calls,
        [
            format!("disable --now {SERVER_UNIT}"),
            "daemon-reload".to_owned()
        ]
    );
    assert!(cleared);
    assert!(!scratch.unit(SERVER_UNIT).exists());
    assert!(fs::symlink_metadata(scratch.link()).is_err());
    assert!(!scratch.copy().exists());
    assert!(!scratch.base().join(RECORD_NAME).exists());
    assert_eq!(
        outcome.removed.last().unwrap(),
        &scratch.base().join(RECORD_NAME).display().to_string()
    );
    assert!(outcome.kept.is_empty(), "{:?}", outcome.kept);
}

/// A dry run names the same things and changes nothing: no file, no `systemctl`, no firewall.
#[test]
fn a_dry_run_changes_nothing() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], true, true);
    let before = scratch.snapshot();
    let (result, calls, cleared) = scratch.uninstall(true);
    let outcome = result.unwrap();
    assert_eq!(scratch.snapshot(), before);
    assert!(calls.is_empty(), "{calls:?}");
    assert!(!cleared);
    assert!(
        outcome
            .removed
            .contains(&scratch.unit(SERVER_UNIT).display().to_string()),
        "{:?}",
        outcome.removed
    );
    assert!(
        outcome
            .removed
            .iter()
            .any(|line| line == "the server's host firewall role"),
        "{:?}",
        outcome.removed
    );
}

/// With no record, uninstall refuses and touches nothing, even with init's units and command
/// in place: only a recorded install may be taken away.
#[test]
fn no_record_refuses_and_changes_nothing() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    let before = scratch.snapshot();
    let (result, calls, cleared) = scratch.uninstall(false);
    match result {
        Err(InstallError::Hardened(text)) => {
            assert!(text.contains("nothing was changed"), "{text}");
        }
        other => panic!("expected the refusal, got {other:?}"),
    }
    assert_eq!(scratch.snapshot(), before);
    assert!(calls.is_empty() && !cleared);
}

/// A hand-written file at a recorded unit name, and a unit init made but did not record, both
/// stay; a recorded name init never writes is not acted on.
#[test]
fn only_recorded_units_that_are_still_inits_go() {
    let scratch = Scratch::new();
    fs::write(scratch.unit(SERVER_UNIT), b"[Unit]\nDescription=mine\n").unwrap();
    scratch.write_unit("infraternal-web.service");
    fs::write(scratch.unit("sshd.service"), units::MARKER).unwrap();
    scratch.record(&[SERVER_UNIT, "sshd.service"], false, false);
    let (result, calls, cleared) = scratch.uninstall(false);
    let outcome = result.unwrap();
    assert_eq!(
        fs::read(scratch.unit(SERVER_UNIT)).unwrap(),
        b"[Unit]\nDescription=mine\n"
    );
    assert!(scratch.unit("infraternal-web.service").is_file());
    assert!(scratch.unit("sshd.service").is_file());
    assert!(calls.is_empty(), "{calls:?}");
    assert!(!cleared, "an unrecorded firewall role is not cleared");
    assert!(
        outcome
            .kept
            .iter()
            .any(|line| line.contains("server init did not write it")),
        "{:?}",
        outcome.kept
    );
    assert!(
        outcome
            .kept
            .iter()
            .any(|line| line.contains("sshd.service is not one server init writes")),
        "{:?}",
        outcome.kept
    );
}

/// A link someone pointed elsewhere stays while the copy init published goes.
#[test]
fn a_link_pointed_elsewhere_stays() {
    let scratch = Scratch::new();
    scratch.publish();
    fs::remove_file(scratch.link()).unwrap();
    symlink("/opt/mine/infraternal", scratch.link()).unwrap();
    scratch.record(&[], false, true);
    let outcome = scratch.uninstall(false).0.unwrap();
    assert_eq!(
        fs::read_link(scratch.link()).unwrap(),
        Path::new("/opt/mine/infraternal")
    );
    assert!(!scratch.copy().exists());
    assert!(
        outcome
            .kept
            .iter()
            .any(|line| line.contains("is not a link to")),
        "{:?}",
        outcome.kept
    );
}

/// A failing firewall step stops the run with the record kept, so a rerun finishes it.
#[test]
fn a_failed_step_keeps_the_record_for_a_rerun() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.record(&[], true, true);
    let root = scratch.root();
    let mut systemctl = |_: &[&str]| -> Result<bool, InstallError> { Ok(true) };
    let clear = || -> Result<String, String> { Err("the table is busy".to_owned()) };
    let result = uninstall_with(
        &mut Context {
            base: scratch.base(),
            unit_dir: scratch.top.join("units"),
            owner: owner(),
            cli: cli::Layout {
                root: &root,
                owner: owner(),
            },
            systemctl: &mut systemctl,
            clear_firewall: &clear,
        },
        false,
    );
    match result {
        Err(InstallError::Hardened(text)) => assert!(text.contains("the table is busy"), "{text}"),
        other => panic!("expected the firewall failure, got {other:?}"),
    }
    assert!(scratch.base().join(RECORD_NAME).is_file());
    assert!(
        scratch.copy().is_file(),
        "the command goes after the firewall"
    );
}

/// A rerun of init adds to the record and never drops a name; the record is `0600`.
#[test]
fn the_record_only_grows_and_is_private() {
    let scratch = Scratch::new();
    scratch.record(&[SERVER_UNIT], true, false);
    scratch.record(&["infraternal-web.service"], false, true);
    let record = read_record(&scratch.base(), owner()).unwrap().unwrap();
    assert_eq!(
        record,
        Record {
            units: [SERVER_UNIT, "infraternal-web.service"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            firewall: true,
            command: true,
        }
    );
    let mode = fs::metadata(scratch.base().join(RECORD_NAME))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let names: Vec<_> = fs::read_dir(scratch.base())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    assert_eq!(names, [RECORD_NAME], "no temporary file is left");
}

/// A record others can read, or a link at the record's name, is not trusted: uninstall refuses
/// and init stops before its change.
#[test]
fn a_record_others_can_read_or_a_link_is_refused() {
    let scratch = Scratch::new();
    scratch.record(&[SERVER_UNIT], false, false);
    let path = scratch.base().join(RECORD_NAME);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(read_record(&scratch.base(), owner()).is_err());
    assert!(matches!(
        record_init(&scratch.base(), owner(), &Record::default()),
        Err(InstallError::Hardened(_))
    ));

    let elsewhere = scratch.top.join("elsewhere.json");
    fs::rename(&path, &elsewhere).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&elsewhere, &path).unwrap();
    assert!(read_record(&scratch.base(), owner()).is_err());
    let (result, ..) = scratch.uninstall(false);
    assert!(matches!(result, Err(InstallError::Hardened(_))));
    assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
}

/// A record with a field this build doesn't know is refused rather than half read.
#[test]
fn a_record_with_an_unknown_field_is_refused() {
    let scratch = Scratch::new();
    scratch.record(&[], false, false);
    let path = scratch.base().join(RECORD_NAME);
    fs::write(
        &path,
        br#"{"units":[],"firewall":false,"command":false,"data":true}"#,
    )
    .unwrap();
    assert!(read_record(&scratch.base(), owner()).is_err());
}
