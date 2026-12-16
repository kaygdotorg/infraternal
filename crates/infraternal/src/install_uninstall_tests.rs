//! `uninstall --server` against a scratch root (#1064): the record decides what may go, a
//! hand-written or masked unit and someone else's link stay, a dry run and a refusal change
//! nothing, a file replaced after its check stays, a failed step is finished by a rerun, an
//! infraternal agent beside the server keeps the command it uses, and the record goes last.

use super::*;
use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};

/// The copy's real path, the target of init's `PATH` link.
const ACTIVE: &str = "/usr/local/lib/infraternal/infraternal";

/// The unit most tests record and write.
const SERVER_UNIT: &str = units::SERVER_SERVICE;

/// One scratch system under a fresh folder: `/` with the command's folders, the record folder
/// and the unit folder, each `0755` and the test account's.
struct Scratch {
    /// The scratch folder, removed on drop; the scratch `/` is `top/root`.
    top: PathBuf,
}

impl Scratch {
    /// A fresh scratch system with nothing installed.
    fn new() -> Self {
        let top = std::env::temp_dir().join(format!("iun-{}", uuid::Uuid::new_v4().simple()));
        let root = top.join("root");
        for folder in [
            "usr/local/lib/infraternal",
            "usr/local/bin",
            "var/lib/infraternal",
            "etc/systemd/system",
        ] {
            fs::create_dir_all(root.join(folder)).unwrap();
            let mut walked = root.clone();
            fs::set_permissions(&walked, fs::Permissions::from_mode(0o755)).unwrap();
            for name in folder.split('/') {
                walked.push(name);
                fs::set_permissions(&walked, fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
        Self { top }
    }

    /// The folder standing in for `/`.
    fn root(&self) -> PathBuf {
        self.top.join("root")
    }

    /// The folder standing in for `/var/lib/infraternal`.
    fn base(&self) -> PathBuf {
        self.root().join("var/lib/infraternal")
    }

    /// The record under the scratch base.
    fn record_path(&self) -> PathBuf {
        self.base().join(RECORD_NAME)
    }

    /// A file in the folder standing in for `/etc/systemd/system`.
    fn unit(&self, name: &str) -> PathBuf {
        self.root().join("etc/systemd/system").join(name)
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

    /// Write a unit file as init does (`0644`), its first line the marker.
    fn write_unit(&self, name: &str) {
        self.write_plain(name, format!("{}\n[Unit]\n", units::MARKER).as_bytes());
    }

    /// Write `bytes` as the unit file `name`, `0644` whatever the umask.
    fn write_plain(&self, name: &str, bytes: &[u8]) {
        fs::write(self.unit(name), bytes).unwrap();
        fs::set_permissions(self.unit(name), fs::Permissions::from_mode(0o644)).unwrap();
    }

    /// Write the host firewall's boot unit, running the published copy as the server's own
    /// unit does.
    fn write_firewall_unit(&self) {
        self.write_plain(
            super::super::FIREWALL_SERVICE,
            format!("[Service]\nExecStart={ACTIVE} __host-firewall-apply\n").as_bytes(),
        );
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

    /// The record as it is now, read through a held base.
    fn read_record(&self) -> Result<Option<Record>, String> {
        let base = pinned::open_root(&self.base(), owner()).unwrap();
        read_record_at(&base, owner()).map(|found| found.map(|(record, _)| record))
    }

    /// Run uninstall here with the given stand-ins for `systemctl` and the firewall step.
    fn run_with(
        &self,
        dry_run: bool,
        systemctl: &mut dyn FnMut(&[&str]) -> Result<bool, InstallError>,
        clear: &dyn Fn() -> Result<String, String>,
    ) -> Result<Outcome, InstallError> {
        let root = self.root();
        uninstall_with(
            &mut Context {
                cli: cli::Layout {
                    root: &root,
                    owner: owner(),
                },
                systemctl,
                clear_firewall: clear,
            },
            dry_run,
        )
    }

    /// Run uninstall here with stand-ins that succeed; returns its result, the `systemctl`
    /// calls and whether the firewall step ran.
    fn uninstall(&self, dry_run: bool) -> (Result<Outcome, InstallError>, Vec<String>, bool) {
        let mut calls = Vec::new();
        let cleared = std::cell::Cell::new(false);
        let mut systemctl = |arguments: &[&str]| -> Result<bool, InstallError> {
            calls.push(arguments.join(" "));
            Ok(true)
        };
        let clear = || -> Result<String, String> {
            cleared.set(true);
            Ok("the server role was removed".to_owned())
        };
        let result = self.run_with(dry_run, &mut systemctl, &clear);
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

/// The unit type of the unit a `systemctl` call names: the part after its last dot.
fn unit_type(call: &str) -> Option<&str> {
    call.rsplit_once('.').map(|(_, kind)| kind)
}

/// Whether any line of `lines` contains `part`.
fn mentions(lines: &[String], part: &str) -> bool {
    lines.iter().any(|line| line.contains(part))
}

/// The text of a [`InstallError::Hardened`], or a panic naming what came instead.
fn hardened(result: Result<Outcome, InstallError>) -> String {
    match result {
        Err(InstallError::Hardened(text)) => text,
        other => panic!("expected a refusal, got {other:?}"),
    }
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
    assert!(!scratch.record_path().exists());
    assert_eq!(
        outcome.removed.last().unwrap(),
        &scratch.record_path().display().to_string()
    );
    assert!(outcome.kept.is_empty(), "{:?}", outcome.kept);
}

/// Triggers stop before the services they start: every `.path` and `.socket` is disabled
/// before any `.service` (#1064 review P3-1).
#[test]
fn triggers_stop_before_their_services() {
    let scratch = Scratch::new();
    let names = [
        units::SERVER_SERVICE,
        units::RELEASE_SERVICE,
        units::RELEASE_PATH,
        units::HTTPS_SOCKET,
    ];
    for name in names {
        scratch.write_unit(name);
    }
    scratch.record(&names, false, false);
    let (result, calls, _) = scratch.uninstall(false);
    result.unwrap();
    let services = calls
        .iter()
        .position(|call| unit_type(call) == Some("service"))
        .unwrap();
    let triggers = calls[..services]
        .iter()
        .filter(|call| matches!(unit_type(call), Some("path" | "socket")))
        .count();
    assert_eq!(triggers, 2, "{calls:?}");
    assert_eq!(calls.last().unwrap(), "daemon-reload", "{calls:?}");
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
    assert!(hardened(result).contains("nothing was changed"));
    assert_eq!(scratch.snapshot(), before);
    assert!(calls.is_empty() && !cleared);
}

/// A hand-written file at a recorded unit name, and a unit init made but did not record, both
/// stay; a recorded name init never writes is not acted on.
#[test]
fn only_recorded_units_that_are_still_inits_go() {
    let scratch = Scratch::new();
    scratch.write_plain(SERVER_UNIT, b"[Unit]\nDescription=mine\n");
    scratch.write_unit(units::WEB_SERVICE);
    scratch.write_plain("sshd.service", units::MARKER.as_bytes());
    scratch.record(&[SERVER_UNIT, "sshd.service"], false, false);
    let (result, calls, cleared) = scratch.uninstall(false);
    let outcome = result.unwrap();
    assert_eq!(
        fs::read(scratch.unit(SERVER_UNIT)).unwrap(),
        b"[Unit]\nDescription=mine\n"
    );
    assert!(scratch.unit(units::WEB_SERVICE).is_file());
    assert!(scratch.unit("sshd.service").is_file());
    assert_eq!(calls, ["daemon-reload"], "nothing is disabled");
    assert!(!cleared, "an unrecorded firewall role is not cleared");
    assert!(mentions(&outcome.kept, "server init did not write it"));
    assert!(mentions(
        &outcome.kept,
        "sshd.service is not one server init writes"
    ));
}

/// A masked unit (a link to `/dev/null`) and a folder at a recorded name stay, each named for
/// what it is, and neither is disabled (#1064 review P2-2).
#[test]
fn a_masked_unit_and_a_folder_stay_with_their_reason() {
    let scratch = Scratch::new();
    symlink("/dev/null", scratch.unit(SERVER_UNIT)).unwrap();
    fs::create_dir(scratch.unit(units::WEB_SERVICE)).unwrap();
    scratch.record(&[SERVER_UNIT, units::WEB_SERVICE], false, false);
    let (result, calls, _) = scratch.uninstall(false);
    let outcome = result.unwrap();
    assert_eq!(calls, ["daemon-reload"]);
    assert!(
        fs::symlink_metadata(scratch.unit(SERVER_UNIT))
            .unwrap()
            .is_symlink()
    );
    assert!(scratch.unit(units::WEB_SERVICE).is_dir());
    assert!(mentions(&outcome.kept, "such as a masked unit"));
    assert!(mentions(&outcome.kept, "is not a regular file"));
    assert!(!scratch.record_path().exists());
}

/// A unit file group or others can write is not init's, even with the marker.
#[test]
fn a_unit_others_can_change_stays() {
    let scratch = Scratch::new();
    scratch.write_unit(SERVER_UNIT);
    fs::set_permissions(scratch.unit(SERVER_UNIT), fs::Permissions::from_mode(0o664)).unwrap();
    scratch.record(&[SERVER_UNIT], false, false);
    let outcome = scratch.uninstall(false).0.unwrap();
    assert!(scratch.unit(SERVER_UNIT).is_file());
    assert!(mentions(&outcome.kept, "not a file only root can change"));
}

/// A unit replaced between its check and its removal (here while it is being stopped) stays:
/// the removal checks the inode again through the held folder (#1064 review P1-2).
#[test]
fn a_unit_replaced_after_its_check_stays() {
    let scratch = Scratch::new();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], false, false);
    let path = scratch.unit(SERVER_UNIT);
    let mut systemctl = |arguments: &[&str]| -> Result<bool, InstallError> {
        if arguments[0] == "disable" {
            let fresh = path.with_extension("fresh");
            fs::write(&fresh, b"someone else's unit\n").unwrap();
            fs::rename(fresh, &path).unwrap();
        }
        Ok(true)
    };
    let clear = || -> Result<String, String> { Ok(String::new()) };
    let outcome = scratch.run_with(false, &mut systemctl, &clear).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"someone else's unit\n");
    assert!(mentions(&outcome.kept, "changed after it was checked"));
}

/// A record replaced while uninstall ran (another init) stays and is named.
#[test]
fn a_record_replaced_during_the_run_stays() {
    let scratch = Scratch::new();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], false, false);
    let base = scratch.base();
    let mut systemctl = |arguments: &[&str]| -> Result<bool, InstallError> {
        if arguments[0] == "daemon-reload" {
            record_init(&base, owner(), &Record::default()).unwrap();
        }
        Ok(true)
    };
    let clear = || -> Result<String, String> { Ok(String::new()) };
    let outcome = scratch.run_with(false, &mut systemctl, &clear).unwrap();
    assert!(scratch.record_path().is_file());
    assert!(mentions(
        &outcome.kept,
        "changed while uninstall --server ran"
    ));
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
    assert!(mentions(&outcome.kept, "is not a link to"));
}

/// With the infraternal agent installed beside the server (`up --system`), the copy and the
/// link it uses stay, the result says why, and the record then names only the command; once
/// the infraternal agent is gone, running uninstall again removes them (#1064 review P1-1).
#[test]
fn an_infraternal_agent_beside_the_server_keeps_the_command_until_it_is_gone() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    fs::write(scratch.unit(AGENT_UNIT), b"[Service]\n").unwrap();
    scratch.record(&[SERVER_UNIT], true, true);

    let dry = scratch.uninstall(true).0.unwrap();
    assert!(mentions(&dry.kept, "the infraternal agent is installed"));
    assert!(!mentions(&dry.removed, ACTIVE), "{:?}", dry.removed);

    let (result, _, cleared) = scratch.uninstall(false);
    let outcome = result.unwrap();
    assert!(cleared);
    assert!(!scratch.unit(SERVER_UNIT).exists());
    assert!(scratch.copy().is_file());
    assert_eq!(fs::read_link(scratch.link()).unwrap(), Path::new(ACTIVE));
    assert!(mentions(
        &outcome.kept,
        "the infraternal agent is installed"
    ));
    assert!(mentions(
        &outcome.kept,
        "Run sudo infraternal uninstall --server again"
    ));
    assert_eq!(
        scratch.read_record().unwrap().unwrap(),
        Record {
            command: true,
            ..Record::default()
        }
    );

    fs::remove_file(scratch.unit(AGENT_UNIT)).unwrap();
    let (result, calls, cleared) = scratch.uninstall(false);
    let outcome = result.unwrap();
    assert!(calls.is_empty() && !cleared, "{calls:?}");
    assert!(!scratch.copy().exists());
    assert!(fs::symlink_metadata(scratch.link()).is_err());
    assert!(!scratch.record_path().exists());
    assert!(outcome.kept.is_empty(), "{:?}", outcome.kept);
}

/// `command_waits` says when the copy stays only for the infraternal agent, in a dry run and in
/// a real run, and never otherwise; `uninstall --all`'s review reads it to say the copy goes
/// too (#1126).
#[test]
fn the_outcome_says_when_the_command_waits_for_the_infraternal_agent() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], false, true);
    assert!(!scratch.uninstall(true).0.unwrap().command_waits);

    fs::write(scratch.unit(AGENT_UNIT), b"[Service]\n").unwrap();
    assert!(scratch.uninstall(true).0.unwrap().command_waits);
    assert!(scratch.uninstall(false).0.unwrap().command_waits);

    fs::remove_file(scratch.unit(AGENT_UNIT)).unwrap();
    let last = scratch.uninstall(false).0.unwrap();
    assert!(!last.command_waits);
    assert!(!scratch.copy().exists());
}

/// `uninstall --all` on a device with the server and an infraternal agent beside it (#1126):
/// the infraternal agent goes first, so the one server step finds nothing using the copy and
/// takes the server's units, the copy, the link and the record in the same pass.
#[test]
fn all_removes_the_command_in_one_pass_after_the_infraternal_agent() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    fs::write(scratch.unit(AGENT_UNIT), b"[Service]\n").unwrap();
    scratch.record(&[SERVER_UNIT], true, true);

    let log = std::cell::RefCell::new(Vec::new());
    let mut agent_step = || -> Result<&'static str, &'static str> {
        // The copy is there while the infraternal agent goes: the server step didn't run yet.
        log.borrow_mut()
            .push(format!("agent copy={}", scratch.copy().is_file()));
        fs::remove_file(scratch.unit(AGENT_UNIT)).map_err(|_| "agent unit")?;
        Ok("removed")
    };
    let mut server_step = || {
        log.borrow_mut()
            .push(format!("server copy={}", scratch.copy().is_file()));
        scratch.uninstall(false).0
    };
    let agent: crate::uninstall::scope::AgentStep<'_, &'static str> = &mut agent_step;
    let server: crate::uninstall::scope::ServerStep<'_, Outcome, InstallError> = &mut server_step;
    let done = crate::uninstall::scope::remove_all(Some(agent), Some(server)).unwrap();
    assert_eq!(log.into_inner(), ["agent copy=true", "server copy=true"]);
    let outcome = done.server.unwrap();
    assert!(mentions(&outcome.removed, ACTIVE), "{:?}", outcome.removed);
    assert!(!outcome.command_waits);
    assert!(!scratch.unit(SERVER_UNIT).exists());
    assert!(!scratch.copy().exists());
    assert!(fs::symlink_metadata(scratch.link()).is_err());
    assert!(!scratch.record_path().exists());
}

/// The host firewall unit still loading an infraternal agent's policy with the copy after the
/// server's role is cleared keeps the copy; one the firewall step removed does not.
#[test]
fn a_firewall_unit_still_running_the_copy_keeps_it() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_firewall_unit();
    scratch.record(&[], true, true);
    let outcome = scratch.uninstall(false).0.unwrap();
    assert!(scratch.copy().is_file());
    assert!(mentions(
        &outcome.kept,
        "still loads the infraternal agent's policy"
    ));

    let unit = scratch.unit(super::super::FIREWALL_SERVICE);
    let mut systemctl = |_: &[&str]| -> Result<bool, InstallError> { Ok(true) };
    let clear = || -> Result<String, String> {
        fs::remove_file(&unit).unwrap();
        Ok("the shared table was removed".to_owned())
    };
    scratch.record(&[], true, false);
    scratch.run_with(false, &mut systemctl, &clear).unwrap();
    assert!(!scratch.copy().exists());
    assert!(!scratch.record_path().exists());
}

/// A failing firewall step stops the run with the record kept, and running it again finishes.
#[test]
fn a_failed_firewall_step_is_finished_by_a_rerun() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], true, true);
    let mut systemctl = |_: &[&str]| -> Result<bool, InstallError> { Ok(true) };
    let clear = || -> Result<String, String> { Err("the table is busy".to_owned()) };
    let text = hardened(scratch.run_with(false, &mut systemctl, &clear));
    assert!(text.contains("the table is busy"), "{text}");
    assert!(scratch.record_path().is_file());
    assert!(
        scratch.copy().is_file(),
        "the command goes after the firewall"
    );
    assert!(!scratch.unit(SERVER_UNIT).exists());

    let (result, calls, cleared) = scratch.uninstall(false);
    result.unwrap();
    assert_eq!(
        calls,
        ["daemon-reload"],
        "the missing unit isn't disabled again"
    );
    assert!(cleared);
    assert!(!scratch.copy().exists());
    assert!(!scratch.record_path().exists());
}

/// `systemctl disable` failing, or not running at all, stops uninstall before any unit file
/// goes; a failed `daemon-reload` is run again by the rerun (#1064 review P3-1, P3-2).
#[test]
fn systemctl_failures_stop_and_a_rerun_finishes() {
    let scratch = Scratch::new();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], false, false);
    let clear = || -> Result<String, String> { Ok(String::new()) };

    let mut failed = |_: &[&str]| -> Result<bool, InstallError> { Ok(false) };
    let text = hardened(scratch.run_with(false, &mut failed, &clear));
    assert!(text.contains("disable --now"), "{text}");
    assert!(scratch.unit(SERVER_UNIT).is_file());

    let mut missing = |_: &[&str]| -> Result<bool, InstallError> {
        Err(InstallError::Io(io::Error::from(io::ErrorKind::NotFound)))
    };
    assert!(matches!(
        scratch.run_with(false, &mut missing, &clear),
        Err(InstallError::Io(_))
    ));
    assert!(scratch.unit(SERVER_UNIT).is_file());

    let mut reload_fails =
        |arguments: &[&str]| -> Result<bool, InstallError> { Ok(arguments[0] != "daemon-reload") };
    assert!(matches!(
        scratch.run_with(false, &mut reload_fails, &clear),
        Err(InstallError::Systemctl)
    ));
    assert!(!scratch.unit(SERVER_UNIT).exists());
    assert!(scratch.record_path().is_file());

    let (result, calls, _) = scratch.uninstall(false);
    result.unwrap();
    assert_eq!(calls, ["daemon-reload"]);
    assert!(!scratch.record_path().exists());
}

/// A check that refuses (here the copy's folder group-writable, then the unit folder) stops
/// uninstall before any change: no unit disabled, no firewall step, no file touched.
#[test]
fn a_refusal_comes_before_any_change() {
    let scratch = Scratch::new();
    scratch.publish();
    scratch.write_unit(SERVER_UNIT);
    scratch.record(&[SERVER_UNIT], true, true);
    for folder in ["usr/local/lib/infraternal", "etc/systemd/system"] {
        let folder = scratch.root().join(folder);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o775)).unwrap();
        let before = scratch.snapshot();
        let (result, calls, cleared) = scratch.uninstall(false);
        let text = hardened(result);
        assert!(text.contains(&folder.display().to_string()), "{text}");
        assert!(calls.is_empty() && !cleared, "{calls:?}");
        assert_eq!(scratch.snapshot(), before);
        fs::set_permissions(&folder, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

/// A rerun of init adds to the record and never drops a name; the record is `0600`.
#[test]
fn the_record_only_grows_and_is_private() {
    let scratch = Scratch::new();
    scratch.record(&[SERVER_UNIT], true, false);
    scratch.record(&[units::WEB_SERVICE], false, true);
    assert_eq!(
        scratch.read_record().unwrap().unwrap(),
        Record {
            units: [SERVER_UNIT, units::WEB_SERVICE]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            firewall: true,
            command: true,
        }
    );
    let mode = fs::metadata(scratch.record_path())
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
    let path = scratch.record_path();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    assert!(scratch.read_record().is_err());
    assert!(matches!(
        record_init(&scratch.base(), owner(), &Record::default()),
        Err(InstallError::Hardened(_))
    ));

    let elsewhere = scratch.top.join("elsewhere.json");
    fs::rename(&path, &elsewhere).unwrap();
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).unwrap();
    symlink(&elsewhere, &path).unwrap();
    assert!(scratch.read_record().is_err());
    let (result, ..) = scratch.uninstall(false);
    assert!(matches!(result, Err(InstallError::Hardened(_))));
    assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
}

/// Every other record that isn't exactly init's is refused rather than half read: another
/// account's, a folder, a pipe, one over the size limit, malformed JSON, an unknown field.
#[test]
fn every_other_record_is_refused() {
    let scratch = Scratch::new();
    scratch.record(&[], false, false);
    let path = scratch.record_path();
    let base = pinned::open_root(&scratch.base(), owner()).unwrap();
    assert!(read_record_at(&base, owner() + 1).is_err(), "another owner");

    let refused = |make: &dyn Fn()| {
        let _ = fs::remove_file(&path);
        let _ = fs::remove_dir(&path);
        make();
        assert!(scratch.read_record().is_err());
        assert!(matches!(
            scratch.uninstall(false).0,
            Err(InstallError::Hardened(_))
        ));
    };
    let private = |bytes: &[u8]| {
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    refused(&|| fs::create_dir(&path).unwrap());
    refused(&|| nix::unistd::mkfifo(&path, Mode::S_IRUSR | Mode::S_IWUSR).unwrap());
    refused(&|| {
        let mut large = br#"{"units":[],"firewall":false,"command":false}"#.to_vec();
        large.resize(usize::try_from(RECORD_LIMIT).unwrap() + 1, b' ');
        private(&large);
    });
    refused(&|| private(b"{\"units\":"));
    refused(&|| private(br#"{"units":[],"firewall":false,"command":false,"data":true}"#));
}

/// `run` asks for root before reading anything, in a dry run too (#1064 review P2-3); the
/// check is only seen when the tests themselves aren't root.
#[test]
fn run_needs_root_in_every_mode() {
    if nix::unistd::geteuid().is_root() {
        return;
    }
    for dry_run in [true, false] {
        assert!(hardened(run(dry_run)).contains("needs root"));
    }
}
