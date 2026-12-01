//! Removes a Linux `up` installation when its server asks (#715, D134, D273, D385).
//!
//! The browser's Remove promises that the infraternal agent uninstalls itself. An SSH
//! install and a Mac answer that request; an install made with `infraternal up` had no
//! handler, so it refused, only disabled its unit and left every file behind.
//!
//! The running infraternal agent cannot remove itself: the removal stops its service, and
//! the service manager would end the work with it. So the handler checks the install,
//! starts a separate transient unit and replies. The unit waits until the reply is written,
//! then runs the same journaled removal as `infraternal uninstall --system`: shells, mesh
//! interface, firewall rules and unit, files, and the journal last. The journal records the
//! removal before the first deletion, so a unit that is restarted after a failure or a stop
//! continues from where it was, and a repeat after the end finds nothing to do.

use super::uninstall;
use infraternal_plugin_api::{ActionReply, AgentPlugin, PluginDescriptor, PluginError};
use infraternal_plugin_remote::{
    NODE_DESCRIPTOR, UNINSTALL,
    uninstall::{Handoff, launched, reply},
    uninstall_request::decode_request,
};
use std::{
    fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

/// The hidden command the transient unit runs, followed by the host id.
const HELPER: &str = "__up-uninstall";
/// The armed request, in the root-only runtime folder so a reboot forgets it.
const PLAN: &str = "run/infraternal-uninstall.plan";
/// The request before the reply that accepts it is written; the helper ignores it.
const STAGED: &str = "run/infraternal-uninstall.plan.staged";
/// One removal unit at a time: a second start under this name fails while one runs.
const UNIT: &str = "infraternal-uninstall";
/// The unit restarts after a failed attempt, a bounded number of times, and continues
/// from the journal.
const UNIT_PROPERTIES: [&str; 4] = [
    "Restart=on-failure",
    "RestartSec=5",
    "StartLimitIntervalSec=300",
    "StartLimitBurst=12",
];
/// How long the helper waits for the reply to be written before it does nothing.
const ARM_WAIT: Duration = Duration::from_secs(10);
/// Where distributions install the transient-unit starter.
const SYSTEMD_RUN_CANDIDATES: [&str; 3] = [
    "/usr/bin/systemd-run",
    "/bin/systemd-run",
    "/run/current-system/sw/bin/systemd-run",
];

/// Name the kernel objects the installation would leave, changing nothing.
type Inspect = fn(&Path) -> io::Result<Vec<&'static str>>;

/// The `remote.host.uninstall` handler of the installation `up` published.
struct Removal {
    /// The filesystem root; tests use a private tree.
    root: PathBuf,
    /// The owner of every installed path: root outside tests.
    owner: u32,
    /// The program that starts the transient unit.
    launcher: PathBuf,
    /// The installed binary the unit runs.
    binary: PathBuf,
    /// The session runtime folder whose shells and kernel objects the removal retires.
    runtime: PathBuf,
    /// The kernel-object check of the build that created them.
    inspect: Inspect,
}

/// The handler for this process, when it is the service `up` installed.
///
/// It is registered when the service starts, while the installer may still hold its journal,
/// so every request checks the journal and the enrollment again.
pub(crate) fn handler() -> Option<Box<dyn AgentPlugin>> {
    let binary = Path::new(crate::up::SERVICE_BINARY);
    if !nix::unistd::Uid::effective().is_root() || std::env::current_exe().ok()? != binary {
        return None;
    }
    Some(Box::new(Removal {
        root: "/".into(),
        owner: 0,
        launcher: crate::trusted_program::trusted_program(&SYSTEMD_RUN_CANDIDATES, 0).ok()?,
        binary: binary.to_owned(),
        runtime: infraternal_agent::sessions::state_path(None).ok()?,
        inspect: infraternal_agent::plugins::KERNEL.inspect,
    }))
}

impl AgentPlugin for Removal {
    /// Only the authenticated server link routes the private uninstall action.
    fn descriptor(&self) -> &'static PluginDescriptor {
        &NODE_DESCRIPTOR
    }

    /// Refuse dispatch paths that cannot acknowledge the removal before it starts.
    fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Rejected)
    }

    /// Accept a removal of exactly this journaled enrollment. The unit is started before
    /// the reply, so a start that fails is reported instead of "accepted", and it is armed
    /// only after the reply is written.
    fn call_with_reply(&mut self, action: &str, input: &[u8]) -> Result<ActionReply, PluginError> {
        let request = decode_request(input)?;
        if action != UNINSTALL.id {
            return Err(PluginError::Rejected);
        }
        let review = uninstall::review_at(&self.root, self.owner, self.owner)
            .map_err(|_| PluginError::Rejected)?;
        if review.host.map(|host| host.simple().to_string()) != Some(request.host.clone()) {
            return Err(PluginError::Rejected);
        }
        let left = (self.inspect)(&self.runtime).map_err(|_| PluginError::Rejected)?;
        if request.dry_run {
            return Ok(ActionReply {
                json: reply(r#"{"state":"ready","owned":true,"left":["#, &left),
                after_write: None,
            });
        }
        let mut handoff = Handoff::stage(
            self.root.join(STAGED),
            self.root.join(PLAN),
            request.host.as_bytes(),
        )
        .map_err(|_| PluginError::Rejected)?;
        let mut command = Command::new(&self.launcher);
        infraternal_shim::prepare_child(&mut command);
        command.args(["--quiet", "--collect", "--unit", UNIT]);
        for property in UNIT_PROPERTIES {
            command.arg(format!("--property={property}"));
        }
        command
            .arg(&self.binary)
            .args([HELPER, &request.host])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !launched(&mut command) {
            return Ok(ActionReply {
                json: br#"{"state":"failed","cleanup":"not-started"}"#.to_vec(),
                after_write: None,
            });
        }
        Ok(ActionReply {
            json: reply(r#"{"state":"accepted","cleanup":"pending","left":["#, &left),
            after_write: Some(Box::new(move || handoff.arm())),
        })
    }
}

/// Run the removal helper when this process was started as one.
pub(crate) fn run_if_requested() -> Option<ExitCode> {
    let mut arguments = std::env::args_os().skip(1);
    if arguments.next()? != HELPER {
        return None;
    }
    let host = arguments
        .next()
        .and_then(|host| host.into_string().ok())
        .and_then(|host| Uuid::parse_str(&host).ok());
    let (Some(host), None) = (host, arguments.next()) else {
        return Some(ExitCode::FAILURE);
    };
    if !nix::unistd::Uid::effective().is_root() {
        return Some(ExitCode::FAILURE);
    }
    let removed = remove_when_armed(Path::new("/"), 0, host, ARM_WAIT, |anchor| {
        uninstall::remove(host, false, anchor)
    });
    Some(match removed {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("infraternal uninstall: {error}");
            ExitCode::FAILURE
        }
    })
}

/// Wait for the armed request, then run `remove` on the reviewed installation.
///
/// Success also means there is nothing to do: no installation, another enrollment, or a
/// reply that was never written. A removal the journal already records goes on without
/// waiting. An error leaves the request in place for the unit's next attempt.
fn remove_when_armed(
    root: &Path,
    owner: u32,
    host: Uuid,
    wait: Duration,
    remove: impl FnOnce(&str) -> io::Result<Vec<String>>,
) -> io::Result<()> {
    let plan = root.join(PLAN);
    let forget = || match fs::remove_file(&plan) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
        _ => Ok(()),
    };
    let review = match uninstall::review_at(root, owner, owner) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return forget(),
        review => review?,
    };
    if review.host != Some(host) {
        return forget();
    }
    if !review.resuming {
        let wanted = host.simple().to_string();
        let deadline = Instant::now() + wait;
        while !infraternal_plugin_remote::uninstall::read_service_unit(&plan, owner)
            .is_ok_and(|armed| armed == wanted)
        {
            if Instant::now() >= deadline {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    let journal = fs::symlink_metadata(&review.anchor)?;
    for line in remove(&format!("{}:{}", journal.dev(), journal.ino()))? {
        eprintln!("{line}");
    }
    forget()
}

/// The handler and the helper over a private installation tree with an inert service manager.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::up::SERVICE_NAME;
    use std::{cell::Cell, os::unix::fs::DirBuilderExt};

    /// A private tree holding the files and journal a finished `up` leaves, removed on drop.
    struct Installed {
        /// The tree's root.
        root: PathBuf,
        /// The test account, standing in for root.
        owner: u32,
        /// The enrollment the install carries.
        host: Uuid,
    }

    impl Installed {
        /// Publish a fresh fixture install.
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("ru-{}", Uuid::new_v4().simple()));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            fs::create_dir(root.join("run")).unwrap();
            let owner = nix::unistd::geteuid().as_raw();
            let host = Uuid::new_v4();
            uninstall::tests::installed(&root, owner, host);
            Self { root, owner, host }
        }

        /// The handler over this tree, with a launcher that records its arguments.
        fn handler(&self, starts: bool) -> Removal {
            let launcher = self.root.join("systemd-run");
            crate::test_executable::write(
                &launcher,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nexit {}\n",
                    self.root.join("launched").display(),
                    u8::from(!starts)
                ),
                0o700,
            );
            Removal {
                root: self.root.clone(),
                owner: self.owner,
                launcher,
                binary: "/var/lib/infraternal/bin/infraternal".into(),
                runtime: self.root.join("runtime"),
                inspect: |_| Ok(vec!["infraternal0"]),
            }
        }

        /// The server's request for `host`.
        fn request(host: Uuid, dry_run: bool) -> Vec<u8> {
            format!(r#"{{"host":"{}","dry_run":{dry_run}}}"#, host.simple()).into_bytes()
        }

        /// Run the helper with a removal over this tree; `cut` stops it at one step.
        fn help(&self, cut: Option<&str>) -> (io::Result<()>, bool) {
            let ran = Cell::new(false);
            let result = remove_when_armed(
                &self.root,
                self.owner,
                self.host,
                Duration::ZERO,
                |anchor| {
                    ran.set(true);
                    uninstall::remove_at(
                        &self.root,
                        self.owner,
                        self.host,
                        false,
                        anchor,
                        |arguments| {
                            if cut == Some("daemon-reload") && arguments == ["daemon-reload"] {
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            Ok(())
                        },
                        |_, _| Ok((Vec::new(), false)),
                    )
                },
            );
            (result, ran.get())
        }
    }

    impl Drop for Installed {
        /// Remove the private tree.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// #715: the handler accepts only its own enrollment, starts a separate unit with
    /// restarts, and arms it only after the reply.
    #[test]
    fn the_up_handler_starts_a_separate_unit_and_arms_it_after_the_reply() {
        let fixture = Installed::new();
        let mut handler = fixture.handler(true);
        let launches = || fs::read_to_string(fixture.root.join("launched")).unwrap_or_default();
        for (action, host) in [
            (UNINSTALL.id, Uuid::new_v4()),
            ("remote.other", fixture.host),
        ] {
            assert!(
                handler
                    .call_with_reply(action, &Installed::request(host, false))
                    .is_err()
            );
        }
        let ready = handler
            .call_with_reply(UNINSTALL.id, &Installed::request(fixture.host, true))
            .unwrap();
        assert_eq!(
            ready.json,
            br#"{"state":"ready","owned":true,"left":["infraternal0"]}"#
        );
        assert_eq!(launches(), "");
        let accepted = handler
            .call_with_reply(UNINSTALL.id, &Installed::request(fixture.host, false))
            .unwrap();
        assert_eq!(
            accepted.json,
            br#"{"state":"accepted","cleanup":"pending","left":["infraternal0"]}"#
        );
        assert_eq!(
            launches(),
            format!(
                "--quiet --collect --unit infraternal-uninstall --property=Restart=on-failure --property=RestartSec=5 --property=StartLimitIntervalSec=300 --property=StartLimitBurst=12 /var/lib/infraternal/bin/infraternal __up-uninstall {}\n",
                fixture.host.simple()
            )
        );
        // Until the reply is written the helper does nothing.
        let (result, ran) = fixture.help(None);
        result.unwrap();
        assert!(!ran && fixture.root.join("var/lib/infraternal").exists());
        (accepted.after_write.unwrap())();
        let (result, ran) = fixture.help(None);
        result.unwrap();
        assert!(ran);
    }

    /// A unit that cannot start is reported as not started and leaves no request behind.
    #[test]
    fn a_unit_that_cannot_start_is_not_accepted() {
        let fixture = Installed::new();
        let reply = fixture
            .handler(false)
            .call_with_reply(UNINSTALL.id, &Installed::request(fixture.host, false))
            .unwrap();
        assert_eq!(reply.json, br#"{"state":"failed","cleanup":"not-started"}"#);
        assert!(reply.after_write.is_none());
        assert!(!fixture.root.join(PLAN).exists() && !fixture.root.join(STAGED).exists());
    }

    /// The removal takes everything the install published, continues after being stopped in
    /// the middle, and a repeat after the end succeeds without doing anything.
    #[test]
    fn the_up_removal_resumes_after_a_stop_and_repeats_harmlessly() {
        let fixture = Installed::new();
        fs::write(fixture.root.join(PLAN), fixture.host.simple().to_string()).unwrap();
        let (stopped, _) = fixture.help(Some("daemon-reload"));
        assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::Interrupted);
        // A reboot forgets the request; the journal remembers the removal.
        fs::remove_file(fixture.root.join(PLAN)).unwrap();
        let (resumed, ran) = fixture.help(None);
        resumed.unwrap();
        assert!(ran);
        for gone in [
            "var/lib/infraternal",
            ".infraternal-up.journal",
            "etc/systemd/system/infraternal-firewall.service",
            "usr/local/bin/infraternal",
        ] {
            assert!(!fixture.root.join(gone).exists(), "{gone}");
        }
        assert!(
            !fixture
                .root
                .join("etc/systemd/system")
                .join(SERVICE_NAME)
                .exists()
        );
        let (again, ran) = fixture.help(None);
        again.unwrap();
        assert!(!ran);
    }
}
