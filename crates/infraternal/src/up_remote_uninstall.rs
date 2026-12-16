//! Removes a Linux `up` installation when its server asks (#715, D134, D273, D385).
//!
//! The browser's Remove promises that the infraternal agent uninstalls itself. An SSH
//! install and a Mac answer that request; an install made with `infraternal up` had no
//! handler, so it refused, only disabled its unit and left every file behind.
//!
//! The running infraternal agent cannot remove itself: the removal stops its service, and
//! the service manager would end the work with it. The server also drops its record when the
//! host accepts, so nothing outside the host will ask again. The handler therefore installs
//! a unit of its own, enabled for every boot and restarted after every failure without a
//! limit, and runs it from a second link to the installed program, or from a copy where a
//! link cannot cross filesystems. Either outlives the removal of the installed one.
//!
//! The install journal records the removal before the agent replies. Its lock gives the
//! writer time to send the reply before the unit stops the service. The unit can still
//! continue from the record after a disconnect or crash. It runs the same
//! journaled removal as `infraternal uninstall --agent --system`: shells, mesh interface, firewall
//! rules and unit, files, and the journal last. A reboot, a failure or a stop at any point
//! leaves the unit and the record, and the next run continues. The unit removes itself only
//! when nothing is left, and removes its program link before its own file, so a run that
//! finds no program only deletes the unit. A local `--keep` reserves its
//! data-preserving mode in the same journal before it stops the idle unit.

use super::{existing, journal::Journal, uninstall};
use crate::up::{SERVICE_BINARY, SYSTEMCTL_CANDIDATES, run_systemctl};
use infraternal_plugin_api::{ActionReply, AgentPlugin, PluginDescriptor, PluginError};
use infraternal_plugin_remote::{
    NODE_DESCRIPTOR, UNINSTALL,
    uninstall::{launched, reply},
    uninstall_request::decode_request,
};
use std::{
    fs, io,
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};
use uuid::Uuid;

/// The hidden command the removal unit runs, followed by the host id.
const HELPER: &str = "__up-uninstall";
/// The unit that finishes a removal.
const UNIT_NAME: &str = "infraternal-uninstall.service";
/// The unit's file, relative to the filesystem root.
const UNIT: &str = "etc/systemd/system/infraternal-uninstall.service";
/// The link that starts the unit at boot.
const WANTS: &str = "etc/systemd/system/multi-user.target.wants/infraternal-uninstall.service";
/// The folder of the removal's own program link, outside everything the removal deletes.
const FOLDER: &str = "var/lib/infraternal-removal";
/// The unit's own link to, or copy of, the installed program.
const PROGRAM: &str = "var/lib/infraternal-removal/infraternal";
/// Where that program is prepared before it takes its name.
const PENDING: &str = "var/lib/infraternal-removal/.infraternal.pending";
/// How long one run waits for the removal to be recorded before it does nothing.
const RECORD_WAIT: Duration = Duration::from_secs(60);

/// Make a second name for the installed program.
type Link = fn(&Path, &Path) -> io::Result<()>;

/// Name the kernel objects the installation would leave, changing nothing.
type Inspect = fn(&Path) -> io::Result<Vec<&'static str>>;

/// The `remote.host.uninstall` handler of the installation `up` published.
struct Removal {
    /// The filesystem root; tests use a private tree.
    root: PathBuf,
    /// The owner of every installed path: root outside tests.
    owner: u32,
    /// The service manager.
    systemctl: PathBuf,
    /// The session runtime folder whose shells and kernel objects the removal retires.
    runtime: PathBuf,
    /// The kernel-object check of the build that created them.
    inspect: Inspect,
    /// How the unit's program is linked; tests refuse it.
    link: Link,
}

/// The handler for this process, when it is the service `up` installed.
///
/// It is registered when the service starts, while the installer may still hold its journal,
/// so every request checks the journal and the enrollment again.
pub(crate) fn handler() -> Option<Box<dyn AgentPlugin>> {
    if !nix::unistd::Uid::effective().is_root()
        || std::env::current_exe().ok()? != Path::new(SERVICE_BINARY)
    {
        return None;
    }
    Some(Box::new(Removal {
        root: "/".into(),
        owner: 0,
        systemctl: crate::trusted_program::trusted_program(&SYSTEMCTL_CANDIDATES, 0).ok()?,
        runtime: infraternal_agent::sessions::state_path(None).ok()?,
        inspect: infraternal_agent::plugins::KERNEL.inspect,
        link: |installed, name| fs::hard_link(installed, name),
    }))
}

/// The unit's text. Its shell runs the removal while its program exists, and otherwise
/// only deletes the unit, which is what an interrupted final cleanup leaves to do. As for
/// the agent's unit, a copied program is labelled so that `SELinux` lets it run.
/// `StartLimitIntervalSec=0` keeps the restarts coming however often the removal fails.
fn unit_text(host: &str, systemctl: &Path) -> String {
    format!(
        "[Unit]\nDescription=Finish removing infraternal\nStartLimitIntervalSec=0\n\n[Service]\nType=simple\nExecStartPre=-+/bin/sh -c \"[ ! -e /sys/fs/selinux/enforce ] || chcon -t bin_t /{PROGRAM}\"\nExecStart=/bin/sh -c 'test -x /{PROGRAM} && exec /{PROGRAM} {HELPER} {host}; rm -f /{WANTS} /{UNIT}; exec {} daemon-reload'\nRestart=on-failure\nRestartSec=15\n\n[Install]\nWantedBy=multi-user.target\n",
        systemctl.display()
    )
}

/// Delete `path` if it exists; true when it did.
fn delete(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Make a folder's changes durable.
fn sync_folder(path: &Path) -> io::Result<()> {
    fs::File::open(path)?.sync_all()
}

/// Remove the removal unit and its program. Safe to repeat and when neither exists.
///
/// The program goes first: if this is cut off before the unit file is gone, the unit's
/// next run finds no program and deletes the file itself.
pub(super) fn remove_unit(
    root: &Path,
    manager: impl Fn(&[&str]) -> io::Result<()>,
) -> io::Result<()> {
    let mut changed = delete(&root.join(PROGRAM))?;
    delete(&root.join(PENDING))?;
    match fs::remove_dir(root.join(FOLDER)) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    changed |= delete(&root.join(WANTS))?;
    changed |= delete(&root.join(UNIT))?;
    if changed {
        manager(&["daemon-reload"])?;
    }
    Ok(())
}

/// Stop the removal unit, then remove it, so that it does not run again. Does nothing
/// when there is no unit.
pub(super) fn retire_unit(
    root: &Path,
    manager: impl Fn(&[&str]) -> io::Result<()>,
) -> io::Result<()> {
    if existing(&root.join(UNIT))?.is_some() {
        manager(&["stop", UNIT_NAME])?;
    }
    remove_unit(root, manager)
}

/// Put a private, executable and durable copy of the program `installed` at `name`.
fn copy_program(installed: &Path, name: &Path) -> io::Result<()> {
    let mut source = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(installed)?;
    let mut copy = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o700)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(name)?;
    io::copy(&mut source, &mut copy)?;
    copy.set_permissions(fs::Permissions::from_mode(0o700))?;
    copy.sync_all()
}

impl Removal {
    /// Give the unit its own name for the installed program, which outlives the removal of
    /// the installed one. A link cannot cross filesystems, as when `/var/lib/infraternal`
    /// is a mount or a subvolume of its own; the unit then runs a copy. The new file takes
    /// the old one's place in one step, so a request that fails here leaves the program of
    /// a removal already under way.
    fn place_program(&self) -> io::Result<()> {
        let installed = self.root.join(SERVICE_BINARY.trim_start_matches('/'));
        let pending = self.root.join(PENDING);
        delete(&pending)?;
        if let Err(error) = (self.link)(&installed, &pending) {
            if error.kind() != io::ErrorKind::CrossesDevices {
                return Err(error);
            }
            copy_program(&installed, &pending)?;
        }
        fs::rename(&pending, self.root.join(PROGRAM))?;
        // Renaming one name of a file onto another name of it keeps both.
        delete(&pending)?;
        Ok(())
    }

    /// Publish the unit's program and the enabled unit, replacing what an earlier request left,
    /// and start the unit.
    fn install_unit(&self, host: &str) -> io::Result<()> {
        let folder = self.root.join(FOLDER);
        match fs::DirBuilder::new().mode(0o700).create(&folder) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => return Err(error),
            _ => {}
        }
        let metadata = fs::symlink_metadata(&folder)?;
        if !metadata.is_dir() || metadata.uid() != self.owner || metadata.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.place_program()?;
        sync_folder(&folder)?;

        let unit = self.root.join(UNIT);
        let units = unit.parent().ok_or(io::ErrorKind::InvalidInput)?;
        let pending = units.join(".infraternal-uninstall.pending");
        delete(&pending)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&pending)?;
        file.write_all(unit_text(host, &self.systemctl).as_bytes())?;
        file.set_permissions(fs::Permissions::from_mode(0o644))?;
        file.sync_all()?;
        fs::rename(&pending, &unit)?;
        sync_folder(units)?;

        let wants = self.root.join(WANTS);
        let wanted = wants.parent().ok_or(io::ErrorKind::InvalidInput)?;
        fs::create_dir_all(wanted)?;
        delete(&wants)?;
        std::os::unix::fs::symlink(Path::new("/").join(UNIT), &wants)?;
        sync_folder(wanted)?;

        // `--no-block`: the unit waits for the journal record below.
        for arguments in [
            &["daemon-reload"][..],
            &["start", "--no-block", UNIT_NAME][..],
        ] {
            let mut command = Command::new(&self.systemctl);
            infraternal_shim::prepare_child(&mut command);
            command
                .args(arguments)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            if !launched(&mut command) {
                return Err(io::Error::other(
                    "the service manager refused the removal unit",
                ));
            }
        }
        Ok(())
    }
}

impl AgentPlugin for Removal {
    /// Only the authenticated server link routes the private uninstall action.
    fn descriptor(&self) -> &'static PluginDescriptor {
        &NODE_DESCRIPTOR
    }
    /// The uninstall handoff is a control action: only the admitted server link reaches it.
    fn control_actions(&self) -> &'static [infraternal_plugin_api::ActionDef] {
        infraternal_plugin_remote::NODE_CONTROL_ACTIONS
    }

    /// Refuse dispatch paths that cannot acknowledge the removal before it starts.
    fn call(&mut self, _: &str, _: &[u8]) -> Result<Vec<u8>, PluginError> {
        Err(PluginError::Rejected)
    }

    /// Accept removal of exactly this enrollment once the unit has started and intent is durable.
    /// The journal lock gives the writer time to send its reply before the unit can stop it.
    fn call_with_reply(&mut self, action: &str, input: &[u8]) -> Result<ActionReply, PluginError> {
        let request = decode_request(input)?;
        if action != UNINSTALL.id {
            return Err(PluginError::Rejected);
        }
        let review = uninstall::review_at(&self.root, self.owner, self.owner)
            .map_err(|_| PluginError::Rejected)?;
        if review.keeping {
            return Err(PluginError::Rejected);
        }
        let Some(host) = review
            .host
            .filter(|host| host.simple().to_string() == request.host)
        else {
            return Err(PluginError::Rejected);
        };
        let left = (self.inspect)(&self.runtime).map_err(|_| PluginError::Rejected)?;
        if request.dry_run {
            return Ok(ActionReply {
                json: reply(r#"{"state":"ready","owned":true,"left":["#, &left),
                after_write: None,
            });
        }
        // Own the journal before touching the unit. A local keep can then
        // either record its choice first or see the remote reply's lock.
        let (mut journal, state) =
            Journal::open_removal(&self.root, self.owner).map_err(|_| PluginError::Rejected)?;
        if state.keeps_data() || uninstall::host(&self.root, self.owner, &state).ok() != Some(host)
        {
            return Err(PluginError::Rejected);
        }
        if let Err(error) = self.install_unit(&request.host) {
            eprintln!("infraternal uninstall: {error}");
            let (root, systemctl) = (self.root.clone(), self.systemctl.clone());
            // A removal already under way keeps its unit.
            if state.uninstalling.is_none() {
                let _ = remove_unit(&root, |arguments| {
                    run_systemctl(&systemctl, arguments, None)
                });
            }
            return Ok(ActionReply {
                json: br#"{"state":"failed","cleanup":"not-started"}"#.to_vec(),
                after_write: None,
            });
        }
        if let Err(error) = journal.ensure_removal(host, &state, false) {
            // A failed sync can leave a complete entry. Keep the boot unit
            // available to resume it if the journal proves it owns the install.
            eprintln!("infraternal uninstall: the removal was not recorded: {error}");
            return Ok(ActionReply {
                json: br#"{"state":"failed","cleanup":"not-started"}"#.to_vec(),
                after_write: None,
            });
        }
        Ok(ActionReply {
            json: reply(r#"{"state":"accepted","cleanup":"pending","left":["#, &left),
            // A failed write drops the same lock. The durable request then
            // resumes in the helper even if this process has stopped.
            after_write: Some(Box::new(move || drop(journal))),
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
    let removed = finish_removal(
        Path::new("/"),
        0,
        host,
        RECORD_WAIT,
        |anchor| uninstall::remove(host, false, anchor),
        || {
            let systemctl = crate::trusted_program::trusted_program(&SYSTEMCTL_CANDIDATES, 0)
                .map_err(|_| io::Error::other("the service manager is not trusted"))?;
            remove_unit(Path::new("/"), |arguments| {
                run_systemctl(&systemctl, arguments, None)
            })
        },
    );
    Some(match removed {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("infraternal uninstall: {error}");
            ExitCode::FAILURE
        }
    })
}

/// One run of the removal unit: wait until the journal records the removal, run `remove` on
/// the reviewed installation, then `cleanup` the unit.
///
/// With nothing left to remove (no journal, or another enrollment's), only the unit is
/// cleaned up. A request that fails before recording leaves the unit idle until another request.
/// Errors during removal keep the unit and record in place for the service manager to retry.
fn finish_removal(
    root: &Path,
    owner: u32,
    host: Uuid,
    wait: Duration,
    remove: impl FnOnce(&str) -> io::Result<Vec<String>>,
    cleanup: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let deadline = Instant::now() + wait;
    let review = loop {
        match uninstall::review_at(root, owner, owner) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return cleanup(),
            Err(error) if Instant::now() >= deadline => return Err(error),
            Ok(review) if review.host != Some(host) => return cleanup(),
            Ok(review) if review.keeping => return Ok(()),
            Ok(review) if review.resuming => break review,
            Ok(_) if Instant::now() >= deadline => return Ok(()),
            // Not yet recorded, or the journal is busy being written.
            Ok(_) | Err(_) => std::thread::sleep(Duration::from_millis(100)),
        }
    };
    let journal = fs::symlink_metadata(&review.anchor)?;
    for line in remove(&format!("{}:{}", journal.dev(), journal.ino()))? {
        eprintln!("{line}");
    }
    cleanup()
}

/// The handler and the helper over a private installation tree with an inert service manager.
#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::up::SERVICE_NAME;
    use std::cell::Cell;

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
            let owner = nix::unistd::geteuid().as_raw();
            let host = Uuid::new_v4();
            uninstall::tests::installed(&root, owner, host);
            Self { root, owner, host }
        }

        /// The handler over this tree, with a service manager that records its arguments and
        /// refuses `start` unless `starts`.
        fn handler(&self, starts: bool) -> Removal {
            let systemctl = self.root.join("systemctl");
            crate::test_executable::write(
                &systemctl,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = start ]; then exit {}; fi\n",
                    self.root.join("calls").display(),
                    u8::from(!starts)
                ),
                0o700,
            );
            Removal {
                root: self.root.clone(),
                owner: self.owner,
                systemctl,
                runtime: self.root.join("runtime"),
                inspect: |_| Ok(vec!["infraternal0"]),
                link: |installed, name| fs::hard_link(installed, name),
            }
        }

        /// The server's request for `host`.
        fn request(host: Uuid, dry_run: bool) -> Vec<u8> {
            format!(r#"{{"host":"{}","dry_run":{dry_run}}}"#, host.simple()).into_bytes()
        }

        /// Accept the server's request and write its reply, as the agent does.
        fn accept(&self) {
            let reply = self
                .handler(true)
                .call_with_reply(UNINSTALL.id, &Self::request(self.host, false))
                .unwrap();
            (reply.after_write.unwrap())();
        }

        /// One run of the unit over this tree; `cut` stops the removal at its manager reload.
        /// Returns whether the removal ran.
        fn run(&self, cut: bool) -> (io::Result<()>, bool) {
            let ran = Cell::new(false);
            let result = finish_removal(
                &self.root,
                self.owner,
                self.host,
                Duration::ZERO,
                |anchor| {
                    ran.set(true);
                    uninstall::remove_at_with_stop_check(
                        &self.root,
                        self.owner,
                        self.host,
                        false,
                        anchor,
                        |arguments| {
                            if cut && arguments == ["daemon-reload"] {
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            Ok(())
                        },
                        || Ok(true),
                        |_, _| Ok((Vec::new(), false)),
                    )
                },
                || remove_unit(&self.root, |_| Ok(())),
            );
            (result, ran.get())
        }

        /// The journal's identity, which a removal must name.
        fn anchor(&self) -> String {
            let journal = fs::symlink_metadata(self.root.join(".infraternal-up.journal")).unwrap();
            format!("{}:{}", journal.dev(), journal.ino())
        }

        /// Whether the install journal records a removal.
        fn recorded(&self) -> bool {
            super::super::journal::inspect(&self.root, self.owner)
                .unwrap()
                .uninstalling
                .is_some()
        }

        /// Read the synced receipt while its writer owns the exclusive lock.
        fn assert_reply_holds_record(&self) {
            assert!(Journal::open_removal(&self.root, self.owner).is_err());
            let text = fs::read_to_string(self.root.join(".infraternal-up.journal")).unwrap();
            let record: serde_json::Value =
                serde_json::from_str(text.lines().last().unwrap()).unwrap();
            assert_eq!(record["Uninstalling"]["host"], self.host.to_string());
        }

        /// Assert that nothing of the installation or of the removal unit is left.
        fn assert_gone(&self) {
            for gone in [
                "var/lib/infraternal",
                ".infraternal-up.journal",
                "etc/systemd/system/infraternal-firewall.service",
                "usr/local/bin/infraternal",
                UNIT,
                WANTS,
                FOLDER,
            ] {
                assert!(self.root.join(gone).symlink_metadata().is_err(), "{gone}");
            }
            let agent = self.root.join("etc/systemd/system").join(SERVICE_NAME);
            assert!(!agent.exists());
        }
    }

    impl Drop for Installed {
        /// Remove the private tree.
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    /// The handler syncs the correct removal before accepting it and keeps the journal locked
    /// until the reply has left its writer (#715).
    #[test]
    fn the_up_handler_records_before_reply_and_installs_a_persistent_unit() {
        let fixture = Installed::new();
        let mut handler = fixture.handler(true);
        let calls = || fs::read_to_string(fixture.root.join("calls")).unwrap_or_default();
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
        assert_eq!(calls(), "");
        assert!(!fixture.root.join(UNIT).exists());
        let accepted = handler
            .call_with_reply(UNINSTALL.id, &Installed::request(fixture.host, false))
            .unwrap();
        assert_eq!(
            accepted.json,
            br#"{"state":"accepted","cleanup":"pending","left":["infraternal0"]}"#
        );
        assert_eq!(
            calls(),
            "daemon-reload\nstart --no-block infraternal-uninstall.service\n"
        );
        let unit = fs::read_to_string(fixture.root.join(UNIT)).unwrap();
        for line in [
            "StartLimitIntervalSec=0".to_owned(),
            "Restart=on-failure".to_owned(),
            "WantedBy=multi-user.target".to_owned(),
            format!(
                "ExecStart=/bin/sh -c 'test -x /var/lib/infraternal-removal/infraternal && exec /var/lib/infraternal-removal/infraternal __up-uninstall {}; rm -f /etc/systemd/system/multi-user.target.wants/infraternal-uninstall.service /etc/systemd/system/infraternal-uninstall.service; exec {} daemon-reload'",
                fixture.host.simple(),
                fixture.root.join("systemctl").display()
            ),
        ] {
            assert!(unit.lines().any(|found| found == line), "{line} in {unit}");
        }
        assert_eq!(
            fs::read_link(fixture.root.join(WANTS)).unwrap(),
            Path::new("/etc/systemd/system/infraternal-uninstall.service")
        );
        let inode = |path: &str| fs::metadata(fixture.root.join(path)).unwrap().ino();
        assert_eq!(inode(PROGRAM), inode("var/lib/infraternal/bin/infraternal"));
        fixture.assert_reply_holds_record();
        (accepted.after_write.unwrap())();
        let (result, ran) = fixture.run(false);
        result.unwrap();
        assert!(ran);
        fixture.assert_gone();
    }

    /// Dropping a reply at a disconnect releases the lock and leaves the durable request for the unit.
    #[test]
    fn a_lost_reply_leaves_the_journaled_removal_for_the_unit() {
        let fixture = Installed::new();
        let request = Installed::request(fixture.host, false);
        fs::OpenOptions::new()
            .append(true)
            .open(fixture.root.join(".infraternal-up.journal"))
            .unwrap()
            .write_all(br#"{"Uninstalling":{"host":"#)
            .unwrap();
        assert!(!fixture.recorded());
        let reply = fixture
            .handler(true)
            .call_with_reply(UNINSTALL.id, &request)
            .unwrap();
        fixture.assert_reply_holds_record();
        drop(reply);
        let second_attempt = fixture
            .handler(true)
            .call_with_reply(UNINSTALL.id, &request)
            .unwrap();
        assert!(second_attempt.after_write.is_some());
        drop(second_attempt);
        let (result, ran) = fixture.run(false);
        result.unwrap();
        assert!(ran);
        fixture.assert_gone();
    }

    /// A unit that cannot start is reported as not started and leaves nothing behind.
    #[test]
    fn a_unit_that_cannot_start_is_not_accepted() {
        let fixture = Installed::new();
        let reply = fixture
            .handler(false)
            .call_with_reply(UNINSTALL.id, &Installed::request(fixture.host, false))
            .unwrap();
        assert_eq!(reply.json, br#"{"state":"failed","cleanup":"not-started"}"#);
        assert!(reply.after_write.is_none());
        for gone in [UNIT, WANTS, FOLDER] {
            assert!(
                fixture.root.join(gone).symlink_metadata().is_err(),
                "{gone}"
            );
        }
    }

    /// Fence the two operation orders at the reply and at the local service-manager call.
    #[test]
    fn remote_uninstall_and_local_keep_respect_the_first_durable_intent() {
        let remote_first = Installed::new();
        let request = Installed::request(remote_first.host, false);
        let reply = remote_first
            .handler(true)
            .call_with_reply(UNINSTALL.id, &request)
            .unwrap();
        let local_calls = Cell::new(0);
        let keep = || {
            uninstall::remove_at_with_stop_check(
                &remote_first.root,
                remote_first.owner,
                remote_first.host,
                true,
                &remote_first.anchor(),
                |_| {
                    local_calls.set(local_calls.get() + 1);
                    Ok(())
                },
                || Ok(true),
                |_, _| unreachable!("a competing keep must not retire resources"),
            )
        };
        let overlap = keep();
        assert!(overlap.is_err());
        assert_eq!(
            local_calls.get(),
            0,
            "holding the reply must protect the retry unit"
        );
        drop(reply);
        assert!(keep().is_err(), "the accepted removal keeps its retry unit");
        assert_eq!(local_calls.get(), 0);
        for path in [UNIT, WANTS, PROGRAM] {
            assert!(
                remote_first.root.join(path).symlink_metadata().is_ok(),
                "{path}"
            );
        }
        let (result, ran) = remote_first.run(false);
        result.unwrap();
        assert!(ran);
        remote_first.assert_gone();

        let local_first = Installed::new();
        let handler = std::cell::RefCell::new(local_first.handler(true));
        handler
            .borrow()
            .install_unit(&local_first.host.simple().to_string())
            .unwrap();
        let request = Installed::request(local_first.host, false);
        let reply_during_keep = Cell::new(false);
        let interrupted = uninstall::remove_at_with_stop_check(
            &local_first.root,
            local_first.owner,
            local_first.host,
            true,
            &local_first.anchor(),
            |args| {
                if args == ["stop", UNIT_NAME] {
                    let reply = handler.borrow_mut().call_with_reply(UNINSTALL.id, &request);
                    reply_during_keep.set(true);
                    assert!(reply.is_err());
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            },
            || Ok(true),
            |_, _| unreachable!("keep stopped before retiring resources"),
        );
        assert_eq!(interrupted.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(reply_during_keep.get());
        assert!(
            handler
                .borrow_mut()
                .call_with_reply(UNINSTALL.id, &request)
                .is_err()
        );
        let (result, ran) = local_first.run(false);
        result.unwrap();
        assert!(!ran);
        assert!(
            local_first
                .root
                .join("var/lib/infraternal/agent/identity.json")
                .is_file()
        );
    }

    /// The record and the unit are on disk, so a run after a reboot continues a removal that
    /// failed many times, and a repeat after the end succeeds without doing anything.
    #[test]
    fn the_removal_resumes_after_repeated_failures_and_a_reboot() {
        let fixture = Installed::new();
        fixture.accept();
        // More failures than any start limit would allow. Each is a fresh run, as after a
        // reboot: only files carry over.
        for attempt in 0..20 {
            let (stopped, ran) = fixture.run(true);
            assert!(ran, "attempt {attempt}");
            assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::Interrupted);
            assert!(fixture.root.join(UNIT).exists() && fixture.root.join(PROGRAM).exists());
        }
        let (resumed, ran) = fixture.run(false);
        resumed.unwrap();
        assert!(ran);
        fixture.assert_gone();
        let (again, ran) = fixture.run(false);
        again.unwrap();
        assert!(!ran);
    }

    /// An interruption after the idle unit is retired leaves a durable keep choice.
    #[test]
    fn interrupted_keep_fences_remote_removal_after_unit_retirement() {
        let fixture = Installed::new();
        let mut handler = fixture.handler(true);
        handler
            .install_unit(&fixture.host.simple().to_string())
            .unwrap();
        let calls = std::cell::RefCell::new(Vec::new());
        let stopped = uninstall::remove_at_with_stop_check(
            &fixture.root,
            fixture.owner,
            fixture.host,
            true,
            &fixture.anchor(),
            |arguments| {
                calls.borrow_mut().push(arguments.join(" "));
                if arguments == ["stop", UNIT_NAME] {
                    fixture.assert_reply_holds_record();
                }
                if arguments == ["stop", SERVICE_NAME] {
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            },
            || Ok(true),
            |_, _| Ok((Vec::new(), false)),
        );
        assert_eq!(stopped.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(
            calls.into_inner(),
            [
                format!("stop {UNIT_NAME}"),
                "daemon-reload".to_owned(),
                format!("stop {SERVICE_NAME}"),
            ]
        );
        for gone in [UNIT, WANTS, FOLDER] {
            assert!(
                fixture.root.join(gone).symlink_metadata().is_err(),
                "{gone}"
            );
        }
        let request = Installed::request(fixture.host, false);
        assert!(handler.call_with_reply(UNINSTALL.id, &request).is_err());
        assert!(
            fixture
                .root
                .join("var/lib/infraternal/agent/identity.json")
                .is_file()
        );
    }

    /// Where a link cannot cross filesystems the unit runs a private copy of the program.
    /// Any other link failure is not accepted.
    #[test]
    fn the_removal_unit_copies_the_program_across_filesystems() {
        let fixture = Installed::new();
        let request = Installed::request(fixture.host, false);
        let mut handler = fixture.handler(true);
        handler.link = |_, _| Err(io::ErrorKind::PermissionDenied.into());
        let refused = handler.call_with_reply(UNINSTALL.id, &request).unwrap();
        assert_eq!(
            refused.json,
            br#"{"state":"failed","cleanup":"not-started"}"#
        );
        assert!(fixture.root.join(FOLDER).symlink_metadata().is_err());
        handler.link = |_, _| Err(io::Error::from_raw_os_error(nix::libc::EXDEV));
        let accepted = handler.call_with_reply(UNINSTALL.id, &request).unwrap();
        let installed = fixture.root.join("var/lib/infraternal/bin/infraternal");
        let program = fixture.root.join(PROGRAM);
        assert_eq!(fs::read(&program).unwrap(), fs::read(&installed).unwrap());
        let copy = fs::metadata(&program).unwrap();
        assert_ne!(copy.ino(), fs::metadata(&installed).unwrap().ino());
        assert_eq!(copy.mode() & 0o7777, 0o700);
        assert!(fixture.root.join(PENDING).symlink_metadata().is_err());
        (accepted.after_write.unwrap())();
        let (result, ran) = fixture.run(false);
        result.unwrap();
        assert!(ran);
        fixture.assert_gone();
    }

    /// A repeat that finds no installed program leaves the unit its own, so a removal
    /// under way can still finish.
    #[test]
    fn a_repeat_without_the_installed_program_keeps_the_units_own() {
        let fixture = Installed::new();
        fixture.accept();
        fs::remove_file(fixture.root.join("var/lib/infraternal/bin/infraternal")).unwrap();
        let reply = fixture
            .handler(true)
            .call_with_reply(UNINSTALL.id, &Installed::request(fixture.host, false))
            .unwrap();
        assert_eq!(reply.json, br#"{"state":"failed","cleanup":"not-started"}"#);
        for kept in [UNIT, WANTS, PROGRAM] {
            assert!(fixture.root.join(kept).symlink_metadata().is_ok(), "{kept}");
        }
    }

    /// A repeat whose unit cannot start leaves the unit of a removal already under way.
    #[test]
    fn a_failed_repeat_keeps_the_unit_of_a_removal_under_way() {
        let fixture = Installed::new();
        fixture.accept();
        let reply = fixture
            .handler(false)
            .call_with_reply(UNINSTALL.id, &Installed::request(fixture.host, false))
            .unwrap();
        assert_eq!(reply.json, br#"{"state":"failed","cleanup":"not-started"}"#);
        for kept in [UNIT, WANTS, PROGRAM] {
            assert!(fixture.root.join(kept).symlink_metadata().is_ok(), "{kept}");
        }
    }

    /// `uninstall --agent --system` also removes the unit that an earlier server request left idle.
    #[test]
    fn uninstall_system_removes_the_unit_a_request_left() {
        let fixture = Installed::new();
        fixture
            .handler(true)
            .install_unit(&fixture.host.simple().to_string())
            .unwrap();
        assert!(fixture.root.join(UNIT).exists());
        uninstall::remove_system_with_stop_check(
            &fixture.root,
            fixture.owner,
            fixture.host,
            false,
            &fixture.anchor(),
            |_| Ok(()),
            || Ok(true),
            |_, _| Ok((Vec::new(), false)),
        )
        .unwrap();
        fixture.assert_gone();
    }

    /// Cut off after the journal is gone and before the unit is: the next run removes only
    /// the unit.
    #[test]
    fn a_removal_cut_off_before_its_cleanup_deletes_the_unit_next_run() {
        let fixture = Installed::new();
        fixture.accept();
        let journal = fs::symlink_metadata(fixture.root.join(".infraternal-up.journal")).unwrap();
        uninstall::remove_at_with_stop_check(
            &fixture.root,
            fixture.owner,
            fixture.host,
            false,
            &format!("{}:{}", journal.dev(), journal.ino()),
            |_| Ok(()),
            || Ok(true),
            |_, _| Ok((Vec::new(), false)),
        )
        .unwrap();
        assert!(fixture.root.join(UNIT).exists());
        let (result, ran) = fixture.run(false);
        result.unwrap();
        assert!(!ran);
        fixture.assert_gone();
    }
}
