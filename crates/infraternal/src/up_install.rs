//! Installs a fresh machine service and safely takes over its known host firewall loader (#338, D386).
//!
//! Preflight only reads, including when it models recovery of an unfinished install.
//! Synced inode records precede publication; errors, signals and the next privileged
//! attempt recover only those entries, leaving pre-existing paths alone.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
use super::host_firewall_systemd_unit;
use super::{
    HOST_FIREWALL_SERVICE, PATH_BINARY, SERVICE_BINARY, SERVICE_NAME, check_directory, hash_stream,
    run_systemctl, systemd_unit,
};
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
use infraternal_plugin_mesh::host_firewall::{self, Policy};
use std::{
    fs,
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[cfg(test)]
thread_local! {
    /// The `busctl` a test on this thread stands in for the service manager's, so the proof
    /// of the hand-written firewall unit runs on a scratch root too ([`Install::busctl`]).
    static TEST_BUSCTL: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Explain a local refusal without exposing enrollment input or command arguments. A text
/// built at run time names only paths, process IDs, programs and packages.
fn refused(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message.into())
}

/// Inspect an entry itself, including dangling symlinks, without creating anything.
fn existing(path: &Path) -> io::Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Kernel and manager inspection stays separate from filesystem installation writes.
#[path = "up_inspect.rs"]
pub(super) mod inspect;
/// The check that a refusal about other software prints no command, for `up`'s tests.
#[cfg(test)]
pub(super) use inspect::assert_no_command;

/// Setting aside an install no journal records, with every proof first (#801 L1, #901).
#[path = "up_set_aside.rs"]
pub(super) mod set_aside;

/// What the service manager would really run for `up`'s two root units, the agent's and the
/// firewall loader's, checked before either starts (#901).
#[path = "up_effective_unit.rs"]
pub(super) mod effective_unit;

/// The exact commands `up` prints for an install it didn't make (D545).
#[path = "up_manual.rs"]
pub(super) mod manual;

/// Durable ownership records permit a later privileged run to recover an interrupted install.
#[path = "up_journal.rs"]
mod journal;

/// The committed installer journal is also the ownership proof for uninstall.
#[path = "up_uninstall.rs"]
pub(crate) mod uninstall;

/// The same removal, asked for by the server (#715).
#[path = "up_remote_uninstall.rs"]
pub(crate) mod remote_uninstall;

/// Proof that the read-only [`preflight`] accepted a namespace.
///
/// [`Install::begin_accepted`] takes it instead of running that pass a second
/// time, so an installer can report a refusal before it sets anything up and
/// still cannot open the journal without having been accepted.
pub(super) struct Accepted {
    /// The namespace root the pass inspected.
    root: PathBuf,
    /// The owner the pass expected for the installation.
    owner: u32,
}

/// Whether the install journal holds records, which any account can see from its size.
///
/// The records are private to root, so an ordinary account cannot tell a finished install
/// from one that was cut off before its commit, even with the service running. Both go to
/// the privileged preflight before anything asks for an approval (#714): it refuses a
/// finished install and lets `up` recover an unfinished one. An empty or absent journal
/// means nothing is installed.
pub(super) fn has_install_records(root: &Path) -> io::Result<bool> {
    Ok(existing(&root.join(journal::NAME))?
        .is_some_and(|metadata| metadata.is_file() && metadata.len() > 0))
}

/// The commands for an infraternal agent install `up` didn't make under `root`
/// ([`manual::manual_steps`], D545), worked out from what is there now: a header line, then
/// one command per line. `None` when there is nothing foreign to move.
///
/// Tests and the VM rows read the commands this way; `up` itself works them out from the
/// records it already holds ([`RecoveryHold::manual_steps`], and the preflight), since a
/// second open of the journal while this process holds its lock is refused.
///
/// # Errors
/// The install journal or a path can't be read.
#[cfg(test)]
pub(super) fn manual_steps_now(root: &Path, owner: u32) -> io::Result<Option<String>> {
    let recovery = journal::inspect(root, owner)?;
    manual::manual_steps(root, owner, &recovery, manual::Rerun::Same)
}

/// What an infraternal agent install `up` didn't make leaves under a root, as `server init`
/// needs it (#901 G2, `server_device`): from one scan ([`manual::foreign_paths`]), whether
/// there is anything, and whether `up` would print commands for it or only name it.
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Unmade {
    /// Nothing `up` would print commands for or name.
    Nothing,
    /// `up`'s own commands that move it aside, as `up` prints them ([`manual::manual_steps`],
    /// D545).
    Commands(String),
    /// Something `up` only names, with no command: an unknown name, or a folder on the way
    /// another account may change. There is nothing to hand the person as commands to run.
    Named,
}

/// What `server init` reads about the install under `root` before it runs `up` (#901 G2,
/// `server_device`): the install's state, and, only when no journal records an install, what
/// an install `up` didn't make left ([`Unmade`]), worked out from that same read of the
/// journal and one scan of the paths.
///
/// One read serves both, so a journal that can't be read (a directory, a symlink, a file
/// that isn't root's private regular file) is an error here and never an absent journal
/// that would make an agent folder look foreign (#901).
///
/// It opens the journal, so nothing that holds a [`RecoveryHold`] or the journal's lock may
/// call it: the read would be refused as `WouldBlock`, and a foreign install would read as a
/// local error. `server init` runs `up` as a child and holds no lock itself.
///
/// # Errors
/// The install journal or a path can't be read.
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
pub(super) fn state_and_unmade(
    root: &Path,
    owner: u32,
) -> io::Result<(crate::up_link_helper::InstallState, Unmade)> {
    let records = journal::inspect(root, owner)?;
    let state = state_of(&records);
    let unmade = if state == crate::up_link_helper::InstallState::Absent {
        // `server init` is run again as it was, so the steps end with the same command.
        unmade_in(root, owner, &records, manual::Rerun::Same)?
    } else {
        Unmade::Nothing
    };
    Ok((state, unmade))
}

/// [`Unmade`] under `root` as it is now, whatever the install's state: what a join settle's
/// recovery judged when it refused an agent folder it didn't make (`server init` reads it
/// after `up` ended that way, #901 G2), from a fresh read of the journal. `rerun` is how the
/// commands, if any, say to run `up` again.
///
/// Nothing may hold the journal's lock meanwhile, as for [`state_and_unmade`]: `server init`
/// calls it once its child `up` has ended.
///
/// # Errors
/// The install journal or a path can't be read.
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
pub(super) fn unmade_now(root: &Path, owner: u32, rerun: manual::Rerun) -> io::Result<Unmade> {
    let records = journal::inspect(root, owner)?;
    unmade_in(root, owner, &records, rerun)
}

/// [`Unmade`] under `root` for the journal's `records`, from one scan: a name-only finding
/// is [`Unmade::Named`], never turned into text, and anything else gets `up`'s commands for
/// exactly what that scan found ([`manual::manual_steps_found`]).
///
/// # Errors
/// A path can't be read.
#[cfg(all(feature = "plugin-server", target_os = "linux"))]
fn unmade_in(
    root: &Path,
    owner: u32,
    records: &journal::Snapshot,
    rerun: manual::Rerun,
) -> io::Result<Unmade> {
    Ok(match manual::foreign_paths(root, owner, records)? {
        manual::Found::Name(_) => Unmade::Named,
        found @ manual::Found::Move(_) => {
            manual::manual_steps_found(root, owner, records, rerun, found)?
                .map_or(Unmade::Nothing, Unmade::Commands)
        }
    })
}

/// Print the commands for an install `up` didn't make ([`RecoveryHold::manual_steps`]) to
/// standard error, where the person reads them, `rerun` saying how to run `up` after. Whether
/// there was anything to print. Only a join settle's recovery prints them, and it holds the
/// journal's lock while it does.
///
/// # Errors
/// A path can't be read.
pub(super) fn print_manual_steps(
    hold: &RecoveryHold,
    root: &Path,
    owner: u32,
    rerun: manual::Rerun,
) -> io::Result<bool> {
    Ok(match hold.manual_steps(root, owner, rerun)? {
        Some(text) => {
            eprintln!("infraternal up: {text}");
            true
        }
        None => false,
    })
}

/// The state of the install under `root` as a join settle's recovery needs it (#801 L1,
/// `up_link_helper::recover`): committed, unfinished (records without a commit, which the
/// next install's rollback removes), or absent. Only root can read the records. This only
/// reads; [`hold_for_recovery`] is the variant that locks.
///
/// # Errors
/// The journal cannot be read or is malformed.
pub(super) fn install_state(
    root: &Path,
    owner: u32,
) -> io::Result<crate::up_link_helper::InstallState> {
    Ok(state_of(&journal::inspect(root, owner)?))
}

/// The join settle's view of one journal snapshot.
fn state_of(recovery: &journal::Snapshot) -> crate::up_link_helper::InstallState {
    use crate::up_link_helper::InstallState;
    if recovery.committed {
        InstallState::Committed
    } else if recovery.registered || !recovery.created.is_empty() || !recovery.replaced.is_empty() {
        InstallState::Unfinished
    } else {
        InstallState::Absent
    }
}

/// The install journal's lock, held while a join settle is recovered, so no other `up` or
/// uninstall changes the install meanwhile. Dropping it lets go.
pub(super) struct RecoveryHold {
    /// The locked journal; nothing is written to it here.
    _journal: journal::Journal,
    /// The records read through the lock when it was taken. Nothing else can change them
    /// while the lock is held, so they stay current for as long as the hold lives.
    recovery: journal::Snapshot,
}

impl RecoveryHold {
    /// The commands for an install `up` didn't make under `root` ([`manual::manual_steps`],
    /// D545), worked out from the records read under this lock. The journal can't be opened
    /// again meanwhile: a second open takes its own lock, which this process's hold refuses
    /// as another `up` still running.
    ///
    /// # Errors
    /// A path can't be read.
    pub(super) fn manual_steps(
        &self,
        root: &Path,
        owner: u32,
        rerun: manual::Rerun,
    ) -> io::Result<Option<String>> {
        manual::manual_steps(root, owner, &self.recovery, rerun)
    }
}

/// Lock the install journal under `root` for a join settle's recovery and say what state the
/// install is in. When an unfinished install recorded its service's unit or enablement link
/// ([`service_recorded`]), that service may still be running from a first start whose helper
/// died, or from a reboot (#901): recovery must never move keys under a
/// running infraternal agent.
///
/// This fails closed (#901). When the unit file is the one this install
/// created, the service is stopped through `systemctl` first, exactly as the rollback would.
/// Whether or not it was stopped, the service manager must then report the service inactive
/// with no main process; a service can outlive its unit file, so a missing, replaced or
/// unreadable unit proves nothing by itself. Anything else, including an answer that cannot
/// be read, is an error.
///
/// # Errors
/// The journal is locked by another run or cannot be read, the stop failed, or the service
/// cannot be shown to be stopped. The caller then keeps the settle marker and changes
/// nothing.
pub(super) fn hold_for_recovery(
    root: &Path,
    owner: u32,
    systemctl: &Path,
) -> io::Result<(RecoveryHold, crate::up_link_helper::InstallState)> {
    let (journal, recovery) = journal::Journal::open(root, owner)?;
    let state = state_of(&recovery);
    if state == crate::up_link_helper::InstallState::Unfinished
        && service_recorded(root, &recovery.created)
    {
        stop_agent_service(root, owner, systemctl, &recovery.created).map_err(|error| {
            io::Error::other(format!("An earlier install of this device: {error}"))
        })?;
    }
    Ok((
        RecoveryHold {
            _journal: journal,
            recovery,
        },
        state,
    ))
}

/// Whether an install's records hold the infraternal agent's unit or its enablement link,
/// that is, whether the service may have been started (#901). The records, not
/// the `Registered` record, decide this: a journal an older build wrote may lack
/// `Registered` while its unit is published and enabled, and a reboot then starts the
/// service. Each path is recorded before it is published, so a recorded path that was never
/// published only costs a check that finds the service stopped.
fn service_recorded(root: &Path, created: &[Created]) -> bool {
    let unit = root.join("etc/systemd/system").join(SERVICE_NAME);
    let enabled = root
        .join("etc/systemd/system/multi-user.target.wants")
        .join(SERVICE_NAME);
    created
        .iter()
        .any(|entry| entry.path == unit || entry.path == enabled)
}

/// Stop the infraternal agent service a registered install may have started, and prove it
/// stopped, before any key moves (#901). Shared by a join
/// settle's recovery ([`hold_for_recovery`]) and a failed activation ([`Install::quiesce`]).
///
/// The service is stopped only when the unit file is recorded in `created` and still holds
/// bytes, owner and mode `up` wrote ([`set_aside::owns_unit`]), so a unit someone else wrote
/// is never touched. Either way the service manager must then report it `inactive` or `failed`
/// with no main process ([`service_stopped`]): a service can outlive its unit file, so the
/// file alone proves nothing.
///
/// # Errors
/// The stop failed, or the service cannot be shown to be stopped. The text says how to stop
/// it by hand.
fn stop_agent_service(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    created: &[Created],
) -> io::Result<()> {
    let unit = set_aside::ManagedUnit::Agent.path(root);
    if created.iter().any(|entry| entry.path == unit)
        && set_aside::owns_unit(&unit, owner, set_aside::ManagedUnit::Agent)
    {
        run_systemctl(systemctl, &["stop", SERVICE_NAME], None)?;
    }
    if service_stopped(systemctl)? {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{SERVICE_NAME} is still running, so up kept its install records.\n→ Run sudo systemctl stop {SERVICE_NAME}, then run infraternal up again."
        )))
    }
}

/// The error [`Install::quiesce`] gives when the infraternal agent service could not be shown
/// stopped after a failed activation. The installer then keeps everything, its journal
/// included, and `up_link_helper::activate_settled` leaves the identity and the settle
/// marker where they are, so the next `up` recovers once the service is stopped.
#[derive(Debug)]
pub(super) struct ServiceStillRunning(pub(super) io::Error);

impl std::fmt::Display for ServiceStillRunning {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "the failed start left this device's service in place: {}",
            self.0
        )
    }
}

impl std::error::Error for ServiceStillRunning {}

/// Whether `error` is [`Install::quiesce`]'s [`ServiceStillRunning`].
pub(super) fn service_still_running(error: &io::Error) -> bool {
    error
        .get_ref()
        .is_some_and(|inner| inner.downcast_ref::<ServiceStillRunning>().is_some())
}

/// Write a stand-in service manager to `path` for tests: `show` answers `shown` (for example
/// `ActiveState=inactive\nMainPID=0\n`, the stopped proof), every other call succeeds
/// silently. Shared by the `up` entry tests and the G2 `server init` tests (#901).
#[cfg(test)]
pub(crate) fn service_manager_stub(path: &Path, shown: &str) {
    let answer = path.with_extension("shown");
    fs::write(&answer, shown).expect("stub answer");
    crate::test_executable::write(
        path,
        format!(
            "#!/bin/sh\n[ \"$1\" != show ] || cat '{}'\nexit 0\n",
            answer.display()
        ),
        0o700,
    );
}

/// Whether the service manager reports the infraternal agent service as stopped: its state
/// is `inactive` or `failed` and it has no main process. Every other state, `deactivating`
/// included, counts as running. Only the two properties asked for are read; a missing one
/// or one that appears twice is an error, so an unexpected answer never reads as stopped.
///
/// # Errors
/// The service manager cannot be run, fails, or answers in an unexpected shape.
fn service_stopped(systemctl: &Path) -> io::Result<bool> {
    let unclear = || io::Error::other(format!("couldn't tell whether {SERVICE_NAME} is stopped"));
    let output = std::process::Command::new(systemctl)
        .args([
            "show",
            "--property=ActiveState",
            "--property=MainPID",
            SERVICE_NAME,
        ])
        .env_clear()
        .env("PATH", super::HELPER_PATH)
        .env("LC_ALL", "C")
        .output()?;
    if !output.status.success() {
        return Err(unclear());
    }
    let text = std::str::from_utf8(&output.stdout).map_err(|_| unclear())?;
    let (mut state, mut main) = (None, None);
    for line in text.lines().filter(|line| !line.is_empty()) {
        let slot = match line.split_once('=') {
            Some(("ActiveState", value)) => (&mut state, value),
            Some(("MainPID", value)) => (&mut main, value),
            _ => return Err(unclear()),
        };
        if slot.0.replace(slot.1).is_some() {
            return Err(unclear());
        }
    }
    let (Some(state), Some(main)) = (state, main) else {
        return Err(unclear());
    };
    let main = main.parse::<u32>().map_err(|_| unclear())?;
    Ok(matches!(state, "inactive" | "failed") && main == 0)
}

/// Leave a finished, committed install under the private `root`: its service answered
/// active and the journal holds the commit. With `origin`, the agent's folder holds an
/// enrollment to that server (only what `remote::local_enrolled_origin` reads; the
/// certificate fields are placeholders). Tests add the leftover settle marker themselves.
#[cfg(test)]
pub(super) fn committed_install(root: &Path, origin: Option<&str>) {
    use std::os::unix::fs::OpenOptionsExt as _;
    committed_install_only(root);
    let Some(origin) = origin else {
        return;
    };
    let identity = serde_json::json!({
        "host_id": uuid::Uuid::new_v4(),
        "execution_uid": nix::unistd::geteuid().as_raw(),
        "server_name": url::Url::parse(origin).expect("fixture origin").host_str().expect("host"),
        "public_origin": origin,
        "ca_der": "",
        "certificate_der": "",
        "key_der": "",
    });
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join("var/lib/infraternal/agent/identity.json"))
        .expect("fixture enrollment");
    file.write_all(identity.to_string().as_bytes())
        .expect("fixture enrollment written");
}

/// [`committed_install`] without an enrollment.
#[cfg(test)]
fn committed_install_only(root: &Path) {
    let manager = root.join("systemctl-active");
    crate::test_executable::write(
        &manager,
        "#!/bin/sh\n[ \"$1\" != is-active ] || echo active\n",
        0o700,
    );
    let source = root.join("test-binary");
    fs::write(&source, b"fixture executable").expect("fixture source");
    let owner = nix::unistd::geteuid().as_raw();
    let mut install = Install::begin(root, owner, &manager).expect("fixture install");
    let image = install
        .stage_image(&source)
        .expect("staged fixture")
        .copy()
        .expect("copied fixture");
    install
        .activate_copied_in(image, None)
        .expect("the service answers active");
}

/// Leave the install under the private `root` as an abrupt stop before its commit does.
#[cfg(test)]
pub(super) fn cut_off_before_commit(root: &Path) {
    let manager = root.join("systemctl");
    crate::test_executable::write(&manager, "#!/bin/sh\n", 0o700);
    let source = root.join("test-binary");
    fs::write(&source, b"fixture executable").expect("fixture source");
    let owner = nix::unistd::geteuid().as_raw();
    // The service never answers "active", so the installer never commits.
    let mut install = Install::begin(root, owner, &manager).expect("fixture install");
    let image = install
        .stage_image(&source)
        .expect("staged fixture")
        .copy()
        .expect("copied fixture");
    install
        .activate_copied_in(image, None)
        .expect_err("the service never answers active");
    // No rollback and no commit; only the journal lock goes away.
    install.committed = true;
}

/// The install's shared data folder under the root.
const BASE_DATA: &str = "var/lib/infraternal";

/// The preflight's refusal of an `infraternal-agent.service` unit in /etc that `up` did not
/// write (`set_aside::agent_unit_proof`), when only a later check finds it:
/// [`manual::manual_steps`] names such a unit first, with its commands (D545).
pub(super) const UNKNOWN_AGENT_UNIT: &str = "This device has an infraternal-agent.service file that infraternal up didn't write, so up won't move it. The file is named above. Run infraternal up again to see the commands that move it aside.";

/// The preflight's refusal of an /etc agent unit `up` wrote that no install journal records.
/// [`manual::manual_steps`] names every such install first, with its commands (D545); this
/// is the text for one only a later check finds.
pub(super) const UNRECORDED_INSTALL: &str = "An infraternal agent install that infraternal up has no record of is already on this device, so up stops here and changes nothing. Run infraternal up again to see the commands that move it aside, keeping its keys and any Secrets.";

/// Check every installation destination and its ancestry before the first write.
/// Existing shared bases must already be 0711: this command never repairs their modes.
pub(super) fn preflight(root: &Path, owner: u32) -> io::Result<Accepted> {
    let systemctl = if root == Path::new("/") {
        super::trusted_tool(&super::SYSTEMCTL_CANDIDATES, super::Failure::NoSystemd)
            .map_err(|_| refused("Could not resolve the service manager. Restore systemctl before retrying infraternal up."))?
    } else {
        root.join("systemctl")
    };
    preflight_with_manager(root, owner, &systemctl)?;
    Ok(Accepted {
        root: root.to_owned(),
        owner,
    })
}

/// Use the same trusted manager for read-only inspection and later activation.
fn preflight_with_manager(root: &Path, owner: u32, systemctl: &Path) -> io::Result<()> {
    let recovery = journal::inspect(root, owner)?;
    if recovery.needs_root {
        // The ordinary-user stage cannot model private enrollment descendants.
        // It may hand off to root, but this result can never authorize writes.
        return Ok(());
    }
    check_preflight(root, owner, systemctl, &recovery)
}

/// Evaluate the filesystem as it will look after removing only proven pending ownership.
fn check_preflight(
    root: &Path,
    owner: u32,
    systemctl: &Path,
    recovery: &journal::Snapshot,
) -> io::Result<()> {
    if recovery.committed {
        // The way out runs a fresh copy by its path: the uninstall removes the `infraternal`
        // on `PATH`, so "uninstall, then up" could not be followed (#801 L1).
        return Err(refused(super::installed_preflight_steps()));
    }
    validate_recovery(root, recovery)?;
    // An install `up` didn't make stops everything here, with the exact commands that move
    // it aside (D545), before any check that would refuse a part of it with a vaguer text.
    if let Some(text) = manual::manual_steps(root, owner, recovery, manual::Rerun::Same)? {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, text));
    }
    // The early user check cannot read other users' executable descriptors. Only
    // the privileged repeat can authorize writes, and it inspects the whole host.
    if root == Path::new("/") && nix::unistd::geteuid().is_root() {
        inspect::running_install(recovery)?;
    }
    inspect::installed_services(root, owner, systemctl, recovery)?;
    let base = root.join("var/lib/infraternal");
    if let Some(metadata) = remaining(&base, recovery)? {
        check_directory(&metadata, owner)?;
        if metadata.mode() & 0o7777 != crate::up_link_helper::DATA_FOLDER_MODE
            || !shared_base(root, &base, owner, recovery)?
        {
            return Err(refused(
                "The system infraternal data directory is already in use. Manage the existing service or move legacy server data into a dedicated directory before retrying infraternal up.",
            ));
        }
    }

    if legacy_sessions(root, owner)? {
        return Err(refused(LEGACY_SHELL));
    }
    let link = root.join(PATH_BINARY.trim_start_matches('/'));
    if let Some(metadata) = remaining(&link, recovery)?
        && !known_path_link(root, &link, &metadata, owner)?
    {
        return Err(refused(
            "A different /usr/local/bin/infraternal already exists. Keep using it or move it aside yourself before retrying infraternal up.",
        ));
    }
    for relative in [
        "var/lib/infraternal",
        "usr/local/bin",
        "etc/systemd/system/multi-user.target.wants",
    ] {
        check_directory(&fs::symlink_metadata(root)?, owner)?;
        let mut path = root.to_path_buf();
        for component in Path::new(relative).components() {
            path.push(component);
            let Some(metadata) = existing(&path)? else {
                break;
            };
            check_directory(&metadata, owner)?;
        }
    }
    Ok(())
}

/// Whether `link`, the command on the PATH under `root` (`metadata` from lstat, never
/// followed), is one `up` keeps as it is: a symlink the installing owner (root) owns whose
/// target is exactly [`SERVICE_BINARY`] (`up`'s own link, as before) or
/// [`RELEASE_CLI_IMAGE`] (the one a system server install publishes, orch + JU5 on r13d),
/// that target then proven by [`release_image_trusted`]. Anything else, a file, another
/// owner, another or relative target, or a server image that can't be proven, is an install
/// `up` didn't make (`manual`, D545). The one rule the preflight, the printed commands and the
/// install all use.
///
/// # Errors
/// The link can't be read.
pub(super) fn known_path_link(
    root: &Path,
    link: &Path,
    metadata: &fs::Metadata,
    owner: u32,
) -> io::Result<bool> {
    if !metadata.file_type().is_symlink() || metadata.uid() != owner {
        return Ok(false);
    }
    let target = fs::read_link(link)?;
    // up's own link keeps its #338 rule, link facts only (orch on r13e): SERVICE_BINARY lives
    // in the root-made tree up's own install creates and proves, so proving it again here
    // could only turn a leftover own link into a printed move of up's own file. The server's
    // image is in a tree up didn't make, so it is proven before its link is kept.
    //
    // The raw bytes are compared, never `Path`s: `Path` equality skips a trailing slash and
    // `.` components, and a link to `…/infraternal/` can't be run at all.
    let target = target.as_os_str();
    Ok(target == std::ffi::OsStr::new(SERVICE_BINARY)
        || (target == std::ffi::OsStr::new(super::RELEASE_CLI_IMAGE)
            && release_image_trusted(root, owner)))
}

/// Whether [`RELEASE_CLI_IMAGE`] under `root` is a regular file only `owner` (root) can
/// change, reached from `root` one held folder at a time without following a link, each
/// folder `owner`'s and not writable by group or others (`pinned::walk`, orch on r13d). Any
/// failure on the way is `false`: the link is then treated as foreign.
fn release_image_trusted(root: &Path, owner: u32) -> bool {
    let relative = Path::new(super::RELEASE_CLI_IMAGE.trim_start_matches('/'));
    let (Some(folders), Some(name)) = (
        relative.parent().and_then(Path::to_str),
        relative.file_name().and_then(std::ffi::OsStr::to_str),
    ) else {
        return false;
    };
    let Ok(top) = super::pinned::open_root(root, owner) else {
        return false;
    };
    let Ok(Some(folder)) = super::pinned::walk(&top, folders, owner) else {
        return false;
    };
    let Ok(Some(image)) = super::pinned::stat_at(&folder, name) else {
        return false;
    };
    super::pinned::is(&image, nix::libc::S_IFREG)
        && image.st_uid == owner
        && image.st_mode & 0o022 == 0
}

/// Whether the host firewall unit under `root` is the system server's own (#1063): the unit
/// `server init` writes, running `__host-firewall-apply` from the proven [`RELEASE_CLI_IMAGE`].
///
/// All of these must hold, checked by [`server_firewall_unit_file`] and then
/// [`release_image_trusted`] at the time of the call:
/// - no `infraternal-firewall.service.d` drop-in in any folder of the system unit search path
///   ([`UNIT_SEARCH_PATH`]), since a drop-in can change what the unit runs;
/// - `etc/systemd/system/infraternal-firewall.service` opened without following a link, a
///   regular file `owner` (root) owns that group and others can't write;
/// - its bytes exactly what [`crate::host_firewall_unit::server_unit`] renders for
///   [`RELEASE_CLI_IMAGE`], the renderer `server init` uses, so the marker, the one command and
///   its one argument are all checked at once;
/// - that image proven as [`known_path_link`] proves it.
///
/// Both the service scan (`inspect`) and the firewall step ([`Install::install_host_firewall`])
/// ask this, so one rule decides. Such a unit already loads the agent's policy too, so `up`
/// leaves it as it is and keeps it out of its journal: rollback and `up --uninstall` never
/// touch it. Anything else is not the server's and keeps today's refusals.
///
/// # Errors
/// The unit or a drop-in folder can't be inspected or read.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
pub(super) fn server_firewall_unit(root: &Path, owner: u32) -> io::Result<bool> {
    if !server_firewall_unit_file(root, owner)? {
        return Ok(false);
    }
    Ok(release_image_trusted(root, owner))
}

/// Every folder the system service manager loads units and their drop-ins from, highest
/// priority first: the control and transient folders, the three generator folders, the
/// administrator's and runtime folders, the local and vendor unit folders (#1063).
///
/// A drop-in for the server's firewall unit in any of them can change what it runs, so
/// [`server_firewall_unit_file`] looks in all of them, not only the folders a set aside lists.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
const UNIT_SEARCH_PATH: [&str; 13] = [
    "etc/systemd/system.control",
    "run/systemd/system.control",
    "run/systemd/transient",
    "run/systemd/generator.early",
    "etc/systemd/system",
    "etc/systemd/system.attached",
    "run/systemd/system",
    "run/systemd/system.attached",
    "run/systemd/generator",
    "usr/local/lib/systemd/system",
    "usr/lib/systemd/system",
    "lib/systemd/system",
    "run/systemd/generator.late",
];

/// The file half of [`server_firewall_unit`]: no drop-in for the unit, and the unit file
/// itself, read no-follow, `owner`'s, not writable by group or others, byte-identical to the
/// server's rendered unit. Each check returns on its own line so a test can pin each one.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
fn server_firewall_unit_file(root: &Path, owner: u32) -> io::Result<bool> {
    use std::io::Read as _;
    let drop_in = format!("{HOST_FIREWALL_SERVICE}.d");
    for folder in UNIT_SEARCH_PATH {
        if existing(&root.join(folder).join(&drop_in))?.is_some() {
            return Ok(false);
        }
    }
    let path = root.join("etc/systemd/system").join(HOST_FIREWALL_SERVICE);
    let file = match fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK | nix::libc::O_CLOEXEC)
        .open(&path)
    {
        Ok(file) => file,
        Err(error)
            if error.kind() == io::ErrorKind::NotFound
                || error.raw_os_error() == Some(nix::libc::ELOOP) =>
        {
            return Ok(false);
        }
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Ok(false);
    }
    if metadata.uid() != owner {
        return Ok(false);
    }
    if metadata.mode() & 0o022 != 0 {
        return Ok(false);
    }
    let expected =
        crate::host_firewall_unit::server_unit(super::RELEASE_CLI_IMAGE).unwrap_or_default();
    let mut bytes = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes == expected.as_bytes())
}

/// The server's host firewall unit, `up`'s scan and its firewall step (#1063).
#[cfg(all(test, any(feature = "plugin-mesh", feature = "plugin-server")))]
#[path = "up_firewall_unit_tests.rs"]
mod firewall_unit_tests;

/// For `up`'s tests: place a server's published CLI image at [`RELEASE_CLI_IMAGE`] under the
/// scratch `root`, with `root` and every folder on the way not writable by group or others,
/// as [`release_image_trusted`] requires.
#[cfg(test)]
pub(super) fn place_release_image(root: &Path) {
    use std::os::unix::fs::PermissionsExt as _;
    let image = root.join(super::RELEASE_CLI_IMAGE.trim_start_matches('/'));
    fs::create_dir_all(image.parent().unwrap()).unwrap();
    let mut folder = image.parent().unwrap().to_path_buf();
    while folder.starts_with(root) {
        let mode = fs::metadata(&folder).unwrap().permissions().mode() & 0o7777 & !0o022;
        fs::set_permissions(&folder, fs::Permissions::from_mode(mode)).unwrap();
        if !folder.pop() {
            break;
        }
    }
    fs::write(&image, b"server cli").unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o755)).unwrap();
}

/// What `up` says while an earlier install's shell still holds a socket in the runtime the
/// agent is about to own.
const LEGACY_SHELL: &str = "A shell from an earlier infraternal install is still running on this device; its socket is in /run/infraternal/sessions. End it first (see the release notes), then run this command again.";

/// Whether `/run/infraternal/sessions` under `root` holds any entry.
///
/// A server from before #892 ran with `KillMode=process`, so stopping it leaves its shells, and
/// their sockets, alive in the runtime this install's agent takes over
/// (docs/design/server-own-device.md §4.2, §5.2 step 4). Any entry refuses; `up` never ends
/// someone else's shell. The ordinary-user pass may be unable to list the folder; the
/// privileged pass always can, and decides.
fn legacy_sessions(root: &Path, owner: u32) -> io::Result<bool> {
    match fs::read_dir(root.join("run/infraternal/sessions")) {
        Ok(mut entries) => Ok(entries.next().transpose()?.is_some()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                && nix::unistd::geteuid().as_raw() != owner =>
        {
            Ok(false)
        }
        Err(error) => Err(error),
    }
}

/// The accounts that may own entries in the shared base: root, and the system server's account
/// when it exists.
#[derive(Clone, Copy, Debug)]
struct BaseOwners {
    /// The installing owner, root in production.
    root: u32,
    /// The `infraternal-server` account's `(uid, gid)`, or `None` when it does not exist.
    server: Option<(u32, u32)>,
}

impl BaseOwners {
    /// Look the server account up; it is never created here. A failed lookup counts as no
    /// account, which refuses any entry that needs it.
    fn lookup(root: u32) -> Self {
        let server =
            nix::unistd::User::from_name(infraternal_plugin_api::system_account::SERVER_ACCOUNT)
                .ok()
                .flatten()
                .map(|user| (user.uid.as_raw(), user.gid.as_raw()));
        Self { root, server }
    }
}

/// What kind of filesystem entry a base entry is, read without following links.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    /// A real directory.
    Directory,
    /// A regular file.
    File,
    /// Anything else, a symlink included.
    Other,
}

/// The names a system server's install and a pending join keep in `/var/lib/infraternal`:
/// exactly the ones [`base_entry_allowed`] accepts, each with its one mode there.
///
/// `up`'s scan for an install it didn't make skips these names by this one list
/// ([`manual::foreign_paths`]). Two separate lists drifted once: the scan's had no `releases`
/// or `tls`, so every system server read its own folders as a foreign install, and
/// `server init` never added the server's computer as a device (#1060). The tests check that
/// this list names exactly what [`base_entry_allowed`] accepts, and that it covers each
/// installer path the test names by hand (the ones `server init` writes there today).
pub(super) const SERVER_BASE_ENTRIES: [&str; 6] = [
    "server",
    "releases",
    "tls",
    "host-firewall-server.json",
    "server-install.json",
    "join",
];

/// Whether one entry of `/var/lib/infraternal` may sit beside the agent's install.
///
/// The list is exactly what a system server and a pending join leave there
/// (docs/operations/deploy.md "Folders and modes", docs/design/server-own-device.md §4.2),
/// each with its one mode, compared exactly (the permission and special bits, not the kind):
/// - `server/`: the server's data, a directory owned by root or the server account, 0700;
/// - `releases/`: root's release folder, a root directory, 0755;
/// - `tls/`: root's copies of the HTTPS files, a root directory in the server's group, 0750;
/// - `host-firewall-server.json`: the server's firewall policy, a root file, 0600;
/// - `server-install.json`: what `server init` made, for `uninstall --server` (#1064), a root
///   file, 0600;
/// - `join/`: a pending join link's key (`up_link_helper.rs`), a root directory, 0700. The
///   installer moves its identity in; it never fixes one.
///
/// `same_device` says the entry is on the base's own filesystem. An entry mounted from
/// another one is refused whatever its name: what the base holds is then decided by another
/// filesystem's owner and modes, which this check never sees (#901).
///
/// Anything else, and any other owner, group or mode, refuses the install. Exact modes
/// rather than "no write for others": a mode the server's install never makes (`server/`
/// 0500, `releases/` 0700) means something else made or changed the entry.
fn base_entry_allowed(
    name: &[u8],
    kind: EntryKind,
    uid: u32,
    gid: u32,
    mode: u32,
    same_device: bool,
    owners: BaseOwners,
) -> bool {
    if !same_device {
        return false;
    }
    let mode = mode & 0o7777;
    let root = uid == owners.root;
    match (name, kind) {
        (b"server", EntryKind::Directory) => {
            mode == 0o700 && (root || owners.server.is_some_and(|(server, _)| uid == server))
        }
        (b"join", EntryKind::Directory) => mode == 0o700 && root,
        (b"host-firewall-server.json" | b"server-install.json", EntryKind::File) => {
            mode == 0o600 && root
        }
        (b"releases", EntryKind::Directory) => mode == 0o755 && root,
        (b"tls", EntryKind::Directory) => {
            mode == 0o750 && root && owners.server.is_some_and(|(_, group)| gid == group)
        }
        _ => false,
    }
}

/// Allow a shared base that holds only a system server's entries and a pending join.
fn shared_base(
    root: &Path,
    base: &Path,
    owner: u32,
    recovery: &journal::Snapshot,
) -> io::Result<bool> {
    shared_base_with(root, base, BaseOwners::lookup(owner), recovery)
}

/// [`shared_base`] with the owners given, so tests can name a server account.
fn shared_base_with(
    root: &Path,
    base: &Path,
    owners: BaseOwners,
    recovery: &journal::Snapshot,
) -> io::Result<bool> {
    let entries = match fs::read_dir(base) {
        Ok(entries) => entries,
        // An ordinary account can traverse a 0711 base. The locked privileged pass
        // must still enumerate it before making any changes.
        Err(error)
            if error.kind() == io::ErrorKind::PermissionDenied
                && nix::unistd::geteuid().as_raw() != owners.root =>
        {
            return Ok(true);
        }
        Err(error) => return Err(error),
    };
    // Read after the listing, so the base read is the one listed (a missing base already
    // failed above).
    let device = fs::symlink_metadata(base)?.dev();
    for entry in entries {
        let entry = entry?;
        if owns_recovery_path(root, recovery, &entry.path()) {
            continue;
        }
        let metadata = fs::symlink_metadata(entry.path())?;
        if !base_entry_fits(
            entry.file_name().as_encoded_bytes(),
            &metadata,
            device,
            owners,
        ) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// [`base_entry_allowed`] for the entry `name` of the base, as `metadata` (read without
/// following a link) shows it, where `device` is the base's own filesystem: the facts the
/// check takes, read from the entry itself, the same device only when `metadata` names
/// `device` (#901).
fn base_entry_fits(name: &[u8], metadata: &fs::Metadata, device: u64, owners: BaseOwners) -> bool {
    let kind = if metadata.is_dir() {
        EntryKind::Directory
    } else if metadata.is_file() {
        EntryKind::File
    } else {
        EntryKind::Other
    };
    base_entry_allowed(
        name,
        kind,
        metadata.uid(),
        metadata.gid(),
        metadata.mode(),
        metadata.dev() == device,
        owners,
    )
}

/// A pending join link's private `join` folder may wait beside the install; one that others
/// may read, or a link in its place, is refused like any other stranger in the base.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[cfg(test)]
#[test]
fn preflight_accepts_a_private_pending_join_only() {
    let fixture = crate::restart_binary::fixture::Directory::new();
    let shared = fixture.0.join("var/lib/infraternal");
    let join = shared.join("join");
    fs::create_dir_all(&join).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o711)).unwrap();
    fs::set_permissions(&join, fs::Permissions::from_mode(0o700)).unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    preflight(&fixture.0, owner).unwrap();

    fs::set_permissions(&join, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(preflight(&fixture.0, owner).is_err());
    fs::set_permissions(&join, fs::Permissions::from_mode(0o700)).unwrap();

    let elsewhere = fixture.0.join("elsewhere");
    fs::rename(&join, &elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &join).unwrap();
    assert!(preflight(&fixture.0, owner).is_err());
}

/// Run the ordinary installer preflight against a system base with split server state.
#[cfg(all(feature = "remote", feature = "plugin-server"))]
#[cfg(test)]
#[test]
fn preflight_accepts_protected_server_child_but_refuses_data_alias() {
    let fixture = crate::restart_binary::fixture::Directory::new();
    let shared = fixture.0.join("var/lib/infraternal");
    let server = shared.join("server");
    fs::create_dir_all(&server).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o711)).unwrap();
    fs::set_permissions(&server, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(server.join("infraternal.sqlite"), b"server fixture").unwrap();
    let owner = nix::unistd::geteuid().as_raw();
    preflight(&fixture.0, owner).unwrap();
    assert_eq!(
        fs::read(server.join("infraternal.sqlite")).unwrap(),
        b"server fixture"
    );
    std::os::unix::fs::symlink(&server, shared.join("agent")).unwrap();
    assert!(preflight(&fixture.0, owner).is_err());
}

/// `up` beside a system server: the shared base entries and the release helper's CLI link.
#[cfg(test)]
#[path = "up_install_server_tests.rs"]
mod server_tests;

/// Hide only an exact pending inode from the hypothetical post-recovery filesystem.
fn remaining(path: &Path, recovery: &journal::Snapshot) -> io::Result<Option<fs::Metadata>> {
    if recovery.owns(path) {
        Ok(None)
    } else {
        existing(path)
    }
}

/// A registered agent can atomically republish only its own recorded, marked role policy.
fn owns_recovery_path(root: &Path, recovery: &journal::Snapshot, path: &Path) -> bool {
    if recovery.owns(path) {
        return true;
    }
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    {
        !recovery.committed
            && recovery.registered
            && path == root.join(host_firewall::AGENT_POLICY_PATH.trim_start_matches('/'))
            && recovery.created.iter().any(|entry| entry.path == path)
            && host_firewall::read_policy_file(path).is_ok_and(|policy| policy.is_some())
    }
    #[cfg(not(any(feature = "plugin-mesh", feature = "plugin-server")))]
    {
        let _ = root;
        false
    }
}

/// Refuse foreign descendants before recovery writes anything; enrollment alone owns its children.
fn validate_recovery(root: &Path, recovery: &journal::Snapshot) -> io::Result<()> {
    if recovery.committed {
        return Ok(());
    }
    for entry in &recovery.created {
        if entry.enrollment || !recovery.owns(&entry.path) {
            continue;
        }
        if fs::symlink_metadata(&entry.path)?.is_dir() {
            for child in fs::read_dir(&entry.path)? {
                if !owns_recovery_path(root, recovery, &child?.path()) {
                    return Err(refused(
                        "An unfinished infraternal installation contains a path outside its recovery journal. Inspect it as root before retrying; no installation paths were changed.",
                    ));
                }
            }
        }
    }
    Ok(())
}

/// An inode created by this install; replacements at its pathname are never removed.
struct Created {
    /// The pathname published by this run.
    path: PathBuf,
    /// Filesystem identity protects pre-existing and concurrently replaced entries.
    identity: (u64, u64),
    /// Enrollment owns its newly created private directory and everything written in it.
    enrollment: bool,
}

/// A pre-existing host firewall unit kept on the same filesystem until install commit.
#[derive(Clone)]
struct Replaced {
    /// The known hand-installed service pathname that is temporarily replaced.
    path: PathBuf,
    /// A hard link to the exact old inode, retained so rollback restores its mode and bytes.
    backup: PathBuf,
    /// Filesystem identity prevents replacing a concurrent administrator edit.
    identity: (u64, u64),
}

/// Bound the hand unit read before checking whether it is the supported legacy loader.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
const MAX_HAND_FIREWALL_UNIT_BYTES: u64 = 64 * 1024;

/// A journaled, still empty staging file for the service binary.
pub(super) struct PendingImage {
    /// The running image, opened before anything else can replace its pathname.
    input: fs::File,
    /// The exclusively created staging inode the installer already owns.
    output: fs::File,
    /// Where that inode is, for verification and publication.
    staging: PathBuf,
}

/// A staging file that holds a verified, labelled and synced copy of the image.
/// Only [`PendingImage::copy`] makes one, so nothing else can be published as the binary.
pub(super) struct VerifiedImage(PathBuf);

impl PendingImage {
    /// Copy and verify the running image before its public pathname becomes visible.
    ///
    /// systemd starts the service from this file. Under `/var/lib` it would
    /// inherit `var_lib_t`, which `SELinux` refuses as a service entrypoint
    /// (`203/EXEC`, #401), so the staging inode is labelled `bin_t` first.
    pub(super) fn copy(mut self) -> io::Result<VerifiedImage> {
        let read = hash_stream(&mut self.input, Some(&mut self.output))?;
        self.output
            .set_permissions(fs::Permissions::from_mode(0o755))?;
        infraternal_agent::exec_label::executable_label(&self.output).map_err(|_| {
            refused(
                "SELinux refused to mark the installed binary executable for systemd. Check the host's SELinux policy has the bin_t type.",
            )
        })?;
        self.output.sync_all()?;
        if hash_stream(&mut fs::File::open(&self.staging)?, None)? != read {
            return Err(io::Error::other(
                "installed binary differs from the running image",
            ));
        }
        // The write handle closes here: a binary open for writing cannot start.
        Ok(VerifiedImage(self.staging))
    }
}

/// Only the privileged owner of an installation may open or recover it.
fn require_owner(owner: u32) -> io::Result<()> {
    if nix::unistd::geteuid().as_raw() != owner {
        return Err(refused(
            "This infraternal installation needs its privileged owner. Retry sudo infraternal up to validate and recover it.",
        ));
    }
    Ok(())
}

/// Owns only new install paths until the service is confirmed active.
#[cfg_attr(
    any(feature = "plugin-mesh", feature = "plugin-server"),
    expect(
        clippy::struct_excessive_bools,
        reason = "four independent facts of one install transaction: registered, committed, rollback held for the next run, and the firewall unit published"
    )
)]
pub(super) struct Install {
    /// The namespace root, injectable for root tests without touching the host install.
    root: PathBuf,
    /// Ownership expected for both existing ancestors and newly created entries.
    owner: u32,
    /// Reverse creation order removes children before their new parent directories.
    created: Vec<Created>,
    /// Existing known host firewall units are restored unless the service install commits.
    replaced: Vec<Replaced>,
    /// The exclusive durable journal stays locked until commit or completed rollback.
    journal: journal::Journal,
    /// A trusted service manager used for activation and rollback.
    systemctl: PathBuf,
    /// Registration may have succeeded even when the activation command returns an error.
    registered: bool,
    /// Successful activation transfers ownership to the installed service.
    committed: bool,
    /// The rollback is left to the next `up`: it changes nothing more and keeps the journal.
    /// Set after a failed activation whose service could not be shown stopped
    /// ([`Install::quiesce`]), so no file moves under a running service, and after a rollback
    /// whose service manager reload failed, so the `Drop` that follows doesn't try again and
    /// restart units or clear the journal after `up` said it started nothing (#801 L1).
    held: bool,
    /// A scoped signal listener requests rollback even during synchronous activation.
    interrupted: Option<Arc<AtomicBool>>,
    /// Plain lines for each path the last successful rollback deliberately kept, printed instead
    /// of the "Removed the unfinished system installation." summary.
    left: Vec<String>,
    /// The agent's host policy is held until its protected file is published with the unit.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    host_firewall_policy: Option<Policy>,
    /// Policy and unit publication is idempotent within one activation transaction.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    host_firewall_installed: bool,
    /// The firewall step found the system server's own unit and kept it ([`server_firewall_unit`],
    /// #1063): what the service manager runs for it is then proven against that unit.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    server_firewall_kept: bool,
}

impl Install {
    /// Repeat read-only preflight, then create the private enrollment layout under rollback.
    #[cfg(test)]
    pub(super) fn begin(root: &Path, owner: u32, systemctl: &Path) -> io::Result<Self> {
        require_owner(owner)?;
        preflight_with_manager(root, owner, systemctl)?;
        Self::begin_accepted(
            Accepted {
                root: root.to_owned(),
                owner,
            },
            systemctl,
        )
    }

    /// Open the journal for a namespace [`preflight`] just accepted, then create
    /// the private enrollment layout under rollback.
    ///
    /// The host is checked again under the journal lock, and once more after an
    /// unfinished install was recovered: those are the passes that authorize
    /// writes. Without anything to recover, a further pass would inspect exactly
    /// what the locked one just did.
    pub(super) fn begin_accepted(accepted: Accepted, systemctl: &Path) -> io::Result<Self> {
        let Accepted { root, owner } = accepted;
        require_owner(owner)?;
        let (journal, recovery) = journal::Journal::open(&root, owner)?;
        // Recheck under the retained lock: a different install may have finished
        // between the read-only preflight and lock acquisition.
        check_preflight(&root, owner, systemctl, &recovery)?;
        let unfinished =
            recovery.registered || !recovery.created.is_empty() || !recovery.replaced.is_empty();
        let mut install = Self {
            root,
            owner,
            created: recovery.created,
            replaced: recovery.replaced,
            journal,
            systemctl: systemctl.to_owned(),
            registered: recovery.registered,
            committed: false,
            held: false,
            interrupted: None,
            left: Vec::new(),
            #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
            host_firewall_policy: None,
            #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
            host_firewall_installed: false,
            #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
            server_firewall_kept: false,
        };
        install.rollback()?;
        if unfinished {
            check_preflight(
                &install.root,
                owner,
                systemctl,
                &journal::Snapshot::default(),
            )?;
        }
        install.journal.begin()?;
        install.directory(
            "var/lib/infraternal",
            crate::up_link_helper::DATA_FOLDER_MODE,
            false,
        )?;
        install.directory("var/lib/infraternal/agent", 0o700, true)?;
        install.directory("var/lib/infraternal/bin", 0o755, true)?;
        Ok(install)
    }

    /// Attach the root helper's signal scope before enrollment can yield or activation can commit.
    #[must_use]
    pub(super) fn interrupt_on(mut self, interrupted: Arc<AtomicBool>) -> Self {
        self.interrupted = Some(interrupted);
        self
    }

    /// Validate and retain the agent's input rules until their root-owned file is published.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    pub(super) fn with_host_firewall_policy(mut self, policy: Policy) -> io::Result<Self> {
        host_firewall::validate_agent(&policy)
            .map_err(|_| refused("The agent host firewall policy is invalid."))?;
        self.host_firewall_policy = Some(policy);
        Ok(self)
    }

    /// Which firewall unit the manager's answer must match before the restart: the server's own
    /// unit when `up` kept it ([`server_firewall_unit`]), else `up`'s.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    fn firewall_proof_unit(&self) -> effective_unit::Unit {
        if self.server_firewall_kept {
            effective_unit::Unit::ServerFirewall
        } else {
            effective_unit::Unit::Firewall
        }
    }

    /// Save the agent policy and install the early boot unit, taking over only the known hand unit.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    pub(super) fn install_host_firewall(&mut self) -> io::Result<()> {
        if self.host_firewall_installed {
            return Ok(());
        }
        let policy = self.host_firewall_policy.as_ref().ok_or_else(|| {
            refused("The agent host firewall policy was not supplied to the installer.")
        })?;
        host_firewall::validate_agent(policy)
            .map_err(|_| refused("The agent host firewall policy is invalid."))?;
        let policy_path = self
            .root
            .join("var/lib/infraternal/host-firewall-agent.json");
        let policy_json = host_firewall::serialize_policy_file(policy).map_err(|error| {
            io::Error::other(format!(
                "could not encode agent host firewall policy: {error}"
            ))
        })?;
        self.new_file(&policy_path, &policy_json, 0o600)?;

        let unit_directory = self.directory("etc/systemd/system", 0o755, false)?;
        let unit_path = unit_directory.join(HOST_FIREWALL_SERVICE);
        let unit = host_firewall_systemd_unit();
        self.take_over_firewall_unit(&unit_path, unit.as_bytes())?;

        let wants = self.directory("etc/systemd/system/network-pre.target.wants", 0o755, false)?;
        let enabled = wants.join(HOST_FIREWALL_SERVICE);
        match existing(&enabled)? {
            None => self.link(
                Path::new("/etc/systemd/system/infraternal-firewall.service"),
                &enabled,
            )?,
            Some(metadata)
                if metadata.file_type().is_symlink()
                    && matches!(
                        fs::read_link(&enabled)?.as_path(),
                        path if path == Path::new("/etc/systemd/system/infraternal-firewall.service")
                            || path == Path::new("../infraternal-firewall.service")
                    ) => {}
            Some(_) => {
                return Err(refused(
                    "An unrelated network-pre firewall enablement path exists. Inspect it before retrying infraternal up.",
                ));
            }
        }
        self.host_firewall_installed = true;
        Ok(())
    }

    /// Publish a new private policy file without replacing a path from outside this install.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    fn new_file(&mut self, destination: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
        let (staging, mut output) = self.staging(destination)?;
        output.write_all(bytes)?;
        output.set_permissions(fs::Permissions::from_mode(mode))?;
        output.sync_all()?;
        self.publish(&staging, destination)
    }

    /// Replace only a known manual host loader, retaining its exact inode for rollback.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    fn take_over_firewall_unit(&mut self, destination: &Path, unit: &[u8]) -> io::Result<()> {
        let Some(existing_metadata) = existing(destination)? else {
            return self.new_file(destination, unit, 0o644);
        };
        // The system server's own unit already loads the agent's policy: kept as it is and
        // never journaled, so neither a rollback nor an uninstall touches it (#1063).
        if server_firewall_unit(&self.root, self.owner)? {
            self.server_firewall_kept = true;
            return Ok(());
        }
        if !existing_metadata.is_file()
            || existing_metadata.uid() != self.owner
            || existing_metadata.mode() & 0o022 != 0
        {
            return Err(refused(
                "The host firewall unit is not a protected regular file. Inspect it before retrying infraternal up.",
            ));
        }
        let old_bytes = read_firewall_unit(destination, &existing_metadata, self.owner)?;
        if old_bytes == unit {
            return Ok(());
        }
        if !host_firewall::known_hand_firewall_unit(&old_bytes) {
            return Err(refused(
                "The host firewall unit does not match the supported nftables file loader. Inspect it before allowing infraternal up to take it over.",
            ));
        }
        // A rollback puts this unit back and restarts it as root, so what the manager runs
        // for it must be this file alone before anything is replaced.
        self.prove_hand_firewall()?;

        let (staging, mut output) = self.staging(destination)?;
        output.write_all(unit)?;
        output.set_permissions(fs::Permissions::from_mode(0o644))?;
        output.sync_all()?;

        let backup = self.temporary(destination)?;
        self.journal.step()?;
        fs::hard_link(destination, &backup)?;
        let backup_metadata = fs::symlink_metadata(&backup)?;
        if (backup_metadata.dev(), backup_metadata.ino())
            != (existing_metadata.dev(), existing_metadata.ino())
        {
            return Err(refused(
                "The host firewall unit changed during takeover. Inspect it before retrying infraternal up.",
            ));
        }
        self.record(backup.clone(), &backup_metadata, false)?;
        self.journal
            .replacement(destination, &backup, &existing_metadata)?;
        let replacement = Replaced {
            path: destination.to_owned(),
            backup,
            identity: (existing_metadata.dev(), existing_metadata.ino()),
        };
        self.replaced.push(replacement);

        let replacement_metadata = fs::symlink_metadata(&staging)?;
        let current_metadata = fs::symlink_metadata(destination)?;
        if (current_metadata.dev(), current_metadata.ino())
            != (existing_metadata.dev(), existing_metadata.ino())
        {
            return Err(refused(
                "The host firewall unit changed during takeover. Inspect it before retrying infraternal up.",
            ));
        }
        self.journal.step()?;
        self.record(destination.to_owned(), &replacement_metadata, false)?;
        fs::rename(&staging, destination)?;
        fs::File::open(
            destination
                .parent()
                .ok_or_else(|| io::Error::other("missing host firewall unit parent"))?,
        )?
        .sync_all()
    }

    /// The `busctl` that proves what the service manager would run: the one beside the
    /// trusted `systemctl` on the real root, a test's stand-in ([`TEST_BUSCTL`]), else none
    /// (a scratch root has no manager to ask).
    ///
    /// # Errors
    /// On the real root, no `busctl` only root can change ([`effective_unit::busctl_beside`]).
    fn busctl(&self) -> io::Result<Option<PathBuf>> {
        #[cfg(test)]
        if let Some(busctl) = TEST_BUSCTL.with_borrow(Clone::clone) {
            return Ok(Some(busctl));
        }
        if self.root == Path::new("/") {
            effective_unit::busctl_beside(&self.systemctl).map(Some)
        } else {
            Ok(None)
        }
    }

    /// Prove that the service manager would run the hand-written firewall loader unit at
    /// `/etc/systemd/system/infraternal-firewall.service` as it is, and nothing more
    /// ([`effective_unit::Unit::HandFirewall`]): no drop-in of its own, wherever the manager
    /// finds one, and no setting that changes what runs or as whom. Checked before `up` takes
    /// that unit over and again before a rollback restarts it.
    ///
    /// # Errors
    /// The disagreement, in words that name the file or setting and give no command.
    fn prove_hand_firewall(&self) -> io::Result<()> {
        match self.busctl()? {
            Some(busctl) => effective_unit::verify_io(&busctl, effective_unit::Unit::HandFirewall),
            None => Ok(()),
        }
    }

    /// Observe cancellation between synchronous writes and manager operations, before commit.
    fn check_interruption(&self) -> io::Result<()> {
        if self
            .interrupted
            .as_ref()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Err(super::termination::interrupted());
        }
        Ok(())
    }

    /// Persist ownership before publication, retaining in-memory cleanup even if persistence fails.
    fn record(
        &mut self,
        path: PathBuf,
        metadata: &fs::Metadata,
        enrollment: bool,
    ) -> io::Result<()> {
        let result = self.journal.record(&path, metadata, enrollment);
        // Failed journal writes still need ordinary in-memory rollback authority.
        // Keep the inode before returning that error to the enclosing transaction.
        self.created.push(Created {
            path,
            identity: (metadata.dev(), metadata.ino()),
            enrollment,
        });
        result
    }

    /// Make missing directories exclusively; existing ancestors are inspected and never chmodded.
    fn directory(&mut self, relative: &str, mode: u32, exclusive: bool) -> io::Result<PathBuf> {
        let destination = self.root.join(relative);
        let mut current = self.root.clone();
        for component in Path::new(relative).components() {
            current.push(component);
            let final_entry = current == destination;
            if let Some(metadata) = existing(&current)? {
                if final_entry && exclusive {
                    return Err(io::ErrorKind::AlreadyExists.into());
                }
                check_directory(&metadata, self.owner)?;
                continue;
            }
            self.journal.step()?;
            let staging = self.temporary(&current)?;
            fs::DirBuilder::new().mode(0o700).create(&staging)?;
            let metadata = fs::symlink_metadata(&staging)?;
            self.record(staging.clone(), &metadata, false)?;
            fs::set_permissions(
                &staging,
                fs::Permissions::from_mode(if final_entry { mode } else { 0o755 }),
            )?;
            self.record(
                current.clone(),
                &metadata,
                relative.ends_with("/agent") && final_entry,
            )?;
            self.publish_directory(
                &staging,
                &current,
                infraternal_shim::publish_install_directory(&staging, &current),
            )?;
            fs::File::open(
                current
                    .parent()
                    .ok_or_else(|| io::Error::other("missing install parent"))?,
            )?
            .sync_all()?;
        }
        Ok(destination)
    }

    /// Fall back to exclusive mkdir when no-replace rename is unsupported.
    /// Directories cannot be hard-linked. Revoke the unpublished staging inode's
    /// destination claim before mkdir, then journal the new inode immediately.
    /// A stop between mkdir and its record leaves an unproven path: retry refuses
    /// it for manual inspection rather than guessing ownership or deleting it.
    fn publish_directory(
        &mut self,
        staging: &Path,
        destination: &Path,
        publication: io::Result<()>,
    ) -> io::Result<()> {
        match publication {
            Ok(()) => return Ok(()),
            Err(error)
                if matches!(
                    error.raw_os_error(),
                    Some(nix::libc::ENOSYS | nix::libc::EINVAL | nix::libc::EOPNOTSUPP)
                ) => {}
            Err(error) => return Err(error),
        }
        let metadata = fs::symlink_metadata(staging)?;
        self.journal.unpublish(destination, &metadata)?;
        self.created.retain(|entry| {
            entry.path != destination || entry.identity != (metadata.dev(), metadata.ino())
        });
        self.journal.step()?;
        fs::DirBuilder::new().mode(0o700).create(destination)?;
        let published = fs::symlink_metadata(destination)?;
        self.record(
            destination.to_owned(),
            &published,
            destination == self.root.join("var/lib/infraternal/agent"),
        )?;
        fs::set_permissions(
            destination,
            fs::Permissions::from_mode(metadata.mode() & 0o7777),
        )?;
        fs::File::open(destination)?.sync_all()?;
        fs::remove_dir(staging)
    }

    /// Stage in the first pre-existing ancestor on the destination filesystem.
    ///
    /// Publication waits for a synced inode record. A stop between exclusive staging
    /// creation and that record can leave only an empty unpublished entry, outside
    /// directories recovery must remove. Unknown inodes never gain deletion authority.
    fn temporary(&self, destination: &Path) -> io::Result<PathBuf> {
        let mut parent = destination
            .parent()
            .ok_or_else(|| io::Error::other("missing install parent"))?;
        while parent != self.root
            && self.created.iter().any(|entry| {
                entry.path == parent
                    && existing(parent)
                        .ok()
                        .flatten()
                        .is_some_and(|metadata| entry.identity == (metadata.dev(), metadata.ino()))
            })
        {
            parent = parent
                .parent()
                .ok_or_else(|| io::Error::other("missing install ancestor"))?;
        }
        Ok(parent.join(format!(".infraternal-up-{}.pending", uuid::Uuid::new_v4())))
    }

    /// Open a unique private staging file and retain its inode even if writing later fails.
    fn staging(&mut self, destination: &Path) -> io::Result<(PathBuf, fs::File)> {
        self.journal.step()?;
        let path = self.temporary(destination)?;
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .custom_flags(nix::libc::O_NOFOLLOW)
            .open(&path)?;
        self.record(path.clone(), &file.metadata()?, false)?;
        Ok((path, file))
    }

    /// Atomically publish completed bytes without overwriting an existing destination.
    fn publish(&mut self, staging: &Path, destination: &Path) -> io::Result<()> {
        let metadata = fs::symlink_metadata(staging)?;
        self.journal.step()?;
        self.record(destination.to_owned(), &metadata, false)?;
        fs::hard_link(staging, destination)?;
        fs::remove_file(staging)?;
        fs::File::open(
            destination
                .parent()
                .ok_or_else(|| io::Error::other("missing install parent"))?,
        )?
        .sync_all()
    }

    /// Journal a staging file for the service binary, to be filled by
    /// [`PendingImage::copy`] and published by [`Install::activate_copied`].
    ///
    /// Only this step needs the installer. The copy can then run on another
    /// thread while enrollment waits for the server; if the installation is
    /// abandoned meanwhile, rollback removes the staging file like any other
    /// and the copy can only write into an unlinked inode.
    pub(super) fn stage_image(&mut self, source: &Path) -> io::Result<PendingImage> {
        let input = fs::File::open(source)?;
        if !input.metadata()?.is_file() {
            return Err(refused(
                "The running image is not a regular file. Retry from an installed infraternal binary.",
            ));
        }
        let (staging, output) = self.staging(&self.binary_path())?;
        Ok(PendingImage {
            input,
            output,
            staging,
        })
    }

    /// Where the service's copy of the binary is installed.
    fn binary_path(&self) -> PathBuf {
        self.root.join(SERVICE_BINARY.trim_start_matches('/'))
    }

    /// Create one symlink exclusively and record its own inode, without following the target.
    fn link(&mut self, target: &Path, destination: &Path) -> io::Result<()> {
        if existing(destination)?.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        self.journal.step()?;
        let staging = self.temporary(destination)?;
        std::os::unix::fs::symlink(target, &staging)?;
        let metadata = fs::symlink_metadata(&staging)?;
        self.record(staging.clone(), &metadata, false)?;
        if let Err(error) = self.publish(&staging, destination) {
            if error.kind() == io::ErrorKind::AlreadyExists
                && existing(&staging)?.is_some_and(|current| {
                    (current.dev(), current.ino()) == (metadata.dev(), metadata.ino())
                })
            {
                fs::remove_file(&staging)?;
            }
            return Err(error);
        }
        Ok(())
    }

    /// Add the optional CLI alias, retaining every pre-existing path regardless of ownership.
    ///
    /// Alias ownership alone cannot grant rollback permission: an earlier install may
    /// own it. Exclusive creation records our new inode; occupied aliases stay untracked.
    fn alias(&mut self, binary: &Path) -> io::Result<()> {
        let alias = binary.with_file_name("infra");
        match self.link(Path::new("infraternal"), &alias) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&alias)?;
                if !metadata.file_type().is_symlink()
                    || metadata.uid() != self.owner
                    || fs::read_link(&alias)? != Path::new("infraternal")
                {
                    eprintln!(
                        "infraternal: skipped infra; an existing path belongs to another command."
                    );
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Copy the binary from `source` and activate it in one step.
    #[cfg(test)]
    pub(super) fn activate(mut self, source: &Path) -> io::Result<()> {
        self.check_interruption()?;
        let image = self.stage_image(source)?.copy()?;
        self.activate_copied(image)
    }

    /// Publish the copied binary, alias and unit, committing only after the service's active check.
    ///
    /// The installer stays with the caller: after an error it still owns the enrollment, so
    /// the caller can remove the server's record before dropping it rolls the files back (#713).
    pub(super) fn activate_copied(&mut self, image: VerifiedImage) -> io::Result<()> {
        let proc = (self.root == Path::new("/")).then_some(Path::new("/proc"));
        self.activate_copied_in(image, proc)
    }

    /// After a failed activation, before anything moves keys out of the agent's folder: stop
    /// the infraternal agent service a registered install may have started and prove it
    /// stopped (#901). A failure after `enable --now`, such as an interruption,
    /// a failed active check or a journal error, can leave the service running, and the
    /// join's undo must not reset the mesh or move the identity under it. Nothing to do when
    /// no unit or enablement link was recorded ([`service_recorded`]) or the install committed.
    ///
    /// # Errors
    /// [`ServiceStillRunning`] when the stop failed or the service cannot be shown stopped.
    /// The installer is then held: its rollback changes nothing and keeps the journal.
    pub(super) fn quiesce(&mut self) -> io::Result<()> {
        if self.committed || !service_recorded(&self.root, &self.created) {
            return Ok(());
        }
        stop_agent_service(&self.root, self.owner, &self.systemctl, &self.created).map_err(
            |error| {
                self.held = true;
                io::Error::other(ServiceStillRunning(error))
            },
        )
    }

    /// Keep everything this install wrote, its journal included, for the next `up`: its
    /// rollback then changes nothing. `up_link_helper::activate_settled` calls this when the
    /// join's undo after a failed start refused to change anything, so the identity and its
    /// keys are still in the agent's folder, which the rollback would remove whole, following
    /// a mount inside it (#801 L1). The next `up` recovers the join under the journal's lock
    /// first, and its own checks refuse the same folders until they are put right.
    pub(super) fn hold(&mut self) {
        self.held = true;
    }

    /// Activate in the installer's process and network namespaces when a proc tree is present.
    fn activate_copied_in(&mut self, image: VerifiedImage, proc: Option<&Path>) -> io::Result<()> {
        self.check_interruption()?;
        // Registration is durable before any unit or enablement link is published (#901):
        // an enabled unit starts at the next boot, so power lost after it is
        // published must leave a journal whose recovery stops the service first.
        self.journal.register()?;
        self.registered = true;
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        if self.host_firewall_policy.is_some() {
            self.install_host_firewall()?;
        }
        // Taken by value: publication consumes the staging file.
        let VerifiedImage(staging) = image;
        let destination = self.binary_path();
        self.publish(&staging, &destination)?;
        self.check_interruption()?;
        let path = self
            .directory("usr/local/bin", 0o755, false)?
            .join("infraternal");
        if existing(&path)?.is_none() {
            self.link(Path::new(SERVICE_BINARY), &path)?;
        } else {
            // `up`'s own link, or a server's published CLI, which stays as it is.
            let metadata = fs::symlink_metadata(&path)?;
            if !known_path_link(&self.root, &path, &metadata, self.owner)? {
                return Err(refused(
                    "The CLI pathname changed during installation. Inspect it before retrying infraternal up.",
                ));
            }
        }
        self.alias(&path)?;
        let unit = self
            .directory("etc/systemd/system", 0o755, false)?
            .join(SERVICE_NAME);
        let (staging, mut output) = self.staging(&unit)?;
        output.write_all(systemd_unit().as_bytes())?;
        output.set_permissions(fs::Permissions::from_mode(0o644))?;
        output.sync_all()?;
        self.publish(&staging, &unit)?;
        // Precreate and own enablement paths so systemctl cannot leave new directories behind.
        let enabled = self
            .directory("etc/systemd/system/multi-user.target.wants", 0o755, false)?
            .join(SERVICE_NAME);
        self.link(
            Path::new("/etc/systemd/system/infraternal-agent.service"),
            &enabled,
        )?;
        self.check_interruption()?;
        run_systemctl(&self.systemctl, &["daemon-reload"], None)?;
        self.check_interruption()?;
        // Reload can expose a changed configuration or a unit written during enrollment.
        // Skip only the unit files that still match this transaction's journal.
        let recovery = self.journal.current_snapshot()?;
        inspect::installed_services(&self.root, self.owner, &self.systemctl, &recovery)?;
        self.check_interruption()?;
        // What the manager would run must be exactly the units just published: no drop-in
        // may change their commands, user, environment or mounts (#901). The
        // firewall unit runs as root too, before the network is up, so it gets the same
        // proof before it is enabled or restarted: the inspection above
        // skips it when this transaction published it, which proves only its file.
        if self.root == Path::new("/") {
            let busctl = effective_unit::busctl_beside(&self.systemctl)?;
            effective_unit::verify_io(&busctl, effective_unit::Unit::Agent { with_pre: true })?;
            #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
            if self.host_firewall_installed {
                effective_unit::verify_io(&busctl, self.firewall_proof_unit())?;
            }
        }
        self.check_interruption()?;
        if let Some(proc) = proc {
            // The retained journal lock coordinates up, but a server or SSH
            // install could have started while enrollment was in flight.
            // Nothing from this transaction has started yet, so the mesh
            // interface check must run even with a live install journal.
            inspect::running_install_in(proc, &journal::Snapshot::default())?;
        }
        self.check_interruption()?;
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        if self.host_firewall_installed {
            // The server's own unit is already enabled through the network-pre link that
            // `install_host_firewall` checked, and `enable` reloads the manager: it would come
            // between the proof above and the restart below, so the kept unit skips it (#1063).
            if !self.server_firewall_kept {
                self.start_step(
                    &["enable", HOST_FIREWALL_SERVICE],
                    None,
                    HOST_FIREWALL_SERVICE,
                )?;
                self.check_interruption()?;
            }
            self.start_step(
                &["restart", HOST_FIREWALL_SERVICE],
                None,
                HOST_FIREWALL_SERVICE,
            )?;
            self.check_interruption()?;
        }
        self.start_step(&["enable", "--now", SERVICE_NAME], None, SERVICE_NAME)?;
        self.check_interruption()?;
        self.start_step(&["is-active", SERVICE_NAME], Some("active"), SERVICE_NAME)?;
        self.check_interruption()?;
        self.journal.commit()?;
        self.committed = true;
        self.remove_replaced_backups();
        Ok(())
    }
}

/// The most journal lines shown for a unit that did not start, and the longest of them.
const FAILURE_LOG_LINES: usize = 8;
/// Bound one shown journal line, so a runaway message cannot fill the terminal.
const FAILURE_LOG_LINE: usize = 400;

impl Install {
    /// Run one service-manager step that starts `unit`; on failure, say what the unit
    /// reported instead of a bare refusal (#713).
    fn start_step(&self, arguments: &[&str], expected: Option<&str>, unit: &str) -> io::Result<()> {
        run_systemctl(&self.systemctl, arguments, expected)
            .map_err(|_| io::Error::other(unit_failure(&self.systemctl, self.owner, unit)))
    }
}

/// The unit's own result and last log lines, read before rollback removes it.
///
/// The journal reader is the one installed beside the trusted service manager. Only our two
/// units are asked about; their logs hold no enrollment input. Control characters are
/// dropped because the text goes to the owner's terminal.
fn unit_failure(systemctl: &Path, owner: u32, unit: &str) -> String {
    use std::fmt::Write as _;
    let read = |program: &Path, arguments: &[&str]| {
        std::process::Command::new(program)
            .args(arguments)
            .env_clear()
            .env("PATH", super::HELPER_PATH)
            .env("LC_ALL", "C")
            .output()
            .ok()
            .map_or_default(|output| {
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .map(|line| {
                        line.chars()
                            .filter(|character| !character.is_control())
                            .take(FAILURE_LOG_LINE)
                            .collect::<String>()
                    })
                    .filter(|line| !line.is_empty())
                    .take(FAILURE_LOG_LINES)
                    .collect::<Vec<_>>()
            })
    };
    let result = read(
        systemctl,
        &[
            "show",
            "--property=Result",
            "--property=ExecMainStatus",
            unit,
        ],
    );
    let mut report = format!("{unit} did not start");
    // Writing to a `String` cannot fail, so these results are ignored.
    if !result.is_empty() {
        let _ = write!(report, " ({})", result.join(", "));
    }
    report.push('.');
    let lines =
        crate::trusted_program::trusted_program(&[systemctl.with_file_name("journalctl")], owner)
            .map_or_default(|journal| {
                let count = FAILURE_LOG_LINES.to_string();
                read(
                    &journal,
                    &[
                        "--unit",
                        unit,
                        "--boot",
                        "--lines",
                        &count,
                        "--no-pager",
                        "--output",
                        "cat",
                    ],
                )
            });
    if lines.is_empty() {
        let _ = write!(report, " Read its log with: journalctl -u {unit}");
    } else {
        report.push_str(" Its last log lines:");
        for line in lines {
            report.push_str("\n  ");
            report.push_str(&line);
        }
    }
    report
}

/// Read the hand unit without following a replacement symlink or allocating an unbounded file.
#[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
fn read_firewall_unit(path: &Path, expected: &fs::Metadata, owner: u32) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_CLOEXEC | nix::libc::O_NOFOLLOW)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o022 != 0
        || (metadata.dev(), metadata.ino()) != (expected.dev(), expected.ino())
    {
        return Err(refused(
            "The host firewall unit changed during takeover. Inspect it before retrying infraternal up.",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_HAND_FIREWALL_UNIT_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_HAND_FIREWALL_UNIT_BYTES {
        return Err(refused(
            "The host firewall unit is too large for automatic takeover. Inspect it before retrying infraternal up.",
        ));
    }
    Ok(bytes)
}

impl Install {
    /// Remove prior unit hard links only after systemd has accepted the replacement service.
    fn remove_replaced_backups(&mut self) {
        for replaced in self.replaced.drain(..) {
            if existing(&replaced.backup)
                .ok()
                .flatten()
                .is_some_and(|metadata| (metadata.dev(), metadata.ino()) == replaced.identity)
                && let Err(error) = fs::remove_file(&replaced.backup)
            {
                eprintln!(
                    "infraternal: could not remove the retained host firewall unit backup: {error}"
                );
            }
        }
    }
}

impl Install {
    /// Recover only unchanged journaled inodes; keep the journal if any cleanup operation fails.
    /// Nothing is deleted until the infraternal agent service is shown stopped when its unit is
    /// recorded but not ours (#1075).
    fn rollback(&mut self) -> io::Result<()> {
        if self.committed {
            return Ok(());
        }
        if self.held {
            return Err(io::Error::other(
                "this rollback is left to the next infraternal up",
            ));
        }
        let mut failure = None;
        self.left.clear();
        let mut kept = Vec::new();
        let agent_unit = set_aside::ManagedUnit::Agent.path(&self.root);
        let firewall_unit = set_aside::ManagedUnit::Firewall.path(&self.root);
        let own_unit = self.created.iter().any(|entry| entry.path == agent_unit)
            && set_aside::owns_unit(&agent_unit, self.owner, set_aside::ManagedUnit::Agent);
        // Rollback is not feature-gated: it undoes what the journal records, and
        // a journal written by a build with the host firewall code may be
        // recovered by a host payload built without it (#530).
        let own_firewall_unit = self.created.iter().any(|entry| entry.path == firewall_unit)
            && set_aside::owns_unit(&firewall_unit, self.owner, set_aside::ManagedUnit::Firewall);
        // Stop affects runtime state only. Disable would also delete administrator-owned
        // unit aliases; the inode journal already owns our sole enablement link. Our own unit
        // is stopped even without a `Registered` record: an older build published it first,
        // and a reboot may have started it (#901).
        if own_unit {
            run_systemctl(&self.systemctl, &["stop", SERVICE_NAME], None)?;
        } else if service_recorded(&self.root, &self.created) {
            // Nothing is deleted until the infraternal agent service is shown stopped: a
            // renamed or deleted unit never reaches the post-loop guard below (#1075).
            match service_stopped(&self.systemctl) {
                Ok(true) => {}
                Ok(false) => {
                    self.held = true;
                    return Err(io::Error::other(format!(
                        "{} is missing or changed outside infraternal up and {SERVICE_NAME} is still running, so up kept its files and install journal.\n→ Stop it with sudo systemctl stop {SERVICE_NAME}, move {} aside if it is still there, then run infraternal up again.",
                        agent_unit.display(),
                        agent_unit.display(),
                    )));
                }
                Err(error) => return self.hold_unconfirmed_stop(&agent_unit, &error),
            }
        }
        if self.registered && own_firewall_unit {
            run_systemctl(&self.systemctl, &["stop", HOST_FIREWALL_SERVICE], None)?;
        }
        #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
        if self.registered && self.root == Path::new("/") {
            let paths = host_firewall::HostFirewallPaths::system();
            if self
                .created
                .iter()
                .any(|entry| entry.path == paths.agent_policy_path())
            {
                // The service can republish its own marked policy with an updated
                // listener before it stops, so its inode need not be the one recorded.
                // The journal still proves there was no prior agent role file here.
                host_firewall::rollback_agent_policy(&paths, self.replaced.is_empty(), None)
                    .map_err(|error| io::Error::other(error.to_string()))?;
            }
        }
        self.restore_replaced_units()?;
        let mut foreign_agent_unit = false;
        for created in self.created.iter().rev() {
            let metadata = match fs::symlink_metadata(&created.path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => {
                    failure.get_or_insert(error);
                    continue;
                }
            };
            if (metadata.dev(), metadata.ino()) != created.identity {
                kept.push(format!(
                    "Left {} because it belongs to another installation.",
                    created.path.display()
                ));
                continue;
            }
            if created.path == agent_unit
                && !set_aside::safe_to_delete(
                    &created.path,
                    &self.created,
                    self.owner,
                    set_aside::ManagedUnit::Agent,
                )
            {
                foreign_agent_unit = true;
                kept.push(format!(
                    "Left {} because it belongs to another installation.",
                    created.path.display()
                ));
                continue;
            }
            // The firewall unit is a oneshot with RemainAfterExit, so nothing long-running
            // is orphaned if a foreign file is left in place; only the agent unit below
            // requires a service_stopped hold.
            if created.path == firewall_unit
                && !set_aside::safe_to_delete(
                    &created.path,
                    &self.created,
                    self.owner,
                    set_aside::ManagedUnit::Firewall,
                )
            {
                kept.push(format!(
                    "Left {} because it belongs to another installation.",
                    created.path.display()
                ));
                continue;
            }
            let result = if created.enrollment {
                fs::remove_dir_all(&created.path)
            } else if metadata.is_dir() {
                // A created folder may still hold a foreign file rollback left in place. Keep
                // the non-empty folder; never delete the foreign file to make it empty.
                match fs::remove_dir(&created.path) {
                    Err(error) if error.kind() == io::ErrorKind::DirectoryNotEmpty => {
                        kept.push(format!(
                            "Left {} because it contains other files.",
                            created.path.display()
                        ));
                        Ok(())
                    }
                    result => result,
                }
            } else {
                fs::remove_file(&created.path)
            };
            if let Err(error) = result {
                failure.get_or_insert(error);
            }
        }
        if self.registered {
            // The manager must read the files just put back before anything is restarted or
            // the records go: a manager still holding `up`'s units would run them. So a
            // failed reload keeps the journal and starts nothing, and the next `up` finishes
            // this rollback from the journal (#801 L1).
            if let Err(error) = run_systemctl(&self.systemctl, &["daemon-reload"], None) {
                self.held = true;
                return Err(io::Error::other(format!(
                    "infraternal up: up put the files it had written back as they were, but the service manager didn't reload them ({error}), so up kept its records and started nothing.\n→ Run sudo systemctl daemon-reload, then run the same infraternal up command again."
                )));
            }
        }
        if self.registered && !self.replaced.is_empty() {
            // The restored unit runs as root: restart it only when the manager, just
            // reloaded, would run that file alone. Otherwise the journal stays and nothing
            // starts; the next `up` checks again before it restarts anything (D545: what to settle is named, with no command for a file `up` didn't write).
            if let Err(error) = self.prove_hand_firewall() {
                eprintln!(
                    "infraternal up: {error} The firewall unit that was here before is back in place, and up didn't start it again. Once that is settled, run the same infraternal up command again: it starts that unit first, then goes on."
                );
                return Err(error);
            }
            run_systemctl(&self.systemctl, &["restart", HOST_FIREWALL_SERVICE], None).map_err(
                |error| {
                    io::Error::other(format!(
                        "Could not restore the prior host firewall service: {error}"
                    ))
                },
            )?;
        }
        if let Some(error) = failure {
            return Err(error);
        }
        if foreign_agent_unit {
            match service_stopped(&self.systemctl) {
                Ok(true) => {}
                Ok(false) => {
                    self.held = true;
                    return Err(io::Error::other(format!(
                        "{} was changed outside infraternal up and {SERVICE_NAME} is still running, so up kept the file and install journal.\n→ Stop it with sudo systemctl stop {SERVICE_NAME}, move {} aside, then run infraternal up again.",
                        agent_unit.display(),
                        agent_unit.display(),
                    )));
                }
                Err(error) => {
                    self.held = true;
                    return Err(io::Error::other(format!(
                        "{} was changed outside infraternal up and up could not confirm {SERVICE_NAME} stopped ({error}), so up kept the file and install journal.\n→ Stop it with sudo systemctl stop {SERVICE_NAME}, move {} aside, then run infraternal up again.",
                        agent_unit.display(),
                        agent_unit.display(),
                    )));
                }
            }
        }
        self.journal.clear()?;
        self.created.clear();
        self.replaced.clear();
        self.registered = false;
        self.left = kept;
        for line in &self.left {
            eprintln!("{line}");
        }
        Ok(())
    }

    /// Hold rollback and return a plain refusal when `service_stopped` could not confirm the
    /// infraternal agent service stopped (#1075).
    fn hold_unconfirmed_stop(&mut self, agent_unit: &Path, error: &io::Error) -> io::Result<()> {
        self.held = true;
        Err(io::Error::other(format!(
            "{} is missing or changed outside infraternal up and up could not confirm {SERVICE_NAME} stopped ({error}), so up kept its files and install journal.\n→ Stop it with sudo systemctl stop {SERVICE_NAME}, move {} aside if it is still there, then run infraternal up again.",
            agent_unit.display(),
            agent_unit.display(),
        )))
    }

    /// Restore hard-linked hand units only when the destination is still ours or already original.
    fn restore_replaced_units(&mut self) -> io::Result<()> {
        for replaced in self.replaced.iter().rev() {
            let current = existing(&replaced.path)?;
            if current
                .as_ref()
                .is_some_and(|metadata| (metadata.dev(), metadata.ino()) == replaced.identity)
            {
                if existing(&replaced.backup)?.is_some() {
                    let backup = fs::symlink_metadata(&replaced.backup)?;
                    if (backup.dev(), backup.ino()) != replaced.identity {
                        return Err(refused(
                            "The saved host firewall unit changed during rollback, so up left it and the install journal in place.\n→ Inspect the saved firewall unit and the install journal as root before running infraternal up again.",
                        ));
                    }
                    fs::remove_file(&replaced.backup)?;
                }
                continue;
            }
            if let Some(metadata) = current {
                let is_firewall_unit =
                    replaced.path == set_aside::ManagedUnit::Firewall.path(&self.root);
                let safe = if is_firewall_unit {
                    set_aside::safe_to_delete(
                        &replaced.path,
                        &self.created,
                        self.owner,
                        set_aside::ManagedUnit::Firewall,
                    )
                } else {
                    self.created.iter().any(|entry| {
                        entry.path == replaced.path
                            && entry.identity == (metadata.dev(), metadata.ino())
                    })
                };
                if !safe {
                    return Err(refused(format!(
                        "{} changed during rollback, so up left it and the install journal in place.\n→ Inspect {} as root and move it aside if it is no longer needed, then run infraternal up again.",
                        replaced.path.display(),
                        replaced.path.display(),
                    )));
                }
                fs::remove_file(&replaced.path)?;
            }
            let backup = fs::symlink_metadata(&replaced.backup).map_err(|_| {
                refused(
                    "The saved host firewall unit is missing during rollback, so up left the install journal in place.\n→ Inspect the install journal and the saved firewall unit as root before running infraternal up again.",
                )
            })?;
            if (backup.dev(), backup.ino()) != replaced.identity {
                return Err(refused(
                    "The saved host firewall unit changed during rollback, so up left it and the install journal in place.\n→ Inspect the saved firewall unit and the install journal as root before running infraternal up again.",
                ));
            }
            fs::hard_link(&replaced.backup, &replaced.path)?;
            fs::remove_file(&replaced.backup)?;
            fs::File::open(
                replaced
                    .path
                    .parent()
                    .ok_or_else(|| io::Error::other("missing host firewall unit parent"))?,
            )?
            .sync_all()?;
        }
        Ok(())
    }
    /// Run rollback for `Drop` and return the single status or refusal line to print, if any.
    fn drop_message(&mut self) -> Option<String> {
        if self.held {
            return None;
        }
        let started = !self.created.is_empty();
        if let Err(error) = self.rollback() {
            if self.held {
                Some(error.to_string())
            } else {
                Some(
                    "Could not finish rollback of this infraternal installation. Retry infraternal up to recover its private journal."
                        .to_owned(),
                )
            }
        } else if started && !self.committed && self.left.is_empty() {
            Some("Removed the unfinished system installation.".to_owned())
        } else {
            None
        }
    }
}

impl Drop for Install {
    /// Normal errors and handled signals use the same cleanup as next-run durable recovery.
    fn drop(&mut self) {
        if let Some(line) = self.drop_message() {
            eprintln!("{line}");
        }
    }
}

/// Process inspection accepts the global JSON flag and never mistakes an SSH command for a server.
#[cfg(test)]
mod tests {
    use super::*;

    /// The installer must read the new manager state after its own daemon-reload.
    #[test]
    fn activation_refuses_a_server_units_new_loaded_scope() {
        let fixture = super::j218_review::Fixture::new();
        let units = fixture.0.join("etc/systemd/system");
        fs::create_dir_all(&units).unwrap();
        let server = units.join("separate.service");
        fs::write(&server, "[Service]\n").unwrap();
        let manager = fixture.0.join("manager");
        let reload = fixture.0.join("reloaded");
        let calls = fixture.0.join("calls");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$1\" in\n daemon-reload) : > '{}' ;;\n show)\n  user=65534; if [ -f '{}' ]; then user=0; fi\n  printf 'LoadState=loaded\\nUser=%s\\nExecStartEx={{ path=/opt/infra ; argv[]=infra server --data /srv/private ; flags= ; }}\\n' \"$user\";;\n is-active) echo active;;\nesac\n",
                calls.display(),
                reload.display(),
                reload.display(),
            ),
            0o700,
        );
        let source = fixture.0.join("test-binary");
        fs::write(&source, b"fixture executable").unwrap();
        let install =
            Install::begin(&fixture.0, nix::unistd::geteuid().as_raw(), &manager).unwrap();
        let error = install.activate(&source).unwrap_err();
        assert!(error.to_string().contains("separate.service"));
        let calls = fs::read_to_string(calls).unwrap();
        assert!(calls.contains("daemon-reload"));
        assert!(!calls.contains("enable --now"));
        assert!(server.exists());
        assert!(!units.join(SERVICE_NAME).exists());
    }

    /// A conflicting process or mesh that appears during enrollment blocks service startup.
    #[test]
    fn activation_refuses_a_conflict_that_appears_after_install_preflight() {
        for mesh in [false, true] {
            if mesh && !cfg!(feature = "plugin-mesh") {
                continue;
            }
            let fixture = super::j218_review::Fixture::new();
            let proc = fixture.0.join("proc");
            let sys = fixture.0.join("manager");
            let calls = fixture.0.join("calls");
            crate::test_executable::write(
                &sys,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\nif [ \"$1\" = is-active ]; then echo active; fi\n",
                    calls.display()
                ),
                0o700,
            );
            let binary = fixture.0.join("test-binary");
            fs::write(&binary, b"fixture executable").unwrap();
            let mut install =
                Install::begin(&fixture.0, nix::unistd::geteuid().as_raw(), &sys).unwrap();
            let image = install.stage_image(&binary).unwrap().copy().unwrap();

            fs::create_dir_all(proc.join("self/net")).unwrap();
            if mesh {
                fs::write(proc.join("self/net/dev"), "infraternal0: 0 0 0 0\n").unwrap();
            } else {
                let process = proc.join("23");
                fs::create_dir(&process).unwrap();
                std::os::unix::fs::symlink("/proc/self/exe", process.join("exe")).unwrap();
                fs::write(process.join("cmdline"), b"infra\0agent\0run\0").unwrap();
                fs::write(process.join("status"), b"Uid:\t0\t0\t0\t0\n").unwrap();
                fs::write(proc.join("self/net/dev"), "lo: 0 0 0 0\n").unwrap();
            }

            let error = install.activate_copied_in(image, Some(&proc)).unwrap_err();
            drop(install);
            assert!(error.to_string().contains(if mesh {
                "host mesh interface"
            } else {
                "root infraternal agent"
            }));
            assert!(!fs::read_to_string(calls).unwrap().contains("enable --now"));
            assert!(!fixture.0.join("var/lib/infraternal/agent").exists());
        }
    }
    /// A new inode is recoverable only for the recorded agent role with a valid product marker.
    #[cfg(any(feature = "plugin-mesh", feature = "plugin-server"))]
    #[test]
    #[ignore = "Run as root in verify-privileged to validate a marked policy file."]
    fn interrupted_install_can_recover_an_agent_policy_with_a_new_inode() {
        let fixture = super::j218_review::Fixture::new();
        let owner = nix::unistd::geteuid().as_raw();
        let mut install = Install::begin(&fixture.0, owner, Path::new("/bin/false"))
            .unwrap()
            .with_host_firewall_policy(Policy::default())
            .unwrap();
        install.install_host_firewall().unwrap();
        install.journal.register().unwrap();
        // Simulate a helper that exited without unwinding. Release the lock
        // without rolling back or putting a commit record in the journal.
        install.committed = true;
        drop(install);
        let mut recovery = journal::inspect(&fixture.0, owner).unwrap();
        assert!(recovery.registered && !recovery.committed);
        let path = fixture
            .0
            .join(host_firewall::AGENT_POLICY_PATH.trim_start_matches('/'));
        assert!(recovery.owns(&path));

        let staging = path.with_extension("staged");
        let marked = host_firewall::serialize_policy_file(&Policy::default()).unwrap();
        fs::write(&staging, &marked).unwrap();
        fs::rename(&staging, &path).unwrap();
        assert!(!recovery.owns(&path));
        validate_recovery(&fixture.0, &recovery).unwrap();
        let base = path.parent().unwrap();
        assert!(shared_base(&fixture.0, base, owner, &recovery).unwrap());

        fs::write(&path, b"foreign").unwrap();
        assert!(validate_recovery(&fixture.0, &recovery).is_err());
        assert!(!shared_base(&fixture.0, base, owner, &recovery).unwrap());
        fs::write(&path, &marked).unwrap();
        recovery.created.retain(|entry| entry.path != path);
        assert!(validate_recovery(&fixture.0, &recovery).is_err());
    }

    /// Unsupported no-replace syscalls must preserve exclusive creation and durable rollback ownership.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn directory_publication_fallback_is_exclusive_and_owned() {
        for unsupported in [nix::libc::ENOSYS, nix::libc::EINVAL, nix::libc::EOPNOTSUPP] {
            let fixture = crate::restart_binary::fixture::Directory::new();
            let owner = nix::unistd::geteuid().as_raw();
            let mut install = Install::begin(&fixture.0, owner, Path::new("/bin/false")).unwrap();
            let destination = fixture.0.join("usr");
            let staging = install.temporary(&destination).unwrap();
            fs::DirBuilder::new().mode(0o711).create(&staging).unwrap();
            fs::set_permissions(&staging, fs::Permissions::from_mode(0o711)).unwrap();
            let staged = fs::symlink_metadata(&staging).unwrap();
            install.record(staging.clone(), &staged, false).unwrap();
            install.record(destination.clone(), &staged, false).unwrap();
            install
                .publish_directory(
                    &staging,
                    &destination,
                    Err(io::Error::from_raw_os_error(unsupported)),
                )
                .unwrap();
            assert_eq!(fs::metadata(&destination).unwrap().mode() & 0o777, 0o711);
            assert!(
                journal::inspect(&fixture.0, owner).is_err(),
                "live journal must remain locked"
            );
            assert!(install.created.iter().any(|entry| entry.path == destination
                && entry.identity
                    == (
                        fs::metadata(&destination).unwrap().dev(),
                        fs::metadata(&destination).unwrap().ino()
                    )));
            assert!(!staging.exists());
            let foreign = fixture.0.join("etc");
            fs::create_dir(&foreign).unwrap();
            fs::write(foreign.join("keep"), b"earlier data").unwrap();
            let before = fs::symlink_metadata(&foreign).unwrap();
            let other_stage = install.temporary(&foreign).unwrap();
            fs::create_dir(&other_stage).unwrap();
            install
                .record(
                    other_stage.clone(),
                    &fs::symlink_metadata(&other_stage).unwrap(),
                    false,
                )
                .unwrap();
            let error = install
                .publish_directory(
                    &other_stage,
                    &foreign,
                    Err(io::Error::from_raw_os_error(unsupported)),
                )
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
            drop(install);
            assert!(
                !destination.exists(),
                "rollback left fallback-created directory"
            );
            let after = fs::symlink_metadata(&foreign).unwrap();
            assert_eq!(
                (before.dev(), before.ino(), before.mode()),
                (after.dev(), after.ino(), after.mode())
            );
            assert_eq!(fs::read(foreign.join("keep")).unwrap(), b"earlier data");
        }
    }

    /// The binary copy runs while enrollment waits for the server. An
    /// installation abandoned meanwhile removes its staging file, and the copy,
    /// still holding it open, publishes nothing.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[test]
    fn abandoning_an_install_during_the_binary_copy_leaves_nothing() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let owner = nix::unistd::geteuid().as_raw();
        let source = fixture.0.join("source");
        fs::write(&source, b"fixture executable").unwrap();
        let mut install = Install::begin(&fixture.0, owner, Path::new("/bin/false")).unwrap();
        let pending = install.stage_image(&source).unwrap();
        drop(install);
        drop(pending.copy());
        assert!(!fixture.0.join("var").exists());
        let left = fs::read_dir(&fixture.0)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().ends_with(".pending"))
            .collect::<Vec<_>>();
        assert!(left.is_empty(), "staging files left behind: {left:?}");
    }

    /// #714: finished and unfinished installs both have records, so root decides for each;
    /// a running service proves nothing, because the commit comes after it starts. An
    /// install stopped abruptly before its commit passes the root preflight and recovers.
    #[test]
    fn an_install_stopped_before_its_commit_is_left_to_the_root_check() {
        let fixture = super::j218_review::Fixture::new();
        let owner = nix::unistd::geteuid().as_raw();
        let records = || super::has_install_records(&fixture.0).unwrap();
        assert!(!records(), "a fresh host");
        fs::write(fixture.0.join(".infraternal-up.journal"), "").unwrap();
        assert!(!records(), "a rolled-back install");
        // The installer creates its own private journal.
        fs::remove_file(fixture.0.join(".infraternal-up.journal")).unwrap();
        super::cut_off_before_commit(&fixture.0);
        assert!(
            !super::journal::inspect(&fixture.0, owner)
                .unwrap()
                .committed
        );
        assert!(records(), "an unfinished install is checked by root");
        super::preflight(&fixture.0, owner).unwrap();
    }

    /// A join settle's recovery after the root helper died once the service had started
    /// (#901): the unfinished install's own service may still be running, so it is
    /// stopped under the journal's lock before any key moves; while the hold lasts no other
    /// run can open the journal; and a stop that fails is an error, so the caller keeps its
    /// marker and changes nothing.
    #[test]
    fn recovery_stops_a_surviving_service_under_the_journal_lock() {
        use crate::up_link_helper::InstallState;
        let fixture = super::j218_review::Fixture::new();
        let owner = nix::unistd::geteuid().as_raw();
        super::cut_off_before_commit(&fixture.0);
        let calls = fixture.0.join("calls");
        let answer = fixture.0.join("show-answer");
        let manager = fixture.0.join("recovery-systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
                calls.display(),
                answer.display()
            ),
            0o700,
        );
        let show = format!("show --property=ActiveState --property=MainPID {SERVICE_NAME}\n");
        let stop = format!("stop {SERVICE_NAME}\n");
        let recover = |answer_text: &str| {
            fs::write(&answer, answer_text).unwrap();
            let _ = fs::remove_file(&calls);
            let result = super::hold_for_recovery(&fixture.0, owner, &manager);
            (result, fs::read_to_string(&calls).unwrap_or_default())
        };

        // Its own unit: stopped first, then shown to be stopped, all under the lock.
        let (result, called) = recover("ActiveState=inactive\nMainPID=0\n");
        let (hold, state) = result.unwrap();
        assert_eq!(state, InstallState::Unfinished);
        assert_eq!(called, format!("{stop}{show}"));
        assert!(
            super::journal::Journal::open(&fixture.0, owner).is_err(),
            "another run opened the journal during recovery"
        );
        drop(hold);
        assert_eq!(
            recover("ActiveState=failed\nMainPID=0\n").0.unwrap().1,
            InstallState::Unfinished
        );

        // A stop that leaves it running, or an answer that cannot be read, never reads as
        // stopped (#901).
        for running in [
            "ActiveState=active\nMainPID=4242\n",
            "ActiveState=deactivating\nMainPID=0\n",
            "ActiveState=inactive\nMainPID=4242\n",
            "ActiveState=inactive\n",
            "MainPID=0\n",
            "ActiveState=inactive\nActiveState=inactive\nMainPID=0\n",
            "ActiveState=inactive\nMainPID=none\n",
            "ActiveState=inactive\nMainPID=0\nUser=root\n",
            "",
        ] {
            let (result, called) = recover(running);
            assert!(result.is_err(), "{running:?} read as stopped");
            assert_eq!(called, format!("{stop}{show}"));
        }

        // A failed stop keeps everything.
        let failing = fixture.0.join("failing-systemctl");
        crate::test_executable::write(&failing, "#!/bin/sh\nexit 1\n", 0o700);
        assert!(super::hold_for_recovery(&fixture.0, owner, &failing).is_err());

        // A service can outlive its unit file: with the unit missing, replaced or unreadable
        // nothing is stopped, and recovery goes on only when the service is shown stopped.
        let unit = fixture
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        let units = unit.parent().unwrap().to_owned();
        let kept = fixture.0.join("kept-units");
        let unit_cases: [(&str, &dyn Fn()); 3] = [
            ("missing", &|| fs::remove_file(&unit).unwrap()),
            ("replaced", &|| {
                let _ = fs::remove_file(&unit);
                fs::write(&unit, b"[Service]\n").unwrap();
            }),
            ("unreadable", &|| {
                fs::rename(&units, &kept).unwrap();
                fs::write(&units, b"not a folder").unwrap();
            }),
        ];
        for (case, change) in unit_cases {
            change();
            let (result, called) = recover("ActiveState=active\nMainPID=4242\n");
            assert!(
                result.is_err(),
                "{case} unit: a running service read as stopped"
            );
            assert_eq!(
                called, show,
                "{case} unit: stopped a service it does not own"
            );
            let (result, called) = recover("ActiveState=inactive\nMainPID=0\n");
            assert_eq!(
                result.unwrap().1,
                InstallState::Unfinished,
                "{case} unit: a stopped service blocked recovery"
            );
            assert_eq!(called, show, "{case} unit");
        }
        fs::remove_file(&units).unwrap();
        fs::rename(&kept, &units).unwrap();
    }

    /// A replacement unit can reuse the inode the journal recorded (#1075): rewriting the
    /// unit in place forces that condition, and recovery must not stop the service for a
    /// unit it does not own.
    #[test]
    fn recovery_does_not_stop_a_replacement_in_the_recorded_inode() {
        let fixture = super::j218_review::Fixture::new();
        let owner = nix::unistd::geteuid().as_raw();
        super::cut_off_before_commit(&fixture.0);
        let calls = fixture.0.join("calls");
        let answer = fixture.0.join("show-answer");
        let manager = fixture.0.join("recovery-systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
                calls.display(),
                answer.display()
            ),
            0o700,
        );
        let unit = fixture
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        let before = fs::symlink_metadata(&unit).unwrap();
        fs::write(&unit, b"[Service]\n").unwrap();
        let after = fs::symlink_metadata(&unit).unwrap();
        assert_eq!(
            (before.dev(), before.ino()),
            (after.dev(), after.ino()),
            "the replacement did not keep the recorded inode"
        );
        fs::write(&answer, "ActiveState=active\nMainPID=4242\n").unwrap();
        assert!(super::hold_for_recovery(&fixture.0, owner, &manager).is_err());
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            format!("show --property=ActiveState --property=MainPID {SERVICE_NAME}\n")
        );
    }

    /// Rollback must neither stop nor delete a foreign agent unit that kept the recorded
    /// inode, and must keep the journal while the service is not shown stopped (#1075).
    #[test]
    fn rollback_keeps_a_foreign_agent_unit_and_journal_in_the_recorded_inode() {
        let fixture = super::j218_review::Fixture::new();
        let owner = nix::unistd::geteuid().as_raw();
        let calls = fixture.0.join("calls");
        let answer = fixture.0.join("show-answer");
        let manager = fixture.0.join("rollback-systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
                calls.display(),
                answer.display()
            ),
            0o700,
        );
        let source = fixture.0.join("test-binary");
        fs::write(&source, b"fixture executable").unwrap();
        let mut install = Install::begin(&fixture.0, owner, &manager).unwrap();
        let image = install.stage_image(&source).unwrap().copy().unwrap();
        install.activate_copied_in(image, None).unwrap_err();
        let _ = fs::remove_file(&calls);

        let unit = fixture
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        let before = fs::symlink_metadata(&unit).unwrap();
        fs::write(&unit, b"[Service]\n").unwrap();
        let after = fs::symlink_metadata(&unit).unwrap();
        assert_eq!(
            (before.dev(), before.ino()),
            (after.dev(), after.ino()),
            "the replacement did not keep the recorded inode"
        );
        fs::write(&answer, "ActiveState=active\nMainPID=4242\n").unwrap();
        assert!(install.rollback().is_err());
        let logged = fs::read_to_string(&calls).unwrap_or_default();
        assert!(
            !logged.contains(&format!("stop {SERVICE_NAME}")),
            "rollback stopped a foreign unit: {logged}"
        );
        assert_eq!(fs::read(&unit).unwrap(), b"[Service]\n");
        assert!(
            fixture
                .0
                .join("var/lib/infraternal/bin/infraternal")
                .is_file(),
            "rollback deleted the binary while the service was still running"
        );
        assert!(
            fixture.0.join("var/lib/infraternal/agent").is_dir(),
            "rollback deleted the enrollment folder while the service was still running"
        );
        assert!(fixture.0.join(journal::NAME).exists());
        drop(install);
        assert_eq!(fs::read(&unit).unwrap(), b"[Service]\n");
        assert!(
            fixture
                .0
                .join("var/lib/infraternal/bin/infraternal")
                .is_file()
        );
        assert!(fixture.0.join("var/lib/infraternal/agent").is_dir());
        assert!(fixture.0.join(journal::NAME).exists());

        // Once the service is shown stopped, rollback clears the journal but the delete loop
        // still keeps the same-inode foreign unit file.
        let stopped_fixture = super::j218_review::Fixture::new();
        let stopped_calls = stopped_fixture.0.join("calls");
        let stopped_answer = stopped_fixture.0.join("show-answer");
        let stopped_manager = stopped_fixture.0.join("rollback-systemctl");
        crate::test_executable::write(
            &stopped_manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
                stopped_calls.display(),
                stopped_answer.display()
            ),
            0o700,
        );
        let stopped_source = stopped_fixture.0.join("test-binary");
        fs::write(&stopped_source, b"fixture executable").unwrap();
        let mut stopped_install =
            Install::begin(&stopped_fixture.0, owner, &stopped_manager).unwrap();
        let stopped_image = stopped_install
            .stage_image(&stopped_source)
            .unwrap()
            .copy()
            .unwrap();
        stopped_install
            .activate_copied_in(stopped_image, None)
            .unwrap_err();
        let _ = fs::remove_file(&stopped_calls);

        let stopped_unit = stopped_fixture
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        let stopped_before = fs::symlink_metadata(&stopped_unit).unwrap();
        fs::write(&stopped_unit, b"[Service]\n").unwrap();
        let stopped_after = fs::symlink_metadata(&stopped_unit).unwrap();
        assert_eq!(
            (stopped_before.dev(), stopped_before.ino()),
            (stopped_after.dev(), stopped_after.ino()),
            "the replacement did not keep the recorded inode"
        );
        fs::write(&stopped_answer, "ActiveState=inactive\nMainPID=0\n").unwrap();
        stopped_install.rollback().unwrap();
        let stopped_logged = fs::read_to_string(&stopped_calls).unwrap_or_default();
        assert!(
            !stopped_logged.contains(&format!("stop {SERVICE_NAME}")),
            "rollback stopped a foreign unit: {stopped_logged}"
        );
        assert_eq!(fs::read(&stopped_unit).unwrap(), b"[Service]\n");
        assert!(
            !super::has_install_records(&stopped_fixture.0).unwrap(),
            "rollback did not clear the journal once the service was shown stopped"
        );
    }

    /// Rollback must neither stop nor delete a foreign firewall unit that kept the recorded
    /// inode (#1075).
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn rollback_does_not_stop_or_delete_a_foreign_firewall_unit_in_the_recorded_inode() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let owner = nix::unistd::geteuid().as_raw();
        let calls = fixture.0.join("calls");
        let manager = fixture.0.join("rollback-systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n",
                calls.display()
            ),
            0o700,
        );
        let mut install = Install::begin(&fixture.0, owner, &manager)
            .unwrap()
            .with_host_firewall_policy(Policy::default())
            .unwrap();
        install.journal.register().unwrap();
        install.registered = true;
        install.install_host_firewall().unwrap();
        let _ = fs::remove_file(&calls);

        let unit = fixture
            .0
            .join("etc/systemd/system/infraternal-firewall.service");
        let before = fs::symlink_metadata(&unit).unwrap();
        fs::write(&unit, b"[Service]\n").unwrap();
        let after = fs::symlink_metadata(&unit).unwrap();
        assert_eq!(
            (before.dev(), before.ino()),
            (after.dev(), after.ino()),
            "the replacement did not keep the recorded inode"
        );
        install.rollback().unwrap();
        let folder = unit.parent().unwrap().to_owned();
        assert_eq!(fs::read(&unit).unwrap(), b"[Service]\n");
        assert!(
            folder.is_dir(),
            "rollback removed the folder holding the foreign firewall unit"
        );
        assert!(
            !super::has_install_records(&fixture.0).unwrap(),
            "rollback kept the journal after leaving the foreign firewall unit"
        );
        assert!(
            install.left.iter().any(|line| line
                == &format!(
                    "Left {} because it belongs to another installation.",
                    unit.display()
                )),
            "rollback did not report the kept firewall unit: {:?}",
            install.left
        );
        assert!(
            install.left.iter().any(|line| line
                == &format!("Left {} because it contains other files.", folder.display())),
            "rollback did not report the kept folder: {:?}",
            install.left
        );
        let logged = fs::read_to_string(&calls).unwrap_or_default();
        assert!(
            !logged.contains(&format!("stop {HOST_FIREWALL_SERVICE}")),
            "rollback stopped a foreign firewall unit: {logged}"
        );
    }

    /// Preflight must refuse a foreign agent unit that kept the unfinished journal's
    /// recorded inode instead of treating it as owned by recovery (#1075).
    #[test]
    fn preflight_refuses_a_foreign_agent_unit_in_the_recorded_inode() {
        let fixture = super::j218_review::Fixture::new();
        let owner = nix::unistd::geteuid().as_raw();
        super::cut_off_before_commit(&fixture.0);
        let unit = fixture
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        let before = fs::symlink_metadata(&unit).unwrap();
        fs::write(&unit, b"[Service]\n").unwrap();
        let after = fs::symlink_metadata(&unit).unwrap();
        assert_eq!(
            (before.dev(), before.ino()),
            (after.dev(), after.ino()),
            "the replacement did not keep the recorded inode"
        );
        let recovery = journal::inspect(&fixture.0, owner).unwrap();
        assert!(!recovery.owns_unit(&fixture.0, owner, set_aside::ManagedUnit::Agent));
        let error =
            inspect::installed_services(&fixture.0, owner, &fixture.0.join("systemctl"), &recovery)
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(error.to_string().contains(UNKNOWN_AGENT_UNIT), "{error}");
    }

    /// The `Registered` record is durable before the service's unit or
    /// its enablement link is recorded, so no crash leaves an enabled unit in a journal that
    /// does not say the service may run.
    #[test]
    fn registration_is_journalled_before_the_unit_is_published() {
        let fixture = super::j218_review::Fixture::new();
        super::cut_off_before_commit(&fixture.0);
        let records = fs::read_to_string(fixture.0.join(journal::NAME)).unwrap();
        let position = |needle: &str| {
            records
                .lines()
                .position(|line| line.contains(needle))
                .unwrap_or_else(|| panic!("no {needle} record in {records}"))
        };
        let registered = position("\"Registered\"");
        for published in [
            "etc/systemd/system/infraternal-agent.service",
            "multi-user.target.wants/infraternal-agent.service",
        ] {
            assert!(
                registered < position(published),
                "{published} was recorded before the registration: {records}"
            );
        }
    }

    /// The crash boundary as an older build left it: the unit and its
    /// enablement link are published and recorded, the `Registered` record is missing, and a
    /// reboot started the service. Recovery still stops it and asks whether it stopped
    /// before anything else; while it runs, recovery fails and the unit stays.
    #[test]
    fn an_unregistered_journal_with_an_enabled_unit_stops_the_service_first() {
        use crate::up_link_helper::InstallState;
        let fixture = super::j218_review::Fixture::new();
        let owner = nix::unistd::geteuid().as_raw();
        super::cut_off_before_commit(&fixture.0);
        let path = fixture.0.join(journal::NAME);
        let records = fs::read_to_string(&path).unwrap();
        let unregistered: String = records
            .lines()
            .filter(|line| *line != "\"Registered\"")
            .flat_map(|line| [line, "\n"])
            .collect();
        assert_ne!(unregistered, records, "the fixture registered nothing");
        fs::write(&path, unregistered).unwrap();
        let recovery = journal::inspect(&fixture.0, owner).unwrap();
        assert!(!recovery.registered && !recovery.committed);

        let calls = fixture.0.join("calls");
        let answer = fixture.0.join("show-answer");
        let manager = fixture.0.join("recovery-systemctl");
        crate::test_executable::write(
            &manager,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n[ \"$1\" != show ] || cat '{}'\n",
                calls.display(),
                answer.display()
            ),
            0o700,
        );
        let unit = fixture
            .0
            .join("etc/systemd/system/infraternal-agent.service");
        fs::write(&answer, "ActiveState=active\nMainPID=4242\n").unwrap();
        assert!(super::hold_for_recovery(&fixture.0, owner, &manager).is_err());
        assert_eq!(
            fs::read_to_string(&calls).unwrap(),
            format!(
                "stop {SERVICE_NAME}\nshow --property=ActiveState --property=MainPID {SERVICE_NAME}\n"
            )
        );
        assert!(
            unit.exists(),
            "recovery changed the install under a running service"
        );
        fs::write(&answer, "ActiveState=inactive\nMainPID=0\n").unwrap();
        let (_hold, state) = super::hold_for_recovery(&fixture.0, owner, &manager).unwrap();
        assert_eq!(state, InstallState::Unfinished);
    }

    /// A start that failed after `enable --now` (#901): `quiesce` stops the
    /// service and asks whether it stopped. Shown stopped, the rollback runs as before. Not
    /// shown stopped, the installer is held: its rollback changes nothing, so the files and
    /// the journal stay for the next run's recovery.
    #[test]
    fn a_failed_start_is_rolled_back_only_once_the_service_is_shown_stopped() {
        use crate::up_link_helper::InstallState;
        let owner = nix::unistd::geteuid().as_raw();
        for (answer, held) in [
            ("ActiveState=inactive\nMainPID=0\n", false),
            ("ActiveState=active\nMainPID=4242\n", true),
            ("", true),
        ] {
            let fixture = super::j218_review::Fixture::new();
            let calls = fixture.0.join("calls");
            let shown = fixture.0.join("show-answer");
            fs::write(&shown, answer).unwrap();
            let manager = fixture.0.join("systemctl");
            crate::test_executable::write(
                &manager,
                format!(
                    "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\ncase \"$1\" in\n is-active) echo inactive ;;\n show) [ \"$2\" = --property=ActiveState ] && cat '{}' ;;\nesac\nexit 0\n",
                    calls.display(),
                    shown.display()
                ),
                0o700,
            );
            let source = fixture.0.join("test-binary");
            fs::write(&source, b"fixture executable").unwrap();
            let mut install = Install::begin(&fixture.0, owner, &manager).unwrap();
            let image = install
                .stage_image(&source)
                .expect("staged fixture")
                .copy()
                .expect("copied fixture");
            install
                .activate_copied_in(image, None)
                .expect_err("the service never answers active");
            let quiesced = install.quiesce();
            assert_eq!(quiesced.is_err(), held, "{answer:?}");
            if let Err(error) = &quiesced {
                assert!(super::service_still_running(error));
            }
            let called = fs::read_to_string(&calls).unwrap();
            assert!(
                called.contains(&format!(
                    "stop {SERVICE_NAME}\nshow --property=ActiveState --property=MainPID {SERVICE_NAME}\n"
                )),
                "{called}"
            );
            drop(install);
            let unit = fixture
                .0
                .join("etc/systemd/system/infraternal-agent.service");
            assert_eq!(unit.exists(), held, "{answer:?}");
            assert_eq!(
                super::install_state(&fixture.0, owner).unwrap(),
                if held {
                    InstallState::Unfinished
                } else {
                    InstallState::Absent
                },
                "{answer:?}"
            );
        }
    }

    /// A failed first start whose join undo refuses or fails (#801 L1), all the way through
    /// the installer's drop, in four ways: the identity moved into the agent's folder holds a
    /// folder that reads as on another device (the join's test seam), its mesh key is
    /// replaced by a link to a copy outside when the start fails, a folder stands where the
    /// mesh crate keeps a plain file (its public file), or the mesh key's mode is not private
    /// (#1027: no check before the undo looks at it, and the mesh crate's reset refuses it as
    /// a plain error, with the identity still in the agent's folder). The undo changes
    /// nothing, `activate_settled` holds the installer, and its drop changes nothing: what
    /// the "mounted" folder holds, the link and its copy, the folder or the mode and the mesh
    /// key, the installation ID, the settle marker and the install's records all stay for
    /// the next `up`.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_refused_join_undo_holds_the_rollback_and_keeps_the_keys() {
        use crate::up_link_helper::{InstallState, tests as link};
        for case in ["mounted", "linked", "mesh folder", "mesh key mode"] {
            let owner = nix::unistd::geteuid().as_raw();
            let fixture = super::j218_review::Fixture::new();
            let manager = fixture.0.join("systemctl");
            crate::test_executable::write(
                &manager,
                "#!/bin/sh\ncase \"$1\" in\n is-active) echo inactive ;;\n show) [ \"$2\" = --property=ActiveState ] && printf 'ActiveState=inactive\\nMainPID=0\\n' ;;\nesac\nexit 0\n",
                0o700,
            );
            let source = fixture.0.join("test-binary");
            fs::write(&source, b"fixture executable").unwrap();
            let join = fixture.0.join("join");
            let settle = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(link::settle_for_install(&join));
            let mut install = Install::begin(&fixture.0, owner, &manager).unwrap();
            let agent = fixture.0.join("var/lib/infraternal/agent");
            let mut image = Some(
                install
                    .stage_image(&source)
                    .expect("staged fixture")
                    .copy()
                    .expect("copied fixture"),
            );
            let identity = agent.join("node-identity");
            let mounted = identity.join("roster").join("mounted");
            let key = identity.join("mesh").join("mesh-private-key");
            let public = identity.join("mesh").join("mesh-public.json");
            let copy = fixture.0.join("copy-of-the-mesh-key");
            let result = crate::up_link_helper::activate_settled(
                Some(&settle),
                &agent,
                &mut install,
                |install| {
                    match case {
                        "linked" => {
                            fs::rename(&key, &copy).unwrap();
                            std::os::unix::fs::symlink(&copy, &key).unwrap();
                        }
                        "mesh folder" => {
                            if fs::symlink_metadata(&public).is_ok() {
                                fs::remove_file(&public).unwrap();
                            }
                            fs::create_dir(&public).unwrap();
                        }
                        "mesh key mode" => {
                            use std::os::unix::fs::PermissionsExt as _;
                            fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
                        }
                        _ => {
                            fs::create_dir(&mounted).unwrap();
                            fs::write(mounted.join("notes"), b"theirs").unwrap();
                            link::mark_mounted(&mounted);
                        }
                    }
                    install.activate_copied_in(image.take().unwrap(), None)
                },
                Install::quiesce,
                Install::hold,
            );
            let error = result.unwrap_err();
            assert!(
                crate::up_link_helper::kept_for_next_up(&error),
                "{case}: {error}"
            );
            drop(install);
            link::clear_mounted();
            match case {
                "linked" => {
                    assert!(fs::symlink_metadata(&key).unwrap().is_symlink());
                    assert_eq!(fs::read(&copy).unwrap().len(), 32);
                }
                "mesh folder" => {
                    assert_eq!(
                        error.to_string(),
                        "mesh-public.json is a link or not a plain file where up expects one of this device's own files, so up changed nothing in it; report this before you run infraternal up again"
                    );
                    assert!(public.is_dir());
                    assert_eq!(fs::read(&key).unwrap().len(), 32);
                }
                "mesh key mode" => {
                    use std::os::unix::fs::PermissionsExt as _;
                    let mode = fs::symlink_metadata(&key).unwrap().permissions().mode();
                    assert_eq!(mode & 0o777, 0o644);
                    assert_eq!(fs::read(&key).unwrap().len(), 32);
                }
                _ => {
                    assert_eq!(fs::read(mounted.join("notes")).unwrap(), b"theirs");
                    assert!(key.is_file());
                }
            }
            assert_eq!(
                infraternal_agent::node_identity::stored_installation(&agent).unwrap(),
                Some(settle.installation()),
                "{case}"
            );
            assert!(link::still_marked(&join), "{case}");
            assert_eq!(
                super::install_state(&fixture.0, owner).unwrap(),
                InstallState::Unfinished,
                "{case}"
            );
        }
    }

    /// #713: a service that does not start is reported with the unit's result and log, not
    /// with a bare refusal, and the unfinished install is removed.
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_unit_that_does_not_start_reports_its_own_reason() {
        let fixture = super::j218_review::Fixture::new();
        let manager = fixture.0.join("systemctl");
        crate::test_executable::write(
            &manager,
            "#!/bin/sh\ncase \"$*\" in\n 'restart infraternal-firewall.service') exit 1 ;;\n 'show --property=Result --property=ExecMainStatus infraternal-firewall.service') printf 'ExecMainStatus=1\\nResult=exit-code\\n' ;;\n 'is-active infraternal-agent.service') echo active ;;\nesac\n",
            0o700,
        );
        crate::test_executable::write(
            &fixture.0.join("journalctl"),
            "#!/bin/sh\nprintf 'infraternal host firewall apply failed: \\033nft executable was not found\\n'\n",
            0o700,
        );
        let source = fixture.0.join("test-binary");
        fs::write(&source, b"fixture executable").unwrap();
        let install = Install::begin(&fixture.0, nix::unistd::geteuid().as_raw(), &manager)
            .unwrap()
            .with_host_firewall_policy(Policy::default())
            .unwrap();
        let error = install.activate(&source).unwrap_err().to_string();
        assert_eq!(
            error,
            "infraternal-firewall.service did not start (ExecMainStatus=1, Result=exit-code). Its last log lines:\n  infraternal host firewall apply failed: nft executable was not found"
        );
        assert!(!fixture.0.join("var/lib/infraternal/agent").exists());
    }

    /// Global output selection can precede either long-running host mode.
    #[test]
    fn global_json_does_not_hide_a_running_install() {
        assert_eq!(
            super::inspect::command(b"/opt/infraternal\0--json\0server\0"),
            Some(b"server".as_slice())
        );
        assert_eq!(
            super::inspect::command(b"infraternal\0--json\0agent\0run\0"),
            Some(b"agent".as_slice())
        );
        assert_eq!(
            super::inspect::command(b"infraternal\0ssh\0host\0server\0"),
            Some(b"ssh".as_slice())
        );
        assert_eq!(
            super::inspect::command(b"harmless\0--json\0server\0"),
            Some(b"server".as_slice())
        );
    }

    /// Keep a hand-loaded infraternal firewall unit recoverable if the agent install rolls back.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn agent_firewall_takeover_persists_policy_and_restores_hand_unit_on_rollback() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let owner = nix::unistd::geteuid().as_raw();
        let unit_path = fixture
            .0
            .join("etc/systemd/system/infraternal-firewall.service");
        fs::create_dir_all(unit_path.parent().unwrap()).unwrap();
        let hand_unit = b"[Service]\nExecStart=/nix/store/test-nftables/bin/nft -f /etc/nftables/infraternal-host.nft\n";
        fs::write(&unit_path, hand_unit).unwrap();

        let policy = Policy {
            admin_rules: vec!["wt0,10.69.69.0/24,tcp,22".parse().expect("valid SSH rule")],
            ..Policy::default()
        };
        let mut install = Install::begin(&fixture.0, owner, Path::new("/bin/false"))
            .unwrap()
            .with_host_firewall_policy(policy.clone())
            .unwrap();
        install.install_host_firewall().unwrap();

        let policy_path = fixture
            .0
            .join("var/lib/infraternal/host-firewall-agent.json");
        let saved = fs::read(&policy_path).unwrap();
        let saved_value: serde_json::Value =
            serde_json::from_slice(&saved).expect("saved agent policy deserializes");
        assert_eq!(
            saved_value["marker"],
            host_firewall::HOST_FIREWALL_POLICY_MARKER
        );
        let saved_policy: Policy = serde_json::from_value(saved_value["policy"].clone())
            .expect("saved agent policy payload deserializes");
        assert_eq!(saved_policy, policy);
        assert_eq!(fs::metadata(&policy_path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::read(&unit_path).unwrap(),
            super::super::host_firewall_systemd_unit().as_bytes()
        );

        drop(install);
        assert_eq!(fs::read(&unit_path).unwrap(), hand_unit);
        assert!(!policy_path.exists());
    }

    /// A hand-written firewall loader unit as `known_hand_firewall_unit` accepts it.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    const HAND_UNIT: &[u8] =
        b"[Service]\nExecStart=/nix/store/test-nftables/bin/nft -f /etc/nftables/infraternal-host.nft\n";

    /// Stand-ins for the service manager in `tools`: a `systemctl` that records its
    /// arguments in `tools/calls` and does only `stop`, `daemon-reload` and `restart`, and a
    /// `busctl` that answers as systemd 257 would for [`HAND_UNIT`] with the drop-ins written
    /// in `tools/drop-ins` (a `busctl` `as` value). Starts with none.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    fn manager_stand_ins(tools: &Path) -> (PathBuf, PathBuf) {
        fs::create_dir_all(tools).unwrap();
        let systemctl = tools.join("systemctl");
        crate::test_executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{}'\ncase \"$1\" in stop|daemon-reload|restart) exit 0 ;; esac\nexit 1\n",
                tools.join("calls").display()
            ),
            0o700,
        );
        fs::write(tools.join("drop-ins"), "as 0\n").unwrap();
        let busctl = tools.join("busctl");
        crate::test_executable::write(
            &busctl,
            format!(
                r#"#!/bin/sh
shift 5
for name in "$@"; do
  case "$name" in
    Version) echo 's "257"' ;;
    ExecStart) echo 'a(sasbttttuii) 1 "/nix/store/test-nftables/bin/nft" 3 "/nix/store/test-nftables/bin/nft" "-f" "/etc/nftables/infraternal-host.nft" false 0 0 0 0 0 0 0' ;;
    Exec*) echo 'a(sasbttttuii) 0' ;;
    FragmentPath) echo 's "/etc/systemd/system/infraternal-firewall.service"' ;;
    DropInPaths) cat '{}' ;;
    User|Group|RootDirectory|RootImage|WorkingDirectory|PAMName|UserNamespacePath|NetworkNamespacePath|RootMStack) echo 's ""' ;;
    DynamicUser) echo 'b false' ;;
    SELinuxContext|AppArmorProfile|SmackProcessLabel) echo '(bs) false ""' ;;
    *) echo 'as 0' ;;
  esac
done
"#,
                tools.join("drop-ins").display()
            ),
            0o700,
        );
        (systemctl, busctl)
    }

    /// A drop-in of the firewall unit's own in a folder `up` never lists.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    const OTHER_DROP_IN: &str =
        "/usr/local/lib/systemd/system/infraternal-firewall.service.d/10-x.conf";

    /// A hand-written firewall unit that a drop-in of its own changes, in a
    /// folder `up` never lists, is never taken over: the proof runs before anything is
    /// replaced, names the drop-in, and the unit stays as it was.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_hand_firewall_unit_a_drop_in_changes_is_never_taken_over() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let owner = nix::unistd::geteuid().as_raw();
        let unit_path = fixture
            .0
            .join("etc/systemd/system/infraternal-firewall.service");
        fs::create_dir_all(unit_path.parent().unwrap()).unwrap();
        fs::write(&unit_path, HAND_UNIT).unwrap();
        let tools = fixture.0.join("tools");
        let (systemctl, busctl) = manager_stand_ins(&tools);
        fs::write(
            tools.join("drop-ins"),
            format!("as 1 \"{OTHER_DROP_IN}\"\n"),
        )
        .unwrap();
        TEST_BUSCTL.set(Some(busctl));
        let policy = Policy {
            admin_rules: vec!["wt0,10.69.69.0/24,tcp,22".parse().expect("valid SSH rule")],
            ..Policy::default()
        };
        let mut install = Install::begin(&fixture.0, owner, &systemctl)
            .unwrap()
            .with_host_firewall_policy(policy)
            .unwrap();
        let refused = install.install_host_firewall().unwrap_err().to_string();
        assert!(refused.contains(OTHER_DROP_IN), "{refused}");
        assert_eq!(fs::read(&unit_path).unwrap(), HAND_UNIT);
        assert!(install.replaced.is_empty());
        drop(install);
        TEST_BUSCTL.set(None);
        assert_eq!(fs::read(&unit_path).unwrap(), HAND_UNIT);
    }

    /// A rollback that put the hand-written firewall unit back restarts it
    /// only when the manager, reloaded, would run that file alone. A drop-in that turned up
    /// after the takeover keeps the journal and starts nothing; once it is gone, the next
    /// install's recovery restarts the unit and finishes.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_rollback_restarts_the_hand_firewall_unit_only_when_proven() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let owner = nix::unistd::geteuid().as_raw();
        let unit_path = fixture
            .0
            .join("etc/systemd/system/infraternal-firewall.service");
        fs::create_dir_all(unit_path.parent().unwrap()).unwrap();
        fs::write(&unit_path, HAND_UNIT).unwrap();
        let tools = fixture.0.join("tools");
        let (systemctl, busctl) = manager_stand_ins(&tools);
        TEST_BUSCTL.set(Some(busctl));
        let policy = Policy {
            admin_rules: vec!["wt0,10.69.69.0/24,tcp,22".parse().expect("valid SSH rule")],
            ..Policy::default()
        };
        let mut install = Install::begin(&fixture.0, owner, &systemctl)
            .unwrap()
            .with_host_firewall_policy(policy)
            .unwrap();
        // As activation does: registration first, then the takeover.
        install.journal.register().unwrap();
        install.registered = true;
        install.install_host_firewall().unwrap();
        assert_ne!(fs::read(&unit_path).unwrap(), HAND_UNIT);
        fs::write(
            tools.join("drop-ins"),
            format!("as 1 \"{OTHER_DROP_IN}\"\n"),
        )
        .unwrap();
        drop(install);
        let calls = fs::read_to_string(tools.join("calls")).unwrap();
        assert_eq!(fs::read(&unit_path).unwrap(), HAND_UNIT);
        assert!(calls.contains("daemon-reload"), "{calls}");
        assert!(!calls.contains("restart"), "{calls}");
        assert!(fixture.0.join(journal::NAME).exists(), "the journal went");

        fs::write(tools.join("drop-ins"), "as 0\n").unwrap();
        drop(Install::begin(&fixture.0, owner, &systemctl).unwrap());
        TEST_BUSCTL.set(None);
        let calls = fs::read_to_string(tools.join("calls")).unwrap();
        assert!(
            calls.contains(&format!("restart {HOST_FIREWALL_SERVICE}")),
            "{calls}"
        );
        assert_eq!(fs::read(&unit_path).unwrap(), HAND_UNIT);
    }

    /// A rollback whose service manager reload fails stops there (#801 L1): the journal
    /// stays, the hand-written firewall unit that was put back isn't restarted, though every
    /// other answer of the manager is fine and the unit would be proven. The manager here
    /// fails the reload exactly once, so the `Drop` that follows must not try the rollback
    /// again: one reload, no restart, the journal kept. The next install's recovery then
    /// reloads, restarts the unit and finishes.
    #[cfg(all(feature = "remote", feature = "plugin-server"))]
    #[cfg(feature = "plugin-mesh")]
    #[test]
    fn a_failed_reload_keeps_the_journal_and_restarts_nothing() {
        let fixture = crate::restart_binary::fixture::Directory::new();
        let owner = nix::unistd::geteuid().as_raw();
        let unit_path = fixture
            .0
            .join("etc/systemd/system/infraternal-firewall.service");
        fs::create_dir_all(unit_path.parent().unwrap()).unwrap();
        fs::write(&unit_path, HAND_UNIT).unwrap();
        let tools = fixture.0.join("tools");
        let (systemctl, busctl) = manager_stand_ins(&tools);
        // The same stand-in, except that the first reload after `tools/reload-fails` appears
        // fails, and takes the file away so every later one works.
        let failing = tools.join("reload-fails");
        crate::test_executable::write(
            &systemctl,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{calls}'\ncase \"$1\" in daemon-reload) if [ -e '{failing}' ]; then rm '{failing}'; exit 1; fi ;; stop|restart) exit 0 ;; *) exit 1 ;; esac\n",
                calls = tools.join("calls").display(),
                failing = failing.display()
            ),
            0o700,
        );
        TEST_BUSCTL.set(Some(busctl));
        let policy = Policy {
            admin_rules: vec!["wt0,10.69.69.0/24,tcp,22".parse().expect("valid SSH rule")],
            ..Policy::default()
        };
        let mut install = Install::begin(&fixture.0, owner, &systemctl)
            .unwrap()
            .with_host_firewall_policy(policy)
            .unwrap();
        install.journal.register().unwrap();
        install.registered = true;
        install.install_host_firewall().unwrap();
        fs::write(&failing, "").unwrap();
        let refused = install.rollback().unwrap_err().to_string();
        assert!(refused.contains("didn't reload"), "{refused}");
        let calls = fs::read_to_string(tools.join("calls")).unwrap();
        assert!(calls.contains("daemon-reload"), "{calls}");
        assert!(!calls.contains("restart"), "{calls}");
        assert_eq!(fs::read(&unit_path).unwrap(), HAND_UNIT);
        assert!(fixture.0.join(journal::NAME).exists(), "the journal went");
        drop(install);
        let calls = fs::read_to_string(tools.join("calls")).unwrap();
        assert_eq!(calls.matches("daemon-reload").count(), 1, "{calls}");
        assert!(!calls.contains("restart"), "{calls}");
        assert!(fixture.0.join(journal::NAME).exists(), "the journal went");

        drop(Install::begin(&fixture.0, owner, &systemctl).unwrap());
        TEST_BUSCTL.set(None);
        let calls = fs::read_to_string(tools.join("calls")).unwrap();
        assert!(
            calls.contains(&format!("restart {HOST_FIREWALL_SERVICE}")),
            "{calls}"
        );
        assert_eq!(fs::read(&unit_path).unwrap(), HAND_UNIT);
    }
}

/// Independent regression probes for host refusal and transactional rollback (#338).
#[cfg(test)]
#[path = "j218_review_tests.rs"]
mod j218_review;

/// Same-inode foreign-unit ownership and safe-to-delete proofs (#1075).
#[cfg(test)]
#[path = "up_unit_ownership_tests.rs"]
mod unit_ownership_tests;
