//! Tests for the Mac settle recovery's hold (#876, #801 L1): the launchd twin of
//! `up_install::recovery_stops_a_surviving_service_under_the_journal_lock`, and the crash
//! points between the receipt, the plist, the first start and the commit. They run without
//! root: the journal is read back as the test account's, and the plist check, the stop and
//! launchd's answer are given.

use std::cell::Cell;

use super::*;
use macos_service::Status;

/// A private scratch pending join, removed on drop.
struct Join(PathBuf);

impl Join {
    /// Make a fresh pending join folder under `INFRATERNAL_TEST_STATE_ROOT` (or
    /// `~/.cache/infraternal-hold-tests`).
    fn new() -> Self {
        let root = std::env::var_os("INFRATERNAL_TEST_STATE_ROOT").map_or_else(
            || {
                nix::unistd::User::from_uid(nix::unistd::geteuid())
                    .unwrap()
                    .expect("the test account has a home folder")
                    .dir
                    .join(".cache/infraternal-hold-tests")
            },
            PathBuf::from,
        );
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .unwrap();
        let path = nix::unistd::mkdtemp(&root.join("h-XXXXXX")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }

    /// A journal holding `lines` after its header, read back.
    fn journal(&self, lines: &[String]) -> Journal {
        let mut text = format!(
            "infraternal-mac-install 1\noffer {}\nclaim {MACHINE_BASE}\n",
            mac_install::to_hex(&[7; 32])
        );
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        let path = self.0.join(mac_install::JOURNAL);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        mac_install::read(&self.0, nix::unistd::geteuid().as_raw())
            .unwrap()
            .unwrap()
    }
}

impl Drop for Join {
    /// Remove this test's folder.
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The journal lines of an install that got as far as `step`, in the installer's order.
fn install_up_to(step: &str) -> Vec<String> {
    let receipt = Path::new(MACHINE_BASE).join(macos_service::MACHINE_OWNER);
    let mut lines = vec![
        format!("intent dir - {MACHINE_BASE}"),
        format!("created dir 1 2 {MACHINE_BASE}"),
        format!(
            "intent receipt {} {}",
            mac_install::to_hex(&[1; 32]),
            receipt.display()
        ),
        format!("created receipt 1 3 {}", receipt.display()),
    ];
    if step == "receipt" {
        return lines;
    }
    lines.push(format!("intent plist - {PLIST}"));
    if step == "plist-intent" {
        return lines;
    }
    lines.push(format!("created plist 1 4 {PLIST}"));
    if step == "committed" {
        lines.push("committed".to_owned());
    }
    lines
}

/// launchd as a test sees it: the job is loaded until the stop ran (when `stops` is set).
struct Launchd {
    /// Whether the job was loaded to begin with.
    loaded: bool,
    /// Whether a stop unloads it.
    stops: bool,
    /// Whether the stop ran.
    stopped: Cell<bool>,
}

impl Launchd {
    /// A job `loaded` to begin with, which a stop unloads when `stops`.
    const fn new(loaded: bool, stops: bool) -> Self {
        Self {
            loaded,
            stops,
            stopped: Cell::new(false),
        }
    }

    /// The stop.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "it stands in for the launchd stop, which can fail"
    )]
    fn stop(&self) -> io::Result<()> {
        self.stopped.set(true);
        Ok(())
    }

    /// What launchd shows now.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "it stands in for launchd's answer, which can fail"
    )]
    fn status(&self) -> io::Result<Status> {
        let loaded = self.loaded && !(self.stops && self.stopped.get());
        Ok(Status {
            loaded,
            running: loaded,
            pid: loaded.then_some(4242),
        })
    }
}

/// An unfinished install whose plist is this build's own: the job is stopped, and only once
/// launchd shows it gone is the install handed to the recovery as unfinished.
#[test]
fn an_unfinished_install_is_stopped_before_recovery() {
    let join = Join::new();
    for step in ["plist", "running"] {
        let journal = join.journal(&install_up_to(step));
        let launchd = Launchd::new(step == "running", true);
        let state = settle_hold(
            Some(&journal),
            || Ok(true),
            || launchd.stop(),
            || launchd.status(),
        )
        .unwrap();
        assert_eq!(state, InstallState::Unfinished, "{step}");
        assert!(launchd.stopped.get(), "{step}: the job was not stopped");
    }
}

/// Cut off after the receipt, before the plist: a receipt without a commit is unfinished, and
/// with no plist recorded nothing is stopped; launchd must still show no job.
#[test]
fn a_receipt_without_a_commit_is_unfinished() {
    let join = Join::new();
    let journal = join.journal(&install_up_to("receipt"));
    let launchd = Launchd::new(false, true);
    assert_eq!(
        settle_hold(
            Some(&journal),
            || Ok(true),
            || launchd.stop(),
            || launchd.status()
        )
        .unwrap(),
        InstallState::Unfinished
    );
    assert!(!launchd.stopped.get());
}

/// A committed install is the device's own: nothing is stopped and launchd is not asked.
#[test]
fn a_committed_install_is_left_running() {
    let join = Join::new();
    let journal = join.journal(&install_up_to("committed"));
    assert_eq!(
        settle_hold(
            Some(&journal),
            || panic!("the plist was read"),
            || panic!("the job was stopped"),
            || panic!("launchd was asked"),
        )
        .unwrap(),
        InstallState::Committed
    );
}

/// The plist is missing, replaced or unreadable, launchd's answer is unreadable, or the stop
/// failed: the recovery is refused and nothing goes on.
#[test]
fn recovery_fails_closed_around_the_job() {
    let join = Join::new();
    let journal = join.journal(&install_up_to("running"));
    // Missing or replaced: not ours, so no stop, and the job launchd still shows refuses.
    let launchd = Launchd::new(true, true);
    assert!(
        settle_hold(
            Some(&journal),
            || Ok(false),
            || launchd.stop(),
            || launchd.status()
        )
        .is_err()
    );
    assert!(!launchd.stopped.get());
    // Unreadable plist.
    let launchd = Launchd::new(true, true);
    assert!(
        settle_hold(
            Some(&journal),
            || Err(io::ErrorKind::PermissionDenied.into()),
            || launchd.stop(),
            || launchd.status(),
        )
        .is_err()
    );
    assert!(!launchd.stopped.get());
    // Unreadable answer: never taken for a stopped job.
    let launchd = Launchd::new(true, true);
    assert!(
        settle_hold(
            Some(&journal),
            || Ok(true),
            || launchd.stop(),
            || Err(io::ErrorKind::PermissionDenied.into()),
        )
        .is_err()
    );
    // A failed stop.
    assert!(
        settle_hold(
            Some(&journal),
            || Ok(true),
            || Err(io::Error::other("launchctl failed")),
            || Ok(Status::default()),
        )
        .is_err()
    );
    // A stop that ran but left the job loaded.
    let launchd = Launchd::new(true, false);
    assert!(
        settle_hold(
            Some(&journal),
            || Ok(true),
            || launchd.stop(),
            || launchd.status()
        )
        .is_err()
    );
}

/// No journal (or an unreadable one): nothing to stop, but a loaded job still refuses.
#[test]
fn without_a_journal_a_loaded_job_still_refuses() {
    let launchd = Launchd::new(false, false);
    assert_eq!(
        settle_hold(None, || Ok(true), || launchd.stop(), || launchd.status()).unwrap(),
        InstallState::Absent
    );
    assert!(!launchd.stopped.get());
    let launchd = Launchd::new(true, true);
    assert!(settle_hold(None, || Ok(true), || launchd.stop(), || launchd.status()).is_err());
    assert!(!launchd.stopped.get());
}

/// A failed first start (#901 on the Mac): the job is stopped, and only a
/// launchd that shows it gone lets the join's undo move anything.
#[test]
fn a_failed_start_stops_the_job_and_shows_it_gone() {
    let launchd = Launchd::new(true, true);
    stop_job(|| launchd.stop(), || launchd.status()).unwrap();
    assert!(launchd.stopped.get());
}

/// A job still shown in any way, a failed stop or an unreadable answer is never taken for a
/// stopped job, and the error says the service stayed so `up` reports a partial install.
#[test]
fn a_job_not_shown_stopped_holds_the_install() {
    let launchd = Launchd::new(true, false);
    assert!(stop_job(|| launchd.stop(), || launchd.status()).is_err());
    for status in [
        Status {
            loaded: true,
            running: false,
            pid: None,
        },
        Status {
            loaded: false,
            running: true,
            pid: None,
        },
        Status {
            loaded: false,
            running: false,
            pid: Some(4242),
        },
    ] {
        assert!(stop_job(|| Ok(()), || Ok(status)).is_err());
    }
    let asked = Cell::new(false);
    assert!(
        stop_job(
            || Err(io::ErrorKind::PermissionDenied.into()),
            || {
                asked.set(true);
                Ok(Status {
                    loaded: false,
                    running: false,
                    pid: None,
                })
            },
        )
        .is_err()
    );
    assert!(!asked.get(), "a failed stop was followed by a look");
    assert!(stop_job(|| Ok(()), || Err(io::ErrorKind::PermissionDenied.into())).is_err());
    let held = io::Error::other(ServiceStillRunning(io::Error::other("still loaded")));
    assert!(service_still_running(&held));
    assert!(!service_still_running(&io::Error::other("still loaded")));
}

/// Power lost after the plist was published and before its record (#901 on the Mac):
/// the journal registered the plist as an intent before publishing it, so after a
/// reboot that loaded the job, recovery still finds the plist named, stops the job, and goes
/// on only once launchd shows it gone.
#[test]
fn a_plist_published_before_its_record_is_still_stopped() {
    let join = Join::new();
    let journal = join.journal(&install_up_to("plist-intent"));
    assert!(journal.records(Path::new(PLIST)));
    let launchd = Launchd::new(true, true);
    let state = settle_hold(
        Some(&journal),
        || Ok(true),
        || launchd.stop(),
        || launchd.status(),
    )
    .unwrap();
    assert_eq!(state, InstallState::Unfinished);
    assert!(
        launchd.stopped.get(),
        "the reboot-loaded job was not stopped"
    );
    let launchd = Launchd::new(true, false);
    assert!(
        settle_hold(
            Some(&journal),
            || Ok(true),
            || launchd.stop(),
            || launchd.status(),
        )
        .is_err(),
        "a job that stayed loaded was taken for stopped"
    );
}

/// A loaded job that no journal records as this build's (#901 on the Mac) is
/// never stopped: with no journal, or a journal that never named the plist, recovery stops
/// with [`UnrecordedJob`], which `up` turns into the `AgentRunning` refusal. A job `up` did
/// record and stop, still loaded after the stop, is the other error, never that one.
#[test]
fn a_loaded_job_no_journal_records_is_never_stopped() {
    let launchd = Launchd::new(true, true);
    let error = settle_hold(None, || Ok(true), || launchd.stop(), || launchd.status()).unwrap_err();
    assert!(unrecorded_job(&error));
    assert!(!launchd.stopped.get(), "a job with no record was stopped");

    let join = Join::new();
    let journal = join.journal(&install_up_to("receipt"));
    let launchd = Launchd::new(true, true);
    let error = settle_hold(
        Some(&journal),
        || Ok(true),
        || launchd.stop(),
        || launchd.status(),
    )
    .unwrap_err();
    assert!(unrecorded_job(&error));
    assert!(
        !launchd.stopped.get(),
        "a job the journal never named was stopped"
    );

    let journal = join.journal(&install_up_to("running"));
    let launchd = Launchd::new(true, false);
    let error = settle_hold(
        Some(&journal),
        || Ok(true),
        || launchd.stop(),
        || launchd.status(),
    )
    .unwrap_err();
    assert!(launchd.stopped.get());
    assert!(!unrecorded_job(&error));
}

/// The `AgentRunning` refusal names this build's launchd job, so the command it prints is one
/// that stops it (#901: a refusal names a way out that works).
#[test]
fn the_agent_running_step_names_this_builds_job() {
    let (_, next) = super::super::link_refusal_text(crate::up_link::LinkRefusal::AgentRunning);
    assert!(next.contains(&format!("system/{SERVICE_NAME},")), "{next}");
}

/// The `UnknownAgentUnit` refusal on a Mac points at the launchd job named above it
/// (`macos::manual`) and prints no command for it (D545); the refusals with printed commands
/// point at them (`MANUAL_STEPS_NEXT`).
#[test]
fn the_unknown_job_refusal_names_no_command() {
    use crate::up_link::LinkRefusal;
    let (text, next) = super::super::link_refusal_text(LinkRefusal::UnknownAgentUnit);
    assert!(text.contains("named above"), "{text}");
    assert!(
        !next.contains("sudo") && !next.contains("launchctl"),
        "{next}"
    );
    for refusal in [LinkRefusal::ForeignAgentFolder, LinkRefusal::AgentInstalled] {
        assert_eq!(
            super::super::link_refusal_text(refusal).1,
            super::super::MANUAL_STEPS_NEXT
        );
    }
}

/// The start-over refusal, the one system-mode refusal whose next step is an `up` command,
/// names `--system` on a Mac, in the generic text and with the server's address: a Mac's `up`
/// runs in user mode unless told otherwise, and this state belongs to the system install
/// (#901).
#[test]
fn system_refusals_on_a_mac_print_a_system_mode_command() {
    use crate::up_link::LinkRefusal;
    let refusal = LinkRefusal::StartOver;
    let (_, next) = super::super::link_refusal_text(refusal);
    assert!(
        next.contains("sudo infraternal up <address> --system --start-over"),
        "{next}"
    );
    let named =
        super::super::named_next(super::super::Failure::Link(refusal), "https://a.example/")
            .unwrap();
    assert!(
        named.contains("sudo infraternal up https://a.example --system --start-over"),
        "{named}"
    );
}

/// A start-over joins again as a new device, so its next step on a Mac is only the `up`
/// command, in the shared words: no step in Devices, which nothing can carry out (#901
/// G -r23, orch on #876). Every refusal a Mac prints about joining is checked to name no
/// Devices step.
#[test]
fn a_macs_start_over_names_no_step_in_devices() {
    use crate::up_link::LinkRefusal;
    let (text, next) = super::super::link_refusal_text(LinkRefusal::StartOver);
    assert_eq!(text, "This device couldn't finish joining.");
    assert_eq!(
        next,
        "To join it again as a new device, run sudo infraternal up <address> --system --start-over."
    );
    assert_eq!(
        super::super::named_next(
            super::super::Failure::Link(LinkRefusal::StartOver),
            "https://a.example/"
        )
        .unwrap(),
        "To join it again as a new device, run sudo infraternal up https://a.example --system --start-over."
    );
    for refusal in [
        LinkRefusal::NoTerminal,
        LinkRefusal::RelayedSession,
        LinkRefusal::AlreadyInRoster,
        LinkRefusal::StartOver,
        LinkRefusal::ForeignAgentFolder,
        LinkRefusal::AgentRunning,
        LinkRefusal::UnknownAgentUnit,
        LinkRefusal::AgentInstalled,
    ] {
        let (text, next) = super::super::link_refusal_text(refusal);
        for line in [text, next] {
            assert!(!line.contains("in Devices"), "{line}");
            assert!(!line.contains("server's Devices"), "{line}");
        }
    }
    assert!(!crate::up_link_helper::START_OVER_TEXT.contains("Devices"));
}

/// The root helper installs only the file it runs (#901 on the Mac): a file
/// swapped in at the source path between the lookup and the copy (here, after its identity
/// was taken) is refused, and the program itself is read through a handle checked to be it.
#[test]
fn a_source_swapped_between_the_lookup_and_the_copy_is_refused() {
    let scratch = Join::new();
    let source = scratch.0.join("infraternal");
    fs::write(&source, b"this build").unwrap();
    let held = fs::File::open(&source).unwrap();
    let found = set_aside::held_path(&held).unwrap();
    let metadata = held.metadata().unwrap();
    let image = (metadata.dev(), metadata.ino());
    let mut copy = Vec::new();
    io::Read::read_to_end(&mut open_image(&found, image).unwrap(), &mut copy).unwrap();
    assert_eq!(copy, b"this build");

    let other = scratch.0.join("other");
    fs::write(&other, b"someone else's").unwrap();
    fs::rename(&other, &found).unwrap();
    let error = open_image(&found, image).unwrap_err();
    assert!(error.to_string().contains("changed"), "{error}");
    assert!(set_aside::held_path(&held).is_err());
}

/// The way out a Mac prints when it won't run the program it was started from is the
/// installer line, in the words Linux uses, and never a copy of that program (#901);
/// a control character in the path is shown escaped.
#[test]
fn an_untrusted_program_is_replaced_from_the_installer() {
    assert_eq!(
        super::super::fresh_copy_step(),
        format!(
            "Get a fresh copy, which the installer checks, in a new folder only you can open. These commands stop at the first one that fails, and the last one runs up for you:\n\n  {} &&\n  {} &&\n  {}\n",
            super::manual::REINSTALL_COMMANDS[0],
            super::manual::REINSTALL_COMMANDS[1],
            super::manual::REINSTALL_COMMANDS[2]
        )
    );
    assert!(!super::super::fresh_copy_step().contains("cp "));
    assert_eq!(
        super::super::shown_path(std::path::Path::new("/a\nb/infraternal")),
        r"/a\nb/infraternal"
    );
}

/// Replacing the `LaunchDaemon` plist at a new inode or failing `existing()` keeps the
/// journal (`removed == false`) and reports the replaced path in `left` (#1075).
#[test]
fn rollback_entries_keeps_journal_on_renamed_plist_and_stat_error() {
    let dir = std::env::temp_dir().join(format!("ms-rb-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).unwrap();
    let plist = dir.join("agent.plist");
    fs::write(&plist, b"original").unwrap();
    let orig = fs::symlink_metadata(&plist).unwrap();
    let fresh = dir.join("fresh.plist");
    fs::write(&fresh, b"foreign").unwrap();
    fs::rename(&fresh, &plist).unwrap();

    let (removed, left) = super::rollback_entries(
        vec![super::Created {
            path: plist.clone(),
            identity: (orig.dev(), orig.ino()),
            recursive: false,
        }],
        &plist,
        || true,
    );
    assert!(!removed, "renamed foreign plist cleared the journal");
    assert_eq!(fs::read(&plist).unwrap(), b"foreign");
    assert_eq!(
        left,
        vec![format!(
            "Left {} because it belongs to another installation.\n→ Move {} aside, then run infraternal up again.",
            plist.display(),
            plist.display(),
        )]
    );

    if nix::unistd::geteuid().as_raw() != 0 {
        let locked = dir.join("locked");
        fs::create_dir(&locked).unwrap();
        let entry = locked.join("file");
        fs::write(&entry, b"ours").unwrap();
        let meta = fs::symlink_metadata(&entry).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let (stat_removed, stat_left) = super::rollback_entries(
            vec![super::Created {
                path: entry.clone(),
                identity: (meta.dev(), meta.ino()),
                recursive: false,
            }],
            &plist,
            || true,
        );
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!stat_removed, "stat error cleared the journal");
        assert!(
            stat_left
                .iter()
                .any(|line| line.contains(&entry.display().to_string())),
            "stat error did not name the kept path: {stat_left:?}"
        );
    }

    fs::remove_dir_all(&dir).unwrap();
}
