//! Unit checks for S4's file side (#211): installing a confirmed stage, keeping the
//! previous release, the `pending.json` phases, the D295 database restore, commit and
//! undo. The warm exec and health check are proven in the server and CLI crates.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::history::Kind;
use crate::update::{UpdateState, status_of};
use std::os::unix::fs::{DirBuilderExt, MetadataExt};

/// The image name used by these tests.
const IMAGE: &str = "infraternal-test-musl";
/// The running release (A).
const A: &str = "edge-20261115T000001Z";
/// The release being applied (B).
const B: &str = "edge-20261115T000002Z";

/// A private data folder under TMPDIR with a private `updates/`, removed on drop.
struct Data(PathBuf);
impl Data {
    /// Create `<tmp>/apply-<uuid>/updates/`, both 0700.
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("apply-{}", uuid::Uuid::new_v4()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path.join("updates"))
            .unwrap();
        Self(path)
    }
    /// `<data>/updates`.
    fn updates(&self) -> PathBuf {
        self.0.join("updates")
    }
    /// Plant a staged folder holding `bytes` as the image, as S3 leaves it.
    fn stage(&self, bytes: &[u8]) {
        let staged = self.updates().join("staged");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&staged)
            .unwrap();
        for (name, content) in [(IMAGE, bytes), ("VERSION", b"x\n".as_slice())] {
            write_file(&staged.join(name), content);
        }
    }
    /// The saved update state.
    fn state(&self) -> UpdateState {
        status_of(&self.updates(), "")
    }
    /// Write the marker as A would, in `phase`.
    fn mark(&self, phase: Phase) -> Pending {
        let pending = pending(phase);
        let lock = Locked::open(&self.updates()).unwrap();
        write_pending(&lock, &pending).unwrap();
        pending
    }
}
impl Data {
    /// The history as `(kind, version, detail)` triples, oldest first (J1130).
    fn history(&self) -> Vec<(crate::history::Kind, Option<String>, Option<String>)> {
        crate::history::read(&self.0)
            .into_iter()
            .map(|e| (e.kind, e.version, e.detail))
            .collect()
    }
}
impl Drop for Data {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write `bytes` as a private (0600) file.
fn write_file(path: &Path, bytes: &[u8]) {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

/// A marker for the A → B switch in `phase`; A's digest is "aa…", B's "bb…".
fn pending(phase: Phase) -> Pending {
    Pending {
        phase,
        from_version: A.into(),
        from_sha256: "aa".repeat(32),
        from_path: "/opt/a/infraternal".into(),
        to_version: B.into(),
        to_sha256: "bb".repeat(32),
        ca_warm: true,
        started: 1,
        reason: None,
        undo_attempts: 0,
        forward_audit: None,
        sessions: Vec::new(),
    }
}

/// One independent admission on a test audit row.
fn test_audit(row: i64) -> RestartAudit {
    RestartAudit {
        row,
        admission: uuid::Uuid::new_v4().simple().to_string(),
    }
}

/// Install renames `staged/` into `releases/<v>/`: the open verified file is the
/// installed inode, it becomes executable, and the folder stays locked.
#[test]
fn install_keeps_the_verified_inode_and_the_lock() {
    let data = Data::new();
    data.stage(b"image-b");
    let confirmed = Confirmed::for_test(B, &data.updates(), IMAGE);
    let switch = install(confirmed, IMAGE).unwrap();
    assert!(!data.updates().join("staged").exists());
    let installed = data.updates().join("releases").join(B).join(IMAGE);
    assert_eq!(switch.path(), installed);
    let (open, on_disk) = (
        switch.file().metadata().unwrap(),
        installed.metadata().unwrap(),
    );
    assert_eq!((open.dev(), open.ino()), (on_disk.dev(), on_disk.ino()));
    assert_eq!(on_disk.mode() & 0o777, 0o700);
    assert!(
        Locked::try_open(&data.updates()).is_err(),
        "the switch holds the folder lock"
    );
    assert_eq!(switch.digest().unwrap(), apply_digest(b"image-b"));
    drop(switch);
    assert!(Locked::try_open(&data.updates()).is_ok());
}

/// SHA-256 of `bytes` as hex, the way [`digest`] reports it.
fn apply_digest(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

/// The previous image is copied whole into `previous/`, replacing an older copy, and
/// its digest is returned; the database copy goes beside it.
#[test]
fn the_previous_release_is_kept_whole_with_its_digest() {
    let data = Data::new();
    let previous = data.updates().join("previous");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&previous)
        .unwrap();
    write_file(&previous.join("stale"), b"old");
    data.stage(b"image-b");
    let switch = install(Confirmed::for_test(B, &data.updates(), IMAGE), IMAGE).unwrap();
    let running = data.0.join("running");
    write_file(&running, &vec![7; 200_000]);
    let prepared = switch
        .prepare_previous(&File::open(&running).unwrap(), IMAGE, None)
        .unwrap();
    assert_eq!(prepared.sha256, apply_digest(&vec![7; 200_000]));
    assert_eq!(std::fs::read(previous.join("stale")).unwrap(), b"old");
    write_file(&prepared.database_copy(), b"database backup");
    switch.publish_previous(prepared).unwrap();
    assert_eq!(
        std::fs::read(previous.join(IMAGE)).unwrap(),
        vec![7; 200_000]
    );
    assert!(!previous.join("stale").exists());
    assert_eq!(
        std::fs::read(previous.join(DATABASE)).unwrap(),
        b"database backup"
    );
    switch.begin(&pending(Phase::Switching)).unwrap();
    assert_eq!(
        read_pending(&data.updates()),
        Some(pending(Phase::Switching))
    );
}

/// A marker write failure, refused handoff, or process loss before exec keeps the old copy.
#[test]
fn an_unaccepted_forward_switch_keeps_the_last_rollback_copy() {
    for boundary in [
        "marker write",
        "refused handoff",
        "before marker",
        "after marker",
    ] {
        let data = Data::new();
        let updates = data.updates();
        let previous = updates.join("previous");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&previous)
            .unwrap();
        write_file(&previous.join(IMAGE), b"old image");
        write_file(&previous.join(DATABASE), b"old database");
        {
            let lock = Locked::open(&updates).unwrap();
            write_from(&lock, "edge-20261114T000001Z", Path::new("/opt/old")).unwrap();
        }
        let old = rollback_plan(&data.0, A, IMAGE).unwrap();
        data.stage(b"image-b");
        let switch = install(Confirmed::for_test(B, &updates, IMAGE), IMAGE).unwrap();
        let prepared = switch
            .prepare_previous(&File::open(previous.join(IMAGE)).unwrap(), IMAGE, None)
            .unwrap();
        write_file(&prepared.database_copy(), b"new database");
        switch.publish_previous(prepared).unwrap();
        if boundary == "marker write" {
            std::os::unix::fs::symlink(Path::new("releases").join(B), updates.join("current"))
                .unwrap();
            std::fs::create_dir(updates.join("pending.json.tmp")).unwrap();
            assert!(switch.begin(&pending(Phase::Switching)).is_err());
            switch.abandon(A, "failed marker").unwrap();
        } else if boundary == "refused handoff" {
            switch.begin(&pending(Phase::Switching)).unwrap();
            switch.abandon(A, "refused").unwrap();
        } else {
            if boundary == "after marker" {
                switch.begin(&pending(Phase::Switching)).unwrap();
            }
            drop(switch);
            resume(&data.0, A, || Ok("aa".repeat(32))).unwrap();
        }
        Locked::open(&updates).unwrap().sweep().unwrap();
        assert_eq!(rollback_plan(&data.0, A, IMAGE), Some(old), "{boundary}");
        assert_eq!(
            std::fs::read(previous.join(DATABASE)).unwrap(),
            b"old database"
        );
    }
}

/// Simulate interruption between durable journal publication and each backup rename.
#[test]
fn unmarked_handoff_recovers_during_each_backup_rename() {
    for had_previous in [true, false] {
        for step in 0..=2 {
            let data = Data::new();
            let updates = data.updates();
            let previous = updates.join("previous");
            let held = updates.join(HELD_PREVIOUS);
            {
                let lock = Locked::open(&updates).unwrap();
                if had_previous {
                    std::fs::create_dir(&previous).unwrap();
                    write_file(&previous.join(DATABASE), b"old copy");
                }
                write_private_marker(
                    &lock,
                    HANDOFF,
                    &PreviousHandoff {
                        to_version: B.into(),
                        had_previous,
                    },
                    "fixture marker",
                )
                .unwrap();
                if had_previous && step >= 1 {
                    std::fs::rename(&previous, &held).unwrap();
                    lock.sync().unwrap();
                }
                if step == 2 {
                    std::fs::create_dir(&previous).unwrap();
                    write_file(&previous.join(DATABASE), b"uncommitted copy");
                    lock.sync().unwrap();
                }
            }
            assert_eq!(
                resume(&data.0, A, || panic!("no update marker")),
                Ok(Resume::Idle)
            );
            assert_eq!(previous.exists(), had_previous, "step {step}");
            if had_previous {
                assert_eq!(std::fs::read(previous.join(DATABASE)).unwrap(), b"old copy");
            }
            assert!(!held.exists());
            assert!(!updates.join(HANDOFF).exists());
        }
    }
}

/// A healthy commit can replay before the boot pointer, outcome, or backup cleanup is saved.
#[test]
fn committed_handoff_recovers_before_clearing_marker() {
    for (pointer_saved, outcome_saved, already_recovered_copy) in [
        (false, false, false),
        (true, false, false),
        (true, true, false),
        (true, true, true),
    ] {
        let data = Data::new();
        let updates = data.updates();
        let previous = updates.join("previous");
        std::fs::create_dir(&previous).unwrap();
        write_file(&previous.join(IMAGE), b"old image");
        data.stage(b"image-b");
        let switch = install(Confirmed::for_test(B, &updates, IMAGE), IMAGE).unwrap();
        let prepared = switch
            .prepare_previous(&File::open(previous.join(IMAGE)).unwrap(), IMAGE, None)
            .unwrap();
        write_file(&prepared.database_copy(), b"new database");
        switch.publish_previous(prepared).unwrap();
        let mut trial = pending(Phase::Commit);
        trial.forward_audit = Some(test_audit(41));
        switch.begin(&trial).unwrap();
        drop(switch);
        {
            let lock = Locked::open(&updates).unwrap();
            if pointer_saved {
                point_current(&lock, B).unwrap();
            }
            if outcome_saved {
                let mut state = status_of(&updates, B);
                state.applied = Some(record(B, APPLIED, None));
                lock.write_state(&state).unwrap();
            }
            if already_recovered_copy {
                recover_previous(&lock, Some(B)).unwrap();
            }
        }
        assert_eq!(
            resume(&data.0, B, || Ok("bb".repeat(32))),
            Ok(Resume::ForwardSettled {
                pending: trial,
                outcome: APPLIED,
            })
        );
        assert_eq!(
            std::fs::read(previous.join(DATABASE)).unwrap(),
            b"new database"
        );
        assert_eq!(
            std::fs::read_link(updates.join("current")).unwrap(),
            Path::new("releases").join(B)
        );
        assert_eq!(data.state().applied.unwrap().outcome, APPLIED);
        assert!(!updates.join(HELD_PREVIOUS).exists());
        let receipt = forward_receipts(&data.0).pop().unwrap();
        assert_eq!(receipt.outcome, ForwardOutcome::Applied);
        acknowledge_forward_receipt(&data.0, &receipt).unwrap();
        assert!(!updates.join(PENDING).exists());
    }
}

/// An interrupted audit write leaves the committed result available at the next start.
#[test]
fn a_manual_update_result_survives_a_second_restart() {
    let data = Data::new();
    let updates = data.updates();
    std::fs::create_dir_all(updates.join("releases").join(B)).unwrap();
    let mut trial = pending(Phase::Trial);
    trial.forward_audit = Some(test_audit(41));
    {
        let lock = Locked::open(&updates).unwrap();
        write_pending(&lock, &trial).unwrap();
    }
    commit(&data.0, &trial).unwrap();
    for _ in 0..2 {
        assert_eq!(
            resume(&data.0, B, || panic!("the switch already finished")),
            Ok(Resume::Idle)
        );
        assert_eq!(
            forward_receipts(&data.0).len(),
            1,
            "startup lost the audit result"
        );
    }
    let receipt = forward_receipts(&data.0).pop().unwrap();
    assert_eq!(receipt.audit.row, 41);
    assert_eq!(receipt.version, B);
    let other = ForwardReceipt {
        audit: test_audit(42),
        version: B.into(),
        outcome: ForwardOutcome::Applied,
    };
    acknowledge_forward_receipt(&data.0, &other).unwrap();
    assert_eq!(
        forward_receipts(&data.0).as_slice(),
        std::slice::from_ref(&receipt)
    );
    acknowledge_forward_receipt(&data.0, &receipt).unwrap();
    assert_eq!(
        resume(&data.0, B, || panic!("acknowledged")),
        Ok(Resume::Idle)
    );
}

/// An unacknowledged audit result never looks like a switch still in flight.
#[test]
fn a_terminal_receipt_allows_another_update_and_rollback() {
    let data = Data::new();
    let updates = data.updates();
    let releases = updates.join("releases");
    private_folder(&releases).unwrap();
    private_folder(&releases.join(B)).unwrap();
    let previous = updates.join("previous");
    std::fs::create_dir(&previous).unwrap();
    write_file(&previous.join(IMAGE), b"image-a");
    write_file(&previous.join(DATABASE), b"the previous database");
    let mut trial = pending(Phase::Trial);
    trial.forward_audit = Some(test_audit(41));
    {
        let lock = Locked::open(&updates).unwrap();
        write_from(&lock, A, &trial.from_path).unwrap();
        write_pending(&lock, &trial).unwrap();
    }
    commit(&data.0, &trial).unwrap();
    assert_eq!(
        (
            in_flight(&data.0),
            rollback_plan(&data.0, B, IMAGE).map(|plan| plan.to_version)
        ),
        (false, Some(A.into())),
        "the receipt must leave apply and rollback available before SQLite acknowledges it"
    );
    let undo = begin_manual_rollback(&data.0, IMAGE, B, &trial.to_sha256, |_, _| Ok(())).unwrap();
    assert_eq!(undo.sha256, apply_digest(b"image-a"));
    assert_eq!(forward_receipts(&data.0).len(), 1);
}

/// A completely separate switch can save its own receipt while the first awaits SQLite.
#[test]
fn a_later_switch_keeps_both_unacknowledged_receipts() {
    let data = Data::new();
    let updates = data.updates();
    for (audit_id, version) in [(41, B), (42, "edge-20261115T000003Z")] {
        std::fs::create_dir_all(updates.join("releases").join(version)).unwrap();
        let mut trial = pending(Phase::Trial);
        trial.to_version = version.into();
        trial.forward_audit = Some(test_audit(audit_id));
        {
            let lock = Locked::open(&updates).unwrap();
            write_pending(&lock, &trial).unwrap();
        }
        commit(&data.0, &trial).unwrap();
    }
    let mut receipts = forward_receipts(&data.0);
    receipts.sort_by_key(|receipt| receipt.audit.row);
    let identities: Vec<_> = receipts.iter().map(|receipt| receipt.audit.row).collect();
    assert_eq!(identities, [41, 42]);
    acknowledge_forward_receipt(&data.0, &receipts[0]).unwrap();
    assert_eq!(forward_receipts(&data.0), [receipts.pop().unwrap()]);
}

/// A restored database may reuse an audit row ID for the same release.
#[test]
fn an_old_receipt_cannot_skip_a_new_trial_after_database_restore() {
    let data = Data::new();
    let updates = data.updates();
    std::fs::create_dir_all(updates.join("releases").join(B)).unwrap();
    let mut first = pending(Phase::Trial);
    first.forward_audit = Some(test_audit(41));
    {
        let lock = Locked::open(&updates).unwrap();
        write_pending(&lock, &first).unwrap();
    }
    commit(&data.0, &first).unwrap();
    let mut second = pending(Phase::Switching);
    second.forward_audit = Some(test_audit(41));
    second.started += 1;
    {
        let lock = Locked::open(&updates).unwrap();
        write_pending(&lock, &second).unwrap();
    }
    second.phase = Phase::Trial;
    assert_eq!(
        resume(&data.0, B, || Ok("bb".repeat(32))),
        Ok(Resume::Trial(second))
    );
}

/// Startup can finish removing the active marker after the terminal receipt is already safe.
#[test]
fn restart_finishes_cleanup_without_replaying_the_switch() {
    for (phase, outcome, running) in [
        (Phase::Commit, ForwardOutcome::Applied, B),
        (Phase::Rollback, ForwardOutcome::Undone, A),
    ] {
        let data = Data::new();
        let updates = data.updates();
        let mut trial = pending(phase);
        trial.forward_audit = Some(test_audit(41));
        let receipt = ForwardReceipt {
            audit: trial.forward_audit.clone().unwrap(),
            version: B.into(),
            outcome,
        };
        {
            let lock = Locked::open(&updates).unwrap();
            write_pending(&lock, &trial).unwrap();
            point_current(&lock, running).unwrap();
            let name = forward_receipt_name(&receipt.audit).unwrap();
            write_private_marker(&lock, &name, &receipt, "test receipt").unwrap();
        }
        assert!(acknowledge_forward_receipt(&data.0, &receipt).is_err());
        assert_eq!(
            resume(&data.0, running, || panic!(
                "the terminal receipt proves the switch finished"
            )),
            Ok(Resume::ForwardSettled {
                pending: trial,
                outcome: outcome.as_str(),
            })
        );
        assert!(!in_flight(&data.0));
        assert_eq!(
            forward_receipts(&data.0).as_slice(),
            std::slice::from_ref(&receipt)
        );
        acknowledge_forward_receipt(&data.0, &receipt).unwrap();
    }
}

/// A failed restart also leaves a terminal result and never replays rollback after settlement.
#[test]
fn a_failed_manual_update_result_survives_a_second_restart() {
    let data = Data::new();
    let mut switching = pending(Phase::Switching);
    switching.forward_audit = Some(test_audit(41));
    {
        let lock = Locked::open(&data.updates()).unwrap();
        write_pending(&lock, &switching).unwrap();
    }
    resume(&data.0, A, || Ok("aa".repeat(32))).unwrap();
    resume(&data.0, A, || panic!("already settled")).unwrap();
    let receipt = forward_receipts(&data.0).pop().unwrap();
    assert_eq!(receipt.outcome, ForwardOutcome::Undone);
    acknowledge_forward_receipt(&data.0, &receipt).unwrap();
    assert_eq!(forward_receipts(&data.0), []);
}

/// Without a marker a start is idle and never hashes its own image.
#[test]
fn a_normal_start_is_idle_and_hashes_nothing() {
    let data = Data::new();
    assert_eq!(
        resume(&data.0, A, || panic!("no marker, no hashing")),
        Ok(Resume::Idle)
    );
}

/// Startup waits for the updater to release the folder before repairing the CLI.
#[tokio::test]
async fn cli_repair_waits_for_the_startup_update_lock() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let data = Data::new();
    let updates = data.updates();
    let release = updates.join("releases").join(B);
    std::fs::create_dir_all(&release).unwrap();
    let image = release.join(IMAGE);
    write_file(&image, b"running release");
    let lock = Locked::open(&updates).unwrap();
    point_current(&lock, B).unwrap();
    let published = std::sync::Arc::new(AtomicBool::new(false));
    let publish = {
        let published = published.clone();
        move || published.store(true, Ordering::Relaxed)
    };
    let repair = with_running_boot_image(&data.0, B, IMAGE, &image, publish);
    tokio::pin!(repair);
    let completed_while_locked = tokio::select! {
        biased;
        result = &mut repair => {
            result.unwrap();
            true
        },
        () = tokio::task::yield_now() => false,
    };
    drop(lock);
    if !completed_while_locked {
        repair.await.unwrap();
    }
    assert_eq!(
        (completed_while_locked, published.load(Ordering::Relaxed)),
        (false, true)
    );
}

/// B's side: a fresh switch becomes a trial; a second start mid-trial is a failed trial;
/// a start after its own undo exec failed retries the undo a bounded number of times,
/// then keeps serving with the marker left for A's next cold start.
#[test]
fn the_new_release_moves_to_trial_and_a_restart_fails_it() {
    let data = Data::new();
    data.mark(Phase::Switching);
    let own = || Ok("bb".repeat(32));
    let Ok(Resume::Trial(trial)) = resume(&data.0, B, own) else {
        panic!("B starts its trial");
    };
    assert_eq!((trial.phase, trial.reason), (Phase::Trial, None));
    assert_eq!(read_pending(&data.updates()).unwrap().phase, Phase::Trial);
    let Ok(Resume::Trial(again)) = resume(&data.0, B, own) else {
        panic!("B restarted mid-trial");
    };
    assert_eq!(again.reason.as_deref(), Some(STOPPED_IN_TRIAL));
    let mut marker = data.mark(Phase::Rollback);
    marker.reason = Some(UNHEALTHY.into());
    write_pending(&Locked::open(&data.updates()).unwrap(), &marker).unwrap();
    for attempt in 1..=MAX_UNDO_ATTEMPTS {
        let Ok(Resume::Trial(retry)) = resume(&data.0, B, own) else {
            panic!("B retries its undo");
        };
        assert_eq!(
            (retry.undo_attempts, retry.reason.as_deref()),
            (attempt, Some(UNHEALTHY))
        );
    }
    assert_eq!(resume(&data.0, B, own), Ok(Resume::Finished(UNDO_FAILED)));
    assert_eq!(
        read_pending(&data.updates()).unwrap().phase,
        Phase::Rollback
    );
}

/// A's side after B ran: the database copy replaces the database (old WAL and SHM
/// files removed), B is paused and the undo is recorded, and the marker and B's
/// install are gone. `previous/` is kept.
#[test]
fn the_previous_release_restores_the_database_after_a_failed_trial() {
    for (phase, reason, expected) in [
        (Phase::Trial, None, STOPPED_IN_TRIAL),
        (Phase::Rollback, Some(UNHEALTHY), UNHEALTHY),
        (Phase::Rollback, Some(TIMED_OUT), TIMED_OUT),
        (Phase::Rollback, Some(FAILED_TO_START), FAILED_TO_START),
        (Phase::Rollback, Some(SESSIONS_MISSING), SESSIONS_MISSING),
        // A marker is a file: an unknown reason is never copied into the state.
        (Phase::Rollback, Some("made up"), STOPPED_IN_TRIAL),
    ] {
        let data = Data::new();
        write_file(&data.0.join(DATABASE), b"written-by-b");
        write_file(&data.0.join(format!("{DATABASE}-wal")), b"b-wal");
        write_file(&data.0.join(format!("{DATABASE}-shm")), b"b-shm");
        let previous = data.updates().join("previous");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&previous)
            .unwrap();
        write_file(&previous.join(DATABASE), b"a-copy");
        let release = data.updates().join("releases").join(B);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&release)
            .unwrap();
        let mut marker = data.mark(phase);
        marker.reason = reason.map(str::to_owned);
        write_pending(&Locked::open(&data.updates()).unwrap(), &marker).unwrap();
        assert_eq!(
            resume(&data.0, A, || Ok("aa".repeat(32))),
            Ok(Resume::Finished(UNDONE))
        );
        assert_eq!(std::fs::read(data.0.join(DATABASE)).unwrap(), b"a-copy");
        assert_eq!(
            std::fs::metadata(data.0.join(DATABASE)).unwrap().mode() & 0o777,
            0o600
        );
        assert!(!data.0.join(format!("{DATABASE}-wal")).exists());
        assert!(!data.0.join(format!("{DATABASE}-shm")).exists());
        assert!(previous.join(DATABASE).exists(), "the copy is kept");
        assert!(!release.exists());
        assert!(!data.updates().join(PENDING).exists());
        let state = data.state();
        assert_eq!(state.paused.as_deref(), Some(B));
        let applied = state.applied.unwrap();
        assert_eq!(
            (applied.version.as_str(), applied.outcome.as_str()),
            (B, UNDONE)
        );
        assert_eq!(applied.reason.as_deref(), Some(expected));
        // One entry for the switch, with the reason (J1130).
        assert_eq!(
            data.history(),
            [(Kind::RolledBack, Some(B.into()), Some(expected.into()))]
        );
    }
}

/// A's side when B's exec failed (B never ran): the database is left alone, B is paused.
#[test]
fn a_new_release_that_never_started_leaves_the_database_alone() {
    let data = Data::new();
    write_file(&data.0.join(DATABASE), b"a-live");
    data.mark(Phase::Switching);
    assert_eq!(
        resume(&data.0, A, || Ok("aa".repeat(32))),
        Ok(Resume::Finished(UNDONE))
    );
    assert_eq!(std::fs::read(data.0.join(DATABASE)).unwrap(), b"a-live");
    let state = data.state();
    assert_eq!(state.paused.as_deref(), Some(B));
    assert_eq!(
        state.applied.unwrap().reason.as_deref(),
        Some(DID_NOT_START)
    );
    assert_eq!(
        data.history(),
        [(Kind::RolledBack, Some(B.into()), Some(DID_NOT_START.into()))]
    );
}

/// J1180 F5: the caller's step runs only when a restore happens, and sees B's database
/// as `live` and the flushed copy as `restored`, so what it writes into the copy lands
/// with the swap in one rename. A trial that starts or an exec that failed before B ran
/// never calls it (the database stays unopened, J1085).
#[test]
fn the_restore_hands_both_databases_to_the_caller_before_the_swap() {
    let data = Data::new();
    write_file(&data.0.join(DATABASE), b"written-by-b");
    let previous = data.updates().join("previous");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&previous)
        .unwrap();
    write_file(&previous.join(DATABASE), b"a-copy");
    data.mark(Phase::Trial);
    let mut seen = None;
    assert_eq!(
        resume_with(
            &data.0,
            A,
            || Ok("aa".repeat(32)),
            |live, restored| {
                seen = Some((
                    std::fs::read(live).unwrap(),
                    std::fs::read(restored).unwrap(),
                ));
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(restored)
                    .unwrap()
                    .write_all(b"+floor")
                    .unwrap();
            }
        ),
        Ok(Resume::Finished(UNDONE))
    );
    assert_eq!(
        seen,
        Some((b"written-by-b".to_vec(), b"a-copy".to_vec())),
        "the step runs before the swap"
    );
    assert_eq!(
        std::fs::read(data.0.join(DATABASE)).unwrap(),
        b"a-copy+floor"
    );

    // No restore, no call: B never started, and a trial begins.
    let data = Data::new();
    data.mark(Phase::Switching);
    let _ = resume_with(
        &data.0,
        A,
        || Ok("aa".repeat(32)),
        |_, _| panic!("B never ran, so nothing is restored"),
    );
    let data = Data::new();
    data.mark(Phase::Switching);
    assert!(matches!(
        resume_with(
            &data.0,
            B,
            || Ok("bb".repeat(32)),
            |_, _| { panic!("a trial never restores") }
        ),
        Ok(Resume::Trial(_))
    ));
}

/// A marker naming neither side (another binary was deployed by hand) is dropped
/// without touching the database.
#[test]
fn a_marker_from_another_binary_is_dropped() {
    let data = Data::new();
    write_file(&data.0.join(DATABASE), b"live");
    data.mark(Phase::Trial);
    assert_eq!(
        resume(&data.0, A, || Ok("cc".repeat(32))),
        Ok(Resume::Finished(NOT_APPLIED))
    );
    assert_eq!(std::fs::read(data.0.join(DATABASE)).unwrap(), b"live");
    assert!(!data.updates().join(PENDING).exists());
    let state = data.state();
    assert_eq!(state.paused, None);
    assert_eq!(state.applied.unwrap().reason.as_deref(), Some(INTERRUPTED));
    assert_eq!(
        data.history(),
        [(Kind::Failed, Some(B.into()), Some(INTERRUPTED.into()))]
    );
}

/// A commit points `current` at B, retains recent releases and the undo target (#580),
/// keeps `previous/`, removes the marker and unpauses B; a marker changed under it
/// refuses the commit.
#[test]
fn commit_moves_the_boot_pointer_only_for_the_running_trial() {
    let data = Data::new();
    for version in [A, B] {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(data.updates().join("releases").join(version))
            .unwrap();
    }
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(data.updates().join("previous"))
        .unwrap();
    let lock = Locked::open(&data.updates()).unwrap();
    lock.write_state(&UpdateState {
        paused: Some(B.into()),
        ..UpdateState::default()
    })
    .unwrap();
    drop(lock);
    let trial = data.mark(Phase::Trial);
    let mut other = trial.clone();
    other.to_sha256 = "cc".repeat(32);
    assert!(commit(&data.0, &other).is_err());
    commit(&data.0, &trial).unwrap();
    assert_eq!(
        std::fs::read_link(data.updates().join("current")).unwrap(),
        Path::new("releases").join(B)
    );
    // A is both within the newest 3 releases and the D295 undo target, so it stays (#580).
    assert!(data.updates().join("releases").join(A).exists());
    assert!(data.updates().join("previous").exists());
    assert!(!data.updates().join(PENDING).exists());
    let state = data.state();
    assert_eq!(state.applied.unwrap().outcome, APPLIED);
    assert_eq!(state.paused, None);
    assert_eq!(data.history(), [(Kind::Applied, Some(B.into()), None)]);
}

/// The warm restart into B (switching, then trial) writes no outcome; only the commit does,
/// once, and a later unrelated state write does not repeat it (J1130).
#[test]
fn a_committed_switch_is_recorded_once_across_the_warm_restart() {
    let data = Data::new();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(data.updates().join("releases").join(B))
        .unwrap();
    data.mark(Phase::Switching);
    let Ok(Resume::Trial(trial)) = resume(&data.0, B, || Ok("bb".repeat(32))) else {
        panic!("B should start its trial");
    };
    assert!(data.history().is_empty(), "nothing is decided yet");
    commit(&data.0, &trial).unwrap();
    let lock = Locked::open(&data.updates()).unwrap();
    lock.write_state(&data.state()).unwrap();
    assert_eq!(data.history(), [(Kind::Applied, Some(B.into()), None)]);
}

/// A failed trial marks the rollback with its reason and returns A's kept image, digest
/// and argv[0].
#[test]
fn a_rollback_names_the_kept_image_and_its_digest() {
    let data = Data::new();
    let trial = data.mark(Phase::Trial);
    let undo = begin_rollback(&data.0, &trial, IMAGE, UNHEALTHY).unwrap();
    assert_eq!(undo.image, data.updates().join("previous").join(IMAGE));
    assert_eq!(undo.sha256, "aa".repeat(32));
    assert_eq!(undo.path, Path::new("/opt/a/infraternal"));
    let saved = read_pending(&data.updates()).unwrap();
    assert_eq!(
        (saved.phase, saved.reason.as_deref()),
        (Phase::Rollback, Some(UNHEALTHY))
    );
}

/// Abandoning before the exec removes the marker and the install and records why.
#[test]
fn an_abandoned_switch_changes_nothing_that_ran() {
    let data = Data::new();
    data.stage(b"image-b");
    let switch = install(Confirmed::for_test(B, &data.updates(), IMAGE), IMAGE).unwrap();
    switch.begin(&pending(Phase::Switching)).unwrap();
    switch.abandon(A, "refused").unwrap();
    assert!(!data.updates().join(PENDING).exists());
    assert!(!data.updates().join("releases").join(B).exists());
    let applied = data.state().applied.unwrap();
    assert_eq!(
        (applied.outcome.as_str(), applied.reason.as_deref()),
        (NOT_APPLIED, Some("refused"))
    );
    assert_eq!(
        data.history(),
        [(Kind::Failed, Some(B.into()), Some("refused".into()))]
    );
}

/// A marker with a version that is not a release name is ignored (it would become a
/// folder name), and a start then removes it as idle.
#[test]
fn a_marker_with_a_bad_version_is_ignored() {
    let data = Data::new();
    let mut bad = data.mark(Phase::Switching);
    bad.to_version = "../escape".into();
    write_pending(&Locked::open(&data.updates()).unwrap(), &bad).unwrap();
    assert_eq!(read_pending(&data.updates()), None);
    assert_eq!(
        resume(&data.0, A, || panic!("ignored before hashing")),
        Ok(Resume::Idle)
    );
    assert!(!data.updates().join(PENDING).exists());
}

/// A copy that cannot be restored (here: not private) never leaves B eligible: B is
/// paused and recorded, the marker stays, and the next start, once the copy is usable,
/// finishes the undo. Found on the root proof (#211 S4): `VACUUM INTO` wrote 0644.
#[test]
fn a_failed_restore_pauses_the_new_release_and_retries_at_the_next_start() {
    use std::os::unix::fs::PermissionsExt;
    let data = Data::new();
    write_file(&data.0.join(DATABASE), b"written-by-b");
    let previous = data.updates().join("previous");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&previous)
        .unwrap();
    write_file(&previous.join(DATABASE), b"a-copy");
    std::fs::set_permissions(
        previous.join(DATABASE),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    data.mark(Phase::Trial);
    assert!(in_flight(&data.0));
    assert!(resume(&data.0, A, || Ok("aa".repeat(32))).is_err());
    let state = data.state();
    assert_eq!(state.paused.as_deref(), Some(B));
    assert_eq!(
        state.applied.unwrap().reason.as_deref(),
        Some(RESTORE_PENDING)
    );
    assert!(in_flight(&data.0), "the marker stays for the retry");
    assert!(
        data.history().is_empty(),
        "the interim note is not a record"
    );
    assert_eq!(
        std::fs::read(data.0.join(DATABASE)).unwrap(),
        b"written-by-b"
    );
    std::fs::set_permissions(
        previous.join(DATABASE),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        resume(&data.0, A, || Ok("aa".repeat(32))),
        Ok(Resume::Finished(UNDONE))
    );
    assert_eq!(std::fs::read(data.0.join(DATABASE)).unwrap(), b"a-copy");
    assert!(!in_flight(&data.0));
    assert_eq!(
        data.history(),
        [(
            Kind::RolledBack,
            Some(B.into()),
            Some(STOPPED_IN_TRIAL.into())
        )]
    );
}

/// J1085 finding 2 (its experiment 2): once the previous release has served on the
/// un-restored database, a later start never restores the old copy over what was
/// written since. Serving settles the marker instead and records why.
#[test]
fn a_release_that_served_unrestored_never_restores_a_stale_copy_later() {
    use std::os::unix::fs::PermissionsExt;
    let data = Data::new();
    write_file(&data.0.join(DATABASE), b"written-by-b");
    let previous = data.updates().join("previous");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&previous)
        .unwrap();
    write_file(&previous.join(DATABASE), b"a-copy");
    // The restore fails once (the copy is not private), and A starts anyway.
    std::fs::set_permissions(
        previous.join(DATABASE),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    data.mark(Phase::Rollback);
    assert!(resume(&data.0, A, || Ok("aa".repeat(32))).is_err());
    // A serves, and its users write to the database it has.
    assert_eq!(
        settle_served(&data.0, A, || Ok("aa".repeat(32))),
        Ok(Some(NOT_RESTORED))
    );
    std::fs::write(data.0.join(DATABASE), b"written-by-a-later").unwrap();
    let state = data.state();
    assert_eq!(state.paused.as_deref(), Some(B));
    assert_eq!(state.applied.unwrap().reason.as_deref(), Some(NOT_RESTORED));
    assert!(!in_flight(&data.0), "the marker is settled");
    assert_eq!(
        data.history(),
        [(Kind::RolledBack, Some(B.into()), Some(NOT_RESTORED.into()))]
    );
    // Days later the copy is readable again; the next start must leave the data alone.
    std::fs::set_permissions(
        previous.join(DATABASE),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(resume(&data.0, A, || Ok("aa".repeat(32))), Ok(Resume::Idle));
    assert_eq!(
        std::fs::read(data.0.join(DATABASE)).unwrap(),
        b"written-by-a-later"
    );
}

/// J1085 finding 2, the other way in: B gave up undoing itself and serves; its
/// marker is settled as undo-failed, so the previous release's next start restores
/// nothing.
#[test]
fn a_new_release_that_gave_up_its_undo_settles_the_marker_when_it_serves() {
    let data = Data::new();
    let mut marker = pending(Phase::Rollback);
    marker.undo_attempts = MAX_UNDO_ATTEMPTS;
    let lock = Locked::open(&data.updates()).unwrap();
    write_pending(&lock, &marker).unwrap();
    drop(lock);
    assert_eq!(
        resume(&data.0, B, || Ok("bb".repeat(32))),
        Ok(Resume::Finished(UNDO_FAILED))
    );
    assert_eq!(
        settle_served(&data.0, B, || Ok("bb".repeat(32))),
        Ok(Some(UNDO_FAILED))
    );
    assert!(!in_flight(&data.0));
    // Nothing is left to settle on the next start.
    assert_eq!(settle_served(&data.0, B, || Ok("bb".repeat(32))), Ok(None));
    assert_eq!(
        data.history(),
        [(Kind::Failed, Some(B.into()), Some(UNDO_FAILED.into()))]
    );
}

/// J1085 finding 3 (its experiment 3): a new release that cannot record its trial
/// (here `pending.json.tmp` is blocked by a folder, as a full or failing disk would)
/// gets `TRIAL_NOT_RECORDED`, so its startup stays off the database.
#[test]
fn a_new_release_that_cannot_record_its_trial_is_told_so() {
    let data = Data::new();
    data.mark(Phase::Switching);
    let blocker = data.updates().join("pending.json.tmp");
    std::fs::create_dir(&blocker).unwrap();
    std::fs::write(blocker.join("x"), b"x").unwrap();
    assert_eq!(
        resume(&data.0, B, || Ok("bb".repeat(32))),
        Err(TRIAL_NOT_RECORDED)
    );
    assert_eq!(
        read_pending(&data.updates()).unwrap().phase,
        Phase::Switching,
        "the marker still says B never ran, so A keeps its database"
    );
}

/// A data folder as it is after a committed update A → B: `previous/` holds A's image, its database copy and
/// `from.json`, `releases/<B>/` the running image, and `current` points at B.
fn committed(data: &Data) {
    let updates = data.updates();
    let previous = updates.join("previous");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&previous)
        .unwrap();
    write_file(&previous.join(IMAGE), b"image-a");
    write_file(&previous.join(DATABASE), b"a-copy");
    write_file(
        &previous.join(FROM),
        format!(r#"{{"version":"{A}","path":"/opt/a/infraternal"}}"#).as_bytes(),
    );
    let release = updates.join("releases").join(B);
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&release)
        .unwrap();
    write_file(&release.join(IMAGE), b"image-b");
    std::os::unix::fs::symlink(Path::new("releases").join(B), updates.join("current")).unwrap();
    write_file(&data.0.join(DATABASE), b"written-since-the-update");
}

/// The owner's roll back (#211 S5): the plan names the previous version and when its copy was taken; beginning
/// it marks phase rollback with the manual reason, moves the boot pointer to the kept image, and the previous
/// release then restores the copy, records the update as undone for that reason and pauses B.
#[test]
fn a_manual_rollback_goes_through_the_same_undo_as_a_failed_trial() {
    let data = Data::new();
    committed(&data);
    let plan = rollback_plan(&data.0, B, IMAGE).unwrap();
    assert_eq!(plan.to_version, A);
    assert!(plan.copy_taken_at > 0);
    assert_eq!(
        rollback_plan(&data.0, A, IMAGE),
        None,
        "the kept version is the running one"
    );
    let undo = begin_manual_rollback(&data.0, IMAGE, B, &"bb".repeat(32), |_, _| Ok(())).unwrap();
    assert_eq!(undo.path, Path::new("/opt/a/infraternal"));
    assert_eq!(undo.sha256, apply_digest(b"image-a"));
    assert!(in_flight(&data.0));
    assert_eq!(
        rollback_plan(&data.0, B, IMAGE),
        None,
        "nothing more to start while one is in flight"
    );
    // The boot pointer already names A, through a hard link that a later `previous/` replacement cannot break.
    assert_eq!(
        std::fs::read_link(data.updates().join("current")).unwrap(),
        Path::new("releases").join(A)
    );
    assert_eq!(
        std::fs::read(data.updates().join("current").join(IMAGE)).unwrap(),
        b"image-a"
    );
    // A starts: it restores the copy, drops B and pauses it.
    assert_eq!(
        resume(&data.0, A, || Ok(apply_digest(b"image-a"))),
        Ok(Resume::Finished(UNDONE))
    );
    assert_eq!(std::fs::read(data.0.join(DATABASE)).unwrap(), b"a-copy");
    assert!(!data.updates().join("releases").join(B).exists());
    let state = data.state();
    assert_eq!(state.paused.as_deref(), Some(B));
    assert_eq!(state.applied.unwrap().reason.as_deref(), Some(MANUAL));
    assert_eq!(
        data.history(),
        [(Kind::RolledBack, Some(B.into()), Some(MANUAL.into()))]
    );
}

/// Lost authority during rollback preparation leaves the boot pointer and marker alone.
#[test]
fn manual_rollback_rechecks_after_preparing_the_release() {
    let data = Data::new();
    committed(&data);
    let mut checks = 0;
    let undo = begin_manual_rollback(&data.0, IMAGE, B, &"bb".repeat(32), |previous, _| {
        assert_eq!(previous, A);
        checks += 1;
        if checks == 1 {
            Ok(())
        } else {
            Err("not permitted")
        }
    });
    assert_eq!(undo, Err("not permitted"));
    assert_eq!(checks, 2);
    assert!(!in_flight(&data.0));
    assert_eq!(
        std::fs::read_link(data.updates().join("current")).unwrap(),
        Path::new("releases").join(B)
    );
}

/// A refused exec puts everything back: no marker, the boot pointer on the running version, the database untouched.
#[test]
fn a_refused_manual_rollback_leaves_the_running_release_in_place() {
    let data = Data::new();
    committed(&data);
    begin_manual_rollback(&data.0, IMAGE, B, &"bb".repeat(32), |_, _| Ok(())).unwrap();
    cancel_manual_rollback(&data.0, B).unwrap();
    assert!(!in_flight(&data.0));
    assert_eq!(
        std::fs::read_link(data.updates().join("current")).unwrap(),
        Path::new("releases").join(B)
    );
    assert_eq!(
        std::fs::read(data.0.join(DATABASE)).unwrap(),
        b"written-since-the-update"
    );
}

/// With nothing kept, or an unreadable record, there is nothing to go back to and nothing is changed.
#[test]
fn there_is_nothing_to_roll_back_to_without_a_kept_release() {
    let data = Data::new();
    assert_eq!(rollback_plan(&data.0, B, IMAGE), None);
    assert!(begin_manual_rollback(&data.0, IMAGE, B, &"bb".repeat(32), |_, _| Ok(())).is_err());
    assert!(!in_flight(&data.0));
    committed(&data);
    std::fs::remove_file(data.updates().join("previous").join(FROM)).unwrap();
    assert_eq!(rollback_plan(&data.0, B, IMAGE), None);
}

/// This process's effective uid, standing in for root in root's release folder.
fn me() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// Root's release folder for these tests: `<data>/root-releases` (0755, this account's),
/// recording `installed`, with an image for each of A and B. Returns the helper over it.
fn root_releases(data: &Data, installed: &Installed) -> Helper {
    use std::os::unix::fs::PermissionsExt;
    let releases = data.0.join("root-releases");
    std::fs::DirBuilder::new()
        .mode(0o755)
        .create(&releases)
        .unwrap();
    for (version, bytes) in [(A, b"image-a".as_slice()), (B, b"image-b".as_slice())] {
        let folder = releases.join(version);
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&folder)
            .unwrap();
        std::fs::write(folder.join(IMAGE), bytes).unwrap();
        std::fs::set_permissions(folder.join(IMAGE), std::fs::Permissions::from_mode(0o755))
            .unwrap();
    }
    let folder = File::open(&releases).unwrap();
    crate::installed::write_json(&folder, crate::installed::INSTALLED_FILE, installed).unwrap();
    Helper::new(releases, data.updates(), me())
}

/// Root's record with `current`, `previous` and `trial`, on the edge channel.
fn record_of(current: &str, previous: Option<&str>, trial: Option<&str>) -> Installed {
    Installed {
        current: current.to_owned(),
        previous: previous.map(str::to_owned),
        trial: trial.map(str::to_owned),
        channel: "edge".to_owned(),
    }
}

/// A stand-in for root's release helper: once the next request lands in `updates/`, it
/// removes it, applies `change` to root's record and answers `outcome`, as the real
/// helper does in that order. The watch is set before this returns, so a request that
/// lands at once is still seen; the thread waits on inotify, never on a clock.
#[cfg(target_os = "linux")]
fn answer_next_request(
    helper: &Helper,
    updates: PathBuf,
    outcome: crate::installed::Verdict,
    change: impl FnOnce(&mut Installed) + Send + 'static,
) -> std::thread::JoinHandle<crate::installed::Request> {
    use crate::installed::{
        Answer, INSTALLED_FILE, REQUEST_FILE, RESULT_FILE, Request, read_installed, write_json,
    };
    use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
    let inotify = Inotify::init(InitFlags::IN_CLOEXEC).unwrap();
    inotify
        .add_watch(updates.as_path(), AddWatchFlags::IN_MOVED_TO)
        .unwrap();
    let releases = helper.releases().to_owned();
    let owner = helper.owner();
    std::thread::spawn(move || {
        let path = updates.join(REQUEST_FILE);
        while !path.exists() {
            // Blocks until the next rename into `updates/`.
            inotify.read_events().unwrap();
        }
        let request = Request::parse(&std::fs::read(&path).unwrap()).unwrap();
        std::fs::remove_file(&path).unwrap();
        let folder = File::open(&releases).unwrap();
        let mut installed = read_installed(&folder, owner).unwrap().unwrap();
        change(&mut installed);
        write_json(&folder, INSTALLED_FILE, &installed).unwrap();
        let answer = Answer {
            id: request.id.clone(),
            outcome,
            error: None,
        };
        write_json(&folder, RESULT_FILE, &answer).unwrap();
        request
    })
}

/// A trial root records is an orphan only when no switch here is trying it and it is not
/// the release that runs (plan r4 G6).
#[test]
fn orphan_trial_is_a_trial_no_switch_here_is_trying() {
    let data = Data::new();
    let trial = record_of(A, None, Some(B));
    assert_eq!(orphan_trial(&data.0, A, &trial), Some(B.to_owned()));
    // B itself on trial is never its own orphan.
    assert_eq!(orphan_trial(&data.0, B, &trial), None);
    // No trial, nothing to drop.
    assert_eq!(orphan_trial(&data.0, A, &record_of(A, None, None)), None);
    // A switch under way owns the trial.
    data.mark(Phase::Switching);
    assert_eq!(orphan_trial(&data.0, A, &trial), None);
}

/// After a crash left root's trial behind, the reconcile asks root's helper to abort it
/// and returns it; root's record then has no trial.
#[cfg(target_os = "linux")]
#[test]
fn orphan_trial_reconcile_asks_the_helper_to_abort() {
    let data = Data::new();
    let helper = root_releases(&data, &record_of(A, None, Some(B)));
    let fake = answer_next_request(
        &helper,
        data.updates(),
        crate::installed::Verdict::Done,
        |installed| installed.trial = None,
    );
    assert_eq!(
        reconcile_orphan_trial(&data.0, A, &helper),
        Ok(Some(B.to_owned()))
    );
    let request = fake.join().unwrap();
    assert_eq!(request.op, Op::Abort);
    assert_eq!(request.version, B);
    assert_eq!(helper.installed().unwrap().unwrap().trial, None);
}

/// With a switch in flight the reconcile leaves root's trial alone and sends nothing:
/// no request file appears.
#[test]
fn orphan_trial_left_alone_while_a_switch_is_in_flight() {
    let data = Data::new();
    let helper = root_releases(&data, &record_of(A, None, Some(B)));
    data.mark(Phase::Switching);
    assert_eq!(reconcile_orphan_trial(&data.0, A, &helper), Ok(None));
    assert!(!data.updates().join("request").exists());
}

/// Plant what B keeps after a helper-installed switch from A: `previous/` with only the
/// database copy and `from.json` naming A (plan r4 G6).
fn kept_previous(data: &Data) {
    let lock = Locked::open(&data.updates()).unwrap();
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(data.updates().join("previous"))
        .unwrap();
    write_file(
        &data.updates().join("previous").join(DATABASE),
        b"database copy",
    );
    write_from(
        &lock,
        A,
        Path::new("/var/lib/infraternal/releases/current/infraternal"),
    )
    .unwrap();
}

/// The server's half of root's roll back marks the switch back to root's image of A,
/// and a cancel removes the mark again (plan r5 H3, r7 J1).
#[test]
fn root_rollback_marks_the_switch_back_to_roots_image() {
    let data = Data::new();
    let helper = root_releases(&data, &record_of(B, Some(A), None));
    kept_previous(&data);
    let own = "bb".repeat(32);
    let prepared = begin_root_rollback(&data.0, IMAGE, B, &own, &helper).unwrap();
    assert_eq!(prepared.to_version(), A);
    let pending = read_pending(&data.updates()).unwrap();
    assert_eq!(pending.phase, Phase::Rollback);
    assert_eq!(pending.reason.as_deref(), Some(MANUAL));
    assert_eq!(
        (pending.from_version.as_str(), pending.to_version.as_str()),
        (A, B)
    );
    assert_eq!(pending.from_sha256, apply_digest(b"image-a"));
    assert_eq!(pending.to_sha256, own);
    prepared.cancel().unwrap();
    assert!(!in_flight(&data.0));
    // Proceeding hands over root's image of A with the digest A is admitted by.
    let undo = begin_root_rollback(&data.0, IMAGE, B, &own, &helper)
        .unwrap()
        .proceed();
    assert_eq!(undo.image, helper.image(A, IMAGE));
    assert_eq!(undo.sha256, apply_digest(b"image-a"));
    assert!(
        in_flight(&data.0),
        "A finds the marker and restores its copy"
    );
}

/// While another update operation holds the update lock, the roll back is refused at
/// once instead of waiting under root's lock (plan r7 J2). A record that does not run
/// the release, or names no `previous`, is refused too.
#[test]
fn root_rollback_refuses_a_busy_lock_and_a_foreign_record() {
    let data = Data::new();
    let helper = root_releases(&data, &record_of(B, Some(A), None));
    kept_previous(&data);
    let own = "bb".repeat(32);
    let busy = Locked::open(&data.updates()).unwrap();
    assert!(matches!(
        begin_root_rollback(&data.0, IMAGE, B, &own, &helper),
        Err("an update operation is in progress; retry")
    ));
    drop(busy);
    assert!(begin_root_rollback(&data.0, IMAGE, A, &own, &helper).is_err());
    let none = root_releases_again(&data, &record_of(B, None, None));
    assert!(begin_root_rollback(&data.0, IMAGE, B, &own, &none).is_err());
    assert!(!in_flight(&data.0));
}

/// Rewrite root's record in the folder [`root_releases`] made.
fn root_releases_again(data: &Data, installed: &Installed) -> Helper {
    let releases = data.0.join("root-releases");
    let folder = File::open(&releases).unwrap();
    crate::installed::write_json(&folder, crate::installed::INSTALLED_FILE, installed).unwrap();
    Helper::new(releases, data.updates(), me())
}

/// On root's folder the undo image of a failed trial is root's `releases/<A>/<image>`,
/// never `previous/` (plan r5 H8).
#[test]
fn root_trial_undo_runs_roots_image_of_a() {
    let data = Data::new();
    let helper = root_releases(&data, &record_of(A, None, Some(B)));
    let trial = data.mark(Phase::Trial);
    let undo = begin_rollback_in(
        &data.0,
        &trial,
        IMAGE,
        UNHEALTHY,
        &Releases::Root(helper.clone()),
    )
    .unwrap();
    assert_eq!(undo.image, helper.image(A, IMAGE));
    assert_eq!(undo.sha256, trial.from_sha256);
}
