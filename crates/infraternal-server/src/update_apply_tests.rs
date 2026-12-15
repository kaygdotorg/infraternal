//! Unit checks for S4's health probe (#211): loopback addressing, the `/healthz` status
//! line, the database write and the rule that an update must keep the CA unlocked.
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Serve one HTTP status line `status` to every connection on a loopback port.
async fn answering(status: &'static str) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = [0; 256];
            let _ = socket.read(&mut request).await;
            let _ = socket
                .write_all(format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                .await;
        }
    });
    address
}

/// A wildcard listener is probed on loopback; a specific address is kept.
#[test]
fn the_probe_uses_loopback_for_wildcard_listeners() {
    assert_eq!(
        loopback("0.0.0.0:8080".parse().unwrap()),
        "127.0.0.1:8080".parse().unwrap()
    );
    assert_eq!(
        loopback("[::]:8080".parse().unwrap()),
        "[::1]:8080".parse().unwrap()
    );
    assert_eq!(
        loopback("10.1.2.3:8080".parse().unwrap()),
        "10.1.2.3:8080".parse().unwrap()
    );
}

/// Only a 200 counts; a 503 and a closed port do not.
#[tokio::test]
async fn only_a_200_from_healthz_counts() {
    assert!(healthz(answering("200 OK").await).await);
    assert!(!healthz(answering("503 Service Unavailable").await).await);
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = closed.local_addr().unwrap();
    drop(closed);
    assert!(!healthz(address).await);
}

/// A trial marker whose previous release held the CA unlocked or not, with no sessions.
fn trial(ca_warm: bool) -> Pending {
    Pending {
        phase: Phase::Trial,
        from_version: "edge-20261121T000001Z".into(),
        from_sha256: "aa".repeat(32),
        from_path: "/opt/a/infraternal".into(),
        to_version: "edge-20261121T000002Z".into(),
        to_sha256: "bb".repeat(32),
        ca_warm,
        started: 1,
        reason: None,
        undo_attempts: 0,
        forward_audit: None,
        sessions: Vec::new(),
    }
}

/// A healthy listener and a writable database pass; losing the unlocked CA fails at
/// once, before anything is probed.
#[tokio::test]
async fn health_needs_the_listener_a_write_and_the_ca() {
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    let address = answering("200 OK").await;
    let unlocked = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let probe = Arc::clone(&unlocked);
    set_ca_probe(Box::new(move || {
        probe.load(std::sync::atomic::Ordering::Relaxed)
    }));
    assert_eq!(healthy(&pool, address, &trial(false)).await, Ok(()));
    assert_eq!(
        healthy(&pool, address, &trial(true)).await,
        Err("the new release did not receive the unlocked CA")
    );
    // Unlocked later (a passkey after a cold start) counts the same as a handoff.
    unlocked.store(true, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(healthy(&pool, address, &trial(true)).await, Ok(()));
}

/// Only a terminal marker settles its exact write, and replay cannot change that result.
#[tokio::test]
async fn forward_audit_settlement_is_bound_and_idempotent() {
    let file = std::env::temp_dir().join(format!("audit-{}.sqlite", uuid::Uuid::new_v4()));
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&file)
                .create_if_missing(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .synchronous(sqlx::sqlite::SqliteSynchronous::Normal),
        )
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let action = infraternal_plugin_release::descriptor::UPDATE_APPLY.id;
    let mut receipt = apply::ForwardReceipt {
        audit: test_audit(2),
        version: trial(false).to_version,
        outcome: apply::ForwardOutcome::Applied,
    };
    let actor = test_audit_actor(&receipt.audit);
    sqlx::query(
        "INSERT INTO action_audit(id,surface,actor,actor_id,action_id,target_id,state,occurred_at)
                 VALUES(1,'local','local',?,?,?,'pending',1),
                       (2,'local','local',?,?,'different','pending',1)",
    )
    .bind(&actor)
    .bind(action)
    .bind(&receipt.version)
    .bind(&actor)
    .bind(action)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        settle_forward_audit(&pool, &receipt).await.unwrap(),
        ForwardSettlement::Orphaned
    );
    receipt.audit.row = 1;
    receipt.outcome = apply::ForwardOutcome::Undone;
    assert_eq!(
        settle_forward_audit(&pool, &receipt).await.unwrap(),
        ForwardSettlement::Settled
    );
    assert_eq!(
        settle_forward_audit(&pool, &receipt).await.unwrap(),
        ForwardSettlement::Settled
    );
    receipt.outcome = apply::ForwardOutcome::Applied;
    assert_eq!(
        settle_forward_audit(&pool, &receipt).await.unwrap(),
        ForwardSettlement::Conflict
    );
    let states: Vec<(String, String)> =
        sqlx::query_as("SELECT state,result FROM action_audit ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        states,
        [
            ("failed".to_owned(), update::UNDONE.to_owned()),
            ("pending".to_owned(), String::new()),
        ]
    );
    pool.close().await;
    std::fs::remove_file(file).unwrap();
}

/// A transient SQLite refusal may outlive generic retention's unfinished label.
#[tokio::test]
async fn forward_receipt_replaces_unfinished_after_a_transient_audit_error() {
    let file = std::env::temp_dir().join(format!("audit-retry-{}.sqlite", uuid::Uuid::new_v4()));
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&file)
                .create_if_missing(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(Duration::ZERO),
        )
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let receipt = apply::ForwardReceipt {
        audit: test_audit(41),
        version: trial(false).to_version,
        outcome: apply::ForwardOutcome::Applied,
    };
    sqlx::query(
        "INSERT INTO action_audit(id,surface,actor,actor_id,action_id,target_id,state,occurred_at)
         VALUES(?,'local','local',?,?,?,'pending',1)",
    )
    .bind(receipt.audit.row)
    .bind(test_audit_actor(&receipt.audit))
    .bind(infraternal_plugin_release::descriptor::UPDATE_APPLY.id)
    .bind(&receipt.version)
    .execute(&pool)
    .await
    .unwrap();
    let lock = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    assert!(settle_forward_audit(&pool, &receipt).await.is_err());
    lock.rollback().await.unwrap();
    crate::action_authority::prune(&pool, 3602).await.unwrap();
    let outcome = "SELECT state,result FROM action_audit WHERE id=41";
    let before: (String, String) = sqlx::query_as(outcome).fetch_one(&pool).await.unwrap();
    let settled = settle_forward_audit(&pool, &receipt).await.unwrap();
    let after: (String, String) = sqlx::query_as(outcome).fetch_one(&pool).await.unwrap();
    pool.close().await;
    std::fs::remove_file(file).unwrap();
    assert_eq!(before, ("failed".into(), "unfinished".into()));
    assert_eq!(
        (settled, after),
        (
            ForwardSettlement::Settled,
            ("complete".into(), String::new())
        )
    );
}

/// One immutable admission on an audit row in a test.
fn test_audit(row: i64) -> RestartAudit {
    RestartAudit {
        row,
        admission: uuid::Uuid::new_v4().simple().to_string(),
    }
}

/// The actor identity the test would store for a handoff.
fn test_audit_actor(audit: &RestartAudit) -> String {
    format!(
        "operator{}",
        crate::action_authority::restart_audit_suffix(audit)
    )
}

/// Build one private update folder with a completed switch awaiting audit settlement.
fn receipt_fixture() -> (
    infraternal_test_support::SocketTempDir,
    apply::ForwardReceipt,
) {
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
    let data = infraternal_test_support::SocketTempDir::new("receipt.sock").unwrap();
    let mut pending = trial(false);
    pending.forward_audit = Some(test_audit(41));
    let updates: &Path = data.as_ref();
    let updates = updates.join("updates");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(updates.join("releases").join(&pending.to_version))
        .unwrap();
    let mut marker = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(updates.join(apply::PENDING))
        .unwrap();
    marker
        .write_all(&serde_json::to_vec(&pending).unwrap())
        .unwrap();
    apply::commit(data.as_ref(), &pending).unwrap();
    let receipt = apply::forward_receipts(data.as_ref()).pop().unwrap();
    (data, receipt)
}

/// A stale receipt whose row was lost in a restore cannot settle a reused ID.
#[tokio::test]
async fn a_receipt_does_not_settle_a_reused_audit_id_after_database_restore() {
    let (data, receipt) = receipt_fixture();
    let root: &Path = data.as_ref();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(root.join("restored.sqlite"))
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO action_audit(id,surface,actor,actor_id,action_id,target_id,state,occurred_at)
         VALUES(?,'local','local',?,?,?,'pending',1)",
    )
    .bind(receipt.audit.row)
    .bind(test_audit_actor(&test_audit(receipt.audit.row)))
    .bind(infraternal_plugin_release::descriptor::UPDATE_APPLY.id)
    .bind(&receipt.version)
    .execute(&pool)
    .await
    .unwrap();
    settle_forward_receipts(&pool, root).await;
    let state: String = sqlx::query_scalar("SELECT state FROM action_audit WHERE id=41")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(state, "pending");
    assert_eq!(apply::forward_receipts(root), []);
}

/// A confirmed orphan no longer needs a receipt after active switch cleanup.
#[tokio::test]
async fn settlement_removes_an_orphaned_forward_receipt_after_cleanup() {
    let (data, receipt) = receipt_fixture();
    let root: &Path = data.as_ref();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(root.join("restored.sqlite"))
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO action_audit(id,surface,actor,actor_id,action_id,target_id,state,occurred_at)
         VALUES(?,'local','local',?,?,?,'pending',1)",
    )
    .bind(receipt.audit.row)
    .bind(test_audit_actor(&receipt.audit))
    .bind(infraternal_plugin_release::descriptor::UPDATE_APPLY.id)
    .bind(&receipt.version)
    .execute(&pool)
    .await
    .unwrap();
    crate::action_authority::prune(&pool, crate::action_authority::AUDIT_RETENTION_SECONDS + 2)
        .await
        .unwrap();
    settle_forward_receipts(&pool, root).await;
    assert_eq!(apply::forward_receipts(root), []);
}

/// A stop after commit leaves the CLI repairable even while SQLite refuses its audit write.
#[tokio::test]
async fn startup_repairs_a_committed_cli_link_independently_of_the_audit() {
    use std::{
        io::Write as _,
        os::unix::fs::OpenOptionsExt as _,
        sync::atomic::{AtomicUsize, Ordering},
    };
    let (data, receipt) = receipt_fixture();
    let root: &Path = data.as_ref();
    let artifact = "fixture-image";
    let boot_image = root
        .join("updates/releases")
        .join(&receipt.version)
        .join(artifact);
    let running_image = root.join("running-image");
    std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o700)
        .open(&boot_image)
        .unwrap()
        .write_all(b"running release")
        .unwrap();
    std::fs::copy(boot_image, &running_image).unwrap();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(root.join("startup.sqlite"))
                .create_if_missing(true)
                .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
                .busy_timeout(Duration::ZERO),
        )
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query(
        "INSERT INTO action_audit(id,surface,actor,actor_id,action_id,target_id,state,occurred_at)
         VALUES(?,'local','local',?,?,?,'pending',1)",
    )
    .bind(receipt.audit.row)
    .bind(test_audit_actor(&receipt.audit))
    .bind(infraternal_plugin_release::descriptor::UPDATE_APPLY.id)
    .bind(&receipt.version)
    .execute(&pool)
    .await
    .unwrap();
    let published = Arc::new(AtomicUsize::new(0));
    let publish = {
        let (published, root, version) = (
            Arc::clone(&published),
            root.to_owned(),
            receipt.version.clone(),
        );
        move |data: &Path, release: &str, name: &str| {
            assert_eq!(
                (data, release, name),
                (root.as_path(), version.as_str(), artifact)
            );
            published.fetch_add(1, Ordering::Relaxed);
        }
    };
    let lock = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    recover_served_update(
        &pool,
        root,
        &receipt.version,
        artifact,
        &running_image,
        publish.clone(),
    )
    .await;
    let first = published.load(Ordering::Relaxed);
    assert_eq!(apply::forward_receipts(root).len(), 1);
    lock.rollback().await.unwrap();
    settle_forward_receipts(&pool, root).await;
    assert_eq!(apply::forward_receipts(root), []);
    recover_served_update(
        &pool,
        root,
        &receipt.version,
        artifact,
        &running_image,
        publish.clone(),
    )
    .await;
    assert_eq!((first, published.load(Ordering::Relaxed)), (1, 2));
    std::fs::write(&running_image, b"another release").unwrap();
    recover_served_update(
        &pool,
        root,
        &receipt.version,
        artifact,
        &running_image,
        publish,
    )
    .await;
    assert_eq!(published.load(Ordering::Relaxed), 2);
}

/// Publishing and restoring the CLI copy during an update uses the shared `cli_swap` steps:
/// a conforming identical copy is left untouched, and a rollback restores the previous or
/// fallback image with the image rolled back from kept as `infraternal.previous` (#1062).
#[test]
fn update_cli_publish_and_restore_use_the_shared_steps() {
    use std::os::unix::fs::MetadataExt as _;
    let root = std::env::temp_dir().join(format!("update-cli-{}", uuid::Uuid::new_v4().simple()));
    let paths = cli_link::CliPaths {
        lib_dir: root.join("lib"),
        path_link: root.join("bin/infraternal"),
    };
    let releases = root.join("updates/releases");
    let v1 = releases.join("v1").join("infraternal");
    let v2 = releases.join("v2").join("infraternal");
    std::fs::create_dir_all(v1.parent().unwrap()).unwrap();
    std::fs::create_dir_all(v2.parent().unwrap()).unwrap();
    std::fs::write(&v1, b"release one").unwrap();
    std::fs::write(&v2, b"release two").unwrap();

    publish_cli_link_at(&v1, &paths, "v1");
    assert_eq!(std::fs::read(&paths.path_link).unwrap(), b"release one");
    let inode = std::fs::symlink_metadata(paths.active()).unwrap().ino();
    publish_cli_link_at(&v1, &paths, "v1");
    assert_eq!(
        std::fs::symlink_metadata(paths.active()).unwrap().ino(),
        inode,
        "a conforming identical copy was changed"
    );

    publish_cli_link_at(&v2, &paths, "v2");
    std::fs::remove_file(paths.previous()).unwrap();
    restore_cli_link_at(&paths, &v1);
    assert_eq!(std::fs::read(paths.active()).unwrap(), b"release one");
    assert_eq!(std::fs::read(&paths.path_link).unwrap(), b"release one");
    assert_eq!(std::fs::read(paths.previous()).unwrap(), b"release two");
    let _ = std::fs::remove_dir_all(&root);
}

/// A database whose write lock is held elsewhere fails the write step.
#[tokio::test]
async fn a_database_that_cannot_take_a_write_fails() {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    let file = std::env::temp_dir().join(format!("health-{}.sqlite", uuid::Uuid::new_v4()));
    let options = SqliteConnectOptions::new()
        .filename(&file)
        .create_if_missing(true)
        .busy_timeout(Duration::ZERO);
    let holder = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options.clone())
        .await
        .unwrap();
    let mut held = holder.acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *held)
        .await
        .unwrap();
    let pool = SqlitePoolOptions::new()
        .connect_with(options)
        .await
        .unwrap();
    let address = answering("200 OK").await;
    assert_eq!(
        healthy(&pool, address, &trial(false)).await,
        Err("the database cannot take a write")
    );
    drop(held);
    let _ = std::fs::remove_file(&file);
}

/// The running path is absolute and names this test binary, never a memfd label.
#[test]
fn the_running_path_is_the_configured_executable() {
    let path = running_path();
    assert!(path.is_absolute());
    assert!(!path.to_string_lossy().starts_with("/memfd:"));
}

/// The D295 copy is a private (0600) file that holds the database's rows, whatever the
/// umask; the undo only restores a private copy (found on the root proof, #211 S4).
#[tokio::test]
async fn the_database_copy_is_private_and_complete() {
    use std::os::unix::fs::PermissionsExt;
    // A file database on one connection, as the server's own: each pooled in-memory
    // connection would be a separate, empty database.
    let source = std::env::temp_dir().join(format!("source-{}.sqlite", uuid::Uuid::new_v4()));
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&source)
                .create_if_missing(true),
        )
        .await
        .unwrap();
    sqlx::query("CREATE TABLE t(x TEXT)")
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO t VALUES('kept')")
        .execute(&pool)
        .await
        .unwrap();
    let folder = std::env::temp_dir().join(format!("copy-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&folder).unwrap();
    let copy = folder.join("database.sqlite");
    copy_database(&pool, &copy).await.unwrap();
    assert_eq!(
        std::fs::metadata(&copy).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let copied =
        sqlx::SqlitePool::connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&copy))
            .await
            .unwrap();
    let (value,): (String,) = sqlx::query_as("SELECT x FROM t")
        .fetch_one(&copied)
        .await
        .unwrap();
    assert_eq!(value, "kept");
    copied.close().await;
    pool.close().await;
    let _ = std::fs::remove_dir_all(&folder);
    let _ = std::fs::remove_file(&source);
}

/// The staging fault list names one fault per release; other releases, unknown fault
/// names and malformed entries get none.
#[test]
fn a_staging_fault_applies_only_to_the_release_it_names() {
    let list = "edge-1=unhealthy edge-2=timeout edge-3=migration edge-4=exec edge-5=melt bare";
    assert_eq!(parse_fault(list, "edge-1"), Some(StagingFault::Unhealthy));
    assert_eq!(parse_fault(list, "edge-2"), Some(StagingFault::Timeout));
    assert_eq!(parse_fault(list, "edge-3"), Some(StagingFault::Migration));
    assert_eq!(parse_fault(list, "edge-4"), Some(StagingFault::Exec));
    assert_eq!(parse_fault(list, "edge-5"), None);
    assert_eq!(parse_fault(list, "edge-9"), None);
    assert_eq!(parse_fault(list, "bare"), None);
    assert_eq!(parse_fault("", "edge-1"), None);
}

/// A server that is not a release on trial never asks for an undo when serving fails:
/// its error ends the process as before.
#[test]
fn a_failed_start_outside_a_trial_asks_for_no_undo() {
    let data = std::env::temp_dir().join(format!("s4-failed-start-{}", std::process::id()));
    assert!(failed_start_undo(&data).is_none());
}

/// J1085 finding 1: a new release on trial holds browser sockets until the trial
/// settles, and lets them in at once otherwise.
#[tokio::test]
async fn sockets_wait_while_the_new_release_is_on_trial() {
    // Not on trial: no wait.
    tokio::time::timeout(Duration::from_secs(1), terminals_admitted())
        .await
        .expect("admitted at once outside a trial");
    TRIAL_OPEN.send_replace(true);
    let waiting = tokio::spawn(terminals_admitted());
    // sleep: give the waiting socket a chance to (wrongly) get through.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!waiting.is_finished(), "held during the trial");
    TRIAL_OPEN.send_replace(false);
    tokio::time::timeout(Duration::from_secs(1), waiting)
        .await
        .expect("admitted once the trial commits")
        .unwrap();
}

/// #892 VM proof run 9: a server that started as the trial asked the app file server for the `trial` slot even after
/// root's helper committed it, so every page answered 503. Once committed, the slot follows root's record again; with
/// no trial recorded for this binary (here there is no record at all) that is `current`.
#[cfg(feature = "web-forward")]
#[test]
fn a_committed_trial_serves_the_current_web_build() {
    use std::sync::atomic::Ordering;
    crate::web_assets::SERVED_SLOT.store(true, Ordering::Relaxed);
    serve_the_committed_web_build();
    assert!(
        !crate::web_assets::SERVED_SLOT.load(Ordering::Relaxed),
        "the committed release asks for the current slot"
    );
}

/// Owner decision 2026-11-21 (J1085 F4): the trial waits until the new release lists
/// every recorded session whose shim is still alive. A recorded session whose shim
/// has gone (exited during the trial) is not required. Before this check a release
/// that listed no session at all passed at once.
#[tokio::test]
async fn the_trial_waits_for_every_live_recorded_session() {
    use crate::embedded::SessionInventoryState;
    let (alive, exited) = (uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
    let fixture =
        infraternal_test_support::SocketTempDir::new(format!("{}.sock", alive.simple())).unwrap();
    let folder = fixture.path().to_path_buf();
    // A live shim is a socket in the folder; the exited one left nothing behind.
    let _shim =
        std::os::unix::net::UnixListener::bind(folder.join(format!("{}.sock", alive.simple())))
            .unwrap();
    let (census, inventory) = tokio::sync::watch::channel(SessionInventoryState::Available(
        Vec::<[u8; 16]>::new().into(),
    ));
    let waiting_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let expected = vec![alive.simple().to_string(), exited.simple().to_string()];
    let waiting = {
        let (expected, folder) = (expected.clone(), folder.clone());
        let (inventory, count) = (inventory, waiting_count.clone());
        tokio::spawn(async move {
            sessions_listed(&expected, Some(&folder), Some(inventory), &count).await;
        })
    };
    // sleep: the new release lists nothing yet; give the trial time to (wrongly) pass.
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert!(!waiting.is_finished(), "a live recorded session is missing");
    assert_eq!(waiting_count.load(std::sync::atomic::Ordering::Relaxed), 1);
    census.send_replace(SessionInventoryState::Available(
        vec![*alive.as_bytes()].into(),
    ));
    tokio::time::timeout(Duration::from_secs(2), waiting)
        .await
        .expect("passes once every live recorded session is listed")
        .unwrap();
}

/// J1130: with automatic apply off a staged release is never switched to by the quiet window,
/// only by the owner's explicit apply; with it on (the default) the quiet window applies as before.
#[test]
fn automatic_apply_off_waits_for_an_explicit_apply() {
    let staged = update::UpdateState {
        staged: Some("edge-20261122T000000Z".into()),
        ..update::UpdateState::default()
    };
    assert!(staged.automatic, "on by default");
    assert!(may_apply(&staged), "on: the quiet window applies");
    let manual = update::UpdateState {
        automatic: false,
        ..staged.clone()
    };
    assert!(!may_apply(&manual), "off: nothing applies alone");
    let paused = update::UpdateState {
        paused: staged.staged.clone(),
        ..manual
    };
    assert!(!may_apply(&paused), "a paused release is never applied");
    assert!(
        !may_apply(&update::UpdateState::default()),
        "nothing staged"
    );
}

/// Create a temp data folder whose `updates/state.json` has a staged release ready for
/// automatic apply.
fn staged_data_dir() -> PathBuf {
    let data = std::env::temp_dir().join(format!("s4-quiet-{}", uuid::Uuid::new_v4().simple()));
    let updates = data.join("updates");
    std::fs::create_dir_all(&updates).unwrap();
    let state = update::UpdateState {
        staged: Some("edge-20261124T000000Z".into()),
        ..update::UpdateState::default()
    };
    std::fs::write(
        updates.join("state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
    data
}

/// Create an in-memory SQLite pool with `plugin_settings` for quiet-window storage checks.
async fn quiet_settings_pool() -> sqlx::SqlitePool {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::query(
        "CREATE TABLE plugin_settings(role TEXT,plugin TEXT,enabled INTEGER,settings TEXT NOT NULL DEFAULT '{}',PRIMARY KEY(role,plugin))",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool
}

/// Save raw JSON `settings` for the `release` server plugin row.
async fn save_release_settings(pool: &sqlx::SqlitePool, settings: &str) {
    sqlx::query(
        "INSERT INTO plugin_settings(role,plugin,enabled,settings) VALUES('server','release',1,?) ON CONFLICT(role,plugin) DO UPDATE SET settings=excluded.settings",
    )
    .bind(settings)
    .execute(pool)
    .await
    .unwrap();
}

/// Advance Tokio's paused clock by `duration` and let spawned tasks run to quiescence.
async fn advance_and_settle(duration: Duration) {
    tokio::time::advance(duration).await;
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

/// J1145 (#211): `effective_quiet` reads `quiet_minutes` from `plugin_settings` on every
/// call, falls back to the 5-minute default when unset or out of range, and respects the
/// test/staging timing override when set.
#[tokio::test]
async fn effective_quiet_reads_saved_minutes_falls_back_to_default_and_honors_override() {
    let pool = quiet_settings_pool().await;
    let storage = crate::release_store::storage(pool.clone(), None);
    // Nothing saved: default 5-minute quiet window applies.
    assert_eq!(effective_quiet(storage.as_ref(), None, None).await, QUIET);

    // Saved N minutes is read immediately on the next call.
    save_release_settings(&pool, r#"{"quiet_minutes":12}"#).await;
    assert_eq!(
        effective_quiet(storage.as_ref(), None, None).await,
        Duration::from_mins(12)
    );

    // Changing the saved value takes effect on the next call without a restart.
    save_release_settings(&pool, r#"{"quiet_minutes":2}"#).await;
    assert_eq!(
        effective_quiet(storage.as_ref(), None, None).await,
        Duration::from_mins(2)
    );

    assert_eq!(
        effective_quiet(storage.as_ref(), None, Some(9)).await,
        Duration::from_mins(9)
    );

    // Out-of-range and malformed values fall back to the 5-minute default.
    for raw in [
        r#"{"quiet_minutes":0}"#,
        r#"{"quiet_minutes":-5}"#,
        r#"{"quiet_minutes":1441}"#,
        r#"{"quiet_minutes":"ten"}"#,
    ] {
        save_release_settings(&pool, raw).await;
        assert_eq!(
            effective_quiet(storage.as_ref(), None, None).await,
            QUIET,
            "out-of-range {raw} must fall back to default"
        );
    }

    // The test/staging timing override still takes precedence over a saved quiet window.
    save_release_settings(&pool, r#"{"quiet_minutes":60}"#).await;
    assert_eq!(
        effective_quiet(storage.as_ref(), Some(Duration::from_secs(7)), None).await,
        Duration::from_secs(7)
    );
}

/// J1145 (#211): a saved quiet window of N minutes delays automatic apply until N minutes
/// pass without terminal activity, rather than applying at the 5-minute default.
#[tokio::test(start_paused = true)]
async fn saved_quiet_window_delays_apply_until_n_minutes_without_activity() {
    let data = staged_data_dir();
    let saved = Arc::new(Mutex::new(Duration::from_mins(12)));
    let last_activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let (tx, mut rx) = mpsc::channel(4);
    let task = {
        let (data, saved, last_activity) =
            (data.clone(), Arc::clone(&saved), Arc::clone(&last_activity));
        tokio::spawn(async move {
            quiet_window_with(
                &data,
                move || {
                    let quiet = *saved.lock().unwrap();
                    async move { quiet }
                },
                move || last_activity.lock().unwrap().elapsed(),
                |_| async {},
                |window| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(window).await;
                        Ok(())
                    }
                },
            )
            .await;
        })
    };

    // Past the old 5-minute default and still short of 12 minutes: must not apply.
    advance_and_settle(Duration::from_mins(5)).await;
    assert!(rx.try_recv().is_err(), "must not apply at 5-minute default");
    advance_and_settle(Duration::from_mins(6)).await;
    assert!(rx.try_recv().is_err(), "still under 12 minutes");

    // Activity at minute 11 resets the quiet window.
    *last_activity.lock().unwrap() = tokio::time::Instant::now();
    advance_and_settle(Duration::from_mins(11)).await;
    assert!(rx.try_recv().is_err(), "activity reset the 12-minute wait");

    // One more quiet minute completes the full 12-minute window.
    advance_and_settle(Duration::from_mins(1)).await;
    assert_eq!(rx.try_recv().ok(), Some(Duration::from_mins(12)));

    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}

/// J1145 (#211): changing `quiet_minutes` takes effect on the next decision without a
/// restart, both when lengthening and when shortening an active wait.
#[tokio::test(start_paused = true)]
async fn changing_quiet_window_takes_effect_on_next_decision() {
    // Lengthening: 3 minutes raised to 10 minutes before apply delays until 10 minutes.
    let data = staged_data_dir();
    let saved = Arc::new(Mutex::new(Duration::from_mins(3)));
    let last_activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let (tx, mut rx) = mpsc::channel(4);
    let task = {
        let (data, saved, last_activity) =
            (data.clone(), Arc::clone(&saved), Arc::clone(&last_activity));
        tokio::spawn(async move {
            quiet_window_with(
                &data,
                move || {
                    let quiet = *saved.lock().unwrap();
                    async move { quiet }
                },
                move || last_activity.lock().unwrap().elapsed(),
                |_| async {},
                |window| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(window).await;
                        Ok(())
                    }
                },
            )
            .await;
        })
    };

    advance_and_settle(Duration::from_mins(2)).await;
    assert!(rx.try_recv().is_err());
    *saved.lock().unwrap() = Duration::from_mins(10);
    update::notify_changed();
    advance_and_settle(Duration::from_mins(2)).await;
    assert!(
        rx.try_recv().is_err(),
        "lengthened to 10 minutes; must not apply at 4 minutes"
    );
    advance_and_settle(Duration::from_mins(6)).await;
    assert_eq!(rx.try_recv().ok(), Some(Duration::from_mins(10)));
    task.abort();
    let _ = std::fs::remove_dir_all(&data);

    // Shortening: 30 minutes lowered to 2 minutes while sleeping applies once 2 minutes idle.
    let data = staged_data_dir();
    let saved = Arc::new(Mutex::new(Duration::from_mins(30)));
    let last_activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let (tx, mut rx) = mpsc::channel(4);
    let task = {
        let (data, saved, last_activity) =
            (data.clone(), Arc::clone(&saved), Arc::clone(&last_activity));
        tokio::spawn(async move {
            quiet_window_with(
                &data,
                move || {
                    let quiet = *saved.lock().unwrap();
                    async move { quiet }
                },
                move || last_activity.lock().unwrap().elapsed(),
                |_| async {},
                |window| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(window).await;
                        Ok(())
                    }
                },
            )
            .await;
        })
    };

    advance_and_settle(Duration::from_mins(2)).await;
    assert!(rx.try_recv().is_err());
    *saved.lock().unwrap() = Duration::from_mins(2);
    update::notify_changed();
    advance_and_settle(Duration::ZERO).await;
    assert_eq!(
        rx.try_recv().ok(),
        Some(Duration::from_mins(2)),
        "shortening wakes the wait and applies immediately"
    );
    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}

/// J1145 (#211): when nothing is saved the 5-minute default applies in the quiet-window loop.
#[tokio::test(start_paused = true)]
async fn default_quiet_window_applies_at_five_minutes() {
    let data = staged_data_dir();
    let last_activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let (tx, mut rx) = mpsc::channel(4);
    let task = {
        let (data, last_activity) = (data.clone(), Arc::clone(&last_activity));
        tokio::spawn(async move {
            quiet_window_with(
                &data,
                || async { QUIET },
                move || last_activity.lock().unwrap().elapsed(),
                |_| async {},
                |window| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(window).await;
                        Ok(())
                    }
                },
            )
            .await;
        })
    };

    advance_and_settle(Duration::from_mins(4)).await;
    assert!(rx.try_recv().is_err(), "default is 5 minutes");
    advance_and_settle(Duration::from_mins(1)).await;
    assert_eq!(rx.try_recv().ok(), Some(QUIET));
    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}

/// Root's release folder and the server's `updates/` for the helper tests, in a scratch
/// folder this account owns; the test's own uid stands in for root (D436, #892).
struct HelperFixture {
    /// Owns the scratch folder.
    _scratch: infraternal_test_support::SocketTempDir,
    /// The helper client under test.
    helper: Helper,
    /// `<data>/updates`.
    updates: PathBuf,
}

impl HelperFixture {
    /// A seeded root folder (0755) recording `edge-20261101T000000Z` as current, and a
    /// private `updates/` (0700).
    fn new() -> Self {
        use std::os::unix::fs::DirBuilderExt;
        let scratch = infraternal_test_support::SocketTempDir::new("h").unwrap();
        let releases = scratch.path().join("releases");
        let updates = scratch.path().join("data/updates");
        std::fs::DirBuilder::new()
            .mode(0o755)
            .create(&releases)
            .unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&updates)
            .unwrap();
        let installed = infraternal_plugin_release::installed::Installed {
            current: "edge-20261101T000000Z".to_owned(),
            previous: None,
            trial: None,
            channel: "edge".to_owned(),
        };
        infraternal_plugin_release::installed::write_json(
            &std::fs::File::open(&releases).unwrap(),
            infraternal_plugin_release::installed::INSTALLED_FILE,
            &installed,
        )
        .unwrap();
        let helper = Helper::new(releases, updates.clone(), nix::unistd::geteuid().as_raw());
        Self {
            _scratch: scratch,
            helper,
            updates,
        }
    }

    /// Write `answer` as root's `result.json`, the way the helper does (a new file
    /// renamed over the old one).
    fn write_answer(&self, answer: &infraternal_plugin_release::installed::Answer) {
        infraternal_plugin_release::installed::write_json(
            &std::fs::File::open(self.helper.releases()).unwrap(),
            infraternal_plugin_release::installed::RESULT_FILE,
            answer,
        )
        .unwrap();
    }

    /// A stand-in for root's helper: once the next request lands, remove it and answer
    /// `outcome` with `error`, copying the request's id when `echo_id` is set and leaving
    /// the id empty otherwise. The watch is in place before this returns; the thread then
    /// waits on inotify, never on a clock.
    fn answer_next(
        &self,
        outcome: infraternal_plugin_release::installed::Verdict,
        error: Option<&str>,
        echo_id: bool,
    ) -> std::thread::JoinHandle<infraternal_plugin_release::installed::Request> {
        use infraternal_plugin_release::installed::{
            Answer, REQUEST_FILE, RESULT_FILE, Request, write_json,
        };
        use nix::sys::inotify::{AddWatchFlags, InitFlags, Inotify};
        let inotify = Inotify::init(InitFlags::IN_CLOEXEC).unwrap();
        inotify
            .add_watch(self.updates.as_path(), AddWatchFlags::IN_MOVED_TO)
            .unwrap();
        let request = self.updates.join(REQUEST_FILE);
        let releases = self.helper.releases().to_owned();
        let error = error.map(str::to_owned);
        std::thread::spawn(move || {
            while !request.exists() {
                // Blocks until the next rename into `updates/`.
                inotify.read_events().unwrap();
            }
            let parsed = Request::parse(&std::fs::read(&request).unwrap()).unwrap();
            std::fs::remove_file(&request).unwrap();
            let answer = Answer {
                id: if echo_id {
                    parsed.id.clone()
                } else {
                    String::new()
                },
                outcome,
                error,
            };
            write_json(
                &std::fs::File::open(&releases).unwrap(),
                RESULT_FILE,
                &answer,
            )
            .unwrap();
            parsed
        })
    }
}

/// The server writes one well-formed request, renamed into place, and returns as soon
/// as root's helper answers it with the same id (plan r4 G1, r5 H5).
#[test]
fn helper_request_returns_when_its_own_answer_arrives() {
    use infraternal_plugin_release::installed::Verdict;
    let fixture = HelperFixture::new();
    let fake = fixture.answer_next(Verdict::Done, None, true);
    fixture
        .helper
        .request(Op::Stage, "edge-20261201T000000Z", ANSWER_LIMIT)
        .unwrap();
    let request = fake.join().unwrap();
    assert_eq!(request.op, Op::Stage);
    assert_eq!(request.version, "edge-20261201T000000Z");
    assert!(!fixture.updates.join("request.tmp").exists());
}

/// A refusal comes back with root's own reason for the log and a fixed sentence for the
/// update state.
#[test]
fn helper_refusal_carries_the_reason_and_a_fixed_sentence() {
    use infraternal_plugin_release::{helper::HelperError, installed::Verdict};
    let fixture = HelperFixture::new();
    let fake = fixture.answer_next(Verdict::Refused, Some("older than current"), true);
    let refused = fixture
        .helper
        .request(Op::Stage, "edge-20261201T000000Z", ANSWER_LIMIT)
        .unwrap_err();
    fake.join().unwrap();
    assert_eq!(
        refused,
        HelperError::Refused("older than current".to_owned())
    );
    assert_eq!(refused.public(), "the release helper refused the release");
    assert_eq!(refused.detail(), Some("older than current"));
}

/// An answer with an empty id (a request the helper could not read) counts as ours only
/// when it is a new file: an old one already in place is ignored, so a stale "done"
/// never answers a new request.
#[test]
fn helper_empty_id_answer_counts_only_when_it_is_new() {
    use infraternal_plugin_release::{
        helper::HelperError,
        installed::{Answer, Verdict},
    };
    let fixture = HelperFixture::new();
    fixture.write_answer(&Answer {
        id: String::new(),
        outcome: Verdict::Done,
        error: None,
    });
    let fake = fixture.answer_next(Verdict::Refused, Some("the request is malformed"), false);
    let refused = fixture
        .helper
        .request(Op::Commit, "edge-20261201T000000Z", ANSWER_LIMIT)
        .unwrap_err();
    fake.join().unwrap();
    assert_eq!(
        refused,
        HelperError::Refused("the request is malformed".to_owned())
    );
}

/// With no helper running the wait ends at its deadline (an inotify poll bounded by the
/// limit, not a sleep), and the request this call wrote is withdrawn so a late helper
/// run cannot act on it.
#[test]
fn helper_without_an_answer_times_out_and_withdraws_its_request() {
    use infraternal_plugin_release::helper::HelperError;
    let fixture = HelperFixture::new();
    let timed_out = fixture.helper.request(
        Op::Abort,
        "edge-20261201T000000Z",
        Duration::from_millis(50),
    );
    assert_eq!(timed_out, Err(HelperError::TimedOut));
    assert!(!fixture.updates.join("request").exists());
}

/// The helper is ready only once root seeded its record in a folder no one else can
/// write; then the unprivileged system server updates without being root.
#[test]
fn helper_ready_needs_a_seeded_root_folder() {
    use std::os::unix::fs::PermissionsExt;
    let fixture = HelperFixture::new();
    assert!(fixture.helper.ready());
    let releases = fixture.helper.releases();
    std::fs::set_permissions(releases, std::fs::Permissions::from_mode(0o775)).unwrap();
    assert!(
        !fixture.helper.ready(),
        "a group-writable folder is refused"
    );
    std::fs::set_permissions(releases, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::remove_file(releases.join("installed.json")).unwrap();
    assert!(!fixture.helper.ready(), "an unseeded folder is not ready");
}

/// The unprivileged system server's trial reads shim sockets where its embedded
/// infraternal agent keeps them, `<data>/sessions/sessions` (plan r2 N2, N9); other
/// servers keep the agent's default folder.
#[test]
fn helper_scope_trial_reads_sessions_under_the_data_folder() {
    let data = Path::new("/var/lib/infraternal/server");
    assert_eq!(
        trial_sessions_folder_in(data, true),
        Some(data.join("sessions").join("sessions"))
    );
    assert_eq!(
        trial_sessions_folder_in(data, false),
        infraternal_agent::sessions::state_path(None)
            .ok()
            .map(|state| state.join("sessions"))
    );
    // A test folder is never the system scope, so its releases are its own.
    assert_eq!(
        releases_for(Path::new("/tmp/not-the-system")),
        Releases::Own
    );
}

/// A staged-release state file whose release is `staged`, with an optional saved hold.
fn write_staged(data: &Path, staged: &str, typing_hold: Option<update::TypingHold>) {
    let state = update::UpdateState {
        staged: Some(staged.into()),
        typing_hold,
        ..update::UpdateState::default()
    };
    std::fs::write(
        data.join("updates").join("state.json"),
        serde_json::to_vec(&state).unwrap(),
    )
    .unwrap();
}

/// Runs the quiet-window loop with someone typing all the time and a 5-minute window.
/// Returns the task, the windows each attempt got and the holds it recorded.
fn typing_all_the_time(
    data: &Path,
) -> (
    tokio::task::JoinHandle<()>,
    mpsc::Receiver<Duration>,
    mpsc::UnboundedReceiver<Option<update::TypingHold>>,
) {
    let (tx, rx) = mpsc::channel(4);
    let (holds_tx, holds) = mpsc::unbounded_channel();
    let data = data.to_path_buf();
    let task = tokio::spawn(async move {
        quiet_window_with(
            &data,
            || async { QUIET },
            || Duration::ZERO,
            |hold| {
                let _ = holds_tx.send(hold);
                async {}
            },
            |window| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(window).await;
                    Ok(())
                }
            },
        )
        .await;
    });
    (task, rx, holds)
}

/// #935 (D251 as amended): steady typing holds a ready update for 30 minutes from the
/// first hold, then it applies with no quiet window, and the saved hold says it ran out.
#[tokio::test(start_paused = true)]
async fn steady_typing_holds_an_update_for_thirty_minutes_then_it_applies() {
    let data = staged_data_dir();
    let (task, mut rx, mut holds) = typing_all_the_time(&data);
    advance_and_settle(Duration::ZERO).await;
    let first = holds.try_recv().unwrap().expect("the hold starts at once");
    assert_eq!(first.version, "edge-20261124T000000Z");
    assert!(!first.forced);

    advance_and_settle(TYPING_CAP.saturating_sub(Duration::from_secs(1))).await;
    assert!(rx.try_recv().is_err(), "still within the cap");
    assert!(holds.try_recv().is_err(), "one record per hold");

    // Paused-clock timers may fire a millisecond late; two seconds covers that.
    advance_and_settle(Duration::from_secs(2)).await;
    assert_eq!(
        rx.try_recv().ok(),
        Some(Duration::ZERO),
        "applies without a quiet window"
    );
    let last = holds.try_recv().unwrap().expect("the hold ran out");
    assert!(last.forced);
    assert_eq!(last.since, first.since, "the hold keeps its start");
    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}

/// #935: a quiet moment inside the cap applies with the normal quiet window, and the
/// hold is never marked as run out.
#[tokio::test(start_paused = true)]
async fn a_quiet_moment_within_the_cap_applies_normally() {
    let data = staged_data_dir();
    let last_activity = Arc::new(Mutex::new(tokio::time::Instant::now()));
    let (tx, mut rx) = mpsc::channel(4);
    let (holds_tx, mut holds) = mpsc::unbounded_channel();
    let task = {
        let (data, last_activity) = (data.clone(), Arc::clone(&last_activity));
        tokio::spawn(async move {
            quiet_window_with(
                &data,
                || async { QUIET },
                move || last_activity.lock().unwrap().elapsed(),
                |hold| {
                    let _ = holds_tx.send(hold);
                    async {}
                },
                |window| {
                    let tx = tx.clone();
                    async move {
                        let _ = tx.send(window).await;
                        Ok(())
                    }
                },
            )
            .await;
        })
    };
    // Typing for 20 minutes, then quiet.
    for _ in 0..20 {
        *last_activity.lock().unwrap() = tokio::time::Instant::now();
        advance_and_settle(Duration::from_mins(1)).await;
    }
    assert!(rx.try_recv().is_err());
    advance_and_settle(QUIET).await;
    assert_eq!(rx.try_recv().ok(), Some(QUIET));
    let recorded: Vec<_> = std::iter::from_fn(|| holds.try_recv().ok()).collect();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert!(recorded[0].as_ref().is_some_and(|hold| !hold.forced));
    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}

/// #935: a newer staged release starts a new hold, so the cap counts from its own
/// first hold.
#[tokio::test(start_paused = true)]
async fn a_newer_staged_release_starts_its_own_hold() {
    let data = staged_data_dir();
    let (task, mut rx, mut holds) = typing_all_the_time(&data);
    advance_and_settle(Duration::from_mins(20)).await;
    write_staged(&data, "edge-20261125T000000Z", None);
    update::notify_changed();
    advance_and_settle(Duration::ZERO).await;
    advance_and_settle(Duration::from_mins(20)).await;
    assert!(
        rx.try_recv().is_err(),
        "40 minutes in, but 20 into the new hold"
    );
    advance_and_settle(Duration::from_mins(11)).await;
    assert_eq!(rx.try_recv().ok(), Some(Duration::ZERO));
    let recorded: Vec<_> = std::iter::from_fn(|| holds.try_recv().ok()).collect();
    let versions: Vec<_> = recorded
        .iter()
        .map(|hold| {
            hold.as_ref()
                .map(|hold| (hold.version.as_str(), hold.forced))
        })
        .collect();
    assert_eq!(
        versions,
        [
            Some(("edge-20261124T000000Z", false)),
            None,
            Some(("edge-20261125T000000Z", false)),
            Some(("edge-20261125T000000Z", true)),
        ]
    );
    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}

/// #935: a hold saved by an earlier run of the server keeps its start, so a restart
/// does not give typing another 30 minutes.
#[tokio::test(start_paused = true)]
async fn a_saved_hold_continues_from_its_start() {
    let data = staged_data_dir();
    let since = now() - 25 * 60;
    write_staged(
        &data,
        "edge-20261124T000000Z",
        Some(update::TypingHold {
            version: "edge-20261124T000000Z".into(),
            since,
            forced: false,
        }),
    );
    let (task, mut rx, mut holds) = typing_all_the_time(&data);
    // Let the loop take the saved hold over before the clock moves: a first advance
    // that ran ahead of the task's first poll would start its own clock four minutes late.
    advance_and_settle(Duration::ZERO).await;
    advance_and_settle(Duration::from_mins(4)).await;
    assert!(rx.try_recv().is_err());
    // Five minutes are left of the saved hold, give or take the wall clock's second.
    advance_and_settle(Duration::from_mins(2)).await;
    assert_eq!(rx.try_recv().ok(), Some(Duration::ZERO));
    let last = holds.try_recv().unwrap().unwrap();
    assert!(last.forced);
    assert_eq!(last.since, since);
    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}

/// A hold saved longer ago than the cap (say the server was down, or the device
/// rebooted) has run out already: the update applies at once, and the record keeps its
/// original start. The monotonic clock cannot reach back past a reboot, so the hold's
/// age must not be taken from it (#935).
#[tokio::test(start_paused = true)]
async fn a_saved_hold_older_than_the_cap_applies_at_once() {
    let data = staged_data_dir();
    let since = now() - 2 * 60 * 60;
    write_staged(
        &data,
        "edge-20261124T000000Z",
        Some(update::TypingHold {
            version: "edge-20261124T000000Z".into(),
            since,
            forced: false,
        }),
    );
    let (task, mut rx, mut holds) = typing_all_the_time(&data);
    advance_and_settle(Duration::ZERO).await;
    advance_and_settle(Duration::from_secs(1)).await;
    assert_eq!(rx.try_recv().ok(), Some(Duration::ZERO));
    let last = holds.try_recv().unwrap().unwrap();
    assert!(last.forced);
    assert_eq!(last.since, since);
    task.abort();
    let _ = std::fs::remove_dir_all(&data);
}
