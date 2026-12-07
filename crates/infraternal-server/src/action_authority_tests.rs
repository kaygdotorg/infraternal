//! The one check against the shipped schema: who is admitted for each proof, what a later check
//! sees after authority ends, and the single audit entry each attempt leaves.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use infraternal_plugin_api::{
    DryRun, Effect, Permission, SchemaRef, Target,
    authority::{ServerAdmin, dispatch},
};

/// An ordinary admin change inside the `settings:write` scope.
const CHANGE: ActionDef = ActionDef {
    id: "fixture.change",
    summary: "Change",
    instructions: &["Change."],
    input: SchemaRef("Empty"),
    output: SchemaRef("Empty"),
    permission: Permission::One("server.configure"),
    effect: Effect::Write,
    target: Target::Global,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("settings:write"),
    fresh_passkey: false,
};
/// A read inside the `settings:read` scope.
const READ: ActionDef = ActionDef {
    id: "fixture.read",
    effect: Effect::Read,
    api_scope: Some("settings:read"),
    ..CHANGE
};
/// One of D333's tap-each-time changes.
const EACH_TIME: ActionDef = ActionDef {
    id: "fixture.each",
    fresh_passkey: true,
    ..CHANGE
};
/// A change no key may start: it declares no scope.
const UNSCOPED: ActionDef = ActionDef {
    id: "fixture.unscoped",
    api_scope: None,
    ..CHANGE
};

/// The shipped schema with an owner and a member, and the key store on it.
async fn fixture() -> (SqlitePool, Auth) {
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect("sqlite::memory:")
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    let auth = Auth::new(pool.clone(), "localhost", "https://localhost")
        .await
        .unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES('owner','owner',1,'x','owner','Owner'),('member','member',0,'x','member','Member')")
        .execute(&pool)
        .await
        .unwrap();
    (pool, auth)
}

/// A session for `person` whose tap is `age` seconds old.
async fn session(pool: &SqlitePool, person: &str, hash: &str, age: i64) -> Gate {
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES(?,?,'browser',unixepoch()+600,unixepoch()-?,1)")
        .bind(hash)
        .bind(person)
        .bind(age)
        .execute(pool)
        .await
        .unwrap();
    Gate {
        admin_window: infraternal_plugin_api::AdminWindow::default(),
        pool: pool.clone(),
        surface: Surface::Web,
        caller: Caller::Session {
            person: person.into(),
            token_hash: hash.into(),
        },
        refusal: Arc::default(),
    }
}

/// A live key for `person` with `scopes`, claimed by `claimed`.
async fn key(
    pool: &SqlitePool,
    auth: &Auth,
    person: &str,
    claimed: &str,
    hash: &str,
    scopes: &str,
) -> Gate {
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'cli',?,unixepoch(),unixepoch()+600,0)")
        .bind(hash)
        .bind(person)
        .bind(scopes)
        .execute(pool)
        .await
        .unwrap();
    Gate {
        admin_window: infraternal_plugin_api::AdminWindow::default(),
        pool: pool.clone(),
        surface: Surface::Cli,
        caller: Caller::Key {
            auth: Box::new(auth.clone()),
            person: claimed.into(),
            key_hash: hash.into(),
        },
        refusal: Arc::default(),
    }
}

/// The local operator with kernel uid `uid`.
fn local(pool: &SqlitePool, uid: u32) -> Gate {
    Gate {
        admin_window: infraternal_plugin_api::AdminWindow::default(),
        pool: pool.clone(),
        surface: Surface::Local,
        caller: Caller::Local { uid },
        refusal: Arc::default(),
    }
}

/// Ask the gate to admit `action` on the server itself.
async fn admit(gate: &Gate, action: ActionDef) -> Result<Arc<dyn Admission>, Refusal> {
    gate.admit(&ActionCall {
        action,
        target: None,
        grant: &ServerAdmin,
    })
    .await
}

/// `(actor, action, state, result, calls)` for every entry, oldest first.
async fn audit(pool: &SqlitePool) -> Vec<(String, String, String, String, i64)> {
    sqlx::query_as("SELECT actor,action_id,state,result,calls FROM action_audit ORDER BY id")
        .fetch_all(pool)
        .await
        .unwrap()
}

/// D400: root or the server's own account needs neither a grant nor a tap; any other local
/// account is refused and recorded.
#[tokio::test]
async fn only_the_local_operator_passes_without_a_grant_or_a_tap() {
    let (pool, _) = fixture().await;
    let me = nix::unistd::geteuid().as_raw();
    for action in [CHANGE, READ, UNSCOPED] {
        let admitted = admit(&local(&pool, me), action).await.unwrap();
        assert_eq!(admitted.person(), Some("owner"));
        assert_eq!(admitted.surface(), Surface::Local);
        // Finished, so that no abandoned read is written behind the refusal checked below.
        admitted.finish(Ok(())).await;
    }
    assert_eq!(
        admit(&local(&pool, me), EACH_TIME).await.err(),
        Some(Refusal::Challenge(Challenge::APPROVE_ACTION))
    );
    let other = if me == 0 { 1000 } else { me + 1 };
    assert_eq!(
        admit(&local(&pool, other), READ).await.err(),
        Some(Refusal::NotPermitted)
    );
    let last = audit(&pool).await.pop().unwrap();
    assert_eq!(
        (last.0.as_str(), last.2.as_str(), last.3.as_str()),
        ("local", "denied", "not_permitted")
    );
}

/// D333 for the browser: a read needs a live session, a change needs the configured admin window, a
/// tap-each-time change is never covered by it, and a member holds no server grant.
#[tokio::test]
async fn a_browser_needs_the_grant_and_for_a_change_the_admin_window() {
    let (pool, _) = fixture().await;
    let fresh = session(&pool, "owner", "fresh", 0).await;
    let edge = session(
        &pool,
        "owner",
        "edge",
        infraternal_plugin_api::AdminWindow::default().seconds() - 5,
    )
    .await;
    let stale = session(
        &pool,
        "owner",
        "stale",
        infraternal_plugin_api::AdminWindow::default().seconds() + 1,
    )
    .await;
    let member = session(&pool, "member", "member", 0).await;
    assert!(admit(&fresh, CHANGE).await.is_ok());
    assert!(admit(&edge, CHANGE).await.is_ok());
    assert!(admit(&stale, READ).await.is_ok());
    assert_eq!(
        admit(&stale, CHANGE).await.err(),
        Some(Refusal::Challenge(Challenge::RENEW_ADMIN_WINDOW))
    );
    assert_eq!(
        admit(&fresh, EACH_TIME).await.err(),
        Some(Refusal::Challenge(Challenge::APPROVE_ACTION))
    );
    for action in [READ, CHANGE, EACH_TIME] {
        assert_eq!(
            admit(&member, action).await.err(),
            Some(Refusal::NotPermitted)
        );
    }
    sqlx::query("UPDATE sessions SET unlocked=0 WHERE token_hash='fresh'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(admit(&fresh, READ).await.err(), Some(Refusal::NotPermitted));
}

/// A grant every person holds, so that a test sees only the check's own rules about the caller.
struct Anyone;

impl Grant for Anyone {
    fn held<'a>(
        &'a self,
        _: &'a mut sqlx::Transaction<'static, sqlx::Sqlite>,
        _: &'a str,
    ) -> infraternal_plugin_api::Operation<'a, Result<bool, Refusal>> {
        Box::pin(async { Ok(true) })
    }
}

/// Ask the gate to admit `action` for a caller whose person holds every grant.
async fn admit_anyone(gate: &Gate, action: ActionDef) -> Result<Arc<dyn Admission>, Refusal> {
    gate.admit(&ActionCall {
        action,
        target: None,
        grant: &Anyone,
    })
    .await
}

/// A browser session past its expiry opens nothing, a read included, even for a person who holds
/// every grant and whose session is otherwise unlocked and fresh (J1557 M11).
#[tokio::test]
async fn an_expired_session_is_refused() {
    let (pool, _) = fixture().await;
    let live = session(&pool, "owner", "live", 0).await;
    let expired = session(&pool, "owner", "expired", 0).await;
    sqlx::query("UPDATE sessions SET expires=unixepoch()-1 WHERE token_hash='expired'")
        .execute(&pool)
        .await
        .unwrap();
    for action in [READ, CHANGE] {
        admit_anyone(&live, action)
            .await
            .unwrap()
            .finish(Ok(()))
            .await;
        assert_eq!(
            admit_anyone(&expired, action).await.err(),
            Some(Refusal::NotPermitted),
            "{}",
            action.id
        );
    }
}

/// #643, #686: a removed account opens nothing, whatever it holds: its session and its key are
/// refused by the check itself, even when every grant would say yes. Removal deletes both; this
/// pins the check for a database where it did not, or where removal lands after the call began.
#[tokio::test]
async fn a_removed_account_is_refused_with_its_session_and_key_left_behind() {
    let (pool, auth) = fixture().await;
    let browser = session(&pool, "member", "browser", 0).await;
    let cli = key(
        &pool,
        &auth,
        "member",
        "member",
        "key",
        "[\"settings:write\",\"settings:read\"]",
    )
    .await;
    for gate in [&browser, &cli] {
        for action in [READ, CHANGE] {
            admit_anyone(gate, action)
                .await
                .unwrap()
                .finish(Ok(()))
                .await;
        }
    }
    sqlx::query("UPDATE users SET removed_at=unixepoch() WHERE id='member'")
        .execute(&pool)
        .await
        .unwrap();
    for gate in [&browser, &cli] {
        for action in [READ, CHANGE] {
            assert_eq!(
                admit_anyone(gate, action).await.err(),
                Some(Refusal::NotPermitted),
                "{}",
                action.id
            );
        }
    }
}

/// D333 for keys: the scope, a live key of the claimed person and the grant; no tap; never a
/// tap-each-time or unscoped action.
#[tokio::test]
async fn a_key_needs_its_scope_a_live_owner_and_never_starts_a_tap_each_time_action() {
    let (pool, auth) = fixture().await;
    let write = key(
        &pool,
        &auth,
        "owner",
        "owner",
        "write",
        r#"["settings:write"]"#,
    )
    .await;
    let read = key(
        &pool,
        &auth,
        "owner",
        "owner",
        "read",
        r#"["settings:read"]"#,
    )
    .await;
    let member = key(
        &pool,
        &auth,
        "member",
        "member",
        "member",
        r#"["settings:write"]"#,
    )
    .await;
    let forged = key(
        &pool,
        &auth,
        "member",
        "owner",
        "forged",
        r#"["settings:write"]"#,
    )
    .await;
    assert!(admit(&write, CHANGE).await.is_ok());
    assert!(admit(&read, READ).await.is_ok());
    assert_eq!(
        admit(&write, EACH_TIME).await.err(),
        Some(Refusal::Challenge(Challenge::APPROVE_ACTION))
    );
    for (gate, action) in [
        (&read, CHANGE),
        (&write, READ),
        (&read, EACH_TIME),
        (&member, EACH_TIME),
        (&write, UNSCOPED),
        (&member, CHANGE),
        (&forged, CHANGE),
    ] {
        assert_eq!(
            admit(gate, action).await.err(),
            Some(Refusal::NotPermitted),
            "{}",
            action.id
        );
    }
    let public_id: String = sqlx::query_scalar("SELECT id FROM api_keys WHERE token_hash='write'")
        .fetch_one(&pool)
        .await
        .unwrap();
    sqlx::query("UPDATE api_keys SET expires_at=unixepoch()-1 WHERE token_hash='write'")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        admit(&write, CHANGE).await.err(),
        Some(Refusal::NotPermitted)
    );
    let ended: (String, String) =
        sqlx::query_as("SELECT reason,ended_by FROM api_key_ended WHERE id=?")
            .bind(&public_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(ended, ("expired".into(), "system".into()));
    let verifier_remains: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM api_keys WHERE token_hash='write')")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!verifier_remains, "an expired key loses its verifier");
}

/// Authority that ends during slow work refuses at the next check, and the one entry says denied.
#[tokio::test]
async fn a_later_check_refuses_ended_authority_and_the_entry_says_denied() {
    let (pool, auth) = fixture().await;
    for (gate, end) in [
        (
            session(&pool, "owner", "slow", 0).await,
            "UPDATE sessions SET fresh=0 WHERE token_hash='slow'",
        ),
        (
            key(
                &pool,
                &auth,
                "owner",
                "owner",
                "slow-key",
                r#"["settings:write"]"#,
            )
            .await,
            "UPDATE api_keys SET dead=1 WHERE token_hash='slow-key'",
        ),
    ] {
        let admitted = admit(&gate, CHANGE).await.unwrap();
        assert_eq!(admitted.recheck(&ServerAdmin).await, Ok(()));
        sqlx::query(end).execute(&pool).await.unwrap();
        let mut tx = begin_immediate(&pool).await.unwrap();
        assert!(admitted.check(&mut tx, &ServerAdmin).await.is_err());
        drop(tx);
        admitted.finish(Err("not permitted")).await;
    }
    let states: Vec<_> = audit(&pool)
        .await
        .into_iter()
        .map(|row| (row.0, row.2, row.3))
        .collect();
    assert_eq!(
        states,
        [
            ("session".into(), "denied".into(), "proof_required".into()),
            ("key".into(), "denied".into(), "not_permitted".into()),
        ]
    );
}

/// Each change has its own entry; repeated reads and refusals share a counted entry.
#[tokio::test]
async fn changes_have_their_own_entry_and_repeats_of_reads_and_refusals_are_counted() {
    let (pool, _) = fixture().await;
    let gate = session(&pool, "owner", "counted", 0).await;
    let stale = session(&pool, "owner", "counted-stale", 10_000).await;
    for answer in [Ok(()), Err("a different release is staged")] {
        let admitted = admit(&gate, CHANGE).await.unwrap();
        admitted.name_target("edge-1".into());
        admitted.finish(answer).await;
    }
    for _ in 0..3 {
        let host = Host(gate.clone());
        dispatch(
            &host,
            ActionCall {
                action: READ,
                target: None,
                grant: &ServerAdmin,
            },
            |_| async { Ok::<_, &'static str>(()) },
        )
        .await
        .unwrap();
        assert!(admit(&stale, CHANGE).await.is_err());
    }
    let rows = audit(&pool).await;
    let total = |action: &str, state: &str| -> (usize, i64) {
        let matching: Vec<_> = rows
            .iter()
            .filter(|row| row.1 == action && row.2 == state)
            .collect();
        (matching.len(), matching.iter().map(|row| row.4).sum())
    };
    assert_eq!(total("fixture.change", "complete"), (1, 1));
    assert_eq!(total("fixture.change", "failed"), (1, 1));
    // A minute boundary may split a count in two; the calls are all there.
    assert!(matches!(total("fixture.change", "denied"), (1 | 2, 3)));
    assert!(matches!(total("fixture.read", "complete"), (1 | 2, 3)));
    let targets: Vec<String> = sqlx::query_scalar(
        "SELECT target_id FROM action_audit WHERE state='complete' AND action_id='fixture.change'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(targets, ["edge-1"]);
}

/// Retention closes a change that never finished and removes entries past their age.
#[tokio::test]
async fn retention_closes_unfinished_entries_and_removes_old_ones() {
    let (pool, _) = fixture().await;
    let gate = session(&pool, "owner", "retained", 0).await;
    let _abandoned = admit(&gate, CHANGE).await.unwrap();
    let later = crate::runtime::unix_seconds().unwrap() + PENDING_SECONDS + 1;
    prune(&pool, later).await.unwrap();
    let rows = audit(&pool).await;
    assert_eq!(
        (rows[0].2.as_str(), rows[0].3.as_str()),
        ("failed", "unfinished")
    );
    prune(&pool, later + AUDIT_RETENTION_SECONDS).await.unwrap();
    assert_eq!(audit(&pool).await, Vec::new());
}

/// When the audit cannot be written, no remote call runs, and the local operator's recovery
/// actions still do (D400).
#[tokio::test]
async fn an_unwritable_audit_stops_remote_callers_and_not_the_local_operator() {
    let (pool, _) = fixture().await;
    let browser = session(&pool, "owner", "unwritable", 0).await;
    sqlx::query("DROP TABLE action_audit")
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        admit(&browser, CHANGE).await.err(),
        Some(Refusal::Unavailable)
    );
    let read = |gate| async move {
        dispatch(
            &Host(gate),
            ActionCall {
                action: READ,
                target: None,
                grant: &ServerAdmin,
            },
            |_| async { Ok::<_, &'static str>("private result") },
        )
        .await
    };
    assert_eq!(read(browser).await, Err("action unavailable"));
    let operator = local(&pool, nix::unistd::geteuid().as_raw());
    assert_eq!(read(operator.clone()).await, Ok("private result"));
    for action in [CHANGE, READ] {
        let admitted = admit(&operator, action).await.unwrap();
        assert_eq!(admitted.recheck(&ServerAdmin).await, Ok(()));
        admitted.finish(Ok(())).await;
    }
}

/// What the check costs a read and a change on a real WAL database, printed for the perf record.
#[tokio::test]
#[ignore = "measurement: run alone and read the METRIC line; not a pass or fail limit"]
async fn measure_the_check_on_a_file_database() {
    let path = std::env::temp_dir().join(format!("authority-{}.sqlite", uuid::Uuid::new_v4()));
    let options = sqlx::sqlite::SqliteConnectOptions::new()
        .filename(&path)
        .create_if_missing(true)
        .journal_mode(sqlx::sqlite::SqliteJournalMode::Wal)
        .synchronous(sqlx::sqlite::SqliteSynchronous::Normal);
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(8)
        .connect_with(options)
        .await
        .unwrap();
    sqlx::migrate!("./migrations").run(&pool).await.unwrap();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES('owner','owner',1,'x','owner','Owner')")
        .execute(&pool)
        .await
        .unwrap();
    let host = Host(session(&pool, "owner", "measured", 0).await);
    for (name, action) in [("read", READ), ("change", CHANGE)] {
        let mut times = Vec::with_capacity(500);
        for _ in 0..500 {
            let started = std::time::Instant::now();
            dispatch(
                &host,
                ActionCall {
                    action,
                    target: None,
                    grant: &ServerAdmin,
                },
                |_| async { Ok::<_, &'static str>(()) },
            )
            .await
            .unwrap();
            times.push(started.elapsed().as_secs_f64() * 1000.0);
        }
        times.sort_by(f64::total_cmp);
        println!(
            "METRIC action_check kind={name} samples=500 p50_ms={:.3} p99_ms={:.3} arch={} load={}",
            times[250],
            times[495],
            std::env::consts::ARCH,
            std::fs::read_to_string("/proc/loadavg").unwrap().trim()
        );
    }
    pool.close().await;
    for suffix in ["", "-wal", "-shm"] {
        let mut file = path.clone().into_os_string();
        file.push(suffix);
        let _ = std::fs::remove_file(file);
    }
}

/// A host that admits through one gate, as an adapter does.
struct Host(Gate);

impl infraternal_plugin_api::SocketHost for Host {
    fn user_id(&self) -> &'static str {
        "owner"
    }
    fn token_hash(&self) -> &'static str {
        "fixture"
    }
    fn authorized<'a>(
        &'a self,
        operation: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        operation
    }
    fn fresh(&self, _: i64) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { false })
    }
    fn admit<'a>(
        &'a self,
        call: &'a ActionCall<'_>,
    ) -> Operation<'a, Result<Arc<dyn Admission>, Refusal>> {
        Box::pin(self.0.admit(call))
    }
}

/// A read that its caller cancels, or that ends with its connection, never reaches `finish`. It is
/// still on record, once; a finished read is not counted again when it is dropped.
#[tokio::test]
async fn an_abandoned_read_is_still_on_record() {
    let (pool, _) = fixture().await;
    let gate = session(&pool, "owner", "gone", 0).await;
    let done = admit(&gate, READ).await.unwrap();
    done.finish(Ok(())).await;
    drop(done);
    drop(admit(&gate, READ).await.unwrap());
    let counted = || async {
        let rows: Vec<(String, String, i64)> = sqlx::query_as(
            "SELECT state,result,SUM(calls) FROM action_audit GROUP BY state,result ORDER BY state",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        rows
    };
    let rows = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            let rows = counted().await;
            if rows.len() == 2 {
                break rows;
            }
            // sleep: the entry is written by a task of its own; the timeout bounds this poll.
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the abandoned read is recorded");
    assert_eq!(
        rows,
        [
            ("complete".to_owned(), String::new(), 1),
            ("failed".to_owned(), "abandoned".to_owned(), 1),
        ]
    );
}

/// Refusals on different targets are different entries: a caller cannot hide a later target
/// behind the first. Naming ever new targets stops adding rows (J1494 B1).
#[tokio::test]
async fn refused_attempts_on_different_targets_are_counted_apart_and_bounded() {
    let (pool, _) = fixture().await;
    let gate = session(&pool, "member", "prober", 0).await;
    let attempts = COUNTED_TARGETS_PER_MINUTE + 8;
    for target in [101, 102, 101]
        .into_iter()
        .chain((0..attempts).map(|extra| 200 + extra))
    {
        let refused = gate
            .admit(&ActionCall {
                action: CHANGE,
                target: Some(target.to_string()),
                grant: &ServerAdmin,
            })
            .await;
        assert_eq!(refused.err(), Some(Refusal::NotPermitted));
    }
    let named: Vec<(String, i64)> = sqlx::query_as("SELECT target_id,SUM(calls) FROM action_audit WHERE target_id IN ('101','102') GROUP BY target_id ORDER BY target_id")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(named, [("101".to_owned(), 2), ("102".to_owned(), 1)]);
    // Per minute, in case the attempts cross one: the targets are bounded and no call is lost.
    let minutes: Vec<(i64, i64, i64, i64)> = sqlx::query_as("SELECT minute,COUNT(DISTINCT target_id),SUM(calls),COALESCE(SUM(calls) FILTER (WHERE target_id IS NULL),0) FROM action_audit GROUP BY minute")
        .fetch_all(&pool)
        .await
        .unwrap();
    for (minute, targets, calls, unnamed) in &minutes {
        assert!(*targets <= COUNTED_TARGETS_PER_MINUTE, "{minute}");
        // An empty target appears only once the bound is reached.
        assert!(
            *unnamed == 0 || *targets == COUNTED_TARGETS_PER_MINUTE,
            "{minute} {calls}"
        );
    }
    assert_eq!(minutes.iter().map(|row| row.2).sum::<i64>(), attempts + 3);
    if let [(_, targets, calls, unnamed)] = minutes.as_slice() {
        assert_eq!(*targets, COUNTED_TARGETS_PER_MINUTE);
        // 101 was counted twice under its own row.
        assert_eq!(*unnamed, calls - COUNTED_TARGETS_PER_MINUTE - 1);
    }
}

/// What a test's log subscriber printed.
#[derive(Clone, Default)]
struct Printed(Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Printed {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Printed {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

/// A roll back restores an older database and forgets the audit row, so the log alone must say who
/// did what: a change is logged with its account and target when admitted and again when it ends,
/// and a refusal names both too (J1494 B2).
#[tokio::test]
async fn the_log_names_who_acted_and_on_what_before_and_after_a_change() {
    let (pool, _) = fixture().await;
    let printed = Printed::default();
    // With a single registered subscriber the tracing library decides whether a log line is wanted
    // from whichever thread reaches it first, so a parallel test could switch it off here. A second
    // one, kept alive, makes it ask every subscriber.
    let _other = tracing::Dispatch::new(
        tracing_subscriber::fmt()
            .with_writer(std::io::sink)
            .finish(),
    );
    let _subscriber = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(printed.clone())
            .finish(),
    );
    let lines = || -> Vec<String> {
        String::from_utf8(printed.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains("governed_action"))
            .map(str::to_owned)
            .collect()
    };
    let call = |target: &str| ActionCall {
        action: CHANGE,
        target: Some(target.to_owned()),
        grant: &ServerAdmin,
    };
    let owner = session(&pool, "owner", "acting", 0).await;
    let admitted = owner.admit(&call("target-before")).await.unwrap();
    let before = lines();
    assert_eq!(before.len(), 1, "{before:?}");
    for part in ["pending", "person=\"owner\"", "target=\"target-before\""] {
        assert!(before[0].contains(part), "{part}: {}", before[0]);
    }
    admitted.name_target("target-resolved".to_owned());
    admitted.finish(Ok(())).await;
    let member = session(&pool, "member", "refused", 0).await;
    assert!(member.admit(&call("target-denied")).await.is_err());
    let after = lines();
    assert_eq!(after.len(), 3, "{after:?}");
    for (line, parts) in [
        (
            &after[1],
            ["complete", "person=\"owner\"", "target=\"target-resolved\""],
        ),
        (
            &after[2],
            ["denied", "person=\"member\"", "target=\"target-denied\""],
        ),
    ] {
        for part in parts {
            assert!(line.contains(part), "{part}: {line}");
        }
    }
}

/// One admission sees a shorter policy under the final SQL writer as well as on the next call.
#[tokio::test]
async fn governed_release_admission_reads_the_live_window_again_at_the_write() {
    let (pool, auth) = fixture().await;
    let mut gate = session(&pool, "owner", "release", 1200).await;
    gate.admin_window = auth.admin_window.clone();
    let admission = admit(&gate, CHANGE).await.unwrap();
    auth.admin_window.publish_minutes(5);
    let mut writer = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let refused = Refusal::Challenge(Challenge::RENEW_ADMIN_WINDOW);
    assert_eq!(
        admission.check(&mut writer, &ServerAdmin).await,
        Err(refused)
    );
    writer.rollback().await.unwrap();
    assert_eq!(admission.recheck(&ServerAdmin).await, Err(refused));
    assert_eq!(admit(&gate, CHANGE).await.err(), Some(refused));
}
