//! Real SQLite tests ensure stable defaults, explicit edge opt-in and commit-time authority [226].
#![allow(clippy::unwrap_used, clippy::expect_used)]
use super::*;
use crate::test_caller::{EndedMeanwhile, Operator, Recorder};
use infraternal_db::{Database, Error as DatabaseError, Options};
use infraternal_test_support::SocketTempDir;
use std::sync::atomic::{AtomicUsize, Ordering};
struct Lookup(AtomicUsize);
impl ReleaseLookup for Lookup {
    fn latest<'a>(&'a self, channel: &'a str) -> Operation<'a, Result<Value, &'static str>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Box::pin(async move { Ok(json!({"channel":channel})) })
    }
}

/// A Mac lookup held open so the test can switch channels during the request.
#[derive(Default)]
struct HeldMacLookup {
    /// The lookup signals that it has started.
    entered: tokio::sync::Notify,
    /// The test lets an ordinary lookup complete through this signal.
    finish: tokio::sync::Notify,
    /// Dropping a lookup releases its resources before notifying this waiter.
    dropped: tokio::sync::Notify,
}

/// Let a test observe that the worker dropped the pending lookup.
struct NotifyOnDrop<'a>(&'a tokio::sync::Notify);

impl Drop for NotifyOnDrop<'_> {
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

impl ReleaseLookup for HeldMacLookup {
    fn latest<'a>(&'a self, _channel: &'a str) -> Operation<'a, Result<Value, &'static str>> {
        Box::pin(async { Err("unexpected ordinary release check") })
    }

    fn latest_mac<'a>(&'a self, channel: &'a str) -> Operation<'a, Result<Value, &'static str>> {
        Box::pin(async move {
            let _drop_notice = NotifyOnDrop(&self.dropped);
            self.entered.notify_one();
            self.finish.notified().await;
            Ok(json!({"channel": channel, "state": "verified"}))
        })
    }
}

/// A held Mac lookup must leave the release control stream responsive and cancel on request.
#[tokio::test]
async fn the_release_worker_can_serve_status_and_cancel_a_pending_mac_lookup() {
    use infraternal_plugin_api::{Plugin, ReplySender};
    use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
    use std::time::Duration;
    let (service, _, _folder, pool) = fixture().await;
    write_sql(&pool, "INSERT INTO users(id,owner) VALUES('owner',1)").await;
    let lookup = Arc::new(HeldMacLookup::default());
    let plugin = crate::ReleasePlugin(ReleaseService::new(
        service.pool,
        service.storage,
        lookup.clone(),
    ));
    let (input, requests) = tokio::sync::mpsc::channel(4);
    let (replies, mut output) = tokio::sync::mpsc::channel(4);
    let registry = Arc::new(std::array::from_fn(|_| {
        std::sync::atomic::AtomicU64::new(0)
    }));
    let worker = tokio::spawn(plugin.run(
        Arc::new(Recorder::default()),
        requests,
        ReplySender::new(replies, "release", 1),
        registry,
    ));
    let call = |call_id, action_id, input_json| {
        let mut wire = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Call {
                call_id,
                action_id,
                input_json,
            },
            &mut wire,
        )
        .unwrap();
        wire.into()
    };
    tokio::time::timeout(Duration::from_secs(10), async {
        input
            .send(call(
                1,
                LATEST.id,
                br#"{"platform":"macos","request":"124c343d-e54e-43cb-be54-d02f84b7f294"}"#,
            ))
            .await
            .unwrap();
        lookup.entered.notified().await;
        input.send(call(2, CHANNEL_GET.id, b"{}")).await.unwrap();
        let reply = output.recv().await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&reply.wire).unwrap().frame,
            Frame::Result {
                call_id: 2,
                ok: true,
                ..
            }
        ));
        input
            .send(call(
                3,
                crate::descriptor::LATEST_CANCEL.id,
                br#"{"request":"124c343d-e54e-43cb-be54-d02f84b7f294"}"#,
            ))
            .await
            .unwrap();
        let reply = output.recv().await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&reply.wire).unwrap().frame,
            Frame::Result {
                call_id: 1,
                ok: false,
                ..
            }
        ));
        let reply = output.recv().await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&reply.wire).unwrap().frame,
            Frame::Result {
                call_id: 3,
                ok: true,
                ..
            }
        ));
        lookup.dropped.notified().await;
    })
    .await
    .unwrap();
    drop(input);
    worker.await.unwrap();
}

/// An answer from the old channel cannot reach the install card after a channel change.
#[tokio::test]
async fn changing_channel_invalidates_the_mac_lookup() {
    let (service, _, _folder, _) = fixture().await;
    let lookup = Arc::new(HeldMacLookup::default());
    let service = ReleaseService::new(service.pool, service.storage, lookup.clone());
    let (result, ()) = tokio::join!(
        service.call(LATEST.id, br#"{"platform":"macos"}"#, Some(&Operator)),
        async {
            lookup.entered.notified().await;
            service
                .call(
                    CHANNEL_SET.id,
                    br#"{"channel":"edge","confirmed":true}"#,
                    None,
                )
                .await
                .unwrap();
            lookup.finish.notify_one();
        }
    );
    assert_eq!(result, Err("the release channel changed during the check"));
}

/// Open the minimal database used by these release settings tests.
async fn fixture() -> (ReleaseService, Arc<Lookup>, SocketTempDir, Database) {
    let folder = SocketTempDir::new("release.sqlite").unwrap();
    let path = folder.join("release.sqlite");
    let pool = Database::open(
        &path,
        Options {
            readers: 1,
            ..Options::default()
        },
    )
    .await
    .unwrap();
    write_sql(&pool, "CREATE TABLE plugin_settings(role TEXT,plugin TEXT,enabled INTEGER,settings TEXT NOT NULL DEFAULT '{}',PRIMARY KEY(role,plugin)); CREATE TABLE users(id TEXT,owner INTEGER,admin INTEGER NOT NULL DEFAULT 0); CREATE TABLE sessions(token_hash TEXT,user_id TEXT,unlocked INTEGER,expires INTEGER,fresh INTEGER,address TEXT);").await;
    let authority_pool = sqlx::sqlite::SqlitePoolOptions::new()
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(path))
        .await
        .unwrap();
    let lookup = Arc::new(Lookup(AtomicUsize::new(0)));
    (
        ReleaseService::new(authority_pool, Arc::new(pool.clone()), lookup.clone()),
        lookup,
        folder,
        pool,
    )
}

/// Seed or change test data using the same writer as release settings.
async fn write_sql(pool: &Database, sql: &'static str) {
    pool.write(move |tx| -> Result<_, DatabaseError> {
        tx.execute_batch(sql)?;
        Ok(())
    })
    .await
    .unwrap();
}
/// Stable is the default. Switching to edge requires explicit consent.
#[tokio::test]
async fn default_stable_refuses_silent_edge_and_persists_explicit_opt_in() {
    let (service, lookup, _folder, _) = fixture().await;
    assert_eq!(
        service.call(CHANNEL_GET.id, b"{}", None).await.unwrap()["channel"],
        "stable"
    );
    for input in [
        br#"{"channel":"edge"}"#.as_slice(),
        br#"{"channel":"edge","confirmed":false}"#,
    ] {
        assert_eq!(
            service.call(CHANNEL_SET.id, input, None).await,
            Err(EDGE_WARNING)
        );
        assert_eq!(
            service.call(CHANNEL_GET.id, b"{}", None).await.unwrap()["channel"],
            "stable"
        );
    }
    assert_eq!(
        service
            .call(
                CHANNEL_SET.id,
                br#"{"channel":"edge","confirmed":true}"#,
                None
            )
            .await
            .unwrap()["channel"],
        "edge"
    );
    let restarted = ReleaseService::new(
        service.pool.clone(),
        service.storage.clone(),
        lookup.clone(),
    );
    assert_eq!(
        restarted.call(LATEST.id, b"{}", None).await.unwrap()["channel"],
        "edge"
    );
    assert_eq!(
        service
            .call(CHANNEL_SET.id, br#"{"channel":"stable"}"#, None)
            .await
            .unwrap()["channel"],
        "stable"
    );
    assert_eq!(lookup.0.load(Ordering::Relaxed), 1);
}
/// A disabled release plugin refuses settings actions and starts no release lookup.
#[tokio::test]
async fn disabled_feature_starts_no_lookup_and_rejects_settings() {
    let (service, lookup, _folder, pool) = fixture().await;
    write_sql(
        &pool,
        "INSERT INTO plugin_settings VALUES('server','release',0,'{\"channel\":\"stable\"}')",
    )
    .await;
    for (action, input) in [
        (LATEST.id, b"{}".as_slice()),
        (CHANNEL_GET.id, b"{}"),
        (CHANNEL_SET.id, br#"{"channel":"edge","confirmed":true}"#),
    ] {
        assert_eq!(
            service.call(action, input, None).await,
            Err("release unavailable")
        );
    }
    assert_eq!(lookup.0.load(Ordering::Relaxed), 0);
}

/// An installer lookup is distinct from a check for any signed server release.
#[tokio::test]
async fn latest_mac_lookup_does_not_accept_the_ordinary_latest_answer() {
    let (service, lookup, _folder, _) = fixture().await;
    assert_eq!(
        service
            .call(LATEST.id, br#"{"platform":"macos"}"#, Some(&Operator))
            .await,
        Err("Mac release checks are unavailable")
    );
    assert_eq!(lookup.0.load(Ordering::Relaxed), 0);
}
/// A fixture browser with the same live policy handle as a production socket.
#[derive(Default)]
struct Host(infraternal_plugin_api::AdminWindow);

impl SocketHost for Host {
    fn user_id(&self) -> &'static str {
        "owner"
    }
    fn token_hash(&self) -> &'static str {
        "fixture-session-hash"
    }
    fn authorized<'a>(
        &'a self,
        op: Operation<'a, Result<(), ()>>,
    ) -> Operation<'a, Result<(), ()>> {
        op
    }
    fn fresh(&self, _now: i64) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    /// Let the channel writer read the current policy inside its transaction.
    fn admin_window(&self) -> infraternal_plugin_api::AdminWindow {
        self.0.clone()
    }
    fn live(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
    fn may_configure(&self) -> Operation<'_, bool> {
        Box::pin(async { true })
    }
}
/// A session stamped with an old address by a server move (D478, #784) holds no channel
/// authority: the administrator check refuses it before the freshness check is reached.
#[tokio::test]
async fn api_setting_refuses_an_old_address_session() {
    let (service, _lookup, _folder, pool) = fixture().await;
    let host = Host::default();
    write_sql(
        &pool,
        "INSERT INTO users(id,owner) VALUES('owner',1); INSERT INTO sessions VALUES('fixture-session-hash','owner',1,unixepoch()+600,unixepoch()-600,NULL)",
    )
    .await;
    assert!(
        service
            .call(
                CHANNEL_SET.id,
                br#"{"channel":"edge","confirmed":true}"#,
                Some(&host)
            )
            .await
            .is_ok()
    );
    write_sql(&pool, "UPDATE sessions SET address='https://old.example'").await;
    assert_eq!(
        service
            .call(
                CHANNEL_SET.id,
                br#"{"channel":"stable","confirmed":true}"#,
                Some(&host)
            )
            .await,
        Err("not permitted")
    );
}

#[tokio::test]
/// Require administrator authority and a current passkey window.
async fn api_setting_requires_owner_and_current_fresh_session() {
    let (service, _lookup, _folder, pool) = fixture().await;
    let host = Host::default();
    let input = br#"{"channel":"edge","confirmed":true}"#;
    assert_eq!(
        service.call(CHANNEL_SET.id, input, Some(&host)).await,
        Err("not permitted")
    );
    write_sql(&pool, "INSERT INTO users(id,owner) VALUES('owner',1)").await;
    assert_eq!(
        service.call(CHANNEL_SET.id, input, Some(&host)).await,
        Err("not permitted")
    );
    write_sql(
        &pool,
        "INSERT INTO sessions VALUES('fixture-session-hash','owner',1,unixepoch()+600,unixepoch()-600,NULL)",
    )
    .await;
    assert!(
        service
            .call(CHANNEL_SET.id, input, Some(&host))
            .await
            .is_ok()
    );
    host.0.publish_minutes(5);
    let stable = br#"{"channel":"stable"}"#;
    assert_eq!(
        service.call(CHANNEL_SET.id, stable, Some(&host)).await,
        Err(infraternal_plugin_api::CONFIRM_AGAIN)
    );
    write_sql(&pool, "UPDATE users SET owner=0").await;
    assert_eq!(
        service.call(CHANNEL_SET.id, stable, Some(&host)).await,
        Err("not permitted")
    );
    assert_eq!(
        service.call(CHANNEL_GET.id, b"{}", None).await.unwrap()["channel"],
        "edge"
    );
}
/// Malformed JSON input leaves the release settings untouched.
#[tokio::test]
async fn object_input_rejects_duplicates_unknown_fields_and_alternate_representations() {
    let (service, _, _folder, _) = fixture().await;
    for input in [
        br#"{"channel":"stable","channel":"edge","confirmed":true}"#.as_slice(),
        br#"{"channel":"edge","confirmed":false,"confirmed":true}"#,
        br#"["edge",true]"#,
        br#"{"channel":"edge","confirmed":true,"extra":0}"#,
        br#"{"channel":"invalid","confirmed":true}"#,
    ] {
        assert_eq!(
            service.call(CHANNEL_SET.id, input, None).await,
            Err("invalid input")
        );
    }
    assert_eq!(
        service.call(CHANNEL_GET.id, b"[]", None).await,
        Err("invalid input")
    );
    crate::descriptor::DESCRIPTOR.validate().unwrap();
}

/// Measures single-call and concurrent channel reads on the same fixture.
#[tokio::test]
#[ignore = "run alone under CPUWeight=10000; measures SQLite action overhead, not terminal or full authenticated socket latency"]
async fn channel_reads_at_fifty_concurrent_callers() {
    let (service, _, _folder, _) = fixture().await;
    let mut times = Vec::with_capacity(50);
    for _ in 0..50 {
        let started = std::time::Instant::now();
        let result = service.call(CHANNEL_GET.id, b"{}", None).await.unwrap();
        assert_eq!(result["channel"], "stable");
        times.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    times.sort_by(f64::total_cmp);
    let started = std::time::Instant::now();
    let mut calls = tokio::task::JoinSet::new();
    for _ in 0..50 {
        let service = service.clone();
        calls.spawn(async move { service.call(CHANNEL_GET.id, b"{}", None).await.unwrap() });
    }
    while let Some(result) = calls.join_next().await {
        assert_eq!(result.unwrap()["channel"], "stable");
    }
    println!(
        "METRIC channel_get samples=50 p50_ms={:.3} concurrent_callers=50 batch_ms={:.3} service_bytes={} machine={} arch={} cores={} load={}",
        times[25],
        started.elapsed().as_secs_f64() * 1000.0,
        std::mem::size_of::<ReleaseService>(),
        std::fs::read_to_string("/proc/sys/kernel/hostname")
            .unwrap()
            .trim(),
        std::env::consts::ARCH,
        std::thread::available_parallelism().unwrap(),
        std::fs::read_to_string("/proc/loadavg").unwrap().trim()
    );
}

/// Every update action needs a caller the check admits: no host, or a host that does not
/// implement admission, reaches none of them (#686).
#[tokio::test]
async fn update_actions_run_only_for_an_admitted_caller() {
    let (service, _, _folder, _) = fixture().await;
    sqlx::query("INSERT INTO users(id,owner) VALUES('owner',1)")
        .execute(&service.pool)
        .await
        .unwrap();
    let host = Host::default();
    for definition in UPDATE_ACTIONS {
        for host in [None, Some(&host as &dyn SocketHost)] {
            assert_eq!(
                service.call(definition.id, b"{}", host).await,
                Err("not permitted"),
                "{}",
                definition.id
            );
        }
    }
}

#[tokio::test]
/// Roll back when the setting write also invalidates authority.
async fn authority_is_rechecked_after_the_setting_write_before_commit() {
    let (service, _, _folder, pool) = fixture().await;
    write_sql(&pool, "INSERT INTO users(id,owner) VALUES('owner',1); INSERT INTO sessions VALUES('fixture-session-hash','owner',1,unixepoch()+600,unixepoch(),NULL); CREATE TRIGGER release_write_retires_freshness AFTER INSERT ON plugin_settings BEGIN UPDATE sessions SET fresh=0; END;").await;
    assert_eq!(
        service
            .call(
                CHANNEL_SET.id,
                br#"{"channel":"edge","confirmed":true}"#,
                Some(&Host::default())
            )
            .await,
        Err(infraternal_plugin_api::CONFIRM_AGAIN)
    );
    assert_eq!(
        service.call(CHANNEL_GET.id, b"{}", None).await.unwrap()["channel"],
        "stable"
    );
}

/// A lookup whose server runs the updater, for the status-reason tests.
struct Updating;
impl ReleaseLookup for Updating {
    fn latest<'a>(&'a self, _: &'a str) -> Operation<'a, Result<Value, &'static str>> {
        Box::pin(async { Err("unused") })
    }
    fn update_status(&self) -> Result<Value, &'static str> {
        Ok(json!({"current":"0.1.0","channel":"edge","mode":"auto","reason":null}))
    }
}

/// `release.update.status` says plainly when updates are off and why (J725 P3-4): the
/// plugin switched off or an unusable channel turns an updating host off, while a
/// host-level reason from the server is kept as it is.
#[tokio::test]
async fn update_status_names_why_updates_are_off() {
    let (base, _, _folder, pool) = fixture().await;
    let service = ReleaseService::new(base.pool.clone(), base.storage.clone(), Arc::new(Updating));
    let shown = service
        .call(UPDATE_STATUS.id, b"{}", Some(&Operator))
        .await
        .unwrap();
    assert_eq!(
        (&shown["mode"], &shown["channel"]),
        (&json!("auto"), &json!("stable"))
    );
    assert!(shown["reason"].is_null());
    write_sql(
        &pool,
        "INSERT INTO plugin_settings VALUES('server','release',1,'{\"channel\":\"beta\"}')",
    )
    .await;
    let shown = service
        .call(UPDATE_STATUS.id, b"{}", Some(&Operator))
        .await
        .unwrap();
    assert_eq!(shown["mode"], "off");
    assert_eq!(shown["reason"], NO_CHANNEL);
    write_sql(&pool, "UPDATE plugin_settings SET enabled=0").await;
    let shown = service
        .call(UPDATE_STATUS.id, b"{}", Some(&Operator))
        .await
        .unwrap();
    assert_eq!(shown["mode"], "off");
    assert_eq!(shown["reason"], crate::update::UPDATES_OFF);
    // A lookup without server state still answers with its own fixed refusal.
    assert_eq!(
        base.call(UPDATE_STATUS.id, b"{}", Some(&Operator)).await,
        Err("updates unavailable")
    );
    // A host-level reason wins over the switch: turning the plugin on would not help.
    let lookup = crate::latest::VerifiedLookup::new(
        std::env::temp_dir().join(format!("absent-{}", uuid::Uuid::new_v4())),
        "https://builds.invalid".into(),
        Arc::new(NoEngine),
    )
    .with_updates(Err(crate::update::OFF_NOT_ROOT));
    let host_off = ReleaseService::new(base.pool.clone(), base.storage.clone(), Arc::new(lookup));
    let shown = host_off
        .call(UPDATE_STATUS.id, b"{}", Some(&Operator))
        .await
        .unwrap();
    assert_eq!(shown["mode"], "off");
    assert_eq!(shown["reason"], crate::update::OFF_NOT_ROOT);
}

/// An engine that is never used: the status test only reads state.
struct NoEngine;
impl crate::latest::ReleaseEngine for NoEngine {
    fn download<'a>(
        &'a self,
        _: &'a str,
        _: &'a std::path::Path,
        _: u64,
    ) -> Operation<'a, Result<(), crate::latest::DownloadError>> {
        Box::pin(async { Err(crate::latest::DownloadError::Missing) })
    }
    fn verify_version(&self, _: &std::fs::File, _: &[u8], _: &[u8]) -> Result<(), &'static str> {
        Err("unused")
    }
}

/// The Mac check goes through the authority check (D318, #685, #686): the caller is asked about
/// before any lookup starts, a refused caller starts none, and a call without a caller is refused.
#[tokio::test]
async fn the_mac_check_is_admitted_by_the_authority_check_before_it_starts() {
    let (service, lookup, _folder, _) = fixture().await;
    // Under the older owner test this caller would pass; only the authority check refuses it.
    sqlx::query("INSERT INTO users(id,owner) VALUES('owner',1)")
        .execute(&service.pool)
        .await
        .unwrap();
    let refusing = Recorder {
        refuse: vec![LATEST.id],
        ..Recorder::default()
    };
    for input in [br#"{"platform":"macos"}"#.as_slice(), b"{}"] {
        assert_eq!(
            service.call(LATEST.id, input, Some(&refusing)).await,
            Err("not permitted")
        );
    }
    assert_eq!(*refusing.asked.lock().unwrap(), [LATEST.id, LATEST.id]);
    assert_eq!(
        service
            .call(LATEST.id, br#"{"platform":"macos"}"#, None)
            .await,
        Err("not permitted")
    );
    assert_eq!(lookup.0.load(Ordering::Relaxed), 0);

    let admitting = Recorder::default();
    service
        .call(LATEST.id, b"{}", Some(&admitting))
        .await
        .unwrap();
    assert_eq!(*admitting.asked.lock().unwrap(), [LATEST.id]);
    assert_eq!(lookup.0.load(Ordering::Relaxed), 1);
}

/// Cancelling a Mac check is admitted too: a refused cancel ends nothing, and the check it named
/// still answers.
#[tokio::test]
async fn a_refused_cancel_leaves_the_mac_check_running() {
    use infraternal_plugin_api::{Plugin, ReplySender};
    use infraternal_protocol::{Frame, decode_muxed_frame, encode_muxed_frame_into};
    use std::time::Duration;
    let (service, _, _folder, _) = fixture().await;
    let lookup = Arc::new(HeldMacLookup::default());
    let plugin = crate::ReleasePlugin(ReleaseService::new(
        service.pool,
        service.storage,
        lookup.clone(),
    ));
    let host = Arc::new(Recorder {
        refuse: vec![crate::descriptor::LATEST_CANCEL.id],
        ..Recorder::default()
    });
    let (input, requests) = tokio::sync::mpsc::channel(4);
    let (replies, mut output) = tokio::sync::mpsc::channel(4);
    let registry = Arc::new(std::array::from_fn(|_| {
        std::sync::atomic::AtomicU64::new(0)
    }));
    let worker = tokio::spawn(plugin.run(
        host.clone(),
        requests,
        ReplySender::new(replies, "release", 1),
        registry,
    ));
    let call = |call_id, action_id, input_json| {
        let mut wire = Vec::new();
        encode_muxed_frame_into(
            0,
            &Frame::Call {
                call_id,
                action_id,
                input_json,
            },
            &mut wire,
        )
        .unwrap();
        wire.into()
    };
    let request = br#"{"platform":"macos","request":"124c343d-e54e-43cb-be54-d02f84b7f294"}"#;
    tokio::time::timeout(Duration::from_secs(10), async {
        input.send(call(1, LATEST.id, request)).await.unwrap();
        lookup.entered.notified().await;
        input
            .send(call(
                2,
                crate::descriptor::LATEST_CANCEL.id,
                br#"{"request":"124c343d-e54e-43cb-be54-d02f84b7f294"}"#,
            ))
            .await
            .unwrap();
        let reply = output.recv().await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&reply.wire).unwrap().frame,
            Frame::Result {
                call_id: 2,
                ok: false,
                ..
            }
        ));
        lookup.finish.notify_one();
        let reply = output.recv().await.unwrap();
        assert!(matches!(
            decode_muxed_frame(&reply.wire).unwrap().frame,
            Frame::Result {
                call_id: 1,
                ok: true,
                ..
            }
        ));
    })
    .await
    .unwrap();
    assert_eq!(
        *host.asked.lock().unwrap(),
        [LATEST.id, crate::descriptor::LATEST_CANCEL.id]
    );
    drop(input);
    worker.await.unwrap();
}

/// The quiet window is written only for a caller who still passes at the commit (J1494 S6): a
/// refusal there leaves the saved value.
#[tokio::test]
async fn a_refusal_at_the_commit_leaves_the_quiet_window() {
    let (service, _, _folder, _) = fixture().await;
    assert_eq!(
        service
            .call(
                crate::descriptor::UPDATE_SETTINGS.id,
                br#"{"quiet_minutes":30}"#,
                Some(&EndedMeanwhile),
            )
            .await,
        Err("not permitted")
    );
    assert_eq!(
        quiet_minutes(service.storage.as_ref(), None).await,
        DEFAULT_QUIET_MINUTES
    );
}
