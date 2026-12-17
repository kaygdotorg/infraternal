//! SQLite regression for host removal binding and offline revocation (#87). In the browser a
//! removal is a dry run, then the removal itself, inside the admin window (D339).
use super::*;

/// A host owned by the fixture's owner, installed by setup at `root@host.example`.
async fn owned_host(f: &Fixture) -> Uuid {
    let host = Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,?,'rootful',0,1)").bind(host.as_bytes().as_slice()).bind(&f.user).execute(&f.auth.pool).await.unwrap();
    sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address,trust_lookup) VALUES(?,'root@host.example',NULL)")
        .bind(host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    host
}

/// Build one shared removal admission pool for this fixture.
fn removal(f: &Fixture) -> crate::remote_removal::Removal {
    crate::remote_removal::Removal::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        crate::remote_runtime::RemoteHosts::default(),
        PathBuf::new(),
    )
}

/// Read the final retirement tombstone, distinct from a pending denial.
async fn live(f: &Fixture, host: Uuid) -> bool {
    sqlx::query_scalar("SELECT revoked_at IS NULL FROM remote_hosts WHERE id=?")
        .bind(host.as_bytes().as_slice())
        .fetch_one(&f.auth.pool)
        .await
        .unwrap()
}

/// Record `host` as the infraternal agent on your server for a test.
async fn mark_server_agent(f: &Fixture, host: Uuid) {
    sqlx::query("UPDATE server_settings SET server_agent_host_id=? WHERE id=1")
        .bind(host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
}

/// Read the host currently recorded as the infraternal agent on your server.
async fn server_agent_mark(f: &Fixture) -> Option<Vec<u8>> {
    sqlx::query_scalar("SELECT server_agent_host_id FROM server_settings WHERE id=1")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap()
}

/// Offline removal survives a service restart and a second request until the host confirms it.
#[tokio::test]
async fn reviewed_removal_revokes_offline_host_and_cannot_replay() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let start = service.start(&f.session, host, true, NOW).await.unwrap();
    // The dry run says what will happen and changes nothing.
    assert_eq!(start["action"]["host_id"], json!(host));
    assert_eq!(start["action"]["host"], "root@host.example");
    assert_eq!(start["review_expires_in"], 120);
    assert!(start.get("ceremony").is_none(), "D339: no passkey ceremony");
    assert!(live(&f, host).await);
    let review = str_field(&start, "review");
    assert!(
        service
            .finish_host(&f.session, Uuid::new_v4(), review, NOW)
            .await
            .is_err(),
        "a review is bound to its host"
    );
    let result = service
        .finish_host(&f.session, host, review, NOW)
        .await
        .unwrap();
    // #409: the removal outbox asks the host when it next connects; the
    // removal itself makes no network call.
    assert_eq!(result["host_cleanup"], "pending");
    // #235: the toast still hands over the commands that remove the rootful
    // install on the machine itself, for a host that never comes back.
    let message = result["message"].as_str().unwrap();
    assert_eq!(result["state"], "pending");
    assert!(message.contains("revoked, cleanup pending"));
    let command = result["manual"].as_str().unwrap();
    assert!(
        message.contains(command),
        "pending response hid the manual command: {message}"
    );
    assert!(
        !message.contains("must reconnect"),
        "online cleanup need not reconnect"
    );
    // The commands run the installed binary's own ownership-checked uninstall
    // for exactly this host; they delete nothing by name.
    assert_eq!(
        result["manual"],
        format!(
            "/usr/local/bin/infraternal --bootstrap-uninstall {}",
            host.simple()
        )
    );
    assert!(
        service
            .finish_host(&f.session, host, review, NOW)
            .await
            .is_err(),
        "a review is single use"
    );
    assert!(
        live(&f, host).await,
        "pending denial is not a durable receipt"
    );
    // A service restart drops review tokens and in-memory delivery state. A new
    // review must leave the original offline request in charge of cleanup.
    drop(service);
    let restarted = removal(&f);
    let repeat = restarted.start(&f.session, host, false, NOW).await.unwrap();
    let repeated = restarted
        .finish_host(&f.session, host, str_field(&repeat, "review"), NOW)
        .await
        .expect("a repeat must return the already-pending uninstall");
    assert_eq!(
        repeated["host_id"],
        json!(host),
        "the host is the stable request id"
    );
    assert_eq!(repeated["state"], result["state"]);
    assert_eq!(repeated["host_cleanup"], result["host_cleanup"]);
    assert_eq!(repeated["message"], result["message"]);
    assert_eq!(repeated["manual"], result["manual"]);
    let pending: bool =
        sqlx::query_scalar("SELECT confirmed=0 FROM remote_login_cleanup WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert!(
        pending,
        "only the original host receipt can complete cleanup"
    );
    crate::enrollment::EnrollmentStore::new(f.auth.pool.clone())
        .confirm_login_cleanup(host, Uuid::parse_str(&f.user).unwrap())
        .await
        .unwrap();
    assert!(!live(&f, host).await);
    assert!(
        restarted.start(&f.session, host, true, NOW).await.is_err(),
        "a completed removal refuses a fresh review"
    );
    let coordinates: i64 = sqlx::query_scalar("SELECT count(*) FROM remote_host_bootstrap")
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(coordinates, 0);
    // The removal is recorded, as before D339.
    let recorded: (String, i64) =
        sqlx::query_as("SELECT owner_id,uninstall FROM remote_host_removals WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(recorded, (f.user.clone(), 1));
}

/// A live session may review managed removal on either side of the browser admin cutoff.
/// Finishing a review only asks for the host's own tap (D425, D427).
#[tokio::test]
async fn browser_removal_review_requires_an_exact_tap_at_any_window_age() {
    use infraternal_plugin_api::authority::Surface;
    let f = fixture().await;
    let window = f.auth.admin_window.seconds();
    let host = owned_host(&f).await;
    let service = removal(&f);
    for time in [NOW + window - 1, NOW + window] {
        let start = service.start(&f.session, host, true, time).await.unwrap();
        let event = service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&start, "review")),
                Surface::Web,
                None,
                time,
            )
            .await
            .unwrap();
        let event = serde_json::to_value(event).unwrap();
        assert_eq!(event["code"], "approval_needed");
        assert_eq!(event["action_id"], "remote.host.remove");
        assert!(live(&f, host).await);
    }

    // A review expires 120 seconds after its dry run.
    let start = service.start(&f.session, host, true, NOW).await.unwrap();
    assert!(
        service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&start, "review")),
                Surface::Web,
                None,
                NOW + 120,
            )
            .await
            .is_err()
    );

    // Another session cannot finish this session's review.
    let start = service.start(&f.session, host, true, NOW).await.unwrap();
    let other = tapped_session(&f.auth, &f.user, json!({"kind":"passkey.add"}), NOW).await;
    assert!(
        service
            .request_browser_removal(
                &other,
                host,
                Some(str_field(&start, "review")),
                Surface::Web,
                None,
                NOW,
            )
            .await
            .is_err()
    );
    assert!(live(&f, host).await);
}

/// An account that signs out or is removed cannot use its existing host review.
#[tokio::test]
async fn logout_or_account_removal_after_removal_start_preserves_host() {
    for logout in [true, false] {
        let f = fixture().await;
        let host = owned_host(&f).await;
        let service = removal(&f);
        let start = service.start(&f.session, host, false, NOW).await.unwrap();
        if logout {
            f.auth.logout(&f.session).await.unwrap();
        } else {
            sqlx::query("UPDATE users SET owner=0, removed_at=unixepoch()")
                .execute(&f.auth.pool)
                .await
                .unwrap();
        }
        assert!(
            service
                .finish_host(&f.session, host, str_field(&start, "review"), NOW)
                .await
                .is_err()
        );
        assert!(live(&f, host).await);
    }
}

/// D333: inside its `hosts:write` scope a key removes a host with no further tap. The dry run
/// changes nothing; the removal revokes the host and completes the key's audit row in the same
/// transaction.
#[tokio::test]
async fn a_hosts_write_key_dry_runs_then_removes_without_a_tap() {
    let f = fixture().await;
    let host = Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,?,'rootful',0,1)").bind(host.as_bytes().as_slice()).bind(&f.user).execute(&f.auth.pool).await.unwrap();
    sqlx::query("INSERT INTO remote_host_bootstrap(host_id,address,trust_lookup) VALUES(?,'root@host.example',NULL)")
        .bind(host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let key_hash = hash("fixture-removal-key-never-print");
    let now = crate::runtime::unix_seconds().unwrap();
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'fixture-cli','[\"hosts:write\"]',?,?,0)")
        .bind(&key_hash).bind(&f.user).bind(now).bind(now + 3600)
        .execute(&f.auth.pool).await.unwrap();
    let audit_id: i64 = sqlx::query_scalar("INSERT INTO api_action_audit(key_id,person_id,action_id,target_id,state,occurred_at) VALUES(?,?,'remote.host.remove',?,'pending',?) RETURNING id")
        .bind(&key_hash).bind(&f.user).bind(host.to_string()).bind(now)
        .fetch_one(&f.auth.pool).await.unwrap();
    let service = crate::remote_removal::Removal::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        crate::remote_runtime::RemoteHosts::default(),
        PathBuf::new(),
    );

    let review = service.review_with_key(&f.user, host).await.unwrap();
    assert_eq!(review["dry_run"], true);
    assert_eq!(review["host"], "host.example");
    assert_eq!(review["uninstall"], true);
    let revoked = |pool: sqlx::SqlitePool| async move {
        sqlx::query_scalar::<_, bool>("SELECT revoked_at IS NOT NULL FROM remote_hosts WHERE id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    assert!(
        !revoked(f.auth.pool.clone()).await,
        "a dry run changes nothing"
    );

    let result = service
        .remove_with_key(&key_hash, &f.user, host, audit_id, now)
        .await
        .unwrap();
    assert_eq!(result["state"], "pending");
    assert!(!revoked(f.auth.pool.clone()).await);
    crate::enrollment::EnrollmentStore::new(f.auth.pool.clone())
        .confirm_login_cleanup(host, Uuid::parse_str(&f.user).unwrap())
        .await
        .unwrap();
    assert!(revoked(f.auth.pool.clone()).await);
    let audit: (String, Option<String>) =
        sqlx::query_as("SELECT state,result FROM api_action_audit WHERE id=?")
            .bind(audit_id)
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(
        audit,
        (
            "complete".to_owned(),
            Some("revoked, cleanup pending".to_owned())
        )
    );
    assert!(
        service
            .remove_with_key(&key_hash, &f.user, host, audit_id, now)
            .await
            .is_err(),
        "a removed host cannot be removed again"
    );
}

/// The key path rechecks the key, its owner and the host inside the removal transaction.
#[tokio::test]
async fn key_removal_refuses_revoked_keys_foreign_hosts_and_missing_scope() {
    let f = fixture().await;
    let host = Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,?,'rootful',0,1)").bind(host.as_bytes().as_slice()).bind(&f.user).execute(&f.auth.pool).await.unwrap();
    let now = crate::runtime::unix_seconds().unwrap();
    let service = crate::remote_removal::Removal::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        crate::remote_runtime::RemoteHosts::default(),
        PathBuf::new(),
    );
    for (name, scopes, dead) in [
        ("fixture-dead-removal-key", "[\"hosts:write\"]", 1),
        ("fixture-read-removal-key", "[\"hosts:read\"]", 0),
    ] {
        sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'fixture-cli',?,?,?,?)")
            .bind(hash(name)).bind(&f.user).bind(scopes).bind(now).bind(now + 3600).bind(dead)
            .execute(&f.auth.pool).await.unwrap();
        assert!(
            service
                .remove_with_key(&hash(name), &f.user, host, 0, now)
                .await
                .is_err(),
            "{name}"
        );
    }
    let live = hash("fixture-live-removal-key");
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'fixture-cli','[\"hosts:write\"]',?,?,0)")
        .bind(&live).bind(&f.user).bind(now).bind(now + 3600)
        .execute(&f.auth.pool).await.unwrap();
    assert!(
        service
            .review_with_key(&f.user, Uuid::new_v4())
            .await
            .is_err()
    );
    assert!(
        service
            .remove_with_key(&live, &f.user, Uuid::new_v4(), 0, now)
            .await
            .is_err(),
        "a host the owner does not have"
    );
    assert!(
        service
            .remove_with_key(&live, "someone-else", host, 0, now)
            .await
            .is_err(),
        "the key's own account only"
    );
    let still: bool = sqlx::query_scalar("SELECT revoked_at IS NULL FROM remote_hosts WHERE id=?")
        .bind(host.as_bytes().as_slice())
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    assert!(still);
}

/// Eight offline hosts must not retain admission after their durable denial rows
/// commit. Observe those commits, then require the ninth request to be recorded.
#[tokio::test]
async fn offline_removals_do_not_block_other_revocations() {
    let f = fixture().await;
    let service = removal(&f);
    let mut requests = Vec::new();
    for index in 0..9 {
        let host = owned_host(&f).await;
        let start = service.start(&f.session, host, false, NOW).await.unwrap();
        let review = str_field(&start, "review").to_owned();
        let service = service.clone();
        let session = f.session.clone();
        let mut request =
            tokio::spawn(async move { service.finish_host(&session, host, &review, NOW).await });
        tokio::select! {
            biased;
            result = &mut request => {
                let result = result.unwrap().expect("offline removal must record denial");
                assert_eq!(result["state"], "pending");
            }
            () = async {
                loop {
                    let pending: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM remote_login_cleanup WHERE host_id=? AND confirmed=0)")
                        .bind(host.as_bytes().as_slice()).fetch_one(&f.auth.pool).await.unwrap();
                    if pending { break; }
                    tokio::task::yield_now().await;
                }
            } => { requests.push(request); }
        }
        let committed: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM remote_login_cleanup WHERE host_id=? AND confirmed=0)",
        )
        .bind(host.as_bytes().as_slice())
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
        assert!(committed, "removal {index} was not recorded");
    }
    for request in requests {
        let result = request.await.unwrap().unwrap();
        assert_eq!(result["state"], "pending");
    }
    eprintln!("J196 offline removal flood: nine distinct denials committed, cleanup pending");
}

/// Bootstrap coordinates remain available while denial is pending, and only
/// the exact person's durable receipt may remove them.
#[tokio::test]
async fn pending_removal_retains_bootstrap_until_durable_receipt() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let start = service.start(&f.session, host, true, NOW).await.unwrap();
    let result = service
        .finish_host(&f.session, host, str_field(&start, "review"), NOW)
        .await
        .unwrap();
    assert_eq!(result["state"], "pending");
    let coordinates: i64 =
        sqlx::query_scalar("SELECT count(*) FROM remote_host_bootstrap WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(
        coordinates, 1,
        "pending cleanup discarded its bootstrap coordinates"
    );
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store
        .confirm_login_cleanup(host, Uuid::new_v4())
        .await
        .unwrap();
    let coordinates: i64 =
        sqlx::query_scalar("SELECT count(*) FROM remote_host_bootstrap WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(
        coordinates, 1,
        "foreign receipt discarded bootstrap coordinates"
    );
    store
        .confirm_login_cleanup(host, Uuid::parse_str(&f.user).unwrap())
        .await
        .unwrap();
    let coordinates: i64 =
        sqlx::query_scalar("SELECT count(*) FROM remote_host_bootstrap WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(coordinates, 0);
}

/// Pending describes a missing durable receipt, independently of whether the
/// host is connected or whether its installation is retained.
#[tokio::test]
async fn pending_removal_does_not_claim_a_reconnect_is_required() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let start = service.start(&f.session, host, false, NOW).await.unwrap();
    let result = service
        .finish_host(&f.session, host, str_field(&start, "review"), NOW)
        .await
        .unwrap();
    assert_eq!(result["state"], "pending");
    assert!(
        !result["message"]
            .as_str()
            .unwrap()
            .contains("must reconnect")
    );
    assert!(
        result["message"]
            .as_str()
            .unwrap()
            .contains("stays installed")
    );
}

/// J269 reproducer: after a pending removal, the production duplicate-address
/// queries (`bootstrap_remote.rs` `existing_host`, `remote_http.rs` `occupied`,
/// and `check_stuck_install`'s ownership row) are evaluated verbatim.
#[tokio::test]
async fn pending_removal_releases_its_bootstrap_coordinates() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let start = service.start(&f.session, host, true, NOW).await.unwrap();
    let result = service
        .finish_host(&f.session, host, str_field(&start, "review"), NOW)
        .await
        .unwrap();
    assert_eq!(result["state"], "pending");
    let lookup: Option<&str> = None;
    let existing: Option<Vec<u8>> = sqlx::query_scalar("SELECT h.id FROM remote_host_bootstrap b JOIN remote_hosts h ON h.id=b.host_id WHERE h.owner_id=? AND h.revoked_at IS NULL AND NOT EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id) AND (b.address=? OR (? IS NOT NULL AND b.trust_lookup=?)) ORDER BY (b.address=?) DESC, h.id LIMIT 1")
        .bind(&f.user).bind("root@host.example").bind(lookup).bind(lookup).bind("root@host.example")
        .fetch_optional(&f.auth.pool).await.unwrap();
    let occupied: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM remote_host_bootstrap b JOIN remote_hosts h ON h.id=b.host_id WHERE h.owner_id=? AND h.revoked_at IS NULL AND NOT EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id) AND (b.address=? OR (? IS NOT NULL AND b.trust_lookup=?)))")
        .bind(&f.user).bind("root@host.example").bind(lookup).bind(lookup)
        .fetch_one(&f.auth.pool).await.unwrap();
    let row: Option<(String, bool, bool)> = sqlx::query_as("SELECT h.owner_id, h.revoked_at IS NOT NULL, EXISTS(SELECT 1 FROM remote_host_bootstrap b WHERE b.host_id=h.id AND (b.address=? OR (? IS NOT NULL AND b.trust_lookup=?))) FROM remote_hosts h WHERE h.id=? AND NOT EXISTS(SELECT 1 FROM remote_host_removals r WHERE r.host_id=h.id)")
        .bind("root@host.example").bind(lookup).bind(lookup).bind(host.as_bytes().as_slice())
        .fetch_optional(&f.auth.pool).await.unwrap();
    let stuck_ours =
        row.is_some_and(|(owner, revoked, matches)| owner == f.user && !revoked && matches);
    let message = result["message"].as_str().unwrap();
    eprintln!(
        "J269 pending removal: already_added_host={} issue_occupied={occupied} stuck_install_ours={stuck_ours} message={message:?}",
        existing.is_some()
    );
    assert_eq!(
        (existing.is_some(), occupied, stuck_ours),
        (false, false, false),
        "pending removal still owns bootstrap coordinates"
    );
}

/// Pending cleanup names the host once and does not claim its inventory row is gone.
#[tokio::test]
async fn pending_removal_describes_one_host_without_claiming_completion() {
    for uninstall in [false, true] {
        let f = fixture().await;
        let host = owned_host(&f).await;
        let service = removal(&f);
        let start = service
            .start(&f.session, host, uninstall, NOW)
            .await
            .unwrap();
        let result = service
            .finish_host(&f.session, host, str_field(&start, "review"), NOW)
            .await
            .unwrap();
        let message = result["message"].as_str().unwrap();
        assert_eq!(message.matches("host.example").count(), 1, "{message}");
        assert!(!message.contains("was removed"), "{message}");
        assert!(message.contains("revoked, cleanup pending"), "{message}");
        if let Some(manual) = result["manual"].as_str() {
            assert!(
                message.ends_with(manual),
                "the copied command must end the message unchanged: {message}"
            );
        }
    }
}

/// A changed report with one planted key, as the host would send it.
fn changed_report(line: &str) -> crate::access_report::AccessReport {
    use crate::access_report::{AccessFile, AccessReport, AccountReport, ChangeKind, State};
    AccessReport {
        state: State::Changed,
        reason: None,
        omitted_accounts: 0,
        accounts: vec![AccountReport {
            account: "deploy".to_owned(),
            recorded_at: 1,
            root_checks: infraternal_agent::access_files::root_check_names(),
            state: State::Changed,
            reason: None,
            files: vec![AccessFile {
                path: "~/.ssh/authorized_keys".to_owned(),
                change: ChangeKind::Changed,
                lines: vec![line.to_owned()],
                note: None,
            }],
            ..AccountReport::default()
        }],
        warning: None,
    }
}

/// Start a revocation of `host`'s person that leaves the host in place: its
/// login cleanup waits for the host's receipt, and no removal exists (D398).
async fn revoke_pending(f: &Fixture, host: Uuid) -> Uuid {
    let person = Uuid::parse_str(&f.user).unwrap();
    sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id) VALUES(?,?)")
        .bind(host.as_bytes().as_slice())
        .bind(person.to_string())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    person
}

/// D398: revoking a person while the host stays puts the host's report in the
/// owner's Inbox once the host confirms. A foreign receipt stores nothing, a
/// repeated receipt replaces nothing, the owner dismisses it once, and a
/// signed-out request is refused.
#[tokio::test]
async fn a_revoked_persons_report_waits_in_the_owners_inbox() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let waiting = |value: serde_json::Value| value["reports"].as_array().unwrap().len();
    assert_eq!(
        waiting(service.access_reports(&f.session, NOW).await.unwrap()),
        0
    );
    let person = revoke_pending(&f, host).await;
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.set_auth(f.auth.clone());
    let mut events = f.auth.inbox_events(Some(&f.user));
    let other = Uuid::new_v4().to_string();
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES (?,'other',0,'unused','other','Other')")
        .bind(&other)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let foreign_events = f.auth.inbox_events(Some(&other));
    let foreign_host = owned_host(&f).await;
    sqlx::query("UPDATE remote_hosts SET owner_id=? WHERE id=?")
        .bind(&other)
        .bind(foreign_host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    revoke_pending(&f, foreign_host).await;
    store
        .confirm_login_cleanup_with_report(foreign_host, person, Some(&changed_report("private")))
        .await
        .unwrap();
    assert!(
        !events.has_changed().unwrap(),
        "a filtered report woke the Owner"
    );
    assert!(
        !foreign_events.has_changed().unwrap(),
        "a non-Owner received a report hint"
    );
    store
        .confirm_login_cleanup_with_report(host, Uuid::new_v4(), Some(&changed_report("foreign")))
        .await
        .unwrap();
    assert_eq!(
        waiting(service.access_reports(&f.session, NOW).await.unwrap()),
        0,
        "a foreign receipt stored a report"
    );
    assert!(!events.has_changed().unwrap());
    store
        .confirm_login_cleanup_with_report(
            host,
            person,
            Some(&changed_report("ssh-ed25519 AAAAleft left")),
        )
        .await
        .unwrap();
    assert!(events.has_changed().unwrap());
    events.borrow_and_update();
    assert!(!foreign_events.has_changed().unwrap());
    let value = service.access_reports(&f.session, NOW).await.unwrap();
    assert_eq!(value["more"], 0);
    let shown = &value["reports"][0];
    assert_eq!(shown["host_id"], json!(host));
    assert_eq!(shown["person_id"], json!(person));
    // J323 (84303): the owner sees who, not only an id.
    let expected: String = sqlx::query_scalar(
        "SELECT COALESCE(NULLIF(display_name,''), NULLIF(name,''), username) FROM users WHERE id=?",
    )
    .bind(person.to_string())
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(shown["person_name"], json!(expected));
    assert_eq!(shown["outcome"], "changed");
    assert!(
        shown["headline"].as_str().unwrap().contains("changed"),
        "{shown}"
    );
    let lines: Vec<&str> = shown["lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect();
    assert!(lines.contains(&"  ~/.ssh/authorized_keys"), "{lines:?}");
    assert!(
        lines.contains(&"    + ssh-ed25519 AAAAleft left"),
        "{lines:?}"
    );
    assert!(shown.get("report").is_none(), "the raw report was sent");
    store
        .confirm_login_cleanup_with_report(host, person, Some(&changed_report("replayed")))
        .await
        .unwrap();
    assert_eq!(
        service.access_reports(&f.session, NOW).await.unwrap(),
        value,
        "a duplicate receipt replaced the report"
    );
    // Dismissing: not another host's, then once, then never again.
    assert!(
        !service
            .dismiss_access_report(&f.session, Uuid::new_v4(), person, NOW)
            .await
            .unwrap()
    );
    assert!(
        service
            .dismiss_access_report(&f.session, host, person, NOW)
            .await
            .unwrap()
    );
    assert!(
        !service
            .dismiss_access_report(&f.session, host, person, NOW)
            .await
            .unwrap()
    );
    assert_eq!(
        waiting(service.access_reports(&f.session, NOW).await.unwrap()),
        0
    );
    assert!(service.access_reports("signed-out", NOW).await.is_err());
}

/// D398 (owner, 2026-11-21): removing a host deletes infraternal and its state
/// and nothing else, so it keeps no report: not for a removal that uninstalls,
/// and not for one that retains the install. The host's reply is ignored.
#[tokio::test]
async fn a_host_removal_keeps_no_access_report() {
    for uninstall in [true, false] {
        let f = fixture().await;
        let host = owned_host(&f).await;
        let service = removal(&f);
        let start = service
            .start(&f.session, host, uninstall, NOW)
            .await
            .unwrap();
        let review = str_field(&start, "review").to_owned();
        service
            .finish_host(&f.session, host, &review, NOW)
            .await
            .unwrap();
        let person = Uuid::parse_str(&f.user).unwrap();
        let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
        assert!(
            store.removal_requested(host).await.unwrap(),
            "the removal left no record"
        );
        store
            .confirm_login_cleanup_with_report(
                host,
                person,
                Some(&changed_report("ssh-ed25519 AAAAleft left")),
            )
            .await
            .unwrap();
        let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM remote_access_reports")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!(kept, 0, "a removal kept a report (uninstall={uninstall})");
        assert_eq!(
            service.access_reports(&f.session, NOW).await.unwrap()["reports"],
            json!([])
        );
    }
}

/// D398: only the server owner reads the Inbox reports, and the admin window
/// is not needed: a revoked host cannot start the passkey renewal it would
/// ask for (#498), and a signed-in owner already reads these files by
/// opening a terminal. A stale window still reads; a non-owner does not.
#[tokio::test]
async fn the_inbox_is_for_the_owner_and_needs_no_admin_window() {
    let f = fixture().await;
    let service = removal(&f);
    assert!(
        service
            .access_reports(&f.session, NOW + f.auth.admin_window.seconds() - 1)
            .await
            .is_ok()
    );
    assert!(
        service
            .access_reports(&f.session, NOW + f.auth.admin_window.seconds())
            .await
            .is_ok(),
        "an expired admin window refused the Inbox"
    );
    sqlx::query("UPDATE users SET owner=0 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        service.access_reports(&f.session, NOW).await,
        Err(crate::auth::Error::Denied)
    ));
}

/// With more reports than the Inbox shows, the newest come first and the rest
/// are counted.
#[tokio::test]
async fn waiting_reports_beyond_the_shown_ones_are_counted() {
    use crate::access_report::{AccessReport, AccountReport, State};
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let mut transaction = f.auth.pool.acquire().await.unwrap();
    let clean = AccessReport {
        state: State::Unchanged,
        accounts: vec![AccountReport {
            account: "new".to_owned(),
            state: State::Unchanged,
            ..AccountReport::default()
        }],
        ..AccessReport::default()
    };
    for index in 0..21 {
        crate::access_report::store(&mut transaction, host, Uuid::new_v4(), &clean, 100 + index)
            .await
            .unwrap();
    }
    drop(transaction);
    let value = service.access_reports(&f.session, NOW).await.unwrap();
    assert_eq!(value["reports"].as_array().unwrap().len(), 16);
    assert_eq!(value["more"], 5);
    assert_eq!(value["reports"][0]["recorded_at"], 120, "newest first");
}

/// Record the owner Mac's approval and active certificate without SSH install coordinates.
async fn joined_mac(f: &Fixture, key: &[u8], now: i64) -> (Uuid, [u8; 32]) {
    sqlx::query("UPDATE sessions SET fresh=?,expires=? WHERE token_hash=?")
        .bind(now)
        .bind(NOW + 3600)
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let host = Uuid::new_v4();
    let fingerprint = openssl::sha::sha256(host.as_bytes());
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,hostname,device_approved,device_os) VALUES(?,?,'rootless',501,1,'MBP.local',1,'macOS')")
        .bind(host.as_bytes().as_slice()).bind(&f.user).execute(&f.auth.pool).await.unwrap();
    sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?,?,zeroblob(32),?,?,?,501)")
        .bind(fingerprint.as_slice()).bind(host.as_bytes().as_slice()).bind(key)
        .bind(now - 604_800 + 3600).bind(now + 3600).execute(&f.auth.pool).await.unwrap();
    (host, fingerprint)
}

/// A Mac uninstalled without notifying its server still offers a named, actionable Forget path.
#[tokio::test]
async fn removing_an_offline_up_install_names_the_mac_and_offers_forget() {
    let f = fixture().await;
    let now = crate::runtime::unix_seconds().unwrap();
    let (host, _) = joined_mac(&f, &[7; 32], now).await;
    let service = removal(&f);
    let start = service.start(&f.session, host, true, now).await.unwrap();
    assert_eq!(start["action"]["host"], "mbp");
    let result = service
        .finish_host(&f.session, host, str_field(&start, "review"), now)
        .await
        .unwrap();
    assert_eq!(result["state"], "pending");
    assert_eq!(result["up_install"], true);
    assert_eq!(result["manual"], Value::Null);
    assert_eq!(
        result["message"],
        "Access revoked for mbp. Already uninstalled infraternal? Choose Forget. If it's still installed, run infraternal uninstall --agent on mbp."
    );
    assert_eq!(forget_request(&f, host).await, axum::http::StatusCode::OK);
    assert!(!live(&f, host).await);
}

/// A cold-locked signer for the retirement route, which needs only the host's proof.
struct RetirementLockedCa;

impl crate::ca::CaKeySource for RetirementLockedCa {
    /// No new certificates may be issued in this fixture.
    fn load(&self) -> std::result::Result<crate::ca::CaMaterial, crate::ca::CaError> {
        Err(crate::ca::CaError)
    }
}

/// D430 and D432: the approved Mac can retire itself without a browser session or a tap.
#[tokio::test]
async fn local_uninstall_retires_an_up_install_without_a_browser_remove() {
    use infraternal_plugin_remote::local_retirement::{self, Request, transcript};
    use openssl::{pkey::PKey, sign::Signer};
    use tower::ServiceExt;

    let f = fixture().await;
    let now = crate::runtime::unix_seconds().unwrap();
    let signing = PKey::generate_ed25519().unwrap();
    let (host, fingerprint) = joined_mac(&f, &signing.raw_public_key().unwrap(), now).await;
    let mut request = Request {
        host_id: host,
        fingerprint,
        signed_at: now,
        signature: Vec::new(),
        unfinished: false,
    };
    request.signature = Signer::new_without_digest(&signing)
        .unwrap()
        .sign_oneshot_to_vec(&transcript(&request))
        .unwrap();
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    let app = crate::remote_http::router_with_store(
        f.auth.clone(),
        f.auth.pool.clone(),
        store.clone(),
        std::sync::Arc::new(RetirementLockedCa),
        crate::remote_http::EnrollmentEndpoint {
            ca_der: Vec::new(),
            endpoint: Some("127.0.0.1:4443".parse().unwrap()),
            server_name: "localhost".into(),
        },
    );
    let body = serde_json::to_vec(&request).unwrap();
    let send = |prefer: Option<&str>| {
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(local_retirement::PATH)
            .header("content-type", "application/json");
        if let Some(prefer) = prefer {
            request = request.header("prefer", prefer);
        }
        let request = request.body(axum::body::Body::from(body.clone())).unwrap();
        let app = app.clone();
        async move { app.oneshot(request).await.unwrap().status() }
    };
    let ask = || async {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            send(Some(local_retirement::ASKS_AGAIN)),
        )
        .await
        .expect("a command that asks again never waits for the host")
    };
    // The host holds no link here, so the removal is recorded and waits (#717).
    assert_eq!(ask().await, axum::http::StatusCode::OK);
    assert!(store.removal_requested(host).await.unwrap());
    assert!(!store.pending_uninstall(host).await.unwrap());
    // An older command asks once and sends no preference: its request stays open until
    // the host's receipt, and answers 204 only then.
    let older = tokio::spawn(send(None));
    // sleep: proves an absence, that no answer comes while the receipt is outstanding.
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert!(
        !older.is_finished(),
        "the older command waits for the receipt"
    );
    let person = Uuid::parse_str(&f.user).unwrap();
    store
        .confirm_removal_cleanup(host, person, None, None)
        .await
        .unwrap();
    let older = tokio::time::timeout(std::time::Duration::from_secs(5), older)
        .await
        .expect("the receipt ends the wait")
        .unwrap();
    assert_eq!(older, axum::http::StatusCode::NO_CONTENT);
    assert_eq!(ask().await, axum::http::StatusCode::NO_CONTENT);
    assert!(!live(&f, host).await);
    assert!(
        removal(&f)
            .start(&f.session, host, true, now)
            .await
            .is_err()
    );
}

/// A removed host with its original removal record and an admin approval about to age out.
async fn forget_fixture(f: &Fixture, valid: bool) -> Uuid {
    let host = owned_host(f).await;
    let now = crate::runtime::unix_seconds().unwrap();
    sqlx::query("UPDATE sessions SET fresh=?,expires=? WHERE token_hash=?")
        .bind(now - f.auth.admin_window.seconds() + 60)
        .bind(now + 3600)
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,not_before,not_after,execution_uid) VALUES(?1,?2,zeroblob(32),zeroblob(32),?3,?4,(SELECT execution_uid FROM remote_hosts WHERE id=?2))")
        .bind(host.as_bytes().repeat(2)).bind(host.as_bytes().as_slice()).bind(now - 604_800 + i64::from(valid) * 3600).bind(now + i64::from(valid) * 3600).execute(&f.auth.pool).await.unwrap();
    sqlx::query("INSERT INTO remote_host_removals(host_id,owner_id,requested_at,uninstall,host_cleanup) VALUES(?,?,1,1,'pending')")
        .bind(host.as_bytes().as_slice()).bind(&f.user).execute(&f.auth.pool).await.unwrap();
    sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id) VALUES(?,?)")
        .bind(host.as_bytes().as_slice())
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    host
}

/// Exercise the bounded same-origin browser route, including its session authority.
async fn forget_response(f: &Fixture, host: Uuid) -> axum::response::Response {
    use tower::ServiceExt;
    crate::remote_removal_http::router(f.auth.clone(), removal(f))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/remote/hosts/forget")
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("__Host-infraternal-session-0-1={}", f.session),
                )
                .body(axum::body::Body::from(json!({"host_id":host}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
}

/// Get the browser route's status when the caller does not need its response body.
async fn forget_request(f: &Fixture, host: Uuid) -> axum::http::StatusCode {
    forget_response(f, host).await.status()
}

/// The browser's result uses the inventory label for both reported and fallback names.
#[tokio::test]
async fn forget_message_matches_inventory_name() {
    use infraternal_plugin_remote::inventory::Inventory;

    let f = fixture().await;
    let inventory = crate::remote_inventory::Source {
        pool: f.auth.pool.clone(),
        hosts: crate::remote_runtime::RemoteHosts::default(),
        push: None,
        #[cfg(feature = "mesh")]
        mesh: None,
    };
    for hostname in [None, Some("Workshop.local")] {
        let host = forget_fixture(&f, true).await;
        sqlx::query("DELETE FROM remote_host_bootstrap WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .execute(&f.auth.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE remote_hosts SET hostname=?,reported_os='macOS' WHERE id=?")
            .bind(hostname)
            .bind(host.as_bytes().as_slice())
            .execute(&f.auth.pool)
            .await
            .unwrap();

        let listed = inventory.list(&f.user, None).await.unwrap();
        let name = listed["hosts"][0]["name"].as_str().unwrap();
        let expected = match hostname {
            Some(_) => "workshop".to_owned(),
            None => format!("macos-{}", &host.simple().to_string()[..6]),
        };
        assert_eq!(name, expected);
        let response = forget_response(&f, host).await;
        assert_eq!(response.status(), axum::http::StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let result: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(result["message"], format!("{name} was forgotten here."));
    }
}

/// Forget removes pending delivery and inventory visibility while preserving denial and audit.
#[tokio::test]
async fn forget_pending_host_keeps_audit_and_denial() {
    let f = fixture().await;
    let host = forget_fixture(&f, true).await;
    sqlx::query("INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) VALUES(?,'remote.host.remove',?,0,1,'{}')")
        .bind(&f.user).bind(host.to_string()).execute(&f.auth.pool).await.unwrap();
    assert_eq!(forget_request(&f, host).await, axum::http::StatusCode::OK);
    assert!(!live(&f, host).await);
    let inventory = crate::remote_inventory::Source {
        pool: f.auth.pool.clone(),
        hosts: crate::remote_runtime::RemoteHosts::default(),
        push: None,
        #[cfg(feature = "mesh")]
        mesh: None,
    };
    let listed = infraternal_plugin_remote::inventory::Inventory::list(&inventory, &f.user, None)
        .await
        .unwrap();
    assert_eq!(listed["hosts"], json!([]));
    let certificates: i64 =
        sqlx::query_scalar("SELECT count(*) FROM remote_certificates WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(certificates, 1, "the certificate denial ledger stays");
    let prior_audit: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_audit WHERE action='remote.host.remove' AND resource=?",
    )
    .bind(host.to_string())
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(prior_audit, 1, "earlier audit records stay unchanged");
    for table in [
        "remote_host_removals",
        "remote_login_cleanup",
        "remote_host_bootstrap",
    ] {
        let count: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE host_id=?"
        )))
        .bind(host.as_bytes().as_slice())
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
        assert_eq!(count, 0, "{table}");
    }
    let detail: String = sqlx::query_scalar(
        "SELECT detail_json FROM mesh_audit WHERE action='remote.host.forget' AND resource=?",
    )
    .bind(host.to_string())
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    let detail: Value = serde_json::from_str(&detail).unwrap();
    assert_eq!(detail["host_cleanup"], "pending");
    assert_eq!(detail["requested_at"], 1);
    assert_eq!(
        forget_request(&f, host).await,
        axum::http::StatusCode::FORBIDDEN
    );
}

/// A pending host can renew the same owner's expired admin window and finish Forget.
#[tokio::test]
async fn forget_passkey_renews_admin_window_for_pending_host() {
    let mut f = fixture().await;
    let host = forget_fixture(&f, true).await;
    let now = crate::runtime::unix_seconds().unwrap();
    sqlx::query("UPDATE sessions SET fresh=? WHERE token_hash=?")
        .bind(now - f.auth.admin_window.seconds() - 1)
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        forget_request(&f, host).await,
        axum::http::StatusCode::PRECONDITION_REQUIRED
    );

    let service = removal(&f);
    let start = service
        .reauth_start(&f.session, host, now)
        .await
        .expect("the pending host should be eligible for a renewal challenge");
    let proof = f.software.login(&start, ORIGIN, true);
    service
        .reauth_finish(&f.session, host, str_field(&start, "ceremony"), proof, now)
        .await
        .expect("a valid proof should renew the current owner session");
    assert_eq!(forget_request(&f, host).await, axum::http::StatusCode::OK);
}

/// Forget requires pending cleanup, ownership, and a fresh admin window.
#[tokio::test]
async fn forget_rechecks_state_owner_and_admin_window() {
    for rule in [
        "other-owner",
        "removed-account",
        "expired",
        "no-cleanup",
        "confirmed",
    ] {
        let f = fixture().await;
        let host = forget_fixture(&f, true).await;
        match rule {
            "other-owner" => {
                sqlx::query("INSERT INTO users(id,name,owner,recovery_hash) VALUES('other','other',0,'unused')").execute(&f.auth.pool).await.unwrap();
                sqlx::query("UPDATE remote_hosts SET owner_id='other' WHERE id=?")
                    .bind(host.as_bytes().as_slice())
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            "removed-account" => {
                sqlx::query("UPDATE users SET owner=0, removed_at=unixepoch() WHERE id=?")
                    .bind(&f.user)
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            "expired" => {
                sqlx::query("UPDATE sessions SET fresh=1")
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            "no-cleanup" => {
                sqlx::query("DELETE FROM remote_login_cleanup")
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            "confirmed" => {
                sqlx::query("UPDATE remote_login_cleanup SET confirmed=1")
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            _ => {}
        }
        // A closed admin window is the one refusal the page can fix with a passkey tap (#563).
        let expected = if rule == "expired" {
            axum::http::StatusCode::PRECONDITION_REQUIRED
        } else {
            axum::http::StatusCode::FORBIDDEN
        };
        assert_eq!(forget_request(&f, host).await, expected, "{rule}");
        assert!(live(&f, host).await, "{rule}");
    }
}

/// Inventory derives retirement from the outbox and certificate expiry, not a removal row.
#[tokio::test]
async fn forget_retired_host_without_removal_record_matches_inventory() {
    let f = fixture().await;
    let host = forget_fixture(&f, false).await;
    sqlx::query("DELETE FROM remote_host_removals WHERE host_id=?")
        .bind(host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(forget_request(&f, host).await, axum::http::StatusCode::OK);
    assert!(!live(&f, host).await);
}

/// Return the browser removal-start status using this fixture's same-origin owner cookie.
async fn removal_start_status(f: &Fixture, host: Uuid) -> axum::http::StatusCode {
    use tower::ServiceExt;
    crate::remote_removal_http::router(f.auth.clone(), removal(f))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri("/remote/hosts/remove/start")
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("__Host-infraternal-session-0-1={}", f.session),
                )
                .body(axum::body::Body::from(json!({"host_id":host}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// POST `payload` to the browser removal router at `path` as the fixture's
/// same-origin session, returning only the status code.
async fn owner_post_status(
    f: &Fixture,
    path: &str,
    payload: serde_json::Value,
) -> axum::http::StatusCode {
    use tower::ServiceExt;
    crate::remote_removal_http::router(f.auth.clone(), removal(f))
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("__Host-infraternal-session-0-1={}", f.session),
                )
                .body(axum::body::Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap()
        .status()
}

/// Send a same-origin owner request through one browser router and decode its JSON response.
async fn removal_json(
    app: &axum::Router,
    session: &str,
    path: &str,
    payload: serde_json::Value,
) -> (axum::http::StatusCode, serde_json::Value) {
    use tower::ServiceExt;
    let response = app
        .clone()
        .oneshot(
            axum::http::Request::builder()
                .method("POST")
                .uri(path)
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("__Host-infraternal-session-0-1={session}"),
                )
                .body(axum::body::Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 32768)
        .await
        .unwrap();
    let value = serde_json::from_slice(&body).unwrap_or_else(|error| {
        panic!(
            "expected JSON from HTTP {status}, got {error}: {}",
            String::from_utf8_lossy(&body)
        )
    });
    (status, value)
}

/// The browser's live cookie cannot use any HTTP removal route as a writer.
#[tokio::test]
async fn managed_delete_http_routes_return_typed_approval_without_writing() {
    use axum::http::StatusCode;
    let f = fixture().await;
    let host = owned_host(&f).await;
    let app = crate::remote_removal_http::router(f.auth.clone(), removal(&f));
    let (status, dry_run) = removal_json(
        &app,
        &f.session,
        "/remote/hosts/remove/start",
        json!({"host_id":host,"uninstall":true}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    for (route, input) in [
        (
            "/remote/hosts/remove/finish",
            json!({"host_id":host,"review":dry_run["review"]}),
        ),
        ("/remote/revocations", json!({"host_id":host})),
    ] {
        let (status, event) = removal_json(&app, &f.session, route, input).await;
        assert_eq!(status, StatusCode::PRECONDITION_REQUIRED);
        assert_eq!(event["action_id"], "remote.host.remove");
        assert_eq!(event["challenge"]["purpose"], "approve_action");
    }
    assert!(live(&f, host).await);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM remote_host_removals")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap(),
        0,
    );
}

/// The dry run uses a live session even after the admin window closes (D427).
#[tokio::test]
async fn expired_admin_window_does_not_block_removal_dry_run() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    sqlx::query("UPDATE sessions SET fresh=1")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        removal_start_status(&f, host).await,
        axum::http::StatusCode::OK
    );
    assert!(
        f.auth
            .session(&f.session, crate::runtime::unix_seconds().unwrap())
            .await
            .is_ok()
    );
    sqlx::query("UPDATE users SET owner=0 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        removal_start_status(&f, host).await,
        axum::http::StatusCode::OK,
        "a Member can renew the passkey window to remove their own host"
    );
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(crate::auth::hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        removal_start_status(&f, host).await,
        axum::http::StatusCode::UNAUTHORIZED,
        "an ended session must not receive the window-expired response"
    );
    assert!(live(&f, host).await);
}

/// A real identity-only tap renews this session, resumes removal and cannot revive a per-action grant (#498).
#[tokio::test]
async fn removal_passkey_renews_same_session_and_cannot_replay() {
    let mut f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    f.auth.admin_window.publish_minutes(5);
    let now = NOW + f.auth.admin_window.seconds() + 1;
    bind_tap(&f.auth, &f.session, json!({"kind":"passkey.add"}), NOW).await;
    let before = f
        .auth
        .session(&f.session, now)
        .await
        .unwrap()
        .session_incarnation;
    let start = service.reauth_start(&f.session, host, now).await.unwrap();
    assert!(
        start["options"]["publicKey"].get("extensions").is_none(),
        "renewal needs no PRF secret"
    );
    let ceremony = str_field(&start, "ceremony");
    let proof = f.software.login(&start, ORIGIN, true);
    let cross_session = crate::auth::random_capability();
    let mut tx = f.auth.pool.begin().await.unwrap();
    insert_session(
        &mut tx,
        &cross_session,
        &f.user,
        "second browser",
        now,
        None,
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
    assert!(f.auth.session(&cross_session, now).await.is_ok());
    assert!(
        service
            .reauth_finish(&f.session, Uuid::new_v4(), ceremony, proof.clone(), now)
            .await
            .is_err()
    );
    assert!(
        service
            .reauth_finish(&cross_session, host, ceremony, proof.clone(), now)
            .await
            .is_err()
    );
    service
        .reauth_finish(&f.session, host, ceremony, proof.clone(), now)
        .await
        .unwrap();
    assert_eq!(
        f.auth
            .fresh_session(&f.session, now)
            .await
            .unwrap()
            .session_incarnation,
        before
    );
    assert!(
        f.auth.add_start(&f.session, now).await.is_err(),
        "renewal must not resurrect the old per-action tap"
    );
    assert!(
        service
            .reauth_finish(&f.session, host, ceremony, proof, now)
            .await
            .is_err()
    );
    let review = service.start(&f.session, host, true, now).await.unwrap();
    assert_eq!(
        service
            .finish_host(&f.session, host, str_field(&review, "review"), now)
            .await
            .unwrap()["state"],
        "pending"
    );
}

/// Unrelated ceremonies, stale requests and authority revoked during the prompt never renew a session (#498).
#[tokio::test]
async fn removal_passkey_rechecks_authority_and_rejects_unrelated_ceremonies() {
    for rule in [
        "unrelated",
        "expired",
        "account-removed",
        "session-revoked",
        "host-revoked",
        "no-uv",
        "wrong-origin",
        "wrong-rp-id",
    ] {
        let mut f = fixture().await;
        let host = owned_host(&f).await;
        let service = removal(&f);
        let now = NOW + f.auth.admin_window.seconds() + 1;
        let start = if rule == "unrelated" {
            f.auth.login_start(&f.user, now).await.unwrap()
        } else {
            service.reauth_start(&f.session, host, now).await.unwrap()
        };
        let proof = match rule {
            "no-uv" => f.software.login(&start, ORIGIN, false),
            "wrong-origin" => f.software.login(&start, "https://evil.example.test", true),
            "wrong-rp-id" => {
                f.software.rp_id = "evil.example.test";
                f.software.login(&start, ORIGIN, true)
            }
            _ => f.software.login(&start, ORIGIN, true),
        };
        match rule {
            "account-removed" => {
                sqlx::query("UPDATE users SET owner=0, removed_at=unixepoch()")
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            "session-revoked" => {
                sqlx::query("DELETE FROM sessions")
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            "host-revoked" => {
                sqlx::query("UPDATE remote_hosts SET revoked_at=1")
                    .execute(&f.auth.pool)
                    .await
                    .unwrap();
            }
            _ => {}
        }
        assert!(
            service
                .reauth_finish(
                    &f.session,
                    host,
                    str_field(&start, "ceremony"),
                    proof,
                    if rule == "expired" { now + 120 } else { now }
                )
                .await
                .is_err(),
            "{rule}"
        );
        assert!(
            f.auth.fresh_session(&f.session, now).await.is_err(),
            "{rule}"
        );
    }
}

/// Concurrent reviews for one host share one pending request and one removal record (#483).
#[tokio::test]
async fn concurrent_second_removal_returns_existing_pending_response() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let first = service.start(&f.session, host, true, NOW).await.unwrap();
    let second = service.start(&f.session, host, true, NOW).await.unwrap();
    let first_review = str_field(&first, "review").to_owned();
    let second_review = str_field(&second, "review").to_owned();
    let (first, second) = tokio::join!(
        service.finish_host(&f.session, host, &first_review, NOW),
        service.finish_host(&f.session, host, &second_review, NOW),
    );
    let first = first.expect("the first review records the offline cleanup");
    let second = second.expect("the second review returns the existing cleanup");
    assert_eq!(first["host_id"], second["host_id"]);
    assert_eq!(first["state"], second["state"]);
    assert_eq!(first["manual"], second["manual"]);
    let removals: i64 =
        sqlx::query_scalar("SELECT count(*) FROM remote_host_removals WHERE host_id=?")
            .bind(host.as_bytes().as_slice())
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
    assert_eq!(
        removals, 1,
        "the second request cannot publish another removal"
    );
}

/// The Inbox route (D398) answers an expired admin window with the report list
/// (no passkey tap is needed), a non-owner 403 and an ended session 401; the
/// earlier per-host report route is gone.
#[tokio::test]
async fn the_inbox_route_answers_by_who_asks() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let inbox = || owner_post_status(&f, "/remote/hosts/access-reports", json!({}));
    sqlx::query("UPDATE sessions SET fresh=1")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(inbox().await, axum::http::StatusCode::OK);
    assert_eq!(
        owner_post_status(&f, "/remote/hosts/access-report", json!({"host_id":host})).await,
        axum::http::StatusCode::NOT_FOUND,
        "the per-host report route is still mounted"
    );
    sqlx::query("UPDATE users SET owner=0 WHERE id=?")
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(
        inbox().await,
        axum::http::StatusCode::FORBIDDEN,
        "a non-owner must not read the Inbox"
    );
    sqlx::query("DELETE FROM sessions WHERE token_hash=?")
        .bind(crate::auth::hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert_eq!(inbox().await, axum::http::StatusCode::UNAUTHORIZED);
}

/// #580: a device has no agent to uninstall and no logins to revoke, so its removal retires
/// it at once. The answer is `removed` (never `pending`), no uninstall obligation is left
/// waiting for a receipt that cannot come, and its mesh node goes with it.
#[tokio::test]
async fn removing_a_device_retires_it_at_once_with_nothing_to_uninstall() {
    let f = fixture().await;
    let host = Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved,hostname) VALUES(?,?,'device',NULL,1,1,'kayg-iphone')")
        .bind(host.as_bytes().as_slice()).bind(&f.user).execute(&f.auth.pool).await.unwrap();
    sqlx::query(
        "INSERT INTO mesh_nodes(id,name,public_key,dataplane_host) VALUES (1,'kayg-iphone',?,?)",
    )
    .bind([9_u8; 32].as_slice())
    .bind(host.to_string())
    .execute(&f.auth.pool)
    .await
    .unwrap();
    let service = removal(&f);
    let start = service.start(&f.session, host, true, NOW).await.unwrap();
    assert_eq!(start["action"]["host"], "kayg-iphone");
    let review = str_field(&start, "review");
    let result = service
        .finish_host(&f.session, host, review, NOW)
        .await
        .unwrap();
    assert_eq!(result["state"], "removed");
    assert_eq!(result["host_cleanup"], "none");
    assert!(result["manual"].is_null());
    assert!(
        result["message"]
            .as_str()
            .unwrap()
            .contains("kayg-iphone was removed"),
        "{result}"
    );
    assert!(!live(&f, host).await, "retired at once, not pending");
    let (confirmed, removals, nodes): (bool, i64, i64) = sqlx::query_as(
        "SELECT (SELECT confirmed FROM remote_login_cleanup WHERE host_id=?1), \
                (SELECT count(*) FROM remote_host_removals WHERE host_id=?1), \
                (SELECT count(*) FROM mesh_nodes)",
    )
    .bind(host.as_bytes().as_slice())
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert!(confirmed, "nothing waits for a host receipt");
    assert_eq!(removals, 0, "no uninstall request was queued");
    assert_eq!(nodes, 0, "the mesh node was retired with the device");
    assert!(
        service
            .finish_host(&f.session, host, review, NOW)
            .await
            .is_err(),
        "a review is single use"
    );
}

/// Every managed delete adapter stops before a write until the exact shared approval.
#[tokio::test]
async fn managed_host_removal_routes_cannot_start_a_writer_without_approval() {
    use crate::auth::people_removal::PeopleRemoval;
    use infraternal_plugin_api::authority::Surface;

    let mut f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    let host_id = host.to_string();
    let key = random();
    let key_hash = hash(&key);
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'fixture','[\"hosts:write\"]',?,?,?)")
        .bind(&key_hash).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let audit_id: i64 = sqlx::query_scalar(
        "INSERT INTO api_action_audit(key_id,person_id,action_id,target_id,state,occurred_at)
         VALUES(?,?,'remote.host.remove',?,'pending',?) RETURNING id",
    )
    .bind(&key_hash)
    .bind(&f.user)
    .bind(&host_id)
    .bind(NOW)
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    let key = crate::api_actions::AuthorizedKey {
        key_id: key_hash,
        person_id: f.user.clone(),
        device: "fixture".to_owned(),
    };

    let revoke = serde_json::to_value(
        service
            .request_browser_removal(&f.session, host, None, Surface::Web, None, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(revoke["action_id"], "remote.host.remove");
    f.auth
        .action_approvals
        .refuse(&f.auth, &f.session, str_field(&revoke, "request_id"), NOW)
        .await
        .unwrap();

    assert_eq!(
        service.review_with_key(&f.user, host).await.unwrap()["dry_run"],
        true
    );
    let scoped = serde_json::to_value(
        service
            .request_key_removal(&key, host, audit_id, Surface::Mcp, None, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(scoped["challenge"]["purpose"], "approve_action");
    f.auth
        .action_approvals
        .refuse(&f.auth, &f.session, str_field(&scoped, "request_id"), NOW)
        .await
        .unwrap();
    let dry_run = service.start(&f.session, host, true, NOW).await.unwrap();
    let reviewed = serde_json::to_value(
        service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&dry_run, "review")),
                Surface::Web,
                None,
                NOW,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(reviewed["code"], "approval_needed");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM remote_host_removals")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap(),
        0,
    );
    let request = str_field(&reviewed, "request_id");
    let live = f
        .auth
        .action_approvals
        .browser_host_result(&f.auth, &f.session, request, NOW)
        .await
        .unwrap();
    assert_eq!(
        live["state"], "pending",
        "a live browser request must not be lost"
    );
    let start = f
        .auth
        .action_approvals
        .approval_start(&f.auth, &f.session, request, NOW)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    let (socket, _peer) = UnixStream::pair().unwrap();
    let people = PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::default(),
    );
    let result = f
        .auth
        .action_approvals
        .approval_finish(
            &f.auth,
            &people,
            Some(&service),
            #[cfg(all(feature = "ssh", feature = "remote"))]
            None,
            &f.session,
            request,
            str_field(&start, "ceremony"),
            proof,
            NOW,
        )
        .await
        .unwrap();
    assert_eq!(result["host_id"], host_id);
    let first = f
        .auth
        .action_approvals
        .browser_host_result(&f.auth, &f.session, request, NOW)
        .await
        .unwrap();
    assert_eq!(first["target"], host_id);
    assert!(first["audit_id"].is_i64());
    let mut restarted = f.auth.clone();
    restarted.action_approvals = crate::auth::people_command::PeopleCommands::default();
    assert_eq!(
        restarted
            .action_approvals
            .browser_host_result(&restarted, &f.session, request, NOW)
            .await
            .unwrap(),
        first
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM remote_host_removals")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap(),
        1,
    );
}

/// Finished host removals free live slots and keep their safe receipt after cache eviction.
#[tokio::test]
async fn completed_host_removals_leave_room_for_new_approvals() {
    use crate::auth::people_removal::PeopleRemoval;
    use infraternal_plugin_api::authority::Surface;

    let mut f = fixture().await;
    let service = removal(&f);
    let bearer = random();
    let key_hash = hash(&bearer);
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'fixture','[\"hosts:write\"]',?,?,?)")
        .bind(&key_hash).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let key = crate::api_actions::AuthorizedKey {
        key_id: key_hash,
        person_id: f.user.clone(),
        device: "fixture".to_owned(),
    };
    let (socket, _peer) = UnixStream::pair().unwrap();
    let people = PeopleRemoval::new(
        crate::enrollment::EnrollmentStore::new(f.auth.pool.clone()),
        EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::default(),
    );

    let mut first = None;
    // The thirteenth removal displaces the oldest of the twelve cached details.
    for offset in 0..13 {
        let now = NOW + offset;
        let host = owned_host(&f).await;
        let host_id = host.to_string();
        let audit_id: i64 = sqlx::query_scalar(
            "INSERT INTO api_action_audit(key_id,person_id,action_id,target_id,state,occurred_at)
             VALUES(?,?,'remote.host.remove',?,'pending',?) RETURNING id",
        )
        .bind(&key.key_id)
        .bind(&f.user)
        .bind(&host_id)
        .bind(now)
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
        let challenge = serde_json::to_value(
            service
                .request_key_removal(&key, host, audit_id, Surface::Mcp, None, now)
                .await
                .unwrap(),
        )
        .unwrap();
        let request = str_field(&challenge, "request_id");
        let start = f
            .auth
            .action_approvals
            .approval_start(&f.auth, &f.session, request, now)
            .await
            .unwrap();
        let proof = f.software.login(&start, ORIGIN, true);
        let result = f
            .auth
            .action_approvals
            .approval_finish(
                &f.auth,
                &people,
                Some(&service),
                #[cfg(all(feature = "ssh", feature = "remote"))]
                None,
                &f.session,
                request,
                str_field(&start, "ceremony"),
                proof,
                now,
            )
            .await
            .unwrap();
        assert_eq!(result["host_id"], host_id);
        if offset == 0 {
            let fresh = f
                .auth
                .action_approvals
                .result_scoped(
                    &f.auth,
                    &bearer,
                    request,
                    crate::auth::people_command::ReceiptScope::Hosts,
                    now,
                )
                .await
                .unwrap();
            first = Some((request.to_owned(), host_id, fresh));
        }
    }

    let (request, target, fresh) = first.unwrap();
    let first_receipt = f
        .auth
        .action_approvals
        .result_scoped(
            &f.auth,
            &bearer,
            &request,
            crate::auth::people_command::ReceiptScope::Hosts,
            NOW + 13,
        )
        .await
        .unwrap();
    assert_eq!(first_receipt["state"], "done");
    assert_eq!(first_receipt["action"], "remote.host.remove");
    assert_eq!(first_receipt["target"], target);
    assert_eq!(first_receipt["outcome"], "success");
    assert!(first_receipt["audit_id"].is_i64());
    let retry = f
        .auth
        .action_approvals
        .result_scoped(
            &f.auth,
            &bearer,
            &request,
            crate::auth::people_command::ReceiptScope::Hosts,
            NOW + 14,
        )
        .await
        .unwrap();
    assert_eq!(retry, first_receipt);
    assert_eq!(
        fresh, first_receipt,
        "receipt changed when its cached detail was evicted"
    );
    let mut restarted = f.auth.clone();
    restarted.action_approvals = crate::auth::people_command::PeopleCommands::default();
    let recovered = restarted
        .action_approvals
        .result_scoped(
            &restarted,
            &bearer,
            &request,
            crate::auth::people_command::ReceiptScope::Hosts,
            NOW + 15,
        )
        .await
        .unwrap();
    assert_eq!(fresh, recovered);
}

/// The requested change and the approval refusal settle together.
#[tokio::test]
async fn scoped_host_refusal_finishes_the_requested_action_audit() {
    use infraternal_plugin_api::authority::Surface;
    let f = fixture().await;
    let host = owned_host(&f).await;
    let key_hash = hash(&random());
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,hard_expires_at) VALUES(?,?,'fixture','[\"hosts:write\"]',?,?,?)")
        .bind(&key_hash).bind(&f.user).bind(NOW).bind(NOW+DAY).bind(NOW+DAY)
        .execute(&f.auth.pool).await.unwrap();
    let audit_id: i64 = sqlx::query_scalar(
        "INSERT INTO api_action_audit(key_id,person_id,action_id,target_id,state,occurred_at)
         VALUES(?,?,'remote.host.remove',?,'pending',?) RETURNING id",
    )
    .bind(&key_hash)
    .bind(&f.user)
    .bind(host.to_string())
    .bind(NOW)
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    let key = crate::api_actions::AuthorizedKey {
        key_id: key_hash,
        person_id: f.user.clone(),
        device: "fixture".to_owned(),
    };
    let answer = serde_json::to_value(
        removal(&f)
            .request_key_removal(&key, host, audit_id, Surface::Mcp, None, NOW)
            .await
            .unwrap(),
    )
    .unwrap();
    f.auth
        .action_approvals
        .refuse(&f.auth, &f.session, str_field(&answer, "request_id"), NOW)
        .await
        .unwrap();
    for after_sweep in [false, true] {
        if after_sweep {
            crate::api_actions::prune_audit(&f.auth.pool, NOW + 7200)
                .await
                .unwrap();
        }
        let row: (String, Option<String>) =
            sqlx::query_as("SELECT state,result FROM api_action_audit WHERE id=?")
                .bind(audit_id)
                .fetch_one(&f.auth.pool)
                .await
                .unwrap();
        assert_eq!(
            row,
            ("denied".to_owned(), Some("approval_refused".to_owned()))
        );
    }
}

/// Revoking the requester session during a browser host wait wakes immediately and frees the permit.
#[tokio::test]
async fn browser_host_wait_wakes_on_revocation_and_frees_permit() {
    use infraternal_plugin_api::authority::Surface;
    let f = fixture().await;
    let host = owned_host(&f).await;
    f.auth.set_test_http_time(NOW);
    let service = removal(&f);
    let dry_run = service.start(&f.session, host, true, NOW).await.unwrap();
    let reviewed = serde_json::to_value(
        service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&dry_run, "review")),
                Surface::Web,
                None,
                NOW,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let request = str_field(&reviewed, "request_id").to_owned();
    let permits_before = f.auth.join_approval_waiters.available_permits();
    let waiter = tokio::spawn({
        let auth = f.auth.clone();
        let session = f.session.clone();
        async move {
            auth.action_approvals
                .wait_for_browser_host_result(&auth, &session, &request, NOW)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while f.auth.join_approval_waiters.available_permits() == permits_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("browser wait should acquire a waiter permit");
    f.auth.logout(&f.session).await.unwrap();
    let outcome = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("revocation must wake the browser wait before the 15 s timeout")
        .unwrap();
    assert!(matches!(outcome, Err(crate::auth::Error::Denied)));
    assert_eq!(
        f.auth.join_approval_waiters.available_permits(),
        permits_before
    );
}

/// Under a paused clock, a browser host wait caps at 15 s and returns the final receipt past deadline.
#[tokio::test]
async fn browser_host_wait_returns_on_deadline_under_paused_clock() {
    use infraternal_plugin_api::authority::Surface;
    let f = fixture().await;
    let host = owned_host(&f).await;
    f.auth.set_test_http_time(NOW);
    let service = removal(&f);
    let dry_run = service.start(&f.session, host, true, NOW).await.unwrap();
    let reviewed = serde_json::to_value(
        service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&dry_run, "review")),
                Surface::Web,
                None,
                NOW,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let request = str_field(&reviewed, "request_id").to_owned();
    let permits_before = f.auth.join_approval_waiters.available_permits();
    tokio::time::pause();
    let waiter = tokio::spawn({
        let auth = f.auth.clone();
        let session = f.session.clone();
        let request = request.clone();
        async move {
            auth.action_approvals
                .wait_for_browser_host_result(&auth, &session, &request, NOW)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while f.auth.join_approval_waiters.available_permits() == permits_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    tokio::time::advance(Duration::from_secs(16)).await;
    tokio::time::resume();
    let pending = waiter.await.unwrap().unwrap();
    assert_eq!(pending["state"], "pending");
    assert_eq!(
        f.auth.join_approval_waiters.available_permits(),
        permits_before
    );
    // Past the approval deadline, the wait returns the final non-pending receipt immediately.
    let past_deadline = pending["expires"].as_i64().unwrap() + 1;
    f.auth.set_test_http_time(past_deadline);
    let expired = f
        .auth
        .action_approvals
        .wait_for_browser_host_result(&f.auth, &f.session, &request, past_deadline)
        .await
        .unwrap();
    assert_eq!(expired["state"], "expired");
    assert_eq!(
        f.auth.join_approval_waiters.available_permits(),
        permits_before
    );
}

/// Complete one native Console passkey handoff linked to an optional enrolled host/device.
async fn redeem_native_console(
    f: &mut Fixture,
    host_id: Option<Uuid>,
) -> Result<zeroize::Zeroizing<String>> {
    use super::native_sign_in::{Authorize, Redeem};
    let verifier = random();
    let challenge = hash(&verifier);
    let action = TapAction::NativeSignIn {
        challenge: challenge.clone(),
    };
    let start = f
        .auth
        .discoverable_login_start_from(NOW, None, Some(&action))
        .await
        .unwrap();
    let mut proof = f.software.login(&start, ORIGIN, true);
    proof["response"]["userHandle"] =
        json!(B64.encode(Uuid::parse_str(&f.user).unwrap().as_bytes()));
    let browser = f
        .auth
        .pending_login_finish(str_field(&start, "ceremony"), proof, "Native app", NOW)
        .await
        .unwrap();
    let code = f
        .auth
        .native_authorize(
            &browser,
            Authorize {
                pending_transaction: super::sessions::pending_transaction(&browser),
                challenge,
            },
            NOW,
        )
        .await
        .unwrap();
    f.auth
        .native_redeem(
            Redeem {
                code: code.to_string(),
                verifier,
                host_id: host_id.map(|id| id.to_string()),
            },
            NOW,
        )
        .await
}

/// D427: removing an enrolled iPhone (`mode='device'`) ends both mesh access and its linked
/// Console sign-in in one transaction, audits the revocation, and closes live links.
#[tokio::test]
async fn removing_enrolled_device_ends_mesh_and_linked_console_sign_in() {
    let mut f = fixture().await;
    let device = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved,hostname) \
         VALUES(?,?,'device',NULL,1,1,'kayg-iphone')",
    )
    .bind(device.as_bytes().as_slice())
    .bind(&f.user)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mesh_nodes(id,name,public_key,dataplane_host) VALUES (1,'kayg-iphone',?,?)",
    )
    .bind([9_u8; 32].as_slice())
    .bind(device.to_string())
    .execute(&f.auth.pool)
    .await
    .unwrap();

    // Another person's host or a malformed host_id cannot be linked.
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('other','other',0,'unused','other','Other')")
        .execute(&f.auth.pool).await.unwrap();
    let other_host = Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES(?,'other','device',NULL,1)")
        .bind(other_host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(
        redeem_native_console(&mut f, Some(other_host))
            .await
            .is_err()
    );

    let console_token = redeem_native_console(&mut f, Some(device)).await.unwrap();
    assert_eq!(
        f.auth.session(&console_token, NOW).await.unwrap().user_id,
        f.user
    );

    let mut revocations = f.auth.revocation_events(&f.user);
    let service = removal(&f);
    let start = service.start(&f.session, device, true, NOW).await.unwrap();
    let review = str_field(&start, "review");
    let result = service
        .finish_host(&f.session, device, review, NOW)
        .await
        .unwrap();
    assert_eq!(result["state"], "removed");
    assert!(!live(&f, device).await);

    // The linked Console sign-in is gone and live links receive its revocation event.
    assert!(f.auth.session(&console_token, NOW).await.is_err());
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), Some(hash(&console_token)));

    // D154 audit recorded the linked Console revocation in the same transaction.
    let audit: Vec<(String, String)> = sqlx::query_as(
        "SELECT user_id,detail_json FROM mesh_audit WHERE action='auth.native.revoke'",
    )
    .fetch_all(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].0, f.user);
    let detail: serde_json::Value = serde_json::from_str(&audit[0].1).unwrap();
    assert_eq!(detail["host_id"], device.to_string());
    assert_eq!(detail["reason"], "device_removed");

    // A removed device cannot mint a new linked Console sign-in.
    assert!(redeem_native_console(&mut f, Some(device)).await.is_err());
}

/// D427: removing an enrolled Mac (`mode='rootful'`) immediately ends all linked Console
/// sign-ins in the same transaction, even while host cleanup is still pending.
#[tokio::test]
async fn removing_enrolled_mac_ends_linked_console_sign_ins_immediately() {
    let mut f = fixture().await;
    let mac = owned_host(&f).await;
    let first = redeem_native_console(&mut f, Some(mac)).await.unwrap();
    let second = redeem_native_console(&mut f, Some(mac)).await.unwrap();
    assert!(f.auth.session(&first, NOW).await.is_ok());
    assert!(f.auth.session(&second, NOW).await.is_ok());

    let mut revocations = f.auth.revocation_events(&f.user);
    let service = removal(&f);
    let start = service.start(&f.session, mac, true, NOW).await.unwrap();
    let review = str_field(&start, "review");
    let result = service
        .finish_host(&f.session, mac, review, NOW)
        .await
        .unwrap();
    assert_eq!(result["state"], "pending");

    // Both linked Console sessions ended immediately; the browser session survived.
    assert!(f.auth.session(&first, NOW).await.is_err());
    assert!(f.auth.session(&second, NOW).await.is_err());
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
    // Multiple revoked sessions publish a broad account wake (None) so every live link checks SQL.
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), None);

    let audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mesh_audit WHERE action='auth.native.revoke' AND user_id=?",
    )
    .bind(&f.user)
    .fetch_one(&f.auth.pool)
    .await
    .unwrap();
    assert_eq!(audit_count, 2);

    // A host with a pending removal cannot mint a new linked Console sign-in.
    assert!(redeem_native_console(&mut f, Some(mac)).await.is_err());
}

/// P1-1: host self-uninstall (`commit_revocation_intent` via `EnrollmentStore`) ends linked
/// Console sign-ins in the same transaction, audits them, and publishes revocations.
#[tokio::test]
async fn self_uninstall_ends_linked_console_sign_in() {
    let mut f = fixture().await;
    let host = owned_host(&f).await;
    let console = redeem_native_console(&mut f, Some(host)).await.unwrap();
    let unlinked = redeem_native_console(&mut f, None).await.unwrap();

    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.set_auth(f.auth.clone());
    let mut revocations = f.auth.revocation_events(&f.user);

    // Rollback atomicity (P3-4): a rolled-back transaction leaves the Console session alive.
    {
        let mut rolled = f.auth.pool.begin().await.unwrap();
        let rows = Auth::revoke_host_console_sessions_tx(&mut rolled, host, NOW)
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        rolled.rollback().await.unwrap();
    }
    assert!(f.auth.session(&console, NOW).await.is_ok());

    // Self-uninstall commits via the common `commit_revocation_intent` sink.
    let tx = f.auth.pool.begin().await.unwrap();
    let pending = store.commit_revocation_intent(tx, host, NOW).await.unwrap();
    assert!(pending);

    assert!(f.auth.session(&console, NOW).await.is_err());
    // Unlinked (NULL host_id) Console sign-in and browser session survive unrelated host removal.
    assert!(f.auth.session(&unlinked, NOW).await.is_ok());
    assert!(f.auth.session(&f.session, NOW).await.is_ok());
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), Some(hash(&console)));
}

/// P1-1: abandoned bootstrap retirement (`deny_abandoned_bootstrap`) and startup retirement
/// (`retire_unfinished_bootstraps`) both end linked Console sign-ins in the same transaction.
#[tokio::test]
async fn bootstrap_retirement_ends_linked_console_sign_in() {
    let mut f = fixture().await;
    let abandoned = owned_host(&f).await;
    let unfinished = owned_host(&f).await;
    for host in [abandoned, unfinished] {
        sqlx::query("INSERT INTO remote_bootstrap_retirement_intents(host_id) VALUES(?)")
            .bind(host.as_bytes().as_slice())
            .execute(&f.auth.pool)
            .await
            .unwrap();
    }
    let tok_abandoned = redeem_native_console(&mut f, Some(abandoned))
        .await
        .unwrap();
    let tok_unfinished = redeem_native_console(&mut f, Some(unfinished))
        .await
        .unwrap();

    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.set_auth(f.auth.clone());

    let mut revocations = f.auth.revocation_events(&f.user);
    store
        .deny_abandoned_bootstrap(&f.user, abandoned, NOW)
        .await
        .unwrap();
    assert!(f.auth.session(&tok_abandoned, NOW).await.is_err());
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), Some(hash(&tok_abandoned)));

    store.retire_unfinished_bootstraps().await.unwrap();
    assert!(f.auth.session(&tok_unfinished, NOW).await.is_err());
    assert!(revocations.has_changed().unwrap());
    assert_eq!(
        *revocations.borrow_and_update(),
        Some(hash(&tok_unfinished))
    );
}

/// P3-4: `forget_publish` ends any remaining linked Console sign-in in the same transaction
/// and publishes its revocation event.
#[tokio::test]
async fn forget_unreachable_host_ends_linked_console_sign_in() {
    let mut f = fixture().await;
    let host = owned_host(&f).await;
    let console = redeem_native_console(&mut f, Some(host)).await.unwrap();
    // Seed a pending unreachable removal directly so forget_publish is the path that ends Console.
    sqlx::query(
        "INSERT INTO remote_host_removals(host_id,owner_id,requested_at,uninstall,host_cleanup) \
         VALUES(?,?,1,1,'unreachable')",
    )
    .bind(host.as_bytes().as_slice())
    .bind(&f.user)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO remote_certificates(fingerprint,host_id,issuer_fingerprint,public_key,execution_uid,not_before,not_after) \
         VALUES(?,?,?,?,0,1,?)",
    )
    .bind([7_u8; 32].as_slice())
    .bind(host.as_bytes().as_slice())
    .bind([8_u8; 32].as_slice())
    .bind([9_u8; 32].as_slice())
    .bind(604_801_i64)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    sqlx::query("INSERT INTO remote_login_cleanup(host_id,person_id,confirmed) VALUES(?,?,0)")
        .bind(host.as_bytes().as_slice())
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();

    let mut revocations = f.auth.revocation_events(&f.user);
    let service = removal(&f);
    let result = service.forget_browser(&f.session, host, NOW).await.unwrap();
    assert_eq!(result["state"], "forgotten");
    assert!(f.auth.session(&console, NOW).await.is_err());
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), Some(hash(&console)));
}

/// P1-1: removing an account ends its linked Console sign-in in the same transaction
/// and publishes an account-wide revocation wake.
#[tokio::test]
async fn removing_account_ends_linked_console_sign_in() {
    let f = fixture().await;
    let member = Uuid::new_v4();
    let member_id = member.to_string();
    sqlx::query(
        "INSERT INTO users(id,name,owner,recovery_hash,username,display_name) \
         VALUES(?,'Member',0,'unused','member','Member')",
    )
    .bind(&member_id)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    let host = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved) \
         VALUES(?,?,'device',NULL,1,1)",
    )
    .bind(host.as_bytes().as_slice())
    .bind(&member_id)
    .execute(&f.auth.pool)
    .await
    .unwrap();
    let console = random();
    sqlx::query(
        "INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked,native_console,host_id,login_sequence) \
         VALUES(?,?,'Native app',?,0,1,1,?,42)",
    )
    .bind(hash(&console))
    .bind(&member_id)
    .bind(NOW + 300)
    .bind(host.as_bytes().as_slice())
    .execute(&f.auth.pool)
    .await
    .unwrap();
    assert!(f.auth.session(&console, NOW).await.is_ok());

    let mut revocations = f.auth.revocation_events(&member_id);
    let (socket, _peer) = tokio::net::UnixStream::pair().unwrap();
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.set_auth(f.auth.clone());
    let people = crate::auth::people_removal::PeopleRemoval::new(
        store,
        crate::embedded::EmbeddedAgent::from_test_socket(socket),
        crate::remote_runtime::RemoteHosts::from_source(None),
    );
    let action: TapAction =
        serde_json::from_value(json!({"kind":"people.remove","id":member_id})).unwrap();
    sqlx::query("UPDATE sessions SET fresh=?,tap_action=? WHERE token_hash=?")
        .bind(NOW)
        .bind(super::action_tap::digest(&action))
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    people
        .remove(&f.auth, &f.session, member_id.clone(), NOW)
        .await
        .unwrap();

    assert!(f.auth.session(&console, NOW).await.is_err());
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), None);
}

/// P3-A: Console session revocations are published only AFTER the SQLite transaction commits,
/// never before commit (using `PublicationPause` and an uncommitted transaction check).
#[tokio::test]
async fn console_revocation_publishes_only_after_commit() {
    let mut f = fixture().await;
    let host = owned_host(&f).await;
    let console = redeem_native_console(&mut f, Some(host)).await.unwrap();

    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.set_auth(f.auth.clone());
    let mut revocations = f.auth.revocation_events(&f.user);

    // Acquire the SQLite writer lock on a second connection so `commit_revocation_intent`'s
    // transaction cannot commit until we release it, proving no wake fires before commit.
    let mut blocker = f.auth.pool.acquire().await.unwrap();
    sqlx::query("BEGIN IMMEDIATE")
        .execute(&mut *blocker)
        .await
        .unwrap();

    let store_task = store.clone();
    let handle = tokio::spawn(async move {
        let tx = store_task.0.begin().await.unwrap();
        store_task
            .commit_revocation_intent(tx, host, NOW)
            .await
            .unwrap()
    });
    tokio::task::yield_now().await;
    // Before commit: no revocation event has been published yet.
    assert!(
        !revocations.has_changed().unwrap(),
        "revocation must not publish before transaction commit"
    );

    sqlx::query("ROLLBACK")
        .execute(&mut *blocker)
        .await
        .unwrap();
    drop(blocker);

    assert!(handle.await.unwrap());
    // After commit: the revocation event is published AND SQLite already reflects deletion.
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), Some(hash(&console)));
    assert!(f.auth.session(&console, NOW).await.is_err());
}

/// A standalone Console revocation and a device removal both wake the engine that
/// tells nodes to cut the direct terminals of a sign-in that ended, exactly as a
/// logout does; neither depends on a plugin being enabled.
#[tokio::test]
async fn console_revocation_wakes_the_engine_that_cuts_direct_terminals() {
    let mut f = fixture().await;
    let host = owned_host(&f).await;
    let woken = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = woken.clone();
    f.auth.on_sign_out(std::sync::Arc::new(move || {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }));
    // The person revokes a Console login by its number.
    let console = redeem_native_console(&mut f, Some(host)).await.unwrap();
    let number: i64 = sqlx::query_scalar("SELECT login_sequence FROM sessions WHERE token_hash=?")
        .bind(hash(&console))
        .fetch_one(&f.auth.pool)
        .await
        .unwrap();
    let request: super::native_sign_in::RevokeConsole =
        serde_json::from_value(serde_json::json!({ "id": number.to_string() })).unwrap();
    f.auth
        .native_revoke(&f.session, request, NOW)
        .await
        .unwrap();
    assert_eq!(woken.load(std::sync::atomic::Ordering::SeqCst), 1);
    // A device removal ends linked Console logins and wakes it too.
    let second = redeem_native_console(&mut f, Some(host)).await.unwrap();
    let mut tx = f.auth.pool.begin().await.unwrap();
    let revoked = Auth::revoke_host_console_sessions_tx(&mut tx, host, NOW)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert!(
        !revoked.is_empty(),
        "the second login was linked to the device"
    );
    let _ = second;
    f.auth.publish_console_revocations(revoked);
    assert_eq!(woken.load(std::sync::atomic::Ordering::SeqCst), 2);
}

/// Approving a host removal ends the host's native Console session and closes its live WebSocket.
#[tokio::test]
async fn approved_host_removal_ends_native_console_session_and_socket() {
    use crate::auth::people_removal::PeopleRemoval;
    use futures_util::StreamExt as _;
    use infraternal_plugin_api::authority::Surface;

    let mut f = fixture().await;
    let now = crate::runtime::unix_seconds().unwrap();
    sqlx::query("UPDATE sessions SET expires=?, fresh=? WHERE user_id=?")
        .bind(now + 3600)
        .bind(now)
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let host = owned_host(&f).await;
    let console = random();
    sqlx::query(
        "INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked,native_console,host_id,login_sequence) \
         VALUES(?,?,'Native app',?,0,1,1,?,7)",
    )
    .bind(hash(&console))
    .bind(&f.user)
    .bind(now + 3600)
    .bind(host.as_bytes().as_slice())
    .execute(&f.auth.pool)
    .await
    .unwrap();
    assert!(f.auth.session(&console, now).await.is_ok());

    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.set_auth(f.auth.clone());
    let service = crate::remote_removal::Removal::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        store.clone(),
        crate::remote_runtime::RemoteHosts::default(),
        std::env::temp_dir(),
    );
    let people = PeopleRemoval::new(
        store,
        crate::embedded::EmbeddedAgent::unavailable(),
        crate::remote_runtime::RemoteHosts::default(),
    );

    // Open a real WebSocket authenticated by the host's native Console session.
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        crate::embedded::EmbeddedAgent::unavailable(),
    )
    .await
    .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, crate::websocket::router(state))
            .await
            .unwrap();
    });
    let cookie = format!("__Host-infraternal-session-0-1={console}");
    let (mut console_ws, _) = tokio_tungstenite::connect_async(test_ws_request(address, &cookie))
        .await
        .unwrap();
    assert_server_hello(&mut console_ws).await;
    let hello = infraternal_protocol::Frame::Hello {
        version: 1,
        caps: 0,
        client_info: "console-removal-fixture",
    };
    client_ws_send(&mut console_ws, 0, &hello).await;
    read_welcome(&mut console_ws).await;

    let mut revocations = f.auth.revocation_events(&f.user);
    let dry_run = service.start(&f.session, host, true, now).await.unwrap();
    let reviewed = serde_json::to_value(
        service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&dry_run, "review")),
                Surface::Web,
                None,
                now,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let request = str_field(&reviewed, "request_id");
    let start = f
        .auth
        .action_approvals
        .approval_start(&f.auth, &f.session, request, now)
        .await
        .unwrap();
    let proof = f.software.login(&start, ORIGIN, true);
    let _result = f
        .auth
        .action_approvals
        .approval_finish(
            &f.auth,
            &people,
            Some(&service),
            #[cfg(all(feature = "ssh", feature = "remote"))]
            None,
            &f.session,
            request,
            str_field(&start, "ceremony"),
            proof,
            now,
        )
        .await
        .unwrap();

    assert!(f.auth.session(&console, now).await.is_err());
    assert!(revocations.has_changed().unwrap());
    assert_eq!(*revocations.borrow_and_update(), Some(hash(&console)));
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(frame) = console_ws.next().await {
            if matches!(
                frame,
                Ok(tokio_tungstenite::tungstenite::Message::Close(_)) | Err(_)
            ) {
                return true;
            }
        }
        true
    })
    .await
    .expect("native Console WebSocket must close when its host removal is approved");
    assert!(closed);
    server.abort();
}

/// A closed notification source wakes a pending browser wait with a denial.
#[tokio::test]
async fn browser_host_wait_errors_on_closed_channel() {
    use infraternal_plugin_api::authority::Surface;
    let f = fixture().await;
    let host = owned_host(&f).await;
    f.auth.set_test_http_time(NOW);
    let service = removal(&f);
    let dry_run = service.start(&f.session, host, true, NOW).await.unwrap();
    let reviewed = serde_json::to_value(
        service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&dry_run, "review")),
                Surface::Web,
                None,
                NOW,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let request = str_field(&reviewed, "request_id").to_owned();
    let permits_before = f.auth.join_approval_waiters.available_permits();
    let waiter = tokio::spawn({
        let auth = f.auth.clone();
        let session = f.session.clone();
        async move {
            auth.action_approvals
                .wait_for_browser_host_result(&auth, &session, &request, NOW)
                .await
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        while f.auth.join_approval_waiters.available_permits() == permits_before {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    f.auth.revocation_events(&f.user).close_source_for_test();
    let outcome = tokio::time::timeout(Duration::from_secs(2), waiter)
        .await
        .expect("closed channel must wake the wait immediately")
        .unwrap();
    assert!(matches!(outcome, Err(crate::auth::Error::Denied)));
    assert_eq!(
        f.auth.join_approval_waiters.available_permits(),
        permits_before
    );
}

/// A ready timeout and a buffered update cannot hide loss of either notification source.
#[tokio::test]
async fn browser_host_wait_denies_closure_with_ready_timeout_and_update() {
    use infraternal_plugin_api::authority::Surface;

    let f = fixture().await;
    let host = owned_host(&f).await;
    f.auth.set_test_http_time(NOW);
    let service = removal(&f);
    let dry_run = service.start(&f.session, host, true, NOW).await.unwrap();
    let reviewed = serde_json::to_value(
        service
            .request_browser_removal(
                &f.session,
                host,
                Some(str_field(&dry_run, "review")),
                Surface::Web,
                None,
                NOW,
            )
            .await
            .unwrap(),
    )
    .unwrap();
    let request = str_field(&reviewed, "request_id");
    let permits_before = f.auth.join_approval_waiters.available_permits();

    for (events, key) in [
        (&f.auth.join_approval_changes, hash(request)),
        (&f.auth.revocations, f.user.clone()),
    ] {
        let source = events.subscribe(&key);
        let waiter = f
            .auth
            .action_approvals
            .wait_for_browser_host_result(&f.auth, &f.session, request, NOW);
        tokio::pin!(waiter);
        tokio::time::timeout(Duration::from_secs(5), async {
            tokio::select! {
                biased;
                outcome = &mut waiter => panic!("wait ended before source loss: {outcome:?}"),
                () = async {
                    while f.auth.join_approval_waiters.available_permits() == permits_before {
                        tokio::task::yield_now().await;
                    }
                } => {}
            }
        })
        .await
        .expect("browser wait should acquire a waiter permit");

        // The waiter stays unpolled while both wake sources become ready. A watch can
        // return its buffered update once even after its sender has closed.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(16)).await;
        events.publish(&key, None);
        source.close_source_for_test();
        tokio::time::resume();
        let outcome = (&mut waiter).await;

        assert!(
            matches!(outcome, Err(crate::auth::Error::Denied)),
            "{outcome:?}"
        );
        assert_eq!(
            f.auth.join_approval_waiters.available_permits(),
            permits_before
        );
    }
}

/// The host recorded in `server_settings.server_agent_host_id` cannot be removed or forgotten
/// through review, browser approval, API-key review, or an already-opened review (#901). Every
/// refusal has its own protected-host error, and the browser routes answer 409 with the plain
/// reason.
#[tokio::test]
async fn server_agent_host_removal_is_refused() {
    use infraternal_plugin_api::authority::Surface;

    let f = fixture().await;
    let server_agent = owned_host(&f).await;
    let other = owned_host(&f).await;
    let service = removal(&f);
    mark_server_agent(&f, server_agent).await;

    assert!(matches!(
        service.start(&f.session, server_agent, true, NOW).await,
        Err(crate::auth::Error::ServerAgentProtected)
    ));
    assert!(matches!(
        service.review_with_key(&f.user, server_agent).await,
        Err(crate::auth::Error::ServerAgentProtected)
    ));
    assert!(matches!(
        service
            .request_browser_removal(&f.session, server_agent, None, Surface::Web, None, NOW)
            .await,
        Err(crate::auth::Error::ServerAgentProtected)
    ));

    // A review opened before the host became the server agent is still refused on apply.
    let started = service.start(&f.session, other, true, NOW).await.unwrap();
    let review = str_field(&started, "review");
    mark_server_agent(&f, other).await;
    assert!(matches!(
        service.finish_host(&f.session, other, review, NOW).await,
        Err(crate::auth::Error::ServerAgentProtected)
    ));
    assert!(live(&f, other).await);

    // Forget follows the same rule on every entry point for an eligible host.
    let forgotten = forget_fixture(&f, true).await;
    mark_server_agent(&f, forgotten).await;
    assert!(matches!(
        service.review_forget_with_key(&f.user, forgotten).await,
        Err(crate::auth::Error::ServerAgentProtected)
    ));
    let now = crate::runtime::unix_seconds().unwrap();
    let key = "fixture-server-agent-key-never-print";
    let key_hash = hash(key);
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'fixture-cli','[\"hosts:write\"]',?,?,0)")
        .bind(&key_hash)
        .bind(&f.user)
        .bind(now)
        .bind(now + 3600)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        service
            .forget_with_key(&key_hash, &f.user, forgotten, 0, now)
            .await,
        Err(crate::auth::Error::ServerAgentProtected)
    ));
    // Forget in the browser needs a fresh admin window. The calls above at NOW raised the
    // session clock floor to NOW, so the session must also outlive NOW, or the session read
    // refuses before the protected-host check is reached.
    sqlx::query("UPDATE sessions SET fresh=?,expires=? WHERE token_hash=?")
        .bind(now)
        .bind(NOW + 3600)
        .bind(hash(&f.session))
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(matches!(
        service.forget_browser(&f.session, forgotten, now).await,
        Err(crate::auth::Error::ServerAgentProtected)
    ));

    // The browser routes answer 409 with the plain reason and a stable code, never 401/403/404.
    // The server records one agent host, so marking `forgotten` above moved the mark off
    // `other`; put it back for the removal routes.
    mark_server_agent(&f, other).await;
    let app = crate::remote_removal_http::router(f.auth.clone(), removal(&f));
    let (status, body) = removal_json(
        &app,
        &f.session,
        "/remote/hosts/remove/start",
        json!({"host_id": other, "uninstall": true}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CONFLICT);
    assert_eq!(
        body,
        json!({
            "error": "This is the infraternal agent on your server, so it can't be removed.",
            "code": "server_agent",
        })
    );
    let (status, body) = removal_json(
        &app,
        &f.session,
        "/remote/revocations",
        json!({"host_id": other}),
    )
    .await;
    assert_eq!(status, axum::http::StatusCode::CONFLICT);
    assert_eq!(
        body["error"],
        "This is the infraternal agent on your server, so it can't be removed."
    );

    mark_server_agent(&f, forgotten).await;
    let response = forget_response(&f, forgotten).await;
    assert_eq!(response.status(), axum::http::StatusCode::CONFLICT);
    let bytes = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        body,
        json!({
            "error": "This is the infraternal agent on your server, so it can't be removed.",
            "code": "server_agent",
        })
    );

    // Moving the mark back lets the other host be reviewed for removal again.
    mark_server_agent(&f, server_agent).await;
    service.start(&f.session, other, true, NOW).await.unwrap();
}

/// A locally retired server agent is unmarked in the same revocation transaction, so its
/// pending cleanup can be forgotten instead of trapping the dead row (#901).
#[tokio::test]
async fn retired_server_agent_is_unmarked_and_can_be_forgotten() {
    use infraternal_plugin_remote::local_retirement::{Request, transcript};
    use openssl::{pkey::PKey, sign::Signer};

    let f = fixture().await;
    let now = crate::runtime::unix_seconds().unwrap();
    let signing = PKey::generate_ed25519().unwrap();
    let (host, fingerprint) = joined_mac(&f, &signing.raw_public_key().unwrap(), now).await;
    mark_server_agent(&f, host).await;
    let mut request = Request {
        host_id: host,
        fingerprint,
        signed_at: now,
        signature: Vec::new(),
        unfinished: false,
    };
    request.signature = Signer::new_without_digest(&signing)
        .unwrap()
        .sign_oneshot_to_vec(&transcript(&request))
        .unwrap();
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.set_auth(f.auth.clone());
    store.retire_from_installation(&request, now).await.unwrap();
    assert_eq!(server_agent_mark(&f).await, None);
    let result = removal(&f)
        .forget_browser(&f.session, host, now)
        .await
        .unwrap();
    assert_eq!(result["state"], "forgotten");
    assert!(!live(&f, host).await);
}

/// A cleanup receipt clears the server agent mark in the same transaction as the confirmation.
#[tokio::test]
async fn cleanup_confirmation_clears_server_agent_mark() {
    let f = fixture().await;
    let host = forget_fixture(&f, true).await;
    mark_server_agent(&f, host).await;
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store
        .confirm_removal_cleanup(host, Uuid::parse_str(&f.user).unwrap(), None, None)
        .await
        .unwrap();
    assert_eq!(server_agent_mark(&f).await, None);
}

/// A non-owner and a second user's `hosts:write` key get no `server_agent` code for the marked
/// host: they see the same refusal as for any host that is not theirs (#901, Q10).
#[tokio::test]
async fn non_owner_gets_no_server_agent_reason() {
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use tower::ServiceExt;

    let f = fixture().await;
    let host = owned_host(&f).await;
    mark_server_agent(&f, host).await;
    sqlx::query("INSERT INTO users(id,name,owner,recovery_hash,username,display_name) VALUES ('second','second',0,'unused','second','Second')")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let session = crate::auth::random_capability();
    sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?, 'second', 'browser', ?, ?, 1)")
        .bind(hash(&session))
        .bind(NOW + 3600)
        .bind(NOW)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let service = removal(&f);
    assert!(matches!(
        service.start(&session, host, true, NOW).await,
        Err(crate::auth::Error::Denied)
    ));
    assert!(matches!(
        service.review_with_key("second", host).await,
        Err(crate::auth::Error::Denied)
    ));
    assert!(matches!(
        service.review_forget_with_key("second", host).await,
        Err(crate::auth::Error::Invalid)
    ));
    assert!(matches!(
        service.forget_browser(&session, host, NOW).await,
        Err(crate::auth::Error::Invalid)
    ));
    let app = crate::remote_removal_http::router(f.auth.clone(), removal(&f));
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/remote/hosts/remove/start")
                .header("origin", ORIGIN)
                .header("content-type", "application/json")
                .header(
                    "cookie",
                    format!("__Host-infraternal-session-0-1={session}"),
                )
                .body(Body::from(
                    json!({"host_id": host, "uninstall": true}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert!(!String::from_utf8_lossy(&bytes).contains("server_agent"));

    let now = crate::runtime::unix_seconds().unwrap();
    let key = "fixture-second-user-key-never-print";
    let key_hash = hash(key);
    sqlx::query("INSERT INTO api_keys(token_hash,user_id,device,scopes,renewed_at,expires_at,dead) VALUES(?,?,'fixture-cli','[\"hosts:write\"]',?,?,0)")
        .bind(&key_hash)
        .bind("second")
        .bind(now)
        .bind(now + 3600)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let (socket, _peer) = tokio::net::UnixStream::pair().unwrap();
    let state = crate::websocket::WebSocketState::new(
        f.auth.clone(),
        f.auth.pool.clone(),
        crate::embedded::EmbeddedAgent::from_test_socket(socket),
    )
    .await
    .unwrap()
    // The removal actions only exist with the remote plugin's descriptors; without them
    // /v1/actions answers 404 before any handler runs and the API half proves nothing.
    .with_plugin_descriptors(infraternal_agent::plugins::descriptors());
    let api = crate::api_actions::router(
        f.auth.pool.clone(),
        removal(&f),
        state,
        crate::api_actions::ActionGuard::new(f.auth.clone(), f.auth.pool.clone()),
    );
    for action in ["remote.host.remove", "remote.host.forget"] {
        let request = Request::post(format!("/v1/actions/{action}"))
            .header("Authorization", format!("Bearer {key}"))
            .header("Content-Type", "application/json")
            .body(Body::from(
                json!({"host_id": host, "dry_run": true}).to_string(),
            ))
            .unwrap();
        let response = api.clone().oneshot(request).await.unwrap();
        assert_ne!(response.status(), StatusCode::CONFLICT, "{action}");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert!(
            !String::from_utf8_lossy(&bytes).contains("server_agent"),
            "{action} leaked the protected-host reason"
        );
    }
}

/// The removal grant itself refuses a marked host even when checked directly, so the guard is
/// not only hidden behind an earlier dry-run check (#901).
#[tokio::test]
async fn owns_host_grant_refuses_marked_host() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    let service = removal(&f);
    mark_server_agent(&f, host).await;
    assert!(!service.holds_host_grant_for_test(&f.user, host).await);
    sqlx::query("UPDATE server_settings SET server_agent_host_id=NULL WHERE id=1")
        .execute(&f.auth.pool)
        .await
        .unwrap();
    assert!(service.holds_host_grant_for_test(&f.user, host).await);
}

/// Startup bootstrap retirement clears the server agent mark in the same transaction (#901).
#[tokio::test]
async fn bootstrap_retirement_clears_server_agent_mark() {
    let f = fixture().await;
    let host = owned_host(&f).await;
    mark_server_agent(&f, host).await;
    sqlx::query("INSERT INTO remote_bootstrap_retirement_intents(host_id) VALUES(?)")
        .bind(host.as_bytes().as_slice())
        .execute(&f.auth.pool)
        .await
        .unwrap();
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store.retire_unfinished_bootstraps().await.unwrap();
    assert_eq!(server_agent_mark(&f).await, None);
}

/// Device retirement clears the server agent mark in the same transaction (#901).
#[tokio::test]
async fn device_retirement_clears_server_agent_mark() {
    let f = fixture().await;
    let host = Uuid::new_v4();
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at,device_approved,hostname) VALUES(?,?,'device',NULL,1,1,'phone')")
        .bind(host.as_bytes().as_slice())
        .bind(&f.user)
        .execute(&f.auth.pool)
        .await
        .unwrap();
    mark_server_agent(&f, host).await;
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    let tx = f.auth.pool.begin().await.unwrap();
    store.commit_device_retirement(tx, host, NOW).await.unwrap();
    assert_eq!(server_agent_mark(&f).await, None);
}

/// A foreign or duplicate cleanup receipt changes nothing, including the server agent mark (#901).
#[tokio::test]
async fn foreign_or_duplicate_cleanup_receipt_keeps_server_agent_mark() {
    let f = fixture().await;
    let host = forget_fixture(&f, true).await;
    mark_server_agent(&f, host).await;
    let store = crate::enrollment::EnrollmentStore::new(f.auth.pool.clone());
    store
        .confirm_removal_cleanup(host, Uuid::new_v4(), None, None)
        .await
        .unwrap();
    assert_eq!(server_agent_mark(&f).await, Some(host.as_bytes().to_vec()));
    let owner = Uuid::parse_str(&f.user).unwrap();
    store
        .confirm_removal_cleanup(host, owner, None, None)
        .await
        .unwrap();
    assert_eq!(server_agent_mark(&f).await, None);
    mark_server_agent(&f, host).await;
    store
        .confirm_removal_cleanup(host, owner, None, None)
        .await
        .unwrap();
    assert_eq!(server_agent_mark(&f).await, Some(host.as_bytes().to_vec()));
}
