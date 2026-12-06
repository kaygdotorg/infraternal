//! What the server remembers of each admitted session, and how it tells nodes
//! (#580, J1668 round 3): per-session rows, cuts of exactly the sessions the
//! rules no longer allow, durable and bounded ends, and an engine with no poll.
use super::*;
use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use std::collections::BTreeSet;

/// A migrated in-memory database with one signed-in person.
struct World {
    pool: SqlitePool,
    ends: Arc<NodeEnds>,
    person: String,
}

impl World {
    /// The database, the person and the engine.
    async fn new() -> Self {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect_with(
                "sqlite::memory:"
                    .parse::<SqliteConnectOptions>()
                    .unwrap()
                    .foreign_keys(true),
            )
            .await
            .unwrap();
        sqlx::migrate!("./migrations").run(&pool).await.unwrap();
        let person = Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO users(id,name,username,owner,recovery_hash) VALUES (?,'p','p',1,'t')",
        )
        .bind(&person)
        .execute(&pool)
        .await
        .unwrap();
        Self {
            ends: NodeEnds::on(pool.clone()),
            pool,
            person,
        }
    }

    /// A sign-in of the person that lives until `expires`; returns its hash.
    async fn sign_in(&self, hash: &str, expires: i64) {
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,?,'d',?,0,1)")
            .bind(hash)
            .bind(&self.person)
            .bind(expires)
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// A running terminal row of the person.
    async fn terminal(&self, session: Uuid) {
        sqlx::query(
            "INSERT INTO terminal_sessions(id,user_id,created_at,last_seen) VALUES (?,?,0,0)",
        )
        .bind(session.as_bytes().as_slice())
        .bind(&self.person)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Raise the committed rule revision, as a rule change does.
    async fn rules_changed(&self) {
        sqlx::query("UPDATE node_rule_state SET revision=revision+1")
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Record and sign a permission of `hash` for `session` on `host` under
    /// `grant`, running as `account`; returns its generation.
    async fn permit(
        &self,
        hash: &str,
        session: Uuid,
        host: Uuid,
        account: Option<&str>,
        grant: &LoginGrant,
    ) -> u64 {
        let revision = self.ends.revision().await.unwrap();
        self.ends
            .issue(
                &Authorization {
                    sign_in: sign_in_id(hash),
                    session,
                    host,
                    person: &self.person,
                    session_hash: hash,
                    account,
                    grant,
                    opens: true,
                    stream_until: 4_000_000_000,
                },
                revision,
                1_000,
                Some,
            )
            .await
            .unwrap()
    }
}

/// A grant that allows these accounts.
fn accounts(names: &[&str]) -> LoginGrant {
    LoginGrant {
        accounts: names.iter().map(|name| (*name).to_owned()).collect(),
        ..LoginGrant::default()
    }
}

/// A reader that answers every question with `grant`.
fn reading(grant: Option<LoginGrant>) -> GrantReader {
    Arc::new(move |_, _| {
        let grant = grant.clone();
        Box::pin(async move { grant })
    })
}

/// The id is stable, distinct for distinct sign-ins, and not the hash's bytes.
#[test]
fn a_sign_in_has_a_stable_id_that_is_not_its_hash() {
    let hash = "0123456789abcdef-stored-hash";
    let id = sign_in_id(hash);
    assert_eq!(id, sign_in_id(hash));
    assert_ne!(id, sign_in_id("hash-b"));
    assert_ne!(id.as_bytes(), &hash.as_bytes()[..16]);
}

/// A named account is allowed by a list entry, by any-account, or by the person's
/// own name; the node's default account only by any-account. A shell that runs
/// as the own name stays allowed when the rule becomes an explicit entry of the
/// same name (the effective authorization did not change).
#[test]
fn an_account_is_allowed_by_effective_authorization_not_by_rule_shape() {
    let own = LoginGrant {
        own_username: Some("kay".into()),
        ..LoginGrant::default()
    };
    assert!(allows_account(&own, Some("kay")));
    assert!(allows_account(&accounts(&["kay"]), Some("kay")));
    assert!(!allows_account(&accounts(&["other"]), Some("kay")));
    assert!(allows_account(
        &LoginGrant {
            any_account: true,
            ..LoginGrant::default()
        },
        Some("kay")
    ));
    // The node's default account, and one that is not known, fail closed: only
    // any-account reaches them.
    assert!(!allows_account(&own, None));
    assert!(!allows_account(&accounts(&["kay"]), None));
    assert!(allows_account(
        &LoginGrant {
            any_account: true,
            ..LoginGrant::default()
        },
        None
    ));
}

/// A sign-out takes every row of the sign-in into whole-sign-in ends, one for each
/// node, in the database: nothing is held in memory that a restart could lose.
#[tokio::test]
async fn a_sign_out_ends_the_sign_in_on_every_node_that_holds_a_session_of_it() {
    let world = World::new().await;
    world.sign_in("h1", 5_000).await;
    world.sign_in("h2", 5_000).await;
    let (a, b) = (Uuid::new_v4(), Uuid::new_v4());
    for (hash, host) in [("h1", a), ("h1", a), ("h1", b), ("h2", a)] {
        let session = Uuid::new_v4();
        world.terminal(session).await;
        world
            .permit(hash, session, host, None, &accounts(&["x"]))
            .await;
    }
    sqlx::query("DELETE FROM sessions WHERE token_hash='h1'")
        .execute(&world.pool)
        .await
        .unwrap();
    world.ends.reconcile(2_000, &reading(None)).await.unwrap();
    let mut due = world.ends.claim_due(2_000, 64).await.unwrap();
    due.sort_by_key(|end| end.host);
    let mut hosts: Vec<_> = due.iter().map(|end| end.host).collect();
    hosts.sort();
    let mut expected = vec![a, b];
    expected.sort();
    assert_eq!(hosts, expected, "one end per node for h1");
    assert!(due.iter().all(|end| end.session.is_none()), "whole sign-in");
    assert!(due.iter().all(|end| end.sign_in == sign_in_id("h1")));
    assert_eq!(world.ends.counts().await.0, 1, "h2's row is untouched");
}

/// A sign-in whose session expired is ended the same way: the pass reads the
/// state, so nothing has to announce it.
#[tokio::test]
async fn an_expired_sign_in_is_ended_without_being_announced() {
    let world = World::new().await;
    world.sign_in("h", 1_500).await;
    let (session, host) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, None, &accounts(&["x"]))
        .await;
    world.ends.reconcile(1_499, &reading(None)).await.unwrap();
    assert_eq!(world.ends.counts().await, (1, 0), "alive until its expiry");
    world.ends.reconcile(1_500, &reading(None)).await.unwrap();
    assert_eq!(world.ends.counts().await, (0, 1));
}

/// Every admitted session is checked on its own. A session an earlier, wider rule
/// allowed is cut only when the rules now refuse its own account, and a later
/// permission under a narrower grant does not decide for the earlier session.
#[tokio::test]
async fn a_rule_change_cuts_exactly_the_sessions_it_no_longer_allows() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let host = Uuid::new_v4();
    let (first, second, third, default) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    for session in [first, second, third, default] {
        world.terminal(session).await;
    }
    // The first session was opened under a wide grant; the later ones under narrower ones.
    world
        .permit("h", first, host, Some("a"), &accounts(&["a", "b"]))
        .await;
    world
        .permit("h", second, host, Some("b"), &accounts(&["b"]))
        .await;
    world
        .permit("h", third, host, Some("a"), &accounts(&["a"]))
        .await;
    world
        .permit("h", default, host, None, &accounts(&["b"]))
        .await;
    // Now only "a" is allowed: "b" must go and so must the shell whose account is
    // the node's default (only any-account reaches it); the sessions running as
    // "a" stay.
    world
        .ends
        .reconcile(2_000, &reading(Some(accounts(&["a"]))))
        .await
        .unwrap();
    let due = world.ends.claim_due(2_000, 64).await.unwrap();
    assert_eq!(
        due.iter().map(|end| end.session).collect::<BTreeSet<_>>(),
        BTreeSet::from([Some(second), Some(default)]),
        "exactly the sessions running as b and as the default account"
    );
    assert!(
        due.iter().all(|end| end.through >= 1),
        "each cut names its generation"
    );
    assert_eq!(world.ends.counts().await.0, 2, "the others keep their rows");
    // Then nothing is allowed: everything left goes, each by its own session.
    world.rules_changed().await;
    world
        .ends
        .reconcile(2_001, &reading(Some(LoginGrant::default())))
        .await
        .unwrap();
    let rest: BTreeSet<_> = world
        .ends
        .claim_due(2_001, 64)
        .await
        .unwrap()
        .into_iter()
        .filter_map(|end| end.session)
        .collect();
    assert_eq!(rest, BTreeSet::from([first, third]));
    assert_eq!(world.ends.counts().await.0, 0);
}

/// A read error cuts nothing, and a shell whose own name rule became the same
/// explicit name keeps running.
#[tokio::test]
async fn an_unreadable_rule_cuts_nothing_and_a_same_name_rule_does_not_cut() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let own = LoginGrant {
        own_username: Some("kay".into()),
        ..LoginGrant::default()
    };
    world.permit("h", session, host, Some("kay"), &own).await;
    world.ends.reconcile(2_000, &reading(None)).await.unwrap();
    assert_eq!(
        world.ends.counts().await,
        (1, 0),
        "unreadable: nothing is cut"
    );
    world
        .ends
        .reconcile(2_001, &reading(Some(accounts(&["kay"]))))
        .await
        .unwrap();
    assert_eq!(
        world.ends.counts().await,
        (1, 0),
        "kay is still allowed as kay"
    );
}

/// The generation counter of a terminal is kept while a permission, a pending end
/// or an open terminal can still refer to it, and forgotten after that, so the
/// table does not grow with every terminal ever opened (J1785 P2).
#[tokio::test]
async fn a_finished_terminals_generation_is_forgotten_and_a_live_ones_is_kept() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let host = Uuid::new_v4();
    let (closed, open) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(closed).await;
    world.terminal(open).await;
    for session in [closed, open] {
        world
            .permit("h", session, host, None, &accounts(&["x"]))
            .await;
    }
    let count = |session: Uuid| {
        let pool = world.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM node_generations WHERE session=?")
                .bind(session.as_bytes().as_slice())
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!((count(closed).await, count(open).await), (1, 1));
    sqlx::query("UPDATE terminal_sessions SET closed_at=1 WHERE id=?")
        .bind(closed.as_bytes().as_slice())
        .execute(&world.pool)
        .await
        .unwrap();
    world.ends.reconcile(2_000, &reading(None)).await.unwrap();
    assert_eq!(count(closed).await, 0, "closed, no permission, no end");
    assert_eq!(count(open).await, 1, "an open terminal keeps its counter");
}

/// A closed terminal has no connection left: its row goes without an end. A
/// permission nobody used (no terminal row) is dropped only after its grace.
#[tokio::test]
async fn closed_terminals_and_abandoned_permissions_drop_their_rows_without_ends() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let host = Uuid::new_v4();
    let (closed, abandoned, fresh) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
    world.terminal(closed).await;
    sqlx::query("UPDATE terminal_sessions SET closed_at=1")
        .execute(&world.pool)
        .await
        .unwrap();
    for session in [closed, abandoned] {
        world
            .permit("h", session, host, None, &accounts(&["x"]))
            .await;
    }
    // `fresh` is issued later than the others (the permit helper stamps 1_000).
    world
        .ends
        .issue(
            &Authorization {
                sign_in: sign_in_id("h"),
                session: fresh,
                host,
                person: &world.person,
                session_hash: "h",
                account: None,
                grant: &accounts(&["x"]),
                opens: true,
                stream_until: 4_000_000_000,
            },
            1,
            1_000 + ORPHAN_GRACE,
            Some,
        )
        .await
        .unwrap();
    world
        .ends
        .reconcile(1_000 + ORPHAN_GRACE, &reading(None))
        .await
        .unwrap();
    assert_eq!(
        world.ends.counts().await,
        (1, 0),
        "only the permission still inside its grace is kept"
    );
    assert!(world.ends.shell_account(closed).await.unwrap().is_none());
}

/// At capacity every issue would add a generation, even for an existing
/// sign-in, terminal and host. The refusal keeps all existing rows.
#[tokio::test]
async fn at_capacity_a_new_permission_is_refused_and_nothing_is_dropped() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let (session, host) = (Uuid::new_v4(), Uuid::new_v4());
    world
        .permit("h", session, host, None, &accounts(&["x"]))
        .await;
    let other_rows = MAX_AUTHORIZATIONS - 1;
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{other_rows}) \
         INSERT INTO node_authorizations(sign_in,session,host,person,session_hash,account,grant_json,created_at) \
         SELECT randomblob(16),randomblob(16),randomblob(16),'{}','h',NULL,'{{}}',1000 FROM n",
        world.person
    )))
    .execute(&world.pool)
    .await
    .unwrap();
    let before = world.ends.counts().await;
    let grant = accounts(&["x"]);
    let new = Authorization {
        sign_in: sign_in_id("h"),
        session,
        host,
        person: &world.person,
        session_hash: "h",
        account: None,
        grant: &grant,
        opens: true,
        stream_until: 4_000_000_000,
    };
    assert_eq!(
        world.ends.issue(&new, 1, 1_000, Some).await,
        Err(Refused::Full)
    );
    assert_eq!(
        world.ends.counts().await,
        before,
        "nothing dropped, nothing added"
    );
    // Undelivered ends are bounded the same way.
    sqlx::query("DELETE FROM node_authorizations")
        .execute(&world.pool)
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{MAX_ENDS}) \
         INSERT INTO node_ends(sign_in,session,host,due_at,attempts,give_up_at) \
         SELECT randomblob(16),randomblob(16),randomblob(16),1000,0,999999 FROM n"
    )))
    .execute(&world.pool)
    .await
    .unwrap();
    assert_eq!(
        world.ends.issue(&new, 1, 1_000, Some).await,
        Err(Refused::Full)
    );
}

/// Pending ends are in the database: a second engine on the same database, as
/// after a restart, sees them, and an acknowledged one is gone.
#[tokio::test]
async fn pending_ends_survive_a_restart_and_an_acknowledged_end_is_forgotten() {
    let world = World::new().await;
    world.sign_in("h", 1_500).await;
    let (session, host) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, None, &accounts(&["x"]))
        .await;
    world.ends.reconcile(2_000, &reading(None)).await.unwrap();
    let restarted = NodeEnds::on(world.pool.clone());
    let due = restarted.claim_due(2_000, 64).await.unwrap();
    assert_eq!(due.len(), 1);
    restarted.finish(&due[0], true, 2_000).await.unwrap();
    assert!(
        NodeEnds::on(world.pool.clone())
            .next_wake(true)
            .await
            .unwrap()
            .is_none()
    );
}

/// A claimed end is hidden from other passes, a failed one waits 5 s, 30 s,
/// 5 min and then 30 min, and one still undelivered after eight days is dropped.
#[tokio::test]
async fn failed_ends_back_off_and_are_dropped_after_eight_days() {
    let world = World::new().await;
    world.sign_in("h", 1_500).await;
    let (session, host) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, None, &accounts(&["x"]))
        .await;
    world.ends.reconcile(2_000, &reading(None)).await.unwrap();
    let mut now = 2_000;
    let mut end = world.ends.claim_due(now, 64).await.unwrap().remove(0);
    assert!(
        world.ends.claim_due(now, 64).await.unwrap().is_empty(),
        "claimed"
    );
    for wait in [5, 30, 300, 1_800, 1_800] {
        world.ends.finish(&end, false, now).await.unwrap();
        assert!(
            world
                .ends
                .claim_due(now + wait - 1, 64)
                .await
                .unwrap()
                .is_empty(),
            "too early"
        );
        now += wait;
        end = world.ends.claim_due(now, 64).await.unwrap().remove(0);
    }
    assert!(
        world
            .ends
            .claim_due(2_000 + GIVE_UP_AFTER, 64)
            .await
            .unwrap()
            .is_empty(),
        "dropped after eight days"
    );
    assert_eq!(world.ends.counts().await, (0, 0));
}

/// A second permission for the same sign-in and terminal (a second tab) keeps the
/// first one's row, so the first connection is still renewed with its own exact
/// generation; once the first's end has passed only the newer row stays (J1785 P2).
#[tokio::test]
async fn a_second_permission_does_not_strand_the_first_ones_renewal() {
    let world = World::new().await;
    world.sign_in("h", 9_000_000).await;
    let (session, host) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let first = world
        .permit("h", session, host, None, &accounts(&["x"]))
        .await;
    let second = world
        .permit("h", session, host, None, &accounts(&["x"]))
        .await;
    assert_eq!((first, second), (1, 2));
    assert_eq!(
        world.ends.counts().await.0,
        2,
        "one row for each generation"
    );
    sqlx::query("UPDATE node_authorizations SET renew_at=0, stream_until=5100000")
        .execute(&world.pool)
        .await
        .unwrap();
    let revision = world.ends.revision().await.unwrap();
    let due = world
        .ends
        .claim_renewals(5_000_000, 64, u64::MAX, revision)
        .await
        .unwrap();
    let mut generations: Vec<i64> = due.iter().map(|renewal| renewal.generation).collect();
    generations.sort_unstable();
    assert_eq!(generations, vec![1, 2], "both are renewed, each as itself");
    // Once both the original and any possible extension have passed, the
    // older row can go while the newer generation is still live.
    sqlx::query(
        "UPDATE node_authorizations SET stream_until=10, renewal_until=0 WHERE generation=1",
    )
    .execute(&world.pool)
    .await
    .unwrap();
    world.ends.reconcile(2_000, &reading(None)).await.unwrap();
    assert_eq!(world.ends.counts().await.0, 1);
}

/// The last generation schedules its own cleanup and cannot renew once its
/// acknowledged bound has passed. A lost reply may still leave a live stream.
#[tokio::test]
async fn the_last_generation_is_kept_only_as_long_as_it_could_be_live() {
    let world = World::new().await;
    world.sign_in("h", 9_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .ends
        .issue(
            &Authorization {
                sign_in: sign_in_id("h"),
                session,
                host,
                person: &world.person,
                session_hash: "h",
                account: Some("a"),
                grant: &accounts(&["a"]),
                opens: true,
                stream_until: 4_000,
            },
            1,
            1_000,
            Some,
        )
        .await
        .unwrap();

    let renewal = world
        .ends
        .claim_renewals(2_000, 64, 20_000, 1)
        .await
        .unwrap()
        .remove(0);
    world.ends.renewed(&renewal, None, 2_000).await.unwrap();
    let retire_at = renewal.until + node_permission::CLOCK_SKEW;
    assert_eq!(world.ends.next_wake(true).await, Ok(Some(retire_at)));
    let expired = world
        .ends
        .claim_renewals(6_000, 64, 9_000_000, 1)
        .await
        .unwrap();
    assert_eq!(expired.len(), 0, "an expired confirmed bound cannot renew");
    world
        .ends
        .reconcile(retire_at - 1, &reading(None))
        .await
        .unwrap();
    assert_eq!(world.ends.counts().await.0, 1);
    world
        .ends
        .reconcile(retire_at, &reading(None))
        .await
        .unwrap();
    assert_eq!(world.ends.counts().await.0, 0);
    assert_eq!(world.ends.next_wake(true).await, Ok(None));
}

/// A failed send on the old connection cannot change the retry claimed on the
/// new one, even when the reconnect and both claims happen in the same second.
#[tokio::test]
async fn a_late_failure_cannot_restore_backoff_after_reconnect() {
    let world = World::new().await;
    let host = Uuid::new_v4();
    sqlx::query("INSERT INTO node_ends(sign_in,session,host,due_at,attempts,give_up_at) VALUES (randomblob(16),randomblob(16),?,2000,3,99999)")
        .bind(host.as_bytes().as_slice())
        .execute(&world.pool)
        .await
        .unwrap();
    let old = world.ends.claim_due(2_000, 64).await.unwrap().remove(0);
    world.ends.host_reachable(host, 2_000).await.unwrap();
    let retry = world.ends.claim_due(2_000, 64).await.unwrap().remove(0);
    assert_eq!(retry.attempts, 0);
    world.ends.finish(&old, false, 2_000).await.unwrap();
    assert_eq!(world.ends.next_wake(true).await, Ok(Some(2_000 + CLAIM)));
    world.ends.finish(&retry, false, 2_000).await.unwrap();
    assert_eq!(
        world.ends.next_wake(true).await,
        Ok(Some(2_000 + RETRY_AFTER[0]))
    );
}

/// A node that comes back after a long outage gets its undelivered ends at once,
/// not after the half-hour wait they had reached; an end another pass has claimed
/// and a different host's ends are left alone (J1785 P2).
#[tokio::test]
async fn a_node_that_becomes_reachable_gets_its_waiting_ends_now() {
    let world = World::new().await;
    world.sign_in("h", 1_500).await;
    let (session, other, host, away) = (
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    );
    world.terminal(session).await;
    world.terminal(other).await;
    world
        .permit("h", session, host, None, &accounts(&["x"]))
        .await;
    world
        .permit("h", other, away, None, &accounts(&["x"]))
        .await;
    world.ends.reconcile(2_000, &reading(None)).await.unwrap();
    let mut now = 2_000;
    // Walk both ends to their longest wait.
    for _ in 0..5 {
        for end in world.ends.claim_due(now, 64).await.unwrap() {
            world.ends.finish(&end, false, now).await.unwrap();
        }
        now += 1_800;
    }
    let waiting = now;
    for end in world.ends.claim_due(waiting, 64).await.unwrap() {
        world.ends.finish(&end, false, waiting).await.unwrap();
    }
    assert!(
        world
            .ends
            .claim_due(waiting + 1, 64)
            .await
            .unwrap()
            .is_empty(),
        "both wait half an hour"
    );
    world.ends.host_reachable(host, waiting + 1).await.unwrap();
    let due = world.ends.claim_due(waiting + 1, 64).await.unwrap();
    assert_eq!(due.len(), 1, "only the host that came back");
    assert_eq!(due[0].host, host);
    assert_eq!(due[0].attempts, 0, "its backoff starts over");
}

/// The engine has one timer: the earliest of the next retry, the earliest expiry of
/// a tracked sign-in and the grace of an abandoned permission; with nothing
/// tracked it has none.
#[tokio::test]
async fn the_engine_has_one_timer_and_none_when_idle() {
    let world = World::new().await;
    assert_eq!(
        world.ends.next_wake(true).await,
        Ok(None),
        "idle: no wake at all"
    );
    world.sign_in("late", 9_000).await;
    world.sign_in("soon", 5_000).await;
    let host = Uuid::new_v4();
    for hash in ["late", "soon"] {
        let session = Uuid::new_v4();
        world.terminal(session).await;
        world
            .permit(hash, session, host, None, &accounts(&["x"]))
            .await;
    }
    assert_eq!(
        world.ends.next_wake(true).await,
        Ok(Some(5_000)),
        "the earliest expiry"
    );
    sqlx::query("INSERT INTO node_ends(sign_in,session,host,due_at,attempts,give_up_at) VALUES (randomblob(16),randomblob(16),randomblob(16),4000,0,99999)")
        .execute(&world.pool)
        .await
        .unwrap();
    assert_eq!(
        world.ends.next_wake(true).await,
        Ok(Some(4_000)),
        "a nearer retry wins"
    );
}

/// A renewal's wake is the date it can be claimed, never earlier: a stored renewal
/// date at the issue time (a short signed certificate or a short sign-in) must not
/// make the engine wake again and again for work the claim will not yet give it.
#[tokio::test]
async fn an_early_renewal_date_wakes_the_engine_only_when_a_claim_can_succeed() {
    let world = World::new().await;
    world.sign_in("early", 9_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("early", session, host, Some("a"), &accounts(&["a"]))
        .await;
    let created: i64 = sqlx::query_scalar("SELECT created_at FROM node_authorizations")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    // The renewal date is the issue time itself: due the moment it was issued.
    sqlx::query("UPDATE node_authorizations SET renew_at=created_at")
        .execute(&world.pool)
        .await
        .unwrap();
    let eligible = created
        + i64::try_from(node_permission::MAX_LIFETIME + node_permission::CLOCK_SKEW).unwrap();
    let wake = world.ends.next_wake(true).await.unwrap().unwrap();
    assert!(
        i64::try_from(wake).unwrap() >= eligible.min(9_000_000_000),
        "woke at {wake}, before a claim can succeed at {eligible}"
    );
}

/// The signer's last look: a renewal claimed under a revision is dropped when a
/// newer revision commits, when its sign-in ends, or when a newer generation takes
/// its place, before anything is signed.
#[tokio::test]
async fn a_claimed_renewal_is_dropped_when_authority_changed_before_signing() {
    let world = World::new().await;
    let now = 2_000_000;
    let day = 86_400;
    world
        .sign_in("s", i64::try_from(now + 30 * day).unwrap())
        .await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("s", session, host, Some("a"), &accounts(&["a"]))
        .await;
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=?")
        .bind(i64::try_from(now + day / 2).unwrap())
        .bind(i64::try_from(now).unwrap())
        .execute(&world.pool)
        .await
        .unwrap();
    let revision = world.ends.revision().await.unwrap();
    let due = world
        .ends
        .claim_renewals(now, 64, now + 100 * day, revision)
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    let renewal = &due[0];
    assert_eq!(renewal.revision, revision);
    assert!(
        world.ends.still_current(renewal, now).await,
        "nothing changed"
    );
    // A newer generation replaces the one the claim named.
    world
        .permit("s", session, host, Some("a"), &accounts(&["a"]))
        .await;
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=?")
        .bind(i64::try_from(now + day / 2).unwrap())
        .bind(i64::try_from(now).unwrap())
        .execute(&world.pool)
        .await
        .unwrap();
    assert!(
        world.ends.still_current(renewal, now).await,
        "the older permission keeps its own row and its own renewal"
    );
    // A committed rule revision the claim has not seen.
    let again = world
        .ends
        .claim_renewals(
            now + 4_000,
            64,
            now + 100 * day,
            world.ends.revision().await.unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(again.len(), 2, "each generation is renewed as itself");
    let again: Vec<Renewal> = again
        .into_iter()
        .filter(|renewal| renewal.generation == 2)
        .collect();
    let mut connection = world.pool.acquire().await.unwrap();
    bump_rules(&mut connection).await.unwrap();
    drop(connection);
    assert!(
        !world.ends.still_current(&again[0], now + 4_000).await,
        "a newer revision"
    );
    // The sign-in ends.
    let renewed = Renewal {
        revision: world.ends.revision().await.unwrap(),
        ..again[0].clone()
    };
    assert!(world.ends.still_current(&renewed, now + 4_000).await);
    sqlx::query("DELETE FROM sessions WHERE token_hash='s'")
        .execute(&world.pool)
        .await
        .unwrap();
    assert!(
        !world.ends.still_current(&renewed, now + 4_000).await,
        "signed out"
    );
}

/// Admission and every cut are audited (owner answer 2026-12-04); a renewal is not.
#[tokio::test]
async fn admission_and_each_cut_are_audited_and_a_renewal_is_not() {
    let world = World::new().await;
    let now = 2_000_000;
    let day = 86_400;
    world
        .sign_in("au", i64::try_from(now + 30 * day).unwrap())
        .await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let generation = world
        .permit("au", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world
        .ends
        .audit_admission(sign_in_id("au"), session, host, generation, true, now)
        .await
        .unwrap();
    let count = |action: &'static str| {
        let pool = world.pool.clone();
        async move {
            sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mesh_audit WHERE action=?")
                .bind(action)
                .fetch_one(&pool)
                .await
                .unwrap()
        }
    };
    assert_eq!(count("terminal.admit").await, 1);
    assert_eq!(count("terminal.cut").await, 0);
    // A renewal moves the end and writes no audit row.
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=?")
        .bind(i64::try_from(now + day / 2).unwrap())
        .bind(i64::try_from(now).unwrap())
        .execute(&world.pool)
        .await
        .unwrap();
    let revision = world.ends.revision().await.unwrap();
    let due = world
        .ends
        .claim_renewals(now, 64, now + 100 * day, revision)
        .await
        .unwrap();
    world
        .ends
        .renewed(&due[0], Some(now + day), now)
        .await
        .unwrap();
    assert_eq!(
        count("terminal.admit").await + count("terminal.cut").await,
        1
    );
    // The sign-in ends: one cut is audited.
    sqlx::query("DELETE FROM sessions WHERE token_hash='au'")
        .execute(&world.pool)
        .await
        .unwrap();
    let grants: GrantReader = Arc::new(|_, _| Box::pin(async { Some(LoginGrant::default()) }));
    world.ends.reconcile(now, &grants).await.unwrap();
    assert_eq!(count("terminal.cut").await, 1);
}

/// A node that never answers delays no other: the second node is told while the
/// first is still being tried, and the first end stays pending.
#[tokio::test]
async fn a_slow_node_does_not_block_another() {
    let world = World::new().await;
    world.sign_in("h", 1).await;
    let (slow, quick) = (Uuid::new_v4(), Uuid::new_v4());
    for host in [slow, quick] {
        let session = Uuid::new_v4();
        world.terminal(session).await;
        world
            .permit("h", session, host, None, &accounts(&["x"]))
            .await;
    }
    let (told, mut hear) = tokio::sync::mpsc::unbounded_channel();
    let send: Sender = Arc::new(move |host, _, _, _| {
        let told = told.clone();
        Box::pin(async move {
            if host == slow {
                std::future::pending::<()>().await;
            }
            let _ = told.send(host);
            true
        })
    });
    let engine = world.ends.clone();
    let task = tokio::spawn(engine.run(send, reading(None)));
    let heard = tokio::time::timeout(Duration::from_secs(4), hear.recv())
        .await
        .expect("the quick node is told while the slow one hangs");
    assert_eq!(heard, Some(quick));
    task.abort();
}

/// With nothing to do the engine runs its first pass and then waits for an event:
/// it does not wake by itself, and an event wakes it once.
#[tokio::test]
async fn an_idle_engine_wakes_only_for_events() {
    let world = World::new().await;
    let send: Sender = Arc::new(|_, _, _, _| Box::pin(async { true }));
    let task = tokio::spawn(world.ends.clone().run(send, reading(None)));
    let wait_for = |passes: u64| {
        let ends = world.ends.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(5), async {
                while ends.passes() < passes {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("the pass ran");
        }
    };
    wait_for(1).await;
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }
    assert_eq!(world.ends.passes(), 1, "no pass without an event");
    world.ends.poke();
    wait_for(2).await;
    for _ in 0..1_000 {
        tokio::task::yield_now().await;
    }
    assert_eq!(world.ends.passes(), 2);
    task.abort();
}

/// A permission is recorded only if the rule revision is still the one its grant
/// was read under; a refused signature records nothing and leaves an older row of
/// the same terminal alone, and the generation does not advance (J1668 round 4).
#[tokio::test]
async fn a_permission_is_recorded_only_under_the_revision_its_grant_was_read() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let first = world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    assert_eq!(first, 1);
    let grant = accounts(&["a"]);
    let authorization = Authorization {
        sign_in: sign_in_id("h"),
        session,
        host,
        person: &world.person,
        session_hash: "h",
        account: Some("a"),
        grant: &grant,
        opens: false,
        stream_until: 4_000_000_000,
    };
    let revision = world.ends.revision().await.unwrap();
    // The signer refuses: nothing changes, the older row stays.
    assert_eq!(
        world
            .ends
            .issue::<u64>(&authorization, revision, 1_000, |_| None)
            .await,
        Err(Refused::Unavailable)
    );
    assert_eq!(world.ends.counts().await.0, 1);
    // A rule change between the read and the record refuses the permission.
    world.rules_changed().await;
    assert_eq!(
        world
            .ends
            .issue(&authorization, revision, 1_000, Some)
            .await,
        Err(Refused::Unavailable)
    );
    // Under the new revision it is recorded, as generation 2 (the refused ones used none).
    let revision = world.ends.revision().await.unwrap();
    assert_eq!(
        world
            .ends
            .issue(&authorization, revision, 1_000, Some)
            .await,
        Ok(2)
    );
}

/// A restored rule issues the next generation under the same sign-in: the cut
/// named the old generation only, so the new permission is above it.
#[tokio::test]
async fn a_restored_rule_issues_the_next_generation_above_the_cut() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let old = world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world.rules_changed().await;
    world
        .ends
        .reconcile(2_000, &reading(Some(LoginGrant::default())))
        .await
        .unwrap();
    let cut = world.ends.claim_due(2_000, 64).await.unwrap();
    assert_eq!(cut.len(), 1);
    assert_eq!(
        (cut[0].session, cut[0].through),
        (Some(session), i64::try_from(old).unwrap())
    );
    // The rule is restored; the same sign-in is issued a new generation above the cut.
    world.rules_changed().await;
    let restored = world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    assert!(restored > old, "{restored} must be above the cut {old}");
    // A delayed repeat of the old cut raises nothing above itself.
    world.ends.finish(&cut[0], false, 2_000).await.unwrap();
    let again = world.ends.claim_due(2_005, 64).await.unwrap();
    assert_eq!(again[0].through, cut[0].through);
}

/// An acknowledgement removes an end only if it still cuts no further than what
/// was sent: a larger cut recorded meanwhile stays and is due at once.
#[tokio::test]
async fn an_acknowledgement_never_forgets_a_larger_cut() {
    let world = World::new().await;
    world.sign_in("h", 9_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world.rules_changed().await;
    world
        .ends
        .reconcile(2_000, &reading(Some(LoginGrant::default())))
        .await
        .unwrap();
    let sent = world.ends.claim_due(2_000, 64).await.unwrap().remove(0);
    // While it is out, the terminal is issued again and cut further.
    world.rules_changed().await;
    let later = world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world
        .ends
        .reconcile(2_001, &reading(Some(LoginGrant::default())))
        .await
        .unwrap();
    world.ends.finish(&sent, true, 2_002).await.unwrap();
    let left = world.ends.claim_due(2_002, 64).await.unwrap();
    assert_eq!(left.len(), 1, "the larger cut stays");
    assert_eq!(left[0].through, i64::try_from(later).unwrap());
}

/// The first recorded permission wakes an idle engine, so it arms the sign-in's
/// expiry timer instead of waiting for an unrelated event.
#[tokio::test]
async fn the_first_permission_wakes_an_idle_engine_to_arm_its_timer() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let send: Sender = Arc::new(|_, _, _, _| Box::pin(async { true }));
    let task = tokio::spawn(
        world
            .ends
            .clone()
            .run(send, reading(Some(accounts(&["a"])))),
    );
    tokio::time::timeout(Duration::from_secs(5), async {
        while world.ends.passes() < 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while world.ends.passes() < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the permission woke the engine");
    assert_eq!(world.ends.next_wake(true).await, Ok(Some(4_000_000_000)));
    sqlx::query("UPDATE sessions SET expires=expires+86400 WHERE token_hash='h'")
        .execute(&world.pool)
        .await
        .unwrap();
    assert_eq!(
        world.ends.next_wake(true).await,
        Ok(Some(4_000_000_000 - 43_200)),
        "a later sign-in deadline allows a renewal before the held end"
    );
    task.abort();
}

/// A rule committed while the engine was down is applied when it starts: the
/// revision is durable, so no wake is needed.
#[tokio::test]
async fn a_restart_applies_a_rule_committed_while_the_engine_was_down() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    // The engine applied everything once, then the rules changed and the process stopped.
    sqlx::query("UPDATE node_rule_state SET applied=revision")
        .execute(&world.pool)
        .await
        .unwrap();
    world.rules_changed().await;
    let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
    let send: Sender = Arc::new(move |_, _, session, through| {
        let told = told.clone();
        Box::pin(async move {
            let _ = told.send((session, through));
            true
        })
    });
    let restarted = NodeEnds::on(world.pool.clone());
    let task = tokio::spawn(restarted.run(send, reading(Some(LoginGrant::default()))));
    let cut = tokio::time::timeout(Duration::from_secs(10), heard.recv())
        .await
        .expect("the start reconciled the committed revision");
    assert_eq!(cut, Some((Some(session), 1)));
    task.abort();
}

/// The verdict a server-route stream is cut by: the recorded account must still
/// be allowed by the person's rules read now; an unknown account is allowed only
/// by the any-account rule; a missing rule table read gives no verdict.
#[tokio::test]
async fn the_verdict_for_a_shell_follows_the_rules_read_now() {
    let world = World::new().await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO remote_hosts(id,owner_id,mode,execution_uid,created_at) VALUES (?,?,'rootful',0,unixepoch())")
        .bind(host.as_bytes().as_slice())
        .bind(&world.person)
        .execute(&world.pool)
        .await
        .unwrap();
    let rule = |account: &'static str| {
        let (pool, person) = (world.pool.clone(), world.person.clone());
        async move {
            sqlx::query("DELETE FROM login_rules WHERE subject=?")
                .bind(&person)
                .execute(&pool)
                .await
                .unwrap();
            sqlx::query("INSERT INTO login_rules (subject, account_kind, account, host_id, created_at) VALUES (?, 'named', ?, NULL, unixepoch())")
                .bind(&person)
                .bind(account)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    world
        .ends
        .note_shell(session, host, &world.person, Some("a"), 1)
        .await;
    let verdict = || {
        world
            .ends
            .account_verdict(&world.person, host, *session.as_bytes())
    };
    rule("a").await;
    assert_eq!(verdict().await, Some(true));
    // The rule is narrowed to another account: the shell's own is refused.
    rule("b").await;
    assert_eq!(verdict().await, Some(false));
    // Restored: allowed again (a later attach or the next revision keeps the stream).
    rule("a").await;
    assert_eq!(verdict().await, Some(true));
    assert!(!world.ends.account_unrecorded(*session.as_bytes()).await);
    // An unknown account is refused for a limited person.
    sqlx::query("UPDATE node_shells SET account=NULL WHERE session=?")
        .bind(session.as_bytes().as_slice())
        .execute(&world.pool)
        .await
        .unwrap();
    assert_eq!(verdict().await, Some(false));
    // The person is told the next step for it, not that access ended.
    assert!(world.ends.account_unrecorded(*session.as_bytes()).await);
    // An unreadable record gives no verdict, and so cuts nothing.
    sqlx::query("DROP TABLE node_shells")
        .execute(&world.pool)
        .await
        .unwrap();
    assert_eq!(verdict().await, None);
}

/// The engine publishes a rule revision only once it has been applied
/// completely: an unreadable grant publishes nothing and retries.
#[tokio::test]
async fn the_applied_revision_is_published_only_after_a_complete_pass() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world.rules_changed().await;
    let mut applied = world.ends.subscribe_applied();
    let send: Sender = Arc::new(|_, _, _, _| Box::pin(async { true }));
    // A grant that cannot be read: not complete, nothing published.
    let task = tokio::spawn(world.ends.clone().run(send.clone(), reading(None)));
    // sleep: gives the engine time to try the unreadable grant; the assertion is that nothing is published.
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!applied.has_changed().unwrap());
    task.abort();
    // A readable one completes and publishes the revision.
    let task = tokio::spawn(
        world
            .ends
            .clone()
            .run(send, reading(Some(accounts(&["a"])))),
    );
    tokio::time::timeout(Duration::from_secs(5), applied.changed())
        .await
        .expect("published")
        .unwrap();
    assert_eq!(*applied.borrow(), world.ends.revision().await.unwrap());
    task.abort();
}

/// A restore that issues a fresh generation while the pass reads the grant is
/// never judged by the older grant: the pass reads the rows first, so it cuts
/// only the generation it saw, and the fresh row stays (J1668 round 5, P1).
#[tokio::test]
async fn a_restore_during_the_grant_read_is_not_cut_by_the_older_grant() {
    let world = Arc::new(World::new().await);
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let old = world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world.rules_changed().await;
    // The reader answers with the narrowed grant, but while it does, the rule is
    // restored and the same sign-in is issued the next generation.
    let during = Arc::clone(&world);
    let reader: GrantReader = Arc::new(move |_, _| {
        let world = Arc::clone(&during);
        Box::pin(async move {
            world.rules_changed().await;
            world
                .permit("h", session, host, Some("a"), &accounts(&["a"]))
                .await;
            Some(LoginGrant::default())
        })
    });
    world.ends.reconcile(2_000, &reader).await.unwrap();
    let cut = world.ends.claim_due(2_000, 64).await.unwrap();
    assert_eq!(cut.len(), 1);
    assert_eq!(
        cut[0].through,
        i64::try_from(old).unwrap(),
        "only what was seen"
    );
    let rows: i64 = sqlx::query_scalar("SELECT generation FROM node_authorizations")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(
        rows,
        i64::try_from(old).unwrap() + 1,
        "the fresh row survives"
    );
}

/// A newer cut gets its own delivery deadline and a fresh retry count; it does
/// not inherit the first cut's shorter one (J1668 round 5, P1).
#[tokio::test]
async fn a_raised_cut_renews_its_give_up_time_and_attempts() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world.rules_changed().await;
    world
        .ends
        .reconcile(1_000, &reading(Some(LoginGrant::default())))
        .await
        .unwrap();
    let first = world.ends.claim_due(1_000, 64).await.unwrap().remove(0);
    world.ends.finish(&first, false, 1_000).await.unwrap();
    world.rules_changed().await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world.rules_changed().await;
    let later = 1_000 + GIVE_UP_AFTER - 10;
    world
        .ends
        .reconcile(later, &reading(Some(LoginGrant::default())))
        .await
        .unwrap();
    let (give_up, attempts): (i64, i64) =
        sqlx::query_as("SELECT give_up_at, attempts FROM node_ends")
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(give_up, i64::try_from(later + GIVE_UP_AFTER).unwrap());
    assert_eq!(attempts, 0);
}

/// A permission becomes eligible for renewal twelve hours before its connections end.
#[tokio::test]
async fn a_row_is_due_for_renewal_twelve_hours_before_its_end() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    let (until, due): (i64, i64) =
        sqlx::query_as("SELECT stream_until, renew_at FROM node_authorizations")
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(until, 4_000_000_000);
    assert_eq!(due, 4_000_000_000 - 43_200);
}

/// A key-limited row has no timer work until the publisher replaces its key.
#[tokio::test]
async fn a_key_limited_row_has_zero_wakes_between_publications() {
    let world = World::new().await;
    let issued = 1_000;
    let rotation = issued + 43_140;
    let end = issued + 86_280;
    let cap = Arc::new(AtomicU64::new(end));
    let loaded = cap.clone();
    world.ends.set_renewals(Renewals {
        send: Arc::new(|_| Box::pin(async { None })),
        cap: Arc::new(move || loaded.load(Ordering::SeqCst)),
    });
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let revision = world.ends.revision().await.unwrap();
    world
        .ends
        .issue(
            &Authorization {
                sign_in: sign_in_id("h"),
                session,
                host,
                person: &world.person,
                session_hash: "h",
                account: Some("a"),
                grant: &accounts(&["a"]),
                opens: true,
                stream_until: 4_000_000_000,
            },
            revision,
            issued,
            |_| Some(Shortened(end)),
        )
        .await
        .unwrap();

    let mut wakes = 0;
    while let Some(at) = world.ends.next_wake(true).await.unwrap() {
        if at >= rotation {
            break;
        }
        assert!(wakes < 24, "the next wake must advance");
        wakes += 1;
        let claims = world
            .ends
            .claim_renewals(at, BATCH, end, revision)
            .await
            .unwrap();
        assert_eq!(claims, [] as [Renewal; 0]);
    }
    assert_eq!(wakes, 0);
    let replacement_end = end + rotation - issued;
    cap.store(replacement_end, Ordering::SeqCst);
    let renewed = world
        .ends
        .claim_renewals(rotation, BATCH, replacement_end, revision)
        .await
        .unwrap();
    assert_eq!(renewed.len(), 1);
    assert_eq!(renewed[0].until, replacement_end);
}

/// Installing a grant key wakes the engine even when its old key parked every renewal.
#[tokio::test]
async fn publishing_a_grant_key_wakes_the_engine() {
    let keys = crate::grant_key::GrantKeys::default();
    let material = crate::ca::tests::test_material();
    let authority = crate::ca::CertificateAuthority::from_material(material.clone()).unwrap();
    let key = openssl::pkey::PKey::generate_ed25519().unwrap();
    let at = i64::try_from(unix_now()).unwrap();
    let certificate = authority
        .sign_grant_key(&key, at - 120, at + 86_280)
        .unwrap();
    keys.install(
        infraternal_agent::remote_tls::Identity { certificate, key },
        vec![material.issuer().clone()],
    );
    tokio::time::timeout(Duration::from_secs(1), keys.ends().wake.notified())
        .await
        .expect("publication must wake the renewal engine");
}

/// While the person stays signed in, a due row is renewed to at most seven days
/// from now, the sign-in's end and the key's end; the accepted end is stored and
/// the next renewal follows it; a row with nothing later to give waits; a refusal
/// is retried; a row replaced meanwhile is left alone (J1668 round 5).
#[tokio::test]
async fn a_signed_in_person_gets_the_end_of_an_open_connection_renewed() {
    let world = World::new().await;
    let now = 2_000_000;
    let day = 86_400;
    world
        .sign_in("h", i64::try_from(now + 30 * day).unwrap())
        .await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    // The first permit's end is close: due now.
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=?")
        .bind(i64::try_from(now + day / 2).unwrap())
        .bind(i64::try_from(now).unwrap())
        .execute(&world.pool)
        .await
        .unwrap();
    let cap = now + 100 * day;
    let due = world
        .ends
        .claim_renewals(now, 64, cap, world.ends.revision().await.unwrap())
        .await
        .unwrap();
    assert_eq!(due.len(), 1);
    assert_eq!(due[0].until, now + 7 * day, "seven days from now at most");
    assert_eq!(due[0].account.as_deref(), Some("a"));
    // Hidden while out.
    let none = world
        .ends
        .claim_renewals(now + 1, 64, cap, world.ends.revision().await.unwrap())
        .await
        .unwrap();
    assert_eq!(none.len(), 0, "nothing is due yet");
    // A refusal is retried later; an acceptance stores the end and schedules the next.
    world.ends.renewed(&due[0], None, now).await.unwrap();
    let none = world
        .ends
        .claim_renewals(now + 60, 64, cap, world.ends.revision().await.unwrap())
        .await
        .unwrap();
    assert_eq!(none.len(), 0, "nothing is due yet");
    let later = now + 3_700;
    let again = world
        .ends
        .claim_renewals(later, 64, cap, world.ends.revision().await.unwrap())
        .await
        .unwrap();
    assert_eq!(again.len(), 1);
    world
        .ends
        .renewed(&again[0], Some(again[0].until), later)
        .await
        .unwrap();
    let (until, renew_at): (i64, i64) =
        sqlx::query_as("SELECT stream_until, renew_at FROM node_authorizations")
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(until, i64::try_from(again[0].until).unwrap());
    assert_eq!(renew_at, i64::try_from(again[0].until - day / 2).unwrap());
    // The key's end caps what is promised; a sign-in that ends sooner caps it too.
    let capped = world
        .ends
        .claim_renewals(
            again[0].until - day,
            64,
            again[0].until,
            world.ends.revision().await.unwrap(),
        )
        .await
        .unwrap();
    assert!(
        capped.is_empty(),
        "nothing later than the key's end can be given"
    );
}

/// A renewal of an older generation changes nothing in the newer generation's row.
#[tokio::test]
async fn a_renewal_does_not_touch_a_row_a_newer_generation_replaced() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    let now = 2_000_000;
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=?")
        .bind(i64::try_from(now + 1_000).unwrap())
        .bind(i64::try_from(now).unwrap())
        .execute(&world.pool)
        .await
        .unwrap();
    let due = world
        .ends
        .claim_renewals(
            now,
            64,
            now + 30 * 86_400,
            world.ends.revision().await.unwrap(),
        )
        .await
        .unwrap()
        .remove(0);
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    world
        .ends
        .renewed(&due, Some(due.until), now)
        .await
        .unwrap();
    let until: i64 =
        sqlx::query_scalar("SELECT stream_until FROM node_authorizations WHERE generation=2")
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(until, 4_000_000_000, "the newer permit's row is unchanged");
}

/// The running engine delivers a due renewal without a poll and stores what the
/// node accepted.
#[tokio::test]
async fn the_engine_delivers_a_due_renewal() {
    let world = World::new().await;
    let now = unix_now();
    world
        .sign_in("h", i64::try_from(now + 30 * 86_400).unwrap())
        .await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=?")
        .bind(i64::try_from(now + 3_600).unwrap())
        .bind(i64::try_from(now).unwrap())
        .execute(&world.pool)
        .await
        .unwrap();
    let (told, mut heard) = tokio::sync::mpsc::unbounded_channel();
    world.ends.set_renewals(Renewals {
        send: Arc::new(move |renewal| {
            let told = told.clone();
            Box::pin(async move {
                let _ = told.send(renewal.clone());
                Some(renewal.until)
            })
        }),
        cap: Arc::new(|| u64::MAX),
    });
    let send: Sender = Arc::new(|_, _, _, _| Box::pin(async { true }));
    let task = tokio::spawn(
        world
            .ends
            .clone()
            .run(send, reading(Some(accounts(&["a"])))),
    );
    let renewal = tokio::time::timeout(Duration::from_secs(10), heard.recv())
        .await
        .expect("renewed")
        .unwrap();
    assert_eq!(renewal.session, session);
    assert!(renewal.until >= now + 6 * 86_400);
    task.abort();
}

/// A cut gets its own delivery capacity while a full batch of renewals waits.
#[tokio::test]
async fn a_cut_reaches_the_node_while_a_renewal_batch_is_stalled() {
    let world = World::new().await;
    let now = unix_now();
    let sign_in_end = i64::try_from(now + 30 * 86_400).unwrap();
    world.sign_in("renew", sign_in_end).await;
    world.sign_in("cut", sign_in_end).await;
    let grant = accounts(&["a"]);
    let slow = Uuid::new_v4();
    for _ in 0..BATCH {
        let session = Uuid::new_v4();
        world.terminal(session).await;
        world
            .permit("renew", session, slow, Some("a"), &grant)
            .await;
    }
    let cut = Uuid::new_v4();
    let terminal = Uuid::new_v4();
    world.terminal(terminal).await;
    world.permit("cut", terminal, cut, Some("a"), &grant).await;
    sqlx::query(
        "UPDATE node_authorizations SET stream_until=?, renew_at=0 WHERE session_hash='renew'",
    )
    .bind(i64::try_from(now + 3_600).unwrap())
    .execute(&world.pool)
    .await
    .unwrap();
    let (started, mut renewals) = tokio::sync::mpsc::unbounded_channel();
    world.ends.set_renewals(Renewals {
        cap: Arc::new(|| u64::MAX),
        send: Arc::new(move |_| {
            let started = started.clone();
            Box::pin(async move {
                let _ = started.send(());
                std::future::pending().await
            })
        }),
    });
    let (ended, mut cuts) = tokio::sync::mpsc::unbounded_channel();
    let send: Sender = Arc::new(move |host, _, _, _| {
        let ended = ended.clone();
        Box::pin(async move { ended.send(host).is_ok() })
    });
    let task = tokio::spawn(world.ends.clone().run(send, reading(Some(grant))));
    tokio::time::timeout(Duration::from_secs(4), async {
        for _ in 0..IN_FLIGHT {
            renewals.recv().await.unwrap();
        }
    })
    .await
    .expect("the renewal slots filled");
    sqlx::query("DELETE FROM sessions WHERE token_hash='cut'")
        .execute(&world.pool)
        .await
        .unwrap();
    world.ends.poke();
    let delivered = tokio::time::timeout(SEND_TIMEOUT / 2, cuts.recv()).await;
    task.abort();
    assert_eq!(delivered, Ok(Some(cut)));
}

/// A signer that shortens the connection bound to its certificate's end is stored
/// as signed: the row, and the renewal scheduled from it, follow what the node holds.
struct Shortened(u64);
impl crate::node_sign_in::SignedDeadline for Shortened {
    fn stream_until(&self, _requested: u64) -> u64 {
        self.0
    }
}

/// The record of a permission keeps the deadline that was signed, not the one that
/// was asked for, in the same transaction, and the first renewal is scheduled from it.
#[tokio::test]
async fn the_record_keeps_the_deadline_the_signer_shortened_it_to() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    let revision = world.ends.revision().await.unwrap();
    let grant = accounts(&["a"]);
    let day = 86_400;
    let asked = 1_000 + 7 * day;
    let signed = 1_000 + 2 * day;
    world
        .ends
        .issue(
            &Authorization {
                sign_in: sign_in_id("h"),
                session,
                host,
                person: &world.person,
                session_hash: "h",
                account: Some("a"),
                grant: &grant,
                opens: true,
                stream_until: asked,
            },
            revision,
            1_000,
            |_| Some(Shortened(signed)),
        )
        .await
        .unwrap();
    let (stored, renew_at): (i64, i64) =
        sqlx::query_as("SELECT stream_until, renew_at FROM node_authorizations")
            .fetch_one(&world.pool)
            .await
            .unwrap();
    assert_eq!(
        stored,
        i64::try_from(signed).unwrap(),
        "the signed bound is stored"
    );
    assert!(
        renew_at < i64::try_from(signed).unwrap(),
        "the first renewal is due before the node's own end, not before the asked one"
    );
}

/// A renewal is fenced to current authority: with a newer rule revision committed
/// than the one the engine applied, nothing is claimed.
#[tokio::test]
async fn no_renewal_is_claimed_while_a_newer_rule_revision_waits() {
    let world = World::new().await;
    let now = 2_000_000;
    let day = 86_400;
    world
        .sign_in("h", i64::try_from(now + 30 * day).unwrap())
        .await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=?")
        .bind(i64::try_from(now + day / 2).unwrap())
        .bind(i64::try_from(now).unwrap())
        .execute(&world.pool)
        .await
        .unwrap();
    let cap = now + 100 * day;
    let applied = world.ends.revision().await.unwrap();
    world.rules_changed().await;
    assert!(
        world
            .ends
            .claim_renewals(now, 64, cap, applied)
            .await
            .unwrap()
            .is_empty(),
        "a newer revision may have withdrawn the access: no extension"
    );
    let current = world.ends.revision().await.unwrap();
    assert_eq!(
        world
            .ends
            .claim_renewals(now, 64, cap, current)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A renewal waits until the permission it belongs to can no longer be presented:
/// one that came first would name no open connection, and the connection admitted
/// after it would keep the older deadline the permission carries.
#[tokio::test]
async fn no_renewal_is_claimed_while_its_permission_can_still_be_presented() {
    let world = World::new().await;
    world.sign_in("h", 4_000_000_000).await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world
        .permit("h", session, host, Some("a"), &accounts(&["a"]))
        .await;
    // Issued at 1_000; due at once, because the deadline is near.
    sqlx::query("UPDATE node_authorizations SET stream_until=?, renew_at=0")
        .bind(2_000_i64)
        .execute(&world.pool)
        .await
        .unwrap();
    let revision = world.ends.revision().await.unwrap();
    let cap = 100 * 86_400;
    assert!(
        world
            .ends
            .claim_renewals(1_100, 64, cap, revision)
            .await
            .unwrap()
            .is_empty(),
        "the permission can still be presented"
    );
    assert_eq!(
        world
            .ends
            .claim_renewals(1_000 + 960, 64, cap, revision)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// A row capped by the old grant key whose connection end has just passed,
/// when the replacement key is published inside the 60 s
/// retire window. The renewal wake lies in the past but no claim can succeed
/// (`stream_until <= now`), so the engine must not run pass after pass.
#[tokio::test]
async fn a_key_published_after_the_connection_end_does_not_spin_the_engine() {
    let world = World::new().await;
    let now = unix_now();
    let grant = accounts(&["a"]);
    world
        .sign_in("late", i64::try_from(now + 30 * 86_400).unwrap())
        .await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world.permit("late", session, host, Some("a"), &grant).await;
    // The connection ended 10 s ago at the old key's end; its renewal became
    // possible 12 h before that but the old key could not extend it.
    let ended = i64::try_from(now).unwrap() - 10;
    sqlx::query(
        "UPDATE node_authorizations SET stream_until=?1, renew_at=?1-43200, renewal_until=?1, created_at=?1-86000",
    )
    .bind(ended)
    .execute(&world.pool)
    .await
    .unwrap();
    // The replacement key was just published: its end is a day away.
    world.ends.set_renewals(Renewals {
        cap: Arc::new(move || now + 86_000),
        send: Arc::new(|_| Box::pin(async { None })),
    });
    let wake = world.ends.next_wake(true).await.unwrap();
    let claims = world
        .ends
        .claim_renewals(
            now,
            BATCH,
            now + 86_000,
            world.ends.revision().await.unwrap(),
        )
        .await
        .unwrap();
    eprintln!("next_wake={wake:?} now={now} claims={}", claims.len());
    let send: Sender = Arc::new(|_, _, _, _| Box::pin(async { true }));
    let task = tokio::spawn(world.ends.clone().run(send, reading(Some(grant))));
    // sleep: give the engine half a second of real time to show a hot loop.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let passes = world.ends.passes();
    task.abort();
    eprintln!("passes in 500 ms: {passes}");
    assert!(passes < 5, "the engine ran {passes} passes in 500 ms");
}

/// The restart variant of the test above: a renewal was claimed (its upper bound
/// stored in `renewal_until`) and failed; the coordinator was down at the
/// retry time and starts again after the connection's end. The row is kept
/// until `renewal_until` + 60 s, and its renewal wake lies in the past.
#[tokio::test]
async fn a_restart_after_a_missed_retry_does_not_spin_the_engine() {
    let world = World::new().await;
    let now = unix_now();
    let grant = accounts(&["a"]);
    world
        .sign_in("down", i64::try_from(now + 30 * 86_400).unwrap())
        .await;
    let (host, session) = (Uuid::new_v4(), Uuid::new_v4());
    world.terminal(session).await;
    world.permit("down", session, host, Some("a"), &grant).await;
    let ended = i64::try_from(now).unwrap() - 10;
    // Retry was due an hour before the end; the claim promised up to 20 h more.
    sqlx::query(
        "UPDATE node_authorizations SET stream_until=?1, renew_at=?1-3600, renewal_until=?1+72000, created_at=?1-86000",
    )
    .bind(ended)
    .execute(&world.pool)
    .await
    .unwrap();
    world.ends.set_renewals(Renewals {
        cap: Arc::new(|| u64::MAX),
        send: Arc::new(|_| Box::pin(async { None })),
    });
    eprintln!(
        "restart next_wake={:?} now={now}",
        world.ends.next_wake(true).await
    );
    let send: Sender = Arc::new(|_, _, _, _| Box::pin(async { true }));
    let task = tokio::spawn(world.ends.clone().run(send, reading(Some(grant))));
    // sleep: give the engine half a second of real time to show a hot loop.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let passes = world.ends.passes();
    task.abort();
    eprintln!("restart passes in 500 ms: {passes}");
    assert!(passes < 5, "the engine ran {passes} passes in 500 ms");
}
