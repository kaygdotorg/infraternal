//! Telling nodes what a sign-in may no longer do, so they close the direct
//! connections admitted under it (contracts/node-service.md §7, D426, #580).
//!
//! # What is remembered, and where
//!
//! Everything lives in the server's database, so a restart loses nothing:
//!
//! * `node_authorizations`: one row for every permission issued for a (sign-in,
//!   terminal, node), keyed by its generation too, with the account the shell
//!   runs as. Each is renewed with its own exact generation, so a second tab of
//!   the same sign-in does not strand the first one's connection at its original
//!   deadline; an older row goes once its end has passed. A row is
//!   kept while the sign-in lives and the terminal runs: an admitted connection
//!   outlives its permission, so forgetting at the permission's expiry would
//!   leave it unreachable.
//! * `node_shells`: the account each shell runs as, so a later attach by
//!   another sign-in is checked against the shell's own account.
//! * `node_ends`: ends a node has not acknowledged, retried after 5 s, 30 s,
//!   5 min and then every 30 min, for 8 days (the node keeps an end for the
//!   same time; the 24 hour figure is the in-memory resume cache, not revocation).
//!
//! # What ends a connection
//!
//! All three use the one `node.sign_in.end` call:
//!
//! 1. The sign-in's session is gone (sign-out, expiry, removal of the person):
//!    the end names the whole sign-in on each node that holds a row of it.
//! 2. A login rule or person change took away the account a session runs as:
//!    the end names that session only. Every admitted session is checked on its
//!    own, so a session an earlier, wider rule still allows is never cut, and a
//!    session the rules no longer allow is cut even when a later permission of
//!    the same sign-in was issued under a narrower grant.
//! 3. Nothing else: a closed terminal just drops its row.
//!
//! # Work is driven by events
//!
//! The engine has no poll. It sleeps until something wakes it (a sign-out, a
//! rule change, a new row, a finished send) or until the single earliest time
//! that matters: the next retry, the earliest expiry of a tracked sign-in, or the
//! end of an abandoned permission's grace. With nothing tracked it never wakes.
//! Because the ends are derived from the database (a missing session, a closed
//! terminal, the rules read now), a missed or failed notification only delays
//! the work to the next pass; it is never lost.
//!
//! # Bounds
//!
//! The number of rows is capped. At the cap a new permission is refused (before
//! it is signed) instead of an old row being dropped. Ends are sent at most
//! [`IN_FLIGHT`] at a time, each with its own timeout, so one slow node delays
//! no other.

use infraternal_plugin_api::login_access::LoginGrant;
use infraternal_plugin_remote::node_permission::{
    self, Grant, MAX_STREAM, Permission, Scope, Subject,
};
#[cfg(any(feature = "mesh", test))]
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool};
use std::{
    future::Future,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Notify, Semaphore};
use uuid::Uuid;

/// The most authorization generations kept.
#[cfg(any(feature = "mesh", test))]
pub(crate) const MAX_AUTHORIZATIONS: i64 = 16_384;
/// The most undelivered ends kept.
#[cfg(any(feature = "mesh", test))]
pub(crate) const MAX_ENDS: i64 = 16_384;
/// The most ends in flight at once.
const IN_FLIGHT: usize = 16;
/// The most ends claimed in one pass.
const BATCH: i64 = 64;
/// Seconds to wait before each further delivery attempt; the last repeats.
const RETRY_AFTER: [u64; 4] = [5, 30, 300, 1_800];
/// Prune after even a node whose clock lagged at admission has reached the bound.
const RETIRE_SKEW: i64 = node_permission::CLOCK_SKEW.cast_signed();
/// What a signed permission says about the connection bound it carries, so [`NodeEnds::issue`]
/// can store the deadline the node holds and not the one that was asked for.
#[cfg(any(feature = "mesh", test))]
pub(crate) trait SignedDeadline {
    /// The signed `stream_until`, given the one that was requested.
    fn stream_until(&self, requested: u64) -> u64;
}

#[cfg(any(feature = "mesh", test))]
impl SignedDeadline for crate::grant_key::Signed {
    fn stream_until(&self, _requested: u64) -> u64 {
        self.stream_until
    }
}

/// A signer that returns nothing about the bound (tests) keeps the requested one.
#[cfg(test)]
impl SignedDeadline for () {
    fn stream_until(&self, requested: u64) -> u64 {
        requested
    }
}

/// A stand-in signature that only counts generations (tests).
#[cfg(test)]
impl SignedDeadline for u64 {
    fn stream_until(&self, requested: u64) -> u64 {
        requested
    }
}

/// Seconds after which an undelivered end is dropped: 8 days. A connection on a
/// node runs at most 7 days without the coordinator's word (D432), and the node
/// keeps a denial 8 days, so after this nothing an end could still cut remains.
const GIVE_UP_AFTER: u64 = 8 * 86_400;
/// How long one delivery may take before it counts as failed.
const SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Seconds a claimed end is hidden from other passes (longer than a send).
const CLAIM: u64 = 15;
/// Seconds a permission may wait for its terminal row before it counts as abandoned.
const ORPHAN_GRACE: u64 = 1_800;
/// Seconds before a pass that failed on a database error is tried again.
const RETRY_PASS: u64 = 5;
/// Look for a renewal within 12 hours of the held deadline. The grant key
/// normally rotates with 11 h 59 min left, so its replacement can renew at once.
const RENEW_BEFORE: u64 = 43_200;
/// Seconds before a failed renewal delivery is retried.
const RENEW_RETRY: u64 = 3_600;
/// A renewal is sent only if it moves the end later by at least this many seconds.
const RENEW_GAIN: u64 = 3_600;
/// The session value that stands for a whole sign-in.
const WHOLE: [u8; 16] = [0; 16];

/// The latest held deadline the published key can extend by the minimum gain.
/// A certificate-limited row waits for publication instead of polling the CA.
fn extendable_through(cap: u64) -> i64 {
    i64::try_from(cap.saturating_sub(RENEW_GAIN)).unwrap_or(i64::MAX)
}

/// A boxed future.
pub(crate) type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send>>;
/// Delivers one end to a node: `(host, sign_in, session, through)`; `true` when the node
/// acknowledged it (it is then durable on the node).
pub(crate) type Sender = Arc<dyn Fn(Uuid, Uuid, Option<Uuid>, u64) -> Boxed<bool> + Send + Sync>;
/// One renewal to deliver: the end the node should hold for the open connections
/// of this terminal, bound to the sign-in, person, account and generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Renewal {
    /// The sign-in.
    pub(crate) sign_in: Uuid,
    /// The terminal.
    pub(crate) session: Uuid,
    /// The node.
    pub(crate) host: Uuid,
    /// The person.
    pub(crate) person: Uuid,
    /// The account the permission named (`None` for an attach).
    pub(crate) account: Option<String>,
    /// The newest generation held for the terminal.
    pub(crate) generation: i64,
    /// The new end, Unix seconds.
    pub(crate) until: u64,
    /// The person's login access as the permission recorded it; the signed renewal
    /// names it so the node binds the renewal to the same terminal and account.
    pub(crate) grant: LoginGrant,
    /// The rule revision the claim was made under; the signer checks that it is
    /// still the committed one just before it signs ([`NodeEnds::still_current`]).
    pub(crate) revision: i64,
}
/// Sends a renewal; the end the node accepted, or `None` when it did not (a cut
/// refuses it, an unreachable node fails it).
pub(crate) type Renewer = Arc<dyn Fn(Renewal) -> Boxed<Option<u64>> + Send + Sync>;
/// What the engine needs to renew the end of open connections.
#[derive(Clone)]
pub(crate) struct Renewals {
    /// Delivers one renewal.
    pub(crate) send: Renewer,
    /// The latest end the current grant key allows (Unix seconds).
    pub(crate) cap: Arc<dyn Fn() -> u64 + Send + Sync>,
}
/// Reads a person's login grant on a node now; `None` when it cannot be read.
pub(crate) type GrantReader = Arc<dyn Fn(String, Uuid) -> Boxed<Option<LoginGrant>> + Send + Sync>;

/// The id nodes know a sign-in by: the first 16 bytes of a domain-separated
/// SHA-256 of its stored hash, so a node learns nothing it could present as the
/// sign-in itself.
#[cfg(any(feature = "mesh", test))]
pub(crate) fn sign_in_id(session_hash: &str) -> Uuid {
    let mut digest = Sha256::new();
    digest.update(b"infraternal.sign-in.v1\0");
    digest.update(session_hash.as_bytes());
    let mut id = [0; 16];
    id.copy_from_slice(&digest.finalize()[..16]);
    Uuid::from_bytes(id)
}

/// Whether `grant` lets the person run a shell as `account` (`None`: the node's
/// default account or an account that is not known, which only any-account
/// reaches). The own-username rule
/// counts by name here: the node resolves it to an ordinary account, and a shell
/// that runs as that name was opened under it.
pub(crate) fn allows_account(grant: &LoginGrant, account: Option<&str>) -> bool {
    match account {
        Some(name) => {
            grant.any_account
                || grant.accounts.contains(name)
                || grant.own_username.as_deref() == Some(name)
        }
        // The node's default account is the host's execution account, which a
        // grant reaches only as any account. A shell whose account is not known
        // is treated the same way: it fails closed.
        None => grant.any_account,
    }
}

/// Seconds since the Unix epoch.
pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Why a permission cannot be recorded.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The bounds are reached; the client uses the server path.
    #[cfg(any(feature = "mesh", test))]
    Full,
    /// The database could not be written.
    Unavailable,
}

/// One permission about to be signed.
#[cfg(any(feature = "mesh", test))]
pub(crate) struct Authorization<'a> {
    /// The sign-in's node-facing id.
    pub(crate) sign_in: Uuid,
    /// The terminal.
    pub(crate) session: Uuid,
    /// The node.
    pub(crate) host: Uuid,
    /// The person.
    pub(crate) person: &'a str,
    /// The stored session hash, to ask whether the session still lives.
    pub(crate) session_hash: &'a str,
    /// The account the shell runs as (`None`: the node's default).
    pub(crate) account: Option<&'a str>,
    /// The login grant the permission was issued under.
    pub(crate) grant: &'a LoginGrant,
    /// Whether this permission opens the shell (it then records its account).
    pub(crate) opens: bool,
    /// The end signed into the permission for connections admitted on it (Unix
    /// seconds): when the node closes them unless a renewal moves it later.
    pub(crate) stream_until: u64,
}

/// One end to deliver, as claimed from the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct End {
    /// The sign-in.
    pub(crate) sign_in: Uuid,
    /// The terminal; `None` for the whole sign-in.
    pub(crate) session: Option<Uuid>,
    /// The node.
    pub(crate) host: Uuid,
    /// Attempts made so far.
    attempts: u32,
    /// Identifies the in-flight attempt. Reconnect and new cuts invalidate it.
    claim: Uuid,
    /// Every generation up to this one is cut ([`i64::MAX`]: the whole sign-in).
    pub(crate) through: i64,
}

/// The durable record of what each sign-in may do on each node, and the engine
/// that tells the nodes. Created empty; [`NodeEnds::bind`] gives it the pool.
#[derive(Default)]
pub(crate) struct NodeEnds {
    /// The server's database.
    pool: OnceLock<SqlitePool>,
    /// Wakes the engine; one stored wake covers any number of events.
    wake: Notify,
    /// Passes the engine has run (tests read it).
    passes: AtomicU64,
    /// How renewals are delivered; unset until the server wires it (tests that do
    /// not renew leave it so).
    renewals: OnceLock<Renewals>,
    /// The rule revision the engine last applied completely. Browser sockets
    /// watch it and re-check their own terminal attachments when it moves, so
    /// a rule that removes access also cuts a stream through the server.
    applied: tokio::sync::watch::Sender<i64>,
}

/// SQL: the rows (alias `a`) whose sign-in session no longer lives; `?1` is now.
macro_rules! dead {
    () => {
        concat!(
            "NOT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id \
         WHERE s.token_hash=a.session_hash AND ",
            crate::auth::primary_address!("s"),
            " AND s.user_id=a.person AND s.unlocked=1 \
         AND s.expires>?1 AND u.removed_at IS NULL)"
        )
    };
}

impl NodeEnds {
    /// Give the engine the server's database. A second call is ignored.
    pub(crate) fn bind(&self, pool: SqlitePool) {
        let _ = self.pool.set(pool);
    }

    /// An engine on `pool`.
    #[cfg(test)]
    pub(crate) fn on(pool: SqlitePool) -> Arc<Self> {
        let ends = Self::default();
        ends.bind(pool);
        Arc::new(ends)
    }

    /// Whether the person's rules, read now, allow the account the shell
    /// `session` on `host` runs as; `None` when that could not be read. A shell
    /// with no record, or on the node's default account, is allowed only by the
    /// any-account rule (fail closed until the node confirms an account).
    #[cfg(any(feature = "mesh", test))]
    pub(crate) async fn account_verdict(
        &self,
        person: &str,
        host: Uuid,
        session: [u8; 16],
    ) -> Option<bool> {
        let recorded = self.shell_account(Uuid::from_bytes(session)).await.ok()?;
        let grant = crate::login_access::grant(self.pool().ok()?, person, Some(host))
            .await
            .ok()?;
        Some(allows_account(&grant, recorded.flatten().as_deref()))
    }

    /// Let the engine renew the end of open connections with `renewals`.
    pub(crate) fn set_renewals(&self, renewals: Renewals) {
        let _ = self.renewals.set(renewals);
    }

    /// A receiver that changes each time a new rule revision has been applied
    /// completely (every grant read, every narrowed row cut).
    #[cfg(any(feature = "mesh", test))]
    pub(crate) fn subscribe_applied(&self) -> tokio::sync::watch::Receiver<i64> {
        self.applied.subscribe()
    }

    /// The pool, or the refusal when none is bound.
    fn pool(&self) -> Result<&SqlitePool, Refused> {
        self.pool.get().ok_or(Refused::Unavailable)
    }

    /// Wake the engine: something that may need ending happened (a sign-out,
    /// an expiry, a removal). The ends are derived from the database, so
    /// nothing is passed.
    pub(crate) fn poke(&self) {
        self.wake.notify_one();
    }

    /// A node just became reachable: its undelivered ends are tried now and not
    /// after the rest of their wait (up to half an hour after a long outage).
    /// An attempt on the previous connection can no longer delay this retry.
    ///
    /// # Errors
    /// Reports a database error; the ends then keep their own schedule.
    pub(crate) async fn host_reachable(&self, host: Uuid, now: u64) -> Result<(), ()> {
        let pool = self.pool().map_err(|_| ())?;
        let at = i64::try_from(now).map_err(|_| ())?;
        let moved = sqlx::query(
            "UPDATE node_ends SET due_at=?1, attempts=0, claim=NULL \
             WHERE host=?2 AND (due_at>?1 OR claim IS NOT NULL)",
        )
        .bind(at)
        .bind(host.as_bytes().as_slice())
        .execute(pool)
        .await
        .map_err(|_| ())?;
        if moved.rows_affected() > 0 {
            self.wake.notify_one();
        }
        Ok(())
    }

    /// The login rules or a person changed outside a transaction that could carry
    /// the revision (a machine's owner or removal changed, say): raise the
    /// committed revision, then wake the engine. A change made in a transaction
    /// bumps the revision in it ([`bump_rules`]) and is only woken here. If the
    /// process stops before the bump lands, the engine's start owes every revision
    /// again, so nothing is lost.
    #[cfg_attr(
        not(all(feature = "ssh", feature = "mesh")),
        allow(
            dead_code,
            reason = "its caller, the mesh SSH hub, is not part of every build"
        )
    )]
    pub(crate) fn rules_changed(self: &Arc<Self>) {
        let engine = Arc::clone(self);
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            self.wake.notify_one();
            return;
        };
        runtime.spawn(async move {
            if let Ok(pool) = engine.pool() {
                let _ =
                    sqlx::query("UPDATE node_rule_state SET revision=revision+1 WHERE singleton=1")
                        .execute(pool)
                        .await;
            }
            engine.wake.notify_one();
        });
    }

    /// How many passes the engine has run.
    #[cfg(test)]
    pub(crate) fn passes(&self) -> u64 {
        self.passes.load(Ordering::SeqCst)
    }

    /// The committed login-rule revision.
    ///
    /// # Errors
    /// Reports a database error.
    pub(crate) async fn revision(&self) -> Result<i64, Refused> {
        let pool = self.pool()?;
        sqlx::query_scalar("SELECT revision FROM node_rule_state WHERE singleton=1")
            .fetch_one(pool)
            .await
            .map_err(|_| Refused::Unavailable)
    }

    /// Record a permission and sign it, in one transaction: the way to issue one.
    ///
    /// `revision` is the rule revision the caller read the person's grant under. The
    /// permission is recorded only if the revision is still that one at commit, so a
    /// rule change committed between the read and the record is never missed (the
    /// caller refuses and the client retries or uses another path). The terminal's
    /// generation rises by one, and `sign` is given it and must sign it into the
    /// permission; if `sign` returns `None` nothing is recorded and an older row of
    /// the same sign-in is untouched. A new row is refused at the bounds and nothing
    /// recorded is ever dropped to make room. Each issue takes one row. The
    /// commit wakes the engine so it can arm the first sign-in's expiry timer.
    ///
    /// # Errors
    /// [`Refused::Full`] at the bounds, [`Refused::Unavailable`] when the revision
    /// moved, `sign` refused or the database failed.
    #[cfg(any(feature = "mesh", test))]
    pub(crate) async fn issue<T: SignedDeadline>(
        &self,
        authorization: &Authorization<'_>,
        revision: i64,
        now: u64,
        sign: impl FnOnce(u64) -> Option<T>,
    ) -> Result<T, Refused> {
        let pool = self.pool()?;
        let failed = |_| Refused::Unavailable;
        let mut tx = pool.begin().await.map_err(failed)?;
        let current: i64 =
            sqlx::query_scalar("SELECT revision FROM node_rule_state WHERE singleton=1")
                .fetch_one(&mut *tx)
                .await
                .map_err(failed)?;
        if current != revision {
            return Err(Refused::Unavailable);
        }
        let (sign_in, session, host) = (
            authorization.sign_in.as_bytes().to_vec(),
            authorization.session.as_bytes().to_vec(),
            authorization.host.as_bytes().to_vec(),
        );
        let (held, pending): (i64, i64) = sqlx::query_as(
            "SELECT (SELECT count(*) FROM node_authorizations), (SELECT count(*) FROM node_ends)",
        )
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
        if held >= MAX_AUTHORIZATIONS || pending >= MAX_ENDS {
            return Err(Refused::Full);
        }
        let generation: i64 = sqlx::query_scalar(
            "INSERT INTO node_generations(session, generation) VALUES (?, 1) \
             ON CONFLICT(session) DO UPDATE SET generation = generation + 1 RETURNING generation",
        )
        .bind(&session)
        .fetch_one(&mut *tx)
        .await
        .map_err(failed)?;
        let grant = serde_json::to_string(authorization.grant).map_err(|_| Refused::Unavailable)?;
        let created = i64::try_from(now).map_err(|_| Refused::Unavailable)?;
        sqlx::query(
            "INSERT INTO node_authorizations \
             (sign_in,session,host,person,session_hash,account,grant_json,created_at,generation,rule_rev,\
              stream_until,renew_at,named_account) \
             VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(&sign_in)
        .bind(&session)
        .bind(&host)
        .bind(authorization.person)
        .bind(authorization.session_hash)
        .bind(authorization.account)
        .bind(grant)
        .bind(created)
        .bind(generation)
        .bind(revision)
        .bind(i64::try_from(authorization.stream_until).map_err(|_| Refused::Unavailable)?)
        .bind(
            i64::try_from(authorization.stream_until.saturating_sub(RENEW_BEFORE).max(now))
                .map_err(|_| Refused::Unavailable)?,
        )
        .bind(authorization.account.filter(|_| authorization.opens))
        .execute(&mut *tx)
        .await
        .map_err(failed)?;
        if authorization.opens {
            sqlx::query(
                "INSERT OR IGNORE INTO node_shells (session,host,person,account,created_at) \
                 VALUES (?,?,?,?,?)",
            )
            .bind(&session)
            .bind(&host)
            .bind(authorization.person)
            .bind(authorization.account)
            .bind(created)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        // Signing is CPU work inside the transaction; a refusal rolls everything back.
        let signed = sign(u64::try_from(generation).map_err(|_| Refused::Unavailable)?)
            .ok_or(Refused::Unavailable)?;
        // The row keeps the deadline the node will hold, which the signer may have
        // shortened to its certificate's end, and the first renewal is scheduled from it.
        let held = signed.stream_until(authorization.stream_until);
        if held != authorization.stream_until {
            sqlx::query(
                "UPDATE node_authorizations SET stream_until=?, renew_at=? \
                 WHERE sign_in=? AND session=? AND host=? AND generation=?",
            )
            .bind(i64::try_from(held).map_err(|_| Refused::Unavailable)?)
            .bind(
                i64::try_from(held.saturating_sub(RENEW_BEFORE).max(now))
                    .map_err(|_| Refused::Unavailable)?,
            )
            .bind(&sign_in)
            .bind(&session)
            .bind(&host)
            .bind(generation)
            .execute(&mut *tx)
            .await
            .map_err(failed)?;
        }
        tx.commit().await.map_err(failed)?;
        self.wake.notify_one();
        Ok(signed)
    }

    /// Audit a permit after its response and any new terminal record are ready.
    /// D450 records completed admissions and cuts. A signed but refused permit
    /// never reaches this step. If the record was cut meanwhile, refuse the reply.
    ///
    /// # Errors
    /// Refuses when the matching authorization is gone or storage fails.
    #[cfg(any(feature = "mesh", test))]
    pub(crate) async fn audit_admission(
        &self,
        sign_in: Uuid,
        session: Uuid,
        host: Uuid,
        generation: u64,
        opens: bool,
        now: u64,
    ) -> Result<(), Refused> {
        let pool = self.pool()?;
        let written = sqlx::query(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
             SELECT a.person,'terminal.admit',lower(hex(a.session)),0,?5,\
               json_object('host',lower(hex(a.host)),'generation',a.generation,\
               'opens',json(?6),'account',a.account) \
             FROM node_authorizations a JOIN users u ON u.id=a.person AND u.removed_at IS NULL \
             WHERE a.sign_in=?1 AND a.session=?2 AND a.host=?3 AND a.generation=?4",
        )
        .bind(sign_in.as_bytes().as_slice())
        .bind(session.as_bytes().as_slice())
        .bind(host.as_bytes().as_slice())
        .bind(i64::try_from(generation).map_err(|_| Refused::Unavailable)?)
        .bind(i64::try_from(now).map_err(|_| Refused::Unavailable)?)
        .bind(if opens { "true" } else { "false" })
        .execute(pool)
        .await
        .map_err(|_| Refused::Unavailable)?;
        if written.rows_affected() == 1 {
            Ok(())
        } else {
            Err(Refused::Unavailable)
        }
    }

    /// The account the shell `session` runs as: `Some(account)` when this
    /// server recorded it (`account` itself `None` for the node's default),
    /// `None` when it did not (a shell opened on the server path, or before
    /// this record existed).
    ///
    /// # Errors
    /// Reports a database error; the caller refuses.
    #[cfg(any(feature = "mesh", test))]
    pub(crate) async fn shell_account(&self, session: Uuid) -> Result<Option<Option<String>>, ()> {
        let pool = self.pool().map_err(|_| ())?;
        let row = sqlx::query("SELECT account FROM node_shells WHERE session=?")
            .bind(session.as_bytes().as_slice())
            .fetch_optional(pool)
            .await
            .map_err(|_| ())?;
        Ok(row.map(|row| row.get::<Option<String>, _>("account")))
    }

    /// Record the account a shell opened on the server path runs as.
    #[cfg(any(feature = "mesh", test))]
    pub(crate) async fn note_shell(
        &self,
        session: Uuid,
        host: Uuid,
        person: &str,
        account: Option<&str>,
        now: u64,
    ) {
        let Ok(pool) = self.pool() else { return };
        let _ = sqlx::query(
            "INSERT OR IGNORE INTO node_shells (session,host,person,account,created_at) \
             VALUES (?,?,?,?,?)",
        )
        .bind(session.as_bytes().as_slice())
        .bind(host.as_bytes().as_slice())
        .bind(person)
        .bind(account)
        .bind(i64::try_from(now).unwrap_or(i64::MAX))
        .execute(pool)
        .await;
    }

    /// One pass over what can end: sign-ins whose session is gone, terminals that
    /// closed, and, while the committed rule revision is ahead of the applied one,
    /// sessions the rules no longer allow. `grants` reads a person's grant on a node
    /// now. Returns whether the pass was complete: a grant that could not be read
    /// cuts nothing and leaves the revision unapplied, so the next pass reads it
    /// again.
    ///
    /// # Errors
    /// Reports a database error; no half-done change is kept.
    pub(crate) async fn reconcile(&self, now: u64, grants: &GrantReader) -> Result<bool, ()> {
        let pool = self.pool().map_err(|_| ())?;
        let at = i64::try_from(now).map_err(|_| ())?;
        let give_up = i64::try_from(now.saturating_add(GIVE_UP_AFTER)).map_err(|_| ())?;
        let grace = i64::try_from(now.saturating_sub(ORPHAN_GRACE)).map_err(|_| ())?;
        let mut tx = pool.begin().await.map_err(|_| ())?;
        // Sign-ins that ended: one end for the whole sign-in on each node, in the
        // same transaction that drops the rows, so nothing is lost between them.
        sqlx::query(concat!(
            "INSERT INTO node_ends(sign_in,session,host,due_at,attempts,give_up_at,through) \
             SELECT DISTINCT a.sign_in,?2,a.host,?1,0,?3,9223372036854775807 FROM node_authorizations a WHERE ",
            dead!(),
            " ON CONFLICT(sign_in,session,host) DO UPDATE SET through=excluded.through, due_at=?1, \
             attempts=0, claim=NULL, give_up_at=MAX(give_up_at, excluded.give_up_at)"
        ))
        .bind(at)
        .bind(WHOLE.as_slice())
        .bind(give_up)
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
        // Every cut is audited in the transaction that makes it (owner answer
        // 2026-12-04): a sign-in that ended cuts all of its terminals on the node.
        sqlx::query(concat!(
            "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
             SELECT a.person,'terminal.cut',lower(hex(a.session)),0,?1,\
               json_object('reason','sign_in_ended','host',lower(hex(a.host)),'generation',a.generation) \
             FROM node_authorizations a WHERE EXISTS(SELECT 1 FROM users u WHERE u.id=a.person) AND ",
            dead!()
        ))
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
        sqlx::query(concat!(
            "DELETE FROM node_authorizations AS a WHERE ",
            dead!()
        ))
        .bind(at)
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
        // A terminal that closed has no connection left to cut; one whose row
        // never appeared (a permission nobody used) is dropped after a grace.
        macro_rules! drop_finished {
            ($table:literal) => {
                sqlx::query(concat!(
                    "DELETE FROM ",
                    $table,
                    " WHERE \
                     EXISTS(SELECT 1 FROM terminal_sessions t WHERE t.id=",
                    $table,
                    ".session AND t.closed_at IS NOT NULL) \
                     OR (NOT EXISTS(SELECT 1 FROM terminal_sessions t WHERE t.id=",
                    $table,
                    ".session) AND created_at<=?)"
                ))
                .bind(grace)
                .execute(&mut *tx)
                .await
                .map_err(|_| ())?
            };
        }
        drop_finished!("node_authorizations");
        drop_finished!("node_shells");
        // Keep a claimed extension until its longest possible deadline even if
        // the node's acknowledgement was lost. A new generation cannot stand
        // in for an older connection that may still need a cut.
        sqlx::query("DELETE FROM node_authorizations WHERE MAX(stream_until, renewal_until)<=?")
            .bind(at.saturating_sub(RETIRE_SKEW))
            .execute(&mut *tx)
            .await
            .map_err(|_| ())?;
        // A terminal's generation counter is kept only while something can still
        // refer to it: a permission or a pending end for the terminal, or a
        // terminal that can still be given a new permission. One that closed (or
        // never appeared) and has neither is forgotten, so the table does not
        // grow with every terminal ever opened.
        sqlx::query(
            "DELETE FROM node_generations WHERE \
               NOT EXISTS(SELECT 1 FROM node_authorizations a WHERE a.session=node_generations.session) \
               AND NOT EXISTS(SELECT 1 FROM node_ends e WHERE e.session=node_generations.session) \
               AND (EXISTS(SELECT 1 FROM terminal_sessions t WHERE t.id=node_generations.session AND t.closed_at IS NOT NULL) \
                    OR NOT EXISTS(SELECT 1 FROM terminal_sessions t WHERE t.id=node_generations.session))",
        )
        .execute(&mut *tx)
        .await
        .map_err(|_| ())?;
        // The revision this pass applies is read in the same transaction as the
        // row sets below are decided from, so a rule change after it is a later pass.
        let (revision, applied): (i64, i64) =
            sqlx::query_as("SELECT revision, applied FROM node_rule_state WHERE singleton=1")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| ())?;
        tx.commit().await.map_err(|_| ())?;
        if applied >= revision {
            return Ok(true);
        }
        let complete = self.narrow(grants, now).await?;
        if complete {
            sqlx::query("UPDATE node_rule_state SET applied=MAX(applied, ?) WHERE singleton=1")
                .bind(revision)
                .execute(pool)
                .await
                .map_err(|_| ())?;
        }
        Ok(complete)
    }

    /// Cut exactly the admitted sessions the rules, read now, no longer allow.
    /// Each is cut through its own generation, and its row is deleted only if it is
    /// still the one that was decided on, so a newer permission survives. Returns
    /// whether every grant could be read.
    async fn narrow(&self, grants: &GrantReader, now: u64) -> Result<bool, ()> {
        let pool = self.pool().map_err(|_| ())?;
        let at = i64::try_from(now).map_err(|_| ())?;
        let give_up = i64::try_from(now.saturating_add(GIVE_UP_AFTER)).map_err(|_| ())?;
        let pairs = sqlx::query("SELECT DISTINCT person,host FROM node_authorizations")
            .fetch_all(pool)
            .await
            .map_err(|_| ())?;
        let mut complete = true;
        for pair in pairs {
            let person: String = pair.get("person");
            let host: Vec<u8> = pair.get("host");
            let Ok(node) = Uuid::from_slice(&host) else {
                continue;
            };
            // The rows are read FIRST and the grant after them: the grant is then at
            // least as new as every row it judges. A restore that issues a newer
            // generation after this snapshot is never judged by an older grant, and
            // only the generations in the snapshot are cut (J1668 round 5).
            let rows = sqlx::query(
                "SELECT sign_in,session,account,generation FROM node_authorizations WHERE person=? AND host=?",
            )
            .bind(&person)
            .bind(&host)
            .fetch_all(pool)
            .await
            .map_err(|_| ())?;
            // Read outside any transaction; an unreadable grant cuts nothing.
            let Some(grant) = grants(person.clone(), node).await else {
                complete = false;
                continue;
            };
            let mut tx = pool.begin().await.map_err(|_| ())?;
            for row in rows {
                let account: Option<String> = row.get("account");
                if allows_account(&grant, account.as_deref()) {
                    continue;
                }
                let sign_in: Vec<u8> = row.get("sign_in");
                let session: Vec<u8> = row.get("session");
                let generation: i64 = row.get("generation");
                sqlx::query(
                    "INSERT INTO node_ends(sign_in,session,host,due_at,attempts,give_up_at,through) \
                     VALUES (?,?,?,?,0,?,?) \
                     ON CONFLICT(sign_in,session,host) DO UPDATE SET through=MAX(through, excluded.through), due_at=excluded.due_at, \
                     attempts=0, claim=NULL, give_up_at=MAX(give_up_at, excluded.give_up_at)",
                )
                .bind(&sign_in)
                .bind(&session)
                .bind(&host)
                .bind(at)
                .bind(give_up)
                .bind(generation)
                .execute(&mut *tx)
                .await
                .map_err(|_| ())?;
                sqlx::query(
                    "DELETE FROM node_authorizations WHERE sign_in=? AND session=? AND host=? AND generation=?",
                )
                .bind(&sign_in)
                .bind(&session)
                .bind(&host)
                .bind(generation)
                .execute(&mut *tx)
                .await
                .map_err(|_| ())?;
                // A rule that no longer allows the shell's account is a cut.
                sqlx::query(
                    "INSERT INTO mesh_audit(user_id,action,resource,revision,occurred_at,detail_json) \
                     SELECT ?1,'terminal.cut',lower(hex(?2)),0,?3,json_object('reason','rules_narrowed',\
                       'host',lower(hex(?4)),'generation',?5) \
                     WHERE EXISTS(SELECT 1 FROM users u WHERE u.id=?1)",
                )
                .bind(&person)
                .bind(&session)
                .bind(at)
                .bind(&host)
                .bind(generation)
                .execute(&mut *tx)
                .await
                .map_err(|_| ())?;
            }
            tx.commit().await.map_err(|_| ())?;
        }
        Ok(complete)
    }

    /// Claim the ends due at `now` (up to `limit`): they are hidden from other
    /// passes for [`CLAIM`] seconds, and come back through [`Self::finish`].
    /// Ends past their give-up time are dropped.
    ///
    /// # Errors
    /// Reports a database error.
    pub(crate) async fn claim_due(&self, now: u64, limit: i64) -> Result<Vec<End>, ()> {
        let pool = self.pool().map_err(|_| ())?;
        let at = i64::try_from(now).map_err(|_| ())?;
        let hidden = i64::try_from(now.saturating_add(CLAIM)).map_err(|_| ())?;
        let mut tx = pool.begin().await.map_err(|_| ())?;
        sqlx::query("DELETE FROM node_ends WHERE give_up_at<=?")
            .bind(at)
            .execute(&mut *tx)
            .await
            .map_err(|_| ())?;
        let rows = sqlx::query(
            "SELECT sign_in,session,host,attempts,through FROM node_ends WHERE due_at<=? ORDER BY due_at LIMIT ?",
        )
        .bind(at)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| ())?;
        let mut due = Vec::with_capacity(rows.len());
        for row in rows {
            let (sign_in, session, host): (Vec<u8>, Vec<u8>, Vec<u8>) =
                (row.get("sign_in"), row.get("session"), row.get("host"));
            let claim = Uuid::new_v4();
            sqlx::query(
                "UPDATE node_ends SET due_at=?, claim=? WHERE sign_in=? AND session=? AND host=?",
            )
            .bind(hidden)
            .bind(claim.as_bytes().as_slice())
            .bind(&sign_in)
            .bind(&session)
            .bind(&host)
            .execute(&mut *tx)
            .await
            .map_err(|_| ())?;
            let (Ok(sign_in), Ok(host)) = (Uuid::from_slice(&sign_in), Uuid::from_slice(&host))
            else {
                continue;
            };
            let through: i64 = row.get("through");
            due.push(End {
                sign_in,
                session: Uuid::from_slice(&session)
                    .ok()
                    .filter(|session| session.as_bytes() != &WHOLE),
                host,
                attempts: u32::try_from(row.get::<i64, _>("attempts")).unwrap_or(u32::MAX),
                through,
                claim,
            });
        }
        tx.commit().await.map_err(|_| ())?;
        Ok(due)
    }

    /// Record the outcome of one delivery: an acknowledged end is forgotten only if
    /// it still cuts no further than what was sent. Schedule a retry only when
    /// the failure belongs to the current claim. New cuts and reconnects set
    /// their own schedule.
    ///
    /// # Errors
    /// Reports a database error; the claim then lapses and the end is retried.
    pub(crate) async fn finish(&self, end: &End, delivered: bool, now: u64) -> Result<(), ()> {
        let pool = self.pool().map_err(|_| ())?;
        let session = end.session.map_or(WHOLE, Uuid::into_bytes);
        if delivered {
            sqlx::query(
                "DELETE FROM node_ends WHERE sign_in=? AND session=? AND host=? AND through<=?",
            )
            .bind(end.sign_in.as_bytes().as_slice())
            .bind(session.as_slice())
            .bind(end.host.as_bytes().as_slice())
            .bind(end.through)
            .execute(pool)
            .await
            .map_err(|_| ())?;
        } else {
            let wait = RETRY_AFTER[usize::try_from(end.attempts)
                .unwrap_or(usize::MAX)
                .min(RETRY_AFTER.len() - 1)];
            sqlx::query(
                "UPDATE node_ends SET attempts=attempts+1, due_at=?, claim=NULL \
                 WHERE sign_in=? AND session=? AND host=? AND claim=?",
            )
            .bind(i64::try_from(now.saturating_add(wait)).map_err(|_| ())?)
            .bind(end.sign_in.as_bytes().as_slice())
            .bind(session.as_slice())
            .bind(end.host.as_bytes().as_slice())
            .bind(end.claim.as_bytes().as_slice())
            .execute(pool)
            .await
            .map_err(|_| ())?;
        }
        Ok(())
    }

    /// The earliest Unix second the engine has something to do, or `None` when it
    /// has nothing: the next retry, the earliest end of a tracked sign-in's
    /// session, a possible renewal, or the end of an abandoned permission's grace.
    /// The grant key publisher owns the rotation timer. A row whose key cannot
    /// extend it has no renewal wake until a new key is installed. A sign-in
    /// also wakes the engine when its deadline moves. A completed delivery
    /// wakes the engine when it frees renewal capacity.
    ///
    /// # Errors
    /// Reports a database error.
    async fn next_wake(&self, renewal_slot_free: bool) -> Result<Option<u64>, ()> {
        let pool = self.pool().map_err(|_| ())?;
        let cap = if renewal_slot_free {
            self.renewals.get().map_or(u64::MAX, |keys| (keys.cap)())
        } else {
            0
        };
        let wake: Option<i64> = sqlx::query_scalar(
            concat!("SELECT MIN(at) FROM (\
               SELECT MIN(due_at) AS at FROM node_ends \
               UNION ALL SELECT MIN(s.expires) FROM sessions s \
                 WHERE s.token_hash IN (SELECT session_hash FROM node_authorizations) AND ", crate::auth::primary_address!("s"), " \
               UNION ALL SELECT MIN(MAX(a.renew_at, a.created_at+?2, a.stream_until-?6)) FROM node_authorizations a \
                 JOIN sessions s ON s.token_hash=a.session_hash AND ", crate::auth::primary_address!("s"), " AND s.user_id=a.person AND s.unlocked=1 \
                 WHERE MAX(a.renew_at, a.created_at+?2, a.stream_until-?6)<MIN(a.stream_until, s.expires) \
                   AND a.stream_until<=MIN(?4, s.expires-?5) AND MIN(a.stream_until, s.expires)>?7 \
               UNION ALL SELECT MIN(MAX(stream_until, renewal_until))+?3 FROM node_authorizations \
               UNION ALL SELECT MIN(a.created_at)+?1 FROM node_authorizations a \
                 WHERE NOT EXISTS(SELECT 1 FROM terminal_sessions t WHERE t.id=a.session))"),
        )
        .bind(i64::try_from(ORPHAN_GRACE).map_err(|_| ())?)
        // A renewal is claimable only once its permission can no longer be
        // presented, so the engine sleeps until then, never to a date it cannot
        // act on (that would wake it again and again with no work).
        .bind(
            i64::try_from(node_permission::MAX_LIFETIME + node_permission::CLOCK_SKEW)
                .map_err(|_| ())?,
        )
        .bind(RETIRE_SKEW)
        .bind(extendable_through(cap))
        .bind(RENEW_GAIN.cast_signed())
        .bind((MAX_STREAM - RENEW_GAIN).cast_signed())
        // A row whose end has passed can no longer be claimed; its past wake date
        // would make the engine run pass after pass until the row retires.
        .bind(i64::try_from(unix_now()).map_err(|_| ())?)
        .fetch_one(pool)
        .await
        .map_err(|_| ())?;
        Ok(wake.map(i64::unsigned_abs))
    }

    /// Claim the renewals due at `now` (up to `limit`): the open connections of a
    /// terminal whose sign-in still lives, whose end can be moved later. Each is
    /// hidden from other passes for [`CLAIM`] seconds and comes back through
    /// [`Self::renewed`]. `cap` is the latest end the current grant key allows, and
    /// `revision` the rule revision the caller has just applied completely: a claim
    /// made while a newer revision is committed returns nothing.
    ///
    /// # Errors
    /// Reports a database error.
    pub(crate) async fn claim_renewals(
        &self,
        now: u64,
        limit: i64,
        cap: u64,
        revision: i64,
    ) -> Result<Vec<Renewal>, ()> {
        let pool = self.pool().map_err(|_| ())?;
        let at = i64::try_from(now).map_err(|_| ())?;
        let mut tx = pool.begin().await.map_err(|_| ())?;
        // Fenced to current authority: only while the revision the caller reconciled
        // completely is still the committed one. A newer revision, not yet applied,
        // may have withdrawn the access this renewal would extend.
        let current: i64 =
            sqlx::query_scalar("SELECT revision FROM node_rule_state WHERE singleton=1")
                .fetch_one(&mut *tx)
                .await
                .map_err(|_| ())?;
        if current != revision {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            concat!("SELECT a.sign_in,a.session,a.host,a.person,a.named_account,a.generation,a.grant_json,s.expires \
             FROM node_authorizations a JOIN sessions s \
               ON s.token_hash=a.session_hash AND ", crate::auth::primary_address!("s"), " AND s.user_id=a.person AND s.unlocked=1 AND s.expires>?1 \
             WHERE a.renew_at<=?1 AND a.created_at+?3<=?1 AND a.stream_until>?1 \
               AND a.stream_until<=MIN(?4, s.expires-?5, ?1+?6) \
             ORDER BY a.renew_at LIMIT ?2"),
        )
        .bind(at)
        .bind(limit)
        // Only once the permission can no longer be presented: a renewal that
        // came first would name no open connection, and the one admitted after it
        // would keep the older deadline the permission carries.
        .bind(i64::try_from(node_permission::MAX_LIFETIME + node_permission::CLOCK_SKEW).map_err(|_| ())?)
        .bind(extendable_through(cap))
        .bind(RENEW_GAIN.cast_signed())
        .bind((MAX_STREAM - RENEW_GAIN).cast_signed())
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| ())?;
        let mut due = Vec::new();
        for row in rows {
            let (sign_in, session, host): (Vec<u8>, Vec<u8>, Vec<u8>) =
                (row.get("sign_in"), row.get("session"), row.get("host"));
            let expires = row.get::<i64, _>("expires").unsigned_abs();
            let until = now.saturating_add(MAX_STREAM).min(expires).min(cap);
            let next = now.saturating_add(CLAIM);
            sqlx::query(
                "UPDATE node_authorizations SET renew_at=?, renewal_until=MAX(renewal_until, ?) \
                 WHERE sign_in=? AND session=? AND host=? AND generation=?",
            )
            .bind(i64::try_from(next).map_err(|_| ())?)
            // Persist the upper bound before sending. A crash or lost reply can
            // hide an accepted extension from the coordinator, but cannot make
            // the row disappear while that extension may still be live.
            .bind(i64::try_from(until).map_err(|_| ())?)
            .bind(&sign_in)
            .bind(&session)
            .bind(&host)
            .bind(row.get::<i64, _>("generation"))
            .execute(&mut *tx)
            .await
            .map_err(|_| ())?;
            let person: String = row.get("person");
            let Ok(grant) = serde_json::from_str::<LoginGrant>(&row.get::<String, _>("grant_json"))
            else {
                continue;
            };
            let (Ok(sign_in), Ok(session), Ok(host), Ok(person)) = (
                Uuid::from_slice(&sign_in),
                Uuid::from_slice(&session),
                Uuid::from_slice(&host),
                Uuid::parse_str(&person),
            ) else {
                continue;
            };
            due.push(Renewal {
                sign_in,
                session,
                host,
                person,
                account: row.get("named_account"),
                generation: row.get("generation"),
                until,
                grant,
                revision,
            });
        }
        tx.commit().await.map_err(|_| ())?;
        Ok(due)
    }

    /// Whether `renewal` still rests on current authority: the revision it was
    /// claimed under is still the committed one, its sign-in's session still lives
    /// unlocked, and the generation it names is still the one held. Asked by the
    /// signer immediately before it signs, so a renewal that waited for a send slot
    /// or a host connection while a rule or a sign-out changed is dropped, not sent.
    /// An unreadable record answers no: nothing is extended on a guess.
    pub(crate) async fn still_current(&self, renewal: &Renewal, now: u64) -> bool {
        let Ok(pool) = self.pool() else { return false };
        let Ok(at) = i64::try_from(now) else {
            return false;
        };
        sqlx::query_scalar::<_, i64>(
            concat!("SELECT 1 FROM node_authorizations a \
               JOIN sessions s ON s.token_hash=a.session_hash AND ", crate::auth::primary_address!("s"), " AND s.user_id=a.person \
                 AND s.unlocked=1 AND s.expires>?1 \
               JOIN node_rule_state r ON r.singleton=1 AND r.revision=?2 \
             WHERE a.sign_in=?3 AND a.session=?4 AND a.host=?5 AND a.generation=?6 AND a.stream_until>?1"),
        )
        .bind(at)
        .bind(renewal.revision)
        .bind(renewal.sign_in.as_bytes().as_slice())
        .bind(renewal.session.as_bytes().as_slice())
        .bind(renewal.host.as_bytes().as_slice())
        .bind(renewal.generation)
        .fetch_optional(pool)
        .await
        .is_ok_and(|row| row.is_some())
    }

    /// Record the outcome of a renewal: the end the node accepted is stored and the
    /// next renewal scheduled before it; a failure is tried again later. A row that
    /// was replaced by a newer generation meanwhile is left alone.
    ///
    /// # Errors
    /// Reports a database error.
    pub(crate) async fn renewed(
        &self,
        renewal: &Renewal,
        accepted: Option<u64>,
        now: u64,
    ) -> Result<(), ()> {
        let pool = self.pool().map_err(|_| ())?;
        let (until, next) = match accepted {
            Some(until) => (
                i64::try_from(until).map_err(|_| ())?,
                until
                    .saturating_sub(RENEW_BEFORE)
                    .max(now.saturating_add(CLAIM)),
            ),
            None => (-1, now.saturating_add(RENEW_RETRY)),
        };
        sqlx::query(
            "UPDATE node_authorizations SET renew_at=?, stream_until=MAX(stream_until, ?) \
             WHERE sign_in=? AND session=? AND host=? AND generation=?",
        )
        .bind(i64::try_from(next).map_err(|_| ())?)
        .bind(until)
        .bind(renewal.sign_in.as_bytes().as_slice())
        .bind(renewal.session.as_bytes().as_slice())
        .bind(renewal.host.as_bytes().as_slice())
        .bind(renewal.generation)
        .execute(pool)
        .await
        .map_err(|_| ())?;
        Ok(())
    }

    /// How many rows and undelivered ends are held (tests).
    #[cfg(test)]
    pub(crate) async fn counts(&self) -> (i64, i64) {
        let pool = self.pool().unwrap();
        (
            sqlx::query_scalar("SELECT count(*) FROM node_authorizations")
                .fetch_one(pool)
                .await
                .unwrap(),
            sqlx::query_scalar("SELECT count(*) FROM node_ends")
                .fetch_one(pool)
                .await
                .unwrap(),
        )
    }

    /// The engine: run passes on events and at the single earliest time that
    /// matters, delivering ends concurrently (at most [`IN_FLIGHT`], each with its
    /// own timeout). It stops with the runtime. At start every revision is owed
    /// again, so a restart reconciles whatever was committed while it was down.
    pub(crate) async fn run(self: Arc<Self>, send: Sender, grants: GrantReader) {
        if let Ok(pool) = self.pool() {
            let _ = sqlx::query("UPDATE node_rule_state SET applied=0 WHERE singleton=1")
                .execute(pool)
                .await;
        }
        let slots = Arc::new(Semaphore::new(IN_FLIGHT));
        // A slow extension cannot delay a cut. Claim only as many renewals as
        // can start now so the engine is always free to handle authority changes.
        let renewal_slots = Arc::new(Semaphore::new(IN_FLIGHT));
        loop {
            self.passes.fetch_add(1, Ordering::SeqCst);
            let now = unix_now();
            // An incomplete pass (a grant that could not be read, a database error)
            // is tried again soon; a complete one waits for an event or a timer.
            let revision = self.revision().await.ok();
            let complete = self.reconcile(now, &grants).await.unwrap_or(false);
            let mut failed = !complete;
            if let (true, Some(revision)) = (complete, revision) {
                self.applied.send_if_modified(|seen| {
                    let moved = *seen != revision;
                    *seen = revision;
                    moved
                });
            }
            match self.claim_due(now, BATCH).await {
                Ok(batch) => {
                    for end in batch {
                        let Ok(slot) = slots.clone().acquire_owned().await else {
                            return;
                        };
                        let (engine, send) = (self.clone(), send.clone());
                        tokio::spawn(async move {
                            let through = u64::try_from(end.through).unwrap_or(u64::MAX);
                            let delivered = tokio::time::timeout(
                                SEND_TIMEOUT,
                                send(end.host, end.sign_in, end.session, through),
                            )
                            .await
                            .unwrap_or(false);
                            // A failed write leaves the claim to lapse: the end is retried.
                            let _ = engine.finish(&end, delivered, unix_now()).await;
                            drop(slot);
                            engine.wake.notify_one();
                        });
                    }
                }
                Err(()) => failed = true,
            }
            // A renewal extends access, so it runs only after a pass that read every
            // grant and applied the committed revision; an unreadable rule leaves
            // the held deadline as it is, neither extended nor cut.
            let free = i64::try_from(renewal_slots.available_permits()).unwrap_or(BATCH);
            if let (Some(renewals), true, Some(revision)) =
                (self.renewals.get(), complete, revision)
                && free > 0
            {
                match self
                    .claim_renewals(unix_now(), free, (renewals.cap)(), revision)
                    .await
                {
                    Ok(batch) => {
                        for renewal in batch {
                            // The claim asked for at most the free slots, so this
                            // only fails if that count moved. A missing slot ends this
                            // batch, never the engine: cuts must keep running. The
                            // rows not sent come back when their claim lapses.
                            let Ok(slot) = renewal_slots.clone().try_acquire_owned() else {
                                break;
                            };
                            let (engine, send) = (self.clone(), renewals.send.clone());
                            tokio::spawn(async move {
                                let accepted =
                                    tokio::time::timeout(SEND_TIMEOUT, send(renewal.clone()))
                                        .await
                                        .unwrap_or(None);
                                let _ = engine.renewed(&renewal, accepted, unix_now()).await;
                                drop(slot);
                                engine.wake.notify_one();
                            });
                        }
                    }
                    Err(()) => failed = true,
                }
            }
            let next = if failed {
                Some(unix_now().saturating_add(RETRY_PASS))
            } else {
                self.next_wake(renewal_slots.available_permits() > 0)
                    .await
                    .unwrap_or(Some(unix_now().saturating_add(RETRY_PASS)))
            };
            let notified = self.wake.notified();
            match next {
                Some(at) => {
                    let wait = Duration::from_secs(at.saturating_sub(unix_now()));
                    tokio::select! {
                        () = notified => {}
                        () = tokio::time::sleep(wait) => {}
                    }
                }
                None => notified.await,
            }
        }
    }
}

/// Raise the committed rule revision inside the transaction that changes login
/// rules or people, so the change and its revision commit together and a restart
/// can tell a pass is owed.
///
/// # Errors
/// Reports a database error; the caller's transaction should fail.
pub(crate) async fn bump_rules(connection: &mut sqlx::SqliteConnection) -> Result<(), sqlx::Error> {
    sqlx::query("UPDATE node_rule_state SET revision=revision+1 WHERE singleton=1")
        .execute(connection)
        .await
        .map(|_| ())
}

/// The delivery used by the server: one `node.sign_in.end` call on the node's
/// control channel, acknowledged only when the node stored the end durably.
pub(crate) fn sender(hosts: crate::remote_runtime::RemoteHosts) -> Sender {
    Arc::new(move |host, sign_in, session, through| {
        let hosts = hosts.clone();
        Box::pin(async move {
            let Some(actor) = hosts.actor(host).await else {
                return false;
            };
            let mut input = serde_json::json!({"sign_in": sign_in});
            if let Some(session) = session {
                input["session"] = serde_json::json!(session);
                input["through"] = serde_json::json!(through);
            }
            let Ok(input) = serde_json::to_vec(&input) else {
                return false;
            };
            actor
                .call("node.sign_in.end".to_owned(), input)
                .await
                .is_ok()
        })
    })
}

/// The delivery used by the server for renewals: one `node.sign_in.renew` call on
/// the node's control channel. Gives the end the node accepted.
pub(crate) fn renewer(hosts: crate::remote_runtime::RemoteHosts) -> Renewer {
    Arc::new(move |renewal| {
        let hosts = hosts.clone();
        Box::pin(async move {
            let actor = hosts.actor(renewal.host).await?;
            // The last look before signing: the claim was made earlier, and a send
            // slot and the host connection may have been waited for since. A rule
            // revision, sign-out or newer generation in between drops this renewal;
            // it is claimed again later if it still stands.
            if !hosts
                .grant_keys()
                .ends()
                .still_current(&renewal, unix_now())
                .await
            {
                return None;
            }
            // The coordinator signs the renewal with the grant key: the node moves
            // nothing on the control channel's word alone (D432).
            let issued_at = unix_now();
            let signed = hosts.grant_keys().sign_renewal(
                Permission::new(
                    Subject::Person(renewal.person),
                    renewal.host,
                    Grant::TerminalOpen {
                        session: renewal.session,
                        account: renewal.account.clone(),
                        login: renewal.grant.clone(),
                    },
                    vec![Scope::Read],
                    [0; 32],
                    issued_at,
                    issued_at.saturating_add(node_permission::MAX_LIFETIME),
                )
                .under_sign_in(renewal.sign_in)
                .at_generation(u64::try_from(renewal.generation).ok()?)
                .with_stream_until(renewal.until),
            )?;
            let input = serde_json::to_vec(&serde_json::json!({
                "renewal": format!("{:x}", base16ct::HexDisplay(&signed.bytes)),
            }))
            .ok()?;
            actor
                .call("node.sign_in.renew".to_owned(), input)
                .await
                .ok()
                .map(|_| signed.stream_until)
        })
    })
}

/// Reads a person's login grant on a node from the login rules.
pub(crate) fn grant_reader(pool: SqlitePool) -> GrantReader {
    Arc::new(move |person, node| {
        let pool = pool.clone();
        Box::pin(async move {
            crate::login_access::grant(&pool, &person, Some(node))
                .await
                .ok()
        })
    })
}

/// Tests of the id, the rows, the cuts and the engine.
#[cfg(test)]
#[path = "node_sign_in_tests.rs"]
mod tests;

/// The exhaustive model the implementation follows.
#[cfg(test)]
#[path = "node_sign_in_model_tests.rs"]
mod model;
