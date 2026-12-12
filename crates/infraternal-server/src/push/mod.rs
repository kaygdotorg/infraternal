//! Push notifications to phones and desktops for approvals and finished commands (#770, J1857).
//!
//! # What it does
//!
//! A person who installed the app (the PWA on an iPhone Home Screen, or a
//! desktop browser) can let it receive notifications. The browser hands out a
//! *subscription*: a push service URL plus a public key. The server keeps one
//! per signed-in browser session and sends to it when one of two things
//! happens:
//!
//! - **An approval is waiting** (on by default): an AI agent or the CLI asked
//!   for an action that needs a passkey tap (D339, D371), or a phone waits to
//!   join (#580).
//! - **A command finished** (off by default): a terminal session's program
//!   ended by itself. The device reports it (`terminal.session.ended`, #893,
//!   owner answer 2026-12-12 "Devices report"), whether or not a window had the
//!   session attached; [`crate::terminal_device_end`] sends it here.
//!
//! Each account turns either kind off or on (`push_preferences`). A per-device
//! override can come later without changing the send path.
//!
//! # What wakes up
//!
//! Nothing runs while nothing happens. There is no timer, poll or worker:
//! each event spawns one task that reads the subscriptions, sends, retries a
//! bounded number of times, and ends. A server with no subscriptions does one
//! indexed read per event and stops.
//!
//! # What a notification carries
//!
//! The encrypted payload holds a notice word ([`Notice`]) and a random id,
//! never a title, a host name, a command, a code or a link secret. The
//! service worker picks the title for each notice word from its own fixed
//! list, so a message that did not come from us cannot choose the text on
//! the lock screen. A tap opens the app at `/#push=<id>`; the signed-in app
//! asks [`Push::open`] where that id points, and only the account it was
//! sent to gets an answer. The id map lives in memory: after a server
//! restart a tap just opens the app.
//!
//! # Phone joins cannot flood the lock screen
//!
//! A phone that waits to join needs no sign-in to start (#580), so anyone on
//! the internet can start one. Each approver therefore gets at most one
//! "phone wants to join" alert while an earlier join still waits: the next
//! alert goes out only after the earlier alert's deadline has passed or no
//! earlier join is left waiting. Every approver gets the same alerts, so one
//! server-wide gate does this. It is checked in commit order when the event
//! arrives, before any task starts, so racing tasks cannot both pass; no
//! timer clears it. Every join alert also uses one fixed worker tag, so a
//! repeat replaces the alert on the screen instead of stacking. Join tap ids
//! live in their own slot, one per approver, so a flood can never push out
//! the tap id of a real approval.
//!
//! # Where the signing key lives
//!
//! The VAPID private key (RFC 8292) is a 0600 file in the server's data
//! directory ([`key_file`], owner decision 2026-12-06 on #770). It sits
//! beside the server's other secrets that must be readable with no
//! administrator present (the TLS leaf keys, D168, and the mesh private key),
//! and the database never holds it. The server loads it once at startup
//! ([`Push::use_key_file`]) and keeps it in memory for every send. The key
//! only proves to push services that a message came from this server.
//! Because the worker ignores any title in a payload, a stolen key can at
//! most show our own fixed words.
//!
//! # Who can be reached
//!
//! A subscription is bound to its login session (`ON DELETE CASCADE`), so
//! signing out, removing a device, removing a person and recovery all delete
//! it in the same transaction. Sends also re-check that the session is live,
//! so an expired session gets nothing even before its row is pruned.
//! Endpoints must be one of the known browser push services over HTTPS, so
//! the server cannot be pointed at a private address (#770).
/// RFC 8291 message encryption and RFC 8292 VAPID tokens.
pub(crate) mod crypto;
/// The push service allow-list and the HTTPS delivery.
pub(crate) mod deliver;
/// The 0600 key file that holds the VAPID signing key.
pub(crate) mod key_file;
/// The event-to-notification latency harness (#770); ignored, run by hand.
#[cfg(test)]
mod latency_harness;

pub(crate) use deliver::{Delivery, Outcome};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use sqlx::{Row, SqlitePool};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
    time::Duration,
};

/// The two kinds of notification the owner chose (#770). Each account turns
/// each kind on or off ([`Preferences`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Something waits for this person's passkey tap.
    Approval,
    /// A terminal's program ended.
    Command,
}

/// What one notification says, as a word the service worker turns into its
/// own fixed title. The server never sends title text (#770 P2-1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Notice {
    /// An AI agent, the CLI or the credential proxy waits for a passkey tap.
    Approval,
    /// A phone waits to join. The worker shows every one under one tag.
    DeviceJoin,
    /// A terminal's program ended. The exit status is never used: under
    /// D475 a command's output and status stay end to end, so the server
    /// only says that a session ended.
    Finished,
}

impl Notice {
    /// The word in the payload's `kind` field. The worker knows exactly
    /// these three words and drops anything else.
    fn word(self) -> &'static str {
        match self {
            Self::Approval => "approval",
            Self::DeviceJoin => "device-join",
            Self::Finished => "finished",
        }
    }

    /// Which account preference decides whether this notice is sent.
    fn kind(self) -> Kind {
        match self {
            Self::Approval | Self::DeviceJoin => Kind::Approval,
            Self::Finished => Kind::Command,
        }
    }
}

impl Kind {
    /// The `Urgency` header (RFC 8030 section 5.3). Approvals expire in
    /// minutes, so they ask the push service to deliver at once even on a
    /// phone in low-power mode.
    fn urgency(self) -> &'static str {
        match self {
            Self::Approval => "high",
            Self::Command => "normal",
        }
    }
}

/// Where a tap on a notification leads. Returned only to the account the
/// notification was sent to, after sign-in.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "open", rename_all = "snake_case")]
pub(crate) enum Target {
    /// A pending approval page: the same fragment as the approval link the
    /// AI agent or CLI printed (`action-approval=...`, `people-request=...`
    /// or `proxy-grant=...`).
    /// Approval links exist only in builds with remote hosts or the
    /// credential proxy.
    #[cfg_attr(
        not(any(feature = "remote", feature = "credential-proxy")),
        allow(dead_code)
    )]
    Approval {
        /// The URL fragment, without `#`.
        fragment: String,
    },
    /// The Inbox, where a waiting phone join is reviewed.
    Inbox,
    /// The window of one terminal session.
    Window {
        /// The terminal session id (a UUID).
        session: String,
    },
}

/// Per-account choices. A missing row means the owner's defaults.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Preferences {
    /// Notify when an approval waits. Default on.
    pub(crate) approvals: bool,
    /// Notify when a command finishes. Default off.
    pub(crate) commands: bool,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            approvals: true,
            commands: false,
        }
    }
}

/// A partial change to [`Preferences`]: absent fields keep their value.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreferencesUpdate {
    /// New value for approvals, if given.
    pub(crate) approvals: Option<bool>,
    /// New value for finished commands, if given.
    pub(crate) commands: Option<bool>,
}

/// What a browser sends when it subscribes: `PushSubscription.toJSON()`'s
/// endpoint and keys, flattened.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NewSubscription {
    /// The push service URL.
    pub(crate) endpoint: String,
    /// The browser's P-256 public key, base64url.
    pub(crate) p256dh: String,
    /// The browser's auth secret, base64url.
    pub(crate) auth: String,
}

/// Why a subscription was refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// The endpoint is not a known push service over HTTPS.
    Endpoint,
    /// The keys are not valid RFC 8291 keys.
    Keys,
}

/// How many tries one notification gets per subscription, first one included.
const MAX_ATTEMPTS: u32 = 3;
/// The wait before each retry, unless the push service asks for longer.
const RETRY_DELAYS: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(4)];
/// The longest `Retry-After` we wait for. A longer one ends the send: the
/// event is old news by then.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);
/// How long a "command finished" message waits at the push service for an
/// offline phone.
const COMMAND_TTL: i64 = 3600;
/// How long a tap id resolves, for notifications without their own deadline.
const TARGET_LIFETIME: i64 = 86_400;
/// The most tap ids kept in memory. The oldest goes first.
const MAX_TARGETS: usize = 1024;
/// The most concurrent HTTPS sends, across all events.
const MAX_SENDS: usize = 16;
/// The most terminal sessions remembered for duplicate exit notices.
const RECENT_EXITS: usize = 256;
/// The VAPID token lifetime. Push services refuse more than 24 hours.
const VAPID_LIFETIME: i64 = 12 * 3600;

/// One tap id's destination and owner.
struct Pending {
    /// The account the notification went to; only it may resolve the id.
    user_id: String,
    /// Where a tap leads.
    target: Target,
    /// Unix seconds after which the id no longer resolves.
    expires: i64,
}

/// The server-wide state of "phone wants to join" alerts (module docs).
///
/// All approvers get the same join alerts, so one gate and one tap deadline
/// serve every approver's slot in [`Inner::join_alerts`].
#[derive(Default)]
struct JoinGate {
    /// Unix seconds until which the last join alert counts as live (0:
    /// none). While it is live and an earlier phone still waits, a new join
    /// sends nothing. It is the deadline of the phone that sent the alert.
    shut_until: i64,
    /// Unix seconds after which the join alerts' tap ids stop resolving: the
    /// latest deadline of any phone that sent or was held back behind the
    /// live alert. A held-back phone's alert is the one already on the lock
    /// screen, so its tap must still open the Inbox while that phone waits.
    /// Kept here rather than per slot, so a phone held back before the send
    /// task has stored the new ids still extends them.
    taps_until: i64,
}

/// The push service shared by HTTP routes and event sources. Cheap to clone.
#[derive(Clone)]
pub(crate) struct Push(Arc<Inner>);

/// Shared state behind [`Push`].
struct Inner {
    pool: SqlitePool,
    /// Where the VAPID `sub` claim (our contact address) comes from.
    subject: Subject,
    /// The VAPID key. [`Push::use_key_file`] fills it at startup; a push
    /// service that never got a key file (tests) makes a key in memory.
    vapid: tokio::sync::OnceCell<Arc<crypto::VapidKey>>,
    /// Tap id to destination, for approvals and finished commands.
    targets: Mutex<HashMap<String, Pending>>,
    /// Approver account id to the tap id of that approver's live join
    /// alert, which always leads to the Inbox. Kept apart from `targets`,
    /// so join alerts cannot push out an approval's tap id. The ids resolve
    /// until [`JoinGate::taps_until`].
    join_alerts: Mutex<HashMap<String, String>>,
    /// Whether a new join may alert, and how long join tap ids resolve.
    join_gate: Mutex<JoinGate>,
    /// Terminal sessions already notified, so a repeated exit notice is quiet.
    recent_exits: Mutex<VecDeque<[u8; 16]>>,
    /// Bounds concurrent HTTPS sends.
    sends: tokio::sync::Semaphore,
    /// How a message reaches a push service. HTTPS in production.
    delivery: Arc<dyn Delivery>,
}

/// Where a push service reads the address it names as its contact (the VAPID `sub` claim).
pub(crate) enum Subject {
    /// One address for the life of the service (tests and tools).
    Fixed(Arc<str>),
    /// The server's live addresses: after a move starts or ends, the next push names the
    /// address the server answers on now, without a restart (D478).
    Current(crate::auth::addresses::SharedAddresses),
}

impl Subject {
    /// The contact address to sign into the next push.
    fn get(&self) -> Arc<str> {
        match self {
            Self::Fixed(origin) => origin.clone(),
            Self::Current(addresses) => addresses
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .primary
                .clone(),
        }
    }
}

impl From<&str> for Subject {
    fn from(origin: &str) -> Self {
        Self::Fixed(origin.into())
    }
}

impl Push {
    /// A push service for the server at `subject` (one origin, or the server's live addresses),
    /// sending over HTTPS.
    pub(crate) fn new(pool: SqlitePool, subject: impl Into<Subject>) -> Self {
        Self::with_delivery(pool, subject, Arc::new(deliver::Https))
    }

    /// The same, with another way to deliver (tests record instead of sending).
    pub(crate) fn with_delivery(
        pool: SqlitePool,
        subject: impl Into<Subject>,
        delivery: Arc<dyn Delivery>,
    ) -> Self {
        Self(Arc::new(Inner {
            pool,
            subject: subject.into(),
            vapid: tokio::sync::OnceCell::new(),
            targets: Mutex::default(),
            join_alerts: Mutex::default(),
            join_gate: Mutex::default(),
            recent_exits: Mutex::default(),
            sends: tokio::sync::Semaphore::new(MAX_SENDS),
            delivery,
        }))
    }

    /// Load the VAPID key from the server's data `directory`, creating the
    /// 0600 key file on first start ([`key_file::load_or_create`]). The real
    /// server calls this once at startup, before any send, so a restart keeps
    /// the same key and browsers stay subscribed.
    /// # Errors
    /// Refuses an unsafe or invalid key file, a failed write, and a key
    /// already in use; the message names the path and the fix.
    pub(crate) fn use_key_file(&self, directory: &std::path::Path) -> Result<(), String> {
        let key = key_file::load_or_create(directory)?;
        self.0
            .vapid
            .set(Arc::new(key))
            .map_err(|_| "the push key is already loaded".to_owned())
    }

    /// The server's VAPID key. Without [`Self::use_key_file`] (tests only) a
    /// fresh key lives in memory for this process; it is never saved.
    async fn vapid(&self) -> Result<Arc<crypto::VapidKey>, sqlx::Error> {
        self.0
            .vapid
            .get_or_try_init(|| async {
                crypto::VapidKey::generate()
                    .map(Arc::new)
                    .map_err(|_| sqlx::Error::Protocol("VAPID key generation failed".into()))
            })
            .await
            .cloned()
    }

    /// The public key a browser passes to `pushManager.subscribe` as its
    /// `applicationServerKey`.
    pub(crate) async fn public_key(&self) -> Result<String, sqlx::Error> {
        Ok(self.vapid().await?.public().to_owned())
    }

    /// Save or replace the subscription of one login session. A session has
    /// at most one: a browser that subscribes again (new endpoint after the
    /// push service rotated it) replaces the old row.
    ///
    /// An endpoint belongs to one browser, so it has at most one row too:
    /// other rows with the same endpoint are deleted in the same
    /// transaction. Otherwise a person who signed in on a browser where
    /// someone else had push on, without that person signing out, would see
    /// the other account's alerts until the old session expired (#770 P2-4).
    pub(crate) async fn subscribe(
        &self,
        session_hash: &str,
        user_id: &str,
        subscription: &NewSubscription,
        now: i64,
    ) -> Result<Result<(), Refused>, sqlx::Error> {
        if deliver::allowed_endpoint(&subscription.endpoint).is_none() {
            return Ok(Err(Refused::Endpoint));
        }
        if crypto::SubscriptionKey::decode(&subscription.p256dh, &subscription.auth).is_none() {
            return Ok(Err(Refused::Keys));
        }
        let mut tx = self.0.pool.begin().await?;
        sqlx::query("DELETE FROM push_subscriptions WHERE endpoint=? AND session_hash<>?")
            .bind(&subscription.endpoint)
            .bind(session_hash)
            .execute(&mut *tx)
            .await?;
        // The session row must still be live, belong to this account and be a sign-in of the
        // current address (an old address's session authenticates nothing during a move, D478);
        // the INSERT ... SELECT makes the check and the write one statement.
        let written = sqlx::query(concat!(
            "INSERT INTO push_subscriptions(session_hash,user_id,endpoint,p256dh,auth,created_at) \
             SELECT token_hash,user_id,?,?,?,? FROM sessions \
             WHERE token_hash=? AND user_id=? AND unlocked=1 AND expires>? AND ",
            crate::auth::primary_address!(),
            " ON CONFLICT(session_hash) DO UPDATE SET \
             endpoint=excluded.endpoint,p256dh=excluded.p256dh,auth=excluded.auth,created_at=excluded.created_at",
        ))
        .bind(&subscription.endpoint)
        .bind(&subscription.p256dh)
        .bind(&subscription.auth)
        .bind(now)
        .bind(session_hash)
        .bind(user_id)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        if written.rows_affected() != 1 {
            // Dropping `tx` rolls back: a refused subscribe deletes nothing.
            return Err(sqlx::Error::RowNotFound);
        }
        tx.commit().await?;
        Ok(Ok(()))
    }

    /// Remove this login session's subscription. Signing out removes it too,
    /// through the session row; this is for "turn off on this device".
    pub(crate) async fn unsubscribe(&self, session_hash: &str) -> Result<bool, sqlx::Error> {
        Ok(
            sqlx::query("DELETE FROM push_subscriptions WHERE session_hash=?")
                .bind(session_hash)
                .execute(&self.0.pool)
                .await?
                .rows_affected()
                == 1,
        )
    }

    /// Whether this login session has a subscription.
    pub(crate) async fn subscribed(&self, session_hash: &str) -> Result<bool, sqlx::Error> {
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM push_subscriptions WHERE session_hash=?)")
            .bind(session_hash)
            .fetch_one(&self.0.pool)
            .await
    }

    /// One account's choices, or the defaults.
    pub(crate) async fn preferences(&self, user_id: &str) -> Result<Preferences, sqlx::Error> {
        let row = sqlx::query("SELECT approvals,commands FROM push_preferences WHERE user_id=?")
            .bind(user_id)
            .fetch_optional(&self.0.pool)
            .await?;
        Ok(row.map_or_else(Preferences::default, |row| Preferences {
            approvals: row.get("approvals"),
            commands: row.get("commands"),
        }))
    }

    /// Change one account's choices; absent fields keep their current value.
    pub(crate) async fn update_preferences(
        &self,
        user_id: &str,
        update: &PreferencesUpdate,
    ) -> Result<Preferences, sqlx::Error> {
        let defaults = Preferences::default();
        let row = sqlx::query(
            "INSERT INTO push_preferences(user_id,approvals,commands) VALUES (?1,COALESCE(?2,?4),COALESCE(?3,?5)) \
             ON CONFLICT(user_id) DO UPDATE SET \
             approvals=COALESCE(?2,approvals),commands=COALESCE(?3,commands) \
             RETURNING approvals,commands",
        )
        .bind(user_id)
        .bind(update.approvals)
        .bind(update.commands)
        .bind(defaults.approvals)
        .bind(defaults.commands)
        .fetch_one(&self.0.pool)
        .await?;
        Ok(Preferences {
            approvals: row.get("approvals"),
            commands: row.get("commands"),
        })
    }

    /// Where a tap id leads, only for the account it was sent to.
    pub(crate) fn open(&self, id: &str, user_id: &str, now: i64) -> Option<Target> {
        let found = self
            .0
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(id)
            .filter(|pending| pending.user_id == user_id && pending.expires > now)
            .map(|pending| pending.target.clone());
        found.or_else(|| {
            let live = self
                .0
                .join_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .taps_until
                > now;
            (live
                && self
                    .0
                    .join_alerts
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .get(user_id)
                    .is_some_and(|alert| alert == id))
            .then_some(Target::Inbox)
        })
    }

    /// An approval link was issued to `user_id` and waits until `expires`.
    /// `fragment` is the link's fragment (`action-approval=...`,
    /// `people-request=...` or `proxy-grant=...`). Returns at once; the send
    /// runs in its own task.
    #[cfg_attr(
        not(any(feature = "remote", feature = "credential-proxy")),
        allow(dead_code)
    )]
    pub(crate) fn approval_waiting(&self, user_id: &str, fragment: String, expires: i64, now: i64) {
        let event = Event {
            notice: Notice::Approval,
            target: Target::Approval { fragment },
            expires,
            now,
        };
        self.spawn(vec![user_id.to_owned()], event);
    }

    /// A phone waits to join until `expires`. Everyone who may approve a
    /// phone (the owner and administrators, `can_approve_devices`) is told,
    /// at most once while an earlier join still waits (module docs).
    /// `waiting` counts the phones waiting now, this one included. Call it
    /// in commit order: the gate decides here, before the send task starts.
    pub(crate) fn device_waiting(&self, waiting: i64, expires: i64, now: i64) {
        if !self.join_gate_opens(waiting, expires, now) {
            return;
        }
        let push = self.clone();
        tokio::spawn(async move { push.send_device_waiting(expires, now).await });
    }

    /// Whether a new join may alert: no live earlier alert, or no earlier
    /// phone still waiting. When it may, the gate stays shut until `expires`.
    /// Either way the join tap ids resolve at least until `expires`, so the
    /// alert on screen still opens the Inbox while this phone waits (#770).
    fn join_gate_opens(&self, waiting: i64, expires: i64, now: i64) -> bool {
        let mut gate = self
            .0
            .join_gate
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let deadline = expires.max(now.saturating_add(60));
        let opens = waiting <= 1 || gate.shut_until <= now;
        if opens {
            gate.shut_until = deadline;
        }
        gate.taps_until = gate.taps_until.max(deadline);
        opens
    }

    /// Send one join alert to every approver, each with a fresh tap id in
    /// its own slot; returns what happened to each send, for tests.
    async fn send_device_waiting(&self, expires: i64, now: i64) -> Vec<Outcome> {
        let Ok(approvers) = sqlx::query_scalar::<_, String>(
            "SELECT id FROM users WHERE removed_at IS NULL AND (owner=1 OR admin=1)",
        )
        .fetch_all(&self.0.pool)
        .await
        else {
            tracing::warn!("push: could not read who approves phones");
            return Vec::new();
        };
        {
            let mut alerts = self
                .0
                .join_alerts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            // A new alert replaces the old one on every screen (one tag),
            // so the old ids go, including those of former approvers.
            alerts.clear();
            for approver in &approvers {
                alerts.insert(approver.clone(), B64.encode(rand::random::<[u8; 16]>()));
            }
        }
        let event = Event {
            notice: Notice::DeviceJoin,
            target: Target::Inbox,
            expires,
            now,
        };
        self.send(approvers, event).await
    }

    /// A terminal's program ended, as its device reported (#893, #770). A
    /// repeated notice for the same session is ignored. It takes no exit status
    /// on purpose (D475): the notice says only that the session ended, never how.
    pub(crate) fn command_finished(&self, user_id: &str, session: [u8; 16], now: i64) {
        {
            let mut recent = self
                .0
                .recent_exits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if recent.contains(&session) {
                return;
            }
            if recent.len() == RECENT_EXITS {
                recent.pop_front();
            }
            recent.push_back(session);
        }
        let event = Event {
            notice: Notice::Finished,
            target: Target::Window {
                session: uuid::Uuid::from_bytes(session).to_string(),
            },
            expires: now.saturating_add(TARGET_LIFETIME),
            now,
        };
        self.spawn(vec![user_id.to_owned()], event);
    }

    /// Run [`Self::send`] in its own task so the event source never waits.
    fn spawn(&self, users: Vec<String>, event: Event) {
        let push = self.clone();
        tokio::spawn(async move { push.send(users, event).await });
    }

    /// Send one event to every live subscription of `users` that wants its
    /// kind, and return what happened to each. The task ends when every send
    /// has succeeded, been refused, or used its tries.
    async fn send(&self, users: Vec<String>, event: Event) -> Vec<Outcome> {
        let mut outcomes = Vec::new();
        for user in users {
            if let Ok(mut sent) = self.send_to(&user, &event).await {
                outcomes.append(&mut sent);
            } else {
                tracing::warn!("push: could not read subscriptions");
            }
        }
        outcomes
    }

    /// [`Self::send`] for one account.
    async fn send_to(&self, user_id: &str, event: &Event) -> Result<Vec<Outcome>, sqlx::Error> {
        let wanted = self.preferences(user_id).await?;
        let wanted = match event.notice.kind() {
            Kind::Approval => wanted.approvals,
            Kind::Command => wanted.commands,
        };
        if !wanted {
            return Ok(Vec::new());
        }
        // Only sign-ins of the current address are notified: during a move, an old address's
        // session is not a sign-in (D478), and its browser subscribes again once handed over.
        let rows = sqlx::query(concat!(
            "SELECT p.id,p.endpoint,p.p256dh,p.auth FROM push_subscriptions p \
             JOIN sessions s ON s.token_hash=p.session_hash AND s.user_id=p.user_id \
             WHERE p.user_id=? AND s.unlocked=1 AND s.expires>? AND ",
            crate::auth::primary_address!("s"),
        ))
        .bind(user_id)
        .bind(event.now)
        .fetch_all(&self.0.pool)
        .await?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let vapid = self.vapid().await?;
        let id = self.remember(user_id, event);
        let payload = serde_json::json!({
            "kind": event.notice.word(),
            "id": id,
        })
        .to_string();
        let ttl = match event.notice.kind() {
            Kind::Approval => event.expires.saturating_sub(event.now).max(0),
            Kind::Command => COMMAND_TTL,
        };
        let sends = rows.into_iter().map(|row| {
            let subscription = Subscription {
                id: row.get("id"),
                endpoint: row.get("endpoint"),
                p256dh: row.get("p256dh"),
                auth: row.get("auth"),
            };
            self.deliver(subscription, &vapid, payload.as_bytes(), ttl, event)
        });
        Ok(futures_util::future::join_all(sends).await)
    }

    /// Keep a fresh tap id for this notification and return it. Expired ids
    /// go first; a full map drops the one closest to expiry. A join alert's
    /// id is already in its approver's own slot ([`Inner::join_alerts`]).
    fn remember(&self, user_id: &str, event: &Event) -> String {
        if event.notice == Notice::DeviceJoin
            && let Some(alert) = self
                .0
                .join_alerts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(user_id)
        {
            return alert.clone();
        }
        let id = B64.encode(rand::random::<[u8; 16]>());
        let mut targets = self
            .0
            .targets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        targets.retain(|_, pending| pending.expires > event.now);
        if targets.len() >= MAX_TARGETS
            && let Some(oldest) = targets
                .iter()
                .min_by_key(|(_, pending)| pending.expires)
                .map(|(id, _)| id.clone())
        {
            targets.remove(&oldest);
        }
        targets.insert(
            id.clone(),
            Pending {
                user_id: user_id.to_owned(),
                target: event.target.clone(),
                expires: event.expires.max(event.now.saturating_add(60)),
            },
        );
        id
    }

    /// Send one message to one subscription, with at most [`MAX_ATTEMPTS`]
    /// tries. A push service that says the subscription is gone (404, 410)
    /// gets its row deleted.
    async fn deliver(
        &self,
        subscription: Subscription,
        vapid: &crypto::VapidKey,
        payload: &[u8],
        ttl: i64,
        event: &Event,
    ) -> Outcome {
        let Some(url) = deliver::allowed_endpoint(&subscription.endpoint) else {
            return Outcome::Refused;
        };
        let Some(key) = crypto::SubscriptionKey::decode(&subscription.p256dh, &subscription.auth)
        else {
            return Outcome::Refused;
        };
        let audience = url.origin().ascii_serialization();
        // Read once per message, so every retry of one message names the same address.
        let subject = self.0.subject.get();
        let mut attempt = 0;
        loop {
            attempt += 1;
            // A fresh salt and key for every try: never reuse a nonce.
            let built = crypto::encrypt(&key, payload).and_then(|body| {
                let authorization =
                    vapid.authorization(&audience, &subject, event.now, VAPID_LIFETIME)?;
                Ok((body, authorization))
            });
            let Ok((body, authorization)) = built else {
                return Outcome::Refused;
            };
            let request = deliver::Request {
                url: url.clone(),
                authorization,
                ttl,
                urgency: event.notice.kind().urgency(),
                body,
            };
            let answer = {
                let _permit = self.0.sends.acquire().await;
                self.0.delivery.post(request).await
            };
            let retry_after = match answer {
                deliver::Answer::Accepted => return Outcome::Sent { attempts: attempt },
                deliver::Answer::Gone => {
                    if sqlx::query("DELETE FROM push_subscriptions WHERE id=?")
                        .bind(subscription.id)
                        .execute(&self.0.pool)
                        .await
                        .is_err()
                    {
                        tracing::warn!("push: could not delete a gone subscription");
                    }
                    return Outcome::Gone;
                }
                deliver::Answer::Refused => return Outcome::Refused,
                deliver::Answer::Retry(after) => after,
            };
            if attempt >= MAX_ATTEMPTS {
                return Outcome::GaveUp { attempts: attempt };
            }
            let wait = retry_after
                .unwrap_or(RETRY_DELAYS[usize::try_from(attempt - 1).unwrap_or(0).min(1)]);
            if wait > MAX_RETRY_AFTER {
                return Outcome::GaveUp { attempts: attempt };
            }
            // sleep: bounded retry backoff inside one event's task (at most two waits).
            tokio::time::sleep(wait).await;
        }
    }
}

#[cfg(test)]
impl Push {
    /// Send one approval (`approval`) or finished-command event to `user_id`
    /// and wait for every outcome, for tests.
    pub(crate) async fn send_for_test(
        &self,
        user_id: &str,
        approval: bool,
        now: i64,
    ) -> Vec<Outcome> {
        let (notice, target) = if approval {
            (
                Notice::Approval,
                Target::Approval {
                    fragment: "test".into(),
                },
            )
        } else {
            (
                Notice::Finished,
                Target::Window {
                    session: uuid::Uuid::nil().to_string(),
                },
            )
        };
        let event = Event {
            notice,
            target,
            expires: now + 600,
            now,
        };
        self.send(vec![user_id.to_owned()], event).await
    }

    /// [`Self::device_waiting`], waiting for every outcome, for tests.
    pub(crate) async fn device_waiting_for_test(
        &self,
        waiting: i64,
        expires: i64,
        now: i64,
    ) -> Vec<Outcome> {
        if !self.join_gate_opens(waiting, expires, now) {
            return Vec::new();
        }
        self.send_device_waiting(expires, now).await
    }
}

/// One event, as the send path sees it.
struct Event {
    /// What the notification says; also picks the account preference.
    notice: Notice,
    /// Where a tap on it leads.
    target: Target,
    /// When the event stops mattering (approval deadline), or when its tap
    /// id stops resolving.
    expires: i64,
    /// When the event happened, in Unix seconds. Session checks and the
    /// VAPID token use this time.
    now: i64,
}

/// One saved subscription, read for a send.
struct Subscription {
    /// The row id, to delete the row when the push service says it is gone.
    id: i64,
    /// The push service URL the browser handed out.
    endpoint: String,
    /// The browser's P-256 public key, base64url.
    p256dh: String,
    /// The browser's auth secret, base64url.
    auth: String,
}
