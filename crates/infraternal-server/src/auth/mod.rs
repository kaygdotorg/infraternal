//! Passkey identity and single-use capabilities [23–29,53]. PRF/DEK plaintext stays in the browser.
//!
//! `WebAuthn` state is process-local, expires after five minutes, and is consumed before validation.
//! Restarting invalidates pending ceremonies, never credentials. SQLite transactions serialize
//! owner creation, recovery replacement, passkey limits and capability redemption.

/// Coalescing notifications scoped to an authenticated account.
pub(crate) mod account_events;
pub(crate) use account_events::AccountSubscription;
mod action_tap;
mod binding;
#[path = "../bootstrap_authorization.rs"]
mod bootstrap_authorization;
mod committed;
pub(crate) mod cookies;
/// Passkey approval and durable grants for the credential proxy (D415).
#[cfg(feature = "credential-proxy")]
mod credential_proxy;
mod crypto;
/// Who may approve a waiting request, how it is named, and its audit record (#580).
mod device_approval;
pub(crate) use device_approval::can_approve_devices;
mod devices;
#[cfg(feature = "remote")]
pub(crate) use devices::ApprovedMachineJoin;
#[cfg(all(feature = "remote", any(test, feature = "parser-checks")))]
pub(crate) use devices::check_join_machine_sample;
/// Browser extension enrollment and session-scoped profile revocation.
mod extension_profiles;
mod http;
/// Roster-admitted joins and the owner-visible activity they leave.
#[cfg(feature = "remote")]
mod join_key_inbox;
/// Source and key admission budgets for unattended joins.
#[cfg(feature = "remote")]
mod join_key_rate;
/// Immutable, settings-bound join key choices.
#[cfg(feature = "remote")]
mod join_key_settings;
/// The D449 keeper adapter for the join API.
#[cfg(feature = "remote")]
mod join_keys;
/// Same-account API key inventory and revocation.
pub(crate) mod keys;
/// Passkey handoff from the system web sheet to a native person session.
mod native_sign_in;
/// Community invitations and administrator actions.
mod people;
/// Retires CA authority when People changes an administrator's role.
mod people_ca;
/// Passkey approval and receipt delivery for CLI People requests.
#[cfg(feature = "remote")]
mod people_command;
#[cfg(feature = "remote")]
pub(crate) use people_command::{
    ApprovalDelivery, ApprovedHostRemoval, HostRemoveActor, HostRemoveIntent,
};
/// Which domain the passkeys belong to, pinned per deployment (D416 UI1, #580).
mod passkey_domain;
/// Account retirement and durable host login cleanup.
#[cfg(feature = "remote")]
mod people_removal;
pub(crate) use extension_profiles::{ExtensionProfileRoute, extension_profile_route};
pub(crate) use http::{AdmittedBrowserSession, refresh_api_cookie};
pub use passkey_domain::PasskeyDomainRefusal;
mod recovery;
mod recovery_rotation;
/// Short-lived confirmation receipts for destructive actions.
pub(crate) mod reviews;
/// QR unlock of a signed-in device (#609, D419).
#[cfg(feature = "secrets")]
mod secrets_unlock;
mod security_settings;
mod sessions;
mod setup;
mod webauthn;
mod wraps;

pub(crate) use action_tap::{TapAction, require_tap_tx};
/// 32 random bytes, base64url: an unguessable single-use capability id.
pub(crate) use crypto::random as random_capability;
use crypto::{constant_prf_input, prf_salt, random};
pub(crate) use crypto::{hash, session_incarnation};
#[cfg(feature = "remote")]
pub(crate) use http::cookie as session_cookie_from_headers;
pub use sessions::Session;
#[cfg(feature = "secrets")]
pub(crate) use sessions::require_live_session_rusqlite;
use sessions::{insert_session, require_live_session_tx};
pub use wraps::Wrap;
use wraps::put_wrap;
mod migration_compat;
/// Runs the server's legacy history normalization on an isolated comparison copy.
#[doc(hidden)]
pub use migration_compat::normalize_production_index;
#[cfg(test)]
mod migration_compat_tests;
#[cfg(test)]
mod migration_data_tests;
/// Timestamp ordering and strict upgrade-history regression tests [D347].
#[cfg(test)]
mod migration_timestamp_tests;
#[cfg(test)]
pub(crate) mod tests;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{Row, SqlitePool};
#[cfg(test)]
use std::sync::atomic::AtomicI64;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::{Mutex, watch};
use uuid::Uuid;
use webauthn_rs::prelude::*;

pub use http::router;
#[cfg(all(feature = "remote", test))]
pub(crate) use http::router_with_invitation_issuer;
#[cfg(feature = "remote")]
pub(crate) use http::runtime_router;
const DAY: i64 = 86_400;
const SESSION: i64 = 30 * DAY;
const CEREMONY: i64 = 300;

/// A verified passkey bound to one reviewed root promotion attempt.
#[cfg(all(feature = "ssh", feature = "remote"))]
pub(crate) struct PromotionApproval {
    attempt: Uuid,
    passkey: VerifiedPasskey,
}

#[cfg(all(feature = "ssh", feature = "remote"))]
impl PromotionApproval {
    /// The attempt this one-use ceremony approved.
    pub(crate) const fn attempt(&self) -> Uuid {
        self.attempt
    }

    /// Credential evidence the writer checks under the SQLite writer lock.
    pub(crate) const fn passkey(&self) -> &VerifiedPasskey {
        &self.passkey
    }
}

/// Fresh real passkey verification without a browser session or implied role.
/// Construction stays inside the verifier; identifiers alone cannot forge it.
pub struct VerifiedPasskey {
    user: String,
    credential: String,
    verified_at: i64,
    expires: i64,
}
impl VerifiedPasskey {
    /// Identity authenticated by the registered credential's signature.
    #[must_use]
    pub fn user(&self) -> &str {
        &self.user
    }
    /// Exact registered credential rechecked by the consuming operation.
    #[must_use]
    pub fn credential(&self) -> &str {
        &self.credential
    }
    /// Server time when this fresh proof completed verification.
    #[must_use]
    pub fn verified_at(&self) -> i64 {
        self.verified_at
    }
    /// Original challenge deadline, retained for the final operation check.
    #[must_use]
    pub fn expires(&self) -> i64 {
        self.expires
    }
}

/// Errors deliberately expose no credential, capability or database contents.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("authorization failed")]
    Denied,
    /// The caller is a signed-in account, but its admin window (D333) has closed.
    /// Every route that needs the window answers this the same way: HTTP 428, so the page can
    /// offer the quick passkey renewal (#498, #563). It is not an authorization failure.
    #[error("confirm with your passkey again")]
    FreshRequired,
    #[error("invalid request")]
    Invalid,
    #[error("username already exists")]
    Conflict,
    /// The inviter chose a malformed or reserved username.
    #[error("username is invalid or reserved")]
    PeopleUsernameInvalid,
    /// No live account has the requested username.
    #[error("person not found")]
    PeoplePersonNotFound,
    /// No open invite holds the requested username.
    #[error("invite not found")]
    PeopleInviteNotFound,
    /// Ownership is permanent and cannot be changed through People.
    #[error("cannot change the owner")]
    PeopleOwnerProtected,
    /// A completed CA copy must remain available after a People role change.
    #[error("last administrator who can unlock the server")]
    PeopleLastCaAdmin,
    /// Six accounts and live invite reservations fill the Community server.
    #[error("all six places are taken")]
    PeopleFull,
    /// A browser must sign out before it can join as a different person.
    #[error("sign out before accepting the invite")]
    InviteSignedIn,
    #[error("owner setup is no longer available")]
    SetupClosed,
    #[error("storage unavailable")]
    Storage(#[from] sqlx::Error),
    /// A statement on the D379 pool failed (see [`Auth::new`]). Same meaning
    /// and same message as `Storage`; only the driver differs during the port.
    #[error("storage unavailable")]
    Database(#[from] infraternal_db::Error),
    #[error("migration failed")]
    Migration(#[from] sqlx::migrate::MigrateError),
    /// A migration on the D379 writer failed during startup.
    #[error("migration failed")]
    DatabaseMigration(#[source] infraternal_db::Error),
    /// The database file was named by a relative path (see
    /// `open_session_database`). Start the server with an absolute `--data`.
    #[error("the database path must be absolute")]
    RelativeDatabase,
    #[error("ceremony failed")]
    Webauthn,
    #[error("serialization failed")]
    Json,
    #[error("too many requests")]
    Throttled,
    #[error("enrollment unavailable")]
    RemoteUnavailable,
    /// The QR unlock relay refused the call (#609).
    #[cfg(feature = "secrets")]
    #[error("unlock request refused")]
    SecretsUnlock(infraternal_plugin_secrets::unlock::relay::RelayError),
    /// The passkey domain cannot be used at startup; the refusal says what to change.
    #[error("{0}")]
    PasskeyDomain(PasskeyDomainRefusal),
}
// JSON diagnostics can echo attacker-supplied strings; never retain them in auth errors.
impl From<serde_json::Error> for Error {
    fn from(_: serde_json::Error) -> Self {
        Self::Json
    }
}
type Result<T> = std::result::Result<T, Error>;

/// Where [`Auth::build`] gets its passkey domain (RP ID).
enum RpId<'a> {
    /// Use this RP ID as given and store nothing (tests and tools with a fixed domain).
    Fixed(&'a str),
    /// Settle and pin the deployment's RP ID, with the owner's `--passkey-domain` if any.
    Settle(Option<&'a str>),
}

/// Build the passkey verifier for `rp_id` on exactly `origin`: no subdomain or port wildcard,
/// so a ceremony from any other page is refused even when it shares the RP ID.
fn verifier(rp_id: &str, origin: &url::Url) -> Result<Webauthn> {
    WebauthnBuilder::new(rp_id, origin)
        .map_err(|_| Error::Invalid)?
        .rp_name("infraternal")
        .build()
        .map_err(|_| Error::Invalid)
}

/// One RP ID a registration ceremony offered: the browser's proof must verify against one of
/// them, and the one it verifies against is the RP ID the new passkey belongs to.
struct Offer {
    state: PasskeyRegistration,
    rp_id: Arc<str>,
    verifier: Arc<Webauthn>,
}

/// One pending registration ceremony: what it offered, for whom, and on whose authority.
struct Registration {
    /// The RP IDs offered, preferred first: one, or the parent and the host before the first
    /// passkey of a server (`passkey_domain`, kayg 2026-12-09 "Browser decides").
    offers: Vec<Offer>,
    /// Whether finishing pins the RP ID used (`Verifiers::pins`).
    pins: bool,
    user: String,
    username: String,
    display_name: String,
    authority: Authority,
    recovery_hash: Option<String>,
    rotate_recovery: bool,
    expires: i64,
    binding: Option<String>,
    /// Start order (see [`Pending::started`]); eviction drops the lowest.
    order: u64,
}
/// The capability and purpose bound to one registration ceremony.
enum Authority {
    Setup(String),
    Invite(String),
    Add(String),
    Recovery(String),
}
enum LoginState {
    Identified(PasskeyAuthentication, String),
    Discoverable(DiscoverableAuthentication),
}
struct Login {
    state: LoginState,
    expires: i64,
    binding: Option<String>,
    /// Digest of the one action this tap is for (`action_tap`); `None` for a plain sign-in.
    action: Option<String>,
    /// For an anonymous (discoverable) ceremony started over HTTP, the
    /// caller's enclosing network; it bounds that network's share.
    network: Option<std::net::IpAddr>,
    /// Start order (see [`Pending::started`]); eviction drops the lowest.
    order: u64,
}
#[derive(Default)]
struct Pending {
    registrations: HashMap<String, Registration>,
    logins: HashMap<String, Login>,
    /// Ceremonies started so far. Expiry has one-second resolution, so a
    /// burst in one second would make "oldest" arbitrary; this counter orders
    /// starts exactly for the pool evictions (#263).
    started: u64,
}
impl Pending {
    /// The next start order.
    fn start(&mut self) -> u64 {
        self.started += 1;
        self.started
    }
}

/// Signals that sign-in state changed. The listener reads the committed state.
pub(crate) type SessionObserver = Arc<dyn Fn() + Send + Sync>;

/// Shared auth library state. Configure the public HTTPS origin explicitly; proxy headers cannot change it.
#[derive(Clone)]
pub struct Auth {
    pool: SqlitePool,
    /// The D379 rusqlite pool on the same file, when the database is a file
    /// on disk (#473, slice 2). The session statements run here; everything
    /// else still runs on `pool`. `None` for in-memory test databases, which
    /// the pool cannot open (it needs WAL); the session code then falls back
    /// to `pool`. See [`open_session_database`].
    db: Option<infraternal_db::Database>,
    /// The passkey verifiers. Read for every ceremony; replaced once, when the first passkey
    /// of a deployment settles which offered RP ID it uses ([`Auth::settle_passkey_domain`]).
    verifiers: Arc<std::sync::RwLock<Arc<passkey_domain::Verifiers>>>,
    origin: String,
    /// Told when sign-ins ended, so direct node connections under them can be cut (#580).
    sign_out_observer: Arc<std::sync::OnceLock<SessionObserver>>,
    /// Told when activity moves a sign-in's deadline, so a direct connection
    /// waiting on that deadline can renew without an idle timer.
    session_extended_observer: Arc<std::sync::OnceLock<SessionObserver>>,
    system_service: bool,
    /// The live server paths are shown only before initial enrollment.
    setup_data_dir: Option<Arc<str>>,
    /// Shared with socket plugins and SQL writers. Ordinary checks do one atomic load.
    pub(crate) admin_window: infraternal_plugin_api::AdminWindow,
    /// Serializes durable admin-window writes and publication to the shared cache.
    admin_window_update: Arc<tokio::sync::Mutex<()>>,
    pending: Arc<Mutex<Pending>>,
    ingress: Arc<Mutex<http::Ingress>>,
    device_sources: Arc<Mutex<devices::PendingSources>>,
    approval_ceremonies: Arc<Mutex<devices::ApprovalCeremonies>>,
    /// Requests from action adapters share the device approval ceremonies.
    #[cfg(feature = "remote")]
    action_approvals: people_command::PeopleCommands,
    /// Approval commits wake only waiters that hold the matching poll capability.
    join_approval_changes: Arc<account_events::AccountEvents>,
    /// Committed invalidations for the Inbox approval list and account reports.
    inbox_changes: Arc<account_events::AccountEvents>,
    /// Each account's own committed changes to waiting-device approval authority.
    inbox_role_changes: Arc<account_events::AccountEvents>,
    /// Cap long requests even when clients reuse a valid capability.
    join_approval_waiters: Arc<tokio::sync::Semaphore>,
    /// How many Argon2 recovery hashes and checks may run at once; every clone shares it.
    kdf: crypto::KdfBudget,
    /// Budget for unattended joins, independent of sign-in and approvals.
    #[cfg(feature = "remote")]
    join_key_rate: Arc<Mutex<join_key_rate::JoinKeyRate>>,
    /// The configured roster keeper, if this deployment has one.
    #[cfg(feature = "remote")]
    join_keeper: Option<join_keys::JoinKeys>,
    recovery_changes: Arc<account_events::AccountEvents>,
    recovery_clock: Arc<recovery::Clock>,
    revocations: Arc<account_events::AccountEvents>,
    /// Profiles and one-use installation approvals shared by the auth router.
    extension_profiles: Arc<extension_profiles::Profiles>,
    /// Browser receipts are bound to the session that requested the key review.
    key_reviews: Arc<Mutex<reviews::Reviews>>,
    /// Pace key audit pruning on session-only traffic without an idle worker.
    key_audit_pruned_at: Arc<std::sync::atomic::AtomicI64>,
    /// Latest wall time this process saw for browser sessions. Only a time given to a session
    /// check raises it, so a future API-key clock cannot expire a live session. It is not
    /// persisted: a restart clears a wrong-future reading (see `Auth::session_time`).
    session_clock_floor: Arc<std::sync::atomic::AtomicI64>,
    /// Where the next key Activity prune starts reading, and whether one is running.
    key_prune: Arc<keys::KeyPrune>,
    /// Latest API-key deadline clock this process saw, including reads. Reads do not write it:
    /// the next key write persists it to `api_key_time_high_water`.
    key_clock_floor: Arc<std::sync::atomic::AtomicI64>,
    /// The CA router owns the authority. Auth clones must not keep that router alive.
    #[cfg(feature = "remote")]
    pub(crate) ca_administration:
        Arc<std::sync::OnceLock<std::sync::Weak<crate::ca_administration::CaAdministration>>>,
    setup_consumed: Arc<watch::Sender<()>>,
    #[cfg(test)]
    recovery_pause: Arc<Mutex<Option<Arc<RecoveryPause>>>>,
    #[cfg(test)]
    authority_reads: Arc<std::sync::Mutex<HashMap<String, usize>>>,
    /// How many times a session read took the writer (a slide or the
    /// expired-pending cleanup), so tests can prove a read that needs no
    /// slide writes nothing (#559).
    #[cfg(test)]
    session_writes: Arc<std::sync::atomic::AtomicUsize>,
    // i64::MIN leaves HTTP on wall time; tests opt into a shared, advanceable clock.
    #[cfg(test)]
    test_http_time: Arc<AtomicI64>,
    // MIN retains explicit legacy fixture clocks; otherwise independent elapsed nanoseconds.
    #[cfg(test)]
    test_recovery_elapsed: Arc<AtomicI64>,
}

// Public entry points share one error contract, documented here instead of repeating it:
// any invalid/expired capability returns Denied; database failures return Storage.
#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Record the immutable host removal after the event route authorizes the requester.
    #[cfg(feature = "remote")]
    pub(crate) async fn request_managed_host_removal(
        &self,
        identity: String,
        person: String,
        device: String,
        intent: HostRemoveIntent,
        surface: infraternal_plugin_api::authority::Surface,
        address: Option<std::net::IpAddr>,
        now: i64,
    ) -> Result<ApprovalDelivery> {
        self.action_approvals
            .issue_host_remove(
                self,
                identity,
                person,
                device,
                intent,
                people_command::ApprovalSource { address, surface },
                now,
            )
            .await
    }

    /// Let sibling server adapters share the pool used by auth transactions.
    #[must_use]
    pub(crate) fn pool(&self) -> &SqlitePool {
        &self.pool
    }

    /// Return the pinned public origin; HTTP proxy headers cannot override it.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Bind setup instructions to the live server's service scope and socket directory.
    pub(crate) fn with_setup_location(
        mut self,
        system_service: bool,
        data_dir: Option<&str>,
    ) -> Self {
        self.system_service = system_service;
        self.setup_data_dir = data_dir.map(Arc::from);
        self
    }

    /// Show the copyable local command. This page is public, so it names the
    /// data folder only while setup is open and only where the CLI cannot find
    /// the folder by itself: a foreground server, a user service, or macOS
    /// launchd. An installed system service is found from its unit file, so
    /// its command stays `sudo infraternal server setup-token` (sudo because
    /// the service's data belongs to root).
    fn setup_token_command(&self, required: bool) -> String {
        if self.system_service {
            return crate::cli::setup_token_command(true, None);
        }
        let data_dir = if required {
            self.setup_data_dir.as_deref()
        } else {
            None
        };
        if let Some(data_dir) = data_dir {
            // Binding can use a short relative socket path even when its
            // absolute path is too long for connect. Run from the socket directory.
            let directory = infraternal_plugin_api::present::shell_quote(data_dir);
            let command = crate::cli::setup_token_command(false, Some("."));
            return format!("cd {directory} && {command}");
        }
        crate::cli::setup_token_command(false, None)
    }

    /// Subscribe to the successful owner-enrollment event used to retire its CLI socket.
    pub(crate) fn subscribe_setup_consumed(&self) -> watch::Receiver<()> {
        self.setup_consumed.subscribe()
    }

    /// Migrate storage and pin `WebAuthn` to an HTTPS RP origin without wildcard ports/subdomains.
    /// `rp_id` is used as given and never stored; the server itself starts through
    /// [`Auth::for_server`], which settles and pins the RP ID instead.
    pub async fn new(pool: SqlitePool, rp_id: &str, origin: &str) -> Result<Self> {
        Self::build(pool, RpId::Fixed(rp_id), origin).await
    }

    /// The server's constructor: migrate storage, then settle this deployment's passkey domain
    /// (`passkey_domain::settle`: the pinned one once passkeys exist, else `named`, else the
    /// immediate parent of the origin's host with the host as fallback, else the host) and
    /// build the verifiers for it. The first passkey pins the RP ID it was made for.
    ///
    /// # Errors
    /// [`Error::PasskeyDomain`] when `named` or the origin disagrees with the pinned domain.
    pub async fn for_server(pool: SqlitePool, origin: &str, named: Option<&str>) -> Result<Self> {
        Self::build(pool, RpId::Settle(named), origin).await
    }

    /// The verifiers in use now. A cheap snapshot: callers keep it for one ceremony step.
    fn verifiers(&self) -> Arc<passkey_domain::Verifiers> {
        // A panic while holding the lock cannot leave a half-written snapshot behind.
        self.verifiers
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The verifier for sign-ins: the settled RP ID (before the first passkey there is nothing
    /// to sign in with, so the preferred one).
    fn webauthn(&self) -> Arc<Webauthn> {
        self.verifiers().current.clone()
    }

    /// After a registration for `rp_id` committed, drop the RP ID it did not use.
    fn settle_passkey_domain(&self, rp_id: &str) {
        let mut verifiers = self
            .verifiers
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(settled) = verifiers.settle(rp_id) {
            *verifiers = Arc::new(settled);
        }
    }

    /// The RP IDs the next registration offers: the preferred one and the fallback, if any.
    #[cfg(test)]
    pub(crate) fn offered_passkey_domains(&self) -> (String, Option<String>) {
        let verifiers = self.verifiers();
        (
            verifiers.rp_id.to_string(),
            verifiers
                .fallback
                .as_ref()
                .map(|(rp_id, _)| rp_id.to_string()),
        )
    }

    /// Shared body of [`Auth::new`] and [`Auth::for_server`]: check the origin, migrate, then
    /// fix the RP ID and build its verifier.
    async fn build(pool: SqlitePool, rp_id: RpId<'_>, origin: &str) -> Result<Self> {
        let url = url::Url::parse(origin).map_err(|_| Error::Invalid)?;
        if url.scheme() != "https"
            || url.path() != "/"
            || url.query().is_some()
            || url.fragment().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
        {
            return Err(Error::Invalid);
        }
        migration_compat::normalize_production_index(&pool).await?;
        let db = open_session_database(&pool).await?;
        if let Some(db) = &db {
            if let Err(error) = db.migrate(migration_compat::RUNNER_MIGRATIONS).await {
                db.close().await;
                return Err(Error::DatabaseMigration(error));
            }
        } else {
            // SQLx fixtures without an on-disk WAL keep their existing connection and runner.
            migration_compat::MIGRATIONS.run(&pool).await?;
        }
        // The pin lives in a migrated column, so the verifier is built after the migrations.
        let pins = matches!(rp_id, RpId::Settle(_));
        let choice = match rp_id {
            RpId::Fixed(rp_id) => Ok(passkey_domain::Choice {
                rp_id: rp_id.to_owned(),
                fallback: None,
            }),
            RpId::Settle(named) => match url.host_str() {
                Some(host) => passkey_domain::settle(&pool, host, named).await,
                None => Err(Error::Invalid),
            },
        };
        let verifiers = choice.and_then(|choice| {
            let fallback = match choice.fallback {
                Some(host) => Some((Arc::from(host.as_str()), Arc::new(verifier(&host, &url)?))),
                None => None,
            };
            Ok(passkey_domain::Verifiers {
                current: Arc::new(verifier(&choice.rp_id, &url)?),
                rp_id: Arc::from(choice.rp_id),
                fallback,
                pins,
            })
        });
        let verifiers = match verifiers {
            Ok(verifiers) => verifiers,
            Err(error) => {
                if let Some(db) = &db {
                    db.close().await;
                }
                return Err(error);
            }
        };
        let admin_window = security_settings::load_admin_window(&pool).await?;
        let recovery_clock = Arc::new(recovery::Clock::load(&pool).await?);
        recovery_clock.start_checkpointing(pool.clone());
        #[cfg(test)]
        let test_recovery_elapsed = recovery_clock.test_elapsed.clone();
        let (setup_consumed, _) = watch::channel(());
        // Read before this process writes any Activity: the newest stored row anchors the
        // key prune's idea of the time (see `keys::KeyPrune`).
        let key_prune = Arc::new(keys::KeyPrune::at_start(&pool).await?);
        Ok(Self {
            pool,
            db,
            verifiers: Arc::new(std::sync::RwLock::new(Arc::new(verifiers))),
            origin: url.origin().ascii_serialization(),
            sign_out_observer: Arc::default(),
            session_extended_observer: Arc::default(),
            system_service: false,
            setup_data_dir: None,
            admin_window,
            admin_window_update: Arc::default(),
            pending: Arc::default(),
            ingress: Arc::default(),
            device_sources: Arc::default(),
            approval_ceremonies: Arc::default(),
            #[cfg(feature = "remote")]
            action_approvals: people_command::PeopleCommands::default(),
            join_approval_changes: Arc::default(),
            inbox_changes: Arc::default(),
            inbox_role_changes: Arc::default(),
            join_approval_waiters: Arc::new(tokio::sync::Semaphore::new(128)),
            kdf: crypto::KdfBudget::new(),
            #[cfg(feature = "remote")]
            join_key_rate: Arc::default(),
            #[cfg(feature = "remote")]
            join_keeper: None,
            recovery_changes: Arc::default(),
            recovery_clock,
            revocations: Arc::default(),
            extension_profiles: Arc::default(),
            key_reviews: Arc::default(),
            key_audit_pruned_at: Arc::default(),
            session_clock_floor: Arc::default(),
            key_prune,
            key_clock_floor: Arc::default(),
            #[cfg(feature = "remote")]
            ca_administration: Arc::default(),
            setup_consumed: Arc::new(setup_consumed),
            #[cfg(test)]
            recovery_pause: Arc::default(),
            #[cfg(test)]
            authority_reads: Arc::default(),
            #[cfg(test)]
            session_writes: Arc::default(),
            #[cfg(test)]
            test_http_time: Arc::new(AtomicI64::new(i64::MIN)),
            #[cfg(test)]
            test_recovery_elapsed,
        })
    }

    /// Shut the D379 pool down at server exit: finish queued session writes,
    /// then copy the WAL into the main file (`infraternal_db::Database::close`).
    /// Does nothing when there is no pool. Every clone shares the pool, so call
    /// it once, after the listener has stopped.
    pub async fn close_database(&self) {
        if let Some(db) = &self.db {
            db.close().await;
        }
    }

    /// The D379 pool (`infraternal-db`) shared with the session statements, for
    /// other hot writes that move off sqlx (#473, #562). `None` for in-memory
    /// test databases; callers then run the same SQL on sqlx.
    pub(crate) fn database(&self) -> Option<&infraternal_db::Database> {
        self.db.as_ref()
    }

    /// Whether the session statements run on the D379 pool (tests only).
    #[cfg(test)]
    pub(crate) fn sessions_on_pool(&self) -> bool {
        self.db.is_some()
    }

    /// How many socket authority reads ran for `user` so far (tests only).
    #[cfg(test)]
    pub(crate) fn authority_reads(&self, user: &str) -> usize {
        self.authority_reads
            .lock()
            .unwrap()
            .get(user)
            .copied()
            .unwrap_or(0)
    }

    /// How many session reads have taken the writer so far (tests only).
    #[cfg(test)]
    pub(crate) fn session_writes(&self) -> usize {
        self.session_writes
            .load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Count one session read that takes the writer (tests only).
    #[cfg(test)]
    pub(super) fn count_session_write(&self) {
        self.session_writes
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }

    /// Set the HTTP time shared by cloned test routers.
    #[cfg(test)]
    pub(crate) fn set_test_http_time(&self, now: i64) {
        self.test_http_time
            .store(now, std::sync::atomic::Ordering::Relaxed);
    }

    /// Return the opted-in test time, if a test has installed one.
    #[cfg(test)]
    pub(crate) fn test_http_time(&self) -> Option<i64> {
        let now = self
            .test_http_time
            .load(std::sync::atomic::Ordering::Relaxed);
        (now != i64::MIN).then_some(now)
    }
}

/// The file name prefix sqlx gives an in-memory database (`sqlite::memory:`):
/// `file:sqlx-in-memory-N`. See [`open_session_database`].
const SQLX_IN_MEMORY: &str = "file:sqlx-in-memory-";

/// Open the D379 rusqlite pool (`infraternal-db`) on the same file as `pool`,
/// or `None` when `pool` is not a database file on disk (#473, slice 2).
///
/// The port moves call sites one slice at a time, so both drivers share the
/// file for a while. The legacy pool has already opened the file and retagged
/// the historical index if needed. The D379 writer applies pending migrations
/// before the server begins to serve. This function opens the existing file
/// (`create_if_missing: false`). The pool gets two readers, not the default
/// seven, because only the session reads use them so far; the eight sqlx
/// connections still serve everything else, and each reader costs a thread
/// and its page cache.
///
/// Which databases get the pool:
/// - **In-memory** (sqlx names it `file:sqlx-in-memory-N`): no pool, quietly.
///   SQLite would read that name as a relative file and create it in the
///   working directory, and an in-memory database cannot run in WAL mode
///   anyway. These are test databases.
/// - **A relative path: refused** with [`Error::RelativeDatabase`]. The pool reopens
///   the path on each of its threads, so a relative name would follow any
///   later change of directory, and falling back to sqlx would silently bring
///   back the unbounded-WAL slide (J696 P3). The server opens its database by
///   an absolute path (`runtime::open_database`), so only a caller that
///   skips that reaches this.
/// - **An absolute path to a regular file in WAL mode**: the pool.
/// - **Anything else stays on sqlx, with a warning.** The pool switches every
///   file it opens to WAL, and that setting is stored in the file. The
///   server's own database is WAL from `open_database`; a file the caller
///   keeps in another journal mode (some tests use a rollback journal on
///   purpose, to make a read wait on a lock) must stay as it is.
async fn open_session_database(pool: &SqlitePool) -> Result<Option<infraternal_db::Database>> {
    let options = pool.connect_options();
    let path = options.get_filename();
    if path
        .to_str()
        .is_some_and(|name| name.starts_with(SQLX_IN_MEMORY))
    {
        return Ok(None);
    }
    if !path.is_absolute() {
        tracing::error!(
            path = %path.display(),
            "the server database path must be absolute; start the server with an absolute --data folder"
        );
        return Err(Error::RelativeDatabase);
    }
    if !std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_file()) {
        tracing::warn!(
            path = %path.display(),
            "the database is not a regular file; session statements stay on sqlx"
        );
        return Ok(None);
    }
    let mode: String = sqlx::query_scalar("PRAGMA journal_mode")
        .fetch_one(pool)
        .await?;
    if !mode.eq_ignore_ascii_case("wal") {
        tracing::warn!(
            path = %path.display(),
            journal_mode = %mode,
            "the database is not in WAL mode; session statements stay on sqlx"
        );
        return Ok(None);
    }
    let db = infraternal_db::Database::open(
        path,
        infraternal_db::Options {
            readers: 2,
            create_if_missing: false,
            ..infraternal_db::Options::default()
        },
    )
    .await?;
    Ok(Some(db))
}

// Tests pause at the actual verification/write boundary without timing assumptions.
#[cfg(test)]
#[derive(Default)]
struct RecoveryPause {
    verified: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}
