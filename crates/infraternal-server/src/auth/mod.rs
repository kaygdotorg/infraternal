//! Passkey identity and single-use capabilities [23–29,53]. PRF/DEK plaintext stays in the browser.
//!
//! `WebAuthn` state is process-local, expires after five minutes, and is consumed before validation.
//! Restarting invalidates pending ceremonies, never credentials. SQLite transactions serialize
//! owner creation, recovery replacement, passkey limits and capability redemption.

/// Coalescing notifications scoped to an authenticated account.
pub(crate) mod account_events;
pub(crate) use account_events::AccountSubscription;
mod action_tap;
/// The server's public addresses and passkey verifiers, swapped by a move (D478).
pub(crate) mod addresses;
/// The first-anchor relay: a tab's request, an approver's answer, and the wait between (#897 FA3).
#[cfg(feature = "remote")]
mod anchor_request;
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
#[cfg(feature = "remote")]
pub(crate) use join_keys::RosterFeed;
#[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
pub(crate) use join_keys::Standing;
#[cfg(feature = "remote")]
pub(crate) use roster_genesis::{CollectFuture, Collected, GenesisInventory};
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
/// The server's part of the join link: store, relay and order, vouching for nothing (D498).
#[cfg(feature = "remote")]
mod join_link;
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
#[cfg(all(test, feature = "mesh"))]
pub(crate) use extension_profiles::test_extension_proof;
pub(crate) use extension_profiles::{ExtensionProfileRoute, extension_profile_route};
#[cfg(all(feature = "mesh", any(test, feature = "remote")))]
pub(crate) use extension_profiles::{
    ExtensionRelay, TerminalUse, extension_profile_scope, extension_proof_headers_well_formed,
};
#[cfg(all(feature = "mesh", any(test, feature = "remote")))]
pub(crate) use http::no_store;
pub(crate) use http::{AdmittedBrowserSession, refresh_api_cookie};
pub use passkey_domain::PasskeyDomainRefusal;
/// The signed-in browser's push notification routes (#770).
mod push_settings;
mod recovery;
mod recovery_rotation;
/// Short-lived confirmation receipts for destructive actions.
pub(crate) mod reviews;
/// The signed roster and the sealed roster anchor a browser reads (#580, D449).
mod roster;
/// The production genesis ceremony and the roster signer seed wraps (#801 U5).
#[cfg(feature = "remote")]
mod roster_genesis;
/// "<host> joined" Inbox notes for every admin (#801 U5).
#[cfg(feature = "remote")]
mod roster_joined;
/// QR unlock of a signed-in device (#609, D419).
#[cfg(feature = "secrets")]
mod secrets_unlock;
mod security_settings;
/// "Move to a new address": the move record, handoff, roster and end (D478, #784).
pub(crate) mod server_move;
/// Commit a transaction that ended sessions, then wake their live sockets (#1042).
mod session_ends;
mod sessions;
mod setup;
mod webauthn;
mod wraps;

pub(crate) use action_tap::{TapAction, require_tap_tx};
/// 32 random bytes, base64url: an unguessable single-use capability id.
#[cfg(feature = "remote")]
pub(crate) use crypto::random as random_capability;
use crypto::{constant_prf_input, prf_salt, random};
pub(crate) use crypto::{hash, session_incarnation};
#[cfg(feature = "remote")]
pub(crate) use http::cookie as session_cookie_from_headers;
use session_ends::SessionEnds;
pub use sessions::Session;
pub(crate) use sessions::primary_address;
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
/// Hosts are offered every keeper commit, not only their head at link time
/// (#801 L1 slice d).
#[cfg(all(test, feature = "remote", target_os = "linux"))]
pub(crate) mod roster_follow_tests;
/// The guard that keeps old-address sessions out of every query on `sessions` (D478, #784).
#[cfg(test)]
mod session_query_guard_tests;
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

    /// A test approval for `attempt` by `user`, for tests of what holds and spends one.
    #[cfg(test)]
    pub(crate) fn fixture(attempt: Uuid, user: &str) -> Self {
        Self {
            attempt,
            passkey: VerifiedPasskey {
                user: user.to_owned(),
                credential: "fixture".to_owned(),
                verified_at: 0,
                expires: i64::MAX,
            },
        }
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
    /// The host is recorded as the agent running on the server itself and may not be removed or
    /// forgotten (#901, Q10). The plain reason lets HTTP, API and CLI adapters answer 409 with
    /// the same sentence instead of a bare authorization failure.
    #[error("This is the infraternal agent on your server, so it can't be removed.")]
    ServerAgentProtected,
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
    /// The account was made by a setup that never finished (D26 as amended by kayg on
    /// 2026-12-12): it cannot sign in or prove anything until the setup command is run again and
    /// the setup finishes. Also the answer when its setup token went away before the finish.
    #[error("setup didn't finish")]
    SetupUnfinished,
    /// A roster signer wrap for another seed than the one the account already holds (JSIGNER
    /// r6 review P3-E): every signer wrap of one account carries the same public key.
    #[error("this account already has another roster signer")]
    SignerMismatch,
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
    /// The roster genesis start found no record from the server's own infraternal agent (the
    /// K1 gate, #801): its default Secrets host isn't answering yet. Still a 503, so the
    /// owner page keeps retrying, but with its own code so the page can say why it waits.
    #[error("the server's own device isn't answering")]
    ServerHostSilent,
    /// A machine join cannot be approved while host connections (the CA) are
    /// locked: nothing could sign its certificate (#799). The request stays
    /// open, so the same link works after an unlock.
    #[error("host connections are locked")]
    JoinCaLocked,
    /// A host join request without the join link's offer and `tag_machine` can't be
    /// approved: the person must scan the code on the host's screen (D498 §7).
    #[error("scan the code on the host's screen to approve")]
    LinkRequired,
    /// A joining host asked for the checkpoint at its answer's pin after the server let it go:
    /// the roster moved on past it, so that answer can't be ordered any more. The request goes
    /// on; the host keeps waiting for a newer answer (contracts/join-link.md §7 step 5.3).
    #[error("the roster moved on; wait for a newer answer")]
    LinkStale,
    /// The first-anchor relay refused the call (#897 FA3). The HTTP adapter answers with the
    /// refusal's own status and `code`. It exists in every build: without host connections the
    /// routes answer `503 anchor_unavailable`.
    #[error("first-anchor request refused")]
    Anchor(infraternal_sign_in::anchor_request::AnchorRefusal),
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

/// One passkey registration ceremony between its start and finish: who it is for, under which
/// authority, and the verifier it must finish with.
struct Registration {
    state: PasskeyRegistration,
    /// The verifier this ceremony started with; a move mid-ceremony cannot change it (D478).
    verifier: Arc<Webauthn>,
    /// The RP ID of `verifier`, from the same address snapshot. The finish stores the passkey
    /// as one of the current address (`rp_id IS NULL`) only while this is still the current RP
    /// ID; a move that started or ended in between refuses it (D478, #784).
    rp_id: Arc<str>,
    /// Whether finishing pins `rp_id` as the deployment's passkey domain
    /// (`passkey_domain::pin_first`; see `Auth::pins_passkey_domain`).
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
/// One passkey sign-in ceremony between its start and finish, bound to its browser and, for a
/// per-action tap, to that one action.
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
    /// The verifier this ceremony started with (D478). The finish uses it, never a newer one.
    verifier: Arc<Webauthn>,
    /// `None`: a passkey of the current address. `Some(rp_id)`: an old passkey of an open move,
    /// used through Related Origin Requests. The finish accepts only a credential stored for it.
    rp: Option<Arc<str>>,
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
    /// The primary origin and, during a move, the previous one, with their passkey verifiers.
    /// Read a snapshot with [`Auth::addresses`]; a move swaps it after its commit (D478).
    addresses: addresses::SharedAddresses,
    /// Held for writing by every change of the addresses (a move's start, end or startup
    /// cancel) from before its transaction until after `set_addresses`, and for reading by
    /// whoever needs the database and `addresses` to agree: a registration's finish and the
    /// push to machines. Always taken before any database transaction, never inside one.
    address_change: Arc<tokio::sync::RwLock<()>>,
    /// One-use browser handoff codes of the open move (in memory, like ceremonies).
    move_handoffs: Arc<Mutex<server_move::Handoffs>>,
    /// Whether a registration pins the RP ID it used (`passkey_domain::pin_first`): true for
    /// the server ([`Auth::for_server`]), false for the fixed-RP-ID constructor ([`Auth::new`]).
    pins_passkey_domain: bool,
    /// Told when sign-ins ended, so direct node connections under them can be cut (#580).
    sign_out_observer: Arc<std::sync::OnceLock<SessionObserver>>,
    /// Told when activity moves a sign-in's deadline, so a direct connection
    /// waiting on that deadline can renew without an idle timer.
    session_extended_observer: Arc<std::sync::OnceLock<SessionObserver>>,
    /// Told after a move starts or ends, so the runtime can push the address to machines (D478).
    move_observer: Arc<std::sync::OnceLock<SessionObserver>>,
    /// Told after an approval moved the server agent mark, so the mesh rereads its server node
    /// at once (#1116).
    #[cfg(feature = "remote")]
    server_agent_observer: Arc<std::sync::OnceLock<SessionObserver>>,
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
    /// Join-link requests a person has tapped to approve, in memory only (D498).
    #[cfg(feature = "remote")]
    link_relays: Arc<Mutex<join_link::LinkRelays>>,
    /// First-anchor requests from tabs, in memory only; a restart forgets them (#897 FA3).
    #[cfg(feature = "remote")]
    anchor_relays: Arc<anchor_request::AnchorRelays>,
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
    #[cfg(feature = "remote")]
    join_approval_waiters: Arc<tokio::sync::Semaphore>,
    /// How many Argon2 recovery hashes and checks may run at once; every clone shares it.
    kdf: crypto::KdfBudget,
    /// Push notifications to signed-in browsers for approvals and finished commands (#770).
    pub(crate) push: crate::push::Push,
    /// Budget for unattended joins, independent of sign-in and approvals.
    #[cfg(feature = "remote")]
    join_key_rate: Arc<Mutex<join_key_rate::JoinKeyRate>>,
    /// The roster keeper, once this deployment has one. It is filled at start from the keeper
    /// folder, or later by the genesis ceremony (#801 U5); every clone of `Auth` shares it.
    #[cfg(feature = "remote")]
    join_keeper: Arc<join_keys::KeeperSlot>,
    /// The genesis ceremony's pending offer and inventory source (#801 U5).
    #[cfg(feature = "remote")]
    genesis: Arc<roster_genesis::GenesisCeremony>,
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
    /// Where a join-link tap stops once it read its request row and before it takes the relay
    /// lock, so a test can land an anchor refusal in between (#801).
    #[cfg(all(test, feature = "remote"))]
    link_bind_pause: Arc<Mutex<Option<Arc<RecoveryPause>>>>,
    /// Where an anchor refusal stops once its relay lock is free, so a test can tap the
    /// request at the first moment a full table could evict its relay (#801).
    #[cfg(all(test, feature = "remote"))]
    link_refuse_pause: Arc<Mutex<Option<Arc<RecoveryPause>>>>,
    /// Where a join link stops once the keeper answered and before its approval write, so a
    /// test can read the approver's status while the server agent mark is not yet written, or
    /// change what the write will find (#901, #1106).
    #[cfg(all(test, feature = "remote"))]
    link_approve_pause: Arc<Mutex<Option<Arc<RecoveryPause>>>>,
    /// Where a join link stops once its approval (and any server agent mark) is written and
    /// before its relay records the commit, so a test can land the host's redeem in that
    /// moment (#1106).
    #[cfg(all(test, feature = "remote"))]
    link_record_pause: Arc<Mutex<Option<Arc<RecoveryPause>>>>,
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

    /// Return the primary public origin; HTTP proxy headers cannot override it. During a move
    /// this is the new address (D478); see [`Auth::addresses`] for the previous one.
    #[must_use]
    pub fn origin(&self) -> Arc<str> {
        self.addresses().primary.clone()
    }

    /// True when an `Origin` header value is exactly the primary origin. Every browser route
    /// uses this; only the move routes also look at the previous origin.
    #[must_use]
    pub fn is_origin(&self, origin: Option<&str>) -> bool {
        self.addresses().is_primary(origin)
    }

    /// A consistent snapshot of the server's addresses and verifiers.
    pub(crate) fn addresses(&self) -> Arc<addresses::Addresses> {
        self.addresses
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Publish new addresses after the commit that decided them.
    pub(crate) fn set_addresses(&self, next: addresses::Addresses) {
        *self
            .addresses
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(next);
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
    ///
    /// `origin` is the configured address. When the database records a move that involves this
    /// address, the move decides the addresses instead (see `server_move::startup_addresses`).
    pub async fn new(pool: SqlitePool, rp_id: &str, origin: &str) -> Result<Self> {
        Self::build(pool, RpId::Fixed(rp_id), origin).await
    }

    /// The server's constructor: migrate storage, then settle this deployment's passkey domain
    /// (`passkey_domain::settle`: the origin's own host, or the pin once passkeys exist) and
    /// build the verifier for it. The first passkey pins the RP ID it was made for. `named` is
    /// `--passkey-domain`, which may only restate the host.
    ///
    /// # Errors
    /// [`Error::PasskeyDomain`] when `named` is not the host, or the origin is not at or under
    /// the pinned domain.
    pub async fn for_server(pool: SqlitePool, origin: &str, named: Option<&str>) -> Result<Self> {
        Self::build(pool, RpId::Settle(named), origin).await
    }

    /// The RP ID the next registration uses.
    #[cfg(test)]
    pub(crate) fn passkey_domain(&self) -> String {
        self.addresses().rp_id.to_string()
    }

    /// The addresses this start answers on. The newest move decides the address first
    /// (`server_move::startup_plan`), so the passkey domain is settled for the address the
    /// server really answers on: after a move kept the new address, a configuration that
    /// still names the old origin must not be checked against the new pin. `--passkey-domain`
    /// applies to the configured origin only. During an open move nothing is settled: the move
    /// start already pinned the new host, and the record names the old RP ID.
    async fn startup_addresses(
        pool: &SqlitePool,
        rp_id: RpId<'_>,
        origin: &str,
    ) -> Result<addresses::Addresses> {
        let named = match rp_id {
            RpId::Fixed(rp_id) => {
                return server_move::startup_addresses(pool, rp_id, origin).await;
            }
            RpId::Settle(named) => named,
        };
        match server_move::startup_plan(pool, origin).await? {
            server_move::StartupPlan::Moving {
                previous_origin,
                previous_rp_id,
                new_origin,
            } => addresses::Addresses::moving(&previous_origin, &previous_rp_id, &new_origin),
            server_move::StartupPlan::Single {
                origin,
                configured,
                former,
            } => {
                let (_, _, host) = addresses::parse_origin(&origin)?;
                let named = if configured { named } else { None };
                let rp_id = passkey_domain::settle(pool, &host, named).await?;
                let addresses = addresses::Addresses::single(&rp_id, &origin)?;
                Ok(match former {
                    Some(former) => addresses.after_move_from(&former),
                    None => addresses,
                })
            }
        }
    }

    /// Shared body of [`Auth::new`] and [`Auth::for_server`]: check the origin, migrate, then
    /// fix the RP ID and build the addresses with their verifiers.
    async fn build(pool: SqlitePool, rp_id: RpId<'_>, origin: &str) -> Result<Self> {
        addresses::parse_origin(origin)?;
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
        // The pin and the moves live in migrated tables, so the addresses come after migrating.
        let pins_passkey_domain = matches!(rp_id, RpId::Settle(_));
        let addresses = match Self::startup_addresses(&pool, rp_id, origin).await {
            Ok(addresses) => addresses,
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
        let addresses: addresses::SharedAddresses =
            Arc::new(std::sync::RwLock::new(Arc::new(addresses)));
        // The push contact (the VAPID subject) follows the address this process answers on, which
        // a move changes while the server runs (D478).
        let push = crate::push::Push::new(
            pool.clone(),
            crate::push::Subject::Current(addresses.clone()),
        );
        Ok(Self {
            pool,
            db,
            addresses,
            address_change: Arc::default(),
            move_handoffs: Arc::default(),
            pins_passkey_domain,
            sign_out_observer: Arc::default(),
            session_extended_observer: Arc::default(),
            move_observer: Arc::default(),
            #[cfg(feature = "remote")]
            server_agent_observer: Arc::default(),
            system_service: false,
            setup_data_dir: None,
            admin_window,
            admin_window_update: Arc::default(),
            pending: Arc::default(),
            ingress: Arc::default(),
            device_sources: Arc::default(),
            approval_ceremonies: Arc::default(),
            #[cfg(feature = "remote")]
            link_relays: Arc::default(),
            #[cfg(feature = "remote")]
            anchor_relays: Arc::default(),
            #[cfg(feature = "remote")]
            action_approvals: people_command::PeopleCommands::default(),
            join_approval_changes: Arc::default(),
            inbox_changes: Arc::default(),
            inbox_role_changes: Arc::default(),
            #[cfg(feature = "remote")]
            join_approval_waiters: Arc::new(tokio::sync::Semaphore::new(128)),
            kdf: crypto::KdfBudget::new(),
            push,
            #[cfg(feature = "remote")]
            join_key_rate: Arc::default(),
            #[cfg(feature = "remote")]
            join_keeper: Arc::default(),
            #[cfg(feature = "remote")]
            genesis: Arc::default(),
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
            #[cfg(all(test, feature = "remote"))]
            link_bind_pause: Arc::default(),
            #[cfg(all(test, feature = "remote"))]
            link_refuse_pause: Arc::default(),
            #[cfg(all(test, feature = "remote"))]
            link_approve_pause: Arc::default(),
            #[cfg(all(test, feature = "remote"))]
            link_record_pause: Arc::default(),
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

// Tests pause at the actual verification/write boundary without timing assumptions. A
// join-link tap pauses with the same pair once it read its request row.
#[cfg(test)]
#[derive(Default)]
struct RecoveryPause {
    verified: tokio::sync::Notify,
    resume: tokio::sync::Notify,
}
