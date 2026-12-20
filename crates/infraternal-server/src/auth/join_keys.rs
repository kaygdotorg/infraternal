//! Browser approval and machine admission for the hosts:join API scope (D336, D370, D449).

use std::{
    collections::HashMap,
    net::IpAddr,
    path::PathBuf,
    sync::{Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};

use axum::{
    Json,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use infraternal_plugin_api::{is_join_key_id, storage::begin_immediate};
use infraternal_roster::{
    AccountId, AdminId, Approver, Delta, InstallMode, InstallationId, MachineKind, MachineRecord,
    Operation, PolicyId, RequestId, RosterError, SetupPolicy, TagId,
    codec::Reader,
    join_link::HostOffer,
    keeper::{Keeper, KeeperError, Receipt, SetupClaim, SetupProjectionReceipt, TrustedClock},
    object::RawSignature,
    setup::SetupSecret,
};
use infraternal_sign_in::setup_key::{ClaimReceipt, ClaimRequest, SetupKey};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::{Sqlite, Transaction};
use tokio::{runtime::Handle, sync::Semaphore};
use uuid::Uuid;

use super::{
    Auth, B64, Engine as _, Error, Result, TapAction, hash, join_key_inbox,
    join_key_settings::{self, JOIN_SCOPE, JoinKeySettings},
    require_live_session_tx, require_tap_tx,
};

/// Offline removal driven by the trusted roster link lifecycle.
#[path = "join_key_removals.rs"]
mod removals;

/// One checkpoint kept for joining hosts: the pin it was encoded at, and its bytes, shared
/// with every host that fetches it.
type CachedCheckpoint = (infraternal_roster::Pin, Arc<Vec<u8>>);

/// The keeper behind its one lock, announcing every commit that moves its head (#801 L1 d).
///
/// Every Linux host keeps a roster it verified itself (a macOS host has no host roster yet,
/// see the agent's `host_roster` module), and only the server can tell it the chain
/// moved: hosts never ask. So each change the keeper commits (a join-link approval, a
/// removal, a rotation, a setup claim) must wake the followers that offer `roster.sync`
/// to the hosts, or a host would keep refusing a peer the roster already lists until it
/// linked again. Waking from the lock itself, instead of from each place that orders a
/// change, means a new kind of change cannot forget to.
pub(super) struct HeldKeeper {
    /// The keeper itself. Rusqlite and its durable writes run off the async executor.
    keeper: Mutex<Keeper>,
    /// Woken when a guard is dropped on a head other than the one it was taken on. Set once,
    /// when the keeper enters its [`KeeperSlot`]; before that there is no one to wake.
    moved: OnceLock<Arc<tokio::sync::watch::Sender<()>>>,
}

impl HeldKeeper {
    /// Take the keeper's lock. The `Err` carries nothing: every caller treats a poisoned
    /// keeper as unavailable.
    pub(super) fn lock(&self) -> std::result::Result<KeeperGuard<'_>, ()> {
        let keeper = self.keeper.lock().map_err(|_| ())?;
        let before = keeper.head();
        Ok(KeeperGuard {
            keeper,
            before,
            moved: self.moved.get(),
        })
    }
}

/// The keeper while its lock is held. Dropping it wakes the slot's followers when the head
/// moved meanwhile. Comparing heads costs one copy of a 72-byte tuple; a read never wakes
/// anyone.
pub(super) struct KeeperGuard<'a> {
    /// The lock itself.
    keeper: std::sync::MutexGuard<'a, Keeper>,
    /// The head when the lock was taken.
    before: infraternal_roster::HeadTuple,
    /// Whom to wake, once the keeper is in its slot.
    moved: Option<&'a Arc<tokio::sync::watch::Sender<()>>>,
}

impl std::ops::Deref for KeeperGuard<'_> {
    type Target = Keeper;
    fn deref(&self) -> &Keeper {
        &self.keeper
    }
}

impl std::ops::DerefMut for KeeperGuard<'_> {
    fn deref_mut(&mut self) -> &mut Keeper {
        &mut self.keeper
    }
}

impl Drop for KeeperGuard<'_> {
    fn drop(&mut self) {
        // Woken while the lock is still held, so a follower that wakes reads this head or a
        // later one, never the one before.
        if let Some(moved) = self.moved
            && self.keeper.head() != self.before
        {
            moved.send_replace(());
        }
    }
}

/// A single writer, opened only when this deployment has a provisioned roster keeper.
#[derive(Clone)]
pub(super) struct JoinKeys {
    /// The keeper and its commit announcement.
    keeper: Arc<HeldKeeper>,
    /// Never start unbounded blocking work or queue it behind the API database writer.
    work: Arc<Semaphore>,
    /// The roster runtime must attach presence before ephemeral keys are enabled.
    presence: Arc<removals::Presence>,
    /// Checkpoints served to joining hosts, newest last, keyed by pin (D498 §7 step 4.2).
    /// At most [`super::join_link::CHECKPOINT_CACHE`] entries; see [`JoinKeys::checkpoint_at`].
    checkpoints: Arc<Mutex<Vec<CachedCheckpoint>>>,
}

/// An explicit upper bound on the incoming canonical machine record including all tags.
const MAX_RECORD_BYTES: usize = infraternal_roster::limits::MACHINE_RECORD_MIN_BYTES
    + 32
    + 4
    + 4
    + 16
    + 16 * infraternal_roster::limits::MAX_TAGS;

/// Allow several authenticated bursts to wait for the single writer. Unrecognized keys never
/// reserve a slot. Only a caller that holds the app database writer starts blocking keeper I/O.
const PENDING_KEEPER_REQUESTS: usize = 32;

/// Typed creation input from the trusted admin device after its settings-specific passkey tap.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CreateJoinKey {
    /// Hash of the exact encoded API key. The creating client retains its plaintext.
    pub(super) key_id: String,
    /// Settings the administrator approved.
    pub(super) settings: JoinKeySettings,
    /// The already admin-signed `IssueSetupPolicy` proposal, in canonical base64url.
    pub(super) proposal: String,
}

/// The owner-signed revoke for the join key named in the passkey tap.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevokeJoinKey {
    /// Public ID of the API key to revoke.
    key_id: String,
    /// Canonical base64url encoding of the admin-signed roster proposal.
    proposal: String,
}

/// Browser draft input used to derive a stable binding before passkey approval.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReviewJoinKey {
    /// Identifier already generated by the creating client.
    pub(super) policy_id: Uuid,
    /// Hash of the encoded API key.
    pub(super) key_id: String,
    /// Settings the administrator will approve.
    pub(super) settings: JoinKeySettings,
}

/// Stable public HTTP refusals. Never include a bearer or driver diagnostics.
pub(super) enum ClaimRefusal {
    /// Key, machine proof or current permissions refused the request.
    Denied,
    /// The roster keeper has admitted all machines that this key allows.
    Exhausted,
    /// The administrator deleted a tag approved for the key.
    MissingTag(String),
    /// Wait before attempting another claim.
    Throttled(Duration),
    /// A clock, database or keeper failure prevents a safe admission.
    Unavailable,
}

impl IntoResponse for ClaimRefusal {
    fn into_response(self) -> Response {
        let (status, code) = match self {
            Self::Denied => (StatusCode::UNAUTHORIZED, "join_refused"),
            Self::Exhausted => (StatusCode::CONFLICT, "join_key_exhausted"),
            Self::Unavailable => (StatusCode::SERVICE_UNAVAILABLE, "join_unavailable"),
            Self::MissingTag(name) => {
                return (
                    StatusCode::CONFLICT,
                    Json(json!({"code": "join_key_tag_missing", "tag": name})),
                )
                    .into_response();
            }
            Self::Throttled(delay) => {
                let retry = delay.as_secs() + u64::from(delay.subsec_nanos() != 0);
                return (
                    StatusCode::TOO_MANY_REQUESTS,
                    [(header::RETRY_AFTER, retry.to_string())],
                    Json(json!({"code": "join_throttled"})),
                )
                    .into_response();
            }
        };
        (status, Json(json!({"code": code}))).into_response()
    }
}

impl From<KeeperError> for ClaimRefusal {
    fn from(error: KeeperError) -> Self {
        match error {
            KeeperError::Refused(RosterError::SetupUsesExhausted) => Self::Exhausted,
            KeeperError::UnknownPolicy
            | KeeperError::WrongSecret
            | KeeperError::BadProof
            | KeeperError::RequestReused
            | KeeperError::Refused(_) => Self::Denied,
            _ => Self::Unavailable,
        }
    }
}

impl From<sqlx::Error> for ClaimRefusal {
    fn from(_: sqlx::Error) -> Self {
        Self::Unavailable
    }
}

/// An observed wall-clock sample, taken only after obtaining the app and keeper writers.
struct Clock(Option<u64>);

impl Clock {
    /// Read wall time only when the platform can prove it synchronized.
    fn sample(auth: &Auth) -> Self {
        #[cfg(test)]
        if let Some(wall) = auth.test_http_time() {
            return Self(u64::try_from(wall).ok());
        }
        let _ = auth;
        Self::system()
    }

    /// Sample the clock for control calls that carry no HTTP authentication state.
    fn system() -> Self {
        #[cfg(target_os = "linux")]
        let wall = infraternal_shim::clock_sync::synchronized_unix_seconds();
        #[cfg(not(target_os = "linux"))]
        let wall = None;
        Self(wall)
    }
}

impl TrustedClock for Clock {
    fn now(&self) -> Option<u64> {
        self.0
    }
}

impl JoinKeys {
    /// Open the provisioned keeper without creating new authority on a server restart.
    pub(super) async fn open(directory: PathBuf) -> Option<Self> {
        let opening = tokio::task::spawn_blocking(move || {
            if directory.try_exists()? {
                Keeper::open(directory).map(Some)
            } else {
                Ok(None)
            }
        })
        .await;
        match opening {
            Ok(Ok(keeper)) => keeper.map(Self::new),
            Ok(Err(KeeperError::UnsupportedSchema(version))) => {
                tracing::warn!(version, "Roster keeper has an unsupported schema");
                None
            }
            Ok(Err(_)) | Err(_) => {
                tracing::warn!("Could not open the roster keeper");
                None
            }
        }
    }

    /// Own the single keeper connection and bound the number of in-flight writer jobs.
    pub(super) fn new(keeper: Keeper) -> Self {
        Self {
            keeper: Arc::new(HeldKeeper {
                keeper: Mutex::new(keeper),
                moved: OnceLock::new(),
            }),
            work: Arc::new(Semaphore::new(PENDING_KEEPER_REQUESTS)),
            presence: Arc::default(),
            checkpoints: Arc::default(),
        }
    }

    /// Poison the keeper's lock, as a panic while holding it would (tests: a keeper that can
    /// no longer be read). Only the mesh catch-up tests use it, so it builds with `mesh`.
    #[cfg(all(test, feature = "mesh"))]
    pub(super) fn poison(&self) {
        let held = Arc::clone(&self.keeper);
        let _ = std::thread::spawn(move || {
            let _keeper = held.keeper.lock();
            panic!("the keeper lock is poisoned on purpose");
        })
        .join();
    }

    /// One page of the signed chain for a browser catching up (#580): genesis when `after` is
    /// `None`, then up to [`super::roster::ROSTER_PAGE`] changes after the generation. The
    /// browser verifies every byte, so this only reads.
    pub(super) async fn roster_page(
        &self,
        after: Option<u64>,
    ) -> Result<(Option<Vec<u8>>, Vec<Vec<u8>>)> {
        let keeper = self.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let keeper = keeper.lock().map_err(|()| Error::RemoteUnavailable)?;
            let genesis = match after {
                None => Some(keeper.genesis().map_err(|_| Error::RemoteUnavailable)?),
                Some(_) => None,
            };
            let changes = keeper
                .changes_page(after.unwrap_or(0), super::roster::ROSTER_PAGE)
                .map_err(|_| Error::RemoteUnavailable)?;
            Ok((genesis, changes))
        })
        .await
        .map_err(|_| Error::RemoteUnavailable)?
    }

    /// Order a setup policy change from an admin device belonging to the tapped account.
    async fn order_admin_policy_change(
        &self,
        account: Uuid,
        admin: AdminId,
        proposal: Vec<u8>,
    ) -> Result<Receipt> {
        let keeper = self.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let mut keeper = keeper.lock().map_err(|()| Error::RemoteUnavailable)?;
            if keeper
                .view()
                .admin(&admin)
                .is_none_or(|signer| signer.account_id != AccountId(*account.as_bytes()))
            {
                return Err(Error::Denied);
            }
            // Ordering reads only monotonic time (the restart settle
            // window), so no wall sample is taken here.
            keeper
                .order(&proposal, &Clock(None))
                .map_err(|error| match error {
                    KeeperError::Refused(_) | KeeperError::Conflict { .. } => Error::Denied,
                    _ => Error::RemoteUnavailable,
                })
        })
        .await
        .map_err(|_| Error::RemoteUnavailable)?
    }
}

/// What the keeper's head says about the pin of an approver's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PinCheck {
    /// The pin is the head, and an anchored host's record is live and equal to its offer.
    Head,
    /// The head has moved on: the answer is stale (§7 step 5).
    Moved,
    /// The pin is the head, but the anchored host has no live record equal to its offer
    /// there, so an anchor alone approves nothing (§7, recovery step 2).
    NotLive,
}

/// What the keeper did with a join-link change (D498 §7 step 5).
pub(super) enum LinkOrder {
    /// Committed: the exact change bytes, keeper countersignature included.
    Committed(Vec<u8>),
    /// The head moved off the proposal's parent.
    Stale,
    /// A rule refused the change, or the keeper cannot write now.
    Refused,
}

impl JoinKeys {
    /// Order one join-link change (D498 §7 step 5.2): `proposal`, the approver's signed
    /// proposal for the request whose host offered `offer`, with the host's possession proof
    /// `subject_sig` attached here.
    ///
    /// The server relays a proposal the approver chose, so before ordering it checks, under the
    /// keeper's lock and at the head the change would build on, that the proposal carries
    /// exactly this request's offer ([`join_link::check_proposal_for_offer`], the host's own
    /// step 4.4 check). Without it an approver who also holds a poll token could commit another
    /// host's change on this request, and this request's row would be approved for it
    /// (#801). A proposal for any other host is [`LinkOrder::Refused`]. The keeper then
    /// checks the approver and the possession proof by its usual rules; a moved head is
    /// [`LinkOrder::Stale`].
    ///
    /// [`join_link::check_proposal_for_offer`]: infraternal_roster::join_link::check_proposal_for_offer
    pub(super) async fn order_link_change(
        &self,
        proposal: infraternal_roster::join_link::Proposal,
        subject_sig: RawSignature,
        offer: Arc<HostOffer>,
    ) -> LinkOrder {
        self.order_with(move |keeper| {
            let view = keeper.view();
            // A moved head is stale before it is anything else: the proposal's rules are only
            // checked on the state it builds on.
            if proposal.delta().header.parent != view.head() {
                return Err(LinkOrder::Stale);
            }
            infraternal_roster::join_link::check_proposal_for_offer(&view, &proposal, &offer)
                .map_err(|_| LinkOrder::Refused)?;
            Ok(proposal.attach_possession(subject_sig))
        })
        .await
    }

    /// Order a whole change with no offer to check, for test fixtures that set up the roster
    /// (a host to anchor, a removal, new keys) through the same keeper.
    #[cfg(test)]
    pub(super) async fn order_fixture_change(&self, change: Delta) -> LinkOrder {
        self.order_with(move |_| Ok(change)).await
    }

    /// Take the work permit and the keeper's lock, let `prepare` check what it must and build
    /// the change (or answer at once), and order it if its parent is still the head.
    async fn order_with(
        &self,
        prepare: impl FnOnce(&Keeper) -> std::result::Result<Delta, LinkOrder> + Send + 'static,
    ) -> LinkOrder {
        let keeper = self.keeper.clone();
        let Ok(_work) = self.work.clone().try_acquire_owned() else {
            return LinkOrder::Refused;
        };
        tokio::task::spawn_blocking(move || {
            let Ok(mut keeper) = keeper.lock() else {
                return LinkOrder::Refused;
            };
            let change = match prepare(&keeper) {
                Ok(change) => change,
                Err(answer) => return answer,
            };
            if change.header.parent != keeper.view().head() {
                return LinkOrder::Stale;
            }
            // Ordering reads only monotonic time (the restart settle window), so no wall
            // sample is taken here.
            match keeper.order(&change.to_bytes(), &Clock(None)) {
                Ok(receipt) => LinkOrder::Committed(receipt.change),
                Err(KeeperError::Conflict { .. }) => LinkOrder::Stale,
                Err(_) => LinkOrder::Refused,
            }
        })
        .await
        .unwrap_or(LinkOrder::Refused)
    }

    /// Whether `pin` names the keeper's head exactly. When it does, the checkpoint at it is
    /// cached for the joining host, which may fetch it after the head has moved on. A pin that
    /// names the head with another state digest is refused: no honest approver holds one.
    ///
    /// `anchored` is the host's offer when the answer is an anchor alone. The anchor stands
    /// for "a live record equal to the offer on every offer field already exists" (§7,
    /// recovery step 2), and the server approves the request on it with no change ordered, so
    /// that must hold at this same head: otherwise the answer is [`PinCheck::NotLive`].
    ///
    /// The head is read under the keeper's lock on every call, even when the checkpoint is
    /// already cached: a cached pin only says the head *was* there, and an answer on an old head
    /// must come back stale, never reach the host. The encoding is one pass over the state, done
    /// once per head however many hosts join; the live check is one map lookup in the state
    /// already in memory, with no database read.
    pub(super) async fn checkpoint_at(
        &self,
        pin: &infraternal_roster::Pin,
        anchored: Option<Arc<HostOffer>>,
    ) -> Result<PinCheck> {
        let keeper = self.keeper.clone();
        let checkpoints = Arc::clone(&self.checkpoints);
        let wanted = *pin;
        tokio::task::spawn_blocking(move || {
            let keeper = keeper.lock().map_err(|()| Error::RemoteUnavailable)?;
            let head = keeper.head();
            if head.deployment != wanted.deployment
                || head.generation != wanted.generation
                || head.digest != wanted.head
            {
                return Ok(PinCheck::Moved);
            }
            let view = keeper.view();
            if anchored.is_some_and(|offer| !offer.is_live_in(&view)) {
                return Ok(PinCheck::NotLive);
            }
            // The cache is read and written only while the keeper's lock is held, so no other
            // call can evict the entry between this look and the answer. A hit moves to the
            // newest place: the pin an answer was just given for is the last to be evicted.
            {
                let mut cache = checkpoints
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let Some(at) = cache.iter().position(|(cached, _)| *cached == wanted) {
                    let hit = cache.remove(at);
                    cache.push(hit);
                    return Ok(PinCheck::Head);
                }
            }
            let (bytes, pin) = infraternal_roster::Checkpoint::encode(&view);
            if pin != wanted {
                return Err(Error::Invalid);
            }
            let mut cache = checkpoints
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if cache.len() >= super::join_link::CHECKPOINT_CACHE {
                cache.remove(0);
            }
            cache.push((wanted, Arc::new(bytes)));
            Ok(PinCheck::Head)
        })
        .await
        .map_err(|_| Error::RemoteUnavailable)?
    }

    /// The cached checkpoint at `pin`, if one is kept.
    pub(super) fn cached_checkpoint(&self, pin: &infraternal_roster::Pin) -> Option<Arc<Vec<u8>>> {
        self.checkpoints
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|(cached, _)| cached == pin)
            .map(|(_, bytes)| bytes.clone())
    }

    /// What the first-anchor relay compares a browser anchor record with (#897 FA3): this
    /// keeper's deployment and genesis digest, and the head it had at `generation`.
    ///
    /// Two primary-key reads under the keeper's lock ([`Keeper::head_at`]). No replay and no
    /// write, so it answers while writes are refused too. Any failure means the relay cannot
    /// check a record now: [`infraternal_sign_in::anchor_request::AnchorRefusal::Unavailable`].
    pub(super) async fn anchor_heads(&self, generation: u64) -> Result<AnchorHeads> {
        let unavailable =
            || Error::Anchor(infraternal_sign_in::anchor_request::AnchorRefusal::Unavailable);
        let keeper = self.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let keeper = keeper.lock().map_err(|()| unavailable())?;
            let genesis_digest = keeper.head_at(0).ok().flatten().ok_or_else(unavailable)?;
            Ok(AnchorHeads {
                deployment: keeper.head().deployment,
                genesis_digest,
                head_at: keeper.head_at(generation).map_err(|_| unavailable())?,
            })
        })
        .await
        .map_err(|_| unavailable())?
    }
}

/// The keeper's side of a first-anchor record check; see [`JoinKeys::anchor_heads`].
pub(super) struct AnchorHeads {
    /// The keeper's deployment.
    pub(super) deployment: infraternal_roster::DeploymentId,
    /// The keeper's genesis digest, which is also its head at generation 0.
    pub(super) genesis_digest: infraternal_roster::Digest,
    /// The head at the asked generation, or `None` past the keeper's head.
    pub(super) head_at: Option<infraternal_roster::Digest>,
}

/// Check the exact reviewed settings against the signed policy's scope.
fn validate_policy(
    policy: &SetupPolicy,
    settings: &JoinKeySettings,
    tags: &[TagId],
    settings_digest: [u8; 32],
) -> Result<()> {
    let not_after = policy_hard_end(settings)?;
    let modes = match settings.mode {
        join_key_settings::InstallMode::System => InstallMode::System.mask_bit(),
        join_key_settings::InstallMode::User => InstallMode::User.mask_bit(),
        join_key_settings::InstallMode::Both => {
            InstallMode::System.mask_bit() | InstallMode::User.mask_bit()
        }
    };
    if policy.not_after != not_after
        || policy.inactivity_seconds != settings.inactivity_seconds
        || policy.initial_deadline
            != SetupPolicy::deadline_from(not_after, settings.inactivity_seconds, policy.not_before)
        || policy.max_uses != settings.max_uses.map_or(0, std::num::NonZeroU32::get)
        || policy.allowed_kinds != MachineKind::Host.mask_bit()
        || policy.allowed_modes != modes
        || policy.tags != tags
        || policy.settings_digest != settings_digest
        || policy.offline_seconds.map(std::num::NonZeroU32::get) != settings.offline_seconds
    {
        return Err(Error::Denied);
    }
    Ok(())
}

/// Use the roster's maximum timestamp when the owner selects no hard expiry.
fn policy_hard_end(settings: &JoinKeySettings) -> Result<u64> {
    settings
        .expires_at
        .map_or(Ok(u64::MAX), u64::try_from)
        .map_err(|_| Error::Invalid)
}

/// Give existing mesh tags stable IDs on the first review that uses them.
async fn resolve_tags(
    tx: &mut Transaction<'_, Sqlite>,
    names: &[String],
    create: bool,
) -> Result<Vec<TagId>> {
    let mut ids = Vec::with_capacity(names.len());
    for name in names {
        if create {
            sqlx::query(
                "INSERT INTO mesh_roster_tags(tag_id,name)
                 SELECT randomblob(16),name FROM mesh_tags WHERE name=? ON CONFLICT(name) DO NOTHING",
            )
            .bind(name)
            .execute(&mut **tx)
            .await?;
        }
        let id: [u8; 16] =
            sqlx::query_scalar::<_, Vec<u8>>("SELECT tag_id FROM mesh_roster_tags WHERE name=?")
                .bind(name)
                .fetch_optional(&mut **tx)
                .await?
                .ok_or(Error::Denied)?
                .try_into()
                .map_err(|_| Error::Invalid)?;
        ids.push(TagId(id));
    }
    ids.sort_unstable();
    Ok(ids)
}

/// Review binds the public key, policy ID, stable tags, immutable settings and start time.
fn settings_binding(
    key_id: &str,
    policy_id: &PolicyId,
    settings: &JoinKeySettings,
    tags: &[TagId],
    not_before: u64,
) -> Result<[u8; 32]> {
    let tags: Vec<_> = tags.iter().map(|id| Uuid::from_bytes(id.0)).collect();
    let settings = settings.tap_digest()?;
    let binding = serde_json::to_vec(&(
        key_id,
        Uuid::from_bytes(policy_id.0),
        settings,
        tags,
        not_before,
    ))?;
    Ok(Sha256::digest(binding).into())
}

/// Preflight verifies that a request contains a bounded and canonical full record and proof.
fn parse_claim(
    machine: ClaimRequest,
    policy: PolicyId,
) -> std::result::Result<(SetupClaim, String), ClaimRefusal> {
    if machine.hostname.len() > infraternal_sign_in::MAX_HOSTNAME_LENGTH
        || machine.record.len() > (MAX_RECORD_BYTES * 8).div_ceil(6)
        || machine.proof.len() != (infraternal_roster::record::SIGNATURE_BYTES * 8).div_ceil(6)
    {
        return Err(ClaimRefusal::Denied);
    }
    let record = B64
        .decode(machine.record)
        .map_err(|_| ClaimRefusal::Denied)?;
    let mut reader = Reader::new(&record);
    let record = MachineRecord::read(&mut reader).map_err(|_| ClaimRefusal::Denied)?;
    reader.finish().map_err(|_| ClaimRefusal::Denied)?;
    if record.kind != MachineKind::Host
        // WireGuard possession needs the restricted mesh enrollment handshake (D449).
        || record.wireguard_key.is_some()
        || record.mesh_v4.is_some()
        || record.mesh_v6.is_some()
        || !match record.mode {
            InstallMode::System => record.execution_uid.is_none(),
            InstallMode::User => record.execution_uid.is_some_and(|uid| uid > 0),
        }
    {
        return Err(ClaimRefusal::Denied);
    }
    let hostname = infraternal_plugin_api::host_name::machine_name(&machine.hostname)
        .unwrap_or_else(|| {
            infraternal_plugin_api::host_name::fallback_machine_name(
                None,
                &Uuid::from_bytes(record.installation_id.0)
                    .simple()
                    .to_string(),
            )
        });
    let proof = B64
        .decode(machine.proof)
        .map_err(|_| ClaimRefusal::Denied)?;
    let proof = proof
        .into_boxed_slice()
        .try_into()
        .map_err(|_| ClaimRefusal::Denied)?;
    Ok((
        SetupClaim {
            policy_id: policy,
            request_id: RequestId(*machine.request_id.as_bytes()),
            record,
            proof: RawSignature(proof),
        },
        hostname,
    ))
}

/// Local facts needed to reconstruct a signed admission after a database interruption.
#[derive(Serialize, Deserialize)]
struct JoinProjection {
    /// Public API key ID.
    key_id: String,
    /// Account that created the setup policy.
    creator: String,
    /// Inventory label recorded at admission.
    hostname: String,
    /// Whether the machine belongs to the mesh rather than one person.
    shared: bool,
    /// Whether this policy allows reach beyond its tags.
    reach_all: bool,
    /// Approved removal window in seconds.
    offline_seconds: Option<u32>,
    /// Coarse source network, with host bits cleared before storage.
    source_network: IpAddr,
}

/// Check and project only committed facts. SQLite never supplies or increments a use number.
async fn project(
    tx: &mut Transaction<'_, Sqlite>,
    stored: &SetupProjectionReceipt,
    now: Option<i64>,
) -> std::result::Result<bool, ClaimRefusal> {
    let delta = Delta::from_bytes(&stored.receipt.change).map_err(|_| ClaimRefusal::Unavailable)?;
    let Operation::ClaimSetupUse(claim) = delta.op else {
        return Err(ClaimRefusal::Unavailable);
    };
    let stored = stored
        .projection
        .as_deref()
        .ok_or(ClaimRefusal::Unavailable)?;
    let projection: JoinProjection =
        serde_json::from_slice(stored).map_err(|_| ClaimRefusal::Unavailable)?;
    let accepted_at = i64::try_from(claim.accepted_at).map_err(|_| ClaimRefusal::Unavailable)?;
    let key: Option<String> =
        sqlx::query_scalar("SELECT token_hash FROM api_keys WHERE token_hash=? AND user_id=?")
            .bind(&projection.key_id)
            .bind(&projection.creator)
            .fetch_optional(&mut **tx)
            .await?;
    sqlx::query(
        "INSERT INTO api_join_hosts(
            host_id,policy_id,key_id,owner_id,shared,reach_all,offline_seconds,hostname,use_number,accepted_at
         ) SELECT ?,?,?,id,?,?,?,?,?,? FROM users WHERE id=? ON CONFLICT(host_id) DO NOTHING",
    )
    .bind(&claim.record.installation_id.0[..])
    .bind(&claim.policy_id.0[..])
    .bind(&key)
    .bind(projection.shared)
    .bind(projection.reach_all)
    .bind(projection.offline_seconds)
    .bind(&projection.hostname)
    .bind(i64::from(claim.use_number))
    .bind(accepted_at)
    .bind(&projection.creator)
    .execute(&mut **tx)
    .await?;

    let Some(key_id) = key.as_deref() else {
        return Ok(false);
    };
    // Project the signed claim time, even during recovery. A replay of an older
    // receipt and an ordinary API read both leave the window as it was.
    sqlx::query(
        "UPDATE api_keys
         SET renewed_at=?,expires_at=MIN(COALESCE(hard_expires_at,9223372036854775807),?+inactivity_seconds)
         WHERE token_hash=? AND dead=0 AND inactivity_seconds>0 AND renewed_at<?",
    )
    .bind(accepted_at)
    .bind(accepted_at)
    .bind(key_id)
    .bind(accepted_at)
    .execute(&mut **tx)
    .await?;
    Ok(join_key_inbox::record(
        tx,
        &join_key_inbox::JoinActivity {
            key_id,
            request: Uuid::from_bytes(claim.request_id.0),
            accepted_at,
            source: projection.source_network,
        },
        now.unwrap_or(accepted_at),
    )
    .await?)
}

/// Where this deployment's roster keeper lives, and the keeper once there is one.
///
/// A server that starts with a keeper folder opens it at once. A deployment without a roster
/// gets its keeper later, from the genesis ceremony (#801 U5), while the server runs: the slot is
/// set once and never cleared, and every clone of `Auth` and every [`RosterFeed`] sees it.
#[derive(Default)]
pub(crate) struct KeeperSlot {
    /// The keeper folder, set at start (`<data>/roster-keeper`).
    dir: OnceLock<PathBuf>,
    /// The open keeper.
    keys: OnceLock<JoinKeys>,
    /// Wakes the hosts' roster followers when a keeper is installed and after every commit
    /// that moves its head ([`HeldKeeper`]). See [`RosterFeed::changes`].
    moved: Arc<tokio::sync::watch::Sender<()>>,
    /// One roster turn per host, so the server never runs two `roster.sync` exchanges with the
    /// same host at once (see [`RosterFeed::host_turn`]). Entries whose turn nobody holds or
    /// waits for are dropped on the next lookup.
    turns: Mutex<HashMap<InstallationId, std::sync::Weak<tokio::sync::Mutex<()>>>>,
    /// The head each removed host's own removal produced, once found ([`Self::removal_head`]).
    /// A removal never changes and the keeper is set once, so an entry never goes stale. It
    /// holds at most [`REMOVAL_HEADS`] hosts (ENGINEERING P1).
    removals: Mutex<RemovalHeads>,
    /// How many times the keeper's changes were walked to find a removal (tests).
    #[cfg(test)]
    removal_walks: std::sync::atomic::AtomicUsize,
    /// How long each [`RosterFeed::change_after`] waits before it reads, if set (tests: a
    /// keeper too slow for the catch-up bound).
    #[cfg(test)]
    change_read_delay: Mutex<Option<std::time::Duration>>,
}

impl KeeperSlot {
    /// The open keeper, if this deployment has one.
    pub(super) fn get(&self) -> Option<&JoinKeys> {
        self.keys.get()
    }

    /// The keeper folder, if the server named one at start.
    pub(super) fn dir(&self) -> Option<&PathBuf> {
        self.dir.get()
    }

    /// Install the keeper the genesis ceremony just created. Returns `false` when one is
    /// already installed; the caller then must not have created a second.
    pub(super) fn install(&self, keys: JoinKeys) -> bool {
        let installed = self.adopt(keys);
        if installed {
            self.moved.send_replace(());
        }
        installed
    }

    /// Put `keys` in the slot, wired to wake this slot's followers on each commit. `false`
    /// when the slot already holds a keeper; `keys` is then dropped unwired.
    fn adopt(&self, keys: JoinKeys) -> bool {
        // A keeper enters exactly one slot, so its announcement is still unset here.
        let _ = keys.keeper.moved.set(Arc::clone(&self.moved));
        self.keys.set(keys).is_ok()
    }

    /// The head `host`'s own removal produced, from [`Self::removals`] or, the first time, by
    /// walking `keeper`'s changes from the newest down ([`removal_head`]) under the keeper lock
    /// the caller holds. Only a found head is kept. A walk that finds nothing is rare (the
    /// removal is no longer stored, or a read failed), and a failed read should be retried.
    fn removal_head(
        &self,
        keeper: &Keeper,
        host: InstallationId,
    ) -> Option<infraternal_roster::HeadTuple> {
        let mut removals = self
            .removals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(head) = removals.get(host) {
            return Some(head);
        }
        #[cfg(test)]
        self.removal_walks
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let head = removal_head(keeper, host)?;
        removals.insert(host, head);
        Some(head)
    }

    /// Hold at most `limit` removal heads from now on (tests: reach the bound with a few hosts).
    #[cfg(test)]
    pub(super) fn limit_removal_heads(&self, limit: usize) {
        self.removals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .limit = limit;
    }

    /// How many removal heads are kept right now (tests).
    #[cfg(test)]
    pub(super) fn removal_heads_kept(&self) -> usize {
        self.removals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .heads
            .len()
    }

    /// Make every later [`RosterFeed::change_after`] wait `delay` before it reads (tests).
    #[cfg(test)]
    pub(super) fn slow_change_reads(&self, delay: std::time::Duration) {
        *self
            .change_read_delay
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(delay);
    }

    /// How many times a removal was looked up by walking the keeper's changes (tests).
    #[cfg(test)]
    pub(super) fn removal_walks(&self) -> usize {
        self.removal_walks
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// A slot that names `directory` and holds its keeper when the folder already has one.
    pub(super) async fn opened(directory: PathBuf) -> Arc<Self> {
        let slot = Self::default();
        if let Some(keys) = JoinKeys::open(directory.clone()).await {
            slot.adopt(keys);
        }
        let _ = slot.dir.set(directory);
        Arc::new(slot)
    }

    /// A slot that names `directory` and holds no keeper, whatever the folder holds (tests: a
    /// server that failed to open its keeper).
    #[cfg(test)]
    pub(super) fn naming(directory: PathBuf) -> Arc<Self> {
        let slot = Self::default();
        let _ = slot.dir.set(directory);
        Arc::new(slot)
    }

    /// A slot holding `keys` with no folder (tests).
    #[cfg(test)]
    pub(super) fn holding(keys: JoinKeys) -> Arc<Self> {
        let slot = Self::default();
        slot.adopt(keys);
        Arc::new(slot)
    }
}

/// Access to the keeper's signed chain for hosts syncing their roster (U5 S3, #801).
/// The server carries these bytes: every host verifies them from its own anchor
/// (`infraternal_agent::host_roster`), so this hands out nothing a host has to trust.
///
/// It reads through the [`KeeperSlot`], so a feed made before the deployment had a roster starts
/// answering as soon as the genesis ceremony installs the keeper.
#[derive(Clone)]
pub(crate) struct RosterFeed {
    /// The same slot the join API writes through.
    slot: Arc<KeeperSlot>,
}

impl RosterFeed {
    /// Wake when the chain hosts should follow has moved: genesis installed the keeper in this
    /// process, or the keeper committed a change (#801 L1 d). Many commits in a burst wake a
    /// follower once; it then reads the newest head. A follower subscribes before its first
    /// sync, so a commit during that sync still wakes it afterwards.
    pub(crate) fn changes(&self) -> tokio::sync::watch::Receiver<()> {
        self.slot.moved.subscribe()
    }

    /// Wait for `host`'s roster turn and hold it until the guard drops (#801 L1 d).
    ///
    /// A host's infraternal agent answers one `roster.sync` at a time and refuses a second one
    /// while the first runs. Without a turn, a mesh configuration's catch-up and the host's
    /// commit follower could collide, and the refused one would leave the host a change behind,
    /// a revocation included, until the next commit. Every exchange with one host (its
    /// follower, the mesh catch-up, a rotation) takes this turn first; different hosts never
    /// wait for each other.
    pub(crate) async fn host_turn(&self, host: InstallationId) -> tokio::sync::OwnedMutexGuard<()> {
        let turn = {
            let mut turns = self
                .slot
                .turns
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            turns.retain(|_, turn| turn.strong_count() > 0);
            if let Some(turn) = turns.get(&host).and_then(std::sync::Weak::upgrade) {
                turn
            } else {
                let turn = Arc::new(tokio::sync::Mutex::new(()));
                turns.insert(host, Arc::downgrade(&turn));
                turn
            }
        };
        turn.lock_owned().await
    }

    /// Where `host` stands in the keeper's roster, read with the head in one keeper read
    /// (#801 L1 d), or `None` when this deployment has no keeper yet.
    ///
    /// One read matters: with membership and head read apart, a host removed between the two
    /// reads, followed by a join, would be offered a head past its removal and could fetch the
    /// new machine's keys and addresses.
    ///
    /// A keeper that exists but cannot be read (its lock was poisoned by a panic, or the
    /// blocking read failed) is [`Standing::Unreadable`], never `None`: callers treat "no
    /// keeper" as a legacy deployment and let mesh work through, which must not happen for a
    /// host that may have been removed.
    pub(crate) async fn standing(&self, host: InstallationId) -> Option<Standing> {
        self.slot.get()?;
        let slot = Arc::clone(&self.slot);
        let read = tokio::task::spawn_blocking(move || {
            // The slot is set once and never cleared, so the keeper checked above is here.
            let Some(Ok(keeper)) = slot.get().map(|keys| keys.keeper.lock()) else {
                return Standing::Unreadable;
            };
            let view = keeper.view();
            if view.machine(&host).is_some() {
                Standing::Member(keeper.head())
            } else if view.is_retired(&host) {
                Standing::Removed(slot.removal_head(&keeper, host))
            } else {
                Standing::Unlisted
            }
        })
        .await;
        Some(read.unwrap_or(Standing::Unreadable))
    }

    /// The head `host` may be caught up to, or `None` when it may be offered nothing.
    ///
    /// - A live machine is offered the keeper's head.
    /// - A removed machine is offered the head its own removal produced, and never one past
    ///   it (#801 L1 d, with #965). That commit is how a removed host learns it was removed
    ///   and uninstalls itself (D522), whether it was linked when the removal was signed or
    ///   comes back later on the cleanup link. Everything up to it the host could already read
    ///   while it was a member; nothing the keeper commits after the removal reaches it.
    /// - A host the roster never listed, or whose removal is no longer in the keeper's
    ///   changes, is offered nothing. Fails closed.
    ///
    /// Read through [`Self::standing`], so the head and the host's place in the roster come
    /// from the same keeper read.
    pub(crate) async fn head_for_host(
        &self,
        host: InstallationId,
    ) -> Option<infraternal_roster::HeadTuple> {
        match self.standing(host).await? {
            Standing::Member(head) => Some(head),
            Standing::Removed(head) => head,
            Standing::Unlisted | Standing::Unreadable => None,
        }
    }

    /// The generation-zero pin and signed genesis for first admission over the local socket.
    #[cfg(target_os = "linux")]
    pub(crate) async fn genesis_for_admission(
        &self,
    ) -> Option<(infraternal_roster::GenesisPin, Vec<u8>)> {
        let keeper = self.slot.get()?.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let keeper = keeper.lock().ok()?;
            Some((keeper.genesis_pin().ok()?, keeper.genesis().ok()?))
        })
        .await
        .ok()
        .flatten()
    }

    /// The keeper's head, or `None` with no keeper yet or when it cannot be read.
    ///
    /// Only the remote runtime's Linux roster sync and tests ask for it, so it is compiled
    /// there (#1166).
    #[cfg(any(all(feature = "remote", target_os = "linux"), test))]
    pub(crate) async fn head(&self) -> Option<infraternal_roster::HeadTuple> {
        let keeper = self.slot.get()?.keeper.clone();
        tokio::task::spawn_blocking(move || keeper.lock().ok().map(|keeper| keeper.head()))
            .await
            .ok()
            .flatten()
    }

    /// The one change right after `generation`, or `None` at the head or on a read failure.
    pub(crate) async fn change_after(&self, generation: u64) -> Option<Vec<u8>> {
        #[cfg(test)]
        {
            let delay = *self
                .slot
                .change_read_delay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(delay) = delay {
                // sleep: a keeper slower than the catch-up bound, on the paused test clock.
                tokio::time::sleep(delay).await;
            }
        }
        let keeper = self.slot.get()?.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let keeper = keeper.lock().ok()?;
            keeper.changes_page(generation, 1).ok()?.into_iter().next()
        })
        .await
        .ok()
        .flatten()
    }
}

/// Most removed hosts whose removal head [`KeeperSlot`] keeps. A removed host is looked up on
/// each commit while its follower lives and again when its cleanup link connects, so the hosts
/// worth keeping are the few removed recently; 256 heads are about 30 KB. A host past the
/// bound is found again by walking the keeper's changes, which is correct, only slower.
const REMOVAL_HEADS: usize = 256;

/// The removal heads [`KeeperSlot::removal_head`] found, oldest first, at most `limit` of them.
/// When full, the head found longest ago is dropped: a removal still being delivered is looked
/// up again soon and comes back on its next walk.
struct RemovalHeads {
    /// Each kept host's removal head.
    heads: HashMap<InstallationId, infraternal_roster::HeadTuple>,
    /// The kept hosts in the order their heads were found, oldest first.
    order: std::collections::VecDeque<InstallationId>,
    /// How many heads are kept at most: [`REMOVAL_HEADS`], smaller in tests.
    limit: usize,
}

impl Default for RemovalHeads {
    fn default() -> Self {
        Self {
            heads: HashMap::new(),
            order: std::collections::VecDeque::new(),
            limit: REMOVAL_HEADS,
        }
    }
}

impl RemovalHeads {
    /// The kept removal head of `host`, if it is still kept.
    fn get(&self, host: InstallationId) -> Option<infraternal_roster::HeadTuple> {
        self.heads.get(&host).copied()
    }

    /// Keep `head` for `host`, dropping the oldest kept heads to stay within the limit.
    fn insert(&mut self, host: InstallationId, head: infraternal_roster::HeadTuple) {
        if self.heads.insert(host, head).is_some() {
            return;
        }
        self.order.push_back(host);
        while self.order.len() > self.limit {
            if let Some(oldest) = self.order.pop_front() {
                self.heads.remove(&oldest);
            }
        }
    }
}

/// Where one host stands in the keeper's roster, with the head it may read, all from one keeper
/// read ([`RosterFeed::standing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// A live machine, at the keeper's head.
    Member(infraternal_roster::HeadTuple),
    /// A removed machine, with the head its own removal produced (`None` when that change is
    /// no longer stored). It may read the chain up to its removal and nothing after; it takes
    /// no mesh configuration.
    Removed(Option<infraternal_roster::HeadTuple>),
    /// A host the roster never listed: a legacy host the transport may still admit. It is
    /// offered nothing of the chain.
    Unlisted,
    /// The keeper exists but could not be read, so where the host stands is unknown. It is
    /// offered nothing and takes no mesh configuration until a read succeeds (fails closed).
    Unreadable,
}

/// The head right after the change that removed `host`, read from the keeper's changes from
/// the newest down. `None` when no stored change removes it or the changes cannot be read.
fn removal_head(keeper: &Keeper, host: InstallationId) -> Option<infraternal_roster::HeadTuple> {
    for generation in (1..=keeper.head().generation).rev() {
        let bytes = keeper
            .changes_page(generation - 1, 1)
            .ok()?
            .into_iter()
            .next()?;
        // A stored change the server cannot decode removes no one it can name: keep looking.
        let Ok(delta) = Delta::from_bytes(&bytes) else {
            continue;
        };
        let removes = match &delta.op {
            Operation::RemoveMachine(id) => *id == host,
            Operation::RemoveOfflineSetupMachine(removal) => removal.installation_id == host,
            _ => false,
        };
        if removes {
            return Some(infraternal_roster::HeadTuple {
                deployment: delta.header.deployment,
                generation: delta.header.generation,
                digest: delta.digest(),
            });
        }
    }
    None
}

#[cfg(test)]
impl RosterFeed {
    /// A feed over `slot` alone, with no `Auth` around it (tests).
    pub(crate) fn over(slot: Arc<KeeperSlot>) -> Self {
        Self { slot }
    }
}

#[cfg(test)]
impl JoinKeys {
    /// Run `work` on the keeper under its lock, exactly as a commit path does (tests).
    pub(super) fn with_keeper<T>(&self, work: impl FnOnce(&mut Keeper) -> T) -> T {
        work(&mut self.keeper.lock().unwrap())
    }
}

#[cfg(all(feature = "mesh", feature = "remote", target_os = "linux"))]
impl RosterFeed {
    /// Read the current head and eligibility together under the keeper lock.
    pub(crate) async fn rotation_window(
        &self,
        host: infraternal_roster::InstallationId,
    ) -> Option<(infraternal_roster::HeadTuple, u64, u64)> {
        let keys = self.slot.get()?;
        let permit = keys.work.clone().try_acquire_owned().ok()?;
        let keeper = keys.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let keeper = keeper.lock().ok()?;
            keeper.view().machine(&host)?;
            let now = Clock::system().now()?;
            let next_at = keeper.rotation_not_before(&host);
            Some((keeper.head(), now, next_at))
        })
        .await
        .ok()
        .flatten()
    }

    /// Order one rotation from this host's authenticated control link.
    /// The keeper rechecks the parent, both signatures and the clock limits.
    pub(crate) async fn order_rotation(
        &self,
        host: infraternal_roster::InstallationId,
        proposal: Vec<u8>,
    ) -> Option<infraternal_roster::HeadTuple> {
        use infraternal_roster::{Approver, Delta, Operation};
        let keys = self.slot.get()?;
        let permit = keys.work.clone().try_acquire_owned().ok()?;
        let keeper = keys.keeper.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let delta = Delta::from_bytes(&proposal).ok()?;
            let Operation::RotateHostKey(rotation) = delta.op else {
                return None;
            };
            if rotation.installation_id != host || delta.approver != Some(Approver::Host(host)) {
                return None;
            }
            let mut keeper = keeper.lock().ok()?;
            keeper.order(&proposal, &Clock::system()).ok()?;
            Some(keeper.head())
        })
        .await
        .ok()
        .flatten()
    }
}

impl Auth {
    /// The keeper's chain for hosts (U5 S3). It answers nothing until this deployment has a
    /// roster keeper, and starts answering once the genesis ceremony installs one. `None` only
    /// for a server that names no keeper folder.
    pub(crate) fn roster_feed(&self) -> Option<RosterFeed> {
        self.join_keeper.dir().map(|_| RosterFeed {
            slot: self.join_keeper.clone(),
        })
    }

    /// Name the keeper folder and attach the existing keeper, if any, when the full server
    /// starts.
    ///
    /// A folder found while no account is the owner is moved aside first, unopened: a setup
    /// stopped between writing it and its commit (`Auth::set_aside_unowned_keeper`).
    ///
    /// With a keeper, any deployment ID and keeper key the genesis ceremony kept for its
    /// retries, and any re-genesis marker, are dropped: that genesis finished, and a server that
    /// stopped between creating the keeper and dropping them must not hand them to a later,
    /// deliberate re-genesis (owner R1 (a)).
    pub(crate) async fn with_join_keeper(mut self, directory: PathBuf) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                i64::try_from(elapsed.as_secs()).unwrap_or(i64::MAX)
            });
        if self
            .set_aside_unowned_keeper(&directory, now)
            .await
            .is_err()
        {
            tracing::warn!("Could not check the roster keeper folder against the owner");
        }
        self.join_keeper = KeeperSlot::opened(directory).await;
        if self.join_keeper.get().is_some() {
            let cleared = async {
                let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
                crate::roster_regenesis::clear_genesis_state(&mut tx).await?;
                tx.commit().await
            }
            .await;
            if cleared.is_err() {
                tracing::warn!("Could not drop finished roster genesis state");
            }
        }
        if self.replay_setup_claims().await.is_err() {
            tracing::warn!("Could not recover roster admissions into the server database");
        }
        self
    }

    /// Recover every ordered admission after the app's last successful replay.
    pub(super) async fn replay_setup_claims(&self) -> Result<()> {
        let Some(keys) = self.join_keeper.get() else {
            return Ok(());
        };
        let now = Clock::sample(self)
            .now()
            .and_then(|wall| i64::try_from(wall).ok());
        loop {
            let mut tx = begin_immediate(&self.pool).await?;
            let previous: i64 = sqlx::query_scalar(
                "SELECT generation FROM api_join_claim_replay WHERE singleton=1",
            )
            .fetch_one(&mut *tx)
            .await?;
            let generation = u64::try_from(previous).map_err(|_| Error::RemoteUnavailable)?;
            let pending = keys
                .presence_keeper(move |keeper| keeper.setup_projections_after(generation))
                .await?;
            let Some(last) = pending.last() else {
                tx.commit().await?;
                return Ok(());
            };
            let mut changed = false;
            for stored in &pending {
                changed |= project(&mut tx, stored, now)
                    .await
                    .map_err(|_| Error::RemoteUnavailable)?;
            }
            sqlx::query("UPDATE api_join_claim_replay SET generation=? WHERE singleton=1")
                .bind(i64::try_from(last.receipt.generation).map_err(|_| Error::RemoteUnavailable)?)
                .execute(&mut *tx)
                .await?;
            self.commit_join_key_inbox(tx, changed).await?;
        }
    }

    /// Charge the source before reading the machine-join body or bearer.
    pub(crate) async fn admit_join_source(
        &self,
        source: IpAddr,
        now: i64,
    ) -> std::result::Result<(), crate::runtime::TemporalRefusal> {
        self.join_key_rate.lock().await.source(source, now)
    }

    /// Return what the creating device signs, with exact decimal strings for the roster times.
    pub(super) async fn review_join_key(
        &self,
        token: &str,
        mut review: ReviewJoinKey,
        now: i64,
    ) -> Result<Value> {
        self.join_keeper.get().ok_or(Error::RemoteUnavailable)?;
        let session = self.session(token, now).await?;
        if !session.owner || !is_join_key_id(&review.key_id) || review.policy_id.is_nil() {
            return Err(Error::Denied);
        }
        review.settings.validate(now)?;
        let mut tx = begin_immediate(&self.pool).await?;
        require_live_session_tx(&mut tx, &hash(token), &session.user_id, now).await?;
        require_join_owner(&mut tx, &session.user_id).await?;
        let not_before = Clock::sample(self).now().ok_or(Error::RemoteUnavailable)?;
        let initial_deadline = SetupPolicy::deadline_from(
            policy_hard_end(&review.settings)?,
            review.settings.inactivity_seconds,
            not_before,
        );
        if initial_deadline <= not_before {
            return Err(Error::Invalid);
        }
        let tags = resolve_tags(&mut tx, &review.settings.tags, true).await?;
        let digest = settings_binding(
            &review.key_id,
            &PolicyId(*review.policy_id.as_bytes()),
            &review.settings,
            &tags,
            not_before,
        )?;
        tx.commit().await?;
        let tag_ids: Vec<_> = tags.iter().map(|tag| Uuid::from_bytes(tag.0)).collect();
        Ok(
            json!({"settings_digest": B64.encode(digest), "tag_ids": tag_ids,
            "not_before": not_before.to_string(), "initial_deadline": initial_deadline.to_string()}),
        )
    }

    /// Spend a settings-bound tap and publish the API key only after its admin-signed policy is ordered.
    pub(super) async fn create_join_key(
        &self,
        token: &str,
        mut request: CreateJoinKey,
        now: i64,
    ) -> Result<Value> {
        let authority = self.join_keeper.get().ok_or(Error::RemoteUnavailable)?;
        let session = self.session(token, now).await?;
        if !session.owner || !is_join_key_id(&request.key_id) {
            return Err(Error::Denied);
        }
        request.settings.validate(now)?;
        // Enable ephemeral draft creation only when roster presence can drive removal.
        if request.settings.offline_seconds.is_some() && !authority.presence.ready() {
            return Err(Error::RemoteUnavailable);
        }
        let proposal = B64.decode(request.proposal).map_err(|_| Error::Invalid)?;
        let delta = Delta::from_bytes(&proposal).map_err(|_| Error::Invalid)?;
        let Operation::IssueSetupPolicy(policy) = delta.op else {
            return Err(Error::Denied);
        };
        if delta.approver != Some(Approver::Admin(policy.issuer)) {
            return Err(Error::Denied);
        }
        let permit = authority
            .work
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Throttled)?;
        let mut tx = begin_immediate(&self.pool).await?;
        let now = super::http::current_time(self)?.max(now);
        require_join_owner(&mut tx, &session.user_id).await?;
        let tags = resolve_tags(&mut tx, &request.settings.tags, false).await?;
        let settings_digest = settings_binding(
            &request.key_id,
            &policy.policy_id,
            &request.settings,
            &tags,
            policy.not_before,
        )?;
        validate_policy(&policy, &request.settings, &tags, settings_digest)?;
        require_tap_tx(
            &mut tx,
            &hash(token),
            &session.user_id,
            &TapAction::CreateJoinKey {
                settings_digest: B64.encode(settings_digest),
            },
            now,
        )
        .await?;
        store_api_key(
            &mut tx,
            &request.key_id,
            &session.user_id,
            &policy,
            &request.settings,
            now,
        )
        .await?;

        let account = Uuid::parse_str(&session.user_id).map_err(|_| Error::Denied)?;
        let receipt = authority
            .order_admin_policy_change(account, policy.issuer, proposal)
            .await?;
        tx.commit().await?;
        drop(permit);
        Ok(json!({"id": request.key_id, "generation": receipt.generation}))
    }

    /// Spend the revoke tap and order the signed policy withdrawal before closing the API key.
    pub(super) async fn revoke_join_key(
        &self,
        token: &str,
        request: RevokeJoinKey,
        now: i64,
    ) -> Result<Value> {
        let authority = self
            .join_keeper
            .get()
            .cloned()
            .ok_or(Error::RemoteUnavailable)?;
        let session = self.session(token, now).await?;
        if !session.owner || !is_join_key_id(&request.key_id) {
            return Err(Error::Denied);
        }
        let proposal = B64.decode(request.proposal).map_err(|_| Error::Invalid)?;
        let delta = Delta::from_bytes(&proposal).map_err(|_| Error::Invalid)?;
        let (Operation::RevokeSetupPolicy(policy), Some(Approver::Admin(admin))) =
            (delta.op, delta.approver)
        else {
            return Err(Error::Denied);
        };
        let account = Uuid::parse_str(&session.user_id).map_err(|_| Error::Denied)?;
        let token_hash = hash(token);
        let auth = self.clone();
        crate::completion::DetachOnDrop::new(Box::pin(async move {
            let _permit = authority
                .work
                .clone()
                .try_acquire_owned()
                .map_err(|_| Error::Throttled)?;
            let mut tx = begin_immediate(&auth.pool).await?;
            let now = super::http::current_time(&auth)?.max(now);
            require_join_owner(&mut tx, &session.user_id).await?;
            let key = super::keys::lookup_target(&mut tx, &session.user_id, &request.key_id, now)
                .await?
                .filter(|key| key.join_policy.as_deref() == Some(policy.0.as_slice()))
                .ok_or(Error::Denied)?;
            require_tap_tx(
                &mut tx,
                &token_hash,
                &session.user_id,
                &TapAction::RevokeJoinKey {
                    key_id: key.id.clone(),
                    policy_id: Uuid::from_bytes(policy.0),
                },
                now,
            )
            .await?;
            let actor = super::keys::KeyActor::Session(token_hash);
            let occurred_at =
                super::keys::tombstone(&mut tx, &actor, &session.user_id, &key, now).await?;
            // The app writer serializes the tap and local key with claims. If it rolls
            // back after ordering, the same admin proposal recovers its durable receipt.
            let receipt = authority
                .order_admin_policy_change(account, admin, proposal)
                .await?;
            auth.finish_key_audit(tx, occurred_at).await?;
            if !key.dead {
                auth.revocations.publish(&session.user_id, None);
            }
            Ok(
                json!({"id": key.id, "name": key.name, "device": key.name, "active": false,
                "revoked": !key.dead, "generation": receipt.generation}),
            )
        }))
        .on_runtime(Handle::current())
        .await
    }

    /// Join without a browser approval. Own the projection and commit if the HTTPS caller departs.
    pub(super) async fn join_with_api_key(
        &self,
        bearer: &str,
        machine: ClaimRequest,
        source: IpAddr,
    ) -> std::result::Result<ClaimReceipt, ClaimRefusal> {
        let key = SetupKey::parse(bearer).ok_or(ClaimRefusal::Denied)?;
        if !key.pin.matches_origin(&self.origin()) {
            return Err(ClaimRefusal::Denied);
        }
        let key_id = hash(bearer);
        let policy_id = PolicyId(*key.policy_id.as_bytes());
        // Unknown keys never get a key rate bucket, a proof parse or an SQLite writer.
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM api_join_policies WHERE key_id=? AND policy_id=?)",
        )
        .bind(&key_id)
        .bind(&policy_id.0[..])
        .fetch_one(&self.pool)
        .await?;
        if !known {
            return Err(ClaimRefusal::Denied);
        }
        self.join_key_rate
            .lock()
            .await
            .key(&key_id, Instant::now())
            .map_err(ClaimRefusal::Throttled)?;
        let (claim, hostname) = parse_claim(machine, policy_id)?;
        let auth = self.clone();
        crate::completion::DetachOnDrop::new(Box::pin(async move {
            auth.commit_join(key_id, key, claim, hostname, source).await
        }))
        .on_runtime(Handle::current())
        .await
    }

    /// Hold the app writer across the keeper claim to serialize local revocation with admission.
    async fn commit_join(
        &self,
        key_id: String,
        key: SetupKey,
        claim: SetupClaim,
        hostname: String,
        source: IpAddr,
    ) -> std::result::Result<ClaimReceipt, ClaimRefusal> {
        let authority = self.join_keeper.get().ok_or(ClaimRefusal::Unavailable)?;
        let permit = authority
            .work
            .clone()
            .try_acquire_owned()
            .map_err(|_| ClaimRefusal::Throttled(Duration::from_secs(1)))?;
        let mut tx = begin_immediate(&self.pool).await?;
        let row: Option<(String, String)> = sqlx::query_as(
            "SELECT k.user_id,p.settings FROM api_keys k
             JOIN api_join_policies p ON p.key_id=k.token_hash
             JOIN users u ON u.id=k.user_id AND u.owner=1 AND u.removed_at IS NULL
             WHERE k.token_hash=? AND p.policy_id=? AND k.dead=0
               AND EXISTS(SELECT 1 FROM json_each(k.scopes) WHERE value=?)",
        )
        .bind(&key_id)
        .bind(&claim.policy_id.0[..])
        .bind(JOIN_SCOPE)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((user, settings)) = row else {
            tx.commit().await?;
            return Err(ClaimRefusal::Denied);
        };
        let settings: JoinKeySettings =
            serde_json::from_str(&settings).map_err(|_| ClaimRefusal::Unavailable)?;
        require_claim_tags(&mut tx, &key_id, &claim.record.tags).await?;
        let projection = serde_json::to_vec(&JoinProjection {
            key_id: key_id.clone(),
            creator: user.clone(),
            hostname,
            shared: settings.shared(),
            reach_all: settings.reach_all,
            offline_seconds: settings.offline_seconds,
            source_network: crate::runtime::browser_network(source),
        })
        .map_err(|_| ClaimRefusal::Unavailable)?;

        let keeper = authority.keeper.clone();
        let clock_auth = self.clone();
        let deployment = key.pin.deployment;
        let secret = SetupSecret::from_bytes(key.into_secret());
        let (receipt, now) = tokio::task::spawn_blocking(move || {
            let mut keeper = keeper.lock().map_err(|()| ClaimRefusal::Unavailable)?;
            if keeper.head().deployment.0 != deployment {
                return Err(ClaimRefusal::Denied);
            }
            // Check the projection before a claim can spend a use or apply host grants.
            let view = keeper.view();
            let policy = &view
                .policy(&claim.policy_id)
                .ok_or(ClaimRefusal::Denied)?
                .policy;
            let settings_digest = settings_binding(
                &key_id,
                &claim.policy_id,
                &settings,
                &claim.record.tags,
                policy.not_before,
            )
            .map_err(|_| ClaimRefusal::Unavailable)?;
            if policy.settings_digest != settings_digest {
                return Err(ClaimRefusal::Denied);
            }
            drop(view);
            let clock = Clock::sample(&clock_auth);
            let receipt = keeper
                .claim_setup_use_with_projection(&claim, &secret, &clock, projection)
                .map_err(ClaimRefusal::from)?;
            Ok::<_, ClaimRefusal>((receipt, clock.now().and_then(|now| i64::try_from(now).ok())))
        })
        .await
        .map_err(|_| ClaimRefusal::Unavailable)??;

        // The keeper owns expiry and renewal. The API row only projects ordered claims.
        let changed = project(&mut tx, &receipt, now).await?;
        self.commit_join_key_inbox(tx, changed)
            .await
            .map_err(|_| ClaimRefusal::Unavailable)?;
        drop(permit);
        Ok(ClaimReceipt {
            generation: receipt.receipt.generation,
            change: B64.encode(receipt.receipt.change),
        })
    }
}

/// Recheck Community authority under the writer before binding a policy to the owner's account.
async fn require_join_owner(tx: &mut Transaction<'_, Sqlite>, user: &str) -> Result<()> {
    let owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND owner=1 AND removed_at IS NULL)",
    )
    .bind(user)
    .fetch_one(&mut **tx)
    .await?;
    if owner { Ok(()) } else { Err(Error::Denied) }
}

/// A renamed tag retains its ID. A deleted and recreated tag has a different ID.
async fn require_claim_tags(
    tx: &mut Transaction<'_, Sqlite>,
    key_id: &str,
    presented: &[TagId],
) -> std::result::Result<(), ClaimRefusal> {
    let rows: Vec<(Vec<u8>, String, bool)> = sqlx::query_as(
        "SELECT p.tag_id,p.approved_name,t.tag_id IS NOT NULL
         FROM api_join_policy_tags p LEFT JOIN mesh_roster_tags t ON t.tag_id=p.tag_id
         WHERE p.key_id=? ORDER BY p.tag_id LIMIT ?",
    )
    .bind(key_id)
    .bind(i64::try_from(infraternal_roster::limits::MAX_TAGS + 1).unwrap_or(i64::MAX))
    .fetch_all(&mut **tx)
    .await?;
    if rows.len() != presented.len() {
        return Err(ClaimRefusal::Denied);
    }
    for ((id, approved_name, active), tag) in rows.into_iter().zip(presented) {
        if id.as_slice() != tag.0 {
            return Err(ClaimRefusal::Denied);
        }
        if !active {
            return Err(ClaimRefusal::MissingTag(approved_name));
        }
    }
    Ok(())
}

/// Insert the join policy projection beside the normal API key. Neither table stores plaintext.
async fn store_api_key(
    tx: &mut Transaction<'_, Sqlite>,
    key_id: &str,
    user: &str,
    policy: &SetupPolicy,
    settings: &JoinKeySettings,
    now: i64,
) -> Result<()> {
    let idle = settings
        .inactivity_seconds
        .map_or(0, |limit| i64::from(limit.get()));
    let start = i64::try_from(policy.not_before).map_err(|_| Error::Invalid)?;
    let expiry = i64::try_from(policy.initial_deadline).unwrap_or(i64::MAX);
    if now < start || expiry <= now {
        return Err(Error::Denied);
    }
    sqlx::query(
        "INSERT INTO api_keys(token_hash,id,user_id,device,scopes,renewed_at,expires_at,hard_expires_at,inactivity_seconds)
         VALUES (?,?,?,?,?,?,?,?,?)",
    )
    .bind(key_id)
    // A join key keeps its row for its signed policy, so its public ID stays the
    // client-visible ID that the policy and the review receipts already bind.
    .bind(key_id)
    .bind(user)
    .bind(&settings.name)
    .bind(serde_json::to_string(&settings.scopes())?)
    .bind(start)
    .bind(expiry)
    .bind(settings.expires_at)
    .bind(idle)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO api_join_policies(key_id,policy_id,settings,created_at) VALUES (?,?,?,?)",
    )
    .bind(key_id)
    .bind(&policy.policy_id.0[..])
    .bind(serde_json::to_string(settings)?)
    .bind(now)
    .execute(&mut **tx)
    .await?;
    for tag in &policy.tags {
        let saved = sqlx::query(
            "INSERT INTO api_join_policy_tags(key_id,tag_id,approved_name)
             SELECT ?,tag_id,name FROM mesh_roster_tags WHERE tag_id=?",
        )
        .bind(key_id)
        .bind(&tag.0[..])
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if saved != 1 {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

/// Test the API transaction against the real SQLite keeper and its ordered, signed receipts.
#[cfg(test)]
#[expect(
    clippy::unwrap_used,
    reason = "the real authority fixture must fully initialize"
)]
mod tests {
    use super::*;
    use axum::{body::Body, extract::ConnectInfo, http::Request};
    use infraternal_roster::{
        CompositeKey, DeploymentId, GenesisBuilder, InstallationId, LocalAdminKey, Role, RoleKey,
        object::{claim_statement, contexts},
        propose,
        setup::commit,
    };
    use infraternal_sign_in::setup_key::EnrollmentPin;
    use sqlx::sqlite::SqlitePoolOptions;
    use tower::ServiceExt as _;
    use zeroize::Zeroizing;

    /// A signed one-use policy and the original plaintext held by its installer.
    struct Fixture {
        /// Use the production database and keeper adapters.
        auth: Auth,
        /// Borrow this credential only to construct a request.
        bearer: Zeroizing<String>,
        /// The roster setup ID both claims name.
        policy: PolicyId,
        /// The signed roster deployment.
        deployment: DeploymentId,
        /// The owner's admin key used to sign a revoke proposal in tests.
        signer: LocalAdminKey,
        /// Keep the keeper's data alive for the test.
        _storage: infraternal_test_support::SocketTempDir,
    }

    /// Build a one-use fixture without replacing the actual keeper's signature or SQLite code.
    fn fixture(offline_seconds: Option<u32>) -> impl Future<Output = Fixture> {
        signed_fixture(offline_seconds, None, Some(1))
    }

    /// Build a real signed policy with the expiry and use limits selected by the test.
    async fn signed_fixture(
        offline_seconds: Option<u32>,
        inactivity_seconds: Option<u32>,
        max_uses: Option<u32>,
    ) -> Fixture {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        let mut auth = Auth::new(pool, "auth.example.test", "https://auth.example.test")
            .await
            .unwrap();
        let now = 1_800_000_000;
        auth.set_test_http_time(now);
        let owner = Uuid::from_u128(20);
        let user = owner.to_string();
        sqlx::query(
            "INSERT INTO users(id,name,owner,recovery_hash,username,display_name)
             VALUES (?,'owner',1,'unused','owner','Owner')",
        )
        .bind(&user)
        .execute(&auth.pool)
        .await
        .unwrap();

        let deployment = DeploymentId([21; 32]);
        let signer = LocalAdminKey::generate(AccountId(*owner.as_bytes())).unwrap();
        let role = RoleKey::generate().unwrap();
        let genesis = GenesisBuilder::new(deployment)
            .admin(signer.record())
            .delegation(role.delegation(Role::Keeper, 0));
        let pin = genesis.pin().unwrap();
        let genesis = genesis.sign(&[&signer], &role).unwrap();
        let storage = infraternal_test_support::SocketTempDir::new("keeper").unwrap();
        let mut keeper = Keeper::create(
            storage.path().join("keeper"),
            &genesis.to_bytes(),
            &pin,
            role,
        )
        .unwrap();
        let policy = PolicyId([22; 16]);
        let secret = Zeroizing::new([23; 32]);
        let bearer = SetupKey::new(
            Uuid::from_bytes(policy.0),
            EnrollmentPin::new(deployment.0, pin.digest.0, &auth.origin()),
            secret.clone(),
        )
        .encode();
        let mut settings: JoinKeySettings = serde_json::from_value(json!({
            "name": "test key", "read_scopes": ["hosts:read"], "max_uses": max_uses,
            "expires_at": null, "inactivity_seconds": inactivity_seconds, "mode": "system",
            "tags": [], "owner": "creator", "offline_seconds": offline_seconds, "reach_all": false
        }))
        .unwrap();
        settings.validate(now).unwrap();
        let setup = SetupPolicy {
            policy_id: policy,
            issuer: signer.record().admin_id,
            not_before: u64::try_from(now).unwrap(),
            not_after: u64::MAX,
            inactivity_seconds: settings.inactivity_seconds,
            initial_deadline: SetupPolicy::deadline_from(
                u64::MAX,
                settings.inactivity_seconds,
                u64::try_from(now).unwrap(),
            ),
            max_uses: max_uses.unwrap_or(0),
            allowed_kinds: MachineKind::Host.mask_bit(),
            allowed_modes: InstallMode::System.mask_bit(),
            tags: vec![],
            settings_digest: settings_binding(
                &hash(&bearer),
                &policy,
                &settings,
                &[],
                u64::try_from(now).unwrap(),
            )
            .unwrap(),
            offline_seconds: offline_seconds.and_then(std::num::NonZeroU32::new),
            secret_commitment: commit(&policy, &SetupSecret::from_bytes(secret)).0,
        };
        let proposal = propose(
            &keeper.view(),
            Operation::IssueSetupPolicy(setup.clone()),
            &signer,
            None,
        )
        .unwrap();
        keeper.order(&proposal.to_bytes(), &Clock(None)).unwrap();
        let mut tx = begin_immediate(&auth.pool).await.unwrap();
        store_api_key(&mut tx, &hash(&bearer), &user, &setup, &settings, now)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        auth.join_keeper = KeeperSlot::holding(JoinKeys::new(keeper));
        Fixture {
            auth,
            bearer,
            policy,
            deployment,
            signer,
            _storage: storage,
        }
    }

    /// Make a claim with a new installation identity and composite possession proof.
    fn machine(fixture: &Fixture, id: u8) -> ClaimRequest {
        let key = RoleKey::generate().unwrap();
        let request = RequestId([id; 16]);
        let record = MachineRecord {
            installation_id: InstallationId([id; 16]),
            // A join key's hosts belong to the admin who issued it.
            owner: fixture.signer.record().account_id,
            identity_key: CompositeKey::from_public(key.secret.public_key()),
            wireguard_key: None,
            kind: MachineKind::Host,
            mode: InstallMode::System,
            execution_uid: None,
            mesh_v4: None,
            mesh_v6: None,
            tags: vec![],
        };
        let statement = claim_statement(&fixture.deployment, &fixture.policy, &request, &record);
        let proof = key.sign(contexts::CLAIM, &statement.0).unwrap();
        ClaimRequest {
            request_id: Uuid::from_bytes(request.0),
            record: B64.encode(record.to_bytes()),
            proof: B64.encode(&proof.0[..]),
            hostname: format!("machine-{id}"),
        }
    }

    /// Read scopes can use the remaining signed window but cannot renew it.
    #[tokio::test]
    async fn idle_join_key_read_does_not_renew_its_policy() {
        let f = Box::pin(signed_fixture(None, Some(100), None)).await;
        let id = hash(&f.bearer);
        f.auth.set_test_http_time(1_800_000_099);
        assert!(
            f.auth
                .api_authorize_key_hash(&id, "hosts:read")
                .await
                .is_ok()
        );
        f.auth.set_test_http_time(1_800_000_100);
        assert!(matches!(
            f.auth.api_authorize_key_hash(&id, "hosts:read").await,
            Err(Error::Denied)
        ));
        assert!(matches!(
            f.auth
                .join_with_api_key(&f.bearer, machine(&f, 1), "127.0.0.1".parse().unwrap())
                .await,
            Err(ClaimRefusal::Denied)
        ));
    }

    /// Recover the signed acceptance time when the local expiry projection is lost.
    #[tokio::test]
    async fn join_key_recovery_projects_the_original_acceptance_time() {
        let f = Box::pin(signed_fixture(None, Some(100), None)).await;
        let id = hash(&f.bearer);
        let source = "127.0.0.1".parse().unwrap();
        f.auth.set_test_http_time(1_800_000_095);
        assert!(
            f.auth
                .join_with_api_key(&f.bearer, machine(&f, 9), source)
                .await
                .is_ok()
        );
        sqlx::query(
            "UPDATE api_keys SET renewed_at=1800000000,expires_at=1800000100 WHERE token_hash=?",
        )
        .bind(&id)
        .execute(&f.auth.pool)
        .await
        .unwrap();
        f.auth.set_test_http_time(1_800_000_110);
        assert!(
            f.auth
                .api_authorize_key_hash(&id, "hosts:read")
                .await
                .is_err()
        );
        f.auth.replay_setup_claims().await.unwrap();
        f.auth.set_test_http_time(1_800_000_194);
        assert!(
            f.auth
                .api_authorize_key_hash(&id, "hosts:read")
                .await
                .is_ok()
        );
        f.auth.set_test_http_time(1_800_000_195);
        assert!(
            f.auth
                .api_authorize_key_hash(&id, "hosts:read")
                .await
                .is_err()
        );
        assert!(matches!(
            f.auth
                .join_with_api_key(&f.bearer, machine(&f, 10), source)
                .await,
            Err(ClaimRefusal::Denied)
        ));
    }

    /// The keeper's signed binding protects the reviewed settings even after creation.
    #[tokio::test]
    async fn a_mismatched_settings_projection_cannot_spend_a_use() {
        let f = Box::pin(fixture(None)).await;
        let key_id = hash(&f.bearer);
        let original: String =
            sqlx::query_scalar("SELECT settings FROM api_join_policies WHERE key_id=?")
                .bind(&key_id)
                .fetch_one(&f.auth.pool)
                .await
                .unwrap();
        sqlx::query("UPDATE api_join_policies SET settings=json_set(settings,'$.reach_all',json('true')) WHERE key_id=?")
            .bind(&key_id)
            .execute(&f.auth.pool)
            .await
            .unwrap();
        let source = "127.0.0.1".parse().unwrap();
        assert!(matches!(
            f.auth
                .join_with_api_key(&f.bearer, machine(&f, 8), source)
                .await,
            Err(ClaimRefusal::Denied)
        ));
        sqlx::query("UPDATE api_join_policies SET settings=? WHERE key_id=?")
            .bind(original)
            .bind(key_id)
            .execute(&f.auth.pool)
            .await
            .unwrap();
        let receipt = f
            .auth
            .join_with_api_key(&f.bearer, machine(&f, 9), source)
            .await
            .ok()
            .unwrap();
        assert_eq!(receipt.generation, 2);
    }

    /// Retrying the winner is idempotent and the other machine cannot spend the last use.
    #[tokio::test]
    async fn two_machines_race_for_the_last_use() {
        let f = Box::pin(fixture(None)).await;
        let source = "127.0.0.1".parse().unwrap();
        let first = machine(&f, 31);
        let second = machine(&f, 32);
        let send = |claim: &ClaimRequest| {
            let machine = ClaimRequest {
                request_id: claim.request_id,
                record: claim.record.clone(),
                proof: claim.proof.clone(),
                hostname: claim.hostname.clone(),
            };
            f.auth.join_with_api_key(&f.bearer, machine, source)
        };
        let (a, b) = tokio::join!(send(&first), send(&second));
        let (winner, loser, receipt) = match (a, b) {
            (Ok(a), Err(ClaimRefusal::Exhausted)) => (&first, &second, a),
            (Err(ClaimRefusal::Exhausted), Ok(b)) => (&second, &first, b),
            _ => panic!("exactly one host must be admitted"),
        };
        let retry = send(winner).await.ok().unwrap();
        assert_eq!(receipt.generation, retry.generation);
        assert_eq!(receipt.change, retry.change);
        assert!(matches!(send(loser).await, Err(ClaimRefusal::Exhausted)));
        let joined: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM api_join_hosts")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!(joined, 1);
        let reports: i64 = sqlx::query_scalar("SELECT joins FROM api_join_inbox")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!(reports, 1);
    }

    /// The real HTTP adapter uses the bearer and trusted peer without an approval or browser cookie.
    #[tokio::test]
    async fn signed_claim_uses_the_machine_join_route() {
        let f = Box::pin(fixture(None)).await;
        let router = crate::runtime::test_auth_admission_router(f.auth.clone());
        let request = Request::post("/auth/machine-join")
            .header(
                header::AUTHORIZATION,
                format!("Bearer {}", f.bearer.as_str()),
            )
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", "192.0.2.4")
            .extension(ConnectInfo(
                "127.0.0.1:8443".parse::<std::net::SocketAddr>().unwrap(),
            ))
            .body(Body::from(serde_json::to_vec(&machine(&f, 40)).unwrap()))
            .unwrap();
        let response = router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let response = axum::body::to_bytes(response.into_body(), 32 * 1024)
            .await
            .unwrap();
        let receipt: ClaimReceipt = serde_json::from_slice(&response).unwrap();
        assert_eq!(receipt.generation, 2);
        let network: String = sqlx::query_scalar("SELECT network FROM api_join_networks")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!(network, "127.0.0.0/24");
    }

    /// An unsynchronized wall clock spends no use and writes no host projection.
    #[tokio::test]
    async fn join_claim_requires_synchronized_time() {
        let f = Box::pin(fixture(None)).await;
        f.auth.set_test_http_time(-1);
        let source = "127.0.0.1".parse().unwrap();
        assert!(matches!(
            f.auth
                .join_with_api_key(&f.bearer, machine(&f, 44), source)
                .await,
            Err(ClaimRefusal::Unavailable)
        ));
        let joined: i64 = sqlx::query_scalar("SELECT count(*) FROM api_join_hosts")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!(joined, 0);
        f.auth.set_test_http_time(1_800_000_000);
        let receipt = f
            .auth
            .join_with_api_key(&f.bearer, machine(&f, 44), source)
            .await
            .ok()
            .unwrap();
        assert_eq!(receipt.generation, 2);
    }

    /// One exact tap and a valid admin proposal close a join key through both authorities.
    #[tokio::test]
    async fn join_key_revoke_requires_its_own_tap_and_orders_the_policy() {
        let f = Box::pin(fixture(None)).await;
        let owner = Uuid::from_u128(20).to_string();
        let key_id = hash(&f.bearer);
        let policy_id = Uuid::from_bytes(f.policy.0);
        let now = 1_800_000_000;
        let token = "join-policy-revoke-session-fixture";
        let token_hash = hash(token);
        let authority = f.auth.join_keeper.get().unwrap();
        let proposal = {
            let keeper = authority.keeper.lock().unwrap();
            propose(
                &keeper.view(),
                Operation::RevokeSetupPolicy(f.policy),
                &f.signer,
                None,
            )
            .unwrap()
            .to_bytes()
        };
        sqlx::query("INSERT INTO sessions(token_hash,user_id,device,expires,fresh,unlocked) VALUES (?,?,'fixture',?,?,1)")
            .bind(&token_hash).bind(&owner).bind(now + 600).bind(now)
            .execute(&f.auth.pool).await.unwrap();
        let actor = || super::super::keys::KeyActor::Session(token_hash.clone());
        let preview = f
            .auth
            .keys_review(&actor(), &owner, &key_id, now)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(preview["join_policy_id"], json!(policy_id));
        assert!(matches!(
            f.auth
                .keys_revoke(actor(), owner.clone(), &key_id, None, now)
                .await,
            Err(Error::FreshRequired)
        ));
        let request = || RevokeJoinKey {
            key_id: key_id.clone(),
            proposal: B64.encode(&proposal),
        };
        assert!(matches!(
            f.auth.revoke_join_key(token, request(), now).await,
            Err(Error::Denied)
        ));

        let set_tap = |policy_id| {
            sqlx::query(concat!(
                "UPDATE sessions SET tap_action=? WHERE token_hash=? AND ",
                crate::auth::primary_address!()
            ))
            .bind(super::super::action_tap::digest(
                &TapAction::RevokeJoinKey {
                    key_id: key_id.clone(),
                    policy_id,
                },
            ))
            .bind(&token_hash)
            .execute(&f.auth.pool)
        };
        set_tap(Uuid::from_u128(77)).await.unwrap();
        assert!(matches!(
            f.auth.revoke_join_key(token, request(), now).await,
            Err(Error::Denied)
        ));
        set_tap(policy_id).await.unwrap();
        let result = f.auth.revoke_join_key(token, request(), now).await.unwrap();
        assert_eq!(result["generation"], json!(2));
        assert!(
            authority
                .keeper
                .lock()
                .unwrap()
                .view()
                .policy(&f.policy)
                .is_none()
        );
        let row: (bool, bool) = sqlx::query_as(concat!("SELECT k.dead,s.tap_spent FROM api_keys k,sessions s WHERE k.token_hash=? AND s.token_hash=? AND ", crate::auth::primary_address!("s")))
            .bind(&key_id).bind(&token_hash).fetch_one(&f.auth.pool).await.unwrap();
        assert_eq!(row, (true, true));
        assert!(matches!(
            f.auth
                .join_with_api_key(&f.bearer, machine(&f, 69), "127.0.0.1".parse().unwrap())
                .await,
            Err(ClaimRefusal::Denied)
        ));
    }

    /// A committed admission survives a failed app transaction and revocation before retry.
    #[tokio::test]
    async fn replay_recovers_an_admission_after_projection_rollback_and_revocation() {
        let f = Box::pin(fixture(None)).await;
        sqlx::query(
            "CREATE TRIGGER test_failed_projection BEFORE INSERT ON api_join_hosts
             BEGIN SELECT RAISE(ABORT,'fixture'); END",
        )
        .execute(&f.auth.pool)
        .await
        .unwrap();
        let source = "127.0.0.1".parse().unwrap();
        assert!(matches!(
            f.auth
                .join_with_api_key(&f.bearer, machine(&f, 46), source)
                .await,
            Err(ClaimRefusal::Unavailable)
        ));
        assert_eq!(
            f.auth
                .join_keeper
                .get()
                .unwrap()
                .keeper
                .lock()
                .unwrap()
                .head()
                .generation,
            2
        );
        sqlx::query("DROP TRIGGER test_failed_projection")
            .execute(&f.auth.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE api_keys SET dead=1 WHERE token_hash=?")
            .bind(hash(&f.bearer))
            .execute(&f.auth.pool)
            .await
            .unwrap();
        f.auth.replay_setup_claims().await.unwrap();
        f.auth.replay_setup_claims().await.unwrap();
        let projected: i64 =
            sqlx::query_scalar("SELECT use_number FROM api_join_hosts WHERE host_id=?")
                .bind([46_u8; 16].as_slice())
                .fetch_one(&f.auth.pool)
                .await
                .unwrap();
        let reported: i64 = sqlx::query_scalar("SELECT joins FROM api_join_inbox")
            .fetch_one(&f.auth.pool)
            .await
            .unwrap();
        assert_eq!((projected, reported), (1, 1));
    }

    /// A trusted time sample that advances without waiting out a real offline period.
    struct PresenceClock {
        /// Wall time of the observation.
        wall: u64,
        /// Monotonic time of the observation.
        elapsed: Instant,
    }

    impl TrustedClock for PresenceClock {
        fn now(&self) -> Option<u64> {
            Some(self.wall)
        }

        fn monotonic_now(&self) -> Instant {
            self.elapsed
        }
    }

    /// Replay a real signed removal once into the owner's Inbox, even with the key deleted.
    #[tokio::test]
    async fn committed_offline_removal_reaches_the_owner_inbox() {
        let f = Box::pin(fixture(Some(600))).await;
        let id = InstallationId([45; 16]);
        let source = "127.0.0.1".parse().unwrap();
        f.auth
            .join_with_api_key(&f.bearer, machine(&f, 45), source)
            .await
            .ok()
            .unwrap();
        let keys = f.auth.join_keeper.get().unwrap();
        let start = Instant::now();
        let offline = PresenceClock {
            wall: 1_800_000_001,
            elapsed: start,
        };
        let deadline = PresenceClock {
            wall: offline.wall + 600,
            elapsed: start + Duration::from_mins(10),
        };
        let removal = {
            let mut keeper = keys.keeper.lock().unwrap();
            keeper.observe_setup_offline(id, &offline).unwrap();
            keeper
                .remove_offline_setup_machine(f.policy, id, &deadline)
                .unwrap()
        };

        sqlx::query("DELETE FROM api_keys WHERE token_hash=?")
            .bind(hash(&f.bearer))
            .execute(&f.auth.pool)
            .await
            .unwrap();
        f.auth.project_setup_removals(keys).await.unwrap();
        f.auth.project_setup_removals(keys).await.unwrap();

        let mut tx = begin_immediate(&f.auth.pool).await.unwrap();
        let owner = Uuid::from_u128(20).to_string();
        let generation = i64::try_from(removal.generation).unwrap();
        let now = i64::try_from(deadline.wall).unwrap();
        let items = join_key_inbox::unread_removals(&mut tx, &owner)
            .await
            .unwrap();
        assert_eq!(items.len(), 1);
        let item = serde_json::to_value(&items[0]).unwrap();
        assert_eq!(item["generation"], json!(generation));
        assert_eq!(
            item["host_id"],
            json!(Uuid::from_bytes(id.0).simple().to_string())
        );
        assert_eq!(item["offline_since"], json!(offline.wall));
        assert_eq!(item["removed_at"], json!(deadline.wall));
        assert!(
            join_key_inbox::unread_removals(&mut tx, "other")
                .await
                .unwrap()
                .is_empty()
        );
        assert!(
            !join_key_inbox::dismiss_removal(&mut tx, "other", generation, now)
                .await
                .unwrap()
        );
        assert!(
            join_key_inbox::dismiss_removal(&mut tx, &owner, generation, now)
                .await
                .unwrap()
        );
        assert!(
            join_key_inbox::unread_removals(&mut tx, &owner)
                .await
                .unwrap()
                .is_empty()
        );
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM api_join_removals")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        assert_eq!(count, 1, "dismissing keeps the removal log");
        tx.commit().await.unwrap();

        // Rebuild the log with no live policy creator. No other account becomes its recipient.
        sqlx::query("DELETE FROM api_join_removals")
            .execute(&f.auth.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE users SET owner=0 WHERE id=?")
            .bind(&owner)
            .execute(&f.auth.pool)
            .await
            .unwrap();
        f.auth.project_setup_removals(keys).await.unwrap();
        let recipient: Option<String> =
            sqlx::query_scalar("SELECT owner_id FROM api_join_removals")
                .fetch_one(&f.auth.pool)
                .await
                .unwrap();
        assert_eq!(recipient, None);
    }
}
