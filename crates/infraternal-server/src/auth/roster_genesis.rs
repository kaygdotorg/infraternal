//! The production genesis ceremony on the server, and the per-passkey wraps of each person's
//! roster signer seed (#801 U5, D449, D491; owner Q5 (c), Q-U5KEY, K1, G6).
//!
//! # Genesis
//!
//! A deployment gets its signed roster in the owner's setup ceremony: the account the setup
//! registration made, still pending (`setup.rs`), signs it right after its passkey is made, and
//! the finish makes that account the owner and spends the setup token in the same transaction
//! (D26 as amended by kayg on 2026-12-12). A signed-in owner or admin may also start and finish
//! one, for a deliberate re-genesis (owner R1 (a)); no page signs one at an ordinary sign-in. The
//! path is silent (owner G6: no review screen):
//!
//! 1. `roster-genesis-start`: for the pending setup account or an admin, the server takes the deployment ID and
//!    keeper key, asks only its own host for that host's record and possession proof, and reads
//!    that host's roles ([`GenesisInventory`]). It answers the encoded [`GenesisOffer`]. No
//!    remote host is asked or offered: every host that predates the roster re-joins by link
//!    (join link §9, owner answer (b)).
//!
//!    The deployment ID and keeper key are drawn once and kept in the database
//!    (`roster_genesis_deployment`) until genesis finishes, so every retry, even after a
//!    restart, offers the same deployment and keeper and the server host signs the same proof
//!    again. Nothing needs this since r7 dropped the host lock, but it keeps retries
//!    idempotent. A deliberate re-genesis (owner R1 (a), `infraternal server roster
//!    regenesis`) drops the row, so it gets a new deployment.
//!
//!    One start is pending at a time, in memory, for [`PENDING_LIFETIME`] seconds. A second
//!    start while it is live, by anyone, answers `busy` with `retry_after` and never replaces
//!    it; a restart drops it.
//! 2. The device keeps only the server's own host, checks its proof, adds a fresh admin record
//!    and signs (`infraternal_roster::ceremony::sign_offer`, in the browser-peer wasm).
//! 3. `roster-genesis-finish`: the server checks the signed genesis names exactly the pending
//!    keeper and exactly one admin, the caller's own account, and countersigns. Then, in one
//!    writer transaction, it records the genesis rows and, for the setup account, checks its
//!    setup token is still live, spends it and makes the account the owner (`setup.rs`
//!    `finish_setup_tx`). It creates the keeper folder while that transaction is open and commits
//!    only once the folder exists; a failed commit, or a `Keeper::create` that failed part way,
//!    removes the new folder again, so a failure leaves no keeper, no owner and the token
//!    unspent. A process killed between the folder and the commit cannot clean up; while no
//!    account is the owner, the next server start and the next genesis start move such a folder
//!    aside (`set_aside_unowned_keeper`), so setup never sticks on it. The keeper is installed for every later
//!    request, host link and roster page, with no restart.
//!
//!    The keeper defends itself against a second genesis: `Keeper::create` refuses a folder
//!    that already holds one, and the finish refuses once a keeper is installed. Only the
//!    explicit `infraternal server roster regenesis` moves the folder aside.
//!
//! The server signs nothing for the admin. A genesis it altered fails the admin signature,
//! and one it invented has no admin signature at all.
//!
//! # Signer seed wraps
//!
//! Each person has one random 64-byte composite signing seed (Q5 (c)). Each of their passkeys
//! wraps it once, on the device, under a key derived from that passkey's PRF output for the
//! signer's own input (`infraternal_roster::ceremony::SIGNER_PRF_LABEL`), which only a ceremony
//! asks for, never a routine sign-in (#926 P2-1). The server keeps the wraps in `wraps` (kind
//! `roster_signer`, key = the passkey's credential ID) and can open none of them; it never chooses
//! the salt. A wrap is written once per passkey and never replaced: a device that finds one uses it,
//! so two devices can never leave two different seeds behind. Removing the account, a recovery
//! reset (owner R1 (a): re-pair) and a server move drop the wraps with the other envelopes.
//!
//! Sealed form: `salt [32] | nonce [12] | AES-256-GCM(seed [64]) | tag [16]`, 124 bytes, with
//! `HKDF-SHA-256(PRF output, salt, info)` as the key and
//! `"infraternal/roster/signer-wrap/v2|" + user ID + "|" + credential ID` as both the HKDF info
//! and the AES-GCM additional data, so a wrap moved to another passkey or account never opens. The
//! same salt enters the PRF input; the size is unchanged from v1.

use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, OnceLock},
};

use infraternal_roster::{
    AccountId, DelegationId, DeploymentId, Role, RoleKey,
    ceremony::{GenesisOffer, countersign_genesis},
    cutover::{GenesisRoles, InventoryEntry},
    keeper::{Keeper, KeeperError},
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::join_keys::JoinKeys;
use super::{Auth, B64, Engine, Error, Result, hash, require_live_session_tx};

/// The `wraps` kind of a roster signer seed wrap. The device looks for this kind at sign-in.
pub(super) const SIGNER_KIND: &str = "roster_signer";

/// Exact size of a sealed signer seed: salt, nonce, the 64-byte seed and the tag.
const SEALED_SIGNER_BYTES: usize = 32 + 12 + 64 + 16;

/// Longest credential ID accepted as a wrap key, in base64url characters (1,023 bytes raw, the
/// WebAuthn maximum).
const MAX_KEY_ID_CHARS: usize = 1_364;

/// How long a started genesis waits for its finish, in seconds.
pub(super) const PENDING_LIFETIME: i64 = 120;

/// Today's hosts and roles, gathered for a genesis offer.
#[derive(Default)]
pub(crate) struct Collected {
    /// The server host's record and possession proof, exactly as its infraternal agent signed
    /// them (join link §9 (b): no remote host).
    pub inventory: Vec<InventoryEntry>,
    /// The role tags genesis gives the server host: today's roles (G6), never `secrets` (#1134).
    pub roles: GenesisRoles,
    /// Whether the server host's infraternal agent cleared its anchor and roster
    /// (`roster.genesis_reset`) when the collect asked for it.
    pub server_host_reset: bool,
}

/// A boxed [`GenesisInventory::collect`] future.
pub(crate) type CollectFuture<'a> = Pin<Box<dyn Future<Output = Collected> + Send + 'a>>;

/// Where a genesis offer's host and roles come from. The server installs the real one at start
/// (`crate::genesis_inventory`); tests stand in for hosts with their own.
pub(crate) trait GenesisInventory: Send + Sync {
    /// Ask the server host's own infraternal agent, and no remote host (join link §9 (b)), for
    /// its record and possession proof for `deployment`, and read its role assignments today.
    /// Without an answer in time the start is refused (K1).
    ///
    /// `host_owner` is the account the record binds the server's host to, as the start chose it
    /// ([`Auth::genesis_host_owner`]). The source passes it on and looks no account up itself.
    ///
    /// With `reset_server_host`, the server host's own infraternal agent is first told to drop
    /// its anchor and roster (`roster.genesis_reset`): only for a deliberate re-genesis
    /// (owner R1 (a), `infraternal server roster regenesis`), never for a retry.
    fn collect(
        &self,
        deployment: DeploymentId,
        host_owner: AccountId,
        reset_server_host: bool,
    ) -> CollectFuture<'_>;

    /// Offer the committed genesis to the server host over its inherited socket.
    #[cfg(target_os = "linux")]
    fn admit_genesis(
        &self,
        _feed: super::RosterFeed,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async {})
    }
}

/// A started genesis waiting for the admin's signature.
struct Pending {
    /// The admin who started it; only they may finish it.
    user: String,
    /// The deployment offered.
    deployment: DeploymentId,
    /// The keeper key offered. Becomes the keeper's key on finish.
    keeper: Box<RoleKey>,
    /// The account this start bound the server's host to ([`Auth::genesis_host_owner`]). The
    /// finish refuses a genesis whose hosts name anyone else: an offer kept from an earlier
    /// start (a setup account the token's rotation removed, say) carries the same deployment
    /// and keeper but a host proved for that other account.
    host_owner: AccountId,
    /// When the offer lapses.
    expires: i64,
}

/// One offer or finish at a time, including the keeper's blocking creation.
#[derive(Default)]
enum Slot {
    /// No ceremony is using the slot.
    #[default]
    Empty,
    /// Waiting for the offering admin to return their signature.
    Pending(Box<Pending>),
    /// Consumed the offer and is installing the keeper.
    Finishing,
}

/// The genesis ceremony's server state, shared by every clone of `Auth`.
#[derive(Default)]
pub(crate) struct GenesisCeremony {
    /// Where offers get their hosts and roles; installed once at start.
    inventory: OnceLock<Arc<dyn GenesisInventory>>,
    /// At most one started genesis. The lock also keeps two starts from collecting at once.
    pending: tokio::sync::Mutex<Slot>,
}

/// The `roster-genesis-finish` request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GenesisFinish {
    /// Base64url of the signed part and the admin signature
    /// (`AdminSignedGenesis::bytes`).
    pub signed: String,
}

/// The `roster-signer-save` request.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignerSave {
    /// The credential ID (base64url) of the passkey whose PRF wrapped the seed.
    pub key_id: String,
    /// Base64url of the sealed seed (module docs).
    pub sealed: String,
    /// Base64url of the seed's composite public key (1,984 bytes), as the roster records an
    /// admin key. Every signer wrap of one account must carry the same key: one person, one
    /// seed (JSIGNER r6 review P3-E). The server cannot open the sealed seed, so it cannot prove
    /// the key belongs to it; it keeps the account to one key, and a page that sends another
    /// key than its seed's only locks itself out of its own wraps.
    pub signer_public: String,
}

/// The roster account ID of a user: the 16 bytes of its UUID.
fn account_of(user: &str) -> Result<AccountId> {
    uuid::Uuid::parse_str(user)
        .map(|id| AccountId(*id.as_bytes()))
        .map_err(|_| Error::Invalid)
}

#[allow(clippy::missing_errors_doc)]
impl Auth {
    /// Install where genesis offers get their hosts and roles. Only the first call counts.
    pub(crate) fn set_genesis_inventory(&self, inventory: Arc<dyn GenesisInventory>) {
        let _ = self.genesis.inventory.set(inventory);
    }

    /// The deployment ID and keeper key every genesis attempt offers: drawn by the first start,
    /// then kept in `roster_genesis_deployment` for every retry and across restarts, and dropped
    /// when genesis finishes. Every retry then asks the server host to sign the same statement
    /// again, so no retry depends on how its agent treats a second deployment. Join link r7
    /// dropped the host lock that first required this; it is kept because it is cheap and keeps
    /// retries idempotent.
    ///
    /// The keeper's seed waits here, in the server database, only until the finish moves it into
    /// the keeper folder; the server holds the keeper key either way (D491).
    ///
    /// The third value says whether this start must reset the server host first: an operator
    /// marked a deliberate re-genesis (`roster_regenesis_requested`) and no start has reset it
    /// yet. A retry after a successful reset gets `false`.
    async fn genesis_identity(&self, now: i64) -> Result<(DeploymentId, Box<RoleKey>, bool)> {
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        let kept: Option<(Vec<u8>, Vec<u8>, Vec<u8>)> = sqlx::query_as(
            "SELECT deployment,keeper_delegation,keeper_seed FROM roster_genesis_deployment
              WHERE singleton=1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let (deployment, keeper) = if let Some((deployment, delegation, seed)) = kept {
            let seed = Zeroizing::new(seed);
            let deployment = DeploymentId(
                deployment
                    .try_into()
                    .map_err(|_| Error::RemoteUnavailable)?,
            );
            let seed = Zeroizing::new(
                seed.as_slice()
                    .try_into()
                    .map_err(|_| Error::RemoteUnavailable)?,
            );
            let keeper = Box::new(RoleKey {
                delegation_id: DelegationId(
                    delegation
                        .try_into()
                        .map_err(|_| Error::RemoteUnavailable)?,
                ),
                secret: infraternal_sig::SecretKey::from_seed_bytes(seed),
            });
            (deployment, keeper)
        } else {
            let deployment = DeploymentId::random().map_err(|_| Error::RemoteUnavailable)?;
            let keeper = Box::new(RoleKey::generate().map_err(|_| Error::RemoteUnavailable)?);
            sqlx::query(
                "INSERT INTO roster_genesis_deployment
                     (singleton,deployment,keeper_delegation,keeper_seed,chosen_at)
                 VALUES(1,?,?,?,?)",
            )
            .bind(deployment.0.as_slice())
            .bind(keeper.delegation_id.0.as_slice())
            .bind(keeper.secret.seed_bytes().as_slice())
            .bind(now)
            .execute(&mut *tx)
            .await?;
            (deployment, keeper)
        };
        let reset: Option<i64> = sqlx::query_scalar(
            "SELECT reset_done FROM roster_regenesis_requested WHERE singleton=1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((deployment, keeper, reset == Some(0)))
    }

    /// Start a genesis for a signed-in admin (module docs, step 1).
    ///
    /// Answers `{"state":"exists"}` when the deployment already has a roster,
    /// `{"state":"unavailable"}` on a server without a keeper folder,
    /// `{"state":"busy","retry_after":<seconds>}` while another start is pending (it is never
    /// replaced; a restart drops it), and otherwise `{"state":"needed","offer":<base64url>}`.
    pub(super) async fn roster_genesis_start(&self, token: &str, now: i64) -> Result<Value> {
        let session = self.setup_caller(token, now).await?;
        if !session.may_sign_genesis {
            return Err(Error::Denied);
        }
        let caller = account_of(&session.user_id)?;
        let mut pending = self.genesis.pending.lock().await;
        if matches!(*pending, Slot::Finishing) {
            return Ok(json!({ "state": "busy", "retry_after": 1 }));
        }
        if self.join_keeper.get().is_some() {
            return Ok(json!({ "state": "exists" }));
        }
        if self.join_keeper.dir().is_none() {
            return Ok(json!({ "state": "unavailable" }));
        }
        // One start at a time, never replaced, not even by the admin who made it: a device
        // that lost its offer (a page reload) waits for it to lapse and tries once more.
        if let Slot::Pending(live) = &*pending
            && live.expires >= now
        {
            let retry_after = live.expires.saturating_sub(now).saturating_add(1);
            return Ok(json!({ "state": "busy", "retry_after": retry_after }));
        }
        if let Some(dir) = self.join_keeper.dir() {
            self.set_aside_unowned_keeper(dir, now).await?;
        }
        let (deployment, keeper, reset) = self.genesis_identity(now).await?;
        let host_owner = self.genesis_host_owner(session.pending, caller).await?;
        let collected = match self.genesis.inventory.get() {
            Some(inventory) => inventory.collect(deployment, host_owner, reset).await,
            None => Collected::default(),
        };
        if reset && collected.server_host_reset {
            // Recorded before any refusal below: the host is reset, retries must not repeat it.
            sqlx::query("UPDATE roster_regenesis_requested SET reset_done=1 WHERE singleton=1")
                .execute(&self.pool)
                .await?;
        } else if reset {
            tracing::warn!("Roster re-genesis waits: the server's host did not reset its roster");
            return Err(Error::RemoteUnavailable);
        }
        // K1: genesis needs the server host's own infraternal agent (its record carries the
        // server's host and the relay role), so a genesis without it is refused here, loudly, and the setup's next attempt tries again. The
        // refusal has its own error (still a 503) so the owner page can say what it waits for.
        if collected.roles.server_host.is_none() {
            tracing::warn!(
                "Roster genesis waits: the server's host did not answer with its record"
            );
            return Err(Error::ServerHostSilent);
        }
        let offer = GenesisOffer {
            deployment,
            keeper: keeper.delegation(Role::Keeper, 1),
            inventory: collected.inventory,
            roles: collected.roles,
        };
        let offer = B64.encode(offer.to_bytes());
        *pending = Slot::Pending(Box::new(Pending {
            user: session.user_id,
            deployment,
            keeper,
            host_owner,
            expires: now.saturating_add(PENDING_LIFETIME),
        }));
        Ok(json!({ "state": "needed", "offer": offer }))
    }

    /// The account a genesis start binds the server's host to (its record's owner, which the
    /// host's own proof covers). During the setup it is the calling pending setup account itself:
    /// no owner exists yet (D26 as amended on 2026-12-12), and that genesis' finish makes this
    /// very account the owner in the same transaction. A second pending session, or any other,
    /// can only name itself here, never another account. A signed-in caller binds it to the
    /// server's owner, as before the pending setup: an admin who is not the owner may start a
    /// genesis, but the server's host stays the owner's. With no owner (a signed-in start on a
    /// server whose owner is gone) the start is refused.
    ///
    /// jsetup8y (#801, evidence `JSETUP/evidence-r8ext-900e35c770`) found the setup stuck at
    /// "Finishing server setup…": the inventory looked the owner up itself, found none while the
    /// setup was pending, never asked the host, and every start answered 503.
    pub(super) async fn genesis_host_owner(
        &self,
        pending: bool,
        caller: AccountId,
    ) -> Result<AccountId> {
        if pending {
            return Ok(caller);
        }
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT id FROM users WHERE owner=1 AND removed_at IS NULL ORDER BY rowid LIMIT 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        account_of(&owner.ok_or(Error::Denied)?)
    }

    /// Finish the caller's started genesis (module docs, step 3) and install its keeper.
    ///
    /// Answers the new roster's `deployment` and genesis `digest` (base64url). Refused with
    /// [`Error::Denied`] for anyone but the admin who started it, after the offer lapsed, or once
    /// the deployment has a roster; [`Error::Invalid`] for a genesis that does not name exactly
    /// the offered keeper and one admin of the caller's account; [`Error::SetupUnfinished`] for
    /// the setup account once its setup token is gone or expired.
    pub(super) async fn roster_genesis_finish(
        &self,
        token: &str,
        finish: GenesisFinish,
        now: i64,
    ) -> Result<Value> {
        let signed = B64.decode(&finish.signed).map_err(|_| Error::Invalid)?;
        let session = self.setup_caller(token, now).await?;
        if !session.may_sign_genesis {
            return Err(Error::Denied);
        }
        let setup = session.pending;
        let account = account_of(&session.user_id)?;
        let dir = self
            .join_keeper
            .dir()
            .cloned()
            .ok_or(Error::RemoteUnavailable)?;
        let pending = {
            let mut slot = self.genesis.pending.lock().await;
            match std::mem::replace(&mut *slot, Slot::Finishing) {
                Slot::Pending(pending)
                    if pending.user == session.user_id && pending.expires >= now =>
                {
                    *pending
                }
                other => {
                    *slot = other;
                    return Err(Error::Denied);
                }
            }
        };
        // The worker owns the finish and its slot even if the HTTP request goes
        // away. A detached blocking create could still publish the keeper.
        let auth = self.clone();
        tokio::spawn(async move {
            let result = auth
                .finish_started_genesis(pending, dir, signed, account, setup, now)
                .await;
            *auth.genesis.pending.lock().await = Slot::Empty;
            result
        })
        .await
        .map_err(|_| Error::RemoteUnavailable)?
    }

    /// Move the keeper folder `dir` aside when no account is the owner (#801 JSETUP review
    /// P2-1, orch ruling 2026-12-12).
    ///
    /// Only the setup finish makes the owner and the first keeper, in one commit, so with no
    /// owner no keeper folder can be one a committed genesis speaks for: it is what a crash
    /// between writing the folder and the commit left, and it would answer every later setup
    /// with "exists" and refuse its genesis. It goes to `<dir>.unfinished-<Unix second>`, never
    /// deleted, under the keeper's own folder lock, so a keeper a finish is creating right now
    /// (or one that serves) is never moved: that answers `Busy` and is left alone. With an
    /// owner nothing is moved and `Keeper::create` keeps refusing a second genesis.
    ///
    /// # Errors
    ///
    /// A database error; a folder that cannot be moved is logged and left.
    pub(super) async fn set_aside_unowned_keeper(
        &self,
        dir: &std::path::Path,
        now: i64,
    ) -> Result<()> {
        let owned: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE owner=1)")
            .fetch_one(&self.pool)
            .await?;
        let Some(name) = dir.file_name().filter(|_| !owned) else {
            return Ok(());
        };
        let mut aside_name = name.to_owned();
        aside_name.push(format!(".unfinished-{now}"));
        let aside = dir.with_file_name(aside_name);
        let folder = dir.to_owned();
        let moved = tokio::task::spawn_blocking(move || Keeper::set_aside(&folder, &aside))
            .await
            .map_err(|_| Error::RemoteUnavailable)?;
        match moved {
            Ok(true) => tracing::warn!(
                "Moved aside a roster keeper folder no owner account speaks for: a setup stopped before it finished"
            ),
            Ok(false) | Err(KeeperError::Busy) => {}
            Err(_) => tracing::warn!(
                "Could not move aside a roster keeper folder no owner account speaks for"
            ),
        }
        Ok(())
    }

    /// Validate and install the keeper while the ceremony holds the finish slot (module docs,
    /// step 3). With `setup`, the caller is the pending setup account: the same transaction that
    /// records the genesis spends the setup token and makes it the owner.
    async fn finish_started_genesis(
        &self,
        pending: Pending,
        dir: std::path::PathBuf,
        signed: Vec<u8>,
        account: AccountId,
        setup: bool,
        now: i64,
    ) -> Result<Value> {
        if self.join_keeper.get().is_some() {
            return Err(Error::Denied);
        }
        // Countersign and check first: pure work, nothing written yet.
        let deployment = pending.deployment;
        let keeper_key = pending.keeper;
        let host_owner = pending.host_owner;
        let (countersigned, keeper_key, admin_key) = tokio::task::spawn_blocking(move || {
            let countersigned =
                countersign_genesis(&signed, &keeper_key).map_err(|_| Error::Invalid)?;
            let (only_caller, admin_key) = {
                let mut admins = countersigned.state.admins();
                let first = admins.next();
                let only = first.is_some_and(|record| record.account_id == account)
                    && admins.next().is_none();
                (only, first.map(|record| B64.encode(&record.key.0[..])))
            };
            // The hosts must be bound to the account this start asked the server's host for,
            // not to one an older offer named (see `Pending::host_owner`).
            let hosts_bound = countersigned
                .state
                .machines()
                .all(|record| record.owner == host_owner);
            if !only_caller || !hosts_bound || countersigned.pin.deployment != deployment {
                return Err(Error::Invalid);
            }
            Ok((countersigned, keeper_key, admin_key.unwrap_or_default()))
        })
        .await
        .map_err(|_| Error::RemoteUnavailable)??;
        let pin = countersigned.pin;
        let joined: Vec<[u8; 16]> = countersigned
            .state
            .machines()
            .map(|record| record.installation_id.0)
            .collect();

        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        if setup {
            // The setup finishes here, or not at all (D26 as amended by kayg on 2026-12-12).
            super::setup::finish_setup_tx(&mut tx, &pending.user, &admin_key, now).await?;
        } else {
            // Authority is read again here, under the writer, not taken from the session read.
            let admin: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM users WHERE id=? AND (owner=1 OR admin=1) AND removed_at IS NULL)",
            )
            .bind(&pending.user)
            .fetch_one(&mut *tx)
            .await?;
            if !admin {
                return Err(Error::Denied);
            }
        }
        // Every host in genesis gets the same "<host> joined" note a later join sends.
        super::roster_joined::record(
            &mut tx,
            &joined,
            0,
            super::roster_joined::JoinSource::Genesis,
            now,
        )
        .await?;
        // The ID served its retries. A later genesis is a deliberate re-genesis (owner R1 (a))
        // and draws a new one; remote hosts come back by a link re-join (join link §9).
        crate::roster_regenesis::clear_genesis_state(&mut tx).await?;

        // The keeper folder is made while the transaction holds the writer, and the transaction
        // commits only once the folder exists. `Keeper::create` refuses a folder that already
        // holds a keeper: the keeper's own defence against a second genesis.
        let folder = dir.clone();
        let genesis = countersigned.genesis;
        let keeper = tokio::task::spawn_blocking(move || {
            // A folder this call makes is this call's to take back: `create` can fail after
            // writing part of it (the key file, say, on a full disk), and that part would
            // refuse every later genesis. A folder that was there is never touched here.
            let existed = folder.try_exists()?;
            let created = Keeper::create(&folder, &genesis, &pin, *keeper_key);
            if created.is_err() && !existed && std::fs::remove_dir_all(&folder).is_err() {
                tracing::warn!("Could not remove the keeper folder a failed genesis left");
            }
            created
        })
        .await
        .map_err(|_| Error::RemoteUnavailable)?
        .map_err(|_| Error::RemoteUnavailable)?;
        #[cfg(test)]
        if crash::armed() {
            // A process killed here: the folder stays, the transaction never commits, and the
            // folder lock goes with the process.
            drop(keeper);
            drop(tx);
            return Err(Error::RemoteUnavailable);
        }
        if let Err(error) = tx.commit().await {
            // Nothing committed: take the new keeper back off the disk, so a retry can make it
            // again and the server never holds a roster whose admin is not an account.
            drop(keeper);
            if std::fs::remove_dir_all(&dir).is_err() {
                tracing::warn!(
                    "Could not remove the keeper of a roster genesis that did not commit"
                );
            }
            return Err(error.into());
        }
        if !self.join_keeper.install(JoinKeys::new(keeper)) {
            // Unreachable while `Keeper::create` refuses a folder already in use; kept so a
            // second keeper is never silently dropped.
            return Err(Error::Conflict);
        }
        if setup {
            tracing::info!("Server setup finished: the owner and the roster genesis exist");
            self.setup_consumed.send_replace(());
        } else {
            tracing::info!("Roster genesis created by the account's admin");
        }
        #[cfg(target_os = "linux")]
        if let (Some(inventory), Some(feed)) = (self.genesis.inventory.get(), self.roster_feed()) {
            inventory.admit_genesis(feed).await;
        }
        Ok(json!({
            "deployment": B64.encode(pin.deployment.0),
            "digest": B64.encode(pin.digest.0),
        }))
    }

    /// Keep one passkey's wrap of the caller's roster signer seed (module docs).
    ///
    /// Answers `{"saved":true}` for a new wrap and `{"saved":false}` when that passkey already
    /// has one, which is never replaced. Refused for a passkey of another account.
    pub(super) async fn save_roster_signer(
        &self,
        token: &str,
        save: SignerSave,
        now: i64,
    ) -> Result<Value> {
        let decoded = B64.decode(&save.sealed).map_err(|_| Error::Invalid)?;
        if decoded.len() != SEALED_SIGNER_BYTES || B64.encode(&decoded) != save.sealed {
            return Err(Error::Invalid);
        }
        if save.key_id.is_empty() || save.key_id.len() > MAX_KEY_ID_CHARS {
            return Err(Error::Invalid);
        }
        let public = B64
            .decode(&save.signer_public)
            .map_err(|_| Error::Invalid)?;
        let public: &[u8; infraternal_sig::PUBLIC_KEY_BYTES] =
            public.as_slice().try_into().map_err(|_| Error::Invalid)?;
        if B64.encode(public) != save.signer_public
            || infraternal_sig::PublicKey::from_bytes(public).is_err()
        {
            return Err(Error::Invalid);
        }
        // The setup account saves its first wrap before its setup finishes (`setup.rs`).
        let session = self.setup_caller(token, now).await?;
        let mut tx = infraternal_plugin_api::storage::begin_immediate(&self.pool).await?;
        // A logout, removal, recovery reset or (for the setup account) a replacement
        // registration or new setup token that committed first refuses the write.
        if session.pending {
            super::setup::require_live_setup_tx(&mut tx, &hash(token), &session.user_id, now)
                .await?;
        } else {
            require_live_session_tx(&mut tx, &hash(token), &session.user_id, now).await?;
        }
        let owned: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM passkeys WHERE id=? AND user_id=?)")
                .bind(&save.key_id)
                .bind(&session.user_id)
                .fetch_one(&mut *tx)
                .await?;
        if !owned {
            return Err(Error::Denied);
        }
        // One seed per account (JSIGNER r6 review P3-E): a wrap of another seed is refused, in
        // this same write lock, so two tabs pressing with different passkeys, or a save that
        // commits after the page gave up on it, can never leave the account with two seeds. A
        // wrap of the same seed for another passkey (D510) carries the same key and is kept. A
        // stored wrap without a key (none is written that way) counts as another seed.
        let stored: Vec<String> =
            sqlx::query_scalar("SELECT blob FROM wraps WHERE user_id=? AND kind=?")
                .bind(&session.user_id)
                .bind(SIGNER_KIND)
                .fetch_all(&mut *tx)
                .await?;
        let other_seed = stored.iter().any(|blob| {
            serde_json::from_str::<Value>(blob)
                .ok()
                .and_then(|wrap| wrap.get("signer_public")?.as_str().map(str::to_owned))
                .is_none_or(|key| key != save.signer_public)
        });
        if other_seed {
            return Err(Error::SignerMismatch);
        }
        let saved = sqlx::query(
            "INSERT INTO wraps(user_id,kind,key_id,blob) VALUES (?,?,?,?)
             ON CONFLICT(user_id,kind,key_id) DO NOTHING",
        )
        .bind(&session.user_id)
        .bind(SIGNER_KIND)
        .bind(&save.key_id)
        .bind(json!({ "sealed": save.sealed, "signer_public": save.signer_public }).to_string())
        .execute(&mut *tx)
        .await?
        .rows_affected()
            == 1;
        tx.commit().await?;
        Ok(json!({ "saved": saved }))
    }
}

/// Genesis ceremony and signer wrap tests.
#[cfg(test)]
#[path = "roster_genesis_tests.rs"]
mod tests;

/// A fault-injection point for the genesis finish, compiled only into this crate's own unit
/// tests (`cfg(test)`), so no build a person runs can contain it. (The test-only genesis helper
/// needs a `compile_error!` guard because it is a cargo feature another crate can switch on;
/// this is not a feature at all.) Arming it makes the next finish on this thread stop as a
/// killed process would: after the keeper folder is written and before the transaction commits
/// (#801 JSETUP review P2-1). `#[tokio::test]` runs one thread, so the flag never reaches
/// another test.
#[cfg(test)]
pub(super) mod crash {
    use std::cell::Cell;

    thread_local! {
        /// Whether the next finish on this thread stops before its commit.
        static ARMED: Cell<bool> = const { Cell::new(false) };
    }

    /// Make the next genesis finish on this thread stop before its commit.
    pub(in crate::auth) fn arm() {
        ARMED.with(|armed| armed.set(true));
    }

    /// Whether to stop now; disarms, so only one finish stops.
    pub(super) fn armed() -> bool {
        ARMED.with(|armed| armed.replace(false))
    }
}
