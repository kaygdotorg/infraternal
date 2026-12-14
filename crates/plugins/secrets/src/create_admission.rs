//! Admitting vault creates: `secrets.vault.owner_create`, its admissions and the spent set (#830, D434, D491).
//!
//! A Secrets host must not hold a staging slot for a new vault, or commit one, on the word of the
//! server or of any caller on the link (D491). Before chunk 0 of every create a device sends
//! `secrets.vault.owner_create` with a statement signed by the account's create key; the spec is
//! `contracts/secrets-create.md` (sections 5, 6, 9 and 10). This module is the host side of it:
//!
//! - **The checks, in the contract's order** ([`SecretsAgentPlugin::admit_create`]): the role is
//!   on; the request parses; the time window holds; the create key source pins a key for the
//!   account and knows the host's genesis and installation ID; the signature verifies over the
//!   statement the host **builds** from its own genesis and host ID and the request's other fields.
//!   Nothing changes until the signature has verified, so a forged admit costs one composite
//!   verify and nothing else.
//! - **Then, under the staging lock**: a tombstoned vault is `deleted`, an existing one `exists`
//!   (a create whose reply was lost is sent again as a keyless chunk 0, not admitted again). A
//!   live admission or create upload in flight for the vault answers a replay with the same
//!   account and key with its original `expires_at` and takes nothing; another account or key is
//!   `admission_conflict`. A statement already admitted once, with nothing live for it, is
//!   `statement_spent`. The vault limit (counting admissions and create uploads), the owner upload
//!   slots (counting admissions) and the spent set's cap give `full`.
//! - **An admission** ([`Admission`]) holds one owner upload slot for at most
//!   [`ADMISSION_LIFETIME_SECS`] (or until `not_after`, if sooner). Chunk 0 of the create takes its
//!   write key from it and consumes it (`plugin::SecretsAgentPlugin::put_chunk`).
//! - **The spent set** keeps the SHA-256 of every statement admitted, until its `not_after` passes
//!   or its create commits, so a statement admits once per host restart: a captured statement can
//!   hold a slot for at most 240 s per restart (the admission's 120 s, then its upload's 120 s). It
//!   is capped at [`MAX_SPENT_STATEMENTS`] entries.
//!
//! Every refusal reaches the caller as the same generic `Rejected` ([`CreateRefusal`] names stay
//! inside the host), so a caller learns nothing about which check failed or whether a vault exists.
//! Admissions and the spent set live in memory only: a host restart drops them with every staged
//! upload.

use crate::{
    create_keys::{CreateKeySource, CreateOrigin},
    create_statement::{
        CreateError, GENESIS_DIGEST_BYTES, check_not_after, create_statement_message,
        signature_from_b64,
    },
    envelope::VaultId,
    owner::OWNER_ACTOR_ID,
    plugin::{MAX_STAGED_OWNER_UPLOADS, SecretsAgentPlugin},
    store::{MAX_VAULTS_PER_HOST, StorageError},
    stream::StagingRegistry,
    write_proof::WritePublicKey,
};
use infraternal_plugin_api::{
    ActionDef, DryRun, Effect, MAX_ACTION_BYTES, Permission, PluginError, SchemaRef, Target,
};
use infraternal_sig::Signature;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::{collections::HashMap, sync::Arc};

/// Action ID admitting the create of a new vault on this host (#830, D434).
pub const VAULT_OWNER_CREATE_ACTION: &str = "secrets.vault.owner_create";

/// Longest an admission lives without its chunk 0, in seconds; it lapses sooner when the
/// statement's `not_after` comes first (contract section 5, step 7).
pub const ADMISSION_LIFETIME_SECS: i64 = 120;

/// Most statement digests the spent set holds (contract section 5, ENGINEERING P1): the
/// contract's floor of 8,192, about 450 KB with map overhead. An admit that would pass it is
/// refused as `full`.
pub const MAX_SPENT_STATEMENTS: usize = 8192;

// The spent set must hold at least one entry per vault the host can store, with room for creates
// that never commit.
const _: () = assert!(MAX_SPENT_STATEMENTS >= MAX_VAULTS_PER_HOST * 2);

/// The largest `not_after` a request may carry, 2^53 - 1, so every JSON reader keeps it exact.
pub const MAX_NOT_AFTER: u64 = (1 << 53) - 1;

/// Host control action entry for [`VAULT_OWNER_CREATE_ACTION`] (see `plugin::CONTROL_ACTIONS`).
pub(crate) const OWNER_CREATE: ActionDef = ActionDef {
    id: VAULT_OWNER_CREATE_ACTION,
    summary: "Admit the create of a new encrypted vault",
    instructions: &[
        "Sign the create statement with the account's create key and send it before chunk 0 of a new vault.",
        "Send chunk 0 without a write key before the reply's expires_at; it uses the write key admitted here.",
    ],
    input: SchemaRef("SecretsOwnerCreateRequest"),
    output: SchemaRef("SecretsOwnerCreateAdmission"),
    permission: Permission::One("secrets.write"),
    effect: Effect::Write,
    target: Target::Node,
    dry_run: DryRun::Unsupported,
    opens: None,
    api_scope: Some("secrets:write"),
    fresh_passkey: false,
};

/// Input of `secrets.vault.owner_create` (contract section 5). No other field is allowed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerCreateRequest {
    /// The new vault, `vault_<32 lowercase hex>`.
    pub vault_id: VaultId,
    /// The account ID as canonical UUID text: 36 characters, lowercase hex, 8-4-4-4-12.
    pub account: String,
    /// Unix seconds; the last second a host admits the statement. At most [`MAX_NOT_AFTER`].
    pub not_after: u64,
    /// The vault's 1,984-byte composite write key, unpadded base64url (2,646 characters).
    pub write_public_key: String,
    /// The account's 3,373-byte composite create signature, unpadded base64url (4,498 characters).
    pub create_signature: String,
}

/// Reply of `secrets.vault.owner_create`: the admission, which lapses at `expires_at` (Unix
/// seconds) unless chunk 0 of the create arrives by then.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerCreateResponse {
    /// The admitted vault.
    pub vault_id: VaultId,
    /// When the admission lapses; a replay answered from a live admission carries the original.
    pub expires_at: u64,
}

/// Why a create was refused, by the internal names of contract section 9. Tests assert them and a
/// host may count them; the action layer turns every one into [`PluginError::Rejected`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreateRefusal {
    /// `role_off`: the `secrets` role is off, or the host serves no owner calls.
    RoleOff,
    /// `malformed`: a field breaks the request rules (length, encoding, an unknown field, a key
    /// that is not a full composite key or has a weak Ed25519 half, a signature that is not 3,373
    /// bytes, a `not_after` past 2^53 - 1).
    Malformed,
    /// `expired`: the host's clock is past `not_after`, or before 1970.
    Expired,
    /// `not_after_too_far`: `not_after` is more than an hour after the host's clock.
    NotAfterTooFar,
    /// `no_create_key`: no key pinned for the account, or no verified genesis or host ID.
    NoCreateKey,
    /// `bad_signature`: either half fails for the statement the host built.
    BadSignature,
    /// `deleted`: the vault ID is tombstoned.
    Deleted,
    /// `exists`: the vault exists.
    Exists,
    /// `admission_conflict`: a live admission or create upload names another key or account.
    AdmissionConflict,
    /// `statement_spent`: the statement was admitted before and nothing for it is live any more.
    StatementSpent,
    /// `full`: the vault limit, the owner upload slots or the spent set's cap.
    Full,
    /// Not a contract name: the store could not be read or a lock was poisoned. Refused like the
    /// others; nothing was recorded.
    Unavailable,
}

impl CreateRefusal {
    /// The refusal for a failed time check ([`check_not_after`]).
    const fn from_time(error: &CreateError) -> Self {
        match error {
            CreateError::Expired => Self::Expired,
            CreateError::NotAfterTooFar => Self::NotAfterTooFar,
            _ => Self::Malformed,
        }
    }
}

/// What an admitted create carries from the admit to its commit: who admitted it, the pin and
/// genesis the commit re-checks, the statement it spent, and the admission's `expires_at` that a
/// replay is answered with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CreateFlight {
    /// The account whose create key signed.
    pub(crate) account: [u8; 16],
    /// The short form of the key pinned for that account at the admit.
    pub(crate) pin_sha256: [u8; 32],
    /// The genesis digest the statement named.
    pub(crate) genesis_digest: [u8; GENESIS_DIGEST_BYTES],
    /// SHA-256 of the 156 statement bytes the host built; the spent set's key.
    pub(crate) statement_digest: [u8; 32],
    /// When the admission lapses (or lapsed, once chunk 0 consumed it).
    pub(crate) expires_at: i64,
}

impl CreateFlight {
    /// What the store re-checks at commit, asking `keys` (the plugin's source at commit time).
    pub(crate) fn origin(&self, keys: Arc<dyn CreateKeySource>) -> CreateOrigin {
        CreateOrigin::new(self.account, self.pin_sha256, self.genesis_digest, keys)
    }
}

/// One live admission: the write key chunk 0 must be proven with, and its flight.
pub(crate) struct Admission {
    /// The vault's write key, as the signed statement named it (by its SHA-256).
    pub(crate) write_key: WritePublicKey,
    /// The rest of what was admitted.
    pub(crate) flight: CreateFlight,
}

/// Admissions and the spent set of one host, inside its staging registry so one lock covers them
/// and the uploads they turn into ([`StagingRegistry`]).
#[derive(Default)]
pub(crate) struct CreateTable {
    /// Live admissions by vault ID; at most one per vault.
    admissions: HashMap<String, Admission>,
    /// Digests of admitted statements, each with its `not_after`.
    spent: HashMap<[u8; 32], u64>,
}

impl CreateTable {
    /// Drops admissions that lapsed (`now > expires_at`) and spent entries whose `not_after`
    /// passed (from then on the statement is refused as `expired`). A clock before 1970 keeps the
    /// spent set whole (fail closed).
    pub(crate) fn sweep(&mut self, now: i64) {
        self.admissions
            .retain(|_, admission| now <= admission.flight.expires_at);
        if let Ok(now) = u64::try_from(now) {
            self.spent.retain(|_, not_after| now <= *not_after);
        }
    }

    /// Drops every admission (the role turned off). The spent set stays: a statement still
    /// admits only once.
    pub(crate) fn clear_admissions(&mut self) {
        self.admissions.clear();
    }

    /// How many admissions are live; each holds an owner upload slot.
    pub(crate) fn admission_count(&self) -> usize {
        self.admissions.len()
    }

    /// The live admission for `vault_id`, if any.
    pub(crate) fn admission(&self, vault_id: &str) -> Option<&Admission> {
        self.admissions.get(vault_id)
    }

    /// Removes and returns the admission for `vault_id`: chunk 0 of its create consumed it.
    pub(crate) fn take_admission(&mut self, vault_id: &str) -> Option<Admission> {
        self.admissions.remove(vault_id)
    }

    /// Whether a statement with this digest was admitted and its entry is still held.
    pub(crate) fn is_spent(&self, digest: &[u8; 32]) -> bool {
        self.spent.contains_key(digest)
    }

    /// Drops a statement's spent entry once its create committed: from then on the vault exists
    /// (and after a delete its tombstone stays), which refuses the statement for good.
    pub(crate) fn forget_spent(&mut self, digest: &[u8; 32]) {
        self.spent.remove(digest);
    }

    /// How many spent entries are held.
    pub(crate) fn spent_len(&self) -> usize {
        self.spent.len()
    }

    /// Records an admission and spends its statement until `not_after`.
    fn record(&mut self, vault_id: String, admission: Admission, not_after: u64) {
        self.spent
            .insert(admission.flight.statement_digest, not_after);
        self.admissions.insert(vault_id, admission);
    }

    /// Adds a spent entry directly, so a test can fill the set to its cap without signing.
    #[cfg(test)]
    pub(crate) fn mark_spent(&mut self, digest: [u8; 32], not_after: u64) {
        self.spent.insert(digest, not_after);
    }
}

/// The write key and flight of the live create of `vault_id`: its admission, or else the owner
/// create upload in flight that consumed it. `None` when neither is live.
pub(crate) fn live_create<'a>(
    staging: &'a StagingRegistry,
    vault_id: &str,
) -> Option<(&'a WritePublicKey, &'a CreateFlight)> {
    staging
        .creates
        .admission(vault_id)
        .map(|admission| (&admission.write_key, &admission.flight))
        .or_else(|| staging.chunks.owner_create_in_flight(vault_id))
}

/// Reads an account ID from canonical UUID text: 36 characters, lowercase hex in 8-4-4-4-12
/// groups. Anything else (uppercase, braces, another grouping) is `None`, so one account has one
/// spelling.
#[must_use]
pub fn account_from_text(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 36 {
        return None;
    }
    let mut account = [0u8; 16];
    let mut nibbles = 0usize;
    for (index, &character) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if character != b'-' {
                return None;
            }
            continue;
        }
        let value = match character {
            b'0'..=b'9' => character - b'0',
            b'a'..=b'f' => character - b'a' + 10,
            _ => return None,
        };
        let slot = account.get_mut(nibbles / 2)?;
        *slot = (*slot << 4) | value;
        nibbles += 1;
    }
    (nibbles == 32).then_some(account)
}

/// The canonical UUID text of an account ID, the form [`account_from_text`] reads.
#[must_use]
pub fn account_to_text(account: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(36);
    for (index, byte) in account.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            text.push('-');
        }
        text.push(char::from(HEX[usize::from(byte >> 4)]));
        text.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    text
}

/// A request whose fields all passed the rules of contract section 5 (check 2).
struct ParsedCreate {
    /// The new vault.
    vault_id: VaultId,
    /// The 16 raw account bytes.
    account: [u8; 16],
    /// The statement's last valid second.
    not_after: u64,
    /// The vault's write key, a full composite key with a strong Ed25519 half.
    write_key: WritePublicKey,
    /// The create signature, exactly 3,373 bytes.
    signature: Signature,
}

impl OwnerCreateRequest {
    /// Applies the field rules; the vault ID was checked when the request was read.
    fn parse(self) -> Result<ParsedCreate, CreateRefusal> {
        let account = account_from_text(&self.account).ok_or(CreateRefusal::Malformed)?;
        if self.not_after > MAX_NOT_AFTER {
            return Err(CreateRefusal::Malformed);
        }
        let write_key = WritePublicKey::from_b64(&self.write_public_key)
            .map_err(|_| CreateRefusal::Malformed)?;
        let signature =
            signature_from_b64(&self.create_signature).map_err(|_| CreateRefusal::Malformed)?;
        Ok(ParsedCreate {
            vault_id: self.vault_id,
            account,
            not_after: self.not_after,
            write_key,
            signature,
        })
    }
}

impl SecretsAgentPlugin {
    /// Answers `secrets.vault.owner_create`: the admission as JSON, or the generic
    /// [`PluginError::Rejected`] for every refusal (contract section 9: no reply names a check).
    pub(crate) fn owner_create(&self, input: &[u8], now: i64) -> Result<Vec<u8>, PluginError> {
        let admitted = self
            .admit_create(input, now)
            .map_err(|_refused| PluginError::Rejected)?;
        let encoded = serde_json::to_vec(&admitted).map_err(|_| PluginError::Rejected)?;
        if encoded.len() > MAX_ACTION_BYTES {
            return Err(PluginError::MessageTooLarge);
        }
        Ok(encoded)
    }

    /// Runs the checks of contract section 5 in order and records the admission; see the module
    /// documentation. `now` is the host's clock in Unix seconds.
    ///
    /// # Errors
    /// The [`CreateRefusal`] of the first check that failed; nothing is recorded then.
    pub(crate) fn admit_create(
        &self,
        input: &[u8],
        now: i64,
    ) -> Result<OwnerCreateResponse, CreateRefusal> {
        // 1. The role, and owner calls at all.
        if self.owner_authority().is_none() || !self.store().is_role_enabled() {
            return Err(CreateRefusal::RoleOff);
        }
        // 2. The request's fields.
        let request: OwnerCreateRequest =
            serde_json::from_slice(input).map_err(|_| CreateRefusal::Malformed)?;
        let create = request.parse()?;
        // 3. The time window, on the host's own clock.
        let clock = u64::try_from(now).map_err(|_| CreateRefusal::Expired)?;
        check_not_after(clock, create.not_after)
            .map_err(|error| CreateRefusal::from_time(&error))?;
        // 4. The pin, and the host's own genesis and installation ID.
        let keys = self.create_keys();
        let (Some(pin), Some(genesis), Some(host)) = (
            keys.pinned(&create.account),
            keys.genesis_digest(),
            keys.host_id(),
        ) else {
            return Err(CreateRefusal::NoCreateKey);
        };
        // 5. The statement the host builds, never one from the request, under the pinned key.
        let statement = create_statement_message(
            &genesis,
            &create.account,
            &host,
            &create.vault_id,
            &create.write_key,
            create.not_after,
        );
        pin.verify(&statement, &create.signature)
            .map_err(|_| CreateRefusal::BadSignature)?;
        let statement_digest: [u8; 32] = Sha256::digest(statement).into();

        // 6. Against the store and what is staged, under the staging lock.
        let mut staging = self
            .store()
            .staging()
            .lock()
            .map_err(|_| CreateRefusal::Unavailable)?;
        if !self.store().is_role_enabled() {
            return Err(CreateRefusal::RoleOff);
        }
        staging.sweep_expired(now);
        match self.store().vault_exists(&create.vault_id) {
            Ok(false) => {}
            Ok(true) => return Err(CreateRefusal::Exists),
            Err(StorageError::Deleted) => return Err(CreateRefusal::Deleted),
            Err(_) => return Err(CreateRefusal::Unavailable),
        }
        let vault = create.vault_id.as_str().to_owned();
        let live = live_create(&staging, &vault).map(|(key, flight)| {
            (
                *key == create.write_key && flight.account == create.account,
                flight.expires_at,
            )
        });
        if let Some((same, expires_at)) = live {
            // The same account and key: nothing new is recorded and no slot is taken, so a replay
            // never extends how long the slot is held. Anything else is a conflict.
            return if same {
                Ok(admitted(create.vault_id, expires_at))
            } else {
                Err(CreateRefusal::AdmissionConflict)
            };
        }
        if staging.creates.is_spent(&statement_digest) {
            return Err(CreateRefusal::StatementSpent);
        }
        let stored = self
            .store()
            .vault_count()
            .map_err(|_| CreateRefusal::Unavailable)?;
        let new_vaults = staging
            .creates
            .admission_count()
            .saturating_add(staging.chunks.create_uploads());
        let (owner_uploads, _) = staging.chunks.actor_usage(OWNER_ACTOR_ID);
        if stored.saturating_add(new_vaults) >= self.store().vault_limit()
            || owner_uploads.saturating_add(staging.creates.admission_count())
                >= MAX_STAGED_OWNER_UPLOADS
            || staging.creates.spent_len() >= MAX_SPENT_STATEMENTS
        {
            return Err(CreateRefusal::Full);
        }

        // 7. Record and reply.
        let not_after = i64::try_from(create.not_after).unwrap_or(i64::MAX);
        let expires_at = not_after.min(now.saturating_add(ADMISSION_LIFETIME_SECS));
        let flight = CreateFlight {
            account: create.account,
            pin_sha256: *pin.sha256(),
            genesis_digest: genesis,
            statement_digest,
            expires_at,
        };
        staging.creates.record(
            vault,
            Admission {
                write_key: create.write_key,
                flight,
            },
            create.not_after,
        );
        Ok(admitted(create.vault_id, expires_at))
    }
}

/// The reply for an admission of `vault_id` lapsing at `expires_at`.
fn admitted(vault_id: VaultId, expires_at: i64) -> OwnerCreateResponse {
    OwnerCreateResponse {
        vault_id,
        expires_at: u64::try_from(expires_at).unwrap_or(0),
    }
}

/// The admission arms, every refusal of contract section 9, the size bound, and restarts.
#[cfg(test)]
#[path = "create_admission_tests.rs"]
mod tests;
