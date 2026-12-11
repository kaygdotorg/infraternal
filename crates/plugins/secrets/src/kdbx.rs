//! KDBX 4.1 vault encoding, item version history, external-change field markers, and one-click restore (#609, Task 4, D405).
//!
//! Uses the pinned `keepass` fork (`kaygdotorg/keepass-rs`) with explicit
//! [`OpenLimits`] checked before KDF derivation and decompression. Every edit
//! and every one-click restore preserves earlier snapshots inside KDBX
//! `<History>`, stamps changed fields with actor/link identity and UTC time in
//! encrypted entry custom data, and commits as a single conditional
//! [`VaultEnvelope`] write to a Secrets storage node.

use crate::envelope::{VaultEnvelope, VaultId, VaultKey, seal_vault_envelope};
#[cfg(feature = "host")]
use crate::{
    auth::TransferGrant,
    store::{SecretsNodeStore, StorageError, WriteReceipt},
};
use keepass::{
    Database, DatabaseKey,
    config::{
        CompressionConfig, DatabaseConfig, InnerCipherConfig, KdfConfig, OpenLimits,
        OuterCipherConfig,
    },
    db::{CustomDataItem, CustomDataValue, Entry, EntryId, History, fields},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// Which old versions a save drops.
mod trim;

/// Custom-data key that counts the versions of an item replaced since the vault
/// was last saved. A sealed file never carries it, and opening a vault removes it.
const UNSAVED_EDIT_KEY: &str = "infraternal.unsaved";

/// Prefix for encrypted KDBX custom-data keys that store per-field change attribution.
pub const FIELD_CHANGE_PREFIX: &str = "infraternal.change.";
/// Argon2 memory parameter (1 MiB) for infraternal vaults keyed by a 256-bit random [`VaultKey`].
///
/// Measured on Apple M1 at ~12.5 MiB peak RSS and ~10 ms cold open for 500 entries,
/// staying comfortably inside the iOS `AutoFill` extension memory budget.
pub const VAULT_ARGON2_MEMORY_BYTES: u64 = 1024 * 1024;
/// Argon2 iteration count for random-keyed infraternal vaults.
pub const VAULT_ARGON2_ITERATIONS: u64 = 2;
/// Argon2 parallelism (lanes) for random-keyed infraternal vaults.
pub const VAULT_ARGON2_PARALLELISM: u32 = 1;

/// Maximum Argon2 memory (64 MiB) accepted when opening any KDBX vault.
pub const MAX_OPEN_ARGON2_MEMORY_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum Argon2 iterations accepted when opening any KDBX vault.
pub const MAX_OPEN_ARGON2_ITERATIONS: u64 = 16;
/// Maximum AES-KDF rounds accepted when opening any KDBX vault.
pub const MAX_OPEN_AES_ROUNDS: u64 = 1_000_000;
/// Maximum decompressed KDBX XML size (16 MiB) accepted when opening any vault.
pub const MAX_OPEN_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;
/// Maximum `<Group>` nesting depth accepted when opening an untrusted KDBX vault.
pub const MAX_OPEN_GROUP_DEPTH: usize = 32;
/// Maximum cumulative decompressed bytes across all XML `<Binary>` attachments (16 MiB).
pub const MAX_OPEN_TOTAL_ATTACHMENT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum active `<Entry>` count accepted when opening an untrusted KDBX vault.
pub const MAX_OPEN_ENTRY_COUNT: usize = 50_000;
/// Maximum `<History>` snapshots accepted on a single entry when opening an untrusted KDBX vault.
pub const MAX_OPEN_HISTORY_PER_ENTRY: usize = 500;
/// Maximum total `<History>` snapshots accepted across an untrusted KDBX vault.
pub const MAX_OPEN_TOTAL_HISTORY_ENTRIES: usize = 100_000;

/// Default maximum number of `<History>` snapshots retained per entry.
///
/// Measured at ~21 bytes compressed per version for small login entries (~2 KiB for 100 versions),
/// keeping rich item history while bounding growth on repeated edits.
pub const DEFAULT_HISTORY_MAX_VERSIONS: usize = 100;

/// Default maximum estimated bytes of `<History>` retained per entry (512 KiB).
///
/// Caps repeated edits to large notes so one item cannot grow past `MAX_VAULT_CIPHERTEXT_BYTES` (16 MiB).
pub const DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY: usize = 512 * 1024;

/// Hard upper ceiling on `<History>` snapshots per entry (matches [`MAX_OPEN_HISTORY_PER_ENTRY`]).
///
/// Untrusted `db.meta.history_max_items` values (including `-1` / unlimited) are clamped to this ceiling
/// so an imported or shared vault can never disable pruning or grow past our open limit.
pub const MAX_HISTORY_VERSIONS_HARD_CAP: usize = MAX_OPEN_HISTORY_PER_ENTRY;

/// Hard upper ceiling on `<History>` bytes per entry (2 MiB).
///
/// Untrusted `db.meta.history_max_size` values (including `-1` / unlimited) are clamped to this ceiling.
pub const MAX_HISTORY_BYTES_PER_ENTRY_HARD_CAP: usize = 2 * 1024 * 1024;

/// Budget for the old versions of all items together, in estimated saved-XML bytes (8 MiB).
///
/// Half of [`MAX_OPEN_DECOMPRESSED_BYTES`], so current items have the other half.
/// 40 items with 9 edits of a 60 KiB note need about 19 MiB without it and could
/// not be reopened. A small login version is about 830 bytes of XML and is
/// counted as about 1.2 KiB, so one vault holds roughly 7,000 of them.
pub const VAULT_HISTORY_BUDGET_BYTES: usize = 8 * 1024 * 1024;

/// Largest value one edit or new item may store, in bytes of text; `None` means
/// no limit.
///
/// Waiting for the owner (#609, J1478). The review recommends `Some(512 * 1024)`.
pub const MAX_EDITED_VALUE_BYTES: Option<usize> = None;

/// What gives way when current items and one old version each do not fit.
///
/// `false` keeps every newest old version, so such a save is refused. `true`
/// drops the oldest of them, only when the file would not open otherwise. This
/// choice never drops a version replaced since the last save, but the per-item
/// limits ([`HistoryPolicy`]) still do.
///
/// Off by the owner's decision (2026-12-01, #609). #709 lists what must be
/// settled before it can be `true`.
pub const DROP_NEWEST_OLD_VERSIONS_WHEN_VAULT_IS_FULL: bool = false;

/// Configurable per-entry `<History>` retention cap stored in KDBX database metadata.
///
/// The owner's default is 100 versions and 512 KiB per item, oldest dropped
/// first, both changeable in settings (2026-11-30, #609). Zero is not a
/// setting: it reads as the default, so a vault file cannot switch history off.
/// The limits apply when the vault is saved. The version an edit has just
/// replaced is always kept, even above the byte limit, so one undo exists; so is
/// the version with the latest modification time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryPolicy {
    /// Maximum historical snapshots kept per entry (oldest dropped first, clamped to [`MAX_HISTORY_VERSIONS_HARD_CAP`]).
    pub max_versions: usize,
    /// Maximum total estimated field/custom-data bytes kept across one entry's history (oldest dropped first, clamped to [`MAX_HISTORY_BYTES_PER_ENTRY_HARD_CAP`]).
    pub max_bytes_per_entry: usize,
}

impl Default for HistoryPolicy {
    fn default() -> Self {
        Self {
            max_versions: DEFAULT_HISTORY_MAX_VERSIONS,
            max_bytes_per_entry: DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY,
        }
    }
}

/// Applies `policy` to `db.meta` (`history_max_items` and `history_max_size`).
///
/// Zero is stored as the default and larger values are clamped to the hard
/// ceilings, so what is written is what [`history_policy`] reads back.
pub fn configure_history_policy(db: &mut Database, policy: HistoryPolicy) {
    let versions = effective_limit(
        Some(policy.max_versions),
        DEFAULT_HISTORY_MAX_VERSIONS,
        MAX_HISTORY_VERSIONS_HARD_CAP,
    );
    let bytes = effective_limit(
        Some(policy.max_bytes_per_entry),
        DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY,
        MAX_HISTORY_BYTES_PER_ENTRY_HARD_CAP,
    );
    db.meta.history_max_items = Some(isize::try_from(versions).unwrap_or(isize::MAX));
    db.meta.history_max_size = Some(isize::try_from(bytes).unwrap_or(isize::MAX));
}

/// Reads the effective [`HistoryPolicy`] from the untrusted `db.meta`.
///
/// Missing, zero and negative ("unlimited") values read as the default; larger
/// values are clamped to [`MAX_HISTORY_VERSIONS_HARD_CAP`] and
/// [`MAX_HISTORY_BYTES_PER_ENTRY_HARD_CAP`].
#[must_use]
pub fn history_policy(db: &Database) -> HistoryPolicy {
    let stored = |value: Option<isize>| value.and_then(|v| usize::try_from(v).ok());
    HistoryPolicy {
        max_versions: effective_limit(
            stored(db.meta.history_max_items),
            DEFAULT_HISTORY_MAX_VERSIONS,
            MAX_HISTORY_VERSIONS_HARD_CAP,
        ),
        max_bytes_per_entry: effective_limit(
            stored(db.meta.history_max_size),
            DEFAULT_HISTORY_MAX_BYTES_PER_ENTRY,
            MAX_HISTORY_BYTES_PER_ENTRY_HARD_CAP,
        ),
    }
}

/// Returns `requested` clamped to `ceiling`, or `default` when it is missing or zero.
fn effective_limit(requested: Option<usize>, default: usize, ceiling: usize) -> usize {
    requested
        .filter(|&value| value > 0)
        .unwrap_or(default)
        .min(ceiling)
}

/// Who made a recorded field change inside an item.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    /// Edit applied directly from an active live edit link without a review queue.
    Link,
    /// Edit made by an authenticated vault member.
    Member,
    /// One-click restore of an earlier snapshot from item history.
    Restore,
}

/// Encrypted attribution marker stored on an item field after an edit or restore.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FieldChangeMarker {
    /// Opaque link label (for example `"link 1"`) or member identifier.
    pub actor: String,
    /// Strict RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, for example `"2026-11-29T10:42:00Z"`).
    ///
    /// Time source: the editing client's UTC system clock. Informational for UI
    /// attribution only; authoritative vault ordering uses monotonic `generation`.
    pub changed_at_utc: String,
    /// Origin category of the change.
    pub kind: ChangeKind,
}

/// Allowed editable text fields for live edit links and item updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EditableField {
    /// Entry title (`Title`).
    Title,
    /// Account username (`UserName`).
    Username,
    /// Website or service URL (`URL`).
    Url,
    /// Protected secret password (`Password`).
    Password,
    /// Free-form notes (`Notes`).
    Notes,
}

impl EditableField {
    /// Returns the canonical KDBX string field name.
    #[must_use]
    pub const fn kdbx_name(self) -> &'static str {
        match self {
            Self::Title => fields::TITLE,
            Self::Username => fields::USERNAME,
            Self::Url => fields::URL,
            Self::Password => fields::PASSWORD,
            Self::Notes => fields::NOTES,
        }
    }

    /// Returns whether this field must be stored with KDBX inner-stream protection.
    #[must_use]
    pub const fn is_protected(self) -> bool {
        matches!(self, Self::Password)
    }
}

/// Errors returned while opening, editing, restoring, or saving a KDBX 4.1 vault.
#[derive(Debug, Error)]
pub enum KdbxError {
    /// KDBX parsing, KDF limit enforcement, or decryption failed.
    #[error("failed to open KDBX vault")]
    OpenFailed,
    /// KDBX serialization failed.
    #[error("failed to save KDBX vault")]
    SaveFailed,
    /// The new file would not open under [`safe_open_limits`], so it was not written.
    #[error(
        "vault not saved: the new file could not be opened again within the reader limits; \
         the stored copy is unchanged"
    )]
    SaveWouldNotOpen,
    /// A value is larger than [`MAX_EDITED_VALUE_BYTES`] allows.
    #[error("value is larger than the {limit} byte limit; nothing was changed")]
    ValueTooLarge {
        /// The limit in bytes.
        limit: usize,
    },
    /// The requested entry UUID does not exist in the vault.
    #[error("vault entry not found")]
    EntryNotFound,
    /// The requested history snapshot index is out of bounds.
    #[error("history version index out of bounds")]
    HistoryIndexOutOfBounds,
    /// An actor label or timestamp was empty or contained disallowed characters.
    #[error("invalid change attribution metadata")]
    InvalidAttribution,
    /// Envelope encryption failed while preparing a conditional write.
    #[error("envelope error: {0}")]
    Envelope(#[from] crate::envelope::EnvelopeError),
    /// Conditional write to the Secrets storage node failed.
    #[cfg(feature = "host")]
    #[error("storage error: {0}")]
    Storage(#[from] StorageError),
}

/// Returns the bounded [`OpenLimits`] enforced whenever opening a KDBX file.
#[must_use]
pub const fn safe_open_limits() -> OpenLimits {
    OpenLimits {
        max_argon2_memory: MAX_OPEN_ARGON2_MEMORY_BYTES,
        max_argon2_iterations: MAX_OPEN_ARGON2_ITERATIONS,
        max_argon2_parallelism: 8,
        max_aes_kdf_rounds: MAX_OPEN_AES_ROUNDS,
        max_decompressed_bytes: MAX_OPEN_DECOMPRESSED_BYTES,
        max_group_depth: MAX_OPEN_GROUP_DEPTH,
        max_total_attachment_decompressed_bytes: MAX_OPEN_TOTAL_ATTACHMENT_BYTES,
        max_entry_count: MAX_OPEN_ENTRY_COUNT,
        max_history_entries_per_entry: MAX_OPEN_HISTORY_PER_ENTRY,
        max_total_history_entries: MAX_OPEN_TOTAL_HISTORY_ENTRIES,
    }
}

/// Creates a new empty KDBX 4.1 database tuned for random 256-bit vault keys and mobile memory limits.
#[must_use]
pub fn new_kdbx_database() -> Database {
    let mut db = Database::new();
    let mut config = DatabaseConfig::default();
    config.outer_cipher_config = OuterCipherConfig::AES256;
    config.compression_config = CompressionConfig::GZip;
    config.inner_cipher_config = InnerCipherConfig::ChaCha20;
    if let KdfConfig::Argon2 { version, .. } | KdfConfig::Argon2id { version, .. } =
        config.kdf_config
    {
        config.kdf_config = KdfConfig::Argon2id {
            iterations: VAULT_ARGON2_ITERATIONS,
            memory: VAULT_ARGON2_MEMORY_BYTES,
            parallelism: VAULT_ARGON2_PARALLELISM,
            version,
        };
    }
    db.config = config;
    configure_history_policy(&mut db, HistoryPolicy::default());
    db
}

/// Serializes `db` into encrypted KDBX 4.1 bytes protected by `vault_key`.
///
/// The result is not checked against the reader limits; writers seal through
/// [`seal_kdbx_update`].
///
/// # Errors
/// Returns [`KdbxError::SaveFailed`] if KDBX serialization fails.
pub(crate) fn save_kdbx_bytes(db: &Database, vault_key: &VaultKey) -> Result<Vec<u8>, KdbxError> {
    let db_key = database_key_from_vault_key(vault_key);
    let mut out = Vec::new();
    db.save(&mut out, db_key)
        .map_err(|_| KdbxError::SaveFailed)?;
    Ok(out)
}

/// Opens encrypted KDBX 4.1 bytes with `vault_key`, enforcing [`safe_open_limits`].
///
/// Unsaved-edit marks the file carries are removed from every item and old
/// version: nothing has been edited here yet.
///
/// # Errors
/// Returns [`KdbxError::OpenFailed`] if the bytes are malformed, exceed resource
/// limits, or fail authentication with `vault_key`.
pub fn open_kdbx_bytes(bytes: &[u8], vault_key: &VaultKey) -> Result<Database, KdbxError> {
    let mut db = read_kdbx_bytes(bytes, vault_key)?;
    remove_unsaved_marks(&mut db);
    Ok(db)
}

/// Opens the bytes as they were written, under the same limits and with the same
/// errors as [`open_kdbx_bytes`].
pub(crate) fn read_kdbx_bytes(bytes: &[u8], vault_key: &VaultKey) -> Result<Database, KdbxError> {
    let db_key = database_key_from_vault_key(vault_key);
    // The fallback reader copies its input. Borrow the caller's wiping buffer instead.
    Database::parse_with_limits(bytes, db_key, safe_open_limits())
        .map_err(|_| KdbxError::OpenFailed)
}

/// Adds a login entry to the vault root group and returns its [`EntryId`].
///
/// # Errors
/// Returns [`KdbxError::ValueTooLarge`] if a value is over
/// [`MAX_EDITED_VALUE_BYTES`].
pub fn add_login_entry(
    db: &mut Database,
    title: &str,
    url: &str,
    username: &str,
    password: &str,
) -> Result<EntryId, KdbxError> {
    add_limited_login_entry(db, [title, url, username, password], MAX_EDITED_VALUE_BYTES)
}

/// [`add_login_entry`] with an explicit value size limit; the values are the
/// title, URL, username and password.
fn add_limited_login_entry(
    db: &mut Database,
    values: [&str; 4],
    max_value_bytes: Option<usize>,
) -> Result<EntryId, KdbxError> {
    for value in values {
        check_value_size(value, max_value_bytes)?;
    }
    let [title, url, username, password] = values;
    let mut root = db.root_mut();
    let mut entry = root.add_entry();
    entry.set_unprotected(fields::TITLE, title);
    entry.set_unprotected(fields::URL, url);
    entry.set_unprotected(fields::USERNAME, username);
    entry.set_protected(fields::PASSWORD, password);
    Ok(entry.id())
}

/// Refuses a value larger than `limit` bytes.
fn check_value_size(value: &str, limit: Option<usize>) -> Result<(), KdbxError> {
    match limit {
        Some(limit) if value.len() > limit => Err(KdbxError::ValueTooLarge { limit }),
        _ => Ok(()),
    }
}

/// Applies a live edit (for example from an active edit link) directly to an entry without a review queue.
///
/// Snapshots the previous entry state into KDBX `<History>`, updates `field`,
/// and records a [`FieldChangeMarker`] with `actor` and `changed_at_utc` in
/// encrypted entry custom data. History limits apply when the vault is saved.
///
/// # Errors
/// Returns [`KdbxError::InvalidAttribution`] if `actor` or `changed_at_utc` is
/// invalid, [`KdbxError::ValueTooLarge`] if `new_value` is over
/// [`MAX_EDITED_VALUE_BYTES`], or [`KdbxError::EntryNotFound`] if `entry_id`
/// does not exist.
pub fn apply_field_edit(
    db: &mut Database,
    entry_id: EntryId,
    field: EditableField,
    new_value: &str,
    actor: &str,
    changed_at_utc: &str,
    kind: ChangeKind,
) -> Result<(), KdbxError> {
    apply_limited_field_edit(
        db,
        entry_id,
        field,
        new_value,
        actor,
        changed_at_utc,
        kind,
        MAX_EDITED_VALUE_BYTES,
    )
}

/// [`apply_field_edit`] with an explicit value size limit.
fn apply_limited_field_edit(
    db: &mut Database,
    entry_id: EntryId,
    field: EditableField,
    new_value: &str,
    actor: &str,
    changed_at_utc: &str,
    kind: ChangeKind,
    max_value_bytes: Option<usize>,
) -> Result<(), KdbxError> {
    validate_attribution(actor, changed_at_utc)?;
    check_value_size(new_value, max_value_bytes)?;
    let mut entry = db.entry_mut(entry_id).ok_or(KdbxError::EntryNotFound)?;
    snapshot_entry_into_history(&mut entry);

    if field.is_protected() {
        entry.set_protected(field.kdbx_name(), new_value);
    } else {
        entry.set_unprotected(field.kdbx_name(), new_value);
    }
    // History is dropped oldest first by this stamp, which each snapshot keeps.
    entry.times.last_modification = Some(keepass::db::Times::now());

    let marker = FieldChangeMarker {
        actor: actor.to_owned(),
        changed_at_utc: changed_at_utc.to_owned(),
        kind,
    };
    set_field_change_marker(&mut entry, field, &marker)?;
    mark_unsaved_edit(&mut entry);
    Ok(())
}

/// Restores an earlier entry snapshot from KDBX `<History>` in one step while preserving full history.
///
/// Pushes the current entry (including any link edit being undone) into
/// `<History>` first, then copies the chosen historical snapshot's fields into
/// the current entry and marks every changed field with `ChangeKind::Restore`.
///
/// # Errors
/// Returns [`KdbxError::InvalidAttribution`], [`KdbxError::EntryNotFound`], or
/// [`KdbxError::HistoryIndexOutOfBounds`].
pub fn restore_entry_version(
    db: &mut Database,
    entry_id: EntryId,
    history_index: usize,
    restored_by: &str,
    restored_at_utc: &str,
) -> Result<(), KdbxError> {
    validate_attribution(restored_by, restored_at_utc)?;
    let mut entry = db.entry_mut(entry_id).ok_or(KdbxError::EntryNotFound)?;

    let target = entry
        .history
        .as_ref()
        .and_then(|history| history.get_entries().get(history_index))
        .cloned()
        .ok_or(KdbxError::HistoryIndexOutOfBounds)?;

    // Check whether restoring would actually change any editable field or protection flag.
    let all_fields = [
        EditableField::Title,
        EditableField::Username,
        EditableField::Url,
        EditableField::Password,
        EditableField::Notes,
    ];
    let has_diff = all_fields.iter().any(|&field| {
        let key = field.kdbx_name();
        let cur = entry.fields.get(key);
        let tgt = target.fields.get(key);
        match (cur, tgt) {
            (None, None) => false,
            (Some(c), Some(t)) => c.get() != t.get() || c.is_protected() != field.is_protected(),
            _ => true,
        }
    });
    if !has_diff {
        return Ok(());
    }

    // Preserve the current version (e.g. a link edit) in history before restoring.
    snapshot_entry_into_history(&mut entry);

    let marker = FieldChangeMarker {
        actor: restored_by.to_owned(),
        changed_at_utc: restored_at_utc.to_owned(),
        kind: ChangeKind::Restore,
    };

    for field in all_fields {
        let key = field.kdbx_name();
        let cur = entry.fields.get(key);
        let tgt = target.fields.get(key);
        let field_changed = match (cur, tgt) {
            (None, None) => false,
            (Some(c), Some(t)) => c.get() != t.get() || c.is_protected() != field.is_protected(),
            _ => true,
        };
        if field_changed {
            match tgt {
                Some(val) => {
                    if field.is_protected() {
                        entry.set_protected(key, val.get().as_str());
                    } else {
                        entry.set_unprotected(key, val.get().as_str());
                    }
                }
                None => {
                    entry.fields.remove(key);
                }
            }
            set_field_change_marker(&mut entry, field, &marker)?;
        }
    }
    entry.times.last_modification = Some(keepass::db::Times::now());
    mark_unsaved_edit(&mut entry);

    Ok(())
}

/// Reads the [`FieldChangeMarker`] attached to `field` on `entry`, if any.
#[must_use]
pub fn read_field_change_marker(entry: &Entry, field: EditableField) -> Option<FieldChangeMarker> {
    let key = format!("{FIELD_CHANGE_PREFIX}{}", field.kdbx_name());
    let item = entry.custom_data.get(&key)?;
    let CustomDataValue::String(ref json) = *item.value.as_ref()? else {
        return None;
    };
    serde_json::from_str(json).ok()
}

/// Returns the number of historical snapshots stored on `entry`.
#[must_use]
pub fn history_len(entry: &Entry) -> usize {
    entry
        .history
        .as_ref()
        .map_or(0, |history| history.get_entries().len())
}

/// Reads a plain or protected string field from an [`Entry`], wrapped in [`Zeroizing`]
/// so decrypted secret values (such as [`EditableField::Password`]) are wiped on drop.
#[must_use]
pub fn read_entry_field(entry: &Entry, field: EditableField) -> Option<Zeroizing<String>> {
    entry
        .get(field.kdbx_name())
        .map(|val| Zeroizing::new(val.to_owned()))
}

/// A vault file that may replace the stored copy, made by [`seal_kdbx_update`].
///
/// It borrows the database it was sealed from, so no edit can slip in between
/// sealing and [`Self::adopt`]. Dropping it leaves that database unchanged.
pub struct SealedKdbxUpdate<'db> {
    /// The encrypted file for generation `expected_generation + 1`.
    pub envelope: VaultEnvelope,
    /// The database this was sealed from.
    source: &'db mut Database,
    /// The database as sealed, when it differs from the source.
    trimmed: Option<Database>,
    /// Items that lose old versions, with how many.
    dropped: Vec<(EntryId, usize)>,
}

impl SealedKdbxUpdate<'_> {
    /// Returns every item that loses old versions in this save, with how many, in
    /// no particular order. Empty when the save drops nothing. A caller can show
    /// this, and drop the update instead of adopting it.
    #[must_use]
    pub fn dropped_versions(&self) -> &[(EntryId, usize)] {
        &self.dropped
    }

    /// Makes the source database match the sealed file. Call it once the storage
    /// node has the file, and only then: until that point every old version stays.
    pub fn adopt(self) {
        if let Some(trimmed) = self.trimmed {
            *self.source = trimmed;
        }
    }
}

/// Trims history, proves the result opens, and seals it. Every writer of a vault
/// file goes through here, whether the node is local or remote.
///
/// Old versions are dropped from a copy: first by each item's limits, then oldest
/// first across the vault until they fit [`VAULT_HISTORY_BUDGET_BYTES`]. The new
/// bytes are then opened exactly as a reader opens them. A storage node sees only
/// ciphertext, so this is the one place that can stop an unopenable vault from
/// replacing the last good copy. `db` changes only through
/// [`SealedKdbxUpdate::adopt`].
///
/// This takes about two saves' worth of time (one to write, one to open), so
/// keep it off the interaction path.
///
/// # Errors
/// Returns [`KdbxError::SaveWouldNotOpen`] if a reader could not open the result,
/// or another [`KdbxError`] if serialization or envelope sealing fails.
pub fn seal_kdbx_update<'db>(
    db: &'db mut Database,
    vault_id: &VaultId,
    expected_generation: u64,
    vault_key: &VaultKey,
    request_id: &str,
) -> Result<SealedKdbxUpdate<'db>, KdbxError> {
    seal_with_full_vault_choice(
        db,
        vault_id,
        expected_generation,
        vault_key,
        request_id,
        DROP_NEWEST_OLD_VERSIONS_WHEN_VAULT_IS_FULL,
    )
}

/// [`seal_kdbx_update`] with an explicit choice for a full vault.
fn seal_with_full_vault_choice<'db>(
    db: &'db mut Database,
    vault_id: &VaultId,
    expected_generation: u64,
    vault_key: &VaultKey,
    request_id: &str,
    drop_newest_when_full: bool,
) -> Result<SealedKdbxUpdate<'db>, KdbxError> {
    let Written {
        copy: trimmed,
        dropped,
        bytes: kdbx_bytes,
    } = trim_and_serialize(db, vault_key, drop_newest_when_full)?;
    let next_generation = expected_generation
        .checked_add(1)
        .ok_or(KdbxError::SaveFailed)?;
    let envelope = seal_vault_envelope(
        vault_id,
        next_generation,
        vault_key,
        request_id,
        &kdbx_bytes,
    )?;
    Ok(SealedKdbxUpdate {
        envelope,
        source: db,
        trimmed,
        dropped,
    })
}

/// Seals `db` with [`seal_kdbx_update`] and commits it in one conditional write to `store`.
///
/// On success `db` holds what was stored, and the receipt says whether the node
/// could confirm the write is durable. On any error `db` is unchanged, so a
/// refused save costs no history.
///
/// # Errors
/// Returns [`KdbxError::SaveWouldNotOpen`] before any write if a reader could not
/// open the result, or another [`KdbxError`] if sealing or the conditional node
/// write fails (including `StorageError::StaleGeneration`).
#[cfg(feature = "host")]
pub fn commit_kdbx_update(
    store: &SecretsNodeStore,
    grant: &TransferGrant,
    vault_id: &VaultId,
    expected_generation: u64,
    vault_key: &VaultKey,
    db: &mut Database,
    request_id: &str,
    now: i64,
) -> Result<WriteReceipt, KdbxError> {
    let sealed = seal_kdbx_update(db, vault_id, expected_generation, vault_key, request_id)?;
    let receipt = store.put_conditional(grant, expected_generation, &sealed.envelope, now)?;
    sealed.adopt();
    Ok(receipt)
}

/// A database trimmed and serialized for one save.
struct Written {
    /// The database as written, when it differs from the source.
    copy: Option<Database>,
    /// Items that lose old versions, with how many.
    dropped: Vec<(EntryId, usize)>,
    /// The proven-openable file.
    bytes: Vec<u8>,
}

/// Plans what a save drops and serializes the result, proving it opens.
fn trim_and_serialize(
    db: &Database,
    vault_key: &VaultKey,
    drop_newest_when_full: bool,
) -> Result<Written, KdbxError> {
    let mut plan = trim::SavePlan::new(db);
    // The full-vault choice never gives up a version replaced since the last save.
    plan.drop_to_history_budget(false, drop_newest_when_full);
    let mut copy = plan.sealed_copy();
    let mut bytes = save_reopenable_kdbx_bytes(copy.as_ref().unwrap_or(db), vault_key);
    let refused =
        |bytes: &Result<Vec<u8>, KdbxError>| matches!(bytes, Err(KdbxError::SaveWouldNotOpen));
    // A file that does not open costs more history, and only then.
    if refused(&bytes) && plan.drop_to_history_budget(true, drop_newest_when_full) {
        copy = plan.sealed_copy();
        bytes = save_reopenable_kdbx_bytes(copy.as_ref().unwrap_or(db), vault_key);
    }
    if refused(&bytes) && drop_newest_when_full && plan.drop_protected_to_target() {
        copy = plan.sealed_copy();
        bytes = save_reopenable_kdbx_bytes(copy.as_ref().unwrap_or(db), vault_key);
    }
    Ok(Written {
        copy,
        dropped: plan.dropped(),
        bytes: bytes?,
    })
}

/// Records on `entry` that one more version was replaced since the last save.
pub(crate) fn mark_unsaved_edit(entry: &mut Entry) {
    let replaced = unsaved_replacements(entry).saturating_add(1);
    entry.custom_data.insert(
        UNSAVED_EDIT_KEY.to_owned(),
        CustomDataItem {
            value: Some(CustomDataValue::String(replaced.to_string())),
            last_modification_time: None,
        },
    );
}

/// Returns how many versions of `entry` were replaced since the last save. A mark
/// that does not hold a number counts as one.
fn unsaved_replacements(entry: &Entry) -> usize {
    match entry.custom_data.get(UNSAVED_EDIT_KEY) {
        None => 0,
        Some(item) => match item.value.as_ref() {
            Some(CustomDataValue::String(count)) => count.parse().unwrap_or(1),
            _ => 1,
        },
    }
}

/// Removes the unsaved-edit mark from every item and old version of `db`. A mark
/// that arrives in a file describes no edit made here, and its count would keep
/// versions from being dropped.
fn remove_unsaved_marks(db: &mut Database) {
    let marked: Vec<EntryId> = db
        .iter_all_entries()
        .filter(|entry| carries_unsaved_mark(entry))
        .map(|entry| entry.id())
        .collect();
    for id in marked {
        let Some(mut entry) = db.entry_mut(id) else {
            continue;
        };
        entry.custom_data.remove(UNSAVED_EDIT_KEY);
        let Some(history) = entry.history.as_ref() else {
            continue;
        };
        let mut versions = history.get_entries().clone();
        for version in &mut versions {
            version.custom_data.remove(UNSAVED_EDIT_KEY);
        }
        // Same versions in the same order, so file references stay right.
        replace_history(&mut entry, versions);
    }
}

/// Whether `entry` or one of its old versions carries the unsaved-edit mark.
fn carries_unsaved_mark(entry: &Entry) -> bool {
    let versions = entry.history.iter().flat_map(History::get_entries);
    std::iter::once(entry)
        .chain(versions)
        .any(|version| version.custom_data.contains_key(UNSAVED_EDIT_KEY))
}

/// Serializes `db` and proves a reader can open the result under [`safe_open_limits`].
fn save_reopenable_kdbx_bytes(db: &Database, vault_key: &VaultKey) -> Result<Vec<u8>, KdbxError> {
    let bytes = save_kdbx_bytes(db, vault_key)?;
    read_kdbx_bytes(&bytes, vault_key).map_err(|_| KdbxError::SaveWouldNotOpen)?;
    Ok(bytes)
}

/// Derives a [`DatabaseKey`] from a 32-byte random [`VaultKey`] without leaking key bytes.
fn database_key_from_vault_key(vault_key: &VaultKey) -> DatabaseKey {
    let mut hex_buf = Zeroizing::new([0u8; 64]);
    let hex_str = base16ct::lower::encode_str(vault_key.as_bytes(), &mut *hex_buf).unwrap_or("");
    DatabaseKey::new().with_password(hex_str)
}

/// Adds `entry`'s current state to its KDBX `<History>`, dropping nothing: the
/// history limits apply when the vault is saved ([`seal_kdbx_update`]).
///
/// The new snapshot goes first. Older ones are ordered newest first by their
/// modification time (ties keep their place), because a file written elsewhere
/// may list the oldest version first.
pub(crate) fn snapshot_entry_into_history(entry: &mut Entry) {
    let mut snapshot = entry.clone();
    // The mark describes the current item, not the version being replaced.
    snapshot.custom_data.remove(UNSAVED_EDIT_KEY);
    let history = entry.history.get_or_insert_with(History::default);
    history.add_entry(snapshot);
    // `History::add_entry` inserts at index 0, so the new snapshot is first.
    let mut versions: Vec<Entry> = history.get_entries().clone();
    if let Some(older) = versions.get_mut(1..) {
        older.sort_by(|left, right| {
            right
                .times
                .last_modification
                .cmp(&left.times.last_modification)
        });
    }
    replace_history(entry, versions);
}

/// Replaces `entry`'s history with `versions`, listed newest first.
fn replace_history(entry: &mut Entry, versions: Vec<Entry>) {
    let mut rebuilt = History::default();
    // `add_entry` inserts at the front, so add the oldest first.
    for version in versions.into_iter().rev() {
        rebuilt.add_entry(version);
    }
    entry.history = Some(rebuilt);
}

/// Writes a [`FieldChangeMarker`] JSON payload into `entry.custom_data`.
fn set_field_change_marker(
    entry: &mut Entry,
    field: EditableField,
    marker: &FieldChangeMarker,
) -> Result<(), KdbxError> {
    let key = format!("{FIELD_CHANGE_PREFIX}{}", field.kdbx_name());
    let json = serde_json::to_string(marker).map_err(|_| KdbxError::InvalidAttribution)?;
    entry.custom_data.insert(
        key,
        CustomDataItem {
            value: Some(CustomDataValue::String(json)),
            last_modification_time: None,
        },
    );
    Ok(())
}

/// Returns `true` iff `ts` is a valid strict RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
fn is_valid_rfc3339_utc(ts: &str) -> bool {
    let bytes = ts.as_bytes();
    if bytes.len() != 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return false;
    }
    let parse_u32 = |range: std::ops::Range<usize>| -> Option<u32> {
        let slice = ts.get(range)?;
        if !slice.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        slice.parse().ok()
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        parse_u32(0..4),
        parse_u32(5..7),
        parse_u32(8..10),
        parse_u32(11..13),
        parse_u32(14..16),
        parse_u32(17..19),
    ) else {
        return false;
    };
    if year < 1970 || !(1..=12).contains(&month) || hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=max_day).contains(&day)
}

/// Validates a non-empty printable ASCII actor label and strict RFC 3339 UTC timestamp.
fn validate_attribution(actor: &str, changed_at_utc: &str) -> Result<(), KdbxError> {
    let actor_valid = !actor.is_empty()
        && actor.len() <= 128
        && actor.bytes().all(|byte| matches!(byte, b' '..=b'~'));
    if !actor_valid || !is_valid_rfc3339_utc(changed_at_utc) {
        return Err(KdbxError::InvalidAttribution);
    }
    Ok(())
}

/// Unit tests for choices an integration test cannot set.
#[cfg(test)]
mod tests {
    use super::*;

    /// With a limit set, an oversized edit is refused and changes nothing, so it
    /// can cost no item its history. A value at the limit is accepted.
    #[test]
    fn an_edit_over_the_value_limit_changes_nothing() {
        let mut db = new_kdbx_database();
        let id = add_login_entry(&mut db, "t", "u", "u", "p").unwrap();
        let edit = |db: &mut Database, value: &str| {
            apply_limited_field_edit(
                db,
                id,
                EditableField::Notes,
                value,
                "link 1",
                "2026-11-30T02:00:00Z",
                ChangeKind::Link,
                Some(1024),
            )
        };
        edit(&mut db, &"a".repeat(1024)).unwrap();
        assert!(matches!(
            edit(&mut db, &"b".repeat(1025)),
            Err(KdbxError::ValueTooLarge { limit: 1024 })
        ));
        let entry = db.entry(id).unwrap();
        assert_eq!(history_len(&entry), 1);
        assert_eq!(entry.get(fields::NOTES), Some("a".repeat(1024).as_str()));
    }

    /// With a limit set, a new item with an oversized value is not added.
    #[test]
    fn a_new_item_over_the_value_limit_is_not_added() {
        let mut db = new_kdbx_database();
        let long = "p".repeat(1025);
        for position in 0..4 {
            let mut values = ["t", "u", "n", "p"];
            values[position] = &long;
            assert!(matches!(
                add_limited_login_entry(&mut db, values, Some(1024)),
                Err(KdbxError::ValueTooLarge { limit: 1024 })
            ));
        }
        assert_eq!(db.num_entries(), 0);
        add_limited_login_entry(&mut db, ["t", "u", "n", "p"], Some(1024)).unwrap();
        assert_eq!(db.num_entries(), 1);
    }

    /// Applies one link edit.
    fn edit(db: &mut Database, id: EntryId, field: EditableField, value: &str) {
        apply_field_edit(
            db,
            id,
            field,
            value,
            "link 1",
            "2026-11-30T02:00:00Z",
            ChangeKind::Link,
        )
        .unwrap();
    }

    /// Saves with the full-vault choice switched on, adopting the result.
    fn save_with_choice_on(db: &mut Database) -> Result<(), KdbxError> {
        let key = VaultKey::from_bytes([9; 32]);
        seal_with_full_vault_choice(
            db,
            &VaultId::generate().expect("os random"),
            0,
            &key,
            "req",
            true,
        )?
        .adopt();
        Ok(())
    }

    /// Adds an item whose note was edited once and then saved, in `year`.
    fn saved_item(db: &mut Database, title: &str, note_bytes: usize, year: i32) -> EntryId {
        let id = add_login_entry(db, title, "u", "u", "p").unwrap();
        db.entry_mut(id)
            .unwrap()
            .set_unprotected(fields::NOTES, "n".repeat(note_bytes));
        edit(db, id, EditableField::Notes, &"m".repeat(note_bytes));
        let mut entry = db.entry_mut(id).unwrap();
        entry.custom_data.remove(UNSAVED_EDIT_KEY);
        let when = keepass::db::Times::epoch().replace_year(year).unwrap();
        entry.times.last_modification = Some(when);
        let mut version = entry.history.as_ref().unwrap().get_entries()[0].clone();
        version.times.last_modification = Some(when);
        replace_history(&mut entry, vec![version]);
        id
    }

    /// Counts the old versions of `ids`.
    fn old_versions(db: &Database, ids: &[EntryId]) -> usize {
        ids.iter()
            .map(|&id| history_len(&db.entry(id).unwrap()))
            .sum()
    }

    /// A vault that opens loses no protected version, even when the size estimate
    /// is over the target.
    #[test]
    fn choice_on_drops_nothing_from_a_vault_that_opens() {
        let mut db = new_kdbx_database();
        let ids: Vec<_> = (0..7000)
            .map(|index| saved_item(&mut db, &format!("s{index}"), 8, 1990))
            .collect();
        save_with_choice_on(&mut db).unwrap();
        assert_eq!(old_versions(&db, &ids), 7000);
    }

    /// A file freed by dropping the version that held it counts, so one drop can
    /// make room for everyone else.
    #[test]
    fn choice_on_counts_the_files_a_drop_frees() {
        let mut db = new_kdbx_database();
        let holder = add_login_entry(&mut db, "holder", "u", "u", "p").unwrap();
        let donor = add_login_entry(&mut db, "donor", "u", "u", "p").unwrap();
        let _ = db.entry_mut(donor).unwrap().add_attachment(
            "f",
            keepass::db::Value::unprotected(vec![1; 4 * 1024 * 1024]),
        );
        let mut with_file = (*db.entry(donor).unwrap()).clone();
        with_file.times.last_modification = Some(keepass::db::Times::epoch());
        replace_history(&mut db.entry_mut(holder).unwrap(), vec![with_file]);
        db.remove_unused_attachments();
        db.entry_mut(donor).unwrap().remove_attachment_by_name("f");
        let others: Vec<_> = (0..105)
            .map(|index| saved_item(&mut db, &format!("o{index}"), 60 * 1024, 1990))
            .collect();
        save_with_choice_on(&mut db).unwrap();
        assert_eq!(old_versions(&db, &[holder]), 0);
        assert_eq!(old_versions(&db, &others), 105);
    }

    /// The replaced version of each item edited since the last save stays, whatever
    /// the item clocks say.
    #[test]
    fn choice_on_keeps_the_replaced_version_of_each_edited_item() {
        let mut db = new_kdbx_database();
        // These claim to be newer than anything edited now.
        let others: Vec<_> = (0..140)
            .map(|index| saved_item(&mut db, &format!("o{index}"), 60 * 1024, 2100))
            .collect();
        let edited: Vec<_> = ["first", "second"]
            .into_iter()
            .map(|title| {
                let id = add_login_entry(&mut db, title, "u", "u", "old-secret").unwrap();
                db.entry_mut(id).unwrap().times.last_modification =
                    Some(keepass::db::Times::epoch());
                edit(&mut db, id, EditableField::Password, "new");
                id
            })
            .collect();
        save_with_choice_on(&mut db).unwrap();
        assert_eq!(old_versions(&db, &edited), 2);
        assert!(
            old_versions(&db, &others) < 140,
            "the full vault was trimmed"
        );
        // Nothing stays marked as edited after the save.
        assert!(
            db.iter_all_entries()
                .all(|entry| !entry.custom_data.contains_key(UNSAVED_EDIT_KEY))
        );
    }

    /// Two edits of one item before a save keep both replaced versions, the
    /// original password among them.
    #[test]
    fn choice_on_keeps_every_version_replaced_since_the_last_save() {
        let mut db = new_kdbx_database();
        let others: Vec<_> = (0..140)
            .map(|index| saved_item(&mut db, &format!("o{index}"), 60 * 1024, 1990))
            .collect();
        let id = add_login_entry(&mut db, "mine", "u", "u", "original").unwrap();
        edit(&mut db, id, EditableField::Password, "second");
        edit(&mut db, id, EditableField::Password, "third");
        save_with_choice_on(&mut db).unwrap();
        let entry = db.entry(id).unwrap();
        let passwords: Vec<_> = entry
            .history
            .as_ref()
            .unwrap()
            .get_entries()
            .iter()
            .map(|version| version.get(fields::PASSWORD))
            .collect();
        assert_eq!(passwords, [Some("second"), Some("original")]);
        assert!(
            old_versions(&db, &others) < 140,
            "the full vault was trimmed"
        );
    }

    /// A restore replaces a version too, so the full-vault choice spares it.
    #[test]
    fn choice_on_keeps_the_version_a_restore_replaced() {
        let mut db = new_kdbx_database();
        let others: Vec<_> = (0..140)
            .map(|index| saved_item(&mut db, &format!("o{index}"), 60 * 1024, 1990))
            .collect();
        // Saved before this session, and older than everything else.
        let restored = saved_item(&mut db, "restored", 60 * 1024, 1971);
        restore_entry_version(&mut db, restored, 0, "member", "2026-12-01T02:00:00Z").unwrap();
        save_with_choice_on(&mut db).unwrap();
        let entry = db.entry(restored).unwrap();
        assert!(
            entry
                .history
                .as_ref()
                .unwrap()
                .get_entries()
                .iter()
                .any(|version| version
                    .get(fields::NOTES)
                    .is_some_and(|notes| notes.starts_with('m'))),
            "the version the restore replaced is gone"
        );
        assert!(
            old_versions(&db, &others) < 140,
            "the full vault was trimmed"
        );
    }

    /// Returns an unsaved-edit mark holding `value`.
    fn mark(value: &str) -> CustomDataItem {
        CustomDataItem {
            value: Some(CustomDataValue::String(value.to_owned())),
            last_modification_time: None,
        }
    }

    /// A file written elsewhere may carry the unsaved-edit mark. Opening removes it
    /// from every item and old version, so it keeps no version in a full vault.
    #[test]
    fn a_mark_carried_by_a_file_is_removed_at_open_and_locks_no_version() {
        let mut db = new_kdbx_database();
        let ids: Vec<_> = (0..40)
            .map(|index| {
                let id = saved_item(&mut db, &format!("o{index}"), 60 * 1024, 1990);
                let mut entry = db.entry_mut(id).unwrap();
                let mut version = entry.history.as_ref().unwrap().get_entries()[0].clone();
                version
                    .custom_data
                    .insert(UNSAVED_EDIT_KEY.to_owned(), mark("500"));
                replace_history(&mut entry, vec![version; 3]);
                // The first item has only marked old versions.
                if index > 0 {
                    let claim = if index == 1 { "many" } else { "500" };
                    entry
                        .custom_data
                        .insert(UNSAVED_EDIT_KEY.to_owned(), mark(claim));
                }
                id
            })
            .collect();
        let key = VaultKey::from_bytes([9; 32]);
        let mut db = open_kdbx_bytes(&save_kdbx_bytes(&db, &key).unwrap(), &key).unwrap();
        for &id in &ids {
            let entry = db.entry(id).unwrap();
            assert!(!carries_unsaved_mark(&entry), "a mark survived");
        }
        assert_eq!(old_versions(&db, &ids), 120);
        // A large file makes the vault full.
        let large = add_login_entry(&mut db, "large", "u", "u", "p").unwrap();
        let _ = db.entry_mut(large).unwrap().add_attachment(
            "large.bin",
            keepass::db::Value::unprotected(vec![3; 9 * 1024 * 1024]),
        );
        save_with_choice_on(&mut db).unwrap();
        assert!(old_versions(&db, &ids) < 120, "the full vault was trimmed");
    }

    /// A mark that holds no number stands for one replaced version.
    #[test]
    fn a_mark_that_is_not_a_number_counts_as_one_replaced_version() {
        let mut db = new_kdbx_database();
        let id = add_login_entry(&mut db, "t", "u", "u", "p").unwrap();
        let mut entry = db.entry_mut(id).unwrap();
        for value in [
            Some(CustomDataValue::String("many".to_owned())),
            Some(CustomDataValue::String("-3".to_owned())),
            Some(CustomDataValue::Binary(vec![7])),
            None,
        ] {
            entry.custom_data.insert(
                UNSAVED_EDIT_KEY.to_owned(),
                CustomDataItem {
                    value,
                    last_modification_time: None,
                },
            );
            assert_eq!(unsaved_replacements(&entry), 1);
        }
        mark_unsaved_edit(&mut entry);
        assert_eq!(unsaved_replacements(&entry), 2);
    }
}
