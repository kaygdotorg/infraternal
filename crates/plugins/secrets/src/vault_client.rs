//! A person's open vaults on their own device: read the items, change them, and seal the result for storage (#830).
//!
//! This is the client half of a personal vault. A device that holds the account key (after the passkey tap, D151) opens a
//! vault from the encrypted file a Secrets node stores, lists and edits its items in memory, and seals a new file to send
//! back. Only that sealed file leaves the device: the node and the server see ciphertext and a generation number (D404,
//! D491). The browser runs this same code compiled to WebAssembly, so there is one vault format and one set of checks.
//!
//! ## Items and fields
//!
//! The section shows an item as a name and an ordered list of typed fields (D455: text, hidden, URL, email, phone,
//! one-time code, date, note, file). In the KDBX file an item is an entry:
//! - the name is the entry title;
//! - each field's value is an entry string. The three fields every login has use the standard keys, so other KDBX readers
//!   see a normal login: `user` is `UserName`, `password` is `Password`, `site` is `URL`, `notes` is `Notes`. Any other
//!   field is stored under
//!   `infraternal.f.<field id>`;
//! - hidden and one-time-code values are stored as protected strings;
//! - the field order, names and types, and the item kind, are entry custom data (`infraternal.fields`, `infraternal.kind`).
//!
//! An entry without that custom data (written by another program, or by [`crate::kdbx::add_login_entry`]), or whose
//! layout breaks the limits an edit has (count, ids, sizes), is read from its standard strings: user name, password,
//! website and notes, then any other string as text, or as hidden when it is protected. So a vault made elsewhere
//! still shows everything it holds, each string once. A protected string is hidden whatever a layout says.
//!
//! ## Saving
//!
//! Every change of an item first copies the item into its history, exactly as other edits do (D405). A save is two steps
//! because the storage write happens elsewhere (over the network from a browser): [`OpenVault::seal`] makes the file for
//! the next generation without changing anything here, and once the node has stored it, [`OpenVault::committed`] reopens
//! that very file. The vault in memory is then exactly what is stored, history trimming included, and a refused write
//! leaves every unsaved change in place to try again.
//!
//! ## Wiping
//!
//! The vault key is wiped when an [`OpenVault`] drops, and so are protected strings (hidden and one-time-code values),
//! which the KDBX library keeps in wiped boxes. Plain strings it drops without wiping, so an [`OpenVault`] clears, when
//! it drops and before [`OpenVault::committed`] replaces its copy, every plain string it can reach: the strings and
//! custom data of every current item, group names and the vault's name and description. An edit clears the plain
//! strings it replaces or removes.
//!
//! What stays until the memory is reused: the plain strings of older versions in item history (the library gives no
//! mutable access to them, so clearing them needs a change in the library), attachment bytes, and the library's own
//! buffers from parsing or writing a file. Those buffers matter most: inside the encrypted file plain strings are
//! stored as clear text (only protected values get the file's inner cipher), so every save and open leaves the plain
//! strings of the whole vault in buffers the library frees without wiping. Clearing them needs a change in the
//! library too. Items handed out by [`OpenVault::items`] wipe their own values when dropped.

use crate::{
    envelope::{
        EnvelopeError, VaultEnvelope, VaultId, VaultKey, account_key_binding,
        validate_envelope_header, verify_and_open_vault_envelope,
    },
    kdbx::{
        KdbxError, MAX_EDITED_VALUE_BYTES, mark_unsaved_edit, new_kdbx_database, open_kdbx_bytes,
        seal_kdbx_update, snapshot_entry_into_history,
    },
    unlock::{UnlockError, VaultKeyWrap, VaultUnlockSession},
    write_proof::{
        ChainChunk, WriteChain, WriteProofError, WritePublicKey, WriteSigningKey, digest_from_hex,
        write_digest, write_proof_message,
    },
};
use keepass::{
    Database,
    db::{CustomDataItem, CustomDataValue, Entry, EntryId, Value, fields},
};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::{Zeroize as _, Zeroizing};

/// Custom-data key holding an item's field order, names and types as JSON.
const FIELDS_KEY: &str = "infraternal.fields";
/// Custom-data key holding an item's kind (`login` or `note`).
const KIND_KEY: &str = "infraternal.kind";
/// Prefix of the entry string that holds a field without a standard KDBX key.
const FIELD_VALUE_PREFIX: &str = "infraternal.f.";

/// The longest field id a client may give. Ids are made by the client and only need to be unique inside one item.
pub const MAX_FIELD_ID_BYTES: usize = 64;
/// The most fields one item may carry. A real login has a handful; this bounds what one save can ask of the codec.
pub const MAX_ITEM_FIELDS: usize = 64;
/// The longest item name or field name, in bytes.
pub const MAX_NAME_BYTES: usize = 512;
/// The longest `infraternal.fields` text read from a file (about 221 KiB): [`MAX_ITEM_FIELDS`] entries of the longest
/// id, name and type with every character escaped as `\uXXXX`, plus the JSON around them. Nothing an edit writes is
/// longer, so a longer one is not parsed at all.
const MAX_LAYOUT_BYTES: usize =
    MAX_ITEM_FIELDS * ((MAX_FIELD_ID_BYTES + MAX_NAME_BYTES + 8) * 6 + 32);

/// The nine field types of D455. The names are the ones the web section uses.
const FIELD_TYPES: [&str; 9] = [
    "text", "hidden", "url", "email", "phone", "otp", "date", "note", "file",
];

/// Why a vault could not be opened, changed or sealed. No variant carries a secret value.
#[derive(Debug, Error)]
pub enum VaultClientError {
    /// The account is locked, or the key wrap or file does not belong to this vault and account.
    #[error("unlock: {0}")]
    Unlock(#[from] UnlockError),
    /// The vault file could not be read, written or sealed.
    #[error("vault file: {0}")]
    Kdbx(#[from] KdbxError),
    /// A stored file is not the one expected: another vault, an older generation, or a different key.
    #[error("vault envelope: {0}")]
    Envelope(#[from] EnvelopeError),
    /// No item has this id.
    #[error("no such item")]
    ItemNotFound,
    /// A field or item failed the checks named here (type, id, size or count).
    #[error("invalid item: {0}")]
    InvalidItem(&'static str),
    /// A write could not be signed: a create came without its wrap (or a later write with one), a chunk size is zero,
    /// or the platform gave no randomness.
    #[error("write proof: {0}")]
    WriteProof(#[from] WriteProofError),
    /// The file is not the exact bytes this vault sealed last, so it gets no write proof.
    #[error("not the file this vault sealed")]
    NotSealedHere,
    /// A create's key wrap is not the one [`OpenVault::create`] made, so the create gets no proof.
    #[error("not the key wrap this vault was created with")]
    NotCreatedHere,
    /// The write key a host reports for the vault is not the one its vault key makes: another party created or
    /// replaced the vault, and it would accept that party's writes and refuse this device's (JU5 P2).
    #[error("the vault's stored write key is not its own")]
    ForeignWriteKey,
}

/// A sealed file ready to upload: the proof for chunk 0, the key on a create, and every chunk's place and link
/// ([`crate::write_proof`]). The sender sends chunk `i` as `file[offset..offset + len]` with its `next_link`; the
/// proof (and, on a create, the key) goes on chunk 0 only, and a create's wrap on its last chunk only.
#[derive(Debug)]
pub struct SignedUpload {
    /// The generation the write replaces (`0` for a create).
    pub expected_generation: u64,
    /// The envelope's request id.
    pub request_id: String,
    /// The file length in bytes.
    pub total_bytes: usize,
    /// The composite proof (unpadded base64url), sent on chunk 0.
    pub write_proof: String,
    /// The vault's write key, sent on chunk 0 of a create only.
    pub write_public_key: Option<WritePublicKey>,
    /// Lowercase hex SHA-256 of the write key (its short form), which a host's vault list names.
    pub write_key_sha256: String,
    /// SHA-256 of the signed message: the `write_digest` a host's save receipt for this write must carry (#887).
    pub write_digest: [u8; 32],
    /// The chunks in upload order.
    pub chunks: Vec<ChainChunk>,
}

/// What kind of item this is. A login shows its first plain field in lists; a note shows "Note".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ItemKind {
    /// A sign-in: user name, password, website and anything else.
    Login,
    /// Free text and fields with no sign-in.
    Note,
}

/// One field of an item, in the order the person put it. `value` is wiped from memory when dropped.
///
/// Its `Debug` output names the field but never shows the value, so a stray `{:?}` in a log or a failed assertion
/// cannot print a secret.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemField {
    /// Unique inside the item. `user`, `password` and `site` map to the standard KDBX keys.
    pub id: String,
    /// The name the person sees ("Username", "Recovery key").
    pub key: String,
    /// One of the nine D455 types.
    #[serde(rename = "type")]
    pub field_type: String,
    /// The value. A hidden field's value is a secret.
    pub value: Zeroizing<String>,
}

/// One item as a client draws it.
///
/// Its `Debug` output shows the id, kind, time and field layout only: the name and every value are vault content and
/// stay out of logs.
#[derive(Clone, PartialEq, Eq, Serialize)]
pub struct Item {
    /// The KDBX entry id (a UUID in text).
    pub id: String,
    /// The item's name.
    pub name: String,
    /// Login or note.
    pub kind: ItemKind,
    /// When it last changed, as Unix seconds, if the file says.
    pub changed: Option<i64>,
    /// Its fields in order.
    pub fields: Vec<ItemField>,
}

impl std::fmt::Debug for ItemField {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ItemField")
            .field("id", &self.id)
            .field("key", &self.key)
            .field("field_type", &self.field_type)
            .field("value", &format_args!("[REDACTED]"))
            .finish()
    }
}

impl std::fmt::Debug for Item {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Item")
            .field("id", &self.id)
            .field("name", &format_args!("[REDACTED]"))
            .field("kind", &self.kind)
            .field("changed", &self.changed)
            .field("fields", &self.fields)
            .finish()
    }
}

/// The name, id and type of one field, as kept in `infraternal.fields`. The value lives in its entry string.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FieldLayout {
    /// The field's id ([`ItemField::id`]); it names the entry string holding the value.
    id: String,
    /// The name the person sees ([`ItemField::key`]).
    key: String,
    /// One of the nine D455 types ([`ItemField::field_type`]).
    #[serde(rename = "type")]
    field_type: String,
}

/// One vault opened on this device: its key, the database in memory, and the generation it was read at.
///
/// The key never leaves this value: a caller (the browser module included) asks it to read, change or seal, and gets
/// items or sealed files back. It signs write proofs only for the file it sealed last, so whoever can call it (a page
/// script included) cannot make it sign anything else.
pub struct OpenVault {
    /// The vault's id; every file and proof is checked against it.
    id: VaultId,
    /// The vault key. Wiped when dropped.
    key: VaultKey,
    /// The key binding of `key`, as files carry it.
    binding: String,
    /// The generation this copy was read at or last committed as (0 for a new vault).
    generation: u64,
    /// The decrypted vault.
    db: Database,
    /// SHA-256 of the exact bytes of the file [`Self::seal`] made last for this generation (its JSON as
    /// `serde_json` writes it), if any. Only that file gets a proof.
    sealed: Option<[u8; 32]>,
    /// The key wrap [`Self::create`] made, until the first write is stored. A create's proof binds only this wrap (JU5
    /// P3): another one would lock every other device out of the vault. `None` for a vault opened from storage.
    created_wrap: Option<VaultKeyWrap>,
}

impl OpenVault {
    /// Makes a new, empty personal vault: a fresh id and key, the key wrapped under the account key, and generation 0.
    /// Nothing is stored yet; [`Self::seal`] gives the first file (generation 1).
    ///
    /// # Errors
    /// [`VaultClientError::Unlock`] when the session is locked; [`VaultClientError::Envelope`] when randomness is
    /// unavailable.
    pub fn create(
        session: &VaultUnlockSession,
        name: &str,
    ) -> Result<(Self, VaultKeyWrap), VaultClientError> {
        check_name(name)?;
        let id = VaultId::generate()?;
        let key = VaultKey::generate()?;
        let wrap = session.wrap_personal_vault_key(&id, &key)?;
        let binding = account_key_binding(&key);
        let mut db = new_kdbx_database();
        db.meta.database_name = Some(name.to_owned());
        Ok((
            Self {
                id,
                key,
                binding,
                generation: 0,
                db,
                sealed: None,
                created_wrap: Some(wrap.clone()),
            },
            wrap,
        ))
    }

    /// The vault's name. It is stored inside the encrypted file, so only devices that can open the vault see it.
    #[must_use]
    pub fn name(&self) -> &str {
        self.db.meta.database_name.as_deref().unwrap_or("")
    }

    /// Renames the vault; the change is saved by the next [`Self::seal`].
    ///
    /// # Errors
    /// [`VaultClientError::InvalidItem`] for an empty or too long name.
    pub fn rename(&mut self, name: &str) -> Result<(), VaultClientError> {
        check_name(name)?;
        // The old name is as private as the vault's items; wipe it rather than leave it in freed memory.
        if let Some(previous) = self.db.meta.database_name.as_mut() {
            previous.zeroize();
        }
        self.db.meta.database_name = Some(name.to_owned());
        Ok(())
    }

    /// Opens a stored vault: unwraps its key with the session's account key, checks the file belongs to this vault, is
    /// not older than `min_generation`, and decrypts and reads it. `expected_binding` pins the key seen before, when the
    /// caller has one, so a swapped key wrap is refused.
    ///
    /// # Errors
    /// [`VaultClientError::Unlock`] for a locked session, a foreign or swapped wrap, or a rolled-back file;
    /// [`VaultClientError::Kdbx`] when the decrypted file is not a readable vault.
    pub fn open(
        session: &VaultUnlockSession,
        id: &VaultId,
        wrap: &VaultKeyWrap,
        expected_binding: Option<&str>,
        envelope: &VaultEnvelope,
        min_generation: u64,
    ) -> Result<Self, VaultClientError> {
        let (key, plaintext) =
            session.open_personal_vault(id, wrap, expected_binding, envelope, min_generation)?;
        let db = open_kdbx_bytes(&plaintext, &key)?;
        let binding = account_key_binding(&key);
        Ok(Self {
            id: id.clone(),
            key,
            binding,
            generation: envelope.generation,
            db,
            sealed: None,
            created_wrap: None,
        })
    }

    /// The vault's id.
    #[must_use]
    pub fn id(&self) -> &VaultId {
        &self.id
    }

    /// The key binding to pin for the next open (see [`Self::open`]).
    #[must_use]
    pub fn binding(&self) -> &str {
        &self.binding
    }

    /// The generation this copy was read at, or committed as. A new vault not yet stored is at 0.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Every item outside the recycle bin, in file order.
    #[must_use]
    pub fn items(&self) -> Vec<Item> {
        let bin = self.db.recycle_bin().map(|group| group.id());
        self.db
            .iter_all_entries()
            .filter(|entry| bin != Some(entry.parent().id()))
            .map(|entry| item_of(&entry))
            .collect()
    }

    /// One field's value, as [`Self::items`] would show it, read from that one item only: for Reveal, Copy and the
    /// edit form, without copying every other value in the vault.
    ///
    /// # Errors
    /// [`VaultClientError::ItemNotFound`] for an item that does not exist (or is in the recycle bin) or a field it does
    /// not have.
    pub fn field_value(
        &self,
        item_id: &str,
        field_id: &str,
    ) -> Result<Zeroizing<String>, VaultClientError> {
        let bin = self.db.recycle_bin().map(|group| group.id());
        let entry = self
            .db
            .iter_all_entries()
            .filter(|entry| bin != Some(entry.parent().id()))
            .find(|entry| entry.id().uuid().to_string() == item_id)
            .ok_or(VaultClientError::ItemNotFound)?;
        let mut item = item_of(&entry);
        let index = item
            .fields
            .iter()
            .position(|field| field.id == field_id)
            .ok_or(VaultClientError::ItemNotFound)?;
        // Moved out, not copied: the other fields' values are wiped when `item` drops.
        Ok(std::mem::replace(
            &mut item.fields[index].value,
            Zeroizing::new(String::new()),
        ))
    }

    /// Adds an item and returns its id. The fields are checked as in [`Self::replace_item`].
    ///
    /// # Errors
    /// [`VaultClientError::InvalidItem`] when a name, id, type, size or count is out of bounds.
    pub fn add_item(
        &mut self,
        name: &str,
        kind: ItemKind,
        item_fields: &[ItemField],
    ) -> Result<String, VaultClientError> {
        check_item(name, item_fields)?;
        let mut root = self.db.root_mut();
        let mut entry = root.add_entry();
        write_item(&mut entry, name, kind, item_fields)?;
        mark_unsaved_edit(&mut entry);
        Ok(entry.id().uuid().to_string())
    }

    /// Replaces an item's name and fields. The item as it was goes into its history first (D405), so nothing is lost; a
    /// field missing from `item_fields` is removed from the current version only.
    ///
    /// # Errors
    /// [`VaultClientError::ItemNotFound`], or [`VaultClientError::InvalidItem`] as for [`Self::add_item`].
    pub fn replace_item(
        &mut self,
        item_id: &str,
        name: &str,
        item_fields: &[ItemField],
    ) -> Result<(), VaultClientError> {
        check_item(name, item_fields)?;
        let id = self.entry_id(item_id)?;
        let mut entry = self
            .db
            .entry_mut(id)
            .ok_or(VaultClientError::ItemNotFound)?;
        let kind = kind_of(&entry);
        snapshot_entry_into_history(&mut entry);
        write_item(&mut entry, name, kind, item_fields)?;
        mark_unsaved_edit(&mut entry);
        Ok(())
    }

    /// Seals the vault as it is now into the file for the next generation, without changing anything else here.
    /// Serialize it with `serde_json` (the browser module returns that text), sign those bytes with
    /// [`Self::sign_upload`], send them to the Secrets host as a conditional write for [`Self::generation`], then call
    /// [`Self::committed`] with it. Sealing again replaces the file that can be signed.
    ///
    /// # Errors
    /// [`VaultClientError::Kdbx`] when the file could not be written, or would not open again.
    pub fn seal(&mut self, request_id: &str) -> Result<VaultEnvelope, VaultClientError> {
        let sealed = seal_kdbx_update(
            &mut self.db,
            &self.id,
            self.generation,
            &self.key,
            request_id,
        )?;
        // Dropping the update leaves the database unchanged; `committed` reads the stored file instead of adopting.
        let envelope = sealed.envelope.clone();
        let file = serde_json::to_vec(&envelope)
            .map_err(|_| EnvelopeError::InvalidEncoding("envelope"))?;
        self.sealed = Some(sealed_digest(&file));
        Ok(envelope)
    }

    /// Checks the write key a host reports for this vault against the one its vault key makes (JU5 P2): `reported` is
    /// the key's short form (lowercase hex SHA-256, as a vault list names it) or the full key (unpadded base64url, as a
    /// head returns it). A vault whose stored key is someone else's must not be used: that party can overwrite it and
    /// this device cannot save to it. Callers check before they show or edit an opened vault.
    ///
    /// # Errors
    /// [`VaultClientError::ForeignWriteKey`] for any other key, or text that is neither form.
    pub fn check_write_key(&self, reported: &str) -> Result<(), VaultClientError> {
        let own = self.write_public_key();
        let matches = if reported.len() == 64 {
            reported == own.sha256_hex()
        } else {
            WritePublicKey::from_b64(reported).is_ok_and(|key| key == own)
        };
        if matches {
            Ok(())
        } else {
            Err(VaultClientError::ForeignWriteKey)
        }
    }

    /// The vault's public write key, sent with its first write so the Secrets node can check every later one (#830).
    #[must_use]
    pub fn write_public_key(&self) -> WritePublicKey {
        WriteSigningKey::derive(&self.key, &self.id).public()
    }

    /// Signs the upload of `file`, the exact bytes of the envelope [`Self::seal`] made last, as the write over the
    /// vault's current generation: one composite ML-DSA-65 + Ed25519 proof over the chain head, so a relaying server
    /// cannot forge, replay, splice or cut the write ([`crate::write_proof`], D434). A create (the vault is at
    /// generation 0) passes `wrap`, the exact key-wrap bytes stored with the vault; any later write passes `None`.
    /// Chunk 0 holds at most `first_chunk_bytes` and later chunks at most `chunk_bytes`.
    ///
    /// Only the sealed file is signed, byte for byte; the vault is not a signing service for files it did not make.
    ///
    /// # Errors
    /// [`VaultClientError::NotSealedHere`] for any other bytes; [`VaultClientError::NotCreatedHere`] for a create
    /// whose wrap is not the one [`Self::create`] made; [`VaultClientError::Envelope`] when the file is not
    /// this vault's next generation under its key; [`VaultClientError::WriteProof`] when the wrap does not match create
    /// or update, a size is zero, or signing fails.
    pub fn sign_upload(
        &self,
        file: &[u8],
        wrap: Option<&[u8]>,
        first_chunk_bytes: usize,
        chunk_bytes: usize,
    ) -> Result<SignedUpload, VaultClientError> {
        if self.sealed != Some(sealed_digest(file)) {
            return Err(VaultClientError::NotSealedHere);
        }
        // The digest above already ties `file` to the envelope `seal` made; these checks name the reason a stale or
        // foreign file would fail, and keep the signed fields tied to this vault if `seal` ever changes.
        let envelope: VaultEnvelope =
            serde_json::from_slice(file).map_err(|_| EnvelopeError::InvalidEncoding("envelope"))?;
        validate_envelope_header(&envelope)?;
        if envelope.vault_id != self.id {
            return Err(EnvelopeError::VaultIdMismatch.into());
        }
        if envelope.account_key_binding != self.binding {
            return Err(EnvelopeError::KeyBindingMismatch.into());
        }
        if Some(envelope.generation) != self.generation.checked_add(1) {
            return Err(EnvelopeError::InvalidGeneration(envelope.generation).into());
        }
        let create = self.generation == 0;
        if create != wrap.is_some() {
            return Err(WriteProofError::InvalidRequest.into());
        }
        if let Some(wrap) = wrap {
            self.check_created_wrap(wrap)?;
        }
        let chain = WriteChain::build(file, first_chunk_bytes, chunk_bytes, wrap)?;
        let message = write_proof_message(
            &self.id,
            self.generation,
            envelope.generation,
            &envelope.request_id,
            file.len() as u64,
            &digest_from_hex(&envelope.ciphertext_sha256)?,
            &chain.head,
        )?;
        let key = WriteSigningKey::derive(&self.key, &self.id);
        let public = key.public();
        Ok(SignedUpload {
            expected_generation: self.generation,
            request_id: envelope.request_id,
            total_bytes: file.len(),
            write_digest: write_digest(&message),
            write_proof: key.prove_write(&message)?,
            write_key_sha256: public.sha256_hex(),
            write_public_key: create.then_some(public),
            chunks: chain.chunks,
        })
    }

    /// Checks that `wrap`, the bytes a create will send and bind, is the wrap [`Self::create`] made: it parses as a
    /// [`VaultKeyWrap`] (unknown fields refused) equal to that one. Another spelling of the same wrap passes, since
    /// every device reads it as the same wrap; any other wrap (corrupt, another vault's, or one whose ciphertext the
    /// account key cannot open) would lock every other device out of the vault, so the vault does not sign it.
    fn check_created_wrap(&self, wrap: &[u8]) -> Result<(), VaultClientError> {
        let sent: VaultKeyWrap =
            serde_json::from_slice(wrap).map_err(|_| VaultClientError::NotCreatedHere)?;
        if self.created_wrap.as_ref() != Some(&sent) {
            return Err(VaultClientError::NotCreatedHere);
        }
        Ok(())
    }

    /// Takes the file the node has now stored (made by [`Self::seal`]) as this vault's state: it is opened, checked to be
    /// the next generation of this vault, and replaces the copy in memory.
    ///
    /// # Errors
    /// [`VaultClientError::Envelope`] when the file is not the next generation of this vault; [`VaultClientError::Kdbx`]
    /// when it does not open. Either way the vault in memory is unchanged.
    pub fn committed(&mut self, envelope: &VaultEnvelope) -> Result<(), VaultClientError> {
        let next = self
            .generation
            .checked_add(1)
            .ok_or(KdbxError::SaveFailed)?;
        if envelope.generation != next {
            return Err(EnvelopeError::InvalidGeneration(envelope.generation).into());
        }
        let plaintext = verify_and_open_vault_envelope(envelope, &self.id, next, &self.key)?;
        let stored = open_kdbx_bytes(&plaintext, &self.key)?;
        // The copy being replaced goes the way a closed vault does (see the module docs on wiping).
        wipe_plain_values(&mut std::mem::replace(&mut self.db, stored));
        self.generation = next;
        // A seal was for the generation before; the next one needs a new seal. The create is done.
        self.sealed = None;
        self.created_wrap = None;
        Ok(())
    }

    /// Finds the entry whose UUID text is `item_id`.
    fn entry_id(&self, item_id: &str) -> Result<EntryId, VaultClientError> {
        self.db
            .iter_all_entries()
            .map(|entry| entry.id())
            .find(|id| id.uuid().to_string() == item_id)
            .ok_or(VaultClientError::ItemNotFound)
    }
}

impl Drop for OpenVault {
    fn drop(&mut self) {
        wipe_plain_values(&mut self.db);
    }
}

/// Clears the plain strings of `db` that the KDBX library would drop without wiping: every current item's strings and
/// custom data, group names, and the vault's name and description. What it cannot reach is listed in the module docs.
fn wipe_plain_values(db: &mut Database) {
    db.foreach_entry_mut(|mut entry| {
        for value in entry.fields.values_mut() {
            // Protected values wipe themselves on drop.
            if let Value::Unprotected(text) = value {
                text.zeroize();
            }
        }
        for item in entry.custom_data.values_mut() {
            if let Some(CustomDataValue::String(text)) = &mut item.value {
                text.zeroize();
            }
        }
    });
    db.foreach_group_mut(|mut group| group.name.zeroize());
    for text in [
        &mut db.meta.database_name,
        &mut db.meta.database_description,
    ]
    .into_iter()
    .flatten()
    {
        text.zeroize();
    }
}

/// The SHA-256 of a sealed file's exact bytes, kept to recognise the file a vault sealed (see
/// [`OpenVault::sign_upload`]).
fn sealed_digest(file: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut digest = [0u8; 32];
    digest.copy_from_slice(&sha2::Sha256::digest(file));
    digest
}

/// The KDBX string key that holds field `id`.
fn value_key(id: &str) -> String {
    match id {
        "user" => fields::USERNAME.to_owned(),
        "password" => fields::PASSWORD.to_owned(),
        "site" => fields::URL.to_owned(),
        "notes" => fields::NOTES.to_owned(),
        other => format!("{FIELD_VALUE_PREFIX}{other}"),
    }
}

/// Whether a field type is stored as a protected string.
fn is_secret(field_type: &str) -> bool {
    matches!(field_type, "hidden" | "otp")
}

/// Checks a vault name: not empty and at most [`MAX_NAME_BYTES`].
fn check_name(name: &str) -> Result<(), VaultClientError> {
    if name.trim().is_empty() || name.len() > MAX_NAME_BYTES {
        return Err(VaultClientError::InvalidItem("vault name"));
    }
    Ok(())
}

/// Checks a name and fields before anything is written.
fn check_item(name: &str, item_fields: &[ItemField]) -> Result<(), VaultClientError> {
    if name.len() > MAX_NAME_BYTES {
        return Err(VaultClientError::InvalidItem("name too long"));
    }
    if item_fields.len() > MAX_ITEM_FIELDS {
        return Err(VaultClientError::InvalidItem("too many fields"));
    }
    for (index, field) in item_fields.iter().enumerate() {
        if field.id.is_empty()
            || field.id.len() > MAX_FIELD_ID_BYTES
            || !field
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(VaultClientError::InvalidItem("field id"));
        }
        if item_fields[..index]
            .iter()
            .any(|earlier| earlier.id == field.id)
        {
            return Err(VaultClientError::InvalidItem("duplicate field id"));
        }
        if !FIELD_TYPES.contains(&field.field_type.as_str()) {
            return Err(VaultClientError::InvalidItem("field type"));
        }
        if field.key.len() > MAX_NAME_BYTES {
            return Err(VaultClientError::InvalidItem("field name too long"));
        }
        if let Some(limit) = MAX_EDITED_VALUE_BYTES
            && field.value.len() > limit
        {
            return Err(KdbxError::ValueTooLarge { limit }.into());
        }
    }
    Ok(())
}

/// Writes an item's name, kind and fields over the entry's current version. Strings of fields that are gone are removed.
fn write_item(
    entry: &mut Entry,
    name: &str,
    kind: ItemKind,
    item_fields: &[ItemField],
) -> Result<(), VaultClientError> {
    let kept: Vec<String> = item_fields
        .iter()
        .map(|field| value_key(&field.id))
        .collect();
    // Every current plain string is cleared before it is dropped or replaced below: the library would free it as is.
    // (Its copy in the item's history stays; see the module docs on wiping.)
    for value in entry.fields.values_mut() {
        if let Value::Unprotected(text) = value {
            text.zeroize();
        }
    }
    // A string no field uses any more goes: the person deleted that field. The old version keeps it in history.
    entry
        .fields
        .retain(|key, _| key == fields::TITLE || kept.contains(key));
    entry.set_unprotected(fields::TITLE, name);
    for field in item_fields {
        let key = value_key(&field.id);
        if is_secret(&field.field_type) {
            entry.set_protected(key, field.value.as_str());
        } else {
            entry.set_unprotected(key, field.value.as_str());
        }
    }
    let layout: Vec<FieldLayout> = item_fields
        .iter()
        .map(|field| FieldLayout {
            id: field.id.clone(),
            key: field.key.clone(),
            field_type: field.field_type.clone(),
        })
        .collect();
    let layout =
        serde_json::to_string(&layout).map_err(|_| VaultClientError::InvalidItem("layout"))?;
    set_custom(entry, FIELDS_KEY, layout);
    set_custom(
        entry,
        KIND_KEY,
        match kind {
            ItemKind::Login => "login",
            ItemKind::Note => "note",
        }
        .to_owned(),
    );
    // History is dropped oldest first by this stamp, which each snapshot keeps.
    entry.times.last_modification = Some(keepass::db::Times::now());
    Ok(())
}

/// Sets one string of entry custom data.
fn set_custom(entry: &mut Entry, key: &str, value: String) {
    entry.custom_data.insert(
        key.to_owned(),
        CustomDataItem {
            value: Some(CustomDataValue::String(value)),
            last_modification_time: None,
        },
    );
}

/// Reads one string of entry custom data.
fn custom<'e>(entry: &'e Entry, key: &str) -> Option<&'e str> {
    match entry.custom_data.get(key)?.value.as_ref()? {
        CustomDataValue::String(text) => Some(text),
        CustomDataValue::Binary(_) => None,
    }
}

/// The item's kind: what the custom data says, else a login when it has a user name, password or website.
fn kind_of(entry: &Entry) -> ItemKind {
    match custom(entry, KIND_KEY) {
        Some("note") => ItemKind::Note,
        Some(_) => ItemKind::Login,
        None if [fields::USERNAME, fields::PASSWORD, fields::URL]
            .iter()
            .any(|key| entry.get(key).is_some_and(|value| !value.is_empty())) =>
        {
            ItemKind::Login
        }
        None => ItemKind::Note,
    }
}

/// Reads an entry as an item: from its field layout when it has one an edit could have written, else from its strings
/// (see the module doc).
fn item_of(entry: &Entry) -> Item {
    let item_fields = custom(entry, FIELDS_KEY)
        .and_then(|json| laid_out_fields(entry, json))
        .unwrap_or_else(|| foreign_fields(entry));
    Item {
        id: entry.id().uuid().to_string(),
        name: entry.get(fields::TITLE).unwrap_or_default().to_owned(),
        kind: kind_of(entry),
        changed: entry
            .times
            .last_modification
            .map(|time| time.assume_utc().unix_timestamp()),
        fields: item_fields,
    }
}

/// The fields `layout` (the entry's `infraternal.fields` text) names, with their values, or `None` when the layout is
/// not one an edit could have written.
///
/// A file can come from anywhere (another program, an old copy, a damaged sync), so its layout is held to the limits
/// of [`check_item`] before any value is read: its length, the field count, id format, unique ids, known types and
/// name sizes. That keeps a layout from naming one large value thousands of times and multiplying it in memory. A
/// value over the edit size limit refuses the layout too. A refused layout costs nothing: the entry is then read as a
/// file without one, which shows each string once.
///
/// A protected string is shown as `hidden` whatever type the layout gives it, so a layout cannot turn a password into
/// plain text that lists show.
fn laid_out_fields(entry: &Entry, layout: &str) -> Option<Vec<ItemField>> {
    if layout.len() > MAX_LAYOUT_BYTES {
        return None;
    }
    let layout: Vec<FieldLayout> = serde_json::from_str(layout).ok()?;
    if layout.len() > MAX_ITEM_FIELDS {
        return None;
    }
    let mut item_fields: Vec<ItemField> = layout
        .into_iter()
        .map(|field| ItemField {
            id: field.id,
            key: field.key,
            field_type: field.field_type,
            value: Zeroizing::new(String::new()),
        })
        .collect();
    check_item("", &item_fields).ok()?;
    for field in &mut item_fields {
        let Some(stored) = entry.fields.get(&value_key(&field.id)) else {
            continue;
        };
        if MAX_EDITED_VALUE_BYTES.is_some_and(|limit| stored.get().len() > limit) {
            return None;
        }
        if stored.is_protected() && !is_secret(&field.field_type) {
            "hidden".clone_into(&mut field.field_type);
        }
        field.value = Zeroizing::new(stored.get().clone());
    }
    Some(item_fields)
}

/// The fields of an entry written without our layout: the standard strings first, then the others by name. A
/// protected string is always `hidden`.
fn foreign_fields(entry: &Entry) -> Vec<ItemField> {
    let standard = [
        ("user", fields::USERNAME, "Username", "text"),
        ("password", fields::PASSWORD, "Password", "hidden"),
        ("site", fields::URL, "Website", "url"),
        ("notes", fields::NOTES, "Notes", "note"),
    ];
    let mut out: Vec<ItemField> = standard
        .iter()
        .filter_map(|(id, key, name, field_type)| {
            let value = entry
                .fields
                .get(*key)
                .filter(|value| !value.get().is_empty())?;
            let field_type: &str = if value.is_protected() && !is_secret(field_type) {
                "hidden"
            } else {
                field_type
            };
            Some(ItemField {
                id: (*id).to_owned(),
                key: (*name).to_owned(),
                field_type: field_type.to_owned(),
                value: Zeroizing::new(value.get().clone()),
            })
        })
        .collect();
    let mut others: Vec<(&String, _)> = entry
        .fields
        .iter()
        .filter(|(key, _)| {
            ![
                fields::TITLE,
                fields::USERNAME,
                fields::PASSWORD,
                fields::URL,
                fields::NOTES,
            ]
            .contains(&key.as_str())
        })
        .collect();
    others.sort_by(|left, right| left.0.cmp(right.0));
    for (index, (key, value)) in others.into_iter().enumerate() {
        out.push(ItemField {
            id: format!("f{index}"),
            key: key.clone(),
            field_type: if value.is_protected() {
                "hidden"
            } else {
                "text"
            }
            .to_owned(),
            value: Zeroizing::new(value.get().clone()),
        });
    }
    out
}

/// Round trips, history, limits, rollback refusal and entries written by other apps.
#[cfg(test)]
#[path = "vault_client_tests.rs"]
mod tests;
