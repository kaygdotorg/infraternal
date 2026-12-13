//! The browser's personal vaults (#830): make, open, read, change and seal them inside the module.
//!
//! The page calls these on its unlocked [`Session`]. Every vault key stays in the module, held by the session's open
//! vaults, and is forgotten by `lock()` or `closeVault`. What crosses to the page:
//! - item names and plain field values, so the section can draw lists;
//! - a hidden or one-time-code value only when the page asks for that one field ([`Session::reveal_field`]);
//! - sealed files and key wraps, which are ciphertext for the Secrets node and the server.
//!
//! Messages cross as JSON text; the field shape is the core's [`ItemField`] (`id`, `key`, `type`, `value`).
//!
//! ## What the module wipes, and what it cannot
//!
//! Text the page passes in is copied into the module's memory, and text handed back is copied out of it; the
//! generated glue frees those buffers without clearing them, and freed memory stays readable in the page. So every
//! call that carries item values:
//! - takes its text by value and wipes the module's copy when done (`addItem`, `replaceItem`, and the names given
//!   to `createVault` and `renameVault`);
//! - builds what it returns in a wiped buffer of exactly the right size and turns it into the page's string straight
//!   from there (`vaultItems`, `revealField`), so no copy is left behind by a growing buffer, or makes the page's
//!   string straight from the vault's own copy (`vaultName`);
//! - runs inside [`scrubbed`], which clears the stack it used.
//!
//! Not covered, and not reachable from Rust: the page's own strings (JavaScript strings cannot be cleared and live
//! until the garbage collector reuses them), and the JSON parser's scratch buffer, which holds a value only while it
//! un-escapes one (a value with `\` escapes, such as a quote or a non-ASCII character spelled `\u…`).
//!
//! Not covered either: the glue's realloc while it copies text in. The glue first allocates one byte per UTF-16 unit
//! and copies the leading ASCII characters; at the first non-ASCII character it grows the buffer to three bytes per
//! remaining unit with the module's realloc, then shrinks it to the encoded length. When a resize cannot happen in
//! place, the allocator moves the buffer and frees the old block without clearing it, so what was copied so far stays
//! in freed module memory until it is reused: the whole text before its first non-ASCII character. For `addItem` and
//! `replaceItem` that text is the item's whole fields JSON, so it can hold every value ahead of that character,
//! hidden ones included; for `createVault` and `renameVault` it is the name. A moved shrink could leave the whole
//! text, though the allocator this module uses shrinks in place. The wipe above clears only the final buffer this
//! code receives.
//! Closing this needs either a module allocator that clears every block it frees, a cost on every free for a page
//! whose own strings stay readable anyway, or text passed in as bytes the page encodes, which only moves the copy into
//! a page buffer of the same kind. Text that is all ASCII takes no realloc and is fully covered.

use crate::{Session, message, scrubbed, text};
use infraternal_plugin_secrets::{
    envelope::{VaultEnvelope, VaultId},
    unlock::VaultKeyWrap,
    vault_client::{Item, ItemField, ItemKind, OpenVault, VaultClientError},
    write_proof::{WritePublicKey, digest_to_hex, link_to_b64},
};
use serde::Serialize;
use wasm_bindgen::prelude::{JsError, JsValue, wasm_bindgen};
use zeroize::Zeroizing;

/// A signed upload as the page sends it (see `vaultSignUpload`).
#[derive(Serialize)]
struct UploadPlan<'a> {
    /// The generation the write replaces (0 for a create).
    expected_generation: u64,
    /// The envelope's request id.
    request_id: &'a str,
    /// The file length in UTF-8 bytes.
    total_bytes: usize,
    /// The composite proof, unpadded base64url, for chunk 0.
    write_proof: &'a str,
    /// The write key for chunk 0 of a create; null on any later write.
    write_public_key: Option<String>,
    /// Lowercase hex SHA-256 of the write key.
    write_key_sha256: &'a str,
    /// Lowercase hex SHA-256 of the signed message, which the host's save receipt names.
    write_digest: String,
    /// The chunks in upload order.
    chunks: Vec<PlannedChunk>,
}

/// One chunk of an upload: send `envelope` bytes `offset..offset + len` with `next_link`.
#[derive(Serialize)]
struct PlannedChunk {
    /// Byte offset in the file.
    offset: usize,
    /// Byte length (at least 1).
    len: usize,
    /// The link of the next chunk (or the terminator), unpadded base64url.
    next_link: String,
}

/// A new vault: its id, the wrapped key to store with the account, and the binding to pin.
#[derive(Serialize)]
struct Created {
    /// The new vault's id.
    vault_id: String,
    /// The vault key wrapped under the account key, to store with the vault.
    wrap: VaultKeyWrap,
    /// The key binding, to pin when the vault is opened later.
    binding: String,
}

/// One field as the page sees it in a list: a secret's value is left out (`value` is null and `secret` is true).
#[derive(Serialize)]
struct ShownField<'a> {
    /// The field's id within its item, stable across edits; `revealField` takes it.
    id: &'a str,
    /// The field's label, as the person named it.
    key: &'a str,
    /// The field's type (`text`, `url`, `hidden`, `otp` and so on), sent as `type`.
    #[serde(rename = "type")]
    field_type: &'a str,
    /// The value of a plain field; `None` (null on the page) for a secret one.
    value: Option<&'a str>,
    /// Whether the value is left in the module until the page asks for it with `revealField`.
    secret: bool,
}

/// One item as the page sees it in a list.
#[derive(Serialize)]
struct ShownItem<'a> {
    /// The item's id, stable across edits; `replaceItem` and `revealField` take it.
    id: &'a str,
    /// The item's title.
    name: &'a str,
    /// Whether it is a login or a note.
    kind: ItemKind,
    /// When the item last changed, in Unix seconds, if the file records it.
    changed: Option<i64>,
    /// The item's fields in the person's order, secret values left out.
    fields: Vec<ShownField<'a>>,
}

/// Whether a field type's value stays in the module until asked for.
fn secret(field_type: &str) -> bool {
    matches!(field_type, "hidden" | "otp")
}

/// An item with its secret values left out.
fn shown(item: &Item) -> ShownItem<'_> {
    ShownItem {
        id: &item.id,
        name: &item.name,
        kind: item.kind,
        changed: item.changed,
        fields: item
            .fields
            .iter()
            .map(|field| ShownField {
                id: &field.id,
                key: &field.key,
                field_type: &field.field_type,
                value: (!secret(&field.field_type)).then_some(field.value.as_str()),
                secret: secret(&field.field_type),
            })
            .collect(),
    }
}

/// Reads an item kind from the page.
fn kind(value: &str) -> Result<ItemKind, JsError> {
    match value {
        "login" => Ok(ItemKind::Login),
        "note" => Ok(ItemKind::Note),
        _ => Err(JsError::new("unknown item kind")),
    }
}

#[wasm_bindgen]
impl Session {
    /// Makes a new empty vault and keeps it open. Returns `{vault_id, wrap, binding}`; store the wrap with the account
    /// and seal the vault for its first file.
    ///
    /// # Errors
    /// Fails while locked.
    #[wasm_bindgen(js_name = createVault)]
    pub fn create_vault(&mut self, name: String) -> Result<String, JsError> {
        // The vault name is as private as the vault's items: the module's copy is wiped on return.
        let name = Zeroizing::new(name);
        let (vault, wrap) =
            scrubbed(|| OpenVault::create(&self.inner, &name)).map_err(JsError::from)?;
        let created = Created {
            vault_id: vault.id().as_str().to_owned(),
            wrap,
            binding: vault.binding().to_owned(),
        };
        self.vaults.insert(created.vault_id.clone(), vault);
        text(&created)
    }

    /// Opens a stored vault from its wrap and file and keeps it open. `binding` is the one pinned before, or empty;
    /// `min_generation` is the newest generation this device has seen. `write_key` is the write key the storing
    /// device reports for the vault, as its short form (a list entry) or the full key (a head): it must be the key
    /// this vault's key makes, or the vault stays closed, because a device holding another key would take that
    /// party's writes and refuse this device's (JU5 P2). This is the only place the reported key is compared.
    ///
    /// # Errors
    /// Fails while locked, for a wrap or file of another vault or key, for an older file, a file that does not read,
    /// or a reported write key that is not the vault's own (the error then reads "the vault's stored write key is
    /// not its own").
    #[wasm_bindgen(js_name = openVault)]
    pub fn open_vault(
        &mut self,
        vault_id: &str,
        wrap: &str,
        envelope: &str,
        binding: &str,
        min_generation: f64,
        write_key: &str,
    ) -> Result<(), JsError> {
        let id: VaultId =
            message(&serde_json::to_string(vault_id).map_err(|_| JsError::new("vault id"))?)?;
        let wrap: VaultKeyWrap = message(wrap)?;
        let envelope: VaultEnvelope = message(envelope)?;
        let pinned = (!binding.is_empty()).then_some(binding);
        let min = generation(min_generation)?;
        let vault = scrubbed(|| {
            let vault = OpenVault::open(&self.inner, &id, &wrap, pinned, &envelope, min)?;
            // Deriving the key pair to compare leaves its seeds on the stack, so the check runs inside the wipe.
            vault.check_write_key(write_key)?;
            Ok::<_, VaultClientError>(vault)
        })
        .map_err(JsError::from)?;
        self.vaults.insert(vault_id.to_owned(), vault);
        Ok(())
    }

    /// The open vault's items, secrets left out, as JSON: `[{id, name, kind, changed, fields: [{id, key, type, value, secret}]}]`.
    ///
    /// # Errors
    /// Fails for a vault that is not open.
    #[wasm_bindgen(js_name = vaultItems)]
    pub fn vault_items(&self, vault_id: &str) -> Result<JsValue, JsError> {
        let vault = self.open(vault_id)?;
        scrubbed(|| {
            // Each item's values are wiped when `items` drops; the list text is wiped after it is handed over.
            let items = vault.items();
            let listed = wiped_json(&items.iter().map(shown).collect::<Vec<_>>())?;
            Ok(JsValue::from_str(&listed))
        })
    }

    /// One field's value, secrets included: for Reveal, Copy, Show large and the edit form. Only that item is read.
    ///
    /// # Errors
    /// Fails for a vault that is not open, or an item or field that does not exist.
    #[wasm_bindgen(js_name = revealField)]
    pub fn reveal_field(
        &self,
        vault_id: &str,
        item_id: &str,
        field_id: &str,
    ) -> Result<JsValue, JsError> {
        let vault = self.open(vault_id)?;
        scrubbed(|| {
            let value = vault
                .field_value(item_id, field_id)
                .map_err(|_| JsError::new("no such field"))?;
            // Made into the page's string straight from the wiped copy.
            Ok(JsValue::from_str(&value))
        })
    }

    /// Adds an item; `fields` is a JSON array of `{id, key, type, value}`. Returns the new item's id. The module's copy
    /// of `fields` and every value parsed from it are wiped before this returns.
    ///
    /// # Errors
    /// Fails for a vault that is not open, or a field the core refuses.
    #[wasm_bindgen(js_name = addItem)]
    pub fn add_item(
        &mut self,
        vault_id: &str,
        name: String,
        item_kind: &str,
        fields: String,
    ) -> Result<String, JsError> {
        let name = Zeroizing::new(name);
        let fields = Zeroizing::new(fields);
        let item_kind = kind(item_kind)?;
        let vault = self.open_mut(vault_id)?;
        scrubbed(|| {
            let fields: Vec<ItemField> = message(&fields)?;
            vault
                .add_item(&name, item_kind, &fields)
                .map_err(JsError::from)
        })
    }

    /// Replaces an item's name and fields; the old version goes into its history. The module's copy of `fields` is
    /// wiped as for `addItem`.
    ///
    /// # Errors
    /// Fails for a vault that is not open, an unknown item, or a field the core refuses.
    #[wasm_bindgen(js_name = replaceItem)]
    pub fn replace_item(
        &mut self,
        vault_id: &str,
        item_id: &str,
        name: String,
        fields: String,
    ) -> Result<(), JsError> {
        let name = Zeroizing::new(name);
        let fields = Zeroizing::new(fields);
        let vault = self.open_mut(vault_id)?;
        scrubbed(|| {
            let fields: Vec<ItemField> = message(&fields)?;
            vault
                .replace_item(item_id, &name, &fields)
                .map_err(JsError::from)
        })
    }

    /// The generation the open vault is at: the conditional write's expected generation.
    ///
    /// # Errors
    /// Fails for a vault that is not open.
    #[wasm_bindgen(js_name = vaultGeneration)]
    pub fn vault_generation(&self, vault_id: &str) -> Result<f64, JsError> {
        // Generations stay below 2^53 (the store refuses more), so the number is exact.
        #[allow(clippy::cast_precision_loss, reason = "generations are below 2^53")]
        Ok(self.open(vault_id)?.generation() as f64)
    }

    /// Seals the vault into the file for the next generation (JSON), changing nothing here. Send it to the Secrets
    /// node, then call `vaultCommitted` with it.
    ///
    /// # Errors
    /// Fails for a vault that is not open, or when the file could not be written.
    #[wasm_bindgen(js_name = sealVault)]
    pub fn seal_vault(&mut self, vault_id: &str, request_id: &str) -> Result<String, JsError> {
        let vault = self.open_mut(vault_id)?;
        let envelope = scrubbed(|| vault.seal(request_id)).map_err(JsError::from)?;
        text(&envelope)
    }

    /// The vault's public write key (unpadded base64url of the 1,984-byte composite key), sent with its first write.
    ///
    /// # Errors
    /// Fails for a vault that is not open.
    #[wasm_bindgen(js_name = vaultWriteKey)]
    pub fn vault_write_key(&self, vault_id: &str) -> Result<String, JsError> {
        let vault = self.open(vault_id)?;
        // Deriving the key pair leaves its seeds on the stack.
        Ok(scrubbed(|| vault.write_public_key().to_b64()))
    }

    /// Signs the upload of `envelope`, the exact JSON text `sealVault` made last (sent byte for byte), over the vault's
    /// current generation, and returns the plan as JSON: `expected_generation`, `request_id`, `total_bytes`,
    /// `write_proof` (send on chunk 0), `write_public_key` (chunk 0 of a create, else null), `write_key_sha256`,
    /// `write_digest` (lowercase hex; a host's save receipt for this write carries it, #887), and `chunks`, each
    /// `{offset, len, next_link}` with the link as unpadded base64url. A create passes `wrap`, the exact key-wrap JSON
    /// sent on its last chunk; any later write passes an empty string. Offsets and lengths count UTF-8 bytes of
    /// `envelope`.
    ///
    /// # Errors
    /// Fails for a vault that is not open, any file but the one `sealVault` made last, a wrap on a later write or none
    /// on a create, a create's wrap that is not the one `createVault` made, a zero chunk size, or a platform without
    /// randomness.
    #[wasm_bindgen(js_name = vaultSignUpload)]
    pub fn vault_sign_upload(
        &self,
        vault_id: &str,
        envelope: &str,
        wrap: &str,
        first_chunk_bytes: usize,
        chunk_bytes: usize,
    ) -> Result<String, JsError> {
        let vault = self.open(vault_id)?;
        let wrap = (!wrap.is_empty()).then_some(wrap.as_bytes());
        let signed = scrubbed(|| {
            vault.sign_upload(envelope.as_bytes(), wrap, first_chunk_bytes, chunk_bytes)
        })
        .map_err(JsError::from)?;
        text(&UploadPlan {
            expected_generation: signed.expected_generation,
            request_id: &signed.request_id,
            total_bytes: signed.total_bytes,
            write_proof: &signed.write_proof,
            write_public_key: signed.write_public_key.as_ref().map(WritePublicKey::to_b64),
            write_key_sha256: &signed.write_key_sha256,
            write_digest: digest_to_hex(&signed.write_digest),
            chunks: signed
                .chunks
                .iter()
                .map(|chunk| PlannedChunk {
                    offset: chunk.offset,
                    len: chunk.len,
                    next_link: link_to_b64(&chunk.next_link),
                })
                .collect(),
        })
    }

    /// The open vault's name, as a page string (TypeScript sees `any`; it is always a string).
    ///
    /// The string is made straight from the vault's own copy, so no Rust-owned copy of the name is left in the
    /// module's memory after the call, as a returned `String` would leave one for the glue to free unwiped. It runs
    /// inside [`scrubbed`], like every other call that touches vault contents, so nothing of the name stays on the
    /// stack either.
    ///
    /// # Errors
    /// Fails for a vault that is not open.
    #[wasm_bindgen(js_name = vaultName)]
    pub fn vault_name(&self, vault_id: &str) -> Result<JsValue, JsError> {
        let vault = self.open(vault_id)?;
        Ok(scrubbed(|| JsValue::from_str(vault.name())))
    }

    /// Renames the open vault; the next `sealVault` saves it.
    ///
    /// The module's copy of the new name is wiped on return, and the rename runs inside [`scrubbed`], so neither the
    /// old nor the new name is left on the stack.
    ///
    /// # Errors
    /// Fails for a vault that is not open or an empty or too long name.
    #[wasm_bindgen(js_name = renameVault)]
    pub fn rename_vault(&mut self, vault_id: &str, name: String) -> Result<(), JsError> {
        let name = Zeroizing::new(name);
        let vault = self.open_mut(vault_id)?;
        scrubbed(|| vault.rename(&name)).map_err(JsError::from)
    }

    /// Takes the file the node stored as the vault's new state.
    ///
    /// # Errors
    /// Fails for a vault that is not open, or a file that is not its next generation.
    #[wasm_bindgen(js_name = vaultCommitted)]
    pub fn vault_committed(&mut self, vault_id: &str, envelope: &str) -> Result<(), JsError> {
        let envelope: VaultEnvelope = message(envelope)?;
        let vault = self.open_mut(vault_id)?;
        scrubbed(|| vault.committed(&envelope)).map_err(JsError::from)
    }

    /// Forgets one open vault and its key.
    #[wasm_bindgen(js_name = closeVault)]
    pub fn close_vault(&mut self, vault_id: &str) {
        scrubbed(|| drop(self.vaults.remove(vault_id)));
    }
}

impl Session {
    /// The open vault named `vault_id`.
    fn open(&self, vault_id: &str) -> Result<&OpenVault, JsError> {
        self.vaults
            .get(vault_id)
            .ok_or_else(|| JsError::new("vault is not open"))
    }

    /// The open vault named `vault_id`, to change.
    fn open_mut(&mut self, vault_id: &str) -> Result<&mut OpenVault, JsError> {
        self.vaults
            .get_mut(vault_id)
            .ok_or_else(|| JsError::new("vault is not open"))
    }
}

/// `value` as JSON in a buffer that is wiped when dropped. The text is measured first and written into a buffer of
/// exactly that size, so a growing buffer leaves no partial copies behind in freed memory.
fn wiped_json<T: Serialize>(value: &T) -> Result<Zeroizing<String>, JsError> {
    /// Counts the bytes written to it and keeps none.
    struct Counter(usize);
    impl std::io::Write for Counter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let malformed = |_| JsError::new("malformed message");
    let mut counter = Counter(0);
    serde_json::to_writer(&mut counter, value).map_err(malformed)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *bytes, value).map_err(malformed)?;
    let text = String::from_utf8(std::mem::take(&mut *bytes))
        .map_err(|_| JsError::new("malformed message"))?;
    Ok(Zeroizing::new(text))
}

/// A generation from the page: a whole number from 0 up to 2^53 - 1.
fn generation(value: f64) -> Result<u64, JsError> {
    if value.is_finite() && value >= 0.0 && value.fract() == 0.0 && value < 9_007_199_254_740_992.0
    {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "checked whole and in range above"
        )]
        Ok(value as u64)
    } else {
        Err(JsError::new("generation must be a whole number"))
    }
}
