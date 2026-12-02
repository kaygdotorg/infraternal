<!-- Public Secrets plugin, encrypted vault envelope, and explicit Secrets node storage contract (#609, D404, D405). -->
# Contract: Secrets plugin and explicit node storage

Status: Slice 1 contract for #609. Follows [contracts/plugin.md](plugin.md) and [contracts/keywrap.md](keywrap.md).

## 1. Security boundary and explicit storage placement

Secrets is a compiled-in plugin (`id = "secrets"`, crate `infraternal-plugin-secrets`) wired into the static CLI action registry (`crates/infraternal/src/cli/actions.rs`). Wiring `DESCRIPTOR` into `crates/infraternal-agent/src/plugins.rs` happens when node runtime transport is connected in the next slice task.

- **Explicit Secrets role.** Vault files live only on nodes explicitly marked with the `secrets` role (`default_enabled: false`). A node without the `secrets` role enabled refuses every vault read, write, metadata, or restore call without creating storage directories or files.
- **No default server placement.** The infraternal server has no default vault storage. It routes authorised transfers and stores access/wrap metadata only. It receives only ciphertext envelopes and cannot derive or grant itself a decryption key.
- **No plaintext outside authorised clients.** Plaintext vault contents, vault decryption keys, and WebAuthn PRF outputs never leave the authorised client or dedicated job process and never appear in logs, error messages, or argv.
- **Random bytes.** Every key (account key, device-bound key, vault key), every wrap salt, every AES-GCM nonce, the QR secret and the commit nonce is drawn straight from the operating system (`ring` `SystemRandom`, `crates/plugins/secrets/src/os_random.rs`). The draw can fail, and then the call fails with `CryptoFailed`; there is no fallback to another source. Identifiers that are not secret (vault IDs, request IDs, temporary file suffixes) come from `rand::rng()` in one file, `src/public_ids.rs`, whose only output is text, never a byte array. `tests/os_random_guard.rs` reads every source file and fails if the `rand` crate is used anywhere else, whatever the buffer is called. The key generators return `Result` for this reason.

## 2. Opaque vault IDs and generation numbers

- **Vault ID (`vault_id`).** A random 128-bit opaque identifier formatted as `vault_` followed by 32 lowercase hexadecimal characters (38 ASCII bytes total, matching `^vault_[0-9a-f]{32}$`). It carries no vault name, account name, or content hint. Storage nodes reject any other format, including path separators or traversal segments.
- **Generation (`generation`).** A monotonically increasing unsigned 64-bit integer (`u64`):
  - `0` represents a vault that does not yet exist on the node.
  - The initial write specifies `expected_generation = 0` and commits `generation = 1`.
  - Every subsequent write specifies `expected_generation = N` (`N >= 1`) and commits `generation = N + 1`.
  - Generation rollback is forbidden. A node never overwrites a stored generation `G` with any generation `<= G`, and a client rejects any download with `generation < last_seen_generation`.

## 3. Encrypted file envelope (`VaultEnvelope` v1)

Each vault is stored as a single encrypted KDBX 4.1 file wrapped in an authenticated outer envelope (`VaultEnvelope` v1) so the storage node and client can verify identity, generation, and integrity without inspecting inner vault contents.

| Field | Format | Rules |
| --- | --- | --- |
| `version` | integer | Must be `1`. |
| `vault_id` | string | Canonical opaque `vault_<32 hex>`. |
| `generation` | integer (`u64`) | Must be `>= 1`. |
| `account_key_binding` | string | 64 lowercase hex chars: `SHA256("infraternal/secrets/key-binding/v1|" \|\| vault_key_bytes)`. Binds the envelope to the expected vault key without revealing the key. |
| `nonce` | string | Canonical unpadded base64url; decodes to exactly 12 bytes (fresh random per write). |
| `ciphertext` | string | Canonical unpadded base64url; AES-256-GCM ciphertext + 16-byte tag over the encrypted KDBX 4.1 bytes. Must decode to at least 16 bytes and at most `MAX_VAULT_CIPHERTEXT_BYTES` (16 MiB). |
| `ciphertext_sha256` | string | 64 lowercase hex chars: `SHA256(decoded_ciphertext)`. |
| `request_id` | string | Opaque client-generated write ID (`1..=64` ASCII `[A-Za-z0-9_-]`), used for idempotent retry detection after a dropped response. |

### Envelope cryptography

- Cipher: **AES-256-GCM** with a 32-byte envelope key derived from the 32-byte vault key via HKDF-SHA256:
  - `info = UTF8("infraternal/secrets/envelope-key/v1|" || vault_id)`
  - `salt = UTF8("infraternal/secrets/envelope-salt/v1")`
- Additional authenticated data (AAD):
  - `AAD = UTF8("infraternal/secrets/envelope/v1|" || vault_id || "|" || generation_decimal || "|" || account_key_binding)`
- A fresh 12-byte random nonce MUST be generated for every write. Nonce reuse with the same key is forbidden.

### Item version history

Every edit and restore keeps the replaced version in KDBX `<History>`. The first two points are owner decisions of 2026-11-30 (#609); the rest is how this slice enforces them:

- Each item keeps **100 versions** and **512 KiB** of history by default, oldest dropped first. Both values are changeable in settings (no settings screen exists yet).
- History cannot be switched off: a value of 0 means the default.
- The vault stores both values in KDBX metadata, which is treated as untrusted on every read. Missing, zero and negative ("unlimited") values read as the default. Larger values are clamped to 500 versions and 2 MiB per item.
- The limits apply when the vault is saved, to a copy. A refused or failed save drops nothing from the client's vault. A sealed update reports how many old versions each item loses before the caller adopts it, so an app can ask first (needed before import).
- Two versions of each item are protected from both limits: the one at position 0 (the version the latest edit here replaced) and the one with the latest modification time (a file written elsewhere may list the oldest first). So one undo exists, even above the per-item byte limit.
- The other old versions of one vault share a budget of **8 MiB** of saved XML (counted generously; roughly 7,000 small login versions per vault). A version that could not fit the budget alone goes first, then the oldest across items. Protected versions count with the current items, not in the budget. A save first applies only this budget and opens the result (up to the 16 MiB reader limit). If it does not open, the budget shrinks to what current items and protected versions leave under 14 MiB, which may be nothing: then every unprotected old version of every item is dropped, even when only a little was too much. So a large value costs no history while the vault still opens. **Any change that stops a nearly full vault from opening can remove other items' old versions**; a value size limit would only make this less likely. This default was chosen by the job that built it (2026-11-30); the owner has not confirmed it.
- Files used only by dropped versions leave the vault with them.
- "Oldest" means the oldest modification time. Every edit and restore stamps the current version with the editing client's UTC clock.
- `MAX_EDITED_VALUE_BYTES` in `kdbx.rs` (largest value one edit or new item may store) waits for the owner; there is none today.
- **The full-vault drop stays off** (owner, 2026-12-01, #609): `DROP_NEWEST_OLD_VERSIONS_WHEN_VAULT_IS_FULL` is `false`, so a save is refused when current items and the protected versions do not fit. #709 lists what must be settled before it can be `true`. With `true`, protected versions would go only when the file does not open without that, oldest first, freed files counted. That drop never takes a version replaced since the last save, but the per-item limits still apply to such versions.
- Items count the versions replaced since the last save in custom data `infraternal.unsaved`. No sealed file carries it, and opening a vault removes it from every item and old version.

A client never replaces the stored copy with a file it cannot read back. Every writer, local or remote, seals through `seal_kdbx_update`: it trims history on a copy, opens the new bytes under the same limits a reader uses (16 MiB decompressed among them), and refuses the save if that fails. The storage node sees only ciphertext and cannot make this check. The crate exposes no other way to turn a database into an envelope: the unchecked serializer and sealer exist only behind its `test-support` feature.

## 4. Transfer authorisation (`TransferGrant`)

Every read, head, or write request to a Secrets node carries a short-lived `TransferGrant` signed by the deployment/server authority using HMAC-SHA256 (`SHA256` tag over a canonical domain-separated payload):

| Field | Meaning |
| --- | --- |
| `node_id` | Target Secrets node ID. A grant for node A is rejected by node B. |
| `vault_id` | Exact opaque vault ID authorised for this transfer. |
| `action` | `read` or `write`. `read` grants are short-lived bearer tokens reusable until `expires_at` (to support multi-chunk downloads and `head` checks) and cannot write. `write` grants bind to one `expected_generation` transition (`expected_generation -> expected_generation + 1`) and cannot read. |
| `expected_generation` | Required for `write` (`Option<u64>`). Binds the grant to one generation transition. |
| `actor_id` | Opaque account or workload ID for audit logs (never secret material). |
| `request_id` | Unique request ID (`1..=64` ASCII `[A-Za-z0-9_-]`). |
| `expires_at` | Unix timestamp (seconds). Expired grants are rejected (`now > expires_at`). |
| `signature` | Canonical unpadded base64url HMAC-SHA256 (32 bytes), verified in constant time. |

Before touching disk, the Secrets node MUST verify:
1. Its own `secrets` node role is enabled (`RoleDisabled` otherwise).
2. `grant.node_id == self.node_id`, `grant.vault_id == request.vault_id`, `grant.action` matches the operation, `now <= grant.expires_at`, and the HMAC signature is valid in constant time (`Unauthorized` otherwise).

## 5. Conditional writes, atomicity, and retries

1. **Serialized per-vault writes.** Concurrent writes to the same `vault_id` serialize under a storage lock.
2. **Envelope validation.** The node validates `envelope.version == 1`, `envelope.vault_id == vault_id`, `envelope.generation == expected_generation + 1`, canonical base64url lengths, `ciphertext.len() <= MAX_VAULT_CIPHERTEXT_BYTES`, and `SHA256(decoded_ciphertext) == envelope.ciphertext_sha256`.
3. **Conditional check & idempotent retry:**
   - If `expected_generation == current_generation`: stage to a private temporary file (`0600`) in the vault directory, `sync_all()`, and atomically `rename()` over `<vault_id>.env.json` (fsyncing the parent directory). A dropped write or process exit before rename leaves the previous generation intact.
   - If `expected_generation + 1 == current_generation` AND the stored envelope equals the submitted envelope (`existing == envelope`): return `Ok` with the already-committed receipt (idempotent retry after a dropped response).
   - Otherwise: refuse with `StaleGeneration { current: current_generation }` without modifying disk.
4. **Durability.** An error means the stored file is unchanged. A receipt means the new file is in place; its `durable` field is `false` when flushing the vault directory (or, on the first write, its new parent directories) failed, so a power loss may bring back the previous generation. Sending the same envelope again flushes and confirms. A restore reports such vaults as `unconfirmed_vaults`.
5. **Leftovers.** Enabling the role removes temp files a crash left behind (`.vault_*.tmp` and unowned `.stream.*.tmp`).

## 6. Client verification on download

Before decrypting or exposing any vault data, the client MUST verify all of the following and fail closed on any error:

1. `envelope.version == 1` and `envelope.vault_id == requested_vault_id`.
2. `envelope.generation >= last_seen_generation` (rejects older or replayed generations).
3. `envelope.account_key_binding == expected_account_key_binding` (rejects key-binding substitution).
4. `SHA256(decoded_ciphertext) == envelope.ciphertext_sha256` (rejects transport or storage corruption).
5. AES-256-GCM decryption succeeds with the derived envelope key, `envelope.nonce`, and exact AAD `infraternal/secrets/envelope/v1|<vault_id>|<generation>|<account_key_binding>`.

## 7. Node restore from encrypted backup

- **Export:** A Secrets node exports an encrypted backup bundle containing only the validated `VaultEnvelope` records (ciphertext + authenticated metadata, zero plaintext).
- **Restore:** Importing a backup bundle onto a target node requires:
  1. Target node has the `secrets` role enabled (`RoleDisabled` otherwise).
  2. Every envelope in the bundle passes structural and `ciphertext_sha256` verification before any file is committed.
  3. Restore refuses to overwrite an existing local vault whose generation is strictly higher than the backup's generation (`StaleGeneration`).
  4. Each restored envelope is written atomically (`0600` temp file + `sync_all()` + `rename()`), preserving its exact `vault_id`, `generation`, and ciphertext so clients verify and resume cleanly.

## 8. Plugin descriptor, streams, and actions

`crates/plugins/secrets` exports `DESCRIPTOR` with `id = "secrets"`, `roles = [RoleDef { id: "secrets", requires: &[], default_enabled: false }]`, `streams = ["secrets.vault.read_stream", "secrets.vault.write_stream"]`, and actions (all control action requests and replies stay strictly within `MAX_ACTION_BYTES = 8,192`):

- `secrets.role.status` (read): reports whether the `secrets` node role is enabled and the count of stored encrypted vaults (no vault IDs or secrets).
- `secrets.vault.head` (read): returns `{ vault_id, generation, ciphertext_sha256 }` for an authorised `read` grant.
- `secrets.vault.open_read_stream` (read, opens `secrets.vault.read_stream`): verifies a `read` grant and read caps (4 streams per actor, 32 total, 30 s idle and 120 s lifetime, both bounded by `grant.expires_at`, role checked on every frame; expiry and role disable close the file), pins one open file descriptor to the committed vault snapshot (snapshot-isolated against concurrent atomic renames), returns `{ vault_id, generation, total_bytes }`, and streams the envelope in 64 KiB raw binary frames.
- `secrets.vault.open_write_stream` (write, opens `secrets.vault.write_stream`): verifies a `write` grant and staging caps (2 streams / 22 MiB per actor, 16 streams / 32 MiB total, the byte caps shared with `put_chunk`; 30 s idle and 120 s lifetime bounded by `grant.expires_at`), streams 64 KiB raw binary frames into a private `O_EXCL` (`0600`) staging file, and commits atomically on finish (deleting the temp file on drop, expiry or role disable).
- `secrets.vault.get_chunk` (read, fallback): downloads one bounded chunk (`<= 4 KiB` raw envelope JSON bytes, base64url-encoded) for an authorised `read` grant, keeping every action request and reply strictly within `PluginRegistry`'s 8 KiB `MAX_ACTION_BYTES` limit.
- `secrets.vault.put_chunk` (write, fallback): uploads one sequential bounded chunk (`<= 4 KiB` raw envelope JSON bytes) for an authorised `write` grant and commits the conditional write atomically on the final chunk, keeping every action request and reply strictly within `MAX_ACTION_BYTES` (8 KiB).

## 9. Personal vault unlock and trusted-device approval fallback

**Not the product path (owner, 2026-11-30, #609, D405):** a second device is unlocked by QR (D152/D153) or the recovery key. The three-word approval in item 3 below is not extended, and is removed after the QR path is built and reviewed.

1. **Account DEK reuse.** Personal vaults reuse the 32-byte account DEK already wrapped by `contracts/keywrap.md` (`infraternal/keywrap/v1|<user_id>|passkey` and `infraternal/keywrap/v1|<user_id>|recovery`).
2. **Personal vault key wrap (`VaultKeyWrap` v1).** Each personal vault's random 32-byte `VaultKey` is wrapped under `AccountDek` using HKDF-SHA256 (`info = "infraternal/secrets/vault-wrap/v1|<user_id>|<vault_id>"`, fresh 32-byte random salt) and AES-256-GCM (fresh 12-byte random nonce, `AAD = "<info>|<account_key_binding>"`). Account recovery unwraps the same `AccountDek`, restoring the exact same `VaultKey` and `account_key_binding`. Any mismatch against the expected `account_key_binding` fails closed.
3. **Non-PRF trusted-device approval (4-message commit-then-reveal SAS).** When a passkey signs in without returning PRF output, the client stays locked (`LockedNoPrf`) and cannot open vaults. To unlock via an already-trusted device without trusting the server, both devices run a strict 4-step commit-then-reveal short authentication string (SAS) key exchange where each side accepts **at most one value per step** (a second or changed value aborts the request):
   - **Step 1 (Requester commits):** The requester generates an ephemeral P-256 ECDH keypair `(req_priv, req_pub)` and a fresh 32-byte random `commit_nonce`, computes `req_pub_commitment = SHA256("infraternal/secrets/unlock-commit/v1\0" || user_id || "\0" || request_id || "\0" || device_id || "\0" || commit_nonce || "\0" || req_pub)`, and posts `PendingUnlockRequest { request_id, user_id, device_id, device_name, req_pub_commitment, created_at, expires_at, device_signature? }` (`expires_at - created_at <= 600`). It does **not** send `req_pub` or `commit_nonce` yet.
   - **Step 2 (Trusted device offers `app_pub`):** An unlocked trusted device checks `pending.user_id == self.user_id`, refuses self-approval (`pending.device_id != self.device_id`), bounds `expires_at` (`created_at <= expires_at <= min(created_at + 600, now + 600)`), locks `req_pub_commitment`, generates its ephemeral P-256 keypair `(app_priv, app_pub)`, and sends `app_pub` to the requester.
   - **Step 3 (Requester locks `app_pub` and reveals):** The requester locks `app_pub` once (refusing any second or changed `app_pub`), computes the 3 English match words from the full transcript `SHA256("infraternal/secrets/unlock-match-words/v1\0" || user_id || "\0" || request_id || "\0" || device_id || "\0" || req_pub_commitment || "\0" || req_pub || "\0" || app_pub || "\0" || commit_nonce)` (33 bits using the 2,048-word English list, matching `#580`), displays the 3 words (without marking them confirmed yet), and sends `UnlockKeyReveal { request_id, requester_public_key, commit_nonce }`.
   - **Step 4 (Trusted device verifies commitment and both sides confirm):** The trusted device accepts `UnlockKeyReveal` once, verifies `SHA256(... || commit_nonce || "\0" || req_pub) == req_pub_commitment` in constant time (aborting on mismatch), and displays the exact same 3 match words. The user compares the 3 words on both screens and explicitly confirms on both devices. Only after user confirmation and a fresh passkey tap does the trusted device compute the ECDH shared secret from `(app_priv, req_pub)`, derive the 32-byte transport key via HKDF-SHA256 (`salt = SHA256(req_pub || app_pub)`, `info = "infraternal/secrets/device-unlock/v1|<user_id>|<request_id>|<device_id>"`), and encrypt `AccountDek` with AES-256-GCM (`AAD = "<info>|<approver_device_id>|<approved_at>|<expires_at>"`). The server relays only ciphertext.
   - **Security argument:** Because the requester commits before seeing `app_pub` and reveals `req_pub` only after locking `app_pub`, a malicious server cannot learn `req_pub` before committing to `app_pub_M` and cannot change `req_pub_M` after seeing `app_pub`. Offline grinding is impossible in both directions: a malicious server has at most **one guess (`1 in 2^33`)** per user confirmation. Because the grant is encrypted and authenticated under the SAS-authenticated ECDH key, only the real approver can produce a valid `ApprovedUnlockGrant`.
   - **Enrolled device key & defense-in-depth:** When the approver's own trusted device record holds an enrolled P-256 public key for `pending.device_id` (never an unauthenticated server-supplied key), `pending.device_signature` over `infraternal/secrets/unlock-request-sig/v1|<user_id>|<request_id>|<device_id>|<device_name>|<req_pub_commitment>|<created_at>|<expires_at>` is **required** and its absence is refused; it complements and never replaces the commit-then-reveal SAS. On the requester, `complete_trusted_device_approval` requires explicit user word confirmation before decrypting `AccountDek`, sealing `DeviceLocalSeal` (`info = "infraternal/secrets/device-seal/v1|<user_id>|<device_id>"`), and entering `Unlocked`. Optional `VaultKeyWrap` confirmation with a locally pinned `account_key_binding` is defense-in-depth only: a brand-new account with no vault yet unlocks with `None`, and an unpinned server-supplied wrap is never treated as proof.
   - Cancelled, denied, expired, unconfirmed, mismatched, or tampered grants fail closed and leave the vault locked without writing a local seal.

## 10. QR unlock of a signed-in device (D152, D153)

A signed-in device that cannot unlock (the **new device**) shows a QR code. An unlocked device of the same account (the **phone**) scans it and seals the account key for it. The exchange is built in `crates/plugins/secrets/src/unlock/qr.rs`; the vector `contracts/vectors/secrets/qr-unlock-v1.json` fixes every derived value. The web app runs the same code as WebAssembly (`crates/plugins/secrets/wasm`, built by `scripts/build-secrets-wasm`; cost in `research/secrets-wasm/REPORT.md`). The server relay and its passkey tap are below. Signing a new device in by the same scan (the rest of D152) is a later part.

**QR text** (never sent to the server; a browser does not send the part after `#`):

`<origin>/unlock#v=1&r=<request_id>&h=<key_hash>&s=<qr_secret>`

- `origin` is `https://`, a lowercase host and an optional port. The phone accepts only its own origin.
- `request_id` and `qr_secret` are 32 random bytes each. `key_hash` is `SHA256("infraternal/secrets/qr/v1/new-device-key\0" || new_device_key)`.
- The three values are canonical unpadded base64url, in this order, with nothing else.

**Relayed messages** are JSON with no unknown fields; binary values are canonical unpadded base64url; public keys are 65-byte uncompressed P-256 points.

| Message | From | Fields |
| --- | --- | --- |
| `QrStart` | new device | `purpose`, `request_id`, `device_name` (1 to 128 printable ASCII), `public_key` |
| `QrRequest` | server | the `QrStart` fields, `account_id`, `device_id`, `source_address` (an IP address), `created_at`, `expires_at` (at most 60 s later) |
| `QrApproval` | phone | `request_id`, `public_key`, `nonce` (12 bytes), `ciphertext` (48 bytes) |
| `QrAnswer` | server | the `QrApproval` fields, `approver_device_id`, `expires_at` |

The server takes accounts, devices, addresses and times from its own session and clock, never from a message body. `purpose` is `vault-unlock`.

**Sealing.**

- `info = "infraternal/secrets/qr/v1|<purpose>|<account_id>|<request_id>|<device_id>|<approver_device_id>"`
- `key = HKDF-SHA256(ikm = shared_secret || qr_secret, salt = SHA256(new_device_key || approver_key), info)`, where `shared_secret` is the P-256 ECDH result of the two one-time keys.
- `ciphertext = AES-256-GCM(key, nonce, account_key, aad = "<info>|<expires_at>")`.
- The **approval digest**, which the passkey proof is bound to, is base64url of `SHA256("infraternal/secrets/qr/v1/approval\0" || request_id || "|" || public_key || "|" || nonce || "|" || ciphertext || "|")` over the `QrApproval` fields as written.

**Rules.**

1. The new device shows the code and takes exactly one `QrRequest` that echoes its `QrStart` and names its own account and device. It stops 60 s after the start by its own clock (10 s of skew allowed) and refuses a time before the start. One reply ends the request when it does not open or cannot be read. Cancelling ends only a waiting request.
2. The phone checks, before it shows the confirmation: the request ID, the same account, another device, the key hash from the code, and that the request has not ended (10 s of skew) and does not end later than 70 s from now.
3. The phone shows one confirmation with the device name and the source address, seals, and takes a passkey tap before it sends the approval. The device name is the new device's own claim. D153 also asks for an approximate location; until an offline location database is chosen, the address is shown.
4. A phone approves a request ID at most once, remembering it for two minutes in memory; a reloaded page forgets, so the server rule below also holds.
   Sealing checks again that the request is of the phone's own account and not the phone's own.
5. The opened account key is held in memory only. A lock or a restart locks Secrets again.

**Server rules** (table in `unlock/relay.rs`; routes in the server's auth adapter).

1. Take the account and both devices from the authenticated sessions, never from a message.
2. Keep a request in memory only and drop it when it ends, 60 s after it started.
3. Accept one approval per request, only from another device of the same account.
4. Accept an approval only with a fresh passkey proof for that request and that approval.

**Routes** are `POST /auth/<name>` from a signed-in browser (session cookie and the app's origin; no API key). Bodies have no other fields.

| Route | Body | Reply | Who |
| --- | --- | --- | --- |
| `secrets-unlock-start` | `QrStart` | `QrRequest` | new device |
| `secrets-unlock-wait` | `{request_id}` | held until the end: `{"state":"approved","answer":QrAnswer}`, `{"state":"refused"}` or `{"state":"ended"}`; one wait per request | the asking session |
| `secrets-unlock-read` | `{request_id}` | `QrRequest` | another session of the account |
| `secrets-unlock-approve-start` | `{request_id, approval_digest}` | passkey request options with `ceremony` | the approving session |
| `secrets-unlock-approve-finish` | `{ceremony, proof, approval}` | `{"ok":true}` | the same session |
| `secrets-unlock-refuse` | `{request_id}` | `{"ok":true}` | phone (refuse) or asking session (cancel) |

The phone seals first, starts the ceremony with the approval digest, takes the passkey tap and sends the approval with the proof. A ceremony serves one session, one request and one approval digest, once; a wrong session, request or approval leaves it in place; it makes no new sign-in. Errors: `400` malformed, `401` signed out or a refused proof, `404` `secrets_unlock_gone` (unknown, ended or another account's, alike), `409` `secrets_unlock_own`, `_answered`, `_reused` or `_waiting`, `429` over the limits: 3 open requests per account, 256 on the server, 30 started per account while their IDs are remembered (2 minutes). An answer and a refusal by the phone write one `mesh_audit` row (`secrets.unlock.approve` or `secrets.unlock.refuse`) naming both sessions, the device name and its address. The row is written, and committed, before the relay changes: a refusal or an approval that cannot be recorded changes nothing, and the waiting device learns of an answer only after its row exists. A refusal also drops the ceremony open for the request.

Sealing marks the request ID used on the phone, before the tap. A user who cancels the tap cannot approve the same code again for two minutes; the web page must say so, or ask the new device for a new code.

**What this protects against.** The server sees the messages and never the QR secret, a private key or the account key. Because the sealing key needs the QR secret, a server that changes a public key can neither read the account key nor forge an answer. In the web app the server also ships the code, so a server that ships bad code is outside this.

**What it does not protect against.** The new device cannot authenticate the phone. Someone who **sees the code and also controls the relay** can give the new device a false account key, and can then read what that device wraps with it. They cannot read the real account key. A check of the received key against something the new device can trust is not designed yet.

**In a browser.** The copies of keys and of the QR secret inside the WebAssembly module are wiped, and the module's exchange test searches its memory after lock. The one-time private key may remain in freed memory; without the QR secret it opens nothing. A script on the same page can read the module's memory while a session is unlocked. A page opened from a scanned code must remove the part after `#` from its history at once and never pass it into a sign-in redirect.
