<!-- Public Secrets plugin, encrypted vault envelope, and explicit Secrets node storage contract (#609, #830, D404, D405, D491). -->
# Contract: Secrets plugin and explicit node storage

Status: Slice 1 contract for #609. Follows [contracts/plugin.md](plugin.md) and [contracts/keywrap.md](keywrap.md).

The host side of the owner calls (the agent wiring and host files in section 1, the owner actions of section 4a and their rows in section 8) is specified here ahead of its code: the web client is built against it, and the host code lands with the owner relay, after PQ/hybrid write proofs (#830, #903, D434). Until then a host answers none of these calls and the web app shows no Secrets section.

## 1. Security boundary and explicit storage placement

Secrets is a compiled-in plugin (`id = "secrets"`, crate `infraternal-plugin-secrets`) wired into the static CLI action registry (`crates/infraternal/src/cli/actions.rs`) and, with the infraternal agent's `secrets` feature (on through the CLI's `plugin-secrets`), into the agent's plugin registry (`crates/infraternal-agent/src/plugins.rs`, #830). The agent registers the plugin only when it has a state folder, and `DESCRIPTOR` is in the agent's descriptor list so the server authorises its node actions. The server's relay to a host's plugin (`host.node(id).call(...)`) is not built yet.

### Files a Secrets host keeps (`<state>/secrets/`, `0700`)

The folder is created `0700` when absent. An existing one is opened with `O_DIRECTORY | O_NOFOLLOW` and must be owned by the agent's effective user with no group or other bits; otherwise Secrets is left out of that agent. It is never chmod-ed into shape.

| Path | Content |
| --- | --- |
| `authority.key` | The host's own 32-byte `TransferAuthority` secret, `0600`. Drawn from the operating system on first start, staged with `O_EXCL`, and published under its final name with an exclusive link, so it is never overwritten; read back on every later start. The name must be a regular file before anything opens it (a FIFO or link is refused without blocking or following), the open uses `O_NOFOLLOW | O_NONBLOCK`, and the descriptor must be that file: regular, exactly 32 bytes, mode `0600`, owned by the agent's effective user. Anything else is refused, not replaced; Secrets is then left out of that agent and the log names only the error kind. Never logged, never in argv; the server never holds it (D491). |
| `vaults/` | The vault store: `<vault_id>.env.json` envelopes and `<vault_id>.wkey` write keys (section 4a). Created on the first write. |

No file in this folder records the `secrets` role; a file on disk never turns it on (see the role rule below).

- **Explicit Secrets role.** Vault files live only on nodes explicitly marked with the `secrets` role (`default_enabled: false`). A node without the `secrets` role enabled refuses every vault read, write, metadata, or restore call without creating storage directories or files.
- **The role comes from the signed role tag (U5, D491, #801).** A host holds the `secrets` role only while its role source says so (`RoleSource`, `crates/plugins/secrets/src/role_source.rs`). The intended source is the U5 signed role tag: the host's own verified copy of the admin-signed device list (the roster) carries `role:secrets` on its record at a generation, and the host reported the role `applied` (`docs/design/u5-role-tags.md`, job JU5-ROLES). The host reads the source at start and after each roster generation it verifies, and stops serving the moment the tag is gone. The server's word is never a source: no action, setting or component switch it sends sets the role (the component switch refuses), and no file on disk records it. Until U5 lands every host uses `NoSignedRoles` and reports the role off.
- **No default server placement.** The infraternal server has no default vault storage. It routes authorised transfers and stores access/wrap metadata only. It receives only ciphertext envelopes and cannot derive or grant itself a decryption key.
- **No plaintext outside authorised clients.** Plaintext vault contents, vault decryption keys, and WebAuthn PRF outputs never leave the authorised client or dedicated job process and never appear in logs, error messages, or argv.
- **Random bytes.** Every key (account key, device-bound key, vault key), every wrap salt, every AES-GCM nonce, the QR secret and every identifier (vault IDs, request IDs, temporary file suffixes) is drawn straight from the operating system through `getrandom` (`crates/plugins/secrets/src/os_random.rs`): a host asks its operating system directly, and the browser build draws from Web Crypto (`crypto.getRandomValues`, getrandom's `wasm_js` backend). The draw can fail, and then the call fails (`CryptoFailed`, or an I/O error for a temporary file name); there is no fallback to another source. The crate has no `rand` dependency, and `tests/os_random_guard.rs` asks `cargo tree` and fails if a user-space generator crate is a direct dependency. The key generators and `VaultId::generate` return `Result` for this reason.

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

Every read, head, or write the node's store performs is checked against a short-lived `TransferGrant`, HMAC-SHA256 (`SHA256` tag over a canonical domain-separated payload). The key is the host's own `authority.key` (section 1); no other party holds it, so a grant is minted on the host itself, for an owner call (section 4a):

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

## 4a. Owner calls and vault write proofs (#830, Q6)

Q6 on #830 asked what lets a host trust a vault call when the server is untrusted for authority (D491). The owner's answer (owner, 2026-12-09: "both awesome proposals"): **reads** are routed owner calls, **writes** carry a per-vault write proof.

**Owner calls.** `secrets.vault.owner_list`, `owner_head`, `owner_get_chunk` and `owner_put_chunk` carry no grant. They reach the host through the infraternal agent's authenticated link after the server checked the caller's permission, as every node action does. The host mints a grant for actor `owner` (node ID `local`, valid 120 s) and runs the same grant-checked store paths, so the role, binding, generation and request ID checks stay in one place. The minting sits behind the `OwnerAuthority` trait (`crates/plugins/secrets/src/owner.rs`). A server that calls the read actions itself gets only ciphertext it cannot open.

**Write key (D434).** A composite ML-DSA-65 + Ed25519 key (RFC 10073, `infraternal-sig`); a proof holds only when both halves verify. The client derives `seeds = HKDF-SHA256(ikm = vault key, salt = empty, info = "infraternal/secrets/write-key/v2|" || vault_id)`, 64 bytes: the ML-DSA-65 seed, then the Ed25519 seed. The host only ever sees the 1,984-byte public key (2,646 base64url characters); a proof is 3,373 bytes (4,498 characters). The key's short form is the SHA-256 of its raw 1,984 bytes, no label and no length prefix (U5 contract §6), as lowercase hex. Keys, proofs and links travel as unpadded base64url. The shared code is `crates/plugins/secrets/src/write_proof.rs`; the design and its threat analysis are in `docs/design/secrets-write-proof.md`, and the vectors in `contracts/vectors/secrets/write-proof-v2-chain.json`. This replaces the Ed25519-only `v1` format, which never left tests.

**Chunk chain.** A proof does not fit beside a full chunk in one 8 KiB call, so it is sent once, on chunk 0, and every chunk carries `next_link`, the link of the chunk after it. With the file `F` (the exact envelope JSON bytes sent) cut into `N` chunks, chunk `i` covering `F[o_i .. o_i + n_i]`, `n_i >= 1`:

```text
h(N) = SHA-256("infraternal secrets write end v1\0" || u64be(|F|) || u32be(N) || 0x00)                    a write
h(N) = SHA-256("infraternal secrets write end v1\0" || u64be(|F|) || u32be(N) || 0x01 || SHA-256(wrap))  a create
h(i) = SHA-256("infraternal secrets write link v1\0" || u32be(i) || u64be(o_i) || u32be(n_i) || F[o_i..o_i+n_i] || h(i+1))
```

Chunk `i` carries `h(i+1)`; the last chunk carries the terminator `h(N)`.

**Signed write message** (binary; integers big-endian; `vault` is the 16 raw bytes of `vault_<32 hex>`), signed under the RFC 10073 context `infraternal/secrets/write/v2`:

`vault [16] || expected_generation u64 || generation u64 || request_id_len u8 || request_id || total_bytes u64 || ciphertext_sha256 [32] || h(0) [32]`

`expected_generation` is the generation the writer replaces, `0` for a create, and `generation` is `expected_generation + 1`. `h(0)` commits to every byte of the file and, on a create, to the wrap. `write_digest`, the SHA-256 of exactly these bytes, names the write in a host's save receipt (U5 contract §5, #887).

**`owner_put_chunk`** carries `next_link` on every chunk. Chunk 0 also carries `write_proof` and `ciphertext_sha256` (64 lowercase hex, the value signed), and on a create `write_public_key`; no later chunk carries them. The final chunk of a create carries `wrap` (the vault's `VaultKeyWrap` JSON, ciphertext under the account key, at most 2,048 bytes); no other chunk does. The host checks (`ChainCheck` in `write_proof.rs`):

1. at chunk 0, before it stages anything: the minted grant (node, vault, action, `expected_generation`, request ID); the key rules (no vault yet: the request carries `write_public_key`, which must parse, Ed25519 half canonical and not of small order; an existing vault: no key is sent, and the stored one is used, except the step 4 retry of a create, which may send the key already stored and is checked under it; any other key sent for an existing vault is refused here, so it can never displace an upload in progress; a key is never replaced); for an existing vault, `expected_generation` must equal its current generation (the next write) or be one behind it (the step 4 retry of its latest write), so a chunk 0 kept from an older write cannot be replayed; then it computes `h(0)` from the chunk and its `next_link` and verifies `write_proof` over the signed message under the write context. Only then is the chunk staged;
2. each later chunk: it starts where the last one ended, stays within `total_bytes`, and hashes to the link the chunk before it carried;
3. at the final chunk: every byte arrived and the last link equals the terminator the host computes from `total_bytes`, the chunk count and the `wrap` it received (none on a later write), then the envelope structure, which includes `SHA-256(decoded ciphertext) == ciphertext_sha256` (`validate_envelope_structure`), that this digest is the signed one, and `envelope.generation == expected_generation + 1`, `envelope.vault_id` and `envelope.request_id` equal the request's;
4. the same create or write sent again after a lost reply (the stored envelope equals the one sent, the same key and wrap) verifies and returns the earlier receipt; a second create of an existing vault, a create without a key, and a write to a vault with no stored key are refused;
5. only then the generation (`StaleGeneration` otherwise, section 5).

Every refusal is the same generic error. The proof binds the vault, both generations, the request ID, the file length, the ciphertext digest and the chain head, so it cannot be replayed onto another write, and no chunk can be changed, moved, cut or spliced from another write. Re-wrapping a vault's key (a proof over a new wrap) is not built yet.

**Key storage.** `<vault_id>.wkey`, the 1,984 raw key bytes, and `<vault_id>.wrap`, the wrap bytes, both `0600`, written by temp file and rename before the first envelope, and the vault folder is flushed after those renames and before the envelope's, so a power loss cannot leave a vault without its key. The envelope's rename is what makes the vault exist, so a crash in between leaves unused files that the next create replaces.

**Request size.** Every call fits the 8 KiB action limit. Chunk 0 of a create carries the proof, the key, the digest and a link (about 7.3 KiB with its framing), so it holds at most 256 bytes of the file; chunk 0 of a later write holds at most 2 KiB. A create's final chunk also carries the wrap, so a client sends a create's later chunks in chunks of at most 2 KiB; a later write's are at most 4 KiB.

**Paths without a proof.** The grant-only paths (`put_chunk` with a grant, write streams, backup restore) refuse a vault that has a write key. Backups export envelopes only, without write keys; restoring a proven vault onto a fresh host is not designed yet.

**`owner_head`** returns `{vault_id, generation, ciphertext_sha256, write_public_key, wrap}`, the full key as unpadded base64url or `null` and the wrap as its JSON text or `null`, so a device can refuse a vault another party (a relay racing the first write) created. The device hands the key as reported to the vault module's `openVault`, which compares it with the key the vault key makes and refuses the open on any other; that call is the one place either reply's key is compared (JU5 P2).

**`owner_list`** is the account's vault list for this host: `{after}` (optional cursor) returns `{vaults: [{vault_id, generation, size, write_key_sha256, wrap}], next}` in vault ID order. An entry names the write key by its short form (lowercase hex, or `null`), because a full key would leave room for only two vaults per page; the device passes the short form to the vault module's `openVault`, which derives the key, compares the hash and refuses the open on any other. A page holds the entries that fit about 7.9 KiB; `next` is the cursor for the following page and `null` on the last.

**Signed creates (#830, owner 2026-12-12).** Every create of a new vault is also signed by the account: a device first calls `secrets.vault.owner_create` with an `ISC1` statement under the account's composite create key, derived from `AccountDek`, and chunk 0 of the create then takes its write key from that admission instead of carrying one. Write streams never create a vault. Until a create key is pinned for the account (`NoCreateKeys`, the default), every remote create is refused. The whole format, its checks, its refusals and its threat model are in [contracts/secrets-create.md](secrets-create.md), which overrides the create rules of this section where they differ.

**Delete.** A delete must carry a proof under the context `infraternal/secrets/delete/v2` over `vault [16] || generation u64`, the generation being deleted. No delete path exists yet.

## 5. Conditional writes, atomicity, and retries

1. **Serialized per-vault writes.** Concurrent writes to the same `vault_id` serialize under a storage lock.
2. **Envelope validation.** The node validates `envelope.version == 1`, `envelope.vault_id == vault_id`, `envelope.generation == expected_generation + 1`, canonical base64url lengths, `ciphertext.len() <= MAX_VAULT_CIPHERTEXT_BYTES`, and `SHA256(decoded_ciphertext) == envelope.ciphertext_sha256`.
3. **Conditional check & idempotent retry:**
   - If `expected_generation == current_generation`: stage to a private temporary file (`0600`) in the vault directory, `sync_all()`, and atomically `rename()` over `<vault_id>.env.json` (fsyncing the parent directory). A dropped write or process exit before rename leaves the previous generation intact.
   - If `expected_generation + 1 == current_generation` AND the stored envelope equals the submitted envelope (`existing == envelope`): return `Ok` with the already-committed receipt (idempotent retry after a dropped response).
   - Otherwise: refuse with `StaleGeneration { current: current_generation }` without modifying disk.
4. **Durability.** An error means the stored file is unchanged. A receipt means the new file is in place; its `durable` field is `false` when flushing the vault directory (or, on the first write, its new parent directories) failed, so a power loss may bring back the previous generation. Sending the same envelope again flushes and confirms. A restore reports such vaults as `unconfirmed_vaults`.
5. **Leftovers.** Enabling the role removes temp files a crash left behind (`.vault_*.tmp` and unowned `.stream.*.tmp`), and a vault's `<vault_id>.wkey` and `<vault_id>.wrap` when no `<vault_id>.env.json` sits beside them: what a create leaves when its envelope write or folder flush fails, or a crash inside a delete. Creates write their side files and envelope under the same lock the sweep holds, so a create in progress is never swept. Until the sweep runs, such side files count toward the host's byte limit (item 7).
6. **Deleted vaults stay deleted.** Deleting a vault writes a tombstone, `<vault_id>.deleted` (`0600`, flushed with its directory), and only then removes `<vault_id>.env.json`. A tombstoned `vault_id` is never stored again: every conditional write, stream commit and restore of it fails with `Deleted`, and `head` and `get` answer `Deleted` instead of "generation 0" or "not found". Without this, a relay that kept a vault's first file and its create proof could replay them after the delete and bring the vault back with its old key and contents. A tombstone is never removed; it holds no data, only the id. The delete action itself (authorised by the owner's delete proof, section 4a) is not built yet; it calls the store's tombstone hook once it is. A backup bundle carries no tombstones, so restoring a bundle onto a different node can bring back a vault deleted after the bundle was taken; restoring onto the node that deleted it cannot.
7. **Storage limits.** A host stores at most 1,024 live vaults and 512 MiB across their files (each envelope, `.wkey` and `.wrap`, plus any side file with no envelope, item 5). These are fail-closed defaults until the owner sets the real numbers. Every write, stream commit and restore checks them under the storage lock before it writes or publishes anything, counting the vaults it writes at their size afterwards; a write to an existing vault is measured by its new size, and a deleted vault frees its room. A write past a limit is refused with the same generic error as every other refusal.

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
  3. Restore refuses to overwrite an existing local vault whose generation is strictly higher than the backup's generation (`StaleGeneration`), and refuses any vault this node deleted (`Deleted`, §5.6).
  4. A restore is refused whole (`ProofRefused`, nothing written) when any vault in the bundle that does not exist on the node has an interrupted proven create's key files, `<vault_id>.wkey` or `<vault_id>.wrap` with no envelope (§5.5), beside it. A bundle carries no write proofs, so creating that vault would make it count as proven under the interrupted create's key. The caller gets the same generic refusal as every other proof refusal; the node's own log says the restore was refused for this reason, without the vault ID, a key or a path. Sending that create again, or the sweep at the next role enable, clears the files.
  5. Each restored envelope is written atomically (`0600` temp file + `sync_all()` + `rename()`), preserving its exact `vault_id`, `generation`, and ciphertext so clients verify and resume cleanly.

## 8. Plugin descriptor, streams, and actions

`crates/plugins/secrets` exports `DESCRIPTOR` with `id = "secrets"`, `roles = [RoleDef { id: "secrets", requires: &[], default_enabled: false }]`, `streams = ["secrets.vault.read_stream", "secrets.vault.write_stream"]`, and actions (all control action requests and replies stay strictly within `MAX_ACTION_BYTES = 8,192`):

- `secrets.role.status` (read): reports whether the `secrets` node role is enabled and the count of stored encrypted vaults (no vault IDs or secrets).
- `secrets.vault.head` (read): returns `{ vault_id, generation, ciphertext_sha256 }` for an authorised `read` grant.
- `secrets.vault.open_read_stream` (read, opens `secrets.vault.read_stream`): verifies a `read` grant and read caps (4 streams per actor, 32 total, 30 s idle and 120 s lifetime, both bounded by `grant.expires_at`, role checked on every frame; expiry and role disable close the file), pins one open file descriptor to the committed vault snapshot (snapshot-isolated against concurrent atomic renames), returns `{ vault_id, generation, total_bytes }`, and streams the envelope in 64 KiB raw binary frames.
- `secrets.vault.open_write_stream` (write, opens `secrets.vault.write_stream`): verifies a `write` grant and staging caps (2 streams / 22 MiB per actor, 16 streams / 32 MiB total, the byte caps shared with `put_chunk`; 30 s idle and 120 s lifetime bounded by `grant.expires_at`), streams 64 KiB raw binary frames into a private `O_EXCL` (`0600`) staging file, and commits atomically on finish (deleting the temp file on drop, expiry or role disable).
- `secrets.vault.get_chunk` (read, fallback): downloads one bounded chunk (`<= 4 KiB` raw envelope JSON bytes, base64url-encoded) for an authorised `read` grant, keeping every action request and reply strictly within `PluginRegistry`'s 8 KiB `MAX_ACTION_BYTES` limit.
- `secrets.vault.put_chunk` (write, fallback): uploads one sequential bounded chunk (`<= 4 KiB` raw envelope JSON bytes) for an authorised `write` grant and commits the conditional write atomically on the final chunk, keeping every action request and reply strictly within `MAX_ACTION_BYTES` (8 KiB). Refused for a vault that has a write key.

Four host control actions sit outside `DESCRIPTOR.actions`, in the plugin's `control_actions()` (`plugin::CONTROL_ACTIONS`), so only the server reaches them over the infraternal agent's admitted node link; `plugins.sock` (`PluginRegistry::call_public`), the generated CLI and API discovery never see them. The owner actions mint an `owner` grant (section 4a), so a local process must not reach them. The server's browser relay (not built yet) must authorise a host-routed owner call from `CONTROL_ACTIONS`, not from the public descriptor, and forward the inner request over the named host's admitted link:

- `secrets.vault.owner_list` (read): one page of the host's vaults (section 4a).
- `secrets.vault.owner_head` (read): section 4a.
- `secrets.vault.owner_get_chunk` (read): `{vault_id, offset, max_bytes}`; the reply is that of `get_chunk`.
- `secrets.vault.owner_create` (write): admits one signed vault create before its chunk 0 ([secrets-create.md](secrets-create.md) section 5).
- `secrets.vault.owner_put_chunk` (write): the `put_chunk` fields without `grant`, plus `next_link` on every chunk, `write_proof` and `ciphertext_sha256` on chunk 0, and, on a create, `write_public_key` on chunk 0 and `wrap` on the final chunk (section 4a; the key is not on chunk 0 of a signed create, see [secrets-create.md](secrets-create.md)); the reply is that of `put_chunk`.

No action switches the `secrets` role; it comes from the signed role tag (section 1).

The stream lanes (`open_read_stream`, `open_write_stream`) are not bound to the node transport yet; vaults move through the chunked actions (about 40 KB at 500 items).

## 9. Personal vault unlock

A second device is unlocked by QR (D152/D153, section 10) or the recovery key (owner, 2026-11-30, #609, D405). The earlier three-word trusted-device approval (a four-message commit-then-reveal exchange with match words) was removed after the QR path was built and reviewed; no product path used it.

1. **Account DEK reuse.** Personal vaults reuse the 32-byte account DEK already wrapped by `contracts/keywrap.md` (`infraternal/keywrap/v1|<user_id>|passkey` and `infraternal/keywrap/v1|<user_id>|recovery`).
2. **Personal vault key wrap (`VaultKeyWrap` v1).** Each personal vault's random 32-byte `VaultKey` is wrapped under `AccountDek` using HKDF-SHA256 (`info = "infraternal/secrets/vault-wrap/v1|<user_id>|<vault_id>"`, fresh 32-byte random salt) and AES-256-GCM (fresh 12-byte random nonce, `AAD = "<info>|<account_key_binding>"`). Account recovery unwraps the same `AccountDek`, restoring the exact same `VaultKey` and `account_key_binding`. Any mismatch against the expected `account_key_binding` fails closed.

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
