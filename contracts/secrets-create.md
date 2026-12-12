<!-- Signed vault creates: every new vault on a Secrets host carries the account's composite signature (#830, D434, D491). -->
# Contract: signed vault creates

Status: slice S0 of signed creates for #830 (contract and vectors, no code). It extends [contracts/secrets.md](secrets.md) section 4a and assumes the composite write proof of the PQFIX slice (`infraternal/secrets/write/v2`, chunk chain, 1,984-byte keys, 3,373-byte signatures), which section 4a of contracts/secrets.md now describes. Design and reasons: the signed-creates design map of 2026-12-12 on #830. Decisions: D434 (hybrid signatures only), D491 (untrusted server), D500 and D501 (the web is a full peer for use and never vouches), D503 (per-device state, nothing synced).

**Owner decision (kayg, 2026-12-12, "Keep + sign creates").** The host limits stay: 1,024 vaults and 512 MiB a host stores (`MAX_VAULTS_PER_HOST`, `MAX_STORED_BYTES_PER_HOST`) and 8 owner uploads in flight (`MAX_STAGED_OWNER_UPLOADS`). Every vault create must also carry an account signature, besides the per-vault write proof. Keys are hybrid, never classical only. There is no backwards compatibility and no migration: before this, no host stored a vault outside tests.

**Owner questions open.** These are with kayg (#830, 2026-12-12). The contract is written to the default shown for each; an answer changes only this list and the sections it names.

- **Q-C1, which key signs creates.** Default: a composite create key derived from AccountDek (section 2), so any unlocked device can sign without a second tap. The alternative, a passkey tap per create, is classical and was not taken.
- **Q-C2, where a host pins the create key.** Default: in the account's roster at genesis, beside the `secrets` role (section 8). That needs the frozen U5 contract and the open D-M4 genesis-signer answer; until then a host refuses every create (`NoCreateKeys`).
- **Q-C3, a per-person quota when several people share a host.** Default: none yet; the limits are host-wide (sections 8 and 11). The statement names the account, so a quota needs no format change.
- **Q-C4, one storing host per statement.** Default: yes, the statement names the host (sections 3 and 8), so it fails on any other host.
- **Q-C5, the D501 reading.** Default: a tab signing a create is not the web vouching, because a create is not a roster operation and the key comes from AccountDek the tab already holds (section 11). If kayg reads D501 otherwise, creates move to installed code only.

All integers are big-endian. Keys and signatures travel as unpadded base64url. The vectors are in `contracts/vectors/secrets/signed-create-*.json`, written by `contracts/vectors/secrets/generate_signed_create.py` (section 12).

## 1. What this adds, in one paragraph

Before chunk 0 of a new vault, a device calls `secrets.vault.owner_create` with a statement signed by the account's **create key**. The host checks the signature against the key pinned for that account, then holds a staging slot for that vault and that write key (an **admission**). Chunk 0 of the create takes its write key from the admission; a chunk 0 that brings its own key is refused. At commit, under the store's write lock, the host checks that the pin still holds. Nothing else about writes changes: later writes, reads and lists are as in section 4a.

## 2. The account create key

A composite ML-DSA-65 + Ed25519 key (RFC 10073, `infraternal-sig`, D434), derived on the device from the account key:

```text
seeds = HKDF-SHA256(salt = empty, ikm = AccountDek, info = "infraternal/secrets/create-key/v1|" || account, L = 64)
key   = infraternal_sig::SecretKey::from_seed_bytes(seeds)
        seeds[0..32]  = ML-DSA-65 seed (FIPS 204 xi)
        seeds[32..64] = Ed25519 seed (RFC 8032)
```

- `salt = empty` means the RFC 5869 default, 32 zero bytes. `AccountDek` is the 32-byte account key of `contracts/keywrap.md`. `account` is the 16 raw bytes of the account ID (the UUID `user_id` the server issues, which is also the roster's `AccountId`), so the info is exactly 34 + 16 = 50 bytes and has no text form to canonicalise.
- The public key is 1,984 bytes (ML-DSA-65 key 1,952, then Ed25519 key 32). Its short form is the SHA-256 of those raw bytes (U5 contract section 6), and a pin names the key by its full bytes.
- **Deterministic.** Every unlocked device of the account derives the same key, so one pin serves the account. Nothing is stored or synced (D503): a device derives the key for each create and drops it.
- **Domain separation.** Every HKDF-SHA256 in the product whose input is AccountDek, or that protects AccountDek, is listed below. HKDF output differs whenever the salt or the info differs, so two uses collide only if both are equal.

  | Use | ikm | salt | info | Why it cannot collide with the create key |
  | --- | --- | --- | --- | --- |
  | create key (this contract) | AccountDek | empty (32 zero bytes) | `"infraternal/secrets/create-key/v1\|"` then 16 raw account bytes | |
  | vault key wrap (`crates/plugins/secrets/src/unlock.rs`, `wrap_vault_key`) | AccountDek | fresh random 32 bytes | `"infraternal/secrets/vault-wrap/v1\|<user_id>\|<vault_id>"` | random salt, never empty; other info prefix |
  | first-anchor seal, IXP1 (`contracts/first-anchor.md` section 6) | AccountDek | fresh random 32 bytes | the AAD, starting `"extension-pair-floor/v1" 0x00` | random salt; info starts with another prefix |
  | roster anchor seal (`apps/tracer/src/roster-anchor.on-demand.ts`) | AccountDek | `"infraternal roster anchor key"` (29 bytes) | `"v1\|<user_id>"` | fixed non-empty salt; other info |
  | CA wrap (`apps/tracer/src/canvas/addhost/authority.on-demand.ts`, `contracts/remote.md`) | AccountDek | `ca.salt`, 32 random bytes from the server | `"infraternal/ca-wrap/v1\|<member>\|<generation>"` | the server picks `ca.salt`, `member` and `generation` and receives the derived 32 bytes, so this is the one use whose output an untrusted party sees; it is safe because its info always starts `infraternal/ca-wrap/v1\|`, which no choice of salt or fields turns into the create key's info, and HKDF outputs under different infos are independent |
  | account key wrap (`contracts/keywrap.md`, `unlock.rs` `wrap_account_dek`) | the passkey PRF output or recovery secret, not AccountDek | fresh random 32 bytes | `"infraternal/keywrap/v1\|<user_id>\|<kind>"` | another input key; AccountDek is its plaintext |
  | vault write key (`write_proof.rs`, `labels::KEY_INFO`, PQFIX) | the per-vault key, not AccountDek | empty | `"infraternal/secrets/write-key/v2\|" \|\| vault_id` | another input key and another info prefix |
  | QR device-link seal (`crates/plugins/secrets/src/unlock/qr.rs:279`) | the ECDH shared secret, then the QR secret, not AccountDek | `SHA-256(new_device_key \|\| approver_key)` | `"infraternal/secrets/qr/v1\|<purpose>\|<account>\|<request>\|<device>\|<approver>"` | another input key; AccountDek is its plaintext (`qr.rs:297-303`) |
  | recovery secrets (`apps/tracer/src/auth.ts:1175`) | the 32-byte recovery entropy, not AccountDek | empty | `"infraternal/recovery/auth/v2"` and `"infraternal/recovery/wrap/v2"` | another input key; the `auth` output goes to the server as the verifier, but it comes from the recovery entropy, so it says nothing about AccountDek or the create seeds; the `wrap` output stays local and unwraps AccountDek |

  No info string in the table starts with `infraternal/secrets/create-key/`, and the create key is the only fixed use with an empty salt over AccountDek. Even a server that sets `ca.salt` to 32 zero bytes gets an output under the info `infraternal/ca-wrap/v1|...`, which never equals `infraternal/secrets/create-key/v1|...`, so it learns nothing about the create seeds. A new HKDF over AccountDek must be added to this table.
- **Rotation.** A new AccountDek gives a new create key, so the pin must be set again (section 8). Statements signed with the old key stop verifying at once.

## 3. The ISC1 statement

156 bytes, fixed width, in this order:

| Offset | Width | Field | Value |
| --- | --- | --- | --- |
| 0 | 4 | `marker` | ASCII `ISC1` |
| 4 | 64 | `genesis_digest` | the SHA-512 genesis digest of the deployment's roster (`infraternal-roster` `Digest`) |
| 68 | 16 | `account` | the account ID whose create key signs |
| 84 | 16 | `host` | the storing host's installation ID (`InstallationId` in the roster) |
| 100 | 16 | `vault` | the 16 raw bytes of `vault_<32 lowercase hex>` (`write_proof::vault_bytes`) |
| 116 | 32 | `write_key_sha256` | SHA-256 of the vault's raw 1,984-byte write public key |
| 148 | 8 | `not_after` | `u64`, Unix seconds, big-endian |

- The host never reads a statement off the wire. It **builds** one from its own `genesis_digest` and `host` (from its verified roster), and the request's `account`, `vault_id`, `write_public_key` (hashed) and `not_after`, then verifies the signature over those bytes. A statement made for any other value of any field fails the signature.
- **`not_after`.** The device sets `now + 600`. The host refuses `now > not_after` (`expired`) and `not_after > now + 3600` (`not_after_too_far`), with `now` from its own clock (the time seam, ENGINEERING P3). So a device clock may run up to 600 s slow or 3,000 s fast. `now == not_after` and `not_after == now + 3600` are still accepted. These rules hold at admit only. The commit does not check `not_after` again (section 6): an admission is single-use and lives at most 120 s, and its upload at most 120 s more, so a re-check would turn a device clock a few minutes slow into a create that is admitted and then refused at the very end, for no gain in security. Revocation is covered by the pin and genesis re-checks at commit.
- There is no roster generation or counter. The host verifies with the key pinned at its current verified roster generation, so a replaced key voids old statements, and a vault ID is single use (a live vault is refused, a deleted one stays tombstoned, section 5.6 of secrets.md).

## 4. Signature

The account signature is the D434 composite, the **same format as the write proof**: RFC 10073 `id-MLDSA65-Ed25519-SHA512`, signature = ML-DSA-65 signature (3,309 bytes) || Ed25519 signature (64 bytes), 3,373 bytes, 4,498 base64url characters, under the RFC 10073 context

```text
infraternal/secrets/create/v1
```

over the 156 statement bytes. Both halves must verify. The verifier is `infraternal_sig` (Rust only), the same one the write proof uses, which refuses a non-canonical or small-order Ed25519 key half. ML-DSA signing is hedged (fresh randomness), so two signatures of one statement differ in their ML-DSA half; a test may compare only the Ed25519 half byte for byte.

## 5. `secrets.vault.owner_create`

A new control action beside the other owner actions, `secrets.write` permission, effect write, target node. It reaches the host through the infraternal agent's authenticated link like every owner call (section 4a), so the server has checked the caller's permission, but the server's check is not what admits the create (D491): the signature is.

**Request** (JSON object, no other field allowed):

| Field | Type | Rule |
| --- | --- | --- |
| `vault_id` | string | `vault_<32 lowercase hex>`, 38 characters |
| `account` | string | the account ID as canonical UUID text: 36 characters, lowercase hex in 8-4-4-4-12 groups |
| `not_after` | integer | Unix seconds; at most 2^53 - 1 so every JSON reader keeps it exact |
| `write_public_key` | string | the vault's 1,984-byte composite write key, 2,646 base64url characters |
| `create_signature` | string | the 3,373-byte composite signature of section 4, 4,498 base64url characters |

**Response:** `{"vault_id": "...", "expires_at": <u64>}`, where `expires_at` is when the admission lapses if chunk 0 has not arrived. A refusal is the generic `Rejected` (section 9).

**Size bound.** The largest request (every field at its longest, `not_after` written with 20 digits) is **7,323 bytes** of compact JSON, which leaves **869 bytes** below the 8,192-byte `MAX_ACTION_BYTES` for the action input; the example request in the vectors is 7,313 bytes (`signed-create-statement-v1.json`, `owner_create_request`). This is arithmetic from the field lengths. The S2 host slice must add a test that builds the largest request through the real request type and the real transport framing and asserts the frame stays within 8,192 bytes.

**Checks, in this order.** Nothing is changed until the signature has verified.

1. The `secrets` role is on.
2. The request parses: the field rules above, canonical base64url, a key whose length is 1,984 and whose Ed25519 half is canonical and not of small order, a signature of 3,373 bytes.
3. The time window of section 3.
4. The create key source (section 8) has a key pinned for `account`, and the host has a verified roster genesis digest and installation ID. Otherwise `no_create_key`.
5. The host builds the statement (section 3) and verifies `create_signature` with the pinned key under the create context.
6. Under the staging lock, against the store:
   - the vault is tombstoned: `deleted`;
   - the vault exists: always refused (`exists`). A device whose create committed but whose reply was lost does not admit again: it sends the same create's chunk 0 again **without** a key, and the host takes the vault's stored key, as for any write to an existing vault (`start_chain`, the keyless arm `(None, Some((current, Some(stored))))`, `crates/plugins/secrets/src/plugin.rs:891-895` on `jsec-node-host-core-r3`). That retry still carries the wrap on its final chunk, because the chain terminator binds `SHA-256(wrap)` (`write_proof::chain_end`, `write_proof.rs:345`), so it needs the idempotent-commit rule of section 6, which **today's code does not have**. Write-key and wrap files a crashed create left without an envelope do not make a vault exist; the commit replaces them, as today;
   - a live admission, or a create upload in flight, for this vault with a different write key **or a different account**: `admission_conflict`;
   - a live admission, or a create upload in flight, for this vault with the **same account and the same** write key: nothing new is recorded and no slot is taken, whatever its `not_after`. The reply carries the original `expires_at`, so an admit replayed every 119 s never extends how long the slot is held;
   - the statement's digest, `SHA-256` of the 156 statement bytes the host built, is in the host's **spent** set and nothing for it is live (the admission lapsed or its upload was dropped): `statement_spent`. The digest covers every field (genesis, account, host, vault, write key hash, `not_after`), so it names exactly one statement. A statement admits once; a device that lost its upload signs a fresh statement, whose new `not_after` gives a new digest;
   - the host already holds 1,024 vaults counting live admissions and create uploads in flight for new vaults, or 8 owner uploads are in flight counting admissions: `full`.
7. The host records the admission `{vault, write key, account, pinned key short form, genesis_digest, not_after, expires_at = min(not_after, now + 120)}`, adds the statement digest with its `not_after` to the spent set, and replies.

**The spent set.** Held in memory, one entry per granted admission (the 32-byte statement digest and its `not_after`, about 56 bytes with its map overhead). An entry is dropped when its `not_after` passes (the statement is refused as `expired` from then on) or when its create commits (from then on `exists`, and after a delete the tombstone, refuse the vault). Only a statement whose signature verified can add an entry. S2 caps the set (ENGINEERING P1) at no fewer than `MAX_VAULTS_PER_HOST` plus a margin for creates that never commit; the floor is **8,192 entries**, about 450 KB. An admit that would pass the cap is refused as `full`.

**Restarts.** A host restart empties the spent set together with every admission and staged upload, so a captured statement can be admitted again once per restart. The bound is therefore **240 s per statement per host restart**. Nothing here relies on the server being unable to restart a host: it ships the infraternal agent and drives its update swap (D135), and D491 trusts no server limit. A restart also drops every upload in progress, so it already costs the person more than the replay it enables.

**What an admission reserves.** One of the 8 owner upload slots, from the admit until it lapses at `expires_at` or chunk 0 consumes it, and then on as that upload's slot until it commits or is dropped (no upload holds two). It reserves no staged bytes; those are taken chunk by chunk under the existing caps. It counts toward the 1,024 vault limit while it lives. An admission is held in memory only: a host restart drops every admission and every staged upload.

**When.** `owner_create` must precede chunk 0 of every create. Chunk 0 must arrive at or before `expires_at`.

**How long a slot is held.** One statement holds one slot for at most 240 s per host restart, whoever replays it. The spent set lets a statement be admitted once, so there is one admission per statement and it lives at most 120 s. Chunk 0 must arrive by its `expires_at`, the upload it starts lives at most the staged upload lifetime (120 s, `MAX_STAGED_UPLOAD_LIFETIME_SECS`) from that first chunk 0, and a later chunk 0 that restarts the create keeps that deadline (section 6). Once both lapse, the statement cannot be admitted again (`statement_spent`).

## 6. Creates through `owner_put_chunk`

- **Chunk 0 of a new vault** (expected generation 0) carries **no** `write_public_key`. The host takes the key from the live admission for that vault and checks the write proof with it, before it stages anything (`ChainCheck`, section 4a). No live admission and no create upload in flight for that vault, or a chunk 0 that carries a key: `not_admitted`. Chunk 0 consumes the admission. This closes **self-keyed eviction**: in the unsigned design any caller on the link could push out a create in progress with a create of its own, under a key it made up.
- **A chunk 0 sent again during a create** (the device restarting a stalled upload, or a relay replaying the chunk 0 it saw) restarts the upload of that vault with the in-flight upload's key and replaces it, as chunk 0 of a later write does today. A replayed chunk 0 can therefore still evict a create in progress, exactly as it can evict a later write; a relay that can do that can drop the traffic anyway. The restarted upload keeps the deadline of the first one, so replays never extend the slot.
- **Chunk sizes.** Chunk 0 of a create no longer carries the 2,646-character key, so it holds up to 2,048 bytes of the file, like chunk 0 of a later write. A create's last chunk carries the wrap and so is never chunk 0: chunk 0 of a create holds at most `min(2048, |F| - 1)` bytes, and later chunks at most 2,048. A create costs `1 + max(2, 1 + ceil((|F| - 2048) / 2048))` calls (the admit, then the chunks), at most one more relay round trip than the unsigned create.
- **Commit, under the store's write lock** (`commit_envelope`): a create must come from an admission (the proven write names it). Before the rename, and after every check of section 4a, the host checks again:
  - the create key source still pins a key for `account` whose short form equals the one admitted, and the genesis digest is the one admitted (`pin_changed`);
  - the vault is still absent and not tombstoned, and the 1,024 vault and 512 MiB limits still hold (as today).
  Any refusal drops the staged upload and frees its slot; nothing is written.
- The commit does **not** check `not_after` again (section 3): the admission was single-use and short-lived, and the pin and genesis re-checks above catch a revoked or replaced key.
- Later writes (expected generation 1 or more) are unchanged: no admission, no account signature.
- **Idempotent commit of a create sent again (S2 builds this).** The keyless retry of a create whose reply was lost (section 5, step 6) reaches the commit with the vault existing, `create = false`, and a wrap on its final chunk. The commit accepts it only if the envelope is byte-equal to the stored envelope **and** the wrap is byte-equal to the stored wrap; it then writes nothing and returns a receipt built from the stored envelope (`WriteReceipt` with `idempotent_retry: true`, `store.rs:990-1000`); the host stores no receipts. Any difference is `ProofRefused`.
  - **Which write the ISR1 save receipt names.** On this path the save receipt's `write_digest` is the one of the **retry's own** signed write message (`ChainCheck::write_digest`). Its chain head depends on how the retry was cut into chunks, so it can differ from the first attempt's when the device chunked differently. The device relies on the digest of the write it just sent (which `vaultSignUpload` returns), together with the receipt's generation and `ciphertext_sha256`, and never expects the first attempt's digest.
  - **Device fallback.** A retry can also be refused because another device wrote generation 2 in the meantime. Before it reports a failed save, the device reads the vault (`owner_head`): if the stored write key is the one it derived and generation 1 or later is there, its create did commit, and the save is reported as done (the later generation is the other device's). **Today's code refuses this case**: on `jsec-node-host-core-r3`, `check_write_key` (`store.rs:1935`) accepts `(Some, false, Some(key))` only when the proof carries no wrap (`store.rs:1966`), and the stored wrap is read only when `proof.create` (`store.rs:979`), so the retry returns `ProofRefused` and the device would think the save failed. S2 adds the `check_write_key` arm and reads the stored wrap for this case. An S2 test sends the retry with a different wrap and requires `ProofRefused` with nothing written.
- **The keyed chunk 0 for an existing vault is removed.** `start_chain`'s arm `(Some(sent), Some((current, stored)))` (`plugin.rs:884-890`), which let a create be sent again with its key, goes away: no chunk 0 carries a key any more, for a new vault or an existing one (`not_admitted`).

## 7. Other paths

| Path | Rule |
| --- | --- |
| Write streams (`commit_staged_file`) | Never create a vault: a stream commit to a vault that does not exist is refused (`create_by_stream`). Streams are not bound to a transport yet and no product creates through them. |
| Grant-only `put_chunk` (`put_conditional`) | Unchanged. Grants are HMACs under the host's own key and only the host mints them, so a remote caller cannot create through it. |
| Credential proxy's own vault | Host-local and unsigned: the proxy creates its vault through a grant it mints for itself. The host trusts itself. |
| Backup restore | Host-local, operator-run and unsigned, as section 7 of secrets.md. It creates keyless vaults only and refuses keyed vaults. Restoring proven vaults onto a fresh host is not designed; when it is, the bundle carries `{wkey, wrap}` as host-trusted, or a device admits each vault again with fresh statements. |

## 8. Where the pinned key comes from

A host reads pins through a seam with the shape of its role source: `CreateKeySource { pinned(account) -> Option<create public key>, genesis_digest(), host_id() }`.

- **Default: `NoCreateKeys`.** It pins nothing, so every `owner_create`, and with it every remote create, is refused (`no_create_key`). Until JU5F lands every host's Secrets role is off anyway, so this changes nothing a person can see.
- **The pin (slice S5, after JU5F and the genesis signer).** A roster `SecretsCreate` delegation per account (delegation ID = account ID), set by the genesis signer, who has AccountDek unlocked, in the same genesis that gives the server's host `role:secrets`, and set again when AccountDek rotates. The agent's `SignedCreateKeys` reads it from the verified roster. This changes the frozen U5 contract and needs the owner's approval there.
- **No per-account quota.** The limits are host-wide (owner, 2026-12-12). The statement names the account, so a quota can be added later without a format change.
- **One statement per storing host.** A device signs once for each host that will store the vault, including background copies.
- **Background copies need the account unlocked.** A copy to another storing host (D497 K3) needs a fresh statement, so it needs AccountDek when the copy runs. A copy that comes due after the idle lock fails, and lands in the Inbox like any failed save, until the person unlocks.
- **Rotation.** After AccountDek rotates, every create is refused until an admin sets the new pin: the device derives the new key, and hosts still pin the old one.
- **Compromise.** If AccountDek leaks, the old pin stays valid, and whoever holds the old AccountDek can keep signing creates, until an admin rotates AccountDek and re-pins. Re-pinning is the only revocation.

**Where the device gets each input.** The host builds the statement from its own values, so a wrong input on the device can only make its own create fail.

| Input | Source on the device | If the server lies about it |
| --- | --- | --- |
| `account` | the `user_id` of the signed-in session (the session reply, `contracts/keywrap.md`), the same ID its AccountDek was unwrapped under | the device derives a key for that other account ID from its own AccountDek; no host pins that key for that account, so the admit fails (`no_create_key` or `bad_signature`). A device cannot sign for an account whose AccountDek it does not hold |
| `genesis_digest` | in a tab, the genesis digest of the tab's anchored roster pin (first-anchor, `contracts/first-anchor.md`); in an installed app, the CLI or the extension, the genesis digest of the roster that device verified and keeps (its own pin, set when it joined or was paired). Never a value the server sends with the request | the anchor or pin is checked locally; a device with none signs no create. A different genesis on the host fails the signature |
| `host` | the `InstallationId` of the storing host's record in the device's verified roster. A host that is not in that roster gets no statement: the device signs nothing for it | a statement for one host fails on any other (`bad_signature`). Sending the call to another host than the device chose is routing, which the server controls anyway: it could as well drop the call |
| `vault`, write key, `not_after` | made on the device: a fresh random vault ID, the key derived from the new vault key, its own clock plus 600 s | not server inputs |


## 9. Refusals

Every refusal reaches the caller as the same generic `Rejected`: the action layer collapses them, so a caller learns nothing about which check failed or whether a vault ID exists. The names below are internal: tests assert them, and a host may count them, but no reply carries one.

| Name | Where | When |
| --- | --- | --- |
| `role_off` | admit | the `secrets` role is off |
| `malformed` | admit | a field breaks section 5's rules: wrong length or encoding, an unknown field, a key that is not 1,984 bytes (an Ed25519 or ML-DSA half alone) or has a weak Ed25519 half, a signature that is not 3,373 bytes (a half alone, a truncated one) |
| `expired` | admit | `now > not_after` |
| `not_after_too_far` | admit | `not_after > now + 3600` |
| `no_create_key` | admit | no key pinned for `account`, no verified genesis, or `NoCreateKeys` |
| `bad_signature` | admit | either half fails for the statement the host built: another vault, host, write key, genesis, account or `not_after`, another context, or another signer |
| `deleted` | admit | the vault ID is tombstoned |
| `exists` | admit | the vault exists (a lost-reply retry sends chunk 0 without a key instead, section 5) |
| `admission_conflict` | admit | a live admission or a create upload in flight for the vault names another write key or another account |
| `statement_spent` | admit | the statement was admitted before and nothing for it is live any more (section 5) |
| `full` | admit | 1,024 vaults counting live admissions and create uploads in flight for new vaults, 8 owner uploads in flight counting admissions, or the spent set at its cap |
| `not_admitted` | chunk 0 | a new vault with no live admission and no create upload in flight, or chunk 0 carries `write_public_key` |
| `pin_changed` | commit | the account's pin was removed or replaced, or the genesis changed, since the admit |
| `create_by_stream` | stream commit | a write stream would create a vault |

## 10. Replay

- **Another vault, host, write key, genesis or account:** the host builds the statement with its own values, so the signature fails (`bad_signature`). A statement kept by a relay cannot be spent on another host of the account, which would cost a slot there.
- **Expired:** refused by `not_after` at admit. An admission already granted is single-use and lapses within 120 s.
- **The same host, before expiry:** for a vault that does not exist yet, while its admission or upload is live, it is answered with that admission and takes no new slot and no extra time; once those lapse, `statement_spent`; for a committed vault, `exists`; for a deleted vault, `deleted`. So a captured statement holds one slot for at most 240 s per host restart (section 5), and a relay holds at most as many slots as the device signed statements.
- **Another context:** a write proof, a delete proof or any other composite signature in the product never verifies as a create, and the reverse.

## 11. Threat model

**Closed.**
- The server, a relay or any caller on the link that does not hold the account's AccountDek can no longer commit a vault, and can no longer hold a staging slot for a new vault. A forged admit costs the host one composite verify (about 67 µs) and changes nothing.
- The 1,024 vault and 512 MiB limits can no longer be filled from outside the account, so they stop being a cheap way to deny Secrets to everyone.
- Self-keyed eviction: a stranger can no longer push out a create in progress with a create under a key of its own (section 6).
- Grants cannot be forged remotely: they are host HMACs.

**Still open, by design.**
- **Anyone holding AccountDek can sign creates.** That is the person's own unlocked devices and, while a tab is unlocked, the code the server serves it (the D500 limit). Such a holder can already read and overwrite every vault, so this adds no power. A create is not a roster operation, so a tab signing one is not the web vouching (D501); if the owner reads it otherwise, creates move to installed code only.
- **Other accounts.** In a deployment with several people, any account with a pin can fill the host-wide limits for everyone. One lever is the spent set: a pinned account that churns admit, then chunk 0, then a bad chunk (so nothing commits) leaves one entry per statement until its `not_after`, and at the cap every account's creates are refused as `full` for up to an hour (`not_after` is at most `now + 3600`). It costs that account a signature per entry, and the host-wide 8 upload slots already let it stall others. A per-account quota (section 8) closes both later.
- **Host-local creates** (the credential proxy, restore) are unsigned. The host trusts itself.
- **A captured statement** can hold one staging slot for at most 240 s per host restart, because the spent set admits it once and only a restart empties it (section 5). It cannot be spent on another host, vault or key.
- **A replayed chunk 0** can still evict a create in progress, as it can evict a later write today (section 6). Only someone who saw the chunk can do it, and a relay can drop the traffic anyway.
- **A leaked AccountDek** signs creates until an admin rotates it and re-pins (section 8).
- **Before the pin exists** (section 8) no remote create succeeds at all: the system fails closed, and Secrets stays unavailable end to end until S5.

## 12. Vectors and labels

`contracts/vectors/secrets/`, written by `generate_signed_create.py` from fixed test values with the stdlib composite reference `contracts/vectors/signed-open/composite_ref.py` (which first checks itself against the LAMPS, ACVP and RFC 8032 known answers). `--check` re-derives every file byte for byte and re-verifies every signature claim.

- `signed-create-key-v1.json`: AccountDek, account, HKDF info, the 64 seed bytes, the public key and its short form; the same AccountDek under another account; the vault write key the statement names, equal to the PQFIX write-proof vector's.
- `signed-create-statement-v1.json`: the inputs, the layout with offsets, the 156 statement bytes, one signature, the time rules, an example `owner_create` request and response, and the size bound.
- `signed-create-refusals-v1.json`: refusals for another vault, host, write key, genesis, account and `not_after`; expired and too far ahead; the write context both ways; a signature by the vault write key; a truncated signature; either half alone, either half zeroed, either half flipped; an Ed25519-only and an ML-DSA-only key; and the accepted time boundaries. Truncated and long statements and a wrong marker are listed apart, as `builder_output_checks`: the host parses no statement, so they check a builder's output, not a refusal.

The vectors cover bytes and signatures only, not host state. Cases that depend on what a host already holds are S2 test requirements instead: an admit of a statement whose admission lapsed (or whose upload was dropped) is refused as `statement_spent`; a same-key admit while live returns the original `expires_at` and takes no slot; a create retry after a lost reply with the stored wrap returns a receipt built from the stored envelope and writes nothing, and with a different wrap is `ProofRefused`; a keyed chunk 0 for an existing vault is `not_admitted`; a live admission is answered only for the same account and key, and another account is `admission_conflict`; a spent entry is dropped when its create commits; with the spent set at its cap, a new admit is refused as `full` and nothing is recorded; after a host restart the spent set, admissions and uploads are empty, and a statement admitted before the restart can be admitted once more.

The reference signs ML-DSA with zero randomness so the files reproduce. The product signs hedged: a port derives the seeds and the public key byte for byte, compares only `ed25519_half_hex` of a signature, and verifies the rest.

**Labels** this format adds. They are **reserved from this contract (S0) on**, as PQFIX reserved `write/v2` and `delete/v2`: no other use may take them. The label registry (`contracts/u5-roles.md` section 7) is not on `dev` yet; it lives on the frozen `ju5-contract` branch. Adding their rows there is deferred to S1, or to S5's contract change if the frozen file cannot take a new row before then:

| Label | Kind | Use |
| --- | --- | --- |
| `infraternal/secrets/create/v1` | signature context | the account create signature |
| `infraternal/secrets/create-key/v1\|` | HKDF info prefix | the account create key |
| `ISC1` | marker | the create statement |

## 13. Changes from the design map

- `genesis_digest` is 64 bytes, not 32: the roster's genesis digest is a SHA-512 `Digest` (`crates/infraternal-roster/src/ids.rs`, and 64 in `contracts/first-anchor.md`). The statement is 156 bytes, not 124.
- The HKDF info binds the 16 raw account bytes instead of the `user_id` text, so there is no question of how the UUID is spelled.
- A live admission for the same vault with another write key is refused rather than replaced; the same key is answered with the live admission, and neither replaces nor refreshes it.
- Leftover write-key and wrap files without an envelope do not block an admit, since the commit replaces them (section 4a, key storage).
- A create's chunk 0 holds at most `min(2048, |F| - 1)` bytes, because a create's last chunk carries the wrap and may never be chunk 0.
- The commit re-checks the genesis digest as well as the pin, and does not re-check `not_after` (section 3).
- A same-key admit keeps the original `expires_at` and takes no new slot, also while the create's upload is in flight; the map let it replace and refresh.
- A statement is admitted once per host restart (the spent set, keyed by the statement digest, `statement_spent`), so the 240 s bound holds after an admission or upload lapses; the map let a relay re-admit a kept statement until `not_after`. A live admission is matched on account as well as key.
- A restarted chunk 0 keeps the first upload's deadline. Later owner writes should get the same carry-over in S2: today every chunk-0 restart of a later write refreshes its deadline (`plugin.rs:984-987`, `:1043` on `jsec-node-host-core-r3`).
- A create sent again after a lost reply needs an idempotent-commit arm that today's code lacks (section 6); arm 2 of `start_chain` is removed.
- `owner_create` is always refused for an existing vault; a lost-reply retry uses the keyless chunk 0 of an existing vault instead of a second admit.
