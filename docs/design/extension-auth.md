# Extension sign-in and action proof (#801 + #830)

Planning only, dev 9986ab7251. kayg decides every **Q**.

**Plain words:** the extension must fetch its locked keys and know kayg's tap approved one exact change. Only a passkey *signature* proves that, against the real public key, which today only the (maybe lying) server supplies.

## 1. What must be proved

- **(a) Signing in:** fetch passkey wraps and vault ciphertext, unlock locally with PRF. No pinned key.
- **(b) Signing an action:** PRF's input is constant (`crypto.rs:28-30`), never a challenge. Proof is a signature over `authenticatorData || SHA-256(clientDataJSON)`, checked **on the device** against a pinned public key stored as SPKI (Appendix A).
  - **Presets (#830):** each device, the extension included, has its own preset, and nothing syncs (kayg, 2026-12-11); the extension starts on Balanced. Loosening it is one `get()` without `prf` over a single-use challenge naming the change; no PRF output, no `AccountDek`.
  - **#801 add:** nodes check the extension admin key's D434 roster signature; the local passkey check gates that key, one tap per add (D336).

## 2. Pinned-key source (r7 P1-1)

Pairing returns only `{api_key}` (`devices.rs:1035-1055`); served keys are swappable.

| | A: manifest under `AccountDek` | B: roster entry (D449) | C: QR (`qr.rs`) |
|---|---|---|---|
| Content | `(generation, [(credential_id, SPKI, rp_id)…])`, the **complete set**, `rp_id` per entry so two RP IDs coexist mid-move (D478); AEAD, AAD `(purpose, user_id)` | admin-signed op | approver's copy |
| Hostile server can | withhold; replay stale manifests to readers and writers | withhold or split-view; gossip doesn't catch it (D498 r1 correction; `gossip.rs:9-11` no transport); nothing on dev stops it | nothing on the wire; still needs A or B |
| Taps | one PRF unlock per pairing/change | web passkey adds wait for an app/CLI | scan per pairing/change/move |
| Scope | seal/check, approvers, migration | roster op; waits for approver | QR + hybrid KEM |

Writers: Appendix B. Storage: Appendix C. **Floor rule:** the extension stores `(generation, digest)`. It refuses a lower generation, and an equal generation with a different digest. **Residual:**
- Withholding g+1 leaves a removed key valid at g == floor. D449 accepts the roster equivalent (stale peers).
- **Any stale writer** re-seals a removed key higher: a floorless one, or one at floor g while another device's g+1 was withheld.
- First pairing and re-pairing after a move have **no floor**.
- Single-device recovery leaves it open too. A web tab never approves (D501), but any holder of `AccountDek`, including a web tab running hostile server-served code (D498 Limit), can seal a payload the extension accepts.
- Q1c (m1): a server-injected passkey is sealed into generation 1 for good.

**Q1b:** the approving device seals a pairing payload under `AccountDek`; the extension checks it at its first PRF unlock. Closes the no-floor gap except with a stale or locked approver, single-device recovery, or a payload sealed by hostile web code holding `AccountDek`. No roster-key variant yet (no anchor), so the extension checks no roster signature until the later extension-lane anchor stage. Appendix B.

**Q1c, migration:**
- (m1) seal the server's list: no extra work, but trusts the server once, which D498 Q-U5S9 rejected for pre-roster devices;
- (m2) seal only passkeys that sign a fresh local challenge; add others the same way later (Appendix B): a local challenge step, plus Q4's app verifier.

**Recommend (Q1):** A + Q1b + Q1c (m2) now; B later, once the extension approves.

## 3. Verification rules: see Appendix A

## 4. Bearer route (r7 P2-5)

`contracts/keywrap.md:76-80`: "Browser actions require the exact configured `Origin` header … There is no CORS." A new read must:

- join the `ingress` bearer list (`http.rs:1874-1890`); get a per-key bucket (the reserve needs a cookie, `:1929-1935`, so bearer callers get 429);
- refuse cookies (`command_bearer`, `:1713-1717`); send no CORS headers; return passkey wraps and ciphertext only;
- send `no-store`; never be logged or in a URL; register a scope (`devices.rs:414-417`).

A stolen bearer key is a **static, replayable token**.

## 5. Lifetime (r7 P2-4)

`hard_expires_at = now + lifetime` (`devices.rs:1040`), 24 h default (`:27`), ceiling `api_key_lifetime_days` (`:401-409`). D337: "a key's lifetime is a hard end ("yes")". Sliding **needs a D337 exception**; a longer approved lifetime doesn't.

## 6. Owner questions, by importance

1. **Q1:** A / B / C; Q1b yes/no; Q1c m1/m2 (§2). Each adds a contract record and a re-pin step (r7 P2-6).
2. **Q2, fetch path:**
   - **(i) scoped bearer:** a new route; static replayable token.
   - **(ii) allow extension origin:** origin rules; weakens exact-Origin; per-install Firefox registration; `SameSite=Strict` unmeasured.
   - **(iii) local copy:** extension only, no server change; stale until re-pair.
   - **(i′) (i) + per-request profile-key proof:** a stolen token alone fails. Needs profile keys **persisted in the DB**, bound at redeem (`extension_profiles.rs:78` is memory-only): ~2 KB per profile plus a migration; per-request verify cost unmeasured.
   - **(iv) extend `/v1/mesh/browser-extension`:** existing route; grants die with the web session and restart.
   - Recommend (i′).
3. **Q3:** re-pair at the hard end (one approval per lifetime) **or** a D337 exception (a stolen key renews forever). Recommend re-pair, longer lifetime.
4. **Q4, verifier (no pick):** speed and memory unmeasured, small per tap; library DER strictness unverified, so our negative vectors gate any choice.
   - **WebCrypto + own DER converter:** 0 KB, native verify; the converter is new code, so fuzz it.
   - **RustCrypto `p256`/`ecdsa`/`rsa` WASM (D457):** size unmeasured; `rsa` RUSTSEC-2023-0071 hits private-key ops only, not verify.
   - **Swift CryptoKit:** iOS/macOS apps approve too (B+C); no RSA, so RS256 needs Security.framework.
5. **Q5, D434:** chain signatures and key agreement are hybrid/PQ. A and Q1b: 256-bit-key AEAD. B: composite, about 3.4 KB. C: P-256 only (`qr.rs:10-12`), needs a hybrid KEM. **Fact for kayg:** WebAuthn assertions are classical because authenticators offer no PQ algorithm; they're tap proofs, not our crypto. kayg confirms they sit outside D434 (no "not post-quantum" note).

**Scope** (no day counts):
- #830-shared: A + verifier and pin store (Appendix C) + (i′); with Q1b and Q1c (m2), as D502 decided.
- Extension lane, later: the roster anchor in the pairing payload.
- #801-only: B + the approver flow (#801 lanes).

**Parked:** r7 P3-7 (presets doc, JSECRETS). Every other r7 finding is answered.

**Unverified:**
- WASM size, speed and memory; RustCrypto and CryptoKit DER strictness;
- `SameSite=Strict` from extension pages; per-request verify cost;
- whether the CLI can hold `AccountDek`;
- move ⇒ re-pair (inferred from `background.ts`);
- no PQ algorithm in any shipping authenticator.

## Appendix A: verifier rules (r7 P1-2, P2-3)

- **Key format:** the enrolling device saves `getPublicKey()` SPKI (native converts COSE→SPKI), so verifiers never parse COSE.
- **Algorithms:** ES256, or RS256 = RSASSA-PKCS1-v1_5 + SHA-256 (not PSS), per `secure_algs` (`addresses.rs:82`); RSA modulus ≥ 2048, e = 65537.
- **ES256 DER→P1363, strict:** exact `0x30` then two `0x02` tags, correct lengths, minimal INTEGERs (a leading `0x00` only before a high bit), r and s in [1, n−1], no trailing bytes. Lax parsers accept many encodings and hide bugs. High-S is accepted; the single-use challenge stops replay.
- **clientDataJSON:**
  - full JSON parse;
  - `type === "webauthn.get"`;
  - `challenge` exactly equals the **unpadded** base64url of a domain-separated action digest, consumed atomically on first check, pass or fail, with a 120 s expiry;
  - `origin === self.location.origin` (Firefox UUID per install);
  - refuse `crossOrigin === true` and any `topOrigin`.
- **Credential and authenticatorData:**
  - `type === "public-key"`;
  - `rawId` exactly matches a pinned entry;
  - `rpIdHash` = SHA-256(**that entry's** `rp_id`);
  - UP and UV set; AT unset;
  - ED unset ⇒ exactly 37 bytes; ED set ⇒ well-formed CBOR, nothing after.
- **signCount:** as `webauthn.rs:648-653`: 0→0 allowed, else strictly rising.
- **D478:** both RP IDs' entries are valid mid-move; the move-end manifest drops old ones. Changing server drops the link (`background.ts:474-485`), so a move means re-pairing.

## Appendix B: writers of A, Q1b pairing payload

**Writers of A:**
- the device that runs `create()`, removes a passkey (with a tap) or recovers seals the next generation;
- the move-ending device drops old-RP entries;
- **existing accounts:** the first unlocking device seals generation 1 (Q1c);
- **m2 lazy add:** when a passkey not yet in A unlocks on any device, that device asks it to sign a fresh local challenge, verifies the signature against the served SPKI, and only then seals the next generation with it. A forged SPKI fails, since the server can't make a real authenticator sign for it. iOS and macOS need Q4's Swift verifier first; until then only devices with a verifier add.

Writers start from the server's copy, so **any stale writer** re-seals a removed key at a higher generation: a floorless one, or one at floor g while another device's g+1 removal was withheld.

**Q1b:**

- **Request:**
  - the extension draws a 256-bit nonce from its CSPRNG (`crypto.getRandomValues`) and sends it with its pairing request;
  - `request_id` is that approval's ID.
- **Approver:**
  - must hold `AccountDek`, unlocked;
  - seals `(nonce, generation, digest, vault_floors)` with AEAD under `AccountDek`, AAD `(purpose = "extension-pair-floor/v1", user_id, request_id)`, where `vault_floors` is `[(vault_id, min_generation)]`, the approver's own per-vault version floors (presets, #830; D491), one entry per vault it has opened, each `min_generation >= 1`;
  - the server only relays it.
- **Verification:**
  - **Not at `device-redeem`:** the extension has no `AccountDek` yet. It fetches the wraps, runs its first PRF unlock, opens the payload, and checks the AAD, that the nonce is its own, that the digest matches the served manifest, and that `vault_floors` is well formed. Only after every check passes does it commit the floor, the pinned keys and the vault floors together in one transaction, before any vault envelope is verified or opened.
  - **Until then it holds nothing it trusts:** only the API key and ciphertext. It unlocks, verifies, signs and approves nothing, opens no vault, and presets loosening is refused.
  - **It never lowers the floor.** A re-pair that keeps the extension's storage takes the higher generation; an equal generation with a different digest keeps the stored one. Only an extension whose storage is gone (a reinstall, a wipe, or a confirmed reset) starts again from the payload, as a first pairing.
  - **Vault floors:** at the same first PRF unlock, after the nonce and digest checks and before any vault envelope is verified or opened, the extension commits each listed vault's floor to `max(intact local floor, approver floor)` in that same transaction. It never lowers an intact local floor. A listed vault it has no entry for gets the approver's floor. A malformed list, an entry below 1 or a repeated `vault_id` fails the whole payload closed, changes no floor, and leaves the pairing unverified (nothing unlocks, verifies, signs, approves, loosens or opens) until a fresh pairing succeeds.
  - **A missing, dropped or corrupt payload fails closed:** nothing unlocks, verifies, signs, approves, loosens or opens, and no floor changes (never "unlock without floors").
  - **Against a hostile server:** without `AccountDek` it can't forge a payload. Replaying an old one fails the nonce check, and moving one to another request fails the AAD check.
- **Limits:**
  - hostile web code: a web tab never approves (D501), but one running hostile server-served code can read `AccountDek` and seal a payload the extension cannot tell apart (D498 Limit);
  - a stale approver, whose own floor is old;
  - a stale approver's `vault_floors` (leaves that vault at the approver's older floor), or a vault the approver has never opened (falls back to `generation >= 1` at its first open in the extension);
  - single-device recovery, where no approver exists;
  - approvers without an unlocked `AccountDek`, such as a locked app or a CLI without Secrets: they must unlock first, or the pairing stays untrusted.
- **Roster-key signature:** dropped until devices use D498 links. With no pinned anchor, a hostile server can sign with a forged key.
  - So, until the anchor below exists, the extension checks no roster signature.
- **Later stage (extension lane, not #830):** the pairing payload also carries a roster anchor `(deployment_id, genesis digest, roster floor generation, head, state_digest)` (the #897 shared record, `docs/design/first-anchor.md` §3), sealed the same way. **One layout:** the payload layout is the one defined in `docs/design/first-anchor.md` §3; `extension-pair-floor/v1` names that layout, and the tuples in this appendix name its fields. The #830 build uses it directly, so there is no second v1 (orchestrator, 2026-12-11). The extension pins it at its first PRF unlock and verifies the roster chain itself.
- **Scope:** the contract and the extension check; server relay and storage; the iOS and macOS approvers (never the web, D501); the CLI too if it must gain `AccountDek` (unverified).

## Appendix C: where extension state lives (presets Neon r24, r25)

Content scripts can read and write `storage.local`, and Firefox offers no `setAccessLevel` for it. A content script that page input has compromised could therefore read a token there, or overwrite pinned keys. So **all extension-private persistent state lives in extension-origin IndexedDB**, which content scripts (running in the page's origin) cannot reach:

| Item | Where |
|---|---|
| bearer API key (Q2 (i)/(i′)) | extension-origin IndexedDB |
| (i′) profile key | IndexedDB, as a non-extractable WebCrypto `CryptoKey` |
| pinned passkey list A: `(credential_id, SPKI, rp_id)` entries, and each entry's last `signCount` (Appendix A) | IndexedDB |
| floor `(generation, digest)`; no floor means unpaired, never generation 0 | IndexedDB |
| server address, `rp_id` and `user_id` (for AAD checks) | IndexedDB |
| the extension's own preset (§1(b)) | IndexedDB |
| vault ciphertext and wrap caches | IndexedDB |
| a pending pairing's nonce, `request_id`, and the sealed payload if cached | IndexedDB, deleted once the payload is checked |
| extension admin key (#801, later stage) | IndexedDB; its form is set by that lane (a D434 hybrid key is not a WebCrypto key) |
| roster anchor (later stage) | IndexedDB |
| per-vault version floors `(vault_id, min_generation >= 1)` (presets, #830; D491); no entry for a known vault means partial loss, never generation 0 | IndexedDB |
| per-vault "Ask every time" switches (presets, D503) | IndexedDB |

- `storage.local` and `storage.sync` hold nothing private. `storage.session` (trusted contexts only, the default on Chrome and Firefox) holds only short-lived items, if any, and is never opened to content scripts.
- On Chrome only, a feature-detected `storage.local.setAccessLevel({accessLevel: "TRUSTED_CONTEXTS"})` adds defence in depth. Chrome forgets it on restart, so it runs at every service-worker start. Nothing relies on it.
- The extension requests `unlimitedStorage` and calls `navigator.storage.persist()` from an extension page (it is window-only, so not from the service worker). Neither is a promise against eviction; the build checks `navigator.storage.persisted()`.
- **Fails closed:** if IndexedDB is wiped or evicted, the extension treats itself as unpaired and asks to re-pair; the re-pair is a first pairing (§2 residual: no floor). If it won't open, the extension unlocks, verifies, signs and approves nothing, shows a storage error, and writes no fresh state over it; an open error is never read as empty. The only exit (and the exit if the floor store is missing or unreadable while paired, or a recovery re-pair transaction fails) is a reset the person confirms in the extension's own window ("Reset extension storage and pair again"), never automatic and never from a content script or a server message: it deletes the whole database, including the pinned list A and the floor `(generation, digest)`, and the re-pair is a first pairing (§2 residual: no floor; Appendix B `vault_floors` seeds the vault floors). It never keeps working on an empty store or a default floor.
- **Partial loss (presets, #830):** a vault is known when it has cached ciphertext or a cached `VaultKeyWrap`. A known vault with no floor entry, or an entry that is corrupt or below 1, refuses that vault until a recovery re-pair (other vaults with intact floors keep working). A floor store that is missing or unreadable while paired refuses every vault and offers the confirmed reset above. On a recovery re-pair, only after the Appendix B pairing payload verifies at the next PRF unlock (nonce, AAD, digest and `vault_floors`), the extension in one transaction clears the corrupt or below-1 floor entries and the cached ciphertext and `VaultKeyWrap` of every vault whose floor is missing or cleared, applies `vault_floors` (`max(intact local floor, approver floor)`, never lowering an intact one), and keeps the preset, the switches, and the pinned list A and floor `(generation, digest)` if intact (Appendix B's take-higher, never-lower rule still applies to them). If the payload is missing or fails, or the transaction aborts, nothing changes and vaults stay refused.
- Content scripts get only what a background message hands them, never a key, token, pinned passkey, floor, preset or switch; the sole exception is the public roster `anchor_record` (`docs/design/first-anchor.md` §3), which the bridge may forward only to the chosen origin's top-level page.
- **Storage-spy test**, run twice: with a pairing pending, and after pairing, an unlock, a preset loosening (so `signCount` is set), a vault open (so a vault floor exists) and a per-vault switch change:
  - from the extension context, every item above that exists in that state is present in extension-origin IndexedDB, and nothing private is in `storage.local` or `storage.sync`;
  - from a content-script context: `storage.local` and `storage.sync` hold nothing private; `storage.session` (and, on Chrome, `storage.local` once restricted) refuses access or holds nothing private; `indexedDB.open(<extension DB name>)` and every IndexedDB it can list show none of the extension's stores;
  - from a content-script context, decoy pins, passkey floor, per-vault floor, preset, per-vault switch and `signCount` written to `storage.local` (refused on Chrome once restricted) and page IndexedDB change nothing the extension checks.
- **Measure in the build:** whether "Clear browsing data", clear-on-shutdown or private-browsing settings wipe extension IndexedDB on Chrome and on Firefox 153. Each wipe means a re-pair.

---

**Review:** Neon strict reviews r1 to r11; GREEN-FOR-DESIGN at r11 (2026-12-11). Build-only items are under "Measure in the build" in Appendix C, each failing closed.
