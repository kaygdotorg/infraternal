# First-anchor contract: the anchor record, the browser link and the pairing payload

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Status: **v1, 2026-12-11** (#897 slice FA1, #830 Q1b, #801). Normative for
the bytes below. The design, its options and its open owner questions are in
`docs/design/first-anchor.md` (plan r2); this file is its §3 made exact.

Decisions: D422, D434, D449, D491, D498, D500 to D503.

**One v1 layout.** `extension-pair-floor/v1` names exactly the IXP1 layout in
§5 and the sealed form in §6. The #830 Q1b build uses it directly; there is no
earlier or second v1 (orchestrator, 2026-12-11; `docs/design/extension-auth.md`
Appendix B). Any later change bumps both the magic and the purpose. No field
is optional.

Changing a byte below is a contract change. Update together, and post the
change on #897 and #830:
- this file;
- the independent generator (`contracts/vectors/first-anchor/generate.py`),
  its `vectors.txt` and `test_generate.py`;
- every implementation (FA2 codec, FA3 relay, FA4 to FA9).

Encoding conventions (the same as `contracts/join-link.md`):
- All integers are big-endian and unsigned.
- `‖` is concatenation.
- `b64u` is unpadded base64url (RFC 4648 §5).
- `HMAC` is HMAC-SHA-256 (RFC 2104). `HKDF` is HKDF-SHA256 (RFC 5869).
  `SHA-256` is FIPS 180-4. `AES-256-GCM` is NIST SP 800-38D with a 96-bit
  nonce and a 128-bit tag.
- Labels are ASCII, and each is followed by one 0x00 byte.
- Every parser reads front to back, applies the checks in the order this file
  lists them, and refuses at the first failure with that check's reason
  (§9). Implementations may word the message differently, but tests compare
  the reason.

## 1. What this protects

An anchor holds no secret. What must be protected is its **authenticity**: a
server that picks a browser's genesis owns every terminal that browser opens
(D491). Two carriers bring it:

- **The link (FA4 to FA6).** A tab draws a one-time secret `s`, shows a link
  or QR code, and an anchored app or CLI answers with `anchor_record` and
  `tag_browser`. The server relays both and never learns `s`.
- **The pairing payload (FA8, #830 Q1b).** An approver that holds
  `AccountDek` seals IXP1 for the extension. The server relays the sealed
  bytes and cannot open or forge them.

`anchor_record` is public. `vault_floors`, the passkey floor and the nonce
travel **only** inside the sealed IXP1, never in a link answer and never in
the extension's hand-off to a tab (design §4).

## 2. `anchor_record` (IAR1)

```text
anchor_record = "IAR1"                  4 bytes
              ‖ pin                     172  Pin::to_bytes()
              ‖ genesis_digest          64
                                        = 240 bytes, fixed width

pin           = "IFR2"                  4    roster format marker
              ‖ deployment              32
              ‖ generation u64          8
              ‖ head                    64
              ‖ state_digest            64
```

- **`pin`** is the sender's own verified roster pin, exactly
  `Pin::to_bytes()` of the roster format whose marker is `IFR2`
  (`crates/infraternal-roster/src/object.rs`, the U5 format the join link
  uses). Its `head` is the sender's current head.
- **`state_digest`** in `pin` is always 64 zero bytes. Head pins carry no
  state digest (`crates/infraternal-roster/src/store.rs`), and both the tab
  and the extension verify from genesis rather than a checkpoint (§8).
  Requiring zero leaves no unverified free bytes in the record.
- **`genesis_digest`** is the genesis digest the sender verified.
- `generation` is any u64. The receiver's head rule (§8) decides what it means.

**Checks, in order.**

| # | Check | Reason |
|---|---|---|
| 1 | the input is exactly 240 bytes | `anchor_length` |
| 2 | the first 4 bytes are `IAR1` | `anchor_magic` |
| 3 | the pin's first 4 bytes are `IFR2` | `pin_marker` |
| 4 | `pin.state_digest` is 64 zero bytes | `state_digest_nonzero` |

A pin marker of `IFR1` (today's `dev` encoding) is refused, never read as the
same pin: the two formats hash records differently.

## 3. The link

```text
<origin>/#anchor=<code>&k=<b64u(s)>
```

The shape rules are those of `contracts/join-link.md` §3, with `anchor=` in
place of `join=`:

- **`<origin>`** is the server's origin in WHATWG ASCII serialisation
  (`https`, a lower-case IDNA A-label host with no trailing dot, port omitted
  when it is 443, no trailing slash). The same string goes into
  `origin_digest` (§4).
- **`<code>`** is the anchor request's code from the FA3 start reply: exactly
  16 base64url characters, the join link's `USER_CODE_LENGTH`. It is in no tag.
- **`<b64u(s)>`** is exactly 43 base64url characters that decode to 32 bytes
  and re-encode to the same 43 characters (both spare bits of the last
  character are zero).
- **Exact shape.** Scheme `https`; the approver's configured origin; path
  exactly `/`; no query; the fragment is exactly `anchor=` ‖ code ‖ `&k=` ‖
  key, in that order and in lower case, with nothing before, between or after;
  no percent-encoding and no whitespace.

| Check | Reason |
|---|---|
| any other link, including a `#join=` link, an upper-case key name, a non-canonical key, an extra parameter, a path, a query, `http`, a foreign origin | `link_shape` |

**The secret `s`.** The rules of `contracts/join-link.md` §2 apply unchanged:
32 bytes from the platform's random source, fresh per request, in memory only
(a `Uint8Array` on the web, zeroed with `fill(0)`), never in a URL the page
requests, a request body, storage, `postMessage`, a log, argv or an environment
variable, and dead with its request (FA3 sets a 10-minute life).

**Who answers.** Only a native approver (the app's own scanner, or the CLI
from a prompt or stdin, never argv). It refuses an origin it has not
configured, or one for which it holds no verified anchor. A link opened in a
browser is never answered there (D501): the page reads the fragment, replaces
the URL with `<origin>/` with `history.replaceState`, zeroes `s`, and says
"Scan this with the infraternal app".

## 4. `tag_browser`

```text
tag_browser   = HMAC(s, "infraternal/first-anchor/browser/v1" ‖ 0x00
                        ‖ anchor_record[240]
                        ‖ origin_digest[32])

origin_digest = SHA-256("infraternal/setup-key/origin/v1" ‖ 0x00 ‖ origin)
```

- `origin_digest` is the join link's function (`contracts/join-link.md` §6),
  one copy for both.
- The approver sends exactly `anchor_record[240] ‖ tag_browser[32]`, 272
  bytes. FA3 refuses any other length.
- The tab recomputes the tag over the received `anchor_record` with its own
  `s` and its own origin, and compares in constant time.

| # | Check | Reason |
|---|---|---|
| 1 | the tag is exactly 32 bytes | `tag_length` |
| 2 | it equals the recomputed tag | `tag_mismatch` |
| 3 | `anchor_record` passes §2 | its §2 reason |

The label differs from every join-link label, so a `tag_anchor`,
`tag_approver` or `tag_machine` never checks as `tag_browser`, and the other
way round. The tab checks the tag before it parses the record, so a forged
record is never parsed for display.

## 5. The pairing payload (IXP1)

```text
IXP1          = "IXP1"                  4 bytes
              ‖ nonce                   32   the extension's pairing nonce
              ‖ passkey_generation u64  8
              ‖ passkey_digest          32   SHA-256 of the served passkey manifest
              ‖ anchor_record           240  §2
              ‖ vault_floors            2 + 46 n

vault_floors  = n u16                   0 ≤ n ≤ 1024
              ‖ n × ( vault_id          38   ASCII: "vault_" ‖ 32 lowercase hex
                    ‖ min_generation u64 8 )
```

The fixed part is 318 bytes; the whole payload is `318 + 46 n` bytes, at
most 47,422 bytes (n = 1024).

**Field meanings** (`extension-auth.md` Appendix B names them):
- `nonce` is the 256-bit value the extension drew from its CSPRNG and sent
  with its pairing request. The extension refuses a payload whose nonce is not
  its own.
- `(passkey_generation, passkey_digest)` is the approver's passkey floor:
  Appendix B's `(generation, digest)`. The extension checks the digest against
  the served manifest. Generation 0 means "no floor", which is never sent.
- `anchor_record` is the approver's roster anchor: Appendix B's
  `(deployment_id, genesis digest, roster floor generation, head,
  state_digest)` = `pin` and `genesis_digest`, with `state_digest` always
  zero (§2).
- `vault_floors` is the approver's own per-vault version floors, one entry per
  vault it has opened (presets, D491).

**Checks, in order.**

| # | Check | Reason |
|---|---|---|
| 1 | at least 4 bytes, and they are `IXP1` | `payload_magic` |
| 2 | at least 318 bytes (the fixed part) | `truncated` |
| 3 | `passkey_generation ≥ 1` | `passkey_generation_zero` |
| 4 | `anchor_record` passes §2 checks 2 to 4 (its length is fixed here) | `anchor_magic`, `pin_marker`, `state_digest_nonzero` |
| 5 | `n ≤ 1024`, checked before any entry is read or any memory is reserved | `vault_count` |
| 6 | for each entry in turn: 46 bytes remain | `truncated` |
| 7 | its `vault_id` is valid: 38 bytes, `vault_` then 32 of `0-9a-f` (`VaultId::parse` on bytes; a byte that is not ASCII fails here) | `vault_id` |
| 8 | it does not equal the previous `vault_id` | `vault_repeat` |
| 9 | it sorts after the previous `vault_id` (bytewise, the order `VaultId` derives) | `vault_order` |
| 10 | its `min_generation ≥ 1` | `min_generation_zero` |
| 11 | no byte follows the last entry | `trailing` |

`n = 0` is valid: an approver that has opened no vault.

**Any refusal fails the whole payload closed.** No floor changes, nothing
unlocks, verifies, signs, approves, loosens or opens, and the pairing stays
unverified until a fresh pairing succeeds (`extension-auth.md` Appendix B,
design §3 invariant). A payload is never applied in part.

**Binding rules for the receiver** (design §3 invariant, presets r28; FA8
tests each one):

1. **Nothing before verification.** Until a payload has passed every §5 and
   §6 check, the extension unlocks, verifies, signs, approves, loosens a
   preset and opens a vault for nothing.
2. **Floors before envelopes.** `vault_floors`, the passkey floor and the
   roster anchor commit together in one transaction, the first-unlock
   transaction, and it commits before the first vault envelope is verified
   or decrypted. No envelope is read under a floor that has not committed.
3. **No payload, no unlock.** A payload that is missing, dropped by the
   server, cut short or corrupt unlocks nothing and changes no store. There
   is no "unlock without floors" path, and no timeout turns into one.
4. **Recovery clears only inside that transaction.** A recovery re-pair
   clears corrupt or below-1 floor entries, and the cached ciphertext and
   `VaultKeyWrap` of vaults whose floor is missing, only inside the same
   verified first-unlock transaction. If any check fails or the transaction
   aborts, nothing is cleared and every refusal stays, with "Pair again"
   still reachable.

## 6. The sealed form

```text
aad     = "extension-pair-floor/v1" ‖ 0x00
        ‖ user_id_len u8 ‖ user_id          1 ≤ len ≤ 128
        ‖ request_id_len u8 ‖ request_id    1 ≤ len ≤ 128

key     = HKDF(salt = seal_salt, ikm = AccountDek, info = aad, L = 32)
sealed  = seal_salt[32] ‖ seal_nonce[12] ‖ AES-256-GCM(key, seal_nonce, IXP1, aad)
                                            ciphertext ‖ tag[16]
```

- **`user_id`** is the account's ID and **`request_id`** the pairing
  approval's ID, both as the server names them. Each is 1 to 128 bytes of
  `A-Z a-z 0-9 _ . -`, the identifier rule the Secrets wraps already enforce
  (`validate_id`, `crates/plugins/secrets/src/unlock.rs`). The extension takes
  both from its own pairing request, never from the sealed blob.
- **`seal_salt`** (32 bytes) and **`seal_nonce`** (12 bytes) are fresh from
  the approver's random source for every seal. The per-seal HKDF key keeps
  this use of `AccountDek` apart from the vault and recovery wraps, as
  `wrap_vault_key` does.
- The whole `aad` is also the HKDF `info`, so a payload moved to another user
  or request fails twice: under another key and another AAD.
- `sealed` is `44 + |IXP1| + 16` bytes, so 378 to 47,482. The relay carries it
  as opaque bytes, and the pairing relay (#830 Q1b) refuses anything outside that range too.

**Opening, in order.**

| # | Check | Reason |
|---|---|---|
| 1 | `user_id` and `request_id` meet the rule above (before any crypto) | `aad_id` |
| 2 | `sealed` is at least `44 + 318 + 16` = 378 and at most `44 + 47,422 + 16` = 47,482 bytes (an IXP1 of 0 to 1024 vaults), checked before any buffer is reserved or any AES-GCM work runs | `sealed_length` |
| 3 | AES-256-GCM opens it under the derived key and `aad` | `seal_open` |
| 4 | the plaintext passes §5 | its §5 reason |
| 5 | the nonce is the extension's own pending nonce for that `request_id` | `nonce_mismatch` |
| 6 | `passkey_digest` equals the served manifest's | `passkey_digest_mismatch` |
| 7 | against a stored passkey floor, if any: the received `passkey_generation` is not equal to the stored one with a different digest (§8) | `passkey_floor_conflict` |

Checks 5 and 6 need the extension's live state, so they have no byte vectors
here; FA8 tests them. Check 7 has vectors (`[passkey_floor_merge]`, §7). A failed open (3) never says which input was wrong.

**Who runs what.** The extension does check 3 with the platform cipher (Web Crypto HKDF-SHA256 and AES-256-GCM, from a non-extractable account key); the codec's checks 1, 2 and 4 to 7 run around it in that order (`openPairSeal`, `packages/browser-peer/src/pair-open.ts`). The browser-peer WASM carries no software AES (its `pair-seal` feature, off in the shipped build, has the whole open in Rust for native callers). Any failure in check 3 is `seal_open`, and nothing reads the plaintext before checks 4 to 7 accept it.

## 7. Vectors

`contracts/vectors/first-anchor/vectors.txt` is the exact output of the
independent generator `generate.py`, which uses only the Python standard
library. `test_generate.py` (run by `scripts/verify`) regenerates it twice,
compares byte for byte, and runs every vector through the generator's
reference parser, which applies §2 to §5 in order. Every implementation must
reproduce the positives byte for byte and refuse each negative with the reason
it names.

The inputs reuse the join link's `secret`, `origin`, `origin_digest`,
`deployment`, genesis digest, head and generation 41, byte for byte, and
`test_generate.py` checks the shared values against the join link's r4
vectors. The `state_digest` input is 64 zero bytes (§2), so **the `pin` vector
no longer equals the join link's `pin` vector**: the join link's pin carries a
non-zero test state digest, which an anchor record refuses.

**Positives:**
- `anchor_record` and its `tag_browser`;
- the link;
- IXP1 with three vault floors (including `min_generation = 2^64 − 1`), and
  IXP1 with `n = 0`;
- IXP1 with `n = 1024`, given as a recipe, its length and its SHA-256: entry
  `i` (0-based) is `("vault_" ‖ i as 32 lowercase hex digits, i + 1)`, and the
  other fields are the three-floor payload's;
- the seal inputs: `user_id`, `request_id`, `aad`, `AccountDek`, `seal_salt`,
  the derived `seal_key`, `seal_nonce`, the sealed length, and the AAD and key
  for another `request_id`;
- the sealed-length bounds, 378 and 47,482;
- the AAD for a 128-byte `user_id` and `request_id`;
- the passkey floor merge (§8): no stored floor, higher, lower, and equal
  with the same digest.

**The sealed ciphertext: `sealed.txt`.** AES-GCM is not in the Python
standard library, so `generate.py` stops at the seal inputs and `seal_key`.
`contracts/vectors/first-anchor/sealed.ts` seals the three-floor IXP1 from
those inputs with WebCrypto alone (#897 FA2). It writes `sealed` (516
bytes) and `sealed_other_request` (the same seal under `request_id_other`'s
AAD and key). `sealed.test.ts` regenerates the file, opens it, and refuses it
under the other request. The Rust codec reproduces both byte for byte and
opens them, so two independent implementations agree.

**Negatives** (82 in all):
- AAD IDs (11): an empty, 129-byte, space, `|`, `/`, NUL or non-ASCII
  `user_id`; an empty, 129-byte, `:` or `+` `request_id`;
- passkey floor merge (1): equal generation, another digest;
- sealed lengths (4): 0, 377, 47,483 and 2^24;
- tags (9): the join link's anchor label, a `v2` label, another secret,
  another origin, another record, another genesis digest, 31 bytes, 33 bytes,
  empty;
- anchor records (8): a wrong magic, the IXP1 magic, an `IFR1` pin, a
  non-zero `state_digest`, a `state_digest` with only its last byte non-zero,
  one byte short, a trailing byte, empty;
- IXP1 (26, plus `n = 1025` by the recipe): a wrong magic, the IAR1 magic,
  empty, a trailing byte, `n` one too low, `n` one too high, cut inside an
  entry, cut inside the fixed part, `n = 1025` with no entries, `n = 65535`,
  `passkey_generation = 0`, an inner record with a wrong magic, an inner `IFR1`
  pin, an inner non-zero `state_digest` (whole and last byte only), seven bad `vault_id`s (upper-case hex, `vault-`, `Vault_`, a non-hex
  letter, a non-ASCII byte, a space, a NUL), a repeated `vault_id`, a
  descending pair, `min_generation = 0` first and second;
- links (22): the join link's refused shapes with `anchor=`, plus `#join=`.

## 8. After parsing: what a receiver does (design §3, §6)

The bytes above say only that a record is well formed and came from someone
holding `s` or `AccountDek`. Before it trusts the anchor, a receiver:

- requires `genesis_digest` to equal the one it stores for that deployment,
  if it stores one; a different one is a fork: it warns and refuses;
- applies the head rule: with no intact saved copy, or
  `pin.generation ≥ saved.generation`, it verifies the roster chain from
  genesis to at least `pin.generation` and requires the head there to equal
  `pin.head`; with an intact saved copy of the same deployment and genesis
  above `pin.generation`, it keeps the saved copy and its higher floor;
- never lowers a floor: roster and each vault take
  `max(intact local, received)`;
- merges the passkey floor `(generation, digest)` this way, with no stored
  floor taking the received one:

  | Received vs stored | Result |
  |---|---|
  | higher generation | take the received floor |
  | lower generation | keep the stored floor; the rest of the payload applies |
  | equal generation, same digest | keep the stored floor |
  | equal generation, different digest | keep the stored floor and refuse the whole payload: `passkey_floor_conflict` (§6 check 7) |

  Two writers sealed the same generation with different lists, so one of them
  is stale or forged; the receiver cannot tell which. Keeping the stored one
  is the design's rule; refusing the payload (rather than applying its other
  fields) is the fail-closed default (§11).

A tab takes **no** vault floors from a link or from the extension's hand-off.

## 9. Reasons

| Reason | Section | Meaning |
|---|---|---|
| `anchor_length` | §2 | not exactly 240 bytes |
| `anchor_magic` | §2, §5 | not `IAR1` |
| `pin_marker` | §2, §5 | the pin is not `IFR2` |
| `state_digest_nonzero` | §2, §5 | `pin.state_digest` is not 64 zero bytes |
| `link_shape` | §3 | the link is not exactly the §3 shape |
| `tag_length` | §4 | the tag is not 32 bytes |
| `tag_mismatch` | §4 | the tag does not match |
| `payload_magic` | §5 | not `IXP1` |
| `truncated` | §5 | the fixed part or an entry is cut short |
| `passkey_generation_zero` | §5 | passkey floor generation 0 |
| `vault_count` | §5 | `n` over 1024 |
| `vault_id` | §5 | a `vault_id` is not `vault_` and 32 lowercase hex |
| `vault_repeat` | §5 | a `vault_id` repeats the previous one |
| `vault_order` | §5 | a `vault_id` sorts before the previous one |
| `min_generation_zero` | §5 | a vault floor of 0 |
| `trailing` | §5 | bytes after the last entry |
| `aad_id` | §6 | `user_id` or `request_id` breaks the identifier rule |
| `sealed_length` | §6 | the sealed bytes are shorter or longer than any valid IXP1 allows |
| `seal_open` | §6 | AES-256-GCM did not open |
| `nonce_mismatch` | §6 | not the extension's own nonce |
| `passkey_digest_mismatch` | §6 | not the served manifest's digest |
| `passkey_floor_conflict` | §6, §8 | equal passkey generation, other digest than the stored floor |

## 10. Labels

These join the label registry test (`every_label_is_unique`,
`crates/infraternal-roster/src/roles.rs`) in FA2:

- `infraternal/first-anchor/browser/v1`: foreign label (HMAC);
- `extension-pair-floor/v1`: foreign label (AEAD AAD and HKDF info purpose).

Both are followed by 0x00 wherever they are used, so neither is a prefix of
another label's message.

## 11. Open, with the default built

- **`passkey_digest` width.** The design keeps "the width #830's contract
  sets", and no #830 contract sets one yet. Default: 32 bytes, SHA-256 of the
  served manifest bytes, like every other digest the extension checks. If
  #830 needs another width, it changes before any build ships (no v1 exists
  yet).
- **Passkey floor conflict scope.** On `passkey_floor_conflict` the stored
  floor is kept (design §3). Default built: the whole payload is refused, so
  no vault floor or anchor from it applies either, and the person pairs again
  from another device. The alternative keeps the stored passkey floor and
  applies the rest.
- **`IFR2` on `dev`.** `dev`'s roster still writes `IFR1`; `IFR2` comes with the
  U5 roster train. FA2 builds on that train, or on `dev` after it lands.
