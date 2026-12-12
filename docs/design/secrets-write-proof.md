# Secrets write proofs: one composite signature and a chunk chain

**Issue:** #830, #887. **Decisions:** D434 (composite ML-DSA-65 + Ed25519, both
halves verify), D491 (the server is untrusted), D495 Q6 (b) (per-vault write
proofs), D457 (no ring, in the browser too). **Contract:** the wire is
`contracts/secrets.md` §4a; the U5 save receipt, key short form and label
registry are in `contracts/u5-roles.md` §5 to §7 (frozen 2026-12-10,
`ju5-contract` 3aa0eb6da6). **Layout:** (b) from JSEC-PQPROOF (evidence
`parked/jsec-pqproof-bench` 62d8ffe7ee). **Code:**
`crates/plugins/secrets/src/write_proof.rs` (format and host check),
`vault_client.rs` (`OpenVault::sign_upload`), the browser module's
`vaultSignUpload`, and `apps/tracer/src/shell/sections/secrets-transport.ts`.
**Vectors:** `contracts/vectors/secrets/write-proof-v2-chain.json` (hashes and
messages, generated with Python's hashlib) and
`write-proof-v2-signature.json` (the key derived from a fixed vault key, its
short form, and one write and one delete proof over the chain vector's
messages). The signature vector was written once by the ignored Rust test
`write_the_signature_vector` on a build host (2026-12-11, at jsec-pqfix
029887b3a6). ML-DSA signing is hedged, so a new run writes other valid proofs:
`the_signature_vector_holds` and the browser module's Node check compare the key
byte for byte and verify the proofs rather than compare them.

**Library.** `infraternal-sig`, the product's one composite signer: libcrux
ML-DSA-65 at the #762 pin and ed25519-dalek. D434 decides both the scheme
("Signatures": RFC 10073, the same implementation for signers and verifiers)
and the post-quantum core ("One post-quantum core": libcrux). This slice adds
no crypto dependency.

## Why

The first version signed each write with Ed25519 alone. That breaks D434, and
a vault's write key is never replaced once stored (contracts §4a), so every
vault created with it would have kept a classical-only key. A composite proof
(3,373 B) on every 4 KiB chunk does not fit the 8 KiB relay frame on a create,
so the proof goes on chunk 0 only and the other chunks are chained to it.

## Keys

- `seeds = HKDF-SHA256(ikm = vault key, salt = none, info = "infraternal/secrets/write-key/v2|" + vault_id)`, 64 bytes.
  The first 32 are the ML-DSA-65 seed and the last 32 the Ed25519 seed (`infraternal_sig::SecretKey::from_seed_bytes`).
- The public key is the RFC 10073 raw composite key, 1,952 + 32 = 1,984 B, 2,646 base64url characters.
- A vault list names the key by `write_key_sha256`, the lowercase hex of its
  short form. The short form is the SHA-256 of the raw 1,984 bytes, with no
  label and no length prefix (U5 §6). A save receipt's `write_key` holds the
  same 32 bytes. A head read returns the full key. A device derives the key
  from the vault key and compares.
- The key signs only two kinds of message, each under its own RFC 10073
  context, as reserved in the U5 registry (§7): `infraternal/secrets/write/v2`
  for writes and `infraternal/secrets/delete/v2` for deletes. A write proof
  never verifies as a delete proof.

## The chain

The sender has the whole sealed file `F` (the exact envelope JSON bytes it
sends) before it uploads, so it builds the chain backwards. Chunk `i` covers
`F[o_i .. o_i + n_i]`, with `n_i >= 1`, and carries the link `h(i+1)`:

```
h(N) = SHA-256("infraternal secrets write end v1\0" || u64be(|F|) || u32be(N) || 0x00)               a write
h(N) = SHA-256("infraternal secrets write end v1\0" || u64be(|F|) || u32be(N) || 0x01 || SHA-256(wrap))  a create
h(i) = SHA-256("infraternal secrets write link v1\0" || u32be(i) || u64be(o_i) || u32be(n_i) || F[o_i..o_i+n_i] || h(i+1))
```

The proof is one composite signature, under the write context, over these
bytes (`write_proof_message`; integers big-endian, `vault` is the 16 raw bytes
of `vault_<32 hex>` as in U5 §5):

```
vault [16] | expected_generation u64 | generation u64 | request_id_len u8 | request_id | |F| u64
           | ciphertext_sha256 [32] | h(0) [32]
```

These are all fields the host has when chunk 0 arrives: `generation` is
`expected_generation + 1` (the envelope must agree at commit), and chunk 0
carries `ciphertext_sha256`. `h(0)` commits to every byte of `F`, and so to the
envelope's generation, key binding, nonce and ciphertext. On a create it also
commits to the key wrap. The digest is in the message so that a save receipt
can name the signed value. A delete proof signs `vault [16] | generation u64`.

**What the host does** (`ChainCheck`). Chunk 0 carries the proof, the
ciphertext digest it signs, `h(1)` and (on a create) the key. The host computes `h(0)` from chunk 0 and `h(1)`. It
checks that the store is at `expected_generation`, then checks the proof,
**before it stages anything**. Each later chunk must start where the last one
ended, stay within `|F|`, and hash to the link the previous chunk carried. A
commit needs every byte in place and the last link equal to the terminator it
computes from `|F|`, the chunk count and the wrap it received (none on a later
write). The existing commit checks (envelope parse, vault id, generation + 1,
request id, ciphertext digest) still run. The envelope's `ciphertext_sha256`
must also equal the signed one.

## Why it holds (D491: the relay can drop, reorder, replay and inject)

- **Forge or change bytes.** Any changed chunk, or any changed link, gives a
  different `h(i)`. That breaks the link the chunk before it carried. At chunk
  0 it breaks the signed `h(0)`. Getting past it needs a SHA-256 second
  preimage. Either half of the composite signature also has to be forged.
- **Reorder.** The link hashes `i` and `o_i`, and the host also requires
  `o_i` to be the end of the previous chunk.
- **Splice another write's chunks** (same vault and key). A chunk from another
  file hashes to a link that this write's chain does not carry.
- **Truncate.** The host commits only when the next link is the terminator,
  which binds `|F|` and `N`. `|F|` is also signed, so a shorter file cannot be
  claimed.
- **Replay chunk 0 elsewhere.** The message names the vault, the generation it
  replaces and the request id. The key is per vault (the vault id is in the HKDF
  info). The context is unique to this key. So the same chunk 0 fails for
  another vault, another generation or another request, and it fails before
  staging.
- **Swap the create's wrap.** The wrap's SHA-256 is in the terminator. A write
  terminator (`0x00`) can never equal a create terminator (`0x01`).
- **Encoding.** The labels end in `\0`. Integers are fixed-width big-endian,
  and `h(i+1)` is a fixed 32 bytes at the end, so no two inputs hash the same
  bytes. In the message, the only variable field is the request id, which is
  length-prefixed.
- **Classical break.** Both halves must verify (`infraternal_sig`). A proof
  whose Ed25519 half is valid with an ML-DSA half from another key is refused,
  and so is the reverse. Tests cover both.

**What this does not stop.** The server can still drop an upload (it never
commits), reset one by replaying chunk 0 (denial of service only), or answer
`committed: true` itself. The device therefore reads `owner_head`, and after
U5 S6 it checks a host-signed receipt. It can also race a vault's first write
with its own key. The device sees a foreign key on the head and refuses the
vault.

## How a host receipt binds this write (U5 §5)

The `ISR1` save receipt carries `write_digest` = SHA-256 of the exact
`write_proof_message` bytes the host verified the chunk-0 proof over
(`write_proof::write_digest`, and `ChainCheck::write_digest` on the host). That
message holds the chain head, so one digest names the exact stored bytes, the
length, the request, the ciphertext and, on a create, the wrap. Two chains
give two digests, and a test checks this. The receipt's `write_key` is the
key's short form and its `ciphertext_sha256` is the signed value. The device
computes the same `write_digest` when it signs (`vaultSignUpload` returns it)
and compares it with the receipt.

## Costs (JSEC-PQPROOF bench)

Chunk 0 of a create carries the proof, key and link: 7,514 B of frame, which
leaves about 508 B of data. The client sends 256 B there (room for the
longest request id and the digest); chunk 0 of a later write sends 2 KiB, and
later chunks 2 KiB on a create (whose last chunk carries the wrap) and 4 KiB
otherwise. Later chunks carry 32 B more than before. At 1 MiB
the write uses 257 frames instead of 256. One sign per write costs 1.25 ms in
the iOS Safari Simulator and 17 ms on 4x-throttled Chromium. The host spends
67 µs on the verify and 1.3 µs per 4 KiB link.

## Labels

All of them live in `write_proof::labels`. Two are signature contexts from the
U5 registry. Three are local hash and KDF domains that this format adds:
`infraternal secrets write link v1\0` and `infraternal secrets write end v1\0`
(SHA-256 prefixes), and `infraternal/secrets/write-key/v2|` (HKDF info). They
are not signature contexts, so they cannot collide with any registry entry.
They should still be listed in the registry (§7).

## The device side

`OpenVault::sign_upload` signs only the exact bytes of the file `seal` made
last (their SHA-256 is kept at seal time), so a page script cannot use the
module to sign anything else. On a create it signs only the wrap `create`
made, compared as a parsed `VaultKeyWrap` (JU5 P3): the chain binds whatever
wrap it is given, and a corrupt wrap, another vault's, or one the account key
cannot open would lock every other device out of the vault. See
`vault_client.rs`.
