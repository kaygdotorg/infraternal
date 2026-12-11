<!-- The statement a device checks before it opens or attaches a terminal (U12) [D491 D434 D422 D498 D501]. -->
# Contract: signed opens (U12)

Status: draft for #895, slice S0 of `docs/design/signed-opens.md`. Implements
D491 Q3 ("your device signs each open"), on the D434 composite signature, with
D422 (no server-readable terminal path), D498 (roster pin) and D501 (who may
add a device). Nothing here is built yet: S1 adds the codec and verifier in
Rust, S3 the infraternal agent's checks, S4 and S5 the tab and the extension.

## 1. In one paragraph

Every terminal open and attach that reaches a device carries a statement that
the opener's own device key signed. The statement names the device, the
session, the person, the OS account and the tunnel it travels in. The device
checks it against its own pinned roster before it starts or attaches anything.
The server carries the bytes inside the end-to-end tunnel; it never sees them
and cannot make them. A request without a valid statement is refused, and the
reason reaches the person's window.

## 2. The statement

One canonical binary encoding. Integers are big endian and fixed width. There
are no optional fields and no trailing bytes. A decoder refuses any other
length, and it reads `os_account_len` and `target_detail_len` only after
checking them against what is left.

| Offset | Bytes | Field | Rule |
|---:|---:|---|---|
| 0 | 4 | marker | `IOP1` (`49 4f 50 31`), exact |
| 4 | 1 | `kind` | 1 = open a new shell, 2 = attach. 3 = screen is reserved and refused until U9 defines it. Anything else is refused |
| 5 | 1 | `binding_kind` | 1 = tunnel transcript (browser peer link), 2 = TLS exporter (node service). Anything else is refused |
| 6 | 32 | `deployment` | the deployment ID the device has pinned |
| 38 | 16 | `signer` | installation ID of the signer's `Device` record |
| 54 | 8 | `signer_generation` | the roster generation at which the signer saw its own record |
| 62 | 16 | `account` | the person: the roster `AccountId`, which is the server's user UUID bytes |
| 78 | 16 | `target` | the installation ID of the device being asked (the host ID the lease names) |
| 94 | 16 | `session` | the session ID from the lease, for both kinds |
| 110 | 4 | `open_index` | 0 for the first statement on a link, then strictly rising by one |
| 114 | 32 | `binding` | the channel binding (§4) |
| 146 | 1 | `os_account_len` | 0 to 32 |
| 147 | n | `os_account` | ASCII `[a-z_][a-z0-9_-]*`, or empty. Open: the OS account the person chose, or empty for the device's own choice under the login rule. Attach: must be empty |
| 147+n | 2 | `target_detail_len` | must be 0 for kinds 1 and 2; reserved for kind 3 |
| 149+n | m | `target_detail` | absent for kinds 1 and 2 |

A statement of kind 1 or 2 is 149 to 181 bytes.

## 3. The signature

- A D434 composite signature (`id-MLDSA65-Ed25519-SHA512`, ML-DSA-65 followed
  by Ed25519, exactly 3,373 bytes) made with `infraternal-sig` or a signer that
  produces the same bytes.
- Context: the ASCII string `infraternal open proof v1`. No other signed object
  uses it, so no other signature can stand in for a statement.
- Message: the statement bytes exactly as sent.
- The signer's public key is never sent. The device takes it from the roster
  record that `signer` names.
- Only the target device verifies, in Rust, with `infraternal-sig`: its key
  import refuses a non-canonical or small-order Ed25519 half, and it verifies
  strictly. No client verifies a statement, and no platform verifier is used.
  The Ed25519 verifiers in AWS-LC and CryptoKit accept a composite whose
  Ed25519 key is the identity point; the vectors in
  `vectors/signed-open/weak-keys-v1.json` carry exactly that forgery.
- The roster refuses a weak or non-canonical Ed25519 half when a device key is
  added (U5), so a weak key never reaches a device's roster. A device still
  refuses one if it is there.

## 4. The channel binding

- **`binding_kind` 1, browser peer link.** `binding` is the 32-byte
  post-quantum transcript hash both ends of the tunnel already compute
  (`crates/infraternal-browser-peer/src/pq.rs`, `Binding`). It covers the
  browser's WireGuard key, the device's fresh per-link WireGuard key, the
  target ID, the relay pair token, the browser's ML-KEM key and the device's
  fresh ciphertext. Each end computes it from what it actually exchanged.
- **`binding_kind` 2, node service.** `binding` is the 32-byte TLS exporter of
  that connection, as `node_permission::proof_message` uses today.

So a statement is valid on one link only, cannot be made before the device's
reply arrives, and needs no clock and no nonce cache on the device.

## 5. How it travels

A leg-A call on control stream 0, inside the tunnel, after the post-quantum
exchange:

```
Call { action_id: "terminal.prove", input_json: {"statement": "<base64>", "signature": "<base64>"} }
```

- `input_json` is an exact object with these two string members. Duplicate or
  unknown members are refused. Both values are standard base64 with padding
  (RFC 4648 §4). Anything else is `refused`.
- The client pipelines `Hello`, then `terminal.prove`, then `ssh.session.open`
  (open) or `AttachTerm` (attach), in one flight.
- The device handles control frames in order. When `terminal.prove` fails it
  sends `Result{ok:false, reason}` with a reason from §7, flushes it, drops
  every frame still queued on the link and ends the link. No second answer
  follows. The client ranks a `terminal.prove` reason above any later link or
  stream close.
- A link accepts one statement per `open_index`, in order. A repeated or
  out-of-order index is `refused` and ends the link.
- `terminal.prove` on any stream other than 0 ends the link.
- `ssh.session.open` with no verified statement on the link is answered with
  `refused`. `AttachTerm` with no verified statement is closed with code
  **4414** (`open not proven`). On an open, `AttachTerm` is served only after
  that link's own `ssh.session.open` succeeded.
- Size: about 4.8 KB of base64 JSON, five 1 KiB tunnel segments.

## 6. The device's checks

All before any shell starts or attaches. The first failure answers.
`vectors/signed-open/` tests each step.

| Step | Check | Failure |
|---:|---|---|
| 0 | The device holds a roster pin | `device_unpinned` |
| 1 | Length, marker, `kind`, `binding_kind`, `os_account` length and charset, zero `target_detail_len`; the call came on stream 0 | `refused` |
| 2 | `deployment` is the pinned deployment; `target` is this device | `refused` |
| 3 | `binding_kind` and `binding` match this link; `open_index` is the next expected | `refused` |
| 4 | Against the server's grant: `session` and `kind` match | `refused` |
| 4 | Against the server's grant: `account` is the grant's person | `permission` |
| 5 | Attach: `os_account` is empty. Open: `os_account` equals the grant's account (both empty, or equal) | `refused` |
| 6 | `signer` retired in the pinned view | `signer_unknown`, no catch-up |
| 6 | `signer` absent and `signer_generation` above the head: one catch-up, then look again. Still absent and behind | `roster_behind` |
| 6 | `signer` is not a live `Device` record (absent, a host record, an admin key) | `signer_unknown` |
| 6 | The record's `owner` is not `account` | `permission` |
| 7 | A shell for `session` already runs and its recorded owner is not `account` | `permission` |
| 7 | A shell for `session` already runs with no owner record | `account_unconfirmed` |
| 8 | The composite signature verifies under the record's key, both halves | `refused` |

Step 7 is an early answer. The authoritative owner check sits where the shell
is opened or attached (S3), because a hostile server picks the session ID and
the order in which datagrams arrive.

A newer roster that still lists the signer's key is fine. A removed key fails
even when `signer_generation` claims an older generation: the device checks its
own head, not the signer's claim. The device never lowers its floor.

When the device pins a generation that retires a signer (or removes its
account), it ends every link opened under that signer with `Close 4403` on the
terminal stream, then the link. The shell keeps running.

## 7. Reasons

A reason travels inside the tunnel: the server can drop it but cannot forge
it. Clients map an unknown value to `unavailable`. Server text never reaches
copy. Copy goes through COPY.md in S4.

| Reason | Meaning | Retry |
|---|---|---|
| `signer_unknown` | the signer is not a live `Device` record in this device's roster | none |
| `roster_behind` | the signer is newer than this device's roster and the catch-up did not bring it | the #893 backoff |
| `device_unpinned` | this device holds no roster pin yet | every 5 minutes |
| `permission` | the person is not the grant's person, not the signer's owner, or not the owner of the running shell | none |
| `account_unconfirmed` | the running shell has no owner record | none |
| `refused` | anything else: layout, deployment, target, binding, index, grant mismatch, OS account, signature, kind 3 | none |

Before the tunnel, a lease for a device that does not advertise the capability
(§8) is answered `device_update_needed`, retried every 5 minutes.

## 8. Capability bit

One new core capability bit, `SIGNED_OPENS = 1 << 61`, set only by builds that enforce
this contract. Leg B (`hello_capabilities`) and the device's in-tunnel leg-A
`Hello` both carry it, with the same value. A server lease for a device
without it answers `device_update_needed`. A client that gets a device `Hello`
without it stops with `device_update_needed`, whatever the lease said.

**Why 61.** Core bits and plugin lanes share one Hello caps word. Bits 0 to 7
are core, bits 8 to 55 are native plugin lanes (`MAX_NATIVE_STREAM_CAPABILITY
= 1 << 56`), bit 62 is `BROWSER_PEER_CAPABILITY` (#893) and bit 63 is
`LIVE_IDENTITY_ROTATION` after #898's fix of the doubled bit 8. Bits 56 to 61
are the free core bits, and U12 takes 61 (orchestrator, #895). `validate()`
refuses a plugin lane on it (S2). The paper first said bit 10; it is amended
(`signed-opens.md` §10.1).

## 9. Close code

| Code | Stream | Meaning |
|---|---|---|
| 4414 | terminal | `open not proven`: `AttachTerm` on a link with no verified statement, or on an open link before its own `ssh.session.open` succeeded. Final for that link; the client does not retry on the same link |

## 10. Vectors

`contracts/vectors/signed-open/` holds the test vectors. They are made by
`generate.py` with `composite_ref.py`, a Python standard-library reference of
ML-DSA-65 (FIPS 204), Ed25519 (RFC 8032) and the composite, apart from
`infraternal-sig`. The reference is pinned to the public known answers in
`crates/infraternal-sig/tests/vectors` (LAMPS composite key and signature,
ACVP ML-DSA key generation) and RFC 8032. All keys are derived from public
labels; ML-DSA signs with zero randomness so every value re-derives byte for
byte. A verifier cannot tell that from the product's randomized signing.

```
python3 -I contracts/vectors/signed-open/generate.py --check   # the cargo-free gate
python3 -I contracts/vectors/signed-open/generate.py           # rewrite after a contract change
```

| File | Holds |
|---|---|
| `device-v1.json` | the context string, the keys (seeds and public keys), and the base device state: pin, deployment, installation ID, roster head and records, catch-up `withheld`, the link (binding kind, binding, next index), the server's grant, running shells and their owners |
| `accept-v1.json` | positive controls: open, open with the default account, 32-byte account, attach, open of a shell that already runs, old `signer_generation`, node-service binding, a later index |
| `decode-v1.json` | steps 0 and 1: no pin, markers, kinds, binding kinds, account length and charset, length fields past the end, detail, trailing and missing bytes |
| `context-v1.json` | steps 2 to 5: deployment, target, binding, index, session, kind against the grant, account, OS account |
| `signers-v1.json` | steps 6 to 8: unknown, behind, retired, host and admin signers, another owner, running shells of another or no owner, every signature fault |
| `weak-keys-v1.json` | small-order and non-canonical Ed25519 halves that key import refuses, and two composites over an identity Ed25519 key that a lax verifier accepts and a device must refuse |

Each vector has `statement_hex`, `signature_b64`, the key it was `signed_with`,
optional `device_overrides`, and `expect`: `{"result":"accept"}` or
`{"result":"refuse","reason":...,"step":...}`. `device_overrides` replaces
fields of the base device; a dotted name reaches into an object
(`link.next_open_index`) and `roster+` appends one roster record. Each negative
changes one thing from the valid open statement and is signed again, so its
signature verifies and the refusal must come from that one check. Only step 8
vectors carry a signature that does not verify. `--check` re-checks that
claim for every vector, and that the lax verifier really accepts each forgery
while the strict one refuses it.

Behaviour across several frames or links is tested in S1 and S3, not here: a
second statement for the same index, a catch-up that brings the signer or
returns a fork, two links racing one fresh session ID, a removal while a
terminal runs, and the frame-order rules of §5.
