<!-- Proposal for D152/D153 QR-based trusted-device vault unlock (#609). Proposal only; not settled contract. -->
# Proposal: QR Trusted-Device Vault Unlock (D152 / D153)

Status: **Path chosen, protocol still a proposal** (`#609`). The owner decided on 2026-11-30: QR unlock (D152/D153) and the recovery key ship now; the typed code comes later, with CPace on P-256, only after an independent review of that crate (D405). Three match words are not the product path. The message order below is not a settled contract; the QR build starts after review.

## 1. Goal, scope, and decision alignment

- **D152:** There are no matching codes. A new device shows a QR code; scanning it with an already signed-in trusted device is the physical consent that brings the new device in. Devices without a camera use the **recovery key** path.
- **Scope note on D152:** D152 covers bringing a new device in (both **sign-in and vault unlock**). The protocol below focuses on **vault unlock for an already-signed-in device** (for example, a non-PRF browser that signed in with a passkey and has a `user_id` and `device_id` session). D152 says one scan signs the new device in **and** unlocks it; for that, the same `QrUnlockRequest` can start unauthenticated (no `user_id` yet, server assigns an anonymous challenge) and Step 4 can deliver both a one-time session sign-in token and the encrypted `AccountDek` in one approval.
- **D153:** After scanning, the trusted device shows **one confirmation** naming the new device and its approximate location (for example, `"Unlock vaults on Firefox on Linux, near Essen, Germany?"`). One tap, nothing to compare. The QR code expires after **60 seconds**.
- **Untrusted server:** The infraternal server relays messages only and never sees `AccountDek` or the QR secret.

## 2. QR payload (never sent to the server)

The new (locked, non-PRF) device generates locally:
1. A single-use ephemeral P-256 ECDH keypair `(req_priv, req_pub)` (`65`-byte uncompressed SEC1 public key).
2. A fresh 256-bit random `qr_secret` from the OS CSPRNG (32 bytes, zeroized on drop).
3. A random 256-bit `request_id` (32 bytes).

The QR code rendered on the new device screen encodes:

```text
infraternal://unlock/v1?r=<b64url(request_id)>&h=<b64url(SHA256("infraternal/secrets/qr-unlock-pub/v1\0" || req_pub))>&s=<b64url(qr_secret)>
```

- `r`: `request_id` (43 base64url chars)
- `h`: `SHA256("infraternal/secrets/qr-unlock-pub/v1\0" || req_pub)` (43 base64url chars)
- `s`: `qr_secret` (43 base64url chars)

Total QR payload is **161 ASCII bytes** (`32` bytes URI prefix/delimiters + `3 * 43` bytes = `161` bytes), which requires **QR Byte mode Version 9, Error Correction M** (`53×53` modules, capacity 180 bytes; Version 6-M holds at most 106 bytes). **`qr_secret` never leaves the two devices' local optical channel; it is never sent to the server.**

## 3. Message order

Clock-skew bound: **`MAX_QR_CLOCK_SKEW_SECS = 10` seconds** (strictly tighter than the 60 s skew used by the 600 s flow, which would double D153's 60 s expiry window to 120 s).

1. **Requester posts request (`t = 0`, expires at `t + 60 s`):**
   - Sends `QrUnlockRequest { request_id, user_id, device_id, device_name, requester_public_key: req_pub, created_at, expires_at: created_at + 60 }` to the server.
   - Displays the QR code on screen with a 60-second countdown and a Cancel button.
2. **Trusted device scans QR (physical consent):**
   - Extracts `(request_id, req_pub_hash, qr_secret)` from the QR code.
   - Refuses immediately if `request_id` was already seen/processed locally (in-memory single-use set retained for `>= 120 s`).
   - Fetches `QrUnlockRequest` for `request_id` from the server.
   - Checks:
     - `request.user_id == self.user_id` (same account),
     - `request.device_id != self.device_id` (no self-approval),
     - `now <= request.expires_at`, `request.expires_at - request.created_at <= 60`, and `request.expires_at <= now + 60 + MAX_QR_CLOCK_SKEW_SECS` (`10 s`),
     - `SHA256("infraternal/secrets/qr-unlock-pub/v1\0" || request.requester_public_key) == req_pub_hash` (constant-time compare; fails closed if the server swapped `req_pub`).
3. **Trusted device single confirmation (D153):**
   - Shows one prompt naming `request.device_name` and the server-reported approximate location (`"Unlock vaults on Robin's MacBook, near Essen, Germany?"`) with **Approve with passkey** and **Deny**. Nothing to compare.
   - Note: `device_name` and approximate GeoIP location are **unauthenticated server-supplied strings** (a malicious server can spoof them). They aid user sanity-checking against remote phishing; cryptographic authenticity comes from the user scanning a QR physically displayed on their own device.
   - User taps once and completes a fresh passkey assertion.
4. **Trusted device encrypts and uploads `ApprovedUnlockGrant`:**
   - Marks `request_id` as consumed locally so the same QR cannot be approved twice inside the 60 s window.
   - Generates a single-use ephemeral P-256 ECDH keypair `(app_priv, app_pub)`.
   - Computes `shared = ECDH_P256(app_priv, req_pub)`.
   - Derives the 32-byte transport key via HKDF-SHA256 mixing **both** `shared` and `qr_secret`:
     - `ikm = shared || qr_secret`
     - `salt = SHA256(req_pub || app_pub)`
     - `info = "infraternal/secrets/qr-unlock/v1|" || user_id || "|" || request_id || "|" || device_id`
   - Encrypts `AccountDek` with AES-256-GCM using a fresh 12-byte random nonce and `AAD = info || "|" || approver_device_id || "|" || approved_at || "|" || expires_at`.
   - Uploads `ApprovedUnlockGrant { request_id, user_id, device_id, approver_device_id, app_pub, nonce, ciphertext, approved_at, expires_at }` to the server. The server enforces single-use `request_id` (rejects any second approval or replay).
5. **Requester decrypts and seals locally:**
   - Accepts at most one `ApprovedUnlockGrant` for `request_id` (immediately consumes and zeroizes `req_priv` and `qr_secret` on the first decryption attempt, ignoring any duplicate or replayed grant).
   - Verifies `request_id`, `user_id`, `device_id`, non-empty `approver_device_id != device_id`, `now <= expires_at`, and `grant.expires_at == request.expires_at`.
   - Computes `shared = ECDH_P256(req_priv, app_pub)`, derives the exact same transport key with `ikm = shared || qr_secret`, rebuilds `AAD` using `grant.approver_device_id`, and decrypts `AccountDek`.
   - Seals `AccountDek` under its local `DeviceBoundKey` (`DeviceLocalSeal`) and enters `Unlocked`. Works for brand-new accounts with no vault yet; when an existing pinned `VaultKeyWrap` is known locally (never trusted from an unauthenticated server reply), checking `AccountDek` against it remains defense-in-depth.

## 4. What the server sees and attack cost

| What the server sees | What the server never sees |
| --- | --- |
| `request_id`, `user_id`, `device_id`, `device_name`, `approver_device_id`, requester and approver IP addresses (and approximate GeoIP), `req_pub`, `app_pub`, `nonce`, `ciphertext`, `created_at`/`approved_at`/`expires_at` and approval timing correlation | `qr_secret` (256 bits), `req_priv`, `app_priv`, `AccountDek`, plaintext vault contents |

Overall protocol security is bounded by **~2^128** (P-256 ECDH discrete-log hardness and AES-256-GCM 128-bit tag forgery resistance):

- **Server swaps `req_pub` (MITM to steal `AccountDek`):** Detected immediately in Step 2 because `SHA256("infraternal/secrets/qr-unlock-pub/v1\0" || req_pub_M) != req_pub_hash` from the QR code (requires finding a SHA-256 **second preimage** for a fixed target hash: `~2^256` work, strictly stronger than P-256 ECDH's `~2^128`).
- **Server forges `ApprovedUnlockGrant` (to plant a fake `AccountDek` on the new device):** The requester derives the AES-256-GCM key from `ECDH(req_priv, app_pub) || qr_secret`. Without `qr_secret`, the server cannot compute the transport key and gets **one** online guess against a single-use ephemeral key (AES-256-GCM tag forgery probability `2^-128`).
- **Replay inside the 60 s window:** Prevented on all three sides: the approver records consumed `request_id`s locally, the server enforces single-use `request_id`, and the requester consumes and zeroizes `(req_priv, qr_secret)` on the first decryption attempt.
- **Photographed / relayed QR threats:**
  - *Attacker sends their QR to the victim (QR-login phishing):* The 60 s expiry stops stale screenshots, **not** live relay phishing (5–15 s). Mitigated by the D153 confirmation prompt showing device name and approximate location and by user awareness not to scan remote QRs.
  - *Attacker photographs the victim's own laptop QR:* Leaks `qr_secret` to the attacker. The attacker still **cannot decrypt `AccountDek`** (lacks `req_priv` for P-256 ECDH, `~2^128` security). However, if the attacker *also* controls the server, knowing `qr_secret` allows the server to forge a fake `AccountDek` to that laptop; this is detected whenever the laptop has a locally pinned `VaultKeyWrap` to verify against.

## 5. Devices without a camera (D152 fallback)

If the user has no trusted device with a camera available (for example, desktop-to-desktop or broken camera), a signed-in non-PRF device offers **Use recovery key** (per D152 and `contracts/keywrap.md`). Entering the recovery key fetches the user's recovery wrap from `/auth/wraps`, unwraps `AccountDek` locally, writes `DeviceLocalSeal`, and enters `Unlocked` directly — with **no D113 24-hour delay and no account reset** (this is local key unwrap for an already-authenticated user, not lost-account recovery).

## 6. Later: typed short code from a signed-in device (CPace on P-256, after review)

The owner asked (2026-11-30, Q8) about adding a second no-camera option where an already signed-in device displays a short random code (for example, 6 digits) and the user types that code into the new device.

### 6.1 How this fits D152 / D153

- **D152** states *"there are no matching codes"* and enumerates three methods to bring a new device in: **QR code**, **recovery key**, and **synced passkey**.
- A typed 6-digit code is **entry, not comparison**: the user reads the code on one device and types it on the other, with nothing to compare across screens. It avoids the comparison UX that D152 rejected.
- Because D152 explicitly lists only QR, recovery key, and synced passkey, adopting this option **amends D152** to add a typed one-time code as a second no-camera path alongside the recovery key (while keeping D153's 60-second expiry and single passkey confirmation naming the new device).

### 6.2 Why a plain hash is unsafe and a PAKE is required

A 6-digit decimal code has only `10^6` (`~2^19.9`) possible values. Because the infraternal server relays messages and is **not trusted** with `AccountDek`:

- If either device sent `SHA256(code || ...)` or derived a symmetric key from `code` + public ECDH keys, a malicious server could test all `1,000,000` codes offline in milliseconds and either steal `AccountDek` or inject a forged `AccountDek`.
- To keep `AccountDek` safe against an untrusted relay server, the protocol **must use a balanced PAKE (Password-Authenticated Key Exchange)**. A balanced PAKE ensures every guess requires **one live online protocol run** with the trusted device.
- Enforcing a **60-second lifetime** (matching D153) and **at most 3 failed attempts** on the trusted device (independent of server rate limits) limits a malicious server to **3 guesses against the trusted device, plus 1 guess for each code the user types on the new device** (at most about `4 / 10^6` when the user types once), with **no offline dictionary attack**.

### 6.3 Candidate PAKE comparison (the owner chose CPace on P-256)

Facts checked on 2026-11-30 against `Cargo.lock`, `deny.toml`, [crates.io](https://crates.io/), the [RustSec advisory](https://github.com/rustsec/advisory-db/blob/main/crates/curve25519-dalek/RUSTSEC-2026-0620.md), [RFC 9382](https://www.rfc-editor.org/info/rfc9382), [RFC 9807](https://www.rfc-editor.org/info/rfc9807) and the [CPace draft status](https://datatracker.ietf.org/doc/draft-irtf-cfrg-cpace/).

**What is in the tree.** No PAKE crate is in `Cargo.lock`. It has `ring`, `p256` 0.14.0, `elliptic-curve` 0.14.3, `sha2`, `hkdf`, `aes-gcm`, and **two versions of `curve25519-dalek`**: `4.1.3` (GotaTun, through `x25519-dalek`) and `5.1.0` (`russh`, through `ed25519-dalek`).

**What `RUSTSEC-2026-0620` means here.** The advisory: the x86_64 AVX-512 code can compute wrong results when it multiplies an attacker-chosen Edwards or Ristretto point. It is fixed in `5.1.0`. In `4.x` only a nightly compiler turns that code on. We accept `4.1.3` (`#677`, reassess by 2026-12-13) for two reasons: X25519 does not use the affected operation, and we build with stable Rust. **A PAKE does exactly the affected operation.** A PAKE built on `4.1.3` would lose the first reason; only the stable compiler would protect it, and the exception text would need a new analysis. A **P-256** PAKE does not use `curve25519-dalek` at all.

**Neither browser WebCrypto nor Apple CryptoKit has a PAKE or raw elliptic-curve point addition**, so every candidate runs from Rust (WASM for the web app, the Rust library on iOS), so all clients share one implementation.

| Criterion | **SPAKE2** | **CPace** | **OPAQUE** |
| --- | --- | --- | --- |
| **Type** | Balanced PAKE | Balanced PAKE | Asymmetric PAKE (client and server) |
| **Standard** | RFC 9382, IRTF **Informational**, Sept 2023 (not IETF Standards Track). The RFC says the CFRG did not select it | `draft-irtf-cfrg-cpace-21`, intended IRTF **Informational**; sent to the **RFC Editor** (status "In Progress (First Edit)") | RFC 9807, IRTF **Informational**, July 2025 (not IETF Standards Track) |
| **Rust crates and curve** | RustCrypto `spake2` `0.4.0`: needs `curve25519-dalek ^4` (our excepted `4.1.3`). `0.5.0-pre.0` (pre-release): needs `^5`. Both have **only an Ed25519 group, no P-256** | `pakery-cpace` + `pakery-crypto` `0.6.2`: with default features off and `p256` on, it uses `p256 ^0.14` (in our tree) and no `curve25519-dalek` (its default `ristretto255` feature adds `^5`). The older `cpace` `0.1.0` (2020) needs `curve25519-dalek ^2`, which `RUSTSEC-2024-0344` covers: do not use it | `opaque-ke` `4.0.1`: default features use `curve25519-dalek ^4` (the excepted line). A P-256 setup avoids it but needs `elliptic-curve ^0.13`, a second version beside our 0.14 |
| **Audit** | `spake2`: its README says no independent audit | `pakery`: its README says **not independently audited**; first release 2026-03-07 | `opaque-ke`: NCC Group audit, June 2021, of `0.5.0` (older than `4.0.1`) |
| **Licence (all fit AGPL-3.0-only)** | `spake2` MIT OR Apache-2.0; `curve25519-dalek` BSD-3-Clause | `pakery-*` MIT OR Apache-2.0; `cpace` BSD-3-Clause | `opaque-ke` `4.0.1` Apache-2.0 OR MIT |
| **Messages for one unlock** | Key exchange: **2** (1 round trip). With confirmation and the encrypted `AccountDek`: **3** (1.5 round trips) when the **trusted device sends first**: (1) its share; (2) the new device's share and confirmation; (3) after the check and the passkey tap, its confirmation and the encrypted `AccountDek`. If the new device sends first: 4 | Same as SPAKE2 | A registration step (3 messages) for each code, then a 3-message login, then the `AccountDek`. Made for stored passwords, not one-time codes |
| **User steps** | 1. Tap "Show code" on the trusted device (6 digits, 60 s). 2. Type them on the new device. 3. Approve with passkey on the trusted device (D153 prompt) | Same 3 steps | Same 3 steps |

### 6.4 Decision (owner, 2026-11-30, `#609`)

1. **Now:** QR unlock (D152/D153) and the recovery key ship. No key-exchange crate is added.
2. **Later:** the typed code, with CPace on P-256 (`pakery-cpace` + `pakery-crypto`, `p256` only).
3. **Condition:** only after an independent review of that crate.

The code's details above (6 digits, 60 s, 3 attempts, one passkey tap) are still a proposal.
