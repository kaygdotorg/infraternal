<!-- Proposal for D152/D153 QR-based trusted-device vault unlock (#609). Proposal only; not settled contract. -->
# Proposal: QR Trusted-Device Vault Unlock (D152 / D153)

Status: **built for a signed-in device; sections 1 to 5 of this proposal are replaced** (`#609`, 2026-12-01). The format, the message order, the rules and the limits are in [`contracts/secrets.md` §10](../../contracts/secrets.md), and the owner's answers are D419: unlock a signed-in device first (QR sign-in, the rest of D152, later), show the network address until an offline location database is chosen (D153), keep the key in memory only, run the Rust core in the browser as WebAssembly, and take a passkey tap for each approval. The old text here showed an `infraternal:` link, which a phone camera cannot open in a web app; the git history keeps it.

What follows is the part that is still a proposal: the typed code, which comes later (D405).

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
