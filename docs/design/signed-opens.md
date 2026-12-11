# Signed opens: a device opens a terminal only for a signed request (U12)

**Job:** JU12-PLAN. **Issue:** #895 (follows #893). **Decisions:** D491 Q3
("Your device signs each open"), D437, D434, D449, D498, D500, D501, D502,
D422 and D491 as amended on 2026-12-11 (#893), D436. **Status:** design
paper. Nothing here is built. Code anchors are on `origin/dev` `13159172d0`
unless a line names another ref.

## 1. In plain words

After #893 the server reads no terminal. An actively hostile server can still
do one thing: ask a device to open a terminal for someone who never asked.
Today the infraternal agent opens any shell the server's `browser_peer.open`
call names. The server can make that call with its own WireGuard key, end the
tunnel itself and read the shell.

U12 closes that. Every terminal open, terminal attach and (later) screen open
that reaches a device carries a statement signed by the opener's own device
key. The device checks it against its pinned, passkey-signed roster before it
starts or attaches anything. The server carries the signed bytes but cannot
make them. A request without a valid signature is refused, and the reason
reaches the person's window.

U5 (the roster pin) is owned by JU5-ROLES. This paper builds on it and does
not redesign it (§9).

## 2. What exists today

| Fact | Where |
|---|---|
| The device takes the whole grant from the server: person, session, new or attach, account, login rules, the browser's WireGuard key. Nothing is signed by a person. | `crates/infraternal-agent/src/browser_peers.rs:105-135`, `:215-273` |
| The server builds that grant after its own checks and sends it over leg B. | `crates/infraternal-server/src/browser_mesh.rs:638-687` |
| The tunnel's post-quantum transcript binds the browser's WireGuard key, the device's per-link WireGuard key, the target ID, the relay pair token, the browser's ML-KEM key and the device's ciphertext. | `crates/infraternal-browser-peer/src/pq.rs:41-45`, `Binding` `:162-171` |
| The tab checks the device's composite proof against a key from its verified roster (JPIN, #580). It refuses before sending anything when no pin exists. | `crates/infraternal-browser-peer/src/roster.rs:1-28`, `:219-226`; `pq.rs:27-30`; `apps/tracer/src/browser-peer.on-demand.ts:318-336` |
| Inside the tunnel the device answers `ssh.session.open` once and serves `AttachTerm` for the grant's session. An attach that finds a live shell needs no `ssh.session.open`. | `browser_peers.rs:734-784`, `:816-827` |
| An attach checks only that the shell is live, not whose it is. | `crates/infraternal-agent/src/node_terminals.rs:247-260` |
| The device answers leg A `Hello` with `caps: 0`. | `browser_peers.rs:652-656` |
| A refused open ends the link with no answer; failed agent calls answer `{}`. #893 r3/r4 change both into reasons. | `browser_peers.rs:772-776`; `crates/infraternal-agent/src/daemon.rs:2042-2049` |
| The node service (direct opens) admits a server-signed permit plus a classical Ed25519 proof, checked through OpenSSL. No first-party client uses it for terminals. | `crates/infraternal-agent/src/node_service.rs:572-590`; `crates/plugins/remote/src/node_permission.rs:95-120`, `:609-650`; `crates/infraternal-server/src/websocket/session_permit.rs:24-35` |
| The infraternal agent does not depend on `infraternal-roster`: no device holds a roster pin on dev. The host pin is U5 (branch `ju5-link-host`, `docs/design/u5-role-tags.md` §4.1). | `crates/*/Cargo.toml` (only browser-peer and server depend on it) |
| The roster has `MachineKind::Device` ("phone, laptop app, browser peer") but no record of that kind is ever created, and a machine record has no owner. `AdminRecord` has an account and a key. | `crates/infraternal-roster/src/record.rs:110-118`, `:169-188`, `:258-266`; `crates/infraternal-server/src/auth/join_keys.rs:292`, `:379-382` |
| A roster `AccountId` is the server's user UUID bytes. | `crates/infraternal-roster/src/ids.rs:11-15`, `:48-50`; `join_keys.rs:254` |
| Our composite verifier refuses weak (small-order) and non-canonical Ed25519 keys and uses strict verification. | `crates/infraternal-sig/src/lib.rs:82-88`, `:116-127` |

### 2.1 What each client can sign with today

None of them can sign an open that a device could check. Measured from the
code:

| Client | Private signing key today | In the roster? |
|---|---|---|
| Web tab | none. Its only credential is the passkey; PRF unwraps the account key. The WASM peer holds only a per-link X25519 key and a per-attempt ML-KEM key. | no |
| Extension | a composite ML-DSA-65 + Ed25519 profile key, made in WASM (`crates/infraternal-sig/wasm/src/lib.rs:16-20`), seed sealed under a non-extractable AES-GCM key in IndexedDB (`apps/browser-extension/src/profile.ts:40-52`). It signs server requests (`profile.ts:102-110`). The server keeps profiles in memory, bound to a web session (`crates/infraternal-server/src/auth/extension_profiles.rs:78-80`). | no |
| iPhone app | a P-256 key in secure hardware (`ios/Tunnel/DeviceIdentity.swift:8-27`) for the enrolment CSR and TLS (`crates/infraternal-tunnel-ffi/src/lib.rs:84`). Not composite, so not usable under D434. | no |
| Mac app | none found. | no |
| CLI | a bearer API key and an Ed25519 host join key; `infraternal-sig` is a dev-dependency only (`crates/infraternal/Cargo.toml:128-131`). | no |

D437 (a device proves its ID with a composite enrolment key) is not built:
`crates/infraternal-server/src/auth/native_sign_in.rs:136-139`.

So U12 needs every opener to gain a composite device key whose public half is
in the roster (§5). That enrolment is the largest dependency, and it is U5's
device part (Q-U5DEV, paused on #801), not this paper's.

## 3. The model

- **Who signs.** The opener's own **device key**: a composite ML-DSA-65 +
  Ed25519 key (D434) held by that app, extension, CLI or browser, listed in
  the roster as a `Device` record owned by the person's account. This is what
  D491 Q3 decided ("a terminal open carries the person's enrolled device-key
  signature (D437)"). A passkey-derived person key is the alternative; it is
  morning question MQ1 (§12), not the default.
- **What is signed.** One statement per open (§4): the device, the session
  (or the new session's ID), new or attach, the OS account, the person, and a
  channel binding that makes it valid on one tunnel only.
- **Where it rides.** Inside the end-to-end tunnel, as the first leg-A call,
  after the post-quantum exchange. The server never sees it.
- **Who checks.** The infraternal agent on the target device, in Rust, with
  `infraternal-sig`, against its own pinned roster (U5). Never a platform
  verifier (§8).
- **What stays with the server.** The lease, relay pairing and (until U13)
  the login rules. They become availability data: they can still refuse, but
  they can no longer admit anyone on their own.

## 4. The statement

### 4.1 Bytes

One canonical binary encoding. Big endian, fixed widths, no optional fields,
no trailing bytes. A decoder refuses any other length.

| Offset | Bytes | Field | Rule |
|---:|---:|---|---|
| 0 | 4 | marker `IOP1` | exact |
| 4 | 1 | `kind` | 1 = open a new shell, 2 = attach, 3 = screen (refused until U9, §7.5) |
| 5 | 1 | `binding_kind` | 1 = tunnel transcript (browser peer), 2 = TLS exporter (node service) |
| 6 | 32 | `deployment` | the device's pinned deployment ID |
| 38 | 16 | `signer` | installation ID of the signer's `Device` record |
| 54 | 8 | `signer_generation` | the roster generation at which the signer saw its own record |
| 62 | 16 | `account` | the person (roster `AccountId`, the server user UUID) |
| 78 | 16 | `target` | the device's installation ID (the host ID the lease names) |
| 94 | 16 | `session` | the session ID from the lease, for both kinds |
| 110 | 4 | `open_index` | 0 today; strictly rising per tunnel once one tunnel carries several opens |
| 114 | 32 | `binding` | see §4.2 |
| 146 | 1 | `os_account_len` | 0..=32 |
| 147 | n | `os_account` | ASCII `[a-z_][a-z0-9_-]*`. Open: the OS account the person chose, or empty for the device's own choice under the login rule. Attach: must be empty (§7.1 step 5) |
| 147+n | 2 | `target_detail_len` | must be 0 for kinds 1 and 2; reserved for kind 3 |

Largest statement: 181 bytes. The signature is a D434 composite signature
(3,373 bytes, `crates/infraternal-sig/src/lib.rs:36`) under its own context,
`infraternal open proof v1`, so no other signed object can stand in for it.
The signer's public key is never sent; the device takes it from its roster.

### 4.2 The channel binding (freshness and replay)

- **Browser peer links (`binding_kind` 1).** `binding` is the post-quantum
  transcript hash both sides already compute (`pq.rs:41-45`). It covers the
  browser's WireGuard key, the device's fresh per-link WireGuard key
  (`browser_peers.rs:229-230`), the target ID, the relay pair token, the
  browser's ML-KEM key and the device's fresh ciphertext.
- **Node service (`binding_kind` 2).** `binding` is the 32-byte TLS exporter
  of that connection, as `node_permission::proof_message` already uses
  (`node_permission.rs:609-613`).

What this gives:
- **No replay across tunnels.** The device contributes fresh randomness to
  every transcript, so a statement is valid on one link only. A server that
  copied one could not use it anywhere else. It cannot copy one anyway: the
  statement travels inside the WireGuard tunnel.
- **No pre-signing.** The tab can sign only after the device's reply arrives.
- **No clock.** There is no expiry and no nonce cache. The device's freshness
  is its own randomness. This avoids D450's clock problems.
- **Once per link.** A link accepts one statement for each `open_index`, in
  order. A second statement for the same index, or one out of order, ends the
  link.
- **Bound to the lease.** The lease signs the browser's WireGuard key and pair
  token (`browser_mesh.rs:718-727`); both are in the transcript. Only the
  holder of that WireGuard private key can finish the handshake, so the
  server cannot take over a tunnel after the proof.

The tab must compute the transcript from what it actually exchanged. Both
sides compute it today, but `pq::responder_reply` and `pq::initiator_finish`
(`pq.rs:188-227`) drop it after deriving the preshared key, and the WASM
wrapper frees its state (`packages/browser-peer/src/index.ts:1334-1336`).
Slices S3 and S4 return the 32-byte hash beside the preshared key and keep it
for the life of the link. S3 also checks the grant's `target_host` against
the device's own installation ID at `browser_peer.open`; today it is copied
from the server unchecked (`browser_peers.rs:238-243`).

### 4.3 Where it rides

A new leg-A call on the control stream inside the tunnel:

```
Call { action_id: "terminal.prove", input_json: {"statement": "<base64>", "signature": "<base64>"} }
```

- The tab pipelines it: `Hello`, then `terminal.prove`, then
  `ssh.session.open` (new shell) or `AttachTerm` (attach), in one flight. No
  extra round trip.
- The device handles control frames in order (`browser_peers.rs:623-639`).
  If `terminal.prove` fails, the device sends `Result{ok:false, reason}`,
  flushes it, drops every frame still queued on the link and ends the link.
  No second answer follows, so the tab shows exactly that reason. The tab
  ranks a `terminal.prove` reason above any later link or stream close.
- `ssh.session.open` or `AttachTerm` with no verified statement on the link
  (a client that skipped the call) gets the `refused` reason or a stream
  close with a new code `4414` ("open not proven"). `4414` is free (§10.2).
- `terminal.prove` is valid only on stream 0; on any other stream the link
  ends.
- **Old devices.** A pre-U12 device answers `terminal.prove` as unknown and
  then runs the pipelined `ssh.session.open`. That opens the shell the
  person asked for, on the person's own lease, exactly as before U12; the
  tab then sees `Hello` without bit 61 and stops with
  `device_update_needed`. S6's lease check normally stops the tab before
  that. A server that lies about the bit already controls old devices fully
  (§10.2), so waiting a round trip for `Hello` would buy nothing.
- About 4.8 KB of base64 JSON, five 1 KiB tunnel segments. For scale, the
  device's post-quantum reply is already 4,945 bytes (`pq.rs:66-68`).

Why not in the lease or in `browser_peer.open`: there the server sees the
signature, the statement cannot bind the device's fresh randomness, and so it
needs a clock and a replay cache on the device. In the tunnel it binds the
transcript and needs neither. The cost is that a forged lease still makes the
device do its post-quantum reply before the refusal. That cost exists today
and stays bounded (`MAX_PQ_IN_FLIGHT = 2`, `MAX_LINKS = 64`,
`browser_peers.rs:77-84`); the server is trusted for availability anyway.

## 5. Keys for each client

| Client | Signs with | Where the private key lives | Library | Without a roster key |
|---|---|---|---|---|
| Web tab | its own composite device key (default; MQ1 has the alternative) | seed sealed under a non-extractable AES-GCM key in the tab origin's IndexedDB, as the extension already does (`profile.ts:40-52`) | `infraternal-sig` WASM (already built for the extension) | fail closed: no lease is asked for (§6.1) |
| Extension | its long-lived extension device key (the "extension admin key" of `docs/design/extension-auth.md` App. C), **not** the profile key, which changes at every re-pair (D502) | extension-origin IndexedDB (extension-auth App. C) | `infraternal-sig` WASM | fail closed |
| iPhone and Mac apps (U8) | the app's composite device key | Keychain. Not the secure-hardware P-256 key: it is not composite (D434), and the enclave ML-DSA signer returns 0 bytes (JSWIFT) | the owner's pending JSWIFT signer pick; until then, the shipped Rust crate through the FFI, which is the one D434 names | fail closed; the apps have no private terminal path before U8 anyway |
| CLI (future mesh SSH, U14) | the CLI's composite device key (D449 amendment, not built) | config directory, 0600 | `infraternal-sig` | fail closed |

How a key gets into the roster is U5's device enrolment (D498 Q-U5DEV, D501:
only the apps, the CLI and the extension may approve an add; the web never
vouches). U12 needs only this from it:

- a `Device` record carries `owner: AccountId`, required for kind `Device`
  (U5's IFR2 adds `owner` to host records, `u5-role-tags.md` §3.2);
- the device key's Ed25519 half passes the weak-key check at add time, in the
  Rust roster code (`infraternal-sig/src/lib.rs:82-88`).

The web tab signing opens does not break D501. The tab vouches for nothing:
an installed client adds the tab's key, and the tab only uses it. D500 says
the web app is a full peer for use.

**Limit (D500, D498).** Code the server serves runs in the tab and can use or
copy any key the tab holds. A hostile server that serves hostile code can
therefore open terminals as that browser while that code runs, or later with
a copied key until the browser's record is removed. U12 does not change that.
The extension-verified tab and the native apps are the clients U12 fully
protects (`docs/design/untrusted-server.md` §6).

## 6. Failing closed, and what the person sees

### 6.1 Before any network call (the tab's own checks)

The tab already holds its verified roster (JPIN). Before it asks for a lease
it checks, locally:

1. It has a device key. If not: no lease.
2. Its key is in its own verified roster as a `Device` record of its account,
   and not retired. If not: no lease. It does not ask the server.
3. The target is in the roster (already done, `MeshIdentityStop("unlisted")`,
   `browser-peer.on-demand.ts:330`).

Draft copy (through COPY.md and a D452 grill; "device", never "host"):
- No key, or key not in the roster: **"This browser can't open private
  terminals yet. Approve it once from the infraternal app."** with the action
  that starts the add request. No retry loop: nothing changes until the add.

### 6.2 What the device answers

The device answers `terminal.prove` with `Result{ok:false}` and a reason from
a fixed list. The reason travels inside the tunnel, so the server can drop it
but cannot forge it. It reuses #893's refusal plumbing: the typed
`MeshRefused{reason}`, the allowlist, the extension bridge pass-through
(#893 r3/r4). An unknown value reads `unavailable`. Server text never reaches
copy.

| Reason | When | Reuses | Draft copy | Retry |
|---|---|---|---|---|
| `signer_unknown` | the signer is not a live `Device` record in the device's roster (never added, removed, retired, wrong kind) | new | "{device} doesn't know this browser. Approve it from the infraternal app." | none |
| `roster_behind` | `signer_generation` is above the device's head and the catch-up (§7.2) did not reach it | #893 temporary state | "Can't reach {device} privately. Still trying." | #893 backoff |
| `device_unpinned` | the device holds no roster pin (it predates the roster and has not re-joined, D498 §9) | new | "{device} needs to re-join before it can open private terminals." | every 5 min, as `no_private_route` |
| `permission` | the signer's account is not the grant's person, not the signer record's owner, or not the owner of a shell that already runs | #893 `permission` | existing permission copy | none |
| `account_unconfirmed` | attach to, or open of, a running shell with no owner record on the device (§7.3) | #893, D446 | existing "This terminal started before the update…" (moved to "device") | none |
| `refused` | anything else: bad length, bad marker, wrong deployment, field mismatch with the grant or link, wrong binding, bad signature, kind 3 before U9 | #893 `refused` | "{device} refused this terminal." | none |

Before the tunnel, the lease may also answer `device_update_needed` (§10.1):
"{device} needs an update before it can open private terminals.", retried
every 5 min.

A refusal stops automatic retries, as #893 r4 §2 does, except where the table
says otherwise. Nothing offers a path the server can read (D422 amended).

## 7. The device's checks

### 7.1 Order

All before any shell starts or attaches. Cheap checks first; the signature
last. The first failure answers.

0. The device holds a roster pin. If not: `device_unpinned`.
1. Length, marker, `kind`, `binding_kind`, `os_account` charset, zero
   `target_detail_len`; the call came on stream 0.
2. `deployment` equals the device's pinned deployment. `target` equals this
   device's installation ID.
3. `binding` equals this link's transcript hash (or TLS exporter).
   `open_index` is the next expected.
4. Against the server's grant (availability data): `session` equals the
   grant's session and `kind` matches `opens` (else `refused`); `account`
   equals the grant's person (else `permission`). The server cannot widen a signed
   request.
5. OS account. Attach: `os_account` must be empty; the running shell's
   account is already fixed on the device, and the grant's `account` is not
   compared. Open: `os_account` must equal the grant's account (both empty, or
   equal). The client chose it (§7.6), so the server cannot pick another one
   for it.
6. Roster, with catch-up:
   - `signer` retired in the pinned view: `signer_unknown` at once (a
     catch-up never brings a retired key back).
   - `signer` absent and `signer_generation` above the device's head: one
     catch-up (§7.2), then look again. Still absent and still behind:
     `roster_behind`.
   - Otherwise `signer` must be a live `Device` record (absent or another
     kind: `signer_unknown`) whose `owner` equals `account` (else
     `permission`). A `Host` record or an `AdminRecord` key never signs an
     open.
7. Session owner, for **both** kinds. If a shell for `session` already runs
   on this device (attach, or an open whose shell exists: a lost reply or a
   restarted infraternal agent, `node_terminals.rs:146-155`), its recorded
   owner must equal `account` (else `permission`; no owner record:
   `account_unconfirmed`, §7.3).
8. Composite verify with `infraternal-sig` under the context above: both
   halves must pass.

Step 7 is an early answer only. The authoritative owner check sits where
the shell is opened or attached (§7.3), because a hostile server chooses the
session ID and the order in which it delivers each link's datagrams.

Then the link remembers the signer's installation ID, for §7.4. On an open
grant, `AttachTerm` is served only after this link's own `ssh.session.open`
succeeded. The fallback to "already attachable" at `browser_peers.rs:820`
applies to attach grants only.

### 7.2 Generation floor

- The device never lowers its own floor (U5).
- If `signer_generation` is above the device's head and the signer is not in
  the device's view, the device asks for the missing suffix once, through its
  normal catch-up, and waits at most 2 s (BUILD: measure). `signer_generation`
  is unauthenticated until the signature checks, so concurrent catch-ups are
  coalesced into one, and a link triggers at most one. Still behind: `roster_behind`. A hostile server can
  withhold the suffix; that is denial of service, which D491 accepts.
- If the device's head is at or above `signer_generation` and the record is
  present and live, the open passes. A newer roster that still lists the key
  is fine.
- A removed key fails even when the statement claims an older generation:
  the device checks its own head, not the signer's claim.

### 7.3 Who owns a session

Attach today checks only that the shell is live
(`node_terminals.rs:247-260`), and an open whose shell already runs returns
at once, before any account or login check (`node_terminals.rs:146-155`).
With U12 the device checks the owner in both cases:
- At open, the device records the signed `account` as the session's owner,
  next to the person record it already keeps for rootless shells
  (`crates/infraternal-agent/src/sessions.rs:1158-1163`,
  `rootless_sessions.rs:63-99`). BUILD: a system-install shell has no such
  record today; S3 adds one. Fail closed: a shell without one is
  `account_unconfirmed`.
- At attach, and at an open that finds its shell running, the recorded owner
  must equal `account`.
- **This check is made where the shell is opened or attached, not only in
  `terminal.prove`.** Today opens of one session are serialised by a cell
  keyed only by the session ID, and every caller after the first gets
  `Ok(())` without running the open (`node_terminals.rs:112-130`,
  `:146-155`). A server could give two links the same fresh session ID under
  two accounts, let both proofs pass while no shell exists, then deliver the
  opens one after the other: the second would attach to the first person's
  new shell. S3 makes the cell hold the owner (`OnceCell<AccountId>`, set in
  the same step that records it), compares it with the link's verified
  `account` after every `get_or_try_init`, and passes the verified account
  into `attach_for_browser` for the same comparison. Mismatch: `permission`. A shell with no owner
  record (opened before the slice) is `account_unconfirmed`, as D446 already
  answers. The shell keeps running.

### 7.4 Revocation and live sessions

- When the device pins a generation that removes or retires a signer's record
  (or removes its account), it ends every link opened under that signer:
  `Close 4403` (`CLOSE_ACCESS_ENDED`,
  `crates/infraternal-protocol/src/lib.rs:31-34`) on the terminal stream,
  then the link. The shell keeps running (D432). This is the cut signal of
  `docs/design/roster-authority.md` "Pins, gossip and offline behavior".
- **Removing an account must retire its devices.** Today
  `Operation::RemoveAccount` retires only that account's admin keys, and is
  refused for an account with none (`crates/infraternal-roster/src/apply.rs:142-152`,
  `:376-386`). U12 needs U5's IFR2 to make it retire every live `Device`
  record whose `owner` is that account too, and to accept an account that
  has devices but no admin keys (still keeping `check_admins_remain`). This
  is a requirement on U5, listed in §9.
- A device that never learns of the removal keeps accepting the key: the
  accepted D449 cost, unchanged.

### 7.5 Screen opens (U9)

Kind 3 is reserved now and refused by every device until U9 defines it.
U9's design must:
- carry this statement on its open, with a channel binding from its transport
  (the tunnel transcript if screens ride the tunnel; a DTLS exporter if the
  Q5 measurement picks another transport);
- put the display or window ID and "watch only" (D494) in `target_detail`.

### 7.6 What U12 does not decide

**Choosing the OS account.** The tab sends the OS account the person chose
(empty for the device's default) in its lease request; the server passes it
through to the grant unchanged, and the tab signs the same value. A server
that swaps it fails step 5. Until S4 adds that field, the lease carries no
account (`browser_mesh.rs:744-754`), so a preferred account kept only on the
server is not used for signed opens.

The login rules (which OS accounts a person may use on which devices) still
come from the server's grant until U13. A hostile server can widen a real
person's rules, but only for that person's own signed opens, whose content it
cannot read. Making rules admin-signed is U13.

## 8. Cost and verifier

Per open the device does one roster lookup and one composite verify.

| Step | Measured | Source |
|---|---|---|
| Composite verify (shipped crate), build-std aarch64 | p50 67.5 µs, p99 76.7 µs | JSWIFT `LX2/speed.json`, row rust-sig (`~/.cache/codex-scratch/JU5-ROLES/evidence/jswift-results.md` §"Reference speed on Linux aarch64") |
| Composite verify (shipped crate), Mac | p50 58.5 µs, p99 209.5 µs | JSWIFT `EV/mac/speed-rust-sig` |
| ML-DSA-65 alone (libcrux, the D434 core), cold, aarch64 | p50 39.9 to 41.5 µs | JMLDSA (`jmldsa-results.md` §"Speed") |
| Ed25519 half | about 26 µs: the difference of the two rows above. **Derived, not measured.** | — |
| Roster lookup by installation ID | 4 to 277 ns for 10 to 10,000 machines | `roster-authority.md` §"Measurements" |
| Verify stack and heap, Mac | 70,736 B stack, 64 B heap | JSWIFT §"Memory on the Mac" |

So the device adds well under 0.1 ms per open, against an open that already
waits one or more network round trips. x86_64 numbers are pending in both
measurement files.

**The tab's signing cost is not measured.** Native composite signing is
p50 139 µs, p99 520 µs on aarch64 (JSWIFT, rust-sig). WASM signing in each
browser is unknown. The tab signs as soon as the device's post-quantum reply
arrives, while its WireGuard handshake is in flight, so signing is hidden
unless it takes longer than one round trip. Slice S8 measures it; if p99 is
above one relay round trip on any supported browser, the open's first byte is
later by the difference, and that number goes to the owner.

**Verifier rule.** The non-Rust Ed25519 verifiers measured (AWS-LC's
`ED25519_verify`, and CryptoKit under every Swift row) accept a composite
whose Ed25519 key is the identity point, where `infraternal-sig` returns
`bad-public-key` (JSWIFT §"Every non-Rust Ed25519 verifier measured accepts a
small-order public key"). So:
- the device verifies only in Rust, with `infraternal-sig`
  (`lib.rs:82-88` weak-key check, `:127` `verify_strict`);
- the roster refuses a weak or non-canonical Ed25519 half when the key is
  added, so even a Swift signer's key is checked by Rust once;
- no client verifies an open; only the target device does.

The node service's current proof (`node_permission.rs:635-650`) is classical
Ed25519 through OpenSSL. Slice S7 replaces it for terminals.

## 9. Dependencies and coordination

| Needs | Owner | State |
|---|---|---|
| Tab roster pin and its anchor (the tab checks the device's key, and its own) | U5, JPIN (#580) | on dev; default-on is U6 (#893 S7) |
| Device-side roster pin, catch-up and cut signal | U5, JU5-ROLES (`ju5-link-host`, `u5-role-tags.md` §4.1) | not on dev |
| `Device` records with `owner`, and how a device key is added | U5 device part (D498 Q-U5DEV, D501) | open with the owner |
| `RemoveAccount` retires the account's `Device` records and works without admin keys (§7.4) | U5 IFR2 | to be added to U5's op list |
| The extension's roster anchor (extension-auth App. B, "Later stage") | extension lane | not built |
| Refusal reasons, `MeshRefused`, bridge pass-through, `BROWSER_PEER_CAPABILITY` (bit 62), the in-tunnel refusal answer | #893 (JNO-SRV-TERM plan r4) | planned, not landed |
| Apps' terminal path | U8 | not started |
| Screen transport and its channel binding | U9 (Q5 measurement) | not started |
| Admin-signed login rules | U13 | not started |

U12 reuses the JPIN anchor and the U5 host pin. It adds no anchor of its own.

**The server's own device (D436).** U12 holds there too, once its separate
infraternal agent serves terminals. It protects that device from a hostile
server process under its own OS account. It does not protect it from root on
that machine (`untrusted-server.md` §2: the attacker may have root on the
server's machine).

## 10. Migration

### 10.1 Capability bit

- **Amended 2026-12-11 (#895, JU12-S0).** This section first gave U12 bit 10
  and #893 bit 9. That was wrong: core bits and plugin lanes share one Hello
  caps word, and bits 8 to 55 are the native plugin-lane range
  (`MAX_NATIVE_STREAM_CAPABILITY = 1 << 56` on #893's `jno-srv-term`). #893
  put `BROWSER_PEER_CAPABILITY` at `1 << 62`, and #898 (JCAPBIT) moves
  `LIVE_IDENTITY_ROTATION` from bit 8 to `1 << 63`. Free core bits are 56 to
  61. **U12 takes bit 61: `SIGNED_OPENS = 1 << 61`** (orchestrator, #895).
  The text below says 61 throughout.
- **Leg B.** Core bits 0 to 7 are all used. Bits 8 to 55 are plugin lanes.
  Bit 62 is the browser peer (#893), bit 63 identity rotation (#898).
  **U12 takes bit 61: `SIGNED_OPENS = 1 << 61`.**
- `validate()` must refuse a plugin lane at or above the native-lane bound,
  which #893 S1 already does for `capability`. Slice S2 adds `SIGNED_OPENS`
  to the core bits that bound test lists, also refuses leg-A bit 61 for
  `browser_capability`, and extends the bound test
  (`crates/infraternal-plugin-api/src/tests.rs`). The bit 8 alias between
  identity rotation and the desktop lane is #898's fix, not this paper's.
- The agent sets bit 61 in `hello_capabilities`
  (`crates/infraternal-agent/src/daemon_writer.rs:44-63`) only in builds that
  enforce. A server lease for a device without it answers
  `device_update_needed` and does not call `browser_peer.open`.
- **Leg A, inside the tunnel.** The device's `Hello` sets caps bit 61 too
  (today `caps: 0`, `browser_peers.rs:652-656`; leg-A bits 0 to 5 are used,
  `contracts/wire.md`). This copy is end to end. A tab that gets a device
  `Hello` without it stops with `device_update_needed`, whatever the lease
  said.

### 10.2 Old and new

There is no compatibility path (D491 Q6, D422 amended):
- A new device refuses every unsigned open. The unsigned path is deleted, not
  kept behind a flag.
- A new tab refuses an old device (no bit 61), with the update copy.
- Old devices are exposed until they update; lockstep updates (D17) close
  that.
- Close code `4414` (open not proven) is new. In use: 4403, 4404, 4410 and
  4409 (#893) on terminal or control streams, and 4410 to 4412 on desktop
  streams (`crates/infraternal-protocol/src/lib.rs:23-42`,
  `desktop.rs:37-41`). 4413 appears only in tests as an unknown code.

### 10.3 When enforcement lands

No client can sign today (§2.1). Enforcing before any client can enroll stops
every terminal. Morning question MQ2 asks the owner; the default is to
enforce at once (fail closed), matching "Cut it now, accept the outage"
(D422).

## 11. Tests

### 11.1 Negative tests, one per field (statement codec and device checks)

Each case starts from a valid statement and changes one thing. Each must give
the reason shown and start or attach nothing (count shim spawns and attaches
= 0).

| Change | Reason |
|---|---|
| marker `IOP0`, `IOP2` | `refused` |
| `kind` 0, 4, 255; `kind` 3 | `refused` |
| `kind` 1 on an attach grant, `kind` 2 on an open grant | `refused` |
| `binding_kind` 0, 3; kind 2 on a tunnel link | `refused` |
| `deployment` one bit flipped | `refused` |
| `signer` unknown; a `Host` record; an admin key ID; retired; account removed | `signer_unknown` |
| `signer_generation` above head, catch-up withheld | `roster_behind` |
| `signer_generation` below the record's add, record live | passes (control) |
| `signer_generation` above head, signer absent, catch-up brings it | passes (control) |
| `signer_generation` above head, catch-up returns a fork or tampered delta | `roster_behind`, fork handling per U5 |
| `signer` retired, `signer_generation` above head | `signer_unknown`, no catch-up asked |
| `account` another person; signer owner differs | `permission` |
| `target` another device | `refused` |
| `session` another session | `refused` |
| `open_index` 1 first; 0 twice | `refused`, link ends |
| `binding` from another link; all zero | `refused` |
| `os_account_len` 33; bad charset; differs from the grant | `refused` |
| `target_detail_len` 1 | `refused` |
| one trailing byte; one byte short | `refused` |
| signature: ML-DSA half flipped; Ed25519 half flipped; both; wrong context; truncated | `refused` |
| JSWIFT row `ed25519-identity-key-forgery` as a roster key | refused at roster add; the device never sees it |
| JSWIFT row `ed25519-key-y3-plus-p` | refused at roster add |
| no `terminal.prove`, then `ssh.session.open` | `refused` reason, no shell |
| no `terminal.prove`, then `AttachTerm` | `Close 4414` |
| `terminal.prove` after a successful open | `refused`, link ends |
| attach to a shell with no owner record | `account_unconfirmed` |
| `kind` 1 naming another account's live session | `permission`, no attach |
| two links, two accounts, one fresh session ID, both proofs before either open, opens delivered in turn | the second open gets `permission`; never attaches to the first shell |
| `kind` 1 naming a live session with no owner record | `account_unconfirmed` |
| open grant: `AttachTerm` with no `ssh.session.open` on the link | `Close 4414`, never the fallback attach |
| attach with non-empty `os_account` | `refused` |
| `terminal.prove` on stream 1 | link ends |
| failed `terminal.prove` followed by pipelined `ssh.session.open` and `AttachTerm` | only the `terminal.prove` reason; no shell, no attach |
| grant `target_host` not this device | `browser_peer.open` refused |
| node service: server-signed `TerminalOpen` / `TerminalAttach` permit with no statement (S3 to S7) | refused; logs grants unaffected |
| roster: `RemoveAccount` of a non-admin with devices; of an admin with devices | accepted; every `Device` record retired; live links `Close 4403` |
| device without a pin | `device_unpinned` |
| record removed while the terminal runs | `Close 4403`, link ends, shell still runs |
| a lease with the server's own WireGuard key (forged grant, no statement) | no shell; the link times out or is refused |

Positive controls: open, attach, attach after a reconnect on a new link.

### 11.2 Other tests

- **Vectors.** `contracts/vectors/signed-open/`: statements and signatures
  made by the WASM signer, checked by the native device code, and the
  reverse. A Swift row joins when the JSWIFT pick lands.
- **Tab (bun, cargo-free).** No lease without a key; no lease when the key is
  missing from the verified roster; each reason maps to its copy; unknown
  reason maps to `unavailable`; `Hello` without bit 61 stops with
  `device_update_needed`; `page-rules` copy checks ("device", never "host").
- **Extension.** The same reasons through the content bridge (#893 r4 §4).
- **Capability.** A plugin descriptor on bit 61 fails `validate()`; the
  leg-B bound test lists bit 61 as core.
- **Server.** A device without bit 61 gets `device_update_needed` and no
  `browser_peer.open` call.

## 12. Morning questions (#895 U12)

Also appended to `~/orch/MORNING-QUESTIONS.md` under "#895 U12".

**MQ1. Which key does a web tab sign opens with?**
- (a) **Its own device key, added once per browser by an installed app, the
  CLI or the extension** (D491 Q3, D501). Cost: one approval per browser
  profile; clearing site data or a new profile needs another. A key copied by
  hostile served code works as that one browser until its record is removed.
- (b) A key derived from the passkey's PRF output, one roster record per
  passkey, added once by an installed client. Cost: no per-browser approval,
  but it is a person key, not the device key D491 Q3 names; a copied key works
  in every browser until that passkey's record is removed or its epoch
  rotates; it adds a roster record type.
- (c) No web terminals until web code comes from signed release storage
  (D500 direction). Cost: the web app has no terminals for an unknown time.
- **Default: (a).** It matches D491 Q3 and D501 and needs no new record type.

**MQ2. When does the device start refusing unsigned opens?**
- (a) **At once, when slice S3 lands, even though no client can sign yet.**
  Cost: every terminal stops until the first client enrols (U5 device part
  and S4). Matches "Cut it now, accept the outage" (D422) and "no on/off
  switch" (D491).
- (b) When the first client can enrol and sign. Cost: until then a hostile
  server can still open a shell and read it, which D491 forbids.
- **Default: (a)**, fail closed.

Existing owner questions U12 depends on, not asked again: Q-U5DEV (how a
device joins, D498), the native composite signer pick (JSWIFT), the passkey
verifier (D502 "Open").

## 13. Slices

Each slice builds and passes alone. Rust runs on build-std through the
runner, never on hd01. hd01 runs TS checks only, after grepping the tests for
cargo.

| # | Slice | Needs | Gate |
|---|---|---|---|
| S0 | `contracts/signed-open.md` (§4 bytes, reasons, `terminal.prove`, 4414, bits) and vectors; `contracts/wire.md` rows; `untrusted-server.md` §5.3 grant-key and publisher rows say "availability only after U12" | this paper green | `scripts/verify` docs and sleeps rows |
| S1 | Statement codec and verifier in `infraternal-roster` (`open_proof.rs`): decode, field checks, roster lookup, owner, generation, composite verify; builds for WASM | U5 IFR2 `owner` on `Device` records and the `RemoveAccount` change (§7.4) | `cargo test -p infraternal-roster` (build-std); every §11.1 codec row; JSWIFT rows; WASM size delta reported |
| S2 | `SIGNED_OPENS = 1 << 61` as a core bit; `validate()` refusal; bound test | — (rebases on #893's bit 62 and #898's bit 63 if they land first) | `cargo test -p infraternal-plugin-api` |
| S3 | Agent: `terminal.prove`, gate `ssh.session.open` and `AttachTerm`, owner record (system and rootless), reasons, 4414, cut on removal, bit 61 on leg B and in the tunnel `Hello`, transcript kept per link, `target_host` checked; unsigned path deleted. The node service refuses `TerminalOpen` and `TerminalAttach` grants outright until S7 (no first-party client uses them, §2); logs grants unchanged | S1, S2, U5 device pin, #893 refusal answers | agent tests on build-std, every §11.1 device row, shim spawns 0 on refusals; `scripts/verify fast` |
| S4 | Tab: device key (WASM, sealed in IndexedDB), local checks (§6.1), transcript from the WASM peer, OS account in the lease request, sign after the reply, pipelined `terminal.prove`, reasons and copy | S1, MQ1, U5 device enrolment | bun tests, tracer `tsc`, browser test; screenshots of each copy from a production mock build at 393 px and desktop, attached to #895 |
| S5 | Extension: the same in the worker with its device key; reasons through the bridge | S4, extension device key, extension roster anchor | extension tests, tracer `tsc` |
| S6 | Server: `device_update_needed` from the lease when bit 61 is absent; the lease request's OS account passed to the grant unchanged. BUILD: `browser_terminal` stops calling `preferred_accounts::resolve` for leases, checks a non-empty account with `allows_account` and the §4.1 charset, and drops the "no account and not any-account" refusal (`session_permit.rs:285-305`), which sent such opens to the deleted server route; the device's login check decides instead. Fail closed: until then those opens are refused | S2 | server tests on build-std |
| S7 | Node service: terminal grants come back, each needing a statement with the TLS exporter binding; the Ed25519/OpenSSL terminal proof goes. `ADMISSION_BYTES` (16 KiB) leaves about 1.4 KB after the largest permission (`node_service.rs:70-81`), too small for a statement and signature of about 3.6 KB (7.1 KB as hex): S7 raises it with its compile-time assertion, or replaces the permission | S1, S3, U5 device pin | agent node-service tests on build-std |
| S8 | Measurements on the std perf harness and the Mac VM: device verify in place (p50/p99), tab signing in WASM per supported browser, time to first terminal byte before and after, bytes added | S3, S4 | numbers reported as baselines with the top consumers, attached to #895 |

Later: apps (U8) sign with their device key once the JSWIFT pick lands;
screens (U9) use kind 3.

## 14. Residual exposure after U12

- Served web code can use the tab's key while it runs (§5 Limit).
- A device that misses a removal keeps accepting the removed key (D449).
- The server can widen a real person's login rules until U13 (§7.6).
- Root on the server's machine reads the server's own device (§9).
- The server can delay, withhold or refuse anything (availability, D491).
