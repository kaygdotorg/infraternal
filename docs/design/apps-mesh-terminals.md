# Apps open terminals over the mesh (U8)

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Job:** JU8-PLAN. **Issue:** #899 (follows #893). **Decisions:** D422 and
D491 as amended on 2026-12-11 ("cut it now, accept the outage"), D434, D436,
D437, D449, D498, D500, D501, D502, D503. **Builds on:** #893's GREEN plan
(Neon r7, "JNO-SRV-TERM final plan"), the #580 pin audit
(`JU5-ROLES/evidence/tab-pin-audit.md`), #897 (`docs/design/first-anchor.md`
on `jdoc-first-anchor` @ 532093b3bc) and #895 (`docs/design/signed-opens.md`
on `jdoc-signed-opens` @ fb59f1aca2). **Status:** design paper, r3 (Neon r2 GREEN-FOR-DESIGN, its follow-ups applied). Nothing
here is built. Code anchors are on `origin/dev` `c6fdb1ee6b` unless a line
names another ref.

## 1. In plain words

The iPhone app and the Mac app open terminals through the server's `/v1/ws`
today. #893 cuts that path, so both apps say "This app can't open terminals
privately yet. It keeps trying." until this lane lands.

U8 gives the apps the same private path the web app now has: the app runs the
browser mesh peer's Rust core itself, linked into `infraternal-client-ffi`
instead of compiled to WebAssembly. The app asks the server for a lease, opens
the ciphertext-only relay, runs the post-quantum exchange and WireGuard with
the device, and then speaks the normal terminal protocol inside the tunnel.
The server carries ciphertext and cannot read or forge anything inside.

The app opens a terminal only with a device key it checked against its own
roster anchor (roster-only, #893 r5 §4). A freshly installed app gets that
anchor in one of two ways: it signed the account's genesis itself, or another
of the person's installed clients answers its join link (#897's flow, with the
app as the joining side). Once U12 lands, every open also carries the app's
own device-key signature (#895).

Nothing on the device side changes for U8: it reuses `browser_peers.rs` as it
is after #893. The work is in client-ffi, the Swift console and two small
server guards.

## 2. What exists today

### 2.1 The apps' terminal path

| Fact | Where |
|---|---|
| client-ffi does no I/O and has no async runtime. Swift does all HTTPS and WebSocket I/O and hands bytes in; Rust returns events and messages to send. | `crates/infraternal-client-ffi/src/person.rs:1-4`, `terminal.rs:1-2`, `:141-147`; no `tokio` or `async` in `src/` |
| The terminal socket is `wss://<origin>/v1/ws`, with `Origin` and the session `Cookie` set by hand. | `person.rs:244-259`, `:284-291` |
| `TerminalClient` is the shared leg-A state machine for both apps: `connect`, `receive`, `open`, `select`, `input`, `resize`. | `terminal.rs:255-452` |
| Retries are four quick tries, 1, 2, 4, 8 s. | `terminal.rs:51-57` |
| One ephemeral `URLSession`, cookies off; `URLSessionWebSocketTask` with a 4 MiB message cap; a reader task and one ordered writer. | `ios/Shared/NativeConsole.swift:79-125`, `:550-590` |
| The renderer is ours: libghostty-vt plus a Metal renderer, behind `NativeTerminalSurface`. | `ios/Native/NativeTerminal.h:7-18`, `ios/Shared/NativeTerminal.swift:56-60`, `:185`, `:524-558` |
| Terminal tasks run only while `scenePhase == .active`; leaving cancels them and closes the socket. There is no `beginBackgroundTask` anywhere. | `NativeConsole.swift:730-735`, `ios/App/PhoneConsole.swift:314-328`, `:586-589` |
| The Mac app compiles the same `NativeConsole.swift` with `-D INFRATERNAL_NATIVE_CONSOLE` and links client-ffi. | `scripts/macos-app-bundle:38-68`, `apps/macos/App/InfraternalMacApp.swift:61`, `:105` |
| #893 S9 (branch `jno-srv-term-apps` @ b2f3e46354, not on dev): `TerminalEvent::NoPrivatePath` on Close 4409 or a `no_private_path` refusal, `no_private_path_retry_delay` (2, 4, 8, 16, then 30 s) and the line "This app can't open terminals privately yet. It keeps trying." | that branch, `terminal.rs` and `NativeConsole.swift` |

### 2.2 Keys, sign-in and anchors in the apps

| Fact | Where |
|---|---|
| Native sign-in runs the server's page in an ephemeral `ASWebAuthenticationSession` and redeems a code for a session cookie (`unlocked=1, native_console=1`). The cookie lives in the Keychain, `WhenUnlockedThisDeviceOnly`, no access group. | `person.rs:95-153`, `NativeConsole.swift:14-55`, `:473-489`; `crates/infraternal-server/src/auth/native_sign_in.rs:140-182` |
| The iPhone's only device key is a Secure Enclave P-256 key, made and used only in the packet tunnel extension, for enrolment and TLS. The app process holds no key. | `ios/Tunnel/DeviceIdentity.swift:7-27`, `PacketTunnelProvider.swift:159` |
| The Mac app holds no key at all; enrolment runs through the bundled CLI (`__app`). | `apps/macos/Core/Bridge.swift:29-30`, `crates/infraternal/src/up_macos_app.rs:9-18`, `:161-187` |
| No roster, anchor or genesis code exists in either app or FFI crate on dev. | grep of `ios/`, `apps/macos/`, both FFI crates |
| Branch `ju5-link-native` (not on dev) adds a Debug-only in-app scanner and paste for host join links, with the parse in Rust (`parse_join_link`), and the secret never handed to Swift. | `crates/infraternal-client-ffi/src/join_link.rs` and `ios/App/HostLinkApprover.swift` on that branch |
| No App Group exists between the app and the extension. | `ios/App/Infraternal.entitlements`, `ios/Tunnel/InfraternalTunnel.entitlements` |

### 2.3 The browser peer we reuse

| Fact | Where |
|---|---|
| `infraternal-browser-peer` is pure Rust, `#![forbid(unsafe_code)]`. `wasm-bindgen` and the JS entropy features are only under `cfg(all(target_arch = "wasm32", target_os = "unknown"))`. | `crates/infraternal-browser-peer/src/lib.rs:37`, `Cargo.toml:38-43` |
| Native entry points already exist: `LocalKey::generate_native`, `connect`, `BrowserPeer::initiate_native`, `poll_timer_native`, `send_message_frames`, `receive_datagram_events`, and all of `pq` and `roster::TabRoster`. | `lib.rs:142-185`, `:377-443`; `pq.rs:177-233`; `roster.rs:127-221` |
| The post-quantum handshake has a WebAssembly wrapper only (`wasm::PqHandshake`). The agent combines the `pq` functions itself. | `lib.rs:244-360`; `crates/infraternal-agent/src/browser_peers.rs:440-490` |
| GotaTun with the pure-Rust ChaCha20-Poly1305 backend (no ring), libcrux ML-KEM-1024, `infraternal-sig`, `infraternal-roster` with default features off. | `crates/infraternal-browser-peer/Cargo.toml:13-36` |
| The crate compiles natively today only inside the Linux agent. No Apple target is built or tested; the iOS verify row only resolves the graph to keep `ring` out. | `crates/infraternal-agent/Cargo.toml:19`, `scripts/verify.d/rust.sh:470-479` |
| The tab's flow: pin check, `POST /v1/mesh/browser-lease`, relay WebSocket, relay admission (`0x02` lease and secret, `0x03` admitted), Link and Linked, PQ hello and reply, WireGuard initiation, first reply. A 10 s deadline covers it. | `packages/browser-peer/src/index.ts:933-1040`, `:1119-1371` |
| The tab runs no periodic timer: a one-shot 120 s rekey check after outbound traffic, and a 5 s retry when `poll_timer` emits. | `index.ts:103-106`, `:613-614`, `:683-695`, `:792` |
| A hidden tab closes the relay and frees the peer; showing it again leases afresh. | `apps/tracer/src/browser-peer.on-demand.ts:507-547`, `index.ts:641-676` |
| The tab fetches the roster with `POST /auth/roster` and the session cookie. | `apps/tracer/src/auth.ts:995`, `crates/infraternal-server/src/auth/roster.rs:59-74` |

### 2.4 The server and the device

| Fact | Where |
|---|---|
| The cookie lease checks the update freeze, `Origin` equal to the server origin, a live cookie session and `may_open_app`, and refuses the server's own embedded device. The app's credential meets every one of these; no native-specific refusal exists. | `crates/infraternal-server/src/browser_mesh.rs:437-518` |
| The lease grant: `browser_terminal`, a random pair token, `browser_peer.open` over leg B with a 10 s timeout, a signed lease with a 60 s life. An unlinked lease is dropped after 30 s. | `browser_mesh.rs:638-755`, `:316-320`, `:1186-1204` |
| The relay checks `Origin` and the cookie, allows 8 streams per account (#893 raises it to 32), caps messages at 64 KiB, and has **no ping and no idle timeout**: an admitted stream lives until close, revocation or relay shutdown. | `browser_mesh.rs:113`, `:1310-1407`, `:1655`; `crates/plugins/relay/src/relay.rs:1863-1870` |
| The device has no idle timer and no keepalive; a link ends only when the coordinator says so (relay Unlinked, queue full, or `browser_peer.close`). | `crates/infraternal-agent/src/browser_peers.rs:263-296`, `:563-567` |
| Device limits: `MAX_LINKS` 64, `MAX_PQ_IN_FLIGHT` 2, `HELLO_TIME` 10 s. Browser peers are served on Linux only. | `browser_peers.rs:77-86`; `crates/infraternal-agent/src/lib.rs:31-33` |

**Consequence of the last two rows.** An iPhone app that iOS suspends with a
relay socket open sends no close. The server's TCP stays established until
the OS notices, so the account's stream slot and the device's link stay held.
§3.7 closes the socket before suspension, and slice U8-3 adds a relay ping so
a killed app frees its slots anyway.

## 3. The design

### 3.1 Transport: the browser peer core inside client-ffi

The app reuses what ships: the browser peer's Rust core, the lease and relay
routes, and the device's `browser_peers.rs`. No new transport, engine or
crypto library is chosen here.

- **Sans-I/O, as client-ffi already is.** A new UniFFI object,
  `MeshTerminal`, owns one link: the X25519 key, the ML-KEM key, the pin, the
  preshared key, the WireGuard state, the segment reassembler and a
  terminal-only leg-A client for the protocol inside the tunnel (§3.1.1).
  Swift feeds it relay bytes and timer ticks; it returns bytes to send, a
  next timer deadline and terminal events. No private key, preshared key or
  plaintext WireGuard payload crosses to Swift; Swift sees only ciphertext
  frames and decoded terminal events.
- **A native handshake wrapper.** Slice U8-1 adds `pq::Initiator`, the
  native twin of `wasm::PqHandshake`, in `infraternal-browser-peer`. The
  WebAssembly wrapper is rewritten on top of it, so the tab and the apps run
  one implementation. It also keeps the transcript hash for U12 (#895 §4.2,
  its S4).
- **Swift does I/O.** HTTPS for the lease and the roster, and one
  `URLSessionWebSocketTask` per terminal for `/v1/mesh/browser-relay`, both
  with the explicit `Origin` and `Cookie` client-ffi already builds
  (`person.rs:284-291`). The relay framing (`0x02`, `0x03`, Link, Linked)
  moves from TypeScript into Rust so both clients share it (U8-1).
- **One tunnel per terminal,** as #893 r2 §3 does for tabs. Several terminals
  per tunnel wait for #893's §7 item 7 (after U12).
- **Independent of the packet tunnel.** Terminals do not go through the
  iPhone's Network Extension or GotaTun device, so they work with the VPN
  off, and the extension's memory budget (20 MiB) is untouched.

#### 3.1.1 Splitting `TerminalClient` in two

Today one `TerminalClient` drives both the terminal and the app's control
traffic over `/v1/ws`. On `Welcome` it subscribes to `terminal.sessions`,
asks `hosts.list`, and subscribes to `canvas.layout` and `mesh`
(`crates/infraternal-client-ffi/src/terminal.rs:680-706`). Inside a device
tunnel those calls make no sense: the device answers `hosts.list` with
`ok: false` (`crates/infraternal-agent/src/browser_peers.rs:673-687`), which
would empty the app's device list. It also waits for `Welcome` before `open`
or `select` (`terminal.rs:350`, `:574`), folds every refused open into one
bare `OpenRefused` (`:742-744`), and passes the server's close text into
`AccessEnded { reason }` (`:632-641`). U8-2 splits it:

- **`ControlClient`** keeps the `/v1/ws` control half: sessions, devices,
  look and presence. It has no `open`, `select`, `input`, `resize` or
  `AttachTerm` path, so it cannot carry a terminal byte.
  `PersonSession::control_request()` replaces `terminal_request()` as the
  only `/v1/ws` builder. A test asserts that no terminal frame is ever
  encoded on it.
- **`TunnelTerminal`** is the leg-A client inside `MeshTerminal`: `Hello`,
  (after U12) `terminal.prove`, then `ssh.session.open` or `AttachTerm`,
  encoded in one flight without waiting for `Welcome`; input, resize,
  output, snapshot and resume as today. It subscribes to nothing. Every
  `Result{ok:false}` and every close code goes through the typed
  `MeshRefusal` allowlist (§3.6); no server or device text reaches an event.
  The resume and writer-budget logic moves here unchanged, with its tests.

Why not the alternatives:
- **Through the packet tunnel to the device's mesh address** (the node
  service, `contracts/node-service.md`): the direct lane is off in every
  build until D434's hybrid TLS lands, Q8 ("measure AWS-LC vs mesh-only") is
  unanswered, and the Mac app has no device mesh. It is the latency upgrade
  for later, behind its own measurement (morning question A1).
- **A second WebAssembly runtime in the app:** more memory and a JS engine
  for no gain over linking the same Rust natively.

### 3.2 One open, step by step

All steps run only while the app is in the foreground (§3.7).

1. **Local checks, no network.** The app holds a verified roster (§3.3). The
   target device is in it and the device key is pinned from it. With no
   anchor, or the device missing, the window shows `unverified` (§3.6) and
   nothing is sent. This is #893 r6 §2's "pin before lease".
2. **Lease.** `POST /v1/mesh/browser-lease` with `{wg_public_key,
   proof_commitment, target_host_id, session_id?}`. A refusal comes back as
   a typed reason (§3.6). `onLeaseSession` stores the `session_id` before the
   relay opens (#893 r6 §2), so any retry is an attach.
3. **Relay.** Open the WebSocket, send the lease and the one-time secret
   (wiped in Rust right after), wait for admitted, Link, Linked.
4. **Post-quantum exchange.** Hello, then the device's reply with its
   composite proof, checked against the **roster-pinned** key before
   decapsulation (`pq.rs:223-225`). A failed proof is the identity stop,
   never a retry.
5. **WireGuard** initiation and first reply.
6. **Inside the tunnel,** in one flight: leg-A `Hello`, then (after U12)
   `terminal.prove` with the app's signed statement, then `ssh.session.open`
   or `AttachTerm` (#895 §4.3).
7. **Running.** Input, output, resize and resume run in `TunnelTerminal`
   with the resume logic moved from `TerminalClient` (§3.1.1). Predictive echo stays where it is today.

### 3.3 The app's roster anchor

The app needs an anchor (deployment, genesis digest, floor) before it can
check any device key. It holds no secret; what matters is that the server
cannot choose it (#897 §1).

**How a freshly installed app gets one:**

| Case | How | Taps |
|---|---|---|
| The app makes the account's genesis (D449 amended: with web-only setup, genesis waits for the first app or CLI) | it signed genesis, so it stores the anchor from what it signed; no network trust | 0 extra |
| Another installed client of the person is anchored (an app, the CLI or the extension) | **anchor link.** The new app shows "Set up this app": a QR code and a Copy link button with `<origin>/#app-anchor=<code>&k=<b64u(s)>`. The anchored approver scans it (the in-app scanner of `ju5-link-native`) or pastes it (Mac app, CLI prompt, extension). It answers with #897's `anchor_record` and an HMAC tag over it under `s`. The new app adopts it by #897's rules (below). | new app 1, approver 1 (scan or paste) |
| Every admin device is lost and there is no kit | D498's reset: the new app trusts the server once, after the 3-day wait | as D498 |

- **The record and tag are #897's,** with one label of its own so a browser
  answer can't stand in for an app answer:
  `"infraternal/first-anchor/app/v1"` in place of `.../browser/v1`. Everything
  else (record bytes, secret rules, `origin_digest`, the vectors) is #897's
  FA1. U8 asks FA1 to reserve the label and the fragment key; it adds no
  second format.
- **The kind is in the link, never from the server.** The fragment key names
  it: `#anchor=` is a browser, `#app-anchor=` is an app. The approver picks
  the tag label only from the text it scanned or pasted. A server that
  relabels a request cannot change which label the approver signs under; a
  browser answer fails the app's tag check and the reverse.
- **Adopting it (#897 §3, "checked at arrival").** The new app (1) checks the
  record's genesis digest against the genesis the roster fetch returns, (2)
  verifies the chain from genesis up to at least `pin.generation`, (3)
  checks that the head **at** `pin.generation` equals `pin.head`, so a fork
  from the same genesis that never passed through the approver's head is
  refused, and (4) sets the floor to max(any intact local floor for this
  origin, the record's). A stale approver below an existing local floor
  changes nothing.
- **The secret stays in Rust,** as `JoinLink` does on `ju5-link-native`: drawn
  in Rust, shown to Swift only as the finished link text for the QR and the
  pasteboard, wiped when the request ends.
- **Approver side.** The approve screen of `ju5-link-native` gains the
  `#app-anchor=` kind. With M2 of #897 ("no confirm tap"), scanning answers
  at once, because the answer is only the public `anchor_record` and grants
  nothing. An anchor link that carries any offer field is refused.
- **Where the anchor lives.** A Keychain item of the app,
  `WhenUnlockedThisDeviceOnly`, not synchronizable, no access group, keyed
  by the server's canonical origin (the one the person typed once, D500, and
  that `PersonSession` already stores), holding that origin, the anchor, the
  saved roster copy and the floor (`TabRoster::saved`). The item is found by
  origin, never by a deployment ID the server reports. For the same origin, a
  roster with another deployment or genesis is a **fork warning** and refuses
  terminals; it never makes the app forget its anchor and fall back to
  "set up".
- **The server can't wipe it.** Sign-in state and anchor state are separate.
  A 401 or a sign-out clears the session cookie only
  (`NativeConsole.swift:371-374` today calls `clearSession()`; U8-4 keeps
  that function away from the anchor, floor and device key). Only the
  person's own "Forget this server" in the app removes them. Deleting the
  app loses them; iOS may keep Keychain items across a reinstall, and a
  found item is verified like any saved copy.
- **Keeping it fresh.** On each foreground and before each lease, the app
  fetches `POST /auth/roster {after}`, looping while a page holds the full
  `ROSTER_PAGE` (256) changes (`crates/infraternal-server/src/auth/roster.rs:30-33`),
  and runs `TabRoster::open` with the saved copy. Roster pages get their own
  response cap (4 MiB); today's `ConsoleNetwork.post` caps every reply at
  16 KiB (`NativeConsole.swift:105-113`), which a roster page exceeds. Auth
  and lease replies keep 16 KiB. The floor only rises. A fork or a newer
  generation that fails to verify warns; there is no "not checked" line
  (D498, 2026-12-11).

**When the app also needs a device key (U12): a separate join link.**
Adding a key grants authority (it can sign opens as the person), so it never
rides the no-tap anchor answer. It is the join-link contract's own flow with
kind `Device`:

- The new app shows `<origin>/#join=<code>&k=<b64u(s)>` and sends the
  contract's offer (installation ID, the composite public key's digest, kind
  `Device`, mode) with `HMAC(s, offer)` (join-link §5, §6).
- The approver checks the offer tag, then shows an **Approve** step that
  names what is being added ("Add {name}, an iPhone app, to your devices?").
  No add happens on scan alone.
- Its answer is the contract's tag over `offer ‖ its verified anchor ‖
  origin_digest` (D498), plus the signed roster change that adds the
  `Device` record with `owner` (U5 IFR2). The new app pins the anchor only
  when that tag checks, and then adopts it by the four rules above.
- So a person setting up an app after U8-6 scans **one** link (`#join=`),
  which both anchors and enrols; `#app-anchor=` stays for anchor-only use
  before U8-6 and for apps whose device key is already listed.
- Whether device joins use the link scheme is the owner's open Q-U5DEV
  (D498); for the apps it is morning question A2, default yes, because D498
  already removed words. Until it is answered, U8-5 builds the anchor link
  only and the join half lands in U8-6.

### 3.4 The app's device key

- **What.** A D434 composite key (ML-DSA-65 + Ed25519) made from a 64-byte
  seed, used only to sign U12 open statements. It is not the extension's P-256
  enrolment key and not the Mac's host identity key.
- **Signer.** The shipped Rust crate `infraternal-sig` through client-ffi, the
  one D434 names. The Secure Enclave cannot sign it: `SecureEnclave.MLDSA65`
  returns 0 bytes, and the enclave has no Ed25519
  (`JU5-ROLES/evidence/jswift-results.md` "cryptokit-se"). CryptoKit Ed25519
  is randomized and never byte-equal to the Rust signer. The owner's pending
  JSWIFT signer pick may change the library later; until then nothing else is
  linked.
- **At rest.** The seed is sealed in Rust with AES-256-GCM under a key
  derived (HKDF) from an ECDH between a Secure Enclave P-256 key and a
  one-time P-256 key made at sealing. The sealed seed, the one-time public
  key and the enclave key's handle (`dataRepresentation`) are Keychain items,
  `WhenUnlockedThisDeviceOnly`, not synchronizable, no access group. A
  Keychain copy taken off the device is useless without that enclave. The
  enclave key is made with no user presence flag: D491 Q3 signs each open
  with no tap. A Mac without an enclave makes no key (morning question A3,
  default fail closed).
- **In use.** On the first open after the app comes to the foreground, Swift
  asks the enclave for the ECDH shared secret with CryptoKit
  (`SecureEnclave.P256.KeyAgreement.PrivateKey`, restored from its
  `dataRepresentation`, `sharedSecretFromKeyAgreement(with:)`) and passes the
  32 bytes into a Rust call through `SharedSecret.withUnsafeBytes`, with no
  extra `Data` copy. Rust derives the key, opens the seed and expands the
  signing key into a `Zeroizing` buffer. Swift never holds the seed; the
  shared secret is the only secret it touches, inside that one closure. The expanded key is wiped when the app leaves the
  foreground (§3.7).
- **Builds without an enclave or entitlements.** The Simulator has no
  enclave, and an unsigned or ad-hoc Mac build gets `errSecMissingEntitlement`
  from the data-protection Keychain. Those builds (Debug and test only) use a
  software P-256 key, as `ios/Tunnel/DeviceIdentity.swift:8-14` already does
  for the Simulator, and are marked so in device details. A Release build
  that can't reach the enclave or the Keychain makes no key and shows the
  local refusal (§3.5); it never stores the seed in plain.
- **Not in the extension.** The packet tunnel extension keeps its own P-256
  key for enrolment and TLS. The terminal key lives in the app process,
  because terminals run there.

### 3.5 Signed opens (U12)

When #895 lands, the app signs exactly as the tab does (#895 §4, §5):
`IOP1` statement, `binding_kind` 1, `binding` = the transcript hash the
native `pq::Initiator` keeps (§3.1), `signer` = the app's `Device` record,
signed in Rust after the device's PQ reply, pipelined as `terminal.prove`.
The device verifies in Rust only. Nothing here changes #895's bytes, reasons
or checks; the app is one more client of them.

Before the app has a `Device` record, its local check (#895 §6.1) refuses
before any lease: "This app can't open private terminals yet. Approve it once
from another of your devices." with the "Set up this app" action.

### 3.6 Leases, reasons and roster-only

The app uses #893's single reason allowlist (r5 §2) plus #895's, mapped in
Rust into one typed `MeshRefusal` enum that Swift switches on. Server text
never reaches copy; an unknown value is `unavailable`.

| Reason | Source | Window state | Retry |
|---|---|---|---|
| `unverified` | app, before any network call: no anchor, or the device not in the verified roster | "{device} can't open terminals in this app yet." + "Set up this app" (U8-5) | none; re-checks when an anchor arrives |
| identity stop (`refused`, `unlisted`, `proof`, lease names another device) | app | "{device} refused this terminal." | none |
| `no_private_route` | lease | "{device} can't open private terminals yet. It keeps trying." | 5 min, plus the immediate asks |
| `unavailable`, network error, relay drop, PQ error other than the proof, `links_full` | lease or tunnel | "Can't reach {device} privately. Still trying." (a state icon in the pill, §4) | 2, 4, 8, 16, then 30 s |
| `session_gone` | lease or tunnel | existing "Session ended" with "New shell" | none |
| `account_unconfirmed` | lease or tunnel | "This terminal started before the update. Open a new terminal on this device." (#893's line without "confirmed") | none |
| `permission`, `host_memory_low`, `no_systemd`, `no_login`, `resource_unavailable` | lease or tunnel | the existing refusal copy, "device" wording | none |
| `signer_unknown` | tunnel (U12) | "{device} doesn't know this app yet. Approve it from another of your devices." | none |
| `roster_behind` | tunnel (U12) | the temporary state | backoff |
| roster fork or rollback (`PinError::Tampered`, `PinError::Rollback`, another genesis for this origin) | app, at roster refresh | a fork warning; no terminals and no "Set up this app" button. Copy through the D452 grill | none until a roster that verifies arrives |
| `device_unpinned`, `device_update_needed` | tunnel or lease (U12) | "{device} needs to re-join before it can open private terminals." / "{device} needs an update before it can open private terminals." | 5 min |

- **Immediate asks** (#893 r2 §4): the app returns to the foreground, the
  network path changes, the device comes back online in the list, or the
  person taps Try again.
- **Which devices have a route.** Linux devices with bit 9. macOS devices and
  the server's own device answer `no_private_route` until the macOS tunnel
  end and D436's separate agent land (#893 §7 items 4 and 5). This includes
  the Mac app opening a terminal on its own Mac.
- **No `/v1/ws` terminal, ever.** `terminal_request()` and the terminal half
  of `TerminalClient` are removed (§3.1.1). The control traffic the apps
  still need from `/v1/ws` (sessions, devices, look, presence) runs on
  `ControlClient`, which cannot encode a terminal frame, as #893 keeps
  `/v1/ws` for actions and events.
- **The S9 loop goes.** `NoPrivatePath` and its schedule from #893 S9 are
  replaced by the table above; the schedule function moves into the shared
  reason mapping.

### 3.7 Lifecycle

Today one `.task(id: phase == .active)` runs `watch()` and `monitorPath()`
for both apps (`NativeConsole.swift:730-735`, `ios/App/PhoneConsole.swift:322-327`),
so any change of `scenePhase` cancels the terminal at once. U8-4 replaces it
with one driver per platform.

**iPhone** (`onChange(of: scenePhase)`):
- **Foreground only.** Leases, relays and timers exist only while the app is
  in the foreground. This mirrors D422's hidden tab.
- **`.inactive` does nothing** (Control Center, a notification banner, the
  app switcher peek): terminals stay live.
- **`.background`:** the app takes one `beginBackgroundTask` and keeps
  terminals live for a short grace (default 10 s, measured in U8-8), so a
  quick switch to copy something does not reconnect. When the grace ends, or
  iOS calls the expiration handler, it sends a WebSocket close on every
  relay, frees the Rust links, wipes the expanded signing key and ends the
  task. It also closes `ControlClient`'s `/v1/ws` socket, so nothing stays
  open (§6). Shells keep running on the devices; each window keeps its
  `(target_host_id, session_id)` in its saved state, because the lease needs
  the device (`browser_mesh.rs:479-481`) and the `terminal.sessions` list
  can't supply a remote device's id (`crates/infraternal-server/src/websocket.rs:1644`). A Keychain read that fails during this teardown because the
  phone locked (`errSecInteractionNotAllowed`) is ignored: teardown reads
  nothing from the Keychain.
- **Back to `.active` within the grace:** the grace timer is cancelled, the
  background task ended, and nothing reconnects.
- **Back to `.active` after it:** every visible window reconnects at once,
  in parallel: one shared roster refresh, then an attach lease per window.
  The device's `MAX_PQ_IN_FLIGHT = 2` serialises the PQ replies; the window
  on screen goes first.

**Mac** (no `scenePhase` gating; a Mac window that loses focus is still in
use):
- Terminals stay live while the app runs, including in background, hidden
  or minimised windows.
- **System sleep** (`NSWorkspace.willSleepNotification`) closes every relay
  cleanly and wipes the expanded signing key; **wake** (`didWakeNotification`)
  reconnects visible windows at once and others when shown.
- **Quit** (`NSApplication.willTerminateNotification`) closes every relay
  before the process ends.
- Screen lock does nothing.

**Both:**
- **Network changes.** `NWPathMonitor` (already in `monitorPath()`): a new
  path closes the relays that ran on the old one and reconnects at once,
  instead of waiting for TCP to fail. Offline: no attempts until a path is
  back.
- **Timers.** No periodic timer, as in the tab: a one-shot deadline from Rust
  (`next_timer_ms`, the rekey and handshake retries), scheduled with
  tolerance so the OS can coalesce it. No WireGuard keepalive: the relay is
  TCP, and the device needs none (`browser_peers.rs:563-567`).
- **A suspended or killed app** that never sent the close: the server relay
  gets an **idle-only** ping (U8-3, BUILD): only after 120 s with no frame in
  either direction, reset by any frame, so a busy terminal never sees one;
  the stream closes after 2 unanswered pings. Today `WsByteStream` drops
  `Pong` (`crates/infraternal-server/src/browser_mesh.rs:1655`); U8-3 counts
  it. A dead client's slot and device link are freed within about 6 min
  instead of at the OS's TCP timeout. 120 s matches the rekey check, so an
  idle foreground terminal still wakes at most about once per 120 s (§6).

### 3.8 What U8 removes

- `PersonSession::terminal_request` and the terminal parts of
  `NativeConsole`'s `/v1/ws` socket.
- `terminal_retry_delay`'s use for terminals (four quick tries); the reason
  table owns retries.
- #893 S9's `NoPrivatePath` event, copy and loop.
- The sentence "This app can't open terminals privately yet." for any device
  that has a route.

## 4. Copy and UI

UI follows `docs/design/TASTE.md` and the existing native console. It adds no
new shapes. Every surface below goes through a D452 grill and a mockup in the
shell preview before it ships. The sentences reuse #893's and #895's, with
"app" where they say "browser".

- **Transient states** (connecting, reconnecting, still trying) are a small
  state icon in the window's pill with the words on tap, never loose text over
  the terminal (TASTE "Window state is an icon in the machine pill").
- **States with no terminal** (`unverified`, refusals, no route) fill the
  terminal area with the platform's empty-state view (`ContentUnavailableView`
  on iOS and macOS), one line, and at most one button. The button label is a
  verb: "Set up this app", "New shell", "Try again".
- **"Set up this app" sheet:** a native sheet with the QR code, the link with
  Copy, and one sentence: "Scan this with infraternal on another of your
  devices, or paste the link there." On the Mac, the same sheet as a window
  sheet. The QR code is rendered with Core Image's built-in generator; no new
  dependency.
- **Words.** "device", never "host", "machine" or "server" in a terminal
  state. `{device}` is the device's name, or "this device". No "check",
  "verify" or "confirm" in a terminal state (#893's `page-rules` rule). A
  Swift test checks every string in the terminal-state table and in
  `NativeConsole`'s status lines. Today's lines that fail it are reworded in
  U8-4: "Check your last input. The server didn't confirm it."
  (`NativeConsole.swift:721`) becomes "Your last input may not have reached
  {device}." and the two "Server" lines (`:644`, `:689`) say "device" or are
  removed with the `/v1/ws` terminal.
- **Haptics and motion.** The state icon changes with the shared ease-out
  (at most 300 ms). No haptic on reconnects; a light haptic when the setup
  sheet completes.
- **Screenshots** of every state at iPhone 393 pt and on the Mac, from a
  Release build with the Debug mock (§7), attached to #899.

## 5. Failing closed

| Failure | What happens | Never |
|---|---|---|
| No anchor, anchor deleted, Keychain item unreadable | `unverified`, no lease | ask `/v1/mesh/browser-pin` or use any server-named key |
| 401 or sign-out from the server | the session cookie is cleared; anchor, floor and device key stay | delete the anchor, floor or key |
| Same origin, the server reports another deployment or genesis | fork warning, terminals refused | treat it as "no anchor" and offer setup |
| Anchor answer whose head at `pin.generation` is not `pin.head`, or below the local floor | refused, or the local floor kept | adopt a lower floor |
| Device-join link scanned | the approver shows Approve with the name; nothing is added without the tap | add a key on scan |
| Saved roster below the floor, tampered, or another genesis | fork warning; terminals refused | lower the floor or adopt the new genesis |
| Roster fetch fails or is withheld | the saved copy is used as is; a device added after it stays `unverified` until a fetch succeeds | treat "no answer" as "no change" for a device not in the copy |
| Device's PQ proof fails against the pinned key | identity stop, no retry | retry the same lease or fall back |
| Lease names another device | identity stop | follow it |
| Lease refused, relay dropped, timeout | the reason's row in §3.6 | open `/v1/ws` |
| Anchor link with a bad shape or tag | the §3 refusal, nothing changes | store any part of it |
| The app is suspended without a close | server ping frees the slot (§3.7) | keep the link forever |
| The enclave refuses to decrypt the seed (new device, restore from backup) | the key is gone: the app makes a new one and asks to be set up again | send the seed anywhere or fall back to an unsigned open |
| client-ffi gets an unknown reason | `unavailable` | show server text |

## 6. Performance budget and measurement plan

Latency comes first. Each number below is a target to measure against the
base, reported as baselines with the top consumers, not as deltas only.
Nothing here is measured yet.

| What | Target | How it is measured |
|---|---|---|
| Keystroke echo, p50 / p99 | within 1 ms / 3 ms of `/v1/ws` on the base commit. The hop count is the same (app, server, leg B, device); added work is WireGuard and segmenting at each end (8.4 µs p50 in the tunn loopback bench, `research/agent-tunnel/REPORT.md:168`) | std perf harness with the iOS Simulator and the Mac app, 40 ms and 150 ms RTT profiles (PROCESS §6) |
| Time to first byte, new terminal | base + at most 3 app-to-device round trips (lease and relay open, PQ, WireGuard; the in-tunnel calls are pipelined). On a 40 ms path that is at most +120 ms, close to JPIN's +122 ms tab bound | same harness; the core reports `leaseMs`, `relayConnectMs`, `pqMs`, `handshakeMs`, as the tab does (`index.ts:1046-1051`) |
| Foreground to first byte, 1, 3 and 6 windows | the window on screen within base + 3 round trips; all 6 within 2 s at 40 ms | same, with `MAX_PQ_IN_FLIGHT = 2` visible in the numbers |
| Signing, per open (after U12) | hidden under the WireGuard round trip. Rust composite sign on the Mac: p50 191 µs, p99 891 µs (JSWIFT, rust-sig); enclave unwrap of the seed once per foreground | std Mac VM; iPhone once a signing identity is unlocked |
| Rust memory per terminal | at most 256 KiB steady (one `Tunn` is 4.6 to 4.8 KB, `REPORT.md:180-187`; the reassembler buffer is the rest); 0 after close | `phys_footprint` on the Simulator and the Mac at 1, 3 and 6 terminals |
| Background | 0 timers, 0 sockets, 0 wakeups after the grace | Instruments energy log on the Simulator; `powermetrics` on the Mac |
| Foreground idle terminal | at most one wakeup per 120 s per terminal (the rekey check; the server's idle ping fires on the same 120 s idle window, so the two coincide or the ping is skipped by the rekey's traffic) | same |
| App size | report the stripped arm64 delta of client-ffi with the browser peer. `infraternal-sig` and libcrux are new to the app's static library; JSWIFT measured rust-sig alone at +590 KB on iOS | `scripts/ios/build-xcframework` `sizes.txt`, before and after |

If 6 terminals regress latency or memory past the base, per-device
multiplexing (#893 §7 item 7) moves up. Gaps: there are no iPhone hardware
numbers until the std ssh Keychain is unlocked for a development identity
(JSWIFT gap 2); the Simulator stands in and the gap is stated.

## 7. Tests

### 7.1 Negative tests

Each must start no lease, open no `/v1/ws` socket and show the stated state.

| Case | Expected |
|---|---|
| Fresh install, no anchor, open a terminal | `unverified`; 0 lease, 0 pin, 0 relay requests (request recorder in client-ffi) |
| Server's `/v1/mesh/browser-pin` answers a key | never called |
| Saved copy one generation below the floor | refused, floor unchanged |
| Roster from another genesis | fork warning, no terminal |
| Device's PQ proof signed by a key not in the roster | identity stop, 0 retries |
| Lease names another device than asked | identity stop |
| Lease 503, relay drop mid-session, PQ reply truncated, timeout | the temporary state and backoff, never `/v1/ws` |
| `no_private_route` from the lease | 5 min schedule; immediate ask on foreground |
| Unknown reason string | `unavailable` |
| Anchor answer with a flipped tag byte; with a browser label; with a trailing byte | refused, nothing stored |
| Anchor link pasted into the app for another server | the §3 refusal |
| `s` in a log, a Swift string after parsing, a URL query or a request body | never (scan test, as `ju5-link-native`) |
| Background past the grace | every relay sent a close; 0 links in client-ffi; key wiped |
| App killed without a close (server test) | the idle relay ping closes the stream within 6 min (simulated clock); the account's slot and the device's link are freed |
| Seed item copied to another app's Keychain (Simulator) | unwrap fails; the app asks to be set up again |
| Swift-side API surface | no function returns a private key, seed, preshared key or `s` (a client-ffi test over the UniFFI exports) |
| After U12: no `Device` record | the local refusal, 0 leases |
| Server answers 401 | session cleared; anchor, floor and key intact; signing in again to the same origin with a lower generation or another genesis is refused |
| Anchor answer with the right genesis but a different head at `pin.generation` | refused |
| Stale approver: record generation below the app's intact local floor | local floor kept |
| `#app-anchor=` link answered with the browser label; `#anchor=` link answered with the app label | refused on the new side |
| An anchor link carrying an offer field | refused by the approver |
| `#join=` link with a bad offer tag | no Approve offered |
| `#join=` link scanned, Approve not tapped | no roster change |
| A `ControlClient` asked to encode `AttachTerm`, `Input` or `ssh.session.open` | impossible by type; a test over the encoder's frames |
| `TunnelTerminal` receives a close with server text | only the allowlisted reason reaches the event |
| Roster longer than one page (300 changes) | the app loops pages and verifies; a 16 KiB-capped reply is never used for roster pages |

### 7.2 Other tests

- **Vectors.** The native `pq::Initiator` against the agent responder and
  the existing WebAssembly vectors, byte for byte; the anchor tag against
  #897's FA1 vectors with the app label.
- **client-ffi (build-std).** The whole open as a sans-I/O script against a
  stub lease, a stub relay and a real responder; resume as an attach;
  single-flight connect (two triggers, one lease); dispose during a pending
  lease closes the late socket.
- **Swift (std).** The reason-to-copy table; the scene-phase rules (inactive
  does nothing, background closes after the grace); path change reconnects;
  copy test for "device" and no "check/verify/confirm".
- **UI tests with a Debug mock** (`#if DEBUG` plus a launch argument, the
  existing app pattern): each state from §3.6 and the setup sheet, iPhone
  and Mac, captured for #899.
- **End to end on std.** The Simulator app against a test server and a Linux
  device: anchor by link from a CLI, open, type, background, foreground,
  attach; then the same with the server answering a swapped device key
  (identity stop).

## 8. Slices

Rust runs on build-std through the runner, never on hd01. Swift and the
XCFramework build on std (Mac); Mac captures on mac01 or std. hd01 runs docs
checks only.

| # | Slice | Needs | Gate | Build host |
|---|---|---|---|---|
| U8-0 | `contracts/first-anchor.md` reserves the app label (with #897 FA1); `untrusted-server.md` §5.1 "Native clients" row points here | this paper green | `scripts/verify` docs and sleeps rows | hd01 |
| U8-1 | browser peer native: `pq::Initiator` (WebAssembly wrapper on top of it), relay framing in Rust, transcript kept; Apple targets build | #893 landed | `cargo test -p infraternal-browser-peer`; vectors byte-equal; WebAssembly size within the budget; `cargo check` for aarch64-apple-ios, -ios-sim and -darwin; ios-dependency-guard (no ring) | build-std |
| U8-2 | client-ffi: the `TerminalClient` split (§3.1.1) into `ControlClient` and `TunnelTerminal`; `MeshTerminal` (lease build and parse, typed `MeshRefusal`, relay, PQ, WireGuard, roster-only gate, request recorder); `AppRoster` over `TabRoster` with saved copy, floor, page loop and #897's arrival rules. `TerminalClient` and `terminal_request()` stay until U8-4 moves `NativeConsole` over and deletes them | U8-1, #897 FA2 (`TabRoster` checks the head at `pin.generation`) | client-ffi tests incl. §7.1 rows that need no Swift; `scripts/verify fast` | build-std |
| U8-3 | server: idle-only relay ping (120 s idle, close after 2 missed, `Pong` counted); a native lease test (Origin + cookie from a native session) | #893 S4/S5 | server tests: a silent client frees its slot within 6 min; a busy stream never pinged; native lease accepted, wrong Origin refused | build-std |
| U8-4 | Swift: `NativeConsole` on `ControlClient` and `MeshTerminal` for iPhone and Mac; Keychain anchor store keyed by origin, kept across 401; roster page cap; lifecycle drivers §3.7; reason table and copy, old strings reworded; `terminal_request` and S9's loop deleted | U8-2, U8-3, the D452 grill of the states | XCFramework build; Swift unit tests; UI tests with the mock; screenshots from a Release build at 393 pt and on the Mac attached to #899 | std, mac01 |
| U8-5 | first anchor for the apps: "Set up this app" sheet with `#app-anchor=` (new app side) and the approver answering it (extends `ju5-link-native`) | #897 FA1 to FA3 and FA5 (CLI approver), `ju5-link-native` landed | vectors; tag, label, kind and shape negatives; e2e "fresh app ends anchored by an app scan" and, with FA5, "by a CLI paste"; screenshots | build-std, std |
| U8-6 | device key and join: seed sealed in Rust under an enclave ECDH, Keychain items, Rust signer; the `#join=` link with a `Device` offer; the approver's Approve step and signed add | A2, A3, U5 device part (`owner` on `Device` records), the join-link contract's `Device` kind | key-at-rest negatives; no add without the tap; the add verified by the device's roster code | std, build-std |
| U8-7 | signed opens in the apps | #895 S1, S3; U8-6 | #895 §11.1 rows that apply to a client; pipelined `terminal.prove` | build-std, std |
| U8-8 | measurements of §6 | U8-4 (U8-7 for signing) | numbers on #899 as baselines with top consumers | std perf harness, Mac VM |
| U8-9 | docs: `ARCHITECTURE.md` mesh section, user terminal pages for the apps | U8-4 | docs rows | hd01 |

**What the person gets, in order.** After U8-4, an app that holds an anchor
opens terminals on Linux devices. No real app holds one until U8-5 (or until
it made genesis). If #895's MQ2 default holds (devices refuse unsigned opens
at once), terminals in the apps return only with U8-7. The outage between is
the one kayg accepted on 2026-12-11.

## 9. Morning questions (#899 U8 apps)

Also appended to `~/orch/MORNING-QUESTIONS.md` under "#899 U8 apps". Defaults
are what gets built tonight; each fails closed.

**A1. How do the apps reach a device for terminals?**
- **(a) Default:** the browser peer's Rust core inside the app, over the
  ciphertext-only relay (§3.1). Cost: every keystroke goes through the
  server's relay, as for web tabs; the same hop count as `/v1/ws` today.
- (b) Wait for Q8 and the direct lane, and reach the device's mesh address
  through the packet tunnel. Cost: no app terminals until Q8 is measured and
  the node service's hybrid TLS ships; the Mac app has no device mesh.
- (c) (a) now, and (b) later as a latency upgrade once Q8 is answered. Cost:
  two paths to keep for a while.
- Recommended: (a), with (c) as the later step.

**A2. Do the apps join by link with their own key (closes Q-U5DEV for the
apps)?**
- **(a) Default:** yes. One scan anchors the app and adds its device key.
  Cost: one scan per app install; reinstalling needs another.
- (b) Anchor only now; device keys later. Cost: with #895 MQ2's default, no
  app terminals until the device-key part is decided.
- Words are not an option (D498).

**A3. A Mac without a Secure Enclave.**
- **(a) Default, fail closed:** no device key on such Macs, so the app shows
  the local refusal and opens no terminals there. Cost: those Macs have no
  app terminals.
- (b) Keep the seed in the Keychain without the enclave wrap, and say so in
  device details. Cost: a Keychain copy taken from that Mac carries a usable
  key.
- Which Macs this covers is unverified (§10).

Existing questions U8 depends on, not asked again: the native signer library
(JSWIFT), #895 MQ1 and MQ2, #897 M1 to M4, Q8 (AWS-LC vs mesh-only).

## 10. Residuals and unverified

**Residuals after U8:**
- The server sees the metadata of `untrusted-server.md` §3 for app terminals
  as for tabs: who opens which device and when, relay volume and keystroke
  timing.
- The server can withhold leases, roster updates and anchor answers
  (availability, D491).
- A stale approver gives a lower floor, as #897 §6 says.
- macOS devices and the server's own device have no private route until
  their lanes land.

**Unverified:** that `infraternal-browser-peer` builds for Apple targets
(U8-1 proves it); the size delta of the browser peer in the app; iPhone
hardware numbers; the right background grace; whether `SecureEnclave.P256`
key agreement works with no user presence from a scene that just became
active; which Macs supported by the app lack an enclave; whether iOS keeps
the app's Keychain items across a delete and reinstall on today's release.

## 11. Review

- **Neon r1 (2026-12-11): RED.** DESIGN P1: the device-key add rode the
  no-tap anchor answer; the link carried no kind; the anchor was found by a
  server-reported deployment and could be wiped by a 401; `TerminalClient`
  mixed control and terminal traffic. DESIGN P2: #897's head rule and max
  floor, the relay ping against the wakeup budget, per-platform lifecycle.
  BUILD: roster pages, Swift-side secret handling, copy test scope. All fixed
  in r2 (§3.1.1, §3.3, §3.4, §3.7, §4, §5, §7.1, §8). Evidence:
  `~/.cache/codex-scratch/JU8-PLAN/evidence/review-r1.md`.
- **Neon r2 (2026-12-11): GREEN-FOR-DESIGN.** Every r1 finding fixed. New:
  one DESIGN P3 (A3's default stored the seed in plain; flipped to fail
  closed) and BUILD items (U8-2 needs #897 FA2 and keeps `TerminalClient`
  until U8-4; a fork state row in §3.6; the 6 min ping test; CryptoKit key
  agreement; windows keep the device id). All applied in r3. Evidence:
  `~/.cache/codex-scratch/JU8-PLAN/evidence/review-r2.md`.
