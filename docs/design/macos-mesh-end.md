# The private terminal end on macOS devices (#900)

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Job:** JMACEND-PLAN. **Issue:** #900 (follows #893; works with #876, #895
and #897). **Decisions:** D422 and D491 as amended on 2026-12-11 ("cut it
now, accept the outage"), D434, D436, D449, D491 Q3 and Q6, D498, D500 to
D503, D203 C2 (user mode is the macOS default), D335 (Darwin shell
placement), D354 (root logins need systemd). **Status:** design paper,
r3 (Neon r2 GREEN-FOR-DESIGN; its three P3 notes folded in). Nothing here is built. Code
anchors are on `origin/dev` `c6daefd12d` unless a line names a branch.

## 1. In plain words

After the cut (#893) a terminal reaches a device only through the
infraternal agent's mesh end: the browser's own WireGuard tunnel, carried
as ciphertext over the agent's leg-B link, checked against the device key
the browser holds from its passkey-signed roster. That end exists only on
Linux. A macOS device has no end, so since the cut it has no terminals at
all, which kayg accepted as an outage (D422, D491).

The macOS end is mostly a matter of switching on code that already exists:
the shell opener, the shim, Darwin shell placement, leg B and the key file
all build on macOS today. What is missing is narrow and listed in §3: the
`cfg` gates on the end itself, the identity key's home, the roster pin on
the device (#876) and signed opens (#895). The design keeps one end in
shared Rust, with no macOS fork of it, and lets a Mac advertise the end
only when it can give every guarantee a Linux device gives.

## 2. What exists today

### 2.1 The end on Linux

| Fact | Where |
|---|---|
| The browser end module is Linux-only. | `crates/infraternal-agent/src/lib.rs:33` (`cfg(all(feature = "remote", target_os = "linux"))`) |
| So are the node terminal service it opens shells through, and the direct node listener. | `lib.rs:69` `node_service`, `lib.rs:75` `node_terminals` |
| The daemon builds the browser peer table once per authenticated leg-B link, only for a non-embedded agent. Dropping it ends every link. | `crates/infraternal-agent/src/daemon.rs:1654-1658` |
| Leg-B frames for the end: relay datagrams in, the three control calls, and datagrams out. All Linux-gated. | `daemon.rs:2036` (`Frame::BrowserPeer`), `daemon.rs:2042-2054` (`browser_peer.open`, `.close`, `.identity`), `daemon.rs:1797-1809` (`next_outbound` to `Message::BrowserPeer`); `daemon_writer.rs:86-90` (the `Message::BrowserPeer` variant) and `:561-566` (its writer arm) |
| The browser identity key is loaded lazily, at the first `browser_peer.open` or `.identity`, not when leg B says `Hello`. | `browser_peers.rs:332-345` |
| The pre-sent QUIC greeting and the daemon greeting must serialize identically. | `daemon_writer.rs:42-44`, `remote_client.rs:690-696` |
| How a link works: the coordinator's grant, one post-quantum hello answered with an ML-KEM-1024 ciphertext and a composite ML-DSA-65 + Ed25519 proof, then a private `Tunn` per link. It is not a peer of the mesh TUN device, so a rootless device can serve it. | `crates/infraternal-agent/src/browser_peers.rs:1-44`, `run_link` `:429-488` |
| Bounds: 64 links, 512 queued datagrams per link, 2 responder computations at once, 10 s for the hello, 64 queued terminal frames per link. | `browser_peers.rs:77-88` |
| The tunnel runs its timers only when a datagram arrives; an idle link wakes nothing. | `browser_peers.rs:611-621` (`tick` after each receive) |
| The device answers the leg-A `Hello` with `caps: 0`. | `browser_peers.rs:652-656` |
| A refused open drops the link, with a comment that the browser "uses the server path". #893 r3 to r5 turn this into reasons. | `browser_peers.rs:772-776` |
| The browser identity key: a 64-byte composite seed in `<state>/browser-peer/identity`, directory 0700, file 0600, owner checked, `O_NOFOLLOW`, published by hard link. Plain Unix code. | `browser_peers.rs:322-420` |
| On the U5 branches the key moves to the agent's data folder, bound to the installation, through `set_identity_home`. The call is Linux-only. | `ju5-link-host`: `browser_peers.rs:170-196`; `crates/infraternal/src/remote.rs:1692-1700` |
| Opens for a browser go through `Terminals::open_for_browser` and `attach_for_browser`, then `daemon::open_direct_shell`. | `crates/infraternal-agent/src/node_terminals.rs:216-262`; `daemon.rs:1013-1047` (gated Linux, body portable) |
| `open_direct_shell` calls the server path's own opener, `open_requested`, which already runs on macOS. A rootless agent refuses a named session id there. | `daemon.rs:1077-1180`, refusal `:1169` |

### 2.2 What macOS already has

| Fact | Where |
|---|---|
| The daemon, the shell lifecycle, process exits and the reply arbiter build on Linux and macOS. | `lib.rs:11-12`, `:50-51`, `:91-92`, `:101-102` |
| Shell launch is shared. On macOS shims always detach (launchd has no transient scopes), and socket readiness uses a kqueue vnode filter. | `crates/infraternal-agent/src/sessions.rs:150-160`, `:770-967`, `launch_configured` `:1122` |
| A rootless agent opens only its own account's shells. | `sessions.rs:1148-1154` |
| Rootless sessions have macOS branches. | `crates/infraternal-agent/src/rootless_sessions.rs:24-77`, `:224-247` |
| Darwin shell placement: a root shim execs `launchctl asuser <uid>` and a private `__session-shell` entry that calls `setlogin`, `initgroups`, drops to the account, verifies placement from its audit record and builds the environment from an allowlist. | `crates/infraternal-shim/src/session_shell.rs:1-35` |
| The person's ordinary UID range on macOS is known. | `crates/infraternal-plugin-api/src/login_access.rs:56-64` |
| The `remote` feature already pulls `infraternal-browser-peer` and `infraternal-sig` on every target. | `crates/infraternal-agent/Cargo.toml:19` |
| User mode (the default, D203 C2): a LaunchAgent `kayg.infraternal.agent` runs `agent run --data --state` with `RunAtLoad`, `KeepAlive` and `ProcessType Interactive`. | `crates/plugins/mesh/src/macos_user_mode.rs:950-975`; installed by `crates/infraternal/src/up_macos_user.rs` |
| Root mode: a LaunchDaemon. Root work in user mode goes through the on-demand mesh helper. | `crates/plugins/mesh/src/macos_service.rs`, `macos_helper.rs:1-57` |
| A root agent opens a person's login only when systemd answers its probe (D354). On macOS the probe always answers `Detached`, so a root-mode Mac refuses **every** person login with `NoSystemd`, on any path. | `crates/infraternal-agent/src/logins.rs:406`, `:677-689`; `sessions.rs:157-161` |
| That refusal's copy names systemd and says "host"; it was written for Linux. | `apps/tracer/src/terminal-refusal.ts:43-46` |
| The Mac app embeds no agent. It drives the bundled CLI (`infraternal __app <verb>`) and shares one host record and one enrollment with `infraternal up`. It holds no identity key and has no terminal or mesh code. | `crates/infraternal/src/up_macos_app.rs:1-8`; `apps/macos/README.md`; `apps/macos/App/CanvasArea.swift:5`, `:32-42` (its Console area opens the browser) |
| The Mac's WireGuard key is a root-only file; the old System keychain store was dropped as unsafe (J135, #265). | `crates/plugins/mesh/src/macos_key.rs:1-19`, `:343-388` |

## 3. What is missing on macOS

| Area | Linux | macOS today | Owner of the fix |
|---|---|---|---|
| Identity key | composite seed file; on U5, in the data folder via `set_identity_home` | the loader would work, but the module is gated out and `set_identity_home` is not called | this paper, slices M1 and M2 |
| Roster pin on the device | `host_roster` on the U5 branches | none: no verify, no anchor, no pin store, `roster.*` calls unknown (#876) | #876 (kayg: "A + 1", port required, parity rule) |
| Mesh peer gate | `roster_peer_gate` on the U5 branches | none (#876) | #876; it is **not** on the terminal path (§4.3) |
| Tunnel end | `browser_peers`, leg-B wiring | gated out | this paper, M1 |
| Shell open for a browser | `node_terminals` browser half, `open_direct_shell` | gated out with the node listener | this paper, M1 |
| Named session id when rootless | refused (`daemon.rs:1169`); #893 r4 §1 threads it | same refusal, and user mode is rootless | #893 S2, verified on macOS in M3 |
| Signed opens | U12 S3 (not built) | needs the device pin | #895, run on macOS in M4 |
| Capability bit | `BROWSER_PEER_CAPABILITY`, Linux only (#893 r3 NEW-5; `1 << 62` in S1 `eb34f24bd4`) | never set | this paper, M5 |
| launchd lifecycle | systemd unit | LaunchAgent or LaunchDaemon already run the agent | nothing new (§4.5) |
| Login records | systemd login units with PAM and utmp (`logins.rs:438-466`) | no PAM, no utmpx; D335 placement instead | unchanged (§4.6) |
| Root-mode person logins | systemd scopes prove a revoked login is gone (D354) | refused (`NoSystemd`) | not this paper: a root-mode Mac stays without terminals (§4.6, MQ-M3) |

The direct node listener (`node_service`, port 7445) stays Linux-only and
out of scope. It is off in every shipping build (`direct_lane_enabled`,
`crates/infraternal-plugin-api/src/lib.rs:1686-1699`), needs root
(`remote_client.rs:297`) and binds with `SO_BINDTODEVICE`
(`node_service.rs:708-723`). The browser end needs none of that.

## 4. The design

### 4.1 One end, shared code

The end is the same Rust on both systems. M1 moves the gates, it does not
fork the code:

- `browser_peers` becomes `cfg(all(feature = "remote", any(target_os =
  "linux", target_os = "macos")))`. A gate test fails if
  `browser_peers.rs` ever contains `target_os`: the end has no
  per-platform branch.
- `node_terminals` is split. The browser half (`Terminals::new`,
  `with_plugins`, `open`, `open_for_browser`, `attach_for_browser`,
  `require_live`, `writer_id`) moves to a new portable module,
  `browser_terminals.rs`. The node-listener half (`impl Handler`, `run`,
  the permission-cell expiry tied to `node_permission`) stays in
  `node_terminals.rs`, Linux-only. `node_service::now()` moves to a small
  portable helper both use.
- `daemon::open_direct_shell`, the daemon wiring at `:1654`, `:1797-1809`
  and `:2036-2054`, and `Message::BrowserPeer` with its writer arm
  (`daemon_writer.rs:86-90`, `:561-566`) take the same two-system gate.
  M1's gate test lists every `cfg` that names `browser_peers` and fails
  if one still says Linux only.
- Platform-specific behaviour stays where it already lives, behind the
  existing per-file splits: shell launch in `sessions.rs` and
  `rootless_sessions.rs`, placement in the shim's `session_shell.rs`,
  process exits in `process_exits_{linux,macos}.rs`. The repo has no
  `platform/` tree (§2.2), and this paper adds none.

What this buys: every fix #893, #895 and #897 make to the end (refusal
reasons, `pending_opens`, signed opens, the account resolution) lands on
both systems in one commit, with one set of tests, run on both.

### 4.2 The identity key on a Mac

- **Where.** The same 0600 seed file, in the agent's data folder, through
  U5's `set_identity_home`, now also called on macOS
  (`crates/infraternal/src/remote.rs`, the `cfg(target_os = "linux")` at
  `ju5-link-host :1695` goes). User mode keeps its data in
  `~/Library/Application Support/infraternal/agent`
  (`crates/infraternal/src/up_macos_user.rs:7`, `remote.rs:256-262`). The
  owner, mode and `O_NOFOLLOW` checks are unchanged and run on APFS in M2.
- **Which key.** The one key Linux uses: the composite ML-DSA-65 +
  Ed25519 key (D434), made and used by `infraternal-sig` in Rust. This is
  what the roster lists for the Mac and what the tab pins.
- **Why not the Secure Enclave.** It cannot hold this key. The enclave's
  ML-DSA-65 key is made inside the enclave (not from our seed), its signer
  returned 0 bytes on the std macOS VM, and it has no Ed25519 (JSWIFT,
  `~/.cache/codex-scratch/JSWIFT/evidence/std-20261211-2000-fix4/`).
- **Why not the Keychain by default.** A LaunchAgent and a LaunchDaemon
  start before or without an unlocked login keychain, root mode has no
  login keychain, and the System keychain was dropped for the WireGuard key
  as unsafe (J135, #265). The file is what ships, and the foundation rule
  says a job does not pick a new store. Morning question MQ-M2 offers a
  Keychain item for user mode.
- **Residual, stated honestly.** In user mode the agent runs as the person,
  so another process of that same account can read the seed and pose as
  this Mac to browsers. Rootless Linux devices have the same residual
  today. Such a process can already act as the person on this Mac; what it
  gains is reach to browser opens meant for this Mac. FileVault protects
  the file at rest. (Root-mode Macs serve no terminals at all, §4.6.)
- **Fail closed.** A key file that fails any check is refused, as on Linux.
  The key is loaded eagerly when the agent works out its readiness (§4.4),
  not lazily at the first open, so a bad file means the Mac does not
  advertise the end and the tab shows the "can't open private terminals
  yet" state, never a fallback.

### 4.3 The roster on a Mac

The browser path has two checks and both must hold on a Mac:

1. **The tab checks the Mac.** A roster-only tab (#893 r5 §4) takes the
   Mac's key from its verified roster, never from the server. So the Mac's
   roster record must list this identity key. That needs the Mac in the
   roster, which means re-joining by link (D498 §9), which needs #876's
   port: the key, the pin store, link join and the `roster.*` calls on
   macOS. Until then a tab stops with its identity refusal before it asks
   for a lease (#893 r6 §2), whatever the Mac advertises.
2. **The Mac checks the opener.** U12 (#895) makes the device verify a
   signed statement against its own pinned roster. On macOS that pin is
   #876's `host_roster`. This paper adds no anchor of its own (it reuses
   #580's tab pin, #897's first anchor for the tab, and #876's device pin).

The mesh peer gate (#876) is not on this path: the browser's tunnel is a
private `Tunn` per link carried inside leg B (`browser_peers.rs:17-20`),
not a peer of the mesh TUN device. #876 still needs the gate for every
other mesh use. This paper does not depend on it.

Morning dependency note for #876: the Mac app's own join (`__app join`)
runs without a terminal, and join-link §4 refuses link mode there. Until
#876 changes that, a Mac re-joins with `infraternal up --rejoin` in a
terminal. That is #876's to design.

### 4.4 When a Mac says it can open private terminals

Bits are named, never numbered here. `BROWSER_PEER_CAPABILITY` is #893's
(`1 << 62` in S1 `eb34f24bd4`); `SIGNED_OPENS` is U12's. Plugin lanes
own bits 8 to 55 (`MAX_NATIVE_STREAM_CAPABILITY = 1 << 56` in S1), so
U12's bit must sit in the core range at or above `1 << 56`, not at the
`1 << 10` its paper drafted. That is a note for #895, not a choice here.

The coordinator asks the device: no `BROWSER_PEER_CAPABILITY` means
`no_private_route` (#893 r3 NEW-5). On macOS the agent is **ready** only
when all of these hold:

- it is an enrolled remote device with an identity home, and the key
  loaded and passed its checks (loaded eagerly here, §4.2);
- it runs in user mode: a root-mode Mac refuses every person login
  (D354, §4.6), so it never advertises an end it cannot serve;
- it holds a verified roster pin (#876);
- it enforces signed opens.

Ready sets `BROWSER_PEER_CAPABILITY` and `SIGNED_OPENS` on leg B together;
not ready sets neither. `SIGNED_OPENS` also goes in the leg-A `Hello`
inside the tunnel (`browser_peers.rs:652-656`, U12 §10.1);
`BROWSER_PEER_CAPABILITY` is leg B only. This is the fail-closed default
for MQ-M1. It differs from Linux on purpose for one window only: Linux
devices serve unsigned opens until U12 S3 lands, and a Mac never does.

**One snapshot per leg-B connection.** Readiness is computed once at the
top of `remote_server_path::session`, before the agent dials, and passed
to both transports, QUIC and `Connected::Tcp`
(`remote_server_path.rs:438-473`); a path that gets no snapshot is not
ready, and the same value feeds the pre-sent QUIC greeting and
the daemon greeting (`client_greeting`, `hello_capabilities`), which must
match byte for byte (`daemon_writer.rs:42-44`, `remote_client.rs:690-696`).
It is never recomputed mid-connection. When readiness changes (the pin
first verifies, the pin changes through `roster.sync` or
`roster.rejoin.*` as published by `host_roster`'s watch, the key fails;
`roster.genesis_reset` is refused for remote devices on `ju5-link-host`
and does not apply to a Mac), the agent drops leg B and reconnects with the new snapshot, as
identity rotation already does.

**The bit is not the guard.** A hostile server can ignore a missing bit.
So `browser_peer.open` and `browser_peer.identity` on a not-ready Mac
answer `{"error":"no_private_route"}` and open nothing, checked against
the same snapshot. The table is still built, so the refusal has somewhere
to come from.

### 4.5 launchd lifecycle

No new unit, plist or helper. The end opens no listening socket: the
agent dials out over leg B, and the browser's datagrams arrive inside it.
So nothing changes for launchd, Local Network privacy or the firewall.

| Event | What happens | What the person sees |
|---|---|---|
| Agent crash or update | launchd restarts it (`KeepAlive`, 5 s throttle). Leg B drops, every link ends; shells keep running in their detached shims. | The temporary state, then the tab re-leases as an attach (#893 r6 §2) and the terminal resumes. |
| Mac sleeps | Leg B drops on the network change; links end. | "Can't reach {device} privately. Still trying." with #893's backoff. |
| Mac wakes | The mesh underlay's power notices (`infraternal-power-events`, published by `macos_node::underlay` onto the `network_watch` bus, `network_watch.rs:14-18`) or a route change reconnect leg B; without either, the transport keepalive does. | Next retry attaches. M6 measures wake to first byte with and without the underlay. |
| Person logs out (user mode) | The LaunchAgent stops with the GUI session; whether launchd also ends the detached shims is measured in M6. | The temporary state. If shims end, the window shows "Session ended" (`session_gone`). |
| No one logged in (user mode) | No agent runs. | The temporary state. |
| App Nap, timer coalescing | `ProcessType Interactive` already set; idle links run no timers (§2.1). | Nothing. M6 counts wakeups. |

### 4.6 Shells and login semantics

The Mac opens shells exactly as the server path did before the cut: same
opener, same shim, same placement. Nothing here is new behaviour.

- **User mode (rootless).** The agent can open only its own account
  (`sessions.rs:1148-1154`). An opening lease with no account resolves
  that account (#893 r5 §1, `User::from_uid(Uid::effective())`) and checks
  it with `LoginGrant::allows(.., OrdinaryUids::host())`, which on macOS
  is the macOS range (`login_access.rs:56-64`). A rule or a signed
  statement naming another account gets `permission`, with the existing
  copy. The named session id comes from #893 r4 §1 through
  `rootless_sessions::launch`; M3 proves its macOS branch.
- **Root mode: no terminals.** A root agent opens a person's login only
  under systemd, which proves a revoked login is gone (D354). On macOS the
  manager probe always answers `Detached` (`sessions.rs:157-161`), so
  `root_login_manager` refuses with `NoSystemd` (`logins.rs:406`,
  `:677-689`) before any shim starts. The D335 placement in
  `session_shell.rs` is never reached for a person's login. This was
  already so on the server path before the cut. A root-mode Mac is
  therefore not ready (§4.4): the window shows "{device} can't open
  private terminals yet. It keeps trying.", and never the Linux-worded
  `no_systemd` copy. Giving root-mode Macs terminals needs a Darwin way to
  prove a revoked login is gone, which is a D354 question for kayg
  (MQ-M3), not this paper's to design tonight. User mode is the macOS
  default (D203 C2).
- **No PAM, no utmpx.** macOS shells were never registered there, before
  or after the cut, so `who` and `last` do not list them. Linux gets these
  from systemd login units (`logins.rs:438-466`). Adding them on macOS is
  out of scope; it is recorded as a parity gap for #876's list.
- **Privacy prompts.** A shell placed in the GUI login asks for privacy
  grants as that session's processes do. Unchanged from before the cut.

### 4.7 The Mac app and the CLI-installed agent

There is one agent per Mac, whoever installed it, and one enrollment
(`up_macos_app.rs:1-8`). The end lives in that agent, so a Mac installed
from the app and one installed with `infraternal up` behave the same. The
app ships the CLI inside its bundle; when the app updates, the agent
updates in lockstep (D17), and the bit appears with the version that
carries it.

The agent's key in §4.2 is this Mac's identity as a terminal target. It
is not the Mac app's own device key, which signs opens when the app is the
client (#899, U8: a Keychain seed with an enclave wrap). The two never
share a seed.

The Mac app as a **client** that opens terminals on other devices is U8,
not this paper. The app's copy for that ("This app can't open terminals
privately yet…") is #893's.

## 5. Reuse

| From | What this paper uses |
|---|---|
| #893 (GREEN r7) | the refusal list (`session_gone`, `account_unconfirmed`, `permission`, `no_private_route`, `unverified`, `unavailable`, the device refusals, `links_full`); `BROWSER_PEER_CAPABILITY`; the opening lease that opens the shell at `browser_peer.open`; `pending_opens` and cancel-ends-shell (r7 §1 and the build guards); the rootless named id (r4 §1); account resolution (r5 §1); the strip and its copy (r2 §4) |
| #580 pin, JPIN | the tab's roster check of the device key; no server-named key (r5 §4) |
| #897 first anchor | how a tab gets its anchor; nothing Mac-specific |
| #895 U12 | the statement, `terminal.prove`, its reasons and close code 4414, run unchanged on macOS |
| #876 | the Mac's roster record, pin store, link join and `roster.*` calls |

No new reason, close code, wire field or copy string is added.

## 6. Failure modes (each fails closed)

| Case | Result | Copy (from #893 or U12) |
|---|---|---|
| The Mac is not in the roster | the tab stops before the lease | the tab's identity refusal |
| The Mac has no pin, no key, a bad key file, no signed-open enforcement, or runs in root mode | no bit, so `no_private_route`; a server that calls `browser_peer.open` anyway gets `no_private_route` and no shell | "{device} can't open private terminals yet. It keeps trying." |
| The Mac runs an older agent | no bit | the same |
| The key file was replaced | the composite proof fails the tab's pinned key | the identity refusal; never a fallback |
| Asleep, logged out (user mode), offline | the lease or the relay fails | "Can't reach {device} privately. Still trying." |
| Another account asked for in user mode; root asked for without a rule | `permission` | the existing permission copy |
| An open without a valid signed statement | U12 `refused` or 4414 | "{device} refused this terminal." |
| The signer was removed | U12 `signer_unknown`; live links get 4403 | U12 copy |
| 65th link | `links_full`, mapped to `unavailable` | the temporary state |
| Leg B drops mid-session | links end, shells run | the temporary state, then an attach |

No row reaches `/v1/ws` or any path the server can read (D422 as amended).
Copy follows `docs/design/taste/copy.md`: "device", never "host" or
"machine"; `{device}` is the device's name; no "not checked" line.

## 7. Performance budget

Nothing on the Mac path has been measured yet. Every number below is a
budget to measure against in M6, on the std macOS VM (perf) and mac01
(captures), reported as baselines with the top consumers, not as deltas
only.

| What | Budget | How |
|---|---|---|
| Keystroke echo, Mac vs a Linux device behind the same relay | p50 within 1 ms, p99 within 3 ms | the #893 echo harness, 1,000 keys, both devices at the same RTT |
| Open: the device's responder (ML-KEM-1024 encapsulation and composite sign) | p99 under 2 ms | timed in place; for scale, composite sign on Linux aarch64 is p50 139 µs, p99 520 µs (JSWIFT rust-sig). Mac sign is not measured. |
| Open: U12 verify on the Mac | p99 under 0.5 ms | measured already: p50 58.5 µs, p99 209.5 µs (JSWIFT `EV/mac/speed-rust-sig`) |
| Agent RSS per idle link | at most 256 KiB | RSS (footprint) at 0, 1, 6 and 32 links |
| Agent RSS bound per link | report | the bound is set by the shared code: 512 × 1,500 B queued datagrams (750 KB) plus up to 4 MiB of leg-A backlog (`infraternal-browser-peer/src/lib.rs:77`) plus 64 terminal frames. 64 links could reach about 300 MiB in the worst case. This is a Linux finding too; if M6 shows it is reachable, the bound goes to #893's follow-up list, not a Mac fork. |
| Idle wakeups | 0 per idle link over 60 s | `powermetrics` and the agent's own counters |
| Wake from sleep to first byte | report, with the parts: leg-B reconnect, lease, hello, attach | std macOS VM, 10 runs |

## 8. Tests

### 8.1 Negative (each on macOS, on the std macOS VM)

- A user-mode open naming another account: `permission`, 0 shells.
- A root-mode Mac: no bits in either greeting; a forced `browser_peer.open`
  answers `no_private_route` with 0 shims started.
- A not-ready user-mode Mac (no pin, or a bad key): a forced
  `browser_peer.open` and `browser_peer.identity` answer
  `no_private_route`; 0 shells, 0 links.
- Readiness flips during a connection (pin lost): leg B reconnects; the
  QUIC and daemon greetings of each connection are identical.
- Key directory 0755, key file 0644, key owned by another user, key a
  symlink, key of the wrong length: the key is refused and the bit is not
  set.
- No pin: neither `BROWSER_PEER_CAPABILITY` nor `SIGNED_OPENS`. Pin but
  no enforcement: neither. Ready: both on leg B, `SIGNED_OPENS` on the
  leg-A `Hello`.
- A forged `browser_peer.open` with no statement: no shell (U12 rows).
- Named-id open twice: the second refused; a coordinator timeout leaves 0
  shells after the task ends; `terminal.end` before the socket binds
  leaves 0 shells (#893 r7).
- 65 links: 64 kept, the 65th `links_full`.
- Agent killed mid-session: shells still listed by the shim; the next
  attach resumes.
- A second post-quantum hello, a non-hello datagram first, a malformed
  fragment: the link ends (the existing `browser_peers_tests.rs`, now also
  run on macOS).

### 8.2 Positive and parity

- `browser_peers_tests.rs` and the browser half of the node terminal tests
  run unchanged on Linux and macOS.
- End to end on the std macOS VM: an anchored, roster-only tab opens a
  terminal on the Mac, types, drops the relay, re-attaches; the
  URL-recording check from #893 shows 0 `/v1/ws` terminal sockets.
- Gate: `browser_peers.rs` contains no `target_os`.
- Linux: `scripts/verify fast` unchanged and green on build-std.

## 9. Slices

Rust never builds on hd01. Linux Rust runs on build-std through the
runner; Darwin Rust runs on the std macOS VM; captures on mac01. If the
runner has no Darwin test lane, M1 adds one first (BUILD).

| # | Slice | Depends on | Gate | Build host |
|---|---|---|---|---|
| M0 | This paper; `untrusted-server.md` §7 and the §5.1 "Native clients" row point here; `ARCHITECTURE.md` "Mesh data plane" says where the macOS end lives | green review | docs and sleeps rows (cargo-free) | hd01 |
| M1 | Two-system gates for `browser_peers`, `open_direct_shell`, the daemon wiring (`:1654`, `:1797-1809`, `:2036-2054`) and `Message::BrowserPeer` (`daemon_writer.rs:86-90`, `:561-566`); `browser_terminals.rs` split out of `node_terminals.rs`; portable `now()`; the `target_os` gate test. macOS still sets no bit, so reach does not change. | #893 S2 landed (it rewrites the same code) | `scripts/verify fast` on build-std; `cargo test -p infraternal-agent --features remote` on the std macOS VM, with `browser_peers_tests` counted (N > 0) | build-std, std macOS |
| M2 | `set_identity_home` on macOS; eager key load; key permission tests on APFS; a full uninstall removes the key and `--keep-state` keeps it with the enrollment (`crates/infraternal/src/uninstall.rs`) | U5 host lane landed; #876 key slice | the §8.1 key rows on macOS | std macOS |
| M3 | Rootless named session ids proved on macOS (#893 r4 §1 and r7) | #893 S2 | the named-id and cancel rows on macOS | std macOS |
| M4 | U12's device rows (#895 §11.1) run on macOS | #895 S3, #876 pin | every row green on macOS | std macOS |
| M5 | The macOS readiness rule (§4.4): one snapshot per leg-B connection feeding both greetings; both bits together; root mode never ready; reconnect when readiness changes; `browser_peer.open` and `.identity` refuse when not ready | M1 to M4 | the bit rows; server: a Mac `Hello` without the bits gets `no_private_route` with 0 `browser_peer.open` calls | std macOS, build-std |
| M6 | Measurements (§7) | M5 | numbers attached to #900 | std macOS (perf), mac01 |
| M7 | End to end (§8.2) and screenshots of each strip state for a Mac, from a production build at 393 px and desktop | M5, #893 S7, #897 FA4 | e2e green; screenshots attached to #900 | std macOS, mac01 |

## 10. Morning questions (#900 macOS mesh end)

Also appended to `~/orch/MORNING-QUESTIONS.md` under "#900 macOS mesh end".

**MQ-M1. When may a Mac open private terminals?**
- (a) **Only once it checks signed opens against its own roster pin**
  (§4.4). Cost: Mac terminals stay off until #876's port and U12 S3 land.
- (b) As soon as the end builds, unsigned, as Linux devices are until U12
  S3. Cost: until U12, a hostile server can make the Mac open a shell for
  a tunnel the server ends itself, and read it, which D491 forbids. Mac
  terminals come back a few slices earlier.
- **Default: (a)**, fail closed. Choosing (b) changes one readiness
  condition and its test.

**MQ-M2. Where does a Mac keep its device key?**
- (a) **A private file in the agent's data folder, as on Linux** (§4.2).
  Cost: in user mode another process of the same account can read it,
  as on rootless Linux.
- (b) A login Keychain item limited to the agent's signing identity, in
  user mode only. Cost: no key while the login keychain is locked (after a
  reboot, before login), a new store to review, and a different code path
  from Linux. Root mode stays on the file.
- **Default: (a)**. It is what ships, and it keeps one code path.

**MQ-M3. Should root-mode Macs get terminals?**
- (a) **Not now.** A root-mode Mac stays without terminals; user mode,
  the macOS default (D203 C2), has them. Cost: people who installed with
  `up --system` on a Mac must reinstall in user mode for terminals, as
  they already had to on the server path (D354 refused them there too).
- (b) Design a Darwin way to prove a revoked root login is gone (a
  process-group or audit-session check standing in for systemd's scope)
  and amend D354 for macOS. Cost: a new lane with its own strict review;
  until it lands, the same as (a).
- **Default: (a)**, fail closed.

## 11. Not verified

- Whether launchd ends user-mode detached shims at logout (M6).
- Composite signing time on a Mac (M6).
- Whether the runner has a Darwin Rust test lane (M1).
- Whether any Mac in use runs root mode (`up --system`); if none, MQ-M3
  can wait.
- `set_identity_home` and `host_roster` line numbers are on unmerged U5
  branches and will move when they land.
