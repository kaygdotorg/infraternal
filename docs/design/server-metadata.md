# What the server sees, and how we shrink it (#801 Q7, JU7)

Status: design, 2026-12-08. Base `origin/dev` 20842c2d55.

The owner's answer to #801 Q1: the server is trusted to stay up and to hold
the metadata in this list. It is untrusted for content (it cannot read
traffic or stored data) and for authority (it cannot grant access). Q7: "Minimise
now too". So this page has two jobs:

1. **Part 1** is the plain list of what a server learns, where it keeps it
   and for how long. It becomes the privacy page for hosted instances (D477).
   Update it in the same commit as any change to what the server stores.
2. **Part 2** designs one minimising step per item, with its measured cost,
   and splits the work into job-sized slices (Part 3).

Paths are relative to the repository. `m/` means
`crates/infraternal-server/migrations/`, and `srv/` means
`crates/infraternal-server/src/`.

Some rows describe today's code, while the server still relays terminals
(D8 is still in the code until #801 U11). Those rows are marked
**(until U11)**. When the server path is deleted, the server stops seeing them.

---

## Part 1: what the server knows (privacy page draft)

### Your account and sign-ins

| What | Why the server has it | Where | How long |
|---|---|---|---|
| Your name, username and display name, and when you joined | To show people to each other and to admins | `users`: `m/0001_auth.sql:2`, `m/0006…:2-3`, `m/20261129113200_people.sql:3,17`; written at `srv/auth/webauthn.rs:172`, `srv/auth/people.rs:780` | **Forever.** Removing a person only sets `removed_at`. |
| Your passkeys (public key, authenticator model `aaguid`, PRF salt) | To check a sign-in | `passkeys`: `m/0001:5`, `m/0005:3`, `m/0009:2`; written at `srv/auth/webauthn.rs:816` | Until you remove the person or recover the account (`srv/auth/people_removal.rs:276`, `srv/auth/recovery.rs:516`) |
| Your signed-in devices: a device label, when you signed in, when the session ends, which passkey was used | To keep you signed in | `sessions`: `m/0001_auth.sql:7` (+ `0007:2`, `0009:4`, `20261105020605:2`, `20261202070300:2`, `20261202205939:3`); written at `srv/auth/sessions.rs:891` | 30 days, renewed while in use (`srv/auth/mod.rs:120`, `srv/auth/sessions.rs:89`). Deleted at sign-out. **Expired sessions are never swept** (gap G2). |
| The device label is the name you gave it, or "`<platform>` device" | Shown in your device list | browser side `apps/tracer/src/onboarding.ts:171-173` | as above |
| Your IP address at sign-in | Rate limiting only | memory: `srv/runtime.rs:1304` (per IP and lane), proxy-aware at `srv/runtime.rs:1484-1503` | **Memory only, 60 s** (`srv/runtime.rs:1737`). No IP or user agent is stored for a sign-in. |
| Account recovery started, cancelled or completed, and when | So the owner can see a recovery | `recovery_audit`: `m/0010:2`; `srv/auth/recovery.rs:473` | **Forever** (gap G1) |
| Device sign-in requests (device code, label, request) | To approve a new device | `approvals`: `m/0001:9`, `m/0039:4`; `srv/auth/devices.rs:492` | Until it expires (`srv/auth/devices.rs:480`) |
| API keys: name, scopes, created and used times; ended keys: who ended them and why | To check and list keys | `api_keys` `m/0001:10`, `m/0034:7-8`; `api_key_ended` `m/20261205075758:25`; `srv/auth/keys.rs:292,644` | Ended keys 90 days (`srv/auth/keys.rs:19,829`, `srv/api_actions.rs:123`), but only when something else is written (gap G3) |
| Open browser connections (account, opened at) | To cap 16 sockets per account | `websocket_connections`: `m/0003:2`; `srv/websocket.rs:2176` | 120 s after the socket closes (`srv/websocket.rs:79,2134`) |

### Your machines

| What | Why | Where | How long |
|---|---|---|---|
| Machine name, mesh public key, last seen, last round-trip time | To build the mesh and show the list | `mesh_nodes`: `m/0012_mesh_api.sql:8-14`; `crates/plugins/mesh/src/api.rs:1511` | Until the machine is removed (`crates/plugins/mesh/src/api.rs:1622`) |
| Host name, reported OS, device OS (remote hosts) | Shown in the host list | `remote_hosts`: `m/0029:2`, `m/20261109105650:9`, `m/20261120025000:8`; `srv/remote_inventory.rs:109,120,154` | **Forever**: removed hosts stay as tombstones (gap G1) |
| Install address `user@host` and OS | To install and upgrade the infraternal agent | `remote_host_bootstrap`: `m/0019:3`, `m/0025:2`; `srv/remote_http.rs:734` | Until the host is forgotten (`srv/remote_removal.rs:765`) |
| Host names that joined with a join key; join-key removals | To list what a key joined | `api_join_hosts` `m/20261205075450:24` (`srv/auth/join_keys.rs:434`); `api_join_removals` `:76` (`srv/auth/join_key_removals.rs:188`) | **Forever** (gap G1) |
| The network (IPv4 /24 or IPv6 /48) each join came from | To warn when a key is used from a new network (D370) | `api_join_networks`: `m/20261205075450:46`; `srv/auth/join_key_inbox.rs:156` | 30 days (`srv/auth/join_key_inbox.rs:10`), pruned only on the next join (gap G3) |
| The roster: each machine's install id, identity key, WireGuard key, kind, mode, uid, mesh addresses, opaque tag ids | So every machine can check every other machine's keys (D449) | `crates/infraternal-roster/src/record.rs:169-188`; stored in `keeper.db` (`crates/infraternal-roster/src/keeper.rs:1258-1275`) and `changes.log`/`pin.bin` (`crates/infraternal-roster/src/store.rs:196,395`) | An append-only chain, compacted into checkpoints (`store.rs:232`). **The roster holds no names or labels.** |

### Where your machines are on the network

| What | Why | Where | How long |
|---|---|---|---|
| The IP and port each machine's control connection comes from | To reach it and to offer it to peers | `mesh_nodes.endpoint`: `m/0020:4`; `crates/plugins/mesh/src/store.rs:1877,1902` | Until the machine is removed |
| Its public address as other machines see it, and up to 8 earlier public addresses | To set up direct connections through NAT | `mesh_nodes.reflexive_endpoint`, `reflexive_history`: `m/20261113193137:8`, `m/20261113232229:7`; `crates/plugins/mesh/src/store.rs:2172`, limit `:3103` | Until the machine is removed (G4: the history has no age limit) |
| Up to two LAN addresses | To connect machines on the same LAN directly | `mesh_nodes.lan_endpoints`: `m/20261113193137:9`; `crates/plugins/mesh/src/store.rs:1936` | Until the machine is removed |
| One stable global IPv6 address (never a temporary privacy address) | To connect machines that both have IPv6 directly, with no NAT in the way (#1085) | `mesh_nodes.global_endpoint`: `m/20261216030855:10`; `crates/plugins/mesh/src/store.rs:1938` | Until the machine is removed |
| Its public address as its relay sees it | A second view of its public address, published only while its IP is one the server saw (#1085) | `mesh_nodes.relay_reflexive_endpoint`: `m/20261216030855:11`; `crates/plugins/mesh/src/store.rs:3108` | Until the machine is removed |
| NAT type | not stored | | |

### What you do on your machines

| What | Why | Where | How long |
|---|---|---|---|
| Each terminal session: whose, which host, opened, **last active**, closed, exit status. No bytes, no commands. | To list and reattach sessions | `terminal_sessions`: `m/0002_runtime.sql:2-10`, `m/0016:5`; opened `srv/terminal_session_record.rs:22`, `srv/bootstrap_remote.rs:132,145`; last active on **every input acknowledgement** `srv/terminal_input_ack.rs:43` **(until U11)**; closed `srv/terminal_exit.rs:15` | Closed sessions 30 days (`srv/terminal_session_prune.rs:20,41`, every 6 h). Open sessions, and sessions still in your layout, have no limit. |
| Which person is signed in to which host right now | To let the node service check access | `node_authorizations`, `node_shells`: `m/20261202140612:13,30`; `srv/node_sign_in.rs:489,515,624` | Deleted when the sign-in or terminal ends (`srv/node_sign_in.rs:680-816`) |
| Who changed what in the mesh, and when (rules, renames, SSH logins, cut terminals) | Admin history | `mesh_audit`: `m/0012:62`; ~20 writers, e.g. `crates/plugins/mesh/src/api.rs:2252`, `srv/node_sign_in.rs:669`, `srv/mesh_ssh.rs:773` | **Forever**, except `keys.list`/`keys.revoke` rows at 90 days (`srv/auth/keys.rs:816-823`) (gap G1) |
| Governed actions (who, from which surface, on what, result) | Admin history | `action_audit`: `m/20261130101115:9`; `srv/action_authority.rs:228,466` | 90 days (`srv/action_authority.rs:57,813`), only when another action is written (gap G3) |
| API reads and actions by keys | Admin history | `api_action_audit` `m/0043:2`, `api_read_audit` `m/0046:4`; `srv/api_actions.rs:529,574` | 90 days (`srv/api_actions.rs:101-121`), only on write (gap G3) |
| Root upgrades on a host (who, how, when) | Host history | `host_activity`: `m/20261109070409:12`; `srv/host_activity.rs:85` | **Forever**, and it outlives the host (gap G1) |
| Access-file changes reported when a login is revoked | To show what revocation changed | `remote_access_reports`: `m/20261120173229:6`; `srv/access_report.rs:623` | **Forever** in practice (gap G1) |
| SSH certificates issued (person, host, source address, principals) | Mesh SSH login (D235) | `mesh_ssh_certificates` `m/20261104132439_login_access.sql:40`, `mesh_ssh_issued` `:56`; `srv/mesh_ssh.rs:289,527` | Issued: **forever**; per-host row replaced, expired rows not pruned (gap G1). Goes away with the CA (#801 U14). |
| Screen sharing sessions | (not stored) | memory only, no table | **Memory only** |
| Window layout, view names, session names and targets (`host`, `user`, address), theme | Your canvas syncs between devices | `canvas_heads` etc.: `m/0028_canvas_layout.sql:2-30`; `srv/canvas_store.rs:595,603-612` | Until the account is deleted. Moves into the end-to-end Workspaces store in #801 U17. |
| Rule notes (Markdown, author, edited at) | Shown next to rules | `crates/plugins/mesh/src/api/rule_notes.rs:22-31,173,188` | Until the rule is deleted. End to end in #801 U19. |

### Traffic

| What | Why | Where | How long |
|---|---|---|---|
| Relay: that two of your machines are linked, and the size and timing of every encrypted packet between them | Some networks block direct connections; the relay forwards WireGuard ciphertext it cannot read | `crates/plugins/relay/src/relay.rs:1-12`; link tokens are opaque (D402 Q8, `crates/plugins/relay/src/wire.rs:1-18`) | **Not stored.** Process-wide counters only (`relay.rs:145-162`), not exposed. Refusals are logged as totals per reason every 60 s with no identity (`crates/plugins/relay/src/refusals.rs:10-24`). |
| Terminal and screen traffic itself | **(until U11)** the browser and native apps still use the server path | #801 inventory section A | not stored, except unacknowledged input in memory (#801 A) |

### Notifications (not merged yet: `origin/j1926-vapid-key-file`)

| What | Why | Where | How long |
|---|---|---|---|
| Your browser's push subscription (push service URL and keys) | To send notifications you turned on | `push_subscriptions` on the push branch | Deleted with the signed-in session |
| That an approval is waiting, a phone wants to join, or a program ended in an attached window, and when | It sends the notification (D475) | `Push::command_finished` on the push branch | The tap id map is **memory only**; nothing is stored |
| The push service (Apple, Google, Mozilla, Microsoft) sees the time and size of each notification, but not its content | Browsers only accept Web Push through their vendor's service | `docs/design/push-notifications.md` on the push branch | the vendor's policy |

### Server logs

| What | Where | How long |
|---|---|---|
| Server log lines go to stderr (text or JSON, level `info`), so to journald under systemd | `srv/runtime.rs:1235-1249` | **The host's journald setting.** The repo sets none (gap G5). |
| Lines that name people or machines: every governed action with person and target (`srv/action_authority.rs:513-521`); CA unlock with the user (`srv/ca_administration.rs:416-421`); refused infraternal agent links with client IP, certificate serial and host record name, once a minute per source (`srv/remote_link_refusals.rs:1-14,125`, `srv/remote_agent_http.rs:181-199`); mesh route repair failures with the peer address (`crates/plugins/mesh/src/node_route_repair.rs:316`) | | as above |
| A terminal close: session id, host id, who closed it (category), offsets, close codes | `srv/stream_close.rs:679-701` | as above |
| Logs role: counts of 5 fixed event types per machine | `crates/plugins/logs/src/lib.rs:14,20-33`, `store.rs:254-263` | 15 minutes |
| Credential proxy `audit.jsonl` (lives on the proxy machine, not the server) | `crates/plugins/secrets/src/proxy_service.rs:139-161` | **Forever**, append-only (gap G1) |

What the server does **not** store: IP addresses of sign-ins, user agents,
terminal or screen content, commands, NAT types, relay per-pair logs.

### Gaps against decisions already made

The retention rules are already decided: D147 and D430 ("Changes stay 90 days.
Connections stay 30 days"), D375 A12 (logs 30 days in the community edition,
not configurable). The code does not follow them everywhere:

- **G1 kept forever:** `mesh_audit` (all but key rows), `host_activity`,
  `recovery_audit`, `remote_access_reports`, `mesh_ssh_issued`,
  `mesh_ssh_certificates` (expired), `api_join_hosts`, `api_join_removals`,
  `remote_hosts` tombstones, the proxy's `audit.jsonl`.
- **G2:** expired signed-in browser sessions are never swept.
- **G3 prune only on write:** `action_audit`, `api_*_audit`, `api_key_ended`
  and `api_join_networks` prune at most once an hour, and only when a new row
  is written (`srv/action_authority.rs:825-834`, `srv/api_actions.rs:98`).
  A quiet server keeps rows past 90 days until the next write.
- **G4:** `reflexive_history` keeps up to 8 old public addresses per machine
  with no age.
- **G5:** server logs have no retention of our own, and the D375 A12 30 days
  is not applied to them.

---

## Part 2: minimising each item, with measured cost

What "minimise" can and cannot do: a live hostile operator sees opens,
sign-ins and relay packets as they happen. Coarser stored times and shorter
retention protect against a later look (a stolen backup, a seized disk, a
curious admin reading old rows). They do not hide the live event. The live
event shrinks only when the server leaves the path (#801 U6–U11) and stops
issuing access (U12–U14).

### M1. Keep only what the decisions allow (retention as decided)

- One prune task for every table in G1–G3, on the existing 6-hour
  `terminal_session_prune` timer (`srv/terminal_session_prune.rs:34`), which
  already runs in bounded batches on the single writer. "Changes" tables 90
  days, "connections" and activity tables 30 days (D430), expired sessions
  at expiry. The prune-on-write hooks are removed, so a write never pays for
  a prune.
- `remote_hosts` tombstones and `api_join_*` rows go 90 days after removal.
- The proxy's `audit.jsonl` rotates on the same 90 days on its machine.
- **Cost:** no new wakeups (it joins the existing 6-hour timer, D81). The
  prune runs in batches of 500 rows on the writer thread; it is off the hot
  path. Measured cost of the existing batch prune is the bar for review.
- **Can start now.** No decision is needed: D147, D375 and D430 already say
  it.

### M2. Coarser session times

- Store `terminal_sessions.created_at`, `last_seen`, `closed_at` and
  `host_activity.at` rounded **down to the hour**. Live state (is the
  session open, who is attached) stays exact in memory, where the server
  needs it.
- `last_seen` today moves on every input acknowledgement
  (`srv/terminal_input_ack.rs:43`), which writes a typing-activity trace to
  disk **(until U11)**. With hour buckets the column changes at most once an
  hour per session. The same statement still writes the acknowledged offset
  until U11 removes the server path, so this saves no write today; after U11
  the whole statement goes.
- What people lose: the host list shows "last used" to the hour
  (`srv/remote_inventory.rs:67,353`). The 30-day prune does not care.
- Audit rows (`mesh_audit`, `action_audit`) keep exact times: an admin
  history that cannot order events is not useful, and those rows are
  already bounded by M1.
- **Cost:** zero on the hot path (one integer division on a write that
  already happens). Nothing to measure beyond the existing gate.
- **Can start now.** The hour is a reversible engineering choice; changing
  it later is one constant.

### M3. Relay packet sizes: pad relayed packets to a few fixed sizes

The relay sees each WireGuard packet's size. Today WireGuard pads to 16
bytes, so a key, an echo, a paste and an ACK can be told apart by size.

- Pad **only relayed packets**, in the relay shim
  (`crates/infraternal-mesh-node/src/relay_path.rs`), to the next size in
  128 / 256 / 512 / 1024 / full. Direct paths are not padded: the server
  does not see them.
- The receiving shim needs the real length. It travels in the last two
  bytes of the frame, masked with a key derived per pair and per direction.
  The relay cannot read the length; it works with every WireGuard engine
  (kernel and GotaTun) and needs no engine change. The rules below are a
  **proposal for MM3 (U-slice work), not a decision**; the review on #801
  (REVIEW-U) asked for each of them.
  - **Key, and post-quantum.** The mask key comes from the X25519 pair
    secret that already makes the opaque relay token (`PairSecret`,
    `relay_path.rs:200-233`; `crates/plugins/relay/src/token.rs`) under its
    own label. On its own that is **classical only**: a relay that records
    traffic today could recover every relayed packet's real length once
    X25519 falls, even though the WireGuard content stays safe under its
    post-quantum preshared key (D434). The proposal is to mix the pair's
    WireGuard post-quantum preshared key into the derivation:
    `mask_key = HKDF(salt = label, ikm = PairSecret ‖ PSK, info = sender
    public key ‖ receiver public key)`. Today only the browser peer has
    that key (`crates/infraternal-browser-peer/src/pq.rs`); node-to-node
    pairs get it with #755 / U4. Until a pair has it, its length hiding is
    classical only, and MM3 must say so in the code and on the issue.
  - **Direction.** The sender's and receiver's public keys go into `info`
    in that order, so the two directions of one pair use different keys and
    never share a mask stream.
  - **Mask and padding bytes.** The shim draws a keystream of
    `padding + 2` bytes from ChaCha20 under the direction's mask key, with
    the nonce taken from the packet's first 16 bytes (receiver index and
    counter for data, sender index and ephemeral key for handshakes, so it
    is fresh for every packet). The padding bytes **are** that keystream,
    and the 2-byte length is XORed with its last two bytes. Zero or
    constant padding would show the relay where the ciphertext ends, which
    is the length we want to hide. The receiver only reads the trailer: it
    does not need to check the padding.
  - **Tampering.** The trailer is not authenticated by itself. A relay that
    flips it makes the receiver cut the packet at the wrong place, and
    WireGuard's own authentication then drops it. That is the same power as
    dropping the packet, which a relay already has.
  - **MTU.** The trailer must fit inside the relay datagram budget, so a
    full-size bucket never exceeds the path MTU (for example 1452 + 4 + 2
    bytes over IPv4 UDP). `mesh_mtu::for_relay_datagram` already subtracts
    the WireGuard overhead and the 4-byte relay link id from Quinn's
    `max_datagram_size`; MM3 adds the 2 trailer bytes to that subtraction,
    so the relayed peer's mesh MTU drops by 2 and the "full" bucket is
    computed from the same budget.
- **Measured** (`scripts/bench/relay_padding.py`, 300 keystrokes with
  human gaps plus 20 screenfuls, hd01 private netns; see "Bench" below):

| Policy | Keystroke p50 / p99 (ms) | Δ p50 / Δ p99 vs today | Relay bytes per keystroke | × bytes | Typing rhythm visible to relay (gap CV) |
|---|---|---|---|---|---|
| today (`pad16`) | 0.70 / 3.80 | 0 | 264 | 1.00 | 0.50 (fully) |
| **buckets** | 0.75 / 2.02 | **+0.05** / noise | 328 | **1.24** | 0.50 (fully) |
| pad to full size | 0.81 / 2.44 | +0.11 / noise | 2,912 | 11.0 | 0.50 (fully) |

  Crypto cost of the bigger plaintext (OpenSSL ChaCha20-Poly1305 on hd01):
  96 bytes 0.26 µs, 128 bytes 0.19 µs, 256 bytes 0.32 µs, 1424 bytes 1.52 µs
  per packet. Buckets cost nothing measurable; full-size padding costs about
  1.3 µs and 11× the bytes on interactive traffic. These numbers are the
  inner AEAD only: the bench pads inside ChaCha20-Poly1305 and does **not**
  run the outer shim mask (key derivation once per pair, then one short
  keystream per packet on send and on receive). MM3 must measure that
  outer mask cost on both ends before it claims a number. Bulk output is made of
  full packets already, so buckets add only the tail of each burst.
- What it hides: which kind of small packet crossed (key vs paste vs ACK
  vs resize). What it does **not** hide: **when** packets cross. Keystroke
  timing stays visible (gap CV unchanged).
- **Can start now.** It touches only the relay shim and the relay frame
  (no compat path: only kayg uses the product).

### M4. Relay timing: cover traffic or batching. Too expensive; do not build

To hide keystroke timing, a sender must send on a fixed clock whether or
not there is data, and data waits for the next tick.

| Policy | Δ p50 / Δ p99 (ms) | Relay load per open session | × bytes | Timing hidden? |
|---|---|---|---|---|
| batch 5 ms | +10.6 / +10.4 | 1.9 kB/s | 1.0 | **No** (gap CV 0.50) |
| batch 10 ms | +21.1 / +21.1 | 1.9 kB/s | 1.0 | **No** |
| fixed clock 5 ms | **+6.5 / +9.4** | **582 kB/s** | 309 | yes (0.11) |
| fixed clock 10 ms | +14.8 / +16.5 | 291 kB/s | 155 | yes (0.05) |
| fixed clock 20 ms | +29.9 / +36.5 | 146 kB/s | 77 | yes (0.04) |
| fixed clock 50 ms | +73.1 / +95.9 | 58 kB/s | 31 | yes (0.04) |

- **Batching is useless**: it adds twice the batch time to every keystroke
  and the relay still sees the typing rhythm.
- **A fixed clock is too expensive at every setting.** The cheapest that
  hides timing (5 ms) adds 6.5 ms to every keystroke (p99 +9.4 ms) on top
  of the network, sends 580 kB/s per open terminal while idle, and wakes the
  CPU 200 times a second on both ends. That breaks D81 (idle CPU zero by
  default) and drains a phone's battery.
  Slower clocks cost less bandwidth and even more latency.
- The real cure is not padding: use the relay less. Direct paths (D402,
  the server sees nothing) and relays run on a machine you choose (D313
  node relays) take the server out of the timing picture without a
  latency cost.
- **Recommendation: do not build timing cover.** Owner question JU7-Q1.

### M5. Machine names encrypted in the roster and database

- The roster already holds no names. Names live in plaintext in
  `mesh_nodes.name`, `remote_hosts.hostname`, `api_join_hosts.hostname`,
  `remote_host_bootstrap.address`, canvas targets (until U17), and the
  `detail_json` of rename rows in `mesh_audit`.
- Design: one **names key** per account. A name is padded to 64 bytes (so
  its length does not show) and sealed with AEAD; the server stores only the
  sealed name. People's devices open names with
  the key from the D151 device wraps (#801 U16). The mesh needs names too:
  nodes answer mesh DNS from names the coordinator pushes
  (`crates/plugins/mesh/src/dns.rs`, `node_dns_reuse.rs`), so the key is
  also sealed to each machine's roster identity key, and nodes open names
  locally for DNS.
- A machine that joins with a join key has no names key yet. It sends its
  host name sealed to the admins' device keys; the next admin device that is
  online seals it under the names key. Until then, it shows as its install
  id.
- The rules below are a **proposal for MM5 (U-slice work), not a
  decision**; the review on #801 (REVIEW-U) asked for each of them.
  - **Rotation on removal.** Removing a machine (or a device) rotates the
    names key: the next admin device online makes a new key, re-seals every
    name under it, and wraps it again to the remaining devices and
    machines. A removed or stolen machine keeps only the names it could
    already read. Every rotation raises the key's generation number.
  - **Binding.** The AEAD associated data is `(machine_id, generation)`, so
    a sealed name cannot be moved to another machine, and a name sealed
    under an older key generation is refused.
  - **Who may write a name.** A name change is signed by the editing
    admin's device key, the same signature as rule changes (D491 Q4,
    silent, no extra tap). Clients and nodes check it against the roster
    and refuse unsigned names. Holding the symmetric names key is therefore
    not enough to forge a name, and the server cannot replay an older
    signed name for the same machine, because each signed name carries
    the generation and a per-machine counter that only goes up.
  - **Join keys and the roster.** A joining machine takes the admins'
    device keys only from the verified D449 roster, never from a list the
    coordinator hands it. Otherwise a hostile server could put its own key
    in that list and read the host name.
- **Measured** (Python + OpenSSL on hd01, a proxy for WebCrypto and the
  Rust core): sealing 1,000 names 1.9 ms (AES-GCM) / 2.5 ms
  (ChaCha20-Poly1305), opening 1,000 names 1.4 / 1.5 ms. 92 stored bytes
  per name. A 200-host list opens in about 0.3 ms: no visible cost.
- What the server loses: it cannot sort, search or show names in server-side
  messages (Inbox items and log lines say "a machine" plus its id). API-key
  clients (scripts, the CLI with a key) see ids unless they also hold the
  names key.
- **Depends on** U16 (device wraps) and U5 (roster on every peer). Real
  trade-off on who can read names: owner question JU7-Q2. Not startable
  now beyond removing copies the server does not need (M5a below).
- **M5a (start now):** drop the plaintext copies no feature needs: the
  `user@host` address in `remote_host_bootstrap` after install is done, and
  the host name in `api_join_hosts` (keep the machine id; the list resolves
  names like the rest of the UI). Cost: none.

### M6. Push events

- Content: already fixed words plus a random id (D475). The exit status leak
  (`finished` vs `failed`) is already removed on `origin/j1926-vapid-key-file`
  (a9c96f526f).
- **Size:** the payload `{"kind","id"}` still differs in length by kind
  (`approval`, `device-join`, `finished`). The push vendor sees the size.
  Pad the plaintext to one fixed length (RFC 8291 allows padding) before
  encryption. **Cost:** a few bytes per notification; zero latency.
- **Timing:** the server sends at the moment of the event (D475 decides
  "the server sends the push"). Delaying or batching would hide timing only
  from the server's own logs, not from the push vendor, and would make
  "Command finished" late. The tap-id map is memory only. **Nothing more to
  minimise without a new decision;** sending from the node instead would put
  the VAPID key on every machine. Not proposed.
- **Can start** as soon as the push branch merges (one small commit on top
  of it).

### M7. Logs

- Remove people and machine names from log lines where the database already
  has the record: governed actions (`srv/action_authority.rs:513-521`) and
  CA unlock (`srv/ca_administration.rs:416-421`) log the action word and an
  id only. Refused-link lines keep the client IP (needed to fight abuse),
  already rate-limited to once a minute.
- Apply D375 A12 (30 days) to server logs: the installed unit gets its own
  journald namespace (`LogNamespace=infraternal`) with
  `MaxRetentionSec=30day`, so our retention does not depend on the host's
  journald and does not change the host's other logs. Proved with the
  real-root install recipe.
- **Cost:** removing fields makes lines shorter. A journald namespace is
  one more small journald process per host; its memory is measured in the
  slice.
- **Can start now** (the log-field part); the namespace part needs a
  real-root proof on a test VM.

### Sign-ins and mesh addresses

- Sign-in IPs are already memory-only for 60 s. Nothing to do.
- Mesh addresses (control endpoint, public and LAN addresses) are needed to
  set up direct paths. M1 adds an age to `reflexive_history` (drop entries
  older than 30 days; G4). Cost: none.

---

## Part 3: slices

| Slice | What | Measured cost | Depends | Start |
|---|---|---|---|---|
| **MM1** | Retention as decided: one timer prune for G1–G4, prune-on-write removed, expired sessions swept, proxy audit rotation | no new wakeups; off the hot path | none (D147, D375, D430) | **now** |
| **MM2** | Hour-bucket session and host-activity times | zero | none | **now** |
| **MM3** | Relay size buckets in the relay shim, length masked with the pair key | +0.05 ms p50, +24 % bytes on relayed interactive traffic, inner AEAD ≤0.13 µs; outer mask cost to measure on both ends | none | **now** |
| **MM4** | Log lines without names; journald namespace with 30 days | shorter lines; one journald process (to measure) | real-root proof for the namespace | **now** (fields), namespace after proof |
| **MM5a** | Drop plaintext name copies no feature needs | zero | none | **now** |
| **MM6** | Fixed-size push payload | a few bytes | push branch merged | after the push merge |
| **MM5** | Encrypted machine names (names key, sealed to devices and machines) | ~0.3 ms to open 200 names; 92 bytes per name | U16, U5, JU7-Q2 | later |
| ~~MM7~~ | Timing cover or batching on the relay | **+6.5 ms p50 and 580 kB/s per session at best**; breaks D81 | JU7-Q1 | **not recommended** |

## Bench

`scripts/bench/relay_padding.py` runs three processes (typist, relay, host)
in a private network namespace (`unshare -rn`, no root). Each shim seals with
ChaCha20-Poly1305 in the shape of a WireGuard data message; the relay forwards
unchanged and counts what an operator could count. It runs in Python, so
absolute numbers include Python's timer jitter; compare rows with each other.

Where it ran: hd01 (load 1.3 on 12 cores). The perf VMs were busy with
another job's GotaTun run and have no job user; build-compute01 and 02 were
at load 98 and 113 on 12 cores, which measured the scheduler, not the
policy (a smoke run there showed a 10 ms p99 on the baseline). The bench is
mostly asleep (about 0.4 CPU seconds per policy). Tables show run 1 (seed 801). Run 2 (seed
802) agreed: the size rows within 0.1 ms (buckets −0.01 ms p50, full size
−0.04 ms, both noise), the batch and clock rows within 1 ms (fixed clock
5 ms +6.6 / +9.8 ms; 10 ms +13.8 / +16.7 ms), and the same byte ratios. Raw output: #801
attachments `relay-padding-run1.*`, `relay-padding-run2.*`.
