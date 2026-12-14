# The server's own device: reached like any other device

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Job:** JSRVDEV-PLAN. **Issue:** #901 (follows #893 and #892). **Decisions:**
D436 (as amended 2026-12-11), D422 and D491 (as amended 2026-12-11, "cut it
now, accept the outage"), D498, D500, D501, D502, D503, D41, D395, D469.
**Status:** design paper. Code anchors are on `origin/dev` `d849b5612c`
unless a line names another ref. §4.1 and §6.1 describe what `server init`
does since #901 G2 (`dev` `1d3d29e109`, #1054): it runs `up` for the
server's own computer itself.

## 1. In plain words

Today the server starts its own infraternal agent as a child process and
serves the terminal of the computer it runs on through itself. This paper
calls that child **K1**, as `contracts/join-link.md` §9 does (not D497's K1,
which is a different item). After #893
that path is gone: K1 refuses every terminal and screen request, and the web
app answers "can't open private terminals" for the server's computer. After
#892 (D436) the server and K1 run as an unprivileged account, so K1 could not
open a login for another user anyway.

This paper makes the server's computer an ordinary device:

- The person installs the infraternal agent on that computer with the normal
  `sudo infraternal up <address>`, as on any other Linux computer.
- It joins the roster through the normal join link, approved in an app, the
  CLI or the extension (D498, D501). The server can't enrol it.
- Its terminals travel client, mesh, device, with its roster-pinned key, as
  for every other device (#893). Nothing ends in the server's process.
- K1 stays, with its coordinator roles only (relay, roster keeper). It is
  never a device in the app and never a terminal target.

D436 already says this in its first sentence: "The server reaches its own
machine through that machine's enrolled infraternal agent." This paper is the
build plan for that sentence, sequenced after #893 and #892.

## 2. What exists today

| Fact | Where |
|---|---|
| The server spawns K1 itself: `agent --fd <socketpair>`, plus `--mesh-state` and `--mesh-server-host`, and never `--state`. It picks the executable and every path. | `crates/infraternal-server/src/embedded.rs:4156-4204` (args `:4183-4189`); executable and mesh folder `runtime.rs:824-854`; spawn call `runtime.rs:890` |
| K1 runs as the server's own user (root today): nothing in the spawn changes it, and its `execution_uid` is the effective UID. | `embedded.rs:2255` |
| No option turns K1 off; only tests inject a supplied agent. | `runtime.rs:152-171`, `:821-823` |
| K1 runs the agent's daemon in `ExecutionMode::Embedded`. | `crates/infraternal-agent/src/daemon.rs:1362-1379`, `plugins.rs:42-47` |
| On the K1 lane branch (not on dev), K1's identity key lives under the server's data, `<server data>/host`, passed as `--identity-data`. | local branch `ju5b-k1` at `89e4c22d87` (not on origin): `embedded.rs:4172-4207`, `server_host.rs:1-28` |
| K1 is also the host mesh node (`infraternal0`, `dataplane_host='server'`) and runs the relay on UDP 443, in the agent process, never the server (D402, D436). Host facts, proxy and logs plugins run in it too. | `embedded_mesh_state.rs:779-787`, `relay_role.rs:1-15`, `plugins.rs:151-207` |
| K1's mesh identity binds to this computer's machine ID, kept only as a domain-separated hash. | `embedded_mesh_state.rs:595-700` |
| The server's computer has no host row and no UUID. Login rules store it as an empty key (`HostRef::Embedded`); its terminal rows have `remote_host_id IS NULL`. | `login_access.rs:13-24`, `terminal_census.rs:47-50` |
| The web app lists it as a host with the fixed id `"embedded"` and the session's host name; its windows carry no `hostId`, so the browser mesh path skips them. | `apps/tracer/src/canvas/sessions/live.ts:553`, `:519-526`, `:332-344` |
| Opening a terminal by name picks K1 when the name equals the server's host name. If an enrolled device has the same name, the open resolves to neither and the window gets `noAccess`. | `live.ts:518-523` |
| Other web code that names `"embedded"`: Console targets, row and palette actions, removal guards, privilege and detail helpers, K1's facts and details, app-window streaming, the details source and the server's window requests. §7.1 lists each with what SD1 does. | `apps/tracer/src`: `shell/sections/console-targets.ts:7`, `canvas/toolbar/row-actions.on-demand.ts:113,118`, `canvas/toolbar/palette-hosts.on-demand.ts:62`, `shell/host-palette.ts:59`, `canvas/toolbar/palette-host-detail.ts:50`, `canvas/sessions/privilege-hosts.ts:15`, `canvas/product.ts:156-217,246`, `canvas/appwin/machines.ts:62`, `canvas/windows/details-source.ts:44`, `shell/window-requests.on-demand.ts:42` |
| The machine-wide agent installs as `infraternal-agent.service`, binary `/var/lib/infraternal/bin/infraternal`, data `/var/lib/infraternal/agent`. | `crates/infraternal/src/up.rs:94-107`, unit text `:1990` |
| `sudo infraternal up` refuses: (1) a running root agent with `--fd` and no `--state` that shares `/run/infraternal`, which is exactly today's root K1; (2) an existing `infraternal0` interface, which root K1 owns; (3) a running process whose `--data` is under `/var/lib/infraternal` but outside `server/`; (4) an installed `infraternal-agent.service`. | `crates/infraternal/src/up_inspect.rs:270-279`, `:124-137`, `:184-191` and `:255-260`, `:1004-1007` |
| The coexistence rules: one machine-wide agent; a server with its own data and listeners may run beside it; "A root server's embedded infraternal agent counts as a root mesh node when it owns the host mesh." | `docs/design/multiple-installs.md:9-12` |
| Browser peers end in a bare `Tunn` per link, not a peer of the mesh TUN, so they need no root and no TUN. | `crates/infraternal-agent/src/browser_peers.rs:18-20` |
| The browser lease and relay go to the target device's leg-B actor; the server forwards ciphertext only and does not use K1's WireGuard for it. | `crates/infraternal-server/src/browser_mesh.rs:1-7`, `:661-700` |
| Idle agent budget: under 15 MB RSS (D41). Last measured idle agent RSS 4,024 KiB, without the mesh engine. GotaTun idle is about 12 MiB across both ends of a tunnel. | `docs/PROCESS.md:287`, `docs/S1-VT-GHOSTTY.md:203`, `docs/design/gotatun-architecture.md:17` |
| K1 keeps coordinator roles only; terminals on the server's own host move to a separate infraternal agent (D436). | `docs/design/untrusted-server.md:135`, `:157-162` |
| The genesis holds the admins, the keeper delegation and the server's own host (K1). K1 takes its genesis over its inherited local socket only. | `contracts/join-link.md` §9 on `origin/ju5-contract` (frozen at `0225e8b031`) |

What lands before this work (not on `origin/dev` yet, cited by plan section):

- **#893 (JNO-SRV-TERM, GREEN r7).** K1 refuses `AttachTerm`, `terminal.open`,
  `terminal.startup`, `Viewer::Coordinator` and `desktop.*` on every server
  link (plan r2 §1 A1 to A5). In the web, a window whose `hostId` is undefined
  (K1) goes straight to `no_private_route` with no lease call (r2 §3). A
  device without `BROWSER_PEER_CAPABILITY` is `no_private_route` too (r3
  NEW-5). The web is roster-only (r5 §4): an unanchored browser shows
  "{device} can't open terminals in this browser yet."
- **#892 (JSRV-UNPRIV, GREEN r7).** The layout (plan r2): `/var/lib/infraternal`
  root 0711 holds the agent's files; `/var/lib/infraternal/server` is
  `infraternal-server` 0700 and the server unit's only writable path. The
  unprivileged system server hands K1 an explicit `--state <data>/sessions`
  and skips `/run/infraternal` (r2 N2, r3 F10, r4 G5). K1's root features
  fail closed (morning question 2, default (a)). Slices A to M.

## 3. The model: two nodes on one computer, one of them a device

| | K1 (the server's node) | The server's device (call it D here) |
|---|---|---|
| Started by | the server, as its child | its own systemd unit, `infraternal up` |
| OS account | `infraternal-server` (after #892) | root, the agent's own unit (D436: "Root work stays with the infraternal agent's own unit") |
| State | `/var/lib/infraternal/server/...`, `--state <data>/sessions` (#892) | `/var/lib/infraternal/agent`, binary `/var/lib/infraternal/bin/infraternal`, `/run/infraternal` |
| Identity key | made and held under the server's account | made by D, root-owned, never readable by `infraternal-server` |
| Roster | genesis member with K1 roles (relay, keeper), join-link §9 | `AddMachine` through a join link (§7 of the contract) or a setup key (§8) |
| Terminals, screens | never (#893 A1 to A5) | yes, browser peers, mesh only |
| Host mesh (TUN, routes, DNS, firewall) | today yes (`infraternal0`); after #892 no, it holds no network device | yes, it is the machine-wide agent |
| Other roles | relay, roster keeper, host facts, proxy, logs (unchanged by this paper; #892 owns how they run unprivileged, §4.2) | everything an ordinary device does |
| In the app | not listed as a device | listed by its name, like any device |

**Why a second node and not "K1 becomes the device".** K1's keys are made and
held by the server's account, so a compromised server holds them. A device
key the server ever held can't be the key D491 Q3 and #893 pin. A fresh key
made by D under root, in a folder the server's account can't read (D436's
separate accounts, #892's layout), is the only kind that meets D491.

**Why not reuse K1's roster record.** The record pins K1's key. Moving it to
D would be a `ReplaceMachineKey`, which the contract allows only through the
§7 link flow, and it would also move K1's coordinator roles to the device.
Keeping two records keeps the roles where they are and makes D an ordinary
`AddMachine`. Nothing new is added to the roster vocabulary.

**Leg B.** D connects to the server like any other device, over QUIC with the
TCP fallback, to the account's address (D500). On the same computer that is a
loopback or local-address round trip. The server carries only control and
ciphertext (#893 r2 §2 "Kept").

## 4. Install and enrolment on the server's computer

### 4.1 Order on a new install

1. `sudo infraternal server init --system --public-origin <address>` (#892
   slice K) installs the unprivileged server, the sockets, the app file
   server and the release helper. K1 starts under `infraternal-server`.
2. Once the server is installed, `server init` runs `up`'s link mode for
   the server's own computer, the ordinary Linux install (#901 G2, D512;
   `crates/infraternal/src/main.rs:2648-2707`). It shows the join link and
   QR on its terminal and waits.
3. The person reads the setup token (`sudo infraternal server setup-token`,
   in a second terminal), signs in on the web and makes a passkey. Genesis
   happens there (join-link §9).
4. The person opens the link from step 2 and approves it in the app, the CLI
   or the extension (D501). D pins the anchor from the approver's tag
   (D498), and `server init` ends.
5. D appears in Devices under its name. Its terminals open over the mesh.

This replaces the earlier default (morning question 1, (a)), where
`server init` did not run `up` and ended with the next step. Step 4's
approver exists by the time the person answers the link, so `server init`
only has to wait. A failure in the device's part never fails or undoes the
server's install.

`server init` sets nothing up and ends with the command to run instead
(`crates/infraternal/src/up_server_device.rs`, `Skip`) when the server is
per-user, when there is no `--public-origin`, when there is no terminal to
show the link on, or when that terminal passes through the server itself.
Later, `sudo infraternal up <address>` on the server's computer does the
same as step 2.

### 4.2 What lets `up` run beside the server

Three checks stand in the way on a #892 server. Two need code (SD3); the
others go away on their own.

- **`up_inspect`, the running root K1.** It refuses today because root K1
  runs `--fd` with no `--state` and shares `/run/infraternal`
  (`up_inspect.rs:270-279`). After #892, K1 runs as `infraternal-server`
  with `--state <data>/sessions`, so this check no longer matches. A stopped
  server unit passes when it is unprivileged (`up_inspect.rs:826-838`,
  `unprivileged_service`). No `up_inspect` change for the allowed case; §10
  pins it.
- **`up_install::shared_base`, the base folder (code change, SD3).** It
  allows only `server/` and `host-firewall-server.json`, both owned by root
  with no group or other bits (`up_install.rs:147-155`, `:198-230`). #892's
  layout puts `server/` under `infraternal-server` 0700, `releases/` root
  0755, `tls/` `root:infraternal-server` 0750, and the migration journal and
  lock at the base. `shared_base` learns that exact list:
  - `server/`: a directory owned by `infraternal-server` (by name, resolved
    to its UID) or root, mode 0700;
  - `releases/`: root, 0755, no group or other write;
  - `tls/`: root, group `infraternal-server`, 0750;
  - `host-firewall-server.json`: root, 0600, as today.

  - `.unpriv-migration.lock`: root, regular file, 0600. #892 keeps it after
    a finished migration (step 9 deletes only the journal, and deleting a
    lock file others may hold would break the lock).
  - `.unpriv-migration.json`: allowed in the list, but its presence makes
    `up` refuse (below).

  Anything else, any other owner or mode, refuses as today. `up` refuses
  while a migration is in progress or rolled back: when
  `.unpriv-migration.json` exists, or when a non-blocking exclusive lock on
  `.unpriv-migration.lock` is busy. A finished migration leaves neither.
- **The CLI link `/usr/local/bin/infraternal` (code change, SD3).** `up`
  refuses unless the link is root-owned and points at
  `/var/lib/infraternal/bin/infraternal` (`up_install.rs:169-178`). #892's
  helper publishes it pointing at
  `/var/lib/infraternal/releases/current/infraternal` (#892 r3 F4
  `commit`). One owner per file: on a #892 server the release helper owns
  the link. `up` accepts a root-owned symlink to exactly that target, leaves
  it alone, and does not record it in its install journal (one helper,
  `allowed_cli_link`, serves both the preflight at `up_install.rs:169-178`
  and the copy at `:894-903`, BUILD), so
  `up --uninstall` (`up_uninstall.rs:275-293`) never removes it. The
  command a person types then runs the server's release, which carries the
  same CLI; D runs its own binary from its own slots.
- **`up_inspect`, the mesh interface.** `up` refuses while `infraternal0`
  exists (`up_inspect.rs:124-137`). Root K1 owns it today. After #892, K1
  holds no network device, so the interface is gone once the unprivileged
  server runs. D then owns the host mesh, as any machine-wide agent does.
  The mesh UDP port follows D391: the default falls back if taken; an
  explicit port must bind exactly.
- **What K1 keeps doing without root is #892's scope, not this paper's.**
  That covers its mesh node without a network device (the coordinator's
  route to the server node, `plugins/mesh/src/store.rs:2483-2484`) and its
  relay. The relay binds UDP 443 today (`relay_role.rs:11-15`), and an
  unprivileged K1 with no capability can't bind a port below 1024 (#892 r3
  F9 refuses low leased ports for the same reason). This paper raises that
  on #892 and claims nothing about it. D's terminals don't need it: a
  browser reaches D through the server's `/v1/mesh/browser-relay` over the
  inherited HTTPS socket and D's leg B (`browser_mesh.rs:661-700`), not
  through K1's UDP relay.
- D's identity, enrolment and mesh keys live under `/var/lib/infraternal/agent`
  with root 0700 folders. `infraternal-server` has traverse-only on the base
  (0711, #892 r2 layout) and no read on D's folders. §10 tests this as
  `infraternal-server` on the real-root VM.

### 4.3 When `up` runs on a server that is still root

Before #892 lands on a given server (or if its migration rolled back), K1 is
root and `up` refuses. The refusal text changes from today's generic one to
the plain next step (§6.3). Nothing else is attempted: no per-user agent is
installed in its place (morning question 2, default (a)).

### 4.4 The address `up` uses

`up` takes the account's address as its argument, as on any computer. It does
not read the server's config to guess it: that file is writable by the
server's account. A wrong address fails anyway, because the approver's tag
covers the origin digest (D498), but the person never needs the guess.

### 4.5 Approver limits

Unchanged from D498 and D501: a plain web tab never approves; the approver's
own code is the trust boundary. Running the approver on the same computer
(the CLI as an admin on D's machine) is allowed only after D's link is shown;
it is the same rule as any device.

## 5. Migration for existing installs

Existing servers run root today, with root K1 serving the computer's
terminals. Three events reach them in order: the #893 cut, the #892
migration, and the person's `up`.

### 5.1 After the #893 cut, before the #892 migration

- K1 refuses every terminal. The server's computer shows §6.2's "not set up"
  state with the "update first" variant (the server knows it is root).
- Shells K1 started before the cut keep running in their shims under
  `/run/infraternal`, but no one can attach: K1 refuses `AttachTerm` (#893 A1),
  and the server path is gone. Their sidebar rows stay until they end.

### 5.2 The #892 migration ends K1's old shells

- The #892 migration stops the root server (slice L, step 3), which stops
  root K1.
- **New step for slice L (SD4), journal phase `k1_shims_ended`.** It runs
  after #892's step 3 (the server is stopped and proved quiet) and before
  step 4, and is recorded in the journal so a rerun skips or repeats it:
  - Root K1 is gone by then, so its shims belong to init. The step finds
    them by their sockets under `/run/infraternal` (opened with
    `O_DIRECTORY | O_NOFOLLOW`, then each entry checked with
    `fstatat(AT_SYMLINK_NOFOLLOW)`: a socket, owned by root; the shims sit
    at `/run/infraternal/sessions/<id>.sock`, `sessions.rs:561-563`). It
    connects through the directory descriptor, not by path.
  - For each socket it connects, checks `SO_PEERCRED` (uid 0, a live pid)
    and opens a `pidfd` for that pid while still connected, so a reused pid
    can't be hit. It extends the uid check an agent already makes when it
    connects to a shim (`sessions.rs:505-509`) with the pid and the
    `pidfd`.
  - It opens the `pidfd` before reading the shim's hello and checks the
    socket is still alive after; on EOF or an error it skips that shim
    without signalling. It then sends the same sequence
    `sessions::end_terminal` sends (attach for close, read-from,
    `Frame::CloseSession`, `sessions.rs:352-365`) and waits at most 5 s,
    all shims in parallel, for `Frame::Exited`, the socket closing or the
    `pidfd` reporting exit. `end_terminal` itself is not reused: it waits
    with no deadline (`sessions.rs:350-374`).
  - It sends `SIGKILL` through the `pidfd` to what is left. It does not
    reap: init does.
  - It then removes K1's remaining files under `/run/infraternal`,
    idempotently.
  - It writes nothing to SQLite. #892 keeps the database untouched during
    migration, and a root write would leave root-owned `-wal`/`-shm` files.
    The rows close by themselves: the unprivileged K1's first census reports
    no sessions, and `terminal_census` closes every open row for the
    server's own host (`crates/infraternal-server/src/terminal_census.rs:46-69`).
    §10.2 tests that path.
  - It can't be undone. A migration that later rolls back still leaves
    those shells ended. The journal records it, and the rollback says so.
- **Why end, not adopt:** these shells were opened on the server's authority,
  under a grant D never checked. D adopting them would let a server-started
  shell reach a private path. Ending them is the fail-closed answer (morning
  question 3, default (a)).
- **Why it matters for `up`:** leftover shims in `/run/infraternal` would sit
  in the runtime D is about to own. After this step that runtime holds
  nothing of K1's.

### 5.3 After the migration: the person runs `up`

- Same as §4.1 step 3. There is no automatic cutover and no trust on first
  use, matching join-link §9 for every pre-roster host.
- **Saved windows on the server's computer.** A canvas window whose target
  is K1 (no `hostId`, or `"embedded"`) shows §6.2's state. Once the person has
  chosen which device is the server's computer (§7.4), the state's button
  reads "Open on {device}" and opens a new terminal on D by its id. It never
  moves the window silently: the person taps once. Nothing tries to re-attach
  an old session, because K1's sessions ended in §5.2.
- **Access rules.** Login rules stored for the server's own host
  (`HostRef::Embedded`, the empty key, `login_access.rs:13-24`) are not
  copied to D. D starts with the
  rules any newly approved device gets. The admin edits them on D's page.
  Copying would carry server-held rules onto a device the server can't vouch
  for (D491 Q4, U13).

### 5.4 Rollback and a migration in progress

- **`up` during a migration.** `up` refuses while the #892 journal exists or
  its lock is held (§4.2), so D can't be installed between the unit switch and
  the health proof.
- **Rollback after D exists.** D can only be installed after a migration
  finished and deleted its journal, so #892's `migrate-rollback` unit no
  longer runs for that migration. What remains is a person starting the old
  root unit by hand, or a re-run that rolls back. For any path that starts
  a root server, the guard sits in `migrate-rollback` and in the server's
  own startup. The startup guard applies when `euid == 0` and the server's
  resolved `--data` is `/var/lib/infraternal` or under it (the system
  install; `infraternal server` has no scope flag, `main.rs:2612`). It
  refuses when
  `infraternal-agent.service` is installed, enabled or active, or
  `/var/lib/infraternal/agent` exists, and leaves the server stopped with
  the reason in the journal. Root K1 never starts beside D.
- These are additions to #892 slice L, carried by SD4 (§9).

## 6. Copy

All copy says "device" (D469, TASTE "One word for a computer a person
manages"), names the device, hands the next step as a button (TASTE
"Messages hand you the next step") and explains nothing about keys (TASTE
"Human words, not explanations"). No middle dots.

### 6.1 `server init` (CLI)

After the server's own result, `server init --system` prints the device's
part (`up_server_device.rs`, `State::text`): the join link and QR while it
waits (§4.1 step 2), then how it ended. When the device part is skipped, one
line says why and gives the command, for example without `--public-origin`:

```
This computer was not set up as a device: the server has no public address. Once it has one, run sudo infraternal up <address> in a terminal here.
```

Under `--json` the result waits for the device part and carries its state
in a `device` field.

### 6.2 The web app, a window on the server's computer

This replaces #893's generic `no_private_route` copy only for K1 windows. It
reuses the same strip (`unreachableStrip` with `calm: true`, #893 r2 §4) and
adds no new shape.

| Case | Copy | Button | Retry |
|---|---|---|---|
| Server unprivileged, no device chosen for this computer | "Terminals on {name} open on its own device. Set it up once, then open them from there." | "Set up {name}" opens a sheet with the command and a copy button: `sudo infraternal up {address}`, then "Approve it in the Infraternal app, the CLI or the browser extension on another device." A second button, "Open on a device", opens the existing device chooser. | None. It re-checks when Devices changes. |
| Same, server still root, or not known | "{name} can't open terminals until your server is updated." | "Close window" only. Details names `sudo infraternal server init --system`. | None. It re-checks when the control connection reconnects (a migration restarts the server). |
| The person chose a device for this computer (§7.4) | "Terminals on {name} now open on the device {device}." | "Open on {device}" | None. |

`{name}` is the server's computer name; `{device}` is D's device name (often
the same word; both are shown as given).

**The command in the sheet is built only from the page's own address.**
`{address}` is `window.location.host`, accepted only when it is:
- one or more dot-separated labels, each 1 to 63 of `A-Z a-z 0-9 -`,
  starting and ending with a letter or digit (so it never starts with `-`
  and can't read as a flag), 253 characters at most; and
- optionally `:` and a port from 1 to 65535 with no leading zero.

IPv6 literals (anything with `[`, `]` or a second colon) are refused. It is
never taken from a server answer, so no server text reaches a command a
person pastes into a root shell. A host that fails the check shows the
sheet without the command, saying "Run sudo infraternal up with your
account's address." The page's address is the account's address (D500).

**Server still root, or not known.** The flag comes from K1's own
`host.facts.read`, which the web already reads at connect
(`canvas/product.ts:156-162`, `facts.executionUid`). `executionUid !== 0`
means unprivileged. A missing answer, an error or `0` means the second row,
with no sheet and no §6.4 setup row. The flag is three-state on `server()`
(unknown, root, unprivileged). It starts unknown, is read again on every
reconnect of the control connection, and notifies its subscribers. Today
`product.ts:154` asks only once per page (`osAsked`); SD1 resets that on
disconnect (BUILD). A page-rules test
checks that none of these strings says host, machine, check, verify or
confirm.

### 6.3 `up` refused on a root server (CLI)

Replaces the generic text in two places, and only when what was found is an
infraternal server running as root: the running root K1
(`up_inspect.rs:270-279`) and a stopped root server unit
(`up_inspect.rs:826-838`).

```
This computer runs your infraternal server as root. Move the server
to its own account first:

  sudo infraternal server init --system

Then run this command again.
```

`server init --system` is the #892 migration (#892 r2 slice 5, r3 F8). If
the installed binary is older than #892, that command says so and names the
update itself; this text doesn't guess the version. The generic texts stay
for every other root agent or server unit.

### 6.4 Devices list

- K1 is not listed. D is listed like any device.
- Until the person chooses a device for the server's computer (§7.4), and
  only when the server is unprivileged, Devices shows one row for it:
  "{name}, where your server runs" with the value "Not set up, set it up"
  in the amber concern style (TASTE "A concern is stated in the value
  itself"), the same sheet as §6.2, and "Already set up" which opens the
  device chooser. Choosing a device removes the row. It is a reminder, not
  a fact: a server that hides it hides only a reminder.

### 6.5 Docs

`docs/user` gets a "Your server's computer" page: why it is set up as a
device, the one command, and that its terminals are as private as any other
device's. `ARCHITECTURE.md` "Processes on a host" shows K1 and D side by
side. `untrusted-server.md` §5.3 and §7 point here.

## 7. Failure modes, each failing closed

### 7.1 K1 is never a terminal target

- The web drops the `"embedded"` entry from `hosts()` (`live.ts:553`) and the
  name-based K1 match (`live.ts:520-523`). A window opens on a device by id
  only. A stale `"embedded"` or undefined target shows §6.2.
- Every other place that names `"embedded"` (all under `apps/tracer/src`)
  is handled one by one:

  | Place | After SD1 |
  |---|---|
  | `canvas/sessions/live.ts:553` `hosts()` | no K1 entry; a new `server()` returns it, for status only |
  | `canvas/sessions/live.ts:520-523` `open()` | an `"embedded"` or no-id server target returns a model with `server: true`, no `hostId` and no `noAccess`; the binding shows §6.2 for it without a lease |
  | `shell/sections/console-targets.ts:7` `isConsoleHostId` | `"embedded"` is not a Console target |
  | `toolbar/row-actions.on-demand.ts:113` "Open shell" | not offered for K1 |
  | `toolbar/row-actions.on-demand.ts:118`, `toolbar/palette-hosts.on-demand.ts:62`, `shell/host-palette.ts:59` (removal guards) | unchanged; K1 never reaches them once it is out of `hosts()` |
  | `toolbar/palette-host-detail.ts:50`, `sessions/privilege-hosts.ts:15` | read `server()` where they describe the server; no terminal action |
  | `canvas/product.ts:246` `hasRemoteHosts` | counts `hosts()`, now devices only |
  | `canvas/product.ts:156-217` (K1's facts and details) | moves to `server()`; also the source of §6.2's root flag |
  | `canvas/appwin/machines.ts:62` `canStream` | unchanged, already false for K1 |
  | `canvas/windows/details-source.ts:44` `mode` | unchanged; a K1 window's details show the server, not a device |
  | `shell/window-requests.on-demand.ts:42` (requests for host `"embedded"`) | `open` and `focus` for `"embedded"` make no window; `list` returns nothing for it |

  A test walks every terminal entry point (Console, palette, row action,
  window request, split, saved window) with the server's computer and
  expects §6.2, never a lease and never `noAccess`.
- The server keeps answering `no_private_route` for K1 (#893); this paper
  adds a test, not a path.

### 7.2 The server can't enrol D

D enters the roster only through a link answered by an app, the CLI or the
extension, or a setup key made on an admin's device (D498, D501). The server
has no shortcut for "its own computer". Test: a `browser_peer.identity`
answer for D that the server forges without a roster record is refused by
the tab (roster-only, #893 r5 §4).

### 7.3 The server can't read D's keys

D's folders are root 0700 under a 0711 base. A real-root test opens each of
D's key files as `infraternal-server` and expects `EACCES`. If the layout
check finds a group or other bit on D's key folders, D refuses to start
(BUILD, the existing private-file checks).

### 7.4 Which device is the server's computer: the person says

**Default built tonight (morning question 4, (a)): the server learns
nothing new.** The person tells the web app which device is the server's
computer, once, by choosing it in the device chooser from §6.2 or §6.4.

- **Where it is kept.** A per-account setting on the person's own devices,
  sealed like the other device-side settings (not a server-readable field).
  Until that store exists for settings, it is kept per browser in the
  app's IndexedDB settings, which is enough for a reminder. This follows
  D503's "per device" for preferences.
- **What it does.** It only chooses §6.2's third row and hides §6.4's row.
  It grants nothing: every open still goes to the device id the person
  taps, through the roster-pinned key. A wrong choice opens a terminal on
  the device chosen, which the person picked.
- **When it is cleared or changed.** When that device leaves Devices
  (removed or forgotten), the choice is dropped and the reminder comes
  back. §6.2's third row also offers "Choose another device", which opens
  the chooser again.

**Option (b), not built unless kayg picks it: a same-computer tag.** D and
K1 each report `sameComputerTag` in `host.facts`, and the server sets
`sameComputer: true` on D's inventory entry when the two tags are equal.
The details, so the option can be judged:
- tag = HMAC-SHA-256(key, `"infraternal same-computer v1" || machine_id`),
  64 lowercase hex characters, schema pattern `^[0-9a-f]{64}$` in
  `crates/plugins/host-facts/src/facts.rs:53`;
- key = SHA-256 of the account's canonical address (lower-case host, no
  port), which both know without the roster: K1 from `--mesh-server-host`
  (`embedded.rs:4188`), D from the address given to `up`. So it works
  before genesis and differs per account;
- `machine_id` is read the way `embedded_mesh_state.rs:612-660` reads it,
  persistent IDs only; omitted on macOS and for a non-persistent ID;
- `HostFactsPlugin` gets the key at construction (`plugins.rs:160-162`
  passes only the mode today) and the crate gains `hmac`/`sha2`, both
  already in the workspace;
- it is new server-visible metadata (that two nodes share a computer, which
  the server can already guess from D's local leg-B source address), so it
  needs kayg's yes and a line in `untrusted-server.md` §3 (D491).

### 7.5 Same names

D usually has the same name as the server's computer. Since every open goes
by id (§7.1) and K1 is not listed, two equal names never collide. A test
opens a terminal on D whose name equals the server's host name and expects
D's id in the window, not `noAccess`.

### 7.6 Rollback and a root K1

§5.4: a root system server never starts while the machine-wide agent is
installed, enabled or active, or its data folder exists, whether it is
started by `migrate-rollback` or by hand.

### 7.7 D offline or missing

D offline is any device offline: #893's "Can't reach {device} privately.
Still trying." K1 is never a fallback.

### 7.8 Old shells

§5.2: ended at migration, never adopted.

### 7.9 U12

When U12 lands (#895), D refuses unsigned opens like every device. Nothing
here is special to D.

## 8. Performance and resource budget

The change adds one process on the server's computer (D) and removes the
terminal work from K1.

| Item | Budget | Plan |
|---|---|---|
| D idle RSS | under 15 MB (D41) | Measure on the std perf VM with the server and D on one VM: idle 10 min, then with 1, 3 and 6 quiet terminals. Unmeasured estimate until SD6: about 4 MiB for the agent and about 6 MiB for the mesh engine, plus the browser peers and the leg-B client. Report the baseline and the top consumers, not a delta only. |
| K1 RSS after the cut | lower than base | Same run, K1 before (#893 base) and after. It no longer holds terminal queues or desktop frames. |
| D idle CPU and wakeups | 0 timers firing per second beyond the mesh keepalive | `perf stat` and wakeups/s over 10 min idle, D and K1 separately. |
| Keystroke echo on the server's computer | p50/p99 reported against today's K1 path on the base commit | Browser on the perf client, through the relay, leg B over the local address, to D. The base is the old `/v1/ws` path to root K1. The extra hop is one local leg B; the result goes on #901 with both numbers. |
| Terminal open time | reported | Lease to first byte, 20 runs, D vs base K1. |
| Disk | one more binary copy | D keeps its own binary at `/var/lib/infraternal/bin/infraternal` and its A/B slots, as on any device; the server's release copy is separate. Reported in bytes. |

If D's RSS goes over budget, the top consumers decide the fix (mesh engine
buffers first). If the echo p99 regresses past the base, the result goes to
the owner with the numbers before any change to the path.

## 9. Interplay with JSRV-UNPRIV (#892)

This paper follows #892's GREEN r7 plan and its morning-question defaults. It
changes none of them.

- **Morning question 2, default (a)** ("root features fail closed now, with
  'install the infraternal agent on this device'"): this paper is what that
  sentence points to. The wording in the product follows §6 ("Set up {name}"
  and the command), which says the same thing in TASTE's terms. If kayg picks
  (b) (the server stays root until T6), §4.3 and §6.3 apply until #892 lands:
  `up` refuses beside root K1, and the server's computer has no terminals.
- **Depends on #892 slices:** H (K1 unprivileged, explicit `--state`, no
  `/run/infraternal`), K (the hardened units), L (migration). The real-root
  VM proof (M) gains this paper's rows (§10.3).
- **Additions to #892 slice L, carried by SD4:** the migration ends K1's
  old shells, bounded, with no database write (§5.2), and nothing starts a
  root server while D is installed (§5.4).
- **Raised on #892, not designed here:** an unprivileged K1 can't bind the
  relay's UDP 443 (§4.2).
- **Layout:** D uses only the agent's paths under `/var/lib/infraternal`
  (root 0711 base, #892 r2). It never touches `server/`, `releases/`, `tls/`
  or the migration journal.
- **Binary:** D keeps the agent's own binary and A/B slots
  (`/var/lib/infraternal/bin/infraternal`). The server's helper owns
  `/usr/local/bin/infraternal` (#892 r3 F4); `up` accepts that link and
  never writes or removes it (§4.2). D and the server update separately.
- **`up` and #892's layout:** `shared_base` learns #892's entries, and `up`
  refuses during a migration (§4.2, SD3).
- **K1's other roles** (the relay, which can't bind UDP 443 without root, the mesh node without a network device,
  host facts, proxy, logs) stay #892's design. This paper adds nothing to
  them and depends only on K1 owning no `infraternal0` and no
  `/run/infraternal` state.

## 10. Tests

### 10.1 Web (bun, hd01 after grepping for cargo)

- `hosts()` has no `"embedded"` entry; opening by the server's host name with
  no matching device gives §6.2's state, never a K1 lease.
- A device named like the server's computer opens by id (§7.5).
- A saved K1 window: §6.2 state; with a same-computer device, one "Open on
  {device}" tap opens a new terminal on D's id and makes 0 attach calls.
- The root variant shows "until your server is updated" and no sheet, and
  so does a missing or failed facts answer.
- The sheet's command uses `window.location.host`; hosts with a space, a
  semicolon, a quote, a leading `-`, a label over 63 characters, an IPv6
  literal or a port of 0 or over 65535 show no command.
- The root flag is unknown until read, read again after a reconnect, and
  the row changes without a reload.
- Choosing a device for the server's computer shows the third row and
  hides the Devices reminder; removing that device brings both back.
- Window requests for `"embedded"` open and focus nothing.
- page-rules: the new strings contain no host, machine, check, verify,
  confirm or middle dot.

### 10.2 Rust (build-std through the runner)

- `up_inspect`: an unprivileged K1 (`--fd`, explicit `--state`, non-zero
  euid) is allowed; a root K1 still refuses, with §6.3's text when it is a
  server's child.
- `server init`: the `next` field and the printed lines.
- An unprivileged K1 creates no `infraternal0` and writes nothing under
  `/run/infraternal`, so `up` passes all of §4.2's checks on the server's
  computer. On build-std it runs the server as an ordinary user; the unit
  form is proved on the real-root VM (§10.3).
- `shared_base` accepts #892's exact entries and refuses each wrong owner
  or mode; `up` refuses while the migration journal exists or its lock is held; the CLI
  link to `releases/current/infraternal` is accepted, not journaled, and
  survives `up --uninstall`.
- §6.3's text for the running and for the stopped root server.
- `shared_base` accepts a root 0600 `.unpriv-migration.lock` left by a
  finished migration; `up` refuses when the journal exists or the lock is
  held.
- SD4: the `k1_shims_ended` phase with a kill-and-resume test on each side;
  a shim whose pid was reused before the `pidfd` opened is skipped; the
  startup guard's predicate (root and system data only; a user-scope root
  dev server with other data is not stopped).
- #892 slice L (SD4): the migration ends K1's shims within the bound, even a
  shell that ignores hang-up and end (0 left under `/run/infraternal`); it
  writes no SQLite file; the unprivileged K1's first census closes the rows;
  a root server refuses to start with D installed, enabled or active, or
  with `/var/lib/infraternal/agent` present.

### 10.3 Real-root VM (compute KVM, through the Maintainer, with #892 M)

1. `server init --system`, sign in, approve a CLI as the first device.
2. `sudo infraternal up <address>` on the server VM; approve the link from
   the CLI device.
3. As `infraternal-server`, try to read every file under D's key folders:
   all `EACCES`.
4. Open a terminal on D from a browser with an anchor (or the CLI's private
   path): it opens; `/v1/ws` is never used (the #893 URL-recording check).
5. Migration path: a root server with root K1 shells, then the #892
   migration: 0 K1 shims left, then `up` succeeds.
6. With D installed, try each way back to a root server: `migrate-rollback`
   and starting the old root unit by hand, for each of D installed,
   enabled, active, and only its data folder present. The root server
   never starts; the journal names the reason.

### 10.4 Perf (std, through the runner)

§8's rows. Screenshots of §6.2 and §6.4 from a production mock build at
393 px and desktop, attached to #901.

## 11. Slices

Each slice builds and passes alone. No cargo on hd01.

| # | Slice | Needs | Build host | Gate |
|---|---|---|---|---|
| SD1 | Web: drop `"embedded"` from `hosts()` and the name match, and from every terminal entry point (§7.1); open by id; `server()` with the three-state root flag; §6.2 strip variants, the setup sheet and the device choice; §6.4 row | #893 S7 | hd01 (TS only) | bun tests §10.1, tracer `tsc`, page-rules, `scripts/verify iterate` TS rows; mock-build screenshots on #901 |
| SD2 | Only if kayg picks morning question 4 (b): `sameComputerTag` (§7.4), `sameComputer` on the inventory entry, the `untrusted-server.md` §3 line; SD1 then reads it in place of the person's choice | kayg's answer | build-std | clippy `-D warnings -D pedantic`, the facts and inventory tests, `verify fast` |
| SD3 | CLI: `server init` next step; `shared_base` for #892's layout; the migration-journal refusal; the CLI link rule; §6.3 text in both places; the unprivileged-K1 allow test | #892 B and C (layout, accounts) | build-std | clippy, `up_install::`, `up_inspect::`, `up_uninstall::` and `server init` tests, `verify fast` |
| SD4 | #892 slice L additions: the `k1_shims_ended` phase; the guard in `migrate-rollback` and in root server startup | #892 L | build-std, then the real-root VM | `unpriv_migrate::` and server startup tests (§10.2), kill-and-resume around the new phase |
| SD5 | Real-root VM proof §10.3 | SD1 to SD4, #892 M | compute KVM (Maintainer) | the VM log attached to #901 |
| SD6 | Perf §8 | SD5 | std perf VM (runner) | the numbers on #901, baseline and top consumers |
| SD7 | Docs §6.5 | SD1 to SD3 | hd01 | docs and sleeps diff rows, no-middle-dot |

SD1 needs no server change: the person's choice drives the third row, and
with no root flag it shows the root row (§6.2). SD3 needs #892's layout (B, C) to test against.
SD4 rides with #892 L.

## 12. Morning questions (#901 server's own device)

Tonight's design uses each default and fails closed.

1. **Should `server init` also set the computer up as a device?**
   - **(a) Default:** no. It prints the next step, and the web shows the
     setup row. The approver only exists after sign-in, so chaining would
     leave `server init` waiting on a person. Cost: one more command.
   - (b) `server init` offers to run `up` at the end and waits for the
     approval. Cost: a long-running, interactive `server init`, and a second
     failure point in the server install.
2. **Before #892 reaches a server, may the person use a per-user agent on
   the server's computer?**
   - **(a) Default:** no. The server's computer has no terminals until the
     server update. Matches "cut it now, accept the outage".
   - (b) Allow `infraternal up` as an ordinary account beside the root server
     (the coexistence rules already allow it, and browser peers need no
     root). Cost: terminals only as that account, a second install to retire
     later, and a path this paper hasn't tested.
3. **Shells root K1 started before the cut:**
   - **(a) Default:** the #892 migration ends them.
   - (b) D adopts them. Cost: shells opened on the server's authority become
     reachable on a private path.

4. **How does the app know which device is the server's computer?**
   - **(a) Default:** the person chooses it once in the app; the server
     learns nothing new. Cost: one extra tap after setup, per browser until
     settings are sealed and shared.
   - (b) A same-computer tag (§7.4): the new device and the server's own
     node each report a keyed tag of the computer's ID, and the app knows by
     itself. Cost: new metadata on the server (that two nodes share a
     computer), against "the server reads nothing" in spirit, though the
     server can already guess it from the local connection.

Questions this paper depends on and does not ask again: #892 morning
question 2 (embedded agent root features), #893 roster-only (web terminals
wait for #897), Q-U5DEV (device joins).
