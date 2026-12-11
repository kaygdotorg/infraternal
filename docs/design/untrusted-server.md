# The untrusted server: threat model (U3)

**Job:** JU3 · **Issue:** #801 · **Decision:** D491 (supersedes D8, D246 and the
D416 trust line) · **Status:** the record of what the server may and may not do.
Nothing here is built by this note.
**Sources:** the JUNT inventory, roadmap and questions on #801 (comments 1–3,
read at `origin/dev` 20842c2d55), and the owner's answers to Q1–Q8
(2026-12-08), recorded in D491. D427 and D432 already said "the server should
see nothing". D491 makes that the rule every job follows.

## 1. The model in one paragraph

The server (the coordinator role, D416) is trusted for **availability**: to
stay up, to pass messages, to relay ciphertext, and to hold the metadata in
§3. It is **untrusted for content and for authority**. It must not be able to
read any terminal, screen or stored user data, and it must not be able to
admit a person, a device or a machine, or widen a rule. A hostile operator
with root on the server's machine is the attacker. What they can still do is
deny service (withhold a rule, drop a relay, refuse a sign-in) and observe the
metadata in §3. They cannot do more.

## 2. The attacker

- **Has:** root on the server machine, its SQLite database, its memory, its
  logs, every key file the server holds, and control of the JavaScript it
  serves.
- **Wants:** read a terminal or screen, read stored data (canvas, Secrets,
  names, recordings), get into a shell as someone else, add a device or
  machine, or change who may reach what.
- **Out of scope:** a compromised node or client device (it sees its own
  content by design), and denial of service by the server.

## 3. What the server may see (metadata)

The server necessarily sees this list (inventory section D). This is the
whole list. Anything not on it counts as content.

| Metadata | Why the server sees it | Minimising (Q7: starts now) |
|---|---|---|
| Who signs in, from which IP and when; the device list | it runs sign-in | none planned |
| Which person opens a terminal or screen on which host, and when; session start and end (`terminal_sessions`, `host_activity`) | it relays and, until U12, issues permits | coarser session times |
| Mesh candidates: public and LAN IPs, NAT type (`mesh_direct_candidates`, `mesh_reflexive_history`) | it introduces peers | none planned |
| Relay traffic volume and timing (keystroke timing is visible on a relayed tunnel) | it relays ciphertext | relay padding |
| "Session X ended at T" push events (D475) | it delivers push | none planned |
| Roster contents: machine keys and IDs | it stores and serves the roster | encrypted machine names |
| Who may reach what, while rules are signed but not encrypted | nodes fetch rules through it | follows from U13 |

Q7: "Minimise now too". Each minimising step is measured against latency
before it ships, because latency comes first. Padding in particular costs
latency. The detailed list (file and line, retention) and the minimising
designs with their measured cost belong to job JU7, in
`docs/design/server-metadata.md`. This note does not repeat them.

## 4. What the server must never see or decide

**Never see (content):**
- terminal output, input (keys, paste), query replies and snapshots;
- screen pixels, screen input, window titles and app names;
- stored user data: canvas layouts and views, session names and targets,
  Secrets, recordings, names and notes it does not route on, feedback reports;
- any key that decrypts these: the account key (DEK), device keys, WireGuard
  private keys, the passkey PRF output, sudo passwords.

**Never decide (authority):**
- who may open or attach to a terminal: the person's device signs each open
  (Q3, D437), and the node checks it against the roster;
- which rules, tags, roles, publish and proxy assignments are in force: the
  editing admin's device signs them silently, and nodes refuse unsigned ones
  (Q4);
- which machines and devices exist: the passkey-signed roster (D449) is the
  authority, and every peer checks keys against it;
- which code a verified client runs: the extension checks the served web app
  against the signed release manifest and a public release log (Q2).

## 5. Every path and its slice

Slice numbers are the #801 roadmap (U1–U22). "Keep" means the path already
meets D491. Evidence for each row is in inventory comment 1 on #801.

### 5.1 Traffic

| Path | Today | Target | Slice |
|---|---|---|---|
| Terminal output and snapshots | plaintext through `/v1/ws` | end to end between client and infraternal agent | U4, U6, U7, U8; server path off U10, deleted U11 |
| Terminal input | plaintext, and unacknowledged input is kept in server memory | resend-after-reattach moves to client and node | U6–U8, U11 |
| Query replies, resize, notices | plaintext; the server filters query replies | inside the tunnel | U6–U8, U11 |
| Remote hosts (leg B) | frames relayed in plaintext | inside the tunnel | U6–U8, U11 |
| Direct lane | off in every build (waits for D434) | on, post-quantum | U4 (Q8 for iOS) |
| Browser WASM mesh peer | developer switch, routes unmounted, silent fallback | default on, roster-pinned; counted fallback only until U10/U11 removes the server path | U6 |
| Browser extension tunnel | not built | the extension holds the WireGuard key | U7 |
| Native clients (macOS, iOS) | `/v1/ws` through `infraternal-client-ffi` | node service or mesh | U8 (Q8) |
| Fallback counter and server-path label (D432 steps 1–2) | not found | local counter, honest label | U1 |
| Screen sharing: pixels | plaintext, ~1 s frame cache on the server | node encodes, viewer decodes, no server cache; `VideoChunk` inside the tunnel (`contracts/private-screen.md`) | U9 (Q5) |
| Screen sharing: input | plaintext, typed characters one by one | inside the tunnel, control link only (`contracts/private-screen.md` §7) | U9 |
| Window list, titles, app names | plaintext | inside the tunnel, on a signed list link (`contracts/private-screen.md` §5) | U9 |
| VNC, server Browser kind, files, clipboard, port forwarding | not built | born end to end | review rule (§8) |
| Publish | TLS ends on the publishing machine, but the server picks the machine | admin-signed assignment | U13 |
| Credential proxy | vault key on the proxy machine, but the server picks machine and scopes | admin-signed assignment and scopes | U13 |
| Mesh relay | ciphertext only | — | keep |
| Mesh SSH sessions | content not seen; the server is the SSH CA | roster keys plus signed rules, no CA | U14 |
| "Command finished" push (D475) | fixed word plus random id | — | keep |
| Predictive echo | browser only | stays client-side | keep |
| Node-to-node mesh PSK (D434 ML-KEM-1024) | found only in the browser peer | confirm on #755 | U4 |

### 5.2 Data at rest

| Item | Today | Target | Slice |
|---|---|---|---|
| Account key (DEK) wraps | E2EE; the server can delete or replay a wrap | `key_id` and version in the associated data; signed wrap list | U16 |
| D151 device-key wraps | not built | built; known devices unlock silently | U16 |
| Canvas: layouts, views, session names, targets, theme | plaintext; the server runs the reducer | E2EE Workspaces (D418), reducer on clients (D485) | U17 |
| E2EE Workspaces store | built, not wired | wired in, canvas migrated, no compat path | U17 |
| Secrets vault items | E2EE envelope, no production client | real client, per-device `min_generation` | U18 |
| Credential-proxy vault | node-local key, no rollback protection | high-water generation on the node | U18 |
| Rules, tags, login rules, routes | plaintext, the server can change them | admin-signed | U13 |
| Host names, rule notes, preferences | plaintext | E2EE where the server does not route on them | U19 |
| Audit logs | plaintext, editable without trace | node-signed hash chain the server stores but cannot rewrite | U20 |
| Recordings | not built | encrypted on the node to the chosen viewers | U21 |
| Background pictures | browser only | sync (D433) uses the account key | with D433 sync |
| Feedback reports (D453) | not merged; designed as plaintext | encrypted to the owner's account key | review rule (§8) |
| Server SSH key (D183) | envelope table, unused in production | removed; host setup runs on the person's device (D416) | U15 |

### 5.3 Keys and authority

| Key or power | What a hostile operator can do today | Target | Slice |
|---|---|---|---|
| Deployment CA (D168), unlocked on the server | admit hosts and devices, pose as server or relay, mint grant keys, issue SSH certificates | deleted (D449 cutover) | U14 |
| Grant key | sign a permit for anyone, anywhere | availability only after U12: a permit can refuse but never admit; every open needs the person's device signature (Q3, `contracts/signed-open.md`) | U12 |
| D449 roster | built, checked by no peer | every peer checks keys against it | U5 |
| Permit publisher in the server process | same as the grant key for up to 24 h | availability only after U12: it publishes availability data, and the device checks a signed statement (`contracts/signed-open.md`) | U12 |
| Roster keeper key | order changes, spend setup-key uses; cannot add a machine | — | keep (availability only) |
| Mesh peer keys, endpoints, rules pushed by the coordinator | swap a peer's WireGuard key (man in the middle), add peers, change rules | keys must match the roster; rules admin-signed | U5, U13 |
| Mesh SSH CA and login policy (D235) | log in as anyone, pose as a host | roster device keys plus signed rules | U14 |
| Leg-B TLS leaf, relay leaf, server SSH identity | pose as server or relay | — | keep (sees ciphertext only once traffic is end to end) |
| Embedded node mesh key (the node inside the server process) | end terminal tunnels for the server's own host, so a server compromise reads those terminals | kept only for coordinator roles (relay, roster keeper); never ends terminal or screen traffic. Terminals on the server's own host move to a separate infraternal agent service (D436) | before U10/U11 (§7) |
| Web app JavaScript | serve a page that steals keys or typed text | extension verifies the served bundle (§6) | U22 |
| Host install commands | run anything at install time | generated on the person's device (D416) | U15 |
| Root upgrade password sealed to a server-delivered key | possibly read the sudo password | sealed to the roster-pinned host key | U15 |
| Sessions, passkey checks, API keys (bearer tokens) | act as any user for server-side actions | — | keep, once those actions reach no content or authority |

## 6. Web client integrity (Q2)

Each server keeps serving its own copy of the signed web app. That keeps
passkeys simple, because the passkey belongs to the server's own origin. The
browser extension hashes the bundle the server serves, compares it with the
signed release manifest and a public release log, and shows **verified** or a
**stop**. A plain tab shows no note.

What this means for the model: the extension and the native apps are the
clients the model fully protects. A plain tab is protected against a passive
server, but not against a server that serves different JavaScript. This is a
known limit of the owner's choice, written down here so no job claims more.

## 7. No fallback, no exemption (Q6)

There is no exemption and no opt-in "server can see this" mode. Hosts that
have no node service (the server's own host, rootless hosts, macOS hosts) must
end the tunnel themselves before U10 turns the server path off. The likely
shape is inside the infraternal agent, in userspace, as the browser peer
does. That work is a prerequisite for U10. It does not add a compat path.
On the server's own host, the tunnel ends in that host's separate infraternal
agent service (D436), never in the node embedded in the server process (§5.3).

## 8. Review rule: every new surface is born end to end

This is a process rule for reviewers that enforces D491 (Q1). It is not part
of the owner's answers recorded in D491.

Every new surface (VNC, files, clipboard, the server Browser kind, feedback,
push, and anything later) must carry its content end to end from its first
commit, and must pass the U2 blindness canary before it merges. A reviewer
refuses a change that:
- relays or stores content the server can read;
- lets the server choose who gets access, or which rules apply, without a
  device or admin signature;
- adds a server-side cache, buffer or log of content "for now".

## 9. Cost and measurement

Performance comes first, so every slice states its latency, CPU and memory
cost and measures it:
- **Q3, device-signed opens:** one composite signature check per open on the
  node. The roster bench suggests well under 1 ms. U12 measures it.
- **Q4, signed rules:** no extra tap. U13 measures the edit latency.
- **Q5, screen sharing transport:** U9 measures the tunnel against WebRTC on
  the Mac VM (frame time, bit rate, p99 under loss) before anything is chosen.
- **Q7, minimising:** each step is measured against latency (JU7).
- **Q8, iOS direct lane:** a job measures AWS-LC built for iOS against
  mesh-only (GotaTun) before anything is chosen.

Q5 and Q8 are foundational choices. Jobs measure them and bring the numbers
to the owner. They do not decide.
