<!-- Role: JU10d's design and prototype numbers for hosts without the node service ending the WireGuard tunnel in the infraternal agent (#801 Q6, D427, D432); it changes no decision. -->
# The infraternal agent ends the tunnel itself: design and numbers (JU10d, #801 Q6)

Job JU10d, 2026-12-08. Base `origin/dev` 20842c2d55.

kayg's answer to Q6 (2026-12-08): "i thought i was pretty clear about no backwards compat". When
the server path is deleted (D432 step 4, roadmap U11), no host keeps it. Three kinds of host have
no node service today and so still use the server path:

1. **The server's own host.** Its infraternal agent runs inside the server process
   (`contracts/node-service.md` §7), and the embedded node's mesh key sits in the server's state
   (`crates/infraternal-server/src/mesh_host_binding.rs`, formerly `embedded_mesh_state.rs`). D436 already says the server and the
   infraternal agent run as separate services under separate users.
2. **Rootless Linux hosts.** No root, so no TUN (`crates/plugins/mesh/src/node.rs:747-764`: "A
   rootless installation without mesh ownership has nothing to restore").
3. **macOS hosts without the root helper.** A root daemon and user mode with the helper both have
   a utun. "Any other rootless agent ... leaves the mesh node out"
   (`crates/infraternal-agent/src/plugins.rs:300-340`).

Each must end the encrypted tunnel in the infraternal agent, in userspace, before U10.

## Design in one paragraph

Keep the one GotaTun device the mesh node already runs inside the infraternal agent, and give it
a **packet endpoint** next to the TUN: decrypted packets for the agent's own service port go to an
in-process handler, and replies come back through a channel. A host with no TUN runs the same
device with only the in-process endpoint. A root host uses both: the agent's own traffic skips the
TUN, and everything else goes to the TUN as today. The rest of the mesh node stays the same and is
shared: relay links, direct candidates, handshake admission, the queue bound, the post-quantum
preshared key and (with U5) the roster checks. The prototype measured three shapes. The in-process
endpoint costs **about half the node CPU per GB** of the TUN path and has the same keystroke
latency or better.

## 1. Which process holds the WireGuard key, and where

| Host | Process | Key file | Directory |
|---|---|---|---|
| Linux root (unchanged) | infraternal agent (root) | `mesh-private-key`, 0600 | `/var/lib/infraternal`, 0700 |
| Linux rootless (new) | infraternal agent, running as the person | `mesh-private-key`, 0600 | `$XDG_STATE_HOME/infraternal`, else `~/.local/state/infraternal`, 0700 (D395, `crates/infraternal/src/install_paths.rs`) |
| macOS root or user mode with helper (unchanged) | infraternal agent | `mesh-wireguard.key`, 0600 (`crates/plugins/mesh/src/macos_key.rs`) | state directory, 0700 |
| macOS without helper (new) | infraternal agent from the person's LaunchAgent | `mesh-wireguard.key`, 0600 | `~/Library/Application Support/infraternal`, 0700 |
| The server's own host (changed) | the host's own infraternal agent service (D436), never the server process | as the matching row above | its own state directory, not the server's |

- The node store already writes and checks the key at 0600 (`crates/plugins/mesh/src/node_state.rs:263-273`,
  `:675`). A rootless agent uses the same store in its user folder: no new key format.
- The composite identity key (D449 roster `identity_key`, ML-DSA-65 + Ed25519) sits beside it under
  the same rule. The WireGuard key never leaves the process. It never appears in JSON state, argv,
  logs or the CLI, as the macOS key module already requires.
- Who else can read it: a rootless key is readable by any process running as that person, and by
  root. That is the same boundary as the person's shell, which the agent serves anyway. A keychain
  is not better here: the macOS module records why an ACL that trusts a code identity was given up
  (#265).
- **The server's own host:** the embedded node in the server process must stop ending terminal
  traffic. Its key can stay for coordinator roles (relay, roster keeper), but it never decrypts a
  session. Terminals on that machine go to its own agent service, as on every other host (D436).
  Until that agent service exists, the server's host has no terminals after U11.

## 2. How the relay and the clients reach it

- **Outbound only.** The agent keeps one QUIC connection to each relay it uses
  (`crates/plugins/relay/src/client.rs`) and asks for pair links by opaque token (D402 Q8). A
  rootless agent needs no listening port, no root and no inbound firewall rule. NAT is not a
  problem, because the connection is outbound.
- **Direct path.** An ordinary UDP socket on an unprivileged port is enough for the candidate
  walks and hole punching (`relay_path.rs`, `candidate_walks.rs`). Nothing there needs root. On
  macOS a LaunchAgent needs the Local Network permission for LAN candidates (#576); without it, the
  pair stays on the relay.
- **Browser tab and extension.** Browser WebSocket → `/v1/mesh/browser-relay` → relay → QUIC
  DATAGRAM on the agent's relay connection. The relay forwards ciphertext only
  (`crates/plugins/relay/src/relay.rs`). On the agent side it is one more peer in the same device
  (as `crates/infraternal-agent/src/browser_session.rs` already plans).
- **Native clients and other hosts** (U8): mesh peers like any other, by relay or direct.
- **What the in-process endpoint accepts.** Only packets to the agent's own mesh address and its
  service port(s): the terminal mux on 51821, and later the files and logs services. It drops
  everything else. Without a TUN there is no IP forwarding, no subnet routes, no exit node and no
  mesh DNS on that host. A rootless host offers infraternal's own services only. Plain mesh SSH to
  `sshd` and other ports need the node service. Its own shell cannot reach other mesh peers through
  the mesh, which is the honest limit of having no privilege.

### Finding: the tunnel needs a reliable stream inside it

The browser peer framing (`crates/infraternal-browser-peer/src/lib.rs`) is UDP with an in-order
reassembler. It resets on a gap, and nothing retransmits. The relay leg is QUIC DATAGRAM, so
packets can be lost. The direct path is the open internet. One lost segment loses a whole
leg-A frame, and a lost `Output` frame corrupts the screen. This is not new to the agent: **U6 has
the same gap today.** The terminal stream inside the tunnel needs retransmission and flow control.
The node service's TCP port 7445 cannot exist on a host without a TUN either, unless we add a
userspace TCP/IP stack. So the same in-tunnel stream should carry every client (browser,
extension, native) to every host. Choosing that transport is a foundational choice (question A
below).

## 3. Roster checks it needs (U5, U12)

The in-process endpoint applies the same rules as the TUN node. They are listed here because a
rootless host has no other guard (no kernel filter):

Items 1–3 below are reconciled after review (REVIEW-U on #801). The admission rules for
browser-tab keys are a **proposal for the U5/U12 slices, not a decision**.

1. **Enrolled peers only from the roster.** An enrolled machine or device is installed as a peer
   only when its WireGuard key equals the `wireguard_key` of its record in the latest verified
   D449 roster (`crates/infraternal-roster/src/record.rs:169`). A coordinator snapshot that names
   another key is refused. The roster is persisted with `PinStore` before use, in the agent's
   0700 folder.
2. **Browser-tab keys only from a device-signed statement.** A browser tab's per-tab WireGuard key
   is ephemeral and is never in the roster, so rule 1 cannot admit it. It is admitted **only**
   when the person's enrolled device key (D437), verified against the roster, signs a statement
   that binds `(browser_wg_pubkey, target_host_id, session or scope, expiry)`. The coordinator's
   lease carries that statement but never authorises a key by itself: a lease whose `browser_wg`
   differs from the signed one is refused. Today `crates/infraternal-browser-peer/src/pq.rs`
   proves only the node to the browser, not the browser to the node, so without this binding a
   hostile server could put its own key in the lease, forward the person's signature, end the
   tunnel itself and read the terminal.
3. **Post-quantum preshared key bound to identities.** The ML-KEM-1024 exchange (`pq.rs`) runs
   before the first handshake. The agent proves its roster `identity_key` (`NodeProver`). The
   client side is checked by rule 1 (device or host with its own roster identity) or rule 2
   (browser tab). No PSK means no tunnel, as on the browser today.
4. **Every open is signed by the person's device** (Q3, D437, U12). The agent checks the
   signature against the device key in the roster and the admin-signed rule set (Q4, U13). For a
   browser tab, this is the same signature as rule 2, so the open and the tab key cannot be
   separated. The permit publisher alone cannot admit anyone.
5. **The record's install mode.** A rootless record is `InstallMode::User` with `execution_uid`.
   The agent opens shells only as that account. It already refuses other logins
   (`crates/infraternal-agent/src/daemon.rs:515-640`). Clients read the mode to show which services
   exist on that host.
6. **Revocation.** A roster generation that removes the device, the person or the machine drops
   the peer, its PSK and its live attachments at once (`BrowserSessionAuthority` `revoked` watch).
   Queued revocations apply before any input after a reconnect (as `browser_session.rs` already
   requires).

Measured cost: the roster lookup is a hash-map read and a key compare per connection, with no
signature (`RosterState::authorizes`). The per-open composite signature check is U12's to measure.

## 4. macOS

- A root daemon and user mode with the helper keep their utun. They gain the in-process endpoint
  for the agent's own traffic, as root Linux does.
- **Without the helper**, the device runs with only the in-process endpoint, the same code as
  rootless Linux. It runs from the person's LaunchAgent, so terminals exist only while that person
  is logged in. That is the limit of having no privilege. The key is a 0600 file in
  `~/Library/Application Support/infraternal`.
- Earlier measurements for the send path still apply. A wildcard UDP socket on macOS pays about
  14 µs a datagram for the route and policy lookup, and a connected socket pays 1.9 µs (J744). The
  relay QUIC connection is already connected. Direct-path sockets should connect per peer as J744
  found.
- Proof needs the Mac VMs on std (mac01/mac02-std), from the person's account with no helper
  registered. This job did not run it (section 6).

## 5. What it costs: prototype numbers

Harness: `research/agent-tunnel/bench` (standalone crate, the workspace's GotaTun pin `e9fc584`,
ring backend). One client (a bare `Tunn` on a blocking socket, the browser peer's framing: IPv4/UDP
to 51821, 1 KiB segments) talks to one node over loopback, inside `unshare -Urn`. Node on CPUs
1-4, client on CPU 5. perf02-backup01 (Ryzen 7 3700X, 6 vCPU, idle, `infraternal-perf.lock` held).
Node modes:

- **tun**: today's node shape. GotaTun device → kernel TUN → kernel UDP socket answers.
- **device**: the proposal. The same GotaTun device, with an in-process endpoint and no TUN.
- **tunn**: one bare `Tunn` per link on one thread (the browser peer's shape, on the node).

Keystroke echo round trip (client → node → client, µs; two runs each):

| Mode | back-to-back p50 / p99 | paced 5 ms p50 / p99 / p99.9 |
|---|---|---|
| tun (4 engine threads) | 27.4 / 36.7 · 26.1 / 35.4 | 36.8 / 73.2 / 109 · 41.4 / 59.7 / 77 |
| device (4 engine threads) | 21.2 / 48.0 · 23.6 / 29.7 | 40.2 / 95.1 / 120 · 31.7 / 50.6 / 68 |
| device (1 engine thread) | 16.0 / 18.4 | 22.0 / 37.0 / 50 |
| tun (1 engine thread) | 27.9 / 36.3 | 35.9 / 57.2 / 92 |
| tunn (1 thread) | 8.4 / 25.0 · 8.2 / 8.5 | 14.1 / 26.9 / 41 · 13.1 / 22.6 / 28 |

Bulk, 1 KiB segments, ack-clocked windows of 16 and 64 (node CPU seconds per GB delivered; 0 %
loss in every row):

| Mode | w=16 | w=64 | delivered Mbit/s (w=64) |
|---|---|---|---|
| tun (4 threads) | 8.26 · 8.07 | 7.19 · 6.81 | 1484 · 1543 |
| device (4 threads) | 4.39 · 4.23 | 4.07 · 3.99 | 2206 · 2375 |
| device (1 thread) | 3.69 | 3.04 | 2584 |
| tunn (1 thread) | 2.76 · 2.73 | 2.39 · 2.41 | 2330 · 2373 |

The client tops out at about 2.4–2.6 Gbit/s on one core. The device and tunn rows are therefore
client-bound, so read the CPU column rather than the rate.

Memory:

| | measured |
|---|---|
| One established tunnel (session keys, index, timers) | 4.6–4.8 KB per side (1,000 and 10,000 pairs) |
| Device, fixed (runtime, pools, sockets), 1 peer | 1.2 MB over the process |
| Device, per configured peer | ≈2.6 KB (10,000 peers: 27.1 MB) |
| Idle node process RSS after the runs | tun 7.7–8.5 MB, device 6.0–7.1 MB, tunn 3.7 MB |

What the numbers say:

- **Per session, ending the tunnel in userspace costs about 5 KB** in any shape. The fixed cost is
  the engine the agent already runs. For a host that has no mesh node today, the new fixed cost is
  about 1–2 MB RSS and a few threads.
- **Keystroke latency is no worse than the TUN node.** Every shape is tens of µs, and a real round
  trip is milliseconds of network. The in-process endpoint skips the TUN write, the kernel stack and
  a socket wake.
- **Node CPU per byte roughly halves** (8 → 4 s/GB). The bare per-link `Tunn` is cheaper still
  (2.4 s/GB, 13 µs). But it would be a second WireGuard stack in the agent, without relay paths,
  admission, the queue bound and candidate walks. `browser_session.rs` already rejects that ("rather
  than adding a second WireGuard stack"). The gap is the multi-thread engine's wake-ups: the device
  with one engine thread comes within 9 µs of it. **Follow-up for the build slice:** measure the
  engine's thread count for hosts whose only peers are clients (a measured win that passes the keep
  rule is adopted, owner 2026-11-29).

Limits of this prototype: loopback on one VM, so no network RTT, loss or relay. UDP segments, not
TCP through a TUN, so the product's TUN GSO/GRO path (which helps bulk TCP) is not exercised. The
tun row's kernel softirq time may be charged partly outside the process, so its CPU is a lower
bound and the saving is at least this large. No reliable stream (see the finding). Raw output is
attached to #801 (`perf02-run1.txt`, `perf02-run2.txt`).

## 6. Slices, in order

| # | Slice | Depends | Gate |
|---|---|---|---|
| T1 | **Packet endpoint in the mesh node.** One seam between the GotaTun device and its packet I/O: TUN, in-process, or both. A root host delivers the agent's own service port in-process; everything else goes to the TUN as today. | none | mesh tests green; this bench's tun vs device rows rerun on the product code (perf VM) |
| T2 ⚑ | **Reliable stream inside the tunnel** (question A), shared by the browser peer, extension, native clients and every host. Also closes U6's loss gap. | question A | loss and reorder injection (netem) on a relay and a direct path: no frame lost; keystroke p99 under 1 % loss |
| T3 | **Mesh node with no TUN.** Linux rootless and macOS without the helper start the device with only the in-process endpoint. Key and identity in the user's 0700 folder at 0600. No routes, subnets, exit or DNS. Relay plus unprivileged direct UDP. | T1 | real rootless install on a build host joins the test server's mesh; restart keeps the key; a file-mode test |
| T4 | **Terminal service on the endpoint.** Join `BrowserSessionAuthority` (J1527) and the person-signed open (U12); `writer_id` / `acked_cursor` resume. | T2, T3, U12 | real CLI and browser against a rootless host: open, type, resize, reattach, revoke; break-it: a hostile coordinator swaps `browser_wg` in the lease and replays a valid open signature, and the infraternal agent refuses the tunnel |
| T5 | **Roster gate in the endpoint** (U5 applied to it): peers and PSK only from the roster, revocation drops at once. | T3, U5 | break-it: a coordinator snapshot with a foreign key is refused on a rootless host; a lease whose `browser_wg` is not the one the device signed is refused |
| T6 | **The server's own host** (D436): a separate infraternal agent service for the server's machine; the embedded node never ends terminal traffic. | T3 | the U2 canary: no plaintext in the server process for a terminal on its own host |
| T7 | **macOS without helper** on mac01/02-std: LaunchAgent, Local Network prompt, connected sockets. | T3, T4 | real Mac VM account with no helper: open, type, sleep and wake |
| T8 | **Canary and counter**: U2 green for each kind of host; U1 shows zero server-path opens. | T4–T7 | U2 harness |

**U10 must wait for:** T1–T8 (so every kind of host has a path that is not the server), U5
(roster), U6 (browser on by default, which also needs T2), U12 (person-signed opens), and the
week of zero fallbacks that U10 already lists.

## 7. Questions for kayg

**A (foundational: transport). What carries a reliable terminal stream inside the tunnel?**

- *What:* inside the WireGuard tunnel, the browser peer sends UDP segments that are never resent.
  The relay leg drops packets (QUIC DATAGRAMs) and so does the internet. A lost segment loses a
  terminal frame.
- *Why now:* hosts without a TUN cannot run the node service's TCP port either. One in-tunnel
  stream for every client and every host removes that port and its TLS provider question (Q8 c).
- *Options:* (a) a small retransmission and flow-control layer of our own on the existing segment
  framing, in `infraternal-browser-peer` so WASM and the agent share it. That is the least code and
  the least overhead. The risk is congestion control we have to get right. (b) A userspace TCP/IP
  stack in the agent and in WASM, which keeps "a real IP stack". It is a new dependency in both
  places and the most memory per session. (c) QUIC over tunnel datagrams with the QUIC library we
  already ship. Congestion control is proven, but it encrypts twice, and its TLS brings back the
  D434/D457 provider question inside the tunnel.
- *Recommendation:* let T2 **measure (a) vs (c)**: keystroke p99 and goodput under 0–3 % loss, memory
  per session, WASM size. (b) costs the most memory per session for nothing the other two lack.

**B. A rootless host has no subnet routes, exit node, mesh DNS or plain mesh SSH.** Without a TUN
the host can serve infraternal's own services only, and its shell cannot reach other mesh
machines. The recommendation is to accept that, show it on the host's page ("this host runs
without root: infraternal services only"), and offer the root upgrade (D376) for the rest.
