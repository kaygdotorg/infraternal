# Architecture

This page gives an overview. `DECISIONS.md` records the decisions (numbers in
brackets). The contracts in `contracts/` are written before S1 code starts.

```
 phone / laptop ──leg A──▶ infraternal server ──leg B──▶ infraternal agent ──leg C──▶ PTY / engines
   browser, PWA,             identity, roles,              one per host              local, or SSH
   CLI, MCP                  audit, state, API,            (rootful or rootless)     on the LAN
                             routing, SQLite
                             └─ embedded agent (subprocess, `agent --fd <descriptor>`)
```

- **Leg A** (browser ↔ server): WebSocket [63]. This is where most latency and
  jitter come from: mobile networks, roaming, sleep. Streams have sequence
  numbers, so they resume without loss [11]. Predictive echo hides the round
  trip.
- **Leg B** (server ↔ agent): QUIC with a TCP/TLS fallback. Both ends are our
  code. KCP is added only if a benchmark justifies it [11]. Where both are
  blocked, the same mutual TLS runs inside a WebSocket on the server's public
  HTTPS origin (`/remote/agent`), so a reverse proxy only carries leg-B
  ciphertext (#559).
- **Leg C** (agent ↔ host): a local PTY or engine socket, or SSH to devices that
  have no agent [13].

## Mesh data plane

Hosts join one WireGuard mesh [163]. Every node runs the userspace GotaTun
engine from our fork, inside the infraternal agent: on a TUN link on Linux, on
a utun on macOS, and in the Network Extension on iOS [169, 346]. GotaTun is the
only engine. The kernel WireGuard fallback was removed (owner, 2026-12-05,
#260); a node that ran it moves to GotaTun at update with the same mesh key.
The engine enforces access rules on the TUN edge; nftables or iptables-nft is
an optional kernel guard for what only the kernel sees [384].

## Processes on a host

```
init (systemd / openrc / runit / s6 / fallback)
 └─ infraternal agent            upgrades in lockstep, A/B slots [17]
     └─ session shim (one per PTY)  rarely changes; keeps sessions across agent upgrades [13]
         └─ $SHELL
```

On Linux, the system server always keeps its state in the private `server/`
child of `/var/lib/infraternal`, owned by its own account [395, 436].
The shared base retains the infraternal agent's install paths and traversal.
The systemd start job owns migration and verifies the new server before it
retires the recorded originals. [Server CLI and recovery](CLI.md)

The system server runs without root, split across accounts [436]:

```
systemd (root)
 ├─ sockets: https, remote-tcp, remote-udp, relay-udp ──passed to──▶ infraternal-server
 ├─ infraternal-server.service      account infraternal-server, no capabilities,
 │   │                              writes only /var/lib/infraternal/server
 │   └─ embedded infraternal agent  same account; gets the relay socket, opens no
 │                                  shells as other people and runs no proxy
 ├─ infraternal-web.service         account infraternal-web, writes nothing; serves
 │                                  root's releases/<version>/web over a local socket
 └─ root oneshots                   release helper (installs verified releases),
                                    HTTPS file copy
```

The server never changes the program it runs: it asks root's helper, which
checks the release signature before anything lands in root's `releases/`
folder. Going back to an older release and changing the channel are root's
commands only, so a server someone has broken into cannot pick an older
release for itself. The web app's files reach the browser through the server,
which forwards file requests to `infraternal-web` over a pool of local
connections. Ports are bound by systemd and handed over, so the server keeps
each client's real address and a warm restart keeps the same sockets.
[Deploying the system server](operations/deploy.md#the-system-server-on-its-own-account-d436)

## Plugin anatomy [15][16]

| Part   | Language   | Does |
|--------|------------|------|
| agent  | Rust crate | the work: PTY, engine calls, metrics |
| server | Rust crate | permissions, persistence, routing, audit |
| ui     | TypeScript | views inside the shell (tree, tabs, palette) |

You define each action once (schema, permission, handler). The API, CLI, MCP
and UI adapters come from that definition.

## Repo layout

```
crates/        server, db (SQLite access, D379), agent, shim, protocol, plugin-api, plugins/*
apps/tracer    the product UI (TypeScript); its build is the `web/` folder the server serves (`--web-root`), and it holds the browser tests
apps/release-signer  the release signing service
apps/website   the infraternal.com Pages Function for signed release downloads (D401)
docs/user      user docs, published at /docs and shown in the app's Docs view (D317)
packages/protocol  the browser side of the wire protocol: codec and stream decoder (TypeScript)
packages/ui    shared tokens and components (vendored from calternal until @kayg/ui exists)
contracts/     protocol, plugin and action specs (written before code)
scripts/       verify (quick | iterate | fast | nightly | integration | browser | latency | bench), release/ (build, publish and deploy)
```

The standalone website and docs are built by `apps/tracer/site-build.ts`.
Community is the full product for one person and small teams of up to six,
with unlimited hosts and tags. Enterprise adds control, proof and continuity
for organisations (D429).
