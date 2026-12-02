# Signed removals between peers, a modified client, and a server that sees nothing (design note)

**Job:** J1527 · **Issue:** #580 · **Status:** design for the owner, nothing built.
**Source:** D427 (new terminals run on last rules for at most 7 days while the
coordinator is out; listener on, mesh address only) and the owner's questions.

## 1. Can a peer that still reaches the server deny a removed device?

Yes, by design: **receivers enforce.** A node (or any mesh peer) decides for
itself whether to admit a connection. When the coordinator removes a device or
ends a sign-in it tells every node it can reach (`node.sign_in.end`, the mesh
peer revocation); each of those nodes refuses the device from then on. The
removed device cannot overrule that, because the check runs on the receiver,
not on the device. What a node does not know yet is a removal it has not heard
of. Section 2 closes that gap.

## 2. Signed removals spread from peer to peer

**Record.** `{ kind: sign_in | device | person, subject, seq, issued_at,
keep_until }` signed with the grant key, with the grant key certificate
attached once. `keep_until` is `issued_at` + 8 days (longer than any 7 day
pass, so a removal always outlives what it removes). Any node verifies it like a
permission (chain to the pinned CA, signature, time). Nobody can forge one; a
peer can only withhold or relay it.

**Spread.** Two nodes that talk (a connection to the node service, or a mesh
handshake) exchange a short digest of the removals they hold (record ids and
`seq`) and send what the other lacks, over the existing TLS channel (new call
`removal.sync` in the node service, ALPN unchanged). A cut-off machine learns a
removal at its first contact with any peer that has it, and enforces it at once
(closes matching connections, refuses the subject). The coordinator remains the
only source, and pushes to every node it reaches.

**Bounds.**
- Held per node: at most 4,096 records, each at most 512 bytes plus the shared
  certificate; the newest `seq` per `(kind, subject)` wins; expired records drop.
  A full store drops the oldest expiring record, never refuses a newer one.
- Each peer pair syncs at most once a minute and at most 64 KiB a time; the
  digest is a count plus sorted ids, so the cost is small and bounded.
- Only a verified record is stored or relayed, so a flood of garbage costs one
  signature check, and the pre-auth bounds of the node service (8 per source,
  64 total, 5 s) apply to the sync call too.
- Persisted in the node's state directory (mode 0600), so a restart keeps them.

**What it does not fix.** A machine that no peer reaches learns nothing and runs
to the end of its pass (7 days at most). A removal does not need a global clock:
it uses `keep_until` against the node's own time with the 60 s allowance and the
high-water mark from `node-offline-rules.md`.

**Tests the build needs:** a removal relayed through a second node reaches a
third that never met the coordinator; a forged or expired record is refused; a
full store keeps the newest; a restart keeps records; withholding by one peer
does not stop another.

## 3. A modified client: what it can and cannot do

| It cannot | Because |
|---|---|
| Sign a permission or a pass | only the coordinator holds the grant key; nodes hold the CA certificate only |
| Use another person's pass | the pass is bound to the client key and proved over the TLS exporter |
| Reach a node, account or session the pass does not name | the node checks node, account against the login grant, session owner |
| Extend a pass or choose its own times | times are signed; the node uses its own clock |
| Keep a connection after sign-out or removal reaches the node | the node closes the connection on its side |
| Hide a removal from a node | receivers enforce; spreading is by peers, not by the client |
| Read another person's terminal | attach checks the person in the permission |
| Open more than its quota | 128 connections per subject, 8 per source before admission |
| Break the node with large or malformed input | pre-auth bounds (16 KiB, 5 s); signed payload cap 4,096 bytes |
| Learn anything about hosts it holds no pass for | there is no listing on the node service |

| It can | Consequence |
|---|---|
| Use its own valid pass to the end of the pass | the 7 day window if no removal reaches the node |
| Skip any check the client does itself (a warning, a local rule, a prompt) | irrelevant: nothing relies on the client checking |
| Keep what it already received (output it saw, files it copied) | no protocol can take that back |
| Refuse to relay a removal or lie in its own sync | peers verify signatures; one honest path is enough |
| Replay old bytes | TLS 1.3 per connection and the exporter-bound proof make a replay useless |
| Run many sign-ins with one person's rights | each is its own `sign_in`; ending one does not end the others |
| Hold open connections silently | a limit of the design: only sign-out, expiry or removal close them (no idle limit) |

A modified client holding a stolen person's valid pass and key is a stolen
device: see `node-offline-rules.md`.

## 4. A server that sees nothing: removing the plaintext server path

Today the server relays terminal bytes between browser and host, so it sees
them. The owner's aim is that it carries only encrypted bytes. This is the plan,
in order; each step ships alone and is measured.

**Preconditions (all must hold before step 3).**
1. **Direct covers every client.** The browser is a mesh peer (D163, WebAssembly
   peer first, J1556), the phone and the command-line client use the node
   service. Today only a test client exists.
2. **The encrypted relay covers hard NAT and firewalls.** The QUIC relay of
   #580's relay manager ships first; TLS/WebSocket 443 is the next slice. The
   relay forwards the node service's TLS bytes and cannot read them.
3. **Everything the server does with plaintext has a new home.** It reads
   terminal bytes today for the session census, screen state kept for
   reattach, resize and input handling, and any recording. Each moves to
   the node (it owns the shell) or the client. Metadata such as a session's
   name and host stays on the server.
4. **The server's own machine and macOS hosts** are not covered by the node
   service yet (it needs a root infraternal agent on Linux). The server cannot
   be blind to its own host's terminals; state that, or give that host a
   node service too.

**Steps.**
1. *Measure.* Count, per day, terminals opened on each path (direct, relay,
   server) and why a client fell back. Nothing changes for people.
2. *Prefer.* Clients try direct, then relay, then the server path; the server
   path shows a visible notice that the server can read this session.
3. *Default off.* A server setting (owner) turns the plaintext path off by
   default for hosts that have a node service and a relay; per account override
   to bring it back for one machine.
4. *Delete.* After a period with no fallback use (the owner sets it), remove the
   terminal byte relay, its frames on the host control stream, and their tests.
   Stream 0 keeps management actions (revoke, sign-in end, census).
5. *Close the doors.* A test that the server process cannot read terminal bytes
   (a canary string typed through a relay never appears in the server's
   memory or logs).

**Risks and the owner's calls.**
- D416 ("the server path remains the fallback") and D10 change: with the path
  gone, a person on a network where neither direct nor relay works has no
  terminal. The relay on 443 is what keeps that rare.
- A browser without WebAssembly or a locked-down managed device loses access.
- Recovery when a node's listener is off or broken has no server-side route;
  the node's own management over stream 0 stays for that.

**Questions for the owner:** (a) the period of zero fallback before deletion;
(b) whether the server's own host is exempt; (c) whether a per-account opt-in to
the plaintext path survives as an explicit "server can see this" mode.
