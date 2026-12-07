<!-- Clients and nodes reach a node's services directly, admitted by a coordinator permission [D10 amended, D416], #580. -->
# Contract: node services and direct terminal sessions

Status: slice 2 of the coordinator plan (#580). Implements DECISIONS 10
(amended 2026-12-01), 41, 163, 168, 235, 240, 307, 416.

The coordinator (the server) says who may use which service on which node. The
node (the infraternal agent on that machine) checks that statement by itself
and then talks to the client directly. Terminals are the first service. Logs
and files use the same listener, key and permission, each with its own grant
kind and handler. The route through the server (contracts/wire.md) does not
change and stays the fallback.

**Runtime gate (D434).** This lane is off in every shipping build:
`infraternal_plugin_api::direct_lane_enabled()` is false unless the `direct-lane`
feature is on, and only test builds of the server and agent turn it on. While off,
the coordinator signs no permission or renewal, the permit endpoint answers
unavailable, and the node's listener does not start; every client uses the server
route. The permit and renewal signatures are Ed25519 only and the listener's TLS
uses OpenSSL without the hybrid key-exchange group, which D434 (post-quantum on by
default, no switch) does not allow to ship. The gate comes off when the shared
hybrid signer (`infraternal-sig`) and the AWS-LC TLS path are on `dev` and replace
them; the sizes in this contract are then recalculated.

```
client ──1 ask for a permission──▶ coordinator      (only to start)
client ──2 TLS, node.admit, service frames──▶ node  (no coordinator)
```

Words: the **grant key** signs. A **permission** is the signed statement. A
**grant** is the part of it that names the service and target. A **login grant**
(D235) says which accounts a person may use; a terminal grant carries one.

## 1. The grant key

- An Ed25519 key that the coordinator makes. The machine CA (D168) certifies it.
- The certificate is `CA:false`, key usage `digitalSignature` (critical),
  extended key usage `1.3.6.1.5.5.7.3.36` (document signing, RFC 9336) and
  nothing else, and exactly one subject alternative name:
  `URI:urn:infraternal:grant-key`.
- Valid for up to 24 hours from `notBefore` (owner, 2026-12-05, #580).
  The coordinator backdates it by up to two minutes so a slow node can
  accept it at issue. The issuing CA's expiry can shorten it. The coordinator
  renews it halfway from issue to expiry and on CA unlock if the key is due
  or old enough to replace. It signs a replacement only while the CA is
  unlocked and serves it only after the file is durable.
- The coordinator keeps the key in a private file (mode 0600). If the CA
  stays locked or the file cannot be replaced, the last published key can
  sign until its certificate expires. At expiry, new direct permits and
  renewals stop until a replacement is published. An open direct connection
  without a newer renewal reaches its signed deadline (section 7).
- No other certificate the CA signs carries this name. A node accepts a
  permission only from an Ed25519 certificate whose one name is this. Host,
  server and relay certificates never have it. The extended key usage keeps the
  grant key unusable for TLS. A node checks the constraints on the certificate's
  own bytes: not a CA, and exactly one extended key usage, document signing. A
  certificate that adds a TLS usage, or has none, is not a grant key. The
  coordinator runs the same check on every certificate it issues.

## 2. The permission

Binary, carried as hexadecimal text in JSON:

```
u16 LE  certificate length (1..2048)
bytes   grant key certificate, DER
64      Ed25519 signature over "infraternal.node-permission.v1\0" ‖ payload
bytes   payload: JSON, at most 4096 bytes
```

The signature covers the payload bytes as sent. A node verifies the signature
before it parses the payload. The payload refuses unknown fields and unknown
grant kinds.

```json
{
  "v": 1,
  "id": "<uuid, unique for each permission>",
  "subject": {"person": "<uuid>"} | {"node": "<uuid>"},
  "host": "<uuid of the one node that may accept it>",
  "grant": {"terminal_open":   {"session": "<uuid>", "account": "name or null", "login": {…}}}
         | {"terminal_attach": {"session": "<uuid>"}}
         | {"logs_deliver": {"assignment": "<uuid>", "peer": 2}}
         | {"logs_read": {"machine": "<uuid>"}},
  "scopes": ["read", "write"],
  "client_key": "<64 hexadecimal characters, the client's Ed25519 public key>",
  "issued_at": 0,
  "expires_at": 0,
  "sign_in": "<uuid, optional, provisional: see section 7>"
}
```

- `scopes` is never empty. Each service says what it needs.
- Times are Unix seconds. `expires_at - issued_at` is at most 900. A node
  allows 60 seconds of clock difference at both ends. A permission can
  therefore be admitted up to 960 seconds after it was issued by the node's
  clock, and up to 1,020 seconds of real time when the node's clock is 60
  seconds slow. The coordinator also never signs a permission that ends after
  the grant key's `notAfter`.
- Expiry limits **admission only**. An admitted connection continues until its
  service ends it, the person's access is revoked on the node, or the
  connection drops (D416: nothing that works stops when the coordinator is
  down).
- A new service adds a grant kind here. It does not add a key, a token format
  or a listener.

### What a node checks, in order

1. The certificate chains to the node's pinned CA certificates, is valid now,
   is Ed25519 and has the one grant key name of section 1.
2. The signature.
3. `v`, grant kind, `host` (this node), times, lifetime and scopes.
4. The client proof of section 3.
5. For a person: the node holds no pending or saved login refusal (D235).
6. The service's own checks.

It makes no call to the coordinator. Every refusal is the same: the node closes
the connection without a reason on the wire and logs a fixed text.

## 3. The node's service listener

- TCP port **7445** on the node's **mesh addresses only** (D197: mesh services
  never listen on other addresses). On Linux the socket is also bound to the
  mesh interface. A source address that no mesh peer owns is closed at once.
- It runs on Linux infraternal agents that run as root with the mesh. Other
  hosts have no direct route and use the server.
- TLS 1.3, ALPN `infraternal/node/1`. The node presents its own host
  certificate (D168). The client requires a chain to the CA and the name
  `URI:urn:infraternal:host:<the permitted node>`. The client sends no
  certificate: the permission and the proof identify it.
- Proof of possession: an Ed25519 signature by `client_key` over
  `"infraternal.node-proof.v1\0" ‖ exporter ‖ SHA-256(permission bytes)`,
  where `exporter` is 32 bytes of TLS keying material with the label
  `EXPORTER-infraternal-node-v1` and an empty context. A recorded proof is
  useless on any other connection.
- One connection carries one use of one service. Frames use the codec of
  wire.md §2 without the mux envelope, as a native leg-B stream does.

```
client → node  Call   call_id 1, "node.admit",
                      {"permission": hex, "proof": hex, "request": {…service…}}
node → client  Result call_id 1, ok, {…service reply…}
…              the service's frames
```

### Limits

Each one protects a resource (D214).

- Before admission: 64 connections in total, 8 from one source address; 5
  seconds for TLS and the first frame; 16 KiB read. The largest valid
  permission is 6210 bytes (2 length, 2048 certificate, 64 signature, 4096
  payload), 12420 characters in hex. With its proof and the framing, the first
  frame leaves 2 KiB for the client's request inside the 16 KiB.
- Admitted: 128 connections for one subject on one node (handler memory).

## 4. The terminal service

Grants `terminal_open` and `terminal_attach`. The subject is a person. `read`
is required. Without `write` the node refuses keystrokes, query replies and size
changes.

```
request  {"cols": u16, "rows": u16}      (sizes a new shell; an attach ignores it)
reply    {"session_id": uuid}
…        AttachTerm (that session id, last_out_seq, last_in_seq)
…        client: Input, InputReply, Resize, Credit, Ping, Close
…        node:   Output, Snapshot, Ack, Event, Pong, Close
```

- `terminal_open` lets the node create the shell with exactly this session id,
  as this account (null: the infraternal agent's own account, as on the server
  path), only if the login grant allows the account the host resolves (D235,
  D319). The same permission can attach to that session again.
- A client that attaches may send `AttachTerm` right after the Call, without
  waiting.
- `AttachTerm` for any other session id closes the connection.
- Admitting the same `terminal_open` permission again gives the same session
  while that shell lives (a lost reply is safe to retry). After the shell ended,
  the node refuses.
- Resume without lost or doubled bytes (wire.md §5) works as on the server
  path. The node derives the shim writer identity from the client key and the
  session: the first 4 bytes of
  `SHA-256("infraternal.session-writer.v1\0" ‖ client_key ‖ session)`, little
  endian, with the lowest bit set. The server uses only even identities, so the
  two never meet. A client keeps one key for each terminal window, and uses it
  again when it reconnects.
- Query replies (D307): the node lets one reply through for each query, across
  the direct connections and the server path.

## 5. Asking for a terminal permission

`session.permit`, a Call on stream 0 of the browser socket (wire.md §3), under
the signed-in session. API keys cannot ask: they cannot open terminals today,
and giving them that is an owner decision.

```
input   {"host_id": uuid, "session_id": uuid | null, "client_key": hex}
output  {"session_id": uuid, "permission": hex, "expires_at": u64,
         "node": {"host_id": uuid, "addresses": [ip, …], "port": 7445,
                  "roots": [hex DER, …]}}
```

- `session_id` null asks for a new shell. The coordinator picks the id and
  records the session before it answers, so the server path can attach to it too.
- The checks are those of a terminal open on the server path: the signed-in
  session is live, the person owns the host, the host is not revoked or being
  upgraded, and the login grant is computed fresh (D235).
- Before the direct lane is enabled, send new opens with no known execution
  account through the server path, even for an any-account grant. That path
  records the account the node chose so a later rule can name it. The provisional
  direct lane still allows any-account opens without a name.
- Refused when the host has no mesh address or no direct route; the client then
  uses the server path.
- `expires_at` is at most 900 seconds ahead, and never later than the sign-in
  session or the grant key certificate.

## 6. Recent log summaries

- `logs_deliver` requires a Node subject and Write. Its admitted request
  is `{}`. The signed grant object names the collector assignment and the
  source's enrolled Mesh ID (`{"logs_deliver":{"assignment":"<uuid>","peer":2}}`).
  The node checks both at admission and during delivery. It sends `logs.summary.replace` Call frames with `captured`
  (Unix seconds) and `groups` (fixed event codes and positive repeat
  counts). Only the signed subject identifies the source machine.
- A dedicated logs node does not serve queries until clients can obtain a
  direct, per-machine read permission. The coordinator never forwards a
  dedicated log query or its result.
- The producer grant names the logs node as `Permission.host`. It uses the
  shared listener, which stays off until its TLS and permission signatures
  meet D434. Data frames have a separate limit from the admission frame.
- Once the shared listener is enabled, open producer connections can still
  submit a summary until their permission expires. A disconnected producer
  needs a current grant to reconnect.
- Set `INFRATERNAL_LOGS=1` on the server to collect recent summaries. With
  `INFRATERNAL_LOGS_NODE` unset, the server's machine owns the store. To
  use a separate store, set it to the enrolled ID of a rootful mesh node.
  A temporary outage of that node leaves its assignment in place.
- The bearer action API searches the coordinator machine's store when that
  machine holds the role. `logs.summary.search` requires `logs:read` and
  the ordinary own-machine rule. It takes `host_id` and `query`. The
  all-zero UUID names the server machine. A dedicated assignment returns an
  unavailable message until direct client reads are enabled.

## 7. What slice 2 does not do

- The server's own host does not offer a direct terminal listener. Its
  infraternal agent runs inside the server process.
- A mesh in deny-by-default mode needs an access rule that admits TCP 7445
  between the two machines. D163 says our own traffic needs no rule; that mesh
  change is a later slice. Without a rule the client uses the server path.
- A default-drop firewall of another tool on the node (for example `ufw`) also
  drops mesh traffic to port 7445, as it drops every other mesh service.
  infraternal never edits a table it does not own (D386). The administrator
  opens TCP 7445 on the mesh interface; until then the client uses the server
  route.
- Sign-out closes an admitted direct connection only as section 7 says.
  Revoking the person's access ends the shells.

## 7. Provisional behaviour

The owner has not reviewed this section. It is built so the direct path is
usable meanwhile, and each item can be changed without touching the rest.

- **Sign-out closes direct connections.** A permission names the sign-in it was
  issued under (`sign_in`: the first 16 bytes of a domain-separated SHA-256 of
  the stored sign-in hash, never the token). The coordinator records, in its
  database, every (sign-in, terminal, node) it signed a permission for and the
  account the shell runs as, before it signs, and keeps the row while the sign-in
  and the terminal live: an admitted connection outlives its permission. A
  sign-in ends by logout, by expiry or removal of the person, or by recovery; the
  coordinator reads that from its database (a wake-up on each event and one timer
  for the earliest expiry of a tracked sign-in; no periodic poll). It then sends
  `node.sign_in.end {"sign_in": uuid}` to each node that holds a row, on the node's
  existing control channel (the trusted server stream, like
  `terminal.login.revoke`), concurrently with a bound and a timeout for each
  send. The node closes every connection admitted under the sign-in (the shell
  keeps running), writes the denial durably and only then acknowledges; it keeps
  it for 8 days and refuses any permission that names it, so a node restart
  keeps a denial it acknowledged. An unacknowledged end is kept in the database
  and retried after 5 seconds, 30 seconds, 5 minutes and then every 30 minutes,
  for 8 days (longer than any bound below, so a node that returns is still cut). The number of rows and of pending ends is bounded; at the bound
  the coordinator refuses a new permission (the client uses another path) rather
  than drop a record. A node the coordinator cannot reach keeps its open
  connections until the end arrives or the connection reaches its local end,
  whichever is first; the node closes it by its own clock with no help from the
  coordinator. The local end is the least of: 7 days from the admission (or from
  the last accepted renewal), the permission's signed `stream_until`, and the end
  of the grant key's certificate read from the verified chain. It is measured once
  at admission on the boot clock (`CLOCK_BOOTTIME`, which counts suspend), so a
  wall-clock change never moves it. At that end the person is told
  "access ended, sign in again" (close code 4403, `contracts/wire.md`) and the
  shell keeps running. New connections are admitted
  until their permission expires (at most 960 seconds by the node's clock). The node processes
  an expired permission only after reading a bounded payload and before it
  verifies it: the size bound comes first, the signature after.
- **A narrowed login rule cuts exactly the admitted sessions it no longer
  allows (D242).** Every commit of a login rule or a person bumps a durable rule
  revision in the same transaction. The coordinator applies each revision
  after it starts too, so a commit made while it was down or while a permission
  was being issued is not missed. It reads each affected person's grant again
  and checks every recorded session on its own against the account its shell
  runs as; a session the rules no longer allow gets
  `node.sign_in.end {"sign_in", "session", "through": N}` for that terminal only.
  A grant that cannot be read cuts nothing and is retried.
- **`stream_until` is signed, mandatory and bounded.** Every permission carries
  `stream_until` (unix seconds). A permission without it, or with one more than
  7 days after its issue time, is refused; there is no older form. The
  coordinator signs the least of 7 days from issue, the sign-in's natural expiry
  and the grant certificate's end. "Sign-in natural expiry" is the `expires`
  column of the sign-in's row (`sessions.expires`), read in
  `websocket/session_permit.rs` when it signs; it slides to 30 days from now on
  activity (`SESSION`, `auth/mod.rs`; `renewal_due` and `SQL_RENEW`,
  `auth/sessions.rs`). The coordinator stores the deadline the grant key actually
  signed (its certificate may have shortened it) in the same transaction as the
  permission's record. A connection becomes eligible for renewal twelve hours
  before its deadline. If the current key cannot extend it, the row waits for
  the next key publication. The publisher's rotation timer serves all these
  rows. The engine wakes when it installs the new key, or when activity extends
  a sign-in deadline that limited renewal. Cuts have their own delivery slots
  and can proceed while renewals wait. While the coordinator reaches the node
  and the sign-in lives, it
  renews with `node.sign_in.renew {"renewal": <hex>}`: a **signed renewal**, made
  by the grant key in its own signature domain (it never verifies as a
  permission), that binds the sign-in, the person, this node, the terminal, the
  account, the generation and the new `stream_until`. The node verifies the
  signature and the certificate chain against its pinned CA before it moves
  anything, and moves only open connections of exactly that stream and
  generation, to the least of seven days from now, the signed deadline and the
  signing certificate's end. It never moves a deadline that has already passed
  and refuses once a cut covers the generation. The coordinator sends a renewal
  only after a rule pass that read every grant and applied the committed
  revision, and claims it only while that revision is still current; a rule that
  cannot be read leaves the held deadline as it is. A renewal of the certificate
  itself neither shortens nor extends an open connection.
- **Audit admission when the permit request completes.** The coordinator logs
  `terminal.admit` after it has prepared the reply and recorded any new terminal.
  It logs every cut. A refused permit or renewal adds no admission entry.
- **A cut stops the connection first.** When a cut or the deadline resolves, the
  node stops creating shells, accepting the connection and serving terminal
  input and output at once; it keeps the transport only to write the close frame.
- **A server-route viewer whose rule verdict cannot be read stays owed.** After a
  rule revision the socket looks again, after a growing wait, until every
  attached stream has a verdict; nothing is read periodically once they have.
- **Authorizations are ordered.** Each permission carries a per-terminal
  `generation`, recorded with its row in one transaction under an unchanged rule
  revision. A cut says "through generation N": the node refuses and closes
  generations up to N and leaves a higher one alone, so a restored rule issues
  N+1 under the same sign-in and a late repeat of the old cut cannot kill it. A
  whole-sign-in end (no `through`) is separate and covers every generation. A
  node admits a connection and registers it for cuts under one lock, so an end
  never falls between the check and the registration.
- **A missing account is not safe.** A shell whose account is unknown (no
  record, a NULL, or the default account the node resolved) needs the rule that
  allows any account, on the direct path and the server path alike, until the
  node reports the account it ran. New records store the resolved account, and
  the node refuses a direct open of an account it does not have rather than fall
  back to root. The connections close and the shells keep running.
- **Permissions last 15 minutes and the client renews them silently.** The
  limit of section 2 stays. A client asks `session.permit` again before its
  permission expires, over the signed-in socket it already holds. Nothing is
  built for this yet, because no client of the direct path is part of the
  product.
- **A client resumes without a new permission while the shell is still its
  own.** A node remembers, in memory, each permission it admitted, with the
  client key, for 24 hours. A connection that presents such a permission after
  it expired is admitted again if the signer's certificate was valid when the
  permission was issued, the client proves the same key, the sign-in has not
  ended and the person's access is not revoked. It never admits a permission the
  node did not admit itself. A restart of the node's infraternal agent forgets
  the list, and the client then needs a new permission.
- **The listener is on.** Every infraternal agent that runs as root starts the
  listener on its mesh addresses, and only those, bound to the mesh interface,
  when its mesh view is known. There is no setting that turns it off yet.
