# Publish follow-up grill

On 2026-11-29, the owner approved the split outage policy in E2, the
active-active design in E3, the DNS authority in E4, and the shared UDP
listener in E5. The public route lease is 30 s and renews every 5 s.
[Owner discussion on #640](https://git.kayg.org/kayg/infraternal/issues/640) · [Earlier grill](publish-and-hosted-grill.md)

## E1. How does the publish node reach a service on localhost?

Two connections do different jobs. The **control connection** carries publish node
assignments, publication rules, and revocations. The **service connection**
carries visitor traffic to the app.

### Control connection

```text
Publish node ── outbound authenticated HTTPS ──► infraternal server
             TCP 443, separate control address
             ◄── assignments, approved routes, revocations
```

The publish node contacts the infraternal server at an address it can reach before
the publish node starts serving visitor traffic. The existing `/remote/agent` carrier
shows how a node can reach the server over HTTPS on TCP 443. It carries the
existing mutual TLS protocol inside a WebSocket. The proposed publish node control
path can reuse that authenticated node connection if it is reachable during
cold start. Visitor traffic takes the service path below. A publish node whose only
server address depends on that same publish node has a startup loop. [Current transport](../ARCHITECTURE.md)

**Recommendation.** Use an independently reachable, authenticated server
address for a publish node on another machine. Reuse an existing enrolled path
where it meets this condition. A mesh-only control address is also possible
if the publish node can join or restore the mesh and reach the server before it
loads any public routes. Prove this with a cold start. A server on the publish node
machine can use a local control path.

### Service connection to another machine

```text
Visitor ── HTTPS ──► Publish node ── authenticated Mesh ──► Service machine
                     Traefik          narrow grant          infraternal agent
                                                                  │
                                                                  ▼
                                                            127.0.0.1:3000
```

Only a process on the service machine can connect to its loopback listener.
The proposal gives that machine's infraternal agent a publication endpoint
on the mesh. The infraternal agent accepts the publish node's mesh identity, checks
the grant for the exact publication, and opens the approved local TCP port.
The app can keep its loopback bind. The publish node checks visitor access before
it forwards a request. The service machine checks publish node access independently.
Each active publish node needs its own grant for that publication. A general mesh
grant must not admit traffic to this endpoint. A revoked publication or
grant must also close its open service streams. The current proxy accepts
loopback backends. The remote endpoint is new work. [Current route renderer](../../crates/plugins/proxy/src/config.rs)

### Service and publish node on the same machine

```text
Visitor ── HTTPS ──► Traefik ── loopback ──► 127.0.0.1:3000
                     └──────────── same machine ────────────┘
```

Traefik can connect directly to the approved loopback port. The same
publication and visitor rules apply. If a second publish node serves the name, it
uses the remote path above. Both paths still depend on the same app. Add
app replicas separately if the app must also survive a machine failure.

## E2. What should happen when the publish node loses contact with the server?

This discussion assumes the publish node can still reach the app. If it loses that
path too, it cannot serve the app. If only one publish node loses control, a healthy
publish node may still serve the hostname. If all publish nodes lose control, the outage
policy applies to all of them.

### Cases the policy must cover

| Case | What the policy must handle |
| --- | --- |
| Public route, new request | A valid certificate and a live app can still serve visitors. A stale publish node can also admit anyone to a route the owner just unpublished. Count each new request and stream on a reused HTTP connection as new. |
| Public route, open response or WebSocket | Keeping it avoids a failed download or reconnect. The stream can still carry data or accept changes after the owner removes the grant. |
| Sign-in required, new request | A new sign-in or renewal needs a reachable authority. An existing, unexpired app session can be checked offline only if the design gives the publish node a way to verify it. A valid signature alone gives no notice of logout or revocation. |
| Sign-in required, open stream | An open stream can continue without another sign-in check. Cap its lifetime at the shorter of its session expiry and any route deadline, and close it on a known revocation. |
| Revocation reaches the publish node or service machine | Stop forwarding and close the affected streams at that component as soon as it applies the change. This rule applies to all four options. Leave unrelated routes open. |
| Revocation happens during a partition | An isolated node cannot learn about it from the server. A service machine that receives it can block the publish node even while the publish node is isolated. If both miss it, the outage policy sets the maximum exposure after the last fresh grant. DNS removal alone cannot close a stream or block a client that already has an address. |
| Brief split | An immediate close can interrupt visitors during a short reconnect. A short lease can cover that gap. Measure detection time and reconnect times before choosing a lease. |
| Long outage | A short lease buys time to recover. When it expires, visitors lose access even if the app remains up. Leaving public routes up without a deadline can preserve service for days and can leave a revoked route open for the same time. |
| Lost server | If the server is down or the path is broken, the publish node has to decide what to do with its last approved state. A limited lease bounds how long that state can grant access. |
| Compromised server | A server that still holds valid authority can send dangerous changes or renew leases while online. Disconnect rules alone cannot stop it. Use an independent operator shutdown path at the publish node or service machine that the same server cannot clear. After a trust reset, require a new trusted authority and a fresh policy snapshot. |

### Options

| Option | Behavior after the publish node detects a disconnect | Advantage | Danger | Recommendation |
| --- | --- | --- | --- | --- |
| Close at once | Refuse new public and sign-in requests. Close open streams on both. Reopen after a fresh policy snapshot. | Gives the shortest stale access window after detection. Simple to explain and test. | A short gap can interrupt every route on that publish node. Loss of the server can take down all publish nodes even while the apps are healthy. Detection itself takes time. | Use this for sign-in routes and for any publication that needs the strictest cutoff. |
| Keep both for a bounded lease | Keep new and open public traffic until the lease ends. If offline session checks are available, allow valid existing app sessions only until the earlier of session or lease expiry. Refuse new sign-ins and renewals during the outage. Close remaining streams at expiry. | Can preserve most traffic across a short blip. Sets an upper bound on stale authority. | A revoked route or signed-in visitor can still send traffic until the deadline. Offline session checks add security work. | Use a bounded lease for public routes. Leave signed-in offline access for separate approval. |
| Keep Public and close Sign-in required | Continue new and open public traffic. Stop new signed-in requests and close signed-in streams on disconnect. | Public services can stay up while visitor sign-in needs current authority. | An unlimited public window can leave a withdrawn service open for the full outage. Some public apps still accept sensitive or state-changing requests. | Use this split with a short, explicit public lease. Close public traffic at expiry. |
| Keep existing streams only | Block new requests and streams on both audiences, including on reused HTTP connections. Keep open responses and WebSockets until their deadlines. | Saves work already in flight and stops new access. | A WebSocket can accept new actions while open. Without a hard cutoff, a stream can survive a long outage or a grant change the publish node has yet to see. | Consider it only as a public drain option with a hard deadline. Use the sign-in cutoff above for private streams. |

**Approved policy (D406, owner, 2026-11-29, #640).** The publish node requests a
policy renewal every 5 s. The publish node treats a closed connection or a missed
authenticated renewal deadline as loss of contact and closes sign-in routes.
Public routes have a 30 s lease from the last accepted policy renewal.
Continue new public requests and existing public streams during that
lease, then close both. Give the service endpoint its own deadline for
remote routes. Use the earlier effective cutoff. A known revocation or
local operator shutdown overrides every lease. The publish node can reopen a route
after it applies fresh approved policy.

A lease needs a hard upper bound, a clock that continues across suspend,
and a safe rule for restart. A cold start should require fresh authority.
A cached policy, an open TCP socket, and a partial update cannot renew a
lease. Show the operator the time left and whether the publish node has stopped
serving. The exact renewal response deadline still needs a value.

**Verification for the Publish slice.** Run the real control connection and
visitor routes through Traefik. Drop control packets for 10 s, then try a
drop that outlasts the 30 s lease. Check when sign-in routes close and
whether public routes keep serving during the short drop. Check refusal
of new public requests and closure of open streams at expiry. After
restore, check that an accepted renewal updates the lease and that a
closed route opens only after it applies fresh approved policy.
[HTTPS carrier measurements on #640](https://git.kayg.org/kayg/infraternal/issues/640#issuecomment-109892)

### How does the publish node tell the routes apart?

The publish node reads the publication's **Access** setting. The Publish draft
expresses **Sign-in required** as `--access sign-in-required`. A publication
is **Public** only if the owner explicitly approved that setting. **Mesh
only** does not create an internet route. The hostname, certificate and
visitor's cookies do not determine the route's access setting.

The proposed control connection in E1 delivers the approved publication
snapshot to the assigned publish node. The snapshot binds the access setting to the
publication ID, hostname, backend, and policy version. The publish node applies
and caches them together as its last accepted policy. It uses that setting
for requests and open streams during a disconnect. A missing or unknown
setting keeps the route closed. A cached Public setting can keep a running
route open only until its lease expires. After a restart, the publish node needs
fresh policy before it serves the route. In the untrusted-server model, the
publish node also needs owner authorization it can verify before it accepts a new
publication or a change to Public. The server can carry that authorization.
[Publish and access settings](publish-and-hosted-grill.md)

## E3. How can several active publish nodes serve the same hostname?

Address selection and certificate custody are separate choices. DNS tells
the client which addresses it can try. Every active publish node must also present
a valid certificate for the same hostname. Two certificates can have
different keys and still be valid for that hostname.

### Choice of traffic path

| Option | Advantage | Limit |
| --- | --- | --- |
| Several A or AAAA records with health checks | Visitors connect to active publish nodes directly. This avoids a new forwarding hop and an extra traffic service. | Each advertised address must independently reach the correct publish node on TCP 443. A shared address behind one port forward gives one public path. Clients may cache answers or try a failed address first. An open WebSocket ends if its publish node fails. |
| A separate, highly available load balancer in front of the publish nodes | The load balancer can stop sending new traffic to a failed publish node once its health check fails. Clients can use one address. | It adds a service and a hop. Its own addresses and health checks need redundancy. It cannot move an open stream after the selected publish node fails. |

**Approved traffic path.** Use several A or AAAA records.
Each publish node should have an independently reachable address and its own
certificate. Publish only address families that pass an external check.
Use a short DNS time to live (TTL) to reduce how long most caches keep a
removed address. Treat DNS removal as slower than a local route cutoff.
Clients can keep cached answers, some resolvers can serve expired records,
and retry behavior varies. Measure new-connection recovery separately from
the time an app takes to reconnect. [DNS TTL](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.2.1) · [Stale DNS](https://www.rfc-editor.org/rfc/rfc8767.html) · [Client address selection](https://www.rfc-editor.org/rfc/rfc8305.html)

### Choice of certificate custody

| Option | Advantage | Limit |
| --- | --- | --- |
| Each publish node has its own ACME certificate and key for the same hostname | Each publish node can renew on its own. Removing one publish node does not require replacing the other publish node's key. | Independent orders count towards CA limits for the same names. Coordinate renewal timing and DNS updates, and keep each publish node's ACME state. |
| Issue one certificate and copy its private key to all active publish nodes | One order per renewal. New publish nodes can start with the issued certificate. | Key delivery and safe rotation need their own service. Loss of one publish node's copy requires replacing the shared key at every publish node. |

**Approved certificate choice.** Use separate keys for each publish node and persistent local ACME
state. Prefer DNS-01 with credentials limited to validation records. Use a
separate credential to change traffic records. When orders overlap, keep
each order's TXT value until that order ends. Budget new orders across all
publish nodes for the same names, pace renewals and replacements, and honor the
CA's retry delay. HTTP-01 is a fallback for exact names only when all
published IPv4 and IPv6 addresses can answer the same challenge on TCP 80.
Otherwise use DNS-01 or keep that publish node out of service until it has a valid
certificate. [ACME](https://www.rfc-editor.org/rfc/rfc8555.html#section-8) · [Challenge deployment](https://letsencrypt.org/docs/challenge-types/) · [CA limits](https://letsencrypt.org/docs/rate-limits/#new-certificates-per-exact-set-of-identifiers)

### Health checks and removal

1. Prepare the certificate and apply the approved routes before adding a
   publish node's addresses. Check the real hostname and certificate on
   each address from outside the node. Check that the route is active,
   the app path works, and sign-in can enforce the current policy where
   required. The server's origin also needs upgrade checks for the browser
   WebSocket and `/remote/agent`.
2. Use a health checker that can remove a failed publish node while that
   node or the infraternal server is down. After repeated failures, remove only
   the affected addresses. Wait for repeated healthy checks before adding
   an address again. At the publish node, enforce the local cutoff even if a DNS
   update fails or a client still has the old address.
3. For a planned removal, withdraw the address and stop accepting new
   requests at the publish node. Drain existing traffic only within its allowed
   deadline. For a failure, clients with an open stream must reconnect. For
   a compromised publish node, also withdraw its service grants and publish node identity,
   remove its DNS credentials and revoke its certificate when applicable.
   A cached address can still reach the old IP, so enforce denial at the
   service machine too.
4. Keep sign-in working across healthy publish nodes. The same hostname requires
   the same access policy and a way to validate the app session on either
   publish node without sending the infraternal server's session cookie to the
   app. Prove that a visitor who changes publish node gets correct authorization.

## E4. Who can remove a failed publish node from DNS?

A DNS write credential can make a hostname point at another address or take
it offline. An infraternal server with a credential for all publication
records could redirect or remove all of them. On a provider where the same
credential can edit DNS-01 records, it can also help obtain a browser-trusted
certificate. Keep traffic and DNS-01 credentials separate and outside the
infraternal server. HTTPS checks and DNSSEC protect different parts of the
path. They do not prevent an authorized DNS writer from changing the answers.

| Option | Safety | Availability | Effort |
| --- | --- | --- | --- |
| Each publish node gets a token for its own record | A stolen token affects only that publish node's record if the DNS provider enforces the exact scope. A general token for the hostname may let it edit sibling addresses. Even a token for one record can redirect traffic for that address unless the allowed value is fixed. | A publish node can withdraw itself while it is running. A crashed or cut-off publish node cannot use its token. Automatic removal still needs a checker or a DNS service that expires registrations. | Issue and rotate credentials for each publish node. Verify per-record scope with the provider. A and AAAA records for the same name can each have several values. |
| Owner device signs DNS changes | The DNS updater verifies owner approval for the hostname and addresses. The server can pass along signed changes. It cannot approve its own addresses. Protect against replay and keep a way to revoke the signing key. | Signing each removal needs an available owner device. A signed standing policy can let an independent checker remove or restore approved addresses while the owner and server are offline. | Set up an owner key and recovery, a verifier, and a DNS updater outside the infraternal server. Standard DNS providers may need an owner-controlled updater to enforce the signature. |
| Publish nodes vote | One publish node cannot remove another if an independent updater enforces a quorum of authenticated votes. Colluding publish nodes or a shared probe failure can still cause false removal. Restrict votes to the addresses the owner approved. | With two publish nodes, a majority cannot act after one fails. A rule that lets the survivor act alone gives it unilateral power. With more publish nodes, partitions can still block a quorum. | Manage voter identities and membership, decide when votes expire, and handle partitions and recovery. A DNS updater still has to apply the result. |
| No automatic removal | Keep DNS access with the owner. Require an owner edit for removal or a new address. This gives the product no automatic DNS write authority. | Some clients retry another address. Others can be slow or fail. A short TTL helps after an owner edit. It cannot remove an address still in the authoritative answer. | Lowest setup effort. The owner must notice and remove failed addresses by hand. Keep health reports and a manual recovery procedure. |

DNS update standards distinguish changing an individual address from
changing the whole set. They also describe access rules by name and record
type. Check the provider's permissions before giving any publish node a token.
[DNS UPDATE](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.5) · [Secure DNS UPDATE](https://www.rfc-editor.org/rfc/rfc3007.html#section-3)

**Approved decision (D403, owner, 2026-11-29, #640).** The owner device
signs the standing DNS policy for the hostname and its approved publish node
addresses. An independent DNS updater verifies the policy. It uses health
checks to remove failed addresses and restore them when they recover.
New addresses need a fresh owner signature. The updater can act while the
owner device is offline. The infraternal server holds no DNS credential.
[Decision record](../../DECISIONS.md)

The proposed policy also binds the addresses to their publish node identities.
The updater rejects older or expired policy and needs a way for the
owner to withdraw a lost publish node or key.

The updater and its DNS provider are part of the trusted system. Prefer
provider-enforced scope for the publication records. If the provider only
offers zone-wide writes, use a separate publication zone where practical
and keep that credential with the independent updater. If the owner cannot
accept the remaining credential scope, use manual DNS removal. Keep local
route cutoff and grant revocation even after a DNS edit. Clients can still
use cached addresses. [Stale DNS](https://www.rfc-editor.org/rfc/rfc8767.html) · [Client retry](https://www.rfc-editor.org/rfc/rfc8305.html)

**Open.** Confirm whether an individual public route can require immediate
cutoff. Measure cached DNS behavior and false removals in a fixture.

## E5. How does the publish node share UDP 443?

**Approved decision (D407, owner, 2026-11-29, #640).** Traefik owns TCP
443 on publish nodes. The infraternal publish process owns UDP 443 and uses
the first bytes and connection state to separate WireGuard, the QUIC
relay, and HTTP/3. HTTP/3 is part of the first Publish slice. Nodes without
the Publish role keep their own mesh port. The WireGuard and relay branches
use the corresponding roles on the publish node where enabled.

```text
TCP 443  ──► Traefik ──► HTTPS apps and the server origin

UDP 443  ──► infraternal publish process ─┬──► WireGuard
                                         ├──► QUIC relay
                                         └──► Traefik on a local UDP port ──► HTTP/3 apps
                 ◄──────────────────────────── Traefik's UDP replies
```

### Which service gets a datagram?

Reuse the recorded route for packets that match a known connection.
WireGuard message types and reserved bytes identify candidate WireGuard
packets. The WireGuard role checks them. For a new QUIC connection, the
public header identifies an Initial and its version. The initial TLS
ClientHello carries the protocol offer, called ALPN. Use the relay's known
offer for the relay and the HTTP/3 offer for Traefik. A single QUIC header
byte cannot tell those offers apart. The ClientHello can span packets, so
limit how much pending data and time the publish node uses to classify it. Keep
endpoint authentication at the relay and Traefik. A forwarding record
identifies a destination only.
[WireGuard packet format](https://www.wireguard.com/protocol/) · [QUIC TLS](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.3) · [HTTP/3 ALPN](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.1) · [Relay TLS](../../crates/plugins/relay/src/tls.rs)

For the first slice, specify what happens for a missing visible offer
before enabling HTTP/3 advertisement. An encrypted ClientHello may hide
the offer. Check whether the pinned Traefik build can take valid browser
Initials with no visible offer while the relay still requires its known
offer. Drop malformed packets, cap pending work and active flows, and
expire idle state. Check learned routes before trying new-packet rules
because QUIC can also vary the fixed bit.
[QUIC bit variation](https://www.rfc-editor.org/rfc/rfc9287.html) · [Encrypted ClientHello](https://www.rfc-editor.org/rfc/rfc9849.html)

### How does HTTP/3 pass through?

Give Traefik a second, loopback-only entry point for HTTP/3. Traefik
opens UDP on the same local port as that entry point. Keep the public
TCP 443 entry point separate. Advertise HTTP/3 on public UDP 443 from
the HTTPS response when the dispatcher and Traefik are ready.
[Traefik entry points](https://doc.traefik.io/traefik/reference/install-configuration/entrypoints/#opt-http3)

Pass each datagram to Traefik without changing its QUIC bytes. Keep the
destination IP and port and the client IP and port as the four parts of
the path key. Keep a distinct local UDP socket for each client path.
Return Traefik's replies from the public socket and address that received
the client's traffic. A four-part key is enough while the client stays on
one path and the key maps to one backend. Track a known destination
connection ID where it can distinguish flows or identify a new client
path. A path change still needs validation by Traefik. Use a separate
local socket for the new path so Traefik can see the change.

Traefik sees the local socket as its peer. Keep any checks that depend
on the original client address at the publish node. Confirm how app logs and
rate limits use the address before enabling those features for HTTP/3.

Recommend the four-part key as the initial forwarding method. A QUIC
short header gives no connection ID length. Later IDs can arrive in
encrypted frames. A forwarding process that only sees packets cannot
discover every new ID. Test NAT rebinding, address change and CID
rotation. A client may need to reconnect when the publish node cannot identify
the new path. Document what the pinned Traefik build supports before
claiming that open connections survive a path change.
[QUIC connection IDs and paths](https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1) · [QUIC manageability](https://www.rfc-editor.org/rfc/rfc9312.html#section-2.3)

### What does the forwarding hop cost?

| HTTP/3 request | Direct Traefik p50 / p99 | With forwarding p50 / p99 | Paired change p50 / p99 |
| --- | ---: | ---: | ---: |
| Fresh connection | 1,627 / 2,000 µs | 1,837 / 2,100 µs | +210 / +174 µs |
| Reused connection | 195 / 333 µs | 325 / 554 µs | +114 / +189 µs |

The fixture used Traefik 3.7.17 on dev-02 in a loopback-only network
namespace. It compared direct requests with a forwarder that used a
separate local socket for each client path. The fixture held the listener
address and port fixed and alternated which path ran first.
Each path had 160 fresh requests and
4,000 measured requests on reused connections across eight rounds.
The columns show the median of the round results. Paired change is the
median of the differences within each round. The fresh p99 difference
ranged from −544 to +1,203 µs. The fixture forwarder used 0.47 CPU s
across 4,320 forwarded requests including warm-up, and peaked at
15.4 MiB while it kept its flow map until exit.
[Raw results and fixture on #640](https://git.kayg.org/kayg/infraternal/issues/640#issuecomment-110090)

This measures one route and one request at a time. Compare the actual
publish node dispatcher with direct Traefik and this forwarding hop.
Measure large response throughput, CPU per request and memory per
active connection. Repeat with WireGuard and the QUIC relay active.
Test reconnect, a short control outage, the public route lease, and TCP
fallback when UDP is unavailable.

## E6. Where does Publish fit?

**Role assignment (D408).** Root or the account that runs the server can
mark or unmark a publish node on the server machine. The private control
socket checks that account. These local commands need no passkey.

**Approved decision (D408, owner, 2026-11-29, #640).** Publish is its own
canvas section alongside Mesh and Console. Keep the publishing form and
results in that section. Console contains terminals and app windows.

The infraternal agent lists the machine's listening TCP ports and their
processes. Show the recognized service name when the process is known.
Let the user select a port from the list or enter a port directly.

**CLI proposal.** Use `infraternal publish node list`,
`infraternal publish node mark <NODE>`, and
`infraternal publish node unmark <NODE>` on the server machine. The node
selector accepts a mesh name or number. These commands sit under
`publish` alongside the existing service command. Node assignments are
visible in `status` and `mesh status`.
