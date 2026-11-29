# Managed edge follow-up grill

On 2026-11-29, the owner approved the split outage policy in E2, the
active-active design in E3, and the DNS authority in E4. The public route
lease is 30 s and renews every 5 s.
[Owner discussion on #640](https://git.kayg.org/kayg/infraternal/issues/640) · [Earlier grill](proxy-and-hosted-grill.md)

## E1. How does the edge reach a service on localhost?

Two connections do different jobs. The **control connection** carries edge
assignments, publication rules, and revocations. The **service connection**
carries visitor traffic to the app.

### Control connection

```text
Edge node ── outbound authenticated HTTPS ──► infraternal server
             TCP 443, separate control address
             ◄── assignments, approved routes, revocations
```

The edge contacts the infraternal server at an address it can reach before
the edge starts serving visitor traffic. The existing `/remote/agent` carrier
shows how a node can reach the server over HTTPS on TCP 443. It carries the
existing mutual TLS protocol inside a WebSocket. The proposed edge control
path can reuse that authenticated node connection if it is reachable during
cold start. Visitor traffic takes the service path below. An edge whose only
server address depends on that same edge has a startup loop. [Current transport](../ARCHITECTURE.md)

**Recommendation.** Use an independently reachable, authenticated server
address for an edge on another machine. Reuse an existing enrolled path
where it meets this condition. A mesh-only control address is also possible
if the edge can join or restore the mesh and reach the server before it
loads any public routes. Prove this with a cold start. A server on the edge
machine can use a local control path.

### Service connection to another machine

```text
Visitor ── HTTPS ──► Edge ── authenticated Mesh ──► Service machine
                     Traefik        narrow grant   infraternal agent
                                                        │
                                                        ▼
                                                  127.0.0.1:3000
```

Only a process on the service machine can connect to its loopback listener.
The proposal gives that machine's infraternal agent a publication endpoint
on the mesh. The infraternal agent accepts the edge's mesh identity, checks
the grant for the exact publication, and opens the approved local TCP port.
The app can keep its loopback bind. The edge checks visitor access before
it forwards a request. The service machine checks edge access independently.
Each active edge needs its own grant for that publication. A general mesh
grant must not admit traffic to this endpoint. A revoked publication or
grant must also close its open service streams. The current proxy accepts
loopback backends. The remote endpoint is new work. [Current route renderer](../../crates/plugins/proxy/src/config.rs)

### Service and edge on the same machine

```text
Visitor ── HTTPS ──► Traefik ── loopback ──► 127.0.0.1:3000
                     └──────────── same machine ────────────┘
```

Traefik can connect directly to the approved loopback port. The same
publication and visitor rules apply. If a second edge serves the name, it
uses the remote path above. Both paths still depend on the same app. Add
app replicas separately if the app must also survive a machine failure.

## E2. What should happen when the edge loses contact with the server?

This discussion assumes the edge can still reach the app. If it loses that
path too, it cannot serve the app. If only one edge loses control, a healthy
edge may still serve the hostname. If all edges lose control, the outage
policy applies to all of them.

### Cases the policy must cover

| Case | What the policy must handle |
| --- | --- |
| Public route, new request | A valid certificate and a live app can still serve visitors. A stale edge can also admit anyone to a route the owner just unpublished. Count each new request and stream on a reused HTTP connection as new. |
| Public route, open response or WebSocket | Keeping it avoids a failed download or reconnect. The stream can still carry data or accept changes after the owner removes the grant. |
| Sign-in required, new request | A new sign-in or renewal needs a reachable authority. An existing, unexpired app session can be checked offline only if the design gives the edge a way to verify it. A valid signature alone gives no notice of logout or revocation. |
| Sign-in required, open stream | An open stream can continue without another sign-in check. Cap its lifetime at the shorter of its session expiry and any route deadline, and close it on a known revocation. |
| Revocation reaches the edge or service machine | Stop forwarding and close the affected streams at that component as soon as it applies the change. This rule applies to all four options. Leave unrelated routes open. |
| Revocation happens during a partition | An isolated node cannot learn about it from the server. A service machine that receives it can block the edge even while the edge is isolated. If both miss it, the outage policy sets the maximum exposure after the last fresh grant. DNS removal alone cannot close a stream or block a client that already has an address. |
| Brief split | An immediate close can interrupt visitors during a short reconnect. A short lease can cover that gap. Measure detection time and reconnect times before choosing a lease. |
| Long outage | A short lease buys time to recover. When it expires, visitors lose access even if the app remains up. Leaving public routes up without a deadline can preserve service for days and can leave a revoked route open for the same time. |
| Lost server | If the server is down or the path is broken, the edge has to decide what to do with its last approved state. A limited lease bounds how long that state can grant access. |
| Compromised server | A server that still holds valid authority can send dangerous changes or renew leases while online. Disconnect rules alone cannot stop it. Use an independent operator shutdown path at the edge or service machine that the same server cannot clear. After a trust reset, require a new trusted authority and a fresh policy snapshot. |

### Options

| Option | Behavior after the edge detects a disconnect | Advantage | Danger | Recommendation |
| --- | --- | --- | --- | --- |
| Close at once | Refuse new public and sign-in requests. Close open streams on both. Reopen after a fresh policy snapshot. | Gives the shortest stale access window after detection. Simple to explain and test. | A short gap can interrupt every route on that edge. Loss of the server can take down all edges even while the apps are healthy. Detection itself takes time. | Use this for sign-in routes and for any publication that needs the strictest cutoff. |
| Keep both for a bounded lease | Keep new and open public traffic until the lease ends. If offline session checks are available, allow valid existing app sessions only until the earlier of session or lease expiry. Refuse new sign-ins and renewals during the outage. Close remaining streams at expiry. | Can preserve most traffic across a short blip. Sets an upper bound on stale authority. | A revoked route or signed-in visitor can still send traffic until the deadline. Offline session checks add security work. | Use a bounded lease for public routes. Leave signed-in offline access for separate approval. |
| Keep Public and close Sign-in required | Continue new and open public traffic. Stop new signed-in requests and close signed-in streams on disconnect. | Public services can stay up while visitor sign-in needs current authority. | An unlimited public window can leave a withdrawn service open for the full outage. Some public apps still accept sensitive or state-changing requests. | Use this split with a short, explicit public lease. Close public traffic at expiry. |
| Keep existing streams only | Block new requests and streams on both audiences, including on reused HTTP connections. Keep open responses and WebSockets until their deadlines. | Saves work already in flight and stops new access. | A WebSocket can accept new actions while open. Without a hard cutoff, a stream can survive a long outage or a grant change the edge has yet to see. | Consider it only as a public drain option with a hard deadline. Use the sign-in cutoff above for private streams. |

**Approved policy (D404, owner, 2026-11-29, #640).** The edge requests a
policy renewal every 5 s. The edge treats a closed connection or a missed
authenticated renewal deadline as loss of contact and closes sign-in routes.
Public routes have a 30 s lease from the last accepted policy renewal.
Continue new public requests and existing public streams during that
lease, then close both. Give the service endpoint its own deadline for
remote routes. Use the earlier effective cutoff. A known revocation or
local operator shutdown overrides every lease. The edge can reopen a route
after it applies fresh approved policy.

A lease needs a hard upper bound, a clock that continues across suspend,
and a safe rule for restart. A cold start should require fresh authority.
A cached policy, an open TCP socket, and a partial update cannot renew a
lease. Show the operator the time left and whether the edge has stopped
serving. The exact renewal response deadline still needs a value.

**Verification for the edge slice.** Run the real control connection and
visitor routes through Traefik. Drop control packets for 10 s, then try a
drop that outlasts the 30 s lease. Check when sign-in routes close and
whether public routes keep serving during the short drop. Check refusal
of new public requests and closure of open streams at expiry. After
restore, check that an accepted renewal updates the lease and that a
closed route opens only after it applies fresh approved policy.
[HTTPS carrier measurements on #640](https://git.kayg.org/kayg/infraternal/issues/640#issuecomment-109892)

### How does the edge tell the routes apart?

The edge reads the publication's **Access** setting. The Add service draft
expresses **Sign-in required** as `--access sign-in-required`. A publication
is **Public** only if the owner explicitly approved that setting. **Mesh
only** does not create an internet route. The hostname, certificate and
visitor's cookies do not determine the route's access setting.

The proposed control connection in E1 delivers the approved publication
snapshot to the assigned edge. The snapshot binds the access setting to the
publication ID, hostname, backend, and policy version. The edge applies
and caches them together as its last accepted policy. It uses that setting
for requests and open streams during a disconnect. A missing or unknown
setting keeps the route closed. A cached Public setting can keep a running
route open only until its lease expires. After a restart, the edge needs
fresh policy before it serves the route. In the untrusted-server model, the
edge also needs owner authorization it can verify before it accepts a new
publication or a change to Public. The server can carry that authorization.
[Add service and access settings](proxy-and-hosted-grill.md)

## E3. How can several active edges serve the same hostname?

Address selection and certificate custody are separate choices. DNS tells
the client which addresses it can try. Every active edge must also present
a valid certificate for the same hostname. Two certificates can have
different keys and still be valid for that hostname.

### Choice of traffic path

| Option | Advantage | Limit |
| --- | --- | --- |
| Several A or AAAA records with health checks | Visitors connect to active edges directly. This avoids a new forwarding hop and an extra traffic service. | Each advertised address must independently reach the correct edge on TCP 443. A shared address behind one port forward gives one public path. Clients may cache answers or try a failed address first. An open WebSocket ends if its edge fails. |
| A separate, highly available load balancer in front of the edges | The load balancer can stop sending new traffic to a failed edge once its health check fails. Clients can use one address. | It adds a service and a hop. Its own addresses and health checks need redundancy. It cannot move an open stream after the selected edge fails. |

**Approved traffic path.** Use several A or AAAA records.
Each edge should have an independently reachable address and its own
certificate. Publish only address families that pass an external check.
Use a short DNS time to live (TTL) to reduce how long most caches keep a
removed address. Treat DNS removal as slower than a local route cutoff.
Clients can keep cached answers, some resolvers can serve expired records,
and retry behavior varies. Measure new-connection recovery separately from
the time an app takes to reconnect. [DNS TTL](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.2.1) · [Stale DNS](https://www.rfc-editor.org/rfc/rfc8767.html) · [Client address selection](https://www.rfc-editor.org/rfc/rfc8305.html)

### Choice of certificate custody

| Option | Advantage | Limit |
| --- | --- | --- |
| Each edge has its own ACME certificate and key for the same hostname | Each edge can renew on its own. Removing one edge does not require replacing the other edge's key. | Independent orders count towards CA limits for the same names. Coordinate renewal timing and DNS updates, and keep each edge's ACME state. |
| Issue one certificate and copy its private key to all active edges | One order per renewal. New edges can start with the issued certificate. | Key delivery and safe rotation need their own service. Loss of one edge's copy requires replacing the shared key at every edge. |

**Approved certificate choice.** Use separate edge keys and persistent local ACME
state. Prefer DNS-01 with credentials limited to validation records. Use a
separate credential to change traffic records. When orders overlap, keep
each order's TXT value until that order ends. Budget new orders across all
edges for the same names, pace renewals and replacements, and honor the
CA's retry delay. HTTP-01 is a fallback for exact names only when all
published IPv4 and IPv6 addresses can answer the same challenge on TCP 80.
Otherwise use DNS-01 or keep that edge out of service until it has a valid
certificate. [ACME](https://www.rfc-editor.org/rfc/rfc8555.html#section-8) · [Challenge deployment](https://letsencrypt.org/docs/challenge-types/) · [CA limits](https://letsencrypt.org/docs/rate-limits/#new-certificates-per-exact-set-of-identifiers)

### Health checks and removal

1. Prepare the certificate and apply the approved routes before adding an
   edge's addresses. Check the real hostname and certificate directly on
   each address from outside the edge. Check that the route is active,
   the app path works, and sign-in can enforce the current policy where
   required. The server's origin also needs upgrade checks for the browser
   WebSocket and `/remote/agent`.
2. Use a health checker that can still remove a failed edge when that edge
   or the infraternal server is down. After repeated failures, remove only
   the affected addresses. Wait for repeated healthy checks before adding
   an address again. At the edge, enforce the local cutoff even if a DNS
   update fails or a client still has the old address.
3. For a planned removal, withdraw the address and stop accepting new
   requests at the edge. Drain existing traffic only within its allowed
   deadline. For a failure, clients with an open stream must reconnect. For
   a compromised edge, also withdraw its service grants and edge identity,
   remove its DNS credentials and revoke its certificate when applicable.
   A cached address can still reach the old IP, so enforce denial at the
   service machine too.
4. Keep sign-in working across healthy edges. The same hostname requires
   the same access policy and a way to validate the app session on either
   edge without sending the infraternal server's session cookie to the
   app. Prove that a visitor who changes edge gets correct authorization.

## E4. Who can remove a failed edge from DNS?

A DNS write credential can make a hostname point at another address or take
it offline. An infraternal server with a credential for all publication
records could redirect or remove all of them. On a provider where the same
credential can edit DNS-01 records, it can also help obtain a browser-trusted
certificate. Keep traffic and DNS-01 credentials separate and outside the
infraternal server. HTTPS checks and DNSSEC protect different parts of the
path. They do not prevent an authorized DNS writer from changing the answers.

| Option | Safety | Availability | Effort |
| --- | --- | --- | --- |
| Each edge gets a token for its own record | A stolen token affects only that edge's record if the DNS provider enforces the exact scope. A general token for the hostname may let it edit sibling addresses. Even a token for one record can redirect traffic for that address unless the allowed value is fixed. | An edge can withdraw itself while it is running. A crashed or cut-off edge cannot use its token. Automatic removal still needs a checker or a DNS service that expires registrations. | Issue and rotate credentials for each edge. Verify per-record scope with the provider. A and AAAA records for the same name can each have several values. |
| Owner device signs DNS changes | The DNS updater verifies owner approval for the hostname and addresses. The server can pass along signed changes. It cannot approve its own addresses. Protect against replay and keep a way to revoke the signing key. | Signing each removal needs an available owner device. A signed standing policy can let an independent checker remove or restore approved addresses while the owner and server are offline. | Set up an owner key and recovery, a verifier, and a DNS updater outside the infraternal server. Standard DNS providers may need an owner-controlled updater to enforce the signature. |
| Edges vote | One edge cannot remove another if an independent updater enforces a quorum of authenticated votes. Colluding edges or a shared probe failure can still cause false removal. Restrict votes to the addresses the owner approved. | With two edges, a majority cannot act after one fails. A rule that lets the survivor act alone gives it unilateral power. With more edges, partitions can still block a quorum. | Manage voter identities and membership, decide when votes expire, and handle partitions and recovery. A DNS updater still has to apply the result. |
| No automatic removal | Keep DNS access with the owner. Require an owner edit for removal or a new address. This gives the product no automatic DNS write authority. | Some clients retry another address. Others can be slow or fail. A short TTL helps after an owner edit. It cannot remove an address still in the authoritative answer. | Lowest setup effort. The owner must notice and remove failed addresses by hand. Keep health reports and a manual recovery procedure. |

DNS update standards distinguish changing an individual address from
changing the whole set. They also describe access rules by name and record
type. Check the provider's permissions before giving any edge a token.
[DNS UPDATE](https://www.rfc-editor.org/rfc/rfc2136.html#section-2.5) · [Secure DNS UPDATE](https://www.rfc-editor.org/rfc/rfc3007.html#section-3)

**Approved decision (D403, owner, 2026-11-29, #640).** The owner device
signs the standing DNS policy for the hostname and its approved edge
addresses. An independent DNS updater verifies the policy. It uses health
checks to remove failed addresses and restore them when they recover.
New addresses need a fresh owner signature. The updater can act while the
owner device is offline. The infraternal server holds no DNS credential.
[Decision record](../../DECISIONS.md)

The proposed policy also binds the addresses to their edge identities.
The updater rejects older or expired policy and needs a way for the
owner to withdraw a lost edge or key.

The updater and its DNS provider are part of the trusted system. Prefer
provider-enforced scope for the publication records. If the provider only
offers zone-wide writes, use a separate publication zone where practical
and keep that credential with the independent updater. If the owner cannot
accept the remaining credential scope, use manual DNS removal. Keep local
route cutoff and grant revocation even after a DNS edit. Clients can still
use cached addresses. [Stale DNS](https://www.rfc-editor.org/rfc/rfc8767.html) · [Client retry](https://www.rfc-editor.org/rfc/rfc8305.html)

**Open.** Confirm whether an individual public route can require immediate
cutoff. Measure cached DNS behavior and false removals in a fixture.
