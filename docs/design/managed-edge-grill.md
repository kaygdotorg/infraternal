# Managed edge follow-up grill

The owner decided on 2026-11-29 that more than one edge can serve the
same hostname at the same time. This is active-active high availability.
E1 and E2 below answer the owner's follow-up questions. The recommendations
in E1–E3 are proposals for review. [Owner discussion on #640](https://git.kayg.org/kayg/infraternal/issues/640) · [Earlier grill](proxy-and-hosted-grill.md)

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

**Recommendation for review.** Close sign-in routes once the disconnect is
detected. Keep public routes for a short lease that starts at the last
confirmed policy renewal. Continue new public requests and existing public
streams during that lease, then close both. Give the service endpoint its
own deadline for remote routes. Use the earlier effective cutoff. A known
revocation or local operator shutdown overrides every lease. A reconnect
can reopen a route only after the edge applies a fresh policy snapshot.

A lease needs a hard upper bound, a clock that continues across suspend,
and a safe rule for restart. A cold start should require fresh authority.
A cached policy, an open TCP socket, and a partial update cannot renew a
lease. Show the operator the time left and whether the edge has stopped
serving. Set the lease and disconnect detection limits only after measuring
the cost of reconnects and agreeing how long stale public access is
acceptable. Confirm whether an explicit strict cutoff per public route is
needed.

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

**Recommendation.** Use several A or AAAA records for the first option.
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

**Recommendation.** Use separate edge keys and persistent local ACME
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

**Owner choices.** Confirm separate certificates and health-controlled
DNS as the initial design. Choose who runs the health checker and holds the
traffic-record credential. Confirm the maximum public lease and whether a
publication can ask for an immediate cutoff. Prove false removal, cached
addresses, certificate renewal, open streams, and a server split in a
fixture before a live cutover.
