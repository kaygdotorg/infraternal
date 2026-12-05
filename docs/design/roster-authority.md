# Machine roster authority

Design proposal for D449 and [#763](https://git.kayg.org/kayg/infraternal/issues/763).
D449 replaces D133 and D168. D151 informs device key custody, D416 keeps
existing connections working through coordinator outages, and D434 sets the
signature and key exchange. D427, D432 and J1527 govern the separate authority
to use a session. The options at the end need owner approval.

A peer trusts a machine while its pinned roster authorizes that machine's
key. No CA key lives on the coordinator. A partition can keep a removal
from a stale peer indefinitely. The main design choice is who can admit
an unattended machine without handing that authority to the coordinator.

## Roster and signatures

Each deployment starts with a randomly generated 32-byte deployment ID and a
generation-zero snapshot. Each verifier pins the deployment ID and the exact
genesis digest, or pins a specific later checkpoint out of band. An admin
device, the installed provisioning flow, or an existing trusted peer supplies
that pin through an authenticated pairing channel. A URL, a coordinator
response and the old CA alone cannot supply the first pin. An ordinary web
page served by a compromised coordinator cannot protect its own verifier or
private keys. The browser flow needs a trusted client and trust established
outside that page before it can make the same claim as a native peer.

Use one canonical byte representation. The proposed header has a fixed
four-byte format marker, the deployment ID, an unsigned 64-bit generation,
the 64-byte parent digest and a one-byte object type. All integers use big
endian. Genesis uses an all-zero parent. Reject overflow, duplicate fields,
unsorted keys, unknown types, invalid values, over-limit lengths and trailing
bytes before publication. Encode variable arrays with fixed-width counts.
Encode tags as sorted, unique opaque IDs. Keep display names and endpoints
out of the roster. A verifier can use an untrusted endpoint hint to reach a
peer, then still has to prove its identity. Define and test exact limits for
bytes, records, tags, proofs and pending objects before exposing the parser.
A 10,000-machine snapshot already needs about 20 MB in the measured format,
so use bounded streaming or a bounded control transfer with backpressure.

| Object | Signed content |
| --- | --- |
| Genesis | Header, ordered administrator device keys, machine records, typed service delegations and any recovery policy. Pin its digest out of band. |
| Delta | Header plus one typed operation. Add or remove a machine, replace machine keys, change machine tags or signed attributes, set or withdraw a delegation, issue or revoke a setup policy, consume a setup use, or change the administrator set. A replacement is one operation, with a proof from the new keys. No intermediate state admits both keys unless explicitly authorized. |
| Checkpoint | Mesh ID, generation, committed head digest and canonical full state including active setup counters and retirement state. When catching up from an existing pin, prove ancestry by replaying the missing chain. Use the checkpoint to restore a matching local pin or as an out-of-band bootstrap for a new peer. A fresh signature over a conflicting snapshot cannot advance an existing pin. |

A machine record binds its stable installation ID, composite identity public
key and exact WireGuard public key (when it participates in the mesh), plus
signed machine kind, mode, execution UID where applicable, and tags. A mesh
record also binds its assigned mesh addresses and any allowed route authority,
either directly or by a separate signed, typed policy object validated
before a route is installed. An ordinary member cannot claim the coordinator,
relay, grant signer or directory signer role. Service keys have separate
purpose and target scope. Preserve existing login and policy checks for the
person. Machine membership supplies machine identity only.

Use the D434 implementation from J1748, with separate contexts for genesis,
roster changes, checkpoints, enrollment, ordering, recovery and other
protocols. The bytes covered include the signer ID and all authority fields.
The generation ID is the SHA-512 of the canonical operation and authorization
metadata, excluding randomized signature bytes. Where several signatures
are required, sign the same canonical statement with the appropriate role
context. Validate each signing key against the parent state, and require both
halves of each composite signature. Check membership and key possession
before signing a join. Duplicate identity keys or WireGuard keys across
different live members are refused. A removed ID cannot be reused by a
different installation. Rejoining uses fresh keys and a new explicit approval.
Use a durable retirement record so replaying an earlier admission cannot
re-add an installation. Bound retained history and inactive policy records.
Preserve retirement conflict detection across verified checkpoints. A deletion
from the active set must never give an old signed admission a new use. [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)

### Administrator devices and concurrent changes

Each admin device owns its own composite signing key. Bind local use of that
key to the administrator's passkey with user verification. The passkey
unlocks or unwraps the device key locally. It signs no transferable roster
credential itself. Where PRF is available, use a separate passkey-derived
wrapping context from D151 Secrets. Confirm the operation and displayed
fields against the bytes that device signs. Treat a compromised unlocked
device as a stolen admin key. A general D151 account recovery key does not
silently recover roster signing authority.

To add a device, an existing roster admin approves the candidate key and its
account after the candidate proves possession and completes its own passkey
ceremony. Remove the exact device key with an approved change. An account
removal removes all of that account's roster keys in one operation. A
coordinator role edit alone cannot grant or withdraw roster authority.
Prevent removing the last active administrator in a normal transition. A
remaining signer can replace a lost device and remove the lost key. If all
signers are gone, existing peers can use their pinned state. Recovery must
follow a policy pinned before the loss or require explicit out-of-band
re-pairing. There is no automatic recovery from a restored coordinator
database.

The generation number alone cannot order two valid children of one parent.
Under option 1a, a separate ordering and enrollment service commits at most
one child per parent in a durable transaction and countersigns that exact
child. Admin devices still sign admin operations. The service has no admin
key and cannot order an unauthorized admin change. A concurrent request
loses the compare-and-swap, reads the new head, and obtains approval for the
new operation. A retry of the same committed operation returns its exact
receipt. A restored service must prove its durable state continued from the
last committed head before accepting writes. Start with one writer and no
automatic failover. Backups alone do not fence a second writer. Stop writes
when that proof is unavailable. Existing peers keep their pinned state.
Option 1b uses a single designated admin device as the writer and avoids
an online ordering key, with the enrollment limits below.

## Setup keys

Proposed setup key format is unpadded base64url of a fixed type marker,
canonical admin-signed policy and a random 256-bit bearer secret. The policy
contains deployment ID, policy ID, signing admin ID, inclusive start and
exclusive expiration in Unix seconds, maximum uses, exact allowed tags,
machine constraints and a SHA-512 commitment to the bearer secret with its
own domain. The policy must be in the committed roster before its first
use. Offer it through a trusted install flow. Keep the bearer out of URLs,
process arguments, logs, diagnostics, roster history and backups. The
installer can read it on a private file descriptor.

For 1a, transmit the secret directly to the independent enrollment service
over an authenticated encrypted channel. If the coordinator carries the
packets, it sees ciphertext. The service verifies the active policy and
checks its own trustworthy time. It verifies a fresh composite identity proof bound to the exact requested
key tuple and this enrollment request. For mesh installs, prove possession
of the WireGuard key in a restricted enrollment handshake before publishing
the record. That pending path has no mesh traffic or route authority. The setup key can add a normal machine with the exact
authorized tags. It cannot update an existing member, confer service/admin
roles, or create further keys. The service makes the use count and the
ordered add one durable transaction, keyed by policy ID and installation
request ID. The receipt binds use number, accepted time, policy ID and
complete machine record. Retrying the same request returns the same result.
Changing keys under the same request ID is refused. No count is restored
when a machine is removed, and a lost reply cannot spend another use. Peers
replay and validate increments, signed scope, expiry at acceptance, and
uniqueness. They never trust an unsigned coordinator count or the
installer's clock. Expiring a setup policy stops new claims. Machines already
admitted must be removed separately. Removing an issuing signer cancels its
unspent policies unless the same admin change explicitly reauthorizes them.

The writer needs an independent host, key custody, clock and rollback-safe
state. Its compromise is a separate threat from coordinator compromise. It
can consume the remaining uses of policies it can exercise, lie about
acceptance time, fork its own log, or stop progress. Its signature cannot
authorize unrelated admin changes. Peers still check policy scope and
per-history caps. Losing the clock, counter or service blocks new claims.
There is no safe global use counter for an unbound bearer token that a
coordinator cannot forge if two partitions can independently accept its last
use. For 1b, the admin pre-signs admission for an exact batch of machine key
pairs. Each slot admits only its bound keys. The next connected admin
commits those admissions. An unknown machine cannot join unattended with
this option unless it first supplies its keys.

## Connection and WireGuard checks

1. Use TLS 1.3 over QUIC/TCP and the inner TLS over the HTTPS WebSocket
   carrier. Require D434's X25519MLKEM768. Both sides prove possession of
   the roster-bound composite identity. Prefer mutual TLS raw public keys
   if the chosen provider can handle that composite signature scheme on
   all first-party transports. The alternative is a two-sided composite
   TLS-exporter proof within the existing first protocol flight, with
   distinct directions and both IDs in the proof. Until proof completes,
   permit only bounded trust synchronization and the identity exchange.
   Do not ship a classical-only first-party handshake. RFC 7250 defines
   raw key carriage. The composite TLS scheme is still an Internet-Draft.
   Neither is proof that the pinned provider implements this combination.
   [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250.html),
   [TLS composite ML-DSA draft](https://datatracker.ietf.org/doc/draft-ietf-tls-composite-mldsa/)
2. Look up the presented key in the current verified roster and check
   expected node ID, role and scope. A dialer can index by its expected
   peer ID. An incoming raw-key handshake can index by presented key,
   then match the complete key and recover the signed node ID. Build
   any reverse index when publishing the generation. The handshake proof binds the live
   connection to that key. A self-signed wrapper, if the TLS provider
   needs one to carry a key, has no independent authority. Pin the exact
   public key and enforce the proof. Bind any resumption state to the
   deployment, both identities and current roster authority. Reject
   removed peers on resumption and accept no authorization in 0-RTT.
   Recheck membership before exposing a stream if the local generation
   advanced during setup. No roster signature or disk access is required
   on an unchanged-generation connection.
3. Derive WireGuard peer configuration from the validated installation ID,
   exact WireGuard key and signed allowed addresses or route policy. Require WireGuard's own key proof and bind the D434
   ML-KEM-1024 exchange and installed PSK to this tuple on both ends.
   Rebinding the transport address does not change identity. Drop the old
   key, PSK, routes and cached sessions after removal or key replacement.
   Preserve the existing flow for names, candidate paths, permitted
   routes and policy. A coordinator-supplied map cannot install an
   unsigned identity/key binding.

Roster authentication and connection proof have different costs. One
verification per new generation avoids a second roster cryptographic check
on every connection. TLS still has a peer proof. If that proof moves out
of TLS it adds work even on a cache hit. Verify both the wire bytes and
wall-clock setup against D434's TLS path before choosing the carrier.

## Pins, gossip and offline behavior

Write the deployment ID, generation, digest and reconstructible verified
state atomically before using a new generation. Recover from disk before
admitting connections. Use one verifier per deployment and candidate digest,
bounded in-flight work, and durable compare-and-swap on the parent pin.
Publish a consistent read view. During application, refuse a removed
identity in user space before it can start a new operation and release the
kernel peer, route and PSK. If kernel teardown fails, block the removed
identity's traffic fail closed and surface the error. Close connections and
stream admission for removed identities while preserving unrelated sessions
and preserving the shell on a host when the session policy permits.

Exchange the head tuple in reconnect control traffic and ask the coordinator
or a reachable peer for the missing suffix on **every** reconnect. Equal
heads need no extra round trip or verification. An older head supplied by
a peer does not undo the local pin. If its key remains authorized, the up-to-date
peer can offer the missing updates. If its key was removed, refuse normal
traffic even if it presents an old signed roster. A bounded trust sync
path can accept signed material before authorizing data. Serve full
roster records only to an authenticated peer or authorized enrollment.
Unknown or newer unverified heads authorize no traffic. Reject a claimed descendant if it cannot prove ancestry. Verify
both sides of a suspected fork before flagging it. Retain the verified last
common state for diagnosis, halt new admissions and authority changes for
the deployment, and fail closed for identities or authority that depend on
the fork. Resolve a verified fork through a separately pinned recovery
action or re-pair. A higher number alone cannot resolve it.

Gossip a committed update over live control streams and on reconnect. Retry
on delivery or reachability events. No roster timer, periodic poll or
expiry wakeup is needed. Cache at least the pinned state and enough history
to recover or supply ancestry. If an old peer is farther back than the
retained authenticated history, re-pair it through a trusted checkpoint.
Do not accept a current-looking snapshot to skip an unproven gap. A disk
image rollback can roll back its local pin too. Use trusted monotonic
storage where available or an independently retained pin for restore.
A coordinator restore alone is never proof of freshness.

If an isolated node can still reach known peers under its pinned roster,
it can reconnect and keep authorized traffic flowing. Unknown joins and
authority changes wait for the writer. An isolated peer has no way to
learn that a machine was removed elsewhere. The old key can still
authenticate to peers that have not seen the removal, including in existing
links. This window lasts until they pin the removal and finish teardown.
It is unbounded under permanent partition or selective withholding. No
machine certificate expiry caps it. Separately scoped permits can expire
sooner. A coordinator can withhold changes from peers that only reach it.
An honest direct or relayed gossip path that delivers the signed update
closes that peer's window without trusting the coordinator.

### Relay transport and the directory

A relay keeps its own persistent transport key and proves possession on
each reconnect. Its roster record carries the relay role and stable relay
ID. The coordinator runs a relay only under an enrolled node identity, as
for any other relay. Remove the seven-day relay leaf, the half-life renewal
and the leaf expiry timers on relay connections. During an outage, clients
can reconnect to a known relay on their cached roster and directory. The
relay uses its own verified state to check membership. Relayed traffic
still needs the endpoint's proof and end-to-end protection. Directory
permission follows D441 and is checked again on reconnect. Losing an endpoint
can prevent reachability even with a valid relay identity.

Replace D441's CA certificate with a typed roster delegation that names
the dedicated composite directory key, its role, directory ID and key epoch.
The directory signature includes deployment ID, directory ID, key epoch,
and a monotonic directory revision. Peers keep that revision per authorized
epoch and check every selected relay against the roster. Endpoint hints in
the directory cannot add relay identities or give them more authority.
An admin changes or withdraws the directory key in a new generation. Peers
persist and apply that change, discard older-epoch directory updates and
fetch a current directory. A peer can keep known endpoint hints under local
policy and authenticate the relay independently. A peer behind the removal
uses its stale policy as described above. Directory, relay transport, and
session grant keys are distinct and never interchangeable.

### Invitation trust and device link cuts

Unify the invitation literals at `remote_http.rs:310`, `:751` and `:934`
behind one encoder for CLI, device and bootstrap consumers. Every invitation has one required
canonical public HTTPS origin and exactly one HTTPS trust choice. In
system mode verify the host name and the system roots. In pin mode verify
the server's presented SPKI and handshake proof against the explicit pin
for that origin. Disallow a redirect that changes the origin. Refuse
missing choices even when internal trust fields are present.
Carry mesh deployment ID, roster pin and expected bootstrap peer identity
as separate typed internal trust fields. Validate them before storing a
join result. Keep transport address hints separate from the public origin.
Apply identical validation in CLI, FFI, device pairing, and SSH setup.
[J1790 findings](https://git.kayg.org/kayg/infraternal/issues/765)

Register both native and HTTPS device links against the accepted roster
view, with registration synchronized against publication. For every accepted
generation, route the exact removed or replaced device key through the
existing cut signal. Include key replacement and removal of the parent
machine. Remove the ten-second per-link certificate ledger recheck and
certificate expiry branch. Cover update during admission, handshake/access
races, and a cut while a write is blocked. Keep deadlines for outstanding
requests and separate sign-in and permission cuts.

### Clock use

On the base, the one-second server monitor serves certificate recovery
eligibility, issuance and commit, plus CA expiry/status in the CA HTTP
status and local restart/control status. It is started from runtime and
passed to recovery through the remote listener. Remove it with both of
those consumers. Machine membership and directory permission are ordered
by generation, independent of wall time. Setup claims still need
trustworthy time on the issuer. Session permits, offline passes and public
HTTPS also still have their own time checks. Keep the permit's clock
guards and enforce setup time on a claim using trustworthy time and
durable high-water state, failing closed when time is untrusted. No
instance of the deleted coordinator sampler is needed for idle roster
verification.

## Session permits and offline passes

J1527's `session.permit` deals with authorization for a person. It checks
the target node, rules, sign-in, login account, client proof and operation.
Keep the permit signing key distinct from those for machines and the relay
directory. In the proposed design, give an explicit roster role the
ability to delegate short-lived composite grant subkeys. Preserve the
J1527 cap on subkey and permit lifetime, including clock skew rules.
Bind the signed delegation to the mesh, grant epoch, role and scope.
A cached delegation check is separate from checking each permit and the
client's live exporter proof. Use the roster to withdraw the publisher.
If the publisher can renew its operational key, compromise of the
publisher permits forged grants until its removal reaches the peer.
The short lifetime bounds theft of one operational subkey only.

For D432 offline use, follow J1527's rule for when the node may accept
a pass. Bind it to the client key and sign-in, target and scope, and cap
it by the sign-in expiry, seven days, and grant subkey validity. The node
determines the coordinator outage and uses its local rule high-water
marks and signed ends. Keep end markers long enough to cover outstanding
offline passes, including existing skew. On receipt of a newer roster,
deny a removed machine, a removed device subject, or a pass from a withdrawn
grant authority even if the pass is still within its lifetime. A client
that has no machine entry still proves its scoped permit identity, and
machine membership alone grants it no terminal access. Avoid making every
unrelated roster change invalidate passes. Bind them to the relevant
identity and delegation epochs. A roster cut ends machine authentication.
A sign-in end or rule change closes the relevant person's sessions even
if both endpoint identities stay enrolled. Device removal under D427
triggers both the device roster cut and the linked Console sign-in end.
[J1527 offline rules](https://git.kayg.org/kayg/infraternal/src/commit/d02b866d47607185037505df4748dcb484370582/docs/design/node-offline-rules.md),
[J1527 grant key lifetime](https://git.kayg.org/kayg/infraternal/src/commit/d02b866d47607185037505df4748dcb484370582/docs/design/node-sign-out-and-grant-key-lifetime.md)

## Lockstep cutover from D168

1. Use a verified release on the owner's device to build a proposed new
   roster. Inventory existing machine IDs and key fingerprints independently
   of coordinator claims. Each machine generates or loads its D434
   credentials locally and proves possession. An old certificate is a
   reconciliation hint. A CA under coordinator control cannot authorize
   its own import. When the owner cannot verify a machine, set it aside
   for explicit re-enrollment. Prepare the relay, directory and grant
   delegations and the recovery or re-pair plan at the same time.
2. The admin approves the inventory and signs genesis. Distribute the
   exact trusted pin and roster with the signed update or authenticated
   pairing. Stage it off the active path, and validate each machine's
   pin, credentials and process reachability before the explicit switch.
   Leave a recovery channel outside the mesh. No permanent dual-verifier,
   CA fallback, version negotiation or dormant old-mesh path. Machines
   offline at the switch use the verified upgrade and re-pair flow when
   they return.
3. At activation, invalidate the old CA's authority, outstanding D168
   invitations, tickets, cached relay chains and CA-signed permits.
   Reissue permitted sessions on the new authority. Keep unrelated
   rows such as names, install records, audit and shell state. Plan for
   a reconnect during the cutover. After peers switch, a rollback must
   keep the roster pin and compatible new verifier. Recover using a fixed
   release or explicit re-pair if no such release is available. Restart
   cannot silently revive CA authority.
4. Remove deployment CA material from active state and backup restore
   inputs, including wrapped copies, recovery proofs and inherited
   signer handoffs. Retain audit records on what was retired and when.
   An old external backup can still contain an old key. Peers have
   already stopped accepting it. Keep public HTTPS trust, ACME,
   release signatures and unrelated key hygiene. This is a one-time
   coordinated authority switch. It adds no routine migration path.

## Trust and failure cases

| Case | What the design protects | Residual exposure |
| --- | --- | --- |
| Coordinator is controlled by an attacker | A peer with an authentic pin accepts only authorized descendants. The coordinator cannot add a machine, restore a removed member, change a WireGuard binding, or spend a setup key by altering its database. | It can withhold or delay updates, misroute discovery, serve hostile UI to unpinned browsers, deny service and misuse any grant/directory roles actually held by that coordinator. D416 still trusts it for some session policy. |
| An ordinary machine or client device is stolen | A committed removal or key replacement cuts links when a peer accepts that generation. Separate login sign-out and rule revocation still apply. | A usable stolen private key works as that device until a peer learns the cut. An isolated peer can remain stale indefinitely. A stolen client with a valid proof key and offline pass can use the pass within the separate J1527 limits. |
| An unlocked administrator device is stolen | Remove its signing key using an authorized remaining admin and stop its outstanding setup policies. | A thief able to exercise the admin key can authorize that admin's scope until the removal is committed. If a sole admin key and recovery are both lost, the mesh needs re-pairing. |
| An unused setup key is stolen | Limits are checked by the independent use counter and by peers. A stolen key cannot amend the roster outside its permitted claims. | A bearer can use the remaining quota before expiry or revocation. Already admitted malicious machines need explicit removal. Prefer short validity and minimal tags, which can carry real access. |
| A peer disk is restored or a writer forks | Peers refuse conflicting ancestry and keep the highest verified pin across normal restart. | A verifier whose disk and independent pin are both rolled back can accept stale state. Recovery requires an independent current pin or explicit re-pair. A compromised writer can deny updates and create a detectable fork. |

## Code map and planned deletions

Source anchors use dev `e340ddce3f55a87b7dd9722010e7f2ede8f13be5`.
J1527 anchors below are on `d02b866d47607185037505df4748dcb484370582`.
Production files that get aliases, fixtures or imports removed should be
checked again at implementation time as the dependent branches land.

| Path and line | Change |
| --- | --- |
| `crates/infraternal-link/src/enrollment.rs:36,71,85`, `join.rs:284,324,433,673`, `identity.rs:67,98,125` | Replace invite and response shapes, CSR/leaf chain checks and sign/verify adapters. Keep explicit HTTPS trust and private key custody. |
| `crates/infraternal-server/src/remote_http.rs:310,364,420,604,751,934,1029`, `bootstrap_runtime.rs:252`, `bootstrap_remote.rs:904`, `crates/plugins/ssh/src/bootstrap.rs:224` | One invitation producer format. Route interactive approval and setup redemption to roster authority. Retain guarded bootstrap and origin checks. Delete CA-unlocked conditions and certificate responses. |
| `crates/infraternal-server/src/enrollment.rs:149,242,469`, `remote_enrollment.rs:82,212`, `remote_promotion.rs:518,577,646,708`, `remote_successor.rs:1` | Replace host, device and promotion ticket admissions with committed roster operations. Preserve retry, root upgrade, execution UID and installation fencing. Delete certificate issuing, renewal and the CA path for successors. |
| `crates/infraternal/src/up.rs:1036,1478`, `remote.rs:597`, `crates/infraternal-tunnel-ffi/src/lib.rs:320`, `crates/infraternal-status/src/enrollment.rs:1` | Stage and persist pins and local key proofs in CLI, root handoff and native enrollment. Remove retained certificate material from the active link state. |
| `crates/plugins/remote/src/remote_tls.rs:248,283,314,628`, `remote_quic.rs:76,117,139,168`, `remote_bindings.rs:172`, `crates/infraternal-agent/src/remote_client.rs:17,197,281`, `remote_websocket.rs:385,449` | Reuse the same verifier for QUIC, TCP and inner TLS. Replace certificate and expiry extraction with verified roster identity, generation sync and verified path binding. Keep outer HTTPS checks. |
| `crates/infraternal-server/src/remote_accept.rs:1`, `remote_agent_http.rs:219,254,349`, `remote_runtime.rs:830,1255,1301`, `remote_guard.rs:386,440,678`, `remote_authority.rs:89,131,171,517,731` | Validate identity and installation scope, then publish cuts from accepted roster changes on all transport paths. Remove fingerprint admission, rotation overlap and certificate deadlines. Keep reports, cleanup authorization and transport limits. |
| `crates/infraternal-server/src/remote_device_link.rs:71,269,331,384,552,574`, `remote_device_mesh.rs:120,144`, `remote_removal_http.rs:151,288`, `remote_removal.rs:448` | Cut live device and host links on roster publication, including key replacement. Remove expiry and the ten-second device recheck. Keep uninstall, local retirement and signed cleanup receipts with explicit scope. |
| `crates/plugins/mesh/src/store.rs:208,292,505,1327,1548,1634,2274`, `api.rs:714,824`, `wireguard.rs:782,788,3117,3141`, `node_state_delta.rs:203`, `crates/infraternal-server/src/plugins.rs:1514` | Bind configuration and persisted peer state to verified keys and generation. Route cuts through both kernel and userspace engines. Preserve access-rule policy and path discovery. Integrate D434 ML-KEM before installing the PSK. |
| `crates/plugins/relay/src/tls.rs:117,223,238,262,331,376`, `relay.rs:1180,1284`, `client.rs:1`, `crates/infraternal-server/src/relay_role.rs:44,89` | Node-owned relay identity, roster-backed relay/directory authorization, epoch replacement and reconnect validation. Delete relay expiry, CA-chain checks, leaf issuance and renewal in server and relay plug-in. |
| `crates/infraternal-server/src/ca.rs:117`, `ca/wrapping.rs:1`, `ca_bootstrap.rs:114,149,203`, `ca_administration.rs:115,192`, `ca_membership.rs:1`, `ca_copies.rs:1`, `ca_memory.rs:47,55`, `ca_http.rs:60,378`, `ca_handoff.rs:22,97`, `ca_handoff_binary.rs:1`, `ca_status.rs:67`, `server_leaf.rs:98,113,165,327` | Delete deployment CA bootstrap, sealed copy management, unlock/status endpoints, private signer handoff and internal server/relay leaf issuance. Replace roster admin and role operations on device. Preserve independent private-key hardening. |
| `crates/infraternal-server/src/runtime.rs:508,516,575,601`, `remote_startup.rs:36,69,118,171`, `clock_health.rs:46`, `crates/infraternal/src/remote_server.rs:60,108`, `restart.rs:248,328,672`, `server_adopt.rs:311,383`, `main.rs:1022,1120` | Start from public pinned state, change restart/readiness reporting, and delete inherited CA startup states and the CA clock sampler. Preserve unrelated backup, adopt and public endpoint checks. |
| `crates/infraternal-server/src/remote_renewal.rs:37,193`, `remote_recovery.rs:254,536,552`, `identity_rotation.rs:228,314,599`, `crates/plugins/remote/src/remote_renewal.rs:1`, `remote_recovery.rs:1`, `identity_rotation.rs:407`, `crates/infraternal-plugin-api/src/channel.rs:30`, `crates/infraternal-agent/src/daemon.rs:1378`, `daemon_writer.rs:44` | Delete live renewal proofs, ACKs, half-life schedules, expired-leaf recovery ALPN and certificate rotation protocol. Key replacement remains an authorized roster operation. |
| `crates/infraternal-server/migrations/0015_remote_identity.sql:3,16,26`, `0017_ca_administrators.sql:1`, `20261105020356_remote_identity_rotation.sql:1`, `20261105020607_remote_certificate_recovery.sql:1`, `20261130060800_ca_copy_retirements.sql:1`, `20261130120100_people_ca_grants.sql:1` | Remove runtime readers/writers for D168 tables and fields. Keep historical migrations immutable if required by the migration runner. Preserve unrelated host inventory and audit history. |
| `apps/tracer/src/canvas/addhost/wizard.ts:610`, `model.ts:355`, `apps/tracer/src/canvas/views/settings-body.on-demand.ts:38`, `packages/ui/src/settings-panels.ts:112`, `inbox.ts:4` | Replace CA status, unlock panels and add-host lock flow with approved roster and signer flows. Pair through the trusted local key boundary. Update fixtures, CLI/user docs, endpoints and runbooks that describe D168. |
| J1527 `contracts/node-service.md:1`, `crates/infraternal-server/src/websocket/session_permit.rs:56`, `grant_key.rs:77,89`, `node_sign_in.rs:1`, `crates/plugins/remote/src/node_permission.rs:264,326,352,461,612`, `node_transport.rs:105,139`, `crates/infraternal-agent/src/node_service.rs:424,479` | Replace embedded CA-signed grant and listener credentials with purpose-bound roster authority, preserving permit rules and direct session revocation. Extend the offline-pass design with the new authority and local roster cuts. |

One shared roster verifier and pin store should serve native, tunnel and
relay code. Replace CA fixtures with proof of signer-set changes, expiry
and exactly-once setup use, fork rejection, crash and restore behavior,
partition healing, replay, cut during stream admission, and reconnect
over each transport. Preserve the existing policy, permissions and
uninstall tests that do not depend on CA semantics. Update CA cold-restart
claims in `docs/operations/deploy.md:6`, `crates/infraternal/src/restart.rs:222,567`
and `scripts/real-device-qa-runner/checklist.sh:58`.

## Measurements

The attached logs on [#763](https://git.kayg.org/kayg/infraternal/issues/763)
cover the same standalone release harness on ARM build01 and x86 compute01.
They use `infraternal-sig` from J1748 at
`185bf126c7decdaf8ad898b5c3455420147440a0`. The harness times verification and
construction of an ordered index for a snapshot, then verification and
insertion of a one-machine successor against the pinned digest. It computes
the SHA-512 digest, uses one real composite signer, and fills machine
public-key fields with synthetic bytes of the target widths. The snapshot
has one admin, zero tags and fixed-width records of 2,034 bytes. The
fixture omits optional metadata, proof of possession, all ordering service
costs, network and durable I/O. One extra composite signature from the
ordering service adds at least 3,389 bytes with its signer ID and needs a
separate verify. The fixture's add size is 5,532 bytes. Private memory
measures the retained serialized buffer plus index over the warmed
process baseline using Linux `smaps_rollup`. It excludes the transient old and new view overlap at publication. Size limits
need room for that overlap. The SHA-512 digest is computed separately from
J1748's message prehash. A signed checkpoint statement that includes the
digest could avoid rehashing the whole snapshot inside signature verification.
Measure that encoding separately if adopted.

Each host runs three passes, pinned to one allowed CPU on its shared VM.
Each pass reports p50 and p99 for 501 snapshots and 1,001 additions.
Latency cells give p50 / p99, each taken as the median across three passes. The two VMs were shared and the times varied between passes.

| Machines | Snapshot bytes | ARM snapshot ms | x86 snapshot ms | ARM add µs | x86 add µs | Private KiB ARM / x86 | ARM added lookup ns | x86 added lookup ns |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 10 | 25,844 | 0.087 / 0.176 | 0.368 / 0.476 | 65.6 / 138.1 | 194.5 / 362.5 | 36 / 32 | 4 / 28 | 35 / 140 |
| 100 | 208,904 | 0.286 / 0.396 | 1.909 / 2.273 | 65.6 / 150.5 | 192.2 / 253.3 | 220 / 220 | 13 / 43 | 106 / 208 |
| 1,000 | 2,039,504 | 2.386 / 2.572 | 11.978 / 18.995 | 65.8 / 169.4 | 158.1 / 237.4 | 2,068 / 2,064 | 41 / 124 | 146 / 315 |
| 10,000 | 20,345,504 | 23.438 / 26.667 | 123.313 / 183.047 | 65.8 / 155.5 | 143.4 / 251.2 | 20,544 / 20,228 | 77 / 170 | 277 / 511 |

The steady-state benchmark compares a cached lookup by expected peer ID
with the same key comparison using a preselected record. An incoming
raw-key reverse lookup and any extra index memory are outside the fixture. It performs zero roster signature
verifications per cached connection. A sub-microsecond lookup result is
an estimate of the roster contribution to connection setup. It does not
measure the transport handshake, resumption, the exporter alternative or
a network round trip. Before implementation can ship, compare p50/p99 time
to first authorized byte on fresh and resumed QUIC, TLS/TCP and relayed
paths, with equal heads and with a newer head waiting. Prove zero roster
verifications and zero new round trips on equal heads. Measure the first
connection after a new generation separately.

## Questions for the owner

1. **Who commits setup uses and orders changes?** (a) Use one independent,
   narrowly authorized service for exact-N unbound setup uses and ordering.
   It costs another trusted writer. (b) Prebind and pre-stage admissions to
   particular machine keys, with one designated admin writer. It has fewer
   moving parts, but cannot offer unbound last-use redemption while the
   admin is unavailable. **Recommend (a)** if installs must work before the
   machine's key is known. Both block new writes when their writer is lost.
2. **What happens if all admin devices are lost?** (a) Require out-of-band
   re-pairing. Add a second passkey-backed admin device before removing
   the original. (b) Pin an offline, purpose-limited recovery key at
   bootstrap that can rotate the admin set, with explicit recovery proof
   and re-pairing if the writer or history is lost too. **Recommend (a)**
   for the first slice. It has one fewer key that could take over the mesh.
3. **How should the grant key renew?** (a) Allow a roster-pinned,
   grant-only publisher to delegate short-lived operational keys. (b)
   Require an admin to sign replacements or place grant issuance on a
   separate always-available service with its own key custody. **Recommend
   (a)** for D416 cold-start availability. Make the publisher exposure
   explicit and remove it by generation when its custody is lost.
4. **How should the link prove composite key possession?** (a) Use
   roster-bound TLS raw public keys with composite CertificateVerify.
   (b) Use the D434 composite exporter proof where that TLS support is
   unavailable and the proof can ride the existing first flight.
   **Recommend (a)** if the existing provider and all first-party clients
   can implement it without a second round trip. Prototype before choosing
   or enabling either. Keep the public HTTPS trust choice independent.

## Slice 1 implementation (J1828)

Crate `crates/infraternal-roster` implements the roster with owner choices
Q1 a (roster keeper) and Q3 a (permit publisher). Q2 stays open behind the
`AdminKeyProvisioner` trait. Q4 (link proof) is prototyped separately in
J1829. Nothing calls the crate yet. The server opens the keeper in a later
slice, once a genesis exists.

| Design item | Where | Notes |
| --- | --- | --- |
| Canonical format and limits | `codec.rs`, `limits.rs`, `record.rs` | Marker `IFR1`, big endian, sorted unique keys. Limits: 16,384 machines, 64 MiB snapshots, 64 KiB changes. |
| Genesis, change, checkpoint | `object.rs` | Genesis is signed by every admin and the keeper. A checkpoint is authenticated only by its pin. |
| Operation rules | `apply.rs` | One admin signature and the keeper countersignature. New keys prove possession. Retired IDs and keys never return: removed machines, removed admin keys, and withdrawn or replaced delegations (ID and key). A key is refused when either half (Ed25519 half or ML-DSA rho) was used before. Removals are never refused; adds are refused when live plus retired items reach the limit. |
| Verifier, forks | `verify.rs` | Two keeper-ordered children of one parent halt the verifier. It keeps serving its pin. |
| Pins on disk | `store.rs` | Checkpoint, the last 64 changes with their ordering keys, change log and an atomic pin. A log behind the pin fails closed. A torn last append is cut off on load. `PinStore::offer` stores fork evidence, and the halt survives restart until a pinned re-initialization. |
| Gossip | `gossip.rs` | Head tuple of 108 bytes and the next step. No timers. |
| Roster keeper | `keeper.rs` | Own SQLite file and own key. Exclusive directory lock. Compare-and-swap ordering. Setup use counter keyed by policy and request. Continuity record and `observe()` halt. A replaced keeper stops ordering. `recover()` takes an admin-signed head. |
| Permit publisher | `permit.rs` | Grant subkeys capped at 24 hours plus 60 s skew. Refused after withdrawal or an epoch change. |
| D168 cutover | `cutover.rs` | A genesis plan that admits only machines that prove their new keys. Proven entries that claim the same ID or key are all set aside. |

Benchmark: `cargo run --release -p infraternal-roster --example roster_bench`.
Results are on [#763](https://git.kayg.org/kayg/infraternal/issues/763#issuecomment-127705).
At 10,000 machines, genesis verification took 16–19 ms on ARM build01 and
49–50 ms on x86 compute02. The design target was 23 ms on ARM.

Owner answers for slice 1 (2026-12-05):

- **Setup uses are never given back.** This amends the D370 line that
  returned the use of an expired, unredeemed receipt. A spent use stays
  spent, also when its machine is removed, so every peer can recount uses
  from the signed history. When the join UI is built, the Inbox shows
  "joined with key X but never came online" with a one-tap Remove. That
  item is a later slice with its own UI grill.
- **Keeper continuity is proven locally and by gossip evidence.** The
  keeper compares its database head with its continuity record and halts
  for good when gossip shows a change it signed that its database lacks.
  It does not wait for peer heads after a restart.
- **The keeper key stays an owner-only file (0600 in a 0700 folder) for
  now.** A TPM or OS keystore comes later, together with host keys, after
  measurement. A passkey-wrapped keeper key is rejected: it would bring
  back the cold-start lock that D449 removes.
- Snapshot keys are not parsed one by one. A key is parsed when it enters
  through a change, or when the genesis builder or cutover checks it.

Review fixes (J1862, 2026-12-05):

- **Keeper recovery.** An Unproven or Halted keeper resumes only through
  `Keeper::recover`: an admin signs the deployment, keeper ID, head
  generation and head digest. The keeper imports the changes it lacks and
  never resumes below a generation it may already have signed. How an
  admin device shows that head and asks for the signature is UI (D452).
  It is an open question on #763.
- **Keeper rotation.** After an admin replaces the keeper, the old keeper
  refuses every write. Handing the chain to the new keeper belongs to the
  slice that opens the keeper in the server.
- **Full retired lists.** A stolen machine can always be removed. At
  200,000 installations ever admitted, adds stop and the deployment
  re-pairs.
