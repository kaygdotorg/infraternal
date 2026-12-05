<!-- Control-plane JSON contract for Mesh nodes, tags, named grants, roles and subscriptions [154,163,164,180,187]. -->
# Contract: Mesh API

Status: additive v1 JSON contract for #108. The control plane stores and
authorizes inventory; WireGuard configuration and packet forwarding remain in
the later data-plane slice. The shared policy representations come from
`infraternal-mesh`.

## 1. Calls and results

Mesh actions use `Call` on control stream 0 (contracts/wire.md §4). The
`actionId` is one of the names below and `input` is its JSON object. A success
uses `Result { ok: true }` with the listed JSON value. A failure uses
`Result { ok: false }` with `{"error":"..."}`. Unknown fields are rejected.

| Action ID | Input | Success value | Required action |
|-----------|-------|---------------|-----------------|
| `mesh.list` | `MeshFilter` | `MeshSnapshot` | Any assigned Mesh management action grants view access, subject to its tag scopes. |
| `mesh.node.enroll` | `{"name":string,"public_key":[u8;32],"host_id":string}` | `{"node_id":u64,"revision":u64}` | Global `mesh.manage_nodes` |
| `mesh.node.observe` | `{"node_id":u64,"last_rtt_us"?:u64\|null}` | `{"revision":u64}` | `mesh.manage_nodes` covering every current node tag |
| `mesh.node.rename` | `{"node_id":u64,"name":string}` | `{"revision":u64}` | Global `mesh.manage_nodes` |
| `mesh.node.delete` | `{"node_id":u64}` | `{"revision":u64}` | `mesh.manage_nodes` covering every current node tag |
| `mesh.tag.create` | `{"name":string}` | `{"revision":u64}` | `mesh.manage_tags` |
| `mesh.tag.rename` | `{"name":string,"new_name":string}` | `{"revision":u64}` | `mesh.manage_tags` |
| `mesh.tag.delete` | `{"name":string}` | `{"revision":u64}` | `mesh.manage_tags` |
| `mesh.tag.member.add` | `{"tag":string,"node_id":u64}` | `{"revision":u64}` | `mesh.manage_tags` scoped to `tag`, or global `mesh.manage_tags` |
| `mesh.tag.member.remove` | `{"tag":string,"node_id":u64}` | `{"revision":u64}` | `mesh.manage_tags` scoped to `tag`, or global `mesh.manage_tags` |
| `mesh.grant.create` | `MeshGrantCreate` | `{"grant_id":u64,"revision":u64}` | `mesh.manage_grants`, covering every endpoint's tag scope |
| `mesh.grant.move` | `MeshGrantMove` | `{"revision":u64}` | `mesh.manage_grants`, covering the old, new and retained endpoints |
| `mesh.grant.delete` | `{"name":string,"review":string}` | `{"revision":u64}` | `mesh.manage_grants`, covering both existing endpoints. A deleted endpoint needs global authority. |
| `mesh.grant.rename` | `{"name":string,"new_name":string}` | `{"revision":u64}` | `mesh.manage_grants`, covering both existing endpoints |
| `mesh.role.define` | `MeshRoleDefinition` | `{"revision":u64}` | Global `mesh.manage_roles` |
| `mesh.role.assign` | `{"user_id":string,"role":string}` | `{"revision":u64}` | Global `mesh.manage_roles` |
| `mesh.rotation.get` | `{}` | `MeshRotationSettings` | Server owner (`server.configure`) |
| `mesh.rotation.interval.set` | `{"rotation_period_secs":u64,"expected_revision":u64}` | `{"rotation_period_secs":u64,"revision":u64}` | Server owner (`server.configure`) with fresh passkey confirmation |

`MeshFilter` is `{"tag"?:string,"cursor"?:{"revision":u64,"offset":usize}}`. IDs are positive integers no
greater than SQLite's signed 64-bit maximum. A node public key is exactly 32
nonzero bytes; private keys are never accepted by this API.

### Authenticated host binding (#173, D164/D166/D235)

`host_id` is required (#722). It is the canonical lowercase hyphenated UUID of
an existing, unrevoked `remote_hosts` identity. Global `mesh.manage_nodes` authorizes its
binding to the new mesh node. Enrollment records that binding and clears that
host's mesh removal tombstone in the same transaction; duplicate bindings are
refused. A missing or revoked remote host is refused without a revision change.

A request without `host_id` is `invalid input`. An unbound row saved by an
earlier release stays in the inventory, where it can be removed. It gets no mesh
address, appears in no peer list, and rules that name it stay dormant (#722).
Its public key never permits an authenticated host to attach to that node or
inherit its grants.
Automatic joining allocates a fresh identity when no host binding exists; a
conflicting public key or retained removal tombstone is refused. An already
bound host retains its mesh node identity and addresses across key rotation.
The reserved server identity is bound only through the trusted server channel.

## 2. Shared policy and inventory shapes

Endpoints and port policies use mesh-core's serde representation:

```json
{"Node":7}
{"Tag":"prod"}
"All"
{"Ports":[{"protocol":"Tcp","number":443},{"protocol":"Udp","number":53}]}
```

`MeshGrantCreate` is
`{"name":string,"from":Endpoint,"to":Endpoint,"both_ways":boolean,"ports"?:TrafficPolicy}`.
Omitting `ports` means `All`. An explicit `ports: null` is refused as `invalid input`
before any grant or revision is committed. A `Ports` list must be nonempty and each port
must be in 1..=65535. `None`, user endpoints, and endpoints that do not exist
are not accepted for a grant. `both_ways` permits new connections to be
initiated from either end. `MeshGrantMove` is
`{"name":string,"side":"from"|"to","endpoint":Endpoint}` and retains the
grant name and traffic policy.

A listed grant is `{"name":string,"arrow":{"id":u64,"from":Endpoint,"to":Endpoint,"both_ways":boolean,"ports":TrafficPolicy}}`.
Its numeric ID is server inventory identity. Layouts refer to grants by name
only (D180).

`MeshNode` is `{"node":{"id":u64,"public_key":[u8;32],"host":string,"tags":string[]},"live":boolean,"last_seen":i64|null,"last_rtt_us":u64|null}`.
`last_seen` is Unix seconds and never decreases when observations admitted
before writer waits commit out of order. `live` is true when the newest
successful observation is within the 30-second live window. RTT is in
microseconds.
A node whose own listeners the coordinator checks from outside (#705, J1856)
also carries `"ingress":IngressResult[]`, absent when none is checked.
`IngressResult` is
`{"listener":"https"|"mesh","protocol":"tcp"|"udp","address"?:"ip:port","port":u16,"status":IngressStatus,"source"?:u64}`.
`IngressStatus` is `{"state":"checking"|"reachable"|"blocked"|"refused"}` or
`{"state":"not_checked","reason":"no_outside_machine"|"no_public_address"|"kernel_engine"|"target_unsupported"|"source_failed"}`.
`source` is the node that sent the probe. The result is runtime state: a
change resends each watch's snapshot without advancing the revision. The node
control messages `mesh.ingress.probe` and `mesh.ingress.expect` that produce
it are not part of this API ([outside check](../docs/user/40-mesh/15-outside-check.md)).
`MeshTag` is `{"name":string,"members":u64[]}`; member IDs are sorted.
`MeshSnapshot` is `{"revision":u64,"nodes":MeshNode[],"tags":MeshTag[],"grants":MeshGrant[],"next_cursor"?:{"revision":u64,"offset":usize}}`.
The snapshot is permission-filtered and read from one consistent database
transaction.

`MeshRotationSettings` is `{"revision":u64,"rotation_period_secs":u64,"hosts":MeshRotationHost[]}`.
Each `MeshRotationHost` is `{"node_id":u64,"name":string,"last_rotation":string,"next_rotation":string,"pending":boolean,"deferred_reason":("local_unsupported"|"peer_unsupported")|null}`;
the two timestamps are decimal Unix-second strings so clients can format them
without a platform date parser in the server. The default WireGuard period is
604800 seconds. Setting it requires a positive signed-64-bit value and the
current mesh revision; stale revisions conflict. The setting changes only the
WireGuard schedule. A node that has not negotiated dual-key rotation, or a mesh
with any such peer, reports a deferral and does not begin a rotation. Identity-key
rotation follows its separately specified seven-day schedule.

## 3. Names, roles and authorization

Node, tag, grant and role names are 1–63 lowercase ASCII letters, digits or
hyphens; a name cannot start or end with a hyphen. A host name is one such
single label. Node IDs are monotonically allocated and never reused after
deletion or restart (D180); the allocation high-water mark is persisted apart
from live inventory. Tag and grant names are stable references in layout documents.

For an automatically named bound host, the source order is a person's name,
the server name, a valid machine name from the host's bootstrap destination,
the last valid hostname from admitted-host inventory, then an unnamed label.
An IP address is not a machine name. The reported hostname yields to every
other host's bootstrap name, including hosts without a Mesh node. When
inventory learns a hostname after attach, the node is renamed and its new
revision is sent to live subscribers without another attach. Existing
`mesh-<host UUID>` placeholders are migrated to unnamed labels. The API shape
and `host` field remain unchanged (#236).

A view contains only the machines its viewer may see (the viewer's role scope),
and each appears under its real name, the one DNS answers to. A machine outside
the viewer's scope has no node, no tag membership and no grant in the view, and
no stand-in name: no `unnamed-<id>` label is derived for any viewer (D327, D329,
#331). The stored `unnamed` labels above belong to machines whose name is not
known to anyone.

The only assignable Mesh role actions are `mesh.manage_nodes`,
`mesh.manage_tags`, `mesh.manage_grants` and `mesh.manage_roles`. A role has a
nonempty `actions` array and optional nonempty `scopes` array of existing tag
names. `MeshRoleDefinition` is
`{"name":string,"actions":string[],"scopes"?:string[]}`. Omitting `scopes`
means instance-wide authority. Explicit `scopes: null` is refused as `invalid
input` before any role, revision or audit is committed; it never becomes global
authority. A role granting
`mesh.manage_roles` is global and cannot have tag scopes. Node enrollment and
node rename and role management are global actions; node observation and delete
can use `mesh.manage_nodes` scoped to tags. Node names occupy one globally unique
namespace. Rename checks global authority before looking up any name, so callers
without it receive `denied` for both a hidden occupied name and an unused name
(#236). Global node managers may move automatic name holders aside, including
reported hostnames hidden in their inventory view; hand-chosen names still
conflict. A scoped role, even combined with global authority for a different
action, cannot rename nodes. A scoped node edit must cover every
current node membership; an untagged node requires a global node-management
role. Tag membership changes require `mesh.manage_tags` on the destination
tag and every current node membership; untagged hosts require global access.
Checks use pre-edit memberships so an editor cannot claim an out-of-scope host.
A tag endpoint requires that tag; a node endpoint requires every current
membership. Creating, moving, deleting or renaming a grant requires
`mesh.manage_grants` covering every tag of every touched endpoint [211].
Moving includes the old, replacement and retained endpoint. An untagged node
endpoint requires global grant-management authority.

Owners bypass role checks. Other users need an assigned role. Any assigned
Mesh management action grants inventory view access, narrowed by its scopes;
there is no separate `mesh.view` permission (D187). A filtered list or
subscription requires access to the requested tag. Role scopes also filter
which changes a live subscription reveals. Permission checks are repeated for
each operation and live invalidation. Membership edits notify viewers of every
pre-edit host tag and the edited tag. Cascading tag renames also notify viewers
of the other tags on affected hosts, because node tag metadata changes.

Browser node/tag/grant deletion, membership removal, grant endpoint moves, and
role definition/assignment require a passkey tap within the browser's
admin window (D28, D333, D423). The window defaults to 60 minutes.
So do the writes that create or widen access: `mesh.grant.create`,
`mesh.grant.rename` and `mesh.tag.member.add` (D209, D375 A4, #733). No API key
can call any of these three. Freshness is checked at admission and
again inside the writer transaction, immediately before commit using the
SQLite clock. Waiting for the writer cannot extend the confirmation window.
If confirmation expires, the result says `confirm with your passkey again`;
inventory, revisions and audit roll back together and the multiplexed socket
remains usable. Reads and observations do not require fresh confirmation.

Every successful edit, including a liveness observation, advances the shared
monotonic revision and records an audit row in the same SQLite transaction
(D154 G9). Deleting a node also removes its memberships and grants that use
it. A tag cannot be deleted while a grant references it. A grant rename
preserves its numeric identity. Concurrent edits serialize through SQLite;
the returned revision identifies the committed edit.

### Publish node assignment (#640, D410)

| Action | Input | Result |
|---|---|---|
| `mesh.publish.assignment.list` | `{"after"?: node number}` | `{"publish_nodes": [{"node_id", "name", "linux_source"?}], "next_after"?}`, 256 a page |
| `mesh.publish.assignment.mark` | `{"node": name or number}` | `{"publish_node", "assigned": true, "changed", "revision"?}` |
| `mesh.publish.assignment.unmark` | `{"node": name or number}` | the same with `assigned: false` |

The grant is the rule of other node edits (D29): the owner or an
administrator, or `mesh.manage_nodes` covering every current tag of the node; an untagged node
needs an unscoped role. A list names only covered nodes, and a caller whose
role is scoped to tags is refused an unknown name exactly like an uncovered
node. Only a Linux node
installed as root can be marked (`publish node ineligible` otherwise); an
unmark needs no eligibility. A change advances the mesh revision and records
its `mesh_audit` row with the surface in the same transaction. These actions
are governed actions ([plugin.md §10](plugin.md#10-governed-actions-686)):
the web canvas, API keys (`mesh:read`, `mesh:write`; the `infraternal`
command and MCP included) and the local operator pass the same check. The
admitted node's `mesh.publish.assignment` control message, which carries the
decision to the node, is not part of this API.

## 4. Mesh subscriptions

Send `Subscribe` on control stream 0 with
`{"topic":"mesh","tag"?:string}`. The `sub_id` identifies the live
subscription. The server checks current authorization and sends an `Event`
with that `sub_id`:

```json
{"type":"snapshot","snapshot":MeshSnapshot}
{"type":"changed","revision":u64}
{"type":"resync","snapshot":MeshSnapshot}
{"type":"error","error":"forbidden"}
```

Authoritative `snapshot` and `resync` events apply even at the currently shown
revision: liveness expires with time without a database edit. Older revisions
and delayed list replies at an already delivered revision never replace them.
Earlier paged results and failures are dropped after any newer complete view,
including a completed invalidation refresh. They cannot replace equal-revision
liveness, publish an error or clear newer pending refresh work. Incoming
authoritative snapshots and resyncs also supersede earlier page work.

The initial event is a permission-filtered snapshot. A `changed` event is an
invalidation; the viewer reloads `mesh.list` with the same tag filter. An explicit
subscription tag limits scoped invalidations for every viewer, including owners
and global roles. Instance-wide changes invalidate every authorized view. If a
subscriber falls behind the bounded change buffer, the server sends a fresh
filtered `resync` snapshot. Each view also schedules the earliest visible
live-node deadline from the complete filtered inventory, before paging.
Membership and role changes recompute this deadline for newly visible hosts,
including watches which previously had no live-node timer. At
that deadline it sends a `resync` at the current revision, even with no edit
or subsequent request. This derived expiry changes neither revision nor audit.
A timed resync may arrive between continuation results; authoritative resyncs
supersede page assembly as described above. Invalid filters, denied access, missing tags and
storage errors produce sanitized `error` events (`invalid input`, `forbidden`,
`not found`, `conflict`, or `mesh unavailable`) and do not expose SQL details.
A server `error` ends that subscription. Clients withdraw publication before
notifying the view; an earlier in-flight list cannot republish inventory or
a replacement error afterward. A new watch is required to retry.
Mesh database work runs separately from shared terminal/control dispatch. Each
socket admits one active request and four queued requests, with four buffered
replies and at most 32 Mesh subscriptions. At most two Mesh operations run
across sockets, reserving deployed SQLite pool capacity for authority reads. Saturation returns `mesh unavailable`
without waiting for queue capacity. Closing the socket cancels pending Mesh work.

Reusing a `sub_id` ends its previous Mesh subscription at admission, before the
replacement filter is checked. Every replacement refusal, including oversized
input and queue or subscription saturation, leaves that ID unsubscribed. Earlier
queued watches, in-flight snapshots and buffered events cannot revive it or
publish after the refusal. Other subscription IDs remain active; a new
`Subscribe` is required to retry the refused ID. The 32-subscription admission
bound includes queued watches. Closing the WebSocket ends its subscriptions;
v1 has no separate unsubscribe frame.

JSON examples for each action, representative results and event forms are in
`contracts/vectors/mesh/manifest.json`.

List input accepts an optional `cursor: {revision, offset}`; snapshots include
`next_cursor` only when another bounded page is needed. The offset counts
objects in stable nodes, tags, then grants order. Every page checks the caller's
current permissions. A cursor for an older revision restarts at offset zero;
clients discard the previous revision before assembling the restart. Future
revisions and invalid offsets are refused. A single object that cannot fit
produces a sanitized service error. The global wire codec retains its existing 4 MiB limit. Every Mesh frame,
including mux/frame headers, is at most 64 KiB so terminal frames interleave
between pages. Paging reserves 1 KiB for the fixed envelopes and cursor.
Input frames above that scheduling limit are refused before Mesh work begins.

Subscription snapshots and resyncs use the same pages. The typed client follows
continuations through `mesh.list` with the same tag filter, then publishes a
complete snapshot. Small inventories keep their existing shape and one request.
Clients bound continuation work and stop issuing continuation calls when a newer
authoritative event supersedes an assembly or the subscription is withdrawn.
Already-issued calls may settle; obsolete results never restart continuation work.

## Plugin ownership [198,201]

The coordinator belongs to `crates/plugins/mesh` as the `mesh` server feature,
behind the optional Cargo feature of the same name. The core discovers its
actions and routes opaque bytes through the shared plugin host. Discovery,
runtime switching, role dependencies and the future node-component naming
are specified in [the version-1 plugin binding](plugin.md#9-implemented-mesh-socket-binding-version-1).
The Rust `infraternal-server::mesh_api` module is a feature-gated compatibility
re-export; the implementation and parsers live in the plugin crate.

### Rule review and confirmation (D424, D425, D427, D430)

`mesh.rule.explain` accepts the Mesh starter, a network rule name or a login
rule ID. `mesh.rule.preview` compares effective access using the current
authorized snapshot. A normal result includes exact directional before and
after policies. An incomplete result gives a reason and carries no confirmation.
For a network rule, `total_pairs` is the number of directed pairs in the
caller's review, including pairs whose reach stays the same. It counts
overlapping tags once per direction and excludes self-pairs.

A policy of `"All"` or `"None"` keeps its usual meaning. Small port sets use the
normal `{"Ports":[...]}` form. For a large policy the review uses
`{"PortBits":{"tcp":...,"udp":...,"count":...}}`. Both strings are unpadded
standard base64. Port N is bit N modulo 8 in byte N divided by 8, with the
least significant bit first. Missing trailing bytes contain zero bits.
`count` is the number of allowed protocol and port combinations. This form
reproduces the entire policy without splitting a pair across frames.

A browser editing a rule sends both the returned `next_cursor` and
`continuation` as the next request's `cursor` and `continuation`. The last
page carries `review` for login removal or a starter change. Network
removal returns its receipt on the first page. Its digest covers all
directed before and after policies grouped by equivalent rule membership,
and the first page puts all-port and SSH gains first. Later network pages
are optional. Send the receipt
with the matching write. It binds the exact proposal, current snapshot
and browser session. Network review uses one slot and one deadline
across all optional pages. Retry the last requested cursor if its reply was
lost. Network removal evaluates all classes even when the display reaches
its limit. When `more_pairs` is true, `total_pairs` is that display limit.
Creating a rule
above the threshold returns a `review_summary` explaining the display.
Deletion recomputes the digest on a SQLite read snapshot. SQLite must
promote that same snapshot to a writer. A concurrent commit that makes
it stale aborts the deletion. The receipt deadline is checked before commit.
It expires after five minutes. Reopening a server requires a new review.
Read-only key calls can paginate with a cursor and receive no write receipt.
A starter preview may include `total_pairs` on its first page when the
explicit index is small enough to count within the page budget.

The visible starter has scope `own_machines`. When open, it adds all
ports between machines enrolled by the same person. To change it, preview
the requested `default_policy` and send the resulting receipt with
`mesh.default.set`.
For a dormant network rule, the removal preview reports an empty impact and
still returns a receipt.

### Mesh access changes at update

All meshes use the same access evaluator after the update. With the starter
open, all ports are reachable between machines enrolled by the same person.
A port-only rule that used to narrow such a pair can gain ports. Access to
another person's machines and to routed subnets requires explicit rules.
Check which paths your services need before updating. To narrow the starter,
review the impact preview before confirming the change.

To inspect narrower rules on a running D216 server, the owner can run
`narrowed_pairs /path/to/infraternal.sqlite` on the server host. Build it
with `cargo build --release -p infraternal-plugin-mesh --example narrowed_pairs`.
Run the example through a read-only mount of the database directory. On
Linux, use a private mount namespace so the server keeps its normal view.
Keep the server running. WAL sources need both the existing `-wal` and
`-shm` files. Keep the database and both sidecars together.

```sh
sudo unshare --mount --propagation private sh -eu -c '
  mount --bind "$2" "$2"
  mount -o remount,bind,ro "$2"
  exec "$1" "$2/infraternal.sqlite"
' sh /absolute/path/to/narrowed_pairs /absolute/path/to/data
```

The command uses SQLite read locks and includes committed WAL rows. It prints the
directed machine and subnet pairs with an explicit port list under an
open default. Each entry names the endpoints and gives the exact port union.


For Mesh Publish on another person's node, grant TCP from the client to the
active proxy listener port and to the published backend port. The client
checks the listener before sending. The Publish node uses the backend grant
for the route. In the isolated rollout test, TCP 8080 alone was blocked.
Adding the selected TCP 10444 listener let the client connect and echo data.
Use the listener and backend ports of the actual route.
