# U5: hosts verify the signed roster, and roles become signed tags

**Job:** JU5-ROLES. **Issue:** #801 (roadmap slice U5). **Decisions:** D449
(passkey-signed roster), D491 (server untrusted for content and authority),
D434 (composite ML-DSA-65 + Ed25519), D416 (roles), D433 and D421 (reach and
rules), D237 (people add their own hosts). **Owner input, 2026-12-10:** roles
become signed tags; the node identity key becomes durable; vault save receipts
and the sealed vault list use the same anchor; keys are hybrid or post-quantum.
**Owner, 2026-12-11:** "agreed" on the U5 explanation in §1, and "I think
secrets are small enough that they should sync?" (JSEC-SYNC on #830, see §6).
**Owner, 2026-12-10 ~18:05 IST:** "agreed to all" on the §8 recommendations
(Q2, Q3, Q4, Q7); Q1 was answered earlier. Q5 and Q6 stay open.
**Status:** plan. Slice 1 (durable node identity) is built on this branch.
Nothing else here is built. Code anchors are on origin/dev `3c1e629038`.

## 1. U5 in plain words

Today the roster (the passkey-signed list of hosts and devices with their
keys) exists, and the browser tab checks it before it opens a mesh terminal
(JPIN). **No host checks it.** A host takes peer keys, relay assignments and
roles from whatever the server pushes. A hostile server can therefore swap a
peer's WireGuard key, add a peer, or tell a host it is the Secrets host.

U5 changes that. Every host keeps its own verified copy of the roster:

1. It gets a trust anchor once, when a person admits it, over a path the
   server cannot forge (§4.1).
2. On every reconnect it asks for the changes after its own generation,
   verifies each signature from that anchor, and stores the new head.
   A roster that is older than what it has seen, or that does not extend its
   head, is refused.
3. It then trusts only what the verified roster says: which peer has which
   identity and WireGuard key, which devices exist, and (new) which host holds
   which role.

The server still carries the bytes. It can delay or withhold changes (the
accepted D449 cost). It can no longer invent them.

## 2. What exists today (facts this plan builds on)

| Fact | Where |
|---|---|
| Roster format `IFR1`, ops: add or remove host, add or remove admin key, delegations (keeper, permit publisher), setup policies and claims. **No op changes a host's tags or replaces its keys.** | `crates/infraternal-roster/src/object.rs:221-244` |
| A host record already carries signed, sorted, opaque `tags` (32-byte IDs, names on the server). | `record.rs:164-188`, `ids.rs:54` |
| Only roster signers are admin device keys (`AdminRecord`, account plus composite key). No owner on a host record, so a person's own scope cannot be checked. | `record.rs:256-266` |
| Admin key custody is behind `AdminKeyProvisioner`; how the key is created and stored (passkey PRF or otherwise) is still open. | `admin.rs:1-16` |
| The server opens a keeper for join keys; no production genesis exists yet. | `runtime.rs:780`, `auth/join_keys.rs:509` |
| The browser verifies the roster from a sealed account anchor (`wraps` kind `roster_anchor`). | `auth/roster.rs`, `crates/infraternal-browser-peer/src/roster.rs` |
| Roles today: the relay runs on the server's own node because the server pushes `serve` (`mesh.relays`); Secrets is a plugin role off by default; the credential proxy role is a server table set by `proxy-set-role`; publish and logs hosts are picked by the server. All are server decisions. | `crates/plugins/mesh/src/relay_list.rs:1-20`, `crates/plugins/secrets/src/plugin.rs:1-10`, `crates/infraternal-server/src/auth/http.rs:320-330,1073`, `migrations/20261201155811_credential_proxy_grants.sql` |
| The browser identity key lived in `<state>/browser-peer/identity`; state is `/run/infraternal` (or `XDG_RUNTIME_DIR`), cleared at boot. **Fixed by slice 1.** | `crates/infraternal-agent/src/browser_peers.rs`, `sessions.rs` `state_path` |
| Mesh WireGuard key lives in the same state folder on remote hosts ("Remote hosts continue to use `state` for Mesh"). Durability across reboot is unproven. | `crates/infraternal-agent/src/plugins.rs:105`, `crates/plugins/mesh/src/node_state.rs:433` |

## 3. The tag record format

### 3.1 Roles are tags in the existing `tags` field

A role is a tag whose ID every verifier can compute, so the server never has to
say what it means:

```
role_tag(name) = first 32 bytes of SHA-512("infraternal role tag v1" || 0x00 || name)
```

`name` is a fixed ASCII word from a closed list compiled into the binary:
`relay`, `secrets`, `credential-proxy`, `publish`, `logs`, `ui`, `backup`. The
list grows only with a release. Ordinary tags (`#prod`, D433 rules) stay
random opaque IDs whose names the server keeps (and U19 later encrypts). A
random tag cannot collide with a role tag by accident, and a server cannot
make a user tag mean a role, because the verifier recomputes the role IDs
itself.

Why tags and not a new `roles` field: the field already exists and is signed,
sorted and size-limited; the owner thinks of roles as tags ("role:relay"); and
U13's signed rules then select hosts by tag with one mechanism. The coordinator
role, the roster keeper and the permit publisher stay **delegations** (service
keys with their own signing duties), not tags. A tag says what a host does; a
delegation hands out a key.

### 3.2 Roster format changes (marker `IFR2`)

No production roster exists, so the marker bumps with no compatibility path
(owner: no compat windows).

1. **Host record gains `owner: Option<AccountId>`.** `None` means shared (an
   admin tagged it shared, D237 Q17b). Needed so a person's signer can be held
   to their own hosts (§4.2).
2. **Signer record gains `scope`.** `AdminRecord` becomes a signer record with
   one byte: `Admin` (today's power) or `Own` (R1-N (b), §4.2).
3. **New op `SetHostTags { installation_id, tags }`.** Replaces the whole
   sorted tag list of one host. Role tags and user tags travel together, so
   one change is one ordered generation.
4. **New op `ReplaceHostKeys { installation_id, identity_key, wireguard_key,
   reason }`.** Carries a possession proof from the new key (as `AddMachine`
   does) and a signature by the **old** identity key over the same statement.
   The old key and its halves go on the retired list. `reason` is `Rotation`
   or `Recovery` (§5). A `Rotation` carries the keeper's trusted time
   `accepted_at`, so verifiers can enforce the owner's once-a-day limit (Q3)
   from the signed history alone. A `Recovery` (lost key) is signed by an
   admin or the host's owner instead of the old key.
5. Limits: role tags count against `MAX_TAGS`; a host record may carry each
   role tag once (already guaranteed by sorted unique tags).

All signatures stay D434 composite, with a new signing context per op
(`infraternal roster set-tags v2`, `... replace-keys v2`). No classical-only
key appears anywhere in this plan.

**As built (lane a, JU5A, #801, 2026-12-10).** The frozen contract
(`contracts/u5-roles.md` §3) replaced items 3 and 4 above: tags are operation
15 (`SetHostTags`, with an optional capability report digest), rotation is
operation 16 (`RotateHostKey`, approver role byte 3, the host's `accepted_at`)
and recovery stays operation 14. The code in `crates/infraternal-roster`
shows three things this plan did not say:

- Peers check who may approve each operation, the report rule and key
  freshness, but **not** the one-a-day limit or the clock window. A peer has
  no trusted clock, and the checkpoint body has no field for the last
  rotation time, so a peer that starts from a checkpoint could not know it.
  The keeper enforces both. It rebuilds each host's last rotation time from
  its own committed chain on every open, so a restart does not reset the
  limit and the keeper database schema is unchanged.
  That is enough, and the state format stays as it is (coordinator, #801,
  2026-12-10). The keeper runs on the untrusted server (D491), so "the
  keeper and a stolen host key" is the same as "a stolen host key", and one
  rotation already hands the host to whoever holds the key. A limit that
  peers enforce would not change that. The limit slows a thief's churn; it
  is not a security boundary.
- The keeper sees only the capability report's digest, never its body, so it
  cannot refuse a role tag whose report line says refused. The approving
  device checks the report, and the host checks again before it applies the
  role (§4.3). The host's check is the real gate. That is by design: the
  keeper is untrusted anyway (D491), so carrying the report body to it
  would add no protection. No contract change (coordinator, #801,
  2026-12-10).
- A person's tag change counts against the same per-person allowance
  (`MAX_PERSON_HOST_CHANGES`) as their other host changes, plain tags
  included (confirmed by the coordinator, #801, 2026-12-10). A rotation
  does not count, because the host signs it.

## 4. Who signs, and how a host checks and refuses

### 4.1 The host's anchor

A host gets `(deployment ID, genesis digest, floor generation)` at admission.
The server must not be able to substitute it. The host's trusted channel to
the person is its join link, not words to compare: the link carries a secret
`s` the server never sees (contracts/join-link.md §3, §7; the wire is in
[join-link-wire.md](join-link-wire.md)). No device or host shows match words
any more (Q-U5DEV (b)).

- The host sends its offer with `tag_machine` (keyed by `s`). The approver
  checks it, so it knows the request came from the host the person is setting
  up.
- The approver answers with a proposal and `tag_approver`, or, for a host
  whose record is already live, `tag_anchor` alone. Both tags are keyed by `s`
  and cover the approver's **own** verified pin and genesis digest. The host
  accepts only a pin and anchor carried under a valid tag, so a substituted
  anchor fails the tag check and the host stops.
- The approver is always the infraternal app, the CLI or the browser extension
  on one of the person's devices. A web page never answers a join link, not
  even with an anchor (web never, kayg 2026-12-11 18:20): it only checks the
  link and shows the request.
- After admission the host stores the anchor beside its identity key in its
  data folder (0600) and never takes another one except by a re-join through a
  new link (contracts/join-link.md §9 (b)).

Hosts admitted by a setup key get the anchor inside the admin-signed setup
policy blob the installer reads from a private descriptor (roster-authority.md
"Setup keys"); the policy is itself checked against that anchor's roster.

### 4.2 Who signs which change

| Change | Signed by | Tap |
|---|---|---|
| Add a host, remove a host, replace its keys after loss | admin signer, or the owner's `Own` signer for a host whose `owner` is that account (R1-N (b), agreed 2026-12-09) | passkey (identity check) |
| `SetHostTags` with role tags | admin signer only (owner, Q2 decided) | passkey, fresh (owner, Q1 decided) |
| `SetHostTags` with only user tags | admin signer; `Own` signer on own hosts (owner, Q2 decided) | silent device signature (D491 Q4) |
| Planned key rotation | old host key plus new key proof, ordered by the keeper; at most once a day per host | none (owner, Q3 decided) |
| Every change | keeper countersigns order (D449, owner Q1 a) | none |

"Identity check of who you are (passkey, oidc later)": the passkey ceremony
unlocks the signer key on the person's own device (D449). OIDC later plugs in
as another way to unlock the same signer key; it never lets the server sign.

Peers enforce the scope: an `Own` signature on a host whose `owner` differs,
on a shared host, or on any role tag (owner, Q2) is
refused by every verifier, whatever the keeper countersigned.

### 4.3 Capability check, then apply, then a signed answer

The owner: hosts are "first checked if they can hold such a role, if so,
they're applied. if not, show why not in a human friendly way".

1. **Preflight, before any tap.** The person picks a role for a host. The
   device asks the host (through the server, which only carries it) for its
   **capability report**: one line per role, `can` or `cannot` plus a reason
   code, signed by the host's roster identity key with the host's current
   roster generation inside. If the report says `cannot`, the device shows why
   and asks for no tap.
2. **Sign.** If `can`, the device shows the exact change and the passkey
   unlocks the signer (§4.2). Keeper orders it.
3. **Apply.** The host verifies the new generation, **checks again** (things
   change between preflight and apply), and starts the role or refuses.
4. **Signed answer.** The host publishes a status statement, signed with its
   identity key: `role, generation, applied | refused(reason)`. The device
   shows that statement, not the server's word. A server can drop it (the UI
   then says "build-01 hasn't answered yet"), never forge it.

A refused role stays as a tag in the roster, so the device offers "Remove the
tag" next to the reason. Peers never use a host for a role it reported as
refused.

**Reason codes and words** (wording goes through COPY.md and a D452 grill;
these are drafts, outcome first, no mechanism):

| Role | Check on the host | Draft words when it cannot |
|---|---|---|
| relay | runs as a system install; can bind 443 TCP and UDP (D291); not behind a NAT it cannot be reached through (measured from the host's own reachability probe) | "build-01 can't relay: other hosts can't reach it on port 443." / "…: it runs without admin rights, so it can't open port 443." |
| secrets | data folder on persistent storage (not tmpfs); free space above the vault cap; build includes the Secrets plugin | "build-01 can't keep secrets: its storage is cleared when it restarts." / "…: it has less than 200 MB free." |
| credential-proxy | holds or can hold the proxy vault; build includes the proxy | "build-01 can't run the key proxy: this version of infraternal doesn't include it." |
| publish | can bind 443; public name resolves to it | "build-01 can't publish: its public name points somewhere else." |
| ui | can serve HTTPS on 443 | "build-01 can't serve the app: port 443 is already in use." |
| logs, backup | persistent storage above a floor | as secrets |
| any | host offline, or too old to know the role | "build-01 is offline. The role applies when it comes back." / "build-01 needs an update before it can do this." |

An offline host has no fresh report. The device then offers to sign anyway
with that warning, and the host checks on return (owner, Q4 decided).

## 5. Durable identity (owner (b)) and key changes

**Slice 1, built on this branch (`45c3e45f7b`).** The node identity key (the
composite key that signs browser handshakes today and becomes the host's roster
`identity_key`) lives at `<data>/node-identity/key` in the infraternal agent's
data folder: folder 0700, file 0600, owner-only, opened with `O_NOFOLLOW`,
refused when anything else. The file is `INI1 | host ID (16) | seed (64)`. The
service names the folder and host ID once at start; a process without one
refuses browser links instead of minting a throwaway key.

| Event | Result |
|---|---|
| Reboot | same key (the data folder survives; the runtime folder no longer holds it) |
| Upgrade, `infraternal up` over an existing install | same key (same data folder, same host ID) |
| Planned rotation (we change the key) | same host: the agent makes a new key, signs `ReplaceHostKeys` with the old key, the keeper orders it, peers switch. Owner: "host key change handled by us → same identity". Slice 5. |
| External reinstall (uninstall then install, OS reinstall, disk wiped) | new host ID, so the old key file (if any is left) is **replaced, never reused**: a reinstall is a new host, and the roster never lets a removed key return. The new host asks to be added again (B6.2 Inbox entry, agreed). |
| Restore from backup or VM snapshot | old key comes back. Accepted if it is still the roster's key; refused if it was rotated since (retired keys never return); then the B6.2 re-add. |
| Damaged key file (wrong size or marker) | refused and kept for a person to look at; never silently replaced. |
| Server substitutes a key | the host still holds its real key; peers refuse the substitute; nobody is asked to re-add. |

The upgrade that ships slice 1 changes each host's browser key once (the old
tmpfs key is not carried over). No production roster pins host keys yet, so
nothing breaks.

**Also needed, slice 3:** the mesh WireGuard key appears to live in the same
runtime folder on remote hosts (§2). Slice 3 proves it with a two-boot test in
a microVM and moves it next to the identity key if it changes on reboot.
Otherwise the roster's `wireguard_key` would go stale on every reboot too.

**Simplification proposed:** one composite identity per installation. The
durable node identity key is the roster `identity_key` and signs every
host statement (browser handshake, capability report, role status, Secrets
save receipts, rotation), each under its own signing context. It replaces the
classical D168 TLS key as the host's identity when U14 retires the CA.

### Linux mesh rotation over `roster.sync`

The existing authenticated control call takes an optional
`"rotation": {"now": <unix seconds>, "next_at": <unix seconds>}` alongside
`head` and `change`. Both times come from the keeper's current position.
The host compares its own clock and signs only at that verified head,
after `next_at` and within the allowed skew. In its reply, optional
`proposal` is standard base64 of the canonical op 16 delta with the old
identity's approval and the new identity's proof of possession. It has
no keeper signature yet. A missing proposal leaves a prepared rotation
queued.

The keeper checks the proposal against the installation on the control
channel. The ordered change returns through ordinary `roster.sync` and
the host verifies and pins it before setting the mesh commit intent.
During overlap, peers use the verified old key as primary. The
coordinator sends the accepted roster position to each connected peer
before delivering its first configuration with the new primary key. An
offline peer catches up on its next link. This uses the existing mesh
configuration retry so a peer does not need to respond to unauthenticated
packets or admit a key its roster has retired.

## 6. Migration of today's roles

One cutover, at the production genesis (roster-authority.md "Lockstep
cutover"), no dual path:

1. The owner's device reads today's assignments from the server as a **hint**:
   the relay on the server's host, the Secrets host(s), the
   `credential_proxy_nodes` rows, publish and logs hosts.
2. Each host proves its durable identity key (slice 1) and answers a
   capability report for the roles it is listed with.
3. The owner sees one list ("ssh: relay, secrets"; "build-01: credential
   proxy") with any `cannot` lines, and signs the genesis with those role tags.
   Unconfirmed roles are dropped.
4. After the switch each host runs a role only when its own verified record
   carries the tag. The `serve` field in `mesh.relays`, the plugin switch for
   `secrets` and the `credential_proxy_nodes` table stop deciding anything and
   are deleted in the same slice. `--no-relay` stays as a local refusal
   (reason "turned off on this host"), so the server's host can still decline.
5. Peers accept a relay, Secrets or proxy host only if its record has the tag
   at their pinned generation. The relay directory (D441) keeps endpoints
   only; it can no longer add a relay identity.

### Secrets sync (JSEC-SYNC, #830) depends on these semantics

kayg: "I think secrets are small enough that they should sync?" JSEC-SYNC
designs full-copy vault sync with membership = hosts with `role:secrets` in the
U5 roster. This plan fixes the membership rules that sync relies on:

- **Membership is a function of a roster generation.** The Secrets member set
  at generation G is every live host record carrying `role:secrets` at G whose
  latest signed status for that role at G or later is `applied`. Every client
  and host computes it from its own verified roster, never from a server list.
- **When a host acts.** A host starts holding vault copies only after it has
  verified the generation that adds its tag and reported `applied`. It stops
  accepting writes the moment it verifies a generation that removes the tag or
  the host, and deletes its copies then (best effort: the copies are
  ciphertext, so a removed host keeps nothing it can read).
- **Peers act on their own pin.** A sync sender refuses to send to a host not
  in the member set at the sender's pinned generation; a host behind on the
  roster may briefly receive from a sender that is also behind, which is the
  accepted D449 withholding window, never a widening by the server.
- **Save receipts** (owner (c)) are signed by the receiving host's identity
  key and name `vault ID, generation, ciphertext hash, roster generation`. The
  client accepts a receipt only from a current member. A save counts as
  durable when the receipts JSEC-SYNC requires (Q6) are in.
- **The account-sealed vault list** (owner (c)) is stored like the roster
  anchor: `wraps` kind `vault_list`, sealed in the client under a key derived
  from the account key. It holds each vault ID and its highest generation, so
  a server or a stale member cannot hand back an older vault without the
  client noticing.

## 7. Slices, sizes, and what a hostile server can still do

Sizes are agent working days including review, before the train. S1 is built.

| # | Slice | Size | Depends on | What the server can still do after it |
|---|---|---|---|---|
| S1 | Durable node identity, bound to the installation (§5). Tests: reboot (cleared runtime folder, new process), reinstall replaces, damaged file refused and kept, no home refuses. | 0.5 d, **built** | none | Everything it could before. Hosts stop changing keys on reboot, so nothing pinned goes stale. |
| S2 | Roster `IFR2` in `infraternal-roster`: host `owner`, signer `scope`, `role_tag()`, `SetHostTags`, `ReplaceHostKeys` (old key signs, new key proves), scope checks in `apply.rs`, limits, fuzz targets, bench of the new ops. Pure crate. | 1.5 d | S1 for the key it pins | Unchanged (nothing in production reads it yet). |
| S3 | **U5 core: hosts verify the roster.** Anchor at admission carried under the join link's tags, answered only from the app, the CLI or the extension (§4.1, join-link-wire.md); host `PinStore` in the data folder; fetch and verify on every reconnect (`gossip.rs` head tuple, no timers); mesh peers accepted only when identity and WireGuard key match the verified roster; device list available to the host for U12. Mesh key durability proof and fix. Production genesis ceremony on the owner's device. 3-node real-mesh gate in microVMs, first-byte latency with equal heads (target: zero extra round trips, zero signature checks). | 3 d | S2, admin key custody (Q5) | Cannot add a mesh peer, swap a peer's WireGuard key, or revive a removed host for any host that verified the removal. **Can still:** withhold or delay roster changes; pick relays and roles (until S4); issue terminal permits (until U12); push rules (until U13); read server-path traffic (until U10/U11); serve altered JavaScript to a plain tab (§6 of untrusted-server.md). |
| S4 | **Role tags in force.** Capability report and signed role status on hosts; peers use only tagged and applied hosts; migration and deletion of `serve`, the Secrets switch and `credential_proxy_nodes` (§6); UI for assigning a role, the refusal words, and "hasn't answered yet". **Needs a D452 grill and production-build mockups before the UI is built.** | 2.5 d (+ grill) | S3 | Cannot make any host a relay, Secrets, proxy, publish, logs or UI host, and cannot claim a host applied or refused a role. **Can still:** withhold a role change or a host's status (shows as "hasn't answered"); deny service; everything in S3's "can still" except roles. |
| S5 | Planned rotation and recovery: agent rotates its key (old signs new); B6.2 "asks to be added again" Inbox entry for a host whose key is not in the roster, approved through the host's join link from the app, the CLI or the extension on one of the person's devices (no words, Q-U5DEV (b); never from a web page); stop screen button to that entry (B6.3). | 1.5 d (+ grill for the Inbox entry) | S3 | Cannot rotate a host's key on its behalf (needs the old key). Can file a fake re-add request, but without the link's secret it fails the tag check at the host. |
| S6 | Secrets anchor (owner (c)): signed save receipts and the sealed vault list (§6), shared with JSEC-SYNC. | 1 d | S4 (membership), JSEC-SYNC design | Cannot redirect vault writes to a non-member, forge a receipt, or roll a vault back unnoticed. Can still delay or drop sync traffic. |

Critical path to Secrets: S1 → S2 → S3 → S4 → S6, about 8.5 days of work.

### Simpler path for Secrets (proposal, owner invited it)

Vault contents are already end to end encrypted; the server and the Secrets
hosts never hold a key. What Secrets needs from U5 is only (1) which hosts are
real members, so writes and receipts are checked, and (2) rollback protection.
Both are **client-side** checks: the browser already verifies the roster
(JPIN). So Secrets can ship after **S2 + the genesis part of S3 + the role-tag
part of S4 that the client reads + S6**, without waiting for hosts to verify
the roster for mesh peers. That cuts about 1.5 days off the Secrets path and
lets host-side U5 (mesh key checks) land in parallel. The cost: until host-side
S3 lands, a Secrets host itself would still accept a role the server claims,
but the client would refuse its receipts, so the server gains nothing it can
use. Decided by the owner on 2026-12-10 (Q7).

## 8. Owner questions

Short list. Each has options and a recommendation. Foundational choices are
marked; a job does not decide them.

- **Q1. Tap for roles: decided by the owner (2026-12-10).** "assigning them
  to a node needs an identity check of who you are (passkey, oidc later) and
  then those hosts will first be checked if they can hold such a role".
  Meaning: a role tag needs a fresh passkey check (OIDC later unlocks the same
  signer); plain tags stay silent, signed by the admin's device (D491 Q4).
  §4.2 already follows this.
- **Q2. Who assigns roles: decided by the owner (2026-12-10, ~18:05 IST,
  "agreed to all" on the recommended answers).** Only admins assign role tags.
  A person may put plain tags on their own hosts. Role tags signed by an `Own`
  signer are refused by every verifier.
- **Q3. Planned key rotation: decided by the owner (same answer).** The old
  key signs the new one with no tap. The rotation shows in the Inbox
  afterwards, and a host may rotate at most once a day; verifiers refuse a
  second `ReplaceHostKeys` with reason `Rotation` for the same host inside 24
  hours of keeper time.
- **Q4. Role on an offline host: decided by the owner (same answer).** A role
  can be signed for an offline host with "offline, applies when it comes
  back". The host checks its capability on return and sends its signed status.
- **Q5. Signer key custody: decided by the owner (2026-12-10, ~14:56 IST):
  (c).** Each person has one random hybrid signing seed, wrapped separately by
  each of their passkeys through PRF. The wraps are kept on the server, which
  cannot open them. kayg: "agreed, please make security automatic and
  extremely intuitive/convenient". That is a requirement: no taps beyond what
  D491 and Q1 already force.
  - Genesis evaluates PRF inside the passkey creation ceremony.
  - A role change unwraps and signs inside the one passkey check Q1 needs.
  - Plain tags sign with the key unwrapped at sign-in and held for the session.

  The trade-offs and the device check are in §8.1.
- **Q6. Durable save with sync.** How many member receipts make a save
  durable: (a) one, (b) all members online, (c) a majority. **Recommend (a)**
  for Community (one-person deployments with one Secrets host are common);
  JSEC-SYNC owns the final design.
- **Q7. Secrets path: decided by the owner (same answer).** Secrets ships on
  client-side roster checks after S2, the genesis, the client's role read and
  S6, while host-side U5 (S3 mesh checks) lands in parallel (§7).

Still open: **Q6** (how many receipts make a save durable; JSEC-SYNC).

**S4 grill answers (owner, 2026-12-10, ~14:56 IST; full words on #801):**
- G2: check when the Roles section opens.
- G5: "Waiting for", then "hasn't answered yet" after 10 s.
- G6: today's roles move over silently at genesis, with no review screen.
- G7: no role chips in the host list.
- G8: plain tags sit under roles, with no passkey.
- G1 is agreed in principle ("where would this live?"). The proposal is the host page plus a "by role" grouping of the Hosts list.
- G4 rejected the sheet; the proposal is an inline confirm in the role row.
- G3 is still being asked.

### 8.1 Q5 trade-offs: how the signer key is kept

The signer key is the composite ML-DSA-65 + Ed25519 key that signs roster
changes (§4.2). It must be hybrid in every option (D434). In every option the
stored secret is the same 64-byte composite seed: 32 bytes seed the ML-DSA-65
half (FIPS 204 key generation from a seed) and 32 bytes seed the Ed25519 half
(`infraternal_sig::SecretKey::from_seed_bytes`). The options differ only in
where those 64 bytes come from and what unlocks them.

- **(a) PRF-derived.** seed = HKDF-SHA-256(PRF output for a fixed salt,
  "infraternal roster signer v1"), 64 bytes. No key is stored anywhere.
- **(b) Device key, passkey-wrapped.** Each device generates a random seed and
  keeps it wrapped under a key that a passkey check unlocks: the PRF output
  where there is one, or the OS keychain with user verification in the native
  apps. Each device is its own signer in the roster.
- **(c) A variant worth showing kayg: one random signer seed per person,
  wrapped once per passkey with that passkey's PRF output.** The wraps are
  stored like the D151 account-key wraps (server holds ciphertext only). It
  combines (a)'s "works on any device with the passkey" with (b)'s random
  seed, and a new passkey only adds a wrap.

**Platform support for PRF** (source: MDN browser-compat-data 8.1.12, read
2026-12-10; Apple developer documentation, read 2026-12-11):

| Client kayg uses | PRF at create | PRF at sign-in | Note |
|---|---|---|---|
| iPhone app (native, iOS 18+) | yes | yes | `ASAuthorizationPublicKeyCredentialPRFAssertionInput`, iOS 18.0+, macOS 15.0+ |
| Safari, iOS 26 | yes (Safari 18+) | **data says no** | BCD lists `get` PRF as unsupported (WebKit bug 259934) while `create` is supported since 18. That conflicts with field reports and must be checked on kayg's iPhone before any choice. |
| Safari, macOS | yes (18+) | **data says no** | same as iOS |
| Chrome (desktop and Android) | yes (116+) | yes (116+) | |
| Firefox desktop | yes (139+, macOS included) | yes (139+) | 135–138 had no macOS support |
| Firefox Android | yes (149+) | no | bug 1958716 |

**Does the PRF output stay the same across a synced passkey?** In the WebAuthn
spec the PRF is a per-credential secret, so every device that holds the same
synced passkey should return the same output. **Not measured on real devices
here.** On one Chromium virtual authenticator the output was identical across
60 sign-ins (below). The check that matters is kayg's iPhone and Mac with one
iCloud Keychain passkey, plus Chrome on the Mac using that same passkey.

**Measured on hd01** (Chromium 158 virtual authenticator, ctap2 internal,
user verification on, 50 timed runs after 10 warm-up runs; script and output in
`~/.cache/codex-scratch/JU5-ROLES/evidence/prf-bench.json`):

| Step | p50 | p99 |
|---|---|---|
| `credentials.get` without PRF | 1.0 ms | 3.1 ms |
| `credentials.get` with PRF | 1.1 ms | 4.7 ms |
| (a) HKDF of the PRF output into the 64-byte seed | under 0.1 ms | 0.1 ms |
| (b), (c) AES-GCM unwrap of the 64-byte seed | under 0.1 ms | 0.3 ms |

A virtual authenticator has no person and no biometric, so a real tap
dominates (seconds). The PRF extension itself adds about 0.1 ms at p50. Making
the composite key from the seed and signing is the same in every option; it is
not measured here because the composite signer's WASM build needs a Rust build,
which hd01 must not run. S3's bench measures it on build-std (earlier native
sign plus verify: 0.37 ms median, `node-sign-out-and-grant-key-lifetime.md`).

| | (a) PRF-derived | (b) device key, wrapped | (c) random seed, wrapped per passkey |
|---|---|---|---|
| Where it works | wherever PRF works at sign-in (see the table: Safari is the open risk) | everywhere: the native apps use the OS keychain; a browser without PRF keeps a non-extractable wrapping key in that profile | like (a) for unwrapping; creation needs PRF once |
| Roster signers per person | one per passkey | one per device | one per person |
| New device with the synced passkey | works at once, same key | must be enrolled by an existing signer (a roster change) | works at once (fetch the wrap, unwrap) |
| Adding a second passkey (for example a security key) | a second signer key, so a roster change | no change | one new wrap, no roster change |
| Passkey lost or rotated | that signer key is gone; another signer removes it and adds the new one | no effect on the key; the wrap is redone | rewrap with the new passkey from any unlocked device; no roster change |
| All passkeys and devices lost | R1 (a): re-pair (owner answer) | R1 (a) | R1 (a) |
| Cleared browser data | no effect | that profile's key is lost | no effect (wraps are on the server) |
| Server role | none | none | stores wraps it cannot open; can withhold them (denial only) |
| Classical exposure (D434) | PRF output travels over CTAP's classical ECDH when the authenticator is a security key or a phone over the cross-device link; a recorded session could later reveal the seed itself | only where a PRF wraps the key; none for an OS keychain key | as (a) for the wrapping key, and the attacker also needs the wrap |
| Consistency | the same PRF path D23 and JPIN A already use for the account key | a second custody path to build and test | reuses the D151 wraps machinery |

**Recommendation (not a decision): (c).** One random hybrid seed per person,
wrapped per passkey. It keeps the roster small, survives passkey rotation
without a roster change, and reuses the wraps machinery. A browser with no PRF
falls back to (b) for that device.

**Checked on kayg's devices, 2026-12-10 (before 14:33 IST).** A throwaway probe
page ran on the test server's origin. It made no network calls and showed only
SHA-256 fingerprints, never the PRF output. Results:

- PRF at create and at sign-in: yes on iOS 27.2.1 Safari, Safari 27.2 on macOS
  and Chromium 159 (AsideAI) on the Mac, all with Apple Passwords. The browser
  data that lists Safari without PRF at sign-in (WebKit bug 259934) is out of
  date for these versions.
- One synced passkey gives the same PRF value everywhere. AsideAI signing in
  with the passkey made in Mac Safari showed the same PRF fingerprint as Safari
  (`fa718a7c`). kayg: "it does! I tried creating and using a passkey on the
  same and across devices".

So (c) works as designed on kayg's devices, and (b) is needed only for other
people's browsers without PRF. Q5 itself is still the owner's decision.

## 9. Measurements each slice owes

- S2: roster bench with the new ops (verify time per change, snapshot size with
  role tags) on ARM build-std and x86.
- S3: time to first authorized byte, fresh and resumed, equal heads and a newer
  head waiting; zero signature checks and zero extra round trips on equal heads.
- S4: role assignment wall time from tap to signed status on a LAN and over a
  relay; capability report cost on the host.
- S6: save latency with receipts against today's save.
