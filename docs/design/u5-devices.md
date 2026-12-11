# U5 devices: device records, enrolment, and account removal (#801, for U12 #895)

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Job:** JU5-DEVICE-PLAN. **Issue:** #801 (U5), for #895 (U12). **Decisions:** D434, D437,
D449 (amended 12-11: admins sign with device keys), D491, D498 (Q-U5DEV), D500 to D503.
**Status:** plan r5, 2026-12-11 (answers Neon r1 to r5). Nothing here is built. kayg decides every **M** item (§6).

**Bases.** dev `c6daefd12d`; IFR2 roster on `ju5-link-host` `a0e2ba2848` (carries `jroster-own`'s
`owner` and person keys; neither is on dev); JU5F rotation on `ju5-rotation` `a9888c1b77`;
contracts on `ju5-contract` `24aa02a0aa`. `L:` below means a path on `ju5-link-host`.

**Plain words.** U12 lets a device open a terminal only for a request signed by the opener's own
key, which must be in the roster. Today no such key can get there: the format allows a `Device`
record, but nothing makes one. This plan says what that record holds, how each client gets one
added without the server choosing the key, and how removing a person removes all their devices.

## 1. The `Device` record

A device is an IFR2 `MachineRecord` with `kind = Device` (L:`record.rs` `MachineKind`, `owner` at
`:186`). No new record type.

| Field | Rule for `kind = Device` | New? |
|---|---|---|
| `installation_id` | fresh 16 bytes, never reused (as hosts) | no |
| `owner: AccountId` | mandatory; the person whose opens it signs (U12 §7.3) | IFR2 |
| `identity_key` | composite ML-DSA-65 + Ed25519 device key (D434, D437); Ed25519 half must pass the weak and canonical check | check exists |
| `wireguard_key` | the client's own mesh key where it has one (phone VPN); absent for a tab or the extension (per-link keys) | no |
| `mode` | must be `User` (a device has no system install) | **new refusal** |
| `execution_uid` | absent (already enforced, dev `record.rs:250-252`) | no |
| `mesh_v4`, `mesh_v6` | admin-assigned or absent; a person's key never sets them (L:`apply.rs:183` `check_person_scope`) | no |
| `tags` | plain tags only; a role tag (`contracts/u5-roles.md` §2) is refused | **new refusal** |

These are **consensus rules in `apply.rs`**, checked by every verifier, never by the keeper alone
(the keeper runs on the server, D491):
- `MachineRecord::check_fields` refuses a Device with mode `System`, a UID, or a role tag.
- `IssueSetupPolicy` refuses a policy whose `allowed_kinds` has the Device bit, and
  `ClaimSetupUse` refuses a Device record. Today both accept it (`L:apply.rs:591`, `L:record.rs:515`
  takes `0b11`); only the server restricts the bit (`L:join_keys.rs:292`).
- After JU5F, `SetHostTags` (op 15) refuses a role tag on a Device record.
- `RotateHostKey` (op 16) and `ReplaceMachineKey` (op 14) refuse a Device record
  (`contracts/u5-roles.md:60-90` on `ju5-contract`). So `Approver::Host` can only name a
  `kind = Host` record, and a device key never signs a roster change. A lost device is removed and
  enrolled again, with a new ID.

**Size.** 2,024 bytes without a WireGuard key, 2,056 with (`L:limits.rs:47-48`, plus 32 for the key). An add
delta carries three composite signatures (approver, possession, keeper; 3,373 bytes each), about
12.3 KB in the retained chain. Two devices per person cost about 4 KB per checkpoint.

**Weak-key check.** Already on the add path: `check_new_machine` calls
`identity_key.parse()` (dev `apply.rs:244`; `L:apply.rs:437`), which runs
`infraternal_sig::PublicKey::from_bytes` and refuses a weak or non-canonical Ed25519 half
(`crates/infraternal-sig/src/lib.rs:83-90`). D1 adds a named test per client's key source,
because non-Rust Ed25519 code accepts small-order keys (JSWIFT): the roster, in Rust, is the
check, and every verifier stays `infraternal-sig` (U12 §8).

**What a device key signs (scope).** Use, never authority (M2 default):

| Signs | Context | Checked by |
|---|---|---|
| terminal open statements | U12 §4 | the target's infraternal agent, against its pin |
| D437 sign-in binding proofs | D437 | server (defence in depth) |
| the device's own possession proof at add | `infraternal/roster/possession/...` | every verifier |
| roster changes | **never** | refused: a device is not an `Approver` |

Roster changes stay with `AdminRecord` keys and the person's `PersonRecord` key (u5-role-tags
§4.2, IFR2 `Approver::Admin`/`Person`). So an installed client of an admin holds two composite
keys: its admin signer key and its device key. The roster already refuses one key in two
records (`key_in_use`), and separate keys keep "may approve" apart from "may open".

## 2. Enrolment per client

D501: only code the person installed approves an add (iOS and macOS apps, the CLI, the
extension); the web never vouches. A tab may *hold* a device key; an installed client adds it.

### 2.1 Q-U5DEV options (owner question, M1)

Q-U5DEV (b) already removed device words (join-link §10). What stays open is how a device key
enters the roster.

| | (A) Device link, scanned | (B) Self-add on an installed signer | (C) Waiting list | (D) Setup key for devices |
|---|---|---|---|---|
| How | new device draws `s`, shows QR/link for its `IJD1` offer; approver checks the offer tag, shows the device, answers with its pin and a signed `Proposal`; the new device checks both, signs its possession proof, and the keeper orders it (§2.2) | a client that already holds an admin or person key signs `AddMachine(Device)` for its own fresh device key | server lists a request, approver taps Approve | admin pre-signs a policy with `allowed_kinds` = Device; the keeper claims uses |
| Taps | new device 1 ("Set up this device"); approver 1 scan + 1 confirm | 0 beyond the signer's own ceremony | approver 1 | 0 per device |
| Latency | scan 3 to 10 s (estimate); then 2 relay round trips (answer, then the new device's proof), keeper order, and the roster verify from genesis (FA (a)'s +122 ms p50 upper bound, JPIN `final580.md`, covers one round trip and the verify); the extra round trip and the composite sign are unmeasured (BUILD) | 1 keeper round trip per change (unmeasured, BUILD) | 1 round trip | 1 round trip |
| Hostile server can | withhold or delay only; `s` never crosses it; a swapped key fails the offer tag, a swapped proposal fails the approver tag | withhold only | **add its own key under the person's name** | claim uses itself while it is the keeper |
| Residual | a served tab's code can make or copy that tab's key (D500); phished scan adds someone else's key, hence the confirm tap | none new | fails D491 | fails D491 for people |

**Recommended default: (B) for an installed client's own key, (A) for everything else.** (C) and
(D) are refused for `kind = Device`: every roster verifier refuses an `IssueSetupPolicy` with the
Device bit and a `ClaimSetupUse` of a Device record (§1), and an approver refuses any device
request without a link. Until a device has a record it fails closed: U12 refuses
its opens (U12 MQ2 (a)), and anchored Linux hosts already refuse it as a mesh peer.

The confirm tap in (A) differs from first-anchor M2 ("none"): an anchor is public, but an add
grants power. The confirm row names the kind ("Chrome on a Mac", "iPhone app") and the owner.

### 2.2 Per client

| Client | Key made by, kept in | Path | Approver | Note |
|---|---|---|---|---|
| Web tab | `infraternal-sig` WASM; seed sealed under a non-extractable AES-GCM key in IndexedDB (as `apps/browser-extension/src/profile.ts:40-52`) | (A); its answer carries the approver's pin, so the same scan is also the tab's first anchor (no separate first-anchor link) | app, CLI or extension | lost with site data; re-scan (FA §5). D500 residual |
| Extension | a new extension device key (proposed App. C row below), WASM, extension-origin IndexedDB; not the D502 profile key | (A), run from the extension's own window right after Q1b pairing, as a separate scan; (B) once it holds an admin key (#801 later stage) | app or CLI | Firefox 153+ (D503) |
| iOS and macOS apps | composite key in Keychain; signer per the JSWIFT pick, default the shipped Rust crate through the FFI. Not the enclave P-256 key (not composite) | (B) when the app holds an admin or person key, in the same unlock; else (A) | itself, or another installed client | the Mac app's device record is separate from the Mac's host record |
| CLI | `infraternal-sig`, config directory 0600 | (B) with its signer key; else (A) with the link read from a prompt, never argv | itself or another | U14 mesh SSH |

**Ceremony (A), in order.** It is join-link §7's two-step flow with a device offer. The new
device holds no anchor yet, so it cannot sign its possession proof first: that proof signs
`machine_statement(deployment, record)` (`L:object.rs:511-513`, `:568-570`), and the record holds
fields only the approver sets (`owner`, mesh addresses, tags).
1. **New device.** Makes its device key and `s`. Sends its offer (`IJD1`: installation ID, the full
   composite key, WireGuard key or none, kind `Device`, mode `User`) with `tag_device` to the relay.
   Shows the QR and link `<origin>/#device=<code>&k=<b64u(s)>`.
2. **Approver, on scan.** Fetches the offer, checks `tag_device`, and checks that it holds a
   verified anchor for that origin. Refuses an offer with another kind or mode.
3. **Approver, on confirm.** Shows the device row; one confirm tap (biometric or device unlock
   per the client's signer). Builds `AddMachine(Device)` with `owner` = its own account (an admin
   may pick another), signs it as a `Proposal` (`subject_sig` and `keeper_sig` absent, join-link
   §7 wire form), and answers `pin` (its `state_digest` 64 zero bytes, as FA1 requires;
   `jfa1-contract` @ `107b5e7952` §2, reason `state_digest_nonzero`), `genesis_digest`, the
   proposal and `tag_device_approver`.
4. **New device, on the answer.** In this order, stopping at the first failure:
   1. recomputes `proposal_id` from the proposal bytes (never taken from the server);
   2. checks `tag_device_approver` over that `proposal_id`;
   3. checks that `pin.state_digest` is 64 zero bytes;
   4. verifies the roster from genesis to `pin` (first-anchor §3 head rule);
   5. runs `check_proposal` on that state: the parent is the pin's head, the generation is the
      next one, and `approver_sig` verifies under an `Admin` or the owner's `Person` key at that
      state (`proposal_id` does not cover `approver_sig`, so this check is what catches a
      corrupted one);
   6. checks that the record carries its own offer's ID, key, WireGuard key, kind and mode.

   Only then does it sign `subject_sig` and post it to `device-proof`.
5. **Keeper.** Orders the change while its head is still the proposal's parent. Otherwise the
   entry turns `stale`. The approver learns that from `device-status`, verifies the newer head, and
   re-proposes with the same `s`, at most 3 proposals per request (join-link §7 step 5). Each new
   proposal goes back through step 4.
6. **New device.** Verifies the ordered change and pins it. Both sides wipe `s`.

```text
tag_device          = HMAC(s, "infraternal/device-link/device/v1" ‖ 0x00 ‖ offer_digest[32])
tag_device_approver = HMAC(s, "infraternal/device-link/approver/v1" ‖ 0x00 ‖ offer_digest[32]
                             ‖ pin[172] ‖ genesis_digest[64] ‖ proposal_id[64] ‖ origin_digest[32])
```

**Relation to the join link and first anchor.** The device link reuses join-link §2 (secret
rules), §3 (link shape), §7 (proposal flow) and `origin_digest`. It has its own offer marker and
labels, because the frozen host offer `IJO1` must have `kind` 1 (join-link §5, `:195`, `:226`).
The new labels join `every_label_is_unique` (`L:roles.rs`). So a host tag, a browser anchor tag
(`tag_browser`) and a device tag never check as one another. The device's first anchor comes from
step 4, and only the approver needs one beforehand.

**Carrier.** The device link does **not** use FA3's `anchor-*` routes. Those accept exactly
`anchor_record` + `tag_browser` (240 + 32 bytes; first-anchor §3, FA3 plan r2 on
`jdoc-fa35-plan` @ `db1619224c`, "Routes"), and that check stays unchanged. D9a adds sibling
routes in the same module. They reuse FA3's code format, 10-minute lifetime, memory-only store and
bearer-only answer. Unlike FA3, an entry lives through several rounds, and a second account may
answer.

**Who may answer.** `device-offer`, `device-answer` and `device-status` take a bearer (never a
cookie: `401`). The bearer's `user_id` must equal the starter's `user_id`, **or** be the
`account_id` of a live `AdminRecord` in the keeper's current roster. That is the U5 roster admin,
a signing key, not the People page's account role (#801, "two kinds of admin"); an account-role
admin with no roster key is refused. Anyone else gets `404`, the same as an unknown or expired
code. The rule is defence in depth only: the real check is that every verifier refuses an
`approver_sig` outside its scope (`AddMachine` needs an `Admin`, or the owner's own `Person` key).

**Pin checks at `device-answer`** (as FA3 plan r3, `jdoc-fa35-plan` @ `76f26caaed`, "The record
check"): `pin.deployment` and `genesis_digest` are the keeper's; `0 ≤ g ≤ keeper.head().generation`
(0 is genesis); `pin.head` equals `Keeper::head_at(g)`; `pin.state_digest` is 64 zero bytes
(`400 state_digest_nonzero`). So no field of the answer can hold `s`: every byte is either checked
against the keeper or is a signature or tag of fixed width.

| Route | Caller | Body cap | Effect on the entry |
|---|---|---|---|
| `device-start` | new device: same session, or the extension's token | 4 KiB (offer about 2.1 KB + tag) | creates it, state `offered`, expiry 600 s from now |
| `device-offer` | approver (rule above) | `{code}` | none; returns the offer |
| `device-answer` | approver (rule above) | 8 KiB (pin, digest, proposal about 5.6 KB, tag) | allowed in `offered` or `stale` (while not ended); stores the proposal, state `answered`, proposal count + 1; a 4th proposal (including on an ended 3rd-`stale` entry) is `409 proposal_cap`; in `answered`, `proving` or `committed`, `409` (wrong state) |
| `device-wait` | new device: same session or the extension token that started it; `Prefer: wait=10` | `{code}` | never deletes; parks in `offered`, `stale` (while not ended) and `proving` until a new proposal arrives, the entry ends, or the 10 s poll times out (returning the current state); returns the current proposal while `answered`, then `committed` (with the ordered change) or `stale` |
| `device-proof` | new device: same session or token | 4 KiB (`subject_sig` 3,373 B) | only in `answered`, and single-flight: the server moves the entry to `proving` before it hands the change to the keeper. A concurrent proof while `proving` gets `409 proof_in_flight`; a proof in `offered`, `stale` or `committed` gets `409` (wrong state). Ordered: `committed` (terminal, never changes again), with the ordered change. Head moved: `proving` to `stale`, which counts toward the 3-stale cap. The keeper call runs in a task detached from HTTP request cancellation (bounded by the keeper timeout and the 600 s expiry). That task owns `proving` and holds a panic or abort drop guard. If the HTTP handler is dropped mid-call, the task still records `committed` (with the ordered change) if the keeper committed, `stale` if the head moved, or `answered` on an invalid proof (`400`), a keeper error or timeout (`503`), or a task panic or abort before commit. A handler drop guard reverts `proving` to `answered` only if the handler drops before it spawns that task. At most 3 invalid proofs (`400`) per entry; the 3rd returns `400` and deletes the entry, waking any parked `device-wait` or `device-status` with `404`. Never wedges past the 600 s expiry; a server restart drops the memory-only store (fail closed) |
| `device-status` | approver (rule above), long-poll `Prefer: wait=10` | `{code}` | none; parks in `offered`, `answered` and `proving` until `stale` or `committed`, or the 10 s poll times out (returning `waiting_proof`); then returns `stale` or `committed` |

**Lifecycle.**
- The entry is created at `device-start` and survives every wait and status read.
- It is deleted 60 s after it ends, or at the 600 s expiry, whichever comes first. It ends at
  `committed` or at the 3rd `stale`. Keeping a 3rd-`stale` entry for those 60 s lets a 4th
  `device-answer` get `409 proposal_cap` rather than `404`, and lets `device-status` report
  `stale` to the approver.
- At most one pending (not ended) entry per starting session or token, and at most 8 pending per
  account. Over that is `429`. Ended entries still count toward the store cap of 1,024 entries,
  about 20 KB each at most.
- Measure in the build (D9a; each default fails closed):
  - a detached task that finishes after the entry expired or was deleted writes nothing and never
    re-inserts it; its run is bounded by the keeper timeout and the entry's remaining life;
  - the handler's guard from before the spawn is disarmed as soon as the task is spawned;
  - the detached task, not the handler, deletes the entry on the 3rd invalid proof, even if the
    client has gone;
  - deleting an entry signals its notifier, so a parked `device-wait` or `device-status` gets `404`
    at once.

**Extension (proposed App. C amendment, routed via TRAIN in D0, not edited here).** Add this row
to the `extension-auth.md` Appendix C table, after "extension admin key":

```
| extension device key (#801, `docs/design/u5-devices.md`) | IndexedDB: the D434 composite seed, sealed under a non-extractable AES-GCM `CryptoKey` (the profile key's pattern); never handed to a content script |
```

The storage-spy test's "after pairing" run then also runs after device enrolment and must find
the sealed seed there. The extension's device key is bound to `s` by its own ceremony (A), not by
the Q1b pairing payload. So a server cannot swap it during pairing, and #830's IXP1 layout stays
unchanged. Folding the device offer digest into the sealed pairing exchange would save the extra
scan; it is a later #830 change, not this plan's.

## 3. `RemoveAccount` retires devices

Today (dev `apply.rs:142-152`, `:376-386`) it retires only admin keys and refuses an account with
none. IFR2 (`L:apply.rs:304-317`, `:618-629`) also accepts and retires a person key. Neither
touches machine records.

**New rule.** Let `A` = the account's admin keys, `P` = its person key, `D` = live records with
`kind = Device` and `owner` = the account.
- **Check:** refuse when `A`, `P` and `D` are all empty ("account has nothing in the roster",
  replacing today's message). When `A` is not empty, `check_admins_remain(state, |A|)` as today
  (`L:apply.rs:424`). An account with devices and no keys is accepted.
- **Commit, in one change:** retire every key in `A` (and the setup policies they issued, as
  `retire_admin` does), `P` (and its change counter), and every record in `D` with its keys
  (`retire_machine`: identity halves and WireGuard key go on the retired list for good).
- **Hosts the account owns are not touched by the rule** (M3 default): they keep running and lose
  their owner's signer, so only an admin can change them. The removal screen exists only in an
  installed admin client (app, CLI or extension), never in a web tab: a tab signs no roster
  removal (D449 and D501 as amended 2026-12-11). It lists those computers as the person's
  "devices" (copy rule, D469) with "Also remove these" ticked. Each ticked one becomes its own
  `RemoveMachine`, a separate generation after the `RemoveAccount` one, not part of it.

**Who signs.** An admin key only, as today (`person_may_sign` excludes it, `L:object.rs:419`).
**Order.** One keeper-ordered generation; no verifier ever sees the keys gone but the devices
live. Retirement room is reserved at every add (`MAX_RETIRED_MACHINES`), so a removal never fails
for space.

**What peers do on verifying it.** Everything fires on the infraternal agent's own
`host_roster::watch()` change (`L:host_roster.rs:264-269`), never on a server message:
- The infraternal agent ends every link opened under a retired device key with `Close 4403`, then
  the link; the shell keeps running (U12 §7.4).
- It re-applies the mesh peer gate to the peers already installed, and evicts every WireGuard key
  that no longer passes. Today the gate is consulted only when a server-pushed configuration chunk
  is applied (`L:plugins.rs:103-119`), so a hostile server could keep a removed phone's tunnel up
  by withholding chunks. D3 closes that.

**Residual (accepted D449 cost, `DECISIONS.md:6678-6680`).** A server that withholds the
`RemoveAccount` change itself leaves a peer that never verifies it trusting the devices, until it
syncs.

**New refusals and tests (D1).**

| Case | Expected |
|---|---|
| account with nothing in the roster | refused |
| non-admin with 3 devices, no keys | accepted; all 3 retired; their keys can never return |
| admin with devices, other admins exist | accepted; keys and devices retired |
| last admin, with devices | refused, nothing retired |
| signed by the account's own person key | refused (not an admin change) |
| `AddMachine(Device)` with `mode = System`, a UID, or a role tag | refused |
| `IssueSetupPolicy` with the Device bit; `ClaimSetupUse` of a Device record | refused by every verifier, also when the keeper countersigned it |
| `SetHostTags` adding a role tag to a Device record | refused |
| `RotateHostKey` or `ReplaceMachineKey` on a Device record; `Approver::Host` naming a Device | refused |
| a device key reused after removal, either half | refused |

**Property test** (seeded generator, no new dependency): random sequences of add admin, add
person, add device, add host, remove account, remove machine, applied by two independent
verifiers. After each step: `check_invariants` holds; no live Device record has a removed owner;
admins never reach 0; both verifiers give the same head and state digest; no retired half is live.
**Fuzz:** new `fuzz/` target `roster_delta_apply` (decode then `check_change` on a fixed state),
10 minutes on build-std, no panic.

## 4. The device-side pin: what exists and what U12 still needs

| Fact | Where |
|---|---|
| The infraternal agent's own verified roster (anchor, pin store, reconnect sync) exists on Linux only. dev's infraternal agent does not depend on `infraternal-roster`. | `L:crates/infraternal-agent/src/lib.rs:50-52` |
| The mesh peer gate is Linux-only and kind-agnostic: any live record with that WireGuard key passes, so an enrolled phone is admitted with no change. With no anchor it admits every peer. | `L:plugins.rs:108-119`; `L:host_roster.rs:118-131`; `L:host_pin.rs:84-86` |
| macOS has no host roster and no gate (#876). | `L:lib.rs:50-52`, `L:plugins.rs:6,32` |
| The pinned view offers only `own_record`, `own_roles` and `peer_by_wireguard`; no lookup by identity key, kind or owner. The state has `machine_by_identity`. | `L:host_pin.rs:60-86`; `L:state.rs:198` |
| `watch()` publishes each new verified view, but nothing in the infraternal agent subscribes: no cut signal. | `L:host_roster.rs:267` |
| Sync is server-driven (`roster.sync` call); the host never asks for a suffix itself. | `L:host_roster.rs:497-530` |

**Missing for U12 S3:** (1) `PinnedView::device(ed25519_half, full key) -> Option<&MachineRecord>`
that returns only a live `kind = Device` record whose full key matches (`authorizes`,
`L:state.rs:214`); (2) a `watch()` subscriber that, per live link, re-checks its signer and sends
`Close 4403`, and re-applies the peer gate to the installed mesh peers (§3); (3) a host-asked suffix fetch, coalesced, at most once per link, 2 s cap (U12 §7.2).
**Missing for U12 S7:** the same lookup in the node service. **macOS:** U12 fails closed there
(no pin, so every open is refused) until the Darwin port (#876, existing Q-876, not re-asked).

## 5. Slices

Rust runs on build-std through the runner, never on hd01. Sizes are guesses, not measured.

| # | Slice | Red to green gate | Needs | Unblocks |
|---|---|---|---|---|
| D0 | `contracts/u5-devices.md`: §1 field and consensus rules, `IJD1` offer bytes and labels, the zero `state_digest` rule, the carrier states, §3 rule; vectors from an independent generator; join-link §10, D498 and the extension-auth App. C row routed via TRAIN | docs and sleeps rows; generator re-run byte-equal | this paper green, M1, M2, M3 | D1, D4 |
| D1 | Roster: §1 consensus refusals, `RemoveAccount` rule, refusal tests, property test, fuzz target | `cargo test -p infraternal-roster` (every §3 row, red first on the base); fuzz 10 min; roster bench delta for a 3-device removal | D0, IFR2 landed (`ju5-link-host` lineage), rebased on JU5F `ju5-rotation` (same `apply.rs` match) | D2, U12 S1 |
| D2 | Pinned view: `device()` lookup, `devices_of(account)`, retired-signer diff between two views | `cargo test -p infraternal-roster` host_pin rows; zero signature checks per lookup | D1 | D3, U12 S1, S3 |
| D3 | infraternal agent (Linux): `watch()` subscriber with `Close 4403` and a local peer-gate re-apply; host-asked catch-up | infraternal agent tests on build-std: removal mid-terminal ends the link in one view change, shell alive; the retired WireGuard peer is evicted with no configuration chunk sent; catch-up coalesced | D2, `ju5-link-host` landed | U12 S3, S7 |
| D4 | `IJD1` offer, tags and the step 4 checks in order, a `join_link` sibling module; WASM export | vectors byte-exact; forged tag, kind 1 offer, System mode, non-zero `state_digest`, corrupted `approver_sig` (caught by `check_proposal`), proposal with other fields refused; no `subject_sig` is made on any refusal | D0, FA2 | D5 to D8, D9a |
| D9a | Server: `device-*` routes (§2.2 carrier) beside FA3's, which stay unchanged | server tests on build-std: `same_user_answer_accepted`, `roster_admin_answers_other_user`, `account_role_admin_without_roster_key_404`, `other_user_404`; cookie-only answer `401`; extension token accepted on wait and proof; pin checks (`state_digest_nonzero`, future generation `409`, head not `head_at(g)` `409`, genesis `g = 0` accepted); wait does not delete, proof after wait succeeds; stale head then re-propose, a 4th proposal `409 proposal_cap`; `device-status` reports `stale` and `committed`; caps `429`; expiry and 60 s cleanup after `committed` and after the 3rd `stale`; a concurrent second `device-proof` gets `409 proof_in_flight` and `committed` never turns `stale`; an invalid proof, a keeper error or a dropped `device-proof` that does not commit returns `proving` to `answered` (never wedged), while a dropped `device-proof` whose keeper call commits still moves to `committed`; a 3rd invalid `device-proof` returns `400` and deletes the entry (parked wait and status wake with `404`); `device-wait` parks in `stale` and `proving`, and `device-status` parks in `proving` (`waiting_proof` on timeout); a new start in the same session right after a 3rd `stale` is accepted | D4, FA3 | D5 to D8 |
| D5 | CLI: device key, (B) self-add, (A) approver | integration test against a local keeper and the D9a routes; argv refused | D4, D9a, FA5 | U14 |
| D6 | Tab: key in WASM, (A) in the FA4 sheet; the answer anchors the tab | e2e: one scan anchors and enrols; no `/v1/ws` in the flow; screenshots at 393 px and desktop from a production build | D4, D9a, FA4 | U12 S4 |
| D7 | Extension: device key (App. C row), (A) after pairing | extension tests incl. the storage-spy run after enrolment; tracer `tsc` | D4, D9a, FA8, App. C row landed | U12 S5 |
| D8 | Apps: Keychain key via Rust FFI, (B) and (A) approver | simulator plus kayg's iPhone; no enclave key used | D4, D9a, FA6, JSWIFT pick (default FFI) | D9b, U8 |
| D9b | Server: drop the legacy `mode == "device"` waiting-list path (`L:crates/infraternal-server/src/auth/devices.rs:455`) | server tests: a `mode=device` request is refused with a pointer to the app | D8 (every app enrols by D9a) | none |

**Order.** M1, M2 and M3 are answered (or their defaults taken) before D0. D0, D1, D2 before U12 S1.
D3 before U12 S3. D4, D9a and D6 with FA4, before U12 S4. D7 after FA8. D1 waits for IFR2 to
land and rebases on JU5F. D9b lands only after D8. Until then the legacy path stays, and it already
admits no roster record (join-link §10), so it gives no roster trust and no terminal opens.

## 6. Morning list

- **M1 (Q-U5DEV) How a device key enters the roster.**
  - (A) scanned link. Costs 1 tap on the new device, plus a scan and 1 confirm on the approver,
    and 2 relay round trips.
  - (B) self-add on an installed signer. Costs 0 taps and 1 keeper round trip.
  - (C) waiting list. A hostile server can add its own key.
  - (D) device setup keys. A server acting as keeper claims uses.

  **Recommended: (B) for a client's own key, (A) for the rest; (C) and (D) refused for devices
  by every verifier.** Built meanwhile: nothing admits a device, so it fails closed.
- **M2 What a device key may sign.**
  - (a) Use only (opens, D437 proofs). Approvals stay with admin and person keys, so **every**
    installed signer, admin or person, holds two composite keys (about 4 KB of public keys per
    client in the roster, and two seeds to keep).
  - (b) A device record gains a signer byte (`none` or `own`), replacing the one-per-account
    `PersonRecord`, so every installed client of a non-admin can approve their own devices.
  - (c) Admin and person records fold into device records (`none`, `own`, `admin`).

  (b) and (c) put approval power in the key that signs every terminal open. That key is used far
  more often and in more places, so losing it costs more. **Recommended: (a)** (no format change,
  privilege kept apart, fail closed). Its cost: with one person key per account, a non-admin's
  second installed client needs an admin, or that one client, to approve.
- **M3 Computers the removed person owns.**
  - (a) Retired with the account.
  - (b) `RemoveAccount` refused while any exist.
  - (c) Kept, admin-only, with "Also remove these" ticked on the installed admin client's
    screen. Each ticked device is removed by its own later change.

  Costs: (a) can drop a shared role host, the server's own included, by surprise. (b) blocks a
  fast cut. (c) leaves the person's computers in the mesh until those follow-up changes order.
  **Recommended: (c)**: every signing and opening power of the person ends in one generation.

## 7. Unverified

Scan latency (estimate); keeper round trip for (B); the add delta size (computed, not measured);
whether `AddAdmin` and the device add can share one scan (waits on Q-U5ADM2's contract).
