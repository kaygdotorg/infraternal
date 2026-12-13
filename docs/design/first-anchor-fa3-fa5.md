# First anchor: FA3 server relay and FA5 CLI approver, detailed plans (#897)

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

Plan r3, 2026-12-11, base `origin/dev` c6daefd12d (answers Neon r1 and r2; Neon r3 GREEN-FOR-DESIGN). Design only; kayg decides every **M** item.
Parent plan: `docs/design/first-anchor.md` (§2, §3, §6, §7 rows FA3 and FA5). Decisions: D422,
D449, D491, D498, D501. FA1 is `contracts/first-anchor.md` on `origin/jfa1-contract-land`
(41d6ac2f9c, Neon GREEN), which includes the zero `state_digest` rule below (reason
`state_digest_nonzero`). Its vectors win where they differ.

**Prior art this copies.** The join-link relay (`auth/join_link.rs` and
`docs/design/join-link-wire.md` on `ju5-link-web-land`, not on `dev` yet) and the QR unlock
relay (`auth/secrets_unlock.rs`, on `dev`). Both keep requests in memory, long-poll with
`Prefer: wait=10`, and never see the secret. FA3 is smaller than either: it orders nothing,
signs nothing and approves no row.

## FA3: the server relay

### Routes

All three are `POST /auth/<action>`, JSON, unpadded base64url bytes, `deny_unknown_fields`,
body capped at 1 KiB before parsing. Shared types live once in
`infraternal_sign_in::anchor_request`, used by the server and the CLI (as `join_link` is).

| Route | Caller and auth | Body | Reply |
|---|---|---|---|
| `anchor-start` | the tab; session cookie, primary `Origin` | `{}` (2 B) | `{"code": <16 chars>, "expires_in": 600}` (~45 B) |
| `anchor-answer` | an approver; **bearer only** (CLI API key; later the apps' native credential) | `{"code", "anchor_record": <320 chars, 240 B>, "tag": <43 chars, 32 B>}` (~420 B) | `{"ok": true}` |
| `anchor-wait` | the tab; session cookie, primary `Origin`, `Prefer: wait=10` | `{"code"}` (~30 B) | `{"state": "pending"}` or `{"state": "answered", "anchor_record", "tag"}` (~410 B) |

- **Same `user_id` on all three.** `anchor-answer` resolves its bearer to a user and must equal
  the starter's user; `anchor-wait` must also come from the **same session** that started.
  This is defence in depth: on an honest server, nobody else's answer reaches the tab, and a
  hostile server gains nothing it can't already do (withhold or delay; the tag fails otherwise).
- **Web never answers (D501), enforced here too.** `anchor-answer` takes no cookie session: a
  cookie-only call is `401`. A tab can start and wait, never answer.
- **Scope.** The bearer needs scope `device:approve` ("Approve new browsers and devices"), one
  of the default sign-in `SCOPES` (M5, decided 2026-12-12).

### Code and lifetime

- `code` is 16 base64url characters (96 bits) from the OS random source: the existing
  `USER_CODE_LENGTH` shape, so the link checker is the join link's with `anchor=` for `join=`.
- The server keys entries by `SHA-256(code)`, as `join_link.rs` keys by `code_hash`.
- An entry lives **600 s** from start (first-anchor §3; join-link §2's bound). An answer is
  read once; the read removes the entry and drops its bytes. Sign-out drops the session's entry.

### Storage: memory only

One `AnchorRelays` map behind a `tokio::sync::Mutex`, plus one `watch` channel per entry.

| | Memory (chosen) | SQLite row (rejected) |
|---|---|---|
| Size | ≤ 512 B per entry (hash 32, user ID, session hash 32, expiry, answer 272, waker); cap 256 → ≤ 128 KiB | same bytes plus index pages |
| Cost per flow | 0 disk writes | 3 writes and fsyncs |
| Restart | entries lost; the tab gets `404`, says "Start again" | survives, but the 10-min request rarely matters |
| Metadata (D491 Q7) | nothing kept after 600 s | a row to purge, and a backup that may keep it |

Least resources wins; a lost entry costs one tap.

### Limits

| Limit | Value | Where |
|---|---|---|
| Open entries per session | 1; a new start replaces the old one | relay |
| Open entries per user | 3 → `429`, `Retry-After: 60` | relay |
| Open entries per server | 256 → `429` | relay |
| Starts per user | 10 a minute | relay, `admit_temporal_request` |
| Answers per user (bearer) | 10 a minute, wrong codes included | relay |
| `anchor-start`, `anchor-wait` per session | existing browser session lane (240/min) | `runtime.rs` |
| `anchor-answer` per source | new `AuthSourceLane::Anchor`, 30/min per IPv4 or IPv6 /64, charged before the body is read | `runtime.rs` `source_admission` |
| Concurrent waits per entry | 1 → `409` | relay (`Wait` guard, as `secrets_unlock.rs`) |

A wait holds ≤ 10 s, so one tab spends 6 waits a minute. Unauthenticated callers hit the
existing per-source buckets first.

### Logs, and "no field can hold `s`"

- **Logged:** nothing per request. No `tracing` event takes the code, record, tag, user,
  key ID or address. No `mesh_audit` row: the record is public, and D491's Q7 says minimise.
- **No field can hold `s`**, concretely:
  - three fields, fixed widths, no free text; unknown fields are `400`;
  - `code` must equal a code this server issued, and is looked up only by hash;
  - `anchor_record` has **no free bits**; see the record check below;
  - `tag` is the one opaque field: 32 bytes, held in memory, handed to the tab once, never
    logged. An installed approver that wanted to leak `s` there could; FA5's tests pin that it
    sends the HMAC output.
  - Required test: a full FA5 → FA3 → tab run in which no request URL, header or body, and no
    captured log line, contains `s` or `b64u(s)`.

### The record check (every byte pinned, stale approvers kept)

`keeper.db` keeps `changes(generation PRIMARY KEY, digest, bytes)` and never deletes a row, but
it keeps no `state_digest`, and `Keeper` answers only for its current head. Head pins already
carry `state_digest = Digest::ZERO` (`store.rs` `append`: "the head is proven by replay"), and a
browser or the extension verifies from genesis, never from a checkpoint (first-anchor §3, §4).
So:

| Bytes | Rule at FA3 |
|---|---|
| `IAR1`, `IFR2` magics | equal |
| `deployment`, `genesis_digest` | equal this keeper's |
| `generation` | `0 ≤ g ≤ keeper.head().generation` (0 is genesis, `state.rs`); a future generation is `409` |
| `head` | equals `Keeper::head_at(g)`; at `g = 0` that is the genesis digest, so `head == genesis_digest` |
| `state_digest` | **must be 64 zero bytes**; anything else is `400`, FA1 reason `state_digest_nonzero` |

- `Keeper::head_at(g)` is new in `crates/infraternal-roster/src/keeper.rs`: generation 0 → the
  genesis digest, `g ≥ 1` → `SELECT digest FROM changes WHERE generation = ?`. One primary-key
  read (estimate < 0.1 ms, measured in FA3), no schema migration, no replay. Any generation an
  honest approver can hold is answered, so a stale approver is never refused.
- Rejected: a `state_digest` column (schema v5, a migration plus a full replay to backfill, for
  a value no reader of this record checks); skipping the check for old generations (64 free
  bytes that could carry `s`); replaying from genesis per answer (CPU under a held lock).
- The zero rule is an **FA1 contract point** (the tab and the extension also refuse a non-zero
  `state_digest`). For the orchestrator to fold into FA1; not an owner question.
- Pinned by test `keeper_keeps_every_generation_digest`: if a later change prunes `changes`, it
  must keep `digest`, or this check would refuse stale approvers.

### Wait: long-poll

| | Long-poll, `Prefer: wait=10` (chosen) | Poll every 1 s (rejected) |
|---|---|---|
| Answer → tab | in-process wake (< 1 ms, estimate) plus the reply already in flight | +500 ms mean, +1 s worst |
| Requests per tab | 6 a minute | 60 a minute |
| Server cost | one parked future per waiting tab, no disk | 10× the auth admission work |

FA3 measures answer→wake latency at p50/p99 in a test and reports it; FA4 measures end to end.

### Refusals

| Route | Case | HTTP | Body `code` |
|---|---|---|---|
| all | over a rate budget | `429` + `Retry-After` | — |
| all | malformed JSON, unknown field, wrong width, non-canonical base64url, body over 1 KiB | `400` | — |
| all | no roster keeper (build without `remote`) or no genesis yet | `503` | `anchor_unavailable` |
| start, wait | no session, or a wrong `Origin` | `401` (existing) | — |
| start | open-entry cap | `429` | `anchor_too_many` |
| answer | no bearer, a cookie alone, a revoked or expired key | `401` | — |
| answer | key lacks `device:approve` | `403` | `anchor_scope` |
| answer | code unknown, expired, or another user's (one answer for all three: no oracle) | `404` | `anchor_request_gone` |
| answer | already answered | `409` | `anchor_answered` |
| answer | non-zero `state_digest` (FA1 reason `state_digest_nonzero`) | `400` | `anchor_record_shape` |
| answer | another deployment or genesis, a future generation, or a head that isn't `head_at(g)` | `409` | `anchor_record_foreign` |
| wait | code unknown, expired, another user's or another session's | `404` | `anchor_request_gone` |
| wait | a wait is already held | `409` | `anchor_waiting` |

### Tests (red on base: the routes are absent)

In `auth/anchor_request_tests.rs`, clock injected:
`start_needs_session`, `answer_refuses_cookie_session`, `answer_needs_scope`,
`answer_other_user_is_gone_like_unknown`, `answer_wrong_widths_refused` (239/241-byte record,
31/33-byte tag, padded base64url), `answer_unknown_field_refused` (a `k` field),
`answer_foreign_record_refused` (other deployment, other genesis, wrong head, future generation),
`answer_nonzero_state_digest_refused`, `answer_stale_generation_accepted` (approver at `g − 5`),
`answer_at_genesis_accepted` (keeper and approver at generation 0, `head == genesis_digest`),
`answer_once`, `request_expires_at_600s`, `wait_wakes_on_answer` (reports p50/p99),
`wait_holds_10s_then_pending`, `wait_one_per_request`, `wait_other_session_is_gone`,
`read_removes_entry`, `start_replaces_older_in_session`, `caps_per_user_and_total`,
`sign_out_drops_entry`, `restart_forgets` (new `Auth` → `404`), `nothing_persisted` (table row
counts equal before and after a full flow, no `mesh_audit` row), `logs_hold_no_payload` (tracing
capture), `wrong_origin_refused` (start and wait), `body_over_1kib_refused`,
`no_keeper_or_genesis_is_503`, `expired_entries_free_caps`. In `keeper.rs` tests: `head_at_each_generation`,
`keeper_keeps_every_generation_digest`. In `runtime.rs` tests:
`anchor_answer_spends_its_source_lane`, `anchor_routes_skip_unauthenticated_capacity`,
`anchor_answer_strips_cookie` (the lane drops `Cookie` before the handler, as
`ExtensionRedeem` does).

### Files and gates

- New: `crates/infraternal-server/src/auth/anchor_request.rs`, `anchor_request_tests.rs`,
  `crates/infraternal-sign-in/src/anchor_request.rs`, `docs/design/first-anchor-wire.md`.
- Changed: `auth/mod.rs` (field, `mod`), `auth/http.rs` (three actions, `ingress` lists),
  `runtime.rs` (lane, `Cookie` stripped), `infraternal-roster/src/keeper.rs` (`head_at`),
  `infraternal-sign-in/src/lib.rs` (`device:approve` in `SCOPES`, golden
  test).
- **Gated on build-std** through the coordinator's runner, never on hd01:
  `cargo test -p infraternal-server --features remote anchor_request` must report **N > 0**
  passed (a filter that matches nothing prints "ok. 0 passed"), then clippy pedantic and
  `scripts/verify fast`. hd01 runs only the docs gates.

## FA5: the CLI approver

### Command

`infraternal device approve` (M6), with no positional argument.

- **Prompt:** on a terminal it asks "Paste the link from the browser you're setting up:" through
  the existing `prompt_tty` (hidden echo, bounded, `Zeroizing`).
- **Stdin:** when stdin is not a terminal it reads one line, at most 512 bytes, into a
  `Zeroizing` buffer. `--json` reads stdin only.
- **argv refused, before clap.** Clap repeats an unexpected argument in its error, which would
  print `s`. So `main` scans argv first and exits `2` without echoing anything when any argument
  holds `#anchor=`, `#join=` or `k=`, or when `device approve` is followed by any argument that is not
  a known flag.
- No environment variable. While `s` lives: `RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0 (move
  `up_link::forbid_core_dumps` to a shared module). `s`, the prompt or stdin line buffer and the
  parsed link text are all `Zeroizing` and wiped on every exit path.

### Checks, in order, before anything is sent

1. The link parses strictly: join-link §3 shape rules with `anchor=` (FA1 vectors). A `#join=`
   link is refused (approving a new device from the CLI isn't built yet).
2. **Signed in:** `<origin>` equals the origin of a stored sign-in credential of the calling user.
3. **Agent reachable:** `plugins.sock` of the calling user's infraternal agent answers.
4. **Anchored, to this server:** the new local action `roster.anchor_record` returns
   `{anchor_record, origin}` or "none":
   - `anchor_record` from `host_roster::verified()` (deployment, generation, head) and the `IRP1`
     anchor's `genesis_digest`, with `state_digest` zero (FA3 record check);
   - `origin` is the installation's `public_origin`. Neither `PinnedView` nor `IRP1` holds it,
     and `infraternal-agent` can't call into `crates/infraternal` (that crate depends on the
     agent). So the trait `CertificatePublisher` (`infraternal-plugin-remote`,
     `remote_renewal.rs`) gains `current_origin(&self) -> io::Result<Option<String>>`, default
     `Ok(None)`. `IdentityPublisher` in `crates/infraternal/src/remote.rs` implements it by
     reading the identity document it already writes in `publish_origin` (D478), so it is current
     after a server move. The agent passes the same `Arc<dyn CertificatePublisher>` it gives the
     renewal handler to the `roster.anchor_record` handler. Cost: one small file read per
     `device approve`, nothing at rest. Rejected: caching `RemoteIdentity.public_origin`
     (`remote_client.rs`) in the agent, since the plugin's `transport.server.origin` handler
     can't update an agent-held copy without a new callback.
   - "none" when there is no verified roster, the device is re-joining, or `public_origin` is
     absent (a legacy enrollment).
   - The CLI requires `origin == <origin>`, then decodes the record with the FA2 codec.
5. `s` decodes to exactly 32 bytes (canonical, 43 characters).
6. **Authenticate.** The person authenticates afresh, at approval time, before the answer is
   sent. Adding a device always needs authenticate (owner, D-M2, 2026-12-12). The relay doesn't
   check this step (FA3 has no authenticate field), so FA5 must not send an answer without it.
   How the command line authenticates is FA5's to design and the owner's to approve.

**macOS.** `host_roster` and `browser_peers` are `cfg(target_os = "linux")` today: a Mac has no
identity key and no host roster until #876 lands. So `roster.anchor_record` is gated on
`cfg(feature = "remote")` only, not on `roster.rejoin.*`'s `target_os = "linux"`
(`plugin_control.rs`), and on non-Linux it answers "none". The macOS CLI then fails closed at
check 4 with exit `3`, and starts working with no change here once #876 gives Macs a roster.

### The answer

- `tag = HMAC(s, "infraternal/first-anchor/browser/v1" ‖ 0x00 ‖ anchor_record ‖
  origin_digest(origin))`, through FA2's function, with
  `infraternal_roster::join_link::origin_digest` (`join_link.rs` on `ju5-link-host`).
- `POST /auth/anchor-answer` with the stored API key as bearer. `s` is wiped right after the tag.

### Exit codes and copy

One table; each refusal has one exit code and one sentence.

| Exit | When | Copy |
|---|---|---|
| `0` | server took the answer | "Sent. Check the browser: it finishes on its own." |
| `2` | link or any stray argument in argv | "Don't put the link on the command line: your shell keeps it. Start again in the browser, then run `infraternal device approve` and paste it." |
| `2` | malformed link (check 1, 5) | "That link is incomplete. Copy it again from the browser." |
| `3` | `#join=` link | "Approving a new device from the CLI isn't built yet. Use the infraternal app." |
| `3` | not signed in to `<origin>` (check 2) | "This link is for {origin}, which you aren't signed in to here. Run `infraternal sign-in {origin}` first." |
| `3` | agent answers "none" or another origin (check 4) | "This device isn't set up in your roster for {origin} yet, so it can't vouch for a browser." |
| `3` | `401`, `403` | "Sign in again: `infraternal sign-in {origin}`." |
| `3` | `409 anchor_record_foreign` | "{origin} doesn't recognise this device's roster. Set this device up again." |
| `4` | `404` | "That link has expired. Start again in the browser." |
| `4` | `409 anchor_answered` | "That browser is already set up." |
| `5` | agent not reachable (check 3) | "The infraternal agent isn't running on this device. Start it, then try again." |
| `5` | server unreachable, `503` | "Can't reach {origin}." |
| `1` | anything else | "{origin} refused: {status}." |
| `130` | Ctrl-C | none |

All copy says "devices", never "hosts" or "machines".

### Tests

Unit (`browser_anchor_tests.rs`): `argv_link_refused_without_echo` (stderr and stdout hold no
`k` value), `argv_stray_positional_refused_without_echo`, `stdin_line_bounded_and_wiped`,
`link_shape_vectors` (FA1 link positives and negatives), `unconfigured_origin_refused`,
`agent_unreachable_is_exit_5`, `unanchored_device_refused`, `agent_other_origin_refused`,
`answer_matches_vectors` (record and tag byte-exact, `state_digest` zero),
`secret_wiped_on_every_exit`, `join_link_refused`, `exit_code_and_copy_per_row` (every table
row). Agent: `anchor_record_action_same_uid_only`, `anchor_record_action_none_without_roster`,
`anchor_record_action_none_while_rejoining`, `anchor_record_action_none_without_public_origin`, `current_origin_follows_publish_origin` (remote.rs),
and a macOS build check that the action exists and answers "none".

Integration (`crates/infraternal/tests/browser_anchor.rs`, needs `--features remote`, gate
requires N > 0): an in-process server with a fixture roster; a cookie session starts; the CLI
answers through stdin; the wait returns the record and tag; the test checks the tag with `s`, and
that no request body, header or log line held `s`. Plus: a second answer is `409`; a key of
another user is `404`; a key without the scope is `403`; an approver five generations behind is
accepted.

### Files

New: `crates/infraternal/src/browser_anchor.rs`, `browser_anchor_tests.rs`,
`crates/infraternal/tests/browser_anchor.rs`. Changed: `main.rs` (argv scan, dispatch),
`cli/command_tree.rs`, `up_link.rs` (shared core-dump guard), `remote.rs`
(`IdentityPublisher::current_origin`), `crates/plugins/remote/src/remote_renewal.rs` (the trait
method), `crates/infraternal-agent/src/{host_roster.rs, plugin_control.rs, remote_client.rs}` (the
action, and the publisher `remote_client` already holds, handed to it), and a user page in `docs/user/`.

## Dependencies and commit order

- **FA1** (layouts, vectors, `#anchor=` link vectors, zero `state_digest`) and **FA2**
  (`anchor_record.rs` codec, tag function, label in `every_label_is_unique`) before both.
- The **join-link stack** (`ju5-link-web-land`, `ju5-link-host`) for `origin_digest`,
  `JoinSecret`, `host_roster` and `up_link`. FA5 cannot start before it lands; FA3 can.
- **FA5 depends on FA3** (first-anchor §7): commits 1–4 can be written in parallel, the
  integration test needs FA3's routes.
- **FA3 commits:** (1) `Keeper::head_at` and its tests; (2) shared types and the `device:approve`
  scope; (3) relay and routes, with their tests; (4) runtime lane, limits, `Cookie` strip;
  (5) the wire doc.
- **FA5 commits:** (1) shared core-dump guard; (2) `CertificatePublisher::current_origin` and
  agent `roster.anchor_record`; (3) argv scan and link parser; (4) the command and its answer;
  (5) integration test and user page.
- FA4 (the tab) consumes FA3; FA6 (apps) reuses `anchor-answer` with its own bearer. Every
  approver, whether the browser approver in FA4, the apps in FA6 or FA5's command, requires a
  fresh authenticate step at approval time before it sends an answer (D-M2).

## Morning list

- **M5 Scope.** Decided by the owner on 2026-12-12: (i). The scope is `device:approve`, read as
  "Approve new browsers and devices", and it is one of the default scopes, so existing keys must
  sign in again. (The other option was (ii), any live key of the same user.)
- **M6 Command name.** Decided by the owner on 2026-12-12: `infraternal device approve` (later
  also `#join=` links). Commands follow `infraternal <sub-component> <sub-command>`.
- **M7 System installs.** On a system install the agent runs as root, its `plugins.sock` sits in
  a `0700` directory and refuses any other uid at `accept()`, and a person's API key lives in
  their own config directory. `sudo infraternal device approve` is not an option: root can't read the
  person's key, and storing one under root breaks D436.
  - (i) Same-uid only: a non-root person can't use `device approve` on a system-install device; they
    approve from the app or from a device with a user install. Costs nothing.
  - (ii) The agent also writes the public `anchor_record` and `public_origin` to a root-owned
    `0644` file outside its private data directory (for example under `/run/infraternal/`),
    replaced atomically after each verified generation; the CLI reads it with the person's own
    key, and `plugins.sock` stays same-uid. Costs one small write per roster change and a new
    public path.
  - **Recommended: (i)**, fail-closed, until someone needs it.
- **M8 Audit row.** None (recommended, D491 Q7) or a "browser set up" row per answer.

## For the orchestrator (not owner questions)

- FA1: the browser `anchor_record` carries `state_digest` = 64 zero bytes; FA3, the tab and the
  extension refuse any other value.

## Unverified

The wake latency and the `head_at` read time (estimates until FA3's tests); the entry size
(estimate); whether the apps' native credential reaches bearer routes as is (FA6).
