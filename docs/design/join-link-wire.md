# Join link: the host's wire to the server

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

This page describes the HTTP exchanges a host's `infraternal up` makes with the
server during a join by link. It implements `contracts/join-link.md` §7 (D498,
#801). The server side is in `crates/infraternal-server/src/auth/join_link.rs`.
The request and reply types live once, in `infraternal_sign_in::join_link`, and
both the server and `up` use them.

Every call works the way `up` already talks to the server:

- It is `POST /auth/<action>` with a JSON body and `Content-Type: application/json`.
- It sends no cookie. The host proves itself with the **poll token** from the
  `device-start` reply (`DeviceStartResponse.poll_token`). It is the same
  secret that `device-redeem` takes.
- Bytes travel as **unpadded base64url** strings.
- Bodies refuse unknown fields.
- Errors:
  - `401`: the request is unknown, expired or over. Stop.
  - `400`: a malformed field.
  - `409` with `"code": "join_link_stale"` (from `link-checkpoint` only): the
    roster moved on past your answer's pin, so that answer can't be ordered.
    The request goes on. Keep calling `link-wait` for a newer answer, or
    `ended`. This is not a `401`: a joiner that stops on every `4xx` gets it
    wrong. (No native joiner exists yet: the `up` link mode is unbuilt, so
    there is no client to update. Whoever builds it handles this code.)
  - `429` with `Retry-After`: wait, then retry.
  - `503`: this server has no roster keeper.
- `link-wait`, `link-checkpoint` and `link-subject` share their own budget of
  30 requests a minute per source (an IPv4 address or an IPv6 /64). One join
  needs about 18 in its busiest minute: six 10-second waits, plus a checkpoint,
  a signature and a wait for each of up to 4 answers. That leaves room for a
  second host joining from the same address. `device-start` and
  `device-redeem` keep the device budget of 10 a minute, and a join needs one
  of each.

## 1. Start request

This is today's `POST /auth/device-start` with `kind: "join_machine"` and the
same `request` object. It adds one field, `link`. Build the body with
`infraternal_sign_in::machine_link_start_body(host_id, hostname,
key_fingerprint, mode, execution_uid, Some(&link))`.

```json
{
  "device": "build-01",
  "kind": "join_machine",
  "request": { "host_id": "…", "hostname": "build-01", "mode": "system",
               "execution_uid": 0, "key_fingerprint": "SHA256:…" },
  "link": {
    "offer":        "<b64u, 58..=221 raw offer bytes, exactly as tagged>",
    "identity_key": "<b64u, 1,984-byte composite identity key>",
    "tag_machine":  "<b64u, 32 bytes>"
  }
}
```

- The server stores the three byte strings unchanged and gives them to the
  approver unchanged.
- It refuses the start (`400`) when the sizes are wrong, the base64url is not
  canonical, or the offer names another installation ID, host name, mode or uid
  than `request` does. The offer's `(system, no uid)` matches
  `mode: "system", execution_uid: 0`.
- `link` is refused on a `device` start.
- The reply is today's `DeviceStartResponse`
  (`{poll_token, user_code, expires_in}`). The link the host shows is
  `<origin>/#join=<user_code>&k=<b64u(s)>` (§3).
- A host start **without** `link` is still accepted, but no one can approve it
  (§7 "Downgrade is closed").

## 2. Waiting for the approver's answer

The host long-polls `POST /auth/link-wait` with the header `Prefer: wait=10`.
That is the same header and the same 10-second hold that `device-redeem` uses
today.

```json
{ "token": "<poll_token>", "after": 0 }
```

`after` is the newest answer number (`seq`) the host has already seen. Start at
`0`. The reply always has a `state`:

| `state` | Body | Meaning |
|---|---|---|
| `pending` | — | No answer newer than `after` yet. Call again at once (the server held the reply for up to 10 s). |
| `proposal` | `seq`, `proposal`, `tag_approver`, `pin`, `genesis_digest` | A proposal to check (§7 step 4). `proposal` is the IFR2 delta with both signature presence bytes at 0. `pin` is 172 bytes. `genesis_digest` is 64 bytes. |
| `anchor` | `seq`, `tag_anchor`, `pin`, `genesis_digest` | An anchor-only answer (§7 "A record only a person can recover from"). It has no proposal. Not sent in L1: the server refuses anchors (§5). |
| `committed` | `change` | The keeper committed the host's change. `change` is the full keeper-signed IFR2 delta (see §5). |
| `ended` | — | Nothing more can happen for this request: the roster kept changing (more than 3 re-signs), the keeper refused, or the approver sent an anchor, which the server refuses (§5). Stop and wipe `s`. |

- Answers are numbered. A newer `seq` replaces any earlier answer: after a
  stale proposal the approver signs again, and the host sees a new `proposal`
  with a higher `seq`.
- Each answer goes through every check of step 4 on its own.
- The pairing check comes first. With proposal bytes, accept only
  `tag_approver`; without them, accept only `tag_anchor`. Use
  `infraternal_roster::join_link::check_answer`.

**Don't poll `device-redeem` while waiting.** The request row is approved only
once the change is committed. Redeem once afterwards, as
§6 below says.

## 3. Checkpoint at a pin

`POST /auth/link-checkpoint`

```json
{ "token": "<poll_token>", "pin": "<b64u, the 172-byte pin from the answer>" }
```

The reply is `{ "checkpoint": "<b64u checkpoint bytes>" }`.

- The server serves only the pin of the **current** answer for this request.
  Any other pin gets `401`.
- The server keeps the checkpoints of its last few answered heads. If the
  roster moved on so far that yours is gone, the reply is `409`
  `join_link_stale`: the answer is stale, and the approver signs again on a
  newer head. Keep waiting on `link-wait`.
- Verify the checkpoint against the pin and admit it with
  `PinStore::admit_checkpoint(&checkpoint, &pin)` (§7 step 4.2).
- The host needs no history before the pin.

## 4. Sending `subject_sig`

Once every check of step 4 has passed, call `POST /auth/link-subject`:

```json
{ "token": "<poll_token>", "seq": 3, "subject_sig": "<b64u, composite signature bytes>" }
```

- `seq` is the number of the proposal you signed.
- The server attaches the signature to that proposal and hands the change to
  the keeper. The keeper orders it only while its head is still the proposal's
  parent, and only when the proposal carries this request's offer exactly
  (the check the host made in §7 step 4.4). A proposal for another host, or
  for this installation ID with other keys, is `refused`.
- One answer is ordered once. A second `link-subject` for the same `seq` while
  the first is with the keeper waits for that outcome (up to 10 seconds) and
  gets the same reply. If it is still waiting then, or the server has no wait
  place free for it, it gets `stale`: keep waiting on `link-wait`, where the
  commit arrives.
- A later `link-subject` for a `seq` the keeper already decided gets that
  `seq`'s own outcome, even after the approver signed again, more than once:
  the server keeps one outcome per decided `seq` (at most 4 per request), so a
  retried stale proof reads `stale`, never `refused` and never another `seq`'s
  outcome.
- If the request's 10 minutes end while the keeper orders the change, the
  server still records the outcome (it keeps the relay up to 60 seconds past
  the end for that), so a commit is served for its 600 seconds as below.
  For those 60 seconds the host's poll token still works: `link-wait` answers
  `pending` and a retried `link-subject` waits for the outcome (or reads
  `stale`, keep waiting), never `401`.

The reply has a `state`:

| `state` | Meaning |
|---|---|
| `committed` | The keeper committed it. Fetch the change with `link-wait` (§5). |
| `stale` | The head moved. Keep waiting: the approver re-signs on a newer head, and a new `proposal` with a higher `seq` arrives through `link-wait`. |
| `refused` | This proposal won't be ordered: it isn't the current answer any more, or the keeper refused it. Keep waiting until `link-wait` says `ended`. |

The signature covers the record (or the replacement), not one proposal (§7
step 6). Still, the server never reuses it for another proposal. Each
re-signed proposal gets its own `link-subject`.

## 5. Following the commit

Keep calling `link-wait` with `after` set to the `seq` you signed. It answers
`committed` with the keeper-signed `change`. Accept it only if:

- it verifies forward from a pin you checked under a valid `tag_approver` in
  this request;
- it is keeper-signed;
- it leaves a live record equal to your offer on every offer field (§7 step 6).

Then pin the new head and store the anchor `(deployment, genesis_digest)`.

**10 minutes after the last signature.** A committed change stays readable
through `link-wait` for 600 seconds after the commit, even past the request's
own 10-minute lifetime. A `stale` or `refused` signature extends nothing: the
request still ends 10 minutes after it started, and no answer is relayed for a
request that has ended. So the host keeps calling `link-wait` until 10 minutes
have passed since its last signature (§7 step 6.2), and a `401` means the
request is gone.

The relay lives in the server's memory. Once the host redeemed, it keeps only
the outcome, for the approver's next `link-status` read, and `link-wait`
answers `ended`. It goes at that read, 600 seconds after the redeem at the
latest, or sooner when a new tap needs its place.

**Anchors are refused in L1** (#801). An anchor approves a request with no
change ordered and nothing the host signs, so nothing ties it to the host that
owns the live record: anyone who copied that record's offer could start a
request, have it anchored, and redeem a certificate for that host with their
own enrollment key. Until the host proves possession for an anchor too, the
server ends a request the approver answers with an anchor:

- the approver reads `ended` with `reason` `anchor_refused` and a `message`
  with the way out, naming the server's own address: "This device is already
  in your roster, and it can't be trusted again from here. To join it again
  as a new device, run sudo infraternal up <address> --start-over on it." The
  approver can't tell an interrupted join from an installed device, so this is
  the one command that leads to a working path on both: on an interrupted
  device it makes a new installation ID and new keys, and on an installed one
  `up` refuses it and prints its next step (uninstall, then `up` again). The
  old record stays, harmless, since its key is gone (its cleanup is #1008);
- nothing is approved, so no redeem succeeds; `link-wait` answers `ended`, and
  no checkpoint is served;
- the request holds none of its approver's 8 places.

A host the server already has a row for (live or revoked) but no roster record,
one that predates the roster (§9 of the contract), re-joins with an ordinary
proposal that adds its record, signed with its own key. The change reads
`committed`, and `link-status` adds `"rejoined": true` so the approver's page
can show a returning device. The redeem only issues a receipt for a row the
approval itself made, so it never succeeds for that host, and the host keeps
the certificate it has. The server neither touches nor vouches for the old row.
Since no redeem will come, the request holds none of its approver's 8 places
from the commit on; `link-wait` still serves the commit for its 600 seconds.
The same goes for any committed change for a host with a row, a
`ReplaceMachineKey` too: it frees the approver's place, but only an
`AddMachine` (the §9 re-join) adds `"rejoined": true`.

If the server restarts mid-join, `link-wait` answers `pending` until the
approver taps again, or `401` once the request has expired. The host then
starts a new request with a new `s`.

## 6. After `committed` or `anchor`

- Once the host has accepted a commit, it calls today's
  `POST /auth/device-redeem` once. A host that is already enrolled pins and
  stops instead (§5). It may send
  `Prefer: wait=10` as it does today. The request row is approved by then, so
  the redeem returns the certificate exactly as before.
- If the host refused the answer, it doesn't redeem. It keeps waiting, or it
  stops when the request ends.
- Either way, wipe `s` (§7 step 7).

## Approver side, for reference

The approver's calls need a signed-in session. A host never makes them.

Who sends answers (D533, which amends kayg's 2026-12-11 "web never" for this
one action):

- Every answer, a `proposal` (adds a host or gives it new keys) or an `anchor`
  (a host already live asks to trust the roster again, refused in L1, §5),
  comes from the
  infraternal app, the CLI or the browser extension on one of the person's
  devices, or, for now, from the web app. The web app signs with the admin
  key it already holds from setup, and checks the signed checkpoint itself
  (`TabSigner.answer_join`, D534). The extension takes this over once it can
  hold an admin key.
- The calls below are the same for every approver.

| Call | What it does |
|---|---|
| `device-approve-start` / `-finish` | The passkey tap. For a host it binds the person to the request. |
| `link-propose` | The approver sends its answer. |
| `link-status` | The approver follows the answer, with `Prefer: wait=10`. After the host redeemed, the first read still says `committed`; the next is a `401`. A refused anchor reads `ended` with `reason` `anchor_refused` and a `message` (§5). |

The server holds at most 64 requests a person tapped at one time, and at most
8 for one person. A request that is over for its approver without a redeem (a
refused anchor, or a commit for a host the server already has a row for) counts
against no one's 8, and gives up its place among the 64 when a new tap needs
it. A tap past either cap gets `429`.
