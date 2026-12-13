# First anchor: the relay's wire

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

This page describes the three HTTP calls that carry a first roster anchor from an
approver to a browser tab that has none yet (#897 FA3). It implements the server
side of `docs/design/first-anchor.md`; the plan is in
`docs/design/first-anchor-fa3-fa5.md`. The server code is in
`crates/infraternal-server/src/auth/anchor_request.rs`. The request, reply and
refusal types live once, in `infraternal_sign_in::anchor_request`, and the
server, the tab and the approvers all use them.

The server only relays. It never sees the link secret `s`, it cannot make or
check the tag, and it keeps nothing on disk.

## Who calls what

| Call | Caller | Proof |
| --- | --- | --- |
| `POST /auth/anchor-start` | the tab that needs an anchor | its signed-in session cookie, same-origin |
| `POST /auth/anchor-answer` | the approver (`infraternal device approve`, or another device) | a bearer API key with the `device:approve` scope, and **no cookie** |
| `POST /auth/anchor-wait` | the same tab, same session | its session cookie, same-origin |

Common rules:

- Every body is JSON with `Content-Type: application/json`, at most **1 KiB**
  (`MAX_BODY_BYTES`). A larger body, another content type or a body that isn't
  JSON is `400` before any check runs.
- Bodies refuse unknown fields.
- Bytes travel as **unpadded base64url** strings with exact widths.
- `anchor-start` and `anchor-wait` take the same session and origin checks as
  every other cookie route. A missing or wrong `Origin`, or no live session, is
  `401` with no body code.
- `anchor-answer` refuses any request that carries a `Cookie` (D501): a key
  must not borrow a browser session. The runtime also strips `Cookie` from this
  route before the handler runs, as it does for the extension redeem route.

## 1. Start

```json
POST /auth/anchor-start
{}
```

Reply:

```json
{ "code": "<16 base64url chars>", "expires_in": 600 }
```

- The code is 96 random bits from the server's random source. The tab puts it
  in its link next to `s`; the server never sees `s`.
- A new start from the same session drops that session's older request. One
  tab, one request.
- The request lives **600 seconds** (`LIFETIME_SECONDS`), then is gone.

## 2. Answer

```json
POST /auth/anchor-answer
Authorization: Bearer <api key>
{
  "code":          "<16 base64url chars>",
  "anchor_record": "<320 base64url chars = 240 bytes>",
  "tag":           "<43 base64url chars = 32 bytes>"
}
```

Reply: `{ "ok": true }`.

The record is `IAR1` (4 bytes) ‖ pin (172 bytes: `IFR2`, deployment 32,
generation u64 8, head 64, state digest 64) ‖ genesis digest (64 bytes). The
tag is `tag_browser`; only the tab can check it.

The server checks, in this order:

1. The body decodes to the exact widths. Otherwise `400`.
2. The bearer key is live and holds `device:approve`. A dead or unknown key is
   `401`; a live key without the scope is `403 anchor_scope`.
3. This server has a roster keeper with a genesis. Otherwise
   `503 anchor_unavailable`.
4. The approver's answer budget and the request: an unknown, expired or other
   person's code is `404 anchor_request_gone`; an answered one is
   `409 anchor_answered`.
5. The record's shape: the `IAR1` magic, the `IFR2` marker and an all-zero
   state digest. Otherwise `400 anchor_record_shape`.
6. The tab's session is still live. If it ended, the request is dropped and the
   answer is `404 anchor_request_gone`.
7. The record belongs to this roster: same deployment, same genesis digest, a
   generation no later than the keeper's, and the head the keeper had at that
   generation. Otherwise `409 anchor_record_foreign`. An older generation is
   fine: the tab catches up from there.

Then the answer is stored, once, and the tab's wait wakes.

Steps 5 and 7 are done by the relay itself for now, with `Pin::from_bytes` and
the keeper's head at each generation. The first-anchor codec (FA2,
`AnchorRecord`) is not on this branch's base. When it lands, its parser
replaces the local shape check; the rules stay the same.

## 3. Wait

```json
POST /auth/anchor-wait
Prefer: wait=10
{ "code": "<16 base64url chars>" }
```

Replies:

```json
{ "state": "pending" }
{ "state": "answered", "anchor_record": "<320 chars>", "tag": "<43 chars>" }
```

- With `Prefer: wait=10` the server holds the call up to **10 seconds**
  (`WAIT_SECONDS`), or until the request expires if that is sooner, and replies
  the moment an answer arrives. Without the header it looks once and replies.
- Only one wait may hold a request at a time. A second is
  `409 anchor_waiting`.
- An `answered` reply removes the request: the record is handed out once. The
  tab checks the tag with `s` before it parses the record.
- A code from another session, even the same person's, is
  `404 anchor_request_gone`, the same as an unknown one.

## Refusals

Every refusal from the relay is `{"code": "<code>"}` with this status:

| Code | Status | Meaning |
| --- | --- | --- |
| `anchor_unavailable` | 503 | no roster keeper or genesis here, or a build without host connections |
| `anchor_too_many` | 429 | the open-request cap is full (3 per person, 256 in all); `Retry-After: 60` |
| `anchor_scope` | 403 | the key is live but lacks `device:approve` |
| `anchor_request_gone` | 404 | unknown, expired, another person's or another session's code |
| `anchor_answered` | 409 | this request already has its answer |
| `anchor_record_shape` | 400 | wrong magic, marker or a non-zero state digest |
| `anchor_record_foreign` | 409 | another deployment or genesis, a future generation, or the wrong head |
| `anchor_waiting` | 409 | another wait already holds this request |

Three answers carry no `code`, because they come from the layers in front of
the relay or from the shared limits:

- `401`: no session, wrong origin, or a dead key;
- `400`: a malformed body, or an `anchor-*` action reached through
  `/auth/{action}` with a percent-encoded path;
- `429` with `Retry-After: 60`: a per-minute budget is spent, either the
  person's starts or answers or the source's anchor lane. The body is the
  server's usual `too many requests`, not `{"code": ...}`. Clients treat it
  like `anchor_too_many`: wait, then retry.

**Clients (FA4, FA5, the apps) act on a 429 by its status code and its
`Retry-After` header only.** Don't parse its body. The per-person budgets reply
`{"error":"too many requests"}` as JSON, the runtime's anchor lane replies
`too many requests` as plain text, and only the cap replies
`{"code":"anchor_too_many"}`. A client that parses the body breaks on two of
the three.

## Limits

These come from the plan; no budget row was added for them.

- At most **3** open requests per person and **256** in total. At the cap, a
  start first drops the person's requests whose sessions have ended.
- Per person: **10 starts** and **10 answers** a minute.
- Per source (an IPv4 address or an IPv6 /64), the runtime gives
  `anchor-answer` its own lane of **30 a minute**, apart from the
  unauthenticated budget. `anchor-start` and `anchor-wait` ride the signed-in
  session lane.
- A request lives 600 seconds, a wait holds at most 10.

## What the server keeps

- Open requests live **in memory only**, keyed by the SHA-256 of the code. A
  restart forgets them all; the tab starts again.
- No table row and no audit row is written for any of the three calls.
- Logs hold no code, record or tag.
- No field can hold `s`: every field has a fixed width, and unknown fields are
  refused.
- Signing out is noticed lazily: an answer to a request whose session ended
  drops it, and so does a start at the cap.

## The scope

The scope is `device:approve`, which people read as "Approve new browsers and
devices" (`DEVICE_APPROVE_LABEL`). It is one of the default sign-in `SCOPES`
(owner, 2026-12-12, M5), so every key from a normal command-line sign-in can
answer. Keys signed in before the scope existed can't, and must sign in again.

The scope only lets a key carry an answer. Today four things protect a first
anchor:

- the tab's own session: only the session that started a request can wait on
  it and read the answer;
- the link secret `s` behind the tag: the server never sees it, so it can't
  make or change a valid answer;
- the same-person check: the approver's key must belong to the person who
  started the request;
- the roster head check: the record must name this deployment, its genesis,
  and a head the keeper really had.

A fresh authenticate step at approval time is not part of this relay yet. It
comes with the approvers: `infraternal device approve` (FA5), the browser
approver (FA4) and the apps. The owner's rule (D-M2) is that adding a device
always needs the person to authenticate.

The tracer lists it in `DEVICE_APPROVAL_SCOPES`, the scopes its approval page
may show, and shows the label there. Nothing in the tracer asks for the scope;
the command line gets it by default.

## Reuse

The table (`RelayTable`) is generic over what an answer holds. It has the caps,
the budgets, the one-wait claim and the wake-up. The later device routes (D9a)
can reuse it with their own answer type.
