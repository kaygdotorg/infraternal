# New terminals while the coordinator is unreachable (design note)

**Job:** J1527 · **Issue:** #580 · **Status:** owner-decided 2026-12-04 (see *Owner decisions*); the pass itself is not built, and the whole direct lane is gated off until it meets D434.
**Source:** D426, D427 and the owner's words: "if the server is out the last rules
should still apply." D427 sets the bound: at most 7 days.

## Today

A new direct terminal needs a permission of at most 15 minutes that only the
coordinator can sign. When the coordinator is down, open connections and a
person's own reconnects (the resume list) keep working, but a **new** terminal
cannot start on the direct path. The owner wants new terminals to work from the
last rules the machine knew.

## The recommended rule: an offline pass, bounded and tied to the sign-in

Whenever the coordinator signs a 15 minute permission it signs a second, longer
one beside it, the **offline pass**: the same payload (person, node, login
grant, client key, `sign_in`) with `offline: true` and
`expires_at = min(issue + 7 days, the sign-in's own expiry)` (D427). The client keeps it
and renews it with the permission, so it always holds the last rules as of the
last renewal.

A node admits a new terminal on an offline pass only when **all** hold:

1. the pass verifies like any permission (grant key certificate chained to the
   pinned CA, signature, client proof over the TLS exporter, this node, in time);
2. the machine itself saw the coordinator go quiet: it has not heard from the
   coordinator for 60 seconds on its own control link, measured on the boot
   clock (the node observes this itself; an online node demands a fresh
   15 minute permission, so a pass is not a way round a refusal that the
   coordinator could still make), and its elapsed time is trustworthy (below);
3. the `sign_in` is not on the node's ended list (kept 8 days, already built; the 24 hour figure belongs only to the in-memory resume cache) and
   the person has no `terminal.login.revoke` standing;
4. the pass's login grant allows the account asked for (the node checks the
   account against the grant as today).

The pass is the "last rule": what the coordinator allowed at the last renewal.
Nothing newer can arrive while it is unreachable, which is the owner's wording.

## The bounds

| Question | Answer |
|---|---|
| Longest a pass works after the last renewal | 7 days (D427) |
| Longest after the sign-in ends | until the end reaches the node: a sign-out while the node is reachable cuts at once; while it is not, the pass runs to its own expiry (7 days) unless a peer spreads the removal (see `signed-removals-and-server-blindness.md`) |
| Rule narrowed meanwhile | reaches the node when the link returns (D242 cut, already built, per admitted session); a pass issued before the change is honoured until then. A pass carries the rule revision it was issued under, and a node that later learns a higher revision refuses older passes |
| A person with no pass (never signed in before the outage) | nothing: the coordinator is the only source |

## Revocation

- Reachable node: the existing `node.sign_in.end` (logout, expiry, narrowed
  rule) closes connections and refuses the pass, because the pass names the
  same `sign_in`.
- Unreachable node: the retry list delivers within 30 minutes of the link
  healing and the end marker must outlive any pass: with 7 day passes the marker and the retry list last 8 days (built: the node's denial retention and the coordinator's give-up are both 8 days; the 24 hour figure belongs to the in-memory resume cache and is never the revocation retention), so a pass
  cannot be used after an end has arrived.
- Not covered, and said plainly: an end the coordinator could not deliver
  because the node is cut off is not seen until the link returns. The
  exposure is the pass lifetime. A revocation list does not fix it (a node
  that cannot reach the coordinator cannot learn of it).

## Stale machine

A node that has been cut off longer than the pass lifetime admits nothing new,
because every pass has expired. Its own clock decides that, so see the clock
row. A node never extends a pass; a stale node simply runs out. A node that
was **removed** from the mesh while cut off keeps its old memory; its listener
is on the mesh address only, so removal ends reachability when the peers drop
its key.

## Stolen device (the client)

A stolen device that still holds a signed-in session and a pass can open new
terminals for up to 7 days **only while the coordinator is unreachable from
the node**, and the pass is bound to the client key, which the proof requires
(a copied pass alone is useless without the key; keys live in the device's
secure storage where it has one). While online it gets nothing from the pass.
This is no worse than a stolen signed-in device on the server path, whose
session lives longer. An attacker who can cut the node off from the coordinator
(blocking the link) makes the node accept the pass for its remaining lifetime:
the bound is the lifetime, not the link test, so the lifetime is the control.

## Stolen node or stolen grant key

A node holds no key that mints a pass: it has only the CA's public certificate,
so a stolen node cannot forge passes. A stolen grant key forges passes for up
to its certificate life (6 days normally, 7 at most; see
`node-sign-out-and-grant-key-lifetime.md`); offline passes do not widen that,
because a forger can already sign 15 minute permissions with the same key.

## The pass never outlives the grant key

A pass is capped at the end of the grant key certificate that signs it, so it
runs at most until that certificate's `notAfter` (6 days after issue in the normal
case, 7 at most; see `node-sign-out-and-grant-key-lifetime.md`), not for a flat 7
days after the last renewal. Where this note says 7 days it means that cap.

## Clock

All times are Unix seconds on the node, with 60 seconds of difference allowed
at both ends. A wall clock that is set back would extend passes, and a
high-water mark of the latest `issued_at` seen cannot bound the time that has
really passed: it records only the most recent issue time, so it cannot tell how
long the node was offline, least of all across a restart or a rollback. The
elapsed time a pass is judged by must therefore come from a source the node can
trust: the boot clock (which a wall-clock change cannot move) for a pass seen
since this boot, and **no offline use** for a node that has no such measure: one
that just restarted, or whose wall clock moved against the boot clock, refuses
passes until it has heard from the coordinator again. A fast clock only refuses
sooner. Shorter protection for new root, Secrets and Publish work is required
before any of those services accepts a pass; until then a pass reaches terminals
only.

## What it costs

One more signature per renewal, one more field (`offline`) in the payload,
a link-down timer on the node's boot clock, and a test for each row above.
The wire format changes only by that field (the node already refuses unknown
fields, so a node must be updated before passes are issued).

## Owner decisions (2026-12-04)

- **Offline pass:** "Only when the machine itself saw the coordinator go quiet,
  and its clock is trustworthy." The node accepts a pass only during an outage
  it observed itself, and only with trusted elapsed time: the boot clock for a
  pass seen since this boot. After a reboot with no reliable time it refuses
  every pass until it has heard from the coordinator again. A node never accepts
  a pass because a client says the coordinator is down.
- **Permit audit:** "Log when a session is let in and when it is cut." The
  coordinator audits admission (`terminal.admit`) and every cut
  (`terminal.cut`, with its reason: the sign-in ended, or the rules narrowed),
  in the transaction that makes the change, into the existing audit table. A
  15 minute renewal is not audited. Built in `node_sign_in.rs`.

## Questions for the owner

Questions 1 to 3 below were put to the owner before these decisions; the two
decisions above settle the pass trigger and the audit. The rest stay open.

1. Pass lifetime: 7 days (D427, decided). The window after a theft while the
   coordinator is unreachable is up to 7 days; the signed removals note is what
   shortens it in practice.
2. Should a pass work only when the node itself sees the coordinator down
   (recommended: keeps the online refusal intact), or always?
3. Reconnect to the person's own terminal after sign-out is **not** allowed on
   a pass (sign-out ends the sign-in).

The listener stays on the mesh address only (owner, D426); nothing here
changes that.
