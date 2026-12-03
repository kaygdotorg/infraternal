# Direct-terminal authorization: the state machine (design note)

**Job:** J1527 · **Issue:** #580 · **Status:** the specification round 4 of the
review asked for, written before the code. `crates/infraternal-server/src/node_sign_in_model_tests.rs`
explores it exhaustively (every order of the events below, bounded) and checks the
invariants; the implementation follows it.

## What is tracked

One (sign-in `S`, terminal `T`, node `H`) triple at a time; the real system holds
many of them independently.

| Where | State | Durable |
|---|---|---|
| Server | `rev`: the committed login-rule revision (a counter bumped in the same transaction as every rule or person change) | yes |
| Server | `done_rev`: the revision the end engine has fully applied | yes |
| Server | `gen`: the highest generation issued for `T` | yes |
| Server | `row`: `(gen, rule_rev)` of the latest permission recorded for the triple, with the account the shell effectively runs as | yes |
| Server | `ends`: the cut still to deliver, "through generation N" (`MAX` = the whole sign-in) | yes |
| Server | `alive`: whether the sign-in's session exists | yes |
| Server | the issuing step's read `(rev, grant)`, the engine's snapshot, a send in flight | no (lost on a crash) |
| Node | `denied`: the highest generation cut for `(S, T)` (`MAX` = whole sign-in) | yes, written before the acknowledgement |
| Node | open connections, each with its generation | no |
| Client | permits signed and not yet presented | n/a |

A **generation** is a number per terminal, increasing by one with every permission
the coordinator records for it, signed inside the permission. A cut is "through
generation N": it closes every connection of generation at most N and refuses any
permission of generation at most N. A permission of a higher generation is
admitted. That is what lets a restored rule issue N+1 under the same sign-in while
a delayed cut for N can no longer reach it. A whole-sign-in end is `MAX`: logout
and recovery cut everything and stay separate.

## Events

1. **Rule commit** (server, atomic): the rules change and `rev` increases.
2. **Issue, read**: read `rev` and the grant now. Nothing is recorded.
3. **Issue, commit**: in one transaction, if `rev` is still the value read, the
   session is alive and the grant allowed the account: `gen := gen + 1`, record
   `row := (gen, rev)` (replacing the row, and keeping the account), and sign the
   permission with `gen`. Otherwise nothing is recorded and no permission is
   signed. A failed signature leaves the previous row in place.
4. **Present** (node): atomically, check `gen > denied` and register the
   connection; one lock covers the check and the registration, so a cut cannot fall
   between them.
5. **Engine pass, snapshot**: when `done_rev < rev`, the session is gone, or at
   start, read `rev`, the row, and whether the grant allows the row's account.
6. **Engine pass, apply** (one transaction): if the session is gone, `ends :=
   MAX`; if the snapshot row is disallowed, `ends := max(ends, snapshot gen)`. The
   row is deleted only if it is still the snapshot's (compare and delete), so a
   newer permission survives. `done_rev := snapshot rev`.
7. **Send**: the server sends the cut `ends`.
8. **Node apply**: `denied := max(denied, through)` is written durably, then the
   connections of generation at most `through` close, then the node acknowledges.
9. **Acknowledgement**: if it arrives, the server deletes `ends` only if it still
   equals what was sent (a larger one stays). A lost acknowledgement means a
   resend, which is harmless.
10. **Sign-out**: `alive := false`; the next pass cuts `MAX`.
11. **Server crash**: loses what is not durable (the issue read, the snapshot, a
    send in flight). On start the engine runs a pass if `done_rev < rev`.
12. **Node crash**: closes every connection; `denied` stays.

## Invariants (checked in every reachable state)

- **I1** No connection is open with a generation at most `denied`.
- **I2** A cut never reaches a higher generation than the highest issued (so a
  restore always has a number above it), unless it is a whole-sign-in cut.
- **I3** A recorded permission the rules no longer allow is never left unowed:
  either a pass is in progress or `done_rev < rev`, so the engine will cut it.

At quiescence (every pending event run to completion):

- **Q1** Every open connection is allowed by the current rules and its session is
  alive. A connection a cut closed stays closed even if the rules are restored.
- **Q2** No cut is pending (`ends` empty) and `done_rev = rev`.
- **Q3** If the session is alive and the rules allow, a new permission (generation
  `gen + 1`) is admitted: `denied <= gen`.

## Delivery bound

An end the node never received is not forgotten at 24 hours while an admitted
stream can still exist. Each admitted stream also carries a local deadline: the
least of 7 days from admission or renewal, the signed `stream_until` and the grant key's end, measured on the boot clock (D432). After that
the node closes the stream whether or not it heard from the server, so the cut
holds on reachability **or** pass expiry, without the server.

## What the exhaustive model proves, and its mutants

`crates/infraternal-server/src/node_sign_in_model_tests.rs` explores two scopes
breadth first, every order of every step, and checks the invariants in each state
and the resting state after running the system's own steps to completion.

- **Authority scope** (rule commits, issues, the grant-after-rows read, the
  server-route viewer, sign-out, a crash of each side, ack loss, the account
  fallback, the offline restart with and without a configured endpoint): about
  2.9 million states.
- **Fence scope** (the stored deadline against a certificate that rotates, a rule
  pass that cannot read, the grace after a cut): the signed deadline is what is
  stored and scheduled from, a renewal is sent only after a complete pass at the
  committed revision, and a cut leaves no connection serving.
- **Time scope** (boot-clock ends, renewals, retention, give-up, a down link, a
  wall-clock jump, resume with an expired permission): about 35 million states.

Both hold in every state. Each named broken variant turns the model red:
`GrantBeforeRows` (R), `NoRevisionBump`, `LoseQueuedEnd`, `NoViewerCut`,
`AckBeforeDurable` (Q1), `FallbackToRoot` (A), `RestoreOnlyOnDial` (Q5),
`ShortRetention` and `InheritedDenialDate` (Q1), `InheritedGiveUp` (D),
`WallClockBound` (S), `NoRenewal` (Q6), `StoreRequestedDeadline` (Q6),
`RenewUnfenced` (S2), `ViewerReadConsumes` (Q1), `GraceServes` (I1). The model found one design fault before
the code did: a renewal of the newest generation also moved an older
connection whose cut was still owed, past the cut's give-up time. A renewal now
moves only the exact generation it names.
