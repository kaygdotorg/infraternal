# Sign-out on direct connections, and how long a grant key lives (design note)

**Job:** J1527 · **Issue:** #580 · **Status:** design note for the owner. Part 1
is a report: the certificate stays at 7 days. Part 2 is built provisionally
(contract §7). It answers two review points of J1565 on
`contracts/node-service.md`.

## Part 1. A shorter grant key (report, no build)

### What the window is today

A grant key certificate is valid 7 days from `notBefore`, which is set up to one
day early (clock differences), and it is renewed at half life (3.5 days of a 7 day certificate; in practice about 3 days after issue, because the
ordinary backdate leaves a 6 day validity, so about 3 days remain) while the CA is unlocked. `notAfter` is normally 6 days after issue and never more
than 7: the backdate is cut short when the issuing certificate or the previous
grant key starts later than a day ago. A node checks the certificate that comes
inside each permission against the CA it pins, so there is no list to keep
current and no way to revoke one key. A stolen grant key signs permissions for
any person on any node until `notAfter`: up to 6 days after the theft normally,
7 at most, plus the node's 60 seconds of clock difference. The theft needs the
server's 0600 key file, which is the server already compromised; the key file
is the part a locked CA (D168) does not protect.

### A 24 hour certificate, renewed at half life (12 h)

| What | 7 days (today) | 24 hours, renewal at 12 h |
|---|---|---|
| Window after a theft | normally 6 days, 7 at most | up to 24 h, minus the backdate it keeps |
| New direct sessions while the CA stays locked | about 3 days after the last renewal under the ordinary backdate (3.5 at most) | up to 12 h |
| Admitted connections when the coordinator is away | unchanged: expiry limits admission only | unchanged |
| Node code and wire format | none | none: the node already checks the embedded certificate at admission time |
| Renewal work | one Ed25519 signature every 3.5 days | one every 12 h; negligible |

The backdate must be computed from the lifetime. With 24 hours of validity and
the present 24 hour backdate, `notAfter` would equal the issue time and the key
would be expired at once. A 24 hour key needs a short backdate (the clock
difference the nodes allow, 60 seconds, plus a margin), and then the window
after a theft is about 24 hours.

The cost is the second row. When the server restarts and nobody unlocks the CA
for more than 12 hours, `session.permit` has no valid key, and clients use the
server path, which needs no grant key. Nothing that works stops: an admitted
connection keeps running, and a client holding a current permission (at most 15
minutes) still gets in. What stops is only the start of **new** direct sessions
in that gap. That fits D416: the direct path is an addition, and the server path
remains the fallback.

The signer already caps a permission at the certificate's `notAfter`, so a
permission never outlives the key that signed it.

**Decision taken for now (J1590): keep 7 days.** The CA may stay locked for
longer than 12 hours, and the gap then stops new direct sessions. The contract
states the real window. **Recommendation to the owner:** a shorter certificate
is the control for the theft window; if the owner wants it, take 24 hours with
a backdate of two minutes and renewal at 12 hours. A revocation list is not an
option: a node that cannot reach the coordinator could never learn of it, and a
list that is only sometimes current is not a control.

## Part 2. Sign-out ends direct connections (smallest design)

### The gap

| Event | Server path | Direct path today |
|---|---|---|
| Sign-out, connection already open | closed at once | open until the shell ends or either side drops |
| Sign-out, new connection with a permission already issued | refused at once | accepted for up to 960 s by the node's clock (900 s + 60 s skew); with a node clock 60 s slow the same check passes until about 1,020 s of real time. Setup is also fenced by the signed stream deadline, which can be sooner; an expired permit used to resume an owned shell is a separate path |

### Smallest change

1. **The permit names the sign-in.** `session.permit` adds one payload field,
   `sign_in`: the first 16 bytes of `SHA-256("infraternal.sign-in.v1\0" ‖
   token_hash)`. It names the sign-in without letting a node learn the token.
   Slice 2 is not deployed, so the payload can still change (`deny_unknown_fields`
   refuses it on older nodes).
2. **The server remembers where it signed, for the sign-in's life.** As built,
   the memory is in the server's database: one row for every (sign-in, terminal,
   node) with the account the shell runs as, plus the ends not yet acknowledged.
   A permission's expiry does not delete it: an admitted connection outlives its
   permission, so the record lasts until the sign-in ends or the terminal closes.
   A restart loses nothing, and the rows are bounded: at the bound a new
   permission is refused, nothing recorded is dropped.
3. **The server pushes one call.** When a sign-in ends (sign-out, expiry or
   removal of the person), the server sends `node.sign_in.end {"sign_in": "<hex>"}`
   on each of those hosts' existing control channel, the same path and the same
   rules as `terminal.login.revoke` (D356, D398): trusted server control stream
   only, small JSON, not subject to open admission or quotas.
4. **The node ends the connections, not the shells.** It closes every admitted
   direct connection whose permission carries that `sign_in`. The shell keeps
   running (it does when a browser tab closes), so the person can sign in again
   and attach.
5. **The node remembers the end.** It keeps a marker for `sign_in` for 8 days
   (as built) and refuses an admission that
   carries it. That closes the 960 s window for new connections.

### When the node cannot be reached

- The push is idempotent and durable. The server keeps the undelivered
  `node.sign_in.end` for each host in its database and retries it (5 s, 30 s,
  5 min, then every 30 min, for 8 days), woken by events and one timer for the
  earliest retry; an idle server has no wake-up. The node acknowledges an end only
  once it has stored it durably, so a node restart keeps a denial it acknowledged.
  Accepted by the owner (D432): while a node is unreachable the end waits, and the
  permission's own expiry bounds new connections.
- **Bound while partitioned from the server:**
  - New connection with a permission already issued: at most 960 s after the
    sign-out (its own expiry), as today.
  - Connection already open: cut when the link heals and the end is delivered,
    or at the connection's local end (least of 7 days from admission or renewal, the signed `stream_until` and the certificate end, D432; `contracts/node-service.md`) by the
    node's own clock, or when the shell ends or either side drops. The bound
    needs no coordinator and no renewal.
- A bound for open connections needs the node to ask for a fresh permission every
  T minutes over the open connection. After T without one it closes. That bounds
  the exposure to T, but it also ends a working session when the coordinator has
  been away for T. That is what D416 ("nothing that works stops when the
  coordinator is down") rules out, so it is not proposed.

**Recommendation:** build steps 1 to 5 as one slice, with no renewal interval.
The remaining exposure is a connection that is already open, on a node the
server cannot reach, after the person was signed out. The removal of a person's
login access reaches the node through `terminal.login.revoke` on the same
terms, so both stay best effort while partitioned.

### Cost

One extra payload field, one table, one control action, one node map from
`sign_in` to connection handles (a few words per connection), and a marker
for 8 days. No extra round trip for a connection, and no work for a sign-out
when the person has no direct connections.
