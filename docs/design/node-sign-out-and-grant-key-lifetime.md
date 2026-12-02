# Sign-out on direct connections, and how long a grant key lives (design note)

**Job:** J1527 · **Issue:** #580 · **Status:** design note for the owner. Nothing
here is built. It answers two review points of J1565 on
`contracts/node-service.md`.

## Part 1. A shorter grant key (report, no build)

### What the window is today

A grant key certificate lives 7 days, starts 1 day early (clock differences) and
is renewed at half life while the CA is unlocked (3.5 days). A node checks the
certificate that comes inside each permission against the CA it pins, so there
is no list to keep current and no way to revoke one key. A stolen grant key
signs permissions for any person on any node until its `notAfter`: up to 6 days
after the theft. The theft needs the server's 0600 key file, which is the server
already compromised; the key file is the part a locked CA (D168) does not
protect.

### A 24 hour certificate, renewed at half life (12 h)

| What | 7 days (today) | 24 hours, renewal at 12 h |
|---|---|---|
| Window after a theft | up to 6 days | up to 24 h |
| New direct sessions while the CA stays locked | up to 3.5 days after the last renewal | up to 12 h |
| Admitted connections when the coordinator is away | unchanged: expiry limits admission only | unchanged |
| Node code and wire format | none | none: the node already checks the embedded certificate at admission time |
| Renewal work | one Ed25519 signature every 3.5 days | one every 12 h; negligible |
| Backdating (clock differences) | 1 day | keep 1 day; it does not affect the window after a theft because `notAfter` is what limits it |

The cost is the second row. When the server restarts and nobody unlocks the CA
for more than 12 hours, `session.permit` has no valid key, and clients use the
server path, which needs no grant key. Nothing that works stops: an admitted
connection keeps running, and a client holding a current permission (at most 15
minutes) still gets in. What stops is only the start of **new** direct sessions
in that gap. That fits D416: the direct path is an addition, and the server path
remains the fallback.

One thing must change with a shorter key: a permission must never outlive the
certificate that signed it, or a node would refuse a permission that looks
valid. The signer already caps a permission at the sign-in session; it must
also cap it at the certificate's `notAfter`. That is one `min` in the signer.

**Recommendation:** 24 hours, renewed at 12 hours, 1 day backdate. A revocation
list is not an option: a node that cannot reach the coordinator could never learn
of it, and a list that is only sometimes current is not a control.

## Part 2. Sign-out ends direct connections (smallest design)

### The gap

| Event | Server path | Direct path today |
|---|---|---|
| Sign-out, connection already open | closed at once | open until the shell ends or either side drops |
| Sign-out, new connection with a permission already issued | refused at once | accepted for up to 960 s (900 s + 60 s skew) |

### Smallest change

1. **The permit names the sign-in.** `session.permit` adds one payload field,
   `sign_in`: the first 16 bytes of `SHA-256("infraternal.sign-in.v1\0" ‖
   token_hash)`. It names the sign-in without letting a node learn the token.
   Slice 2 is not deployed, so the payload can still change (`deny_unknown_fields`
   refuses it on older nodes).
2. **The server remembers where it signed.** A small table, `node_permits
   (sign_in, host, expires_at)`, one row for each permit issued, deleted once its
   expiry plus the skew has passed. It tells the server which nodes to tell.
3. **The server pushes one call.** When a sign-in ends (sign-out, expiry or
   removal of the person), the server sends `node.sign_in.end {"sign_in": "<hex>"}`
   on each of those hosts' existing control channel, the same path and the same
   rules as `terminal.login.revoke` (D356, D398): trusted server control stream
   only, small JSON, not subject to open admission or quotas.
4. **The node ends the connections, not the shells.** It closes every admitted
   direct connection whose permission carries that `sign_in`. The shell keeps
   running (it does when a browser tab closes), so the person can sign in again
   and attach.
5. **The node remembers the end.** It keeps a marker for `sign_in` for 20
   minutes (longer than any permission can live) and refuses an admission that
   carries it. That closes the 960 s window for new connections.

### When the node cannot be reached

- The push is best effort and idempotent. The server keeps the undelivered
  `node.sign_in.end` for each host in the same table and sends it when the host's
  link comes back. It drops the row when delivered or when the host is removed.
  Memory is one row for each sign-in and host that is out of reach.
- **Bound while partitioned from the server:**
  - New connection with a permission already issued: at most 960 s after the
    sign-out (its own expiry), as today.
  - Connection already open: **no bound** until the link heals and the end is
    delivered, or the shell ends, or either side drops.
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
`sign_in` to connection handles (a few words per connection), and a marker file
for 20 minutes. No extra round trip for a connection, and no work for a sign-out
when the person has no direct connections.
