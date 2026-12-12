<!-- Multiplexed wire framing, resume cursors and bounded flow control [12][41][81]. -->
# Contract: wire protocol (leg A and leg B)

Status: draft for #10. Implements DECISIONS 10, 11, 12, 17, 41, 63 and 64. The
numbers come from the transport spike (#12, `spikes/transport/RESULTS.md`).

## 1. Transports

| leg | transport | stream multiplexing |
|-----|-----------|---------------------|
| A (browser ↔ server) | WebSocket (WSS, or WS behind a TLS-terminating reverse proxy) | our mux (§3) |
| B (server ↔ agent)   | QUIC (quinn, BBR), mTLS; TCP + TLS 1.3 mTLS fallback | QUIC: native streams. TCP: our mux. |

- Leg A is WebSocket only (DECISIONS 63). WebTransport only helped on lossy
  links (#12: burst p99 216 ms against 489 ms at 1% loss). It would cost a
  public certificate in the app, a UDP port for browsers and Safari risk.
  The codec and the mux do not depend on the transport, so WebTransport can
  come back later without changes to the frames.
- Ports (DECISIONS 64): leg B uses one server port (default 7443, UDP for
  QUIC and TCP for the fallback). Leg A uses the reverse proxy, or the same
  port with the server's own certificate when there is no proxy. Managed
  hosts open no inbound ports.
- Passkeys need a secure context, so leg A is always HTTPS for the browser.
  A reverse proxy can do the TLS.
- Head-of-line blocking on leg A is a known cost. Predictive local echo
  (in the SSH plugin) hides the round trip, and §6 catch-up keeps a stalled
  stream from replaying a flood.

## 2. Frame codec

One codec for all legs and transports. The spike chose it: decode ~4.6 ns in
Rust and ~290 ns in JS, against 35–2570 ns for prost (#12).

```
varint  len      length of (type + body), LEB128, max 4 MiB
u8      type
...     body
```

- Integers in bodies are little-endian, fixed width, unless the table says
  varint.
- Every `varint` is an unsigned 32-bit LEB128 value in shortest form; decoders
  reject non-canonical encodings. This applies to frame lengths, mux stream ids,
  and the lengths before UTF-8 strings. The frame-length limit is checked before
  buffering or allocating from the declared size.
- Examples: `80 00` is a redundant encoding of zero; `ff ff ff ff 10`
  overflows u32. Both are protocol errors, including at nested string sites.
- A decoder never allocates from a length before it checks the length
  against the limit. A frame over the limit is a protocol error. Close with
  code `FRAME_TOO_LARGE`.
- The fuzz target `wire_frame_decode` covers the decoder (DECISIONS 40).

## 3. Mux (leg A, and leg B over TCP)

On a transport that has no native streams, each frame is wrapped:

```
varint  stream_id
frame   (§2)
```

On leg A every stream is muxed. Stream 0 is the control stream. Odd ids are opened by the client, and even
ids by the server. On leg B over QUIC, the native stream gives the id, and frames
are not wrapped.

### 3.1 Embedded agent over a local socketpair (S1, issue #19)

The server starts its own infraternal agent as `<self> agent --fd <descriptor>`
and passes one endpoint of a Unix socketpair at that reserved descriptor.
The child marks the endpoint close-on-exec before starting helpers. This is a local process
channel, not a network leg: the inherited socketpair is its trust boundary,
so it does not use mTLS. Both processes still exchange the v1 `Hello` frame
and use the shared codec. Because a Unix socketpair is a byte stream, frames
use the leg-B mux envelope: stream 0 is control, and the server opens even
terminal stream ids. The protocol remains transport independent.

On leg A, the server sends Hello first and then receives the client's Hello on
stream 0. A new client leaves caps bit 0 clear; the server sends a fresh
Welcome. A client resuming a connection sets caps bit 0 (`RESUME_NEXT`), sends
Resume immediately after Hello on stream 0, and receives a refreshed Welcome
only after the token is validated. No other Hello capability bit changes this
ordering. This removes ambiguity between a new connection and a resume request.

The core `terminal.open` action is a control-stream `Call` whose JSON input is
`{"cols":u16,"rows":u16,"px_w":u16,"px_h":u16}` and whose successful JSON
result is `{"session_id":"<32 lowercase hexadecimal characters>"}`. The
server records the returned session id for the authenticated user before it
returns the result to the browser. A terminal `AttachTerm` then names that
session on a server-opened even stream to the embedded infraternal agent.

The browser tracer also calls `ssh.session.open` with `{}` or an optional
`host_id`. Omission chooses the embedded host at 80x24; its result uses a
canonical hyphenated UUID. Explicit remote hosts are denied until the host
inventory path exists. The legacy core action and its result spelling above
remain available. Both actions enforce the authenticated user's ownership.

The trusted server adapts either action to the leg-B daemon request
`terminal.open` with `{ "uid": u32, "cols": u16, "rows": u16 }`: uid is the
server's effective uid, never browser supplied. The daemon returns a canonical
hyphenated UUID; the server accepts that or its legacy lowercase 32-hex spelling.
Pixel dimensions are carried by later Resize frames, not daemon-open input.

For private bootstrap proof (#169), leg B accepts optional `readiness: true`.
It selects a fixed non-login `/bin/sh` command that waits for a newline, prints
`infraternal-ready` and exits. No executable or shell text is accepted. Enrolled
uid checks and terminal.open plugin admission are unchanged; ordinary opens omit
the field and continue to use the target login shell. The private probe has a
10-second absolute shim lifetime. Bootstrap retains its session id before
attachment and finishes its fixed read through a separate writer on every exit,
waiting for terminal.exited or session-gone. Cancellation cleanup precedes SSH
service rollback. A lost transport still reaches the shim deadline; ordinary
user terminals acquire no deadline or cleanup behavior.

## 4. Frames

Ranges: `0x00–0x0F` connection, `0x10–0x2F` terminal hot path, `0x30–0x3F`
control (JSON bodies), `0xF0–0xFF` upgrade handshake (**frozen forever**,
leg B only, contracts/bootstrap.md §4).

| type | name | body | notes |
|-----:|------|------|-------|
| 0x00 | `Hello` | u16 version, u64 caps, varint+utf8 client info | first frame on stream 0, each side |
| 0x01 | `Welcome` | 16-byte connection id, 32-byte resume token, u32 resume window seconds | server → client |
| 0x02 | `Resume` | 16-byte connection id, 32-byte resume token | client → server, instead of a new session |
| 0x08 | `Ping` | u64 nonce, u64 sent_us | any side; the UI shows the latency |
| 0x09 | `Pong` | u64 nonce, u64 sent_us | |
| 0x0F | `Close` | u16 code, utf8 reason | |
| 0x10 | `Input` | u64 in_seq, bytes | keystrokes; in_seq = byte offset of the first byte |
| 0x11 | `Output` | u64 out_seq, bytes | PTY output; out_seq = shim byte offset (contracts/shim.md) |
| 0x12 | `Resize` | u16 cols, u16 rows, u16 px_w, u16 px_h | |
| 0x13 | `Ack` | u64 in_seq_acked | server → client: input that is now written to the PTY |
| 0x14 | `Credit` | u32 bytes | client → server: permission to send more output |
| 0x15 | `Snapshot` | u64 out_seq, bytes | screen repaint valid at out_seq |
| 0x16 | `AttachTerm` | 16-byte session id, u64 last_out_seq, u64 last_in_seq | opens or resumes a terminal stream |
| 0x17 | reply-marked `Input` | u64 query_seq, bytes (1–1024) | additive D307 extension; no typing cursor |
| 0x30 | `Call` | u32 call_id, varint+utf8 action id, JSON input | contracts/plugin.md §3 |
| 0x31 | `Result` | u32 call_id, u8 ok, JSON output or error | |
| 0x32 | `Subscribe` | u32 sub_id, JSON filter | events (contracts/plugin.md §5) |
| 0x33 | `Event` | u32 sub_id, JSON event | |
| 0x34 | `MeshRelayWake` | 16-byte opaque pair selector, 16-byte relay session token | authenticated leg B, stream 0, both directions (#705, D313) |
| 0x35 | `BrowserPeer` | u32 link, 0–1,500 opaque bytes | authenticated leg B, stream 0, both directions (#580) |

The browser terminal server accepts `Resize` with 1–500 columns, 1–300 rows,
and 0–16,384 pixels per axis. The viewer fits its grid within these bounds
before sending or resending its size. `px_w` and `px_h` are the pixels of that
grid (columns x cell width, rows x cell height), so pixels divided by cells is the
cell size even when the grid is capped.

The Inbox uses `Subscribe` on control stream 0 with
`{"topic":"auth.device-waiting"}` or `{"topic":"remote.access-reports"}`.
Device list changes go to the owner and administrators. The device topic
acknowledges each visible subscriber and also sends a hint when that
account's approval role changes. The authorized list returns a refusal on
demotion so the client can clear earlier rows. Report hints go to the owner
account whose authorized list changed. The server installs the watch
before sending an empty JSON object on that subscription, and sends the same
hint after a change commits. Read the matching HTTPS list on the first hint,
after a change, and after reconnecting or returning to a visible tab. A hint
received during a read can require one follow-up read.

The core Mesh inventory uses `Subscribe` and `Event` on control stream 0 with
the additive JSON contract in contracts/mesh-api.md. It does not allocate new
frame IDs or change the frozen frame codec.

`MeshRelayWake` has a fixed 32-byte body. The admitted leg B connection
supplies the sender identity. The coordinator checks current pair access
before forwarding it to the peer. The receiver accepts it only for an
installed peer and a locally verified relay session token. The wake carries
no addresses or mesh traffic and produces no protocol reply.

Update the coordinator and all mesh nodes in the same rollout. Older versions
cannot read this control frame.

`BrowserPeer` carries one browser mesh peer datagram between the coordinator
and the node the browser asked for. `link` is the number the node returned from
the `browser_peer.open` call that accepted the peer. The bytes are a
post-quantum handshake fragment or WireGuard ciphertext; the coordinator copies
them between the browser relay link and the node and can read neither. A node
drops datagrams for a link it does not hold, and the coordinator drops
datagrams for a link that no browser holds. Leg B is ordered and reliable, so
this route loses nothing between the browser's WebSocket and the node. An empty
body says the sender ended the link: the node sends one when its side of a link
ends (for example it cannot open the granted shell), so the coordinator unlinks
the relay pair at once and the browser falls back to the server path.

`Close` on stream 0 closes the connection. On a nonzero mux stream it retires
only that logical stream; code 1000 is a normal detach. This lets a socketpair
peer release one terminal attachment while keeping the user's session alive.
After any host/server terminal-stream close, the server discards already-in-flight
Input (including reply-marked Input), Credit and Resize until the viewer's own
Close or a replacement AttachTerm. Retirement metadata stays bounded by the
attachment limit; unknown streams still fail admission. A viewer sends Close
only after introducing that stream with AttachTerm, never for a local window
that left before attachment (#250).

Code 4404 on a terminal stream (reason `session ended`) is final: the session
no longer exists on its host, either because its shim is gone or because the
account never had it. The server and the infraternal agent send it in answer
to `AttachTerm`, never as a transport failure, and keep the connection and
every sibling stream up. Frames the viewer had already sent on that stream are
dropped until its own `Close`. A viewer that receives 4404 does not attach to
that session again. A verified saved exit may precede it on the same ordered
stream as `terminal.exited` with `status`, `final_seq` and optional `retired: true`
(shim §4). That status does not advance the viewer cursor or claim a final repaint;
the viewer presents it in its ended state. Every other stream close is transient and may be retried
(#158).

Code 4403 on a terminal stream (reason `access ended, sign in again`) is also
final, but it is not an ended session: the person's access ended (a sign-out, a
login rule that no longer allows the account the shell runs as, or a direct
connection whose pass ran out) and the shell keeps running on its machine. The
server sends it for an attach the rules refuse and for an open attachment that
a rule change cuts; a node sends it before it drops a direct connection. A
viewer says that access ended, offers no "new shell" action, and does not
attach again until the person signs in. When the reason is not the standard
one, it is a written next step to show as it is: a terminal that started before
the account it runs as was recorded cannot be checked against the rules, so it
is refused with "This terminal started before the update, so its access can't be
confirmed. Open a new terminal on this machine." The code stays 4403.

Code 4409 on a terminal stream (reason `no private path`) means the attach
reached a path the server ends. Since D422 as amended on 2026-12-11 (with D491,
#893), no such path carries terminals: terminal bytes travel only end to end
between the person's own devices, over the mesh or through a relay that carries
only ciphertext. The server sends 4409 for every `AttachTerm` on `/v1/ws`, and
the infraternal agent sends it for every `AttachTerm` that arrives over a server
link (leg B, the embedded `--fd` link and the SSH session bridge). Neither
touches a shim first. A viewer that receives 4409 never falls back to another
path and offers no switch: it says the device can't be reached privately and
asks again on the private path. 4409 is final for the path that sent it, not for
the session, which keeps running on its device.

Code 4414 on a terminal stream (reason `open not proven`, U12, #895) is sent
by a device inside the end-to-end tunnel for `AttachTerm` on a link that has
no verified `terminal.prove` statement, or on an open link before its own
`ssh.session.open` succeeded. It is final for that link. The statement, the
`terminal.prove` call and its reasons are in `contracts/signed-open.md`.

Setup checks that a fresh install can run terminals without a server link
reading one (#893). An infraternal agent that answers the check sets Hello caps
bit 59 (`DEVICE_READINESS_CAPABILITY`) on its server link. The server then calls
`terminal.readiness` on control stream 0 with exactly `{"uid": N}`, the account
setup enrolled. The agent accepts it on the same account rules `terminal.open`
had, runs the shim's fixed private readiness command, reads its output on the
device and answers an `ok` Result of `{"ok":true}` or
`{"ok":false,"reason":"<word>"}`. The word is one of `invalid`, `permission`,
`no_login`, `no_systemd`, `host_memory_low`, `unavailable`, `spawn_failed`,
`timeout` or `marker_mismatch`. No terminal bytes are ever in the reply. A
server never calls the action on a link without the bit and never falls back to
a terminal: setup fails at its readiness step.

The embedded infraternal agent sends a complete `Event` on control stream 0
with `sub_id: 0` and `{"type":"terminal.sessions.snapshot","session_ids":[UUID...]}`
once after connect/reconnect discovery and thereafter only when its live-shim
set changes. New or adopted shims register process-exit readiness in one shared
kernel queue (Linux pidfd, macOS kqueue EVFILT_PROC/NOTE_EXIT); an exit, including
SIGKILL, removes the shim even without an attached terminal stream. Rendezvous
removal also triggers an identity check. Where pidfd_open is unavailable,
identity checks run only at connect/reconnect and open/close/exit events. There
is no periodic census or idle timer (D81). Census queue pressure is retried on
queue capacity, preserving the ordered open fence below. The server reconciles open
local `terminal_sessions` rows against each snapshot and closes rows whose shim
is absent; it never signals a shim to exit. On leg A, an authenticated browser
may `Subscribe` with `{"topic":"terminal.sessions"}`. The server sends an
account-filtered full snapshot as an `Event` on control stream 0 using that
subscription's `sub_id`, then pushes a new snapshot after every reconciliation
or persisted session change. `session_ids` contains only open persisted rows
whose shim is live. An optional `ended_sessions` array carries `{session_id,
status}` for at most the 128 most recently closed local rows with a saved exit
status. This bounded sidecar lets an already-open window stop retries as soon
as its row is retired while retaining the saved status; ended IDs never appear
in `session_ids`. Superseded unviewed status records are released on the device;
windows already opened there retain their ended state. The browser resubscribes after each Welcome and does not
expose cached local rows until the first snapshot arrives. Before a
complete census arrives, and whenever the agent link is lost, the server pushes
`{"topic":"terminal.sessions","type":"terminal.sessions.unavailable"}`.
This hides cached rows while the inventory is unverifiable and does not mark
them ended or close their database rows. After the agent reconnects, its next
complete snapshot restores surviving shims and reconciles stale rows.

Census Events and open Results share one ordered control lane on leg B. The
census containing a newly registered session must precede its successful open
Result; older censuses cannot overtake that Result. Reconciliation acquires the
database writer before copying the latest census, and leg-A inventory reads
acquire their database connection before copying it. This keeps a census that
waited for storage from retiring a row persisted after it was captured. A new
local browser record waits for its first positive census before absence can
retire it; cached rows receive no such protection. An explicit saved exit or
final Close remains conclusive even before that positive census, and no later
census may revive a finally closed ID.

A device also says when one of its sessions ended, because no server relay
sees the exit any more (#893, D422 as amended, D491; owner answer
2026-12-12, "Devices report"). Without it, a remote row the census stops
listing stays open until it is older than the 30-minute reservation grace, and
the account's "command finished" notification (#770) is never sent. The
infraternal agent sends a complete `Event` on control stream 0 with
`sub_id: 0` and exactly
`{"type":"terminal.session.ended","session_id":UUID,"retired":BOOL}`, at most
1024 bytes, with no other field. It carries no exit status, no output position
and no time (D475). `retired` is `false` only when the session's program
ended by itself and the shim left its saved ended record. A retirement, and a
shim that died with no record (killed, crashed), sends `true`: the device
cannot say a command finished. The agent sends one such Event per ended
session, from the loop that publishes the census, on the same ordered lane and
after the census that no longer lists the ID. That is when the shim's process
is gone: right after the program exits when nobody holds the session, and at
most the shim's ten-minute exit retention later when a viewer still drains
it or its output is retained. A viewer attached at the exit already has
`terminal.exited` on its own stream. Events that find the lane full
wait in a bounded queue of 128 (oldest dropped) and go out when it has
capacity, like the census; a lost Event costs only the notification, because
the census still retires the row.

The server accepts the Event on both the embedded link and leg B, through one
path. It ignores, with no reply and no user-visible text, an Event for an ID
that the link's latest census still lists (logged at debug, without the ID),
and an ID with no row of the sending link's device. Otherwise it sets
`closed_at` on that row if it is still open, scoped to the device (on leg B,
`remote_host_id` is that device; the embedded link owns the rows with none).
During an update switch that write is skipped like every terminal-row write,
and the census closes the row later. When `retired` is `false`, the server
sends the "command finished" notification to the row's account, if the
account turned that kind on, while the row is open or closed for at most ten
minutes. The census that precedes the Event may already have closed the row,
so the notification does not depend on this write; a repeated Event stays
quiet because the server remembers the sessions it already announced. What
the server learns is one bit per ended session, whether it ended by itself or
was taken down; when it ended is already visible from the census.

A device also tells the server, without saying what, that someone is using a
terminal there, so the D251 update quiet window still sees typing now that no
server relay carries it (#893, D422 as amended, D491; owner answer 2026-12-12,
"Devices report"). The infraternal agent sends a complete `Event` on control
stream 0 with `sub_id: 0` and exactly `{"type":"terminal.activity"}`, with no
other field: no session, no account, no count, no time. Non-empty terminal
input and the start of a terminal attachment on that device mark activity.
The agent sends at most one such Event per ten seconds, and only when
activity was marked since the last one; it has no timer (D81), so a device
where nobody types sends nothing. An Event that finds the control lane full
is dropped; activity marked after that interval ends sends the next one, so two
flags are at most about twenty seconds apart while someone keeps typing. Activity
marked while no control loop runs (between reconnects) sends one flag as soon
as the next loop starts. The server accepts it on both the embedded link and
leg B, ignores any other shape, and records only that terminal activity
happened now, for the quiet window. Ten seconds stays far below the shortest
quiet window an owner can set (one minute), so an update never starts while
someone types.

What the server learns, per device: the first mark after a gap of ten seconds
or more is sent at once, so the server learns when each burst of typing or an
attach began, to within the link's latency. A gap of more than about ten
seconds between flags also tells it that nobody typed during that time. It
learns no session, account, key count or content. For typing through a browser
link the server's relay already sees when encrypted datagrams pass, so the
flag adds nothing there. For other viewers (a direct viewer, the SSH bridge)
it is new information.

Bodies of control frames are JSON. They are not on the hot path, and JSON
lets the HTTP API, CLI, MCP and the wire share one schema per action. Terminal
frames are binary, because they carry each keystroke and each output chunk.

## 5. Resume without lost or duplicated bytes (DECISIONS 41)

- Input and Output byte ranges must have an exclusive end representable as
  u64. Consumers check `seq + payload_length` before dispatch (`checked_add`
  in Rust, an explicit u64 maximum in TypeScript). The codec reads fields but
  does not perform sequence arithmetic. Snapshot repaint length never advances
  `out_seq`; it represents screen state valid at that sequence.
- **Output.** The client keeps `last_out_seq`. After a drop, it sends
  `Resume` and then `AttachTerm(last_out_seq)`. The server asks the agent,
  and the agent asks the shim with `ReadFrom`. The client gets the bytes
  from exactly `last_out_seq`, or a `Snapshot` if the ring has wrapped.
- **Replay fence.** For each leg-B attach, the agent captures the shim's
  `Hello.head_seq`. Replayed raw Output ends at that cursor; if an Output frame
  crosses it, the agent splits the frame and sends an ordered
  `terminal.replay_complete` Event before forwarding later live output. Its
  JSON is `{"type":"terminal.replay_complete","session_id":"UUID","out_seq":"u64 decimal","cols":80,"rows":24}`.
  `cols` and `rows` are additive optional u16 fields (1..65535, at most
  200,000 cells), present together on new producers. They describe the shim's
  screen geometry captured for this replay **before** the attaching viewer's
  own Resize is applied, not that viewer's requested size. A later attach
  captures the current geometry, including changes made by another viewer.
  Primed links refresh their capture when the delivered cursor starts replay,
  rather than reusing the size from their earlier priming handshake. Captured
  geometry stays fixed until that replay's completion, including credit pauses.
  Older producers omit both fields; clients then retain their existing
  silence/repaint behavior. Unknown JSON fields are ignored by older clients
  under D63. No binary frame layout or capability bit changes.
  Snapshot bytes are always silent. If a repaint advances beyond the current
  fence, the fence advances to that Snapshot's `out_seq` and the Event follows
  the repaint; otherwise the original fence remains until replay reaches it.
  The browser suppresses VT replies while restoring replayed output or any
  Snapshot, then allows replies from live output. The decimal string preserves
  the full u64 cursor.
- **Input.** The client keeps keystrokes that are not acknowledged. After a
  resume, it resends from the server's `in_seq_acked`. The server drops
  bytes below the offset that it already wrote. Thus, a keystroke is never
  lost and never typed two times.
- **Writer authority (#28).** Input ranges belong to a durable pair of
  authenticated connection id and odd client stream id, pinned to one owned
  session. Distinct devices can start at zero without sharing acknowledgements.
  SQLite retains each writer's full unsigned Ack. A monotonic, never-reused even
  leg-B stream id represents that writer across connection/supervision reconnects;
  output offsets still belong to the session. The backend must deduplicate by
  writer identity and return its authoritative Ack on AttachTerm before replay.
  A connection retains at most 32 writer identities, including detached streams.
  The current implementation preserves this identity only during connection
  resume. After the resume window, pending input needs a separate durable writer
  capability: blindly replaying it with a new writer can duplicate accepted input.
  This longer-drop contract gap remains recorded on #28. The merged daemon now
  selects independent shim writers (contracts/shim.md bit 1); real shared PTY
  tests cover independent Acks and full-range replay across daemon crashes.
- **Window.** A connection can resume for `resume window seconds` (default
  120). After that, the client opens a new connection and attaches by
  session id. The session itself lives in the shim, without a time limit.
- **Stale resume (#569).** When a `Resume` cannot continue its connection
  (the window ran out, the id is unknown or still held by the old socket, the
  token does not match, or a parallel resume won), the server welcomes the
  same socket as a fresh connection instead of closing it. The fresh
  `Welcome` carries a new connection id; a resumed one keeps the id the client
  sent, which is how the client tells them apart. A fresh connection never
  inherits the old connection's writers, so the client starts each writer's
  input at zero, but it keeps its screen and attaches with its own
  `last_out_seq`, since output offsets belong to the session. The account's
  connection limit, an ended sign-in session and storage errors still close
  with 1008 as before.
- Target: < 300 ms from network return to a usable terminal (DECISIONS 41).

## 6. Flow control and catch-up

- The client grants output with `Credit` (initial value 1 MiB). The server
  stops forwarding output when the credit is used up. Thus, a slow phone
  never makes the server buffer without limit.
- **Catch-up by snapshot.** If a stream stays without credit for more than
  250 ms while new output arrives, the server stops forwarding bytes. When
  credit returns, it sends one `Snapshot`. The user sees the current screen
  at once, and does not wait for megabytes of a flood that scrolled away.
  (The full output stays in the scrollback in the shim.)
- **Snapshot credit.** A Snapshot is indivisible and bounded by the leg's
  frame limit (the shim leg permits at most 1 MiB including type and sequence).
  With positive usable credit, one Snapshot may exceed the remaining credit
  by at most its own payload length. Record the excess as repaint debt. Future
  Credit repays debt before permitting raw Output or another Snapshot. Snapshot
  byte length consumes credit but never advances `out_seq`; the supplied
  sequence identifies the screen state. Zero usable credit never sends a repaint.
- An unfunded repaint or raw suffix must detach from the shim after the same
  250 ms pending-output deadline. Partial debt repayments must not extend that
  deadline. While detached, the PTY progresses independently; after debt is
  repaid and usable credit returns, obtain a fresh Snapshot. Do not reconnect
  on partial repayments or run an idle catch-up timer.
- **Command isolation.** Each browser attachment has one cancellable Input/Resize
  FIFO bounded to eight requests and `MAX_FRAME_LEN + 128` wire bytes, counting
  the currently blocked request as well as queued requests. Admission never
  waits for durable input Ack. Output Credit bypasses this FIFO; Input and Resize
  keep their mutual order. When full, retire only that attachment with Close
  1013, absorb its trailing Input/Resize/Credit until Close or reattach, cancel
  its pending forwarding worker, and keep dispatching sibling/control frames.
  The viewer reattaches and replays unacknowledged Input using shim-owned
  accepted/written cursors (§5); a refused command never implies acceptance.
- The embedded actor retains unspent credit, subtracting accepted Output and
  Snapshot payload bytes. After a leg-B reconnect it sends AttachTerm and then
  restores only the remaining credit. Snapshot repaint bytes do not advance the
  output sequence.
- A full attachment output queue retires that attachment (Close 1013), allowing
  the browser to reconnect from its last consumed offset. It never waits for a
  stalled reader in the shared actor. Stream Close remains local even when its
  consumer has already dropped; control Close is echoed normally.
- Leg B uses QUIC flow control plus the same credit idea between the server
  and the agent.

## 7. Authentication

- WebSocket admission reserves the 16-per-user and 256-global permits at
  upgrade, including sockets without Hello. Hello/Resume and incomplete wire
  frames have five-second completion deadlines; writes are bounded at one
  second. After Hello, an empty receive buffer has no idle-read deadline.
  Active terminal routes use the bounded liveness probes in §9 [D265];
  these supersede the former zero-idle-probe rule. An unused host route has
  no probe timer. The former thirty-second idle-read deadline caused periodic
  disconnect/reconnect work.
  Axum reassembles RFC WebSocket fragments internally; unseen post-Hello
  fragments are bounded by the 4 MiB message/frame limit, admission permits,
  and live authority expiry/revocation, rather than an idle-read timer. A begun
  mux frame retains its five-second deadline across transport pings and select
  cancellation. Pre-Hello/Resume remains bounded even for unseen fragments.
  Disconnect releases permits. Revocation wakes idle sockets without polling;
  each dispatch checks current session authority and expiration.
- Leg A: the WebSocket upgrade carries the session cookie
  or a device API key. The server checks the key before it accepts `Hello`.
  Every `Call` is then authorized for each action (contracts/plugin.md §4).
- Leg B: mTLS. The agent pins the server CA, and the server checks the agent
  certificate against the host record. The channel is the server's
  signature: an agent accepts `Call` frames only on this channel
  (DECISIONS 9). Upgrade binaries also carry their own Ed25519 signature
  (contracts/bootstrap.md §4).

## 8. Versioning

`Hello.version` is 1. New features use `caps` bits. A side sends a new frame
type only if the peer announced the matching cap. Frames `0xF0–0xFF` never
change.

### Signed opens (U12, #895, D491)

Inside a browser peer tunnel, the first leg-A call after `Hello` on stream 0
is `Call(0, "terminal.prove", {"statement","signature"})`, pipelined before
`ssh.session.open` or `AttachTerm`. A failed proof answers
`Result{ok:false, reason}` and ends the link. A device that enforces this sets
the core capability bit `SIGNED_OPENS = 1 << 61` in its leg-B Hello and in its
in-tunnel leg-A Hello (bits 8 to 55 are native plugin lanes, 62 is the browser
peer, 63 identity rotation, 60 private screen links). Bytes, checks, reasons and vectors: `contracts/signed-open.md`;
kind 3 (screens): `contracts/private-screen.md`.

### Native leg-B parked fallback (#129, D215)

These capabilities apply only to the enrolled infraternal-agent/server channel,
independently of browser resume. Existing frame layouts remain frozen.
`REMOTE_STANDBY` is server Hello bit 4. The server advertises
`REMOTE_PRIMED_WRITERS` (bit 5) together with bit 4 and the existing native
writer-binding bit 1. Both peers negotiate bits 5 and 1; the client need not
advertise the server parking capability (bit 4). The existing mTLS,
certificate ledger, host identity and execution-uid checks apply before any
request. No request contains a caller-selected host or writer identity.

On a proven fallback control channel, `Call(0, "transport.standby", {})` parks
the connection without replacing the host actor. The supporting server returns
`Result(0, true, {})` and a cached Hello. Basic parking waits for the client's
Hello before normal admission; it owns no terminal relay or plugin worker.
There is at most one parked connection per host and 1,000 across the listener;
initial handshake permits are released after ledger admission. Revocation or
expiry retires the parked connection.

With native bit 5 negotiated, the same request may contain
`{"prime":true}`. The client sends its Hello immediately, permitting native
writer preparation while the active transport remains live. Later
`Call(0, "transport.activate", {})` activates this authenticated connection
without a new handshake or a second Hello. Activation rechecks ledger authority
and belongs to the existing host actor. Standby and activation JSON are exact
objects bounded to 64 bytes: duplicate/unknown fields, arrays and trailing
objects are refused. TCP and peers without bit 5 retain basic parking.

For each authenticated native writer binding, an ordered canonical
`Call(0, "transport.prime", {})` immediately before AttachTerm selects shared
shim-writer intent. This marker is permitted only after bit 5 negotiation; an
unmarked stream retains ordinary writer behavior even after control activation.
The shared writer first returns its authoritative InputAck and remains without
an output subscription. `Call(0, "transport.cursor", {"out_seq":u64})` starts
or changes that subscription; its exact object is bounded to 64 bytes and is
valid only on a marked stream. Cursor updates never reset input ownership.
Existing Credit, Input, Resize and Close frames retain their layouts.

Shared relays reuse the existing session/writer identity, durable shim input
cursors and bounded output credit. The actor retains unacknowledged input once;
replay trims acknowledged prefixes and never converts a path switch into a new
writer. Malformed requests retire their own stream. Owned supervisors and
preparation/write tasks are cancelled on link retirement, component down or
actor shutdown; the parked transport grants no additional session authority.

### Native leg-B encrypted path copies (#201, D215, D263)

`REMOTE_PATH_BACKUP` is additive Hello bit 6, advertised by native peers.
It permits bounded copies of existing encrypted QUIC datagrams to the retained
enrolled path while that same connection uses a plugin-proposed mesh path.
The client enables copies only after the authenticated server Hello announces
bit 6; the server enables a trusted peer lease only after the admitted client
Hello announces it. Legacy peers keep their previous behavior. Cached native
standby Hello also announces support. Frame layouts and protocol version remain
unchanged, and no capability replaces mTLS, ledger admission or writer binding.

The transport reuses its existing recent history, bounded to 64 datagrams and
64 KiB of ciphertext per peer. One clock belongs to each endpoint socket,
never a detached task. Ordinary mesh-to-enrolled copies each become eligible
10 ms after their original transmission; another entry's earlier deadline
must not copy younger entries early. Each endpoint receive poll permits at
most 32 copy send calls, shared across peers. A segmented send call can carry
multiple UDP datagrams. Due work beyond this budget remains pending for the
next poll. Successful copies are not scheduled again; socket backpressure
retains pending work within the same bounded history.

Returning to enrolled makes retained mesh originals eligible for bounded
recovery. A completed return consumes its original once, including when the
send budget is exhausted; a later route change must not re-arm completed
returns. Pending returns retain their backpressure deadlines. Withdrawing
bit 6 cancels negotiated copies while preserving pending legacy enrolled
recovery. Retiring a peer lease cancels its remaining work; retiring the last
lease releases the clock and cache.

#### Bounded dual reply (#201)

The additive clarification proposed on #201 is implemented in the remote
plugin; release acceptance remains pending on that issue. It changes no frame
layout, version, capability bit or authority.

For negotiated bit 6 peers, an enrolled primary reply remains immediate.
The same encrypted datagram may additionally be sent to the admitted mesh
alternative without changing that primary route. This alternative is eligible
immediately, rather than adding a second 10 ms delay; ordinary mesh-to-enrolled
copies retain their individual 10 ms deadlines. Both kinds of copy share the
existing bounded history, endpoint clock and 32-send budget, within the same
64-datagram / 64-KiB limits. Redundant alternative admission must not evict or
displace pending enrolled-return work; backpressure must not discard that
recovery work.

Unknown mesh coordinates remain dormant. A withdrawn capability cancels
negotiated alternatives while preserving pending legacy enrolled returns.
Component removal or lease retirement cancels its alternative work, and a
retired lease must never select a replacement socket. Alternative replies
create no new connection, stream, writer or admission authority.

Receivers deliver every datagram to QUIC for authentication and packet-number
deduplication. A bounded ciphertext-suffix cache filters recent duplicate
routing hints, including differently batched GRO input. A suffix collision
keeps a route hint rather than admitting or dropping data. A duplicate mesh
original received after its enrolled copy must not promote the primary route;
the alternative reply does not change this rule. The mesh liveness
probe requires that physical path's own session-authenticated response.
Authenticated enrolled copies and unrelated mesh UDP cannot jointly prove mesh health.

#### Session-bound physical path proof (#201)

`REMOTE_PATH_PROOF` is additive native Hello bit 7. Both regular and parked
native greetings advertise it. A client keeps an enrolled path in place until
the server advertises support; the server allocates responder state only after
admitting a client that advertises the bit. Withdrawal retires mesh selection.

The native UDP socket accepts a fixed 45-byte probe envelope alongside QUIC:
`0x80 "ip1"`, direction byte (`0` request, `1` response), big-endian `u64`
sequence and a 32-byte HMAC-SHA256 tag over the preceding 13 bytes. In QUIC
long-header interpretation, prefix plus direction selects unsupported versions
`0x69703100` or `0x69703101`; valid negotiated QUIC packets cannot share it. The existing
QUIC session exports 32 key bytes with label `EXPORTER-infraternal-path-v1`
and empty context. Exporter bytes are cleared after native key import.
This adds no terminal frame, protocol version, connection, writer or authority.

A server responder is registered only for an admitted live QUIC connection.
Its key lease is independent of mesh routing leases, so enrolled proofs keep
working after mesh disable. Alternative tuples resolve only through admitted
peer leases. Replies use the actual receiving socket and local address, never
a replacement socket or a UDP-learned arbitrary destination. Connection/key
retirement removes the responder; an older lease cannot erase its replacement.
Up to four admitted connection keys may share an exact UDP tuple during queued
replacement; cancelling any one removes only that key. The registry retains at
most 10,000 exact tuples, matching native host admission's existing bound.

A client accepts only the outstanding sequence, response direction, valid MAC
and exact probed physical source tuple. Each new challenge advances the socket's
sequence; retransmission preserves both sequence and first successful-send
clock. Replies cannot answer another direction or session, and an accepted
reply cannot refresh health twice. Backup copying never copies these probes.
Datagram aggregation preserves each independent envelope. Unknown formats,
wrong lengths and invalid authentication do not advance health.

The response allowance follows this physical path's authenticated smoothed RTT
and variation, with its configured scheduling margin and measured local timer
lateness. A single-tuple connection reuses ordinary adaptive QUIC health;
connection-wide counters are insufficient when distinct tuples are normalized.
Probe work is owned by the selected path's existing future and stops when it
is cancelled. Older peers that cannot answer keep enrolled service rather than
satisfying a mesh proof with ambiguous connection-wide progress.

## 9. Route liveness (D265, #199)

Use the existing `Ping`/`Pong` layouts in both directions. With at least one
attached terminal, the server probes the browser control stream and one shared
infraternal agent control stream for that host link. It does not probe individual
terminal streams: those streams carry terminal data, and one correlated host
reply renews liveness for every attachment on that link. A terminal stream EOF
or reset is forwarded as a `Close` for that terminal; a host control reply does
not claim that an individual shim is responsive.

The shared host-link lease starts when the first terminal attaches and stops
when the last one detaches. It remains active regardless of terminal viewer
visibility, so a dead host is still detected while all its browser viewers are
hidden. A `terminal.visibility` notice may be accepted on the terminal stream,
but it does not park or restart host liveness. A `connection.visibility` notice
still pauses the browser socket's own probes as described below.

Local send-queue pressure alone never retires a connection or terminal for a
liveness probe (#234). Skip a scheduled Ping before issuing its correlation
when the bounded FIFO has no room; skipping never starts or renews a reply
deadline. A best-effort Pong may likewise be omitted at capacity. Outstanding
correlated replies retain the timeout below. Reliable control replies defer
their producers until bounded FIFO capacity returns, preserving ordering,
including the census-before-open-result fence. Actual transport errors and
closed writers still retire their connections.

When both peers advertise Hello caps bit 2 (`VIEWER_VISIBILITY`), the viewer
may send a control-stream
`Event` with `sub_id = 0` and at most 128 JSON bytes:
`{"topic":"connection.visibility","hidden":true}` (or `false`). This is a
transport notice, not a subscription or plugin action. A hidden page may be
suspended indefinitely: pause browser probes and discard outstanding probe
correlations, retaining the socket, terminal streams and writers. Authentication
expiry, revocation and resource bounds still apply. When visible, restart the
unknown-RTT lease without reusing probe IDs; old replies cannot train its RTT.
If the transport ended during suspension, wait until visible before reconnecting.
The notice cannot preserve a socket when the operating system closes it; use the
ordinary resume window, then a fresh attach if that capability is refused (#244).

An account holds at most 16 live browser sockets. When it is full, a new
socket takes over the account's socket that has been hidden the longest (by
this notice; a viewer that never reports visibility is never taken over),
never a socket of another account. The server ends the taken-over socket with
a control-stream `Close`, code 1000, reason
`another tab of this account is using this connection`, and admits the new one
once that socket's teardown has freed its place (bounded wait, 2 s). A viewer
that receives it must not reconnect while hidden, or it would take another
hidden viewer's place in turn; when visible it reconnects with its resume
capability as usual. With no hidden socket to take, the new socket is upgraded
only to be closed with code 1008, reason
`this account has too many open connections`, sent before any Hello is read;
the viewer's resume capability is unaffected by it (#523).

On the browser route the server carries its probes as WebSocket Ping control
frames, not muxed `Ping` frames (#317). The payload is 16 bytes: `nonce` then
`sent_us`, each a little-endian u64, with `nonce == sent_us`. The browser
answers with the control Pong that echoes it, without running page code, so a
visible idle page does no liveness work of its own. A Pong of any other length
is ignored. Hidden suspension (above) covers these frames too: a hidden page
gets no liveness probe of any kind. The one exception is a full host (#562):
when an attach is refused because the host already carries its bound of
terminals, the server sends each socket of that account, hidden or not, one
WebSocket Ping with an empty payload. A socket from which nothing at all
arrives within 4 s is ended as idle, which releases its terminals; the viewer's
resume capability is unaffected. A socket that answered is not asked again for
30 s. The browser answers without page code, so a viewer needs no change. The
browser sends muxed `Ping` only on demand: when
the page becomes visible, gains focus, is shown again from the page cache or
comes back online, and on its first input after a quiet second. A fully
answered route keeps no client timer. An on-demand probe has the allowance
below; when it retires the route, the reconnect starts without backoff, with the
resume token in its first message [D265]. A server still sending muxed `Ping`
frames is answered as before.

Probe replies echo nonce and timestamp. Only a new correlated reply renews a
route deadline; ordinary traffic, unsolicited replies and stale sockets do not.
Startup, pending input and recent link doubt keep browser probes pipelined
with bounded state. A healthy idle browser may keep one probe in flight and
pace its next sample from the correlated answer. Waiting or issuing a request
never renews an outstanding deadline. Detecting a broken direction does not
first wait for another full request/response cycle. The initial RTT is
unknown and retains the bounded two-second startup grace. Correlated replies
initialize `srtt = RTT`, `rttvar = RTT / 2`; subsequent samples update
`rttvar = 3/4 × rttvar + 1/4 × abs(srtt − RTT)` before
`srtt = 7/8 × srtt + 1/8 × RTT` ([RFC 6298 §2](https://www.rfc-editor.org/rfc/rfc6298.html#section-2) estimator).
The browser response allowance follows the host formula below (#244). A proven
foreground browser route doubts its first miss and retires after two consecutive
allowances without a correlated reply; startup still has a two-second grace.
The shared primary host link carries ordered replies that one lost packet holds
back for about one more round trip, so its allowance is
`clamp(2 × srtt + 4 × rttvar + 75 ms, 250 ms, 2 s)` [D300]. On the host link a
first miss only marks it doubtful: the link, its streams and writers stay. Each
settled stream of a viewer that set
browser Hello caps bit 1 (`LINK_DOUBT_NOTICES`) receives
`{"type":"terminal.link_doubt","session_id":"UUID"}`. The viewer shows that
the link may be reconnecting and changes nothing else: live output is not
replay, so it keeps answering terminal queries and sending input, and the
server keeps its Ack checks strict. A correlated reply within a second
allowance clears the doubt; the same streams then receive
`terminal.link_recovered`, which clears only that indicator and is never a
replay fence. A doubt belongs to its link: once the link is retired or
replaced, the streams receive `terminal.reconnecting` and only the
replacement's own `terminal.replay_complete` confirms them. Viewers without
bit 1 receive neither notice. A stream whose queue was full when doubt began
is told on a later tick of the same episode. The link is retired only after
the second consecutive allowance passes without a reply. A link that has never
answered retires at its startup grace. A link whose doubt recovered while its
allowance sat at the 2 s ceiling raises no further doubt (its delay is the
path, not a loss) until a reply brings the allowance below the ceiling; it
still retires after two allowances. Viewers ignore terminal notice types they
do not know.
The floor tolerates a 150 ms scheduler/main-thread stall on a healthy low-RTT
route, rather than confusing local load with peer loss. A settled quiet link
therefore doubts silence at that floor; browser and primary host links retire
after two allowances, plus at most one probe interval (26 ms). Above the floor
they follow measured RTT and jitter. This extends the
owner-approved #199 scheduling exception to D265's approximate one-RTT detection;
reusable/fresh connection recovery budgets remain D265/D267. Renewed monitoring
on a replacement route relearns both estimates; jitter decays with healthy
replies. Liveness traffic must not drive the latency pill or terminal painter
at the probe frequency. Initial unpainted windows remain connecting; previously
confirmed windows are monitored continuously through reconnect and replay.

The server's sampled browser-control route may likewise keep one probe in
flight. Its idle fallback gap remains 26 ms; the response allowance begins
when a probe is actually issued, including after a late local callback.
An already-ready control reply
may carry the next eligible probe in the same write, retaining separate frame
boundaries. Application progress may briefly retain the faster cadence;
content-free proofs cannot keep that activity window alive. An answered route
has no response deadline until another probe is actually issued. Restarting
monitoring on the same socket must not reuse an earlier probe identifier.

A stalled session attachment is rebound on the server while retaining its
browser stream and durable writer. It retains acknowledged and unacknowledged
input; ordinary retirement still closes only that terminal stream. A stalled
browser route becomes disconnected before the
client requests WebSocket closure: an intermediary need not deliver a close
event. Replacement sockets ignore all late events from the retired route. A
shared daemon link is retired at once, independently of graceful child reaping;
session shims remain alive. A replacement embedded infraternal agent starts
only after the retired one has been reaped (at most its 2 s SIGTERM grace), so
two embedded agents never share the per-user sockets and stop hooks (#562).
Before automatic rebinding, each retained stream receives
`{"type":"terminal.reconnecting","session_id":"UUID"}` on its Event channel.
The window stops advertising readiness and holds input in its existing bounded
queue; the replacement's painted `terminal.replay_complete` fence confirms
readiness and releases that input on the same writer. Individual terminal
rebinding uses Close/Attach on leg B with the existing offsets and unspent credit;
a shared-link replacement already replays its retained attachments. Neither
path requires another client attach round trip. None of these paths ends a
session or bypasses authority
expiry/revocation. An existing local session does not require the CA to be
unlocked; connection readiness follows painted, session-bound replay rather
than inventory membership.

The client's first WebSocket message contains Hello and, when resuming, its
adjacent Resume. Resume capabilities never enter URLs or HTTP headers. Measure
reused/resumed paths against RTT + 50 ms, and fresh TCP/TLS/upgrade paths against
4 × RTT + 50 ms (D267), through real TLS on the pinned VM. Preserve the last screen and
keep input typed during recovery. Logs, screenshots and measurements belong on
the issue [D262].

### High core Hello caps bits (#893)

Leg B's Hello caps word holds the low core bits, then native plugin lanes from
bit 8 up to but not including bit 56, then high core bits handed out from the
top. A new high core bit takes the highest free one and is added to this table
and to `HIGH_CORE_BITS` in `crates/infraternal-plugin-api/src/tests.rs`, which
checks at compile time that they are single, distinct bits at or above bit 56.

| Bit | Constant | Meaning |
|---|---|---|
| 63 | `LIVE_IDENTITY_ROTATION` | live identity rotation (#898) |
| 62 | `BROWSER_PEER_CAPABILITY` | the agent ends browser mesh peers (#893) |
| 61 | `SIGNED_OPENS` | device-signed opens (U12, `contracts/signed-open.md`) |
| 60 | screens | private screen sharing (U9, #902) |
| 59 | `DEVICE_READINESS_CAPABILITY` | answers `terminal.readiness` (#893) |
| 56–58 | free | |

## 9. Desktop video extension [D104,D200,D208,D232; #146]

Leg A advertises `DESKTOP_VIDEO` (caps bit 4) before desktop messages. Leg B
advertises the desktop native lane on bit 8; bits 0–7 remain reserved for core
transport capabilities (writer binding, renewal, server paths, standby,
priming, path backup and path proof). The extension
is additive; v1, terminal framing and frozen upgrade messages are unchanged.
Leg A remains WebSocket; the two QUIC delivery candidates apply to leg B.
Neither delivery mode has a default: opening selects it explicitly for measurement.

| type | name | body (little endian) |
| ---: | --- | --- |
| 0x40 | AttachDesktop | 16-byte session UUID, u8 delivery (0 reliable, 1 datagram). Leg B appends a 16-byte attachment ID. |
| 0x41 | Video | u64 sequence, u64 capture_ns, u8 keyframe (0/1), Annex-B access unit or tile update (desktop-helper.md) |
| 0x42 | VideoSize | u16 width, u16 height, u16 density_milli |
| 0x43 | VideoInput | u8 input kind, binary fields below |
| 0x44 | VideoRepair | u64 last_sequence |
| 0x45 | VideoFragment | 16-byte session UUID, u64 sequence, u64 capture_ns, u8 keyframe, u32 total, u32 offset, fragment bytes |
| 0x46 | VideoPressure | u16 waited_ms, u32 kbit_s (leg B only, server to host; a 2-byte body from an older server decodes with kbit_s 0) |
| 0x47 | AttachAccepted | 16-byte attachment ID (leg B, source to relay on the reliable lane) |
| 0x48 | NativeVideoFragment | 16-byte session UUID, 16-byte attachment ID, remaining fields as in VideoFragment (leg B datagrams) |
| 0x49 | VideoChunk | u64 sequence, u64 capture_ns, u8 keyframe, u32 total, u32 offset, chunk bytes (at most 992). Private screen links inside the browser peer tunnel only, stream 1, device to viewer (`contracts/private-screen.md` §6) |

**Private screen links (U9, #902, D491).** Inside a browser peer tunnel, a
screen link is a leg-A link to the device itself, proved by a `terminal.prove`
statement of kind 3 (`contracts/signed-open.md`, `target_detail` in
`contracts/private-screen.md` §3). It carries one screen stream, id 1:
`AttachDesktop` (reliable only, `session_id` = the proved session), `Credit`,
`VideoSize`, `VideoRepair` and, on a control link holding the lease,
`VideoInput` kinds 0 to 4. Video travels only as `VideoChunk` (0x49), each
chunk exactly one 1,024-byte tunnel segment (stride 992, frame at most 1,021
bytes), paced by `Credit` in units of 1,024 per chunk within a 96-chunk window.
`Video`, `VideoFragment`, `VideoPressure`, `AttachAccepted` and
`NativeVideoFragment` never appear on a screen link. On a screen stream, Close
4414 means "not permitted on this link" (no verified statement, `VideoInput`
on a watch link, a viewer `Control` input, a bad `Credit`). A device that serves
screen links sets the core capability bit `PRIVATE_SCREEN_CAPABILITY = 1 << 60`
on leg B, and `DESKTOP_VIDEO` (bit 4) with `SIGNED_OPENS` in its in-tunnel
`Hello`. Calls, events, reasons and vectors: `contracts/private-screen.md`.

The relay chooses a fresh opaque ID for each leg B Attach. The node echoes it
only after the matching private Start or Resume has made capture ready. The
relay binds the ID when it validates that echo on the authenticated lane. It
requests an IDR after binding because a datagram can arrive before the echo.
Drop fragments from any other UUID or attachment before reassembly. The first
complete keyframe for the binding opens media delivery. Leg A keeps its
17-byte opening.

Video sequence starts at 1 and never decreases within a session. `capture_ns`
is the Mac host's monotonic capture-request clock, converted to nanoseconds;
it is not the server clock. Cross-machine latency measurements must record
clock-offset estimation and uncertainty; subtracting unrelated clocks is invalid.
Keyframes include SPS/PPS and IDR. Access units are nonempty and at most
4 MiB minus 42 bytes. Per-datagram fragment payloads are at most 1024 bytes.
Size is even, 2–4096 per side, at most 4 megapixels, density 1000–4000.

Input coordinates are unsigned millionths of the current output frame (including letterbox bands),
0–1,000,000 inclusive; the host maps to its verified geometry. Modifiers use
helper-contract bits 0–3. Mouse (kind 0): u32 x, u32 y, u8 button (0–2),
u8 state (0–2), u8 modifiers. Scroll (kind 1): u32 x, u32 y, i32 dx,
i32 dy, u8 modifiers. Key (kind 2): u16 keycode (0–127), u8 down (0/1),
u8 modifiers. Release (kind 3) has no additional fields and releases held
remote inputs in order on the reliable control lane. Text (kind 4): u32 Unicode
scalar, at least U+0020, excluding U+007F–U+009F, surrogates and values above
U+10FFFF. Printable keyboard input uses the source layout text; shortcuts
retain physical key codes and release the key selected at keydown. Control
(kind 5): u8 active (exactly 0/1), originated only by server control-lease
transitions; browser-origin control visibility messages are refused. Taking
control shows the native indicator before input, and retirement hides it.
The native helper remains
the authority on D208's local input
pause. Input is never replayed after a connection drop. Only one authorized
viewer controls a session; taking control is an explicit handover.

The server holds the session independently of viewers and checks live grants
for view and control. At most five viewers attach. It retains the latest IDR
and the access units of the last second (at most 128 units and 1 MiB, always
including the newest; an IDR replaces those before it), sharing immutable
bytes between viewers. Each viewer reads them in order from its own position,
so a viewer briefly behind catches up with deltas. A viewer whose next unit is
no longer retained, or waited more than 100 ms for it, discards deltas until
IDR and coalesces one repair (#146). The time a viewer spends writing an IDR
does not count towards the 100 ms of the units behind it. A new
viewer receives the cached IDR immediately, requests a fresh IDR and waits for
it before consuming current deltas. Replaying a stale IDR followed by a current
P-frame is forbidden. A viewer that misses a sequence discards deltas until IDR.

Reliable mode queues frames at the sender within the same bound (oldest
waiting frame at most 100 ms old, not counting an IDR write in flight; 128
units; 1 MiB) and has a bounded in-flight write. Past the bound every waiting frame is dropped, deltas are discarded
until IDR, and the sender asks for one. Once any bytes of a reliable frame are written it must be completed
or its dedicated video stream reset: partial-frame cancellation cannot splice
the next frame into it. Control and input use an independently driven reliable
control direction; they are never queued behind video writes.

Datagrams contain one complete §2 VideoFragment frame without mux. Fragment
payload is exactly 1024 bytes except the final tail; offsets are multiples of
1024. Each encoded fragment also fits the negotiated QUIC datagram size.
All offsets are validated before allocation. A receiver binds the UUID to the
already authorized session and retains one bounded assembly. A newer sequence
or a 250 ms active assembly deadline drops an incomplete frame and coalesces
VideoRepair on the reliable control stream. Duplicate identical fragments are
idempotent; conflicting fragments and metadata are errors. Idle
receivers have no repair timer. A skipped delta forces IDR recovery; an IDR
supersedes prior incomplete frames. No unbounded retransmission backlog.

VideoPressure tells the host that one of the session's viewers is at least
50 ms behind (leg A is backed up): a unit it took or skipped had waited that
long at the server, or its last video write took that long. `waited_ms` is that
lag, saturating at 65535, and is informational. The host's encoder lowers its
bit rate as for its own congestion signal. The server sends at most one per
250 ms per session and never fills the last two slots of its bounded host
command queue with one. `kbit_s` is the rate in kilobits per second at which the server
measured that viewer's connection draining while backed up (0: no measurement); the host's
encoder cuts straight to a rate under it instead of in fixed steps. Browsers neither send
nor receive it.

Path selection consumes the same measured relay/direct observations as terminals.
The server session and grant authority remain stable across path changes.
This production base lacks terminal direct transport/signalling; the desktop
relay and path interface must not advertise working direct delivery until that
integration exists. The canvas view is outside this slice and needs an approved
mockup before product UI work.

## Account canvas layout [178,180,183,245,248] (#243)

The `canvas` server plugin uses control stream 0 only. Account identity always
comes from the authenticated socket, never from JSON. Disabling the plugin
withdraws its subscriptions and cancels its workers. It needs an existing server.

`Subscribe {"topic":"canvas.layout"}` sends
`{"type":"canvas.layout.snapshot","revision":N,"initialized":true|false,"document":DOC}`
then ordered `{"type":"canvas.layout.operation","revision":N,"op_id":ID,"intent":INTENT,"noop":false}`
events, using the requested subscription ID. When `noop:true`, advance the
revision without applying the intent; a reconnect snapshot need not carry
historical close tombstones. DOC is exactly the v1
`infraternal.canvas` document (`apps/tracer/src/canvas/model/document.ts`), with
its revision set to N. Cameras, focus, terminal content and credentials are
excluded. Reconnect resubscribes and receives a fresh canonical snapshot.
A reader overtaken by compaction gets another snapshot rather than a partial
history. Apply Results and events may interleave; deduplicate by revision.
An error/withdrawal event, a skipped revision, or a receipt ahead of the client's
canonical head requires a replacement snapshot. Repeat Subscribe with the same
subscription ID so its generation replaces the existing bounded server slot.
Coalesce recovery retries with positive, capped backoff and stop when history
catches up or a valid snapshot arrives. Pending intents retain their original
operation IDs and input across resubscription (#250).

`Call canvas.layout.apply` input is `{op_id,base_revision,intent}`. IDs are
nonempty strings of at most 200 UTF-16 code units; op_id is unique per account
across both actions. Reusing it with different input returns an error. An exact
retry returns its original `{revision}` even after log compaction. Future base
revisions fail; stale revisions are reduced against current state. Each accepted
intent (including a no-op against a closed window) consumes one revision.
Server commit order decides edits of the same field; unrelated window fields
survive. No client clocks are consulted. Stable window IDs cannot be reused
after close. Close removes every membership and permanently beats move/resize.

INTENT is one of (optional fields may be omitted):

- `{type:"view.add",view:VIEW}`: add an empty v1 view (tiled or graph). An existing
  ID of the same kind/layout type is a no-op, preserving its metadata and contents.
- `{type:"view.update",view_id,cell?:{x,y},name?}`: update only supplied view metadata.
- `{type:"target",window_id,target:TARGET}`: change the reference in every membership;
  newly referenced sessions must belong to the account, exactly as for open. A closed
  window stays closed.
- `{type:"view.remove",view_id}`: remove a view; its windows stay in other views.
- `{type:"open",view_id,column_id,window:WINDOW,after?:WINDOW_ID}`: add a v1
  window reference; create a missing column at the end with weight 1.
- `{type:"split",view_id,anchor_id,axis:"right"|"down",column_id,window:WINDOW}`:
  divide the anchor's occupied bands (D212), preserving neighbours above and
  below. Right halves an existing span or adds a half-weight column; down
  inserts a shared row band. New IDs are client chosen.
  This action never opens a terminal: first obtain a session reference using
  the existing terminal action. Retry that action separately as its contract allows.
- `{type:"close",window_id}`: close all memberships without ending the session.
- `{type:"move",view_id,window_id,column_id,after?:WINDOW_ID}`: move the existing
  membership; a missing destination column is appended. A missing neighbour
  means append (including a neighbour concurrently closed); null/omitted means
  prepend. No array indexes are accepted.
- `{type:"resize",window_id,height?,span?,rows?,row?}`: update only supplied
  non-null sizing fields in every membership. Null means omitted, preserving the
  existing value (or its absence), on both server and browser. Canonical document
  sizing fields are always numbers when present; they never contain null.
- `{type:"weight",view_id,column_id,weight}`: set one column's relative weight.
- `{type:"membership.add",view_id,column_id,window_id,after?:WINDOW_ID}`:
  reference an existing window in another view, preserving its stable ID.
- `{type:"membership.remove",view_id,window_id}`: remove only this membership.
- `{type:"pin",view_id,node_id,position?:{x,y}}`: set a graph pin; omit position
  to unpin. Graph references reveal no host configuration.

Open, move and membership.add may include `column_after: COLUMN_ID | null`.
It affects only a missing destination column: null inserts at the beginning, a
known ID inserts after that column, and an omitted or missing ID appends. Existing
columns retain their position. This lets a drag create a column at either edge
without publishing array indexes.

Session targets must name a terminal session owned by this account (including
ended sessions); references confer no host or session access. Duplicate window
IDs in a view and differing targets for the same ID are rejected. Documents
and intents reject unknown fields. Bounds: 64 views, 64 columns per view, 256
window memberships total, 256 graph pins per view, 200 UTF-16 code units per string;
cell coordinates ±1000, graph coordinates ±100000, column weights 0.1–10,
height 0.05–10000, span/rows 1–64, row 0–64. Snapshot documents are at most
48 KiB; apply inputs at most 8 KiB. Log checkpoints occur every 128 revisions,
retaining only the latest checkpoint and at most 127 following operations.
Durable receipts and closed IDs are limited to 65536 each per account; reaching
a limit refuses new writes without losing existing idempotence or tombstones.

`Call canvas.layout.initialize {op_id,document:DOC}` is the sole whole-document
exception: a one-time migration from old local storage, never a save method.
The first transaction initializes the account's head. A later import adds only
windows whose target identity is absent from every canonical view. Session
identity is host plus session ID (stable host IDs take precedence when both
references carry one); Settings uses its section, and logs/containers use host.
Names and other presentation metadata do not create a new target. New windows
keep their relative column order, weights and heights, appended to the existing
same-kind tiled view. A new tiled view is created only when it has new windows;
window-less views and existing graph pins are never imported again. An import
that adds nothing returns the current revision without a layout event.

Historical `Recovered: <name>` views are folded by the same rule only when an
existing view has that base name and kind. Their removal is committed as a normal
snapshot revision on load or the next write, so all devices converge. Unrelated
user-named views are preserved. When repair and an accepted edit commit together,
their normal revision steps may share the final snapshot boundary; no operation
tail crosses the replacement of historical window IDs. Repair does not rewrite
documents in a migration.
Migration 0030 backfills a transactional receipt counter so quota admission stays
constant in the number of historical receipts, including no-op imports.

The result is `{revision}`. Retrying the same op_id is idempotent, including a
no-op import; the receipt quota counts calls rather than layout revisions. If
bounds or ownership checks fail the transaction rolls back and the browser must
keep its local document for a later retry/export. Initialization and repair events
use a canonical snapshot, since imported IDs are assigned by the server. The
client keeps its original local document until success, then treats it only as a
drawing cache.
Errors are Result `ok:false` with `{"error":"invalid canvas operation"}`;
no account existence or foreign ownership detail is exposed.

## Reply-marked Input [D307, #160, #206]

Hello capability bit 3 (`TERMINAL_QUERY_REPLIES`) advertises the v1 reply
extension. A browser sends 0x17 only to a server advertising it; legacy 0x10
Input is unchanged and always means ordinary input. The TypeScript Input model
adds optional `replyTo`; Rust names the distinct layout `InputReply`.

`query_seq` identifies the opening ESC byte in the session's absolute Output
cursor. It is not a typing offset. Replies consume no typing credit or cursor,
are not replayed by browsers, and are never reclassified as typing. The server
timestamps output ranges before delivering them, accepts the first renderer response
within one second of the opening ESC, and drops duplicate, unknown, expired or
empty or oversized responses with content-free diagnostics. This window
covers more than three default 300 ms round trips and bounds stale responses,
including queries split across output frames. A new query has a new identity,
even when its bytes match an older query. Query state survives viewer reconnect.

The renderer is authoritative about which output produces a response. Neither
side matches request kinds or response contents. Generic control boundaries
split browser renderer writes so identities survive different viewers' paint/credit
chunking, including multiple requests in one transport frame. They classify no
request kinds and retain no control contents. A string interrupted by another
ESC sequence uses the newer opening ESC identity. The server parses no terminal
grammar: the timestamp of the output byte identified by `query_seq` determines
the deadline, even when the request completes in a later output frame. Replay
and fan-out never renew that timestamp.

Only output creates timestamped ranges (at most 64 per session); accepted replies
create bounded claims (at most 64 live positions per session, 4,096 sessions).
Unknown marked input creates neither. Evicting the oldest output range refuses
replies to its positions. A full claim table refuses new replies until expiry;
it never evicts a live claim and thereby reopens an accepted position. Styling
controls consume no claims, so they cannot displace a pending query.
Replies take a separate bounded lane to the shim so discarded replies cannot
leave gaps in keyboard input cursors or select the answering viewer's geometry.
On the browser leg, replies retain their wire order relative to Input/Resize
through both forwarding queues. Each attachment reserves up to 64 reply slots
of at most 1,024 bytes each, separately from the existing eight keyboard slots
and wire-byte budget. Full or expired reply admission drops only the reply;
it never retires the writer. The shared host dispatcher likewise reserves
64 reply slots separately from its eight Input/Resize slots, while preserving
one FIFO and the existing accumulated-Credit barriers. Output Credit still
bypasses the browser FIFO.

A surviving pre-extension shim cannot accept reply bytes without changing typing
cursors or geometry. On the first marked reply to such a session the infraternal
agent sends `terminal.query_replies_unavailable` with its `session_id`; the
server validates and forwards it only in response to marked input, so an old
browser never receives this new notice. The browser says to open a new shell.
Ordinary legacy Input remains available. No session is automatically ended.

### Echo state notice (#569, D130)

The infraternal agent turns the shim's `EchoState` (shim.md, capability bit 8)
into an `Event` on the terminal stream, `sub_id: 0`:
`{"type":"terminal.echo","session_id":"<UUID>","seq":u64,"hidden":bool}`.
`hidden: true` means the host terminal reads a line with echo off (a password
prompt, in any language); `false` means it echoes again. `seq` is the shim's
output head when the mode was read. The notice is not a cursor fence and may
pass output held for credit. The server admits it in its closed notice list
and forwards it unchanged; across a hedged secondary link (D215) it forwards a
copy only when its `seq` is newer, or equal with a different state, than the
last echo state it forwarded on that stream. The viewer draws no predicted key
while `hidden` is true and drops predictions already drawn; a new attachment
starts at "echo on" until told otherwise. Viewers ignore notice types they do
not know (since 2026-10-17), so no leg-A capability is needed. Leg B has no
free core capability bit: an agent sends it only to a server of the same
release (lockstep updates, D135), because an older server refuses unknown
notices and retires the agent link.

### Layout session incarnation (#250, D312)

Hello capability bit 5 (`32`) requests an additive Welcome suffix: a length-prefixed
43-byte base64url `session_incarnation`. The label is opaque and non-secret; it is
stable only for the authenticated browser session, including reconnects and server
restarts. Authenticated HTTP session responses include the same label so the tab
binds its store before its first WebSocket handshake. It is separate from both
bearer and resume credentials. Keep it in RAM;
never put it in logs, URLs or browser storage.

Every `canvas.layout.apply` and `canvas.layout.initialize` request carries
`session_incarnation` beside its existing fields. Before receipt lookup or mutation,
the server compares it with the calling session. Missing or mismatched labels receive
`ok=false`, `{"error":"layout session changed","reason":"layout_session_changed"}`.
This refusal does not reveal another account or session. On Welcome, a tab drops its
old queue without sending if the incarnation changed; it reports lost edits with the
existing not-saved notice. Account-only binding is insufficient because signing out
and signing back into the same account revokes the original lifetime too.

One change is expected (#706). A Settings change that needs a fresh passkey tap makes
the page sign in again, which creates a new session. When a sign-in started by the same
page signs in the same account, the tab accepts exactly the label its own
`unlock-session` response named and keeps its screen. Every passkey unlock the page makes
counts, whatever asked for it, and the tab accepts the new label even when the session it
replaces was already removed on the server.

Edits that never left the tab are sent under the new label. An edit already sent without
a receipt is never sent again under it: the server's receipt hash covers the label, so a
copy would be refused as `operation_conflict` even when the first was saved. The tab drops
such edits, loads the snapshot and says that a change may not have saved.

Any other label, a sign-in from another tab, another account, or a tab that had no label
still ends the screen as above.

### Encrypted workspace state (D418, D424, #691)

Clients use control stream 0. Send `Subscribe {"topic":"workspace.state"}`
before the first save. An `Event` contains `{"envelope":null}` for an empty
workspace or `{"envelope":ENVELOPE}` for the current head. The first event is a
snapshot. A connected subscription gets a new snapshot after a commit for its
account. Multiple commits may coalesce. Reuse the same subscription ID to read
the latest snapshot after a conflict or connection change. There is no idle
workspace timer.

`workspace.save` takes `{"session_incarnation":STRING,"envelope":ENVELOPE}`.
Use the incarnation received in `Welcome` on this connection. The coordinator
uses the authenticated account and checks the session in the same transaction
as the write. It does not receive the account key. The full muxed frame may
use up to 72 KiB. Browser connections allocate extra send space only for
large workspace calls. The browser checks the envelope and the 65,616-character
sealed field before producing JSON or UTF-8. An oversized workspace call leaves
other streams attached. The shared socket decoder has its own frame bound.
Workspace dispatch applies the narrower 72 KiB bound before workspace JSON parsing.

An envelope contains `revision`, `parent` and `sealed`. A checkpoint contains
`revision` and a 32-byte SHA-256 digest as a JSON byte array. The digest covers
the revision, any parent revision and digest, and the decoded sealed bytes.
The first revision is 1 and its parent is null. Later revisions add 1 to the
parent revision. Revisions are at most 2^53 − 1.

The client serializes up to 48 KiB of CBOR plaintext, including the layout,
recent writer receipts and a suffix of up to 64 recent ancestor checkpoints.
It uses the existing account DEK with the Secrets HKDF-SHA256 and AES-256-GCM
helper. The account, revision and parent are
authenticated. The `sealed` field is unpadded base64url. It contains a
32-byte salt, a 12-byte nonce, the ciphertext and the 16-byte authentication
tag. The platform holds the encrypted journal and its independent checkpoint
across reloads. The journal also uses CBOR, with a separate encryption context.
The client parses both in the wiped plaintext buffer. The checkpoint
checks coordinator progress. A separate journal stamp contains a stable local
identity, a generation that advances on every seal, and a random seal ID.
Where the platform has protected storage such as an OS keychain, keep that
stamp there for each account and journal. Serialize these writes. Sync the new
ciphertext in a separate staged file and sync its directory. Atomically pin
its stamp, then promote the staged file and sync the directory again. Pinning
commits the edit. Acknowledge it or send the save only after that point.
After interruption, authenticate the exact pinned seal in the active or staged
file before staging again. If only the staged file matches, finish promoting
it. If promotion fails, read the pin before retrying because the edit may
already be committed. If neither file matches, keep the pin and report that
the committed journal is missing or replaced. If a protected slot has no pin,
start a fresh journal only when both files are absent. Preserve any existing
files for recovery and report the missing pin. Keep the archived journal and
its stamp before switching to a new local identity. Before a new device opens
a coordinator snapshot, it must obtain a trusted workspace checkpoint from an
already-trusted device through QR unlock or the recovery-key path. The first
snapshot must match that checkpoint or prove descent from it. If the snapshot
and queued edits exceed the journal limit together, archive the edits and
open the verified snapshot directly using the same checkpoint. Initial account
creation can use the checkpoint of its locally sealed root. A device can still
open its authenticated local journal offline.
On a platform without protected storage, a valid older journal with the same
coordinator checkpoint can still replace the current journal. Adapter
types must wipe decoded layouts and edits when dropped. Clear those values,
any recovery views, and any adapter-owned copies when Secrets locks.

The server compares the expected parent with the exact current head. A
successful `Result` contains `{"status":"saved","checkpoint":CHECKPOINT}`.
An exact replay of the current head returns that result without a new event.
A stale parent returns a failed `Result` with
`{"status":"conflict","reason":"conflict","head":CHECKPOINT_OR_NULL}`.
The result is a hint. Authenticate the next subscription snapshot before
rebasing or clearing edits.

Clients retain up to 128 recent writer receipts in each snapshot. A receipt
confirms a contiguous sequence from one stable writer. An encrypted retirement
revision prevents a delayed sender from replaying an edit whose receipt may
have expired. A client accepts the same head or a newer head whose authenticated
ancestry contains its exact checkpoint. An unproved gap, an ambiguous receipt,
or a valid head that cannot fit beside pending edits pauses saves. An outgoing
snapshot above the plaintext limit also pauses saves and keeps all pending edits.
Size and receipt recovery require the coordinator to prove descent from the
last authenticated checkpoint. Adopting a restored coordinator requires
separate explicit approval after a history refusal. Recovery archives the
encrypted journal and starts a new writer at the authenticated coordinator
head. The adapter can revise or omit edits when it
requeues the selection. D432 opens the restored coordinator
view and offers this device's newer edits for recovery. The encrypted
local history includes recently confirmed edits after the newest exact
checkpoint shared by both histories and edits still pending. If the bounded
proof has no match, the client offers every retained local edit for review.
The client exposes whether it holds all such
confirmed edits for individual selection. It keeps the full archived view
for recovery if older edits exceeded the local history bound. Do not
silently merge the archive or retry its old parent.
