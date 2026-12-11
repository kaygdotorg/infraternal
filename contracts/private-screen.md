<!-- Screen sharing links over the mesh: signed kind-3 opens, link rules, single-segment video chunks and credit (U9) [D491 D422 D436 D494 D501 D294 D309]. -->
# Contract: private screen links (U9)

Status: draft for #902, slice P0 of `docs/design/private-screen-share.md`.
Implements D491 (the server reads nothing, and Q5's "the screen device
encodes, the viewer decodes") with D422 as amended 2026-12-11 (no
server-readable path, no fallback). Builds on `contracts/signed-open.md` (U12)
and `contracts/wire.md` §9. Nothing here is built yet: P1 moves the session to
the device, P2 serves screen links in the infraternal agent, P4 makes the
server send `purpose`, P5 is the web viewer.

## 1. In one paragraph

A viewer window leases its own browser mesh link to the device that shows its
screen and runs leg A inside the end-to-end tunnel. The first call on the link
is a `terminal.prove` statement of `kind = 3` that the viewer's own device key
signed; its `target_detail` names the operation (list, watch or control) and
the source. The device checks it against its pinned roster, then its own
state, and only then captures anything. Video travels on stream 1 as
`VideoChunk` frames that each fill exactly one tunnel segment, sent only
within credit the viewer returns as chunks arrive. Input is accepted only on a
control link that holds the controller lease. The server carries ciphertext,
and it learns only who opens a screen on which device, and when.

## 2. The lease and the grant

### 2.1 Lease request

The viewer asks the server for a link as a terminal does (#893), adding
`purpose`:

```
POST /v1/mesh/browser-lease {"host": <device id>, "purpose": "screen", ...}
```

The server answers before any tunnel exists. A device whose leg-B Hello lacks
`PRIVATE_SCREEN_CAPABILITY` (§10) is answered `no_private_route`, and one
without `SIGNED_OPENS` `device_update_needed`. In both cases the server makes
no `browser_peer.open` call. Lease reasons only ever mean "not now".

### 2.2 `browser_peer.open` gains `purpose`

The server's leg-B call `browser_peer.open` (`OpenRequest`, which refuses
unknown fields) gains one member:

| Member | Values | Rule |
|---|---|---|
| `purpose` | `"terminal"`, `"screen"` | **Optional until P4.** An omitted `purpose` reads as `"terminal"`. Any other value, or a non-string, is refused |

- **Optional until P4, and its meaning never widens.** P2 ships the device
  side before the server sends the field, so today's terminal grants keep
  working. P4 makes the server send `purpose` on every grant, terminal and
  screen. An omitted `purpose` only ever means a terminal grant, which gives
  a server nothing it could not already ask for. A screen link is never
  reserved without an explicit `"screen"`. Making the member required is a
  later, separate change; it never changes what an omission means.
- **The terminal grant** is today's request, with `purpose` omitted or
  `"terminal"`.
- **The screen grant** carries `purpose: "screen"`, `person`, `session`,
  `browser_wg`, `target_host`, `pair_token`, `browser_ipv4` and
  `node_ipv4`, and **no** `opens`, `account` or `login`.
- The device refuses a screen grant that carries `opens`, `account` or
  `login`, and a terminal grant that lacks `opens` or `login`, with its
  existing invalid-request answer to the server. It reserves no link, so no
  shell and no capture can start. The viewer's lease fails and reads
  `unavailable` (§8).
- The grant's purpose is fixed for the life of the link. A screen link never
  starts a shell, and a terminal link never captures (§3.3 step 4).

`vectors/private-screen/grant-v1.json` holds valid and refused requests.

## 3. The signed open of kind 3

### 3.1 How it travels

Exactly as `signed-open.md` §5: a leg-A `Call` on stream 0,
`terminal.prove {"statement", "signature"}`, pipelined after `Hello` and
before `AttachDesktop` and the first `Credit`, in one flight. The statement
layout (`signed-open.md` §2), the signature, its context string and the
channel binding are unchanged. A kind-3 statement is 159 bytes: the U12
layout with `os_account_len = 0` and `target_detail_len = 10`.

### 3.2 `target_detail` for kind 3

`signed-open.md` §2 reserves `target_detail` for kind 3. U9 defines it. Fixed
width, big endian like the rest of the statement, exactly 10 bytes; any other
`target_detail_len` is refused.

| Offset | Bytes | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `op` | 1 = list (the picker: displays, app windows, titles, icons), 2 = watch, 3 = control. Anything else is refused |
| 1 | 1 | `source_kind` | must be 0 when `op = 1`; else 1 = display, 2 = app window. Anything else is refused |
| 2 | 8 | `source_id` | must be 0 when `op = 1`; else the display ID or window ID as the device listed it |

- The statement's `session` is the lease's session for this link, and
  `binding_kind` is 1 (tunnel transcript).
- `os_account` is empty: the screen belongs to the console user, which the
  device fixes. A non-empty one is refused.
- `op = 3` includes watching. "Watch only" (D494) is `op = 2`.

### 3.3 The device's checks, in order

Cheap and public checks first. **Device state is read only after the
signature verifies**, so a statement with a bad signature is `refused`
whatever the device's state: no lock, window or setting oracle. The first
failure answers. Steps 0 to 3, 6 and 8 are `signed-open.md` §6 unchanged
except where this table says so.

| Step | Check | Failure |
|---:|---|---|
| 0 | The device holds a roster pin (U12 step 0) | `device_unpinned` |
| 1 | U12 step 1, except that on any link `kind = 3` passes the layout check and its `target_detail_len` must be exactly 10 (kinds 1 and 2 keep 0) | `refused` |
| 2 | `deployment`, `target` (U12 step 2) | `refused` |
| 3 | `binding_kind` and `binding`, `open_index` is the next expected (U12 step 3) | `refused` |
| 4 | Against the grant: a screen grant takes only `kind = 3`, a terminal grant never takes `kind = 3`; `session` equals the grant's `session` | `refused` |
| 4 | Against the grant: `account` is the grant's `person` | `permission` |
| 5 | `os_account` is empty; `target_detail` decodes as §3.2; for `open_index` above 0, §4's rules. This replaces U12 step 5 for kind 3 | `refused` |
| 6 | The signer in the pinned roster (U12 step 6: retired, behind with one catch-up, not a live `Device`, record owner not `account`) | U12's reasons |
| 7 | `account` owns this device: the device's own host record in the pinned roster names `account` as its `owner` (U5 IFR2). Server rules widen nothing until U13. This replaces U12 step 7 for kind 3 | `permission` |
| 8 | The composite signature (U12 step 8) | `refused` |
| 9 | Another live link on this device already proved the same `session` | `refused` |
| 10 | Screen sharing is on for this device (§9) | `screen_off` |
| 11 | A console user is signed in and the screen is unlocked | `screen_locked` |
| 12 | Screen Recording is granted; for `op = 3` also Accessibility | `os_permission` |
| 13 | For `op` 2 and 3: the source exists now | `source_gone` |
| 14 | For `op` 2 and 3: viewers of this source are below 5 | `viewers_full` |
| 15 | Link caps: for `op` 2 and 3, fewer than 2 video links on this device; for `op = 1`, fewer than 2 picker links | `unavailable` |

- Steps 1 to 7 read only the statement, the link, the grant and the public
  roster, all of which the server already knows. Steps 9 to 15 read device
  state, and only after step 8.
- A failed first statement answers `Result{ok:false, reason}`, drops every
  frame queued on the link and ends the link (U12 §5). Nothing is captured.
- Step 15's caps hold room in the device's shared outbound queue for
  terminals (§6.5). Picker links send no video and count apart.

`vectors/private-screen/open-accept-v1.json`, `open-early-v1.json` (steps 0 to
7) and `open-late-v1.json` (steps 8 to 15) hold a vector for every step.

### 3.4 How captures are keyed

The server mints `session` per link and never learns `source_id`, so the
device does not let it group viewers:

- A capture, its keyframe cache and its 15 s reattach grace are keyed on the
  device by `(account, source_kind, source_id)`, all from the verified
  statement. Two links of one account on one source share one capture. A link
  of another account never joins it.
- `session` names the link, never the capture. A second live link with a
  `session` already in use is refused (step 9).

## 4. Changing mode on a live link

`signed-open.md` §5 lets a link carry later statements with a strictly rising
`open_index`. For kind 3 only these are allowed:

| Rule | Otherwise |
|---|---|
| Only `op` 2 → 3 and 3 → 2. An `op = 1` link never changes op, a watch or control link never becomes a list link, and 2 → 2 or 3 → 3 is not a change | link ends, `refused` |
| `source_kind`, `source_id`, `signer`, `account` and `session` equal the link's first statement | link ends, `refused` |

- A later statement still passes steps 0 to 8. Step 9 and the caps of step 15
  do not apply: it is the same link.
- **2 → 3** runs steps 10 to 13 for the new op. If one fails, the device
  answers `Result{ok:false, reason}` and **the link stays a watch link**: it
  keeps its stream and keeps receiving frames. This narrows U12 §5's "a failed
  prove ends the link" for kind 3 to the first statement and to later
  statements that fail steps 0 to 8; those still end the link.
- **3 → 2** runs no live check. If the link holds the controller lease, the
  device releases held keys and buttons first, then the lease, then answers.
- A later statement answered `Result`, `ok` or not, uses up its
  `open_index`; the next one must carry the index after it.

`vectors/private-screen/mode-v1.json` holds the transitions.

## 5. What a link may do after the prove

Leg-A frames on the screen stream (stream 1) and calls on stream 0. A frame
or call not in the link's row ends the link with `refused`, except where the
last column says otherwise.

| Link proved with | Screen stream, viewer → device | Stream 0 calls | Otherwise |
|---|---|---|---|
| `op = 1` | none | `desktop.source.windows`, `desktop.source.icon` | link ends |
| `op = 2` | `AttachDesktop`, `Credit`, `VideoSize`, `VideoRepair` | `desktop.session.status`, `desktop.session.clock`, `desktop.session.stop`, `desktop.session.control {ask}` | `VideoInput` closes the screen stream with 4414 |
| `op = 3` | all of `op = 2`, plus `VideoInput` kinds 0 to 4 | all of `op = 2`, plus `desktop.session.control {take, give, keep}` | `VideoInput` kind 5 (`Control`) closes the screen stream with 4414 |

- **No stream before the prove.** `AttachDesktop` on a link with no verified
  statement closes stream 1 with 4414 and captures nothing. A call other than
  `terminal.prove` before it is `refused` and ends the link.
- **One screen stream, id 1.** A screen link carries exactly one screen
  stream, and its id is 1. `AttachDesktop` on any other stream id, or a second
  `AttachDesktop`, ends the link. Stream 1 keeps the mux stream id to one byte,
  which the chunk stride (§6.1) relies on.
- **Attach names the link, not the source.** `AttachDesktop` keeps its 17-byte
  leg-A body. Its `session_id` must equal the link's proved `session` and its
  delivery must be 0 (reliable); else the link ends. The device attaches the
  capture keyed by the proved `(account, source_kind, source_id)`. Nothing in
  a viewer frame can name another source.
- **Frames that never appear on a screen link:** `Video` (0x41),
  `VideoFragment` (0x45), `VideoPressure` (0x46), `AttachAccepted` (0x47),
  `NativeVideoFragment` (0x48). Either end that receives one ends the link.
- `VideoSize` is the viewer's size. The device resizes the source only for the
  link that holds the controller lease.
- At most 64 stream-0 calls wait on one link (§10.3 of the paper); one more
  ends the link with `refused`.

### 5.1 Stream-0 calls

Each input is an exact JSON object: unknown or duplicate members are
`refused`, and the link ends. Every `session_id` must equal the link's proved
`session`. The names are today's action names, so the web code keeps its
shapes; on a screen link the device serves them inside the tunnel. A failed
call answers `Result{ok:false}` with `{"reason": <§8 reason>}`.

| Call | Input | Output | Notes |
|---|---|---|---|
| `desktop.source.windows` | `{}` or `{"cursor": string}` | `{"inventory": object, "cursor": string \| null}` | the same pages as the source action today (`desktop-helper.md`): window rows name their app icon by `icon` (64 lowercase hex), never `app_icons`. At most 256 pages per listing |
| `desktop.source.icon` | `{"sha256": hex64, "offset": integer}` | `{"total": integer, "data": base64}` | at most 4 KiB of PNG per piece from a 4 KiB-aligned offset, `total` at most 16 KiB. The viewer joins the pieces and checks the total, each length, the SHA-256 and the PNG rules (`desktop-helper.md`), the checks the server made before |
| `desktop.session.status` | `{"session_id"}` | the source status object of today's `desktop.source.status` | |
| `desktop.session.clock` | `{"session_id"}` | today's helper Status reply, forwarded | clock calibration only. The pointer shape now comes as an event |
| `desktop.session.stop` | `{"session_id"}` | `{"stopped": true}` | detaches this link only. The capture parks when no viewer is left and stops after the 15 s grace |
| `desktop.session.control` | `{"session_id", "op": "ask" \| "take" \| "give" \| "keep"}` | `{"controller": boolean, "asked": boolean}` | `op = 2` links may only `ask`. See §7 |

### 5.2 Stream-0 events

The device sends `Event` frames on stream 0 with `sub_id: 0`, unasked, as it
does for terminal snapshots (`wire.md` §4). Each body is an exact object.

| `type` | Members | When |
|---|---|---|
| `desktop.session.pointer` | `cursor`: the helper's cursor object (`id`, `png`, `hot_x`, `hot_y`, `scale`, `width`, `height`; `desktop-helper.md`), or `null` when the device has no image | once after the attach, then when the shape's `id` changes |
| `desktop.session.controller` | `controller`: `"you"`, `"other"` or `"none"`; `request`: `null`, `"pending"` (someone asked you) or `"declined"` (your ask was declined) | after the attach, and on every lease change or handover step |

Events are bounded by the leg-A control limit and are sent between video
chunks (§6.4).

## 6. Video on a screen link

### 6.1 `VideoChunk` (0x49)

The tunnel is ordered and reliable end to end, but it has no congestion
control and a full relay queue ends the link. So the device sends video as
chunks that each fill exactly one tunnel segment, and paces them by credit.

| type | name | body (little endian) |
| ---: | --- | --- |
| 0x49 | `VideoChunk` | u64 sequence, u64 capture_ns, u8 keyframe (0/1), u32 total, u32 offset, chunk bytes |

- **Screen links only**, device to viewer, on stream 1. It never appears on
  `/v1/ws` or leg B. `VideoFragment` (0x45) stays the leg-B datagram frame.
- **Stride 992.** `SCREEN_CHUNK_BYTES` = 992. Every chunk of a unit carries
  `min(992, total − offset)` bytes, at `offset` = 992 × k. The muxed frame is
  then at most 1 (stream id 1) + 2 (frame length 1,018) + 1 (type) + 25
  (header) + 992 = 1,021 bytes, within one 1,024-byte tunnel segment payload
  (`MAX_SEGMENT_PAYLOAD`).
- **One chunk, one segment, one datagram.** The device writes each
  `VideoChunk` as its own tunnel message and never joins it with another
  frame. So every chunk is exactly one segment and one WireGuard data
  message (about 1,104 bytes on the wire, 2 relay budget units; P2's test
  pins both).
- `sequence`, `capture_ns` and `keyframe` mean what they mean for `Video`
  (`wire.md` §9). `total` is the unit's length, 1 to 4 MiB − 42 bytes.
- **One unit at a time, in order.** A unit's chunks share `sequence`,
  `capture_ns`, `keyframe` and `total`, start at offset 0 and rise by exactly
  992 until the unit is complete. The next unit starts only then, with a
  higher `sequence`. A unit already started is always finished. A falling or
  skipped offset, a changed header within a unit, a chunk of the wrong length,
  a new unit before the last one completes, or a sequence that does not rise
  ends the stream; nothing partial is decoded.
- A sequence that rises by more than one means the device dropped deltas
  (§6.3). The viewer discards deltas until a keyframe, as today.
- **No assembly deadline.** A screen link loses nothing, and a large
  keyframe can take longer than 250 ms on a slow path, so the leg-B 250 ms
  deadline does not apply. The viewer holds one unit in assembly, at most
  `total` bytes.

`vectors/private-screen/chunk-v1.json` holds encoded chunks and receiver
sequences.

### 6.2 Credit

The existing `Credit` frame (0x14, u32 bytes) on stream 1, viewer to device.

- **Units of 1,024.** The device charges 1,024 per chunk, whatever its length,
  and the viewer returns 1,024 per chunk. A `Credit` of 0, or one that is not a
  multiple of 1,024, closes the screen stream with 4414.
- **The window.** `SCREEN_WINDOW_CHUNKS` = 96, so `SCREEN_WINDOW_BYTES` =
  98,304. The first `Credit`, sent right after `AttachDesktop`, sets the
  window. The device keeps a balance: each chunk sent takes 1,024, each
  `Credit` adds its amount, and the balance never exceeds 98,304 (the excess
  is dropped). The device sends a chunk only with at least 1,024 in balance.
  So at most 96 chunks are ever in flight, whatever a viewer grants.
- **Credit on arrival, not on decode.** The viewer returns credit as each
  chunk is copied into its assembly buffer, coalesced: a `Credit` carrying
  everything owed goes out when 16 chunks are owed, or 8 ms after the oldest
  owed chunk arrived, whichever comes first. A unit larger than the window (a
  250 KB keyframe is about 252 chunks) keeps flowing: no unit waits on its own
  completion for credit.
- **Withheld only while the decode handoff is full**, and then owed, not
  lost. When the viewer's handoff to its decoder is at its bound (32 units),
  it stops returning credit for chunks that arrive. When the decoder admits a
  unit and the handoff drops below the bound, the viewer sends everything
  owed in one `Credit` frame. The decoder drains the handoff without credit,
  so there is no cycle.

### 6.3 Pacing on the device

- Units waiting for credit sit in the device's backlog for at most 100 ms
  (`backlog.rs`). Older deltas are dropped and the next unit sent is a
  keyframe or a sharp refresh.
- The device measures goodput as credit returned per second and feeds it to
  the encoder's measured-link path. A credit stall longer than 100 ms raises
  `Congested` to the helper (`desktop-helper.md` kind 9).

### 6.4 Interleaving

The device sends its control frames (call results, events, closes) between
chunks, at most one chunk late; they never wait behind a whole unit. Input
travels viewer to device, on queues video does not use; the device reads it
off the link before video work.

### 6.5 Why 96 and 2

Per link, 96 chunks use at most 96 of the relay's 256 datagrams per pair, 192
of its 256 budget units, and 96 of the device's 512 shared outbound entries.
Two video links use 192 of those 512, so terminals keep 320. P7 measures 64,
96 and 128; the window never rises above what leaves 25% of each queue free,
and a per-link outbound queue may replace the 2-link cap only if P7 shows
terminals unaffected.

## 7. Input and control

- **Input only on a control link holding the lease.** `VideoInput` (0x43) has
  no lease field, so the lease is device state and never named by the viewer.
  The device posts input only from the one `op = 3` link that holds the
  controller lease. Input from any other `op = 3` link is dropped and counted.
  `VideoInput` on an `op = 2` link closes the screen stream with 4414 and posts
  nothing.
- **The control indicator is the device's.** A viewer `VideoInput` of kind 5
  (`Control`) closes the screen stream with 4414 and leaves the indicator as
  it was. Only the device's own lease changes show or hide it (`wire.md` §9).
- **Handover (D294).** Every accepted `desktop.session.control` answers the
  two-member object of §5.1, as this table says. `controller` is whether this
  link holds the lease after the call; `asked` is whether the call recorded a
  request.

  | Call | Lease before | Effect | Answer |
  |---|---|---|---|
  | `take` | nobody, or this link | this link holds the lease | `{"controller": true, "asked": false}` |
  | `take` or `ask` | another link | a request is recorded and the holder gets a controller event with `request: "pending"` | `{"controller": false, "asked": true}` |
  | `ask` | nobody | nothing; the asker may `take` (after its 2 → 3 statement if it watches) | `{"controller": false, "asked": false}` |
  | `ask` | this link | nothing | `{"controller": true, "asked": false}` |
  | `give` | this link | the lease moves to the latest asker if that link is `op = 3`; otherwise, or with no request pending, it is released and a watch asker takes it after its 2 → 3 statement | `{"controller": false, "asked": false}` |
  | `keep` | this link | a pending request is declined (the asker gets `request: "declined"`); with none pending, nothing | `{"controller": true, "asked": false}` |
  | `give` or `keep` | nobody, or another link | none | `refused` |

  A holder idle for 5 minutes with a request pending loses the lease, and the
  asker gets a controller event.
- **Release on every end.** Link drop, 3 → 2, a handover, the signer's removal
  from the roster (Close 4403), the local Stop and local use of the device:
  each releases held keys and buttons on the device before anything else.

## 8. Reasons and close codes

The device sends reasons inside the tunnel, so the server can drop one but
cannot forge it. The viewer maps any unknown value to `unavailable`. Server
text never reaches copy. Copy and retry timing are in the paper (§8.2) and go
through COPY.md in P5.

| Reason | From | Meaning |
|---|---|---|
| `unavailable` | lease, tunnel, device | relay down, link dropped, a link cap reached, a refused grant |
| `no_private_route` | lease | the device lacks `PRIVATE_SCREEN_CAPABILITY` |
| `device_update_needed` | lease, tab | no `SIGNED_OPENS`, or a device leg-A `Hello` without bit 4 |
| `unverified` | tab | no roster anchor in this browser |
| `signer_unknown`, `roster_behind`, `device_unpinned` | device | as `signed-open.md` §7 |
| `permission` | device | the account is not the grant's person, or does not own this device |
| `screen_off` | device | Screen sharing is off on the device |
| `screen_locked` | device | no console user, or the screen is locked |
| `os_permission` | device | Screen Recording, or for control Accessibility, not granted |
| `source_gone` | device | the window or display is gone |
| `viewers_full` | device | 5 viewers on this source |
| `refused` | device | anything else, including a bad signature, a datagram attach, a duplicate `session` |

Close codes on a screen stream:

| Code | Meaning | Reads as |
|---|---|---|
| 4403 | access ended: the signer left the roster | `signer_unknown` |
| 4410 | window closed | `source_gone` |
| 4411 | console user changed | `screen_locked` |
| 4412 | session lost; the viewer re-leases and re-proves | `unavailable` |
| 4414 | not permitted on this link: no verified statement, input on a watch link, a viewer `Control` input, a bad `Credit` | `refused` |

Any other code reads `unavailable`. Code 4414 keeps U12's name (`open not
proven`) on terminal streams; on a screen stream it covers the cases above.

## 9. Where screen sharing is turned on

Screen sharing is a setting on the device, stored by the infraternal agent
there, **off by default**, with the OS permissions and the local Stop. The
server has no switch that can turn it on. Step 10 reads it.

## 10. Capability bits

Core bits and plugin lanes share one Hello caps word. Bits 0 to 7 are core,
bits 8 to 55 are native plugin lanes (below `MAX_NATIVE_STREAM_CAPABILITY =
1 << 56`), and the high core range is:

| Bit | Name | Owner |
|---:|---|---|
| 56 to 59 | free | |
| 60 | `PRIVATE_SCREEN_CAPABILITY` | U9 (this contract) |
| 61 | `SIGNED_OPENS` | U12 (`signed-open.md` §8) |
| 62 | `BROWSER_PEER_CAPABILITY` | #893 |
| 63 | `LIVE_IDENTITY_ROTATION` | #898 |

- **Leg B.** A device sets bit 60 only where its infraternal agent serves
  screen links (macOS with the desktop feature and the macOS tunnel end). A
  screen device also sets bits 61 and 62. `validate()` refuses a plugin lane
  on bit 60.
- **Leg A, inside the tunnel.** On a screen link the device's `Hello` sets
  `DESKTOP_VIDEO` (bit 4) and `SIGNED_OPENS` (bit 61). A viewer that gets a
  `Hello` without either stops with `device_update_needed`, whatever the
  lease said.
- No compatibility path: there is no server screen path to fall back to
  (D491 Q6, D422 amended).

## 11. Vectors

`contracts/vectors/private-screen/` holds the vectors, made by `generate.py`
with the Python standard library only. It reuses the throwaway keys, roster
and signer of `vectors/signed-open/` (`composite_ref.py`), so kind-3
statements are signed exactly as U12's are.

```
python3 -I contracts/vectors/private-screen/generate.py --check   # the cargo-free gate
python3 -I contracts/vectors/private-screen/generate.py           # rewrite after a contract change
```

| File | Holds |
|---|---|
| `device-v1.json` | the keys, and the base screen device: pin, roster with this device's host record and its owner, the link, the screen grant, the screen setting, console and OS permission state, sources, viewers and live links |
| `open-accept-v1.json` | first statements of kind 3 a device accepts: list, watch and control, at the edges of each limit |
| `open-early-v1.json` | refusals at steps 0 to 7, each changing one thing from the valid watch statement |
| `open-late-v1.json` | refusals at steps 8 to 15: a bad signature under every refusing device state (all `refused`, step 8), then each device-state refusal |
| `mode-v1.json` | a first statement, then a later one: allowed changes, refused changes that end the link, and a refused 2 → 3 that keeps the watch link |
| `grant-v1.json` | `browser_peer.open` requests with and without `purpose`, and screen grants that must be refused |
| `chunk-v1.json` | `VideoChunk` frames muxed on stream 1 for units of several sizes (the longest frame is 1,021 bytes), receiver sequences that must end the stream, and credit ledgers |

`--check` re-derives every file byte for byte, re-checks each signature claim
with the reference verifier, and runs a small reference model of §3.3, §4,
§6.1 and §6.2 over every vector to confirm its expected answer. Signed kind-3
rows from the product's WASM signer, checked by the device's Rust code, come
with P2 (paper §11.2).
