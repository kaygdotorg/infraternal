# Private screen sharing over the mesh (U9)

<!-- SPDX-License-Identifier: AGPL-3.0-only -->

**Job:** JU9-PLAN. **Issue:** #902 (follows #893 S4, #895 U12, #897).
**Decisions:** D491 (Q5, and the 2026-12-11 amendments "server reads nothing"
and "the server path goes before its replacements"), D422 as amended
2026-12-11 ("cut it now, accept the outage"), D436, D498, D500 to D503, D431,
D432, D494, D254, D232, D309, D292. **Status:** design paper r3 (answers Neon r1 to r3). Nothing here
is built. Code anchors are on `origin/dev` `d849b5612c` unless a line names
another ref.

## 1. In plain words

#893 S4 takes the server out of screen sharing. It unregisters every
`desktop.*` action on the server, drops the server's frame cache and leaves
the screen window saying "Screen sharing is off until it can run privately."
This paper puts screen sharing back on a path the server cannot read.

- The device that shows its screen (today only a Mac) holds the whole
  session: capture, encode, the last keyframe, the viewers and who controls.
- Each viewer opens its own end-to-end tunnel to that device, the same kind
  of tunnel a web terminal uses after #893. Pixels, window titles, app names,
  icons and input travel only inside it. The server relays ciphertext.
- The viewer's own device key signs each open (U12 kind 3). The device
  checks it against its pinned roster before it captures anything.
- With no private path, the window says so and keeps trying. It never falls
  back to the server, and there is no switch to allow it.

The transport inside the tunnel is the one that ships today. Whether a
different transport would be faster is D491 Q5, a measured owner choice
(§12, MQ1).

## 2. What exists today

### 2.1 The screen pipeline (unchanged by this paper)

| Fact | Where |
|---|---|
| Mac capture: ScreenCaptureKit into IOSurface, BGRA sRGB, queue depth 3, pointer not captured, a one-slot mailbox keeps only the newest frame. | `crates/plugins/desktop/native/SurfaceCapture.swift:2-5`, `:138-151` |
| Encode: hardware VideoToolbox H.264, real-time mode, no frame reordering, no periodic keyframes (`MaxKeyFrameInterval` = Int32.max). HEVC exists only behind a `--hevc` flag the Rust side never passes. | `native/Encoder.swift:186-209`; `crates/plugins/desktop/src/native.rs:629-634` |
| Bit rate: average max(500 kbit/s, w×h×3 bit/s); cap 1.5× over 1 s; on congestion cut to 70%; with a measured link, 85% of it, held 60 s. | `Encoder.swift:192`; `native/CaptureState.swift:335-399` |
| Sizes: 2 to 4,096 px per side, at most 4 Mpx; 1 to 240 fps, from the display's refresh (default 120). | `Encoder.swift:187-188`; `native/Inventory.swift:277-284` |
| Sharp refresh 0.25 s after motion stops, at 4× budget, as delta passes (3 after small changes, 8 after heavy motion in real-time mode). | `CaptureState.swift:178-193`, `:228`; `SurfaceCapture.swift:317` |
| Tile lane: exact RGBA pixels (raw or DEFLATE) for changes up to min(65,536 px, 4% of the frame), token bucket of 0.25 s of bit rate (at least 64 KiB). | `native/FrameDamage.swift:109-133`; `native/FramePixels.swift:716-771` |
| Helper to agent: `desktop.sock` 0600 with a peer UID check; `len:u32be ver kind payload`, at most 4 MiB, non-video at most 64 KiB; kind 70 is an encoded frame, 9 `Congested`, 11 viewer park/resume. | `contracts/desktop-helper.md:11-66` |
| The agent's source bridge: cross-user for root installs, signature-checked helper for rootless. | `crates/infraternal-agent/src/plugins.rs:251-292`, `:946-960` |
| Input: mouse, scroll, key, release, text, control. Typed characters go one scalar at a time. Held keys are released on blur and pointer loss. Local use of the Mac pauses remote input for 2 s and releases held keys. | `crates/infraternal-protocol/src/desktop.rs:213-214`; `packages/protocol/src/desktop-input.ts:49-81`, `:118-123`; `native/Input.swift:3-4`, `:258-281` |
| Browser decode: WebCodecs, `optimizeForLatency`, codec string from the H.264 SPS only; decoder queue 2, pending 32 units or 100 ms; repair requests at least 300 ms apart. | `apps/tracer/src/canvas/appwin/decode.worker.on-demand.ts:48-57`, `:91-109`, `:214`, `:258` |

### 2.2 The session and relay that #893 S4 removes

| Fact | Where |
|---|---|
| The server holds the session: latest keyframe plus a `recent` deque bounded by 1 s, 128 units or 1 MiB; at most 5 viewers; the controller lease; one keyframe repair per stale viewer (100 ms). | `crates/plugins/desktop/src/session.rs:116-169`, `:241-249`, `:287-288`, `:800-966`; `backlog.rs:40-49` |
| The browser opens a second lazy `MuxConnection` on `/v1/ws` with the desktop bit (leg-A bit 4) and attaches with `Frame::Desktop(Attach{Reliable})`. | `apps/tracer/src/canvas/product.ts:370-375`; `appwin/stream.ts:303-313`, `:378`, `:395`; `crates/plugins/desktop/src/server.rs:625-645` |
| Server actions: `desktop.session.parameters`, `.windows`, `.icon`, `.session.start`, `.stop`, `.control`, `.status`, `.clock`; registered with a 50-session cap. | `crates/plugins/desktop/src/server_manifest.rs:39-145`; `crates/infraternal-server/src/lib.rs:270-271`, `plugins.rs:1517-1518` |
| Source actions on the agent: `desktop.source.start`, `.stop`, `.windows`, `.status`, `.clock`, `.icon`, stream `desktop.capture`. | `crates/plugins/desktop/src/source_manifest.rs:33-64` |
| The viewer polls `desktop.windows` every 2 s (backing off to 30 s), icons through `desktop.icon`, status every 500 ms (120 ms while the pointer moves). | `appwin/machines.ts:44-58`, `:160`; `appwin/app-icons.ts:95`; `appwin/stream.ts:43-74` |
| Wire: tags 0x40 to 0x48 (Attach, Video, Size, Input, Repair, Fragment, Pressure, AttachAccepted, native Fragment); video at most 4 MiB − 42; close 4410 window closed, 4411 console user changed, 4412 session lost; delivery Reliable or Datagram. | `crates/infraternal-protocol/src/desktop.rs:8-41`, `:110-115`, `:278-367`; `contracts/wire.md:716-820` |
| The datagram delivery is compiled but never chosen (`stream.ts` sends "reliable"). | `appwin/stream.ts:303-313` |

After S4 the server has none of this. What remains is the source side on the
Mac (helper, bridge, `desktop.source.*`) with nobody allowed to call it: #893
A4 refuses every `desktop.*` call on a server link.

### 2.3 The mesh tunnel a viewer would ride

| Fact | Where |
|---|---|
| The browser peer runs WireGuard (`gotatun::noise::Tunn`) in WASM with no socket. Inside, each segment is IPv4/UDP with an 8-byte header (flags, sequence, length). Tunnel MTU 1,100; segment payload 1,024 B; messages up to 4 MiB. | `crates/infraternal-browser-peer/src/lib.rs:15-23`, `:59-77`, `:402-432`, `:705-745` |
| **No TCP, no window, no congestion control.** One in-order reassembler: a gap or a bad segment resets it and errors. It is safe only because every hop (WSS, leg B) is ordered and reliable. | `lib.rs:662-701`; `crates/infraternal-server/src/browser_mesh.rs:52-53` |
| Browser send: each WireGuard datagram is one WebSocket message; at 4 MiB `bufferedAmount` the socket closes (4008). Receive concatenates and copies each message out. | `packages/browser-peer/src/index.ts:113-121`, `:722-831`, `:835`, `:892` |
| Server relay, node to browser: 256 datagrams per pair with `try_send`; a full queue **unlinks the pair**. Browser to node waits for room. 64 KiB WebSocket message cap. | `browser_mesh.rs:107-113`, `:320-326`, `:1149-1184`, `:1366-1367` |
| Relay byte budgets, counted in 1 KiB units plus 128 B per entry: 256 KiB per pair, 4 MiB per host, 64 MiB global; browser streams wait for budget, never drop. | `crates/plugins/relay/src/relay.rs:46-54`, `:404-425`, `:985-1000` |
| Device side: `MAX_LINKS` 64; `LINK_QUEUE` 512 inbound per link (full removes the link); one 512-entry outbound queue shared by all links; `MAX_PQ_IN_FLIGHT` 2. | `crates/infraternal-agent/src/browser_peers.rs:77-90`, `:189`, `:301-303` |
| Leg A inside the tunnel: the device answers `Hello` with `caps: 0`, serves only `ssh.session.open` and one `AttachTerm`; any other control frame is an error. | `browser_peers.rs:652-656`, `:695-699`, `:746`, `:816-858` |
| **`browser_peers` is Linux only**, and so are `node_service` and `node_terminals`. Every screen source is a Mac. | `crates/infraternal-agent/src/lib.rs:30-34`, `:68-75` |
| The extension carries tunnel bytes worker → content script over a `runtime.Port` (structured clone, a copy), then content script → page by `ArrayBuffer` transfer; page → worker is copied. Limits: worker 32 terminals, page 8. | `apps/browser-extension/build.ts:39-40`; `src/content-bridge.ts:22`, `:65`, `:78`; `tab.ts:144-149`; `background.ts:61` |
| No measurement exists of the real browser path (WASM, relay WebSocket, device): no bytes/s, RTT or echo numbers. The nearest is native loopback: 8.4/25.0 µs echo p50/p99, about 4.7 KB per tunnel. | `research/agent-tunnel/REPORT.md:150-185` |
| No native screen viewer exists in the Mac or iPhone app; the Mac Console opens the web app. | `apps/macos/App/CanvasArea.swift:32-33`; `ios/` (none found) |

#893 S1 (`eb34f24bd4`, on `jno-srv-term`) added `BROWSER_PEER_CAPABILITY`
= `1 << 62` in a new high core range and bounds plugin lanes below
`MAX_NATIVE_STREAM_CAPABILITY` = `1 << 56`. New core bits go in that range
(§9.1).

### 2.4 What we already measured (issue #146)

| Stage | Number | Source |
|---|---|---|
| Relayed path total, input to paint, excluding network (M2 Max, p50) | 29.6 ms, against the 16 ms added-latency target (D309) | J1078 report |
| Draw to capture callback | 6.8 to 11.1 ms | J1078, round 7 |
| Pixel history | 0.12 to 1.45 ms | J1078 |
| Hardware encode (M1) | 4.6 ms + 2.9 ms per Mpx; 8.6 ms at 1.56 Mpx steady; real-time mode 6.4 to 6.8 ms | J1078; `CaptureState.swift:309-312`; `FrameDamage.swift:99-102` |
| Tile lane, 32×40 px | 0.04 ms, 1.0 KB | J1078 |
| Browser receive to decode (p50) | 0.7 to 2.9 ms | #146 (co-located replay) |
| Production relay, capture request to decode (960×600, p50/p95/p99) | 205.7/237.1/263.2 ms, ±99 ms clock uncertainty | #146 live-latency-partial |
| QUIC under 150 ms RTT, 8 KiB units at 30 fps, p50/p95 | reliable 0%: 76.4/79.5; 3%: 76.5/228.9. Datagram 3%: 76.3/78.3 | #146 transport table |
| Ten moving sessions on the Mac | 248.9 MiB in total (24.9 MiB per session) and 6.94% of one core per session (OS and GPU excluded) | #146 slice 1 |
| Wire facts that constrain the mesh path | `Attach` (0x40) is 17 bytes with no credit field; `Pressure` (0x46) and `AttachAccepted` (0x47) are leg B only and unknown to the TypeScript codec; `Input` (0x43) has no lease field; viewer-origin `Input::Control` (kind 5) is refused; `Fragment` (0x45) carries at most 1,024 B plus a 41 B header, and the browser ignores it | `contracts/wire.md:726-736`, `:760-766`, `:808-814`; `crates/infraternal-protocol/src/desktop.rs:290-297`, `:360-367`; `appwin/stream.ts:440` |
| Keyframe at 1.56 Mpx | 249 to 251 KB; a sharp refresh keyframe 446 to 610 KB, delta passes 124 to 224 KB | J1078; `CaptureState.swift:172-177` |

## 3. The model

- **The source device owns the session** (D104, D416, and
  `remote-screen-plan.md` "Session ownership"). Capture, encode, the last
  keyframe, the viewer list (at most 5) and the controller lease live in the
  infraternal agent on that device. Nothing about a session lives on the
  server. The device already sees its own pixels, so holding them there
  exposes nothing new.
- **One tunnel per screen window.** A viewer window leases a browser mesh
  link to the source device, exactly as a #893 web terminal does, and runs
  leg A inside it. Video, input, window lists, titles and icons are leg-A
  frames on that link. Several windows on one page open several links; one
  slow window never delays another, and a terminal never shares a link with
  video (J1078: "video cannot delay a terminal echo" stays true).
- **Signed opens.** The first call on the link is U12's `terminal.prove`
  with `kind = 3` (screen), carrying the source and the mode in
  `target_detail` (§5). The device starts nothing before it passes.
- **Paced by the device.** The tunnel has no congestion control and a full
  relay queue kills the link (§2.3), so the device sends video as chunks of
  exactly one tunnel segment each, only within a credit the viewer returns as
  chunks arrive (§6). The credit also gives the encoder its link estimate,
  through the existing "measured link" path.
- **What stays with the server.** The lease, the relay pairing, and the
  metadata `untrusted-server.md` §3 already lists: which person opens a
  screen on which device, and when. No pixels, no titles, no app names, no
  input, no frame cache, no session state.

## 4. The flow

```
viewer (tab, extension, app)          server (ciphertext only)          source device (Mac)
 1  roster check of the device (JPIN/U5, roster-only, #893 r5 §4)
 2  POST /v1/mesh/browser-lease {host, purpose: "screen"}  ──▶ checks bit, rules (availability)
                                                           ──▶ browser_peer.open{screen grant}
 3  ◀── lease {link, node_wg, session}                     ◀── link reserved, no capture yet
 4  relay WSS + PQ hello + WireGuard ═══════════════ ciphertext ═══════════════ responder
 5  Hello ──────────────────────────────────────────────────────────────────▶
    terminal.prove {kind 3, op, source, binding} ───────────────────────────▶ checks §5.3
    AttachDesktop {session, Reliable}, then Credit (pipelined) ─────────────▶ starts or joins capture
 6  ◀── Hello{caps: bit 4}, prove ok, keyframe, deltas, tiles as VideoChunk (paced, §6)
 7  Input (controller only), VideoSize, VideoRepair, Credit; stream-0 calls (§5.5) ──▶
```

- Steps 1 to 4 are #893's terminal lifecycle unchanged: the async socket
  source, single-flight connect, hidden-tab parking (D422), the private retry
  and the reasons. Screen windows use that code, not a copy of it.
- The picker (the list of apps and displays) uses the same flow with
  `op = list` (§5.1). Its link stays open while the picker is open and ends
  when it closes. It is never kept warm.
- Step 5 is pipelined in one flight, as U12 §4.3 does for terminals: no extra
  round trip. A failed first prove answers its reason, drops every queued
  frame and ends the link; nothing is captured.
- `AttachDesktop` keeps its 17-byte leg-A body (`contracts/wire.md:728`).
  The initial window travels as the existing `Credit` frame right after it,
  not as a new field. `AttachAccepted` and `Pressure` stay leg B only and
  never appear on a mesh link (§2.4).
- Reconnect: a dropped link re-leases and re-proves. The device keeps the
  capture for `REATTACH_GRACE` (15 s, `source_worker.rs:113`) and sends the
  cached keyframe on return. Held keys and buttons are released at the drop,
  as today (`relay.rs:114-142` behaviour, moved to the device).

## 5. The signed open for screens (U12 kind 3)

### 5.1 `target_detail` for kind 3

U12 §4.1 reserves `kind = 3` and `target_detail` ("refused until U9"). U9
defines it. Fixed width, big endian, 10 bytes; any other length is refused.

| Offset | Bytes | Field | Rule |
|---:|---:|---|---|
| 0 | 1 | `op` | 1 = list (picker: displays, apps, window titles, icons), 2 = watch, 3 = control |
| 1 | 1 | `source_kind` | 0 for `op = 1`; 1 = display, 2 = app window |
| 2 | 8 | `source_id` | 0 for `op = 1`; display ID or window ID as the device listed it |

- The statement's `session` is the lease's ID for this link. `os_account`
  must be empty: the screen is the console user's, fixed on the device.
- `op = 3` (control) includes watching. "Watch only" (D494) is `op = 2`.

### 5.2 Changing mode on a live link (`open_index` above 0)

U12 §4.2 lets a link carry further statements with a strictly rising
`open_index`. For kind 3 only these are allowed:

- **Only 2 → 3 and 3 → 2.** `op = 1` links never change op, and a watch or
  control link never becomes a list link. Anything else ends the link.
- **Same everything else.** `source_kind`, `source_id`, `signer`, `account`
  and `session` must equal the link's first statement. Else the link ends.
- **3 → 2** releases the controller lease if this link holds it, and
  releases held keys and buttons on the device first.
- **A refused 2 → 3 keeps the watch link.** If the new statement's signature
  checks but a live check fails (for example `os_permission` for
  Accessibility), the device answers `Result{ok:false, reason}` and the link
  stays a watch link. This narrows U12 §4.3's "a failed prove ends the link"
  to the first statement and to statements whose syntax or signature fails;
  those still end the link.

### 5.3 The device's checks, in order

Cheap and public checks first, **device state only after the signature**.
Otherwise a hostile server could send a statement with a garbage signature
and learn from the reason whether the screen is locked, whether a window
exists or whether sharing is on.

1. U12 §7.1 steps 0 to 6 (pin, codec, deployment, target, binding, grant
   fields, roster with catch-up). These use only the device's pin and the
   public roster. **The grant has a purpose.** `browser_peer.open`'s
   request (`OpenRequest`, `browser_peers.rs:110-135`, which refuses
   unknown fields) gains `purpose`: `"terminal"` or `"screen"`. A request
   without `purpose` reads as `"terminal"`, so P2 lands before the server
   sends the field and today's terminal grants keep working; P4 makes the
   server send `purpose` on every grant, terminal and screen. The default
   stays: an omitted `purpose` can only ever mean a terminal grant, which
   gives a server nothing it couldn't already ask for, and a screen is
   never opened without an explicit `"screen"`. A screen grant
   carries `person`, `session`, `browser_wg`, `target_host`, `pair_token`
   and the tunnel addresses, and **no** `opens`, `account` or `login`; it is
   refused if any of them is present. On a screen link the device accepts
   only `kind = 3` statements with `session` equal to the grant's `session`
   and `account` equal to the grant's `person`; on a terminal link it
   refuses `kind = 3`. As in U12 §7.1 step 4, a `kind` or `session`
   mismatch is `refused` and an `account` other than the grant's `person`
   is `permission`; both end the link. So a terminal lease never opens a
   screen and a screen lease never starts a shell.
2. `target_detail` decodes as §5.1; `os_account` is empty; for
   `open_index` above 0, §5.2's rules.
3. The signer's account may view this device's screen. **Default: only the
   account that owns this device in the roster** (U5 IFR2 `owner` on host
   records). Else `permission`. This reads the public roster only, so it
   leaks nothing the server doesn't have. Server rules widen nothing until
   U13 (MQ2).
4. U12 §7.1 step 8: the composite signature. Else `refused`.
5. Only now, live device state, first failure answers (the 2-video-link cap of §6.2 is checked with these):
   1. Screen sharing is on for this device (§8.1). Else `screen_off`.
   2. A console user is signed in and the screen is unlocked. Else
      `screen_locked`.
   3. Screen Recording is granted; for `op = 3` also Accessibility. Else
      `os_permission`.
   4. For `op` 2 and 3: the source exists now. Else `source_gone`.
   5. Viewers of this source are below 5. Else `viewers_full`.

### 5.4 How sessions are keyed on the device

The server mints the lease `session` per link and never learns `source_id`,
so the device does not trust it to group viewers:

- A capture, its keyframe cache and its `REATTACH_GRACE` are keyed on the
  device by `(account, source_kind, source_id)`. Two links of the same
  account on the same source share one capture; a link of another account
  never joins it (with MQ2 (a) there is only one account anyway).
- The lease `session` is per link. A second live link presenting a
  `session` already in use on the device is refused (`refused`).
- The owner rule of U12 §7.3 becomes: a link joins a running capture only
  with the same `account` as the key above.

### 5.5 What a link may do after the prove

Leg-A frames on the link's screen stream (stream 1, one per link) and calls
on stream 0. Anything not in the row ends the link with `refused`, except
where the last column says otherwise.

| Link proved with | Screen stream (viewer → device) | Stream 0 calls and events | Otherwise |
|---|---|---|---|
| `op = 1` | none | calls `desktop.source.windows`, `desktop.source.icon` | link ends |
| `op = 2` | `AttachDesktop` (`session_id` = the proved `session`, stream 1), `VideoSize` (the viewer's size; resizes the source only for the controller), `VideoRepair`, `Credit` | calls `desktop.session.status`, `desktop.session.clock`, `desktop.session.stop` (this link only), `desktop.session.control {ask}`; events `desktop.session.pointer` (shape and hotspot), `desktop.session.controller` (who controls, a handover request) | `VideoInput` closes the stream with 4414 |
| `op = 3` | all of `op = 2`, plus `VideoInput` kinds 0 to 4 | all of `op = 2`, plus `desktop.session.control {take, give, keep}` | `VideoInput` kind 5 (`Control`) closes the stream with 4414 (`contracts/wire.md:763-766`) |

- **Input from the controller only.** `VideoInput` has no lease field
  (`desktop.rs:327-351`), so the device accepts input only from the one link
  that currently holds the controller lease; input from any other `op = 3`
  link is dropped and counted. The lease is device state, never named by
  the viewer.
- The call and event names reuse today's server action names so the web
  code keeps its shapes; on a mesh link they are served by the device, and
  their inputs and outputs are defined in P0's contract.
- **Attach names the link, not the source.** `AttachDesktop` carries a
  16-byte `session_id` and the delivery byte, no source
  (`desktop.rs:179-182`). On a mesh link its `session_id` must equal the
  link's proved `session`, else the link ends. The device then attaches the
  capture keyed by the link's proved `(account, source_kind, source_id)`
  (§5.4); nothing in a viewer frame can name another source.
- **One screen stream, id 1.** A screen link carries exactly one screen
  stream, and its id must be 1 (the first client-opened odd id). Any other
  stream id for `AttachDesktop` ends the link. This keeps the stream-id
  varint at one byte, which §6.2's chunk stride relies on.

## 6. Transport inside the tunnel

### 6.1 What ships, and what it means

The tunnel is ordered and reliable end to end because WSS and leg B are. So:

- **Delivery is Reliable only.** The existing `Datagram` mode (skip a lost
  frame, repair with a keyframe) cannot ride this tunnel: the reassembler
  errors on a gap (`lib.rs:662-701`), and the WSS relay never loses one.
  The device refuses `AttachDesktop` with delivery 1 (datagram) on a mesh link.
- **Loss means head-of-line delay, not a skip.** On a lossy last mile the
  TCP under the browser's WSS retransmits, and every later frame waits. The
  closest number is #146's reliable QUIC at 3% loss: p95 229 ms against 78
  ms for datagrams. The browser has no UDP, so every browser path crosses
  the WSS relay until a different transport is chosen (MQ1).

### 6.2 Chunks, credit and pacing (new, required)

Three queues on the path count datagrams or small units, and two of them end
the link when they fill:

| Queue | Limit | When full | Where |
|---|---|---|---|
| Server relay, node → browser, per pair | 256 datagrams | **unlinks the pair** | `browser_mesh.rs:320-326`, `:1173-1184` |
| Relay byte budget, per pair | 256 KiB in 1 KiB units, each datagram charged `ceil((len + 128) / 1024)` units | waits | `relay.rs:46-54`, `:404-409` |
| Device outbound, shared by all links | 512 datagrams | waits | `browser_peers.rs:189` |

So the unit of pacing is the **datagram**, and every video datagram must be
full. That rules out the existing `Fragment` (0x45): its 1,024 B of payload
plus a 41 B body header and the frame and stream headers exceed one 1,024 B
tunnel segment, so every fragment would become two datagrams, one of them a
runt (Neon r1 finding 2).

- **A new single-segment chunk.** P0 adds `VideoChunk` (tag 0x49, mesh
  links only) with the body: u64 sequence, u64 capture_ns, u8 keyframe,
  u32 total, u32 offset, chunk bytes. Its stride is fixed in the contract so
  that the whole leg-A frame (length varint, stream id, tag, 25-byte header,
  bytes) is at most `MAX_SEGMENT_PAYLOAD` (1,024 B, `lib.rs:74`). With the
  screen stream fixed at id 1 (§5.5): 1-byte stream id + 2-byte length +
  1-byte tag + 25-byte header + 992 B = 1,021 B, so the stride is 992 B
  (`crates/infraternal-protocol/src/lib.rs:428-430` computes the mux
  length). A test asserts one tunnel segment and one
  WireGuard datagram per chunk. Tiles and small deltas that fit one chunk
  are one chunk. 0x45 stays leg-B datagram only.
- **Datagram size and charge.** One chunk is one data message of about
  1,104 B on the wire (1,060 B inner packet padded to 16 plus 32 B of
  WireGuard overhead), charged 2 relay units (BUILD: the test pins the exact
  size and units).
- **Window, in chunks.** `SCREEN_WINDOW_CHUNKS` = 96 per link. That holds
  at most 96 of the browser queue's 256 datagrams, 192 of the pair's 256
  relay units and 96 of the device's 512 shared entries, leaving room for
  control frames, input replies and keepalives in every queue (BUILD:
  measure 64, 96 and 128; fail closed: never above what leaves 25% of each
  queue free).
- **Credit.** Today's `Credit` frame (0x14) carries bytes
  (`contracts/wire.md:132`). On a screen stream the device charges 1,024
  per chunk and the viewer returns 1,024 per chunk. The first `Credit` right
  after `AttachDesktop` sets the window; the device clamps any grant to the
  window, so a viewer can't ask for more.
- **Credit is returned on receipt, not on decode.** The viewer returns
  credit as each chunk is copied into its assembly buffer, coalesced to one
  `Credit` per 8 ms or per 16 chunks. A unit larger than the window (a
  250 KB keyframe is about 252 chunks) therefore keeps flowing: no unit
  waits on its own completion for credit (Neon r1 finding 1). The only
  thing that withholds credit is the decode handoff being full
  (`MAX_HANDOFF_UNITS` = 32 at `stream.ts:41`, or the worker's 32 pending
  units at `decode.worker.on-demand.ts:91`). The decoder drains those
  without credit, so there is no cycle. Credit withheld while the handoff
  is full is owed, not lost: the viewer sends all owed credit in one
  `Credit` frame as soon as the worker's `"admitted"` reply brings the
  handoff below its bound (`stream.ts:444-447`, `:507-513`).
- **One unit in assembly, no deadline.** The viewer assembles one unit at a
  time, bounded by `MAX_VIDEO_BYTES`. The 250 ms assembly deadline
  (`media.rs:61`) exists because datagrams can be lost; a mesh link loses
  nothing, and a large keyframe can take longer than 250 ms on a slow path,
  so mesh links have no deadline. Chunks must arrive in order with
  `offset` rising by the stride; anything else ends the stream.
- **Interleaving.** The device sends device-to-viewer control frames
  (pointer shape, controller events, call results) between chunks, at most
  one chunk late, so they never wait behind a whole keyframe.
- **Age-bounded backlog.** Units waiting for credit sit in the device's
  existing backlog (100 ms age, `backlog.rs:40`). Older deltas are dropped
  and the next unit sent is a keyframe or a refresh, as the owner decided
  after J1078 ("age-bounded delta queue ~100 ms"). A unit already started
  is always finished.
- **Rate feedback on the device.** `Pressure` is leg B only (§2.4), so the
  device measures goodput itself as credit returned per second and feeds it
  to the encoder's "measured link" path (85% of the link,
  `CaptureState.swift:341-399`). A credit stall longer than 100 ms raises
  `Congested` to the helper, as a slow write does today
  (`source_worker.rs:1012-1016`).
- **Throughput ceiling.** Window over round trip, with 96 chunks of 992 B
  (about 93 KiB): about 15 Mbit/s at 50 ms RTT, 5.1 Mbit/s at 150 ms and
  2.5 Mbit/s at 300 ms. Today's average rate is w×h×3 bit/s: 4.7 Mbit/s at
  1.56 Mpx, 12 Mbit/s at 4 Mpx. So a large screen over a far relay runs
  below its nominal rate. The encoder adapts down through the measured
  link, and text stays sharp through the settle refresh. Raising the window
  needs larger relay queues: a measured option (MQ3), not a default.
- **Device outbound fairness.** With 96 entries per screen link, the device
  admits at most 2 video links (`op` 2 or 3) at once in the first slice
  (192 of 512 shared entries), so terminals keep 320. The cap is checked
  after the signature, next to `viewers_full`. Picker links (`op = 1`)
  send no video, count separately and are bounded at 2 per device. A third
  video link answers `unavailable` before any capture (BUILD: a per-link outbound queue may
  replace the cap if P7 shows terminals unaffected; fail closed: never a
  dropped terminal link).
- **Input is never paced behind video.** Input flows viewer to device, the
  opposite direction, on queues video does not use. On the device, input is
  read off the link before video work and posted to the helper's input
  channel directly.

### 6.3 Direct paths

A browser never has a direct path (no UDP). A future native viewer on the
mesh (U8) reaches the device directly over GotaTun when the mesh finds a
path, and through an end-to-end encrypted relay otherwise (D432 "two
paths"). The pacing above applies there too; the window can be larger on a
direct path (measure in P8).

## 7. Input events

- **Same messages as today** (`desktop.rs:213-214`): mouse (coalesced to one
  per animation frame), scroll, key, release, text, control. They ride the
  screen link inside the tunnel. Each is 1 to 18 bytes; the browser outbox
  joins writes made in the same microtask (`index.ts:121`, `:722-756`).
- **Who controls.** The controller lease moves to the device with the
  capture. Only an `op = 3` link can take control, through the stream-0
  `desktop.session.control` call (§5.5). A take on a busy capture follows
  D294's handover (ask, Give or Keep; an idle controller loses control after
  5 minutes), with the device sending `desktop.session.controller` events.
  The device accepts `VideoInput` only from the link holding the lease and
  drops it from every other link; the lease never travels in an input frame.
- **Control indicator.** `VideoInput` kind 5 (`Control`) from a viewer
  closes the stream with 4414: only the device's own lease changes show or
  hide the Mac's control indicator (`contracts/wire.md:763-766`).
- **Release on every end.** Link drop, controller change, roster removal of
  the signer (U12 §7.4, Close 4403), local Stop, local use of the Mac
  (2 s pause, `Input.swift:258-281`): each releases held keys and buttons on
  the device before anything else.
- **Text.** Typed characters stay one scalar per event; paste and clipboard
  sync (D432) are a later slice, born end to end (`untrusted-server.md` §8).
- **Pointer.** The pointer is drawn locally from the shape the device sends
  (J1118); its shape reports move from `desktop.session.clock` polling to
  the `desktop.session.pointer` event on stream 0, sent when the shape
  changes.

## 8. Failing closed

### 8.1 Where Screen sharing is turned on

Today an owner-only **server** switch enables screen sharing
(`apps/tracer/src/canvas/settings-rows/server-features.ts`). Under D491 the
server cannot grant access, and after S4 the server role is gone. So:

- The switch moves to the device: the Mac app's Screen sharing setting,
  stored by the infraternal agent on that device, **off by default**, plus
  the existing OS permissions and local Stop.
- The server switch row is deleted (P5). It cannot enable anything, and an
  off-only server switch would only be availability, which the server
  already has (MQ4).

### 8.2 Reasons and copy

One allowlist, extended from #893 r5 §2 and U12 §6.2. The reason travels
inside the tunnel when the device sends it, so the server can drop it but
cannot forge it. Lease reasons come over HTTP from the server and only ever
mean "not now". An unknown value reads `unavailable`. Server text never
reaches copy. `{device}` is the device's name, or "this device". The copy
says "device", never host or machine, and never "check", "verify" or
"confirm" (#893 r6 copy rule). Every string goes through COPY.md and a D452
grill before it ships.

| Reason | From | When | Draft copy | Retry |
|---|---|---|---|---|
| `unavailable` | lease or tunnel | relay down, link dropped, over a limit | "Can't reach {device} privately. Still trying." | #893 backoff 2, 4, 8, 16, then 30 s |
| `no_private_route` | lease | the device's agent has no screen bit (any Linux device, an old Mac) | "{device} can't share its screen privately yet." | every 5 min |
| `device_update_needed` | lease (U12 §10.1) | no signed-open bit | "{device} needs an update before it can share its screen." | every 5 min |
| `unverified` | tab | no roster anchor (#893 r5 §4, #897) | "{device} can't share its screen in this browser yet." | on anchor change |
| `signer_unknown` | device | this browser's key is not in the roster (U12) | "{device} doesn't know this browser. Approve it from the infraternal app." | none |
| `roster_behind`, `device_unpinned` | device | U12 §6.2 | U12's copy, with "share its screen" for "open private terminals" | U12 |
| `permission` | device | the signer's account may not view this screen (§5.3 step 3) | "You can't view {device}'s screen." | none |
| `screen_off` | device | Screen sharing is off on the device | "Screen sharing is off on {device}. Turn it on in the infraternal app there." | none, re-asks on "Try again" |
| `os_permission` | device | Screen Recording, or for control Accessibility, not allowed | "{device} needs permission to share its screen. Allow it in the infraternal app there." | none |
| `screen_locked` | device | no console user, or the screen is locked | "{device} is locked." | every 30 s |
| `source_gone` | device | the window or display is gone; Close 4410 mid-stream | "This window closed on {device}." | none |
| `viewers_full` | device | 5 viewers on this source | "{device} is already sharing this with 5 people." | none |
| `refused` | device | any other check, including a datagram attach, a bad signature, a duplicate `session` | "{device} refused to share its screen." | none |

Close codes on a live screen stream map to the same list: 4410 (window
closed) → `source_gone`; 4411 (console user changed) → `screen_locked`;
4412 (session lost) → `unavailable`, which re-leases and re-proves; 4403
(access ended) → `signer_unknown`; 4414 → `refused`. Any other code reads
`unavailable`.

A refusal stops automatic retries except where the table says otherwise.
Nothing offers a path the server can read (D422 amended). The screen window
reuses the #893 strip (`unreachableStrip` with `calm: true`); no new shapes
(TASTE "Reuse existing aesthetic").

### 8.3 Failure modes

| Failure | What happens | Never |
|---|---|---|
| Server swaps the device's WireGuard key | the tab's roster check fails before any lease (U5/JPIN); `unverified` or identity stop | the tab sends input or decodes frames from an unverified key |
| Server makes a lease with its own WireGuard key | no valid kind-3 prove exists for that link; the device captures nothing | a capture starts before the prove |
| Server sends a statement with a garbage signature to probe the device | §5.3 runs every device-state check after the signature, so the answer is `refused` whatever the device's state | a lock, window or setting oracle |
| Server gives two links the same lease `session` | the second is refused; captures are keyed by account and source (§5.4) | one viewer joining another's capture on server say-so |
| Server replays an old prove | the binding is the link's transcript; it fails on any other link | — |
| Server widens rules to another account | §5.3 step 3 allows only the device's roster owner until U13 | another person's screen view on server say-so |
| Server drops or delays relay traffic | credit stalls; the encoder backs off; the viewer shows `unavailable` after the link drops | a fallback to `/v1/ws` |
| Viewer stops reading | credit stops; the device holds at most one window (96 chunks) per link; deltas age out | a full relay queue; a dropped terminal link |
| Viewer grants a huge credit | the device clamps to `SCREEN_WINDOW_CHUNKS` | more than the window in flight |
| Link drops while controlling | held keys and buttons released at once | a stuck key on the Mac |
| Signer removed from the roster mid-stream | Close 4403, input released, capture parks if no viewer remains | frames to a removed key |
| Hidden tab | the stream is released after 30 s off screen (`stream.ts:43-74`); the link closes on hide (D422); 0 timers | capture for nobody |
| Device has no viewers | capture parks (helper kind 11) and stops after the 15 s grace | idle encode |

## 9. Migration and capability bits

### 9.1 Bits

- **Leg B (device to server):** a new high core bit, `PRIVATE_SCREEN_CAPABILITY`,
  set only where the agent serves screen links (macOS with the desktop
  feature, once the macOS tunnel end exists). Allocated in the high core
  range #893 S1 opened (`1 << 62` is taken by `BROWSER_PEER_CAPABILITY`,
  and #898 plans `1 << 63` for identity rotation; this paper proposes
  `1 << 60`, leaving `1 << 61` for U12, which must move its planned bit 10
  there too:
  bits 8 and up are plugin lanes, and #893 S1 now bounds lanes below
  `1 << 56`). No bit means `no_private_route`, with no `browser_peer.open`.
- **Leg A (inside the tunnel):** the device's `Hello` sets the existing
  desktop bit 4 (`desktop::CAPABILITY`, `desktop.rs:28`; `DESKTOP_VIDEO` in TypeScript) on links that may carry screens.
  A tab that gets a `Hello` without it stops with `device_update_needed`,
  whatever the lease said.

### 9.2 Old and new

No compatibility path (D491 Q6, D422 amended). Screen sharing stays off from
S4 until P2 and P3 land. Old Macs stay off until they update (lockstep,
D17). The server's `desktop` role is not brought back in any form.

## 10. Performance budget

### 10.1 Latency per frame (input to paint, excluding network)

The target is D309's 16 ms added latency; the relayed path measured 29.6 ms
p50. The mesh path removes the server's session work and adds tunnel
crypto on two ends.

| Stage | Today (relayed) | Mesh path | Basis |
|---|---:|---:|---|
| Input reaches the app and it draws | ~3.2 ms | same | J1078 |
| Draw to capture callback | 6.8 to 11.1 ms | same | J1078 |
| Pixel history | 0.1 to 1.5 ms | same | J1078 |
| Encode, 1.56 Mpx delta (tile: 0.04 ms) | 6.4 to 8.6 ms | same | J1078, J1115 |
| Device send | 0.4 ms (QUIC to server) | tunnel encrypt, ~1 to 30 segments; **unmeasured**, estimate under 0.3 ms from 8.4 µs per message native | REPORT.md, estimate |
| Server | session, authority, packet: ~0.6 to 0.8 ms | relay forward only; **unmeasured** | #146 profile |
| Browser tunnel decrypt and reassembly (WASM) | none | **unmeasured**: the main new risk | — |
| Browser receive to decode | 0.7 to 2.9 ms | same | #146 |
| **Budget for the mesh path** | 29.6 ms | **at most 29.6 ms p50 + 1 ms, and at most the base p99 + 2 ms** | gate for P7 |

So this paper does not claim the mesh path is faster. Its gate is "no worse
than the relayed base by more than 1 ms p50 / 2 ms p99 at 1.56 Mpx", and the
remaining distance to 16 ms stays with the encoder and capture work on #146.
The base must be measured on a commit before S4 (`d849b5612c` or the S4
parent), because S4 deletes it.

Also kept: D292's input-to-pixel at most 50 ms p95 and join at most 300 ms
(cold and warm reported apart, with RTT).

### 10.2 Join

Lease, PQ hello (one ML-KEM-1024 encapsulation and a composite signature on
the device), WireGuard handshake, prove (one composite verify, 58 to 68 µs
p50, U12 §8), attach, first keyframe. The terminal mesh open has no
measured number yet (#893 measures it). Budget: join at most 300 ms p95 at
50 ms RTT, cold. The first keyframe at 1.56 Mpx (about 250 KB, 252 chunks)
spans about 2.6 windows, so it adds about 2 RTT beyond its transfer time:
about 100 ms at 50 ms RTT. A warm rejoin within the 15 s grace sends the
cached keyframe the same way. P7 reports both, with the RTT.

### 10.3 Memory per session

| Where | Bound | Note |
|---|---|---|
| Device, session state | keyframe cache at most 4 MiB (typical 250 to 610 KB) + recent at most 1 MiB | moved from the server; same bounds (`session.rs`, `backlog.rs`) |
| Device, per viewer link | tunnel ~4.7 KB + at most 96 queued datagrams (~104 KiB) + reassembly of viewer messages (input, at most 64 B each) + 64-entry command queue | new |
| Device, per session total | at most about 5.6 MiB with 5 viewers, typical under 1.5 MiB | plus capture and encode, unchanged: #146 measured 24.9 MiB per moving session including IOSurfaces |
| Server, per screen link | relay queue at most 256 datagrams (~384 KiB) and 256 KiB relay budget, ciphertext | was a frame cache of up to 1 MiB + 4 MiB keyframe per session; now 0 content |
| Browser, per stream | WASM tunnel + one unit in assembly (typical 250 to 610 KB for a keyframe, at most `MAX_VIDEO_BYTES`) + decoder queues (2 decoding, 32 pending) | **renderer and WASM heap unmeasured**; P7 measures |

Expected scale: the owner's 1 to 2 sessions; tests at 5 viewers on one
source and 10 sources on one Mac (#146's run). No 50-session claim.

### 10.4 Measurement plan (P7)

On the std perf harness through the runner (Linux, x86_64), the Mac VM for
real capture and encode under its lock, and the M1 `mba` for encoder-bound
rows (binaries built on the Mac VM, never on `mba`). Reported as baselines
with the top consumers, not as deltas only.

- **Replay source on std.** Before the macOS tunnel end exists, a test-only
  source on a Linux device replays J1117's recorded packets (real
  VideoToolbox units and tiles, `research/app-windows/j1117/record.swift`)
  through the real tunnel, relay and browser decode worker. This measures
  everything except capture and encode. It is test code, never shipped.
- **Network:** netem in an isolated namespace: RTT 0, 50 and 150 ms; loss 0,
  1 and 3%; a 3 Mbit/s bottleneck (the owner's J1078 acceptance case).
- **Rows:** receive to decode and capture request to decode p50/p95/p99
  (calibrated clocks, uncertainty stated); WASM decrypt per segment and per
  250 KB keyframe in Chromium, Firefox and WebKit; credit stalls, repairs and
  keyframes per minute; goodput against window/RTT; join cold and warm;
  input to device p50/p99; device CPU and RSS per link; browser renderer and
  WASM heap per stream; relay RSS per pair; hidden tab 0 timers and 0 frames
  over 60 s.
- **Base:** the same rows on the relayed path at the commit before S4.
- **Mac VM:** the full path with real capture once P3 lands; input to
  photon is out of reach on a VM and stays on the owner's Mac.

## 11. Tests

### 11.1 Negative tests (each starts from a valid open and changes one thing)

Each must give the reason shown, and start no capture and post no input
(count helper `Capture` and input posts = 0).

| Change | Result |
|---|---|
| no `terminal.prove`, then `AttachDesktop` | Close 4414, no capture |
| prove `kind` 3 with `target_detail_len` 0, 9, 11 | `refused` |
| `op` 0, 4; `source_kind` 3; `op = 1` with a non-zero source | `refused` |
| `op = 2` link sends `VideoInput` | stream Close 4414, 0 input posts |
| `op = 3` link sends `VideoInput` kind 5 (`Control`) | stream Close 4414, indicator unchanged |
| `op = 3` link that does not hold the controller lease sends input | dropped and counted, 0 input posts |
| `open_index` 1 changes `op` 1 → 2, or 2 → 1 | link ends |
| `open_index` 1 with another `source_id`, `signer` or `session` | link ends |
| `open_index` 1, 2 → 3, valid signature, Accessibility missing | `os_permission`; the watch link stays and keeps receiving frames |
| `open_index` 1, 3 → 2 while holding control | lease released, held keys released, then watch only |
| bad signature while the screen is locked, sharing is off or the window is gone | `refused` in every case (no state oracle) |
| second live link with the same lease `session` | `refused` |
| `AttachDesktop` with a `session_id` other than the link's proved `session`; or on stream 3 | link ends, no capture |
| `op = 1` link sends `AttachDesktop` | `refused`, link ends |
| a stream-0 call outside §5.5's row for the link's op | `refused`, link ends |
| non-empty `os_account` | `refused` |
| signer account is not the device's roster owner | `permission` |
| Screen sharing off on the device | `screen_off` |
| Screen Recording not granted; Accessibility not granted with `op = 3` | `os_permission` |
| console locked or no user | `screen_locked` |
| sixth viewer | `viewers_full` |
| `AttachDesktop` with delivery 1 (datagram) | `refused` |
| `VideoChunk` with a falling or skipped `offset` (device or viewer side) | stream ends; no partial unit decoded |
| a lease with the server's own WireGuard key and no statement | 0 captures; link refused or times out |
| replayed prove from another link | `refused` |
| viewer grants 16 MiB of credit | at most `SCREEN_WINDOW_CHUNKS` in flight (counted on the device) |
| a 600 KB keyframe with a 96-chunk window | delivered whole; credit never reaches 0 for longer than one RTT plus decode handoff |
| a third video link to one device | `unavailable`, 0 captures; terminal echo on that device unchanged; a picker link still opens |
| a screen grant carrying `opens`, `account` or `login`; a terminal grant with a `kind = 3` statement; a screen grant with `kind` 1 or 2 | `refused`, link ends, no shell and no capture |
| viewer stops returning credit for 10 s | the relay pair is never unlinked; deltas age out; the terminal link on the same device keeps its echo |
| signer removed mid-stream | Close 4403, held keys released, 0 frames after |
| link drop while a key is held | key released on the device within one loop tick |
| relay drop, lease 503, wake failure | private retry; 0 `/v1/ws` constructions (URL-recording test from #893) |
| hidden tab with a restored screen window | no lease until shown; 0 frames |
| device without `PRIVATE_SCREEN_CAPABILITY` | `no_private_route`, no `browser_peer.open` call |
| device `Hello` without bit 4 | `device_update_needed` |

Positive controls: watch, control, switch watch to control on one link,
reattach within 15 s gets the cached keyframe, two links of one account on
one source share one capture, every `VideoChunk` is exactly one tunnel
segment and one WireGuard datagram.

### 11.2 Other tests

- **Blindness canary (U2).** A fixture source draws a unique marker string
  in a window title and a unique pixel pattern. After a session through the
  real relay, neither the marker nor the pattern bytes appear in the
  server's memory dump, database or logs, and no `desktop.*` action or
  `Frame::Desktop` exists on `/v1/ws` (#893's route walk).
- **Codec vectors.** `contracts/vectors/signed-open/` gains kind-3 rows from
  the WASM signer, checked by the device code (U12 §11.2).
- **Web (bun, cargo-free).** Each reason maps to its copy; unknown maps to
  `unavailable`; credit returned per chunk received (coalesced to 8 ms or 16 chunks), withheld while the decode handoff is full and flushed in one frame when it frees; `page-rules`
  copy checks (device wording, no "check", "verify" or "confirm").
- **Extension.** Reasons through the content bridge; a `screen` limit per
  page and per worker; over the limit is `unavailable`.

## 12. Morning questions (#902 U9 screen share)

Also appended to `~/orch/MORNING-QUESTIONS.md` under "#902 U9 screen
share". Every default below is what gets built.

**MQ1. Screen transport: the tunnel that ships, or a measured alternative?
(D491 Q5, foundational)**
- (a) **The WireGuard tunnel over the WSS relay, reliable and paced (this
  paper).** Ships today, one code path with terminals, no new library. Cost:
  loss stalls every later frame (reliable QUIC at 3% loss: p95 229 ms); no
  path without the server's relay for a browser.
- (b) A browser peer-to-peer media transport with its own congestion control
  and loss handling, keyed from the roster. Cost: a new foundational library
  and a second security model to check; must be measured on the Mac VM
  first, as D491 Q5 says.
- (c) An unordered segment mode in our tunnel (skip a lost unit, repair with
  a long-term reference). Cost: still over WSS for browsers, so it only helps
  native viewers on a direct path.
- **Default: (a)**, measured in P7; (b) and (c) are measured in P9 only if
  kayg asks.

**MQ2. Who may view a device's screen before rules are signed (U13)?**
- (a) **Only the account that owns the device in the roster.** Cost:
  teammates can't view each other's screens until U13.
- (b) Server-delivered rules, as terminals use until U13 (U12 §7.6). Cost: a
  hostile server can let another real person of the account view the
  screen. That person sees it; the server still doesn't.
- **Default: (a)**, fail closed.

**MQ3. Raise the relay queues so a screen can use a larger window?**
- (a) **Keep 96 single-segment chunks (about 93 KiB) per link.** Cost:
  about 5 Mbit/s at 150 ms RTT; a screen above about 1.7 Mpx runs below its
  nominal rate on far relays.
- (b) Raise the browser relay queue and the per-pair budget for screen links
  only, measured. Cost: more server memory per pair (ciphertext).
- **Default: (a)**; (b) only with P7's numbers.

**MQ4. The server's Screen sharing switch.**
- (a) **Delete it; the device's own setting rules, off by default.**
- (b) Keep it as an off-only switch for the whole account.
- **Default: (a)**: the server cannot grant, and turning things off is
  already within its power to deny service.

**MQ5. Codec.** H.264 (hardware VideoToolbox) is what ships; HEVC exists
behind a flag the product never sets and the browser only parses H.264.
- **Default: H.264 unchanged.** HEVC or another codec is a measured option
  (bytes per frame, decode support in each browser, encode time), never
  switched inside this work.

Existing questions U9 depends on, not asked again: #893 r5 §4 roster-only
(web screens are off for a browser until it has an anchor, #897); U12 MQ1
(the tab's signing key) and MQ2 (enforce at once); Q-U5DEV.

## 13. Dependencies

| Needs | Owner | State |
|---|---|---|
| Server path cut, `desktop.*` unregistered, S4 copy | #893 S4 | in progress |
| Async socket source, private retry, reasons, roster-only | #893 S6 to S8 | in progress |
| **macOS tunnel end** (`browser_peers` on macOS) | #893 §7 item 4 | not started; **every screen source is a Mac, so nothing shows until it lands** |
| Signed opens with kind 3 | U12 (#895) S1, S3, S4 | plan in review |
| Host `owner` in the roster | U5 IFR2 | branch `ju5-link-host` |
| A browser's first anchor | #897 | plan in review |
| Native viewers | U8 | not started |

## 14. Slices

Each builds and passes alone. Rust runs on build-std through the runner,
never on hd01. hd01 runs TS checks only, after grepping the tests for cargo.
Swift builds on the Mac VM under its lock.

| # | Slice | Needs | Gate | Build host |
|---|---|---|---|---|
| P0 | `contracts/private-screen.md` (§5.1 bytes, §5.2 mode changes, §5.5 link rules and the stream-0 calls and events, §6.2 `VideoChunk` (0x49) stride and credit rules, reasons and close codes, bits); `contracts/wire.md` rows; `untrusted-server.md` §5.1 screen rows point here | this paper green | `diff-practices.py docs` and `sleeps`, `no-middle-dot.py` | hd01 |
| P1 | The session on the device: move viewers, controller lease and keyframe cache from the desktop crate's `server` feature into a `source` session module keyed by `(account, source_kind, source_id)` (§5.4); the server feature is deleted | #893 S4 | `cargo test -p infraternal-plugin-desktop --features source`; §11.1 session rows | build-std |
| P2 | Screen links in `browser_peers`: `purpose` on `browser_peer.open` (omitted reads as `"terminal"`) and the screen grant shape, kind-3 prove with §5.3's order, §5.2 mode changes, §5.5 link rules and stream-0 calls, Desktop frames on stream 1, `VideoChunk` and credit, the 2-link cap, reasons, leg-A bit 4, leg-B bit; the replay test source behind `cfg(test)` | P1, U12 S1 and S3, #893 S2 | agent tests on build-std, every §11.1 device row, 0 captures on refusals; `scripts/verify fast` | build-std |
| P3 | The same on macOS, wired to the real `SourceBridge`; the Screen sharing setting row in the Mac app (off by default) | P2, macOS tunnel end | Mac VM tests; one live watch and control walk with screenshots attached to #902 | Mac VM |
| P4 | Server: `browser_mesh.rs` sends `purpose` on every `browser_peer.open` (`"terminal"` on today's grants; `"screen"` for a screen lease, with no `opens`, `account`, `login`), bit check, no session rows beyond the §3 metadata; route walk and canary | P2 | server tests on build-std | build-std |
| P5 | Web: screen windows and the picker on the mesh source; `VideoChunk` in `packages/protocol` and a one-unit assembler with credit on receipt; stream-0 calls and events; reasons, close-code mapping and copy; server switch row deleted | P2, P4, #893 S6/S7 | bun tests, tracer `tsc`; screenshots of each copy from a production mock build at 393 px and desktop, attached to #902 | hd01 (TS), std (browser test) |
| P6 | Extension: screen route through the worker, limits, reasons through the bridge | P5, #893 S8 | extension tests, tracer `tsc` | hd01 |
| P7 | Measurements (§10.4), base and mesh | std replay rows: P2, P4, P5; Mac VM and `mba` rows: P3 | numbers with top consumers attached to #902; the §10.1 gate | std, Mac VM, `mba` |
| P8 | Native viewers in the Mac and iPhone apps | U8 | later | Mac VM |
| P9 | MQ1 (b) or (c) measurements, only if kayg asks | MQ1 | — | Mac VM, std |

## 15. Residual exposure

- Served web code can use what the tab holds while it runs, including the
  pixels it decodes (D500, `untrusted-server.md` §6). The extension-verified
  tab and native viewers are the clients this fully protects.
- The server sees who opens a screen on which device and when, and traffic
  volume and timing (`untrusted-server.md` §3). Frame sizes and timing can
  hint at activity; padding is JU7's measured choice.
- The server can delay, drop or refuse anything (availability, D491).
- A device that misses a roster removal keeps accepting the removed key
  (D449, U12 §14).
