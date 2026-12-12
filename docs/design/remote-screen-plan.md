# Screen sharing

J1534 · 2026-12-01 · [#580](https://git.kayg.org/kayg/infraternal/issues/580)

Code and release recipes checked at `origin/dev` commit
`1024ef69a7141d45566b548e0a0e90b8a74653ee`. This is a plan for the owner
grill. The release claims below come from the recipes and D329. Live
deployment and end-to-end behavior were outside this source audit.

D431 names the feature Screen sharing, with three kinds: Screen, App, and
Browser. Open Add → studio-mac → Screen / App / Browser. An App can have a
title such as “studio-mac → Figma”.

## What exists on dev

| Part | What the code does | Where to look |
| --- | --- | --- |
| Mac screen source | Lists apps and active displays. Captures one window or one selected display with ScreenCaptureKit. VideoToolbox encodes H.264 or HEVC. A tile lane can send exact pixels for small changes. A signed companion runs in the logged-in user's session, including for the root install. | [Inventory](../../crates/plugins/desktop/native/Inventory.swift), [capture](../../crates/plugins/desktop/native/SurfaceCapture.swift), [encoder](../../crates/plugins/desktop/native/Encoder.swift), [source registration](../../crates/infraternal-agent/src/plugins.rs), [helper contract](../../contracts/desktop-helper.md) |
| Mac input | Uses Accessibility and event posting for keys, pointer and scroll. Shows a local control indicator. Local input pauses remote input for two seconds. Window geometry can follow the viewer and is restored on close, subject to the window manager. The Mac app can help the user grant OS permissions. | [Input](../../crates/plugins/desktop/native/Input.swift), [geometry](../../crates/plugins/desktop/native/Geometry.swift), [Mac permission flow](../../apps/macos/Core/AppModel.swift) |
| Session and relay | The infraternal agent runs the source; the server holds the logical session, caches a decodable frame and bounded follow-up data, and manages viewers and the controller. The browser's dedicated mux WebSocket goes to the server. The server uses the authenticated node link for source traffic. A viewer disconnect can reattach, while explicit close in the product can stop the capture. Stopping the server or disabling its feature retires its sessions. | [Server and socket](../../crates/plugins/desktop/src/server.rs), [session](../../crates/plugins/desktop/src/session.rs), [browser adapter](../../apps/tracer/src/canvas/appwin/adapter.ts), [browser stream](../../apps/tracer/src/canvas/appwin/stream.ts) |
| Web viewer | The signed-in canvas has an on-demand picker for apps and individual displays. Its worker uses WebCodecs and OffscreenCanvas. It supports keyboard, pointer, scroll, cursor updates and viewer-side view-only. Display picks exist today. The D294 Display 1 / 2 / All flow and shared connection across display windows still need work. | [Picker](../../apps/tracer/src/canvas/appwin/picker.ts), [viewer](../../apps/tracer/src/canvas/appwin/body.on-demand.ts), [decode worker](../../apps/tracer/src/canvas/appwin/decode.worker.on-demand.ts), [input protocol](../../packages/protocol/src/desktop-input.ts) |
| Apple apps | The Mac app supports host setup and permissions. Its Console opens the web app. The iOS project has app and tunnel code. Both need an integrated native desktop viewer. The desktop crate's CLI client is a probe. | [Mac Console](../../apps/macos/App/CanvasArea.swift), [iOS project](../../ios/README.md), [desktop probe](../../crates/plugins/desktop/src/bin/client.rs) |

The top-level Cargo `desktop` feature is opt-in. Since #921 (D422 as
amended 2026-12-11, D491) the server crate has no `desktop` or
`native-streams` feature, and the signed Linux **server** cannot relay a Mac
source: a screen travels only on a private path the server cannot read. The
removable Linux **host** payload omits `desktop`, and source registration is
macOS-only. The signed arm64 macOS **host** recipe uses
`--no-default-features --features remote,desktop,plugin-mesh` and packages
`infraternal-desktop-helper` and `InfraternalCaptureHelper.app`. The
desktop crate splits `source` and `server` features. [Release feature sets](../../scripts/release/feature-sets)
· [Linux release packaging](../../scripts/package-release)
· [Mac release packaging](../../scripts/macos-release)
· [Cargo features](../../crates/infraternal/Cargo.toml)

Build inclusion, runtime enablement and local OS consent are separate. The
web has an owner-only server-wide switch for native Screen sharing and a separate
browser preference. The Mac has its own helper and OS permission checks.
The preview query flag is ignored in production builds. A peer-wide screen
access policy, a local approval prompt for each new viewer and an RFB
listener are gaps. [Server switch](../../apps/tracer/src/canvas/settings-rows/server-features.ts)
· [Browser gates](../../apps/tracer/src/canvas/appwin/flag.ts)
· [Mac component](../../crates/plugins/desktop/src/manifest.rs)

The existing owner preview uses the relay. The recorded preview missed the
16 ms added-latency target and did not pass a clean ten-minute soak.
Reconnect after a browser drop has coverage. Full source-network loss,
phone quality and scale still need proof. [Preview runbook](../operations/app-window-owner-test.md)

## Gaps by platform

NetBird v0.84.0 gives a peer an off-by-default built-in server and a web
viewer. Signed-in access uses a session key. The local person can allow
control, allow viewing or deny. The prompt denies after 60 seconds and can
be disabled for unattended use. The viewer handles keyboard, pointer and
text clipboard. It can also reach an external password-only VNC server
with that server's own authentication. The platform comparison below is
based on the public docs. [Release](https://github.com/netbirdio/netbird/releases/tag/v0.84.0)
· [VNC docs](https://docs.netbird.io/manage/peers/vnc)

| Source | Current infraternal path | Host gaps and comparison |
| --- | --- | --- |
| macOS | Native App and Screen sources, video plus tiles, keyboard and pointer, Screen Recording and Accessibility. | Add a peer opt-in and check the device permit at the node. Add text clipboard and prove display hot-plug, mixed scaling and switching. Confirm behavior on lock, logout and user switch. NetBird shows the logged-in Mac's main display at half Retina resolution. |
| Linux X11 | No production capture or input source. | Add current-display capture under the logged-in user, measure encode choices, add keyboard, pointer and X11 clipboard, and reuse the peer opt-in and prompt. Prove display selection. NetBird documents current-screen access on Linux. |
| Linux Wayland | No production capture or input source. | Measure PipeWire capture and encoder copies. Use the desktop portal for screen selection and supported remote input. Prove permissions, clipboard and multi-output on named compositor versions. Local portal consent remains required when the compositor asks. NetBird's VNC docs give no separate Wayland support matrix. |
| Linux headless | No virtual desktop or framebuffer-console path. SSH is available. | Add a private Xvfb or equivalent desktop for a specific, authorized OS user. Give it a defined start, reattach and stop lifecycle. Test keyboard, pointer, clipboard, encode cost and clean exit with no leaked per-user state. Default to disabled, with a separate explicit unattended rule for the named user. NetBird offers Xvfb or dummy Xorg desktops and can fall back to a Linux text console, with control where supported. Console access is a separate scope decision. |
| Windows | No native screen source or input path. | Later, scope capture and encoding, signed-in session and lock behavior, input, clipboard, opt-in and local consent. NetBird documents primary-screen viewing, control and special keys. D221 gives Windows an external VNC fallback before native capture or RDP. |
| FreeBSD | No native screen source. | Keep outside the first slices. NetBird documents current-screen and virtual desktop flows. Its **text console** is view-only. External RFB can be considered through the normal compatibility matrix. |

[Wayland ScreenCast portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.ScreenCast.html)
· [Wayland RemoteDesktop portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.RemoteDesktop.html)
· [NetBird platform matrix](https://docs.netbird.io/manage/peers/vnc#what-works-where)

For the **web viewer**, keep the measured WebCodecs path for native video.
Complete automatic text clipboard sync under the clipboard permission,
reconnect and the D294
multi-display UI. Test keyboard layouts, modifier release, pointer position
after resize and touch behavior. D200 and D294 already set phone trackpad
mode, a direct touch switch and special keys. Keep VNC decoding on demand as
D292 specifies. For **native macOS and iOS**, reuse the session and
permission interfaces through the native client core. Add a native
video/display surface and RFB rendering path as their shells are ready.
Test Mac keyboard and mouse, iPhone touch and external keyboard, clipboard
and display changes. Land Mac before iOS under D163. The phone web viewer can
be tried before the native viewer.

## Session ownership and admission

D104 keeps the session and last usable picture on the serving side across
viewer reconnects. D10 now sends window traffic client-to-node by default.
D416 places session state on the node and puts grant signing and discovery
with the coordinator. Move the desktop session registry, capture lifetime,
last decodable picture or RFB framebuffer, and controller lease to the
source node. For an external RFB target, the chosen node with access to
that target owns the upstream RFB connection and the same kind of session.
Use one owner per session across path changes. [D104, D10 and D416](../../DECISIONS.md)

- The coordinator authorizes new grants under D333 and D410. The node
  verifies the separate CA-certified grant signature and binds permission
  to the authenticated viewer/device, node, source or target, OS user,
  permitted actions and validity. Keep one action registry across clients.
  Opening a direct connection with uncertain identity still needs D333 proof.
- D429 keeps Screen sharing in Community. Team controls belong in
  Enterprise. The Community plan covers permit checks, OS permissions
  and an immediate local Stop action. Recording, forced view-only and
  attended approvals are outside this implementation.
- Separate viewer detach from End session. Check admission for every new
  connection. A brief reconnect can reuse a matching, still-valid session
  under the limits below. Clear held keys,
  buttons and queued input on detach or controller change. Keep a bounded
  refresh picture at the node and repair from a fresh keyframe or RFB
  snapshot before applying later changes. Pause hidden or unobserved media
  where the source allows it.
- Under D427 and D432, direct and end-to-end encrypted relay are the two
  lasting paths. Keep the existing server path as a temporary rollout
  exception only for traffic encrypted end to end from the viewer to the
  node. Coordinator-readable media blocks the rollout. Remove the fallback
  once every shipped client works directly and
  14 days pass without a fallback. The node owns the session on every
  path. Under D163 the future browser peer runs encrypted mesh packets
  over WebTransport or WebSocket to a relay. Validate this against the
  browser-peer work on #580.
- In a coordinator outage, established authorized access keeps working
  under D416. Test reconnect with cached node identity and valid existing
  authority. New grants and policy changes need the coordinator. Apply
  host-side disable immediately and coordinator revocations when received.
  Set the offline revocation and expiration rules in the grill.

## External VNC and RFB compatibility

D200 and D221 keep native capture for our hosts and VNC for consoles and
hosts without a usable source. D282 settles the client foundation. Build
our own RFB client. D292 settles mirrored decoding: the Rust holder retains
the canonical pixels and the on-demand browser worker applies compact
updates after a snapshot. WebCodecs stays on the native video path. A
transcode can be measured if the owner revisits the pipeline. The inbound
RFB server for third-party viewers is deferred.

D432 limits the external client slice under D292 Q3 to our viewer
connecting to the built-in Screen Sharing service on macOS 26+. Choose
**Display 1**, **Display 2**, or **All** inside our viewer. Use the built-in
service for the approved fallback when native Mac permissions are missing.
Keep target credentials under D293. Scope access to the configured Mac,
cap framebuffer and decoder work, and fuzz
the RFB parser. Check the device permit and authenticate the target account
when opening an upstream connection. Verify the Mac identity before the
first password is fetched. Prove the display information needed for the
three viewer choices on the built-in service. [VNC design and corpus](../../research/vnc/DESIGN.md)
· [RFC 6143](https://datatracker.ietf.org/doc/rfc6143/)
· [Apple Screen Sharing guide](https://support.apple.com/en-sg/guide/mac-help/mh14066/mac)

### How a redial finds the old session

The holder gives each session an opaque ID. It records the ID with the
viewer's authenticated device and infraternal account, the target account,
the Mac's verified identity or pinned host key, the vault ID, the
credential entry ID, the credential version and the signed permit. An
edit to the saved password changes the credential version even when the
entry ID stays the same. The viewer presents the ID when it returns. The
holder checks the device, account and current permit on every reattach. The
ID only locates the holder state.

If the viewer drops and the Mac connection stays open, reattach
automatically and send a fresh picture. Locking Secrets leaves an open
session connected. If the Mac connection drops, start redial automatically.
Before using the credential, check that the target still proves the same
identity. Match the target account, vault ID, entry ID and credential
version. Confirm the permit still covers that Mac and account. If Secrets locked, the
holder pauses and shows “Unlock Secrets to reconnect.” The viewer asks for
fresh approval and unlock for this session. The holder checks the binding
again before reading the saved credential and continuing. Cancel leaves
the session disconnected. Clear held input when either connection drops
and send a full picture on return.

A changed address can resume if the holder can still verify the same Mac.
A changed or unverified identity stops the redial and shows “Couldn’t
reconnect. The Mac’s identity could not be verified.” A missing entry or a
different vault, entry or version stops the redial and shows “Couldn’t
reconnect. The saved credential changed.” Start a new session to choose a
new target or to approve the current saved credential. A revoked or expired permit ends the session. The first Mac
walk must prove target identity before allowing automatic credentialed
redial.

| Candidate or reference | Evidence available |
| --- | --- |
| First-party client with mirrored decode, the D282/D292 direction | The old #223 QEMU browser-decoder baseline at 1280×800 observed 0 RFB update bytes in 8 s at one and five viewers. First pixel was 817.08 ms initially and 748.55–896.93 ms for later viewers. Full-frame join and valid input-to-pixel numbers are missing. These numbers predate a product implementation. |
| Holder-side JPEG updates or H.264 transcode | The #23 Mac Screen Sharing spike measured send-to-canvas proxy p50/p99 of 172.5/246.0 ms for JPEG and 189.2/269.1 ms for H.264, 200 events each. The old path took 158.7 ms p50 for TCP open plus the RFB banner. The H.264 sample saw 75,812 KiB peak sampled RSS in its FFmpeg child. The marker test gives a comparison of that setup. It does not measure physical input-to-photon. |
| `vnc-rs`, LibVNCClient, TigerVNC | #23 surveyed this Rust library and the two native GPL clients for protocol and integration coverage. It gives no comparable latency, memory-at-scale or static size run for these three. noVNC is a browser reference and Guacamole is a proxy reference. Under D282 these are interop or benchmark references. A dependency choice would require reopening the decision and collecting those numbers first. |

[QEMU baseline and log](https://git.kayg.org/attachments/78fea5d5-75ba-43d2-9206-f31d257d3047)
· [QEMU research](../../research/vnc/DESIGN.md)
· [Mac RFB spike](../../research/vnc/SPIKE-C.md)
· [Library survey](../../research/vnc/REPORT.md)

Carry forward D292's 128 KiB gzip on-demand bundle cap, ≤50 ms p95
input-to-pixel and ≤300 ms join. Report cold connection and warm
full-frame rejoin separately, and show RTT. For both source types measure
input-to-pixel and input-to-photon, text clarity, bitrate, idle and active
CPU, memory, energy on iPhone and behavior under loss. Use the owner's
1–2 sessions first, then 50 sessions and up to five viewers per session
under D117/D124. One 4-megapixel RGBA snapshot costs 16 MiB, or 800 MiB at
50 sessions before scratch, encoders and queues. Measure shared and
per-viewer costs before setting capacity. [D117, D124 and D292](../../DECISIONS.md)

The VNC holder caps its framebuffer at 16 MiB and its staged wire update at
16 MiB plus up to 131,076 bytes for framing and compression overhead.
Zlib rectangles expand directly into the held picture, within the checked
rectangle size. A first refresh with one full-size
raw rectangle reads directly into the unpublished framebuffer. Later updates
keep the last complete picture available and yield after 256 KiB of reads.
Viewer writes have a 1 MiB plus 4 KiB byte budget and at most 1,024 queue
entries. The holder reserves separate space for releases and one refresh.
The retained protocol buffers fit within 34 MiB per session on 64-bit
targets. This excludes allocator overhead and temporary clipboard decoding.
The wire clipboard and expanded clipboard each have a separate 1 MiB cap.
Check clipboard permission before decompressing it. Measure encoder, OS
socket, and viewer buffers separately.

## Small slices and owner checks

After the backend grill, use the existing app shell and shared components
for desktop and phone mockups. Get approval before implementation. Use a
signed build on a disposable host and the test server for owner walks.

| Slice | What the owner can try |
| --- | --- |
| 1. Mac screen on the existing route | Install the signed Mac host and enable screen access for that peer. Open one display in the browser and verify that a device without a permit is denied. Try missing permissions, type and scroll in the test app, move the local mouse, disable sharing and see the viewer close. Run the latency and soak checks before calling it ready. |
| 2. Node-held Mac session | View the same display on the new route when the browser peer is ready. Drop Wi-Fi or switch relay, reattach without a stale click or a second capture, and try an existing session through a coordinator outage. Check that held keys and buttons clear on disconnect. |
| 3. macOS Screen Sharing | Connect from our viewer to the built-in service on a test Mac with a disposable account. Choose Display 1, Display 2 and All inside our viewer. Drop the viewer and return to the current picture. Lock Secrets while connected, drop the Mac connection, then unlock to resume. Disconnect again and edit the saved password in place. Check that redial stops, gives the reason and asks for a new choice. Try Cancel, a changed target identity, a replaced entry, resize and End session. |
| 4. Text and displays | Copy and paste text in each direction with clipboard permission. Repeat without it. Switch between two displays and All on a mixed-density Mac, and unplug one. Try the trackpad and key row in phone Safari. Add the D294 control handover and test rejection. |
| 5. Linux current screen | Start with one X11 desktop and prove admission, capture, input, clipboard and reconnect. Add one Wayland compositor after its portal and encoder measurements. Try denial in the portal and switching the local user. |
| 6. Linux virtual desktop | Open a desktop for one authorized test user on a headless node, reattach and end it. Try a wrong username and confirm that there is no access to another user's session. Check cleanup of the desktop and its resources. |
| 7. Native Mac, then iOS viewers | Open the same screen using the native app, switch display and paste text. Reconnect across a network change and check input with an external keyboard. Windows capture and RDP follow their own grill. |

## Questions for the owner

1. **What should the native path retain during a coordinator outage?**
   D104 and D416 preserve the holder and existing access. Recommend ending
   sharing on lock, logout or user switch in the first slice. Agree on
   permit lifetime and offline revocation lag with the #580 session-grant
   work.
2. **Who can enable sharing on a node?** Recommend an off-by-default node
   setting with a local Stop action and device permits for access.
3. **Which Linux experience comes first after macOS Screen Sharing?**
   D200 gives native Linux priority after the initial VNC work. We can
   prove one signed-in desktop first or bring a virtual desktop forward
   for headless use. Recommend X11 on one named
   distro, then one named Wayland compositor, then virtual desktop.
   Confirm the first distro and whether text console belongs in scope.

D432 amends D292 Send/Get. Text syncs automatically in both directions
when the session has clipboard permission. Keep OCR and typing text as
separate D293 actions.

## Door 2. Deferred standard RFB server on the Mac node

The owner deferred connections from third-party viewers to our Macs.
J1539 ends with review of the existing wire changes. The draft below
records questions for a later slice.

Owner direction, 2026-12-01 ([#580](https://git.kayg.org/kayg/infraternal/issues/580)).
The Mac node serves both the native viewer and standard RFB viewers. The
first-party RFB client and server share one portable, on-demand VNC plugin
under `crates/plugins/vnc`. D282 selects a first-party client. The owner
also chose first-party code for the server. Build-check the plugin for
macOS, Linux and Windows. Mac is the first platform to serve real pixels.
Linux follows. Windows work here is limited to wire code portability.
The existing viewer is the product UI until the new shell lands.
D429 puts Screen sharing in Community. Recording, forced view-only and
attended approvals belong to Enterprise and are outside this plan.

- **Capture and session.** Share one ScreenCaptureKit producer per active
  source. Feed native video from the existing encoder. Feed RFB from the
  same capture buffers before video encoding. Hold the current picture and
  viewer state on the node. Keep capture size at source pixel resolution
  when RFB is active. Keep a bounded newest-picture slot for each consumer
  so an RFB write cannot delay the capture callback or native video. An All
  display view can compose the display sources. A single-window share stays
  scoped to that window and its allowed surfaces. Export no other pixels.
- **Admission.** Accept standard TCP RFB only from the mesh
  dataplane. Use the authenticated inbound peer identity. Both doors use
  the shared access rule and the J1527 signed permit. For a standard
  viewer, push the permit to the node and match it to the mesh device as
  in J1541 §2.8. The node checks the target and actions before asking for
  the machine account. Rule revocation and local Stop close active
  viewer connections. Locked and login screens need a separate helper
  design before they enter the plan.
- **Machine account.** On 2026-12-02 the owner required both a mesh device
  rule and an OS account username and password. Verify the account on the
  target through Open Directory on macOS or PAM on Linux. Match the
  authenticated account to the requested OS session before capture.
  Keep the password only for the local OS check. Clear temporary copies
  promptly and keep it out of logs, storage, process arguments and the
  coordinator. Bound authentication attempts per device and on the node.
  Legacy VncAuth only sends a challenge response without a username. A
  wire method that carries the OS login over an authenticated encrypted
  channel is required. The first mode and viewer are open below.
- **Wire and inputs.** Start with RFB 3.8. Send Raw to every conforming viewer.
  Negotiate ZRLE and Tight and measure the selected updates. Use CopyRect
  only when a viewer has the required source pixels for that rectangle.
  After a drop, send a complete baseline to the new connection. Reuse the
  Mac controller lease and release held keys and buttons on detach. Map
  keysyms, pointer masks and scroll through the existing input checks.
  Apply the clipboard action at the node before reading or writing the Mac
  clipboard. Under D432, sync text automatically with that permission and
  suppress echoes. Use standard Latin-1 clipboard and negotiated Extended
  Clipboard for UTF-8. Bound compressed and expanded clipboard data. File
  transfer and audio need their own protocol scope.
- **Checks.** Record encodings and security types offered and used by
  each viewer approved for the later slice. Exercise device-rule denial,
  wrong credentials, reconnect, local Stop, lock and display changes.
  Measure cold first frame, reconnect, physical
  input-to-photon, CPU, bandwidth and per-viewer memory with real Mac
  capture. Track the D292 gates for the loaded VNC viewer (128 KiB gzip),
  input-to-pixel (50 ms p95) and join (300 ms). Capture the security type,
  RTT, display size and exact test method with each result.

### Door 2 questions for a later slice

#### Which viewer and security mode come first?

The owner requires a device permit and a target OS account. The later
slice needs a viewer that can send the OS account details over an
authenticated encrypted channel. Confirm the first viewer and how it
verifies the Mac before choosing a wire mode.

#### How does a standard viewer choose its capture source?

Standard RFB has no portable picker for the host’s apps or displays.

- **A.** Put one source in each permit. For example, issue one permit for
  Display 1 and a separate permit for the editor window. Pick the source
  before opening the third-party viewer.
- **B.** Give a device a host-wide permit and define a separate source
  selector. For example, expose a different endpoint per display. This
  adds discovery and lets a single permit cover more pixels.

**Recommendation.** A. Start with one display or one app.
Define mixed-density All after measuring it.

#### How long may a dropped viewer reconnect?

D104 and D416 keep the session on the node. A new RFB connection still needs
its own OS authentication and a full framebuffer update.

- **A.** End the attachment immediately. A laptop that loses Wi-Fi briefly
  starts a new capture session.
- **B.** Retain the attachment for up to 30 seconds for the same mesh device,
  OS account, source and valid permit. A five-second Wi-Fi drop can resume
  the capture after OS authentication. Revocation, local Stop and account
  or source changes end the attachment immediately.

**Recommendation.** B. Treat 30 seconds as the first value to measure.
Release held input on detach and deliver a full refresh on return.

[RFC 6143](https://datatracker.ietf.org/doc/html/rfc6143)
· [RFB extension reference](https://github.com/rfbproto/rfbproto/blob/master/rfbproto.rst)
· [Open Directory password check](https://developer.apple.com/documentation/opendirectory/odrecord/verifypassword%28_%3A%29?language=objc)
· [Direct node service contract](https://git.kayg.org/kayg/infraternal/src/branch/j1527-node-sessions/contracts/node-service.md)
· [Shared rule design](https://git.kayg.org/kayg/infraternal/src/branch/j1541-grants-simple/docs/design/grants-simple.md#28-storage-and-enforcement)
