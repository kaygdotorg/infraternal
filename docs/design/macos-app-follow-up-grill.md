# macOS app follow-up grill

J1412 · #580 · 2026-11-29

The owner agreed to the bundled CLI, signed distribution, and the first
slice. Automatic updates are on by default. The owner asked to settle
onboarding, the first window's canvas, and the packet path before we
build. This round updates those parts of the [first grill](macos-app-grill.md).

## 1. What does a person see when they open the app?

Setup can happen in the main window. The same window can show the canvas
after sign-in. A menu-bar item can give quick access later.

| Screen | What the person sees and does |
| --- | --- |
| First launch | Open the main window. If this Mac has an infraternal install, show its name and server and offer **Use this Mac**. Otherwise ask for the server address. Keep the address when a request fails or the person goes back. |
| Choose what to do | Offer **Sign in** to open the workspace and **Join this Mac** to put this Mac on the mesh. Explain that joining lets the Mac act as a host when the server permits it. Pre-fill the Mac name and let the person edit it. If an install exists, use its connection and block a second enrollment. |
| Install the mesh helper | Show this step only for a fresh Mac join using the current helper. Explain that macOS will ask for an administrator to set up mesh networking. Ask for approval before requesting the server's one-time approval. Cancel returns to the join screen. |
| Approve on the server | Open the server's own passkey page. Show the server address, the Mac name for a join, and **Cancel** in the main window. Show whether it is waiting for approval or connecting. A declined or expired request leaves a **Try again** button. Keep any existing install intact. |
| Local Network | Ask when the mesh needs local peer discovery. If macOS denies access, show the effect on local peer connections, the connection state we actually have, and a link to the right settings. |
| Open the workspace | Show the saved canvas. On a fresh workspace, show the normal empty canvas and its first action. Show this Mac's mesh status. A person who signed in without joining can join later. Offer the CLI PATH link from settings or on request. |
| Capture and input | Ask for Screen Recording when the user shares an app window. Ask for Accessibility when the user enables control. Keep view-only capture available when only input is denied. |

**Recommendation.** Start with a full window and put onboarding inside it.
Offer sign-in and join as separate choices on the same server. The server's
approval flow must support the chosen mode. On return to an already
signed-in workspace, restore the last canvas. Mock up the existing
install, fresh join, sign-in only, and refused permission paths once the
owner answers.

**Question.** Should **Sign in** open the canvas without enrolling the Mac,
or should joining be required? I recommend sign-in without join. Show
the join step when someone first asks for a feature that needs the local
host.

## 2. Which canvas opens in the first full window?

A full window can host the current web canvas in WKWebView or draw the
D238 canvas with Metal. Both can use SwiftUI for onboarding and the shared
Rust client core for native work.

| Measure | Existing canvas in WKWebView | Native Metal canvas |
| --- | --- | --- |
| Memory | Count the app and the WebKit content, network, and GPU processes it starts. The web canvas keeps JS state, terminal buffers, and textures. Fixed cost and memory per terminal are open. | Count SwiftUI, Rust layout and terminal state, and Metal resources. Glyph atlases, textures, and scrollback use memory. Fixed cost and memory per terminal are open. |
| Idle CPU | Measure timers, socket traffic, and WebKit wakeups in a visible, occluded, and closed window. | A redraw on change can avoid a steady draw loop. Measure the actual client, GPU work, and wakeups under the same conditions. |
| Latency | Keeps the existing web path and prediction. Check WebKit repaint, command keys, and reconnect in the app. | Can skip web layout and draw buffers directly. The result also depends on the Rust and Swift handoff, text shaping, scheduling, and the network. |
| Feature parity | Reuses terminals, layout sync, panels, and app windows. Test passkey handoff, keyboard and input methods, clipboard, drag and drop, links, and reconnect in the wrapper. | Must add or port layout sync, terminal rendering and selection, text input, app-window frames, pan, zoom, snapping, accessibility, and recovery. Keep the server layout and wire protocol compatible with the web canvas. |
| Effort | Smaller first build. Main costs are a safe session handoff, window and keyboard behavior, update integration, and WebKit QA. Moving to Metal later needs another canvas integration. | Larger first build. It depends on the terminal and layout work in D238. A small prototype can test speed before we commit to feature parity. |

**Numbers we have.** A desktop Chromium fixture ran 25 keys in the
production web renderer at **15.00 ms p50** and **17.80 ms p99** from
keydown to glyph. The Mac VM FFI harness moved a 4 KiB buffer into Rust
in **3.478 µs** with UniFFI and **3.1 ns** with a borrowed C buffer. That
test measures a single handoff. We still need full-window memory, idle
CPU, and keydown-to-paint data for both candidates on the same Mac.
[Web renderer receipt](../verification/remote-agents-run7.md)
[Mac FFI receipts](../../research/ios-bindings/results)
[WebKit process model](https://docs.webkit.org/Getting%20Started/Introduction.html)

**Recommendation.** Start with the web canvas if auth and keyboard checks
pass. Keep the native canvas work under D238. First prove sign-in to an
arbitrary self-hosted server. Use the server's own passkey page in a
browser session. Apple requires associated domains for passkeys inside
an app's WKWebView. Design a short-lived, single-use server session
handoff to the app's web view. Bind it to the sign-in attempt and server
origin. Test expiry, cancel, and reuse. A host enrollment and a workspace
session carry different rights. Keep those credentials in their own
scopes. Offer **Open in Browser** for recovery.
[Apple's passkey guide](https://developer.apple.com/documentation/authenticationservices/supporting-passkeys/)

**Compare both before choosing.** Build both test clients on the Mac
build machine after approval. Measure them on mba with its lock held.
Use the same server, network, text, font, canvas size, and display.
Report refresh rate. Run D238's 120 Hz test on hardware that supports
120 Hz. Use 10, 25, and 50 live terminals. Measure app footprint, memory
per added terminal, GPU allocation where available, CPU time, and
wakeups. Measure keydown-to-visible-glyph p50 and p99, pan and zoom
frame times, and typing during a flood. Sample idle state five times
for 60 seconds each. Compare cold and warm launches, coverage of the
same workflows, and the work needed to close each gap.

**Question.** Can the first full window use the web canvas while we
measure Metal, or should release wait for a native canvas?
I recommend the web canvas first, subject to the sign-in proof.
Kayg owns the renderer decision.

## 3. Do we need a VPN system extension?

**The app can ship with the current packet path.** A system extension
is an Apple integration choice. Apple requires that package for a
Network Extension packet tunnel distributed outside the Mac App Store.
Our current path creates a utun through its own helper. SIP protects
parts of macOS. SIP status alone says little about whether a private
call works on an OS build. D378 permits private macOS APIs in the current
release path.
[Apple TN3134](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
[Apple's SIP guide](https://support.apple.com/en-us/102149)

| Current user-mode utun | Apple Network Extension |
| --- | --- |
| A LaunchAgent runs with the logged-in user. A small on-demand root helper creates the utun, sets routes and split DNS, and exits. Its install needs one administrator approval. | macOS creates the tunnel and applies its network settings. If the provider covers our mesh routes and DNS, we can drop the root helper for those tasks. The app still needs OS approval for the extension and VPN setup. |
| The current CLI uses this path. It keeps the host identity, shell and app-window roles, and the GotaTun path with its private batched UDP call and its fallback. | The connection can appear in System Settings → VPN. Apple supports on-demand rules and can run the system extension outside the user's login session. Shells and capture still need the host service. |
| We own startup, restart, overlapping-route checks, and compatibility with macOS and other VPNs. The path has run in Mac VM tests. Each supported macOS release still needs a signed compatibility check. | Apple provides managed VPN profiles and MDM approval for system extensions. TN3134 also lists Mac App Store options, including app-extension packaging. App Store review and API rules need their own work. A handoff needs proof for host identity, routes, DNS, and packet costs. |

[Apple VPN settings](https://support.apple.com/guide/mac-help/change-vpn-settings-mchlp1579/26/mac/26)
[Apple On Demand rules](https://developer.apple.com/documentation/networkextension/neondemandrule)
[Apple managed VPN rules](https://developer.apple.com/documentation/networkextension/netunnelprovidermanager)
[Apple MDM system-extension approvals](https://developer.apple.com/documentation/devicemanagement/systemextensions)
[Current signed branch's user-mode helper](https://git.kayg.org/kayg/infraternal/src/commit/7eb876a8a5c0cc66816c034bdee74f355b0e8ad8/crates/plugins/mesh/src/macos_helper.rs)

**SIP-on result.** The signed archive for `7eb876a8a5c0` exists on std.
NetBird SSH rejected the mba connection before login. It had no trusted
key for `mba.vpn.kayg.org:22`. The host-key rule stops work there. The
archive stayed on std. SIP, join, and mesh traffic on mba remain
unverified for this archive. Once the trusted key is in place, take the
Mac lock and check for an existing install. Use a disposable test
enrollment and a real peer in the same test mesh. Confirm SIP and the
downloaded signature. Join in user mode, send traffic to that peer, and
verify uninstall removes the fixture's service, routes, and resolver
state. Keep the owner's install and keychain outside the fixture.

**Recommendation.** Keep the current user-mode path for direct Mac
distribution. Ask for a system-extension trial when we need System
Settings VPN control, on-demand policy, managed deployment, or a path
away from the privileged helper.

**Question.** Are any of those Apple integration features required for
the first release? I recommend the current helper for slice 1 and
finishing its SIP-on check.

## Automatic updates

The owner approved automatic updates on by default. Verify our release
signature and hash under D184 and D224 before installing. Keep the app
and bundled CLI on one release. Reuse the signed host refresh path where
the app owns that install. The update mockup should show how to pause
updates and what happens during active work. The update design needs
staging, a health check, and recovery to the prior app and host version.
