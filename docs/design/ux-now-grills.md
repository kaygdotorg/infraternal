# UX build-now grills

The owner approved these priorities on [#642](https://git.kayg.org/kayg/infraternal/issues/642) on 2026-11-28. The numbering follows the [J1372 grill](https://git.kayg.org/kayg/infraternal/src/commit/7c9e0f43167461123751443258470a5d479d9b73/docs/design/better-ux-grill.md). Item #16 records the owner's follow-up that day. Answer by question ID. Visible flows go to mockup review after the answers, then to the owner for approval before implementation. Decision numbers refer to [DECISIONS.md](../../DECISIONS.md).

## 3. Wi-Fi to 5G roaming without stalls

**Decided already.** D238 puts native iPhone first. D402 gives each node a home relay and retains D313 Q5's anti-flap rule. The aim is to keep existing sessions alive through network changes.

- **3a. When should an active session take the relay?** A network change can invalidate a working direct socket. **Recommend** immediately bridging active sessions via the home relay on a real interface or address change while re-probing direct. Alternatively, give direct a short grace period to avoid unnecessary relay use when the path still works.
- **3b. What recovery time should block release?** **Recommend** a sub-second p99 from usable new connectivity to the next terminal echo and no reconnect gestures or lost TCP sessions in controlled Wi-Fi ↔ cellular runs, with the full user-visible interruption reported separately. Alternatively, keep session survival as the gate and report sub-second recovery as a target while gathering device evidence.

**Mockup needed?** No. Exercise the handoff in a real terminal session using the current connection display.

## 5. Radio-aware sleep

**Decided already.** D81 sets a zero-idle baseline. D242 requires immediate revocation and policy tightening. D165 limits DNS to mesh suffixes. The approved idle-peer change needs a narrow amendment to D392's 25-second keepalive rule. D402 separately calls for a warm home relay.

- **5a. Which inbound connections should stay reachable while the phone sleeps?** Peer keepalives stop in either case. **Recommend** keeping one home-relay path only while an active session or policy requires inbound reachability, with a fresh authorized path on outbound demand. Alternatively, retain the slow home-relay keepalive throughout background standby for faster inbound reachability and measure its radio cost.
- **5b. When should ordinary map updates catch up?** **Recommend** merging them into the latest state on next demand or foreground, with revocations and tightening sent immediately and fresh authorization required before using a path whose policy freshness is unknown. Alternatively, flush ordinary updates on a bounded interval in the background for fresher peer paths at the cost of extra radio wakeups.

**Mockup needed?** No. Verify wakeups, first-use latency and revocation during sleep using existing surfaces.

## 4. Captive portal pause and resume

**Decided already.** D238 sets the native iPhone direction. D197 M2 separates exit routing from mesh access. #642 approves pausing on captive Wi-Fi and resuming automatically after sign-in.

- **4a. What should happen to strict exit routing during sign-in?** A failed relay probe can also mean an ordinary outage. **Recommend** entering portal pause on corroborated captive evidence and keeping ordinary traffic blocked under strict exit mode while allowing only OS-mediated portal sign-in where feasible. Alternatively, prompt the user for a temporary bypass if portal traffic cannot be isolated.
- **4b. How should sign-in and recovery be surfaced?** **Recommend** showing a quiet connection state when the app is open and relying on the iOS sign-in sheet, with automatic resume when the path clears. Alternatively, add one notification when the OS sheet fails to appear and sign-in still needs attention.

**Mockup needed?** Yes. Show portal sign-in, strict exit protection and automatic recovery on iPhone.

## 7. 10-second iPhone join from a desktop QR

**Decided already.** D238 sets the native app direction. D24 as amended by D375 A2 establishes passkey and OIDC sign-in. D333 sets step-up rules. #642 approves a passkey-minted, short-lived, single-use QR and keeps the standalone browser approval flow in the [iOS grill](ios-client-grill.md).

- **7a. Which camera opens the flow?** A self-hosted deployment can have any domain. **Recommend** starting with the installed app's scanner for reliable server selection across customer domains. Alternatively, support the system Camera through an app handoff, with an explicit app-not-installed flow and the same server confirmation.
- **7b. How should the phone confirm enrollment?** **Recommend** one screen naming the server and account, confirmed with device biometrics or passcode before redemption. Alternatively, use an explicit Join tap and rely on the fresh desktop passkey plus the OS VPN consent. Measure scan-ready to live mesh on a first install and include the OS prompt in the timing.

**Mockup needed?** Yes. Show the desktop passkey and QR states, iPhone confirmation and VPN prompt, and an expired or already-used code with a retry.

## 1. Path MTU discovery and TCP MSS clamping

**Decided already.** D163 and D346 establish the mesh and GotaTun. D397 bounds its queue. #642 approves peer path MTU discovery and clamping new TCP connections' advertised segment size.

- **1a. Which paths get measured in slice one?** Direct and relayed routes have different overhead. **Recommend** measuring both independently for active peers and returning to a conservative starting limit after a path change. Alternatively, measure direct paths first and keep a conservative relay limit until the relay slice follows.
- **1b. What should recovery cover for already-open connections?** SYN clamping affects new connections. **Recommend** requiring established TCP to recover on a lower-MTU roam using the supported packet-too-big feedback path, alongside clamping for new connections. Alternatively, stage established-flow recovery separately and define the first slice's guarantee around newly opened connections.

**Mockup needed?** No. Measure goodput and verify new and established transfers on constrained and changing paths.

## 2. Interactive-first lane on relays and Apple sending

**Decided already.** D397 retains mark-first queue control. D402 Q8 keeps relays forwarding opaque traffic with counters only, and Q9 bounds relay resource use.

- **2a. Which traffic should get the interactive lane?** The relay can observe packet size while the Apple sender can classify packets before encryption. **Recommend** a bounded small-datagram lane at the relay and classification of short interactive traffic and acknowledgments on Apple. Alternatively, use a shared size-only rule initially and accept the extra small bulk packets it admits.
- **2b. How should a busy sender share the relay?** **Recommend** per-sender fairness within a bounded interactive share, with bulk able to borrow unused capacity. Alternatively, use one relay-wide interactive budget first, with simpler scheduling and weaker isolation between senders. Compare loaded keystroke p99 and bulk goodput, including a sender dominated by small packets.

**Mockup needed?** No. Measure relay and Apple send paths with an active terminal under upload load.

## 9. In-tunnel DNS, drift repair and `infraternal dns trace`

**Decided already.** D165 and D316 own mesh suffixes only. D327 selects Hickory. [#146](https://git.kayg.org/kayg/infraternal/issues/146) places the macOS resolver at a reserved in-mesh address and leaves room for a future DNS node role.

- **9a. When should the watchdog repair a change?** DHCP can erase mesh DNS, and an administrator may deliberately change resolver settings. **Recommend** automatically restoring just the missing infraternal-owned registration while enabled, and reporting conflicts over a suffix. Alternatively, report drift and offer manual repair for every change.
- **9b. What does the trace do by default?** **Recommend** reporting local suffix selection, resolver, answer and route or policy from current state, with an explicit option for a live lookup or path check. Alternatively, do a live mesh lookup every time to catch stale local state at the cost of network traffic and variable latency.

**Mockup needed?** Yes. Review CLI output and a one-line connection status for drift, repair and conflicts.

## 11. Preview who loses access before changing a rule

**Decided already.** D164 defines directional grants, D194 puts arrows in Mesh, D216 sets edition defaults and D242 cuts newly disallowed connections immediately.

- **11a. How much loss should the preview name?** Managed sessions may be known while some peer flow state is unavailable. **Recommend** naming known active sessions and newly denied access, with the affected peer coverage shown. Alternatively, require fresh reports from all affected peers before offering a definitive preview, which can delay edits when peers are offline.
- **11b. What happens if the preview goes stale or includes your own session?** **Recommend** re-previewing on policy or material impact changes and requiring explicit confirmation when your active session would be cut. Alternatively, require independent recovery access before allowing a self-cut, which is safer for remote administration but can block deliberate revocations.

**Mockup needed?** Yes. Show the Mesh confirmation on phone and desktop and the matching CLI dry-run, including partial data, a changed preview and self-lockout.

## 13. “Why is this slow or relayed?” and Test path now

**Decided already.** D285, D391 and D402 govern path observations and selection. D385 puts connection details in the Machine pill's Connection tab. D81 sets the idle budget.

- **13a. How specific should the reason be?** Several causes can produce the same relay fallback. **Recommend** one sentence from observed evidence and one next action when supported, with “Direct path unavailable” when the cause is uncertain. Alternatively, show a labelled likely cause with the observation that supports it.
- **13b. What belongs in a two-second test?** **Recommend** attempting direct and relay reachability, showing measured RTT and reporting permission, DNS and MTU where evidence is available. Alternatively, run deeper follow-up probes up front and accept a longer wait for a fuller answer. Apply the caller's existing access scope in either case.

**Mockup needed?** Yes. Show the Connection tab, iPhone peer card, Mesh view and CLI in direct, relayed, unknown and testing states.

## 14. `infraternal server doctor`

**Decided already.** D64 governs reverse-proxied HTTPS and WebSocket traffic. D402 puts the QUIC relay first. D168 defines CA lock and D251 establishes the pre-update database snapshot. D260 keeps diagnostics first-party.

- **14a. How should it prove public ingress?** A local success can be a hairpin result. **Recommend** testing QUIC and HTTPS/WebSocket reachability from an authorized enrolled node outside the server's network, with an explicit “external check unavailable” result when none can run it. Alternatively, require the operator to choose the vantage point on every external test.
- **14b. How deep should automatic checks go?** **Recommend** cheap local and route checks at boot or relevant config change, plus a deduplicated Inbox item for actionable failures. Run longer WebSocket idle checks and full read-only backup integrity checks on demand. Alternatively, offer an opt-in scheduled deep run for operators who want earlier evidence, with its I/O cost measured.

**Mockup needed?** Yes. Review CLI transcripts and Inbox states for blocked ingress, missing external vantage, CA lock and unreadable backup.

## 15a. CI proof of zero telemetry and “What this server knows”

**Decided already.** D2 is self-hosted. D260 keeps full logs on machines and recent summaries on the server. D402 keeps relay counters only. D38 permits the content-free paid APNs wake-up path, D401 sets the release origin, and [#640](https://git.kayg.org/kayg/infraternal/issues/640) keeps proxy diagnostics on the operator's own machines.

- **15a.1. What evidence should CI require?** **Recommend** a static inventory plus an isolated egress check of shipped artifacts during idle and representative use, with configured and explicitly approved service traffic exercised as separate cases. Alternatively, start with the runtime check alone, which observes destinations directly but covers only exercised paths.
- **15a.2. How much retention control should ship with the inspector?** **Recommend** showing what is actually stored, where and for how long, with last-seen client IPs dropped on disconnect by default and an explicit opt-in to retain them for troubleshooting. Alternatively, start with an accurate read-only inventory while reviewing the retention and deletion semantics separately.

**Mockup needed?** Yes. Show storage location and effective retention on the Settings surface, including the IP control and what happens when it is turned off.

## 16. Open remote localhost links on your own localhost

**Decided already.** The owner clarified on 2026-11-28 that Cmd/Ctrl-click on a printed `http://localhost:3000` keeps that URL. On a browser machine enrolled in infraternal, its infraternal agent opens the same local loopback port and forwards it over the mesh to port 3000 on the terminal's host. D164 and D242 govern authorization and revocation. D352 and D400 record the direction toward a client-owned canvas. [#640](https://git.kayg.org/kayg/infraternal/issues/640) supplies the **Sign-in required** audience for the browser fallback. Access is for the signed-in person who opened the forward.

- **16a. How does the browser find and authorize its own machine?** **Recommend** a trusted local client bridge that binds browser sign-in to an enrolled machine and calls its authenticated local infraternal agent. Use that with today's canvas where the bridge is available, then reuse it in the client-owned canvas. Alternatively, wait for the client-owned canvas so it already knows its machine, or support browser-only pairing to a local endpoint with an equivalent enrollment and authorization check. Loopback alone does not identify the signed-in person on a shared machine. Use the local path where the client can enforce that boundary and use the sign-in-required fallback elsewhere.
- **16b. What gets detected, and what happens if the port is taken?** **Recommend** explicit-port HTTP(S) URLs in plain text and OSC 8, with exact loopback targets `localhost`, `127.0.0.1` and `[::1]`. Show the actual target of a renamed OSC 8 link. Reuse an identical authorized forward. If another listener owns the port, show the conflict and offer the authenticated fallback as a separate action. Alternatively, offer an explicitly chosen free local port and show the changed URL before opening it. In either case, activation uses the terminal host's verified identity. A local tab should never silently land on another service.
- **16c. Where is a forward shown, and when does it close?** **Recommend** an active entry in Connection showing the source machine and port, with **Close forward**. Keep it across a terminal window close while the browser uses it, expire after inactivity and close on sign-out, revocation or loss of the authorization lease. Alternatively, tie it to the originating terminal session and close it when that session ends. Review reopening the same local port for a different remote app because the browser can retain state for the reused origin.
- **16d. Which server URL should open from an unenrolled browser?** A path on the main app origin gives active dev pages the app's browser authority and may break absolute assets or WebSockets. **Recommend** a per-forward HTTPS subdomain on the server's managed edge (J1376), scoped to the opening person's sign-in, with cookies isolated from the app. Alternatively, offer a server-origin path first for a sandboxed preview with limited compatibility, then add normal dev apps on isolated origins once the edge is ready. [RFC 6454](https://www.rfc-editor.org/rfc/rfc6454.html#section-3.4)

**Mockup needed?** Yes. Show Cmd/Ctrl-click keeping localhost as printed, the actual OSC 8 target, collision, the active forward and close control, revoked access and the authenticated server URL fallback on an unenrolled machine.
