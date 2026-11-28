# Better mesh UX than established mesh VPNs: owner grill

**Job:** J1372 · **Issue:** #642 · **Status:** grill only (no code) · **Decision owner:** kayg

The owner asked on 2026-11-28 to think of more ways infraternal can deliver a clearly better user experience than established mesh VPN products (Tailscale, NetBird, Headscale), building on the reserved-share idea (keystrokes and TCP stay fast even when a node is flooded).

This document proposes **15 concrete ideas** across eight areas, putting the **iPhone first** where it matters. Every proposal cites real user complaints or public documentation from established products, explains what infraternal would do differently on top of our existing stack, estimates costs, defines how to measure that it is genuinely better, and gives a recommendation (`build now`, `later`, or `no`).

Nothing here gets built without the owner's answers, a mockup where anything is visible, and explicit approval.

---

## What we already have or decided (not re-proposed here)

To avoid re-proposing existing or decided work, this grill builds *on top of* — and does not repeat — the following:

| Area | Already built or decided |
|---|---|
| Data plane & bufferbloat | GotaTun userspace engine on Linux & macOS (D163/D346), D397 mark-first CoDel AQM, J1211 side socket for small packets on Linux `fq`, J1268/J1359 pre/post-decryption scheduling research (#260). |
| Relays & NAT | D402 relay manager (QUIC DATAGRAM first, TLS/WS 443 next; pushed relay list persisted offline; deployment-CA relay leaves with no shared secret; 1 warm home relay + ≤3 standby; predicted hard-NAT pairs start relayed; <2 s failover on first missed probe; opaque session tokens; counters only). D391 server-reflexive & LAN candidates. |
| Idle & battery basics | D81 zero idle wakeups, D392 25 s keepalive (not shorter), D399 shared host-link lease for attached terminals. |
| Mesh UI & access | D164/D194 visual Mesh view with arrows; D242 immediate disconnect on revocation; D384 userspace packet filter; D199 G6 filed future extras ("why can't A reach B", preview/undo, temporary access, `mesh doctor`). |
| Naming & DNS | D165/D316/D327 Hickory mesh DNS (`<host>.internal` + custom suffix, split DNS only, never hijacks host DNS; 7-day old suffix alias per D199 G2; in-tunnel resolver address decided for macOS on #146). |
| Keys & onboarding | D166 silent 7-day key rotation with no node expiry cliff; D24/D375 A2 built-in passkeys + OIDC; D370 scoped join keys (`ifk_`) with new-network Inbox alerts. |
| Routes & exit nodes | D197 M2 exit nodes with "keep access to my local network" switch; J1324 (`subnet-ha-and-naming.md`) subnet HA failover and named overlapping routes with per-device selection. |
| iOS client | D238 + J1158 (`ios-client-grill.md`) native SwiftUI + Rust core (`infraternal-tunnel-ffi` / `infraternal-client-ffi`), 20 MiB extension budget, `ASWebAuthenticationSession` passkey enrollment, `device` host mode. |
| Self-hosting & proxy | D2 single static binary + SQLite + built-in passkeys; D251/D400/D401 warm auto-update keeping CA unlocked; D316/#640 managed Traefik reverse proxy with DNS-01 default (J1370 grill). |

---

## Summary of proposals

| # | Area | Proposal | iPhone impact | Recommendation |
|---|---|---|---|---|
| 1 | Speed you can feel | End-to-end Path MTU Discovery (DPLPMTUD) + TCP MSS clamping in GotaTun | **High** (LTE/5G & hotel Wi-Fi; iOS has one interface MTU) | **build now** |
| 2 | Speed you can feel | Interactive-first lane on relays and iOS/macOS TX | **High** (relayed cellular & phone uploads) | **build now** |
| 3 | Speed you can feel | Zero-stall Wi-Fi ↔ 5G roaming (`NWPathMonitor` rebind + instant relay bridge) | **High** (iPhone first) | **build now** |
| 4 | Phone and battery | Captive-portal auto-pause ("Portal Hold") and automatic resume on iOS | **High** (iPhone first) | **build now** |
| 5 | Phone and battery | Radio-aware sleep on iOS (zero idle peer keepalives, coalesced map updates, strict match-domain DNS) | **High** (iPhone first) | **build now** |
| 6 | Phone and battery | Smart exit-node defaults (LAN on by default, trusted-SSID exit-only pause, Control Center toggle) | **High** (iPhone first) | **later** |
| 7 | Onboarding & first join | 10-second iPhone join via desktop QR handoff | **High** (iPhone first) | **build now** |
| 8 | Onboarding & first join | Guided read-only import & zero-downtime cutover from Tailscale / NetBird | Low | **later** |
| 9 | Naming and DNS | In-tunnel resolver everywhere + DNS drift watchdog + `dns trace` | **Medium** (iOS/macOS/Linux parity) | **build now** |
| 10 | Naming and DNS | Automatic portless service URLs (`https://<service>.<host>.internal`) | **High** (tap services on iPhone with no port numbers) | **later** |
| 11 | Access control | Live blast-radius preview before deleting arrows or tightening policy | Medium | **build now** |
| 12 | Access control | One-tap Just-in-Time (JIT) expiring access arrows | Medium (approve/grant from iPhone) | **later** |
| 13 | Failure visibility | One-line plain-English "Why is it slow or relayed?" diagnosis + "Test path now" | **High** (peer card on iPhone) | **build now** |
| 14 | Self-hosting ops | Automatic self-host reachability & proxy preflight (`server doctor`) | Indirect (prevents silent iPhone relay failures) | **build now** |
| 15 | Privacy | Verifiable zero-telemetry gate + "What this server knows" inspector (and **no** to multi-hop/padding) | Medium | **build now** (inspector/gate) / **no** (multi-hop/padding) |

---

## 1. Speed you can feel

### 1. End-to-end Path MTU Discovery (DPLPMTUD) + TCP MSS clamping in GotaTun

- **The problem (with source):** Tailscale hardcodes a 1280-byte interface MTU to avoid IPv6 fragmentation, which adds ~12% extra packet/syscall overhead on clean 1500-byte LAN/WAN links — and *still* silently blackholes TCP connections on restricted ISPs, PPPoE, cellular carriers, or hotel Wi-Fi whose effective path MTU is below 1280 + outer WireGuard overhead (e.g., [Tailscale GH #10701](https://github.com/tailscale/tailscale/issues/10701), and recurring `r/Tailscale` reports of "SSH connects, then hangs the moment `ls` or `cat` prints a full screen"). Today `crates/plugins/mesh/src/mesh_mtu.rs` derives per-peer route MTUs from the *local* interface MTU (with a 1200 B fallback for unknown paths), which cannot detect an upstream bottleneck — and iOS `NEPacketTunnelNetworkSettings.mtu` only allows one tunnel-wide MTU rather than per-peer route MTUs.
- **What we would do:** Add lightweight RFC 8899 DPLPMTUD probing per active peer inside `infraternal-mesh-node` (reusing the existing `direct_probe` / relay framing, probing upward to 1420 B on clean paths and stepping down when a probe is lost while small packets succeed). Pair it with **TCP SYN/SYN-ACK MSS clamping** in GotaTun's TUN path to `peer_mtu - 40` (IPv4) / `peer_mtu - 60` (IPv6). On iOS, this lets the `NEPacketTunnelProvider` keep a clean interface MTU while every peer still gets exact per-path MSS clamping with zero blackholed SSH sessions on LTE/5G or hotel Wi-Fi.
- **What it costs:**
  - *Engineering:* ~3–5 days in `infraternal-mesh-node` (probe state machine + MSS rewrite with incremental TCP checksum update + unit/netns tests).
  - *CPU / battery:* Zero when idle (probes run only on active peers after path establish or roam, ~3–5 packets per path change). MSS rewrite touches only TCP SYN/SYN-ACK packets, not data packets.
  - *Risk:* Low; checksum bugs on SYN clamping are easy to fuzz and test against real `sshd`/TCP stacks in netns.
- **How we would measure that it is better:**
  - *Correctness:* Netns fixture with an intermediate router enforcing 1300 B, 1280 B, and 1200 B underlay MTUs and dropping ICMP Fragmentation Needed: 0 stalled TCP/SSH transfers (vs blackhole without clamping).
  - *Throughput:* Perf VM 1-flow and 8-flow TCP over a 1500 B underlay comparing 1280 B fixed MTU vs DPLPMTUD-discovered 1420 B MTU (expected +6–12% goodput and lower CPU/Gbit).
  - *iPhone:* Real cellular + hotel/throttled-MTU Wi-Fi test verifying zero hung `cat` / `git pull` sessions.
- **Recommendation:** **build now.** High payoff on both speed and eliminating a notorious silent failure mode, especially on iOS where per-peer OS route MTUs do not exist.

---

### 2. Interactive-first lane on relays and iOS/macOS TX

- **The problem (with source):** On Tailscale and NetBird, interactive SSH or terminal typing feels sluggish whenever a peer is uploading a backup, syncing photos, or sharing a congested relay. Tailscale's DERP runs over a single TCP stream per client, causing head-of-line blocking across all flows when a packet drops ([Tailscale DERP docs](https://tailscale.com/kb/1232/derp-servers)), and NetBird's relay/Coturn forwards all packets FIFO. In infraternal, J1211's side socket cut loaded keystroke p99 by 30–70% on Linux (`fq`), but J1256 proved it gave **no gain on macOS Wi-Fi** because Apple's `utun` path doesn't queue in a Linux-style `fq` qdisc — and relays currently forward datagrams FIFO.
- **What we would do:** Extend the owner's "reserved share for interactive traffic" principle to the two places where users feel it most:
  1. **Relay-side priority lane (`crates/plugins/relay`):** Give small QUIC DATAGRAMs (≤ 256 B, e.g. keystrokes, pure TCP ACKs, DNS, probes) a bounded, work-conserving fast queue ahead of bulk datagrams within each host's and relay's forwarding budget (D402 Q9). One laptop pushing a 500 Mbit/s backup through the server relay can no longer stall an iPhone's SSH session on the same relay.
  2. **Mobile/macOS TX interactive-first dequeue (`infraternal-mesh-node`):** On platforms without Linux `fq` (iOS and macOS), drain small/interactive packets (TCP ACK, small payloads, DNS, ICMP) ahead of bulk packets before handing batches to UDP send, with a strict pacing cap so bulk never starves.
- **What it costs:**
  - *Engineering:* ~3–4 days (small two-band queue in `plugins/relay` + TX dequeue order in `infraternal-mesh-node`).
  - *CPU / battery:* Negligible (size check on already-parsed packet buffer; no extra allocations or wakeups).
  - *Risk:* Low; must bound the fast lane (e.g., ≤ 20–30% of forwarding budget or deficit-limited) so a small-packet UDP flood cannot starve bulk TCP.
- **How we would measure that it is better:**
  - *Relay:* Perf VM India ↔ Germany netem profile (198 ms RTT) with 1 bulk uploader + 1 interactive keystroke/echo peer sharing the server relay: compare keystroke p99 and bulk goodput before/after (target: keystroke p99 added delay < 5 ms under relay saturation, bulk goodput within noise).
  - *iPhone / Mac:* Real MacBook Air (`mba`) and iPhone uploading bulk over Wi-Fi/5G while running `rr.py` keystroke probe (target: measurable p99 drop during upload with zero idle wakeup increase).
- **Recommendation:** **build now.** Directly delivers on the owner's priority ("keystrokes and TCP stay fast even when flooded") on the exact paths (relays and iOS/macOS) where J1211's Linux side socket cannot help.

---

### 3. Zero-stall Wi-Fi ↔ 5G roaming on iPhone

- **The problem (with source):** Walking out the front door (Wi-Fi → cellular) or switching cell towers is one of the most frequent complaints on both Tailscale and NetBird iOS clients: the VPN stays "Connected" while sockets hang on stale endpoints or dead interfaces for 15–45 seconds, often forcing the user to manually toggle the VPN off and on ([NetBird iOS tunnel stall issues](https://github.com/netbirdio/netbird/issues), [Tailscale GH #21355](https://github.com/tailscale/tailscale/issues/21355), `r/Tailscale` Wi-Fi-to-cellular threads).
- **What we would do:** In the iOS `NEPacketTunnelProvider` (J1158), wire `NWPathMonitor` directly into `infraternal-tunnel-ffi`. The moment the active interface changes (Wi-Fi ↔ cellular, or IPv4/IPv6 address change):
  1. Immediately rebind the extension's UDP sockets to the new interface (don't wait for a 25 s keepalive or socket error).
  2. For peers that had traffic in the last 60 s, **immediately route via the warm D402 home relay** as a zero-stall bridge while firing fresh candidate discovery + direct hole-punching in parallel.
  3. Trigger an immediate WireGuard handshake refresh on active peers and cancel stale in-flight DNS queries so apps retry immediately on the new path.
  4. Once direct probes pass D313 Q5's rule, seamlessly promote back to direct with zero dropped TCP connections.
- **What it costs:**
  - *Engineering:* ~3–4 days inside iOS slice 1 (`TunnelProvider` + `infraternal-mesh-node` roam hook).
  - *CPU / battery:* Zero while stationary (event-driven on `NWPathMonitor` callbacks only); a few packets per actual network transition.
  - *Risk:* Medium; iOS `NWPathMonitor` can fire multiple rapid transitions during handoff, so debounce by ~150 ms and avoid tearing down healthy sockets on benign metadata updates.
- **How we would measure that it is better:**
  - *Simulated:* Netns/VM underlay IP-switch benchmark measuring time from interface switch to next echoed keystroke (target: **< 1.0 s p99**, vs 15–45 s stall).
  - *Real iPhone:* Toggle Wi-Fi off/on on the owner's iPhone 16 Pro Max while running an active terminal session and ping probe; record p50/p99 stall duration and confirm 0 manual VPN toggles needed across 20 transitions.
- **Recommendation:** **build now** (as part of iOS slice 1). This is the single biggest "it just works" difference you feel every day on a phone.

---

## 2. Phone and battery (iPhone first)

### 4. Captive-portal auto-pause ("Portal Hold") and automatic resume on iOS

- **The problem (with source):** Joining hotel, airport, or cafe Wi-Fi with Tailscale or NetBird's Connect-on-Demand or an exit node enabled traps the iOS Network Extension in a tight retry loop against a blocked network — heating the phone, draining the battery rapidly, and blocking iOS's captive portal sign-in page from loading (`r/Tailscale` captive portal threads, [Tailscale GH #17095](https://github.com/tailscale/tailscale/issues/17095)). Tailscale v1.72 added a notification alerting the user, but you still have to manually disable the VPN, sign in, and remember to re-enable it.
- **What we would do:** When `NWPathMonitor` reports a new Wi-Fi network and the extension's first underlay probe to the server fails or receives an HTTP 3xx/captive redirect (or iOS signals `NWPath.Status.unsatisfied` / captive):
  1. Immediately enter **Portal Hold**: stop all mesh/relay/control retries (zero battery burn) and temporarily drop any default-route/exit-node claim in `NEPacketTunnelNetworkSettings` so iOS's native Captive Network Assistant sheet opens immediately.
  2. Show a single non-nagging status banner/notification ("Paused for Wi-Fi sign-in — resumes automatically").
  3. Re-check reachability only when iOS notifies path change or on a gentle capped backoff (e.g. 5 s, 15 s, 30 s, then pause until foreground/path change), and **automatically restore the mesh and exit node** the instant the portal opens.
- **What it costs:**
  - *Engineering:* ~3–4 days in Swift (`TunnelProvider`) + Rust state machine.
  - *CPU / battery:* Huge **net savings** (eliminates the worst battery-drain failure mode on iOS).
  - *Risk:* Low-medium; must never silently leak traffic intended for a strict-mode exit node while in Portal Hold — only allow the captive portal check/login, and show clearly in the UI that the exit node is paused until login completes.
- **How we would measure that it is better:**
  - *Fixture:* Local test Wi-Fi AP with a captive portal redirect (`nodogsplash` or simple HTTP redirect proxy): verify iOS native login sheet appears without touching VPN settings, extension CPU stays < 0.5% during 10 min wait, and mesh resumes within 3 s of clicking "Accept" on the portal.
- **Recommendation:** **build now** (iOS slice 1/2). Every traveler hits this and hates manually toggling their VPN.

---

### 5. Radio-aware sleep on iOS (zero idle peer keepalives, coalesced map updates, strict match-domain DNS)

- **The problem (with source):** iOS battery drain is one of the longest-running Tailscale complaints ([Tailscale GH #3363](https://github.com/tailscale/tailscale/issues/3363), [#13615](https://github.com/tailscale/tailscale/issues/13615), [#20136](https://github.com/tailscale/tailscale/issues/20136)). Tailscale maintainers have explained that three things keep the iOS Network Extension waking the cellular radio in your pocket: (1) NAT traversal/DERP keepalives, (2) continuous control-plane map updates for every peer that roams, and (3) intercepting *all* device DNS queries when MagicDNS/global nameservers are active, which wakes the extension on every background iOS app lookup.
- **What we would do:** Make iOS battery life a first-class architectural invariant (extending D81):
  1. **Zero idle peer keepalives on iOS:** Never send WireGuard keepalives to peers that have been quiet for > 60 s. Outbound traffic from the iPhone initiates a handshake on demand; inbound reachability (if ever needed) uses the single D402 home relay or APNs wake-up.
  2. **Coalesced control-plane deltas while backgrounded:** The server already knows when an iPhone `device` node is idle/backgrounded. Batch non-urgent map updates (other peers' endpoint churn) and deliver them on the next wakeup or app foreground; push **only revocations and policy tightenings** immediately.
  3. **Strict `NEDNSSettings.matchDomains`:** Unless the user explicitly turns on a global upstream DNS / exit node, set `matchDomains` strictly to `.internal` and configured mesh suffixes. Ordinary iOS background apps (Mail, iCloud, push services) bypass the extension completely — zero extension wakeups for non-mesh DNS.
- **What it costs:**
  - *Engineering:* ~4–5 days across `infraternal-mesh-node`, server map-push coalescing for `device` mode, and `TunnelProvider`.
  - *CPU / battery:* Directly minimizes both.
  - *Risk:* Low; revocations bypass coalescing so security (D242) is never weakened. First packet to an idle peer after sleep pays 1 WireGuard handshake RTT (~15–150 ms), which is imperceptible when opening a terminal or app.
- **How we would measure that it is better:**
  - *Real iPhone:* Overnight 8-hour standby test on the owner's iPhone 16 Pro Max (cellular + Wi-Fi, 20 active peers in the mesh churning endpoints) measuring iOS Battery Settings % attributed to infraternal, extension CPU seconds via `task_info`, and wakeups/hour — compared head-to-head against NetBird/Tailscale on the same phone. Target: **< 1% battery over 8 h idle** and **< 5 wakeups/hour** when quiet.
- **Recommendation:** **build now** (bake directly into iOS slice 1 architecture — retrofitting radio-aware sleep later is much harder).

---

### 6. Smart exit-node defaults (LAN on by default, trusted-SSID exit-only pause, Control Center toggle)

- **The problem (with source):** Users complain that turning on a Tailscale exit node breaks AirPlay, Chromecast, printers, and HomeKit unless they remember `--exit-node-allow-lan-access=true` (`r/Tailscale`), and that leaving an exit node on drains mobile battery ([Tailscale docs](https://tailscale.com/kb/1103/exit-nodes)). Worse, using iOS VPN On-Demand to *disconnect* the whole VPN on home Wi-Fi frequently leaves iOS routing/DNS in a broken state ([Tailscale GH #12244](https://github.com/tailscale/tailscale/issues/12244), `r/Tailscale` On-Demand threads).
- **What we would do:**
  1. Default D197 M2's "Keep access to my local network" switch to **on** (with an explicit "Strict / untrusted Wi-Fi" toggle when you want LAN isolated).
  2. Offer **Trusted-SSID exit-only pause**: on listed Wi-Fi SSIDs (e.g. Home Wi-Fi), automatically pause *only* the exit node while keeping the mesh tunnel intact — avoiding full `NEPacketTunnelProvider` teardown/re-creation and the iOS socket-hang bugs that come with it.
  3. Ship a native **iOS Control Center widget / Lock Screen toggle** (iOS 18+ `ControlWidgetToggle`) so flipping an exit node on at a coffee shop takes one swipe, never opening the app.
- **What it costs:**
  - *Engineering:* ~3–4 days (SwiftUI Control Center widget + SSID check in `TunnelProvider`; requires "When In Use" / Wi-Fi info entitlement only if user opts into SSID rules).
  - *CPU / battery:* Saves battery on trusted Wi-Fi without VPN flaps.
  - *Risk:* Low; Apple requires location permission to read current SSID on iOS, so trusted-SSID rules must be strictly opt-in with clear explanation.
- **How we would measure that it is better:**
  - *Real iPhone:* AirPlay and local printer reachable with exit node active; 0 dropped local TCP connections when walking onto home Wi-Fi with exit-only pause; Control Center toggle switches exit node in < 1 s.
- **Recommendation:** **later** (after iOS slice 1 and D197 M2 exit nodes ship).

---

## 3. Onboarding and first join

### 7. 10-second iPhone join via desktop QR handoff

- **The problem (with source):** Joining an iPhone to a self-hosted NetBird or Headscale instance means typing a long HTTPS URL on a phone keyboard, fighting an external IdP (Keycloak/Zitadel) login + OIDC redirects on mobile Safari ([NetBird Keycloak/OIDC issues](https://github.com/netbirdio/netbird/issues)), and often waiting for manual admin approval. Even Tailscale requires typing credentials + 2FA on mobile.
- **What we would do:** Build directly on J1158 Q4 (`infraternal-sign-in`'s `device-start` / `device-redeem` flow) with a **"Add iPhone" QR code** in the desktop/web UI:
  1. Signed-in user clicks **Add device → iPhone** (guarded by a fresh passkey tap on desktop, per D333).
  2. Server mints a short-lived (2-minute), single-use enrollment token and renders a QR code containing `infraternal://join?server=<url>&code=<token>`.
  3. User scans it with the iPhone camera → opens the infraternal iOS app → confirms with Face ID / Touch ID → extension generates its Secure Enclave + WireGuard keys, redeems the token, installs the VPN profile, and connects.
  4. Zero URL typing, zero external IdP, zero separate approval step. (`ASWebAuthenticationSession` from J1158 Q4 remains the standalone fallback when no desktop is handy.)
- **What it costs:**
  - *Engineering:* ~2 days (one small QR modal on web/desktop + Universal Link / URL scheme handler in SwiftUI reusing `infraternal-sign-in`).
  - *CPU / battery / risk:* Zero runtime overhead. Short TTL (120 s), single-use, passkey-gated minting, and never screenshotted/logged.
- **How we would measure that it is better:**
  - *Real iPhone:* Time-to-live-mesh from opening the app on a fresh TestFlight install to pinging a mesh host: target **< 10 seconds** and **≤ 3 taps** (scan, Face ID, Allow VPN).
- **Recommendation:** **build now** (pairs cleanly with iOS slice 1 enrollment).

---

### 8. Guided read-only import & zero-downtime cutover from Tailscale / NetBird

- **The problem (with source):** Users with 10–50 machines on Tailscale or NetBird stay locked in because migrating means manually re-entering every host, subnet route, DNS suffix, and access policy — and risking locking themselves out of remote VPSes mid-switch. (D61 covers importing SSH hosts in the wizard and D197 M4 guarantees coexistence, but there is no mesh cutover helper.)
- **What we would do:** Add `infraternal mesh import --from tailscale|netbird` (and an optional UI wizard step) that reads local `tailscale status --json` or `netbird status --json` (read-only, never modifies the other tool), lists discovered peers, subnet routes, and DNS names, generates a draft infraternal join/route plan, and includes a **"Verify before disabling"** check that confirms SSH + ping reachability over infraternal for every migrated host before suggesting `tailscale down` / `netbird down`.
- **What it costs:**
  - *Engineering:* ~4–5 days (JSON parsers for both tools + dry-run verification runner).
  - *CPU / battery / risk:* Zero runtime cost; read-only inspection cannot break existing VPNs.
- **How we would measure that it is better:**
  - *Real test:* Dry-run import of a 10-node NetBird mesh (like our own #580 cutover) verifying 100% of subnet routes and DNS names are discovered and every host passes reachability checks before NetBird is stopped.
- **Recommendation:** **later** (great growth/adoption lever once our own mesh replaces NetBird in #580).

---

## 4. Naming and DNS

### 9. In-tunnel resolver everywhere + DNS drift watchdog + `dns trace`

- **The problem (with source):** DNS is the single most common source of silent failure in Tailscale and NetBird: Tailscale overwriting `/etc/resolv.conf` (`Linux DNS config not ideal`, [Tailscale Linux DNS blog & docs](https://tailscale.com/kb/1188/linux-dns)), NetworkManager/Docker/DHCP silently clobbering split DNS scopes, macOS exit nodes wiping system resolvers ([Tailscale GH #12244](https://github.com/tailscale/tailscale/issues/12244)), and NetBird iOS stalling with `ERR_NAME_NOT_RESOLVED` ([NetBird iOS DNS issues](https://github.com/netbirdio/netbird/issues)). When a name fails to resolve, users have no built-in way to see *which* resolver answered or why.
- **What we would do:** Extend the owner's 2026-11-21 macOS decision (#146: answer DNS at a reserved address inside the mesh range from the tunnel packet path, no loopback `:53` port) with three pieces:
  1. **Same in-tunnel resolver address on Linux, macOS, and iOS:** Zero port-53 conflicts with `systemd-resolved`, `dnsmasq`, Docker, or Pi-hole, and no other local user can hijack it.
  2. **DNS drift watchdog (event-driven, zero polling):** Watch `/etc/resolv.conf` / `systemd-resolved` D-Bus / macOS `SCDynamicStore` for changes; if NetworkManager, DHCP, or Docker drops our `.internal` split-DNS scope, automatically re-apply it and log a single diagnostic line ("Re-applied `.internal` DNS after DHCP renewal").
  3. **`infraternal dns trace <name>` (and a 1-line check in the UI):** Runs in < 10 ms and prints the exact chain: *suffix matched (`.internal`) → answered by mesh resolver (`10.254.0.2`) → `10.254.0.14` → route via direct peer `buildbox` (or `blocked by missing arrow`)*.
- **What it costs:**
  - *Engineering:* ~4–5 days (Linux/iOS in-tunnel DNS parity + event-driven watchdog + `dns trace` CLI/action).
  - *CPU / battery:* Zero idle wakeups (filesystem/D-Bus/`SCDynamicStore` watches are kernel-event-driven).
  - *Risk:* Low; must follow our existing rule never to touch unrelated host DNS scopes (D165).
- **How we would measure that it is better:**
  - *Fixtures:* Netns test where DHCP/NetworkManager overwrites `resolv.conf` or flushes `systemd-resolved`: mesh DNS self-heals within < 1 s with 0 manual restarts.
  - *Latency:* `infraternal dns trace` completes in < 10 ms p99; in-tunnel resolver answers cached/local names in < 0.5 ms p99.
- **Recommendation:** **build now.** Eliminates the most frustrating invisible failure class in mesh VPNs.

---

### 10. Automatic portless service URLs (`https://<service>.<host>.internal`)

- **The problem (with source):** Even with Tailscale MagicDNS or NetBird DNS, users still have to remember `http://homelab:3000`, `http://homelab:8096`, `http://homelab:9090` — and browsers show "Not Secure" warnings and disable passkeys/clipboard/PWA install on plain HTTP. Tailscale Serve helps per node, but requires per-node CLI commands and relies on Tailscale's cloud-issued `*.ts.net` certificates.
- **What we would do:** Connect our Hickory mesh DNS (D327) with the managed reverse proxy (D316/#640) so publishing a mesh-only service (e.g., port 3000 as `grafana` on `homelab`) automatically creates `https://grafana.homelab.internal` (or `https://grafana.<custom-domain>` via DNS-01) — zero port numbers to remember, and a one-tap service link inside the iPhone app and desktop Mesh view.
- **What it costs:**
  - *Engineering:* ~4–6 days once #640's reverse proxy lands (DNS record auto-registration + optional deployment-CA cert or DNS-01 cert + iPhone service list).
  - *CPU / battery:* Zero extra idle cost (uses existing Hickory DNS + Traefik sidecar).
  - *Risk:* Medium if using deployment-CA certs on iOS (iOS requires explicit profile trust for private CAs, whereas DNS-01 on a user's real domain like `*.mesh.kayg.org` works with zero CA install on iPhone — recommend DNS-01 custom suffix as the zero-friction path for iOS).
- **How we would measure that it is better:**
  - *UX / E2E:* Publish a port on a Linux host → tap it on iPhone → loads over valid HTTPS with zero port numbers in < 2 s.
- **Recommendation:** **later** (right after #640's reverse proxy slice lands).

---

## 5. Access control people understand

### 11. Live blast-radius preview before deleting arrows or tightening policy

- **The problem (with source):** Tailscale's HuJSON ACL editor is widely criticized for syntax/lint friction and the terror of a typo locking you out of your own servers ([Tailscale GH HuJSON/editor issues](https://github.com/tailscale/tailscale/issues), `r/Tailscale`). NetBird's UI is friendlier, but neither tells you *before you click Save* which live connections will be severed by a rule change. In infraternal, D242 cuts open connections immediately on revocation — which is great for security, and makes accidental self-lockout even more important to prevent.
- **What we would do:** Before committing any arrow deletion, port narrowing, or default-policy flip in the Mesh view (or CLI `--dry-run`), compute the diff against currently active mesh flows/sessions on the server and show a crisp inline warning:
  - *"Removing this arrow will immediately disconnect 2 active sessions: `mba → prod-db (SSH)` and `iphone → prod-db (5432)`. Your own current session is affected."* with **[Keep my access]** / **[Apply anyway]** / **[Cancel]**.
  - Pair with `infraternal mesh check <src> <dst> [--port P]` (and click-two-nodes in the Mesh view) returning the exact verdict in plain English ("Allowed by arrow #14 `admins → prod` · Enforced on both ends").
- **What it costs:**
  - *Engineering:* ~3–4 days (server dry-run evaluation against existing compiled grants + active session/peer flow summary + inline confirmation copy).
  - *CPU / battery:* Runs only on user-initiated policy edits (< 5 ms at 1,000 peers).
  - *Risk:* Low; read-only pre-check cannot bypass D242 enforcement.
- **How we would measure that it is better:**
  - *Correctness:* Integration test verifying 100% agreement between dry-run blast-radius prediction and the exact connections cut by D242 on apply; Playwright test verifying self-lockout warning appears before commit.
- **Recommendation:** **build now** (small backend cost, turns our visual arrow model into a massive safety advantage over HuJSON).

---

### 12. One-tap Just-in-Time (JIT) expiring access arrows

- **The problem (with source):** In Tailscale and NetBird, granting temporary access (e.g., letting a teammate, AI agent host, or your phone reach a production database for 1 hour) requires manually editing ACLs/policies and remembering to revert them later — so temporary holes routinely become permanent.
- **What we would do:** Extend D164 arrows (and D199 G6's filed temporary-access issue) with an optional one-tap duration chip when drawing or editing an arrow: `1 hour`, `24 hours`, or `Always` (default `Always` so personal homelabs stay zero-friction). The server stores `expires_at`, shows a quiet countdown on the arrow (`expires in 42m`), automatically revokes it via D242 when the clock expires (cutting open connections cleanly), and records the auto-expiry in the audit log.
- **What it costs:**
  - *Engineering:* ~3–4 days (one nullable timestamp column + server timer/scheduler + arrow badge + iPhone/web chip).
  - *CPU / battery:* Zero on clients; one coarse server timer when any expiring arrow exists.
  - *Risk:* Low; must handle server restart gracefully (re-arm or immediately expire past-due arrows on boot).
- **How we would measure that it is better:**
  - *Integration:* Create a 10-second expiring arrow → verify TCP stream works → wait for expiry → verify D242 cuts the stream within 1 s of deadline and survives server restart.
- **Recommendation:** **later** (great polish and Enterprise/team differentiator, not blocking iOS slice 1).

---

## 6. Failure visibility and self-repair

### 13. One-line plain-English "Why is it slow or relayed?" diagnosis + "Test path now"

- **The problem (with source):** When Tailscale or NetBird is slow, users have to SSH into both ends, run `tailscale status`, `tailscale ping`, `tailscale netcheck`, or `netbird status -d`, and interpret raw ICE/NAT jargon (`DERP(fra)`, `MappingVariesByDestIP: true`, `ICE candidate pair failed`) ([Tailscale DERP troubleshooting](https://tailscale.com/kb/1181/firewalls), `r/Tailscale` threads). Most users never learn *why* they are relayed or whether one router toggle would make their link 5× faster.
- **What we would do:** D285 and D402 already record *why* every relayed pair is relayed, and D391 already knows both sides' NAT mapping behavior. Surface that as **one plain-English sentence** on the iPhone peer card, the Mesh view tooltip, and `infraternal mesh peers`:
  - *"Direct (14 ms)"*
  - *"Relayed via germany-01 (198 ms) — your cellular carrier uses port-changing NAT; nothing to fix."*
  - *"Relayed via germany-01 (198 ms) — `homelab` router blocked UDP 10254. Enable UPnP or forward UDP 10254 on `homelab`'s router for direct access."*
  - Add a one-tap **"Test path now"** button (and `infraternal mesh ping <peer>`) that runs a 2-second end-to-end check (direct probe, relay RTT, DNS resolution, MTU, and arrow grant) and prints pass/fail per hop.
- **What it costs:**
  - *Engineering:* ~2–3 days (map existing D402/D391 reason enums to concise user copy + on-demand 2 s diagnostic action).
  - *CPU / battery:* Zero idle cost (only runs on tap or uses data D402 already holds).
  - *Risk:* Very low; avoid leaking sensitive internal IPs to non-admin users (show only what the user already has permission to see).
- **How we would measure that it is better:**
  - *Coverage:* Verify all 18 profiles in J536b's NAT matrix produce an accurate, non-jargon reason string and actionable advice (where a fix exists).
  - *UX:* Check on iPhone simulator & desktop screenshots against `docs/design/TASTE.md` (1 line, scannable in 2 seconds).
- **Recommendation:** **build now.** Almost all the telemetry is already collected by D391/D402; turning it into one human sentence on the iPhone peer card is huge value per line of code.

---

## 7. Self-hosting operations

### 14. Automatic self-host reachability & proxy preflight (`server doctor`)

- **The problem (with source):** Self-hosting NetBird or Headscale is notoriously brittle at the network edge: a cloud firewall silently drops UDP 443/3478, an Nginx/Traefik reverse proxy strips WebSocket upgrade headers on `/relay` ([NetBird self-hosted relay docs](https://docs.netbird.io/selfhosted/selfhosted-guide)), or a TLS cert fails to renew. The server boots "healthy", and the operator only discovers the relay is broken days later when their iPhone can't connect from an airport.
- **What we would do:** Add `infraternal server doctor` (also run automatically on server start and after config/proxy changes, raising a quiet Inbox item *only* when a check fails):
  1. **External UDP 443 relay reachability:** Ask one connected external node (or self-probe) whether the server's QUIC relay port is actually reachable from outside — catching cloud firewall / NAT drops immediately on day one.
  2. **Reverse-proxy WebSocket upgrade check:** Verify `/remote/agent` and `/ws` pass WebSocket upgrades cleanly without header stripping or short proxy idle timeouts.
  3. **CA lock & certificate runway:** Report CA lock state (D168) and the shortest remaining host/relay leaf lifetime.
  4. **Backup readability:** Verify the latest SQLite backup exists, is readable, and passes integrity check.
- **What it costs:**
  - *Engineering:* ~3–4 days (one server diagnostic command + boot/change hook + Inbox integration).
  - *CPU / battery:* Runs only on boot, config change, or manual invocation (zero idle wakeups).
  - *Risk:* Low; external probe must never phone home to any third-party service (only uses the operator's own enrolled nodes or explicit `--probe-from`).
- **How we would measure that it is better:**
  - *Fixtures:* Deliberately block UDP 443 or strip `Upgrade: websocket` in a test proxy → verify `server doctor` catches and names the exact misconfiguration in < 3 s with an actionable fix.
- **Recommendation:** **build now.** Directly prevents the #1 self-hosting "worked at home, broke at the airport" failure mode.

---

## 8. Privacy

### 15. Verifiable zero-telemetry gate + "What this server knows" inspector — and why we say **no** to multi-hop / traffic padding

- **The problem (with source):** On Hacker News and `r/selfhosted`, the #1 privacy objection to Tailscale is its default client telemetry (`log.tailscale.io`), which streams real-time connection open/close metadata for every peer-to-peer flow back to Tailscale's cloud unless manually disabled per device with `--no-logs-no-support` ([HN discussion on Tailscale telemetry](https://news.ycombinator.com/), `r/Tailscale` privacy threads). Meanwhile, privacy-maximalist users sometimes ask for Mullvad-style multi-hop onion routing or constant-rate traffic padding (DAITA) on mesh relays.
- **What we would do:**
  1. **Zero-telemetry-by-construction (build now):** Make "zero third-party telemetry, zero connection-graph phoning home" a verifiable invariant: add a lightweight check in `scripts/verify` (no unexpected external endpoints in binaries) and a **"What this server knows"** card in Settings that plainly states what the operator's own server stores (host public keys, last-seen timestamps, D402 relay aggregate counters with opaque session tokens, audit retention) and lets the admin toggle whether last-seen client IPs are retained or dropped on disconnect.
  2. **Multi-hop onion routing / constant-rate traffic padding on relays (say no):** Explicitly **reject** building multi-hop relay chains or constant-rate cover traffic (consistent with D402 Q8). On an iPhone, cover traffic destroys battery life (violating D81 and Priority 3), and multi-hop doubles or triples RTT (violating Priority 1). Users who want anonymous internet browsing should use a dedicated anonymity network; infraternal is a fast, private, self-hosted mesh where you own every server and relay.
- **What it costs:**
  - *Engineering:* ~2 days for the Settings inspector card + last-seen IP retention toggle + verify check. Zero cost for saying no to multi-hop/padding.
  - *CPU / battery:* Zero.
  - *Risk:* None.
- **How we would measure that it is better:**
  - *Verification:* Packet capture (`tcpdump`) of an idle and active infraternal node over 10 minutes proves **0 packets** sent to any destination other than the operator's own server, relays, configured DNS upstream, and enrolled peers.
- **Recommendation:** **build now** for the verifiable zero-telemetry guarantee & Settings inspector; **no** for multi-hop onion routing and constant-rate traffic padding.

---

## Owner decision checklist

Reply with **now / later / no** (or edits) per item. Anything with UI gets a mockup round before code starts.

1. **DPLPMTUD + TCP MSS clamping in GotaTun** — Rec: **build now**
2. **Interactive-first lane on relays & iOS/macOS TX** — Rec: **build now**
3. **Zero-stall Wi-Fi ↔ 5G roaming on iPhone** — Rec: **build now**
4. **Captive-portal auto-pause ("Portal Hold") & auto-resume on iOS** — Rec: **build now**
5. **Radio-aware sleep on iOS (zero idle keepalives, coalesced map updates, strict match-domain DNS)** — Rec: **build now**
6. **Smart exit-node defaults (LAN on, trusted-SSID exit-only pause, Control Center toggle)** — Rec: **later**
7. **10-second iPhone join via desktop QR handoff** — Rec: **build now**
8. **Guided read-only import & cutover from Tailscale / NetBird** — Rec: **later**
9. **In-tunnel resolver everywhere + DNS drift watchdog + `dns trace`** — Rec: **build now**
10. **Automatic portless service URLs (`https://<service>.<host>.internal`)** — Rec: **later**
11. **Live blast-radius preview before deleting arrows or tightening policy** — Rec: **build now**
12. **One-tap Just-in-Time (JIT) expiring access arrows** — Rec: **later**
13. **One-line plain-English "Why is it slow or relayed?" diagnosis + "Test path now"** — Rec: **build now**
14. **Automatic self-host reachability & proxy preflight (`server doctor`)** — Rec: **build now**
15. **Verifiable zero-telemetry gate + "What this server knows" inspector (and no multi-hop/padding)** — Rec: **build now** (inspector/gate) / **no** (multi-hop/padding)
