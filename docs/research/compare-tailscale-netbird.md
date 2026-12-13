# infraternal compared with Tailscale and NetBird

**Issue:** #949. **Date:** 2026-12-12. **Status:** research. It decides
nothing.
**Owner ask (kayg, verbatim):** "compare how our product compares to
tailscale/netbird with respect to both convenience / security and
enterprise use".

**How to read this.** Every infraternal row says one of three things:

- **today**: on `origin/dev` at `2cde55eb29`, with a file to look at;
- **decided**: an owner decision exists, but the code does not do it yet;
- **planned (trust design, #931)**: depends on `docs/design/trust-compare.md`
  (branch `trust-compare`, `cf46ce5f44`). That design is still under
  review, so these rows may change.

Facts about Tailscale and NetBird come from their own docs, white papers,
GitHub and pricing pages, read on 2026-12-12 (sources at the end). Pricing
pages were used only to see which tier a feature sits in. This page names
no prices.

## 1. The short answer

infraternal is aiming at a different target. Tailscale and NetBird sell a
**network**: devices get IP addresses and reach each other. infraternal
sells **the terminals, screens and secrets on those devices**, with a mesh
underneath. So some rows compare like with like (the mesh, who can add a
device), and some do not (a browser terminal is the main product for us
and a side feature for them).

| Question | Tailscale | NetBird | infraternal today | infraternal planned |
|---|---|---|---|---|
| Can the service or its admin read your traffic? | Not by watching: WireGuard end to end. It could add a node and send it traffic, unless Tailnet Lock is on | Not by watching: WireGuard end to end. It could add a peer or change rules to reach it | **Not by watching.** Since #893 terminals run only over an end-to-end tunnel from the browser, and the server closes any terminal or screen stream. **It can still read actively:** it signs terminal leases itself, so it can open a terminal for its own key, and it serves the tab's JavaScript | No. D491: the server sees metadata only. Devices check every open (U12), and installed clients are protected from a changed page (U22) |
| Can the service add a device to your network? | Yes, unless Tailnet Lock is on | **Yes**, no signed-join option | **Yes.** The deployment CA is unlocked on the server. Only the browser tab checks host keys against the roster; devices on the mesh do not | No. Peers check a passkey-signed roster (D449, U5) |
| Can the service change who may reach what? | **Yes, always**, also with Tailnet Lock. Tailscale says it will not change this | Yes | Yes. The server signs permits and leases, and compiles mesh rules from its own database | No. Devices check signed rules and signed opens (D491 Q3/Q4, U12/U13) |
| Can an admin take over another person's devices? | Yes (admins own the tailnet) | Yes | Yes (roster admin arm, see §3.4) | Not a person's own devices; yes for company devices (planned (trust design, #931)) |
| Post-quantum traffic | On by default since v1.106 (ML-KEM-768 hybrid, both ends ≥ v1.106) | Opt-in, experimental (X25519 + ML-KEM-1024 to the WireGuard PSK) | ML-KEM-1024 PSK on the browser-to-device tunnel only. **Device-to-device mesh traffic has no PQ yet** | Always on everywhere, with no setting (D434) |
| Post-quantum signatures | No (Tailnet Lock is Ed25519) | No | Composite ML-DSA-65 + Ed25519 for the roster, Secrets, relay and lease keys. Permits are still Ed25519 | Everywhere a signature decides access |
| Terminal in a browser | Admins only, beta, relayed | Admins only (SSH, RDP, VNC), relayed | **The main product**, for everyone: web terminals over the browser's own encrypted tunnel, with resume, PWA on iPhone. The server's own device cannot be opened yet | Same, and private from a hostile server in the extension (U22, trust-compare Q1) |
| Phones | iOS and Android apps | iOS and Android apps | iPhone and Mac apps exist but **cannot open terminals yet** (U8-2). Phones use the web app. **No Android app** | Android has no private client in the plan either |
| SSO / OIDC | Yes, any IdP | Yes, any IdP (built-in IdP when self-hosted) | **No.** Passkeys only | OIDC decided (D486) |
| SCIM | Paid tier | Paid tier | No | Enterprise (D430: "groups and directory sync" is paid) |
| Device posture | OS, version, MDM/EDR integrations (paid) | Version, OS, geo, network, process, certificate (paid) | No | Not designed |
| Audit log | Config audit log, all plans, 90 days; flow logs paid | Audit events (paid), traffic events (higher tier) | Plaintext, editable by the server | Node-signed hash chain (U20) |
| Session recording | Moving to a separate paid product | Not offered | No | Enterprise repo; core shows a "monitored" mark (planned (trust design, #931)) |
| Self-host | Control server is closed; community clone exists (Headscale) | Yes, whole stack, AGPL server, Docker Compose | Yes, it is the only way today: one binary with SQLite | Hosted option planned (`*.my.infraternal.cloud`) |
| Compliance papers | SOC 2 Type II | ISO 27001; SOC 2 Type II in progress | None | None planned |

**In one line each:**

- **Ahead (on paper):** the target trust model. Neither competitor tries to
  stop the coordination server from changing access rules, and NetBird
  does not stop it from adding devices. infraternal has decided both, plus
  post-quantum signatures, plus end-to-end terminals, screens and secrets.
- **Behind (today):** most of that is not built. The server no longer
  carries terminal content, but it can still add devices (CA) and grant
  itself access (it signs leases and permits). A server that can grant
  itself access can also read. On that row we are level with NetBird and
  behind Tailscale with Tailnet Lock. There is no SSO, no SCIM, no
  posture, no Android, no compliance paper. The apps cannot open
  terminals yet.
- **Different:** the browser terminal and the terminal-first workflow are
  ours. The competitors treat a browser session as an admin's emergency
  tool.

## 2. Convenience

### 2.1 Install and add a device

| | Tailscale | NetBird | infraternal |
|---|---|---|---|
| First install | Download the app, sign in with your IdP. | Download the app, sign in with your IdP or a setup key. | today: `scripts/release/install.sh` (Linux x86-64 server, or joining an Apple-silicon Mac), then finish setup in the browser with a passkey. decided: a 30-minute setup token used up only when setup finishes (D26 as amended 2026-12-12). |
| Add a laptop or phone | Install, sign in. Optional admin approval. | Install, sign in. Optional "peer approval" (cloud only, see §3.2). | today: add-host flow in the web app, or `infraternal up` on the device, approved with a passkey tap in the browser (a QR is shown in the terminal; `auth/device_approval.rs`). decided: a new browser is approved with a passkey, else by another device; `infraternal device approve` (D504, D505, D507). |
| Add a server without a person | Auth key (reusable, ephemeral, pre-approved, tagged). | Setup key. | today: setup key (`up_setup_key.rs`) and join links (D498). planned (trust design, #931): setup keys for company devices only (Q9). |
| With a signed-join lock on | Every new node needs a signature from a signing node: one more step per device, or a pre-signed auth key. | Not available. | The roster approval *is* the join: no separate lock to turn on (D449, D504, D507). How easy this is to do is the open UX question (owner, 2026-12-12: "how are we making that convenient?"). |

**Verdict.** The competitors win today on "install, sign in, done". Our
add flow has more steps, and approvals by an existing device are a cost
that Tailscale charges only to people who turn Tailnet Lock on. The
trade is deliberate: infraternal makes every network "locked" by default.

### 2.2 Browser and terminal access

- **Tailscale SSH Console** runs a Tailscale node, WireGuard, a network
  stack and an SSH client as WebAssembly in a pop-up window. It is beta,
  only Owner, Admin, IT admin or Network admin may use it, it must be
  started from the admin console, and all its traffic goes through DERP
  relays. The key is in browser memory only.
- **NetBird Browser Client** runs a full NetBird peer as WebAssembly with
  SSH, RDP (IronRDP) and VNC. It needs an admin login because it creates a
  temporary peer and a temporary access rule, which the management server
  removes afterwards. Relay only, no SFTP or sound.
- **infraternal today:** the browser is the product, for every person, not
  only admins. Each terminal window runs over the tab's own WireGuard peer
  (Rust compiled to WebAssembly) to the device, and no terminal goes over
  the server socket (`apps/tracer/src/canvas/sessions/live.ts`, #893).
  Sessions survive the agent's upgrades (session shim). The tunnel's
  pre-shared key comes from ML-KEM-1024. The browser extension
  (development build, not in the stores yet) opens terminals end to end
  too. Gaps: the server's own device says "not yet", and screen sharing
  is switched off until its private version (U9) is built.
- **infraternal decided:** the tab is a full client with its own device
  key (owner, 2026-12-12; D508).

**Verdict.** Clearly ahead for daily browser use, especially on an iPhone:
the competitors' browser access is an admin tool. On privacy, a plain tab
still trusts the JavaScript the server serves. That is the same for
Tailscale's and NetBird's admin consoles, but it matters more for us
because the tab is the main client.

### 2.3 Phones

- Tailscale and NetBird: iOS and Android apps, both full peers.
- infraternal: an iPhone app (`ios/`, with a Network Extension tunnel)
  and a macOS app (`apps/macos`). Today both show "can't open terminals
  privately yet": the mesh core is linked but not exposed to Swift (U8-2).
  On a phone, people use the web app, which works well as a Home Screen
  app. **No Android app**, and none in the trust design: Android people
  stay server-trusting (trust-compare §2). Windows is a compile check
  only (`docs/design/windows-compile-plan.md`).

### 2.4 SSH

- **Tailscale SSH** takes over port 22 on the tailnet address and
  authorizes by policy, with optional re-authentication ("check mode").
  No SSH keys to manage.
- **NetBird SSH** is a built-in SSH server. By default each session asks
  the IdP for a token (OIDC), and policy maps groups to local users.
- **infraternal:** mesh SSH with an SSH CA on the server (D235) today
  (`crates/infraternal-server/src/mesh_ssh.rs`).
  The plan removes the CA and uses roster device keys plus signed rules
  (U14). The terminal itself does not need SSH: the infraternal agent
  owns the PTY and keeps sessions across upgrades through the session
  shim. Devices without an agent are no longer a goal: the owner said
  SSH-only machines must get the agent (2026-12-12).

### 2.5 Sharing

- **Tailscale:** share one machine with a user in another tailnet by
  link or email. The shared machine is quarantined: it accepts
  connections but cannot start them. Funnel publishes a service to the
  internet.
- **NetBird:** no cross-account sharing. Access is by groups and policies
  inside one account; networks and routes publish resources.
- **infraternal:** share inside one deployment by role, rule and tag
  today. There is no sharing across deployments. Publish (`publish
  [port]`, certificate keys stay on the machine) and the credential proxy
  exist, but the server still picks the machine (U13 fixes this). Subnet
  routes and mesh names exist; exit nodes do not (D197, later). The
  planned person/company split (trust-compare §6) decides who may grant
  access to whose device.

### 2.6 Admin effort

- Tailscale: a policy file (JSON) or GitOps; the admin console; MDM
  profiles; a large catalogue of integrations.
- NetBird: dashboard groups and policies; posture checks; MDM keys.
- infraternal: roles (Owner, Admin, Member), rules and tags in the app.
  Planned: every rule change is signed silently by the admin's device
  (D491 Q4). A browser admin authenticates first (owner, 2026-12-12).

### 2.7 Self-hosting

- **Tailscale:** the coordination server is not open source. Self-hosting
  means the community Headscale server, which Tailscale's own Tailnet Lock
  page mentions as the alternative that gives up their availability.
- **NetBird:** the whole stack self-hosts (management, signal, relay,
  dashboard) with Docker Compose on a small VM. Server parts are AGPL-3.0
  since v0.53 (2025-08), clients are BSD-3. Some features (peer approval)
  are cloud-only.
- **infraternal:** self-hosted is the only option today: one Rust binary,
  SQLite, AGPL-3.0-only. A hosted option is planned. Community is the full
  product for one person and teams of up to six; controlling other people
  is Enterprise (D429, D430). Fleet HA is paid (D416).

**Verdict.** On a par with NetBird, ahead of Tailscale, for self-hosters.
NetBird keeps peer approval out of the self-hosted build; infraternal's
roster approval is in the free core.

## 3. Security: what does each trust?

The question that matters: **can the coordination server, or whoever runs
it, see traffic, add devices, or grant access?**

### 3.1 See traffic

- **Tailscale:** "Tailscale sees your metadata, not your data." Traffic is
  WireGuard between devices; DERP relays forward ciphertext. Device
  private keys never leave the device.
- **NetBird:** the same. Management and Signal move metadata; Signal
  messages are encrypted between peers; the relay forwards WireGuard
  ciphertext.
- **infraternal today: not by watching.** Since #893 (`a9eb8800ec`,
  `b03aa3394c`) every terminal runs over the browser's own WireGuard
  tunnel to the device. The server socket refuses terminal and screen
  streams with "no private path" (`crates/infraternal-server/src/websocket.rs`
  lines 1–3), and the old relay code is deleted. Relays carry ciphertext.
  (`docs/design/untrusted-server.md` §5.1 still says "plaintext through
  `/v1/ws`". That column is out of date.)
- **But a hostile operator can still read in two active ways:**
  1. **Grant itself a terminal.** The server signs the browser's tunnel
     lease and the node permits with its own grant key
     (`browser_mesh.rs`, `crates/plugins/remote/src/node_permission.rs`).
     It can lease a tunnel for a key it holds and open a shell. Tailscale
     and NetBird have the same power (add a node, or change the rules),
     and Tailnet Lock removes only the "add a node" half.
  2. **Serve changed JavaScript** to a plain tab, which then sees what it
     shows. The competitors' browser consoles have the same limit.
- **infraternal decided:** D491 makes "the server sees only metadata" the
  rule. Devices check each open against the person's signature (U12,
  contract written, not wired). The extension and the apps become the
  fully protected clients, and a plain tab can never be (untrusted-server
  §6, trust-compare Q1).

Both competitors keep secrets the same way we plan to: the private key
stays on the device. Tailscale can encrypt its state file with the TPM on
Linux and Windows (opt-in) and uses the Keychain on Apple. infraternal
plans the Secure Enclave where there is one, and a 0600 file otherwise
(planned (trust design, #931), trust-compare §3; owner, 2026-12-12: "make
sure that the key is PQC").

### 3.2 Add a device

- **Tailscale without Tailnet Lock:** yes. The coordination server hands
  out node keys; a malicious server could add a node and "send or receive
  traffic … in plaintext" (Tailscale's own words).
- **Tailscale with Tailnet Lock:** no. Each new node key needs a signature
  from a trusted lock key, and nodes check it. Limits Tailscale states:
  - it is trust on first use: a server compromised at enable time can
    seed its own keys;
  - it is off by default and needs at least two signing nodes;
  - turning it off needs a disablement secret (optionally escrowed with
    Tailscale support);
  - its signatures are Ed25519, not post-quantum.
- **NetBird:** yes. There is no signed-join feature. Peer approval exists
  but is a management-server check (and cloud-only). The open feature
  request (netbird#1845) asks for a Tailnet Lock equivalent; maintainers
  point to a manual WireGuard pre-shared key instead.
- **infraternal today: yes.** The deployment CA (D168) is unlocked on the
  server (`ca_memory.rs`) and can admit hosts and devices. The D449
  roster is built, and the browser tab already checks host keys against
  it (`crates/infraternal-browser-peer/src/roster.rs`). The infraternal
  agent and mesh node do not check it yet, so device-to-device traffic
  still trusts the server (U5 partial, U14 not started).
- **infraternal decided:** the passkey-signed roster is the authority and
  every peer checks keys against it (D449, U5; JU5F not yet landed). Unlike
  Tailnet Lock it is always on, and the setup token closes the
  first-use window (D26). Signatures are composite post-quantum (D434).

### 3.3 Grant access (change who may reach what)

- **Tailscale: yes, always.** Tailnet Lock "governs node admission, not
  policy". The coordination server computes each node's packet filter. In
  March 2026 Tailscale declined signing the policy, giving reasons:
  nodes would need a global view of the tailnet (less private), clients
  could disagree, and the server would still vouch for tags
  (tailscale#11153).
- **NetBird: yes.** The management server distributes the network map and
  rules; the client applies them with nftables. `--block-inbound` lets a
  device refuse all inbound traffic regardless of the server.
- **infraternal today: yes.** The server signs terminal permits and
  leases from its own database, mesh reach is compiled from
  `remote_hosts.owner_id`, and rules are plain rows the server can edit
  (trust-compare §1.3 (a); no rule signing in `crates/`).
- **infraternal decided:** the person's device signs each open, and the
  destination device checks it against the roster (D491 Q3). Rules, tags
  and roles are signed by the admin's device; nodes refuse unsigned ones
  (D491 Q4, U13). Server permits become narrowing only. This is the 12–18
  lane-day piece that every privacy claim waits on (trust-compare §4).
  Tailscale's objection about tags is answered by signing tag changes too
  (`SetHostTags` is already a roster record).

### 3.4 Can an admin take over another person?

- **Tailscale and NetBird:** the tailnet or account belongs to the
  organisation; admins can add, remove and re-key anyone's devices and
  write any rule. That is the intended model.
- **infraternal today:** the same, by accident: the roster's admin arm can
  add a device for anyone, replace any device key, or remove a person and
  add them back under the admin's key (trust-compare §1.3 (b)).
- **planned (trust design, #931):** a person is their set of keys; only
  those keys change their own devices. Admins fully manage **company**
  devices. A "monitored" mark must be shown before anyone connects to a
  recorded company device. Neither competitor has a person/company split
  like this.

### 3.5 Post-quantum

| | Traffic | Control plane | Signatures |
|---|---|---|---|
| Tailscale | Hybrid ML-KEM-768 in the WireGuard handshake, automatic when both ends run v1.106 (released 2026-12-02). Falls back to classic with older peers. No PSK. | Classical X25519 (Noise); PQ "being worked on". | Not PQ (Tailnet Lock Ed25519). HTTPS certs ECDSA P-256. |
| NetBird | Opt-in, experimental: X25519 + ML-KEM-1024 derives the WireGuard PSK; off / permissive / strict modes. Rosenpass deprecated. | Not stated. | Not PQ. |
| infraternal | today: ML-KEM-1024 sets the WireGuard PSK on the browser-to-device tunnel (`crates/infraternal-browser-peer/src/pq.rs`). **Not on device-to-device mesh traffic** (nothing in `infraternal-mesh-node` or the mesh plugin). decided: always on, no setting (D434). | TLS with hybrid X25519MLKEM768 (AWS-LC, D434). | today: composite ML-DSA-65 + Ed25519 (RFC 10073, `crates/infraternal-sig`) for the roster, Secrets, relay and lease keys. Permits are still Ed25519 only. |

**Verdict.** infraternal's decision is the strictest of the three: no
switch, and PQ signatures. Tailscale's is the most complete today: on
every device-to-device tunnel, automatic, released. Our device-to-device
gap is real. Closing it (#755) should come before any "post-quantum"
claim in marketing.

### 3.6 Audit

- **Tailscale:** configuration audit logs, always on, all plans, 90 days,
  with full policy diffs; network flow logs and SIEM streaming on higher
  tiers. Logs are held by Tailscale.
- **NetBird:** audit events and, on a higher tier, connection traffic
  events, with streaming.
- **infraternal today:** action and read audit tables in the server's
  SQLite (for example `migrations/0043_api_action_audit.sql`), plaintext
  and editable without trace. A logs role exists, but the owner wants it
  off by default for now (2026-12-12).
- **infraternal decided:** a node-signed hash chain the server stores but
  cannot rewrite (U20). Neither competitor promises a log the vendor
  cannot edit.

## 4. Enterprise

| Need | Tailscale | NetBird | infraternal |
|---|---|---|---|
| SSO / OIDC | Any IdP; MFA comes from the IdP | Any IdP; Zitadel bundled when self-hosted | **None today.** Decided: generic OIDC with presets (D486); OIDC never recovers an account; cannot be the private-tier authenticate |
| SCIM / directory sync | Higher tiers | Higher tiers | None; decided as Enterprise (D430, D486: "from provider groups") |
| Policy | ACL policy file, groups, tags, roles; default deny for new rules | Groups + allow-only policies; default policy allows all | Roles, rules, tags today, decided by the server. Planned: signed by admins, checked on devices |
| Just-in-time access | Highest tier | Not offered | Not designed |
| Device posture | OS and client version; MDM/EDR/XDR integrations; custom attributes by API | Client version, OS, geo, network range, process, own-CA certificate | None |
| Device approval | Yes | Yes (cloud only) | today: passkey-tap approval of CLI sign-ins and machine joins. decided: roster approval signed by an existing device (D504, D507) |
| Audit logs | §3.6 | §3.6 | §3.6 |
| Session recording | SSH recorder (deprecated, end 2027-08) → separate PAM product | None | None. Enterprise repo (D277, D430); core carries the visible "monitored" mark (planned (trust design, #931)) |
| Offboarding | Remove the user in the IdP; SCIM removes them | Same | today: remove a person ends their account and sign-ins (`auth/people_removal.rs`). decided: an "also remove their devices" checkbox, unticked by default (D-M3). planned (trust design, #931): company devices refuse the person at once; company vaults rotate keys |
| Company vs personal devices | Not modelled; posture and tags stand in | Not modelled | planned (trust design, #931): every device has a person or the company as owner; admins grant only on company devices |
| MDM | Deploy and configure by MDM | MDM keys (for example `mlkemEnabled`) | None; managed Chrome can force-install the extension |
| Shared secrets | Not in scope | Not in scope | today: end-to-end vault envelopes and the secrets role, with fill from the extension; the full client is U18. Escrow is an opt-in Enterprise policy (D150, D151) |
| Team size in the free tier | Small-team free tier | Small-team free tier | Community: up to six people, enforced in code (`COMMUNITY_PLACES`, `auth/people.rs`); unlimited devices (D429) |
| Compliance | SOC 2 Type II; Latacora audits on request | ISO 27001; SOC 2 Type II in progress; DORA on the top plan | None |

**Verdict.** For a company buying today, both competitors are far ahead:
SSO, SCIM, posture, MDM, logs and compliance papers. infraternal's
distinct enterprise idea is that a company can manage its devices fully
while employees' own devices stay private, and that the vendor cannot
read or grant. That pitch matters to regulated or privacy-minded buyers,
but only once it is built and audited.

## 5. Ahead, behind, and what to put on the roadmap

### Ahead

- **Trust target (decided, partly built):** the server cannot read, add or
  grant. Tailscale covers only "add" (opt-in), and NetBird covers none.
  Built so far: terminals no longer pass through the server, and the tab
  checks host keys against the roster.
- **Signed rules on devices:** Tailscale has said no to this (tailscale#11153).
- **Post-quantum signatures** and always-on PQ (decided).
- **Browser terminal for everyone**, phone-friendly, with resume.
- **End-to-end Secrets vault** and planned private screen sharing: outside
  the competitors' scope.
- **Person vs company devices** with a visible "monitored" mark (planned
  (trust design, #931)).
- **Self-host in one binary**, with roster approval in the free core.

### Behind

- **Today the server can add devices and grant itself access**
  (deployment CA, server-signed permits and leases), and through that it
  can read. Tailscale with Tailnet Lock is better on "add" now.
- **Screen sharing is off** until its private version (U9) is built.
  The **Mac and iPhone apps cannot open terminals** yet (U8-2).
- No SSO/OIDC, no SCIM, no posture, no MDM profiles, no compliance report.
- No Android app; Windows is a compile check only.
- Fewer network features: no exit nodes and no sharing across accounts.
- **Device-to-device PQ is missing**, while Tailscale's is released and
  automatic.

### Gaps worth a roadmap item

1. **Finish D491 Q3/Q4 first** (device-checked opens and signed rules).
   Until then we should not claim more than the competitors. Already on
   the plan; the comparison makes it the headline.
2. **Terminals in the apps (U8-2) and private screen sharing (U9).**
   These are the features users notice are missing today.
3. **D434 on device-to-device mesh traffic (#755)**, shown in the UI the
   way Tailscale shows `hybrid-pq` in its status output. Until then we
   are behind Tailscale on PQ.
4. **OIDC (D486)**, then SCIM for Enterprise. Every company buyer asks
   for this first.
5. **Basic device posture:** client version, OS version, and "key in
   Secure Enclave or in a file". This is cheap, and the key kind is a
   posture fact the competitors do not have.
6. **Android client**, or say plainly that Android stays server-trusting.
7. **A "lock state" check against trust on first use:** let an admin pin
   the expected genesis out of band (QR or printed digest). Tailscale lists
   this as its own unbuilt mitigation.
8. **Compliance basics** for the hosted offering: a third-party audit of
   the roster and tunnel code before any SOC 2 work.
9. **Cross-deployment sharing** of one device, if teams ask for it.
   Tailscale's version lets the shared machine accept connections but not
   start them, a useful default.
10. **Refresh `docs/design/untrusted-server.md` §5.1.** Its "Today"
    column predates #893, so it undersells what is built.

## 6. Sources

Read 2026-12-12. Downloaded text was treated as untrusted data.

- Tailscale, Tailnet Lock: https://tailscale.com/kb/1226/tailnet-lock
- Tailscale, Tailnet Lock white paper (goal, limitations):
  https://tailscale.com/docs/concepts/tailnet-lock-whitepaper
- Tailscale, issue #11153 (signed policy declined):
  https://github.com/tailscale/tailscale/issues/11153
- Tailscale, Security page: https://tailscale.com/security
- Tailscale, Post-quantum cryptography:
  https://tailscale.com/docs/concepts/post-quantum-cryptography
- Tailscale, PQ key exchange in v1.106: https://tailscale.com/blog/pqc-key-exchange
- Tailscale, Secure node state storage: https://tailscale.com/kb/1596/secure-node-state-storage
- Tailscale, SSH: https://tailscale.com/kb/1193/tailscale-ssh
- Tailscale, SSH Console:
  https://tailscale.com/docs/features/tailscale-ssh/tailscale-ssh-console
- Tailscale, SSH session recording (deprecated):
  https://tailscale.com/kb/1246/tailscale-ssh-session-recording
- Tailscale, Sharing: https://tailscale.com/kb/1084/sharing
- Tailscale, Configuration audit logging: https://tailscale.com/kb/1203/audit-logging
- Tailscale, Device posture: https://tailscale.com/kb/1288/device-posture
- Tailscale, plans (tiers only): https://tailscale.com/pricing
- NetBird, How NetBird works: https://docs.netbird.io/about-netbird/how-netbird-works
- NetBird, Post-quantum (ML-KEM): https://docs.netbird.io/client/post-quantum-key-exchange
- NetBird, Browser client: https://docs.netbird.io/manage/peers/browser-client
  and https://docs.netbird.io/manage/peers/browser-client/architecture
- NetBird, SSH: https://docs.netbird.io/manage/peers/ssh
- NetBird, Access policies: https://docs.netbird.io/manage/access-control/manage-network-access
- NetBird, Posture checks: https://docs.netbird.io/manage/access-control/posture-checks
- NetBird, issue #1845 (Tailnet Lock equivalent requested):
  https://github.com/netbirdio/netbird/issues/1845
- NetBird, issue #683 (`--block-inbound`): https://github.com/netbirdio/netbird/issues/683
- NetBird, licence: https://github.com/netbirdio/netbird/blob/main/LICENSE and
  https://netbird.io/knowledge-hub/netbird-agpl-announcement
- NetBird, Trust Center: https://trust.netbird.io/
- NetBird, plans (tiers only): https://netbird.io/pricing
- infraternal: `DECISIONS.md` (D26, D150, D235, D277, D416, D429, D430,
  D434, D449, D486, D491, D504, D507, D508), `docs/ARCHITECTURE.md`,
  `docs/design/untrusted-server.md`, and `docs/design/trust-compare.md` on
  `trust-compare` `cf46ce5f44`.
