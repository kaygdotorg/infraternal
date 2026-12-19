# Decisions

Settled in the design grill of 2026-10-05. Each decision has a number. To change
a decision, the owner (kayg) must approve it. Record the change here with a date.

Words: D252 (2026-10-12) retired "grant" and "policy" for access in
the product, docs and code. Decisions written before it (for example
D154, D164, D187, D211 and D235) keep the old words as written; read
them with D252's three kinds of access: roles, network access and login
access (#341 B19).

## Product

1. **What it is.** infraternal is an all-in-one, self-hosted infrastructure
   manager. It does SSH, host metrics, Docker and Podman, VNC and RDP, Proxmox
   LXC, VMs and, later, Kubernetes.
2. **Self-hosted only.** There is no hosted cloud. The server runs on-prem. One
   exception: a content-free push relay for the paid Apple apps (decision 38).
3. **Everything is a plugin.** SSH, metrics, Docker, Kubernetes and the other
   features are all plugins. infraternal integrates with respected products
   (Prometheus, Grafana, NetBird, Tailscale, Authentik). It does not replace
   them.
4. **First focus: a very good SSH client.** Save and manage hosts and open
   terminals from one web UI and PWA. The PWA must feel local on high-latency
   links and be very fluid on mobile.
5. **Performance and latency are the highest priorities.** When options are
   otherwise equal, the faster one wins. Measure; do not guess.
6. **Clients.** Web and PWA (TypeScript) first. CLI and MCP come from the same
   actions (decision 16). Native iOS and macOS apps come later on the same API.

## Architecture

7. **One static binary, two modes:** `infraternal server` and
   `infraternal agent`. Rust, static musl builds, distribution independent.
8. **The server is trusted.** It holds identity, roles, audit, state and the
   API. There is no end-to-end encryption between the browser and the agent.
   - *Superseded on 2026-12-08 by the owner (#801):* see D491. The server
     is untrusted for content and for authority.
9. **The server never touches a host directly.** All host work happens in an
   agent. The server has an embedded agent: a subprocess of the same binary
   (`infraternal agent --fd 3`) that speaks the same protocol as a remote agent.
   - *Amended by D436.*
   - *Amended (owner, 2026-12-12, #930): no built-in agent.* Asked whether to
     remove the server's built-in agent and keep the relay apart, kayg said
     "yes, server, relay, agent should be separate proccesse".
     - The server starts no infraternal agent. `infraternal agent --fd` is
       removed from shipped builds. Host work on the server's own computer
       goes through the infraternal agent installed there, as on any other
       device (D436, #901).
     - The relay, which forwards only ciphertext between browsers, devices
       and nodes, is its own process under its own account. It is neither
       the server nor an infraternal agent.
     - **Rejected:** keeping a built-in agent for relay plumbing; running the
       relay inside the server process.
     - Plan: `docs/design/relay-process-split.md` (branch
       `jdoc-relay-split` until it lands).
   - *Amended (owner, 2026-12-12 20:41 IST, #930): how traffic reaches the
     relay.* kayg asked (20:31 IST) "Why are we doing web transport over
     UDP 443 when the socket handoff is simpler, and does the socket
     handoff lead to any security issues?", then chose "Hand-off now, WT
     later (Recommended)".
     - Now: the server keeps answering on 443 and hands each relay
       connection's socket to the relay process over a local socket. The
       relay never shares the server's process.
     - Later: WebTransport straight to the relay comes only as a measured
       latency upgrade. Its library is a foundational choice for kayg.
     - **Not chosen now:** WebTransport over UDP 443 as the first relay
       entry.
10. **Always relay.** Traffic goes browser → server → agent. The browser is only
    a viewer.
    - *Amended (owner, 2026-12-01, #580):* terminal and window traffic goes
      directly between the client and the node by default ("yes ofc!"); the
      route through the server stays until every client has a direct path,
      then it is removed.
11. **Transport legs.**
    - Browser ↔ server: WebSocket only (changed on 2026-10-06, decision 63).
      One multiplexed binary protocol with sequence numbers, so streams resume
      after a drop without lost or duplicated bytes.
    - Server ↔ agent: QUIC (quinn, BBR) first, TCP/TLS as the fallback. KCP is
      only added if benchmarks on a lossy link show that it beats tuned QUIC.
   - *Amended (owner, 2026-12-17, #1143, B10):* the raw TLS/TCP device-to-server
     link is dropped only after the NAT and censorship proof passes every
     case. Asked about it, kayg said "can you explain better? wouldn't this
     reduce the number of avenues of available to us? didn't we goto 4 diff
     paths because of DPI and censorship things? we can decide to goto the 2
     that it suggests if they are indeed better and work in all cases", and
     on the recommendation "agreed".
     - The remaining three ways must pass alone: QUIC direct, QUIC through
       the mesh, and WebSocket over HTTPS on 443/tcp. The cases are UDP
       blocked, QUIC cut, unusual ports blocked and only 443/tcp open.
     - If any case fails, the raw TCP link stays and the failing case goes
       back to kayg. The proof run (evidence attached) comes first, then a
       deletion plan and a strict review.
     - **Rejected:** dropping the link before the proof; deciding a failing
       case without the owner.
   - *Amended (owner, 2026-12-18, #1143, B10 Q1 to Q3; approved by kayg
     2026-12-19):* how the proof is
     run and what counts as a pass.
     - **Q1 (a), "agreed".** One script runs the proof: the device-to-server
       model is added to the existing NAT and censorship script, with one
       shared list of blocked networks.
     - **Q2, failover must not get slower.** Asked how much slower failover
       may get, kayg said "why should it get any slower?". Without raw TCP,
       the WebSocket fallback takes raw TCP's old slot (it starts 100 ms
       after QUIC, not 200 ms). The pass bar is failover p50 no worse than
       today's raw TCP fallback, within measured noise. If the extra TLS
       and upgrade step makes it measurably slower, raw TCP stays and the
       numbers go back to kayg.
     - **Q3 (a).** Networks with an MTU of 576 and networks that drop
       QUIC-shaped traffic are among the cases that must pass.
12. **Wire format.** A custom binary protocol. Keep it only while it fits the
    product and benchmarks faster than protobuf, flatbuffers and Cap'n Proto.
    The parser is fuzzed.
13. **Terminal sessions.**
    - On a host with an agent, the agent spawns the PTY locally (no SSH). A
      real SSH path stays available for each host.
    - A small session shim that rarely changes owns each PTY (conmon-style).
      Sessions survive browser drops, server restarts and agent upgrades.
    - Steady state streams raw PTY bytes. On resume, the agent sends a snapshot
      of the screen state (tmux-attach style). A benchmark gate compares this
      with a mosh-style diff before we lock it.
    - Predictive local echo comes later, in the SSH plugin.
14. **Terminal renderer.** ghostty-web (Ghostty VT in WASM, xterm.js-compatible
    API) behind our own small interface. xterm.js is the drop-in fallback. Test
    on a real iPhone before we commit.
15. **Plugins.** First-party plugins are compiled in: a Rust crate plus a
    TypeScript UI package behind a stable, versioned interface. A runtime WASM
    host can wrap that interface later. Each plugin has three parts: agent
    (does the work), server (permissions, persistence, routing) and UI.
16. **One action definition, many adapters.** Each plugin action is defined
    once: schema, permission and handler. The API, CLI, MCP, UI and Apple apps
    are generated from that definition.
17. **Lockstep versions.** The server serves its own binary. When the server
    next connects to a host, it swaps the agent binary.
    - A/B slots. The new binary must check in within about 30 s. If it does
      not, the agent rolls back to the previous slot.
    - Write to a temporary file, fsync, then rename atomically. Never write to
      `/usr`: use `/var/lib/infraternal/bin`, or
      `~/.local/share/infraternal` for rootless agents.
    - The upgrade handshake is frozen forever.
    - A downgrade needs a signature and an explicit request from the server.
    - *Later (owner, 2026-11-21, #557):* D395 amends this entry's install paths (system data in /var/lib/infraternal, server data in /var/lib/infraternal/server/).
18. **Rootful and rootless agents.** The SSH bootstrap auto-detects sudo, the
    engine sockets, `systemd --user` and linger, and then proposes a mode. A
    host has one agent. When root becomes available, the agent upgrades to a
    root agent, moves the contexts (root docker, kayg podman, …) to it and
    removes the user agent. The agent supports systemd, openrc, runit, s6 and a
    fallback.
    - *Later (owner, 2026-11-21, #557):* on macOS, D203 C2 (amended 2026-11-20) makes user mode the default; root mode is the opt-in.
    - *Amended (owner, 2026-11-28, #580):* Linux supports one system
      installation and one per-user installation per Unix account. Each
      uses its own service scope, identity and state. Installing the
      system service can leave existing per-user installations in place.
      One node per machine may own the host mesh interface, routes and DNS,
      including an embedded infraternal agent that owns those resources.
      Linux per-user installations use their existing transport without a
      host mesh interface. Servers may coexist with separate data, runtime
      state and available listeners. macOS keeps one registered helper
      because it owns host routes and DNS. App-only user-mode mesh remains
      a separate design under D228 M5.
19. **Deployment.** One node, SQLite, and first-class backups (scheduled
    snapshot plus a restore command). No HA: HA comes from Kubernetes or
    Proxmox. The server ships as a static binary with a systemd unit, and also
    as a container image.
    - *Later (owner, 2026-12-01, #580):* the owner has opened HA work for
      coordinators (see D416). All HA is Enterprise, including the manual
      standby; D19 stays for Community.
20. **Platforms.** Agents first for linux x86_64 and aarch64. armv7 comes when
    CI is cheap, then macOS (host stats for Macs). FreeBSD only on demand. The
    server runs on linux x86_64 and aarch64.

## SSH and hosts

21. **Host inventory.** Manual entries, import from `~/.ssh/config`, and the
    NetBird management API in slice 1. Tailscale comes next. Live sync: a new
    peer appears as "available, no agent yet".
22. **SSH authentication.** Keys, certificates and passwords. Network identity
    (NetBird or Tailscale, with no secret stored). Relayed mesh login URLs
    (NetBird JWT, Tailscale check mode).
23. **Secrets at rest.** Stored SSH keys are encrypted with keys derived from
    the user's passkeys (WebAuthn PRF). Each key is wrapped once for each
    passkey and once for the recovery key. Unattended work never uses stored
    keys. It uses the identity of the agent.
    - *Amended (owner, 2026-12-01, #609):* the credential proxy may use a
      stored key for an AI agent's HTTP request when a grant made in the app
      allows it ("i mean yes that's the entire point"). The AI agent never
      reads the key. A terminal reads a value only after a fresh human
      confirmation for that terminal session.
    - *Release signing (owner, 2026-12-01):* the unattended release pipeline
      may use the stored release signing credentials (Apple Developer ID
      certificate, notarization key, release caller token). Stored SSH keys
      stay owner-present only (D148). D224 unchanged: only the owner deploys
      the signer Worker. The owner: "the rule that unattended work never uses
      stored keys is stupid. releases would need it and it's faster!"
      - Every credential the pipeline uses (listed 2026-12-01, #580, and
        confirmed by the owner that day):
        - the Apple Developer ID certificate and the notarization key;
        - the release caller token;
        - the R2 upload keys of the release bucket;
        - the signer rollback token;
        - the 1Password service token, read only, to fetch the certificate;
        - the test admin passkey helper, on the test server only.
    - *Amended by D439.*

## Identity and access

24. **Passkeys only.** Each user has one passkey and a recovery key
    (mandatory) and can add one more passkey (optional). No passwords.
    - *Later (owner, 2026-11-21, #557):* D375 A2 (2026-11-09) adds sign-in through an identity provider ("Continue with: Passkey, OIDC"), so passkeys are no longer the only way in.
    - Exception (owner, 2026-12-01): a personal vault may add its own password on top of the passkey. It never replaces the passkey, it cannot be reset, and it needs 12 or more characters. Key derivation uses Argon2id (19 MiB, 2 passes, per the Secrets grill, #609).
25. **Recovery key.** 24 words. Recovery waits 24 h. Signed-in devices can
    cancel it.
    *Pointer (2026-11-08, #341 B3):* D113 settles the delay: recovery is
    immediate from a device that already holds a live session, and waits 24
    hours only from a device without one.
26. **First run (amended by the owner, 2026-12-05, #765).** On the
    server host, run `infraternal server setup-token` to issue a one-time
    token. Use `sudo` for a system service. The server issues the token
    through its private local socket and stores only the hash. Each request
    replaces the previous token. Restart clears any unspent token. The
    first owner's passkey registration consumes the token in the same
    transaction that creates the owner. The setup state API returns the
    command and whether setup is required.
    - *Amended (owner, 2026-12-12 21:11 IST, #926, #801): the token is spent
      only when setup finishes.* kayg: "Yeah, I think we should make this
      simpler in the sense that it should not be able to use up a token and
      then also not finish the onboarding. And I think the tokens should
      have like a 15 minute or like a. Yeah, fifteen minutes or thirty
      minutes expiry time."
      - The setup token is spent only when the owner's registration and
        the first roster (genesis, D501) finish together. A setup that
        stops part way leaves the token unspent.
      - A token lives 30 minutes. kayg gave 15 or 30; the orchestrator
        picked 30.
      - Replaces "the first owner's passkey registration consumes the
        token" above. Work lane: JSETUP.
27. **CLI and MCP.** API keys for each device. A signed-in browser approves the
    device with a QR code or a device code.
28. **Sessions.** 30 days, sliding, on trusted devices. A destructive UI action
    needs a fresh passkey tap. A destructive MCP action needs a dry run first.
29. **Permissions.** Plugins declare their actions. Roles are scoped to host
    tags, and you configure them in the UI. The data model supports multiple
    users from day one.
30. **OIDC.** Login through your own IdP is free. Group-to-role mapping and SCIM
    are paid. OIDC lands after slice 1.

## Licensing and pricing

31. **License.** The core is AGPL-3.0-only. The code that enforces and manages
    multiple users (invites, roles UI, group mapping, SCIM) is in `ee/` under a
    commercial license with an offline license key. The data model stays in
    the core. Contributors sign a short CLA.
    *Pointer (2026-11-08, #341 B23):* D277 moved the commercial code to the
    separate repository `kayg/infraternal-enterprise`, so this repository has no
    `ee/` directory. D334 confirms that invites and multi-user management live
    there.
    *Amended 2026-11-29 by the owner (#643):* Community has 6 users (D32), and
    users 2 to 6 get in through basic invites in Community. Basic invites are
    therefore part of the AGPL core and no longer commercial multi-user
    management.
    - *Later (owner, 2026-11-21, #557):* commercial code is not an ee/ directory: it lives in kayg/infraternal-enterprise (D277).
32. **Tiers.** Community: free, up to 6 users, all features, unlimited
    hosts. Enterprise: unlimited users, contact sales. Apps: a subscription
    for iOS and macOS, with push and sync. No prices go in the repo before
    launch.
    *Amended 2026-11-28 by the owner:* Community grows from one to six users;
    Enterprise has unlimited users. Homelab and Team are dropped for a
    competitive free tier: [Tailscale Personal](https://tailscale.com/pricing)
    allows up to 6 users and [NetBird Free](https://netbird.io/pricing) up to
    5.
    *Amended 2026-11-30 by the owner (#643):* the Community limit is six
    active people. D411 sets the transition after a paid licence ends.
33. **No paid feature work before there are users.** Build only the seams: the
    `ee/` directory, the license check and the role model.

## Plugins and order
    - *Later (owner, 2026-11-21, #557):* commercial code is not an ee/ directory: it lives in kayg/infraternal-enterprise (D277).

34. **Slices.**
    - S0: website, repo skeleton, gates.
    - S1: core (server, agent, shim, protocol, auth, plugin and action
      framework, inventory), the SSH plugin and the mobile terminal.
    - S2: metrics plugin and the macOS agent.
    - S3: Docker and Podman.
    - S4: VNC and RDP (noVNC-style client, IronRDP).
    - S5: Proxmox LXC.
    - S6: VMs.
    - S7: Kubernetes.
    *Pointer (2026-11-08, #341 B13):* The order changed. See D92 (VNC and RDP
    right after S1), D261 (logs, metrics and alerting before containers and
    Kubernetes), and D200 and D207 (remote desktops and app windows).
35. **Metrics plugin.** Live data plus a short history: 24 h at 10 s
    resolution, then 30 days downsampled. The server has a Prometheus
    `/metrics` export. Alerting stays in Grafana.
    *Pointer (2026-11-08, #341 B12):* D260 amends this: alerting is ours, not
    left to Grafana.

## UI

36. **Layout.** A floating sidebar with a branched tree (hosts → plugins, live
    counts, status dots). One search capsule navigates to anything and runs
    actions. The terminal area has tabs and splits. The style is dense,
    neutral and enterprise-like. It uses calternal's tokens, but not its
    consumer feel.
    *Pointer (2026-11-08, #341 B1, B15):* D62 and D65 govern how infraternal
    looks where this text differs: it must look different from calternal and has
    no reference products. D212 sets the layout words: there are no tabs, only
    windows.
37. **Mobile terminal input.** An accessory key bar (esc, tab, ctrl, alt,
    arrows, symbols, customizable), sticky modifiers, swipe for arrows,
    two-finger swipe for scrollback, pinch for font size, and snippets for each
    host. Test on a real iPhone in every slice.
38. **Notifications.** Free: ntfy and gotify. Paid apps: a content-free APNs
    relay that only sends "wake up".

## Engineering

39. **Process.** Lean, fast and iterative. Test each change hands-on, then find
    and fix performance leaks, UI leaks and breakage quickly. Grill before
    each slice. Write the contracts first. One Forgejo issue for each piece of
    work. Codex lanes work in parallel worktrees, and an independent reviewer
    checks each lane. The owner merges to `dev`. `main` only gets tagged
    releases.
40. **Strictness.**
    - Rust: `#![forbid(unsafe_code)]` except in the audited shim and PTY crate.
      Clippy pedantic as errors. `cargo-deny`. No `unwrap` outside tests.
    - TypeScript: strict mode with `noUncheckedIndexedAccess`. svelte-check
      with zero warnings. No `any`.
    - Tests run against real engines and a real sshd. Playwright uses virtual
      passkeys. The protocol parser is fuzzed.
    - Everything is benchmarked and tested.
41. **Performance budgets (hard CI gates on the perf VM).**
    - Keystroke-to-echo overhead below 5 ms p99.
    - Reconnect after a network switch below 300 ms, with no lost bytes.
    - PWA first paint below 1 s on a mid-range phone.
    - Terminal renders at 60 fps with 10 MB/s of output.
    - Idle agent below 15 MB RSS.

    Only the owner can loosen a budget.
    - *Later (owner, 2026-11-21, #557):* rewritten by D375 (2026-11-09): D375's 120 Hz table replaces these budgets. The 5 ms keystroke and 300 ms reconnect bounds above no longer gate anything; D375 governs (reconnect rows: D267, D375, D382).
42. **CI.** A Forgejo runner on infraternal-dev runs builds and tests. A
    separate, pinned perf VM runs the benchmarks.
43. **Repo.** Forgejo `kayg/infraternal` is the source of truth, with a mirror
    on GitHub `kaygdotorg/infraternal`. The old history is archived as
    `kayg/infraternal-v0`.

## Website

44. **infraternal.com, built first.** A static SvelteKit site in
    `apps/website`. Docs use Astro Starlight in `apps/docs`, served at `/docs`.
    Deploy to Cloudflare Pages through Forgejo Actions and
    `wrangler pages deploy` (direct upload).
    - *Later (owner, 2026-11-21, #557):* the tree has no apps/website, apps/docs or apps/web: the product app is apps/tracer and the docs live in docs/user (D317).
45. **Positioning.** The hook is SSH: "a self-hosted terminal that feels local,
    on every device". The all-in-one control plane is the vision and the
    roadmap. Claim only what works.
46. **Pages.** Landing, docs, changelog, roadmap and a waitlist. Pricing shows
    the tiers as "free during beta", with no numbers. No third-party trackers.
    The waitlist uses a Pages Function and D1.
47. **Shared UI with calternal.** The goal is an `@kayg/ui` package on the
    Forgejo npm registry. Until it exists, the calternal `packages/ui` tokens
    and components are vendored, with a sync script.
    *Pointer (2026-11-08, #341 B1):* D62 and D65 govern how infraternal looks
    where this text differs: it must look different from calternal and has no
    reference products.

## Open

- Prices for each tier (kept out of the repo).
- Whether KCP is worth adding for server ↔ agent (decided by benchmark).
- Pure state-diff resume against snapshot resume (decided by benchmark).
- Details of S1, which needs another grill before it starts.

## S1 (grill of 2026-10-05, issue #5)

48. **Dogfood instance.** The owner's own server runs at
    `infraternal.kayg.org` on monitor01, as the user `kayg`. Only the owner
    uses it. It is redeployed from `dev`.
    *Pointer (2026-11-08, #341 B16):* D170 and D229: the owner's server runs as
    root, with data in /var/lib/infraternal. "As the user kayg" here is history.
49. **Self-installing binary.** `infraternal server install` and
    `infraternal agent install` write and enable their own service (systemd
    system or user unit, other init systems per contracts/bootstrap.md). No
    install scripts.
50. **Sessions belong to the user,** not to the device. Each of a user's
    devices can see and attach to their live sessions.
51. **Agent install asks once per host.** The probe proposes a mode, and the
    user confirms with one tap. Auto-install for managed peers comes later.
52. **S1 terminal scope.** Tabs, splits, scrollback search, copy and paste,
    clickable links, the mobile key bar and resume. File transfer and
    broadcast input come in S1.5.
    *Pointer (2026-11-08, #341 B15):* D212: there are no tabs. Read "Tabs" here
    as windows.
53. **No insecure dev mode.** The first deploy already has real auth: the
    setup token, the owner's passkey and the recovery key.
54. **Friendly first.** The product must be very user friendly: setup
    wizards, friendly nudges and a pretty UI. The first run is a wizard:
    network → hosts → agents → done.
55. **Shell exit.** A clean exit (0) closes the tab. A non-zero exit or a
    signal keeps the tab, with its scrollback and a restart prompt.
    *Pointer (2026-11-08, #341 B15):* D212: there are no tabs. Read "tab" here
    as window.
56. **Session reaping.** A session that no one has viewed for 7 days (you
    can change this for each user) gets a warning and is then reaped.
    Attached sessions are never reaped.
57. **Notify when done.** With shell integration (OSC 133), you get a
    notification (web push for the installed PWA, or ntfy) when a long command
    ends in a tab that you are not looking at. This is in S1.
58. **Keys.** All keys go to the focused terminal. App shortcuts use cmd (mac)
    or ctrl+shift. A tmux-style prefix key is an option.
59. **History and snippets.** Command history for each user comes from shell
    integration. Search over it must be very fast. You switch it on for each
    host, and it is encrypted at rest. Saved snippets for each host or tag.
60. **No danger levels per host.** The owner did not find them useful. Tags
    stay for permissions and grouping.
61. **Mesh APIs in the wizard.** Import hosts from NetBird (the official cloud
    and self-hosted management) and from Tailscale (the official API and
    Headscale's own API). The wizard probes the chosen hosts in parallel and
    shows the results in a live grid.
62. **Own visual identity.** infraternal is not a consumer product. It must
    look different from calternal. A visual grill with mockups that Claude
    builds comes before the first UI lane.
63. **WebSocket only on leg A in S1** (changes decision 11). WebTransport
    only helps on lossy links (#12: p99 216 ms against 489 ms at 1% loss; no
    difference on clean links). It costs a public certificate inside the
    app, a UDP port for browsers, a second transport, and Safari risk.
    Predictive local echo is the bigger gain for "feels local" on any slow
    link. The wire format stays independent of the transport. WebTransport
    comes back only if real-phone numbers show the stutter matters.
64. **Ports.** Managed hosts open no inbound ports: agents dial out. The
    server has one port of its own for agents (default 7443, QUIC on UDP with
    a TCP/TLS fallback, mTLS with the internal CA). The UI, API and WebSocket
    are served either on that port with the server's own certificate
    (standalone) or as plain HTTP on a local address behind a reverse proxy.
    Dogfood instance: Traefik 443 → `172.18.0.1:7011`, and agents connect to
    `10.69.69.50:7443`.
    *Pointer (2026-11-08, #341 B7):* D291 amends this: a new host joins through
    the add-host SSH connection, so the server's agent port (7443) is no longer
    required for anything.

## Visual direction (grill of 2026-10-06, issue #14 to come)

65. **No reference products.** The owner dislikes existing infra and
    enterprise UIs: they feel static and old. infraternal is its own
    reference and is designed piece by piece.
66. **Calm and relaxed.** Strong highlights for what matters, little
    overload. Hierarchy instead of density.
67. **Light and dark are equal.** Both follow the system and get the same
    care.
68. **The terminal is the app** (for now). Everything else (sidebar, search
    capsule, wizards) floats over it as overlays.
69. **Three words:** calm, alive, precise. Every screen is judged against
    them.
70. **Alive** means two things: physical motion (springs, momentum, gestures
    you can interrupt) and live data that changes softly in place. All UI
    motion stays under about 250 ms. Motion is used only when it explains
    something.
    *Pointer (2026-11-08, #341 B18):* Exceptions are set in their own decisions:
    the droplet split takes about 500 ms (D190) and the welcome text settles
    after 1.6 s (D101). Bounce: D99's amendment removes it from the shared tick,
    with the droplet split as the one deliberate exception; D140 ("springy,
    bouncy") was written before it.
71. **Color and guidance.** A near-neutral base with one vivid accent, used
    only for focus and "look here". State colors only on small marks. Less
    information, more guidance: friendly components that lead the user.
72. **Materials.** Solid, calm surfaces. A light blur only on the overlays
    that float over the terminal (sidebar, search capsule), so that the
    terminal stays visible.
73. **Type.** Geist Mono for the terminal and for code. One sans for the UI,
    chosen by eye from mockups (licensed under OFL or similar, so it is
    compatible with AGPL).
    *Pointer (2026-11-08, #341 B2):* D175 made Maple Mono NF the default font
    for the UI and the terminal. Geist Mono is no longer the default.
74. **Shared sessions size like tmux.** When several devices attach to one
    session, the size of the device that typed last wins (tmux's default
    `window-size latest`). The other devices show the same screen, scaled to
    fit.
    - **Amended (owner, 2026-11-16, #521):** a device that typed last keeps
      the size only while it is attached. Once it has disconnected, the next
      device that reports a size takes it. Why: a reopened tab could not
      take the size until it typed, so a narrower or shorter reopen (for
      example a phone turned to landscape) kept a garbled replay (J792,
      J795). Asked "D74: session size after a reopen", the owner chose,
      verbatim: "Disconnected last typist gives up the size".
75. **Nothing depends on the browser.** Each session, each SSH connection
    and each job starts and runs on the server side: in an agent, which can
    be the server's embedded agent. Hosts without an agent (routers,
    appliances) get their SSH session in a shim in the embedded agent, with
    the same persistence and resume. Browsers, CLIs and apps only subscribe
    and send input. When you close every client, nothing changes:
    notifications still come from the server.
    - *Later (owner, 2026-12-01, #580):* SSH for setting up a new host runs
      on the person's own device (app or CLI) by default; a jump node they
      pick when the device cannot reach the host (see D416).
    - *Amended (owner, 2026-12-12, #930):* "yes, server, relay, agent
      should be separate proccesse". There is no embedded agent. A session
      starts and runs on the device's own infraternal agent. A host without
      one gets no server-side SSH shim and needs the infraternal agent
      installed (setup over SSH runs on the person's device, D416). Closing
      every client still changes nothing.
76. **Restore after a reboot.** When a host reboots, its sessions are gone.
    infraternal offers to reopen the same tabs in the same directories, and
    the old scrollback stays visible above them, read-only.
77. **Merging** (changes decision 39). Claude merges lanes into `dev` after
    an independent review, green gates and its own check. Each merge has a
    summary on its issue and a new preview. `main` only gets stable builds,
    and the owner has the final say there.
78. **The palette searches everything:** hosts, sessions, actions and
    commands, and also the text of the UI itself (settings, labels, help).
    One index, results grouped by kind.
79. **Mobile keys float.** No bottom band. Icon pills that scroll sideways
    over a progressive blur.
80. **Themes are curated and gated.** Each theme passes the contrast audit
    (fg ≥ 7, fg2 ≥ 4.5, fg3 ≥ 3, accent and status ≥ 3, terminal colors
    ≥ 4.5 against the background). Failing colors are fixed by changing only
    their OKLab lightness, and each change is logged. Touch targets are at
    least 44 × 44 pt (Apple HIG). Both are CI gates when the UI lands.
81. **Polish only after grilling; performance first.** Each feature is
    designed and built only after a design grill, and that grill includes
    performance. Before any code, the feature gets a budget: idle CPU (zero
    by default), memory, and what runs on the server and what runs in the
    client. Features ship at the highest polish or not at all.
82. **The key toolbar auto-hides** while you scroll back, so you can read on
    the full screen. It returns when you type or when the keyboard opens. The
    prompt is never hidden under it.
83. **Backgrounds come from our own shader:** a mesh gradient with fine
    grain, painted from the active theme's colors. Very curated and very
    performant: rendered once to a still image (zero idle CPU), and rendered
    again only when the theme or the window size changes. Slow drift is
    opt-in. Your own photo stays on your device. Unsplash is an optional
    integration only when the server admin adds a key. Paper Shaders was
    first ruled out because it was licensed under PolyForm Shield, which is
    not compatible with AGPL. Upstream later relicensed it to Apache-2.0, so
    `@paper-design/shaders` may be used (owner, 2026-12-10, Q-L1; it ships
    since c2cf63e9d9 under D426, with its notice in
    THIRD_PARTY_NOTICES.md).
84. **Zoom changes the text, not the UI.** On touch devices, page zoom is
    off. A pinch changes the terminal font size. Inputs are 16 px, so iOS
    never zooms when one takes focus. The safe areas follow the theme.
85. **Mobile key bar: variant a.** One compact glass capsule. Keys that do
    not fit fade at the edges. The owner chose it after comparing it with a
    native keyboard row and a d-pad layout.
86. **Passkey crypto: webauthn-rs with OpenSSL** (for now). It is proven code
    for the front door. It costs about 2.5 MB of binary size and a pinned C
    toolchain. Idle RAM stays near 5 MB. A pure-Rust verifier (webauthn-rp)
    is reviewed again when it passes the advisory gate and has its own
    security review.
87. **Curated terminal fonts.** Nine OFL-1.1 monospace fonts, chosen in the
    palette with a live preview: Geist Mono (default), JetBrains Mono, Commit
    Mono, Maple Mono, Monaspace Neon, IBM Plex Mono, Cascadia Code, Fira Code
    and Source Code Pro. They are self-hosted and loaded on first use.
    *Pointer (2026-11-08, #341 B2):* D175 made Maple Mono NF the default font
    for the UI and the terminal, in place of the Geist Mono named as the default
    here.
    *Pointer (2026-12-08, #691):* the terminal default is now Cascadia Code
    (D175 pointer below).
88. **Codec on both sides, one byte format.** The browser (TypeScript) and
    the server and agent (Rust) each have a native codec for the wire format.
    Shared golden vectors and differential tests keep them identical. No
    WASM bridge: copying through the JS↔WASM boundary would cost more than
    the about 230 ns that the JS decode itself takes. Performance is
    measured from the UI, end to end (keystroke → paint), as the main S1
    gate.
89. **Search across sessions** (S1–S4 of #18). Scrollback search fans out to
    the agents: each shim scans its own in-memory scrollback, results stream
    back, and there is no central copy of the output. Command history (from
    shell integration) has a small central index that also works when hosts
    are offline. Budget: results from 50 sessions in < 100 ms, bounded by
    the slowest host's round trip. The fastest default is always chosen, and
    the engine stays fast with very large scrollback.
90. **Binary output** is detected in the shim (thresholds calibrated by the
    #18 stress test, so that emoji, CJK and combining text never count as
    binary). It is shown live, kept out of search, and collapsed to a marker
    in scrollback that can be expanded on request.
91. **How far back search reaches:** live scrollback always. Closed sessions
    are kept read-only for 7 days. Command history is kept for 90 days,
    opt-in for each host. Hits open the session at the line, with the match
    highlighted.
92. **Order after S1: VNC next.** When SSH is complete, the next slice is
    VNC and RDP, ahead of metrics and Docker (this changes the order in
    decision 34).
93. **Terminal images: kitty graphics in S1.5.** We implement them
    ourselves: the kitty graphics protocol is intercepted before ghostty-web,
    images are drawn on a layer locked to the character cells, and the shim
    stores them per session so that they survive resume. Sixel and iTerm
    come only on request. ghostty-web 0.4 and alacritty_terminal have no
    image support.
94. **The shim's terminal-state engine is libghostty-vt** (owner decision,
    2026-10-06). It replaces alacritty_terminal, which a job chose without a
    grill. It is the same engine as the browser's ghostty-web (14), so the
    screen the shim saves and the screen the browser draws come from the
    same code. It measured 2.4× the parse speed (138 MB/s) and 60% less
    memory (about 20 MB per 10,000 lines). We write our own screen
    serializer for snapshots (its built-in formatter failed our repaint
    fixtures). Zig is pinned for the build.
95. **Onboarding is a guided wizard.** The app detects whether a server
    owner exists. If none exists, it goes straight into a stepped setup
    wizard (setup token → name → passkey → recovery key), with numbered steps
    that turn into ticks. After the passkey is registered, the owner is
    signed in automatically. Sign-in is one "Continue with passkey" button
    with no username.
96. **The sign-in and onboarding backdrop is our own "faulty terminal"
    shader,** in black and white, written from scratch after the
    sveltebits.xyz effect. Its code cannot be copied (MIT + Commons Clause).
    Budget: half resolution, at most 30 fps, paused when hidden or after
    sign-in, one still frame with reduced motion.
97. **Account identity.** Each account has an internal random user ID (the
    primary key and the WebAuthn user handle), a **username** (unique,
    lowercase, `[a-z0-9._-]`, 1–32 characters, can be changed later because
    everything refers to the ID), a free-text **display name**, and an
    **optional email** (notifications only; no email server is required).
    The passkey is created with name = username and displayName = display
    name. The wizard step "name" becomes username + display name (the
    display name is pre-filled from the username).
98. **Sign-in (updated by owner 2026-10-07, #32):** one usernameless
    "Continue with passkey" button. Discoverable sign-in opens the platform
    chooser, which lists every passkey for this site. A secondary alternate
    passkey link is unnecessary; typing a username is never required.
99. **One tick, everywhere.** Each checkmark (checkboxes, stepper steps,
    completed bootstrap steps, "copied") uses one shared spring-tick
    primitive, reimplemented from the sveltebits spring-check behaviour: one
    spring (0.2 s, bounce 0.2) drives the fill, the overshoot swell and the
    draw-on. Pointer toggles animate. Keyboard toggles are instant. The same
    rule applies to every repeated interaction: one primitive, reused.
    **Amended (owner, 2026-11-02/03, #308):** "can we get rid of this elastic
    overshoot please?" The tick's spring is critically damped like every other
    spring (no bounce, no overshoot swell). The droplet split/join animation is
    the one deliberate exception: "the droplet splitting animation is what we
    wanted".
100. **No font swap, ever.** Each page preloads the fonts that its first
     view uses. Font faces use `font-display: block`, and a view renders once
     its font is ready (with a short cap). The first frame is the final frame.
     This applies to the app, the website and the docs.
101. **Everything has motion; first sign-in has a moment.** After the
     onboarding wizard, "Welcome to infraternal" appears as glitch text
     (reimplemented, monochrome, settles after 1.6 s), then the app opens.
     The rest of onboarding is designed as we go.
102. **Waits use the count-up.** Nothing appears for waits under 400 ms. Above
     that, a count-up shows real progress when known, otherwise elapsed
     seconds. Never fake progress, and no spinners. One shared loading()
     primitive.
103. **Copy feedback:** minimal. The copy button's own icon turns into a
     tick (the D99 path, drawn on) and back: 200 ms in, a 0.9 s hold, 150 ms
     out, with strong ease-out CSS transitions, so a re-tap retargets. Nothing
     else on the page moves. A region blur and a pixel mosaic were tried and
     rejected as maximal. Reduced motion is opacity only. One shared
     copyFeedback() primitive for every copy action.

104. **Remote desktop sessions are held by the server side, like SSH:** the
     server or its infraternal agent opens and keeps the VNC (later RDP)
     connection to the target. Browsers and later Apple clients only
     subscribe to it. Closing a tab or losing a phone connection never
     ends the session. The holder keeps the current framebuffer, so a
     client that joins or rejoins gets a full image at once (the
     equivalent of the terminal Snapshot). A browser-held RFB connection
     (noVNC talking to the target) is rejected for that reason. Decoding
     in the browser is fine (owner, #23).
105. **First remote desktop targets:** macOS Screen Sharing first, then
     Proxmox/QEMU (#23).
106. **Minimum client:** iOS/Safari 17, so WebCodecs video decode is always
     available (#23).
107. **Remote desktop quality and input follow measurement:** the encoding
     from holder to subscriber (dirty rectangles, lossless or JPEG,
     H.264/HEVC low-delay video, or a mix) is chosen by benchmark for the
     lowest input-to-photon latency and the best performance on phones.
     Text sharpness, trackpad mode and clipboard follow from that
     benchmark. They are not fixed promises. Benchmark and optimise
     aggressively (#23).
108. **One passkey prompt at sign-in (A3):** discoverable sign-in and the
     PRF key unwrap use a single ceremony, with a server-wide constant PRF
     input, provided the independent auth review confirms that this loses
     no protection compared with the per-user input. Existing envelopes
     keep their stored input (#19).
109. **Browser terminal pinned to a source build (T1):** ghostty-web is built
     from source at an upstream commit that contains the crash fix
     (bec9e162, #180, or later on the 0.5.0-rc line), pinned by SHA with a
     checksum, until an official release contains it. We then switch to the
     release. No upstream release request is sent: we build it ourselves
     and move to the official release when it ships (owner) (#31).
110. **Lossless terminal state (T2):** ship with the bounded painter
     (approximate restores are flagged and counted, and a reconnect never
     closes a session). In parallel, build an engine-level state
     export/import for libghostty-vt in our own fork and test it with our
     differential suite. Propose it upstream as a PR only after it is
     proven here (#26).
111. **Auth backdrop keeps animating until sign-in completes:** the
     faulty-terminal field (D96) runs continuously on the setup and sign-in
     screens (at most 30 fps, half resolution, paused when hidden or
     off-screen, one still frame under reduced motion) and stops for good
     once sign-in completes. It is not frozen after its intro (#40).
112. **Steady cursor when idle:** the terminal stops rendering, cursor blink
     included, after 700 ms of inactivity and wakes on input, output,
     resize, scroll or pointer, so idle CPU stays at zero (D81). A steady
     cursor at idle is accepted (#40).
113. **Recovery delay:** recovery with the 24 recovery words completes
     immediately when started from a device that already holds a live
     session for the account. Started from a device without a session, it
     waits 24 hours (the existing contract delay), so a stranger with stolen
     words cannot take over before the owner notices. The sign-in card
     offers "use recovery key" instead of "use a different passkey" (#45).
114. **S1 order: remote infraternal agents first** (transport, enrollment and
     reconnect), then the SSH bootstrap, then mesh import and the add-host
     flow (P1, #9).
115. **First hosts and the add-host flow:** o1, o2 and minipc01 first, added
     and tested by the owner. The add-host flow is designed with the owner
     through an extensive grill and mockups before any screen is built
     ("no slop", "mockup the hell out of it") (P2, P4).
116. **SSH authentication in the first cut:** NetBird SSH, Tailscale SSH,
     passwords and keys (keys and passwords encrypted with the user's
     passkey, D23). Certificates follow (P3).
117. **Scale target is enterprise, not the owner's own use:** the owner
     expects 1–2 remote desktop sessions, but budgets and architecture are
     sized for an enterprise deployment. Phones get a scaled picture and
     desktops native resolution; H.264 with a persistent encoder shared by
     subscribers at the same size (P5).
118. **Scroll routing in split views (S1 = c):** nested by default, as in iOS
     scroll views: a scroll moves the content under the finger or pointer;
     only when a card is at its edge does a *new* gesture move the canvas.
     There are also explicit canvas gestures: two-finger drag on touch,
     Space+drag or middle-drag on desktop. Shift+wheel scrolls
     horizontally. A keyboard shortcut cycles the active card; arrow keys
     pan the canvas when no card has focus. **The active card shows an
     accent-colour border highlight** (#46).
     - **Amended by the owner (2026-11-29, J1441/#675):** A wheel, trackpad
       or one-finger touch scroll over any window stays with that window for
       the whole gesture, including momentum and fresh gestures at its edge.
       This also applies to a window with no scroll range, its header and its
       edge: that input has no canvas effect. Option/Alt+wheel moves the canvas
       only from empty canvas; it does not override a window. The canvas still
       moves through the explicit gestures: two fingers on touch, Space+drag
       or middle-drag on desktop, and the canvas pan affordances. On a phone,
       two fingers still pan, a one-finger drag on empty canvas still pans in a
       free canvas (D377), and the canvas row still moves the canvas. One
       finger over a full-width window still scrolls its content in either
       direction when it can; at an edge or with no scroll range it does
       nothing to the canvas. Pinch still changes the window's font size.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas with a conventional
     app shell; the canvas panning and routing rules above are superseded.
119. **Windows on a tiling canvas (W1–W2):** a terminal (later VNC) view is
     called a **window** ("card" stays the styling term). Windows tile in
     rows and columns inside groups that live on an infinite canvas you can
     pan and zoom, with niri-style scrollable tiling as the reference feel.
     Scrolling follows D118.
     *Pointer (2026-12-01, #691):* D418 supersedes the infinite pan/zoom
     canvas here, replacing it with a conventional app shell of sideways-
     scrolling columns of stacked windows.
120. **Window pill and info popover (W3–W7):** each window has a small pill
     (OS logo, user@host, session name, status dot) that opens an info
     popover with tabs: **Machine** (a GUI fastfetch: OS, kernel,
     architecture, model, cores, memory, disk, uptime, init,
     virtualization, agent mode, engines), **Connection** (route and legs,
     transport, RTT per leg, mesh, certificate expiry, bytes, reconnects)
     and **Session**. The tabs are centred, correctly padded and icon-only
     with warm tooltips, and use the MetalForge-style segmented selection
     logic (behavioural decode only, no copied code). Sharing gives an image
     or text, with IPs hidden by default. Static facts are read at install
     and on reconnect; live numbers refresh only while the popover is open.
     Root-agent promotion shows a very subtle spinner on the pill and the
     tree, with a warm tooltip carrying the status, a tick on completion and
     an activity-log line; no undo.
121. **Attach by default, with multiplexer controls (W8):** opening a host
     attaches to its last session automatically, and all sessions are one
     tap away in a session manager. Each window has a header area (no band:
     floating icons over a progressive blur) with the multiplexer actions:
     split vertically or horizontally, and the session manager. Local
     attach from the host itself (`infraternal attach`) comes later.
122. **High latency is the design case:** the owner keeps the server on
     monitor01 (Germany) on purpose, while the owner and targets are in
     India. The India → Germany → India round trip is measurable and felt,
     and high latency is more often the truth than not. Optimise for it;
     do not "fix" it by moving the server (N4, #47).
123. **Any browser works:** a normal browser outside NetBird or Tailscale
     must work fully; mesh membership is never required (N2).
124. **Enterprise scale test target:** 500 concurrent terminal sessions and
     50 remote desktop sessions per server, up to 5 viewers per session
     (N5, D117).
125. **Window header, popover and mobile canvas (M2–M8):**
     - The info popover opens from the pill on every device: on desktop and
       phone alike it sits right at the pill, with a bubble tail pointing to
       it (not a bottom sheet).
     - The header is one floating row with no band: pill on the left,
       multiplexer icons on the right, over a progressive blur. It is always
       visible, dimmed until hovered.
     - On phones, scrolling inside a window scrolls the window; canvas
       navigation gets explicit controls in the bottom toolbar if
       differentiating inside versus outside scrolling proves too complex.
     - Tooltips on touch appear on long-press, as everywhere.
     - The Machine tab (M3) and the session manager (M7) each get their own
       interactive design and mockup round.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas with a conventional
     app shell; the mobile canvas navigation part above is superseded.
126. **Machine tab and share card (MT1–MT6):**
     - fastfetch style, with the logo on the left when the popover is wide
       and on top when it is narrow;
     - default fields: OS and version, kernel, architecture, model, CPU and
       cores, memory, disk, uptime, load, agent mode, engines; the rest
       (init, virtualization, IPs hidden by default, shell, locale) behind
       "more";
     - thin bars for memory and disk, updated only while the popover is
       open;
     - a dedicated share card (square, theme colours and gradients, a small
       infraternal mark), shared as an image or text with IPs hidden by
       default;
     - OS logos from Simple Icons (CC0), single colour and tinted. They also
       appear in the sidebar once detected, with a generic penguin or
       machine glyph otherwise;
     - tapping a value copies it (D103).
127. **Session manager (SM1–SM6):**
     - a popover from the header icon, with a tail, scrollable;
     - rows show name, last output line, age, viewers, size and a new-output
       dot;
     - attach by tap, rename inline, open beside as a split, end with
       confirmation. All of these are GUI actions, with trackpad, Magic
       Mouse and touch swipe gestures where appropriate;
     - new sessions are auto-named and open at once ("stay out of the way");
     - the manager shows only its host's sessions. Everything, everywhere, is
       reachable through the fast search and command palette;
     - ending a busy session names what is running.
128. **Latency and session data path (N1, N3, N6–N9):**
     - sessions live in the host shim; browsers resume by byte offset over
       any route, direct or relayed, and fall back mid-session;
     - D64 stays strict (agents never listen). The direct path is WebRTC
       with TURN; the TURN relay ships in the same binary (relay mode), the
       server is a relay by default, and extra relays (e.g. o1 in India) are
       optional;
     - if the agent loses the server, direct sessions **fail closed** after
       a short lease (about 60 s); the shim keeps running;
       - *Amended (owner, 2026-12-01, #580):* superseded for mesh connections
         and open sessions by D416 — nothing that already works stops when
         the coordinator is down; only new joins, new grants and changes need
         a coordinator.
     - **audit mode** (per deployment, host group or role) relays all bytes
       through the server. Session recording is done by the **agent**
       (signed, uploaded to the server), which works on every path; the
       server-relay recording remains available where an independent copy is
       required;
       - *Amended (owner, 2026-12-01, #580):* the server-in-path parts for
         recording are amended by D416 — the node keeps sessions and a
         recorder role stores recordings.
     - order: predictive local echo first (client-only), then the WebRTC
       direct path, then a KCP vs QUIC benchmark on India↔Germany, after the
       remote-agent transport (D114).
129. **Key tray modifiers on touch:**
     - Tapping any key-tray key (ctrl, option/alt, esc, tab, arrows) never
       dismisses the iOS keyboard; focus stays in the terminal.
     - A single tap of a modifier arms it for the next key only (one-shot).
     - A **double tap locks it (sticky)**: every following key gets the
       modifier (double-tap ctrl, then tap c c c → ctrl-c, ctrl-c, ctrl-c)
       until the modifier is tapped again to release it.
     - The armed and locked states are visually distinct and subtle, with an
       accessible state and a warm tooltip ("Control, locked").
130. **Make typing and output feel instant on any link (L1–L3):**
     - Predictive local echo switches on automatically when the measured
       round trip is above about 60 ms, with safety rules: off in
       full-screen apps and when echo is off, and backing off after a
       misprediction.
     - An optional **compose mode** (edit locally, send on Enter) is a
       per-window toggle, also in ⌘K. On high-latency links the app
       measures, offers to switch it on, and may switch it on automatically
       where it clearly helps.
     - Everything the client already holds (scrollback, search, selection,
       copy, window switching, resize) never waits on the network.
     - Interactive bytes get priority over bulk output; no Nagle-style
       batching; paint on the next frame.
     - **Tests run with high latency by default** (e.g. a 300 ms round trip
       or more), so protocol and app slowness shows up in every run, and
       input-to-photon regressions block merges.
131. **Relays are one command:** the single infraternal binary is agent,
     server and relay. `infraternal relay --udp-port <n>` (TCP/TLS fallback
     port optional) runs a relay with no container image and no config
     file, in the Tailscale spirit and unlike NetBird's container setups.
     Trust with the server is established with a one-line join shown in the
     UI (a one-time token); nothing else to configure. The CLI is designed
     to be human-friendly throughout.
132. **The user never runs commands (T1):** commands exist and stay
     trivially simple, but the product never makes the user run one. Adding
     a host installs and enrolls its infraternal agent automatically. A
     relay is a subtle checkbox in the host's UI ("Run a relay here"):
     tick, spinner, then "Relay running on port N". Smooth, fast and out of
     the way. Manual `agent join` / `relay` commands are for operators,
     tests and automation only.
133. **Agent certificates (T2):** 7-day agent certificates, renewed
     automatically over the existing connection well before expiry. Renewal
     is measured to be invisible: no session interruption, negligible
     CPU/RSS/bytes, no wakeups beyond the renewal itself. The server CA
     stays on the server, with overlap-based rotation.
   - *Amended (owner, 2026-12-17, #1139, B6):* retires when the server
     certificate authority is removed (see D449's amendment of this date).
134. **Removal (T3):** removing a host revokes its certificate at once; the
     agent removes itself, its services and its state on next contact
     (minimal footprint). An uninstall action exists for hosts that can no
     longer reach the server.
135. **Lockstep agent updates, proven resilient (T4):** the server ships the
     agent binary matching its own version, with an A/B slot swap and an
     automatic rollback when the canary fails. Every update and swap
     scenario is tested, and the tests actively try to break it: power or
     network loss mid-swap, a corrupt or partial download, a disk-full or
     read-only slot, an agent crash during the canary, a concurrent root
     promotion, a server version jump, a downgrade.
136. **One server per agent; the server is the trust anchor (T5–T6):** an
     agent enrolls with exactly one server. The server is trusted and must
     be running: it is a single point of failure by design; agents keep
     sessions alive and fail closed when it is gone (D128). High
     availability is planned later as a commercial (`ee/`) feature, not in
     the open product.
     - *Later (owner, 2026-11-21, #557):* commercial code is not an ee/ directory: it lives in kayg/infraternal-enterprise (D277).
     - *Later (owner, 2026-12-01, #580):* the owner has opened HA work for
       coordinators (see D416). All HA is Enterprise, including the manual
       standby ("all ha in ent"), consistent with this decision; D19 stays
       for Community.
     - *Superseded on 2026-12-08 by the owner (#801):* see D491. The server
       is no longer the trust anchor: it is untrusted for content and for
       authority.
137. **Transport proof before UI (T7):** the orchestrator enrolls o1, o2 and
     minipc01 with the operator join command and runs chaos tests
     (NetBird/Tailscale restarts, agent restarts, network loss, a 300 ms+
     RTT, renewal under load, update and swap failures) and reports before
     the owner tests the add-host flow.
138. **Add-host flow, round H:**
     - **Entry points (H1):** the sidebar's "Add hosts", ⌘K and a calm
       empty state all open the same flow.
     - **Discovery (H2):** one smart field (`user@host`, an IP or a name)
       plus live lists. The server auto-detects what it can already
       reach: the mesh it is a peer of (from the local NetBird or
       Tailscale daemon), `~/.ssh/known_hosts`, `~/.ssh/config` and the
       like. Smart, simple, stupid.
     - **Mesh API tokens (H3):** optional, encrypted with the passkey and
       read-only. Never required to add hosts when the server host is
       already a mesh peer.
     - **Installs (H4):** parallel and async; one failure never blocks
       another.
     - **Credentials (H5):** asked only when needed, inline per host,
       with "use for all selected".
   - *Amended (owner, 2026-12-17, #1140, B7):* the server has no SSH
     installer. Asked about the server's SSH push-installer, kayg said "this
     is probably the add-host flow, this shouldn't exist at all in the
     server. this is the functionality of the agent to install/add other
     devices into the mesh automatically via the add-host flow! it shouldn't
     exist in the untrusted server design at all!"
     - Adding another device over SSH (add-host) is done by the
       infraternal agent on a device the person trusts. The server never
       receives SSH logins. Adding a device directly stays the one-line
       `infraternal up`.
     - The server's SSH installer is removed. A plan and a strict review
       come before code.
     - **Rejected:** keeping an installer in the server.
139. **Root needs explicit consent (H6), which supersedes the automatic
     parts of D18 and D120-W7:** passwordless sudo is never taken as
     permission. Installing a root infraternal agent, and promoting an
     existing user agent to root later, always asks first ("trust is one
     thing we can't get back once lost"). After consent, the W7 spinner
     and warm tooltip show progress.
   - *Amended (owner, 2026-12-17, #1140, #1141, B7, B8):* the consent rule
     stands. Add-host over SSH is the infraternal agent's work (see D138's
     amendment of this date). On the upgrade from a rootless to a root agent,
     kayg said "I disagree, this is good UX and it should be in the agent,
     again, not the server / the server should be untrusted and small".
     - The one-click rootless-to-root upgrade stays, and it moves into the
       infraternal agent: the device's own agent does the upgrade with
       steps built into it. The server only forwards the request as
       ciphertext and sends no install steps. Asked "why is the server
       involved here when the agent is going from device to device?", the
       answer was that the server only carries the sealed request.
     - Needs a plan and a strict review before code.
     - **Rejected:** removing the upgrade; keeping the step logic in the
       server.
140. **The add-host flow is a window (H7–H9):**
     - It lives on the canvas, with springy, bouncy, responsive motion in
       the spirit of the sign-in wizard (a rare action, so delight is
       allowed).
     - Finished hosts open their terminal windows automatically.
     - Failures are plain, human, simplified technical English, with a
       caret that expands to browse the logs.
141. **Add-host flow, round H2:**
     - **One list (H10):** discovered hosts are a single deduplicated list
       with source icons (NetBird, Tailscale, known hosts or SSH config,
       already added), not grouped lists. Everything is mocked up in the
       product before any piece is built.
     - **Sources (H11):** read-only, on by default, with a switch per
       source.
     - **SSH identity (H12):** the server's own keys, used in place and
       never copied, for the owner by default; pasted keys are encrypted
       with the passkey (D23); mesh SSH needs no secret. When SSH fails
       because of what looks like a mesh access policy (e.g. NetBird ACL),
       the UI says so accurately.
     - **Root consent (H13):** the root consent wording is as proposed, with
       "apply to all N hosts that allow sudo" for bulk adds.
     - **Root available later (H14):** the pill shows "Root available";
       tapping it shows a small tooltip-style confirm with yes and no.
       Never a popup, never automatic.
     - **Motion (H15):** per-host steps tick like onboarding, under Emil
       Kowalski's standards.
     - **When hosts finish (H16):** the canvas does not move; a toast says
       the host is ready, with an action to go to its window.
142. **The web UI moves to Svelte 5 now (F1), and looks identical:** the tracer
     and `packages/ui` are migrated from hand-managed DOM to Svelte 5
     components before the windows, session-manager and add-host UI is
     built. **Before and after must look the same:** a pixel-diff
     screenshot gate covers every existing screen and state (onboarding,
     sign-in, the core screen, palette, sidebar, key tray, popovers,
     themes, mono and sans, phone and desktop), and the motion audit,
     latency probe, bundle size, first paint and idle-work checks must
     match or improve. Toasts use Svelte Sonner as the queue and lifecycle
     owner, with our inner renderer per `docs/design/toast.md`. The build
     tooling (Vite or Bun plugin, and SvelteKit or plain Svelte) is settled
     before the migration starts.
143. **Svelte tooling is chosen by measurement (F2):** plain Svelte 5 as a
     static single-page app served by the Rust server; no SvelteKit, since
     its server rendering is unused. The bundler (Vite with
     `@sveltejs/vite-plugin-svelte`, or Bun with a Svelte plugin) is the
     one that measures best on the owner's criterion, **best performance
     and lowest latency**: first paint and FCP on a throttled phone at
     high RTT, bundle bytes (raw and gzip), lazy-chunk splitting for the
     terminal, the latency probe and idle work. Both are prototyped on the
     same screens and the numbers decide; no default favourite.
144. **Quiet automatic discovery, including SSH reachability:** the server
     (through its embedded infraternal agent) quietly and automatically runs
     read-only commands such as `netbird status --detail` (JSON where
     available) and `tailscale status --json` to infer every host on the
     meshes, **and especially which hosts accept SSH**. Use mesh metadata
     where it exists (for example Tailscale SSH host keys or the NetBird
     peer SSH state); otherwise a single, rate-limited, unauthenticated
     reachability check (a TCP connect or SSH banner read on 22 and the
     NetBird SSH port), never a login attempt. Results feed the one-list
     add-host view (D141): SSH-ready hosts are marked, and SSH-blocked ones
     are explained (#58). It runs in the background with no prompts,
     refreshes on mesh changes, and stays cheap and idle-free otherwise.
145. **Fact collection is an infraternal agent feature, not a shell script:**
     the agent binary gathers host facts natively. It reads `/proc`, `/sys`
     and the OS APIs directly where possible, and runs external commands as
     parallel tasks, each with its own timeout. It **detects hangs** (for
     example a stuck `df` on a dead NFS mount), abandons them without
     blocking anything else, records which source hung, and draws
     conclusions from it ("NFS mount /mnt/x is unresponsive"). Everything is
     read-only and breaks nothing. Before install, SSH runs only a tiny
     OS/arch sniff (POSIX sh or PowerShell) to pick the right binary; the
     same binary then runs once in a one-shot probe mode over that session,
     returns the structured report and exits, without being installed.
     After install, the agent refreshes facts itself per D126.
146. **Everything is configurable in the UI (B1):** no setting or operation
     is CLI-only. Every action is defined once and exposed through the UI,
     the API and MCP, with the CLI as one more adapter (round 6). Backups,
     restore, migrate, relays, discovery sources, retention: all have UI.
147. **Backups (B1–B4):**
     - A backup is a consistent snapshot (SQLite backup API) of the
       database, the CA key and the configuration, encrypted with a key
       derived from the recovery words.
     - App data is kept intentionally small, so backups can be pushed to
       any host. Any host can be an infraternal agent, a relay and/or a
       **backup host** once chosen in the UI.
     - Defaults: local, daily, 7 kept, plus one before every upgrade or
       migration.
     - `infraternal restore` shares its code with migrate (#59).
     - The audit log is kept 90 days, configurable; longer retention and
       export are enterprise.
148. **Stored SSH secrets (K1–K5):**
     - Used only for installing agents, and only while the owner is
       present; never by unattended tasks.
     - A rebuilt host waits ("needs you").
     - Decrypted only in the browser with the passkey; sent to the
       infraternal agent doing the SSH; held in memory for that session
       only, then wiped. Never stored decrypted.
     - Keys can be pasted, uploaded or generated (Ed25519, public key
       shown) with a very simple flow; keys are stored encrypted by
       default.
     - Passwords are asked each time unless "remember (encrypted)" is
       chosen.
     - *Amended (owner, 2026-12-01, #609):* the credential proxy may use a
       stored key for an AI agent's HTTP request when a grant made in the app
       allows it ("i mean yes that's the entire point"). The AI agent never
       reads the key. A terminal reads a value only after a fresh human
       confirmation for that terminal session. Stored SSH secrets for
       installing infraternal agents stay owner-present only.
     - *Amended by D439.*
149. **The sidebar is rearrangeable by direct drag and drop:** long-press on
     touch, or press and hold with a mouse, then drag. No drag handles.
150. **Shared credentials (K6–K7):**
     - End-to-end group keys by default: a host group's shared secrets are
       encrypted with a group key, wrapped for each member's passkey; adding
       a member needs an existing member's browser to rewrap.
     - Server-held escrow is an opt-in enterprise policy.
     - A quiet "Only me" vs host-group switch when adding a key.
     - How groups work, including OIDC, is defined in round G.
     - OIDC means standard providers (Authentik, Keycloak and similar);
       there is no direct Google or Apple login, and infraternal is never an
       OIDC provider itself.
151. **Automatic E2EE for everyone via device keys (G1):** every account has
     one account key (DEK) that the server only ever stores wrapped. Every
     browser or device creates a non-exportable key pair (WebCrypto) and
     receives a wrap of the account key, so known devices unlock silently at
     sign-in, whether the user signed in with a passkey or OIDC. Passkeys
     (PRF) and the recovery key are further unlockers in the same wrap list.
     All stored secrets (SSH keys today, anything later) are end-to-end
     encrypted automatically for local and OIDC users; there is no setting.
     Group keys are wrapped per member's account key, and pending grants are
     re-wrapped in the background by any member's device when it comes
     online; escrow remains an opt-in enterprise policy. This supersedes the
     passkey-only E2E model of D23, D148 and D150.
152. **Getting a new device in is simple (G1c):** there are no matching codes.
     A new device is brought in by:
     - **scanning a QR code**: the new device shows a QR code; scanning it
       with an already signed-in phone (camera or in-app) **signs the new
       device in and unlocks it** in one step;
     - **the recovery key**;
     - a synced passkey, for passkey users, which works automatically.
     The QR binds the request physically, so scanning it is the consent.
153. **QR sign-in confirmation (G1d):** after scanning, the phone shows one
     confirmation naming the new device and its approximate location ("Sign
     in Firefox on Linux, near Essen, Germany?"). One tap, nothing to
     compare. QR codes expire after 60 seconds. This is the minimum that
     stops QR-login phishing.
154. **Users, groups and permissions (round G, kept simple):**
     - **Groups (G2):** groups created in infraternal are free; groups
       synced from an identity provider (groups claim or SCIM) are paid,
       read-only and mapped to roles in the UI; both mix.
     - **Grants (G3):** **who × role × hosts**, where hosts are host tags or
       all hosts. Access is the union of grants; there are no deny rules.
       Actions are declared by plugins.
     - **Roles (G4):** Owner, Admin, Operator, Viewer plus custom roles. The
       session owner can always see and end their own session.
       **Simplicity of the permission system is a requirement.**
     - **Identity-provider mapping (G5):** `infraternal-admins` → Admin and
       `infraternal-users` → Operator on all hosts, editable. The first
       OIDC sign-in never becomes owner.
     - **Group keys (G6):** follow D151; losing access rotates the group key
       and re-encrypts shared secrets automatically; rotating the real SSH
       keys on hosts is offered, not forced.
     - **Removal (G7):** access is rechecked at least every 5 minutes plus
       back-channel logout; removal cuts all sessions and live terminal
       connections at once and discards that user's device keys; SCIM
       removal is immediate (paid).
     - **Local users (G8):** local accounts by invite link (24 h expiry,
       passkey registration). **Local users can be turned off entirely**
       (OIDC-only deployments).
     - **Audit (G9):** grant changes, sign-ins, device approvals, host
       changes, session open and end, and shared-credential use are logged
       and visible in the UI (90 days default, D147).
155. **Releases and upgrades (round U):**
     - **Versioning (U1):** one version for the single binary, starting at
       **0.0.1 = the first stable release**. Only stable builds ship
       publicly; there is no public edge channel. Pre-release builds go
       only to the owner's own deploys (monitor01).
     - **Auto-update on by default (U2):** the server checks, verifies the
       signature, takes the pre-upgrade backup (D147), swaps A/B slots,
       restarts with sessions kept alive (shims survive), and the infraternal
       agents follow in lockstep (D135).
     - **Auto-rollback gets a ridiculous amount of effort:** health checks
       (HTTP, WebSocket attach, agent reconnect, DB migration success,
       session resume) gate every update, and any failure rolls back the
       binary and restores the pre-upgrade backup automatically. Every
       failure mode is tested deliberately, as in D135.
     - **Distribution (U3):** signed release files on Forgejo, mirrored to
       GitHub, verified against a key built into the binary. No central
       update server.
     - **Migrations (U4):** forward-only; a downgrade restores the
       pre-upgrade backup; tested against real old databases.
     - **Browsers (U5):** a toast says infraternal updated, and the page
       reloads when idle with no unsent input; sessions resume.
     *Pointer (2026-11-08, #341 B6):* D186 supersedes "no public edge channel"
     and "no central update server" (the builds host is the project's own). D295
     narrows the rollback: the previous binary plus one copy of the database
     taken right before the switch.
156. **Discovery and facts (round D):**
     - **Extended information (D1, D3):** cheap facts are on by default
       (opt-out); expensive or sensitive facts and the noisier discovery
       sources (IPs, listeners, workloads, mesh topology, SSH and firewall
       posture, updates, disk health; LAN neighbours, mDNS, Proxmox,
       Docker/Kubernetes contexts, libvirt) sit behind one **"Gather
       extended information"** switch. Whether it is global, per host or
       both is still to be grilled and designed.
     - **Add-host list (D2):** shows names; an IP is revealed on tap with a
       text-morph animation in the spirit of SwiftUI's numericText (the
       torph library is the reference), decided against the mockup.
     - **Platform order (D4–D7):** Windows comes after the first Linux
       release (an issue carries everything a job needs to start). BSD and
       appliance priority follows enterprise relevance, to be researched
       first. Talos and Bottlerocket are unsupported for now; guests (WSL,
       Termux, Crostini) are labelled as guests. macOS 13 or later, Intel
       and Apple silicon.
     - **No one-shot probe (D8), which supersedes the probe mode in D145:**
       before install, SSH runs only a tiny read-only sniff (OS, CPU
       architecture, init, passwordless sudo) to pick the binary and ask for
       root consent. Then the infraternal agent is **installed first**, and
       it gathers every fact itself, as parallel and async as possible.
     - **Observe first, manage later (D9):** infraternal is a
       management/control plane, but management actions (updates, package
       operations, config changes) come much later, once the base is stable.
       Until then, collection is strictly read-only: no cloud metadata or
       credentials, no package refresh or updates, no root without consent,
       no host-key bypass, no login attempts, no workload dumps, no SMART
       self-tests, no SSH to shell-less appliances. We iterate slowly and
       stay stable.
157. **Extended information and compose mode (rounds E and C):**
     - **"Gather extended information" (E1–E4):** a global default, off,
       overridable per host group and per host; the most specific setting
       wins, and each place shows where a value is inherited from. It is
       switched from the Machine tab's "more", the host-group settings, the
       global settings and the add-host window. Switching it on shows one
       plain line saying what it adds and that it is read-only, with no
       dialog. Switching it off deletes the collected extended facts at
       once, and the audit log records it. **Expensive commands are
       identified and measured, and collection is conservative with them**
       (sampled rarely, cancelled on hang, never on a timer while the host
       is busy).
     - **Compose mode (C1–C4):**
       - an inline local line editor in the terminal's own font and theme
         colours, with a subtle header marker; Enter sends; local history
         is merged with the shell's history where readable;
       - it turns off automatically for full-screen apps, password prompts,
         when no prompt is detected (OSC 133 first, a heuristic otherwise)
         and on Ctrl-C;
       - completion: instant local suggestions, and Tab asks the shell;
       - it is offered once by toast when the RTT stays above 150 ms on a
         phone or 250 ms on desktop, and remembered once accepted.
158. **Machine tab adjustments (owner review of the in-product prototype):**
     - The OS logo sits **at the top**, always (it looks better). This
       replaces D126's left/top split.
     - **No copy icons on rows.** On touch, **double-tap** a value to copy
       it; on desktop, a **single click**. Feedback is the D103 tick swap
       inline, plus a warm tooltip "Copied".
     - The pills (window pill, tab tray) are vertically shorter.
     - Mobile typography is tightened: one type scale, aligned key and
       value columns, values that fit without awkward wrapping.
     - The bottom toolbar (key tray) never touches a window card: a
       consistent gap separates them, and the toolbar pill is vertically
       shorter (touch targets kept by padding).
159. **Touch and pointer model for windows on the canvas (refines D118/D125):**
     - **Activation:** one tap or click on an inactive window activates it
       (accent border) without opening the iOS keyboard; a tap on the
       already-active window focuses the terminal and opens the keyboard.
       The sidebar is never required to switch windows.
     - **One finger inside a window** scrolls that terminal: scrollback
       vertically, and horizontally when its content is wider. At the end it
       stops and never drags the canvas by accident.
     - **Two fingers anywhere pan the canvas** in both axes, with momentum.
       This is how a horizontal split (stacked windows) is reached on a
       phone. iOS Safari delivers multi-touch to web apps, so this works
       there.
     - **Pinch** changes the terminal font size (as the owner asked
       earlier); it is distinguished from a two-finger pan by finger spread
       vs common translation. The canvas overview is the toolbar's grid
       button, with toolbar ← → stepping between windows.
     - **Desktop:** the trackpad or wheel scrolls the terminal under the
       pointer; Shift is horizontal; Space+drag or middle-drag pans the
       canvas; a click activates a window.
     **Pinch amended (owner, 2026-11-03):** pinch never zooms the viewport
     while the canvas is locked. With the canvas unlocked, a pinch over the
     canvas zooms the canvas. Inside a window, pinch belongs to that window's
     content: a terminal changes its font size, and an app window passes the
     pinch to the app. On the canvas, the browser's own page zoom never
     triggers. Standalone docs pages keep the browser's zoom, which readers
     need for accessibility. Zoomed out to thumbnails on an unlocked canvas,
     a pinch zooms the canvas so you can get back in.
     - *Later (owner, 2026-11-21, #557):* D374 A17 and D377 replace D275's vertical column step and Shift+wheel behaviour.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas with a conventional
     app shell; the canvas pan, zoom and pinch-zoom parts above are superseded.
160. **One reusable, per-instance-extensible component per UI concept:**
     every UI concept (overlay/popover/sheet material, pill, capsule tabs,
     rows, tooltip, tick and copy swap, toast, buttons, spring) exists
     **once** in `packages/ui`, is extensible per instance (props, CSS
     custom properties, slots), and is used everywhere. One-off copies are
     not allowed: the orchestrator rejects job diffs that hand-roll
     duplicates. An optimisation to a component therefore lands everywhere.
     Performance is the highest concern in every shared component. The
     **overlay material** (D72: translucent glass with a light blur,
     hairline and soft shadow) is one token set used by every popover, the
     info popover and session manager included. It is never opaque and
     never so blurred that it reads as opaque, and it is checked in every
     theme.
161. **Enterprise OS priority; BSD deferred:** platform work prioritises
     enterprise operating systems:
     - **enterprise Linux** (RHEL and its rebuilds Alma and Rocky, SUSE/SLES,
       Debian, Ubuntu, **Proxmox VE**);
     - **macOS** (13+, Intel and Apple silicon, D156);
     - **Windows** (Windows Server and 10/11, #70).
     BSD and BSD-based appliances (FreeBSD, OpenBSD, NetBSD, TrueNAS,
     pfSense, OPNsense) are **deferred**; the ranking in #71 is kept for
     later. The first release covers the enterprise Linux set; macOS and
     Windows follow as the next platforms.
162. **No new UI reaches the product without mockup rounds:** every new
     screen, flow or component goes through an in-product prototype (behind
     a flag, on the preview, never deployed to production) and several
     refinement rounds with the owner before it is integrated. Fixes to
     already-approved UI may ship directly. The recovery sign-in flow (#45),
     built without a mockup, is held back from production until it has had
     its mockup rounds.
163. **Our own WireGuard mesh, a role of the one binary (grill #79):** the
     mesh is ours and open source (AGPL). Any server or infraternal agent
     node can be a mesh peer, a relay (D131) and/or a backup host (D147).
     - **Stages:** stage 1 joins nodes (the server and infraternal agents);
       stage 2 adds user devices as native clients, **macOS first, then
       iOS**. ~~A browser cannot be a mesh peer: it reaches mesh hosts
       through infraternal (terminals, VNC).~~ *(Superseded 2026-12-01; see
       the browser and extension peer amendment below.)* Mesh stays optional
       (N2).
     - **Stage 1 platforms:** Linux only (D161 set), using **kernel
       WireGuard**. macOS and Windows nodes follow with a **userspace
       engine** chosen by the owner from measured candidates
       (AGPL-compatible).
     - **Privileges:** the mesh runs with root privileges. Kept simple: no
       split helper and no unprivileged fallback mode.
     - **Coordination:** the infraternal server coordinates: it hands out
       addresses, distributes public keys and the rules. Each node creates
       its own private key, which never leaves it.
     - **Paths:** nodes try a direct path first and fall back through the
       server, which always runs a relay, or through any other relay; they
       move back to direct when it opens. One relay role serves terminals
       and the mesh.
     - **infraternal's own traffic** (terminal, VNC, backups) moves to a
       mesh path automatically when it measures faster, falls back without
       breaking the session, and needs no arrow (session permissions
       already cover it).
     - **Interfaces:** CLI (`infraternal mesh status` and friends), API and
       MCP expose everything; the UI is the primary way to use it.
     **Linux engine amended (owner, 2026-11-02, #260):** "using kernel
     wireguard right now is a path backward, let's directly use gotatun
     and keep shipping improvements. our own app would become a nice
     dogfood." Linux nodes run the userspace GotaTun engine from our fork
     (github.com/kaygdotorg/gotatun, pinned by commit; MPL-2.0, already
     allowed by cargo-deny), the same engine family as macOS (D169).
     Kernel WireGuard stays selectable per node only as a transition
     fallback. Measured on #260 (R4b, perf VM): at the time of the
     switch the fork matched kernel throughput (about 3.0 / 2.5 Gbit/s at
     1 / 8 flows) at 21.9 KiB per peer, with loaded p99 latency about 3×
     kernel's. That gap is tracked work, not an accepted cost. A
     userspace engine lets mesh SSH and published services on the
     node's mesh address be answered in-process (#221 S4, #281).
     **Browser and extension peers amended (owner, 2026-12-01, #580):** a
     browser page and the Chromium/Firefox extension become real mesh peers
     ("yes please"): our Rust engine runs as WebAssembly and sends its
     encrypted packets over WebTransport or a WebSocket to a relay, since a
     browser cannot send UDP. The WebAssembly peer in the browser is built
     first; the extension follows.
     - *Amended by D434.*
164. **Mesh membership and access:**
     - **Automatic join:** every infraternal agent joins the mesh.
     - **Deny by default:** a joined node reaches only the server until
       access is granted.
     - **Arrows grant access (stage 1: nodes and tags):** on the canvas, an
       arrow A → B lets A open connections to B (replies flow back); a
       double-headed arrow allows both ways. All ports by default,
       narrowable to ports or discovered services. Endpoints switch easily
       between node and tag; "user" is shown greyed out ("Arrives with
       devices") until stage 2, when a user arrow means "this person's
       devices can reach this". Each arrow is a D154 grant.
     - **Arrow display:** solid = direct, dashed = via relay (named), RTT
       on hover or tap only, and a quiet marker when a rule has not reached
       a peer yet.
     - Subnet routes and exit nodes come later; stage 1 stays simple.
     *Pointer (2026-11-08, #341 B4):* D216 settles the default per edition:
     allow by default in Community, deny by default in Enterprise. D242 and D252
     refine removal of access and the access words; D302 restates D216.
165. **Mesh addressing and names** (amended 2026-11-28 by the owner: record the shipped server-domain suffix and `.internal` fallback/alias):
     - **IPv4:** a fixed range per deployment, **10.254.0.0/16** by default.
       Setup checks it against routes in use and offers another range on
       overlap; it never changes silently.
     - **IPv6:** each node also gets a fixed private (ULA) address, used
       for routing; the UI shows IPv4.
     - **DNS:** every node gets a name under the server's domain by default
       (for example, `<host>.ssh.kayg.org` when the server runs at
       `ssh.kayg.org`). `.internal` is always available as well, and is the
       default when the server has no domain. The suffix is changeable to any
       domain (e.g. `vpn.kayg.org`). The infraternal agent's resolver answers
       only mesh suffixes and never takes over the host's DNS.
     - *Amended by D442.*
166. **Mesh keys and failure behaviour:**
     - **Rotation:** each node replaces its own key silently every **7
       days** by default (configurable), with no dropped connections.
     - **No expiry:** node membership never expires; nodes stay until
       removed. Removal makes the server tell every peer to drop the key at
       once, so the removed node is cut off even if it is offline. User
       devices (stage 2) are decided separately.
     - **Server unreachable:** the mesh keeps working on the last known
       rules with no time limit. A removal reaches each peer when it
       reconnects; the UI shows peers that are behind on rules.
167. **Mesh build order and performance gates:** the mesh core (join, keys
     and rotation, direct and relayed paths, DNS, deny by default, CLI,
     API, MCP) is built first, with **no UI**; in parallel a job measures
     the userspace engines. The arrows and every other mesh UI go through
     mockup rounds (D162) after the canvas is approved, even if that means
     the UI comes much later. **Performance is measured in every round** of
     backend work, not only at the end: throughput and added latency per
     path (direct, relayed, India ↔ Germany), CPU and memory per peer ×
     the expected peer count, idle cost, join time, rule-propagation time
     and rotation impact. A round that regresses a number needs a
     benchmark that justifies it (priority 1).
     *Pointer (2026-11-08, #341 B4):* "Deny by default" here follows D164. D216
     sets it per edition: allow by default in Community, deny by default in
     Enterprise.
168. **Internal CA: Ed25519, locked until an administrator unlocks it**
     (#78):
     - The CA signing key is **Ed25519** (measured equal to P-256 in speed
       and memory; it matches the existing host keys and gives smaller
       certificates).
     - The CA private key is stored encrypted. After a cold start it stays
       **locked** until **any user with the administrator role** unlocks it
       with their passkey. The CA key is wrapped once per administrator
       (as with device keys, D151), and granting or revoking the role
       rewraps it.
     - **Owner, 2026-12-01 (#643):** A new administrator confirms with
       their own passkey while the CA is unlocked to seal their copy.
     - Revocation stops the server from accepting that administrator's copy.
       An offline copy they kept still holds the CA signing key. Replace the
       CA root to stop trusting that key.
       [CA root replacement plan (#696)](https://git.kayg.org/kayg/infraternal/issues/696)
     - **While locked**, existing connections and infraternal agent
       reconnects keep working (verifying needs only the public CA
       certificate). Only enrolling new hosts and renewing certificates
       wait.
     - The server **locks only on a cold start**: a crash, a host reboot or
       power loss, a manual stop/start, or a restore or migration to another
       host. It never locks on a timer. An **auto-update or rollback hands
       the unlocked key to the new process in memory**, so updates do not
       lock it (unless the handoff itself fails, which then counts as a
       cold start).
     - Infraternal agents renew at half of the 7-day lifetime, so any
       restart leaves every certificate at least 3.5 days. While locked,
       administrators are notified, and again before any certificate gets
       close to expiry.
     - *Later (owner, 2026-12-01, #580):* after a coordinator takeover, the CA
       stays locked until one passkey tap (see D416).
     - *Amended by D434.*
   - *Amended (owner, 2026-12-17, #1139, B6):* retires when the server
     certificate authority is removed (see D449's amendment of this date).
169. **WireGuard engines (#81, research/mesh-engines):**
     - Linux kernel WireGuard is driven by **our own small typed netlink
       client** (on MIT/Apache crates, chunked peer updates; measured 66 ms
       for 1,000 peers and 10 µs for a one-peer change).
     - The userspace engine for macOS nodes is **GotaTun** (Rust, MPL-2.0,
       independently audited), with our own macOS tunnel adapter in place
       of its bundled one (whose licence we cannot use). wireguard-go was
       rejected: it adds a second language runtime (+3.5 MB) and
       cross-language integration risk.
     - The Windows tunnel driver is **deferred** until Windows nodes, with a
       licence review then.
170. **Scale, order, test hosts, self-measurement, deploys (round B):**
     - **Design point per server:** 1,000 nodes, 200 concurrent terminal
       sessions and 50 users; tests run at 10,000 nodes for headroom. Every
       "per unit × expected count" budget uses these numbers.
     - **Backend order after remote infraternal agents phase 1:** relay mode
       (D131), then auto-update with rollback, then wiring the mesh to the
       server and infraternal agents, then backups (D147).
     - **Test hosts:** monitor01 runs the server **as root** (fresh deploy
       2026-10-07, system unit, data in `/var/lib/infraternal`), so the
       owner can test the user → root infraternal agent upgrade. o1 and o2
       take rootless test agents that are removed after each test.
     - **Self-measurement:** the deployed server records its own latency
       (RTT, echo p99, reconnect, sign-in) on the real path, stored locally
       and visible to administrators, never sent anywhere.
     - **Deploys:** lean and fast: every change that passes its gate and a
       hands-on check is deployed to monitor01 with a short note, for many
       quick test rounds. Mockups never deploy before owner approval.
171. **The orchestrator builds the UI (owner, 2026-10-07):** after GPT-built
     mockups were repeatedly rejected as heavy and unsubtle, every UI mockup
     and UI change is written by the orchestrator (Claude) itself, in the
     product code, and checked by clicking through it before the owner sees
     it. Codex jobs keep backend, tests, measurement and mechanical work. The
     taste rules apply to all UI: subtle; focus rings only for keyboard focus;
     no glossy bevels on in-page controls (glass only for floating overlays,
     D160); desktop-sized controls on desktop; every state change animated;
     one input rather than mode tabs; no settings sections inside flows.
172. **Discovery sources live only in Settings (owner, 2026-10-08; supersedes the
     in-flow switches of D141-H11):** add host never shows source toggles or
     an "extended information" switch. Discovery uses every source
     automatically; per-source switches exist only in Settings.
173. **QUIC's binary cost is accepted (owner, 2026-10-08, #78):** the quinn QUIC
     transport (D41) needs rustls with the ring provider next to OpenSSL; it
     adds about 2.8 MB (x86) and 2.4 MB (ARM) to the static binary. Pointing
     rustls at OpenSSL saved only 0.4 MB and nearly doubled per-connection CPU,
     so it was rejected. The size baseline is raised for this growth only,
     with the per-crate breakdown recorded; the allowance for future growth
     stays 256 KiB.
     *Pointer (2026-11-08, #341 B10):* D243's amendment (2026-11-01) removed the
     binary size caps and the 16/64 KiB approval bands. The cap and ratchet
     wording here is history; sizes are now measured and reported, not capped.
174. **Type scale: one text size, bigger touch targets (owner, 2026-10-08):**
     ~~text sizes follow the sign-in card on every platform (no larger phone
     text scale);~~ *(Superseded 2026-12-01; see amendment below.)* touch
     devices get 44 px targets through padding and row height only. Supersedes
     the separate touch text scale in TASTE.md.
     **Superseded (owner, 2026-12-01, #691):** "agreed" to Q1 of
     `docs/design/design-foundations.md` (commit `665d4dedc` on
     `j1524-design-foundations`). Text sizes follow each platform instead of
     one text size everywhere: phone web body 17 px, labels 15 px, captions
     13 px; desktop and Mac values per `docs/design/design-foundations.md`
     (section 4). Also amends the phone sizes in D372 and D373.
175. **Maple Mono NF is the default font (owner, 2026-10-08):** the UI and the
     terminal use Maple Mono NF (SIL OFL 1.1, AGPL-compatible) instead of
     Geist Mono, for its cursive italics, ligatures and Nerd Font glyphs
     (which fix powerline symbols in prompts). Fonts are subsetted and
     self-hosted as woff2 to keep load time low; ligatures are on in the UI,
     and in the terminal only where they keep every glyph on its cell
     (measured, with cursor-alignment tests).
     *Pointer (2026-12-08, #691):* the owner's default-fonts round of
     2026-12-03/04 made **Cascadia Code** the terminal default (J1752c,
     `4320ecc62a`); the UI stays Maple Mono NF. Owner, 2026-12-08: "why is
     cascadia code not the default terminal font like we decided?" Shipped
     by J1959.
176. **QUIC stays on quinn + rustls + ring (owner, 2026-10-08, #88):** measured
     against OpenSSL's native QUIC on the same harness. rustls + ring
     handshakes in 0.96 ms vs 4.9 ms, holds 44 KB per idle connection vs
     70 KB (about 44 MB vs 70 MB at 1,000 hosts), matches throughput on a fast
     link, integrates directly with the async runtime and supports 0-RTT.
     OpenSSL's only advantage is about 1.8 MB of binary size, already
     accepted in D173. The delayed-path row needs a rerun with matched packet
     loss before its exact gap is quoted; it does not affect this choice.
     Next: measure BBR congestion control at the India–Germany latency.
     - *Amended by D434.*
177. **Canvas vocabulary, toolbar and locks (owner, 2026-10-08, #89, #91):**
     - **Names:** the *toolbar* is the bottom bar on touch devices, with
       two rows: the *key row* (terminal keys the on-screen keyboard
       lacks) and the *canvas row* (canvas controls). The *canvas lock*
       (snap) keeps the canvas snapped to windows; the *input lock* (the
       padlock) keeps all input inside one window. A *view* is a named
       area of the canvas (Console, Containers, Topology); the *top pill*
       is the centred pill at the top.
     - **Rows:** switch automatically by focus; swipe up for the canvas
       row, down for the key row; horizontal swipe scrolls a row. The
       toolbar never hides (slim strip while reading scrollback).
     - **Canvas row:** ⌘K · views · ← → window · canvas lock · overview ·
       input lock · split · add host · sidebar, customisable in
       Settings → Toolbar (reorder, show/hide, reset).
     - **Key row:** current keys, sticky Ctrl/Alt, Paste; custom keys later.
     - **Canvas lock:** on by default and re-enabled on every view switch
       or fly-to; one window per swipe (a flick may move two); phones show
       neighbours peeking; one finger scrolls the terminal, two fingers or
       ← → move windows; when turned off it stays off until the next view
       switch. Desktop: icon buttons right of the top pill; ⌘1–9 views;
       the canvas lock is ⌘⇧G (Ctrl+Shift+G elsewhere).
     - **Top pill:** the view's icon and name, a quiet session count, the
       connection status icon and the ⌘K hint; tap for the view switcher;
       it is the morph source for `?` and the floating terminal; it does
       not name the active window.
     - **Input lock on touch:** in the canvas row; input stays in the
       window, swipes don't move windows, the key row stays; locking with
       the canvas lock off snaps to the window first and unlocking
       restores the previous state.
     - **Follow-ups (same day):** every shortcut is configurable in
       Settings → Shortcuts (one registry feeds `?`, ⌘K, tooltips and the
       toolbar; conflicts warn with swap or cancel). The toolbar layout is
       per account with a per-device override. Long-pressing the toolbar
       opens the same editor in place (wiggle, drag, hide, add). A
       horizontal swipe on the top pill steps between views with motion,
       and the canvas lock re-engages on landing.
     - *Later (owner, 2026-11-21, #557):* D374 A17 and D377 replace D275's vertical column step and Shift+wheel behaviour.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas, views and top pill
     with a conventional app shell (flat sections, generic Workspaces, no top
     bar); the canvas vocabulary, canvas lock and top pill parts above are
     superseded.
178. **Sessions, the per-account canvas and the sidebar (owner, 2026-10-08, #89):**
     - **The canvas belongs to the account:** open windows and their
       arrangement are the same on every device; each device keeps only
       its own camera (current view and position). A ⌘K "Jump to where you
       were on <device>" action hands off between devices.
     - **Session states:** open (has a window on the account's canvas),
       detached (running, no window), exited (final screen and exit code
       kept with "Run again" until dismissed or 7 days). Viewing by other
       accounts ("shared") is designed with multi-user (enterprise).
     - **Splits and windows:** a split always opens a new shell, no prompt;
       splits are windows in the one structure, no nesting, with the
       droplet animation. Closing a window never ends its session.
       Detached sessions are never ended automatically by default; an
       optional per-host idle limit exists.
     - **Terminal size:** when a session is visible on several devices,
       the device last typed on decides the size, automatically; others
       show it scaled to fit.
     - **Names:** automatic from the running command or folder (later
       inferred from what the user is doing), renameable; the session
       name is the window's name.
     - **Activity:** detached sessions show a quiet dot for new output and
       ✓/✗ when a command finishes; push notifications later.
     - **Session manager:** an icon at the top right of each window
       (desktop), an action in the mobile canvas row, and every session
       on every host in ⌘K.
     - **Sidebar = inventory, canvas = workspace:** the sidebar has one
       section per view the account's grants allow (Console, then
       Containers, VMs and so on as they arrive), each listing hosts and
       their items with open/detached/exited markers, ordered by frecency;
       tapping a view flies the canvas there, tapping an item opens or
       flies to it. Section expansion belongs to the account.
     - **Settings → Devices:** lists every device signed in to the account,
       with where each is looking, for handoff.
       Each device has an editable name, type, last seen, current view and
       online state, with "Jump to its view" and "Sign out this device"
       (compact confirm). Opening the app on a different device shows a
       one-time "Continue from <device>?" chip that fades on its own.
     *Pointer (2026-12-01, #691):* D418 replaces the per-account canvas,
     per-device camera and canvas views with a conventional app shell, flat
     sections and generic Workspaces saved end-to-end encrypted on coordinators.
179. **Settings is a view on the canvas, not an overlay (owner, 2026-10-08, #89):**
     Settings is a view like Console or Topology, listed last in the sidebar
     and the view switcher. Each section (Appearance, Toolbar, Shortcuts,
     Devices, Account, About; admin sections by grant) is a window in that
     view, using the same window frame, tiling and canvas lock. ⌘K jumps to
     any section. Leaving Settings is switching views. Changes apply live.
     Supersedes the Settings overlay mentioned in D177 and D178.
     *Pointer (2026-12-01, #691):* D418 replaces canvas views and the canvas
     lock with a conventional app shell of flat sections and generic Workspaces.
180. **The canvas document (owner, 2026-10-08, #93):** our own small,
     versioned JSON format (`infraternal.canvas`), per account (D178).
     - It holds layout and references only, never content (no scrollback,
       secrets or configuration).
     - Views have a kind and a layout (tiled: columns of windows with
       relative weights; graph: nodes and edges). Views sit on a coarse cell
       grid.
     - Windows reference their target by a stable ID plus a readable name;
       the same IDs back deep links (#86).
     - Edges reference grants by name only, never the rules themselves.
     - Sync works by small server-applied operations with a revision
       number, so concurrent edits from several devices all survive.
     - Graph nodes are laid out automatically; nodes the user drags are
       pinned and saved.
     - Exports: our JSON (with import), Markdown, image (share studio, #94)
       and Excalidraw; JSON Canvas only if cheap. IPs are redacted by default
       in exports, hostnames and usernames on request.
     - The Topology view is renamed **Mesh**.
     - Live sharing of content (a link for instance users or anonymous
       viewers, with view or edit permission) is a separate feature from
       the share studio, still to be designed.
     *Pointer (2026-12-01, #691):* D418 supersedes the `infraternal.canvas`
     document and coarse-grid views here; layouts and generic Workspaces are
     saved on the coordinators end-to-end encrypted.
181. **Adding hosts uses the system OpenSSH (owner, 2026-10-08, #78):** the
     add-host flow runs the system `ssh`, so the user's `~/.ssh/config`,
     `known_hosts`, keys and agent work unchanged. A built-in client (russh)
     comes later for interactive browser sessions, with its own security
     review, and falls back to the system OpenSSH wherever it lacks support.
182. **Sharing layouts with teammates (owner, 2026-10-08, #93):** a layout (one
     or more views, picked in the share dialog; "everything" is selecting
     all) can be sent directly to users or groups on the instance. The
     recipient gets a **copy** that is theirs to change, arriving as a new
     view on their canvas (named after the sender, e.g. "Incident (from
     kayg)"), never replacing or merging into an existing view, with a quiet
     notification. Windows connect as the recipient through their own grants
     ("no access" where they lack one). Admins and owners can also publish
     **team layouts** that stay linked and update for everyone who follows
     them (enterprise). Export and import use the same mechanism across
     instances.
183. **Backend for the real canvas and add-host (owner, 2026-10-08, backend
     grill round 1, #98, #99, #100, #87):**
     - **One connection:** a device's windows share its one WebSocket as
       streams of the multiplexed protocol (D11).
     - **Hidden windows:** windows off-screen, in other views or zoomed
       out get no live bytes, only a "changed" marker. They get a snapshot
       when shown; thumbnails refresh at about 2 Hz.
     - **The canvas document** (D180 JSON) lives in the server's SQLite per
       account as an operation log plus periodic snapshots, over the same
       WebSocket. Each operation carries its base revision; the later edit
       of a window wins, and a close beats a move or resize.
     - **Add-host** runs from the infraternal server with the system
       OpenSSH (D181). It detects automatically whether **network auth**
       (NetBird, Tailscale, Twingate and similar) or **local auth** applies.
       Local auth tries the server's own dedicated Ed25519 key first (never
       the system's keys; locked with the CA after a cold start, D168),
       then the user's passkey-encrypted key, then a password used once.
       It asks the user to choose only as a last resort; a pasteable
       one-line install command remains for unreachable hosts.
       The server's key is created automatically on first start and its
       public half is shown in Settings, ready to copy into hosts.
     - **Exited sessions** keep the final screen and the last 256 KB of
       output on the server for 7 days or until dismissed. A fast command
       history and log search (history-style and log-indexing features)
       comes later.
     - **Names:** the infraternal agent derives session names from the
       foreground command and working folder, only while active.
     - **Command finished:** comes from shell integration markers, else
       "output stopped and the prompt returned". Shell integration is
       injected automatically and additively without editing the user's
       shell files.
     - **Terminal size** follows the device that last sent keys or a paste,
       with about 500 ms of hysteresis; focus, scroll and viewing don't
       count.
     *Pointer (2026-11-08, #341 B5):* D214 replaces the "one connection" rule
     above: the number of WebSockets per page is a measured choice.
     *Pointer (2026-12-01, #691):* D418 supersedes the canvas document and
     zoomed-out canvas thumbnail parts above.
184. **Update source and signing (owner, 2026-10-08, backend grill round 3):**
     server and agent releases come from **builds.infraternal.com** (the
     URL stays configurable). Every release is signed, and the server refuses
     unsigned or wrongly signed artifacts. The release signing key's public
     half is built into the binary and the private half never lives on a
     server.
185. **Updates, channels and relays (owner, 2026-10-08, backend grill round 3):**
     - **Updates:** the server updates itself automatically as soon as a
       verified release appears, keeping the previous binary for automatic
       rollback when the new one fails its health check (mirroring the agent
       A/B swap, D135). A quiet window or manual updates are optional
       settings.
     - **Channels:** "stable" by default; anyone can opt in to "edge" (the
       owner runs edge).
     - **Signatures:** minisign-style Ed25519 (D184), verifiable offline.
     - **Relay and direct path, side by side:** relay mode (the TURN relay in
       the same binary, the server relaying by default, and the "Run a relay
       here" checkbox) and the WebRTC direct path are built side by side, so
       they can be benchmarked against each other.
     - **Relay choice:** the client automatically uses the relay with the
       lowest measured round trip, re-checks on network changes and switches
       mid-session without losing bytes; the user can override the choice
       at any time.
186. **Channels, backups and recording (owner, 2026-10-08, backend grill round 4):**
     - **Both channels are public** on builds.infraternal.com: stable by
       default, edge opt-in for anyone (labelled "may break"); Forgejo and
       GitHub are mirrors. Supersedes D155's "no public edge channel" and
       "no central update server" (the builds host is the project's own).
     - **Backup destinations** (extends D147): local, any infraternal host,
       S3-compatible and SFTP, plus **Proxmox Backup Server**. Every
       destination receives only already-encrypted backups. PBS gets
       **native** support only (no CLI wrapper), built later; its library
       choice is measured and brought to the owner when that work starts.
     - **Backup proof:** the latest backup is test-restored automatically
       every week into a scratch area and verified; failures alert the
       admins.
     - **Backup key:** a dedicated key wrapped for every admin (as D168 does
       for the CA), not one person's recovery words.
     - **Recording and audit mode** (D128): off by default, enabled per host
       group or role; recorded by the infraternal agent, signed and uploaded;
       a compact binary format with timing, replayed with the same terminal
       renderer; kept 90 days; an enterprise feature.
       - *Amended (owner, 2026-12-01, #580):* the server-in-path parts for
         recording are amended by D416 — the node keeps sessions and a
         recorder role stores recordings.
187. **Several people on one instance (owner, 2026-10-08, backend grill round 5; refines D154):**
     - **Visibility:** owners and admins see every session; everyone else sees
       only their own. Joining a colleague's session goes through explicit
       sharing (#96).
     - **Joining:** shared sessions use the share's permission (view or
       edit). An admin looking in uninvited is view-only, and typing needs the
       session owner's approval. Every join is shown to the session owner and
       audited (D154 G9).
     - **Views follow grants:** a view appears when the person holds any grant
       whose role includes that view's actions on at least one host. Settings
       is always present; admin windows appear only for admins. There is no
       separate view permission.
     - **Granular roles:** permissions such as "publish team layouts" (D182)
       are actions inside roles. Roles are granular, and custom roles are
       easy to make (start from a built-in role, tick actions), keeping the
       system simple (D154 G4).
     - **Presence:** avatars on a window's pill when others have the same
       session or view open, and an "is typing" marker; no extra cursors (a
       terminal has one).
188. **Transfer budgets: a strict critical path, a separate deferred budget (owner, 2026-10-08):**
     the JavaScript transfer gate measures the **critical path** (everything
     needed before the first paint of sign-in and the first screen) against
     the existing strict budget, which serves the under-1-second first paint
     on a mid-range phone. Code loaded after the first paint (the canvas
     views, Mesh, toolbar editing, the droplet, settings windows) has its own
     separate budget, so neither can grow unnoticed. Budgets change only with
     measurements in the commit.
     **A third class, on demand (owner, 2026-10-08):** code loaded only when
     the person takes an action (the add-host wizard, the share studio,
     Settings windows) has its own budget instead of counting as
     after-first-paint code.
     **Critical budget raised to 320 KiB gzip / 267 KiB brotli (owner,
     2026-11-01):** dev measured gzip 306,074 B (300 KiB cap) and the approved
     #259 rename work alone reached 307,714 B; the owner chose a moderate
     raise that keeps the gate (growth stays visible) over removing it or
     loading rename on demand. Big features still load on demand.
     - *Later (owner, 2026-11-21, #557):* the deferred budget is 60 KiB gzip / 54 KiB brotli for the whole class and the on-demand budget 20 KiB gzip / 18 KiB brotli per chunk, as `apps/tracer/transfer-budget.ts` enforces. The owner: "they're really small numbers for modern browsers, it's fine."
189. **Card and window transparency (owner, 2026-10-08; superseded by D322):** four levels for each,
     "Glass" renamed **Frosted**. Dark/light tint and blur:
     - **Solid:** cards 1.00/1.00, 0 px; windows 1.00/1.00, 0 px.
     - **Tinted:** cards 0.70/0.78, 8 px; windows 0.85/0.90, 0 px.
     - **Clear:** cards 0.40/0.50, 24 px; windows 0.65/0.75, 0 px.
     - **Frosted:** cards 0.20/0.30, 32 px; windows 0.45/0.55, 24 px.
     Defaults are **Tinted cards and Solid windows**. Every level must keep
     text legible (ghost-text and contrast checks). Per-level performance
     benchmarking is deferred; the code paths stay cheap (Solid windows paint
     no transparency or blur).
190. **The droplet split (owner, 2026-10-08):**
     - **Budding:** a small droplet swells out of the window's edge on the
       split side, pinches off through a liquid neck, snaps free with a
       wobble, then grows into the new window while the original springs to
       its new size.
     - **Content:** stays crisp. The liquid is the frame and outline only;
       the new shell fades in once grown, and text is never warped.
     - **Timing:** about 500 ms (bulge ~120, stretch and pinch ~150, snap,
       wobble and growth ~230), interruptible; reduced motion crossfades.
     - **Closing a split window** plays the reverse: it shrinks into a
       droplet that flows back and is absorbed with a small ripple.
     - **Rendering:** a per-pixel signed-distance smooth-min silhouette in a
       single short-lived GPU surface (iOS memory rule), anti-aliased at the
       device's real density, held to 60 fps or more.
191. **Phone window width, the keyboard and the plain background (owner, 2026-10-09):**
     - **Background:** the default background is **Plain** (it was Soft).
     - **Window width:** on phones a terminal window takes 99% of the screen
       width by default; desktop keeps today's width. The width is a setting
       under **Settings → Window Sizes**, with plain option names (technical
       detail, such as the percentage, only in an option's subtitle).
     - **Keyboard:** the on-screen keyboard never changes a window's width or
       its terminal's columns; only the height adapts.
     - **Focus on open:** a terminal never looks ready for typing (a blinking
       cursor) unless the keyboard can actually appear; on iOS the keyboard
       needs a tap, so the first tap on the terminal opens it.
     *Pointer (2026-11-08, #341 B14):* D322 round 2 renames Plain to Solid,
     removes Soft, renames Mesh to Gradient, and makes the background part of a
     preset.
192. **The direct path uses str0m (owner, 2026-10-09):** the browser-to-host
     WebRTC direct path (D185, #103) is built on str0m 0.24.x (sans-IO, driven
     by our own transport event loop; OpenSSL, already in the binary). Chosen
     over webrtc-rs 0.21 on the quiet perf-VM comparison: keystroke echo p99
     0.90 vs 2.90 ms, connection set-up 8.5 vs 209 ms, throughput equal within
     noise (11.3 vs 12.8 MiB/s median, overlapping ranges). The webrtc-rs
     candidate is removed; the trait boundary stays so the engine remains
     replaceable.
193. **Full screen a terminal (owner, 2026-10-09):** any terminal window can
     go full screen: it fills the viewport and shows nothing else except one
     small exit (un-full-screen) control in the top-right corner, which is
     always visible, on desktop and phone. On phones the key row is the only
     other thing shown (while typing). Keep it simple: no extra gestures or
     hidden chrome. It returns exactly where it was; the window grows to the
     viewport and the terminal refits once at the end. Mockup first (D162).
194. **Mesh arrows live only in the Mesh view (owner, 2026-10-09):** access
     arrows and the drag-to-allow connector are drawn only inside the Mesh
     view. Terminal windows on other views never show arrows on hover, split
     or move.
195. **Resizing windows (owner, 2026-10-09):** every window has four edges and
     four corners of its own, and a resize always moves the edge or corner
     being dragged; the opposite edge stays put. There is no shared divider
     between neighbouring windows: other windows make room by moving, never
     by changing their own size. Any window can be resized, including one
     alone in its strip, between the minimum size and the widest option of
     Settings → Window Sizes (D191), with the matching resize cursor on every
     edge and corner.
196. **Getting through NATs (owner, 2026-10-09, mesh grill N1–N6):**
     - **Direct paths, our own:** each node learns its public address from
       the server and relays (address discovery), the server swaps the
       candidate addresses between the two peers, and both send at the same
       moment to open their NATs. Built on our QUIC transport and relays
       (D176, D131). A job measures success rates per NAT type.
     - **Hard NATs** (both sides port-changing) are relayed in stage 1; port
       prediction is added only if measurements show many relayed pairs that
       could have been direct.
     - **Router port mapping:** nodes ask the home router to open a port with
       PCP and NAT-PMP first and UPnP as a fallback; on by default, with a
       per-node switch.
     - **Networks that block UDP:** relays also accept the mesh over TCP/TLS
       on port 443, so the mesh works wherever a website does.
     - **Any node can be a relay** (D131); peers pick the lowest-latency
       relay, as for terminals (#103).
     - **Priority features:** SSH over the mesh with our identities, exit
       nodes and subnet routes are very important and move ahead of the
       other extras (D164 had exit nodes and subnet routes "later"); a
       public exposure of services, file drop, device posture checks and
       connection logs come later.
197. **Mesh round 2: SSH, roles, DNS, exit nodes, routes (owner, 2026-10-09):**
     - **SSH over the mesh (M1):** works exactly like NetBird SSH and Tailscale
       SSH: the infraternal agent serves SSH on the mesh address only,
       authenticates the connecting mesh identity against the arrows, and
       needs no change to the host's sshd; plain `ssh host.internal` works.
       A lone SSH server is one easy command (`infraternal mesh up --ssh`).
     - **Every role runs on its own:** server, agent, relay, SSH, backup (and
       mesh) are each usable independently with sensible defaults. Roles turn
       each other on where it is obviously right: a host provisioned through
       add-host gets the agent, which enables SSH and relay; backup checks the
       free space and enables itself when there is enough.
     - **CLI:** human-readable, intuitive commands for everything, each with
       `--json` for scripts and AI agents.
     - **Exit nodes (M2):** an administrator marks any node as an exit node;
       arrows decide who may use it; clients pick one, with a "keep access to
       my local network" switch.
     - **Subnet routes (M3):** a node advertises networks; an administrator
       approves each; traffic is masqueraded by default (keeping the real
       address is an option); an approved network is a target for arrows in
       the Mesh view; overlaps are refused with a plain explanation. The
       Mesh view must make all of this pretty, simple to change and easy to
       read.
     - **Coexistence (M4):** our mesh runs side by side with NetBird and
       Tailscale; opt-in migration paths come later.
     - **Paths (M5):** whatever gives the least interruption and latency:
       probe at start and on network changes, switch only on a clear,
       sustained win, never lose bytes (D128), prefer direct when equal.
     - **Mesh settings in the UI:** change the address range and the domain
       suffix, add custom DNS records (name = value) for the whole mesh, and
       forward every other query to an upstream resolver of the owner's
       choice (a public resolver or their own, e.g. AdGuard).
     - **Build order (M6):** WireGuard data plane with coordinator wiring and
       deny-by-default first, then NAT traversal and port mapping (D196),
       then TCP/443, then SSH, subnet routes and exit nodes. The UI is
       mocked up as the pieces land.
     - *Amended by D442.*
198. **Every role and feature is a plugin you can switch and remove (owner,
     2026-10-09; restates D3, D15, D16):** server, agent, relay, SSH, mesh,
     backup and every later feature are plugins behind
     `infraternal-plugin-api`:
     - **Removable at build time:** each plugin is its own crate behind a
       cargo feature; a build without it compiles and runs, and its UI
       package drops out of the bundle.
     - **Switchable at run time:** each can be turned on or off per node
       (Settings, `infraternal <role> up|down|status`, API, MCP) without a
       restart of the others; turning one off leaves no listener, timer or
       background work behind.
     - **Declared, not wired by hand:** a plugin declares its actions,
       permissions, settings, defaults and which other roles it can turn on
       (D197), and the core discovers them; no feature is special-cased in
       the core.
     - New work (mesh data plane, relay, backup, metrics) is built this way
       from the start; existing code moves behind the interface as it is
       touched.
199. **Mesh settings and the CLI shape (owner, 2026-10-09, grill G1–G6):**
     - **No change ever drops a connection (G1):** changing the address
       range, suffix, rules or keys is seamless: names update first, nodes
       carry old and new addresses until every peer has moved, and only then
       is the old state removed.
     - **Old domain suffix (G2)** keeps resolving as an alias for 7 days, with
       a notice in the Mesh view saying when it stops.
     - **Upstream DNS (G3):** plain DNS, DNS over HTTPS and DNS over TLS, one
       global upstream plus selective routing (send chosen domains to chosen
       resolvers, e.g. a home AdGuard for one zone).
     - **Backup turning itself on (G4)** waits for a measurement of how large
       backups grow, and a separate backup grill (including high
       availability, automatic rollback of failed updates, and the
       architecture they need).
     - **CLI (G5):** one pattern for every role, `infraternal <role> up |
       down | status` (e.g. `infraternal mesh up --ssh`), each with `--json`;
       bare `infraternal status` summarises everything running on the
       machine. Very intuitive, very easy.
     - **Mesh view extras (G6):** "why can't A reach B", preview and undo of
       changes, temporary access, service discovery, live paths, `infraternal
       mesh doctor` and per-arrow traffic are each filed as an issue, to be
       grilled and refined for the easiest UX before they are built. Per-arrow
       traffic and service discovery grow with a later metrics, graphs and
       logs component. The basics come first.
200. **Remote desktops: native capture first (owner, 2026-10-09, VNC grill
     V1–V8; extends D104–D107):**
     - **Capture (V1):** where the infraternal agent runs on the machine, it
       captures the screen natively (ScreenCaptureKit on macOS, PipeWire or
       X11 on Linux) and encodes with the machine's hardware encoder; VNC
       stays for machines without an agent (Proxmox/QEMU consoles,
       appliances, third-party VNC servers). Both feed the same server-held
       session (D104). Feasibility is researched first (#139).
     - **Quality (V2):** latency first, adaptively: responsive on poor
       connections matters more than fidelity; at LAN speeds both. Video
       while things move, a sharp refresh once the screen settles. Encoder
       libraries come to the owner as measured candidates.
     - **Resolution (V3):** stream at the size the window needs (its
       on-screen size × the device's density), adapting on resize and zoom;
       full resolution in full screen.
     - **Phone input (V4):** trackpad mode by default (drag moves a cursor,
       tap clicks, two-finger scroll), direct touch one switch away; the key
       row gains Esc, Ctrl, ⌘, arrows and more; clipboard sync both ways when
       allowed.
     - **Several viewers (V5):** one person controls input at a time; others
       watch; taking control is one tap with a visible handover.
     - **Apple Screen Sharing logins (V6):** Macs with our agent first
       (native capture, no password); Apple's VNC login types later.
     - **In the canvas (V7):** a desktop is a window type like a terminal
       (frame, header pill, splits, full screen, lock, frame meter); off
       screen it stops streaming and keeps only its last frame.
     - **Order (V8):** native macOS capture, then Proxmox/QEMU over VNC, then
       native Linux capture, then RDP (IronRDP). Browser windows reuse this
       pipeline (#140).
201. **One control plane, many node components (owner, 2026-10-09, N7):**
     - **The server is the control plane** (sign-in, database, rules, web
       UI), one per deployment. It is created only by an explicit, confirmed
       `infraternal server init` ("This machine will become an infraternal
       server"; `--yes` for scripts). Afterwards `infraternal server` runs it
       as a service. The operator requests the setup token separately (D26,
       amended 2026-12-05, #765). No other command ever creates a server.
     - **Server features, not modes:** what the server offers (terminals,
       mesh coordination, backups, add-host, …) is a set of features
       switchable at any time in Settings → Server and with `infraternal
       server features`; setup asks "What should this server do?" with all
       ticked. A mesh-only server is the same server with only Mesh ticked.
     - **Node components:** `infraternal up` joins this machine to a server
       with sensible defaults (agent, SSH, relay, mesh node, backup where
       there is room); it finds or asks for a server and can never create
       one. Each component also runs alone: `infraternal <component> up |
       down | status` (mesh, relay, ssh, backup, agent). The server machine
       also joins as a node.
     - `infraternal status` shows the machine's role ("server" and/or "node
       of <server>") and every component running; every command has `--json`
       (D199).
202. **The CLI is pretty by default and teaches AI agents (owner, 2026-10-09):**
     - **Output:** every command prints clean, organised, human-readable
       output by default: short sections, aligned columns, plain-language
       states and next steps, colour and symbols used sparingly and turned
       off when output is not a terminal or `NO_COLOR` is set. `--json` gives
       the full machine form for every command (D199).
     - **`infraternal skill`:** prints agent skills for AI agents: for each
       command and subcommand, a concise description and step-by-step
       instructions (what it does, when to use it, inputs, outputs, `--json`
       shape, safety notes such as dry-run first for destructive actions).
       `infraternal skill` lists them, `infraternal skill <command>` prints
       one, and an option writes them as skill files for agent tools.
     - **One source:** help text, skills, the API, MCP and UI labels come
       from the same action definitions (D16), so they never drift; wording
       follows the plain-language rules (#112). Concise, cleanly organised,
       methodical.
203. **Terminal images and native capture, round 2 (owner, 2026-10-09):**
     - **Images (I1):** the shim keeps the original compressed PNG and sends
       it; browsers decode it in a Worker, cached by digest.
     - **Formats (I2):** the terminal renders only kitty formats (PNG, raw
       RGB/RGBA). Any other image format is converted to PNG and shown inline,
       with the original stored in shell history. Conversion of formats
       without a trusted decoder is decided in I2a.
     - **Decoder (I4):** the most performant and reliable PNG decoder by
       measurement (speed plus fuzzing), reported to the owner.
     - **Capture (C2), amended (owner, 2026-11-20, #146):** macOS has two
       modes, like Linux. **User mode (default):** the infraternal agent runs
       as the logged-in user; a one-shot privileged helper creates the mesh
       interface, route and resolver entry, then exits. **Root mode:** a
       LaunchDaemon for Macs with no logged-in user, with a per-user helper
       for capture and input, as part of the desktop plugin (D198).
       (Was: "on macOS the infraternal agent stays a daemon; a small per-user
       helper in the logged-in session does capture and input".)
     - **Engines (C4):** capture bindings and encoders are measured
       (latency, CPU and memory per session at ×10 and ×50); nothing chosen
       without numbers. The owner has an Apple Developer account for signing
       (C3, set up later).
     - **Test Mac permissions (C1):** jobs may grant Screen Recording and
       event-posting permission to our own spike binary on the shared macOS
       VM, through VNC over an SSH tunnel, and remove them afterwards.
204. **macOS capture bindings and encoder (owner, 2026-10-09, #139):**
     - **Bindings (C5):** the maintained `screencapturekit` Rust crate,
       pinned to an exact version after an AGPL compatibility check, behind
       our capture trait so it can be replaced. Measured on the macOS VM at a
       960×600 window: 0.8 / 3.6 ms delivery p50/p95 against 29.6 / 158.6 ms
       for generated `objc2` bindings, which also reported spurious idle
       frames.
     - **Encoder (C6):** VideoToolbox. H.264 first for the widest browser
       support; HEVC where the browser supports it. Encode latency is
       re-measured on physical Apple hardware when the owner's Mac is
       available (the VM measured 25–30 / 40–44 ms at 1080p60).
205. **Binary size, image limits and unsafe formats (owner, 2026-10-09):**
     - **Binary size (B1):** the binary may grow as features land; growth
       is not a reason to block a feature. Every change still optimises and
       strips aggressively (features off by default where D198 allows,
       no duplicated dependencies, size-focused build settings), and each
       job reports its size change with what it comes from.
       - *Amended (owner, 2026-12-16 ~23:20 IST, #1125): under 10 MiB.*
         Told that the release candidate's server binary is 51.8 MB and
         its device binary 28 MB, kayg said "get it under 10 MiB please".
         Each shipped infraternal binary must be under 10 MiB (10,485,760
         B). This tightens B1: growth is now bounded by this limit. Which
         levers to use (one crypto stack, splitting roles, removing
         duplicate dependencies, `panic=abort`) is still open and goes to
         kayg where a lever is a foundational choice.
         Relaxed on 2026-12-17: see D551 (cut as much as possible, one file).
       - *Amended (owner, 2026-12-19, #1125): release builds use
         `panic = "abort"`.* Asked "turn on panic=abort? It saves 6.65 MiB
         on the server and 2.63 MiB on a device; the cost is any crash stops
         the whole program", kayg said "Yes, turn on now, but fix the
         underlying issues later because we want to a release fast." This
         settles the open `panic=abort` lever above and replaces the root
         `Cargo.toml` choice to keep `panic = "unwind"` (made under D5 so
         that tokio isolates a panicking session task). What is accepted: a
         panic in one task, thread or session now stops the whole process
         (server or device), and the service manager restarts it. The code
         that relied on catching a panic (`catch_unwind` in the database
         pool, the shim host reactor, the revocation worker and the agent
         link runner; `JoinError::is_panic` reports) stops catching it in
         release builds. Restoring per-task isolation, or removing the
         panics themselves, is deferred to a later issue. Test and bench
         builds keep unwinding.
     - **Image limits (I3):** up to 4096 px on a side and 4 megapixels per
       image, about 32 MB of images kept per terminal with the oldest
       dropped first; a larger image shows a "too large, open original"
       card.
     - **Formats without a trusted decoder (I2a):** conversion runs in a
       sandboxed helper with memory-safe decoders; HEIC and AVIF show a
       placeholder card with the original kept in history until a trusted
       decoder exists.
206. **Shortcuts and the iteration loop (owner, 2026-10-09):**
     - **Rebindable shortcuts:** every shortcut can be rebound and is
       remembered per account; per-device overrides come later with their
       own UX round (the model leaves room for them). Defaults never use
       Option/Alt alone (it is Meta inside terminals and types characters
       on macOS) nor Ctrl+Alt on Windows/Linux (it is AltGr on many
       layouts). On macOS, split right and split down default to
       ⌃⌥R / ⌃⌥D, with ⌘D / ⌘⇧D kept as alternates; elsewhere Ctrl+Shift+D
       and Ctrl+Alt+Shift+D stay. Browser reload (⌘R/Ctrl+R) is never
       taken. Keyboard actions never animate.
     - **Merging (P1):** a branch merges and deploys when its review has no
       P0/P1 findings; P2/P3 failing tests are fixed forward in the next run.
     - **Reviews (P2):** one full review per branch, then delta reviews of
       each repair's diff plus the earlier findings.
     - **Testing (P3, P5):** production is the owner's test target; the
       mockup is only for unbuilt UI and is rebased onto dev before every
       publish.
     - **UI authority (P4):** the orchestrator decides reversible UI details
       on its recommendation and the owner vetoes afterwards; foundational
       and security choices still wait for an explicit answer.
     *Pointer (2026-11-08, #341 B11):* D222 amends this decision and replaces
     D212's key table. Read the shortcuts in D222, not here.
207. **Stream what people already use first (owner, 2026-10-09):** streaming
     apps that are already open and signed in on the owner's machines comes
     before the server-held browser window, because it needs no onboarding.
     An app window on a machine running the infraternal agent becomes a
     canvas window through the D200 pipeline (macOS first, using D204). The
     server-held browser window (#140, W1–W3) is parked for later
     exploration.
208. **App windows from a machine (owner, 2026-10-09, A1–A6; extends D200, D207):**
     - **What can be added (A1):** single app windows and the whole screen.
       A machine's "add window" list shows its open app windows with icon,
       app name and title; what infraternal shows about an app is inferred
       automatically from what macOS already records (researched first).
     - **Input (A3):** remote input brings the app forward; the Mac shows a
       small "Controlled from infraternal" indicator, and local mouse or
       keyboard input pauses remote input for 2 seconds so the person at
       the machine always wins.
     - **Menus and dialogs (A4):** the app's own windows that overlap its
       main window (menus, sheets, dialogs) are part of the stream; other
       apps' windows never are.
     - **Which apps (A5):** any app, no default exclusions.
     - **Order (A6):** macOS first.
     - **Permissions:** using Accessibility and Screen Recording is
       expected and fine; the code is open source so users can see exactly
       what is done with them.
     - **Resizing (A2):** the real window follows the canvas window (size ×
       the machine's pixel density) so the stream is 1:1 sharp with no bands,
       and returns to its original size and position when the stream closes.
       Letterboxing in the window's background colour is used only where
       following is wrong: an app that refuses the size (sized as close as it
       allows), or local input on the machine in the last minute (it snaps to
       size once the machine is idle).
       *Amended by D494: the window no longer returns to its original size.*
209. **Mesh pages and Access (owner, 2026-10-09, grill round 1):**
     - **Pages:** Machines (landing list), Map (the canvas view), Names &
       routes; Mesh settings live in the global Settings (round 2).
     - **Names:** "Map" for the canvas view; user-friendly names everywhere.
     - **Access:** one table of rules, each row a sentence with chips
       ("[tag:ci] can reach [nix-cache]", "[group:ops] can operate
       [tag:prod]"); people and machine rules together, filtered by chips;
       it lives in the global Settings (placement in round 2).
     - **Editing:** the table and the Map edit the same rules and update
       each other instantly; rules are added with a sentence builder whose
       blanks are chip pickers; saving needs a fresh passkey.
     - **Chips are live:** hovering a chip shows useful facts; clicking it
       opens that item where it lives, without losing the dialog the user
       was in (UX in round 2).
     - **"Why can/can't X reach Y":** wanted, made simpler (round 2).
210. **Settings, Access placement and live chips (owner, 2026-10-09, grill round 2):**
     - **One Settings (S1):** a single "Settings"; each switched-on
       component adds its own section and it disappears when the component
       is off; component pages carry a small gear that opens their section.
     - **Access (S2):** Settings → Access, first in the list; each machine's
       popover has an Access row that opens it filtered to that machine.
     - **Chips in dialogs (C1):** hover shows a small fact card; click goes to
       the item, selected, instantly (no camera flight); the dialog parks in
       the top pill as a chip and one click restores it exactly; at most one
       parked dialog.
     - **K1–K3 ("can X reach Y", people, live state):** decided against a
       mockup.
     All of the above is mocked up while the backend is built.
211. **Scoped rule managers cover every tag (owner, 2026-10-09, F1):** to
     create, move, delete or rename an access rule that touches a machine, a
     tag-scoped manager must cover every tag that machine has, the same rule
     as editing the machine itself. Someone scoped to `prod` cannot change
     access into a machine that `dev` also owns.
212. **Four window actions: split divides, new window opens beside (owner,
     2026-10-10):** split right and split down divide the window's own space
     into two windows; new window right and new window below add a full-size
     window next to it.
     - **No nesting:** windows stay in one flat layout. Splitting a window
       that shares its column with others divides only that window's space:
       the layout is a flat grid in which a window may span columns, so the
       windows above and below keep their width. No window contains another.
     - **New window below** adds a full-size window under the current one;
       the column grows and the camera moves to it, as new window right does
       sideways.
     - **Keys use the usual terminal bindings:** ⌘D splits right and ⌘⇧D
       splits down (Ctrl+Shift+D and Ctrl+Shift+Alt+D off a Mac). New window
       right and new window below take ⌃⌥R and ⌃⌥D. All four stay
       rebindable and appear in ⌘K and the window's header pill.
     - **Words:** "Split right", "Split down", "New window right", "New
       window below". There are no tabs.
     **Settings rows (owner, 2026-11-03, #304):** "Settings - Appearance is
     one row which scrolls down to let's say Setting - Access, no per window
     scrolling. they scroll up and down as groups." Each Settings component
     is one horizontal row of its windows. Moving the canvas moves a whole
     row at once: two fingers (or the wheel once a window's content is at its
     end, D275) pan sideways within a row and vertically from one
     component's row to the next. One finger scrolls the content inside the
     window under it (D159). Rows never split apart: no window shifts on its
     own while its neighbours stay put. The grid therefore groups windows
     into rows without needing a window that spans columns. Rejected: one
     column per component. *(Corrected 2026-11-03: an earlier wording said
     "no scrolling inside a window", which the owner did not say.)*
     *Pointer (2026-11-08, #341 B11):* D222 replaces this decision's key table:
     the shortcuts in its "Keys" bullet are superseded by D222.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas, camera and
     Settings canvas-row panning parts above with the conventional app shell.
213. **Zig is the C toolchain for static builds (owner, 2026-10-10):** the
     C dependencies of the static musl binaries (OpenSSL, SQLite, and
     libghostty-vt, which is written in Zig per D94) are compiled with `zig
     cc` for x86_64 and aarch64, from one build host. The version is pinned
     (0.15.2) and the download is checked by SHA-256 in
     `scripts/auth-toolchain`. It lives in the build's target directory and is
     never installed system-wide. This confirms the choice a job made in
     469d0e87 (#17) without a grill. Rejected: a musl cross-gcc per
     architecture, and clang with a separate musl sysroot; both mean more
     toolchains to keep in step. There is exactly one Zig in the build: no
     second copy from the system or nixpkgs.
214. **Terminal connections: lowest latency, no arbitrary caps (owner,
     2026-10-10, replaces D183's "one connection"):** "do whatever is most
     performant/least latency because arbitrary caps make no sense."
     - The number of WebSockets per page is a measured choice, not a rule.
       The interim is a pool of 28 terminals per socket. The candidates are
       one socket with server-side priority for the active terminal, a pool,
       and the active terminal on its own interactive lane. They are measured
       on the India↔Germany link: typing echo p99 in the active terminal while
       other terminals flood, plus memory and handshakes. The lowest typing
       latency wins.
     - The server's fixed limit of 32 attachments per socket goes. Resource
       bounds replace it: bytes buffered per connection and streams per
       person, sized from measured memory. A limit must protect a resource
       and say which one; a round count protects nothing.
215. **Infraternal agents talk to the server over the mesh (owner,
     2026-10-10):** once a machine is in the mesh, its connection to the
     server automatically takes the best mesh path (direct, then relay, then
     TCP/TLS 443), using the same path selection as every other mesh link
     (D196, D197). The agent's 7-day certificate (D168) is its mesh identity.
     The server's agent port (D64, 7443) stays for the first join and as a
     last fallback. Owner: "that's good ux - it also removes the need to have
     ports open." It is built as part of the mesh data plane (#129), not as
     a separate feature.
     *Pointer (2026-11-08, #341 B7):* D291 amends this: the agent port 7443 is
     no longer required for anything, including the first join.
216. **Mesh default policy depends on the edition (owner, 2026-10-10;
     amends D164):** the open-source edition is **allow by default**: a new
     mesh lets its members reach each other until rules narrow it. The
     enterprise edition ships **deny by default**. Either way, the default is
     one switch in **Settings → Access** (D210: Access lives in Settings and
     comes first), with a plain explanation. Rules in the Access table work
     the same under both defaults. Turning deny-by-default on shows, in one
     sentence, which machines lose reach before it applies.
217. **Updates never lock the CA; deploys use the in-memory handoff (owner,
     2026-10-10; implements D168):** D168 stays as written: the CA locks only
     on a real cold start (crash, reboot, power loss, manual stop/start,
     restore). Every update, including the orchestrator's deploys, replaces
     the server process through an in-memory handoff: the running server
     passes the unlocked CA key to its successor over a private,
     authenticated, local channel, without ever writing it to disk. If the
     handoff fails, the server simply stays locked, and that counts as a cold
     start. Deploying by plain stop/start, which locked the CA on every
     deploy on 2026-10-10, is retired.
   - *Amended (owner, 2026-12-17, #1139, B6):* retires when the server
     certificate authority is removed (see D449's amendment of this date).
218. **Closing a window ends its session only when nothing is happening
     (owner, 2026-10-10; amends D178):** closing a window ends the session
     only when the shell is the only process in its terminal session: no
     foreground program, no background or stopped job, nothing `nohup`ed or
     `disown`ed. This is checked across every process of the shell's
     session, not just its children.
     - **Kept:** a session running `tmux`, `screen`, `ssh`, `sudo`, an
       editor or any program is never ended. It stays in the background and
       is counted.
     - **Undo:** the shell is ended 30 s after the close. Meanwhile a toast
       "Closed · Undo" (or reopening the session) restores it exactly as it
       was.
     - Detection is conservative: when in doubt, the session is kept. The
       owner: "we should be really conservative here".
219. **UX audit decisions, round 1 (owner, 2026-10-10, #152):**
     - **Reattach on load:** when the Console has no windows on load, the app
       reattaches the person's most recent background session instead of
       starting a new shell. A new shell starts only when none exists. The
       audit measured 8 → 9 → 10 background sessions over three reloads.
     - **Recovery ships:** the recovery screen is included in production
       builds now. Setup no longer asks for 24 words that production can't
       use.
     - **Host keys over trusted paths:** a host's key is trusted on first
       contact when the host is reached over the mesh or a private network,
       and the person is asked only when a known key *changes*. Public
       networks keep the fingerprint confirmation (amends D181).
     - **`root@host` is consent:** typing `root@` counts as the root consent
       of D139, shown as one line explaining the effect, with no tick box and
       button.
     - **A typed password may install the server's key:** when the person
       signs in with a password or a key, the same connection installs this
       server's key on the host, so later reinstalls need nothing. Said in one
       line under the field. Not when the sign-in came from network identity
       (mesh or Tailscale/NetBird SSH identity), because no secret was given.
     - **Remove host uninstalls by default:** "Remove host" revokes the host's
       certificate first, then uninstalls the infraternal agent over its own
       connection (SSH as the fallback), then says "X was removed" (D134).
     - **Pending:** device keys (D151) wait for the PRF research (#153);
       shortcuts are re-grilled after their research (see #155); the agent
       binaries proposal, the built-in web app, TLS, `server init` and the
       single name field are still open.
220. **Agent payloads come from signed releases; the website is three pages
     (owner, 2026-10-10; implements D184, amends D44/D46):**
     - **Payloads:** to install a host, the server uses its own executable
       for its own architecture. Other architectures are downloaded from the
       signed release on **builds.infraternal.com** the first time they are
       needed, verified against the release key built into the binary (D184),
       and cached. The server checks this before the add-host flow asks
       anything, so nobody answers questions and then hits "binary
       unavailable". No files are placed next to the server by hand. This is
       the permanent fix; shipping both architectures by hand was a stopgap.
     - **Website:** infraternal.com ships exactly **/releases, /docs and
       /changelog**. /releases lists versions and links each artifact on
       builds.infraternal.com. The landing page, roadmap and waitlist of D46
       are dropped.
     - **Web app inside the binary (#152 Q10):** the web app is built into
       the server binary; `--web-root` stays as a development override.
       Automatic TLS belongs to a separate **reverse-proxy component**, a
       plugin per D198, not to the core server.
221. **Remote desktop: our own capture first, VNC as the universal fallback
     (owner, 2026-10-10; amends D105):** on a Mac running the infraternal
     agent, app windows and the whole screen come from our own capture
     (D207, D208). VNC is no longer the first Mac target. VNC is the lowest
     common denominator and fallback: it covers any machine our agent can't
     capture or isn't installed on (Linux desktops, Proxmox/QEMU consoles,
     appliances, and Windows until RDP or our own capture exists). It keeps
     D104's model: the server or infraternal agent holds the session. Order:
     app windows from a Mac (#146) first, then the VNC fallback, then RDP.
222. **Shortcuts follow each platform's terminals (owner, 2026-10-10;
     replaces D212's key table, amends D206; research #155):**
     - **Terminal conventions win** wherever the browser lets a page claim the
       key. Only keys the browser truly reserves (close tab, new tab/window,
       tab switching, quit) get the nearest free key. No function-key chords
       as defaults.
     - **Mac** follows iTerm2/Ghostty: ⌘D split right, ⌘⇧D split down,
       ⌘⇧P and ⌘K palette, ⌘] / ⌘[ next/previous window, ⌥⌘+arrows move
       between windows, ⌘+/⌘−/⌘0 font size, ⌘/ shortcuts panel.
     - **Windows and Linux** use the same actions on **Ctrl+Shift** (where Mac
       terminals use ⌘), following Windows Terminal, Konsole, Kitty and
       Ghostty: Ctrl+Shift+D split right, Ctrl+Shift+E split down,
       Ctrl+Shift+P/K palette, Ctrl+Shift+] / [, Ctrl+Shift+arrows,
       Ctrl+Shift+/ panel; font size on plain Ctrl+/−/0. Plain Ctrl+K and other
       shell keys always reach the terminal. No default uses Ctrl+Alt (AltGr).
       The Windows/Super key is never a default: the OS and desktops own it.
       It stays available through rebinding.
     - **Reserved keys:** close window (⌥⌘W on Mac) and new window
       right/below take free keys. The final choice comes from a real-browser
       test (Chrome, Edge, Safari, Firefox; tab and installed app). The owner
       sees the final table before it ships.
     - **Matching by character,** not key position, with labels from the
       person's keyboard layout.
     - **Fullscreen bonus:** where the browser supports Keyboard Lock in
       fullscreen (Chrome, Edge, Safari 26.4; not Firefox), the reserved keys
       work too: ⌘W closes the window, and any key that isn't ours (for
       example Ctrl+W, Ctrl+T on PC) goes straight into the terminal, as in a
       native terminal. Automatic, with no setting.
223. **Website and builds on Cloudflare (owner, 2026-10-10; implements
     D184, D220):** infraternal.com (/releases, /docs, /changelog) is served
     by Cloudflare Pages. builds.infraternal.com is a Cloudflare R2 bucket on
     a custom domain, holding the signed release artifacts, checksums and
     signatures. Binaries go to R2, not Pages, because of the size limit per
     Pages file. The owner owns infraternal.com, and its DNS is on Cloudflare.
     Downloads never depend on the owner's homelab. Signing (D184) keeps the
     artifacts trustworthy wherever they are hosted. Deploying either site
     needs a Cloudflare token scoped to that job (Pages; R2 for one bucket).
     The owner provides it, and it never enters the repo, logs or argv.
224. **Release signing: a Cloudflare Worker secret, keys mastered in 1Password
     (owner, 2026-10-10; amends D184):** two Ed25519 keys are created in the
     owner's **personal** 1Password: the signing key and a spare. Every
     binary trusts both public keys.
     - **Signing:** the signing key's private half (exported as PKCS#8) is a
       write-only Cloudflare Worker secret. The Worker
       (`apps/release-signer`) hashes a release's files in R2 itself, signs
       SHA256SUMS as an OpenSSH signature (namespace "infraternal-release",
       verifiable with `ssh-keygen -Y verify`), appends to the public
       releases/index.json and notifies the owner.
     - **Nobody but the Worker can use the key.** Agents and the pipeline
       can ask for a signature, but cannot read the key. Their Cloudflare
       token never gets Workers edit rights, and only the owner deploys the
       Worker, because whoever can change its code could read the secret.
     - **The spare** never leaves the owner's personal vault. It signs only a
       rotation that retires the signing key; servers follow on their next
       update check.
     - **Rejected:**
       - a key in a 1Password service account, which is readable in full;
       - a root-only signer on the build host, which passwordless sudo
         defeats;
       - the Mac Secure Enclave and the 1Password SSH agent, which need the
         owner for every release.
     - *Amended by D434.*
225. **Add-host gets its binary by architecture (owner, 2026-10-10; amends D220):**
     - **Same architecture as the server:** the server copies its own
       running binary to the new host.
     - **Another architecture:** the server downloads the binary for that
       architecture, at the server's exact version, from
       `builds.infraternal.com`, and verifies its signature (D224, both
       built-in keys) before sending it. The host never trusts the network:
       the server verifies, then sends it over the existing SSH or mesh link.
     - **Already downloaded:** a verified download is cached under the
       state directory (#34), so a second add-host of that architecture is a
       local copy.
     - **Failure:** if the download or verification fails, add-host stops at
       a named step ("Get the arm64 binary") and says why; nothing unverified
       is ever installed.
     - **Development builds** that are not on `builds.infraternal.com` fall
       back to a locally built payload next to the server, as before.
226. **Two release channels, stable by default; edge is an explicit opt-in (owner, 2026-10-11; amends D224):**
     - **Channels:** `stable` (versions `x.y.z`) and `edge` (versions
       `edge-<UTC timestamp>`, written `edge-YYYYMMDDTHHMMSSZ`, for example
       `edge-20261011T071500Z`; it sorts by time as text).
     - **Default:** every install and update follows `stable`. Switching to
       `edge` is a deliberate, explicit action that names what it means
       (unreviewed builds, published as they are made); nothing switches to
       it silently, and no prompt nudges toward it.
     - **For now only edge is published.** Until a stable release exists, a
       stable install reports that no stable release is available yet and
       how to opt in to edge, instead of falling back to edge.
     - **The channel comes from the version string,** which the signed
       `VERSION` file carries, so it is covered by the release signature;
       there is no separate unsigned channel field to trust. The signing
       Worker also writes `releases/channels/<channel>.json` pointing at the
       newest release of each channel.
     - **Add-host** keeps D225: a new host gets the server's exact version,
       whatever its channel.
227. **Mesh build order after slice 1 (owner, 2026-10-11; amends D197 M6):**
     1. **D215:** infraternal agents reach the server over the mesh, so
        the product's own traffic travels through it.
     2. **TCP/TLS on 443 (D196):** the fallback for networks that block UDP.
     3. **SSH over the mesh (D197 M1):** hosts are reached over our own
        mesh instead of NetBird SSH.
     4. **Then the rest, by priority:** NAT traversal and router port
        mapping (D196), subnet routes and exit nodes (D197 M2, M3), and Mac
        nodes (D169).
228. **Mesh rollout and fallbacks (owner, 2026-10-11, mesh grill M2–M5):**
     - **Direction:** the mesh becomes stable by replacing the NetBird
       dependency step by step (NetBird stays until our own iOS and macOS
       clients are stable), and is improved after that.
     - **On by default, allow by default (M2):** the mesh is on for every
       infraternal agent, and the open-source default lets members reach
       each other (D216). The default is the access policy in Settings →
       Access.
     - **First real test (M3):** monitor01 and o1, two public VPSes on
       different networks.
     - **No port to open (M4):** nobody opens a firewall port for the mesh.
       Each node picks a free UDP port itself (never NetBird's 51820), the
       server learns it through address discovery, and both sides send at
       once so stateful firewalls let the traffic in.
     - **No root, no question (M5):** where the infraternal agent cannot
       create a kernel WireGuard interface, it switches to a userspace
       tunnel on its own, without asking. In that mode infraternal's own
       traffic (agent to server, terminals, SSH) uses the mesh; other
       programs on that host reach mesh addresses only through the
       agent's local proxy. The canvas says which mode a node runs in.
229. **`server init` and the user sessions run as (owner, 2026-10-11, Q11):**
     - `server init` installs a system service that runs as root, with its
       data in `/var/lib/infraternal` (#34). It is documented on the
       website under `infraternal.com/docs/edge/…` later.
     - **Preferred user:** a global setting and a per-host override choose
       which user terminals open as, because most people don't want root
       by default.
     - **A real login:** sessions start as a full login of that user
       (PAM session, environment, limits, home directory), not a bare
       process switch.
     - **The server's own host** is reached through the embedded
       infraternal agent, the same way as every other host, with no SSH to
       itself.
     - *Later (owner, 2026-11-21, #557):* on macOS, D203 C2 (amended 2026-11-20) makes user mode the default; root mode is the opt-in.
     - *Amended by D436.*
230. **Account names (owner, 2026-10-11, Q12):** setup asks for a username
     (required; no spaces; it names the passkey and the account) and a
     display name (optional, a real name). Sign-in asks only for the
     username, then the passkey. Display name and other details are edited
     later in Settings → Account.
231. **Preferred user default and the server's own host (owner, 2026-10-11, Q11b–c; extends D229):**
     - **Default user:** the global preferred user defaults to the owner's
       own infraternal username. On a host without that user, a terminal
       opens as root and says so in the window ("No user kayg here, opened
       as root"); the per-host override changes it from the window menu.
     - **The server's own host** opens terminals through the embedded
       infraternal agent like every other host, never by SSH to itself.
       Opening must feel instant: a real login that stays lean (measured,
       with a budget), because this is infrastructure.
     - **SSH to the server's own host stays possible** as an option; its
       design is grilled separately.
     - *Amended by D436.*
232. **App-window stream transport (owner, 2026-10-11, T1–T2; extends D104, D107, D185, D214):**
     - **Path (T1):** desktop and app-window streams use the same path
       selection as terminals: direct when measurably faster, the server
       relay otherwise, switching up or down automatically as conditions
       change, with no setting. The server still holds the session (D104),
       so reconnecting and extra viewers keep working.
     - **Lost frames (T2):** both a reliable stream and unreliable
       datagrams (skip a lost frame, repair with the next keyframe) are
       built behind one interface on our QUIC transport and measured on a
       lossy India↔Germany link; the owner picks from the numbers.
233. **"Automatically upgrade connections" (owner, 2026-10-11; amends D232 T1 and D214):**
     one switch, **on by default**: terminals, desktops and app windows
     pick the fastest path themselves (direct when measurably faster, the
     server relay otherwise) and switch both ways as conditions change.
     Turning it off reveals a path choice per window type (terminals,
     desktops and app windows), so people who want control get it. Good,
     easy defaults; room to geek out. It lives with the other host settings
     (Settings → Hosts, "Connections").
234. **An inbox for pending actions (owner, 2026-10-11):**
     - **Where:** a persistent floating card at the bottom left of the
       sidebar, inside the sidebar's bounds with minimal padding,
       responsive. It disappears entirely when it has no items.
     - **What goes in:** things that wait on the person, never things
       hidden in Settings. First item: the host-connection unlock (D168,
       D217) for administrators.
     - **Toasts first:** while an item waits, every sign-in by someone who
       can act on it shows a persistent toast with the action. When the
       toast is dismissed or expires, the item lives in the inbox. Once the
       action is done (the CA is unlocked), the toast stops appearing for
       every administrator and the item leaves the inbox on its own.
     - Settings keeps the state and the action too, as a second place,
       never the only one.
235. **SSH over the mesh: identity, access and linking (owner grill, 2026-10-11; extends D197 M1, D215, D227, D228, D229–D231; research #162):**
     - **Two checks, always (Q1).** A login needs the machine allowed by the
       network policy and the person allowed by login access. Machine trust
       alone never lets one local account act as another.
     - **Two policies (Q1b).** *Network policy* (TCP, UDP, ICMP) is
       allow-all by default (D228 M2). *Login access* (who may be which
       account on which host) covers every way to a shell: plain SSH,
       infraternal terminals, app windows and files.
     - **Plain `ssh` upgrades itself (Q2).** The local infraternal agent
       holds each linked person's SSH certificate and serves it through an
       SSH key socket, checking the asking process every time. One file in
       `ssh_config.d`, scoped to mesh names and addresses, points `ssh` at
       that socket and trusts our host certificates (no host-key prompt).
       On the target, port 22 of the mesh address reaches the embedded SSH
       server (D197); host `sshd` is never touched (Q3). The target checks
       the certificate, the network policy and login access.
     - **Mesh authentication amendment (owner answer, 2026-11-01, #221 Q3):**
       the infraternal SSH server accepts person certificates or explicit
       machine identities under access rules; it has no `authorized_keys`
       path. A host's separate OpenSSH service retains its own authentication
       when reached over the mesh.
     - **Certificates (Q2b, Q2d, Q2e, Q12).** Valid only from the node they
       were issued to (source address), with the key in the Secure Enclave
       or TPM when present, otherwise memory only. Lifetime **24 h by
       default**, an admin setting from 1 to 24 h; renewed quietly while the
       CA is unlocked. After a restart that locks the CA, a countdown toast,
       push and inbox item ask an administrator to unlock. Revocation (node
       removed, link removed, person disabled) is pushed to every node at
       once.
     - **Forwarded agents refuse.** The local infraternal agent never signs a
       request that arrives through SSH agent forwarding.
     - **Who a process is (Q2f, "session-carried").** In order: a process
       started inside an infraternal session acts as the person who opened
       that session; otherwise the original login user (Linux login uid,
       macOS audit user, kept through `sudo`/`su`) if that account is
       linked; otherwise machine identity (only what an admin granted to
       that node and account), or nothing. Root is never linked.
     - **Linking a local account to a person (Q2a).** Automatic when a node
       joins (the account used to add it). Otherwise, on the first
       interactive `ssh` over the mesh from an unlinked account, the
       pre-connection check prints a plain-language description with the
       chips UI, a link, a QR code and a short code; the browser page shows
       the same description ("Let `agents` on `mbp` act as you (kayg)"),
       asks the person to pick the code shown in the terminal, and confirms
       with their passkey. Links expire in 5 minutes, work once and are
       rate-limited. Without a terminal it prints one line and continues
       with ordinary keys; it never hangs. Root, system accounts and shared
       accounts (`deploy`, `ci`) are never person-linked; they use machine
       identity. The person and any administrator can remove a link
       (Settings → Account, Settings → Access), effective immediately (Q2g).
     - **Which accounts (Q4, Q10).** Setup creates two ordinary, visible,
       editable policies: "everyone → all hosts → their own username"
       (matches only ordinary user accounts: UID ≥ 1000 on Linux, ≥ 501 on
       macOS; sign-up refuses reserved and system names) and a starter grant
       "first administrator → all hosts → any account". Being an
       administrator manages policy; it grants no hidden login rights.
       Every grant change is logged.
     - **Reattach (Q2c).** A later `ssh` to the same host can reattach a
       session that is still running; dropped links never end sessions
       unintentionally.
     - **Audit (Q6, Q6b).** Free and on by default: the connection log (who,
       from where, as whom, when, how long), link approvals, grant changes,
       issued certificates. Enterprise (`ee/`): session recording, long
       retention, export, refusing sessions when recording is unavailable,
       time-limited grants and second-person approval (Q11), identity-
       provider group sync and deprovisioning, shorter certificate lifetimes
       and hardware-held CA keys.
     - **Packets (Q7).** IPv4 and IPv6 behave the same. Packets the kernel
       rewrites onto a mesh address (port publishing) are refused; node-local
       traffic is allowed. The future reverse proxy must run in userspace in
       the infraternal agent, never as kernel port-forwarding rules, so this
       rule holds.
     - **Rollout and retention (Q14–Q16).** Login access applies to the web
       terminal in the same release as SSH: never a period where one path
       ignores the policy. The community connection log keeps 30 days.
       A link always needs the person's own passkey; an administrator cannot
       approve one on their behalf (a visible machine grant is the stopgap).
     - *Later (owner, 2026-11-21, #557):* commercial code is not an ee/ directory: it lives in kayg/infraternal-enterprise (D277).
     - *Later (owner, 2026-12-04, #705):* every authorised peer may answer
       one bounded tunnel check: a tiny, rate-limited echo inside the tunnel
       that opens no service. A peer with only a port grant (for example TCP
       22) can then still be checked and recovered after a silent UDP stop.
       Application access stays exactly as its grants say. Owner: "agreed".
236. **Session rows say what is in them (owner, 2026-10-11):** a session's
     label is, in order, the name a person gave it, the foreground program
     (`htop`, `cargo test`), or the current folder's last component (`~` for
     home). The infraternal agent reads the foreground process and working
     directory from the operating system and reports changes (at most about
     once a second); it needs no shell configuration.
237. **People add their own machines (owner grill, 2026-10-11; extends D235, D228, D215, D234):**
     - **One flow (Q17a).** `infraternal join <server>` on any machine shows
       the same screen as linking (D235): a plain-language description, a
       link, a QR code and a short code; the person picks the code and
       confirms with their passkey. The machine joins and the account that
       ran the command is linked to that person. The app's add-host flow
       offers a "copy command" with the server filled in; add-host over SSH
       (D229) remains for machines you cannot sit at. No join tokens to copy.
       Without root the machine joins in userspace mode automatically (D228
       M5), with nothing asked (Q17g).
     - **Ownership is a label, never access (Q17b).** A machine someone adds
       is *personal* (they may remove it, and its accounts can be linked to
       them); an administrator can make it *shared* by tagging it, which
       removes person links. What any machine or person can reach always
       comes from policies and grants, never from owning a machine.
     - **Reach (Q17c).** Community default: the allow-all network policy
       (D228). Enterprise can restrict personal machines to their owner's
       machines plus grants.
     - **Removal (Q17d).** People remove their own machines; administrators
       remove any. Disabling a person removes their personal machines at
       once; shared machines stay.
       - *Amended (owner, 2026-12-12 18:56 IST, #801 D-M3):* asked what
         happens to the devices of a removed person, kayg said "should be
         offered as a checkbox while removal, default off". Removing a
         person offers a checkbox, "Also remove their devices", unticked by
         default. Left unticked, the devices stay, under admin-only
         control. Replaces "removes their personal machines at once" above;
         the pre-ticked box first proposed is not chosen.
     - **No routine key expiry (Q17e).** Seven-day node certificates renew
       silently while online (D215); a machine offline for more than 90
       days needs a passkey re-approval when it returns.
     - **Approval (Q17f).** Enterprise policy: each new machine waits in the
       administrators' inbox (D234) until approved.
     *Pointer (2026-11-08, #341 B21):* For many machines at once, D337, D342 and
     D343 add keys with a join permission that need no approval. They are API
     keys, not a separate type.
238. **Native apps (owner grill, 2026-10-11):**
     - **All native on Apple, iOS first** (Q27): SwiftUI for the chrome
       (sidebar, pills, palette, settings, inbox, sheets, approvals) and
       Metal for the canvas, terminals and app-window frames. iPadOS and
       macOS reuse it; tvOS is out. Linux and Windows keep the installable
       web app; a native desktop UI is revisited only on demand.
     - **A full Rust client core** (Q29 (a)): the mesh node (inside the iOS
       network extension's memory limit), sign-in sessions, certificates and
       links (D235), the codec and protocol, the layout tree and its sync
       (Q20/Q21), actions (D16) and terminal state (D14, native Ghostty).
       Swift calls it through generated bindings; hot paths cross as byte
       buffers once per frame, never per byte or as strings. Android and
       Windows can reuse it later.
     - **The web stays TypeScript** (D88 unchanged): no WebAssembly bridge
       for the client logic. The TypeScript and Rust cores stay identical
       through shared golden vectors and differential tests.
     - **Measured before building** (Q26): a spike draws 10/25/50 live
       terminals with pan, zoom, snap and typing, twice (SwiftUI + Metal,
       and the web canvas in a WebKit view), on the owner's iPhone 16 Pro
       Max at 120 Hz: frame times, keystroke-to-paint, memory per session ×
       50, and the Rust↔Swift boundary cost. If the boundary is too costly
       on hot paths, layout state moves to Swift (scope (b)); the mesh and
       security code stay in Rust regardless.
     - **When:** after the mesh is stable and the control/data-plane split
       (canvas nodes) is settled. Until then no iOS work starts; new
       protocol and sync work keeps native clients in mind (intent-based
       layout edits, byte-buffer frames).
     - **Amendment (owner, 2026-11-29, #580):** Build the macOS app in
       parallel with the iOS app. Use SwiftUI and the same Rust client core.
       The macOS app must include the CLI. This replaces the 2026-11-24
       decision on #580 to defer the macOS GUI. The Mac design questions
       still need the owner's answers and approval.
     - **Follow-up (owner, 2026-11-29, #580):** Ship the bundled CLI and use
       the signed release channel for Mac distribution. Turn automatic
       updates on by default. The owner accepted the first slice and asked
       to settle onboarding and the Mac packet
       path before implementation.
     - **Window (owner, 2026-11-29, #580):** The first Mac app is a full
       window app with the native Metal canvas from this decision.
     - **Permission setup (owner, 2026-11-29, #580; extends D208 and
       D239):** Both the Mac app and `infraternal up` detect each missing
       macOS permission as it is needed. Say why in one line. Open the
       correct System Settings pane. Use a `→` progress line while
       waiting. Confirm when the process that uses the permission sees
       the grant. See the [proposed transcript](docs/design/macos-app-follow-up-grill.md#proposed-interactive-cli-transcript).
     *Pointer (2026-12-01, #691):* D418 supersedes the canvas part of this
     decision (Metal pan/zoom/snap canvas and separate TypeScript layout
     logic): the canvas is replaced by a conventional app shell whose layout
     logic lives in the Rust core shared by Mac, iOS and web.
239. **`infraternal up`: the CLI is a client through the canvas (owner grill, 2026-10-11; extends D235, D237):**
     - **Commands (Q31):** `infraternal up`, `down` and `status`; the
       installer also provides `infra` as a short alias.
     - **The local UI is the canvas (Q32):** the infraternal agent on the
       machine serves the canvas on loopback; connection state (peers, direct
       or relayed, latency, connect/disconnect) is one more canvas view, the
       *Connection* view, that pops up when needed. The same view on the
       server's embedded infraternal agent manages the server node's own mesh
       connection.
     - **Sign-in (Q33):** with a desktop session and a browser, `up` opens the
       loopback canvas, asks which server, and sends the browser to the
       server's own page for username and passkey (auth always happens on the
       server origin); the server redirects back to loopback with a one-time
       code bound to that attempt (RFC 8252 loopback redirect with PKCE and
       state), and the CLI exchanges it for the node certificate and the link
       (D235, D237). Without a desktop, or with `--no-browser`, the terminal
       link + QR + code flow of D237 runs instead.
     - **Always running (Q34):** the loopback canvas stays up with the
       infraternal agent; onboarding starts there. Only the local OS user who
       ran `up` can use it. `up` (and `infra status --open`) asks the local
       infraternal agent over its Unix socket, which checks the caller's UID,
       for a single-use token valid about 60 s, and opens the loopback URL
       with it. The first load swaps it for an HttpOnly, SameSite=Strict
       cookie and strips it from the address bar; the token cannot be used
       again. After sign-in the same cookie becomes the signed-in person's
       session and renews while a tab is open; it expires when idle. The
       loopback server refuses any Host other than its own loopback address
       and port (DNS rebinding) and checks Origin on every state-changing
       request.
     - **What the loopback canvas serves (Q35, owner 2026-10-11):** the
       binary embeds only the critical canvas (shell, Connection view and
       sign-in). After sign-in, the rest comes from the signed-in server as
       its signed web bundle, cached, always matching that server's version
       (signing in needs the server anyway).
     - **Address (Q36):** a fixed default loopback port, configurable; if it
       is taken, the next free one, printed by `infra status`.
     - *Amended by D436.*
240. **Real logins, one per person per account per host (L1, owner 2026-10-11; settles D229/D231 login mechanics; measured on #159):**
     - Terminals run inside a real PAM login (limits, environment, login
       records, the user's systemd session). The first terminal of a person
       using an account on a host opens that login; later terminals start
       inside it. Each terminal stays its own process. The login ends a short
       grace period after its last terminal closes, and ends at once when the
       person's access is revoked.
     - Logins are never shared between people: Alice and kayg both using
       `deploy` on o1 get two logins, so `who`/`last` and the connection log
       (D235) show the person.
     - The preferred user's login (D229) is opened in advance.
     - The per-terminal `systemd-run` scope is replaced by the login's own
       session.
     - Measured on the perf VM (median, real rc files): today 49 ms per
       terminal; full PAM login per terminal 63–65 ms (rejected); reused login
       6–8 ms per later terminal, 19–24 ms for the first; opened in advance
       about 6 ms.
241. **Auto-started multiplexers give way to infraternal sessions (owner, 2026-10-11; #170):**
     infraternal sessions already keep shells alive, reattachable and shared,
     so when a host's startup files would auto-start tmux or zellij inside a
     session, infraternal skips that start automatically without editing
     dotfiles (satisfying the multiplexer's own "already inside" check during
     startup only; running it by hand later still works). Every session
     exports `INFRATERNAL_SESSION`. The first time on each host one quiet line
     says so: "zellij start skipped: infraternal keeps this session for you ·
     [Use zellij here]"; the button turns the skip off for that host. After
     that, nothing. A global switch exists as well.
     *Pointer (2026-11-08, #341 B9):* D315 replaces the transparent skip:
     infraternal never changes a shell's startup, and offers a guard line
     instead.
242. **Removing access cuts open connections at once (owner, 2026-10-12, #173;
     amends D164 and D216):** when a grant is removed, a peer is revoked, or
     the default policy tightens, connections that the new policy no longer
     allows are cut immediately on every node, not only new ones. Allowed
     connections are untouched. The time from the change to the last node
     refusing traffic is measured and reported with each mesh change.
243. **Binary size goes down, not up (owner, 2026-10-12):** the static binary
     must not keep growing towards the size of a typical Go static binary.
     The size gate is not raised to match today's build. A size-reduction
     push starts now: measure where the bytes come from, cut, and ratchet the
     gate down to each new measured size so growth needs a justified,
     measured exception.
     **Amended by the owner, 2026-11-01 (#284):** when told “every feature
     slice comes in at 85–167 KB; the 16 KiB budget makes every feature a
     size negotiation”, kayg replied: “let's remove that cap please”. Binary
     size caps and the 16/64 KiB approval bands are removed. Measure and
     report stripped static size and its signed delta against the recorded
     baseline for each shipping target on every slice; avoid gratuitous
     bloat. Size growth or shrinkage does not fail the gate or require a
     size exception. Artifact correctness and static-linkage checks remain
     gates. The orchestrator records the merged measurements as the next
     baselines, as documented in `docs/PROCESS.md` §7.
244. **CA key memory on static builds (owner, 2026-10-12, #154):** the static
     musl release builds get OpenSSL's locked, dump-excluded key heap by
     removing the `OPENSSL_NO_SECURE_MEMORY` define that the OpenSSL build
     crate adds for musl targets, in our pinned compiler wrapper (D213). The
     OpenSSL version and sources stay unchanged. The gate starts the real
     static release binary under an 8 MiB memlock limit and fails unless the
     key heap is locked and excluded from dumps. Root servers keep failing
     closed. Rejected: a maintained patch of the build crate, protecting only
     our own key copies, and warning instead of refusing.
245. **Sign-out removes everything on the device (owner, 2026-10-12, #171):**
     signing out deletes all of the account's data stored in that browser,
     including canvas layout. The canvas layout lives on the server (the
     control plane holds layout) and the browser keeps only what is needed
     to draw quickly, so signing back in restores it from the server. Device
     storage stays lean.
246. **Browser sessions stay server-trusted for now (owner, 2026-10-12; keeps
     D8):** end-to-end encryption between browser and host is not added now.
     Native apps are mesh nodes and get it over WireGuard. A per-session
     private mode in the browser is measured before it is offered.
     - *Superseded on 2026-12-08 by the owner (#801):* see D491. Browser
       sessions are end to end too; the server is untrusted for content.
247. **Real logins go through the host's own login path (owner, 2026-10-12,
     #172; amends D240, keeps D7):** the static binary does not load PAM
     itself. On systemd hosts, the per-person login (D240) is a long-lived
     systemd unit with `PAMName=`, and the infraternal agent starts that
     person's shells inside it. Hosts without systemd fall back to the host's
     own `su`/`login`. Condition: this is chosen because it is the standard
     path and expected to be the fastest; it must be measured against the
     glibc helper option on the perf VM (first terminal, later terminals,
     opened in advance). If it is clearly slower, the owner decides again.
     Measured 2026-10-12 (N=200 p50, perf VM): first terminal 44.6 ms vs
     production 33.8 ms (once per person per host, usually hidden by opening
     in advance); later terminals 3.3 ms and opened-in-advance 3.3 ms vs the
     helper's 6.5/6.2 ms. The owner confirmed the systemd path (2026-10-12).
     Rejected for now: a glibc helper binary next to the static one, and a
     dynamic glibc build of the whole binary.
248. **Canvas nodes (owner, 2026-10-12, Q20–Q25, #167; builds on D239):**
     - **Layout:** the server (control plane) holds every canvas layout and
       is its source of truth. Layout changes travel as intents ("move
       window", "open session"), never as whole-layout overwrites.
     - **Content and credentials:** content lives on the hosts. Credentials
       are sealed to the infraternal agent that uses them; a canvas only
       asks for them and never holds them.
     - **Speed:** both the server canvas and a node's canvas must be very
       fast ("keep both reaaaaly performant").
     - **Who:** each person can open only their own canvas. In the community
       edition the server's own canvas is always on.
     - **Addresses:** a node serves its canvas at two addresses, shown
       together: `http://localhost` on the machine itself, which always
       works (including behind routers with DNS-rebind protection), and a
       name the person configures for remote use. That name gets HTTPS via
       HTTP-01 by default; DNS-01 is optional.
     - **Sign-in:** always on the server's own page, with passkeys or OIDC
       as today. The server hands the node's canvas a single-use token that
       becomes an HttpOnly, SameSite=Strict cookie, without `Secure` on
       loopback only (WebKit drops `Secure` cookies on http://127.0.0.1). A
       node name under the server's domain may use the passkeys directly;
       other domains use the handoff, or related origins where supported.
     - **Browsers:** Chrome asks once for local network access; the handoff
       works in Chrome, Firefox and WebKit (measured, #167). A node-served
       canvas answered in 1.2 ms against 151.6 ms across a long link.
     *Pointer (2026-12-01, #691):* D418 supersedes the canvas and server-held
     canvas-layout parts here: the canvas is replaced by a conventional app
     shell, and layouts and Workspaces are saved on the coordinators
     end-to-end encrypted.
249. **The cursor blinks while you can type (owner, 2026-10-12; amends D112):**
     when typing will reach the terminal (focused, and on phones the keyboard
     is up), the cursor blinks. It is drawn as its own small layer above the
     terminal and blinked by a compositor-only CSS animation, so the terminal
     renderer stays asleep (D81, D112). The blink stops, leaving a steady
     cursor, when the tab is hidden, the keyboard goes away, focus leaves, or
     after about 30 seconds without input; any input restarts it. Its CPU and
     battery cost is measured on an iPhone and on the idle canary before it
     ships. When typing cannot reach the terminal, the cursor stays a steady
     underline (TASTE "A blinking cursor means you can type").
250. **How changes reach production (owner, 2026-10-12):**
     - **One line:** `dev` is the only development line. A production
       deploy is a tag on a `dev` commit that passed its review and gates;
       `main` is fast-forwarded to whatever production runs, so `main` stays
       the stable line. The `release-prod-*` branches end once batch 4 and
       its merge back into `dev` are done. No more ports.
     - **Deploy each change on its own** as soon as its review passes, not
       in batches. The owner's own testing in production is the main test;
       small deploys make each problem easy to find and roll back.
     - **No CA lock on binary deploys:** deploys use the in-process binary
       handoff (#154) instead of stop and start, once release pipeline
       round 4 (signature check, sealed image, recovery) has passed review.
       This was already decided as D217 (2026-10-10); the orchestrator's
       deploy script never implemented it, which is why deploys locked the CA.
     - **Builds within the host's capacity:** only as many build-heavy jobs
       run as the build host can take; release builds get a reserved CPU
       share and are built for each `dev` head that passes, so a deploy only
       copies a binary.
     - **Timing on the perf VM:** every timing, CPU, memory and frame
       number, native or browser, is measured on the perf VM; build-host
       timings are not evidence.
251. **Production follows edge and updates itself (owner, 2026-10-12;
     extends D186, D250):**
     - **Edge is "reasonably stable":** a `dev` commit is published to the
       edge channel only after its gates pass AND its break-it review has no
       P0/P1. Gates alone do not publish.
     - **infraternal.kayg.org follows edge.** Every published edge build
       reaches it without an orchestrator deploy.
     - **When it applies:** automatically in a quiet window (the server is
       idle for a few minutes: no typing, no attach in progress), through
       the in-process handoff, so the CA stays unlocked (D250). An update
       never interrupts typing.
     - **Manual control:** a ready update first appears as a toast, then
       stays as an Inbox item ("Update ready · <version>") with **Update
       now**. The same controls live in **Settings → Server → Updates**:
       current version and channel, the quiet-window setting, Update now,
       Roll back to the previous version, and the update history. Hosts'
       infraternal agents follow their server's version.
     - *Amended (owner, 2026-12-12 19:43 IST, #892, #931): rollback and
       channel switch from root's CLI only, for now.* Asked whether the web
       path could be made secure ("can't the web path be made secure?",
       19:40 IST), kayg chose "CLI now, signed web later (Recommended)".
       - Now: Roll back and switching channel run only from the root CLI on
         the server's machine (D400). The web shows the command instead of
         a button.
       - Later, after genesis (D501, D-M4): a web button where the person
         authenticates and their own key signs "roll back to version X" or
         "switch channel to C" with an expiry. The root update helper checks
         that signature against the roster, never the server's word. It
         allows only the previous release and refuses a release marked
         revoked.
     - *Amended (owner, 2026-12-12 20:41 IST, #935): typing defers an
       update for at most 30 minutes.* Asked how long typing may hold back
       an automatic update, kayg chose "Cap + notice (Recommended)".
       - Typing still defers an automatic update, but for at most 30
         minutes. After that the update applies, with a notice to the
         person.
       - Replaces "An update never interrupts typing" above.
252. **Names for access (owner, 2026-10-12; renames terms in D154, D164,
     D216, D228, D235):** three kinds of access, each a list of **rules**,
     all in Settings → Access under these headings. The words "grant" and
     "policy" are no longer used for them in the product, docs or code.
     - **Roles** (app level; was D154 "grants"): what a person can do in
       infraternal — Owner, Admin, Operator, Viewer and custom roles, over
       all hosts or host tags.
     - **Network access** (mesh level; was "network policy" and the D164
       arrow "grant"): which machine may reach which machine, on which
       ports and protocols. The Mesh view's arrows are network access
       rules; the edition default (D216) is "Machines can reach each other
       until you add rules".
     - **Login access** (host and account level; D235): which person may
       become which account on which host. It covers every way to a shell —
       `ssh` over the mesh, infraternal terminals through the server, app
       windows and files — whether or not the mesh is involved.
     A mesh `ssh` login passes network access and login access; a terminal
     opened in the app passes roles and login access.
253. **Boot Machines (network boot, PXE) (owner, 2026-10-12, #156):** a
     section called **Boot Machines**, off by default.
     - **What boots:** a versioned list of curated profiles (Debian, Ubuntu,
       Fedora, Proxmox, SystemRescue, memtest, …), each tested to finish
       installing. Any other image can be offered with "Try anyway (may
       stop after the boot menu)". infraternal never hosts Windows; people
       download it from Microsoft and drop it in.
     - **Where:** each LAN needs one infraternal node with Boot Machines on.
       It answers boot requests next to the existing DHCP server (no router
       change); one node answers per LAN. Images may live anywhere in the
       mesh; the LAN's boot node caches each after verifying it, with
       "Prepare for <LAN>" to fetch ahead.
     - **Reliable:** detects other boot servers, switches that block boot
       traffic, port clashes and missing DHCP, and says so plainly; **Test
       this LAN** boots a small VM end to end; a live boot log in plain
       words; a fallback (router DHCP settings or a USB boot stick) when a
       network card ignores the answer; a tested firmware list.
     - **Who may boot:** access rules with **boot**: "the next machine that
       asks" or a MAC address, one time, for 1 hour by default; "any machine
       on <LAN>" only as an explicit, time-limited rule.
     - **Joins by itself:** curated installs add the infraternal agent and a
       one-time join token; the machine installs, joins the mesh, waits in
       the Inbox until approved (with a preview of its access), then is a
       normal machine. Live images join as temporary machines that leave
       when switched off. Talos and Windows come later.
     - **Watch it install:** once Linux runs on the installing machine, its
       screen streams live to an app window on the canvas (framebuffer
       capture by the in-memory infraternal agent over the D232 transport),
       with optional control if an install stops to ask something; a
       terminal is available too. Firmware screens before Linux need a
       management controller (IPMI/Redfish) or the hypervisor, later.
     - **Firmware:** UEFI and legacy BIOS first; Secure Boot and Windows
       later, each measured first. Failures are explained in plain language.
     - **Integrity:** originals must match the distribution's signed
       checksums; our changes are built locally from the verified original
       and every built file's hash is recorded, serving only those exact
       bytes; dropped-in images are approved by hash once; nothing is served
       before the whole image is verified.
     - **Storage (#34):** dropped-in images are data in
       `/var/lib/infraternal/boot-images` (rootless
       `~/.local/share/infraternal/boot-images`), kept; downloads and caches
       in `/var/cache/infraternal/boot` (rootless `~/.cache/infraternal/boot`),
       evicted oldest first under a configurable limit.
     - **Built by us:** boot-request answering, TFTP and HTTP serving in Rust
       inside the plugin; iPXE shipped as separate boot files (licence
       checked per build); measured against dnsmasq before shipping.
     *Pointer (2026-11-08, #341 B21):* D337, D342 and D343 later added keys with
     a join permission (one-time by default, 24 h expiry) for joining machines
     without approval. They are API keys, not a separate type.
254. **App windows run at the display's refresh rate (owner, 2026-10-12;
     amends D232):** an app window updates at 60 fps, and at 120 fps on a
     120 Hz screen, whenever the source changes that fast, and does no work
     when nothing changes. The target is "super responsive": damage-only
     updates, zero-copy capture, one encode per source shared by every
     viewer, frame pacing to the viewer's display, and drop-to-newest for
     slow viewers; input-to-photon latency is measured end to end at 60 and
     120 fps. Codec, encoder and capture-engine choices are measured and
     brought to the owner.
255. **Adding a host gives you a shell almost at once (owner, 2026-10-12,
     #189, #169):** the shell lives in an infraternal session from the first
     keystroke, and only the connection to it changes.
     - **Order:** sign in over SSH; upload the compressed binary (reused when
       the host already has it); over that same SSH connection start the
       session process and the shell inside it; the canvas window attaches
       through SSH and the person can type. The infraternal agent then
       installs and joins in the background, finds the same session, and
       the window reattaches through it (the normal reattach and replay);
       the SSH connection closes. Same shell, scrollback and running
       program. A shell started by SSH outside the session process is never
       adopted afterwards (no process stealing).
     - **Targets:** time to a working prompt ≈ 0.3 s on a LAN and ≈ 1.5 s at
       150 ms; fully joined well inside the D189 targets.
     - **Progress in the pill:** when the prompt appears, the setup status
       moves (animated) into the window's machine pill as a small circle
       split into the remaining setup stages; each segment fills as its stage
       completes; when all finish the circle turns into a tick, then into the
       machine's OS icon. A failed stage turns its segment into the failure
       state and the pill explains it on tap, in plain words.
256. **The perf VM's small size is the target, on purpose (owner,
     2026-10-12):** every performance target is met on the perf VM as it is
     (4 vCPU, 7 GB). It is deliberately modest so that the code is optimised
     to fit modest machines, not tuned for people with lots of resources. A
     result that misses a target is fixed in the code, never by asking for a
     bigger machine. The owner's own Mac and iPhone are available for
     real-device checks on request.
257. **Two crypto size options are decided by measurement (owner,
     2026-10-12, #175, D243):** S1 — the static build drops OpenSSL's
     AVX-512 AES-GCM code (about 659 KB) only if measurement shows no change
     in keystroke latency and less than 5% bulk-throughput loss on an
     AVX-512 machine; otherwise it stays. S2 — one crypto library: QUIC and
     passkey verification move from ring onto the OpenSSL already in the
     binary only if QUIC handshakes and passkey checks are no slower, the
     replacement crates are maintained and AGPL-compatible, and the auth code
     passes the strictest review; if the replacements look poorly
     maintained, ring stays. Measure first; the orchestrator applies these
     rules to the numbers and reports the outcome before anything ships.
258. **`/install` and `/download` on the person's own server (owner,
     2026-10-12, Q28):** `/install` is the one-line host install that
     add-host offers when the server cannot reach a host over SSH:
     `curl -fsSL https://<server>/install | sh` returns the script; a browser
     gets a short page showing the command and what it does. `/download` is
     the page for people with the apps (macOS, iOS, later Windows) and the
     CLI, added when apps ship. Both are served by the infraternal server
     itself, never by a third party.
259. **Reconnect has two budgets (owner, 2026-10-12, #192):** (1) the
     session's last screen is back within one frame (16 ms; 8 ms at 120 Hz),
     drawn from the copy the client already holds, with a subtle sign that it
     is catching up; (2) the terminal is up to date and typable within one
     round trip + 50 ms after the network path recovers (about 200 ms
     India–Germany). Keystrokes typed meanwhile get normal prediction (D130).
     The goal is that reconnecting feels instant, while the second number keeps
     the claim honest. Full-screen prediction, a latest-screen view lane and a
     UDP transport for mesh SSH are decided only after measurement.
     *Pointer (2026-11-08, #341 B8):* D265 and D267 refine the second budget for
     a browser reconnect after a network change: four round trips + 50 ms
     (D267). One round trip + 50 ms stays for links that can be reused or
     resumed.
260. **Logs, metrics and alerting are our own, built lean (owner,
     2026-10-12, #193):** the guiding line: "we keep it lean, we keep it
     small. we are non-intrusive, extremely reliable and ridiculously fast."
     - **Placement: hybrid.** The server keeps a small recent summary per
       machine (about 15 minutes of errors and warnings, grouped repeats,
       vitals; about 64 KB per machine) that answers ⌘K at once; full history
       stays on the machine and is fetched on demand. Results state their
       coverage ("searched 12 of 14 machines"). A machine can be pinned to
       send everything when outage-time completeness matters.
       - *Amended (owner, 2026-12-01, #580):* the log summary moves to a logs
         node; without one, the coordinator's machine has that role (see D416).
     - **Engine:** SQLite FTS5 (SQLite already ships) goes to a production
       spike first; our own small index stays a challenger for hot recent
       data. Tantivy is not used (+3.6 MB, new lines searchable too slowly).
     - **Vitals (an explicit D81 exception):** one reading every 10 s for
       history (24 h, then thinned to 30 days), once a second only while a
       graph is open; nothing when the feature is off. History is never
       invented: finer detail exists only from when it was recorded.
     - **Alerting is ours (amends D35):** built-in plain warnings in the
       Inbox first (disk filling, restart loops, sustained pressure), no
       formula language, no required exporter; an optional export stays off
       by default. A full alerting design is a later grill.
     - **Secrets are redacted on the machine** before anything is indexed or
       sent; the server summary keeps safe fields and redacted examples.
     - **Retention defaults wait for research** on real log volumes per kind
       of machine.
     - Who can read logs is an ordinary access rule; no port scans or
       endpoint guessing; AI agents get the same evidence through MCP with
       no automatic remediation. Nothing is built until measured end to end
       on the perf VM at 1,000 machines.
261. **Observability, round 2 (owner, 2026-10-12, #193; extends D260).**
     Decided now, built later: logs, metrics and alerting come before
     container and Kubernetes support, which then plug into them.
     *Amended by the owner on 2026-11-29 (#674):* Docker and Podman work
     runs in parallel with observability. The container slice provides a
     stable container identity, an event stream and a per-container vitals
     hook. Containers plug into the shared logs, metrics and alerts later.
     - **Retention rule:** each machine keeps N days of logs, never more than
       5% of its free disk, whichever limit is reached first; N per kind of
       machine comes from the log-volume research. History the OS already
       keeps stays searchable on demand. The UI states the real span covered.
     - **Where alerts reach people:** the Inbox is always the record; push
       notifications to phone and desktop for what needs someone now;
       optional email; outgoing webhooks for chat tools.
     - **Who gets alerts is an access rule:** a new verb, "get alerts", in the
       sentence model ("Ops get alerts for tag:prod", "Kayg gets alerts for
       db-01 until Friday"). On-call is a rule with an ending; view rights
       bound what anyone can be alerted about.
     - **No noise:** one alert per problem, updated in place, never repeated
       on a timer; related alerts grouped; snooze is an ending; an alert
       clears itself with a quiet "resolved" note.
     - **Search without choosing:** people type natural language or plain
       keywords; recognised parts (level, machine, service, time) show as
       chips the person may remove, but nobody ever has to pick a filter.
       Parsing is local and instant; no AI model is needed to search.
     - **Watched by default, zero setup:** CPU and pressure, memory and
       memory pressure, disk space and time-to-full, disk I/O, network,
       services (unit restarts and failures), reboots, clock drift.
       Per-process detail is live while viewed, never stored by default.
     - **Containers and Kubernetes,** when they arrive, are more sources in
       the same search, vitals and alerts.
     - **Process monitoring** is its own feature, to be grilled later.
262. **Evidence lives on the issue, not in the repo (owner, 2026-10-13,
     #200; changes how CLAUDE.md "Codex jobs attach the screenshots" is
     carried out):** screenshots, captures, raw logs, traces, gate
     transcripts and measurement receipts are attached to the Forgejo issue
     of the work, next to the numbers in the comment. The repo holds code,
     tests, fixtures that tests read, docs and decisions only. A gate refuses
     new large or evidence-type files. The existing `evidence/` and
     `apps/tracer/captures/` trees leave the repo, and history is rewritten
     once to remove them (about 600 MB of `.git`, two thirds of it
     screenshots and evidence). Rejected: a short per-job evidence README in
     the repo (owner: evidence belongs to the issue), and Git LFS (another
     server-side store for what the issue already holds).
263. **Dogfooding cut-over, logs and alerts (owner, 2026-10-13, grill
     round 1; extends D243, D164, D260, D261):**
     - **Cut-over waits for #199:** production moves to the dev build (the
       last classic restart, then handoff deploys) only after the fix for
       windows that stop taking input across a server restart is merged.
       The owner then starts the new calternal-dev VM on it to dogfood
       instead of tmux or zellij.
     - **One-time size exception (D243):** the cut-over may ship the larger
       dev binary once. Owner: "this is really a one-time exception"; the
       size work (#198) must cut it down and ratchet the gate right after.
     - **New machines start on SSH, then move to the mesh by themselves:**
       add-host connects over the network sign-in (NetBird) or SSH, the
       machine joins our mesh (D164), and its traffic switches to the mesh
       path automatically and fast as part of add-host; NetBird stays as a
       fallback until the mesh has run a week without problems.
     - **Log retention per kind of machine (D261):** quiet 30 d, laptop
       14 d, CI 14 d, web 7 d, database 7 d, proxy 3 d, Kubernetes 3 d,
       edge 30 d, each also capped at 5% of free disk, whichever ends first.
     - **Quota counts compressed bytes on disk.**
     - **Alerts go to everyone with the "get alerts" verb** on the machine;
       whoever adds a machine gets that verb automatically.
     - **Compose mode (D130) comes after dogfooding;** the Boot Machines
       questions (#156) wait until mesh and dogfooding are stable.
     - **Logs nodes are planned next (no build yet):** a machine can be
       marked a "logs" node that stores all logs synced from other
       machines. To be grilled before anything is built.
     *Pointer (2026-11-08, #341 B10):* D243's amendment (2026-11-01) removed the
     binary size caps and the 16/64 KiB approval bands. The cap and ratchet
     wording here is history; sizes are now measured and reported, not capped.
264. **S1 decided without an AVX-512 measurement; revisit later (owner,
     2026-10-13, #175; amends D257 S1):** the static build drops OpenSSL's
     AVX-512 AES-GCM code (about 659 KB) now. None of our machines can run
     it (i9-9900K, Ryzen 5 3600, Apple M2 Max, the production VPS's generic
     CPU), so D257's condition cannot be measured here. OpenSSL keeps its
     AES-NI and AVX2 assembly, which encrypts several GB/s per core,
     far above anything infraternal carries over OpenSSL today (the host
     daemon's TLS link: terminal output, at most tens of Mbit/s for app
     windows). Browser and QUIC traffic use ring and are unaffected.
     **Revisit** when infraternal carries bulk data near gigabit rates over
     OpenSSL (backups, file transfer) or when an AVX-512 machine is at
     hand: measure, and restore the code if bulk throughput drops more than
     5% or keystroke latency changes.
265. **Resume token and realistic reconnect budgets (owner, 2026-10-13,
     #176; amends D259):**
     - **The resume token travels in the first message after the
       WebSocket opens,** never in a header or URL, so proxy logs and
       browser tools do not show it. It costs no extra round trip.
       Rejected: a header (the branch did this without a decision) and
       keeping the old mechanism.
     - **D259's "typable within one round trip + 50 ms" applies when the
       connection can be reused or resumed.** While a host has attached
       terminals, the server checks one shared liveness lease on its control
       stream, using the existing 25 ms probe schedule. A matching Pong
       confirms the host link for every attached terminal; it does not test
       each terminal stream. Terminal streams have no separate liveness
       probes. A dead or half-open host link is detected under D300's reply
       deadline, and input typed meanwhile is kept, never lost. After a real
       network change a fresh TCP + TLS + upgrade needs about three round
       trips, so that case's budget is
       **three round trips + 50 ms**, measured on the perf VM through real TLS.
       The last screen still returns within one frame from the client's copy
       (D259, unchanged).
     - **QUIC/WebTransport resumption is researched next** (0–1 round trip
       after a network change, browser support including Safari, size and
       code cost) and decided after measurement. Rejected for now: a
       second warm connection per open tab (an idle socket per tab works
       against D260's lean principle).
     *Pointer (2026-11-08, #341 B8):* D267 replaces the "three round trips + 50
     ms" above with four, because of the first-message resume token.
266. **App windows are captured at the source's full rate (owner,
     2026-10-13, #146; extends D232, D254):** "the window that is being
     captured must be captured at the max frame rate." Capture never caps
     a window below what it draws (120 Hz on a ProMotion Mac); the viewer
     shows it at its own display's rate. Safari pages run near 60 Hz, but
     many people view infraternal in Chromium or Firefox, which can present
     120 Hz, so measurements and budgets cover Chromium, Firefox and Safari,
     not Safari alone. Lowering the rate of windows nobody is watching, and
     combining windows into one stream, are measured before any decision;
     neither may lower the rate of a window being captured for a viewer.
267. **Device rules later; no WebTransport for resume; honest reconnect
     budget (owner, 2026-10-13, Q16–Q18; amends D265):**
     - **Access stays per person.** A person may use their sessions from
       any of their signed-in devices; mesh arrows only limit network
       traffic between machines. Rules that limit by device or device tag
       ("only from company laptops") are recorded for later, as a "from …"
       word in the existing rule sentence.
     - **No WebTransport for browser resume now:** browsers cannot migrate
       WebTransport sessions in 2026 and the gain is one round trip, against
       a second transport, its own UDP port and certificate, and binary
       growth (D243). Native apps resume in one round trip over plain QUIC
       migration (mesh). Revisit when a browser migrates WebTransport or
       the proxy can carry it. Lossy-link typing over WebTransport
       datagrams is measured separately (#208).
     - **Browser reconnect after a network change costs four round trips
       + 50 ms** (TCP, TLS, upgrade, then the first-message resume token
       of D265), replacing D265's three. Reusable links keep one round trip
       + 50 ms; the last screen still returns within one frame.
268. **Flood, memory and OpenSSL size decisions (owner, 2026-10-14,
     Q19–Q21):**
     - **Q19 (#197):** ship the reviewed server-side flow control now
       (keystrokes ahead of bulk output; native echo p99 4.5/156/328 ms at
       LAN/150/300 ms against ~600 ms before) and start the browser fix as
       its own lane: background windows' terminal output is decoded off the
       main thread (a worker), so it never delays the window being typed
       in. The owner also asks the orchestrator to look actively for user
       experience gaps of this kind.
     - **Q20 (#205):** reduce relocation-dirtied memory now by shrinking
       pointer tables (no security trade; ASLR stays), and start work on one
       process per user hosting that user's sessions, measured against
       isolation, D240 per-person logins, restart survival (D128) and
       upgrades. Goal from the owner: "really crush idle, average and worst
       case usage."
     - **Q21 (D264):** measure the assembler-capability override in the
       pinned compiler wrapper (OpenSSL then emits its own stubs instead of
       the AVX-512 AES-GCM code) — bytes saved, OpenSSL known-answer tests,
       and a gate check that fails if a future OpenSSL brings the code back —
       before adopting it.
269. **Mac mesh node now, for our own traffic (owner, 2026-10-14; amends
     D227's order):** "i would loooove if we were able to do it via our mesh
     data plane so it would be a double bonus: measure our own data plane
     throughput, measure our app windows feature." The macOS userspace node
     (GotaTun with our own adapter, D169) moves ahead of NAT traversal and
     SSH over the mesh, in the no-root mode of D228 M5: infraternal's own
     traffic (agent ↔ server, terminals, app-window streams) rides the
     mesh; no system tunnel, no root, no setting changed on the Mac. The
     first underlay may be the existing NetBird addresses. App-window
     end-to-end measurements and mesh throughput measurements run over it.
270. **One process per user becomes the target design (owner, 2026-10-14;
     extends D268 Q20):** "would love if we could make the one process per
     user design reaaaaly optimised and stable." Work on it is no longer only
     a prototype to measure: it is the design we harden, with optimisation
     and stability as the goals (idle, average and worst-case memory and
     CPU; crash containment; restart and upgrade survival per D128;
     per-person logins per D240). Switching the default still waits for
     measured gates — soak, fault injection and the head-to-head numbers on
     #205 — and the owner's go.
271. **Program status and connection state in the window pill (owner,
     2026-10-14; Q22, #209, #212 gap 3):**
     - **Q22a:** a program's own message (OSC 7501) is never written in the
       pill. The pill shows only the status mark; the words appear on
       hover, in the toast and in the Inbox.
     - **Q22b:** no toast when the window that changed state is the
       focused one; the person is already looking at it.
     - **Connection state per window (mostly approved):** the pill's dot
       becomes the shared connection indicator (connected, slow,
       reconnecting, offline). Keys typed while the link is down are shown
       by a small amber **key** on the glyph — the owner asked for the
       thing itself instead of an amber dot — and are sent when the link
       is back. One status dot per pill, never two.
272. **Adopt the assembler-capability override (owner, 2026-10-14; settles
     D264 and D268 Q21, #175):** "approved!" The pinned compiler wrapper
     makes OpenSSL's assembler probe report no AVX-512/VAES support, so
     OpenSSL emits its own fallback stubs for the AVX-512 AES-GCM path.
     Measured: x86_64 −784,736 B (−3.5%); AES-GCM known-answer tests and
     the D244 key-memory gate pass; AES-GCM, TLS and QUIC speed unchanged
     within noise on hardware without AVX-512. A gate check fails the build
     if a future OpenSSL brings the AVX-512 AES-GCM code back. It merges
     after the switch-over, once its review's P2 fixes pass.
273. **Host removal, list stability, session manager and the + picker
     (owner, 2026-10-15; #215, #212):**
     - **Removing a host uninstalls the infraternal agent.** We clean up
       after ourselves: the infraternal agent is small and the server holds
       all configuration, so there is no "keep it installed" option.
     - **Lists stay put while open.** Rows may be added or removed in the
       sidebar, but the list never moves under the person's focus.
     - **The session manager gets a Delete button** beside Rename; F2
       renames in place.
     - **The shortcuts panel lists F2, Delete and ⌘I.**
     - **The + picker lists every host that has been added,** reachable or
       not, each with its online/offline state.
     - **`/docs/privileges` is written** (Astro Starlight per item 44). It
       explains what the privileged infraternal agent can do and how to take
       the privilege back. Before any of it is built, the privileged-password
       handling goes through a design round with the owner.
274. **Privileged access: how the password is handled (owner, 2026-10-15;
     round 1 of the design pass from D273, #215):**
     - **The privilege model stays D18 and D163:** consent upgrades the
       host's rootless infraternal agent to the root infraternal agent.
       There is no separate root helper. Each person's sessions already run
       in that person's own process (D229, D270), so the code that faces
       terminals does not run as root.
     - **The password never reaches the server in readable form.** The
       browser seals it to that host's infraternal agent key. The server
       forwards bytes it cannot read.
     - **The way in is detected and has no menu,** in this order: sudo
       without a password (consent only, no field), then sudo or doas (the
       person's own password), then the root password (su).
     - **Every privileged action is recorded** in the host's activity log
       and the Inbox: what ran, who asked and when, never secrets. A failed
       attempt shows in the Inbox at once.
     - **Hold as few secrets as possible:** the password is used once to
       install the root infraternal agent's system service, then wiped from
       memory. It is never written to disk, a log or the server.
     - **Going back to the rootless agent is possible but deliberately hard
       to reach,** so that nobody downgrades by accident:
       - Only admins of that host ever see the action, anywhere.
       - It is not in the host's details: the "Full access" line there shows
         the state only. The action is found by search and in the host's ⋯
         menu.
       - **Two prompts.** The first explains why and what, as a short
         point-by-point list of what stops on this host right now (for
         example "build-01 leaves the mesh: 3 machines lose their direct
         link", "4 containers run by root disappear from Containers"),
         concise and hand-held. The second asks "are you sure", asks which
         user the rootless infraternal agent should run as, and has the
         person type the host's name.
       - Every admin of the host gets an Inbox item (who and when) with
         "Allow full access again", which asks for the password again
         because none was kept.
       - **Passkey at the last step, always:** the person confirms with
         their passkey (Touch ID or Face ID), so neither a stray click nor
         someone at an unlocked laptop can downgrade.
       - **Organisation lock:** admins can mark hosts "Full access
         required"; nobody can downgrade those, and the action says why
         instead.
       - **Second-admin approval** is an `ee/` feature (items 31 and 33):
         when an organisation turns it on, the downgrade waits in the other
         admins' Inbox until one approves. Only its seam is built before
         there are users.
       - Not adopted: a delayed downgrade with undo (it makes the real state
         unclear), and refusing while root-only things are in use (prompt
         1 already lists them).
       Removing the host removes everything (D273).
     - *Later (owner, 2026-11-21, #557):* commercial code is not an ee/ directory: it lives in kayg/infraternal-enterprise (D277).
   - *Amended (owner, 2026-12-17, #1141, B8):* the sudo password stays
     sealed to the device. The rootless-to-root upgrade runs in the
     infraternal agent (see D139's amendment of this date); the server only
     forwards the sealed request as ciphertext, and its install-step logic
     is removed.
275. **The wheel scrolls what is under it (owner, 2026-10-15; refines D177,
     #215):** today a snapped canvas sends every wheel to window navigation,
     so a window's own list (Access) cannot scroll without the input lock.
     - **Split by direction.** Vertical wheel scrolls what is under the
       pointer: a list, a log, or the focused terminal's scrollback (or its
       running program, as terminals do). Horizontal (sideways trackpad
       swipe, Shift+wheel) moves between windows. ⌘/Ctrl+wheel zooms.
     - **An unfocused terminal** behaves like any other window that does
       not scroll: the wheel over it belongs to the canvas.
     - **The input lock keeps its other job:** all input, keys included,
       stays in one window and the canvas never moves.
     - **Touch:** one finger up/down scrolls the content and a sideways
       swipe moves between windows. Two fingers pan and pinch the canvas as
       before.
     - **Moving along a column of stacked windows:** a vertical wheel
       moves the column whenever the thing under the pointer cannot scroll
       that way (the window's pill, the gap between windows, a window with
       nothing to scroll, an unfocused terminal). At a list's top or bottom,
       a fresh gesture (about 150 ms of wheel quiet) moves to the
       neighbouring window. A fling's momentum stops at the end and never
       carries over. The input lock is how a person prevents the handoff.
     - **Neighbours peek in at the top and bottom** by a few pixels, the
       way they do at the sides. There is no new indicator, and no
       appearance setting turns peeking off: a window's full-screen view
       is the way to see one window alone. The phone window size "Full
       width (no neighbours showing)" is removed; phones keep "Edge to edge"
       and "Comfortable". The owner: "simplify and make UI/UX extremely
       easy".
     - *Later (owner, 2026-11-21, #557):* D374 A17 replaces the vertical column step, and D377 replaces the Shift+wheel behaviour.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas with a conventional
     app shell; the canvas wheel, zoom and peeking parts above are superseded.
276. **Inbox items can be dismissed (owner, 2026-10-15, #215):** every Inbox
     item can be dismissed, except the few that block something from
     working until they are acted on (for example "Allow host connections").
     Those stay until resolved, and say what they block.
277. **Commercial code lives in its own repository (owner, 2026-10-15;
     changes where item 31 puts it):** the commercial code, previously
     planned as the `ee/` directory, lives in `kayg/infraternal-enterprise`
     on Forgejo. Its licence and scope are unchanged (items 31–33): the
     commercial licence with an offline key, and only seams until there are
     users. The first planned item is second-admin approval for downgrading
     privileged access (D274). The AGPL core never depends on it and
     builds and runs alone. How the two are built together is still open.
278. **Where the mesh path change shows (owner, 2026-10-15, #201):** there is
     no separate indicator for automatic mesh switching. The path a host
     settles on (relayed, then direct) appears as a step in the add-host
     steps, and as one of the loading steps in the top pill's progress
     circle while the host connects. After that, the Mesh view's
     direct/relayed label is the only place it shows.
279. **Selecting several machines (owner, 2026-10-15, #215):** in the
     sidebar and on the Map, ⌘-click (Ctrl-click on Linux and Windows) adds
     or removes a machine, and Shift-click selects a range in the sidebar.
     The action pill then reads "3 machines" and its actions apply to all of
     them. On phones a long-press starts selecting and taps add more.
     Search does the same in words ("allow full access on all offline
     hosts"). There is no select mode and there are no checkboxes.
280. **The public GitHub mirror (owner, 2026-10-15; extends item 43):**
     `kaygdotorg/infraternal` on GitHub is public and receives `dev` and
     `main` only, never work branches. Issues stay on Forgejo. Nothing is
     pushed until the full history has been checked for secrets. The
     history is then rewritten only to (a) erase any secret found and (b)
     shrink it by removing committed artifacts that belong on Forgejo issues
     (D262). The plan and the cut-over are shown to the owner before the
     rewrite.
281. **In-app feedback (owner, 2026-10-15; design round in progress):**
     - **Fully automated:** the person never leaves the app and needs no
       GitHub account. The owner rejected opening a ready-filled GitHub page.
     - **Where:** "Send feedback" is found in search ("feedback", "bug",
       "idea") and in the version pill's popover. There is no permanent
       button. One short form follows, and whether it is a bug or an idea is
       read from the wording, not picked from a menu.
     - **Attached:** version, edition (CE/EE), browser, OS and screen size,
       shown before sending. Never host names, addresses, user names or
       terminal content in the text. **A screenshot is included by default
       (opt-out).**
     - **Everything lands in GitHub Discussions** on the public mirror. A
       Claude Code triage bot reads the list and promotes what is
       actionable to issues.
     - Still open: the transport and who holds which credential, how
       screenshots are kept from showing private things publicly, abuse
       limits, replies, authorship, and where promoted work is tracked.
282. **VNC is a window kind of its own (owner, 2026-10-15, #223; extends
     D200 V7 and D221):** besides being the fallback when our own capture
     isn't available, VNC is offered generally as a window type for any
     machine that speaks it: Proxmox/QEMU VM consoles, macOS Screen Sharing
     and Linux desktops. It keeps D104's model (the server side holds the
     session). Whether we use an existing Rust RFB library or build our own,
     and whether RFB is re-encoded to video or decoded in the browser, comes
     to the owner as measured candidates (#223). Either is acceptable to the
     owner if it is the fastest.
     - **Proxmox is zero-configuration through the infraternal agent on
       the node:** the agent on a Proxmox node detects Proxmox, lists its
       VMs and containers (and the cluster's other nodes) on its own, and
       opens a VM's console as a VNC window locally, with no API token and
       no setup by the person. Containers open as terminal windows. The
       Proxmox API path is only for nodes without our agent.
     - **Our own VNC client, written from scratch (owner, 2026-10-15, #223):**
       no third-party RFB library. Writing it ourselves takes longer, but
       lets us measure and tune it for the product, choose where to cut
       corners, and keep it small, lean and very fast, without the
       compromises a library brings. The experience to match is Screens 5
       on macOS: that seamlessness, brought to everything that speaks VNC.
       The owner's annoyances with noVNC (the Proxmox console client) are
       to be designed out.
283. **The person's card (owner, 2026-10-15; Q1 to be refined after the
     mockup):**
     - **Fields (Q1, mockup first):** name; username; email; picture
       (initials by default); organisation and role; "logs in as" (a summary
       of login access, e.g. "kayg on 12 hosts, root on 2"); sign-in health
       (passkeys, recovery key, devices); sign out of this device. Nothing
       we would have no use for (phone, address, title, timezone).
     - **One home per thing (Q2):** the card edits name, picture and email
       in place. Username, passkeys, recovery key and devices show their
       state only, and each row jumps to its home in Settings → Account.
     - **Username changes (Q3):** allowed for an admin (or yourself in
       Community) behind one confirm. New SSH certificates are issued, old
       ones are revoked at once, and access rules follow the person, not the
       name. Needs careful design before it is built.
     - **Email (Q4):** optional, never part of sign-in. It is required only
       to invite people, which is an EE feature, or it comes from the
       identity provider with OIDC.
       *Pointer (2026-11-29, #643):* basic invites are now a Community feature
       (D31, D334); this entry's "EE feature" wording is superseded for them.
     - **Organisation and role (Q5):** shown only with more than one person
       (EE). Community shows neither.
     - **The pill (Q6):** unchanged (picture, name, username), plus one amber
       mark when something needs attention, such as an unchecked recovery
       key or a passkey on only one device.
284. **Not used.** The number was skipped between D283 and D285; no decision
     carries it (#341 B20).
285. **NAT traversal details (owner, 2026-10-15, #220; extends D196,
     D131, D166):**
     - **Server down:** machines already in the mesh, with valid
       certificates, keep opening direct paths to each other using their
       last-known addresses and relays. New machines cannot join until the
       server is back.
     - **Automatic relays only on datacenter machines:** a node becomes a
       relay automatically only when it is detected as being in a
       datacenter (datacenter or cloud IP), proven reachable from outside,
       and has spare capacity. Machines on home or possibly metered
       connections are never picked automatically. The detection signals,
       the outside check and the capacity rule come to the owner with
       measurements. Relays carry only their own mesh's encrypted traffic.
     - **Relay first, measure every trick (owner):** pairs where both
       sides are behind hard NAT are relayed from day one. Every NAT
       traversal trick we come across (port prediction, the many-ports
       "birthday" technique, router port mapping and others) is measured on
       real NAT types, and each relayed pair records why it was relayed. A
       trick is built when its measured success and its cost (packets,
       time, side effects such as intrusion alarms) justify it.
   - *Amended (owner, 2026-12-17, #1139, B6):* retires when the server
     certificate authority is removed (see D449's amendment of this date).
286. **Privileged access upgrade flow approved (owner, 2026-10-15, #215):**
     the privileged-access consent mockup (D274) is approved as designed:
     scenarios for sudo, doas, root password, denied, wrong password,
     offline, timeout and several machines; the inline password sealed to
     the host; the tooltip kept clear of the field. The downgrade flow
     (D274) is still to be mocked up.
287. **When a paid licence ends, only the first person keeps working
     (owner, 2026-10-15, #216):** after a paid licence (Homelab, Team,
     Enterprise) ends without a new key, the first person (the account
     that set up the server) keeps everything Community gives. Everyone
     else cannot sign in until a valid key is entered, and their data,
     sessions and settings are kept, not deleted. The warning starts
     before the end date and names how many people will lose access.
     *Superseded on 2026-11-30 by the owner (#643):* use D411's six-person
     limit, grace period and owner-controlled swaps.
288. **`infraternal mux`: sessions are automatable from inside a session
     (owner, 2026-10-15; extends D241):**
     - **A deliberate command, never an escape sequence (Q1):** `infraternal
       mux …` talks to the local infraternal agent over a socket that only
       the calling session can reach. Printed output can never open or
       control windows.
     - **Fully automatable like tmux and zellij (Q2):** list, open, type
       into, read output, monitor, rename and close sessions, and open
       windows on the person's canvas (the agent relays to the server, which
       pushes to their open devices).
     - **Hard gate across hosts and accounts:** within the person's own
       sessions on the same host and account, there is full control with no
       prompt. Anything that crosses a host or account boundary (a session
       on build-01 opening a shell on nas, typing into a root session) is
       impossible unless an access rule allows it AND it is approved. The
       approval can be set globally. The rule syntax and the approval UX are
       being designed with the owner.
     - **Unattended (Q2c):** with no approval available, cross-boundary
       requests are denied with a clear message.
     - **AI tools learn it (Q3):** a tmux-compatible subset for zero setup;
       a skill offered once per detected AI tool and installed only on the
       person's click; a built-in MCP server (`infraternal mux mcp`).
     - **Every command and subcommand of ours ships a well-written, concise
       skill** describing what it does, its commands and its safety rules.
289. **The SSH engine is russh with ring, built into the binary (owner,
     2026-10-16, #221; extends D235):**
     - **Engine:** russh with the ring crypto backend (ring is already in the
       binary). Measured at 500 sessions: 189 KiB per session (92 MiB in all)
       against 2,240 KiB for a separate OpenSSH sshd (1.07 GiB); TCP to
       prompt 100/104 ms p50/p99 against 132/197 ms on a 1 ms link.
       Rejected: a separately managed OpenSSH (about 12× the memory per
       session); libssh and Dropbear (their certificate login does not meet
       the contract); russh with AWS-LC (+2.68 MB, adds a second crypto
       library).
     - **In the binary, not a downloaded add-on:** adding a host from the
       canvas switches it to our SSH automatically, so every node needs it
       and a separate download would only add a step and a delay to adding
       a host. Rejected: an on-demand SSH add-on file.
     - **Size exception to D243:** measured +1,872,736 B x86_64 /
       +1,589,336 B aarch64 without SFTP, plus +157,088 / +133,216 B for
       SFTP. The caps rise once by the measured delta when the SSH slice
       lands, and only by that; jobs offset it with cuts elsewhere where
       they can, and the ratchet continues downward from there.
     *Pointer (2026-11-08, #341 B10):* D243's amendment (2026-11-01) removed the
     binary size caps and the 16/64 KiB approval bands. The cap and ratchet
     wording here is history; sizes are now measured and reported, not capped.
290. **App windows never fight a window manager (owner, 2026-10-16, #146;
     extends D208):** on a desktop where a window manager places and sizes
     windows (tiling managers on macOS such as OmniWM, yabai and AeroSpace,
     and their Linux and Windows counterparts), infraternal does not resize
     the real window to match its canvas window. It detects this on its own,
     with no setting: a known manager is running, or a size it set is undone
     by someone else. From then on the canvas window follows the real
     window's size and scales the picture to fit; it never retries the
     resize. Without a manager, resizing from the canvas still resizes the
     real window. Trigger: the owner saw TextEdit flicker on the MacBook as
     infraternal shrank it and OmniWM tiled it back, over and over.
291. **A new host joins through the add-host SSH connection; no agent port
     is required (owner, 2026-10-16; amends D64 and D215):** the server is
     already signed in to the host over SSH during add-host. It opens a
     reverse tunnel inside that connection, and the freshly installed
     infraternal agent makes its first connection to the server through it.
     If infraternal could sign in, the host can join; nobody opens a
     firewall port for it. After the join, the agent's link to the server
     takes the mesh path (D215): direct UDP on a port each node picks itself
     (D228 M4), then a relay, then TCP/TLS on 443 (D196). The server's agent
     port (7443) is no longer required for anything. Owner: "this is very
     non-intrusive and I love it." Trigger: adding calternal-dev failed
     because its network did not allow TCP 7443 to the server (#230).
292. **VNC build choices (owner, 2026-10-16, #223; extends D282):**
     - **Pipeline B, mirrored decode (Q1):** the Rust session owner decodes
       every update into its retained framebuffer, and the browser decodes
       the same compact updates in an on-demand worker. A late or returning
       viewer gets the server's snapshot first.
     - **The person in control sets the remote resolution (Q2);** watchers
       scale to fit.
     - **macOS Screen Sharing first, macOS 26 onwards only (Q3).** Older
       macOS versions come later.
     - **First compatibility gate (Q4):** QEMU/Proxmox and macOS Screen
       Sharing; a Linux VNC server later. The test Mac is the Mac VM, whose
       Screen Sharing listens only on its private address and localhost, so
       tests reach it through a tunnel. Its credentials are supplied by the
       orchestrator at run time, never stored in the repo, logs or argv.
     - **Clipboard (Q5):** text first, with explicit Send and Get. Two more
       features the owner wants, which other VNC clients lack: **automatic
       text recognition** of the remote screen (owner: "a big one that I
       would love"), and **a text field whose contents are typed into the
       remote window** at the cursor. Their design is grilled next.
     - **Hard gates (Q6):** extremely lean and fast. The VNC code is
       loaded only when a VNC window opens and is at most 128 KiB gzip;
       input to pixel p95 ≤50 ms; join ≤300 ms.
     - **Synthetic protocol coverage (Q7)** until a cleaned-up recording from
       the real Mac exists.
293. **VNC round 2 (owner, 2026-10-16, #223; extends D292):**
     - **Automatic text recognition (Q8):** text on a remote screen becomes
       selectable, copyable and findable in search on its own. It runs only
       after the screen settles and only on the regions that changed. It is
       lazy and must never stall search or the window.
     - **Where it runs (Q9):** on the server, which holds the screen copy,
       and through the system's own recognition on Macs with our infraternal
       agent. The engine is chosen by the owner from measured candidates.
     - **Type a text field into the remote (Q10):** one toolbar input types
       its text at the remote cursor on Enter, with progress and cancel,
       adapting its speed to the remote; works on login and boot screens;
       ⌘⇧V pastes by typing.
     - **Quality is automatic by default, and the person can choose (Q11):**
       resolution, frame rate and quality can be set, because automatic
       detection can be wrong (e.g. a LAN machine left lossy). App windows,
       VNC and later RDP are presented to people as one thing, **Remote
       Desktop**, with global settings in Settings → Remote Desktop and a
       section per kind.
     - **Fit by default, zoom toward 1:1 and pan (Q12).**
     - **Keyboard (Q13):** keys behave as they do in terminal windows.
     - **VNC password (Q14):** none where our infraternal agent can sign in
       locally; elsewhere remembered only after it is typed, sealed with the
       person's passkey.
     - **Mac whole desktop (Q15):** our own capture when the helper has its
       permissions, otherwise Screen Sharing, chosen automatically; the
       window says which.
     - **Curtain (Q16):** later, shown only where the machine proves it
       works.
     - *Amended by D444.*
294. **VNC round 3 (owner, 2026-10-16, #223; extends D293):**
     - **Settings → Remote Desktop (Q11):** General (Quality Auto / Sharp /
       Smooth, Resolution Match window / 1080p / 1440p / 4K / Custom, Frame
       rate Auto / 30 / 60 / 120), then a section per kind (App windows,
       VNC, RDP later). Each window has a per-machine override in its menu,
       remembered for that machine, and shows a small label when it is not
       on Auto.
     - **Aspect ratio (Q12):** never stretched. When the remote can resize,
       it follows the window's shape; when it cannot, the leftover space
       shows the canvas background, and double-clicking the window edge
       snaps the window to the screen's shape.
     - **Multiple displays (Q17):** one window with a Display 1 / 2 / All
       switch, plus "open this display as its own window"; all on one
       connection.
     - **Phone and tablet input (Q18):** trackpad mode by default, a
       one-tap switch to touch mode remembered per machine; a pencil always
       points directly.
     - **Files (Q19):** dropping a file on a Remote Desktop window sends it
       with **infraternal Drop**, our file-sending feature between machines
       (the "file drop" of D196), through the infraternal agent. Plain VNC
       without an agent says it cannot receive files. Drop gets its own
       design round.
     - **Several viewers (Q20):** one person in control; others watch and
       can ask for control; the controller sees Give / Keep; an idle
       controller loses control after 5 minutes when someone asks.
295. **Undoing a failed server update stays simple (owner, 2026-10-16,
     #211; narrows D251's recovery):** "let's keep it lean and simple".
     Right before switching to a new version, the server makes one safe copy
     of its database (SQLite's online backup) next to the previous binary.
     The previous version stays the one that starts on any restart until the
     new one passes its health check, within about 2 minutes. If the new
     version crashes or fails the check, the previous binary and that
     database copy come back and the server restarts; the Inbox says the
     update was undone. Data written in that short window is lost. After a
     successful check the copy is kept until the next update. Rejected:
     encrypted recovery checkpoints with a separate recovery supervisor and
     certificate restoration (estimated 4-7 days of work for the same
     outcome). Broader backup and disaster recovery remain separate work.
296. **Per-person login typing target is measured, not 5 ms (owner,
     2026-10-17, #205; amends the 5 ms echo target used for D270):** echo
     p99 of 5 ms is not reachable on our hosts; the shipping terminal
     measured 24.53 ms pooled p99 and the per-person login prototype
     31.13 ms on the perf VM. The bar is now: the per-person login path is
     no slower than the shipping terminal on the same venue and workload
     (pooled echo p99 ≤ the shipping baseline, about 25 ms today), measured
     side by side in each round. 5 ms stays the long-term aim, not a merge
     gate. India to Germany adds about 150 ms per key, so the gap is small
     to the person typing. Rejected: keeping 5 ms as a hard gate, which
     blocks SSH over the mesh (#221) for days with no known fix.
297. **Controlling machines from other machines is one switch per machine
     (owner, 2026-10-16/17; completes D288's open rule syntax and approval
     UX):** "this is the simpler version for sure".
     - **One switch (Q1):** each machine has "Can be controlled from other
       machines", off by default. On: `infraternal mux` and AI tools on the
       person's other machines may open, type into and read that machine's
       sessions, subject to the approval setting. Off: nothing from another
       machine can control it; the person still uses it normally in the
       browser. Turning it off ends any control in progress at once. No
       separate rule syntax for this; access rules (D154, D164) still decide who
       may reach the machine at all.
     - **Approval setting (D288 Q3):** global, with "Ask each time"
       (default), "Allow when a rule permits", or "Off"; a mark in the
       pill, an Inbox entry and Revoke for every grant (D288 Q4).
     - **Who approves (Q2):** anyone may start a request; only admins can
       answer the prompt. Rejected: only admins may automate at all.
     - **Other accounts on the same machine (Q5):** a request from another
       account on the same machine (`deploy` wanting to type into `kayg`'s
       terminal) asks first, exactly like one from another machine.
       Rejected: same machine means allowed.
     - Unattended requests with nobody to approve are denied with a clear
       message (D288 Q2c).
298. **Real logins ship before their size trim (owner, 2026-10-17, #172;
     a one-off D243 exception):** "you can ship it now and trim later".
     Real logins (#172) grow the shipping binary by 311,040 B on x86_64 and
     274,712 B on aarch64, against D243's 16 KiB allowance. The caps are
     raised to the measured sizes so SSH over the mesh (#221) is not held
     up. The trim is still owed: a follow-up measures where the bytes go
     and removes what is free to cut, and the caps ratchet down with it.
     This is not a new allowance for other changes.
     *Pointer (2026-11-08, #341 B10):* D243's amendment (2026-11-01) removed the
     binary size caps and the 16/64 KiB approval bands. The cap and ratchet
     wording here is history; sizes are now measured and reported, not capped.
299. **CLI overhaul, first answers (owner, 2026-10-17, #239; extends D202
     and D239):**
     - **One word: "machines" (C1):** the CLI says machine everywhere,
       like the app: `infraternal machines`, `machines add root@10.0.0.5`.
       "Node" stays only for the mesh role inside `status`. No hidden
       aliases for other words.
     - **The CLI recognises you, and asks only when it must (C2):** on a
       joined machine the CLI acts as the person linked to the local
       account it runs under; that link is set up by add-host (the local
       login account used when adding, tied to the person who added it).
       Other local accounts, and machines that aren't joined, use
       `infraternal sign-in`. Destructive actions still ask for a fresh
       passkey.
     - **Bare `infraternal` is `status` (C4):** until the machine is joined
       it says how to join (`infraternal up`); after that it shows the same
       overview as `infraternal status`.
     - **Every command has `--json` (C4):** one stable versioned envelope for
       AI tools and scripts; fields are only ever added, a removal bumps the
       schema version.
     - **Unbuilt commands are hidden (C5)** from help and from generated
       skills until they work.
     - **Access rules in the app's words (C6):** for example
       `infraternal access allow kayg deploy@build-01`, added to the CLI as
       each piece ships in the app.
     - Still open: which commands live at the root versus under
       `infraternal canvas` (C3), and the exit-code table (C7).
300. **When the server gives up on a quiet host (owner, 2026-10-17, #234;
     amends D265):** a missed liveness reply no longer cuts a healthy link.
     One correlated probe on the host control stream covers every terminal
     attached to that host. A matching Pong renews the shared host-link lease;
     terminal streams do not send separate liveness probes. (A) The reply
     deadline follows the measured path: about twice the smoothed round trip
     plus four times its variation plus a small margin, so one lost packet's
     recovery fits (measured at 150 ms with 1% loss: 12 cut links in 10 minutes
     down to 1). (B) One missed reply marks the host link doubtful and its
     attached terminals show reconnecting. The server retires the link after a
     second consecutive miss. A dead host is noticed after about 0.4 s at
     150 ms instead of 0.25 s; LAN is unchanged. (C) Sending probes outside
     the ordered stream is a later, separate design question.
301. **Size exceptions accepted, trim later (owner, 2026-10-17; one-off
     D243 exceptions like D298):** replacing a stuck agent (#231/#235,
     about +53 KB), the honest Mesh view (#236, about +37 KB),
     connection-close logging (#227, about +37 KB) and edge auto-update
     (#211, about +636 KB x86_64 / ~800 KB aarch64) ship at their measured
     sizes; each keeps a trim follow-up and the caps ratchet down with it.
     *Pointer (2026-11-08, #341 B10):* D243's amendment (2026-11-01) removed the
     binary size caps and the 16/64 KiB approval bands. The cap and ratchet
     wording here is history; sizes are now measured and reported, not capped.
302. **Remote control rules, completing D297 (owner, 2026-10-17, #170):**
     1. Plain SSH is not covered by the per-machine switch; the switch says
        "SSH is separate" (SSH keeps D235/D289 login rules).
     2. Typing into another person's session needs both an admin's
        approval for the automation and the session owner's consent (D187).
     3. Another account on the same machine always asks an admin, whatever
        the global setting.
     4. An approval covers what that shell can do, said plainly; opening a
        new root session or falling back to root needs a fresh approval; AI
        tools never supply the D274 password.
     5. "Allow when a rule permits" counts as standing approval for
        unattended jobs; "Off" means automation is off.
     6. "A rule permits" means a named "Automate" action in Roles plus Login
        access and the session's sharing rights; the prompt shows which rule
        allowed it.
     7. The per-machine switch needs an admin covering all of the machine's
        tags (D211); widening the global setting needs an instance-wide admin
        and a fresh passkey.
     8. People handing Remote Desktop control follow D294; the switch covers
        AI tools and `infraternal sessions` only; idle handover never gives
        control to an AI tool.
     9. One approval is one described action on one session; a watch lasts
        until stopped; broader standing permission comes from Roles.
     10. Automation runs only while the target is connected to the server;
        losing the link stops it; a cold server restart ends approvals (shells
        stay); the UI shows "stop requested" apart from "stopped on the
        machine".
     The mesh default stays as D216 decided: the community edition allows
     members to reach each other by default, the enterprise edition starts
     with no rules (deny).
303. **CLI layout and exit codes (owner, 2026-10-17, #239; completes D299):**
     - **Where things happen (C3):** root commands act here, in this
       terminal: `status`, `machines`, `open <machine>` (a shell right here),
       `sessions` (list, attach, send, read, close: the D288 automation lives
       here), `logs`, `mesh`, `access`, `update`, `sign-in`, `up`, `skill`.
       `infraternal canvas …` acts on the person's screens in the app:
       `canvas open`, `canvas windows`, `canvas focus`, `canvas close`, and
       it is how AI tools put something in front of the person.
     - **Exit codes (C7, POSIX-safe):** 0 ok, 1 failed, 2 usage, 3 not
       allowed, 4 not found, 5 off or unreachable, 6 partly done, 130
       interrupted; `status` exits 5 when something that should run is down.
       The JSON envelope only ever gains fields; a removal bumps its version.
     *Pointer (2026-11-08, #341 B17):* D314 settles the verbs: `ssh <machine>`
     opens a shell; `open <machine>` opens or focuses that machine's screen in
     the web app canvas, and falls back to a one-off shell with an explanation
     only when no desktop is available.
304. **Session automation and canvas commands, as shown to the owner
     (owner, 2026-10-17, #239; extends D303):** "i love it". `infraternal
     sessions [machine]`, `sessions read <machine>:<session> --last N`,
     `sessions send <machine>:<session> '<text>'`, `sessions watch`,
     `sessions open <machine> --name …`, `sessions close`; `infraternal
     canvas open|windows|focus|close`, with `--note` so an AI tool can say why
     it put something in front of the person. A refused request says why and
     what to do, and exits 3; a request waiting for approval says who must
     approve. Every command, including these, has `--json` (D299).
305. **Ctrl-C stops the calling script too (owner, 2026-10-18, #239; refines
     D303):** "this!" When the person presses Ctrl-C, `infraternal` finishes
     its `--json` envelope (`interrupted`), restores the default SIGINT action
     and re-raises the signal, the way most command-line tools end. A shell
     loop or script that runs `infraternal` then stops as well, and `$?`
     still reads 130. Programs that call `infraternal` directly see "killed
     by signal 2" instead of a plain exit code 130; that is accepted.
     Rejected: exiting with plain code 130, which let a shell loop carry on
     after Ctrl-C.
306. **Mesh view ships at its measured size, trim later (owner, 2026-10-18,
     #236; amends D301):** "sure yes". Merged onto production the honest Mesh
     view measures +74,368 B x86_64, double the ~37 KB D301 accepted,
     because its earlier figure was taken against an older, larger base. It
     ships now at the measured size, like real logins (D298); the trim job
     (#236) continues and the caps ratchet down with it.
     *Pointer (2026-11-08, #341 B10):* D243's amendment (2026-11-01) removed the
     binary size caps and the 16/64 KiB approval bands. The cap and ratchet
     wording here is history; sizes are now measured and reported, not capped.
307. **One answer per terminal query, marked on the wire (owner, 2026-10-19,
     #160, #206):** "a is fine". Every attached browser answers terminal
     queries (cursor position, device attributes, colours), so with three
     viewers three answers reached the shell and a late answer still
     arrived. The browser marks a renderer's reply as a reply, not typing,
     with an additive field on Input; the server forwards exactly one reply
     per query to the PTY and drops later or expired ones. Rejected: a
     browser-only rule (only the focused viewer answers, late replies
     dropped), which still lets two focused devices both answer.
308. **Shared layout ships at its measured size, trim later (owner,
     2026-10-19, #243; like D306):** "yes that is fine". The server-held
     canvas layout (store, op log, snapshots, browser sync) measures about
     +117 KB x86_64 over the current caps after a first trim (−13.9 KB),
     above the 64 KB band of D243. It ships at the measured size once its
     reviews and the phone pass are clean; trimming continues and the caps
     ratchet down with it. Rejected: holding the feature for a deeper trim.
     *Pointer (2026-11-08, #341 B10):* D243's amendment (2026-11-01) removed the
     binary size caps and the 16/64 KiB approval bands. The cap and ratchet
     wording here is history; sizes are now measured and reported, not capped.
309. **Owner answers 2026-10-19 (#242, #146, #94, D300, #205, #243):**
     - **Row menu and swipes (#242):** "1a agreed", "1b agreed", "1c yes,
       one shared component!". Right-click on a row opens our own menu:
       Open, Open beside, Rename, Copy name, then "End session…" last, which
       asks before ending. Swipe left reveals End, swipe right reveals Open
       beside (trackpad, Magic Mouse, touch); a short swipe reveals, a long
       swipe acts. One shared component for every row list (sessions, hosts,
       Mesh nodes, windows). Right-click never selects the row's text.
       Mockup round, then owner approval, then the build.
     - **Machine view ("infrafetch", #94):** "oh glassy carrds would be sick
       yes, needs to be mocked up though". Direction C (cards), glassy, with
       B's dot meters and A's dotted mark; mockup round next.
     - **App windows order (#146):** "agreed". First cut our own added
       latency (about 40 ms over the network round trip, target 16 ms),
       then build the direct browser-to-host path (D185, D192).
     - **Proxmox lab:** minipc01 may be used: create test guests and delete
       only those we created; never touch guests with "croit" in the name.
     - **D300 timings stand:** "sure!". Doubt after 251/376 ms, retire after
       501/751 ms.
     - **Revocation while the database is frozen:** "that's fine". The
       socket closes within about 1 s.
     - **Shells that cannot redraw:** "agreed". After reattach their screen
       carries a small "screen may be out of date" note until new output.
     - **Phone minimum column width (#243):** "agreed". On touch screens a
       column is drawn at least at a readable minimum width and the canvas
       scrolls sideways; the saved weights stay exactly what was set, so a
       phone never rewrites the desktop's layout.
310. **Machine pill uses the machine cards; per-user memory pool agreed
     (owner, 2026-10-19; completes D309):**
     - **#94:** "it should indeed replace it". The machine pill's machine
       section becomes a compact version of the glassy machine cards (name,
       OS mark, three dot meters, uptime) and opens the full Machine view.
       One look for machine facts everywhere.
     - **#205 / D270:** "agreed then". Each person's process keeps its
       terminal screens and scrollback in one pool of 1/32 of the machine's
       usable memory, clamped to 80–512 MiB, with a per-session floor of
       256 KiB–2 MiB. The pool covers only infraternal's own screen memory;
       programs run in a shell (builds, AI agents) are separate processes
       and are not limited by it. When the pool is full, a new session is
       refused with a clear message instead of pushing the machine into
       swap.
311. **Client-side mux and mesh: the app is the mux, the CLI automates
     (owner, 2026-10-29, #251; extends D288, D241, D201, D169, D27):**
     - **The app is the mux:** sessions are used interactively only in the
       web client and the native apps. The `infraternal` CLI is for
       automation only: no terminal attach, no prefix keys, no in-terminal
       tabs or status rows ("a prefix again puts us in the keyboard warrior
       category"). Rejected: a `Ctrl-B d` attach, a status row, a terminal
       tab bar.
     - **Human-friendly CLI:** plain output, and errors that name the fix
       and the next step (for example `No session called "biuld". Did you
       mean "build"?`). `--json` on every command (D299 envelope). Every
       command ships a short skill, plus `infraternal mux mcp` (D288).
     - **Mux verbs:** sessions `ls`, `new`, `send`, `capture`, `wait`
       (`--until-idle`, `--match`), `watch` (read-only), `rename`, `close`.
       Canvas: `split --beside|--below`, `open`, `focus`, `close-window`,
       pushed through the server to the person's open devices. There are no
       pixel positions or free layouts; the canvas places windows. D288's
       host and account boundaries and approvals apply unchanged.
     - **tmux-compatible subset for AI tools (D288 Q3):** `new-session`,
       `send-keys`, `capture-pane`, `list-sessions`, `kill-session`,
       `split-window`, mapped onto the verbs above. Anything else fails with
       a clear "not supported"; attach is never part of it.
     - **Laptop sign-in:** `infraternal sign-in <server>` shows a link, a
       code and a terminal QR code. The QR pre-fills the code; approval
       always needs the passkey. The code is single use and expires in 10
       minutes. The laptop gets its own revocable credential, scoped to
       automation. The native apps sign in with the passkey directly.
     - **One-command join:** `curl -fsSL https://<server>/install | sh`,
       served by the person's own server. It installs, verifies the binary
       against the signed release manifest with a release key built into the
       script (not only a checksum from the same server), reads a join code
       from the terminal (never argv or history; single use, one machine,
       10 minutes), joins and starts. Afterwards, `infraternal up <server>`
       joins. SSH add-host stays as the fallback (D291).
     - **Mesh on laptops, CLI first:** Linux already works. On macOS,
       `infraternal up` asks for sudo once and installs a launchd system
       service that runs the userspace peer (D169 GotaTun on utun); the
       native app later reuses that service. Windows follows later the same
       way, with a Windows service. The CLI works on its own on every
       platform.
     - **App windows (#146) and macOS builds** run in the lume VM
       `macos-02-std` (paravirtualized Metal). Perf numbers from it are
       labelled "VM"; release-gate perf numbers come from real Mac hardware,
       only with the owner's OK.
     - **Order:** D241 shell marker → `mux` sessions with `--json`, skill and
       MCP → canvas verbs and the tmux subset → laptop sign-in → one-command
       join → macOS mesh service → native apps and app windows.
     - **API-key lifetime amendment (owner, 2026-11-02, #269):** keys
       issued by `infraternal sign-in` expire after 30 days without use by
       default. The server setting `api_key_lifetime_days` accepts 1–365
       days and is read at each authorization check, so shortening it applies
       to existing keys on their next use by clamping the stored absolute
       deadline. Lengthening applies only at a successful renewal; expiry
       permanently marks a key dead. Authenticated use renews silently,
       with renewal writes limited to once per hour per key. Expired keys
       fail exactly like unknown keys and require sign-in again; revocation
       stays immediate. At upgrade existing keys start their first lifetime
       from deployment. The settings API ships first; Settings → Security UI
       follows separately. Rejected: permanent keys, client-authoritative
       expiry, and a database write for every request. CLI commands do not
       yet consume the stored keys; that integration is tracked in #303.
     *Pointer (2026-11-08, #341 B16):* The lume VM `macos-02-std` named in the
     app windows bullet no longer exists. macOS builds and app-window tests run
     on `macos-01-std`.
     - *Later (owner, 2026-11-21, #557):* D375 A1 replaces the "permanent keys rejected" rule (every API key has an approved hard end), and D383 amends it again: API keys have two dates and both can be "forever".
     - **Amendment (owner, 2026-12-05, #768):** an interactive terminal
       client (TUI) is in scope, "yes with no limits, basically mimics the
       web client where it makes sense". The automation-only rule above
       stays for the plain CLI commands; the TUI is its own client mode
       of the `infraternal` binary. Library: ratatui inside the binary
       (owner "agreed"; J1852 measured 0 idle wakeups, 3.1 MiB, +385 KiB;
       OpenTUI and vercel-labs/tui were rejected for size, runtime or idle
       wakeups).
     - **Amendment (owner, 2026-12-05, #768, #564):** the TUI signs in like
       the iPhone app: it shows a code or QR, the person approves with a
       passkey tap on a signed-in device, and the TUI gets a person
       session. Every signed-in app and terminal is listed in Settings
       with Sign out (also for signing out other devices, #564).
312. **Layout edits live per tab; the server is the only saved copy
     (owner, 2026-10-30, #250; replaces the multi-tab layout journal):**
     - Each tab keeps its unconfirmed canvas layout edits in memory and
       sends them to the server; only server receipts confirm them. There
       is no shared multi-tab journal in browser storage, so nothing can be
       written or resurrected after sign-out.
     - While edits wait for confirmation, the tab says so plainly ("Not
       saved, keep this tab open"). If that tab closes, crashes or is
       discarded before confirmation, those unconfirmed edits are lost
       (owner: "this is 100% on the user"); confirmed edits and terminal
       sessions are unaffected.
     - Opening the app offline shows "Connect to load your layout"; a tab
       that is already open keeps its drawing when the connection drops.
       Owner: this matters for the planned canvas decoupling.
     - Plan: `docs/plans/250-layout-journal.md` (branch plan-250-journal).
       Rejected after three review rounds: a cross-tab Web Lock journal
       (sign-out privacy and lost-entry interleavings kept recurring).
     *Pointer (2026-12-01, #691):* D418 supersedes the canvas layout saving
     model here: Workspaces save automatically, and layouts and Workspaces
     are saved on the coordinators end-to-end encrypted.
     - **Amendment (owner, 2026-12-05, #769):** "our app (and sub apps)
       must work offline fully as far as it makes sense" and "read
       everything offline, queue safe edits". The app opens offline with
       the last layout and the cached lists, without a local unlock, kept
       on the device encrypted and erased at sign-out. Unsent edits that
       have no security effect (layouts and Workspaces, Secrets items,
       dismissing Inbox reports, renaming a machine) are queued on the
       device, encrypted, and shown as "not sent yet", never "saved".
       Nothing with a security effect or a passkey tap is queued. Terminal
       screens are never written to disk. This replaces "Opening the app
       offline shows 'Connect to load your layout'" and "no layout edits in
       browser storage" above. Secrets unlock offline after a restart only
       with a passkey tap on the device (recovery key as fallback), after a
       real-device airplane-mode proof (owner "agreed"; D419 stands).
313. **Mesh direct paths and relays: grill round 1 (owner, 2026-10-30, #220;
     extends D163, D176, D185, D196, D197, D201):** answers to the #220 design
     questions Q1–Q7; Q8 (port mapping and connection checklist code) waits
     for the size/RSS/idle comparison job.
     - **Q1 socket seam C:** direct paths stay entirely in the kernel
       WireGuard socket (raw send plus packet receive on its port for
       discovery); only relayed or hard-NAT pairs go through the userspace
       shim, where the relay hop costs more than the copy. A perf-VM job
       measures seam A (all userspace) against seam B (kernel only) in µs
       per packet and CPU per Gbit/s first; the numbers go on #220.
       Rejected: A (about a core per Gbit/s on direct paths), B alone (rules
       out hard-NAT techniques later).
     - **Q2 rendezvous signalling:** through the pair's home relay, with
       tickets the coordinator signed in advance, after the coordinator-only
       path works; it keeps working while the coordinator restarts (D166).
       Rejected: both at once (a duplicate exchange on every setup).
     - **Q3 relays:** a pair may use any relay in the same mesh; relays
       forward ciphertext only. An admin allow-list exists only as an
       override. Rejected: owner-controlled relays only (India↔India pairs
       fall back to Germany, about 396 ms).
     - **Q4 hard-NAT prediction:** built only when two weeks of production
       counters show at least 10% of relayed pair-hours with one
       endpoint-independent side and a relay cost of at least 30 ms over the
       estimated direct RTT; then sequential port prediction (one socket)
       first, the many-socket technique only after it.
     - **Q5 switch rule:** switch when the saving is at least max(5 ms, 15%)
       over 5 samples spanning at least 3 s, with a 10 s dwell between
       switches; direct wins inside that band. The same numbers as the #201
       selector.
     - **Q6 port-443 fallback, first release:** TLS on 443 with ALPN next to
       HTTPS, plus a WebSocket upgrade for networks that only pass
       web-looking traffic. Rejected for now: HTTP CONNECT proxies (they
       need proxy credentials, against the fewest-secrets rule).
     - **Q7 relay framing:** QUIC DATAGRAM frames (no head-of-line
       blocking, matches WireGuard). Rejected: one reliable stream per pair
       (one loss stalls all of a pair's flows for about one RTT).
     - **Order:** seam measurement → real-socket observation (seam C) →
       relay with QUIC DATAGRAM and TLS/WebSocket 443 → rendezvous and
       simultaneous open → upgrade and flip-back on the #201 selector →
       PCP/NAT-PMP/UPnP (after Q8) → node-relay qualification → hard-NAT
       experiments only if Q4 triggers.
314. **One CLI command set for sessions and canvas (owner, 2026-10-30,
     #251; amends D311's names, keeps D303/D304):** "agreed, love it".
     D311's `mux` verbs fold into D303/D304's nouns, one name per idea and
     `--json` on every command:
     - **Here, in this terminal:** `status`, `machines`, `logs`, `mesh`,
       `access`, `update`, `skill`, `sign-in <server>` (link, code and QR),
       `up <server>`, `open <machine>`, and `ssh <machine>`. **Owner
       amendment (2026-11-01, #221 Q1/Q1b):** `ssh` always opens a shell;
       `open` opens or focuses that machine's screen in the web app canvas
       when its desktop is available, and otherwise opens a one-off shell
       with an explanation. A dropped one-off shell prints a recovery handle
       and resume command. Interactive streaming is not mixed into `--json`.
     - **Sessions (automation only, never interactive):** `sessions
       [<machine>]` lists; `sessions new <machine> --name <n> [-- cmd]`;
       `sessions send <machine>:<session> '<text>'`; `sessions read …
       --last N`; `sessions wait … --until-idle <d> | --match <re>
       [--timeout <d>]`; `sessions watch …` (read-only); `sessions rename
       … <new>`; `sessions close …`; `sessions mcp` for AI tools.
     - **Canvas (the person's screens in the app):** `canvas windows`,
       `canvas open <machine>:<session> [--beside|--below <window>]
       [--note '…']`, `canvas focus …`, `canvas close …`.
     - **Renames from D311:** `ls` → bare `sessions`, `capture` → `read`,
       `split` → `canvas open --beside/--below`, `close-window` → `canvas
       close`, `mux mcp` → `sessions mcp`; D304's `sessions open --name`
       → `sessions new`, since "open" means "show on screen".
     - **AI tools** get MCP, `sessions`, and D311's tmux-compatible subset
       (`new-session`, `send-keys`, `capture-pane`, `list-sessions`,
       `kill-session`, `split-window`), mapped onto the verbs above. Owner:
       "support tmux style commands yes because lots of training data on it
       for LLMs". Anything outside the subset fails with a clear "not
       supported"; attach is never part of it. The tmux name appears in code
       only where it names that compatible command set.
     - Errors name the fix and the next step, for example
       `No session called "biuld" on web01. Did you mean "build"?`, exit 4
       (D303 codes).
315. **Auto-started multiplexers: never interfere, offer the guard line
     (owner, 2026-10-30, #251; replaces D241's transparent skip):**
     "agreed" (option B). Infraternal never changes a shell's startup to
     skip a multiplexer: three review rounds showed a transparent skip
     cannot be made safe (stock snippets read the multiplexer's own
     variables, a startup `exec` keeps the PID, and a skipped test under
     `set -e` can end the login). Instead, the first time a session on a
     host starts tmux or zellij from its startup files, one quiet line says
     so and offers the guard `[ -n "$INFRATERNAL_SESSION" ] || <command>`
     to copy, plus a button that adds that line to the startup file after
     the person confirms, with undo. Every session still exports
     `INFRATERNAL_SESSION`. The per-host and global switches from D241 stay.
     **Wording and flow amended (owner, 2026-11-01, #251, after the 18
     review screenshots):** "don't say 'add guard'. just ask '<Existing
     multiplexer> started automatically. Would you like to switch to the
     Infraternal Multiplexer instead?' tick cross and ? — where ? points to
     the docs about our multiplexer." The notice is that one question with
     three icon buttons, each with a tooltip and accessible name: ✓ switches
     (the same confirmed edit with the exact line shown, then a "Restore
     <file>" undo; where no startup line can be edited, ✓ copies the line),
     ✗ keeps the other multiplexer and does not ask again on this host, ?
     opens the docs page about the Infraternal Multiplexer
     (`docs/multiplexer.md`). The word "guard" no longer appears in
     user-facing text. The safety rules above are unchanged.
     **Docs location (owner, 2026-11-01, #298):** every instance serves the
     docs for the version it runs at `<instance>/docs/<page>/` (for example
     ssh.kayg.org/docs/multiplexer/), and in-app links open that page. The
     official docs are published at infraternal.com/docs from the same
     build output.
316. **Mesh path finding, names and the reverse proxy (owner, 2026-10-30,
     #220; answers D313's Q8, confirms D165, refines D219):**
     - **Path finding uses str0m's ICE core** for host-to-host mesh paths,
       the same engine D192 chose for the browser-to-host direct path, so
       the binary carries one implementation. Measured on #220: +207,840 B
       x86_64 / +184,240 B aarch64, accepted by the owner; it drives a
       caller-owned raw socket next to the kernel WireGuard port (seam C,
       proven on the perf VM). Port mapping (PCP, NAT-PMP, minimal UPnP-IGD)
       is our own (~9 KB estimated), with a fuzzed parser for router replies.
       Rejected: our own checker (two implementations once #103 lands),
       rtc-ice, portmapper and igd-next (0.4–2.1 MB).
     - **Mesh names:** `<host>.internal` by default (D165). A person can add
       their own subdomain (for example `mesh.kayg.org`) as an extra suffix.
     - **Reverse proxy: every client runs it, and we never write our own
       proxy engine.** Exposing a service on a name with HTTPS is built now.
       Every infraternal node can serve it, without root when it listens
       above port 1024. TLS certificates use the **DNS-01** challenge as the
       built-in default, so names behind NAT or on the mesh-only network
       still get valid certificates. Traefik itself can't be embedded in the
       single static Rust binary (it is a Go program, not a library), so the
       engine is chosen by the owner after measurement: embeddable Rust
       engines (Pingora, Sozu, rpxy) against Traefik as a managed sidecar,
       on size, memory, speed, TLS stack and licence. Rejected: our own
       proxy engine and an HTTP-01-only default.
317. **User docs: structure and page shape (owner, 2026-11-02, #311;
     extends D315):** "agreed with everything else". Sections follow the
     product's own parts in Settings order: Get started first, then
     Terminal, Machines, Mesh, Access (its own section: network, login and
     privileged access), You, Sharing, Appearance, and Reference last.
     - **Addresses** are nested, `/docs/<section>/<page>/#<heading>`, two
       folder levels at most. The two shipped flat pages redirect.
     - **One heading per setting**, named exactly like its Settings
       title. Its quick-facts block is the only place its default and
       range are written. A "?" lands on that heading and previews that
       block.
     - **No page for a feature that is not built**, only a "Planned"
       callout where it comes up.
     - **Names:** You › Apps keeps the name "Apps" (owner: "just call it
       Apps"). Rejected: "Tool Keys".
     - Rejected: sections by kind (start / guides / concepts / reference).
       That splits one noun across three places and gives a "?" several
       candidate pages.
     - Open: where docs media lives, and whether docs ship detached from
       the app (owner refining, 2026-11-02).
318. **One event route, thin adapters (owner, 2026-11-03, #303, #313):** "one
     event route/path, everything else is a thin adapter: CLI, API, MCP,
     apple native apps". Every action goes through one dispatch path that
     checks authority once. The CLI, the HTTP API, MCP and the Apple native
     apps are thin adapters over it. MCP is our own small server over the
     action registry. Rejected: an MCP library with its own dispatch, and
     any second authorisation path.
319. **Access rules: name matching and onward connections (owner,
     2026-11-03, #186 R3S-01, R3S-02):**
     - **Name matching:** your infraternal name logs you in as the host
       account of the same name only on machines you added, or where an
       admin marked "Names match people here". Elsewhere you confirm once.
       Owner: "whenever in doubt, ask for passkey if connecting from the
       machine directly." A direct connection whose identity is in doubt
       asks for a fresh passkey.
     - **Onward connections:** someone controlling your session cannot
       connect to other machines with your access by default. You can allow
       it explicitly ("They can connect to other machines using your
       access"). If you lose access, everyone controlling your sessions
       loses it too.
320. **Secrets: infraternal runs its own OpenBao (owner, 2026-11-03, #287;
     replaces the "connect to your existing OpenBao" proposal):** "more
     like traefik where infraternal can deploy its own openbao and use it
     for its secrets + provide it to the user as an easy way to save
     infrastructure secrets." OpenBao is a managed component that
     infraternal deploys and runs on demand, the way it runs Traefik
     (D316, #281). infraternal stores its own secrets there (DNS tokens,
     signing material) and offers people a simple interface for their
     infrastructure secrets. OpenBao is MPL-2.0 and runs as a separate
     process, not linked.
     - Obsolete (owner, 2026-12-01, #609): "openbao is no longer a thing".
       Program keys live in KeePass vaults like any other secret; AI agents
       use them through the credential proxy and never read them.
321. **macOS releases are signed and notarized (owner, 2026-11-03):** an
     arm64 macOS infraternal CLI/agent and the capture helper ship signed
     with the owner's Apple Developer ID and notarized. Signing material
     comes from the owner's 1Password via a service account, only on the
     Mac build machine, never in the repo, logs or argv.
322. **Appearance presets replace the card and window levels (owner,
     2026-11-03, #323; amends D189):** "we should make it simpler! not have
     options for cards and windows both and rather only have the windows
     options". There is one transparency setting with three built-in
     presets: **Solid** (100% tint, 0% blur), **Tinted** (75%, 0%) and
     **Frosted** (50%, 100%). Clear is dropped. Blur is shown as a
     percentage, never in px: 0 px = 0% and 24 px = 100%. A preset bundles
     tint, blur, fonts, Colors and UI size. The top of Settings → Appearance
     is one horizontally scrollable strip of preset cards. The last card has
     a dotted border and a large +, which adds a preset. The person can edit
     the built-in presets and reset them ("a reset button placed somewhere
     nicer"). "Themes" is renamed **Colors**.
     **Answers (owner, 2026-11-03):** floating cards (popovers, palette,
     sidebar) follow the preset: "yes". A preset's tint and blur are one set
     of values for both modes: "when choosing a card, show the card half in
     dark and half in light mode - basically the theme they chose comes
     first to the left and its respective inverse shows up on the right. so
     they can choose values that fit both. of course our presets should be
     a great default/starting point for both of them." The default preset
     is **Tinted**.
     **Round 2 (owner, 2026-11-03, #323; replaces the split card):**
     "remove the dark/light pattern, just make the preset specific to the
     items chosen so if dark show dark cards, if light then show light cards
     in that theme. the cards also need to show the background chosen."
     "background should be part of presets and we need to offer better
     backgrounds here. change Plain to Solid, remove Soft, rename Mesh to
     Gradient and offer many gradients". A preset now also holds its
     background: **Solid** or **Gradient**, with many gradients that match
     each colour scheme by default and the person's own gradient. The strip
     fades at its left and right edges ("please add fade").
     *Pointer (2026-11-08, #341 B14):* D338 changes the built-in values to Solid
     100% tint / 0% blur, Tinted 75% / 25% and Frosted 50% / 50%. Round 2 above
     already replaces Plain, Soft and Mesh with Solid and Gradient.
323. **Settings in rows of windows approved (owner, 2026-11-03, #304):**
     "304 is aproved". The breadcrumb follows the row in view ("yes"). A
     resize drag changes "only its own window", never its whole column.
324. **Machine cards wait for containers (owner, 2026-11-03, #94):**
     "machine cards grid is way better but it needs way more taste! the
     cards needs to be a bento grid with very careful parsing of what
     information to show. please defer this to when we have containers at
     least." Structure B (grid) is the direction; the work is deferred.
325. **Website and docs (owner, 2026-11-03):** infraternal.com, docs
     included, is built by us and deployed to Cloudflare Pages with
     Wrangler ("agreed"). It is one site with the docs under /docs ("agreed
     but needs its own grill"). Docs are versioned by commit id until there
     are releases ("since we don't have any versions now, just commit ids
     now"). Media lives in a separate media repository ("agreed"). The app
     bundles the docs text but not their media: "I think text is cheap
     enough to include. Media, I don't think so. They need to be pulled on
     demand. and of course our /docs page would include everything."
326. **Small UI answers (owner, 2026-11-03):**
     - No palette entry for resetting one shortcut (#306): "what would that
       action even do wihtout context?"
     - The connection icon stays in narrow half windows (#212): "agreed".
     - A pinch over an app window is sent to the machine whenever the
       window is active (#316): "whenever it's active".
327. **Mesh DNS uses Hickory (owner, 2026-11-03, #266; records the choice
     merged in d1ec515e4):** "didn't we pick hickory because it could do
     adblocking / filter lists as well?" Names stay visible only to peers
     allowed to reach them (owner, 2026-11-01): "just don't respond to
     lookups the peer is not allowed to do. no denial." A name a peer may
     not reach does not exist for that peer; nothing says it was refused,
     and there is no unnamed-<id> projection.
     *Pointer (2026-11-08, #341 B22):* D339's `<os>-<first 6 characters of the
     id>` fallback is a different scheme from the `unnamed-<id>` projection
     ruled out here.
328. **Small infrastructure answers (owner, 2026-11-03):**
     - The flake fetches the same pinned Zig tarball, with the same SHA-256,
       as a nix fixed-output derivation (#264; amends D213): "sure".
     - Shims opt out of transparent huge pages, after their CPU and latency
       cost is measured (#24): "sure".
     - A second, limited account for testing runs on a throwaway test
       server, not through invites: "test server because invites would then
       belong to EE".
329. **Presets round 2 answers, colour schemes, fonts, names (owner,
     2026-11-03):**
     - Floating cards follow the preset's tint but keep at least the shared
       16 px overlay blur, so Tinted shows no ghost text behind the palette
       or sidebar (#323): "agreed".
     - Anything that can scroll sideways takes a sideways swipe first; the
       canvas gets it once that content cannot scroll further (amends
       D275): "agreed".
     - More colour schemes: Solarized, Everforest, Kanagawa (Wave and
       Lotus), Ayu, GitHub, Flexoki, Gruvbox Light, Tokyo Night Day,
       Catppuccin Frappé and Macchiato, Night Owl and Light Owl, each under
       a free licence and through the D80 contrast audit. Schemes with a
       light and a dark version are one entry: "if you can, merge themes
       that have a light/dark theme by proviing a light / dark colour icon
       to the right of that theme".
     - More fonts: Iosevka, Victor Mono, Recursive Mono, Martian Mono,
       Intel One Mono, Fantasque Sans Mono, Hack, Inconsolata, 0xProto,
       Lilex and the other four Monaspace faces ("yes"), each OFL or MIT.
     - The production server ships the desktop feature (app windows, D200):
       "yes pleaes i would love to test it". VNC stays after app windows:
       "yeah no prolbem there".
     - The `unnamed-<id>` naming scheme goes away everywhere: "just lose
       this naming scheme. we already have default dns decided" (D327: a
       peer sees a name only if it may reach that machine).
     *Pointer (2026-11-08, #341 B22):* D339 later defines a different fallback
     name, `<os>-<first 6 characters of the id>`, used only when the reported
     hostname is empty or `localhost`. It is not the removed `unnamed-<id>`
     scheme.
     - **Amendment (owner, 2026-12-05, #691):** add Paper Mono (SIL OFL
       1.1, one variable upright face, no italic) to the curated fonts.
330. **Rootless proxy may still publish publicly (owner, 2026-11-03,
     #281):** "can't userspace daemons bind to public IPs for ports >1024?
     I think we can still do --public but just alert the user that the
     firewall may yet block the connection." Without root, `--public`
     binds the unprivileged public pair (10080/10443 or the next free pair)
     on all addresses. The person is told the port, and that this
     machine's firewall or router may still block it. The Mesh pair stays
     on the mesh address, and rootful behaviour (80/443 behind the managed
     firewall gate) is unchanged.
331. **GotaTun measurement and next steps (owner, 2026-11-03, #260):**
     - Loaded latency counts lost probes. A lost packet costs an SSH
       retransmit, so a cut that turns loss into a little queueing wins,
       and the fork pin moves to 73eb9f1 (uncapped UDP socket buffers on
       Linux): "agreed".
     - Next memory step: release the packet pool when a link goes idle,
       aimed at the 11–14 MiB per endpoint that stays after load: "yes
       please, we gotta really optimise it."
     - Testing: "please extensively test it on linux and macos".
     - *Later (owner, 2026-11-21, #557):* the fork pin has moved since: see D348 and D397.
332. **When GotaTun becomes the Linux default (owner, 2026-11-03, #260;
     amends D163):** kernel WireGuard stays the Linux default until the
     integrated GotaTun engine matches it on both throughput and loaded
     latency counting lost probes (D331): "yes agreed". The owner wants it
     prioritised: "that is the mesh data plane so it should prioritised
     tonight". The userspace interface survives an infraternal agent
     restart, as kernel WireGuard's does, so routes the person added and
     open flows are kept: "correct!".
     - *Later (owner, 2026-11-21, #557):* D346 amends this entry.
333. **When a passkey is asked (owner, 2026-11-03; refines D28, D311,
     D319):** "I don't want a passkey ask everytime I wanna do admin
     operations. because I should be able to ask my agent to do those
     things." The model ("agreed"):
     - A tap at sign-in, and to unlock the machine CA after a restart.
     - A tap when approving an API key. The approval page shows its exact
       scopes and lifetime (short by default, for example 24 hours). Every
       action inside that scope then runs with no further tap, from an AI
       agent, the CLI or MCP. Every action is still audited, and the key can
       be revoked at any time.
     - In the browser, one tap starts 15 minutes of admin actions without
       taps.
     - A tap for each action, even with a key: creating or widening a key,
       admin role changes and CA setup, recovery-key and passkey changes,
       deleting the account, turning these rules off, and a direct
       connection whose identity is in doubt (D319).
334. **Small answers (owner, 2026-11-03):**
     - The second, limited account was for the orchestrator to test with:
       "it was for you! ... but we need that to be in an ee repo". Invites
       and multi-user management live in a separate EE repository (D31);
       its structure is grilled first.
       *Amended 2026-11-29 by the owner (#643):* basic invites move to
       Community, so that users 2 to 6 (D32) can get in. The rest of
       multi-user management stays in the Enterprise repository.
     - No `hosts remove --retain`: "this makes no sense. what situation
       would this be helpful in? isn't our agent already small enough".
335. **Mac shells and re-adding a machine from another server (owner,
     2026-11-03):**
     - On macOS, a shell runs inside the person's own login session while
       they are logged in, with their keychain, ssh-agent and privacy
       permissions. Otherwise it is a plain shell started by the root
       daemon as their user: "correct".
     - Add-host on a machine whose stuck install belongs to another server
       asks for confirmation, sets the old state aside, enrolls the machine
       as a new host with a new key and retires the old infraternal agent
       (#305). The owner treats the failing re-add of `code` as a bug ("bug
       is not fixed?"), so this path is built.
     - *Later (owner, 2026-11-21, #557):* D203 C2 (amended 2026-11-20) makes user mode the macOS default, so a plain shell started by the root daemon is the root-mode case only.
336. **Morning answers (owner, 2026-11-04):**
     - Traefik containment (#281, docs/design/proxy-containment.md): a
       cgroup per Traefik child now, measured first: "let's do it".
     - GotaTun keeps ring (D289): "keep ring and optimise".
     - Each passkey tap is bound to the one action shown on screen, not to
       "any tap in the last 5 minutes" (#303): "agreed".
     - Toasts stack the way svelte-sonner stacks, rather than replacing one
       another: "the calternal thread took that base of svelte-sonner and
       rewrote it to be smaller and to its needs. it behaves the same way
       though so stack them." Errors are never hidden by later info toasts.
     - The rootless refusal message gets shorter, and people need UI to
       choose which account they log in as on each host: "i agree but we
       also adjacently need some UI around what user one prefers on hosts
       as I wouldnt want to login as root all the time".
337. **Taking over machines from another server; more morning answers
     (owner, 2026-11-04, #305, #265, #263, #303):**
     - Take over a machine that belongs to another server only when its old
       install is not actually working: "we should allow takeovers if the
       node is no longer connected, is in a broken state, any indicator
       that it's not actually working - allow take over. WE should not
       allow takeovers if there are actual terminals running + connected to
       the previous server, in which case we need to design some UI and
       machinery around proving that the old server is mine too."
     - The set-aside old install is not kept: "None, delete it."
     - Open terminals on a replaced install: "can't they just be
       inherited?" They are adopted by the new infraternal agent rather than
       ended, wherever that is safe.
     - Mac shells join the person's session only for a screen or VNC
       login, because macOS unlocks the keychain only then: "yeah sadly, I
       think vnc login/screen login is the way to go".
     - The Mac node letting the coordinator reach every port until slice 3
       is accepted: "yeah okay temporarily is fine then".
     - Many machines at once belong to setup keys or API keys that bring a
       machine up without approval: "this sort of thing is better suited
       for the "setup keys" feature / api keys feature where we can bring
       them up with an API key and they don't need approval anymore."
     - Keys from before D333 end within 24 h at upgrade ("i am the only
       user so no problem"), and a key's lifetime is a hard end ("yes").
338. **Appearance presets round 3 (owner, 2026-11-04, #323; amends D322):**
     - The built-in presets become Solid 100% tint, 0% blur; Tinted 75%
       tint, 25% blur; Frosted 50% tint, 50% blur ("let's change our
       default presets to these values").
     - Order of the Appearance controls: "UI Size, Colour (please use
       singular or plural consistenly), Backgrounds (I feel like we should
       give the user options in Solid too like we do in Gradients), Tint,
       Blur, Grain, Fonts".
     - Colour rows align vertically. "instead of light/dark, just show the
       light/dark colours in two circles and the user can select any one."
     - "if the window is wide enough Tint Blur Grain should appear in 3
       columns rather than rows with their sliders under them. because if
       the window is very wide, the slider will be evry wide too".
     - Gradient and background swatches drop their text labels: "the names
       for colours can be displayed in warm tooltips, we just need a subtle
       way to indicate which one is custom."
     - The preview card's first terminal line must not be clipped at the
       bottom.
339. **More answers (owner, 2026-11-04):**
     - A root install requested through MCP does not run until the owner
       approves it. The server answers the AI agent with "approval needed",
       a short code and a link. An Inbox item asks for a passkey tap bound
       to that one install, the agent waits, and the request expires after
       about 10 minutes: "this is the correct way", "the flow is great".
     - Removing a host in the browser falls under the 15-minute admin
       window (D333): "yes it should".
     - Machine names: always the reported hostname. Only an empty name or
       `localhost` falls back to `<os>-<first 6 characters of the id>`.
       Collisions get a short suffix (`raspberrypi-2`). The DNS name comes as
       soon as there is a real name: "agreed".
     - Person-to-machine visibility rules belong to the EE edition: "yes
       person to machine rules is ee area."
340. **More answers (owner, 2026-11-04):**
     - The Mac enforces access rules in infraternal's own userspace packet
       path, inside GotaTun's packet flow, not with pf. It is scheduled right
       after the Mac mesh node merges: "yes".
     - The sign-in pool leftovers from #263 get one follow-up after
       `infraternal up` merges: "agree".
     - MCP progress for add-host and MCP over HTTP come after #303 and the
       adapter merge, progress first: "agree".
     - The website and docs, and the enterprise repository
       (https://git.kayg.org/kayg/infraternal-enterprise), are grilled
       later.
     - The GotaTun fork is pushed to both GitHub and
       https://git.kayg.org/kayg/gotatun-fork instead of relying on a pull
       mirror: "why not push to both remotes?"
     - The kernel mesh path gets the same ownership check GotaTun got:
       "sure".
341. **Appearance round 4 (owner, 2026-11-04, #323; amends D322, D338):**
     - Presets are called Themes: "can it be called "Themes" instead of
       Presets?" Colour keeps its name.
     - Tint, Blur and Grain sit under one heading: "put the 3 sliders
       tint / grain / glur under a "Windows" heading".
     - Grain lies on the windows, not on the canvas background: "grain
       should be applied to the window, not the background?"
     - The grain scale is tamed the way blur's is (0 px to 24 px): "how
       much is 100% grain btw? it looks like too much, can our slider be
       tamed a little like we did with blur 0 being 0 and 100% being
       24px?" 0% stays none; the job proposes the new maximum with
       captures.
     - A new theme copies the selected one and starts from there
       (confirmed).
     - Boot machines (#156) stay deferred, and their UI is grilled later:
       "I would like to grill the UI when we get close to defininig /
       building the architecture."
     - **Amendment (owner, 2026-12-05, #691):** the cards are called
       **Presets** again (Appearance → Presets: Solid, Tinted, Frosted and
       the person's own); this reverses the rename to Themes above.
       "Colour" keeps its name for colour schemes. Owner: "agreed" when
       told a card bundles glass level, colours, fonts, background and UI
       size. Also: "solid with liquid glass shouldn't be possible": with
       Solid selected, the Liquid glass control is unavailable.
342. **App windows on the canvas, and joining with keys (owner grill,
     2026-11-04, #146, D337):**
     - **The card:** an app window keeps the terminal's card, but has its own
       controls at the top right: "that's fine but what i am saying we need
       controls for app windows which are obviously different than the
       terminal ones at the top right". Which controls is a follow-up
       question.
     - **Shape:** bars in the window's background colour, never cropping
       ("bars over cropping yes").
     - **A closed app window** keeps its card with "<App> was closed" and a
       Close window button; the layout never changes on its own ("agreed").
     - **Control** shows in the pill, not over the picture ("agreed").
     - **The first click** selects the window; the second reaches the app,
       as for terminals ("agreed").
     - **Phone:** a tap is a click on the machine and a long press is a
       right-click ("agreed").
     - **Joining with keys:** no separate key type. API keys get scopes, and
       a join permission does the job: "we shouldn't add more types, we can
       rather scope API keys and a join permission gets us the same kinda
       security?"
     - **The join permission's properties:** "this should be very
       customisable / the "join" permission should have several properties
       like the ones you said: reusable, expiry, along with user to assign,
       tags to assign / of course access wil be determined by our grants".
       One-time by default with a 24 h expiry; reusable is a choice
       ("agreed and unlimited expiry keys are allowed"). Machines can be
       marked ephemeral, removed after a while offline ("yes").
     - **Creating** such a key needs a passkey tap bound to its exact
       settings. **Revoking** it stops new joins; machines that joined stay,
       with a separate action to remove them ("agreed").
     *Pointer (2026-11-08, #341 B21 term):* "Setup key" (D337's quote, and the
     `--setup-key` flag of D343) and "join key" (D343) both mean an API key that
     carries the join permission. They are not a separate key type.
343. **App-window controls, keys on the command line, key lists (owner,
     2026-11-04, #146; extends D342):**
     - **Clipboard is automatic both ways:** "pasteing my clipboard to the
       mac should be automatic and if i am in the screen copying something,
       copying that to my browser/app should be atuomatic too".
     - **Top-right controls:** Send keys ("this is fine") and Bring to front
       on the machine ("also fine"). For the others: "the others need
       inspiration from screens 5 and/or jump desktop".
     - **1:1 or fit, reconnect and frame rate are settings, not controls:**
       "these feel like a different toolbar/pill somewhere that aren't about
       controls as much as htey are about settings".
     - **Several windows of one app:** one row per window in the picker
       ("agreed").
     - **A key on the command line:** `--setup-key=env:NAME`,
       `--setup-key=file:PATH` and `--setup-key=-` (stdin), never the literal
       key: "this format is way better than i what i suggested yeah".
     - **Any API key may have no expiry**, not only join keys ("this is
       correct", on "any key may have no expiry").
     - **Keys live in one list under Settings › Access**, every key with
       scope chips, uses, the last machine that joined, its expiry and
       revoke ("agreed").
344. **Mesh SSH slice 1 (owner, 2026-11-04, #221; extends D235, D319):**
     - SSH certificates are signed with the existing CA key, not a second
       key with its own unlock ("correct").
     - The server pushes login-access state to each machine, so logins keep
       working while the server is unreachable ("agreed").
     - In slice 1, an ordinary account on a machine the person added acts
       as that person: "if i added it yes".
     - Mesh SSH stays off by default until its security review ("correct").
345. **Doc comments on all code are the documentation (owner, 2026-11-04;
     extends the CLAUDE.md rule "Code comments are the documentation"):**
     "our comments in the code should be self-explanatory. They should be
     very user-friendly in the sense that they can be easily inferred, and
     we should make it a rule that every piece of code written also means
     that comment, documentation style comment is written there. And we
     don't count the number of lines, code lines, when it comes to
     documentation. So the lines of code is only for actual code, not for
     the documentation above, and we can use that to create documentation
     directly. I think that would be much nicer than having to write
     documentation after the fact. But we still need a structure. So I
     would say that you write the documentation now, I mean, we can decide
     the structure later and repurpose existing documentation."
     - Every module, type, function and exported symbol gets a
       documentation-style comment in plain, friendly language: what it is
       for and how to use it, plus the non-obvious invariants and reasons.
     - Line counts and size measures cover code only, never comments. The
       shipped JS and binaries already drop comments, so they cost nothing
       at runtime.
     - The documentation will be generated from these comments. Its
       structure is decided later, reusing the existing docs; the comments
       are written now.
346. **GotaTun becomes the default now, to find bugs by using it (owner,
     2026-11-04; amends D332's switch rule):** "if gotatun is stable, we
     should switch our app to it already because we will find more bugs that
     way", then: "is not that stability replaces perf. i am the only user and
     using gotatun inside the app right now and basing everything on top of it
     uncovers more bugs that we need to fix".
     - GotaTun becomes the default Linux engine as soon as the integration
       branch merges. The merge still needs its final security re-review and
       a green `scripts/verify fast` (CLAUDE.md priority 2). It does not wait
       for performance parity or for an extra soak.
     - The kernel path stays an explicit opt-out per node.
     - Performance is unchanged as a goal (D331, D332): reaching throughput
       and loss-aware p99 parity with kernel WireGuard is still the target,
       still measured, and still drives the latency work. Bugs found by
       running on GotaTun are fixed as they appear.
347. **Open questions, 2026-11-04 evening (owner):**
     - **No more build compute:** "no more compute sadly". Work stays
       within the current build slots (compute01 4, dev-02 2); use them
       better instead.
     - **Mesh SSH login identity (amends D344):** "agreed with your rec".
       Only the account the machine was added with acts as the person. Other
       ordinary accounts on that machine get only what grants give them.
     - **Migration file names:** "yes pls anything to simplify and get
       moving faster". New migrations are named by timestamp, so parallel
       branches can't collide (#344 Q2). Existing numbered migrations stay.
     - **GotaTun latency:** "p99 first". Loaded p99 is the latency target.
       Median interactive latency isn't a separate goal for now.
     - **API keys with no expiry (D343):** "nah let's not make it
       complicated". "Never" means never: no inactivity end either.
   - *Amended (owner, 2026-12-17, #1137, MIG):* before the first numbered
     release the migration history may be squashed into one schema file;
     from that release on, existing numbered files stay. Asked whether to
     squash the migration files, kayg said "agreed, simplify, remove old
     rcap". The squash and the removal of the compatibility code that
     retags old migrations follow the no-interim rule (D548's amendment of
     this date).
     - **Rejected:** keeping 114 numbered files that nobody can run
       against a deployed server, because nothing is deployed.
348. **GotaTun benchmark CPU pinning (owner, 2026-11-04; amends D332's
     measurement setup):** "yeah can you pin it software wise? 2 cpus per
     test in parallel is fine as long as no interference messes up the
     benchmark". On the 4-vCPU perf VM, each side of a test (its infraternal
     agent or engine, its load generator and its probe) is pinned in
     software to its own 2 CPUs, through cpusets, for every case, kernel
     WireGuard included, so the comparison stays fair. Before a pinned hold
     counts, the setup proves there is no interference: no other runnable
     work on those CPUs during the run, and run-to-run spread no worse than
     the unpinned harness's. Earlier unpinned numbers stay valid for
     history, but aren't compared directly with pinned ones.
349. **`infra` alias, Themes approved, app-window icons, takeover proof
     (owner, 2026-11-04):**
     - **`infra` is a second name for the CLI:** "can we also alias the
       infraternal CLI to infra? sounds neater. of course both should work -
       infraternal is the actual command, infra is the symlink. don't know
       if the symlink is the best way to do the alias (but we shoudn't
       change the shell config)". The installers add `infra` next to
       `infraternal` (a symlink or an equivalent link), never by editing
       shell configuration. Help and messages read the same through either
       name.
     - **Themes round 4 (#323) is approved:** "approved, though you're
       misisng the requested additional colour schemes and fonts." The
       product build must include D329's additional colour schemes and
       fonts.
     - **App windows are never split** (amends D200 V7): "correct! but our
       agent needs to get the correct icon from the app". The infraternal
       agent reports each app's real icon with its window list, and the
       canvas shows it.
     - **Takeover with live terminals (D337):** "please built (b) our
       current state is just waiting for b to be built so it can be
       tested". The "prove the old server is mine" confirmation is built
       next, so a machine whose old agent still runs terminals can be taken
       over by its owner.
     - **The app-window controls need mockups** with the buttons we will
       actually use, and a test of the Mac side: "screenshots look pretty
       good but i want mockups with the buttons we are going to use, has the
       mac agent been tested?"
350. **App-window controls, round 1 (owner, 2026-11-04, #146; extends D342,
     D343, D349):**
     - **Top right:** Send keys stays. Bring to front is questioned ("send
       keys is a good action but what is bring to front? we need to refine
       this"). The owner pointed to the Screens 5 App Store screenshots as a
       reference. The final set is asked as a follow-up.
     - **Send keys:** a short list on desktop. "on phone it should replace
       the terminal row in the toolbar."
     - **Settings** (1:1 or fit, frame rate, reconnect) sit behind a gear in
       the window's pill, "but global defaults need to be in Settings →
       Remote Desktop → MacOS".
     - **Frame rate:** "Automatic" or "Save data" ("agreed").
     - **Phone layout:** "i think for both terminal and mac, we should bring
       the machine pill down. headers are the wrong place for mobile. what
       you're suggesting belongs to the phone toolbar row." On a phone, the
       machine pill moves down to the bottom toolbar area, for terminals
       and app windows alike, and Full screen and Close live in the phone
       toolbar row, not a header.
     - **Picker rows:** "<Icon> <App> <Window Title> <Optional Number>". The
       number appears only when two windows of one app share a title.
351. **App-window top right, and engineering practices adopted (owner,
     2026-11-04, #146, #344):**
     - **App-window top right:** Send keys plus ⋯. The ⋯ menu holds
       Screenshot, View only, Close window on the machine (with a
       confirmation) and Settings. Bring to front is dropped, because input
       already brings the app forward (D208 A3): "correct, that's all for
       now. we can change it later as needs arise."
     - **Engineering practices (#344) are adopted:** "yes this is way better
       than arbitrary rules because these are grounded in experience". They
       live in `docs/ENGINEERING.md`, enforced through review plus cheap
       checks ("agreed"). Specifically:
       - an event-loop lag probe in tests and the benchmark harness only,
         never in shipped builds ("agreed");
       - a root gate step for changes that touch root-install, proxy, mesh
         or shim code ("agreed but isn't that what test.ssh.kayg.org
         for?"). The test server stays the real-environment check for
         browser and passkey flows; the root gate covers root-only code
         paths on every change;
       - clippy's `too_many_lines` and `too_many_arguments` are turned off
         ("sure");
       - D345 doc comments are checked on the diff ("correct");
       - a new fixed sleep in a test needs a written reason, flagged on the
         diff ("agreed");
       - the fuzz targets run nightly on dev-02, about 1 h, with crashes
         filed as issues ("agreed").

352. **Overnight answers: revocations, mesh SSH, sessions CLI, Themes, Mac
     parity (owner, 2026-11-05; #347, #221, #355, #323, #285, #260, #328):**
     - **Revocation backpressure (#347; replaces J196's host-wide latch):**
       the server does not treat access as retired until the infraternal
       agent has durably accepted the revocation, and it waits when the
       agent's reserved lane is full. Only the people affected are blocked,
       and there is no host-wide lockout. The owner agreed ("correct") to:
       "Only the affected people are blocked, the server stays the source
       of truth, and there's no host-wide lockout to recover from."
     - **SSH to the server's own host follows Access (#221; narrows D164
       for D235):** the implicit reach toward the server covers only the
       infraternal control plane. SSH and every other service on the
       server's host follow Access like any other machine ("correct").
     - **The server is not a place to work from (#221):** nobody on the
       server's host may use the mesh SSH key socket. "if you remember, we
       were heading towards an untrusted server where the canvas runs
       entirely on the client. so yes the server is not a place to work
       from."
     - **`infraternal sessions` deadlines (#355; extends #324 and #334):**
       there is no whole-request 4 s clock. Each shim exchange is bounded
       by progress, so a stuck shim still fails fast ("this is correct").
     - **Themes follow the account (#323; D178, D180):** the theme belongs
       to the per-account canvas document and appears the same on every
       device; only the camera is per device. "shouldn't this follow the
       decentralised canvas rule such that the canvas appears the same on
       all devices per account?" The blur cost is measured on a GPU Mac
       before any default changes. The small Themes items (default font
       weights, Catppuccin Frappé and Macchiato rows, Ayu without Mirage,
       Gruvbox under MIT, J206's two TASTE edits) are accepted ("agreed").
     - **macOS reaches parity with Linux (#285, #260):** a mesh that
       includes a Mac rotates no WireGuard keys until Mac rotation ships,
       as its own slice (D166 fail-safe kept). The owner said "agreed,
       you're asking me mac questions that basically equate to get the mac
       cli in feature parity to the linux cli :P". The Mac runs our
       GotaTun fork once its current changes settle, measured on the Mac
       VM first: "again, you're asking if mac should have feauter parity
       and the answer is yes. moreso yes since we moved it to userspace".
       Parity questions are not asked again.
     - **Engine work deferred, not dropped (#260, J201):** io_uring,
       AF_XDP, a second SIMD crypto library and a multi-queue TUN wait
       until a profile shows the need: "agreed measure first but keep them
       noted".
     - **macOS "logged in" means a desktop login (#328, D335):** someone
       logged in only over SSH gets the plain shell ("yes").

353. **Revoking access also ends background services when nobody else uses the
     account (owner, 2026-11-06, #355; extends D347, D352):** a revoked person
     could leave a program running through the host account's own systemd
     user manager (`systemd-run --user` plus linger), and it survived every
     revoke (J291). Infraternal can't tell which person started it when several
     people share one host account (D347). The owner chose "Only when no one
     else has it": if the revoked person was the last one with access to that
     host account, the revoke stops the account's user services and turns
     linger off. If others still share the account, those services stay
     running, and the revoke result warns that background programs may
     remain. The rejected options were stopping them on every revoke (this
     also kills other people's jobs on a shared account) and leaving them as
     the host owner's job.

354. **Root logins need systemd (owner, 2026-11-06, #355; amends D247):** on a
     Linux host without systemd (openrc, runit, s6), D247's `su` fallback let a
     revoked person keep their shell alive. They deleted the login socket, the
     revoke reported success, and typing still reached the shell (J291). Without
     systemd's process groups, infraternal can't prove that every process of
     that login is gone. The owner chose "Refuse root logins there": a root
     infraternal agent on a host without systemd refuses person logins with a
     clear message until revocation can be proven there. Rootless agents and
     systemd hosts keep working. The rejected options were a root-owned cgroup
     v2 leaf per login (larger, and it needs a real openrc VM; it may come later
     if such hosts matter) and keeping `su` with a revoke that fails closed
     (the shell could live until reboot).

355. **Start fresh completes the old entry's cleanup (owner, 2026-11-06, #305):**
     when Add host's Start fresh has removed the leftovers of an earlier
     unfinished setup, which it proves before it continues, the server treats
     that as the old entry's cleanup confirmation and drops the old entry at
     once. Before this, Console showed a second offline "pending cleanup" host
     with the same name forever, because the abandoned setup's infraternal
     agent never confirms. The owner chose "Drop it when Start fresh cleaned
     up". Entries whose machine was never cleaned keep showing as pending. The
     rejected options were a Forget button and leaving the entry as it was.
     **Widened the same day (owner):** an add whose own check proves that the
     account has no infraternal install at all also counts as that proof
     ("Yes, no install = proof"), so an already-clean machine such as `code`
     does not keep a stale pending twin. It drops only the same person's own
     unfinished or cleanup-pending entries for that machine and account; other
     people's entries, other accounts and finished hosts are never touched.

356. **A revoke shows the access a person left behind (owner, 2026-11-06,
     #355; extends D353):** a person with a shell on a host account can
     leave their own way back in, such as an SSH key in
     `~/.ssh/authorized_keys`, a crontab entry or a systemd user unit, and a
     revoke did not touch those files (J295). The owner chose "Warn and show
     what changed": when access is granted, infraternal records a fingerprint
     of the account's access files (authorized_keys, crontab, systemd user
     units). On revoke it compares them, and if anything changed since the
     grant, it tells the person revoking exactly which files and lines are
     new, so they can remove them. It never edits those files itself. The
     rejected options were restoring the files automatically (this can undo
     legitimate changes by the host owner or others) and documenting the
     limit only.

357. **A terminal window closes when its shell exits (owner, 2026-11-06,
     #393; narrows D178):** typing `exit` or pressing Ctrl-D closes the
     window, like closing a terminal tab, whatever the exit status. Before,
     only status 0 closed it, so `exit` after a Ctrl-C (status 130) left
     the window open. The owner chose "Close whenever the shell exits".
     D178's kept final screen ("Session ended · Exit N" with New shell)
     now applies only when the shell was killed by a signal or crashed, or
     the host or infraternal agent went away. The rejected options were
     closing only on status 0 and a Settings choice.

358. **"Not saved" waits a second before it shows (owner, 2026-11-06, #395;
     amends D312):** the "Not saved — keep this tab open" notice used to
     appear the moment any canvas edit was waiting, so it flashed on almost
     every move or resize. The owner chose "Wait ~1 s before showing": it
     appears only if an edit is still unsaved after about one second, so it
     reports real trouble (a slow or lost connection), never a normal edit.
     It still stays until every waiting edit is saved. The rejected option
     was showing it at once (D312 as it was).
     *Pointer (2026-12-01, #691):* D418 supersedes D312's canvas layout model
     that this decision amended.

359. **Root SSH may take over another server's install (owner, 2026-11-06,
     #394; amends D337):** a machine can hold a finished install whose
     server is gone (for example the retired monitor01 server), and D337's
     "prove the old server is mine" can't be met then. The owner chose "Yes,
     root SSH is proof enough". A root-mode add that finds a finished
     install of another server offers **Take over**. The person must
     confirm, and the confirmation names the old install's id. Infraternal
     sets the old install aside, installs fresh, puts the old one back if
     anything fails, and deletes it only after the new install has
     committed. Root SSH can already delete those files by hand, so this
     adds no power. Rootless adds of another account's install still
     refuse. The rejected options were keeping D337 strict (a by-hand
     uninstall when the old server is gone) and never offering a button.

360. **A revoke report names what it checked, never "unchanged" (owner,
     2026-11-07, #355; refines D356):** J334's review showed that a report
     could say "unchanged" when access was left behind: a folder with more
     than 1,024 entries was skipped, and systemd and bash read places the
     scan did not cover. No scan can prove nothing was left. The owner chose
     "Say what was checked": when the scan finds nothing, the report says
     what it watched and since when, for example "No changes found in the
     214 places we watch (SSH keys, cron, user services, shell startup
     files) since 3 Nov, 14:02". It never uses the word "unchanged". The
     server decides that outcome itself, only when the scan was complete,
     covered every category D356 names, ran in an account that could not
     rewrite its record or the infraternal agent, and nothing of the person's
     could write afterwards. Otherwise it says "Not checked" with the reason.
     The rejected options were keeping "unchanged" for complete scans (it
     still reads as a guarantee) and listing changes only (silence can't tell
     "checked, nothing found" from "couldn't check").

361. **The nightly fuzz run follows dev (owner, 2026-11-07, #353; changes
     PROCESS §12):** the nightly fuzz runner on dev-02 was pinned to the
     commit chosen at install, and only a reinstall moved it. It stayed on a
     5 November commit, re-reported a parser bug already fixed on dev, and
     never ran the newer runner checks. The owner chose "Follow latest dev":
     before each night's run the runner fetches `dev` as the fuzz account and
     fuzzes that head, and the night fails if the fetch fails. Its token
     still only meets reviewed code, because only the orchestrator merges
     into dev. The rejected option was keeping the pin and reinstalling after
     merges, which drifts whenever a reinstall is forgotten.

362. **A sole-holder revoke stops every process of the account (owner,
     2026-11-07, #355; extends D353):** D353 stops the account's user
     services and turns linger off when the revoked person is the account's
     last holder. J343's review (#355 comment 84293) showed that a program
     started some other way (a background job, or a session over the host's
     local SSH socket) survives that, and can write a new SSH key after the
     revoke. The owner chose "Stop all its processes": when no one else holds
     the account, the revoke ends every remaining process running as that
     account, then scans. A shared account's processes are left alone, and
     its report says "Not checked: programs may still be running" with the
     list. The rejected option was only reporting the surviving programs,
     which leaves the access open until someone acts.

363. **A revoke reports, never stops, processes the system started as the
     account (owner, 2026-11-08, #355; amends D362):** D362 stops every
     process of a sole-holder account. J357's review (#355 comment 85537)
     showed a process that the system started as that account, outside its
     login sessions and user services (a cron job, or a system service that
     runs as that user), survives the session teardown. The owner chose
     "Report system-started ones": the revoke stops everything in the
     person's own sessions and user services, and lists any process the
     system started as the account under "Not checked: programs may still
     be running", never killing it, so a real service that shares the
     account keeps running. The rejected option was stopping those too,
     which can take down a service such as a database user's.

364. **"No changes found" names the root checks it ran (owner, 2026-11-08,
     #355; refines D360):** each review of the revoke report found another
     route to root that the privilege check did not know (sudo, then docker,
     then polkit). An unknown route would still read as clean. The owner
     chose "Name the checks": the "No changes found" sentence also says
     which root checks ran, for example "They had no root access through
     sudo, doas, polkit or admin groups", built from the checks the code
     actually performed. The rejected option was keeping the sentence short,
     which implies unknown routes were covered.

365. **Every text colour reaches 4.5:1 in every theme (owner, 2026-11-08,
     #323; amends D80):** J364's review of the themes work found the
     secondary text colour (placeholders, session labels, hints) at about
     3.0:1 in Ink and Paper and under 4.5:1 in all 28 schemes, and accent
     and ok text under 4.5:1 in some. D80's audit allowed that, while TASTE
     section 2 asks 4.5:1 for text. The owner chose "4.5:1 for all text":
     every colour used for text, including secondary, accent and
     ok/warn/danger on their surfaces, reaches 4.5:1 in every scheme, ink
     and paper, and the contrast gate enforces it; schemes are adjusted to
     pass. The rejected options were 3:1 for secondary text and keeping D80
     as written.
     - *Later (owner, 2026-11-21, #557):* this rule covers glass too, as D380 and the code cite it: text on a glass surface (frosted cards, popovers, menus) reaches 4.5:1 against whatever is behind it, and glass that cannot reach it at up to 80% opacity turns into the theme's solid card (#448).
366. **The interface font follows the account (owner, 2026-11-08, #400):**
     theme, terminal font and transparency follow the account across
     devices (D352). The owner chose "Follow the account" for the interface
     font too, over keeping it per device.
     - **Amendment (owner, 2026-12-10, #323):** picking an appearance preset
       sets all four fonts (interface, headings, numbers, terminal). Each
       font can still be changed afterwards, and the choice still follows
       the account. UI size is not part of a preset, so it sits above the
       presets on the Appearance page.

367. **The revoke report ships with a coverage caveat (owner, 2026-11-08,
     #355; refines D360 and D364):** six review rounds each found another
     route a revoked person could keep root or write later that the scan
     did not see. The owner chose "Fix cheap gaps, ship with caveat": the
     scan adds the remaining polkit rule folders and the system timers and
     /etc/cron.d lines that run as the account; any root-run job whose
     script or unit the account can modify makes the report "Not checked"
     (fail closed); and the "No changes found" sentence ends with "Access
     outside these checks isn't covered." After one more review the stack
     merges, and the remaining routes are tracked in an issue. The rejected
     options were reviewing until a round finds nothing (every round so far
     found something) and shipping with the known gaps.

368. **Take over closes the old install's open terminals after confirmation
     (owner, 2026-11-08, refines D359):** minipc01 kept an install from an
     earlier server with one idle root shell open since 17 Oct. That server
     is gone, so nothing could close the terminal, and Take over was refused
     as "busy" with no way forward. The owner chose "Offer to close them":
     when the only things using a finished install are its own terminal
     sessions, Take over is offered and its confirmation lists each open
     terminal (account, program, opened since); confirming closes them and
     then takes over. Nothing closes without that confirmation. Rejected:
     closing idle terminals without asking, and keeping the refusal with
     instructions for closing them by hand. minipc01 is kept as it is so the
     fix is proven on the real machine.

369. **Forget a host stuck as "retired, unreachable" (owner, 2026-11-08,
     J249 P3-3):** a host removed while offline whose certificate expires
     before it reconnects can never receive its cleanup, so it stayed listed
     forever. The owner chose "\"Forget\" action": an owner-only Forget on
     the row removes it from the list, and its audit record stays. Rejected:
     hiding it automatically once its certificate expires, and listing it
     forever.

370. **Scoped join keys, the #340 design questions (owner grill,
     2026-11-08; refines D342, D343, D311, D337):** answered inline, all as
     recommended unless marked.
     - Scope `hosts:join`. A join key may also hold read scopes, never
       write. The owner first asked: "so in this case if a machine joins with
       join only, how do they get perms to reach other hosts?" (answer: a
       key's scopes are API permissions; a joined machine reaches what the
       tags the key assigns are granted).
     - Owner of a key-joined machine: the creator in community, any person
       in EE, or "Shared (nobody)" with at least one tag; the owner field
       still records who added it.
     - Use limit: one-time, at most N machines, or unlimited.
     - Install mode is a per-key choice of system, user or both; both on
       by default.
     - A tag deleted before a join refuses the join and names the tag.
     - Ephemeral machines are removed after 1 h offline by default
       (choices 10 min, 1 h, 24 h, 7 d); a server restart gives every
       machine a full window again.
     - The secret is never returned to an AI agent: over MCP it shows only
       on the approval page after the tap; the local CLI writes it to a
       0600 file and returns the path.
     - "Never expires" keys get a separate inactivity setting (owner's
       choice; the recommendation was no inactivity end plus a 90-day
       reminder).
     - New keys use an `ifk_` prefix with a checksum; existing keys keep
       working.
     - A key file readable by others warns; a world-writable one is
       refused.
     - A one-time key is spent when its receipt is issued; a retry with the
       same machine key gets the same receipt, and an expired unredeemed
       receipt gives the use back.
     - A key join takes over another server's broken install automatically,
       following D337 (owner's choice; the recommendation was only with
       `--take-over`).
     - Rate limits: per key a burst of 10, then 1 every 6 s; per network 4x
       the approval caps (20 per address or /64, 128 per /24 or /48, per
       minute).
     - The server stores each key's networks (IPv4 /24, IPv6 /48) with
       first and last seen for 30 days. The owner asked first: "this needs
       a bit more refining? what would knowing the network do here and how
       would the warning look?" Joins are reported as one Inbox item per key
       every 10 minutes, highlighted when the key is used from a network it
       has not used before, naming that network and the key's usual ones.
     - The keys list has fixed groups (Join keys, Sign-in keys, Ended
       collapsed) and one filter field that turns words into chips.
     - Removing every machine a key joined runs in the 15-minute admin
       window, with the exact list in the confirmation.
     - Keys never change after creation for now: create a new one and
       revoke the old.
     - Key-joined machines reach by default only what their tags are
       granted; a per-key "Can reach: everything / only what its tags
       allow" can widen it.
     - No per-key source-network limit now; an "Only from" list may come as
       a later slice.
     - **Amendment (owner, 2026-12-05, #763, D449):** a join-key use is
       never given back, also when a machine joined but never finished
       setting up; this replaces "an expired unredeemed receipt gives the
       use back" above. Reason: with D449 every machine recounts the uses
       from the signed roster history, and a given-back use cannot be
       checked by anyone but the server. A later join-UI slice (with its own
       UI grill) shows an Inbox item "joined with key X but never came
       online" with one-tap Remove. Owner: "agreed".

371. **Scopes for every area, an admin scope, and approval links over MCP
     (owner, 2026-11-08; extends D333, D339):** the owner asked: "can't i
     give my agent an admin key and have it manage everything in
     infraternal for me without passkey taps? i am genuinely asking. yes we
     should block imopratnt actions behind it but over mcp, we should
     provide a way for the agent to get approval links from the server and
     send them to me (the user)." Keys had only hosts, sessions, status and
     terminal scopes. Decided: read and write scopes for every area
     (settings, people, access rules, tags, mesh, keys) plus `admin`,
     meaning all of them. Inside its scopes a key acts with no tap (D333).
     Every action on D333's tap-each-time list, requested over MCP, answers
     "approval needed" with a link the AI agent passes to the person, as
     D339 does for root installs. `keys:write` revokes keys without a tap
     and requests new ones only through an approval link. Rejected: one
     `admin` scope on top of today's six.
     - **Amendment (owner, 2026-12-05, #763, D449):** revoking a join key
       takes one passkey tap, because the revocation is signed into the
       roster (a RevokeSetupPolicy) so that neither the keeper nor any
       machine accepts the policy afterwards. Without it, a compromised
       server could still admit machines with a "revoked" key, which
       D449 forbids. Other key revocations stay tap-free.

372. **UI consistency answers (owner grill, 2026-11-08, #345):** the
     owner chose "Merge fixes, ask the 10": the 114 accidental fixes on
     `ui-consistency-j195-deferred` merge after a fresh capture check, and
     the audit's open questions were answered inline, all as recommended.
     - One type system: every text reads the sign-in-derived roles, and
       ~~the phone size is set once (body 15 px, labels 13 px on phones).~~
       - *Amended (owner, 2026-12-01, #691):* phone web sizes follow D174's
         2026-12-01 supersession ("agreed" to `docs/design/design-foundations.md`
         Q1): body 17 px, labels 15 px, captions 13 px.
     - Radii: add an extra-small step (0.375 rem); nested corners stay
       computed from their parent; other one-offs round to the nearest step.
     - TASTE's grid becomes "4 px with 2 px half steps"; 3 and 5 px values
       round.
     - Controls and settings rows share one height token (32 px desktop);
       list rows (28 px) and pills (38 px) stay.
       - *Pointer (owner, 2026-12-01, #691):* see D417 for row heights
         (one-line rows 32 px, two-line rows 44 px).
     - A 14 px small-icon token; hard-coded 16 px icons read the icon token,
       so they grow on touch.
     - Three durations: 120 ms press, 180 ms popover, 240 ms panel (keyboard
       opens stay instant, #427).
     - The docs pages follow the app's root size and roles.
     - One title role at 22 px for every large title.
     Engineering items the orchestrator decided as in-scope: a six-step
     layer scale for z-index (content, chrome, sidebar, overlay, toast,
     tooltip) with captures of every overlay pair, and one exported
     `EASE_OUT` curve for Web Animations calls.

373. **Morning answers (owner, 2026-11-09):** answered inline, all as
     recommended.
     - Phone rows: palette result rows and sidebar names use the ~~15 px~~
       body size on phones; only true labels (eyebrows, captions, field labels)
       are ~~13 px~~. TASTE's "phone text 15-16 px or larger" stays (refines
       D372).
       - *Amended (owner, 2026-12-01, #691):* phone web sizes follow D174's
         2026-12-01 supersession ("agreed" to `docs/design/design-foundations.md`
         Q1): body 17 px (including palette result rows and sidebar names),
         labels 15 px, captions 13 px.
     - Programs copying to the clipboard (OSC 52, #440): copies from the
       terminal in use land automatically with a "Copied from the terminal"
       notice, and Settings gets "Programs can copy to your clipboard", on
       by default. Other windows offer a Copy button instead. Rejected:
       always asking; no switch.
     - Browser tests: the full browser suite runs nightly on dev, like the
       nightly fuzz (D361), opening an issue per new failure; job gates stay
       fast. Rejected: the suite in every job's gate; leaving it as is.
     - Scrollback copy (#426): ship the wrap guess now; later add a small
       wrap-flag export for history rows to our pinned terminal-engine
       build so history copies are exact. Rejected: holding text selection
       for the engine change; no smart wrap in history.

374. **#341 answers, round 1 (owner, 2026-11-09):**
     - **Sideways swipe on touch (A17; amends D159, D177, D275, D329):** the
       owner: "content first but I don't scrolls should overflow to the
       canvas once there's nothing to scroll in the content. canvas
       scrolling has to be intentional: two fingers on mobile, on desktop
       swipes wtih magic mouse/magic trackpad or optoin + scroll for regular
       people? the option modifier is open because i don't know which ones
       are stolen/hijacked by the browser." So a one-finger swipe scrolls
       the content under it and never passes to the canvas, even at its
       end. Moving the canvas is a deliberate gesture: two fingers on touch;
       on desktop, trackpad or Magic Mouse swipes, and for ordinary mice a
       modifier plus scroll. Which modifier is chosen after measuring which
       ones browsers already use.
     - **Community edition (A14):** one person, signing in with a passkey
       or their own identity provider. Inviting others, extra users and
       local groups are EE. Supersedes the multi-user parts of D30, D154
       and D187 for Community.
       *Amended 2026-11-29 by the owner (#643):* Community has 6 users (D32),
       and users 2 to 6 get in through basic invites in Community. This replaces
       "one person" and makes basic invites a Community feature; local groups
       stay in Enterprise (D31, D334).
     - **Proxy engine (A15; closes D316's open choice):** Traefik is the
       proxy engine, run as a managed sidecar in its own cgroup (D320,
       D336). D7 notes that some components (Traefik, OpenBao) run as
       managed child processes. Rejected: a measurement round first; an
       embedded engine.
     - **New fonts:** the owner asked to add Ioskeley Mono
       (github.com/ahatem/IoskeleyMono) and Obel Mono
       (typographic.systems/obel-mono) to the app's font choices, licences
       permitting.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas with a conventional
     app shell; the canvas scrolling part of A17 above is superseded.

375. **#341 answers, round 2, and 120 Hz latency targets (owner,
     2026-11-09; rewrites D41's budgets):**
     - **Latency targets at 120 Hz (A9).** The owner: "please aim for 120hz,
       not 60hz.. much like superlogical's rex, in our terminal too
       everything remote should feel local. I want the numbers recrunched
       against 120hz and i want a table of targets". One frame is 8.3 ms.

       | Measure | Target (p99) |
       |---|---|
       | Key to letter on screen, prediction on | 8.3 ms (1 frame) |
       | Server's real echo | round trip + 16.7 ms (2 frames) |
       | A flooding terminal's effect on typing | at most +8.3 ms |
       | Our own overhead, no network | 8.3 ms; 5 ms stretch aim |
       | Reconnect: last screen back | 8.3 ms, from the device's copy |
       | Reconnect: typable, resumed link | 1 round trip + 50 ms |
       | Reconnect: typable, after a network change | 4 round trips + 50 ms (D267) |
       | Rendering under 10 MB/s output | 120 fps sustained |
       | First paint, mid-range phone | under 1 s |
       | Idle infraternal agent | under 15 MB RSS |

       Every target is reported on each run. Owner chose "Adopt; overhead
       gate at today's baseline": the 8.3 ms own-overhead target becomes a
       merge gate once reached; until then no change may be worse than the
       current baseline (about 25 ms, D296). PROCESS.md's "RTT x 2 + 300 ms"
       is replaced by these rows.
     - **API-key lifetime (A1):** every key has an approved hard end
       (default 24 h) and an idle limit; a "never expires" key has no hard
       end and keeps only its own idle setting (D370). D311's "permanent
       keys rejected" is superseded.
     - **Sign-in (A2):** the owner: "Continue with: → Passkey → OIDC". Sign-in
       is usernameless with two choices, passkey or the person's own
       identity provider; the username is asked only at setup. Amends D230
       and D239.
     - **Taps (A4):** saving access rules (D209) and downgrading a root
       install (D274) both work inside the 15-minute admin window (D333).
     - **Mesh SSH (A5):** stays off until its security review (D344); the
       automatic switch-on of D197 and D289 waits for it.
     - **Idle sessions (A8):** never ended automatically by default (D178);
       a per-host idle limit is optional. D56 is superseded.
     - **Scale (A10):** budgets are sized for D170's 200 sessions; D124's 500
       sessions and 50 desktops are stress-test headroom that must work.
     - **Backup key (A11):** backups are encrypted with the key derived from
       the owner's recovery words (D147). Rejected: D186's per-admin key.
     - **Log retention (A12):** the owner: "30 days for the community
       editino default and non-configurable, 90 days + configurable for EE".
     - **Mesh membership (A13):** never expires, except a machine offline
       over 90 days needs passkey re-approval (D237) and ephemeral machines
       are removed after their offline time (D370). D166 amended.
     - **Solid material (A16):** overlays are never opaque, except when the
       person chooses Solid. D160 amended.
     - **Amendment (owner, 2026-11-21, #569, #573; J1079's audit and J1090):**
       the owner answered "agreed" to two changes.
       1. **Row 1 is reworded.** "Key to letter on screen, prediction on:
          8.3 ms p99" becomes "our own work at most 4 ms p99, and the letter
          appears in the first frame after the key". On a real 120 Hz panel
          the wait for the next frame is uniform between 0 and 8.3 ms before
          any work, so the old row could not be met; it passed in the profile
          only because vsync was off. The row now measures our work and the
          frame the letter lands in, with vsync on (the 60 Hz run gates; the
          unthrottled run is shown beside it).
       2. **Two first-paint rows on real phone networks.** "First paint,
          mid-range phone" stays. Beside it the report adds first paint on 4G
          (9 Mbps, 170 ms) and on fast 3G, each for "sign-in visible" and
          "terminal connected", on a cold cache with the CPU slowed 4x. They
          are reported now and become gates once the first-paint fixes of
          J1069 and J1100 land (#573).
       No other target changes. The rows that measure real overlapping typing
       into a real shell (#569 finding 2) run beside the old rows and are
       reported until they are stable; the old rows keep gating.
     - **Second burst: an eleventh gated row (owner, 2026-11-21, #569;
       amends the table above).** Output that arrives right behind a
       previous burst (a key's echo followed by its prompt redraw) is drawn
       by the same frame, never the next one: **0 extra frames, p99**,
       measured by `test/second-burst.spec.ts`. The owner, as relayed by the
       orchestrator: "make 'second-burst extra frames = 0' a gated D375
       row". Why: the terminal parsed one write at a time and started the
       next only after the previous one was painted, which put the second
       burst one frame (8.3 ms at 120 Hz) late; measured on the perf VM that
       was 52% of such second bursts, and 0% after the fix. The row counts
       frames, not milliseconds, so it is valid on the unthrottled run that
       gates and on the 60 Hz run beside it. It gates from its first run.

376. **Upgrading a host to root, design round (owner, 2026-11-09, #399;
     completes D274's round):**
     - **Open terminals keep running.** The root infraternal agent adopts
       the person's running terminal sessions during the upgrade; if one
       can't be adopted it stays reachable as before and the person is told.
     - **Failure puts the host back as it was.** The user-level infraternal
       agent keeps running until the root one has taken over; any failure
       removes the half-installed root service, with a message and an Inbox
       entry. The owner added: "please make sure that nothing runs as root
       that it does not need. least privilege principle. also most people
       wouldn't want the default user to be root so we need both: a way to
       switch users in the UI on the same machine, preferred user per
       machine (default being the user's infraternal username, we need to
       hint in the sign up flow that teh user should ideally pick a username
       that they use on their machines)".
       - Least privilege: only the parts that need root run as root; terminals
         and everything person-facing run as the person (D229, D270).
       - Terminals open as the person's preferred account on each machine,
         which defaults to their infraternal username; the UI lets them
         switch the account on the same machine.
       - Sign-up hints that the username should ideally match the one they
         use on their machines.
     - **Wrong password: 2 tries, then wait,** staying under the common
       3-try account lockout; the message names the method used (sudo, doas
       or su).
     - **Who and where:** only admins of that host see "Full access". It is
       offered in the host's Access level line (machine popover, the
       approved D286 mockup) and in search; Add host offers it when root is
       detected. Downgrading stays as D274 says.

377. **Canvas scrolling, round 2 (owner, 2026-11-09, #444; completes D374
     A17):** The owner chose these after J426's review found that Shift+wheel
     is how mouse users scroll sideways on Windows and Linux, and that Firefox
     maps Alt+wheel to Back/Forward on every OS.
     - **The canvas modifier is Option/Alt on every OS** ("Option/Alt
       everywhere"). Modifier + wheel moves the canvas from anywhere, and
       Shift + wheel scrolls content sideways again. If Firefox's Alt+wheel
       history action can't be cancelled, Firefox falls back to Shift + wheel,
       but only where the content under the pointer can't scroll sideways.
     - **A vertical scroll stops at the end of a page** ("Stop at the end").
       It no longer steps to the neighbouring window, which replaces D275's
       vertical column step. Getting to the next window is a deliberate move:
       a trackpad swipe that starts on bare canvas, modifier + wheel, or the
       keyboard.
     - **One finger on empty canvas still moves it on touch** ("Yes, one
       finger on empty canvas moves it"). Nothing there can scroll, so the
       drag can't be an accident. A one-finger drag that starts on a window
       only ever scrolls that window's content.
     *Pointer (2026-12-01, #691):* D418 replaces the canvas with a conventional
     app shell, superseding the canvas scrolling rules above.

378. **macOS batched UDP sends in GotaTun (owner, 2026-11-09, #260):** The
     Mac build turns on batched sends through Apple's private `sendmsg_x`.
     A runtime check falls back to one send per packet, and
     `GOTATUN_MACOS_BATCH_UDP=0` turns it off. The owner, verbatim: "don't
     worry too much about private apis, we aren't going to ship that macos
     one to the app store. so yes as long as it's faster than tailscale and
     netbird, ship it on".
     - **Condition:** it ships on only once a measurement shows GotaTun on
       macOS beating both Tailscale and NetBird on the same machines and
       links (throughput, loaded latency and CPU).
     - The Mac App Store build is out of scope, so private macOS APIs are
       acceptable in the Mac build when they are measured to help and have
       a runtime fallback.

379. **The server database moves from sqlx to rusqlite (owner, 2026-11-09,
     #473):** rusqlite 0.41 with one writer thread and reader threads, and our
     own migration runner that keeps the existing `_sqlx_migrations` history.
     The owner answered "agreed" to that recommendation, and added: "ask
     calternal which sql driver it's using since it's a rust project too and
     ask it to switch to russql too if it's using sqlx".
     - **Why (J438, #473 comment 88933):**
       - It is the only route that fixes RUSTSEC-2026-0459 today.
       - It was faster on every hot query measured (median 25–78% lower).
       - Session p99 at 64 tasks drops from 13.1 to 3.9 ms.
       - The binary is 363 KiB smaller and cold compiles are about 35% faster.
     - **How:** in reviewed slices: the pool and the migration runner, then the
       hot paths, then the rest, then the plugin API. Each slice is measured
       against sqlx and checked on a copy of production's data. The
       time-limited RUSTSEC exception in deny.toml stays until the port lands.

380. **Selected text and confirmation cards (owner, 2026-11-09, #426, #391):**
     - **Selected text adapts in every theme.** Dark themes already switch to
       white (nord: its background colour) when their own text colour can't
       reach 4.5:1 on the selection. Light themes now follow the same rule
       and switch to a dark colour when theirs can't. The owner, verbatim:
       "yes i think apple's liquid glass adapts somewhat like this".
     - **Confirmation cards follow the floating-card design.** They are
       translucent glass like every other floating card, no longer opaque
       (this reverses #391's opaque confirm cards). Readability comes from
       the shared glass contrast guarantee (D365, #448). The owner,
       verbatim: "make them follow the same design".

381. **Typing during a flood, and GotaTun's bar (owner, 2026-11-10, #477, #260):**
     - **A key typed during a flood wins.** When output is waiting for
       flow-control credit and a key arrives for the same session, the relay
       drops the queued bulk output and sends a screen repaint from a small
       reserved credit budget, so the echo shows within about one frame
       (D375's 8.3 ms target). Output the flood produced just before the key
       is skipped on screen, as the 250 ms starvation path already does, and
       stays in the host's scrollback. Flood throughput is unchanged.
       Rejected: holding back credit so the echo never queues (about 25%
       slower floods); a bigger browser window (longer queues on slow links,
       and it still misses the target); limiting D375 to other sessions. The
       owner chose "Key wins: repaint" in a grill question. This is
       relay flow-control code and gets the strictest review.
     - **GotaTun's bar (amends D378).** The owner, verbatim: "yes please,
       faster than tailscale and netbird on both linux/mac. our protocol must
       do 10 Gbit/s at the least latency possible consuming as little memory
       and cpu as possible to keep optimising and better yet, checkpoint and
       keep shipping." And: "also pleaes simulate bufferbloat as that's a
       problem with lots of home connections". Mac batching ships once it is
       faster on both Linux and macOS. Each verified gain ships as a pin bump.
       Reports give Gbit/s per core alongside totals, and the test matrix
       gains a bufferbloat profile (a shaped bottleneck with a deep queue).

382. **Revoke report, reconnect budget, D380 build, 10G testbed (owner, 2026-11-10, #355, #478, #260):**
     - **Console power actions don't count as admin powers.** The revoke
       report (D367) ignores exactly the 12 polkit login1 actions that stock
       Linux grants an active local console session: reboot, power-off,
       suspend, hibernate, their -multiple-sessions variants, and the four
       set-reboot-* ids. None of them writes files or runs commands. Every
       other grant still counts, such as Alma's tuned, NetworkManager and
       fwupd grants. It ships only after a security review signs off. The
       owner chose "Ignore the 12" in a grill question.
     - **The reconnect budget covers the first echo, behind real TLS.**
       D375's reconnect row measures until the session resumes, plus one
       round trip for the first typed key's echo, and the gate runs behind
       real TLS, so it matches what a user sees. D267's 4 round trips stop
       at the resume. Rejected for now: sending keys typed during the outage
       along with the resume (it touches auth and input ordering). The owner
       chose "Resume + 1 RTT, real TLS".
     - **D380 gets built now**, with production-build screenshots of every
       theme and each confirmation card on the issue for review.
     - **GotaTun's 10 Gbit/s testbed is std** (the Mac Studio): two Linux VMs
       on the vmnet bridge, shaped to 10 Gbit/s, in announced windows of 20
       minutes or less. These are arm64 numbers. x86 at 10G needs real
       hardware.

383. **Clipboard from programs, phone text sizes, permanent API keys (owner, 2026-11-10, #440, #345, #341):**
     - **Programs can copy to the clipboard (OSC 52).** A remote program's
       copy request writes the clipboard automatically and shows a visible
       "Copied from the terminal" notice. If the browser refuses, a Copy
       button appears for 15 s. A Settings switch, "Programs can copy to your
       clipboard", is on by default and is stored per account so it follows
       the person. Rejected: asking every time, and having no switch. The
       owner chose "Auto + notice + switch".
     - **Phone rows stay 15 px (amends D372).** On phones, palette results
       and sidebar rows use body size (15 px). Only true labels, such as
       section headings and tags, use the 13 px label size. TASTE row 46
       ("phone text 15-16 px or larger") stands. The owner chose "Rows 15 px,
       labels 13".
     - **API keys have two dates, and both can be "forever" (amends D375 A1).**
       The owner, verbatim: "keys have two dates: expiry and inactivity dates,
       both can be set to forever for truly permanent keys." Each key has a
       hard expiry and an inactivity limit. Either can be set to forever, and
       a key with both set to forever is truly permanent.
     - **Sign-in stays usernameless** (re-confirmed; already D375 A2).

384. **Mesh access rules are enforced in userspace; the kernel firewall becomes an optional guard (owner, 2026-11-10, #483, #265; extends D340, amends D216):**
     - **Why:** a missing `/usr/sbin/nft` stopped the production mesh without
       a word. Prod's nft lives in a Nix store path (#483).
     - **Access rules move into GotaTun's packet path on Linux, as D340
       already planned for the Mac.** That gives one implementation for both
       platforms. A GotaTun node enforces per-peer grants (D164) with no
       firewall tool installed.
     - **The kernel table is an optional extra guard.** It covers what only
       the kernel can see: mesh addresses arriving on a non-mesh interface
       (anti-spoofing), forwarding into or out of the mesh, and the public
       80/443 gate. It is installed whenever nft or iptables-nft is found at a
       fixed, root-owned path, including Nix-provided ones, and never through
       a PATH search. Without it the mesh still runs, and `mesh status` and the
       UI say plainly which protection is missing.
     - **Still needs the kernel firewall:** the kernel-WireGuard opt-out
       (D346), whose packets bypass userspace, and future routing features
       such as exit nodes and subnet routers (forwarding and NAT). Mesh SSH's
       port-22 redirect moves into userspace with the rules.
     - **Research behind it:** Tailscale enforces its rules inside its own
       process, and its netfilter rules are optional (netfilter-mode off).
       NetBird prefers kernel rules and falls back to a userspace filter.
     - **The owner chose "Userspace rules + optional kernel guard",** and
       noted that nftables/iptables machinery will eventually be needed for
       reverse-proxy work. Rejected: requiring the kernel guard to start, and
       userspace only.
     - **Every per-packet cost is measured** against the current GotaTun
       numbers before it ships.

385. **Remove host placement, machine pill tabs, phone confirmation inset (owner, 2026-11-10, #486):**
     - **Remove host lives in two places:** a sidebar button plus a swipe
       action on the machine row, and the end of the connection tab in the
       machine pill. In the pill it is inline: the foot of the tab turns into
       the question, with Keep and a red Remove. The row says what happens:
       "Revokes its access, then uninstalls the infraternal agent from it."
     - **The machine pill has two tabs: machine details and connection
       details.** All connection, link and mesh details collapse into the one
       connection tab. The owner, verbatim: "basically all the connection
       detail stuff shoudl be in the same tab, I don't know if all the
       connection and mesh details can be collapsed to one tab (basically one
       tab machine details and one tab connectino details)" and "the remove
       host button can be at the end of that mesh/connection tab with the
       style inline".
     - **On phones, the glass confirmation card is inset** from the screen
       edges like the other floating cards, not edge to edge. The owner chose
       "Inset it".

386. **The app owns every infraternal_* firewall table, and hosts are never changed by hand (owner, 2026-11-11, #483, #489):**
     - **Context:** prod's host input table `inet infraternal_host` and its
       loader `infraternal-firewall.service` were written by a job on
       2026-11-01 (#274). They were never updated for the mesh, so they drop
       mesh traffic (soak finding F5).
     - **The owner, verbatim:** "i think better yet the app itself should
       recognize all infraternal tables/chains as its own and modify them as it
       sees fit. you doing anything manully over ssh will be cheating."
     - **Decision:** infraternal treats every nftables table and chain named
       `infraternal_*` as its own. It creates, updates and removes them, the
       host input policy included, from its own configuration. Enabling mesh
       (D384) brings in the input it needs, such as traffic on `infraternal0`
       and the mesh UDP port (10254 by default; see D391), with grants still enforced by the
       mesh filter.
     - **Fixes are proven in the product, not by hand:** a fix to a host's
       network state ships as product behaviour and is proven on a
       prod-shaped server (mesh-staging). It is never applied by hand over SSH.
       The manual /usr/sbin/nft link applied to prod on 2026-11-10 (#483) is
       replaced by the product's own nft discovery (D384) at the next deploy.
     - **Ownership stays narrow:** tables not named `infraternal_*` are never
       touched.

387. **App-window controls mockup approved (owner, 2026-11-11, #146; extends D342, D343, D350, D351):**
     - **Context:** J209 drew the app-window controls in the mockup
       "App-window controls and phone toolbar" (#146 comment 78545) and left
       seven calls for the owner. The owner chose the recommended option on
       each.
     - **Popovers over a streamed picture:** over an app-window picture only,
       popover glass gets a minimum opacity so text stays crisp. Elsewhere it
       keeps the normal material.
     - **The ⋯ menu:** Screenshot, View only, Settings, then a hairline, then
       "Close window on the machine" last (it confirms).
     - **Phone bar:** two rows. Row 1 is the machine pill + Full screen +
       Close. Row 2 is the keys (terminal keys, or Send keys for an app
       window). On a phone the pill shows the app's icon, not its name.
     - **Gear wording:** "1:1" = the Mac's window follows this window; "Fit"
       = the Mac's window keeps its size, scaled. "Reconnect" is a button in
       the gear and a "Reconnect by itself" switch in Settings.
     - **Numbered windows:** when titles repeat, the number shows in the
       picker row and in the window's pill ("Today 1").
     - **Send keys glyphs:** Mac symbols (⌘ ⌥ ⌃ ⇧) on every keyboard, because
       the keys go to the Mac.
     - **Phone popovers** (gear, window picker): inset from the screen edges
       and open below the pill, never covering it, as D385's confirmation
       card does.
     - *Amended by D440.*
     - *Amended by D447.*

388. **Website and docs (owner, 2026-11-11, #339; amends D44, D220, D317, D325):**
     - **Context:** J184's grill on #339. infraternal.com served nothing yet;
       the only public docs were ssh.kayg.org/docs, built by our own renderer
       (`docs-build.ts`), not the Starlight/SvelteKit pair D44 named.
     - **Pages (amends D220):** "one proper landing page + /docs + /changelog
       + /releases", plus `/install` "for app/server download links".
     - **Pitch:** not a terminal. The owner, verbatim: "we are not a
       'self-hosted terminal' - we are an 'Infrastructure platform you
       fully own'" (the owner's inner double quotes shown as single quotes). The headline is "Infrastructure you fully own". The
       landing page claims only what is built (D45), and the scope ahead
       (app windows, logs, containers, Proxmox, Kubernetes) waits until it
       works.
     - **Generator (amends D44):** our own renderer builds the docs and the
       site. The owner, verbatim: "if we keep our renderer then we need to
       make it really readable!"
     - **Look:** the app's tokens, font and capsule top bar, tuned for
       reading (comfortable line length and size, clear headings, contents
       on wide screens). Mockup first; screenshots at 1440, 393 and 375,
       light and dark.
     - **Audiences (amends D317):** "/docs/user /docs/admin /docs/dev".
     - **Media (carries out D325):** git holds only a hash lock
       (`media.lock`). The files live in an R2 bucket named by their SHA-256.
       Nothing goes on Forgejo. The owner, verbatim: "I don't wanna store
       images on fj becuase we self-host it and we will likely need a lot of
       storage for images and videos".
     - **Freshness:** figures are recaptured at release time only.
     - **Detached? (closes D317's open item):** no. The docs text ships in
       the app, and media is fetched on demand.
     - **Versions:** the public /docs shows the newest; each server shows
       its own; at the first release add /docs/latest and /docs/v<N>/ for
       supported versions. "?" help links use the server's own address.
     - **Search:** "cmd + k should match everything!" The ⌘K index covers
       page text as well as titles and headings, in the app and on the
       standalone pages. No third-party service (D46).
     - **Deploy:** straight to infraternal.com, no preview address. CI runs
       on github.com and deploys to Cloudflare, "so it doesn't depend on our
       infra". The Cloudflare token is scoped to the Pages project and the
       media bucket, and lives only in that CI's secrets.
     - **GitHub mirror:** `dev` and `main` are pushed to
       github.com/kaygdotorg/infraternal (public) from 2026-11-11;
       git.kayg.org stays the home of issues, merges and the gates.
     - **Licence:** the docs' text and media are AGPL-3.0-only, stated in the
       footer.

389. **Website and docs mockup choices (owner, 2026-11-11, #339; extends D388):**
     - **Context:** J514's mockup of the landing page, /install and the
       reading-tuned docs (mockups index item "Website and docs (#339)").
     - **Font:** mono everywhere. Docs body and landing copy keep the app's
       Maple Mono, like the app. A sans body face was offered and declined.
     - **Install step:** a one-line installer on the landing page
       (`curl … | sh`). The installer itself verifies the build's signature
       (D184) before installing anything.
     - **Landing card:** "Your account" (passkey sign-in, recovery words,
       signed-in devices, one terminal on several devices). It becomes
       "Access and sharing" when those ship (D45).
     - **Code blocks:** click to copy with "Copied" in place, and a faint
       "Click to copy" hint on hover (desktop). No copy button.
     - **Orchestrator's calls (reversible):** the ⌘K hint stays a label until
       search ships; the standalone pages keep their own small copy of the
       pill CSS instead of loading the app's full style sheet.

390. **A never-chosen theme follows the system; `+` opens "Open shell on" (owner, 2026-11-12, #500, #194; amends D352):**
     - **Theme:** an account that has never picked a theme follows each
       device's light/dark setting. The first load no longer saves the theme
       in force. Once the person picks a theme, D352 applies: the account's
       theme wins on every device. Implemented with a "theme chosen" flag.
     - **`+` with several hosts:** opens the palette filtered to "Open shell
       on …" rows, one per host. With exactly one host it opens that host
       directly.

391. **Mesh relays, disguise, candidates and the mesh port (owner, 2026-11-14, #483, #514; amends D313's order and D386's port wording, extends D316):**
     - **Context:** J536b's 18-profile NAT and censorship matrix (#483)
       left four questions, and J511b and J509 left one each. The
       orchestrator put them to the owner with recommendations; the owner
       agreed with each one ("agreed").
     - **Relay transport:** the first relay release is TLS on port 443,
       with D313's WebSocket upgrade, so UDP-blocked and TCP-only networks
       work from day one. The QUIC DATAGRAM relay (D313 Q7) follows it, for
       pairs that can use UDP. Port 443 only for now.
     - **Disguise:** WireGuard inside the TLS 443 relay is enough for the
       first release. A self-hosted relay serves on the owner's own domain,
       so no shared, well-known relay name exists to block. A cheap
       header scramble for direct WireGuard paths is the next candidate. It
       changes the GotaTun fork, so it comes back as its own question with
       measurements.
     - **Port prediction:** D313 Q4's two-week counter gate stays. The
       owner: "agreed, good prioritisation".
     - **Candidates first:** the coordinator publishes each node's
       server-reflexive address (the public address and port it sees the
       node's packets come from), plus LAN addresses for peers behind the
       same public IP. This is built now, as the first slice of D316's path
       finding. Measured in J536b's model: port-translating CGNAT 127 ms,
       double NAT 88/132 ms, same NAT without hairpin 54 ms, and rebinds
       behind filtering NATs recover in about 15 s instead of never. The
       owner: "this is awesome!"
     - **Mesh port:** 10254 is the default, not a fixed port. An explicit
       override binds exactly that port and fails if it is taken. Without
       one, an occupied default falls back to another port and keeps it.
       The app-owned firewall (D386) opens the port the node actually
       bound.
     - **"Unlock to connect":** dropped as an expectation. Updates keep the
       CA unlocked through the in-memory handoff (D217). A cold restart
       still locks it and still needs an administrator's passkey (D168),
       but only adding new hosts waits on that. Existing hosts reconnect by
       themselves, so a per-host label has nothing to mark. The restart
       toast and the locked Add host card cover it.

392. **Host firewall scope, the su path, the mesh keepalive and the mesh key's host binding (owner, 2026-11-14, #483, #399, #515, #489; extends D386, D391, D376):**
     - **Context:** the night of 2026-11-13/14, reviews of J511b (app-owned host
       firewall), D376 (root upgrade), J564 (mesh candidates) and J501b (mesh
       key persistence) left four questions. The owner agreed with each
       recommendation.
     - **Default-drop only on the server (amends D386's scope).** Only the
       server role gets the app's explicit default-drop host input policy.
       Every other joined machine gets an accept-by-default `infraternal_*`
       table that adds only what the mesh needs (`infraternal0` and the bound
       mesh UDP port), so `infraternal up` can never lock other admins out.
       The owner, verbatim: "agreed but we were planning to make things work
       even without opening ports right?" Yes: per D391, direct paths form by
       hole punching (outbound UDP opens the NAT mapping), and the TLS 443
       relay needs no inbound port. The app's own table only keeps infraternal
       from dropping its own mesh traffic on that host; it never asks anyone
       to open a router port.
     - **The su path (D376).** The password typed for elevation must not be
       readable by other processes of the same account. A private terminal
       when that is proven, otherwise refusing `su` from an account that is not
       the admin's own. Owner: "agreed".
     - **Mesh keepalive stays 25 s (D81).** Faster rebind recovery comes from
       fixing the handshake that was silently skipped (J587/J602, #515), not
       from a shorter keepalive. Owner: "don't know the context so i agree".
     - **The server's mesh key is tied to its host.** A hashed host binding
       is stored next to the key, a mismatch refuses to start, and an explicit
       command handles real host moves, so a copied or restored data directory
       cannot clone the mesh identity. Owner: "agreed".

393. **Mesh design scale, the root-upgrade wait message, deploy isolation and latest-code tooling (owner, 2026-11-14, #489, #399, #260; extends D169, D376):**
     - **Mesh design scale:** a mesh is designed for 1,000 peers and tested up
       to 4,096. Every mesh change is measured against that, for example the
       per-refresh cost J552 found (71 ms at 1,024 peers, 288 ms at 4,096).
       Owner: "agreed".
     - **While a host is being upgraded to root (D376),** opening a shell on
       it says the host is being upgraded and comes back by itself, not
       "offline or cannot reach this server". Owner: "agreed". A stale
       "uninstall" status after a rolled-back upgrade is simply fixed. The
       owner: "don't even need to ask, it's an obvious fix".
     - **Deploys never touch the live mesh identity:** the deploy's migration
       check runs as its own user with its own runtime directory, and prod
       backups leave the mesh private key out (or keep it 0600 and prune it).
       Owner: "agreed".
       - **Amended 2026-11-15 (#489):** the check stays root inside an
         isolated sandbox that cannot see the live data (its own network, an
         empty `/run`, a read-only system, the live data folders hidden),
         instead of a separate user, which would mean copying secrets to that
         user. Prod backups keep `mesh/` at 0700, 3 kept, because the mesh key
         moves into the data folder (#489). Asked about the separate user, the
         owner, verbatim: "i mean it's just a script though? not a LLM".
     - **Tooling uses the latest code:** benchmark kits, harnesses and QA
       runners live on `dev` with their own tests in the gate. Hand-copied or
       stale-branch tools are not used. The owner, verbatim: "i don't know
       why this is even a question. always use latest code."

394. **D384's userspace filter ships with its measured cost, then gets faster (owner, 2026-11-14, #265, #260; extends D384, amends PROCESS §1's 3% gate for this change only):**
     - **Context:** J593 measured the D384 userspace mesh filter on backup01
       (16 counterbalanced holds): at 8 flows, −3.59% goodput, +3.27% CPU
       per Gbit and +3.68% loaded p99 against dev, consistent in all 8
       dev-vs-head holds. That is over the 3% performance gate. The filter is
       what lets a Nix-only host like prod enforce grants without depending
       on the kernel firewall path. Memory is about 52 MB per 1,000 peers
       with flows (the 52 KiB flow table each) and 68.7 MB when every
       peer's fragment table is in use too (68,672 bytes per peer; J797,
       #265; corrected by the owner on 2026-11-16, was "about 55 MB").
     - **Decision:** the owner chose, by quoting it, "Ship D384 now, then make
       the filter's hot path faster as a measured follow-up. Grants are
       enforced everywhere, and these security fixes land."
     - **Follow-up:** a measured job optimises the filter's per-packet path
       right after the merge, using the calibrated kit (J579's pooled
       method), with the target of bringing the cost back under the 3% gate.

395. **Install paths follow each operating system's standard (owner, 2026-11-14; amends D17's paths, keeps its update rules):**
     - **Context:** a user-level server install on hd02 showed `server init --user`
       put data relative to the current directory. A survey found rootless
       paths hard-coded from `$HOME` (ignoring the XDG variables), the database
       and logs mixed into the data folder, and the macOS root agent's data
       under `/var/lib`, a Linux path. The owner, verbatim: "yeah let's just
       follow standards relative to the operating system."
     - **Linux, per user (XDG Base Directory, honouring the variables):**
       binaries and data in `$XDG_DATA_HOME/infraternal`, databases, logs and
       other state in `$XDG_STATE_HOME/infraternal`, caches in
       `$XDG_CACHE_HOME/infraternal`, sockets in `$XDG_RUNTIME_DIR/infraternal`,
       config in `$XDG_CONFIG_HOME/infraternal`.
     - **Linux, system-wide (FHS):** state in `/var/lib/infraternal` (binaries stay
       in `/var/lib/infraternal/bin`, never `/usr`, as D17 says), caches in
       `/var/cache/infraternal`, sockets in `/run/infraternal`, config in
       `/etc/infraternal`.
     - **macOS:** system data in `/Library/Application Support/infraternal`, logs in
       `/Library/Logs/infraternal`, caches in `/Library/Caches/infraternal`; per
       user the same under `~/Library/...`. LaunchDaemons and LaunchAgents stay in
       their standard folders.
     - **The command on PATH:** one link to the newest installed release,
       for agent and server alike (one binary): `~/.local/bin/infraternal` per
       user on Linux, `/usr/local/bin/infraternal` system-wide. On macOS a
       per-user install prints the PATH line to add. A link or file that
       points elsewhere is never overwritten; the install says so. Uninstall
       removes the link only if it still points at our binary.
     - **Existing installs** keep working: the old locations are read and moved
       on the next update, never broken in place.
     - **Amendment (owner, 2026-11-15, #516):** told that `server init` used
       the standard folders only for fresh installs and left existing ones
       untouched, the owner said, verbatim: "change for existing installs
       too". `server init` now moves an existing server's data folder to its
       standard location (J740; the steps are in docs/CLI.md).
396. **Deploys lock the CA until auto-update ships; no interim signed-deploy path (owner, 2026-11-14, #211, #514; amends D217's deploy rule for now, keeps D251):**
     - **Context:** `deploy.sh` replaces production by a plain stop/start, a cold start that locks the CA (D168) until an admin unlocks it with a passkey. The warm restart that keeps the CA unlocked already exists (`infraternal server … restart --binary`), but it only accepts a signed release (D184). The orchestrator asked for either (a) about 2 days to sign deploy builds through the edge release channel, which needs Cloudflare and release credentials, or (b) building the server's own auto-update first, 1.5–2.5 weeks.
     - **The owner chose (b), verbatim:** "lock on restart, build auto-update directly".
     - **Until D251's auto-update reaches production,** each orchestrator deploy is a stop/start and the owner unlocks the CA afterwards. This is accepted, not a bug.
     - **No interim signing of hand deploys.** The effort goes into finishing D251 (#211): edge publication, quiet-window handoff and rollback. Once production updates itself, D217's rule ("deploys use the in-memory handoff") applies in full again.

397. **GotaTun bounds its own queue, marking ECN first (owner, 2026-11-15, #260; serves the 2026-11-10 bufferbloat goal):**
     - **Context:** behind a TUN device the kernel's TCP Small Queues cannot
       see GotaTun's queue, so loaded flows park their whole window inside it
       (J657/J691). J711 measured a queue-delay bound (1 ms target, 10 ms
       interval) on backup01, 8 flows: on cubic, p99 22.4 → 6.16 ms (−72.5%)
       with +4.7% Gbit/s and −2.7% CPU per Gbit (kernel WireGuard 4.36 ms);
       on BBR it is neutral (8.8 → 8.9 ms).
     - **Decision:** the bound ships on by default, marking ECN-capable
       packets first and dropping only packets that cannot be marked, once
       its final run (on top of the 512-slot build) holds those numbers. The
       owner, verbatim: "agreed".

398. **The left-behind report belongs to revoking a person, not to removing a host (owner, 2026-11-21, #355; refines D356 and D367; confirmed by the owner 2026-11-22):**
     - **Context:** D356 shows what a person left behind (an SSH key, a
       cron entry, a user service, a shell startup line) when their access
       is revoked, and D360/D364/D367 fixed how it is worded. Reviews of it
       (J1005, J1013, J1051) kept finding routes the scan does not cover,
       and the report also ran on a host removal, where the host's own
       owner may simply be leaving infraternal.
     - **Host removal (default and `--retain`):** the owner, verbatim: "I
       feel like this is a grey area. what if the user is simply leaving us
       and is switching to public ssh? i don't think our cleanup should
       include anything more than deleting our app+appstates." A removal
       deletes infraternal and its state and nothing else: the host's
       infraternal agent is not asked to scan anything, the server keeps and
       reads no report, and the removal screen and `remove-host` offer none
       (`--access-report` and its route are gone). Keys and crontabs on the
       host are the person's own.
     - **Revoking one person while the host stays:** the report stays, as
       an Inbox item (D234). The owner, verbatim: "agreed! it's an inbox
       item!" It is owner-only, lists the files and lines that are new, and
       keeps the D360, D364 and D367 wording ("No changes found in the N
       places we watch ... Access outside these checks isn't covered."); a
       report that could not check says why and never reads as clean. The
       owner dismisses it; a toast says so once when it arrives while they
       have the page open.
     - **Renewal for removed hosts (#498):** moot. A removed host has no
       report to read, so nothing needs a passkey tap there.
     - **Rejected:** keeping the report on removal (a removal then reaches
       into files that are not infraternal's), and reporting only on
       `--retain` (the same files, the same objection).

399. **One host-link lease covers its attached terminals (owner, 2026-11-27,
     #562; amends D265 and D300, and replaces the 2026-11-21 rule):**
     - **Context:** J1034 measured about 41 wakeups per second in each attached terminal's shim from a 25 ms route probe. Those probes kept running when every viewer was hidden and could cut a healthy link under CPU starvation. The earlier rule paused each terminal's probe while all its viewers were hidden. That still used one lease per terminal and made host liveness depend on viewer visibility.
     - **Rule:** while at least one terminal is attached, the server sends one
       correlated probe on that host's control stream. A matching Pong confirms
       the host link for every attached terminal. The server stops probing when
       the last terminal detaches. Terminal streams have no separate liveness
       probes.
     - **Visibility:** page or window visibility does not change the host-link
       lease. The server may accept a `terminal.visibility` notice for
       compatibility, but it does not pause, resume or restart liveness.
       Browser connection visibility still pauses that browser socket's probes
       (#244, #317).
     - **Scope:** this check detects a dead host link, not a terminal that
       stops responding while its stream stays open. A terminal stream that
       ends by EOF or reset is closed on that terminal alone; it does not retire
       the host link.
     - **Link death:** D300's reply deadline and two-miss policy apply to the
       shared host link. One miss marks the link doubtful and notifies each
       attached viewer. A second consecutive miss retires the link and its
       terminal attachments reconnect normally.
     - **Unchanged:** terminal output keeps flowing and credit keeps returning
       regardless of viewer visibility. Input, replay and writer ownership
       are unchanged.

400. **Root on the server machine updates the server without a passkey; other devices keep the passkey (owner, 2026-11-22, #211; refines D251 and the S5 owner controls, keeps D168 and D217):**
     - **Context:** the owner decided that production stops being deployed with `deploy.sh`: each green dev build is published as a signed edge release, and production is updated from the CLI (later the S5 GUI) by the owner or the orchestrator. The update actions (`release.update.apply`, `rollback`, `cancel`, and `check` with a version) need the owner with a fresh passkey tap, which a shell on the server cannot give.
     - **Decision:** `infraternal server update status | check [VERSION] | apply [VERSION] | rollback | cancel | history | settings --quiet-minutes N` runs the same `release.update.*` actions inside the running server, over its private control socket (`<data>/restart/control.sock`). The kernel's peer credentials decide who may: root, or the account the server runs as. Such a caller needs **no fresh passkey** for apply, rollback, cancel or check VERSION. The owner's reasoning, as recorded on #211: root on the server machine can already replace the binary, so a passkey adds nothing there.
     - **Unchanged:** from any other device (the web app, a remote CLI) the rule stays the owner with a fresh passkey tap. Updates stay signed (D184) and warm (D217): the CLI asks the same switch, trial and D295 undo that the quiet-window update uses.
     - **Direction (owner, 2026-11-22; not built yet):** once the server becomes untrusted, with the canvas detached into the client and a shared client core, the server must not get root on every node or peer by default. The server may still update itself through root on its own machine, but it needs a passkey to unlock connections. The GUI and automatic updates do not need that passkey.
     - *Amended (owner, 2026-12-12 19:43 IST, #892, #931):* "CLI now, signed web later (Recommended)". Rollback and channel switch come only from root's CLI on the server's machine for now; "from any other device" above no longer covers them. A signed web button, verified by the root helper against the roster, comes after genesis (see D251's amendment).

401. **Release files share the website origin (owner, 2026-11-26, #211;
     amends D223 and the release origins in D184, D186, D220 and D225):**
     - **Decision, as recorded on #211:** “serve every release file from
       infraternal.com/releases/... through a Pages Function with an R2
       binding; retire builds.infraternal.com; no back-compat”.
     - The Function reads existing `releases/…` keys in `infraternal-builds`.
       The install page reads channel pointers from its own origin.
       Release signing and verification continue under D184 and D224.
402. **The relay manager, slice 1: the QUIC relay as a role, pushed relay lists, one home relay, predicted hard pairs and fast failover (owner, 2026-11-25 and 2026-11-26, #580, #483; answers the J1212 grill in `docs/design/relay-manager-grill.md`; amends D391's transport order, extends D163, D197, D285 and D313):**
     - **Context:** the relay service, its client and the node's relay paths
       are built and reviewed, but no shipped node relays (J1206): nothing
       gives nodes a relay list or credentials, chooses relays, or starts the
       manager in `infraternal agent`. J536b's matrix (#483) leaves five
       profiles unreachable without a relay. J1212 put ten questions to the
       owner, who answered on #580 on 2026-11-25 (Q1–Q6, Q9) and 2026-11-26
       (Q7, Q8, Q10).
     - **Q1 transport order:** the manager ships first with the QUIC
       DATAGRAM relay that is already built, on the server; TLS and
       WebSocket on 443 follow in the next slice. The owner: "agreed
       (changes D391's order)".
     - **Q2 relay list:** the server pushes the relay list in each node's
       mesh configuration, and the node persists it, so it still knows its
       relays while the server is down (D285). `--relay` stays for tests and
       operators.
     - **Q3 credentials:** nodes keep their deployment-CA certificates; no
       shared secret. Each relay node gets a dedicated relay leaf from the
       deployment CA.
     - **Q4 who relays first:** in slice 1 only the server's machine runs a
       relay. The owner added: "one binary, several roles, and the
       combination of roles = what the node does; any node could be marked
       anything" (D163, D197). The relay is a role of the one binary, never
       coupled to the server process; slice 1 only turns it on for the
       server's node. Node relays (D132's checkbox) and D285's automatic
       datacenter relays come later.
     - **Q5 connections:** one warm *home* relay per node, the lowest QUIC
       round trip, moved only by D313 Q5's rule, on a slow keep-alive. Other
       relays are connected only while a pair is relayed through them or
       watched.
     - **Q6 when a pair is relayed:** pairs predicted to be behind hard NAT
       start on the relay at once; all others go direct first, with the
       grace period as the backstop. The owner: "make the prediction really
       good". Its false positives and false negatives are measured on
       J536b's 18-profile matrix and reported.
     - **Q7 failover:** fast. A pair switches on the first unanswered probe
       (under 2 s). Probes run every 1 s only while a better path looks
       likely, and every 5 s once the choice is settled. Idle wakeups stay at
       zero and the anti-flap rule (D313 Q5) stays. Until anything is
       measured, the pair uses the lower host id's home relay, so both ends
       agree.
     - **Q6/Q7 amendment (owner, 2026-12-01, #676):** On restart, wake, or a
       network change, start the direct path and the relay path at once. Use
       the first path that passes its checks. Later changes follow the existing
       path choice and anti-flap rules. This replaces the direct-first rule and
       its 5.5 s relay backstop for these three events. The owner wants recovery
       to be “extremely fast and reliable.”
     - **Q8 privacy:** link requests carry opaque session tokens instead of
       host ids. No padding, cover traffic or second hop. Relays keep
       counters only, never per-pair logs.
     - **Q9 bounds:** a home relay and at most three standby connections per
       node. Relay CPU and file-descriptor use are measured in slice 1, and
       node relays get a bandwidth cap when they arrive.
     - **Q10 data path:** the loopback shim seam stays. Its per-packet cost
       is measured against an in-process hand-off on the perf VM; the data
       path goes in-process only if the hop costs something noticeable.
       `relay_path` must build on macOS in slice 1.
     - *Amended by D441.*

403. **The owner authorizes Publish DNS failover (owner, 2026-11-29,
     #640):**
     - **DNS authority:** an owner device signs the DNS policy for each
       hostname. The policy lists the approved publish node addresses and
       the rules for removing and restoring them. A new address needs a
       new owner signature.
     - **Failover:** an independent updater verifies the policy and removes
       failed A or AAAA addresses based on health checks. It can restore
       approved addresses when they recover. The infraternal server holds
       no DNS credential.
     - **Route expiry.** D406 sets the public route lease.
       [Publish grill](docs/design/publish-grill.md)

404. **Measure the KDBX library first (owner, 2026-11-29, #609):**
     - The first task of Secrets slice 1 is to measure `keepass-rs`.
       Check KDBX round-trip correctness, malformed input, peak memory
       and CPU per open, and open time.
     - Use `keepass-rs` if it works and performs well. Otherwise write
       our own KDBX implementation. Record the measurements and the
       result before adding the library to the product. The owner
       approves the slice 1 plan before work starts.

405. **Fork `keepass-rs` 0.17.0, fix its measured defects, and upstream the fixes (owner, 2026-11-29, #609; resolves D404):**
     - **Context:** Task 1 of Secrets slice 1 measured `keepass-rs` 0.17.0
       against `keepassxc-cli` 2.8.0 and `pykeepass` 4.2.0. Open latency and
       memory on valid files fit the device budgets (1.05 ms / 7.4 MiB for
       small 1 MiB KDF; 10.34 ms / 12.5 MiB for 500 entries on Apple M1;
       15.65 ms on Ryzen 7 3700X), but testing uncovered five defects: three
       slice-bounds panics on short fixed-width header fields, unbounded KDF
       memory/iterations/rounds before authentication, unbounded gzip
       decompression, missing HMAC block-stream terminator acceptance, and
       rejection of valid non-contiguous KDBX XML elements.
     - **Decision:** Fork `sseemayer/keepass-rs` at `v0.17.0` into
       `kayg/keepass-rs` (mirrored to `kaygdotorg/keepass-rs` on GitHub), fix
       every measured defect with unit tests and a `cargo-fuzz` target,
       prepare an upstream PR patch series for the owner to submit, and pin
       the fork by commit in Secrets slice 1 — the same model used for
       GotaTun.
     - **Rejected alternative:** Building an independent KDBX 4.1 parser and
       writer from scratch in `crates/plugins/secrets`. Forking fixes the
       measured gaps directly and shares the fixes with upstream.
     - **Version history (owner, 2026-11-30, #609):** each item keeps 100
       versions and 512 KiB of history by default, oldest dropped first, both
       changeable in settings. History cannot be switched off: a stored value
       of 0 means the default (Q18).
     - Owner, 2026-12-01 (#609): the full-vault drop rule stays off.
     - **Save cost (measured 2026-11-30, #609):** the check that a saved vault
       opens again before it replaces the stored copy takes one save from
       36.9 to 55.6 ms (500 items) and from 107 to 232 ms (500 items with 5
       old versions each; release build on a loaded x86 build host). The full
       second open stays. Saving must stay off the interaction path, and its
       cost must be measured on iPhone before any UI uses it.
     - **Unlocking a second device (owner, 2026-11-30, #609, Q18):** QR unlock
       (D152) and the recovery key ship now. A typed code comes later, with
       CPace on P-256, and only after an independent review of that crate. No
       key-exchange crate is added now. D152 does not list a typed code, so
       building it amends D152.
     - D24 now has the owner's per-vault password exception (2026-12-01).

406. **A public route has a 30 s lease (owner, 2026-11-29, #640, follows
     D403):**
     - **Renewal.** The publish node requests a policy renewal every 5 s.
       The public route can serve traffic for up to 30 s from the last
       accepted renewal. At expiry the publish node refuses new requests
       and closes open streams. A known revocation takes effect immediately.
     - **Loss detection.** The publish node treats a closed connection or a
       missed authenticated renewal deadline as loss of contact and
       closes sign-in routes. The public lease continues to run from the
       last accepted renewal. Recovery requires fresh approved policy.
     - **Answer deadline (owner, 2026-12-01, #640).** In the first slice,
       allow 3 s from sending a renewal request to accepting its
       authenticated reply. The owner wants faster recovery in a later
       slice. The J1469 WAN fixture through Traefik recorded zero misses
       across 8,928 steady renewals at four deadlines. One valid reply
       under 10% packet loss took 2.323 s. With the 3 s deadline, the
       fixture detected every cut in 3.17–7.75 s and fit five retries
       before lease expiry during the 37 s cuts. All 10 s and 20 s cuts
       recovered within the lease.
       [WAN measurements](research/publish-lease-wan/REPORT.md)
     - **Verification.** When the Publish slice is built, test renewal, loss
       detection, expiry, and recovery through Traefik. Include a 10 s
       packet drop and a drop that lasts beyond the lease. Check new
       requests and open streams for both access settings.
       [Publish grill](docs/design/publish-grill.md#e2-what-should-happen-when-the-publish-node-loses-contact-with-the-server)

407. **The publish node shares UDP 443 across three protocols (owner,
     2026-11-29, #640, updates the port layout in D391 and D402):**
     - **Ownership.** Only publish nodes bind port 443 for managed ingress.
       Traefik owns TCP 443. The infraternal publish process owns UDP 443
       and sorts traffic by the first bytes and connection state.
       Other nodes keep their own mesh port.
     - **UDP paths.** The publish node sends WireGuard and QUIC relay
       traffic to their roles when those roles run on the node. HTTP/3 is
       available in the first Publish slice. The node passes HTTP/3
       datagrams to Traefik on a local UDP port and returns Traefik's replies
       from UDP 443. Traefik terminates HTTP/3.
     - **Verification.** Compare direct Traefik with the forwarding path.
       Check HTTP/3, WireGuard and relay together and measure the added
       latency, CPU, memory and effect on throughput.
       [Publish grill](docs/design/publish-grill.md#e5-how-does-the-publish-node-share-udp-443)

408. **Publish is its own canvas section (owner, 2026-11-29, #640):**
     - **Names.** Use Publish for the feature and publish node for the
       node role in the CLI, canvas, and docs. Edge is the release channel
       name. Console is the canvas section for terminals and app windows.
     - **Role assignment.** Only root or the account that runs the server
       can mark or unmark a node from the server machine. This local
       command uses the private control socket and needs no passkey.
     - **Slice 1 eligibility (owner, 2026-11-30, #640 Q9).** Only Linux
       nodes installed as root can be publish nodes. Enrollment records the
       install mode. When a rootful node lacks a server-verified OS, the
       local operator can mark it based on its Linux report. Publish shows
       that source when marking and listing the node.
     - **Canvas.** Give Publish its own section alongside Mesh and
       Console. Open the publishing flow in that section.
     - **Service picker.** The infraternal agent lists listening TCP ports
       with their processes and shows a recognized service name when it
       knows the process. The user can select a port from the list or
       enter one directly.
       [Publish grill](docs/design/publish-grill.md#e6-where-does-publish-fit)

410. **Every peer can manage other peers by grant (owner, 2026-11-30, #686;
     amends D408 and clarifies D400 under D333):**
     - **One registry.** D16 and D318 already decide this. The CLI, public
       API, MCP, web canvas and native apps use the same action definitions
       and authority checks.
     - **Publish assignment.** A person with the required role and grant
       can mark or unmark an eligible mesh node from any surface. This
       replaces D408's local-only assignment rule. The server still checks
       the node's eligibility. The enrolled node applies the assignment
       through its authenticated control channel.
     - **Peer management.** Each peer is a control panel for other peers
       according to the person's grants. Root install, restart and database
       recovery are remote actions through the infraternal agent on the
       target machine. Target-side privilege and safety checks still apply.
       A local step stays local when the target has no usable enrolled
       control path or its OS requires a person at that machine. Examples
       are first enrolment with no available remote bootstrap and a macOS
       permission prompt that a person must click on that Mac.
     - **Proof.** Apply D333. An approved key runs actions within its scope
       without another tap, except for the actions that D333 lists as
       requiring a tap each time. In the browser a tap opens the 15-minute
       admin window. Release update writes and Publish node assignment
       are ordinary admin actions. D400 still allows the local operator
       to run updates without a passkey. Its remote proof follows D333.

411. **Community keeps six active people after a 14-day grace period
     (owner, 2026-11-30, #643; refines D32 and supersedes D287):**
     - Community provides six active places. Licence validation and the code
       that lifts that limit live in the Enterprise repository (D277).
       The Community server provides an interface for Enterprise to report
       the end time of a valid licence.
     - If the server has more than six active people and no valid licence,
       it starts a 14-day grace period. This also applies when a Community
       server first opens a database with more than six active people.
       The server uses its clock, keeps the deadline across restarts, and
       audits the transition. The owner sees a banner each day with the
       deadline date.
     - At the deadline, the owner and the first five people to join keep
       access by default. The server suspends the rest. It refuses sign-in,
       ends sessions, and refuses device and mesh access for those people.
       It keeps their data and credentials.
     - The owner can choose who keeps access by swapping people in
       Settings → People or with `infraternal people`, including during
       the grace period.
     - If the total number of people drops to six or less, or a valid
       licence returns, the server restores suspended accounts at once.

412. **Virtual Machines use Cloud Hypervisor on Linux and join the mesh by
     default (owner, 2026-11-30, #673, refines D178 and extends D34):**
     - **Scope and name.** Use Virtual Machines in the app and docs. Keep
       `infraternal vm` for the CLI. A machine can run a long-lived
       production service, a development workload or an AI workload.
     - **Linux engine.** Use Cloud Hypervisor. In the 96 MiB fixture it reached
       a shell in 369 ms, used 99.7 MiB idle PSS for one VM and captured and
       restored state in 44 and 32 ms. At 50 boots the p50 was 372 ms.
       Its live migration API gives a future option. The 39.51 ms result was
       plain TCP loopback between two processes on one host with one shared
       local disk file. Cross-host latency and guest pause remain unmeasured.
       Version 55.0 removed TDX pending a new implementation.
     - **Move.** Start with cold moves. Stop the guest, copy the disk over the
       mesh, then start it on the destination. Show the direct or relayed path
       and estimated time. Keep the old disk through the destination start
       check and run the VM on the old host if the move fails.
     - **Mesh.** In New machine, check Join the mesh by default. A person can
       clear it during setup. Show the mesh name and address on a joined
       machine's Running screen.
     - **Host limits.** Refuse a start by default only if free memory or disk
       falls short of the request after the host reserve.
     - **Mac hosts (owner, 2026-11-30, Q16).** Use our own small signed
       Apple Virtualization.framework helper in slice 2. Linux hosts and
       Cloud Hypervisor stay in slice 1. Apple enforces the configured
       guest vCPU count, RAM size and virtual disk capacity.
       [Mac resource limits](docs/design/microvm-macos-grill.md#are-these-full-vms-and-what-can-we-limit)
       [Virtual Machines grill](docs/design/microvm-grill.md)

413. **Link edits apply without review and keep item history (owner,
     2026-11-29, #609):**
     - Apply valid link edits without a review queue.
     - Each changed field shows the link ID and time.
     - Keep encrypted item versions and let a vault editor restore an
       earlier version in one click.
     - Recorded 2026-12-01 from the owner answers in
       `docs/design/secrets-access-grill-v5.md`, commit `99362cfba` on
       `j1375-secrets-one-product`.

414. **A server keeps the newest 3 downloaded releases and removes older
     ones (owner, 2026-12-01, #580):**
     - Keep the newest 3 downloaded release directories on a server and
       remove older ones.
     - **Reason:** undo needs the previous release, and keeping 3 gives
       margin. Without retention, prod accumulated 28 releases at about
       100 MB each.

415. **Credential proxy slice 1 is HTTP only, CLI-first, backed by a
     KeePass vault on a separate proxy node, with app-only grants (owner,
     2026-12-01, #609; follows D23, D148, D410):**
     - **Scope and order.** Slice 1 supports HTTP only and is tested from
       the CLI first ("test it with the CLI, the GUI has a long way to go").
     - **Key storage.** Proxy keys come from a small KeePass vault on the
       proxy node. The AI agent uses keys through the proxy and never reads
       them.
     - **Node separation.** *Dropped by the owner on 2026-12-09 (#830).* The
       line said the AI agent's own host may never hold the proxy role. It
       contradicted D439, which says the proxy should not care about AI
       agents. kayg: "why do we care about this? ultimately where the user
       chooses to run harnesses is not in our control?" Asked whether to
       drop the line, kayg chose "Drop the line".
     - **Grants.** Grants come from the app only (D410, no exception).
     - *Amended by D439.*

416. **The server becomes the coordinator role (owner, 2026-12-01, #580;
     extends D163, D197, D402; amends D10, D128, D186, D260; opens HA work under D19, D136):**
     - **Coordinator role only.** The server becomes the coordinator role. It
       only coordinates; other duties are node roles (logs, UI, publish,
       relay, Secrets, credential proxy, backup): "the server should become a
       role coordinator and it should only do coordination while the nodes
       marked as logs should do logs, marked as canvas should have canvas/ui,
       marked as publish should be able to publish services". The quote's
       "canvas" role is the **UI role** (renamed by the owner, 2026-12-09,
       below); the workspace canvas (D418) is a different thing.
     - **Original UI direction.** Detaching the UI (then the canvas) into the
       clients was the original idea so that the server does not see the
       actual traffic.
     - **Trust model.** The server stays trusted (D8).
       *Superseded on 2026-12-08 by the owner (#801):* see D491.
     - **Order.** Less traffic through the server first, then HA.
     - **HA.** Active/active coordinators with an odd number (3) later; the
       first slice is one active and one standby that the owner promotes. The
       replication library is a foundation choice brought to the owner with
       measurements. All HA is Enterprise, including the manual standby
       (owner, 2026-12-01: "all ha in ent"; consistent with D136; D19 stays
       for Community).
     - **Grant key.** Session permissions are signed by a separate
       short-lived grant key that the CA certifies (owner, 2026-12-01,
       agreed).
     - **Coordinator outage.** Nothing that already works stops when the
       coordinator is down (owner, 2026-12-01): "the whole point of the mesh
       is that learnt and discovered nodes and open connections continue to
       work". Only new joins, new grants and changes need a coordinator.
     - **Host setup over SSH.** SSH for setting up a new host runs on the
       person's own device (app or CLI) by default; a jump node they pick
       when the device cannot reach the host (owner, 2026-12-01: "correct!").
     - **Recordings.** The node keeps sessions; a recorder role stores
       recordings (owner, 2026-12-01, agreed; amends the server-in-path parts
       of D128 and D186 for recording).
     - **CA after takeover.** After a takeover the CA stays locked until one
       passkey tap (owner, 2026-12-01, agreed; consistent with D168).
     - **Log summary.** The log summary (D260) moves to a logs node; without
       one, the coordinator's machine has that role (owner, 2026-12-01,
       agreed).
     - **Command and role names.** The command name stays `infraternal server`
       (owner, 2026-12-01: "let's keep using the name server"); "coordinator"
       is the role name in docs.
     - **Relay role on server nodes.** Every server node is marked as a relay
       node and runs relays the same way as any other relay node (owner,
       2026-12-01): "every server node should just be marked as a relay node
       and it should run relays in the same fashion as any other relay node".
     - **Schedule.** The backend work starts now, independent of the new UI
       (owner, 2026-12-01).
     - **Relay amendment (owner, 2026-12-09, #580; extends D402 Q4, follows
       D436):** "It's another process that runs with the server role,
       right? And not in the same process, because we just meant that the
       server, wherever the server is deployed, there should also be a relay
       deployed, which should have the option to be disabled if needed."
       Meaning: wherever a server is deployed, its host runs a relay by
       default. The relay runs in that host's infraternal agent process,
       never in the server process. The operator can turn it off.
     - **UI role amendment (owner, 2026-12-09, #580):** "Let's not call it
       Canvas, and does the UI not live in the client? It should live in the
       client, right? It should be served by basically any client, and it
       should be what's served via the default HTTPS port, and is that not
       the case? And if so, why? And of course, let's not call it Canvas and
       let's just call it the UI role." Meaning: the role this decision
       called "canvas" is the **UI role**. The UI is client code, and any
       node with the UI role should be able to serve it on the default HTTPS
       port. How that fits the signed web app and passkey origins comes back
       to the owner as a recommendation on #580; nothing is built yet.
     - **UI passkeys amendment (owner, 2026-12-09, #580, UI1; with D248,
       D437, D491):** owner replied "agreed" to the recommendation:
       - ~~New deployments use the parent domain as the passkey RP ID (a
         server at `ssh.example.org` registers for `example.org`), so every
         UI served under that domain shares one passkey.~~ *(Amended
         2026-12-10 below.)* A deployment that already has passkeys keeps
         its RP ID, and its passkeys keep working at their current address.
       - *Amended (owner, 2026-12-10, #580, JRPID-SCOPE):* "passkeys are
         tied to the server's address and its childern <server>.<domain>
         *.<server>.<domain> how many times will we go through this?" The
         passkey RP ID is the server's own host name (`ssh.kayg.org`), never
         its parent domain, for self-hosted and hosted servers alike
         (earlier the same day: "kayg.my.infraternal.cloud passkey should
         apply to *.kayg.my.infraternal.cloud and kayg.my.infraternal.cloud
         but NOT *.NOT-KAYG.my.infraternal.cloud OR
         NOT-KAYG.my.infraternal.cloud"). Every address under it
         (`a.ssh.kayg.org`) is covered and may run the ceremony; parents and
         siblings (`kayg.org`, `other.kayg.org`) never are. This replaces the
         2026-12-09 answers Q-RP1 "Browser decides" and Q-RP2 "Immediate
         parent": a parent RP ID let sibling addresses use the passkey and get
         the same PRF output (`my.infraternal.cloud` is every hosted account
         until it is on the Public Suffix List). `--passkey-domain` accepts
         only the server's own host. A server whose first passkey already
         pinned another RP ID keeps it, so nobody is locked out. A move to a
         different address always makes a new passkey (D478).
         - **Rejected:** the immediate parent, with the hosted zone treated as
           a public suffix (self-hosted siblings, such as other `kayg.org`
           services, would still share the passkey).
       - A UI on `http://localhost` never gets a server passkey: WebAuthn
         lets a localhost page use only RP ID `localhost`, which every local
         program shares, and Related Origin Requests cannot list it. The
         local binary signs in once through the server's page (the D248
         handoff), then signs with its own enrolled device key (D437).
       Not built yet.

417. **Design foundations for the new app shell (owner, 2026-12-01, #691;
     amends D372):** owner replied "agreed" to all 8 recommendations in
     `docs/design/design-foundations.md` (commit `665d4dedc` on
     `j1524-design-foundations`; Q1 is recorded under D174):
     - **Icon line weight.** Icon lines are 1.5 px on screen.
     - **Selected row.** The selected row is a soft tint plus an
       accent-coloured row icon.
     - **Heading size.** One H1 per window: 20 px desktop, 22 px phone.
     - **Row heights.** One-line rows are 32 px, two-line rows are 44 px
       (D372 points here).
     - **Phone tab bar.** ~~Four tabs the person chooses plus More~~ *(Amended
       2026-12-01/02 below)* (a scrolling variant is compared on a real phone
       before final).
       - *Amended (owner, 2026-12-01/02, #691):* No "More" tab on the phone
         tab bar ("we don't need the more thing on the tab bar, that should
         be in settings"). The tab bar holds the top-level items only; the
         rest is reached from Settings and search. The phone tab bar is a
         floating rounded capsule ("we just need the shape and aesthetics"
         of a liquid-glass bar, not the glass effect).
     - **Phone search.** A fixed Search button on the bottom bar; pull-down
       only as an extra on lists.
     - **Desktop sidebar.** Three scroll blocks (Workspaces, sections, Inbox)
       when the window is at least about 560 px high; one scroll otherwise.

418. **The canvas is replaced by a conventional app shell (owner, 2026-12-01,
     #691; supersedes the canvas, camera and zoom parts of D118, D119, D125,
     D159, D177, D178, D179, D180, D183, D212, D238, D248, D275, D312, D358,
     D374 A17 and D377):** the owner decided to replace the infinite canvas
     with a conventional app shell ("let's replace it and grill for the new
     design extensively"):
     - **Windows and scrolling columns.** Tiles are called **windows**.
       Columns of stacked windows scroll sideways (niri-like).
     - **Flat sections and generic Workspaces.** Sections are flat.
       Workspaces are generic and can hold any window from any section
       ("i want the mesh access rules next to a terminal next to a container
       window").
     - **No top bar.** There is no top bar.
     - **Launch and saving.** Launch reopens the last workspace. Workspaces
       save automatically.
     - **Maximise and drag/drop.** Maximise with fluid drag/drop previews.
     - **Closing and no tabs.** ⌘W closes the focused window. There are no
       tabs.
     - **Shared Rust layout core.** Layout logic lives in the Rust core,
       shared by Mac, iOS and web.
     - **Terminal keyboard capture.** Terminals keep a keyboard-capture mode.
     - **Encrypted sync on coordinators.** Layouts and Workspaces are saved
       on the coordinators end-to-end encrypted.
     - **Rollout order.** Console ships first on web and Mac after the mockup
       is approved.
     - **Headings and numbers fonts (owner, 2026-12-01/02).** Victor Mono is
       the default headings font and applies to every heading level. Numbers
       have a separate font setting.
     - **Frame-rate meter.** The frame-rate meter lives in Settings →
       Developer.
     - **Focus rings.** Focus rings show only for Tab navigation.
     - **Horizontal scrollbars.** Horizontal scrollbars are hidden.
     - **Active window accent in lines mode.** The active window's accent is
       drawn on its title pill in lines mode.
     - **Shared progressive-blur edge component (owner, 2026-12-01/02).**
       Use one shared edge component with no solid bands and no blur bands:
       progressive blur under the phone large title (~48 px), under window
       headers (~32 px), mirrored behind the phone tab bar, and at the
       sidebar top and bottom. Drive strength and height from tokens. Under
       Reduce Transparency, switch to a soft fade. The effect must keep
       120/60 fps or fall back to the fade.
     - *Amended by D447.*

419. **QR unlock, the first slice (owner, 2026-12-01, #609; follows D152, D153
     and D405):**
     - **Split.** Unlock a signed-in device now. QR sign-in comes later, as its
       own auth job.
     - **Location.** The confirmation shows the network address now. An offline
       location database comes later; the candidates come to the owner as a
       foundation choice.
     - **Key.** Memory only. A restart locks Secrets again.
     - **Browser.** The browser runs the Rust core compiled to WebAssembly
       (owner: "wasm").
     - **Approval.** A passkey tap on the phone for each approval.
     - **Binding.** `wasm-bindgen` is accepted as the browser binding (owner,
       2026-12-01).

420. **Small answers (owner, 2026-12-02, #580, #723):**
     - **Very large displays.** Screens up to 4K are sent as H.264. 5K and 6K
       are offered over HEVC only after we check that our viewer and the
       browser can play it. Until then 5K and 6K are scaled down to 4K
       (owner: "agreed").
     - **A custom mesh domain** (D165, not built yet) asks for an explicit
       confirmation when it is not the server's own domain (owner: "sure").
     - **Mesh domain, re-confirmed.** D165 stands: names are under the domain
       the server runs on, otherwise `.internal` (owner: "how many times will
       we decide that this should be the domain the server is on? others
       .internal").

421. **Answers on relays, access rules, the app shell and sqlx (owner,
     2026-12-02, #676, #580, #691, #473):** the owner chose the recommended
     option unless a quote says otherwise.
     - **Full packets on a narrow relay leg.** A packet that does not fit in
       one QUIC datagram is sent as two unreliable datagrams and joined again
       at the receiving node. Wide legs keep whole datagrams and the WebSocket
       path stays. Measured at 80 ms and 3% loss: 9.85 Mbit/s and 160 ms p99,
       against 4.28 Mbit/s and 1,022 ms (repaired stream) and 8.79 Mbit/s and
       1,237 ms (WebSocket).
     - **New hosts with an old OpenSSH.** A host whose `ssh-keygen` cannot
       verify signatures (older than 8.1) is refused with a clear message.
     - **Rules decide who opens a machine** in the app and in SSH; who added
       it gives no private access by itself. A visible starter rule gives each
       person their own machines. This is D237's "ownership is a label".
     - **"Asks first" or "unattended" is on each rule.** The global approval
       setting of D297 goes; the switch on each machine stays. Who answers
       does not change (D297, D302).
     - **A Mac's screen.** Adding a Mac asks once "Control it when nobody is
       there?" and writes one visible rule. No rule means no screen access.
       The machine's Screen sharing switch starts on; off stops everything.
     - **A clicked item that is not on screen** opens in the focused window.
       How a click opens a new window on the web is still open.
     - **Replacing a window's content is not closing it (amends D218):** only
       an explicit Close ends an idle shell.
     - **Settings on the Mac** are all in the main window.
     - **iPad** is designed by available width and ships after Mac and iPhone.
     - **Splits use a spring resize everywhere; the water droplet goes
       (supersedes D190):** "water droplet split style is very hard to get
       right and we never got it right. unless you can get it right on one
       try without blocking other work, it's not worth goign there again."
     - **sqlx goes, and the D379 check may use production's data:** "get rid
       of the sqlx? it's just my own data so production wuld really be a
       hosted cloud. you're free to copy it to test."

422. **Browser tab as a mesh peer, small answers (owner, 2026-12-02, #580;
     follows D163):**
     - **Fallback.** When the mesh path fails while the person types, the tab
       returns to the server path silently. The connection details show which
       path is used ("agreed").
     - **Hidden tab.** A hidden tab sleeps and reconnects when the person
       returns ("agreed, please extensively measure battery. our resource
       footprint should be as minimal as possible").
     - *Amended (owner, 2026-12-11, #801): no server-readable path.* Asked
       about the silent fallback above, kayg said "that path should not
       exist, it should not be possible for the server to read anything?"
       - The terminal path that the server ends and can read is removed
         entirely, along with the fallback to it. Terminal and canvas
         streams only ever travel end to end between the person's own
         devices: directly, or through a relay that carries only ciphertext.
       - When no private path works, the app says it can't reach the device
         privately and keeps retrying. It never falls back to a path the
         server can read, and there is no switch to allow one (protection
         is always on).
       - Replaces the "Fallback" answer above. The "Hidden tab" answer
         stands.
     - *Added (owner, 2026-12-11, #893): cut it now, accept the outage.*
       Asked how to apply this while some clients have no private path
       yet, kayg chose "Cut it now, accept the outage".
       - The server path is removed in one lane, before the replacements
         exist. The browser mesh peer becomes the web app's only terminal
         path, on by default with no Developer switch.
       - Accepted outage until each replacement lands: terminals in the
         iPhone and Mac apps, terminals on macOS devices, terminals on the
         server's own device, and screen sharing. Each says plainly that it
         can't reach the device privately yet and keeps retrying.
       - Rejected: removing the path only after every client has a private
         one (the staged order of `docs/design/untrusted-server.md` §7);
         cutting the web first and the apps later.

423. **App shell headers and answers, admin window, browser peer (owner,
     2026-12-02, #691, #686, #580):** the owner agreed to the recommended
     option unless a quote says otherwise.
     - **The title pill shows the current heading (amends the blur part of
       D418).** "We should replace the title pill with the current heading so
       we take up less vertical space and tapping the heading should just
       behave like the machine pill does with the overflow menu and its
       actions." While the content scrolls, the pill shows the current heading
       and changes with the torph animation. Progressive blur starts at the
       lower end of the header, never as a band, and nothing behind it takes a
       pointer. *Corrected by D424:* this entry first said that no window has
       a separate heading; the owner did not mean that.
     - **Title pills have one format** (`web-api → Logs`). No middle dots in
       text.
     - **Drag.** While a window is dragged, no other element reacts (hover,
       click, cursor).
     - **Guided flows** open as a window that becomes the result.
     - **Lists.** Up and Down select, Right goes to the details, Left goes
       back, Return runs the main action. Typing filters, with "the same
       engine as our search engine which should be extremely performant at an
       incredible amount of items".
     - **Palette.** Return jumps, ⌘Return opens a new window beside it,
       ⌥Return opens a separate app or browser window.
     - **Option-click (Alt-click) on a row** opens a new window on the web.
       ⌘-click keeps the browser's meaning. The menu entry stays.
     - **Mac app.** System structure with our look; first a working app.
     - **One workspace is shown in one app window;** opening it again brings
       that window forward. What a separate window opens is still open.
     - **iPhone.** A two-finger sideways swipe in a terminal steps between
       windows. The edge and middle swipes are still open.
     - **Before the canvas goes:** Console, Mesh, Settings, Add hosts, Docs and
       app windows work on desktop and phone and meet the speed targets.
     - **Access rules are one list** with a filter (changes the headings of
       D252): "we need to carefully design this ux to hand-hold the user when
       adding/removing a new rule". The word for a rule is still open.
     - **Admin window (amends the 15 minutes of D333 and the decisions that
       repeat it):** 60 minutes after the last passkey by default,
       configurable ("agreed but configurable"). Ordinary use never extends
       it. Actions that ask each time do not change.
     - **Browser tab as a mesh peer:** automatic once it measures faster and
       battery stays low; until then behind a Developer switch. "We need to
       discuss the ux of when and how it happens."
     - *Amended by D447.*

424. **Headings, rule explanations, the joined tab, saved views, the server's
     trust (owner, 2026-12-02, #691, #686, #580):** the owner agreed unless a
     quote says otherwise.
     - **Headings (corrects D423).** "I am not saying we shouldn't display
       headings alongwith the pill. we should, in most cases, but in
       consoles/terminal style things it doesn't make sense. it does make
       sense when it's information, not when it's interactive things like
       consoles (app-windows, containers, terminals, etc)."
     - **A rule explains itself.** "Hovering over the access rule or maybe
       expanding it (etiher a preview or a expansion) should explain point-wise
       what it means in broader detail but still keep the wording very very
       human readable and concise", and "we defniteiely also need to have a
       markdown notes section".
     - **Adding a rule** is step by step: "agreed but we need to carefully
       design the UI around this too!" **Removing a rule** first shows who
       loses access.
     - **Browser tab on the mesh.** It joins when the first terminal opens. It
       is shown under the account ("identity is the account!"). The path is
       shown "just int the connections tab".
     - **No handoff feature.** "Workspaces are exactly this and it doesn't make
       sense to have both. besides everything should be automatically saved
       (the view basically) so opening from another device should really just
       get me back to where i was autoamtaically."
     - **The server (direction; D8 holds for now).** "We are decoupling much of
       the functionality from the server such taht the server won't see any
       traffic. not that we consider server as compromised. it's more about
       never caring if the server is compromised or not! it's trusted for now
       and we are slowly moving to an untrusted design."
       *Superseded on 2026-12-08 by the owner (#801):* see D491.

425. **Approval links on every surface, additive rules, one search core, the
     test server (owner, 2026-12-02, #686, #580, #691):**
     - **No surface skips a passkey check (extends D371, D333).** "every action
       on every surface for MCP, API, CLI, and apps, all of them should have a
       proper verified way to pass on authorization links for highly destructive
       actions. So, for the things that we ask for a passkey to tap on the web
       UI, those will be converted to a QR code sign-in link that requires a
       passkey to go." "through MCP CLI API or the apps, it doesn't mean that
       they get to bypass that check."
     - **Rules only add (changes D216).** "rules should be additive in nature
       only yes". Adding a rule never takes access away. The options text the
       owner answered: a visible starter rule holds the open Community default,
       and narrowing replaces that rule in a separate, reviewed step.
     - **Search.** "a 100 times yes!" to our own Rust search core for lists and
       the palette on web, Mac and iPhone; in a browser it runs as WebAssembly
       in a worker.
     - **The test server** takes builds without asking the owner: "who cares
       about the test server and why are you even asking? just do it".
     - **The shell mockup** may be ported now, in parallel: "it is mostly really
       good btw so you can already start parallely porting it".

426. **Direct terminals, the extension, backgrounds, phone removal (owner,
     2026-12-02, #580, #691):**
     - **Sign-out** closes direct terminals at once: "agreed, ofc the program
       keeps running, everything runs in our multiplexer remember?"
     - **Permit length.** "if the server is out the last rules should still
       apply so 15 mins is fine". How a machine applies its last rules to new
       terminals in an outage is still open.
     - **Reconnect** to your own terminal without a fresh permit: "agreed".
     - **Browser client.** A public domain and your own node serve the same
       signed files ("agreed"). Mesh names in ordinary tabs use published HTTPS
       links or the native app ("agreed").
     - **Extension.** It connects when needed and sleeps after: "yes, very
       resource efficient". Pause stops it, sign-out revokes it ("agreed").
       Installing: "relaeses on our website now with reliable auto-update and
       public store listings once stable".
     - **Background movement:** "slow movement while on charge, still while on
       battery".
     - **Removing a phone from the mesh:** "I should be able to remove it from
       any device where i am admin and is a "ui" node".
     - **iPhone left edge** stays iOS Back until the owner has tried it
       ("sure").
     - *Amended by D446.*

427. **Grill answers: server browser, extension, rules, keys, untrusted server,
     the shell (owner, 2026-12-02, #580, #686, #691):** the owner agreed to the
     recommended option unless a quote says otherwise.
     - **One event route, several adapters.** "remember one event route,
       multiple adapters." A passkey tap or an OIDC sign-in is one typed
       challenge, and each adapter (web, CLI, API, MCP, apps) knows how to pass
       it on: "this is why we need ways to relay what a passkey tap or an oidc
       login means for every adapter through our event routes". Deleting a
       host, removing a person and wiping data need a tap each time.
     - **Server out.** Machines apply their last rules to new terminals for at
       most 7 days (the grant key). The listener is on, on the mesh address
       only.
     - **Removing a device:** "i think it should be one button for any
       device!" It ends mesh access and the Console sign-in.
     - **Skills** must work for small models: "you should try with the latest
       haiku, luna and older gemini models with reasoning turned off."
     - **Server-side browser.** First use: a NAS page on one Linux host.
       Reach: "it may reach anything, its just a browser that the user
       controls! and later we can audit/log". Its own UI (tabs, address) syncs
       state; only web pages are streamed: "we should sync state rather than
       stream picture - of course webpages have to be streamed". Viewing and
       driving come under "one umbrella" with app windows. AI agents: "it can
       definitely act as me or use its own browser". Closing the window stops
       the video and suspends the browser after 10 minutes. Text clipboard and
       files first.
     - **Extension.** Firefox from our site; Chrome through a private store
       listing now. Clipboard: "should be automatically on".
     - *Amended (owner, 2026-12-11 16:38 IST, #801): store links only.*
       kayg chose "Yes, store links only (Recommended)". The extension is
       installed only from the browsers' store listings, and the server
       links to them. This replaces "Firefox from our site" above. Whether
       the Chrome listing stays private is not settled by this answer.
       Until a listing exists, the ZIP the server offers is the only
       install path.
     - **Rules.** The word is "rule". An action is picked first. No duplicates:
       "we must not allow adding dupes". Whoever may edit a rule edits its note.
       End dates are Community; requests are Enterprise.
     - **Keys and Owner.** CLI, API and MCP first. Revoking your own key needs
       one confirmation. Manual mesh enrol goes. Only the Owner seat moves in a
       transfer.
     - **Untrusted server.** In an outage open shells continue and new root,
       Secrets and Publish use expires. "why through the server? the server
       should see nothing": no path may show the server any traffic. Recordings:
       "only the people admins choose". The owner approves stable releases.
     - **The shell.** "we shouldn't have a two row top band ever!": the pill
       becomes the heading, the heading changes with the section scrolled to,
       and the machine pill returns only at the very top. Progressive blur stays.
       Section headings start at the card's edge and are larger than row text.
       "please make sure every animation is 120 fps (8.3 ms)". The port to the
       product is checked detail by detail by a Claude job with a UI audit at
       several widths.

428. **The follow terminal and second windows (owner, 2026-12-02, #691):**
     the owner agreed to the recommended option unless a quote says otherwise.
     - **Shape:** "floating card, make it resizeable with min and max sizes,
       automatically remembers last arrangement and opsition". One at a time,
       with a switcher, and "we need to also figure out how to quickly dock it.
       opening a floating / quick terminal from search pallette should morph it
       into th eterminral". The palette's top and bottom use the shared edge.
     - It works over other apps on Mac, opens with Ctrl+` (rebindable; the Mac
       global key is off until chosen), sleeps 10 seconds after it is hidden,
       opens on the iPhone with a right-edge swipe ("love it!"), and "Dock here"
       makes it a normal window ("Open in Console" is in the menu).
     - **Second windows on Mac:** a full window with the sidebar closed. Each
       section and workspace opens in one window; one-off windows stay on the
       device. Cmd+W on the last item closes the window unless it is the last
       one. Opening comes first, dragging between windows next.
     - **No such feature on the web:** "we already have windows inside
       infraternal on the web? i don't see the point of having in built
       functinoality to open a new tab or a windwo?" This drops the Option-click
       new window on the web.

429. **Community and Enterprise, the line (owner, 2026-12-02, #643; amends D32,
     D216, D411):** the owner agreed to the recommended option unless a quote
     says otherwise.
     - **"All features" is wrong.** "that's incorrect, we must make money!" The
       wording is now: Community is the full product for one person and small
       teams of up to six, "with unlimited hosts and tags". Enterprise is
       control, proof and continuity for organisations. The text does not name
       a private repository.
     - **The rule.** One person works fully for free. Controlling other people
       is paid. What that includes is still being settled with the owner.
     - **Six people** stays, "but we must make it hard to remove". How is open.
     - **The `ee` build flag** goes. An open or restricted first rule set is an
       ordinary setting.
     - **Screens.** Paid licence expiry and organisation "doesn't make sense
       here" and leave the public repo. Whether a licence line stays is open.
     - **Roles.** Owner, Admin and Member are free. Custom roles are paid.
     - **Remote screen and server browser.** Use is free; team control is paid
       (recording, forced view-only, approvals; shared profiles, site lists,
       central policy). The website gets "a clear matrix".
     - **Scale.** Running your own relays is free; managing a fleet is paid.
       All HA stays paid (D416).
     - **Extension.** First use is the toolbar button. A link opens in the
       server browser on the machine chosen once per site, then remembered
       (extends D427).

430. **Community and Enterprise, round 2 (owner, 2026-12-02, #643; amends D147,
     D235, D375; follows D411, D425, D429):** the owner agreed to the
     recommended option unless a quote says otherwise.
     - **Licence of the code.** "stay AGPL, we already have an enterprise tier".
       This closes how hard the six-person limit is made (D429).
     - **Controlling other people is paid, all nine:** forcing a rule on people;
       groups and directory sync; approving another person's request; watching,
       recording or replaying another person's session; hiding machines or
       sessions from people; custom roles; long history and export; recovering
       another person's secrets; rules for other people's devices. "please
       clearly segrgate and make sure nothing enterprise reaches community!"
       Live code on this list is audited first (J1639); none moves unasked.
     - **Free:** invite, remove, Admin and Member, rules with end dates, sharing,
       stopping a session on your own machine, "ask me first" rules.
     - **Signing in through your own identity provider stays free** (D30,
       "didn't we decide no oidc tax?").
     - **Paid code is a separate program.** CE and EE builds are both published;
       EE needs a licence before it works. A 30-day trial licence is by request.
     - **End of a licence.** An offline licence file carries its end date, with
       payment reminders and a deadline. After 14 days the first six people keep
       access (D411); paid features go read-only, readable and exportable.
     - **Who counts.** People with a passkey sign-in. Scripts, API keys, AI
       agents and machines do not.
     - **AI agents.** Your own agents are free; company-wide control is paid.
     - **History.** Changes stay 90 days. Connections stay 30 days for your own;
       an admin's view of everybody's is paid.
     - **Reports to us** are opt-in: most used features, frame drops and traces,
       and feedback for bug reports and new features (D281).
     - **Order.** Enterprise earns the money. Second-admin approval and access
       requests are built first.
     - **Rules.** A more specific rule that does not ask beats a wider rule that
       asks, with a warning. A removal applies now and shows offline machines
       as pending. Asking yourself is free; someone else agreeing is paid. The
       Owner's device signs the full set of rules.
     - **Taps.** Promoting a machine to root: one tap per machine (D139). An API
       key may revoke only its own account's keys, when ticked. Uninstall on the
       machine itself needs no tap. The approval page has Refuse.
     - **Roles of nodes.** Relay and coordinator stay separate (D416).
     - **Secrets.** "let's get the human side working first!": import and AutoFill.
     - **Docs** carry a matrix of what Community and Enterprise can do.
     - **Job names** start with CE or EE.

431. **Screen sharing is the umbrella name (owner, 2026-12-02, #580, #146;
     extends D421, D427; renames "app windows" and "remote screen" for people):**
     the feature, the machine's switch and the action in rules are called
     **Screen sharing**. Its three kinds are **Screen** (the whole screen),
     **App** (one app's window) and **Browser** (the server browser). They open
     in Console beside terminals. Older decisions keep their words.

432. **Secrets import, screen sharing, the browser, two paths, shell answers
     (owner, 2026-12-02, #609, #223, #580, #140, #686, #691, #643; amends D292,
     D422, D426, D427, D428):** the owner agreed to the recommended option
     unless a quote says otherwise.
     - **Secrets import.** The ZIP reader is rawzip 0.5.3 with the decompressor
       already in the product, plus our own checks (duplicate names, overlapping
       entries, limits). A real import locks its memory and refuses when the
       system refuses the lock.
     - **VNC to a machine without our agent.** When the line drops after Secrets
       locked, the person unlocks again before it reconnects ("agreed but how do
       we associate one with the other?", still to be answered). An open session
       stays open when Secrets locks. Text clipboard is automatic under its own
       permission (amends the Send and Get of D292).
     - **macOS first.** "please just target in-built macos screen sharing for
       now". A dropped viewer: "we should make it extremely easy, with auto
       reconnect".
     - **Server browser.** Private Wayland with VP9 is the direction: "i think we
       should measure a bit more though before fully deciding since a lot of
       people would love to run browsers on vpses or headless machines".
     - **Two paths.** "relay or direct should be the two paths and relays are
       e2ee". The path through the server is deleted once every client we ship
       works directly and nobody fell back for 14 days. While a machine cannot
       be reached, sign-out ends its open connection when it is reachable again
       or the pass runs out.
     - **Approvals.** Deleting a published service needs only the admin window.
       A release rollback is not a wipe (D410).
     - **Workspaces.** After a restore (D295) the restored view opens and offers
       this device's newer edits for recovery.
     - **Floating terminal (amends D428).** No animation for keyboard actions:
       "'keyboard picks open at once' is correct". The dock key is Ctrl+Shift+`,
       rebindable. Its place is remembered per narrow and wide window.
     - **Headings (clarifies D424, D427).** An information page shows its H1
       under the pill at the top. While scrolling, "the pill should get replaced
       by the header" (no text change inside the pill); "only scrolling all the
       way to the top should restore the pill". The H1 at the top behaves
       "exactly like the machine pill though: drag and drop, overflow menu,
       etc".
     - **Blur.** "the blur band is too long vertically, can we make the
       progressive blur more like iOS 26 and less like iOS 27".
     - **Backgrounds (amends D426).** Shaders get their own tab. "shaders should
       be always moving and an info panel should appear that it results in
       increased usage with a toggle that says 'Animate only on power'". "there
       should also be an option to add/upload pictures."
     - **Cheat sheet** (Cmd+/ or ?): it must not morph back to the top when it
       closes.
     - **Port.** "please make sure that the port is faithful to the mockup by
       auditing as previously mentioned".
     - **Docs-only changes** keep the full gate for now.
     - **Editions (D430).** Approving a device by a tap is free; automatic
       approval is paid. Sending events is paid. Personal keys are free;
       organisation keys are paid (that concept does not exist yet). The device
       health notice is free; rules on it are paid.
     - *Amended by D438.*
     - *Amended by D440.*
     - *Amended by D444.*
     - *Amended by D447.*
     - *Amended by D495.*

433. **Own machines by default, the Mac viewer, pictures (owner, 2026-12-02,
     #686, #223, #691; amends D216, builds on D421 and D425):**
     - **Default rule.** "the default rule must be that everybody can reach their
       own machine on all ports". Machines of different people: "own machines
       only"; they reach nothing of each other until a rule is added. This
       replaces the open-to-every-member default of D216.
     - **No compatibility code.** "no backwads compat nedeed". There is one rule
       engine. Access that an existing narrowing rule gives today stays the
       same ("agreed"); the orchestrator checks the owner's own mesh by hand.
     - **Screen sharing.** Our viewer connects to the built-in Screen Sharing of
       macOS ("yyes i meant that"). Displays are chosen inside our viewer
       ("agreed").
     - **Background pictures** sync to the account, end to end encrypted
       ("agreed, can just use the same logic as attachments in keepass right?").

434. **Post-quantum protection is always on (owner, 2026-12-03, #755;
     supersedes the TLS provider choice in D176 and the classical-only
     choices for our mesh and signatures in D163, D168 and D224):**
     "let's use post quantum cryptography by default everywhere in the
     product which needs crypto". The owner added, "we should really make
     post quantum crypto the default and not let the user alter these things.
     we should have best security practices by default." There is no setting
     to weaken protection.
     - **TLS.** Use the non-FIPS build of AWS-LC with the hybrid
       `X25519MLKEM768` group for TLS over TCP and QUIC.
     - **One post-quantum core.** Use libcrux for the post-quantum operations
       in our own protocols. AWS-LC serves TLS. The owner chose libcrux
       "as long as libcrux is reliable, trusted and maintained".
     - **Mesh.** Use libcrux ML-KEM-1024 to establish the WireGuard
       preshared key. The owner approved 1024 "if it's not too slow and
       you're sure then go ahead". The ARM measurement was 53.9 µs for the
       sum of the KEM operations, up from 38.4 µs with ML-KEM-768. The
       handshake adds 864 bytes.
     - **Signatures.** Use the composite ML-DSA-65 + Ed25519 scheme in
       [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html). Both halves
       must verify. Use the same implementation for our signers and verifiers.
     - **Platform limits.** When an outside endpoint cannot use a hybrid
       exchange, allow the connection with a clear "not post-quantum" note.
       Recommend the built-in SSH, VNC and app windows where available.
     - **Rejected:** a weaker setting, retaining ring as the TLS provider,
       the FIPS build for this slice, and a separate PQ core per protocol.
     - *Amended (owner, 2026-12-11, #801): passkeys stay, and ML-DSA
       passkeys are accepted.* kayg (17:30 IST): "1password already does,
       no? https://1password.com/blog/post-quantum-passkeys but yes google
       and apple do not, this is why i am half bent on removing passkeys and
       adding plain logins or going OIDC only". Offered the choice (17:45
       IST), kayg chose "Passkeys + accept ML-DSA (Recommended)".
       - Sign-in stays with passkeys (D24). The server also accepts
         passkeys that sign with ML-DSA, for providers that offer them.
       - The WebAuthn library in use today offers only ES256 and RS256.
         Which verifier adds ML-DSA is a foundational choice for kayg; a
         job measures the candidates first and picks none.
       - **Not chosen:** plain password logins; OIDC only.
     - *Note (owner, 2026-12-11 17:55 IST, #801): a passkey tap is a tap
       proof.* A WebAuthn signature with ES256 or RS256 proves a tap. It is
       not one of our own protocols, so the composite-signature rule above
       doesn't apply to it. The app shows no "not post-quantum" note for it.
       The orchestrator first read this as covered by the ML-DSA answer
       above; kayg confirmed it on 2026-12-11 at 18:45 IST ("Taps outside
       PQ rule").

435. **Infraternal proves the person's identity for its own servers (owner,
     2026-12-03, #580, #146, #223; extends D197, D235, D293 and D431):**
     "the authentication should always be handled by us over the network
     layer, like our mesh, the identity on the infra tunnel". The owner
     added, "The identity lives with us." Our Screen sharing server (its
     Screen and App kinds, D431) and mesh SSH use infraternal identity on
     the mesh or tunnel and check infraternal access rules. The same rule
     applies to future servers.
     A client connecting to a machine without our infraternal agent uses
     that service's own credentials. For VNC this includes the password
     required by built-in macOS Screen Sharing.
     - **Rejected:** the earlier proposal to use an OS account password
       to authenticate to a server we provide.

436. **The server and infraternal agent run as separate services and users
     (owner, 2026-12-03, #580; amends D9, D229, D231 and D239, follows
     D197 and D416):** "the server runs on it separately and the agent runs
     on it separately". Each service runs under its own OS account, even
     when both run on one machine. The server reaches its own machine
     through that machine's enrolled infraternal agent.
     - **Rejected:** running the infraternal agent inside the server service.
     - *Amended (owner, 2026-12-11, #801): least privilege.* Asked why the
       server runs as root, kayg said "i think we should run things as least
       priv as possible, why does the server need root?", then agreed to the
       plan: "agreed but how do we automate this? we must have some methods
       of deployment right? what you're describing is basically a curl | sh
       system install, what about a podman/docker rootless image?"
       - The server and the app file server each run as their own
         unprivileged OS account, separate from each other and from the
         infraternal agent. Neither holds root. The app file server serves
         the web app's files from a folder the server's account can't write.
       - Each runs under a hardened unit: no new privileges, a read-only
         system, only its own state folder writable, and at most the one
         capability needed to answer on port 443 (none with socket
         activation).
       - Root work stays with the infraternal agent's own unit (logins as
         other users, network devices, firewall, cgroups) or a small root
         helper that installs releases. A service never rewrites its own
         binary.
       - How this is deployed (an installer that writes these units, a
         rootless container image, or both) is open; the comparison is in
         #801.
       - *Deployment (owner, 2026-12-11 17:30 IST, #801):* kayg chose
         "Service now, image later (Recommended)". An installer writes the
         hardened units now. The server takes its port from a system socket
         unit, so it keeps each client's source address, which its rate
         limits need. A rootless container image comes later, with the
         same socket activation. Not chosen: the image first (the
         infraternal agent can't run in a rootless container, so an image
         covers only the server and the app file server and needs a second
         install path).
   - *Amended (owner, 2026-12-17, #1144, B9):* the app file server part of
     the 2026-12-11 least-privilege amendment goes. Asked about merging the
     processes, kayg said "i think we already discussed merging them onto
     the new server and simplifying via process isolation or something?",
     and on the plan "agreed, simplify wherever possible".
     - The server reads the root-owned, read-only web files itself. The
       separate web-file service, its OS account and its unit are
       removed, and the server no longer passes every file through a
       second process. How it reads them is settled by the amendment of
       2026-12-18 below.
     - The protection that matters stays: the server's account cannot
       write those files.
     - Needs a plan and a strict review before code. No compatibility with
       the two-process layout (D548).
     - **Rejected:** keeping a second process only to read files.
   - *Amended (owner, 2026-12-18 ~11:20 IST, #1144, B9 Q1 (c); approved
     by kayg 2026-12-19):* the
     server answers from memory. Asked where the mapping from a web address
     to a file happens, kayg answered option (c) with "agreed".
     - The server loads the checked app files into memory once, when it
       starts, and answers every request from memory. A request never
       touches the disk, so a bug in mapping an address to a file has no
       file to escape to (the database and the TLS key stay out of reach).
     - Measured on perf01 and a fresh test VM with a real release build:
       the whole app in memory is 13.6 MB (9.6 plain, 1.8 brotli, 2.2
       gzip), about what the separate web service cost (12 to 14 MB). A
       small page takes 0.09 ms against 0.13 ms; a full first load of 395
       files takes 17 ms typical and 71 ms slowest, against 19 ms and
       128 ms. Server start to first answer is unchanged at 230 ms.
     - This is how D538's "holds in memory" is built; D538 otherwise
       stands.
     - **Rejected:** (a) keeping the separate web service (safest against
       a mapping bug, but keeps the extra process and account); (b)
       reading files from disk per request (a mapping bug could read the
       database or the TLS key).

437. **A device proves its ID with its enrolment key (owner, 2026-12-03,
     #580; extends D427 and applies D434):** when a client binds a Console
     sign-in to an enrolled device, it proves the device ID with a signature
     from that device's enrolment key. Verify the ML-DSA-65 + Ed25519
     signature before binding the sign-in. Removing the device also ends the
     Console sign-in bound to it.
     - **Rejected:** accepting a device ID on the client's word.

438. **macOS Secrets import can use verified encrypted swap (owner,
     2026-12-03, #609; amends D432):** a real import on macOS may continue
     when memory locking is unavailable if the importer confirms that swap
     is encrypted. Refuse the import if neither protection can be confirmed.
     - **Rejected:** refusing all imports on Macs that cannot lock memory,
       or accepting an import on the assumption that swap is encrypted.

439. **The credential proxy is generic and Community destinations are open
     by default (owner, 2026-12-03, #609, #643; amends D23, D148 and D415;
     follows D410):** "our credential proxy should be a generic credential
     proxy and shouldn't care about AI agents". Any program can use it
     with an approved credential. The proxy verifies the device signature
     on the approval itself. In Community a program with that approval
     may send the credential to any destination by default. An allow-list
     can narrow the destinations. The owner said, "they can exist but by
     default, at least on CE, the allow-list should include everything".
     The owner described the edition rule as
     "trusted by default on community, no trust in EE". Strict Enterprise
     controls are deferred.
     - **Rejected:** an AI-specific proxy, a destination allow-list that
       blocks by default in Community, and trusting the server's word in
       place of checking the device signature.

440. **A screen session closes on restart and offers a one-tap reconnect
     (owner, 2026-12-03, #146, #580; amends the reconnect parts of D387 and
     D432 for a session restart, builds on D208 and D431):** close the
     session with a clear reason. Offer a reconnect action that takes one
     tap. Automatic resume after a restart can come later if the product
     can prove the person is still the same. Full-screen capture is the
     Screen kind of Screen sharing. App is the kind for one app window.
     - **Rejected for this slice:** automatic resume across a restart.

441. **Relay permission has no time limit and the directory has its own key
     (owner, 2026-12-03, #580; amends D402 Q2 and Q3, extends D166 and
     D416):** the owner asked, "why have a time limit on this at all? what
     are we protecting against?" Relay permission has no lease expiry.
     Check permission again on reconnect. The coordinator signs the relay
     directory with its own dedicated key, certified by the deployment
     CA. Use the shared signature scheme in D434.
     - **Rejected:** a seven-day relay permission lease and reusing a key
       for signing the relay directory.

442. **An unknown split-DNS name fails temporarily if its resolver is
     unknown (owner, 2026-12-03, #580; amends D165 and the fallback in
     D197, follows D327):** when a name falls under a split-DNS scope and
     the node cannot identify the upstream for that scope, reply with DNS
     `SERVFAIL` so the client can retry. Known mesh names still resolve
     locally.
     - **Rejected:** sending the scoped query to the default resolver.

443. **Adding a second address joins the same host after both keys match
     (owner, 2026-12-03, #580; extends D181 and D416):** the owner answered
     "yes please". The new address joins the existing host when the
     machine proves both the same SSH host key and the same infraternal
     agent key.
     - **Rejected:** keeping duplicate entries when both keys match, or
       merging by name, address or only one key.

444. **VNC finds a saved password by address and supports manual links
     (owner, 2026-12-03, #223, #609; amends D293 and answers D432):**
     "match by address automatically, easily simple good ux; furthermore
     the user can associate a secret with a host by themselves by going
     to the item". The VNC client matches the target address to a saved
     Secrets item. The person can also link the item to a host from the
     item itself.
     - **Rejected:** making people link every saved VNC password by hand.

445. **Everyone a terminal is shared with sees its label (owner,
     2026-12-03, #209, #178; extends D178 and D187):** the terminal's
     program and folder label is visible to everyone who has access to
     the shared terminal.
     - **Rejected:** showing that label only to the owner or requiring a
       separate label permission.

446. **Refuse pre-update shells whose account was never recorded (owner,
     2026-12-03, #580; amends D426's direct reconnect rule and applies
     D433's update rule):** "no backwards compat needed". Leave the shell
     running. Tell the person in plain language that the product cannot
     confirm access to this terminal because it started before the
     update. Tell them to open a new terminal on the same machine.
     - **Rejected:** a compatibility path that asks the shim or node to
       recover the account for an old shell.

447. **The phone shows only the contextual bar while the keyboard is up
     (owner, 2026-12-03, #691; amends D387, D418, D423 and D432):**
     - **Controls.** Keep the sidebar button and machine pill fixed.
       The contextual strip scrolls sideways with small fades at the
       sides. The owner confirmed that "only navigation actions should be
       in the strip, other actions in the machine pill". The pill opens
       machine details and holds the other window actions.
     - **Edges.** The background covers the phone's safe areas. Make the
       top progressive blur much softer and keep it clear of the first
       terminal row. Remove progressive blur under the tab bar and at the
       bottom.
     - **Glass.** Remove the separate Lens experiment from the preview.
     - **Rejected:** keeping the tab bar visible with the keyboard up,
       a separate overflow button, bottom progressive blur and the Lens
       experiment.

448. **Claude job models and concurrency (owner, 2026-12-03, #685, #691;
     extends the UI audit rule in D427):** "Then always use Opus or Sonnet.
     Medium. never use fable subagents." UI and UX work uses Claude Sonnet
     5.5 at medium reasoning. Other Claude jobs use Opus 5.5 or Sonnet 5.5
     at medium reasoning. At most two Claude jobs run at once. For Codex
     jobs, use GPT-6 Luna at max for simple jobs and GPT-6.2 Sol at medium
     for complex jobs. Run independent jobs in parallel. A blocked job
     waits for the owner's answer.
     - **Rejected:** Fable, other Claude reasoning levels and a third
       concurrent Claude job.

449. **Machine identity: a passkey-signed roster is the authority; no CA key
     on the coordinator (owner, 2026-12-04, #763; replaces D133 and D168
     when its design and measurements land; extends D416 and D434):**
     The owner asked for a design both simpler and more secure than a
     renewal-only signer on the coordinator, and approved this one: "I love
     it!"
     - **Admission.** An administrator's passkey unlocks a signing key on
       their own device. That key adds the machine's key to the roster once,
       with the D434 composite signature. For unattended installs, a setup
       key that an administrator signed earlier (limited uses, expiry, tags)
       admits a machine without a person present.
     - **Trust.** A machine is trusted while its key is in the latest
       roster. There are no expiring machine certificates and no renewal,
       so a cold start locks nothing that existing machines need.
     - **Removal.** An administrator signs a new roster generation with a
       passkey tap. Every peer keeps the highest generation it has seen,
       passes it on, and refuses older ones. A peer fetches the roster on
       every reconnect.
     - **Why.** The coordinator holds no signing key, so whoever controls
       it can neither add nor renew a member. Renewal code and the
       coordinator CA go away.
     - **Accepted cost.** There is no automatic expiry as a safety net. A
       stolen key of a removed machine works only with a peer that still
       has an old roster.
     - **Before code.** A job writes the design (roster format, generation
       pinning and gossip, setup key limits, mTLS changes, migration from
       D168) and measures roster checks, which run once per generation, not
       per connection.
     - **Rejected:** a renewal-only signer on the coordinator plus setup
       keys (more parts, and a key on the coordinator); keeping D168 (the
       CA stays locked after a cold start until a passkey tap).
     - *Amended (owner, 2026-12-11 18:10 IST, #801): admins sign with
       device keys.* Part of "Adopt, kit optional" (D499). Genesis,
       admission and removal are signed with the admin's own composite
       device key (D434) in code the person installed: an app, the CLI or,
       for adding devices, the extension (D501). They no longer use a
       signing seed unwrapped by the passkey's PRF, or a passkey tap per
       removal. With web-only setup, genesis waits for the first app or
       CLI.
   - *Amended (owner, 2026-12-17, #1139, #1142, B6, B11):* two changes
     that finish this decision.
     - **B6, no server CA ("agreed!").** Devices are known only by their key
       in the signed roster. The server certificate authority, the 7-day
       device certificates, renewal, recovery, weekly rotation and the
       passkey unlock after a server restart are removed. D133, D168, D217
       and D285 retire when this lands. No compatibility with the CA era
       (D548). Needs a plan and a strict review before code.
     - **B11, the signed roster lives in the server database.** kayg said
       "agreed / if it lives inside the server, can the server not modify
       it?". A join then becomes one atomic save, which ends the orphan
       roster record gap and takes one fsync per join. The answer given: the
       server can change bytes wherever they are stored, but it cannot
       produce a valid roster. Every generation is signed by an admin device
       key, and every device checks the signature, keeps the highest
       generation it has seen and refuses older ones. The worst the server
       can do is withhold the newest list from a device that has not seen
       it. Needs a plan and a strict review
       before code; coordinate with #1134.
     - **Rejected:** a certificate authority kept for devices; storing the
       roster outside the database.

450. **Terminal permits in an outage, permit audit, and wiping proxy
     plaintext (owner, 2026-12-04, #580, #609; answers D426 and extends
     D439):**
     - **Offline pass.** A machine applies its last rules to a new terminal
       only during a coordinator outage that it saw itself, and only while
       its clock is trustworthy: "Only when the machine itself saw the
       coordinator go quiet, and its clock is trustworthy". After a reboot
       without reliable time, it refuses new terminals until the
       coordinator answers.
     - **Permit audit.** "Log when a session is let in and when it is
       cut". The audit records admission and every cut, not each 15-minute
       renewal.
     - **Credential proxy plaintext.** "Small wipe hooks in the HTTP and
       TLS libraries". Opt-in wipe hooks in the HTTP and TLS crates are
       carried as small pinned patches and offered upstream. The proxy wipes
       every received plaintext buffer after use. Grants stay off until the
       patches are reviewed and the proxy is measured end to end.
     - **Rejected:** offline passes after any missed renewal (a machine
       with a wrong clock could extend old rules); auditing every renewal
       (noise without new information); copying buffers out and wiping only
       our copies (the libraries' own buffers would keep plaintext).
     - **Amendment (owner, 2026-12-05, #609):** the proxy may open DNS, TCP
       and TLS to the service while the admission audit row is being synced;
       no key or request bytes leave before the row is durable. When a call
       fails after the service may already have run it, the CLI says the
       outcome is unknown and warns against retrying blindly (exact words
       through a short grill, D452). Copies of received plaintext made while
       sending (write buffers, forwarded headers) are wiped too.

451. **Release train and first-owner setup wording (owner, 2026-12-05):**
     - Production gets dev "as often as necessary after a test walk": each
       release goes to the test deploy first, is walked on desktop and the
       iPhone simulator, and the owner approves production.
     - The first-owner setup screen (#765, amends D26/D201 wording) shows
       the command first ("1. On the server, run: <command>"), then "2.
       Paste the token", uses the one word "token" on the screen and in the
       CLI, and says "Running it again replaces the old token." Owner:
       "please make sure to maintain our app aesthetic with motion".

452. **Every feature surface is grilled and mocked up before it is built
     (owner, 2026-12-05; sharpens PROCESS.md section 8):** "please make sure
     every feature surface needs grilling/mockups before it is implemented".
     No screen, sheet, menu, row or other user-facing surface goes into the
     product until its design grill is answered and the owner has seen its
     mockup in the shell preview. Backend work may still start after the
     backend grill. A job that finds an ungrilled surface stops and reports
     it as a question.

453. **Feedback reports: picture, drawing and voice, kept private (owner,
     2026-12-05, #773; amends D281):**
     - **Scope.** A report holds a picture of the app taken inside the page,
       drawing on it, and a voice note. Screen recording comes later, on
       desktop only, measured first (iPhone Safari cannot record the screen;
       recording in Chromium raised p95 frame time to 27-59 ms).
     - **Destination (amends D281).** A report goes to the server owner's
       Inbox. A copy goes to the project only if the person opts in, and it
       is private, not a public discussion. Own reports go to a history in
       Settings; other people's go to the Inbox.
     - **Voice.** Speech becomes text on the device with moonshine-tiny,
       only after its licence passes the AGPL check and it runs on a real
       iPhone. English first.
     - **Masking.** The Inbox copy hides text that matches secret patterns
       with solid blocks (never blur); the project copy hides all terminal
       text.
     - **Defaults.** The picture is taken when the report toolbar opens. No
       shake to report (a live motion sensor breaks the zero idle work
       rule). Reports are kept 90 days; limits are 1.5 MB per picture,
       2 minutes of voice and 4 MB per report. Sending needs no passkey tap.
     - The report surfaces follow D452: grill and mockup first.
     - **Report screens (owner, 2026-12-05):** started from search, the
       version pill, a desktop shortcut and a "Report a problem" row in the
       phone's account sheet (no permanent button, as in D281). The report
       opens as "just another foregrounded window with the feedback reports,
       which is full-screened": a window kind of its own, maximised and in
       front. Voice is tap to start, tap to stop, with editable text live.
       One review step shows exactly what leaves; the private project copy
       is off by default. The server owner can mark a report Seen or Fixed
       and write one reply, which the sender sees in their history.
     - **Tokenizer (owner, 2026-12-05):** moonshine-tiny's tokenizer, which is
       the Llama 1/2 tokenizer labelled MIT by Moonshine, is accepted under
       that MIT label and served from the person's own server, with a note
       in the third-party notices (#773).
     - **Rejected:** public GitHub Discussions for reports with pictures and
       voice; picture-only first; a browser speech API (Chrome sends audio
       to a vendor by default).

454. **Liquid glass bend outside Chromium is measured, not assumed (owner,
     2026-12-05, #691):** the edge bend runs in Chromium. For Safari
     (including the iPhone app) and Firefox, a job measures a WebGL2
     renderer of our own at 120 Hz on real Safari and Firefox. It ships only
     if it holds 120 fps with no dropped frames; until then those browsers
     get the glass without the bend. Rejected: the page-copy path in Safari
     (1.52% late frames against 0.75% without glass) and Chromium-only for
     good.
     - **Amendment (owner, 2026-12-05): blur follows the system's Clear look.**
       Under Liquid glass the blur matches the system's Clear setting (about
       4 px), so text behind a bar stays a faint ghost: "Match SwiftUI: ~4
       px, text stays a faint ghost". The owner keeps the system slider on
       Clear. This replaces the TASTE row "Glass shows colour, never
       legible text" for Liquid surfaces only; plain glass keeps it.
     - **Real or nothing (owner, 2026-12-05):** "if liquid glass on the web
       is not real, real like apple's liquid glass on their devices with
       refractions, light bending, etc, we might drop it." Liquid glass ships
       only if it refracts and bends light where the person uses it (the
       iPhone app is Safari), at 120 fps. If the WebGL2 measurement fails,
       the orchestrator brings the owner the choice to drop the Liquid option.

455. **Secrets item fields (owner, 2026-12-05):**
     - **Custom fields.** Any item can add fields of any type: text, hidden,
       URL, email, phone, one-time code (live, with a countdown ring), date,
       note and file, reordered by drag.
     - **Show large.** Every field's menu has "Show large": full screen,
       monospace, one character per cell with its position number, and
       digits, letters and symbols in different colours. Hidden fields need
       a reveal first.
     - **Show as QR.** Next to it, "Show as QR" makes a QR code on the device
       when asked. Hidden fields only after a reveal; the code hides when the
       app loses focus.
     - These surfaces follow D452: grill and mockup first.
     - **Rejected:** fixed templates only; a bigger font in place; a QR code
       always visible on the item page (it shows secrets to any camera).

456. **GotaTun is the only mesh engine; kernel WireGuard is removed (owner,
     2026-12-05, #260; amends D169, D346 and D384):**
     - **Owner's words.** "WTF lol that should have been the case when we
       switched to GotaTun", answering whether to remove the kernel
       WireGuard fallback.
     - **One engine.** Every machine runs the GotaTun userspace engine.
       The per-machine kernel opt-out from D346 and the
       `INFRATERNAL_MESH_ENGINE` variable are removed. The netlink kernel
       WireGuard driver from D169 is deleted. Netlink stays for TUN links,
       addresses and routes.
     - **Update path.** A stored "kernel" engine record is replaced at the
       next start. A kernel link left by an earlier version is retired once:
       its marker and device key must both be keys this installation can
       prove, its private key becomes the GotaTun key, and the link is
       deleted, so peers see the same public key. A link marked with our key
       but holding another key is refused with a notice that names the link
       and the command to remove it. This one-time code goes once every
       machine has updated.
     - **Enforcement.** GotaTun enforces access in userspace (D384). The nft
       table stays an optional kernel guard only.
     - **Rejected:** a hidden kernel fallback (two engines double the test
       matrix for no product gain), and refusing to start a node with a
       kernel record (an update must not break a working machine).

457. **ring is removed everywhere, the browser included (owner, 2026-12-05,
     #755; supersedes the browser exception of the 2026-12-04 choice 3a):**
     "remove ring everywhere" ("deprecated anyways"). Native builds use
     AWS-LC (D434). The browser channel uses the owner's choice e from the
     same day, "agreed": libcrux for post-quantum operations plus dalek and
     RustCrypto, and GotaTun's RustCrypto backend in the browser. cargo-deny
     bans ring. A browser build has no C compiler, so a C dependency fails
     the build.
     - **Rejected:** keeping ring only in the browser WASM build (3a), and a
       separate crypto stack per browser crate.
     - **One recorded exception (owner, 2026-12-10, #855):** quinn-proto
       lists ring as an unconditional wasm32 dependency, so ring appears in
       the resolved wasm32 graph of the crates that use QUIC (the infraternal
       agent's `remote` feature and infraternal-link's `quic`). Those crates
       are never built for wasm32, and no shipped build contains ring.
       cargo-deny allows only this path (`wrappers = ["quinn-proto"]`) and
       still bans quinn-proto's ring features. The exception ends when a
       Quinn release carries the upstream fix (Quinn #2930); the wrapper is
       then removed. No crate built for the browser may depend on QUIC.

458. **Liquid glass is dropped (owner, 2026-12-06, #691; ends D454):**
     "agreed", to dropping the Liquid glass option after the bend outside
     Chromium did not hold up under D454's "real or nothing" rule. There is
     one glass material for every surface. The Liquid glass toggle, its tint
     slider and the lens and refraction code are removed. The Transparency
     levels (Solid, Frosted, Tinted, Clear) keep their own blur. The phone's
     bars use the light Clear blur (about 4 px) that Liquid gave them, and
     their tint adapts: 44 % at rest, raised or solid only where the page
     behind needs it for 4.5:1 contrast.
     - **Rejected:** keeping Liquid in Chromium only (a look that depends on
       the browser), and one blur strength for every level (it would make
       the Transparency setting do nothing).

459. **The phone drawer lists every section (owner, 2026-12-06, #691):**
     "b": the phone drawer lists every section, as the desktop sidebar
     does. The Inbox sits below the list. Every row is 44 px high and
     tappable.

460. **Terminal sign-in shows match words and where the request came from
     (owner, 2026-12-06, #768; extends the terminal sign-in of D311):**
     "agreed". The terminal and the approval page show the same three words,
     derived from the user code and the terminal's private poll token. A
     link from someone else's sign-in shows words your terminal does not
     show. The page says "Asked N min ago from <address>", and a caution
     note appears when the request is older than 2 minutes or came from
     another address. The words protect against a swapped link, not against
     a person who started no sign-in; for that, the page says to approve only
     a sign-in you started. The passkey tap stays the real approval.

461. **The push signing key lives in a 0600 file (owner, 2026-12-06, #770):**
     "agreed", and the owner asked "why not PQC?". The Web Push VAPID key
     moves out of the database into `<data dir>/push-vapid.key` (mode
     0600, written atomically, read without following links). The server
     refuses a key file other accounts can read. Web Push fixes the
     cryptography (RFC 8292 and 8291: P-256), so this key cannot be
     post-quantum; under D434's platform limits it stays classical, and a
     push message carries no content: only a type and a random id, with the
     content fetched over post-quantum TLS. A server backup or move must
     include the key file, or every browser has to subscribe again.

462. **The browser extension links through the admin window (owner,
     2026-12-06, #580; applies D333):** "agreed, most things should be
     covered by the admin window". Approving a browser extension needs a
     fresh admin window, like other sensitive changes. A closed window
     answers that the window must be opened first.

463. **A revoked API key keeps its own rate bucket (owner, 2026-12-06,
     #580):** "agreed" (choice a). After revocation, requests with that key
     are limited in a bucket of their own, keyed by a per-window hash held in
     memory only. Neither the bearer nor its verifier is stored. They do not
     share the bucket of unknown bearers.
     - **Rejected:** moving revoked keys into the shared unknown-bearer
       bucket (one leaked old key could use up everyone's unknown-bearer
       budget).
464. **Coding ligatures are on by default in the terminal (owner, 2026-12-05,
     #691; supersedes the terminal part of D175):** "check which fonts have
     ligatures, enable by default". The terminal draws coding ligatures on
     the cell grid. A per-account Ligatures switch (with the per-device
     override) turns them off. The font list marks which fonts form them.
     D175's rule that the terminal shows ligatures only where every glyph
     stays on its cell no longer applies. Where the switch lives is still
     open (Z35).
     - **Rejected:** keeping terminal ligatures off by default (against the
       owner's words).
465. **"Machines" is the one word for managed machines (owner, 2026-12-07):**
     "Machines" (choice between the web's "Hosts" and the TUI's
     "Machines"). Every user-facing text in the web app, CLI, TUI, iOS app
     and docs says machine/machines. "infraternal agent" stays the name of
     the host daemon. API field and scope names are a separate question.
     - **Rejected:** "Hosts" (the TUI and the owner use "Machines");
       keeping both (one product, one word).
466. **A node's outside reachability answer is trusted through its mTLS
     channel, not signed (owner, 2026-12-07, #705):** "if it already is
     proven which node it's coming from then why ask". The answer arrives
     on the node's own mutual TLS channel with the hybrid key exchange,
     which already proves the node. No node signing key is added for it.
     - **Rejected:** an ML-DSA-65 + Ed25519 signing key per node to sign
       each answer (a new crypto piece that proves nothing more).
467. **A damaged secrets audit log is set aside, never erased (owner,
     2026-12-07, #609):** "agreed". If a zero byte sits inside the
     committed part of `audit.jsonl` (only disk damage can cause it), the
     file is renamed `audit.jsonl.damaged-<UTC time>`, a fresh log starts
     with a row that names it, and the listing says an earlier log was set
     aside. Acknowledged rows are never overwritten.
     - **Rejected:** stopping all logging until a manual repair (the proxy
       would run unlogged); zeroing the rest of the file (erases evidence).
468. **The offline surfaces are approved; components are collision and
     space aware (owner, 2026-12-07, #769):** "approve but move phone toasts
     up such that it does not cover anything, please make sure generally
     that components are collision and space aware". The four offline
     surfaces ship as mocked: the offline copy toast, the "changes not sent
     yet" toast, refusal toasts and Settings > Storage with "Remove offline
     copy". Every floating component (toasts, sheets, menus, popovers)
     places itself in free space and never covers another interactive
     element, the tab bar, the dock strip, an open sheet or the keyboard.
     - **Rejected:** fixed toast positions (they covered the window strip
       above the dock on the phone).
469. **"Hosts" is the one word for managed machines (owner, 2026-12-07;
     supersedes D465):** "let's use "Hosts" globally rather". Every
     user-facing text in the web app, CLI, TUI, iOS app and docs says
     host/hosts. API scopes stay hosts:*. "infraternal agent" stays the name
     of the host daemon.
     - **Rejected:** "Machines" (D465, reversed the same day by the owner).
     - *Amended (owner, 2026-12-11, #801): "devices" replaces "hosts".*
       "please use devices, hosts is a very vague word for normies", then
       "Everywhere (amend D469)" (kayg, 2026-12-11 15:06 IST). Every
       user-facing text in the web app, CLI output and help, TUI, iOS and
       macOS apps and docs says device/devices for a computer a person
       manages. Code identifiers, API and protocol field names and scopes
       (`hosts:*`) stay as they are. "Machine" stays out of user copy.
       "infraternal agent" stays the name of the daemon on a device.
       Existing copy changes in its own lane after this amendment lands.
       Rejected: keeping "hosts" in user copy.
     - *Amended (owner, 2026-12-12 20:41 IST, #934): scope ids say devices
       too.* Shown the plain scope labels, kayg said "I thought we were
       replacing hosts with devices generally because devices sounds way
       more approachable than hosts, and I still see a few permissions with
       hosts instead of devices."
       - The scope ids `hosts:read`, `hosts:write` and `hosts:join` become
         `devices:read`, `devices:write` and `devices:join`. Every scope
         shows a plain label.
       - This replaces "scopes (`hosts:*`) stay as they are" above. Other
         code identifiers and API and protocol field names still stay.
       - No compatibility alias: keys with the old ids sign in again.
470. **Feedback voice notes are sent as text only (owner, 2026-12-07,
     #773):** "ofc, agreed". The recording becomes editable text on the
     device and the sound is discarded. The review step says "Voice is sent
     as text only".
     - **Rejected:** sending the sound as well.
471. **Secrets field display details (owner, 2026-12-07, #776):** "agreed as
     long as you mean hidden in view". A concealed field (password, card
     number, setup key) stays in its row, masked in place, with a Reveal
     control; "Show large" and "Show as QR" first show a cover with Reveal.
     The one-time-code ring repaints twice a second only while visible. A QR
     of a one-time code needs Reveal first. File fields have no "Show large"
     or QR. Rows reorder only in Edit mode. The QR limit rises from 213
     bytes to about 1 KB with low error correction.
     - **Rejected:** hiding concealed fields from the view; smooth per-frame
       ring repaints; a 213-byte QR limit.
472. **The Ligatures switch sits under the terminal font (owner,
     2026-12-07, #691; closes Z35):** "it would be weird if fonts lived in one
     place and ligatures lived in another". UI text always shows ligatures
     (D175). The terminal Ligatures switch sits directly under the terminal
     font picker, per account with the per-device override.
     - **Rejected:** a separate Terminal > Display location.
473. **The TUI ships directly (owner, 2026-12-07, #768):** "you can publish
     it directly ... because the only user is me". After its style pass and
     gate, `infraternal tui` merges and ships in the host install packages.
474. **Web Push uses the standard RFC 8291 encryption until a post-quantum
     successor is standardised (owner, 2026-12-07, #770; exception to D434):**
     "as long as this is the standard ... fine by me". RFC 8291 is still the
     published standard; draft-thomson-webpush-hpke-00 (July 2026, HPKE with
     an optional PQ KEM) is a draft. The payload stays a fixed title and a
     random id (D461). Revisit when the HPKE draft is published and browsers
     ship it.
     - **Rejected:** no Web Push until browsers offer PQ.
475. **Nothing depends on the app being in the foreground; "Command
     finished" uses a content-free signal (owner, 2026-12-07, #770):**
     "agreed" and "nothing should depend on the user having the app
     foregrounded". When a command ends, the shim tells the infraternal
     agent, which tells the server that session X ended at time T; the
     server sends the push (fixed title and random id, D461). The command,
     its output and its exit status stay end-to-end. The server learns
     nothing it cannot already infer from the session's traffic. Every
     feature must keep working while no window is open or foregrounded.
     - **Rejected:** notifications only while a window is open.
476. **GotaTun spins briefly before parking when idle, on Linux (owner,
     2026-12-07, #260, Z33):** "agreed". On by default on Linux with 2+
     engine workers: up to 250 µs of spin before park, only after an idle
     period, with the back-off that stops arming after 8 wasted spins. No
     setting. Off on macOS, iOS and Windows. Measured: idle echo
     225.7 -> 201.2 µs; idle CPU unchanged; extra CPU only for a steady
     light trickle, capped by the back-off.
     - **Rejected:** keeping park-only (slower first packet after a pause).
477. **Hosted instances on infraternal.cloud, as a capped pilot (owner,
     2026-12-07, #784; amends D2):** "agreed" to J1961 Q1, Q3, Q5, Q6, Q8 and
     "yes, after untrusted server" to Q9. Details:
     - One isolated instance per person or team at
       `<name>.my.infraternal.cloud` (the owner's proposal), running the same
       AGPL Community release, with an export path to self-hosting.
       Sign-up, billing and fleet tools live in `kayg/infraternal-enterprise`
       (D277).
     - Isolation does not depend on the Public Suffix List: per-host passkey
       RP IDs, `__Host-` cookies, same-origin checks, published apps on a
       separate domain. `my.infraternal.cloud` is submitted to the list once
       the pilot has users.
     - One certificate per instance; TLS ends inside the instance; the edge
       routes by name without decrypting.
     - Public HTTPS uses classical certificate signatures as a named
       browser limit under D434, with the hybrid X25519MLKEM768 key exchange
       always; move to post-quantum certificates when browsers accept them.
     - Hosted instances start only after the untrusted-server work (D432)
       removes the path through the server, so the operator sees no
       terminal or window traffic.
     - Open: whether the chosen name is the permanent address (Q4); settled
       by the amendment below.
     - **Rejected:** keeping D2 as written; waiting for the PSL; one wildcard
       certificate at a decrypting edge; starting before D432.
     - **Amendment (owner, 2026-12-09, #784, G3):** "agreed" to Q4 (a). The
       name a person picks is the address (for example
       `kayg.my.infraternal.cloud`). A rename is a move to a new address
       (D478). A released name is never given to anyone else.
       - **Rejected:** a permanent random address with the chosen name only
         inside the app.
478. **"Move to a new address" (owner, 2026-12-07, #784):** "agreed" to
     J1961 Q7 and Q8, for self-hosted and hosted servers. Each browser hands
     its keys and session over through the old address during the move
     window with no tap; each person creates one new passkey (one tap).
     Until then old passkeys work at the new address through WebAuthn
     Related Origin Requests. QR or recovery key is the fallback. The window
     ends when the owner ends it, at the earliest when everyone has moved or
     after 30 days; the server lists who and what still uses the old address.
     - **Rejected:** Related Origin Requests only (the old address would serve
       its list forever); a clean break (D113's 24-hour wait for everyone);
       a fixed 30-day window.
     - **Amendment (owner, 2026-12-08, #784, J1971 mockup Q1-Q5):** our own
       instance moves from ssh.kayg.org to kayg.my.infraternal.cloud with this
       feature ("build the D478 feature and move with it"; no manual move).
       - **M1, early end:** "Allow early end." The owner can end the move
         window at any time, after seeing who would lose access, with one
         passkey tap. This replaces "at the earliest when everyone has moved
         or after 30 days".
       - **M2, new passkey at once:** "Required at once." The first sign-in at
         the new address makes you create the new passkey before anything
         else. No "Later", no reminder banner. Related Origin Requests still
         carry that first sign-in. Restated by the owner on 2026-12-09
         (#784, G2): "agreed on all except M2, we shouldn't delay making new
         passkeys".
       - **M3, recovery wait stays:** "Keep D113's 24 h wait" for a
         recovery-key sign-in during a move. The QR from a signed-in device
         is the quick path.
       - **M4, handoff screen:** the old address shows a short handoff screen
         naming the new address, not a silent redirect.
       - **M5, two taps:** one owner passkey tap to start the move and one to
         end it.
     - *Amended (owner, 2026-12-11 14:36 IST, #801): how passkeys move.*
       kayg answered "agreed" to "(ii) recovery words typed in the app,
       where words exist. Otherwise (i), one last unlock on the old
       address", with the account key rotated afterwards (the V2 decision
       paper, row 4).
       - The account's old passkey wrap opens with the recovery words where
         the person has them (the kit is optional, D499). Otherwise it opens
         with one last unlock on the old address, which shows the account
         key to that address once. Then the person creates the new passkey,
         and the account key is rotated.
       - Related Origin Requests with PRF, which the first sign-in above
         relies on, is unverified; the words or the last unlock are the
         paths that don't need it.
       - Our own move from ssh.kayg.org to `kayg.my.infraternal.cloud` uses
         this.
479. **Jumbo tunnel MTU gets a later study (owner, 2026-12-07, #787):**
     "agreed" to J1970 Q3. A larger tunnel MTU gave +44% (MTU 8920: 9.0
     against 6.24 Gbit/s on the perf VM), but only where the path carries
     jumbo frames. A later job studies path detection and fallback before
     any product change.
     - **Rejected:** studying it now; never using a larger MTU.
480. **Multi-buffer AVX-512 ChaCha20-Poly1305 is deferred (owner, 2026-12-07,
     #787):** "agreed" to J1970 Q4. It would add a second C crypto library
     for at most 15-20% on AVX-512 CPUs, and nothing on Zen 2 or Apple.
     - **Rejected:** testing it now.
481. **Faster development: mockups in the product, a merge train, faster
     gates (owner, 2026-12-07, #691):** the owner asked why the mockup took
     so long to reach the product shell (J1951: 14 h from start to merge, of
     which 5 h re-merging dev after it moved) and agreed to all five
     recommendations:
     - Mockups are built inside the product shell from real `packages/ui`
       components, behind a flag, with mock data. Approval turns the flag on;
       there is no separate port. Amends D452's order only in where the mockup
       lives: research, grill, mockup, approval, then the slice.
     - Branches reach dev through a merge train: a job gates its branch once;
       the merge queue gates dev plus the waiting branches in order, in
       batches, and splits a failing batch to find the cause. Jobs stop
       re-merging dev and re-gating.
     - A job measures where gate time goes and cuts it, target 30 minutes or
       less (reuse build output, split rows across hosts, browser rows only
       when web files change).
     - The test server is updated to dev after every merge, and the owner
       journeys run after each deploy.
     - The iPhone Simulator walk on std becomes a script every UI branch can
       run.
     - **Rejected:** separate mockup code; every branch chasing dev with a
       gate on its exact merged head; manual test deploys and phone walks.
482. **GotaTun past 10 Gbit/s: the plan (owner, 2026-12-07, #787):** "agreed"
     to J1970 G1, G2, G5 and G6.
     - The scaling run at 2 and 4 cores per end borrows build01 for about an
       hour (10 ARM cores, no SMT), with its gate slots held.
     - Then a lanes prototype (several pipelines per tunnel, one byte limit
       across lanes). The TUN adapter is a foundational choice: measured
       candidates go to the owner first.
     - io_uring and AF_XDP leave the 10 Gbit/s plan (system calls are under
       10% of the cost).
     - Standalone fork fixes are offered upstream one at a time, starting
       with G02 ("one bad frame does not stop a direction").
     - The owner asked why two VMs with a virtual NIC would not do: J1140
       measured the cross-VM virtio link at about 3 Gbit/s, so it would
       measure the link, not the engine.
     - **Rejected:** a 25G two-machine rig now; io_uring/AF_XDP spikes;
       keeping every patch private.
483. **Local-feel typing (owner, 2026-12-07, #786; amends D130):** "agreed"
     to J1966 T1-T8.
     - Letters are predicted on every link where prediction is safe, not
       only from about 60 ms, and also when a key is still unconfirmed after
       250 ms.
     - Prediction grows to zsh redraws first, then arrows and Enter, using the
       shell's OSC 133 prompt marks so a guess never writes over output.
     - One Rust prediction engine serves web (WASM), TUI and iOS, only if
       one call stays under 2 ms in the browser.
     - Keystrokes are sent twice as QUIC datagrams on the infraternal agent
       leg and native clients on lossy links; the browser stays on WebSocket
       (D63).
     - The SQLite write for each key's acknowledgement is measured before
       any change. A direct client-to-host path waits for a relay-detour row
       in the latency report.
     - A predicted letter looks like a real letter; above 160 ms of wait it
       gets a faint underline (mockup first).
     - **Rejected:** keeping the 60 ms threshold; letters only; one engine
       per client; building the direct path first; always dim letters.
484. **Background-first details (owner, 2026-12-07, #785; amends D312):**
     "agreed" to J1968 Q3-Q8.
     - Background notices: session end now, then each command of 10 s or
       more, signalled by our own OSC 133 shell integration. Command text,
       output and exit status stay end-to-end (D475).
     - Layout edits made offline go into the offline edit queue (#769); no
       more "keep this tab open".
     - Chromium Background Sync sends queued changes from a closed tab only
       if the queue stays sealed; Safari and Firefox send on next open.
     - Host removal joins "Approval needed"; "Account recovery started" is a
       security push that cannot be turned off.
     - The iPhone push relay (D38) waits for the owner's Apple key step.
     - A browser tab or extension stops being a mesh peer in the background:
       a named platform limit, said in the UI.
     - **Rejected:** session end only; D312 as written; keeping Chromium
       peers alive with an offscreen document.
485. **Shared Rust client core on the web (owner, 2026-12-07, #781; amends
     D238):** "agreed" to J1964 C1-C6, with the owner's condition: "for the
     ts -> rust move for a larger / more reusable client core please heavily
     measure that it only results in increased perf, never lower".
     - The web app may run the Rust client core for logic. The D88 wire codec
       and the terminal frame path stay in TypeScript.
     - First the words bundle, then the app-shell layout core (D418); the
       terminal session state machine is measured before it moves.
     - Binding rule (ENGINEERING.md): state lives in Rust; the web receives
       row numbers and one string per screen, never a call per row.
     - One client-core module, loaded after the first paint.
     - TypeScript types from Rust: three generators are measured, then the
       owner picks.
     - Every move ships with a before/after benchmark in Chromium and
       Mobile Safari (first use, steady calls, memory, bundle size). A move
       that is slower or larger on any of them does not merge.
     - **Rejected:** keeping D238's TypeScript-only web logic; per-row calls
       across the boundary.
486. **OIDC sign-in (owner, 2026-12-07, #783; amends D150 and D154):**
     answers to J1962 Q1-Q8:
     - One generic OIDC path with presets for authentik, Google and Apple,
       and more presets "where it makes sense".
     - An OIDC session may open the admin window (owner chose b).
     - OIDC-only accounts are allowed; a passkey is optional (owner chose b).
     - OIDC never recovers an account.
     - A provider account is linked by issuer plus subject only, never by
       email, through an invite or in Settings behind a tap.
     - A removed person is cut off by provider push where offered plus a
       daily recheck, instead of D154's 5-minute recheck with stored refresh
       tokens.
     - Community: accounts by invite or link; Enterprise: from provider
       groups.
     - Open: how hosted instances use Google and Apple (Q7, "needs to be
       fleshed out more"); the client library (Q9) is the owner's choice
       after measurement.
     - **Rejected:** authentik-only; a passkey tap for the admin window
       after OIDC sign-in; passkey-required accounts; email linking; the
       5-minute recheck.
487. **One tab bar on the phone: the window bar (owner, 2026-12-07, #691):**
     "agreed" to J1957 option A: a round section button, then the window
     pill with the keyboard toggle and previous/next, then Search. The round
     button opens the drawer with every section and the Inbox (D459); Close
     moves into the pill's menu. Bottom bars go from 132 to about 66 px.
     The owner asked to see how tapping the left (section) button animates
     to show the rest before it ships: a mockup of that motion comes first.
     - **Rejected:** B, tabs that name the window (conflicts with D447,
       animates the open tab's width); C, the window pill on top (a top bar,
       against D418); keeping two bars.
488. **Sidebar and content tone: soft (owner, 2026-12-07, #691):** "soft"
     (J1960 option A). On the solid background the sidebar takes the soft
     tone (Ink #121316, Paper #fefefc); gradient and shader looks are
     unchanged. Today's Paper sidebar (#ededec) fails AA for the quietest
     text, and the soft tone must pass AA for every text step in all themes.
     - **Rejected:** clear, raised, keeping today's tone.
489. **Client core: web words stay in TypeScript, one wording, ts-rs (owner,
     2026-12-07, #781; follows D485):** "agreed" to J1988 Q1-Q4. The Rust
     words bundle in WASM gave the same words but was worse on download
     (11.6x), first use (9 ms Chromium, 48 ms Safari), each call (8-21x) and
     memory, so under D485 it does not ship on the web.
     - The web keeps its words in TypeScript. One shared test-vector file
       (inputs and expected words) is read by both the TypeScript and Rust
       tests, so the copies cannot drift. TUI, CLI and iOS use the Rust words.
     - Where copies disagree: compact "5m ago" in rows, long "2 hours ago" in
       sentences, both rounding down; byte sizes in decimal units (kB).
     - Next slice: measure the D418 app-shell layout core with the same stop
       rule.
     - TypeScript types from Rust are generated with ts-rs.
     - **Rejected:** WASM words on the web; tsify (56 errors on our types);
       typeshare (cannot read our externally tagged enums).
490. **Faster release builds, same binaries (owner, 2026-12-07, #780; adds to
     D481):** the owner asked to cut the hour a deploy build takes and chose
     the recommendations. One deploy today runs five static release builds
     (server, host payload x2 architectures, session x2) one after another,
     each with fat LTO and `codegen-units = 1`, from an empty target in the
     Nix sandbox on a loaded host.
     - Dependencies are built once per Cargo.lock as their own cached step,
       so a deploy compiles only our crates.
     - The five pieces build in parallel on the matching hosts (aarch64 on
       build01, x86_64 on compute01) in a reserved slot.
     - Automatic test deploys build only the pieces the test server uses.
     - Fat LTO and `codegen-units = 1` stay for every build, including test
       deploys, so the test server runs the exact binary that ships.
     - **Rejected:** thin LTO for test deploys; changing production's
       optimisation level.
491. **The server is untrusted for content and authority (owner, 2026-12-08,
     #801, Q1–Q8; supersedes D8, D246 and the D416 trust line; builds on D427,
     D432, D437, D449):** the server is trusted to stay up and to hold the
     metadata listed in `docs/design/untrusted-server.md` §3. It cannot read
     traffic or stored data, and it cannot grant access. The owner's answers,
     2026-12-08, quoted from the form:
     - **Q1, trust model:** "Untrusted: content + authority". Meaning: D8
       and the D416 trust line no longer hold; no path may show the server
       content, and the server alone can admit no one.
     - **Q2, web app integrity:** "Extension verifies, no plain-tab note",
       and "every server serving its own is maybe a better model for ease
       of use with pass keys". Meaning: each server serves its own copy of
       the signed web app; the extension hashes it against the signed
       release manifest and a public release log and shows verified or a
       stop; a plain tab shows no note.
     - **Q3, permit authority:** "Your device signs each open". Meaning: a
       terminal open carries the person's enrolled device-key signature
       (D437), which the node checks against the roster; the permit
       publisher alone cannot admit anyone.
     - **Q4, rules:** "Admin device signs, silently". Meaning: rule, tag,
       role, publish and proxy changes are signed by the editing admin's
       device key with no extra tap; nodes refuse unsigned rules.
     - **Q5, screen sharing transport:** "Measure tunnel vs WebRTC".
       Meaning: a job measures frames inside the WireGuard tunnel against
       WebRTC on the Mac VM before anything is chosen.
     - **Q6, fallback after the server path:** "i thought i was pretty
       clear about no backwards compat". Meaning: no exemption and no
       opt-in "server can see" mode; hosts without the node service (the
       server's own host, rootless hosts, macOS hosts) end the tunnel
       themselves before the server path is turned off.
     - **Q7, metadata:** "Minimise now too". Meaning: the metadata list is
       documented, and coarser session times, relay padding and encrypted
       machine names start now, each measured against latency.
     - **Q8, iOS direct lane:** "Measure AWS-LC vs mesh-only". Meaning: a
       job measures AWS-LC built for iOS against iOS reaching hosts only
       through GotaTun before anything is chosen.
     - **Rejected:** untrusted for content only, with the server keeping
       authority (a forged permit reads the shell over the "end-to-end"
       path); keeping D8 with D427 as a goal; a separate web origin for the
       app; a plain-tab notice; any exemption or opt-in server-visible mode.
     - *Amended (owner, 2026-12-11, #801): the server reads nothing.* On
       what the server can still read and the server hiding changes, kayg
       said "i suppose we can easily fix the first one but what about the
       second?" (16:02 IST), then "that path should not exist, it should
       not be possible for the server to read anything?" (17:10 IST, also
       D422). The orchestrator took that as the goal for every item the
       server can still read and listed them for kayg with rough costs;
       kayg answered "if you'd asked neon medium to review, it would
       literally tell you this is 1 day's worth of work" (17:20 IST) and
       removed no item. The orchestrator's decisions summary to kayg at
       18:00 IST said "Everything the server can still read today becomes
       unreadable: terminal streams, canvas, device names, audit, settings
       and screen share", with no objection.
       - Terminal streams, canvas, device names, the audit log, settings and
         screen share all become unreadable to the server. This list was
         the orchestrator's reading; kayg confirmed it on 2026-12-11 at
         18:45 IST ("Server reads nothing").
       - This goes further than Q7, which only minimised metadata.
     - *Added (owner, 2026-12-11, #801): no on/off switch.* Asked whether
       a mode that trusts the server should be the default, with protection
       opt-in, kayg said "nah, i don't think we should have this on or off,
       we hsould just make it very secure by default and have it be
       extremely convenient". Protection has no switch; effort goes into
       making each step lighter inside the boundary.
     - *Added (owner, 2026-12-11, #893): the server path goes before its
       replacements.* kayg chose "Cut it now, accept the outage" (see D422).
       Q6's order, where devices end the tunnel themselves before the server
       path is turned off, is reversed: the path is removed first, and the
       iPhone and Mac apps, macOS devices, the server's own device and
       screen sharing stay without terminals or screens until their private
       paths land.
     - *Amended (owner, 2026-12-12 21:11 IST, #926, #801): Q4 in a browser
       needs an authenticate.* Asked how an admin's rule and role edits
       made in a browser tab take effect, kayg chose "Authenticate in
       browser (Recommended)".
       - An admin change made in a browser applies after the person
         authenticates again in that browser (D504). It is not left
         pending for an installed app to sign.
       - Changes from the apps and the CLI keep Q4's "Admin device signs,
         silently".
492. **Sidebar: a host's sessions are its children, and a tap on the host
     folds them (owner, 2026-12-08, #691):** on production, "shouldn't shell
     be indented under hd01? if it belongs to it?" and "please make the
     sidebar start from the top insead of being center aligned". Asked how a
     host folds, the owner chose "Tap folds" (J691s option c).
     - In the sidebar a session sits one level under its host, on a branch
       that hangs from the host. The list starts at the top of its block at
       every height, never centred.
     - Tapping a host row folds or unfolds its sessions. The fold is kept
       per host on each device. Return and Space fold too; Left folds, Right
       unfolds. The motion is the shared ease-out (at most 300 ms), and
       instant from the keys.
     - Opening the machine moves to the host row's menu ("Open machine"; a
       long press or right click opens the menu). This amends, for the
       sidebar only, the 2026-12-06 answer that a tap on a host's name opens
       that machine.
     - **Rejected:** no per-host fold; a separate chevron beside the name.
493. **`infraternal windows` puts things on your screen (owner, 2026-12-08,
     #797; amends D314's canvas bullet and its `split`/`close-window`
     renames, keeps D288's boundaries):** asked with full context, kayg
     answered "but we still do have a canvas? how do we grill this?" and
     then, on the name: "the iphone can show splits and calling it canvas
     right now sounds wrong because we did move from the infinite canvas to
     the niri like canvas, what other name do you suggest? canvas is i guess
     for any window, sessions for terminal windows right now right?"
     - **Name: `windows`** (chosen over `workspace` and `screen`).
       `sessions` are terminal sessions on a host and run with no screen;
       `windows` are anything on your screen, the word the app uses for its
       tiles (D418). Verbs: `infraternal windows` (list), `windows open
       <host>:<session> [--beside|--below <window>] [--note '…'] [--workspace
       <name>]`, `windows focus …`, `windows close …`. tmux `split-window`
       maps to `windows open --beside/--below`. There is no `canvas` command
       and no alias.
     - **Which device acts: the last-used device**, the one touched most
       recently. The others list the new window but keep their layout.
     - **No device open: queue it and show it later.** The command succeeds
       with "queued, will show when you next open infraternal". The window
       and its note appear on the next open. A later command for the same
       window replaces the queued one.
     - **Never steal focus.** The window appears beside or below with a
       short highlight and the note. Only `windows focus` moves the keyboard.
     - **The iPhone shows splits**, so beside and below apply there too,
       with no phone special case.
     - **Where the new window shows (owner, 2026-12-08, follow-up on
       #797).** Phone: "Next page is fine". The phone keeps one window per
       page; the new window is the next page and the page on screen stays.
       Desktop: "Don't scroll, show a nudge". When the new window lands
       outside the visible part of the row, the row stays where it is and a
       small badge on that edge points at the window. A click on the badge
       brings the window into view and does not move the keys. Motion is
       ease-out, at most 300 ms (TASTE).
494. **Screen windows, round 3: each window does what it can, and an app
     window keeps its size (owner, 2026-12-09, #580; amends D208 A2,
     extends D294, D343, D349, D351 and D452):** the JSCREEN-UX grill
     (Q-S1 to Q-S13 on #580) followed kayg's review of the J1967b mockup:
     "why does it need to go back to its original size? Like, why is that a
     thing?" Everything below is approved for building except Q-S11, which
     is still open.
     - **An app window keeps its size on close (Q-S4, amends D208 A2):**
       "agreed". When the stream closes, the Mac window keeps the size the
       viewer last gave it. It is moved back onto the visible screen only if
       it would otherwise be off screen, and it is never resized back. The
       failure toast for a refused restore goes away. Rejected: restoring
       every time, and restoring only when our size is far from usable.
     - **The screen window's row (Q-S1):** "agreed". Display, Size,
       Quality, Send keys, Files, Watch only and More, then maximise and
       close. More holds Screenshot, Lock and Settings for this host. kayg
       added: "we need to make a screenshot prettifying feature later called
       infraternal-studio (we called it share studio during the beginning of
       the project i think with infrafetch for system info only)" (#94,
       #95).
     - **No split on windows that show a picture (Q-S2):** "yes!". Screen,
       VNC and app windows have no split. Their real "another window" is
       another display beside (D294 Q17) or another window of the same app.
     - **Split on pages (Q-S3):** "agreed". Split stays only where it opens
       something different (Docs: another page; lists: the chosen item) and
       goes where it would only make a copy.
     - **A new app window (Q-S5):** "agreed". Only through the app's own
       New Window menu item, pressed through Accessibility. The row is
       hidden when the app has none. ⌘N is never sent as a fallback.
     - **Quality in the row (Q-S6):** "agreed". Automatic, Sharp or
       Smooth, marked when not Automatic (D294 Q11).
     - **Files is infradrop (Q-S7):** "agreed: infradrop". The file-sending
       feature (D294 Q19's "infraternal Drop") is named infradrop. The Files
       button is its place until infradrop is designed.
     - **Curtain later (Q-S8):** "agered, let's get the basics first. i
       still haven't been able to test one end to end sceren sharing sessino
       from my own mac". D293 Q16 stands.
     - **The whole screen does not follow the window yet (Q-S9):**
       "agreed". Fit, 1:1 and snap now. A virtual display is measured in a
       later job and comes back as a choice.
     - **Host chips (Q-S10, Q-S12):** a host name in a sentence is the
       shared host chip. Its card shows a host in the mesh with a live
       picture (about one frame a second, only while the card is open, and
       only for people allowed to view that screen) and CPU, memory, disk,
       load and uptime: "agreed, that would be sick!". A host outside the
       mesh shows what is known from outside and "Add to the mesh". On
       where chips appear (Q-S12), kayg asked "screenshot?" and was shown
       the captures.
     - **Phone extras (Q-S13):** "agreed". Quality, Files, Watch only and
       More go in the machine pill's menu, which needs the shell to accept a
       window's own rows.
     - **Open (Q-S11):** what clicking a host chip opens. kayg asked
       "where would it take us?". Not built until answered.

495. **Secrets core UX answers (owner, 2026-12-09, #830; amends D432, follows
     D452, D455):** kayg answered the core-UX mockup questions (#830 comment
     132384) and the browser import question:
     - **Top priority.** "yes please let's get this done ASAP": the real
       vault client in the web app, wired to these screens.
     - **Q1, the mockup.** "otherwise fine yes", except the field rows: "no
       drag handles please / make the title of the field and empty space in
       that row draggable".
     - **Q2, a + at the right of the phone's window pill.** "yes please but
       what about the single tab bar design?" (D487's one tab bar).
     - **Q3, renaming an item.** (b) a Name field in Edit: "yes".
     - **Q4, item kinds.** Login only for now, Note next: "agreed, these are
       templates that 1password has. i think we can easily improve the UX on
       this". Templates are a later grill.
     - **Q5, the password generator.** Not settled: "this is like the most
       easy thing to design and implement? we need a very versatile password
       generator with great normie defaults". A proposal comes to a later
       grill (D452).
       - **The generator proposal's answers (around 19:30 IST):** "4(1)
         agrred (2) does keepass/1p/bitwaden also follow this? (3) agreed (4)
         why cap it at 10? version history for text is very cheap (5) agreed
         (6) keep (7) agreed (8) every change but don’t save it
         automatically". The proposal's defaults stand: Random with 20
         characters, Avoid look-alikes on, per-site rules remembered, the
         symbol set kept, and no strength word for a PIN. The generator
         history has no cap. A new candidate comes with every change, and
         none is saved until it is used. The word list (2) is asked back, not
         answered.
     - **Browser import (amends D432).** The web app may import a ZIP: "yes
       ofc!". A browser cannot lock its memory; the Mac app and the CLI keep
       D432's lock.
     - **Q7, order.** "agreed": Chrome fill and iPhone AutoFill run in
       parallel, iPhone first in line for review.
     - **Roles.** "agreed, secrets and credential proxies are roles so great
       design".
     - **Q6, who authorises vault reads and writes (around 17:45 IST).**
       "both awesome proposals": a per-vault write proof for writes, (b), and
       owner calls routed by the server for reads, (a). The server cannot
       forge or replace a vault write.

497. **Where Secrets are kept, and what "Saved" means (owner, 2026-12-10,
     #830; follows D416, D436, D491, D495):** kayg answered the storage
     questions K1 to K3 from the always-on answer (A3), and said "agreed" to
     recording them as one decision (Q-DSEC).
     - **Default storing place (K1).** "this is what i was also thinking,
       sounds great" and "use server but with e2ee is also how the traffic
       goes today". At account creation (genesis), the separate infraternal
       agent on the server's own host (D436) gets the `role:secrets` tag, so
       a person with no other host still has a place where vaults are kept.
       It is an ordinary storing host: it holds only ciphertext, reports its
       role like any other host, and signs its save receipts like any other.
       Clients encrypt end to end. D416 is unchanged (Secrets is a host
       role, not a server duty), and so is D491: the server stays untrusted
       for content and authority.
     - **A full encrypted copy on every device (K2).** "absolutely!". Every
       device keeps a full encrypted copy of each vault it opens, so a
       storing host that deletes or withholds a vault never loses secrets.
     - **"Saved" on the first save (K3).** "just saved on the first save,
       background syncing is something the user shouldn't care about. if
       saving fails, that's an inbox item". A save shows "Saved" as soon as
       the first storing host's signed receipt is verified. Copies to the
       other storing hosts happen in the background and are never shown as
       a count. A background copy that fails becomes an Inbox item, never
       text on the page. This replaces the earlier "Saved on N of M"
       wording from the 2026-12-10 A2 answer on #830.

498. **Joining is proved with a one-time secret in the approval link, never
     with words to compare (owner, 2026-12-10, #801 Q-U5MW):** (L) "agreed";
     (4a) "agreed, simple, automatic security".
     - *Amended (owner, 2026-12-10, #801 Q-U5S9):* the (4a) answer rested on
       a false detection claim and was asked again. The answer to Q-U5S9
       replaces it; see "Hosts that predate the roster" below.
     - **The joining host or device.** A host that joins via `up`, or a device
       that joins interactively, draws a fresh 256-bit secret for each
       approval request. It carries the secret to the approving device only in
       the approval link's URL fragment, or the same link as a QR code;
       browsers never send the fragment to the server. It sends
       HMAC-SHA-256(secret, its offer: installation ID, identity key digest,
       WireGuard key, kind, mode, uid).
     - **The approver.** It checks that tag before it offers Approve. It
       answers with HMAC-SHA-256(secret, offer ‖ its own verified roster
       anchor ‖ origin digest).
     - **Pinning.** The joining host or device pins the anchor only when that
       tag checks.
     - **Encoding.** The exact bytes, labels and fragment format are in
       `contracts/join-link.md`.
     - **Words are gone.** No join compares words or fingerprints; the 3-word
       match code is removed.
       - *Corrected (2026-12-10, #801):* this holds for hosts. No host join
         compares words, and an approver refuses any host request that lacks
         a tagged offer. Devices hold P-256 keys, not composite roster keys,
         so they can't use the link scheme yet. Whether device joins keep
         their words until then is open with the owner (Q-U5DEV). The device
         join path admits no roster record either way.
       - *Amended (owner, 2026-12-12, #801):* devices join by link too.
         Every device, the iPhone and Mac apps included, joins by a
         `#device=` link (or its QR code) that carries an IJD1 offer under
         the same one-time secret, and no device join compares words. The
         offer's name rule is in D504. kayg approved recording the day's
         decisions with "Write them (Recommended)" (19:58 IST).
     - **Setup keys.** They carry the anchor in the key itself (`ifk_` v1,
       made on the admin's device).
     - **Hosts that predate the roster.** They take the anchor once, silently,
       at cutover; a split view shows up as mismatched gossip head tuples.
       - *Corrected (2026-12-10, #801, strict review r1):* gossip does not
         catch a split view. Hosts ignore a foreign deployment, a second
         genesis with the same deployment ID raises no alarm, and the server
         chooses which peers a host meets.
       - *Amended (owner, 2026-12-10, #801 Q-U5S9):* "we rejoin, it's fine
         i am the only user". Every host that predates the roster re-joins by
         link: a person runs `infraternal up --rejoin` at SSH or the console,
         never in a terminal session the server relays, and approves it on a
         device. There is no cutover anchor and no trust on first use. The
         genesis holds the admins, the keeper delegation and the server's own
         host only, and a remote host never takes a genesis or roster from
         the server outside the link flow or a setup key. A host that only
         the server can reach stays outside the roster. Details are in `contracts/join-link.md`
         §9.
     - **Limit.** The approver's own code is the trust boundary. A
       server-served web approver can read the fragment, as it can read every
       other device-side U5 secret; native and verified (U19) approvers close
       that gap.
     - **Rejected.** Match words (grindable at 3 words, too heavy at 8); PAKE
       (the person types a code, and it needs a new library); trusting the
       server at join (breaks D491).
     - *Amended (owner, 2026-12-11 18:10 IST, #801): a reset after losing
       every admin device.* Part of "Adopt, kit optional" (D499). With every
       admin device lost and no kit, a new admin app or the CLI may start a
       reset. This is a narrow exception to D491 and to "no cutover anchor
       and no trust on first use" above: the new app trusts the server
       once. Remote devices still re-join by link (§9).
       - Every genesis started where no anchor is held asks "new account,
         or lost every admin device?" (one tap).
       - The reset waits, and a passkey can cancel it during the wait.
       - An old device that sees a foreign roster head says "a reset you
         didn't approve". Heads that the server withholds stay unseen.
       - **Known residual.** A hostile server can stage a reset that new
         devices accept and old devices never see. An optional kit signs a
         reset without the server.
       - *Reset wait (owner, 2026-12-11 18:10 IST):* "3 days
         (Recommended)". The reset waits 3 days.
     - *Added (owner, 2026-12-11 17:55 IST, #801): no "not checked"
       line.* Shown the planned quiet line for a device whose roster wasn't
       checked within a day, kayg asked "what will it say? I don't get it"
       and then "why does the user need to care about this?". The
       orchestrator's reading, which kayg confirmed at 18:45 IST ("No 'not
       checked' line"): there is no user-facing "not checked" line or Inbox
       item. A fork or a newer roster warns at once. The not-checked state
       is kept in device details and the audit log only.
     - *Amended (owner, 2026-12-11 20:10 IST, #801): setup keys are minted
       by installed code, the CLI first.* Asked how to bring up about ten
       VMs at once with a setup key under "web never" (D501), kayg chose
       "Yes, CLI mints first (Recommended)".
       - Installed code mints a setup key. It signs the setup policy with
         its admin device key (D449). The CLI comes first, then the apps
         and the extension. A web tab never mints one.
       - The minting client talks to the server with a token plus a
         per-request proof (D502's shape). The browser-cookie mint routes
         are deleted.
       - The client defaults to a use cap and an expiry. Unlimited uses
         and no hard expiry stay allowed (D370); with them, a hostile
         server can spend the key freely.
       - The same work adds revoke from installed code, the installer
         steps of `contracts/join-link.md` §8 without a key made in a tab,
         and `infraternal up --setup-key=file:` / `env:`.
       - Each VM then joins with no tap. Peers check the use count, window,
         tags, owner, and that a claim carries no mesh address.
       - **Known residual.** A claim's acceptance time comes from the
         keeper inside the server, so a hostile server can backdate claims
         past expiry until roster time passes it. Fixing that needs a
         trusted time source.
       - **Not chosen:** minting in the web tab; minting only in the apps.

499. **A home box stays optional, and the recovery kit is required at first
     install (owner, 2026-12-11, #830, #801; follows D497, D491, D151):** kayg
     answered the web-first paper's first batch (#801, 2026-12-11 12:17 IST)
     with "Yes, record it" and "Required at setup".
     - **The server's host is the default storing place.** D497 (K1) already
       records it: at genesis, the separate infraternal agent on the server's
       own host gets `role:secrets` and stores vaults as ciphertext. This
       entry adds no new rule there.
     - **A home box is optional (K5).** "yeah but i am a tinkerer, normies
       won't have that? that's why we are storing the vault by default on the
       server by marking it as a secrets role right?" (kayg, #830, 2026-12-10
       16:38 IST). A person never needs a host of their own that stays
       online to keep Secrets. Adding a home box as another storing host is
       an optional extra for people who want one. A ready-made home-box image
       is parked until after lockstep (#847).
     - **The recovery kit is required at first install.** Setup isn't
       finished until the person has saved a recovery kit: the offline copy
       that reopens the account without the passkey. This holds in whichever
       F1 design wins (the r15 design or the web-first paper's publisher
       address, both still open on #801). With a synced passkey as the
       everyday key, losing the passkey provider's account would otherwise
       lose every vault.
     - **Rejected.** A Settings reminder after setup instead of a required
       step (the web-first paper's draft); recording K1 a second time.
     - *Amended (owner, 2026-12-11, #801): the kit is optional.* kayg
       (17:30 IST): "I feel like normie admins are going to lose the
       recovery-kit after first use, which is why i am a bit hesitant on
       having passwords at all." Then "Optional kit (Recommended)" (17:45
       IST) and, on the strict-reviewed no-kit paper, "Adopt, kit optional
       (Recommended)" (18:10 IST).
       - Saving a recovery kit is an optional setup step. A Settings
         reminder returns. It nudges sole admins with one admin device,
         people with one passkey, web-only setups and deployments with
         several people.
       - **Accepted cost.** Without a kit, losing every passkey loses the
         vaults until device-key wraps exist (D151).
       - K5 above stays.
       - Replaces "The recovery kit is required at first install" and the
         rejection of a Settings reminder above.

500. **One address: the server serves the web app, and devices sit under
     it (owner, 2026-12-11, #801; builds on D477 and D491):** kayg rejected
     the two-domain design (15:12 IST): "i really don't agree with the two
     domain design, it's very very confusing for the normal user and
     incovenient. I think we can't protect against a hijacked server? maybe
     we have to trust the server to serve the web app? how does tailscale do
     this? we need a way better and simpler design because having:
     kayg.my.infraternal.cloud and devices being in
     *.kayg.my.infraternal.cloud is very simple and easy to use."
     - An account has one address, for example `kayg.my.infraternal.cloud`.
       The server at that address serves the web app. The account's devices
       get names under it (`*.kayg.my.infraternal.cloud`).
     - There is no second domain for the app.
     - **Limit.** The server chooses the code a tab runs, so a tab can do
       whatever that code does with what the tab holds. What a tab may
       vouch for is limited separately.
     - **Rejected.** The separate publisher address for the web app (the
       web-first paper's V2, approved 14:19 IST the same day and replaced
       by this answer); a second-domain zone for UI served by any device
       (the UI-anywhere paper's (a)).
     - *Added (owner, 2026-12-11 15:51 IST, #801): the web app is a full
       peer.* Offered a way to shrink what a tab can reach (option (d) of
       the web-code-trust paper), kayg said "no the problem is that we want
       to make the wasm/browser app a full fledged client/peer". The web
       app keeps the same reach as the other clients for use. Rejected:
       scoped-down keys for the tab.
     - *Added (owner, 2026-12-11 15:51 IST, #801): web code from signed
       release storage is the direction.* On serving the web app's files
       from signed release storage, split from what the server controls
       (option (b) of the same paper), kayg said "okay this is perhaps the
       fix we were looking for? because the only vulnerable case right now
       was the web app without the extension right?". This sets the
       direction; the design is not finished.
     - *Added (owner, 2026-12-11 17:10 IST, #801): no account switcher.*
       Asked earlier (16:38) "why can't the wasm app switch between
       accounts/servers too?", kayg then said "ah right, multiple accounts
       wouldn't work with one address right? so i guess we don't really
       need an account switcher because they're just different websites?".
       Each account is its own address and its own website; the web app
       has no switcher between accounts or servers. Rejected: a switcher in
       the web app.
     - *Added (owner, 2026-12-11 14:40 IST, #801): a new device finds its
       server by its address, typed once.* Earlier, on the V2 paper, asked
       how a new device finds its server, kayg chose "Type once, remembered
       (Recommended)". Carried over to this decision, that means the
       account's address: the person types it
       once (for example `kayg.my.infraternal.cloud`), and the app or
       browser remembers it.

501. **Who may vouch for a new device: the apps, the CLI and the extension
     (owner, 2026-12-11, #801; follows D449, D491, D498 and D500):** asked
     who may approve a new device under one address, kayg chose "B+C: apps,
     CLI, extension (Recommended)" (15:41 IST).
     - A device is added to the roster only from code the person installed
       on their own: the iOS and macOS apps, the CLI, and the browser
       extension. The web app the server serves never signs an add.
     - Remove stays on the web: a person removes a device or a join key
       there with one tap and a passkey prompt, and the admin device window
       works for it too (kayg, 14:36 IST: "agreed but the admin device
       window should also work").
     - **Why.** The server chooses the code a tab runs (D500), and any
       credential used in a tab is usable by that code.
     - **Rejected.** The web tab approving adds (A); the apps alone (B
       without the extension).
     - *Amended (owner, 2026-12-11 18:20 IST, #801): the web never
       vouches.* kayg had asked "can we not make the web tab equally as
       secure?" (17:45). Told that signed release storage (D500) would help
       but that a page can't pin or check its own code, kayg said "why
       does the web app redonwload everytime? and if the web app really
       can't be secure then web never".
       - A tab never vouches, even after web code comes from signed release
         storage: it signs no roster add, no re-join or anchor answer, and
         no roster removal.
       - The web app stays a full peer for use (D500), and the passkey
         Remove of a device or a join key above stays.
     - *Superseded in part (owner, 2026-12-11, #801): T1, "Passkey alone,
       no wait".* Earlier the same day (14:19 IST), on the web-first paper,
       kayg chose "Passkey alone, no wait (Recommended)": a passkey tap in
       the app page approved an add, with no waiting period. B+C (15:41)
       and web never (18:20) replace who approves: an add is signed with
       the admin's device key in an app, the CLI or the extension (D449),
       never by a passkey in a web page. "No wait" stands: an add has no
       waiting period. Only the reset after losing every admin device waits
       (3 days, D498).
     - *Amended (owner, 2026-12-12 18:41 IST, #801, #926): the browser tab
       stands alone.* Asked which key a web tab signs terminal opens with
       (#895 MQ1), kayg said "please look for a solution where the wasm tab
       is independent and can generate its own device key? because having a
       wasm tab that depends on another app kinda makes it a bit pointless".
       - A browser tab makes its own device key. It needs no app, CLI or
         extension to exist first.
       - At the first admin sign-in, the tab signs the deployment's first
         roster (genesis). This is a narrow exception to "the web never
         vouches" above: no roster exists yet, so there is nothing for a
         tab to vouch against.
       - **Still open (D-M4, #926).** How the genesis signer ships in the
         tab (its own download that loads only for genesis, or a larger
         transfer budget for the browser peer) is not decided here.
         *Settled by D508.*
     - *Amended (owner, 2026-12-12 21:11 IST, #926, #801): a browser may
       approve another browser or device.* Asked whether a browser that
       holds `device:approve` (D507) may approve a different browser or
       device, kayg chose "Yes, with authenticate (Recommended)".
       - A browser with `device:approve` may approve a different browser
         or device, only after the person authenticates afresh in that
         browser (D504).
       - This widens the narrow tab exceptions above (genesis, and D505's
         own add) to approving others. The tab never approves by itself.

502. **How the browser extension signs in and proves an action (owner,
     2026-12-11 17:55 IST, #801, #830; follows D337, D434, D449 and D501):**
     kayg chose the recommended answer to each question in the extension
     paper:
     - **Which passkey keys the extension trusts:** "Sealed list + pairing
       note (Recommended)". Devices seal the account's complete list of
       passkey public keys (a generation, and each key's credential ID,
       public key and RP ID) under the account key whenever a passkey is
       created, removed, recovered or proved. The device that approves a
       pairing seals a pairing note (a nonce, the generation and a digest)
       under the account key, and the extension checks it at its first
       unlock. The extension keeps the highest generation it has seen and
       refuses an older one, or the same one with different contents.
       Pinning these keys in the roster comes later, once the extension
       approves adds (D501).
     - **Passkeys that exist today:** "Each proves itself once
       (Recommended)". A passkey enters the sealed list only after it signs
       a fresh local challenge. The server's current list is never sealed
       as it is.
     - **How the extension fetches:** "Token + per-request proof
       (Recommended)". A scoped token on a new route, plus a signature from
       the extension's own key on every request, so a stolen token alone
       fails.
     - **Lifetime:** "Re-pair, longer lifetime (Recommended)". The
       extension's key keeps a hard end (D337 unchanged) with a longer
       approved lifetime; at the end the person pairs again.
     - **Proving an action.** A passkey signature over a single-use
       challenge that names the change, checked on the device against the
       sealed key. PRF output never proves an action.
     - **Open.** Which library checks passkey signatures is a foundational
       choice for kayg, measured first.
     - **Rejected.** Sealing the server's current list (trusts the server
       once, against D498); allowing the extension's origin on today's
       routes; a local copy only; renewing the key forever (a D337
       exception).

503. **Secrets unlock presets are per device, and the Firefox extension
     needs Firefox 153 (owner, 2026-12-11, #830; follows D452, D491 and
     D502):** the presets paper (`docs/design/secrets-unlock-presets.md`)
     asked kayg its last open questions.
     - **Per device.** Asked whether a loosening that arrives by sync should
       need a tap on each app, kayg said "that would be extremely annoying,
       make the preset per device then". Each device (the iPhone app, the
       Mac app, a web tab, the extension) keeps its own preset, chosen on
       that device, and nothing syncs. A new device starts on Balanced,
       with no setup question (kayg's earlier answer, "Balanced, no setup
       question"). The per-vault "Ask every time" switch is per device too.
     - **What a stolen device keeps.** It keeps whatever preset it had. The
       remedy is ending that device's sign-in (D502's hard end for the
       extension). The question of building the extension's own check of
       synced changes before launch falls away; kayg agreed it is "invalid
       because of my last answer".
     - **Firefox 153.** "Yes, require 153." The extension's Firefox minimum
       is 153, which identifies frames by `documentId`, so the extension
       does not ask for `webNavigation` and nobody sees the "browsing
       activity" install warning.
     - **Rejected.** A synced, signed preset (kayg's earlier answer of the
       same day, "Synced, signed", superseded here): it needed a signed
       floor no hostile server could get under, a key for preset records,
       conflict handling between devices and a tap per device for any
       synced loosening. Also rejected: a synced preset that loosens with
       no tap on the other devices (a hostile server or a stolen device
       could loosen every device); keeping Firefox 150 with the
       `webNavigation` permission and its install warning.

504. **No device adds a device by itself (owner, 2026-12-12, #801 D-M2;
     follows D449, D498 and D501):** asked what a device key may sign
     (18:56 IST), kayg first said "can you simplify it and explain it for
     me?". Given the simpler version, kayg answered (19:06 IST): "yes
     passkey tab, can we call it authenticate instead of passkey tap
     instaed becuase OIDC will come later".
     - A device key (a laptop, a phone, a browser tab) never approves
       adding a device on its own. Adding a device always needs the person
       to authenticate.
     - **Wording.** User-facing text says "authenticate", never "passkey
       tap", because OIDC sign-in comes later (D486) and the step must not
       assume a passkey.
     - **The new device's name.** A device's join offer (IJD1) carries a
       short name of the device's own choosing for the approver's confirm
       screen. It is 1 to 64 bytes of strict UTF-8, covered by the offer's
       tag, and display only: it is in no roster record and is never used
       for identity, matching or any decision. An empty name, control
       characters and the bidi embeddings, overrides and isolates are
       refused, and an offer with a refused name is refused whole, never
       cleaned. The exact rule is in `contracts/u5-devices.md` (branch
       `jd4-ijd1`, not yet landed).

505. **A second browser joins with a passkey, else a trusted device
     approves (owner, 2026-12-12 19:43 IST, #897, #801; follows D501 and
     D504):** asked how a person's second browser gets in once the first
     one holds the keys, kayg asked "no way we can get a secret from OIDC
     login?" (19:40 IST) and then chose "Passkey, else device
     (Recommended)".
     - **A passkey is enough** when its PRF output can unwrap the person's
       signing key. The new browser authenticates with that passkey,
       unwraps the key and adds its own device key. Like the genesis
       exception in D501, this lets a tab sign, here only its own add,
       and only after the person authenticates (D504).
     - **Otherwise a trusted device approves.** A passkey without PRF, and
       OIDC sign-in, which gives the browser no secret the server cannot
       also see, fall back to an existing trusted device approving the new
       browser by link (D498).
     - **The server can never add a device.**
     - **The passkey-sealed copy stays.** The first-anchor plan (#897 M1)
       proposed that tabs stop writing and reading the passkey-sealed copy;
       that is dropped. Device approval is added as the fallback beside it.

506. **The iPhone and Mac apps reach devices like every other client, with
     full functionality (owner, 2026-12-12 19:58 IST, #899; follows D491,
     D498 and D504):** kayg answered the apps-mesh terminals questions
     (`docs/design/apps-mesh-terminals.md` §9, branch `jdoc-apps-mesh`).
     - **A1, how the apps reach a device for terminals:** "Relay when not
       logged in to the mesh but logged in to infraternal's server and
       direct/relay depending on the network when logged into the mesh."
       - Signed in to the server but not in the mesh: the app reaches its
         devices over the ciphertext-only relay, as a web tab does.
       - In the mesh: the app goes direct, or through a relay when the
         network needs one.
     - **A3, a Mac without a Secure Enclave:** "huh wtf? we want full
       functinoality in every client?"
       - Every client gets full functionality. No client is left without
         terminals because of its hardware.
       - A Mac without a Secure Enclave keeps its device key in the
         Keychain without a hardware wrap, and its device details say so.
       - **Accepted cost.** A copy of that Mac's Keychain carries a usable
         device key.
     - **Rejected.** No app terminals on a Mac without a Secure Enclave
       (the fail-closed default); waiting for the direct lane before the
       apps get terminals.

507. **`infraternal device approve` and the `device:approve` scope (owner,
     2026-12-12 19:51 IST, #897 M5 to M7; follows D201 and D504):** the
     first-anchor plan proposed a new `roster:anchor` scope and a top-level
     `infraternal approve` command.
     - **Command.** kayg: "why not infraternal device approve ? wasn't the
       hierarchy infraternal <sub-component> <sub-commands> ?". The CLI
       keeps D201's shape, `infraternal <component> <action>`, so the
       approver is `infraternal device approve`. There is no top-level
       `infraternal approve`.
     - **Scope.** kayg: "roster:anchor - both are really niche/jargony words
       and i do agree". The scope is `device:approve`, labelled "Approve
       new browsers and devices", and it is a default scope at CLI sign-in.
       Existing CLI keys sign in again before they can approve a browser.
     - **Rejected.** The names `roster:anchor` and `infraternal approve`.
     - *Amended (owner, 2026-12-12 21:11 IST, #926):* the scope works in a
       browser too. kayg chose "Yes, with authenticate (Recommended)": a
       browser holding `device:approve` approves a different browser or
       device after a fresh authenticate (see D501's amendment of the same
       time).

508. **The browser tab is a full peer with a lazy signer, and signed web
     pages come sooner (owner, 2026-12-12 21:14 IST, #926, #801, #931;
     settles D-M4; follows D500, D501, D504 and D505):** after the
     strict-reviewed paper (`docs/design/browser-full-peer.md` at
     166c57fce8, branch `jgpt-peer-paper`), kayg first asked "What changed
     such that the tab is now a full-fledged client? Like, how did we
     solve the security issue?" (21:11 IST), then chose "Approve + signed
     web sooner".
     - **D-M4 is approved as the paper plans it.** The tab makes its own
       device key and keeps the passkey-sealed account signer and anchor.
       The roster signer loads lazily, only for genesis, adds and approvals.
       Only owner setup signs genesis.
     - **Budgets.** The final wasm caps come back to kayg with measured
       matched builds; D511 sets the interim caps.
     - **Signed web pages move up (#931).** Serving the web app's files
       from signed release storage (D500's direction) is scheduled sooner.

509. **The account signer opens only while approving (owner, 2026-12-12
     20:52 IST, #926; follows D504 and D508):** asked when a tab may unwrap
     the account's signing key, kayg chose "Only when approving
     (Recommended)".
     - The signer is wrapped under its own passkey PRF salt, separate from
       the vault's.
     - A tab asks for that salt and opens the signer only inside a
       genesis, add or approve ceremony. It never opens the signer at
       sign-in.
     - Sign-in is unchanged: it still unlocks the vault.
     - **Not chosen:** opening the signer at every sign-in with the same
       PRF output that opens the vault.

510. **Setup offers a second passkey (owner, 2026-12-12 20:52 IST, #926;
     follows D499 and D505):** asked how a person avoids losing everything
     with their only passkey, kayg chose "Offer at setup (Recommended)".
     - Setup offers to add a second passkey. The person can skip it.
     - The offer stays in Settings for later.

511. **Browser wasm budgets are pre-approved with caps (owner, 2026-12-12
     20:52 IST, #926; follows D508):** kayg chose "Pre-approve with caps
     (Recommended)".
     - **Peer row.** Lifting the browser peer for FA2 may grow its budget
       by at most 4 KB gzip and 3 KB Brotli, used only if trimming fails.
     - **Signer row.** The lazy signer's row is provisional at its measured
       size plus 5%, revisited after D-M4 (D508).
     - The final caps still come back to kayg with measurements.

512. **Server init sets up the server's computer as a device too (owner,
     2026-12-12 20:24 IST, #901; follows D9's #930 amendment and D436):**
     asked whether `infraternal server init` should also install the
     infraternal agent on the server's own computer, kayg said "No, if it
     really can't read traffic for other devices sending traffic to not the
     service computer, then that's just fine and we should just do the
     whole setup at once and not have it be very specific, that then it
     becomes a convenience or slash user experience problem because the
     server, the user has to run it anyways."
     - Server init does the whole setup at once, including the ordinary
       infraternal agent on the server's computer, which joins as a device.
     - That agent runs under its own account, as on any device (D436). It
       sees only traffic meant for the server's computer itself.

513. **Removing a device's Secrets role deletes its vault files (owner,
     2026-12-12 22:35 IST, #830; follows D416 and D497):** asked what
     happens to the encrypted vault files on a device whose Secrets role
     is taken away (Q-S3; the built default kept them so that giving the
     role back restored them), kayg said "no point in keeping those files
     right? delete on removal".
     - When a device loses its Secrets role, it deletes the encrypted
       vault files it stored for that role. It does not keep them for a
       later re-grant.
     - Nothing is lost by this alone: every device that opens a vault
       keeps a full encrypted copy (D497 K2), and the other storing
       devices keep theirs.
     - **Supersedes** the built default of keeping the files after the
       role is removed.
     - **Rejected.** Keeping the files so that giving the role back
       restores them.

514. **A device managed over SSH needs the infraternal agent (owner,
     2026-12-12 23:10 IST, #801 D-M6; follows D449 and D469):** asked
     whether a machine reached only over SSH should keep working without
     the infraternal agent, kayg first said "the whole point is that i
     can access terminals from any device and there's no way to do that
     without the agent, right?" (22:35 IST), then "yeah this was the plan
     anyways, agent installation / rolling into the mesh is needed, yes.
     this is what the add-host flow is also supposed to achieve. adding a
     device would be the following: → add-host flow → running infraternal
     up from the device → installing the app from the app store".
     - A machine opens terminals only once the infraternal agent runs on
       it and it has joined the mesh. There is no agentless SSH path.
     - Adding a device is three steps: the Add devices flow (D469 calls
       hosts devices in user-facing text), then `infraternal up` on the
       device, then the app from the App Store where the device has one.
     - **Rejected.** Keeping SSH-only machines as a separate kind of
       device without the agent.

515. **`infraternal device reset` replaces roster regenesis: owner only,
     at the console, for 30 minutes (owner, 2026-12-12 23:10 IST and
     2026-12-13 00:10 IST, #801; follows D201, D498 and D507):** asked
     about the root command that starts a deployment's roster again
     (`infraternal server roster regenesis`), kayg said "first of all,
     roster regenisis is a terrible command name. please use simpler/
     human-readable words like the rest. I agree with what you said but
     what about if a normal user (not an admin) loses all of their
     devices?".
     - **Name.** The command is `infraternal device reset`, in D201's
       `infraternal <component> <action>` shape. Shown that name and its
       plain description, kayg said "yes please think of simplicity like
       this" (23:20 IST). Its documentation uses plain words; "regenesis"
       does not appear in user-facing text.
     - **Who and where.** Only the owner may run it. It opens a
       30-minute window, and only from the server's console. On console
       only, kayg said "console yes but since apps are remote, how would
       they work?" (00:10 IST); no app or browser route opens or extends
       the window.
     - **A person who is not an admin and loses their devices**
       (answered 23:20 IST). With a passkey still in hand, they sign in on
       a new device and it gets approved: kayg, "good!". With every
       passkey lost, an admin invites them again, the Secrets that only
       the lost passkeys could open are gone, and setup offers a second
       passkey (D510): kayg, "agreed!".
     - **Rejected.** The name `roster regenesis`.

516. **Making the Secrets lock stricter locks at once (owner, 2026-12-13
     00:10 IST, #830; follows D503):** asked whether a tab or app that is
     unlocked should lock right away when the person tightens its unlock
     preset, kayg chose "Lock right away (Recommended)".
     - Moving to a stricter preset while unlocked locks Secrets at once.
       The person unlocks again under the new preset.
     - This confirms what is built (the presets paper's first clock rule).
     - **Rejected.** Keeping the session open until the new, shorter idle
       time runs out.

517. **The owner's own server moves to `kayg.my.infraternal.cloud` and
     listens on port 443 only (owner, 2026-12-13 00:10 IST, #801; follows
     D391 and D477):** asked about the install's names and ports, kayg
     said "why is 7011 and 7443 even important? I thought we only need
     7443? remember we are going to move to kayg.my.infraternal.cloud on a
     proxmox vm?".
     - The owner's install is a hosted-style address,
       `kayg.my.infraternal.cloud` (D477's naming), on a virtual machine
       of its own.
     - It is reachable on port 443 only, TCP and UDP. No other port is
       opened for it.

518. **Signed web: no waiting, cancel or activation steps (owner,
     2026-12-12 23:40 IST, #931; amends D508):** the signed-web paper (r8)
     held every new grant for a waiting period with a cancel window and a
     separate activation step. After eight strict review rounds, asked
     whether to drop that machinery (`docs/design/trust-compare.md`, branch
     `trust-compare`), kayg chose "Drop it (Recommended)".
     - New grants have no waiting period, no cancel window and no
       activation step. Adding still needs authenticate (D504).
     - **Amends D508.** "Signed web pages come sooner" stands, without
       these steps.
     - **Rejected.** The waiting-and-cancel design of signed web r1 to r8.
     - **Still open.** The comparison paper pairs the drop with serving
       proxied apps under a sibling name by default, instead of under the
       account's name. That part is not decided here.

519. **The extension comes only from the browser stores and
     infraternal.com (owner, 2026-12-12 23:40 IST, #931; amends D427 and
     #784):** asked where the browser extension may be downloaded from,
     kayg chose "Stores + infraternal.com only (Recommended)".
     - The extension is installed only from the browsers' stores and from
       `infraternal.com`.
     - The server's own copy at `/downloads/` is removed. A server never
       offers an extension file, so a replaced page cannot point a person
       at a trojan build.
     - **Amends D427.** Its 2026-12-11 amendment ("store links only")
       gains `infraternal.com` as a second source, and its interim line
       "the ZIP the server offers is the only install path" ends.
     - **Rejected.** Each server offering its own build (#784).
     - **Still open.** Whether the Chrome listing is private or unlisted.

520. **A person is all of their keys, and an admin cannot act on another
     person's devices (owner, 2026-12-12 23:31 IST, #931, #801; follows
     D491, D504 and D509):** the trust-design questions.
     - **A person is their set of keys.** Shown a design that tied a
       person to their first key, kayg asked "why not tie it to all of
       their passkeys and why only the first key?". A person's identity is
       every key they hold, not the first one. Losing any one key, the
       first included, is not losing the person.
     - **No admin adds or grants on someone else's devices.** Asked
       whether an admin may add a device to someone else's account, or
       grant access to it, without that person approving, kayg said
       "agreed but for all of these questions, please think about it from
       an enterprise perspective as well that a company needs its
       employees to have access to al ldevices, would this design work
       there?". The answer is no: the person approves every change that
       touches their own devices.
     - **Every trust question gets an enterprise check.** The same quote
       is a standing rule: each trust design question is answered for a
       company as well as for a person.
     - **Devices decide.** Asked whether devices should check access
       themselves, kayg said "agreed but wasn't this already in the
       untrusted server plan?". It was: this is D491 Q3, unchanged.
     - **Amends D509.** "The account's signing key" there becomes one of
       the person's keys. The rule that it opens only while approving
       stands.
     - **Still open.** Whether a plain browser tab served by the server
       can be private from the server's admin, and when a person becomes
       private: kayg said "Decide after revision" (23:31 IST) to both.
       D508's tab signer stands until they are answered.
     - **Also open.** Whether admins may grant on company-owned devices
       (the paper's enterprise answer) is not decided by the "agreed"
       above, which answered a question about a person's own devices.

521. **Every client holds an approval key with full powers: the Secure
     Enclave where there is one, a file otherwise, always post-quantum
     (owner, 2026-12-12 23:40 IST, #931; amends D506):** asked where the
     approval key lives, with a design that tied it to the Secure
     Enclave, kayg said "then how does the CLI now have full
     functionality? i think tying a secure enclave to this is the wrong
     idea. It should be possible to store keys normally as a file too."
     Asked about devices with no Secure Enclave, "for example a linux vps
     that runs the CLI agent", and shown a ladder of key kinds, kayg said
     "nah this won't work!", then settled it: "secure enclave where
     available and automatic OR use a file." On file keys, kayg added
     (23:43 IST): "just make sure that the key is PQC".
     - **Full powers everywhere.** Every client, the apps, the extension
       and the CLI on a laptop or a VPS, holds an approval key and can
       approve anything a person may approve (D506's full functionality,
       now including approvals).
     - **Where the key lives.** In the Secure Enclave, chosen
       automatically, where the device has one. Otherwise in a file.
     - **Post-quantum.** The key is post-quantum, wherever it lives.
     - **Amends D506.** "Full functionality in every client" now covers
       approval keys, including on the CLI.
     - **Rejected.** Approval keys only in a Secure Enclave; a ladder of
       key kinds that left servers without approvals.
     - **Still open.** Whether a Mac without a Secure Enclave keeps the
       key in the Keychain (D506's A3) or in a file, and whether a file
       key gets an optional passphrase.

522. **Removing a device that is online uninstalls its infraternal agent;
     an offline device is just removed (owner, 2026-12-13 09:53 IST,
     #965):** asked whether removing a device should also uninstall the
     infraternal agent on it, kayg said "i mean if the device is online,
     the agent should uninstall itself / if it isn't then the device just
     gets removed, the agent stays".
     - **Online.** The infraternal agent uninstalls itself once it sees
       its own removal in the signed roster. Nothing else triggers it: an
       unsigned server message never does.
     - **Offline.** The device is removed and revoked; its infraternal
       agent stays installed and can reach nothing.
     - **Back online later (owner, 2026-12-13 ~11:00 IST).** Asked whether
       a device removed while offline uninstalls itself when it comes
       back, kayg said "if this is possible without too much effort then
       yes". It was: on reconnect the server sends the signed roster
       first, the device sees its own removal and uninstalls itself as in
       the online case. If an admin forgets the device before that (D369),
       its infraternal agent stays installed and inert.
     - **Signing a removal in the browser (owner, same time).** Asked
       whether the browser's roster signer may open for a removal, which
       D508 limited to setup, adding a device and approvals, kayg said
       "agreed": a removal counts as an approval.

523. **libcrux verifies ML-DSA everywhere, and our Rust crate signs on
     the Mac and iPhone (owner, 2026-12-13 10:33 IST, #931; under
     D434):** shown measured verify times on aarch64 (libcrux 41 µs and
     +157 KiB, aws-lc-rs 19 µs and +4.5 KiB but not in the browser,
     RustCrypto 23–54 µs, fips204 64–77 µs), kayg said "agreed" to
     libcrux on the server and devices. Shown Mac sign times (the Rust
     libcrux crate 191 µs, aws-lc 56 µs), kayg said "agreed" to keeping
     the Rust crate as the Apple signer.
     - **One verifier.** The server, every device and the browser verify
       ML-DSA signatures with libcrux, so all of them accept exactly the
       same signatures.
     - **Apple signer.** The Mac and iPhone apps sign with the same Rust
       crate. Whether the Secure Enclave holds the post-quantum half is a
       separate open question.
     - **Rejected.** aws-lc-rs on the server (faster, but a second
       verifier that the browser cannot run); RustCrypto and fips204.

524. **App-wide control belongs to the admin, a person's own information
     belongs to that person; the admin assigns roles on every device
     (owner, 2026-12-13 ~11:10 IST, #951; amends D520):** shown that a role
     only gives a device a job for the mesh (storing encrypted vaults,
     relaying, proxying) and never opens it, kayg asked "so if I mark a few
     nodes as secrets, all users can store secrets/their vaults in there? of
     course they're encrypted by their keys?" and then said "agreed, always
     think about it from a enterprise's perspective, the admin should be
     able to do most things but the user's own info stays private to them /
     app-wide control belongs to the admin / user-wide control belongs to
     the user".
     - **The admin controls the product.** Members, devices, who may reach
       which device, and the roles of every device, a person's own devices
       included. The person does not co-sign a role change.
     - **A person's own information stays theirs.** Nobody, the admin
       included, can read what a person does or what is in their Secrets,
       or act inside a person's own device.
     - **No role may open a device.** A role only adds work for the mesh. A
       role that would let anyone into a device or its data is never added.
     - **Roles are visible.** A device shows the roles it has, so the owner
       of a personal device sees what it stores or relays for others.
     - **Amends D520.** "An admin cannot act on another person's devices"
       keeps its meaning for access and data; setting roles is the one
       exception.
     - **Every trust question is also asked from a company's view.**
     - **Rejected.** The person co-signing role changes on their own device.

525. **The browser tab is a convenience client, on by default, and not
     private from the server's operator (owner, 2026-12-13 ~11:10 IST, #931,
     #970):** a pinned web app at a fixed infraternal address was studied as
     a way to make the tab private from the operator, and parked after two
     strict security reviews (the first visit cannot prove current
     membership, and browser recovery cannot be limited). kayg said "then
     there's no point, we have to accept the wasm tab as a convenience
     thing by default on".
     - **The tab stays available by default.** It is a convenience client,
       not a private one: the operator serves its code on every load.
     - **Private use goes through installed code.** The apps, the CLI and
       the extension are the private clients.
     - **Rejected for now.** The pinned app (#970, revisit if browsers can
       check page code against a public log, or when kayg asks).

526. **One product with no private switch: installed code approves
     devices, the browser tab never does (owner, 2026-12-13 ~13:00 IST,
     #931, #951; builds on D525):** asked how approving a new device would
     work from an Android phone with only a browser, and shown that a tab
     runs code the server sends on every load (so a changed server could
     show one device and approve another, and authenticating signs a
     request the person cannot read), kayg said of "one product, no switch
     ... a tab keeps working for everyday use but can't approve devices":
     "this is the correct way to go! the wasm tab then cannot approve/remove
     any devices but the UI served by devices can, right?". Earlier the same
     day kayg said the key reset when going private "should be completely
     automatic and not user intervened".
     - **No modes.** There is no private switch. Every account starts with
       the tab as its convenience client (D525).
     - **Automatic upgrade.** When a person installs their first trusted
       client (an app, the CLI or the extension), it rotates their keys by
       itself. The person takes no steps.
     - **Only trusted clients approve or remove devices.** A trusted client
       is code installed on the device the person is using, whose code the
       server does not send: an app, the CLI, the extension, or a page an
       infraternal agent serves to a browser on its own machine. A page
       reached through the server's web address is a tab, whatever device
       answers behind it.
     - **The tab keeps everyday use.** It cannot approve or remove devices.
     - **Approving from a phone with only a browser.** The new device shows
       a code; the person approves on another device that has a trusted
       client, or the new device (if it runs our code) approves itself and
       uses the phone only to authenticate. Firefox on Android with the
       extension is a trusted client.
     - **Open.** The full approve/upgrade screens (lane drafts them for
       kayg); what else the tab may not do once a trusted client exists
       (earlier batch-2 Q3); whether the CLI can use a phone to
       authenticate; whether the extension is listed for Firefox on Android.
     - **Rejected.** A user-facing private switch; a manual reset when going
       private.
   - *Amended (owner, 2026-12-17, #1118, Q7 (b)):* D527's amendment of this
     date partly brings this decision back: once a person has the app or the
     CLI, three things are approved by the installed client only, not by the
     tab.

527. **The browser tab is a full client; in a tab you trust whoever runs
     your server (owner, 2026-12-13 ~14:30 IST, #931, #951; replaces D526's
     "the tab never approves or removes devices", narrows D524):** shown
     that two strict reviews of the D526 screens found a zero-step upgrade
     needs a witness the server cannot fake, and that a tab without Secrets
     or approvals would be much less useful, kayg said "I really want the
     wasm tab to be a full fledged client", asked whether password
     managers' web vaults "trust the server to serve the correct page",
     said of an extension that checks the tab's code "agreed i think we
     need to build for convenience as well", and "it would really suck if I
     can't access all my data remotely from anywhere".
     - **The tab does everything.** Approve and remove devices, open
       Secrets, terminals, settings.
     - **The promise is said plainly.** In a browser tab you trust whoever
       runs your server: on your own server that is you, at work it is your
       admin. The product says this where it matters, in plain words.
     - **Installed code is the private option.** The apps, the CLI and the
       extension keep D524's promise that a person's own information stays
       theirs, even from the admin, for people who use them and not the
       tab.
     - **Extension checks the tab.** To be designed and strictly reviewed:
       the extension checks the tab's code against our signed release, so a
       desktop browser with the extension gets the private promise too.
     - **Still required either way.** #976 (an admin can never add or
       re-key a person's devices through the roster without that person's
       signature), setup keys that are bound to the exact machine and never
       bearer secrets, and join payloads that never open in a browser.
     - **D526 keeps:** one product, no user-facing private switch.
     - **Open.** Whether installing a trusted client changes anything for
       the tab (for example, a person may switch tab access to their
       Secrets off); how the product words the tab promise.
     - **Rejected.** A tab limited to everyday use; re-keying Secrets out
       of the tab by default.
   - *Amended (owner, 2026-12-17, #1118, Q7 (b)):* once a person has the
     app or the CLI, three things need the installed client's key: their
     login rules, access restores and new devices. The browser tab keeps
     everyday use. Shown the choice, kayg answered "agreed but CLI or app
     would basically print a link where I have to tap my passkey rgiht?".
     - **How it signs.** The installed client signs itself. There is no
       browser link for signing, and a passkey may only unlock the installed
       client.
     - This answers part of the Open item above (what installing a trusted
       client changes for the tab) and partly brings back D526 for those
       three actions. Everything else in this decision stands.
     - **Rejected:** a link the installed client prints for the tab to
       sign; a passkey that signs these three things from a tab.

528. **The tab stays fully working with no off switch; it gets some
     signing protection; the extension warns (owner, 2026-12-13 ~13:00
     IST, #931; follows D527):** shown that an honest "turn tabs off"
     needs a re-key of the whole account and a separately reviewed
     recovery design, kayg said "yeah let's keep the wasm tab path fully
     working and accept that a hijacked server could potentially serve a
     page to get the passkey of the user" and "but we should build some
     signing stuff into it so that it's at least somewhat protected". On
     the extension finding that a tab's code differs from the signed
     release, kayg said "agreed" to a toolbar warning with no sharing.
     - **No off switch for now.** A person cannot turn browser tabs off
       for their account. The risk that a hijacked server serves a page
       that uses the person's passkey is accepted and stated plainly.
     - **Some signing protection.** The tab's code gets protection from
       our release signature where the browser allows it, designed and
       strictly reviewed before it is built. It raises the bar; it does
       not make the tab private from the server's operator (D527).
     - **Extension mismatch.** A warning in the browser toolbar, and the
       extension shares nothing with that tab. The tab keeps working.
     - **Open.** How naming the hosting service looks to a person (asked
       back by kayg).

529. **Devices keep working when the server is down; access goes to
     people, grants never expire in the free product (owner, 2026-12-13
     ~13:30 IST, #951; follows D235, D527):** asked about "devices check
     every open" (#951), kayg said "yes please" to a device accepting an
     open that its last signed access list allows while the server is
     unreachable, and of the cost (a removal made during the outage reaches
     that device only when it reconnects) "that's fine! our app should take
     the direct path and should be extremely reliable". kayg said "sure,
     agrede" to grants for people (not groups) first, and "agreed" to
     grants that do not expire, noting that time-limited grants are already
     enterprise (D235 Q11).
     - **Server down, devices still work.** A device decides from the
       signed access list it already holds. The direct path between devices
       never waits on the server.
     - **Removals during an outage.** They reach a device when it next hears
       the signed list; until then it may still admit the removed person.
     - **People first.** Access rules name people and devices. Groups come
       later as another kind of rule subject; identity-provider group sync
       stays enterprise (D235).
     - **No expiry in the free product.** Grants last until an admin removes
       them, so devices need no trusted clock. Time-limited grants stay
       enterprise (D235 Q11) and must not depend on a server-supplied clock.

530. **Tab signing gets built, in two parallel lanes; Settings says
     "End-to-end encrypted" (owner, 2026-12-13 ~14:10 IST, #931; follows
     D527, D528):** shown the strictly reviewed tab-signing plan, kayg said
     "agreed! please parallelise". Shown three ways to word the Settings
     line after calling the earlier draft "again terrible UI copy", kayg
     said "sure" to option A, and "sure" to putting the details on a help
     page.
     - **A, signed files only.** An official server serves only page files
       that match the signed release of the executable that is running,
       held as unchangeable bytes in memory. A changed file on disk is
       never served.
     - **D, installed clients check the server.** The app, CLI and
       extension fetch the server's complete signed file list and compare
       it with our signed release. There are three results: match,
       mismatch (shown, and it wins over everything else), and "couldn't
       check", which is shown and never reads as checked. The server cannot
       mark itself self-built or make the check go quiet. Every verifier
       uses `SHA256SUMS.csig` with embedded keys.
     - **A and D run at the same time.** They are separate lanes, and each
       gets its own strict review before it lands.
     - **Settings → Security** shows the title "End-to-end encrypted" and
       one line: "Your Secrets and terminals are encrypted on this device
       before they're sent." Then a "Learn more" link. The page says
       nothing about the server serving the code. That stays on the help
       page, written plainly.
     - **Rejected.** A service worker that pins the code, and isolated web
       apps (C and F in the plan).

531. **Owner answers on kept devices, Secrets removal, renames, vault
     creates, the idle lock and the untrusted-server gaps (owner,
     2026-12-13 ~15:40 IST; #946, #953, #965, #830, #876, #949, #976):**
     asked the open questions with full context, kayg answered each.
     - **Kept devices go to the removing admin** ("agreed"). When a person
       is removed and "Also remove their devices" stays unticked, the
       admin's approval of the removal moves those devices to that admin's
       account. They keep working with one clear owner. Rejected: frozen
       devices, and devices every admin can open.
     - **Secrets on a removed device (#953)** ("yes", "yes"). Q1: a device
       deletes its stored Secrets files when it receives the signed
       removal, never because its record is merely missing. Q2: when a
       device loses its Secrets role, the key it held is replaced, so its
       old copy cannot open Secrets written afterwards. kayg asked what
       happens when the role is given back; that answer is recorded
       separately once checked.
     - **Only a device's owner renames it (#965)** ("agreed"), because
       names often carry personal details.
     - **No server line in the apps** when an app-only account approves a
       browser ("no need to show this text"). The product keeps no text
       about the server outside the help page (D530).
     - **Signed vault creates (#830) keep defaults C1 to C4** ("agreed"):
       a create is signed by a key derived from the account with no extra
       passkey tap; no per-person quota yet, only per-device limits; each
       create is bound to one device. C5 is still open.
     - **Secrets idle lock keeps (b)** ("agreed"): typed input keeps
       Secrets unlocked only within one short window after the last real
       tap or key, so a page faking input cannot hold it open.
     - **Close the untrusted-server gaps now, in parallel** ("please fix
       the gaps, parallelise please"): the macOS roster peer gate (#876)
       at high priority ("yes please"), the server granting itself access
       through its own leases and certificates (#949), admin re-keying
       (#976) and tab signing (D530) each run as their own lane.

532. **No release until join links work end to end (owner, 2026-12-13
     ~16:45 IST, #994, #801 L1):** told that first-time setup as written
     would leave added devices with no signed device list, so devices
     could not connect to each other (#994), and offered three ways
     forward, kayg chose "Wait for join-link". Rejected: shipping setup
     tonight with the device check switched off until later, and
     releasing from dev without setup.
     - **The next release ships setup, join links (L1) and the device
       check together.** A device added after setup gets its anchor and
       its place in the signed device list through the signed join flow,
       and only then does the "admit only listed devices" rule apply.
     - **Proof before release:** a real-browser test opens a terminal to
       the server's own device and to a device added by join link, on a
       production build. Green rows on the gate alone are not enough.
     - Work keeps landing on `dev` meanwhile. A change that would stop
       devices connecting on `dev` waits for L1.

533. **The tab approves join links for now; the extension takes over
     later (owner, 2026-12-13 ~17:00 IST, #801 L1, amends D501):** asked
     which approver signs "add this device" for join links, kayg chose
     "tab now, extension later", and asked whether the tab is now a
     full client and whether web access can be switched off later.
     - **The tab may approve a join link** with the admin key it already
       holds from setup. This lifts D501's "a tab never vouches" for this
       one action only. The trust is the same as setup itself, which the
       tab already signs: a hostile server that serves the tab's code
       could misuse that key. The signer's size grows; it is measured
       first and the budget goes to kayg.
     - **The extension becomes the approver** once it can hold an admin
       key (a key-transfer or second-admin flow, still to design). Then
       the tab's approval can be switched off.
     - **A signed "web access" switch is planned.** An admin can turn the
       browser tab's access on or off. The setting lives in the signed
       device list, so each device enforces it and the server cannot
       flip it.

534. **The join-link approver grows the tab's signer module (owner,
     2026-12-13, #801 L1, D533):** asked where the join-link approval
     code lives, kayg agreed with the recommendation to keep it in the
     signer module.
     - The approval (`TabSigner.answer_join`, which checks the signed
       checkpoint itself) stays in the signer module that loads only
       when the tab signs as an admin. Measured: +171,790 B raw,
       +43,899 B gzip, +33,834 B brotli (454 to 625 KB raw).
     - The signer's size row is set to the build-std measurement plus
       5%: about 190.5 KB gzip and 134.2 KB brotli.
     - **Rejected:** folding it into the browser peer, which every tab
       loads (+6 to 7 KB gzip on the everyday path); a server-supplied
       digest instead of checking the checkpoint (it trusts the server).

535. **Approval keys, vault creates, extension shipping and wording
     (owner, 2026-12-13 evening, #931, #952, #953, #955, #930):** kayg
     answered the open-questions batch.
     - **The tab may sign vault creates (C5).** Asked whether a browser tab
       may create vaults, kayg said "of course, full fledged client right?"
       The tab already holds the account key that reads every vault, so this
       adds no trust.
     - **A Mac without a Secure Enclave keeps its approval key in the
       Keychain** (D506 A3), not a plain file: "agreed".
     - **File-held approval keys get an optional passphrase, off by
       default:** "agreed".
     - **Post-quantum signing on every approval key, the Secure Enclave
       included:** "agreed".
     - **Browser extension (#952, amends D519):**
       - kayg creates the store listings.
       - The Safari extension ships inside the Mac app ("ship the safari
         extension along with the app").
       - We also keep hosting the signed extension builds ourselves on
         infraternal.com, beside the stores ("why not keep hosting it
         ourselves as well?"). The server still serves none (D519).
       - Nothing is published to the stores until the product is stable,
         so the version scheme waits until then.
     - **Wording (#955):** "You › Devices" becomes "Your sign-ins", and the
       server's start error keeps the OS term "machine ID": "agreed on
       both".
     - **Relays (#930, D131):** marking a device as a relay must be one
       step, "yes exactly as easy as that": `infraternal relay up` or the
       "Run a relay here" switch sets the admin-signed Relay role. The plan
       is written now, and the build comes after join links (L1).
     - **Later:** the feedback plugin (#773) questions.

536. **Native terminal drawing spike now; Mac app joins through the CLI
     (owner, 2026-12-13 evening, D238, #876):**
     - **libghostty stays current:** asked about the shared terminal
       engine, kayg said "please keep it updated" (the 2026-11-21 standing
       rule: libghostty-vt and ghostty-web follow upstream, each update in
       its own job, never slower).
     - **Spike now, on iOS and macOS:** "we should definitely do it on both
       iOS and macos ... start the spike now". The D238 measurement starts
       now and adds Ghostty's own Metal renderer as a candidate next to our
       own Metal drawing over libghostty-vt and the web terminal in a web
       view. The renderer is still chosen by kayg from the measured numbers.
     - **The Mac app joins a device through the CLI:** "CLI yes". The app
       never shows a join link itself (join-link §4: only a real terminal);
       its join button opens Terminal running `infraternal up <server>`.

537. **Process split: browser pairs end on the device, Secrets default to
     the server machine's own agent, no log summary without a logs device,
     and port 443 belongs to the edge (owner, 2026-12-13, #930; answers the
     split paper's Q2 to Q4, follows D316, D407, D477 and D517):** asked the
     paper's questions, kayg answered "agreed" to Q2, Q3 and Q4. Asked about
     the manual deploy steps, which had the server listen on 443 with a
     certificate copied in, kayg said "the 443 thing is the wrong logic! we
     decided that this is the reverse proxy feature's job right? we wanted
     to have the edge feature?".
     - **Q2 (a).** A device ends its browser pairs on its own relay
       connection, one reliable stream per pair. The server is not on the
       path.
     - **Q3 (a).** The default Secrets host at genesis is the server
       machine's own infraternal agent once it is enrolled. Until then,
       Secrets says "add a device to store vaults". Never the relay or the
       server (D491).
     - **Q4 (a).** With no device holding the logs role, the log summary is
       off, with a "mark a device as logs" option. The server reads nothing
       (D491).
     - **Port 443 is the edge's.** The reverse proxy's publish role (D316,
       D407) owns TCP and UDP 443. On TCP it routes by name (SNI) without
       decrypting, and every service ends its own TLS (D477). The server,
       the relay and the web service never bind 443 or take a certificate
       copied in by a root helper. The split paper's r2 is rewritten to
       match.
     - **Still open.** Q1, how a browser's stream reaches the relay. kayg
       asked "why can't it directly talk to the relay?". With the edge
       owning 443, the paper's r2 makes the direct path (its own name,
       routed by the edge) the leading option. It goes to kayg after a
       strict review.
     - **Rejected.** Q2 (b), keeping the server on the browser path; Q3 (b),
       no default Secrets host; Q4 (b), the server machine's agent taking
       the log summary by default; the server owning 443.
   - *Amended (owner, 2026-12-17, #1124, Q2, Q4, Q5):* three answers about a
     self-hosted server that sits behind the person's own HTTPS proxy. The
     full text of this amendment is still open with kayg; only these three
     answers are recorded here.
     - *Superseded on 2026-12-19 by the owner (#1124):* replaced by the
       amendment of 2026-12-17 and 2026-12-18 below.
     - **Q2 (a): both modes are permanent.** kayg said "So it should be
       both, in the sense that the server could end its own HTTPS as well as
       it could trust a reverse proxy that's basically configured by the
       admin on the node where the server runs." Direct mode and
       behind-proxy mode are both normal, supported setups with no end date.
       Behind-proxy mode is never described as transitional.
     - **Q4 (a): who counts as the proxy.** kayg first said "i feel like
       this is a simple solution, can't we just tell the infraternal server
       which proxies to trust?", and on option (a) "agreed but how woudl the
       key work?". The key is a client key that setup makes for a proxy
       on another computer. The server recognizes the proxy by its account
       on the same computer, or by a client key made at setup for a proxy
       elsewhere. Never by an address.
     - **Q5 (a): what turns on behind-proxy mode.** kayg said "agreed". The
       proof runs from the server's own two addresses, or from two outside
       networks.
     - **Rejected:** trust by address; a proof that always needs two outside
       networks.
   - *Amended (owner, 2026-12-17 and 2026-12-18, #1124; approved by kayg
     2026-12-19):* a self-hosted
     server's web app may sit behind the person's own HTTPS proxies. On
     2026-12-17 kayg said "So it should be both, in the sense that the
     server could end its own HTTPS as well as it could trust a reverse
     proxy that's basically configured by the admin on the node where the
     server runs." (Q2 (a)), "i feel like this is a simple solution, can't
     we just tell the infraternal server which proxies to trust?" (Q4) and
     "agreed" (Q5 (a)). On 2026-12-18 kayg asked of the first text "how can
     we simplify?", agreed to one way in, the proxy's own certificate
     ("agreed"), asked "why one trusted proxy? can we not have multiple?",
     agreed to several side by side, each with its own certificate and no
     chains ("agreed"), and approved this text with Q-TEXT (a) ("agreed").
     - **Modes.** Behind the person's proxies and direct (D555) are both
       permanent. Behind-proxy mode is the one exception to "port 443 is
       the edge's ... every service ends its own TLS" above: the person's
       proxy ends the outer HTTPS for a self-hosted server. Hosted
       instances keep D477. D291 holds: no extra port is opened for joins.
     - **What a proxy controls.** All outer HTTPS, including device
       connections carried over HTTPS. It can read and change those
       requests and the app files as delivered. Inner protocols (device
       mutual TLS #559, WireGuard) keep their content from it. Extension
       verification of the signed app (D491 Q2) detects changed app code
       only when the browser uses the verifying extension.
     - **How the server knows a proxy.** Only by that proxy's own
       certificate from this server's private CA, proven in every TLS
       handshake. Only keys in the server's root-owned list reach the app.
       Trust never comes from an IP address, an OS account on its own, or
       an HTTP header, and there is no plain TCP backend. Several proxies
       may be listed, each with its own key. For a proxy on the same
       computer, its key file can be owned by that proxy's OS account; for
       a proxy elsewhere, the key file is root-owned and the person copies
       it there.
     - **Adding, removing and reset.** A proxy is trusted as soon as it is
       added: its normal requests reach the app before its test, after a
       failed or skipped test, and until it is removed. Adding a proxy,
       removing one, or changing settings restarts the server once, so
       existing proxies drop briefly. After that one restart, the server
       stays up while the person sets up the proxy and runs its test.
       After a successful removal, no connection admitted under that key
       remains, and the key is refused. A reset replaces the server's
       private CA and removes every proxy; each one stays disconnected
       until it is added again with a new key.
     - **The proxy's own settings are printed, never written (Q-WATCH (a),
       "agreed").** `server proxy add` prints the settings file for the
       proxy; the person checks it and installs it. infraternal never
       writes into another program's folders, the same rule D555 E3 sets
       for `init`.
     - **The visitor's address.** One proxy per request, no chains. The
       server takes the last X-Forwarded-For value. With the printed
       settings, a CDN in front means the CDN's address is used. Addresses
       shown to people are labelled as reported.
     - **The self-test.** After adding, one test request is sent through
       the proxy, unless the person skips it with `--no-wait`. It passes
       only if the request arrives on that proxy's key with a final address
       that isn't one of the fake addresses the test sent. A failed or
       skipped test is reported, and the proxy stays trusted until removed.
       The test cannot catch proxy settings that trust forwarded addresses
       from other networks, route changes made later, or a proxy that
       always sends the same fixed address. A proxy set up to pass a
       visitor's own X-Forwarded-For through unchanged lets that visitor
       choose the address the server sees.
     - **What turns on behind-proxy mode (Q5 (a)).** The proof runs from the
       server's own two addresses, or from two outside networks.
     - **Rejected.** Trust by address; recognizing a same-computer proxy by
       its OS account alone (the 2026-12-17 Q4 text); plain TCP; a Unix
       socket channel; chains; exactly one trusted proxy; (b) requiring a
       passed test before a new proxy is trusted; writing the proxy's
       settings into its watched folder; a proof that always needs two
       outside networks.

538. **The server serves the app files itself, only from the signed bundle
     it holds in memory (owner, 2026-12-13, #930; amends D436's separate
     app file server, follows #980, D517 and D537):** asked whether to fold
     the separate web-file service into the server, kayg said "agreed,
     simplify please".
     - The server process serves the app's files. It serves only the
       release bundle whose signature it has checked and holds in memory
       (#980). It never serves loose files from a folder.
     - The separate `infraternal-web` account and service go away. The
       server keeps its own unprivileged account (D436's least-privilege
       amendment still holds).
     - Like every other service, the server sits behind the edge (D537). It
       never binds 443.
     - **Why:** one fewer process and account. The web service's only job
       was to keep a folder of files away from the server, and serving a
       signed in-memory bundle removes that folder.
     - **Rejected.** Keeping a separate web-file service; serving files from
       disk in the server.

539. **Secrets: losing the only copy is hard, and removing the role removes
     the files (owner, 2026-12-13, #953; extends D531, drops the "sealed
     until restore" proposal):** asked whether Secrets files left from
     before a device reset should be sealed until an owner restores them,
     kayg said "i think it needs to way simpler. 1. we should make it really
     hard for users to lose secrets. they can't ever easily remove the only
     existing copy. 2. make removing the secrets role remove the secrets
     from that machine. that's way simpler and needs no additional
     planning!"
     - **Hard to lose the only copy.** A vault lives on one device (D531's
       C4). The product never lets a person casually remove the only copy:
       removing the Secrets role, removing the device, or resetting the
       device list while that device holds vaults first offers to move
       them to another device, and refuses a plain one-click removal.
     - **Removing the role removes the files.** When a device loses the
       Secrets role through a signed change, it deletes its stored Secrets
       files, as D531 already says for a removed device.
     - **No sealing.** There is no sealed state and no restore step.
     - **Rejected.** Sealing old files after a reset with a separate
       restore or delete step.

540. **Services get their own user from systemd, built only after a
     prototype is measured (owner, 2026-12-13, #930; answers the isolation
     research):** asked whether real installs should give each service its
     own user ID with systemd's `DynamicUser=yes`, kayg said "yes this is
     way easier and simpler, has it been tested yet?".
     - **Choice.** On Linux, each infraternal service (server, relay,
       infraternal agent, issuer) runs under a user that systemd creates when
       the service starts and releases when it stops. No permanent accounts
       are added to `/etc/passwd`. State lives only in systemd-managed
       `StateDirectory=` folders, so a recycled user ID can't reach another
       service's files.
     - **Not tested yet.** Nothing is built. A prototype on a test VM comes
       first and must show: each service's writes stay in its own folder;
       the mesh service works with only the network capability it needs;
       upgrades and restarts keep state; and the start-up cost is measured.
     - **Root.** Installing system services needs root once. The services
       themselves don't run as root.
     - **macOS** has no `DynamicUser=` and keeps its current model.
     - **Rejected.** One shared user with a sandbox per process: it can't
       stop an attack that lands before the sandbox switches on, or one
       that edits what starts next time.

541. **Vault moves and deleting the last copy (owner, 2026-12-13, #930,
     follows D539):**
     - **Moving vaults between devices is built after L1.** Asked "build
       it after L1?", kayg said "sure". Until then, vaults on a device
       still block its removal.
     - **Deleting the last copy is CLI-only.** Asked about an escape that
       deletes the last copy of vaults, where you type the number of vaults
       to confirm and it is never in the app, kayg said "agreed".

542. **Relay hardening and the relay design batch (owner, 2026-12-13
     ~21:15 IST, #930 and #999; follows D9, D316, D407, D524, D537, D538
     and D540):**
     - **Landlock and seccomp on the relay first.** Asked whether the relay,
       the service that parses traffic from strangers, should also limit
       its own files with Landlock and its kernel calls with seccomp, kayg
       said "agreed". The libraries are `landlock` 0.4.8 and `seccompiler`
       0.5.0. They switch on only after a benchmark shows the per-call cost
       is clean. Other services follow after the relay.
     - **(a) Browsers reach the relay directly,** under the relay's own
       name, routed by the edge (D537), instead of through the server:
       "agreed". This amends D9's "the server hands traffic to the relay".
     - **(b) A machine that hosts infraternal for other people never joins
       a customer's deployment as a device.** The customer's first device
       takes the server machine's default Secrets role instead: "agreed".
       kayg asked how people without a spare machine then store their
       vaults; that follow-up is open.
     - *Amended (owner, 2026-12-13 ~21:50 IST, #930):* kayg: "WTF how many
       times do we have to go through with this? normies don't have an
       always on device?". (b) never overrides D497 and D499 K5: on hosted
       instances too, the server's host stores every vault as ciphertext
       by default, so no person needs a device that stays online. The
       hosting machine holds only that storage role in a customer's
       deployment: it cannot open the vaults, open terminals or approve
       anything. The "customer's first device takes the Secrets role"
       part is withdrawn.
     - *Clarified (owner, 2026-12-13 ~22:00 IST):* kayg: "don't build this
       into the server role though? it should have a secrets role?". The
       store is the Secrets role on the machine's own infraternal agent
       (D497, D512), a separate service with its own systemd-made user
       (D540). The server process never holds or reads vault files
       (D491), and the server role gains nothing.
     - **(c) Each device signs its own relay's key,** the server's relay
       included, tied to the admin's grant. The certificate authority is
       not on the relay path. There is no extra admin pin on every relay
       key: "agreed".
     - **(d) A personal device acting as a relay** is visible to everyone,
       and its owner can veto it. It serves the whole deployment: "agreed
       otherwise". kayg asked "why have any caps?" about the proposed
       default bandwidth cap; the cap is open.
     - **(e) Relay names are random labels in a zone outside the server's
       domain** and any wildcard certificate, so a relay page can never use
       the person's passkeys. kayg agreed in substance and asked which
       address they open; the app is always opened at the server's
       address. Which zone a self-hosted install uses by default is still
       held for a strict review.
     - **The server serves the app itself (D538) is built right after L1**
       lands: "agreed". It does not take a lane from L1.

543. **Add device needs no commands; relay caps; which address you open
     (owner, 2026-12-13 ~21:50 IST, #801, #930 and #999; follows D18, D141,
     D181, D291, D498 and D542):**
     - **Add device stays a no-command flow.** Told that the orch had
       described the fallback (run a command, approve the printed link) as
       the flow, kayg said the add-host flow "was originally designed to
       be a very fast way of adding hosts into the mesh without any
       commands at all!". Asked to bring it back on top of join links,
       kayg said "true". From the app, the server connects to the machine
       over SSH with the person's own ssh setup (D181), installs
       infraternal, runs `up`, and hands the join link straight to the
       approve screen in the person's tab. The person authenticates once
       (D504). The server seeing the link adds no exposure: it already has
       SSH access to that machine and serves the approve page. It is built
       right after L1, after a strict review. Typing `up` and approving its
       link stays as the fallback.
     - **No default bandwidth cap on a personal relay (D542 (d)):** "6d
       agreed". The device's owner may set one, and the relay steps aside
       by itself on metered connections such as a phone hotspot.
     - **The app is always opened at the server's address (D542 (e)):**
       "6e agreed". Relay names are used only behind the scenes by the tab
       and are never typed or shown.

544. **Mac join links follow in the next release (owner, 2026-12-13
     ~22:30 IST, #801 and #876; narrows D532 for the Mac):**
     - Asked whether the release waits for Mac join links, with the orch
       recommending that this release ships Linux join links and the Mac
       follows in the next release a few days later, kayg said "agreed".
     - The Mac app says plainly that it can't join yet in this release.
       D532's end-to-end proof (a real browser, terminals to the server's
       own device and to a device joined by link) is met on Linux.
     - JMAC keeps building Mac link mode (r8) on the final slice a head;
       it lands in the next release after its own strict review.
     - **Std time for the macOS terminal timing:** "sure you can, you need
       to collaborate with calternal though". Quiet windows on std are
       agreed with the calternal orch through the Maintainer.

545. **Foreign installs stop with manual steps in L1; faster releases
     (owner, 2026-12-13 ~22:50 IST, #801 and #901; narrows the join-link
     slice a scope, follows D532 and D544):**
     - **Foreign installs.** kayg asked "why not just replace the install
       because as root, I can replace the install manually anyways? it's
       just a matter of convenience?". The orch explained that replacing
       in place loses the old install's keys and vault files, and that any
       root write into paths another account could swap needs the same
       guards, so replacing costs as much as moving aside. Asked whether
       `up` should, for this release, stop and print exact steps (stop
       and disable the named service, move the named paths to a folder
       you keep), tested on a real VM, with the automatic
       `--set-aside-foreign` after the release, kayg said "agreed".
     - Every printed step must pass when a non-root person runs it
       exactly as printed on a real VM. A step that is refused again when
       followed is a bug.
     - **Faster releases without more machines:** kayg said "agreed" to the
       orch's plan:
       - no strict review starts on code without a green compile row and
         lint rows for the crates it changes;
       - scope that a tested manual step can cover waits for a later
         release;
       - join-link slices c and d start now on top of the current heads,
         not after a and b;
       - lanes run lint on the crates they changed first, failing fast;
       - the flaky reds that force reruns (#960, #1002, #974) get fixed;
       - after this release, a release is cut from `main` every week, with
         unfinished features behind switches, so one late feature never
         holds the others back.

546. **The infraternal agent stays root; its roles run as their own users
     (owner, 2026-12-13 ~23:40 IST, follows D540; direction only):**
     - Asked whether the infraternal agent should be split so less of it
       runs as root, with the work starting after this release, kayg said
       "yes as the direction but let's not start now".
     - kayg added "no need to even have a small helper, the agent can run
       as root but the *roles* can run under their own user processes".
       So the infraternal agent itself keeps running as root, and each
       role it hosts (relay, Secrets, and later ones) runs in its own
       process under its own user, using D540's systemd users once the
       D540 prototype is measured. No separate small root helper is built.
     - Nothing changes in this release. The design paper and the work
       start after the release.

547. **The offline shell keeps only the fonts it needs (owner, 2026-12-14
     ~15:55 IST, #1005, #1025):**
     - The release offline shell was 8,453,310 bytes, over its 8 MiB budget,
       because release builds add the Secrets module and the dev gate did not.
     - kayg picked option (b), "this is indeed the correct way!": the offline
       shell keeps only the default terminal font, the page fonts and the
       symbols font. Any other terminal font is kept the first time it is used.
       Offline, a font never used before draws in the system monospace font;
       the picker still shows the choice, with no notice. The release shell
       becomes 6,754,907 bytes.
     - The release web build with Secrets, checked against the 8 MiB budget,
       becomes a blocking gate row (#1025).
     - Rejected: raising the budget to 10 MiB (every first install grows),
       loading Secrets lazily (Secrets breaks offline), and only removing
       duplicate docs (frees about 170 KB).

548. **No backwards compatibility; account calls for #951 (owner,
     2026-12-14 ~15:55 IST):**
     - **No backwards compatibility, anywhere.** kayg: "there are no existing
       planes, there are no existing servers, no backwards compatibility to
       care for, and this is the last time I'm telling you that." Nothing is
       deployed, so code never reads, migrates or carries an older format,
       and such options are never put to the owner. This restates the earlier
       "no backwards compat needed" rulings as one standing rule.
     - For #951 this means the old (v1) saved browser checkpoint is not read
       at all: its reader, migration and tests are removed, and the roster
       checkpoint digest keeps its first domain name.
     - **An admin who still owns devices cannot remove themself.** kayg
       "agreed with the recommendation": the change is refused for now, and an
       explicit hand-over operation comes later (it is a format change).
   - *Amended (owner, 2026-12-17 14:40 IST, #1137):* until the product has
     had one numbered release there are no interim solutions as well as no
     backwards compatibility. kayg said "Yes, please, in general, until our
     product has had even a single Numbered release. Don't aim for interim
     solutions or backwards compatibility. Just move forward as fast as you
     can without keeping compatibility with any of the existing temporary
     that we do."
     - Code does not carry a stopgap that says "until X". It builds the
       target design. Old formats and dead interim paths are deleted, one
       atomic slice each (#1137).
     - From the first numbered release on, compatibility rules apply again
       (D347's amendment of this date).

549. **No TUI (owner, 2026-12-14, #768):** "we previously discussed adding
     a TUI for infraternal, please remove it". The interactive terminal
     client is out of scope. This ends the two 2026-12-05 TUI amendments
     under D311 and D473. The plain CLI stays automation-only (D311),
     and `infraternal ssh <machine>` stays (D314). The device-code sign-in
     and the signed-in sessions list stay, because the iPhone app and
     #564 use them. Branch `j1869-tui` (97248aa7c3) never reached dev and
     is deleted.

550. **Join links ship without re-joining as the same computer (owner,
     2026-12-14, #801, #1009):** "this is fine!". In this release a
     computer already in the device list that runs the join command again
     is refused, and told to join as a new device with
     `sudo infraternal up <address> --start-over`. After the release, the
     computer signs its join request with the key it already has and the
     server checks that signature. A single start-over command for an
     enrolled computer (#1009) is "agreed but later": after the release.

551. **The server's mesh presence is a server process, not an agent; one big
     file and a code diet (owner, 2026-12-17 ~11:05 IST, #1134, #1125):** asked
     about the server's own device in the mesh, kayg said "and the server's
     node shouldn't be a thingit should be a process from the server itself!
     no separate agent for the server", "of course i could sitll install a
     device on the server if I wish to but we won't do that for our hosted
     stuff". On binary size: "i would defintiely love one big file and cut it
     down instead of the \"parts\" approach", and later "relax the limit -
     cut as much as you can, that's what i wanted while keeping all features
     and we are going to have more features as we grow so the binary will
     only grow in size".
     - The server's presence in the mesh is a process of the server itself.
       There is no infraternal agent for the server. A person may still
       install a device on the server's computer, but the product does not
       do it for hosted instances. This supersedes the marked server agent.
     - Each shipped binary stays one big file. The way to a smaller binary is
       cutting code, not splitting it into parts.
     - The 10 MiB goal of 2026-12-16 (#1125) is relaxed into "cut as much as
       you can while keeping all features"; the size will grow with the
       features.
     - **Rejected:** a separate agent for the server; a parts approach.

552. **Login refusals lift only through an owner-signed rule; there is no
     local unlock command (owner, 2026-12-17, #1118, O6 (b)):** asked "So if
     I later add an access rule that grants the login again, would that not
     work? Do I have to be root on that device? Like, they on the device
     that the agent is refusing on, to get access back, or what?", then
     "I'm not running a server now. Just talk about, with respect to, after
     the signed rules exist, you made me think that the whole design makes
     for the case where I have to run a local command in order to Grant
     access."
     - There is no local unlock command, ever. A login refusal on a device
       lifts only through a rule signed with the owner's key, after U13.
       No one is asked to be root on the refusing device to get access back.
     - No document describes a local unlock or clear.
     - **Rejected:** a local command that clears a refusal.

553. **Setup finishes in a browser only (owner, 2026-12-17, #1145, SETUP
     (a)):** kayg said at 14:42 IST "Once the server init is done, I think
     it should basically give me a URL where I can finish the rest of the
     setup ... the web browser one should be preferred because it's way
     easier to click around and finish the setup and it's way more
     informative than staying in the terminal", and at 15:56 IST, told that
     this means one path only, "effectively what you're saying is that
     there's only one path right? the browser path? that's fine by me".
     - `infraternal server init` ends by printing one link that already
       carries the one-time setup code, plus a QR code of the same link. The
       link opens in any browser on any device; the browser never has to run
       on the server.
     - There is no terminal-only path (no USB security-key CLI).
     - A plan comes first: the link format, the code's lifetime and the QR
       rendering without a new foundational library, or a measured choice
       for the owner.
     - **Rejected:** a second, terminal-only setup path.
   - *Amended (owner, 2026-12-18 17:26 IST, #1145, U13 first trust; approved
     by kayg 2026-12-19):* setup
     ends in the browser. Shown the whole first-run flow, kayg said of the
     step where the person can use the product right after browser setup
     "i really think the setup should end here? the rest of the setup
     needs to be simplified?", and on "setup ends in the browser, and adding
     your first device is the key check", "agreded".
     - Browser setup is the end of setup. Nothing else is required before
       the person can use the product.
     - The first device the person adds from the app or the CLI is the
       check of the account's first trusted key (U13). It is not a separate
       setup step.
     - How the check works is part of the U13 first-trust design
       (`reviews/u13-first-trust-memo.md`) and is not decided here.
     - **Rejected:** more setup steps after the browser.

554. **One approval flow for every passkey tap (owner, 2026-12-17, #1137, B12):**
     asked, kayg answered "agreed". Every passkey tap that approves
     something goes through one approval flow, built together with U13
     (signed login rules). The tap and the client that signs follow D527's
     amendment of this date. Needs a plan and a strict review before code.

555. **The built-in edge: our own small edge owns 443, certificates come
     over port 443, and a program already on 443 is the user's to
     configure (owner, 2026-12-16 ~23:28 to 23:32 IST, #1124; makes D537's
     edge concrete, follows D316, D407 and D477):** asked the edge
     questions E1 to E3, kayg answered as quoted below.
     - **E1: "agreed".** Our own small edge, built into the infraternal
       binary, owns TCP and UDP 443. It routes by name (SNI) without
       decrypting (D477) and hands the connection to the local service.
       Traefik, the publish role (D316, D407), sits behind it for published
       names. kayg's question with this answer was "how would our traefik
       would share 443/udp and 443/tcp with edge?"; with the edge in front,
       Traefik no longer binds 443.
     - **E2: "agreed".** Certificates come from ACME with TLS-ALPN-01 on
       443. kayg first asked "how would tls-alpn-01 work differently from
       http01 or dns01?" and agreed after the explanation. The server holds
       the account and certificate keys, and the edge routes `acme-tls/1`
       to it. The person's own certificate (`--tls-cert`) stays as the
       fallback, for a server behind CGNAT and for names that exist only at
       home.
     - **E3: "yes we should absolutely support reverse proxies"** and, on
       what init does when another program holds 443, "this, ask the user
       to configure that instead". When another program holds 443, init
       stops, names that program, and prints the config for it. It never
       edits another program's setup.
     - **Rejected.** For E1: Traefik in front of everything (216 MB
       executable, about 110 MB resident, cannot pass UDP 443 to the relay,
       and would hold the key), and leaving 443 to the person's own proxy.
       For E2, for now: DNS-01 with a stored provider token, and waiting
       for dns-persist-01.
     - **Later answers (owner, 2026-12-17 ~11:10 IST).** E4, which ACME
       library: kayg first asked "do we already use instant-acme or what?",
       then answered (a) instant-acme with "agreed". P1, running behind a
       reverse proxy that ends TLS: (a) support it fully, "agreed this
       should be the default"; how that mode works is in D537's amendment
       of 2026-12-17 (Q2, Q4, Q5).
     - Research: `research-edge-1124.md` and
       `research-tls-terminating-proxy-1124.md` (orch/reviews).

556. **One `uninstall` command with a scope (owner, 2026-12-16 ~23:20 IST,
     #1126; follows D548):** asked how uninstall should look, kayg said
     "infraternal uninstall --all or infraternal uninstall --server or
     infraternal uninstall --agent sounds better? right?". Orch recorded it
     as agreed.
     - There is one `infraternal uninstall` command with `--agent`,
       `--server` and `--all`.
     - With no scope it changes nothing and lists what is installed.
     - `infraternal server uninstall` goes away. There is no old spelling
       kept (D548).
     - Work starts after #1064 lands.

557. **Proxy certificates come from rcgen on AWS-LC; no new OpenSSL
     code in the product (owner, 2026-12-18 20:55 and 21:11 IST, #1124,
     Q-TLS and Q-ISSUE (b); approved by kayg 2026-12-19; applies D434,
     follows D537's amendment of 2026-12-17 and 2026-12-18):** asked to keep
     OpenSSL for the proxy listener, kayg said "didn't we plan on removing
     OpenSSL and keeping only AWS-LC-RS?". Asked how the server should make
     the proxy certificates, kayg chose (b) rcgen: "add it as long as rcgen
     is mature and stable and updated to cover coming up cves".
     - The proxy listener (mutual TLS, D537) runs on rustls with the AWS-LC
       provider, like the rest of the product's TLS (D434).
     - The server's private CA and each proxy's certificate are made with
       rcgen 0.14 using its `aws_lc_rs` backend. Certificates are checked
       with rustls.
     - No new OpenSSL code goes into product code. Test fixtures may still
       use OpenSSL. OpenSSL code that already ships (for example D86's
       passkey checks) is not changed by this decision.
     - **The condition.** rcgen stays only while it is mature, stable and
       kept up to date for new security advisories. Checked on 2026-12-18:
       rcgen 0.14.12 (released 2026-12-07), maintained by the rustls team,
       no security advisories, and covered by CI's advisory check. If rcgen
       stops being maintained or an advisory against it goes unfixed, the
       choice comes back to kayg.
     - **Rejected:** keeping OpenSSL for the listener; (a) making the
       certificates with OpenSSL; writing our own certificate code.

558. **The signed device list needs no witness (owner, 2026-12-18
     23:07 IST, U13-W = S; approved by kayg 2026-12-19; follows D491 Q3 and
     D552; replaces U13 question 1):** asked whether every change to the
     signed device list needs a witness, after asking "what's a server
     operator and are we going to have the tailscale lock approach where we
     have two signing keys or what? didn't we want a simpler and more secure
     approach than them?" (21:11 IST) and "wasn't a signed device list our
     initital design as well?" (23:00 IST), kayg answered "S".
     - Before signing a change, the person's app or CLI asks the person's
       other devices for their latest list for a short time, then signs.
       There is no witness step, no limited first phase, and no waiting
       because a home device is off.
     - What holds either way: the server cannot add a device or a key,
       cannot grant access, and cannot roll a device back, and one honest
       app never splits the person's list. A terminal is opened only on a
       device confirmed as the person's for login rules and restores.
     - **Accepted costs.** If the server cuts the signing device off from
       every up-to-date device, it can get a change signed that conflicts
       with one made elsewhere (for example by a spare), and the person
       might never find out. Even with honest signers, the server can stall
       signing for as long as it wants by handing over a newer signed
       change while hiding the one before it. It can already hold back
       changes under either option.
     - Reviewed text: `reviews/u13-simple-option-r5.md` (R-U13S5 GREEN).
       U13 questions 2 to 6 (spares, terminals on a server-run device,
       warnings, the add-device code, script joins) are still open.
     - **Rejected:** (W) a witness for every change after the first one
       (changes wait while no witness answers, a stale witness can still
       miss a removal, and losing the last witness forces a fresh setup).

559. **The signed device list names every device; DNS hides the ones
     a device cannot reach (owner, 2026-12-19, U13-V2 (a); approved by kayg
     2026-12-19; extends D327; replaces the 2026-12-18 U13-V (b) goal):**
     three designs that hid whether a device exists went RED in strict
     review (`reviews/u13-visibility-r{1,2,3}-review.md`). Asked whether (a)
     is "basically the initial design, where the signed device list would
     contain the device names of every device, and then the DNS could
     optionally basically say that there's no such device", and whether to
     keep names in the signed list, kayg said "agreed".
     - The signed device list holds every device of the deployment,
       including its name. Every device checks every change itself (D558,
       no witness).
     - A device's DNS answers only for devices it may reach (same person,
       or a verified signed rule). For any other name it answers "no such
       device" (D327).
     - The mesh config does not send a device the details of pairs it is
       blocked from. Screens never show other people's devices.
     - Accepted: device software holds every name in the list, so a
       compromised device can read them. Names are not secrets the way
       keys are.
     - **Rejected:** hiding that a device exists, with one trusted checker
       (b) or with no trusted party (c); both add a lot of machinery.

560. **No browser terminals until signed login rules exist; an empty
     account is refused (owner, 2026-12-17 14:04 IST, #1118, #895, O1 (a),
     O2, O3 (a); approved by kayg 2026-12-19; follows D491 Q3, D552 records
     O6):** asked the signed-opens questions, kayg answered:
     - **O1 (a), "agreed".** Browser terminals are refused on every route,
       kind and device until signed login rules (U13) are designed and
       built and a client signs (Path B). Shells on the device itself, and
       SSH with the person's own keys to an independent sshd, keep working.
     - **O2, "that's fine there is no server running anyways".** kayg
       accepts what the cut switches off until its successor lands: mesh
       SSH until U14; remote root work and setup until U15; publishing and
       mesh changes only from the device's CLI until U13; login revoke
       returns a receipt but no access report; queued output can still
       leave after a revoke; a roster removal survives a restart only once
       the device has synced its marker.
     - **O3 (a), "ofc, i feel like this could also come from emil's
       break-ui https://github.com/emilkowalski/skills".** An empty OS
       account name for a new terminal is refused. The person names the
       account, and the name is signed. Nothing ever falls back to the
       infraternal agent's own effective account. This replaces the earlier
       plan amendment that let an empty name mean "the person's own
       ordinary account", which had no trusted basis.
     - Plan: `reviews/signed-opens-plan-r9b.md` (R-SOPEN9 GREEN).
     - **Rejected:** (O1 b) keeping today's server-trusted browser
       terminals until U13; (O3 b) keeping the empty-name fallback.

561. **Our own edge and the managed Traefik each get a GUI (owner,
     2026-12-18 20:55 and 21:11 IST, #1153, Q-GUI; approved by kayg
     2026-12-19; follows D316, D407 and D555; direction only):** answering
     Q-WATCH, kayg said "as for our OWN traefik, we should have a full GUI
     to configure/manage traefik", and then "did you forget our traefik
     sidecar? we should have a GUI for both our own edge and our managed
     traefik".
     - The product gets a full GUI to configure and manage both the
       built-in edge (D555) and the Traefik it manages for publishing
       (D316, D407).
     - This does not change D537's rule that a person's own proxy, one that
       infraternal does not manage, gets its settings printed and is never
       edited (D537, amendment of 2026-12-17 and 2026-12-18).
     - Needs a design grill, a plan and a strict review before code.
