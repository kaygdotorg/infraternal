<!-- Build, review and verification workflow for infraternal contributors. -->
# How infraternal is built

Adopted by the owner on 2026-10-06 (P1). This file is the standing process.
`CLAUDE.md` points here, and each job prompt includes the Definition of Done.

The adopted [engineering practices](ENGINEERING.md) (D351) guide code and
review; their checks complement this process.

The principle: **machines enforce performance, people decide matters of
judgment, and nothing waits on either.**

## 1. Performance is a gate, not a review

- Benchmarks run only on the pinned perf VM (`infraternal-perf-01-backup01`),
  which is used only for benchmarks, never for builds. Every run goes through
  the VM's `perf-run [--cold] [--root] [--out DIR] -- <cmd>`: it takes the
  exclusive lock, optionally drops caches, and snapshots the machine before and
  after. Built binaries are copied to the VM. Numbers that must come from real
  Apple hardware are measured on the bare-metal MacBook Air (`mba`; owner,
  2026-11-20): never build there, copy finished binaries, take its lock
  directory first and remove it after.
- Each budget in DECISIONS 41 (rewritten as D375's 120 Hz table, §6) and 81
  is a CI check that fails on a regression:
  - keystroke overhead and frame time, measured from the real UI;
  - flood throughput;
  - reconnect time;
  - zero idle wakeups;
  - RSS at realistic scale (for example 50 sessions, not 1);
  - bundle size;
  - first paint.
- Browser specs that assert a frame or motion budget carry the Playwright tag
  `@perf` (`{ tag: "@perf" }` on the test). They only mean something on a quiet
  machine, so `apps/tracer/playwright.config.ts` leaves them out (one
  `grepInvert`) for `scripts/verify`, the nightly browser suite and every shared
  build host (compute01, dev-02). On the perf VM, run them through
  `TRACER_PERF=1 perf-run -- bun x playwright test --grep @perf` from
  `apps/tracer`. A new spec that asserts wall-clock cost gets the tag.
  The perf VM has no checkout tooling for the browser suite, so a run there is set up
  by hand in a folder of your own (J1225): `git archive <sha> | tar x` into it,
  `bun install --frozen-lockfile` in `apps/tracer` with bun 1.4.4 from the nix store
  (`/nix/store/*-bun-1.4.4/bin`), `PLAYWRIGHT_BROWSERS_PATH=~/nightly-latency/browsers`
  (the headless shell, read-only), and a private copy of `~/nightly-latency/libs`
  whose `fonts.conf` points its `cachedir` at your own folder (`LD_LIBRARY_PATH` to
  `libs/usr/lib/x86_64-linux-gnu`, `FONTCONFIG_FILE` to that `fonts.conf`). Then
  `TRACER_PERF=1 TRACER_TEST_PORT=<free port> TMPDIR=<private dir> perf-run --out <dir> -- bun x playwright test <spec>`.
  Headless Chromium paints at 60 Hz there; `TRACER_CHROMIUM_FLAGS="--disable-renderer-backgrounding
  --disable-gpu-vsync --disable-frame-rate-limit"` lifts the cap (the frame callbacks then run
  at 500 to 900 Hz, which is the page's rate and not a monitor's; `mesh-arrow-latency.spec.ts`
  reports it as `displayHz`). `perf-run`'s lock is not first come first served: a queued run
  can wait an hour behind other jobs, so start it early. A run that is stopped by `timeout`
  leaves its test server (`serve-tracer`) listening: stop it by pid before the next run.
  Currently tagged: mesh-perf, the mesh frame budgets, motion-audit,
  clusters-frames and clusters-keyboard-split. Not tagged: `perf-hud` (checks
  that an injected stall is recorded, not how fast anything is) and
  `row-swipe-continuity` (checks the row's position against the finger, and
  only logs frame times).
- Nightly: a trend of every budget, plus fuzzing of every parser.
- Memory is always reported per unit × the expected count. A number for one
  session is not evidence.

## 2. Each lane can be reviewed when it arrives

Definition of Done (it is in every job prompt):

1. The contract is followed. Contract changes are proposed on the issue
   before the code changes, and they are additive where the contract is
   frozen.
2. Atomic commits. Each commit builds, is formatted and lint-clean
   (`cargo fmt --check`, `cargo clippy` for the touched crates, `bun run
   check` for touched TypeScript) and passes the tests of the code it
   touches. Before any other run, run `scripts/verify quick` (#329): a
   few-minute pre-check that stops at the first failure of `cargo fmt
   --check`, then `cargo clippy --workspace` (the gate's own flags, so the
   gate reuses its artifacts) and the unit tests (lib and bin targets) of the
   packages changed against the merge base with `origin/dev` (all packages
   when a root manifest, the lockfile, the toolchain file, `.cargo/` or
   `vendor/` changed), and the tracer typecheck when TypeScript changed.
   Clippy is not limited to the changed packages: a narrower feature set
   makes feature-dependent lints fire in untouched crates that the gate never
   reports.
   The unit-test row builds first, untimed, and then runs the tests under a
   hang timeout (`VERIFY_QUICK_TEST_TIMEOUT`, 1500 s), so a cold compile on a
   busy host cannot be reported as a hung test (#509).
   It does not cover dependents of a changed crate, integration tests, the
   static builds, cargo-deny or the repository checks, so it never replaces
   `iterate` or `fast` and is never quoted as the gate. The `test` row of
   `fast` and `iterate` runs `cargo test --no-fail-fast` and lists every
   failing test at its end, so one flaky test cannot hide the others (#509). Its
   test run, after an untimed build, has its own hang timeout
   (`VERIFY_TEST_TIMEOUT`, 5400 s), and a server auth test that keeps the shared
   test lock for 900 s stops its binary by name (#596). The test row builds
   once for the whole workspace, lets Cargo record each test binary's exact
   command and environment, and then runs the binaries `VERIFY_TEST_JOBS` at a
   time (default half the cores, 2 to 8; 1 gives the old serial order) (#789,
   D481). The gate's rows sit in four lanes: tests (clippy and the `test`
   row), host (the other host-target rows), cross (other targets and the
   static release builds) and scripts (Python, Bun, Nix, release checks and
   the TypeScript gate). On one machine `fast` runs tests then host, cross
   (in the nested target `$CARGO_TARGET_DIR/lanes/cross`) and scripts side
   by side; `VERIFY_LANES=0` runs them one after another. CI runs each lane
   as its own job on its own runner slot, in a warm checkout and target kept
   per lane and slot (`scripts/verify lane <name>`,
   `.forgejo/workflows/gate-lane.yml`, called by `gate.yml` and
   `gate-branch.yml`, #798). A push to `dev`, `main` or a `train/*` branch
   runs all four lanes; a push to any other branch starts no CI run (owner
   decision 2026-12-20, #1173), because branch heads gate locally, in their
   kits on the build hosts and in the merge train (`docs/operations/ci.md`).
   `gate-branch.yml` runs only the `scripts` lane on `gate-any`, and only
   when started by hand. A case-sensitive push filter selects the gate refs,
   because Forgejo folds case for expression equality and `startsWith`. Local
   `fast` and `iterate` still run every row, and
   `scripts/test-verify-architecture.py` lists them all and checks that the
   CI lane jobs cover every lane on gate refs, that no other branch push
   triggers a run, and that the by-hand workflow runs only scripts. A lane, `fast` or `iterate` refuses to
   start when the filesystem of its target has less than
   `VERIFY_MIN_FREE_GIB` GiB free (default 40, 0 turns it off). It exits 75
   and names the free space and the threshold (#798). Set
   `VERIFY_QUICK_BASE` to compare against another ref. Between commits,
   iterate with `scripts/verify iterate` (#204): the
   same fmt, VT fmt, clippy, tests, cargo-deny, plugin compile-out,
   TypeScript and repository artifact checks, without the two static release
   builds, linkage, D244 key-heap and D243 size checks. The full
   `scripts/verify fast` (static builds included) is the final gate: it runs
   at milestones and always on the branch head before you report done, hand
   off to review, push for integration or merge; its output is quoted
   verbatim on the issue. Start that final run with `scripts/gate`: it runs
   `scripts/verify fast` and records the result for the commit. The release
   runner counts only the records its own gate job signs
   (docs/operations/release.md, D23). Both modes run the `tracer unit suite` row with
   `cd apps/tracer && bun test src` in one process, so module mocks and browser
   globals leaking between source test files cannot hide behind separate runs
   or a hand-picked file list (#503). A green `iterate` run is never quoted as the final
   gate. The commit body gives the why, the rejected alternatives, and the
   decision or issue references. (Owner, 2026-10-11: the full gate on every
   commit cost about half of each job's time on the shared build host.)
3. Tests against real engines (real PTY, real sshd, real Docker or Podman).
   Parsers have fuzz targets. Each bug that is found gets a failing test
   first.
4. Numbers against the budgets, at scale. The machine and its load are
   recorded.
5. Module doc comments. Non-obvious code explains its invariants.
6. The issue is updated: start (branch and base), findings, finish (head and
   gate output, verbatim).
7. The author runs the reviewer checklist for its area before it reports
   done.
8. Raw screenshots, logs, traces and measurement receipts live outside the
   checkout under `$HOME/.cache/codex-scratch/<job>/evidence/`. Attach selected
   files to the issue with the orchestrator-provided `issue-attach <N> <file>...`
   helper; do not commit generated evidence.

Then an independent reviewer job (with a different model or prompt, and
given only the diff and the contracts), then a fix round if one is needed.
Reviews and fixes run at the same time as the next lane's build.

## 3. Decisions never block builders

- Foundational choices (libraries, engines, transports, crypto, UX patterns)
  go to the owner as grill questions with measured trade-offs. Jobs measure.
  They never choose (CLAUDE.md, "Foundational choices").
- Open questions run as time-boxed spikes next to the lanes. Spike code is
  never merged.
- A lane starts only when its ground is decided.

### Database migrations [347]

The server's schema starts from one file,
`crates/infraternal-server/migrations/20260101000000_schema.sql`. Before the
first numbered release the history may be squashed into that file again: asked
whether to squash the migration files, kayg said "agreed, simplify, remove old
rcap" (D347 as amended 2026-12-17, D548). Nothing is deployed, so no database
needs the old files, and a database made by an earlier build is not migrated:
start it fresh. From the first numbered release on, every file that shipped
stays as it is.

Create new migrations with `scripts/new-migration add_foo`. The helper writes
`crates/infraternal-server/migrations/YYYYMMDDHHMMSS_add_foo.sql`, using UTC
to the second. Use lowercase words joined by underscores. If that second is
already occupied, retry in the next second. `verify quick` and `verify fast`
reject duplicate versions, names that are not timestamps, and files that sort
before the schema file, including untracked files. A collision between
branches caught on integration needs a fresh timestamp before the migration
has been applied anywhere. Never rename or edit a migration already applied to
a database: its version and source checksum identify its history.

SQLx sorts numeric versions, so every timestamp follows the schema file. It
applies every unapplied version, including an earlier timestamp merged after a
later one. Keep `ignore_missing = false` and checksum validation enabled. A
merged build must contain every applied migration; running a build that lacks
an applied file fails deliberately, and so does a database whose history names
a file this build does not have (`VersionMissing`). Timestamp order does not
resolve schema dependencies: dependent migrations must merge with their
prerequisites and use a later timestamp. Independent branch changes must work
in either arrival order. Regression tests exercise real SQLite with the
shipping migrator flags, both timestamp arrival orders and altered checksums.

A migration that edits `sqlite_schema` must preserve every column's storage
position. Capture the old column names and ordinals before the edit. After
`PRAGMA writable_schema = RESET`, compare those ordinals with the new schema
and check the SQLite storage class of each existing column using `typeof()`
and a table scan (`NOT INDEXED`). Put both checks in the migration transaction,
with named failing constraints so the error identifies the table or layout
problem without exposing row values, and test it against a database with real
rows in both column orders.

## 4. Integrate all the time, and dogfood at once

- Small, frequent merges to `dev`. The gate runs on the merge result every
  time. Integration fixes are part of the merge commit, and they are
  explained.
- Branches reach `dev` through the merge train (D481,
  [merge-train](operations/merge-train.md)). A job gates its own head once
  and marks it ready with `scripts/merge-train ready`. The train merges up
  to 4 ready branches onto `dev`, gates the result once, and on green moves
  `dev` and tags `green/<n>`. A red batch is bisected, and only the branch
  that broke it is dropped. Jobs do not re-merge `dev` into their branch to
  re-gate.
- Each merge to `dev` deploys a preview (infraternal-dev now, monitor01 when
  the tracer runs). The owner tests the real build.
- Each change that the owner can see has a three-line "how to test" note on
  its issue. Each problem that the owner reports becomes an issue with a
  failing test before the fix.

## 5. Capacity

- Heavy commands (cargo build, test and clippy, `scripts/verify`, browser
  suites, static builds) run on a build VM, `infraternal-dev-01-compute01` or
  `infraternal-dev-02-std`, as `~/infraternal-ops/build-slot <cmd>`. The slots
  limit how many run at once, and the count changes with the host's load, so
  `build-slot --status` (slots, queue, free disk) is the truth, not this page.
  The control host only edits and runs git.
- The Mac Studio and its macOS VM (`infraternal-macos-01-std`) build and test
  the native macOS parts of the infraternal agent (S2) and run Safari and the
  iOS Simulator. A macOS VM has one job at a time and needs no slot.
- Jobs avoid wording that tooling filters flag. Process-termination tests
  are described neutrally ("abrupt stop", "restart").

## 6. High-latency test profiles [D122, D130]

- Test links default to a 300 ms round trip with ±30 ms round-trip jitter.
  `INFRATERNAL_TEST_RTT=0` disables delay for a local debug run.
- `scripts/latency_proxy.py` is a loopback-only, rootless byte-stream relay. It
  sits between Chromium and the tracer test double, and between native test
  clients and the real infraternal agent over the fixture socket pair. The
  relay delays each direction by half the configured RTT. It samples jitter
  for each active burst and reuses that sample across TCP chunks, because TCP
  read boundaries can split one HTTP request or WebSocket frame. The relay
  preserves stream bytes and order; it needs neither root nor `tc`.
- The tracer test link serves HTTP/2 over TLS by default, as production does
  (#580). The relay's upstream is `apps/tracer/test/tls-front.ts`, which
  answers ALPN `h2` as HTTP/2, other TLS as HTTP/1.1 (WebSockets) and plain
  HTTP unchanged on the same port. Each run gets a fresh `localhost`
  certificate that Chromium trusts by its key hash. Over HTTP/1.1 a page's
  chunks queue on six connections, so load times measured on that link were
  seconds longer than a person sees. `TRACER_TEST_HTTP=1` keeps the plain
  HTTP/1.1 link for comparison. Load-time checks still belong in the perf
  harness, not in spec assertions.
- Native fixtures keep session sockets in a short per-run scratch directory
  (`INFRATERNAL_TEST_STATE_ROOT`, defaulting to
  `$HOME/.cache/codex-scratch/infraternal`). `fixture_state` checks that the
  generated Unix-socket path and its longer `.upstream` test relay path fit
  Linux `sun_path`; worktree-relative target paths can exceed that kernel
  limit.
- `python3 scripts/latency_proxy.py self-test --samples 31` measures the
  configured loopback RTT and prints `METRIC name=network_rtt_selftest ...`.
  `scripts/verify fast` runs a three-sample zero-delay byte-forwarding check
  without a timing bound; the configured RTT measurement stays in the latency
  profile. The full
  `scripts/verify latency` profile runs the relay self-test, a real agent/PTY
  echo and flood probe, `verify-auth-browser`, and the two production-tracer
  specs that print D375 rows (`test/terminal.spec.ts`,
  `test/latency-profile.spec.ts`), twice (see "Frame pacing" below). The
  whole functional browser suite is not part of the profile: it took about
  5 h on one worker and measures nothing the table needs; it runs in the
  nightly browser suite (D373). Playwright uses `TRACER_TEST_PORT` (default
  4621); concurrent runs must choose distinct ports. The agent is built for
  the host's own target, so the profile runs on x86_64 and aarch64 VMs.
- The TCP relay does not emulate the requested 0.5% packet loss: dropping bytes
  would corrupt a reliable TCP/WebSocket stream, and the available CDP
  `packetLoss` setting is documented for WebRTC rather than HTTP/WebSocket
  traffic ([Chrome DevTools Protocol](https://chromedevtools.github.io/devtools-protocol/tot/Network/)).

  The gate therefore reports `loss=unsupported`; packet loss needs a separate
  transport-level mechanism that preserves TCP semantics.
- **Latency targets [D375].** The owner set every latency budget at 120 Hz on
  2026-11-09; one frame is 8.3 ms. This table replaces D41's budgets and the
  old "RTT × 2 + 300 ms" reconnect bound.

  | Measure | Target, p99 | Measured by |
  |---|---|---|
  | Own work with prediction, and the letter in the first frame after the key | own work at most 4 ms; first frame | tracer scenario at 60 Hz pacing (vsync on): prediction cost p99 over 100 probe keys, and every key's letter placed in an animation frame (a declined prediction counts as late). Reworded by the owner, 2026-11-21 (D375 amendment) |
  | Real echo | round trip + 16.7 ms | tracer scenario, prediction off, key to painted echo |
  | Flood effect on typing | at most +8.3 ms | `verify-latency.py`, echo p99 growth with another and the same PTY flooding (the worse one) |
  | Own overhead, no network | 8.3 ms (stretch 5 ms); gate 12 ms until reached | the report: real agent echo p99 with the relay delay at 0 (`verify-latency.py`) plus the browser's own spans p99, keydown to send and echo arrival to paint (tracer scenario) |
  | Reconnect, last screen | 8.3 ms | tracer scenario, socket drop to the first frame showing the last screen |
  | Reconnect, typable, resumed link | 1 round trip + 50 ms | `verify-latency.py`, re-attach over the live link to the agent's Ack |
  | Reconnect, typable, after a network change | 4 round trips + 50 ms | tracer scenario, socket drop to the first resumed echo painted (D267) |
  | Rendering | 120 fps at 10 MB/s output | `latency-profile.spec.ts`, 1000 / p99 frame interval while the terminal takes 10 MB/s |
  | First paint | under 1 s on a mid-range phone | `latency-profile.spec.ts`, phone viewport, CPU slowed 4×, no injected delay |
  | Second burst, extra frames | 0 extra frames | `second-burst.spec.ts`, two output messages back to back, p99 of the frame that draws the second minus the first frame that could (D375 amendment, #569) |
  | Idle infraternal agent | under 15 MB RSS | `verify-latency.py`, agent RSS idle, with no session and with one quiet session (the larger) |

  Every row is printed on every run as `METRIC name=d375_<row>`, and
  `scripts/latency_targets.py report` ends `scripts/verify latency` with the
  table: measured value, target, the gate used and PASS/FAIL. A missing row
  fails the run like a missed one. The full log is kept under
  `$HOME/.cache/codex-scratch/latency/evidence/`.
- **Remote-enabled server idle [D81, #602].** The report shows two advisory
  rows for the release server with `--remote-listen`, one with no connected
  hosts and one with an authenticated Linux host over QUIC. The probe counts
  server task schedule-ins from Linux `/proc`, with no requests during the
  windows. Five fresh fixtures each contribute one 60-second window per
  configuration. With five samples, nearest-rank p95 is the maximum. The
  initial budgets of 154 and 187 activations per minute round the measured
  baseline p95s of 140 and 170 up after adding 10% (J1321, #602). The CA clock
  check runs in both cases. The connected host also
  adds QUIC keepalives and acknowledgements. To run these rows alone, use
  `scripts/verify-remote-server-idle --binary /path/to/release/infraternal`
  on Linux with unprivileged user namespaces, iproute2 and OpenSSL available.
- **Rows a person sees (#569 finding 2, #573; reported beside the ten).**
  The ten rows above type one synthetic key at a time into a test double that
  repeats every byte, so they cannot see overlapping keys, a shell that
  redraws instead of echoing, or a predicted letter drawn one cell short.
  `apps/tracer/real/realistic-typing.spec.ts` types J1079's key lists with a
  person's irregular rhythm (trusted key events, keys overlapping at 300 ms)
  into a real bash and zsh, through the production server, behind the fixture
  bridge's round trip (it delays in user space: no namespace, route or `tc`
  rule is touched). Its rows: `real_paint_after_ws` (socket message to paint,
  our own work, gates unthrottled), `real_echo_shell` (round trip + 16.7 ms,
  gates), `real_typed_letter` (reported: the letter in its own cell, with the
  count of wrong cells). `verify-latency.py` adds `real_flood_effect`, the
  flood comparison at jitter 0 (the old flood row's own jitter is as big as
  its 8.3 ms budget; reported). `first-paint-network.spec.ts` adds four
  reported first-paint rows: 4G (9 Mbps, 170 ms) and fast 3G, "sign-in
  visible" and "terminal connected", cold cache, 4x CPU slowdown; they gate
  once the first-paint fixes of J1069 and J1100 land (#573). `scripts/verify
  latency` and the nightly run measure them over HTTP/2 by default
  (`FIRST_PAINT_PROTOCOL=http2`, matching production `ssh.kayg.org`; set
  `FIRST_PAINT_PROTOCOL=http1` or `both` to compare HTTP/1.1), and the D375
  report labels each row with the protocol used (`HTTP/2` or `HTTP/1.1`). The
  report prints them as a second table; the old rows keep gating until the new
  ones are stable. `scripts/verify latency` and the nightly run (#447) produce
  them.
  The first-paint row of the phone profile reads the frame that shows the
  sign-in button: Chromium reports no `first-contentful-paint` for that page.
- **How the rows gate [D375].** Each row gates on its target, except own
  overhead: its 8.3 ms target becomes the gate only once it is reached. Until
  then the gate is **12 ms** (`OWN_OVERHEAD_GATE_MS` in
  `scripts/latency_targets.py`; orchestrator, #447 round 3). It replaced the
  D296 baseline of about 25 ms after the unthrottled profile measured
  8.56 ms on dev-02.
- **Switch rule for own overhead.** After **two consecutive perf-VM runs** of
  `scripts/verify latency` with the own-overhead row (unthrottled) at or
  under 8.3 ms, the gate becomes the 8.3 ms target: set
  `OWN_OVERHEAD_GATE_MS = FRAME_MS` in the change that records both runs, with
  their logs on the issue. A run on a shared build VM does not count toward
  the two.
  "Round trip" in a row means the slowest round trip the profile produces
  (configured RTT plus its 30 ms jitter bound), so the relay's jitter cannot
  fail a row by itself. The functional browser suite only prints its rows
  (#314); the report and the perf-VM suite (`apps/tracer/perf`) are what
  fail. Returning sign-in to a usable terminal keeps the 5 s budget tracked in
  #52; it is not a D375 row.
- **Frame pacing [D375].** Headless Chromium paces animation frames at
  60 Hz, so a frame-bound row (a letter, the last screen, the browser's own
  share of overhead, rendering) measured there includes up to 16.7 ms of
  waiting for the next 60 Hz frame, whatever our code does. The profile
  therefore runs the row specs twice:
  - **unthrottled** (`INFRATERNAL_LATENCY_DISPLAY=unthrottled`, Chromium
    started with `--disable-gpu-vsync --disable-frame-rate-limit`): a frame
    comes as soon as the previous one is done, so the rows measure our own
    work. **This run gates.**
  - **60 Hz** (`INFRATERNAL_LATENCY_DISPLAY=60hz`, normal pacing): what a
    60 Hz screen shows. Reported in its own column, never gates.

  Each run prints `METRIC name=frame_pacing display=… phase=rows fps=…`, the
  animation-frame rate while the prediction-off probe types its keys, and an
  idle-page rate for reference. The report fails when the unthrottled run
  stayed under 120 fps *while its rows ran*: below a 120 Hz display's rate,
  under the rows' own load, its frame-bound rows would include frame waits
  again. A row seen only at 60 Hz counts as MISSING. When one log measures a
  row more than once, the report keeps the worst measurement and says "worst
  of N runs", so a rerun cannot hide a failure. A row with fewer samples than
  its minimum fails as well (100 keys, frames or flood samples; 20 reconnects
  or pages; 2 memory readings), because a p99 of a few samples is only their
  maximum.
- **Measuring on your own device.** The gate cannot see a real 120 Hz panel;
  this is a manual check, not a gate. On the owner's iPhone or Mac, signed
  in to a server running the build under test:
  1. Open a terminal, then add `?probe=1&n=100&predict=1` to the address (the
     probe panel ships in production builds; `predict=1` turns predictive
     echo on). Prediction engages only when the round trip is above 60 ms;
     on a faster link the letter you see is the real echo.
  2. Press **Run probe**. It types 100 keys and shows p50/p95/p99 key-to-paint
     and the hop breakdown. With prediction on, p99 is the "key to letter"
     row; target 8.3 ms.
  3. Press **Drop socket**. "Time to resume" is the reconnect after a lost
     link (4 round trips + 50 ms); repeat it a few times.
  4. Press **Copy results** and paste them on the issue with the device,
     browser version, refresh rate and the network path (for example
     "iPhone, Safari, 120 Hz, LTE to Frankfurt").
  Whether the browser really paints at 120 Hz is the device's call: a laptop
  on battery or a phone in low-power mode can drop to 60 Hz or lower, and
  Safari may limit pages to 60 Hz unless its settings allow more. If p50
  key-to-paint sits near 16 ms, the page is being painted at 60 Hz.
- **Measurement limits.** The browser rows run against the tracer test double
  behind the relay, not the real server; the native rows run against the real
  agent and PTY without a browser. Chromium has no 120 Hz emulation, so the
  unthrottled number is a floor for a 120 Hz display (a real one adds up to
  8.3 ms of waiting for its next frame) and the 60 Hz number is the ceiling.
  Numbers from a shared build VM are indicative; gate decisions use the perf
  VM.

## 7. Rust build speed and static binary size

- Dev and test profiles build hot crypto dependencies optimised (`sha2`,
  `argon2`, `blake2` in the root `Cargo.toml`). Unoptimised Argon2 cost about
  0.9 s of CPU per hash against 0.21 s optimised and made up 45% of the
  server suite's CPU (#509). Add a dependency to that list only with a
  measured per-test CPU saving; the production parameters never change.
- Test fixtures must not move or hash the test executable (about 400 MB). A
  scripted transport that never runs its payload takes a small tracked file
  (#509).

- `scripts/verify fast` checks the stripped, static release binaries against
  recorded baselines and reports the signed byte delta for each target
  (D243 amended by the owner, 2026-11-01). Growth and shrinkage pass without
  approval bands; build failures, missing artifacts, dynamic linkage,
  `PT_INTERP` and wrong ELF targets still fail. Avoid gratuitous bloat and
  record each slice’s measured sizes and deltas on its issue.

  | Target | Recorded baseline |
  | --- | ---: |
  | `x86_64-unknown-linux-musl` | 28,268,440 bytes |
  | `aarch64-unknown-linux-musl` | 25,378,504 bytes |

  On merge, the orchestrator updates `baseline_bytes` in each target arm of
  `scripts/verify.d/rust.sh` and this table to the merged stripped artifact’s
  measured byte count (`stat -c %s target/<target>/release/infraternal`). Record
  the merge SHA, both sizes and deltas on the issue. Keep the pre-merge
  baselines while qualifying a slice so its reported deltas stay meaningful;
  the gate never updates them automatically.

  The measurements below are historical receipts. Their references to caps,
  ratchets, allowances and approval bands describe the policy at the time;
  the owner removed those requirements on 2026-11-01.

  Crash-loop status reporting and final review fixes (#237, D299/D303) use the
  pinned `scripts/static-cargo` stripped static recipe on build host
  infraternal-dev-01-compute01, one target at a time in one build slot:

  | Source | x86_64 bytes | aarch64 bytes |
  | --- | ---: | ---: |
  | origin/dev (`105b1a28d`) | 21,431,472 | 19,605,896 |
  | #237 before completion readiness (`3ee792774`) | 21,445,552 | 19,630,392 |
  | #237 completion readiness (`b5d823923`) | 21,443,824 | 19,629,240 |
  | Final delta versus dev | +12,352 | +23,344 |

  Fresh sequential J40 builds on compute01 reproduce both dev sizes; its x86
  hash also matches the earlier `57491e918` baseline. The subsequent rebase
  onto `105b1a28d` adds tracer frontend changes without changing Rust, Cargo,
  scripts or `.cargo` inputs. Exit readiness reduces the prior branch images
  by 1,728 / 1,152 bytes. Both exact caps ratchet down without allowance (D243).
  Both measured images are static, with no `PT_INTERP`.

  The aarch64 delta is 6,960 bytes above 16 KiB and below 64 KiB. This whole-branch
  growth retains monotonic restart/exit diagnostics, configured-role headlines
  and D303 exits. A mask cannot override observed running state or, alone,
  establish a down host role. Recovery names the owning manager's unmask command
  and shares the CLI's three-step budget with diagnostics. Queries use at most
  four fallible 128 KiB workers, two per scope, with bounded admission and
  independent per-unit deadlines; resource refusal remains Unknown. Completion
  waits on the owned child's exit descriptor within the same deadline, retaining
  the bounded compatibility path when that descriptor is unavailable.
  Relative to dev, the earlier fix enables the existing nix dependency's `time`
  feature in the shipping graph for CLOCK_MONOTONIC; dev had it only in
  development dependencies. Completion readiness adds a Linux-only status-to-shim
  dependency edge to reuse the audited exit descriptor; the shim already ships
  in the binary. No library, version, shipping feature or release setting is
  added. These are whole-branch deltas, without claiming per-helper attribution.
  Both target receipts, paired perf-VM measurements and the final gate output
  are recorded on #237.

  Historical #146 flag-off measurements on the earlier dev base `42ab33035`
  were 21,444,656 bytes on native x86_64, 21,445,296 bytes for an
  aarch64-hosted x86_64 cross-build, and 19,604,184 bytes on aarch64. Against
  the then-recorded x86_64 baseline of 21,431,472 bytes, the x86_64 deltas were
  +13,184 and +13,824 bytes. The two build hosts produced x86_64 artifacts that
  differed by 640 bytes. These are historical receipts; the refreshed
  measurements for the current dev base are recorded on #146. The desktop
  backend is optional, production ignores the `?appwin=1` preview flag, and the
  Settings preference starts off and requires the server capability.

  Replay geometry and stale-note repairs (#257, R257-01/R257-02) measure
  21,431,472 / 19,605,896 bytes (x86_64 / aarch64), using the pinned
  `scripts/static-cargo` recipe on 8by64-compute02, one target at a time.
  Against dev `8f88bf086` at 21,420,592 / 19,592,504 bytes, the deltas are
  +10,880 / +13,392 bytes, both below 16 KiB. The exact caps above follow
  these images without allowance (D243); no dependencies, features or release
  settings changed. Build receipts and replay/browser regressions are on #257.

  The release 9.5 integration (#24, #240, #252) merges reviewed account-scoped
  revocation `820890478` into dev `07c5da77b`, retaining the installed-service
  setup-token changes. Fresh pinned stripped static builds on 6by32-compute02,
  one target after the other through the shared build slot, measure:

  | Source | x86_64 bytes | aarch64 bytes |
  | --- | ---: | ---: |
  | Dev (`07c5da77b`) | 21,400,400 | 19,575,064 |
  | #240 alone (`820890478`) | 21,401,776 | 19,583,480 |
  | Merged | 21,420,592 | 19,592,504 |
  | Delta versus dev | +20,192 | +17,440 |

  Both exact caps above use the merged measurements without allowance (D243).
  Growth retains the reviewed account isolation, cancellation-safe commit and
  publication, unavailable-authority teardown, and installed-service setup
  resolution. Link-time effects make the parent deltas non-additive. No manual
  production-code resolution, dependency, feature or release-profile change is
  included; only the independent auth test additions and measurement records
  required conflict resolution. Build receipts, repeated regressions and final
  gate output are recorded on #24 and #240.

  The setup-token review repairs (#252, R252-01–R252-05) measure
  21,400,400 / 19,575,064 bytes (x86_64 / aarch64), using the pinned stripped
  static recipe on 8by64-compute02, one target at a time. Against the
  reviewed setup-token head, the repair deltas are +832 / +512 bytes.
  A fresh x86_64 build of merge base `4a6202a52` measures 21,386,512 bytes,
  making the complete branch delta +13,888 bytes. The exact caps above follow
  these measurements without allowance (D243). No dependencies, features or
  release settings changed; receipts and final gate output are on #252.

  The installed-service setup command and data resolver (#252), merged onto
  dev `4a6202a52`, measure 21,399,568 / 19,574,552 bytes (x86_64 / aarch64)
  with the pinned stripped static recipe on 8by64-compute02: +13,056 / +10,944
  bytes against dev's 21,386,512 / 19,563,608 bytes. Both deltas are below
  16 KiB; both exact caps above use these measurements with no allowance
  (D243). Dev's reviewed #255 Tokio and owned-descriptor code is unchanged;
  build receipts and setup-command tests are recorded on #252.

  Account-source loss fix R2-1 (#240) shares the existing unavailable teardown
  across recovery and revocation exits. The same pinned recipe on
  6by32-compute02 measures 21,401,776 / 19,583,480 bytes: +64 / 0 bytes
  versus round 2, with no dependency or feature changes. The caps track those
  exact images.

  Account-scoped revocation round 2 (#240) retains final commit and publication
  through caller cancellation and closes bootstrap/setup sockets with 1013 on
  notification-source loss. The pinned stripped static recipe on shared build
  VM 6by32-compute02 measures 21,401,712 / 19,583,480 bytes (x86_64 / aarch64).
  Versus task baseline `9896d3a85` at 21,389,424 / 19,562,296 bytes, total growth
  is +12,288 / +21,184 bytes; x86_64 baseline was reproduced byte for byte.
  ARM exceeds 16 KiB by 4,800 bytes: this retains the required cancellation
  ownership and typed unavailable close across bootstrap/setup waits. Reusing
  the existing completion owner removes the success-path task and result
  channel, saving 1,760 / 1,824 bytes versus the first corrected implementation.
  No dependency, feature, profile, protocol or schema changes were added by
  these fixes. The required dev merge includes #255, so these are whole-branch
  deltas, not isolated helper costs. Target-specific measurements and the ARM
  justification are recorded on #240 under the task's justified-growth allowance
  (D243); both caps use exact measured images with no slack.

  The RUSTSEC-2026-0386 repair (#255) pins Tokio 1.53.3 and keeps reactor
  descriptors owned until deregistration inside the audited shim boundary.
  The unchanged pinned static recipe on 8by64-compute02 measures
  21,386,512 / 19,563,608 bytes (x86_64 / aarch64), -2,912 / +1,440 bytes
  versus merged base `f069bb2a9`. Both exact caps above ratchet to these
  measured images with no allowance (D243); receipts are on #255. Other
  dependency versions and the release profile stay unchanged.

  Release jobs (not `scripts/verify fast`, which every job runs) also run
  `scripts/test-static-reproducibility.py`. It builds both targets again from a detached checkout with separate
  Cargo registry, Rustup and target roots. It forces compilation through the
  shared sccache server, compares the shipping bytes and checks that the cache
  wrapper receives Rust and native C path-remap flags before compilation. Rust
  flags keep registry source mappings after the enclosing `CARGO_HOME` mapping;
  rustc applies the later match, which keeps sources under `/cargo/<crate>`.
  This catches release output that depends on a job's build locations.

  Release jobs also run the full browser suite twice in a row on the exact
  candidate head, with the pinned static binary and its production web
  build (owner, 2026-10-30, #207: "fine by me"). They run after `scripts/verify
  fast` and before the reproducibility check, with at most 2 workers, retries
  0, distinct ports, short private roots and evidence outside the checkout.
  Both runs must have zero failures and zero missing reports, and every skip
  must name its reason (an issue or decision). Any fix to the candidate
  resets the pair. A retry that passes once can no longer let a broken user
  flow into production.

  The release-9 merge back into dev (#24) retains the optional per-user host
  and updates only the existing `rustls-webpki` dependency to 0.103.16 for
  RUSTSEC-2026-0382. Fresh builds of dev `fe047e2d3` and the merged source use
  the same pinned static recipe on infraternal-dev:

  | Source | x86_64 bytes | aarch64 bytes |
  | --- | ---: | ---: |
  | Dev before | 21,385,264 | 19,570,256 |
  | Release 9 merged, with the TLS patch | 21,387,248 | 19,559,400 |
  | Delta | +1,984 | −10,856 |

  Both exact caps above use the measured merge bytes, with no allowance
  (D243). The existing TLS engine and features stay selected; no protocol or
  build-profile change is included. Receipts and compatibility gates are on #24.

  The RUSTSEC-2026-0382 lockfile update to rustls-webpki 0.103.16 measures
  21,387,248 / 19,559,400 bytes with the same pinned static recipe: +1,024 /
  +1,408 bytes versus release 9. Both exact caps ratchet to these measured
  values; the receipts are on #24.

  The release 9.4 merge back into dev (#24, #240, #254) brings in the
  busy-store authority close handling and the Mesh drag and overlap fixes.
  Fresh builds of the merged source with the same pinned static recipe, on
  the build VM 8by64-compute02, measure:

  | Source | x86_64 bytes | aarch64 bytes |
  | --- | ---: | ---: |
  | Dev before (`81962ab09`) | 21,389,232 | 19,561,656 |
  | Release 9.4 caps as recorded (`db4add238`) | 21,389,424 | 19,562,296 |
  | Merged | 21,389,424 | 19,562,168 |
  | Delta versus dev | +192 | +512 |

  The x86_64 image matches release 9.4 byte for byte; the aarch64 image is
  128 bytes below it. Both exact caps are set to the merged measurements,
  with no allowance (D243). The growth over dev is release 9.4's reviewed
  close-path code, within the 16 KiB band. Receipts are on #24.

  Busy-store wake classification and fractional session deadlines (#240)
  measure 21,389,040 / 19,561,912 bytes with the pinned static recipe:
  -256 bytes against the reproduced release-9.3 x86_64 baseline, and +256
  bytes against its recorded aarch64 ceiling. Both ceilings track these
  exact artifacts with no allowance (D243). The proof path retains the
  busy/refused distinction and shares the fractional deadline conversion;
  dependencies, features, query limits and retry budgets are unchanged.

  Release 9.4's close-path change (5280c44d4, #240) then measured 21,389,424 /
  19,562,296 bytes, +384 bytes per target; it raised both caps to those
  artifacts within D243's 16 KiB band.

  Release 9.3's socket authority read cap (#240) measured 21,389,296 /
  19,561,656 bytes with the same pinned static recipe: +2,048 / +2,256 bytes
  versus release 9.2. Both exact caps were set to those measurements with no
  allowance (D243); the release artifacts and receipts are on #24. The
  rustls-webpki 0.103.16 lockfile update measured 21,387,248 / 19,559,400
  bytes for release 9.2, +1,024 / +1,408 versus release 9.

  The release 9.3 merge back into dev (#24, #240) keeps dev's optional
  per-user host and brings in the authority read cap unchanged; dev had not
  touched the auth or websocket sources since the merge base. The merged
  source measures 21,389,232 / 19,561,656 bytes with the same pinned static
  recipe: -64 / +0 bytes versus release 9.3. The x86_64 cap ratchets down to
  that measurement and the aarch64 cap stays (D243).

  The reply-reservation production fix (#24, D307) measures 21,387,120 /
  19,558,856 bytes with the same pinned static recipe: -64 / -256 bytes
  against release 8. Replies expire while older typing waits or the queue
  is full; expected expiry and opaque writer refusals avoid error allocation.
  Both exact caps ratchet down to these measurements (D243). No protocol,
  dependency or build-profile change is added.

  Release 9 merges the reviewed reply reservation and shared-layout recovery
  histories, then picks the quiet session-list warm-up and its standalone test
  fix (#24, #243, #249). Same pinned stripped static measurements:

  | Stage | x86_64 bytes | aarch64 bytes |
  | --- | ---: | ---: |
  | Release 8 | 21,387,184 | 19,559,112 |
  | Reply reservation | 21,387,120 | 19,558,856 |
  | Layout recovery | 21,386,224 | 19,557,992 |
  | Quiet warm-up and final | 21,386,224 | 19,557,992 |

  Final deltas versus release 8 are -960 / -1,120 bytes;
  both exact caps retain no growth allowance (D243). Link-time effects make
  the individual reductions non-additive. The TypeScript-only picks
  leave both native images byte-identical. Migration 0030 is the only added
  migration; production's 0001–0029 SQL remains unchanged. Qualification and
  artifact receipts are recorded on #24, #243 and #249. No dev or delta-review
  branch is included, and this release qualification does not deploy.

  Release 8 integrates D307, synchronized output and input ordering (#206),
  the stale-screen note (#248), and the display-only phone column minimum
  (#243, D309). The stripped static measurements are:

  | Stage | x86_64 bytes | aarch64 bytes |
  | --- | ---: | ---: |
  | Release 7 | 21,385,264 | 19,570,256 |
  | D307 | 21,387,824 | 19,559,624 |
  | Synchronized output, colour and input ordering | 21,387,184 | 19,559,112 |
  | Stale-screen note | 21,387,184 | 19,559,112 |
  | Phone minimum and final | 21,387,184 | 19,559,112 |

  Final deltas are +1,920 / −11,144 bytes versus release 7. The release-6
  D307 delta is not additive on this combination. The release-8 brief permits
  at most +20,000 x86_64 bytes: the result is 18,080 bytes below that stop
  line. Both exact caps retain no growth allowance (D243). The note and phone
  changes leave both native files byte-identical. No migration is added;
  production's 0001–0029 SQL files remain unchanged. Measurements and release
  qualification receipts are recorded on #24, #206, #243 and #248.

  The initial shared layout recovery fix (#243) ratcheted the ceilings to
  21,386,992 / 19,558,632 bytes: −192 / −480 versus release 8. It adds migration
  0030 to backfill transactional receipt counts. Build-time SQL formatting
  compaction preserves every original migration checksum; historical layout
  repair happens through normal snapshot revisions. Static receipts and the
  production-shaped two-device checks are recorded on #243.

  The release-9 recovery review fixes (#243) preserve bounded fallback and queued
  membership IDs, then share ID assignment and recovery recognition to offset
  their code. Same-recipe rebuilds against `bd5ee1dd7` measure 21,386,224 /
  19,558,248 bytes: −768 / −384. Both exact ceilings ratchet downward to these
  measurements. No dependency, profile or migration SQL changes are included;
  both architecture receipts and the review regressions are recorded on #243.

  Release 7 measured 21,385,264 / 19,570,256 bytes after the reviewed Retry and Mesh merges,
  #246 source-path normalization, and the #236 migration collision correction:
  +40,960 / +34,656 bytes over release 6. Retry measured 21,352,208 /
  19,542,304 bytes; Mesh measured 21,385,264 / 19,570,256. Build normalization
  preserved those sizes. Reserving existing names in unshipped migration 0029
  adds +0 / +0 bytes. The exact caps retain no growth allowance (D243).
  Release jobs run the cross-root reproducibility check after `scripts/verify fast`.
  Release 6 measured 21,344,304 / 19,535,600 bytes. From release 5, #244 adds 3,776 /
  3,320 bytes and #243 adds 114,656 / 104,592 bytes, totaling 118,432 /
  107,912 bytes. D308 accepts the shared-layout increase after its first
  trim; release 6 x86_64 remained 24,928 bytes below its +140 KiB stop line.
  Release 5 added the Mesh view (#236) at +81,760 / +56,992 over release 4;
  D306 accepted that increase. Each cap stays at its exact measured size
  until a later measured reduction ratchets it down. Release 4's one-off D243 exception was accepted
  within the task's +64 KB ceiling for D299's versioned `--json` envelope and
  D303–D305 command behavior, together with #237's status truth (+17 KB).
  The trim follow-up is owed.

  The release-2 measurements were: the release-retry line (next paragraph,
  21,080,848 / 19,316,360) plus D300 host-link doubt (#234), already-added
  "Open a terminal" (#189), host removal that uninstalls itself (#235) and
  authority reads retried through a busy store (#240): -704 / +6,288 bytes
  in all (D243).

  The earlier release-retry measurements (#230 merged into the #189
  production line, 3048580c1): the production line measured 21,090,448 /
  19,316,264 bytes; the merge is 9,920 / 160 bytes smaller. Taking the
  commit guard only after terminal proof adds back 256 / 128 bytes, and
  keeping the root restage command within one kernel argument another
  128 / 128 bytes; binding the root program once removes 64 / 0 (#230). Lifetime-safe
  retry adds its runtime-lock helper, kernel endpoint checks and helper
  refresh; its SSH management crate moves from s to z (#230), which more than
  offsets that code on x86_64. The faster add-host path (#189) keeps its
  session image and its own size work. Combined-source artifacts use
  `.cargo/rustc.sh`, which remaps repository, build and dependency source
  roots once; the native wrapper normalizes generated compiler metadata.
  The earlier #198 reductions remain: unused native APIs, duplicated action
  metadata construction, OpenSSL's unused VAES/AVX-512 AES-GCM dispatch, and
  unused Axum extractor features were cut (D243, D264, #198). The x86_64 build
  retains AES-NI and generic AES-GCM dispatch, checked against a NIST vector
  using the shipping static crypto archive.
  The release, host-facts, SSH and host-orchestration crates use size
  optimization; terminal, mesh and cryptographic data paths retain speed
  optimization (D243, D264, D272).
  The obsolete #57 ceilings were below every shipping build and obscured growth.
  Under the amended D243 policy, these retained measurements are baselines,
  not ceilings. Both larger and smaller images pass the size measurement.
  Attribution, retained feature costs and runtime tradeoffs are recorded
  on #198 and [#201](https://git.kayg.org/kayg/infraternal/issues/201).
- The job launcher provides `sccache` through `RUSTC_WRAPPER`; keep the cache
  enabled for repeated builds. Put Rust build output in a job-specific
  `CARGO_TARGET_DIR` under `$HOME/.cache/codex-scratch/` rather than `/tmp`.
  Give every distinct source worktree or revision its own target directory,
  especially when comparing a job head with `origin/dev`; never reuse one target
  across those source trees. #542 traced a shared-target failure to stale
  generated migration metadata: the build target contained 62 migrations while
  the source contained 64, and the host-promotion test refused a recorded
  version missing from the stale list. `infraternal-server/build.rs` tracks the
  migration directory and each existing migration file, and `scripts/verify`
  warns when a target marker records a different source path or revision.
  These checks help catch stale inputs but do not make cross-worktree target
  reuse safe; keep the targets separate.
- Machine-local compiler cache on the build VMs (#329), opt-in. `nix develop`
  provides `sccache`. When the machine sets `INFRATERNAL_SCCACHE_DIR` (the
  build VMs: `~/.cache/sccache`), the dev shell exports `SCCACHE_DIR`, the
  size cap `SCCACHE_CACHE_SIZE` (`INFRATERNAL_SCCACHE_SIZE`, default 30G) and
  `RUSTC_WRAPPER=sccache`. With the variable unset, which is CI, releases and
  every other machine, nothing changes. The cache stores compiler outputs by
  their exact inputs: a static release binary built with and without it has
  the same SHA-256 (receipts on #329), and nothing enters a shipped artifact.
  Measured limit: sccache hashes every `CARGO_*` variable, including each
  job's own `CARGO_TARGET_DIR`, and `scripts/static-cargo` puts the checkout,
  Cargo home and target roots into the keys of static builds on purpose
  (#246). So hits need the same target path (and, for static builds, the same
  checkout path): a rebuild after `rm -rf target` or a sweep hits, a second
  job in its own target does not.
- Native x86_64 GNU development and test links use mold when installed, with
  `cc` as the fallback. Static musl release links continue to use the pinned
  Rust toolchain's LLD. The checksum-pinned Zig toolchain is used for vendored
  C dependencies; `scripts/auth-toolchain` stages it for the static build.
- The release profile uses `opt-level = 3`, LTO, one codegen unit and stripping.
  It keeps `panic = "unwind"` so tokio can isolate a panic to its task rather
  than ending every session. Change release settings only with measured runtime
  results from the pinned performance VM, as specified in section 1.
- For size investigations, use `cargo bloat --release --crates` for native
  builds or pass the x86_64 musl target to inspect the static release profile.

## 8. Backend grill first, design grill second (owner, 2026-10-08)

Every feature goes through two grills, in this order:

1. **Backend grill, extensively.** The orchestrator questions the owner until the backend design tree is empty. The decisions are recorded in DECISIONS.md and the feature's issue, and Codex jobs start building at once.
2. **Design grill, extensively.** Then come the design questions and mockup iterations, as many rounds as it takes to reach "good enough", while the backend builds in parallel.

The aim is that the backend is finished when the design is approved, so approved UI is wired to real behaviour instead of a test double. Every status report says plainly what is shipped, what is built but not wired, and what is mockup only.

## 9. Every backend job gets a break-it review (owner, 2026-10-08)

When an implementation job finishes, the orchestrator starts an independent reviewer job on its branch head (a different model or prompt from the author's). The reviewer gets the diff, the contract and the claims, not the author's reasoning. Its only goal is to prove the work wrong: correctness and concurrency edge cases, defensive input and authorization checks, data safety, resource leaks, re-measured performance claims and contract drift. Each finding is a failing test committed on `review-<job>`, plus an entry in its findings file and a comment on the issue for P0/P1, ending with a verdict. The implementation's next run must make those tests pass before merge. Sol reviews security, data and sync work; Luna reviews the rest.

A lane gets at most three review rounds; a new P0 or P1 in round 3 stops the lane and a plan is written instead. A reviewer never runs `scripts/verify fast` or `scripts/verify quick` on the branch it reviews: the author already ran the gate, and a rerun takes a build slot from someone else. The reviewer runs only the specific tests its findings need (a reproducer, or a red/green pair), and the orchestrator reruns the full gate on the merge result.


## 10. Branches, commits and pushing (owner, 2026-10-10)

- Every change is an atomic commit, and every commit is pushed. Work that
  exists only on this build host can be lost.
- `dev` holds the dev builds. Merges, decisions, TASTE rows and process docs
  land on `dev` and are pushed straight away.
- `main` holds stable builds only. It moves forward from `dev` when a build is
  declared stable, never by direct commits.
- Job and release branches are pushed as soon as they have commits. Unfinished
  job work that can't be committed yet is snapshotted to `wip/<job>` so it
  isn't lost.

## 11. Privileged integration (D351, #344)

**What it covers:** tests that need privileges inside a network: WireGuard and
TUN links, nftables rules, routes, DNS on a mesh address. They are
`#[ignore]`d with a reason such as "Run in a disposable user/network
namespace". When a change touches install/bootstrap/removal, proxy, mesh or
shim/host-login code (the path globs in `scripts/verify-privileged`, against
the merge base `VERIFY_QUICK_BASE`, default `origin/dev`), the `privileged
integration` row of `scripts/verify fast` runs those tests. A change inside
any workspace crate those tests' binaries depend on also selects the area,
from `cargo metadata` (for example `infraternal-linux-tun`, `relay`,
`protocol` and `plugin-api` select mesh), so a dependency change can't skip
the tests that cover it (J266, 80581). Shared build inputs (workspace
manifest, lockfile, toolchain) select all four areas. Other changes skip the
row, which exits 77 and shows as `SKIP` in the gate table, never as `PASS`.

For a release cut from dev, run `VERIFY_PRIVILEGED_ALL=1 scripts/verify fast`
to run all four areas even when the diff is empty (#681). The row logs the
comparison base and that all areas were requested. It fails if the host lacks
the required mesh tools. Use the same setting with
`scripts/verify-privileged` to run the privileged row on its own.

**Which tests:** every ignored test in the area's packages whose reason asks
for root or a disposable namespace, each alone in a fresh sandbox. The reason
text selects them, so a new namespace test joins without editing a list.
Reasons that need the perf VM, Docker, a release binary or an sshd or Pebble
fixture stay out. Binaries come from the `test` row's own `cargo test
--workspace --no-run` build; mesh, and its default-off DNS test, are built
again with the features their namespace tests need.

**No silent skips:** every selected candidate either runs, is on the explicit
`NOT_COVERED_TESTS` list, or fails the row by name ("selected but not in the
test binary"). This catches a binary mix-up (an example once replaced the
mesh lib test binary, #285) or a cfg/feature gap. An entry on the list whose
test no longer exists also fails the row, so the list only shrinks.

**What is contained, exactly:** only the test runs. Building the test
binaries is not sandboxed: the branch's build scripts and proc macros run as
the plain calling user, as in the ordinary `test` row, which also runs every
non-ignored test as that user. Before review 79752 the test discovery call
(`<binary> --list`) also ran unsandboxed; it now runs inside. For a hostile
branch, the real boundary is the shared build account (`claude`), not this
sandbox. Within that scope, nothing runs as host root and there is no sudo.
Each test runs in two nested user namespaces:
- the outer namespace builds the mounts on a fresh size-capped tmpfs root
  containing only the host trees the tests need (`/usr`, `/etc`, `/sys`,
  `/nix/store`, system `/bin`/`/sbin`/`/lib`/`/lib64` symlinks or dirs, plus
  the checkout and build target), all locked read-only *recursively* via
  `mount_setattr(..., AT_RECURSIVE, MOUNT_ATTR_RDONLY)` (independent of
  util-linux; verified against `/proc/self/mountinfo`), then `pivot_root`ed
  with the old root detached; tmpfs with size caps at `/tmp` (512 MiB, which
  also holds the build-output view `CARGO_TARGET_DIR=/tmp/ut`), `/run`
  (64 MiB), `/var/tmp` and `/dev/shm` (256 MiB each); a minimal `/dev` (null,
  zero, full, random, urandom, tty, `net/tun`, a private devpts); and
  read-only regular-file bind masks over any remaining host pathname Unix
  socket inside the mounted trees (including relative-path `/proc/net/unix`
  entries resolved via `/proc/<pid>/fd` and `cwd`). Host-writable trees
  (`$HOME`, `/var` outside `/var/tmp`, `/var/run` and `/var/lib`, `/srv`,
  `/opt`, `/root`, `/nix/var`) are not mounted at all, so neither pre-start
  nor post-start host sockets in those trees can be reached (#601). A separate
  read-only tmpfs hides `/var/lib` and blocks traversal into
  `/var/lib/infraternal`. Mesh test builds use
  `INFRATERNAL_TEST_HOST_FIREWALL_ROOT=/run/infraternal-test` for implicit
  listener policy paths. Tests that supply a policy layout explicitly keep
  their files and fake loader under their own private root;
- the inner namespace (`unshare --user --map-root-user --net --mount --pid
  --ipc --kill-child`) runs the test. uid 0 there is the caller's uid outside,
  and the kernel locks the inherited mounts, so the test cannot remount `/`
  read-write or unmount `/run` or `/tmp`. The network namespace has only
  loopback, and the IPC namespace isolates host SysV shared memory, message
  queues and semaphores. The environment is passed explicitly (`env -i`).
- Each run has a 900 s hang timeout (`VERIFY_PRIVILEGED_TEST_TIMEOUT`; a hang
  guard, not a speed assertion), is SIGKILLed if the runner dies (parent-death
  signal, then `--kill-child` takes the namespace), and runs in a systemd user
  scope with `MemoryMax=4G` (`VERIFY_PRIVILEGED_MEMORY_MAX`) when the user
  manager is reachable; otherwise the tmpfs caps are the only memory bound and
  the row prints that.

Before any test, the row plants escapes in the same sandbox and fails unless
every one fails: writes in the home directory, the checkout, the target,
`/etc` and the sandbox's own `/sys/fs/cgroup` subtree; any writable inherited
host mount in `/proc/self/mountinfo`; superblock and bind remounts of `/`
read-write; unmounting `/run` and `/tmp`; opening installed files, writing to
or removing the `/var/lib` cover; the host user and system buses; the nix
daemon and determinate-nixd sockets; any disallowed host pathname Unix socket
(including a planted pre-start absolute listener, a pre-start relative-path
listener, and a post-start host listener created after sandbox startup); host
SysV shared memory, message queues and semaphores; a host pty; a route off
loopback; the host network and the internet; a uid map onto host root; a file
left in `/tmp`. These probes are negative checks only. The evidence that they
are live is J233's manual breakout of the earlier single-level layout (review
79752 on #344), which these probes reproduce. **Any change to the sandbox
layout needs a fresh manual escape review before merge.**

**Not covered:** behaviour that only differs as *real* host root (rootful
proxy supervision and installation, installing for other accounts and system
paths, host-login and PTY ownership as root). A user namespace cannot reach
those paths without giving the branch real root, which this row refuses to do.
`NOT_COVERED` in the script names them and the row prints them. A job that
changes them still proves them as root by hand on a build VM, and its review
checks that proof.

Individual tests on `NOT_COVERED_TESTS` today:
- `infraternal-plugin-mesh` `gotatun_tun_owner::an_unprivileged_user_cannot_attach_the_persisted_tun`:
  it drops a child to uid 65534, and the sandbox maps exactly one uid, so the
  kernel's refusal of a *different* uid can't be shown there. The row runs its
  counterpart `a_fresh_persisted_tun_is_restricted_to_the_agent` instead: a
  fresh persisted TUN is owned by the agent's own uid and gid (`ip -d link`)
  and is reattached after a restart, which is the part our code controls
  (#260, J213 P1). When TUN code changes (`TUN_PATHS`), the row prints
  `REAL-ROOT PROOF REQUIRED`, and the job runs `scripts/tun-real-root-proof
  <40-hex commit>` from `code` and records the output on its issue. The proof
  trusts only that commit and the public repository: root clones it into a
  fresh 0700 directory under `/root`, builds with a root-owned cargo home and
  target, refuses the binary if its interpreter or RUNPATH points outside
  `/nix/store` and that directory (`scripts/elf-runpath-guard`), runs the one
  test in a throwaway network namespace, and deletes everything on any exit.
  Nothing the shared `claude` account can write reaches root's process: no
  claude-built binary, path, worktree, cache or library directory (J270,
  81345). Root's side starts under `env -i` with only PATH, HOME and LANG; the
  test gets a private tmpfs `/tmp`; the build slot is held through the
  commit's own `scripts/root-slot-hold`, whose claude-side waiter gets no file
  of root's; and the guard also checks `DT_NEEDED` libraries named by path.
  Runs are serialised by a root-owned lock, and the run that holds it first
  removes any proof directories a killed run left behind (J277, 81454). The gate itself never runs as root, and no
  `newuidmap` is installed: a setuid-root helper on the shared VMs and a
  second mapped uid would weaken the sandbox (J266, 80581).

**Where it runs:** any Linux build VM that allows unprivileged user
namespaces, inside the flake dev shell (for `ip`, `nft`, cargo). compute01
and dev-02 both qualify.

**How it differs from the test server:** https://test.ssh.kayg.org is the
real-environment check for browser and passkey flows on a deployed build. It
does not run each branch's namespace tests. This row does, on every such
change, without deploying anything. Neither replaces the other.

## 12. Nightly parser fuzzing (D351, #344)

**Where it runs:** dev-02, as the `infraternal-fuzz` system account, not as
`claude`. Every branch gated on dev-02 runs as `claude`, so anything `claude`
can read, a branch can read (review 79752). The fuzz account's home,
`/var/lib/infraternal-fuzz` (mode 0700), holds the Forgejo token
(`forgejo-token`, 0600), the pinned checkout, the nightly toolchain and
cargo-fuzz (`.local/share/infraternal-fuzz/`), corpora, logs, report records
and `last-run.json` (`.local/state/infraternal-fuzz/`), and the build target.
The account has no sudo and no login shell.

**What runs as root:** only `/usr/local/libexec/infraternal-fuzz-service`, a
fixed copy of `scripts/nightly-fuzz-service` started by the system unit. It
takes one shared build slot by starting `claude`'s build-slot script through
`runuser` (so that script runs as `claude`), then drops to the fuzz account
with `setpriv` and runs the checkout's `scripts/nightly-fuzz.py` in the dev
shell. No repository code runs as root.

**Install or update** (as root; on dev-02, `sudo` from the meshtest account):
`scripts/install-nightly-fuzz --ref <reviewed commit> [--token-from <file>]
[--migrate-from <old home>]`. `--token-from` moves a token into place and
deletes the source; it is never printed. The checkout is cloned from the
public repository and pinned to `--ref`; moving it is an explicit reinstall,
so the token is only ever exposed to reviewed code. The system timer runs at
02:00 IST with up to fifteen minutes of jitter.

**Budget and reports:** the 3,600-second budget is split across all 36
targets (100 s each), serially at three build jobs; the first run also
compiles. A failing input is filed on its target's open issue (found by a
hidden marker, so a lost response cannot open a duplicate), with the exact
bytes attached as a zip; a failed upload resumes on the next run. A known
input found again counts as a finding, detected from libFuzzer's `Test unit
written to` line, since artifacts are named by content hash. The unit exits 0
when a night only found and filed inputs, and 1 for real errors (a target that
failed without writing an input, or a report that could not be filed).

**Operate:** `sudo systemctl start infraternal-fuzz.service` for a manual run,
`journalctl -u infraternal-fuzz.service` for results (system unit, so both
need root). A `--budget-seconds 36` run of `nightly-fuzz.py` exercises all
targets for one second each; it is a smoke check, not an hour of fuzzing.

### Nightly browser suite (D373, #443)

The full tracer browser suite (`bun x playwright test` in `apps/tracer`) runs
every night on the latest origin/dev on dev-02, so job gates stay fast. The
timer fires at 05:00 IST (up to fifteen minutes of jitter), three hours after
the fuzz, and takes two build slots, one per shard, like any other run. On
dev-02 a host-local drop-in has moved it to 05:30 IST (up to five minutes)
since 2026-11-20; see the operations page for the window. Jobs keep their own
builds and gates off dev-02 during it. Everything is
`scripts/nightly-browser-suite.py` (`run` and `report`), a root-owned helper
`scripts/nightly-browser-suite-service`, and `scripts/install-nightly-browser-suite`
(needs the fuzz install and its token first).

**Who runs what:** the suite runs unreviewed dev code, so it runs as the
token-less `infraternal-browser` account (`/var/lib/infraternal-browser`, mode
0700, checkout moved to origin/dev each night, `nice -n 10`, own test port
4731). Everything that account writes is hostile data. After the run, the
root helper opens the run folder and its result files without following links,
accepts only regular files owned by that account under size caps, and copies
them into a staging folder owned by the token account. Only the root-owned,
reviewed copy of the reporter runs in the `infraternal-fuzz` account, on the
staged copies; it never opens a path the suite controls. After reporting, root
copies the checked raw results, log, merged report and evidence to
`/var/lib/infraternal-browser-pub/<run>/`. The publication directory is root-owned;
each run is built under a hidden temporary name, synced, and made visible by a
same-parent directory rename. Operators can read complete published runs
with `sudo`, without access to the browser account's private home. The
publication tree is root-owned (directories mode 0750, files mode 0640).

**Reports:** one issue per failing spec file, found by a hidden marker (a hash
of the name) in issues written by the token's own account, so a persistent red
is one issue. It carries the dev SHA, the error text, a log tail and the
evidence path (the newest seven nights are kept under
`/var/lib/infraternal-browser-pub/`), all inside a code fence no content can
close, with test titles inside it too. At most ten new issues a night and
thirty open at once: more, or a mostly red suite (a dead test
server), becomes one roll-up issue. A spec that passes again gets one comment,
and a later regression one more; issues are never closed. A build or suite
that cannot run at all fails the unit and opens no spec issue.
**Shards.** The nightly runs `SHARDS` (2) Playwright shards side by side. Each has its own test
server (a port pair: 4731/4732 and 4733/4734; `NIGHTLY_BASE_PORT` moves the range, for a manual run beside the service), its own build folder (`TRACER_DIST`) and its own evidence
folder, because every spec of one server shares one test double (#377); the service helper holds one
build slot per shard. Spec files are split longest-first by the previous night's seconds
(`runs/file-times.json`, rewritten at the end of every run), or by an explicit equal-weight assignment
on a first night. The durable manifest records each shard's assigned spec files before the run starts.
Each reporter writes a plan with stable per-shard test IDs, then each completed test outcome, to one
`results.jsonl`; a complete merged `merged-report.json` is written through a synced temporary file and
atomic rename before issue filing. A spec counts as passing only when every planned test in it finished
with an expected or flaky outcome. The report lists missing or interrupted tests under `not_run`, and
the roll-up names spec files that were not fully run. All shards append to one log with `[s1]`/`[s2]`
prefixes and a final `shard` line with their exit status. A shard that crashes does not hide the other:
the night is still reported, each spec issue says which shard ran it, and the roll-up gets one note, for
example "shard 1 of 2: 700 of 700 tests ran, finished (exit 1); shard 2 of 2: crashed (exit 2): none
of its 90 assigned spec files ran". Tests tagged
`@perf` (frame budgets and benchmarks, for example `motion-audit`) are left out with
`--grep-invert=@perf` and run on the performance VM.

The system service bounds the queue, checkout, build and tests at 07:45 IST.
It cancels unfinished browser work by process group and releases the two build
slots before staging and issue filing. If the deadline fires, the report
preserves the finished tests streamed to `results.jsonl`. Unfinished specs never
count as fixed. When cutoff arrives before a manifest exists, the root helper
publishes `last-deadline.json` with the phase that reached the deadline. See the
operations page for manual runs and report recovery.

**Token and login.** The token has issue write and repo read, and deliberately not `read:user`,
so the reporter never calls `/user`. It is told whose markers to believe by
`/etc/infraternal-browser-suite.login` (root-owned, written by the installer from
`--forgejo-login <account>`, required the first time), checks every issue and comment it posts
against that name, and stops the night if they differ. A 401 or 403 ends the reporter with one
`TOKEN LACKS PERMISSION` line (HTTP status, route, Forgejo's message), exit 77; the staged files
stay in `/var/lib/infraternal-fuzz/browser-staging/`. To file a night's results after fixing the
token, without re-running the suite, as root:
`/usr/local/libexec/infraternal-browser-suite-service --report-only [--run-name <folder name>]`
(the name is only needed for staging left by an older helper; it takes no slot and runs only
the reporter, which is safe to repeat because issues are deduplicated).
`sudo systemctl start infraternal-browser-suite.service` is a manual run; the
reporter's test is the `nightly browser suite reporter` gate row.

For the host, account, log, report, stop and recovery commands, see
[`docs/operations/nightly-browser-suite.md`](operations/nightly-browser-suite.md).

**Install or update** (as root, only from a reviewed commit; the installer
clones its own fresh root-owned copy at that exact commit and installs the two
root-owned files from it, never from the browser account's checkout):

    d=$(mktemp -d) && git clone -q https://git.kayg.org/kayg/infraternal.git "$d/src" \
      && git -C "$d/src" checkout -q --detach <40-hex SHA> \
      && python3 -I "$d/src/scripts/install-nightly-browser-suite" --ref <40-hex SHA>; rm -rf "$d"

## 13. Runtime responsiveness probes (D351, #344)

`bench-probes` in `infraternal-agent` enables the D351 responsiveness driver:
`cargo build --release -p infraternal-agent --features bench-probes --example
runtime-responsiveness`. Copy that driver to the performance VM and execute it
through `perf-run`. It reports correlated real-dispatcher Pong times while a
file writer is held; functional tests assert ordering and completion only.
The `probe release exclusion` row compiles release consumers with and without
the explicit feature, proving the module is absent from the ordinary library.
The product CLI has no feature that enables these probes.
