# Browser battery measurements (#727)

The fixture runs the production web bundle and static infraternal server of the chosen dev revision. It runs a real embedded infraternal agent, shim, shell and WebSocket. The harness lives here so it does not ship in the browser bundle.

## Set up

Use a disposable checkout on a build VM. Pin a dev revision containing J1518. Build the web archive with `scripts/release/web-archive`. Build the native musl server with the same release configuration as `scripts/release/build`. Run the builds through the build-slot helper. Set a private, short `TMPDIR` after entering `nix develop`. Set `INFRATERNAL_BIN` to the absolute binary path and `TRACER_DIST` to the unpacked web directory.

Copy only the needed files into the disposable checkout:

| Source | Destination under `apps/tracer/real/` |
|---|---|
| `chromium.ts` | `j1566-battery.ts` |
| `firefox.ts` | `j1566-firefox.ts` |
| `wire.ts` | `j1566-wire.ts` |
| `remote.ts` | `j1566-remote.ts` |
| `fixture.ts` | `j1566-fixture.ts` |

Use the tracer lockfile to install the browser drivers. Set `BATTERY_SOURCE_SHA` to label Chromium output with the pinned dev revision. Run from `apps/tracer` with Bun. Put evidence outside the checkout. Each state defaults to 600 seconds and three fresh browser sessions. Set `BATTERY_SECONDS` and `BATTERY_TRIALS` only for smoke runs and label those separately.

## Run Linux browser states

Set `BATTERY_CHROMIUM` to a pinned Chrome or Chromium executable. Use an isolated display. Make sure the browser reports the expected GPU backend. Virtual graphics and software rendering need separate results from a real display.

```sh
BATTERY_STATES=blank,hidden-three,idle-one,idle-three,idle-phone,typing,blur \
  xvfb-run -a -s '-screen 0 1600x1000x24' bun real/j1566-battery.ts > chrome.jsonl
```

Add `flood` for a bounded `yes` command. Add `cargo` with `BATTERY_CARGO_COMMAND` set to a real build command using its own scratch target and the build-slot helper. Record when the command starts and stops emitting output. The measured interval includes the time after the command stops. A captured log can also be replayed with `replay-cargo.py LOG SECONDS`. This prints the Cargo messages at an even rate over the recorded compile duration. Mark this as replayed output in analysis.

For the reference, run a pinned ttyd binary with a real idle shell, bound to IPv4 loopback. Set `BATTERY_REFERENCE` to that HTTP URL and select `reference`. Use the same browser version, display and idle scene as `idle-one`. The reference only contains one terminal.

For stock Firefox, set `BATTERY_GECKODRIVER` and, if needed, `BATTERY_FIREFOX`. The default states are `blank,idle-one,idle-three,hidden-three`. Select `hidden-sixty` for the hour-long hidden scene. The active, blur and small unfocused viewport scenes are also available. The Firefox driver uses the existing QA software passkey for fixture enrollment. Its temporary credential remains in memory. This runner measures process and wire counters. It has no Gecko Profiler counters.

```sh
xvfb-run -a -s '-screen 0 1600x1000x24' bun real/j1566-firefox.ts > firefox.jsonl
python3 -I research/browser-battery/summarize.py chrome.jsonl firefox.jsonl
```

## Run Chrome on macOS

Use an isolated Chrome for Testing profile. Run the same Chromium harness with `BATTERY_CHROMIUM` set to the app executable. For product states, set `BATTERY_REMOTE_HOST` to the Linux fixture host. The remote helper starts the job's fixture through NetBird SSH with a loopback forward. Set `BATTERY_REMOTE_SCRATCH` to the private job directory relative to the Linux home directory. That host needs `source/apps/tracer`, the prebuilt `infraternal` and unpacked `web` in that scratch directory. Keep both endpoints private. The setup token goes directly through the driver pipe to the browser enrollment flow.

The macOS run also samples `top` Power and process idle wakeups. Power is a platform index. Run `blank` without the Linux fixture for the paired baseline.

## Extended Chromium states

- `hidden-sixty` keeps three live terminals in a real background tab for one hour. Use `BATTERY_TRIALS=1` for a single soak.
- `frozen-three` freezes a real hidden tab through Chrome DevTools. The run measures the return to a live terminal after it resumes.
- `discarded-three` uses a temporary extension to request a discard through Chrome's Tabs API. Use a Chrome for Testing build that supports loading an unpacked extension. A return only counts if the reloaded document reports `wasDiscarded`.
- `three-tabs` opens three tabs in the same authenticated profile. Each uses its own page connection.

## Interpret the fields

- CPU percent uses one core as 100%. Process deltas include matching renderer, GPU and network processes. Process churn can hide CPU spent by a process that exited before the second snapshot.
- Linux scheduler slices count switch-ins. They include preemption and are a proxy for wakeups. The main thread counter covers the renderer processes in the test browser. A separate worker counter appears when a matching worker thread survives both snapshots.
- Chromium records browser-wide presentation feedback, renderer timers and animation callbacks with a DevTools trace. The trace adds work. Busy scenes use three short trace windows within the full CPU and wire sample. Trace rates use the time actually traced, and lost windows are excluded. A browser presentation can include browser UI. On a virtual display it is feedback from the virtual compositor.
- Compare end-of-sample renderer PSS between one and three terminals in the same browser and fixture mode. Divide the PSS difference by two for the incremental memory per terminal. PSS is absent when Linux denies access.
- Wire bytes include WebSocket framing and exclude TCP, IP and TLS. The loopback TLS front forwards native Ping and Pong. The regular functional relay answers those frames before they reach the browser. The ttyd reference uses DevTools data-frame counts. The fixture also counts all plaintext traffic crossing the TLS front and clusters it into bursts using a 100 ms gap. This measures demand on a link. Only a physical radio trace can count modem or Wi-Fi wakeups.
- JS heap growth is the difference between two live snapshots. The fixture does not force garbage collection. The first 30 seconds after focus may contain cursor blink, which ends on its own. The ten-minute average includes this short phase.
- The phone-size Chromium scene uses touch emulation and unfocused input. Mobile Safari needs a separate run on an isolated iPhone Simulator. A simulator cannot measure battery energy.
