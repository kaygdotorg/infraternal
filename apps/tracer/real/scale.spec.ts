/**
 * What the canvas costs with many real sessions open (#121): 54 shells in one tiled Console view on the production
 * server binary, about ten of them printing (`top -b -d 1`, a `seq` loop), the rest idle at a prompt. For each of idle,
 * typing, pan, zoom, split and a window step it records, from a trace of the renderer main thread, the CPU time it
 * spent per second (`mainCpuMsPerSec`), the longest main-frame task and the frame intervals the page saw, then
 * prints one `SCALE ...` line per scenario so a change can be compared before and after on the same host:
 *
 *   REAL_SCALE=1 REAL_SCALE_LABEL=after INFRATERNAL_BIN=... TRACER_DIST=... \
 *     bun x playwright test -c playwright.real.config.ts real/scale.spec.ts
 *
 * It runs only with `REAL_SCALE=1` (it opens 54 PTYs and takes minutes). `REAL_SCALE_N` changes the session count.
 * Set `REAL_SCALE_OPEN=window` to use the New Window actions for a capacity run.
 * Times are CPU (thread time), not wall time, so a busy host moves them far less than frame intervals; the browser
 * is started with a software GPU so raster and compositing stay in-process and the numbers compare run to run.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, expect, test, type CDPSession, type Page } from "playwright/test";
import { WebSocket } from "ws";
import { WebSocketFrameDecoder, encodeMuxedFrame, type WireFrame } from "../../../packages/protocol/src/codec";
import { cache, watchLayout } from "./layout-observer";
import { personName, startRealServer, type RealServer } from "./server";

const ENABLED = process.env.REAL_SCALE === "1";
/** `REAL_REMOTE_ORIGIN` + `REAL_REMOTE_TOKEN`: the server runs elsewhere (another machine, standalone TLS), the browser here. */
const REMOTE = process.env.REAL_REMOTE_ORIGIN;
/** `REAL_SCALE_GPU=1`: the browser is the new headless Chromium with the machine's GPU (no software rasteriser), and the trace adds the GPU and compositor threads. */
const GPU = process.env.REAL_SCALE_GPU === "1";
/** The shortcuts of the page's platform: the app's "mod" is Command on a Mac and Control elsewhere (and the split keys differ, see canvas/toolbar/shortcuts.ts). */
/** `REAL_SCALE_VIEW=2502x1326` sets the browser's viewport (default 1440x900; the owner's screen is 2502x1326 points at 2x). */
const [VW, VH] = (process.env.REAL_SCALE_VIEW ?? "1440x900").split("x").map(Number) as [number, number];
const VIEW = { width: VW, height: VH };
const MAC = process.platform === "darwin";
const MOD = MAC ? "Meta" : "Control";
const SPLIT_RIGHT = MAC ? "Meta+KeyD" : "Control+Shift+KeyD";
const SPLIT_DOWN = MAC ? "Meta+Shift+KeyD" : "Control+Shift+KeyE";
// Next and previous window: ⌘] and ⌘[ on a Mac, Ctrl+Shift+] and [ elsewhere (D222).
const WALK_FORWARD = MAC ? "Meta+BracketRight" : "Control+Shift+BracketRight";
const WALK_BACK = MAC ? "Meta+BracketLeft" : "Control+Shift+BracketLeft";
const N = Number(process.env.REAL_SCALE_N ?? 54);
/** New Window exercises terminal capacity without depending on the active split target or its geometry. */
const OPEN_WINDOWS = process.env.REAL_SCALE_OPEN === "window";
/** Above the saved layout's 64-column limit, put two full-size windows in each column. */
const STACK_WINDOWS = OPEN_WINDOWS && N > 64;
const LABEL = process.env.REAL_SCALE_LABEL ?? "run";
/** `REAL_SCALE_SIZES=1`: after the windows are live, check that each window's grid, the size the server was told, and the size the shell's program sees agree (#580). */
const SIZES = process.env.REAL_SCALE_SIZES === "1";
/** The lean fixture skips answers on the control stream; `REAL_SCALE_LEAN=0` records them (and the output) for the server-open figure. */
const LEAN = process.env.REAL_SCALE_LEAN !== "0";
test.skip(!ENABLED, "set REAL_SCALE=1 to run the many-session benchmark");
test.describe.configure({ mode: "serial" });

let server: RealServer;
let page: Page;
let close: () => Promise<void>;
/** Sessions that were told to print: stopped again at the end, because a session outlives the server's own shutdown and `top` would run on for hours. */
let printing: string[] = [];
let cookies = "";
/** The page profile of the first open (`REAL_SCALE_PROFILE_OPEN=1`), running from enrolment until the first window is live. */
let openProfile: CDPSession | undefined;
/** Wall-clock start of `openProfile`, for its per-second figures. */
let openProfileAt = 0;

test.beforeAll(async () => {
  if (!ENABLED) return;
  // The size check reads the fixture's Resize records, which a server elsewhere does not have.
  if (SIZES && REMOTE) throw new Error("REAL_SCALE_SIZES=1 needs the local fixture server, not REAL_REMOTE_ORIGIN");
  server = REMOTE
    ? { origin: REMOTE, backend: "", bridges: [], token: process.env.REAL_REMOTE_TOKEN ?? "", binary: "", dispose: async () => undefined }
    : await startRealServer({ lean: LEAN, timedControls: true });
  const browser = await chromium.launch(GPU
    ? { channel: "chromium", args: ["--disable-renderer-backgrounding"] }
    : { args: ["--disable-renderer-backgrounding", "--use-angle=swiftshader", "--enable-unsafe-swiftshader", "--ignore-gpu-blocklist", ...(process.env.REAL_SCALE_ARGS ?? "").split(" ").filter(Boolean)] });
  if (GPU) {
    const info = await (await browser.newBrowserCDPSession()).send("SystemInfo.getInfo" as never) as { gpu: { devices: Array<{ vendorString: string; deviceString: string }>; auxAttributes?: Record<string, unknown> }; featureStatus?: Record<string, unknown> };
    console.log(`GPUINFO ${JSON.stringify({ devices: info.gpu.devices.map((d) => `${d.vendorString} ${d.deviceString}`), featureStatus: info.featureStatus, glRenderer: info.gpu.auxAttributes?.glRenderer, glVendor: info.gpu.auxAttributes?.glVendor })}`);
    const probe = await browser.newPage();
    console.log(`GPUINFO webgl ${await probe.evaluate(() => { const gl = document.createElement("canvas").getContext("webgl"); const ext = gl?.getExtension("WEBGL_debug_renderer_info"); return gl && ext ? String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL)) : "none"; })}`);
    await probe.goto("chrome://gpu").catch(() => undefined);
    await probe.waitForTimeout(2500);
    const text = await probe.evaluate(() => { const walk = (n: Node, out: string[]): void => { if (n.nodeType === 3) out.push(n.textContent ?? ""); const e = n as Element; (e.shadowRoot ? [...e.shadowRoot.childNodes] : []).forEach((c) => walk(c, out)); n.childNodes.forEach((c) => walk(c, out)); }; const o: string[] = []; walk(document.body, o); return o.join(" "); }).catch(() => "");
    console.log(`GPUINFO chrome://gpu ${(text.match(/(Canvas|Compositing|Rasterization|Video Decode|WebGL|WebGL2|WebGPU|Skia Graphite)\s*:\s*[A-Za-z ,.]+/g) ?? []).slice(0, 12).join(" | ")}`);
    await probe.close();
  }
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: VIEW, deviceScaleFactor: Number(process.env.REAL_SCALE_DPR ?? 2) });
  page = watchLayout(await context.newPage());
  page.on("console", (m) => { if (m.text().startsWith("CLOSE-REASON")) console.log(m.text()); });
  if (process.env.REAL_SCALE_TRACE === "1") await page.addInitScript(() => {
    const w = window as unknown as { __wsLog: string[] };
    w.__wsLog = [];
    const close = WebSocket.prototype.close;
    WebSocket.prototype.close = function (code?: number, reason?: string) { w.__wsLog.push(`client close(${code}, ${reason}) ${new Error().stack?.split("\n").slice(2, 5).map((l) => l.trim().split("/").pop()).join(" < ")}`); return close.call(this, code, reason); };
    (window as unknown as { WebSocket: unknown }).WebSocket = new Proxy(WebSocket, { construct(target, args: [string, string?]) { const ws = new target(...args); ws.addEventListener("close", (e) => { w.__wsLog.push(`closed code=${e.code} clean=${e.wasClean} reason=${e.reason}`); }); return ws; } });
  });
  close = async () => { await browser.close(); await server.dispose(); };
  await enrol(page);
});
test.afterAll(async () => {
  // Ctrl-C twice, then exit: the loops and `top` end, then the shells.
  for (const s of printing) await feed(cookies, s, "\x03\x03exit\n").catch(() => undefined);
  await close?.();
});

/** Creates the test account with a virtual passkey and opens the app on its first Console window. */
async function enrol(p: Page): Promise<void> {
  const cdp = await p.context().newCDPSession(p);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  if (process.env.REAL_SCALE_PROFILE_OPEN === "1") await p.addInitScript(() => {
    // Times the waits the first window can sit in: font loads and the engine's wasm, as [what, start, end] on the page clock.
    const log: Array<[string, number, number]> = [];
    (window as unknown as { __waits: typeof log }).__waits = log;
    const wrap = (target: any, key: string, label: string): void => {
      const original = target?.[key];
      if (typeof original !== "function") return;
      target[key] = function (this: unknown, ...args: unknown[]) {
        const start = performance.now();
        const out = original.apply(this, args);
        if (out && typeof out.then === "function") out.then(() => log.push([label, start, performance.now()]), () => log.push([`${label}:failed`, start, performance.now()]));
        return out;
      };
    };
    wrap(document.fonts, "load", "fonts.load");
    wrap(FontFace.prototype, "load", "FontFace.load");
    wrap(WebAssembly, "compile", "wasm.compile");
    wrap(WebAssembly, "compileStreaming", "wasm.compileStreaming");
    wrap(WebAssembly, "instantiate", "wasm.instantiate");
    wrap(WebAssembly, "instantiateStreaming", "wasm.instantiateStreaming");
  });
  await p.goto(server.origin + "/?theme=ink&bg=none");
  await p.locator("#setup-token").fill(server.token);
  await p.getByRole("button", { name: "Continue", exact: true }).click();
  await p.locator("#setup-username").fill(personName("scale_real"));
  await p.locator("#setup-display-name").fill("Scale real");
  await p.getByRole("button", { name: "Continue", exact: true }).click();
  await p.getByRole("button", { name: "Create passkey" }).click();
  await p.getByRole("heading", { name: "Save your recovery key" }).waitFor();
  await p.locator(".auth-check").click();
  if (process.env.REAL_SCALE_PROFILE_OPEN === "1") {
    // Profile the page from the moment the first window mounts to the time it is live: what the first open waits on.
    openProfile = await p.context().newCDPSession(p);
    await openProfile.send("Profiler.enable");
    await openProfile.send("Profiler.setSamplingInterval", { interval: 1000 });
    await openProfile.send("Profiler.start");
    openProfileAt = Date.now();
  }
  await p.getByRole("button", { name: "Open infraternal" }).click();
  await p.locator(".cl-viewport").waitFor();
  if (openProfile) {
    // Stop at the first confirmed attach, so the profile covers the first open and none of the scale setup after it.
    await p.waitForFunction(() => performance.getEntriesByName("sw:1:attached").length > 0, undefined, { timeout: 120_000 });
    await printProfile(openProfile, "first-open", (Date.now() - openProfileAt) / 1000);
    openProfile = undefined;
  }
}

const windows = (p: Page) => p.locator('.cl[data-view="console"] .ui-window');
const live = () => server.bridges.filter((b) => !b.closed);

/**
 * Server-side open latency: the browser's `ssh.session.open` call to the server's answer on the same call id.
 * It separates the host's time to start a shell from the page's own mount-to-attach time.
 * The lean fixture skips answers on the control stream, so this needs `REAL_SCALE_LEAN=0` (it records output, so keep it out of benchmark runs).
 */
function openLatencies(): number[] {
  const out: number[] = [];
  for (const bridge of server.bridges) {
    const calls = new Map<number, number>();
    for (const frame of bridge.control) {
      if (frame.at === undefined || frame.callId === undefined) continue;
      if (frame.type === "Call" && frame.detail === "ssh.session.open") calls.set(frame.callId, frame.at);
      else if (frame.type === "Result" && calls.has(frame.callId)) out.push(frame.at - calls.get(frame.callId)!);
    }
  }
  return out;
}

/** Measures binding mount to first confirmed attachment, with later reconnects excluded. Each sample also carries its binding number and mount time. */
async function firstAttachmentSamples(page: Page): Promise<Array<{ n: number; ms: number; mountAt: number }>> {
  return page.evaluate(() => {
    const mounted = new Map<string, number>();
    const attached: Array<{ n: number; ms: number; mountAt: number }> = [];
    for (const { name, startTime } of performance.getEntriesByType("mark")) {
      const mark = /^sw:(\d+):(mount|attached)$/.exec(name);
      if (!mark) continue;
      const id = mark[1]!;
      if (mark[2] === "mount") {
        mounted.set(id, startTime);
      } else {
        const start = mounted.get(id);
        if (start === undefined) continue;
        attached.push({ n: Number(id), ms: startTime - start, mountAt: start });
        mounted.delete(id);
      }
    }
    return attached;
  });
}

/** Types a command into a session through a socket of its own (the window stays where it is; no camera moves). */
async function feed(cookie: string, sessionHex: string, command: string): Promise<void> {
  const socket = new WebSocket(server.backend.replace("http:", "ws:") + "/v1/ws", { headers: { Origin: server.origin, Cookie: cookie } });
  const decoder = new WebSocketFrameDecoder();
  let sent = false;
  const send = (stream: number, frame: Parameters<typeof encodeMuxedFrame>[1]) => socket.send(encodeMuxedFrame(stream, frame));
  socket.on("message", (data) => decoder.feed(new Uint8Array(Buffer.from(data as Buffer)), (_s: number, frame: WireFrame) => {
    if (frame.type === "Hello") send(0, { type: "Hello", version: 1, caps: 0n, clientInfo: "scale-feed" });
    if (frame.type === "Welcome") { send(1, { type: "AttachTerm", sessionId: Buffer.from(sessionHex, "hex"), lastOutSeq: 0n, lastInSeq: 0n }); send(1, { type: "Credit", bytes: 65536 }); }
    if (frame.type === "Ack" && !sent) { sent = true; send(1, { type: "Input", inSeq: frame.inSeqAcked, bytes: Buffer.from(command) }); setTimeout(() => socket.terminate(), 300); }
  }));
  await new Promise((r) => socket.once("close", r));
}

/** The grid each Console window drew, by the window's id: `colsxrows`. */
const gridsInPage = (p: Page): Promise<Map<string, string>> => p.evaluate(() => [...document.querySelectorAll<HTMLElement>('.cl[data-view="console"] .ui-window')].map((card) => {
  const host = card.querySelector<HTMLElement>(".terminal-host");
  return [card.dataset.windowId ?? "", `${host?.dataset.cols}x${host?.dataset.rows}`] as [string, string];
})).then((entries) => new Map(entries));

/**
 * The visible size, the size the server was told and the size the program sees must be one size (#580):
 * 1. each window's grid equals the last Resize the server holds for the live stream of that window's own session
 *    (window id -> session id from the saved layout -> stream; open sockets and attached streams only);
 * 2. in eight windows spread over the whole canvas, `stty size` prints the grid of the window it was typed in, and the
 *    eight answers come from eight different terminals (`tty`), so one shell is never read eight times.
 * Run it before anything else types, so the shells are idle.
 */
async function checkSizesAgree(): Promise<void> {
  // sleep: a resize sent just after the last attach must reach the server before its record is read.
  await page.waitForTimeout(1500);
  // Join, with no sorting: window id (page) -> session id (the saved layout the page sent) -> the live stream that attached it -> its last Resize.
  const layout = (await cache(page)).canonical;
  const sessionOf = new Map<string, string>();
  for (const view of layout.views) if (view.layout.type === "tiled") for (const column of view.layout.columns) for (const window of column.windows) {
    if (window.target.type === "session") sessionOf.set(window.id, window.target.id.replaceAll("-", "").toLowerCase());
  }
  // One live stream per session: a session on two streams, or a window with none, is a failure and not a pass with fewer entries.
  const toldBySession = new Map<string, string[]>();
  for (const bridge of server.bridges) {
    if (bridge.closed) continue; // a closed socket's records are stale
    for (const [stream, sessions] of bridge.attached) {
      const size = bridge.lastResize.get(stream);
      if (bridge.detached.includes(stream) || !size || sessions.length === 0) continue;
      const session = sessions.at(-1)!;
      toldBySession.set(session, [...(toldBySession.get(session) ?? []), `${size.cols}x${size.rows}`]);
    }
  }
  const drawn = await gridsInPage(page);
  const mismatches: string[] = [];
  const sessions = new Set<string>();
  for (const [windowId, grid] of drawn) {
    const session = sessionOf.get(windowId);
    if (session) sessions.add(session);
    const told = session ? (toldBySession.get(session) ?? []) : [];
    if (told.length !== 1 || told[0] !== grid) mismatches.push(`${windowId}: drawn ${grid}, session ${session ?? "unknown"}, told ${told.join(",") || "none"}`);
  }
  const streamCount = [...toldBySession.values()].reduce((sum, list) => sum + list.length, 0);
  console.log(`SCALE ${LABEL} n=${N} sizes ${JSON.stringify({ windows: drawn.size, sessions: sessions.size, streams: streamCount, distinctDrawn: [...new Set(drawn.values())], mismatches: mismatches.slice(0, 5) })}`);
  expect(drawn.size, "every window is counted").toBe(N);
  expect(sessions.size, "every window has its own session").toBe(N);
  expect(streamCount, "exactly one live stream per window").toBe(N);
  expect(mismatches, "each window's grid is the last size the server was told for its own session").toEqual([]);
  // The program's answer goes to a file the test reads: the shell runs as this user, and the check does not depend on the fixture's output recording.
  const answers = await mkdtemp(join(tmpdir(), "sz"));
  const probed: string[] = [];
  const ttys = new Set<string>();
  const count = Math.min(N, 8);
  const activeIndex = (): Promise<number> => page.evaluate(() => [...document.querySelectorAll('.cl[data-view="console"] .ui-window')].findIndex((w) => w.hasAttribute("data-active")));
  // Start from the first window: stepping back clamps there.
  for (let step = 0; step < N + 2 && (await activeIndex()) > 0; step++) {
    await page.keyboard.press(WALK_BACK);
    // sleep: the window step animates; the next key must see the window it ended on.
    await page.waitForTimeout(260);
  }
  try {
    for (let step = 0; step < count; step++) {
      // Walk to the window with the keyboard (the canvas camera follows the active window); the walk is monotonic, so each probe is a new shell.
      const wanted = Math.floor((step * N) / count);
      for (let guard = 0; guard < N + 2 && (await activeIndex()) < wanted; guard++) {
        await page.keyboard.press(WALK_FORWARD);
        // sleep: the window step animates; the next key must see the window it ended on.
        await page.waitForTimeout(260);
      }
      expect(await activeIndex(), "the walk reached the wanted window").toBe(wanted);
      const host = page.locator('.cl[data-view="console"] .ui-window[data-active] .terminal-host');
      const grid = `${await host.getAttribute("data-cols")}x${await host.getAttribute("data-rows")}`;
      const file = join(answers, String(step));
      await host.locator("textarea").focus(); // keys go to the terminal of the active window
      await page.keyboard.type(`{ tty; stty size; } > ${file}\n`, { delay: 2 });
      let seen = "", tty = "";
      await expect.poll(async () => {
        const match = /^(\/dev\/\S+)\n(\d+) (\d+)\s*$/.exec(await readFile(file, "utf8").catch(() => ""));
        seen = match ? `${match[3]}x${match[2]}` : "";
        tty = match ? match[1]! : "";
        return seen;
      }, { message: "the shell answers stty size", timeout: 15_000 }).not.toBe("");
      probed.push(`${grid}=>${seen}`);
      ttys.add(tty);
      expect(seen, "the program sees the grid the window draws").toBe(grid);
    }
  } finally {
    await rm(answers, { recursive: true, force: true });
  }
  expect(ttys.size, "each probe reached a different shell").toBe(count);
  console.log(`SCALE ${LABEL} n=${N} stty ${JSON.stringify(probed)}`);
}

type Ev = { name: string; ph: string; dur?: number; tdur?: number; ts: number; pid: number; tid: number; args?: Record<string, any> };
interface Stat { threads?: string; hz?: number; mainCpuMsPerSec: number; maxTaskMs: number; frames: number; p50: number; p95: number; maxInterval: number; bmfCpuP50: number; bmfCpuP95: number; top: string; extra?: unknown }
const PROFILE = process.env.REAL_SCALE_PROFILE === "1";
/** Self time per function from the sampling profiler (readable build: `TRACER_NO_MINIFY=1 bun run build`). */
async function printProfile(cdp: CDPSession, name: string, wall: number): Promise<void> {
  const { profile } = (await cdp.send("Profiler.stop")) as { profile: { nodes: Array<{ id: number; children?: number[]; callFrame: { functionName: string; url: string; lineNumber: number }; }>; samples: number[]; timeDeltas: number[] } };
  const byId = new Map(profile.nodes.map((n) => [n.id, n]));
  const self = new Map<string, number>();
  profile.samples.forEach((id, i) => { const n = byId.get(id)!; const k = `${n.callFrame.functionName || "(anon)"} ${n.callFrame.url.split("/").pop()}:${n.callFrame.lineNumber + 1}`; self.set(k, (self.get(k) ?? 0) + (profile.timeDeltas[i] ?? 0)); });
  const rows = [...self].sort((a, b) => b[1] - a[1]).slice(0, 14).map(([k, v]) => `${(v / 1000 / wall).toFixed(1)} ${k}`);
  console.log(`PROFILE ${LABEL} ${name} ms/s self: ${rows.join(" | ")}`);
  // Who calls the top native functions (a native function's own time is only useful with its callers).
  const parent = new Map<number, number>();
  for (const n of profile.nodes) for (const c of n.children ?? []) parent.set(c, n.id);
  const label = (id: number): string => { const n = byId.get(id)!; return `${n.callFrame.functionName || "(anon)"}@${n.callFrame.url.split("/").pop()}:${n.callFrame.lineNumber + 1}`; };
  const via = new Map<string, Map<string, number>>();
  profile.samples.forEach((id, i) => {
    const n = byId.get(id)!;
    if (n.callFrame.url !== "" || n.callFrame.functionName.startsWith("(")) return;
    const chain = []; let at = parent.get(id); for (let d = 0; d < 3 && at; d++, at = parent.get(at)) chain.push(label(at));
    const m = via.get(n.callFrame.functionName) ?? new Map<string, number>(); via.set(n.callFrame.functionName, m);
    const k = chain.join(" < "); m.set(k, (m.get(k) ?? 0) + (profile.timeDeltas[i] ?? 0));
  });
  for (const [fn] of [...self].filter(([k]) => /:0$/.test(k) && !k.startsWith("(")).sort((a, b) => b[1] - a[1]).slice(0, 4)) {
    const name = fn.split(" ")[0]!; const m = via.get(name); if (!m) continue;
    console.log(`CALLERS ${LABEL} ${name}: ${[...m].sort((a, b) => b[1] - a[1]).slice(0, 4).map(([k, v]) => `${(v / 1000 / wall).toFixed(1)} ${k}`).join(" || ")}`);
  }
}
const pct = (a: number[], q: number): number => { const s = [...a].sort((x, y) => x - y); return s.length ? s[Math.min(s.length - 1, Math.floor(s.length * q))]! : 0; };

/** Runs `act` while tracing and sampling frame intervals; returns the main thread's CPU and the frame picture. */
async function measure(cdp: CDPSession, name: string, act: () => Promise<void>): Promise<Stat> {
  const events: Ev[] = [];
  const onData = (e: { value: Ev[] }): void => { events.push(...e.value); };
  (cdp as unknown as { on(n: string, f: typeof onData): void }).on("Tracing.dataCollected", onData);
  await page.evaluate(() => { const w = window as unknown as { __f: number[]; __stop: boolean }; w.__f = []; w.__stop = false; let last = performance.now(); const tick = (t: number): void => { w.__f.push(t - last); last = t; if (!w.__stop) requestAnimationFrame(tick); }; requestAnimationFrame(tick); });
  if (PROFILE) { await cdp.send("Profiler.enable"); await cdp.send("Profiler.setSamplingInterval", { interval: 400 }); await cdp.send("Profiler.start"); }
  await cdp.send("Tracing.start", { categories: `toplevel,devtools.timeline,disabled-by-default-devtools.timeline${GPU ? ",cc,viz,gpu" : ""}`, transferMode: "ReportEvents" });
  const t0 = Date.now();
  const opened0 = server.bridges.length;
  await act();
  const wall = (Date.now() - t0) / 1000;
  if (PROFILE) await printProfile(cdp, name, wall);
  const done = new Promise<void>((r) => cdp.once("Tracing.tracingComplete", () => r()));
  await cdp.send("Tracing.end"); await done;
  (cdp as unknown as { off?(n: string, f: typeof onData): void }).off?.("Tracing.dataCollected", onData);
  const frames = (await page.evaluate(() => { const w = window as unknown as { __f: number[]; __stop: boolean }; w.__stop = true; return w.__f.slice(2); }));
  const names: Record<string, string> = {};
  for (const e of events) if (e.ph === "M" && e.name === "thread_name") names[`${e.pid}:${e.tid}`] = e.args!.name;
  const isMain = (e: Ev): boolean => names[`${e.pid}:${e.tid}`] === "CrRendererMain";
  const D = (e: Ev): number => (e.tdur ?? e.dur ?? 0) / 1000;
  const tasks = events.filter((e) => e.ph === "X" && isMain(e) && e.name === "RunTask");
  const bmf = events.filter((e) => e.ph === "X" && isMain(e) && e.name === "ProxyMain::BeginMainFrame").map(D);
  const agg: Record<string, number> = {};
  for (const e of events) if (e.ph === "X" && isMain(e) && e.name !== "RunTask" && e.name !== "ThreadControllerImpl::RunTask") {
    const fn = e.args?.data?.functionName ? `${e.name}:${String(e.args.data.functionName).slice(0, 30)}@${String(e.args.data.url ?? "").split("/").pop()}:${e.args.data.lineNumber ?? ""}` : e.name;
    agg[fn] = (agg[fn] ?? 0) + D(e);
  }
  const top = Object.entries(agg).sort((a, b) => b[1] - a[1]).slice(0, 10).map(([k, v]) => `${k} ${(v / wall).toFixed(1)}`).join(" | ");
  const stat: Stat = {
    mainCpuMsPerSec: +(tasks.reduce((a, e) => a + D(e), 0) / wall).toFixed(1), maxTaskMs: +Math.max(0, ...tasks.map(D)).toFixed(1),
    frames: frames.length, p50: +pct(frames, 0.5).toFixed(1), p95: +pct(frames, 0.95).toFixed(1), maxInterval: +Math.max(0, ...frames).toFixed(1),
    bmfCpuP50: +pct(bmf, 0.5).toFixed(1), bmfCpuP95: +pct(bmf, 0.95).toFixed(1), top,
  };
  if (GPU) {
    // Where the work went: CPU per second on each thread (the page's main thread, the compositor, the GPU process, raster workers).
    const busy: Record<string, number> = {};
    for (const e of events) if (e.ph === "X" && e.name === "ThreadControllerImpl::RunTask") { const n = names[`${e.pid}:${e.tid}`] ?? "?"; busy[n] = (busy[n] ?? 0) + D(e); }
    stat.threads = Object.entries(busy).filter(([, v]) => v / wall > 1).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([k, v]) => `${k} ${(v / wall).toFixed(0)}`).join(" | ");
    stat.hz = +(1000 / (stat.p50 || 16.7)).toFixed(0);
    // What the GPU process, the compositor and the raster workers spent their time on (the leaf-most events, by name).
    const per: Record<string, Record<string, number>> = {};
    const cnt: Record<string, number> = {};
    for (const e of events) if (e.ph === "X" && e.name !== "ThreadControllerImpl::RunTask" && e.name !== "RunTask" && (e.tdur ?? e.dur ?? 0) > 0) {
      const n = names[`${e.pid}:${e.tid}`] ?? "?"; const grp = /Gpu|Viz|Compositor|Raster|TileWorker/.test(n) ? n.replace(/\d+$/, "") : "";
      if (!grp) continue;
      (per[grp] ??= {})[e.name] = ((per[grp] ??= {})[e.name] ?? 0) + D(e);
      if (e.name === "RasterTask" || e.name === "DrawFrame" || e.name === "Display::DrawAndSwap") cnt[e.name] = (cnt[e.name] ?? 0) + 1;
    }
    (stat as Stat & { gpuTop?: string }).gpuTop = Object.entries(per).map(([g, m]) => `${g}: ${Object.entries(m).filter(([k]) => !/^(Scheduler::|GpuChannel|GPUTask|CommandBuffer|Graphics.Pipeline|DisplayScheduler|Display::|ProxyImpl|MainFrame)/.test(k)).sort((a, b) => b[1] - a[1]).slice(0, 9).map(([k, v]) => `${k.slice(0, 56)} ${(v / wall).toFixed(0)}`).join(", ")}`).join(" || ") + ` || counts ${JSON.stringify(cnt)}`;
  }
  stat.extra = { socketsOpened: server.bridges.length - opened0, closedBy: server.bridges.slice(opened0).map((b) => `${b.closedBy ?? (b.closed ? "?" : "open")} ${b.serverClose ?? ""}`.trim()) };
  console.log(`SCALE ${LABEL} n=${N} ${name} ${JSON.stringify(stat)}`);
  return stat;
}

const wheelDrive = (opts: (ph: number) => Record<string, unknown>, ms = 2000) => page.evaluate(({ f, ms: d }) => new Promise<void>((done) => {
  const target = document.querySelector(".cl-viewport")!;
  const s0 = performance.now();
  const fn = new Function("ph", `return (${f})(ph)`) as (ph: number) => Record<string, unknown>;
  const step = (t: number): void => { const ph = (t - s0) / d; if (ph >= 1) { done(); return; } target.dispatchEvent(new WheelEvent("wheel", { bubbles: true, cancelable: true, clientX: 720, clientY: 450, ...fn(ph) })); requestAnimationFrame(step); };
  requestAnimationFrame(step);
}), { f: opts.toString(), ms });

test(`${N} real sessions: what scales with the session count`, async () => {
  test.setTimeout(30 * 60_000);
  const split = (d: string) => page.evaluate((dir) => window.dispatchEvent(new CustomEvent("tracer:canvas-action", { detail: { action: `canvas:split:${dir}`, source: "pointer" } })), d);
  for (let i = 0; i < N * 3 && (await windows(page).count()) < N; i++) {
    const before = await windows(page).count();
    if (OPEN_WINDOWS) {
      const selector = STACK_WINDOWS && before % 2 === 1 ? '[data-cv="new-window-below"]' : ".tab-add";
      await page.locator(selector).evaluate((button) => (button as HTMLButtonElement).click());
    } else await split(i % 4 === 3 ? "right" : "down");
    await expect.poll(() => windows(page).count(), { timeout: 20_000 }).toBeGreaterThan(before).catch(async (error) => {
      // A split that adds no window: say what the page showed, so the cause is read from the log and not guessed.
      const state = await page.evaluate(() => {
        const view = document.querySelector('.cl[data-view="console"]')!;
        const active = view.querySelector(".ui-window[data-active]");
        const box = active?.getBoundingClientRect();
        const host = active?.querySelector<HTMLElement>(".terminal-host");
        return {
          windows: view.querySelectorAll(".ui-window").length,
          columns: view.querySelectorAll(".cl-col").length,
          activeStatus: active?.getAttribute("data-status"),
          activeBox: box ? `${Math.round(box.width)}x${Math.round(box.height)}` : undefined,
          activeGrid: host ? `${host.dataset.cols}x${host.dataset.rows}` : undefined,
          notices: [...document.querySelectorAll('[role="status"], [role="alert"], .toast')].map((node) => (node.textContent ?? "").trim().slice(0, 120)).filter(Boolean),
          statuses: Object.fromEntries([...view.querySelectorAll(".ui-window")].map((w) => w.getAttribute("data-status") ?? "?").reduce((m, k) => m.set(k, (m.get(k) ?? 0) + 1), new Map<string, number>())),
        };
      });
      // What the host answered: calls to open a shell, and any refusal with its reason (needs the recording fixture, REAL_SCALE_LEAN=0).
      const host = server.bridges.map((bridge) => ({
        opens: bridge.control.filter((frame) => frame.type === "Call" && frame.detail === "ssh.session.open").length,
        refused: bridge.control.filter((frame) => frame.type === "Result" && frame.detail === "refused").map((frame) => frame.reason).slice(0, 3),
        attached: bridge.attached.size,
      }));
      console.log(`SCALE ${LABEL} n=${N} split-stalled ${JSON.stringify({ before, ...state, host })}`);
      throw error;
    });
    await page.waitForTimeout(150);
  }
  await expect(windows(page)).toHaveCount(N);
  await page.waitForTimeout(Number(process.env.REAL_SCALE_SETTLE_MS ?? 20_000));
  // A slow host can need longer than the settle time to open every window. Wait for liveness (up to two minutes), so the
  // attach times below are real open-to-live times; the assertion further down still fails when a window never gets live.
  await expect.poll(() => page.locator('.cl[data-view="console"] .ui-window[data-status="live"]').count(), { timeout: 120_000 }).toBe(N).catch(() => undefined);
  if (SIZES) {
    expect(await windows(page).evaluateAll((nodes) => nodes.filter((node) => node.getAttribute("data-status") === "live").length), "every window is live before its size is probed").toBe(N);
    await checkSizesAgree();
  }
  // About one session in five prints: half `top -b -d 1`, half a seq loop. The commands are typed into the windows
  // themselves, stepping from window to window with the keyboard. (A second socket that attaches the same sessions
  // from outside makes the server end the page's own socket, over and over: it is not what a person does.)
  const index = (): Promise<number> => page.evaluate(() => [...document.querySelectorAll('.cl[data-view="console"] .ui-window')].findIndex((w) => w.hasAttribute("data-active")));
  const typed = new Set<number>();
  let printers = 0;
  if (process.env.REAL_SCALE_NOFEED !== "1") {
    for (let step = 0; step < N + 2; step++) {
      const at = await index();
      if (process.env.REAL_SCALE_DEBUG === "1") console.log(`step ${step} at ${at}`);
      if (at >= 0 && at % 5 === 2 && !typed.has(at)) { typed.add(at); await page.keyboard.type((printers++ % 2 ? "top -b -d 1" : "while :; do seq 1 40; sleep 1; done") + "\n", { delay: 2 }); }
      await page.keyboard.press(WALK_BACK); // the last window is active: walk back
      await page.waitForTimeout(260);
    }
  }
  // Fixture disposal cleans up idle PTYs. Only a run that started producers needs to interrupt them first.
  if (printers > 0) {
    cookies = (await page.context().cookies()).map((c) => `${c.name}=${c.value}`).join("; ");
    printing = [...new Set(server.bridges.flatMap((b) => [...b.attached.values()].flat()))];
  }
  await page.waitForTimeout(3000);
  if (process.env.REAL_SCALE_CSS) await page.addStyleTag({ content: process.env.REAL_SCALE_CSS }); // an experiment: take a look away and see what the zoom stops costing
  const cdp = await page.context().newCDPSession(page);
  const results: Record<string, Stat> = {};
  const status = await windows(page).evaluateAll((nodes) => {
    const counts: Record<string, number> = {};
    for (const node of nodes) {
      const state = node.getAttribute("data-status") ?? "?";
      counts[state] = (counts[state] ?? 0) + 1;
    }
    return counts;
  });
  console.log(`SCALE ${LABEL} n=${N} sockets ${JSON.stringify({ opened: server.bridges.length, open: live().length, status, attachedPerSocket: server.bridges.map((b) => [...b.attached.keys()].length) })}`);
  const samples = await firstAttachmentSamples(page);
  const attachmentMs = samples.map((sample) => sample.ms);
  console.log(`SCALE ${LABEL} n=${N} attach ${JSON.stringify({ samples: attachmentMs.length, p50Ms: pct(attachmentMs, 0.5), p99Ms: pct(attachmentMs, 0.99), maxMs: Math.max(0, ...attachmentMs) })}`);
  if (!LEAN && !REMOTE) {
    const serverOpen = openLatencies();
    // Zero samples would be a broken measurement, not a fast host.
    expect(serverOpen.length, "every window's open call has a timed answer").toBeGreaterThanOrEqual(N);
    console.log(`SCALE ${LABEL} n=${N} server-open ${JSON.stringify({ samples: serverOpen.length, p50Ms: pct(serverOpen, 0.5), p99Ms: pct(serverOpen, 0.99) })}`);
  }
  const t0 = Math.min(...samples.map((sample) => sample.mountAt));
  const slowest = [...samples].sort((a, b) => b.ms - a.ms).slice(0, 5).map((sample) => ({ n: sample.n, ms: Math.round(sample.ms), mountedAfterMs: Math.round(sample.mountAt - t0) }));
  console.log(`SCALE ${LABEL} n=${N} attach-slowest ${JSON.stringify(slowest)}`);
  // Where the slowest window's wait went: its own marks, and the host calls around it, on one clock (ms after its mount).
  const worst = [...samples].sort((a, b) => b.ms - a.ms)[0];
  if (worst) {
    const marks = await page.evaluate((n) => performance.getEntriesByType("mark").filter((m) => m.name.startsWith(`sw:${n}:`)).map((m) => [m.name.split(":")[2], Math.round(m.startTime)] as const), worst.n);
    const origin = await page.evaluate(() => performance.timeOrigin);
    const stages = await page.evaluate(() => performance.getEntriesByType("mark").filter((m) => m.name.startsWith("tc:")).map((m) => `${m.name}@${Math.round(m.startTime)}`));
    console.log(`SCALE ${LABEL} n=${N} terminal-stages(page clock; compare with marks) ${JSON.stringify({ stages, mountAt: Math.round(worst.mountAt) })}`);
    const calls = server.bridges.flatMap((bridge) => bridge.control.filter((frame) => frame.at !== undefined && frame.type !== "Event").map((frame) => `${frame.type}:${frame.detail}@${Math.round(frame.at! - origin - worst.mountAt)}`));
    // Static files the page fetched while that window waited (script, font, wasm, style), by start and end after the mount.
    const files = await page.evaluate(({ at }) => performance.getEntriesByType("resource").filter((e) => /\.(woff2?|ttf|wasm)(\?|$)/.test(e.name) && e.responseEnd > at).map((e) => `${e.name.split("/").pop()?.slice(0, 28)} ${Math.round(e.startTime - at)}..${Math.round(e.responseEnd - at)}`).slice(0, 14), { at: worst.mountAt });
    const waits = await page.evaluate(({ at }) => ((window as unknown as { __waits?: Array<[string, number, number]> }).__waits ?? []).map(([what, a, b]) => `${what} ${Math.round(a - at)}..${Math.round(b - at)}`), { at: worst.mountAt });
    if (waits.length) console.log(`SCALE ${LABEL} n=${N} slowest-waits ${JSON.stringify(waits)}`);
    console.log(`SCALE ${LABEL} n=${N} slowest-files ${JSON.stringify(files)}`);
    console.log(`SCALE ${LABEL} n=${N} slowest-timeline ${JSON.stringify({ binding: worst.n, marksAfterMountMs: marks.map(([step, at]) => `${step}@${Math.round(at - worst.mountAt)}`), controlAfterMountMs: calls.slice(0, 24) })}`);
  }
  expect(status.live ?? 0, "all Console windows have a live terminal at the same time").toBe(N);
  const info = await page.evaluate(() => ({ windows: document.querySelectorAll(".ui-window").length, canvases: document.querySelectorAll("canvas").length, nodes: document.querySelectorAll("*").length }));
  console.log(`SCALE ${LABEL} n=${N} setup ${JSON.stringify({ ...info, printers, load: (await import("node:os")).loadavg()[0] })}`);

  const only = (process.env.REAL_SCALE_ONLY ?? "").split(",").filter(Boolean);
  const want = (n: string): boolean => only.length === 0 || only.includes(n);
  if (want("idle")) results.idle = await measure(cdp, "idle", () => page.waitForTimeout(6000));

  // Keystroke to paint: the browser's own Event Timing duration for each keydown (processing, then the next paint).
  await page.evaluate(() => { const w = window as unknown as { __kd: number[] }; w.__kd = []; new PerformanceObserver((l) => { for (const e of l.getEntries()) if (e.name === "keydown") w.__kd.push(e.duration); }).observe({ type: "event", durationThreshold: 16, buffered: false } as PerformanceObserverInit); });
  if (want("typing")) results.typing = await measure(cdp, "typing", async () => { await page.keyboard.type("echo scale-typing-0123456789", { delay: 60 }); await page.waitForTimeout(300); });
  const kd = await page.evaluate(() => (window as unknown as { __kd: number[] }).__kd);
  console.log(`SCALE ${LABEL} n=${N} typing-keydown-event-durations ${JSON.stringify({ n: kd.length, p50: pct(kd, 0.5), max: Math.max(0, ...kd) })}`);

  await page.keyboard.press(`${MOD}+Shift+G`); // canvas lock off: free pan and zoom
  await page.waitForTimeout(600);
  if (want("pan")) results.pan = await measure(cdp, "pan", () => wheelDrive((ph) => ({ deltaX: (ph < 0.5 ? -1 : 1) * 24, deltaY: (ph < 0.5 ? -1 : 1) * 9 })));
  await page.waitForTimeout(500);
  if (process.env.REAL_SCALE_ZOOM_PRE) await page.evaluate(process.env.REAL_SCALE_ZOOM_PRE); // an experiment hook: runs just before the zoom is measured
  if (want("zoom")) results.zoom = await measure(cdp, "zoom", () => wheelDrive((ph) => ({ deltaY: (ph < 0.5 ? 1 : -1) * 14, ctrlKey: true })));
  await page.waitForTimeout(500);
  await page.keyboard.press(`${MOD}+Shift+G`);
  await page.waitForTimeout(800);
  if (want("step")) results.step = await measure(cdp, "window-step", async () => { for (let i = 0; i < 6; i++) { await page.keyboard.press(WALK_FORWARD); await page.waitForTimeout(450); } });
  if (want("split")) results.split = await measure(cdp, "split", async () => { for (let i = 0; i < 3; i++) { await page.keyboard.press(i % 2 ? SPLIT_DOWN : SPLIT_RIGHT); await page.waitForTimeout(1000); } });
  if (process.env.REAL_SCALE_TRACE === "1") { const log = await page.evaluate(() => (window as unknown as { __wsLog: string[] }).__wsLog); const tally: Record<string, number> = {}; for (const l of log) tally[l] = (tally[l] ?? 0) + 1; console.log(`WSLOG ${JSON.stringify(Object.entries(tally).sort((a, b) => b[1] - a[1]).slice(0, 12))}`); }
  expect(Object.keys(results)).toHaveLength(only.length || 6);
});
