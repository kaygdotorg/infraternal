/**
 * What a background tab costs and how soon it answers on return, on the real server and PTY (#317, D265, D300).
 *
 * Cost is sampled while the page is visible but idle and while it is hidden: renderer main-thread tasks and timer fires
 * (from a trace), renderer task time, frames on the wire by kind, and the CPU time of the browser and server processes.
 * A frozen hidden page is then woken after each hidden duration, after a server restart, and on a half-open link (the
 * relay keeps the browser socket while the server is gone). On every return a key is typed at once; the first terminal
 * byte is that key's echo, and the first frame is the first painted frame with the terminal shown live.
 *
 * Every return also records when the page first knows its link works: the first correlated Pong or, after a reconnect,
 * the first Welcome.
 *
 * Every number is printed as a `METRIC` line. A settled hidden page must have zero app callbacks, frame requests
 * and relay frames. CPU and renderer wakes are trial measurements. `TRACER_MEASURE_ONLY=1` skips idle assertions
 * so an older build can still be measured. `TRACER_BACKGROUND_HIDDEN_MS` lists the hidden durations in ms.
 * `TRACER_BACKGROUND_LINK_ONLY=1` measures without a terminal (no key, no echo) where the host cannot open one; the
 * server probes only routes with an attached terminal, so that mode sees client probes alone.
 */
import { expect, test, type Browser, type CDPSession, type Page } from "playwright/test";
import { readdirSync, readFileSync } from "node:fs";
import { personName, startRealServer, type RealServer } from "./server";
import { WebSocketFrameDecoder } from "../../../packages/protocol/src/codec";
import { hiddenActivity, QUIET_HIDDEN_WORK, watchHiddenWork } from "./hidden-work";
import { NO_FIRST_ANCHOR_YET } from "./known-red";

const strict = process.env.TRACER_MEASURE_ONLY !== "1";
const linkOnly = process.env.TRACER_BACKGROUND_LINK_ONLY === "1";
const hiddenDurations = (process.env.TRACER_BACKGROUND_HIDDEN_MS ?? "5000,30000").split(",").map(Number);
const SAMPLE_MS = 10_000;
/** Let the visibility notice cross the relay before counting idle work. */
const HIDDEN_SETTLE_MS = 3000;
/** Cover a full minute of activity with time for timer scheduling slack. */
const HIDDEN_SAMPLE_MS = 70_000;
const TICK_MS = 10; // USER_HZ is 100 on the Linux VMs.

/** Frames the browser saw, by direction and kind. A control Ping/Pong is a native WebSocket frame. */
interface Wire { appIn: number; appOut: number; nativePingIn: number; nativePongOut: number; appPingIn: number; appPingOut: number; outputIn: number }
const emptyWire = (): Wire => ({ appIn: 0, appOut: 0, nativePingIn: 0, nativePongOut: 0, appPingIn: 0, appPingOut: 0, outputIn: 0 });
const wireDelta = (after: Wire, before: Wire): Wire =>
  Object.fromEntries(Object.entries(after).map(([key, value]) => [key, value - before[key as keyof Wire]])) as unknown as Wire;

/** CPU ticks of the server's process tree and of every other descendant of this worker (the browser). */
function cpuTicks(serverPid: number): { server: number; browser: number } {
  const parent = new Map<number, number>();
  const ticks = new Map<number, number>();
  for (const name of readdirSync("/proc")) {
    const pid = Number(name);
    if (!Number.isInteger(pid)) continue;
    try {
      const stat = readFileSync(`/proc/${pid}/stat`, "utf8");
      const fields = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
      parent.set(pid, Number(fields[1]));
      ticks.set(pid, Number(fields[11]) + Number(fields[12]));
    } catch { /* The process exited between listing and reading. */ }
  }
  const under = (pid: number, root: number): boolean => {
    for (let at = pid, hops = 0; at > 1 && hops < 64; at = parent.get(at) ?? 0, hops++) if (at === root) return true;
    return false;
  };
  let server = 0;
  let browser = 0;
  for (const [pid, value] of ticks) {
    if (under(pid, serverPid)) server += value;
    else if (pid !== process.pid && under(pid, process.pid)) browser += value;
  }
  return { server, browser };
}

/** Renderer tasks, timers and native microtask bursts during one bounded trace. */
async function traceDuring(cdp: CDPSession, run: () => Promise<void>, app?: Page) {
  interface TraceEvent {
    name?: string;
    ph?: string;
    pid?: number;
    tid?: number;
    ts?: number;
    args?: { name?: string; microtask_count?: number; data?: { message?: string } };
  }
  const events: TraceEvent[] = [];
  const collect = ({ value }: { value: TraceEvent[] }): void => { events.push(...value); };
  cdp.on("Tracing.dataCollected", collect);
  await cdp.send("Tracing.start", {
    categories: app ? "toplevel,devtools.timeline,v8.execute" : "toplevel,devtools.timeline",
    transferMode: "ReportEvents",
  });
  try {
    if (app) await app.evaluate(() => console.timeStamp("hidden-work-start"));
    await run();
    if (app) await app.evaluate(() => console.timeStamp("hidden-work-end"));
  } finally {
    const stopped = new Promise<boolean>((done) => cdp.once("Tracing.tracingComplete", (result) => done(result.dataLossOccurred)));
    await cdp.send("Tracing.end");
    const lost = await stopped;
    cdp.off("Tracing.dataCollected", collect);
    if (app && lost) throw new Error("Hidden-work trace lost events");
  }
  const main = new Set(events.filter((e) => e.ph === "M" && e.name === "thread_name" && e.args?.name === "CrRendererMain").map((e) => `${e.pid}:${e.tid}`));
  const onMain = (e: TraceEvent): boolean => main.has(`${e.pid}:${e.tid}`);
  const start = events.find((e) => e.name === "TimeStamp" && e.args?.data?.message === "hidden-work-start");
  const end = events.find((e) => e.name === "TimeStamp" && e.args?.data?.message === "hidden-work-end");
  if (app && (start?.ts === undefined || end?.ts === undefined || start.pid !== end.pid || start.tid !== end.tid)) {
    throw new Error("Hidden-work trace missed the app renderer's sample boundaries");
  }
  // Native async/await can drain a whole chain without calling the page's Promise.then wrapper.
  const nativeMicrotaskBursts = start?.ts !== undefined && end?.ts !== undefined ? events.filter((e) =>
    e.pid === start.pid && e.tid === start.tid && (e.ts ?? 0) > start.ts! && (e.ts ?? 0) < end.ts!
    && (e.args?.microtask_count ?? 0) > 1,
  ).length : 0;
  return {
    tasks: events.filter((e) => e.name === "RunTask" && e.ph === "X" && onMain(e)).length,
    timers: events.filter((e) => e.name === "TimerFire" && onMain(e)).length,
    nativeMicrotaskBursts,
  };
}

const setVisibility = (page: Page, hidden: boolean): Promise<void> => page.evaluate((hide) => {
  Object.defineProperty(document, "hidden", { configurable: true, get: () => hide });
  Object.defineProperty(document, "visibilityState", { configurable: true, get: () => (hide ? "hidden" : "visible") });
  document.dispatchEvent(new Event("visibilitychange"));
}, hidden);

/** Exercise one browser lifecycle against a fresh private server and an attached shell. */
async function exerciseBackgroundTab(browser: Browser, check: "idle" | "resume"): Promise<void> {
  const server: RealServer = await startRealServer({ latencyMs: Number(process.env.MOBILE_ONE_WAY_MS ?? 75), remoteListen: "127.0.0.1:0" });
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 393, height: 852 }, isMobile: true, hasTouch: true });
  const page = await context.newPage();
  try {
    const hiddenWork = check === "idle" ? await watchHiddenWork(page) : undefined;
    const cdp = await context.newCDPSession(page);
    await cdp.send("Network.enable");
    await cdp.send("Performance.enable");
    const wire = emptyWire();
    let firstOutputAt: number | undefined;
    let firstProofAt: number | undefined;
    let welcomedAt: number | undefined;
    const decoders = new Map<string, { sent: WebSocketFrameDecoder; received: WebSocketFrameDecoder }>();
    cdp.on("Network.webSocketCreated", ({ requestId, url }) => {
      if (new URL(url).pathname === "/v1/ws") decoders.set(requestId, { sent: new WebSocketFrameDecoder(), received: new WebSocketFrameDecoder() });
    });
    cdp.on("Network.webSocketClosed", ({ requestId }) => decoders.delete(requestId));
    cdp.on("Network.webSocketFrameSent", ({ requestId, response }) => {
      if (!decoders.has(requestId)) return;
      if (response.opcode === 10) wire.nativePongOut++;
      if (response.opcode !== 2) return;
      wire.appOut++;
      decoders.get(requestId)!.sent.feed(new Uint8Array(Buffer.from(response.payloadData, "base64")), (_stream, frame) => {
        if (frame.type === "Ping") wire.appPingOut++;
      });
    });
    cdp.on("Network.webSocketFrameReceived", ({ requestId, response }) => {
      if (!decoders.has(requestId)) return;
      if (response.opcode === 9) wire.nativePingIn++;
      if (response.opcode !== 2) return;
      wire.appIn++;
      decoders.get(requestId)!.received.feed(new Uint8Array(Buffer.from(response.payloadData, "base64")), (_stream, frame) => {
        if (frame.type === "Ping") wire.appPingIn++;
        if (frame.type === "Pong" || frame.type === "Welcome") firstProofAt ??= Date.now();
        if (frame.type === "Welcome") welcomedAt ??= Date.now();
        if (frame.type === "Output") {
          wire.outputIn++;
          firstOutputAt ??= Date.now();
        }
      });
    });
    const taskSeconds = async (): Promise<number> =>
      (await cdp.send("Performance.getMetrics")).metrics.find((metric) => metric.name === "TaskDuration")?.value ?? 0;

    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
    await page.goto(server.origin + "/?theme=ink&bg=none");
    await page.locator("#setup-token").evaluate((element, token) => {
      (element as HTMLInputElement).value = token;
      element.dispatchEvent(new Event("input", { bubbles: true }));
    }, server.token);
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await page.locator("#setup-username").fill(personName("background_tab"));
    await page.locator("#setup-display-name").fill("Background tab");
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await page.getByRole("button", { name: "Create passkey" }).click();
    await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
    await page.locator(".auth-check").click();
    await page.getByRole("button", { name: "Open infraternal" }).click();
    await page.locator(".sh-root").waitFor();
    const terminal = page.locator(".sh-root .ui-window:has(.terminal-host)").first();
    if (!linkOnly) {
      // The shell opens on the Console list: the first "New terminal" row starts a shell on this server's own host.
      await page.getByRole("option", { name: "New terminal" }).first().click();
      await expect(terminal).toHaveAttribute("data-status", "live", { timeout: 30_000 });
      await terminal.locator(".terminal-host").click({ position: { x: 40, y: 40 } });
      await terminal.locator(".terminal-host textarea").focus();
    }
    // Let startup sampling, layout and the first prompt settle before sampling idle cost.
    await page.waitForTimeout(3000);

    const sample = async (label: string, duration = SAMPLE_MS, traceApp?: Page) => {
      const wireBefore = { ...wire };
      const cpuBefore = cpuTicks(server.pid);
      const taskBefore = await taskSeconds();
      const trace = await traceDuring(cdp, () => new Promise((done) => setTimeout(done, duration)), traceApp);
      const taskMs = (await taskSeconds() - taskBefore) * 1000;
      const cpuAfter = cpuTicks(server.pid);
      const seen = wireDelta(wire, wireBefore);
      console.log(`METRIC background_${label} sample_ms=${duration} renderer_main_tasks=${trace.tasks} timer_fires=${trace.timers} renderer_task_ms=${taskMs.toFixed(1)} browser_cpu_ms=${(cpuAfter.browser - cpuBefore.browser) * TICK_MS} server_cpu_ms=${(cpuAfter.server - cpuBefore.server) * TICK_MS} native_ping_in=${seen.nativePingIn} native_pong_out=${seen.nativePongOut} app_frames_in=${seen.appIn} app_frames_out=${seen.appOut} app_ping_in=${seen.appPingIn} app_ping_out=${seen.appPingOut}`);
      return { ...seen, nativeMicrotaskBursts: trace.nativeMicrotaskBursts };
    };

    /** Wake a frozen hidden page, type one key at once, and time the first frame, link proof and the key's echo. */
    const wake = async (label: string, extra = ""): Promise<void> => {
      await cdp.send("Page.setWebLifecycleState", { state: "active" });
      firstOutputAt = undefined;
      firstProofAt = undefined;
      welcomedAt = undefined;
      const startedAt = Date.now();
      const firstFrame = page.evaluate((needLive) => new Promise<number>((done) => {
        Object.defineProperty(document, "hidden", { configurable: true, get: () => false });
        Object.defineProperty(document, "visibilityState", { configurable: true, get: () => "visible" });
        const shownAt = performance.now();
        document.dispatchEvent(new Event("visibilitychange"));
        const step = (): void => {
          if (!needLive || document.querySelector('.sh-root .ui-window[data-status="live"] .terminal-host')) done(performance.now() - shownAt);
          else requestAnimationFrame(step);
        };
        requestAnimationFrame(step);
      }), !linkOnly);
      if (!linkOnly) await page.keyboard.type("x");
      const firstFrameMs = await firstFrame;
      await expect.poll(() => firstProofAt, { timeout: 30_000 }).toBeDefined();
      const proof = `link_proof_ms=${firstProofAt! - startedAt} reconnected=${welcomedAt !== undefined}`;
      if (linkOnly) {
        console.log(`METRIC background_return_${label} first_frame_ms=${firstFrameMs.toFixed(1)} ${proof} sockets_opened=${server.bridges.length}${extra}`);
        await page.waitForTimeout(1000);
        return;
      }
      await expect.poll(() => firstOutputAt, { timeout: 30_000 }).toBeDefined();
      console.log(`METRIC background_return_${label} first_live_frame_ms=${firstFrameMs.toFixed(1)} first_terminal_byte_ms=${firstOutputAt! - startedAt} ${proof} sockets_opened=${server.bridges.length}${extra}`);
      await page.keyboard.press("Backspace");
      await expect(terminal).toHaveAttribute("data-status", "live", { timeout: 30_000 });
      await page.waitForTimeout(500);
    };
    const hideAndFreeze = async (): Promise<void> => {
      await setVisibility(page, true);
      // Let the visibility notice cross the relay before the renderer stops.
      await page.waitForTimeout(1000);
      await cdp.send("Page.setWebLifecycleState", { state: "frozen" });
    };

    // A. Visible but idle: no client liveness probe, no page wakeup for liveness.
    const visible = await sample("visible_idle");
    if (strict) expect(visible.appPingOut).toBe(0);

    // B. Drive the hidden app state without freezing the page or throttling its APIs. This catches recurring
    // app work even when a browser would otherwise defer it during a real tab switch.
    await setVisibility(page, true);
    // sleep: Measure quiet after a fixed settle window so one-off visibility work cannot count as recurring work.
    await page.waitForTimeout(check === "idle" ? HIDDEN_SETTLE_MS : 1000);
    const beforeWork = await hiddenWork?.();
    if (hiddenWork && beforeWork) {
      const longestDue = Math.max(0, ...beforeWork.timers.map(({ due }) => due - beforeWork.now));
      if (strict && longestDue > HIDDEN_SAMPLE_MS) {
        // A disallowed timer outside our bounded window still fails by being armed.
        expect(hiddenActivity(beforeWork, beforeWork).armed).toEqual([]);
      }
      const hidden = await sample("hidden", Math.max(HIDDEN_SAMPLE_MS, Math.ceil(Math.min(longestDue, HIDDEN_SAMPLE_MS)) + 2000), page);
      const activity = {
        ...hiddenActivity(beforeWork, await hiddenWork()),
        nativeMicrotaskBursts: hidden.nativeMicrotaskBursts,
        relayFrames: hidden.appIn + hidden.appOut + hidden.nativePingIn + hidden.nativePongOut,
      };
      console.log(`METRIC background_hidden_app_work ${JSON.stringify(activity)}`);
      if (strict) expect(activity).toEqual({ ...QUIET_HIDDEN_WORK, nativeMicrotaskBursts: 0, relayFrames: 0 });
      return;
    }
    const hidden = await sample("hidden");
    if (strict) {
      expect(hidden.appPingOut).toBe(0);
      expect(hidden.appPingIn + hidden.nativePingIn).toBe(0);
    }
    await setVisibility(page, false);
    await page.waitForTimeout(1000);

    // C. Frozen hidden page, woken after each duration over a link that stayed up.
    for (const duration of hiddenDurations) {
      await hideAndFreeze();
      const before = { ...wire };
      const sockets = server.bridges.length;
      await page.waitForTimeout(duration);
      const frozen = wireDelta(wire, before);
      if (strict) expect(frozen.nativePingIn + frozen.appPingIn).toBe(0);
      await wake(`after_${duration}ms`, ` frozen_native_ping_in=${frozen.nativePingIn} frozen_app_frames_in=${frozen.appIn}`);
      if (strict) expect(server.bridges.length).toBe(sockets);
    }

    // D. The server restarted while the page was hidden: the browser socket is closed when it wakes.
    const marker = `return-${Date.now()}`;
    await hideAndFreeze();
    const resumedFrom = server.bridges.length;
    await server.restart();
    await wake("after_server_restart");
    if (!linkOnly) {
      await page.keyboard.type(`echo ${marker}-$((6*7))\n`);
      const output = (): string => server.bridges.slice(resumedFrom).flatMap((bridge) => [...bridge.output.values()]).join("");
      await expect.poll(output, { timeout: 30_000 }).toContain(`${marker}-42`);
      expect(output().split(`${marker}-42`).length - 1).toBe(1);
    }

    // E. Half-open link: the relay keeps the browser socket open while the server behind it restarts, so only the
    // return probe's deadline can tell the page its link is gone.
    await hideAndFreeze();
    server.retainBrowserRoutes();
    await server.restart();
    await wake("half_open_link");
  } finally {
    try { await context.close(); }
    finally { await server.dispose(); }
  }
}

// Needs a live terminal: the private path and a first roster anchor (#897); see known-red.ts.
test.fixme("a settled hidden tab has no recurring app work", { annotation: { type: "fixme", description: NO_FIRST_ANCHOR_YET } }, async ({ browser }) => {
  test.setTimeout(180_000);
  await exerciseBackgroundTab(browser, "idle");
});

// Needs a live terminal: the private path and a first roster anchor (#897); see known-red.ts.
test.fixme("a frozen background tab answers its first key promptly on return", { annotation: { type: "fixme", description: NO_FIRST_ANCHOR_YET } }, async ({ browser }) => {
  test.setTimeout(120_000 + hiddenDurations.reduce((sum, ms) => sum + ms + 30_000, 0));
  await exerciseBackgroundTab(browser, "resume");
});

/** The six J1795 regressions plus the other posted-task and microtask entry points. */
const hiddenCanaries = {
  timer: "armed",
  frame: "frameRequests",
  slow: "armed",
  observer: "observers",
  idle: "idle",
  channel: "messages",
  postMessage: "messages",
  microtask: "microtasks",
} as const;

for (const [variant, counter] of Object.entries(hiddenCanaries)) {
  test(`hidden work probe rejects ${variant}`, async ({ page }) => {
    const read = await watchHiddenWork(page);
    await page.goto("data:text/html,<title>hidden work probe</title>");
    await setVisibility(page, true);
    const before = await read();
    await page.evaluate((caseName) => {
      if (caseName === "timer") window.setInterval(() => { void document.hidden; }, 1000);
      if (caseName === "slow") {
        const probe = document.createElement("span");
        window.setInterval(() => { probe.textContent = String(Number(probe.textContent) + 1); }, 30_000);
      }
      if (caseName === "frame") {
        const draw = (): void => { requestAnimationFrame(draw); };
        requestAnimationFrame(draw);
      }
      if (caseName === "observer") {
        const probe = document.createElement("span");
        const observer = new MutationObserver(() => observer.disconnect());
        observer.observe(probe, { attributes: true });
        probe.setAttribute("data-j1795", "1");
      }
      if (caseName === "idle") requestIdleCallback(() => { void document.hidden; }, { timeout: 1000 });
      if (caseName === "channel") {
        const { port1, port2 } = new MessageChannel();
        let count = 0;
        port1.onmessage = () => {
          if (++count < 64) port2.postMessage(null);
          else { port1.close(); port2.close(); }
        };
        port2.postMessage(null);
      }
      if (caseName === "postMessage") window.postMessage(null, "*");
      if (caseName === "microtask") {
        let count = 0;
        const next = (): void => { if (++count < 64) queueMicrotask(next); };
        void Promise.resolve().then(next);
      }
    }, variant);
    const score = async () => hiddenActivity(before, await read());
    await expect.poll(async () => {
      const work = await score();
      if (counter === "armed") return work.armed.some(({ delay }) => delay === (variant === "slow" ? 30_000 : 1000));
      return (work[counter] ?? 0) >= (variant === "channel" || variant === "microtask" ? 64 : 1);
    }).toBe(true);
    const work = await score();
    expect(work).not.toEqual(QUIET_HIDDEN_WORK);
    console.log(`METRIC hidden_work_canary variant=${variant} result=rejected counter=${counter}`);
  });
}

test("hidden work probe rejects the former Inbox intervals", async ({ page }) => {
  const read = await watchHiddenWork(page);
  await page.goto("data:text/html,<title>Inbox interval probe</title>");
  await setVisibility(page, true);
  const before = await read();
  await page.evaluate(() => {
    window.setInterval(() => { void document.hidden; }, 15_000);
    window.setInterval(() => { void document.hidden; }, 60_000);
  });
  const activity = hiddenActivity(before, await read());
  expect(activity.armed.map(({ delay }) => delay)).toEqual([15_000, 60_000]);
  expect(activity).not.toEqual(QUIET_HIDDEN_WORK);
});

test("hidden work probe rejects a native async continuation loop", async ({ page }) => {
  await page.goto("data:text/html,<title>hidden async work probe</title>");
  await setVisibility(page, true);
  const cdp = await page.context().newCDPSession(page);
  const trace = await traceDuring(cdp, () => page.evaluate(async () => {
    for (let i = 0; i < 64; i++) await null;
  }), page);
  expect(trace.nativeMicrotaskBursts).toBeGreaterThan(0);
  console.log("METRIC hidden_work_canary variant=native-async result=rejected counter=nativeMicrotaskBursts");
});
