/**
 * J1566 Chromium sweep against the existing production server and PTY fixture.
 * Copy this file to apps/tracer/real/j1566-battery.ts in a disposable checkout.
 * The report contains counters only. It never stores trace events or wire bodies.
 */
import { chromium, expect, type CDPSession, type Page } from "playwright/test";
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { createHash, generateKeyPairSync } from "node:crypto";
import { once } from "node:events";
import { promisify } from "node:util";
import { readFileSync, readdirSync } from "node:fs";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { loadavg, tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as wait } from "node:timers/promises";
import { personName, startRealServer } from "./server";
import { openWireFront, type TrafficTotals, type WireTotals } from "./j1566-wire";
import { remoteFixture } from "./j1566-remote";

/** Length of one ordinary sample, with a shorter override for diagnostics. */
const seconds = Number(process.env.BATTERY_SECONDS ?? 600);
/** Number of independent browser profiles to capture per state. */
const trials = Number(process.env.BATTERY_TRIALS ?? 3);
/** Supported terminal, idle, baseline, and lifecycle workloads. */
const scenes = ["blank", "hidden-three", "idle-one", "idle-three", "idle-phone", "typing", "flood", "cargo", "blur", "reference", "hidden-sixty", "frozen-three", "discarded-three", "three-tabs"];
/** The requested states in the order used for the first trial. */
const selected = process.env.BATTERY_STATES?.split(",") ?? scenes.slice(0, 9);
/** Selectors for attached console windows that can accept input. */
const windows = '.cl[data-view="console"] .ui-window[data-status="live"]';
/** The real terminal's input control used for active workloads. */
const terminal = ".terminal-host textarea";
/** Run the platform sampler without blocking timer or input delivery. */
const execute = promisify(execFile);
/** States that hold the measured tab in a background lifecycle state. */
const extended = new Set(["hidden-sixty", "frozen-three", "discarded-three"]);
/** States that require three live terminal windows in the measured tab. */
const splitStates = new Set(["idle-three", "hidden-three", ...extended]);

/** Provenance stays with each output file even when individual rows are copied. */
if (!Number.isFinite(seconds) || seconds <= 0 || !Number.isInteger(trials) || trials < 1 ||
    selected.some((scene) => !scenes.includes(scene))) {
  throw new Error("Invalid measurement duration, repeat count or state");
}

/** Open a real session with a new, in-memory passkey belonging to this fixture. */
async function openSession(page: Page, cdp: CDPSession, origin: string, token: string, person: string): Promise<void> {
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal",
    hasResidentKey: true, hasUserVerification: true, isUserVerified: true,
    automaticPresenceSimulation: true, hasPrf: true,
  } });
  await page.goto(origin);
  await page.locator("#setup-token").fill(token);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.locator("#setup-username").fill(person);
  await page.locator("#setup-display-name").fill("Battery fixture");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await expect(page.locator(windows)).toHaveCount(1, { timeout: 35_000 });
}

/** Keep only WebSocket payload lengths, including native frames when CDP exposes them. */
async function wireCounters(cdp: CDPSession): Promise<Record<string, { frames: number; payloadBytes: number; framingBytes: number }>> {
  const totals: Record<string, { frames: number; payloadBytes: number; framingBytes: number }> = {};
  await cdp.send("Network.enable");
  for (const event of ["Network.webSocketFrameSent", "Network.webSocketFrameReceived"] as const) {
    cdp.on(event, ({ response }) => {
      const sent = event === "Network.webSocketFrameSent";
      const key = (sent ? "sent" : "received") + ":" + response.opcode;
      const count = totals[key] ??= { frames: 0, payloadBytes: 0, framingBytes: 0 };
      const bytes = Buffer.byteLength(response.payloadData, response.opcode === 1 ? "utf8" : "base64");
      count.frames++;
      count.payloadBytes += bytes;
      count.framingBytes += 2 + (sent ? 4 : 0) + (bytes < 126 ? 0 : bytes < 65_536 ? 2 : 8);
    });
  }
  return totals;
}

/** Capture cumulative process CPU seconds and main-thread/worker switch-ins from /proc. */
async function processCounters(browserCdp: CDPSession) {
  const { processInfo } = await browserCdp.send("SystemInfo.getProcessInfo");
  return processInfo.map(({ type, id, cpuTime }) => {
    const threads: Record<string, { name: string; slices: number }> = {};
    let role = type;
    let rssKiB: number | undefined;
    let pssKiB: number | undefined;
    if (process.platform !== "linux") return { type, id, cpuTime, threads };
    const root = "/proc/" + id + "/task";
    try {
      if (readFileSync("/proc/" + id + "/cmdline", "utf8").split("\0")
        .includes("--utility-sub-type=network.mojom.NetworkService")) role = "network";
      for (const tid of readdirSync(root)) {
        try {
          const name = readFileSync(root + "/" + tid + "/comm", "utf8").trim();
          const slices = Number(readFileSync(root + "/" + tid + "/schedstat", "utf8").trim().split(/\s+/)[2]);
          if (Number.isFinite(slices)) threads[tid] = { name, slices };
        } catch { /* The thread can exit during enumeration. */ }
      }
    } catch { /* The process can exit during enumeration. */ }
    const memory = (file: string, field: string): number | undefined => {
      try {
        const contents = readFileSync("/proc/" + id + "/" + file, "utf8");
        const match = contents.match(new RegExp("^" + field + ":\\s+(\\d+) kB$", "m"));
        return match ? Number(match[1]) : undefined;
      } catch { return undefined; }
    };
    rssKiB = memory("status", "VmRSS");
    pssKiB = memory("smaps_rollup", "Pss");
    return { type: role, id, cpuTime, threads, rssKiB, pssKiB };
  });
}

/** Count named renderer events. Frame submission and presentation feedback are kept distinct. */
async function trace(cdp: CDPSession) {
  type Event = { name?: string; ph?: string; pid?: number; tid?: number; args?: { name?: string } };
  const threads = new Map<string, string>();
  const counts: Record<string, Record<string, number>> = {};
  const browserEvents: Record<string, number> = {};
  const watched = new Set(["RunTask", "ThreadControllerImpl::RunTask", "TimerFire", "FireAnimationFrame", "Paint", "DrawFrame", "SubmitCompositorFrame"]);
  const presentation = /FrameDisplayed|PresentationFeedback|FramePresented/;
  const collect = ({ value }: { value: Event[] }): void => {
    for (const event of value) {
      const { name, ph, pid, tid, args } = event;
      const thread = pid + ":" + tid;
      if (ph === "M" && name === "thread_name" && args?.name) threads.set(thread, args.name);
      if (!name || ph === "E" || ph === "M") continue;
      if (presentation.test(name)) browserEvents[name] = (browserEvents[name] ?? 0) + 1;
      if (!watched.has(name)) continue;
      const row = counts[thread] ??= {};
      row[name] = (row[name] ?? 0) + 1;
    }
  };
  cdp.on("Tracing.dataCollected", collect);
  await cdp.send("Tracing.start", { categories: "toplevel,devtools.timeline,viz,cc,disabled-by-default-display.framedisplayed", transferMode: "ReportEvents" });
  const started = performance.now();
  return async () => {
    const seconds = (performance.now() - started) / 1000;
    const stopped = new Promise<boolean>((done) => cdp.once("Tracing.tracingComplete", (event) => done(event.dataLossOccurred)));
    await cdp.send("Tracing.end");
    const dataLoss = await stopped;
    cdp.off("Tracing.dataCollected", collect);
    return { threads: Object.fromEntries(threads), counts, browserEvents, dataLoss, seconds };
  };
}

/** Trace several short windows so busy scenes do not overflow the DevTools buffer. */
async function traceWindows(cdp: CDPSession, duration: number) {
  const started = performance.now();
  const length = Math.min(12_000, duration / 5);
  const aggregate: Awaited<ReturnType<Awaited<ReturnType<typeof trace>>>> =
    { threads: {}, counts: {}, browserEvents: {}, dataLoss: false, seconds: 0 };
  for (const fraction of [0, 1 / 3, 2 / 3]) {
    const delay = started + duration * fraction - performance.now();
    if (delay > 0) await wait(delay);
    const finish = await trace(cdp);
    await wait(length);
    const row = await finish();
    if (row.dataLoss) continue;
    aggregate.seconds += row.seconds;
    Object.assign(aggregate.threads, row.threads);
    for (const [thread, values] of Object.entries(row.counts)) {
      const into = aggregate.counts[thread] ??= {};
      for (const [name, count] of Object.entries(values)) into[name] = (into[name] ?? 0) + count;
    }
    for (const [name, count] of Object.entries(row.browserEvents)) {
      aggregate.browserEvents[name] = (aggregate.browserEvents[name] ?? 0) + count;
    }
  }
  aggregate.dataLoss = aggregate.seconds === 0;
  return aggregate;
}

/** Sample macOS Power and idle wakeups for only this browser's process IDs. */
async function macPower(processes: Awaited<ReturnType<typeof processCounters>>, duration: number) {
  if (process.platform !== "darwin") return undefined;
  const args = ["-l", "2", "-s", "1", "-stats", "pid,power,cpu,idlew"];
  for (const process of processes) args.push("-pid", String(process.id));
  const started = performance.now();
  const samples = [];
  for (let offset = 0; offset + 25_000 < duration; offset += 30_000) {
    const delay = started + offset - performance.now();
    if (delay > 0) await wait(delay);
    let stdout: string;
    try { ({ stdout } = await execute("/usr/bin/top", args, { timeout: 22_000 })); }
    catch { continue; }
    const result = [];
    for (const line of stdout.split("IDLEW").at(-1)?.split("\n") ?? []) {
      const match = line.match(/^\s*(\d+)\s+([\d.]+)\s+([\d.]+)\s+(\d+)\s*$/);
      const process = match && processes.find(({ id }) => id === Number(match[1]));
      if (match && process) result.push({ role: process.type, power: Number(match[2]), cpu: Number(match[3]), idleWakeups: Number(match[4]) });
    }
    if (result.length) samples.push({ elapsed: performance.now() - started, processes: result });
  }
  return samples;
}

/** Snapshot the page heap without forcing a collection. */
async function heap(cdp: CDPSession): Promise<number> {
  const result = await cdp.send("Runtime.getHeapUsage");
  return result.usedSize;
}

/** Select real canvas states. Hidden runs use a separate foreground tab. */
async function prepare(page: Page, cdp: CDPSession, browserCdp: CDPSession, state: string, duration: number, discardUrl?: string): Promise<() => Promise<void>> {
  if (state === "blank" || state === "reference") return async () => {};
  if (splitStates.has(state)) {
    for (const direction of ["right", "down"]) {
      const existing = await page.locator(windows).count();
      await page.evaluate((dir) => window.dispatchEvent(new CustomEvent("tracer:canvas-action", {
        detail: { action: "canvas:split:" + dir, source: "pointer" },
      })), direction);
      await expect(page.locator(windows)).toHaveCount(existing + 1, { timeout: 25_000 });
    }
  }
  const term = page.locator(windows).last().locator(terminal);
  if (state !== "idle-phone") await term.focus();
  if (state === "hidden-three" || extended.has(state)) {
    const { targetInfo } = await cdp.send("Target.getTargetInfo");
    const foregroundCreated = page.context().waitForEvent("page");
    await browserCdp.send("Target.createTarget", {
      url: "about:blank", browserContextId: targetInfo.browserContextId, newWindow: false, background: false,
    });
    const foreground = await foregroundCreated;
    await foreground.bringToFront();
    await expect.poll(() => page.evaluate(() => document.visibilityState)).toBe("hidden");
    if (state === "discarded-three") {
      if (!discardUrl) throw new Error("Discard control page was unavailable");
      const url = page.url();
      await foreground.goto(discardUrl);
      const discarded = await foreground.evaluate(async (target) => {
        type Tab = { id?: number; url?: string; active: boolean; discarded: boolean };
        const tabs = (globalThis as unknown as { chrome: {
          tabs: { query: (options: {}) => Promise<Tab[]>; discard: (id: number) => Promise<Tab | undefined> };
        } }).chrome.tabs;
        const matching = (await tabs.query({})).filter((tab) => tab.url === target && !tab.active);
        if (matching.length !== 1 || matching[0]?.id === undefined) return false;
        return (await tabs.discard(matching[0].id))?.discarded === true;
      }, url);
      if (!discarded) throw new Error("Chrome did not discard the inactive fixture tab");
      await foreground.goto("about:blank");
    }
  }
  if (state === "three-tabs") {
    for (let index = 0; index < 2; index++) {
      const next = await page.context().newPage();
      await next.goto(page.url());
      await expect(next.locator(windows).first()).toBeVisible({ timeout: 25_000 });
    }
    await page.bringToFront();
  }
  if (state === "idle-phone") {
    await page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur());
    await expect.poll(() => page.evaluate(() => document.activeElement?.matches(".terminal-host textarea"))).toBe(false);
  }
  if (state === "blur") {
    await page.keyboard.press(process.platform === "darwin" ? "Meta+K" : "Control+Shift+K");
    await expect(page.getByRole("searchbox", { name: /Search hosts/ })).toBeVisible();
    const blurVisible = () => page.evaluate(() => [...document.querySelectorAll(".ui-glass-bed, #palette")].some((node) => {
      const style = getComputedStyle(node);
      const filter = style.getPropertyValue("backdrop-filter") || style.getPropertyValue("-webkit-backdrop-filter");
      return node.getBoundingClientRect().width > 0 && Number.parseFloat(filter.match(/blur\(([\d.]+)px\)/)?.[1] ?? "0") > 0;
    }));
    await expect.poll(blurVisible, { timeout: 8000 }).toBe(true);
  }
  if (state === "typing") return async () => {
    const started = performance.now();
    const input = "# battery fixture typing line";
    let index = 0;
    for (let at = 0; at < duration; at += 200) {
      const delay = started + at - performance.now();
      if (delay > 0) await wait(delay);
      const key = input[index % (input.length + 1)];
      await page.keyboard.press(key === undefined ? "Enter" : key === " " ? "Space" : key);
      index++;
    }
  };
  if (state === "flood" || state === "cargo") {
    const command = state === "flood" ? "timeout " + Math.ceil(duration / 1000 + 10) + " yes"
      : process.env.BATTERY_CARGO_COMMAND;
    if (!command) throw new Error("The cargo state needs a local build command with isolated source and target");
    return async () => {
      await page.keyboard.insertText(command);
      await page.keyboard.press("Enter");
    };
  }
  return async () => {};
}

/** Stop the owned Chrome process group before removing its private profile. */
async function stopChrome(child: ChildProcess): Promise<void> {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
  const stopped = once(child, "exit");
  try { process.kill(-child.pid, "SIGTERM"); }
  catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
  const time = new AbortController();
  try {
    await Promise.race([stopped, wait(8000, undefined, { signal: time.signal }).then(() => {
      try { process.kill(-child.pid!, "SIGKILL"); }
      catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
    })]);
    await stopped;
  } finally { time.abort(); }
}

/** Create a test-only extension page capable of discarding one tab in this disposable profile. */
async function discardControl(profile: string) {
  const directory = join(profile, "discard-control");
  await mkdir(directory);
  const { publicKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const key = publicKey.export({ type: "spki", format: "der" });
  const hex = createHash("sha256").update(key).digest("hex").slice(0, 32);
  const id = Array.from(hex, (ch) => String.fromCharCode(97 + Number.parseInt(ch, 16))).join("");
  await writeFile(join(directory, "manifest.json"), JSON.stringify({
    manifest_version: 3,
    name: "Battery fixture tab control",
    version: "1",
    key: key.toString("base64"),
    permissions: ["tabs"],
  }));
  await writeFile(join(directory, "discard.html"), "<!doctype html><title>Battery tab control</title>");
  return { directory, url: "chrome-extension://" + id + "/discard.html" };
}

/** Launch ordinary Chrome in its own profile. Playwright's default context would emulate focus on all pages. */
async function openChrome(needsDiscard: boolean) {
  const profile = await mkdtemp(join(tmpdir(), "battery-browser."));
  const discard = needsDiscard ? await discardControl(profile).catch(async (error: unknown) => {
    await rm(profile, { recursive: true, force: true });
    throw error;
  }) : undefined;
  const child = spawn(process.env.BATTERY_CHROMIUM ?? chromium.executablePath(), [
    "--user-data-dir=" + profile, "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
    "--ignore-certificate-errors", "--disable-background-networking", "--no-first-run",
    "--no-default-browser-check", "--use-mock-keychain", "--window-size=1440,900",
    ...(process.platform === "linux" ? ["--no-sandbox"] : []),
    ...(discard ? ["--disable-extensions-except=" + discard.directory, "--load-extension=" + discard.directory] : []),
    "about:blank",
  ], { detached: true, stdio: "ignore" });
  /** Close only the launched browser and this sample's profile. */
  async function close(): Promise<void> {
    try { await stopChrome(child); }
    finally { await rm(profile, { recursive: true, force: true }); }
  }
  try {
    await once(child, "spawn");
    for (let attempt = 0; attempt < 120; attempt++) {
      let port: string | undefined;
      try { port = readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n")[0]; }
      catch { /* Chrome writes its loopback port after the first window starts. */ }
      if (port && /^\d+$/.test(port)) {
        const browser = await chromium.connectOverCDP("http://127.0.0.1:" + port, { noDefaults: true });
        return { browser, close, discardUrl: discard?.url };
      }
      if (child.exitCode !== null) break;
      await wait(100);
    }
    throw new Error("Chrome did not start a private DevTools listener");
  } catch (error) {
    await close();
    throw error;
  }
}

/** Start a clean browser and local server per sample. Close both even after a failed state check. */
async function run(state: string, trial: number): Promise<void> {
  const ownedChrome = await openChrome(state === "discarded-three");
  const browser = ownedChrome.browser;
  let server: Awaited<ReturnType<typeof startRealServer>> | undefined;
  let wireFront: Awaited<ReturnType<typeof openWireFront>> | undefined;
  let remote: Awaited<ReturnType<typeof remoteFixture>> | undefined;
  try {
    const phone = state === "idle-phone";
    const context = browser.contexts()[0]!;
    const page = context.pages()[0] ?? await context.newPage();
    const cdp = await context.newCDPSession(page);
    await cdp.send("Emulation.setDeviceMetricsOverride", {
      width: phone ? 393 : 1440, height: phone ? 852 : 900,
      deviceScaleFactor: 1, mobile: phone,
    });
    if (phone) await cdp.send("Emulation.setTouchEmulationEnabled", { enabled: true });
    const browserCdp = await browser.newBrowserCDPSession();
    let wire: WireTotals = {};
    let traffic: TrafficTotals | undefined;
    if (state === "reference") {
      const reference = new URL(process.env.BATTERY_REFERENCE ?? "http://127.0.0.1:38166");
      if (reference.protocol !== "http:" || reference.hostname !== "127.0.0.1" || !reference.port) {
        throw new Error("Reference must be a local loopback HTTP service");
      }
      wire = await wireCounters(cdp);
      await page.goto(reference.href);
      await expect(page.locator(".xterm-helper-textarea")).toBeAttached();
      await page.locator(".xterm-helper-textarea").focus();
      await expect.poll(() => wire["received:2"]?.frames ?? 0).toBeGreaterThan(0);
    } else if (state !== "blank" && process.env.BATTERY_REMOTE_HOST) {
      remote = await remoteFixture(process.env.BATTERY_REMOTE_HOST);
      await openSession(page, cdp, remote.origin + (state === "blur" ? "/?card=4" : ""), remote.token, remote.person);
    } else if (state !== "blank") {
      server = await startRealServer({ latencyMs: 0, lean: true, address: "127.0.0.2", remoteListen: "127.0.0.1:0" });
      wireFront = await openWireFront(server.origin, server.backend);
      wire = wireFront.totals;
      traffic = wireFront.traffic;
      await openSession(page, cdp, server.origin + (state === "blur" ? "/?card=4" : ""), server.token, personName("battery"));
    }
    const version = (await browserCdp.send("Browser.getVersion")).product;
    const gpu = (await browserCdp.send("SystemInfo.getInfo")).gpu.auxAttributes?.glRenderer;
    const duration = state === "hidden-sixty" && process.env.BATTERY_SECONDS === undefined ? 3_600_000 : seconds * 1000;
    const resumeUrl = page.url();
    const workload = await prepare(page, cdp, browserCdp, state, duration, ownedChrome.discardUrl);
    // Allow the layout and old focus to settle before the sample.
    await wait(2000);
    const discarded = state === "discarded-three";
    const frozen = state === "frozen-three";
    const visibilityBefore = discarded ? "hidden" : await page.evaluate(() => document.visibilityState);
    if (process.env.BATTERY_SCREENSHOTS && state !== "blank" && state !== "reference" && !state.startsWith("hidden")) {
      await page.screenshot({ path: join(process.env.BATTERY_SCREENSHOTS, state + "-" + trial + ".png") });
    }
    const loadBefore = loadavg();
    const heapBefore = discarded ? undefined : await heap(cdp);
    const shortTrace = ["flood", "cargo", "typing", "hidden-sixty"].includes(state);
    const stopTrace = shortTrace ? undefined : await trace(browserCdp);
    const processBefore = await processCounters(browserCdp);
    const before = structuredClone(remote ? await remote.stats() : { wire, traffic });
    if (frozen) await cdp.send("Page.setWebLifecycleState", { state: "frozen" });
    const started = performance.now();
    const [, , power, sampled] = await Promise.all([
      wait(duration), workload(), macPower(processBefore, duration),
      shortTrace ? traceWindows(browserCdp, duration) : undefined,
    ]);
    const elapsed = performance.now() - started;
    const after = structuredClone(remote ? await remote.stats() : { wire, traffic });
    const processAfter = await processCounters(browserCdp);
    const recording = sampled ?? await stopTrace!();
    const heapAfter = discarded || frozen ? undefined : await heap(cdp);
    const visibilityAfter = discarded || frozen ? "hidden" : await page.evaluate(() => document.visibilityState);
    const expected = state === "hidden-three" || extended.has(state) ? "hidden" : "visible";
    if (visibilityBefore !== expected || visibilityAfter !== expected) throw new Error("Sample visibility changed");
    if (state === "flood" || state === "cargo") await page.keyboard.press("Control+c");
    let recovery: { liveMs?: number; wasDiscarded?: boolean; live?: boolean } | undefined;
    if (frozen || discarded) {
      const returning = performance.now();
      if (frozen) await cdp.send("Page.setWebLifecycleState", { state: "active" });
      await page.bringToFront();
      let returned = page;
      let wasDiscarded = false;
      if (discarded) {
        await expect.poll(async () => {
          returned = context.pages().find((candidate) => candidate.url() === resumeUrl && !candidate.isClosed()) ?? page;
          return returned.evaluate(() => Boolean((document as Document & { wasDiscarded?: boolean }).wasDiscarded)).catch(() => false);
        }, { timeout: 15_000 }).toBe(true);
        wasDiscarded = true;
      }
      const live = await returned.locator(windows).first().waitFor({ timeout: 30_000 }).then(() => true, () => false);
      recovery = { wasDiscarded, live, liveMs: live ? performance.now() - returning : undefined };
    }
    console.log(JSON.stringify({ state, trial, elapsed, browser: version, source: process.env.BATTERY_SOURCE_SHA, platform: process.platform, gpu, loadBefore, loadAfter: loadavg(),
      visibilityBefore, visibilityAfter, heapBefore, heapAfter, processBefore, processAfter,
      wireBefore: before.wire, wireAfter: after.wire, trafficBefore: before.traffic, trafficAfter: after.traffic,
      recording, power, recovery }));
  } finally {
    try { try { await browser.close(); } finally { await ownedChrome.close(); } }
    finally {
      try { await wireFront?.close(); }
      finally { try { await remote?.close(); } finally { await server?.dispose(); } }
    }
  }
}

/** Rotate order across trials so machine drift does not always affect the same states. */
for (let trial = 1; trial <= trials; trial++) {
  const offset = (trial - 1) % selected.length;
  for (const state of [...selected.slice(offset), ...selected.slice(0, offset)]) {
    try { await run(state, trial); }
    catch (error) {
      const position = error instanceof Error ? error.stack?.match(/j1566-battery\.ts:(\d+:\d+)/)?.[1] : undefined;
      console.log(JSON.stringify({ state, trial, failed: true, kind: error instanceof Error ? error.name : "UnknownError", position }));
      process.exitCode = 1;
    }
  }
}
