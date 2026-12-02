/**
 * J1566 Firefox endpoint measurements with the installed Firefox and Mozilla WebDriver.
 * This records process CPU, switch-ins and WebSocket bytes without patching the page's timers.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { readFileSync, readdirSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { setTimeout as wait } from "node:timers/promises";
import { personName, startRealServer } from "./server";
import { openWireFront } from "./j1566-wire";

/** The states that the stock Firefox driver can reproduce. */
const scenes = ["blank", "idle-one", "idle-three", "hidden-three", "hidden-sixty", "idle-phone", "typing", "flood", "cargo", "blur"] as const;
/** One workload used by the Firefox endpoint sampler. */
type State = typeof scenes[number];
/** The requested states ordered for the first trial. */
const states = (process.env.BATTERY_STATES ?? "blank,idle-one,idle-three,hidden-three").split(",") as State[];
/** Length of an ordinary sample in milliseconds. */
const duration = Number(process.env.BATTERY_SECONDS ?? 600) * 1000;
/** Number of independent Firefox sessions per selected state. */
const trials = Number(process.env.BATTERY_TRIALS ?? 3);
/** Kernel CPU ticks per second on the host collecting process statistics. */
const ticks = Number(spawnSync("getconf", ["CLK_TCK"], { encoding: "utf8" }).stdout.trim());
/** Selector for a live console window backed by the fixture's shell. */
const terminal = '.cl[data-view="console"] .ui-window[data-status="live"]';
if (process.platform !== "linux" || !(ticks > 0) || !Number.isFinite(duration) || duration <= 0 ||
    !Number.isInteger(trials) || trials < 1 || states.some((state) => !scenes.includes(state))) {
  throw new Error("Invalid Firefox run parameters");
}

/** Capture cumulative CPU and scheduler slice counts for Firefox processes still in the session tree. */
function counters(root: number) {
  const processes = new Map<number, { name: string; parent: number; cpuTime: number }>();
  for (const name of readdirSync("/proc")) {
    const id = Number(name);
    if (!Number.isInteger(id)) continue;
    try {
      const stat = readFileSync("/proc/" + id + "/stat", "utf8");
      const close = stat.lastIndexOf(")");
      const fields = stat.slice(close + 2).split(" ");
      processes.set(id, { name: stat.slice(stat.indexOf("(") + 1, close), parent: Number(fields[1]),
        cpuTime: (Number(fields[11]) + Number(fields[12])) / ticks });
    } catch { /* Process disappeared during enumeration. */ }
  }
  const active = new Set([root]);
  for (let changed = true; changed;) {
    changed = false;
    for (const [id, p] of processes) {
      if (!active.has(id) && active.has(p.parent)) { active.add(id); changed = true; }
    }
  }
  return [...active].flatMap((id) => {
    const row = processes.get(id);
    if (!row) return [];
    const type = id === root ? "browser" : /Socket Process/i.test(row.name) ? "network" :
      /GPU Process/i.test(row.name) ? "gpu" : /Web Content|Isolated Web|Privileged Cont/i.test(row.name) ? "renderer" : row.name;
    const threads: Record<string, { name: string; slices: number }> = {};
    const taskRoot = "/proc/" + id + "/task";
    try {
      for (const tid of readdirSync(taskRoot)) {
        try {
          const slices = Number(readFileSync(taskRoot + "/" + tid + "/schedstat", "utf8").trim().split(/\s+/)[2]);
          const threadName = readFileSync(taskRoot + "/" + tid + "/comm", "utf8").trim();
          if (Number.isFinite(slices)) threads[tid] = { name: type === "renderer" && tid === String(id) ? "GeckoMain" : threadName, slices };
        } catch { /* Thread disappeared during enumeration. */ }
      }
    } catch { /* Process disappeared during enumeration. */ }
    let pssKiB: number | undefined;
    try {
      const match = readFileSync("/proc/" + id + "/smaps_rollup", "utf8").match(/^Pss:\s+(\d+) kB$/m);
      if (match) pssKiB = Number(match[1]);
    } catch { /* Linux can withhold proportional memory for a sandboxed process. */ }
    return [{ id, type, cpuTime: row.cpuTime, threads, pssKiB }];
  });
}

/** Wait until a DOM or driver condition is true. This helper only runs during setup. */
async function until<T>(check: () => Promise<T>, limit = 30_000): Promise<NonNullable<T>> {
  const end = performance.now() + limit;
  do {
    const value = await check();
    if (value) return value;
    await wait(100);
  } while (performance.now() < end);
  throw new Error("Firefox fixture did not reach its expected state");
}

/** Locate a loopback listener for this private WebDriver instance. */
async function port(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve, reject) => { probe.once("error", reject); probe.listen(0, "127.0.0.1", resolve); });
  const address = (probe.address() as AddressInfo).port;
  await new Promise<void>((resolve) => probe.close(() => resolve()));
  return address;
}

/** Stop an owned process once its session and tabs have been deleted. */
async function stop(child: ChildProcess): Promise<void> {
  if (!child.pid || child.exitCode !== null || child.signalCode !== null) return;
  const done = once(child, "exit");
  child.kill("SIGTERM");
  await done;
}

/** Drive one fresh product or baseline session, then snapshot the browser at both ends of the quiet window. */
async function run(state: State, trial: number): Promise<void> {
  const address = "http://127.0.0.1:" + await port();
  const driver = spawn(process.env.BATTERY_GECKODRIVER ?? "geckodriver", ["--host", "127.0.0.1", "--port", new URL(address).port],
    { stdio: "ignore" });
  const launch = Promise.race([once(driver, "spawn"), once(driver, "error").then(() => { throw new Error("Could not launch geckodriver"); })]);
  let path = "";
  let server: Awaited<ReturnType<typeof startRealServer>> | undefined;
  let wire: Awaited<ReturnType<typeof openWireFront>> | undefined;
  /** Keep WebDriver errors free of page content and setup capabilities. */
  const call = async (method: string, endpoint: string, body?: unknown) => {
    const response = await fetch(address + path + endpoint, { method,
      headers: { "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body),
      signal: AbortSignal.timeout(45_000) });
    const data = await response.json() as { value: any };
    if (!response.ok) throw new Error(method + " WebDriver returned " + response.status + " (" + data.value?.error + ")");
    return data.value;
  };
  const js = (script: string, ...args: unknown[]) => call("POST", "/execute/sync", { script, args });
  const element = async (css: string): Promise<string> =>
    await until(async () => {
      try { return String(Object.values(await call("POST", "/element", { using: "css selector", value: css }))[0]); }
      catch { return ""; }
    });
  const fill = async (css: string, text: string) => call("POST", "/element/" + await element(css) + "/value", { text });
  const click = async (css: string) => call("POST", "/element/" + await element(css) + "/click", {});
  /** Send a native keyboard chord without altering the product page. */
  const chord = async (...keys: string[]) => call("POST", "/actions", {
    actions: [{ type: "key", id: "battery-keyboard", actions: [
      ...keys.map((value) => ({ type: "keyDown", value })),
      ...keys.toReversed().map((value) => ({ type: "keyUp", value })),
    ] }],
  });
  /** Mark the visible control, then use a trusted driver click for the passkey gesture. */
  const press = async (label: string) => {
    await until(() => js(`
      const button = [...document.querySelectorAll("button")].find(node =>
        node.getBoundingClientRect().width && node.textContent.trim() === arguments[0]);
      if (button) button.setAttribute("data-battery-button", "");
      return !!button;
    `, label));
    await click("[data-battery-button]");
    await js('document.querySelectorAll("[data-battery-button]").forEach(node => node.removeAttribute("data-battery-button"))');
  };
  try {
    await launch;
    await until(async () => fetch(address + "/status").then((res) => res.ok).catch(() => false), 10_000);
    const session = await call("POST", "/session", { capabilities: { alwaysMatch: {
      browserName: "firefox", acceptInsecureCerts: true,
      "moz:firefoxOptions": { binary: process.env.BATTERY_FIREFOX ?? "/usr/bin/firefox" },
    } } });
    path = "/session/" + session.sessionId;
    await call("POST", "/window/rect", state === "idle-phone" ? { width: 393, height: 852 } : { width: 1440, height: 900 });
    if (state === "blank") {
      await call("POST", "/url", { url: "about:blank" });
    } else {
      server = await startRealServer({ latencyMs: 0, lean: true, address: "127.0.0.2", remoteListen: "127.0.0.1:0" });
      wire = await openWireFront(server.origin, server.backend);
      await call("POST", "/url", { url: server.origin + (state === "blur" ? "/?card=4" : "") });
      // Use the product's existing QA authenticator. Its credential exists only in this disposable tab.
      const software = readFileSync("../../scripts/real-device-qa-sw-authenticator.js", "utf8").replace("__SW_ORIGIN__", server.origin);
      await js(`
        const script = document.createElement("script");
        script.textContent = arguments[0]; document.documentElement.append(script); script.remove();
      `, "let batteryCredential; window.__swSave = async value => { batteryCredential = value; }; window.__swLoad = async () => batteryCredential;\n" + software);
      await fill("#setup-token", server.token);
      await press("Continue");
      await fill("#setup-username", personName("battery"));
      await fill("#setup-display-name", "Battery fixture");
      await press("Continue");
      await press("Create passkey");
      await until(() => js('return document.body.innerText.includes("Save your recovery key")'));
      await click(".auth-check");
      await press("Open infraternal");
      await until(() => js("return document.querySelectorAll(arguments[0]).length === 1", terminal));
      if (state.endsWith("-three") || state === "hidden-sixty") {
        for (const [direction, count] of [["right", 2], ["down", 3]] as const) {
          await js("window.dispatchEvent(new CustomEvent('tracer:canvas-action', { detail: { action: 'canvas:split:' + arguments[0], source: 'pointer' } }))", direction);
          await until(() => js("return document.querySelectorAll(arguments[0]).length === arguments[1]", terminal, count));
        }
      }
      await click(terminal + " .terminal-host");
      if (state === "idle-phone") {
        await js("document.activeElement.blur()");
        if (await js("return innerWidth >= 600 || document.activeElement.matches('.terminal-host textarea')")) {
          throw new Error("Firefox did not reach a small, unfocused viewport");
        }
      }
      if (state === "blur") {
        await chord("\uE009", "\uE008", "k");
        await until(() => js(`
          const node = document.querySelector("#palette");
          if (!node || !node.getBoundingClientRect().width) return false;
          return Number.parseFloat(getComputedStyle(node).backdropFilter.match(/blur\\(([\\d.]+)px\\)/)?.[1] || "0") > 0;
        `));
      }
    }
    const measuredTab = await call("GET", "/window");
    let coverTab: string | undefined;
    if (state === "hidden-three" || state === "hidden-sixty") {
      coverTab = (await call("POST", "/window/new", { type: "tab" })).handle;
      await call("POST", "/window", { handle: coverTab });
    }
    await wait(2000);
    const expected = coverTab ? "hidden" : "visible";
    // Firefox switches the active tab when WebDriver switches its browsing context. For hidden runs,
    // the cover tab checks that it is active. The product tab remains open in the same browser window.
    if (await js("return document.visibilityState") !== "visible") throw new Error("Firefox setup lost foreground");
    const before = counters(session.capabilities["moz:processID"]);
    const wireBefore = structuredClone(wire?.totals ?? {});
    const trafficBefore = structuredClone(wire?.traffic);
    const time = state === "hidden-sixty" && process.env.BATTERY_SECONDS === undefined ? 3_600_000 : duration;
    /** Drive the active workload while the clock and wire counters run. */
    const work = async () => {
      if (state === "typing") {
        const input = "# battery fixture typing line";
        const from = performance.now();
        for (let index = 0; index * 200 < time; index++) {
          const delay = from + index * 200 - performance.now();
          if (delay > 0) await wait(delay);
          await chord(input[index % (input.length + 1)] ?? "\uE007");
        }
      }
      if (state === "flood" || state === "cargo") {
        const command = state === "flood" ? "timeout " + Math.ceil(time / 1000 + 10) + " yes"
          : process.env.BATTERY_CARGO_COMMAND;
        if (!command) throw new Error("The cargo state needs a local build or replay");
        await fill(terminal + " .terminal-host textarea", command);
        await chord("\uE007");
      }
    };
    const started = performance.now();
    await Promise.all([wait(time), work()]);
    const elapsed = performance.now() - started;
    const after = counters(session.capabilities["moz:processID"]);
    const wireAfter = structuredClone(wire?.totals ?? {});
    const trafficAfter = structuredClone(wire?.traffic);
    if (state === "flood" || state === "cargo") await chord("\uE009", "c");
    if (await call("GET", "/window") !== (coverTab ?? measuredTab)) throw new Error("Firefox session changed its active tab");
    console.log(JSON.stringify({ state, trial, elapsed, browser: "Firefox " + session.capabilities.browserVersion,
      visibilityBefore: expected, visibilityAfter: expected, processBefore: before, processAfter: after,
      wireBefore, wireAfter, trafficBefore, trafficAfter, recording: { threads: {}, counts: {}, browserEvents: {} } }));
  } finally {
    try { if (path) await call("DELETE", ""); }
    finally {
      try { await stop(driver); }
      finally { try { await wire?.close(); } finally { await server?.dispose(); } }
    }
  }
}

/** Rotate state order. Print only counters or a sanitized failure label. */
for (let trial = 1; trial <= trials; trial++) {
  const offset = (trial - 1) % states.length;
  for (const state of [...states.slice(offset), ...states.slice(0, offset)]) {
    try { await run(state, trial); }
    catch (error) {
      console.log(JSON.stringify({ state, trial, failed: true, kind: error instanceof Error ? error.name : "UnknownError" }));
      process.exitCode = 1;
    }
  }
}
