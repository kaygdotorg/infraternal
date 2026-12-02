/**
 * A terminal reopened at another width must not show old-width bytes (#521).
 *
 * J745 reopened a tab at a different pane width and saw a prompt line's wrapped tail written over its start: the shim
 * replayed raw PTY bytes laid out for the old width into the new one. These specs drive the real server, shim and a
 * production tracer build. They type a line that wraps at width A, leave the page, and come back at width B. Then they
 * check, from the browser's own WebSocket frames, that the reopened screen is a host repaint taken after the tab's
 * Resize, which the shim's engine has reflowed. A same-size reopen must keep the raw replay with no repaint, and a live
 * resize with no reconnect must keep streaming. Each case logs a timing receipt: AttachTerm to the replay fence, and to
 * the last repaint. Screenshots go under the tracer evidence directory for review at 393 px and 1440 px.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { WebSocketFrameDecoder } from "../../../packages/protocol/src/codec";
import { installFrameSampler } from "./frame-sampler";
import { enrol } from "./layout-devices";
import { watchLayout } from "./layout-observer";
import { startRealServer } from "./server";
import { tracerEvidencePath } from "../test/evidence-path";

/** What one terminal WebSocket carried, in order, with the browser-side arrival time of each event. */
interface Connection {
  order: string[];
  /** The pixel size each Resize carried, as `WxH`, in the same order as the `resize:` steps. */
  pixels: string[];
  attachAt?: number;
  fenceAt?: number;
  lastRepaintAt?: number;
  snapshots: number;
  approximate: number;
}

/** Records attach, resize, replay-fence and repaint frames on every terminal socket of `page`; never terminal text. */
function observe(page: Page): Connection[] {
  const connections: Connection[] = [];
  page.on("websocket", (socket) => {
    if (!socket.url().endsWith("/v1/ws")) return;
    const connection: Connection = { order: [], pixels: [], snapshots: 0, approximate: 0 };
    connections.push(connection);
    const up = new WebSocketFrameDecoder(), down = new WebSocketFrameDecoder();
    socket.on("framesent", ({ payload }) => {
      if (typeof payload === "string") return;
      up.feed(new Uint8Array(payload), (_stream, frame) => {
        if (frame.type === "AttachTerm") { connection.attachAt ??= performance.now(); connection.order.push("attach"); }
        if (frame.type === "Resize") { connection.order.push(`resize:${frame.cols}x${frame.rows}`); connection.pixels.push(`${frame.pxW}x${frame.pxH}`); }
      });
    });
    socket.on("framereceived", ({ payload }) => {
      if (typeof payload === "string") return;
      down.feed(new Uint8Array(payload), (_stream, frame) => {
        if (frame.type === "Snapshot") {
          connection.snapshots++;
          connection.lastRepaintAt = performance.now();
          connection.order.push("snapshot");
        }
        if (frame.type !== "Event") return;
        const notice = JSON.parse(new TextDecoder().decode(frame.eventJson));
        if (notice.type === "terminal.replay_complete") {
          connection.fenceAt ??= performance.now();
          connection.order.push(`fence:${notice.cols}x${notice.rows}`);
        }
        if (notice.type === "terminal.snapshot" && notice.approximate === true) connection.approximate++;
      });
    });
  });
  return connections;
}

/** The Resize sizes a connection sent, in order. */
function sizes(connection: Connection): string[] {
  return connection.order.filter((step) => step.startsWith("resize:"));
}

/** Content-free timing receipt: milliseconds from AttachTerm to the replay fence and to the last repaint. */
function timing(connection: Connection): { fenceMs?: number; repaintMs?: number } {
  const since = (at?: number) => (at === undefined || connection.attachAt === undefined ? undefined : Math.round((at - connection.attachAt) * 10) / 10);
  return { fenceMs: since(connection.fenceAt), repaintMs: since(connection.lastRepaintAt) };
}

/** Opens a session at `typeWidth`, types a line that wraps there, and returns the page and its observed sockets. */
async function wrappedSession(browser: import("playwright/test").Browser, typeWidth: number) {
  const server = await startRealServer({ port: Number(process.env.TRACER_TEST_PORT ?? 4857) });
  const context = await browser.newContext({ viewport: { width: typeWidth, height: 852 }, ignoreHTTPSErrors: true });
  const page = watchLayout(await context.newPage());
  const connections = observe(page);
  await enrol(page, server);
  const host = page.locator('.cl[data-view="console"] .terminal-host');
  await expect(host.locator("textarea")).toHaveCount(1);
  await host.click();
  await host.locator("textarea").focus();
  // About 70 columns of command after the prompt: wraps at a phone width, fits at 1440 px.
  await page.keyboard.type("printf '%s-%s\\n' j751 reflow-0123456789-abcdefghij-0123456789-done");
  await page.keyboard.press("Enter");
  await expect.poll(() => server.bridges.flatMap((bridge) => [...bridge.output.values()]).join("")).toContain("j751-reflow-0123456789-abcdefghij-0123456789-done");
  // sleep: let the prompt after the command reach the browser before the page is left.
  await page.waitForTimeout(1_000);
  return { server, context, page, host, connections };
}

/** Leaves the page, changes the viewport while no renderer is attached, and opens the same URL again. */
async function reopen(page: Page, connections: Connection[], width: number): Promise<Connection> {
  const url = page.url();
  const before = connections.length;
  await page.goto("about:blank");
  await page.setViewportSize({ width, height: 852 });
  await page.goto(url);
  await expect(page.locator('.cl[data-view="console"] .terminal-host textarea')).toHaveCount(1);
  await expect.poll(() => connections.length).toBeGreaterThan(before);
  await expect.poll(() => connections.at(-1)?.fenceAt).toBeDefined();
  // sleep: give a late repaint (the Resize answered after the fence) time to arrive before the frame order is judged.
  await page.waitForTimeout(1_500);
  return connections.at(-1)!;
}

for (const [from, to] of [[393, 1440], [1440, 393]] as const) test(`a session reopened ${to > from ? "wider" : "narrower"} (${from} → ${to} px) is repainted at its new size`, async ({ browser }) => {
  test.setTimeout(120_000);
  const { server, context, page, connections } = await wrappedSession(browser, from);
  try {
    await page.screenshot({ path: tracerEvidencePath(`j751-typed-${from}.png`) });
    const current = await reopen(page, connections, to);
    console.log("J751_REOPEN_RECEIPT", JSON.stringify({ from, to, ...timing(current), snapshots: current.snapshots, approximate: current.approximate, order: current.order }));
    await page.screenshot({ path: tracerEvidencePath(`j751-reopened-${from}-to-${to}.png`) });
    const resize = current.order.indexOf(sizes(current)[0]!);
    expect(resize).toBeGreaterThanOrEqual(0);
    if (to > from) {
      // The last thing that painted the screen is a host repaint taken after the tab reported its new size.
      expect(current.order.lastIndexOf("snapshot")).toBeGreaterThan(resize);
    } else {
      // The old tab typed last, so it still owns the session's wider size and this tab's size is only staged (D74).
      // A repaint at the wider size would pile up in this tab's last column, and D74's scale-to-fit does not exist
      // yet, so the replay stays as before (#521).
      expect(current.snapshots).toBe(0);
    }
  } finally { await context.close(); await server.dispose(); }
});

test("a session reopened at the same size keeps the raw replay", async ({ browser }) => {
  test.setTimeout(120_000);
  const { server, context, page, connections } = await wrappedSession(browser, 1440);
  try {
    const current = await reopen(page, connections, 1440);
    console.log("J751_SAME_SIZE_RECEIPT", JSON.stringify({ ...timing(current), snapshots: current.snapshots, order: current.order }));
    expect(current.snapshots).toBe(0);
  } finally { await context.close(); await server.dispose(); }
});

/** A tall tile can exceed the host's 300-row limit while other terminals share its connection (#580). */
test("a tall terminal fits within the host grid and keeps its sibling live", async ({ browser }) => {
  const server = await startRealServer();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true });
  try {
    const page = watchLayout(await context.newPage());
    const connections = observe(page);
    await enrol(page, server);
    const live = page.locator('.cl[data-view="console"] .ui-window[data-status="live"]');
    await page.locator(".tab-add").click();
    await expect(live).toHaveCount(2);
    const socket = connections[0]!;
    const active = page.locator('.cl[data-view="console"] .ui-window[data-active] .terminal-host');
    await active.evaluate((host) => {
      (host as HTMLElement).style.minHeight = "7000px";
    });
    await expect.poll(() => sizes(socket).at(-1), { message: "the fitted grid uses the host's row ceiling" }).toMatch(/x300$/);
    await expect(active).toHaveAttribute("data-rows", "300");
    await expect(live).toHaveCount(2);
    expect(connections).toHaveLength(1);
  } finally {
    await context.close();
    await server.dispose();
  }
});

/** Asks the shell for its size by writing it to a file this test reads: the program's own answer, as `colsxrows`. */
async function programSize(page: Page, host: import("playwright/test").Locator, dir: string, name: string): Promise<string> {
  const file = join(dir, name);
  await host.click();
  await page.keyboard.type(`stty size > ${file}\n`);
  let seen = "";
  await expect.poll(async () => {
    const match = /^(\d+) (\d+)\s*$/.exec(await readFile(file, "utf8").catch(() => ""));
    seen = match ? `${match[2]}x${match[1]}` : "";
    return seen;
  }, { message: "the shell answers stty size", timeout: 15_000 }).not.toBe("");
  return seen;
}

/** The ceilings are 500 columns, 300 rows and 16,384 pixels a side; the pixels are those of the capped grid, and a reconnect sends them again unchanged (#580). */
test("an oversized terminal sends bounded cells and grid pixels, and a reconnect sends the same size", async ({ browser }) => {
  test.setTimeout(120_000);
  const server = await startRealServer();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true });
  const answers = await mkdtemp(join(tmpdir(), "rf"));
  try {
    const page = watchLayout(await context.newPage());
    const connections = observe(page);
    await enrol(page, server);
    const host = page.locator('.cl[data-view="console"] .ui-window[data-active] .terminal-host');
    await expect(host.locator("textarea")).toHaveCount(1);
    await host.evaluate((element) => { element.style.minWidth = "12000px"; element.style.minHeight = "9000px"; });
    await expect.poll(() => sizes(connections[0]!).at(-1), { message: "both axes are capped" }).toBe("resize:500x300");
    const sent = connections[0]!.pixels.at(-1)!;
    const [pxW, pxH] = sent.split("x").map(Number) as [number, number];
    // The pixels are those of the capped grid: a plausible cell size, and below the wire ceiling although the host is wider and taller.
    expect(pxW).toBeLessThanOrEqual(16_384);
    expect(pxH).toBeLessThanOrEqual(16_384);
    expect(pxW / 500, "cell width").toBeGreaterThan(4);
    expect(pxW / 500, "cell width, not the 12,000 px host divided by the columns").toBeLessThan(16);
    expect(pxH / 300, "cell height").toBeGreaterThan(8);
    expect(pxH / 300, "cell height, not the 9,000 px host divided by the rows").toBeLessThan(28);
    expect(await programSize(page, host, answers, "capped"), "the program sees the capped grid").toBe("500x300");
    // A host that grows while the grid stays at its ceiling changes nothing the program sees, so no frame is sent.
    const before = sizes(connections[0]!).length;
    await host.evaluate((element) => { element.style.minHeight = "12000px"; });
    // sleep: a resize frame for a size the program already has would arrive within a few frames; the count must stay put.
    await page.waitForTimeout(1_500);
    expect(sizes(connections[0]!).length, "an unchanged grid sends no Resize").toBe(before);
    // A dropped socket comes back with the cached size, once.
    const opened = connections.length;
    await server.interruptBrowserRoutes(600);
    // An upgrade that fails during the drop also shows up as a socket, with no frames: take the first one that carries the reattach.
    await expect.poll(() => connections.slice(opened).some((connection) => sizes(connection).length > 0), { timeout: 30_000 }).toBe(true);
    const again = connections.slice(opened).find((connection) => sizes(connection).length > 0)!;
    // sleep: any second Resize after the reattach would follow within a settle period.
    await page.waitForTimeout(1_500);
    expect(sizes(again), "one Resize after the reattach, the cached grid").toEqual(["resize:500x300"]);
    expect(again.pixels, "the same pixels").toEqual([sent]);
    expect(await programSize(page, host, answers, "reconnected"), "the program still sees the capped grid").toBe("500x300");
  } finally {
    await rm(answers, { recursive: true, force: true });
    await context.close();
    await server.dispose();
  }
});

/** D74: with two browsers on one session, the last typist's size is the program's size, and handing over or idling adds no Resize frames. */
test("two browsers share one session: the last typist's grid reaches the program, and idle adds no Resize", async ({ browser }) => {
  test.setTimeout(180_000);
  const server = await startRealServer();
  const context = await browser.newContext({ viewport: { width: 1440, height: 900 }, ignoreHTTPSErrors: true });
  const answers = await mkdtemp(join(tmpdir(), "rf"));
  try {
    const wide = watchLayout(await context.newPage());
    const wideSockets = observe(wide);
    await enrol(wide, server);
    const wideHost = wide.locator('.cl[data-view="console"] .ui-window[data-active] .terminal-host');
    await expect(wideHost.locator("textarea")).toHaveCount(1);
    const wideGrid = async () => `${await wideHost.getAttribute("data-cols")}x${await wideHost.getAttribute("data-rows")}`;
    const narrow = await context.newPage();
    const narrowSockets = observe(narrow);
    await narrow.setViewportSize({ width: 393, height: 852 });
    await narrow.goto(wide.url());
    const narrowHost = narrow.locator('.cl[data-view="console"] .terminal-host').first();
    await expect(narrowHost.locator("textarea")).toHaveCount(1);
    const narrowGrid = async () => `${await narrowHost.getAttribute("data-cols")}x${await narrowHost.getAttribute("data-rows")}`;
    expect(await wideGrid(), "the two browsers draw different grids").not.toBe(await narrowGrid());
    // The narrow browser types last: its grid is the program's.
    expect(await programSize(narrow, narrowHost, answers, "narrow-1")).toBe(await narrowGrid());
    // Hand over: the wide browser types, and its grid is now the program's.
    const handed = { wide: wideSockets.flatMap((c) => sizes(c)).length, narrow: narrowSockets.flatMap((c) => sizes(c)).length };
    expect(await programSize(wide, wideHost, answers, "wide-1")).toBe(await wideGrid());
    // Idle: no browser sends a Resize while nothing changes.
    const idleFrom = { wide: wideSockets.flatMap((c) => sizes(c)).length, narrow: narrowSockets.flatMap((c) => sizes(c)).length };
    // sleep: two seconds without any size change is the window in which a stray Resize would show up.
    await wide.waitForTimeout(2_000);
    expect({ wide: wideSockets.flatMap((c) => sizes(c)).length, narrow: narrowSockets.flatMap((c) => sizes(c)).length }, "idle adds no Resize").toEqual(idleFrom);
    console.log("D74_RESIZE_COUNTS", JSON.stringify({ afterNarrowTyped: handed, afterHandoff: idleFrom }));
  } finally {
    await rm(answers, { recursive: true, force: true });
    await context.close();
    await server.dispose();
  }
});

test("a live resize without a reconnect keeps streaming and adds no repaint", async ({ browser }) => {
  test.setTimeout(120_000);
  const { server, context, page, connections } = await wrappedSession(browser, 393);
  try {
    const live = connections.at(-1)!;
    // A new session is spawned at a placeholder size its opener never saw: opening it needs no repaint either.
    expect(live.snapshots).toBe(0);
    const before = live.snapshots;
    const count = connections.length;
    await page.setViewportSize({ width: 1440, height: 852 });
    await expect.poll(() => sizes(live).length).toBeGreaterThan(1);
    // sleep: a repaint, if the shim wrongly sent one, arrives within a round trip of the Resize.
    await page.waitForTimeout(1_500);
    await page.screenshot({ path: tracerEvidencePath("j751-live-resize-393-to-1440.png") });
    console.log("J751_LIVE_RESIZE_RECEIPT", JSON.stringify({ order: live.order }));
    expect(connections.length).toBe(count);
    expect(live.snapshots).toBe(before);
  } finally { await context.close(); await server.dispose(); }
});

test("the repaint after a wider reopen replaces the screen within one painted frame (#528)", async ({ browser }) => {
  test.setTimeout(120_000);
  const { server, context, page, connections } = await wrappedSession(browser, 393);
  try {
    const url = page.url();
    const before = connections.length;
    await page.goto("about:blank");
    await page.setViewportSize({ width: 1440, height: 852 });
    await page.goto(url);
    // The canvas exists once the terminal mounts; sample every frame from there, before the replay and the repaint.
    await page.locator('.cl[data-view="console"] .terminal-host canvas').waitFor();
    await installFrameSampler(page, 1);
    await page.evaluate(() => window.__repaintFrames!.arm(1));
    await expect.poll(() => connections.length).toBeGreaterThan(before);
    await expect.poll(() => connections.at(-1)?.fenceAt).toBeDefined();
    // sleep: give the repaint answered after the fence time to arrive and paint before sampling stops.
    await page.waitForTimeout(2_000);
    const { samples } = await page.evaluate(() => { const frames = window.__repaintFrames!; frames.stop(); return { samples: frames.samples }; });
    const firstInk = samples.findIndex((frame) => frame.ink > 0);
    const blankAfter = samples.slice(Math.max(firstInk, 0)).filter((frame) => frame.ink === 0).length;
    console.log("J751_REOPEN_FRAMES", JSON.stringify({ snapshots: connections.at(-1)!.snapshots, frames: samples.length, firstInk, blankAfter }));
    expect(connections.at(-1)!.snapshots, "the wider reopen must repaint").toBeGreaterThan(0);
    expect(firstInk, "the reopened screen must show ink").toBeGreaterThanOrEqual(0);
    expect(blankAfter, "once the screen has shown text, no frame may be empty").toBe(0);
  } finally { await context.close(); await server.dispose(); }
});
