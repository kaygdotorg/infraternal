/**
 * Offline start-up (#769 F1): the app must open from the device and say what is wrong, never show a blank page while it
 * waits on a network that does not answer.
 *
 * The spec serves the production build from its own small server on localhost (a secure context, so the service worker
 * runs) and switches that server between three behaviours on one port:
 *
 * - **online:** serves the build, `/auth/status` says set up, `/auth/session` says signed out (so the app shows sign-in);
 * - **lie-fi:** accepts every connection and never answers a byte (hotel Wi-Fi, a dead tunnel);
 * - **down:** the port is closed, so every connection is refused at once.
 *
 * It can also pretend to be the next release (`release = 2`): the worker then carries another version, its list leaves
 * out one chunk (as if the next build no longer had it), and the page has another title. That is all a browser needs to
 * see an update, and it gives an "old" chunk only the earlier release's cache holds. `release = 3` is one more release
 * after that, with its own version and title. The server records every path it is asked for, so a test can check what
 * an update downloads.
 *
 * Each case is a cold start: a new tab in the same browser profile, after a first online visit installed the worker.
 * A tiny probe added before the page's own scripts records when the first card appears, measured from navigation
 * start, so the same spec can measure an older build (`TRACER_OFFLINE_DIST=<old dist>`), where it fails: the old
 * worker asked the network first and registered only after sign-in, so a lie-fi start shows no page at all.
 *
 * Everything binds 127.0.0.1 (network hygiene rule: nothing leaves the machine).
 */
import { expect, test, type BrowserContext, type Page } from "playwright/test";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createTcpServer, type Server, type Socket } from "node:net";
import { readFile } from "node:fs/promises";
import { extname, join, normalize, resolve } from "node:path";

/** The build to serve: the one the config's web server just made, or an older one for a before/after run. */
const dist = resolve(process.env.TRACER_OFFLINE_DIST ?? "dist");
/** This spec's own port, apart from the test double's. */
const port = Number(process.env.TRACER_OFFLINE_PORT ?? "4637");
/** The origin the tabs open. `localhost` counts as secure, so the service worker registers. */
const origin = `http://localhost:${port}`;

/** The shell version the pretend next release carries. */
const NEXT_VERSION = "0123456789abcdef";
/** The shell version of the release after that (`release = 3`). */
const THIRD_VERSION = "fedcba9876543210";

/** The first chunk of the build's list: the pretend next release leaves it out, so only the earlier cache holds it. */
async function droppedChunk(): Promise<string> {
  const { paths } = JSON.parse(await readFile(join(dist, "precache.json"), "utf8")) as { paths: string[] };
  const chunk = paths.find((path) => /^\/chunk-[A-Za-z0-9]{8}\.js$/.test(path));
  if (!chunk) throw new Error("the build lists no chunk");
  return chunk;
}

/** True for the content-hashed names an update must never download again (offline-shell-routes.ts `hashedName`). */
const hashed = (path: string): boolean => /^\/chunk-[A-Za-z0-9]{8}\.js$|^\/ghostty-vt-[A-Za-z0-9]{8}\.wasm$|\.[0-9a-f]{10}\.(?:js|css|woff2)$/.test(path);

/** The shell caches the page's origin holds, in the order they were made. */
const shellCaches = (page: Page): Promise<string[]> => page.evaluate(async () => (await caches.keys()).filter((name) => name.startsWith("infraternal-shell-")));

/** Content types for the files the build holds. */
const types: Record<string, string> = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".wasm": "application/wasm",
  ".json": "application/json", ".svg": "image/svg+xml", ".png": "image/png", ".ico": "image/x-icon", ".webmanifest": "application/manifest+json",
  ".md": "text/markdown; charset=utf-8", ".txt": "text/plain; charset=utf-8",
};

/** Which behaviour the server has now. */
type Mode = "online" | "lie-fi" | "down";

/** The switchable server. */
class ShellServer {
  /** 2 serves the build as if it were the next release, 3 as the one after; see the file comment. */
  release: 1 | 2 | 3 = 1;
  /** Every path asked for, in order. */
  readonly asked: string[] = [];
  private mode: Mode = "online";
  private tcp: Server | undefined;
  /** Every open connection, answered or held; all are destroyed when the mode changes or the test ends. */
  private readonly open = new Set<Socket>();
  private readonly http = createServer((request, response) => { void this.answer(request, response); });

  /** Opens the port in `mode`. */
  async start(mode: Mode): Promise<void> { await this.switch(mode); }

  /**
   * Changes behaviour: lie-fi and online share the open port; down closes it. Every open connection is dropped first:
   * the browser keeps connections alive between requests, and one opened while online would go on answering.
   */
  async switch(mode: Mode): Promise<void> {
    this.mode = mode;
    this.dropConnections();
    if (mode === "down") { await this.close(); return; }
    if (this.tcp) return;
    const tcp = createTcpServer((socket) => {
      this.open.add(socket);
      socket.on("close", () => this.open.delete(socket));
      // Lie-fi: keep the connection and never write a byte.
      if (this.mode !== "lie-fi") this.http.emit("connection", socket);
    });
    await new Promise<void>((done, fail) => { tcp.once("error", fail); tcp.listen(port, "127.0.0.1", () => done()); });
    this.tcp = tcp;
  }

  /** Closes the port and every connection on it. */
  async close(): Promise<void> {
    this.dropConnections();
    const tcp = this.tcp;
    this.tcp = undefined;
    if (tcp) await new Promise<void>((done) => tcp.close(() => done()));
  }

  /** Destroys every open connection, so the next request opens a new one and meets the current mode. */
  private dropConnections(): void {
    for (const socket of this.open) socket.destroy();
    this.open.clear();
  }

  /** Serves the build, a signed-out session and a set-up server. */
  private async answer(request: IncomingMessage, response: ServerResponse): Promise<void> {
    const path = decodeURIComponent(new URL(request.url ?? "/", origin).pathname);
    this.asked.push(path);
    if (path === "/auth/status") { response.writeHead(200, { "Content-Type": "application/json" }).end('{"setup_required":false}'); return; }
    if (path.startsWith("/auth/")) { response.writeHead(401, { "Content-Type": "application/json" }).end("{}"); return; }
    const last = path.slice(path.lastIndexOf("/") + 1);
    const file = path === "/" || !last.includes(".") ? "index.html" : path.endsWith("/") ? `${path}index.html` : path;
    const full = normalize(join(dist, file));
    if (!full.startsWith(dist)) { response.writeHead(404).end(); return; }
    try {
      let body: Buffer | string = await readFile(full);
      if (this.release !== 1 && file === "/offline.worker.js") {
        const version = this.release === 2 ? NEXT_VERSION : THIRD_VERSION;
        body = body.toString().replace(/"version":"[0-9a-f]{16}"/, `"version":"${version}"`).replace(`"${await droppedChunk()}",`, "");
      }
      if (this.release !== 1 && file === "index.html") body = body.toString().replace("<title>infraternal</title>", `<title>infraternal ${this.release === 2 ? "next" : "third"}</title>`);
      response.writeHead(200, { "Content-Type": types[extname(full)] ?? "application/octet-stream", "Cache-Control": "no-cache" }).end(body);
    } catch { response.writeHead(404).end(); }
  }
}

/** Records, from navigation start, when the start-up cards first appear; runs before the page's own scripts. */
function cardProbe(): void {
  const seen: Record<string, number> = {};
  (window as unknown as { __cards: Record<string, number> }).__cards = seen;
  const look = (): void => {
    for (const id of ["connecting-title", "unavailable-title", "signin-title"]) {
      if (seen[id] === undefined && document.getElementById(id)) seen[id] = performance.now();
    }
  };
  new MutationObserver(look).observe(document, { childList: true, subtree: true });
}

/** When the probe saw each card, in ms from navigation start. */
const cards = (page: Page): Promise<Record<string, number>> => page.evaluate(() => (window as unknown as { __cards?: Record<string, number> }).__cards ?? {});

/** First visit, online: shows sign-in and waits until the worker controls the page and holds the whole shell. */
async function installShell(context: BrowserContext): Promise<void> {
  const page = await context.newPage();
  await page.goto(origin);
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
  const list = await readFile(join(dist, "precache.json"), "utf8").catch(() => undefined);
  // A build from before #769 has no list and registers its worker only after sign-in: there is nothing to wait for.
  if (list === undefined) { await page.close(); return; }
  const listed = JSON.parse(list) as { paths: string[] };
  await expect.poll(() => page.evaluate(async () => {
    const names = (await caches.keys()).filter((name) => name.startsWith("infraternal-shell-"));
    if (names.length !== 1) return -1;
    return (await (await caches.open(names[0]!)).keys()).length;
  }), { timeout: 30_000, message: "the worker keeps every listed shell file" }).toBe(listed.paths.length);
  await page.close();
}

/** Opens a new tab (a cold start of the app in this profile) without waiting for the network. */
async function coldStart(context: BrowserContext): Promise<Page> {
  const page = await context.newPage();
  await page.addInitScript(cardProbe);
  await page.goto(origin, { waitUntil: "commit", timeout: 10_000 });
  return page;
}

/** The current test's server, made fresh for each test. */
let server: ShellServer;
test.beforeEach(async () => { server = new ShellServer(); await server.start("online"); });
test.afterEach(async () => { await server.close(); });

test("a lie-fi cold start shows Connecting at once, then says the server is not reachable, and opens when it answers", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    await server.switch("lie-fi");
    const page = await coldStart(context);
    await expect(page.getByRole("heading", { name: "Connecting" })).toBeVisible({ timeout: 2_000 });
    await expect(page.getByRole("heading", { name: "Connect to load your layout" })).toBeVisible({ timeout: 5_000 });
    await expect(page.getByText("Needs the server, which is not reachable. Your hosts keep working.")).toBeVisible();
    const seen = await cards(page);
    console.log(`offline-start lie-fi: connecting ${Math.round(seen["connecting-title"] ?? -1)} ms, unreachable ${Math.round(seen["unavailable-title"] ?? -1)} ms`);
    expect(seen["connecting-title"]).toBeLessThan(1_500);
    // The server comes back: "Try again" asks afresh and the app goes on to sign-in.
    await server.switch("online");
    await page.getByRole("button", { name: "Try again" }).click();
    await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible({ timeout: 10_000 });
  } finally { await context.close(); }
});

/**
 * Counts the page's live intervals and its animation frames; added before the page's own scripts. Lets a test prove a
 * still screen keeps no timer or animation running (zero idle timers rule).
 */
function timerProbe(): void {
  const live = new Set<number>();
  const setInterval = window.setInterval.bind(window);
  const clearInterval = window.clearInterval.bind(window);
  const requestAnimationFrame = window.requestAnimationFrame.bind(window);
  let frames = 0;
  const probed = window as unknown as Record<string, unknown>;
  probed.setInterval = (handler: TimerHandler, ms?: number, ...rest: unknown[]): number => { const id = setInterval(handler, ms, ...rest); live.add(id); return id; };
  probed.clearInterval = (id?: number): void => { if (id !== undefined) live.delete(id); clearInterval(id); };
  probed.requestAnimationFrame = (callback: FrameRequestCallback): number => requestAnimationFrame((time) => { frames++; callback(time); });
  probed.__timers = { live: () => live.size, frames: () => frames };
}

test("Try again in lie-fi leaves no interval or animation running once the offline card is back (J1885 X1)", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    await server.switch("lie-fi");
    const page = await context.newPage();
    await page.addInitScript(timerProbe);
    await page.goto(origin, { waitUntil: "commit", timeout: 10_000 });
    await expect(page.getByRole("heading", { name: "Connect to load your layout" })).toBeVisible({ timeout: 6_000 });
    type Timers = { __timers: { live(): number; frames(): number } };
    const live = (): Promise<number> => page.evaluate(() => (window as unknown as Timers).__timers.live());
    const framesIn2s = async (): Promise<number> => {
      const start = await page.evaluate(() => (window as unknown as Timers).__timers.frames());
      // sleep: the measurement window itself; a still card must draw no frames in it, so there is no event to wait for.
      await page.waitForTimeout(2_000);
      return (await page.evaluate(() => (window as unknown as Timers).__timers.frames())) - start;
    };
    // sleep: lets the card's own entry animation end, so the count measures only what keeps running afterwards.
    await page.waitForTimeout(500);
    const before = { live: await live(), frames: await framesIn2s() };
    for (let i = 0; i < 3; i++) {
      const button = page.getByRole("button", { name: "Try again" });
      const clicked = await button.elementHandle();
      await button.click();
      // The 3 s deadline puts a new offline card in place of the clicked one.
      await expect.poll(() => clicked!.evaluate((element) => element.isConnected), { timeout: 6_000 }).toBe(false);
      await expect(page.getByRole("button", { name: "Try again" })).toBeEnabled();
    }
    // sleep: lets the last card's entry animation end, as before the first count.
    await page.waitForTimeout(500);
    const after = { live: await live(), frames: await framesIn2s() };
    console.log(`offline-start retries: live intervals ${before.live} -> ${after.live}, frames per 2 s ${before.frames} -> ${after.frames}`);
    expect(after.live).toBe(0);
    expect(after.frames).toBeLessThanOrEqual(before.frames + 2);
  } finally { await context.close(); }
});

test("a cold start with the server down says the server is not reachable at once, from the cached shell", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    await server.switch("down");
    const page = await coldStart(context);
    await expect(page.getByText("Needs the server, which is not reachable. Your hosts keep working.")).toBeVisible({ timeout: 3_000 });
    const seen = await cards(page);
    console.log(`offline-start down: card ${Math.round(seen["unavailable-title"] ?? -1)} ms`);
    // A refused connection fails at once, so the start-up never needs its "Connecting" card.
    expect(seen["unavailable-title"]).toBeLessThan(1_500);
  } finally { await context.close(); }
});

test("a cold start with no network says it needs a connection, and opens by itself when the network returns", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 } });
  try {
    await installShell(context);
    await context.setOffline(true);
    const page = await coldStart(context);
    await expect(page.getByText("Needs a connection.")).toBeVisible({ timeout: 3_000 });
    const seen = await cards(page);
    console.log(`offline-start no-network: card ${Math.round(seen["unavailable-title"] ?? -1)} ms`);
    await context.setOffline(false);
    await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible({ timeout: 10_000 });
  } finally { await context.close(); }
});

test("online start-up shows no Connecting card when the server answers quickly", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    const page = await coldStart(context);
    await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible({ timeout: 5_000 });
    const seen = await cards(page);
    console.log(`offline-start online: sign-in ${Math.round(seen["signin-title"] ?? -1)} ms`);
    expect(seen["connecting-title"]).toBeUndefined();
  } finally { await context.close(); }
});

/** Lets the next release install and wait, asking for an update check so the wait is deterministic. */
async function nextReleaseWaiting(page: Page): Promise<void> {
  await expect.poll(() => page.evaluate(async () => {
    const registration = await navigator.serviceWorker.getRegistration();
    if (!registration?.waiting) await registration?.update().catch(() => undefined);
    return Boolean(registration?.waiting);
  }), { timeout: 30_000, message: "the next release installs and waits" }).toBe(true);
}

/** Waits until the take-over has ended: the active worker is activated and controls `page`, and nothing installs or waits. */
async function takeOverDone(page: Page): Promise<void> {
  await expect.poll(() => page.evaluate(async () => {
    const registration = await navigator.serviceWorker.getRegistration();
    const active = registration?.active;
    return Boolean(registration && !registration.waiting && !registration.installing && active?.state === "activated" && navigator.serviceWorker.controller?.scriptURL === active.scriptURL);
  }), { timeout: 10_000, message: "the new worker is active and controls the page" }).toBe(true);
}

test("a new release installs without downloading hashed files again, waits for other tabs, and cleans up on a cold start", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    const [a, b] = [await context.newPage(), await context.newPage()];
    await a.goto(origin); await b.goto(origin);
    const first = await shellCaches(a);
    server.release = 2;
    const askedBefore = server.asked.length;
    await nextReleaseWaiting(a);
    // T1: the hashed files were copied from the earlier cache, not downloaded again.
    expect(server.asked.slice(askedBefore).filter(hashed)).toEqual([]);
    // Another tab still runs the old release, so a reload keeps the old page.
    await a.reload(); await expect(a).toHaveTitle("infraternal");
    await b.close();
    // Now the reload is the only window: the new release takes over and answers it.
    await a.reload(); await expect(a).toHaveTitle("infraternal next");
    // The earlier cache stays while a window exists (that window could still run the old release).
    expect(await shellCaches(a)).toEqual([...first, `infraternal-shell-${NEXT_VERSION}`]);
    // A cold start (no window left) clears it. A just-closed tab can still count as a window for a moment, so a start
    // that still saw it is closed and tried again.
    await a.close();
    let left: string[] = [];
    for (let attempt = 0; attempt < 4; attempt++) {
      const c = await context.newPage(); await c.goto(origin);
      await expect.poll(() => shellCaches(c), { timeout: 3_000 }).toEqual([`infraternal-shell-${NEXT_VERSION}`]).catch(() => undefined);
      left = await shellCaches(c);
      await c.close();
      if (left.length === 1) break;
    }
    expect(left).toEqual([`infraternal-shell-${NEXT_VERSION}`]);
  } finally { await context.close(); }
});

test("J1875 R1: a tab that still runs the old release keeps its files, also offline, when a new tab takes the update", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    const a = await context.newPage();
    await a.goto(origin); await expect(a).toHaveTitle("infraternal");
    const first = await shellCaches(a);
    server.release = 2;
    await nextReleaseWaiting(a);
    // A navigation cannot tell this new tab from a reload, so the new release may take over here.
    const b = await context.newPage();
    await b.goto(origin); await expect(b).toHaveTitle("infraternal next");
    // Only check once the take-over has ended: the new worker is active and controls tab A, and nothing installs or
    // waits. Checked earlier, the old worker could still answer and hide the bug (J1885 X2).
    await takeOverDone(a);
    // Tab A still runs release 1: its cache stays, and a chunk only release 1 has still loads with the server down.
    expect(await shellCaches(a)).toEqual([...first, `infraternal-shell-${NEXT_VERSION}`]);
    await server.switch("down");
    const chunk = await droppedChunk();
    expect(await a.evaluate(async (path) => (await fetch(path)).status, chunk)).toBe(200);
  } finally { await context.close(); }
});

test("J1875 R2: with a stale shell cache left over, the take-over answers with the waiting release, not the stale one", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    const a = await context.newPage();
    await a.goto(origin); await expect(a).toHaveTitle("infraternal");
    // A left-over cache of an older release, made after the current one (Safari kept one past activate, J1864).
    await a.evaluate(async () => {
      const stale = await caches.open("infraternal-shell-aaaaaaaaaaaaaaaa");
      await stale.put("/", new Response("<!doctype html><title>infraternal stale</title>", { headers: { "Content-Type": "text/html" } }));
    });
    server.release = 2;
    await nextReleaseWaiting(a);
    await a.reload();
    await expect(a).toHaveTitle("infraternal next");
  } finally { await context.close(); }
});

test("with a window open, a take-over keeps only its own cache and the one before it", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    const a = await context.newPage();
    await a.goto(origin); await expect(a).toHaveTitle("infraternal");
    const first = await shellCaches(a);
    // The only tab is reloaded at each release, so each release takes over while a window of the app exists.
    for (const [release, title] of [[2, "infraternal next"], [3, "infraternal third"]] as const) {
      server.release = release;
      await nextReleaseWaiting(a);
      await a.reload(); await expect(a).toHaveTitle(title);
      await takeOverDone(a);
    }
    // Release 1's cache is gone; the third release's stays, and the second's only if a window existed at activate.
    const left = await shellCaches(a);
    expect(left).not.toContain(first[0]);
    expect(left).toContain(`infraternal-shell-${THIRD_VERSION}`);
  } finally { await context.close(); }
});

/** The cache the worker keeps terminal fonts in the first time they are fetched (offline.worker.ts, #1005). */
const FONT_CACHE = "infraternal-fonts";

/** The paths of `family`'s upright faces kept in the font cache, sorted. */
const keptFaces = (page: Page, family: string): Promise<string[]> => page.evaluate(async ([cache, id]) => {
  if (!await caches.has(cache!)) return [];
  const keys = await (await caches.open(cache!)).keys();
  return keys.map((request) => new URL(request.url).pathname).filter((path) => path.startsWith(`/fonts/${id}/roman`)).sort();
}, [FONT_CACHE, family]);

/** Font requests that failed and console errors that name a font file, from the moment this is called on `page`. */
function fontTrouble(page: Page): string[] {
  const seen: string[] = [];
  page.on("requestfailed", (request) => { if (request.url().includes("/fonts/")) seen.push(`failed ${new URL(request.url()).pathname}`); });
  page.on("console", (message) => { if (message.type() === "error" && /font/i.test(message.text())) seen.push(`console ${message.text()}`); });
  page.on("pageerror", (error) => { seen.push(`page error ${error.message}`); });
  return seen;
}

/** The document's state for `family`: how many faces of it were registered, and how many of those have loaded. */
const faceState = (page: Page, family: string): Promise<{ registered: number; loaded: number }> => page.evaluate((name) => {
  const faces = [...document.fonts].filter((face) => face.family.replace(/"/g, "") === name);
  return { registered: faces.length, loaded: faces.filter((face) => face.status === "loaded").length };
}, family);

/** A cold start of `/?font=<id>` (the font the page boots with, before sign-in) with font trouble recorded from the start. */
async function coldStartWithFont(context: BrowserContext, id: string): Promise<{ page: Page; trouble: string[] }> {
  const page = await context.newPage();
  const trouble = fontTrouble(page);
  await page.addInitScript(cardProbe);
  await page.goto(`${origin}/?font=${id}`, { waitUntil: "commit", timeout: 10_000 });
  return { page, trouble };
}

test("#1005: a terminal font the shell leaves out is kept the first time it is used, and draws offline after that", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    const { paths, fonts } = JSON.parse(await readFile(join(dist, "precache.json"), "utf8")) as { paths: string[]; fonts: string[] };
    expect(fonts).toContain("/fonts/hack/roman-400.latin.woff2");
    expect(paths).not.toContain("/fonts/hack/roman-400.latin.woff2");
    const online = await context.newPage();
    await online.goto(`${origin}/?font=hack`);
    await expect(online.getByRole("heading", { name: "Welcome back" })).toBeVisible();
    await expect.poll(() => keptFaces(online, "hack"), { timeout: 10_000, message: "the first fetch keeps the font" })
      .toEqual(["/fonts/hack/roman-400.latin.woff2", "/fonts/hack/roman-700.latin.woff2"]);
    await online.close();
    await context.setOffline(true);
    const { page, trouble } = await coldStartWithFont(context, "hack");
    await expect(page.getByText("Needs a connection.")).toBeVisible({ timeout: 3_000 });
    await expect.poll(() => faceState(page, "Hack"), { message: "the kept faces load offline" }).toEqual({ registered: 2, loaded: 2 });
    await test.info().attach("offline-kept-font", { body: await page.screenshot(), contentType: "image/png" });
    expect(trouble).toEqual([]);
  } finally { await context.close(); }
});

test("#1005: offline, a terminal font never used online is not fetched: the fallback draws, with no failed request or error", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    await context.setOffline(true);
    const { page, trouble } = await coldStartWithFont(context, "jetbrains-mono");
    await expect(page.getByText("Needs a connection.")).toBeVisible({ timeout: 3_000 });
    // The page chose the font (its stack leads with it) but registered no face, so the next fonts of the stack draw.
    expect(await page.evaluate(() => document.documentElement.style.getPropertyValue("--font-face"))).toContain('"JetBrains Mono"');
    expect(await faceState(page, "JetBrains Mono")).toEqual({ registered: 0, loaded: 0 });
    expect(await page.evaluate(() => performance.getEntriesByType("resource").filter((entry) => entry.name.includes("/fonts/jetbrains-mono/")).length)).toBe(0);
    await test.info().attach("offline-never-used-font", { body: await page.screenshot(), contentType: "image/png" });
    expect(trouble).toEqual([]);
    // Back online, the same page keeps its fallback (the terminal measured its cells from it); the next load fetches the font.
    await context.setOffline(false);
    await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible({ timeout: 10_000 });
    const next = await context.newPage();
    await next.goto(`${origin}/?font=jetbrains-mono`);
    await expect.poll(() => keptFaces(next, "jetbrains-mono"), { timeout: 10_000 }).toEqual(["/fonts/jetbrains-mono/roman.latin.woff2"]);
  } finally { await context.close(); }
});

test("#1005: a kept font is revalidated by the next release and still draws offline after it takes over", async ({ browser }) => {
  const context = await browser.newContext({ viewport: { width: 1280, height: 800 } });
  try {
    await installShell(context);
    const a = await context.newPage();
    await a.goto(`${origin}/?font=hack`);
    await expect.poll(() => keptFaces(a, "hack"), { timeout: 10_000 }).toHaveLength(2);
    server.release = 2;
    const before = server.asked.length;
    await nextReleaseWaiting(a);
    // Install asks for each kept font again (a revalidation), and only for the fonts kept on this device.
    const refetched = server.asked.slice(before).filter((path) => /^\/fonts\/[^/]+\/.+\.woff2$/.test(path) && !path.startsWith("/fonts/cascadia-code/") && !path.startsWith("/fonts/maple-mono-nf/"));
    expect(refetched.sort()).toEqual(["/fonts/hack/roman-400.latin.woff2", "/fonts/hack/roman-700.latin.woff2"]);
    await a.reload(); await expect(a).toHaveTitle("infraternal next");
    await takeOverDone(a);
    await a.close();
    await context.setOffline(true);
    const { page, trouble } = await coldStartWithFont(context, "hack");
    await expect(page.getByText("Needs a connection.")).toBeVisible({ timeout: 3_000 });
    await expect.poll(() => faceState(page, "Hack")).toEqual({ registered: 2, loaded: 2 });
    expect(trouble).toEqual([]);
  } finally { await context.close(); }
});
