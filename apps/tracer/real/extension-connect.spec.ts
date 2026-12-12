// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The browser extension end to end, the way a person meets it (#580, JEXT2): the real extension package in a real
 * Chromium against the real server, with a virtual passkey.
 *
 *   1. Signed in, with the extension installed but no server chosen: Settings → You → Browser Extension says Not found.
 *   2. The toolbar button opens the extension's setup page with this server's address filled in; Allow and open.
 *   3. The tab that was already open turns to "Connect this browser" by itself: no reload (the bug kayg hit on
 *      2026-12-08 was a page that only found the extension after a hard refresh). It was in the background while setup
 *      ran, so this is the "visible again" path; 3b then proves the "extension arrived" signal on a tab that stays in
 *      front, with no visibility change at all.
 *   4. Connect inside the admin window → Connected, with this browser's own name, and no passkey tap.
 *   5. A normal reload and a fresh navigation (both served by the offline worker) still say Connected.
 *   6. Paused shows Resume next to Disconnect; Resume works.
 *   7. Disconnect also gives back this server's access (#784): the page says Not found again, the page script and the
 *      choice are gone, and pairing again from the toolbar brings Connect back. After the admin window closed, the
 *      passkey is asked in place; a refused passkey says so and links nothing.
 *
 * What automation cannot do, and what stands in for it: the browser's own "Allow" prompt is browser chrome, not a
 * page, so the copy under test lists this server's origin under `host_permissions` (the state the person's Allow
 * leaves behind). A required grant cannot be removed, so Disconnect's removal of the access itself is proven by
 * real/extension-setup-prompt.spec.ts, which answers the real prompt on a display. Nothing else in the package changes: no content script is declared, so the page bridge only arrives
 * through the product's own setup and registration. The toolbar press is the browser's DevTools "trigger action"
 * command, which runs the same click handler a person's press does.
 *
 * Needs the production server (`INFRATERNAL_BIN`), a built tracer, and a full Chromium (the headless shell cannot load
 * extensions). `INFRATERNAL_EXTENSION_SIGNATURE_ASSETS` may name prebuilt signer assets. The run is recorded as video
 * into the evidence folder.
 */
import { chromium, expect, test, type BrowserContext, type Page } from "playwright/test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { WebSocket } from "ws";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { personName, startRealServer } from "./server";
import { tracerEvidencePath } from "../test/evidence-path";
import { EXTENSION_CHANNEL } from "../../browser-extension/src/channel";

/** How long the signed-in shell may take to appear. A loaded build host needs far more than a person's machine. */
const SHELL_MS = 180_000;
/** The repository's extension package. */
const PACKAGE = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../browser-extension");

/** Picks a free port for the server. */
/**
 * Wait for the shell after the setup card's last button (D26 amended 2026-12-12, #801). The new owner stays pending
 * until the server's roster genesis finishes, and meanwhile the card's button carries the setup line: busy with
 * "Finishing server setup…", or "Continue" when the browser wants a fresh press for the signer's passkey prompt. A
 * person presses "Continue", so the test does too, at most twice. It never presses "Finish setup": that shows only
 * after the quiet attempts gave up, which is a failure here. On a timeout the error names the card's line and button.
 */
async function openShellAfterSetup(page: Page): Promise<void> {
  const shell = page.locator(".sh-root");
  const button = page.locator("#setup-next");
  const deadline = Date.now() + SHELL_MS;
  let presses = 0;
  while (Date.now() < deadline) {
    if (await shell.isVisible()) return;
    const label = (await button.textContent().catch(() => null))?.trim();
    if (label === "Continue" && presses < 2 && await button.isEnabled().catch(() => false)) {
      console.log("setup line: pressing Continue");
      await button.click();
      presses += 1;
    }
    await page.waitForTimeout(250);
  }
  const line = await page.locator("#setup-line").textContent().catch(() => null);
  const label = await button.textContent().catch(() => null);
  throw new Error(`the shell did not open within ${SHELL_MS} ms of the setup's last step; setup line ${JSON.stringify(line)}, button ${JSON.stringify(label)}, Continue presses ${presses}`);
}

async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((done) => probe.listen(0, "127.0.0.1", done));
  const { port } = probe.address() as { port: number };
  await new Promise<void>((done) => probe.close(() => done()));
  return port;
}

/** Builds the one generic Chromium package and records the person's "Allow" for `origin`. Returns its folder. */
function buildExtension(origin: string, into: string): string {
  const build = spawnSync("bun", ["run", "build.ts", into], { cwd: PACKAGE, stdio: "inherit" });
  if (build.status !== 0) throw new Error("the extension did not build");
  const folder = join(into, "chromium");
  const path = join(folder, "manifest.json");
  const manifest = JSON.parse(readFileSync(path, "utf8")) as { host_permissions?: string[]; content_scripts?: unknown };
  if (manifest.content_scripts) throw new Error("the package must not declare a content script: setup registers it");
  manifest.host_permissions = [`${origin}/*`];
  writeFileSync(path, JSON.stringify(manifest, null, 2));
  return folder;
}

/** Makes every session look as if its last passkey tap was long ago: the admin window has closed. */
function closeAdminWindow(dataDir: string): void {
  const run = spawnSync("python3", ["-c", "import sqlite3,sys;c=sqlite3.connect(sys.argv[1],timeout=10);c.execute('UPDATE sessions SET fresh=1');c.commit()", join(dataDir, "infraternal.sqlite")]);
  if (run.status !== 0) throw new Error("could not close the admin window");
}

/** The newest passkey tap on any session, as a Unix time. */
function newestTap(dataDir: string): number {
  const run = spawnSync("python3", ["-c", "import sqlite3,sys;print(sqlite3.connect(sys.argv[1],timeout=10).execute('SELECT MAX(fresh) FROM sessions').fetchone()[0])", join(dataDir, "infraternal.sqlite")], { encoding: "utf8" });
  return Number(run.stdout.trim());
}

/** The extension's service worker now (it may have been restarted since the last look). */
async function extensionWorker(context: BrowserContext) {
  return context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
}

/** The extension's own answer to `status`, asked through the page bridge the product uses: the linked profile id. */
async function extensionStatus(page: Page): Promise<{ id?: string; paused?: boolean }> {
  return page.evaluate((channel) => new Promise<{ id?: string; paused?: boolean }>((resolve) => {
    const { port1, port2 } = new MessageChannel();
    // The bridge first says "bridged"; the worker's answer follows as "result".
    port1.onmessage = ({ data }) => { if (data?.type === "result") resolve(data.result ?? {}); };
    window.postMessage({ channel, request: { type: "status" } }, location.origin, [port2]);
  }), EXTENSION_CHANNEL);
}

/** Pauses the link through the bridge, as the product's pause does. */
async function pause(page: Page, id: string): Promise<void> {
  await page.evaluate(([channel, profile]) => new Promise<void>((resolve) => {
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = ({ data }) => { if (data?.type === "result") resolve(); };
    window.postMessage({ channel, request: { type: "pause", id: profile } }, location.origin, [port2]);
  }), [EXTENSION_CHANNEL, id] as const);
}

/** The server's answer to "does this profile id exist for me": 200 linked, 404 not. */
async function serverStatus(page: Page, id: string): Promise<number> {
  return page.evaluate(async (profile) => (await fetch("/v1/mesh/browser-extension/status", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id: profile }) })).status, id);
}

/** Opens Settings → You → Browser Extension by its shell address and returns the shell, whose page holds the rows. */
async function openWindow(page: Page) {
  await page.evaluate(() => { location.hash = "#/settings/you/browser-extension"; });
  const shell = page.locator(".sh-root");
  await expect(shell.getByText("This browser", { exact: true })).toBeVisible({ timeout: 45_000 });
  return shell;
}

/**
 * Presses the extension's toolbar button on `page`'s tab, the way a person's click does: the browser-level DevTools
 * command "trigger action" (needs `--enable-unsafe-extension-debugging`), sent over the browser's own DevTools
 * socket because a page session may not send it. Returns the page the press opened.
 */
async function pressToolbar(context: BrowserContext, profile: string, page: Page, extensionId: string): Promise<Page> {
  const opened = context.waitForEvent("page", { timeout: 15_000 });
  const [port] = readFileSync(join(profile, "DevToolsActivePort"), "utf8").split("\n");
  const { webSocketDebuggerUrl } = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json() as { webSocketDebuggerUrl: string };
  const socket = new WebSocket(webSocketDebuggerUrl);
  await new Promise((resolve, reject) => { socket.once("open", resolve); socket.once("error", reject); });
  let next = 0;
  const call = (method: string, params: object) => new Promise<{ result?: Record<string, unknown>; error?: { message: string } }>((resolve) => {
    const id = ++next;
    const reply = (raw: Buffer) => {
      const message = JSON.parse(String(raw)) as { id?: number };
      if (message.id === id) { socket.off("message", reply); resolve(message as never); }
    };
    socket.on("message", reply);
    socket.send(JSON.stringify({ id, method, params }));
  });
  try {
    const url = page.url();
    const targets = (await call("Target.getTargets", { filter: [{ type: "tab" }] })).result?.targetInfos as { type: string; url: string; targetId: string }[];
    const tab = targets.find((target) => target.type === "tab" && target.url === url);
    if (!tab) throw new Error(`no tab target for ${url}`);
    const pressed = await call("Extensions.triggerAction", { id: extensionId, targetId: tab.targetId });
    if (pressed.error) throw new Error(`the toolbar press failed: ${pressed.error.message}`);
  } finally { socket.close(); }
  return opened;
}

test("the extension end to end: setup, no-reload detection, connect, reload, pause, disconnect, passkey", async () => {
  test.setTimeout(900_000);
  const scratch = mkdtempSync(join(tmpdir(), "x"));
  // INFRATERNAL_EXT_E2E_PORT=443 (in a private network namespace) checks the default port, where the address has no
  // port but Chromium's grant names :443.
  const port = Number(process.env.INFRATERNAL_EXT_E2E_PORT) || await freePort();
  const origin = port === 443 ? "https://localhost" : `https://localhost:${port}`;
  const extension = buildExtension(origin, join(scratch, "build"));
  const server = await startRealServer({ port, hostname: "localhost" });
  expect(server.origin).toBe(origin);
  const evidence = tracerEvidencePath("extension-connect");
  const profile = join(scratch, "profile");
  const context = await chromium.launchPersistentContext(profile, {
    channel: "chromium", headless: true, ignoreHTTPSErrors: true, viewport: { width: 1280, height: 860 },
    recordVideo: { dir: evidence, size: { width: 1280, height: 860 } },
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, "--ignore-certificate-errors", "--enable-unsafe-extension-debugging", "--remote-debugging-port=0"],
  });
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
    const extensionId = new URL(worker.url()).host;
    // The worker's and the page's own errors go to the test log, so a refused step says why.
    worker.on("console", (message) => { if (message.type() === "error" || message.type() === "warning") console.log(`worker ${message.type()}: ${message.text()}`); });
    const page = context.pages()[0] ?? await context.newPage();
    // The page's own roster and setup lines go to the test log too, so a setup that never finishes says why.
    page.on("console", (message) => {
      const text = message.text();
      if (message.type() === "error" || message.type() === "warning" || /^ROSTER_/.test(text)) console.log(`page ${message.type()}: ${text}`);
    });
    page.on("pageerror", (error) => { console.log(`page error: ${error.message}`); });
    const version = await page.evaluate(() => navigator.userAgent.match(/Chrome\/([\d.]+)/)?.[1]);
    console.log(`Chromium ${version}, extension ${extensionId}`);
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
    await page.goto(server.origin);
    await page.locator("#setup-token").evaluate((element, token) => {
      (element as HTMLInputElement).value = token;
      element.dispatchEvent(new Event("input", { bubbles: true }));
    }, server.token);
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await page.locator("#setup-username").fill(personName("ext_connect"));
    await page.locator("#setup-display-name").fill("Extension connect");
    await page.getByRole("button", { name: "Continue", exact: true }).click();
    await page.getByRole("button", { name: "Create passkey" }).click();
    await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
    await page.locator(".auth-check").click();
    await page.getByRole("button", { name: "Open infraternal" }).click();
    await openShellAfterSetup(page);

    // 1. Installed, no server chosen: the page cannot see it.
    const window = await openWindow(page);
    await expect(window.getByText("Not found", { exact: true })).toBeVisible({ timeout: 45_000 });
    await expect(window.getByText(/Press its toolbar button on this page and allow this server/)).toBeVisible();
    await page.screenshot({ path: join(evidence, "1-not-found.png") });

    // 2. The toolbar opens setup with this server filled in; Allow and open.
    const setup = await pressToolbar(context, profile, page, extensionId);
    await setup.waitForLoadState();
    await expect(setup.locator("#server")).toHaveValue(origin);
    await setup.screenshot({ path: join(evidence, "2-setup.png") });
    await setup.getByRole("button", { name: "Allow and open" }).click();
    await setup.waitForURL(`${origin}/?browser-extension`, { timeout: 30_000, waitUntil: "commit" });

    // 3. The tab that was already open finds the extension by itself, with no reload.
    await page.bringToFront();
    const connect = window.getByRole("button", { name: /Connect this browser/ });
    await expect(connect).toBeVisible({ timeout: 45_000 });
    await page.screenshot({ path: join(evidence, "3-found-without-reload.png") });
    await setup.close();

    // 3b. The "extension arrived" signal on a tab that stays in front. Take the page script away and reload, so this
    // visible page has no bridge ("Not found"); then the worker puts the bridge into the open tab, exactly as
    // `ensureBridge` does when access is granted. The row must turn into Connect with no reload and no visibility
    // change: only the bridge's "present" message can have caused it.
    await extensionStatus(page); // wakes the worker through the bridge while it still exists
    let worker3 = await extensionWorker(context);
    const registered = await worker3.evaluate(async (id) => {
      const scripting = (globalThis as unknown as { chrome: { scripting: { getRegisteredContentScripts(f: object): Promise<{ id: string; matches: string[] }[]>; unregisterContentScripts(f: object): Promise<void> } } }).chrome.scripting;
      const [entry] = await scripting.getRegisteredContentScripts({ ids: [id] });
      await scripting.unregisterContentScripts({ ids: [id] });
      return entry!.matches;
    }, EXTENSION_CHANNEL);
    await page.reload();
    await page.locator(".sh-root").waitFor({ timeout: SHELL_MS });
    const front = await openWindow(page);
    await expect(front.getByText("Not found", { exact: true })).toBeVisible({ timeout: 45_000 });
    expect(await page.evaluate(() => {
      (window as unknown as { visibilityChanges: number }).visibilityChanges = 0;
      document.addEventListener("visibilitychange", () => { (window as unknown as { visibilityChanges: number }).visibilityChanges++; });
      return document.visibilityState;
    })).toBe("visible");
    worker3 = await extensionWorker(context);
    await worker3.evaluate(async ([id, matches]) => {
      const chrome = (globalThis as unknown as { chrome: {
        tabs: { query(q: object): Promise<{ id?: number }[]> };
        scripting: { executeScript(d: object): Promise<unknown>; registerContentScripts(s: object[]): Promise<void> };
      } }).chrome;
      for (const tab of await chrome.tabs.query({ url: matches })) {
        if (tab.id !== undefined) await chrome.scripting.executeScript({ target: { tabId: tab.id }, files: ["content.js"] });
      }
      await chrome.scripting.registerContentScripts([{ id, matches, js: ["content.js"], runAt: "document_start" }]);
    }, [EXTENSION_CHANNEL, registered] as const);
    await expect(front.getByRole("button", { name: /Connect this browser/ })).toBeVisible({ timeout: 45_000 });
    expect(await page.evaluate(() => (window as unknown as { visibilityChanges: number }).visibilityChanges)).toBe(0);

    // 4. Connect inside the admin window: no tap, Connected with this browser's name.
    const window4 = front;
    const tapBefore4 = newestTap(server.dataDir);
    const started = Date.now();
    await window4.getByRole("button", { name: /Connect this browser/ }).click();
    await expect(window4.getByText("Connecting", { exact: true })).toBeHidden({ timeout: 60_000 });
    console.log(`connect settled in ${Date.now() - started} ms`);
    await expect(window4.getByText("Connected", { exact: true })).toBeVisible({ timeout: 20_000 });
    await expect(window4.getByText(/^(Chromium|Chrome), connected/)).toBeVisible();
    // Inside the admin window the server asked for no passkey: no session's newest tap moved.
    expect(newestTap(server.dataDir)).toBe(tapBefore4);
    await page.screenshot({ path: join(evidence, "4-connected.png") });
    const linked = (await extensionStatus(page)).id;
    expect(linked).toBeTruthy();
    expect(await serverStatus(page, linked!)).toBe(200);

    // 5. A normal reload and a fresh navigation still show Connected, never an empty row next to Disconnect.
    await page.reload();
    await page.locator(".sh-root").waitFor({ timeout: SHELL_MS });
    let again = await openWindow(page);
    await expect(again.getByText("Connected", { exact: true })).toBeVisible({ timeout: 45_000 });
    await page.goto(`${origin}/`);
    await page.locator(".sh-root").waitFor({ timeout: SHELL_MS });
    again = await openWindow(page);
    await expect(again.getByText("Connected", { exact: true })).toBeVisible({ timeout: 45_000 });
    await page.screenshot({ path: join(evidence, "5-connected-after-reload.png") });

    // 6. Paused: Resume next to Disconnect, and Resume works.
    await pause(page, linked!);
    // A pause made elsewhere is read on the next load of the page.
    await page.reload();
    await page.locator(".sh-root").waitFor({ timeout: SHELL_MS });
    again = await openWindow(page);
    await expect(again.getByText("Paused", { exact: true })).toBeVisible({ timeout: 45_000 });
    await page.screenshot({ path: join(evidence, "6-paused.png") });
    await again.getByRole("button", { name: /Resume this browser/ }).click();
    await expect(again.getByText("Connected", { exact: true })).toBeVisible({ timeout: 45_000 });
    expect((await extensionStatus(page)).paused).toBe(false);

    // 7. Disconnect forgets the profile on the server and in the extension, and gives back this server's access: the
    // page script and the choice go, so this page no longer reaches the extension (#784).
    await again.getByRole("button", { name: /Disconnect this browser/ }).click();
    await expect(again.getByText("Not found", { exact: true })).toBeVisible({ timeout: 45_000 });
    expect(await serverStatus(page, linked!)).toBe(404);
    const left = await (await extensionWorker(context)).evaluate(async (id) => {
      const chrome = (globalThis as unknown as { chrome: {
        scripting: { getRegisteredContentScripts(f: object): Promise<unknown[]> };
        storage: { local: { get(key: string): Promise<Record<string, unknown>> } };
      } }).chrome;
      return { scripts: (await chrome.scripting.getRegisteredContentScripts({ ids: [id] })).length, chosen: (await chrome.storage.local.get("deployment")).deployment };
    }, EXTENSION_CHANNEL);
    expect(left).toEqual({ scripts: 0, chosen: undefined });
    await page.screenshot({ path: join(evidence, "7-disconnected.png") });

    // Pair again from the toolbar: setup suggests this server, and the page finds the extension with no reload.
    const resetup = await pressToolbar(context, profile, page, extensionId);
    await resetup.waitForLoadState();
    await expect(resetup.locator("#server")).toHaveValue(origin);
    await resetup.getByRole("button", { name: "Allow and open" }).click();
    await resetup.waitForURL(`${origin}/?browser-extension`, { timeout: 30_000, waitUntil: "commit" });
    await resetup.close();
    await page.bringToFront();
    const connectAgain = again.getByRole("button", { name: /Connect this browser/ });
    await expect(connectAgain).toBeVisible({ timeout: 45_000 });
    expect((await extensionStatus(page)).id).toBeUndefined();

    // After the admin window closed, the passkey is asked in place, then it connects.
    closeAdminWindow(server.dataDir);
    const tapBefore7 = newestTap(server.dataDir);
    await connectAgain.click();
    await expect(again.getByText("Connected", { exact: true })).toBeVisible({ timeout: 40_000 });
    // This time the passkey was asked in place, and the tap was recorded.
    expect(newestTap(server.dataDir)).toBeGreaterThan(tapBefore7);
    await again.getByRole("button", { name: /Disconnect this browser/ }).click();
    await expect(again.getByText("Not found", { exact: true })).toBeVisible({ timeout: 45_000 });
    const third = await pressToolbar(context, profile, page, extensionId);
    await third.waitForLoadState();
    await third.getByRole("button", { name: "Allow and open" }).click();
    await third.waitForURL(`${origin}/?browser-extension`, { timeout: 30_000, waitUntil: "commit" });
    await third.close();
    await page.bringToFront();
    await expect(connectAgain).toBeVisible({ timeout: 45_000 });

    // A refused passkey says so, and nothing is linked.
    closeAdminWindow(server.dataDir);
    await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
    await connectAgain.click();
    await expect(again.getByText("Passkey not confirmed. Try again.")).toBeVisible({ timeout: 30_000 });
    expect((await extensionStatus(page)).id).toBeUndefined();
    await page.screenshot({ path: join(evidence, "8-passkey-refused.png") });
  } finally {
    try { await context.close(); }
    finally { await server.dispose(); rmSync(scratch, { recursive: true, force: true }); }
  }
});
