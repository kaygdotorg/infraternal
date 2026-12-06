// SPDX-License-Identifier: AGPL-3.0-only
/**
 * "Connect this browser" with the real unpacked extension on a real server (#580, J1879).
 *
 * Chromium loads the extension built for this server's own origin, a person signs in with a virtual passkey, opens
 * Settings → You → Browser Extension from the palette, and connects, disconnects and tries the obvious mistakes:
 *
 *   1. inside the admin window: Connect finishes with no tap;
 *   2. after the admin window closed: the server answers 428 and the page asks for the passkey in place, then connects;
 *   3. a refused tap: the row says so and nothing is linked;
 *   4. Disconnect returns to Connect this browser.
 *
 * Automation cannot press the toolbar button, so the unpacked copy under test gets, in its manifest, what a click grants:
 * the host permission and the registered content script. The worker, the bridge, the enrollment and the server are the
 * product's own. Needs the production server (`INFRATERNAL_BIN`), a built tracer, and a full Chromium (not the headless
 * shell, which cannot load extensions). `INFRATERNAL_EXTENSION_SIGNATURE_ASSETS` may name prebuilt signer assets.
 */
import { chromium, expect, test, type Page } from "playwright/test";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { personName, startRealServer } from "./server";
import { tracerEvidencePath } from "../test/evidence-path";
import { EXTENSION_CHANNEL } from "../../browser-extension/src/channel";

/** The repository's extension package. */
const PACKAGE = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../browser-extension");

/** Picks a free port; the extension is built for this origin before the server listens on it. */
async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((done) => probe.listen(0, "127.0.0.1", done));
  const { port } = probe.address() as { port: number };
  await new Promise<void>((done) => probe.close(() => done()));
  return port;
}

/** Builds the Chromium extension for one origin and adds what a toolbar click would grant. Returns its folder. */
function buildExtension(origin: string, into: string): string {
  const build = spawnSync("bun", ["run", "build.ts", origin, into], { cwd: PACKAGE, stdio: "inherit" });
  if (build.status !== 0) throw new Error("the extension did not build");
  const folder = join(into, "chromium");
  const path = join(folder, "manifest.json");
  const manifest = JSON.parse(readFileSync(path, "utf8")) as { optional_host_permissions: string[]; host_permissions?: string[]; content_scripts?: unknown[] };
  manifest.host_permissions = manifest.optional_host_permissions;
  manifest.content_scripts = [{ matches: manifest.optional_host_permissions, js: ["content.js"], run_at: "document_start" }];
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

/** The extension's own answer to `status`, asked through the same page bridge the product uses: the linked profile id, if any. */
async function extensionProfileId(page: Page): Promise<string | undefined> {
  return page.evaluate((channel) => new Promise<string | undefined>((resolve) => {
    const { port1, port2 } = new MessageChannel();
    port1.onmessage = ({ data }) => resolve(data?.result?.id);
    window.postMessage({ channel, request: { type: "status" } }, location.origin, [port2]);
  }), EXTENSION_CHANNEL);
}

/** The server's answer to "does this profile id exist for me": 200 linked, 404 not. */
async function serverStatus(page: Page, id: string): Promise<number> {
  return page.evaluate(async (profile) => (await fetch("/v1/mesh/browser-extension/status", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ id: profile }) })).status, id);
}

/** Opens Settings → You → Browser Extension from the palette and returns its window. */
async function openWindow(page: Page) {
  await page.keyboard.press("Control+Shift+K");
  await expect(page.locator("#palette")).toBeVisible({ timeout: 10_000 });
  await page.locator("#palette-input").fill("Browser Extension");
  await page.locator('#palette-results [data-action="canvas:settings:you.browser-extension"]').click();
  const window = page.locator('[data-window-id="s-you-browser-extension"]');
  await expect(window).toBeVisible({ timeout: 10_000 });
  // Opening a window flies the camera to it: wait until the window stops moving before anything is pressed.
  let last = "";
  await expect.poll(async () => {
    const now = JSON.stringify(await window.boundingBox());
    const still = now === last;
    last = now;
    return still;
  }, { timeout: 10_000, intervals: [150] }).toBe(true);
  return window;
}

test("Connect this browser with the real unpacked extension, inside and after the admin window", async () => {
  test.setTimeout(300_000);
  const scratch = mkdtempSync(join(tmpdir(), "x"));
  const port = await freePort();
  const origin = `https://localhost:${port}`;
  const extension = buildExtension(origin, join(scratch, "build"));
  const server = await startRealServer({ port, hostname: "localhost" });
  expect(server.origin).toBe(origin);
  const context = await chromium.launchPersistentContext(join(scratch, "profile"), {
    channel: "chromium", headless: true, ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 },
    args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`, "--ignore-certificate-errors"],
  });
  const evidence = tracerEvidencePath("extension-connect");
  try {
    const page = context.pages()[0] ?? await context.newPage();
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
    await page.locator(".cl-viewport").waitFor();

    const window = await openWindow(page);
    const connect = window.getByRole("button", { name: /Connect this browser/ });
    // The extension answers: the row offers Connect, not "Not found".
    await expect(connect).toBeVisible({ timeout: 15_000 });
    await page.screenshot({ path: join(evidence, "1-ready.png") });

    // 1. Inside the admin window (just signed in): no tap, straight to Connected.
    const before = newestTap(server.dataDir);
    await connect.click();
    await expect(window.getByText("Connected", { exact: true })).toBeVisible({ timeout: 20_000 });
    await expect(window.getByText(/Chrome, connected/)).toBeVisible();
    expect(newestTap(server.dataDir)).toBe(before);
    await page.screenshot({ path: join(evidence, "2-connected.png") });
    const linked = await extensionProfileId(page);
    expect(linked).toBeTruthy();
    expect(await serverStatus(page, linked!)).toBe(200);

    // 4. Disconnect returns to the first state.
    await window.getByRole("button", { name: /Disconnect this browser/ }).click();
    await expect(connect).toBeVisible({ timeout: 15_000 });
    // Disconnect forgets the profile on the server and in the extension.
    expect(await serverStatus(page, linked!)).toBe(404);
    expect(await extensionProfileId(page)).toBeUndefined();

    // 2. The admin window has closed: the server says 428, the page asks for the passkey in place, and the browser connects.
    closeAdminWindow(server.dataDir);
    const tapBefore = newestTap(server.dataDir);
    await connect.click();
    await expect(window.getByText("Connected", { exact: true })).toBeVisible({ timeout: 40_000 });
    expect(newestTap(server.dataDir)).toBeGreaterThan(tapBefore);
    await page.screenshot({ path: join(evidence, "3-connected-after-tap.png") });
    await window.getByRole("button", { name: /Disconnect this browser/ }).click();
    await expect(connect).toBeVisible({ timeout: 15_000 });

    // 3. The window has closed again and the tap is refused: the row says so and nothing is linked.
    closeAdminWindow(server.dataDir);
    await cdp.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
    await connect.click();
    await expect(window.getByText(/Passkey not confirmed/)).toBeVisible({ timeout: 30_000 });
    // Nothing was linked: the extension holds no profile id.
    expect(await extensionProfileId(page)).toBeUndefined();
    await page.screenshot({ path: join(evidence, "4-refused.png") });
  } finally {
    try { await context.close(); }
    finally { await server.dispose(); rmSync(scratch, { recursive: true, force: true }); }
  }
});
