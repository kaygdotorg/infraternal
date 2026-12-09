// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's host access through the browser's own prompt, with real servers (#784).
 *
 * The package installs with no host access, and the setup page asks for one server at a time. This spec presses
 * **Allow and open** and answers Chromium's prompt with the keyboard, so it needs a display (`DISPLAY`, for example
 * under `xvfb-run`), `xdotool`, and ImageMagick's `import` to capture the screen with the prompt on it. Without any of
 * them it skips: headless Chromium keeps the prompt open and unanswerable. The steps:
 *
 *   1. a refused prompt changes nothing: no access, no page script, no chosen server;
 *   2. allowing server A grants exactly A's origin and port, and only A's page reaches the extension;
 *   3. changing to server B asks again for B; once allowed, A's access is gone, and A's page that stayed open is cut
 *      off at once;
 *   4. the product's Disconnect, sent from B's page, gives B's access back: nothing is granted, registered or chosen,
 *      and no page reaches the extension.
 *
 * Needs the production server (`INFRATERNAL_BIN`) and a built tracer.
 */
import { chromium, expect, test, type Page, type Worker } from "playwright/test";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { startRealServer } from "./server";
import { tracerEvidencePath } from "../test/evidence-path";
import { EXTENSION_CHANNEL } from "../../browser-extension/src/channel";

/** The repository's extension package. */
const PACKAGE = resolve(fileURLToPath(new URL(".", import.meta.url)), "../../browser-extension");

/** Whether this machine can show, answer and capture the browser's own prompt: a display, xdotool and ImageMagick. */
const canPrompt = Boolean(process.env.DISPLAY) && spawnSync("xdotool", ["version"]).status === 0 &&
  spawnSync("import", ["-version"]).status === 0;

/** Press keys on the focused browser window: the prompt takes focus when it opens. */
function keys(...names: string[]): void {
  const run = spawnSync("xdotool", ["key", "--delay", "120", ...names]);
  if (run.status !== 0) throw new Error("xdotool could not press keys");
}

/** Capture the whole display, browser chrome and prompt included. */
function screen(path: string): void {
  if (spawnSync("import", ["-window", "root", path]).status !== 0) throw new Error("could not capture the display");
}

/** What the browser holds for the extension: its host access, its page script's matches and the chosen server. */
async function held(worker: Worker): Promise<{ origins: string[]; scripts: string[]; chosen: unknown }> {
  return worker.evaluate(async () => {
    const api = (globalThis as unknown as { chrome: {
      permissions: { getAll(): Promise<{ origins?: string[] }> };
      scripting: { getRegisteredContentScripts(): Promise<{ matches?: string[] }[]> };
      storage: { local: { get(key: string): Promise<Record<string, unknown>> } };
    } }).chrome;
    const [all, scripts, stored] = await Promise.all([
      api.permissions.getAll(), api.scripting.getRegisteredContentScripts(), api.storage.local.get("deployment"),
    ]);
    return { origins: (all.origins ?? []).slice().sort(), scripts: scripts.flatMap((script) => script.matches ?? []), chosen: stored.deployment };
  });
}

/** Sends one request through the page bridge the product uses; resolves the worker's answer, or "none" after 1.5 s. */
async function ask(page: Page, request: object): Promise<string> {
  return page.evaluate(([channel, body]) => new Promise<string>((done) => {
    const { port1, port2 } = new MessageChannel();
    // A page without the bridge never answers; the bridge says "bridged" first and the worker's answer follows.
    const timer = setTimeout(() => done("none"), 1500);
    port1.onmessage = ({ data }) => { if (data?.type !== "bridged") { clearTimeout(timer); done(String(data?.type)); } };
    window.postMessage({ channel, request: body }, location.origin, [port2]);
  }), [EXTENSION_CHANNEL, request] as const);
}

/** Whether a page reaches the extension worker: a `status` request gets a result. */
async function reaches(page: Page): Promise<boolean> {
  return await ask(page, { type: "status" }) === "result";
}

/** Load a server's page fresh, so the page script registration of this moment decides whether it is bridged. */
async function visit(page: Page, origin: string): Promise<Page> {
  await page.goto(origin);
  await page.waitForLoadState("domcontentloaded");
  return page;
}

/** Opens the setup page in a new tab with `origin` filled in, as the toolbar button does on that server's tab. */
async function openSetup(page: Page, extensionId: string, origin: string): Promise<Page> {
  await page.goto(`chrome-extension://${extensionId}/setup.html#${encodeURIComponent(origin)}`);
  await expect(page.locator("#server")).toHaveValue(origin);
  return page;
}

test("refuse, allow, change server and Disconnect, through the browser's own prompt", async () => {
  test.skip(!canPrompt, "needs a display, xdotool and ImageMagick's import to answer and capture the browser's prompt (run under xvfb-run)");
  test.setTimeout(240_000);
  const scratch = mkdtempSync(join(tmpdir(), "x"));
  const build = spawnSync("bun", ["run", "build.ts", join(scratch, "build")], { cwd: PACKAGE, stdio: "inherit" });
  if (build.status !== 0) throw new Error("the extension did not build");
  const extension = join(scratch, "build", "chromium");
  // Two real servers stand in for the person's server before and after a change: the extension sees two origins.
  const first = await startRealServer({ hostname: "localhost" });
  const moved = await startRealServer({ hostname: "moved.localhost" });
  const context = await chromium.launchPersistentContext(join(scratch, "profile"), {
    channel: "chromium", headless: false, ignoreHTTPSErrors: true, viewport: { width: 1180, height: 720 },
    args: [
      `--disable-extensions-except=${extension}`, `--load-extension=${extension}`, "--ignore-certificate-errors",
      "--window-position=0,0", "--window-size=1280,860",
    ],
  });
  const evidence = tracerEvidencePath("extension-setup-prompt");
  // The display captures write here directly, so the folder must exist before the first one.
  mkdirSync(evidence, { recursive: true });
  const timings: Record<string, number> = {};
  try {
    const worker = context.serviceWorkers()[0] ?? await context.waitForEvent("serviceworker");
    const extensionId = new URL(worker.url()).host;
    const a = new URL(first.origin);
    const b = new URL(moved.origin);
    const grantA = `https://${a.hostname}:${a.port}/*`;
    const grantB = `https://${b.hostname}:${b.port}/*`;
    const nothing = { origins: [], scripts: [], chosen: undefined };

    // Nothing is granted at install.
    expect(await held(worker)).toEqual(nothing);

    // 1. Refuse the prompt: nothing changes, and the setup page says so.
    const setup = await openSetup(context.pages()[0] ?? await context.newPage(), extensionId, first.origin);
    await setup.getByRole("button", { name: "Allow and open" }).click();
    // sleep: the prompt is drawn by the browser, outside any page, so there is no element or event to wait on.
    await setup.waitForTimeout(1000);
    screen(join(evidence, "1-prompt-first.png"));
    keys("Return"); // the prompt's default button is Deny
    await expect(setup.locator("#status")).toHaveText(`Not allowed. infraternal cannot see ${first.origin} until you allow it. Nothing changed.`);
    expect(await held(worker)).toEqual(nothing);
    await setup.screenshot({ path: join(evidence, "2-refused.png") });

    // 2. Allow it: exactly A's origin and port; the setup tab opens A, which reaches the extension; B's page does not.
    await setup.getByRole("button", { name: "Allow and open" }).click();
    // sleep: the browser's prompt has no DOM; give it time to draw before the capture and the key presses.
    await setup.waitForTimeout(1000);
    screen(join(evidence, "3-prompt-allow-first.png"));
    const allowedA = Date.now();
    keys("Tab", "Return");
    await setup.waitForURL(`${first.origin}/?browser-extension`, { timeout: 30_000, waitUntil: "commit" });
    timings.allowToOpenedMs = Date.now() - allowedA;
    expect(await held(worker)).toEqual({ origins: [grantA], scripts: [grantA], chosen: first.origin });
    const pageA = await visit(setup, first.origin);
    const pageB = await visit(await context.newPage(), moved.origin);
    expect(await reaches(pageA)).toBe(true);
    expect(await reaches(pageB)).toBe(false);
    await pageA.screenshot({ path: join(evidence, "4-first-server-page.png") });

    // 3. Change to B: a new prompt for B; once allowed, A's access is gone and A's open page is cut off.
    const change = await openSetup(await context.newPage(), extensionId, moved.origin);
    await change.getByRole("button", { name: "Allow and open" }).click();
    // sleep: the browser's prompt has no DOM; give it time to draw before the capture and the key presses.
    await change.waitForTimeout(1000);
    screen(join(evidence, "5-prompt-moved.png"));
    // The old access stays while the new prompt is open.
    expect((await held(worker)).origins).toEqual([grantA]);
    const allowedB = Date.now();
    keys("Tab", "Return");
    await change.waitForURL(`${moved.origin}/?browser-extension`, { timeout: 30_000, waitUntil: "commit" });
    timings.changeAllowToOpenedMs = Date.now() - allowedB;
    expect(await held(worker)).toEqual({ origins: [grantB], scripts: [grantB], chosen: moved.origin });
    expect(await reaches(pageA)).toBe(false); // still open on A: its bridge remains, the worker refuses it
    expect(await reaches(await visit(pageA, first.origin))).toBe(false); // reloaded: no bridge at all
    expect(await reaches(await visit(pageB, moved.origin))).toBe(true);
    await change.close();

    // 4. Disconnect from B's page, as the product's Disconnect sends it: B's access, page script and choice all go.
    const disconnected = Date.now();
    expect(await ask(pageB, { type: "disconnect", id: "p".repeat(43) })).toBe("result");
    await expect.poll(() => held(worker), { timeout: 5_000 }).toEqual(nothing);
    timings.disconnectToReleasedMs = Date.now() - disconnected;
    expect(await reaches(pageB)).toBe(false);
    expect(await reaches(await visit(pageB, moved.origin))).toBe(false);
    screen(join(evidence, "6-display-after-disconnect.png"));
    const after = await openSetup(await context.newPage(), extensionId, moved.origin);
    await expect(after.locator("#current")).toHaveText("No server chosen yet.");
    await after.screenshot({ path: join(evidence, "7-setup-after-disconnect.png") });
  } finally {
    writeFileSync(join(evidence, "timings.json"), JSON.stringify(timings, null, 2) + "\n");
    try { await context.close(); }
    finally {
      await Promise.all([first.dispose(), moved.dispose()]);
      rmSync(scratch, { recursive: true, force: true });
    }
  }
});
