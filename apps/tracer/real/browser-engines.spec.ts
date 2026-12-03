/**
 * The terminal path in each browser engine (#580, browser parity): ten windows open and become live, each window's grid
 * is the grid its shell sees, an oversized host is capped at the wire bounds, and a dropped socket resumes with the same
 * size. It runs against the production server binary and a production tracer build, like the other real specs.
 *
 *   TRACER_TEST_BROWSER=firefox INFRATERNAL_BIN=... TRACER_DIST=... bun x playwright test -c playwright.real.config.ts real/browser-engines.spec.ts
 *
 * `TRACER_TEST_BROWSER` (the real config's own variable) is chromium (default), firefox or webkit. Enrolment uses the QA software authenticator in every engine,
 * because only Chromium has a virtual authenticator over CDP; the sign-in, the sockets and the terminal are the product's.
 * Open-to-live times come from the page's own marks (`sw:<n>:mount` to `sw:<n>:attached`), which every engine keeps.
 */
import { readFile } from "node:fs/promises";
import { chromium, expect, firefox, test, webkit, type Browser, type Page } from "playwright/test";
import { personName, startRealServer, type RealServer } from "./server";
import { answerDir, observe, programSize, sizes } from "./terminal-sockets";

/** Browser engine under test (`chromium`, `firefox`, or `webkit`), defaulted to Chromium. */
const ENGINE = process.env.TRACER_TEST_BROWSER ?? "chromium";
/** Map from engine name to its Playwright browser launcher. */
const launchers = { chromium, firefox, webkit } as const;
/** Number of live Console windows to open in the multi-engine smoke test. */
const WINDOWS = Number(process.env.REAL_ENGINE_WINDOWS ?? 10);
/** Platform-appropriate shortcut to step backward through open windows. */
const WALK_BACK = process.platform === "darwin" ? "Meta+BracketLeft" : "Control+Shift+BracketLeft";
test.describe.configure({ mode: "serial" });

/** Shared Playwright browser instance launched once per engine file run. */
let browser: Browser;
test.beforeAll(async () => {
  const launcher = launchers[ENGINE as keyof typeof launchers];
  if (!launcher) throw new Error(`TRACER_TEST_BROWSER must be chromium, firefox or webkit, not ${ENGINE}`);
  browser = await launcher.launch();
});
test.afterAll(async () => { await browser?.close(); });

/** Creates the account in `page` with the software authenticator and opens the app on its first Console window. */
async function enrolWithSoftwareAuthenticator(page: Page, server: RealServer): Promise<void> {
  const software = (await readFile("../../scripts/real-device-qa-sw-authenticator.js", "utf8")).replace("__SW_ORIGIN__", server.origin);
  await page.context().addInitScript({ content: `
    let credential;
    window.__swSave = async (value) => { credential = value; };
    window.__swLoad = async () => credential;
    ${software}
  ` });
  await page.goto(server.origin + "/?theme=ink&bg=none");
  await page.locator("#setup-token").fill(server.token);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.locator("#setup-username").fill(personName("engines"));
  await page.locator("#setup-display-name").fill("Engines");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await page.locator(".cl-viewport").waitFor({ timeout: 60_000 });
}

/** Returns a locator for every live Console terminal window currently mounted on `page`. */
const live = (page: Page) => page.locator('.cl[data-view="console"] .ui-window[data-status="live"]');

test(`${ENGINE}: ${WINDOWS} windows live, each grid is its shell's size, an oversized host is capped, a drop resumes`, async () => {
  test.setTimeout(240_000);
  const server = await startRealServer();
  const context = await browser.newContext({ ignoreHTTPSErrors: true, viewport: { width: 1440, height: 900 } });
  const answers = await answerDir();
  try {
    const page = await context.newPage();
    const sockets = observe(page);
    await enrolWithSoftwareAuthenticator(page, server);
    await expect(live(page)).toHaveCount(1, { timeout: 60_000 });
    for (let opened = 1; opened < WINDOWS; opened++) {
      await page.locator(".tab-add").evaluate((button) => (button as HTMLButtonElement).click());
      await expect(page.locator('.cl[data-view="console"] .ui-window')).toHaveCount(opened + 1, { timeout: 30_000 });
    }
    await expect(live(page), "every window becomes live").toHaveCount(WINDOWS, { timeout: 120_000 });
    const openMs = await page.evaluate(() => {
      const mounted = new Map<string, number>();
      const out: number[] = [];
      for (const { name, startTime } of performance.getEntriesByType("mark")) {
        const mark = /^sw:(\d+):(mount|attached)$/.exec(name);
        if (!mark) continue;
        if (mark[2] === "mount") mounted.set(mark[1]!, startTime);
        else if (mounted.has(mark[1]!)) { out.push(startTime - mounted.get(mark[1]!)!); mounted.delete(mark[1]!); }
      }
      return out.sort((a, b) => a - b);
    });
    const at = (q: number) => openMs[Math.min(openMs.length - 1, Math.floor(openMs.length * q))] ?? -1;
    console.log(`ENGINE ${ENGINE} ${await browser.version()} windows=${WINDOWS} open-to-live p50=${Math.round(at(0.5))}ms p99=${Math.round(at(0.99))}ms max=${Math.round(openMs.at(-1) ?? -1)}ms samples=${openMs.length} sockets=${sockets.length}`);

    // Each of two different windows: the program's size is the grid the window draws.
    const active = '.cl[data-view="console"] .ui-window[data-active] .terminal-host';
    const grid = async () => `${await page.locator(active).getAttribute("data-cols")}x${await page.locator(active).getAttribute("data-rows")}`;
    const seen: string[] = [];
    for (let probe = 0; probe < 2; probe++) {
      const drawn = await grid();
      const answer = await programSize(page, page.locator(active), answers.dir, `size-${probe}`);
      seen.push(`${drawn}=>${answer}`);
      expect(answer, "the program sees the grid the window draws").toBe(drawn);
      await page.keyboard.press(WALK_BACK);
      // sleep: the window step animates; the next probe must land in the window it ended on.
      await page.waitForTimeout(400);
    }
    console.log(`ENGINE ${ENGINE} stty ${JSON.stringify(seen)}`);

    // An oversized host is capped at the wire bounds, and the program sees the capped grid.
    const host = page.locator(active);
    await host.evaluate((element) => { element.style.minWidth = "12000px"; element.style.minHeight = "9000px"; });
    const all = () => sockets.flatMap((socket) => sizes(socket));
    await expect.poll(() => all().at(-1), { message: "both axes are capped", timeout: 30_000 }).toBe("resize:500x300");
    expect(await programSize(page, page.locator(active), answers.dir, "capped"), "the program sees the capped grid").toBe("500x300");

    // A dropped socket resumes the same shell, and the capped size comes back.
    const opened = sockets.length;
    await server.interruptBrowserRoutes(600);
    await expect.poll(() => sockets.slice(opened).some((socket) => sizes(socket).includes("resize:500x300")), { timeout: 60_000 }).toBe(true);
    await expect(live(page), "all windows are live again").toHaveCount(WINDOWS, { timeout: 120_000 });
    expect(await programSize(page, page.locator(active), answers.dir, "resumed"), "the program still sees the capped grid").toBe("500x300");
  } finally {
    await answers.remove();
    await context.close();
    await server.dispose();
  }
});
