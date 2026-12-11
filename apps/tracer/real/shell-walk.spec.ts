// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The app shell on a real server (#691): the production server binary, a production tracer build, a real PTY and the
 * product's own sign-in. One account is enrolled in a fresh browser context at a desktop and at a phone size, and the
 * walk opens every page a person can reach: Console with a live terminal, Mesh and its node page, Access, People,
 * Add hosts, Docs, Screen sharing, Connection, every Settings page, Developer. Each page is checked for the same
 * things: it drew inside the shell, nothing scrolls sideways, no script error or console error appeared, and a
 * screenshot is kept outside the checkout for a person to read.
 *
 *   TRACER_TEST_BROWSER=firefox INFRATERNAL_BIN=... bun x playwright test -c playwright.real.config.ts real/shell-walk.spec.ts
 *
 * `TRACER_TEST_BROWSER` is chromium (default), firefox or webkit. Enrolment uses the QA software authenticator in every
 * engine, because only Chromium has a virtual authenticator over CDP.
 */
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { chromium, expect, firefox, test, webkit, type Browser, type Page } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { personName, startRealServer, type RealServer } from "./server";
import { knownRedUntilFirstAnchor } from "./known-red";

// Terminals need the private path and a first roster anchor (#897); see known-red.ts.
knownRedUntilFirstAnchor();

/** Browser engine under test. */
const ENGINE = process.env.TRACER_TEST_BROWSER ?? "chromium";
/** Map from engine name to its Playwright launcher. */
const launchers = { chromium, firefox, webkit } as const;
/** Where this walk keeps screenshots and its page log. */
const captures = tracerEvidencePath(`shell-walk-${ENGINE}`);

test.describe.configure({ mode: "serial" });

/** The browser engine this run drives; opened once for both sizes. */
let browser: Browser;
/** The real server of the size being walked; replaced for each size. */
let server: RealServer;
test.beforeAll(async () => {
  const launcher = launchers[ENGINE as keyof typeof launchers];
  if (!launcher) throw new Error(`TRACER_TEST_BROWSER must be chromium, firefox or webkit, not ${ENGINE}`);
  browser = await launcher.launch();
  await mkdir(captures, { recursive: true });
});
test.afterAll(async () => { await browser?.close(); });

/**
 * Refusals the walk accepts, each the server's own answer to a probe of a feature this fixture does not run: the remote
 * certificate-authority status (the server runs without remote access) and the bootstrap SSH key (the fixture's person
 * is not the setup session). The browser prints each as one generic console line; the walk checks the paths instead.
 */
const EXPECTED_REFUSALS = new Set(["405 POST /remote/ca/status", "403 GET /v1/bootstrap/ssh-key"]);

/** The two sizes of the walk. Firefox has no mobile emulation, so the phone form is a narrow viewport with touch there. */
const forms = [
  { name: "desktop", viewport: { width: 1440, height: 900 }, touch: false },
  { name: "phone", viewport: { width: 393, height: 852 }, touch: true },
] as const;

/** Creates the account in `page` with the software authenticator and waits for the shell. */
async function enrol(page: Page, name: string): Promise<void> {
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
  await page.locator("#setup-username").fill(personName(name));
  await page.locator("#setup-display-name").fill(name);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await page.locator(".sh-root").waitFor({ timeout: 60_000 });
}

/** One line of the walk's log: what was opened and what was measured. */
interface Step { page: string; heading: string; overflow: number; ok: boolean; note: string }

/** Opens `hash` in the shell and records what it drew. */
async function visit(page: Page, form: string, label: string, hash: string, steps: Step[], problems: string[]): Promise<void> {
  console.log(`${form}: ${label}`);
  await page.evaluate((next) => { location.hash = next; }, hash);
  // sleep: a page mounts its body after the route settles; a poll cannot name every page's ready state
  await page.waitForTimeout(700);
  const shell = page.locator(".sh-root");
  await expect(shell).toBeVisible();
  const heading = (await shell.locator("h1, [role=heading][aria-level='1']").first().textContent({ timeout: 2000 }).catch(() => null))?.trim() ?? "";
  const overflow = await page.evaluate(() => Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth));
  const empty = await shell.locator("[data-window-id]").count() === 0;
  const note = [empty ? "no window mounted" : "", overflow > 0 ? `scrolls sideways by ${overflow}px` : ""].filter(Boolean).join("; ");
  steps.push({ page: label, heading, overflow, ok: !empty && overflow === 0, note });
  if (note) problems.push(`${form} ${label}: ${note}`);
  await page.screenshot({ path: `${captures}/${form}-${label.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}.png` });
}

for (const form of forms) {
  test(`the shell on a real server at ${form.name} size`, async () => {
    test.setTimeout(300_000);
    // A fresh server for each size: its setup token works once, so a second account could not be enrolled on the first one.
    server = await startRealServer();
    const context = await browser.newContext({
      ignoreHTTPSErrors: true, viewport: form.viewport, deviceScaleFactor: 2, hasTouch: form.touch,
      ...(form.touch && ENGINE !== "firefox" ? { isMobile: true } : {}),
    });
    // Counts every animation-frame request and timer the page schedules, so the walk can prove an idle page schedules none.
    await context.addInitScript(() => {
      const counts = { raf: 0, timeout: 0, interval: 0 };
      (window as unknown as { __idleCounts: typeof counts }).__idleCounts = counts;
      const raf = window.requestAnimationFrame.bind(window);
      window.requestAnimationFrame = (callback) => { counts.raf += 1; return raf(callback); };
      const timeout = window.setTimeout.bind(window) as (...args: unknown[]) => number;
      (window as unknown as { setTimeout: unknown }).setTimeout = (...args: unknown[]) => { counts.timeout += 1; return timeout(...args); };
      const interval = window.setInterval.bind(window) as (...args: unknown[]) => number;
      (window as unknown as { setInterval: unknown }).setInterval = (...args: unknown[]) => { counts.interval += 1; return interval(...args); };
    });
    const page = await context.newPage();
    const errors: string[] = [];
    page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
    page.on("console", (message) => { if (message.type() === "error") errors.push(`console: ${message.text().slice(0, 200)}`); });
    /** Every refused request with its path, so a console line about "a resource" can be traced to the call that caused it. */
    const refused: string[] = [];
    page.on("response", (response) => { if (response.status() >= 400) refused.push(`${response.status()} ${response.request().method()} ${new URL(response.url()).pathname}`); });
    try {
      console.log(`${form.name}: enrol`);
      await enrol(page, `walk_${form.name}`);
      // Sign-in probes the session and the passkey routes before it succeeds: refusals up to here are the sign-in's own.
      errors.length = 0;
      refused.length = 0;
      const steps: Step[] = [];
      const problems: string[] = [];

      console.log(`${form.name}: terminal`);
      // Console: a new terminal that really answers.
      await page.evaluate(() => { location.hash = "#/console"; });
      const newTerminal = page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first();
      await expect(newTerminal).toBeVisible({ timeout: 30_000 });
      await newTerminal.click();
      const terminal = page.locator(".sh-root .terminal-host").first();
      await expect(terminal).toBeVisible({ timeout: 30_000 });
      await terminal.click({ position: { x: 40, y: 40 } });
      await page.keyboard.type("echo shell-walk-$((6*7))\n", { delay: 8 });
      await expect.poll(() => server.bridges.filter((b) => !b.closed).some((b) => [...b.output.values()].some((text) => text.includes("shell-walk-42"))), { timeout: 20_000 }).toBe(true);
      await page.screenshot({ path: `${captures}/${form.name}-console-terminal.png` });
      steps.push({ page: "console terminal", heading: "Terminal", overflow: 0, ok: true, note: "typed a command; the shell answered 42" });

      for (const [label, hash] of [
        ["console", "#/console"],
        ["mesh", "#/mesh"],
        ["mesh access rules", "#/mesh/access-rules"],
        ["settings access", "#/settings/access"],
        ["add hosts", "#/mesh/add-host"],
        ["people", "#/settings/people"],
        ["invite", "#/settings/people/invite"],
        ["docs", "#/docs"],
        ["screen sharing", "#/app-windows"],
        ["connection", "#/settings/connection"],
        ["api keys", "#/settings/access/api-keys"],
        ["developer", "#/settings/developer"],
        ["settings", "#/settings"],
      ] as const) await visit(page, form.name, label, hash, steps, problems);

      // Idle: on a page with no terminal, three quiet seconds schedule no animation frame (battery rule); timers are reported.
      for (const hash of ["#/mesh", "#/settings"]) {
        await page.evaluate((next) => { location.hash = next; }, hash);
        // sleep: let the page finish its own entrance before the quiet window starts
        await page.waitForTimeout(1500);
        const idle = await page.evaluate(async () => {
          const counts = (window as unknown as { __idleCounts: { raf: number; timeout: number; interval: number } }).__idleCounts;
          const before = { ...counts };
          // sleep: the measurement itself is the wait; nothing may happen during it
          await new Promise((done) => { window.setTimeout(done, 3000); });
          return { raf: counts.raf - before.raf, timeout: counts.timeout - before.timeout - 1, interval: counts.interval - before.interval };
        });
        steps.push({ page: `idle ${hash}`, heading: "", overflow: 0, ok: idle.raf === 0, note: `3 s idle: ${idle.raf} animation frames, ${idle.timeout} timers, ${idle.interval} intervals` });
        if (idle.raf !== 0) problems.push(`${form.name} idle ${hash}: ${idle.raf} animation frames in 3 s`);
      }

      // Every Settings page the overview lists, opened from the list the way a person does.
      await page.evaluate(() => { location.hash = "#/settings"; });
      // sleep: the overview builds its list once the catalog answers
      await page.waitForTimeout(500);
      const titles = await page.locator(".sh-root [role=option]").allTextContents();
      for (const title of titles.map((text) => text.trim()).filter(Boolean).slice(0, 40)) {
        await page.evaluate(() => { location.hash = "#/settings"; });
        console.log(`${form.name}: settings ${title}`);
        const option = page.locator(".sh-root").getByRole("option", { name: title, exact: true }).first();
        if (!(await option.isVisible().catch(() => false))) continue;
        await option.dblclick().catch(() => option.click());
        // sleep: the page body mounts after its window opens
        await page.waitForTimeout(500);
        const overflow = await page.evaluate(() => Math.max(0, document.documentElement.scrollWidth - document.documentElement.clientWidth));
        steps.push({ page: `settings: ${title}`, heading: title, overflow, ok: overflow === 0, note: overflow ? `scrolls sideways by ${overflow}px` : "" });
        if (overflow) problems.push(`${form.name} settings ${title}: scrolls sideways by ${overflow}px`);
        await page.screenshot({ path: `${captures}/${form.name}-settings-${title.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}.png` });
      }

      await writeFile(`${captures}/${form.name}-steps.json`, JSON.stringify({ engine: ENGINE, steps, errors, refused, problems }, null, 1));
      expect(problems, "pages that did not draw cleanly").toEqual([]);
      expect(errors.filter((line) => !line.startsWith("console: Failed to load resource")), "script and console errors").toEqual([]);
      expect(refused.filter((line) => !EXPECTED_REFUSALS.has(line)), "requests the server refused").toEqual([]);
    } finally {
      await context.close();
      await server.dispose();
    }
  });
}
