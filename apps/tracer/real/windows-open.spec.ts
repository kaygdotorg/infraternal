// SPDX-License-Identifier: AGPL-3.0-only
/**
 * `infraternal windows open` end to end (D493, #797): the production server binary, a production tracer build, a real
 * PTY. A person opens a terminal in the app; from inside it, the real CLI starts a second session and puts it beside
 * that terminal. The check is what the owner asked for: the new window appears beside, with its highlight and note,
 * and the terminal the person was typing in keeps the keys (the next keystrokes still land in it).
 *
 *   INFRATERNAL_BIN=... bun x playwright test -c playwright.real.config.ts real/windows-open.spec.ts
 *
 * A second test covers the desktop nudge (owner, 2026-12-08: "Don't scroll, show a nudge"): a window placed out of
 * sight leaves the row where it is, an edge badge points at it, and a click on the badge brings it into view while the
 * keys stay in the terminal the person is typing in.
 *
 * The run keeps a video, screenshots and the terminal transcript under the evidence folder for the issue.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "../test/evidence-path";
import { personName, startRealServer, type RealServer } from "./server";
import { knownRedUntilFirstAnchor } from "./known-red";

// Terminals need the private path and a first roster anchor (#897); see known-red.ts.
knownRedUntilFirstAnchor();

/** Creates the account with a virtual passkey and waits for the shell. */
async function enrol(page: Page, server: RealServer): Promise<void> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true } });
  await page.goto(server.origin + "/?theme=ink&bg=none");
  await page.locator("#setup-token").fill(server.token);
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.locator("#setup-username").fill(personName("windows_open"));
  await page.locator("#setup-display-name").fill("Windows open");
  await page.getByRole("button", { name: "Continue", exact: true }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await page.getByRole("heading", { name: "Save your recovery key" }).waitFor();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await page.locator(".sh-root").waitFor({ timeout: 60_000 });
}

/** Everything the live terminals have printed so far, for waits and the transcript. */
const printed = (server: RealServer): string => server.bridges.flatMap((bridge) => [...bridge.output.values()]).join("");

/** The shell window that holds the keyboard focus. */
const focusedWindowOf = "[...document.querySelectorAll('.sh-root .ui-window')].find((item) => item.contains(document.activeElement))";

/**
 * Marks the window that has the keys now, so later checks can tell whether the keys are still there. A mark, not an
 * element index: the phone shell mounts its pages in its own order.
 */
const markKeys = (page: Page): Promise<boolean> => page.evaluate(`(() => { const w = ${focusedWindowOf}; w?.setAttribute("data-proof-keys", ""); return Boolean(w); })()`);

/** Whether the keys are still in the window `markKeys` marked. */
const keysStayed = (page: Page): Promise<boolean> => page.evaluate(`Boolean(${focusedWindowOf}?.hasAttribute("data-proof-keys"))`);

/** The two screens of the proof. The owner's rule is that a phone shows splits too, so both run the same steps. */
const forms = [
  { name: "desktop", viewport: { width: 1440, height: 900 }, phone: false },
  { name: "iphone", viewport: { width: 393, height: 852 }, phone: true },
] as const;

for (const form of forms) test(`${form.name}: windows open --beside from inside a session puts it beside without taking the keys`, async ({ browser }) => {
  // Sign-up, a debug server binary and five typed commands on a busy build host.
  test.setTimeout(300_000);
  const captures = tracerEvidencePath("windows-open", form.name);
  await mkdir(captures, { recursive: true });
  const server = await startRealServer({ port: Number(process.env.TRACER_TEST_PORT ?? 4673) });
  const context = await browser.newContext({
    viewport: form.viewport, ignoreHTTPSErrors: true, recordVideo: { dir: captures, size: form.viewport },
    ...(form.phone ? { isMobile: true, hasTouch: true, deviceScaleFactor: 3 } : {}),
  });
  try {
    const page = await context.newPage();
    await enrol(page, server);
    await page.evaluate(() => { location.hash = "#/console"; });
    const newTerminal = page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first();
    await expect(newTerminal).toBeVisible({ timeout: 30_000 });
    await newTerminal.click();
    const terminals = page.locator(".sh-root .ui-window:has(.terminal-host)");
    await expect(terminals).toHaveCount(1, { timeout: 30_000 });
    await terminals.first().locator(".terminal-host").click({ position: { x: 40, y: 40 } });
    await page.keyboard.type("echo ready-$((6*7))\n", { delay: 8 });
    await expect.poll(() => printed(server).includes("ready-42"), { timeout: 20_000 }).toBe(true);

    // The fixture runs the server with a private runtime folder that a login shell does not inherit, so the CLI is
    // told where its infraternal agent is; on a host the shell's own runtime folder is that place.
    const cli = (args: string): string => `${JSON.stringify(server.binary)} ${args} --state ${JSON.stringify(`${server.runtime}/infraternal`)}`;
    await page.keyboard.type(`${cli("sessions new local --name side")} && echo made-$((2*3))\n`, { delay: 4 });
    await expect.poll(() => printed(server).includes("made-6"), { timeout: 20_000 }).toBe(true);
    expect(await markKeys(page)).toBe(true);
    await page.screenshot({ path: `${captures}/1-before.png` });

    // The highlight and the note's toast last a few seconds; on a busy build host the command's own output can arrive
    // after both are gone, so a watcher notes that each appeared at all.
    await page.evaluate(() => {
      const marks = window as unknown as { arrived?: boolean; noted?: boolean };
      const seen = new MutationObserver((changes) => {
        if (changes.some((change) => (change.target as HTMLElement).hasAttribute?.("data-arrived"))) marks.arrived = true;
        if (document.body.textContent?.includes("side: tests running here")) marks.noted = true;
      });
      seen.observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true, attributeFilter: ["data-arrived"] });
    });
    await page.keyboard.type(`${cli("windows open local:side --beside --note 'tests running here'")} && echo opened-$((3*3))\n`, { delay: 4 });
    await expect.poll(() => printed(server).includes("opened-9"), { timeout: 20_000 }).toBe(true);
    await page.screenshot({ path: `${captures}/2-answered.png` });
    await expect(terminals).toHaveCount(2, { timeout: 10_000 });
    // The new window is beside the first one, highlighted, with its note in a toast.
    expect(await page.evaluate(() => (window as unknown as { arrived?: boolean }).arrived)).toBe(true);
    expect(await page.evaluate(() => (window as unknown as { noted?: boolean }).noted)).toBe(true);
    if (form.phone) {
      // Today's phone shell shows one window per page: the new one is the next page (the › button or a swipe), and the
      // page on screen stays the one the command ran in (checked below by where the keys are). The owner's answer was
      // "Next page is fine", so a phone shows no edge badge.
      await expect(page.locator(".sh-arrival")).toHaveCount(0);
    } else {
      // Beside: to the right of the window it was run in.
      const [first, second] = await Promise.all([terminals.nth(0).boundingBox(), terminals.nth(1).boundingBox()]);
      expect(second!.x).toBeGreaterThan(first!.x + first!.width / 2);
    }
    await page.screenshot({ path: `${captures}/3-opened-beside.png` });

    // The keys never moved: the same window has focus, and typing lands in the first session.
    expect(await keysStayed(page)).toBe(true);
    await page.keyboard.type("echo still-mine-$((4*5))\n", { delay: 8 });
    await expect.poll(() => printed(server).includes("still-mine-20"), { timeout: 20_000 }).toBe(true);
    await expect(page.locator(".sh-root .ui-window[data-arrived]")).toHaveCount(0, { timeout: 5_000 });
    await page.screenshot({ path: `${captures}/4-keys-stayed.png` });

    // `windows` lists both; `windows focus` is the one command that moves the keys.
    await page.keyboard.type(`${cli("windows")}; ${cli("windows focus local:side")} && echo focused-$((5*5))\n`, { delay: 4 });
    await expect.poll(() => printed(server).includes("focused-25"), { timeout: 20_000 }).toBe(true);
    await expect.poll(() => keysStayed(page), { timeout: 5_000 }).toBe(false);
    await page.screenshot({ path: `${captures}/5-focus-moved.png` });
  } finally {
    // The transcript is kept on failure too: it shows what the CLI printed.
    await writeFile(`${captures}/transcript.txt`, printed(server).replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)/g, ""));
    await context.close();
    await server.dispose();
  }
});

test("desktop: a window placed out of sight gets an edge nudge, and its click shows the window without taking the keys", async ({ browser }) => {
  test.setTimeout(300_000);
  const captures = tracerEvidencePath("windows-open", "desktop-nudge");
  await mkdir(captures, { recursive: true });
  const server = await startRealServer({ port: Number(process.env.TRACER_TEST_PORT ?? 4673) });
  const viewport = { width: 1440, height: 900 };
  const context = await browser.newContext({ viewport, ignoreHTTPSErrors: true, recordVideo: { dir: captures, size: viewport } });
  try {
    const page = await context.newPage();
    await enrol(page, server);
    await page.evaluate(() => { location.hash = "#/console"; });
    const newTerminal = page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first();
    await expect(newTerminal).toBeVisible({ timeout: 30_000 });
    await newTerminal.click();
    const terminals = page.locator(".sh-root .ui-window:has(.terminal-host)");
    await expect(terminals).toHaveCount(1, { timeout: 30_000 });
    await terminals.first().locator(".terminal-host").click({ position: { x: 40, y: 40 } });
    await page.keyboard.type("echo ready-$((6*7))\n", { delay: 8 });
    await expect.poll(() => printed(server).includes("ready-42"), { timeout: 20_000 }).toBe(true);
    const cli = (args: string): string => `${JSON.stringify(server.binary)} ${args} --state ${JSON.stringify(`${server.runtime}/infraternal`)}`;

    // The row holds the Console list and this terminal; a second terminal beside it is wider than what is left, so it
    // lands mostly past the right edge.
    await page.keyboard.type(`${cli("sessions new local --name two")} && echo made-$((2*4))\n`, { delay: 4 });
    await expect.poll(() => printed(server).includes("made-8"), { timeout: 20_000 }).toBe(true);
    expect(await markKeys(page)).toBe(true);
    const row = page.locator(".sh-window-strip");
    const before = await row.evaluate((element) => element.scrollLeft);
    await page.keyboard.type(`${cli("windows open local:two --beside --note 'build log'")} && echo opened-$((3*5))\n`, { delay: 4 });
    await expect.poll(() => printed(server).includes("opened-15"), { timeout: 20_000 }).toBe(true);
    await expect(terminals).toHaveCount(2, { timeout: 10_000 });

    // The row did not move, the badge sits on the right edge, and the keys are where they were.
    const badge = page.locator(".sh-arrival");
    await expect(badge).toBeVisible({ timeout: 5_000 });
    await expect(badge).toHaveAttribute("data-side", "right");
    await expect(badge).toHaveAccessibleName("Show two");
    expect(await row.evaluate((element) => element.scrollLeft)).toBe(before);
    const area = await row.boundingBox();
    const second = await terminals.nth(1).boundingBox();
    expect(second!.x).toBeGreaterThan(area!.x + area!.width - second!.width / 2);
    expect(await keysStayed(page)).toBe(true);
    await page.screenshot({ path: `${captures}/1-nudge.png` });
    await badge.screenshot({ path: `${captures}/1-nudge-badge.png` });

    // A click brings the window into view; the badge goes and the keys stay.
    await badge.click();
    await expect(badge).toHaveCount(0, { timeout: 5_000 });
    // How far the window's right edge still sticks out past the row's, in pixels; a failure prints the number. The row
    // stops at the column's own snap point, which can leave the card's border a pixel or two over the row's edge.
    const past = async (): Promise<number> => {
      const [shown, view] = await Promise.all([terminals.nth(1).boundingBox(), row.boundingBox()]);
      return Math.round(shown!.x + shown!.width - (view!.x + view!.width));
    };
    await expect.poll(past, { timeout: 5_000 }).toBeLessThanOrEqual(4);
    expect(await keysStayed(page)).toBe(true);
    await page.screenshot({ path: `${captures}/2-shown.png` });
    await page.keyboard.type("echo still-mine-$((4*6))\n", { delay: 8 });
    await expect.poll(() => printed(server).includes("still-mine-24"), { timeout: 20_000 }).toBe(true);
    expect(await keysStayed(page)).toBe(true);
    await page.screenshot({ path: `${captures}/3-keys-stayed.png` });
  } finally {
    await writeFile(`${captures}/transcript.txt`, printed(server).replace(/\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(\x07|\x1b\\)/g, ""));
    await context.close();
    await server.dispose();
  }
});
