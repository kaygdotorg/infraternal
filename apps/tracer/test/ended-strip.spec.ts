// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal window whose shell has ended, or whose new shell the host refused (#185), in the shell against the test double.
 *
 * The canvas drew these cases as a strip along the window's foot ("Session ended  New shell  x"); the shell replaced the
 * canvas (#691, 40118def20) and shows them as one notice in the window body instead: a plain reason and at most one action
 * (`src/shell/sections/console-terminal.ts`, `.cl-noaccess`). The checks keep the strip's intent on that notice (#907):
 * an ended window offers a new shell on the same device, by click, Enter or tap; a refused new shell says why where the
 * person is looking and recovers with its action, on a pointer and on a touch screen. That the ended window shows no
 * cursor is checked by src/terminal-cursor-before-output.test.ts, since the shell exposes no cursor state to a page.
 */
import { tracerEvidencePath } from "./evidence-path";
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type APIRequestContext, type Locator, type Page } from "playwright/test";

/** Runs one request to the double again once if it fails, as a busy test server can drop the first. */
const retry = <T>(call: () => Promise<T>): Promise<T> => call().catch(() => call());
/** The part of the double's `/__mock/state` these checks read: the text the shell was sent. */
type MockState = { echoed_text: string };
/** Reads the double's state. */
const mockState = async (request: APIRequestContext): Promise<MockState> => (await (await retry(() => request.get("/__mock/state"))).json()) as MockState;

/** Boots the signed-in shell on Console against a fresh double. */
async function openConsole(page: Page): Promise<void> {
  await retry(() => page.request.post("/__mock/reset"));
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
}

/**
 * Opens a new terminal from the Console list and returns its window, pinned by its window id so that later checks are
 * about this same window even if another one opens. The row stays dimmed (`aria-disabled`) until the
 * device's private path is known (#893), so wait for it to be offered before the click: a slow answer then fails here,
 * by name, rather than as a bare click timeout.
 */
async function newTerminal(page: Page): Promise<Locator> {
  const row = page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first();
  await expect(row).not.toHaveAttribute("aria-disabled", "true", { timeout: 30_000 });
  await row.click();
  const opened = page.locator(".ui-window[data-interactive]:visible").first();
  await expect(opened).toHaveAttribute("data-window-id", /.+/);
  const id = (await opened.getAttribute("data-window-id"))!;
  return page.locator(`.ui-window[data-window-id="${id}"]`);
}

/** The session id in the window's address (`#/console/terminal/<device>%2F<session>`), or "" before it has one. */
const addressSession = (page: Page): Promise<string> =>
  page.evaluate(() => decodeURIComponent(location.hash).match(/\/([0-9a-f-]{36})$/)?.[1] ?? "");

/** Opens a terminal, waits for it to be live, ends its session on the double, and returns the window and the ended id. */
async function endedWindow(page: Page): Promise<{ win: Locator; ended: string }> {
  const win = await newTerminal(page);
  await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
  await expect.poll(() => addressSession(page)).not.toBe("");
  const ended = await addressSession(page);
  await retry(() => page.request.post("/__mock/end-session"));
  await expect(win.locator(".cl-noaccess-hint")).toHaveText("This session has ended.", { timeout: 10_000 });
  return { win, ended };
}

/** After the new shell: the same window is live again, the notice is gone, and the address names a new session. */
async function expectNewShell(page: Page, win: Locator, ended: string): Promise<void> {
  await expect(win.locator(".cl-noaccess")).toHaveCount(0, { timeout: 5_000 });
  await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
  await expect.poll(() => addressSession(page), { timeout: 10_000 }).not.toBe(ended);
  expect(await addressSession(page)).not.toBe("");
}

/** Saves a screenshot under the run's evidence folder, named for the review that reads it. */
async function evidence(page: Page, name: string): Promise<void> {
  const dir = tracerEvidencePath("ended-strip");
  await mkdir(dir, { recursive: true });
  await page.screenshot({ path: resolve(dir, `${process.env.ENDED_STRIP_TAG ?? "after"}-${name}.png`), animations: "disabled" });
}

test("a shell that ends while its window is open says so in the window, not in a toast, and offers a new shell", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  const { win } = await endedWindow(page);
  await expect(win).toHaveAttribute("data-status", "offline");
  await expect(win.locator(".cl-noaccess[role='status']").getByRole("button", { name: "New shell" })).toBeVisible();
  await expect(page.locator(".ui-toast").filter({ hasText: /ended/ })).toHaveCount(0);
  await page.mouse.move(2, 2);
  await evidence(page, "ended-1440x900-ink");
});

test("a click on New shell starts a new shell in the same window, on the same device, and it takes typing", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  const { win, ended } = await endedWindow(page);
  const windows = await page.locator(".ui-window[data-interactive]").count();
  await win.getByRole("button", { name: "New shell" }).click();
  await expectNewShell(page, win, ended);
  await expect(page.locator(".ui-window[data-interactive]")).toHaveCount(windows);
  await expect(win).toHaveAccessibleName(/^test-host, /);
  await win.locator(".terminal-host").click();
  await page.keyboard.type("echo alive");
  await expect.poll(async () => (await mockState(page.request)).echoed_text, { timeout: 10_000 }).toContain("echo alive");
});

test("Enter on the focused ended window starts a new shell", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  const { win, ended } = await endedWindow(page);
  // Focus the window without pressing its action: the notice covers the whole body (.cl-noaccess, inset 0), so the click
  // goes to the notice's words, not to its button.
  await win.locator(".cl-noaccess-hint").click();
  await expect(win.getByRole("button", { name: "New shell" })).not.toBeFocused();
  await page.keyboard.press("Enter");
  await expectNewShell(page, win, ended);
});

test("reopening an ended session's address says it ended, not that the device can't be reached, and offers a new shell", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  const { ended } = await endedWindow(page);
  const address = await page.evaluate(() => location.hash);
  // A load without `fresh`, as a reload or a shared link is: the page knows nothing of the ended id until the device
  // answers the window's attach with its final Close (#909).
  await page.goto(`/?mock=1&proto=product&theme=ink${address}`);
  const win = page.locator(".ui-window[data-interactive]:visible").first();
  const hint = win.locator(".cl-noaccess-hint");
  await expect(hint).toHaveText("This session has ended.", { timeout: 30_000 });
  // sleep: the window's "Can't reach" watchdog (live.ts CONNECT_SLOW_MS, 10 s from mount) has no event to wait on; once its deadline has passed it must not have covered the ended notice.
  await page.waitForTimeout(11_000);
  await expect(hint).toHaveText("This session has ended.");
  await expect(win).toHaveAttribute("data-status", "offline");
  await win.getByRole("button", { name: "New shell" }).click();
  await expectNewShell(page, win, ended);
});

test("a refused new shell says why in its window, and Try again recovers", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  await retry(() => page.request.post("/__mock/refuse-next-open"));
  const win = await newTerminal(page);
  const notice = win.locator(".cl-noaccess[role='status']");
  // An "unavailable" refusal is a passing failure on the device; the window says so in plain words, names no server, and
  // offers to try again (terminal-refusal.ts, pinned by open-refusal.test.ts; #893).
  await expect(notice.locator(".cl-noaccess-hint")).toHaveText(/can't open a shell right now\./, { timeout: 10_000 });
  await expect(win).toHaveAttribute("data-status", "offline");
  // The reason sits in the window, not in a toast on the side. The page has more than one toast host, so look for the words.
  await expect(page.locator(".ui-toast").filter({ hasText: /can't open a shell right now|could not start/ })).toHaveCount(0);
  await page.mouse.move(2, 2);
  await evidence(page, "refused-1440x900-ink");
  await notice.getByRole("button", { name: "Try again" }).click();
  await expect(notice).toHaveCount(0, { timeout: 5_000 });
  await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
});

test.describe("phone", () => {
  test.use({ viewport: { width: 393, height: 852 }, hasTouch: true, isMobile: true });

  test("a refused new shell's Try again takes a tap", async ({ page }) => {
    test.setTimeout(120_000);
    await openConsole(page);
    await retry(() => page.request.post("/__mock/refuse-next-open"));
    const win = await newTerminal(page);
    const action = win.locator(".cl-noaccess[role='status']").getByRole("button", { name: "Try again" });
    await expect(action).toBeVisible({ timeout: 10_000 });
    await evidence(page, "refused-393x852-ink");
    // A phone's touch target is at least 44 px high (docs/design/TASTE.md, platform-sized controls).
    expect((await action.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await action.tap();
    await expect(action).toHaveCount(0, { timeout: 5_000 });
    await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
  });

  test("a tap on New shell in an ended window starts a new shell", async ({ page }) => {
    test.setTimeout(120_000);
    await openConsole(page);
    const { win, ended } = await endedWindow(page);
    const action = win.getByRole("button", { name: "New shell" });
    await evidence(page, "ended-393x852-ink");
    expect((await action.boundingBox())!.height).toBeGreaterThanOrEqual(44);
    await action.tap();
    await expectNewShell(page, win, ended);
  });
});
