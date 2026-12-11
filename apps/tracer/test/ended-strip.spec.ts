// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A terminal window whose shell has ended, or whose new shell the host refused (#185), in the shell against the test double.
 *
 * The canvas drew these cases as a strip along the window's foot ("Session ended  New shell  x"); the shell replaced the
 * canvas (#691, 40118def20) and shows them as one notice in the window body instead: a plain reason and at most one action
 * (`src/shell/sections/console-terminal.ts`, `.cl-noaccess`). The checks keep the strip's intent on that notice (#907):
 * a refused new shell says why where the person is looking and recovers with its action, on a pointer and on a touch screen.
 *
 * The shell's ended window has no new-shell action yet, so the cases that start a new shell from it are marked fixme (with
 * the reason) until it has one; their bodies say what they will check.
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

/** Why the cases that start a new shell from an ended window cannot run in the shell yet. */
const NO_NEW_SHELL = "#907: the shell's ended window says \"This session has ended.\" and offers no new-shell action";

/** Boots the signed-in shell on Console against a fresh double. */
async function openConsole(page: Page): Promise<void> {
  await retry(() => page.request.post("/__mock/reset"));
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
}

/**
 * Opens a new terminal from the Console list and returns its window. The row stays dimmed (`aria-disabled`) until the
 * device's private path is known (#893), so wait for it to be offered before the click: a slow answer then fails here,
 * by name, rather than as a bare click timeout.
 */
async function newTerminal(page: Page): Promise<Locator> {
  const row = page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first();
  await expect(row).not.toHaveAttribute("aria-disabled", "true", { timeout: 30_000 });
  await row.click();
  return page.locator(".ui-window[data-interactive]:visible").first();
}

/** Saves a screenshot under the run's evidence folder, named for the review that reads it. */
async function evidence(page: Page, name: string): Promise<void> {
  const dir = tracerEvidencePath("ended-strip");
  await mkdir(dir, { recursive: true });
  await page.screenshot({ path: resolve(dir, `${process.env.ENDED_STRIP_TAG ?? "after"}-${name}.png`), animations: "disabled" });
}

test("a shell that ends while its window is open says so in the window, not in a toast", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  const win = await newTerminal(page);
  await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
  await retry(() => page.request.post("/__mock/end-session"));
  const notice = win.locator(".cl-noaccess[role='status']");
  await expect(notice.locator(".cl-noaccess-hint")).toHaveText("This session has ended.", { timeout: 10_000 });
  await expect(win).toHaveAttribute("data-status", "offline");
  // No action yet: this turns red when the ended window gains its new-shell action, the cue to enable the cases below (#907).
  await expect(notice.locator("button")).toBeHidden();
  await expect(page.locator(".ui-toast").filter({ hasText: /ended/ })).toHaveCount(0);
  await evidence(page, "ended-1440x900-ink");
});

test("a click on an ended window starts a new shell in it", async ({ page }) => {
  test.fixme(true, NO_NEW_SHELL);
  // When the action exists: end the shell, click the notice's action, and the same window is live and takes typing.
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  const win = await newTerminal(page);
  await retry(() => page.request.post("/__mock/end-session"));
  await win.locator(".cl-noaccess button").click();
  await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
  await page.keyboard.type("echo alive");
  await expect.poll(async () => (await mockState(page.request)).echoed_text, { timeout: 10_000 }).toContain("echo alive");
});

test("Enter on the focused ended window starts a new shell", async ({ page }) => {
  test.fixme(true, NO_NEW_SHELL);
  // When the action exists: focus the ended window without pressing its action, then press Enter. The notice covers the
  // whole body (.cl-noaccess, inset 0), so the click goes to the notice's words, not to its button.
  await page.setViewportSize({ width: 1440, height: 900 });
  await openConsole(page);
  const win = await newTerminal(page);
  await retry(() => page.request.post("/__mock/end-session"));
  await win.locator(".cl-noaccess-hint").click();
  await page.keyboard.press("Enter");
  await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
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

  test("a tap on an ended window starts a new shell", async ({ page }) => {
    test.fixme(true, NO_NEW_SHELL);
    // When the action exists: end the shell and tap the notice's action; the window is live again.
    await openConsole(page);
    const win = await newTerminal(page);
    await retry(() => page.request.post("/__mock/end-session"));
    await win.locator(".cl-noaccess button").tap();
    await expect(win).toHaveAttribute("data-status", "live", { timeout: 10_000 });
  });
});
