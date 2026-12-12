// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A window opened beside a list glides the row of windows until it is whole on screen, and the row comes to rest with a
 * column's left edge at the sidebar's edge (#830, 2026-12-12).
 *
 * Two faults were seen on a 1440 px screen with three Secrets columns (vaults, a vault, its New login form):
 * - typing into the new window at once (it takes the keys itself) stopped the row's glide for good, so the form stayed cut
 *   off on the right with its save button out of reach;
 * - where the row was only a little wider than the screen, the glide stopped part-way through the first column, so that
 *   window sat cut under the sidebar's edge with its title hidden.
 *
 * Both are faults of the shell's row (window-strip.on-demand.ts, layout-geometry.ts), not of Secrets: any window that opens
 * beside another and takes the keys meets them. Secrets is only the section that opens the widest such window today. The
 * preview build supplies its invented vaults.
 *
 * The fix for the second is the owner's "Widen to fill" (2026-12-12): the last window widens to fill the row's last screen,
 * for display only, so the row rests on a column's edge with no bare backdrop after it. Layout widths never change, and a
 * column's edge stays under the pointer while it is dragged and is saved where it was let go. A first fix stretched every
 * column on the last screen and broke both (review of jsec-strip, #830), so those are held here too.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the shell at `hash` in a fresh mock session on a 1440 by 900 screen. */
async function open(page: Page, hash: string): Promise<void> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
}

/**
 * Where the row stands: the right edge of the window titled `title`, the screen's width, the sidebar's right edge, and the
 * left edge of the leftmost window that shows any part of itself on screen. The row clips its columns at its own left edge,
 * which is the sidebar's edge, so a window starting left of it is cut.
 */
function placement(page: Page, title: string) {
  return page.evaluate((name) => {
    const strip = document.querySelector<HTMLElement>(".sh-window-strip")!.getBoundingClientRect();
    const sidebar = document.querySelector<HTMLElement>(".sh-sidebar")!.getBoundingClientRect();
    const windows = [...document.querySelectorAll<HTMLElement>(".sh-column > .ui-window")]
      .map((window) => ({ box: window.getBoundingClientRect(), title: window.querySelector(".ui-window-host")?.textContent ?? "" }))
      .filter(({ box }) => box.width > 0 && box.right > strip.left + 0.5 && box.left < strip.right - 0.5);
    const opened = windows.find((window) => window.title.includes(name));
    return {
      right: opened?.box.right ?? Number.POSITIVE_INFINITY,
      screen: innerWidth,
      sidebar: sidebar.right,
      first: Math.min(...windows.map(({ box }) => box.left)),
    };
  }, title);
}

/** The row is at rest with the window titled `title` whole on screen and no window cut at the sidebar's edge. */
async function expectWholeAtRest(page: Page, title: string): Promise<void> {
  // The glide is the product's own motion (at most 300 ms); this waits for its end, however long a loaded host takes.
  await expect.poll(async () => {
    const at = await placement(page, title);
    return at.right <= at.screen + 0.5 && at.first >= at.sidebar - 0.5;
  }, { timeout: 5_000 }).toBe(true);
  const at = await placement(page, title);
  expect(at.right, `the new window ends inside the screen (${JSON.stringify(at)})`).toBeLessThanOrEqual(at.screen + 0.5);
  expect(at.first, `no window starts under the sidebar (${JSON.stringify(at)})`).toBeGreaterThanOrEqual(at.sidebar - 0.5);
}

test("a new window that takes the keys is glided whole into view even when typed into at once (#830)", async ({ page }) => {
  await open(page, "#/secrets/vault/personal");
  await page.getByRole("button", { name: "New login" }).first().click();
  // The form gives its first field the keys itself; typing straight away is what stopped the glide.
  await page.keyboard.type("alex", { delay: 30 });
  await expect(page.getByLabel("Value of Username")).toHaveValue("alex");
  await expectWholeAtRest(page, "New login");
  await expect(page.getByRole("button", { name: "Save", exact: true })).toBeInViewport({ ratio: 1 });
});

test("a row a little wider than the screen comes to rest on a column's edge, never part-way through one (#830)", async ({ page }) => {
  await open(page, "#/secrets/vault/personal");
  await page.getByRole("button", { name: "New login" }).first().click();
  await expectWholeAtRest(page, "New login");
  // A sideways swipe back and forth settles on column edges too.
  await page.mouse.move(700, 600);
  await page.mouse.wheel(-200, 0);
  await expect.poll(async () => (await placement(page, "New login")).first).toBeGreaterThanOrEqual((await placement(page, "New login")).sidebar - 0.5);
  await page.mouse.wheel(200, 0);
  await expectWholeAtRest(page, "New login");
});

/** The box of the strip column whose top window is titled `title`, in screen pixels. */
function columnBox(page: Page, title: string) {
  return page.evaluate((name) => {
    const column = [...document.querySelectorAll<HTMLElement>(".sh-window-track > .sh-column")]
      .find((element) => !element.hidden && element.querySelector(".ui-window-host")?.textContent?.includes(name));
    const box = column!.getBoundingClientRect();
    return { left: box.left, right: box.right, width: box.width };
  }, title);
}

/** The centre of the column handle on the right edge of the column titled `title`. */
function edgeHandle(page: Page, title: string) {
  return page.evaluate((name) => {
    const column = [...document.querySelectorAll<HTMLElement>(".sh-window-track > .sh-column")]
      .find((element) => !element.hidden && element.querySelector(".ui-window-host")?.textContent?.includes(name))!;
    const right = column.getBoundingClientRect().right;
    const handle = [...document.querySelectorAll<HTMLElement>(".sh-window-track > .sh-window-divider")]
      .map((element) => element.getBoundingClientRect()).filter((box) => box.width > 0)
      .sort((a, b) => Math.abs((a.left + a.right) / 2 - right) - Math.abs((b.left + b.right) / 2 - right))[0]!;
    return { x: (handle.left + handle.right) / 2, y: (handle.top + handle.bottom) / 2, right };
  }, title);
}

/**
 * Drags the right edge of the column titled `title` through `steps` (pixels from where it starts), and checks at every step
 * that the edge is where the pointer put it, within 1 px. The handle snaps on purpose within 10 px of a third, a half and two
 * thirds of its span (split-handle.ts), so each test's steps stay clear of those. Answers the edge's width at the last step
 * and after the release, which draws from the saved width.
 */
async function dragEdge(page: Page, title: string, steps: readonly number[]): Promise<{ dragged: number; saved: number }> {
  const handle = await edgeHandle(page, title);
  const offset = handle.x - handle.right;
  await page.mouse.move(handle.x, handle.y);
  await page.mouse.down();
  let dragged = 0;
  for (const step of steps) {
    const x = handle.x + step;
    await page.mouse.move(x, handle.y);
    // The handle draws on the next frame; wait for it, then hold it to the pointer.
    await expect.poll(async () => Math.abs((await columnBox(page, title)).right - (x - offset)), { message: `edge at pointer ${x}` }).toBeLessThanOrEqual(1);
    dragged = (await columnBox(page, title)).width;
  }
  await page.mouse.up();
  await expect.poll(async () => Math.abs((await columnBox(page, title)).width - dragged), { message: "the saved width is the dragged width" }).toBeLessThanOrEqual(1);
  return { dragged, saved: (await columnBox(page, title)).width };
}

/** The strip's box on screen. */
const stripBox = (page: Page) => page.locator(".sh-window-strip").evaluate((element) => {
  const box = element.getBoundingClientRect();
  return { left: box.left, right: box.right, width: box.width };
});

test("New login's layout width is unchanged, and its displayed width fills the rest of the last screen (#830)", async ({ page }) => {
  await open(page, "#/secrets/vault/personal");
  await page.getByRole("button", { name: "New login" }).first().click();
  await expectWholeAtRest(page, "New login");
  const strip = await stripBox(page);
  const vault = await columnBox(page, "Personal");
  const login = await columnBox(page, "New login");
  // At rest the vault starts on the strip's edge and is drawn at its layout width, 0.3 of the row (index.ts `follow`).
  expect(Math.abs(vault.left - strip.left)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(vault.width - strip.width * 0.3)).toBeLessThanOrEqual(1);
  // New login fills the rest of the screen: no bare backdrop after it. Its layout width, half the row, is what it is drawn at
  // least; the widening is display only and is never saved (layout.test.ts checks the layout itself).
  expect(Math.abs(login.right - strip.right)).toBeLessThanOrEqual(0.5);
  expect(Math.abs(login.width - (strip.width - vault.width))).toBeLessThanOrEqual(1);
  expect(login.width).toBeGreaterThanOrEqual(strip.width * 0.5 - 1);
});

test("dragging a column's edge follows the pointer on a row that fits (#830)", async ({ page }) => {
  await open(page, "#/secrets/vault/personal");
  await expect(page.locator(".sh-window-track > .sh-column:not([hidden])")).toHaveCount(2);
  // The vaults list starts at 441 of 1176 px (0.3 and 0.5, stretched to fill); its snap at a third is 392.
  await dragEdge(page, "Secrets", [-10, -20, -30, 0, 10, 20, 40, 60, 80, 60]);
});

test("dragging a column's edge follows the pointer on a row wider than the screen, and New login fills the rest (#830)", async ({ page }) => {
  await open(page, "#/secrets/vault/personal");
  await page.getByRole("button", { name: "New login" }).first().click();
  await expectWholeAtRest(page, "New login");
  // The vault starts at 352.8 px; its edge's snap at a third of the screen is 392. Its right edge is New login's left edge, the
  // edge of the widened window.
  const { saved } = await dragEdge(page, "Personal", [-10, -20, -40, -60, -80, -40, 0, 10, 20, 60, 80, 70]);
  // New login takes up the difference, so the last screen stays full: its drawn width is the rest of the screen, never less
  // than its unchanged layout width (half the row).
  const strip = await stripBox(page);
  const login = await columnBox(page, "New login");
  expect(Math.abs(login.width - (strip.width - saved))).toBeLessThanOrEqual(1);
  expect(Math.abs(login.right - strip.right)).toBeLessThanOrEqual(1);
  expect(login.width).toBeGreaterThanOrEqual(strip.width * 0.5 - 1);
});

/** The centres of the visible column handles, left to right, in screen pixels. */
const handleCentres = (page: Page) => page.evaluate(() =>
  [...document.querySelectorAll<HTMLElement>(".sh-window-track > .sh-window-divider")]
    .map((element) => element.getBoundingClientRect()).filter((box) => box.width > 0)
    .map((box) => (box.left + box.right) / 2).sort((a, b) => a - b));

test("a last screen that fits exactly gives New login no handle of its own, and a key step on the vault's edge follows (#830)", async ({ page }) => {
  await open(page, "#/secrets/vault/personal");
  await page.getByRole("button", { name: "New login" }).first().click();
  await expectWholeAtRest(page, "New login");
  const strip = await stripBox(page);
  // A double click resets the vault's edge to half the screen, so the vault and New login share the last screen exactly
  // and nothing is widened.
  const handle = await edgeHandle(page, "Personal");
  const offset = handle.x - handle.right;
  await page.mouse.dblclick(handle.x, handle.y);
  await expect.poll(async () => Math.abs((await columnBox(page, "Personal")).width - strip.width / 2), { message: "the vault reset to half" }).toBeLessThanOrEqual(1);
  // New login's right edge has no handle: one key step on it would leave it alone and widened to the whole screen.
  const login = await columnBox(page, "New login");
  expect((await handleCentres(page)).filter((x) => Math.abs(x - login.right) <= 4)).toEqual([]);
  // One step right on the vault's handle (focused as a keyboard user would reach it) moves its edge one step, and the edge
  // stays on the handle.
  const reset = await edgeHandle(page, "Personal");
  await page.evaluate(({ x, y }) => document.elementFromPoint(x, y)?.closest<HTMLElement>(".sh-window-divider")?.focus(), reset);
  await expect(page.locator(".sh-window-divider:focus")).toHaveCount(1);
  const before = await columnBox(page, "Personal");
  await page.keyboard.press("ArrowRight");
  await expect.poll(async () => (await columnBox(page, "Personal")).width - before.width, { message: "the vault widened one step" }).toBeGreaterThan(8);
  const after = await edgeHandle(page, "Personal");
  expect(Math.abs(after.x - after.right - offset)).toBeLessThanOrEqual(1);
  expect(Math.abs((await columnBox(page, "Personal")).width - before.width - 16)).toBeLessThanOrEqual(1);
});

test("a glide dropped before its first frame leaves nothing for a later key to jump back to (#830)", async ({ page }) => {
  await open(page, "#/secrets/vault/personal");
  // The press and a scroll that drops the glide run in one task, so the glide never draws a frame.
  const start = await page.evaluate(() => {
    const strip = document.querySelector<HTMLElement>(".sh-window-strip")!;
    const button = [...document.querySelectorAll<HTMLButtonElement>("button")]
      .find((element) => element.getClientRects().length > 0 && (element.getAttribute("aria-label") === "New login" || element.textContent?.trim() === "New login"))!;
    button.click();
    strip.scrollTo({ left: strip.scrollLeft, behavior: "instant" });
    return strip.scrollLeft;
  });
  const strip = page.locator(".sh-window-strip");
  // The row stands still: the glide was dropped.
  await expect.poll(() => strip.evaluate((element) => element.scrollLeft), { timeout: 2_000 }).toBe(start);
  // Later, a click into the new window's field (a mouse press on content keeps a running glide's aim) and a key there.
  // A key with no text, so the browser has no caret to bring into view: only a stale aim could move the row.
  await page.getByLabel("Value of Username").click({ position: { x: 10, y: 10 } });
  await page.keyboard.press("Shift");
  await expect.poll(() => strip.evaluate((element) => element.scrollLeft), { timeout: 2_000 }).toBe(start);
});
