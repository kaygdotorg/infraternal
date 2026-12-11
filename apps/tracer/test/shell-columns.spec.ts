// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Closing a column must leave every window that is wholly in view with no side-fade mask and every row's words inside its card
 * (J1752 item 10, #691). The owner once closed the second of two columns and the first stayed behind a stale half-transparent mask.
 * This opens the three columns of Secrets, closes them from the front and from the back, and reads the result after the motion.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the Secrets list, its vault and one item, so the row has at least three columns (the console's own column may stay beside them). */
async function threeColumns(page: Page): Promise<void> {
  await page.setViewportSize({ width: 1500, height: 900 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/secrets");
  await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
  await page.locator(".sh-root .ui-window:visible").getByText("Personal", { exact: true }).first().click();
  await page.locator(".sh-root .ui-window:visible").getByText("Mail", { exact: true }).first().click();
  expect(await page.locator(".sh-window-track .sh-column:visible").count(), "Secrets, the vault and the item each have a column").toBeGreaterThanOrEqual(3);
}

/** For the windows wholly in view: every mask in use and every row whose words fall outside their card. */
function measure(): { masked: string[]; outside: string[] } {
  const strip = document.querySelector<HTMLElement>(".sh-window-strip")!.getBoundingClientRect();
  const masked: string[] = [], outside: string[] = [];
  for (const win of document.querySelectorAll<HTMLElement>(".sh-window-track .ui-window")) {
    const r = win.getBoundingClientRect();
    if (!r.width || r.left < strip.left - 1 || r.right > strip.right + 1) continue;
    const scroller = win.querySelector<HTMLElement>(".sh-body > :is(.sh-content, .sh-live-body)");
    const mask = scroller ? getComputedStyle(scroller).maskImage : "none";
    if (mask && mask !== "none") masked.push(mask.slice(0, 60));
    for (const row of win.querySelectorAll<HTMLElement>(".ui-grouped-leaf, .ui-kv-row")) {
      const card = row.closest<HTMLElement>(".ui-row-card");
      const words = row.querySelector<HTMLElement>(".ui-grouped-title, .ui-kv-key, span");
      if (!card || !words?.textContent?.trim() || !row.getClientRects().length) continue;
      const w = words.getBoundingClientRect(), c = card.getBoundingClientRect();
      if (w.left < c.left - 1 || w.right > c.right + 1 || Number(getComputedStyle(words).opacity) < 0.5) outside.push(words.textContent.trim().slice(0, 16));
    }
  }
  return { masked, outside };
}

for (const from of ["first", "last"] as const) {
  test(`closing the ${from} column each time leaves no stale mask and no clipped words`, async ({ page }) => {
    await threeColumns(page);
    for (let step = 0; step < 2; step++) {
      const columns = page.locator(".sh-window-track .sh-column:visible");
      const count = await columns.count();
      await (from === "first" ? columns.first() : columns.nth(count - 1)).getByRole("button", { name: "Close", exact: true }).first().click();
      // A list that a window follows may open its choice again beside itself, so the count is not asserted: only what the person sees.
      // The mask is written after the layout's reflow ends; poll until it reads clean instead of waiting a fixed time.
      await expect.poll(() => page.evaluate(measure), { timeout: 5000 }).toEqual({ masked: [], outside: [] });
    }
  });
}

test("on a phone the sidebar is a slide-over: the page moves aside and leaves a strip, and a tap on the strip closes it", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/secrets");
  await expect(page.locator(".sh-root[data-phone]")).toBeVisible({ timeout: 20_000 });
  await page.locator(".sh-dock").getByRole("button", { name: /^Show sidebar/ }).tap();
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toBeVisible();
  // D487 and kayg's slide-over (2026-12-09): the sidebar lies still under the page, as wide as the page's travel, 73 % of the screen;
  // the page keeps a 27 % strip at the right.
  const travel = Math.round(390 * 0.73);
  await expect.poll(() => page.evaluate(() => document.querySelector<HTMLElement>(".sh-root[data-phone] > .sh-main")!.getBoundingClientRect().left)).toBeCloseTo(travel, 0);
  const panel = await page.locator(".sh-root[data-phone] .sh-sidebar").boundingBox();
  expect(panel!.x).toBe(0);
  expect(panel!.width, "the sidebar reaches the strip").toBeCloseTo(travel, 0);
  await page.touchscreen.tap(375, 400);
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(0);
  await context.close();
});
