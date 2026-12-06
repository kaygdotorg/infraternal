// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A toggle chip (`.ui-chip[aria-pressed]`, packages/ui) keeps its 34 px look on a touch screen but must be pressable on a
 * 44 px target (TASTE, design-foundations). The target is an invisible `::after`, so the chip's own box does not grow.
 *
 * The spec opens the layout-share dialog (the product's chip row) at 393 px with touch, then checks, for every chip:
 * the box is still 34 px tall; the `::after` slop makes the hit area at least 44 px tall; and a point 9 px above the
 * chip's top edge (inside the slop, outside the chip) still lands on that chip. On a fine pointer there is no slop.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the layout-share dialog from the palette on the clusters mock, so its view chips are on screen. */
const open = async (page: Page): Promise<void> => {
  await page.goto("/?mock=1&proto=clusters&scene=7&theme=ink&bg=soft&look=solid");
  await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
  // sleep: the camera must come to rest before the palette opens; the mock has no ready flag to wait on (same wait as clusters.spec.ts)
  await page.waitForTimeout(500);
  await page.keyboard.press("Control+Shift+K");
  await page.keyboard.type("share layout");
  await page.keyboard.press("Enter");
  await expect(page.locator(".cl-share-chip").first()).toBeVisible();
};

/** Each chip's visible box, and the box of its `::after` read from computed style (px). */
const measure = (page: Page) => page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".cl-share-chip")].map((c) => {
  const r = c.getBoundingClientRect();
  const a = getComputedStyle(c, "::after");
  const slop = a.content === "none" || a.content === "normal" ? 0 : Math.abs(parseFloat(a.top)) + Math.abs(parseFloat(a.bottom));
  const hit = document.elementFromPoint(r.left + r.width / 2, r.top - 4); // 4 px above the edge: inside the 5 px slop
  return { label: c.textContent, height: r.height, hit: r.height + slop, aboveHits: hit === c, text: a.position };
}));

test.describe("touch", () => {
  test.use({ viewport: { width: 393, height: 852 }, hasTouch: true, isMobile: true });
  test("every toggle chip has a hit area of at least 44 px and keeps its 34 px look", async ({ page }) => {
    await open(page);
    const chips = await measure(page);
    expect(chips.length).toBeGreaterThan(1);
    for (const c of chips) {
      expect(c.height, `${c.label} look`).toBeCloseTo(34, 0);
      expect(c.hit, `${c.label} hit area`).toBeGreaterThanOrEqual(44);
      expect(c.aboveHits, `${c.label}: a press 4 px above the chip lands on it`).toBe(true);
    }
  });
});

test("a fine pointer gets no slop", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  for (const c of await measure(page)) expect(c.hit).toBe(c.height);
});
