// SPDX-License-Identifier: AGPL-3.0-only
/** Measures the Settings window title and the parent navigation that replaces the top breadcrumb. */
import { expect, test, type Locator } from "playwright/test";

/** Identifies the Themes window in the shared Settings fixture. */
const themeWindow = '[data-window-id="s-appearance-themes"]';

/** Reads real baselines and the heading font's capital ink rather than aligning text boxes. */
async function measureTitle(pill: Locator) {
  return pill.evaluate((node) => {
    const title = node.querySelector<HTMLElement>(".ui-window-host")!;
    const detail = node.querySelector<HTMLElement>(".ui-window-session")!;
    const icon = node.querySelector(".ui-window-mark svg")!.getBoundingClientRect();
    const marker = (text: HTMLElement): number => {
      const point = document.createElement("span");
      point.style.cssText = "display:inline-block;width:0;height:0";
      text.append(point);
      const baseline = point.getBoundingClientRect().top;
      point.remove();
      return baseline;
    };
    const css = getComputedStyle(title);
    const canvas = document.createElement("canvas").getContext("2d")!;
    canvas.font = `${css.fontWeight} ${css.fontSize} ${css.fontFamily}`;
    const cap = canvas.measureText("H").actualBoundingBoxAscent;
    const baseline = marker(title);
    return { gap: Math.abs(baseline - marker(detail)), icon: Math.abs(icon.top + icon.height / 2 - (baseline - cap / 2)) };
  });
}

for (const [width, height] of [[1440, 900], [393, 852]] as const) {
  test(`Settings title aligns and opens its parent at ${width}px`, async ({ browser }) => {
    const context = await browser.newContext({ viewport: { width, height }, hasTouch: width < 720, isMobile: width < 720, reducedMotion: "reduce" });
    try {
      const page = await context.newPage();
      await page.goto("/?mock=1&proto=clusters&scene=3&at=appearance.themes&contextbar=1");
      const pill = page.locator(`${themeWindow} .ui-window-pill`);
      await expect(pill).toBeInViewport({ timeout: 25_000 });
      await expect(pill.locator(".ui-window-session")).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      for (const split of [false, true]) {
        if (split) {
          await page.evaluate(async () => {
            await document.fonts.load('450 15px "Geist Sans"');
            document.documentElement.style.setProperty("--font-heading", '"Maple Mono NF", monospace');
            document.documentElement.style.setProperty("--font-ui", '"Geist Sans", sans-serif');
          });
        }
        const measured = await measureTitle(pill);
        expect(measured.gap, "title and context share a baseline").toBeLessThanOrEqual(0.75);
        expect(measured.icon, "icon centre follows the title's capital ink").toBeLessThanOrEqual(1);
      }
      await expect(page.locator(".top .cl-crumbs")).toHaveCount(0);
      await pill.press("Enter");
      const groups = page.getByRole("menu", { name: "Appearance" });
      await expect(groups).toBeVisible();
      await groups.getByRole("menuitem", { name: "All Settings" }).press("Enter");
      const parent = page.getByRole("menu", { name: "Settings" });
      await expect(parent).toBeVisible();
      await parent.getByRole("menuitem", { name: "About" }).press("Enter");
      await expect(page.locator('[data-window-id="s-about-version"] .ui-window-pill')).toBeInViewport();
    } finally { await context.close(); }
  });
}
