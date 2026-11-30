/** The shared keyboard-shortcut view uses one inset card per area, with full-width rows and touch-sized targets. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

const captures = tracerEvidencePath("shortcuts");
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`Keyboard shortcuts uses grouped cards in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
    test.setTimeout(120_000);
    await mkdir(captures, { recursive: true });
    const context = await browser.newContext({
      viewport: { width: size.width, height: size.height },
      hasTouch: size.touch,
      isMobile: size.touch,
      deviceScaleFactor: size.dpr,
    });
    const page = await context.newPage();
    try {
      await page.goto(`/?mock=1&proto=clusters&scene=1&theme=${theme}&bg=none&sessions=1`);
      await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
      await page.waitForTimeout(1_200);
      await page.evaluate(() => (window as unknown as { __tracerClusters: { flyView(id: string): void } }).__tracerClusters.flyView("console"));
      await page.waitForTimeout(1_500);
      await page.keyboard.press("Control+Shift+Slash");
      const panel = page.locator(".ui-shortcuts");
      await expect(panel).toBeVisible();
      await expect.poll(() => panel.evaluate((node) => getComputedStyle(node).clipPath)).toBe("none");
      await expect(panel.locator(".ui-shortcuts-title").first()).toBeVisible();
      await expect(panel.locator(".ui-shortcuts-list > .ui-shortcuts-row").first()).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });

      const groups = await panel.locator(".ui-shortcuts-section").evaluateAll((sections) => sections.map((section) => {
        const heading = section.querySelector<HTMLElement>(".ui-shortcuts-title")!;
        const card = section.querySelector<HTMLElement>(".ui-shortcuts-list.ui-row-card")!;
        const rows = [...card.querySelectorAll<HTMLElement>(".ui-shortcuts-row.ui-list-tint")];
        const cardRect = card.getBoundingClientRect();
        return {
          headingBottom: heading.getBoundingClientRect().bottom,
          cardTop: cardRect.top,
          cardWidth: cardRect.width,
          cardBorders: Number.parseFloat(getComputedStyle(card).borderLeftWidth) + Number.parseFloat(getComputedStyle(card).borderRightWidth),
          rowWidths: rows.map((row) => row.getBoundingClientRect().width),
          rowHeights: rows.map((row) => row.getBoundingClientRect().height),
          separators: rows.slice(0, -1).map((row) => getComputedStyle(row, "::after").height),
        };
      }));
      expect(groups.length, "each shortcut area has its own card").toBeGreaterThanOrEqual(2);
      for (const [index, group] of groups.entries()) {
        expect(group.cardWidth, `area ${index}: card has width`).toBeGreaterThan(0);
        expect(group.cardTop, `area ${index}: heading comes before its card`).toBeGreaterThan(group.headingBottom - 1);
        expect(group.rowWidths.length, `area ${index}: card has rows`).toBeGreaterThan(0);
        expect(group.rowWidths.every((width) => Math.abs(width - (group.cardWidth - group.cardBorders)) <= 1), `area ${index}: rows fill the card inside its border`).toBe(true);
        expect(group.separators.every((height) => height === "1px"), `area ${index}: separators are hairlines`).toBe(true);
        if (size.touch) expect(group.rowHeights.every((height) => height >= 44), `area ${index}: rows meet the touch target`).toBe(true);
      }
      await page.screenshot({ path: resolve(captures, `shortcuts-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
