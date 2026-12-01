/**
 * Settings → Terminal → Typing keeps toolbar and shortcut rows in full-width grouped cards. This checks the approved row
 * treatment at desktop and touch sizes in Ink and Paper, including the card bounds, separators, and 44 px touch targets.
 * Screenshots are written outside the checkout for review.
 */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("typing");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** Selector for the Terminal → Typing Settings window. */
const windowSelector = '.ui-window[data-window-id="s-terminal-typing"]';

/** Opens the real Settings Typing window from its supported route and waits for both row groups to render. */
async function openTyping(page: import("playwright/test").Page, theme: string): Promise<void> {
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0&at=terminal.typing`);
  const settings = page.locator(windowSelector);
  await expect(settings).toBeVisible({ timeout: 20_000 });
  await expect(settings.locator(".ui-ts-list.ui-row-card").first()).toBeVisible();
  await expect(settings.locator(".ui-ss-list.ui-row-card").first()).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
}

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`Typing grouped cards fill the window in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openTyping(page, theme);
      const measurements = await page.locator(windowSelector).evaluate((root) => {
        const result = [] as Array<{
          list: string; cardLeft: number; cardRight: number; sectionLeft: number; sectionRight: number;
          rows: Array<{ left: number; right: number; height: number; divider: string; dividerLeft: string; dividerRight: string }>;
        }>;
        for (const list of root.querySelectorAll<HTMLElement>(".ui-ts-list.ui-row-card, .ui-ss-list.ui-row-card")) {
          const section = list.closest("section")!;
          const card = list.getBoundingClientRect(), group = section.getBoundingClientRect();
          const rows = [...list.querySelectorAll<HTMLElement>(":scope > .ui-list-tint")].map((row) => {
            const rect = row.getBoundingClientRect(), divider = getComputedStyle(row, "::after");
            return { left: rect.left, right: rect.right, height: rect.height, divider: divider.content, dividerLeft: divider.left, dividerRight: divider.right };
          });
          result.push({ list: list.className, cardLeft: card.left, cardRight: card.right, sectionLeft: group.left, sectionRight: group.right, rows });
        }
        return result;
      });

      expect(measurements.filter((group) => group.list.includes("ui-ts-list")), "toolbar groups use the shared card").not.toHaveLength(0);
      expect(measurements.filter((group) => group.list.includes("ui-ss-list")), "shortcut rows use the shared card").not.toHaveLength(0);
      for (const group of measurements) {
        expect(group.rows.length, `${group.list}: grouped rows render`).toBeGreaterThan(2);
        expect(Math.abs(group.cardLeft - group.sectionLeft), `${group.list}: card starts at the group's content edge`).toBeLessThanOrEqual(1);
        expect(Math.abs(group.cardRight - group.sectionRight), `${group.list}: card reaches the group's content edge`).toBeLessThanOrEqual(1);
        for (const [index, row] of group.rows.entries()) {
          expect(row.left, `${group.list} row ${index}: row fills the card`).toBeGreaterThanOrEqual(group.cardLeft);
          expect(row.right, `${group.list} row ${index}: row fills the card`).toBeLessThanOrEqual(group.cardRight);
          if (index < group.rows.length - 1) {
            expect(row.divider, `${group.list} row ${index}: has an inset hairline`).not.toBe("none");
            expect(parseFloat(row.dividerLeft), `${group.list} row ${index}: divider is inset`).toBeGreaterThan(0);
            expect(parseFloat(row.dividerRight), `${group.list} row ${index}: divider reaches the trailing edge`).toBe(0);
          } else expect(row.divider, `${group.list}: last row has no trailing separator`).toBe("none");
          if (size.touch) expect(row.height, `${group.list} row ${index}: touch target is at least 44 px`).toBeGreaterThanOrEqual(44);
        }
      }

      const paneOverflow = await page.locator(windowSelector).evaluate((root) => {
        const pane = root.querySelector<HTMLElement>(".ui-settings-pane")!;
        return pane.scrollWidth - pane.clientWidth;
      });
      expect(paneOverflow, "Typing rows stay within the window width").toBeLessThanOrEqual(1);
      await page.screenshot({ path: resolve(captures, `typing-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
