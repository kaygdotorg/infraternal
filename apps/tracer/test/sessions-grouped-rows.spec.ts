/** Console session groups use the shared inset card and tint the full row. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("sessions-grouped-rows");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`Console session groups use inset cards in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=1`);
      await expect(page.locator("[data-view='console'] .ui-window")).toHaveCount(4, { timeout: 20_000 });
      const pop = page.locator(".cl-sx-pop");
      await expect(pop).toBeVisible({ timeout: 20_000 });
      const groups = pop.locator(".cl-sx-group");
      await expect(groups).toHaveCount(3);
      await expect(pop.locator(".cl-sx-eyebrow")).toHaveText(["Open", "Detached", "Exited"]);
      const cards = pop.locator(".cl-sx-group > .cl-sx-list.ui-row-card");
      const metrics = await cards.evaluateAll((elements) => elements.map((element) => {
        const card = element.getBoundingClientRect(), style = getComputedStyle(element);
        const borders = Number.parseFloat(style.borderLeftWidth) + Number.parseFloat(style.borderRightWidth);
        const rows = [...element.querySelectorAll<HTMLElement>(":scope > .cl-sx-row")];
        return { cardWidth: card.width, borders, rows: rows.map((row) => ({ width: row.getBoundingClientRect().width, height: row.getBoundingClientRect().height, tinted: row.classList.contains("ui-list-tint") })) };
      }));
      expect(metrics.every(({ rows }) => rows.length > 0 && rows.every((row) => row.tinted))).toBe(true);
      expect(metrics.every(({ cardWidth, borders, rows }) => rows.every((row) => Math.abs(row.width - (cardWidth - borders)) <= 1))).toBe(true);
      const current = pop.locator(".cl-sx-row[data-current]");
      await expect(current).toHaveAttribute("data-selected", "true");
      expect(await current.evaluate((row) => getComputedStyle(row).backgroundColor)).not.toBe("rgba(0, 0, 0, 0)");
      if (size.touch) expect(metrics.flatMap(({ rows }) => rows).every((row) => row.height >= 44)).toBe(true);
      else {
        const hovered = pop.locator(".cl-sx-row:not([data-selected])").first();
        await hovered.hover();
        await expect.poll(() => hovered.evaluate((row) => getComputedStyle(row).backgroundColor)).not.toBe("rgba(0, 0, 0, 0)");
      }
      await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
      await page.screenshot({ path: resolve(captures, `sessions-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
