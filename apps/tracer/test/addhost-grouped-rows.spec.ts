/** Add-host discovery rows share an inset card, full-width tint and visible selection state. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("addhost-grouped-rows");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;

/** Opens the product add-host wizard on its discovery step. */
async function openWizard(page: Page, theme: string): Promise<void> {
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/bootstrap/reset");
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none`);
  await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
  await page.evaluate(() => window.dispatchEvent(new CustomEvent("tracer:canvas-action", { detail: { action: "canvas:addhost", source: "keyboard" } })));
  await expect(page.locator(".ah-page[data-page='discovery']")).toBeVisible({ timeout: 20_000 });
  await expect(page.locator(".ah-row[data-host='web-01']")).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
}

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`Add hosts rows use a grouped card in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openWizard(page, theme);
      await expect(page.locator(".ah-page[data-page='discovery'] > .ui-kv-group")).toHaveText("Hosts");
      const card = page.locator(".ah-page[data-page='discovery'] .ah-list.ui-row-card");
      await expect(card).toBeVisible();
      const rows = card.locator(":scope > .ah-row[data-host]");
      expect(await rows.count()).toBeGreaterThan(0);
      const selected = card.locator(":scope > .ah-row[data-host]:not(.is-added)").first();
      await selected.click();
      await expect(selected).toHaveAttribute("data-selected", "true");
      const metrics = await card.evaluate((element) => {
        const cardBounds = element.getBoundingClientRect(), cardStyle = getComputedStyle(element);
        const rows = [...element.querySelectorAll<HTMLElement>(":scope > .ah-row[data-host]")];
        return {
          cardWidth: cardBounds.width,
          cardBorders: Number.parseFloat(cardStyle.borderLeftWidth) + Number.parseFloat(cardStyle.borderRightWidth),
          rows: rows.map((row) => {
            const bounds = row.getBoundingClientRect();
            return { width: bounds.width, height: bounds.height, tinted: row.classList.contains("ui-list-tint") };
          }),
        };
      });
      expect(metrics.rows.every((row) => row.tinted)).toBe(true);
      expect(metrics.rows.every((row) => Math.abs(row.width - (metrics.cardWidth - metrics.cardBorders)) <= 1)).toBe(true);
      expect(await selected.evaluate((element) => getComputedStyle(element).backgroundColor)).not.toBe("rgba(0, 0, 0, 0)");
      if (size.touch) expect(metrics.rows.every((row) => row.height >= 44)).toBe(true);
      await page.locator(".ah-scroll").evaluate((element) => { element.scrollTop = 0; });
      await expect(page.locator(".ah-page[data-page='discovery'] > .ui-kv-group")).toBeInViewport();
      await page.screenshot({ path: resolve(captures, `addhost-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
