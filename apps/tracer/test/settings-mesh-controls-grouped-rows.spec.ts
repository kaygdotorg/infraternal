/** Mesh Keys and Names controls use the shared inset card and full-width setting rows. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { expectInlineSettingCard } from "./settings-card-row-audit";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("mesh-settings-controls");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** Mesh Settings pages whose rows this spec measures. */
const pages = [
  { id: "keys", title: "Keys", count: 3 },
  { id: "names", title: "Names", count: 1 },
] as const;

/** Opens and centers one Mesh Settings window before measuring or taking its screenshot. */
async function openPage(page: Page, theme: string, id: string): Promise<void> {
  const windowId = `s-mesh-${id}`;
  const settings = page.locator(`.ui-window[data-window-id="${windowId}"]`);
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0&at=mesh.${id}`);
  await expect(settings).toBeVisible({ timeout: 20_000 });
  await expect.poll(() => page.evaluate(() => (window as unknown as { __tracerClusters: { activeWindow(): string | undefined } }).__tracerClusters.activeWindow())).toBe(windowId);
  await page.evaluate(async (id) => {
    const probe = (window as unknown as { __tracerClusters: { camera(): { cx: number; cy: number; z: number; tx: number; ty: number }; setCamera(cx: number, cy: number, z: number): void } }).__tracerClusters;
    const read = (): number[] => { const camera = probe.camera(); return [camera.cx, camera.cy, camera.z, camera.tx, camera.ty]; };
    const frame = (): Promise<void> => new Promise((resolve) => requestAnimationFrame(() => resolve()));
    const settle = async (): Promise<void> => {
      let previous = read(), still = 0;
      for (let count = 0; count < 120; count++) {
        await frame();
        const next = read();
        still = next.every((value, index) => Math.abs(value - previous[index]!) < 0.01) ? still + 1 : 0;
        if (still >= 8) return;
        previous = next;
      }
      throw new Error("Camera did not settle on the requested Mesh Settings window");
    };
    await settle();
    const target = document.querySelector<HTMLElement>(`.ui-window[data-window-id="${id}"]`)!;
    const viewport = document.querySelector<HTMLElement>(".cl-viewport")!;
    const targetRect = target.getBoundingClientRect(), viewportRect = viewport.getBoundingClientRect(), camera = probe.camera();
    const offsetX = (targetRect.left + targetRect.width / 2 - (viewportRect.left + viewportRect.width / 2)) / camera.z;
    const offsetY = (targetRect.top + targetRect.height / 2 - (viewportRect.top + viewportRect.height / 2)) / camera.z;
    probe.setCamera(camera.cx + offsetX, camera.cy + offsetY, camera.z);
    await settle();
  }, windowId);
  await expect(settings).toBeInViewport({ ratio: 0.25 });
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
}

for (const item of pages) for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`${item.title} controls use a grouped card in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openPage(page, theme, item.id);
      const settings = page.locator(`.ui-window[data-window-id="s-mesh-${item.id}"]`);
      const card = settings.locator(".ui-setting-list.ui-row-card");
      await expect(card).toBeVisible();
      await expectInlineSettingCard(card);
      const rows = card.locator(":scope > .ui-setting.ui-list-tint");
      await expect(rows).toHaveCount(item.count);
      if (item.id === "keys") {
        const facts = settings.locator(".ui-sp section:has(.ui-kv.ui-row-card) .ui-kv.ui-row-card");
        await expect(facts).toBeVisible();
        await expect(facts.locator(":scope > .ui-kv-row.ui-list-tint")).toHaveCount(2);
      }
      const metrics = await card.evaluate((element) => {
        const cardBounds = element.getBoundingClientRect(), cardStyle = getComputedStyle(element);
        return {
          cardWidth: cardBounds.width,
          cardBorders: Number.parseFloat(cardStyle.borderLeftWidth) + Number.parseFloat(cardStyle.borderRightWidth),
          rows: [...element.querySelectorAll<HTMLElement>(":scope > .ui-setting")].map((row) => ({
            width: row.getBoundingClientRect().width,
            height: row.getBoundingClientRect().height,
            separator: getComputedStyle(row, "::after").height,
          })),
        };
      });
      expect(metrics.rows.every((row) => Math.abs(row.width - (metrics.cardWidth - metrics.cardBorders)) <= 1)).toBe(true);
      expect(metrics.rows.slice(0, -1).every((row) => row.separator === "1px")).toBe(true);
      if (size.touch) expect(metrics.rows.every((row) => row.height >= 44)).toBe(true);
      await page.screenshot({ path: resolve(captures, `${item.id}-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
