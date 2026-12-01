/** The shared key/value list gives every section its own card, across Details and Settings pages. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { settled } from "./glass-settled";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("key-value");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** Settings pages whose key/value rows this spec measures. */
const pages = [
  { route: "you.passkeys", title: "Passkeys" },
  { route: "you.recovery", title: "Recovery" },
  { route: "mesh.keys", title: "Keys" },
  { route: "mesh.access", title: "Access" },
  { route: "mesh.networks", title: "Networks", query: "&routes=1" },
  { route: "mesh.connections", title: "Connections" },
  { route: "machines.updates", title: "Updates" },
  { route: "sharing.published-services", title: "Published Services" },
  { route: "about.licences", title: "Licences" },
] as const;

/** Opens and centers one Settings window before measuring or taking its screenshot. */
async function openSettings(page: Page, theme: string, route: string, extra = ""): Promise<void> {
  const windowId = `s-${route.replaceAll(".", "-")}`;
  const settings = page.locator(`.ui-window[data-window-id="${windowId}"]`);
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0${extra}&at=${route}`);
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
      throw new Error("Camera did not settle on the requested Settings window");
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
  await expect(settings).toBeInViewport({ ratio: 0.5 });
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
}

/** Opens Details from the visible window pill; this is the same shared list used by every fact panel. */
async function openDetails(page: Page, theme: string, size: typeof sizes[number]): Promise<void> {
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0`);
  await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
  const targetId = size.touch ? "w-build-01" : "w-nix-cache";
  const pill = page.locator(`.ui-window[data-window-id="${targetId}"] .ui-window-pill`);
  await expect(pill).toBeVisible();
  await pill.click();
  await expect(page.locator(".canvas-popover .ui-kv-row.ui-list-tint").first()).toBeVisible();
  await expect(page.locator(".canvas-popover")).toHaveAttribute("data-glass-under", /./);
  await settled(page, ".canvas-popover");
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
}

for (const item of pages) for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`${item.title} key/value rows use grouped cards in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openSettings(page, theme, item.route, "query" in item ? item.query : "");
      const settings = page.locator(`.ui-window[data-window-id="s-${item.route.replaceAll(".", "-")}"]`);
      const rows = settings.locator(".ui-kv-row");
      await expect(rows.first()).toBeVisible();
      const cards = settings.locator(".ui-kv.ui-row-card, .ui-kv-rows.ui-row-card");
      await expect(cards.first()).toBeVisible();
      const measurements = await rows.evaluateAll((nodes) => nodes.map((node) => {
        const row = node as HTMLElement;
        const card = row.parentElement!;
        const cardBounds = card.getBoundingClientRect(), rowBounds = row.getBoundingClientRect();
        const cardStyle = getComputedStyle(card), rowStyle = getComputedStyle(row, "::after");
        return {
          cardWidth: cardBounds.width,
          cardBorders: Number.parseFloat(cardStyle.borderLeftWidth) + Number.parseFloat(cardStyle.borderRightWidth),
          rowWidth: rowBounds.width,
          rowHeight: rowBounds.height,
          tinted: row.classList.contains("ui-list-tint"),
          separator: rowStyle.height,
          lastInCard: !row.nextElementSibling?.classList.contains("ui-kv-row"),
        };
      }));
      expect(measurements.length).toBeGreaterThan(0);
      for (const [index, row] of measurements.entries()) {
        expect(row.tinted, `row ${index} uses the shared tint`).toBe(true);
        expect(Math.abs(row.rowWidth - (row.cardWidth - row.cardBorders)), `row ${index} fills its card`).toBeLessThanOrEqual(1);
        if (!row.lastInCard) {
          expect(row.separator, `row ${index} has an inset hairline`).toBe("1px");
        }
        if (size.touch) expect(row.rowHeight, `row ${index} meets the touch target`).toBeGreaterThanOrEqual(44);
      }
      await page.screenshot({ path: resolve(captures, `${item.route.replaceAll(".", "-")}-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`Window Details key/value rows use a grouped card in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openDetails(page, theme, size);
      const rows = page.locator(".canvas-popover .ui-kv-row.ui-list-tint");
      await expect(rows.first()).toBeVisible();
      const measurements = await rows.evaluateAll((nodes) => nodes.map((node) => {
        const row = node as HTMLElement, card = row.parentElement!;
        const cardBounds = card.getBoundingClientRect(), rowBounds = row.getBoundingClientRect();
        return {
          cardWidth: cardBounds.width,
          cardBorders: Number.parseFloat(getComputedStyle(card).borderLeftWidth) + Number.parseFloat(getComputedStyle(card).borderRightWidth),
          rowWidth: rowBounds.width,
          rowHeight: rowBounds.height,
          lastInCard: !row.nextElementSibling?.classList.contains("ui-kv-row"),
          separator: getComputedStyle(row, "::after").height,
        };
      }));
      for (const [index, row] of measurements.entries()) {
        expect(Math.abs(row.rowWidth - (row.cardWidth - row.cardBorders)), `row ${index} fills its card`).toBeLessThanOrEqual(1);
        if (!row.lastInCard) expect(row.separator, `row ${index} has a hairline`).toBe("1px");
        if (size.touch) expect(row.rowHeight, `row ${index} meets the touch target`).toBeGreaterThanOrEqual(44);
      }
      await page.screenshot({ path: resolve(captures, `details-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
