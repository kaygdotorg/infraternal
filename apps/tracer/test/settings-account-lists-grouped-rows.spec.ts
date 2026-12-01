/** Settings Apps and Devices lists use one shared card with full-width rows. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { expectInlineSettingCard } from "./settings-card-row-audit";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("account-settings-lists");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** Account Settings pages whose list rows this spec measures. */
const pages = [
  { id: "apps", title: "Apps", window: "s-you-apps" },
  { id: "devices", title: "Devices", window: "s-you-devices" },
] as const;

/** Opens and centers one account Settings window before taking a screenshot. */
async function openPage(page: Page, theme: string, item: typeof pages[number]): Promise<void> {
  const settings = page.locator(`.ui-window[data-window-id="${item.window}"]`);
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0&at=you.${item.id}`);
  await expect(settings).toBeVisible({ timeout: 20_000 });
  await expect.poll(() => page.evaluate(() => (window as unknown as { __tracerClusters: { activeWindow(): string | undefined } }).__tracerClusters.activeWindow())).toBe(item.window);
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
      throw new Error("Camera did not settle on the requested account Settings window");
    };
    await settle();
    const target = document.querySelector<HTMLElement>(`.ui-window[data-window-id="${id}"]`)!;
    const viewport = document.querySelector<HTMLElement>(".cl-viewport")!;
    const targetRect = target.getBoundingClientRect(), viewportRect = viewport.getBoundingClientRect(), camera = probe.camera();
    const offsetX = (targetRect.left + targetRect.width / 2 - (viewportRect.left + viewportRect.width / 2)) / camera.z;
    const offsetY = (targetRect.top + targetRect.height / 2 - (viewportRect.top + viewportRect.height / 2)) / camera.z;
    probe.setCamera(camera.cx + offsetX, camera.cy + offsetY, camera.z);
    await settle();
  }, item.window);
  await expect(settings).toBeInViewport({ ratio: 0.5 });
  await page.evaluate(() => document.fonts.ready);
  await page.addStyleTag({ content: ".test-double-badge, .cl-mockup, .perf-hud, .ui-toast { display: none !important; }" });
}

for (const item of pages) for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`${item.title} lists use grouped cards in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openPage(page, theme, item);
      const settings = page.locator(`.ui-window[data-window-id="${item.window}"]`);
      const settingCard = settings.locator(".ui-setting-list.ui-row-card");
      const listCard = settings.locator(".ui-sp-devices.ui-row-card");
      await expect(settingCard).toBeVisible();
      await expect(listCard).toBeVisible();
      await expectInlineSettingCard(settingCard);
      const groups = await settings.locator(".ui-row-card").evaluateAll((nodes) => nodes.map((node) => {
        const card = node as HTMLElement;
        const bounds = card.getBoundingClientRect(), style = getComputedStyle(card);
        const rows = [...card.children].map((child) => {
          const row = child as HTMLElement, rect = row.getBoundingClientRect();
          return { width: rect.width, height: rect.height, tinted: row.classList.contains("ui-list-tint"), separator: getComputedStyle(row, "::after").height };
        });
        return { width: bounds.width, borders: Number.parseFloat(style.borderLeftWidth) + Number.parseFloat(style.borderRightWidth), rows };
      }));
      expect(groups.length).toBeGreaterThanOrEqual(2);
      for (const [group, card] of groups.entries()) {
        expect(card.rows.length, `card ${group} has rows`).toBeGreaterThan(0);
        expect(card.rows.every((row) => row.tinted), `card ${group} rows use the shared tint`).toBe(true);
        expect(card.rows.every((row) => Math.abs(row.width - (card.width - card.borders)) <= 1), `card ${group} rows fill its width`).toBe(true);
        expect(card.rows.slice(0, -1).every((row) => row.separator === "1px"), `card ${group} has hairline separators`).toBe(true);
        if (size.touch) expect(card.rows.every((row) => row.height >= 44), `card ${group} meets the touch target`).toBe(true);
      }
      await page.screenshot({ path: resolve(captures, `${item.id}-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
