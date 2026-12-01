/** Terminal Scrollback and Multiplexer use an inset card for their shared setting rows at desktop and phone sizes. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { expectInlineSettingCard } from "./settings-card-row-audit";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("terminal-settings");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** Terminal Settings pages whose grouped controls this spec measures. */
const pages = [
  { id: "scrollback", title: "Scrollback", setting: "scrollback-lines" },
  { id: "multiplexer", title: "Multiplexer", setting: "multiplexer-offer" },
] as const;

/** Opens one backed Terminal settings window and centers it before the screenshot. */
async function openSetting(page: Page, theme: string, id: string): Promise<void> {
  const windowId = `s-terminal-${id}`;
  const settings = page.locator(`.ui-window[data-window-id="${windowId}"]`);
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0&at=terminal.${id}`);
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
      throw new Error("Camera did not settle on the requested Terminal settings window");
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

for (const item of pages) for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`${item.title} uses a grouped setting card in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openSetting(page, theme, item.id);
      const card = page.locator(`.ui-window[data-window-id="s-terminal-${item.id}"] .ui-setting-list.ui-row-card`);
      const row = card.locator(`.ui-setting.ui-list-tint[data-setting="${item.setting}"]`);
      await expect(card).toBeVisible();
      await expect(row).toBeVisible();
      await expectInlineSettingCard(card);
      if (item.id === "scrollback") {
        const inline = await row.evaluate((element) => {
          const title = element.querySelector<HTMLElement>(".ui-setting-title")!.getBoundingClientRect();
          const control = element.querySelector<HTMLElement>(".ui-setting-control")!.getBoundingClientRect();
          const note = element.parentElement!.nextElementSibling?.matches(".ui-row-card-note") ? element.parentElement!.nextElementSibling as HTMLElement : null;
          return {
            layout: (element as HTMLElement).dataset.layout,
            sameLine: Math.abs((title.top + title.height / 2) - (control.top + control.height / 2)) <= 2,
            noteText: note?.textContent?.trim() ?? "",
            noteAfterRow: Boolean(note && note.getBoundingClientRect().top >= element.parentElement!.getBoundingClientRect().bottom - 1),
            rowHasExplanation: Boolean(element.querySelector(".ui-setting-explain")),
            rowHasRange: Boolean(element.querySelector(".ui-setting-caption")),
          };
        });
        expect(inline.layout, "Scrollback label and number share a compact row").toBe("inline");
        expect(inline.sameLine, "Scrollback label and number share one line").toBe(true);
        expect(inline.noteText).toContain("How many lines each terminal keeps");
        expect(inline.noteText).toContain("Default 10000");
        expect(inline.noteAfterRow, "explanation and range follow the card").toBe(true);
        expect(inline.rowHasExplanation).toBe(false);
        expect(inline.rowHasRange).toBe(false);
      }
      const measurements = await card.evaluate((element) => {
        const row = element.querySelector<HTMLElement>(".ui-setting.ui-list-tint")!;
        const cardRect = element.getBoundingClientRect(), rowRect = row.getBoundingClientRect(), style = getComputedStyle(element);
        return {
          cardWidth: cardRect.width,
          borderWidth: Number.parseFloat(style.borderLeftWidth) + Number.parseFloat(style.borderRightWidth),
          rowWidth: rowRect.width,
          rowHeight: rowRect.height,
          fill: style.backgroundColor,
        };
      });
      expect(measurements.cardWidth).toBeGreaterThan(0);
      expect(Math.abs(measurements.rowWidth - (measurements.cardWidth - measurements.borderWidth))).toBeLessThanOrEqual(1);
      expect(measurements.fill).not.toBe("rgba(0, 0, 0, 0)");
      if (size.touch) expect(measurements.rowHeight).toBeGreaterThanOrEqual(44);
      await page.screenshot({ path: resolve(captures, `${item.id}-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
