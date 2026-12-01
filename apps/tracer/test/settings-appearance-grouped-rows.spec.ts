/** Appearance choice groups use the shared inset card in Themes and Layout at desktop and phone sizes. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("appearance-settings");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;
/** Appearance Settings pages whose rows this spec measures. */
const pages = [
  { id: "themes", title: "Themes" },
  { id: "layout", title: "Layout" },
] as const;

/** Opens and centers one Appearance window before measuring or taking its screenshot. */
async function openPage(page: Page, theme: string, id: string): Promise<void> {
  const windowId = `s-appearance-${id}`;
  const settings = page.locator(`.ui-window[data-window-id="${windowId}"]`);
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0&at=appearance.${id}`);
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
      throw new Error("Camera did not settle on the requested Appearance window");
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
  test(`${item.title} uses grouped choice cards in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      const settings = page.locator(`.ui-window[data-window-id="s-appearance-${item.id}"]`);
      const lists = settings.locator(".ui-sp-list");
      await expect(lists.first()).toBeVisible();
      expect(await lists.count()).toBeGreaterThan(0);
      expect(await settings.locator(".ui-sp-list.ui-row-card").count(), "every Appearance choice group is a card").toBe(await lists.count());
      const measurements = await settings.locator(".ui-sp-list.ui-row-card").evaluateAll((nodes) => nodes.map((node) => {
        const lineCount = (element: HTMLElement): number => {
          const range = document.createRange();
          range.selectNodeContents(element);
          return new Set([...range.getClientRects()].filter((rect) => rect.width > 0).map((rect) => Math.round(rect.top * 10) / 10)).size;
        };
        const card = node as HTMLElement;
        const section = card.parentElement!;
        const bounds = card.getBoundingClientRect();
        const sectionBounds = section.getBoundingClientRect();
        const border = Number.parseFloat(getComputedStyle(card).borderLeftWidth) + Number.parseFloat(getComputedStyle(card).borderRightWidth);
        const rows = [...card.querySelectorAll<HTMLElement>(":scope > .ui-sp-row")].map((row) => {
          const label = row.querySelector<HTMLElement>(".ui-sp-label, .cl-colour-label")!;
          const hint = row.querySelector<HTMLElement>(".ui-sp-hint");
          const first = row.firstElementChild as HTMLElement | null;
          const last = row.lastElementChild as HTMLElement | null;
          return {
            width: row.getBoundingClientRect().width,
            height: row.getBoundingClientRect().height,
            separator: getComputedStyle(row, "::after").height,
            tint: row.classList.contains("ui-list-tint"),
            labelLines: lineCount(label),
            labelOverflow: label.scrollWidth - label.clientWidth,
            hint: hint?.textContent?.trim() ?? "",
            textInset: first ? first.getBoundingClientRect().left - bounds.left - Number.parseFloat(getComputedStyle(card).borderLeftWidth) : 0,
            trailingInset: last ? bounds.right - Number.parseFloat(getComputedStyle(card).borderRightWidth) - last.getBoundingClientRect().right : 0,
          };
        });
        const note = card.nextElementSibling instanceof HTMLElement && card.nextElementSibling.matches(".ui-row-card-note")
          ? card.nextElementSibling
          : undefined;
        const current = card.querySelector<HTMLElement>(".ui-sp-row[data-current]");
        return {
          width: bounds.width, sectionWidth: sectionBounds.width, border, rows,
          selectedHint: current?.dataset.hint?.trim() ?? "",
          selectedLabel: current?.dataset.label?.trim() ?? "",
          noteText: note?.textContent?.trim() ?? "",
          noteAfterCard: Boolean(note && note.getBoundingClientRect().top >= bounds.bottom - 1),
        };
      }));
      for (const [index, group] of measurements.entries()) {
        expect(group.rows.length, `group ${index} has rows`).toBeGreaterThan(0);
        expect(Math.abs(group.width - group.sectionWidth), `group ${index} fills its section`).toBeLessThanOrEqual(1);
        expect(group.rows.every((row) => row.tint), `group ${index} rows use the shared tint`).toBe(true);
        expect(group.rows.every((row) => row.labelLines === 1), `group ${index} labels stay on one line`).toBe(true);
        expect(group.rows.every((row) => row.labelOverflow <= 1), `group ${index} labels are not clipped`).toBe(true);
        expect(group.rows.every((row) => row.hint === ""), `group ${index} help is not a second row line`).toBe(true);
        if (group.selectedHint) {
          expect(group.noteText).toBe(`${group.selectedLabel}: ${group.selectedHint}`);
          expect(group.noteAfterCard, `group ${index} help follows the card`).toBe(true);
        }
        expect(group.rows.every((row) => Math.abs(row.width - (group.width - group.border)) <= 1), `group ${index} rows fill the card`).toBe(true);
        expect(group.rows.every((row) => row.textInset >= 11 && row.trailingInset >= 11), `group ${index} contents use the card inset`).toBe(true);
        expect(group.rows.slice(0, -1).every((row) => row.separator === "1px"), `group ${index} has hairline separators`).toBe(true);
        if (size.touch) expect(group.rows.every((row) => row.height >= 44), `group ${index} rows meet the touch target`).toBe(true);
      }
      await page.screenshot({ path: resolve(captures, `${item.id}-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
