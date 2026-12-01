/** The Settings Profile sign-out row uses the shared inset card. */
import { mkdir } from "node:fs/promises";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Directory where this spec writes screenshots. */
const captures = tracerEvidencePath("settings-profile");
/** Desktop and phone viewports checked for each theme. */
const sizes = [
  { width: 1440, height: 900, touch: false, dpr: 2 },
  { width: 393, height: 852, touch: true, dpr: 3 },
] as const;

/** Opens and centers Settings → You → Profile. */
async function openProfile(page: Page, theme: string): Promise<void> {
  const windowId = "s-you-profile";
  const settings = page.locator(`.ui-window[data-window-id="${windowId}"]`);
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=none&sessions=0&at=you.profile`);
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
      throw new Error("Camera did not settle on the Profile Settings window");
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

for (const theme of ["ink", "paper"]) for (const size of sizes) {
  test(`Profile rows use grouped cards in ${theme} at ${size.width}x${size.height}`, async ({ browser }) => {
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
      await openProfile(page, theme);
      const settings = page.locator('.ui-window[data-window-id="s-you-profile"]');
      const rows = settings.locator(".ui-sp-status");
      await expect(rows).toHaveCount(1);
      const visibleRows = rows.filter({ visible: true });
      await expect(visibleRows).toHaveCount(1);
      const measurements = await visibleRows.evaluateAll((nodes) => nodes.map((node) => {
        const row = node as HTMLElement, card = row.parentElement as HTMLElement;
        const cardBounds = card.getBoundingClientRect(), rowBounds = row.getBoundingClientRect(), style = getComputedStyle(card);
        return {
          grouped: card.classList.contains("ui-row-card"),
          tinted: row.classList.contains("ui-list-tint"),
          cardWidth: cardBounds.width,
          cardBorders: Number.parseFloat(style.borderLeftWidth) + Number.parseFloat(style.borderRightWidth),
          rowWidth: rowBounds.width,
          rowHeight: rowBounds.height,
          insetLeft: row.querySelector<HTMLElement>(".ui-sp-label")!.getBoundingClientRect().left - cardBounds.left - Number.parseFloat(style.borderLeftWidth),
          insetRight: cardBounds.right - Number.parseFloat(style.borderRightWidth) - row.querySelector<HTMLElement>(".ui-window-action")!.getBoundingClientRect().right,
          labelActionCenterDelta: Math.abs((row.querySelector<HTMLElement>(".ui-sp-label")!.getBoundingClientRect().top + row.querySelector<HTMLElement>(".ui-sp-label")!.getBoundingClientRect().height / 2) - (row.querySelector<HTMLElement>(".ui-window-action")!.getBoundingClientRect().top + row.querySelector<HTMLElement>(".ui-window-action")!.getBoundingClientRect().height / 2)),
          hintInRow: row.querySelector<HTMLElement>(".ui-sp-hint")?.textContent?.trim() ?? "",
          note: card.parentElement?.querySelector<HTMLElement>(":scope > .ui-row-card-note")?.textContent?.trim() ?? "",
        };
      }));
      expect(measurements.every((row) => row.grouped), "the sign-out action is in a card").toBe(true);
      expect(measurements.every((row) => row.tinted), "each card row uses the shared tint class").toBe(true);
      expect(measurements.every((row) => Math.abs(row.rowWidth - (row.cardWidth - row.cardBorders)) <= 1), "card rows fill the card width").toBe(true);
      expect(measurements.every((row) => row.insetLeft >= 11 && row.insetRight >= 11), "the label and action stay inside the shared card inset").toBe(true);
      expect(measurements.every((row) => row.labelActionCenterDelta <= 2), "the label and action share one line").toBe(true);
      expect(measurements.every((row) => row.hintInRow === ""), "the description is not a second row line").toBe(true);
      expect(measurements.every((row) => row.note.includes("You will need your passkey")), "the description is the card footnote").toBe(true);
      if (size.touch) expect(measurements.every((row) => row.rowHeight >= 44), "phone rows meet the touch target").toBe(true);
      await page.screenshot({ path: resolve(captures, `profile-${theme}-${size.width}x${size.height}.png`) });
    } finally {
      await context.close();
    }
  });
}
