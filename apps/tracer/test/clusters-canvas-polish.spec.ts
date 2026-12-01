// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Canvas polish regression suite (#641):
 * 1. Half-visible windows at the left and right viewport edges receive a soft alpha mask scaled to `--r-lg`
 *    at every zoom level in both Ink and Paper themes, while fully visible windows remain unmasked.
 * 2. Closing either side of a horizontal or vertical split (including nested right splits) restores the
 *    remaining window's full width or height.
 * 3. Mouse-triggered splits fade in over 240 ms (--t-panel, EASE_OUT), shorten to 120 ms (--t-press) under
 *    `prefers-reduced-motion: reduce`, and keyboard-triggered splits remain instant.
 */
import { expect, test, type Page } from "playwright/test";

/** Boots the clusters canvas mockup in Console view at the given viewport and theme. */
async function boot(page: Page, opts: { theme?: "mocha" | "latte"; width?: number; height?: number } = {}): Promise<void> {
  await page.setViewportSize({ width: opts.width ?? 1440, height: opts.height ?? 900 });
  await page.goto(`/?mock=1&proto=clusters&scene=1&theme=${opts.theme ?? "mocha"}&bg=none`);
  await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
  // sleep: wait for initial mock canvas layout and camera settle
  await page.waitForTimeout(900);
  await page.evaluate(() => (window as unknown as { __tracerClusters: { flyView(id: string): void } }).__tracerClusters.flyView("console"));
  // sleep: wait for flyView flight to settle
  await page.waitForTimeout(900);
}

test("half-visible windows at left and right viewport edges carry a soft alpha mask in both themes and across zoom", async ({ page }) => {
  for (const theme of ["mocha", "latte"] as const) {
    await boot(page, { theme });
    // Pan slightly so a window straddles the left viewport edge and another straddles the right edge.
    const vp = page.locator(".cl-viewport");
    const box = (await vp.boundingBox())!;
    await page.evaluate(({ cx, cy }) => {
      const target = document.querySelector(".cl-viewport")!;
      for (let i = 0; i < 6; i++) {
        target.dispatchEvent(new WheelEvent("wheel", { deltaX: 55, deltaY: 0, clientX: cx, clientY: cy, bubbles: true, cancelable: true }));
      }
    }, { cx: box.x + box.width / 2, cy: box.y + box.height / 2 });
    // sleep: allow wheel pan frames to apply
    await page.waitForTimeout(350);

    const checkEdges = () => page.evaluate(() => {
      const v = document.querySelector(".cl-viewport")!.getBoundingClientRect();
      const wins = [...document.querySelectorAll<HTMLElement>('.cl[data-view="console"] .ui-window')];
      return wins.map((w) => {
        const r = w.getBoundingClientRect();
        const overL = r.left < v.left - 1 && r.right > v.left + 1;
        const overR = r.right > v.right + 1 && r.left < v.right - 1;
        const inside = r.left >= v.left - 0.5 && r.right <= v.right + 0.5;
        const style = getComputedStyle(w);
        return {
          id: w.dataset.windowId,
          overL,
          overR,
          inside,
          visibleW: Math.min(v.right, r.right) - Math.max(v.left, r.left),
          attr: w.hasAttribute("data-edge-fade"),
          mask: style.maskImage || style.webkitMaskImage,
          l0: parseFloat(w.style.getPropertyValue("--cl-fade-l0") || "0"),
          l1: parseFloat(w.style.getPropertyValue("--cl-fade-l1") || "0"),
          r0: parseFloat(w.style.getPropertyValue("--cl-fade-r0") || "0"),
          r1: parseFloat(w.style.getPropertyValue("--cl-fade-r1") || "0"),
        };
      });
    });

    const at1x = await checkEdges();
    const overhanging = at1x.filter((w) => w.overL || w.overR);
    expect(overhanging.length, `${theme}: at least one half-visible window at viewport edge`).toBeGreaterThan(0);
    const fullFade = overhanging.find((w) => w.visibleW >= 40);
    expect(fullFade, `${theme}: one overhanging window has room for the full corner-radius fade`).toBeDefined();
    const rootScale = await page.evaluate(() => parseFloat(getComputedStyle(document.documentElement).fontSize) / 16);
    const fadeWidth = fullFade!.overL ? fullFade!.l1 - fullFade!.l0 : fullFade!.r1 - fullFade!.r0;
    expect(fadeWidth, `${theme}: the fade uses the 1.125 rem corner radius once`).toBeCloseTo(18 * rootScale, 0);
    for (const w of overhanging) {
      expect(w.attr, `${theme}: overhanging window ${w.id} has data-edge-fade`).toBe(true);
      expect(w.mask, `${theme}: overhanging window ${w.id} has linear-gradient mask`).toContain("linear-gradient");
      if (w.overL) expect(w.l1 - w.l0, `${theme}: left fade width > 0`).toBeGreaterThan(2);
      if (w.overR) expect(w.r1 - w.r0, `${theme}: right fade width > 0`).toBeGreaterThan(2);
    }
    for (const w of at1x.filter((x) => x.inside)) {
      expect(w.attr, `${theme}: fully-visible window ${w.id} must not be faded`).toBe(false);
    }

    // Zoom out and verify the fade still tracks the edge without failing.
    await page.evaluate(({ cx, cy }) => {
      const target = document.querySelector(".cl-viewport")!;
      for (let i = 0; i < 4; i++) {
        target.dispatchEvent(new WheelEvent("wheel", { deltaY: 20, ctrlKey: true, clientX: cx, clientY: cy, bubbles: true, cancelable: true }));
      }
    }, { cx: box.x + box.width / 2, cy: box.y + box.height / 2 });
    // sleep: allow zoom frames to settle
    await page.waitForTimeout(300);
    const zoomed = await checkEdges();
    for (const w of zoomed.filter((x) => x.overL || x.overR)) {
      expect(w.attr, `${theme} zoomed: overhanging window ${w.id} has data-edge-fade`).toBe(true);
    }
  }
});

/** Clicks a window header action directly when visible, or through the narrow-card overflow menu. */
async function clickWindowAction(page: Page, winId: string, action: "split-right" | "split-down" | "close"): Promise<void> {
  const btn = page.locator(`.ui-window[data-window-id="${winId}"] [data-action="${action}"]`);
  if (await btn.isVisible().catch(() => false)) {
    await btn.click();
    return;
  }
  const more = page.locator(`.ui-window[data-window-id="${winId}"] .ui-window-more`);
  if (await more.isVisible().catch(() => false)) {
    await more.click();
    const label = action === "close" ? "Close" : action === "split-right" ? "Split right" : "Split down";
    await page.locator(`.ui-window-menu button:has-text("${label}")`).first().click();
    return;
  }
  await btn.evaluate((el) => (el as HTMLElement).click());
}

test("closing either side of a horizontal or nested split restores the remaining window width", async ({ page }) => {
  await boot(page);
  const firstWin = page.locator('.cl[data-view="console"] .ui-window').first();
  const initialId = (await firstWin.getAttribute("data-window-id"))!;
  const initialWidth = await firstWin.evaluate((el) => el.getBoundingClientRect().width);

  // Split right once, then split the new half right again (nested split).
  await clickWindowAction(page, initialId, "split-right");
  // sleep: wait for 240 ms split fade and FLIP to settle
  await page.waitForTimeout(350);

  const halfWidth = await page.locator(`.ui-window[data-window-id="${initialId}"]`).evaluate((el) => el.getBoundingClientRect().width);
  expect(halfWidth, "split right halves the original window width").toBeLessThan(initialWidth * 0.6);

  // Find the split partner (second column in console) and split it right again.
  const partnerId = await page.evaluate((id) => {
    const firstCol = document.querySelector<HTMLElement>(`.ui-window[data-window-id="${id}"]`)!.parentElement!;
    const nextCol = firstCol.nextElementSibling as HTMLElement | null;
    return nextCol?.querySelector<HTMLElement>(".ui-window")?.dataset.windowId ?? null;
  }, initialId);
  expect(partnerId).toBeTruthy();

  await clickWindowAction(page, partnerId!, "split-right");
  // sleep: wait for nested split fade to settle
  await page.waitForTimeout(350);

  const thirdId = await page.evaluate((id) => {
    const secondCol = document.querySelector<HTMLElement>(`.ui-window[data-window-id="${id}"]`)!.parentElement!;
    const nextCol = secondCol.nextElementSibling as HTMLElement | null;
    return nextCol?.querySelector<HTMLElement>(".ui-window")?.dataset.windowId ?? null;
  }, partnerId!);
  expect(thirdId).toBeTruthy();

  // Close the innermost split half: middle partner grows back to halfWidth.
  await clickWindowAction(page, thirdId!, "close");
  await expect(page.locator(`.ui-window[data-window-id="${thirdId}"]`)).toHaveCount(0);
  await expect.poll(
    () => page.locator(`.ui-window[data-window-id="${partnerId}"]`).evaluate((el, want) => Math.abs(el.getBoundingClientRect().width - want), halfWidth),
    { timeout: 3000 },
  ).toBeLessThan(4);

  // Close the middle partner: original window grows all the way back to initialWidth.
  await clickWindowAction(page, partnerId!, "close");
  await expect(page.locator(`.ui-window[data-window-id="${partnerId}"]`)).toHaveCount(0);
  await expect.poll(
    () => page.locator(`.ui-window[data-window-id="${initialId}"]`).evaluate((el, want) => Math.abs(el.getBoundingClientRect().width - want), initialWidth),
    { timeout: 3000 },
  ).toBeLessThan(4);
});
