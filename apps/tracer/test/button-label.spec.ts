// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A button's label sits on the icon's centre line (#580, "fix alignment please", owner 2026-12-09). The shared button
 * kinds (`.ui-button[data-button]`) centre an icon and a `<span>` label; the label's capitals must be centred too, not
 * its line box. Both kinds are mounted on a real page with the build's own stylesheet, in the body and the label sizes.
 */
import { expect, test } from "playwright/test";

test("an icon button's label is centred on its capitals, within half a pixel of the icon", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink");
  await expect(page.locator(".ui-window").first()).toBeVisible({ timeout: 15_000 });
  const rows = await page.evaluate(() => {
    const bench = document.createElement("div");
    bench.style.cssText = "position: fixed; inset: 0; z-index: 99999; display: flex; gap: 8px; align-items: start; padding: 16px; background: var(--bg)";
    for (const [kind, font] of [["primary", "var(--ui-type-body)"], ["secondary", "var(--ui-type-label)"]] as const) {
      const button = document.createElement("button");
      button.className = "ui-button";
      button.dataset.button = kind;
      button.style.font = font;
      button.innerHTML = '<svg class="ui-icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="5" width="16" height="14" rx="2"/></svg><span>Terminal</span>';
      bench.append(button);
    }
    document.body.append(bench);
    return [...bench.querySelectorAll("button")].map((button) => {
      const icon = button.querySelector("svg")!.getBoundingClientRect();
      const label = button.querySelector("span")!;
      const text = getComputedStyle(label);
      const canvas = document.createElement("canvas").getContext("2d")!;
      // Measured at 1000 px and scaled: the canvas rounds a glyph's bounds to whole pixels.
      canvas.font = `${text.fontWeight} 1000px ${text.fontFamily}`;
      const cap = canvas.measureText("H").actualBoundingBoxAscent * parseFloat(text.fontSize) / 1000;
      const mark = document.createElement("span");
      mark.style.cssText = "display: inline-block; width: 0; height: 0; vertical-align: baseline";
      label.append(mark);
      const baseline = mark.getBoundingClientRect().top;
      mark.remove();
      return { kind: button.dataset.button, offset: Math.round(((baseline - cap / 2) - (icon.top + icon.height / 2)) * 100) / 100 };
    });
  });
  for (const row of rows) expect(Math.abs(row.offset), JSON.stringify(row)).toBeLessThanOrEqual(0.5);
});
