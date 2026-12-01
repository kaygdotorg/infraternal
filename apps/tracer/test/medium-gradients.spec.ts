// SPDX-License-Identifier: AGPL-3.0-only
/** Exercises Medium as the default in product Settings and captures representative schemes at desktop size. */
import { mkdirSync } from "node:fs";
import { expect, test } from "playwright/test";
import { gradientGlass } from "../src/canvas/themes/gradient-glass";
import { gradientsFor } from "../src/canvas/themes/gradients";
import { THEMES } from "../../../packages/ui/src/themes";

/** Locates the real Themes pane. */
const WINDOW = '[data-window-id="s-appearance-themes"]';
/** Optional directory for the six review captures. */
const shots = process.env.GRADIENT_SHOTS;

for (const id of ["ink", "mocha", "nord", "paper", "latte", "dawn"]) {
  test(`${id} paints Medium in the canvas and Settings without a preview flag`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${id}&at=appearance.themes`);
    const scheme = THEMES[id]!;
    const glass = gradientGlass(scheme, "aurora", 75)!;
    const root = page.locator("html");
    const window = page.locator(WINDOW);
    const review = gradientsFor(scheme);
    await expect(root).toHaveAttribute("data-theme", id);
    await expect(root).toHaveAttribute("data-look-gradient", "");
    await expect(window.locator(".ui-theme-strip")).toBeVisible();
    await expect(window).toHaveAttribute("data-onscreen", "");
    await expect(window).toHaveCSS("backdrop-filter", "blur(6px)");
    const surfaces = await window.evaluate((element) => {
      const style = getComputedStyle(element);
      return {
        tint: style.getPropertyValue("--gradient-window-tint"),
        blur: style.backdropFilter,
        alpha: (() => {
          const canvas = document.createElement("canvas");
          canvas.width = canvas.height = 1;
          const ctx = canvas.getContext("2d")!;
          ctx.fillStyle = style.backgroundColor;
          ctx.fillRect(0, 0, 1, 1);
          return ctx.getImageData(0, 0, 1, 1).data[3]! / 255;
        })(),
        tile: element.querySelector<HTMLElement>('.ui-theme[data-id="tinted"] .ui-theme-half')!.style.getPropertyValue("--p-bg-image"),
        backdrop: getComputedStyle(document.querySelector(".ui-canvas-backdrop")!).getPropertyValue("--mesh-image"),
        swatches: [...element.querySelectorAll(".cl-bg-preview")].map((swatch) => getComputedStyle(swatch).backgroundImage).filter((image) => image.includes("gradient")),
      };
    });
    expect(Number(surfaces.tint)).toBe(glass.window.alpha);
    expect(surfaces.alpha).toBeCloseTo(glass.window.alpha, 2);
    expect(surfaces.alpha).toBeLessThan(1);
    expect(surfaces.blur).toBe("blur(6px)");
    expect(surfaces.tile.trim()).toBe(review[0]!.css);
    expect(surfaces.backdrop.trim()).toBe(review[0]!.css);
    expect(new Set(surfaces.swatches).size).toBe(10);
    if (shots) {
      mkdirSync(shots, { recursive: true });
      await page.getByText("Backgrounds", { exact: true }).scrollIntoViewIfNeeded();
      await page.screenshot({ path: `${shots}/${id}.png`, animations: "disabled" });
    }
  });
}
