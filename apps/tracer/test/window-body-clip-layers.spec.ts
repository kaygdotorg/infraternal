// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A square shell window clips its content square (#879).
 *
 * Since #803 every shell window is square and edge to edge (`shell-workspaces.css`). Its body still took the shared rule
 * for a rounded window: a clip with rounded lower corners only. The browser cannot draw a rounded clip with uneven corners
 * over a backdrop blur as a plain clip, so it gave every blurred layer inside the body (the heading's progressive blur) a
 * mask layer and an offscreen pass the size of the window: on a phone four masks, about 1.8 MB of raster tiles and 5.5 MB
 * of GPU passes, for a clip that cut only content in the two lower corners. The body now follows its window's square shape.
 *
 * The spec checks the cause: the body's corners equal its window's. The masks themselves show only in a browser that
 * composites on a GPU (headed Chromium on a Mac); the headless browser of the shared hosts draws the same clip without
 * them, so a layer count here would pass whatever the CSS says. The layer and memory numbers are on #879.
 */
import { expect, test } from "playwright/test";

test("a square shell window's body clips square, as its window [#879]", async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 852 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh");
  await expect(page.locator(".sh-root[data-phone] .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  const corners = await page.locator(".sh-main .sh-column > .ui-window").evaluateAll((windows) => windows.map((window) => ({
    window: getComputedStyle(window).borderRadius,
    body: getComputedStyle(window.querySelector(":scope > .ui-window-body")!).borderRadius,
  })));
  expect(corners.length, "the shell shows windows").toBeGreaterThan(0);
  for (const corner of corners) expect(corner.body, "the body's corners are its window's corners").toBe(corner.window);
});
