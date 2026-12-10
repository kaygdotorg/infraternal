// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Switching a see-through look to Solid leaves no glass behind (#323, JGLASS).
 *
 * The glass solver writes its answer on the page root as `--gradient-window-*`, and the shell's windows read it. When the look turned Solid the answer was
 * never removed, so a shell window stayed at the old tint (about 74%) until the page was reloaded. This picks Frosted, then Solid, in Settings with no reload,
 * and checks the window paints at full opacity and that no solved property is left on the root.
 */
import { expect, test } from "playwright/test";

test.use({ reducedMotion: "reduce" });

/** What the first shell window paints, and the solved properties still set on the root. */
const probe = (page: import("playwright/test").Page) => page.evaluate(() => {
  const window = document.querySelector(".sh-column > .ui-window")!;
  const background = getComputedStyle(window).backgroundColor;
  // "rgba(r, g, b, a)" or "color(srgb r g b / a)"; no alpha part means opaque.
  const alpha = Number(/,\s*([\d.]+)\s*\)$/.exec(background)?.[1] ?? /\/\s*([\d.]+)\s*\)$/.exec(background)?.[1] ?? 1);
  const style = document.documentElement.style;
  const left = Array.from({ length: style.length }, (_, i) => style.item(i)).filter((name) => name.startsWith("--gradient-window-"));
  return { alpha, left };
});

for (const scheme of ["ink", "paper"] as const) {
  test(`${scheme}: Frosted then Solid with no reload paints an opaque window and clears --gradient-window-*`, async ({ page }) => {
    await page.request.post("/__mock/reset");
    await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
    await page.goto(`/?proto=product&fresh=1&theme=${scheme}#/settings/themes`);
    await page.getByRole("radio", { name: /^Frosted,/ }).click();
    // The glass is on: the solver answered and the window is see-through.
    await expect.poll(async () => (await probe(page)).left.includes("--gradient-window-tint"), { timeout: 15_000 }).toBe(true);
    expect((await probe(page)).alpha).toBeLessThan(1);
    await page.getByRole("radio", { name: /^Solid,/ }).click();
    await expect.poll(async () => (await probe(page)).alpha, { timeout: 15_000 }).toBe(1);
    expect((await probe(page)).left).toEqual([]);
  });
}
