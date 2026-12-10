// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shell's text weights belong to the interface font, not to the terminal font (#691).
 *
 * Each font in the registry has its own weights for the four text roles (packages/ui/src/fonts.ts, `uiWeights`): a heavier
 * family reads best a little lighter, so the numbers differ per family. When the terminal default moved to Cascadia Code
 * (eb5dd6ffa9) while the interface stayed Maple Mono NF, the shell kept drawing Maple text at Cascadia's weights: body 400
 * instead of 500, so every list row, label and title in the shell got lighter, and shell-parity's list row read 400 where the
 * approved mockup has 500. This spec opens a fresh account (terminal Cascadia, interface Maple) and checks the shell's weight
 * tokens and a drawn row against the interface font.
 */
import { expect, test } from "playwright/test";

/** Maple Mono NF's role weights (bodyWeight 500 in the registry): the approved interface default. */
const MAPLE = { "--fw-secondary": "450", "--fw-body": "500", "--fw-label": "550", "--fw-title": "650" };

test("the shell's text weights follow the interface font while the terminal uses another", async ({ page }) => {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }] } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh");
  const row = page.locator(".sh-root .sh-content .ui-grouped-row:visible").first();
  await expect(row).toBeVisible({ timeout: 90_000 });
  const seen = await page.evaluate(() => {
    const root = getComputedStyle(document.documentElement);
    return {
      terminal: document.documentElement.dataset.font,
      weights: Object.fromEntries(["--fw-secondary", "--fw-body", "--fw-label", "--fw-title"].map((name) => [name, root.getPropertyValue(name).trim()])),
    };
  });
  // The two fonts differ here, so this checks which one the weights came from.
  expect(seen.terminal, "a fresh account's terminal font").toBe("cascadia-code");
  expect(seen.weights, "the shell's weight tokens are the interface font's").toEqual(MAPLE);
  await expect(row, "a list row inherits the interface body weight").toHaveCSS("font-weight", MAPLE["--fw-body"]);
});
