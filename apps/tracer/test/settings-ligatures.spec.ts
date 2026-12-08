// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Ligatures switch and the terminal font list's note on the shell (#691, J1854, D472). The switch sits directly under the Terminal font
 * picker in Settings > Appearance (Fonts group), on by default; turning it off is remembered across a reload. It is no longer in Terminal > Display.
 * The Terminal font choice names the fonts that have coding ligatures in its list, and no other. Runs on the production tracer build at a desktop and a phone viewport.
 */
import { expect, test, type Page } from "playwright/test";
import { mkdirSync } from "node:fs";
import { FONTS } from "../../../packages/ui/src/fonts";
import { tracerEvidencePath } from "./evidence-path";

/** The two sizes the gate names: a desktop window and an iPhone. */
const VIEWPORTS = [
  { name: "desktop", width: 1440, height: 900, dpr: 2, touch: false },
  { name: "phone", width: 393, height: 852, dpr: 3, touch: true },
] as const;
/** Where the screenshots go (outside the checkout). */
const OUT = tracerEvidencePath("ligatures-settings");

/** Opens the shell on one Settings page (`themes`, `terminal/scrollback`) and waits until its window is drawn. */
async function open(page: Page, path: string, theme: string, reset = true): Promise<void> {
  if (reset) await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}&bg=none#/settings/${path}`);
  await expect(page.locator(".sh-root .ui-window:visible").first()).toBeVisible({ timeout: 20_000 });
  await page.evaluate(() => document.fonts.ready);
}

for (const viewport of VIEWPORTS) for (const theme of ["ink", "paper"]) {
  test.describe(`${viewport.name} ${theme}`, () => {
    test.use({ viewport: { width: viewport.width, height: viewport.height }, deviceScaleFactor: viewport.dpr, hasTouch: viewport.touch, isMobile: viewport.touch });

    test("the Ligatures switch sits under the Terminal font, on by default; off is remembered", async ({ page }) => {
      mkdirSync(OUT, { recursive: true });
      await open(page, "themes", theme);
      const input = page.getByRole("switch", { name: "Ligatures" });
      await expect(input).toHaveCount(1, { timeout: 15_000 });
      await expect(input).toBeChecked();
      // It is the row right after the Terminal font picker, in the same Fonts group (D472).
      const below = await input.evaluate((el) => el.closest(".ui-setting")?.previousElementSibling?.querySelector("button")?.getAttribute("aria-label") ?? el.closest(".ui-setting")?.previousElementSibling?.textContent ?? "");
      expect(below, "the row above Ligatures is the Terminal font").toMatch(/^Terminal/);
      const win = page.locator(".sh-root .ui-window[aria-current]").first();
      // The Fonts group is below the fold: bring the Terminal font and its Ligatures row into view for the screenshot.
      await input.evaluate((el) => el.closest(".ui-setting")?.scrollIntoView({ block: "center" }));
      await win.screenshot({ path: `${OUT}/${viewport.name}-${theme}-ligatures-on.png` });
      await input.click();
      await expect(input).not.toBeChecked();
      await win.screenshot({ path: `${OUT}/${viewport.name}-${theme}-ligatures-off.png` });
      await page.reload();
      await expect(page.locator(".sh-root .ui-window:visible").first()).toBeVisible({ timeout: 20_000 });
      await expect(page.getByRole("switch", { name: "Ligatures" })).not.toBeChecked({ timeout: 15_000 });
    });

    test("Terminal > Display no longer has a Ligatures row", async ({ page }) => {
      await open(page, "terminal/scrollback", theme);
      await expect(page.getByRole("switch", { name: "Ligatures" })).toHaveCount(0);
    });

    test("the Terminal font list says which fonts have ligatures", async ({ page }) => {
      mkdirSync(OUT, { recursive: true });
      await open(page, "themes", theme);
      await page.getByRole("button", { name: /^Terminal:/ }).click();
      const options = page.locator(".ui-select-option");
      await expect(options.first()).toBeVisible({ timeout: 15_000 });
      for (const option of await options.all()) {
        const name = await option.evaluate((el) => el.firstElementChild?.textContent ?? el.textContent ?? "");
        const label = name.replace(/ligatures$/, "").trim();
        const font = FONTS.find((f) => f.label === label);
        expect(font, `a font named ${label}`).toBeDefined();
        const noted = (await option.locator(".ui-select-note").count()) === 1;
        expect(noted, font!.id).toBe(font!.ligatures === true);
      }
      await page.locator(".ui-select-list").screenshot({ path: `${OUT}/${viewport.name}-${theme}-font-list.png` });
    });
  });
}
