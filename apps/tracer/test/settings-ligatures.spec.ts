// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Ligatures switch and the font list's note (#691, J1854). Settings > Terminal > Display has one row, "Ligatures", on by default;
 * turning it off is remembered across a reload and redraws the terminal at once. Settings > Appearance > Themes names the fonts that have
 * coding ligatures in each row's note, and no other. Runs on the production tracer build at a desktop and a phone viewport.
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

/** Opens the clusters mock and then the named Settings window. */
async function open(page: Page, section: string, theme = "ink"): Promise<void> {
  await page.goto(`/?mock=1&proto=clusters&scene=3&theme=${theme}&bg=soft`);
  await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
  await page.evaluate((s) => (window as unknown as { __tracerClusters: { openSettings(section: string): void } }).__tracerClusters.openSettings(s), section);
}

for (const viewport of VIEWPORTS) for (const theme of ["ink", "paper"]) {
  test.describe(`${viewport.name} ${theme}`, () => {
    test.use({ viewport: { width: viewport.width, height: viewport.height }, deviceScaleFactor: viewport.dpr, hasTouch: viewport.touch, isMobile: viewport.touch });

    test("Terminal > Display has the Ligatures switch, on by default; off is remembered", async ({ page }) => {
      mkdirSync(OUT, { recursive: true });
      await open(page, "terminal.display", theme);
      const input = page.getByRole("switch", { name: "Ligatures" });
      await expect(input).toHaveCount(1, { timeout: 15_000 });
      await expect(page.locator('.ui-window[data-window-id="s-terminal-display"]')).toContainText("Display");
      await expect(input).toBeChecked();
      await page.locator('.ui-window[data-window-id="s-terminal-display"]').screenshot({ path: `${OUT}/${viewport.name}-${theme}-ligatures-on.png` });
      await input.click();
      await expect(input).not.toBeChecked();
      await page.locator('.ui-window[data-window-id="s-terminal-display"]').screenshot({ path: `${OUT}/${viewport.name}-${theme}-ligatures-off.png` });
      await page.reload();
      await expect(page.locator(".cl-mockup")).toBeVisible({ timeout: 20_000 });
      await page.evaluate(() => (window as unknown as { __tracerClusters: { openSettings(section: string): void } }).__tracerClusters.openSettings("terminal.display"));
      await expect(page.getByRole("switch", { name: "Ligatures" })).not.toBeChecked({ timeout: 15_000 });
    });

    test("the font list says which fonts have ligatures", async ({ page }) => {
      await open(page, "appearance.themes", theme);
      const rows = page.locator('.ui-window[data-window-id="s-appearance-themes"] [data-kind="font"] .ui-sp-row');
      await expect(rows.first()).toBeVisible({ timeout: 15_000 });
      for (const font of FONTS) {
        const hint = await rows.filter({ has: page.locator(`.ui-sp-label:text-is("${font.label}")`) }).first().getAttribute("data-hint");
        expect(hint ?? "", font.id).toBe([font.hint, font.ligatures ? "ligatures" : ""].filter(Boolean).join(" · "));
      }
      // Picking a font shows its note under the list: "Fira Code" says ligatures, "Geist Mono" says nothing.
      const win = page.locator('.ui-window[data-window-id="s-appearance-themes"]');
      await rows.filter({ has: page.locator('.ui-sp-label:text-is("Fira Code")') }).first().click();
      const note = win.locator('[data-kind="font"] .ui-row-card-note');
      await expect(note).toContainText("ligatures");
      await note.scrollIntoViewIfNeeded();
      await win.screenshot({ path: `${OUT}/${viewport.name}-${theme}-font-note-fira.png` });
      await rows.filter({ has: page.locator('.ui-sp-label:text-is("Geist Mono")') }).first().click();
      await expect(note).not.toContainText("ligatures");
    });
  });
}
