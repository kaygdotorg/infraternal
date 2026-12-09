// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Ligatures switch and the terminal font list's note on the shell (#691, J1854, D472). The switch sits directly under the Terminal font
 * picker in Settings > Appearance (Fonts group), on by default; turning it off is remembered across a reload. It is no longer in Terminal > Display.
 * The switch is the only ligature UI: the Terminal font list carries no ligature tag, and the switch's note says when the chosen font has none
 * (owner, 2026-12-08). A fresh account's terminal font is Cascadia Code. Runs on the production tracer build at a desktop and a phone viewport.
 * ⌘K and the deep link #/settings/themes/ligatures land on the switch, and ⌘K's hint shows its live value (REVIEW-TA1, #691).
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

/** Whether the Ligatures row is inside the visible part of its window and shows the found highlight. */
async function landedOnSwitch(page: Page): Promise<{ inView: boolean; found: boolean }> {
  return page.locator('.sh-root .ui-setting[data-setting="ligatures"]:visible').first().evaluate((row) => {
    const box = row.getBoundingClientRect();
    const port = row.closest<HTMLElement>(".ui-window")!.getBoundingClientRect();
    return { inView: box.top >= port.top && box.bottom <= port.bottom, found: row.hasAttribute("data-found") };
  });
}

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

    test("the deep link to Ligatures scrolls to the switch and highlights it", async ({ page }) => {
      await open(page, "themes/ligatures", theme);
      await expect(page).toHaveURL(/#\/settings\/themes\/ligatures$/);
      await expect(page.getByRole("switch", { name: "Ligatures" })).toHaveCount(1, { timeout: 15_000 });
      await expect.poll(() => landedOnSwitch(page)).toEqual({ inView: true, found: true });
    });

    test("⌘K's Ligatures row shows the live value and lands on the switch", async ({ page }) => {
      await open(page, "themes", theme);
      const input = page.getByRole("switch", { name: "Ligatures" });
      await expect(input).toBeChecked({ timeout: 15_000 });
      await input.click();
      await expect(input).not.toBeChecked();
      await page.evaluate(() => { location.hash = "#/console"; });
      await expect(page).toHaveURL(/#\/console$/);
      await page.keyboard.press("Control+Shift+K");
      await page.getByRole("searchbox").fill("Ligatures");
      const row = page.locator('[role="option"][data-action$=":ligatures"]').first();
      await expect(row).toBeVisible({ timeout: 15_000 });
      await expect(row).toContainText("Off");
      await row.click();
      await expect(page).toHaveURL(/#\/settings\/themes\/ligatures$/);
      await expect.poll(() => landedOnSwitch(page)).toEqual({ inView: true, found: true });
    });

    test("Terminal > Display no longer has a Ligatures row", async ({ page }) => {
      await open(page, "terminal/scrollback", theme);
      await expect(page.getByRole("switch", { name: "Ligatures" })).toHaveCount(0);
    });

    test("a fresh account's Terminal font is Cascadia Code, and its list carries no ligature tag", async ({ page }) => {
      mkdirSync(OUT, { recursive: true });
      await open(page, "themes", theme);
      const picker = page.getByRole("button", { name: /^Terminal:/ });
      await expect(picker).toHaveAccessibleName(/Cascadia Code/, { timeout: 15_000 });
      await picker.click();
      const options = page.locator(".ui-select-option");
      await expect(options.first()).toBeVisible({ timeout: 15_000 });
      for (const option of await options.all()) {
        const label = (await option.evaluate((el) => el.firstElementChild?.textContent ?? el.textContent ?? "")).trim();
        expect(FONTS.find((f) => f.label === label), `a font named ${label}`).toBeDefined();
        await expect(option.locator(".ui-select-note"), label).toHaveCount(0);
      }
      const win = page.locator(".sh-root .ui-window[aria-current]").first();
      await win.screenshot({ path: `${OUT}/${viewport.name}-${theme}-font-list-open.png` });
    });

    test("a terminal font without ligatures says so under the switch", async ({ page }) => {
      mkdirSync(OUT, { recursive: true });
      await open(page, "themes", theme);
      const note = page.locator(".sh-no-ligatures");
      await expect(page.getByRole("switch", { name: "Ligatures" })).toHaveCount(1, { timeout: 15_000 });
      await expect(note).toBeHidden();
      await page.getByRole("button", { name: /^Terminal:/ }).click();
      await page.locator(".ui-select-option", { hasText: "Geist Mono" }).first().click();
      await expect(note).toBeVisible();
      await expect(note).toContainText("Geist Mono has none");
      // The switch stays usable: it is the account's setting and still applies after a later font change.
      await expect(page.getByRole("switch", { name: "Ligatures" })).toBeEnabled();
      await note.evaluate((el) => el.scrollIntoView({ block: "center" }));
      await page.locator(".sh-root .ui-window[aria-current]").first().screenshot({ path: `${OUT}/${viewport.name}-${theme}-no-ligatures-note.png` });
    });
  });
}
