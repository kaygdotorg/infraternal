/**
 * Drives the real command palette from a Playwright page, for specs that change one setting the way a person does.
 */
import { expect, type Page } from "playwright/test";
import { isMacPlatform } from "../../../packages/ui/src/platform";

/** Changes one palette value through the real command palette with the browser's platform shortcut. */
export async function choosePaletteValue(page: Page, value: string): Promise<void> {
  await page.keyboard.press(await page.evaluate(isMacPlatform) ? "Meta+K" : "Control+Shift+K");
  await expect(page.locator("#palette")).toBeVisible({ timeout: 10_000 });
  await page.locator("#palette-input").fill(value);
  const option = page.locator("#palette-results [role=option]").filter({ hasText: value }).first();
  await expect(option).toBeVisible({ timeout: 10_000 });
  await option.click();
}
