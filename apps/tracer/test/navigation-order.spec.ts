/**
 * Navigation applies in the order the person asked for it (#775), in the app shell, on a desktop and on a phone. The person
 * picks a Settings page in the palette and at once picks "Go to Console". The Settings section's code loads on demand after the
 * first choice; when every load has finished, the newer choice (Console) must still be the one shown, never the older one.
 * The shell commits each choice when it is made, so this guards that rule against a future wait in that path (for example a
 * saved workspace that restores after a choice). No sleeps: the check runs after the network is idle and the shell has settled.
 */
import { expect, test, type Page } from "playwright/test";

/** The product shell over the test double, opened on Console. */
const URL = "/?mock=1&proto=product&fresh=1&theme=ink&bg=none#/console";

/** Opens the palette, searches `words` and picks the first row whose action starts with `action`. */
async function pick(page: Page, words: string, action: string): Promise<void> {
  await page.keyboard.press("Control+Shift+K");
  const search = page.getByRole("searchbox");
  await expect(search).toBeVisible();
  await search.fill(words);
  const row = page.locator(`[role="option"][data-action^="${action}"]`).first();
  await expect(row).toBeVisible();
  await row.click();
  await expect(search).toBeHidden();
}

for (const [name, viewport, scale, mobile] of [
  ["desktop", { width: 1440, height: 900 }, 2, false],
  ["phone", { width: 393, height: 852 }, 3, true],
] as const) {
  test(`Go to Console picked right after a Settings page is the one shown: ${name}`, async ({ browser }) => {
    const context = await browser.newContext({ viewport, deviceScaleFactor: scale, ...(mobile ? { hasTouch: true, isMobile: true } : {}) });
    const page = await context.newPage();
    await page.request.post("/__mock/reset");
    await page.goto(URL);
    await expect(page.locator(".sh-root")).toBeVisible({ timeout: 15_000 });
    // A Settings page, then at once Console: the second choice is made before the Settings section's code has loaded.
    await pick(page, "Window materials", "shell:settings:");
    // The address changes when the choice is committed, before the section's window has loaded its code.
    await expect(page).toHaveURL(/#\/settings(?:\/|$)/);
    await pick(page, "Console", "shell:go:console");
    await expect(page).toHaveURL(/#\/console(?:\/|$)/);
    // Every on-demand load (the Settings section included) has finished; nothing may move the person back to Settings.
    await page.waitForLoadState("networkidle");
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    await expect(page).toHaveURL(/#\/console(?:\/|$)/);
    await context.close();
  });
}
