// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A first load of a shell address opens that page in WebKit, the engine of every iPhone browser (#691, J1767 review P2).
 * The address `#/settings/themes` must show Settings, not the terminal, on the very first load of a fresh tab.
 *
 * It launches WebKit itself so that the Chromium-based projects of this config still run the same file. It skips where
 * the WebKit build is not installed on the host.
 */
import { expect, test } from "playwright/test";
import { devices, webkit } from "playwright";

/** The pages J1767 saw open the terminal instead, with the words their heading shows. */
const routes = [
  ["#/settings/themes", /Themes|Appearance/i],
  ["#/mesh", /Mesh|Machines/i],
  ["#/secrets", /Secrets/i],
] as const;

for (const [hash, heading] of routes) {
  test(`WebKit on a phone opens ${hash} on the first load`, async () => {
    let browser;
    try { browser = await webkit.launch(); } catch { test.skip(true, "WebKit is not installed on this host"); return; }
    try {
      const context = await browser.newContext({ ...devices["iPhone 15"], baseURL: test.info().project.use.baseURL });
      const page = await context.newPage();
      await page.request.post("/__mock/reset");
      await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
      await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
      await expect.poll(() => page.evaluate(() => location.hash), { timeout: 10_000 }).toBe(hash);
      await expect(page.locator(".sh-root .sh-content:visible", { hasText: heading }).first()).toBeVisible({ timeout: 15_000 });
      await expect(page.locator(".terminal-host:visible")).toHaveCount(0);
    } finally { await browser.close(); }
  });
}
