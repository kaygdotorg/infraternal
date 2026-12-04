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

/**
 * The pages J1767 saw open the terminal instead, with words their body shows. J1767's simulator build was not a preview
 * build (`INFRATERNAL_CLUSTERS_PREVIEW=1`); such a build ignores `?mock=1&proto=product` by design and shows the plain
 * terminal. This spec guards the real preview build in WebKit. `#/secrets` joins when that section exists.
 */
const routes = [
  ["#/settings/themes", /^Themes$/],
  ["#/mesh", /build-01|nix-cache/],
] as const;

for (const [hash, heading] of routes) {
  test(`WebKit on a phone opens ${hash} on the first load`, async () => {
    let browser;
    try { browser = await webkit.launch(); } catch (error) { test.skip(true, `WebKit cannot start on this host: ${String(error).split("\n")[0]}`); return; }
    try {
      const context = await browser.newContext({ ...devices["iPhone 15"], ...(test.info().project.use.baseURL ? { baseURL: test.info().project.use.baseURL } : {}) });
      const page = await context.newPage();
      await page.request.post("/__mock/reset");
      await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }] } });
      await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
      await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
      await expect.poll(() => page.evaluate(() => location.hash), { timeout: 10_000 }).toBe(hash);
      await expect(page.locator(".sh-root").getByText(heading).filter({ visible: true }).first()).toBeVisible({ timeout: 15_000 });
      // The shell keeps the console page mounted but hidden, so only a visible terminal means the wrong page.
      await expect(page.locator(".sh-root .terminal-host:visible")).toHaveCount(0);
    } finally { await browser.close(); }
  });
}
