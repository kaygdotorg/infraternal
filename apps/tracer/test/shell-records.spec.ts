// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Publish and Containers sections of the shell (#691), on a wide screen and a phone, against the preview build's invented records:
 * the list groups by machine, a row opens its page beside it, and a page opens straight from its address.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the shell at `hash` in a fresh mock session. */
async function open(page: Page, hash: string): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root").first()).toBeVisible({ timeout: 20_000 });
}

/** The windows a person can see. */
const shown = (page: Page) => page.locator(".sh-root .ui-window:visible");

test("Containers groups by machine and a row opens its page beside the list", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/containers");
  for (const machine of ["build-01", "nix-cache", "edge-arm"]) await expect(shown(page).getByText(machine, { exact: true }).first()).toBeVisible();
  await shown(page).getByText("worker", { exact: true }).first().click();
  await expect(shown(page).getByText("local/worker:41").first()).toBeVisible();
  await expect(shown(page).getByText("Restarting", { exact: true })).toBeVisible();
});

test("a stopped container is restarted from its row menu and then reads Running", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/containers/container/proxy");
  await expect(shown(page).getByText("Exited", { exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Restart", exact: true }).click();
  await expect(shown(page).getByText("Running", { exact: true })).toBeVisible();
});

test("Publish shows an address and its audience, and its page copies the address", async ({ page, context }) => {
  await context.grantPermissions(["clipboard-read", "clipboard-write"]);
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page, "#/publish/service/grafana");
  await expect(shown(page).getByText("https://grafana.example.com")).toBeVisible();
  await expect(shown(page).getByText("Sign-in required").first()).toBeVisible();
  await page.getByRole("button", { name: "Copy address", exact: true }).click();
  await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe("https://grafana.example.com");
});

test("on a phone each section opens on its own page", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true, isMobile: true, viewport: { width: 390, height: 844 } });
  const page = await context.newPage();
  await open(page, "#/publish");
  await expect(shown(page).getByText("docs.mesh.example.com")).toBeVisible();
  await open(page, "#/containers");
  await expect(shown(page).getByText("cache-sync", { exact: true })).toBeVisible();
  await context.close();
});
