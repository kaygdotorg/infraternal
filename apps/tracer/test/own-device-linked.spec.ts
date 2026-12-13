// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The server's own computer, once linked as an ordinary device (D512, #901 G3, #801 L1 slice g).
 *
 * Before it is linked, the Console lists a built-in row named like the server whose New terminal is dimmed: that
 * device can't serve private terminals yet. Once its infraternal agent joins by link, the inventory carries a device of
 * the same name. That device must be the server's one row, and its New terminal must open a terminal; the dimmed
 * built-in row must not stay beside it and take its name.
 *
 * The double plays the linked device: it lists it in `remote.host.list` under the server's name (`test-host`) with the
 * device ID its private path serves (`test/private-path-double.ts`), so the terminal opens through the real roster
 * and pin checks.
 */
import { expect, test, type Page } from "playwright/test";
import { DOUBLE_HOSTNAME } from "./double-hostname";
import { tracerEvidencePath } from "./evidence-path";

/** The dimmed row's reason for the server's own device before it is linked. */
const NOT_YET = "Can't open private terminals yet";

/** Reset the double, list the server's computer as a linked device when `linked`, and open the Console; gives the device ID. */
async function openConsole(page: Page, linked: boolean): Promise<string> {
  const request = page.context().request;
  await request.post("/__mock/reset");
  const { device } = await (await request.get("/__mock/private-path")).json() as { device: string };
  const hosts = linked ? [{ id: device, name: DOUBLE_HOSTNAME, online: true, user: "kayg", os: "Linux" }] : [];
  expect((await request.post("/__mock/remote-hosts", { data: { hosts } })).ok()).toBe(true);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
  return device;
}

test("the server's computer, linked as a device, is its one row and opens a terminal (D512, #901 G3)", async ({ page }) => {
  const device = await openConsole(page, true);
  const root = page.locator(".sh-root");
  // The inventory arrives after the first paint: wait for the linked device's own New terminal row.
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  // Then it is the one row for the server's name: no built-in row beside it, and nothing says it can't open terminals.
  await expect(root.locator('[data-id="new:embedded"]')).toHaveCount(0);
  await expect(root.locator('[data-id^="group:"]')).toHaveCount(1);
  await expect(root.locator(`[data-id="group:${device}"]`)).toHaveCount(1);
  const option = root.getByRole("option", { name: "New terminal", exact: true });
  await expect(option).toHaveCount(1);
  await expect(root.getByText(NOT_YET)).toHaveCount(0);
  await expect(option).not.toHaveAttribute("aria-disabled", "true");
  const relays: string[] = [];
  page.on("websocket", (socket) => { if (socket.url().includes("/__mock/private-relay")) relays.push(socket.url()); });
  const leases: unknown[] = [];
  page.on("request", (request) => { if (request.url().endsWith("/v1/mesh/browser-lease")) leases.push(request.postDataJSON()); });
  const before = decodeURIComponent(new URL(page.url()).hash);
  await option.click();
  // A new window, on the linked device's ID rather than the built-in row's ("embedded"), through the private path:
  // one lease and one relay for it, and it connects.
  await expect.poll(() => decodeURIComponent(new URL(page.url()).hash), { timeout: 30_000 }).not.toBe(before);
  expect(decodeURIComponent(new URL(page.url()).hash)).toMatch(new RegExp(`^#/console/terminal/${device}/`));
  await expect.poll(() => relays.length, { timeout: 30_000 }).toBe(1);
  expect(leases).toHaveLength(1);
  await expect(root.getByRole("button", { name: `${DOUBLE_HOSTNAME}, shell, connected. Show details` }).last()).toBeVisible({ timeout: 30_000 });
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-linked-console.png"), animations: "disabled" });
});
