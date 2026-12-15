// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The server's own computer, once linked as an ordinary device and chosen as such (D512, #901 G3, #801 L1 slice g,
 * server-own-device.md §7.4 option (a)).
 *
 * Before the person says which device it is, the Console lists a built-in row named like the server whose New terminal
 * is dimmed: that computer can't serve private terminals yet. A device carrying the server's name changes nothing on
 * its own: any device can call itself that (#901 G3). Once the person picks it under "Choose its device", that
 * device is the server's one row, and an open by the server's built-in row reaches it by its installation ID.
 *
 * The double plays the linked device: it lists it in `remote.host.list` under the server's name (`test-host`) with the
 * device ID its private path serves (`test/private-path-double.ts`), so the terminal opens through the real roster
 * and pin checks.
 */
import { expect, test, type Page } from "playwright/test";
import { DOUBLE_HOSTNAME } from "./double-hostname";
import { tracerEvidencePath } from "./evidence-path";

/**
 * Reset the double, list the server's computer as a linked device when `linked`, and open the Console; gives the device
 * ID. The double stops playing the server's own computer (`ownDevice: "none"`), as in production: a window that has no
 * device of its own then gets none, so only the page's own choice can make an open reach the device.
 */
async function openConsole(page: Page, linked: boolean): Promise<string> {
  const request = page.context().request;
  await request.post("/__mock/reset");
  expect((await request.post("/__mock/private-path", { data: { ownDevice: "none" } })).ok()).toBe(true);
  const { device } = await (await request.get("/__mock/private-path")).json() as { device: string };
  const hosts = linked ? [{ id: device, name: DOUBLE_HOSTNAME, online: true, user: "kayg", os: "Linux" }] : [];
  expect((await request.post("/__mock/remote-hosts", { data: { hosts } })).ok()).toBe(true);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
  return device;
}

/** The page's shell. */
const list = (page: Page) => page.locator(".sh-root");
/** The Console's device list; each device is a group tagged with its ID (`data-group`). */
const devices = (page: Page) => page.getByRole("listbox", { name: "Devices and sessions", exact: true });

test("a device named like the server is not taken for it until the person chooses it", async ({ page }) => {
  const device = await openConsole(page, true);
  const root = list(page);
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  // Both rows stay: the built-in one and the same-named device, which is just a device.
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(1);
  await expect(devices(page).locator(`[data-group="${device}"]`)).toHaveCount(1);
  await expect(root.locator('[data-id="own-device:choose"]')).toBeVisible();
  await expect(root.locator('[data-id="own-device:change"]')).toHaveCount(0);
});

test("the person chooses the server's device; it becomes the one row and the choice outlives a reload (D512, #901 G3)", async ({ page }) => {
  const device = await openConsole(page, true);
  const root = list(page);
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-before-choice.png"), animations: "disabled" });
  await root.locator('[data-id="own-device:choose"]').click();
  // The chooser lists the device by its ID, under the server's name.
  const chooser = root.getByRole("listbox", { name: "Devices", exact: true });
  await expect(chooser).toBeVisible({ timeout: 10_000 });
  await expect(chooser.getByText(`The device on ${DOUBLE_HOSTNAME}`)).toBeVisible();
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-chooser.png"), animations: "disabled" });
  await chooser.locator(`[data-id="${device}"]`).click();
  await expect(chooser).toHaveCount(0);
  // Now it is the one row for the server's name: no built-in row beside it, and it offers another choice.
  await expect(root.locator('[data-id="new:embedded"]')).toHaveCount(0);
  await expect(devices(page).locator("[data-group]")).toHaveCount(1);
  await expect(devices(page).locator(`[data-group="${device}"]`)).toHaveCount(1);
  await expect(root.locator('[data-id="own-device:change"]')).toBeVisible();
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-chosen-console.png"), animations: "disabled" });
  // The choice outlives a reload.
  await page.reload();
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(0);
});

/** Leases and relay connections the page asks for from now on. */
function watchOpens(page: Page) {
  const relays: string[] = [];
  page.on("websocket", (socket) => { if (socket.url().includes("/__mock/private-relay")) relays.push(socket.url()); });
  const leases: Array<{ target_host_id?: string }> = [];
  page.on("request", (request) => { if (request.url().endsWith("/v1/mesh/browser-lease")) leases.push(request.postDataJSON() as { target_host_id?: string }); });
  return { relays, leases };
}

/**
 * Starts recording, from the page's next load, every terminal window frame the shell adds to the page or removes from it.
 * The shell disposes a window's frame and mounts a new one when its address changes, so a window that bound once has one
 * frame added and none removed.
 */
async function watchTerminalFrames(page: Page): Promise<void> {
  await page.addInitScript(() => {
    const seen = { added: 0, removed: 0 };
    (window as unknown as { __terminalFrames: typeof seen }).__terminalFrames = seen;
    const terminal = (node: Node): boolean => node instanceof HTMLElement && node.matches(".ui-window") && /Terminal$/.test(node.getAttribute("aria-label") ?? "");
    new MutationObserver((records) => {
      for (const record of records) {
        for (const node of record.addedNodes) if (terminal(node)) seen.added += 1;
        for (const node of record.removedNodes) if (terminal(node)) seen.removed += 1;
      }
    }).observe(document, { childList: true, subtree: true });
  });
}

/** The terminal window frames added and removed since the page loaded (`watchTerminalFrames`). */
const terminalFrames = (page: Page) => page.evaluate(() => (window as unknown as { __terminalFrames: { added: number; removed: number } }).__terminalFrames);

/** The built-in row's own route: a window saved before the choice, on one of its sessions. */
const builtInRoute = (session: string): string => `#/console/terminal/${encodeURIComponent(`embedded/${session}`)}`;

/** Choose `device` as the server's computer through the Console. */
async function choose(page: Page, device: string): Promise<void> {
  const root = list(page);
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  await root.locator('[data-id="own-device:choose"]').click();
  await root.getByRole("listbox", { name: "Devices", exact: true }).locator(`[data-id="${device}"]`).click();
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(0);
}

for (const order of ["device list first", "route first"] as const) {
  test(`the built-in route opens on the chosen device's ID, ${order} (#901 G3)`, async ({ page }) => {
    await watchTerminalFrames(page);
    const device = await openConsole(page, true);
    await choose(page, device);
    const session = crypto.randomUUID();
    const opens = watchOpens(page);
    if (order === "device list first") {
      // The list is on the page already; the route comes after it.
      await page.evaluate((hash) => { location.hash = hash; }, builtInRoute(session));
    } else {
      // A fresh page on the route, with the device list held back: the window mounts first, asks for nothing while the
      // chosen device is not listed yet, and binds once the list arrives.
      const request = page.context().request;
      expect((await request.post("/__mock/remote-hosts", { data: { hold: true } })).ok()).toBe(true);
      await page.goto(`/?mock=1&proto=product&theme=ink${builtInRoute(session)}`);
      await expect.poll(async () => ((await (await request.get("/__mock/remote-hosts")).json()) as { held: number }).held, { timeout: 30_000 }).toBeGreaterThan(0);
      await expect(page.locator(".sh-root .ui-window:visible").getByText("This device is unavailable.", { exact: false })).toBeVisible({ timeout: 30_000 });
      expect(opens.leases.length).toBe(0);
      expect((await request.post("/__mock/remote-hosts", { data: { hold: false } })).ok()).toBe(true);
    }
    // The lease is for the chosen device's ID (the double no longer supplies one).
    await expect.poll(() => opens.leases.length, { timeout: 30_000 }).toBe(1);
    expect(opens.leases[0]!.target_host_id).toBe(device);
    await expect.poll(() => opens.relays.length, { timeout: 30_000 }).toBe(1);
    await expect.poll(() => page.evaluate(() => Object.values(window.__infraternalBrowserMeshRoutes ?? {})), { timeout: 30_000 }).toEqual(["mesh"]);
    // The window bound exactly once: its frame was mounted once and never disposed, and it asked for one lease and one relay.
    expect(await terminalFrames(page)).toEqual({ added: 1, removed: 0 });
    expect(opens.leases.length).toBe(1);
    expect(opens.relays.length).toBe(1);
    // The address is left on the built-in route, which a reload resolves again the same way.
    expect(decodeURIComponent(new URL(page.url()).hash)).toBe(decodeURIComponent(builtInRoute(session)));
  });
}

test("removing the chosen device brings the built-in row back, and choosing \"None of these\" does too", async ({ page }) => {
  const device = await openConsole(page, true);
  const root = list(page);
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  await root.locator('[data-id="own-device:choose"]').click();
  await root.getByRole("listbox", { name: "Devices", exact: true }).locator(`[data-id="${device}"]`).click();
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(0);
  await root.locator('[data-id="own-device:change"]').click();
  const chooser = root.getByRole("listbox", { name: "Devices", exact: true });
  await expect(chooser.locator(`[data-id="${device}"]`)).toContainText("Chosen");
  await chooser.locator('[data-id="own-device:none"]').click();
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(1, { timeout: 10_000 });
  // Chosen again, then removed from the server: the choice goes with it, and stays gone when the device returns.
  await root.locator('[data-id="own-device:choose"]').click();
  await root.getByRole("listbox", { name: "Devices", exact: true }).locator(`[data-id="${device}"]`).click();
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(0);
  const request = page.context().request;
  expect((await request.post("/__mock/remote-hosts", { data: { hosts: [] } })).ok()).toBe(true);
  await page.reload();
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(1, { timeout: 30_000 });
  expect((await request.post("/__mock/remote-hosts", { data: { hosts: [{ id: device, name: DOUBLE_HOSTNAME, online: true, user: "kayg", os: "Linux" }] } })).ok()).toBe(true);
  await page.reload();
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(1);
});

test("two devices with the same name and login are told apart in the chooser by the start of their ID (#901 G3)", async ({ page }) => {
  const device = await openConsole(page, true);
  const twin = "7c1d2e3f-4a5b-4c6d-8e7f-9a0b1c2d3e4f";
  const both = [device, twin].map((id) => ({ id, name: DOUBLE_HOSTNAME, online: true, user: "ops", os: "Linux" }));
  expect((await page.context().request.post("/__mock/remote-hosts", { data: { hosts: both } })).ok()).toBe(true);
  await page.reload();
  const root = list(page);
  await expect(root.locator(`[data-id="new:${twin}"]`)).toBeVisible({ timeout: 30_000 });
  await root.locator('[data-id="own-device:choose"]').click();
  const chooser = root.getByRole("listbox", { name: "Devices", exact: true });
  await expect(chooser.locator(`[data-id="${device}"]`)).toContainText(`Device ID ${device.slice(0, 8)}`);
  await expect(chooser.locator(`[data-id="${twin}"]`)).toContainText("Device ID 7c1d2e3f");
  await page.screenshot({ path: tracerEvidencePath("JSD1-WEB", "own-device-chooser-same-labels.png"), animations: "disabled" });
});
