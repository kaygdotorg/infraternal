// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The infraternal agent on your server, recorded by the server as `server_agent: true` in `remote.host.list`
 * (#901 Q10, D512).
 *
 * Before the server marks a host, the Console lists a built-in row named like the server whose New
 * terminal is dimmed: that computer can't serve private terminals yet. A device carrying the
 * server's name changes nothing on its own: any device can call itself that (#901 G3). Once the
 * server marks a host with `server_agent: true`, that host is the server's only row, displays
 * "the infraternal agent on your server", offers no manual chooser, and an open by the server's built-in route
 * reaches it by its installation ID.
 */
import { expect, test, type Page } from "playwright/test";
import { DOUBLE_HOSTNAME } from "./double-hostname";
import { tracerEvidencePath } from "./evidence-path";

/**
 * Reset the double, list the server's computer as a linked device (optionally marked
 * `server_agent: true`), and open the Console; gives the device ID. The double stops playing the
 * server's own computer (`ownDevice: "none"`), as in production.
 */
async function openConsole(page: Page, options: { linked?: boolean; serverAgent?: boolean } = {}): Promise<string> {
  const { linked = true, serverAgent = false } = options;
  const request = page.context().request;
  await request.post("/__mock/reset");
  expect((await request.post("/__mock/private-path", { data: { ownDevice: "none" } })).ok()).toBe(true);
  const { device } = await (await request.get("/__mock/private-path")).json() as { device: string };
  const hosts = linked
    ? [{ id: device, name: DOUBLE_HOSTNAME, online: true, user: "kayg", os: "Linux", ...(serverAgent ? { server_agent: true } : {}) }]
    : [];
  expect((await request.post("/__mock/remote-hosts", { data: { hosts } })).ok()).toBe(true);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
  return device;
}

/** The page's shell. */
const list = (page: Page) => page.locator(".sh-root");
/** The Console's device list; each device is a group tagged with its ID (`data-group`). */
const devices = (page: Page) => page.getByRole("listbox", { name: "Devices and sessions", exact: true });

test("a device named like the server is not taken for it without server_agent, and no chooser is offered", async ({ page }) => {
  const device = await openConsole(page, { linked: true, serverAgent: false });
  const root = list(page);
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  // Both rows stay: the built-in one and the same-named device, which is just a device.
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(1);
  await expect(devices(page).locator(`[data-group="${device}"]`)).toHaveCount(1);
  await expect(root.locator('[data-id="own-device:choose"]')).toHaveCount(0);
  await expect(root.locator('[data-id="own-device:change"]')).toHaveCount(0);
});

test("a host marked server_agent is the server's only row, shows the infraternal agent on your server label, and has no chooser (#901 Q10)", async ({ page }) => {
  const device = await openConsole(page, { linked: true, serverAgent: true });
  const root = list(page);
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  await expect(root.locator('[data-id="new:embedded"]')).toHaveCount(0);
  await expect(devices(page).locator("[data-group]")).toHaveCount(1);
  const group = devices(page).locator(`[data-group="${device}"]`);
  await expect(group).toHaveCount(1);
  await expect(group).toContainText("the infraternal agent on your server");
  await expect(root.locator('[data-id="own-device:choose"]')).toHaveCount(0);
  await expect(root.locator('[data-id="own-device:change"]')).toHaveCount(0);
  await page.screenshot({ path: tracerEvidencePath("FQ10", "server-agent-console.png"), animations: "disabled" });
  // Comes from the server on reload, not localStorage.
  await page.reload();
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
  await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(0);
  await expect(devices(page).locator(`[data-group="${device}"]`)).toContainText("the infraternal agent on your server");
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

/** The built-in row's own route: a window saved before the server marked its agent, on one of its sessions. */
const builtInRoute = (session: string): string => `#/console/terminal/${encodeURIComponent(`embedded/${session}`)}`;

for (const order of ["device list first", "route first"] as const) {
  test(`the built-in route opens on the server_agent host's ID, ${order} (#901 Q10)`, async ({ page }) => {
    await watchTerminalFrames(page);
    const device = await openConsole(page, { linked: true, serverAgent: true });
    await expect(devices(page).locator('[data-group="embedded"]')).toHaveCount(0);
    const session = crypto.randomUUID();
    const opens = watchOpens(page);
    if (order === "device list first") {
      // The list is on the page already; the route comes after it.
      await page.evaluate((hash) => { location.hash = hash; }, builtInRoute(session));
    } else {
      // A fresh page on the route, with the device list held back: the window mounts first, asks for nothing while the
      // host list has not arrived yet, and binds once the list arrives.
      const request = page.context().request;
      expect((await request.post("/__mock/remote-hosts", { data: { hold: true } })).ok()).toBe(true);
      await page.goto(`/?mock=1&proto=product&theme=ink${builtInRoute(session)}`);
      await expect.poll(async () => ((await (await request.get("/__mock/remote-hosts")).json()) as { held: number }).held, { timeout: 30_000 }).toBeGreaterThan(0);
      await expect(page.locator(".sh-root .ui-window:visible").getByText("Waiting for devices…", { exact: false })).toBeVisible({ timeout: 30_000 });
      expect(opens.leases.length).toBe(0);
      expect((await request.post("/__mock/remote-hosts", { data: { hold: false } })).ok()).toBe(true);
    }
    // The lease is for the server_agent host's ID (the double no longer supplies one).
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

test("clearing server_agent on the server brings the built-in row back", async ({ page }) => {
  const device = await openConsole(page, { linked: true, serverAgent: true });
  const root = list(page);
  await expect(root.locator(`[data-id="new:${device}"]`)).toBeVisible({ timeout: 30_000 });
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
