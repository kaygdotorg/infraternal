/**
 * The private terminal path against the test double (#893, D422, D491): a terminal opens only after the real roster
 * check, and types and reads through the private path; a missing or wrong anchor, a forged roster or another device
 * stops it before any terminal byte moves.
 *
 * The double serves a signed roster (contracts/vectors/browser-roster/tab-roster-v1.json) and plays the one device it
 * lists (test/private-path-double.ts). The preview build's module (src/mock-private-path.preview.ts) adopts the double's
 * pin code and replaces only the tunnel; the anchor, roster and pin checks are the product's own.
 */
import { expect, test, type Page, type Request, type WebSocket } from "playwright/test";

/** What a spec saw on the wire while the page opened its terminal. */
interface Seen {
  /** Lease requests the page made. */
  leases: Request[];
  /** Roster requests the page made. */
  rosters: Request[];
  /** Relay connections (the private tunnel) the page opened. */
  relays: WebSocket[];
}

/** Watch the page's lease, roster and socket traffic. */
function watch(page: Page): Seen {
  const seen: Seen = { leases: [], rosters: [], relays: [] };
  page.on("request", (request) => {
    if (request.url().endsWith("/v1/mesh/browser-lease")) seen.leases.push(request);
    if (request.url().endsWith("/auth/roster")) seen.rosters.push(request);
  });
  page.on("websocket", (socket) => {
    if (socket.url().includes("/__mock/private-relay")) seen.relays.push(socket);
  });
  return seen;
}

/** Reset the double, break the links in `links` (none: the working chain), and open a new terminal on the double's device. */
async function openTerminal(page: Page, links: Record<string, string> = {}): Promise<Seen> {
  const request = page.context().request;
  await request.post("/__mock/reset");
  expect((await request.post("/__mock/private-path", { data: links })).ok()).toBe(true);
  const seen = watch(page);
  await page.setViewportSize({ width: 1280, height: 800 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/console");
  const option = page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first();
  await option.waitFor({ state: "visible", timeout: 30_000 });
  await option.click();
  return seen;
}

/** The roster pin status the page exposes for measurements (`browser-peer.on-demand.ts`). */
function rosterPin(page: Page): Promise<{ last: string; generation: number | undefined } | undefined> {
  return page.evaluate(() => {
    const pin = window.__infraternalRosterPin;
    return pin ? { last: pin.last, generation: pin.generation } : undefined;
  });
}

test("a terminal types and reads through the private path, after the roster check", async ({ page }) => {
  const seen = await openTerminal(page);
  const host = page.locator(".sh-root .terminal-host").first();
  await expect(host).toBeVisible({ timeout: 30_000 });
  await expect.poll(() => rosterPin(page), { timeout: 30_000 }).toEqual({ last: "verified", generation: 3 });
  await expect.poll(() => seen.relays.length, { timeout: 30_000 }).toBe(1);
  // The roster was asked for (and verified) before the lease (plan r6 §2).
  expect(seen.rosters.length).toBeGreaterThan(0);
  expect(seen.leases.length).toBe(1);

  const relay = seen.relays[0]!;
  const received: Buffer[] = [];
  relay.on("framereceived", ({ payload }) => { if (typeof payload !== "string") received.push(payload); });
  const sent: Buffer[] = [];
  relay.on("framesent", ({ payload }) => { if (typeof payload !== "string") sent.push(payload); });
  await expect.poll(() => page.evaluate(() => Object.values(window.__infraternalBrowserMeshRoutes ?? {})), { timeout: 30_000 }).toEqual(["mesh"]);

  await host.click();
  await page.keyboard.type("private-path-ok");
  // In: the device received the keys over the relay. Out: its echo came back over the same relay.
  await expect.poll(async () => ((await (await page.context().request.get("/__mock/state")).json()) as { echoed_text: string }).echoed_text, { timeout: 15_000 }).toContain("private-path-ok");
  expect(Buffer.concat(sent).includes("private-path-ok")).toBe(true);
  await expect.poll(() => Buffer.concat(received).includes("private-path-ok"), { timeout: 15_000 }).toBe(true);
});

test("no anchor: the terminal refuses before any roster or lease request", async ({ page }) => {
  const seen = await openTerminal(page, { anchor: "none" });
  await expect(page.getByText("can't open terminals in this browser yet").first()).toBeVisible({ timeout: 30_000 });
  expect((await rosterPin(page))?.last).toBe("unverified");
  expect(seen.rosters).toHaveLength(0);
  expect(seen.leases).toHaveLength(0);
  expect(seen.relays).toHaveLength(0);
});

for (const [name, links] of [
  ["an anchor for another roster", { anchor: "foreign" }],
  ["a roster change the administrators did not sign", { roster: "forged" }],
] as const) {
  test(`${name}: the roster check stops the terminal before the lease`, async ({ page }) => {
    const seen = await openTerminal(page, links);
    await expect(page.getByText("couldn't confirm this is the real").first()).toBeVisible({ timeout: 30_000 });
    expect((await rosterPin(page))?.last).toMatch(/^Roster refused \(tampered\)/);
    expect(seen.leases).toHaveLength(0);
    expect(seen.relays).toHaveLength(0);
  });
}

for (const [name, links, relays] of [
  ["a device holding another key", { device: "impostor" }, 1],
  ["a lease naming another device", { device: "swapped" }, 0],
] as const) {
  test(`${name}: the pin check stops the terminal and no terminal byte moves`, async ({ page }) => {
    const seen = await openTerminal(page, links);
    await expect(page.getByText("couldn't confirm this is the real").first()).toBeVisible({ timeout: 30_000 });
    expect((await rosterPin(page))?.last).toBe("verified");
    expect(seen.leases).toHaveLength(1);
    expect(seen.relays).toHaveLength(relays);
    expect(((await (await page.context().request.get("/__mock/state")).json()) as { attach_count: number }).attach_count).toBe(0);
  });
}
