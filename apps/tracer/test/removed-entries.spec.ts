// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The entries that added a device from the server and raised its access are gone, and nothing in the page still reaches for
 * them (#1140, #1141). Two checks, on one probe that counts what the page does:
 *
 * - **Positive control.** An ordinary join approval (a waiting-list entry, approved by one passkey tap) moves the probe: a
 *   passkey call and the approval requests are seen. Without it, a probe that watched nothing would pass the next test.
 * - **The removed places.** Walking Console, Mesh, Settings access, the old Add devices address and the palette, where the
 *   removed entries used to be, makes zero passkey calls and zero requests to any removed route, and offers no "Add devices"
 *   or "Allow full access" entry.
 *
 * The probe sees two things: `navigator.credentials.get` and `.create` (counted in the page), and every request the page makes
 * (Playwright's request log, which includes `fetch`, XHR and the WebSocket upgrades, so a removed socket is seen when it is
 * opened; it can send nothing before that). It runs against the test double, which serves none of the removed routes either; the real-server half is the
 * ordinary join in `real/up-approval.spec.ts`.
 */
import { expect, test, type Page } from "playwright/test";
import { skipOwnDeviceStep } from "./helpers/owner-setup";

/** A waiting-list entry: a 32-byte digest in unpadded base64url (the same shape `join-approval.spec.ts` uses). */
const ENTRY = "E".repeat(43);
/** The fingerprint a reviewed device shows. */
const FINGERPRINT = "SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCde";

/**
 * Every route the removed flows used. The whole `/v1/bootstrap/` prefix was the server-driven add-device surface (ssh-key,
 * discovery, credential, host-key, direct and the setup and provisioning sockets), and the three `host-promote` calls were the
 * root upgrade. A request to any of them is a failure.
 */
function isRemovedRoute(pathname: string): boolean {
  return pathname.startsWith("/v1/bootstrap/")
    || ["/auth/host-promote-start", "/auth/host-promote-finish", "/auth/host-promote-status"].includes(pathname);
}

/** What the probe has seen so far on one page. */
interface Probe {
  /** Passkey calls made in the page: `credentials.get` plus `credentials.create`. */
  passkeyCalls(): Promise<number>;
  /** Paths of every request the page made, WebSocket upgrades included, in order. */
  paths: string[];
  /** The subset of `paths` that reached a removed route. */
  removed(): string[];
}

/**
 * Installs the probe before any page script runs. The counters wrap the browser's own functions and call through, so the
 * virtual authenticator still answers.
 */
async function installProbe(page: Page): Promise<Probe> {
  await page.addInitScript(() => {
    const counts = { passkeys: 0 };
    Object.defineProperty(window, "__removedEntriesProbe", { value: counts });
    for (const method of ["get", "create"] as const) {
      const original = navigator.credentials[method].bind(navigator.credentials) as (options?: unknown) => Promise<unknown>;
      Object.defineProperty(navigator.credentials, method, {
        configurable: true,
        value: (options?: unknown) => { counts.passkeys += 1; return original(options); },
      });
    }
  });
  const paths: string[] = [];
  page.on("request", (request) => { paths.push(new URL(request.url()).pathname); });
  page.on("websocket", (socket) => { paths.push(new URL(socket.url()).pathname); });
  const passkeyCalls = () => page.evaluate(() => (window as unknown as { __removedEntriesProbe: { passkeys: number } }).__removedEntriesProbe.passkeys);
  return { passkeyCalls, paths, removed: () => paths.filter(isRemovedRoute) };
}

/** Signs a new owner up against the test double with a virtual passkey and waits for the signed-in page. */
async function signUp(page: Page, name: string): Promise<void> {
  const context = page.context();
  await context.request.post("/__mock/reset");
  const setup = await (await context.request.get("/__mock/setup-token")).json() as { setup_token: string };
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", ctap2Version: "ctap2_1", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true, hasPrf: true,
  } });
  await page.goto("/?mock=1");
  await page.locator("#setup-token").fill(setup.setup_token);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("#setup-username").fill(name);
  await page.locator("#setup-display-name").fill(name);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await skipOwnDeviceStep(page);
  await expect(page.getByText("TEST DOUBLE")).toBeVisible();
}

test("an ordinary join approval moves the probe (positive control)", async ({ page }) => {
  test.setTimeout(90_000);
  const probe = await installProbe(page);
  await signUp(page, "removed_entries_control");
  const requestsBefore = probe.paths.length;

  await page.route("**/auth/device-inspect", (route) => route.fulfill({ json: {
    kind: "join_machine", key_fingerprint: FINGERPRINT, hostname: "iphone", mode: "device", account: "Fixture owner",
  } }));
  await page.route("**/auth/device-approve-start", async (route) => {
    // The double has no approval ceremony: borrow its real login options so the virtual authenticator answers.
    const login = await route.fetch({ url: new URL("/auth/login-start", route.request().url()).href, postData: "{}" });
    await route.fulfill({ json: { ...(await login.json() as object), ceremony: "approval" } });
  });
  await page.route("**/auth/device-approve-finish", (route) => route.fulfill({ json: { ok: true } }));
  await page.goto("about:blank");
  await page.goto(`/?mock=1#waiting=${ENTRY}`);
  await expect(page.getByRole("heading", { name: "Approve iphone?" })).toBeVisible();
  await page.getByText("I'm setting up this device right now").click();
  await page.getByRole("button", { name: "Approve", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Device approved" })).toBeVisible();

  // The probe saw the approval: one passkey call in the new document (the counter restarts with each document) and its requests.
  expect(await probe.passkeyCalls()).toBeGreaterThanOrEqual(1);
  const approval = probe.paths.slice(requestsBefore).filter((path) => path.startsWith("/auth/device-"));
  expect(approval).toContain("/auth/device-approve-start");
  expect(approval).toContain("/auth/device-approve-finish");
  // An ordinary join never touches a removed route either.
  expect(probe.removed()).toEqual([]);
});

test("walking where the removed entries were makes no passkey call and no removed-route request", async ({ page }) => {
  test.setTimeout(90_000);
  const probe = await installProbe(page);
  await signUp(page, "removed_entries_walk");
  const passkeysBefore = await probe.passkeyCalls();

  for (const hash of ["#/console", "#/mesh", "#/settings/access", "#/mesh/add-host", "#/console"]) {
    await page.evaluate((next) => { location.hash = next; }, hash);
    // sleep: let the page settle after the address change so a late request from it would still be inside the window.
    await page.waitForTimeout(400);
    await expect(page.getByText("Add devices", { exact: true })).toHaveCount(0);
    await expect(page.getByText("Allow full access", { exact: false })).toHaveCount(0);
  }

  // The palette no longer lists either entry.
  for (const query of ["add devices", "full access"]) {
    await page.keyboard.press("Control+Shift+K");
    await expect(page.locator("#palette")).toBeVisible();
    await page.keyboard.type(query);
    const labels = (await page.locator("#palette-results .result-label").allTextContents()).map((label) => label.trim());
    expect(labels.filter((label) => /^Add devices$|^Allow full access/.test(label)), `palette for "${query}"`).toEqual([]);
    await page.keyboard.press("Escape");
    await expect(page.locator("#palette")).toBeHidden();
  }

  expect(await probe.passkeyCalls() - passkeysBefore).toBe(0);
  expect(probe.removed()).toEqual([]);
});
