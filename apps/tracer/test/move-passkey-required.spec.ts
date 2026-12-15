// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The passkey for the server's new address is required at once (D478 M2; owner 2026-12-09: "we shouldn't delay
 * making new passkeys"). While a move is open and the session says `move_passkey`, every screen a signed-in page can
 * open goes through the passkey card first: the app, a reload, and a device approval link, also when the page signs
 * in first. The card offers one action and nothing that postpones it. The real end-to-end run is `real/move-address.spec.ts`.
 */
import { expect, test, type Page } from "playwright/test";
import { skipOwnDeviceStep } from "./helpers/owner-setup";

/** The signed-in person of the fixture session. */
const OWNER = "11111111-1111-4111-8111-111111111111";

/** A signed-in session on the new address with no passkey for it yet. */
async function routeMovingSession(page: Page): Promise<void> {
  await page.route("**/auth/status", (route) => route.fulfill({ json: { setup_required: false } }));
  await page.route("**/auth/session", (route) => route.fulfill({ json: {
    user_id: OWNER,
    username: "fixture_owner",
    display_name: "Fixture owner",
    device: "Browser",
    fresh: Math.floor(Date.now() / 1000),
    hostname: "fixture",
    move_passkey: { from: "https://old.example.test", to: "https://new.example.test" },
  } }));
}

/** The card is shown with its one action and no way to put the passkey off. */
async function expectRequiredCard(page: Page): Promise<void> {
  const card = page.locator(".auth-card");
  await expect(page.getByRole("heading", { name: "Make a passkey for this address" })).toBeVisible();
  // The card's only action; the "What happens" rows are list entries, not actions.
  await expect(card.locator(".auth-footer").getByRole("button")).toHaveCount(1);
  await expect(card.getByRole("button").filter({ hasNotText: /^Tap [12]: / })).toHaveCount(1);
  await expect(card.getByRole("button", { name: "Make passkey" })).toBeVisible();
  await expect(card.getByRole("link")).toHaveCount(0);
  for (const word of [/later/i, /skip/i, /not now/i, /remind/i]) await expect(card.getByText(word)).toHaveCount(0);
  await expect(page.locator(".sh-root")).toHaveCount(0);
}

test("the new-address passkey comes before the app, also after a reload", async ({ page }) => {
  let sockets = 0;
  page.on("websocket", () => { sockets += 1; });
  await routeMovingSession(page);
  await page.goto("/");
  await expectRequiredCard(page);
  await page.reload();
  await expectRequiredCard(page);
  expect(sockets).toBe(0);
});

test("a device approval link waits until the new-address passkey exists", async ({ page }) => {
  let inspected = 0;
  await routeMovingSession(page);
  await page.route("**/auth/device-inspect", (route) => {
    inspected += 1;
    return route.fulfill({ json: { device: "laptop", scopes: ["hosts:read"], lifetime_seconds: 86400 } });
  });
  await page.goto("/?device_code=AbCdEfGhIjKlMnOp");
  await expectRequiredCard(page);
  await expect(page.getByRole("heading", { name: "Approve device sign-in" })).toHaveCount(0);
  expect(inspected).toBe(0);
});

test("signing in from a device approval link makes the new-address passkey first", async ({ page }) => {
  test.setTimeout(90_000);
  const context = page.context();
  // A real owner and passkey on the double, so the sign-in below is a real ceremony with a virtual authenticator.
  await context.request.post("/__mock/reset");
  const setup = await (await context.request.get("/__mock/setup-token")).json() as { setup_token: string };
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      ctap2Version: "ctap2_1",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
      hasPrf: true,
    },
  });
  await page.goto("/?mock=1");
  await page.locator("#setup-token").fill(setup.setup_token);
  await page.getByRole("button", { name: "Continue" }).click();
  await page.locator("#setup-username").fill("move_passkey_test");
  await page.locator("#setup-display-name").fill("Move passkey test");
  await page.getByRole("button", { name: "Continue" }).click();
  await page.getByRole("button", { name: "Create passkey" }).click();
  await expect(page.getByRole("heading", { name: "Save your recovery key" })).toBeVisible();
  await page.locator(".auth-check").click();
  await page.getByRole("button", { name: "Open infraternal" }).click();
  await skipOwnDeviceStep(page);
  await expect(page.getByText("TEST DOUBLE")).toBeVisible();

  // Signed out; from here the server is mid-move and this person has no passkey for the new address yet.
  await context.clearCookies();
  await page.route("**/auth/session", async (route) => {
    const response = await route.fetch();
    if (response.status() !== 200) return route.fulfill({ response });
    const json = { ...await response.json() as object, move_passkey: { from: "https://old.example.test", to: "https://new.example.test" } };
    return route.fulfill({ response, json });
  });
  let inspected = 0;
  await page.route("**/auth/device-inspect", (route) => {
    inspected += 1;
    return route.fulfill({ json: { device: "laptop", scopes: ["hosts:read"], lifetime_seconds: 86400 } });
  });

  await page.goto("/?device_code=AbCdEfGhIjKlMnOp");
  await expect(page.getByRole("heading", { name: "Welcome back" })).toBeVisible();
  await page.getByRole("button", { name: "Continue with passkey" }).click();
  await expectRequiredCard(page);
  await expect(page.getByRole("heading", { name: "Approve device sign-in" })).toHaveCount(0);
  expect(inspected).toBe(0);
});
