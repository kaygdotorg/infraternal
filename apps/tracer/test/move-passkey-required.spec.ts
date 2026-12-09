// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The passkey for the server's new address is required at once (D478 M2; owner 2026-12-09: "we shouldn't delay
 * making new passkeys"). While a move is open and the session says `move_passkey`, every screen a signed-in page can
 * open goes through the passkey card first: the app, a reload, and a device approval link. The card offers one action
 * and nothing that postpones it. The real end-to-end run is `real/move-address.spec.ts`.
 */
import { expect, test, type Page } from "playwright/test";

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
