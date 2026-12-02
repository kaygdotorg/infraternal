// SPDX-License-Identifier: AGPL-3.0-only
/** Checks the key review's read and write requests in the signed-in shell. */
import { expect, test } from "playwright/test";

/** One active fixture key, identified by its public one-way handle. */
const key = { id: "fixture-key", device: "Build runner", scopes: ["status:read"], expires_at: 2_000_000_000, active: true };

/** A direct link must be as safe as opening review from a key row. */
const review = `/?mock=1&proto=product&fresh=1&theme=ink#/settings/access/api-keys/revoke/${key.id}`;

test("opening or cancelling key review sends zero revocations", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const writes: unknown[] = [];
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: [key] }));
  await page.route("**/auth/api-revoke", (route) => {
    writes.push(route.request().postDataJSON());
    return route.fulfill({ json: { ok: true } });
  });
  const first = page.waitForRequest((request) => /\/auth\/api-(list|revoke)$/.test(request.url()));
  await page.goto(review);
  expect(new URL((await first).url()).pathname).toBe("/auth/api-list");
  await expect(page.getByRole("heading", { name: "Revoke Build runner?" })).toBeVisible();
  expect(writes).toEqual([]);
  await page.getByRole("button", { name: "Keep key", exact: true }).click();
  await expect(page).toHaveURL(/#\/settings\/access\/api-keys\/fixture-key$/);
  expect(writes).toEqual([]);

  await page.goto(review);
  await page.locator(".ui-impact").getByRole("button", { name: "Revoke key", exact: true }).click();
  await expect(page).toHaveURL(/#\/settings\/access\/api-keys$/);
  expect(writes).toEqual([{ id: key.id, confirm_name: key.device }]);
});

test("key review stays unavailable with the older inventory contract", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: [{ id: key.id, device: key.device, scopes: key.scopes }] }));
  const writes: string[] = [];
  await page.route("**/auth/api-revoke", (route) => {
    writes.push(route.request().url());
    return route.fulfill({ json: { ok: true } });
  });
  await page.goto(review);
  await expect(page.getByText("Couldn’t read your API keys.", { exact: true })).toBeVisible({ timeout: 15_000 });
  await expect(page.locator(".ui-impact").getByRole("button", { name: "Revoke key", exact: true })).toHaveCount(0);
  expect(writes).toEqual([]);
});
