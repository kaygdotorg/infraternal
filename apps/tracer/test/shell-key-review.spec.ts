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

test("a key on Access opens its facts in its row and asks before it revokes", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  let keys = [key];
  const writes: unknown[] = [];
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: keys }));
  await page.route("**/auth/api-revoke", (route) => {
    writes.push(route.request().postDataJSON());
    keys = [];
    return route.fulfill({ json: { ok: true } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const leaf = page.locator(".sh-key-leaf");
  await expect(leaf).toContainText("Build runner");
  await leaf.click();
  await expect(leaf).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator(".sh-key-expand")).toContainText(key.id);
  await page.locator(".sh-key-expand").getByRole("button", { name: "Revoke Build runner" }).click();
  await page.keyboard.press("Escape");
  await expect(page.locator(".sh-key-expand").getByRole("button", { name: "Revoke Build runner" })).toBeFocused();
  await leaf.click();
  await expect(page.locator(".sh-key-expand")).toHaveCount(0);

  await page.locator(".sh-key-quick-revoke").click();
  const ask = page.getByRole("group", { name: "Revoke Build runner?" });
  await ask.getByRole("button", { name: "Cancel" }).click();
  await expect(ask).toHaveCount(0);
  expect(writes).toEqual([]);
  await page.locator(".sh-key-quick-revoke").click();
  await ask.getByRole("button", { name: "Revoke", exact: true }).click();
  await expect(page.locator(".sh-access-keys-group")).toContainText("No API keys");
  expect(writes).toEqual([{ id: key.id, confirm_name: key.device }]);
});

test("the keys on Access can be asked for again after a failure, and open their own page on a phone", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  let fails = true;
  await page.route("**/auth/api-list", (route) => fails ? route.fulfill({ status: 500, json: {} }) : route.fulfill({ json: [key] }));
  await page.setViewportSize({ width: 393, height: 852 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const again = page.locator(".sh-access-keys-group").getByRole("button", { name: "Try again" });
  await expect(again).toBeVisible();
  fails = false;
  await again.click();
  await page.locator(".sh-key-leaf").click();
  await expect(page).toHaveURL(/#\/settings\/access\/api-keys\/fixture-key$/);
});
