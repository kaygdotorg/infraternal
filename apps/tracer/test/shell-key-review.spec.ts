// SPDX-License-Identifier: AGPL-3.0-only
/** Checks the key review's read and write requests in the signed-in shell. */
import { expect, test, type Locator, type Page } from "playwright/test";

/** One active fixture key, identified by its public one-way handle, in the shape the server lists it. */
const key = { id: "fixture-key", device: "Build runner", name: "Build runner", scopes: ["status:read"], state: "active", expires_at: 2_000_000_000, hard_expires_at: null };

/** The server's own reply to `POST /auth/api-list`: a page of keys and the cursor of the next page, or null. */
const listing = (keys: unknown[], next_cursor: number | null = null) => ({ keys, next_cursor });

/**
 * The API keys group on Settings, Access, once the shell has mounted it.
 *
 * A cold shell takes about 5.7 s to mount here (#580): the page has no cache, the test link has a 300 ms round trip over
 * HTTP/1.1, and the shell's ~35 chunks queue on six connections. So the mount gets the suite's usual 15 s shell wait.
 * The group asks for the list the moment it exists, and the caller's checks on its answer keep the default wait. A retry,
 * back-off or fixed delay inside the group still fails them, whatever the shell's start costs.
 */
async function keysGroup(page: Page): Promise<Locator> {
  const group = page.locator(".sh-access-keys-group");
  await expect(group).toBeAttached({ timeout: 15_000 });
  return group;
}

/** A direct link must be as safe as opening review from a key row. */
const review = `/?mock=1&proto=product&fresh=1&theme=ink#/settings/access/api-keys/revoke/${key.id}`;

test("opening or cancelling key review sends zero revocations", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const writes: unknown[] = [];
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: listing([key]) }));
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

test("key review stays unavailable with a bare-list reply the server no longer sends", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: [{ id: key.id, device: key.device, scopes: key.scopes, expires_at: key.expires_at, active: true }] }));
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
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: listing(keys) }));
  await page.route("**/auth/api-revoke", (route) => {
    writes.push(route.request().postDataJSON());
    keys = [];
    return route.fulfill({ json: { ok: true } });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const leaf = page.locator(".sh-key-leaf");
  // The shell opens the address only after it has restored the saved workspace, which on a loaded host can take longer than the
  // default five seconds; the first wait is long and everything after it, once the shell is up, keeps the default.
  await expect(leaf).toContainText("Build runner", { timeout: 20_000 });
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
  await page.route("**/auth/api-list", (route) => fails ? route.fulfill({ status: 500, json: {} }) : route.fulfill({ json: listing([key]) }));
  await page.setViewportSize({ width: 393, height: 852 });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const again = (await keysGroup(page)).getByRole("button", { name: "Try again" });
  await expect(again).toBeVisible();
  fails = false;
  await again.click();
  await page.locator(".sh-key-leaf").click();
  await expect(page).toHaveURL(/#\/settings\/access\/api-keys\/fixture-key$/);
});

test("an account with no keys sees an empty list, not an error", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.route("**/auth/api-list", (route) => route.fulfill({ json: listing([]) }));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  await expect(await keysGroup(page)).toContainText("No API keys");
  await expect(page.getByText("Couldn’t read your API keys.")).toHaveCount(0);
  await expect(page.locator(".sh-access-keys-group").getByRole("button", { name: "Try again" })).toHaveCount(0);
});

test("the keys list follows the cursor, hides ended keys and shows a key with no expiry", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  const ended = { ...key, id: "ended-key", device: "Old laptop", state: "ended", ended_at: 1_700_000_000, ended_by: "system", reason: "expired" };
  const forever = { ...key, id: "forever-key", device: "Standing key", expires_at: null };
  const asked: unknown[] = [];
  await page.route("**/auth/api-list", (route) => {
    const body = route.request().postDataJSON() as { after?: number };
    asked.push(body);
    return route.fulfill({ json: body.after === 7 ? listing([forever]) : listing([ended, key], 7) });
  });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  const group = await keysGroup(page);
  await expect(group).toContainText("Build runner");
  await expect(group).toContainText("Standing key");
  await expect(group).toContainText("Never");
  await expect(group).not.toContainText("Old laptop");
  expect(asked).toEqual([{}, { after: 7 }]);
});

test("a cursor that does not move forward fails at once instead of looping", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  let asked = 0;
  await page.route("**/auth/api-list", (route) => { asked += 1; return route.fulfill({ json: listing([key], 7) }); });
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/access");
  await expect(await keysGroup(page)).toContainText("Couldn’t read your API keys.");
  expect(asked).toBe(2);
});
