// SPDX-License-Identifier: AGPL-3.0-only
/** Requests opened from a URL use the same scoped approval state and only explicit decisions can write. */
import { expect, test } from "playwright/test";

/** A synthetic request fragment with the same shape as the service link. */
const fragment = `#action-approval=${"A".repeat(43)}`;

test("an approval link hides its token and Cancel leaves the review untouched", async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 620 });
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.route("**/auth/session", (route) => route.fulfill({ json: { user_id: "fixture-owner", hostname: "fixture", username: "owner" } }));
  await page.route("**/auth/action-approval-review", (route) => route.fulfill({ json: {
    user_id: "fixture-owner", requester: "owner", device: "Build runner", reported_surface: "CLI", observed_source: null,
    user_code: "AAAA-AAAA", expires: 2_000_000_000, action: { kind: "role", username: "operator", role: "admin", effect: "Can manage machines." },
  } }));
  await page.route("**/auth/action-approve-start", (route) => route.fulfill({ json: { ceremony: "fixture", user_id: "fixture-owner", options: { publicKey: {} } } }));
  const writes: string[] = [];
  await page.route(/\/auth\/action-(approval-refuse|approve-finish)$/, (route) => {
    writes.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: { state: "refused" } });
  });

  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${fragment}`);
  await expect(page.getByRole("button", { name: "Approve with passkey" })).toBeVisible({ timeout: 15_000 });
  await expect(page).toHaveURL(/#\/settings\/approval$/);
  await expect(page.getByText("Not available", { exact: true })).toBeVisible();
  expect(writes).toEqual([]);
  await page.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(page).toHaveURL(/#\/console$/);
  expect(writes).toEqual([]);

  await page.evaluate((hash) => { location.hash = hash; }, fragment);
  await page.getByRole("button", { name: "Refuse", exact: true }).click();
  await expect(page.getByText("You refused this request.")).toBeInViewport({ ratio: 0.9 });
  expect(writes).toEqual(["/auth/action-approval-refuse"]);
});
