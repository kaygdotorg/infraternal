// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Checks that a tapped approval notification opens that approval's review (#770).
 *
 * A notification carries only a random tap id. The service worker either opens the app at `/#push=<id>` (no window
 * open) or posts `{type: "push-open", id}` to an open window. Both paths must ask the server where the id leads and
 * land on the same review page the CLI's link opens. The browser's own notification click cannot be driven from a
 * test, so each spec starts where the worker's click handler hands over.
 */
import { expect, test, type Page } from "playwright/test";
import { approvalFragment, approvalTitle, mockApprovalReview } from "./approval-review-fixture";
import { tracerEvidencePath } from "./evidence-path";

/** The signed-in product shell on the test double. */
const shellUrl = "/?mock=1&proto=product&theme=ink";
/** A tap id of the shape the server hands out (16 random bytes, base64url). */
const tapId = "q2Vh7cQxW0b9mZtLr8sN4w";

/** Answer the tap lookup with the approval the notification was sent for, and record each id asked about. */
async function routePushOpen(page: Page): Promise<string[]> {
  const asked: string[] = [];
  await page.route("**/auth/push-open", async (route) => {
    const body: unknown = route.request().postDataJSON();
    asked.push(body && typeof body === "object" && "id" in body && typeof body.id === "string" ? body.id : "?");
    await route.fulfill({ json: { open: "approval", fragment: approvalFragment.slice(1) } });
  });
  return asked;
}

test.beforeEach(async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 760 });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
});

test("a tap with no window open opens the approval it was sent for", async ({ page }) => {
  await mockApprovalReview(page);
  const asked = await routePushOpen(page);
  await page.goto(`${shellUrl}#push=${tapId}`);
  await expect(page.getByRole("heading", { name: approvalTitle })).toBeVisible({ timeout: 30_000 });
  expect(asked).toEqual([tapId]);
  // The tap id is spent: it leaves the address, so a reload does not follow it again.
  expect(new URL(page.url()).hash.includes("push=")).toBe(false);
  await page.screenshot({ path: tracerEvidencePath("push-tap-cold.png") });
});

test("a tap while the app is open opens the approval in that window", async ({ page }) => {
  await mockApprovalReview(page);
  const asked = await routePushOpen(page);
  await page.goto(shellUrl);
  await expect(page.locator(".terminal-host").first()).toBeVisible({ timeout: 30_000 });
  expect(asked).toEqual([]);
  // What the worker's click handler sends to an open window.
  await page.evaluate((id) => {
    navigator.serviceWorker.dispatchEvent(new MessageEvent("message", { data: { type: "push-open", id } }));
  }, tapId);
  await expect(page.getByRole("heading", { name: approvalTitle })).toBeVisible({ timeout: 30_000 });
  expect(asked).toEqual([tapId]);
  await page.screenshot({ path: tracerEvidencePath("push-tap-warm.png") });
});

test("a message that is not a push tap is ignored", async ({ page }) => {
  await mockApprovalReview(page);
  const asked = await routePushOpen(page);
  await page.goto(shellUrl);
  await expect(page.locator(".terminal-host").first()).toBeVisible({ timeout: 30_000 });
  // The odd messages go first and one real tap last: by the time the real tap's review shows, a lookup for any of the
  // earlier ones would already have been recorded, so no wait for "nothing happened" is needed.
  await page.evaluate((id) => {
    for (const data of [{ type: "push-open", id: "../escape" }, { type: "other", id: "abc" }, "push-open", { type: "push-open", id }]) {
      navigator.serviceWorker.dispatchEvent(new MessageEvent("message", { data }));
    }
  }, tapId);
  await expect(page.getByRole("heading", { name: approvalTitle })).toBeVisible({ timeout: 30_000 });
  expect(asked).toEqual([tapId]);
});
