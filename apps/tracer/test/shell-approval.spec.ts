// SPDX-License-Identifier: AGPL-3.0-only
/** Checks the standalone review reached from a CLI approval link. */
import { expect, test } from "playwright/test";
import { approvalFragment, approvalTitle, mockApprovalReview } from "./approval-review-fixture";

/** The approval link as opened in a fresh tab, even when the signed-in shell is enabled. */
const reviewUrl = `/?mock=1&proto=product&fresh=1&theme=ink${approvalFragment}`;

test.beforeEach(async ({ page }) => {
  await page.setViewportSize({ width: 393, height: 620 });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
});

test("cancelling the passkey prompt refuses the request without approving it", async ({ page }) => {
  const writes = await mockApprovalReview(page);
  await page.addInitScript(() => {
    Object.defineProperty(navigator.credentials, "get", {
      value: async () => { throw new DOMException("The test cancelled the passkey prompt.", "NotAllowedError"); },
    });
  });
  await page.goto(reviewUrl);
  await expect(page.getByRole("heading", { name: approvalTitle })).toBeVisible({ timeout: 15_000 });
  await expect(page).toHaveURL(reviewUrl.replace(approvalFragment, ""));
  expect(writes).toEqual([]);

  await page.getByRole("button", { name: "Confirm with passkey" }).click();
  await expect(page.getByRole("heading", { name: "Refused", exact: true })).toBeVisible();
  expect(writes).toEqual(["/auth/action-approval-refuse"]);
});

test("Refuse ends the review without presenting a passkey prompt", async ({ page }) => {
  const writes = await mockApprovalReview(page);
  let prompts = 0;
  await page.exposeFunction("recordPasskeyPrompt", () => { prompts++; });
  await page.addInitScript(() => {
    Object.defineProperty(navigator.credentials, "get", { value: async () => {
      await (window as Window & { recordPasskeyPrompt(): Promise<void> }).recordPasskeyPrompt();
      return null;
    } });
  });
  await page.goto(reviewUrl);
  await expect(page.getByRole("heading", { name: approvalTitle })).toBeVisible({ timeout: 15_000 });
  expect(writes).toEqual([]);

  await page.getByRole("button", { name: "Refuse", exact: true }).click();
  await expect(page.getByRole("heading", { name: "Refused", exact: true })).toBeVisible();
  await expect(page.getByText("Return to the terminal that asked for approval.")).toBeVisible();
  expect(writes).toEqual(["/auth/action-approval-refuse"]);
  expect(prompts).toBe(0);
});
