// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shell's rule removal against the Mesh test double that refuses what the server refuses (#686, #691): a delete is
 * confirmed with the receipt of the removal preview the person read, later pages of the review are optional, and an open
 * starter that widens a port rule is shown before anything is removed.
 */
import { expect, test, type Page } from "playwright/test";

/** One action the Mesh double received. */
type Call = { action: string; input: Record<string, unknown> };

/** Opens the removal page of the first rule, with the double answering as the options say. */
async function openRemoval(page: Page, options: { removalReviewPairs?: number; openDefaultUnderPortRule?: boolean } = {}): Promise<void> {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }], rules: true, ...options } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh/access-rules/remove/g1");
  await expect(page.getByRole("button", { name: "Remove rule", exact: true })).toBeVisible({ timeout: 15_000 });
}

/** What the Mesh double received for one action, in order. */
async function called(page: Page, action: string): Promise<Record<string, unknown>[]> {
  const { calls } = await (await page.request.get("/__mock/mesh/calls")).json() as { calls: Call[] };
  return calls.filter((call) => call.action === action).map((call) => call.input);
}

test("the review shows who gains reach before the rule is removed, and the delete carries the receipt", async ({ page }) => {
  await openRemoval(page, { openDefaultUnderPortRule: true });
  await expect(page.locator(".ui-impact-review, .sh-content").first()).toContainText("changes from TCP 443 to any protocol and port.");
  expect(await called(page, "mesh.grant.delete")).toHaveLength(0);
  await page.getByRole("button", { name: "Remove rule", exact: true }).click();
  await expect.poll(() => called(page, "mesh.grant.delete")).toEqual([{ name: "build-01-to-nix-cache", review: expect.any(String) }]);
  await expect(page).toHaveURL(/#\/mesh\/access-rules$/);
});

test("a large removal opens one page and confirms without asking for the rest", async ({ page }) => {
  await openRemoval(page, { removalReviewPairs: 1_000 });
  // The whole count is on the first page, above the lines and before Remove.
  await expect(page.locator(".sh-content").first()).toContainText("1,000 directed pairs to review.");
  await expect(page.locator(".sh-content").first()).toContainText("Builder 1 loses access");
  await expect(page.locator(".sh-content").first()).not.toContainText("Builder 9 loses access");
  expect(await called(page, "mesh.rule.preview")).toHaveLength(1);
  await page.getByRole("button", { name: "Remove rule", exact: true }).click();
  await expect.poll(() => called(page, "mesh.grant.delete")).toEqual([{ name: "build-01-to-nix-cache", review: expect.any(String) }]);
  expect(await called(page, "mesh.rule.preview"), "no second preview before the delete").toHaveLength(1);
});

test("optional impact pages keep the first receipt", async ({ page }) => {
  await openRemoval(page, { removalReviewPairs: 1_001 });
  await page.getByRole("button", { name: "Review more machines", exact: true }).click();
  await expect(page.locator(".sh-content").first()).toContainText("Builder 9 loses access");
  const previews = await called(page, "mesh.rule.preview");
  expect(previews).toHaveLength(2);
  const receipt = `fixture:1:build-01-to-nix-cache`;
  expect(previews[1]).toMatchObject({ continuation: receipt });
  await page.getByRole("button", { name: "Remove rule", exact: true }).click();
  await expect.poll(() => called(page, "mesh.grant.delete")).toEqual([{ name: "build-01-to-nix-cache", review: receipt }]);
});

test("a removal past the server's count says there are more pairs than it counted", async ({ page }) => {
  await openRemoval(page, { removalReviewPairs: 1_001 });
  await expect(page.locator(".sh-content").first()).toContainText("More than 1,000 directed pairs to review.");
  await expect(page.getByRole("button", { name: "Remove rule", exact: true })).toBeVisible();
});
