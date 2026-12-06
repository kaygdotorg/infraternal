// SPDX-License-Identifier: AGPL-3.0-only
/** Supplies the same synthetic action review to the standalone spec and the shell audit. */
import type { Page } from "playwright";

/** The fragment shape printed by the CLI, with a synthetic token. */
export const approvalFragment = `#action-approval=${"A".repeat(43)}`;

/** The title shown when the standalone review has loaded the requested action. */
export const approvalTitle = "Make operator an Admin?";

/** Stubs the signed-in review and records each decision request in the order sent. */
export async function mockApprovalReview(page: Page): Promise<string[]> {
  await page.route("**/auth/session", (route) => route.fulfill({
    json: { user_id: "fixture-owner", hostname: "fixture", username: "owner" },
  }));
  await page.route("**/auth/action-approval-review", (route) => route.fulfill({ json: {
    user_id: "fixture-owner", requester: "owner", device: "Build runner", reported_surface: "CLI", observed_source: null,
    user_code: "AAAA-AAAA", expires: 2_000_000_000,
    action: { kind: "role", username: "operator", role: "admin", effect: "Can manage machines." },
  } }));
  await page.route("**/auth/action-approve-start", (route) => route.fulfill({
    json: { ceremony: "fixture", user_id: "fixture-owner", options: { publicKey: { challenge: "AQ" } } },
  }));
  const writes: string[] = [];
  await page.route(/\/auth\/action-(approval-refuse|approve-finish)$/, (route) => {
    writes.push(new URL(route.request().url()).pathname);
    return route.fulfill({ json: { state: "refused" } });
  });
  return writes;
}
