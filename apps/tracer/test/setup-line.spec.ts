// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The unfinished-setup line on the signed-in page (#801 U5, D498, review P2-B; wording approved for
 * review P3-2, orch Q2), on the production preview build over the test double. One persistent
 * toast says "Finishing server setup…" while quiet attempts run. Once they gave up, the owner's line
 * says "This server isn't fully set up." with "Finish setup", and choosing it says "Waiting for you
 * to authenticate…" while the passkey prompt is up. Anyone else's line asks them to ask the owner,
 * with no action. When a passkey prompt needs one more press, the line says "One more step to finish
 * setting up." with "Continue" (r4 review P3-2). `&setup=` (preview builds only) picks the phase; its ceremony never answers, so
 * the waiting line stays. The attempts themselves are unit tested (`src/roster-setup.test.ts`).
 * Desktop and phone screenshots go to the evidence folder.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** The product page over the test double, in the ink theme. */
const fixture = "/?mock=1&proto=product&fresh=1&theme=ink";
/** The line while quiet attempts run, as `roster-setup.ts` says it. */
const FINISHING = "Finishing server setup…";
/** The owner's line once they gave up, with "Finish setup". */
const UNFINISHED = "This server isn't fully set up.";
/** Anyone else's line, with no action. */
const ASK_OWNER = "This server isn't fully set up. Ask the owner to finish setup.";
/** The line when a passkey prompt needs one more press, with "Continue". */
const ONE_MORE = "One more step to finish setting up.";
/** The line while the owner's ceremony waits for them. */
const AUTHENTICATE = "Waiting for you to authenticate…";
/** The two sizes the owner reviews: a desktop window and an iPhone. */
const SIZES = { desktop: { width: 1440, height: 900 }, phone: { width: 393, height: 852 } } as const;

/** Open the signed-in shell with the line in `phase`, at `size`. */
async function open(page: Page, phase: string, size: keyof typeof SIZES): Promise<void> {
  await page.setViewportSize(SIZES[size]);
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`${fixture}&setup=${phase}#/console`);
  await expect(page.locator(".sh-root")).toBeVisible({ timeout: 15000 });
}

/** The line's toast card, by its exact words. */
const card = (page: Page, line: string) => page.locator(".ui-toast").filter({ has: page.getByText(line, { exact: true }) });

for (const size of Object.keys(SIZES) as (keyof typeof SIZES)[]) {
  test(`the setup line while retrying, the owner's Finish setup and its wait, Continue, and anyone else's line (${size})`, async ({ page }) => {
    await open(page, "finishing", size);
    await expect(card(page, FINISHING)).toBeVisible();
    await expect(card(page, FINISHING).getByRole("button")).toHaveCount(0);
    await page.screenshot({ path: tracerEvidencePath("setup-line", `retrying-${size}.png`), animations: "disabled" });

    await open(page, "stopped", size);
    const finish = card(page, UNFINISHED).getByRole("button", { name: "Finish setup" });
    await expect(finish).toBeVisible();
    await page.screenshot({ path: tracerEvidencePath("setup-line", `owner-finish-${size}.png`), animations: "disabled" });
    await finish.click();
    await expect(card(page, AUTHENTICATE)).toBeVisible();
    await expect(card(page, AUTHENTICATE).getByRole("button")).toHaveCount(0);
    await page.screenshot({ path: tracerEvidencePath("setup-line", `authenticating-${size}.png`), animations: "disabled" });

    await open(page, "continue", size);
    const go = card(page, ONE_MORE).getByRole("button", { name: "Continue" });
    await expect(go).toBeVisible();
    await page.screenshot({ path: tracerEvidencePath("setup-line", `continue-${size}.png`), animations: "disabled" });
    await go.click();
    await expect(card(page, AUTHENTICATE)).toBeVisible();

    await open(page, "unfinished", size);
    await expect(card(page, ASK_OWNER)).toBeVisible();
    await expect(card(page, ASK_OWNER).getByRole("button")).toHaveCount(0);
    await page.screenshot({ path: tracerEvidencePath("setup-line", `non-owner-${size}.png`), animations: "disabled" });
  });
}

test("the owner's later sign-in offers Finish setup on the same line", async ({ page }) => {
  await open(page, "finish", "desktop");
  await expect(card(page, UNFINISHED).getByRole("button", { name: "Finish setup" })).toBeVisible();
});
