// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The unfinished-setup line on the signed-in page (#801 U5, D498, review P2-B), on the production
 * preview build over the test double: one persistent toast says the line while quiet attempts run,
 * gains Retry once they gave up, and Retry moves it back to waiting. A later sign-in's line has no
 * action. `&setup=` (preview builds only) picks the phase; the attempts themselves are unit tested
 * (`src/roster-setup.test.ts`). Desktop and phone screenshots go to the evidence folder.
 */
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** The product page over the test double, in the ink theme. */
const fixture = "/?mock=1&proto=product&fresh=1&theme=ink";
/** The line, as `roster-setup.ts` says it. */
const LINE = "Your account isn't set up yet, finishing setup…";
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

/** The line's toast card. */
const card = (page: Page) => page.locator(".ui-toast").filter({ hasText: LINE });

for (const size of Object.keys(SIZES) as (keyof typeof SIZES)[]) {
  test(`the setup line waits, offers Retry once the attempts gave up, and Retry waits again (${size})`, async ({ page }) => {
    await open(page, "finishing", size);
    await expect(card(page)).toBeVisible();
    await expect(card(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
    await page.screenshot({ path: tracerEvidencePath("setup-line", `finishing-${size}.png`), animations: "disabled" });

    await open(page, "stopped", size);
    const retry = card(page).getByRole("button", { name: "Retry" });
    await expect(retry).toBeVisible();
    await page.screenshot({ path: tracerEvidencePath("setup-line", `retry-${size}.png`), animations: "disabled" });
    await retry.click();
    await expect(card(page)).toBeVisible();
    await expect(card(page).getByRole("button", { name: "Retry" })).toHaveCount(0);
  });
}

test("a later sign-in's setup line has no action", async ({ page }) => {
  await open(page, "unfinished", "desktop");
  await expect(card(page)).toBeVisible();
  await expect(card(page).getByRole("button")).toHaveCount(0);
});
