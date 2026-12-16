// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Checks setup's step row (#1105) on whatever setup card the page shows: six dots, the step on screen marked current,
 * every step before it done, and the "step N of 6" line above the title. Browser specs of the setup cards call
 * {@link expectSetupStep} so the row is checked the same way on every card.
 */
import { expect, type Page } from "playwright/test";

/** How many steps setup counts across its cards (`src/setup-steps.ts`). */
export const SETUP_STEPS = 6;

/**
 * Expects the visible setup card to show step `step` (1 to 6) as current, or all six done when `step` is 7 (the
 * success card after the last step, which has no "step N of 6" line).
 */
export async function expectSetupStep(page: Page, step: number): Promise<void> {
  const row = page.locator(".auth-card ol.auth-steps");
  await expect(row).toHaveCount(1);
  await expect(row).toBeVisible();
  const dots = row.locator(".auth-dot");
  await expect(dots).toHaveCount(SETUP_STEPS);
  for (let i = 0; i < SETUP_STEPS; i += 1) {
    const dot = dots.nth(i);
    await expect(dot).toHaveAttribute("aria-label", `Step ${i + 1}${i + 1 < step ? ", done" : ""}`);
    if (i + 1 === step) await expect(dot).toHaveAttribute("aria-current", "step");
    else await expect(dot).not.toHaveAttribute("aria-current");
  }
  const eyebrow = page.locator(".auth-card .auth-eyebrow");
  if (step <= SETUP_STEPS) await expect(eyebrow).toHaveText(`step ${step} of ${SETUP_STEPS}`);
  else await expect(eyebrow).toHaveCount(0);
}
