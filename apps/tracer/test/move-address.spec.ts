// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The mockup of "Move to a new address" (D478, #784): the owner's pages in Settings and the screens a browser meets.
 * The spec walks every state in Ink and Paper at a desktop and a phone size, checks that each state shows its own words
 * and that no page scrolls sideways, and saves a screenshot of each one outside the checkout (`tracerEvidencePath`).
 */
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Where the screenshots go. */
const captures = tracerEvidencePath("move-address");
mkdirSync(captures, { recursive: true });

/** The owner's states, each with a phrase that only that state shows. */
const OWNER: ReadonlyArray<readonly [string, string]> = [
  ["address", "Check address"],
  ["checking", "Checking infra.example.org"],
  ["checks-failed", "Add this record to DNS"],
  ["ready", "What happens when you start"],
  ["tap", "Waiting for your passkey"],
  ["moving", "Not moved yet: 5 still use"],
  ["moving-all", "Not moved yet: nobody"],
  ["end", "Who loses the old address"],
  ["end-all", "Nobody. Everyone has moved."],
  ["tap-end", "Waiting for your passkey"],
  ["ended", "The move is finished."],
];
/** The browser screens, each with a phrase that only that scene shows. */
const SCENES: ReadonlyArray<readonly [string, string]> = [
  ["handoff", "Moving to a new address"],
  ["handoff-done", "Moved to a new address"],
  ["fallback", "This browser needs to sign in again"],
  ["qr", "Scan with a signed-in device"],
  ["recovery", "Use your recovery key"],
  ["passkey", "Make a passkey for this address"],
  ["passkey-done", "Passkey made"],
];
/** The two sizes and the two themes the owner reviews. */
const SIZES = [{ name: "desktop", width: 1440, height: 900 }, { name: "phone", width: 393, height: 852 }] as const;
const THEMES = ["ink", "paper"] as const;

/** Throws when the page scrolls sideways: a mockup must fit its width. */
async function expectNoSidewaysScroll(page: Page): Promise<void> {
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  expect(overflow, "the page must not scroll sideways").toBeLessThanOrEqual(0);
}

for (const theme of THEMES) for (const size of SIZES) {
  test(`owner pages, ${theme}, ${size.name}`, async ({ page }) => {
    await page.setViewportSize({ width: size.width, height: size.height });
    await page.request.post("/__mock/reset");
    await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
    await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}#/settings/move-address/address`);
    const shell = page.locator(".sh-root");
    await expect(shell.getByRole("button", { name: "Check address" })).toBeVisible({ timeout: 20000 });
    for (const [state, phrase] of OWNER) {
      await page.evaluate((hash) => { location.hash = hash; }, `#/settings/move-address/${state}`);
      await expect(shell.getByText(phrase, { exact: false }).first()).toBeVisible({ timeout: 10000 });
      if (state === "checking") {
        // sleep: the checks run one after another on a timer; the shot is of the run in the middle
        await page.waitForTimeout(1400);
        await page.screenshot({ path: resolve(captures, `owner-checking-running-${theme}-${size.name}.png`) });
        await expect(shell.getByText("All checks passed.")).toBeVisible({ timeout: 10000 });
      }
      // sleep: the window slide and the sheet fade finish within 600 ms; the shot is of the settled page
      await page.waitForTimeout(700);
      await expectNoSidewaysScroll(page);
      await page.screenshot({ path: resolve(captures, `owner-${state}-${theme}-${size.name}.png`) });
    }
  });

  test(`browser screens, ${theme}, ${size.name}`, async ({ page }) => {
    await page.setViewportSize({ width: size.width, height: size.height });
    for (const [scene, phrase] of SCENES) {
      await page.goto(`/?mock=1&proto=move&scene=${scene}&theme=${theme}`);
      await expect(page.getByRole("heading", { name: phrase })).toBeVisible({ timeout: 20000 });
      if (scene === "handoff") {
        await page.screenshot({ path: resolve(captures, `screen-handoff-running-${theme}-${size.name}.png`) });
        await expect(page.getByText("Moved. Opening infra.example.org")).toBeVisible({ timeout: 5000 });
      }
      // sleep: the card's fade-in finishes within 600 ms; the shot is of the settled card
      await page.waitForTimeout(700);
      await expectNoSidewaysScroll(page);
      await page.screenshot({ path: resolve(captures, `screen-${scene}-${theme}-${size.name}.png`) });
    }
  });
}
