// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Menus and popovers keep the screen's gutter on a phone (D468, J1957, #691). At 393 px the window menu once ran to the right screen edge:
 * a hugging popover was measured while it still stood at its last place, so it read narrower than it rendered and the clamp let it past the
 * edge. Each test opens a popover the way a person does and checks that every open menu or popover keeps 16 px from both sides of the screen.
 *
 * It runs on a phone-sized touch viewport over the test double.
 */
import { expect, test, type Page } from "playwright/test";

/** The shell's gutter on a phone: windows, bars and popovers keep it from the screen's sides. */
const GUTTER = 16;
/** The phone widths the owner checks: the small iPhone and the current one. */
const WIDTHS = [375, 393] as const;

/** Opens the product shell on a touch phone of `width` at the page of `hash`, and waits for the bottom bar. */
async function open(page: Page, width: number, hash: string): Promise<void> {
  await page.setViewportSize({ width, height: 852 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root[data-phone] .sh-dock-pill:visible").first()).toBeVisible({ timeout: 15_000 });
}

/** A touch context, with the mobile flag in Chromium so that the viewport meta applies. */
async function phone(browser: import("playwright/test").Browser): Promise<Page> {
  const context = await browser.newContext({ hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
  return context.newPage();
}

/** The left and right gaps between every visible menu or popover and the screen's sides, once its open motion has ended. */
async function gaps(page: Page): Promise<{ name: string; left: number; right: number }[]> {
  const surface = page.locator(".ui-anchored-popover, [role='menu']").first();
  await expect(surface).toBeVisible();
  // The open motion scales the popover from 0.96: measure its resting box, not a frame of the animation. Only the popovers' own motions are
  // awaited: a page can run an endless animation (a background shader) whose `finished` never settles.
  await page.evaluate(() => Promise.all([...document.querySelectorAll(".ui-anchored-popover, [role='menu']")]
    .flatMap((el) => el.getAnimations()).map((animation) => animation.finished.catch(() => undefined))));
  return page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".ui-anchored-popover, [role='menu']")]
    .filter((el) => el.getClientRects().length)
    .map((el) => {
      const box = el.getBoundingClientRect();
      return { name: el.getAttribute("aria-label") ?? el.className, left: box.left, right: innerWidth - box.right };
    }));
}

/** Fails with the popover's name and gaps when one comes closer to a side than the gutter (half a pixel of rounding is allowed). */
function expectGutter(found: { name: string; left: number; right: number }[]): void {
  expect(found.length).toBeGreaterThan(0);
  for (const { name, left, right } of found) {
    expect(left, `${name}: gap to the left edge`).toBeGreaterThanOrEqual(GUTTER - 0.5);
    expect(right, `${name}: gap to the right edge`).toBeGreaterThanOrEqual(GUTTER - 0.5);
  }
}

for (const width of WIDTHS) {
  test(`the window menu of a list keeps the gutter at ${width}`, async ({ browser }) => {
    const page = await phone(browser);
    await open(page, width, "#/console");
    await page.locator(".sh-dock-pill:visible").first().click();
    expectGutter(await gaps(page));
  });

  test(`the window menu of a terminal keeps the gutter at ${width}`, async ({ browser }) => {
    const page = await phone(browser);
    await open(page, width, "#/console");
    // A terminal's menu is the widest (its first row is two lines long), so it is the one that reached the edge.
    await page.locator('.sh-content :text-is("shell")').first().click();
    await expect(page.locator(".sh-dock-pill:visible").first()).toHaveAttribute("aria-label", /window 2 of 2/);
    await page.locator(".sh-dock-pill:visible").first().click();
    expectGutter(await gaps(page));
  });

  test(`the window menu of a settings page keeps the gutter at ${width}`, async ({ browser }) => {
    const page = await phone(browser);
    await open(page, width, "#/settings/themes");
    await page.locator(".sh-dock-pill:visible").first().click();
    expectGutter(await gaps(page));
  });
}
