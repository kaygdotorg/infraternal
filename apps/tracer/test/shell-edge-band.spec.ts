// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The top blur band lines up with the header row it sits under, at every window width (PRODBUG-1220, #691).
 *
 * Owner, 2026-12-09, on prod: "the progressive blur band does not align with the heading at that device width ... The heading appearing on
 * the progressive blur band actually looks quite good." No mask hides the rows under a header (owner, 2026-12-04), so the band itself must
 * cover the row where the pill, or the heading in its place, stands. Before the fix the desktop band began at the header's lower end:
 * the rows behind the heading stayed sharp and a blurred strip lay under it.
 *
 * It measures boxes, not pixels: on a desktop the band must reach from the header's top to below its end, across the page's full width,
 * with the heading inside it; on a phone the sticky row's own band must cover that row. Widths run from 360 to 1920 in 40 px steps.
 */
import { expect, test, type Page } from "playwright/test";

/** The width below which the shell is laid out for a phone (shell `narrow` query: max-width 639px). */
const PHONE = 640;

/** Opens the product shell on Settings > Appearance at `width` and waits until its page has loaded. */
async function open(page: Page, width: number): Promise<void> {
  await page.setViewportSize({ width, height: 800 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/themes");
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** A box on screen as left, top, right and bottom, in CSS pixels. */
type Box = [number, number, number, number];

/** The boxes that matter at the current width, after the page was scrolled far enough for a heading to stand in the pill. */
async function measure(page: Page): Promise<{ phone: boolean; body?: Box | undefined; head?: Box | undefined; heading?: Box | undefined; band?: Box | undefined }> {
  return page.evaluate(async () => {
    const box = (e: Element | null | undefined): [number, number, number, number] | undefined => {
      if (!e || !e.getClientRects().length) return undefined;
      const r = e.getBoundingClientRect();
      return [r.left, r.top, r.right, r.bottom];
    };
    const body = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((e) => e.getClientRects().length);
    if (!body) return { phone: false };
    body.scrollTo({ top: 0, behavior: "instant" });
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
    body.scrollTo({ top: 140, behavior: "instant" });
    await new Promise((done) => setTimeout(done, 300));
    const phone = Boolean(document.querySelector(".sh-root")?.hasAttribute("data-phone"));
    const win = body.closest(".ui-window");
    if (phone) {
      const row = win?.querySelector(".sh-compact-title[data-on]");
      return { phone, body: box(body), head: box(row), band: box(row?.querySelector(".sh-compact-band")) };
    }
    const pill = win?.querySelector(".ui-window-pill[data-heading]");
    return { phone, body: box(body), head: box(win?.querySelector(".ui-window-head")), heading: box(pill?.querySelector(".sh-pill-heading")), band: box(win?.querySelector('.sh-body > .ui-edge[data-side="top"][data-on]')) };
  });
}

test("the top blur band covers the header row and the heading in it, at every width from 360 to 1920 (PRODBUG-1220)", async ({ page }) => {
  test.setTimeout(120_000);
  await open(page, 1440);
  const wrong: string[] = [];
  for (let width = 360; width <= 1920; width += 40) {
    await page.setViewportSize({ width, height: 800 });
    // Crossing into the phone layout rebuilds the window, so a first read can land before its sticky row is drawn: read again once.
    let seen = await measure(page);
    if (!seen.band) seen = await measure(page);
    const at = `${width} px`;
    if (seen.phone !== width < PHONE) { wrong.push(`${at}: phone layout is ${seen.phone}`); continue; }
    if (!seen.band || !seen.head || !seen.body) { wrong.push(`${at}: no band, header row or page (${JSON.stringify(seen)})`); continue; }
    const [bl, bt, br, bb] = seen.band, [, ht, , hb] = seen.head, [pl, , pr] = seen.body;
    // The band starts at or above the row's top and ends below its lower edge: no sharp strip behind the words.
    if (bt > ht + 0.5) wrong.push(`${at}: band starts at ${bt}, below the header row's top ${ht}`);
    if (bb < hb - 0.5) wrong.push(`${at}: band ends at ${bb}, above the header row's end ${hb}`);
    // It spans the page's full width, so no part of the row is left sharp at either side.
    if (bl > pl + 0.5 || br < pr - 0.5) wrong.push(`${at}: band spans ${bl}..${br}, the page ${pl}..${pr}`);
    if (seen.phone) continue;
    // The heading that stands in the pill is inside the band.
    if (!seen.heading) { wrong.push(`${at}: no heading stands in the pill after scrolling`); continue; }
    const [, gt, , gb] = seen.heading;
    if (gt < bt - 0.5 || gb > bb + 0.5) wrong.push(`${at}: heading ${gt}..${gb} lies outside the band ${bt}..${bb}`);
  }
  expect(wrong, "widths where the blur band and the header row do not line up").toEqual([]);
});
