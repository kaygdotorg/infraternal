// SPDX-License-Identifier: AGPL-3.0-only
/**
 * One tab bar on the phone (D487, #691): the window bar is the only bar at the bottom of a phone page, and its round section button opens the
 * sidebar as a slide-over (kayg, 2026-12-09: "instead of a a drawer, can we do a slide-over", opened "from both finger swipes from left to
 * right when unfocused and the sidebar button (bottom left tab bar button ofc)").
 *
 * What it holds:
 * - one row at the bottom, about 66 px tall instead of two rows (about 132 px): the section button at the left, the window bar in the middle,
 *   Search at the right, all on one centre line;
 * - Close is not in the bar; it is in the pill's menu;
 * - with the keyboard up only the window bar is left (D447);
 * - the section button slides the page aside as one card and leaves a strip of it, which closes it again on a tap;
 * - a left-to-right swipe opens it, but not while a field has the keyboard focus.
 *
 * It runs on the production shell over the test double, in a phone-sized touch viewport. Frame timing is not judged here (functional tests do
 * not assert speed); the slide-over's frame times are measured in the evidence of #691.
 */
import { expect, test, type CDPSession, type Page } from "playwright/test";

/** The phone width the decision was measured at (iPhone 15 and 16). */
const WIDTH = 393;

/** Opens the product shell on a phone in `theme` (the fresh account's own look) and waits for the page of `hash`. */
async function open(page: Page, hash: string, theme = "ink"): Promise<void> {
  await page.setViewportSize({ width: WIDTH, height: 852 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}${hash}`);
  await expect(page.locator(".sh-root[data-phone] .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** A context with touch, as a phone has; Chromium also gets the mobile flag so that the viewport meta applies. */
async function phone(browser: import("playwright/test").Browser): Promise<Page> {
  const context = await browser.newContext({ hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
  return context.newPage();
}

/** The section button: the round button at the bar's left that opens the sidebar. */
const sectionButton = (page: Page) => page.locator(".sh-dock").getByRole("button", { name: /^Show sidebar/ });

/** Waits until the page card rests at `x` (0 closed, the open travel when open), so a reading is not taken mid-motion. */
async function cardAt(page: Page, x: (width: number) => number): Promise<void> {
  await page.waitForFunction((target) => {
    const main = document.querySelector<HTMLElement>(".sh-root[data-phone] > .sh-main");
    if (!main || document.getAnimations().some((animation) => animation.playState === "running" && (animation.effect as KeyframeEffect | null)?.target === main)) return false;
    return Math.abs(main.getBoundingClientRect().left - target) <= 1;
  }, x(WIDTH), { timeout: 5_000 });
}

/** The open card's left edge: the page keeps a 27 % strip at the right. */
const OPEN_AT = (width: number): number => Math.round(width * 0.73);

/** One finger dragged from `from` to `to` in `steps` moves through the browser's own touch input, so the page sees real touch events. */
async function swipe(cdp: CDPSession, from: { x: number; y: number }, to: { x: number; y: number }, steps = 8): Promise<void> {
  await cdp.send("Input.dispatchTouchEvent", { type: "touchStart", touchPoints: [{ x: from.x, y: from.y }] });
  for (let step = 1; step <= steps; step += 1) {
    const share = step / steps;
    await cdp.send("Input.dispatchTouchEvent", { type: "touchMove", touchPoints: [{ x: from.x + (to.x - from.x) * share, y: from.y + (to.y - from.y) * share }] });
  }
  await cdp.send("Input.dispatchTouchEvent", { type: "touchEnd", touchPoints: [] });
}

test("one bar: the section button, the window bar and Search share one row about 66 px tall, and Close is in the pill's menu", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, "#/mesh/access-rules");
  const bar = await page.evaluate(() => {
    const dock = [...document.querySelectorAll<HTMLElement>(".sh-dock")].find((el) => el.getClientRects().length)!;
    const shown = [...dock.querySelectorAll<HTMLElement>("button")].filter((el) => el.getClientRects().length && getComputedStyle(el).visibility !== "hidden" && Number(getComputedStyle(el).opacity) > 0.05);
    const centre = (el: Element | null | undefined): number | null => { const r = el?.getBoundingClientRect(); return r ? r.top + r.height / 2 : null; };
    const section = shown.find((el) => /^Show sidebar/.test(el.getAttribute("aria-label") ?? ""));
    const search = shown.find((el) => el.getAttribute("aria-label") === "Search");
    const pill = shown.find((el) => el.classList.contains("sh-dock-pill"));
    return {
      height: dock.getBoundingClientRect().height,
      centres: [centre(section), centre(pill), centre(search)],
      lefts: [section?.getBoundingClientRect().left ?? null, pill?.getBoundingClientRect().left ?? null, search?.getBoundingClientRect().left ?? null],
      close: shown.filter((el) => el.getAttribute("aria-label") === "Close window").length,
      tabs: dock.querySelectorAll("[data-tab]").length,
    };
  });
  expect(bar.height, "one row of about 66 px, not two rows of about 132").toBeGreaterThanOrEqual(56);
  expect(bar.height).toBeLessThanOrEqual(72);
  for (const centre of bar.centres) expect(centre, "the section button, the window pill and Search are all shown").not.toBeNull();
  const [section, pill, search] = bar.centres as number[];
  expect(Math.abs(section! - pill!), "one centre line").toBeLessThanOrEqual(0.5);
  expect(Math.abs(search! - pill!), "one centre line").toBeLessThanOrEqual(0.5);
  const [sectionLeft, pillLeft, searchLeft] = bar.lefts as number[];
  expect(sectionLeft!, "the section button is at the left").toBeLessThan(pillLeft!);
  expect(pillLeft!, "Search is at the right").toBeLessThan(searchLeft!);
  expect(bar.close, "Close left the bar").toBe(0);
  expect(bar.tabs, "no section tabs in the bar").toBe(0);
  await page.locator(".sh-dock .sh-dock-pill:visible").click();
  await expect(page.getByRole("menu", { name: "Window" }).getByRole("menuitem", { name: "Close window" })).toBeVisible();
});

test("with the keyboard up only the window bar is left", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, "#/mesh/access-rules");
  await page.evaluate(() => document.querySelector(".sh-root[data-phone]")!.setAttribute("data-keyboard", ""));
  // sleep: the dock's transform and the rows' display settle in one style pass
  await page.waitForTimeout(400);
  const state = await page.evaluate(() => {
    const dock = [...document.querySelectorAll<HTMLElement>(".sh-dock")].find((el) => el.getClientRects().length)!;
    const shown = (label: RegExp): boolean => [...dock.querySelectorAll<HTMLElement>("button")].some((el) => label.test(el.getAttribute("aria-label") ?? "") && el.getClientRects().length > 0);
    return { section: shown(/^Show sidebar/), search: shown(/^Search$/), pill: Boolean(dock.querySelector(".sh-dock-pill")?.getClientRects().length) };
  });
  expect(state).toEqual({ section: false, search: false, pill: true });
});

test("the section button slides the page aside as one card, and a tap on its strip closes it", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, "#/mesh/access-rules");
  await sectionButton(page).click({ timeout: 10_000 });
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
  await cardAt(page, OPEN_AT);
  const rested = await page.evaluate(() => {
    const sidebar = document.querySelector<HTMLElement>(".sh-root[data-phone] > .sh-sidebar")!.getBoundingClientRect();
    const dock = [...document.querySelectorAll<HTMLElement>(".sh-dock")].find((el) => el.getClientRects().length)!.getBoundingClientRect();
    return { sidebarLeft: sidebar.left, sidebarRight: sidebar.right, dockLeft: dock.left };
  });
  expect(rested.sidebarLeft, "the sidebar lies still at the screen's left edge").toBe(0);
  expect(rested.sidebarRight, "the sidebar reaches the strip").toBeGreaterThanOrEqual(OPEN_AT(WIDTH) - 1);
  expect(rested.dockLeft, "the bar moves with the page").toBeGreaterThanOrEqual(OPEN_AT(WIDTH) - 1);
  await page.getByRole("button", { name: "Close sidebar" }).click({ timeout: 10_000 });
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(0);
  await cardAt(page, () => 0);
  expect(await page.evaluate(() => document.querySelector<HTMLElement>(".sh-root[data-phone] > .sh-main")!.style.transform), "a closed card keeps no transform").toBe("");
});

test("a left-to-right swipe opens the slide-over, but not while a field has the keyboard focus", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, "#/settings/themes");
  const cdp = await page.context().newCDPSession(page);
  await swipe(cdp, { x: 120, y: 400 }, { x: 330, y: 404 });
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
  await cardAt(page, OPEN_AT);
  // A right-to-left swipe on the strip closes it again.
  await swipe(cdp, { x: 360, y: 400 }, { x: 120, y: 404 });
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(0);
  await cardAt(page, () => 0);
  // A focused field keeps the swipe for itself (owner: "when unfocused").
  await page.evaluate(() => {
    const field = document.createElement("input");
    field.id = "one-bar-field";
    document.querySelector(".sh-root[data-phone] .sh-content")!.prepend(field);
    field.focus();
  });
  await swipe(cdp, { x: 120, y: 400 }, { x: 330, y: 404 });
  // sleep: a swipe that wrongly opened would have started its motion by now
  await page.waitForTimeout(400);
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(0);
});

/**
 * The mean colour and the largest per-channel spread of a screen region, read from a real screenshot (the composited pixels, so a fill that
 * lets the wallpaper through is seen as the wallpaper, not as its CSS value).
 */
async function region(page: Page, clip: { x: number; y: number; width: number; height: number }): Promise<{ mean: number[]; spread: number }> {
  const png = (await page.screenshot({ clip })).toString("base64");
  return page.evaluate(async (data) => {
    const bitmap = await createImageBitmap(await (await fetch(`data:image/png;base64,${data}`)).blob());
    const canvas = new OffscreenCanvas(bitmap.width, bitmap.height);
    const context = canvas.getContext("2d")!;
    context.drawImage(bitmap, 0, 0);
    const { data: px } = context.getImageData(0, 0, bitmap.width, bitmap.height);
    const sum = [0, 0, 0], low = [255, 255, 255], high = [0, 0, 0];
    for (let i = 0; i < px.length; i += 4) for (let c = 0; c < 3; c += 1) { sum[c]! += px[i + c]!; low[c] = Math.min(low[c]!, px[i + c]!); high[c] = Math.max(high[c]!, px[i + c]!); }
    const n = px.length / 4;
    return { mean: sum.map((v) => v / n), spread: Math.max(...high.map((v, c) => v - low[c]!)) };
  }, png);
}

// kayg, 2026-12-11 ("wtf is this gap?"): on the gradient look the open slide-over showed a band of wallpaper between the sidebar and the
// page. The sidebar's fill was the look's glass tint, so the still wallpaper showed through it beside the page card's own moving copy of
// that wallpaper, and the two met at a hard edge. The sidebar lies under the page, so nothing of the wallpaper may show at the seam:
// the card's left edge never leaves the sidebar's right edge, and the sidebar's last pixels before the card are the sidebar's own colour,
// the same as near its left edge, at rest open and at each 40 ms step of the opening.
for (const theme of ["ink", "paper"]) {
  test(`no wallpaper shows between the sidebar and the page card while it opens and at rest, ${theme}`, async ({ browser }) => {
    const page = await phone(browser);
    await open(page, "#/mesh", theme);
    // The whole height down to the bar. The sidebar's contents are hidden for the reading (a test-only style), so only its fill is sampled,
    // the top too, where the gradient look's bright spot sits. The bar's floating buttons cast a soft shadow that may fall on the sidebar
    // beside them: that is the page's own shadow, not the wallpaper, so the rows stop 24 px above the bar.
    const bar = await page.locator(".sh-root > .sh-dock").evaluate((dock) => dock.getBoundingClientRect().top);
    const rows = { y: 0, height: Math.floor(bar) - 24 };
    await page.addStyleTag({ content: ".sh-root > .sh-sidebar > * { visibility: hidden !important; }" });
    /** The slide-over's own animations: the page card, the bar and the veil. */
    const slide = () => page.evaluate(() => document.getAnimations().filter((animation) => {
      const target = (animation.effect as KeyframeEffect | null)?.target;
      return target instanceof Element && target.matches(".sh-root > .sh-main, .sh-root > .sh-dock, .sh-slide-veil");
    }).length);
    await sectionButton(page).click();
    await expect.poll(slide).toBeGreaterThan(0);
    await page.evaluate(() => { for (const animation of document.getAnimations()) animation.pause(); });
    for (const at of [40, 80, 120, 160, 200, 240, 280, "rest"] as const) {
      if (at === "rest") {
        await page.evaluate(() => { for (const animation of document.getAnimations()) if (Number.isFinite(animation.effect?.getComputedTiming().endTime)) animation.finish(); });
        await cardAt(page, OPEN_AT);
      } else {
        await page.evaluate((time) => { for (const animation of document.getAnimations()) if (Number.isFinite(animation.effect?.getComputedTiming().endTime)) animation.currentTime = time; }, at);
      }
      const edges = await page.evaluate(() => ({
        sidebar: document.querySelector(".sh-root > .sh-sidebar")!.getBoundingClientRect().right,
        card: document.querySelector(".sh-root > .sh-main")!.getBoundingClientRect().left,
      }));
      expect(edges.card, `${theme} at ${at} ms: the page card starts at or before the sidebar's right edge`).toBeLessThanOrEqual(edges.sidebar + 0.5);
      // The last 10 px of sidebar the card leaves in view, against the sidebar near its left edge (x 2 to 10) in the same rows. An opaque fill
      // reads the same to the level; the glass tint read 1 level off on Ink and 2 to 5 on Paper, so the limits are tight.
      const seam = Math.floor(Math.min(edges.card, edges.sidebar));
      if (seam < 24) continue;
      const band = await region(page, { x: seam - 11, ...rows, width: 10 });
      const inside = await region(page, { x: 2, ...rows, width: 8 });
      const off = Math.max(...band.mean.map((v, c) => Math.abs(v - inside.mean[c]!)));
      expect(off, `${theme} at ${at} ms: the band before the card is the sidebar's colour (${band.mean.map(Math.round)} vs ${inside.mean.map(Math.round)})`).toBeLessThanOrEqual(0.5);
      expect(band.spread, `${theme} at ${at} ms: the band before the card is one flat colour`).toBeLessThanOrEqual(1);
    }
    await page.context().close();
  });
}
