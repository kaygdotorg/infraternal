// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Add to Home Screen nudge in the product shell (#691, J1951), carried from the preview's checks (`check-nudge.ts`, [o1206d]): a sheet
 * with three pictured steps, dismissed for good with one tap, never in the Home Screen app, reachable from Settings → This device and by the
 * address `#install`, a first step that opens the system's share sheet, no band behind the buttons, and buttons that are whole on a small phone.
 *
 * It runs over the test double on a phone-sized touch viewport. `?nudge=1` stands in for the quiet waiting (second visit, 20 seconds, nothing
 * else open). Real Safari's share sheet is read on the iPhone Simulator, not here: `navigator.share` is a stub that records what it was given.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the product shell on a phone-sized touch page at `width` x `height`; `query` and `hash` select the state. */
async function open(browser: import("playwright/test").Browser, width: number, height: number, query = "", hash = "", before?: (page: Page) => Promise<void>): Promise<Page> {
  const context = await browser.newContext({ hasTouch: true, isMobile: browser.browserType().name() === "chromium", viewport: { width, height } });
  const page = await context.newPage();
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await before?.(page);
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${query}${hash}`);
  await expect(page.locator(".sh-root[data-phone] .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  return page;
}

/** The alpha of a computed colour: `rgb(...)` is 1, `rgba(..., a)` and the slash form of `oklab()`/`color()` read their own alpha. */
const alphaOf = `(colour) => { const slash = colour.match(/\\/\\s*([\\d.]+)(%?)\\s*\\)$/); if (slash) return Number(slash[1]) / (slash[2] ? 100 : 1); const rgba = colour.match(/rgba\\([^)]*,\\s*([\\d.]+)\\)$/); return rgba ? Number(rgba[1]) : colour === "transparent" ? 0 : 1; }`;

test("nudge: the sheet shows three steps, Don't show again ends it for good, and a reload brings nothing back", async ({ browser }) => {
  const page = await open(browser, 393, 852, "&nudge=1");
  await page.waitForSelector(".ui-a2hs", { timeout: 10_000 });
  const shown = await page.evaluate(() => ({ steps: document.querySelectorAll(".ui-a2hs-step").length, why: document.querySelector(".ui-a2hs-why")?.textContent ?? "" }));
  expect(shown.steps).toBe(3);
  expect(shown.why).toMatch(/7 days/);
  await page.locator("[data-dismiss-forever]").click();
  await expect(page.locator(".ui-a2hs")).toHaveCount(0);
  await page.reload();
  await expect(page.locator(".sh-root[data-phone]")).toBeVisible();
  // sleep: the nudge waits 0.8 s when it is asked for, after the shell is idle; this is longer
  await page.waitForTimeout(3500);
  await expect(page.locator(".ui-a2hs")).toHaveCount(0);
});

test("nudge: the Home Screen app never gets it, even when asked", async ({ browser }) => {
  const page = await open(browser, 393, 852, "&nudge=1", "", async (p) => { await p.addInitScript(() => Object.defineProperty(navigator, "standalone", { value: true })); });
  // sleep: the nudge waits 0.8 s when it is asked for, after the shell is idle; this is longer
  await page.waitForTimeout(3500);
  await expect(page.locator(".ui-a2hs")).toHaveCount(0);
});

test("nudge: a desktop browser or another browser on an iPhone is left alone when nothing asks", async ({ browser }) => {
  // No `?nudge=1`, and an automated browser is never due (navigator.webdriver), as is any browser that is not an iPhone's Safari tab.
  const page = await open(browser, 393, 852);
  // sleep: the nudge would wait 20 s at the earliest; a few seconds after idle show that it is not about to appear in an automated browser
  await page.waitForTimeout(3500);
  await expect(page.locator(".ui-a2hs")).toHaveCount(0);
});

test("nudge: Settings → This device shows the same guide on demand, with Done and no way to hide it for good", async ({ browser }) => {
  const page = await open(browser, 393, 852, "", "#/settings/this-device");
  await page.locator(".ui-a2hs-row").click();
  await page.waitForSelector(".ui-a2hs", { timeout: 6000 });
  await expect(page.locator("[data-dismiss-forever]")).toHaveCount(0);
  await expect(page.locator(".ui-a2hs-done")).toHaveText("Done");
});

test("nudge: the sheet's buttons have no band behind them, and step 1 opens the system share sheet with this page's address", async ({ browser }) => {
  const page = await open(browser, 393, 852, "&nudge=1", "", async (p) => { await p.addInitScript(() => {
    const shared: unknown[] = [];
    (window as unknown as { __shared: unknown[] }).__shared = shared;
    Object.defineProperty(navigator, "share", { value: (data: unknown) => { shared.push(data); return Promise.resolve(); }, configurable: true });
  }); });
  await page.waitForSelector(".ui-a2hs", { timeout: 10_000 });
  const band = await page.evaluate((src) => {
    const alpha = new Function(`return ${src}`)() as (colour: string) => number;
    const c = getComputedStyle(document.querySelector<HTMLElement>(".ui-a2hs-buttons")!);
    return { image: c.backgroundImage, alpha: alpha(c.backgroundColor), position: c.position };
  }, alphaOf);
  expect(band, "a band behind the buttons (owner, 2026-12-06: a solid black band behind \"Don't show again / Later\")").toEqual({ image: "none", alpha: 0, position: "static" });
  await page.locator(".ui-a2hs-press").click();
  const shared = await page.evaluate(() => (window as unknown as { __shared: { url: string }[] }).__shared);
  expect(shared).toHaveLength(1);
  expect(shared[0]!.url, "the page's address without its hash").toBe(page.url().split("#")[0]);
});

for (const [width, height] of [[375, 667], [393, 852]] as const) {
  test(`nudge: the sheet's buttons are whole, inside the sheet and the screen, at ${width} x ${height}`, async ({ browser }) => {
    const page = await open(browser, width, height, "&nudge=1");
    await page.waitForSelector(".ui-a2hs-buttons button", { timeout: 10_000 });
    await page.waitForFunction(() => document.getAnimations().every((a) => a.playState !== "running" || !((a.effect as KeyframeEffect | null)?.target as Element | null)?.closest(".ui-sheet")), undefined, { timeout: 4000 });
    const box = await page.evaluate(() => {
      const sheet = document.querySelector(".ui-sheet")!.getBoundingClientRect();
      const steps = document.querySelector<HTMLElement>(".ui-a2hs-steps")!;
      return { sheet: [sheet.top, sheet.bottom], vh: innerHeight, scrolls: steps.scrollHeight - steps.clientHeight, buttons: [...document.querySelectorAll(".ui-a2hs-buttons button")].map((b) => { const r = b.getBoundingClientRect(); return [r.top, r.bottom, r.height]; }) };
    });
    const bad = box.buttons.filter(([top, bottom, h]) => top! < box.sheet[0]! - 0.5 || bottom! > box.sheet[1]! + 0.5 || bottom! > box.vh + 0.5 || h! < 43.5);
    // J1954: the guide shows all its steps, or a scroll the person can see; here all three fit.
    expect(box.scrolls, "the steps scroll inside the sheet: step 3 is hidden").toBeLessThanOrEqual(1);
    expect(box.buttons.length, `buttons: ${JSON.stringify(box)}`).toBeGreaterThanOrEqual(2);
    expect(bad, `buttons outside the sheet or the screen, or under 44 px: ${JSON.stringify(box)}`).toEqual([]);
  });
}

test("nudge: the address #install opens the guide at once, with Done only, on any device", async ({ browser }) => {
  const page = await open(browser, 393, 852, "", "#install");
  await page.waitForSelector(".ui-a2hs", { timeout: 10_000 });
  await expect(page.locator("[data-dismiss-forever]")).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Done" })).toHaveCount(1);
});

test("tab bars: no solid fill behind a word in a bar, and the bar names the page as its heading does", async ({ browser }) => {
  const page = await open(browser, 393, 852, "", "#/settings/themes");
  await page.evaluate(() => document.fonts.ready);
  const seen = await page.evaluate((src) => {
    const alpha = new Function(`return ${src}`)() as (colour: string) => number;
    const solid: string[] = [];
    for (const bar of document.querySelectorAll<HTMLElement>(".sh-float, .sh-dock, .sh-tabbar")) for (const e of bar.querySelectorAll<HTMLElement>("*")) {
      if (!e.textContent?.trim() || e.children.length > 3) continue;
      const c = getComputedStyle(e).backgroundColor;
      if (alpha(c) > 0.5) solid.push(`${e.className} ${c}`);
    }
    return { solid, h1: document.querySelector(".sh-body > .sh-h1")?.textContent?.trim(), dock: document.querySelector(".sh-dock-name")?.textContent?.trim() };
  }, alphaOf);
  expect(seen.solid, "elements with words and a solid fill in the bars (the active tab is the glass itself or the accent on its label)").toEqual([]);
  expect(seen.dock, "the bar's name and the page's heading").toBe(seen.h1);
});
