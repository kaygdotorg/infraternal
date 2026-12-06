// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The owner's feedback of 2026-12-06 on the iPhone preview, carried into the product shell (#691, J1951). Each test names the
 * mockup check it guards (`[o1206b]`, `[o1206d]`, ...) and quotes the owner. It runs over the test double on a phone-sized touch
 * viewport and on a desktop one.
 *
 * It cannot judge real Safari: the iPhone simulator walk is on the issue.
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the product shell at `width` x `height` on the page of `hash` and waits until its body has loaded. */
async function open(page: Page, width: number, height: number, hash: string, extra = ""): Promise<void> {
  await page.setViewportSize({ width, height });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${extra}${hash}`);
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  await page.waitForFunction(() => ![...document.querySelectorAll(".sh-root .sh-content [role='status']")].some((el) => el.getClientRects().length && /^Loading [^.]*…$/.test(el.textContent ?? "")));
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** A context with touch, as a phone has; Chromium also gets the mobile flag so that the viewport meta applies. */
async function phone(browser: import("playwright/test").Browser): Promise<Page> {
  const context = await browser.newContext({ hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
  return context.newPage();
}

for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  // [o1206d] Owner, 2026-12-06 (iPhone, Appearance): "you made the progressive blur too strong again and why is there a fade at the top again".
  test(`top edge: under a header the blur is light and no wash dims the content, on the ${label} [o1206d]`, async ({ browser }) => {
    const page = label === "phone" ? await phone(browser) : await (await browser.newContext()).newPage();
    await open(page, width, height, "#/settings/themes");
    await page.evaluate(async () => {
      const scroller = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((el) => el.getClientRects().length)!;
      scroller.scrollTo({ top: 120, behavior: "instant" });
      await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
    });
    await expect.poll(() => page.locator(".ui-edge[data-on], .sh-compact-title[data-on]").count()).toBeGreaterThan(0);
    const seen = await page.evaluate(() => {
      const alphas = (css: string): number[] => [...css.matchAll(/\/\s*([\d.]+)(%?)\s*\)/g)].map((m) => Number(m[1]) / (m[2] ? 100 : 1)).concat([...css.matchAll(/rgba\([^)]*,\s*([\d.]+)\)/g)].map((m) => Number(m[1])));
      const blurs: number[] = [], wash: string[] = [];
      for (const e of document.querySelectorAll<HTMLElement>(".ui-edge, .sh-compact-band")) {
        if (e.getBoundingClientRect().height === 0 || e.closest("[hidden]") || e.getAttribute("data-side") === "bottom") continue;
        for (const c of e.children) { const m = getComputedStyle(c as HTMLElement).backdropFilter.match(/blur\(([\d.]+)px\)/); if (m) blurs.push(Number(m[1])); }
        const after = getComputedStyle(e, "::after");
        if (after.content !== "none" && Math.max(0, ...alphas(after.backgroundImage)) > 0.02) wash.push(`${e.className} ${after.backgroundImage.slice(0, 90)}`);
      }
      return { max: Math.max(0, ...blurs), count: blurs.length, wash };
    });
    expect(seen.count, "the top edge draws its blur layers").toBeGreaterThan(0);
    expect(seen.max, `the top blur reaches ${seen.max} px (the limit is 6)`).toBeLessThanOrEqual(6.01);
    expect(seen.wash, "a wash of the page colour over the top edge").toEqual([]);
  });
}

// [heading] Owner, 2026-12-06: no fill or mask hides the page heading, so it is gone within 45% of its travel and never sits over text scrolling up beneath it.
test("the page heading is gone before 45% of its travel and the content keeps full opacity [o1206d]", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 393, 852, "#/settings/themes");
  const travel = await page.evaluate(() => Number.parseFloat(getComputedStyle([...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((el) => el.getClientRects().length)!).getPropertyValue("--sh-travel")) || 0);
  test.skip(travel === 0, "this page has no heading to hand off");
  const at = async (y: number): Promise<{ h1: number; content: number }> => page.evaluate(async (to) => {
    const body = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body")].find((el) => el.getClientRects().length)!;
    const scroller = body.querySelector<HTMLElement>(":scope > .sh-content")!;
    scroller.scrollTo({ top: to, behavior: "instant" });
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
    return { h1: Number(getComputedStyle(body.querySelector(":scope > .sh-h1")!).opacity), content: Number(getComputedStyle(scroller).opacity) };
  }, y);
  expect((await at(0)).h1).toBeCloseTo(1, 1);
  const late = await at(Math.ceil(travel * 0.46));
  expect(late.h1, "the heading is gone by 46% of its travel").toBeLessThan(0.05);
  expect(late.content, "nothing fades the content").toBe(1);
});

// [o1206 names] Owner, 2026-12-06: "The second tab bar says Presets and the page title says something else", and "why did appearance become presets instead of
// presets becoming a nested section?". The window, its tab and its heading say Appearance; Presets is the heading of a section inside it and a leaf in the tree.
for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  test(`names: the Appearance page, its bar and its heading are one word, and Presets is a section inside it, on the ${label} [o1206 names]`, async ({ browser }) => {
    const page = label === "phone" ? await phone(browser) : await (await browser.newContext()).newPage();
    await open(page, width, height, "#/settings/themes");
    const seen = await page.evaluate(() => {
      const shown = (sel: string): HTMLElement[] => [...document.querySelectorAll<HTMLElement>(sel)].filter((e) => e.getClientRects().length > 0);
      const text = (e: HTMLElement | undefined): string => (e?.textContent ?? "").trim();
      return {
        h1: text(shown(".sh-body > .sh-h1")[0]),
        bar: text(shown(".sh-dock-name, .ui-window-pill")[0]).replace(/\s+/g, " "),
        sections: shown(".sh-content .ui-ts-title").map(text),
        presets: shown(".sh-content .ui-ts-title").filter((h) => text(h) === "Presets").length,
      };
    });
    expect(seen.h1).toBe("Appearance");
    expect(seen.bar, "the bar names the page as the heading does").toContain("Appearance");
    expect(seen.bar).not.toContain("Presets");
    expect(seen.presets, `a Presets heading inside the page: ${JSON.stringify(seen.sections)}`).toBe(1);
  });
}
