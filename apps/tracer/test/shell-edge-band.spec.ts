// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The top blur band lines up with the header row it sits under, at every window width (PRODBUG-1220, #691).
 *
 * Owner, 2026-12-09, on prod: "the progressive blur band does not align with the heading at that device width ... The heading appearing on
 * the progressive blur band actually looks quite good." No mask hides the rows under a header (owner, 2026-12-04), so the band itself must
 * cover the row where the pill, or the heading in its place, stands. Before the fix the desktop band began at the header's lower end:
 * the rows behind the heading stayed sharp and a blurred strip lay under it.
 *
 * It measures boxes, not pixels: the band must reach from the header's top across the page's full width, with the words inside it, the
 * heading in a desktop pill or a phone's sticky words. Since #839 it ends a short way under those words, not under the header row (the
 * last test here). Widths run from 360 to 1920 in 40 px steps.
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

/** The boxes that matter at the current width, after the page was scrolled far enough for a heading to stand in the pill or the sticky row:
 *  on a phone `heading` is the sticky words' text box, on a desktop the heading in the pill. */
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
      // The row's lower half-leading is empty, so the band ends a short way under the words, inside the row (#839): measure the words.
      const words = row?.querySelector(".sh-compact-text");
      const range = document.createRange();
      if (words) range.selectNodeContents(words);
      const ink = words ? range.getBoundingClientRect() : undefined;
      return { phone, body: box(body), head: box(row), heading: ink ? [ink.left, ink.top, ink.right, ink.bottom] as [number, number, number, number] : undefined, band: box(row?.querySelector(".sh-compact-band")) };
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
    const [bl, bt, br, bb] = seen.band, [, ht] = seen.head, [pl, , pr] = seen.body;
    // The band starts at or above the row's top: no sharp strip behind the words. Where it ends is the next check and #839's.
    if (bt > ht + 0.5) wrong.push(`${at}: band starts at ${bt}, below the header row's top ${ht}`);
    // It spans the page's full width, so no part of the row is left sharp at either side.
    if (bl > pl + 0.5 || br < pr - 0.5) wrong.push(`${at}: band spans ${bl}..${br}, the page ${pl}..${pr}`);
    // The words, the heading in the pill or the sticky row's, are inside the band.
    if (!seen.heading) { wrong.push(`${at}: no heading stands in the pill or the sticky row after scrolling`); continue; }
    const [, gt, , gb] = seen.heading;
    if (gt < bt - 0.5 || gb > bb + 0.5) wrong.push(`${at}: heading ${gt}..${gb} lies outside the band ${bt}..${bb}`);
  }
  expect(wrong, "widths where the blur band and the header row do not line up").toEqual([]);
});

/** One phone page to check, and how far down its list to scroll so the page's heading has handed its words to the sticky row. */
type PhonePage = { name: string; hash: string; scroll: number };

/** The phone pages from #839's report, scrolled until their sticky row is on. Access has no list long enough in the test double. */
const PHONE_PAGES: PhonePage[] = [
  { name: "Settings", hash: "#/settings", scroll: 361 },
  { name: "Shortcuts", hash: "#/settings/shortcuts", scroll: 300 },
];

/** One band layer as the page computes it: its blur in px and its mask's stops, each as px up from the band's lower end and an alpha. */
type Layer = { blur: number; stops: { at: number; alpha: number }[] | string };

/** How much of `layer` shows at `up` px above the band's lower end: its mask's alpha there, linear between stops, as CSS draws it. */
function shown(layer: { stops: { at: number; alpha: number }[] }, up: number): number {
  const s = layer.stops;
  if (up <= s[0]!.at) return s[0]!.alpha;
  for (let i = 1; i < s.length; i++) {
    const a = s[i - 1]!, b = s[i]!;
    if (up <= b.at) return b.at === a.at ? b.alpha : a.alpha + ((b.alpha - a.alpha) * (up - a.at)) / (b.at - a.at);
  }
  return s[s.length - 1]!.alpha;
}

/**
 * The band's blur at `up` px above its lower end, in CSS px. Stacked blurs add like Gaussians (the root of the sum of squares), each
 * weighted by how much of its layer the mask shows there. A pixel comparison on the phone matched this within about 0.3 px
 * (#839: 4.09 px at the top, 2.79 at the words, 0.25 at the lower end), and unlike pixels it does not depend on what rows pass under.
 */
function blurAt(layers: { blur: number; stops: { at: number; alpha: number }[] }[], up: number): number {
  return Math.sqrt(layers.reduce((sum, l) => sum + (shown(l, up) * l.blur) ** 2, 0));
}

test("on a phone, the sticky band's blur grows smoothly to the top, about 3 px at the words and nearly none at its lower end (#839)", async ({ page }) => {
  // #839: the rows passing under the sticky words ("Settings", "Terminal") read crisp, text on text, because the shared edge's masks showed
  // the 4 px layer only above the words. The owner picked an eased ramp over the whole band ("this one", 2026-12-10): it only grows toward
  // the top, the words' line gets at least 2.5 px, the lower end stays under 0.6 px so the first row under the header is sharp (TASTE
  // 331), and nothing passes the owner's 4 px (TASTE 364).
  test.setTimeout(90_000);
  const wrong: string[] = [];
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  for (const { name, hash, scroll } of PHONE_PAGES) {
    await page.setViewportSize({ width: 393, height: 852 });
    await page.goto("about:blank");
    await page.request.post("/__mock/reset");
    await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
    const body = page.locator(".sh-root[data-phone] .sh-body > .sh-content:visible").first();
    await expect(body).toBeVisible({ timeout: 15_000 });
    // The list may still be loading, so scroll again until the page is long enough and the heading has handed over its words.
    await expect.poll(async () => {
      await body.evaluate((e, top) => e.scrollTo({ top, behavior: "instant" }), scroll);
      return page.locator(".sh-compact-title[data-on]:visible").count();
    }, { timeout: 10_000 }).toBe(1);
    // Settled: the band's layers fade in once the row is on, so wait until every layer has reached full opacity.
    await expect.poll(() => page.evaluate(() => {
      const title = [...document.querySelectorAll(".sh-compact-title[data-on]")].find((e) => e.getClientRects().length);
      const layers = title ? [...title.querySelectorAll(".sh-compact-band > i")] : [];
      return layers.length > 0 && layers.every((i) => getComputedStyle(i).opacity === "1");
    }), { timeout: 5_000 }).toBe(true);
    const seen = await page.evaluate(() => {
      const title = [...document.querySelectorAll(".sh-compact-title[data-on]")].find((e) => e.getClientRects().length)!;
      const band = title.querySelector(".sh-compact-band")!.getBoundingClientRect();
      const words = title.querySelector(".sh-compact-text")!;
      const box = words.getBoundingClientRect(), pad = parseFloat(getComputedStyle(words).paddingTop);
      const layers = [...title.querySelectorAll(".sh-compact-band > i")].map((i) => {
        const style = getComputedStyle(i);
        const blur = parseFloat(/blur\(([\d.]+)px\)/.exec(style.backdropFilter)?.[1] ?? "0");
        const mask = style.maskImage || style.webkitMaskImage;
        // Read a "to top" gradient of black at some alpha: each stop's alpha and its place, px or % of the band, up from its lower end.
        // Any other shape is handed back as it is, and reported rather than guessed.
        const inner = /^linear-gradient\(to top, (.*)\)$/.exec(mask)?.[1];
        const stops = inner?.split(/,\s*(?![^()]*\))/).map((part) => {
          const m = /^rgba?\(0, 0, 0(?:, ([\d.]+))?\) (-?[\d.]+)(px|%)$/.exec(part.trim());
          return m ? { at: m[3] === "%" ? (Number(m[2]) / 100) * band.height : Number(m[2]), alpha: m[1] === undefined ? 1 : Number(m[1]) } : undefined;
        });
        return { blur, stops: stops && stops.length >= 2 && stops.every(Boolean) ? (stops as { at: number; alpha: number }[]) : mask };
      });
      return { band: [band.top, band.bottom] as [number, number], line: [box.top + pad, box.bottom] as [number, number], layers };
    });
    const at = `${name} at ${scroll}`;
    const odd = seen.layers.filter((l): l is { blur: number; stops: string } => typeof l.stops === "string");
    if (!seen.layers.length || odd.length) { wrong.push(`${at}: band layers not read: ${odd.map((l) => l.stops).join(" | ") || "none"}`); continue; }
    const layers = seen.layers as { blur: number; stops: { at: number; alpha: number }[] }[];
    const [top, bottom] = seen.band, height = bottom - top;
    const strongest = Math.max(...layers.map((l) => l.blur));
    if (strongest > 4) wrong.push(`${at}: a layer blurs ${strongest} px, past the owner's 4 px`);
    // Up from the lower end in 1 px steps: never weaker than the step below, and never past 4 px plus the softer layers' share.
    let below = 0;
    for (let up = 0; up <= height; up++) {
      const b = blurAt(layers, up);
      if (b < below - 0.01) { wrong.push(`${at}: the blur drops from ${below.toFixed(2)} to ${b.toFixed(2)} px at ${up} px above the lower end`); break; }
      below = b;
    }
    if (below > 4.2) wrong.push(`${at}: the band reaches ${below.toFixed(2)} px at its top`);
    const words = blurAt(layers, bottom - (seen.line[0] + seen.line[1]) / 2);
    if (words < 2.5) wrong.push(`${at}: the words' line (${seen.line[0]}..${seen.line[1]}) is blurred ${words.toFixed(2)} px, under 2.5`);
    const end = blurAt(layers, 2);
    if (end >= 0.6) wrong.push(`${at}: 2 px above the band's lower end the blur is ${end.toFixed(2)} px, not under 0.6`);
  }
  expect(wrong, "pages where the sticky band's blur does not ramp from nearly none to about 3 px at the words").toEqual([]);
});

/** One layout to check the band's height in: a window size, and whether it is a touch phone. */
type Layout = { name: string; width: number; height: number; touch: boolean };

/** kayg's R5 report was a desktop window; the phone and a narrow window with a mouse (the phone layout) share the rule. */
const LAYOUTS: Layout[] = [
  { name: "desktop 1440", width: 1440, height: 900, touch: false },
  { name: "desktop 760", width: 760, height: 900, touch: false },
  { name: "narrow window 560", width: 560, height: 900, touch: false },
  { name: "phone 393", width: 393, height: 852, touch: true },
];

/** How far under the words' ink the band may end: its 8 px gap under the em box, plus the em box's own few px under the ink. */
const BAND_PAST_INK = 14;

test("the top blur band ends a short way under the heading's words and above the next row's words, on a desktop and a phone (#839)", async ({ browser }) => {
  // kayg, 2026-12-10, on R5 (Settings > Appearance, "UI size" in a desktop window's pill): "the blur band is still vertically long". On a
  // desktop the band ran one whole edge run (48 px) past the header, 56 px under the words' ink, so the next row ("Colour") stood half
  // blurred and cut at its lower end; on a phone it ran past the row's empty half-leading and a tail, 29 px under the ink. Now it ends
  // `--sh-band-gap` under the words' em box. To check it against a real row, the page is scrolled so that a row's top meets the words' ink
  // bottom: the band must end above that row's own words.
  test.setTimeout(120_000);
  const wrong: string[] = [];
  for (const { name, width, height, touch } of LAYOUTS) {
    const context = await browser.newContext({ viewport: { width, height }, hasTouch: touch, isMobile: touch });
    const page = await context.newPage();
    await page.goto("about:blank");
    await page.request.post("/__mock/reset");
    await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
    await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/themes");
    const body = page.locator(".sh-root .sh-body > .sh-content:visible").first();
    await expect(body).toBeVisible({ timeout: 15_000 });
    await page.evaluate(() => document.fonts.ready);
    // Scroll far enough that a heading has handed its words to the pill or the sticky row, and the band is drawn.
    const words = touch || width < PHONE ? ".sh-compact-title[data-on] .sh-compact-text" : ".ui-window-pill[data-heading] > .sh-pill-heading";
    await expect.poll(async () => {
      await body.evaluate((e) => e.scrollTo({ top: 400, behavior: "instant" }));
      return page.locator(`${words}:visible`).count();
    }, { timeout: 10_000 }).toBe(1);
    const seen = await page.evaluate(async (wordsSelector) => {
      const scroller = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((e) => e.getClientRects().length)!;
      const win = scroller.closest(".ui-window")!;
      const phone = Boolean(document.querySelector(".sh-root[data-phone]"));
      const band = phone ? win.querySelector(".sh-compact-title[data-on] .sh-compact-band") : win.querySelector('.sh-body > .ui-edge[data-side="top"][data-on]');
      /** Where a one-line text's ink lies, top and bottom, from its font's metrics: a text box is its line box, not its ink. */
      const ink = (el: HTMLElement): [number, number] => {
        const style = getComputedStyle(el), pen = document.createElement("canvas").getContext("2d")!;
        pen.font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
        const glyphs = pen.measureText(el.textContent ?? ""), em = pen.measureText("Mg");
        // A line height of "normal" reads as no number: the line box is then the element's own content height.
        const box = el.getBoundingClientRect(), top = box.top + parseFloat(style.paddingTop);
        const line = parseFloat(style.lineHeight) || box.height - parseFloat(style.paddingTop) - parseFloat(style.paddingBottom);
        const baseline = top + (line - em.fontBoundingBoxAscent - em.fontBoundingBoxDescent) / 2 + em.fontBoundingBoxAscent;
        return [baseline - glyphs.actualBoundingBoxAscent, baseline + glyphs.actualBoundingBoxDescent];
      };
      const wordsInk = ink(win.querySelector<HTMLElement>(wordsSelector)!);
      // Put a list row's top on the words' ink bottom: that row is the next one a reader sees under the words.
      const rows = [...scroller.querySelectorAll<HTMLElement>(".ui-sp-row")].filter((r) => r.getClientRects().length);
      const row = rows.find((r) => r.getBoundingClientRect().top > wordsInk[1] + 40) ?? rows[rows.length - 1]!;
      scroller.scrollBy({ top: row.getBoundingClientRect().top - wordsInk[1], behavior: "instant" });
      await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
      const label = [...row.querySelectorAll<HTMLElement>("*")].find((e) => e.children.length === 0 && e.textContent?.trim()) ?? row;
      const box = band?.getBoundingClientRect();
      return { phone, band: box ? [box.top, box.bottom] as [number, number] : undefined, words: ink(win.querySelector<HTMLElement>(wordsSelector)!), row: row.getBoundingClientRect().top, rowWords: ink(label), rowText: label.textContent?.trim() };
    }, words);
    await context.close();
    const at = `${name}`;
    if (!seen.band) { wrong.push(`${at}: no band drawn`); continue; }
    const [top, bottom] = seen.band, [inkTop, inkBottom] = seen.words;
    // Every number must be real, or a check below would pass on NaN without proving anything.
    if (![top, bottom, inkTop, inkBottom, ...seen.rowWords].every(Number.isFinite)) { wrong.push(`${at}: not measured (${JSON.stringify(seen)})`); continue; }
    if (top > inkTop) wrong.push(`${at}: the band starts at ${top.toFixed(1)}, below the words' ink top ${inkTop.toFixed(1)}`);
    const past = bottom - inkBottom;
    if (past < 2 || past > BAND_PAST_INK) wrong.push(`${at}: the band ends ${past.toFixed(1)} px under the words' ink (${inkBottom.toFixed(1)}), not 2 to ${BAND_PAST_INK}`);
    if (bottom > seen.rowWords[0]) wrong.push(`${at}: the band (to ${bottom.toFixed(1)}) reaches the next row's words "${seen.rowText}" (ink from ${seen.rowWords[0].toFixed(1)}, row at ${seen.row.toFixed(1)})`);
  }
  expect(wrong, "layouts where the top blur band runs past the heading's words into the next row").toEqual([]);
});
