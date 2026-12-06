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
    // No mask over the content either: a mask is a fade of the content itself (owner, 2026-12-04: "remove the fade, keep only the progressive blur").
    const masks = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body, .sh-root .sh-content, .sh-root [data-edge-keep]")].filter((e) => e.getClientRects().length).map((e) => getComputedStyle(e).maskImage).filter((m) => m !== "none"));
    expect(masks, "a mask that fades the content at the top").toEqual([]);
  });
}

// [heading] Owner, 2026-12-06: no fill or mask hides the page heading, so it is gone within 45% of its travel and never sits over text scrolling up beneath it.
test("the page heading is gone before 45% of its travel and the content keeps full opacity [o1206d]", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 393, 852, "#/settings/themes");
  // The page writes the heading's travel on its first scroll (frame.ts), so move it a little first.
  await page.evaluate(async () => { [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((el) => el.getClientRects().length)!.scrollTo({ top: 2, behavior: "instant" }); await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))); });
  const travel = await page.evaluate(() => Number.parseFloat(getComputedStyle([...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((el) => el.getClientRects().length)!).getPropertyValue("--sh-travel")) || 0);
  expect(travel, "the page wrote the heading's travel").toBeGreaterThan(0);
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

// [o1206b] Owner, 2026-12-06, on the iPhone: "why did the sidebar layout completely change on mobile? wtf. some rows are not tappable." The drawer lists every
// section like the desktop's sidebar, with the touch row of 44 px, and the Inbox card is below the list's scroll, never over a row.
test("drawer: it lists every section in the desktop's order with 44 px rows, and no row is under the Inbox [o1206b]", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 393, 852, "#/console");
  await page.getByRole("button", { name: "Show sidebar" }).first().click();
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
  // sleep: the drawer's slide has no completion event; 400 ms is longer than its 300 ms
  await page.waitForTimeout(400);
  const seen = await page.evaluate(async () => {
    const heads = [...document.querySelectorAll<HTMLElement>(".sh-sidebar .bm-head")].filter((h) => h.getClientRects().length > 0 && !h.closest(".sh-block-workspaces"));
    const row = document.querySelector<HTMLElement>(".sh-sidebar .bm-leaf");
    const scroller = document.querySelector<HTMLElement>(".sh-sidebar .sh-scroll")!, card = document.querySelector<HTMLElement>(".sh-sidebar .sh-block-inbox");
    const bad: string[] = [];
    if (card && card.getClientRects().length) {
      const cardTop = card.getBoundingClientRect().top, scrollerBottom = scroller.getBoundingClientRect().bottom;
      if (scrollerBottom > cardTop + 0.5) bad.push(`the list runs ${Math.round(scrollerBottom - cardTop)} px under the Inbox`);
    }
    // Scroll through the list: whatever row is in view must be what a finger would hit.
    for (let y = 0; y <= scroller.scrollHeight; y += 120) {
      scroller.scrollTop = y;
      await new Promise((done) => requestAnimationFrame(() => done(0)));
      for (const r of scroller.querySelectorAll<HTMLElement>(".bm-head, .bm-leaf")) {
        if (r.closest(".bm-sec:not([data-open])") && r.matches(".bm-leaf")) continue;
        const b = r.getBoundingClientRect(), s = scroller.getBoundingClientRect();
        if (b.height === 0 || b.top < s.top + 8 || b.bottom > s.bottom - 8) continue;
        const hit = document.elementFromPoint(b.left + b.width / 2, b.top + b.height / 2);
        if (!hit || !r.contains(hit)) bad.push(`${r.textContent!.trim().slice(0, 20)} at ${y} is covered by ${hit?.className}`);
      }
    }
    return { heads: heads.map((h) => h.textContent!.trim().replace(/\d+$/, "").trim()), row: Math.round(row?.getBoundingClientRect().height ?? 0), rem: parseFloat(getComputedStyle(document.documentElement).fontSize), bad: bad.slice(0, 6) };
  });
  expect(seen.heads.length, `the sections in the drawer: ${seen.heads.join(", ")}`).toBeGreaterThanOrEqual(4);
  expect(seen.heads[0], "the order is the desktop's").toBe("Console");
  expect(seen.row, "a drawer row has a 44 px touch target").toBeGreaterThanOrEqual(Math.round(2.75 * seen.rem));
  expect(seen.bad, "rows covered or under the Inbox").toEqual([]);
});

// A tap on another section's title goes to it and opens its list in the drawer, so the person sees what is in it before choosing a row.
test("drawer: tapping another section's title opens its list in the drawer, and a row closes it [o1206b]", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 393, 852, "#/console");
  await page.getByRole("button", { name: "Show sidebar" }).first().click();
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
  await page.locator(".sh-sidebar .bm-sec", { has: page.locator(".bm-head", { hasText: "Mesh" }) }).locator(".bm-head").tap();
  await expect(page.locator(".sh-root[data-phone-sidebar]"), "the drawer stays open").toHaveCount(1);
  await expect(page.locator(".sh-sidebar .bm-sec[data-open] > .bm-head", { hasText: "Mesh" })).toHaveCount(1);
  await expect(page.locator(".sh-sidebar .bm-sec[data-open] .bm-leaf").first()).toBeVisible();
  await page.locator(".sh-sidebar .bm-sec[data-open] .bm-leaf").first().tap();
  await expect(page.locator(".sh-root[data-phone-sidebar]"), "a row closes the drawer").toHaveCount(0);
});

// A tap on any row of the drawer does what its row says (owner: "some rows are not tappable").
test("drawer: every row answers a finger tap [o1206b]", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 393, 852, "#/console");
  const openDrawer = async (): Promise<void> => {
    await page.getByRole("button", { name: "Show sidebar" }).first().click();
    await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
  };
  await openDrawer();
  const ids = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-sidebar .bm-head, .sh-sidebar .bm-leaf")].filter((r) => r.getClientRects().length > 0 && !(r.matches(".bm-leaf") && r.closest(".bm-sec:not([data-open])"))).map((r) => (r.dataset.id ?? r.parentElement?.dataset.id ?? "")).filter(Boolean));
  expect(ids.length, `only ${ids.length} rows in the drawer`).toBeGreaterThanOrEqual(6);
  const dead: string[] = [];
  for (const id of ids.slice(0, 20)) {
    await open(page, 393, 852, "#/console");
    await openDrawer();
    // A section's id is on its box: press its title, as a finger would, not the middle of the box.
    const target = page.locator(`.sh-sidebar .bm-sec[data-id="${id}"] > .bm-head, .sh-sidebar .bm-leaf[data-id="${id}"]`).first();
    if ((await target.count()) === 0) continue;
    await target.scrollIntoViewIfNeeded();
    const state = (): Promise<string> => page.evaluate(() => `${document.querySelector(".sh-root")!.hasAttribute("data-phone-sidebar")}|${document.querySelector(".sh-sidebar")!.innerHTML.length}|${location.hash}`);
    const before = await state();
    await target.tap();
    // sleep: the drawer closes or redraws with a short motion and no completion event
    await page.waitForTimeout(350);
    if ((await state()) === before) dead.push(id);
  }
  expect(dead, "drawer rows that did nothing when tapped").toEqual([]);
});
// [o1206b] Owner, 2026-12-06: "why the white background text build01?" Text never gets a fill of its own, on glass or on the page: walk from every title and
// heading up to its bar or page and fail on any filled box on the way, whatever rule made it. A row's own title inside a card (`.ui-grouped-title`) is not
// read: the card is the row's surface, not a fill behind a bar's name or a page heading.
for (const [where, hash, isPhone] of [["phone bar", "#/console", true], ["phone page", "#/settings/themes", true], ["phone container page", "#/containers", true], ["desktop page", "#/settings/themes", false]] as const) {
  test(`text: no fill behind a title or heading on the ${where} [o1206b]`, async ({ browser }) => {
    const page = isPhone ? await phone(browser) : await (await browser.newContext()).newPage();
    await open(page, isPhone ? 393 : 1440, isPhone ? 852 : 900, hash);
    // sleep: the bar's own motion has no completion event; 250 ms is longer than any of them
    await page.waitForTimeout(250);
    const filled = await page.evaluate(() => {
      const out: string[] = [];
      const titles = [...document.querySelectorAll<HTMLElement>(".sh-dock-name, .sh-h1, .ui-window-caption, .sh-pill-heading, .sh-merged-pill, .ui-window-pill")]
        .filter((e) => e.getClientRects().length > 0 && getComputedStyle(e).visibility !== "hidden" && (e.textContent ?? "").trim() !== "");
      for (const title of titles) {
        // From the title up to (not including) its bar: a pill's own tint is the bar's control, not a fill behind text, so a pill is only read inside.
        const stop = title.closest(".sh-float, .sh-body, .ui-window-head");
        for (let n: Element | null = title; n && n !== stop && n !== document.body; n = n.parentElement) {
          if (n.matches(".ui-window-pill, .sh-merged-pill, .sh-dock-pill") && n === title) continue;
          const c = getComputedStyle(n);
          const alpha = ((): number => { const m = c.backgroundColor.match(/\/\s*([\d.]+)\)|rgba\([^)]*,\s*([\d.]+)\)/); return m ? Number(m[1] ?? m[2]) : c.backgroundColor === "rgba(0, 0, 0, 0)" || c.backgroundColor === "transparent" ? 0 : 1; })();
          if (alpha > 0.02 || c.backgroundImage !== "none") out.push(`${(title.className || title.tagName).toString().slice(0, 24)} <- ${n.tagName.toLowerCase()}.${[...n.classList].join(".").slice(0, 30)} ${c.backgroundColor}`);
        }
      }
      return [...new Set(out)];
    });
    expect(filled, "filled boxes behind titles and headings").toEqual([]);
  });
}
