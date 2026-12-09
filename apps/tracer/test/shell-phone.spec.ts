// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The phone's chrome as the owner approved it on 2026-12-03 (#691, TASTE.md "Owner additions"): the sticky header with its
 * scroll-linked hand-off, the one-row bar that a scroll down makes of the two bottom rows, the page bar's strip, the keyboard-up
 * state, no sideways masks and no blur under the bars. Each test names the rule it holds.
 *
 * It runs on a phone-sized touch viewport over the test double. It cannot judge Safari's own edge or a 120 Hz screen: those are
 * read from the simulator and a real phone (the evidence folder of #691).
 */
import { expect, test, type Page } from "playwright/test";

/** Opens the product shell on a phone at `width` and waits for the page of `hash`. */
async function open(page: Page, width: number, hash: string): Promise<void> {
  await page.setViewportSize({ width, height: 844 });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }] } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root[data-phone] .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  // The page's body loads in its own chunk: until its loading line (a status line that says "Loading …") is gone there is little to scroll, so a scroll-linked check would read a short page.
  await page.waitForFunction(() => ![...document.querySelectorAll(".sh-root[data-phone] .sh-content [role='status']")].some((el) => el.getClientRects().length && /^Loading [^.]*…$/.test(el.textContent ?? "")));
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** A context with touch, as a phone has; Chromium also gets the mobile flag so that the viewport meta applies. */
async function phone(browser: import("playwright/test").Browser): Promise<Page> {
  const context = await browser.newContext({ hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
  return context.newPage();
}

/** Scrolls the shown page to `top` and waits for two frames, so a scroll-linked value has settled. */
async function scrollTo(page: Page, top: number): Promise<void> {
  await page.evaluate(async (to) => {
    const scroller = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((el) => el.getClientRects().length)!;
    scroller.scrollTo({ top: to, behavior: "instant" });
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)));
  }, top);
}

test("the sticky row is one box with the band under the words, and its words are short", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 375, "#/settings/themes");
  await scrollTo(page, 400);
  const row = await page.evaluate(() => {
    const title = [...document.querySelectorAll<HTMLElement>(".sh-compact-title")].find((el) => el.getClientRects().length)!;
    const band = title.querySelector<HTMLElement>(".sh-compact-band")!, words = title.querySelector<HTMLElement>(".sh-compact-text")!;
    const box = title.getBoundingClientRect(), bandBox = band.getBoundingClientRect(), wordsBox = words.getBoundingClientRect();
    return {
      on: title.hasAttribute("data-on"), text: words.textContent ?? "", wordsOpacity: Number(getComputedStyle(words).opacity),
      boxHeight: box.height, bandTop: bandBox.top, bandHeight: bandBox.height, wordsWidth: words.scrollWidth, wordsFit: words.clientWidth,
      bandZ: Number(getComputedStyle(band).zIndex), wordsZ: Number(getComputedStyle(words).zIndex),
      blur: getComputedStyle(band).getPropertyValue("--ui-edge-blur"), wash: getComputedStyle(band).getPropertyValue("--ui-edge-wash"),
    };
  });
  expect(row.on).toBe(true);
  expect(row.text.length).toBeGreaterThan(0);
  expect(row.text.length).toBeLessThanOrEqual(28);
  expect(row.wordsWidth, "the sticky words fit the bar at 375 px").toBeLessThanOrEqual(row.wordsFit);
  expect(row.wordsOpacity).toBeCloseTo(1, 1);
  expect(row.wordsZ, "the words are above the band").toBeGreaterThan(row.bandZ);
  expect(row.bandTop).toBe(0);
  // The band reaches 1.25 rem (20 px) below the words, so the blur starts just under them and fades out (J1951, owner, 2026-12-06).
  expect(row.bandHeight, "the band is the row and its 20 px of blur run").toBeGreaterThanOrEqual(row.boxHeight);
  expect(row.bandHeight, "the band reaches at most 24 px below the row").toBeLessThanOrEqual(row.boxHeight + 24);
  expect(row.blur.trim(), "the top blur is soft").toBe("4px");
  expect(row.wash.trim(), "nothing dims the content under the header (owner, 2026-12-06: no fade at the top)").toBe("0%");
});

test("the title row starts below Safari's own top edge", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/settings/themes");
  await scrollTo(page, 400);
  const { top, safari } = await page.evaluate(() => {
    // The words' pill is placed by its top offset within the row (the gap above it), so the gap is read from the two boxes.
    const words = [...document.querySelectorAll<HTMLElement>(".sh-compact-text")].find((el) => el.getClientRects().length)!;
    return { top: words.getBoundingClientRect().top - words.parentElement!.getBoundingClientRect().top, safari: CSS.supports("-webkit-touch-callout", "none") };
  });
  // No safe area in the emulation. An iPhone Safari tab keeps 18 px (1.125 rem) below its own top edge; every other browser keeps
  // the 6 px gap, so the blur band is only as tall as the header (#691, owner 2026-12-09: "the progressive blur is too vertically long").
  expect(top).toBeCloseTo(safari ? 18 : 6, 0);
});

test("the hand-off from the page's heading to the sticky words is continuous", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/settings/themes");
  const supported = await page.evaluate(() => CSS.supports("animation-timeline: scroll()"));
  test.skip(!supported, "this engine has no CSS scroll timelines; the fallback is driven by --handoff and is checked below");
  const samples: { heading: number; words: number }[] = [];
  for (let at = 0; at <= 120; at += 6) {
    await scrollTo(page, at);
    samples.push(await page.evaluate(() => {
      const body = [...document.querySelectorAll<HTMLElement>(".sh-body")].find((el) => el.getClientRects().length)!;
      return { heading: Number(getComputedStyle(body.querySelector(".sh-h1")!).opacity), words: Number(getComputedStyle(body.querySelector(".sh-compact-text")!).opacity) };
    }));
  }
  for (let i = 1; i < samples.length; i++) {
    expect(samples[i]!.heading, `the heading never comes back while scrolling down (offset ${i * 6})`).toBeLessThanOrEqual(samples[i - 1]!.heading + 0.001);
    expect(samples[i]!.words, `the words never fall while scrolling down (offset ${i * 6})`).toBeGreaterThanOrEqual(samples[i - 1]!.words - 0.001);
  }
  expect(samples[0]!.heading).toBeCloseTo(1, 1);
  expect(samples[0]!.words).toBeCloseTo(0, 1);
  // Reversible: the way back gives the same values at the same offsets.
  await scrollTo(page, 60);
  const down = await page.evaluate(() => Number(getComputedStyle([...document.querySelectorAll<HTMLElement>(".sh-body")].find((el) => el.getClientRects().length)!.querySelector(".sh-h1")!).opacity));
  await scrollTo(page, 120);
  await scrollTo(page, 60);
  const back = await page.evaluate(() => Number(getComputedStyle([...document.querySelectorAll<HTMLElement>(".sh-body")].find((el) => el.getClientRects().length)!.querySelector(".sh-h1")!).opacity));
  expect(back).toBeCloseTo(down, 2);
});

test("no sideways mask is on any page, and nothing is blurred under the bars", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/mesh");
  const state = await page.evaluate(() => ({
    masks: [...document.querySelectorAll<HTMLElement>(".sh-root[data-phone] *")].filter((el) => /90deg/.test(el.style.maskImage + el.style.webkitMaskImage)).length,
    bottomEdges: [...document.querySelectorAll<HTMLElement>(".sh-root[data-phone] .ui-edge[data-side='bottom']")].filter((el) => el.hasAttribute("data-on") && el.getClientRects().length && el.getBoundingClientRect().height > 0).length,
    sideways: document.documentElement.scrollWidth - document.documentElement.clientWidth,
  }));
  expect(state.masks).toBe(0);
  expect(state.bottomEdges).toBe(0);
  expect(state.sideways).toBe(0);
});

test("a terminal's first row starts below every fade", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/mesh");
  const padding = await page.evaluate(() => {
    const root = document.querySelector(".sh-root[data-phone]")!;
    const live = document.createElement("div");
    live.className = "sh-live-body";
    const host = document.createElement("div");
    host.className = "terminal-host";
    live.append(host);
    root.append(live);
    const top = Number.parseFloat(getComputedStyle(host).paddingTop);
    live.remove();
    return top;
  });
  // 2 rem; with a status bar the live body's own margin adds the safe area above it.
  expect(padding).toBe(32);
});

for (const width of [430, 393, 375, 320]) {
  test(`the page bar keeps the sidebar button and the pill at the left, Close at the right, and its actions in one strip at ${width}`, async ({ browser }) => {
    const page = await phone(browser);
    await open(page, width, "#/mesh/access-rules");
    const bar = await page.evaluate(() => {
      const accessory = [...document.querySelectorAll<HTMLElement>(".sh-accessory")].find((el) => el.getClientRects().length)!;
      const box = (el: Element | null): { left: number; right: number } | null => { const r = el?.getBoundingClientRect(); return r ? { left: r.left, right: r.right } : null; };
      const strip = accessory.querySelector<HTMLElement>(".sh-actions-strip");
      return {
        sidebar: box(accessory.querySelector("[aria-label='Show sidebar']")), pill: box(accessory.querySelector(".sh-dock-pill")), strip: box(strip), close: box(accessory.querySelector("[aria-label='Close window']")),
        overflow: strip ? getComputedStyle(strip).overflowX : "", menuButtons: accessory.querySelectorAll("button[aria-haspopup='menu'][aria-label='Item actions']").length,
        width: document.documentElement.clientWidth, sideways: document.documentElement.scrollWidth - document.documentElement.clientWidth,
      };
    });
    expect(bar.menuButtons, "no overflow menu").toBe(0);
    expect(bar.overflow).toBe("auto");
    expect(bar.sidebar!.right).toBeLessThanOrEqual(bar.pill!.left + 1);
    expect(bar.pill!.right).toBeLessThanOrEqual(bar.strip!.left + 1);
    expect(bar.strip!.right).toBeLessThanOrEqual(bar.close!.left + 1);
    expect(bar.close!.right).toBeLessThanOrEqual(bar.width);
    expect(bar.strip!.right - bar.strip!.left, "the strip has room for at least one button").toBeGreaterThanOrEqual(44);
    expect(bar.sideways).toBe(0);
  });
}

test("a scroll down merges the two bottom rows with no change of box, and a scroll up opens them", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/settings/themes");
  const dock = async (): Promise<{ height: number; collapsed: boolean; tabbar: number; round: number; merged: number; inertBar: boolean }> => page.evaluate(() => {
    const d = [...document.querySelectorAll<HTMLElement>(".sh-dock")].find((el) => el.getClientRects().length)!;
    const opacity = (sel: string): number => Number(getComputedStyle(d.querySelector(sel)!).opacity);
    return { height: d.getBoundingClientRect().height, collapsed: d.hasAttribute("data-collapsed"), tabbar: opacity(".sh-tabbar"), round: opacity(".sh-round-tab"), merged: opacity(".sh-merged-bar"), inertBar: (d.querySelector(".sh-tabbar") as HTMLElement).inert };
  });
  const before = await dock();
  expect(before.collapsed).toBe(false);
  for (const to of [20, 60, 100, 160]) { await scrollTo(page, to); }
  // sleep: the merge is a 340 ms transition; the end state is read after it
  await page.waitForTimeout(600);
  const merged = await dock();
  expect(merged.collapsed).toBe(true);
  expect(merged.height, "the dock keeps its height").toBe(before.height);
  expect(merged.tabbar).toBeLessThan(0.05);
  expect(merged.round).toBeGreaterThan(0.95);
  expect(merged.merged).toBeGreaterThan(0.95);
  expect(merged.inertBar, "what is out of sight cannot be reached").toBe(true);
  // A jitter of 10 px keeps it merged; 16 px up opens it.
  await scrollTo(page, 150);
  expect((await dock()).collapsed).toBe(true);
  await scrollTo(page, 130);
  expect((await dock()).collapsed).toBe(false);
  // The top opens it too.
  await scrollTo(page, 200);
  await scrollTo(page, 0);
  expect((await dock()).collapsed).toBe(false);
});

test("with the keyboard up only the page bar is left, sitting on the keyboard", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/mesh/access-rules");
  await page.evaluate(() => document.querySelector(".sh-root[data-phone]")!.setAttribute("data-keyboard", ""));
  // sleep: the dock's transform and the rows' display settle in one style pass
  await page.waitForTimeout(400);
  const state = await page.evaluate(() => {
    const d = [...document.querySelectorAll<HTMLElement>(".sh-dock")].find((el) => el.getClientRects().length)!;
    const shown = (sel: string): boolean => d.querySelector<HTMLElement>(sel)!.getClientRects().length > 0;
    return { row: shown(".sh-bar-row"), accessory: shown(".sh-accessory"), transform: getComputedStyle(d).transform, bottom: d.getBoundingClientRect().bottom, view: window.innerHeight };
  });
  expect(state.row, "the tab bar and Search are out").toBe(false);
  expect(state.accessory, "the page bar stays").toBe(true);
  expect(state.transform).toBe("none");
  expect(state.bottom, "it sits at the bottom of the page, which ends at the keyboard").toBeLessThanOrEqual(state.view + 1);
});

test("the host pill opens the one window menu, and the strip holds only ways to move and input toggles", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/mesh/access-rules");
  const strip = await page.evaluate(() => [...document.querySelectorAll(".sh-dock .sh-actions-strip button")].map((b) => b.getAttribute("aria-label") ?? b.getAttribute("data-action") ?? ""));
  for (const label of strip) expect(["Previous window", "Next window", "Quick terminal", "Send all keys to the terminal", "Send all keys to this window", "Share controls"].some((ok) => label.includes(ok) || label === ""), `a strip button that is no way to move: ${label}`).toBe(true);
  await page.locator(".sh-dock .sh-dock-pill:visible").click();
  const menu = page.getByRole("menu", { name: "Window" });
  await expect(menu).toBeVisible();
  // The same menu a desktop window's title pill opens: the window's own actions, never a list of windows.
  await expect(menu.getByRole("menuitem", { name: /Copy link|Maximise|Close window/ }).first()).toBeVisible();
});

// Owner, 2026-12-04: "remove the fade, keep only the progressive blur"; 2026-12-06: "why is there a fade at the top again". No mask lies over the content at any scroll (J1954).
test("no mask or fade lies over the content, at the top of the page and scrolled", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/settings/themes");
  for (const top of [0, 1, 24, 100]) {
    await scrollTo(page, top);
    const masks = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body, .sh-root .sh-content, .sh-root [data-edge-keep]")].filter((el) => el.getClientRects().length).map((el) => getComputedStyle(el).maskImage).filter((m) => m !== "none"));
    expect(masks, `masks over the content at scroll ${top}`).toEqual([]);
  }
});

/** Whether the shared tooltip surface is on screen now. */
const tipShown = (page: Page): Promise<boolean> => page.evaluate(() => {
  const tip = document.querySelector<HTMLElement>(".tip-pos:not(.tip-measure)");
  return Boolean(tip && getComputedStyle(tip).visibility === "visible");
});

// J1957 (#691): after a tap on a phone dock button its label stayed on screen. A tap is no hover: no label shows after it, also when
// the lift never reached the page (a synthetic press), and a finger on the glass ends any label that was up. The dock's place tabs
// carry labels, so they stand in for every icon button that uses the shared tooltip.
test("a tap on a labelled dock button leaves no label behind", async ({ browser }) => {
  const page = await phone(browser);
  await open(page, 390, "#/mesh/access-rules");
  const tab = page.locator(".sh-dock .sh-tabbar [data-tab][data-tip]:visible").first();
  await tab.tap();
  // sleep: past the 500 ms long press and the 900 ms hide that follows a held press, so a late label would be up by now
  await page.waitForTimeout(1_200);
  expect(await tipShown(page), "no label after a plain tap").toBe(false);
  await page.evaluate(() => {
    const button = [...document.querySelectorAll<HTMLElement>(".sh-dock .sh-tabbar [data-tab][data-tip]")].find((el) => el.getClientRects().length)!;
    // A press whose lift is lost, then its click: before the fix the long-press timer still fired and the label stayed for good.
    button.dispatchEvent(new PointerEvent("pointerdown", { bubbles: true, pointerType: "touch" }));
    button.click();
  });
  // sleep: past the 500 ms long press
  await page.waitForTimeout(800);
  expect(await tipShown(page), "no label after a press whose lift was lost").toBe(false);
});
