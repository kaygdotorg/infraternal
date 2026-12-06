// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shell's Settings pages keep the alignment rules the canvas windows were held to (#691, J1826). The pages draw the same
 * rows (`packages/ui`), so the same measures apply; what changed is where a page lives (`#/settings/<page>`), not how a row looks.
 *
 * What is held here, all within 0.5 px unless said otherwise:
 * - Choice rows (Themes): a name is one line, never truncated, never meets its tick; names share one left edge; the tick has one
 *   column; the chosen option's help is one note below the card, starting under the names; the heading sits one shared gap
 *   above its list.
 * - Every row of every page shares two edges: the card spans the content edges, and a row's first and last marks sit on the
 *   card's inner edges. No page scrolls sideways at a phone's width.
 * - Setting rows in a grouped card (Admin Window, Apps, Window edges): inline, one-line names, one centre line for the control
 *   and its Reset, help and range as one footer below the card, a typed value refused inline and put back by Escape, a changed
 *   value reset to its default.
 * - A short fact stays together in the shared list, and stacks under its key when its row is narrow.
 * - The terminal keeps its input log and screen while the person moves between Settings pages and back, reloads, backgrounds
 *   the tab and loses the connection.
 *
 * Save screenshots and logs outside the checkout (`tracerEvidencePath`).
 */
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { expect, test, type APIRequestContext, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";
import { expectKeyValueWrapping } from "./helpers/key-value-wrapping";
import { expectInlineSettingCard } from "./settings-card-row-audit";
import { QUERY_OUTPUT } from "./terminal-query-fixture";

/** Where this spec saves its screenshots. */
const captures = tracerEvidencePath("shell-settings");
mkdirSync(captures, { recursive: true });
/** Half a pixel: the tolerance for sub-pixel layout differences. */
const HALF = 0.5;
/** Asserts two numbers are within half a pixel of each other, with a message naming what was measured. */
const near = (a: number, b: number, what: string): void => { expect(Math.abs(a - b), `${what}: ${a.toFixed(2)} vs ${b.toFixed(2)}`).toBeLessThanOrEqual(HALF); };
/** The two phone sizes. */
const PHONE_SIZES = [{ w: 375, h: 667 }, { w: 393, h: 852 }] as const;
/** The three viewport sizes the rows specs run at: two phones and one desktop. */
const SIZES = [{ w: 375, h: 667, touch: true, dpr: 3 }, { w: 393, h: 852, touch: true, dpr: 3 }, { w: 1440, h: 900, touch: false, dpr: 2 }] as const;

/** Opens the shell on one Settings page (`themes`, `terminal/hosts`, ...) and waits until its window and fonts are drawn. */
async function openPage(page: Page, path: string, theme = "ink"): Promise<void> {
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}&bg=none#/settings/${path}`);
  await expect(page.locator(".sh-root .ui-window:visible").first()).toBeVisible({ timeout: 20_000 });
  await page.addStyleTag({ content: ".test-double-badge, .perf-hud, .ui-toast { display: none !important; }" });
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** Goes to another page in the open shell, as a link or the back button would. */
async function goTo(page: Page, path: string): Promise<void> {
  await page.evaluate((hash) => { location.hash = hash; }, `#/settings/${path}`);
  await expect(page.locator(".sh-root .ui-window[aria-current]")).toBeVisible();
  // sleep: the shell's first paint finishes its entrance after the window is current; wait it out before measuring.
  await page.waitForTimeout(500);
}

/** The window the person is looking at: the shell's current one. */
const current = (page: Page) => page.locator(".sh-root .ui-window[aria-current]").first();

// ---------------------------------------------------------------------------------------------------------------------
// Choice rows (the canvas' settings-rows.spec.ts)
// ---------------------------------------------------------------------------------------------------------------------

/** Every option row's geometry in CSS pixels. A choice row is a name and a tick in one card; the chosen option's help is a note under the card. */
const rows = (page: Page) => page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-root .ui-sp-list .ui-sp-row")].map((rowEl) => {
  const label = rowEl.querySelector<HTMLElement>(".ui-sp-label, .cl-colour-label")!;
  const list = rowEl.closest<HTMLElement>(".ui-sp-list")!, card = list.getBoundingClientRect(), cs = getComputedStyle(list), rs = getComputedStyle(rowEl);
  const l = label.getBoundingClientRect(), row = rowEl.getBoundingClientRect();
  const line = parseFloat(getComputedStyle(label).lineHeight) || parseFloat(getComputedStyle(label).fontSize) * 1.3;
  const tickEl = rowEl.querySelector(".ui-sp-tick")!, tickRect = tickEl.getBoundingClientRect();
  // An unselected tick is drawn scaled down: measure the column it occupies in the layout, its centre and its used width.
  const tickHalf = (parseFloat(getComputedStyle(tickEl).width) || 0) / 2, tickMid = tickRect.left + tickRect.width / 2;
  // The shell marks the chosen theme by its border and draws no tick (shell-parity.spec.ts holds that); a list that draws one is still held to its column.
  const tickShown = getComputedStyle(tickEl).display !== "none" && tickRect.width > 0;
  const note = list.nextElementSibling?.classList.contains("ui-row-card-note") ? list.nextElementSibling as HTMLElement : undefined;
  return {
    window: rowEl.closest(".ui-window")?.getAttribute("data-window-id") ?? "",
    list: list.getAttribute("aria-label")!, name: label.textContent!, headingLeft: list.previousElementSibling!.getBoundingClientRect().left,
    cardLeft: card.left, cardRight: card.right, cardBottom: card.bottom, inner: card.left + parseFloat(cs.borderLeftWidth) + parseFloat(rs.paddingLeft),
    rowLeft: row.left, labelLeft: l.left, labelRight: l.right, labelH: l.height, line,
    tickShown, tickLeft: tickMid - tickHalf, tickRight: tickMid + tickHalf,
    truncated: label.scrollWidth > label.clientWidth + 0.5 || getComputedStyle(label).textOverflow === "ellipsis", clipped: label.scrollWidth > label.clientWidth + 1,
    noteTop: note?.getBoundingClientRect().top ?? null, noteLeft: note ? note.getBoundingClientRect().left + parseFloat(getComputedStyle(note).paddingLeft) : null, noteRight: note?.getBoundingClientRect().right ?? null,
  };
}));

for (const theme of ["ink", "paper"]) for (const { w, h, touch, dpr } of SIZES) test(`themes ${theme} ${w}x${h}: names are one line and never meet their ticks`, async ({ browser }) => {
  test.setTimeout(120_000);
  const context = await browser.newContext({ viewport: { width: w, height: h }, hasTouch: touch, isMobile: touch, deviceScaleFactor: dpr });
  const page = await context.newPage();
  try {
    await openPage(page, "themes", theme);
    await expect(page.locator(".sh-root .ui-sp-list").first()).toBeVisible();
    const list = await rows(page);
    expect(list.length, "Themes has option rows").toBeGreaterThan(2);
    const spread = (xs: number[]): number => Math.max(...xs) - Math.min(...xs);
    for (const name of new Set(list.map((r) => r.list))) {
      const own = list.filter((r) => r.list === name);
      for (const r of own) {
        expect(r.labelH, `${r.name}: name is one line`).toBeLessThan(r.line * 1.6);
        expect(r.clipped, `${r.name}: name is clipped`).toBe(false);
        expect(r.truncated, `${r.name}: the name is never truncated`).toBe(false);
        if (r.tickShown) {
          expect(r.labelRight, `${r.name}: the name ends before the tick column`).toBeLessThanOrEqual(r.tickLeft + HALF);
          expect(r.tickRight, `${r.name}: the tick stays inside the card`).toBeLessThanOrEqual(r.cardRight + HALF);
        } else {
          expect(r.labelRight, `${r.name}: the name stays inside the card`).toBeLessThanOrEqual(r.cardRight + HALF);
        }
        near(r.cardLeft, r.headingLeft, `${r.name}: the card starts on its heading's left edge`);
        near(r.rowLeft - r.cardLeft, 1, `${r.name}: the row fills the card inside its border`);
      }
      const ticked = own.filter((r) => r.tickShown);
      if (ticked.length) expect(spread(ticked.map((r) => r.tickRight)), `${name}: the tick has one fixed column`).toBeLessThanOrEqual(HALF);
      expect(spread(own.map((r) => r.labelLeft)), `${name}: names share one left edge`).toBeLessThanOrEqual(HALF);
      // Without a swatch the name is the first mark: it sits on the card's inner edge.
      for (const r of own.filter((x) => x.list !== "Colour")) near(r.labelLeft, r.inner, `${r.name}: the name sits on the card's inner edge`);
      // The help of the chosen option is one note below the whole card, under the names and inside the card's width (the regression of 49dda85f5).
      for (const r of own.filter((x) => x.noteTop !== null)) {
        expect(r.noteTop!, `${r.name}: the help sits below the card`).toBeGreaterThanOrEqual(r.cardBottom - HALF);
        expect(r.noteRight!, `${r.name}: the help stays inside the card's width`).toBeLessThanOrEqual(r.cardRight + HALF);
        near(r.noteLeft!, r.labelLeft, `${r.name}: the help starts under the names`);
      }
    }
    for (const win of new Set(list.map((r) => r.window))) {
      const inWindow = list.filter((r) => r.window === win && r.list !== "Colour");
      expect(spread(inWindow.map((r) => r.labelLeft)), "names of every list in the window share one left edge").toBeLessThanOrEqual(HALF);
    }
    // The heading sits the shell's gap above the first row: the gap is the heading's own bottom padding (`--sh-h2-below`, shell.css).
    const gap = await page.evaluate(() => {
      const l = document.querySelector<HTMLElement>(".sh-root .ui-sp-list")!;
      const heading = l.previousElementSibling as HTMLElement;
      const probe = document.createElement("div");
      probe.style.cssText = "position:absolute;visibility:hidden;padding-bottom:var(--sh-h2-below)";
      document.querySelector(".sh-root")!.append(probe);
      const token = parseFloat(getComputedStyle(probe).paddingBottom);
      probe.remove();
      return { heading: heading.className, padding: parseFloat(getComputedStyle(heading).paddingBottom), between: l.getBoundingClientRect().top - heading.getBoundingClientRect().bottom, token };
    });
    expect(gap.heading, "the list follows its heading").toContain("ui-ts-title");
    expect(gap.token, "the shell's heading gap token is drawn").toBeGreaterThan(0);
    near(gap.padding, gap.token, "heading gap equals the shell's token");
    near(gap.between, 0, "nothing but the heading's own padding sits between it and its list");
    await page.screenshot({ path: resolve(captures, `themes-${theme}-${w}x${h}.png`) });
  } finally { await context.close(); }
});

test("every section heading style the pages use has the shell's one heading padding", async ({ page }) => {
  await openPage(page, "themes");
  const pads = await page.evaluate(() => {
    const root = document.querySelector(".sh-root")!;
    const token = document.createElement("div");
    token.style.cssText = "position:absolute;visibility:hidden;padding-bottom:var(--sh-h2-below)";
    root.append(token);
    const below = parseFloat(getComputedStyle(token).paddingBottom);
    token.remove();
    return { below, styles: ["ui-ts-title", "ui-kv-group"].map((cls) => {
      const probe = document.createElement("div");
      probe.className = cls;
      root.append(probe);
      const s = getComputedStyle(probe);
      const out = { cls, top: parseFloat(s.paddingTop), bottom: parseFloat(s.paddingBottom) };
      probe.remove();
      return out;
    }) };
  });
  expect(pads.below, "the shell's heading gap is drawn").toBeGreaterThan(0);
  for (const pad of pads.styles) {
    expect(pad.top, `${pad.cls}: no padding above (its space above is a margin)`).toBe(0);
    near(pad.bottom, pads.below, `${pad.cls}: the shell's gap below`);
  }
});

// ---------------------------------------------------------------------------------------------------------------------
// Edges (the canvas' settings-edges.spec.ts)
// ---------------------------------------------------------------------------------------------------------------------

/** The pages the shell shows with the rows each must have, so a page that renders nothing cannot pass. */
const EDGE_PAGES = [
  { path: "themes", types: ["slider"] },
  { path: "layout", types: [] },
  { path: "terminal/hosts", types: ["switch"] },
  { path: "shortcuts", types: ["shortcut"] },
  { path: "you/profile", types: [] },
  { path: "you/passkeys", types: [] },
  { path: "about", types: ["fact"] },
] as const;

/** The left and right edge of one measured element. */
interface Mark { left: number; right: number }
/** The card a row lives in: its outer box and the inner edges the row's marks must sit on. */
interface CardEdges { outerLeft: number; outerRight: number; innerLeft: number; innerRight: number }
/** One measured row: its first and last marks, how far it stops short of the far edge (`end`, outside cards) and its card, if any. */
interface RowEdges { type: string; name: string; firstLeft: number; lastRight: number; lastKind: string; end: number; card?: CardEdges | undefined }
/** One measured page: its content edges, its heading, sideways overflow and every row. */
interface PageEdges { left: number; farRight: number; headingLeft?: number | undefined; overflow: number; rows: RowEdges[] }

/** Measures every row of the current Settings window in CSS pixels. */
const measure = (page: Page): Promise<PageEdges | undefined> => page.evaluate(() => {
  const win = document.querySelector<HTMLElement>(".sh-root .ui-window[aria-current]");
  // The shell's page body is `.sh-content`; the canvas called it the settings pane.
  const pane = win?.querySelector<HTMLElement>(".sh-body > .sh-content");
  if (!win || !pane) return undefined;
  const cs = getComputedStyle(pane), pr = pane.getBoundingClientRect();
  const padL = parseFloat(cs.paddingLeft), padR = parseFloat(cs.paddingRight);
  const left = pr.left + padL, farRight = pr.left + padL + (pane.clientWidth - padL - padR);
  const rect = (el: Element | null | undefined): Mark => { const r = el!.getBoundingClientRect(); return { left: r.left, right: r.right }; };
  // The visible extent of a run of text: its glyph boxes, not the (padded) element around them.
  const text = (el: Element | null | undefined): Mark => {
    const walker = document.createTreeWalker(el!, NodeFilter.SHOW_TEXT);
    let l = Infinity, r = -Infinity;
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!n.textContent!.trim()) continue;
      const range = document.createRange();
      range.selectNodeContents(n);
      for (const q of range.getClientRects()) { l = Math.min(l, q.left); r = Math.max(r, q.right); }
    }
    return { left: l, right: r };
  };
  // A switch's visible track is its ::before, not the input's box.
  const track = (el: Element | null | undefined): Mark => {
    const r = el!.getBoundingClientRect(), b = getComputedStyle(el!, "::before");
    const borders = b.boxSizing === "border-box" ? 0 : parseFloat(b.borderLeftWidth) + parseFloat(b.borderRightWidth);
    const l = r.left + parseFloat(b.left);
    return { left: l, right: l + parseFloat(b.width) + borders };
  };
  /** How far a row outside a card stops short of the far edge: the tick column of the page's option lists (0 without ticks). */
  const endOf = (row: Element): number => {
    const probe = document.createElement("div");
    probe.style.cssText = "position:absolute;visibility:hidden;padding-right:var(--ui-sp-end)";
    row.append(probe);
    const end = parseFloat(getComputedStyle(probe).paddingRight);
    probe.remove();
    return end;
  };
  const heading = pane.querySelector(".ui-ts-title, .ui-kv-group");
  const out: RowEdges[] = [];
  const add = (type: string, row: Element, name: string, first: Mark | null, last: { m: Mark; kind: string } | null): void => {
    // A row that is not drawn (a status line with no text yet) has no edges to hold.
    if (row.getClientRects().length === 0) return;
    const c = row.closest<HTMLElement>(".ui-row-card");
    let card: CardEdges | undefined;
    if (c) {
      const q = c.getBoundingClientRect(), cardStyle = getComputedStyle(c), rs = getComputedStyle(row);
      card = { outerLeft: q.left, outerRight: q.right, innerLeft: q.left + parseFloat(cardStyle.borderLeftWidth) + parseFloat(rs.paddingLeft), innerRight: q.right - parseFloat(cardStyle.borderRightWidth) - parseFloat(rs.paddingRight) };
    }
    out.push({ type, name, firstLeft: first?.left ?? NaN, lastRight: last?.m.right ?? NaN, lastKind: last?.kind ?? "", end: card ? 0 : endOf(row), card });
  };
  for (const row of pane.querySelectorAll(".ui-sp-switch")) add("switch", row, row.querySelector(".ui-sp-label")!.textContent!, text(row.querySelector(".ui-sp-label")), { m: track(row.querySelector(".ui-switch")), kind: "switch" });
  for (const row of pane.querySelectorAll(".ui-sp-status")) {
    const action = row.querySelector<HTMLElement>(".ui-sp-status-action, .ui-window-action");
    const icon = action?.querySelector("svg");
    // A flat row puts the action's glyph on the edge (its hit box reaches past it); a card keeps the whole hit box inside the card's inset.
    const glyph = icon && !row.closest(".ui-row-card");
    add("status", row, row.querySelector(".ui-sp-label")!.textContent!, text(row.querySelector(".ui-sp-label")), action ? { m: rect(glyph ? icon : action), kind: glyph ? "glyph" : "button" } : null);
  }
  // A changed row keeps its caps on the edge too; "Reset all" has no caps, and a phone shows none (#560).
  for (const row of pane.querySelectorAll(".ui-ss-row:not([data-reset-all])")) {
    const caps = row.querySelectorAll("kbd");
    if (!caps.length) continue;
    add("shortcut", row, row.querySelector(".ui-ss-label")!.textContent!, text(row.querySelector(".ui-ss-label")), { m: rect(caps[caps.length - 1]), kind: "keys" });
  }
  for (const row of pane.querySelectorAll(".ui-kv-row")) add("fact", row, row.querySelector(".ui-kv-key")?.textContent ?? "", text(row.querySelector(".ui-kv-key")), { m: text(row.querySelector(".ui-kv-value")), kind: "value" });
  for (const row of pane.querySelectorAll(".ui-slider")) add("slider", row, "slider", rect(row.querySelector(".ui-slider-input")), { m: text(row.querySelector(".ui-slider-value")), kind: "value" });
  // A segmented control that is a setting row's control sits at the row's end, like any control; only a stand-alone one spans the content edges.
  for (const row of pane.querySelectorAll(".ui-tabs:not(.ui-setting-field)")) add("tabs", row, row.getAttribute("aria-label") ?? "tabs", rect(row), { m: rect(row), kind: "tabs" });
  return { left, farRight, headingLeft: heading ? heading.getBoundingClientRect().left : undefined, overflow: pane.scrollWidth - pane.clientWidth, rows: out };
});

for (const theme of ["ink", "paper"]) for (const { w, h, touch, dpr } of [SIZES[2], SIZES[1]]) test(`settings edges ${theme} ${w}x${h}`, async ({ browser }) => {
  test.setTimeout(240_000);
  const context = await browser.newContext({ viewport: { width: w, height: h }, hasTouch: touch, isMobile: touch, deviceScaleFactor: dpr });
  const page = await context.newPage();
  try {
    await openPage(page, EDGE_PAGES[0].path, theme);
    for (const entry of EDGE_PAGES) {
      await goTo(page, entry.path);
      // A phone shows no key caps (#560), so the shortcut rows are not expected there.
      const wanted = entry.types.filter((t) => !(touch && t === "shortcut"));
      // A page with rows to hold waits for them; a page that has none yet (its only line is drawn later) just needs its body.
      await expect.poll(() => measure(page).then((m) => m !== undefined && (wanted.length === 0 || m.rows.length > 0)), { timeout: 10_000 }).toBe(true);
      // sleep: the page's rows settle after the first measure; one half second lets late layout land before the edges are read.
      await page.waitForTimeout(500);
      const m = (await measure(page))!;
      const where = `${entry.path} ${theme} ${w}`;
      expect.soft(m.overflow, `${where}: the pane never scrolls sideways`).toBeLessThanOrEqual(1);
      if (m.headingLeft !== undefined) expect.soft(Math.abs(m.headingLeft - m.left), `${where}: the heading is on the content edge`).toBeLessThanOrEqual(HALF);
      for (const type of wanted) expect.soft(m.rows.filter((r) => r.type === type).length, `${where}: has ${type} rows to measure`).toBeGreaterThan(0);
      const cards = new Set<string>();
      for (const r of m.rows) {
        // A row in a card: the card spans the content edges and the marks sit on its inner edges. Any other row sits on the content edges.
        const first = r.card?.innerLeft ?? m.left, last = r.card?.innerRight ?? m.farRight - r.end;
        if (r.card && !cards.has(`${r.card.outerLeft}:${r.card.outerRight}`)) {
          cards.add(`${r.card.outerLeft}:${r.card.outerRight}`);
          expect.soft(Math.abs(r.card.outerLeft - m.left), `${where}: the card starts on the left edge`).toBeLessThanOrEqual(HALF);
          expect.soft(Math.abs(r.card.outerRight - m.farRight), `${where}: the card ends on the right edge`).toBeLessThanOrEqual(HALF);
        }
        // At desktop widths the shell sets the three sliders of Themes side by side, each in its own column, so only a phone's full-width slider is held to the content edges.
        if (r.type === "slider" && !touch) continue;
        expect.soft(Math.abs(r.firstLeft - first), `${where}: ${r.type} "${r.name}" starts on the ${r.card ? "card's inner" : "left"} edge`).toBeLessThanOrEqual(HALF);
        // A segmented control is a control, not a value: only its left edge belongs to the shared edges. A switch's track is drawn 1 px inside its box in the shell (the mockup's number, shell-parity.spec.ts).
        if (r.type !== "tabs") expect.soft(Math.abs(r.lastRight - last), `${where}: ${r.type} "${r.name}" (${r.lastKind}) ends on the ${r.card ? "card's inner" : "right"} edge`).toBeLessThanOrEqual(r.type === "switch" ? 1 + HALF / 1000 : HALF);
      }
      await current(page).screenshot({ path: resolve(captures, `${entry.path.replace("/", "-")}-${theme}-${w}x${h}.png`) }).catch(() => undefined);
    }
  } finally { await context.close(); }
});

/** Every page keeps its own width at phone sizes, including Version with a full build hash. */
const ALL_PAGES = ["themes", "layout", "shortcuts", "terminal/hosts", "you/profile", "you/passkeys", "you/admin-window", "you/recovery", "you/apps", "machines/app-windows", "developer", "connection", "about", "about/licences"] as const;
for (const viewport of PHONE_SIZES) {
  test(`no Settings page scrolls sideways at ${viewport.w}px`, async ({ browser }) => {
    test.setTimeout(240_000);
    const context = await browser.newContext({ viewport: { width: viewport.w, height: viewport.h }, hasTouch: true, isMobile: true, reducedMotion: "reduce" });
    try {
      const page = await context.newPage();
      await openPage(page, ALL_PAGES[0]);
      for (const path of ALL_PAGES) {
        await goTo(page, path);
        await page.evaluate(() => document.fonts.ready);
        const sizes = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-root .ui-window[aria-current], .sh-root .ui-window[aria-current] .sh-content")]
          .filter((node) => node.clientWidth > 0)
          .map((node) => ({ name: node.className, client: node.clientWidth, scroll: node.scrollWidth })));
        expect(sizes.length, path).toBeGreaterThan(0);
        for (const sizing of sizes) expect.soft(sizing.scroll, `${path}: ${sizing.name}`).toBeLessThanOrEqual(sizing.client);
      }
      await goTo(page, "about");
      const commit = page.locator(".sh-root .ui-window[aria-current] .ui-kv-row").filter({ has: page.getByRole("button", { name: "Commit", exact: true }) }).locator(".ui-kv-value");
      const full = await commit.getAttribute("data-copy");
      expect(full).toMatch(/^[0-9a-f]{40}$/);
      await page.evaluate(() => {
        Object.defineProperty(navigator.clipboard, "writeText", { value: async (text: string) => { document.body.dataset.testCopied = text; } });
      });
      await commit.press("Enter");
      await expect(page.locator("body")).toHaveAttribute("data-test-copied", full!);
    } finally { await context.close(); }
  });
}

// ---------------------------------------------------------------------------------------------------------------------
// Setting rows in a grouped card (the canvas' settings-rows-of-windows.spec.ts and settings-updates-controls-grouped-rows.spec.ts)
// ---------------------------------------------------------------------------------------------------------------------

/**
 * Rows inside one page. A setting in a row card is an inline row: the name, the control and its Reset share one centre line,
 * the name shares one left edge down the card, and the control ends on the card's inner right edge (or, when the row stacks on a
 * narrow pane, starts on the name's left edge). The help and the range of every row are one footer below the whole card, in
 * the order of the rows, on the rows' own left edge; only a typed setting has a range. Returns the number of rows.
 */
async function checkRows(page: Page): Promise<number> {
  const win = current(page);
  await expectKeyValueWrapping(win.locator(".ui-kv-row"), "settings page");
  const list = await win.evaluate((root) => {
    const notes = [...root.querySelectorAll<HTMLElement>(".ui-row-card-note > .ui-setting-note")];
    return [...root.querySelectorAll<HTMLElement>(".ui-setting")].map((r, n) => {
      const rect = (el: Element | null | undefined): DOMRect | undefined => el?.getBoundingClientRect();
      const card = r.closest<HTMLElement>(".ui-row-card"), note = notes[n];
      const t = rect(r.querySelector(".ui-setting-title"))!, c = rect(r.querySelector(".ui-setting-control"))!;
      const field = rect(r.querySelector(".ui-setting-field")), reset = rect(r.querySelector(".ui-setting-reset"));
      const e = rect(note?.querySelector(".ui-setting-explain")), cap = rect(note?.querySelector(".ui-setting-caption"));
      const rs = getComputedStyle(r), cs = card ? getComputedStyle(card) : undefined, cr = rect(card);
      const range = document.createRange();
      range.selectNodeContents(r.querySelector(".ui-setting-title")!);
      return {
        kind: r.dataset.kind ?? "", inline: r.dataset.layout === "inline", stacked: r.hasAttribute("data-stacked"),
        tl: t.left, lines: new Set([...range.getClientRects()].map((q) => Math.round(q.top))).size,
        controlMid: field && reset && reset.height > 0 ? [(field.top + field.bottom) / 2, (reset.top + reset.bottom) / 2] : null, cr: c.right, fieldLeft: field?.left ?? NaN,
        innerRight: cr && cs ? cr.right - parseFloat(cs.borderRightWidth) - parseFloat(rs.paddingRight) : NaN,
        cardBottom: cr?.bottom ?? NaN, hasNote: note !== undefined, el: e?.left ?? NaN, et: e?.top ?? NaN, cl: cap?.left ?? null, ct: cap?.top ?? NaN,
      };
    });
  });
  for (const [n, r] of list.entries()) {
    expect(r.inline, `row ${n} is an inline row of a card`).toBe(true);
    expect(r.lines, `row ${n} name is one line`).toBe(1);
    if (r.controlMid) near(r.controlMid[0]!, r.controlMid[1]!, `row ${n} reset/control centre`);
    near(r.tl, list[0]!.tl, `row ${n} left edge`);
    if (r.stacked) near(r.fieldLeft, r.tl, `row ${n} stacked control left edge`);
    else near(r.cr, r.innerRight, `row ${n} control ends on the card's inner right edge`);
    if (r.hasNote) {
      expect(r.et, `row ${n} help sits below the card`).toBeGreaterThanOrEqual(r.cardBottom - HALF);
      near(r.el, list[0]!.el, `row ${n} help left edge`);
      near(r.el, r.tl, `row ${n} help starts under its name`);
      const typed = r.kind === "duration" || r.kind === "number" || r.kind === "text";
      if (typed) {
        expect(r.cl, `row ${n} (${r.kind}) keeps its default/range caption`).not.toBeNull();
        near(r.cl!, r.tl, `row ${n} caption left edge`);
        expect(r.ct, `row ${n} reads help then range`).toBeGreaterThan(r.et);
      } else {
        expect(r.cl, `row ${n} (${r.kind}) omits the redundant "Default …" caption`).toBeNull();
      }
    }
    if (n > 0 && list[n - 1]!.hasNote && r.hasNote) expect(r.et, `row ${n} help follows the previous row's`).toBeGreaterThan(list[n - 1]!.et);
  }
  return list.length;
}

for (const theme of ["ink", "paper"]) for (const size of [SIZES[2], SIZES[1]]) {
  test(`setting rows use a grouped card in ${theme} at ${size.w}x${size.h}`, async ({ browser }) => {
    test.setTimeout(120_000);
    const context = await browser.newContext({ viewport: { width: size.w, height: size.h }, hasTouch: size.touch, isMobile: size.touch, deviceScaleFactor: size.dpr });
    const page = await context.newPage();
    try {
      await openPage(page, "you/admin-window", theme);
      for (const path of ["you/admin-window", "you/apps", "layout"]) {
        await goTo(page, path);
        const card = current(page).locator(".ui-row-card:has(> .ui-setting)").first();
        await expect(card, `${path}: the setting rows sit in one grouped card`).toBeVisible({ timeout: 15_000 });
        await expectInlineSettingCard(card, { note: path !== "layout" });
        const metrics = await card.evaluate((element) => {
          const cardBounds = element.getBoundingClientRect(), cardStyle = getComputedStyle(element);
          return {
            cardWidth: cardBounds.width, cardBorders: Number.parseFloat(cardStyle.borderLeftWidth) + Number.parseFloat(cardStyle.borderRightWidth),
            rows: [...element.querySelectorAll<HTMLElement>(":scope > .ui-setting")].map((row) => ({ width: row.getBoundingClientRect().width, height: row.getBoundingClientRect().height, separator: getComputedStyle(row, "::after").height })),
          };
        });
        expect(metrics.rows.every((row) => Math.abs(row.width - (metrics.cardWidth - metrics.cardBorders)) <= 1), `${path}: every row fills the card`).toBe(true);
        if (metrics.rows.length > 1) expect(metrics.rows[0]!.separator, `${path}: a hairline between rows`).toBe("1px");
        if (size.touch) expect(metrics.rows.every((row) => row.height >= 44), `${path}: 44 px targets on a phone`).toBe(true);
        expect(await checkRows(page), `${path}: has setting rows`).toBeGreaterThan(0);
        await page.screenshot({ path: resolve(captures, `card-${path.replace("/", "-")}-${theme}-${size.w}x${size.h}.png`) });
      }
    } finally { await context.close(); }
  });
}

test("a typed setting refuses a value out of range inline and takes another unit", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openPage(page, "you/apps");
  const row = current(page).locator('.ui-setting[data-setting="app-key"]');
  await expect(row).toBeVisible({ timeout: 15_000 });
  const input = row.locator(".ui-setting-input");
  await expect(input).toHaveValue("30 d");
  await expect(current(page).locator(".ui-row-card-note .ui-setting-caption")).toHaveText("Default 30 d, allowed 1 to 365 days");
  expect(await checkRows(page)).toBeGreaterThan(0);
  // Out of range is refused inline, nothing is saved, and Escape puts the saved value back.
  await input.click();
  await input.fill("400");
  await expect(row).toHaveAttribute("data-invalid", "");
  await expect(row.locator(".ui-setting-refusal p")).toHaveText("Pick 1 to 365 days. Still using 30 d.");
  await input.press("Escape");
  await expect(input).toHaveValue("30 d");
  await expect(row).not.toHaveAttribute("data-invalid", "");
  // Another unit is understood and saved; the shell draws no Reset beside a changed setting (owner, 2026-12-02), so the default is typed back.
  await input.fill("336 h");
  await input.press("Enter");
  await expect(input).toHaveValue("14 d");
  await expect(row.locator(".ui-setting-reset")).toBeHidden();
  expect(await checkRows(page)).toBeGreaterThan(0);
  await input.fill("30 d");
  await input.press("Enter");
  await expect(input).toHaveValue("30 d");
  expect(await checkRows(page)).toBeGreaterThan(0);
});

test("a choice row is picked and saved at once", async ({ page }) => {
  test.setTimeout(120_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await openPage(page, "layout");
  const edges = current(page).locator('.ui-setting[data-setting="window-edges"]');
  await expect(edges).toBeVisible({ timeout: 15_000 });
  await edges.locator(".ui-tab", { hasText: "Cards" }).click();
  await expect(edges.locator(".ui-tab[aria-selected='true']")).toHaveText("Cards");
  expect(await checkRows(page)).toBeGreaterThan(0);
  await edges.locator(".ui-tab", { hasText: "Lines" }).click();
  await expect(edges.locator(".ui-tab[aria-selected='true']")).toHaveText("Lines");
});

// The opt-in browser mesh peer switch (D163, #580) lives on the Developer page: off by default, and stored per browser
// under the key browser-peer-flag.ts reads when a terminal opens.
test("Developer offers the browser mesh peer switch, off by default and kept per browser", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await openPage(page, "developer");
  const peer = current(page).getByRole("switch", { name: "Browser mesh peer" });
  await expect(peer).not.toBeChecked();
  await peer.click();
  await expect(peer).toBeChecked();
  expect(await page.evaluate(() => localStorage.getItem("infraternal.dev.browserMeshPeer"))).toBe("1");
  await peer.click();
  await expect(peer).not.toBeChecked();
  expect(await page.evaluate(() => localStorage.getItem("infraternal.dev.browserMeshPeer"))).toBeNull();
});

for (const [name, viewport, scale, mobile] of [["desktop", { width: 1440, height: 900 }, 2, false], ["phone", { width: 393, height: 852 }, 3, true]] as const) {
  for (const theme of ["ink", "paper"]) {
    test(`a short Settings fact stays together in the shared list: ${name} ${theme}`, async ({ browser }) => {
      const context = await browser.newContext({ viewport, deviceScaleFactor: scale, ...(mobile ? { hasTouch: true, isMobile: true } : {}) });
      const page = await context.newPage();
      try {
        await openPage(page, "about", theme);
        const rowsOfFacts = current(page).locator(".ui-kv-row");
        await expect(rowsOfFacts.first()).toBeVisible({ timeout: 15_000 });
        // The shortest value on the page: a fact with a short value stays on one line and keeps its key's row.
        const short = rowsOfFacts.filter({ has: page.locator(".ui-kv-key", { hasText: /^Version$/ }) }).first();
        await expect(short).toBeVisible();
        await expectKeyValueWrapping(rowsOfFacts, `Settings About ${name} ${theme}`);
        const measureRow = () => short.evaluate((row) => {
          const bounds = row.getBoundingClientRect(), key = row.querySelector(".ui-kv-key")!.getBoundingClientRect(), value = row.querySelector(".ui-kv-value")!.getBoundingClientRect();
          return { width: bounds.width, inset: parseFloat(getComputedStyle(row).paddingLeft), keyLeft: key.left - bounds.left, keyBottom: key.bottom - bounds.top, keyTop: key.top - bounds.top, valueLeft: value.left - bounds.left, valueRight: value.right - bounds.left, valueTop: value.top - bounds.top };
        });
        const wide = await measureRow();
        // The facts sit in a grouped card, so the row's own inset is the shared one.
        near(wide.keyLeft, wide.inset, "the key starts at the row's inset");
        near(wide.valueRight, wide.width - wide.inset, "the fitting value ends at the row's inset");
        expect(wide.valueTop).toBeLessThan(wide.keyBottom);
        expect(wide.valueTop).toBeGreaterThan(wide.keyTop - 4);
        await short.evaluate((row) => { (row as HTMLElement).style.width = "7rem"; });
        const narrow = await measureRow();
        near(narrow.valueLeft, narrow.keyLeft, "the stacked value starts under its key");
        expect(narrow.valueTop).toBeGreaterThanOrEqual(narrow.keyBottom);
        await expectKeyValueWrapping(short, `narrow Settings About ${name} ${theme}`);
        await short.evaluate((row) => (row as HTMLElement).style.removeProperty("width"));
        const restored = await measureRow();
        for (const edge of Object.keys(wide) as (keyof typeof wide)[]) near(restored[edge], wide[edge], `restored ${edge}`);
      } finally { await context.close(); }
    });
  }
}

// ---------------------------------------------------------------------------------------------------------------------
// The terminal while Settings is used (the canvas' settings-query-roundtrip.spec.ts)
// ---------------------------------------------------------------------------------------------------------------------

/** The counters the test double reports about the terminal session. */
type MockState = { attach_count: number; accepted_input_bytes: number; output_sequence: string; session_id: string; active_socket_count: number; attached_stream_ids?: number[]; attach_history?: Array<{ last_out_seq: string; output_sequence: string }> };
/** Port of the test double that backs the tracer build; one above the web port unless overridden. */
const testDoublePort = Number(process.env.TRACER_BACKEND_PORT ?? String(Number(process.env.TRACER_TEST_PORT ?? "4621") + 1));
/** Builds a URL on the test double from a path. */
const mockUrl = (path: string): string => new URL(path, `http://localhost:${testDoublePort}`).toString();
/** The text the query fixture sends into the terminal: a printed marker, then the query output. */
const SHELL_QUERY_OUTPUT = `\r\n$ printf 'VT_QUERY_FIXTURE\\n'\r\nVT_QUERY_FIXTURE\r\n${QUERY_OUTPUT}\r\n`;
/** Fetches the test double's session counters (attach count and accepted input bytes). */
const mockState = async (request: APIRequestContext): Promise<MockState> => (await (await request.get(mockUrl("/__mock/state"))).json()) as MockState;
/** Reads the terminal's renderer state from the page; tolerates a getter that throws while the terminal remounts. */
const probe = (page: Page) => page.evaluate(() => {
  const p = window.__tracerProductTestDouble;
  // The hook reads the live terminal; while its window is parked or opening there is nothing to read yet.
  let screen = "", connected = false;
  try { connected = p?.isConnected() ?? false; screen = p?.screenText().replace(/\n+$/, "") ?? ""; } catch { /* not ready */ }
  return { connected, screen };
});
/** Counts the drawn (non-transparent) pixels of the terminal surface, so a blank remount is detectable. */
const surfacePixels = (page: Page): Promise<number> => page.evaluate(() => {
  const canvas = document.querySelector<HTMLCanvasElement>(".sh-root .terminal-host canvas");
  return canvas ? canvas.width * canvas.height : -1;
});

for (const viewport of [{ name: "mobile", width: 393, height: 852, mobile: true }, { name: "desktop", width: 1440, height: 900, mobile: false }]) {
  test(`${viewport.name}: Settings, window changes, background and reconnect preserve the PTY input log`, async ({ browser, playwright }) => {
    test.setTimeout(360_000);
    const context = await browser.newContext({ viewport: { width: viewport.width, height: viewport.height }, deviceScaleFactor: viewport.mobile ? 3 : 1, isMobile: viewport.mobile, hasTouch: viewport.mobile });
    const page = await context.newPage();
    const request = context.request;
    const errors: string[] = [];
    page.on("pageerror", (error) => errors.push(error.message));
    /** The terminal is back on screen, attached, and the server has stopped sending to it. */
    const settled = async (): Promise<void> => {
      await expect.poll(() => surfacePixels(page), { timeout: 30_000 }).toBeGreaterThan(0);
      // sleep: attach_count is sampled twice, 700 ms apart; a stable count means no re-attach is under way.
      await expect.poll(async () => { const a = (await mockState(request)).attach_count; await page.waitForTimeout(700); return a === (await mockState(request)).attach_count; }, { timeout: 30_000 }).toBe(true);
    };
    try {
      expect((await request.post(mockUrl("/__mock/reset"))).ok()).toBe(true);
      await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
      await page.goto("/?mock=1&proto=product&fresh=1&theme=ink&bg=none#/console");
      await page.locator(".sh-root").getByRole("option", { name: "New terminal", exact: true }).first().click({ timeout: 30_000 });
      await expect.poll(() => probe(page).then((p) => p.connected), { timeout: 30_000 }).toBe(true);
      await expect.poll(async () => (await mockState(request)).attached_stream_ids?.length ?? 0, { timeout: 15_000 }).toBeGreaterThan(0);
      await expect.poll(() => surfacePixels(page), { timeout: 15_000 }).toBeGreaterThan(0);
      const terminalAddress = new URL(page.url()).hash;
      // Model the output of a printf command in a shell with echo disabled, so device replies cannot loop back as queries.
      expect((await request.post(mockUrl("/__mock/text-output"), { data: { text: SHELL_QUERY_OUTPUT, echo_input: false } })).ok()).toBe(true);
      await expect.poll(async () => (await mockState(request)).accepted_input_bytes, { timeout: 15_000 }).toBeGreaterThan(0);
      await expect.poll(async () => (await probe(page)).screen, { timeout: 30_000 }).toContain("VT_QUERY_FIXTURE");
      // The fixture's own output has finished arriving once the screen stops changing.
      // sleep: the screen is sampled twice, 500 ms apart; equality of the two samples is the settled condition.
      await expect.poll(async () => { const a = (await probe(page)).screen; await page.waitForTimeout(500); return a === (await probe(page)).screen; }, { timeout: 30_000 }).toBe(true);
      const live = await mockState(request);
      /** The PTY took no new input: no device reply from the restored terminal reached it. */
      const unchanged = async (): Promise<void> => {
        await settled();
        expect((await mockState(request)).accepted_input_bytes, "the PTY accepted extra bytes").toBe(live.accepted_input_bytes);
      };
      const attachHistoryCount = live.attach_history?.length ?? 0;
      for (let cycle = 0; cycle < 5; cycle++) {
        // Move between Settings pages while the terminal is parked, then return to its window.
          // sleep: the page needs one beat after the hash change for the Settings page to mount before the next move.
        for (const path of ["shortcuts", "about"]) { await page.evaluate((hash) => { location.hash = hash; }, `#/settings/${path}`); await page.waitForTimeout(300); }
        await page.evaluate((hash) => { location.hash = hash; }, terminalAddress);
        await expect.poll(() => surfacePixels(page), { timeout: 15_000 }).toBeGreaterThan(0);
        await unchanged();
      }
      // A PWA restore remounts the terminal with a fresh renderer at output cursor zero.
      await page.reload({ waitUntil: "domcontentloaded" });
      await expect.poll(() => probe(page).then((p) => p.connected), { timeout: 30_000 }).toBe(true);
      await expect.poll(async () => (await mockState(request)).attach_count, { timeout: 15_000 }).toBeGreaterThan(live.attach_count);
      const reopened = await mockState(request);
      expect(reopened.session_id).toBe(live.session_id);
      expect((reopened.attach_history?.slice(attachHistoryCount) ?? []).some((attach) => attach.last_out_seq === "0"), "reload did not replay from cursor zero").toBe(true);
      await expect.poll(() => surfacePixels(page), { timeout: 15_000 }).toBeGreaterThan(0);
      await unchanged();
      // iOS background/foreground sends visibilitychange without replacing the app document.
      const visibility = (hidden: boolean) => page.evaluate((hide) => {
        Object.defineProperty(document, "hidden", { configurable: true, get: () => hide });
        Object.defineProperty(document, "visibilityState", { configurable: true, get: () => (hide ? "hidden" : "visible") });
        document.dispatchEvent(new Event("visibilitychange"));
      }, hidden);
      await visibility(true);
      await expect.poll(() => surfacePixels(page), { timeout: 10_000 }).toBe(0);
      await visibility(false);
      await expect.poll(() => surfacePixels(page), { timeout: 10_000 }).toBeGreaterThan(0);
      await unchanged();
      const beforeReconnect = await mockState(request);
      await context.setOffline(true);
      await page.evaluate(() => window.__tracerProductTestDouble?.dropConnection());
      await expect.poll(() => probe(page).then((p) => p.connected), { timeout: 30_000 }).toBe(false);
      await context.setOffline(false);
      await expect.poll(() => probe(page).then((p) => p.connected), { timeout: 30_000 }).toBe(true);
      await expect.poll(async () => (await mockState(request)).attach_count, { timeout: 30_000 }).toBeGreaterThan(beforeReconnect.attach_count);
      await unchanged();
      expect(errors).toEqual([]);
    } finally {
      const cleanup = await playwright.request.newContext();
      try {
        await cleanup.post(mockUrl("/__mock/drop-sockets"));
        await context.close();
      } finally { await cleanup.dispose(); }
    }
  });
}
