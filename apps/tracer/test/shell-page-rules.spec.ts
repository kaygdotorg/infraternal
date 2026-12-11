// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The page shell's rules, on every page the sidebar offers (TASTE "One page shell", owner 2026-12-09, #691). The pages are read from the
 * sidebar at run time, so a page added later is checked without touching this file ("make sure newer pages automatically follow them").
 *
 * On a desktop (1440 x 900), a phone (393 x 852, touch) and a narrow desktop window in the phone layout (560 x 900, mouse):
 * - every page that is read has exactly one visible H1, the shell's, at the same place and size as every other page's, its first
 *   glyph on the cards' left edge and the same gap under it on every page (owner: "there is no console heading here?", "why is the
 *   screen sharing header incorrectly placed?", "why is test host and connection headings differ in spacing?");
 * - every section heading that follows a card stands the same distance below it, on every page (owner, on the phone's Secrets
 *   list: "can we not reduce this space? generally i mean");
 * - no page has a bare button standing on its own in the page, and no button says Refresh or Reload
 *   (owner: "why is the refresh button there? refresh is anti-UX. anyways a lone butotn like that beolgs in a pill?");
 * - in the phone layout the sticky row's blur band ends 8 px under the words (#839), and the row is only as tall as its words need
 *   (owner: "i feel like at this width the progressive blur is too vertically long? can we reduce its length?").
 * Terminals, shared screens and the add-host flow are interactive and have no visible heading (D424); Docs draws its own document heading.
 * `src/shell/page-rules.test.ts` holds the same rules in the source.
 */
import { expect, test, type Browser, type Page } from "playwright/test";

// Every page twice over, on a build host that may be loaded: this is a functional check, not a timing gate.
test.setTimeout(900_000);

/** Opens the product shell at `width` x `height` on `hash`, with screen sharing wanted, and waits for its first window. */
async function open(page: Page, width: number, height: number, hash: string): Promise<void> {
  await page.setViewportSize({ width, height });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => { localStorage.setItem("tracer.app-shell", "on"); localStorage.setItem("infraternal.app-windows", "1"); });
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 90_000 });
  await page.evaluate(() => document.fonts.ready);
}

/** A page in a context with touch on a phone, or a plain one (a mouse) otherwise. */
async function pageFor(browser: Browser, touch: boolean): Promise<Page> {
  const context = await browser.newContext(touch ? { hasTouch: true, isMobile: browser.browserType().name() === "chromium" } : {});
  return context.newPage();
}

/** Every address the desktop sidebar offers: each section's own page and each page listed under it. */
async function sidebarPages(browser: Browser): Promise<string[]> {
  const page = await pageFor(browser, false);
  await open(page, 1440, 900, "#/settings");
  await expect(page.locator(".sh-block-app .bm-leaf[data-id^='#/settings/']").first()).toBeAttached({ timeout: 30_000 });
  const hashes = await page.evaluate(() => [
    ...[...document.querySelectorAll<HTMLElement>(".sh-block-app .bm-sec[data-id]")].map((n) => `#/${n.dataset.id}`),
    ...[...document.querySelectorAll<HTMLElement>(".sh-block-app .bm-leaf[data-id^='#/']")].map((n) => n.dataset.id!),
  ]);
  await page.context().close();
  return [...new Set(hashes)];
}

/** What one page shows: for each window on screen, its H1s and whether it is interactive or a document, plus its page buttons. */
interface Seen {
  windows: {
    interactive: boolean;
    document: boolean;
    headings: { top: number; left: number; size: string; height: number; shell: boolean; clipped: boolean }[];
    /** The title's first glyph from the window's left, and the first card's left: one inset on ink (owner, 2026-12-09). */
    inkLeft?: number;
    cardLeft?: number;
    /** From the title's bottom to the top of the page's first content. */
    gap?: number;
    /** Each section heading drawn right after a card: its words and the distance from the card's end to the heading's box. */
    sections: { name: string; gap: number }[];
  }[];
  /** Buttons that stand directly in a page's content, outside any list, card or toolbar. */
  bare: string[];
  /** Buttons whose words are Refresh or Reload. */
  refresh: string[];
}

/** Goes to `hash` in the open shell and reads what the rules check, once the page has painted. */
async function visit(page: Page, hash: string): Promise<Seen> {
  await page.evaluate((next) => { location.hash = next; }, hash);
  // sleep: a page has no common "painted" signal (some fill from the test double, some at once), and the walk reads every page as it rests.
  await page.waitForTimeout(700);
  return page.evaluate(() => {
    const windows = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-column > .ui-window")].filter((w) => w.getClientRects().length && !w.hidden);
    const seen: Seen = { windows: [], bare: [], refresh: [] };
    for (const win of windows) {
      const box = win.getBoundingClientRect();
      const headings = [...win.querySelectorAll<HTMLElement>("h1")].filter((h) => h.getClientRects().length && !h.closest(".doc, .doc-body")).map((h) => {
        const r = h.getBoundingClientRect();
        const style = getComputedStyle(h);
        return { top: Math.round(r.top - box.top), left: Math.round(r.left - box.left), size: style.fontSize, height: r.height, shell: h.matches(".sh-body > .sh-h1"), clipped: style.clipPath.startsWith("inset(50%") };
      });
      const title = win.querySelector<HTMLElement>(".sh-body > .sh-h1");
      const first = [...win.querySelectorAll<HTMLElement>(".sh-content > *")].find((n) => n.getClientRects().length && n.getBoundingClientRect().height > 0);
      const card = win.querySelector<HTMLElement>(".sh-content :is(.ui-row-card, .ui-kv)");
      const measures: { inkLeft?: number; cardLeft?: number; gap?: number } = {};
      if (title?.getClientRects().length && title.textContent?.trim()) {
        const range = document.createRange();
        range.selectNodeContents(title);
        const ink = range.getClientRects()[0];
        if (ink) measures.inkLeft = Math.round((ink.left - box.left) * 10) / 10;
        if (card?.getClientRects().length) measures.cardLeft = Math.round((card.getBoundingClientRect().left - box.left) * 10) / 10;
        if (first) measures.gap = Math.round((first.getBoundingClientRect().top - title.getBoundingClientRect().bottom) * 10) / 10;
      }
      // A section heading whose nearest drawn thing above is a card's end. Headings after a picture or a control row are not a
      // section break between two groups, so they are left out.
      const sections: { name: string; gap: number }[] = [];
      const content = win.querySelector<HTMLElement>(".sh-content");
      const drawn = content ? [...content.querySelectorAll<HTMLElement>("*")].filter((n) => n.getClientRects().length && n.getBoundingClientRect().height > 0) : [];
      for (const head of drawn.filter((n) => n.matches(".ui-kv-group, .ui-ts-title"))) {
        const top = head.getBoundingClientRect().top;
        let end = -Infinity, card: Element | null = null;
        for (const n of drawn) {
          if (n.contains(head)) continue;
          const bottom = n.getBoundingClientRect().bottom;
          if (bottom <= top + 0.5 && bottom > end + 0.5) { end = bottom; card = n.closest(".ui-row-card"); }
          else if (bottom <= top + 0.5 && Math.abs(bottom - end) <= 0.5 && n.matches(".ui-row-card")) card = n;
        }
        if (card && Math.abs(card.getBoundingClientRect().bottom - end) <= 0.5) sections.push({ name: (head.textContent ?? "").trim().slice(0, 24), gap: Math.round((top - end) * 10) / 10 });
      }
      seen.windows.push({ interactive: win.hasAttribute("data-interactive"), document: Boolean(win.querySelector(".sh-body > .sh-h1[hidden]")), headings, sections, ...measures });
      for (const b of win.querySelectorAll<HTMLElement>(".sh-content > button, .sh-content > :not([class]) > button")) if (b.getClientRects().length) seen.bare.push((b.textContent ?? "").trim());
    }
    for (const b of document.querySelectorAll<HTMLElement>(".sh-root button")) {
      const words = (b.getAttribute("aria-label") ?? b.textContent ?? "").trim();
      if (b.getClientRects().length && /^(refresh|reload)\b/i.test(words)) seen.refresh.push(words);
    }
    return seen;
  });
}

for (const [label, width, height, touch] of [["desktop", 1440, 900, false], ["phone", 393, 852, true], ["narrow window", 560, 900, false]] as const) {
  test(`every sidebar page has the shell's one heading at one place, and no bare or refresh button, on the ${label}`, async ({ browser }) => {
    const hashes = await sidebarPages(browser);
    expect(hashes.length, "the sidebar offers pages").toBeGreaterThan(10);
    const page = await pageFor(browser, touch);
    await open(page, width, height, hashes[0]!);
    let reference: { hash: string; top: number; left: number; size: string } | undefined;
    let spacing: { hash: string; gap: number } | undefined;
    let rhythm: { hash: string; name: string; gap: number } | undefined;
    let breaks = 0;
    for (const hash of hashes) {
      const seen = await visit(page, hash);
      expect.soft(seen.refresh, `${hash}: no Refresh or Reload button`).toEqual([]);
      expect.soft(seen.bare, `${hash}: no bare button standing on the page (page actions go in the header pill)`).toEqual([]);
      for (const win of seen.windows) {
        if (win.interactive || win.document) continue;
        const visible = win.headings.filter((h) => !h.clipped && h.height > 10);
        expect.soft(visible.length, `${hash}: one visible H1`).toBe(1);
        expect.soft(visible.every((h) => h.shell), `${hash}: the H1 is the shell's, not the view's`).toBe(true);
        const h = visible[0];
        if (!h) continue;
        reference ??= { hash, top: h.top, left: h.left, size: h.size };
        expect.soft(Math.abs(h.top - reference.top), `${hash}: the H1 stands where ${reference.hash}'s does (top ${h.top} vs ${reference.top})`).toBeLessThanOrEqual(1);
        expect.soft(Math.abs(h.left - reference.left), `${hash}: the H1 starts where ${reference.hash}'s does (left ${h.left} vs ${reference.left})`).toBeLessThanOrEqual(1);
        expect.soft(h.size, `${hash}: the H1 has ${reference.hash}'s size`).toBe(reference.size);
        // Owner, 2026-12-09 (#691, Console beside Connection on a phone): "why is test host and connection headings differ in spacing?"
        // One inset on ink: the title's first glyph starts where the page's cards start.
        if (win.inkLeft !== undefined && win.cardLeft !== undefined) expect.soft(Math.abs(win.inkLeft - win.cardLeft), `${hash}: the title's ink starts at the cards' left (${win.inkLeft} vs ${win.cardLeft})`).toBeLessThanOrEqual(1);
        // One gap from the title to the page's first content, the same on every page.
        if (win.gap !== undefined) {
          spacing ??= { hash, gap: win.gap };
          expect.soft(Math.abs(win.gap - spacing.gap), `${hash}: the gap under the title is ${spacing.hash}'s (${win.gap} vs ${spacing.gap})`).toBeLessThanOrEqual(1);
        }
        // One section rhythm: from a card's end to the next section's heading is the same on every page.
        for (const section of win.sections) {
          breaks++;
          rhythm ??= { hash, ...section };
          expect.soft(Math.abs(section.gap - rhythm.gap), `${hash}: "${section.name}" stands ${section.gap} px below the card before it, "${rhythm.name}" on ${rhythm.hash} ${rhythm.gap} px`).toBeLessThanOrEqual(1);
        }
      }
    }
    // Settings alone has four section breaks, so the pages together must show some, or the rhythm check proved nothing.
    expect(breaks, "section headings after a card were measured").toBeGreaterThan(3);
    await page.context().close();
  });
}

for (const [label, width, height, touch, line, words] of [["phone", 393, 852, true, 44, 17], ["narrow window", 560, 900, false, 36, 13]] as const) {
  // Owner, 2026-12-09 (#691, Settings → Colour in a narrow window): "i feel like at this width the progressive blur is too vertically long? can we reduce its length?"
  // kayg, 2026-12-10 (#839, R5): "the blur band is still vertically long": the band now ends 8 px under the words' em box, inside the row.
  test(`the sticky row's blur band ends 8 px under the words, on the ${label}`, async ({ browser }) => {
    const page = await pageFor(browser, touch);
    await open(page, width, height, "#/settings/themes");
    const body = page.locator(".sh-column > .ui-window:visible .sh-content").first();
    await body.evaluate((node) => { node.scrollTop = 600; });
    // The row's size does not depend on the scroll: the scroll only makes sure a heading has handed off and the band is drawn.
    // sleep: the hand-off runs on the scroll event's frame and sets no attribute that a locator could wait for.
    await page.waitForTimeout(500);
    const m = await page.evaluate(() => {
      const row = [...document.querySelectorAll<HTMLElement>(".sh-compact-title")].find((n) => n.getClientRects().length)!;
      const band = row.querySelector<HTMLElement>(".sh-compact-band")!;
      return { row: row.getBoundingClientRect().height, band: band.getBoundingClientRect().height };
    });
    // No safe area here and no Safari edge (that 18 px gap is for an iPhone Safari tab only): a 6 px gap and the words' line.
    expect(m.row, "the row is a 6 px gap and the words' line").toBeLessThanOrEqual(6 + line + 0.5);
    // The gap, the line's upper half, the lower half of the words' em box, and 8 px.
    expect(m.band, "the band is the gap, half the line, half the words and 8 px").toBeCloseTo(6 + (line + words) / 2 + 8, 0);
    expect(m.band, "the band ends inside the row").toBeLessThan(m.row);
    await page.context().close();
  });
}
