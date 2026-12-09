// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Nothing that scrolls under a page's title draws through the title's words (#691, 2026-12-09).
 *
 * On a phone the page's heading becomes sticky words at the top of the page, and the page's rows scroll up under them. The band
 * there is a light 4 px blur with no wash (owner, 2026-12-06: no fade at the top), so a row passing under the words drew its text
 * straight through them: "Join keys" over "Created … Nov 19". The words now stand on the floating pill's glass. A desktop is not
 * checked: there the page heading stands bare on the header's blur band, which kayg approved on 2026-12-09 ("The heading appearing
 * on the progressive blur band actually looks quite good.").
 *
 * The check scans each page from the top to its end in 12 px steps. At every step it takes the words' ink (a Range over their
 * text) and every text box and mark of the page's content (an icon, a picture, or a filled box with nothing inside, like a colour
 * dot), each cut to what its clipping ancestors show. One that crosses the ink counts as drawn through the words unless that
 * part lies inside a backing that hides it: an element of the words (or their pill) with a fill and a backdrop blur, whose box
 * holds the crossing. The count must be 0 on the phone, in Ink and Paper.
 *
 * The backing shows only while text passes under the words (orchestrator review, 2026-12-09: a pill drawn over nothing, or over a
 * card's edge, reads as an overlap at rest). So on a phone the scan also counts the steps where the words have their backing but no
 * line of text or mark is within their box or 24 px below it, the reach at which the backing comes up early. That count must be 0 too.
 */
import { expect, test, type Browser, type Page } from "playwright/test";

/** One crossing of a content text box over the title's words, or a backing with no text under it, for the failure message. */
interface Crossing { readonly at: number; readonly words: string; readonly text: string }

/** A phone-sized page with touch. */
async function phonePage(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ viewport: { width: 393, height: 852 }, hasTouch: true, isMobile: true });
  return context.newPage();
}

/** Opens the product shell on `hash` in `theme` over a fresh test double, with access rules seeded so the rules page is long. */
async function open(page: Page, hash: string, theme: string): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }, { id: "g2", from: "studio-mac", to: "nix-cache", both: true }, { id: "g3", from: "tag:ci", to: "studio-mac" }], rules: true } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}${hash}`);
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 90_000 });
  await page.waitForFunction(() => ![...document.querySelectorAll(".sh-root .sh-content [role='status']")].some((el) => el.getClientRects().length && /^Loading [^.]*…$/.test(el.textContent ?? "")));
  await page.evaluate(() => document.fonts.ready);
}

/** Scrolls the shown page from its top to its end in `step` px and returns every crossing that no backing hides. */
function scan(step: number): Promise<{ steps: number; crossings: Crossing[]; strays: Crossing[] }> {
  /** Waits two frames, so the scroll-linked hand-off has settled, then for the words' backing to finish fading in or out. */
  const frames = async (): Promise<void> => {
    await new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done(undefined))));
    const sticky = document.querySelector(".sh-compact-title .sh-compact-text");
    await Promise.all((sticky?.getAnimations() ?? []).filter((a) => a instanceof CSSTransition).map((a) => a.finished.catch(() => undefined)));
  };
  const scroller = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((el) => el.getClientRects().length)!;
  const body = scroller.parentElement!;
  /** The phone's sticky words, once they are shown. */
  const words = (): HTMLElement | undefined => {
    const sticky = body.parentElement?.querySelector<HTMLElement>(".sh-compact-title .sh-compact-text");
    return sticky?.getClientRects().length && Number(getComputedStyle(sticky).opacity) > 0.05 ? sticky : undefined;
  };
  /** The union box of the text drawn inside `el`. */
  const ink = (el: HTMLElement): DOMRect | undefined => {
    const range = document.createRange();
    range.selectNodeContents(el);
    const boxes = [...range.getClientRects()].filter((r) => r.width > 0 && r.height > 0);
    if (!boxes.length) return undefined;
    const left = Math.min(...boxes.map((r) => r.left)), top = Math.min(...boxes.map((r) => r.top));
    return new DOMRect(left, top, Math.max(...boxes.map((r) => r.right)) - left, Math.max(...boxes.map((r) => r.bottom)) - top);
  };
  /**
   * The boxes in front of the content that hide it at `el`: the words' element and its ancestors, when filled and blurred. An
   * ancestor that holds the scroller is behind the content, not in front of it, so the walk stops there.
   */
  const backings = (el: HTMLElement): DOMRect[] => {
    const out: DOMRect[] = [];
    for (let node: HTMLElement | null = el; node && !node.contains(scroller); node = node.parentElement) {
      const style = getComputedStyle(node);
      const alpha = alphaOf(style.backgroundColor);
      const blurred = /blur\((?!0px)/.test(style.backdropFilter || "");
      // A fill that keeps at least 30 % of a colour and blurs what is behind it, or an opaque fill, hides the text under it.
      if ((alpha >= 0.3 && blurred) || alpha >= 0.99) out.push(node.getBoundingClientRect());
    }
    return out;
  };
  /** The alpha of a computed colour: "transparent", rgb(), rgba() and the "… / a)" forms of the newer colour functions. */
  const alphaOf = (colour: string): number => {
    if (colour === "transparent") return 0;
    const slash = /\/\s*([\d.]+)(%?)\s*\)$/.exec(colour);
    if (slash) return Number(slash[1]) / (slash[2] ? 100 : 1);
    const parts = /^rgba\(([^)]*)\)$/.exec(colour)?.[1]?.split(",");
    return parts?.length === 4 ? Number(parts[3]) : 1;
  };
  /** The part of a text line `r` inside `el` that is drawn: cut to every ancestor up to the scroller that clips what overflows it. */
  const shown = (r: DOMRect, el: HTMLElement): DOMRect | undefined => {
    let left = r.left, right = r.right, top = r.top, bottom = r.bottom;
    for (let node: HTMLElement | null = el; node && node !== scroller; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (style.overflowX === "visible" && style.overflowY === "visible") continue;
      const c = node.getBoundingClientRect();
      left = Math.max(left, c.left); right = Math.min(right, c.right); top = Math.max(top, c.top); bottom = Math.min(bottom, c.bottom);
      if (right - left < 1 || bottom - top < 1) return undefined;
    }
    return new DOMRect(left, top, right - left, bottom - top);
  };
  const inside = (a: DOMRect, b: DOMRect): boolean => a.left >= b.left - 0.5 && a.right <= b.right + 0.5 && a.top >= b.top - 0.5 && a.bottom <= b.bottom + 0.5;
  return (async () => {
    const crossings: Crossing[] = [];
    const strays: Crossing[] = [];
    let steps = 0;
    const end = scroller.scrollHeight - scroller.clientHeight;
    for (let at = 0; ; at = Math.min(end, at + step)) {
      scroller.scrollTo({ top: at, behavior: "instant" });
      await frames();
      steps++;
      const title = words();
      const box = title && ink(title);
      if (title && box) {
        const backs = backings(title);
        const own = title.getBoundingClientRect();
        let near = false;
        const walker = document.createTreeWalker(scroller, NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
          if (!node.textContent?.trim()) continue;
          const parent = node.parentElement!;
          if (!parent.getClientRects().length || getComputedStyle(parent).visibility === "hidden" || Number(getComputedStyle(parent).opacity) < 0.05) continue;
          const range = document.createRange();
          range.selectNodeContents(node);
          for (const line of range.getClientRects()) {
            const r = shown(line, parent);
            if (!r) continue;
            if (r.right > own.left && r.left < own.right && r.bottom > own.top && r.top < own.bottom + 24) near = true;
            const left = Math.max(r.left, box.left), right = Math.min(r.right, box.right), top = Math.max(r.top, box.top), bottom = Math.min(r.bottom, box.bottom);
            if (right - left < 1 || bottom - top < 1) continue;
            const crossing = new DOMRect(left, top, right - left, bottom - top);
            if (backs.some((b) => inside(crossing, b))) continue;
            crossings.push({ at, words: (title.textContent ?? "").trim(), text: (node.textContent ?? "").trim().slice(0, 40) });
          }
        }
        // Marks: icons, pictures and filled boxes with nothing inside them (a colour dot). A hairline or a card's edge is not one.
        for (const el of scroller.querySelectorAll<HTMLElement>("*")) {
          const rect = el.getBoundingClientRect();
          if (rect.bottom < own.top || rect.top > own.bottom + 24 || rect.right < own.left || rect.left > own.right) continue;
          const style = getComputedStyle(el);
          const mark = el.matches("svg, img, canvas") || (!el.childElementCount && rect.width >= 3 && rect.height >= 3 && alphaOf(style.backgroundColor) > 0);
          if (!mark || el.closest("[data-handed]") || style.visibility === "hidden" || (!el.matches("svg") && el.closest("svg"))) continue;
          const r = shown(rect, el.parentElement ?? el);
          if (!r || Number(style.opacity) < 0.05) continue;
          if (r.right > own.left && r.left < own.right && r.bottom > own.top && r.top < own.bottom + 24) near = true;
          const left = Math.max(r.left, box.left), right = Math.min(r.right, box.right), top = Math.max(r.top, box.top), bottom = Math.min(r.bottom, box.bottom);
          if (right - left < 1 || bottom - top < 1) continue;
          if (backs.some((b) => inside(new DOMRect(left, top, right - left, bottom - top), b))) continue;
          crossings.push({ at, words: (title.textContent ?? "").trim(), text: `(${el.tagName.toLowerCase()}.${String(el.getAttribute("class") ?? "").split(" ")[0]})` });
        }
        if (backs.length && !near) strays.push({ at, words: (title.textContent ?? "").trim(), text: "(nothing drawn under the words)" });
      }
      if (at >= end) break;
    }
    return { steps, crossings, strays };
  })();
}

/** Pages of the shared rows: Appearance (long: preset cards and colours), the access rules, the host list and Developer. */
const PAGES = ["#/settings/themes", "#/mesh/access-rules", "#/console", "#/settings/developer"];

for (const theme of ["ink", "paper"]) {
  test(`no text or mark that scrolls under the phone's title draws through its words, and its glass is there only then, ${theme}`, async ({ browser }) => {
    test.setTimeout(240_000);
    const page = await phonePage(browser);
    let walked = 0;
    for (const hash of PAGES) {
      await open(page, hash, theme);
      const { steps, crossings, strays } = await page.evaluate(scan, 12);
      // A page shorter than the screen has one step; the pages together must scroll, or the scan proved nothing.
      walked += steps - 1;
      expect.soft(crossings.slice(0, 8), `${hash}: ${crossings.length} text boxes or marks drawn through the title's words`).toEqual([]);
      expect.soft(strays.slice(0, 8), `${hash}: ${strays.length} steps with the words' backing over nothing drawn`).toEqual([]);
    }
    expect(walked, "the scan scrolled at least one page").toBeGreaterThan(10);
    await page.context().close();
  });
}
